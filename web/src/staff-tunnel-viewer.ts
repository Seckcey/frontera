import {
  prepareTunnel,
  type PreparedTunnel,
  type RenewalObservation,
  type TunnelBootstrap,
  type TunnelEndStatus,
  type TunnelFrame,
  type TunnelSession,
} from './tunnel-client';
import { hasExactKeys, isPlainRecord, parseUniqueJsonObject } from './tunnel-records';
import { PAYLOAD_CONSOLE } from './staff-console-records';
import { type ConsoleView, controlStatus, createConsoleView } from './staff-console-view';
import { MAX_FRAME_PIXELS, readJpegSize } from './staff-jpeg';
import { bindStaffCanvasInput, type StaffCanvasInputBinding } from './staff-tunnel-input';

const ENDPOINT_PATH = '/frontera-v2.php';
const POLL_INTERVAL_MS = 2_000;
const WORK_REQUEST_TIMEOUT_MS = 4_000;
const PRE_CLAIM_TIMEOUT_MS = 60_000;
// Leave time for the portal's five-second broker call and the browser round trip.
const STOP_REQUEST_TIMEOUT_MS = 7_000;
const MAX_JSON_RESPONSE_BYTES = 16_384;
const MAX_FRAME_DIMENSION = 8_192;
const HANDLE_RE = /^[0-9a-f]{64}$/;
const CANONICAL_KEY_32_RE = /^[A-Za-z0-9_-]{43}$/;

type TerminalReason = 'user_stop' | 'remote_stop' | 'expired' | 'unavailable' | 'lifecycle';

// Use fixed viewer observations only. Never display wire data or interpret a
// confirmed shutdown as evidence that a person requested it.
function viewerTiming(sample: RenewalObservation['viewer']): string {
  if (!sample || typeof sample.hidden !== 'boolean' ||
      ![sample.sentMs, sample.peerMs, sample.displayGapMs, sample.queuedKiB].every(
        (value) => Number.isSafeInteger(value) && value >= 0 && value <= 9999)) return '';
  const stage = sample.waiting === 'challenge' ? 'waiting for challenge' :
    sample.waiting === 'timer' ? 'timer pending' : sample.waiting === 'reply' ? 'waiting for reply' : '';
  if (!stage) return '';
  const details = typeof sample.signedMs === 'number' && sample.signedMs <= 3000 &&
    [sample.signedMs, sample.replyMs, sample.copiesUsed].every(
      (n) => typeof n === 'number' && Number.isSafeInteger(n) && n >= 0 && n <= 9999)
    ? `, signed ${sample.signedMs} ms, last reply ${sample.replyMs} ms, copies used ${sample.copiesUsed}` : '';
  return ` [${stage}, sent ${sample.sentMs} ms ago, peer ${sample.peerMs} ms ago, display gap ${sample.displayGapMs} ms, ` +
    `${sample.queuedKiB} KiB queued, ${sample.hidden ? 'hidden' : 'visible'}${details}]`;
}

// For whoever looks into a lost connection. Only bounded numbers and fixed words, and only in the browser's console.
function renewalNumbers(trigger?: string, renewal?: RenewalObservation): string {
  if (trigger === 'lease_expired' && renewal &&
      Number.isSafeInteger(renewal.elapsedMs) && renewal.elapsedMs >= 0 && renewal.elapsedMs <= 60_000 &&
      Number.isSafeInteger(renewal.windowMs) && renewal.windowMs >= 0 && renewal.windowMs <= 3_000) {
    const timing = `(${renewal.elapsedMs} ms elapsed, ${renewal.windowMs} ms available)` + viewerTiming(renewal.viewer);
    switch (renewal.source) {
      case 'computer': return `Computer renewal timed out ${timing}`;
      case 'viewer': return `Viewer renewal timed out ${timing}`;
      case 'both': return `Both renewals timed out (viewer waited ${renewal.elapsedMs} ms)` + viewerTiming(renewal.viewer);
      case 'late_reply': return `Viewer renewal arrived late ${timing}`;
    }
  }
  return '';
}

function stopDescription(trigger?: string): string {
  switch (trigger) {
    case 'lease_expired': return 'The connection to the computer timed out';
    case 'progress_timeout': return 'Screen updates timed out';
    case 'first_frame_timeout': return 'The first screen update timed out';
    case 'join_timeout': return 'Connection setup timed out';
    case 'hard_expiry': return 'Session time limit reached';
    case 'control_send_failed':
    case 'media_send_failed':
    case 'lane_dropped': return 'Connection lost';
    case 'pagehide':
    case 'freeze': return 'Viewer page suspended';
    case 'remote_stop': return 'Stop received from the service';
    case 'local_stop':
    case 'stop_confirmed':
    case 'stop_unconfirmed':
    case undefined: return '';
    default: return 'Viewer ended the connection';
  }
}

// A session that follows the Windows screen can also end because the parts do not fit together, or because Windows went on to
// another person. The signed notice does not say which side ended it.
function consoleStopDescription(trigger?: string): string {
  switch (trigger) {
    case 'invalid_manifest': return MISMATCH;
    case 'invalid_console_message': return 'The computer sent something this viewer cannot show';
    case 'remote_stop': return 'Stop received from the computer or Milepost';
    default: return stopDescription(trigger);
  }
}
const MISMATCH = 'This viewer does not fit this Frontera session';
const COULD_NOT_CONNECT = 'Could not connect to this computer';
const REFRESH = 'Go back to the computer and choose Refresh status.';

type ServerStopOutcome =
  | 'none'
  | 'pending'
  | 'no_evidence'
  | 'stop_confirmed'
  | 'stopped'
  | 'stop_unconfirmed';
type ViewerAction = 'connect' | 'progress' | 'viewer' | 'stop';

interface FormCredentials {
  readonly endpointUrl: string;
  readonly csrf: string;
  readonly handle: string;
  readonly console: boolean; // The page is for a session that follows the Windows screen.
}

interface ActionReply {
  readonly status: number;
  readonly body: Record<string, unknown>;
}

const utf8Encoder = new TextEncoder();

function copyToArrayBuffer(bytes: Uint8Array): ArrayBuffer {
  const buffer = new ArrayBuffer(bytes.byteLength);
  new Uint8Array(buffer).set(bytes);
  return buffer;
}

async function readBoundedText(response: Response, maxBytes: number): Promise<string | null> {
  const declared = response.headers.get('content-length');
  if (declared !== null) {
    if (!/^\d+$/.test(declared)) {
      return null;
    }
    const declaredBytes = Number(declared);
    if (!Number.isSafeInteger(declaredBytes) || declaredBytes > maxBytes) {
      return null;
    }
  }

  if (!response.body) {
    const fallbackText = await response.text();
    return utf8Encoder.encode(fallbackText).byteLength <= maxBytes ? fallbackText : null;
  }

  const reader = response.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    while (true) {
      const step = await reader.read();
      if (step.done) {
        break;
      }
      const chunk = step.value;
      total += chunk.byteLength;
      if (total > maxBytes) {
        void reader.cancel().catch(() => {});
        return null;
      }
      chunks.push(chunk);
    }
  } finally {
    reader.releaseLock();
  }

  const merged = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    merged.set(chunk, offset);
    offset += chunk.byteLength;
  }

  try {
    return new TextDecoder('utf-8', { fatal: true }).decode(merged);
  } catch {
    return null;
  }
}

function clearCanvasPixels(canvas: HTMLCanvasElement): void {
  try {
    const ctx = canvas.getContext('2d');
    if (ctx && canvas.width > 0 && canvas.height > 0) {
      ctx.clearRect(0, 0, canvas.width, canvas.height);
    }
  } catch {
    // Ignore context errors on teardown.
  }
  canvas.width = 0;
  canvas.height = 0;
  canvas.hidden = true;
}

function isAllowedViewerOrigin(): boolean {
  return window.isSecureContext === true && window.location.protocol === 'https:';
}

async function sendActionRequest(
  credentials: FormCredentials,
  action: ViewerAction,
  workSignal?: AbortSignal,
  viewerKeys?: { readonly kx: string; readonly sign: string },
): Promise<ActionReply | null> {
  if (workSignal?.aborted) {
    return null;
  }

  const params = new URLSearchParams({
    csrf: credentials.csrf,
    handle: credentials.handle,
    action,
  });
  if (action === 'viewer' && viewerKeys) {
    params.set('kx', viewerKeys.kx);
    params.set('sign', viewerKeys.sign);
  }
  // Says that this viewer can show such a session. Stop works without it.
  if (credentials.console && action !== 'stop') {
    params.set('payload', PAYLOAD_CONSOLE);
  }

  const keepalive = action === 'stop';
  const requestAbort = new AbortController();
  const abortRequest = (): void => requestAbort.abort();
  const timeout = setTimeout(
    abortRequest,
    keepalive ? STOP_REQUEST_TIMEOUT_MS : WORK_REQUEST_TIMEOUT_MS,
  );
  workSignal?.addEventListener('abort', abortRequest, { once: true });
  try {
    const response = await fetch(credentials.endpointUrl, {
      method: 'POST',
      headers: {
        Accept: 'application/json',
        'Content-Type': 'application/x-www-form-urlencoded;charset=UTF-8',
      },
      body: params.toString(),
      credentials: 'same-origin',
      cache: 'no-store',
      redirect: 'error',
      mode: 'same-origin',
      keepalive,
      signal: requestAbort.signal,
    });
    if (
      requestAbort.signal.aborted ||
      response.type === 'opaqueredirect' ||
      response.redirected ||
      (response.url !== '' && response.url !== credentials.endpointUrl)
    ) {
      return null;
    }

    // The fetch signal also aborts an outstanding read of the response body.
    const rawText = await readBoundedText(response, MAX_JSON_RESPONSE_BYTES);
    if (rawText === null || requestAbort.signal.aborted) {
      return null;
    }
    const body = parseUniqueJsonObject(rawText, MAX_JSON_RESPONSE_BYTES);
    return body === null ? null : { status: response.status, body };
  } catch {
    return null;
  } finally {
    clearTimeout(timeout);
    workSignal?.removeEventListener('abort', abortRequest);
    // Release the body if the headers or size checks stopped us from consuming it.
    abortRequest();
  }
}

function extractFormCredentials(
  form: HTMLFormElement,
  stopControl: HTMLButtonElement | HTMLInputElement,
  consoleSession: boolean,
): FormCredentials | null {
  if (!isAllowedViewerOrigin()) {
    return null;
  }
  if (!form.contains(stopControl)) {
    return null;
  }
  if (stopControl.getAttribute('name') !== 'action' || stopControl.getAttribute('value') !== 'stop') {
    return null;
  }
  const methodAttr = (form.getAttribute('method') ?? 'post').toLowerCase();
  if (methodAttr !== 'post') {
    return null;
  }

  let endpoint: URL;
  try {
    const rawAction = form.getAttribute('action') ?? ENDPOINT_PATH;
    endpoint = new URL(rawAction, window.location.origin);
  } catch {
    return null;
  }

  if (
    endpoint.origin !== window.location.origin ||
    endpoint.pathname !== ENDPOINT_PATH ||
    endpoint.search !== '' ||
    endpoint.hash !== '' ||
    endpoint.username !== '' ||
    endpoint.password !== ''
  ) {
    return null;
  }

  const csrfInputs = form.querySelectorAll<HTMLInputElement>('input[name="csrf"]');
  const handleInputs = form.querySelectorAll<HTMLInputElement>('input[name="handle"]');
  if (csrfInputs.length !== 1 || handleInputs.length !== 1) {
    return null;
  }
  const csrfInput = csrfInputs[0];
  const handleInput = handleInputs[0];
  if (!csrfInput || !handleInput) {
    return null;
  }

  const csrf = csrfInput.value;
  const handle = handleInput.value;
  if (
    csrf.length < 1 ||
    csrf.length > 512 ||
    /[\r\n\0]/.test(csrf) ||
    !HANDLE_RE.test(handle)
  ) {
    return null;
  }

  return Object.freeze({
    endpointUrl: endpoint.href,
    csrf,
    handle,
    console: consoleSession,
  });
}

function createScaleToggleButton(fullscreenBtn: HTMLButtonElement): HTMLButtonElement {
  const existing = document.getElementById('ft-scale');
  if (existing instanceof HTMLButtonElement) {
    existing.type = 'button';
    existing.disabled = true;
    existing.textContent = 'Fill view';
    existing.setAttribute('aria-pressed', 'false');
    return existing;
  }
  const btn = document.createElement('button');
  btn.id = 'ft-scale';
  btn.type = 'button';
  btn.disabled = true;
  btn.textContent = 'Fill view';
  btn.setAttribute('aria-pressed', 'false');
  fullscreenBtn.before(btn);
  return btn;
}

function bootStaffTunnelViewer(): void {
  const root = document.getElementById('ft-root');
  if (!(root instanceof HTMLElement)) {
    return;
  }

  const deviceEl = document.getElementById('ft-device');
  const statusEl = document.getElementById('ft-status');
  const canvasEl = document.getElementById('ft-screen');
  const fullscreenEl = document.getElementById('ft-fullscreen');
  const formEl = document.getElementById('ft-form');
  const stopEl = document.getElementById('ft-stop');
  const backEl = document.getElementById('ft-back');

  const setStatusText = (message: string): void => {
    if (statusEl instanceof HTMLElement && statusEl.textContent !== message) {
      statusEl.textContent = message;
    }
  };

  if (
    !(deviceEl instanceof HTMLElement) ||
    !(statusEl instanceof HTMLElement) ||
    !(canvasEl instanceof HTMLCanvasElement) ||
    !(fullscreenEl instanceof HTMLButtonElement) ||
    !(formEl instanceof HTMLFormElement) ||
    !(stopEl instanceof HTMLButtonElement || stopEl instanceof HTMLInputElement) ||
    !(backEl instanceof HTMLElement) ||
    !root.contains(deviceEl) ||
    !root.contains(statusEl) ||
    !root.contains(canvasEl) ||
    !root.contains(fullscreenEl) ||
    !root.contains(formEl) ||
    !root.contains(stopEl) ||
    !root.contains(backEl)
  ) {
    if (canvasEl instanceof HTMLCanvasElement) {
      clearCanvasPixels(canvasEl);
    }
    if (fullscreenEl instanceof HTMLButtonElement) {
      fullscreenEl.disabled = true;
    }
    setStatusText(`${COULD_NOT_CONNECT}. ${REFRESH}`);
    return;
  }

  const statusNode = statusEl;
  const canvas = canvasEl;
  const fullscreenBtn = fullscreenEl;
  const form = formEl;
  const stopBtn = stopEl;
  const backLink = backEl;
  const backLabel = backLink.textContent;
  const pageTitle = document.title;

  // The end, large in the empty stage. The status line says the same to a screen reader, so this one is silent.
  const endNote = document.createElement('p');
  endNote.id = 'ft-end';
  endNote.hidden = true;
  endNote.setAttribute('aria-hidden', 'true');
  canvas.before(endNote);

  if (statusNode.getAttribute('role') !== 'status') {
    statusNode.setAttribute('role', 'status');
  }
  if (!statusNode.hasAttribute('aria-live')) {
    statusNode.setAttribute('aria-live', 'polite');
  }
  if (!canvas.hasAttribute('tabindex')) {
    canvas.tabIndex = 0;
  }
  if (!canvas.hasAttribute('aria-label')) {
    const labelName = (deviceEl.textContent ?? '').trim();
    canvas.setAttribute(
      'aria-label',
      labelName.length > 0 ? `Remote screen for ${labelName}` : 'Remote computer screen',
    );
  }

  clearCanvasPixels(canvas);
  fullscreenBtn.type = 'button';
  fullscreenBtn.disabled = true;
  stopBtn.hidden = false;
  stopBtn.disabled = false;

  const scaleBtn = createScaleToggleButton(fullscreenBtn);
  root.setAttribute('data-scale', 'fit');
  root.removeAttribute('data-live');
  root.removeAttribute('data-ended');

  // Milepost sets this on the page only for a computer whose Agent agreed to it. Without it this is the older kind of session.
  const payloadMark = root.getAttribute('data-payload');
  const consoleSession = payloadMark === 'console';
  const credentials = extractFormCredentials(form, stopBtn, consoleSession);

  let cleanedUp = false;
  let stopRequestSent = false;
  let viewerClaimSent = false;
  let tunnelWasStarted = false;
  let hasPaintedLiveFrame = false;
  let fillMode = false;
  let preparedTunnel: PreparedTunnel | null = null;
  let tunnelSession: TunnelSession | null = null;
  let preClaimTimer: ReturnType<typeof setTimeout> | undefined;
  let terminalReason: TerminalReason | null = null;
  let stopDetail = '';
  let unavailable = COULD_NOT_CONNECT;
  let stopRefused = false; // Milepost does not accept a Stop from this page any more.
  let retryingStop = false;
  let stopHadFocus = false;
  let transportStopConfirmed = false;
  let serverStopOutcome: ServerStopOutcome = credentials ? 'pending' : 'none';

  const workAbort = new AbortController();
  const inputAbort = new AbortController();

  const isFullscreenSupported = (): boolean => {
    return (
      typeof root.requestFullscreen === 'function' &&
      document.fullscreenEnabled !== false
    );
  };

  const syncFullscreenButton = (): void => {
    const inFullscreen = document.fullscreenElement === root;
    fullscreenBtn.textContent = inFullscreen ? 'Exit fullscreen' : 'Fullscreen';
    fullscreenBtn.setAttribute('aria-pressed', inFullscreen ? 'true' : 'false');
    if (cleanedUp) {
      fullscreenBtn.disabled = !inFullscreen;
    } else {
      fullscreenBtn.disabled = !inFullscreen && (!hasPaintedLiveFrame || !isFullscreenSupported());
    }
  };

  const renderTerminalStatus = (): void => {
    const reason = terminalReason ?? 'unavailable';
    const serverConfirmed = serverStopOutcome === 'stop_confirmed';
    const serverExplicitUnconfirmed = serverStopOutcome === 'stop_unconfirmed';
    const confirmed = serverConfirmed || (transportStopConfirmed && !serverExplicitUnconfirmed);
    const neverOpened = serverStopOutcome === 'stopped' && !tunnelWasStarted;
    const neverConnected = reason === 'unavailable' && !tunnelWasStarted;

    const why = neverConnected ? unavailable : reason === 'unavailable' ? 'Milepost could not renew this session' :
      reason === 'lifecycle' ? 'Viewer page suspended' : stopDetail || (reason === 'expired' ? 'Session expired' : '');
    const next = why === MISMATCH ? ' Go back to the computer and connect again.' : neverConnected ? ` ${REFRESH}` : '';
    const lead = why && `${why}. `;

    let look: 'pending' | 'confirmed' | 'unconfirmed' | 'closed' = 'closed';
    let text: string;
    if (retryingStop) {
      look = 'pending';
      text = 'Trying Stop again…';
    } else if (serverStopOutcome === 'pending') {
      look = 'pending';
      text = `${lead}Stopping session…`;
    } else if (serverStopOutcome === 'none') {
      text = `${lead}${next.trim()}`;
    } else if (confirmed) {
      look = 'confirmed';
      text = why ? `${lead}Session ended, confirmed by the computer.${next}` : 'Session ended. The computer confirmed that it stopped.';
    } else if (neverOpened) {
      text = `${lead || 'Request canceled. '}No connection was opened.${next}`;
    } else {
      look = 'unconfirmed';
      text = `${lead}Not confirmed: this computer may still be connected. ${REFRESH}`;
    }

    setStatusText(text);
    endNote.textContent = text;
    endNote.hidden = false;
    root.setAttribute('data-ended', look);
    if (look !== 'pending') document.title = `${look === 'unconfirmed' ? 'Not confirmed' : 'Ended'} · ${pageTitle}`;

    // Stop is offered again only while a second request can still bring an answer.
    const offerStop = look === 'unconfirmed' && !stopRefused && serverStopOutcome !== 'stopped';
    stopBtn.hidden = look !== 'pending' && !offerStop;
    stopBtn.disabled = look === 'pending';
    if (offerStop && stopBtn instanceof HTMLButtonElement) stopBtn.textContent = 'Try Stop again';
    if (look !== 'pending' && stopHadFocus) {
      stopHadFocus = false;
      if (document.activeElement === stopBtn || document.activeElement === document.body) (offerStop ? stopBtn : backLink).focus();
    }
  };

  let inputBinding: StaffCanvasInputBinding | null = null;
  let consoleView: ConsoleView | null = null;

  const updateLiveStatus = (): void => {
    if (cleanedUp || !hasPaintedLiveFrame) {
      return;
    }
    if (consoleView) {
      consoleView.refreshStatus();
      return;
    }
    setStatusText(controlStatus('ordinary', inputBinding?.isInputActive() === true));
  };

  const markLive = (): void => {
    hasPaintedLiveFrame = true;
    root.setAttribute('data-live', '');
    backLink.textContent = 'Stop and go back'; // Leaving the page ends the session.
    scaleBtn.disabled = false;
    syncFullscreenButton();
  };

  if (consoleSession) {
    consoleView = createConsoleView({
      canvas,
      live: () => !cleanedUp && tunnelSession?.getSnapshot().state === 'active',
      send: (message, at) => !cleanedUp && tunnelSession?.sendConsole?.(message, at) === true,
      fillsStage: () => fillMode,
      clearCanvas: clearCanvasPixels,
      onStatus: (text) => {
        if (!cleanedUp) setStatusText(text);
      },
      onFirstPaint: markLive,
      signal: inputAbort.signal,
    });
  }

  inputBinding = consoleView?.input ?? bindStaffCanvasInput({
    canvas,
    canSendInput: (): boolean => {
      if (cleanedUp || !hasPaintedLiveFrame || tunnelSession === null) {
        return false;
      }
      return tunnelSession.getSnapshot().canSendInput === true;
    },
    sendInput: (input): boolean => {
      if (cleanedUp || !hasPaintedLiveFrame || tunnelSession === null) {
        return false;
      }
      if (!tunnelSession.getSnapshot().canSendInput) {
        return false;
      }
      return tunnelSession.sendInput(input);
    },
    fillsStage: (): boolean => fillMode,
    onInteractionStateChange: (): void => {
      updateLiveStatus();
    },
    signal: inputAbort.signal,
  });

  const sendKeepaliveStopOnce = (): void => {
    if (stopRequestSent || !credentials) {
      if (!credentials) {
        serverStopOutcome = 'none';
      }
      renderTerminalStatus();
      return;
    }
    stopRequestSent = true;
    serverStopOutcome = 'pending';
    renderTerminalStatus();

    void sendActionRequest(credentials, 'stop').then((reply) => {
      serverStopOutcome = 'no_evidence';
      readStopReply(reply);
      renderTerminalStatus();
    });
  };

  const readStopReply = (reply: ActionReply | null): void => {
    stopRefused = reply !== null && reply.status >= 400 && reply.status < 500;
    if (!reply || !hasExactKeys(reply.body, ['state'])) {
      return;
    }
    if (reply.status === 200 && (reply.body.state === 'stop_confirmed' || reply.body.state === 'stopped')) {
      serverStopOutcome = reply.body.state;
    } else if (reply.status === 503 && reply.body.state === 'stop_unconfirmed') {
      serverStopOutcome = 'stop_unconfirmed';
    }
  };

  // Milepost asks the computer again, or tells what it has learned since. Without an answer, what it said before still holds.
  const retryStop = (): void => {
    if (!credentials || retryingStop || stopBtn.hidden || stopBtn.disabled) {
      return;
    }
    retryingStop = true;
    stopHadFocus = document.activeElement === stopBtn;
    renderTerminalStatus();
    void sendActionRequest(credentials, 'stop').then((reply) => {
      retryingStop = false;
      readStopReply(reply);
      renderTerminalStatus();
    });
  };

  const cleanup = (reason: TerminalReason): void => {
    if (cleanedUp) {
      return;
    }

    if (consoleView) consoleView.close();
    else inputBinding?.dispose();
    cleanedUp = true;
    terminalReason = reason;
    hasPaintedLiveFrame = false;

    inputAbort.abort();
    clearTimeout(preClaimTimer);
    workAbort.abort();

    clearCanvasPixels(canvas);
    root.removeAttribute('data-live');
    backLink.textContent = backLabel;
    stopHadFocus = document.activeElement === stopBtn;
    scaleBtn.disabled = true;
    syncFullscreenButton();

    if (preparedTunnel !== null) {
      const held = preparedTunnel;
      preparedTunnel = null;
      try {
        held.dispose();
      } catch {
        // Ignore key disposal errors.
      }
    }

    if (tunnelSession !== null) {
      const activeSession = tunnelSession;
      try {
        activeSession.stop();
      } catch {
        // Ignore transport stop errors.
      }
    }

    sendKeepaliveStopOnce();
  };

  const onStopAction = (event: Event): void => {
    event.preventDefault();
    if (cleanedUp) {
      retryStop();
      return;
    }
    cleanup('user_stop');
  };

  form.addEventListener('submit', onStopAction);
  stopBtn.addEventListener('click', onStopAction);

  scaleBtn.addEventListener(
    'click',
    (): void => {
      if (cleanedUp || !hasPaintedLiveFrame) {
        return;
      }
      fillMode = !fillMode;
      root.setAttribute('data-scale', fillMode ? 'fill' : 'fit');
      scaleBtn.setAttribute('aria-pressed', fillMode ? 'true' : 'false');
    },
    { signal: workAbort.signal },
  );

  fullscreenBtn.addEventListener('click', (): void => {
    if (document.fullscreenElement === root) {
      void document.exitFullscreen().catch(() => {});
      return;
    }
    if (cleanedUp || !hasPaintedLiveFrame || !isFullscreenSupported()) {
      return;
    }
    void root.requestFullscreen().catch(() => {});
  });

  document.addEventListener('fullscreenchange', syncFullscreenButton);

  window.addEventListener('pagehide', (): void => {
    cleanup('lifecycle');
  });

  window.addEventListener('pageshow', (event: PageTransitionEvent): void => {
    if (event.persisted) {
      cleanup('lifecycle');
    }
  });

  document.addEventListener('freeze', (): void => {
    cleanup('lifecycle');
  });

  document.addEventListener('resume', (): void => {
    // Never resurrect after freeze/cleanup.
    if (cleanedUp) {
      renderTerminalStatus();
    }
  });

  if (!credentials) {
    cleanup('unavailable');
    return;
  }
  if (payloadMark !== null && !consoleSession) {
    unavailable = MISMATCH;
    cleanup('unavailable');
    return;
  }

  const waitPollInterval = (): Promise<boolean> => {
    if (workAbort.signal.aborted) {
      return Promise.resolve(false);
    }
    return new Promise<boolean>((resolve) => {
      const onAbort = (): void => {
        clearTimeout(timer);
        resolve(false);
      };
      const timer = setTimeout(() => {
        workAbort.signal.removeEventListener('abort', onAbort);
        resolve(true);
      }, POLL_INTERVAL_MS);
      workAbort.signal.addEventListener('abort', onAbort, { once: true });
    });
  };

  const pollProgress = async (): Promise<'pending' | 'authorized' | null> => {
    if (!(await waitPollInterval()) || workAbort.signal.aborted) {
      return null;
    }
    const reply = await sendActionRequest(credentials, 'progress', workAbort.signal);
    if (!reply || !hasExactKeys(reply.body, ['state'])) {
      return null;
    }
    if (reply.status === 200 && reply.body.state === 'authorized') {
      return 'authorized';
    }
    if (!viewerClaimSent && reply.status === 202 && reply.body.state === 'pending') {
      return 'pending';
    }
    return null;
  };

  const handleTunnelActive = (): void => {
    if (cleanedUp || hasPaintedLiveFrame) {
      return;
    }
    if (consoleView) {
      consoleView.start();
      return;
    }
    setStatusText('Waiting for remote screen…');
  };

  const handleTunnelFrame = async (frame: TunnelFrame): Promise<void> => {
    if (cleanedUp || !frame.canPaint()) {
      return;
    }
    const headerDims = readJpegSize(frame.jpeg, MAX_FRAME_DIMENSION);
    if (!headerDims) {
      return;
    }

    let bitmap: ImageBitmap | null = null;
    try {
      const blob = new Blob([copyToArrayBuffer(frame.jpeg)], { type: 'image/jpeg' });
      bitmap = await createImageBitmap(blob);
      if (
        cleanedUp ||
        !frame.canPaint() ||
        bitmap.width < 1 ||
        bitmap.height < 1 ||
        bitmap.width > MAX_FRAME_DIMENSION ||
        bitmap.height > MAX_FRAME_DIMENSION ||
        bitmap.width * bitmap.height > MAX_FRAME_PIXELS
      ) {
        return;
      }

      const readyBitmap = bitmap;
      let paintedToCanvas = false;
      const presented = frame.present((): boolean => {
        if (cleanedUp) {
          return false;
        }
        const ctx = canvas.getContext('2d');
        if (!ctx) {
          return false;
        }
        const width = readyBitmap.width;
        const height = readyBitmap.height;
        if (canvas.width !== width) {
          canvas.width = width;
        }
        if (canvas.height !== height) {
          canvas.height = height;
        }
        ctx.drawImage(readyBitmap, 0, 0, width, height);
        paintedToCanvas = true;
        return true;
      });

      if (!presented || cleanedUp) {
        if (paintedToCanvas) {
          clearCanvasPixels(canvas);
        }
        return;
      }

      const firstPaint = !hasPaintedLiveFrame;
      if (canvas.hidden) {
        canvas.hidden = false;
      }
      if (firstPaint) {
        markLive();
        updateLiveStatus();
      }
    } catch {
      // Corrupt frame bytes are dropped safely; bitmap is closed in finally.
    } finally {
      if (bitmap !== null) {
        try {
          bitmap.close();
        } catch {
          // Ignore bitmap close errors.
        }
        bitmap = null;
      }
    }
  };

  const handleTunnelCleanup = (trigger?: string, renewal?: RenewalObservation): void => {
    if (!cleanedUp) {
      stopDetail = (consoleView ? consoleStopDescription : stopDescription)(trigger);
      const numbers = renewalNumbers(trigger, renewal);
      if (numbers) console.info(`Frontera: ${numbers}`);
      cleanup('remote_stop');
    }
  };

  const handleTunnelEnd = (status: TunnelEndStatus): void => {
    transportStopConfirmed ||=
      status.confirmed === true && status.signedEnded === true && status.reason === 'stop_confirmed';
    if (!cleanedUp) {
      stopDetail = (consoleView ? consoleStopDescription : stopDescription)(status.reason);
      cleanup(status.state === 'expired' ? 'expired' : 'remote_stop');
      return;
    }
    if (terminalReason === 'remote_stop' && status.state === 'expired') {
      terminalReason = 'expired';
    }
    renderTerminalStatus();
  };

  preClaimTimer = setTimeout(() => cleanup('unavailable'), PRE_CLAIM_TIMEOUT_MS);
  void (async (): Promise<void> => {
    setStatusText('Preparing secure viewer…');

    let prepared: PreparedTunnel;
    try {
      prepared = await prepareTunnel('viewer');
    } catch {
      cleanup('unavailable');
      return;
    }

    if (cleanedUp || workAbort.signal.aborted) {
      try {
        prepared.dispose();
      } catch {
        // Ignore disposal errors.
      }
      return;
    }

    if (
      typeof prepared.kx !== 'string' ||
      typeof prepared.sign !== 'string' ||
      !CANONICAL_KEY_32_RE.test(prepared.kx) ||
      !CANONICAL_KEY_32_RE.test(prepared.sign) ||
      prepared.kx === prepared.sign
    ) {
      try {
        prepared.dispose();
      } catch {
        // Ignore disposal errors.
      }
      cleanup('unavailable');
      return;
    }

    preparedTunnel = prepared;
    setStatusText('Connecting to computer…');

    const connectReply = await sendActionRequest(credentials, 'connect', workAbort.signal);
    if (cleanedUp || workAbort.signal.aborted) {
      return;
    }
    if (
      !connectReply ||
      connectReply.status !== 202 ||
      !hasExactKeys(connectReply.body, ['state']) ||
      connectReply.body.state !== 'pending'
    ) {
      cleanup('unavailable');
      return;
    }

    setStatusText('Waiting for the computer to accept…');

    while (!cleanedUp) {
      const state = await pollProgress();
      if (state === 'authorized') {
        break;
      }
      if (state !== 'pending') {
        cleanup('unavailable');
        return;
      }
    }

    if (cleanedUp || workAbort.signal.aborted || viewerClaimSent || preparedTunnel === null) {
      return;
    }

    viewerClaimSent = true;
    clearTimeout(preClaimTimer);
    const claimingPrepared = preparedTunnel;
    setStatusText('Starting encrypted session…');

    const viewerReply = await sendActionRequest(credentials, 'viewer', workAbort.signal, {
      kx: claimingPrepared.kx,
      sign: claimingPrepared.sign,
    });
    if (cleanedUp || workAbort.signal.aborted) {
      return;
    }
    if (
      !viewerReply ||
      viewerReply.status !== 200 ||
      !hasExactKeys(viewerReply.body, ['state', 'bootstrap']) ||
      viewerReply.body.state !== 'connected' ||
      !isPlainRecord(viewerReply.body.bootstrap)
    ) {
      cleanup('unavailable');
      return;
    }

    // The page, the bootstrap and later the signed manifest must all name the same kind of session.
    if (viewerReply.body.bootstrap.payload !== (consoleSession ? PAYLOAD_CONSOLE : undefined)) {
      unavailable = MISMATCH;
      cleanup('unavailable');
      return;
    }

    preparedTunnel = null;
    tunnelWasStarted = true;
    setStatusText('Joining encrypted tunnel…');
    let startedSession: TunnelSession;
    try {
      startedSession = claimingPrepared.start(
        viewerReply.body.bootstrap as unknown as TunnelBootstrap,
        {
          staffViewer: true,
          onActive: handleTunnelActive,
          ...(consoleView ? { staffConsole: { onMessage: consoleView.receive } } : { onFrame: handleTunnelFrame }),
          onCleanup: handleTunnelCleanup,
          onEnd: handleTunnelEnd,
        },
      );
    } catch {
      tunnelWasStarted = false;
      cleanup('unavailable');
      return;
    }
    if (cleanedUp) {
      try {
        startedSession.stop();
      } catch {
        // Session already stopping.
      }
      renderTerminalStatus();
      return;
    }

    tunnelSession = startedSession;
    while (!cleanedUp) {
      if ((await pollProgress()) !== 'authorized') {
        cleanup('unavailable');
        return;
      }
    }
  })();
}

if (document.readyState === 'loading') {
  document.addEventListener('DOMContentLoaded', bootStaffTunnelViewer, { once: true });
} else {
  bootStaffTunnelViewer();
}
