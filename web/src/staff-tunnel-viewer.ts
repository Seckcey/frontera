import {
  type ConsoleNumbers,
  prepareTunnel,
  type PreparedTunnel,
  type RenewalObservation,
  type TunnelBootstrap,
  type TunnelEndStatus,
  type TunnelFrame,
  type TunnelSession,
} from './tunnel-client';
import { hasExactKeys, isPlainRecord, parseUniqueJsonObject } from './tunnel-records';
import { DIRECT_PAYLOAD } from './staff-direct-contract';
import { approvedPair, routedIPv4, type DirectProfile } from './staff-direct';
import { connectionIndicator, routeLabel } from './staff-console-health';
import { createStage, type ViewMode } from './staff-console-layout';
import { CONSOLE_LEASE_MS, PAYLOAD_CONSOLE } from './staff-console-records';
import { type ConsoleCounts, type ConsoleView, controlStatus, createConsoleView, PAUSED, type PictureSize, SLOW } from './staff-console-view';
import { MAX_FRAME_PIXELS, readJpegSize } from './staff-jpeg';
import { bindStaffCanvasInput, type StaffCanvasInputBinding } from './staff-tunnel-input';

const ENDPOINT_PATH = '/frontera-v2.php';
const POLL_INTERVAL_MS = 2_000;
const WORK_REQUEST_TIMEOUT_MS = 4_000;
// While a session that follows the Windows screen is open, its line may be silent for some seconds.
const CONSOLE_PROGRESS_TIMEOUT_MS = 12_000;
// A picture that is smaller than the screen for a moment is nothing to mention.
const SMALLER_PICTURE_MS = 2_000;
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
function viewerTiming(sample: RenewalObservation['viewer'], longest: number): string {
  if (!sample || typeof sample.hidden !== 'boolean' ||
      ![sample.sentMs, sample.peerMs, sample.displayGapMs, sample.queuedKiB].every(
        (value) => Number.isSafeInteger(value) && value >= 0 && value <= 9999)) return '';
  const stage = sample.waiting === 'challenge' ? 'waiting for challenge' :
    sample.waiting === 'timer' ? 'timer pending' : sample.waiting === 'reply' ? 'waiting for reply' : '';
  if (!stage) return '';
  const details = typeof sample.signedMs === 'number' && sample.signedMs >= 0 && sample.signedMs <= longest &&
    [Math.min(sample.signedMs, 9999), sample.replyMs, sample.copiesUsed].every(
      (n) => typeof n === 'number' && Number.isSafeInteger(n) && n >= 0 && n <= 9999)
    ? `, signed ${sample.signedMs} ms, last reply ${sample.replyMs} ms, copies used ${sample.copiesUsed}` : '';
  return ` [${stage}, sent ${sample.sentMs} ms ago, peer ${sample.peerMs} ms ago, display gap ${sample.displayGapMs} ms, ` +
    `${sample.queuedKiB} KiB queued, ${sample.hidden ? 'hidden' : 'visible'}${details}]`;
}

// For whoever looks into a lost connection. Only bounded numbers and fixed words, and only in the browser's console.
function renewalNumbers(longest: number, trigger?: string, renewal?: RenewalObservation): string {
  if (trigger === 'lease_expired' && renewal &&
      Number.isSafeInteger(renewal.elapsedMs) && renewal.elapsedMs >= 0 && renewal.elapsedMs <= 60_000 &&
      Number.isSafeInteger(renewal.windowMs) && renewal.windowMs >= 0 && renewal.windowMs <= longest) {
    const timing = `(${renewal.elapsedMs} ms elapsed, ${renewal.windowMs} ms available)` + viewerTiming(renewal.viewer, longest);
    switch (renewal.source) {
      case 'computer': return `Computer renewal timed out ${timing}`;
      case 'viewer': return `Viewer renewal timed out ${timing}`;
      case 'both': return `Both renewals timed out (viewer waited ${renewal.elapsedMs} ms)` + viewerTiming(renewal.viewer, longest);
      case 'late_reply': return `Viewer renewal arrived late ${timing}`;
    }
  }
  return '';
}

// The fixed words that every part of Frontera uses for the first reason of an end. Whatever is not here is a fault of the messages.
const TRIGGERS = new Set(['viewer_stop', 'remote_stop', 'revoked', 'lease_expired', 'progress_timeout', 'progress_request_timeout', 'hard_expiry',
  'join_timeout', 'lane_dropped', 'control_send_failed', 'media_send_failed', 'first_frame_timeout', 'frame_timeout', 'picture_stale', 'resync_timeout',
  'invalid_lease', 'invalid_manifest', 'invalid_console_message', 'unknown']);
const TRIGGER_OF: Readonly<Record<string, string>> = {
  local_stop: 'viewer_stop', pagehide: 'viewer_stop', freeze: 'viewer_stop', callback_error: 'internal_error', cleanup_failed: 'internal_error',
  invalid_authority_signature: 'invalid_signature', sequence_overflow: 'sequence_exhausted',
};
const TERMINALS = new Set(['join_timeout', 'progress_timeout', 'lease_expired', 'hard_expiry', 'lane_dropped', 'stop_confirmed', 'stop_unconfirmed']);

const triggerWord = (reason: string): string => TRIGGER_OF[reason] ?? (TRIGGERS.has(reason) ? reason : 'protocol_error');

// How it stood at the end of a session that follows the Windows screen, for every reason and also only in the browser's console.
function endNumbers(reason: string, numbers: ConsoleNumbers, counts: ConsoleCounts): string {
  const trigger = triggerWord(reason);
  const said = (value: unknown): string => typeof value === 'boolean' ? String(value) : Number.isSafeInteger(value) && Number(value) >= 0 ? String(Math.min(Number(value), 99_999)) : 'none';
  const list: Record<string, unknown> = {
    local_lease_left_ms: numbers.localLeaseMs, peer_lease_left_ms: numbers.peerLeaseMs, last_question_ms: numbers.askedMs, last_reply_took_ms: numbers.replyMs,
    last_peer_renewal_ms: numbers.peerMs, screen_ms: numbers.screenMs, last_picture_ms: numbers.receivedMs, last_paint_ms: numbers.paintedMs,
    display_gap_ms: numbers.displayGapMs, queued_kib: numbers.queuedKiB, copies_used: numbers.copiesUsed, hidden: numbers.hidden,
    picture_count: counts.pictures, tile_count: counts.tiles, paused_count: counts.paused, slow_count: counts.slow, covered_count: counts.covered, resync_count: counts.restarts, failed_picture_count: counts.failed,
  };
  return `ended, trigger=${trigger} origin=${trigger === 'remote_stop' ? 'relay' : 'viewer'} ${Object.entries(list).map(([name, value]) => `${name}=${said(value)}`).join(' ')}`;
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
    case 'remote_stop': return COMPUTER_SIDE;
    case 'frame_timeout':
    case 'picture_stale':
    case 'resync_timeout': return 'Screen updates timed out';
    default: return stopDescription(trigger);
  }
}

// What the signed end says about its reason, for a viewer that was only told to stop. The relay means by a progress that this page
// was not heard of any more through Milepost.
function signedEndDescription(reason: string): string {
  switch (reason) {
    case 'progress_timeout': return NOT_RENEWED;
    case 'lease_expired':
    case 'hard_expiry': return stopDescription(reason);
    case 'lane_dropped': return 'The connection to the computer was lost';
    default: return '';
  }
}
const COMPUTER_SIDE = "Support ended on the computer's side";
const NOT_RENEWED = 'Milepost could not renew this session';
const MISMATCH = 'This viewer does not fit this Frontera session';
const UPDATED_VIEWER = 'This computer needs an updated Frontera viewer. Refresh the page and try again';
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
  readonly console: boolean;
  readonly payload: string; // The page is for a session that follows the Windows screen.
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
  allowedMs = action === 'stop' ? STOP_REQUEST_TIMEOUT_MS : WORK_REQUEST_TIMEOUT_MS,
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
    params.set('payload', credentials.payload);
  }

  const keepalive = action === 'stop';
  const requestAbort = new AbortController();
  const abortRequest = (): void => requestAbort.abort();
  const timeout = setTimeout(abortRequest, allowedMs);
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
  payload: string,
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
    console: consoleSession, payload,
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

interface SizeButtons { readonly element: HTMLElement; readonly mark: (mode: ViewMode) => void; readonly enable: (enabled: boolean) => void }

// One of the three sizes is always pressed. The first two are only for sessions that follow the Windows screen.
function createSizeButtons(fill: HTMLButtonElement, choose: (mode: ViewMode) => void): SizeButtons {
  const element = document.createElement('div');
  element.id = 'ft-sizes';
  element.setAttribute('role', 'group');
  element.setAttribute('aria-label', 'Size of the picture');
  const make = (mode: ViewMode, label: string, title: string, button = document.createElement('button')): [ViewMode, HTMLButtonElement] => {
    button.type = 'button';
    button.id ||= `ft-${mode}`;
    button.disabled = true;
    button.textContent = label;
    button.title = title;
    button.addEventListener('click', () => choose(mode));
    return [mode, button];
  };
  fill.before(element);
  const buttons = new Map([
    make('fit', 'Fit', 'The whole screen, as large as the window allows'),
    make('actual', 'Actual size', 'One pixel of the computer is one pixel here. This is the sharpest.'),
    make('fill', 'Fill view', 'Stretched to the whole window', fill),
  ]);
  element.append(...buttons.values());
  return {
    element,
    mark: (mode) => { for (const [each, button] of buttons) button.setAttribute('aria-pressed', String(each === mode)); },
    enable: (enabled) => { for (const button of buttons.values()) button.disabled = !enabled; },
  };
}

// The exact release is an additional check, not evidence of silent gathering.
// The operator qualifies the profile offline. The person using it confirms
// this is that profile before the admitted attempt can gather anything.
async function pilotProfile(root: HTMLElement, signal: AbortSignal): Promise<DirectProfile | undefined> {
  const expected = root.dataset.directBrowser;
  const pin = root.dataset.directPair;
  if (!expected || !pin || !/^[a-f0-9]{64}$/.test(pin) || !window.isSecureContext || !window.RTCPeerConnection || signal.aborted) return;
  const ua = (navigator as Navigator & {userAgentData?: {platform:string,
    getHighEntropyValues(hints:string[]): Promise<{fullVersionList?: {brand:string;version:string}[]}>}}).userAgentData;
  if (ua?.platform !== 'Windows') return;
  const versions = await ua.getHighEntropyValues(['fullVersionList']);
  const brand = versions.fullVersionList?.find(x => x.brand === 'Microsoft Edge') ??
    versions.fullVersionList?.find(x => x.brand === 'Google Chrome');
  if (!brand || (brand.brand === 'Google Chrome' ? 'Chrome/' : 'Edge/') + brand.version !== expected || signal.aborted) return;
  const area = document.createElement('section');
  area.id = 'ft-pilot';
  const label = document.createElement('label');
  label.textContent = 'Using the approved pilot browser profile? Enter this PC\'s Tailscale IPv4 to share its UDP endpoint with the remote PC over the encrypted session. The browser may announce a local network name.';
  const address = document.createElement('input');
  address.autocomplete = 'off';
  address.spellcheck = false;
  address.maxLength = 15;
  address.inputMode = 'decimal';
  const yes = document.createElement('button'), no = document.createElement('button');
  yes.textContent = 'Allow direct this session';
  no.textContent = 'Use WebSockets';
  yes.type = no.type = 'button';
  yes.disabled = true;
  address.oninput = () => { yes.disabled = !routedIPv4(address.value); };
  label.append(address);
  area.append(label, no, yes);
  root.append(area);
  return new Promise(resolve => {
    const finish = (local?: string) => {
      clearTimeout(timer);
      signal.removeEventListener('abort', cancel);
      area.remove();
      address.value = '';
      if (!local || !routedIPv4(local) || signal.aborted) return resolve(undefined);
      const qualified = () => !signal.aborted && root.isConnected && root.dataset.directBrowser === expected && root.dataset.directPair === pin &&
        document.visibilityState === 'visible' && window.isSecureContext;
      resolve({qualified, routed:local, pairPin:pin, allows:(ip, own) => own ? ip === local : approvedPair(ip, local, pin)});
    };
    const cancel = () => finish();
    const timer = setTimeout(cancel, 25000);
    signal.addEventListener('abort', cancel, {once:true});
    no.onclick = cancel;
    yes.onclick = () => finish(address.value);
  });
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

  // Milepost sets this on the page only for a computer whose Agent agreed to it. Without it this is the older kind of session.
  const payloadMark = root.getAttribute('data-payload');
  const direct = payloadMark === DIRECT_PAYLOAD;
  const payload = direct ? DIRECT_PAYLOAD : PAYLOAD_CONSOLE;
  const consoleSession = direct || payloadMark === 'console';
  let route: 'WSS' | 'Direct' | null = null;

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

  const credentials = extractFormCredentials(form, stopBtn, consoleSession, payload);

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
  let transportEnded = false, cleanupOk = true;
  let finalStop: boolean | undefined;
  let observing: { mono: number; wall: number; timer: ReturnType<typeof setTimeout> } | undefined;
  let progressRefused = false; // Milepost answered, and did not allow it to go on.
  let firstTrigger: string | null = null; // Of the connection. Nothing that happens while it ends changes it.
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
    // Bound the entire observation, including a missing transport callback.
    // An HTTP retry can still revoke access, but cannot renew the verdict.
    if (observing && finalStop === undefined) {
      const wall = Date.now() - observing.wall, mono = performance.now() - observing.mono;
      if (wall < 0 || mono < 0 || wall >= 8000 || mono >= 8000) {
        finalStop = false;
        if (serverStopOutcome === 'pending') serverStopOutcome = 'no_evidence';
      }
    }
    const serverConfirmed = serverStopOutcome === 'stop_confirmed';
    const serverExplicitUnconfirmed = serverStopOutcome === 'stop_unconfirmed';
    const waiting = direct && tunnelWasStarted && serverConfirmed && !transportEnded && finalStop === undefined;
    if (direct && tunnelWasStarted && !waiting && !retryingStop && serverStopOutcome !== 'pending')
      finalStop ??= serverConfirmed && transportStopConfirmed && cleanupOk;
    if (finalStop !== undefined && observing) {
      clearTimeout(observing.timer);
      observing = undefined;
    }
    const confirmed = direct ? finalStop === true : serverConfirmed || (transportStopConfirmed && !serverExplicitUnconfirmed);
    const neverOpened = serverStopOutcome === 'stopped' && !tunnelWasStarted;
    const neverConnected = reason === 'unavailable' && !tunnelWasStarted;

    const why = neverConnected ? unavailable : reason === 'unavailable' ? NOT_RENEWED :
      reason === 'lifecycle' ? 'Viewer page suspended' : stopDetail || (reason === 'expired' ? 'Session expired' : '');
    const next = why === MISMATCH ? ' Go back to the computer and connect again.' : neverConnected && why !== UPDATED_VIEWER ? ` ${REFRESH}` : '';
    const lead = why && `${why}. `;

    let look: 'pending' | 'confirmed' | 'unconfirmed' | 'closed' = 'closed';
    let text: string;
    if (retryingStop) {
      look = 'pending';
      text = 'Trying Stop again…';
    } else if (serverStopOutcome === 'pending' || waiting) {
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
    if (look !== 'pending') {
      document.title = `${look === 'unconfirmed' ? 'Not confirmed' : 'Ended'} · ${pageTitle}`;
      backLink.textContent = backLabel;
    }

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

  // Only for a session that follows the Windows screen: a frame for the picture, its three sizes, what the computer's screen has, and a
  // cover for the time in which the line is silent.
  const stage = consoleSession ? createStage({
    canvas,
    onPlace: (mode) => {
      root.setAttribute('data-scale', mode);
      sizes?.mark(mode);
      consoleView?.redraw();
    },
    signal: workAbort.signal,
  }) : null;
  const sizes: SizeButtons | null = stage ? createSizeButtons(scaleBtn, stage.choose) : null;
  const quality = sizes ? document.createElement('select') : null;
  if (quality && sizes) {
    quality.id = 'ft-quality';
    quality.setAttribute('aria-label', 'Picture quality');
    quality.title = 'Picture quality on the desktop';
    quality.disabled = true;
    quality.append(new Option('Automatic', 'automatic'), new Option('Sharper text', 'text'), new Option('Faster', 'faster'));
    quality.addEventListener('change', () => {
      const mode = quality.value;
      if (mode === 'automatic' || mode === 'text' || mode === 'faster') consoleView?.quality(mode);
    }, { signal: workAbort.signal });
    sizes.element.before(quality);
  }
  const connection = stage ? connectionIndicator(workAbort.signal) : null;
  const moveUnavailable = 'Requires a connected desktop with control and Stop tab movement support';
  const steps: HTMLButtonElement[] = [];
  if (quality) {
    const group = document.createElement('div');
    group.id = 'ft-move-tab';
    group.setAttribute('role', 'group');
    group.setAttribute('aria-label', 'Stop tab position');
    group.append('Stop tab');
    for (const down of [false, true]) {
      const button = document.createElement('button');
      button.type = 'button';
      button.textContent = down ? '\u2193' : '\u2191';
      button.setAttribute('aria-label', 'Move Stop tab ' + (down ? 'down' : 'up'));
      button.title = moveUnavailable;
      button.setAttribute('aria-disabled', 'true');
      button.addEventListener('keydown', event => {
        if (event.repeat && (event.key === 'Enter' || event.key === ' ')) event.preventDefault();
      }, { signal: workAbort.signal });
      button.addEventListener('click', () => {
        if (button.getAttribute('aria-disabled') === 'false') consoleView?.moveTab(down);
      }, { signal: workAbort.signal });
      steps.push(button);
      group.append(button);
    }
    quality.before(group);
  }
  const coverText = document.createElement('p');
  const sizeNote = document.createElement('p');
  sizeNote.id = 'ft-size';
  if (stage) {
    const name = document.createElement('div');
    name.id = 'ft-name';
    deviceEl.replaceWith(name);
    name.append(deviceEl, sizeNote);
    if (connection) name.append(connection.indicator);
    const cover = document.createElement('div');
    cover.id = 'ft-cover';
    cover.setAttribute('aria-hidden', 'true'); // The status line says the same to a screen reader.
    coverText.textContent = SLOW;
    cover.append(coverText);
    stage.element.append(endNote, cover);
  }

  let smallerTimer: ReturnType<typeof setTimeout> | undefined;
  let pixels = { screen: '', less: '', why: '' };
  const saySize = (): void => {
    sizeNote.textContent = pixels.screen + pixels.less;
    sizeNote.title = pixels.why;
  };
  const showSize = (screen: PictureSize | null, picture: PictureSize | null): void => {
    stage?.show(screen);
    if (!screen) return;
    const smaller = picture !== null && picture.width < screen.width;
    pixels = {
      screen: `${screen.width} × ${screen.height}`,
      less: smaller ? `, now ${Math.max(1, Math.round(100 * picture.width / screen.width))} %` : '',
      why: smaller ? `The picture comes with ${picture.width} × ${picture.height} pixels at the moment, to keep up with the connection` : "The computer's screen",
    };
    if (smaller) smallerTimer ??= setTimeout(saySize, SMALLER_PICTURE_MS);
    else {
      clearTimeout(smallerTimer);
      smallerTimer = undefined;
    }
    if (!smaller) saySize();
    else if (!sizeNote.textContent) sizeNote.textContent = pixels.screen;
  };

  const markLive = (): void => {
    hasPaintedLiveFrame = true;
    root.setAttribute('data-live', '');
    backLink.textContent = 'Stop and go back'; // Leaving the page ends the session.
    if (sizes) sizes.enable(true);
    else scaleBtn.disabled = false;
    syncFullscreenButton();
  };

  if (consoleSession) {
    consoleView = createConsoleView({
      canvas, direct,
      onRoute: value => { route = value; },
      releaseFailed: () => tunnelSession?.releaseFailed?.(),
      live: () => !cleanedUp && tunnelSession?.getSnapshot().state === 'active',
      send: (message, at) => !cleanedUp && tunnelSession?.sendConsole?.(message, at) === true,
      fillsStage: () => true, // The canvas is always exactly as large as the picture on it.
      clearCanvas: clearCanvasPixels,
      onStatus: (text) => {
        if (!cleanedUp) setStatusText(route ? routeLabel(route) + ' \u00b7 ' + text : text);
      },
      onFirstPaint: markLive,
      onQuality: (choice) => {
        if (!quality || cleanedUp) return;
        quality.value = choice ?? 'automatic';
        quality.disabled = choice === null;
        quality.title = choice ? 'Picture quality on the desktop' : 'Requires a desktop with picture quality support';
      },
      onMovement: (enabled, reason = moveUnavailable) => {
        for (const step of steps) {
          const title = enabled ? step.getAttribute('aria-label')! : reason;
          if (step.getAttribute('aria-disabled') === String(!enabled) && step.title === title) continue;
          step.setAttribute('aria-disabled', String(!enabled));
          step.title = title;
        }
      },
      onHealth: look => connection?.picture(look),
      onLook: (look) => {
        if (look === 'live') return root.removeAttribute('data-line');
        coverText.textContent = look === 'paused' ? PAUSED : SLOW;
        root.setAttribute('data-line', look);
      },
      onSize: showSize,
      shownAt: () => stage?.placed() ?? null,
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

  // Another request may already own the broker exchange. Read the same
  // reservation until it resolves, without extending the local proof clock.
  const askStop = async (credentials: FormCredentials): Promise<ActionReply | null> => {
    const until = performance.now() + 8000;
    for (;;) {
      const reply = await sendActionRequest(credentials,'stop',undefined,undefined,Math.max(1,until-performance.now()));
      if (!direct || reply?.status !== 202 || reply.body.state !== 'stopping') return reply;
      if (performance.now() + 250 >= until) return null;
      await new Promise(resolve => setTimeout(resolve,250));
    }
  };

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

    void askStop(credentials).then((reply) => {
      serverStopOutcome = 'no_evidence';
      readStopReply(reply);
      renderTerminalStatus();
    });
  };

  const readStopReply = (reply: ActionReply | null): void => {
    if (direct && serverStopOutcome === 'stop_unconfirmed') return;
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
    void askStop(credentials).then((reply) => {
      retryingStop = false;
      readStopReply(reply);
      renderTerminalStatus();
    });
  };

  const cleanup = (reason: TerminalReason): void => {
    if (cleanedUp) {
      return;
    }

    // Stop the transport clock before any DOM work. Its cleanup callback
    // may re-enter here. The first caller alone owns the page teardown.
    if (direct) {
      cleanedUp = true;
      terminalReason = reason;
      if (tunnelWasStarted) {
        const check = () => {
          renderTerminalStatus();
          if (observing) observing.timer = setTimeout(check, 25);
        };
        observing = { mono: performance.now(), wall: Date.now(), timer: setTimeout(check, 8000) };
      }
      try { tunnelSession?.stop(); } catch { cleanupOk = false; }
      try { sendKeepaliveStopOnce(); } catch { cleanupOk = false; }
    }
    try {
      if (consoleView) consoleView.close();
      else inputBinding?.dispose();
    } catch { cleanupOk = false; }
    cleanedUp = true;
    terminalReason = reason;
    hasPaintedLiveFrame = false;

    inputAbort.abort();
    clearTimeout(preClaimTimer);
    workAbort.abort();

    try { clearCanvasPixels(canvas); } catch { cleanupOk = false; }
    root.removeAttribute('data-live');
    if (backLink.textContent !== backLabel) backLink.textContent = 'Go back while stopping';
    stopHadFocus = document.activeElement === stopBtn;
    if (sizes) sizes.enable(false);
    else scaleBtn.disabled = true;
    if (quality) quality.disabled = true;
    clearTimeout(smallerTimer);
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

    if (!direct && tunnelSession !== null) {
      const activeSession = tunnelSession;
      try {
        activeSession.stop();
      } catch {
        // Ignore transport stop errors.
      }
    }

    if (!direct) sendKeepaliveStopOnce();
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
      if (cleanedUp || !hasPaintedLiveFrame || consoleSession) {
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

  // One answer within the time, never two requests at once. When the silent line has broken a request of an open session, the same
  // question is asked again in what is left of that time. Whatever Milepost answers counts at once.
  const askProgress = async (): Promise<ActionReply | null> => {
    const ask = (allowedMs?: number): Promise<ActionReply | null> => sendActionRequest(credentials, 'progress', workAbort.signal, undefined, allowedMs);
    if (!consoleSession || !viewerClaimSent) return ask();
    const until = performance.now() + CONSOLE_PROGRESS_TIMEOUT_MS;
    for (;;) {
      const left = until - performance.now();
      const reply = left > 0 ? await ask(left) : null;
      if (reply || performance.now() + POLL_INTERVAL_MS >= until || !(await waitPollInterval())) return reply;
    }
  };

  const pollProgress = async (): Promise<'pending' | 'authorized' | null> => {
    if (!(await waitPollInterval()) || workAbort.signal.aborted) {
      return null;
    }
    const reply = await askProgress();
    if (!reply || !hasExactKeys(reply.body, ['state'])) {
      return null;
    }
    if (reply.status === 200 && reply.body.state === 'authorized') {
      return 'authorized';
    }
    if (!viewerClaimSent && reply.status === 202 && reply.body.state === 'pending') {
      return 'pending';
    }
    progressRefused = true;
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

  const handleTunnelCleanup = (trigger?: string, renewal?: RenewalObservation, numbers?: ConsoleNumbers): void | Promise<boolean> => {
    if (consoleView && numbers && firstTrigger === null) {
      // When this page has stopped the connection, it knows better why.
      firstTrigger = terminalReason === 'unavailable' ? progressRefused ? 'revoked' : 'progress_request_timeout' : trigger ?? 'unknown';
      console.info(`Frontera: ${endNumbers(firstTrigger, numbers, consoleView.counts)}`);
    }
    if (!cleanedUp) {
      stopDetail = (consoleView ? consoleStopDescription : stopDescription)(trigger);
      const timing = renewalNumbers(consoleView ? CONSOLE_LEASE_MS : 3_000, trigger, renewal);
      if (timing) console.info(`Frontera: ${timing}`);
      cleanup('remote_stop');
    }
    if (direct) return Promise.resolve().then(() => cleanupOk);
  };

  const handleTunnelEnd = (status: TunnelEndStatus): void => {
    transportEnded = true;
    transportStopConfirmed ||=
      status.confirmed === true && status.signedEnded === true && status.reason === 'stop_confirmed';
    if (consoleView && tunnelWasStarted) {
      const terminal = status.signedEnded && TERMINALS.has(status.reason) ? status.reason : 'unavailable';
      console.info(`Frontera: terminal=${terminal} confirmed=${status.signedEnded && status.confirmed}`);
      if (firstTrigger === 'remote_stop' && status.signedEnded) stopDetail = signedEndDescription(status.reason) || stopDetail;
    }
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

    const profile = direct ? await pilotProfile(root, workAbort.signal).catch(() => undefined) : undefined;
    if (cleanedUp || workAbort.signal.aborted) return;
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
      // The computer wants another kind of session than this viewer speaks.
      if (consoleSession && connectReply?.status === 409) unavailable = UPDATED_VIEWER;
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
    if (viewerReply.body.bootstrap.payload !== (consoleSession ? payload : undefined)) {
      unavailable = consoleSession ? UPDATED_VIEWER : MISMATCH;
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
          ...(consoleView ? { staffConsole: {
            onMessage: consoleView.receive,
            ...(direct ? { direct: consoleView.surface, profile } : {}),
            onRenewed: (at: number, delay: number) => {
              consoleView?.renewed(at);
              connection?.renewed(at, delay);
            },
          } } : { onFrame: handleTunnelFrame }),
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
