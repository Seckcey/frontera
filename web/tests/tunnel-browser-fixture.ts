import {
  prepareTunnel,
  type PreparedTunnel,
  type RemoteInput,
  type Role,
  type TunnelBootstrap,
  type TunnelEndStatus,
  type TunnelFrame,
  type TunnelSession,
  type TunnelState,
} from '../src/tunnel-client';
import { MAX_HOST_MEDIA_BYTES, MAX_LEASE_TTL_MS, parseUniqueJsonObject } from '../src/tunnel-records';

const SCREEN_WIDTH = 960;
const SCREEN_HEIGHT = 600;
const MIN_FRAME_INTERVAL_MS = 200; // 5 fps (strictly <= 6 fps)
const PROGRESS_INTERVAL_MS = 950; // ~1s viewer progress refresh
const JPEG_QUALITY = 0.72;
const MAX_SYNTHETIC_JPEG_BYTES = 180_000;
const MAX_GRANT_HISTORY = 24;
const MAX_CALLBACK_MILESTONES = 16;
const MAX_CHROME_TRACE_EVENTS = 32;
const FIXTURE_CSRF_HEADER = 'X-Frontera-Fixture';
const FIXTURE_CSRF_VALUE = '1';

export interface GrantObservation {
  readonly sequence: number;
  readonly ttlRemainingMs: number;
  readonly localLeaseSeq: number;
  readonly peerLeaseSeq: number;
}

export interface GrantConsumerSnapshot {
  readonly lastSequence: number;
  readonly acceptedCount: number;
  readonly rejectedCount: number;
  readonly active: boolean;
  readonly remainingMs: number;
  readonly history: readonly GrantObservation[];
}

export class StrictGrantConsumer {
  private lastSequence = 0;
  private deadlineMonoMs = 0;
  private terminated = false;
  private acceptedCount = 0;
  private rejectedCount = 0;
  private readonly history: GrantObservation[] = [];

  private checkExpired(nowMono: number): boolean {
    if (this.terminated) {
      return true;
    }
    if (this.lastSequence > 0 && nowMono >= this.deadlineMonoMs) {
      this.terminated = true;
      this.deadlineMonoMs = 0;
      return true;
    }
    return false;
  }

  accept(
    sequence: number,
    ttlRemainingMs: number,
    nowMono = performance.now(),
    localLeaseSeq = 0,
    peerLeaseSeq = 0,
  ): boolean {
    if (typeof nowMono !== 'number' || !Number.isFinite(nowMono) || this.checkExpired(nowMono)) {
      this.rejectedCount++;
      return false;
    }
    if (
      typeof sequence !== 'number' ||
      !Number.isSafeInteger(sequence) ||
      sequence < 1 ||
      sequence <= this.lastSequence ||
      typeof ttlRemainingMs !== 'number' ||
      !Number.isSafeInteger(ttlRemainingMs) ||
      ttlRemainingMs < 1 ||
      ttlRemainingMs > MAX_LEASE_TTL_MS
    ) {
      this.rejectedCount++;
      return false;
    }
    this.lastSequence = sequence;
    this.deadlineMonoMs = nowMono + ttlRemainingMs;
    this.acceptedCount++;
    if (this.history.length < MAX_GRANT_HISTORY) {
      this.history.push(
        Object.freeze({
          sequence,
          ttlRemainingMs,
          localLeaseSeq,
          peerLeaseSeq,
        }),
      );
    }
    return true;
  }

  isActive(nowMono = performance.now()): boolean {
    if (typeof nowMono !== 'number' || !Number.isFinite(nowMono)) {
      return false;
    }
    return !this.checkExpired(nowMono) && this.lastSequence > 0;
  }

  remainingMs(nowMono = performance.now()): number {
    if (!this.isActive(nowMono)) return 0;
    return Math.max(0, Math.floor(this.deadlineMonoMs - nowMono));
  }

  revoke(): void {
    this.terminated = true;
    this.deadlineMonoMs = 0;
  }

  snapshot(nowMono = performance.now()): GrantConsumerSnapshot {
    const active = this.isActive(nowMono);
    return Object.freeze({
      lastSequence: this.lastSequence,
      acceptedCount: this.acceptedCount,
      rejectedCount: this.rejectedCount,
      active,
      remainingMs: active ? Math.max(0, Math.floor(this.deadlineMonoMs - nowMono)) : 0,
      history: Object.freeze([...this.history]),
    });
  }
}

export interface SyntheticFixtureOptions {
  readonly role: Role;
  readonly failCleanup?: boolean;
  readonly stallDraw?: boolean;
  readonly suppressProgress?: boolean;
  readonly frameIntervalMs?: number;
  readonly traceChrome?: boolean;
}

export interface SyntheticFixtureToggles {
  failCleanup: boolean;
  stallDraw: boolean;
  suppressProgress: boolean;
}

export interface SyntheticFixtureCounters {
  activeCalls: number;
  grantCalls: number;
  cleanupCalls: number;
  cleanupFailures: number;
  endCalls: number;
  callbackOrderValid: boolean;
  callbacksAfterCleanup: number;
  drawsAfterCleanup: number;
  hostDraws: number;
  encodesStarted: number;
  encodesCompleted: number;
  framesSent: number;
  framesReceived: number;
  framesPainted: number;
  bitmapsCreated: number;
  bitmapsClosed: number;
  decodeFailures: number;
  oversizeDrops: number;
  inputAttempts: number;
  inputsSent: number;
  inputsRejected: number;
  inputsReceived: number;
  movesReceived: number;
  clicksReceived: number;
  progressOk: number;
  progressFailed: number;
}

interface PointerTraceEvent {
  readonly type: 'pointermove' | 'pointerdown' | 'pointerup' | 'pointercancel' | 'click';
  readonly atMs: number;
  readonly x: number;
  readonly y: number;
}

interface LifecycleTraceEvent {
  readonly type: 'start' | 'visibilitychange' | 'focus' | 'blur' | 'pagehide' | 'freeze';
  readonly atMs: number;
  readonly visibility: DocumentVisibilityState;
  readonly focused: boolean;
}

interface HostInputTracePoint {
  readonly atMs: number;
  readonly x: number;
  readonly y: number;
}

interface ChromeFixtureTrace {
  readonly lifecycle: readonly LifecycleTraceEvent[];
  readonly pointers: readonly PointerTraceEvent[];
  readonly latestMove: HostInputTracePoint | null;
  readonly lastButtonDown: HostInputTracePoint | null;
  readonly encodeInFlight: boolean;
}

export interface SyntheticFixtureReport {
  readonly ready: boolean;
  readonly error: string | null;
  readonly role: Role | null;
  readonly tunnelState: TunnelState | 'idle' | 'error';
  readonly manifestDigest: string | null;
  readonly firstFrameReady: boolean;
  readonly canSendFrame: boolean;
  readonly canSendInput: boolean;
  readonly localLeaseSeq: number;
  readonly peerLeaseSeq: number;
  readonly cleanedUp: boolean;
  readonly canvasCleared: boolean;
  readonly vp8Supported: boolean;
  readonly preFirstFrameInputBlocked: boolean;
  readonly callbackSequence: readonly string[];
  readonly grants: GrantConsumerSnapshot;
  readonly counters: Readonly<SyntheticFixtureCounters>;
  readonly toggles: Readonly<SyntheticFixtureToggles>;
  readonly end: TunnelEndStatus | null;
  readonly chromeTrace: ChromeFixtureTrace | null;
}

export interface SyntheticFixtureHandle {
  readonly getReport: () => SyntheticFixtureReport;
  readonly setToggles: (patch: Partial<SyntheticFixtureToggles>) => void;
  readonly stop: () => void;
  readonly attemptInput: (kind: 'move' | 'click', normX?: number, normY?: number) => boolean;
}

interface FixtureWindow extends Window {
  __FRONTERA_FIXTURE_OPTIONS__?: SyntheticFixtureOptions;
  __fronteraFixture?: SyntheticFixtureHandle;
}

interface WebCodecsSupportProbe {
  readonly VideoDecoder?: {
    readonly isConfigSupported?: (config: Record<string, unknown>) => Promise<{ readonly supported?: boolean }>;
  };
  readonly VideoEncoder?: {
    readonly isConfigSupported?: (config: Record<string, unknown>) => Promise<{ readonly supported?: boolean }>;
  };
}

function copyToArrayBuffer(bytes: Uint8Array): ArrayBuffer {
  const buffer = new ArrayBuffer(bytes.byteLength);
  new Uint8Array(buffer).set(bytes);
  return buffer;
}

function clampUnit(value: number): number {
  if (!Number.isFinite(value)) return 0.5;
  return Math.min(1, Math.max(0, value));
}

function appendTraceEvent<T>(events: T[], event: T): void {
  if (events.length === MAX_CHROME_TRACE_EVENTS) events.shift();
  events.push(event);
}

async function detectWebCodecsVp8Support(): Promise<boolean> {
  try {
    const codecs = globalThis as unknown as WebCodecsSupportProbe;
    if (
      typeof codecs.VideoDecoder?.isConfigSupported !== 'function' ||
      typeof codecs.VideoEncoder?.isConfigSupported !== 'function'
    ) {
      return false;
    }
    const [dec, enc] = await Promise.all([
      codecs.VideoDecoder.isConfigSupported({
        codec: 'vp8',
        codedWidth: SCREEN_WIDTH,
        codedHeight: SCREEN_HEIGHT,
      }),
      codecs.VideoEncoder.isConfigSupported({
        codec: 'vp8',
        width: SCREEN_WIDTH,
        height: SCREEN_HEIGHT,
        bitrate: 1_000_000,
        framerate: 5,
      }),
    ]);
    return dec?.supported === true && enc?.supported === true;
  } catch {
    return false;
  }
}

async function bootSyntheticFixture(): Promise<void> {
  const win = window as FixtureWindow;
  const rawOpts = win.__FRONTERA_FIXTURE_OPTIONS__;
  delete win.__FRONTERA_FIXTURE_OPTIONS__;

  const statusEl = document.getElementById('status');
  const screenEl = document.getElementById('screen');
  const canvas = screenEl instanceof HTMLCanvasElement ? screenEl : null;
  if (canvas) {
    canvas.width = SCREEN_WIDTH;
    canvas.height = SCREEN_HEIGHT;
  }
  const ctx = canvas ? canvas.getContext('2d') : null;
  ctx?.clearRect(0, 0, SCREEN_WIDTH, SCREEN_HEIGHT);

  const setStatus = (text: string): void => {
    if (statusEl) {
      statusEl.textContent = text;
    }
  };

  const role: Role | null =
    rawOpts && (rawOpts.role === 'viewer' || rawOpts.role === 'host') ? rawOpts.role : null;
  const traceChrome = rawOpts?.traceChrome === true;
  const lifecycleTrace: LifecycleTraceEvent[] = [];
  const pointerTrace: PointerTraceEvent[] = [];
  let latestMove: HostInputTracePoint | null = null;
  let lastButtonDown: HostInputTracePoint | null = null;

  if (traceChrome) {
    const recordLifecycle = (type: LifecycleTraceEvent['type']): void => {
      appendTraceEvent(lifecycleTrace, {
        type,
        atMs: Math.round(performance.now()),
        visibility: document.visibilityState,
        focused: document.hasFocus(),
      });
    };
    recordLifecycle('start');
    for (const type of ['visibilitychange', 'freeze'] as const) {
      document.addEventListener(type, () => recordLifecycle(type));
    }
    for (const type of ['focus', 'blur', 'pagehide'] as const) {
      window.addEventListener(type, () => recordLifecycle(type));
    }
    if (role === 'viewer' && canvas) {
      for (const type of ['pointermove', 'pointerdown', 'pointerup', 'pointercancel', 'click'] as const) {
        canvas.addEventListener(type, (event) => {
          if (!event.isTrusted) return;
          const rect = canvas.getBoundingClientRect();
          appendTraceEvent(pointerTrace, {
            type,
            atMs: Math.round(event.timeStamp),
            x: Math.round(event.clientX - rect.left),
            y: Math.round(event.clientY - rect.top),
          });
        });
      }
    }
  }

  const frameIntervalMs =
    typeof rawOpts?.frameIntervalMs === 'number' && Number.isFinite(rawOpts.frameIntervalMs)
      ? Math.max(MIN_FRAME_INTERVAL_MS, Math.floor(rawOpts.frameIntervalMs))
      : MIN_FRAME_INTERVAL_MS;

  const toggles: SyntheticFixtureToggles = {
    failCleanup: rawOpts?.failCleanup === true,
    stallDraw: rawOpts?.stallDraw === true,
    suppressProgress: rawOpts?.suppressProgress === true,
  };

  const counters: SyntheticFixtureCounters = {
    activeCalls: 0,
    grantCalls: 0,
    cleanupCalls: 0,
    cleanupFailures: 0,
    endCalls: 0,
    callbackOrderValid: true,
    callbacksAfterCleanup: 0,
    drawsAfterCleanup: 0,
    hostDraws: 0,
    encodesStarted: 0,
    encodesCompleted: 0,
    framesSent: 0,
    framesReceived: 0,
    framesPainted: 0,
    bitmapsCreated: 0,
    bitmapsClosed: 0,
    decodeFailures: 0,
    oversizeDrops: 0,
    inputAttempts: 0,
    inputsSent: 0,
    inputsRejected: 0,
    inputsReceived: 0,
    movesReceived: 0,
    clicksReceived: 0,
    progressOk: 0,
    progressFailed: 0,
  };

  const grantConsumer = new StrictGrantConsumer();
  const callbackSequence: string[] = [];
  const pushMilestone = (name: string): void => {
    if (callbackSequence.length < MAX_CALLBACK_MILESTONES) {
      callbackSequence.push(name);
    }
  };

  let bootReady = false;
  let bootError: string | null = null;
  let vp8Supported = false;
  let preFirstFrameInputBlocked = false;
  let preFirstFrameChecked = false;
  let cleanedUp = false;
  let canvasCleared = true;
  let cleanupEpoch = 0;
  let session: TunnelSession | null = null;
  let endResult: TunnelEndStatus | null = null;

  let hostFrameTimer: ReturnType<typeof setInterval> | null = null;
  let viewerProgressTimer: ReturnType<typeof setInterval> | null = null;
  let progressInFlight = false;
  let encodeInFlight = false;
  let lastEncodeMonoMs = -frameIntervalMs;

  let hostTick = 0;
  let cursorX = Math.floor(SCREEN_WIDTH / 2);
  let cursorY = Math.floor(SCREEN_HEIGHT / 3);

  const uiAbort = new AbortController();

  const clearTimers = (): void => {
    if (hostFrameTimer !== null) {
      clearInterval(hostFrameTimer);
      hostFrameTimer = null;
    }
    if (viewerProgressTimer !== null) {
      clearInterval(viewerProgressTimer);
      viewerProgressTimer = null;
    }
  };

  const clearPictureSynchronously = (): void => {
    if (ctx) {
      ctx.clearRect(0, 0, SCREEN_WIDTH, SCREEN_HEIGHT);
    }
    canvasCleared = true;
  };

  const verifyInputDisabledBeforeFirstFrame = (): void => {
    if (role !== 'viewer' || !session || counters.framesPainted > 0) return;
    const snap = session.getSnapshot();
    const sent = session.sendInput({ type: 'move', x: 16_384, y: 16_384 });
    const blockedNow = !snap.firstFrameReady && !snap.canSendInput && !sent;
    if (!preFirstFrameChecked) {
      preFirstFrameChecked = true;
      preFirstFrameInputBlocked = blockedNow;
    } else if (!blockedNow) {
      preFirstFrameInputBlocked = false;
    }
  };

  const sendSyntheticInput = (kind: 'move' | 'click', normX = 0.5, normY = 1 / 3): boolean => {
    counters.inputAttempts++;
    if (role !== 'viewer' || !session) {
      counters.inputsRejected++;
      return false;
    }
    const x = Math.round(clampUnit(normX) * 65_535);
    const y = Math.round(clampUnit(normY) * 65_535);
    const moved = session.sendInput({ type: 'move', x, y });
    if (!moved) {
      counters.inputsRejected++;
      return false;
    }
    counters.inputsSent++;
    if (kind === 'click') {
      const downOk = session.sendInput({ type: 'button', button: 0, down: true });
      const upOk = downOk && session.sendInput({ type: 'button', button: 0, down: false });
      if (!downOk || !upOk) {
        counters.inputsRejected++;
        return false;
      }
      counters.inputsSent += 2;
    }
    return true;
  };

  const drawHostSyntheticScene = (): boolean => {
    if (cleanedUp || toggles.stallDraw || !ctx) {
      if (cleanedUp) counters.drawsAfterCleanup++;
      return false;
    }
    hostTick++;
    if (counters.clicksReceived > 0) {
      ctx.fillStyle = 'rgb(212, 36, 28)';
    } else if (counters.inputsReceived > 0) {
      ctx.fillStyle = 'rgb(20, 176, 68)';
    } else {
      ctx.fillStyle = 'rgb(18, 52, 196)';
    }
    ctx.fillRect(0, 0, SCREEN_WIDTH, SCREEN_HEIGHT);

    // Motion bar in the lower band so every frame visibly animates without covering upper sample coordinates.
    const barX = (hostTick * 48) % (SCREEN_WIDTH - 96);
    ctx.fillStyle = 'rgb(236, 248, 255)';
    ctx.fillRect(barX, 440, 96, 110);

    if (counters.inputsReceived > 0) {
      ctx.fillStyle = 'rgb(250, 232, 24)';
      ctx.fillRect(Math.max(0, cursorX - 70), Math.max(0, cursorY - 70), 140, 140);
    }

    canvasCleared = false;
    counters.hostDraws++;
    return true;
  };

  const maybePumpHostFrame = (): void => {
    if (
      role !== 'host' ||
      cleanedUp ||
      toggles.stallDraw ||
      encodeInFlight ||
      !canvas ||
      !session ||
      !grantConsumer.isActive()
    ) {
      return;
    }
    const nowMono = performance.now();
    if (nowMono - lastEncodeMonoMs < frameIntervalMs - 5) {
      return;
    }
    if (!session.getSnapshot().canSendFrame) {
      return;
    }
    const myEpoch = cleanupEpoch;
    if (!drawHostSyntheticScene()) {
      return;
    }
    encodeInFlight = true;
    counters.encodesStarted++;
    lastEncodeMonoMs = nowMono;

    try {
      canvas.toBlob(
        (blob) => {
          counters.encodesCompleted++;
          void (async (): Promise<void> => {
            try {
              if (
                !blob ||
                cleanedUp ||
                toggles.stallDraw ||
                myEpoch !== cleanupEpoch ||
                !session
              ) {
                return;
              }
              if (blob.size <= 0 || blob.size > MAX_SYNTHETIC_JPEG_BYTES) {
                counters.oversizeDrops++;
                return;
              }
              const bytes = new Uint8Array(await blob.arrayBuffer());
              if (
                cleanedUp ||
                toggles.stallDraw ||
                myEpoch !== cleanupEpoch ||
                !session ||
                bytes.byteLength === 0 ||
                bytes.byteLength > MAX_SYNTHETIC_JPEG_BYTES ||
                !grantConsumer.isActive() ||
                !session.getSnapshot().canSendFrame
              ) {
                return;
              }
              if (session.sendFrame(bytes)) {
                counters.framesSent++;
              }
            } finally {
              encodeInFlight = false;
            }
          })();
        },
        'image/jpeg',
        JPEG_QUALITY,
      );
    } catch {
      encodeInFlight = false;
    }
  };

  const postViewerProgressOnce = async (): Promise<void> => {
    if (
      role !== 'viewer' ||
      cleanedUp ||
      toggles.suppressProgress ||
      progressInFlight ||
      !session
    ) {
      return;
    }
    const curState = session.state;
    if (curState !== 'joining' && curState !== 'active') {
      return;
    }
    progressInFlight = true;
    try {
      const resp = await fetch('/progress', {
        method: 'POST',
        credentials: 'same-origin',
        cache: 'no-store',
        headers: {
          'Content-Type': 'application/json',
          [FIXTURE_CSRF_HEADER]: FIXTURE_CSRF_VALUE,
        },
        body: '{}',
      });
      if (resp.ok) {
        counters.progressOk++;
      } else {
        counters.progressFailed++;
      }
    } catch {
      counters.progressFailed++;
    } finally {
      progressInFlight = false;
    }
  };

  const bindSyntheticViewerCanvasUi = (): void => {
    if (role !== 'viewer' || !canvas) return;
    const coordsFromEvent = (ev: MouseEvent | PointerEvent): { readonly nx: number; readonly ny: number } | null => {
      const rect = canvas.getBoundingClientRect();
      if (rect.width <= 0 || rect.height <= 0) return null;
      const nx = (ev.clientX - rect.left) / rect.width;
      const ny = (ev.clientY - rect.top) / rect.height;
      if (nx < 0 || nx > 1 || ny < 0 || ny > 1) return null;
      return { nx, ny };
    };
    canvas.addEventListener(
      'pointermove',
      (ev: PointerEvent) => {
        const pt = coordsFromEvent(ev);
        if (pt) {
          sendSyntheticInput('move', pt.nx, pt.ny);
        }
      },
      { signal: uiAbort.signal },
    );
    canvas.addEventListener(
      'click',
      (ev: MouseEvent) => {
        const pt = coordsFromEvent(ev);
        if (pt) {
          sendSyntheticInput('click', pt.nx, pt.ny);
        }
      },
      { signal: uiAbort.signal },
    );
  };

  const handleViewerFrame = async (frame: TunnelFrame): Promise<boolean> => {
    if (cleanedUp || counters.endCalls > 0) {
      counters.callbacksAfterCleanup++;
      counters.callbackOrderValid = false;
      return false;
    }
    if (counters.activeCalls !== 1 || counters.grantCalls < 1) {
      counters.callbackOrderValid = false;
    }
    if (counters.framesReceived === 0) {
      pushMilestone('frame');
    }
    counters.framesReceived++;
    verifyInputDisabledBeforeFirstFrame();

    if (toggles.stallDraw) {
      return false;
    }

    const myEpoch = cleanupEpoch;
    if (
      typeof createImageBitmap !== 'function' ||
      !ctx ||
      !grantConsumer.isActive() ||
      !frame.canPaint() ||
      frame.jpeg.byteLength < 4 ||
      frame.jpeg.byteLength > MAX_HOST_MEDIA_BYTES ||
      frame.jpeg[0] !== 0xff ||
      frame.jpeg[1] !== 0xd8
    ) {
      return false;
    }

    let bitmap: ImageBitmap | null = null;
    try {
      const blob = new Blob([copyToArrayBuffer(frame.jpeg)], { type: 'image/jpeg' });
      bitmap = await createImageBitmap(blob);
      counters.bitmapsCreated++;
      const decoded = bitmap;
      if (
        cleanedUp ||
        toggles.stallDraw ||
        myEpoch !== cleanupEpoch ||
        decoded.width !== SCREEN_WIDTH ||
        decoded.height !== SCREEN_HEIGHT ||
        !grantConsumer.isActive() ||
        !frame.canPaint()
      ) {
        return false;
      }
      verifyInputDisabledBeforeFirstFrame();
      return frame.present(() => {
        if (cleanedUp || myEpoch !== cleanupEpoch || toggles.stallDraw || !ctx) {
          if (cleanedUp) counters.drawsAfterCleanup++;
          return false;
        }
        ctx.clearRect(0, 0, SCREEN_WIDTH, SCREEN_HEIGHT);
        ctx.drawImage(decoded, 0, 0, SCREEN_WIDTH, SCREEN_HEIGHT);
        canvasCleared = false;
        if (counters.framesPainted === 0) {
          pushMilestone('paint');
        }
        counters.framesPainted++;
        return true;
      });
    } catch {
      counters.decodeFailures++;
      return false;
    } finally {
      if (bitmap !== null) {
        try {
          bitmap.close();
          counters.bitmapsClosed++;
        } catch {
          // Ignore close failures on teardown.
        }
      }
    }
  };

  const handle: SyntheticFixtureHandle = Object.freeze({
    getReport: (): SyntheticFixtureReport => {
      const snap = session?.getSnapshot() ?? null;
      return Object.freeze({
        ready: bootReady,
        error: bootError,
        role,
        tunnelState: snap ? snap.state : bootError ? 'error' : 'idle',
        manifestDigest: snap?.manifestDigest ?? null,
        firstFrameReady: snap?.firstFrameReady ?? false,
        canSendFrame: snap?.canSendFrame ?? false,
        canSendInput: snap?.canSendInput ?? false,
        localLeaseSeq: snap?.localLeaseSeq ?? 0,
        peerLeaseSeq: snap?.peerLeaseSeq ?? 0,
        cleanedUp,
        canvasCleared,
        vp8Supported,
        preFirstFrameInputBlocked,
        callbackSequence: Object.freeze([...callbackSequence]),
        grants: grantConsumer.snapshot(),
        counters: Object.freeze({ ...counters }),
        toggles: Object.freeze({ ...toggles }),
        end: endResult ?? snap?.end ?? null,
        chromeTrace: traceChrome ? {
          lifecycle: [...lifecycleTrace],
          pointers: [...pointerTrace],
          latestMove,
          lastButtonDown,
          encodeInFlight,
        } : null,
      });
    },
    setToggles: (patch: Partial<SyntheticFixtureToggles>): void => {
      if (typeof patch.failCleanup === 'boolean') {
        toggles.failCleanup = patch.failCleanup;
      }
      if (typeof patch.stallDraw === 'boolean') {
        toggles.stallDraw = patch.stallDraw;
      }
      if (typeof patch.suppressProgress === 'boolean') {
        toggles.suppressProgress = patch.suppressProgress;
      }
    },
    stop: (): void => {
      if (viewerProgressTimer !== null) {
        clearInterval(viewerProgressTimer);
        viewerProgressTimer = null;
      }
      session?.stop();
    },
    attemptInput: (kind: 'move' | 'click', normX?: number, normY?: number): boolean =>
      sendSyntheticInput(kind, normX, normY),
  });

  win.__fronteraFixture = handle;

  vp8Supported = await detectWebCodecsVp8Support();

  if (!role || !canvas || !ctx) {
    bootError = 'invalid_fixture_options';
    bootReady = true;
    setStatus('error:invalid_fixture_options');
    return;
  }

  let prepared: PreparedTunnel | null = null;
  try {
    prepared = await prepareTunnel(role);
    const regResp = await fetch('/register', {
      method: 'POST',
      credentials: 'same-origin',
      cache: 'no-store',
      headers: {
        'Content-Type': 'application/json',
        [FIXTURE_CSRF_HEADER]: FIXTURE_CSRF_VALUE,
      },
      body: JSON.stringify({ kx: prepared.kx, sign: prepared.sign }),
    });
    if (!regResp.ok) {
      prepared.dispose();
      bootError = `register_http_${regResp.status}`;
      bootReady = true;
      setStatus(`error:${bootError}`);
      return;
    }

    const rawBootstrap = await regResp.text();
    const parsedBootstrap = parseUniqueJsonObject(rawBootstrap, 4_096);
    if (!parsedBootstrap) {
      prepared.dispose();
      bootError = 'register_invalid_json';
      bootReady = true;
      setStatus('error:register_invalid_json');
      return;
    }

    session = prepared.start(parsedBootstrap as unknown as TunnelBootstrap, {
      onActive: (): void => {
        if (cleanedUp || counters.activeCalls !== 0 || counters.grantCalls !== 0 || counters.endCalls !== 0) {
          counters.callbackOrderValid = false;
        }
        counters.activeCalls++;
        pushMilestone('active');
        setStatus('active');
        verifyInputDisabledBeforeFirstFrame();
      },
      onGrant: (sequence: number, ttlRemainingMs: number): void => {
        if (cleanedUp || counters.endCalls > 0) {
          counters.callbacksAfterCleanup++;
          counters.callbackOrderValid = false;
          return;
        }
        if (counters.activeCalls !== 1) {
          counters.callbackOrderValid = false;
        }
        if (counters.grantCalls === 0) {
          pushMilestone('grant');
        }
        counters.grantCalls++;
        const snap = session?.getSnapshot();
        const accepted = grantConsumer.accept(
          sequence,
          ttlRemainingMs,
          performance.now(),
          snap?.localLeaseSeq ?? 0,
          snap?.peerLeaseSeq ?? 0,
        );
        if (!accepted) {
          counters.callbackOrderValid = false;
          throw new Error('Rejected non-monotonic or non-positive grant');
        }
        if (role === 'host') {
          maybePumpHostFrame();
        }
      },
      onFrame: role === 'viewer' ? handleViewerFrame : undefined,
      onInput:
        role === 'host'
          ? (input: RemoteInput): void => {
              if (cleanedUp || counters.endCalls > 0) {
                counters.callbacksAfterCleanup++;
                counters.callbackOrderValid = false;
                return;
              }
              if (counters.activeCalls !== 1 || counters.grantCalls < 1 || !grantConsumer.isActive()) {
                counters.callbackOrderValid = false;
                return;
              }
              if (counters.inputsReceived === 0) {
                pushMilestone('input');
              }
              counters.inputsReceived++;
              if (input.type === 'move') {
                counters.movesReceived++;
                if (traceChrome) {
                  latestMove = { x: input.x, y: input.y, atMs: Math.round(performance.now()) };
                }
                cursorX = Math.round((input.x / 65_535) * (SCREEN_WIDTH - 1));
                cursorY = Math.round((input.y / 65_535) * (SCREEN_HEIGHT - 1));
              } else if (input.type === 'button') {
                if (input.down) {
                  counters.clicksReceived++;
                  if (traceChrome && latestMove) {
                    lastButtonDown = { ...latestMove, atMs: Math.round(performance.now()) };
                  }
                }
              }
            }
          : undefined,
      onCleanup: (): boolean => {
        if (counters.endCalls !== 0 || counters.cleanupCalls !== 0) {
          counters.callbackOrderValid = false;
        }
        counters.cleanupCalls++;
        cleanupEpoch++;
        cleanedUp = true;
        pushMilestone('cleanup');
        uiAbort.abort();
        clearTimers();
        grantConsumer.revoke();
        clearPictureSynchronously();
        setStatus('cleaned');
        const ok = !toggles.failCleanup;
        if (!ok) {
          counters.cleanupFailures++;
        }
        return ok;
      },
      onEnd: (status: TunnelEndStatus): void => {
        if (counters.cleanupCalls !== 1 || counters.endCalls !== 0) {
          counters.callbackOrderValid = false;
        }
        counters.endCalls++;
        endResult = status;
        pushMilestone('end');
        setStatus(`${status.state}:${status.reason}`);
      },
    });

    bindSyntheticViewerCanvasUi();

    if (role === 'viewer') {
      viewerProgressTimer = setInterval(() => {
        void postViewerProgressOnce();
      }, PROGRESS_INTERVAL_MS);
    } else {
      hostFrameTimer = setInterval(() => {
        maybePumpHostFrame();
      }, frameIntervalMs);
    }

    bootReady = true;
    setStatus('joining');
  } catch {
    prepared?.dispose();
    clearTimers();
    clearPictureSynchronously();
    bootError = 'bootstrap_start_failed';
    bootReady = true;
    setStatus('error:bootstrap_start_failed');
  }
}

if (typeof window !== 'undefined' && typeof document !== 'undefined') {
  void bootSyntheticFixture();
}
