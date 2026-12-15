import { prepareTunnel } from '../src/tunnel-client';
import { encodeSyntheticHostFrame } from '../src/staff-tunnel-host-encoder';
import { DRAIN_TIMEOUT_MS, HOST_PAGE, HOST_SOCKET_META, parsePixels, validNonce, validSocketTarget } from '../src/staff-tunnel-host-protocol';
import { SyntheticStaffTunnelHost } from '../src/staff-tunnel-host-state';

interface NativePixels {
  readonly source: unknown;
  readonly additionalData: unknown;
  getBuffer(): ArrayBuffer;
}

interface WebViewBridge {
  addEventListener(type: 'message', listener: (event: { source: unknown; data: unknown }) => void): void;
  addEventListener(type: 'sharedbufferreceived', listener: (event: NativePixels) => void): void;
  postMessage(value: string): void;
  releaseBuffer(buffer: ArrayBuffer): void;
}

function currentBridge(): WebViewBridge | undefined {
  return (window as Window & { chrome?: { webview?: WebViewBridge } }).chrome?.webview;
}

function trustedPage(): boolean {
  return window.isSecureContext === true && window.top === window && window.location.href === HOST_PAGE;
}

function randomNonce(): string {
  const bytes = window.crypto.getRandomValues(new Uint8Array(16));
  return Array.from(bytes, (byte) => byte.toString(16).padStart(2, '0')).join('');
}

interface Fault {
  readonly run: string;
  readonly nonce: string;
  readonly mode: 'encode' | 'release';
  frame?: number;
  late?: () => void;
  drain?: { nonce: string; untilMono: number; untilWall: number };
  acknowledged?: boolean;
  invalid?: boolean;
}

function bootFaultHost(): void {
  if (!trustedPage()) return;
  const pins = document.querySelectorAll<HTMLMetaElement>(`meta[name="${HOST_SOCKET_META}"]`);
  const socketPin = pins.length === 1 ? pins[0]?.content : undefined;
  const bridge = currentBridge();
  if (!socketPin || !validSocketTarget(socketPin) || !bridge || typeof bridge.addEventListener !== 'function' ||
      typeof bridge.postMessage !== 'function' || typeof bridge.releaseBuffer !== 'function') return;

  let fault: Fault | undefined;
  let run: string | undefined;
  let sends = 0;
  let released: { run: string; frame: number } | undefined;
  const trusted = () => trustedPage() && currentBridge() === bridge;

  const report = (kind: 'HELD' | 'SETTLED', active: Fault, frame: number): void => {
    if (trusted()) bridge.postMessage(`F3 ${kind} ${active.run} ${active.nonce} ${active.mode} ${frame}`);
  };

  const host = new SyntheticStaffTunnelHost({
    socketPin,
    trusted,
    post: (message) => {
      bridge.postMessage(message);
      const [, kind, scope, value] = message.split(' ');
      if (kind === 'RELEASED' && scope) released = { run: scope, frame: Number(value) };
      const active = fault;
      if (kind === 'DRAIN' && active && active.run === scope && active.late && !active.drain && validNonce(value)) {
        active.drain = { nonce: value, untilMono: performance.now() + DRAIN_TIMEOUT_MS, untilWall: Date.now() + DRAIN_TIMEOUT_MS };
        window.setTimeout(active.late, DRAIN_TIMEOUT_MS + 100);
      }
    },
    release: (buffer) => bridge.releaseBuffer(buffer),
    prepare: async () => {
      const prepared = await prepareTunnel('host');
      return {
        ...prepared,
        start: (bootstrap, callbacks) => {
          const session = prepared.start(bootstrap, callbacks);
          return {
            ...session,
            get state() { return session.state; },
            sendFrame: (jpeg) => { ++sends; return session.sendFrame(jpeg); },
          };
        },
      };
    },
    encode: async (pixels, width, height, current) => {
      const active = fault;
      const frame = active?.mode === 'encode' && !active.frame && released?.run === active.run ? released.frame : undefined;
      const jpeg = await encodeSyntheticHostFrame(pixels, width, height, current);
      if (!active || frame === undefined || !jpeg?.byteLength || !current()) return jpeg;
      const before = sends;
      active.frame = frame;
      return new Promise((resolve) => {
        active.late = () => {
          const expired = !current();
          resolve(jpeg);
          // The host continuation observes authorization and wipes both arrays before this task runs.
          window.setTimeout(() => {
            if (expired && active.acknowledged && !active.invalid && sends === before &&
                pixels.every((byte) => byte === 0) && jpeg.every((byte) => byte === 0)) {
              report('SETTLED', active, frame);
            }
          }, 0);
        };
        report('HELD', active, frame);
      });
    },
    clock: () => ({ mono: performance.now(), wall: Date.now() }),
    setTimer: (callback, delayMs) => window.setTimeout(callback, delayMs),
    clearTimer: (timer) => window.clearTimeout(timer),
    createNonce: randomNonce,
  });
  bridge.addEventListener('message', (event) => {
    if (!trusted() || event.source !== bridge || typeof event.data !== 'string') return;
    const tokens = event.data.split(' ');
    const [tag, kind, scope, nonce, mode] = tokens;
    if (tag === 'F3') {
      if (kind === 'ARM' && tokens.length === 5 && !fault && scope === run && validNonce(scope) &&
          validNonce(nonce) && nonce !== scope && (mode === 'encode' || mode === 'release')) fault = { run: scope, nonce, mode };
      return;
    }
    if (tag === 'H2' && kind === 'PREPARE' && validNonce(scope) && !run) run = scope;
    const active = fault;
    if (tag === 'H2' && kind === 'DRAINED' && active && scope === active.run) {
      const drain = active.drain;
      if (active.mode !== 'encode' || active.acknowledged || !drain || tokens.length !== 4 || drain.nonce !== nonce ||
          performance.now() >= drain.untilMono || Date.now() >= drain.untilWall) active.invalid = true;
      else active.acknowledged = true;
    }
    host.receive(event.data);
  });
  bridge.addEventListener('sharedbufferreceived', (event) => {
    if (!trusted() || event.source !== bridge) return;
    const active = fault;
    const pixels = active?.mode === 'release' && !active.frame ? parsePixels(event.additionalData) : null;
    if (!active || !pixels || pixels.run !== active.run) {
      host.receivePixels(event.additionalData, () => event.getBuffer(), true);
      return;
    }
    const metadata = event.additionalData;
    const buffer = event.getBuffer();
    const before = sends;
    active.frame = pixels.frame;
    active.late = () => {
      host.receivePixels(metadata, () => buffer, true);
      if (!active.invalid && released?.run === active.run && released.frame === pixels.frame && sends === before) {
        report('SETTLED', active, pixels.frame);
      }
    };
    report('HELD', active, pixels.frame);
  });
  host.announce();
}

bootFaultHost();
