import { prepareTunnel, type PreparedTunnel } from './tunnel-client';
import { encodeHostFrame } from './staff-tunnel-host-production-encoder';
import { HOST_ORIGIN, HOST_PAGE, HOST_PAGE_PATH, validNonce } from './staff-tunnel-host-core-protocol';
import { StaffTunnelHost, type HostTime } from './staff-tunnel-host-machine';
import {
  createProductionHostPolicy,
  productionPinsEqual,
  readDocumentProductionHostPins,
  type MetaDocumentLike,
} from './staff-tunnel-host-production-policy';

export interface NativeMessage {
  readonly source: unknown;
  readonly origin?: unknown;
  readonly data: unknown;
}

export interface NativePixels {
  readonly source: unknown;
  readonly origin?: unknown;
  readonly additionalData: unknown;
  getBuffer(): ArrayBuffer;
}

export interface WebViewBridge {
  addEventListener(type: 'message', listener: (event: NativeMessage) => void): void;
  addEventListener(type: 'sharedbufferreceived', listener: (event: NativePixels) => void): void;
  postMessage(value: string): void;
  releaseBuffer(buffer: ArrayBuffer): void;
}

export interface HostLocationLike {
  readonly href: string;
  readonly origin: string;
  readonly protocol: string;
  readonly pathname: string;
  readonly search: string;
  readonly hash: string;
}

export interface HostDocumentLike extends MetaDocumentLike {
  readonly URL?: string;
}

export interface HostWindowLike {
  readonly isSecureContext: boolean;
  readonly top: unknown;
  readonly parent?: unknown;
  readonly origin?: string;
  readonly location: HostLocationLike;
  readonly chrome?: { readonly webview?: WebViewBridge };
}

export interface ProductionHostEnvironment {
  readonly window: HostWindowLike;
  readonly document: HostDocumentLike;
  readonly prepare: () => Promise<PreparedTunnel>;
  readonly encode: (
    pixels: Uint8ClampedArray<ArrayBuffer>,
    width: number,
    height: number,
    current: () => boolean,
    budgetBytes?: number,
  ) => Promise<Uint8Array | null>;
  readonly clock: () => HostTime;
  readonly setTimer: (callback: () => void, delayMs: number) => number;
  readonly clearTimer: (timer: number) => void;
  readonly createNonce: () => string;
}

function isValidBridge(bridge: unknown): bridge is WebViewBridge {
  if (typeof bridge !== 'object' || bridge === null) return false;
  const candidate = bridge as Partial<WebViewBridge>;
  return (
    typeof candidate.addEventListener === 'function' &&
    typeof candidate.postMessage === 'function' &&
    typeof candidate.releaseBuffer === 'function'
  );
}

function currentBridge(win: HostWindowLike): WebViewBridge | undefined {
  try {
    const bridge = win.chrome?.webview;
    return isValidBridge(bridge) ? bridge : undefined;
  } catch {
    return undefined;
  }
}

export function isTrustedHostPage(win: HostWindowLike, doc: HostDocumentLike): boolean {
  try {
    if (win.isSecureContext !== true || win.top !== win) return false;
    if (win.parent !== undefined && win.parent !== win) return false;
    if (win.origin !== undefined && win.origin !== HOST_ORIGIN) return false;
    const loc = win.location;
    if (
      !loc ||
      loc.protocol !== 'https:' ||
      loc.origin !== HOST_ORIGIN ||
      loc.pathname !== HOST_PAGE_PATH ||
      loc.search !== '' ||
      loc.hash !== '' ||
      loc.href !== HOST_PAGE
    ) {
      return false;
    }
    if (doc.URL !== undefined && doc.URL !== HOST_PAGE) return false;
    return true;
  } catch {
    return false;
  }
}

export function isTrustedBridgeEvent(
  event: { readonly source: unknown; readonly origin?: unknown } | null | undefined,
  bridge: WebViewBridge,
): boolean {
  if (!event || event.source !== bridge) return false;
  if (event.origin === undefined || event.origin === '') return true;
  return event.origin === HOST_ORIGIN;
}

export function bootProductionStaffTunnelHost(env: ProductionHostEnvironment): StaffTunnelHost | null {
  if (!isTrustedHostPage(env.window, env.document)) return null;
  const bootedPins = readDocumentProductionHostPins(env.document);
  if (!bootedPins) return null;
  const bridge = currentBridge(env.window);
  if (!bridge) return null;
  const policy = createProductionHostPolicy(bootedPins);
  if (!policy.validPins()) return null;

  const isStillTrusted = (): boolean => {
    if (!isTrustedHostPage(env.window, env.document)) return false;
    if (currentBridge(env.window) !== bridge) return false;
    const livePins = readDocumentProductionHostPins(env.document);
    return livePins !== null && productionPinsEqual(livePins, bootedPins);
  };

  const host = new StaffTunnelHost({
    productionProof: true,
    policy,
    trusted: isStillTrusted,
    post: (message) => bridge.postMessage(message),
    release: (buffer) => bridge.releaseBuffer(buffer),
    prepare: env.prepare,
    encode: env.encode,
    clock: env.clock,
    setTimer: env.setTimer,
    clearTimer: env.clearTimer,
    createNonce: env.createNonce,
  });

  bridge.addEventListener('message', (event) => {
    if (isTrustedBridgeEvent(event, bridge)) {
      host.receive(event.data);
    }
  });
  bridge.addEventListener('sharedbufferreceived', (event) => {
    if (isTrustedBridgeEvent(event, bridge)) {
      host.receivePixels(event.additionalData, () => event.getBuffer(), true);
    }
  });

  host.announce();
  return host;
}

function randomBrowserNonce(): string {
  const bytes = new Uint8Array(16);
  for (let attempt = 0; attempt < 4; attempt++) {
    window.crypto.getRandomValues(bytes);
    const hex = Array.from(bytes, (byte) => byte.toString(16).padStart(2, '0')).join('');
    if (validNonce(hex)) return hex;
  }
  return '';
}

export function createBrowserProductionHostEnvironment(): ProductionHostEnvironment {
  return {
    window: window as Window & { readonly chrome?: { readonly webview?: WebViewBridge } },
    document,
    prepare: () => prepareTunnel('host'),
    encode: encodeHostFrame,
    clock: () => ({ mono: performance.now(), wall: Date.now() }),
    setTimer: (callback, delayMs) => window.setTimeout(callback, delayMs),
    clearTimer: (timer) => window.clearTimeout(timer),
    createNonce: randomBrowserNonce,
  };
}
