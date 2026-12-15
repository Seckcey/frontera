import { prepareTunnel } from './tunnel-client';
import { encodeSyntheticHostFrame } from './staff-tunnel-host-encoder';
import { HOST_PAGE, HOST_SOCKET_META, validSocketTarget } from './staff-tunnel-host-protocol';
import { SyntheticStaffTunnelHost } from './staff-tunnel-host-state';

interface NativeMessage {
  readonly source: unknown;
  readonly data: unknown;
}

interface NativePixels {
  readonly source: unknown;
  readonly additionalData: unknown;
  getBuffer(): ArrayBuffer;
}

interface WebViewBridge {
  addEventListener(type: 'message', listener: (event: NativeMessage) => void): void;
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

function bootSyntheticHost(): void {
  if (!trustedPage()) return;
  const pinElements = document.querySelectorAll<HTMLMetaElement>(`meta[name="${HOST_SOCKET_META}"]`);
  const socketPin = pinElements.length === 1 ? pinElements[0]?.content : undefined;
  if (!socketPin || !validSocketTarget(socketPin)) return;
  const bridge = currentBridge();
  if (!bridge || typeof bridge.addEventListener !== 'function' || typeof bridge.postMessage !== 'function' ||
      typeof bridge.releaseBuffer !== 'function') return;

  const host = new SyntheticStaffTunnelHost({
    socketPin,
    trusted: () => trustedPage() && currentBridge() === bridge,
    post: (message) => bridge.postMessage(message),
    release: (buffer) => bridge.releaseBuffer(buffer),
    prepare: () => prepareTunnel('host'),
    encode: encodeSyntheticHostFrame,
    clock: () => ({ mono: performance.now(), wall: Date.now() }),
    setTimer: (callback, delayMs) => window.setTimeout(callback, delayMs),
    clearTimer: (timer) => window.clearTimeout(timer),
    createNonce: randomNonce,
  });
  bridge.addEventListener('message', (event) => {
    if (event.source === bridge) host.receive(event.data);
  });
  bridge.addEventListener('sharedbufferreceived', (event) => {
    if (event.source === bridge) host.receivePixels(event.additionalData, () => event.getBuffer(), true);
  });
  host.announce();
}

bootSyntheticHost();
