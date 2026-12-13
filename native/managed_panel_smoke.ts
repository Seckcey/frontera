import '../web/src/main';
import { managedNativePage, NativeSurface, trustedBridge, type Bridge } from '../web/src/surfaces';

window.addEventListener('frontera-panel-smoke', () => {
  const webview = trustedBridge();
  if (!webview || location.href !== managedNativePage) return;
  let receive: ((event: MessageEvent) => void) | undefined;
  let failed = false;
  const fail = () => {
    if (failed) return;
    failed = true;
    webview.postMessage('probe failed');
  };

  // Only the local grant/consent is simulated. Frame bytes and acknowledgments
  // cross the real bridge, and the production NativeSurface renders them.
  const bridge: Bridge = {
    postMessage(value) {
      if (value === 'consent') {
        queueMicrotask(() => receive?.(new MessageEvent('message', { data: 'accepted 2 2' })));
      } else if (value === 'frame') {
        webview.postMessage('probe frame');
      } else if (value !== 'lease 1 30000') {
        fail();
      }
    },
    addEventListener(type, callback) {
      if (type === 'message') receive = callback;
      else webview.addEventListener(type, callback);
    },
    releaseBuffer(buffer) { webview.releaseBuffer(buffer); },
  };

  const put = CanvasRenderingContext2D.prototype.putImageData;
  CanvasRenderingContext2D.prototype.putImageData = function (...args: unknown[]) {
    Reflect.apply(put, this, args);
    if (this.canvas.width !== 2 || this.canvas.height !== 2) return;
    const rgba = this.getImageData(0, 0, 2, 2).data;
    const sequence = rgba[0] ?? 0;
    for (let index = 0; index < 4; ++index) {
      const offset = 4 * index;
      if (!sequence || rgba[offset] !== sequence || rgba[offset + 1] !== 33 + index ||
          rgba[offset + 2] !== 119 + index || rgba[offset + 3] !== 255) return fail();
    }
    // If the production frame request throws, NativeSurface reports it before
    // the acknowledgment leaves this renderer task.
    queueMicrotask(() => { if (!failed) webview.postMessage(`probe draw ${sequence}`); });
  };

  const surface = new NativeSurface(bridge, fail, true);
  void surface.prepare().then(track => {
    if (track.kind !== 'video' || track.readyState !== 'live') return fail();
    surface.grant(1, 30_000);
  }).catch(fail);
}, { once: true });
