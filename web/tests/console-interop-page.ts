// TEST ONLY. The page of server/internal/tunnel/console_browser_test.go: the real viewer parts, which tell the test what they painted.

import { createConsoleView } from '../src/staff-console-view';
import { prepareTunnel, type TunnelBootstrap, type TunnelSession } from '../src/tunnel-client';

const post = (path: string, body = '{}'): Promise<Response> => fetch(path, { method: 'POST', body });
let order: Promise<unknown> = Promise.resolve();
const say = (line: string): void => { order = order.then(() => post('/say', line)); };

void (async () => {
  const canvas = document.querySelector('canvas')!;
  canvas.tabIndex = 0;
  let typed = 0; // The last screen that the test has typed on.
  const press = (key: string, keyCode: number): void => {
    for (const type of ['keydown', 'keyup']) canvas.dispatchEvent(new KeyboardEvent(type, { key, keyCode, bubbles: true, cancelable: true } as KeyboardEventInit));
  };
  const typeOn = (generation: number): void => {
    if (generation <= typed) return;
    typed = generation;
    const box = canvas.getBoundingClientRect();
    const at = { button: 0, pointerId: 1, clientX: box.left + box.width / 2, clientY: box.top + box.height / 2, bubbles: true, cancelable: true };
    canvas.dispatchEvent(new PointerEvent('pointerdown', at));
    canvas.dispatchEvent(new PointerEvent('pointerup', at));
    press('P', 80);
    press('a', 65);
    press('7', 55);
    press('!', 49);
    press('Backspace', 8);
    press('Enter', 13);
  };
  const prepared = await prepareTunnel('viewer');
  let session: TunnelSession | null = null;
  const active = (): boolean => session?.getSnapshot().state === 'active';
  const view = createConsoleView({
    canvas, live: active, fillsStage: () => false, signal: new AbortController().signal,
    send: (message, at) => {
      if (!session?.sendConsole?.(message, at)) return false;
      if (message.op === 'ack') {
        const [red, green, blue] = canvas.getContext('2d')!.getImageData(canvas.width / 2, canvas.height / 2, 1, 1).data;
        say(`painted ${message.generation} ${red} ${green} ${blue}`);
        setTimeout(() => typeOn(message.generation), 0); // The page has to finish with this picture first.
      }
      return true;
    },
    clearCanvas: (target) => { target.width = 0; target.height = 0; },
    onStatus: () => undefined, onFirstPaint: () => undefined, onLook: () => undefined, onSize: () => undefined,
  });
  const sentMono = performance.now();
  const reply = await post('/register', JSON.stringify({ kx: prepared.kx, sign: prepared.sign }));
  const bootstrap = await reply.json() as TunnelBootstrap;
  session = prepared.start(bootstrap, {
    staffViewer: true, relayTime: { unixMs: Number(reply.headers.get('X-Frontera-Time-Ms')), sentMono },
    staffConsole: { onMessage: view.receive, onRenewed: (at, _, until) => view.renewed(at, until) },
    onCleanup: () => view.close(),
    onEnd: (status) => say(`ended ${status.signedEnded ? 'signed' : 'unsigned'} ${status.confirmed ? 'confirmed' : 'unconfirmed'} ${status.reason}`),
  });
  const progress = setInterval(() => { if (active()) void post('/progress'); else if (session?.getSnapshot().state !== 'joining') clearInterval(progress); }, 900);
  await fetch('/leave');
  session.stop();
  await post('/stop');
})().catch((error: unknown) => say(`failed ${String(error)}`));
