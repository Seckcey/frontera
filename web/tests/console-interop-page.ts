// TEST ONLY. The page of server/internal/tunnel/console_browser_test.go: the real viewer parts, which tell the test what they painted.

import { createConsoleView } from '../src/staff-console-view';
import { prepareTunnel, type TunnelBootstrap, type TunnelSession } from '../src/tunnel-client';

const post = (path: string, body = '{}'): Promise<Response> => fetch(path, { method: 'POST', body });
let order: Promise<unknown> = Promise.resolve();
const say = (line: string): void => { order = order.then(() => post('/say', line)); };

void (async () => {
  const canvas = document.querySelector('canvas')!;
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
      }
      return true;
    },
    clearCanvas: (target) => { target.width = 0; target.height = 0; },
    onStatus: () => undefined, onFirstPaint: () => undefined,
  });
  const bootstrap = await (await post('/register', JSON.stringify({ kx: prepared.kx, sign: prepared.sign }))).json() as TunnelBootstrap;
  session = prepared.start(bootstrap, {
    staffViewer: true,
    staffConsole: { onMessage: view.receive },
    onCleanup: () => view.close(),
    onEnd: (status) => say(`ended ${status.signedEnded ? 'signed' : 'unsigned'} ${status.confirmed ? 'confirmed' : 'unconfirmed'} ${status.reason}`),
  });
  const progress = setInterval(() => { if (active()) void post('/progress'); else if (session?.getSnapshot().state !== 'joining') clearInterval(progress); }, 900);
  await fetch('/leave');
  session.stop();
  await post('/stop');
})().catch((error: unknown) => say(`failed ${String(error)}`));
