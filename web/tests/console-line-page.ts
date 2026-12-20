// Test only. Keep observation off the delayed sockets until the session is over.
// All times are on this test machine. Only synthetic ordinals leave this page.
import { DIRECT_PAYLOAD } from '../src/staff-direct-contract';
import type { DirectProfile } from '../src/staff-direct';

// The same audited, build-linked provider as the viewer. No plan flag,
// test-page field or requested payload is evidence of silent gathering.
declare const qualifiedFronteraProfile: undefined | (() => DirectProfile | Promise<DirectProfile>);
async function lineProfile(): Promise<DirectProfile | undefined> {
  try {
    if (typeof qualifiedFronteraProfile !== 'function') return;
    return await qualifiedFronteraProfile();
  } catch { return; }
}
import { createConsoleView } from '../src/staff-console-view';
import { prepareTunnel, type TunnelBootstrap, type TunnelSession } from '../src/tunnel-client';

const post = (path: string, payload: unknown = {}) => fetch(path, { method: 'POST', body: JSON.stringify(payload) });
const sleep = (ms: number) => new Promise(resolve => setTimeout(resolve, Math.max(0, ms)));

async function run() {
  const canvas = document.querySelector('canvas')!;
  canvas.tabIndex = 0;
  let session: TunnelSession | undefined;
  let start = 0, end = 0, finished = false;
  let fault = '';
  const time = () => Math.round(performance.timeOrigin + performance.now());
  const looks: [number, string][] = [], controls: [number, boolean][] = [];
  const paints: [number, number][] = [], keys: [number, boolean][] = [];
  let lastLook = 'live', lastControl = false, sent = false;
  const active = () => session?.getSnapshot().state === 'active';
  const prepared = await prepareTunnel('viewer');
  const bootstrap = await (await post('/register', { kx: prepared.kx, sign: prepared.sign })).json() as TunnelBootstrap;
  const direct = bootstrap.payload === DIRECT_PAYLOAD;
  const routes: [number, 'WSS' | 'Direct'][] = [];
  let refocus = false;
  const selected = (path: 'WSS' | 'Direct') => {
    refocus = true;
    if (routes.at(-1)?.[1] !== path) routes.push([time(), path]);
  };
  const view = createConsoleView({
    direct, onRoute: selected,
    canvas, live: active, fillsStage: () => false, signal: new AbortController().signal,
    onStatus: () => {}, onFirstPaint: () => {}, onSize: () => {},
    clearCanvas: c => { c.width = c.height = 0; },
    onLook: look => {
      if (look !== lastLook) looks.push([time(), lastLook = look]);
    },
    send: (message, at) => {
      if (!session?.sendConsole?.(message, at)) return false;
      if (message.op === 'input' && message.input.type === 'key' && message.input.down) sent = true;
      if (message.op === 'ack') {
        // Read the actual composite (including tiles), never the arrival of a record.
        const row = canvas.getContext('2d')!.getImageData(0, Math.floor(canvas.height * .08), canvas.width, 1).data;
        let tick = 0;
        for (let bit = 0; bit < 16; ++bit) {
          if (row[4 * Math.floor((bit + .5) * canvas.width / 16)]! > 128) tick |= 1 << bit;
        }
        paints.push([Math.round(performance.timeOrigin + at!), tick * 50]);
        if (refocus) {
          refocus = false;
          queueMicrotask(() => { if (active() && !canvas.hidden) canvas.focus(); });
        }
      }
      return true;
    },
  });
  let stopping = false;
  const profile = direct ? await lineProfile() : undefined;
  const submit = () => post('/result', { looks, controls, paints, keys, routes, fault, until: time(), stopping,
    rtc: (profile as {observed?:unknown})?.observed });
  session = prepared.start(bootstrap, {
    staffViewer: true,
    staffConsole: { ...(direct ? { direct: view.surface, profile } : {}), onMessage: message => {
      if (!direct && message.op === 'screen') selected('WSS');
      if (message.op === 'screen' && (message.kind !== 'ordinary' || !message.control)) fault = 'expected controllable desktop';
      view.receive(message);
    }, onRenewed: view.renewed },
    onCleanup: () => view.close(),
    onEnd: status => {
      finished = true;
      if (!stopping) void submit();
      void fetch('/say', {method:'POST',body:`ended ${status.signedEnded ? 'signed' : 'unsigned'} ${status.confirmed ? 'confirmed' : 'unconfirmed'} ${status.reason}`});
    },
  });
  const progress = setInterval(() => {
    if (active()) void post('/progress');
    else if (finished) clearInterval(progress);
  }, direct ? 2000 : 900);
  while (!finished && !paints.length) await sleep(20);
  if ((profile as {observed?:unknown})?.observed) {
    const by = time() + 3200;
    while (!finished && time() < by && routes.at(-1)?.[1] !== 'Direct') await sleep(15);
  }
  if (finished) return;
  canvas.focus();
  const plan = await (await post('/ready')).json() as { start: number; duration: number; stopAt?:number };
  start = plan.start;
  end = start + (plan.stopAt || plan.duration);
  let due = start + 125;
  while (!finished && time() < end) {
    const now = time();
    const control = view.input.isInputActive();
    if (control !== lastControl) controls.push([now, lastControl = control]);
    if (now >= due) {
      // A different BMP character per attempt, even during a pause. No retry.
      const key = String.fromCharCode(0x4e00 + keys.length);
      sent = false;
      for (const type of ['keydown', 'keyup']) {
        canvas.dispatchEvent(new KeyboardEvent(type, { key, keyCode: 65, bubbles: true, cancelable: true } as KeyboardEventInit));
      }
      keys.push([now, sent]);
      due += 250;
    }
    await sleep(20);
  }
  // Keep both observers through the drain and signed Stop so delayed actions count.
  if (!plan.stopAt) await sleep(2000);
  if (!finished && active()) {
    stopping = true;
    if (!plan.stopAt) await submit();
    session.stop();
    const request = post('/stop');
    if (plan.stopAt) await submit();
    await request;
  }
}
void run().catch(() => post('/say', 'failed line page'));
