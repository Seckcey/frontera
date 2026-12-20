import { expect, test, type Page } from '@playwright/test';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { build } from 'esbuild';
import sodium from 'libsodium-wrappers-sumo';
import { openConsoleProof, signConsole } from '../src/staff-console-proof';
import { type ConsoleMessage, decodeConsole, encodeConsole, MAX_SCREEN_DIMENSION, PAYLOAD_CONSOLE } from '../src/staff-console-records';
import { readJpegSize } from '../src/staff-jpeg';
import { prepareTunnel, type TunnelEndStatus } from '../src/tunnel-client';
import {
  encodeUtf8, MAX_HOST_MEDIA_BYTES, MAX_VIEWER_MEDIA_BYTES, PURPOSE_STAFF, RecordKind, RecordStreamRx, RecordStreamTx, signJsonEnvelope,
  StreamDirection, toBase64Url, TYPE_LEASE, TYPE_MANIFEST, verifySignedEnvelope,
} from '../src/tunnel-records';

const SOURCE = fileURLToPath(new URL('../src/staff-console-view.ts', import.meta.url));

// ---- the page part, in a real browser with real pictures

interface Harness {
  sent: ConsoleMessage[];
  status: string;
  clears: number;
  firstPaints: number;
  live: boolean;
  paintedAt: number;
  sendFails: boolean;
  holdDecode: boolean;
  bitmaps: { made: number; closed: number };
  view: { start: () => void; receive: (message: ConsoleMessage) => void; close: () => void };
  jpeg: (width: number, height: number, color: string) => Promise<Uint8Array>;
  releaseDecode: () => void;
  color: () => number[] | null;
}
declare global { interface Window { h: Harness } }

async function open(page: Page): Promise<void> {
  const bundle = await build({
    stdin: {
      contents: `
        import { createConsoleView } from ${JSON.stringify(SOURCE)};
        const canvas = document.querySelector('canvas');
        const h = { sent: [], status: '', clears: 0, firstPaints: 0, live: true, paintedAt: 0, sendFails: false, holdDecode: false, bitmaps: { made: 0, closed: 0 } };
        const decode = window.createImageBitmap.bind(window);
        let held = [];
        window.createImageBitmap = async (blob) => {
          const bitmap = await decode(blob);
          h.bitmaps.made++;
          const close = bitmap.close.bind(bitmap);
          bitmap.close = () => { h.bitmaps.closed++; close(); };
          if (h.holdDecode) await new Promise((resolve) => held.push(resolve));
          return bitmap;
        };
        h.releaseDecode = () => { for (const go of held.splice(0)) go(); };
        h.view = createConsoleView({
          canvas, live: () => h.live, fillsStage: () => false, signal: new AbortController().signal,
          send: (message, at = performance.now()) => { // The connection sends nothing that was done before its picture was painted.
            if (h.sendFails || (message.op === 'input' && at < h.paintedAt)) return false;
            if (message.op === 'ack') h.paintedAt = at;
            h.sent.push(message);
            return true;
          },
          clearCanvas: (target) => { h.clears++; target.width = 0; target.height = 0; target.hidden = true; },
          onStatus: (text) => { h.status = text; }, onFirstPaint: () => { h.firstPaints++; },
        });
        h.jpeg = async (width, height, color) => {
          const drawing = new OffscreenCanvas(width, height); const context = drawing.getContext('2d'); context.fillStyle = color; context.fillRect(0, 0, width, height);
          return new Uint8Array(await (await drawing.convertToBlob({ type: 'image/jpeg', quality: 1 })).arrayBuffer());
        };
        h.color = () => canvas.hidden || !canvas.width ? null : [...canvas.getContext('2d').getImageData(canvas.width / 2, canvas.height / 2, 1, 1).data].slice(0, 3).map((part) => Math.round(part / 64));
        window.h = h;
      `, resolveDir: fileURLToPath(new URL('../src', import.meta.url)), loader: 'ts',
    },
    bundle: true, write: false, platform: 'browser', format: 'iife', target: 'es2022',
  });
  await page.goto('about:blank'); // A page of its own each time.
  await page.setContent('<canvas tabindex="0" style="width:400px;height:250px"></canvas><button>elsewhere</button>');
  await page.addScriptTag({ content: bundle.outputFiles[0]!.text });
}

const id = (sequence: number): number[] => [0, 0, 0, 0, 0, 0, 0, sequence, ...Array<number>(16).fill(sequence)];
const red = [4, 0, 0], blue = [0, 0, 4];
const TYPING_STOPPED = 'Typing stopped. Some keys may not have arrived. Click the screen, clear the password box and type it again.';
const CONTROL_STOPPED = 'Control stopped. Your last key or click may not have arrived. Check the screen, then click it to continue.';
const PAGE_CHANGED = 'Windows changed the sign-in screen. Click it, then check which account is selected before you type a password.';

async function say(page: Page, message: 'switch' | 'screen', generation: number, mapping = 0, kind = 'locked', coverage = 'milepost', width = 400, height = 250): Promise<void> {
  await page.evaluate(({ message, generation, mapping, kind, coverage, width, height }) => window.h.view.receive((message === 'switch' ? { op: 'switch', generation, mapping: 0 }
    : { op: 'screen', generation, mapping, kind, coverage, width, height, control: true }) as ConsoleMessage), { message, generation, mapping, kind, coverage, width, height });
}
async function picture(page: Page, generation: number, mapping: number, sequence: number, color: string, width = 400, height = 250): Promise<void> {
  await page.evaluate(async ({ generation, mapping, frame, color, width, height }) => {
    window.h.view.receive({ op: 'frame', generation, mapping, frame: new Uint8Array(frame), jpeg: await window.h.jpeg(width, height, color) });
  }, { generation, mapping, frame: id(sequence), color, width, height });
}
const look = (page: Page) => page.evaluate(() => ({
  color: window.h.color(), status: window.h.status, sent: window.h.sent.map((it) => `${it.op} ${it.generation}.${it.mapping}${'frame' in it ? ` #${it.frame[7]}` : ''}${'sequence' in it ? ` ${it.sequence} ${it.input.type}` : ''}`),
  open: window.h.bitmaps.made - window.h.bitmaps.closed, firstPaints: window.h.firstPaints,
}));

test('a screen is shown, controlled and replaced, and nothing of the old one survives', async ({ page }) => {
  await open(page);
  await say(page, 'switch', 1);
  expect((await look(page)).status).toBe('Switching screens…');
  await say(page, 'screen', 1, 1, 'sign_in');
  expect((await look(page)).status).toBe('Waiting for remote screen…');
  await picture(page, 1, 1, 1, '#f00');
  await expect.poll(async () => (await look(page)).color).toEqual(red);
  let now = await look(page);
  expect(now.sent).toEqual(['ack 1.1 #1']);
  expect(now.status).toBe('Windows sign-in. Click the screen to control it. The person at the computer has no Stop button on this screen. Only you can stop.');
  expect(now.firstPaints).toBe(1);

  await page.locator('canvas').click();
  await page.keyboard.press('a');
  now = await look(page);
  expect(now.status).toBe('Windows sign-in. Your keyboard and mouse now go to this computer. Esc releases them. The person at the computer has no Stop button on this screen. Only you can stop.');
  expect(now.sent.slice(1)).toEqual(['input 1.1 #1 1 move', 'input 1.1 #1 2 button', 'input 1.1 #1 3 move', 'input 1.1 #1 4 button', 'input 1.1 #1 5 key', 'input 1.1 #1 6 key']);

  // Input always names the newest picture that was acknowledged, and keeps counting on the same screen.
  await picture(page, 1, 1, 2, '#00f', 200, 125);
  await expect.poll(async () => (await look(page)).sent.at(-1)).toBe('ack 1.1 #2'); // Until then a key belongs to the picture before.
  expect((await look(page)).color).toEqual(blue);
  await page.keyboard.down('b');
  expect((await look(page)).sent.slice(-2)).toEqual(['ack 1.1 #2', 'input 1.1 #2 7 key']);

  // Windows goes to another account while a key is down. The key is not let go on the new page, and typing stops.
  await say(page, 'switch', 2);
  now = await look(page);
  expect(now.color).toBeNull();
  expect(now.sent.slice(-1)).toEqual(['cleared 1.1 #2']);
  await page.keyboard.up('b');
  await page.keyboard.press('c');
  await say(page, 'screen', 2, 2, 'sign_in');
  await page.keyboard.press('d');
  await picture(page, 2, 2, 3, '#f00');
  await expect.poll(async () => (await look(page)).color).toEqual(red);
  await page.keyboard.press('e');
  now = await look(page);
  expect(now.sent.slice(-2)).toEqual(['cleared 1.1 #2', 'ack 2.2 #3']);
  expect(now.status, 'nobody goes on with half a password').toBe(TYPING_STOPPED);
  await page.locator('canvas').click();
  expect((await look(page)).sent.slice(-4)).toEqual(['input 2.2 #3 1 move', 'input 2.2 #3 2 button', 'input 2.2 #3 3 move', 'input 2.2 #3 4 button']);
  expect((await look(page)).status).toContain('Windows sign-in. Your keyboard and mouse now go to this computer.');

  // A page that changes by itself is another matter.
  await say(page, 'switch', 3);
  await say(page, 'screen', 3, 3, 'locked');
  await say(page, 'switch', 4);
  await say(page, 'screen', 4, 4, 'sign_in');
  await say(page, 'switch', 5);
  await say(page, 'screen', 5, 5, 'sign_in');
  await picture(page, 5, 5, 4, '#f00');
  await expect.poll(async () => (await look(page)).status).toBe(PAGE_CHANGED);

  await say(page, 'switch', 6);
  await say(page, 'screen', 6, 6, 'ordinary', 'local');
  await picture(page, 6, 6, 5, '#00f');
  await expect.poll(async () => (await look(page)).status).toBe('Desktop. Click the screen to control it.');
  expect((await look(page)).open).toBe(0);
});

test('the widest and the tallest screens that the host may announce are shown', async ({ page }) => {
  await open(page);
  let turn = 0;
  for (const [width, height, scale] of [[16_384, 1_024, 1], [1_024, 16_384, 1], [8_193, 2_047, 1], [16_384, 1_024, 0.5]] as const) {
    turn++;
    await say(page, 'switch', turn);
    await say(page, 'screen', turn, turn, 'ordinary', 'local', width, height);
    await picture(page, turn, turn, turn, '#f00', width * scale, height * scale);
    await expect.poll(async () => (await look(page)).color, `${width}x${height}`).toEqual(red);
    expect((await look(page)).sent.at(-1)).toBe(`ack ${turn}.${turn} #${turn}`);
  }
});

test('the size of a picture is read within the limits of its own payload', () => {
  const head = (width: number, height: number) => new Uint8Array([255, 216, 255, 192, 0, 17, 8, height >> 8, height & 255, width >> 8, width & 255, 3, 1, 1, 1, 1, 1, 1, 1, 1, 1]);
  for (const [width, height, plain, console] of [[8_192, 2_048, true, true], [8_193, 1_000, false, true], [16_384, 1_024, false, true], [1_024, 16_384, false, true],
    [16_385, 10, false, false], [16_384, 1_025, false, false], [0, 10, false, false]] as const) {
    expect(readJpegSize(head(width, height), 8_192) !== null, `${width}x${height}`).toBe(plain);
    expect(readJpegSize(head(width, height), MAX_SCREEN_DIMENSION), `${width}x${height}`).toEqual(console ? { width, height } : null);
  }
});

test('a slow picture never reaches a newer screen', async ({ page }) => {
  for (const moment of ['switch', 'screen', 'picture', 'close', 'offline'] as const) {
    await open(page);
    await say(page, 'switch', 1);
    await say(page, 'screen', 1, 1);
    await page.evaluate(() => { window.h.holdDecode = true; });
    await picture(page, 1, 1, 1, '#f00');
    await expect.poll(() => page.evaluate(() => window.h.bitmaps.made)).toBe(1);
    if (moment === 'offline') await page.evaluate(() => { window.h.live = false; });
    else if (moment === 'close') await page.evaluate(() => window.h.view.close());
    else {
      await say(page, 'switch', 2);
      if (moment !== 'switch') await say(page, 'screen', 2, 2);
      if (moment === 'picture') await page.evaluate(() => { window.h.holdDecode = false; });
      if (moment === 'picture') await picture(page, 2, 2, 2, '#00f');
      if (moment === 'picture') await expect.poll(async () => (await look(page)).color).toEqual(blue);
    }
    await page.evaluate(() => window.h.releaseDecode());
    await expect.poll(async () => (await look(page)).open, moment).toBe(0);
    const now = await look(page);
    expect(now.color, moment).toEqual(moment === 'picture' ? blue : null);
    expect(now.sent.filter((it) => it.startsWith('ack')), moment).toEqual(moment === 'picture' ? ['ack 2.2 #2'] : []);
    expect(now.sent.filter((it) => it.startsWith('cleared')), moment).toEqual(['close', 'offline'].includes(moment) ? [] : ['cleared 1.1 #1']);
  }
});

test('a picture that fails leaves nothing that looks live', async ({ page }) => {
  const wrong: [string, () => Promise<void>][] = [
    ['another size', () => picture(page, 1, 1, 2, '#00f', 300, 250)], ['too large', () => picture(page, 1, 1, 2, '#00f', 800, 500)],
    ['broken', () => page.evaluate((frame) => window.h.view.receive({ op: 'frame', generation: 1, mapping: 1, frame: new Uint8Array(frame), jpeg: new Uint8Array([255, 216, 255, 192, 0, 17, 8, 0, 250, 1, 144, 3, 1, 1, 1, 1, 1]) }), id(2))],
    ['not a picture', () => page.evaluate((frame) => window.h.view.receive({ op: 'frame', generation: 1, mapping: 1, frame: new Uint8Array(frame), jpeg: new Uint8Array(40) }), id(2))],
    ['an answer that cannot be sent', async () => { await page.evaluate(() => { window.h.sendFails = true; }); await picture(page, 1, 1, 2, '#00f'); }],
  ];
  for (const [what, act] of wrong) {
    await open(page);
    await say(page, 'switch', 1);
    await say(page, 'screen', 1, 1);
    await picture(page, 1, 1, 1, '#f00');
    await expect.poll(async () => (await look(page)).color).toEqual(red);
    await page.locator('canvas').click();
    const before = (await look(page)).sent.length;
    await act();
    await expect.poll(async () => (await look(page)).color, what).toBeNull();
    await page.keyboard.press('a');
    const now = await look(page);
    expect(now.sent, what).toHaveLength(before);
    expect(now.open, what).toBe(0);
  }
});

async function control(page: Page, kind = 'ordinary', coverage = kind === 'ordinary' ? 'local' : 'milepost'): Promise<void> {
  await open(page);
  await say(page, 'switch', 1);
  await say(page, 'screen', 1, 1, kind, coverage);
  await picture(page, 1, 1, 1, '#f00');
  await expect.poll(async () => (await look(page)).color).toEqual(red);
  await page.locator('canvas').click();
  await page.evaluate(() => { window.h.sent.length = 0; });
}

test('a prompt that only somebody at the computer can answer takes no input', async ({ page }) => {
  await control(page, 'uac', 'local');
  await page.keyboard.press('a');
  await page.mouse.wheel(0, 120);
  const now = await look(page);
  expect(now.color).toEqual(red);
  expect(now.sent).toEqual([]);
  expect(now.status).toBe('Windows is showing an administrator prompt. It cannot be answered from here. Somebody at the computer must answer it.');
});

test('a long wait says what can keep the next screen away', async ({ page }) => {
  await page.clock.install();
  await open(page);
  const status = async () => (await look(page)).status;
  await page.evaluate(() => window.h.view.start());
  expect(await status()).toBe('Waiting for remote screen…');
  await page.clock.runFor(2_900);
  expect(await status()).toBe('Waiting for remote screen…');
  await page.clock.runFor(200);
  const asleep = 'Windows display may be asleep. Waiting for the display to wake.';
  expect(await status()).toBe(asleep);
  let turn = 0;
  for (const [kind, coverage, text] of [
    ['locked', 'milepost', asleep],
    ['ordinary', 'local', 'Windows is still getting the next screen ready, or the display is asleep. Waiting for it.'],
    ['sign_in', 'milepost', 'Windows may be showing an administrator prompt, which only somebody at the computer can answer. Waiting for the screen to come back.'],
  ] as const) {
    turn++;
    await say(page, 'switch', turn);
    expect(await status()).toBe('Switching screens…');
    await page.clock.runFor(3_100);
    expect(await status()).toBe(text);
    await say(page, 'screen', turn, turn, kind, coverage);
    expect(await status()).toBe('Waiting for remote screen…');
    await page.clock.runFor(3_100);
    expect(await status(), 'a screen that came ends the wait').toBe('Waiting for remote screen…');
  }
  await say(page, 'switch', 9);
  await page.evaluate(() => { window.h.view.close(); window.h.status = 'ended'; });
  await page.clock.runFor(3_100);
  expect(await status(), 'nothing is said after the end').toBe('ended');
});

test('losing the keyboard lets go of everything, and nothing follows', async ({ page }) => {
  const ways: [string, () => Promise<unknown>][] = [
    ['another element', () => page.locator('button').focus()],
    ['another window', () => page.evaluate(() => { window.dispatchEvent(new Event('blur')); })],
    ['a hidden tab', () => page.evaluate(() => {
      Object.defineProperty(document, 'hidden', { configurable: true, get: () => true });
      document.dispatchEvent(new Event('visibilitychange'));
    })],
  ];
  for (const [what, act] of ways) {
    await control(page);
    await page.keyboard.down('Shift');
    await page.keyboard.down('A');
    await page.mouse.down();
    await act();
    const before = (await look(page)).sent;
    expect(before.at(-1), what).toMatch(/ release$/);
    expect(before.filter((it) => it.endsWith(' release')), what).toHaveLength(1);
    await page.keyboard.up('A');
    await page.keyboard.up('Shift');
    await page.keyboard.press('b');
    await page.mouse.move(200, 100);
    await page.mouse.up();
    await page.mouse.wheel(0, 120);
    expect((await look(page)).sent, what).toEqual(before);
  }
});

test('a picture that fails while a key is down lets go of it on the same screen', async ({ page }) => {
  await control(page);
  await page.keyboard.down('a');
  await picture(page, 1, 1, 2, '#00f', 300, 250);
  await expect.poll(async () => (await look(page)).color).toBeNull();
  expect((await look(page)).sent).toEqual(['input 1.1 #1 5 key', 'input 1.1 #1 6 release']);
});

test('what was done before a new picture belongs to the one before, or to none, and nothing stays down', async ({ page }) => {
  for (const kind of ['ordinary', 'sign_in']) {
    await control(page, kind);
    // The browser hands them over right after the new picture is on the canvas, and before the host hears of it.
    const key = `(type, name, code, when) => {
      const event = new KeyboardEvent(type, { key: name, bubbles: true, cancelable: true });
      Object.defineProperties(event, { keyCode: { value: code }, timeStamp: { value: when } });
      document.querySelector('canvas').dispatchEvent(event);
    }`;
    await page.evaluate((key) => {
      const press = (0, eval)(key) as (type: string, name: string, code: number, when: number) => void;
      const proto = CanvasRenderingContext2D.prototype, draw = proto.drawImage;
      proto.drawImage = function (this: CanvasRenderingContext2D, ...all: unknown[]) {
        const before = performance.now();
        setTimeout(() => { press('keydown', 'b', 66, before); press('keyup', 'b', 66, before); press('keydown', 'ArrowLeft', 37, before); }, 0);
        (draw as (...all: unknown[]) => void).apply(this, all);
        proto.drawImage = draw;
      } as typeof draw;
    }, key);
    await picture(page, 1, 1, 2, '#00f');
    await expect.poll(async () => (await look(page)).sent.includes('ack 1.1 #2')).toBe(true);
    expect((await look(page)).sent, kind).toEqual(['input 1.1 #1 5 key', 'input 1.1 #1 6 key', 'input 1.1 #1 7 key', 'ack 1.1 #2']);

    // These come even later. A key that goes down then is for no picture at all, but one that goes up is let go now.
    await page.evaluate((key) => {
      const press = (0, eval)(key) as (type: string, name: string, code: number, when: number) => void;
      press('keydown', 'c', 67, window.h.paintedAt - 1);
    }, key);
    const lost = await look(page);
    expect(lost.sent.length, 'nothing of it is sent').toBe(kind === 'ordinary' ? 4 : 5);
    expect(lost.status.startsWith('Typing stopped.'), 'a password with a hole in it is not typed on').toBe(kind === 'sign_in');
    if (kind === 'sign_in') { expect(lost.sent.at(-1), 'and what is down is let go').toBe('input 1.1 #2 8 release'); continue; }
    await page.evaluate((key) => {
      const press = (0, eval)(key) as (type: string, name: string, code: number, when: number) => void;
      press('keyup', 'ArrowLeft', 37, window.h.paintedAt - 1);
      press('keydown', 'd', 68, performance.now());
    }, key);
    expect((await look(page)).sent.slice(4)).toEqual(['input 1.1 #2 8 key', 'input 1.1 #2 9 key']);
  }
});

test('what was done before a screen could be seen never reaches it', async ({ page }) => {
  await control(page);
  await say(page, 'switch', 2);
  const early = await page.evaluate(() => performance.now());
  await say(page, 'screen', 2, 2);
  await picture(page, 2, 2, 2, '#00f');
  await expect.poll(async () => (await look(page)).color).toEqual(blue);
  const act = (when: number | null) => page.evaluate((when) => {
    const canvas = document.querySelector('canvas')!;
    const box = canvas.getBoundingClientRect();
    const event = new PointerEvent('pointerdown', { button: 0, pointerId: 1, clientX: box.left + 50, clientY: box.top + 50, bubbles: true });
    if (when !== null) Object.defineProperty(event, 'timeStamp', { value: when });
    canvas.dispatchEvent(event);
    return document.activeElement === canvas;
  }, when);
  expect(await act(early), 'a late click does not select the new screen').toBe(false);
  expect((await look(page)).sent).toEqual(['cleared 1.1 #1', 'ack 2.2 #2']);
  expect(await act(null)).toBe(true);
  expect((await look(page)).sent[2]).toBe('input 2.2 #2 1 move');
});

test('input is numbered without gaps, its time never goes back, and it stays below what the host accepts', async ({ page }) => {
  await control(page);
  const seen = await page.evaluate(async () => {
    const canvas = document.querySelector('canvas')!;
    const wheel = (when?: number) => {
      const event = new WheelEvent('wheel', { deltaY: 120, bubbles: true, cancelable: true });
      if (when !== undefined) Object.defineProperty(event, 'timeStamp', { value: when });
      canvas.dispatchEvent(event);
    };
    const key = (type: string) => canvas.dispatchEvent(new KeyboardEvent(type, { key: 'a', keyCode: 65, bubbles: true, cancelable: true } as KeyboardEventInit));
    const base = performance.now();
    wheel(base);
    wheel(base - 20); // Handed over out of order.
    key('keydown');
    const started = performance.now();
    while (performance.now() - started < 1_000) {
      for (let turn = 0; turn < 20; turn++) { wheel(); key('keydown'); }
      await new Promise((resolve) => setTimeout(resolve, 5));
    }
    for (let turn = 0; turn < 200; turn++) wheel(); // Nothing is left now.
    key('keyup');
    return { took: performance.now() - base, inputs: window.h.sent.flatMap((it) => it.op === 'input' ? [{ sequence: it.sequence, at: it.elapsedMs, type: it.input.type }] : []) };
  });
  expect(seen.inputs.map((it) => it.sequence)).toEqual(seen.inputs.map((_, at) => at + 5));
  expect(seen.inputs.every((it, at) => at === 0 || it.at >= seen.inputs[at - 1]!.at)).toBe(true);
  const count = (type?: string) => seen.inputs.filter((it) => !type || it.type === type).length;
  const within = (perSecond: number) => 24 + seen.took * perSecond / 1_000;
  expect([count('wheel') <= within(30), count('key') <= within(60), count() <= within(120)], JSON.stringify([count('wheel'), count('key'), seen.took])).toEqual([true, true, true]);
  expect([count('wheel') > 30, count('key') > 25], 'and it does not stop').toEqual([true, true]);
  expect(seen.inputs.at(-1)!.type, 'letting go is never held back').toBe('key');
});

const IMPOSSIBLE = 'This key cannot be sent. Use another key or type at the computer.';
const SHORTCUT = 'Ctrl, Alt and Windows-key shortcuts are not sent to the computer.';
const ESCAPED = 'Keyboard released. Click the screen to control it again. Esc is not sent to the computer.';

test('a key that cannot be sent is explained in one sentence that never names it', async ({ page }) => {
  const press = (init: Record<string, unknown>) => page.evaluate((init) => {
    const canvas = document.querySelector('canvas')!;
    for (const type of ['keydown', 'keyup']) canvas.dispatchEvent(new KeyboardEvent(type, { ...init, bubbles: true } as KeyboardEventInit));
  }, init);
  for (const kind of ['sign_in', 'ordinary']) {
    await control(page, kind);
    const active = (await look(page)).status;
    expect(active).toContain('Your keyboard and mouse now go to this computer.');
    for (const init of [{ key: 'Dead', keyCode: 222 }, { key: 'Process', keyCode: 229 }, { key: '@', keyCode: 81, ctrlKey: true, altKey: true }, { key: 'AltGraph', keyCode: 18 }, { key: 'Control', keyCode: 17, ctrlKey: true },
      { key: 'Alt', keyCode: 18, altKey: true }, { key: 'f', keyCode: 70, altKey: true }, { key: 'v', keyCode: 86, ctrlKey: true }, { key: 'Meta', keyCode: 91, metaKey: true }, { key: 'Tab', keyCode: 9 }, { key: 'F5', keyCode: 116 }, { key: 'e', keyCode: 69, isComposing: true }]) {
      await press(init);
      const now = await look(page);
      const why = ['Control', 'Alt', 'Meta', 'f', 'v'].includes(init.key) ? SHORTCUT : IMPOSSIBLE; // AltGr and @ are characters.
      expect([now.status, now.sent], JSON.stringify(init)).toEqual([why, []]);
      await page.evaluate(() => { document.querySelector('canvas')!.dispatchEvent(new PointerEvent('pointercancel')); });
      expect((await look(page)).status, 'it stays until something else arrives').toBe(why);
      await page.keyboard.press('a');
      expect((await look(page)).status).toBe(active);
      await page.evaluate(() => { window.h.sent.length = 0; });
    }
    // These make other characters and are no keys to send by themselves.
    for (const init of [{ key: 'CapsLock', keyCode: 20 }, { key: 'NumLock', keyCode: 144 }]) await press(init);
    expect((await look(page)).status).toBe(active);
    await page.keyboard.press('Escape');
    expect((await look(page)).status, 'Escape leaves the screen and is not sent either').toBe(ESCAPED);
    await page.evaluate(() => { document.querySelector('canvas')!.focus(); });
    expect((await look(page)).status, 'the keyboard is back, also without a click').toBe(active);
  }
});

test('on a sign-in page only complete characters, and clicks with their place, are sent', async ({ page }) => {
  await control(page, 'sign_in');
  await page.keyboard.type('aZ');
  const keys = async () => (await page.evaluate(() => window.h.sent.flatMap((it) => it.op !== 'input' ? [] : it.input.type === 'key' ? [`${it.input.key}${it.input.down ? '+' : '-'}`] : [it.input.type]))).join(' ');
  await page.keyboard.down('Shift');
  await page.keyboard.up('Shift');
  expect(await keys(), 'Shift has done its work here').toBe('a+ a- Z+ Z-');
  await page.evaluate(() => { window.h.sent.length = 0; });
  await page.mouse.move(60, 60);
  await page.waitForTimeout(40);
  await page.mouse.move(90, 90);
  expect(await keys(), 'pointing alone would change the page').toBe('');
  await page.mouse.down();
  await page.waitForTimeout(40);
  await page.mouse.move(120, 90);
  await page.mouse.up();
  expect(await keys()).toBe('move button move move button');

  await control(page, 'ordinary');
  await page.waitForTimeout(40);
  await page.mouse.move(60, 60);
  await page.keyboard.down('Shift');
  await page.keyboard.up('Shift');
  expect(await keys(), 'a desktop gets all of it').toBe('move Shift+ Shift-');
});

test('the lock screen is only opened', async ({ page }) => {
  await control(page, 'locked');
  await page.keyboard.type('pa');
  let now = await look(page);
  expect([now.sent, now.status], 'nobody knows where a password would end up there').toEqual([[], 'Press Enter or click to open the sign-in page first.']);
  await page.keyboard.press('Enter');
  now = await look(page);
  expect(now.sent).toEqual(['input 1.1 #1 5 key', 'input 1.1 #1 6 key']);
  expect(now.status).toBe('Lock screen. Press Enter or click to open the sign-in page. Esc releases your keyboard and mouse. The person at the computer has no Stop button on this screen. Only you can stop.');
  await say(page, 'switch', 2);
  await say(page, 'screen', 2, 2, 'sign_in');
  await picture(page, 2, 2, 2, '#00f');
  await expect.poll(async () => (await look(page)).status).toBe('Windows sign-in. Click the screen to control it. The person at the computer has no Stop button on this screen. Only you can stop.');
});

test('a password with a hole in it is never typed on', async ({ page }) => {
  await control(page, 'sign_in');
  await page.keyboard.press('a');
  await page.evaluate(() => { window.h.sendFails = true; });
  await page.keyboard.press('b');
  let now = await look(page);
  expect(now.status).toBe(TYPING_STOPPED);
  await page.evaluate(() => { window.h.sendFails = false; });
  await page.keyboard.press('c');
  expect((await look(page)).sent, 'nothing more without selecting the screen again').toEqual(now.sent);
  await page.locator('canvas').click();
  await page.keyboard.press('d');
  now = await look(page);
  expect(now.status).toContain('Windows sign-in. Your keyboard and mouse now go to this computer.');

  // The host could not type it, so it has closed this screen and opened it again.
  await say(page, 'switch', 2);
  await say(page, 'screen', 2, 2, 'sign_in');
  await picture(page, 2, 2, 2, '#00f');
  await expect.poll(async () => (await look(page)).status).toBe(TYPING_STOPPED);
  await page.keyboard.press('e');
  expect((await look(page)).sent.at(-1)).toBe('ack 2.2 #2');
  await page.locator('canvas').click();
  expect((await look(page)).status).toContain('Your keyboard and mouse now go to this computer.');
});

test('typing is mentioned only where somebody typed', async ({ page }) => {
  const again = async (kind: string): Promise<string> => {
    await say(page, 'switch', 2);
    await say(page, 'screen', 2, 2, kind);
    await picture(page, 2, 2, 2, '#00f');
    await expect.poll(async () => (await look(page)).color).toEqual(blue);
    return (await look(page)).status;
  };
  await control(page, 'sign_in'); // That was a click.
  expect(await again('sign_in')).toBe(PAGE_CHANGED);
  await control(page, 'locked');
  expect(await again('locked')).toBe(CONTROL_STOPPED);
  await control(page, 'locked');
  await page.evaluate(() => { window.h.sendFails = true; });
  await page.keyboard.press('Enter');
  expect((await look(page)).status, 'there is no password box on a lock screen').toBe(CONTROL_STOPPED);
  await control(page, 'sign_in');
  await page.evaluate(() => { window.h.sendFails = true; });
  await page.mouse.down();
  expect((await look(page)).status).not.toBe(TYPING_STOPPED);
});

test('a hidden tab says that control is paused', async ({ page }) => {
  await control(page, 'sign_in');
  await page.evaluate(() => {
    Object.defineProperty(document, 'hidden', { configurable: true, get: () => true });
    document.dispatchEvent(new Event('visibilitychange'));
  });
  expect((await look(page)).status).toBe('Control is paused while this tab is hidden.');
});

test('a device with only a touch screen says that a password needs a keyboard, until there is one', async ({ browser, page }) => {
  const needed = 'Windows sign-in. Typing a password needs a physical keyboard. Sign in from a computer. The person at the computer has no Stop button on this screen. Only you can stop.';
  const context = await browser.newContext({ hasTouch: true, isMobile: true, viewport: { width: 420, height: 800 } });
  try {
    const phone = await context.newPage();
    await control(phone, 'locked');
    expect((await look(phone)).status).not.toContain('physical keyboard');
    await control(phone, 'sign_in');
    expect((await look(phone)).status).toBe(needed);
    await phone.keyboard.press('a');
    const now = await look(phone);
    expect(now.status).toContain('Your keyboard and mouse now go to this computer.');
    expect(now.sent, 'and the first key is sent like every other').toEqual(['input 1.1 #1 5 key', 'input 1.1 #1 6 key']);
  } finally {
    await context.close();
  }
  await control(page, 'sign_in');
  expect((await look(page)).status, 'a computer').not.toContain('physical keyboard');
});

test('keys without a place in the contract are not sent, and nothing typed stays in the page', async ({ page }) => {
  await control(page);
  await page.evaluate(() => {
    const canvas = document.querySelector('canvas')!;
    for (const init of [{ key: 'Dead', keyCode: 222 }, { key: 'Process', keyCode: 65 }, { key: 'Unidentified', keyCode: 65 }, { key: '@', keyCode: 81, ctrlKey: true, altKey: true },
      { key: 'c', keyCode: 67, ctrlKey: true }, { key: 'F1', keyCode: 112 }, { key: 'Meta', keyCode: 91 }, { key: 'x', keyCode: 88, isComposing: true }]) {
      for (const type of ['keydown', 'keyup']) canvas.dispatchEvent(new KeyboardEvent(type, { ...init, bubbles: true } as KeyboardEventInit));
    }
  });
  expect((await look(page)).sent).toEqual([]);
  expect((await look(page)).status).toBe(IMPOSSIBLE);
  const logs: string[] = [];
  page.on('console', (message) => logs.push(message.text()));
  await page.keyboard.type('Zq7!');
  const typed = await page.evaluate(() => window.h.sent.flatMap((it) => it.op === 'input' && it.input.type === 'key' && it.input.down ? [it.input] : []));
  expect(typed.filter((it) => it.vk !== 16)).toEqual([{ type: 'key', key: 'Z', vk: 90, down: true }, { type: 'key', key: 'q', vk: 81, down: true }, { type: 'key', key: '7', vk: 55, down: true }, { type: 'key', key: '!', vk: 49, down: true }]);
  expect(await page.evaluate(() => document.documentElement.outerHTML.includes('Zq7') || /Zq|q7|7!/.test(window.h.status))).toBe(false);
  expect(logs).toEqual([]);
});

test('Stop clears at once and nothing follows it', async ({ page }) => {
  await open(page);
  await say(page, 'switch', 1);
  await say(page, 'screen', 1, 1, 'ordinary', 'local');
  await picture(page, 1, 1, 1, '#f00');
  await expect.poll(async () => (await look(page)).color).toEqual(red);
  await page.locator('canvas').click();
  await page.keyboard.down('a');
  await page.evaluate(() => window.h.view.close());
  const now = await look(page);
  expect(now.color).toBeNull();
  expect(now.sent.at(-1), 'held keys are let go while that is still possible').toContain('release');
  await page.keyboard.up('a');
  await say(page, 'switch', 2);
  await say(page, 'screen', 2, 2);
  await picture(page, 2, 2, 2, '#00f');
  await page.waitForTimeout(100);
  expect(await look(page)).toEqual(now);
});

// ---- the connection part, with the real encryption and a host played by the test

class MemorySocket {
  static readonly OPEN = 1;
  static readonly CONNECTING = 0;
  readyState = 0;
  bufferedAmount = 0;
  onopen?: (() => void) | null;
  onerror?: (() => void) | null;
  onclose?: (() => void) | null;
  onmessage?: ((event: { data: string | ArrayBuffer }) => void) | null;
  readonly sent: Array<string | ArrayBuffer> = [];
  open() { this.readyState = 1; this.onopen?.(); }
  close() { this.readyState = 3; }
  send(data: string | ArrayBuffer) { this.sent.push(data); }
  receive(data: string | ArrayBuffer) { this.onmessage?.({ data }); }
}

interface Marks { readonly bootstrap?: Record<string, unknown>; readonly manifest?: Record<string, unknown> }
const CONSOLE: Marks = { bootstrap: { payload: PAYLOAD_CONSOLE }, manifest: { payload: PAYLOAD_CONSOLE } };

async function connect(run: (world: Awaited<ReturnType<typeof start>>) => void | Promise<void>, console = true, marks: Marks = console ? CONSOLE : {}): Promise<void> {
  await sodium.ready;
  const sockets: MemorySocket[] = [];
  const restore = (['WebSocket', 'location'] as const).map((key) => [key, Object.getOwnPropertyDescriptor(globalThis, key)] as const);
  Object.defineProperty(globalThis, 'WebSocket', { configurable: true, value: class extends MemorySocket { constructor() { super(); sockets.push(this); } } });
  Object.defineProperty(globalThis, 'location', { configurable: true, value: { origin: 'https://viewer.example.com' } });
  try {
    await run(await start(sockets, console, marks));
  } finally {
    sockets[0]?.onerror?.();
    for (const [key, value] of restore) if (value) Object.defineProperty(globalThis, key, value); else Reflect.deleteProperty(globalThis, key);
  }
}

async function start(sockets: MemorySocket[], console: boolean, marks: Marks) {
  const token = (byte: number, size = 32) => Buffer.alloc(size, byte).toString('base64url');
  const viewer = await prepareTunnel('viewer');
  const hostKx = sodium.crypto_kx_keypair();
  const hostSign = sodium.crypto_sign_keypair();
  const authority = sodium.crypto_sign_keypair();
  const scope = { sid: token(1, 16), binding: token(2), purpose: PURPOSE_STAFF, viewerOrigin: 'https://viewer.example.com', hostOrigin: 'https://frontera-host.invalid', hardExpiryMs: Date.now() + 60_000 } as const;
  const sign = (payload: Record<string, unknown>) => signJsonEnvelope(payload, authority.privateKey);
  const messages: ConsoleMessage[] = [];
  let end: TunnelEndStatus | undefined;
  const session = viewer.start({ role: 'viewer', ...scope, sourceOrigin: scope.viewerOrigin, socketTarget: 'wss://viewer.example.com', authorityPublicKey: toBase64Url(authority.publicKey), tickets: { control: token(3), media: token(4) }, ...marks.bootstrap },
    { ...(console ? { staffConsole: { onMessage: (message: ConsoleMessage) => { messages.push(message); } } } : {}), onEnd: (status) => { end = status; } });
  const [control, media] = sockets as [MemorySocket, MemorySocket];
  control.open();
  media.open();
  const manifest = sign({ type: TYPE_MANIFEST, ...scope, viewerKx: viewer.kx, hostKx: toBase64Url(hostKx.publicKey), viewerSign: viewer.sign, hostSign: toBase64Url(hostSign.publicKey), ...marks.manifest });
  control.receive(manifest);
  if (session.state !== 'joining') throw new Error('manifest refused');
  const digestBytes = sodium.crypto_hash_sha256(verifySignedEnvelope(manifest, authority.publicKey)!.bodyBytes);
  const digest = toBase64Url(digestBytes);
  const lease = (role: string, seq: number, nonce: string) => sign({ type: TYPE_LEASE, digest, role, seq, nonce, ttlMs: 3_000, expiresMs: Math.min(Date.now() + 3_000, scope.hardExpiryMs) });
  control.receive(JSON.stringify({ type: 'challenge', nonce: token(5) }));
  control.receive(lease('viewer', 1, token(5)));
  control.receive(JSON.stringify({ type: 'ready' }));
  const keys = sodium.crypto_kx_server_session_keys(hostKx.publicKey, hostKx.privateKey, Buffer.from(viewer.kx, 'base64url'));
  const tx = new RecordStreamTx(new Uint8Array(keys.sharedTx), digestBytes, StreamDirection.HostToViewer, MAX_HOST_MEDIA_BYTES);
  const buffer = (bytes: Uint8Array) => Uint8Array.from(bytes).buffer;
  media.receive(buffer(tx.header));
  media.receive(buffer(tx.encrypt(RecordKind.Ready, 1, encodeUtf8(lease('host', 1, token(6))))!));
  const records = media.sent.filter((data): data is ArrayBuffer => data instanceof ArrayBuffer);
  const rx = RecordStreamRx.open(new Uint8Array(records[0]!), new Uint8Array(keys.sharedRx), digestBytes, StreamDirection.ViewerToHost, MAX_VIEWER_MEDIA_BYTES)!;
  expect(rx.decrypt(new Uint8Array(records[1]!))?.kind).toBe(RecordKind.Ready);
  let read = 2;
  const raw = (kind: RecordKind, payload: Uint8Array) => media.receive(buffer(tx.encrypt(kind, 1, payload)!));
  const screen = (generation: number, mapping: number): ConsoleMessage => ({ op: 'screen', generation, mapping, kind: 'sign_in', coverage: 'milepost', width: 1280, height: 800, control: true });
  return {
    session, messages, raw, screen,
    host: (message: ConsoleMessage) => raw(RecordKind.Frame, encodeConsole(message, 'host')!),
    frame: (generation: number, mapping: number, sequence: number): ConsoleMessage => ({ op: 'frame', generation, mapping, frame: new Uint8Array(id(sequence)), jpeg: new Uint8Array([1, 2, 3]) }),
    answers: () => {
      const list = media.sent.filter((data): data is ArrayBuffer => data instanceof ArrayBuffer).slice(read).map((packet) => rx.decrypt(new Uint8Array(packet))!);
      read += list.length;
      return list.map((record) => {
        const proof = openConsoleProof(record.payload, digestBytes, new Uint8Array(Buffer.from(viewer.sign, 'base64url')));
        expect(proof, 'this viewer has signed it, for this connection').not.toBeNull();
        return { kind: record.kind, message: decodeConsole(proof!.message, 'viewer'), paintedMs: proof!.paintedMs };
      });
    },
    end: () => end,
  };
}

test('the connection carries screens, pictures, answers and input, each in its own record', async () => {
  await connect(({ session, host, frame, screen, messages, answers }) => {
    expect(session.state).toBe('active');
    const first = frame(1, 1, 1) as Extract<ConsoleMessage, { op: 'frame' }>;
    host({ op: 'switch', generation: 1, mapping: 0 });
    host(screen(1, 1));
    host(first);
    expect(messages.map((it) => it.op)).toEqual(['switch', 'screen', 'frame']);
    const about = { generation: 1, mapping: 1, frame: first.frame };
    const press: ConsoleMessage = { op: 'input', ...about, sequence: 1, elapsedMs: 5, input: { type: 'release' } };
    expect(session.sendConsole!(press), 'no input before a picture was answered').toBe(false);
  });
  await connect(({ session, host, frame, screen, messages, answers }) => {
    const first = frame(1, 1, 1) as Extract<ConsoleMessage, { op: 'frame' }>;
    host({ op: 'switch', generation: 1, mapping: 0 });
    host(screen(1, 1));
    host(first);
    const about = { generation: 1, mapping: 1, frame: first.frame };
    expect(session.sendConsole!({ op: 'ack', ...about })).toBe(true);
    expect(session.sendConsole!({ op: 'input', ...about, sequence: 1, elapsedMs: 5, input: { type: 'move', x: 1, y: 2 } })).toBe(true);
    expect(session.sendInput({ type: 'release' }), 'plain input is another payload').toBe(false);
    expect(session.sendConsole!({ op: 'switch', generation: 2, mapping: 0 }), 'the viewer never switches').toBe(false);
    host({ op: 'switch', generation: 2, mapping: 0 });
    expect(session.sendConsole!({ op: 'cleared', ...about })).toBe(true);
    expect(answers().map((it) => [it.kind, it.message?.op])).toEqual([[RecordKind.FrameAck, 'ack'], [RecordKind.Input, 'input'], [RecordKind.FrameAck, 'cleared']]);
    expect(messages).toHaveLength(4);
    session.stop();
    expect(session.sendConsole!({ op: 'cleared', ...about }), 'nothing after Stop').toBe(false);
  });
});

test('every event says how old its picture was when the technician did it', async () => {
  await connect(async ({ session, host, frame, screen, answers }) => {
    const first = frame(1, 1, 1) as Extract<ConsoleMessage, { op: 'frame' }>;
    host({ op: 'switch', generation: 1, mapping: 0 });
    host(screen(1, 1));
    host(first);
    const about = { generation: 1, mapping: 1, frame: first.frame };
    session.sendConsole!({ op: 'ack', ...about });
    const painted = performance.now();
    await new Promise((resolve) => setTimeout(resolve, 120));
    const press = (sequence: number, at?: number) => session.sendConsole!({ op: 'input', ...about, sequence, elapsedMs: sequence, input: { type: 'key', key: 'a', vk: 65, down: true } }, at);
    expect([press(1), press(2, painted + 40), press(3, painted - 500)], 'what was done before the picture was painted is never sent').toEqual([true, true, false]);
    const said = answers();
    expect(said).toHaveLength(3);
    const [ack, now, then] = said.map((it) => it.paintedMs);
    expect(ack, 'a receipt has no age').toBe(0);
    expect(now).toBeGreaterThanOrEqual(115);
    expect(now).toBeLessThan(2_000);
    expect(Math.abs(then! - 40), 'the moment of the key counts, not the one of sending').toBeLessThanOrEqual(2);
    const second = frame(1, 1, 2) as Extract<ConsoleMessage, { op: 'frame' }>; // This one was painted a little before its receipt is sent.
    host(second);
    const drawn = performance.now() - 30;
    const later = { generation: 1, mapping: 1, frame: second.frame };
    expect(session.sendConsole!({ op: 'ack', ...later }, drawn)).toBe(true);
    const send = (at: number) => session.sendConsole!({ op: 'input', ...later, sequence: 3, elapsedMs: 200, input: { type: 'release' } }, at);
    expect([send(drawn - 1), send(drawn + 10)]).toEqual([false, true]);
    expect(answers().map((it) => it.paintedMs), 'its time counts from the paint').toEqual([0, 10]);
  });
});

test('what the viewer signs is what the PC checks', async () => {
  await sodium.ready;
  const hex = (text: string) => new Uint8Array(Buffer.from(text === '-' ? '' : text, 'hex'));
  const lines = readFileSync(fileURLToPath(new URL('../../lab/signin-proof/safety/proof_vectors.txt', import.meta.url)), 'utf8').split(/\r?\n/).filter((line) => line && !line.startsWith('#')).map((line) => line.split(' '));
  const value = (name: string) => hex(lines.find(([kind]) => kind === name)![1]!);
  const pair = sodium.crypto_sign_seed_keypair(value('seed'));
  expect(pair.publicKey).toEqual(value('signer'));
  let good = 0, bad = 0;
  for (const [, name, result, data, painted, inner] of lines.filter(([kind]) => kind === 'proof')) {
    const proof = hex(data!);
    const read = openConsoleProof(proof, value('manifest'), pair.publicKey);
    expect(read !== null, name).toBe(result === 'ok');
    if (!read) { bad++; continue; }
    good++;
    expect([read.paintedMs, read.message], name).toEqual([Number(painted), hex(inner!)]);
    expect(signConsole(read.message, read.paintedMs, value('manifest'), pair.privateKey), name).toEqual(proof);
  }
  expect([good, bad]).toEqual([9, 29]);
  const ack = encodeConsole({ op: 'ack', generation: 1, mapping: 1, frame: new Uint8Array(id(1)) }, 'viewer')!;
  for (const [message, paintedMs, digest] of [[ack, 1, 32], [ack, 0, 31], [ack.slice(1), 0, 32], [ack, -1, 32], [ack, 0.5, 32]] as const) expect(signConsole(message, paintedMs, new Uint8Array(digest), pair.privateKey)).toBeNull();
});

test('the page, the bootstrap and the signed manifest must name the same kind of session', async () => {
  const good = { payload: PAYLOAD_CONSOLE };
  const others: (Record<string, unknown> | undefined)[] = [undefined, { payload: '' }, { payload: null }, { payload: 'console' }, { payload: 'frontera_console_v1' }, { payload: [PAYLOAD_CONSOLE] }, { Payload: PAYLOAD_CONSOLE }, { ...good, more: 1 }];
  const reached = async (console: boolean, marks: Marks): Promise<string> => {
    let state = '';
    try {
      await connect(({ session }) => { state = session.state; }, console, marks);
    } catch (error) {
      state = (error as Error).message; // A refused bootstrap throws before any connection is opened.
    }
    return state;
  };
  expect(await reached(true, { bootstrap: good, manifest: good })).toBe('active');
  expect(await reached(false, {})).toBe('active');
  for (const other of others) {
    expect(await reached(true, { bootstrap: other, manifest: good }), `bootstrap ${JSON.stringify(other)}`).toMatch(/^Not a session that follows the Windows screen$|^Malformed tunnel bootstrap$/);
    expect(await reached(true, { bootstrap: good, manifest: other }), `manifest ${JSON.stringify(other)}`).toBe('manifest refused');
  }
  for (const other of [good, ...others.slice(1)]) {
    expect(await reached(false, { bootstrap: other }), `older kind, bootstrap ${JSON.stringify(other)}`).toBe('Malformed tunnel bootstrap');
    expect(await reached(false, { manifest: other }), `older kind, manifest ${JSON.stringify(other)}`).toBe('manifest refused');
  }
});

test('the connection itself refuses answers and input that do not belong to the right picture', async () => {
  await connect(({ session, host, frame, screen, answers }) => {
    const pictures = [1, 2, 3].map((number) => (frame(1, 1, number) as Extract<ConsoleMessage, { op: 'frame' }>).frame);
    const about = (number: number, generation = 1, mapping = 1) => ({ generation, mapping, frame: pictures[number - 1]! });
    const answer = (op: 'ack' | 'cleared', number: number, generation = 1, mapping = 1) => session.sendConsole!({ op, ...about(number, generation, mapping) });
    let count = 0;
    const press = (number: number, generation = 1, mapping = 1) => session.sendConsole!({ op: 'input', ...about(number, generation, mapping), sequence: ++count, elapsedMs: 1, input: { type: 'release' } });
    const ready = () => session.getSnapshot().canSendInput;
    host({ op: 'switch', generation: 1, mapping: 0 });
    host(screen(1, 1));
    expect([ready(), answer('ack', 1), press(1)], 'nothing came yet').toEqual([false, false, false]);
    host(frame(1, 1, 1));
    expect([answer('ack', 2), answer('ack', 1, 2), answer('ack', 1, 1, 2), answer('cleared', 1), press(1), ready()], 'another picture').toEqual([false, false, false, false, false, false]);
    expect([answer('ack', 1), ready(), press(1), answer('ack', 1)], 'an answer counts once').toEqual([true, true, true, false]);
    host(frame(1, 1, 2));
    expect([press(1), press(2), answer('ack', 2), press(1), press(2)], 'input names the newest painted picture').toEqual([true, false, true, false, true]);
    host(frame(1, 1, 3));
    host({ op: 'switch', generation: 2, mapping: 0 });
    expect([ready(), answer('ack', 3), press(2), press(3), answer('cleared', 2)], 'all of it ends with the screen').toEqual([false, false, false, false, false]);
    expect([answer('cleared', 3), answer('cleared', 3)], 'one receipt').toEqual([true, false]);
    host(screen(2, 2));
    expect([ready(), answer('ack', 3), press(3, 2, 2)]).toEqual([false, false, false]);
    expect(answers().map((it) => it.message?.op)).toEqual(['ack', 'input', 'input', 'ack', 'input', 'cleared']);
    expect(session.state).toBe('active');
  });
});

test('a console message out of order ends the connection', async () => {
  const faults: [string, (world: Awaited<ReturnType<typeof start>>) => void][] = [
    ['a screen before a switch', ({ host, screen }) => host(screen(1, 1))],
    ['the same switch again', ({ host }) => { host({ op: 'switch', generation: 1, mapping: 0 }); host({ op: 'switch', generation: 1, mapping: 0 }); }],
    ['a second screen', ({ host, screen }) => { host({ op: 'switch', generation: 1, mapping: 0 }); host(screen(1, 1)); host(screen(1, 2)); }],
    ['a used screen number', ({ host, screen }) => { host({ op: 'switch', generation: 1, mapping: 0 }); host(screen(1, 5)); host({ op: 'switch', generation: 2, mapping: 0 }); host(screen(2, 5)); }],
    ['a picture between screens', ({ host, frame }) => { host({ op: 'switch', generation: 1, mapping: 0 }); host(frame(1, 1, 1)); }],
    ['a picture of another screen', ({ host, frame, screen }) => { host({ op: 'switch', generation: 2, mapping: 0 }); host(screen(2, 1)); host(frame(1, 1, 1)); }],
    ['two pictures at once', ({ host, frame, screen }) => { host({ op: 'switch', generation: 1, mapping: 0 }); host(screen(1, 1)); host(frame(1, 1, 1)); host(frame(1, 1, 2)); }],
    ['a skipped picture number', ({ host, frame, screen }) => { host({ op: 'switch', generation: 1, mapping: 0 }); host(screen(1, 1)); host(frame(1, 1, 2)); }],
    ['a plain picture', ({ raw }) => raw(RecordKind.Frame, new Uint8Array([...id(1), 1, 2, 3]))],
    ['a message from the wrong side', ({ raw }) => raw(RecordKind.Frame, encodeConsole({ op: 'ack', generation: 1, mapping: 1, frame: new Uint8Array(id(1)) }, 'viewer')!)],
  ];
  for (const [what, act] of faults) await connect((world) => { act(world); expect(world.session.state, what).not.toBe('active'); });
  // Without the choice, the same client still refuses console messages and takes plain pictures.
  await connect(({ session, host }) => { host({ op: 'switch', generation: 1, mapping: 0 }); expect(session.state).not.toBe('active'); }, false);
  await connect(({ session, raw }) => { raw(RecordKind.Frame, new Uint8Array([...id(1), 1, 2, 3])); expect(session.state).toBe('active'); }, false);
});

test('each screen has its own limits, and between screens there is none', async () => {
  const now = performance.now.bind(performance);
  let ahead = 0;
  performance.now = () => now() + ahead;
  try {
    await connect(({ session, host, frame, screen }) => {
      const first = frame(1, 1, 1) as Extract<ConsoleMessage, { op: 'frame' }>;
      host({ op: 'switch', generation: 1, mapping: 0 });
      host(screen(1, 1));
      host(first);
      expect(session.sendConsole!({ op: 'ack', generation: 1, mapping: 1, frame: first.frame })).toBe(true);
      ahead += 2_500;
      expect(session.state, 'a painted picture lasts four seconds').toBe('active');
    });
    await connect(({ session, host, frame, screen }) => {
      host({ op: 'switch', generation: 1, mapping: 0 });
      host(screen(1, 1));
      host(frame(1, 1, 1));
      ahead += 3_600;
      expect(session.state, 'a picture without an answer does not').not.toBe('active');
    });
  } finally {
    performance.now = now;
  }
});
