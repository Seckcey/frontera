import { expect, test, type Page } from '@playwright/test';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { deflateSync } from 'node:zlib';
import { build } from 'esbuild';
import sodium from 'libsodium-wrappers-sumo';
import { openConsoleProof, signConsole } from '../src/staff-console-proof';
import { CONSOLE_LEASE_MS, type ConsoleMessage, decodeConsole, encodeConsole, MAX_SCREEN_DIMENSION, PAYLOAD_CONSOLE, type TileFormat, tileRect } from '../src/staff-console-records';
import { readJpegSize } from '../src/staff-jpeg';
import { type ConsoleNumbers, prepareTunnel, type TunnelEndStatus } from '../src/tunnel-client';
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
  looks: string[];
  size: (number[] | null)[];
  view: { start: () => void; receive: (message: ConsoleMessage) => void; quality: (mode: 'automatic' | 'text' | 'faster') => void; renewed: (at: number) => void; counts: Record<string, number>; close: () => void };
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
        const h = { sent: [], status: '', clears: 0, firstPaints: 0, live: true, paintedAt: 0, sendFails: false, holdDecode: false, bitmaps: { made: 0, closed: 0 }, looks: [], size: [] };
        const decode = window.createImageBitmap.bind(window);
        let held = [];
        window.createImageBitmap = async (blob, options) => {
          const bitmap = await decode(blob, options);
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
          onLook: (look) => { h.looks.push(look); }, onSize: (screen, picture) => { h.size = [screen, picture].map((it) => it && [it.width, it.height]); },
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
async function picture(page: Page, generation: number, mapping: number, sequence: number, color: string, width = 400, height = 250, answered = false, offer = false): Promise<void> {
  await page.evaluate(async ({ generation, mapping, frame, color, width, height, offer }) => {
    const bytes = await window.h.jpeg(width, height, color);
    const at = bytes[3] === 0xe0 ? 4 + new DataView(bytes.buffer).getUint16(4) : 2;
    const jpeg = offer ? new Uint8Array([...bytes.slice(0, at), 255, 254, 0, 10, ...new TextEncoder().encode('FC02-Q=1'), ...bytes.slice(at)]) : bytes;
    window.h.view.receive({ op: 'frame', generation, mapping, frame: new Uint8Array(frame), jpeg });
  }, { generation, mapping, frame: id(sequence), color, width, height, offer });
  if (answered) await expect.poll(async () => (await look(page)).sent.at(-1)).toBe(`ack ${generation}.${mapping} #${sequence}`);
}
// A PNG as Windows writes it: 8 bits for each of red, green and blue, not interlaced, nothing else in it.
function png(width: number, height: number, color: (x: number, y: number) => readonly [number, number, number]): Buffer {
  const rows = Buffer.alloc(height * (1 + 3 * width));
  for (let y = 0; y < height; y++) for (let x = 0; x < width; x++) rows.set(color(x, y), y * (1 + 3 * width) + 1 + 3 * x);
  const crc = (data: Buffer): number => {
    let sum = 0xffff_ffff;
    for (const byte of data) { sum ^= byte; for (let bit = 0; bit < 8; bit++) sum = sum & 1 ? (sum >>> 1) ^ 0xedb8_8320 : sum >>> 1; }
    return (sum ^ 0xffff_ffff) >>> 0;
  };
  const part = (name: string, data: Buffer): Buffer => {
    const all = Buffer.concat([Buffer.alloc(4), Buffer.from(name, 'latin1'), data, Buffer.alloc(4)]);
    all.writeUInt32BE(data.length);
    all.writeUInt32BE(crc(all.subarray(4, 8 + data.length)), 8 + data.length);
    return all;
  };
  const header = Buffer.from([0, 0, 0, 0, 0, 0, 0, 0, 8, 2, 0, 0, 0]);
  header.writeUInt32BE(width);
  header.writeUInt32BE(height, 4);
  return Buffer.concat([Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]), part('IHDR', header), part('IDAT', deflateSync(rows)), part('IEND', Buffer.alloc(0))]);
}

// Every pixel differs from the ones around it, so that nothing can be smoothed, moved or recolored without being noticed.
const noise = (seed: number) => (x: number, y: number): [number, number, number] => {
  let mixed = Math.imul(x + 1, 73_856_093) ^ Math.imul(y + 1, 19_349_663) ^ Math.imul(seed, 83_492_791);
  mixed = Math.imul(mixed ^ (mixed >>> 13), 0x5bd1_e995);
  return [mixed >>> 24, (mixed >>> 16) & 255, (mixed >>> 8) & 255];
};
interface TestTile { readonly index: number; readonly data: Buffer; readonly format?: TileFormat }
async function parts(page: Page, generation: number, mapping: number, sequence: number, base: number, tiles: readonly TestTile[]): Promise<void> {
  await page.evaluate(({ generation, mapping, frame, base, tiles }) => window.h.view.receive({ op: 'tiles', generation, mapping, frame: new Uint8Array(frame), base: new Uint8Array(base),
    tiles: tiles.map((tile) => ({ index: tile.index, format: tile.format, data: Uint8Array.from(atob(tile.data), (letter) => letter.charCodeAt(0)) })) }),
  { generation, mapping, frame: id(sequence), base: id(base), tiles: tiles.map(({ index, data, format }) => ({ index, format: format ?? 'png' as const, data: data.toString('base64') })) });
}
// What is on the canvas in one place of it, as red, green and blue.
const pixels = async (page: Page, left: number, top: number, width: number, height: number): Promise<Buffer> => Buffer.from(await page.evaluate(({ left, top, width, height }) => {
  const data = document.querySelector('canvas')!.getContext('2d')!.getImageData(left, top, width, height).data;
  let text = '';
  for (let at = 0; at < data.length; at += 4) text += String.fromCharCode(data[at]!, data[at + 1]!, data[at + 2]!);
  return btoa(text);
}, { left, top, width, height }), 'base64');
const expected = (width: number, height: number, color: (x: number, y: number) => readonly number[]): Buffer =>
  Buffer.from(Array.from({ length: height }, (_, y) => Array.from({ length: width }, (_, x) => [...color(x, y)])).flat(2));

const look = (page: Page) => page.evaluate(() => ({
  color: window.h.color(), status: window.h.status, sent: window.h.sent.map((it) => `${it.op} ${it.generation}.${it.mapping}${'frame' in it ? ` #${it.frame[7]}` : ''}${'sequence' in it ? ` ${it.sequence} ${it.input.type}` : ''}`),
  open: window.h.bitmaps.made - window.h.bitmaps.closed, firstPaints: window.h.firstPaints,
}));

test('quality waits for a painted desktop, survives a switch and never counts as input', async ({ page }) => {
  await open(page);
  await page.evaluate(() => { window.h.view.start(); window.h.view.renewed(performance.now()); window.h.view.quality('text'); });
  await say(page, 'switch', 1);
  await say(page, 'screen', 1, 1, 'sign_in');
  await picture(page, 1, 1, 1, 'red', 400, 250, true);
  expect((await look(page)).sent).toEqual(['ack 1.1 #1']);
  await say(page, 'switch', 2);
  await say(page, 'screen', 2, 2, 'ordinary', 'local');
  await picture(page, 2, 2, 2, 'blue', 400, 250, false, true);
  await expect.poll(async () => (await look(page)).sent.slice(-2)).toEqual(['ack 2.2 #2', 'quality 2.2 #2']);
  await say(page, 'switch', 3);
  await say(page, 'screen', 3, 3, 'ordinary', 'local');
  await picture(page, 3, 3, 3, 'red', 400, 250, true); // No quality offer.
  await page.evaluate(() => window.h.view.quality('text'));
  await picture(page, 3, 3, 4, 'blue', 400, 250, true, true); // A later comment cannot negotiate.
  expect((await look(page)).sent.slice(-2)).toEqual(['ack 3.3 #3', 'ack 3.3 #4']);
  await say(page, 'switch', 4);
  await say(page, 'screen', 4, 4, 'ordinary', 'local');
  await picture(page, 4, 4, 5, 'blue', 400, 250, false, true);
  await expect.poll(async () => (await look(page)).sent.slice(-2)).toEqual(['ack 4.4 #5', 'quality 4.4 #5']);
  await page.evaluate(() => { window.h.view.quality('faster'); window.h.view.quality('faster'); window.h.view.quality('automatic'); });
  expect(await page.evaluate(() => window.h.sent.flatMap(it => it.op === 'quality' ? [it.quality] : []))).toEqual(['text', 'text', 'faster', 'automatic']);
  expect((await look(page)).sent.some(word => word.startsWith('input'))).toBe(false);
});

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
  expect(now.status, 'nobody goes on with half a password').toBe(CHANGED_WHILE_TYPING);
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
    const answered = what !== 'an answer that cannot be sent';
    expect(now.sent.slice(before), `${what}: the screen begins again, and the last picture that came says which one`).toEqual(answered ? ['resync 1.1 #2'] : []);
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

// 1000 x 100 has four tiles, and the ones at the right and at the bottom are smaller: 512 and 488 wide, 64 and 36 high.
const place = (index: number) => tileRect(1_000, 100, index)!;
const tile = (index: number, seed = index + 1): TestTile => ({ index, data: png(place(index).width, place(index).height, noise(seed)) });
const isNoise = async (page: Page, index: number, seed = index + 1): Promise<boolean> =>
  (await pixels(page, place(index).left, place(index).top, place(index).width, place(index).height)).equals(expected(place(index).width, place(index).height, noise(seed)));
const shade = async (page: Page, left: number, top: number): Promise<number[]> => [...await pixels(page, left, top, 1, 1)].map((part) => Math.round(part / 64));
async function desktop(page: Page, width = 500, height = 50): Promise<void> {
  await open(page);
  await say(page, 'switch', 1);
  await say(page, 'screen', 1, 1, 'ordinary', 'local', 1_000, 100);
  await picture(page, 1, 1, 1, '#f00', width, height);
  await expect.poll(async () => (await look(page)).color).toEqual(red);
}

test('tiles land pixel for pixel where they belong, and all of them have one receipt', async ({ page }) => {
  await desktop(page);
  const size = () => page.evaluate(() => window.h.size);
  expect(await size(), 'the desktop is kept at its own size, also under a smaller picture').toEqual([[1_000, 100], [500, 50]]);
  expect(await page.evaluate(() => { const { width, height } = document.querySelector('canvas')!; return [width, height]; })).toEqual([1_000, 100]);

  await parts(page, 1, 1, 2, 1, [tile(0), tile(3)]);
  await expect.poll(async () => (await look(page)).sent).toEqual(['ack 1.1 #1', 'ack 1.1 #2']);
  expect([await isNoise(page, 0), await isNoise(page, 3)]).toEqual([true, true]);
  expect([await shade(page, 520, 10), await shade(page, 10, 80)], 'the ones beside them are as they were').toEqual([red, red]);
  expect(await size(), 'two are still missing').toEqual([[1_000, 100], [500, 50]]);

  await parts(page, 1, 1, 3, 2, [tile(1), tile(2)]);
  await expect.poll(async () => (await look(page)).sent.at(-1)).toBe('ack 1.1 #3');
  for (const index of [0, 1, 2, 3]) expect(await isNoise(page, index), `tile ${index}`).toBe(true);
  expect(await size(), 'now it is as sharp as on the computer').toEqual([[1_000, 100], [1_000, 100]]);

  await parts(page, 1, 1, 4, 3, [tile(2, 77)]);
  await expect.poll(async () => (await look(page)).sent.at(-1)).toBe('ack 1.1 #4');
  expect([await isNoise(page, 2, 77), await isNoise(page, 1), await isNoise(page, 3)], 'one that changes leaves the others').toEqual([true, true, true]);
  const now = await look(page);
  expect([now.open, now.firstPaints]).toEqual([0, 1]);

  await picture(page, 1, 1, 5, '#00f', 1_000, 100); // A whole one again, for example after scrolling.
  await expect.poll(async () => (await look(page)).color).toEqual(blue);
});

test('what Windows has written as a PNG and as a JPEG tile is shown', async ({ page }) => {
  const vectors = readFileSync(fileURLToPath(new URL('../../native/staff_console_vectors.txt', import.meta.url)), 'utf8').split(/\r?\n/);
  const real = decodeConsole(new Uint8Array(Buffer.from(vectors.find((line) => line.startsWith('message tiles-from-windows '))!.split(' ')[4]!, 'hex')), 'host');
  if (real?.op !== 'tiles') throw new Error('The tiles from Windows are missing');
  expect(real.tiles.map((one) => one.format)).toEqual(['png', 'jpeg']);
  await open(page);
  await say(page, 'switch', 1);
  await say(page, 'screen', 1, 1, 'ordinary', 'local', 1_920, 1_080);
  await picture(page, 1, 1, 1, '#f00', 120, 67);
  await expect.poll(async () => (await look(page)).color).toEqual(red);
  await parts(page, 1, 1, 2, 1, real.tiles.map((one) => ({ ...one, data: Buffer.from(one.data) })));
  await expect.poll(async () => (await look(page)).sent).toEqual(['ack 1.1 #1', 'ack 1.1 #2']);
});

test('nobody ever sees a picture that is only half there', async ({ page }) => {
  for (const moment of ['finished', 'switch', 'close', 'offline'] as const) {
    await desktop(page);
    await page.evaluate(() => { window.h.holdDecode = true; });
    await parts(page, 1, 1, 2, 1, [tile(0), tile(1)]);
    await expect.poll(() => page.evaluate(() => window.h.bitmaps.made)).toBe(2);
    await page.evaluate(() => window.h.releaseDecode()); // The first one is in its place now, and the second one is not.
    await expect.poll(() => page.evaluate(() => window.h.bitmaps.made)).toBe(3);
    expect(await shade(page, 10, 10), moment).toEqual(red);
    expect((await look(page)).sent, moment).toEqual(['ack 1.1 #1']);
    if (moment === 'switch') await say(page, 'switch', 2);
    if (moment === 'close') await page.evaluate(() => window.h.view.close());
    if (moment === 'offline') await page.evaluate(() => { window.h.live = false; });
    await page.evaluate(() => { window.h.holdDecode = false; window.h.releaseDecode(); });
    await expect.poll(async () => (await look(page)).open, moment).toBe(0);
    if (moment === 'finished') {
      await expect.poll(async () => (await look(page)).sent).toEqual(['ack 1.1 #1', 'ack 1.1 #2']);
      expect([await isNoise(page, 0), await isNoise(page, 1)]).toEqual([true, true]);
      continue;
    }
    await expect.poll(async () => (await look(page)).color, moment).toBeNull();
    expect((await look(page)).sent.filter((it) => it.startsWith('ack')), moment).toEqual(['ack 1.1 #1']);
    if (moment === 'switch') expect((await look(page)).sent.at(-1)).toBe('cleared 1.1 #2');
  }
});

test('every tile is looked at before one of them is decoded, and a lost picture is asked for once', async ({ page }) => {
  const good = tile(0);
  const cut = tile(1).data;
  const wrong: [string, TestTile, number][] = [ // The last number: how many of them the browser decodes.
    ['the size of another tile', { index: 1, data: good.data }, 0], ['a JPEG that says PNG', { index: 1, data: Buffer.from([255, 216, 255, 192]) }, 0],
    ['a PNG that says JPEG', { ...tile(1), format: 'jpeg' }, 0], ['beyond the screen', { index: 4, data: good.data }, 0],
    ['pixels that are broken', { index: 1, data: Buffer.concat([cut.subarray(0, 60), Buffer.alloc(cut.length - 72, 1), cut.subarray(-12)]) }, 1],
  ];
  for (const [what, bad, decoded] of wrong) {
    await desktop(page);
    await page.locator('canvas').click();
    await page.keyboard.down('a');
    const before = (await look(page)).sent.length;
    await parts(page, 1, 1, 2, 1, [good, bad]);
    await expect.poll(async () => (await look(page)).color, what).toBeNull();
    let now = await look(page);
    expect(now.sent.slice(before).map((it) => it.replace(/ \d+ /, ' ')), what).toEqual(['input 1.1 #1 release', 'resync 1.1 #2']);
    expect([await page.evaluate(() => window.h.bitmaps.made), now.open], what).toEqual([1 + decoded, 0]);
    expect(now.status).toBe('Waiting for remote screen…');
    await page.keyboard.up('a');

    // The new beginning is a whole picture. If that one cannot be shown either, nobody goes on asking.
    await say(page, 'switch', 2);
    await say(page, 'screen', 2, 2, 'ordinary', 'local', 1_000, 100);
    await picture(page, 2, 2, 3, '#f00', 333, 33);
    await expect.poll(() => page.evaluate(() => window.h.view.counts.failed)).toBe(2);
    now = await look(page);
    expect(now.sent.slice(before).filter((it) => !it.startsWith('input')), what).toEqual(['resync 1.1 #2', 'cleared 1.1 #2']);
    await say(page, 'switch', 3);
    await say(page, 'screen', 3, 3, 'ordinary', 'local', 1_000, 100);
    await picture(page, 3, 3, 4, '#f00', 1_000, 100);
    await expect.poll(async () => (await look(page)).sent.at(-1), 'a good one is simply shown').toBe('ack 3.3 #4');
  }
});

test('tiles have nothing to go on without a whole picture of the same screen', async ({ page }) => {
  await open(page);
  await say(page, 'switch', 1);
  await say(page, 'screen', 1, 1, 'ordinary', 'local', 1_000, 100);
  await parts(page, 1, 1, 2, 1, [tile(0)]);
  await expect.poll(async () => (await look(page)).sent).toEqual(['resync 1.1 #2']);
  expect([(await look(page)).color, await page.evaluate(() => window.h.bitmaps.made)]).toEqual([null, 0]);
});

test('a canvas that the browser loses is asked for again', async ({ page }) => {
  await desktop(page);
  await page.evaluate(() => { document.querySelector('canvas')!.dispatchEvent(new Event('contextlost')); });
  const now = await look(page);
  expect([now.color, now.sent]).toEqual([null, ['ack 1.1 #1', 'resync 1.1 #1']]);
});

test('the smallest pictures that the host can send are shown', async ({ page }) => {
  let turn = 0;
  await open(page);
  for (const [width, height, small, low] of [[1_920, 1_080, 360, 202], [1_920, 1_080, 240, 135], [1_920, 1_080, 120, 67], [1_920, 1_080, 64, 36], [1_080, 1_920, 36, 64], [2_560, 1_080, 64, 27],
    [1_024, 768, 64, 48], [16_384, 100, 64, 1], [40, 30, 40, 30], [1_000, 1_000, 48, 48], [1_366, 768, 256, 144]] as const) {
    turn++;
    await say(page, 'switch', turn);
    await say(page, 'screen', turn, turn, 'locked', 'milepost', width, height);
    await picture(page, turn, turn, turn, '#f00', small, low);
    await expect.poll(async () => (await look(page)).sent.at(-1), `${width} x ${height} as ${small} x ${low}`).toBe(`ack ${turn}.${turn} #${turn}`);
  }
  for (const [small, low] of [[64, 48], [65, 36], [63, 36], [1_536, 864], [64, 35]] as const) {
    turn++;
    await say(page, 'switch', turn);
    await say(page, 'screen', turn, turn, 'locked', 'milepost', 1_920, 1_080);
    await picture(page, turn, turn, turn, '#f00', small, low);
    await expect.poll(() => page.evaluate(() => window.h.view.counts.failed), `${small} x ${low}`).toBe(turn - 11);
  }
});

// The clock only moves when the test says so.
async function still(page: Page): Promise<void> {
  await page.clock.install({ time: 1_000 });
  await page.clock.pauseAt(2_000);
}
const looks = (page: Page) => page.evaluate(() => window.h.looks);
// A picture while the clock stands still. The page waits a moment before it answers when somebody is typing.
async function next(page: Page, sequence: number, color = '#00f', screen = 1): Promise<void> {
  await picture(page, screen, screen, sequence, color);
  await expect.poll(async () => {
    await page.clock.runFor(8);
    return (await look(page)).sent.at(-1);
  }).toBe(`ack ${screen}.${screen} #${sequence}`);
}
async function controlStill(page: Page, kind = 'ordinary'): Promise<void> {
  await open(page);
  await still(page);
  await say(page, 'switch', 1);
  await say(page, 'screen', 1, 1, kind, kind === 'ordinary' ? 'local' : 'milepost');
  await next(page, 1, '#f00');
  await page.locator('canvas').click();
  await next(page, 2, '#f00'); // From this one on the time counts.
  await page.evaluate(() => { window.h.sent.length = 0; window.h.looks.length = 0; });
}

test('sleep with a paused monotonic clock covers the picture and suspends input until renewal', async ({ page }) => {
  await controlStill(page);
  await renew(page);
  await page.clock.setSystemTime(20_000);
  await page.keyboard.press('a');
  expect(await inputs(page)).toEqual([]);
  expect((await looks(page)).at(-1)).toBe('covered');
  await renew(page);
  expect((await looks(page)).at(-1)).toBe('live');
});

test('the desktop stays clear for five seconds and stops taking input after 1.5 seconds', async ({ page }) => {
  await controlStill(page);
  const active = (await look(page)).status;
  expect(active).toBe('Desktop. Your keyboard and mouse now go to this computer. Esc releases them.');
  await page.keyboard.down('a');
  await page.mouse.down();
  await page.evaluate(() => { window.h.sent.length = 0; });
  const focused = () => page.evaluate(() => document.activeElement === document.querySelector('canvas'));

  await page.clock.runFor(1_480);
  expect([(await look(page)).status, await looks(page), (await look(page)).sent]).toEqual([active, [], []]);
  await page.clock.runFor(20);
  let now = await look(page);
  expect([now.status, now.color, now.sent.map((it) => it.split(' ').at(-1)), await looks(page)], 'what is held is let go, once').toEqual([active, red, ['release'], []]);
  await page.keyboard.up('a');
  await page.keyboard.press('b');
  await page.mouse.up();
  await page.mouse.move(120, 80);
  await page.mouse.wheel(0, 120);
  await page.keyboard.down('c');
  expect((await look(page)).sent).toHaveLength(1);
  expect((await look(page)).status).toBe(MISSED);
  const last = await page.evaluate(() => window.h.paintedAt);
  await to(page, last + 4_999);
  expect([await looks(page), (await look(page)).color]).toEqual([[], red]);
  await to(page, last + 5_000);
  expect([await looks(page), (await look(page)).status, await focused()]).toEqual([['covered'], SLOW, true]);

  // The picture that was on its way is painted under the cover and answered. It shows how the computer was before.
  await page.clock.runFor(700);
  await next(page, 3);
  expect([await looks(page), (await look(page)).status, (await look(page)).color]).toEqual([['covered'], SLOW, blue]);
  await page.keyboard.press('d');
  await page.clock.runFor(200);
  await next(page, 4, '#f00');
  expect(await looks(page)).toEqual(['covered', 'live']);
  now = await look(page);
  expect([now.status, await focused(), now.sent.map((it) => it.split(' ')[0])], 'without a click, and nothing is typed later').toEqual([active, true, ['input', 'ack', 'ack']]);

  // What was held down all the time does nothing any more. What is done now goes on counting where it was.
  await page.clock.runFor(5);
  await page.keyboard.down('c'); // The browser repeats it.
  await page.keyboard.up('c');
  expect((await look(page)).sent).toHaveLength(3);
  await page.keyboard.press('e');
  const keys = (await look(page)).sent.slice(3);
  expect(keys.map((it) => it.split(' ').at(-1))).toEqual(['key', 'key']);
  const released = Number(now.sent[0]!.split(' ')[3]);
  expect(keys.map((it) => Number(it.split(' ')[3])), 'no number is missing').toEqual([released + 1, released + 2]);
  expect(await page.evaluate(() => window.h.view.counts)).toMatchObject({ slow: 0, covered: 1, restarts: 0, failed: 0 });
});

test('after a silence only a picture that follows its receipt at once shows the desktop as it is', async ({ page }) => {
  await controlStill(page);
  await page.clock.runFor(5_000);
  for (const [sequence, wait] of [[3, 0], [4, 1_000], [5, 1_300]] as const) { // The line is still bad.
    await page.clock.runFor(wait);
    await next(page, sequence);
    expect(await looks(page)).toEqual(['covered']);
  }
  await page.clock.runFor(900);
  await next(page, 6);
  expect(await looks(page)).toEqual(['covered', 'live']);
  await page.clock.runFor(1_500);
  expect(await looks(page), 'and the next silence is quiet too').toEqual(['covered', 'live']);
});

test('what was done during the silence is not typed when the browser hands it over later', async ({ page }) => {
  await controlStill(page);
  await page.clock.runFor(2_000);
  const during = await page.evaluate(() => performance.now());
  await next(page, 3);
  await page.clock.runFor(100);
  await next(page, 4);
  const before = await page.evaluate(() => performance.now());
  await page.clock.runFor(10);
  expect(await looks(page)).toEqual([]);
  const press = (at: number | null) => page.evaluate((at) => {
    const event = new KeyboardEvent('keydown', { key: 'x', keyCode: 88, bubbles: true, cancelable: true } as KeyboardEventInit);
    if (at !== null) Object.defineProperty(event, 'timeStamp', { value: at });
    document.querySelector('canvas')!.dispatchEvent(event);
    return window.h.sent.filter((it) => it.op === 'input').length;
  }, at);
  expect([await press(during), await press(before - 20), await press(null)]).toEqual([0, 0, 1]);
});

test('late timers of the browser give nobody more time', async ({ page }) => {
  await control(page);
  await page.evaluate(() => {
    const real = performance.now.bind(performance);
    performance.now = () => real() + 1_500; // No timer has run yet.
  });
  await page.keyboard.press('a');
  expect((await look(page)).sent.filter((it) => it.endsWith('key'))).toEqual([]);
  expect((await look(page)).status).toBe(MISSED);
});

for (const kind of ['sign_in', 'locked'] as const) {
  test(`on a protected screen a silence needs a new beginning, a look and a click (${kind})`, async ({ page }) => {
    await controlStill(page, kind);
    await page.keyboard.press('Enter');
    await page.evaluate(() => { window.h.sent.length = 0; });
    await page.clock.runFor(1_480);
    expect((await look(page)).sent).toEqual([]);
    await page.clock.runFor(20);
    expect([(await look(page)).sent, await looks(page), (await look(page)).status]).toEqual([['resync 1.1 #2'], ['slow'], SLOW]);
    await page.clock.runFor(1_500);
    await picture(page, 1, 1, 3, '#00f'); // It was on its way already.
    await page.clock.runFor(50);
    expect([(await look(page)).sent, (await look(page)).color, await looks(page)], 'not painted, not answered').toEqual([['resync 1.1 #2'], red, ['slow', 'covered']]);

    await say(page, 'switch', 2);
    expect([(await look(page)).sent.at(-1), (await look(page)).status, (await look(page)).color]).toEqual(['cleared 1.1 #3', SLOW, null]);
    await say(page, 'screen', 2, 2, kind);
    expect([await looks(page), (await look(page)).status], 'the cover stays until there is something to see').toEqual([['slow', 'covered'], SLOW]);
    await next(page, 4, '#f00', 2);
    expect(await looks(page)).toEqual(['slow', 'covered', 'live']);
    expect((await look(page)).status).toBe(CHECK_SIGN_IN);
    await page.keyboard.press('Enter');
    expect((await look(page)).sent.at(-1), 'nothing without a click').toBe('ack 2.2 #4');
    await page.clock.runFor(5);
    await page.locator('canvas').click();
    await page.keyboard.press('Enter');
    expect((await look(page)).sent.at(-1)).toBe('input 2.2 #4 6 key');
    expect((await look(page)).status).toMatch(/Esc releases/);
  });
}

test('a first sign-in picture that is late is not a reason to begin again, but a second silence is', async ({ page }) => {
  await open(page);
  await still(page);
  await say(page, 'switch', 1);
  await say(page, 'screen', 1, 1, 'sign_in');
  await page.clock.runFor(1_600);
  expect([(await look(page)).sent, (await look(page)).status]).toEqual([[], SLOW]);
  await next(page, 1, '#f00');
  expect((await looks(page)).at(-1)).toBe('slow');
  await page.clock.runFor(1_400);
  expect((await look(page)).sent).toEqual(['ack 1.1 #1']);
  await page.clock.runFor(100);
  expect([(await look(page)).sent, (await looks(page)).at(-1)]).toEqual([['ack 1.1 #1', 'resync 1.1 #1'], 'covered']);
});

test('a switch during the quiet interval still clears the desktop immediately', async ({ page }) => {
  await controlStill(page);
  await page.clock.runFor(1_600);
  await say(page, 'switch', 2);
  expect([(await look(page)).color, (await look(page)).sent, await looks(page)]).toEqual([null, ['cleared 1.1 #2'], []]);
});

test('a screen that the line kept away says after three seconds what else it can be', async ({ page }) => {
  await controlStill(page);
  await page.clock.runFor(5_100);
  await say(page, 'switch', 2);
  expect([(await looks(page)).at(-1), (await look(page)).status]).toEqual(['covered', SLOW]);
  await page.clock.runFor(3_000);
  expect([(await looks(page)).at(-1), (await look(page)).status]).toEqual(['live', "Waiting for the computer's screen. Something may be covering its Stop button. Windows may also be showing an administrator prompt, which only somebody at the computer can answer."]);
  await page.evaluate(() => window.h.view.close());
  expect((await looks(page)).at(-1)).toBe('live');
});

// The clock of the page, and forward to one moment of it.
const clock = (page: Page) => page.evaluate(() => performance.now());
async function to(page: Page, at: number): Promise<void> {
  const left = at - await clock(page);
  if (left > 0) await page.clock.runFor(Math.ceil(left));
}
const renew = (page: Page): Promise<number> => page.evaluate(() => { const now = performance.now(); window.h.view.renewed(now); return now; });
const MISSED = 'Input paused. That action was not sent.';
const hostPauses = (page: Page, paused: boolean, mapping = 1) => page.evaluate(({ paused, mapping }) => window.h.view.receive({ op: 'paused', generation: 1, mapping, paused }), { paused, mapping });
const inputs = async (page: Page): Promise<string[]> => (await look(page)).sent.filter((it) => it.startsWith('input')).map((it) => it.split(' ').at(-1)!);

test('pictures go on and the own renewals do not: typing waits, and the technician is told in one sentence', async ({ page }) => {
  await controlStill(page);
  const active = (await look(page)).status;
  const began = await renew(page);
  await page.keyboard.down('a');
  await page.evaluate(() => { window.h.sent.length = 0; });
  for (const [sequence, at] of [[3, 500], [4, 1_000], [5, 1_400]] as const) { await to(page, began + at); await next(page, sequence); }
  await to(page, began + 1_490);
  expect([await inputs(page), await looks(page), (await look(page)).status]).toEqual([[], [], active]);
  await to(page, began + 1_500);
  expect([await inputs(page), await looks(page)], 'what is held is let go at once').toEqual([['release'], []]);
  await page.keyboard.up('a');
  await page.keyboard.press('b');
  await page.keyboard.down('c');
  await page.mouse.move(130, 90);
  await page.mouse.wheel(0, 120);
  expect(await inputs(page)).toEqual(['release']);
  await to(page, began + 1_901);
  expect([await looks(page), (await look(page)).status, (await look(page)).color], 'the picture is new and stays as it is').toEqual([[], MISSED, blue]);
  await to(page, began + 2_300);
  await next(page, 6);
  expect(await looks(page)).toEqual([]);

  await renew(page);
  await page.clock.runFor(100);
  expect(await looks(page), 'first one more picture').toEqual([]);
  await next(page, 7);
  expect([await looks(page), (await look(page)).status, await inputs(page)]).toEqual([[], active, ['release']]);
  await page.clock.runFor(5);
  await page.keyboard.down('c'); // The browser repeats it.
  await page.keyboard.up('c');
  await page.keyboard.press('e');
  expect(await inputs(page)).toEqual(['release', 'key', 'key']);
  const numbers = (await look(page)).sent.filter((it) => it.startsWith('input')).map((it) => Number(it.split(' ')[3]));
  expect(numbers, 'no number is missing').toEqual([numbers[0]!, numbers[0]! + 1, numbers[0]! + 2]);
  expect(await page.evaluate(() => window.h.view.counts)).toMatchObject({ paused: 0, slow: 0, covered: 0, restarts: 0 });
});

test('a screen that begins while the own renewals are silent takes nothing until they are back', async ({ page }) => {
  await controlStill(page);
  const began = await renew(page);
  await to(page, began + 1_000);
  await say(page, 'switch', 2);
  await to(page, began + 1_600);
  await say(page, 'screen', 2, 2, 'ordinary', 'local');
  for (const sequence of [3, 4]) { await next(page, sequence, '#f00', 2); await page.clock.runFor(300); }
  await page.locator('canvas').click();
  await page.keyboard.press('a');
  expect(await inputs(page)).toEqual([]);
  await renew(page);
  await next(page, 5, '#f00', 2);
  await page.clock.runFor(5);
  await page.keyboard.press('b');
  expect(await inputs(page)).toEqual(['key', 'key']);
});

test('a five-second input-only pause explains itself without covering a fresh picture', async ({ page }) => {
  await controlStill(page);
  await hostPauses(page, true);
  const start = await clock(page);
  for (let frame = 3; frame <= 7; ++frame) {
    await to(page, start + 900 * (frame - 2));
    await next(page, frame);
  }
  await to(page, start + 4_999);
  expect(await looks(page)).toEqual([]);
  await to(page, start + 5_000);
  expect([await looks(page), (await look(page)).status]).toEqual([['paused'], PAUSED]);
  await hostPauses(page, false);
  expect(await looks(page)).toEqual(['paused', 'live']);
});

test('while the host says that it does not listen, nothing is sent or kept', async ({ page }) => {
  await controlStill(page);
  const active = (await look(page)).status;
  await page.clock.runFor(850);
  await next(page, 3);
  await page.clock.runFor(700); // Even the click to focus is outside the warning window.
  await hostPauses(page, true);
  await page.clock.runFor(300);
  await hostPauses(page, false);
  expect([await looks(page), (await look(page)).status], 'one that is over in a moment is nothing to mention').toEqual([[], active]);

  await page.clock.runFor(5);
  await page.keyboard.down('a');
  await page.mouse.down();
  await page.evaluate(() => { window.h.sent.length = 0; });
  await hostPauses(page, true);
  expect((await look(page)).status).toBe('Some input did not arrive. Check the remote screen.');
  const during = await clock(page);
  await page.keyboard.up('a');
  await page.mouse.up();
  await page.keyboard.press('b');
  await page.keyboard.down('c');
  await page.clock.runFor(400);
  expect([await inputs(page), await looks(page), (await look(page)).status], 'not even a release: the host has let go already').toEqual([[], [], MISSED]);
  await hostPauses(page, false, 2);
  expect(await looks(page), 'that was about another screen').toEqual([]);
  await hostPauses(page, false);
  expect([await looks(page), (await look(page)).status, await inputs(page)]).toEqual([[], 'Some input did not arrive. Check the remote screen.', []]);
  await page.clock.runFor(5);
  await page.keyboard.down('c');
  await page.keyboard.up('c');
  await page.evaluate((at) => {
    const event = new KeyboardEvent('keydown', { key: 'x', keyCode: 88, bubbles: true, cancelable: true } as KeyboardEventInit);
    Object.defineProperty(event, 'timeStamp', { value: at });
    document.querySelector('canvas')!.dispatchEvent(event);
  }, during);
  expect(await inputs(page), 'nothing of it is typed later').toEqual([]);
  await page.keyboard.press('e');
  expect(await inputs(page)).toEqual(['key', 'key']);
});

test('after a silence the picture is back first, and typing only when the host has said so', async ({ page }) => {
  await controlStill(page);
  const active = (await look(page)).status;
  await page.clock.runFor(5_100);
  await hostPauses(page, true); // It has said this long ago.
  await next(page, 3);
  await page.clock.runFor(100);
  await next(page, 4);
  await page.keyboard.press('a');
  expect([await looks(page), await inputs(page), (await look(page)).status], 'control still awaits the host').toEqual([['covered', 'live'], [], MISSED]);
  await page.clock.runFor(60);
  await hostPauses(page, false);
  await page.clock.runFor(5);
  await page.keyboard.press('b');
  expect([await looks(page), await inputs(page), (await look(page)).status]).toEqual([['covered', 'live'], ['key', 'key'], active]);
});

test('on a sign-in page silent renewals need a new beginning as well, and only one', async ({ page }) => {
  await controlStill(page, 'sign_in');
  const began = await renew(page);
  await page.keyboard.press('a');
  await page.evaluate(() => { window.h.sent.length = 0; });
  for (const [sequence, at] of [[3, 700], [4, 1_300]] as const) { await to(page, began + at); await next(page, sequence); }
  await to(page, began + 1_490);
  expect((await look(page)).sent.at(-1)).toBe('ack 1.1 #4');
  await to(page, began + 1_500);
  expect((await look(page)).sent.at(-1)).toBe('resync 1.1 #4');
  await page.keyboard.press('b');
  await say(page, 'switch', 2);
  await say(page, 'screen', 2, 2, 'sign_in');
  for (const sequence of [5, 6, 7]) { await next(page, sequence, '#f00', 2); await page.clock.runFor(400); } // The renewals are still silent.
  expect((await look(page)).sent.filter((it) => it.startsWith('resync'))).toEqual(['resync 1.1 #4']);
  await renew(page);
  await next(page, 8, '#f00', 2);
  expect((await look(page)).status).toBe(CHECK_SIGN_IN);
  await page.clock.runFor(5);
  await page.keyboard.press('c');
  expect(await inputs(page), 'nothing without a click').toEqual([]);
  await page.locator('canvas').click();
  await page.keyboard.press('c');
  expect(await inputs(page)).toEqual(['move', 'button', 'move', 'button', 'key', 'key']);
});

for (const kind of ['sign_in', 'locked'] as const) {
  test(`a click that Windows answers between down and up leaves nothing behind (${kind})`, async ({ page }) => {
    await control(page, kind);
    await page.evaluate(() => { window.h.sent.length = 0; });
    await page.mouse.down();
    await page.mouse.up();
    await page.locator('button').focus();
    expect(await inputs(page), 'one click, and nothing is held after it').toEqual(['move', 'button', 'move', 'button']);

    await page.locator('canvas').hover();
    await page.mouse.down(); // For the computer this is the whole click.
    expect(await inputs(page)).toEqual(['move', 'button', 'move', 'button', 'move', 'button']);
    await say(page, 'switch', 2);
    await say(page, 'screen', 2, 2, 'sign_in');
    await picture(page, 2, 2, 2, '#00f', 400, 250, true);
    await page.mouse.up();
    await page.mouse.move(150, 100);
    expect((await look(page)).sent.slice(-2), 'the next screen gets neither the up nor a release').toEqual(['cleared 1.1 #1', 'ack 2.2 #2']);
    await page.locator('canvas').click();
    expect((await look(page)).sent.slice(-4)).toEqual(['input 2.2 #2 1 move', 'input 2.2 #2 2 button', 'input 2.2 #2 3 move', 'input 2.2 #2 4 button']);
  });
}

test('a screen that may only be looked at says so and takes nothing', async ({ page }) => {
  await open(page);
  await say(page, 'switch', 1);
  await page.evaluate(() => window.h.view.receive({ op: 'screen', generation: 1, mapping: 1, kind: 'ordinary', coverage: 'local', width: 400, height: 250, control: false }));
  await picture(page, 1, 1, 1, '#f00');
  await expect.poll(async () => (await look(page)).color).toEqual(red);
  await page.locator('canvas').click();
  await page.keyboard.press('a');
  await page.mouse.wheel(0, 120);
  expect([(await look(page)).sent, (await look(page)).status]).toEqual([['ack 1.1 #1'], 'Viewing only. Release the keyboard and mouse buttons to restore control.']);
  await say(page, 'switch', 2); // A moment later it may be controlled, and that is another screen.
  await say(page, 'screen', 2, 2, 'ordinary', 'local');
  await picture(page, 2, 2, 2, '#f00');
  await expect.poll(async () => (await look(page)).status).toBe('Desktop. Click the screen to control it.');
});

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
  const covered = "Waiting for the computer's screen. Something may be covering its Stop button.";
  const asleep = `${covered} Its display may also be asleep.`;
  expect(await status()).toBe(asleep);
  let turn = 0;
  for (const [kind, coverage, text] of [
    ['locked', 'milepost', asleep],
    ['ordinary', 'local', `${covered} Windows may also still be getting the next screen ready.`],
    ['sign_in', 'milepost', `${covered} Windows may also be showing an administrator prompt, which only somebody at the computer can answer.`],
  ] as const) {
    turn++;
    await say(page, 'switch', turn);
    expect(await status()).toBe('Switching screens…');
    await page.clock.runFor(3_100);
    expect(await status()).toBe(text);
    await say(page, 'screen', turn, turn, kind, coverage);
    expect(await status()).toBe('Waiting for remote screen…');
    await page.clock.runFor(3_100);
    expect(await status(), 'a screen that came ends the wait, and now it is the picture that is missing').toBe(SLOW);
    await page.evaluate(() => { window.h.looks.length = 0; });
    for (const sequence of [turn * 2 - 1, turn * 2]) await picture(page, turn, turn, sequence, '#f00', 400, 250, true); // The first one was on its way for too long.
    await expect.poll(status).not.toBe(SLOW);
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
  expect((await look(page)).sent).toEqual(['input 1.1 #1 5 key', 'input 1.1 #1 6 release', 'resync 1.1 #2']);
});

const refused = 'Some input did not arrive. Check the remote screen.';
const keyStream = (page: Page) => page.evaluate(() => window.h.sent.flatMap(m =>
  m.op === 'input' && m.input.type === 'key' ? [m.input.key + (m.input.down ? '+' : '-')] : []));

for (const ms of [3, 20, 60]) test(`desktop input during a ${ms} ms visible copy follows its receipt exactly once`, async ({ page }) => {
  await control(page);
  await page.exposeFunction('typeDuringCopy', () => page.keyboard.press('v'));
  await page.evaluate(ms => {
    const canvas = document.querySelector('canvas')!;
    const context = canvas.getContext('2d')!, draw = context.drawImage.bind(context);
    let start = 0, end = 0;
    canvas.addEventListener('keydown', e => {
      if (e.isTrusted && start <= e.timeStamp && e.timeStamp < end) canvas.dataset.overlap = 'yes';
    });
    context.drawImage = ((...args: unknown[]) => {
      start = performance.now();
      void (window as unknown as { typeDuringCopy(): Promise<void> }).typeDuringCopy();
      while (performance.now() < start + ms) { /* hold this browser's renderer during the copy */ }
      (draw as (...args: unknown[]) => void)(...args);
      end = performance.now();
    }) as typeof draw;
  }, ms);
  // Browser dispatch may itself take longer than a short draw. Require an observed overlap.
  for (let n = 2; n <= 10; n++) {
    await picture(page, 1, 1, n, '#00f');
    await page.waitForFunction(n => window.h.sent.some(m => m.op === 'ack' && m.frame[7] === n) &&
      window.h.sent.some(m => m.op === 'input' && m.input.type === 'key' && !m.input.down) || window.h.status.startsWith('Some input'), n);
    expect((await look(page)).sent).toEqual([`ack 1.1 #${n}`, `input 1.1 #${n} ${2 * n + 1} key`, `input 1.1 #${n} ${2 * n + 2} key`]);
    if (await page.locator('canvas').getAttribute('data-overlap')) return;
    await page.evaluate(() => { window.h.sent.length = 0; });
  }
  throw Error('No trusted keydown during the draw');
});

test('desktop input at 60 ms per key stays in exact order over repeated repaints', async ({ page }) => {
  await control(page);
  await page.evaluate(async () => {
    const h = window.h, blue = await h.jpeg(400, 250, 'blue'), red = await h.jpeg(400, 250, 'red');
    const context = document.querySelector('canvas')!.getContext('2d')!, draw = context.drawImage.bind(context);
    context.drawImage = ((...args: unknown[]) => {
      const until = performance.now() + 20;
      while (performance.now() < until) { /* slow visible copy */ }
      (draw as (...args: unknown[]) => void)(...args);
    }) as typeof draw;
    let n = 1;
    const timer = setInterval(() => {
      if (n >= 120) return clearInterval(timer);
      if (h.view.counts.pictures !== n) return;
      h.view.renewed(performance.now());
      h.view.receive({ op: 'frame', generation: 1, mapping: 1, jpeg: (n % 2 ? blue : red).slice(),
        frame: new Uint8Array([0, 0, 0, 0, 0, 0, 0, ...Array(17).fill(++n)]) });
    }, 43);
  });
  const expected: string[] = [];
  for (const burst of ['abcdefghijklmnopqrstuvwxyz0123456789', '9876543210zyxwvutsrqponmlkjihgfedcba']) {
    const before = await page.evaluate(() => window.h.view.counts.pictures);
    const start = Date.now();
    for (let i = 0; i < burst.length; i++) {
      await page.waitForTimeout(Math.max(0, start + i * 60 - Date.now()));
      const key = burst[i]!;
      await page.keyboard.press(key);
      expected.push(key + '+', key + '-');
    }
    expect(await page.evaluate(() => window.h.view.counts.pictures) - before).toBeGreaterThan(15);
    expect(await keyStream(page)).toEqual(expected);
    await page.waitForTimeout(150);
  }
});

test('desktop input accepts exactly 100 ms before the latest draw for keys, moves, clicks and wheel', async ({ page }) => {
  await controlStill(page);
  await page.clock.runFor(150);
  await next(page, 3);
  await page.evaluate(() => {
    const canvas = document.querySelector('canvas')!;
    canvas.setPointerCapture = () => {}; // Synthetic pointer IDs are not registered with the browser.
    const pointer = { button: 0, pointerId: 1, clientX: 50, clientY: 50 };
    for (const age of [101, 100]) {
      for (const event of [new KeyboardEvent('keydown', { key: 'x', keyCode: 88 } as KeyboardEventInit),
        new WheelEvent('wheel', { deltaY: 120 }), new PointerEvent('pointerdown', pointer)]) {
        Object.defineProperty(event, 'timeStamp', { value: window.h.paintedAt - age });
        canvas.dispatchEvent(event);
      }
    }
  });
  expect(await inputs(page)).toEqual(['key', 'wheel', 'move', 'button']);
  expect((await look(page)).status).toBe(refused);
});

test('desktop input overtaken by a draw uses the draw time for both halves of a press', async ({ page }) => {
  await controlStill(page);
  await page.clock.runFor(120);
  await next(page, 3);
  await page.clock.runFor(35);
  const times = await page.evaluate(() => {
    const h = window.h;
    for (const type of ['keydown', 'keyup']) {
      const key = new KeyboardEvent(type, { key: 'x', keyCode: 88 } as KeyboardEventInit);
      Object.defineProperty(key, 'timeStamp', { value: h.paintedAt - 10 });
      document.querySelector('canvas')!.dispatchEvent(key);
    }
    return h.sent.flatMap(m => m.op === 'input' ? [m.elapsedMs] : []);
  });
  expect(times).toHaveLength(2);
  expect(times[1]).toBe(times[0]);
});

test('desktop input missed before another control takes focus is still reported', async ({ page }) => {
  await control(page);
  await say(page, 'switch', 2);
  await page.keyboard.press('x');
  await page.locator('button').focus();
  await say(page, 'screen', 2, 2, 'ordinary', 'local');
  await picture(page, 2, 2, 2, 'blue', 400, 250, true);
  await expect(page.locator('button')).toBeFocused();
  expect(await keyStream(page)).toEqual([]);
  expect((await look(page)).status).toBe(refused);
});

test('desktop input returns at the first receipt after a short switch, with no replay from the gap', async ({ page }) => {
  await controlStill(page);
  await say(page, 'switch', 2);
  await page.keyboard.press('a');
  await page.clock.runFor(368);
  await say(page, 'screen', 2, 2, 'ordinary', 'local');
  await page.keyboard.press('b');
  await expect(page.locator('canvas')).not.toBeFocused();
  await next(page, 3, 'blue', 2);
  await page.keyboard.press('c');
  expect(await keyStream(page)).toEqual(['c+', 'c-']);
  expect((await look(page)).status).toBe(refused);
});

test('desktop input cannot cross the first draw even by 1 ms after focus returns', async ({ page }) => {
  await control(page);
  await say(page, 'switch', 2);
  await say(page, 'screen', 2, 2, 'ordinary', 'local');
  await picture(page, 2, 2, 2, 'blue', 400, 250, true);
  await expect(page.locator('canvas')).toBeFocused({ timeout: 500 });
  expect((await look(page)).status).not.toBe(refused);
  await page.evaluate(() => {
    const key = new KeyboardEvent('keydown', { key: 'x', keyCode: 88 } as KeyboardEventInit);
    Object.defineProperty(key, 'timeStamp', { value: window.h.paintedAt - 1 });
    document.querySelector('canvas')!.dispatchEvent(key);
  });
  expect(await keyStream(page)).toEqual([]);
  expect((await look(page)).status).toBe(refused);
});

for (const cause of ['Escape', 'blur', 'hidden', 'other control', 'user left', 'timeout', 'sign_in', 'locked', 'uac']) {
  test(`desktop input cannot reclaim focus after ${cause}`, async ({ page }) => {
    await controlStill(page);
    if (cause === 'user left') await page.locator('button').focus();
    await say(page, 'switch', 2);
    if (cause === 'Escape') await page.keyboard.press('Escape');
    if (cause === 'blur') await page.evaluate(() => { window.dispatchEvent(new Event('blur')); window.dispatchEvent(new Event('focus')); });
    if (cause === 'hidden') { await hidden(page, true); await hidden(page, false); }
    if (cause === 'other control') {
      await page.locator('button').focus();
      await page.locator('button').blur(); // The person has since left it, too.
    }
    if (cause === 'timeout') await page.clock.runFor(2_001);
    if (['sign_in', 'locked', 'uac'].includes(cause)) {
      await say(page, 'screen', 2, 2, cause);
      await say(page, 'switch', 3); // Even before the intervening screen's first picture.
    }
    const generation = ['sign_in', 'locked', 'uac'].includes(cause) ? 3 : 2;
    await say(page, 'screen', generation, generation, 'ordinary', 'local');
    await next(page, 3, 'blue', generation);
    await page.keyboard.press('x');
    await expect(page.locator('canvas')).not.toBeFocused();
    expect(await keyStream(page)).toEqual([]);
  });
}

test('desktop input stays released when the view closes during the switch', async ({ page }) => {
  await control(page);
  await say(page, 'switch', 2);
  await say(page, 'screen', 2, 2, 'ordinary', 'local');
  await page.evaluate(() => { window.h.holdDecode = true; });
  await picture(page, 2, 2, 2, 'blue');
  await expect.poll(async () => (await look(page)).open).toBe(1);
  await page.evaluate(() => { window.h.view.close(); window.h.releaseDecode(); });
  await expect.poll(async () => (await look(page)).open).toBe(0);
  await page.keyboard.press('x');
  expect((await look(page)).sent).toEqual(['cleared 1.1 #1']);
  await expect(page.locator('canvas')).not.toBeFocused();
});

test('desktop input warning lasts four seconds through successful typing and yields to Escape', async ({ page }) => {
  await controlStill(page);
  const miss = async () => {
    await page.evaluate(() => { window.h.sendFails = true; });
    await page.keyboard.press('a');
    await page.evaluate(() => { window.h.sendFails = false; });
  };
  await miss();
  const start = await clock(page);
  for (let i = 1; i <= 5; i++) {
    await to(page, start + i * 700);
    await next(page, i + 2);
    await page.keyboard.press('b');
    expect((await look(page)).status).toBe(refused);
  }
  await to(page, start + 3_999);
  await page.keyboard.press('c');
  expect((await look(page)).status).toBe(refused);
  await to(page, start + 4_001);
  await page.keyboard.press('d');
  expect((await look(page)).status).not.toBe(refused);
  await miss();
  await page.keyboard.press('Escape');
  expect((await look(page)).status).toContain('Keyboard released');
});

test('input before acknowledgment stays on the prior picture and old presses are refused', async ({ page }) => {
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
    await page.evaluate(({ key, kind }) => {
      const press = (0, eval)(key) as (type: string, name: string, code: number, when: number) => void;
      press('keydown', 'c', 67, window.h.paintedAt - (kind === 'ordinary' ? 101 : 1));
    }, { key, kind });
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

const CHANGED_WHILE_TYPING = 'Windows changed the sign-in screen while you were typing. Some characters may already be in the box. Click the screen, clear the box and type it again.';
const CHECK_SIGN_IN = 'Check the sign-in screen before continuing. Some keys may not have arrived. Click the screen to control it.';
const SLOW = 'Connection is slow. Waiting for the picture…';
const PAUSED = 'Keyboard and mouse are paused until the connection recovers.';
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
  await expect.poll(async () => (await look(page)).status).toBe(CHANGED_WHILE_TYPING);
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

test('ordinary input refusal keeps focus and never replays the action', async ({ page }) => {
  await control(page);
  await page.evaluate(() => { window.h.sendFails = true; });
  await page.keyboard.press('a');
  await expect(page.locator('canvas')).toBeFocused();
  expect((await look(page)).status).toBe('Some input did not arrive. Check the remote screen.');
  await page.evaluate(() => { window.h.sendFails = false; });
  await page.keyboard.press('b');
  expect(await page.evaluate(() => window.h.sent.map(m => m.op === 'input' && m.input.type === 'key' && m.input.key))).toEqual(['b', 'b']);
});

test('an ordinary replacement waits for rendering with the old input mapping intact', async ({ page }) => {
  await controlStill(page);
  await picture(page, 1, 1, 3, '#00f');
  await expect.poll(() => page.evaluate(() => window.h.bitmaps.closed)).toBe(3);
  expect((await look(page)).color).toEqual(red);
  await page.keyboard.press('a');
  expect((await look(page)).sent).toEqual(['input 1.1 #2 5 key', 'input 1.1 #2 6 key']);
  await page.clock.runFor(20);
  expect((await look(page)).color).toEqual(blue);
  await page.keyboard.press('b');
  expect((await look(page)).sent.slice(-3)).toEqual(['ack 1.1 #3', 'input 1.1 #3 7 key', 'input 1.1 #3 8 key']);
});

test('a visible desktop can swap and acknowledge a complete picture between display ticks', async ({ page }) => {
  await control(page);
  await page.evaluate(() => { window.requestAnimationFrame = () => 1; });
  await picture(page, 1, 1, 2, '#00f');
  await expect.poll(async () => (await look(page)).sent).toEqual(['ack 1.1 #2']);
  expect((await look(page)).color).toEqual(blue);
});

const hidden = (page: Page, value: boolean) => page.evaluate(value => {
  Object.defineProperty(document, 'hidden', { configurable: true, value });
  document.dispatchEvent(new Event('visibilitychange'));
}, value);

test('a hidden desktop keeps acknowledging beyond 12 seconds, then waits for a new arrival', async ({ page }) => {
  await controlStill(page);
  await hidden(page, true);
  for (let sequence = 3; sequence <= 16; ++sequence) {
    await page.clock.runFor(900);
    await next(page, sequence);
    await page.keyboard.press('a');
  }
  expect((await look(page)).sent).toHaveLength(14);
  expect(await inputs(page)).toEqual([]);
  await hidden(page, false);
  await page.keyboard.press('b');
  expect(await inputs(page)).toEqual([]);
  expect((await look(page)).status).toContain('Waiting for a new picture');
  await next(page, 17);
  await page.clock.runFor(5);
  await page.keyboard.press('c');
  expect(await inputs(page)).toEqual(['key', 'key']);
});

test('returning during decode cannot restore typing from a picture received before or during a short hide', async ({ page }) => {
  for (const alreadyHidden of [false, true]) {
    await control(page);
    await page.evaluate(() => { window.h.holdDecode = true; });
    if (alreadyHidden) await hidden(page, true);
    await picture(page, 1, 1, 2, '#00f');
    await expect.poll(() => page.evaluate(() => window.h.bitmaps.made)).toBe(2);
    if (!alreadyHidden) await hidden(page, true);
    await hidden(page, false);
    await page.evaluate(() => { window.h.holdDecode = false; window.h.releaseDecode(); });
    await expect.poll(async () => (await look(page)).sent).toEqual(['ack 1.1 #2']);
    await page.keyboard.press('a');
    expect(await inputs(page)).toEqual([]);
    await picture(page, 1, 1, 3, '#f00', 400, 250, true);
    await page.keyboard.press('b');
    expect(await inputs(page)).toEqual(['key', 'key']);
  }
});

test('switch and Stop cancel hidden pictures still being decoded', async ({ page }) => {
  for (const end of ['switch', 'stop']) {
    await control(page);
    await hidden(page, true);
    await page.evaluate(() => { window.h.holdDecode = true; });
    await picture(page, 1, 1, 2, '#00f');
    await expect.poll(() => page.evaluate(() => window.h.bitmaps.made)).toBe(2);
    if (end === 'switch') await say(page, 'switch', 2);
    if (end === 'stop') await page.evaluate(() => window.h.view.close());
    await hidden(page, false);
    await page.evaluate(() => { window.h.holdDecode = false; window.h.releaseDecode(); });
    await expect.poll(() => page.evaluate(() => window.h.bitmaps.closed)).toBe(2);
    const after = await look(page);
    expect(after.color).toBeNull();
    expect(after.sent).toEqual(end === 'switch' ? ['cleared 1.1 #2'] : []);
  }
});

test('a hidden tab says that control is paused', async ({ page }) => {
  await control(page, 'sign_in');
  await page.evaluate(() => {
    Object.defineProperty(document, 'hidden', { configurable: true, get: () => true });
    document.dispatchEvent(new Event('visibilitychange'));
  });
  expect((await look(page)).status).toBe('The session stays connected while hidden. Keyboard and mouse wait for a new picture after you return.');
});

test('the focused canvas keeps Alt+Left and Right local and sends no steps without a desktop move offer', async ({ page }) => {
  for (const kind of ['locked', 'sign_in', 'ordinary']) {
    await control(page, kind);
    const cancelled = await page.locator('canvas').evaluate(canvas => ['ArrowLeft', 'ArrowRight'].map(key =>
      !canvas.dispatchEvent(new KeyboardEvent('keydown', { key, altKey: true, cancelable: true, bubbles: true }))));
    expect(cancelled).toEqual([true, true]);
    await page.keyboard.press('Alt+ArrowUp');
    await page.keyboard.press('Alt+ArrowDown');
    expect((await look(page)).sent).toEqual([]);
  }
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

interface Marks { readonly omitTime?: boolean; readonly bootstrap?: Record<string, unknown>; readonly manifest?: Record<string, unknown> }
test('console transport refuses a missing relay sample', async () => {
  await expect(connect(() => {}, true, { ...CONSOLE, omitTime: true })).rejects.toThrow('Missing relay time');
});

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
  let cleanup: { trigger?: string; numbers?: ConsoleNumbers } | undefined;
  const renewals: number[] = [];
  const session = viewer.start({ role: 'viewer', ...scope, sourceOrigin: scope.viewerOrigin, socketTarget: 'wss://viewer.example.com', authorityPublicKey: toBase64Url(authority.publicKey), tickets: { control: token(3), media: token(4) }, ...marks.bootstrap },
    { ...(console ? { staffViewer: true as const, ...(marks.omitTime ? {} : { relayTime: { unixMs: Date.now(), sentMono: performance.now() } }), staffConsole: { onMessage: (message: ConsoleMessage) => { messages.push(message); }, onRenewed: (at: number) => { renewals.push(at); } } } : {}),
      onCleanup: (trigger, _, numbers) => { cleanup ??= { trigger, numbers }; }, onEnd: (status) => { end = status; } });
  const [control, media] = sockets as [MemorySocket, MemorySocket];
  control.open();
  media.open();
  const manifest = sign({ type: TYPE_MANIFEST, ...scope, viewerKx: viewer.kx, hostKx: toBase64Url(hostKx.publicKey), viewerSign: viewer.sign, hostSign: toBase64Url(hostSign.publicKey), ...marks.manifest });
  control.receive(manifest);
  if (session.state !== 'joining') throw new Error('manifest refused');
  const digestBytes = sodium.crypto_hash_sha256(verifySignedEnvelope(manifest, authority.publicKey)!.bodyBytes);
  const digest = toBase64Url(digestBytes);
  const hardExpiryMs = Number(marks.manifest?.hardExpiryMs ?? scope.hardExpiryMs);
  const lease = (role: string, seq: number, nonce: string, ttlMs = console ? CONSOLE_LEASE_MS : 3_000) =>
    sign({ type: TYPE_LEASE, digest, role, seq, nonce, ttlMs, expiresMs: Math.min(Date.now() + Math.ceil(ttlMs), hardExpiryMs) });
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
  let theirs = 1, mine = 1, asked = '';
  const raw = (kind: RecordKind, payload: Uint8Array) => media.receive(buffer(tx.encrypt(kind, theirs, payload)!));
  const nonce = (sequence: number) => {
    const bytes = Buffer.alloc(32);
    bytes.writeUInt32BE(sequence);
    return bytes.toString('base64url');
  };
  const renewPeer = (ttlMs?: number) => { theirs++; raw(RecordKind.Lease, encodeUtf8(lease('host', theirs, nonce(2 * theirs), ttlMs))); };
  const ask = () => JSON.stringify({ type: 'challenge', nonce: asked = nonce(2 * mine + 1) });
  const copy = { // A renewal as the relay sends it over both lanes: the lease, and the next question.
    begin: () => control.receive(ask()),
    next: () => {
      mine++;
      const wire = `FR1\n${lease('viewer', mine, asked)}\n${ask()}`;
      media.receive(wire);
      return wire;
    },
    late: (wire: string) => control.receive(wire),
  };
  const screen = (generation: number, mapping: number): ConsoleMessage => ({ op: 'screen', generation, mapping, kind: 'sign_in', coverage: 'milepost', width: 1280, height: 800, control: true });
  return {
    session, messages, renewals, raw, screen, renewPeer, copy, cleanup: () => cleanup,
    renew: () => { control.receive(ask()); mine++; control.receive(lease('viewer', mine, asked)); renewPeer(); },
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

test('the encrypted connection sends quality only after the offering desktop is acknowledged', async () => {
  await connect(({ session, host, answers }) => {
    const marker = [255, 254, 0, 10, ...new TextEncoder().encode('FC02-Q=1')];
    for (const generation of [1, 2, 3, 4]) {
      const ordinary = generation !== 4;
      const stamp = { generation, mapping: generation };
      const about = { ...stamp, frame: new Uint8Array(id(generation)) };
      host({ op: 'switch', generation, mapping: 0 });
      host({ op: 'screen', ...stamp, kind: ordinary ? 'ordinary' : 'locked', coverage: ordinary ? 'local' : 'milepost',
        width: 800, height: 600, control: true });
      // The previous viewer's size reader must still reach SOF0 past a JPEG comment.
      const jpeg = new Uint8Array([255, 216, ...(generation % 2 ? [] : marker), 255, 192, 0, 11, 8, 2, 88, 3, 32, 1, 1, 17, 0, 255, 217]);
      expect(readJpegSize(jpeg, MAX_SCREEN_DIMENSION)).toEqual({ width: 800, height: 600 });
      host({ op: 'frame', ...about, jpeg });
      const choice: ConsoleMessage = { op: 'quality', ...about, quality: 'text' };
      expect(session.sendConsole!(choice)).toBe(false);
      expect(session.sendConsole!({ op: 'ack', ...about })).toBe(true);
      expect(session.sendConsole!(choice)).toBe(generation === 2);
      const sent = answers();
      expect(sent.map(it => it.message?.op)).toEqual(generation === 2 ? ['ack', 'quality'] : ['ack']);
      expect(sent.every(it => it.kind === RecordKind.FrameAck && it.paintedMs === 0)).toBe(true);
      expect(session.state).toBe('active');
    }
  });
});

test('movement is separate from quality, per screen and per painted frame', async () => {
  await connect(({ session, host, answers }) => {
    const marker = (name: string) => [255, 254, 0, 10, ...new TextEncoder().encode(name)];
    for (const generation of [1, 2, 3, 4, 5]) {
      const stamp = { generation, mapping: generation }, about = { ...stamp, frame: new Uint8Array(id(generation)) };
      const ordinary = generation !== 4;
      host({ op: 'switch', generation, mapping: 0 });
      host({ op: 'screen', ...stamp, kind: ordinary ? 'ordinary' : 'locked', coverage: ordinary ? 'local' : 'milepost',
        width: 800, height: 600, control: generation !== 5 });
      const jpeg = new Uint8Array([255, 216, ...(generation === 3 ? [] : marker('FC02-Q=1')),
        ...(generation === 1 ? [] : marker('FC02-M=1')), 255, 192, 0, 11, 8, 2, 88, 3, 32, 1, 1, 17, 0, 255, 217]);
      expect(readJpegSize(jpeg, MAX_SCREEN_DIMENSION)).toEqual({ width: 800, height: 600 });
      host({ op: 'frame', ...about, jpeg });
      const move: ConsoleMessage = { op: 'moveTab', ...about, down: true };
      expect(session.sendConsole!(move)).toBe(false);
      expect(session.sendConsole!({ op: 'ack', ...about })).toBe(true);
      expect(session.sendConsole!(move)).toBe(generation === 2);
      expect(session.sendConsole!(move)).toBe(false);
      const sent = answers();
      expect(sent.map(it => it.message?.op)).toEqual(generation === 2 ? ['ack', 'moveTab'] : ['ack']);
      expect(sent.every(it => it.kind === RecordKind.FrameAck && it.paintedMs === 0)).toBe(true);
    }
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
  const marker = { ...good, hardExpiryMs: 253_402_300_799_000 };
  expect(await reached(true, { bootstrap: marker, manifest: marker })).toBe('active');
  expect(await reached(true, { bootstrap: marker, manifest: good })).toBe('manifest refused');
  expect(await reached(true, { bootstrap: good, manifest: marker })).toBe('manifest refused');
  for (const delta of [-1, 1]) {
    const near = { ...marker, hardExpiryMs: marker.hardExpiryMs + delta };
    expect(await reached(true, { bootstrap: near, manifest: near })).toBe('Invalid session hard expiry');
  }
  const ordinary = { hardExpiryMs: marker.hardExpiryMs };
  expect(await reached(false, { bootstrap: ordinary, manifest: ordinary })).toBe('Invalid session hard expiry');
  await connect(({ session, renewPeer }) => {
    renewPeer(CONSOLE_LEASE_MS + 1);
    expect(session.state).not.toBe('active');
  }, true, { bootstrap: marker, manifest: marker });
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

test('a lease of this kind of session may last ten seconds and not a millisecond more, and no other kind gets that', async () => {
  const state = async (ttlMs: number, console: boolean): Promise<string> => {
    let seen = '';
    await connect(({ session, renewPeer }) => { renewPeer(ttlMs); seen = session.state; }, console);
    return seen;
  };
  expect([await state(10_000, true), await state(3_001, true), await state(3_000, false)]).toEqual(['active', 'active', 'active']);
  for (const [ttlMs, console] of [[10_001, true], [0, true], [1.5, true], [3_001, false], [10_000, false]] as const) expect(await state(ttlMs, console), `${ttlMs} ${console}`).not.toBe('active');
});

// A clock that the test moves. Timers do not run, so every question is asked by the code itself.
async function ahead(run: (wait: (ms: number) => void) => Promise<void>): Promise<void> {
  const [mono, wall] = [performance.now.bind(performance), Date.now.bind(Date)];
  let more = 0;
  performance.now = () => mono() + more;
  Date.now = () => wall() + more;
  try {
    await run((ms) => { more += ms; });
  } finally {
    performance.now = mono;
    Date.now = wall;
  }
}

test('the fleet viewer crosses 24 hours with fresh signed leases and stops on the first lapse', async () => {
  const fleet = { payload: PAYLOAD_CONSOLE, hardExpiryMs: 253_402_300_799_000 };
  await ahead(async (wait) => {
    await connect(({ session, renew, renewals, cleanup }) => {
      for (let i = 0; i < 9_601; i++) {
        wait(9_000);
        renew();
        if (session.state !== 'active') throw new Error(`ended after ${i} renewals`);
      }
      expect(renewals.at(-1)! - renewals[0]!).toBeGreaterThan(86_400_000);
      wait(CONSOLE_LEASE_MS);
      expect(session.state).not.toBe('active');
      expect(cleanup()?.trigger).toBe('lease_expired');
      renew();
      expect(session.state).not.toBe('active');
    }, true, { bootstrap: fleet, manifest: fleet });
  });
});

test('a delayed lease uses up its own time, and the last one that came counts', async () => {
  await ahead(async (wait) => {
    await connect(({ session, renewPeer }) => {
      wait(8_000); // The line was silent.
      expect(session.state).toBe('active');
      renewPeer();
      expect(session.getSnapshot().peerLeaseRemainingMs).toBeGreaterThan(9_900);
      expect(session.getSnapshot().localLeaseRemainingMs, 'the own one was not renewed').toBeLessThan(2_000);
      wait(2_100);
      expect(session.state).not.toBe('active');
    });
  });
});

const tiles = (sequence: number, base: number, indexes: readonly number[] = [0], generation = 1, mapping = 1): ConsoleMessage =>
  ({ op: 'tiles', generation, mapping, frame: new Uint8Array(id(sequence)), base: new Uint8Array(id(base)), tiles: indexes.map((index) => ({ index, format: 'png', data: new Uint8Array([1]) })) });

test('tiles only follow the picture that was answered last, on a desktop that has them', async () => {
  const desktop = (width = 1_920, height = 1_080, kind = 'ordinary'): ConsoleMessage => ({ op: 'screen', generation: 1, mapping: 1, kind, coverage: 'local', width, height, control: true } as ConsoleMessage);
  type World = Awaited<ReturnType<typeof start>>;
  const begin = ({ session, host, frame }: World, screen = desktop()): boolean => {
    host({ op: 'switch', generation: 1, mapping: 0 });
    host(screen);
    host(frame(1, 1, 1));
    return session.sendConsole!({ op: 'ack', generation: 1, mapping: 1, frame: new Uint8Array(id(1)) });
  };
  await connect((world) => {
    expect(begin(world)).toBe(true);
    world.host(tiles(2, 1, [0, 67]));
    expect([world.session.state, world.messages.at(-1)?.op]).toEqual(['active', 'tiles']);
    const about = { generation: 1, mapping: 1, frame: new Uint8Array(id(2)) };
    expect([world.session.sendConsole!({ op: 'ack', ...about }), world.session.sendConsole!({ op: 'ack', ...about })], 'one receipt for all of them').toEqual([true, false]);
    world.host(tiles(3, 2));
    expect(world.session.state, 'and the next ones go on top of these').toBe('active');
  });
  const faults: [string, (world: World) => void][] = [
    ['another base', (world) => { begin(world); world.host(tiles(3, 2)); }], ['before the first receipt', (world) => { world.host({ op: 'switch', generation: 1, mapping: 0 }); world.host(desktop()); world.host(tiles(1, 0)); }],
    ['while one waits', (world) => { begin(world); world.host(tiles(2, 1)); world.host(tiles(3, 1)); }], ['a tile beyond the screen', (world) => { begin(world); world.host(tiles(2, 1, [68])); }],
    ['a lock screen', (world) => { begin(world, desktop(1_920, 1_080, 'locked')); world.host(tiles(2, 1)); }], ['a desktop that is too wide', (world) => { begin(world, desktop(3_841, 100)); world.host(tiles(2, 1)); }],
    ['a skipped number', (world) => { begin(world); world.host(tiles(3, 1)); }], ['between screens', (world) => { begin(world); world.host({ op: 'switch', generation: 2, mapping: 0 }); world.host(tiles(2, 1)); }],
  ];
  for (const [what, act] of faults) await connect((world) => { try { act(world); } catch { /* The host itself refuses to write some of them. */ } expect(world.messages.filter((it) => it.op === 'tiles').length, what).toBe(what === 'while one waits' ? 1 : 0); });
});

test('the word of the host is passed on for the desktop that is shown, and is nothing when it is late', async () => {
  type World = Awaited<ReturnType<typeof start>>;
  const desktop: ConsoleMessage = { op: 'screen', generation: 1, mapping: 1, kind: 'ordinary', coverage: 'local', width: 1_920, height: 1_080, control: true };
  const pause = (generation: number, mapping: number, paused = true): ConsoleMessage => ({ op: 'paused', generation, mapping, paused });
  await connect(({ session, messages, host, screen }) => {
    host({ op: 'switch', generation: 1, mapping: 0 });
    host(desktop);
    host(pause(1, 1));
    host(pause(1, 1, false));
    expect(messages.map((it) => it.op)).toEqual(['switch', 'screen', 'paused', 'paused']);
    host({ op: 'switch', generation: 2, mapping: 0 });
    host(pause(1, 1));
    host(screen(2, 2));
    host(pause(1, 1, false));
    expect([session.state, messages.length], 'that screen is gone').toEqual(['active', 6]);
  });
  const others: [string, (world: World) => void][] = [
    ['a sign-in page', ({ host, screen }) => { host(screen(1, 1)); host(pause(1, 1)); }], ['another mapping', ({ host }) => { host(desktop); host(pause(1, 2)); }],
    ['another generation', ({ host }) => { host(desktop); host(pause(2, 1)); }], ['between screens', ({ host }) => host(pause(1, 1))],
  ];
  for (const [what, act] of others) await connect((world) => {
    world.host({ op: 'switch', generation: 1, mapping: 0 });
    act(world);
    expect([world.session.state, world.messages.some((it) => it.op === 'paused')], what).toEqual(['active', false]);
  });
});

test('the page hears of every renewal of its own lease, and not of the other one', async () => {
  await ahead(async (wait) => {
    await connect(({ session, renewals, renew, renewPeer }) => {
      expect(renewals, 'the first one').toHaveLength(1);
      wait(1_000);
      renew();
      renewPeer();
      expect([session.state, renewals.length, renewals[1]! - renewals[0]! >= 1_000]).toEqual(['active', 2, true]);
    });
  });
});

test('a new beginning is asked for once, and after that nothing else is said about that screen', async () => {
  await connect(({ session, host, frame, screen, answers }) => {
    const about = (sequence: number, generation = 1) => ({ generation, mapping: generation, frame: new Uint8Array(id(sequence)) });
    const say = (op: 'ack' | 'cleared' | 'resync', sequence: number, generation = 1) => session.sendConsole!({ op, ...about(sequence, generation) });
    const press = (sequence: number) => session.sendConsole!({ op: 'input', ...about(sequence), sequence: 1, elapsedMs: 1, input: { type: 'release' } });
    host({ op: 'switch', generation: 1, mapping: 0 });
    host(screen(1, 1));
    expect(say('resync', 1), 'nothing came that could be named').toBe(false);
    host(frame(1, 1, 1));
    expect(say('ack', 1)).toBe(true);
    expect([say('resync', 2), say('resync', 1), say('resync', 1), press(1), session.getSnapshot().canSendInput]).toEqual([false, true, false, false, false]);
    host(frame(1, 1, 2)); // It was on its way already.
    expect([session.state, say('ack', 2), say('resync', 2)]).toEqual(['active', false, false]);
    host({ op: 'switch', generation: 2, mapping: 0 });
    expect([say('cleared', 1), say('cleared', 2)]).toEqual([false, true]);
    host(screen(2, 2));
    host(frame(2, 2, 3));
    expect([say('resync', 3, 2), session.state], 'the next screen starts over').toEqual([true, 'active']);
    expect(answers().map((it) => [it.kind, it.message?.op, it.paintedMs])).toEqual([[RecordKind.FrameAck, 'ack', 0], [RecordKind.FrameAck, 'resync', 0], [RecordKind.FrameAck, 'cleared', 0], [RecordKind.FrameAck, 'resync', 0]]);
  });
});

test('each screen has its own limits of twelve seconds, and the end says which one has passed', async () => {
  type World = Awaited<ReturnType<typeof start>>;
  const about = { generation: 1, mapping: 1, frame: new Uint8Array(id(1)) };
  const cases: [string, (world: World) => void][] = [
    ['first_frame_timeout', () => undefined],
    ['frame_timeout', ({ host, frame }) => host(frame(1, 1, 1))],
    ['picture_stale', ({ session, host, frame }) => { host(frame(1, 1, 1)); session.sendConsole!({ op: 'ack', ...about }); }],
    ['resync_timeout', ({ session, host, frame }) => { host(frame(1, 1, 1)); for (const op of ['ack', 'resync'] as const) session.sendConsole!({ op, ...about }); }],
  ];
  for (const [word, act] of cases) {
    await ahead(async (wait) => {
      await connect((world) => {
        world.host({ op: 'switch', generation: 1, mapping: 0 });
        wait(20_000 / 4); // Between screens nothing is owed, as long as both leases are renewed.
        for (let turn = 0; turn < 3; turn++) { world.renew(); wait(5_000); expect(world.session.state, word).toBe('active'); }
        world.renew();
        world.host(world.screen(1, 1));
        act(world);
        wait(6_000);
        world.renew();
        wait(5_900);
        expect(world.session.state, `${word}, too early`).toBe('active');
        wait(100);
        expect(world.session.state, word).not.toBe('active');
        const { trigger, numbers } = world.cleanup()!;
        expect(trigger).toBe(word);
        expect(numbers!.screenMs).toBeGreaterThanOrEqual(12_000);
        expect([numbers!.receivedMs >= 12_000, numbers!.paintedMs >= 12_000], word).toEqual([word !== 'first_frame_timeout', word === 'picture_stale' || word === 'resync_timeout']);
        expect(numbers!.localLeaseMs).toBeGreaterThan(3_000);
      });
    });
  }
});

test('what comes twice after a silence of one lane alone is known, as long as a lease can last', async () => {
  await ahead(async (wait) => {
    await connect(({ session, copy, renewPeer }) => {
      const wires: string[] = [];
      wait(261); // The viewer asks four times a second at most.
      copy.begin();
      for (let turn = 0; turn < 36; turn++) { // The control lane is silent for 9.4 seconds, and the copies over the other one keep the session.
        wait(261);
        wires.push(copy.next());
        if (turn % 10 === 0) renewPeer();
        expect(session.state, `renewal ${turn}`).toBe('active');
      }
      const before = session.getSnapshot().localLeaseSeq;
      for (const wire of wires) copy.late(wire);
      expect([session.state, session.getSnapshot().localLeaseSeq]).toEqual(['active', before]);
      copy.late(wires[0]!);
      expect(session.state, 'a third time is a fault').not.toBe('active');
    });
  });
});

test('every end has its numbers, and they are only numbers', async () => {
  await connect(({ session, cleanup }) => {
    session.stop();
    const { trigger, numbers } = cleanup()!;
    expect(trigger).toBe('local_stop');
    expect([numbers!.screenMs, numbers!.receivedMs, numbers!.paintedMs], 'none of these has ever been').toEqual([-1, -1, -1]);
    expect(numbers!.localLeaseMs).toBeGreaterThan(9_000);
    expect(Object.values(numbers!).every((value) => typeof value === 'boolean' || Number.isSafeInteger(value))).toBe(true);
  });
  await connect(({ session, cleanup }) => {
    session.stop();
    expect(cleanup(), 'and no other kind of session').toEqual({ trigger: undefined, numbers: undefined });
  }, false);
});
