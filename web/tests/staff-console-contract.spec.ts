import { expect, test } from '@playwright/test';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import sodium from 'libsodium-wrappers-sumo';
import { ConnectionHealth } from '../src/staff-console-health';
import { signConsole, DirectStop, signDirect } from '../src/staff-console-proof';
import { Op, Sender, decodeDirect } from '../src/staff-direct-contract';
import { ConsoleState, ViewerLine, ViewerScreen, type ConsoleObservation, type ConsoleScope, type Delivery, type FrameRef, type InputEffect, type Owed } from '../src/staff-console-state';
import * as records from '../src/staff-console-records';
import { decodeConsole, encodeConsole, MAX_CONSOLE_MESSAGE_BYTES, tileCount, tileRect, type ConsoleDirection, type ConsoleMessage, type StopCoverage, type Tile, type TileRect } from '../src/staff-console-records';
import { tilePictureFits } from '../src/staff-console-tiles';

// The Agent keeps a copy of this file and checks the same hash, so the three versions cannot drift apart.
const SHARED_SHA256 = '37a282fbbadeb9395d8068bc7035498720ae25e483dbcb5e3e8c89eb68e02ba0';
const text = readFileSync(fileURLToPath(new URL('../../native/staff_console_vectors.txt', import.meta.url)), 'utf8').replace(/\r\n/g, '\n');
const lines = text.split('\n').filter(line => line && !line.startsWith('#'));
// The state machine has the traces and everything that happens in them. All other cases are about the messages.
const ofTrace = (line: string): boolean => /^(trace |\d)/.test(line);
const cases = (type: string): string[][] => lines.filter(line => !ofTrace(line) && line.startsWith(type + ' ')).map(line => line.split(' ').slice(1));
const unhex = (hex: string): Uint8Array => new Uint8Array(Buffer.from(hex === '-' ? '' : hex, 'hex'));

test('the shared console cases are the agreed copy', () => {
  expect(createHash('sha256').update(text).digest('hex')).toBe(SHARED_SHA256);
});

test('quality needs the exact first JPEG comment with or without an APP0 header', () => {
  const mark = 'fffe000a464330322d513d31';
  for (const prefix of ['ffd8', 'ffd8ffe000044142']) {
    expect(records.offersQuality(unhex(prefix + mark + 'ffdb'))).toBe(true);
    for (const rest of ['ffdb', mark, mark.slice(0, -2) + '32ffdb', 'ffda0002' + mark + 'ffdb']) {
      expect(records.offersQuality(unhex(prefix + rest))).toBe(false);
    }
  }
  expect(records.offersQuality(unhex('ffd8ffe0ffff' + mark + 'ffdb'))).toBe(false);
});

test('the Stop tab needs its own consecutive offer and a signed direction on the current picture', async () => {
  const q = 'fffe000a464330322d513d31', move = 'fffe000a464330322d4d3d31';
  for (const prefix of ['ffd8', 'ffd8ffe000044142']) {
    const both = unhex(prefix + q + move + 'ffdb');
    expect(records.offersQuality(both)).toBe(true);
    expect(records.offersTabMove(both)).toBe(true);
    for (const rest of [q, move, move + q, q + 'ffda0002' + move, q + move.slice(0, -2) + '32'])
      expect(records.offersTabMove(unhex(prefix + rest + 'ffdb'))).toBe(false);
  }
  await sodium.ready;
  const keys = sodium.crypto_sign_keypair();
  const frame = new Uint8Array(24).fill(1).fill(0, 0, 7);
  for (const down of [false, true]) {
    const request = { op: 'moveTab', generation: 3, mapping: 4, frame, down } as const;
    const bytes = encodeConsole(request, 'viewer')!;
    expect(bytes).toEqual(new Uint8Array([70, 67, 48, 50, 11, 0, 0, 0, 3, 0, 0, 0, 4, ...frame, Number(down)]));
    expect(decodeConsole(bytes, 'viewer')).toEqual(request);
    expect(decodeConsole(bytes, 'host')).toBeNull();
    expect(signConsole(bytes, 0, new Uint8Array(32), keys.privateKey)?.length).toBe(110);
    for (const bad of [bytes.slice(0, -1), new Uint8Array([...bytes, 0]), bytes.slice().fill(2, -1)])
      expect(decodeConsole(bad, 'viewer')).toBeNull();
  }
});

test('renewal gaps count once, including a missed timer, and a stalled picture alone is not a renewal dropout', () => {
  const health = new ConnectionHealth();
  health.renewed(0, 63);
  expect(health.read(250, 'live').state).toBe('Good');
  expect(health.read(750, 'live').state).toBe('Unsteady');
  expect(health.read(1500, 'live')).toMatchObject({ state: 'Interrupted', drops: 1 });
  expect(health.read(2000, 'covered').drops).toBe(1);
  health.renewed(2050, 1760);
  expect(health.read(2050, 'live')).toMatchObject({ state: 'Unsteady', drops: 1 });
  health.renewed(4050, 10);
  for (let i = 1; i <= 14; ++i) health.renewed(4050 + i * 250, 42);
  expect(health.read(7550, 'live')).toMatchObject({ state: 'Good', drops: 2 });
  expect(health.read(7550, 'covered')).toMatchObject({ state: 'Unsteady', drops: 2 });
  for (let i = 1; i <= 1200; ++i) health.renewed(7550 + i * 250, 35);
  expect(health.read(307550, 'live').drops).toBe(0);
});

test('hidden time and replies spanning it do not count as visible renewal gaps', () => {
  const health = new ConnectionHealth();
  health.renewed(0, 50);
  health.renewed(1_700, 50);
  health.visibility(true, 1_900);
  health.renewed(6_000, 3_000);
  expect(health.read(9_000, 'live')).toMatchObject({ state: 'Checking', drops: 1 });
  health.visibility(false, 9_100);
  health.renewed(9_200, 500);
  expect(health.read(9_200, 'live')).toMatchObject({ state: 'Checking', drops: 1 });
  health.renewed(9_400, 63);
  expect(health.read(9_400, 'live')).toMatchObject({ state: 'Good', drops: 1 });
  expect(health.read(9_400, 'paused')).toMatchObject({ state: 'Unsteady', drops: 1 });
  expect(health.read(9_400, 'live').detail).toContain('Frontera service (not the computer) took 63 ms');
});

test('quality is a signed viewer preference with exactly one value byte', async () => {
  await sodium.ready;
  const keys = sodium.crypto_sign_keypair();
  const frame = new Uint8Array(24).fill(1);
  frame.fill(0, 0, 7);
  for (const [index, quality] of (['automatic', 'text', 'faster'] as const).entries()) {
    const message = { op: 'quality', generation: 3, mapping: 4, frame, quality } as const;
    const bytes = encodeConsole(message, 'viewer')!;
    expect(bytes).toEqual(new Uint8Array([70, 67, 48, 50, 10, 0, 0, 0, 3, 0, 0, 0, 4, ...frame, index]));
    expect(decodeConsole(bytes, 'viewer')).toEqual(message);
    expect(decodeConsole(bytes, 'host')).toBeNull();
    expect(signConsole(bytes, 0, new Uint8Array(32), keys.privateKey)?.length).toBe(110);
    expect(signConsole(bytes, 1, new Uint8Array(32), keys.privateKey)).toBeNull();
    for (const bad of [bytes.slice(0, -1), new Uint8Array([...bytes, 0]), bytes.slice().fill(3, -1)]) expect(decodeConsole(bad, 'viewer')).toBeNull();
  }
});

test('console messages accept and refuse the shared cases and encode to the same bytes', () => {
  expect(lines.filter(line => !ofTrace(line) && !/^(message|fits|grid|control|payload|time) /.test(line)), 'no other cases').toEqual([]);
  expect(cases('message').length).toBeGreaterThanOrEqual(178);
  for (const [name, direction, verdict, hex] of cases('message') as [string, ConsoleDirection, string, string][]) {
    const message = decodeConsole(unhex(hex), direction);
    expect(message !== null, name).toBe(verdict === 'ok');
    if (message) expect(encodeConsole(message, direction), name).toEqual(unhex(hex));
  }
});

test('tiles belong on exactly one picture of one ordinary desktop', () => {
  expect(cases('fits').length).toBeGreaterThanOrEqual(14);
  for (const [name, verdict, screen, acknowledged, tiles] of cases('fits') as [string, string, string, string, string][]) {
    const over = decodeConsole(unhex(screen), 'host');
    const parts = decodeConsole(unhex(tiles), 'host');
    if (over?.op !== 'screen' || parts?.op !== 'tiles') throw new Error(name + ' is about two messages that are right by themselves');
    expect(records.tilesFit(parts, over, acknowledged === '-' ? null : unhex(acknowledged)), name).toBe(verdict === 'ok');
    expect(records.tilesFit({ ...parts, tiles: [] }, over, parts.base), name + ', without any tile').toBe(false);
  }
});

test('the grid of tiles is the same one everywhere and covers the screen once', () => {
  expect(cases('grid').length).toBeGreaterThanOrEqual(15);
  for (const [width, height, count, ...places] of cases('grid') as [string, string, string, ...string[]][]) {
    const size = [Number(width), Number(height)] as const;
    expect(tileCount(...size), size.join(' x ')).toBe(Number(count));
    for (const place of places) {
      const [index, where] = place.split(':') as [string, string];
      const [left, top, wide, high] = where.split(',').map(Number);
      expect(tileRect(...size, Number(index)), `${size.join(' x ')}, ${place}`).toEqual(where === '-' ? null : { left, top, width: wide, height: high });
    }
  }
  for (const [width, height] of [[1_920, 1_080], [3_840, 2_160], [1_917, 1_022], [1_080, 1_920], [513, 65]] as const) {
    let area = 0;
    let next = { left: 0, top: 0 };
    for (let index = 0; index < tileCount(width, height); index += 1) {
      const rect = tileRect(width, height, index)!;
      expect({ left: rect.left, top: rect.top }).toEqual(next);
      area += rect.width * rect.height;
      next = rect.left + rect.width === width ? { left: 0, top: rect.top + rect.height } : { left: rect.left + rect.width, top: rect.top };
    }
    expect([next, area]).toEqual([{ left: 0, top: height }, width * height]);
  }
  for (const index of [-1, 0.5, NaN]) expect(tileRect(1_920, 1_080, index)).toBeNull();
  for (const width of [0.5, 1_919.5, NaN, -1]) expect(tileCount(width, 1_080)).toBe(0);
});

test('the fixed numbers and who may type are the agreed ones', () => {
  const kinds = ['locked', 'sign_in', 'ordinary', 'uac', 'unknown'] as const;
  expect(cases('control')).toHaveLength(10);
  for (const [kind, byte, verdict] of cases('control') as [string, string, string][])
    expect(records.takesInput(kinds[Number(kind)]!, byte === '1'), kind + ' ' + byte).toBe(verdict === 'yes');
  expect(cases('payload')).toEqual([[records.PAYLOAD_CONSOLE]]);
  const times: Record<string, number> = {
    lease: records.CONSOLE_LEASE_MS, outstanding: records.CONSOLE_OUTSTANDING_MS, visible: records.CONSOLE_VISIBLE_MS,
    'first-picture': records.CONSOLE_FIRST_PICTURE_MS, 'viewer-settlement': records.CONSOLE_VIEWER_SETTLE_MS,
    'local-settlement': records.CONSOLE_LOCAL_SETTLE_MS, slow: records.CONSOLE_SLOW_MS, covered: records.CONSOLE_COVERED_MS,
    recovery: records.CONSOLE_RECOVERY_MS, refresh: records.CONSOLE_REFRESH_MS,
  };
  expect(Object.fromEntries(cases('time').map(([name, value]) => [name, Number(value)]))).toEqual(times);
});

// What the Windows encoder has written for a plain tile at the top left of a full HD screen, and for the one at the bottom right.
const fromWindows = (): { png: Tile; jpeg: Tile; first: TileRect; last: TileRect } => {
  const message = decodeConsole(unhex(cases('message').find(([name]) => name === 'tiles-from-windows')![3]!), 'host');
  if (message?.op !== 'tiles') throw new Error('The tiles from Windows are missing');
  return { png: message.tiles[0]!, jpeg: message.tiles[1]!, first: tileRect(1_920, 1_080, message.tiles[0]!.index)!, last: tileRect(1_920, 1_080, message.tiles[1]!.index)! };
};

test('a tile that is a PNG is looked at before anybody decodes it', () => {
  const { png, jpeg, first, last } = fromWindows();
  expect([png.format, first, tilePictureFits(png, first)]).toEqual(['png', { left: 0, top: 0, width: 512, height: 64 }, true]);
  const fits = (data: Uint8Array): boolean => tilePictureFits({ ...png, data }, first);

  type Part = readonly [name: string, data: Uint8Array];
  const parts: Part[] = [];
  for (let at = 8; at < png.data.length;) {
    const size = new DataView(png.data.buffer, png.data.byteOffset).getUint32(at);
    parts.push([Buffer.from(png.data.subarray(at + 4, at + 8)).toString('latin1'), png.data.slice(at + 8, at + 8 + size)]);
    at += 12 + size;
  }
  expect(parts.map(([name]) => name)).toEqual(['IHDR', 'sRGB', 'gAMA', 'IDAT', 'IEND']);
  const build = (...list: readonly Part[]): Uint8Array => new Uint8Array(Buffer.concat([png.data.subarray(0, 8), ...list.flatMap(([name, data]) => {
    const size = Buffer.alloc(4);
    size.writeUInt32BE(data.length);
    return [size, Buffer.from(name, 'latin1'), data, Buffer.alloc(4)]; // Checksums are for the decoder.
  })]));
  const [header, srgb, gamma, pixels, end] = parts as [Part, Part, Part, Part, Part];
  const half = pixels[1].length >> 1;
  expect(fits(build(...parts))).toBe(true);
  expect(fits(build(header, pixels, end)), 'the two that say nothing new can be missing').toBe(true);
  expect(fits(build(header, srgb, gamma, ['IDAT', pixels[1].slice(0, half)], ['IDAT', pixels[1].slice(half)], end)), 'pixels in two parts').toBe(true);

  const saying = (at: number, value: number): Uint8Array => { const data = header[1].slice(); data[at] = value; return build(['IHDR', data], srgb, gamma, pixels, end); };
  for (const [what, at, value] of [['wider', 2, 3], ['narrower', 3, 255], ['higher', 7, 65], ['much wider', 0, 1], ['16 bits', 8, 16], ['gray', 9, 0], ['a palette', 9, 3],
    ['transparent', 9, 6], ['another compression', 10, 1], ['another filter', 11, 1], ['interlaced', 12, 1]] as const) expect(fits(saying(at, value)), what).toBe(false);
  for (const name of ['acTL', 'fcTL', 'fdAT', 'tEXt', 'zTXt', 'iTXt', 'iCCP', 'eXIf', 'pHYs', 'cHRM', 'cICP', 'PLTE', 'tRNS', 'bKGD', 'tIME', 'idat', 'IDAt', 'sRGB', 'gAMA', 'IHDR', 'IEND']) {
    const extra: Part = [name, name === 'IEND' ? new Uint8Array() : new Uint8Array(8)];
    expect(fits(build(header, extra, srgb, gamma, pixels, end)), name + ' before the pixels').toBe(false);
    expect(fits(build(header, srgb, gamma, pixels, extra, pixels, end)), name + ' between them').toBe(false);
    expect(fits(build(header, srgb, gamma, pixels, extra, end)), name + ' after them').toBe(false);
    expect(fits(build(...parts, extra)), name + ' after the end').toBe(false);
  }
  for (const [what, list] of [['no header', [srgb, gamma, pixels, end]], ['the header later', [srgb, header, gamma, pixels, end]], ['no pixels', [header, srgb, gamma, end]], ['no end', [header, srgb, gamma, pixels]],
    ['an end that says something', [header, srgb, gamma, pixels, ['IEND', new Uint8Array(1)]]], ['another gamma', [header, srgb, ['gAMA', new Uint8Array([0, 0, 0xb1, 0x90])], pixels, end]],
    ['no gamma in it', [header, srgb, ['gAMA', new Uint8Array()], pixels, end]], ['another intent', [header, ['sRGB', new Uint8Array([1])], gamma, pixels, end]],
    ['the other order', [header, gamma, srgb, pixels, end]], ['one of them twice', [header, srgb, srgb, gamma, pixels, end]], ['colors after the pixels', [header, pixels, srgb, gamma, end]],
    ['nothing', []]] as [string, Part[]][]) expect(fits(build(...list)), what).toBe(false);
  for (let size = 0; size < png.data.length; size += 1) if (fits(png.data.slice(0, size))) throw new Error('A PNG that ends after ' + size + ' bytes');
  expect(fits(new Uint8Array([...png.data, 0])), 'something behind it').toBe(false);
  expect(fits(new Uint8Array([...png.data, ...png.data])), 'two of them').toBe(false);
  for (let at = 0; at < 8; at += 1) { const data = png.data.slice(); data[at]! ^= 1; expect(fits(data), 'another signature').toBe(false); }
  for (const value of [0xffff_ffff, 0x7fff_ffff, 0xffff_fff4]) {
    const data = png.data.slice();
    new DataView(data.buffer).setUint32(8 + 25 + 13 + 16, value); // The length of the pixels.
    expect(fits(data), 'a length beyond the end').toBe(false);
  }
  expect([tilePictureFits(png, last), tilePictureFits({ ...png, data: jpeg.data }, last), tilePictureFits({ ...png, format: 'jpeg' }, first)], 'another place, another format').toEqual([false, false, false]);
  const within = Buffer.concat([Buffer.alloc(5), png.data, Buffer.alloc(5)]).subarray(5, 5 + png.data.length);
  expect(tilePictureFits({ ...png, data: within }, first), 'in the middle of a larger buffer').toBe(true);
});

test('a tile that is a JPEG keeps the color of every pixel', () => {
  const { jpeg, last } = fromWindows();
  expect([jpeg.format, last, tilePictureFits(jpeg, last)]).toEqual(['jpeg', { left: 1_536, top: 1_024, width: 384, height: 56 }, true]);
  const fits = (data: Uint8Array): boolean => tilePictureFits({ ...jpeg, data }, last);
  const frame = jpeg.data.findIndex((byte, at) => byte === 0xff && jpeg.data[at + 1] === 0xc0);
  expect([...jpeg.data.slice(frame, frame + 19)], 'the frame header of 4:4:4').toEqual([0xff, 0xc0, 0, 17, 8, 0, 56, 1, 128, 3, 1, 0x11, 0, 2, 0x11, 1, 3, 0x11, 1]);
  const saying = (at: number, value: number): Uint8Array => { const data = jpeg.data.slice(); data[frame + at] = value; return data; };
  // Windows writes 0x22 for the first part with 4:2:0, and 0x21 with 4:2:2.
  for (const part of [11, 14, 17]) for (const value of [0x22, 0x21, 0x12, 0x41, 0]) expect(fits(saying(part, value)), `sampling ${value} at ${part}`).toBe(false);
  for (const [what, at, value] of [['narrower', 8, 127], ['wider', 7, 2], ['higher', 6, 57], ['gray', 9, 1], ['four parts', 9, 4], ['progressive', 1, 0xc2], ['arithmetic', 1, 0xc9]] as const)
    expect(fits(saying(at, value)), what).toBe(false);
  const before = (...extra: number[]): Uint8Array => new Uint8Array([...jpeg.data.subarray(0, frame), ...extra, ...jpeg.data.subarray(frame)]);
  expect(fits(before())).toBe(true);
  expect(fits(before(0xff, 0xdb, 0, 3, 0)), 'another table').toBe(true);
  for (const [what, marker] of [['a rotation', 0xe1], ['colors of its own', 0xe2], ['a note', 0xfe], ['a restart interval', 0xdd]] as const) expect(fits(before(0xff, marker, 0, 4, 0, 0)), what).toBe(false);
  expect(fits(before(0xff)), 'a byte that says nothing').toBe(false);
  expect(fits(before(0xff, 0x01)), 'a marker without a length').toBe(false);
  for (let size = 0; size < frame + 19; size += 1) if (fits(jpeg.data.slice(0, size))) throw new Error('A JPEG that ends after ' + size + ' bytes');
  for (const place of [{ ...last, width: 383 }, { ...last, height: 64 }, { ...last, width: 56, height: 384 }]) expect(tilePictureFits(jpeg, place), 'another place').toBe(false);
});

test('the largest picture fits the existing packet and one byte more does not', () => {
  const frame = new Uint8Array(24);
  frame[7] = frame[8] = 1;
  const picture = (size: number) => encodeConsole({ op: 'frame', generation: 1, mapping: 1, frame, jpeg: new Uint8Array(size).fill(255) }, 'host');
  const largest = picture(MAX_CONSOLE_MESSAGE_BYTES - 13 - 24);
  expect(largest?.length).toBe(262_108);
  expect(decodeConsole(largest!, 'host')?.op).toBe('frame');
  expect(picture(MAX_CONSOLE_MESSAGE_BYTES - 13 - 24 + 1)).toBeNull();
});

test('the largest tiles fit the record for a picture and one byte more does not', () => {
  const base = new Uint8Array(24);
  base[7] = base[8] = 1;
  const frame = base.slice();
  frame[7] = 2;
  const head = { op: 'tiles', generation: 1, mapping: 1, frame, base } as const;
  const tiles = (size: number): Tile[] => [{ index: 0, format: 'png', data: new Uint8Array(100_000).fill(255) }, { index: 1, format: 'jpeg', data: new Uint8Array(size).fill(255) }];
  const largest = encodeConsole({ ...head, tiles: tiles(145_647) }, 'host')!;
  expect([largest.length, largest.length + 36, records.MAX_PICTURE_RECORD_BYTES]).toEqual([245_724, 245_760, 245_760]);
  expect(decodeConsole(largest, 'host')).toEqual({ ...head, tiles: tiles(145_647) });
  expect(encodeConsole({ ...head, tiles: tiles(145_648) }, 'host')).toBeNull();
  const longer = new Uint8Array([...largest, 255]); // The last tile says so, and it is all there.
  new DataView(longer.buffer).setUint32(63 + 7 + 100_000 + 3, 145_648);
  expect(decodeConsole(longer, 'host')).toBeNull();
  // One tile costs 99 bytes of the record and 7 more.
  expect(encodeConsole({ ...head, tiles: [{ index: 0, format: 'png', data: new Uint8Array(1) }] }, 'host')!.length + 36).toBe(99 + 7 + 1);
});

test('what only a program could get wrong is refused as well', () => {
  const screen = { op: 'screen', generation: 1, mapping: 1, kind: 'ordinary', coverage: 'local', width: 800, height: 600, control: true } as const;
  expect(encodeConsole(screen, 'host')).toHaveLength(24);
  for (const control of [undefined, null, 1, 'yes']) expect(encodeConsole({ ...screen, control } as unknown as ConsoleMessage, 'host')).toBeNull();
  const id = (number: number): Uint8Array => { const made = new Uint8Array(24).fill(1, 8); made[7] = number; return made; };
  const tiles = (...list: unknown[]): Uint8Array | null => encodeConsole({ op: 'tiles', generation: 1, mapping: 1, frame: id(2), base: id(1), tiles: list } as ConsoleMessage, 'host');
  const data = new Uint8Array([1]);
  expect(tiles({ index: 0, format: 'png', data })).not.toBeNull();
  for (const wrong of [{ index: 0.5, format: 'png', data }, { index: -1, format: 'png', data }, { index: NaN, format: 'png', data }, { index: 0, format: 'webp', data }, { index: 0, format: 'png', data: new Uint8Array() }])
    expect(tiles(wrong), JSON.stringify(wrong)).toBeNull();
});

test('a signed receipt or request for a new beginning has 109 bytes', async () => {
  await sodium.ready;
  const pair = sodium.crypto_sign_keypair();
  const frame = new Uint8Array(24).fill(1);
  frame.fill(0, 0, 7);
  for (const op of ['ack', 'cleared', 'resync'] as const) {
    const message = encodeConsole({ op, generation: 1, mapping: 1, frame }, 'viewer')!;
    const proof = signConsole(message, 0, new Uint8Array(32), pair.privateKey);
    expect([message.length, proof?.length, Buffer.from(proof!.subarray(0, 4)).toString()], op).toEqual([37, 109, 'FVI2']);
    expect(signConsole(message, 1, new Uint8Array(32), pair.privateKey), 'and no age').toBeNull();
  }
});

const scopeUntil = (hardExpiry: number): ConsoleScope =>
  ({ attempt: 'attempt-a', connection: 'connection-a', binding: 'binding-a', enrollment: 7, hardExpiry });

function picture(generation: number, mapping: number, sequence: number, nonce: number): FrameRef {
  const id = new Uint8Array(24);
  new DataView(id.buffer).setBigUint64(0, BigInt(sequence));
  id[8] = nonce;
  return { generation, mapping, id };
}

function apply(state: ConsoleState, own: ConsoleScope, line: string): boolean {
  const [time, name, ...words] = line.split(' ') as [string, string, ...string[]];
  const now = Number(time);
  const n = words.map(Number);
  const other = name.startsWith('other:'); // Genuine evidence, but for another attempt.
  const scope = other ? { ...own, attempt: 'attempt-b' } : own;
  const frame = (at = 0) => picture(n[at]!, n[at + 1]!, n[at + 2]!, n[at + 3]!);
  switch (other ? name.slice(6) : name) {
    case 'observe': {
      const seen: ConsoleObservation = {
        console: n[0] === 1, session: n[1]!, lock: words[2] as ConsoleObservation['lock'], logon: n[3]!, prelogon: n[4] === 1,
        desktop: words[5] as ConsoleObservation['desktop'], uac: n[6] === 1, context: n[7]!, helper: n[8]!, layout: n[9]!, width: n[10]!,
        height: n[11]!, coverage: words[12] as StopCoverage,
      };
      return state.observe(now, scope, seen);
    }
    case 'screen': return state.screen(now);
    case 'capture': return state.beginCapture(now, { generation: n[0]!, mapping: n[1]! }) !== 0;
    case 'captured': return state.endCapture(now, scope, n[0]!, n[1] === 1);
    case 'returned': return state.returnCapture(now, scope, n[0]!);
    case 'frame': return state.frame(now, scope, n[0]!, frame(1));
    case 'ack': return state.ack(now, frame());
    case 'cleared': return state.cleared(now, frame());
    case 'input': return state.beginInput(now, frame(), n[4]!, n[5]!, words[6] as InputEffect, n[7]!) !== 0;
    case 'done': return state.completeInput(now, scope, n[0]!, words[1] as Delivery);
    case 'grant': return state.grant(now, scope, n[0]!);
    case 'authority': return state.authority(now, scope, n[0] === 1, n[1] === 1);
    case 'settle': return state.settle(now, scope, n[0]!, words[1] as Owed, n[2] === 1);
    case 'helper_exited': return state.helperExited(now, scope, n[0]!);
    case 'stop': return state.stop(now, scope, words[0] as 'stop' | 'revoked');
    case 'receipt': return state.receipt(now, scope, n[0] === 1);
    case 'tick': state.tick(now); return true;
    case 'wants_capture': state.tick(now); return state.needsCapture;
    default: throw new Error('Unknown event in the shared cases: ' + name);
  }
}

test('the console rules follow every shared trace', () => {
  let state: ConsoleState | undefined;
  let scope = scopeUntil(0);
  let trace = '';
  let traces = 0;
  for (const line of lines.filter(ofTrace)) {
    if (line.startsWith('trace ')) {
      const [, name, start, hard, grant, generation, mapping] = line.split(' ');
      trace = name!;
      traces += 1;
      scope = scopeUntil(Number(hard));
      state = new ConsoleState(scope, Number(start), Number(grant), { generation: Number(generation), mapping: Number(mapping) });
      continue;
    }
    const [event, expected] = line.split(' => ') as [string, string];
    const accepted = apply(state!, scope, event);
    const { generation, mapping } = state!.stamp;
    expect([accepted ? 'ok' : 'no', state!.phase, Number(state!.control), generation, mapping, state!.reason, Number(state!.confirmed)].join(' '),
      trace + ': ' + event).toBe(expected);
  }
  expect(traces).toBeGreaterThanOrEqual(95);
});

const lockScreen: ConsoleObservation = { console: true, session: 1, lock: 'locked', logon: 1, prelogon: false, desktop: 'default', uac: false,
  context: 0, helper: 1, layout: 1, width: 1280, height: 800, coverage: 'milepost' };

test('three quiet minutes stay on one screen without losing control', () => {
  const scope = scopeUntil(185_000);
  const state = new ConsoleState(scope, 0, 3_000);
  expect(state.authority(0, scope, true, true) && state.observe(0, scope, lockScreen) && state.screen(0)).toBe(true);
  let pictures = 0;
  let captures = 0;
  let capture = 0;
  for (let now = 100; now <= 180_000; now += 100) {
    let healthy = state.grant(now, scope, now + 3_000);
    if (state.needsCapture) {
      if (capture) healthy &&= state.returnCapture(now, scope, capture);
      captures += 1;
      capture = state.beginCapture(now, state.stamp);
      healthy &&= state.endCapture(now, scope, capture, true);
    }
    if (state.needsFrame && capture) {
      const frame = picture(state.stamp.generation, state.stamp.mapping, pictures += 1, 1);
      healthy &&= state.frame(now, scope, capture, frame) && state.ack(now, frame);
      capture = 0;
    }
    if (!healthy || !state.control) throw new Error('A healthy quiet screen lapsed at ' + now);
  }
  expect([state.phase, state.stamp.generation]).toEqual(['controlling', 1]);
  expect(pictures, 'one each second, so that a desktop at rest never looks like a silent line').toBeGreaterThanOrEqual(160);
  expect(pictures).toBeLessThanOrEqual(181);
  expect(captures).toBeGreaterThanOrEqual(170);
  expect(captures).toBeLessThanOrEqual(181);
});

test('evidence that differs in one scope field is refused', () => {
  const own = scopeUntil(50_000);
  for (const change of [{ attempt: 'x' }, { connection: 'x' }, { binding: 'x' }, { enrollment: 8 }, { hardExpiry: 50_001 }]) {
    const other = { ...own, ...change };
    const state = new ConsoleState(own, 0, 1_000);
    expect([state.authority(0, other, true, true), state.observe(0, other, lockScreen), state.grant(0, other, 2_000),
      state.helperExited(0, other, 1), state.stop(0, other, 'stop'), state.phase]).toEqual([false, false, false, false, false, 'switching']);
    expect([state.stop(0, own, 'stop'), state.receipt(1, other, true), state.receipt(1, own, true), state.confirmed]).toEqual([true, false, true, true]);
  }
});

test('the viewer acknowledges only the exact picture it painted on the current screen', () => {
  const screen = new ViewerScreen();
  const show = (generation: number, mapping: number): ConsoleMessage =>
    ({ op: 'screen', generation, mapping, kind: 'locked', coverage: 'milepost', width: 1280, height: 800, control: true });
  const frame = (ref: FrameRef): ConsoleMessage => ({ op: 'frame', generation: ref.generation, mapping: ref.mapping, frame: ref.id, jpeg: new Uint8Array([255]) });
  const first = picture(1, 1, 1, 1);
  const second = picture(2, 2, 3, 1);

  expect(screen.receive(frame(first)).decode, 'no picture before its screen').toBeNull();
  expect(screen.receive({ op: 'switch', generation: 1, mapping: 0 }).clear).toBe(true);
  expect(screen.receive(show(1, 1)).clear).toBe(true);
  const decoding = screen.receive(frame(first)).decode!;
  expect(decoding).toEqual(first);
  decoding.id.fill(0); // The page cannot change what the viewer remembers.
  expect(screen.receive(frame(picture(1, 1, 2, 1))).decode, 'one picture at a time').toBeNull();
  expect(screen.mayPaint(picture(1, 1, 1, 2)), 'another identifier').toBe(false);
  expect(screen.mayPaint(first)).toBe(true);
  expect(screen.painted(first, true)).toEqual({ op: 'ack', generation: 1, mapping: 1, frame: first.id });
  expect(screen.painted(first, true), 'one acknowledgment').toBeNull();
  expect(screen.receive(frame(first)).decode, 'a picture that was already shown').toBeNull();

  expect(screen.receive(frame(picture(1, 1, 2, 1))).decode).not.toBeNull();
  expect(screen.receive({ op: 'switch', generation: 2, mapping: 0 }), 'the page says which picture it dropped')
    .toEqual({ clear: true, decode: null, cleared: { op: 'cleared', generation: 1, mapping: 1, frame: picture(1, 1, 2, 1).id } });
  expect(screen.receive({ op: 'switch', generation: 2, mapping: 0 }).cleared, 'once').toBeUndefined();
  expect(screen.mayPaint(picture(1, 1, 2, 1)), 'a slow decode from the old screen').toBe(false);
  expect(screen.painted(picture(1, 1, 2, 1), true)).toBeNull();
  expect(screen.receive({ op: 'switch', generation: 1, mapping: 0 }).clear, 'an old switch').toBe(false);
  expect(screen.receive(show(1, 1)).clear, 'an old screen').toBe(false);
  expect(screen.receive(show(2, 2)).clear).toBe(true);
  expect(screen.receive(frame(picture(2, 2, 2, 1))).decode, 'a number used on the last screen').toBeNull();
  expect(screen.receive(frame(second)).decode).toEqual(second);
  expect(screen.painted(second, false), 'a failed paint is never acknowledged').toBeNull();
  const last = picture(2, 2, 4, 1);
  expect(screen.receive(frame(last)).decode).toEqual(last);
  screen.close();
  expect([screen.mayPaint(last), screen.painted(last, true)], 'nothing after Stop').toEqual([false, null]);
  expect(screen.receive({ op: 'switch', generation: 9, mapping: 0 }).clear).toBe(false);
});

test('tiles are one picture like every other, and a new beginning is asked for once', () => {
  const screen = new ViewerScreen();
  const desktop: ConsoleMessage = { op: 'screen', generation: 1, mapping: 1, kind: 'ordinary', coverage: 'local', width: 1920, height: 1080, control: true };
  const whole = (ref: FrameRef): ConsoleMessage => ({ op: 'frame', generation: ref.generation, mapping: ref.mapping, frame: ref.id, jpeg: new Uint8Array([255]) });
  const parts = (ref: FrameRef, base: FrameRef): ConsoleMessage =>
    ({ op: 'tiles', generation: ref.generation, mapping: ref.mapping, frame: ref.id, base: base.id, tiles: [{ index: 0, format: 'png', data: new Uint8Array([1]) }] });
  const [first, second, third, fourth] = [1, 2, 3, 4].map((number) => picture(1, 1, number, 1)) as [FrameRef, FrameRef, FrameRef, FrameRef];
  screen.receive({ op: 'switch', generation: 1, mapping: 0 });
  screen.receive(desktop);
  expect(screen.again(), 'nothing came that it could name').toBeNull();
  screen.receive(whole(first));
  expect(screen.painted(first, true)?.op).toBe('ack');
  expect(screen.receive(parts(second, first)).decode).toEqual(second);
  expect(screen.receive(parts(third, second)).decode, 'one picture at a time').toBeNull();
  expect(screen.painted(second, true)).toEqual({ op: 'ack', generation: 1, mapping: 1, frame: second.id });

  expect(screen.receive(parts(third, second)).decode).toEqual(third);
  expect(screen.again()).toEqual({ op: 'resync', generation: 1, mapping: 1, frame: third.id });
  expect([screen.mayPaint(third), screen.painted(third, true), screen.again()], 'that picture is given up, and nobody asks twice').toEqual([false, null, null]);
  expect(screen.receive(whole(fourth)).decode, 'what was on its way already is not painted').toBeNull();
  expect(screen.receive({ op: 'switch', generation: 2, mapping: 0 }), 'but it is the one that is cleared')
    .toEqual({ clear: true, decode: null, cleared: { op: 'cleared', generation: 1, mapping: 1, frame: fourth.id } });
  screen.receive({ ...desktop, generation: 2, mapping: 2 });
  const next = picture(2, 2, 5, 1);
  expect(screen.receive(whole(next)).decode, 'the new screen starts over').toEqual(next);
  expect(screen.again()?.op, 'also with asking').toBe('resync');
  screen.close();
  expect(screen.again()).toBeNull();
});

test('a silent line takes input away after 1.5 s and the picture after 3 s', () => {
  const line = new ViewerLine(1_000);
  expect([line.look(2_499), line.next(1_000)]).toEqual(['live', 2_500]);
  line.painted(2_400, 2_401);
  expect([line.look(3_899), line.next(2_400), line.look(3_900), line.next(3_900), line.look(5_399), line.look(5_400), line.look(60_000)])
    .toEqual(['live', 3_900, 'slow', 5_400, 'slow', 'covered', 'covered']);
  expect(line.next(5_400), 'then only a picture changes it').toBeNull();

  const late = new ViewerLine(0); // Nobody had asked before the picture came.
  late.painted(1_500, 1_500);
  expect(late.look(1_501), 'a picture that comes too late was on its way for too long').toBe('slow');
});

test('after a silence the first picture is late, and only one that follows its receipt at once is new', () => {
  const after = (...pictures: [at: number, answered: number][]) => {
    const line = new ViewerLine(0);
    line.painted(100, 101);
    for (const one of pictures) line.painted(...one);
    const [last] = pictures.at(-1)!;
    return [line.look(last + 1), line.look(last + 1_499), line.look(last + 1_500)];
  };
  expect(after([4_000, 4_010], [4_200, 4_205])).toEqual(['live', 'live', 'slow']);
  expect(after([4_000, 4_010], [5_009, 5_010]), '999 ms').toEqual(['live', 'live', 'slow']);
  expect(after([4_000, 4_010], [5_010, 5_011]), '1,000 ms is too long').toEqual(['covered', 'covered', 'covered']);
  expect(after([4_000, 4_010], [5_010, 5_011], [5_300, 5_301]), 'and then it goes on with the next one').toEqual(['live', 'live', 'slow']);
  expect(after([1_700, 1_701]), 'a late picture alone never uncovers anything').toEqual(['slow', 'covered', 'covered']);
  expect(after([1_700, 1_701], [1_900, 1_901], [3_000, 3_001]), 'afterwards everything is as before').toEqual(['live', 'live', 'slow']);
  expect(after([1_700, 1_701], [1_900, 1_901], [3_500, 3_501], [3_600, 3_601]), 'also the next silence').toEqual(['live', 'live', 'slow']);
});

test('a screen needs a new beginning when nothing came for 1.5 s, not when a picture is only late', () => {
  const line = new ViewerLine(0);
  expect([line.silent(1_499), line.silent(1_500)]).toEqual([false, true]);
  line.painted(2_000, 2_001);
  expect([line.look(2_100), line.silent(2_100), line.next(2_100), line.silent(3_499), line.silent(3_500), line.next(3_500)]).toEqual(['slow', false, 3_000, false, true, null]);
});

test('a pause has exactly one byte, one or zero, for one screen, and only the host says it', () => {
  const bytes = (rest: string): Uint8Array => unhex('4643303209' + rest);
  expect(decodeConsole(bytes('000000030000000201'), 'host')).toEqual({ op: 'paused', generation: 3, mapping: 2, paused: true });
  expect(decodeConsole(bytes('000000030000000200'), 'host')).toEqual({ op: 'paused', generation: 3, mapping: 2, paused: false });
  for (const paused of [true, false]) {
    const message: ConsoleMessage = { op: 'paused', generation: 3, mapping: 2, paused };
    expect(encodeConsole(message, 'host')).toEqual(bytes(`0000000300000002${paused ? '01' : '00'}`));
    expect(encodeConsole(message, 'viewer')).toBeNull();
  }
  for (const [what, rest] of [['another value', '000000030000000202'], ['no value', '0000000300000002'], ['two values', '00000003000000020101'], ['no screen', '000000030000000001'], ['no generation', '000000000000000201']] as const)
    expect(decodeConsole(bytes(rest), 'host'), what).toBeNull();
  expect(decodeConsole(bytes('000000030000000201'), 'viewer')).toBeNull();
});

test('input also waits while the own renewals are silent, although pictures come', () => {
  const pictures = (line: ViewerLine, ...times: number[]) => { for (const at of times) line.painted(at, at + 5); };
  const line = new ViewerLine(0, 0);
  pictures(line, 100, 600, 1_100);
  expect([line.look(1_499), line.next(1_100), line.look(1_500), line.silent(1_500)]).toEqual(['live', 1_500, 'paused', true]);
  pictures(line, 1_600, 2_100);
  expect(line.look(2_100), 'pictures alone change nothing').toBe('paused');
  line.renewed(2_200);
  expect(line.look(2_200), 'and neither does the renewal alone').toBe('paused');
  pictures(line, 2_300);
  expect(line.look(2_300), 'the picture before this one was answered after the silence had begun').toBe('live');

  const gap = new ViewerLine(0, 0); // Nobody has looked at the clock in between.
  pictures(gap, 500, 1_000);
  gap.renewed(1_600);
  expect(gap.look(1_600)).toBe('paused');
  pictures(gap, 1_700);
  expect(gap.look(1_700), 'the receipt before was sent before the silence was one').toBe('paused');
  pictures(gap, 1_900);
  expect(gap.look(1_900)).toBe('live');

  const both = new ViewerLine(0, 0); // Nothing at all comes, and then the pictures are back first.
  expect([both.look(1_500), both.look(3_000)]).toEqual(['slow', 'covered']);
  pictures(both, 3_200, 3_400);
  expect(both.look(3_400), 'the picture is new, and the host still does not hear anything').toBe('paused');
  both.renewed(3_500);
  pictures(both, 3_900);
  expect(both.look(3_900)).toBe('live');

  const next = new ViewerLine(5_000, 3_000); // The silence began on the screen before.
  expect(next.look(5_000)).toBe('paused');
  pictures(next, 5_100, 5_300);
  expect([next.look(5_300), next.silent(5_300)], 'nobody could type here yet, so there is nothing to begin again for').toEqual(['paused', false]);
});

test('the word of the host counts as long as it stands, and it opens nothing by itself', () => {
  const line = new ViewerLine(0, 0);
  line.painted(100, 101);
  line.paused(true);
  expect(line.look(110)).toBe('paused');
  line.renewed(400);
  line.painted(500, 501);
  expect(line.look(510)).toBe('paused');
  line.paused(false);
  expect(line.look(520)).toBe('live');
  expect(line.look(2_000), 'the own clock goes on').toBe('slow');
  line.paused(false);
  expect(line.look(2_000)).toBe('slow');
});

test('identifiers are copied even when they arrive in a shared Buffer', () => {
  const first = picture(1, 1, 1, 1);
  const shared = Buffer.from(first.id);
  const screen = new ViewerScreen();
  screen.receive({ op: 'switch', generation: 1, mapping: 0 });
  screen.receive({ op: 'screen', generation: 1, mapping: 1, kind: 'locked', coverage: 'milepost', width: 1280, height: 800, control: true });
  const decoding = screen.receive({ op: 'frame', generation: 1, mapping: 1, frame: shared, jpeg: new Uint8Array([255]) }).decode!;
  decoding.id[8] = 2;
  shared[8] = 3;
  expect([screen.mayPaint(decoding), screen.mayPaint({ ...first, id: shared }), screen.mayPaint(first)]).toEqual([false, false, true]);

  const wire = Buffer.from(encodeConsole({ op: 'ack', generation: 1, mapping: 1, frame: first.id }, 'viewer')!);
  const ack = decodeConsole(wire, 'viewer');
  wire.fill(0);
  expect(ack).toEqual({ op: 'ack', generation: 1, mapping: 1, frame: first.id });

  const scope = scopeUntil(50_000);
  const state = new ConsoleState(scope, 0, 3_000);
  expect(state.authority(0, scope, true, true) && state.observe(0, scope, lockScreen) && state.screen(0)).toBe(true);
  const capture = state.beginCapture(0, state.stamp);
  const sent = Buffer.from(first.id);
  expect(state.endCapture(0, scope, capture, true) && state.frame(0, scope, capture, { ...first, id: sent })).toBe(true);
  sent[8] = 2;
  expect([state.ack(1, { ...first, id: sent }), state.ack(1, first)]).toEqual([false, true]);
});

test('FC03 allows two seconds behind the signed clock and never extends the deadline',async()=>{
  await sodium.ready;
  for(const skew of [-3000,-2001,-2000,-500,500,2000,3000]){
    const authority=sodium.crypto_sign_keypair(), host=sodium.crypto_sign_keypair(), viewer=sodium.crypto_sign_keypair();
    const session={digest:new Uint8Array(32).fill(4),epoch:0,generation:0,mapping:0,challenge:new Uint8Array(32).fill(5)};
    const notice=signDirect({...session,op:Op.Stop,role:Sender.Authority,started:10000,deadline:13000},authority.privateKey);
    let receipt:Uint8Array|undefined;
    const stop=new DirectStop(session.digest,20000,{mono:()=>0,wall:()=>10000+skew},viewer.privateKey,
      (role,b,s)=>sodium.crypto_sign_verify_detached(s,b,role===Sender.Authority?authority.publicKey:role===Sender.Host?host.publicKey:viewer.publicKey),
      wire=>{receipt=wire;return true;});
    if(skew < -2000){expect(()=>stop.receive(notice)).toThrow();continue;}
    stop.receive(notice);
    stop.settled(true);
    if(skew >= 3000){expect(receipt).toBeUndefined();continue;}
    const h=signDirect({...session,op:Op.HostStopped,role:Sender.Host,settled:0,flags:7},host.privateKey);
    const end=signDirect({...session,op:Op.Ended,role:Sender.Authority,ended:10000,reason:1,
      evidence:new Uint8Array([...h,...receipt!])},authority.privateKey);
    expect(stop.receive(end)?.confirmed).toBe(true);
  }
});

test('FC03 ViewerStopped and Ended use the original clocks, exact nested proof and clean settlement',async()=>{
  await sodium.ready;
  for(const scenario of ['normal','late notice','2500','sleep','3000','old debt','rewind','conflict','substitute','negative','forged host','hard expiry']){
    const authority=sodium.crypto_sign_keypair(), host=sodium.crypto_sign_keypair(), viewer=sodium.crypto_sign_keypair();
    const session={digest:new Uint8Array(32).fill(9),epoch:0,generation:0,mapping:0};
    const challenge=new Uint8Array(32).fill(8);
    const hard=scenario==='hard expiry'?12500:20000;
    const notice=(token=challenge)=>signDirect({...session,role:Sender.Authority,op:Op.Stop,started:10000,
      deadline:Math.min(hard,13000),challenge:token},authority.privateKey);
    let clock=0;
    const receipts:Uint8Array[]=[];
    const stop=new DirectStop(session.digest,hard,{mono:()=>scenario==='sleep'?0:clock,wall:()=>10000+clock},viewer.privateKey.slice(),
      (role,b,s)=>sodium.crypto_sign_verify_detached(s,b,role===Sender.Authority?authority.publicKey:role===Sender.Host?host.publicKey:viewer.publicKey),
      wire=>{receipts.push(wire);return true;});
    stop.begin(true);
    if(scenario!=='late notice')stop.receive(notice());
    clock=['2500','sleep'].includes(scenario)?2500:2499;
    stop.settled(scenario!=='old debt');
    if(scenario==='rewind')clock--;
    if(scenario==='conflict'){
      expect(()=>stop.receive(notice(new Uint8Array(32).fill(7)))).toThrow();continue;
    }
    stop.receive(notice());
    stop.receive(notice());
    if(['2500','sleep','old debt'].includes(scenario)){expect(receipts).toHaveLength(0);continue;}
    expect(receipts).toHaveLength(1);
    expect(decodeDirect(receipts[0]!,Sender.Viewer)).toMatchObject({op:Op.ViewerStopped,settled:2499,flags:7});
    const h=signDirect({...session,challenge,role:Sender.Host,op:Op.HostStopped,flags:7,settled:1},
      scenario==='forged host'?viewer.privateKey:host.privateKey);
    const v=scenario==='substitute'?signDirect({...session,challenge,role:Sender.Viewer,op:Op.ViewerStopped,flags:7,settled:2},viewer.privateKey):receipts[0]!;
    const negative=scenario==='negative';
    clock=scenario==='3000'?3000:scenario==='hard expiry'?2500:2999;
    const end=signDirect({...session,challenge,role:Sender.Authority,op:Op.Ended,reason:negative?2:1,
      evidence:negative?new Uint8Array():new Uint8Array([...h,...v]),ended:12499},authority.privateKey);
    if(['normal','late notice','negative'].includes(scenario))expect(stop.receive(end)?.confirmed).toBe(!negative);
    else expect(()=>stop.receive(end)).toThrow();
    expect(()=>stop.receive(end)).toThrow();
  }
});
