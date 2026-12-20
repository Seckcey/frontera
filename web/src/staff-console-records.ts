// frontera_console_v2 messages: ASCII "FC02", opcode (1 byte), generation and mapping (4 bytes each),
// then the fields of that message. Integers use network byte order. These messages travel inside the
// existing encrypted records. The same rules are in native/staff_console_protocol.hpp and the Agent's
// FronteraConsoleContract.cs, and all three run the shared cases in native/staff_console_vectors.txt,
// which native/staff_console_vectors.py writes.

import type { RemoteInput } from './input';
import {
  decodeFrameAckPayload, decodeValidatedInput, encodeValidatedInput, type ExpectedManifestScope, FRAME_ID_BYTES, MAX_HOST_MEDIA_BYTES,
  RECORD_PREFIX_BYTES, type VerifiedManifest, verifyManifestPayload,
} from './tunnel-records';

export const PAYLOAD_CONSOLE = 'frontera_console_v2'; // The page, the bootstrap and the signed manifest all name a session by it.

export type ConsoleDirection = 'host' | 'viewer';
export type ScreenKind = 'locked' | 'sign_in' | 'ordinary' | 'uac' | 'unknown';
export type StopCoverage = 'none' | 'local' | 'milepost';
export type TileFormat = 'jpeg' | 'png';
const QUALITIES = ['automatic', 'text', 'faster'] as const;
export type PictureQuality = typeof QUALITIES[number];

// The 1.34 peer marks the first ordinary JPEG with a single FC02-Q=1 comment. Older peers reject
// op 10. Never infer support from the relay, a previous screen, or bytes inside compressed pixels.
const QUALITY_OFFER = [0xff, 0xfe, 0, 10, 70, 67, 48, 50, 45, 81, 61, 49];
const MOVE_OFFER = [0xff, 0xfe, 0, 10, 70, 67, 48, 50, 45, 77, 61, 49]; // FC02-M=1, after the quality comment.
function offers(jpeg: Uint8Array, movement: boolean): boolean {
  if (jpeg.length < 6 || jpeg[0] !== 0xff || jpeg[1] !== 0xd8 || jpeg[2] !== 0xff) return false;
  const at = jpeg[3] === 0xe0 ? 4 + jpeg[4]! * 256 + jpeg[5]! : 2;
  const next = at + QUALITY_OFFER.length;
  return (at === 2 || at >= 6) && jpeg[next] === 0xff && QUALITY_OFFER.every((value, i) => jpeg[at + i] === value)
    && (!movement || (jpeg[next + MOVE_OFFER.length] === 0xff && MOVE_OFFER.every((value, i) => jpeg[next + i] === value)));
}

export const offersQuality = (jpeg: Uint8Array): boolean => offers(jpeg, false);
export const offersTabMove = (jpeg: Uint8Array): boolean => offers(jpeg, true);

export interface ScreenStamp { readonly generation: number; readonly mapping: number }
export interface Tile { readonly index: number; readonly format: TileFormat; readonly data: Uint8Array }
export interface TileRect { readonly left: number; readonly top: number; readonly width: number; readonly height: number }
export type ConsoleMessage = ScreenStamp & (
  | { readonly op: 'switch' }
  | { readonly op: 'screen'; readonly kind: ScreenKind; readonly coverage: StopCoverage; readonly width: number; readonly height: number;
    readonly control: boolean } // See takesInput.
  | { readonly op: 'frame'; readonly frame: Uint8Array; readonly jpeg: Uint8Array }
  | { readonly op: 'ack'; readonly frame: Uint8Array }
  | { readonly op: 'cleared'; readonly frame: Uint8Array } // Dropped after a switch, with a cleared canvas. Never proof that it was seen.
  // New parts of the ordinary desktop, over the picture that was acknowledged last, its `base`. All of them are painted, or none.
  | { readonly op: 'tiles'; readonly frame: Uint8Array; readonly base: Uint8Array; readonly tiles: readonly Tile[] }
  // Asks for a new screen that begins with a whole picture, and names the last picture that came. It allows nothing. Only for lock,
  // sign-in and UAC screens after a silent line, and when the picture under tiles is lost.
  | { readonly op: 'resync'; readonly frame: Uint8Array }
  // The host refuses input on the desktop that is shown, because it has not heard from the viewer for too long, or it takes input
  // again. The viewer cannot always see that for itself. It allows nothing: the host decides about every event.
  | { readonly op: 'paused'; readonly paused: boolean }
  | { readonly op: 'quality'; readonly frame: Uint8Array; readonly quality: PictureQuality }
  | { readonly op: 'moveTab'; readonly frame: Uint8Array; readonly down: boolean }
  | { readonly op: 'input'; readonly frame: Uint8Array; readonly sequence: number; readonly elapsedMs: number; readonly input: RemoteInput });

const OPS = ['switch', 'screen', 'frame', 'ack', 'input', 'cleared', 'tiles', 'resync', 'paused', 'quality', 'moveTab'] as const;
const KINDS = ['locked', 'sign_in', 'ordinary', 'uac', 'unknown'] as const;
const COVERAGES = ['none', 'local', 'milepost'] as const;
const TILE_FORMATS = ['jpeg', 'png'] as const; // 1 and 2.
const HEADER_BYTES = 13;
const AUTHENTICATION_BYTES = 17;
const RECORD_OVERHEAD_BYTES = RECORD_PREFIX_BYTES + AUTHENTICATION_BYTES;
export const MAX_CONSOLE_MESSAGE_BYTES = MAX_HOST_MEDIA_BYTES - RECORD_OVERHEAD_BYTES;
export const MAX_SCREEN_DIMENSION = 16_384;
export const MAX_SCREEN_PIXELS = 16_777_216; // 64 MiB uncompressed, the existing capture limit.

// The grid of an ordinary desktop: 512 x 64 pixels from the top left, row after row. At the right and at the bottom a tile has what
// is left of the screen, without padding. A desktop that is wider or higher than this has no tiles, only whole pictures.
export const TILE_WIDTH = 512;
export const TILE_HEIGHT = 64;
export const MAX_TILED_WIDTH = 3_840;
export const MAX_TILED_HEIGHT = 2_160;
export const MAX_TILES = 272;
// The host keeps the encrypted record of every picture within this, also of a whole one. Tiles above it are refused.
export const MAX_PICTURE_RECORD_BYTES = 245_760;
const TILES_HEAD_BYTES = 2 * FRAME_ID_BYTES + 2; // With the header and the record around it, 99 bytes.
const TILE_HEAD_BYTES = 7;

// Times that more than one part keeps, in milliseconds. Other kinds of session have their own, in tunnel-records.ts.
//
// Suspended input is a state of its own. Each end suspends it by itself. The viewer does after CONSOLE_SLOW_MS without a newly
// painted picture, or without any since the screen was announced. The host does after CONSOLE_SLOW_MS without an acknowledged picture
// or without a renewal from the viewer, whichever comes first. The viewer forgets what is held, the host lets go of it, and nothing
// is ever typed later. Generation, mapping, the numbers of the events and the picture under the tiles all stay. So it is not
// withdrawn permission: permission that ends, a covered Stop and another screen still end the generation.
//
// On the ordinary desktop input comes back by itself. The late picture is painted, behind the cover if there is one, and
// acknowledged. The next one has to be begun after the host got that acknowledgment, and painted less than CONSOLE_RECOVERY_MS after
// the viewer sent it. When this one is acknowledged as well, both leases hold and everything was let go of, the viewer uncovers and
// takes input again. Otherwise it goes on with the next one. Lock, sign-in and UAC screens need a `resync` instead, and a click
// before anything is typed.
export const CONSOLE_LEASE_MS = 10_000; // The longest signed lease.
export const CONSOLE_OUTSTANDING_MS = 12_000; // A picture without its acknowledgment ends the attempt after this,
export const CONSOLE_VISIBLE_MS = 12_000; // a painted picture that no other one follows does,
export const CONSOLE_FIRST_PICTURE_MS = 12_000; // and a screen without any, from its announcement.
export const CONSOLE_VIEWER_SETTLE_MS = 12_000; // After a screen has ended, for the viewer's `cleared`.
export const CONSOLE_LOCAL_SETTLE_MS = 2_500; // And for input, helper and peer, which do not need the line.
export const CONSOLE_SLOW_MS = 1_500; // Input is suspended.
export const CONSOLE_COVERED_MS = 3_000; // The viewer covers the old picture.
export const CONSOLE_RECOVERY_MS = 1_000; // See above.
export const CONSOLE_REFRESH_MS = 1_000; // A desktop at rest still gets a new picture this often.

// Stop may be Milepost-only on the lock and sign-in screens. The desktop and a UAC prompt need the local one.
export function coverageAllows(kind: ScreenKind, coverage: StopCoverage): boolean {
  if (kind === 'locked' || kind === 'sign_in') return coverage !== 'none';
  return kind !== 'unknown' && coverage === 'local';
}

// Whether a screen takes keys and clicks. `control` is what the host has announced with it, and a change needs a new screen. A UAC
// prompt can only be answered at the computer, whatever was announced.
export const takesInput = (kind: ScreenKind, control: boolean): boolean => control && kind !== 'uac' && kind !== 'unknown';

// How many tiles a desktop of this size has. Zero when it gets whole pictures only.
export function tileCount(width: number, height: number): number {
  if (!validScreen(width, height) || width > MAX_TILED_WIDTH || height > MAX_TILED_HEIGHT) return 0;
  return Math.ceil(width / TILE_WIDTH) * Math.ceil(height / TILE_HEIGHT);
}

// Where a tile is on such a desktop. Nothing when there is no such tile.
export function tileRect(width: number, height: number, index: number): TileRect | null {
  if (!Number.isInteger(index) || index < 0 || index >= tileCount(width, height)) return null;
  const columns = Math.ceil(width / TILE_WIDTH);
  const left = (index % columns) * TILE_WIDTH;
  const top = Math.floor(index / columns) * TILE_HEIGHT;
  return { left, top, width: Math.min(TILE_WIDTH, width - left), height: Math.min(TILE_HEIGHT, height - top) };
}

// Whether these tiles belong on what the viewer shows. `acknowledged` is the last picture that it has acknowledged on this screen,
// and null before the first one. The viewer asks this before it decodes any of them.
export function tilesFit(
  message: Extract<ConsoleMessage, { op: 'tiles' }>,
  screen: Extract<ConsoleMessage, { op: 'screen' }>,
  acknowledged: Uint8Array | null,
): boolean {
  const last = message.tiles.at(-1);
  return last !== undefined && screen.kind === 'ordinary' && message.generation === screen.generation && message.mapping === screen.mapping
    && acknowledged !== null && acknowledged.length === message.base.length && message.base.every((byte, at) => byte === acknowledged[at])
    && last.index < tileCount(screen.width, screen.height);
}

// The manifest of such a session has this one more signed field, and is otherwise the same. verifyManifestPayload refuses it, as it
// refuses every unknown field. This is here so that the pinned host page for the older kind of session stays exactly as it is.
export function verifyConsoleManifestPayload(
  bodyBytes: Uint8Array,
  parsed: Record<string, unknown>,
  expected: ExpectedManifestScope,
  nowWallMs: number,
  expectedPayload: typeof PAYLOAD_CONSOLE | 'frontera_console_v3' = PAYLOAD_CONSOLE,
): VerifiedManifest | null {
  const { payload, directPair, ...plain } = parsed;
  if (Object.hasOwn(parsed, 'directPair') && (payload !== 'frontera_console_v3' || typeof directPair !== 'string' ||
      !/^(?!0{64}$)[0-9a-f]{64}$/.test(directPair))) return null;
  return payload === expectedPayload ? verifyManifestPayload(bodyBytes, plain, expected, nowWallMs) : null;
}

const uint32 = (value: number, min = 0): boolean => Number.isInteger(value) && value >= min && value <= 0xffff_ffff;
const dimension = (value: number): boolean => uint32(value, 1) && value <= MAX_SCREEN_DIMENSION;
export const validScreen = (width: number, height: number): boolean =>
  dimension(width) && dimension(height) && width * height <= MAX_SCREEN_PIXELS;
const sequenceOf = (frame: Uint8Array): number => decodeFrameAckPayload(frame)?.frameSeq ?? 0;
const validFrame = (frame: Uint8Array): boolean => sequenceOf(frame) > 0;

// Accepts only the exact text our encoder writes, so two parsers cannot read one input differently.
function canonicalInput(bytes: Uint8Array): RemoteInput | null {
  const input = decodeValidatedInput(bytes);
  if (!input || (input.type === 'key' && /[\p{Control}\p{Surrogate}]/u.test(input.key))) return null;
  const again = encodeValidatedInput(input);
  return again && again.length === bytes.length && again.every((byte, index) => byte === bytes[index]) ? input : null;
}

const tilesBytes = (tiles: readonly Tile[]): number => tiles.reduce((size, tile) => size + TILE_HEAD_BYTES + tile.data.length, TILES_HEAD_BYTES);

function validTiles(frame: Uint8Array, base: Uint8Array, tiles: readonly Tile[]): boolean {
  if (!validFrame(base) || sequenceOf(frame) <= sequenceOf(base) || !tiles.length) return false;
  let next = 0; // The lowest number that may follow.
  for (const { index, format, data } of tiles) {
    if (!Number.isInteger(index) || index < next || index >= MAX_TILES || !TILE_FORMATS.includes(format) || !data.length) return false;
    next = index + 1;
  }
  return HEADER_BYTES + tilesBytes(tiles) + RECORD_OVERHEAD_BYTES <= MAX_PICTURE_RECORD_BYTES;
}

function readTiles(body: Uint8Array): Tile[] | null {
  if (body.length < TILES_HEAD_BYTES) return null;
  const view = new DataView(body.buffer, body.byteOffset, body.byteLength);
  const count = view.getUint16(TILES_HEAD_BYTES - 2);
  if (count > MAX_TILES) return null;
  const tiles: Tile[] = [];
  let at = TILES_HEAD_BYTES;
  for (let number = 0; number < count; number += 1) {
    if (body.length - at < TILE_HEAD_BYTES) return null;
    const index = view.getUint16(at);
    const format = TILE_FORMATS[body[at + 2]! - 1];
    const size = view.getUint32(at + 3);
    at += TILE_HEAD_BYTES;
    if (!format || size > body.length - at) return null;
    tiles.push({ index, format, data: body.slice(at, at + size) });
    at += size;
  }
  return at === body.length ? tiles : null;
}

function bodyOf(message: ConsoleMessage): Uint8Array | null {
  switch (message.op) {
    case 'switch': return new Uint8Array();
    case 'screen': {
      if (!coverageAllows(message.kind, message.coverage) || !validScreen(message.width, message.height) || typeof message.control !== 'boolean') return null;
      const body = new Uint8Array(11);
      body[0] = KINDS.indexOf(message.kind);
      body[1] = COVERAGES.indexOf(message.coverage);
      const view = new DataView(body.buffer);
      view.setUint32(2, message.width);
      view.setUint32(6, message.height);
      body[10] = message.control ? 1 : 0;
      return body;
    }
    case 'frame': {
      if (!validFrame(message.frame) || !message.jpeg.length) return null;
      const body = new Uint8Array(FRAME_ID_BYTES + message.jpeg.length);
      body.set(message.frame);
      body.set(message.jpeg, FRAME_ID_BYTES);
      return body;
    }
    case 'tiles': {
      if (!validTiles(message.frame, message.base, message.tiles)) return null;
      const body = new Uint8Array(tilesBytes(message.tiles));
      const view = new DataView(body.buffer);
      body.set(message.frame);
      body.set(message.base, FRAME_ID_BYTES);
      view.setUint16(TILES_HEAD_BYTES - 2, message.tiles.length);
      let at = TILES_HEAD_BYTES;
      for (const { index, format, data } of message.tiles) {
        view.setUint16(at, index);
        body[at + 2] = TILE_FORMATS.indexOf(format) + 1;
        view.setUint32(at + 3, data.length);
        body.set(data, at + TILE_HEAD_BYTES);
        at += TILE_HEAD_BYTES + data.length;
      }
      return body;
    }
    case 'paused': return typeof message.paused === 'boolean' ? new Uint8Array([message.paused ? 1 : 0]) : null;
    case 'moveTab': return typeof message.down === 'boolean' && validFrame(message.frame)
      ? new Uint8Array([...message.frame, Number(message.down)]) : null;
    case 'quality': {
      const value = QUALITIES.indexOf(message.quality);
      return value >= 0 && validFrame(message.frame) ? new Uint8Array([...message.frame, value]) : null;
    }
    case 'ack':
    case 'cleared':
    case 'resync': return validFrame(message.frame) ? message.frame : null;
    case 'input': {
      const text = encodeValidatedInput(message.input);
      if (!text || !canonicalInput(text) || !validFrame(message.frame) || !uint32(message.sequence, 1) || !uint32(message.elapsedMs)) return null;
      const body = new Uint8Array(FRAME_ID_BYTES + 8 + text.length);
      body.set(message.frame);
      const view = new DataView(body.buffer);
      view.setUint32(FRAME_ID_BYTES, message.sequence);
      view.setUint32(FRAME_ID_BYTES + 4, message.elapsedMs);
      body.set(text, FRAME_ID_BYTES + 8);
      return body;
    }
  }
}

const fromHost = (op: ConsoleMessage['op']): boolean => op === 'switch' || op === 'screen' || op === 'frame' || op === 'tiles' || op === 'paused';

export function encodeConsole(message: ConsoleMessage, direction: ConsoleDirection): Uint8Array | null {
  if (fromHost(message.op) !== (direction === 'host') || !uint32(message.generation, 1) || !uint32(message.mapping)
    || (message.op === 'switch') !== (message.mapping === 0)) return null;
  const body = bodyOf(message);
  if (!body || HEADER_BYTES + body.length > MAX_CONSOLE_MESSAGE_BYTES) return null;
  const bytes = new Uint8Array(HEADER_BYTES + body.length);
  bytes.set([0x46, 0x43, 0x30, 0x32, OPS.indexOf(message.op) + 1]); // "FC02"
  const view = new DataView(bytes.buffer);
  view.setUint32(5, message.generation);
  view.setUint32(9, message.mapping);
  bytes.set(body, HEADER_BYTES);
  return bytes;
}

export function decodeConsole(bytes: Uint8Array, direction: ConsoleDirection): ConsoleMessage | null {
  if (bytes.length < HEADER_BYTES || bytes.length > MAX_CONSOLE_MESSAGE_BYTES
    || bytes[0] !== 0x46 || bytes[1] !== 0x43 || bytes[2] !== 0x30 || bytes[3] !== 0x32) return null;
  const op = OPS[bytes[4]! - 1];
  if (!op || fromHost(op) !== (direction === 'host')) return null;
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const stamp = { generation: view.getUint32(5), mapping: view.getUint32(9) };
  if (!stamp.generation || (op === 'switch') !== (stamp.mapping === 0)) return null;
  const body = new Uint8Array(bytes.subarray(HEADER_BYTES)); // A copy, also when given a Buffer.

  if (op === 'switch') return body.length ? null : { op, ...stamp };
  if (op === 'paused') return body.length === 1 && body[0]! <= 1 ? { op, ...stamp, paused: body[0] === 1 } : null;
  if (op === 'screen') {
    if (body.length !== 11 || body[10]! > 1) return null;
    const kind = KINDS[body[0]!];
    const coverage = COVERAGES[body[1]!];
    const width = view.getUint32(HEADER_BYTES + 2);
    const height = view.getUint32(HEADER_BYTES + 6);
    return kind && coverage && coverageAllows(kind, coverage) && validScreen(width, height)
      ? { op, ...stamp, kind, coverage, width, height, control: body[10] === 1 } : null;
  }
  const frame = body.slice(0, FRAME_ID_BYTES);
  if (!validFrame(frame)) return null;
  if (op === 'tiles') {
    const base = body.slice(FRAME_ID_BYTES, 2 * FRAME_ID_BYTES);
    const tiles = readTiles(body);
    return tiles && validTiles(frame, base, tiles) ? { op, ...stamp, frame, base, tiles } : null;
  }
  const rest = body.slice(FRAME_ID_BYTES);
  if (op === 'moveTab') return rest.length === 1 && rest[0]! <= 1 ? { op, ...stamp, frame, down: rest[0] === 1 } : null;
  if (op === 'quality') {
    const quality = rest.length === 1 && QUALITIES[rest[0]!];
    return quality ? { op, ...stamp, frame, quality } : null;
  }
  if (op === 'ack' || op === 'cleared' || op === 'resync') return rest.length ? null : { op, ...stamp, frame };
  if (op === 'frame') return rest.length ? { op, ...stamp, frame, jpeg: rest } : null;
  if (rest.length < 8) return null;
  const sequence = view.getUint32(HEADER_BYTES + FRAME_ID_BYTES);
  const elapsedMs = view.getUint32(HEADER_BYTES + FRAME_ID_BYTES + 4);
  const input = canonicalInput(rest.slice(8));
  return sequence && input ? { op, ...stamp, frame, sequence, elapsedMs, input } : null;
}
