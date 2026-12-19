// frontera_console_v1 messages: ASCII "FC01", opcode (1 byte), generation and mapping (4 bytes each),
// then the fields of that message. Integers use network byte order. These messages travel inside the
// existing encrypted records. Nothing sends them yet. The same rules are in
// native/staff_console_protocol.hpp and the Agent's FronteraConsoleContract.cs, and all three run the
// shared cases in native/staff_console_vectors.txt.

import type { RemoteInput } from './input';
import {
  decodeFrameAckPayload, decodeValidatedInput, encodeValidatedInput, type ExpectedManifestScope, FRAME_ID_BYTES, MAX_HOST_MEDIA_BYTES,
  RECORD_PREFIX_BYTES, type VerifiedManifest, verifyManifestPayload,
} from './tunnel-records';

export const PAYLOAD_CONSOLE = 'frontera_console_v1'; // The page, the bootstrap and the signed manifest all name a session by it.

export type ConsoleDirection = 'host' | 'viewer';
export type ScreenKind = 'locked' | 'sign_in' | 'ordinary' | 'uac' | 'unknown';
export type StopCoverage = 'none' | 'local' | 'milepost';
export interface ScreenStamp { readonly generation: number; readonly mapping: number }
export type ConsoleMessage = ScreenStamp & (
  | { readonly op: 'switch' }
  | { readonly op: 'screen'; readonly kind: ScreenKind; readonly coverage: StopCoverage; readonly width: number; readonly height: number }
  | { readonly op: 'frame'; readonly frame: Uint8Array; readonly jpeg: Uint8Array }
  | { readonly op: 'ack'; readonly frame: Uint8Array }
  | { readonly op: 'cleared'; readonly frame: Uint8Array } // Dropped after a switch, with a cleared canvas. Never proof that it was seen.
  | { readonly op: 'input'; readonly frame: Uint8Array; readonly sequence: number; readonly elapsedMs: number; readonly input: RemoteInput });

const OPS = ['switch', 'screen', 'frame', 'ack', 'input', 'cleared'] as const;
const KINDS = ['locked', 'sign_in', 'ordinary', 'uac', 'unknown'] as const;
const COVERAGES = ['none', 'local', 'milepost'] as const;
const HEADER_BYTES = 13;
const AUTHENTICATION_BYTES = 17;
export const MAX_CONSOLE_MESSAGE_BYTES = MAX_HOST_MEDIA_BYTES - RECORD_PREFIX_BYTES - AUTHENTICATION_BYTES;
export const MAX_SCREEN_DIMENSION = 16_384;
export const MAX_SCREEN_PIXELS = 16_777_216; // 64 MiB uncompressed, the existing capture limit.

// Stop may be Milepost-only on the lock and sign-in screens. The desktop and a UAC prompt need the local one.
export function coverageAllows(kind: ScreenKind, coverage: StopCoverage): boolean {
  if (kind === 'locked' || kind === 'sign_in') return coverage !== 'none';
  return kind !== 'unknown' && coverage === 'local';
}

// The manifest of such a session has this one more signed field, and is otherwise the same. verifyManifestPayload refuses it, as it
// refuses every unknown field. This is here so that the pinned host page for the older kind of session stays exactly as it is.
export function verifyConsoleManifestPayload(
  bodyBytes: Uint8Array,
  parsed: Record<string, unknown>,
  expected: ExpectedManifestScope,
  nowWallMs: number,
): VerifiedManifest | null {
  const { payload, ...plain } = parsed;
  return payload === PAYLOAD_CONSOLE ? verifyManifestPayload(bodyBytes, plain, expected, nowWallMs) : null;
}

const uint32 = (value: number, min = 0): boolean => Number.isInteger(value) && value >= min && value <= 0xffff_ffff;
const dimension = (value: number): boolean => uint32(value, 1) && value <= MAX_SCREEN_DIMENSION;
export const validScreen = (width: number, height: number): boolean =>
  dimension(width) && dimension(height) && width * height <= MAX_SCREEN_PIXELS;
const validFrame = (frame: Uint8Array): boolean => decodeFrameAckPayload(frame) !== null;

// Accepts only the exact text our encoder writes, so two parsers cannot read one input differently.
function canonicalInput(bytes: Uint8Array): RemoteInput | null {
  const input = decodeValidatedInput(bytes);
  if (!input || (input.type === 'key' && /[\p{Control}\p{Surrogate}]/u.test(input.key))) return null;
  const again = encodeValidatedInput(input);
  return again && again.length === bytes.length && again.every((byte, index) => byte === bytes[index]) ? input : null;
}

function bodyOf(message: ConsoleMessage): Uint8Array | null {
  switch (message.op) {
    case 'switch': return new Uint8Array();
    case 'screen': {
      if (!coverageAllows(message.kind, message.coverage) || !validScreen(message.width, message.height)) return null;
      const body = new Uint8Array(10);
      body[0] = KINDS.indexOf(message.kind);
      body[1] = COVERAGES.indexOf(message.coverage);
      const view = new DataView(body.buffer);
      view.setUint32(2, message.width);
      view.setUint32(6, message.height);
      return body;
    }
    case 'frame': {
      if (!validFrame(message.frame) || !message.jpeg.length) return null;
      const body = new Uint8Array(FRAME_ID_BYTES + message.jpeg.length);
      body.set(message.frame);
      body.set(message.jpeg, FRAME_ID_BYTES);
      return body;
    }
    case 'ack':
    case 'cleared': return validFrame(message.frame) ? message.frame : null;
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

const fromHost = (op: ConsoleMessage['op']): boolean => op === 'switch' || op === 'screen' || op === 'frame';

export function encodeConsole(message: ConsoleMessage, direction: ConsoleDirection): Uint8Array | null {
  if (fromHost(message.op) !== (direction === 'host') || !uint32(message.generation, 1) || !uint32(message.mapping)
    || (message.op === 'switch') !== (message.mapping === 0)) return null;
  const body = bodyOf(message);
  if (!body || HEADER_BYTES + body.length > MAX_CONSOLE_MESSAGE_BYTES) return null;
  const bytes = new Uint8Array(HEADER_BYTES + body.length);
  bytes.set([0x46, 0x43, 0x30, 0x31, OPS.indexOf(message.op) + 1]); // "FC01"
  const view = new DataView(bytes.buffer);
  view.setUint32(5, message.generation);
  view.setUint32(9, message.mapping);
  bytes.set(body, HEADER_BYTES);
  return bytes;
}

export function decodeConsole(bytes: Uint8Array, direction: ConsoleDirection): ConsoleMessage | null {
  if (bytes.length < HEADER_BYTES || bytes.length > MAX_CONSOLE_MESSAGE_BYTES
    || bytes[0] !== 0x46 || bytes[1] !== 0x43 || bytes[2] !== 0x30 || bytes[3] !== 0x31) return null;
  const op = OPS[bytes[4]! - 1];
  if (!op || fromHost(op) !== (direction === 'host')) return null;
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const stamp = { generation: view.getUint32(5), mapping: view.getUint32(9) };
  if (!stamp.generation || (op === 'switch') !== (stamp.mapping === 0)) return null;
  const body = new Uint8Array(bytes.subarray(HEADER_BYTES)); // A copy, also when given a Buffer.

  if (op === 'switch') return body.length ? null : { op, ...stamp };
  if (op === 'screen') {
    if (body.length !== 10) return null;
    const kind = KINDS[body[0]!];
    const coverage = COVERAGES[body[1]!];
    const width = view.getUint32(HEADER_BYTES + 2);
    const height = view.getUint32(HEADER_BYTES + 6);
    return kind && coverage && coverageAllows(kind, coverage) && validScreen(width, height)
      ? { op, ...stamp, kind, coverage, width, height } : null;
  }
  const frame = body.slice(0, FRAME_ID_BYTES);
  if (!validFrame(frame)) return null;
  const rest = body.slice(FRAME_ID_BYTES);
  if (op === 'ack' || op === 'cleared') return rest.length ? null : { op, ...stamp, frame };
  if (op === 'frame') return rest.length ? { op, ...stamp, frame, jpeg: rest } : null;
  if (rest.length < 8) return null;
  const sequence = view.getUint32(HEADER_BYTES + FRAME_ID_BYTES);
  const elapsedMs = view.getUint32(HEADER_BYTES + FRAME_ID_BYTES + 4);
  const input = canonicalInput(rest.slice(8));
  return sequence && input ? { op, ...stamp, frame, sequence, elapsedMs, input } : null;
}
