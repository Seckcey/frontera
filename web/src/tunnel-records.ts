import sodium from 'libsodium-wrappers-sumo';
import type { StateAddress } from 'libsodium-wrappers-sumo';
import { parseInput, type RemoteInput } from './input';
import { record, type Role } from './protocol';

export const PURPOSE_STAFF = 'staff';
export const PATH_CONTROL = '/frontera/v2/control';
export const PATH_MEDIA = '/frontera/v2/media';

export const TYPE_MANIFEST = 'frontera-manifest-v2';
export const TYPE_CHALLENGE_RESPONSE = 'frontera-challenge-v2';
export const TYPE_LEASE = 'frontera-lease-v2';
export const TYPE_STOP = 'frontera-stop-v2';
export const TYPE_STOPPED = 'frontera-stopped-v2';
export const TYPE_ENDED = 'frontera-ended-v2';

export const MAX_HOST_MEDIA_BYTES = 262_144;
export const MAX_VIEWER_MEDIA_BYTES = 16_384;
export const MAX_AUTHORITY_WIRE_BYTES = 8_192;
export const MAX_AUTHORITY_BODY_BYTES = 4_096;
export const MAX_CONTROL_TEXT_CHARS = MAX_AUTHORITY_WIRE_BYTES;
export const MAX_LEASE_TTL_MS = 3_000;
export const MAX_HARD_LIFETIME_MS = 24 * 60 * 60 * 1_000;
export const INITIAL_JOIN_BUDGET_MS = 12_000;
export const FIRST_FRAME_BUDGET_MS = 8_000;
export const OUTSTANDING_FRAME_TIMEOUT_MS = 3_500;
export const VISIBLE_FRAME_TIMEOUT_MS = 4_000;
export const STOP_CONFIRM_BUDGET_MS = 3_000;
export const CHALLENGE_PACE_MS = 800;
export const ACK_PACE_MS = 40;

export const RECORD_VERSION = 2;
export const RECORD_PREFIX_BYTES = 19;
export const FRAME_ID_BYTES = 24;
export const FRAME_NONCE_BYTES = 16;

const RECORD_MAGIC = new Uint8Array([0x46, 0x54, 0x56, 0x32]); // "FTV2"
const AAD_BYTES = 55;
const B64URL_RE = /^[A-Za-z0-9_-]+$/;
const utf8Encoder = new TextEncoder();
const utf8Decoder = new TextDecoder('utf-8', { fatal: true });

export const StreamDirection = {
  ViewerToHost: 1,
  HostToViewer: 2,
} as const;
export type StreamDirection = (typeof StreamDirection)[keyof typeof StreamDirection];

export const RecordKind = {
  Ready: 1,
  Lease: 2,
  Frame: 3,
  FrameAck: 4,
  Input: 5,
} as const;
export type RecordKind = (typeof RecordKind)[keyof typeof RecordKind];

export function isRecordKind(value: number): value is RecordKind {
  return (
    value === RecordKind.Ready ||
    value === RecordKind.Lease ||
    value === RecordKind.Frame ||
    value === RecordKind.FrameAck ||
    value === RecordKind.Input
  );
}

export function encodeUtf8(text: string): Uint8Array {
  return utf8Encoder.encode(text);
}

export function decodeUtf8Strict(bytes: Uint8Array): string | null {
  try {
    return utf8Decoder.decode(bytes);
  } catch {
    return null;
  }
}

export function isPlainRecord(value: unknown): value is Record<string, unknown> {
  return record(value) && Object.getPrototypeOf(value) === Object.prototype;
}

export function hasExactKeys(value: unknown, keys: readonly string[]): boolean {
  if (!isPlainRecord(value)) return false;
  const own = Object.getOwnPropertyNames(value);
  if (own.length !== keys.length) return false;
  for (const key of keys) {
    if (!Object.prototype.hasOwnProperty.call(value, key)) return false;
  }
  return true;
}

export const MAX_STRICT_JSON_DEPTH = 32;

export function isSafePositiveInt(value: unknown): value is number {
  return typeof value === 'number' && Number.isSafeInteger(value) && value >= 1;
}

function skipJsonWhitespace(text: string, start: number): number {
  let i = start;
  while (i < text.length) {
    const ch = text.charCodeAt(i);
    if (ch !== 0x20 && ch !== 0x09 && ch !== 0x0a && ch !== 0x0d) break;
    i++;
  }
  return i;
}

function isAsciiHexDigit(ch: number): boolean {
  return (ch >= 0x30 && ch <= 0x39) || (ch >= 0x41 && ch <= 0x46) || (ch >= 0x61 && ch <= 0x66);
}

function scanStrictJsonString(
  text: string,
  start: number,
  decode: boolean,
): { readonly value: string; readonly next: number } | null {
  if (start >= text.length || text.charCodeAt(start) !== 0x22) return null;
  let i = start + 1;
  let hasEscape = false;
  while (i < text.length) {
    const ch = text.charCodeAt(i);
    if (ch === 0x22) {
      if (!decode) {
        return { value: '', next: i + 1 };
      }
      if (!hasEscape) {
        return { value: text.slice(start + 1, i), next: i + 1 };
      }
      try {
        const decoded: unknown = JSON.parse(text.slice(start, i + 1));
        if (typeof decoded !== 'string') return null;
        return { value: decoded, next: i + 1 };
      } catch {
        return null;
      }
    }
    if (ch < 0x20) return null;
    if (ch === 0x5c) {
      hasEscape = true;
      i++;
      if (i >= text.length) return null;
      const esc = text.charCodeAt(i);
      if (
        esc === 0x22 ||
        esc === 0x5c ||
        esc === 0x2f ||
        esc === 0x62 ||
        esc === 0x66 ||
        esc === 0x6e ||
        esc === 0x72 ||
        esc === 0x74
      ) {
        i++;
        continue;
      }
      if (esc === 0x75) {
        if (
          i + 4 >= text.length ||
          !isAsciiHexDigit(text.charCodeAt(i + 1)) ||
          !isAsciiHexDigit(text.charCodeAt(i + 2)) ||
          !isAsciiHexDigit(text.charCodeAt(i + 3)) ||
          !isAsciiHexDigit(text.charCodeAt(i + 4))
        ) {
          return null;
        }
        i += 5;
        continue;
      }
      return null;
    }
    i++;
  }
  return null;
}

function scanStrictJsonPrimitive(text: string, idx: number): number {
  const len = text.length;
  const ch = text.charCodeAt(idx);
  if (ch === 0x74) {
    return text.startsWith('true', idx) ? idx + 4 : -1;
  }
  if (ch === 0x66) {
    return text.startsWith('false', idx) ? idx + 5 : -1;
  }
  if (ch === 0x6e) {
    return text.startsWith('null', idx) ? idx + 4 : -1;
  }
  let i = idx;
  if (ch === 0x2d) {
    i++;
    if (i >= len) return -1;
  }
  const firstDigit = text.charCodeAt(i);
  if (firstDigit === 0x30) {
    i++;
    if (i < len) {
      const afterZero = text.charCodeAt(i);
      if (afterZero >= 0x30 && afterZero <= 0x39) return -1;
    }
  } else if (firstDigit >= 0x31 && firstDigit <= 0x39) {
    i++;
    while (i < len) {
      const d = text.charCodeAt(i);
      if (d < 0x30 || d > 0x39) break;
      i++;
    }
  } else {
    return -1;
  }
  if (i < len && text.charCodeAt(i) === 0x2e) {
    i++;
    if (i >= len) return -1;
    const fracFirst = text.charCodeAt(i);
    if (fracFirst < 0x30 || fracFirst > 0x39) return -1;
    i++;
    while (i < len) {
      const d = text.charCodeAt(i);
      if (d < 0x30 || d > 0x39) break;
      i++;
    }
  }
  if (i < len) {
    const expCh = text.charCodeAt(i);
    if (expCh === 0x65 || expCh === 0x45) {
      i++;
      if (i >= len) return -1;
      const signCh = text.charCodeAt(i);
      if (signCh === 0x2b || signCh === 0x2d) {
        i++;
        if (i >= len) return -1;
      }
      const expFirst = text.charCodeAt(i);
      if (expFirst < 0x30 || expFirst > 0x39) return -1;
      i++;
      while (i < len) {
        const d = text.charCodeAt(i);
        if (d < 0x30 || d > 0x39) break;
        i++;
      }
    }
  }
  return i;
}

type JsonContainerFrame =
  | { readonly kind: 'object'; readonly keys: Set<string> }
  | { readonly kind: 'array' };

type JsonScanMode = 'value' | 'object_start' | 'object_key' | 'array_start' | 'after_value';

export function parseUniqueJson(
  rawText: string,
  maxBytes = MAX_AUTHORITY_WIRE_BYTES,
  maxDepth = MAX_STRICT_JSON_DEPTH,
): { readonly value: unknown } | null {
  if (
    typeof rawText !== 'string' ||
    !isSafePositiveInt(maxBytes) ||
    !isSafePositiveInt(maxDepth) ||
    rawText.length === 0 ||
    rawText.length > maxBytes ||
    utf8Encoder.encode(rawText).byteLength > maxBytes
  ) {
    return null;
  }

  const len = rawText.length;
  const stack: JsonContainerFrame[] = [];
  let mode: JsonScanMode = 'value';
  let idx = 0;

  while (true) {
    idx = skipJsonWhitespace(rawText, idx);
    if (mode === 'object_start') {
      if (idx >= len) return null;
      if (rawText.charCodeAt(idx) === 0x7d) {
        idx++;
        stack.pop();
        mode = 'after_value';
        continue;
      }
      mode = 'object_key';
    }

    if (mode === 'object_key') {
      const top = stack[stack.length - 1];
      if (!top || top.kind !== 'object') return null;
      const keyRes = scanStrictJsonString(rawText, idx, true);
      if (!keyRes || top.keys.has(keyRes.value)) return null;
      top.keys.add(keyRes.value);
      idx = skipJsonWhitespace(rawText, keyRes.next);
      if (idx >= len || rawText.charCodeAt(idx) !== 0x3a) return null;
      idx++;
      mode = 'value';
      continue;
    }

    if (mode === 'array_start') {
      if (idx >= len) return null;
      if (rawText.charCodeAt(idx) === 0x5d) {
        idx++;
        stack.pop();
        mode = 'after_value';
        continue;
      }
      mode = 'value';
    }

    if (mode === 'value') {
      if (idx >= len) return null;
      const ch = rawText.charCodeAt(idx);
      if (ch === 0x7b) {
        if (stack.length >= maxDepth) return null;
        stack.push({ kind: 'object', keys: new Set<string>() });
        idx++;
        mode = 'object_start';
        continue;
      }
      if (ch === 0x5b) {
        if (stack.length >= maxDepth) return null;
        stack.push({ kind: 'array' });
        idx++;
        mode = 'array_start';
        continue;
      }
      if (ch === 0x22) {
        const strRes = scanStrictJsonString(rawText, idx, false);
        if (!strRes) return null;
        idx = strRes.next;
        mode = 'after_value';
        continue;
      }
      const nextIdx = scanStrictJsonPrimitive(rawText, idx);
      if (nextIdx === -1) return null;
      idx = nextIdx;
      mode = 'after_value';
      continue;
    }

    const top = stack[stack.length - 1];
    if (!top) {
      if (idx !== len) return null;
      break;
    }
    if (idx >= len) return null;
    const ch = rawText.charCodeAt(idx);
    if (top.kind === 'object') {
      if (ch === 0x2c) {
        idx++;
        mode = 'object_key';
        continue;
      }
      if (ch === 0x7d) {
        idx++;
        stack.pop();
        mode = 'after_value';
        continue;
      }
      return null;
    }
    if (ch === 0x2c) {
      idx++;
      mode = 'value';
      continue;
    }
    if (ch === 0x5d) {
      idx++;
      stack.pop();
      mode = 'after_value';
      continue;
    }
    return null;
  }

  try {
    return { value: JSON.parse(rawText) };
  } catch {
    return null;
  }
}

export function parseUniqueJsonObject(
  rawText: string,
  maxBytes = MAX_AUTHORITY_WIRE_BYTES,
  maxDepth = MAX_STRICT_JSON_DEPTH,
): Record<string, unknown> | null {
  const parsed = parseUniqueJson(rawText, maxBytes, maxDepth);
  if (!parsed || !isPlainRecord(parsed.value)) return null;
  return parsed.value;
}

export function toBase64Url(bytes: Uint8Array): string {
  return sodium.to_base64(bytes, sodium.base64_variants.URLSAFE_NO_PADDING);
}

export function decodeCanonicalBase64Url(value: unknown, maxBytes: number): Uint8Array | null {
  if (typeof value !== 'string' || value.length === 0 || value.length % 4 === 1) return null;
  const maxChars = Math.ceil((maxBytes * 8) / 6);
  if (value.length > maxChars || !B64URL_RE.test(value)) return null;
  try {
    const decoded = sodium.from_base64(value, sodium.base64_variants.URLSAFE_NO_PADDING);
    if (decoded.byteLength === 0 || decoded.byteLength > maxBytes) return null;
    if (sodium.to_base64(decoded, sodium.base64_variants.URLSAFE_NO_PADDING) !== value) {
      sodium.memzero(decoded);
      return null;
    }
    return decoded;
  } catch {
    return null;
  }
}

export function decodeFixedBase64Url(
  value: unknown,
  expectedBytes: number,
  requireNonZero: boolean,
): Uint8Array | null {
  if (typeof value !== 'string') return null;
  const expectedChars = Math.ceil((expectedBytes * 8) / 6);
  if (value.length !== expectedChars) return null;
  const decoded = decodeCanonicalBase64Url(value, expectedBytes);
  if (!decoded || decoded.byteLength !== expectedBytes) return null;
  if (requireNonZero && sodium.is_zero(decoded)) {
    sodium.memzero(decoded);
    return null;
  }
  return decoded;
}

export function parseCanonicalHttpsOrigin(value: unknown): URL | null {
  if (typeof value !== 'string' || !value.startsWith('https://') || value.endsWith('/')) return null;
  if (/[\s?#\\@]/.test(value)) return null;
  try {
    const url = new URL(value);
    if (
      url.protocol !== 'https:' ||
      url.username !== '' ||
      url.password !== '' ||
      url.hostname === '' ||
      url.pathname !== '/' ||
      url.search !== '' ||
      url.hash !== '' ||
      url.origin !== value
    ) {
      return null;
    }
    return url;
  } catch {
    return null;
  }
}

export function parseCanonicalWssTarget(value: unknown): URL | null {
  if (typeof value !== 'string' || !value.startsWith('wss://') || value.endsWith('/')) return null;
  if (/[\s?#\\@]/.test(value)) return null;
  try {
    const url = new URL(value);
    if (
      url.protocol !== 'wss:' ||
      url.username !== '' ||
      url.password !== '' ||
      url.hostname === '' ||
      url.pathname !== '/' ||
      url.search !== '' ||
      url.hash !== '' ||
      url.origin !== value
    ) {
      return null;
    }
    return url;
  } catch {
    return null;
  }
}

export function signJsonEnvelope(payload: Record<string, unknown>, signSecretKey: Uint8Array): string {
  const bodyBytes = utf8Encoder.encode(JSON.stringify(payload));
  const signatureBytes = sodium.crypto_sign_detached(bodyBytes, signSecretKey);
  return JSON.stringify({
    body: toBase64Url(bodyBytes),
    signature: toBase64Url(signatureBytes),
  });
}

export function verifySignedEnvelope(
  rawText: string,
  expectedPublicKey: Uint8Array,
  maxWireBytes = MAX_AUTHORITY_WIRE_BYTES,
  maxBodyBytes = MAX_AUTHORITY_BODY_BYTES,
): { bodyBytes: Uint8Array; parsed: Record<string, unknown> } | null {
  const wireLimit = Math.min(maxWireBytes, MAX_AUTHORITY_WIRE_BYTES);
  const bodyLimit = Math.min(maxBodyBytes, MAX_AUTHORITY_BODY_BYTES);
  if (!isSafePositiveInt(wireLimit) || !isSafePositiveInt(bodyLimit)) {
    return null;
  }
  const outer = parseUniqueJsonObject(rawText, wireLimit);
  if (!outer || !hasExactKeys(outer, ['body', 'signature'])) return null;
  const bodyBytes = decodeCanonicalBase64Url(outer.body, bodyLimit);
  const sigBytes = decodeFixedBase64Url(outer.signature, sodium.crypto_sign_BYTES, true);
  if (!bodyBytes || !sigBytes) return null;
  let ok = false;
  try {
    ok = sodium.crypto_sign_verify_detached(sigBytes, bodyBytes, expectedPublicKey);
  } catch {
    ok = false;
  } finally {
    sodium.memzero(sigBytes);
  }
  if (!ok) return null;
  const bodyText = decodeUtf8Strict(bodyBytes);
  if (bodyText === null) return null;
  const parsed = parseUniqueJsonObject(bodyText, bodyLimit);
  if (!parsed) return null;
  return { bodyBytes, parsed };
}

export type ServerControlFrame =
  | { readonly kind: 'challenge'; readonly nonce: string }
  | { readonly kind: 'ready' }
  | { readonly kind: 'signed'; readonly rawText: string }
  | { readonly kind: 'invalid' };

export function parseServerControlFrame(rawText: string): ServerControlFrame {
  const parsed = parseUniqueJsonObject(rawText, MAX_AUTHORITY_WIRE_BYTES);
  if (!parsed) {
    return { kind: 'invalid' };
  }
  if (hasExactKeys(parsed, ['body', 'signature'])) {
    if (typeof parsed.body !== 'string' || typeof parsed.signature !== 'string') {
      return { kind: 'invalid' };
    }
    return { kind: 'signed', rawText };
  }
  if (hasExactKeys(parsed, ['type']) && parsed.type === 'ready') {
    return { kind: 'ready' };
  }
  if (hasExactKeys(parsed, ['type', 'nonce']) && parsed.type === 'challenge') {
    const rawNonce = parsed.nonce;
    if (typeof rawNonce !== 'string') return { kind: 'invalid' };
    const nonceBytes = decodeFixedBase64Url(rawNonce, 32, false);
    if (!nonceBytes) return { kind: 'invalid' };
    sodium.memzero(nonceBytes);
    return { kind: 'challenge', nonce: rawNonce };
  }
  return { kind: 'invalid' };
}

export interface ExpectedManifestScope {
  readonly role: Role;
  readonly sid: string;
  readonly binding: string;
  readonly viewerOrigin: string;
  readonly hostOrigin: string;
  readonly hardExpiryMs: number;
  readonly localKxB64: string;
  readonly localSignB64: string;
  readonly authorityPublicKeyB64: string;
}

export interface VerifiedManifest {
  readonly digestBytes: Uint8Array;
  readonly digestB64: string;
  readonly peerKxBytes: Uint8Array;
  readonly peerSignBytes: Uint8Array;
  readonly hardExpiryMs: number;
}

const MANIFEST_KEYS = [
  'type',
  'sid',
  'binding',
  'purpose',
  'viewerOrigin',
  'hostOrigin',
  'viewerKx',
  'hostKx',
  'viewerSign',
  'hostSign',
  'hardExpiryMs',
] as const;

export function verifyManifestPayload(
  bodyBytes: Uint8Array,
  parsed: Record<string, unknown>,
  expected: ExpectedManifestScope,
  nowWallMs: number,
): VerifiedManifest | null {
  if (!hasExactKeys(parsed, MANIFEST_KEYS)) return null;
  if (
    parsed.type !== TYPE_MANIFEST ||
    parsed.sid !== expected.sid ||
    parsed.binding !== expected.binding ||
    parsed.purpose !== PURPOSE_STAFF ||
    parsed.viewerOrigin !== expected.viewerOrigin ||
    parsed.hostOrigin !== expected.hostOrigin ||
    parsed.viewerOrigin === parsed.hostOrigin ||
    !isSafePositiveInt(parsed.hardExpiryMs) ||
    parsed.hardExpiryMs !== expected.hardExpiryMs ||
    parsed.hardExpiryMs <= nowWallMs
  ) {
    return null;
  }

  const viewerKx = parsed.viewerKx;
  const hostKx = parsed.hostKx;
  const viewerSign = parsed.viewerSign;
  const hostSign = parsed.hostSign;
  if (
    typeof viewerKx !== 'string' ||
    typeof hostKx !== 'string' ||
    typeof viewerSign !== 'string' ||
    typeof hostSign !== 'string'
  ) {
    return null;
  }

  const viewerKxBytes = decodeFixedBase64Url(viewerKx, sodium.crypto_kx_PUBLICKEYBYTES, true);
  const hostKxBytes = decodeFixedBase64Url(hostKx, sodium.crypto_kx_PUBLICKEYBYTES, true);
  const viewerSignBytes = decodeFixedBase64Url(viewerSign, sodium.crypto_sign_PUBLICKEYBYTES, true);
  const hostSignBytes = decodeFixedBase64Url(hostSign, sodium.crypto_sign_PUBLICKEYBYTES, true);
  if (!viewerKxBytes || !hostKxBytes || !viewerSignBytes || !hostSignBytes) return null;

  const uniqueKeys = new Set([
    viewerKx,
    hostKx,
    viewerSign,
    hostSign,
    expected.authorityPublicKeyB64,
  ]);
  if (uniqueKeys.size !== 5) return null;

  if (expected.role === 'viewer') {
    if (viewerKx !== expected.localKxB64 || viewerSign !== expected.localSignB64) return null;
  } else {
    if (hostKx !== expected.localKxB64 || hostSign !== expected.localSignB64) return null;
  }

  let digestBytes: Uint8Array;
  try {
    digestBytes = sodium.crypto_hash_sha256(bodyBytes);
  } catch {
    sodium.memzero(viewerKxBytes);
    sodium.memzero(hostKxBytes);
    sodium.memzero(viewerSignBytes);
    sodium.memzero(hostSignBytes);
    return null;
  }
  const digestB64 = toBase64Url(digestBytes);
  return {
    digestBytes,
    digestB64,
    peerKxBytes: expected.role === 'viewer' ? hostKxBytes : viewerKxBytes,
    peerSignBytes: expected.role === 'viewer' ? hostSignBytes : viewerSignBytes,
    hardExpiryMs: parsed.hardExpiryMs,
  };
}

export interface VerifiedLease {
  readonly seq: number;
  readonly nonce: string;
  readonly ttlMs: number;
  readonly expiresMs: number;
}

const LEASE_KEYS = ['type', 'digest', 'role', 'seq', 'nonce', 'ttlMs', 'expiresMs'] as const;

export function verifyLeasePayload(
  parsed: Record<string, unknown>,
  expectedDigestB64: string,
  expectedRole: Role,
  hardExpiryMs: number,
  minExclusiveSeq: number,
  expectedExact?: { readonly seq: number; readonly nonce: string },
): VerifiedLease | null {
  if (!hasExactKeys(parsed, LEASE_KEYS)) return null;
  if (
    parsed.type !== TYPE_LEASE ||
    parsed.digest !== expectedDigestB64 ||
    parsed.role !== expectedRole ||
    !isSafePositiveInt(parsed.seq) ||
    parsed.seq <= minExclusiveSeq ||
    typeof parsed.nonce !== 'string' ||
    !isSafePositiveInt(parsed.ttlMs) ||
    parsed.ttlMs > MAX_LEASE_TTL_MS ||
    !isSafePositiveInt(parsed.expiresMs) ||
    parsed.expiresMs > hardExpiryMs
  ) {
    return null;
  }
  const nonceBytes = decodeFixedBase64Url(parsed.nonce, 32, false);
  if (!nonceBytes) return null;
  sodium.memzero(nonceBytes);

  if (expectedExact !== undefined) {
    if (parsed.seq !== expectedExact.seq || parsed.nonce !== expectedExact.nonce) return null;
  }

  return {
    seq: parsed.seq,
    nonce: parsed.nonce,
    ttlMs: parsed.ttlMs,
    expiresMs: parsed.expiresMs,
  };
}

export interface VerifiedStopNotice {
  readonly challenge: string;
  readonly deadlineMs: number;
}

const STOP_KEYS = ['type', 'digest', 'challenge', 'deadlineMs'] as const;

export function verifyStopNoticePayload(
  parsed: Record<string, unknown>,
  expectedDigestB64: string,
  hardExpiryMs: number,
): VerifiedStopNotice | null {
  if (!hasExactKeys(parsed, STOP_KEYS)) return null;
  if (
    parsed.type !== TYPE_STOP ||
    parsed.digest !== expectedDigestB64 ||
    typeof parsed.challenge !== 'string' ||
    !isSafePositiveInt(parsed.deadlineMs) ||
    parsed.deadlineMs > hardExpiryMs
  ) {
    return null;
  }
  const challengeBytes = decodeFixedBase64Url(parsed.challenge, 32, false);
  if (!challengeBytes) return null;
  sodium.memzero(challengeBytes);
  return {
    challenge: parsed.challenge,
    deadlineMs: parsed.deadlineMs,
  };
}

export interface VerifiedEndedNotice {
  readonly reason: string;
  readonly confirmed: boolean;
  readonly endedMs: number;
}

const ENDED_KEYS = ['type', 'digest', 'reason', 'confirmed', 'endedMs'] as const;
const VALID_ENDED_REASONS = new Set([
  'join_timeout',
  'progress_timeout',
  'lease_expired',
  'hard_expiry',
  'lane_dropped',
  'stop_confirmed',
  'stop_unconfirmed',
]);

export function verifyEndedNoticePayload(
  parsed: Record<string, unknown>,
  expectedDigestB64: string,
): VerifiedEndedNotice | null {
  if (!hasExactKeys(parsed, ENDED_KEYS)) return null;
  if (
    parsed.type !== TYPE_ENDED ||
    parsed.digest !== expectedDigestB64 ||
    typeof parsed.reason !== 'string' ||
    !VALID_ENDED_REASONS.has(parsed.reason) ||
    typeof parsed.confirmed !== 'boolean' ||
    (parsed.reason === 'stop_confirmed') !== parsed.confirmed ||
    !isSafePositiveInt(parsed.endedMs)
  ) {
    return null;
  }
  return {
    reason: parsed.reason,
    confirmed: parsed.confirmed,
    endedMs: parsed.endedMs,
  };
}

function isExactRemoteInputObject(value: unknown): boolean {
  if (!record(value) || typeof value.type !== 'string') return false;
  switch (value.type) {
    case 'move':
      return hasExactKeys(value, ['type', 'x', 'y']);
    case 'button':
      return hasExactKeys(value, ['type', 'button', 'down']);
    case 'key':
      return hasExactKeys(value, ['type', 'key', 'vk', 'down']);
    case 'wheel':
      return hasExactKeys(value, ['type', 'delta']);
    case 'release':
      return hasExactKeys(value, ['type']);
    default:
      return false;
  }
}

export function encodeValidatedInput(input: RemoteInput): Uint8Array | null {
  if (!isExactRemoteInputObject(input)) return null;
  let serialized: string;
  try {
    serialized = JSON.stringify(input);
  } catch {
    return null;
  }
  const validated = parseInput(serialized);
  if (!validated) return null;
  return utf8Encoder.encode(JSON.stringify(validated));
}

export function decodeValidatedInput(payload: Uint8Array): RemoteInput | null {
  if (payload.byteLength === 0 || payload.byteLength > 192) return null;
  const text = decodeUtf8Strict(payload);
  if (text === null) return null;
  const rawObj = parseUniqueJsonObject(text, 192);
  if (!rawObj || !isExactRemoteInputObject(rawObj)) return null;
  const validated = parseInput(text);
  return validated ?? null;
}

function readSafeUint64(view: DataView, offset: number): number | null {
  const hi = view.getUint32(offset, false);
  const lo = view.getUint32(offset + 4, false);
  if (hi > 0x001f_ffff) return null;
  return hi * 0x1_0000_0000 + lo;
}

function writeSafeUint64(view: DataView, offset: number, value: number): boolean {
  if (!Number.isSafeInteger(value) || value < 0) return false;
  const hi = Math.floor(value / 0x1_0000_0000);
  const lo = value >>> 0;
  view.setUint32(offset, hi, false);
  view.setUint32(offset + 4, lo, false);
  return true;
}

function buildRecordAad(
  manifestDigestBytes: Uint8Array,
  direction: StreamDirection,
  kind: RecordKind,
  recordIndex: number,
  leaseSeq: number,
): Uint8Array | null {
  if (manifestDigestBytes.byteLength !== 32) return null;
  const aad = new Uint8Array(AAD_BYTES);
  aad.set(RECORD_MAGIC, 0);
  aad[4] = RECORD_VERSION;
  aad.set(manifestDigestBytes, 5);
  aad[37] = direction;
  aad[38] = kind;
  const view = new DataView(aad.buffer, aad.byteOffset, aad.byteLength);
  if (!writeSafeUint64(view, 39, recordIndex)) return null;
  if (!writeSafeUint64(view, 47, leaseSeq)) return null;
  return aad;
}

export class RecordStreamTx {
  readonly header: Uint8Array;
  private readonly state: StateAddress;
  private readonly manifestDigest: Uint8Array;
  private readonly direction: StreamDirection;
  private readonly maxPacketBytes: number;
  private nextIndex = 0;

  constructor(
    sharedTx: Uint8Array,
    manifestDigestBytes: Uint8Array,
    direction: StreamDirection,
    maxPacketBytes: number,
  ) {
    try {
      const init = sodium.crypto_secretstream_xchacha20poly1305_init_push(sharedTx);
      this.state = init.state;
      this.header = new Uint8Array(init.header);
    } finally {
      sodium.memzero(sharedTx);
    }
    this.manifestDigest = new Uint8Array(manifestDigestBytes);
    this.direction = direction;
    this.maxPacketBytes = maxPacketBytes;
  }

  // The CopyFrom marker names the next record after itself. Reading the
  // counter never reserves or encrypts another packet.
  get pendingIndex(): number { return this.nextIndex; }

  encryptedByteLength(plaintextBytes: number): number {
    return RECORD_PREFIX_BYTES + plaintextBytes + sodium.crypto_secretstream_xchacha20poly1305_ABYTES;
  }

  canFit(plaintextBytes: number): boolean {
    return (
      Number.isSafeInteger(plaintextBytes) &&
      plaintextBytes >= 0 &&
      this.encryptedByteLength(plaintextBytes) <= this.maxPacketBytes &&
      Number.isSafeInteger(this.nextIndex + 1)
    );
  }

  encrypt(kind: RecordKind, leaseSeq: number, plaintext: Uint8Array): Uint8Array | null {
    if (!isSafePositiveInt(leaseSeq) || !this.canFit(plaintext.byteLength)) return null;
    const recordIndex = this.nextIndex;
    const aad = buildRecordAad(this.manifestDigest, this.direction, kind, recordIndex, leaseSeq);
    if (!aad) return null;

    const prefix = new Uint8Array(RECORD_PREFIX_BYTES);
    prefix[0] = RECORD_VERSION;
    prefix[1] = this.direction;
    prefix[2] = kind;
    const prefixView = new DataView(prefix.buffer, prefix.byteOffset, prefix.byteLength);
    if (!writeSafeUint64(prefixView, 3, recordIndex)) return null;
    if (!writeSafeUint64(prefixView, 11, leaseSeq)) return null;

    let cipher: Uint8Array;
    try {
      cipher = sodium.crypto_secretstream_xchacha20poly1305_push(
        this.state,
        plaintext,
        aad,
        sodium.crypto_secretstream_xchacha20poly1305_TAG_MESSAGE,
      );
    } catch {
      return null;
    }
    const wireLen = RECORD_PREFIX_BYTES + cipher.byteLength;
    if (wireLen > this.maxPacketBytes) return null;

    this.nextIndex = recordIndex + 1;
    const packet = new Uint8Array(wireLen);
    packet.set(prefix, 0);
    packet.set(cipher, RECORD_PREFIX_BYTES);
    return packet;
  }
}

export interface DecryptedRecord {
  readonly kind: RecordKind;
  readonly recordIndex: number;
  readonly leaseSeq: number;
  readonly payload: Uint8Array;
}

export class RecordStreamRx {
  private readonly state: StateAddress;
  private readonly manifestDigest: Uint8Array;
  private readonly direction: StreamDirection;
  private readonly maxPacketBytes: number;
  private expectedIndex = 0;

  private constructor(
    state: StateAddress,
    manifestDigestBytes: Uint8Array,
    direction: StreamDirection,
    maxPacketBytes: number,
  ) {
    this.state = state;
    this.manifestDigest = new Uint8Array(manifestDigestBytes);
    this.direction = direction;
    this.maxPacketBytes = maxPacketBytes;
  }

  static open(
    header: Uint8Array,
    sharedRx: Uint8Array,
    manifestDigestBytes: Uint8Array,
    direction: StreamDirection,
    maxPacketBytes: number,
  ): RecordStreamRx | null {
    try {
      if (
        header.byteLength !== sodium.crypto_secretstream_xchacha20poly1305_HEADERBYTES ||
        sharedRx.byteLength !== sodium.crypto_secretstream_xchacha20poly1305_KEYBYTES ||
        manifestDigestBytes.byteLength !== 32
      ) {
        return null;
      }
      const state = sodium.crypto_secretstream_xchacha20poly1305_init_pull(header, sharedRx);
      return new RecordStreamRx(state, manifestDigestBytes, direction, maxPacketBytes);
    } catch {
      return null;
    } finally {
      sodium.memzero(sharedRx);
    }
  }

  decrypt(packet: Uint8Array): DecryptedRecord | null {
    const minBytes = RECORD_PREFIX_BYTES + sodium.crypto_secretstream_xchacha20poly1305_ABYTES;
    if (packet.byteLength < minBytes || packet.byteLength > this.maxPacketBytes) return null;

    const version = packet[0];
    const direction = packet[1];
    const rawKind = packet[2];
    if (
      version !== RECORD_VERSION ||
      direction !== this.direction ||
      rawKind === undefined ||
      !isRecordKind(rawKind)
    ) {
      return null;
    }

    const view = new DataView(packet.buffer, packet.byteOffset, RECORD_PREFIX_BYTES);
    const wireIndex = readSafeUint64(view, 3);
    const leaseSeq = readSafeUint64(view, 11);
    if (
      wireIndex === null ||
      wireIndex !== this.expectedIndex ||
      leaseSeq === null ||
      leaseSeq < 1
    ) {
      return null;
    }

    const aad = buildRecordAad(this.manifestDigest, this.direction, rawKind, wireIndex, leaseSeq);
    if (!aad) return null;

    const cipher = packet.subarray(RECORD_PREFIX_BYTES);
    let pulled: { message: Uint8Array; tag: number } | false;
    try {
      pulled = sodium.crypto_secretstream_xchacha20poly1305_pull(this.state, cipher, aad);
    } catch {
      return null;
    }
    if (pulled === false || pulled.tag !== sodium.crypto_secretstream_xchacha20poly1305_TAG_MESSAGE) {
      return null;
    }

    this.expectedIndex = wireIndex + 1;
    return {
      kind: rawKind,
      recordIndex: wireIndex,
      leaseSeq,
      payload: new Uint8Array(pulled.message),
    };
  }
}

export interface EncodedFramePayload {
  readonly frameId: string;
  readonly frameIdBytes: Uint8Array;
  readonly frameNonce: Uint8Array;
  readonly payload: Uint8Array;
}

export function encodeFramePayload(frameSeq: number, jpegBytes: Uint8Array): EncodedFramePayload | null {
  if (!isSafePositiveInt(frameSeq) || !(jpegBytes instanceof Uint8Array) || jpegBytes.byteLength === 0) {
    return null;
  }
  let frameNonce = sodium.randombytes_buf(FRAME_NONCE_BYTES);
  while (sodium.is_zero(frameNonce)) {
    frameNonce = sodium.randombytes_buf(FRAME_NONCE_BYTES);
  }
  const frameIdBytes = new Uint8Array(FRAME_ID_BYTES);
  const idView = new DataView(frameIdBytes.buffer, frameIdBytes.byteOffset, frameIdBytes.byteLength);
  if (!writeSafeUint64(idView, 0, frameSeq)) return null;
  frameIdBytes.set(frameNonce, 8);

  const payload = new Uint8Array(FRAME_ID_BYTES + jpegBytes.byteLength);
  payload.set(frameIdBytes, 0);
  payload.set(jpegBytes, FRAME_ID_BYTES);

  return {
    frameId: toBase64Url(frameIdBytes),
    frameIdBytes,
    frameNonce,
    payload,
  };
}

export interface DecodedFramePayload {
  readonly frameId: string;
  readonly frameIdBytes: Uint8Array;
  readonly frameSeq: number;
  readonly frameNonce: Uint8Array;
  readonly jpeg: Uint8Array;
}

export function decodeFramePayload(payload: Uint8Array): DecodedFramePayload | null {
  if (payload.byteLength <= FRAME_ID_BYTES) return null;
  const idView = new DataView(payload.buffer, payload.byteOffset, FRAME_ID_BYTES);
  const frameSeq = readSafeUint64(idView, 0);
  if (frameSeq === null || frameSeq < 1) return null;
  const frameIdBytes = new Uint8Array(payload.subarray(0, FRAME_ID_BYTES));
  const frameNonce = new Uint8Array(payload.subarray(8, FRAME_ID_BYTES));
  if (sodium.is_zero(frameNonce)) return null;
  const jpeg = new Uint8Array(payload.subarray(FRAME_ID_BYTES));
  return {
    frameId: toBase64Url(frameIdBytes),
    frameIdBytes,
    frameSeq,
    frameNonce,
    jpeg,
  };
}

export interface DecodedFrameAckPayload {
  readonly frameId: string;
  readonly frameSeq: number;
  readonly frameNonce: Uint8Array;
}

export function decodeFrameAckPayload(payload: Uint8Array): DecodedFrameAckPayload | null {
  if (payload.byteLength !== FRAME_ID_BYTES) return null;
  const view = new DataView(payload.buffer, payload.byteOffset, FRAME_ID_BYTES);
  const frameSeq = readSafeUint64(view, 0);
  if (frameSeq === null || frameSeq < 1) return null;
  const frameNonce = new Uint8Array(payload.subarray(8, FRAME_ID_BYTES));
  if (sodium.is_zero(frameNonce)) return null;
  return {
    frameId: toBase64Url(payload),
    frameSeq,
    frameNonce,
  };
}
