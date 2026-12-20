// FC03 framing only. Decode does not authenticate a sender, a tag, or any receipt.
// Keep this module independent of DOM, crypto initialization and connection state.
export const DIRECT_PAYLOAD = 'frontera_console_v3';
export const HEADER_BYTES = 50, PIECE_HEADER_BYTES = 182, RECEIPT_BYTES = 149;
export const Route = { Wss: 1, Direct: 2, ReservedTurn: 3 } as const;
export const Sender = { Viewer: 1, Host: 2, Authority: 3 } as const;
export type DirectRole = typeof Sender[keyof typeof Sender];
export const Op = {
  Hello: 1,
  Open: 2,
  Offer: 3,
  Answer: 4,
  Candidate: 5,
  Gathered: 6,
  Probe: 7,
  EchoProbe: 8,
  DirectReady: 9,
  Abandon: 10,
  Barrier: 11,
  Clear: 12,
  CopyFrom: 13,
  LeaseSeen: 14,
  PauseRequest: 15,
  Pause: 16,
  Resume: 17,
  InputRefused: 18,
  NeedWhole: 19,
  WssFrame: 20,
  Ack: 21,
  Piece: 22,
  Hint: 23,
  Stop: 24,
  HostStopped: 25,
  ViewerStopped: 26,
  Ended: 27,
  Visibility: 28,
} as const;
type Opcode = typeof Op[keyof typeof Op];

// Positive widths are unsigned numbers, negative widths fixed byte strings.
// A variable tail may have a fixed signature following it.
const tail = (max: number, after = 0) => ({ max, after });
const head = { digest: -32, epoch: 4, generation: 4, mapping: 4 } as const;
const layouts = {
  [Op.Hello]: [0, { features: 1, chunk: 2, lifetime: 2, turn: 2 }],
  [Op.Open]: [Sender.Host, { route: 1, first: 8, screen: -24 }],
  [Op.Offer]: [Sender.Host, { fingerprint: -32, sdp: tail(12288) }],
  [Op.Answer]: [Sender.Viewer, { offerHash: -32, fingerprint: -32, sdp: tail(12288) }],
  [Op.Candidate]: [0, { candidate: tail(1024) }],
  [Op.Gathered]: [0, {  }],
  [Op.Probe]: [0, { token: -32, signature: -64 }],
  [Op.EchoProbe]: [0, { token: -32, signature: -64 }],
  [Op.DirectReady]: [Sender.Viewer, {  }],
  [Op.Abandon]: [0, { reason: 1 }],
  [Op.Barrier]: [Sender.Host, { nextEpoch: 4, route: 1, highest: -24 }],
  [Op.Clear]: [Sender.Viewer, { nextEpoch: 4, route: 1, highest: -24, signature: -64 }],
  [Op.CopyFrom]: [Sender.Viewer, { index: 8 }],
  [Op.LeaseSeen]: [Sender.Viewer, { lease: 8 }],
  [Op.Visibility]: [Sender.Viewer, { flags: 1 }],
  [Op.PauseRequest]: [Sender.Viewer, { request: 4 }],
  [Op.Pause]: [Sender.Host, { request: 4, pause: 4 }],
  [Op.Resume]: [Sender.Host, { pause: 4, echo: -24, frame: -24 }],
  [Op.InputRefused]: [Sender.Host, { request: 4 }],
  [Op.NeedWhole]: [Sender.Viewer, {  }],
  [Op.WssFrame]: [Sender.Host, { pause: 4, echo: -24, picture: tail(245646) }],
  [Op.Ack]: [Sender.Viewer, { lease: 8, pause: 4, recovery: 1, proof: -109 }],
  [Op.Piece]: [Sender.Host, { lease: 8, frame: -24, width: 2, height: 2, codec: 1, config: 2, flags: 1, base: -24, total: 4, part: 2, count: 2, wholeHash: -32, echo: -24, pause: 4, sealed: tail(916) }],
  [Op.Hint]: [0, { signature: -64 }],
  [Op.Stop]: [Sender.Authority, { challenge: -32, started: 8, deadline: 8, signature: -64 }],
  [Op.HostStopped]: [Sender.Host, { challenge: -32, flags: 1, settled: 2, signature: -64 }],
  [Op.ViewerStopped]: [Sender.Viewer, { challenge: -32, flags: 1, settled: 2, signature: -64 }],
  [Op.Ended]: [Sender.Authority, { challenge: -32, ended: 8, reason: 1, evidence: tail(298, 64), signature: -64 }],
} as const;

type Fields<T> = { [K in keyof T]: T[K] extends 1 | 2 | 4 | 8 ? number : Uint8Array };
type Header = Fields<typeof head> & { role: DirectRole };
export type DirectRecord = {
  [K in Opcode]: Header & { op: K } & Fields<typeof layouts[K][1]>
}[Opcode];

const nz = (b: Uint8Array) => b.some(x => x !== 0);
const same = (a: Uint8Array, b: Uint8Array) => a.length === b.length && a.every((x, i) => x === b[i]);
const prefix = (b: Uint8Array, text: string) => b.length >= text.length && [...text].every((x, i) => x.charCodeAt(0) === b[i]);
function number(b: Uint8Array, at: number, size: number): number {
  let n = 0;
  for (let i = at; i < at + size; ++i) n = n * 256 + b[i]!;
  return n;
}
const seq = (b: Uint8Array) => number(b, 0, 8);
const frame = (b: Uint8Array, optional = false) => b.length === 24 &&
  ((optional && !nz(b)) || (seq(b) > 0 && Number.isSafeInteger(seq(b)) && nz(b.subarray(8))));
const earlier = (echo: Uint8Array, id: Uint8Array) => frame(echo, true) && seq(echo) < seq(id);
const geometry = (w: number, h: number) => w > 0 && h > 0 && w <= 16384 && h <= 16384 && w * h <= 16777216;

function inner(r: Header, b: Uint8Array, op: number): boolean {
  if (b.length < 13 || !prefix(b, 'FC02') || b[4] !== op || number(b, 5, 4) !== r.generation || number(b, 9, 4) !== r.mapping) return false;
  if (op === 2) return b.length === 24 && b[13]! <= 3 && (b[14] === 1 || (b[13]! < 2 && b[14] === 2))
    && b[23]! <= 1 && (b[13] !== 3 || b[23] === 0) && geometry(number(b, 15, 4), number(b, 19, 4));
  return (op === 3 ? b.length > 37 : op === 4 && b.length === 37) && frame(b.subarray(13, 37));
}
function tiles(r: Extract<DirectRecord, { op: typeof Op.WssFrame }>): boolean {
  const b = r.picture;
  if (r.pause || b.length < 63 || !prefix(b,'FC02') || b[4] !== 7 ||
      number(b,5,4) !== r.generation || number(b,9,4) !== r.mapping ||
      !frame(b.subarray(13,37)) || !frame(r.echo) || !same(r.echo,b.subarray(37,61))) return false;
  const count = number(b,61,2);
  let at = 63, last = -1;
  for (let i = 0; i < count; ++i) {
    if (at + 7 > b.length || b[at+2]! < 1 || b[at+2]! > 2) return false;
    const index = number(b,at,2), size = number(b,at+3,4);
    if (index <= last || index >= 272 || !size || at + 7 + size > b.length) return false;
    last = index;
    at += 7 + size;
  }
  return count > 0 && at === b.length;
}
function signal(b: Uint8Array, sdp: boolean): boolean {
  const start = sdp ? 'v=0\r\n' : 'candidate:';
  if (b.length <= start.length || !prefix(b, start)) return false;
  let line = 0;
  for (let i = 0; i < b.length; ++i) {
    if (sdp && b[i] === 13) {
      if (!line || b[++i] !== 10) return false;
      line = 0;
    } else if (b[i]! < 32 || b[i]! > 126 || ++line > 1024) return false;
  }
  return !sdp || line === 0;
}

function valid(r: DirectRecord, signing = false): boolean {
  if (!nz(r.digest) || (!signing && 'signature' in r && !nz(r.signature))) return false;
  if (r.op === Op.Hello || r.op >= Op.Hint) {
    if (r.epoch || r.generation || r.mapping) return false;
  } else if (!r.epoch || !r.generation || !r.mapping) return false;
  switch (r.op) {
    case Op.Hello: return (r.features === 7 || r.features === 15) && r.chunk === 900 && r.lifetime === 150 && !r.turn;
    case Op.Open: return (r.route === Route.Wss || (r.route === Route.Direct && r.screen[13] === 2))
      && !!r.first && inner(r, r.screen, 2);
    case Op.Offer: case Op.Answer:
      return (r.op === Op.Offer || nz(r.offerHash)) && nz(r.fingerprint) && signal(r.sdp, true);
    case Op.Candidate: return signal(r.candidate, false);
    case Op.Gathered: case Op.DirectReady: case Op.NeedWhole: case Op.Hint: return true;
    case Op.Probe: case Op.EchoProbe: return nz(r.token);
    case Op.Abandon: return r.reason >= 1 && r.reason <= 5;
    case Op.Barrier: case Op.Clear:
      return (r.route === Route.Wss || r.route === Route.Direct) && r.nextEpoch > r.epoch && frame(r.highest, true);
    case Op.CopyFrom: return r.index > 0 && r.index < Number.MAX_SAFE_INTEGER;
    case Op.LeaseSeen: return r.lease > 0;
    case Op.Visibility: return r.flags <= 1;
    case Op.PauseRequest: return r.request > 0;
    case Op.Pause: return r.pause > 0;
    case Op.Resume: return !!r.pause && frame(r.frame) && frame(r.echo) && earlier(r.echo, r.frame);
    case Op.InputRefused: return r.request > 0;
    case Op.WssFrame: return (inner(r, r.picture, 3) || tiles(r)) && earlier(r.echo, r.picture.subarray(13, 37));
    case Op.Ack:
      return !!r.lease && (!r.recovery || (r.recovery === 1 && !!r.pause)) && prefix(r.proof, 'FVI2')
        && !nz(r.proof.subarray(4, 8)) && inner(r, r.proof.subarray(8, 45), 4) && nz(r.proof.subarray(45));
    case Op.Piece:
      return !!r.lease && frame(r.frame) && geometry(r.width, r.height) && r.codec === 1 && r.config === 1
        && r.flags === 1 && !nz(r.base) && r.total > 37 && r.total <= 245760
        && r.count === Math.ceil(r.total / 900) && r.part < r.count && nz(r.wholeHash) && earlier(r.echo, r.frame)
        && r.sealed.length === 16 + Math.min(900, r.total - 900 * r.part);
    case Op.Stop: return nz(r.challenge) && !!r.started && r.deadline > r.started && r.deadline - r.started <= 3000;
    case Op.HostStopped: case Op.ViewerStopped: return nz(r.challenge) && r.flags === 7 && r.settled < 2500;
    case Op.Ended: {
      if (!r.ended || r.reason < 1 || r.reason > 7 || !nz(r.challenge)) return false;
      if (r.reason !== 1) return !r.evidence.length;
      if (r.evidence.length !== 2 * RECEIPT_BYTES) return false;
      const h = decodeDirect(r.evidence.subarray(0, RECEIPT_BYTES), Sender.Host);
      const v = decodeDirect(r.evidence.subarray(RECEIPT_BYTES), Sender.Viewer);
      return h?.op === Op.HostStopped && v?.op === Op.ViewerStopped && same(r.digest, h.digest) && same(r.digest, v.digest)
        && same(r.challenge, h.challenge) && same(r.challenge, v.challenge);
    }
  }
}

function layout(op: Opcode, role: DirectRole) {
  if (!Number.isInteger(op) || !Object.hasOwn(layouts, op)) return null;
  const [from, fields] = layouts[op];
  if (from ? from !== role : role !== Sender.Host && role !== Sender.Viewer) return null;
  return Object.entries({ ...head, ...fields }) as [string, number | ReturnType<typeof tail>][];
}
export function decodeDirect(wire: Uint8Array, from: DirectRole): DirectRecord | null {
  if (wire.length < HEADER_BYTES || wire.length > 245724 || !prefix(wire, 'FC03') || wire[5] !== from) return null;
  const op = wire[4] as Opcode, fields = layout(op, from);
  if (!fields) return null;
  const r: Record<string, number | Uint8Array> = { op, role: from };
  let at = 6;
  for (const [name, width] of fields) {
    const size = typeof width === 'number' ? Math.abs(width) : wire.length - at - width.after;
    if (size < 0 || at + size > wire.length || (typeof width !== 'number' && size > width.max)) return null;
    if (typeof width === 'number' && width > 0) {
      const n = number(wire, at, size);
      if (!Number.isSafeInteger(n)) return null;
      r[name] = n;
    } else r[name] = new Uint8Array(wire.subarray(at, at + size));
    at += size;
  }
  return at === wire.length && valid(r as DirectRecord) ? r as DirectRecord : null;
}

function write(r: DirectRecord, signing: boolean): Uint8Array | null {
  const fields = layout(r.op, r.role);
  if (!fields || (signing && !Object.hasOwn(layouts[r.op][1], 'signature'))) return null;
  let size = 6;
  for (const [name, width] of fields) {
    if (signing && name === 'signature') continue;
    const x = (r as Record<string, number | Uint8Array>)[name];
    if (typeof width === 'number' && width > 0) {
      if (typeof x !== 'number' || !Number.isSafeInteger(x) || x < 0 || x >= 2 ** (width * 8)) return null;
      size += width;
    } else {
      if (!(x instanceof Uint8Array) || (typeof width === 'number' ? x.length !== -width : x.length > width.max)) return null;
      size += x.length;
    }
  }
  if (!valid(r, signing)) return null;
  const b = new Uint8Array(size);
  b.set([70, 67, 48, 51, r.op, r.role]);
  let at = 6;
  for (const [name, width] of fields) {
    if (signing && name === 'signature') continue;
    const x = (r as Record<string, number | Uint8Array>)[name]!;
    if (typeof x === 'number') {
      for (let i = (width as number) - 1; i >= 0; --i) b[at++] = Math.floor(x / 256 ** i) & 255;
    } else {
      b.set(x, at);
      at += x.length;
    }
  }
  return b;
}
export function encodeDirect(r: DirectRecord) { return write(r, false); }
export type DirectLane = 'media' | 'probe' | 'picture' | 'control';
export function directLane(op: Opcode): DirectLane {
  if (op >= Op.Stop && op <= Op.Ended) return 'control';
  if (op === Op.Piece) return 'picture';
  if (op === Op.Probe || op === Op.EchoProbe || op === Op.Hint) return 'probe';
  return 'media';
}
// Choose active, proposed, retiring or session scope from trusted local state.
export function decodeScoped(wire: Uint8Array, from: DirectRole, lane: DirectLane, expected: Fields<typeof head>) {
  const r = decodeDirect(wire, from);
  return r && directLane(r.op) === lane && same(r.digest, expected.digest) && r.epoch === expected.epoch
    && r.generation === expected.generation && r.mapping === expected.mapping ? r : null;
}

type Verify = (role: DirectRole, text: Uint8Array, signature: Uint8Array) => boolean;
export function directCleared(barrier: Uint8Array, clear: Uint8Array, verify: Verify): boolean {
  const b = decodeDirect(barrier, Sender.Host);
  if (b?.op !== Op.Barrier) return false;
  const c = decodeScoped(clear, Sender.Viewer, 'media', b);
  return c?.op === Op.Clear && c.nextEpoch === b.nextEpoch && c.route === b.route && same(c.highest, b.highest)
    && verify(Sender.Viewer, clear.subarray(0, -64), clear.subarray(-64));
}

type Signed = Extract<DirectRecord, { signature: Uint8Array }>;
type Unsigned<T> = T extends Signed ? Omit<T, 'signature'> : never;
export function signingBytes(r: Unsigned<Signed>) { return write(r as DirectRecord, true); }

// Seal once per tuple. The caller must retain exact ciphertext for any repeat.
export function pieceContext(r: Omit<Extract<DirectRecord, { op: typeof Op.Piece }>, 'sealed'>) {
  const n = Math.min(900, r.total - r.part * 900);
  if (n <= 0 || !Number.isInteger(n)) return null;
  const wire = encodeDirect({ ...r, sealed: new Uint8Array(n + 16) });
  if (!wire) return null;
  const nonce = new Uint8Array(24);
  nonce.set(new TextEncoder().encode('FC03-PIECE'));
  const view = new DataView(nonce.buffer);
  view.setUint32(10, r.epoch);
  nonce.set(r.frame.subarray(0, 8), 14);
  view.setUint16(22, r.part);
  return { aad: wire.slice(0, PIECE_HEADER_BYTES), nonce };
}

// HKDF-SHA256. The provider takes (key, data) and returns a fresh 32-byte result.
export function deriveDirectKey(directionKey: Uint8Array, digest: Uint8Array, sender: DirectRole, purpose: 1 | 2,
  hmac: (key: Uint8Array, data: Uint8Array) => Uint8Array): Uint8Array | null {
  if (digest.length !== 32 || directionKey.length !== 32 || !nz(digest) || !nz(directionKey) ||
    (sender !== Sender.Host && sender !== Sender.Viewer) || (purpose !== 1 && !(purpose === 2 && sender === Sender.Host))) return null;
  const prk = hmac(digest, directionKey);
  try {
    if (prk.length !== 32) return null;
    const key = hmac(prk, new Uint8Array([70, 67, 48, 51, sender, purpose, 1]));
    return key.length === 32 ? key : null;
  } finally { prk.fill(0); }
}

// The first Stop starts the local clock. Clean includes settled prior debts and no contradiction.
export const clockSkewMs = 2000;
export function directConfirmed(digest: Uint8Array, stop: Uint8Array, ended: Uint8Array,
  clock: { nowMs: number; elapsedMs: number; clean: boolean },
  verify: Verify): boolean {
  if (!clock.clean || !Number.isSafeInteger(clock.nowMs) || !Number.isSafeInteger(clock.elapsedMs)
      || clock.elapsedMs < 0 || clock.elapsedMs >= 3000) return false;
  const s = decodeDirect(stop, Sender.Authority), e = decodeDirect(ended, Sender.Authority);
  if (s?.op !== Op.Stop || e?.op !== Op.Ended || e.reason !== 1 || !same(digest, s.digest) || !same(digest, e.digest)
      || !same(s.challenge, e.challenge) || e.ended < s.started || e.ended >= s.deadline || clock.nowMs >= s.deadline || e.ended > clock.nowMs + clockSkewMs) return false;
  const check = (role: DirectRole, b: Uint8Array) => verify(role, b.subarray(0, -64), b.subarray(-64));
  return check(Sender.Authority, stop) && check(Sender.Authority, ended)
    && check(Sender.Host, e.evidence.subarray(0, RECEIPT_BYTES)) && check(Sender.Viewer, e.evidence.subarray(RECEIPT_BYTES));
}
