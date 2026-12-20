// What this browser signs about one picture or one event: ASCII "FVI2", how many milliseconds ago the picture was painted
// (4 bytes), the whole FC02 message exactly as it is, and an Ed25519 signature (64 bytes). The signature covers a fixed word, the
// digest of the manifest of this one connection, and everything before itself. The program that faces the network on the PC only
// carries it, and the one that types checks it again. The same format is in native/staff_console_proof.hpp, and both run the cases
// in lab/signin-proof/safety/proof_vectors.txt.

import { clockSkewMs, decodeScoped, deriveDirectKey, directConfirmed, Op, Sender, signingBytes, type DirectRole } from './staff-direct-contract';
import sodium from 'libsodium-wrappers-sumo';
import { decodeConsole } from './staff-console-records';
import { encodeUtf8 } from './tunnel-records';

const MAGIC = [0x46, 0x56, 0x49, 0x32]; // "FVI2"
const DOMAIN = 'frontera-console-viewer-v2';
const HEAD_BYTES = 8;
const SIGNATURE_BYTES = 64;
const MAX_PROOF_BYTES = 309;

function signedText(manifestDigest: Uint8Array, proof: Uint8Array): Uint8Array {
  const domain = encodeUtf8(DOMAIN);
  const text = new Uint8Array(domain.length + manifestDigest.length + proof.length - SIGNATURE_BYTES);
  text.set(domain);
  text.set(manifestDigest, domain.length);
  text.set(proof.subarray(0, proof.length - SIGNATURE_BYTES), domain.length + manifestDigest.length);
  return text;
}

// `paintedMs` is zero for everything but an input event.
export function signConsole(message: Uint8Array, paintedMs: number, manifestDigest: Uint8Array, secret: Uint8Array): Uint8Array | null {
  const op = decodeConsole(message, 'viewer')?.op;
  const size = HEAD_BYTES + message.length + SIGNATURE_BYTES;
  if (!op || size > MAX_PROOF_BYTES || manifestDigest.length !== 32 || !Number.isInteger(paintedMs) || paintedMs < 0 || paintedMs > 0xffff_ffff
    || (op !== 'input' && paintedMs !== 0)) return null;
  const proof = new Uint8Array(size);
  proof.set(MAGIC);
  new DataView(proof.buffer).setUint32(4, paintedMs);
  proof.set(message, HEAD_BYTES);
  const text = signedText(manifestDigest, proof);
  proof.set(sodium.crypto_sign_detached(text, secret), size - SIGNATURE_BYTES);
  sodium.memzero(text);
  return proof;
}

// What a host reads out of it. Nothing unless the signature is right.
export function openConsoleProof(proof: Uint8Array, manifestDigest: Uint8Array, signer: Uint8Array): { readonly paintedMs: number; readonly message: Uint8Array } | null {
  if (proof.length <= HEAD_BYTES + SIGNATURE_BYTES || proof.length > MAX_PROOF_BYTES || MAGIC.some((byte, at) => proof[at] !== byte)) return null;
  const message = proof.slice(HEAD_BYTES, proof.length - SIGNATURE_BYTES);
  const paintedMs = new DataView(proof.buffer, proof.byteOffset).getUint32(4);
  const op = decodeConsole(message, 'viewer')?.op;
  if (!op || (op !== 'input' && paintedMs !== 0)) return null;
  return sodium.crypto_sign_verify_detached(proof.subarray(proof.length - SIGNATURE_BYTES), signedText(manifestDigest, proof), signer) ? { paintedMs, message } : null;
}

export function directKeys(rx: Uint8Array, tx: Uint8Array, digest: Uint8Array) {
  const hmac = (key: Uint8Array, data: Uint8Array) => sodium.crypto_auth_hmacsha256(data, key);
  const keys: Uint8Array[] = [];
  function key(k: Uint8Array, role: DirectRole, purpose: 1 | 2) {
    const value = deriveDirectKey(k, digest, role, purpose, hmac);
    if (!value || sodium.is_zero(value) || keys.some(v => sodium.memcmp(v, value))) throw new Error('Invalid directional key');
    keys.push(value);
    return value;
  }
  try {
    return { sharedRx: key(rx, Sender.Host, 1), sharedTx: key(tx, Sender.Viewer, 1), picture: key(rx, Sender.Host, 2) };
  } catch (error) {
    for (const k of keys) sodium.memzero(k);
    throw error;
  } finally { sodium.memzero(rx); sodium.memzero(tx); }
}

export function signDirect(message: Parameters<typeof signingBytes>[0], secret: Uint8Array): Uint8Array {
  const text = signingBytes(message);
  if (!text) throw new Error('Invalid direct proof');
  const wire = new Uint8Array(text.length + 64);
  wire.set(text);
  wire.set(sodium.crypto_sign_detached(text, secret), text.length);
  return wire;
}

type Clock = { mono: () => number; wall: () => number };
type Terminal = {reason: string; confirmed: boolean; endedMs: number};
const reasons = ['', 'stop_confirmed', 'stop_unconfirmed', 'join_timeout', 'progress_timeout', 'lease_expired', 'hard_expiry', 'lane_dropped'];

// The challenge and cleanup can arrive in either order. Keep only the control
// material needed to sign one receipt and verify the original nested bytes.
export class DirectStop {
  private start?: number;
  private firstWall = 0;
  private last = 0;
  private wall = 0;
  private clean = true;
  private elapsed?: number;
  private notice?: Uint8Array;
  private receipt?: Uint8Array;
  private finished = false;
  private scope;
  constructor(digest: Uint8Array, private hard: number, private clock: Clock, private secret: Uint8Array,
    private verify: (role: DirectRole, text: Uint8Array, signature: Uint8Array) => boolean,
    private send: (wire: Uint8Array) => boolean) {
    this.scope = {digest, epoch: 0, generation: 0, mapping: 0};
  }
  begin(clean: boolean): void {
    const now = Math.floor(this.clock.mono()), wall = this.clock.wall();
    if (this.start === undefined) { this.start = now; this.firstWall = wall; }
    this.clean &&= clean && now >= this.last && wall >= this.wall;
    this.last = now;
    this.wall = wall;
  }
  private sample() {
    this.begin(true);
    const elapsedMs = this.last - this.start!;
    return { nowMs: this.wall, elapsedMs, clean: this.clean && !this.finished && this.wall < this.hard &&
      elapsedMs < 3000 };
  }
  settled(clean: boolean): void {
    this.begin(clean);
    this.elapsed ??= Math.max(this.last - this.start!, this.wall - this.firstWall);
    this.tryReceipt();
  }
  private tryReceipt(): void {
    if (this.finished || !this.notice || this.receipt || this.elapsed === undefined || this.elapsed >= 2500) return;
    const stop = decodeScoped(this.notice, Sender.Authority, 'control', this.scope);
    if (stop?.op !== Op.Stop || !this.sample().clean || this.wall >= stop.deadline) return;
    const raw = signDirect({...this.scope, role: Sender.Viewer, op: Op.ViewerStopped, challenge: stop.challenge,
      flags: 7, settled: this.elapsed}, this.secret);
    if (!this.sample().clean || this.wall >= stop.deadline || !this.send(raw)) { this.clean = false; return; }
    this.receipt = raw;
    sodium.memzero(this.secret);
  }
  receive(wire: Uint8Array): Terminal | null {
    this.begin(true);
    const r = decodeScoped(wire, Sender.Authority, 'control', this.scope);
    if (this.finished || !r || (r.op !== Op.Stop && r.op !== Op.Ended) ||
        !this.verify(Sender.Authority, wire.subarray(0, -64), r.signature)) return this.invalid();
    const at = this.sample();
    if (r.op === Op.Stop) {
      if (r.started > at.nowMs + clockSkewMs || r.deadline > this.hard || (this.notice && !sodium.memcmp(this.notice, wire))) return this.invalid();
      this.notice ??= wire.slice();
      this.tryReceipt();
      return null;
    }
    const notice = this.notice && decodeScoped(this.notice, Sender.Authority, 'control', this.scope);
    if (r.ended > at.nowMs + clockSkewMs || (notice?.op === Op.Stop && (!sodium.memcmp(r.challenge, notice.challenge) || r.ended < notice.started))) return this.invalid();
    const confirmed = r.reason === 1 && !!this.notice && !!this.receipt && sodium.memcmp(this.receipt, r.evidence.subarray(149)) &&
      directConfirmed(this.scope.digest, this.notice, wire, at, this.verify) && this.sample().clean && notice?.op === Op.Stop && this.wall < notice.deadline;
    if (r.reason === 1 && !confirmed) return this.invalid();
    this.finished = true;
    return {reason: reasons[r.reason]!, confirmed, endedMs: r.ended};
  }
  private invalid(): never {
    this.clean = false;
    this.finished = true;
    throw new Error('Invalid terminal evidence');
  }
}
