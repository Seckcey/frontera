import sodium from 'libsodium-wrappers-sumo';
import { decodeScoped, Op, pieceContext, Sender, type DirectRecord } from './staff-direct-contract';
import { decodeConsole, type ConsoleMessage } from './staff-console-records';

export type Scope = Pick<DirectRecord, 'digest' | 'epoch' | 'generation' | 'mapping'>;
export type Picture = Extract<ConsoleMessage, {op: 'frame'}>;
export type Whole = { picture: Picture; pause: number; echo: Uint8Array; lease: number; proposal: boolean };
type Piece = Extract<DirectRecord, {op: typeof Op.Piece}>;
type Slot = { first: number; prefix: Uint8Array; record: Piece; bytes: Uint8Array; parts: Set<number> };
export const sequence = (id: Uint8Array): number => Number(new DataView(id.buffer, id.byteOffset).getBigUint64(0));
export const equal = (a: Uint8Array, b: Uint8Array): boolean => a.length === b.length && sodium.memcmp(a, b);

// The map is in first-arrival order, not frame order. A tombstone also rules out
// resurrecting a damaged, expired or evicted picture by replaying its first part.
export class PictureWindow {
  private slots = new Map<number, Slot>();
  private retired = new Set<number>();
  private floor: number;
  private newest: Uint8Array = new Uint8Array(24);
  private active = true;
  private reference?: Picture;
  private proposed?: Picture;
  private canceled = new Map<number, Uint8Array>();
  constructor(private scope: Scope, private size: {width: number; height: number}, first: number,
    private key: Uint8Array, private live: (lease: number) => boolean) {
    this.floor = first;
  }
  get incomplete() { return this.slots.size; }
  get highest() { return this.newest; }

  private discard(n: number): void {
    this.slots.get(n)?.bytes.fill(0);
    this.slots.delete(n);
    this.retired.add(n);
    if (this.retired.size > 128) {
      this.floor = Math.max(this.floor, Math.min(...this.retired) + 1);
      for (const old of this.retired) if (old < this.floor) this.retired.delete(old);
    }
  }

  expire(now: number): void {
    for (const [n, slot] of this.slots) {
      if (now < slot.first || now - slot.first >= 250 || n < this.floor || !this.live(slot.record.lease)) this.discard(n);
    }
  }

  accept(wire: Uint8Array, now: number, pause: number): Whole | null {
    if (!this.active || wire.length < 199 || wire.length > 1098) return null;
    const r = decodeScoped(wire, Sender.Host, 'picture', this.scope);
    if (r?.op !== Op.Piece || !this.live(r.lease)) return null;
    const n = sequence(r.frame);
    if (n < this.floor || this.retired.has(n)) return null;
    const ctx = pieceContext(r);
    if (!ctx) return null;
    const prefix = wire.subarray(0, 182);
    let plain: Uint8Array;
    try {
      plain = sodium.crypto_aead_xchacha20poly1305_ietf_decrypt(null, r.sealed, prefix, ctx.nonce, this.key);
    } catch { return null; }
    try {
      this.expire(now);
      if (this.retired.has(n) || n < this.floor || !this.active || !this.live(r.lease)) return null;
      if (n > sequence(this.newest)) this.newest = r.frame.slice();
      const meta = prefix.slice();
      meta.fill(0, 118, 120);
      let slot = this.slots.get(n);
      if (r.width !== this.size.width || r.height !== this.size.height || r.pause !== pause ||
          (slot && !equal(meta, slot.prefix))) {
        this.discard(n);
        return null;
      }
      if (!slot) {
        if (this.slots.size === 3) this.discard(this.slots.keys().next().value!);
        slot = { first: now, prefix: meta, record: r, bytes: new Uint8Array(r.total), parts: new Set() };
        this.slots.set(n, slot);
      }
      const offset = r.part * 900;
      if (slot.parts.has(r.part)) {
        if (!equal(plain, slot.bytes.subarray(offset, offset + plain.length))) this.discard(n);
        return null;
      }
      slot.bytes.set(plain, offset);
      slot.parts.add(r.part);
      if (slot.parts.size !== r.count) return null;
      const decoded = equal(sodium.crypto_hash_sha256(slot.bytes), r.wholeHash) ? decodeConsole(slot.bytes, 'host') : null;
      const picture = decoded?.op === 'frame' && decoded.generation === r.generation && decoded.mapping === r.mapping &&
        equal(decoded.frame, r.frame) ? { ...decoded, frame: r.frame.slice(), jpeg: decoded.jpeg.slice() } : null;
      this.discard(n);
      return picture && {picture, lease: r.lease, pause, echo: r.echo, proposal: r.flags === 3};
    } finally { plain.fill(0); }
  }

  // Independent pictures cannot commit B. Only a future negotiated child can.
  painted(whole: Whole): boolean {
    const frame = whole.picture.frame, n = sequence(frame);
    if (!this.active || n < this.floor) return false;
    const canceled = this.canceled.get(n);
    if (canceled && (!whole.proposal || !equal(frame, canceled))) return false;
    this.floor = n + 1;
    for (const k of this.slots.keys()) if (k <= n) this.discard(k);
    for (const k of this.retired) if (k <= n) this.retired.delete(k);
    if (!this.reference) this.reference = whole.picture;
    else if (whole.proposal && !this.canceled.has(n)) {
      if (this.proposed) return false;
      this.proposed = whole.picture;
    }
    for (const k of this.canceled.keys()) if (k <= n) this.canceled.delete(k);
    return true;
  }
  cancel(id: Uint8Array): boolean {
    const n = sequence(id);
    if (this.reference && equal(this.reference.frame, id)) return false;
    if (this.proposed) {
      if (!equal(this.proposed.frame, id)) return false;
      this.proposed = undefined;
    } else if (n >= this.floor && !this.canceled.has(n) && this.canceled.size < 128) {
      // Cancellation can overtake the entire proposal on the disposable lane.
      this.canceled.set(n, id.slice());
    } else return false;
    return true;
  }
  clear(): void {
    this.active = false;
    for (const slot of this.slots.values()) slot.bytes.fill(0);
    this.slots.clear();
    this.canceled.clear();
    this.retired.clear();
    this.reference = this.proposed = undefined;
  }
}
