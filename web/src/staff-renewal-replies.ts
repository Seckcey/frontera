import { encodeUtf8, MAX_AUTHORITY_WIRE_BYTES, parseServerControlFrame } from './tunnel-records';

type Lane = 'control' | 'media';
type Reply = { readonly wire: string; readonly lease: string; readonly nonce: string; readonly lane: Lane };

// Match the whole accepted pair, including the next challenge. A repeated
// sequence or nonce is never enough to suppress a frame. Entries age out after
// as many renewals as the caller asks for (16 are over four seconds at the
// fastest supported rate). An older replay must pass normal signature and
// outstanding challenge checks again.
export class StaffRenewalReplies {
  private readonly accepted = new Map<string, Lane>();

  constructor(private readonly limit: number) {}

  read(wire: string, lane: Lane): Reply | 'duplicate' | 'invalid' {
    if (wire.length > MAX_AUTHORITY_WIRE_BYTES || !wire.startsWith('FR1\n') ||
        encodeUtf8(wire).byteLength > MAX_AUTHORITY_WIRE_BYTES) return 'invalid';
    const previous = this.accepted.get(wire);
    if (previous !== undefined) {
      if (previous === lane) return 'invalid';
      this.accepted.delete(wire);
      return 'duplicate';
    }
    const fields = wire.split('\n');
    if (fields.length !== 3 || parseServerControlFrame(fields[1]!).kind !== 'signed') return 'invalid';
    const next = parseServerControlFrame(fields[2]!);
    if (next.kind !== 'challenge') return 'invalid';
    return { wire, lane, lease: fields[1]!, nonce: next.nonce };
  }

  // The caller must have verified and committed this lease first.
  remember(reply: Reply): void {
    if (this.accepted.size >= this.limit) this.accepted.delete(this.accepted.keys().next().value!);
    this.accepted.set(reply.wire, reply.lane);
  }
}
