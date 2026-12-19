// Pictures and signed renewals share an ordered socket. A fast first hop
// can hide a queue on the other side of the relay. Use the time to an
// authenticated paint ACK, including decoding and the return trip, as a
// conservative delivery sample. A fast ACK cannot predict a sudden drop:
// at 240 kbit/s, 48 KiB takes 1.64 s and 93 KiB takes over 3.17 s.
// Budget all unpainted picture records together, including their envelopes.
const START_BYTES = 40 * 1024;
const MIN_BYTES = 32 * 1024;
const MAX_BYTES = 48 * 1024;
const IDLE_MS = 1_000;
const TARGET_MS = 400;

export class StaffFrameBudget {
  private bytes = START_BYTES;
  private lastPaint = -Infinity;

  limit(now: number): number {
    return now - this.lastPaint >= IDLE_MS ? Math.min(this.bytes, START_BYTES) : this.bytes;
  }

  painted(now: number, elapsedMs: number, wireBytes: number): void {
    if (!(elapsedMs > 0)) return;
    const previous = this.limit(now - elapsedMs);
    const target = Math.floor(wireBytes * TARGET_MS / elapsedMs);
    // A small, cheap image says little about a much larger one.
    const ceiling = wireBytes < previous / 2 ? previous : Math.min(MAX_BYTES, previous + 8 * 1024);
    this.bytes = elapsedMs <= TARGET_MS && wireBytes < previous / 2
      ? previous : Math.max(MIN_BYTES, Math.min(ceiling, target));
    this.lastPaint = now;
  }
}
