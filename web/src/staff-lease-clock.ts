import type { VerifiedLease } from './tunnel-records';

// The gateway floors the remaining TTL from the signed millisecond expiry
// (authority.go, IssueLease). Consequently expiresMs - ttlMs is an *upper*
// bound on gateway time when it signed. The matching viewer request left
// before that point. Charge all outbound latency to the viewer, never half
// the RTT, and keep a reserve for clock precision and drift.
const RESERVE_MS = 100;
const MAX_FAST_CLOCK_MS = 2_000;

export class StaffLeaseClock {
  private constructor(
    private readonly sentMono: number,
    private readonly sentWall: number,
    private readonly lead: number,
  ) {}

  // Called once, only after verifying the first local signature, manifest,
  // role, sequence and outstanding nonce, and passing the original deadlines.
  static fromFirstReply(lease: VerifiedLease, sentMono: number, sentWall: number): StaffLeaseClock | null {
    const issuedBy = lease.expiresMs - lease.ttlMs;
    const lead = sentWall - issuedBy - RESERVE_MS;
    if (!Number.isSafeInteger(lead) || lead <= 0 || issuedBy <= 0) return null;
    return new StaffLeaseClock(sentMono, sentWall, Math.min(lead, MAX_FAST_CLOCK_MS));
  }

  // Convert only signed lease expiries from this authority to the viewer's
  // wall clock. Never move the anchor on a later reply or clock change.
  // Charge the larger elapsed interval if Windows sleeps or corrects time.
  // Session expiry, Stop, and the request-relative TTL remain independent.
  wallDeadline(expiresMs: number, mono: number, wall: number): number {
    const elapsed = Math.max(0, mono - this.sentMono, wall - this.sentWall);
    return wall + (expiresMs - (this.sentWall - this.lead)) - elapsed;
  }
}
