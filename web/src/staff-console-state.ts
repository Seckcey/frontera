// Decides when a technician may see and control a Windows screen while the PC moves between its lock
// screen, sign-in page, desktop and UAC prompt. Pure: the caller supplies verified facts and the time.
// Each screen gets its own generation. Leaving a screen ends its pictures and input for good.
// Kept in step with native/staff_console_state.hpp by the shared cases.

import { coverageAllows, MAX_SCREEN_DIMENSION, type ScreenKind, type StopCoverage } from './staff-console-records';

export type ConsolePhase = 'switching' | 'await_frame' | 'await_ack' | 'controlling' | 'stopping' | 'ended';
export type ConsoleEnd = 'none' | 'stop' | 'revoked' | 'expired' | 'clock' | 'exhausted' | 'unsettled' | 'frame_timeout' | 'picture_stale'
  | 'first_frame' | 'panel_lost' | 'helper_lost' | 'remote_session' | 'session_replaced' | 'identity_changed' | 'signed_out';
export type InputEffect = 'none' | 'down' | 'up' | 'release';

export interface ConsoleObservation {
  readonly console: boolean; // The physical console, never RDP.
  readonly session: number;
  readonly lock: 'unknown' | 'locked' | 'unlocked';
  readonly logon: number; // The Agent's own number for a verified logon. Never an account name or SID.
  readonly prelogon: boolean; // Positively verified that nobody is signed in.
  readonly desktop: 'other' | 'default' | 'winlogon';
  readonly uac: boolean; // A verified UAC prompt, not only the Winlogon desktop.
  readonly context: number; // Changes when the account shown for sign-in changes.
  readonly helper: number;
  readonly width: number;
  readonly height: number;
  readonly coverage: StopCoverage;
}

const FRESH_MS = 2_000;
const SETTLE_MS = 2_500;
const CONFIRM_MS = 3_000;
const OUTSTANDING_MS = 3_500;
const VISIBLE_MS = 4_000;
const FIRST_FRAME_MS = 8_000;
const OBSERVE_MS = 8_000;
const LAST_ID = 0xffff_ffff;

// The lock screen picture is on the ordinary Default desktop, so the lock state decides, not the desktop name.
export function classifyScreen(seen: ConsoleObservation): ScreenKind {
  if (!seen.console || !seen.session || !seen.helper || !seen.width || !seen.height || seen.width > MAX_SCREEN_DIMENSION
    || seen.height > MAX_SCREEN_DIMENSION || seen.desktop === 'other' || seen.prelogon === (seen.logon !== 0)) return 'unknown';
  if (seen.prelogon) return 'sign_in';
  if (seen.lock === 'locked') return seen.desktop === 'default' ? 'locked' : 'sign_in';
  if (seen.lock !== 'unlocked') return 'unknown';
  if (seen.desktop === 'default') return 'ordinary';
  return seen.uac ? 'uac' : 'unknown';
}

const same = (a: ConsoleObservation, b: ConsoleObservation): boolean =>
  (Object.keys(a) as (keyof ConsoleObservation)[]).every(key => a[key] === b[key]);

export class ConsoleState {
  #phase: ConsolePhase = 'switching';
  #reason: ConsoleEnd = 'none';
  #confirmed = false;
  #authority = false;
  #receipt = false;
  #lost = false;
  #seen: ConsoleObservation | null = null;
  #anchored = false;
  #session = 0;
  #logon = 0;
  #helper = 0;
  #sessionHelper = 0;
  #announcedAt = 0;
  #sentAt = 0;
  #acknowledgedAt = 0;
  #stoppedAt = 0;
  #outstanding = 0;
  #lastFrame = 0;
  #acknowledged = 0;
  #inputSequence = 0;
  #inputElapsed = 0;
  readonly #held = new Set<number>();
  #settling: { readonly generation: number; readonly helper: number; readonly held: boolean; readonly by: number } | null = null;

  #now: number;
  readonly #hard: number;
  #grant: number;
  #generation: number;
  #mapping: number;

  constructor(now: number, hardExpiry: number, grantUntil: number, generation = 1, mapping = 0) {
    this.#now = now;
    this.#hard = hardExpiry;
    this.#grant = grantUntil;
    this.#generation = generation;
    this.#mapping = mapping;
  }

  get phase(): ConsolePhase { return this.#phase; }
  get reason(): ConsoleEnd { return this.#reason; }
  get control(): boolean { return this.#phase === 'controlling' && this.#authority; }
  get confirmed(): boolean { return this.#confirmed; }
  get generation(): number { return this.#generation; }
  get mapping(): number { return this.#mapping; }

  // A quiet screen still needs a genuine new capture. Nothing else keeps a picture current.
  get needsFrame(): boolean {
    return this.#phase === 'await_frame'
      || (this.#phase === 'controlling' && !this.#outstanding && this.#now - this.#sentAt >= FRESH_MS);
  }

  observe(now: number, seen: ConsoleObservation): boolean {
    if (!this.#advance(now)) return false;
    const before = this.#seen;
    if (before && same(before, seen)) return true;
    const end = this.#identity(seen);
    if (end !== 'none') return this.#finish(end);
    if (before && classifyScreen(before) === 'ordinary' && classifyScreen(seen) === 'ordinary' && before.helper === seen.helper
      && before.coverage === 'local' && seen.coverage !== 'local') return this.#finish('panel_lost');
    if (before && !this.#retire()) return false;
    this.#seen = { ...seen };
    this.#helper = seen.helper;
    if (seen.session === this.#session) this.#sessionHelper = seen.helper;
    return true;
  }

  screen(now: number): boolean {
    const seen = this.#seen;
    if (!this.#advance(now) || this.#phase !== 'switching' || !seen || this.#settling || !this.#anchored
      || seen.session !== this.#session || !coverageAllows(classifyScreen(seen), seen.coverage)) return false;
    if (this.#mapping === LAST_ID) return this.#finish('exhausted');
    this.#mapping += 1;
    this.#phase = 'await_frame';
    this.#announcedAt = this.#now;
    return true;
  }

  frame(now: number, sequence: number, fresh: boolean): boolean {
    if (!this.#advance(now) || !fresh || this.#outstanding || !Number.isSafeInteger(sequence) || sequence <= this.#lastFrame
      || (this.#phase !== 'await_frame' && this.#phase !== 'controlling')) return false;
    this.#lastFrame = this.#outstanding = sequence;
    this.#sentAt = this.#now;
    if (this.#phase === 'await_frame') this.#phase = 'await_ack';
    return true;
  }

  ack(now: number, generation: number, mapping: number, sequence: number): boolean {
    if (!this.#advance(now) || !this.#outstanding || generation !== this.#generation || mapping !== this.#mapping
      || sequence !== this.#outstanding) return false;
    this.#acknowledged = sequence;
    this.#acknowledgedAt = this.#now;
    this.#outstanding = 0;
    this.#phase = 'controlling';
    return true;
  }

  // A refused event in the current scope also uses up its number, so it cannot be sent again.
  input(now: number, generation: number, mapping: number, frame: number, sequence: number, elapsed: number,
    effect: InputEffect, code: number): boolean {
    if (!this.#advance(now) || this.#phase !== 'controlling' || generation !== this.#generation || mapping !== this.#mapping
      || frame !== this.#acknowledged || sequence <= this.#inputSequence) return false;
    this.#inputSequence = sequence;
    if (!this.#authority || elapsed < this.#inputElapsed) return false;
    this.#inputElapsed = elapsed;
    if (effect === 'down') this.#held.add(code);
    if (effect === 'up') this.#held.delete(code);
    if (effect === 'release') this.#held.clear();
    return true;
  }

  grant(now: number, until: number): boolean {
    if (!this.#advance(now) || until < this.#grant || until > this.#hard) return false;
    this.#grant = until;
    return true;
  }

  authority(now: number, verified: boolean): boolean {
    if (!this.#advance(now)) return false;
    if (this.#authority && !verified && this.#phase !== 'switching' && !this.#retire()) return false;
    this.#authority = verified;
    return true;
  }

  // Evidence that held input was released and buffers were returned on the screen they belonged to.
  settle(now: number, generation: number, complete: boolean): boolean {
    const live = this.#advance(now);
    if (this.#phase === 'ended' || generation !== this.#settling?.generation) return false;
    if (!complete) {
      this.#lost = true;
      if (live) this.#finish('unsettled');
      return false;
    }
    this.#settling = null;
    this.#conclude();
    return true;
  }

  // The exit of this exact helper is verified. Its buffers are gone. Held input it never released is not.
  helperLost(now: number, helper: number): boolean {
    const live = this.#advance(now);
    if (this.#phase === 'ended' || !helper) return false;
    let known = false;
    if (this.#settling?.helper === helper) {
      known = true;
      if (this.#settling.held) this.#lost = true;
      else this.#settling = null;
      if (live && this.#lost) return this.#finish('unsettled');
      this.#conclude();
    }
    if (!live || !this.#seen || helper !== this.#seen.helper) return known;
    if (this.#held.size) {
      this.#lost = true;
      return this.#finish('unsettled');
    }
    this.#outstanding = 0;
    if (classifyScreen(this.#seen) === 'ordinary') return this.#finish('helper_lost');
    if (!this.#retire()) return false;
    this.#seen = null;
    return true;
  }

  stop(now: number, reason: 'stop' | 'revoked'): boolean {
    if (!this.#advance(now)) return false;
    this.#finish(reason);
    return true;
  }

  // A verified signed receipt. It confirms only with complete local settlement inside the time limit.
  receipt(now: number, valid: boolean): boolean {
    this.#advance(now);
    if (this.#phase !== 'stopping' || !valid || this.#now - this.#stoppedAt >= CONFIRM_MS) return false;
    this.#receipt = true;
    this.#conclude();
    return true;
  }

  tick(now: number): void { this.#advance(now); }

  #identity(seen: ConsoleObservation): ConsoleEnd {
    if (!seen.console) return 'remote_session';
    const verified = seen.prelogon !== (seen.logon !== 0);
    if (!this.#anchored) {
      if (verified) this.#anchor(seen);
      return 'none';
    }
    if (!seen.session) return 'none'; // Windows names no console session while it switches.
    if (seen.session !== this.#session) {
      // Windows can give a first sign-in its own session. Follow it once, into a new helper, and only
      // when this attempt began with nobody signed in. Until then the new session stays hidden.
      if (this.#logon || seen.helper === this.#sessionHelper) return 'session_replaced';
      if (verified && seen.logon && seen.lock === 'unlocked') this.#anchor(seen);
      return 'none';
    }
    if (!verified || seen.logon === this.#logon) return 'none';
    if (!this.#logon) {
      this.#anchor(seen);
      return 'none';
    }
    return seen.logon ? 'identity_changed' : 'signed_out';
  }

  #anchor(seen: ConsoleObservation): void {
    this.#anchored = true;
    this.#session = seen.session;
    this.#logon = seen.logon;
  }

  // Returns false once the attempt is stopping or ended.
  #advance(now: number): boolean {
    if (this.#phase === 'ended') return false;
    if (now < this.#now) {
      if (this.#phase !== 'stopping') return this.#finish('clock');
      this.#lost = true;
      return false;
    }
    this.#now = now;
    if (this.#phase === 'stopping') {
      if (this.#settling && now >= this.#settling.by) this.#lost = true;
      if (now - this.#stoppedAt >= OBSERVE_MS) this.#phase = 'ended';
      return false;
    }
    if (now >= this.#hard || now >= this.#grant) return this.#finish('expired');
    if (this.#settling && now >= this.#settling.by) {
      this.#lost = true;
      return this.#finish('unsettled');
    }
    if (this.#outstanding && now - this.#sentAt >= OUTSTANDING_MS) return this.#finish('frame_timeout');
    if (this.#phase === 'controlling' && now - this.#acknowledgedAt >= VISIBLE_MS) return this.#finish('picture_stale');
    if (this.#phase === 'await_frame' && now - this.#announcedAt >= FIRST_FRAME_MS) return this.#finish('first_frame');
    return true;
  }

  #awaitSettlement(): void {
    if (!this.#settling && (this.#outstanding || this.#held.size)) {
      this.#settling = { generation: this.#generation, helper: this.#helper, held: this.#held.size > 0, by: this.#now + SETTLE_MS };
    }
    this.#held.clear();
    this.#outstanding = this.#acknowledged = this.#inputSequence = this.#inputElapsed = 0;
  }

  #retire(): boolean {
    if (this.#generation === LAST_ID) return this.#finish('exhausted');
    this.#awaitSettlement();
    this.#generation += 1;
    this.#phase = 'switching';
    return true;
  }

  #finish(reason: ConsoleEnd): false {
    this.#awaitSettlement();
    this.#reason = reason;
    this.#phase = 'stopping';
    this.#stoppedAt = this.#now;
    return false;
  }

  #conclude(): void {
    if (this.#phase !== 'stopping' || !this.#receipt || this.#settling || this.#lost
      || this.#now - this.#stoppedAt >= CONFIRM_MS) return;
    this.#confirmed = true;
    this.#phase = 'ended';
  }
}
