// Decides when a technician may see and control a Windows screen while the PC moves between its lock
// screen, sign-in page, desktop and UAC prompt. Pure: the caller supplies verified facts and the time.
// Each screen gets its own generation. Leaving a screen ends its pictures and input for good.
// Kept in step with native/staff_console_state.hpp by the shared cases.

import {
  CONSOLE_COVERED_MS, CONSOLE_FIRST_PICTURE_MS, CONSOLE_LOCAL_SETTLE_MS, CONSOLE_OUTSTANDING_MS, CONSOLE_RECOVERY_MS, CONSOLE_REFRESH_MS,
  CONSOLE_SLOW_MS, CONSOLE_VIEWER_SETTLE_MS, CONSOLE_VISIBLE_MS, coverageAllows, validScreen, type ConsoleMessage, type ScreenKind, type ScreenStamp,
  type StopCoverage,
} from './staff-console-records';
import { decodeFrameAckPayload } from './tunnel-records';

export type ConsolePhase = 'switching' | 'await_frame' | 'await_ack' | 'controlling' | 'stopping' | 'ended';
export type ConsoleEnd = 'none' | 'stop' | 'revoked' | 'expired' | 'clock' | 'exhausted' | 'unsettled' | 'frame_timeout' | 'picture_stale'
  | 'first_frame' | 'panel_lost' | 'helper_lost' | 'remote_session' | 'session_replaced' | 'identity_changed' | 'signed_out';
export type InputEffect = 'none' | 'down' | 'up' | 'release';
export type Delivery = 'delivered' | 'refused' | 'unknown';
// What must be given back before a screen is finished with. Each is proved separately.
export type Owed = 'input' | 'helper' | 'peer' | 'viewer';

// The one attempt that evidence must belong to.
export interface ConsoleScope {
  readonly attempt: string;
  readonly connection: string;
  readonly binding: string;
  readonly enrollment: number;
  readonly hardExpiry: number;
}

export interface FrameRef extends ScreenStamp { readonly id: Uint8Array }

export interface ConsoleObservation {
  readonly console: boolean; // The physical console, never RDP.
  readonly session: number;
  readonly lock: 'unknown' | 'locked' | 'unlocked';
  readonly logon: number; // The Agent's own number for a verified logon. Never an account name or SID.
  readonly prelogon: boolean; // Positively verified that nobody is signed in.
  readonly desktop: 'other' | 'default' | 'winlogon';
  readonly uac: boolean; // A verified UAC prompt, not only the Winlogon desktop.
  readonly context: number; // The sign-in page or prompt as one unbroken picture, never whose account is on it. Zero is not verified.
  readonly helper: number;
  readonly layout: number; // The verified monitor, bounds, rotation and scaling. Zero is not verified.
  readonly width: number;
  readonly height: number;
  readonly coverage: StopCoverage;
}

const ACQUIRE_MS = 1_000;
const FRESH_MS = 2_000;
const CONFIRM_MS = 3_000;
const OBSERVE_MS = 8_000;
const MAX_DISPATCHES = 64;
const LAST_ID = 0xffff_ffff;

// The lock screen picture is on the ordinary Default desktop, so the lock state decides, not the desktop name.
// Facts that contradict each other are unknown.
export function classifyScreen(seen: ConsoleObservation): ScreenKind {
  if (!seen.console || !seen.session || !seen.helper || !seen.layout || !validScreen(seen.width, seen.height)
    || seen.desktop === 'other' || !verified(seen)) return 'unknown';
  const winlogon = seen.desktop === 'winlogon';
  if (seen.uac && (!winlogon || seen.prelogon || seen.lock !== 'unlocked')) return 'unknown';
  if (winlogon && !seen.context) return 'unknown';
  if (seen.prelogon) return winlogon ? 'sign_in' : 'unknown';
  if (seen.lock === 'locked') return winlogon ? 'sign_in' : 'locked';
  if (seen.lock !== 'unlocked') return 'unknown';
  if (!winlogon) return 'ordinary';
  return seen.uac ? 'uac' : 'unknown';
}

const verified = (seen: ConsoleObservation): boolean => seen.prelogon !== (seen.logon !== 0);
const sameFields = <T extends object>(a: T, b: T): boolean => (Object.keys(a) as (keyof T)[]).every(key => a[key] === b[key]);
const sameStamp = (a: ScreenStamp, b: ScreenStamp): boolean => a.generation === b.generation && a.mapping === b.mapping;
// Buffer.slice() shares its bytes with the original, so keep and hand out real copies.
const copyFrame = (generation: number, mapping: number, id: Uint8Array): FrameRef => ({ generation, mapping, id: new Uint8Array(id) });
const sameFrame = (a: FrameRef, b: FrameRef): boolean =>
  sameStamp(a, b) && a.id.length === b.id.length && a.id.every((byte, index) => byte === b.id[index]);

export class ConsoleState {
  #phase: ConsolePhase = 'switching';
  #reason: ConsoleEnd = 'none';
  #view = false;
  #control = false;
  #confirmed = false;
  #receipt = false;
  #lost = false;
  #seen: ConsoleObservation | null = null;
  #anchored = false;
  #session = 0;
  #logon = 0;
  #firstSession = 0;
  #firstLogon = 0;
  readonly #prelogonHelpers = new Set<number>();
  readonly #exited = new Set<number>();
  #announcedAt = 0;
  #acquiredAt = 0;
  #sentAt = 0;
  #acknowledgedAt = 0;
  #stoppedAt = 0;
  #capture: { readonly number: number; readonly begun: number; complete: boolean } | null = null;
  #nextCapture = 0;
  #outstanding: FrameRef | null = null;
  #acknowledged: FrameRef | null = null;
  #lastFrame = 0;
  #inputSequence = 0;
  #inputElapsed = 0;
  #nextDispatch = 0;
  readonly #dispatches = new Map<number, { readonly effect: InputEffect; readonly slot: number }>();
  readonly #held = new Set<number>();
  readonly #owed = new Set<Owed>();
  #owedGeneration = 0;
  #owedHelper = 0;
  #owedFrame: FrameRef | null = null;
  #owedSince = 0;

  readonly #scope: ConsoleScope;
  #now: number;
  #grant: number;
  #generation: number;
  #mapping: number;

  constructor(scope: ConsoleScope, now: number, grantUntil: number, first: ScreenStamp = { generation: 1, mapping: 0 }) {
    this.#scope = { ...scope };
    this.#now = now;
    this.#grant = grantUntil;
    this.#generation = first.generation;
    this.#mapping = first.mapping;
  }

  get phase(): ConsolePhase { return this.#phase; }
  get reason(): ConsoleEnd { return this.#reason; }
  get control(): boolean { return this.#phase === 'controlling' && this.#control && this.#now - this.#acquiredAt < FRESH_MS; }
  get confirmed(): boolean { return this.#confirmed; }
  get stamp(): ScreenStamp { return { generation: this.#generation, mapping: this.#mapping }; }

  // A quiet screen still needs genuine new captures, also while a picture waits for its acknowledgment.
  // Give back an unpublished capture before starting the next one.
  get needsCapture(): boolean {
    if (this.#capture && !this.#capture.complete) return false;
    if (this.#phase === 'await_frame') return !this.#capture || this.#now - this.#capture.begun >= ACQUIRE_MS;
    return (this.#phase === 'await_ack' || this.#phase === 'controlling') && this.#now - this.#acquiredAt >= ACQUIRE_MS;
  }
  get needsFrame(): boolean {
    return this.#phase === 'await_frame'
      || (this.#phase === 'controlling' && !this.#outstanding && this.#now - this.#sentAt >= CONSOLE_REFRESH_MS);
  }

  observe(now: number, scope: ConsoleScope, seen: ConsoleObservation): boolean {
    if (!this.#advance(now) || !this.#owns(scope)) return false;
    const before = this.#seen;
    if (before && sameFields(before, seen)) return true;
    const end = this.#identity(seen);
    if (end !== 'none') return this.#finish(end, this.#now);
    if (before && this.#servesDesktop && classifyScreen(seen) === 'ordinary' && before.helper === seen.helper
      && before.coverage === 'local' && seen.coverage !== 'local') return this.#finish('panel_lost', this.#now);
    if (before && !this.#retire()) return false;
    this.#seen = { ...seen };
    if (seen.prelogon && verified(seen) && seen.session === this.#session && seen.helper) this.#prelogonHelpers.add(seen.helper);
    return true;
  }

  // Viewing comes before any picture. Control comes before any input.
  authority(now: number, scope: ConsoleScope, view: boolean, control: boolean): boolean {
    if (!this.#advance(now) || !this.#owns(scope) || (control && !view)) return false;
    const reduced = (this.#view && !view) || (this.#control && !control);
    if (reduced && this.#phase !== 'switching' && !this.#retire()) return false;
    this.#view = view;
    this.#control = control;
    return true;
  }

  grant(now: number, scope: ConsoleScope, until: number): boolean {
    if (!this.#advance(now) || !this.#owns(scope) || until < this.#grant || until > this.#scope.hardExpiry) return false;
    this.#grant = until;
    return true;
  }

  screen(now: number): boolean {
    const seen = this.#seen;
    if (!this.#advance(now) || this.#phase !== 'switching' || !this.#view || this.#owed.size || !seen || !this.#anchored
      || seen.session !== this.#session || seen.logon !== this.#logon || !this.#eligible(seen.helper)
      || !coverageAllows(classifyScreen(seen), seen.coverage)) return false;
    if (this.#mapping === LAST_ID) return this.#finish('exhausted', this.#now);
    this.#mapping += 1;
    this.#phase = 'await_frame';
    this.#announcedAt = this.#now;
    return true;
  }

  // Returns a capture number, or zero. From here the helper owes a buffer. One capture at a time.
  beginCapture(now: number, stamp: ScreenStamp): number {
    if (!this.#advance(now) || !sameStamp(stamp, this.stamp) || !this.#showing || this.#capture || this.#nextCapture === LAST_ID) return 0;
    this.#nextCapture += 1;
    this.#capture = { number: this.#nextCapture, begun: this.#now, complete: false };
    return this.#nextCapture;
  }

  // A genuine capture finished, and the encoder may now hold a copy. Its age counts from when it began.
  endCapture(now: number, scope: ConsoleScope, capture: number, succeeded: boolean): boolean {
    if (!this.#advance(now) || !this.#owns(scope) || this.#capture?.number !== capture || this.#capture.complete) return false;
    if (!succeeded) {
      this.#capture = null;
      return true;
    }
    this.#capture.complete = true;
    this.#acquiredAt = this.#capture.begun;
    return true;
  }

  // The helper and the encoder both gave back a capture that was never published.
  returnCapture(now: number, scope: ConsoleScope, capture: number): boolean {
    if (!this.#advance(now) || !this.#owns(scope) || this.#capture?.number !== capture || !this.#capture.complete) return false;
    this.#capture = null;
    return true;
  }

  // Publishes one recent capture as one picture.
  frame(now: number, scope: ConsoleScope, capture: number, frame: FrameRef): boolean {
    const sequence = decodeFrameAckPayload(frame.id)?.frameSeq ?? 0;
    if (!this.#advance(now) || !this.#owns(scope) || !sameStamp(frame, this.stamp) || this.#capture?.number !== capture || !this.#capture.complete
      || this.#now - this.#capture.begun >= FRESH_MS || this.#outstanding || sequence <= this.#lastFrame
      || (this.#phase !== 'await_frame' && this.#phase !== 'controlling')) return false;
    this.#lastFrame = sequence;
    this.#outstanding = copyFrame(frame.generation, frame.mapping, frame.id);
    this.#capture = null;
    this.#sentAt = this.#now;
    if (this.#phase === 'await_frame') this.#phase = 'await_ack';
    return true;
  }

  // The viewer painted this exact picture while it was current.
  ack(now: number, frame: FrameRef): boolean {
    if (!this.#advance(now) || !this.#outstanding || !sameFrame(frame, this.#outstanding)) return false;
    this.#acknowledged = this.#outstanding;
    this.#acknowledgedAt = this.#now;
    this.#outstanding = null;
    this.#phase = 'controlling';
    return true;
  }

  // One key is delivered in order, and release-all waits for every key. An event that has to wait is not used up.
  inputWaits(effect: InputEffect, slot: number): boolean {
    return effect !== 'none' && [...this.#dispatches.values()].some(other =>
      other.effect !== 'none' && (effect === 'release' || other.effect === 'release' || other.slot === slot));
  }

  // Returns a dispatch number, or zero. The slot stands for a key or button the caller holds. It is not a key code.
  // Events on this screen are numbered from one without gaps. A refused one is used up. A gap needs a new screen.
  beginInput(now: number, frame: FrameRef, sequence: number, elapsed: number, effect: InputEffect, slot: number): number {
    if (!this.#advance(now) || !sameStamp(frame, this.stamp) || !this.#showing || sequence <= this.#inputSequence) return 0;
    if (sequence !== this.#inputSequence + 1) {
      this.#retire();
      return 0;
    }
    if (this.inputWaits(effect, slot)) return 0;
    this.#inputSequence = sequence;
    if (!this.control || !this.#acknowledged || !sameFrame(frame, this.#acknowledged) || elapsed < this.#inputElapsed
      || this.#dispatches.size >= MAX_DISPATCHES || this.#nextDispatch === LAST_ID) return 0;
    this.#inputElapsed = elapsed;
    this.#nextDispatch += 1;
    this.#dispatches.set(this.#nextDispatch, { effect, slot });
    return this.#nextDispatch;
  }

  // Windows took the event, refused it, or nobody can tell. A key is released only when its release was delivered.
  completeInput(now: number, scope: ConsoleScope, dispatch: number, delivery: Delivery): boolean {
    if (!this.#advance(now) || !this.#owns(scope)) return false;
    const done = this.#dispatches.get(dispatch);
    if (!done) return false;
    if (delivery === 'unknown') {
      this.#lost = true;
      return this.#finish('unsettled', this.#now);
    }
    this.#dispatches.delete(dispatch);
    if (delivery === 'delivered') {
      if (done.effect === 'down') this.#held.add(done.slot);
      if (done.effect === 'up') this.#held.delete(done.slot);
      if (done.effect === 'release') this.#held.clear();
    }
    return true;
  }

  // Proof that one kind of work on an earlier screen was given back, or that it was not.
  settle(now: number, scope: ConsoleScope, generation: number, kind: Owed, complete: boolean): boolean {
    const live = this.#advance(now);
    if (!this.#owns(scope) || this.#phase === 'ended' || !this.#owed.has(kind) || generation !== this.#owedGeneration) return false;
    // A picture that was on its way when the screen changed is paid for by the viewer's own receipt, see cleared. Only the end
    // of the attempt itself, when the lane is gone, can be settled here.
    if (complete && kind === 'viewer' && generation !== this.#generation) return false;
    if (!complete) {
      this.#lost = true;
      if (live) this.#finish('unsettled', this.#now);
      return false;
    }
    this.#owed.delete(kind);
    this.#conclude();
    return true;
  }

  // The viewer dropped the one picture that was on its way when this screen ended, and cleared its canvas. That pays the
  // viewer's part of the debt and nothing else. A picture that was acknowledged before is not owed, so then this says nothing.
  cleared(now: number, frame: FrameRef): boolean {
    this.#advance(now);
    if (this.#phase === 'ended' || !this.#owed.has('viewer') || !this.#owedFrame || !sameFrame(frame, this.#owedFrame)) return false;
    this.#owed.delete('viewer');
    this.#conclude();
    return true;
  }

  // The exit of this exact helper is verified, and it can never come back. That returns its own buffers only.
  helperExited(now: number, scope: ConsoleScope, helper: number): boolean {
    const live = this.#advance(now);
    const desktop = this.#servesDesktop;
    if (!this.#owns(scope) || this.#phase === 'ended' || !helper || this.#exited.has(helper)) return false;
    this.#exited.add(helper);
    if (this.#owed.size && helper === this.#owedHelper) {
      this.#owed.delete('helper');
      if (this.#owed.has('input')) {
        this.#lost = true;
        if (live) return this.#finish('unsettled', this.#now);
      }
      this.#conclude();
    }
    if (!live || !this.#seen || helper !== this.#seen.helper) return true;
    const input = this.#held.size > 0 || this.#dispatches.size > 0;
    if (input) this.#lost = true;
    if (input || desktop) this.#finish(input ? 'unsettled' : 'helper_lost', this.#now);
    else if (this.#retire()) this.#seen = null;
    if (this.#owedHelper === helper) this.#owed.delete('helper');
    return this.#phase === 'switching';
  }

  stop(now: number, scope: ConsoleScope, reason: 'stop' | 'revoked'): boolean {
    if (!this.#advance(now) || !this.#owns(scope)) return false;
    this.#finish(reason, this.#now);
    return true;
  }

  // A verified signed receipt for this attempt. It confirms only with everything given back inside the time limit.
  receipt(now: number, scope: ConsoleScope, valid: boolean): boolean {
    this.#advance(now);
    if (!this.#owns(scope) || this.#phase !== 'stopping' || !valid || this.#now - this.#stoppedAt >= CONFIRM_MS) return false;
    this.#receipt = true;
    this.#conclude();
    return true;
  }

  tick(now: number): void { this.#advance(now); }

  get #showing(): boolean { return this.#phase === 'await_frame' || this.#phase === 'await_ack' || this.#phase === 'controlling'; }

  #owns(scope: ConsoleScope): boolean { return sameFields(this.#scope, scope); }

  // A helper that exited, or that served the sign-in page before the first sign-in, never shows another screen.
  #eligible(helper: number): boolean { return !this.#exited.has(helper) && !(this.#logon && this.#prelogonHelpers.has(helper)); }

  // The desktop's own helper, not a sign-in helper that is waiting to be replaced.
  get #servesDesktop(): boolean {
    const seen = this.#seen;
    return seen !== null && this.#logon !== 0 && seen.session === this.#session && seen.logon === this.#logon
      && this.#eligible(seen.helper) && classifyScreen(seen) === 'ordinary';
  }

  #identity(seen: ConsoleObservation): ConsoleEnd {
    if (!seen.console) return 'remote_session';
    if (!seen.session) return 'none'; // Windows names no console session while it switches.
    const replacedBy = (session: number, logon: number): ConsoleEnd => {
      if (seen.session !== session) return 'session_replaced';
      if (!verified(seen) || seen.logon === logon) return 'none';
      return seen.logon ? 'identity_changed' : 'signed_out';
    };
    if (!this.#anchored) {
      if (verified(seen)) {
        this.#anchored = true;
        this.#session = seen.session;
        this.#logon = seen.logon;
      }
      return 'none';
    }
    if (this.#logon) return replacedBy(this.#session, this.#logon);

    // Nobody was signed in. The first person verified is the only one this attempt can follow, even before
    // a helper is ready. Windows may give them their own session.
    if (!this.#firstLogon) {
      if (!verified(seen) || !seen.logon) return 'none';
      this.#firstSession = seen.session;
      this.#firstLogon = seen.logon;
    } else {
      const end = replacedBy(this.#firstSession, this.#firstLogon);
      if (end !== 'none') return end;
    }
    if (!verified(seen) || seen.lock !== 'unlocked' || !seen.helper) return 'none';
    if (this.#exited.has(seen.helper) || this.#prelogonHelpers.has(seen.helper))
      return seen.session === this.#session ? 'none' : 'session_replaced';
    this.#session = this.#firstSession;
    this.#logon = this.#firstLogon;
    return 'none';
  }

  // Handles every limit that passed, earliest first, before any new fact counts.
  // Returns false once the attempt is stopping or ended.
  #advance(now: number): boolean {
    if (this.#phase === 'ended') return false;
    if (now < this.#now) {
      this.#lost = true;
      return this.#phase === 'stopping' ? false : this.#finish('clock', this.#now);
    }
    this.#now = now;
    if (this.#phase !== 'stopping') {
      const limits: readonly (readonly [boolean, number, ConsoleEnd])[] = [
        [this.#owed.size > 0, this.#owedBy, 'unsettled'],
        [true, Math.min(this.#grant, this.#scope.hardExpiry), 'expired'],
        [this.#outstanding !== null, this.#sentAt + CONSOLE_OUTSTANDING_MS, 'frame_timeout'],
        [this.#phase === 'controlling', this.#acknowledgedAt + CONSOLE_VISIBLE_MS, 'picture_stale'],
        [this.#phase === 'await_frame', this.#announcedAt + CONSOLE_FIRST_PICTURE_MS, 'first_frame'],
      ];
      let first = now + 1;
      let reason: ConsoleEnd = 'none';
      for (const [applies, at, why] of limits) if (applies && at < first) [first, reason] = [at, why];
      if (reason === 'none') return true;
      this.#finish(reason, first);
    }
    if (this.#owed.size && now >= this.#owedBy) this.#lost = true;
    if (now - this.#stoppedAt >= OBSERVE_MS) this.#phase = 'ended';
    return false;
  }

  // What this computer does by itself has a short time. What the viewer has to send may be on a line that is silent for seconds.
  get #owedBy(): number {
    const local = this.#owed.size > (this.#owed.has('viewer') ? 1 : 0);
    return this.#owedSince + (local ? CONSOLE_LOCAL_SETTLE_MS : CONSOLE_VIEWER_SETTLE_MS);
  }

  // An older debt keeps its own deadline. No screen opens until it is paid, so there is never a second one.
  #leave(at: number): void {
    if (!this.#owed.size) {
      if (this.#held.size || this.#dispatches.size) this.#owed.add('input');
      if (this.#capture || this.#outstanding) this.#owed.add('helper');
      if (this.#capture?.complete || this.#outstanding) this.#owed.add('peer');
      if (this.#outstanding) this.#owed.add('viewer');
      if (this.#owed.size) {
        this.#owedGeneration = this.#generation;
        this.#owedHelper = this.#seen?.helper ?? 0;
        this.#owedFrame = this.#outstanding;
        this.#owedSince = at;
      }
    }
    this.#capture = null;
    this.#outstanding = this.#acknowledged = null;
    this.#held.clear();
    this.#dispatches.clear();
    this.#inputSequence = this.#inputElapsed = 0;
  }

  #retire(): boolean {
    if (this.#generation === LAST_ID) return this.#finish('exhausted', this.#now);
    this.#leave(this.#now);
    this.#generation += 1;
    this.#phase = 'switching';
    return true;
  }

  #finish(reason: ConsoleEnd, at: number): false {
    this.#leave(at);
    this.#reason = reason;
    this.#phase = 'stopping';
    this.#stoppedAt = at;
    return false;
  }

  #conclude(): void {
    if (this.#phase !== 'stopping' || !this.#receipt || this.#owed.size || this.#lost
      || this.#now - this.#stoppedAt >= CONFIRM_MS) return;
    this.#confirmed = true;
    this.#phase = 'ended';
  }
}

// `paused`: the pictures are new, and still nothing may be typed, because the host does not hear from this viewer, or says so.
export type LineLook = 'live' | 'paused' | 'slow' | 'covered';

// What the viewer makes of a line that falls silent, for one screen from its announcement on. Input is only for a `live` one. The
// caller clears what is held when it is not live any more, and sends nothing of it later.
export class ViewerLine {
  #fresh: number; // The last picture that showed the screen as it was then, or the announcement.
  #last: number; // The last picture at all. One that waited somewhere on its way shows how the screen was before.
  #late = false;
  #answered: number | null = null; // When the receipt for the last picture was sent.
  #renewed: number | null; // This viewer's own last renewal. Nothing when nobody tells.
  #heldAt: number | null = null; // Since then there was none for too long, and the host may have stopped listening.
  #refused = false; // The host has said that it does not listen.
  #typedOn = false; // Somebody could type on this screen.

  constructor(now: number, renewed: number | null = null) {
    this.#fresh = this.#last = now;
    this.#renewed = renewed;
  }

  // Also after a silence that nobody has looked at meanwhile.
  renewed(at: number): void {
    this.#check(at);
    this.#renewed = at;
  }

  paused(paused: boolean): void { this.#refused = paused; }

  // Presentation only. look() remains the input gate at 1,500 ms.
  ordinaryWarningAt(pausedAt: number): number {
    return (this.#late ? Math.min(pausedAt, this.#fresh) : pausedAt) + 5_000;
  }

  // FC03 Resume has already proved the causal pair under the active pause.
  resumed(): void {
    this.#refused = this.#late = false;
    this.#fresh = this.#last;
    this.#heldAt = null;
  }

  look(now: number): LineLook {
    this.#check(now);
    if (this.#late) return now - this.#fresh < CONSOLE_COVERED_MS ? 'slow' : 'covered';
    return this.#heldAt !== null || this.#refused ? 'paused' : 'live';
  }

  // A picture was painted at `at`, and its receipt was sent at `answered`. After a silence the first one is late. The host begins the
  // next one only when it has that receipt, so if this one is here soon enough, it is new. After a silence of the renewals it goes the
  // same way, as soon as they are back.
  painted(at: number, answered: number): void {
    this.#check(at);
    const before = this.#answered !== null && at - this.#answered < CONSOLE_RECOVERY_MS ? this.#answered : null;
    if (!this.#late || before !== null) {
      this.#fresh = at;
      this.#late = false;
    }
    if (before !== null && this.#heldAt !== null && before >= this.#heldAt) this.#heldAt = null; // Without a renewal it is held again at the next look.
    this.#answered = answered;
    this.#last = at;
    if (this.look(at) === 'live') this.#typedOn = true;
  }

  // A screen that cannot go on by itself needs a new beginning now: nothing at all came for too long, or the host has not heard from
  // this viewer while somebody could type.
  silent(now: number): boolean {
    return this.look(now) !== 'live' && (now - this.#last >= CONSOLE_SLOW_MS || (this.#typedOn && this.#heldAt !== null));
  }

  // When one of the answers above changes by itself. Nothing when none of them will.
  next(now: number): number | null {
    const times = [this.#fresh + CONSOLE_SLOW_MS, this.#fresh + CONSOLE_COVERED_MS, this.#last + CONSOLE_SLOW_MS, (this.#renewed ?? -Infinity) + CONSOLE_SLOW_MS]
      .filter((time) => time > now);
    return times.length ? Math.min(...times) : null;
  }

  #check(now: number): void {
    if (now - this.#fresh >= CONSOLE_SLOW_MS) this.#late = true;
    if (this.#heldAt === null && this.#renewed !== null && now - this.#renewed >= CONSOLE_SLOW_MS) this.#heldAt = this.#renewed + CONSOLE_SLOW_MS;
  }
}

// The viewer's side of one screen. It acknowledges a picture only after painting that exact picture while
// its screen is still current, so a slow decode can never vouch for a screen that has gone.
export class ViewerScreen {
  #generation = 0;
  #mapping = 0;
  #lastFrame = 0;
  #pending: FrameRef | null = null;
  #received: FrameRef | null = null; // The last picture of this screen, painted or not.
  #asked = false; // For a new beginning of this screen.
  #closed = false;

  // FC03 retires a route even if the next screen has the same stamp.
  retire(): void {
    this.#generation = this.#mapping = 0;
    this.#pending = this.#received = null;
    this.#asked = false;
  }

  cancelDecode(): void { this.#pending = null; }

  // Returns what the page must do: clear the canvas, or decode this picture. After a switch, send `cleared` once the old picture
  // is really gone. The host knows whether it was still owed. An acknowledgment may have crossed the switch on the way.
  receive(message: ConsoleMessage): { readonly clear: boolean; readonly decode: FrameRef | null; readonly cleared?: ConsoleMessage } {
    const nothing = { clear: false, decode: null };
    if (this.#closed) return nothing;
    if (message.op === 'switch') {
      if (message.generation <= this.#generation) return nothing;
      this.#generation = message.generation;
      this.#mapping = 0;
      this.#pending = null;
      this.#asked = false;
      const last = this.#received;
      this.#received = null;
      return { clear: true, decode: null, ...(last ? { cleared: { op: 'cleared', generation: last.generation, mapping: last.mapping, frame: last.id } as const } : {}) };
    }
    if (message.op === 'screen') {
      if (message.generation !== this.#generation || this.#mapping) return nothing;
      this.#mapping = message.mapping;
      return { clear: true, decode: null };
    }
    if ((message.op !== 'frame' && message.op !== 'tiles') || this.#pending || !this.#mapping || !sameStamp(message, { generation: this.#generation, mapping: this.#mapping }))
      return nothing;
    // Picture numbers only go up for the whole connection, so one that was already shown never returns.
    const sequence = decodeFrameAckPayload(message.frame)?.frameSeq ?? 0;
    if (sequence <= this.#lastFrame) return nothing;
    this.#lastFrame = sequence;
    this.#received = copyFrame(message.generation, message.mapping, message.frame);
    if (this.#asked) return nothing; // It was on its way already. Only `cleared` will name it.
    this.#pending = copyFrame(message.generation, message.mapping, message.frame);
    return { clear: false, decode: copyFrame(message.generation, message.mapping, message.frame) };
  }

  shows(stamp: ScreenStamp): boolean { return this.#mapping !== 0 && sameStamp(stamp, { generation: this.#generation, mapping: this.#mapping }); }

  // Call right before painting. A picture from an earlier screen must not reach the canvas.
  mayPaint(frame: FrameRef): boolean { return this.#pending !== null && sameFrame(frame, this.#pending); }

  painted(frame: FrameRef, succeeded: boolean): ConsoleMessage | null {
    const shown = this.#pending;
    if (!shown || !this.mayPaint(frame)) return null;
    this.#pending = null;
    return succeeded ? { op: 'ack', generation: shown.generation, mapping: shown.mapping, frame: shown.id } : null;
  }

  // Asks the host to begin this screen again with a whole picture, once, and names the last picture that came. Nothing that comes on
  // this screen afterwards is painted. Before the first picture there is nothing to name.
  again(): ConsoleMessage | null {
    if (this.#closed || this.#asked || !this.#received) return null;
    this.#asked = true;
    this.#pending = null;
    const { generation, mapping, id } = this.#received;
    return { op: 'resync', generation, mapping, frame: new Uint8Array(id) };
  }

  // Stop, revocation, expiry or a lost connection. Clear the canvas too.
  close(): void {
    this.#closed = true;
    this.#pending = null;
  }
}
