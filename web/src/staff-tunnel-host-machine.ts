import { nativeCommand, type RemoteInput } from './input';
import type { PreparedTunnel, TunnelBootstrap, TunnelEndStatus, TunnelSession } from './tunnel-client';
import { MAX_UNACKED_HOST_FRAMES, type HostEvidenceKind } from './tunnel-client';
import { encodeUtf8, isSafePositiveInt, toBase64Url } from './tunnel-records';
import {
  DRAIN_TIMEOUT_MS,
  MAX_GRANT_MS,
  MAX_HOST_JPEG_BYTES,
  parseHostCommandWithPolicy,
  parseIdle,
  parsePixels,
  validNonce,
  validPublicKeys,
  type HostCommandPolicy,
  type Idle,
} from './staff-tunnel-host-core-protocol';

const FRAME_INTERVAL_MS = 100;

type Phase = 'idle' | 'preparing' | 'prepared' | 'running' | 'stopping';

export interface HostTime {
  readonly mono: number;
  readonly wall: number;
}

interface Grant {
  readonly sequence: number;
  readonly until: HostTime;
}

interface FrameRequest {
  readonly id: number;
  readonly grant: Grant;
  awaitingPixels: boolean;
}

const MAX_PROOF_ENVELOPE_BYTES = 2_048;

interface ReleasedFrame {
  readonly run: string;
  readonly frame: FrameRequest;
  readonly until: HostTime;
}

interface Drain {
  readonly promise: Promise<boolean>;
  readonly resolve: (ok: boolean) => void;
  readonly nonce: string;
  readonly until: HostTime;
  acknowledged: boolean;
  revokeSettled: boolean;
  result?: boolean;
  timer?: number;
}

export interface StaffTunnelHostDependencies {
  readonly productionProof?: true;
  readonly policy: HostCommandPolicy;
  readonly trusted: () => boolean;
  readonly post: (message: string) => void;
  readonly release: (buffer: ArrayBuffer) => void;
  readonly prepare: () => Promise<PreparedTunnel>;
  readonly encode: (
    pixels: Uint8ClampedArray<ArrayBuffer>,
    width: number,
    height: number,
    current: () => boolean,
    budgetBytes?: number,
  ) => Promise<Uint8Array | null>;
  readonly clock: () => HostTime;
  readonly setTimer: (callback: () => void, delayMs: number) => number;
  readonly clearTimer: (timer: number) => void;
  readonly createNonce: () => string;
}

function before(now: HostTime, until: HostTime): boolean {
  return now.mono < until.mono && now.wall < until.wall;
}

export class StaffTunnelHost {
  private phase: Phase = 'idle';
  private run: string | null = null;
  private anchor: HostTime | null = null;
  private hardUntil: HostTime | null = null;
  private lastTime: HostTime | null = null;
  private prepared: PreparedTunnel | null = null;
  private session: TunnelSession | null = null;
  private grant: Grant | null = null;
  private frame: FrameRequest | null = null;
  private drain: Drain | null = null;
  private frameTimer?: number;
  private frameDue = 0;
  private lastPulse = 0;
  private peakFrameDelay = 0;
  private nextFrame = 1;
  private preparing = false;
  private starting = false;
  private encoding = false;
  private ended = false;
  private clockFailed = false;
  private unsafeCleanup = false;
  private encodingFrame: ReleasedFrame | null = null;
  private readonly awaitingPaint = new Map<number, ReleasedFrame>();
  private productionPainted = false;

  constructor(private readonly dependencies: StaffTunnelHostDependencies) {}

  announce(): void {
    if (this.dependencies.productionProof) {
      if (this.dependencies.policy.validPins()) this.post('H2 READY PROOF1');
      return;
    }
    if (this.dependencies.policy.validPins()) this.post('H2 READY');
  }

  receive(value: unknown): void {
    if (!this.dependencies.trusted()) {
      if (this.phase !== 'idle') this.fail();
      return;
    }
    const now = this.time();
    if (!now) return;
    if (this.dependencies.productionProof && typeof value === 'string' && value.startsWith('H2 PULSE ')) {
      this.servicePulse(value, now);
      return;
    }
    const command = parseHostCommandWithPolicy(value, this.dependencies.policy, now.wall);
    if (!command) {
      if (this.dependencies.productionProof === true) {
        const idle = parseIdle(value);
        if (idle) this.acceptIdle(idle, now);
      }
      return;
    }
    if (command.kind === 'prepare') {
      if (this.phase === 'idle') void this.prepare(command.run, now);
      return;
    }
    if (command.run !== this.run) return;

    switch (command.kind) {
      case 'begin':
        if (this.phase === 'prepared') this.begin(command.bootstrap, now);
        break;
      case 'stop':
        void this.cleanup(true);
        break;
      case 'drained': {
        const drain = this.drain;
        if (drain && drain.result === undefined) {
          if (drain.nonce !== command.nonce || !before(now, drain.until)) {
            this.resolveDrain(false);
          } else {
            drain.acknowledged = true;
            this.finishDrain();
          }
        }
        break;
      }
    }
  }

  receivePixels(value: unknown, getBuffer: () => ArrayBuffer, fromBridge: boolean): void {
    if (!fromBridge) return;
    const trusted = this.dependencies.trusted();
    if (!trusted && this.phase !== 'idle') this.unsafeCleanup = true;
    const pixels = trusted ? parsePixels(value) : null;
    const frame = this.frame;
    const matching = !!(pixels && frame?.awaitingPixels && pixels.run === this.run &&
      pixels.grant === frame.grant.sequence && pixels.frame === frame.id);
    let buffer: ArrayBuffer | undefined;
    let copy: Uint8ClampedArray<ArrayBuffer> | null = null;
    let until: HostTime | null = null;
    let released = false;
    try {
      buffer = getBuffer();
      const now = matching ? this.time() : null;
      if (pixels && frame && now && pixels.notAfterUnixMs > now.wall &&
          buffer.byteLength === pixels.width * pixels.height * 4 && this.canEncode(frame, now)) {
        until = {
          mono: Math.min(frame.grant.until.mono, now.mono + (pixels.notAfterUnixMs - now.wall)),
          wall: Math.min(frame.grant.until.wall, pixels.notAfterUnixMs),
        };
        copy = new Uint8ClampedArray(buffer.byteLength);
        copy.set(new Uint8ClampedArray(buffer));
      }
    } catch {
      this.unsafeCleanup = true;
    } finally {
      if (buffer) {
        try {
          this.dependencies.release(buffer);
          released = true;
        } catch {
          this.unsafeCleanup = true;
        }
      }
    }
    if (matching && frame) {
      frame.awaitingPixels = false;
      if (!released || !this.post(`H2 RELEASED ${this.run} ${frame.id}`)) this.unsafeCleanup = true;
    }
    if (this.unsafeCleanup) this.fail();
    if (matching && pixels && frame && copy && until && !this.unsafeCleanup) {
      void this.encode(copy, pixels.width, pixels.height, frame, until);
    } else {
      copy?.fill(0);
      if (matching && this.frame === frame) this.frame = null;
      this.scheduleFrame();
    }
  }

  private time(): HostTime | null {
    if (this.clockFailed) return null;
    let time: HostTime | null = null;
    try {
      time = this.dependencies.clock();
    } catch {
      // A failed clock read invalidates the run just like a rollback.
    }
    if (!time || !Number.isFinite(time.mono) || time.mono < 0 || !Number.isSafeInteger(time.wall) || time.wall <= 0 ||
        (this.lastTime && (time.mono < this.lastTime.mono || time.wall < this.lastTime.wall))) {
      this.clockFailed = true;
      this.unsafeCleanup = true;
      if (this.phase === 'stopping') this.resolveDrain(false);
      else this.fail();
      return null;
    }
    this.lastTime = time;
    return time;
  }

  private post(message: string): boolean {
    if (!this.dependencies.trusted()) return false;
    try {
      this.dependencies.post(message);
      return true;
    } catch {
      return false;
    }
  }

  private async prepare(run: string, now: HostTime): Promise<void> {
    this.run = run;
    this.anchor = now;
    this.phase = 'preparing';
    this.preparing = true;
    try {
      const prepared = await this.dependencies.prepare();
      if (this.phase !== 'preparing') {
        prepared.dispose();
        return;
      }
      if (!this.dependencies.trusted()) {
        prepared.dispose();
        this.fail();
        return;
      }
      this.prepared = prepared;
      this.phase = 'prepared';
      if (!validPublicKeys(prepared.kx, prepared.sign) || !this.post(`H2 PREPARED ${run} ${prepared.kx} ${prepared.sign}`)) {
        this.fail();
      }
    } catch {
      this.fail();
    } finally {
      this.preparing = false;
      this.finishDrain();
    }
  }

  private begin(bootstrap: TunnelBootstrap, now: HostTime): void {
    const prepared = this.prepared;
    if (!prepared) return;
    this.prepared = null;
    if (!this.dependencies.trusted()) {
      try {
        prepared.dispose();
      } catch {
        this.unsafeCleanup = true;
      }
      this.fail();
      return;
    }
    this.phase = 'running';
    this.starting = true;
    this.hardUntil = { mono: now.mono + (bootstrap.hardExpiryMs - now.wall), wall: bootstrap.hardExpiryMs };
    try {
      const session = prepared.start(bootstrap, {
        onGrant: (sequence, ttlMs) => this.acceptGrant(sequence, ttlMs),
        onInput: (input) => this.acceptInput(input),
        onCleanup: () => this.cleanup(false),
        onEnd: (end) => this.reportEnd(end),
        hostProof: this.dependencies.productionProof ? {
          onEvidence: (kind, rawText) => this.publishEvidence(kind, rawText),
          onFrameSent: (frameSeq) => this.recordSentFrame(frameSeq),
          onFrameAcknowledged: (frameSeq) => this.acknowledgeFrame(frameSeq),
        } : undefined,
      });
      if (this.phase === 'running') {
        this.session = session;
        this.scheduleFrame();
      } else if (session.state === 'joining' || session.state === 'active') {
        session.stop();
      }
    } catch {
      try {
        prepared.dispose();
      } catch {
        this.unsafeCleanup = true;
      }
      this.fail();
    } finally {
      this.starting = false;
      this.finishDrain();
    }
  }

  private acceptGrant(sequence: number, remainingMs: number): void {
    if (this.phase !== 'running') return;
    if (!this.dependencies.trusted()) {
      this.fail();
      return;
    }
    const now = this.time();
    if (!now) return;
    const ttl = Math.floor(remainingMs);
    if (!this.anchor || !this.hardUntil || !before(now, this.hardUntil) ||
        !Number.isSafeInteger(sequence) || sequence !== (this.grant?.sequence ?? 0) + 1 ||
        !Number.isFinite(remainingMs) || remainingMs > MAX_GRANT_MS || ttl < 1 ||
        (this.grant && !before(now, this.grant.until))) {
      this.fail();
      return;
    }
    const elapsed = Math.floor(now.mono - this.anchor.mono);
    const wireWall = now.wall + ttl;
    if (!Number.isSafeInteger(elapsed) || !Number.isSafeInteger(wireWall)) {
      this.fail();
      return;
    }
    this.grant = {
      sequence,
      until: {
        mono: Math.min(this.hardUntil.mono, this.anchor.mono + elapsed + ttl),
        wall: Math.min(this.hardUntil.wall, wireWall),
      },
    };
    if (!this.post(`H2 GRANT ${this.run} ${sequence} ${elapsed} ${wireWall} ${ttl}`)) {
      this.fail();
      return;
    }
    this.scheduleFrame();
  }

  private liveGrant(now: HostTime): Grant | null {
    if (this.phase !== 'running' || !this.dependencies.trusted() || !this.grant || !before(now, this.grant.until)) return null;
    return this.grant;
  }

  private acceptInput(input: RemoteInput): void {
    if (this.phase !== 'running') return;
    if (!this.dependencies.trusted()) {
      this.fail();
      return;
    }
    const now = this.time();
    const grant = now && this.liveGrant(now);
    const snapshot = this.session?.getSnapshot();
    if (!grant || snapshot?.state !== 'active' || !snapshot.firstFrameReady) return;
    if (this.dependencies.productionProof && !this.productionPainted) return;
    if (!this.post(`H2 INPUT ${this.run} ${grant.sequence} ${nativeCommand(input)}`)) this.fail();
  }

  // A pulse carries only a per-run ordinal, never a grant. WebView2 may
  // service its bridge even while it coalesces or delays window timers.
  private servicePulse(wire: string, now: HostTime): void {
    if (this.phase !== 'running' || !this.run || !this.session || !this.liveGrant(now) ||
        !this.dependencies.policy.validPins() || wire.length > 48) return;
    const match = /^H2 PULSE ([a-f0-9]{32}) ([1-9][0-9]{0,5})$/.exec(wire);
    if (!match || match[0] !== wire || match[1] !== this.run) return;
    const ordinal = Number(match[2]);
    if (ordinal <= this.lastPulse) return;
    this.lastPulse = ordinal;
    const status = this.session.serviceHostTimers?.();
    if (!status || this.phase !== 'running') return;
    if (this.frameTimer !== undefined && now.mono >= this.frameDue) {
      this.dependencies.clearTimer(this.frameTimer);
      this.fireFrameTimer(now);
    }
    if (this.phase !== 'running' || !this.dependencies.trusted() || ordinal % 2 !== 0) return;
    const frameState = this.encoding ? 2 : this.frame?.awaitingPixels ? 1 : status.frameKiB > 0 ? 3 : 0;
    const metrics = [
      status.localAge, status.peerAge, status.sentAge, status.ackAge, status.queuedKiB, status.frameKiB,
      status.lateMs, this.peakFrameDelay, status.pending, frameState,
      typeof document !== 'undefined' && document.hidden ? 1 : 0,
    ].map(v => Number.isFinite(v) ? Math.min(9_999, Math.max(0, Math.floor(v))) : 9_999);
    // A measurement cannot grant access, prove cleanup or change the outcome.
    this.post(`H2 SAMPLE ${this.run} ${ordinal} ${metrics.join(' ')}`);
  }

  private fireFrameTimer(now: HostTime): void {
    this.peakFrameDelay = Math.max(this.peakFrameDelay, now.mono - this.frameDue);
    this.frameTimer = undefined;
    this.requestFrame();
  }

  private scheduleFrame(): void {
    const now = this.time();
    if (this.frame || this.frameTimer !== undefined || !this.session || !now || !this.liveGrant(now)) return;
    this.frameDue = now.mono + FRAME_INTERVAL_MS;
    const id = this.dependencies.setTimer(() => {
      if (this.frameTimer !== id) return;
      const fired = this.time();
      if (fired) this.fireFrameTimer(fired);
    }, FRAME_INTERVAL_MS);
    this.frameTimer = id;
  }

  private requestFrame(): void {
    if (this.phase === 'running' && !this.dependencies.trusted()) {
      this.fail();
      return;
    }
    const now = this.time();
    const grant = now && this.liveGrant(now);
    if (!grant || this.frame || !this.session) return;
    if (!this.session.getSnapshot().canSendFrame) {
      this.scheduleFrame();
      return;
    }
    if (!Number.isSafeInteger(this.nextFrame)) {
      this.fail();
      return;
    }
    const id = this.nextFrame++;
    this.frame = { id, grant, awaitingPixels: true };
    if (!this.post(`H2 FRAME ${this.run} ${grant.sequence} ${id}`)) this.fail();
  }

  private acceptIdle(idle: Idle, now: HostTime): void {
    if (
      this.dependencies.productionProof !== true ||
      !this.dependencies.policy.validPins() ||
      this.phase !== 'running' ||
      !this.session ||
      !this.hardUntil ||
      this.unsafeCleanup ||
      this.ended ||
      this.drain !== null ||
      this.encoding
    ) {
      return;
    }
    const frame = this.frame;
    if (
      !frame ||
      !frame.awaitingPixels ||
      idle.run !== this.run ||
      idle.grant !== frame.grant.sequence ||
      idle.frame !== frame.id ||
      !before(now, this.hardUntil) ||
      !this.liveGrant(now) ||
      !before(now, frame.grant.until)
    ) {
      return;
    }
    frame.awaitingPixels = false;
    this.frame = null;
    this.scheduleFrame();
  }

  private canEncode(frame: FrameRequest, now: HostTime): boolean {
    return this.frame === frame && !!this.liveGrant(now) && before(now, frame.grant.until) &&
      this.session?.getSnapshot().canSendFrame === true;
  }

  private async encode(
    pixels: Uint8ClampedArray<ArrayBuffer>,
    width: number,
    height: number,
    frame: FrameRequest,
    until: HostTime,
  ): Promise<void> {
    const current = (): boolean => {
      if (!this.dependencies.trusted()) {
        if (this.phase !== 'idle') this.fail();
        return false;
      }
      const now = this.time();
      return !!now && before(now, until) && this.canEncode(frame, now);
    };
    this.encoding = true;
    if (this.dependencies.productionProof && this.run) this.encodingFrame = { run: this.run, frame, until };
    let jpeg: Uint8Array | null = null;
    try {
      if (!current()) return;
      const budget = this.session?.getSnapshot().frameBudgetBytes ?? MAX_HOST_JPEG_BYTES;
      jpeg = await this.dependencies.encode(pixels, width, height, current, budget);
      if (jpeg && jpeg.byteLength > 0 && jpeg.byteLength <= Math.min(budget, MAX_HOST_JPEG_BYTES) && current()) {
        this.session?.sendFrame(jpeg);
      }
    } catch {
      this.fail();
    } finally {
      jpeg?.fill(0);
      pixels.fill(0);
      this.encodingFrame = null;
      this.encoding = false;
      if (this.frame === frame) this.frame = null;
      this.finishDrain();
      this.scheduleFrame();
    }
  }

  private publishEvidence(kind: HostEvidenceKind, rawText: string): boolean {
    const phase = kind === 'MANIFEST' ? 'running' : 'stopping';
    if (this.phase === phase && validNonce(this.run) && rawText.length <= MAX_PROOF_ENVELOPE_BYTES) {
      const bytes = encodeUtf8(rawText);
      try {
        if (bytes.byteLength > 0 && bytes.byteLength <= MAX_PROOF_ENVELOPE_BYTES &&
            this.post(`H2 EVIDENCE ${this.run} ${kind} ${toBase64Url(bytes)}`)) return true;
      } catch {
        // Proof delivery errors leave cleanup uncertain.
      } finally {
        bytes.fill(0);
      }
    }
    this.fail();
    return false;
  }

  private recordSentFrame(frameSeq: number): boolean {
    if (this.productionPainted) return true;
    const released = this.encodingFrame;
    if (released && this.phase === 'running' && released.run === this.run && released.frame === this.frame &&
        isSafePositiveInt(frameSeq) && !this.awaitingPaint.has(frameSeq) && this.awaitingPaint.size < MAX_UNACKED_HOST_FRAMES) {
      this.awaitingPaint.set(frameSeq, released);
      return true;
    }
    this.fail();
    return false;
  }

  private acknowledgeFrame(frameSeq: number): boolean {
    if (this.productionPainted) return true;
    const released = this.awaitingPaint.get(frameSeq);
    if (!released || this.phase !== 'running' || released.run !== this.run) {
      this.fail();
      return false;
    }
    for (const sequence of this.awaitingPaint.keys()) {
      if (sequence <= frameSeq) this.awaitingPaint.delete(sequence);
    }
    if (!this.dependencies.trusted()) {
      this.fail();
      return false;
    }
    const now = this.time();
    if (!now) return false;
    if (!this.liveGrant(now) || !before(now, released.until)) return true;
    const { frame, run } = released;
    if (!this.post(`H2 PAINTED ${run} ${frame.grant.sequence} ${frame.id} ${frameSeq}`)) {
      this.fail();
      return false;
    }
    this.productionPainted = this.phase === 'running';
    this.awaitingPaint.clear();
    return true;
  }

  private cleanup(stopSession: boolean): Promise<boolean> {
    if (this.drain) return this.drain.promise;
    if (!this.run) return Promise.resolve(false);
    this.phase = 'stopping';
    this.grant = null;
    this.encodingFrame = null;
    this.awaitingPaint.clear();
    this.productionPainted = false;
    if (this.frameTimer !== undefined) this.dependencies.clearTimer(this.frameTimer);
    this.frameTimer = undefined;

    let resolve!: (ok: boolean) => void;
    let nonce = '';
    const promise = new Promise<boolean>((settle) => { resolve = settle; });
    const now = this.time();
    try {
      nonce = this.dependencies.createNonce();
    } catch {
      this.unsafeCleanup = true;
    }
    const until = now ? { mono: now.mono + DRAIN_TIMEOUT_MS, wall: now.wall + DRAIN_TIMEOUT_MS } : { mono: 0, wall: 0 };
    const drain: Drain = { promise, resolve, nonce, until, acknowledged: false, revokeSettled: false };
    this.drain = drain;

    const prepared = this.prepared;
    this.prepared = null;
    try {
      prepared?.dispose();
    } catch {
      this.unsafeCleanup = true;
    }

    drain.timer = this.dependencies.setTimer(() => this.resolveDrain(false), DRAIN_TIMEOUT_MS);
    if (!validNonce(nonce) || !this.post(`H2 DRAIN ${this.run} ${nonce}`)) this.unsafeCleanup = true;
    try {
      if (stopSession) this.session?.stop();
    } catch {
      this.unsafeCleanup = true;
    } finally {
      drain.revokeSettled = true;
    }
    this.finishDrain();
    return promise;
  }

  private finishDrain(): void {
    const drain = this.drain;
    if (!drain || drain.result !== undefined) return;
    const now = this.time();
    const trusted = this.dependencies.trusted();
    if (!trusted) this.unsafeCleanup = true;
    if (this.unsafeCleanup || !now || !before(now, drain.until)) {
      this.resolveDrain(false);
    } else if (drain.acknowledged && drain.revokeSettled && !this.preparing && !this.starting && !this.encoding) {
      this.resolveDrain(true);
    }
  }

  private resolveDrain(ok: boolean): void {
    const drain = this.drain;
    if (!drain || drain.result !== undefined) return;
    drain.result = ok;
    if (drain.timer !== undefined) this.dependencies.clearTimer(drain.timer);
    if (ok) this.frame = null;
    drain.resolve(ok);
  }

  private reportEnd(end: TunnelEndStatus): void {
    if (this.ended) return;
    this.ended = true;
    void this.cleanup(false);
    this.session = null;
    const trusted = this.dependencies.trusted();
    if (!trusted) this.unsafeCleanup = true;
    const confirmed = trusted && end.signedEnded && end.confirmed && this.drain?.result === true && this.time() !== null && !this.unsafeCleanup;
    this.post(`H2 ENDED ${this.run} ${Number(confirmed)}`);
  }

  private fail(): void {
    this.unsafeCleanup = true;
    void this.cleanup(true);
    this.resolveDrain(false);
  }
}
