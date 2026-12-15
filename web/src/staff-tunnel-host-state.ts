import { nativeCommand, type RemoteInput } from './input';
import type { PreparedTunnel, TunnelBootstrap, TunnelEndStatus, TunnelSession } from './tunnel-client';
import {
  DRAIN_TIMEOUT_MS,
  MAX_GRANT_MS,
  MAX_HOST_JPEG_BYTES,
  parseHostCommand,
  parsePixels,
  validNonce,
  validPublicKeys,
  validSocketTarget,
} from './staff-tunnel-host-protocol';

const FRAME_INTERVAL_MS = 100;

type Phase = 'idle' | 'preparing' | 'prepared' | 'running' | 'stopping';

interface Time {
  readonly mono: number;
  readonly wall: number;
}

interface Grant {
  readonly sequence: number;
  readonly until: Time;
}

interface FrameRequest {
  readonly id: number;
  readonly grant: Grant;
  awaitingPixels: boolean;
}

interface Drain {
  readonly promise: Promise<boolean>;
  readonly resolve: (ok: boolean) => void;
  readonly nonce: string;
  readonly until: Time;
  acknowledged: boolean;
  revokeSettled: boolean;
  result?: boolean;
  timer?: number;
}

export interface HostDependencies {
  readonly socketPin: string;
  readonly trusted: () => boolean;
  readonly post: (message: string) => void;
  readonly release: (buffer: ArrayBuffer) => void;
  readonly prepare: () => Promise<PreparedTunnel>;
  readonly encode: (pixels: Uint8ClampedArray<ArrayBuffer>, width: number, height: number, current: () => boolean) => Promise<Uint8Array | null>;
  readonly clock: () => Time;
  readonly setTimer: (callback: () => void, delayMs: number) => number;
  readonly clearTimer: (timer: number) => void;
  readonly createNonce: () => string;
}

function before(now: Time, until: Time): boolean {
  return now.mono < until.mono && now.wall < until.wall;
}

export class SyntheticStaffTunnelHost {
  private phase: Phase = 'idle';
  private run: string | null = null;
  private anchor: Time | null = null;
  private hardUntil: Time | null = null;
  private lastTime: Time | null = null;
  private prepared: PreparedTunnel | null = null;
  private session: TunnelSession | null = null;
  private grant: Grant | null = null;
  private frame: FrameRequest | null = null;
  private drain: Drain | null = null;
  private frameTimer?: number;
  private nextFrame = 1;
  private preparing = false;
  private starting = false;
  private encoding = false;
  private ended = false;
  private clockFailed = false;
  private unsafeCleanup = false;

  constructor(private readonly dependencies: HostDependencies) {}

  announce(): void {
    if (validSocketTarget(this.dependencies.socketPin)) this.post('H2 READY');
  }

  receive(value: unknown): void {
    if (!this.dependencies.trusted()) return;
    const now = this.time();
    if (!now) return;
    const command = parseHostCommand(value, this.dependencies.socketPin, now.wall);
    if (!command) return;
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
    const pixels = fromBridge && this.dependencies.trusted() ? parsePixels(value) : null;
    const frame = this.frame;
    const matching = !!(pixels && frame?.awaitingPixels && pixels.run === this.run &&
      pixels.grant === frame.grant.sequence && pixels.frame === frame.id);
    let buffer: ArrayBuffer | undefined;
    let copy: Uint8ClampedArray<ArrayBuffer> | null = null;
    let until: Time | null = null;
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

  private time(): Time | null {
    if (this.clockFailed) return null;
    let time: Time | null = null;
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

  private async prepare(run: string, now: Time): Promise<void> {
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

  private begin(bootstrap: TunnelBootstrap, now: Time): void {
    const prepared = this.prepared;
    if (!prepared) return;
    this.prepared = null;
    this.phase = 'running';
    this.starting = true;
    this.hardUntil = { mono: now.mono + (bootstrap.hardExpiryMs - now.wall), wall: bootstrap.hardExpiryMs };
    try {
      const session = prepared.start(bootstrap, {
        onGrant: (sequence, ttlMs) => this.acceptGrant(sequence, ttlMs),
        onInput: (input) => this.acceptInput(input),
        onCleanup: () => this.cleanup(false),
        onEnd: (end) => this.reportEnd(end),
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

  private liveGrant(now: Time): Grant | null {
    if (this.phase !== 'running' || !this.dependencies.trusted() || !this.grant || !before(now, this.grant.until)) return null;
    return this.grant;
  }

  private acceptInput(input: RemoteInput): void {
    const now = this.time();
    const grant = now && this.liveGrant(now);
    const snapshot = this.session?.getSnapshot();
    if (!grant || snapshot?.state !== 'active' || !snapshot.firstFrameReady) return;
    if (!this.post(`H2 INPUT ${this.run} ${grant.sequence} ${nativeCommand(input)}`)) this.fail();
  }

  private scheduleFrame(): void {
    const now = this.time();
    if (this.frame || this.frameTimer !== undefined || !this.session || !now || !this.liveGrant(now)) return;
    this.frameTimer = this.dependencies.setTimer(() => {
      this.frameTimer = undefined;
      this.requestFrame();
    }, FRAME_INTERVAL_MS);
  }

  private requestFrame(): void {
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

  private canEncode(frame: FrameRequest, now: Time): boolean {
    return this.frame === frame && !!this.liveGrant(now) && before(now, frame.grant.until) &&
      this.session?.getSnapshot().canSendFrame === true;
  }

  private async encode(pixels: Uint8ClampedArray<ArrayBuffer>, width: number, height: number, frame: FrameRequest, until: Time): Promise<void> {
    const current = (): boolean => {
      const now = this.time();
      return !!now && before(now, until) && this.canEncode(frame, now);
    };
    this.encoding = true;
    let jpeg: Uint8Array | null = null;
    try {
      if (!current()) return;
      jpeg = await this.dependencies.encode(pixels, width, height, current);
      if (jpeg && jpeg.byteLength > 0 && jpeg.byteLength <= MAX_HOST_JPEG_BYTES && current()) this.session?.sendFrame(jpeg);
    } catch {
      this.fail();
    } finally {
      jpeg?.fill(0);
      pixels.fill(0);
      this.encoding = false;
      if (this.frame === frame) this.frame = null;
      this.finishDrain();
      this.scheduleFrame();
    }
  }

  private cleanup(stopSession: boolean): Promise<boolean> {
    if (this.drain) return this.drain.promise;
    if (!this.run) return Promise.resolve(false);
    this.phase = 'stopping';
    this.grant = null;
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
    const confirmed = end.signedEnded && end.confirmed && this.drain?.result === true && this.time() !== null && !this.unsafeCleanup;
    this.post(`H2 ENDED ${this.run} ${Number(confirmed)}`);
  }

  private fail(): void {
    this.unsafeCleanup = true;
    void this.cleanup(true);
    this.resolveDrain(false);
  }
}
