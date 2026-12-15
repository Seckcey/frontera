import { expect, test } from '@playwright/test';
import { readFile } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import type { PreparedTunnel, TunnelBootstrap, TunnelCallbacks, TunnelEndStatus, TunnelSession, TunnelState } from '../src/tunnel-client';
import { DRAIN_TIMEOUT_MS, HOST_ORIGIN, parseHostCommand, parsePixels } from '../src/staff-tunnel-host-protocol';
import { SyntheticStaffTunnelHost } from '../src/staff-tunnel-host-state';

const WALL = 1_700_000_000_000;
const RUN = '0123456789abcdef0123456789abcdef';
const ATTEMPT = '1123456789abcdef0123456789abcdef';
const DRAIN = '2223456789abcdef0123456789abcdef';
const SOCKET = 'wss://127.0.0.1:18443';
const VIEWER = 'https://127.0.0.1:19443';
const sid = Buffer.alloc(16, 1).toString('base64url');
const token = (byte: number): string => Buffer.alloc(32, byte).toString('base64url');
const PREPARE = `H2 PREPARE ${RUN} ${SOCKET}`;
const BEGIN = `H2 BEGIN ${RUN} HOST ${ATTEMPT} ${sid} ${token(2)} ${token(3)} ${WALL + 60_000} ${VIEWER} ${SOCKET} ${token(4)} ${token(5)}`;
const STOP = `H2 STOP ${RUN}`;
const DRAINED = `H2 DRAINED ${RUN} ${DRAIN}`;

function deferred<T>(): { promise: Promise<T>; resolve: (value: T) => void } {
  let resolve!: (value: T) => void;
  const promise = new Promise<T>((done) => { resolve = done; });
  return { promise, resolve };
}

async function settleCallbacks(): Promise<void> {
  await Promise.resolve();
  await Promise.resolve();
}

function harness() {
  let sequence = 0;
  let mono = 0;
  let wallOffset = WALL;
  let prepareCount = 0;
  let disposed = 0;
  let stops = 0;
  let callbacks: TunnelCallbacks | undefined;
  let transportState: TunnelState = 'active';
  let firstFrameReady = false;
  let canSendFrame = true;
  let stopResult: ReturnType<NonNullable<TunnelCallbacks['onCleanup']>>;
  const scheduled = new Map<number, { due: number; callback: () => void }>();
  const preparations = deferred<PreparedTunnel>();
  const messages: string[] = [];
  const order: string[] = [];
  const bootstraps: TunnelBootstrap[] = [];
  const releases: ArrayBuffer[] = [];
  const frames: number[][] = [];
  const encodes: { copy: Uint8ClampedArray; current: () => boolean; result: ReturnType<typeof deferred<Uint8Array | null>> }[] = [];
  const ended = (confirmed: boolean): TunnelEndStatus => ({ state: 'stopped', reason: 'test', signedEnded: confirmed, confirmed, digest: null, endedMs: null });
  const session: TunnelSession = {
    role: 'host',
    get state() { return transportState; },
    getSnapshot: () => ({
      role: 'host', state: transportState, manifestDigest: null, localLeaseSeq: 1, peerLeaseSeq: 1,
      localLeaseRemainingMs: 1, peerLeaseRemainingMs: 1, firstFrameReady, canSendFrame, canSendInput: false, end: null,
    }),
    sendFrame(bytes) {
      frames.push(Array.from(bytes));
      return true;
    },
    sendInput: () => false,
    present: () => false,
    stop() {
      stops++;
      order.push('stop');
      transportState = 'stopping';
      stopResult = callbacks?.onCleanup?.();
    },
  };
  let startSynchronouslyEnds = false;
  let releaseFails = false;
  const host = new SyntheticStaffTunnelHost({
    socketPin: SOCKET,
    trusted: () => true,
    post: (message) => { messages.push(message); order.push(message); },
    release: (buffer) => {
      releases.push(buffer);
      order.push('release');
      if (releaseFails) throw new Error('synthetic release failure');
    },
    prepare: () => { prepareCount++; return preparations.promise; },
    encode: (copy, _width, _height, current) => {
      order.push('encode');
      const result = deferred<Uint8Array | null>();
      encodes.push({ copy, current, result });
      return result.promise;
    },
    clock: () => ({ mono, wall: wallOffset + mono }),
    setTimer: (callback, delay) => {
      scheduled.set(++sequence, { due: mono + delay, callback });
      return sequence;
    },
    clearTimer: (timer) => { scheduled.delete(timer); },
    createNonce: () => DRAIN,
  });

  function advance(milliseconds: number): void {
    const goal = mono + milliseconds;
    for (;;) {
      const next = [...scheduled.entries()].sort((a, b) => a[1].due - b[1].due)[0];
      if (!next || next[1].due > goal) break;
      scheduled.delete(next[0]);
      mono = next[1].due;
      next[1].callback();
    }
    mono = goal;
  }

  function finishPrepare(): void {
    preparations.resolve({
      kx: token(6), sign: token(7), dispose: () => { disposed++; },
      start: (bootstrap, supplied) => {
        bootstraps.push(bootstrap);
        callbacks = supplied;
        if (startSynchronouslyEnds) {
          transportState = 'stopped';
          stopResult = supplied?.onCleanup?.();
          supplied?.onEnd?.(ended(false));
        }
        return session;
      },
    });
  }

  return {
    host, order, messages, bootstraps, releases, frames, encodes, advance, finishPrepare,
    get prepareCount() { return prepareCount; },
    get disposed() { return disposed; },
    get stops() { return stops; },
    get stopResult() { return stopResult; },
    endOnStart: () => { startSynchronouslyEnds = true; },
    failRelease: () => { releaseFails = true; },
    firstFrameReady: () => { firstFrameReady = true; },
    setBackpressure: (active: boolean) => { canSendFrame = !active; },
    moveWall: (delta: number) => { wallOffset += delta; },
    grant: (sequence: number, ttl: number) => callbacks?.onGrant?.(sequence, ttl),
    input: (input: Parameters<NonNullable<TunnelCallbacks['onInput']>>[0]) => callbacks?.onInput?.(input),
    viewerStop: () => { transportState = 'stopping'; return callbacks?.onCleanup?.(); },
    end: (confirmed: boolean) => callbacks?.onEnd?.(ended(confirmed)),
    async begin(): Promise<void> {
      host.receive(PREPARE);
      finishPrepare();
      await settleCallbacks();
      host.receive(BEGIN);
    },
    pixels(frame: number, grant: number, until: number, buffer = Uint8Array.of(25, 50, 75, 255).buffer): void {
      host.receivePixels(`H2 PIXELS ${RUN} ${grant} ${frame} 1 1 ${until}`, () => buffer, true);
    },
  };
}

test('accepts exact bootstrap tokens and rejects noncanonical bridge messages', () => {
  expect(parseHostCommand(PREPARE, SOCKET, WALL)?.kind).toBe('prepare');
  expect(parseHostCommand(BEGIN, SOCKET, WALL)?.kind).toBe('begin');
  for (const value of [
    { data: PREPARE }, PREPARE + '\n', ' ' + PREPARE, PREPARE + ' extra', PREPARE.replace('H2 ', 'H2  '),
    PREPARE.replace(SOCKET, 'wss://outside.invalid:18443'), PREPARE.replace('18443', '018443'),
    PREPARE.replace(RUN, '0'.repeat(32)), BEGIN.replace(' HOST ', ' VIEWER '), BEGIN.replace(sid, sid.slice(0, -1) + 'B'),
    BEGIN.replace(token(4), 'A'.repeat(43)), BEGIN.replace(token(5), token(4)),
    BEGIN.replace(`${WALL + 60_000}`, `${WALL}`), BEGIN.replace(`${WALL + 60_000}`, `${WALL + 1_800_001}`),
    BEGIN.replace('19443', '18443'), BEGIN.replace(VIEWER, 'https://127.0.0.1:19443/'), 'H2 ' + 'T'.repeat(4096),
  ]) expect(parseHostCommand(value, SOCKET, WALL)).toBeNull();
  expect(parsePixels(`H2 PIXELS ${RUN} 1 1 1920 1080 ${WALL}`)).not.toBeNull();
  expect(parsePixels(`H2 PIXELS ${RUN} 1 1 1920 1081 ${WALL}`)).toBeNull();
  expect(parsePixels(`H2 PIXELS ${RUN} 9007199254740992 1 1 1 ${WALL}`)).toBeNull();
});

test('checks native-sender wire vectors in the native gate fixture when supplied', async () => {
  const vectorPath = process.env.FRONTERA_HOST_VECTORS ?? fileURLToPath(new URL('../../native/tunnel_web_vectors.txt', import.meta.url));
  const data = await readFile(vectorPath, 'utf8').catch((error: NodeJS.ErrnoException) => {
    if (error.code === 'ENOENT' && !process.env.FRONTERA_HOST_VECTORS) return null;
    throw error;
  });
  test.skip(data === null, 'The standalone web checkout has no native gate vectors');
  let checked = 0;
  for (const line of (data ?? '').split(/\r?\n/)) {
    const [sender, acceptance, wire] = line.split('|', 3);
    if (sender !== 'native' || wire === undefined) continue;
    expect(['valid', 'invalid']).toContain(acceptance);
    const accepted = parseHostCommand(wire, SOCKET, WALL) !== null || parsePixels(wire) !== null;
    expect(accepted).toBe(acceptance === 'valid');
    checked++;
  }
  expect(checked).toBeGreaterThanOrEqual(5);
});

test('starts once after preparation and gates input on the first acknowledged frame', async () => {
  const fx = harness();
  fx.host.announce();
  fx.host.receive(BEGIN);
  fx.host.receive(PREPARE);
  fx.host.receive(PREPARE);
  fx.host.receive(BEGIN);
  expect(fx.bootstraps).toEqual([]);
  fx.finishPrepare();
  await settleCallbacks();
  fx.host.receive(BEGIN.replace(RUN, ATTEMPT));
  fx.host.receive(BEGIN);
  fx.host.receive(BEGIN);
  fx.host.receive(PREPARE);
  expect(fx.prepareCount).toBe(1);
  expect(fx.bootstraps).toEqual([{
    role: 'host', purpose: 'staff', sid, binding: token(2), authorityPublicKey: token(3), hardExpiryMs: WALL + 60_000,
    viewerOrigin: VIEWER, socketTarget: SOCKET, hostOrigin: HOST_ORIGIN, sourceOrigin: HOST_ORIGIN,
    tickets: { control: token(4), media: token(5) },
  }]);
  expect(fx.messages).toEqual(['H2 READY', `H2 PREPARED ${RUN} ${token(6)} ${token(7)}`]);

  fx.advance(25);
  fx.grant(1, 900.9);
  fx.input({ type: 'button', button: 0, down: true });
  fx.firstFrameReady();
  fx.input({ type: 'key', vk: 65, key: 'secret text', down: true });
  fx.input({ type: 'release' });
  expect(fx.messages.slice(2)).toEqual([
    `H2 GRANT ${RUN} 1 25 ${WALL + 925} 900`, `H2 INPUT ${RUN} 1 key 65 1`, `H2 INPUT ${RUN} 1 release`,
  ]);
});

test('stops before PREPARED and disposes keys delivered after native revocation', async () => {
  const fx = harness();
  fx.host.receive(PREPARE);
  fx.host.receive(STOP);
  fx.host.receive(STOP);
  fx.host.receive(DRAINED);
  fx.finishPrepare();
  await settleCallbacks();
  fx.host.receive(BEGIN);
  expect(fx.disposed).toBe(1);
  expect(fx.bootstraps).toEqual([]);
  expect(fx.messages).toEqual([`H2 DRAIN ${RUN} ${DRAIN}`]);
});

test('releases buffers synchronously and keeps one demand while encoding', async () => {
  const fx = harness();
  await fx.begin();
  fx.grant(1, 1200);
  fx.advance(100);
  fx.pixels(2, 1, WALL + 1000);
  expect(fx.encodes).toHaveLength(0);
  const buffer = Uint8Array.of(25, 50, 75, 255).buffer;
  fx.pixels(1, 1, WALL + 1000, buffer);
  expect(fx.order.slice(-3)).toEqual(['release', `H2 RELEASED ${RUN} 1`, 'encode']);
  expect(fx.releases).toEqual([expect.any(ArrayBuffer), buffer]);
  fx.pixels(1, 1, WALL + 1000, buffer);
  fx.advance(300);
  expect(fx.messages.filter((msg) => msg.startsWith('H2 FRAME '))).toEqual([`H2 FRAME ${RUN} 1 1`]);
  const encoded = Uint8Array.of(255, 216, 255, 217);
  fx.encodes[0]?.result.resolve(encoded);
  await settleCallbacks();
  expect(fx.frames).toEqual([[255, 216, 255, 217]]);
  expect(Array.from(encoded)).toEqual([0, 0, 0, 0]);
  expect(Array.from(fx.encodes[0]?.copy ?? [])).toEqual([0, 0, 0, 0]);
  expect(Array.from(new Uint8Array(buffer))).toEqual([25, 50, 75, 255]);
  fx.advance(100);
  expect(fx.messages.at(-1)).toBe(`H2 FRAME ${RUN} 1 2`);
});

test('a lease refresh cannot revive an encode beyond its original deadlines', async () => {
  const fx = harness();
  await fx.begin();
  fx.grant(1, 500);
  fx.advance(100);
  fx.pixels(1, 1, WALL + 320);
  fx.advance(200);
  fx.grant(2, 1500);
  fx.advance(20);
  expect(fx.encodes[0]?.current()).toBe(false);
  fx.encodes[0]?.result.resolve(Uint8Array.of(1));
  await settleCallbacks();
  expect(fx.frames).toEqual([]);
  fx.advance(100);
  expect(fx.messages.at(-1)).toBe(`H2 FRAME ${RUN} 2 2`);
  fx.grant(2, 1500);
  expect(fx.stops).toBe(1);
  expect(fx.messages.filter((msg) => msg.startsWith('H2 GRANT '))).toHaveLength(2);
});

test('wall expiry, backpressure, and malformed sizes prevent frame publication', async () => {
  const fx = harness();
  await fx.begin();
  fx.grant(1, 2000);
  fx.advance(100);
  fx.pixels(1, 1, WALL + 800, new ArrayBuffer(3));
  expect(fx.encodes).toHaveLength(0);
  fx.advance(100);
  fx.pixels(2, 1, WALL + 800);
  fx.setBackpressure(true);
  expect(fx.encodes[0]?.current()).toBe(false);
  fx.setBackpressure(false);
  fx.moveWall(600);
  expect(fx.encodes[0]?.current()).toBe(false);
  fx.encodes[0]?.result.resolve(Uint8Array.of(1));
  await settleCallbacks();
  expect(fx.frames).toEqual([]);
});

for (const observation of ['encode', 'input'] as const) {
  test(`a clock rollback observed during ${observation} revokes the old run permanently`, async () => {
    const fx = harness();
    await fx.begin();
    fx.grant(1, 2000);
    fx.advance(100);
    fx.pixels(1, 1, WALL + 1800);
    fx.firstFrameReady();
    fx.moveWall(-1000);
    if (observation === 'encode') {
      expect(fx.encodes[0]?.current()).toBe(false);
    } else {
      fx.input({ type: 'button', button: 0, down: true });
    }
    expect(fx.stops).toBe(1);

    fx.moveWall(1000);
    fx.input({ type: 'button', button: 0, down: true });
    expect(fx.encodes[0]?.current()).toBe(false);
    fx.encodes[0]?.result.resolve(Uint8Array.of(1));
    fx.grant(2, 2500);
    fx.host.receive(DRAINED);
    await expect(Promise.resolve(fx.stopResult)).resolves.toBe(false);
    fx.end(true);
    fx.advance(1000);
    expect(fx.frames).toEqual([]);
    expect(fx.messages.filter((message) => message.startsWith('H2 INPUT '))).toEqual([]);
    expect(fx.messages.filter((message) => message.startsWith('H2 FRAME '))).toEqual([`H2 FRAME ${RUN} 1 1`]);
    expect(fx.messages.at(-1)).toBe(`H2 ENDED ${RUN} 0`);
  });
}

test('native Stop waits for matching DRAINED and an in-progress encode to settle', async () => {
  const fx = harness();
  await fx.begin();
  fx.grant(1, 1500);
  fx.firstFrameReady();
  fx.input({ type: 'button', button: 0, down: true });
  fx.advance(100);
  fx.pixels(1, 1, WALL + 1200);
  fx.host.receive(STOP);
  fx.input({ type: 'button', button: 0, down: false });
  expect(fx.messages.filter((msg) => msg.startsWith('H2 INPUT '))).toEqual([`H2 INPUT ${RUN} 1 button 0 1`]);
  expect(fx.order.slice(-2)).toEqual([`H2 DRAIN ${RUN} ${DRAIN}`, 'stop']);
  const stops = fx.stopResult;
  expect(stops).toBe(fx.viewerStop());
  let settled = false;
  void Promise.resolve(stops).then(() => { settled = true; });
  fx.host.receive(DRAINED.replace(RUN, ATTEMPT));
  await settleCallbacks();
  expect(settled).toBe(false);
  fx.host.receive(DRAINED);
  await settleCallbacks();
  expect(settled).toBe(false);
  expect(fx.encodes[0]?.current()).toBe(false);
  fx.encodes[0]?.result.resolve(Uint8Array.of(1));
  await expect(Promise.resolve(stops)).resolves.toBe(true);
  expect(fx.frames).toEqual([]);
  fx.end(true);
  fx.end(true);
  expect(fx.messages.at(-1)).toBe(`H2 ENDED ${RUN} 1`);
});

for (const followedByCorrectAck of [false, true]) {
  test(`a wrong same-run drain nonce fails immediately ${followedByCorrectAck ? 'despite a later correct acknowledgment' : 'without waiting for a timeout'}`, async () => {
    const fx = harness();
    await fx.begin();
    fx.host.receive(STOP);
    let result: boolean | void = undefined;
    void Promise.resolve(fx.stopResult).then((ok) => { result = ok; });
    fx.host.receive(DRAINED.replace(DRAIN, ATTEMPT));
    await settleCallbacks();
    expect(result).toBe(false);
    if (followedByCorrectAck) fx.host.receive(DRAINED);
    await expect(Promise.resolve(fx.stopResult)).resolves.toBe(false);
    fx.end(true);
    expect(fx.messages.at(-1)).toBe(`H2 ENDED ${RUN} 0`);
  });
}

test('viewer Stop allows a certified canceled demand with no buffer in flight', async () => {
  const fx = harness();
  await fx.begin();
  fx.grant(1, 800);
  fx.advance(100);
  expect(fx.messages.at(-1)).toBe(`H2 FRAME ${RUN} 1 1`);
  const done = fx.viewerStop();
  fx.host.receive(DRAINED);
  await expect(Promise.resolve(done)).resolves.toBe(true);
  expect(fx.stops).toBe(0);
  expect(fx.releases).toHaveLength(0);
});

test('missing or late drain acknowledgments and failed releases stay unconfirmed', async () => {
  const fx = harness();
  await fx.begin();
  fx.grant(1, 1400);
  fx.advance(100);
  const done = fx.viewerStop();
  fx.pixels(1, 1, WALL + 2000);
  expect(fx.messages.at(-1)).toBe(`H2 RELEASED ${RUN} 1`);
  expect(fx.encodes).toHaveLength(0);
  fx.advance(DRAIN_TIMEOUT_MS);
  fx.host.receive(DRAINED);
  await expect(Promise.resolve(done)).resolves.toBe(false);
  fx.end(false);
  expect(fx.messages.at(-1)).toBe(`H2 ENDED ${RUN} 0`);

  const failure = harness();
  await failure.begin();
  failure.grant(1, 1400);
  failure.advance(100);
  failure.failRelease();
  failure.pixels(1, 1, WALL + 1000);
  failure.host.receive(DRAINED);
  await expect(Promise.resolve(failure.stopResult)).resolves.toBe(false);
  expect(failure.messages.some((message) => message.startsWith('H2 RELEASED '))).toBe(false);
});

test('preserves cleanup and end ordering if startup invokes callbacks synchronously', async () => {
  const fx = harness();
  fx.endOnStart();
  await fx.begin();
  expect(fx.messages.slice(-2)).toEqual([`H2 DRAIN ${RUN} ${DRAIN}`, `H2 ENDED ${RUN} 0`]);
  fx.host.receive(DRAINED);
  await expect(Promise.resolve(fx.stopResult)).resolves.toBe(true);
  fx.grant(1, 1400);
  fx.advance(1000);
  expect(fx.messages.at(-1)).toBe(`H2 ENDED ${RUN} 0`);
});
