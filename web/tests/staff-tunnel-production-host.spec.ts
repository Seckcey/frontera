import { expect, test } from '@playwright/test';
import { createHash } from 'node:crypto';
import { mkdtemp, readdir, readFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import sodium from 'libsodium-wrappers-sumo';
import {
  buildStaffTunnelProductionHost,
  PRODUCTION_HOST_BUNDLE_NAME,
  PRODUCTION_HOST_MANIFEST_NAME,
  PRODUCTION_HOST_MAX_BYTES,
  PRODUCTION_HOST_PURPOSE,
  validateProductionHostManifest,
} from '../build-staff-tunnel-production-host.mjs';
import type {
  PreparedTunnel,
  HostEvidenceKind,
  TunnelBootstrap,
  TunnelCallbacks,
  TunnelEndStatus,
  TunnelSession,
  TunnelState,
} from '../src/tunnel-client';
import { HOST_ORIGIN, HOST_PAGE, HOST_PAGE_PATH, parseIdle } from '../src/staff-tunnel-host-core-protocol';
import { StaffTunnelHost } from '../src/staff-tunnel-host-machine';
import { HOST_SOCKET_META, parseHostCommand } from '../src/staff-tunnel-host-protocol';
import {
  createProductionHostPolicy,
  parseProductionHostCommand,
  parseProductionHostPins,
  parseProductionHostSocket,
  parseProductionViewerOrigin,
  PRODUCTION_HOST_SOCKET_META,
  PRODUCTION_VIEWER_ORIGIN_META,
  readProductionHostPinsFromMeta,
  type MetaElementLike,
  type ProductionHostPins,
} from '../src/staff-tunnel-host-production-policy';
import {
  bootProductionStaffTunnelHost,
  isTrustedBridgeEvent,
  isTrustedHostPage,
  type HostDocumentLike,
  type HostLocationLike,
  type HostWindowLike,
  type NativeMessage,
  type NativePixels,
  type WebViewBridge,
} from '../src/staff-tunnel-host-production-runtime';

const WALL = 1_700_000_000_000;
const RUN = '0123456789abcdef0123456789abcdef';
const ATTEMPT = '1123456789abcdef0123456789abcdef';
const DRAIN = '2223456789abcdef0123456789abcdef';
const VIEWER_PIN = 'https://portal.example.com';
const SOCKET_PIN = 'wss://relay.example.net:8443';
const PINS: ProductionHostPins = { viewerOrigin: VIEWER_PIN, hostSocket: SOCKET_PIN };
const LOOPBACK_VIEWER = 'https://127.0.0.1:19443';
const LOOPBACK_SOCKET = 'wss://127.0.0.1:18443';

const sid = Buffer.alloc(16, 1).toString('base64url');
const token = (byte: number): string => Buffer.alloc(32, byte).toString('base64url');
const PREPARE = `H2 PREPARE ${RUN} ${SOCKET_PIN}`;
const BEGIN = `H2 BEGIN ${RUN} HOST ${ATTEMPT} ${sid} ${token(2)} ${token(3)} ${WALL + 60_000} ${VIEWER_PIN} ${SOCKET_PIN} ${token(4)} ${token(5)}`;
const STOP = `H2 STOP ${RUN}`;
const DRAINED = `H2 DRAINED ${RUN} ${DRAIN}`;
const READY = 'H2 READY PROOF1';

function deferred<T>(): { promise: Promise<T>; resolve: (value: T) => void } {
  let resolve!: (value: T) => void;
  const promise = new Promise<T>((done) => { resolve = done; });
  return { promise, resolve };
}

async function settleCallbacks(): Promise<void> {
  await Promise.resolve();
  await Promise.resolve();
}

interface MutableLocation {
  href: string;
  origin: string;
  protocol: string;
  pathname: string;
  search: string;
  hash: string;
}

interface MutableMeta extends MetaElementLike {
  name?: string;
  content?: string;
  httpEquiv?: string | null;
  getAttribute(qualifiedName: string): string | null;
}

function makeMeta(name: string | null, content: string | null, httpEquiv: string | null = null): MutableMeta {
  const element: MutableMeta = {
    name: name ?? undefined,
    content: content ?? undefined,
    httpEquiv,
    getAttribute(qualifiedName: string): string | null {
      if (qualifiedName === 'name') return element.name ?? null;
      if (qualifiedName === 'content') return element.content ?? null;
      if (qualifiedName === 'http-equiv') return element.httpEquiv ?? null;
      return null;
    },
  };
  return element;
}

interface RuntimeHarnessOptions {
  readonly metas?: MutableMeta[];
  readonly location?: Partial<HostLocationLike>;
  readonly documentUrl?: string;
  readonly isSecureContext?: boolean;
  readonly topIsSelf?: boolean;
  readonly parentIsSelf?: boolean;
  readonly windowOrigin?: string;
  readonly omitBridge?: boolean;
  readonly failsPost?: (value: string) => boolean;
}

function createRuntimeHarness(options: RuntimeHarnessOptions = {}) {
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
  let lastWireFrame = 0;
  let skipSend = false;
  let stopResult: ReturnType<NonNullable<TunnelCallbacks['onCleanup']>>;
  const scheduled = new Map<number, { due: number; callback: () => void }>();
  const preparations = deferred<PreparedTunnel>();
  const messages: string[] = [];
  const bootstraps: TunnelBootstrap[] = [];
  const releases: ArrayBuffer[] = [];
  const frames: number[][] = [];
  const encodes: { copy: Uint8ClampedArray; current: () => boolean; result: ReturnType<typeof deferred<Uint8Array | null>> }[] = [];
  const messageListeners: Array<(event: NativeMessage) => void> = [];
  const pixelListeners: Array<(event: NativePixels) => void> = [];

  const ended = (confirmed: boolean): TunnelEndStatus => ({
    state: 'stopped',
    reason: 'test',
    signedEnded: confirmed,
    confirmed,
    digest: null,
    endedMs: null,
  });

  let pulses = 0;
  const session: TunnelSession = {
    role: 'host',
    serviceHostTimers: () => {
      pulses++;
      return { localAge: 40, peerAge: 51, sentAge: 12, ackAge: 15_000, queuedKiB: 0, frameKiB: 0, lateMs: 19, pending: 1 };
    },
    get state() { return transportState; },
    getSnapshot: () => ({
      role: 'host',
      state: transportState,
      manifestDigest: null,
      localLeaseSeq: 1,
      peerLeaseSeq: 1,
      localLeaseRemainingMs: 1,
      peerLeaseRemainingMs: 1,
      firstFrameReady,
      canSendFrame,
      canSendInput: false,
      end: null,
    }),
    sendFrame(bytes) {
      if (skipSend) {
        skipSend = false;
        return false;
      }
      frames.push(Array.from(bytes));
      return callbacks?.hostProof?.onFrameSent(++lastWireFrame) ?? true;
    },
    sendInput: () => false,
    present: () => false,
    stop() {
      stops++;
      transportState = 'stopping';
      stopResult = callbacks?.onCleanup?.();
    },
  };

  const bridge: WebViewBridge = {
    addEventListener(type: 'message' | 'sharedbufferreceived', listener: ((event: NativeMessage) => void) | ((event: NativePixels) => void)) {
      if (type === 'message') {
        messageListeners.push(listener as (event: NativeMessage) => void);
      } else {
        pixelListeners.push(listener as (event: NativePixels) => void);
      }
    },
    postMessage(value: string) {
      if (options.failsPost?.(value)) throw new Error('Bridge post failed');
      messages.push(value);
    },
    releaseBuffer(buffer: ArrayBuffer) {
      releases.push(buffer);
    },
  };

  const location: MutableLocation = {
    href: options.location?.href ?? HOST_PAGE,
    origin: options.location?.origin ?? HOST_ORIGIN,
    protocol: options.location?.protocol ?? 'https:',
    pathname: options.location?.pathname ?? HOST_PAGE_PATH,
    search: options.location?.search ?? '',
    hash: options.location?.hash ?? '',
  };

  const metas: MutableMeta[] = options.metas ?? [
    makeMeta(null, null),
    makeMeta(PRODUCTION_VIEWER_ORIGIN_META, VIEWER_PIN),
    makeMeta(PRODUCTION_HOST_SOCKET_META, SOCKET_PIN),
  ];

  const doc: { URL: string; querySelectorAll: HostDocumentLike['querySelectorAll'] } = {
    URL: options.documentUrl ?? location.href,
    querySelectorAll: () => metas,
  };

  const win: {
    isSecureContext: boolean;
    top: unknown;
    parent: unknown;
    origin: string;
    location: MutableLocation;
    chrome?: { webview?: WebViewBridge };
  } = {
    isSecureContext: options.isSecureContext ?? true,
    top: undefined,
    parent: undefined,
    origin: options.windowOrigin ?? HOST_ORIGIN,
    location,
    chrome: options.omitBridge ? undefined : { webview: bridge },
  };
  win.top = options.topIsSelf === false ? {} : win;
  win.parent = options.parentIsSelf === false ? {} : win;

  const host = bootProductionStaffTunnelHost({
    window: win as HostWindowLike,
    document: doc,
    prepare: () => {
      prepareCount++;
      return preparations.promise;
    },
    encode: (copy, _width, _height, current) => {
      const result = deferred<Uint8Array | null>();
      encodes.push({ copy, current, result });
      return result.promise;
    },
    clock: () => ({ mono, wall: wallOffset + mono }),
    setTimer: (callback, delay) => {
      scheduled.set(++sequence, { due: mono + delay, callback });
      return sequence;
    },
    clearTimer: (timer) => {
      scheduled.delete(timer);
    },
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
      kx: token(6),
      sign: token(7),
      dispose: () => { disposed++; },
      start: (bootstrap, supplied) => {
        bootstraps.push(bootstrap);
        callbacks = supplied;
        return session;
      },
    });
  }

  function dispatchMessage(data: unknown, overrides?: { source?: unknown; origin?: unknown }): void {
    const event: NativeMessage = {
      source: overrides && 'source' in overrides ? overrides.source : bridge,
      origin: overrides && 'origin' in overrides ? overrides.origin : '',
      data,
    };
    for (const listener of messageListeners) listener(event);
  }

  function dispatchPixels(
    frame: number,
    grant: number,
    until: number,
    buffer = Uint8Array.of(25, 50, 75, 255).buffer,
    overrides?: { source?: unknown; origin?: unknown },
  ): void {
    const event: NativePixels = {
      source: overrides && 'source' in overrides ? overrides.source : bridge,
      origin: overrides && 'origin' in overrides ? overrides.origin : HOST_ORIGIN,
      additionalData: `H2 PIXELS ${RUN} ${grant} ${frame} 1 1 ${until}`,
      getBuffer: () => buffer,
    };
    for (const listener of pixelListeners) listener(event);
  }

  return {
    host,
    win,
    doc,
    location,
    metas,
    bridge,
    messages,
    bootstraps,
    releases,
    frames,
    encodes,
    messageListeners,
    pixelListeners,
    advance,
    holdTimers: (delay: number) => { mono += delay; },
    pendingTimer: () => [...scheduled.values()][0]?.callback,
    get pulses() { return pulses; },
    finishPrepare,
    dispatchMessage,
    dispatchPixels,
    get prepareCount() { return prepareCount; },
    get disposed() { return disposed; },
    get stops() { return stops; },
    get stopResult() { return stopResult; },
    firstFrameReady: () => { firstFrameReady = true; },
    setBackpressure: (active: boolean) => { canSendFrame = !active; },
    moveWall: (delta: number) => { wallOffset += delta; },
    skipNextSend: () => { skipSend = true; },
    acknowledge: (seq: number) => {
      firstFrameReady = true;
      return callbacks?.hostProof?.onFrameAcknowledged(seq);
    },
    evidence: (kind: HostEvidenceKind, rawText: string) => callbacks?.hostProof?.onEvidence(kind, rawText),
    grant: (seq: number, ttl: number) => callbacks?.onGrant?.(seq, ttl),
    input: (input: Parameters<NonNullable<TunnelCallbacks['onInput']>>[0]) => callbacks?.onInput?.(input),
    viewerStop: () => { transportState = 'stopping'; return callbacks?.onCleanup?.(); },
    end: (confirmed: boolean) => callbacks?.onEnd?.(ended(confirmed)),
    async begin(): Promise<void> {
      dispatchMessage(PREPARE);
      finishPrepare();
      await settleCallbacks();
      dispatchMessage(BEGIN);
    },
  };
}

test('validates canonical production HTTPS and WSS pins and rejects non-public/non-canonical forms', () => {
  expect(parseProductionViewerOrigin('https://portal.example.com')).toBe('https://portal.example.com');
  expect(parseProductionViewerOrigin('https://support.8westit.com:8443')).toBe('https://support.8westit.com:8443');
  expect(parseProductionViewerOrigin('https://a.b.example.org:444')).toBe('https://a.b.example.org:444');
  expect(parseProductionHostSocket('wss://relay.example.net')).toBe('wss://relay.example.net');
  expect(parseProductionHostSocket('wss://1-edge.example.com:65535')).toBe('wss://1-edge.example.com:65535');
  expect(parseProductionHostSocket('wss://a.example.io:1')).toBe('wss://a.example.io:1');

  const maxLabel = `${'a'.repeat(63)}.example.com`;
  expect(parseProductionViewerOrigin(`https://${maxLabel}`)).toBe(`https://${maxLabel}`);
  expect(parseProductionViewerOrigin(`https://${'a'.repeat(64)}.example.com`)).toBeNull();

  const maxHost = `${'a'.repeat(63)}.${'b'.repeat(63)}.${'c'.repeat(63)}.${'d'.repeat(57)}.com`;
  expect(maxHost.length).toBe(253);
  expect(parseProductionViewerOrigin(`https://${maxHost}`)).toBe(`https://${maxHost}`);
  const overMaxHost = `${'a'.repeat(63)}.${'b'.repeat(63)}.${'c'.repeat(63)}.${'d'.repeat(58)}.com`;
  expect(overMaxHost.length).toBe(254);
  expect(parseProductionViewerOrigin(`https://${overMaxHost}`)).toBeNull();

  expect(parseProductionHostPins(VIEWER_PIN, SOCKET_PIN)).toEqual(PINS);

  // Distinct public lowercase DNS hosts required even when ports differ.
  expect(parseProductionHostPins('https://same.example.com', 'wss://same.example.com')).toBeNull();
  expect(parseProductionHostPins('https://same.example.com:8443', 'wss://same.example.com:9443')).toBeNull();
  expect(parseProductionHostPins('https://same.example.com', 'wss://same.example.com:8443')).toBeNull();

  const invalidHostsAndSyntax = [
    // Default port 443 and non-canonical ports
    'portal.example.com:443',
    'portal.example.com:0443',
    'portal.example.com:08443',
    'portal.example.com:0',
    'portal.example.com:65536',
    'portal.example.com:-1',
    'portal.example.com:+8443',
    'portal.example.com:',
    'portal.example.com:abc',
    // IP literals and numeric IP aliases
    '127.0.0.1',
    '127.0.0.1:18443',
    '127.0.0.2',
    '0.0.0.0',
    '10.0.0.1',
    '172.16.0.1',
    '192.168.1.1',
    '169.254.169.254',
    '8.8.8.8',
    '1.1.1.1:8443',
    '[::1]',
    '[::1]:8443',
    '[2001:db8::1]',
    '[::ffff:127.0.0.1]',
    '2130706433',
    '0x7f000001',
    '0177.0.0.1',
    '127.1',
    '127.0.0.0x1',
    // Loopback, localhost, invalid, local, reserved, and wildcard aliases
    'localhost',
    'localhost:8443',
    'sub.localhost',
    'localhost.localdomain',
    'host.localdomain',
    'frontera-host.invalid',
    'relay.invalid',
    'portal.local',
    'portal.internal',
    'portal.home.arpa',
    '1.0.0.127.in-addr.arpa',
    'portal.lan',
    'portal.home',
    'portal.corp',
    'portal.intranet',
    'portal.private',
    'portal.loopback',
    'portal.test',
    'portal.example',
    'portal.onion',
    'portal.alt',
    '127.0.0.1.nip.io',
    '127-0-0-1.sslip.io',
    'host.xip.io',
    'host.localtest.me',
    'host.lvh.me',
    'host.vcap.me',
    'host.traefik.me',
    // Single-label, trailing dot, empty label, hyphen/character errors
    'portal',
    'portal.example.com.',
    '.portal.example.com',
    'portal..example.com',
    '-portal.example.com',
    'portal-.example.com',
    'portal_1.example.com',
    'portal.c',
    'portal.c0m',
    // Punycode, Unicode, uppercase, percent-encoding
    'xn--bcher-kva.example.com',
    'sub.xn--80ak6aa92e.com',
    'relay.xn--p1ai',
    'bücher.example.com',
    'Portal.Example.com',
    'portal%2eexample.com',
    // Userinfo, path, query, fragment, backslash, whitespace
    'user@portal.example.com',
    'user:pass@portal.example.com',
    '@portal.example.com',
    'portal.example.com/',
    'portal.example.com/staff',
    'portal.example.com?a=1',
    'portal.example.com?',
    'portal.example.com#frag',
    'portal.example.com\\path',
    'portal.example.com ',
  ];

  for (const candidate of invalidHostsAndSyntax) {
    expect(parseProductionViewerOrigin(`https://${candidate}`), `viewer https://${candidate}`).toBeNull();
    expect(parseProductionHostSocket(`wss://${candidate}`), `socket wss://${candidate}`).toBeNull();
  }

  for (const wrongScheme of [
    'http://portal.example.com',
    'HTTPS://portal.example.com',
    'wss://portal.example.com',
    ' https://portal.example.com',
    'https://portal.example.com\n',
  ]) {
    expect(parseProductionViewerOrigin(wrongScheme), `viewer ${wrongScheme}`).toBeNull();
  }

  for (const wrongScheme of [
    'ws://relay.example.net',
    'WSS://relay.example.net',
    'https://relay.example.net',
    ' wss://relay.example.net',
    'wss://relay.example.net\n',
  ]) {
    expect(parseProductionHostSocket(wrongScheme), `socket ${wrongScheme}`).toBeNull();
  }
});

test('extracts independent production meta pins exactly once and rejects duplicates or foreign frontera tags', () => {
  expect(readProductionHostPinsFromMeta([
    makeMeta(null, null),
    makeMeta('viewport', 'width=device-width'),
    makeMeta(PRODUCTION_VIEWER_ORIGIN_META, VIEWER_PIN),
    makeMeta(PRODUCTION_HOST_SOCKET_META, SOCKET_PIN),
  ])).toEqual(PINS);

  // Missing either pin
  expect(readProductionHostPinsFromMeta([makeMeta(PRODUCTION_VIEWER_ORIGIN_META, VIEWER_PIN)])).toBeNull();
  expect(readProductionHostPinsFromMeta([makeMeta(PRODUCTION_HOST_SOCKET_META, SOCKET_PIN)])).toBeNull();

  // Duplicates (even with identical values)
  expect(readProductionHostPinsFromMeta([
    makeMeta(PRODUCTION_VIEWER_ORIGIN_META, VIEWER_PIN),
    makeMeta(PRODUCTION_VIEWER_ORIGIN_META, VIEWER_PIN),
    makeMeta(PRODUCTION_HOST_SOCKET_META, SOCKET_PIN),
  ])).toBeNull();
  expect(readProductionHostPinsFromMeta([
    makeMeta(PRODUCTION_VIEWER_ORIGIN_META, VIEWER_PIN),
    makeMeta(PRODUCTION_HOST_SOCKET_META, SOCKET_PIN),
    makeMeta(PRODUCTION_HOST_SOCKET_META, SOCKET_PIN),
  ])).toBeNull();

  // Case mismatch, padded name, missing content, or http-equiv on pin tag
  expect(readProductionHostPinsFromMeta([
    makeMeta('FRONTERA-VIEWER-ORIGIN', VIEWER_PIN),
    makeMeta(PRODUCTION_HOST_SOCKET_META, SOCKET_PIN),
  ])).toBeNull();
  expect(readProductionHostPinsFromMeta([
    makeMeta(` ${PRODUCTION_VIEWER_ORIGIN_META} `, VIEWER_PIN),
    makeMeta(PRODUCTION_HOST_SOCKET_META, SOCKET_PIN),
  ])).toBeNull();
  expect(readProductionHostPinsFromMeta([
    makeMeta(PRODUCTION_VIEWER_ORIGIN_META, null),
    makeMeta(PRODUCTION_HOST_SOCKET_META, SOCKET_PIN),
  ])).toBeNull();
  expect(readProductionHostPinsFromMeta([
    makeMeta(PRODUCTION_VIEWER_ORIGIN_META, VIEWER_PIN, 'refresh'),
    makeMeta(PRODUCTION_HOST_SOCKET_META, SOCKET_PIN),
  ])).toBeNull();

  // Cross-mode contamination with synthetic meta tag
  expect(readProductionHostPinsFromMeta([
    makeMeta(PRODUCTION_VIEWER_ORIGIN_META, VIEWER_PIN),
    makeMeta(PRODUCTION_HOST_SOCKET_META, SOCKET_PIN),
    makeMeta(HOST_SOCKET_META, LOOPBACK_SOCKET),
  ])).toBeNull();
  expect(readProductionHostPinsFromMeta([
    makeMeta(HOST_SOCKET_META, LOOPBACK_SOCKET),
  ])).toBeNull();
});

test('enforces explicit production policy on shared H2 PREPARE and BEGIN with cross-mode isolation', () => {
  expect(parseProductionHostCommand(PREPARE, PINS, WALL)).toEqual({
    kind: 'prepare',
    run: RUN,
    socketTarget: SOCKET_PIN,
  });
  expect(parseProductionHostCommand(BEGIN, PINS, WALL)).toEqual({
    kind: 'begin',
    run: RUN,
    bootstrap: {
      role: 'host',
      purpose: 'staff',
      sid,
      binding: token(2),
      authorityPublicKey: token(3),
      hardExpiryMs: WALL + 60_000,
      viewerOrigin: VIEWER_PIN,
      hostOrigin: HOST_ORIGIN,
      sourceOrigin: HOST_ORIGIN,
      socketTarget: SOCKET_PIN,
      tickets: { control: token(4), media: token(5) },
    },
  });

  // Rejects byte-for-byte mismatch of viewerOrigin OR socketTarget even for other valid public origins.
  for (const rejected of [
    PREPARE.replace(SOCKET_PIN, 'wss://other-relay.example.net:8443'),
    PREPARE.replace(SOCKET_PIN, 'wss://relay.example.net'),
    PREPARE.replace(SOCKET_PIN, 'wss://relay.example.net:443'),
    PREPARE.replace(SOCKET_PIN, 'wss://Relay.example.net:8443'),
    PREPARE.replace(SOCKET_PIN, `${SOCKET_PIN}/`),
    PREPARE.replace(SOCKET_PIN, LOOPBACK_SOCKET),
    BEGIN.replace(VIEWER_PIN, 'https://other-portal.example.com'),
    BEGIN.replace(VIEWER_PIN, `${VIEWER_PIN}:443`),
    BEGIN.replace(VIEWER_PIN, `${VIEWER_PIN}/`),
    BEGIN.replace(VIEWER_PIN, 'https://Portal.example.com'),
    BEGIN.replace(VIEWER_PIN, LOOPBACK_VIEWER),
    BEGIN.replace(SOCKET_PIN, 'wss://other-relay.example.net:8443'),
    BEGIN.replace(SOCKET_PIN, LOOPBACK_SOCKET),
    BEGIN.replace(VIEWER_PIN, 'https://relay.example.net:8443').replace(SOCKET_PIN, 'wss://portal.example.com'),
    // Preserves role HOST only and previous time bounds
    BEGIN.replace(' HOST ', ' VIEWER '),
    BEGIN.replace(' HOST ', ' host '),
    BEGIN.replace(`${WALL + 60_000}`, `${WALL}`),
    BEGIN.replace(`${WALL + 60_000}`, `${WALL + 1_800_001}`),
  ]) {
    expect(parseProductionHostCommand(rejected, PINS, WALL), rejected).toBeNull();
  }

  // Production policy rejects loopback pins even if supplied directly.
  const loopbackPins = { viewerOrigin: LOOPBACK_VIEWER, hostSocket: LOOPBACK_SOCKET };
  expect(createProductionHostPolicy(loopbackPins).validPins()).toBe(false);
  expect(parseProductionHostCommand(`H2 PREPARE ${RUN} ${LOOPBACK_SOCKET}`, loopbackPins, WALL)).toBeNull();
  expect(
    parseProductionHostCommand(
      `H2 BEGIN ${RUN} HOST ${ATTEMPT} ${sid} ${token(2)} ${token(3)} ${WALL + 60_000} ${LOOPBACK_VIEWER} ${LOOPBACK_SOCKET} ${token(4)} ${token(5)}`,
      loopbackPins,
      WALL,
    ),
  ).toBeNull();

  // Mutating the pins object after policy construction cannot alter pinned values.
  const mutablePins = { viewerOrigin: VIEWER_PIN, hostSocket: SOCKET_PIN };
  const policy = createProductionHostPolicy(mutablePins);
  mutablePins.viewerOrigin = 'https://attacker.example.com';
  mutablePins.hostSocket = 'wss://attacker-relay.example.net';
  expect(policy.matchBeginEndpoints(VIEWER_PIN, SOCKET_PIN)).toBe(true);
  expect(policy.matchBeginEndpoints(mutablePins.viewerOrigin, mutablePins.hostSocket)).toBe(false);

  // Synthetic loopback policy rejects production public DNS targets and viewer origins.
  expect(parseHostCommand(PREPARE, SOCKET_PIN, WALL)).toBeNull();
  expect(parseHostCommand(BEGIN, SOCKET_PIN, WALL)).toBeNull();
  expect(
    parseHostCommand(
      `H2 BEGIN ${RUN} HOST ${ATTEMPT} ${sid} ${token(2)} ${token(3)} ${WALL + 60_000} ${VIEWER_PIN} ${LOOPBACK_SOCKET} ${token(4)} ${token(5)}`,
      LOOPBACK_SOCKET,
      WALL,
    ),
  ).toBeNull();
});

test('refuses to boot on untrusted page identity, invalid/synthetic meta tags, or missing bridge', () => {
  const rejectedConfigs: RuntimeHarnessOptions[] = [
    { isSecureContext: false },
    { topIsSelf: false },
    { parentIsSelf: false },
    { windowOrigin: 'null' },
    { windowOrigin: 'https://portal.example.com' },
    { location: { href: `${HOST_PAGE}?debug=1`, search: '?debug=1' } },
    { location: { href: `${HOST_PAGE}#section`, hash: '#section' } },
    { location: { href: `${HOST_ORIGIN}/other.html`, pathname: '/other.html' } },
    { location: { protocol: 'http:', origin: 'http://frontera-host.invalid', href: 'http://frontera-host.invalid/staff-tunnel-host.html' } },
    { documentUrl: `${HOST_ORIGIN}/other.html` },
    { omitBridge: true },
    { metas: [makeMeta(HOST_SOCKET_META, LOOPBACK_SOCKET)] },
    {
      metas: [
        makeMeta(PRODUCTION_VIEWER_ORIGIN_META, VIEWER_PIN),
        makeMeta(PRODUCTION_HOST_SOCKET_META, SOCKET_PIN),
        makeMeta(HOST_SOCKET_META, LOOPBACK_SOCKET),
      ],
    },
    {
      metas: [
        makeMeta(PRODUCTION_VIEWER_ORIGIN_META, 'https://same.example.com'),
        makeMeta(PRODUCTION_HOST_SOCKET_META, 'wss://same.example.com:8443'),
      ],
    },
  ];

  for (const config of rejectedConfigs) {
    const fx = createRuntimeHarness(config);
    expect(fx.host).toBeNull();
    expect(fx.messages).toEqual([]);
    expect(fx.messageListeners).toHaveLength(0);
    expect(fx.pixelListeners).toHaveLength(0);
  }
});

test('runs offline preparation with no access before approved BEGIN and drops foreign bridge events', async () => {
  const fx = createRuntimeHarness();
  expect(fx.host).not.toBeNull();
  expect(fx.messages).toEqual([READY]);

  // Foreign bridge source and foreign origin events are ignored.
  fx.dispatchMessage(PREPARE, { source: {} });
  fx.dispatchMessage(PREPARE, { origin: 'https://portal.example.com' });
  fx.dispatchMessage(PREPARE, { origin: 'null' });
  expect(fx.prepareCount).toBe(0);

  // BEGIN before PREPARE is ignored; no session started.
  fx.dispatchMessage(BEGIN);
  expect(fx.bootstraps).toEqual([]);

  // Valid WebView2 empty-origin or exact HOST_ORIGIN message triggers offline prepare only.
  fx.dispatchMessage(PREPARE, { origin: '' });
  expect(fx.prepareCount).toBe(1);
  expect(fx.bootstraps).toEqual([]);
  expect(fx.messages).toEqual([READY]);

  fx.finishPrepare();
  await settleCallbacks();
  expect(fx.messages).toEqual([READY, `H2 PREPARED ${RUN} ${token(6)} ${token(7)}`]);
  expect(fx.bootstraps).toEqual([]);

  // Mismatched viewer pin on BEGIN is rejected while staying prepared.
  fx.dispatchMessage(BEGIN.replace(VIEWER_PIN, 'https://other.example.com'), { origin: HOST_ORIGIN });
  expect(fx.bootstraps).toEqual([]);

  // Approved BEGIN with both byte-exact pins starts host tunnel.
  fx.dispatchMessage(BEGIN, { origin: HOST_ORIGIN });
  expect(fx.bootstraps).toEqual([{
    role: 'host',
    purpose: 'staff',
    sid,
    binding: token(2),
    authorityPublicKey: token(3),
    hardExpiryMs: WALL + 60_000,
    viewerOrigin: VIEWER_PIN,
    hostOrigin: HOST_ORIGIN,
    sourceOrigin: HOST_ORIGIN,
    socketTarget: SOCKET_PIN,
    tickets: { control: token(4), media: token(5) },
  }]);

  // Helper check for bridge origin verification.
  expect(isTrustedBridgeEvent({ source: fx.bridge, origin: '' }, fx.bridge)).toBe(true);
  expect(isTrustedBridgeEvent({ source: fx.bridge, origin: HOST_ORIGIN }, fx.bridge)).toBe(true);
  expect(isTrustedBridgeEvent({ source: fx.bridge, origin: 'https://portal.example.com' }, fx.bridge)).toBe(false);
  expect(isTrustedBridgeEvent({ source: {}, origin: HOST_ORIGIN }, fx.bridge)).toBe(false);
  expect(isTrustedHostPage(fx.win, fx.doc)).toBe(true);

  // STOP before approved BEGIN disposes offline-prepared keys and prevents start.
  const stoppedBeforeBegin = createRuntimeHarness();
  stoppedBeforeBegin.dispatchMessage(PREPARE);
  stoppedBeforeBegin.finishPrepare();
  await settleCallbacks();
  stoppedBeforeBegin.dispatchMessage(STOP);
  stoppedBeforeBegin.dispatchMessage(BEGIN);
  expect(stoppedBeforeBegin.disposed).toBe(1);
  expect(stoppedBeforeBegin.bootstraps).toEqual([]);
});

test('rechecks stale page identity, bridge identity, and DOM pins on every callback', async () => {
  // 1. Stale page hash before PREPARE prevents preparation.
  {
    const fx = createRuntimeHarness();
    fx.location.hash = '#tampered';
    fx.location.href = `${HOST_PAGE}#tampered`;
    fx.dispatchMessage(PREPARE);
    expect(fx.prepareCount).toBe(0);
    expect(fx.messages).toEqual([READY]);
  }

  // 2. Page identity goes stale while prepare() is pending -> disposes keys, never posts PREPARED.
  {
    const fx = createRuntimeHarness();
    fx.dispatchMessage(PREPARE);
    fx.doc.URL = `${HOST_ORIGIN}/stale.html`;
    fx.finishPrepare();
    await settleCallbacks();
    expect(fx.disposed).toBe(1);
    expect(fx.messages).toEqual([READY]);
    fx.dispatchMessage(BEGIN);
    expect(fx.bootstraps).toEqual([]);
  }

  // 3. Synthetic meta tag injected after PREPARED -> BEGIN fails closed and disposes prepared keys.
  {
    const fx = createRuntimeHarness();
    fx.dispatchMessage(PREPARE);
    fx.finishPrepare();
    await settleCallbacks();
    fx.metas.push(makeMeta(HOST_SOCKET_META, LOOPBACK_SOCKET));
    fx.dispatchMessage(BEGIN);
    expect(fx.disposed).toBe(1);
    expect(fx.bootstraps).toEqual([]);
  }

  // 4. Bridge replacement during active session -> onGrant fails closed and revokes session.
  {
    const fx = createRuntimeHarness();
    await fx.begin();
    fx.win.chrome = { webview: { ...fx.bridge } };
    fx.grant(1, 1_500);
    expect(fx.stops).toBe(1);
    expect(fx.messages.some((msg) => msg.startsWith('H2 GRANT '))).toBe(false);
  }

  // 5. Secure context lost during active session -> onInput fails closed and revokes session.
  {
    const fx = createRuntimeHarness();
    await fx.begin();
    fx.grant(1, 1_500);
    fx.firstFrameReady();
    fx.win.isSecureContext = false;
    fx.input({ type: 'release' });
    expect(fx.stops).toBe(1);
    expect(fx.messages.some((msg) => msg.startsWith('H2 INPUT '))).toBe(false);
  }

  // 6. Location tampered before frame timer -> requestFrame fails closed and revokes session.
  {
    const fx = createRuntimeHarness();
    await fx.begin();
    fx.grant(1, 1_500);
    fx.location.href = `${HOST_ORIGIN}/navigated.html`;
    fx.advance(100);
    expect(fx.stops).toBe(1);
    expect(fx.messages.some((msg) => msg.startsWith('H2 FRAME '))).toBe(false);
  }

  // 7. Framing compromised mid-encode -> current() fails closed, zeroes buffers, never sends frame.
  {
    const fx = createRuntimeHarness();
    await fx.begin();
    fx.grant(1, 1_500);
    fx.advance(100);
    fx.dispatchPixels(1, 1, WALL + 1_200);
    expect(fx.encodes).toHaveLength(1);
    fx.win.top = {};
    expect(fx.encodes[0]?.current()).toBe(false);
    const jpeg = Uint8Array.of(0xff, 0xd8, 0xff, 0xd9);
    fx.encodes[0]?.result.resolve(jpeg);
    await settleCallbacks();
    expect(fx.stops).toBe(1);
    expect(fx.frames).toEqual([]);
    expect(Array.from(jpeg)).toEqual([0, 0, 0, 0]);
    expect(Array.from(fx.encodes[0]?.copy ?? [])).toEqual([0, 0, 0, 0]);
  }

  // 8. Pin mutated before pixel delivery -> buffer released, no RELEASED posted, no encode, session revoked.
  {
    const fx = createRuntimeHarness();
    await fx.begin();
    fx.grant(1, 1_500);
    fx.advance(100);
    const buf = Uint8Array.of(10, 20, 30, 255).buffer;
    fx.metas[1]!.content = 'https://other.example.com';
    fx.dispatchPixels(1, 1, WALL + 1_200, buf);
    expect(fx.releases).toEqual([buf]);
    expect(fx.encodes).toHaveLength(0);
    expect(fx.stops).toBe(1);
    expect(fx.messages.some((msg) => msg.startsWith('H2 RELEASED '))).toBe(false);
  }

  // 9. Page identity goes stale during stop drain -> DRAINED cannot confirm stop.
  {
    const fx = createRuntimeHarness();
    await fx.begin();
    fx.dispatchMessage(STOP);
    fx.win.origin = 'null';
    fx.dispatchMessage(DRAINED);
    await expect(Promise.resolve(fx.stopResult)).resolves.toBe(false);
    fx.end(true);
    expect(fx.messages.some((msg) => msg.startsWith('H2 ENDED '))).toBe(false);
  }
});

test('blocks input until a released and sent frame has an authenticated paint ACK', async () => {
  const fx = createRuntimeHarness();
  await fx.begin();
  fx.grant(1, 1_500);
  fx.firstFrameReady();
  fx.input({ type: 'release' });
  expect(fx.messages.some((msg) => msg.startsWith('H2 INPUT '))).toBe(false);

  fx.advance(100);
  fx.dispatchPixels(1, 1, WALL + 1_000);
  expect(fx.messages.at(-1)).toBe(`H2 RELEASED ${RUN} 1`);
  fx.encodes[0]!.result.resolve(null);
  await settleCallbacks();
  fx.advance(100);
  fx.dispatchPixels(2, 1, WALL + 1_000);
  fx.skipNextSend();
  fx.encodes[1]!.result.resolve(Uint8Array.of(1, 2));
  await settleCallbacks();

  for (const frame of [3, 4]) {
    fx.advance(100);
    fx.dispatchPixels(frame, 1, WALL + 1_000);
    fx.encodes[frame - 1]!.result.resolve(Uint8Array.of(1, 2));
    await settleCallbacks();
  }
  expect(fx.frames).toHaveLength(2);
  expect(fx.messages.some((msg) => msg.startsWith('H2 PAINTED '))).toBe(false);
  expect(fx.acknowledge(2)).toBe(true);
  expect(fx.messages.at(-1)).toBe(`H2 PAINTED ${RUN} 1 4 2`);
  fx.input({ type: 'release' });
  expect(fx.messages.at(-1)).toMatch(/^H2 INPUT /);
  expect(fx.acknowledge(3)).toBe(true);
  expect(fx.messages.filter((msg) => msg.startsWith('H2 PAINTED '))).toHaveLength(1);
});

test('retires a late first ACK without enabling input and accepts a later live ACK after renewal', async () => {
  const fx = createRuntimeHarness();
  await fx.begin();
  fx.grant(1, 1_200);
  fx.advance(100);
  fx.dispatchPixels(1, 1, WALL + 175);
  fx.encodes[0]!.result.resolve(Uint8Array.of(1, 2));
  await settleCallbacks();
  fx.advance(76);
  fx.grant(2, 1_500);
  expect(fx.acknowledge(1)).toBe(true);
  fx.input({ type: 'release' });
  expect(fx.messages.some((msg) => /^H2 (INPUT|PAINTED) /.test(msg))).toBe(false);
  fx.advance(24);
  fx.dispatchPixels(2, 2, WALL + 1_000);
  fx.encodes[1]!.result.resolve(Uint8Array.of(1, 2));
  await settleCallbacks();
  fx.grant(3, 1_500);
  expect(fx.acknowledge(2)).toBe(true);
  expect(fx.messages.at(-1)).toBe(`H2 PAINTED ${RUN} 2 2 2`);
  fx.input({ type: 'release' });
  expect(fx.messages.at(-1)).toMatch(new RegExp(`^H2 INPUT ${RUN} 3 `));
});

test('failed paint delivery revokes and Stop during encoding waits for pixels to settle without a late send', async () => {
  const fx = createRuntimeHarness({ failsPost: (value) => value.startsWith('H2 PAINTED ') });
  await fx.begin();
  fx.grant(1, 1_500);
  fx.advance(100);
  fx.dispatchPixels(1, 1, WALL + 1_000);
  fx.encodes[0]!.result.resolve(Uint8Array.of(1, 2));
  await settleCallbacks();
  expect(fx.acknowledge(1)).toBe(false);
  expect(fx.stops).toBe(1);
  expect(await fx.stopResult).toBe(false);
  fx.input({ type: 'release' });
  expect(fx.messages.some((msg) => msg.startsWith('H2 INPUT '))).toBe(false);

  const stopping = createRuntimeHarness();
  await stopping.begin();
  stopping.grant(1, 1_500);
  stopping.advance(100);
  stopping.dispatchPixels(1, 1, WALL + 1_000);
  stopping.dispatchMessage(STOP);
  stopping.dispatchMessage(DRAINED);
  expect(stopping.encodes[0]!.current()).toBe(false);
  const jpeg = Uint8Array.of(1, 2);
  stopping.encodes[0]!.result.resolve(jpeg);
  await settleCallbacks();
  expect(await stopping.stopResult).toBe(true);
  expect(stopping.frames).toHaveLength(0);
  expect([...jpeg]).toEqual([0, 0]);
  expect(stopping.messages.some((msg) => msg.startsWith('H2 PAINTED '))).toBe(false);
});

test('forwards the exact bounded evidence after local revocation for both Stop initiators', async () => {
  await sodium.ready;
  const envelope = ' { "signature":"sig", "body":"body" }\n';
  const encoded = Buffer.from(envelope).toString('base64url');
  for (const initiator of ['host', 'viewer'] as const) {
    const fx = createRuntimeHarness();
    await fx.begin();
    expect(fx.evidence('MANIFEST', envelope)).toBe(true);
    if (initiator === 'host') fx.dispatchMessage(STOP);
    else fx.viewerStop();
    expect(fx.evidence('STOP', envelope)).toBe(true);
    fx.dispatchMessage(DRAINED);
    expect(fx.evidence('ENDED', envelope)).toBe(true);
    fx.end(true);
    expect(fx.messages.slice(-5)).toEqual([
      `H2 EVIDENCE ${RUN} MANIFEST ${encoded}`,
      `H2 DRAIN ${RUN} ${DRAIN}`,
      `H2 EVIDENCE ${RUN} STOP ${encoded}`,
      `H2 EVIDENCE ${RUN} ENDED ${encoded}`,
      `H2 ENDED ${RUN} 1`,
    ]);
  }

  const exact = createRuntimeHarness();
  await exact.begin();
  expect(exact.evidence('MANIFEST', 'é'.repeat(1_024))).toBe(true);
  expect(exact.messages.at(-1)).toBe(`H2 EVIDENCE ${RUN} MANIFEST ${Buffer.from('é'.repeat(1_024)).toString('base64url')}`);

  for (const rawText of ['', 'é'.repeat(1_025), 'x'.repeat(2_049)]) {
    const fx = createRuntimeHarness();
    await fx.begin();
    expect(fx.evidence('MANIFEST', rawText)).toBe(false);
    expect(await fx.stopResult).toBe(false);
    expect(fx.messages.some((msg) => msg.startsWith('H2 EVIDENCE '))).toBe(false);
  }
});

test('a native wake services only overdue work on this live run and records numeric timings', async () => {
  const fx = createRuntimeHarness();
  const wake = (n: number) => `H2 PULSE ${RUN} ${n}`;
  await fx.begin();
  fx.dispatchMessage(wake(1));
  expect(fx.pulses).toBe(0);
  fx.grant(1, 1_500);
  const delayed = fx.pendingTimer()!;
  fx.holdTimers(99);
  fx.dispatchMessage(wake(1), { source: {} });
  fx.dispatchMessage(wake(1).replace(RUN, 'f'.repeat(32)));
  fx.dispatchMessage(wake(1) + ' ');
  fx.dispatchMessage(wake(1_000_000));
  expect(fx.pulses).toBe(0);
  fx.dispatchMessage(wake(1));
  expect(fx.pulses).toBe(1);
  expect(fx.messages.some(m => m.startsWith('H2 FRAME'))).toBe(false);
  fx.holdTimers(220);
  fx.dispatchMessage(wake(2));
  expect(fx.messages.slice(-2)).toEqual([
    `H2 FRAME ${RUN} 1 1`, `H2 SAMPLE ${RUN} 2 40 51 12 9999 0 0 19 219 1 1 0`,
  ]);
  fx.dispatchMessage(`H2 IDLE ${RUN} 1 1`);
  delayed();
  fx.dispatchMessage(wake(2));
  fx.dispatchMessage(wake(1));
  expect(fx.pulses).toBe(2);
  expect(fx.messages.filter(m => m.startsWith('H2 FRAME'))).toHaveLength(1);
  fx.advance(100);
  expect(fx.messages.at(-1)).toBe(`H2 FRAME ${RUN} 1 2`);
  fx.dispatchMessage(STOP);
  fx.dispatchMessage(wake(4));
  expect(fx.pulses).toBe(2);
  expect(fx.stops).toBe(1);

  const expired = createRuntimeHarness();
  await expired.begin();
  expired.grant(1, 500);
  expired.holdTimers(500);
  expired.dispatchMessage(wake(2));
  expect(expired.pulses).toBe(0);
  expect(expired.messages.some(m => /^H2 (SAMPLE|FRAME)/.test(m))).toBe(false);
});

test('clears matching production idle pending frame and reschedules at 100ms without buffer, RELEASED, paint, or input', async () => {
  const fx = createRuntimeHarness();
  await fx.begin();
  fx.grant(1, 1_500);
  fx.advance(100);
  expect(fx.messages.at(-1)).toBe(`H2 FRAME ${RUN} 1 1`);

  fx.advance(25);
  fx.dispatchMessage(`H2 IDLE ${RUN} 1 1`);
  expect(fx.releases).toEqual([]);
  expect(fx.encodes).toHaveLength(0);
  expect(fx.frames).toEqual([]);
  expect(fx.messages.some((msg) => /^H2 (RELEASED|PAINTED|INPUT) /.test(msg))).toBe(false);
  expect(fx.messages.filter((msg) => msg.startsWith('H2 FRAME '))).toEqual([`H2 FRAME ${RUN} 1 1`]);

  // Idle never grants input privilege, even if transport reports firstFrameReady.
  fx.firstFrameReady();
  fx.input({ type: 'release' });
  expect(fx.messages.some((msg) => msg.startsWith('H2 INPUT '))).toBe(false);

  // Stale replay during the 100ms gap does not alter the reschedule deadline.
  fx.advance(50);
  fx.dispatchMessage(`H2 IDLE ${RUN} 1 1`);
  fx.advance(49);
  expect(fx.messages.filter((msg) => msg.startsWith('H2 FRAME '))).toEqual([`H2 FRAME ${RUN} 1 1`]);
  fx.advance(1);
  expect(fx.messages.filter((msg) => msg.startsWith('H2 FRAME '))).toEqual([
    `H2 FRAME ${RUN} 1 1`,
    `H2 FRAME ${RUN} 1 2`,
  ]);

  // Stale frame-1 idle or pixels cannot clear newer frame 2 or trigger RELEASED/encode.
  fx.dispatchMessage(`H2 IDLE ${RUN} 1 1`);
  const staleBuf = Uint8Array.of(1, 2, 3, 255).buffer;
  fx.dispatchPixels(1, 1, WALL + 1_000, staleBuf);
  expect(fx.releases).toEqual([staleBuf]);
  expect(fx.encodes).toHaveLength(0);
  expect(fx.messages.some((msg) => msg.startsWith('H2 RELEASED '))).toBe(false);
  fx.advance(200);
  expect(fx.messages.filter((msg) => msg.startsWith('H2 FRAME '))).toEqual([
    `H2 FRAME ${RUN} 1 1`,
    `H2 FRAME ${RUN} 1 2`,
  ]);

  // Another idle reschedules frame 3; real encrypted paint + ACK is still required for input.
  fx.dispatchMessage(`H2 IDLE ${RUN} 1 2`);
  fx.advance(100);
  expect(fx.messages.at(-1)).toBe(`H2 FRAME ${RUN} 1 3`);
  fx.input({ type: 'release' });
  expect(fx.messages.some((msg) => msg.startsWith('H2 INPUT '))).toBe(false);

  const liveBuf = Uint8Array.of(25, 50, 75, 255).buffer;
  fx.dispatchPixels(3, 1, WALL + 1_200, liveBuf);
  expect(fx.releases).toEqual([staleBuf, liveBuf]);
  expect(fx.messages.at(-1)).toBe(`H2 RELEASED ${RUN} 3`);
  fx.encodes[0]!.result.resolve(Uint8Array.of(1, 2));
  await settleCallbacks();
  expect(fx.frames).toEqual([[1, 2]]);
  expect(fx.acknowledge(1)).toBe(true);
  expect(fx.messages.at(-1)).toBe(`H2 PAINTED ${RUN} 1 3 1`);
  fx.input({ type: 'release' });
  expect(fx.messages.at(-1)).toBe(`H2 INPUT ${RUN} 1 release`);

  // A paint ACK after idle with no encrypted frame sent fails closed.
  const ackAfterIdle = createRuntimeHarness();
  await ackAfterIdle.begin();
  ackAfterIdle.grant(1, 1_500);
  ackAfterIdle.advance(100);
  ackAfterIdle.dispatchMessage(`H2 IDLE ${RUN} 1 1`);
  expect(ackAfterIdle.acknowledge(1)).toBe(false);
  expect(ackAfterIdle.stops).toBe(1);
  expect(await ackAfterIdle.stopResult).toBe(false);
  expect(ackAfterIdle.messages.some((msg) => /^H2 (RELEASED|PAINTED|INPUT) /.test(msg))).toBe(false);
});

test('enforces live current grant and original deadlines on production H2 IDLE across renewals and backpressure', async () => {
  // 1. Live lease renewal before original grant deadline accepts matching original grant idle and schedules next frame under renewed grant.
  {
    const fx = createRuntimeHarness();
    await fx.begin();
    fx.grant(1, 500);
    fx.advance(100);
    fx.advance(200);
    fx.grant(2, 1_500);
    fx.advance(50);
    fx.dispatchMessage(`H2 IDLE ${RUN} 2 1`);
    fx.advance(100);
    expect(fx.messages.filter((msg) => msg.startsWith('H2 FRAME '))).toEqual([`H2 FRAME ${RUN} 1 1`]);
    fx.dispatchMessage(`H2 IDLE ${RUN} 1 1`);
    fx.advance(100);
    expect(fx.messages.filter((msg) => msg.startsWith('H2 FRAME '))).toEqual([
      `H2 FRAME ${RUN} 1 1`,
      `H2 FRAME ${RUN} 2 2`,
    ]);
  }

  // 2. Lease renewal cannot revive an idle past the original grant monotonic deadline.
  {
    const fx = createRuntimeHarness();
    await fx.begin();
    fx.grant(1, 500);
    fx.advance(100);
    fx.advance(200);
    fx.grant(2, 1_500);
    fx.advance(200);
    fx.dispatchMessage(`H2 IDLE ${RUN} 1 1`);
    fx.advance(300);
    expect(fx.messages.filter((msg) => msg.startsWith('H2 FRAME '))).toEqual([`H2 FRAME ${RUN} 1 1`]);
  }

  // 3. Lease renewal cannot revive an idle past the original grant wall-clock deadline.
  {
    const fx = createRuntimeHarness();
    await fx.begin();
    fx.grant(1, 500);
    fx.advance(100);
    fx.advance(200);
    fx.grant(2, 1_500);
    fx.moveWall(200);
    fx.dispatchMessage(`H2 IDLE ${RUN} 1 1`);
    fx.advance(300);
    expect(fx.messages.filter((msg) => msg.startsWith('H2 FRAME '))).toEqual([`H2 FRAME ${RUN} 1 1`]);
  }

  // 4. Expired current grant without renewal rejects idle.
  {
    const fx = createRuntimeHarness();
    await fx.begin();
    fx.grant(1, 500);
    fx.advance(100);
    fx.advance(400);
    fx.dispatchMessage(`H2 IDLE ${RUN} 1 1`);
    fx.advance(300);
    expect(fx.messages.filter((msg) => msg.startsWith('H2 FRAME '))).toEqual([`H2 FRAME ${RUN} 1 1`]);
  }

  // 5. Backpressure during idle clears pending demand and defers the next H2 FRAME until backpressure clears.
  {
    const fx = createRuntimeHarness();
    await fx.begin();
    fx.grant(1, 1_500);
    fx.advance(100);
    fx.setBackpressure(true);
    fx.dispatchMessage(`H2 IDLE ${RUN} 1 1`);
    fx.advance(100);
    expect(fx.messages.filter((msg) => msg.startsWith('H2 FRAME '))).toEqual([`H2 FRAME ${RUN} 1 1`]);
    fx.setBackpressure(false);
    fx.advance(100);
    expect(fx.messages.filter((msg) => msg.startsWith('H2 FRAME '))).toEqual([
      `H2 FRAME ${RUN} 1 1`,
      `H2 FRAME ${RUN} 1 2`,
    ]);
  }
});

test('rejects malformed, non-canonical, wrong-identity, foreign-bridge, legacy, and non-productionProof H2 IDLE', async () => {
  expect(parseIdle(`H2 IDLE ${RUN} 1 1`)).toEqual({ run: RUN, grant: 1, frame: 1 });
  expect(parseIdle(`H2 IDLE ${RUN} ${Number.MAX_SAFE_INTEGER} ${Number.MAX_SAFE_INTEGER}`)).toEqual({
    run: RUN,
    grant: Number.MAX_SAFE_INTEGER,
    frame: Number.MAX_SAFE_INTEGER,
  });
  expect(parseHostCommand(`H2 IDLE ${RUN} 1 1`, LOOPBACK_SOCKET, WALL)).toBeNull();
  expect(parseProductionHostCommand(`H2 IDLE ${RUN} 1 1`, PINS, WALL)).toBeNull();

  const invalidIdleMessages: unknown[] = [
    null,
    undefined,
    123,
    { data: `H2 IDLE ${RUN} 1 1` },
    '',
    ` H2 IDLE ${RUN} 1 1`,
    `H2 IDLE ${RUN} 1 1 `,
    `H2 IDLE ${RUN} 1 1\n`,
    `H2 IDLE ${RUN} 1 1\r\n`,
    `H2  IDLE ${RUN} 1 1`,
    `H2 IDLE  ${RUN} 1 1`,
    `H2 IDLE ${RUN}  1 1`,
    `H2 IDLE ${RUN} 1  1`,
    `H2\tIDLE ${RUN} 1 1`,
    `H2\u00A0IDLE ${RUN} 1 1`,
    `H2 IDLE ${RUN} 1 1\u0000`,
    `H2 IDLE ${RUN} 1`,
    `H2 IDLE ${RUN} 1 1 extra`,
    `H2 IDLE ${RUN} 1 1 1`,
    `H2 IDLE ${RUN} 1 ${'1'.repeat(4_096)}`,
    `H2 IDLE ${RUN} 1 ${'1'.repeat(100)}`,
    `H2 IDLE ${RUN} 9007199254740992 1`,
    `H2 IDLE ${RUN} 1 9007199254740992`,
    `H2 IDLE ${RUN} 0 1`,
    `H2 IDLE ${RUN} 1 0`,
    `H2 IDLE ${RUN} 01 1`,
    `H2 IDLE ${RUN} 1 01`,
    `H2 IDLE ${RUN} +1 1`,
    `H2 IDLE ${RUN} -1 1`,
    `H2 IDLE ${RUN} 1.0 1`,
    `H2 IDLE ${'0'.repeat(32)} 1 1`,
    `H2 IDLE ${RUN.toUpperCase()} 1 1`,
    `H2 idle ${RUN} 1 1`,
    `h2 IDLE ${RUN} 1 1`,
    `H1 IDLE ${RUN} 1 1`,
  ];
  for (const candidate of invalidIdleMessages) {
    expect(parseIdle(candidate)).toBeNull();
  }

  const fx = createRuntimeHarness();
  await fx.begin();
  fx.grant(1, 2_000);
  fx.advance(100);
  for (const candidate of [
    ...invalidIdleMessages,
    `H2 IDLE ${ATTEMPT} 1 1`,
    `H2 IDLE ${RUN} 2 1`,
    `H2 IDLE ${RUN} 1 2`,
  ]) {
    fx.dispatchMessage(candidate);
  }
  fx.dispatchMessage(`H2 IDLE ${RUN} 1 1`, { source: {} });
  fx.dispatchMessage(`H2 IDLE ${RUN} 1 1`, { origin: VIEWER_PIN });
  fx.dispatchMessage(`H2 IDLE ${RUN} 1 1`, { origin: 'null' });
  fx.advance(300);
  expect(fx.stops).toBe(0);
  expect(fx.messages.filter((msg) => msg.startsWith('H2 FRAME '))).toEqual([`H2 FRAME ${RUN} 1 1`]);

  fx.dispatchMessage(`H2 IDLE ${RUN} 1 1`);
  fx.advance(100);
  expect(fx.messages.filter((msg) => msg.startsWith('H2 FRAME '))).toEqual([
    `H2 FRAME ${RUN} 1 1`,
    `H2 FRAME ${RUN} 1 2`,
  ]);

  // StaffTunnelHost without productionProof never accepts H2 IDLE.
  {
    let mono = 0;
    let timerSeq = 0;
    let callbacks: TunnelCallbacks | undefined;
    const timers = new Map<number, { due: number; callback: () => void }>();
    const messages: string[] = [];
    const prepared = deferred<PreparedTunnel>();
    const session: TunnelSession = {
      role: 'host',
      state: 'active',
      getSnapshot: () => ({
        role: 'host',
        state: 'active',
        manifestDigest: null,
        localLeaseSeq: 1,
        peerLeaseSeq: 1,
        localLeaseRemainingMs: 1,
        peerLeaseRemainingMs: 1,
        firstFrameReady: false,
        canSendFrame: true,
        canSendInput: false,
        end: null,
      }),
      sendFrame: () => true,
      sendInput: () => false,
      present: () => false,
      stop: () => {
        callbacks?.onCleanup?.();
      },
    };
    const host = new StaffTunnelHost({
      policy: createProductionHostPolicy(PINS),
      trusted: () => true,
      post: (message) => { messages.push(message); },
      release: () => {},
      prepare: () => prepared.promise,
      encode: async () => null,
      clock: () => ({ mono, wall: WALL + mono }),
      setTimer: (callback, delayMs) => {
        timers.set(++timerSeq, { due: mono + delayMs, callback });
        return timerSeq;
      },
      clearTimer: (timer) => { timers.delete(timer); },
      createNonce: () => DRAIN,
    });
    const advance = (milliseconds: number): void => {
      const goal = mono + milliseconds;
      for (;;) {
        const next = [...timers.entries()].sort((a, b) => a[1].due - b[1].due)[0];
        if (!next || next[1].due > goal) break;
        timers.delete(next[0]);
        mono = next[1].due;
        next[1].callback();
      }
      mono = goal;
    };

    host.announce();
    expect(messages).toEqual(['H2 READY']);
    host.receive(PREPARE);
    prepared.resolve({
      kx: token(6),
      sign: token(7),
      dispose: () => {},
      start: (_bootstrap, supplied) => {
        callbacks = supplied;
        return session;
      },
    });
    await settleCallbacks();
    host.receive(BEGIN);
    callbacks?.onGrant?.(1, 1_500);
    advance(100);
    expect(messages.filter((msg) => msg.startsWith('H2 FRAME '))).toEqual([`H2 FRAME ${RUN} 1 1`]);
    host.receive(`H2 IDLE ${RUN} 1 1`);
    advance(300);
    expect(messages.filter((msg) => msg.startsWith('H2 FRAME '))).toEqual([`H2 FRAME ${RUN} 1 1`]);
  }
});

test('never clears an active encode, stopped run, untrusted page, or rolled-back clock on H2 IDLE', async () => {
  // 1. Active encode cannot be cleared or superseded by H2 IDLE.
  {
    const fx = createRuntimeHarness();
    await fx.begin();
    fx.grant(1, 1_500);
    fx.advance(100);
    fx.dispatchPixels(1, 1, WALL + 1_200);
    expect(fx.encodes).toHaveLength(1);
    fx.dispatchMessage(`H2 IDLE ${RUN} 1 1`);
    fx.advance(300);
    expect(fx.messages.filter((msg) => msg.startsWith('H2 FRAME '))).toEqual([`H2 FRAME ${RUN} 1 1`]);
    expect(fx.encodes[0]!.current()).toBe(true);
    fx.encodes[0]!.result.resolve(Uint8Array.of(1, 2));
    await settleCallbacks();
    expect(fx.frames).toEqual([[1, 2]]);
    expect(fx.acknowledge(1)).toBe(true);
    expect(fx.messages.at(-1)).toBe(`H2 PAINTED ${RUN} 1 1 1`);
    fx.advance(100);
    expect(fx.messages.at(-1)).toBe(`H2 FRAME ${RUN} 1 2`);
  }

  // 2. Stopped run (host or viewer Stop) never treats H2 IDLE as live or schedules another frame.
  for (const initiator of ['host', 'viewer'] as const) {
    const fx = createRuntimeHarness();
    await fx.begin();
    fx.grant(1, 1_500);
    fx.advance(100);
    const done = initiator === 'host' ? (fx.dispatchMessage(STOP), fx.stopResult) : fx.viewerStop();
    fx.dispatchMessage(`H2 IDLE ${RUN} 1 1`);
    fx.advance(300);
    expect(fx.messages.filter((msg) => msg.startsWith('H2 FRAME '))).toEqual([`H2 FRAME ${RUN} 1 1`]);
    if (initiator === 'viewer') {
      // Pending frame was not cleared by H2 IDLE during stop, so a late buffer still releases cleanly.
      fx.dispatchPixels(1, 1, WALL + 2_000);
      expect(fx.messages.at(-1)).toBe(`H2 RELEASED ${RUN} 1`);
      expect(fx.encodes).toHaveLength(0);
    } else {
      expect(fx.releases).toHaveLength(0);
    }
    fx.dispatchMessage(DRAINED);
    await expect(Promise.resolve(done)).resolves.toBe(true);
    fx.end(true);
    expect(fx.messages.at(-1)).toBe(`H2 ENDED ${RUN} 1`);
  }

  // 3. Stop after an accepted idle cancels the pending 100ms reschedule timer and confirms cleanly.
  {
    const fx = createRuntimeHarness();
    await fx.begin();
    fx.grant(1, 1_500);
    fx.advance(100);
    fx.dispatchMessage(`H2 IDLE ${RUN} 1 1`);
    fx.dispatchMessage(STOP);
    fx.advance(300);
    expect(fx.messages.filter((msg) => msg.startsWith('H2 FRAME '))).toEqual([`H2 FRAME ${RUN} 1 1`]);
    fx.dispatchMessage(DRAINED);
    await expect(Promise.resolve(fx.stopResult)).resolves.toBe(true);
    fx.end(true);
    expect(fx.messages.at(-1)).toBe(`H2 ENDED ${RUN} 1`);
  }

  // 4. Untrusted page on H2 IDLE fails closed and revokes the active session.
  {
    const fx = createRuntimeHarness();
    await fx.begin();
    fx.grant(1, 1_500);
    fx.advance(100);
    fx.win.isSecureContext = false;
    fx.dispatchMessage(`H2 IDLE ${RUN} 1 1`);
    expect(fx.stops).toBe(1);
    await expect(Promise.resolve(fx.stopResult)).resolves.toBe(false);
    fx.advance(300);
    expect(fx.messages.filter((msg) => msg.startsWith('H2 FRAME '))).toEqual([`H2 FRAME ${RUN} 1 1`]);
  }

  // 5. Clock rollback observed on H2 IDLE fails closed and revokes the active session.
  {
    const fx = createRuntimeHarness();
    await fx.begin();
    fx.grant(1, 1_500);
    fx.advance(100);
    fx.moveWall(-500);
    fx.dispatchMessage(`H2 IDLE ${RUN} 1 1`);
    expect(fx.stops).toBe(1);
    await expect(Promise.resolve(fx.stopResult)).resolves.toBe(false);
    fx.advance(300);
    expect(fx.messages.filter((msg) => msg.startsWith('H2 FRAME '))).toEqual([`H2 FRAME ${RUN} 1 1`]);
  }
});

test('builds self-contained production bundle and strict manifest without synthetic markers or sourcemaps', async () => {
  const tempDir = await mkdtemp(join(tmpdir(), 'frontera-prod-host-'));
  try {
    const manifest = await buildStaffTunnelProductionHost(tempDir);
    const entries = (await readdir(tempDir)).sort();
    expect(entries).toEqual([PRODUCTION_HOST_MANIFEST_NAME, PRODUCTION_HOST_BUNDLE_NAME].sort());

    const jsBytes = await readFile(join(tempDir, PRODUCTION_HOST_BUNDLE_NAME));
    const jsText = jsBytes.toString('utf8');
    const manifestDisk = JSON.parse(await readFile(join(tempDir, PRODUCTION_HOST_MANIFEST_NAME), 'utf8')) as Record<string, unknown>;

    expect(manifestDisk).toEqual(manifest);
    expect(manifest.version).toBe(2);
    expect(manifest.purpose).toBe(PRODUCTION_HOST_PURPOSE);
    expect(manifest.js_file).toBe(PRODUCTION_HOST_BUNDLE_NAME);
    expect(manifest.source_page).toBe(HOST_PAGE);
    expect(manifest.viewer_origin_meta).toBe(PRODUCTION_VIEWER_ORIGIN_META);
    expect(manifest.host_socket_meta).toBe(PRODUCTION_HOST_SOCKET_META);
    expect(manifest.max_js_bytes).toBe(PRODUCTION_HOST_MAX_BYTES);
    expect(manifest.js_bytes).toBe(jsBytes.byteLength);
    expect(jsBytes.byteLength).toBeGreaterThan(0);
    expect(jsBytes.byteLength).toBeLessThanOrEqual(PRODUCTION_HOST_MAX_BYTES);
    expect(manifest.js_sha256).toBe(createHash('sha256').update(jsBytes).digest('hex'));

    expect(() => validateProductionHostManifest(manifestDisk, jsBytes)).not.toThrow();
    expect(() => validateProductionHostManifest({ ...manifestDisk, purpose: 'synthetic-staff-tunnel-host' }, jsBytes)).toThrow();
    expect(() => validateProductionHostManifest({ ...manifestDisk, js_sha256: '0'.repeat(64) }, jsBytes)).toThrow();
    expect(() => validateProductionHostManifest({ ...manifestDisk, extra: true }, jsBytes)).toThrow();

    expect(jsText).toContain(HOST_PAGE);
    expect(jsText).toContain(PRODUCTION_VIEWER_ORIGIN_META);
    expect(jsText).toContain(PRODUCTION_HOST_SOCKET_META);
    expect(jsText).toContain(READY);
    expect(jsText).not.toMatch(/sourceMappingURL=/i);
    expect(jsText).not.toContain(HOST_SOCKET_META);
    expect(jsText).not.toMatch(/synthetic-staff-tunnel-host/i);
    expect(jsText).not.toContain('SyntheticStaffTunnelHost');
    expect(jsText).not.toMatch(/\bsynthetic\b/i);
    expect(jsText).not.toMatch(/\b127\.0\.0\.1\b/);
    expect(jsText).not.toMatch(/__frontera|fault[_-]?hook|inject[_-]?fault/i);
  } finally {
    await rm(tempDir, { recursive: true, force: true });
  }
});
