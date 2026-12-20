import sodium from 'libsodium-wrappers-sumo';
import { type RemoteInput } from './input';
import { type Role } from './protocol';
/* staff-viewer:begin */
import { StaffLeaseClock } from './staff-lease-clock';
import { StaffRenewalReplies } from './staff-renewal-replies';
import { signConsole, directKeys, DirectStop } from './staff-console-proof';
import { DirectViewer, type DirectProfile, type DirectSurface } from './staff-direct';
import { DIRECT_PAYLOAD, Sender } from './staff-direct-contract';
import {
  CONSOLE_FIRST_PICTURE_MS, CONSOLE_LEASE_MS, CONSOLE_OUTSTANDING_MS, CONSOLE_VISIBLE_MS, type ConsoleMessage, decodeConsole, encodeConsole,
  offersQuality, offersTabMove, PAYLOAD_CONSOLE, tilesFit, verifyConsoleManifestPayload,
} from './staff-console-records';
import type { VerifiedLease } from './tunnel-records';
/* staff-viewer:end */
import {
  ACK_PACE_MS,
  CHALLENGE_PACE_MS,
  decodeFixedBase64Url,
  decodeFrameAckPayload,
  decodeFramePayload,
  decodeUtf8Strict,
  decodeValidatedInput,
  encodeFramePayload,
  encodeUtf8,
  encodeValidatedInput,
  FIRST_FRAME_BUDGET_MS,
  FRAME_ID_BYTES,
  hasExactKeys,
  INITIAL_JOIN_BUDGET_MS,
  isPlainRecord,
  isSafePositiveInt,
  MAX_AUTHORITY_BODY_BYTES,
  MAX_AUTHORITY_WIRE_BYTES,
  MAX_CONTROL_TEXT_CHARS,
  MAX_HARD_LIFETIME_MS,
  MAX_HOST_MEDIA_BYTES,
  MAX_LEASE_TTL_MS,
  MAX_VIEWER_MEDIA_BYTES,
  OUTSTANDING_FRAME_TIMEOUT_MS,
  parseCanonicalHttpsOrigin,
  parseCanonicalWssTarget,
  parseServerControlFrame,
  PATH_CONTROL,
  PATH_MEDIA,
  PURPOSE_STAFF,
  RecordKind,
  RecordStreamRx,
  RecordStreamTx,
  signJsonEnvelope,
  STOP_CONFIRM_BUDGET_MS,
  StreamDirection,
  toBase64Url,
  TYPE_CHALLENGE_RESPONSE,
  TYPE_ENDED,
  TYPE_LEASE,
  TYPE_MANIFEST,
  TYPE_STOP,
  TYPE_STOPPED,
  type VerifiedManifest,
  verifyEndedNoticePayload,
  verifyLeasePayload,
  verifyManifestPayload,
  verifySignedEnvelope,
  verifyStopNoticePayload,
  VISIBLE_FRAME_TIMEOUT_MS,
} from './tunnel-records';

export type { RemoteInput, Role };

export type TunnelState = 'joining' | 'active' | 'stopping' | 'stopped' | 'expired';

export interface TunnelTickets {
  readonly control: string;
  readonly media: string;
}

export interface TunnelBootstrap {
  readonly role: Role;
  readonly sid: string;
  readonly binding: string;
  readonly purpose: 'staff';
  readonly viewerOrigin: string;
  readonly hostOrigin: string;
  readonly sourceOrigin: string;
  readonly socketTarget: string;
  readonly authorityPublicKey: string;
  readonly hardExpiryMs: number;
  readonly tickets: TunnelTickets;
  /* staff-viewer:begin */
  readonly payload?: string; // Only of a session that follows the Windows screen.
  /* staff-viewer:end */
}

export interface TunnelFrame {
  readonly frameId: string;
  readonly sequence: number;
  readonly peerLeaseSequence: number;
  readonly jpeg: Uint8Array;
  readonly canPaint: () => boolean;
  readonly present: (paint: () => boolean) => boolean;
}

export interface TunnelEndStatus {
  readonly state: 'stopped' | 'expired';
  readonly reason: string;
  readonly confirmed: boolean;
  readonly signedEnded: boolean;
  readonly digest: string | null;
  readonly endedMs: number | null;
}

/* production-host:begin */
import { StaffFrameBudget } from './staff-frame-budget';

export type HostEvidenceKind = 'MANIFEST' | 'STOP' | 'ENDED';

interface HostProofCallbacks {
  readonly onEvidence: (kind: HostEvidenceKind, rawText: string) => boolean;
  readonly onFrameSent: (frameSeq: number) => boolean;
  readonly onFrameAcknowledged: (frameSeq: number) => boolean;
}
/* production-host:end */

export interface RenewalObservation {
  readonly source: 'viewer' | 'computer' | 'both' | 'late_reply';
  readonly elapsedMs: number;
  readonly windowMs: number;
  readonly viewer?: {
    readonly waiting: 'challenge' | 'timer' | 'reply';
    readonly sentMs: number;
    readonly peerMs: number;
    readonly displayGapMs: number;
    readonly queuedKiB: number;
    readonly hidden: boolean;
    readonly signedMs?: number;
    readonly replyMs?: number;
    readonly copiesUsed?: number;
  };
}

/* staff-viewer:begin */
// How a session that follows the Windows screen stood when it ended, whatever the reason. Milliseconds, and -1 for what never was.
// Only for whoever looks into it afterwards. Nothing is decided by these.
export interface ConsoleNumbers {
  readonly localLeaseMs: number; // What was left of the two signed leases.
  readonly peerLeaseMs: number;
  readonly askedMs: number; // Since this viewer asked for its last renewal,
  readonly replyMs: number; // how long the last answer took,
  readonly peerMs: number; // and since the computer's last renewal came.
  readonly screenMs: number; // Since the screen was announced, and since its last picture came and was painted.
  readonly receivedMs: number;
  readonly paintedMs: number;
  readonly displayGapMs: number;
  readonly queuedKiB: number;
  readonly copiesUsed: number;
  readonly hidden: boolean;
}
/* staff-viewer:end */

export interface TunnelCallbacks {
  readonly staffViewer?: true;
  /* staff-viewer:begin */
  // Chosen before connecting, never guessed. The bootstrap and the signed manifest must then both name frontera_console_v2, and
  // every picture, answer and input record carries it: screens that change, one picture at a time. Without it this client works as
  // it always has, and refuses a bootstrap or manifest that names a payload.
  // `onRenewed` tells when this viewer got its own lease renewed, on the clock of performance.now(). The host gets it right after that.
  readonly staffConsole?: { readonly direct?: DirectSurface; readonly profile?: DirectProfile; readonly onMessage: (message: ConsoleMessage) => void; readonly onRenewed?: (at: number, delay: number) => void };
  /* staff-viewer:end */
  readonly onActive?: () => void;
  readonly onGrant?: (sequence: number, ttlRemainingMs: number) => void;
  readonly onFrame?: (frame: TunnelFrame) => boolean | void | Promise<boolean | void>;
  readonly onInput?: (input: RemoteInput) => void;
  readonly onCleanup?: (trigger?: string, renewal?: RenewalObservation, numbers?: ConsoleNumbers) => boolean | void | Promise<boolean | void>;
  readonly onEnd?: (status: TunnelEndStatus) => void;
  /* production-host:begin */
  readonly hostProof?: HostProofCallbacks;
  /* production-host:end */
}

export interface TunnelSnapshot {
  readonly role: Role;
  readonly state: TunnelState;
  readonly manifestDigest: string | null;
  readonly localLeaseSeq: number;
  readonly peerLeaseSeq: number;
  readonly localLeaseRemainingMs: number;
  readonly peerLeaseRemainingMs: number;
  readonly firstFrameReady: boolean;
  readonly canSendFrame: boolean;
  /* production-host:begin */
  readonly frameBudgetBytes?: number;
  /* production-host:end */
  readonly canSendInput: boolean;
  readonly end: TunnelEndStatus | null;
}

export interface TunnelSession {
  readonly role: Role;
  readonly state: TunnelState;
  readonly getSnapshot: () => TunnelSnapshot;
  /* production-host:begin */
  readonly serviceHostTimers?: () => {
    localAge: number; peerAge: number; sentAge: number; ackAge: number;
    queuedKiB: number; frameKiB: number; lateMs: number; pending: number;
  } | null;
  /* production-host:end */
  readonly stop: () => void;
  readonly sendFrame: (jpegBytes: Uint8Array) => boolean;
  readonly sendInput: (input: RemoteInput) => boolean;
  /* staff-viewer:begin */
  // `at` is when the technician did it, on the clock of performance.now(). Without it, now.
  readonly releaseFailed?: () => void;
  readonly sendConsole?: (message: ConsoleMessage, at?: number) => boolean;
  /* staff-viewer:end */
  readonly present: (frameId: string, paint: () => boolean) => boolean;
}

export interface PreparedTunnel {
  readonly kx: string;
  readonly sign: string;
  readonly start: (bootstrap: TunnelBootstrap, callbacks?: TunnelCallbacks) => TunnelSession;
  readonly dispose: () => void;
}

const MAX_CONTROL_BUFFERED_BYTES = 65_536;
const MAX_HOST_BUFFERED_BYTES = 1_048_576;
const MAX_VIEWER_BUFFERED_BYTES = 262_144;
const MAX_UNACKED_HOST_FRAMES = 16;
/* production-host:begin */
export { MAX_UNACKED_HOST_FRAMES };
/* production-host:end */
const MAX_PRE_READY_PACKETS = 4;
const MAX_PRE_READY_PACKET_BYTES = 2_048;
const MAX_PRE_READY_TOTAL_BYTES = 4_096;

const BOOTSTRAP_KEYS = [
  'role',
  'sid',
  'binding',
  'purpose',
  'viewerOrigin',
  'hostOrigin',
  'sourceOrigin',
  'socketTarget',
  'authorityPublicKey',
  'hardExpiryMs',
  'tickets',
] as const;

const TICKET_KEYS = ['control', 'media'] as const;

const EXPIRY_REASONS = new Set([
  'join_timeout',
  'first_frame_timeout',
  'progress_timeout',
  'lease_expired',
  'hard_expiry',
  'lane_dropped',
]);

type TimerHandle = ReturnType<typeof setTimeout> | null;

interface ValidatedBootstrap {
  readonly role: Role;
  readonly sid: string;
  readonly binding: string;
  readonly viewerOrigin: string;
  readonly hostOrigin: string;
  readonly authorityPublicKeyB64: string;
  readonly authorityPublicKeyBytes: Uint8Array;
  readonly hardExpiryMs: number;
  readonly startWallMs: number;
  readonly startMonoMs: number;
  readonly hardExpiryMonoDeadline: number;
  readonly controlUrl: string;
  readonly mediaUrl: string;
  readonly controlTicket: string;
  readonly mediaTicket: string;
}

interface InflightChallenge {
  readonly seq: number;
  readonly nonce: string;
  readonly sentMonoMs: number;
  /* staff-viewer:begin */
  readonly sentWallMs: number;
  /* staff-viewer:end */
}

interface PendingStopChallenge {
  readonly challenge: string;
  readonly deadlineMs: number;
  readonly monoDeadline: number;
}

interface SentFrameEntry {
  readonly nonce: Uint8Array;
  readonly sentMonoMs: number;
  /* production-host:begin */
  readonly wireBytes: number;
  /* production-host:end */
}

interface ViewerFrameCandidate {
  readonly frameId: string;
  readonly frameIdBytes: Uint8Array;
  readonly frameSeq: number;
  readonly leaseSeq: number;
  readonly jpeg: Uint8Array;
  readonly receivedMonoMs: number;
}

interface ActiveViewerFrame extends ViewerFrameCandidate {
  settled: boolean;
  painting: boolean;
}

/* staff-viewer:begin */
// A signed lease of a session that follows the Windows screen may last longer, so that a line can fall silent for some seconds.
// Everything else about it is checked as for every other.
function verifyConsoleLeasePayload(parsed: Record<string, unknown>, ...rest: Tail<Parameters<typeof verifyLeasePayload>>): VerifiedLease | null {
  const { ttlMs } = parsed;
  if (!isSafePositiveInt(ttlMs) || ttlMs > CONSOLE_LEASE_MS) return null;
  const lease = verifyLeasePayload({ ...parsed, ttlMs: Math.min(ttlMs, MAX_LEASE_TTL_MS) }, ...rest);
  return lease && { ...lease, ttlMs };
}
type Tail<T extends unknown[]> = T extends [unknown, ...infer Rest] ? Rest : never;
/* staff-viewer:end */

function copyToArrayBuffer(bytes: Uint8Array): ArrayBuffer {
  const buffer = new ArrayBuffer(bytes.byteLength);
  new Uint8Array(buffer).set(bytes);
  return buffer;
}

function isPromiseLike<T>(value: unknown): value is PromiseLike<T> {
  return (
    (typeof value === 'object' || typeof value === 'function') &&
    value !== null &&
    typeof (value as { then?: unknown }).then === 'function'
  );
}

function validateBootstrapUpFront(
  expectedRole: Role,
  localKxPublic: Uint8Array,
  localSignPublic: Uint8Array,
  bootstrap: TunnelBootstrap,
  callbacks: TunnelCallbacks | undefined,
): ValidatedBootstrap {
  /* staff-viewer:begin */
  if (expectedRole === 'viewer' && callbacks?.staffConsole) {
    const { payload, ...plain } = bootstrap;
    if (payload !== (callbacks.staffConsole.direct ? DIRECT_PAYLOAD : PAYLOAD_CONSOLE)) throw new Error('Not a session that follows the Windows screen');
    bootstrap = plain;
  }
  /* staff-viewer:end */
  if (globalThis.isSecureContext === false) {
    throw new Error('Tunnel requires a secure context');
  }
  if (!hasExactKeys(bootstrap, BOOTSTRAP_KEYS)) {
    throw new Error('Malformed tunnel bootstrap');
  }
  if (callbacks !== undefined && !isPlainRecord(callbacks)) {
    throw new Error('Malformed tunnel callbacks');
  }
  if (bootstrap.role !== expectedRole) {
    throw new Error('Bootstrap role mismatch');
  }
  if (bootstrap.purpose !== PURPOSE_STAFF) {
    throw new Error('Invalid tunnel purpose');
  }

  const sidBytes = decodeFixedBase64Url(bootstrap.sid, 16, true);
  if (!sidBytes) {
    throw new Error('Invalid session identifier');
  }
  sodium.memzero(sidBytes);

  const bindingBytes = decodeFixedBase64Url(bootstrap.binding, 32, true);
  if (!bindingBytes) {
    throw new Error('Invalid session binding');
  }
  sodium.memzero(bindingBytes);

  const authorityPublicKeyBytes = decodeFixedBase64Url(
    bootstrap.authorityPublicKey,
    sodium.crypto_sign_PUBLICKEYBYTES,
    true,
  );
  if (
    !authorityPublicKeyBytes ||
    sodium.memcmp(authorityPublicKeyBytes, localKxPublic) ||
    sodium.memcmp(authorityPublicKeyBytes, localSignPublic)
  ) {
    throw new Error('Invalid authority public key');
  }

  const viewerUrl = parseCanonicalHttpsOrigin(bootstrap.viewerOrigin);
  const hostUrl = parseCanonicalHttpsOrigin(bootstrap.hostOrigin);
  const sourceUrl = parseCanonicalHttpsOrigin(bootstrap.sourceOrigin);
  const targetUrl = parseCanonicalWssTarget(bootstrap.socketTarget);
  if (!viewerUrl || !hostUrl || !sourceUrl || !targetUrl || viewerUrl.origin === hostUrl.origin) {
    throw new Error('Invalid canonical tunnel origins');
  }

  const currentLocationOrigin = globalThis.location?.origin;
  if (typeof currentLocationOrigin !== 'string' || currentLocationOrigin !== sourceUrl.origin) {
    throw new Error('Current location origin mismatch');
  }

  if (expectedRole === 'viewer') {
    if (sourceUrl.origin !== viewerUrl.origin || targetUrl.host !== viewerUrl.host) {
      throw new Error('Viewer must be same-origin');
    }
  } else if (sourceUrl.origin !== hostUrl.origin) {
    throw new Error('Host origin mismatch');
  }

  const controlUrl = `${targetUrl.origin}${PATH_CONTROL}`;
  const mediaUrl = `${targetUrl.origin}${PATH_MEDIA}`;
  const parsedControl = new URL(controlUrl);
  const parsedMedia = new URL(mediaUrl);
  if (
    parsedControl.protocol !== 'wss:' ||
    parsedControl.username !== '' ||
    parsedControl.password !== '' ||
    parsedControl.host !== targetUrl.host ||
    parsedControl.pathname !== PATH_CONTROL ||
    parsedControl.search !== '' ||
    parsedControl.hash !== '' ||
    parsedControl.href !== controlUrl ||
    parsedMedia.protocol !== 'wss:' ||
    parsedMedia.username !== '' ||
    parsedMedia.password !== '' ||
    parsedMedia.host !== targetUrl.host ||
    parsedMedia.pathname !== PATH_MEDIA ||
    parsedMedia.search !== '' ||
    parsedMedia.hash !== '' ||
    parsedMedia.href !== mediaUrl
  ) {
    throw new Error('Invalid tunnel WebSocket endpoints');
  }

  const startWallMs = Date.now();
  const startMonoMs = performance.now();
  if (
    !isSafePositiveInt(bootstrap.hardExpiryMs) ||
    bootstrap.hardExpiryMs <= startWallMs ||
    bootstrap.hardExpiryMs - startWallMs > MAX_HARD_LIFETIME_MS
  ) {
    throw new Error('Invalid session hard expiry');
  }

  if (!hasExactKeys(bootstrap.tickets, TICKET_KEYS)) {
    throw new Error('Malformed lane tickets');
  }
  const rawControlTicket = decodeFixedBase64Url(bootstrap.tickets.control, 32, false);
  const rawMediaTicket = decodeFixedBase64Url(bootstrap.tickets.media, 32, false);
  if (!rawControlTicket || !rawMediaTicket || bootstrap.tickets.control === bootstrap.tickets.media) {
    if (rawControlTicket) sodium.memzero(rawControlTicket);
    if (rawMediaTicket) sodium.memzero(rawMediaTicket);
    throw new Error('Invalid lane tickets');
  }
  sodium.memzero(rawControlTicket);
  sodium.memzero(rawMediaTicket);

  return {
    role: expectedRole,
    sid: bootstrap.sid,
    binding: bootstrap.binding,
    viewerOrigin: viewerUrl.origin,
    hostOrigin: hostUrl.origin,
    authorityPublicKeyB64: bootstrap.authorityPublicKey,
    authorityPublicKeyBytes,
    hardExpiryMs: bootstrap.hardExpiryMs,
    startWallMs,
    startMonoMs,
    hardExpiryMonoDeadline: startMonoMs + (bootstrap.hardExpiryMs - startWallMs),
    controlUrl,
    mediaUrl,
    controlTicket: bootstrap.tickets.control,
    mediaTicket: bootstrap.tickets.media,
  };
}

export async function prepareTunnel(role: Role): Promise<PreparedTunnel> {
  await sodium.ready;
  if (role !== 'viewer' && role !== 'host') {
    throw new Error('Invalid tunnel role');
  }
  if (globalThis.isSecureContext === false) {
    throw new Error('Tunnel requires a secure context');
  }

  let kxPair = sodium.crypto_kx_keypair();
  let signPair = sodium.crypto_sign_keypair();
  while (
    sodium.is_zero(kxPair.publicKey) ||
    sodium.is_zero(signPair.publicKey) ||
    sodium.memcmp(kxPair.publicKey, signPair.publicKey)
  ) {
    sodium.memzero(kxPair.privateKey);
    sodium.memzero(signPair.privateKey);
    kxPair = sodium.crypto_kx_keypair();
    signPair = sodium.crypto_sign_keypair();
  }

  const localKxPublic = new Uint8Array(kxPair.publicKey);
  const localSignPublic = new Uint8Array(signPair.publicKey);
  let heldKxSecret: Uint8Array | null = new Uint8Array(kxPair.privateKey);
  let heldSignSecret: Uint8Array | null = new Uint8Array(signPair.privateKey);
  sodium.memzero(kxPair.privateKey);
  sodium.memzero(signPair.privateKey);

  const localKxB64 = toBase64Url(localKxPublic);
  const localSignB64 = toBase64Url(localSignPublic);
  let consumed = false;

  const wipeHeldSecrets = (): void => {
    if (heldKxSecret) {
      sodium.memzero(heldKxSecret);
      heldKxSecret = null;
    }
    if (heldSignSecret) {
      sodium.memzero(heldSignSecret);
      heldSignSecret = null;
    }
  };

  const start = (bootstrap: TunnelBootstrap, callbacks?: TunnelCallbacks): TunnelSession => {
    if (consumed || !heldKxSecret || !heldSignSecret) {
      wipeHeldSecrets();
      throw new Error('Prepared tunnel can only be started once');
    }
    consumed = true;

    let validated: ValidatedBootstrap;
    try {
      validated = validateBootstrapUpFront(role, localKxPublic, localSignPublic, bootstrap, callbacks);
    } catch (err) {
      wipeHeldSecrets();
      throw err;
    }

    const sessionKxSecret = heldKxSecret;
    const sessionSignSecret = heldSignSecret;
    heldKxSecret = null;
    heldSignSecret = null;

    return runTunnelSession(
      validated,
      localKxPublic,
      localKxB64,
      localSignB64,
      sessionKxSecret,
      sessionSignSecret,
      callbacks ?? {},
    );
  };

  const dispose = (): void => {
    consumed = true;
    wipeHeldSecrets();
  };

  return Object.freeze({
    kx: localKxB64,
    sign: localSignB64,
    start,
    dispose,
  });
}

function runTunnelSession(
  cfg: ValidatedBootstrap,
  localKxPublic: Uint8Array,
  localKxB64: string,
  localSignB64: string,
  initialKxSecret: Uint8Array,
  initialSignSecret: Uint8Array,
  callbacks: TunnelCallbacks,
): TunnelSession {
  const role = cfg.role;
  const peerRole: Role = role === 'viewer' ? 'host' : 'viewer';
  const outboundDirection = role === 'viewer' ? StreamDirection.ViewerToHost : StreamDirection.HostToViewer;
  const inboundDirection = role === 'viewer' ? StreamDirection.HostToViewer : StreamDirection.ViewerToHost;
  const outboundMaxBytes = role === 'host' ? MAX_HOST_MEDIA_BYTES : MAX_VIEWER_MEDIA_BYTES;
  const inboundMaxBytes = role === 'host' ? MAX_VIEWER_MEDIA_BYTES : MAX_HOST_MEDIA_BYTES;
  const maxMediaBufferedBytes = role === 'host' ? MAX_HOST_BUFFERED_BYTES : MAX_VIEWER_BUFFERED_BYTES;

  let kxSecret: Uint8Array | null = initialKxSecret;
  let signSecret: Uint8Array | null = initialSignSecret;
  let sharedRx: Uint8Array | null = null;
  let sharedTx: Uint8Array | null = null;
  let controlTicket: string | null = cfg.controlTicket;
  let mediaTicket: string | null = cfg.mediaTicket;

  const joinMonoDeadline = Math.min(cfg.startMonoMs + INITIAL_JOIN_BUDGET_MS, cfg.hardExpiryMonoDeadline);
  let firstFrameMonoDeadline = 0;
  let stopWindowMonoDeadline = 0;

  let state: TunnelState = 'joining';
  let terminal = false;
  let revokeGeneration = 0;
  let initialStopReason = 'stop_unconfirmed';
  let endStatus: TunnelEndStatus | null = null;

  const getState = (): TunnelState => state;
  const isTerminal = (): boolean => terminal;
  const isStoppingOrTerminal = (): boolean => terminal || state === 'stopping';

  let controlWs: WebSocket | null = null;
  let mediaWs: WebSocket | null = null;
  let mediaAdmittedSent = false;

  const isSocketOpen = (ws: WebSocket | null): ws is WebSocket =>
    ws !== null && ws.readyState === WebSocket.OPEN;
  const areBothSocketsOpen = (): boolean => isSocketOpen(controlWs) && isSocketOpen(mediaWs);

  let manifest: VerifiedManifest | null = null;
  let serverReadyReceived = false;
  let stopNoticeReceived = false;
  let endedNoticeReceived = false;

  let firstChallengeSent = false;
  let lastChallengeSentMonoMs = 0;
  let lastSentChallengeSeq = 0;
  let scheduledNonce: string | null = null;
  let inflightChallenge: InflightChallenge | null = null;
  let drainingChallenge: InflightChallenge | null = null;
  const seenChallengeNonces = new Set<string>();
  const seenPeerLeaseNonces = new Set<string>();

  let hasLocalLease = false;
  let hadLocalLeaseOrDrained = false;
  let localLeaseSeq = 0;
  let lastAcceptedOrDrainedLeaseSeq = 0;
  let localLeaseMonoDeadline = 0;
  let localLeaseWallDeadline = 0;
  let currentLocalLeaseWire: string | null = null;

  let hasPeerLease = false;
  let peerLeaseSeq = 0;
  let peerLeaseMonoDeadline = 0;
  let peerLeaseWallDeadline = 0;
  /* staff-viewer:begin */
  // The relay accepts four responses per second. Leave a scheduling margin
  // above 250 ms and keep one real authority challenge outstanding at most.
  const viewerPaceMs = 260;
  // When only the control lane was silent, everything that came over the other one meanwhile comes again. So it remembers as many as
  // the longest lease has room for.
  const paired = role === 'viewer' && callbacks.staffViewer
    ? new StaffRenewalReplies(callbacks.staffConsole ? Math.ceil(CONSOLE_LEASE_MS / viewerPaceMs) + 1 : 16) : null;
  let signedMs = 0;
  let replyMs = 0;
  let copiesUsed = 0;
  let viewerTick: number | null = null;
  let lastDisplayAt = 0;
  let worstDisplayGap = 0;
  let viewerClock: StaffLeaseClock | null = null;
  let lastLocalCommit = 0;
  let lastPeerCommit = 0;
  let renewalObservation: RenewalObservation | undefined;
  const staffConsole = role === 'viewer' ? callbacks.staffConsole : undefined;
  const direct = staffConsole?.direct;
  let viewer: DirectViewer | undefined, evidence: DirectStop | undefined;
  let directTick: ReturnType<typeof setInterval> | undefined;
  let clearDirect: Promise<boolean> | undefined;
  let directCleanup = Promise.resolve(true);
  let directStopAt = 0;
  let inertTimer: ReturnType<typeof setTimeout> | undefined;
  const knownHost = new Map<number, {mono:number; wall:number}>();
  let localGrant = 0, peerGrant = 0, untilMono = Infinity, untilWall = Infinity;
  let lastDirectWall = cfg.startWallMs, lastDirectMono = cfg.startMonoMs;
  const endDirect = () => {
    clearInterval(directTick);
    knownHost.clear();
    return clearDirect ??= viewer?.close() ?? Promise.resolve(false);
  };
  let consoleGeneration = 0;
  let consoleMapping = 0; // Zero between screens.
  let consoleScreen: Extract<ConsoleMessage, { op: 'screen' }> | null = null;
  let consoleQuality = false;
  let consoleMovement = false, tabRequested = false;
  let consoleScreenAt: number | null = null;
  let consoleReceivedAt: number | null = null; // Of the picture that waits for its answer.
  let consoleLastAt: number | null = null; // Of the last picture, answered or not.
  let consolePaintedAt: number | null = null;
  let consoleAsked = false; // For a new beginning of this screen. Its pictures count for nothing any more.
  let consoleNumbers: ConsoleNumbers | undefined;
  type ConsolePicture = Pick<Extract<ConsoleMessage, { op: 'ack' }>, 'generation' | 'mapping' | 'frame'>;
  let consoleReceived: ConsolePicture | null = null; // The last picture of this screen, answered or not.
  let consoleShown: ConsolePicture | null = null; // The last one that was acknowledged. Input names this one.
  let consoleLeft: ConsolePicture | null = null; // The last one of the screen before, until it is cleared.
  const isPicture = (message: ConsolePicture, picture: ConsolePicture | null): boolean => picture !== null &&
    message.generation === picture.generation && message.mapping === picture.mapping && message.frame.every((byte, at) => byte === picture.frame[at]);
  // The numbers at the first moment of the end. Afterwards the leases and the sockets are gone.
  const noteConsoleEnd = (): void => {
    if (!staffConsole || consoleNumbers) return;
    const now = performance.now();
    const bounded = (ms: number) => Math.max(0, Math.min(99_999, Math.round(ms)));
    const since = (at: number | null) => at === null ? -1 : bounded(now - at);
    consoleNumbers = {
      localLeaseMs: hasLocalLease ? bounded(localRemainingMs()) : -1, peerLeaseMs: hasPeerLease ? bounded(peerRemainingMs()) : -1,
      askedMs: since(firstChallengeSent ? lastChallengeSentMonoMs : null), replyMs: hasLocalLease ? replyMs : -1, peerMs: since(hasPeerLease ? lastPeerCommit : null),
      screenMs: since(consoleScreenAt), receivedMs: since(consoleLastAt), paintedMs: since(consolePaintedAt),
      displayGapMs: viewerTick === null ? -1 : bounded(Math.max(worstDisplayGap, now - lastDisplayAt)),
      queuedKiB: bounded(Math.ceil(((controlWs?.bufferedAmount ?? 0) + (mediaWs?.bufferedAmount ?? 0)) / 1024)),
      copiesUsed, hidden: typeof document !== 'undefined' && document.hidden,
    };
  };
  // Which of the limits for pictures has passed.
  const lateConsolePicture = (): string => consoleAsked ? 'resync_timeout' : consoleReceivedAt !== null ? 'frame_timeout' :
    consolePaintedAt === null ? 'first_frame_timeout' : 'picture_stale';
  // Keep the first observation local to the viewer. These values do not
  // participate in any deadline, signed outcome or network message.
  const observeRenewal = (source: RenewalObservation['source'], now: number, start: number, until: number): void => {
    if (role !== 'viewer' || !callbacks.staffViewer || renewalObservation) return;
    const bounded = (ms: number) => Math.max(0, Math.min(9999, Math.round(ms)));
    renewalObservation = {
      source,
      elapsedMs: Math.max(0, Math.round(now - start)),
      windowMs: Math.max(0, Math.round(until - start)),
      ...(viewerTick === null ? {} : { viewer: {
        waiting: inflightChallenge ? 'reply' : scheduledNonce !== null ? 'timer' : 'challenge',
        signedMs, replyMs, copiesUsed,
        sentMs: bounded(now - lastChallengeSentMonoMs),
        peerMs: hasPeerLease ? bounded(now - lastPeerCommit) : 9999,
        displayGapMs: bounded(Math.max(worstDisplayGap, now - lastDisplayAt)),
        queuedKiB: bounded(Math.ceil(((controlWs?.bufferedAmount ?? 0) + (mediaWs?.bufferedAmount ?? 0)) / 1024)),
        hidden: document.hidden,
      } }),
    };
  };
  /* staff-viewer:end */
  let lastEmittedGrantSeq = 0;
  /* production-host:begin */
  // A delayed viewer reply can leave less than one coalesced 400 ms host
  // interval in a paired grant. Keep both staff lanes below four replies/s.
  const hostPaceMs = 260;
  let grantedLocalSeq = 0;
  let grantedPeerSeq = 0;
  let hostLocalAt = 0;
  let hostPeerAt = 0;
  let peakPaceDelay = 0;
  const frameBudget = role === 'host' && callbacks.hostProof ? new StaffFrameBudget() : null;
  /* production-host:end */

  let txStream: RecordStreamTx | null = null;
  let rxStream: RecordStreamRx | null = null;
  let localReadySent = false;
  let peerReadyReceived = false;
  const preReadyMediaQueue: Uint8Array[] = [];
  let preReadyMediaBytes = 0;

  let lastSentFrameSeq = 0;
  let lastAckedFrameSeq = 0;
  let hostFirstFrameAcked = false;
  let firstFrameAckedMonoMs = 0;
  let lastHostAckMonoMs = 0;
  const sentFrames = new Map<number, SentFrameEntry>();

  let expectedRxFrameSeq = 1;
  let viewerFirstFramePainted = false;
  let lastViewerPaintMonoMs = 0;
  let unpaintedSinceMonoMs: number | null = null;
  let inFlightFrame: ActiveViewerFrame | null = null;
  let pendingFrame: ViewerFrameCandidate | null = null;
  let lastAckSentMonoMs = -ACK_PACE_MS;
  let pendingAckFrameIdBytes: Uint8Array | null = null;
  let pendingAckSinceMonoMs: number | null = null;

  let cleanupInvoked = false;
  let hostCleanupConfirmed = false;
  let cleanupFailed = false;
  let pendingStopChallenge: PendingStopChallenge | null = null;
  let stopConfirmationSent = false;

  let hardExpiryTimer: TimerHandle = null;
  let joinTimer: TimerHandle = null;
  let firstFrameTimer: TimerHandle = null;
  let frameLivenessTimer: TimerHandle = null;
  let localLeaseTimer: TimerHandle = null;
  let peerLeaseTimer: TimerHandle = null;
  let challengePaceTimer: TimerHandle = null;
  let ackPaceTimer: TimerHandle = null;
  let stopWindowTimer: TimerHandle = null;

  const lifecycleAbort = new AbortController();

  const clearTimer = (timer: TimerHandle): null => {
    if (timer !== null) clearTimeout(timer);
    return null;
  };

  const clearOperationalTimers = (): void => {
    /* staff-viewer:begin */
    if (viewerTick !== null) cancelAnimationFrame(viewerTick);
    viewerTick = null;
    /* staff-viewer:end */
    joinTimer = clearTimer(joinTimer);
    firstFrameTimer = clearTimer(firstFrameTimer);
    frameLivenessTimer = clearTimer(frameLivenessTimer);
    localLeaseTimer = clearTimer(localLeaseTimer);
    peerLeaseTimer = clearTimer(peerLeaseTimer);
    challengePaceTimer = clearTimer(challengePaceTimer);
    ackPaceTimer = clearTimer(ackPaceTimer);
  };

  const clearAllTimers = (): void => {
    clearOperationalTimers();
    hardExpiryTimer = clearTimer(hardExpiryTimer);
    stopWindowTimer = clearTimer(stopWindowTimer);
  };

  const zeroKxAndSessionSecrets = (): void => {
    if (kxSecret) {
      sodium.memzero(kxSecret);
      kxSecret = null;
    }
    if (sharedRx) {
      sodium.memzero(sharedRx);
      sharedRx = null;
    }
    if (sharedTx) {
      sodium.memzero(sharedTx);
      sharedTx = null;
    }
  };

  const zeroSignSecret = (): void => {
    if (signSecret) {
      sodium.memzero(signSecret);
      signSecret = null;
    }
  };

  const zeroSentFrames = (): void => {
    for (const entry of sentFrames.values()) {
      sodium.memzero(entry.nonce);
    }
    sentFrames.clear();
  };

  const hardRemainingMs = (nowMono = performance.now(), nowWall = Date.now()): number => {
    return Math.min(cfg.hardExpiryMs - nowWall, cfg.hardExpiryMonoDeadline - nowMono);
  };

  const isHardExpired = (nowMono = performance.now(), nowWall = Date.now()): boolean => {
    return nowWall >= cfg.hardExpiryMs || nowMono >= cfg.hardExpiryMonoDeadline;
  };

  const isLocalLeaseLive = (nowMono = performance.now(), nowWall = Date.now()): boolean => {
    return (
      hasLocalLease &&
      !isHardExpired(nowMono, nowWall) &&
      nowMono < localLeaseMonoDeadline &&
      nowWall < localLeaseWallDeadline
    );
  };

  const isPeerLeaseLive = (nowMono = performance.now(), nowWall = Date.now()): boolean => {
    return (
      hasPeerLease &&
      !isHardExpired(nowMono, nowWall) &&
      nowMono < peerLeaseMonoDeadline &&
      nowWall < peerLeaseWallDeadline
    );
  };

  const localRemainingMs = (nowMono = performance.now(), nowWall = Date.now()): number => {
    if (!isLocalLeaseLive(nowMono, nowWall)) return 0;
    return Math.max(
      0,
      Math.floor(
        Math.min(
          localLeaseMonoDeadline - nowMono,
          localLeaseWallDeadline - nowWall,
          hardRemainingMs(nowMono, nowWall),
        ),
      ),
    );
  };

  const peerRemainingMs = (nowMono = performance.now(), nowWall = Date.now()): number => {
    if (!isPeerLeaseLive(nowMono, nowWall)) return 0;
    return Math.max(
      0,
      Math.floor(
        Math.min(
          peerLeaseMonoDeadline - nowMono,
          peerLeaseWallDeadline - nowWall,
          hardRemainingMs(nowMono, nowWall),
        ),
      ),
    );
  };

  const effectiveGrantRemainingMs = (nowMono = performance.now(), nowWall = Date.now()): number => {
    return Math.min(localRemainingMs(nowMono, nowWall), peerRemainingMs(nowMono, nowWall));
  };

  const detachAndCloseMediaSocket = (): void => {
    /* staff-viewer:begin */
    clearTimeout(inertTimer);
    /* staff-viewer:end */
    mediaTicket = null;
    const ws = mediaWs;
    mediaWs = null;
    mediaAdmittedSent = false;
    if (ws) {
      ws.onopen = null;
      ws.onmessage = null;
      ws.onerror = null;
      ws.onclose = null;
      try {
        if (ws.readyState === WebSocket.CONNECTING || ws.readyState === WebSocket.OPEN) {
          ws.close(1000);
        }
      } catch {
        // Best-effort close on teardown.
      }
    }
  };

  const detachAndCloseControlSocket = (): void => {
    controlTicket = null;
    const ws = controlWs;
    controlWs = null;
    if (ws) {
      ws.onopen = null;
      ws.onmessage = null;
      ws.onerror = null;
      ws.onclose = null;
      try {
        if (ws.readyState === WebSocket.CONNECTING || ws.readyState === WebSocket.OPEN) {
          ws.close(1000);
        }
      } catch {
        // Best-effort close on teardown.
      }
    }
  };

  const sendControlText = (text: string): boolean => {
    if (!isSocketOpen(controlWs) || text.length === 0 || text.length > MAX_CONTROL_TEXT_CHARS) {
      return false;
    }
    const wireByteLen = encodeUtf8(text).byteLength;
    if (
      wireByteLen === 0 ||
      wireByteLen > MAX_AUTHORITY_WIRE_BYTES ||
      controlWs.bufferedAmount + wireByteLen > MAX_CONTROL_BUFFERED_BYTES
    ) {
      return false;
    }
    try {
      controlWs.send(text);
      return true;
    } catch {
      return false;
    }
  };

  const sendMediaBinaryRaw = (bytes: Uint8Array): boolean => {
    if (
      !areBothSocketsOpen() ||
      !mediaWs ||
      !mediaAdmittedSent ||
      bytes.byteLength === 0 ||
      bytes.byteLength > outboundMaxBytes ||
      mediaWs.bufferedAmount + bytes.byteLength > maxMediaBufferedBytes
    ) {
      return false;
    }
    try {
      mediaWs.send(copyToArrayBuffer(bytes));
      return true;
    } catch {
      return false;
    }
  };

  const nextFrameLivenessMonoDeadline = (): number | null => {
    if (isStoppingOrTerminal() || getState() !== 'active') return null;
    /* staff-viewer:begin */
    // Each screen counts for itself. Between screens there is nothing to see.
    if (staffConsole) {
      if (consoleScreenAt === null) return null;
      const by = consolePaintedAt === null ? consoleScreenAt + CONSOLE_FIRST_PICTURE_MS : consolePaintedAt + CONSOLE_VISIBLE_MS;
      return consoleReceivedAt === null ? by : Math.min(by, consoleReceivedAt + CONSOLE_OUTSTANDING_MS);
    }
    /* staff-viewer:end */
    let earliest: number | null = null;
    const consider = (deadline: number): void => {
      if (earliest === null || deadline < earliest) {
        earliest = deadline;
      }
    };
    if (role === 'viewer' && viewerFirstFramePainted) {
      consider(lastViewerPaintMonoMs + VISIBLE_FRAME_TIMEOUT_MS);
      if (unpaintedSinceMonoMs !== null) {
        consider(unpaintedSinceMonoMs + OUTSTANDING_FRAME_TIMEOUT_MS);
      }
      if (pendingAckSinceMonoMs !== null) {
        consider(pendingAckSinceMonoMs + OUTSTANDING_FRAME_TIMEOUT_MS);
      }
    } else if (role === 'host' && hostFirstFrameAcked) {
      consider(lastHostAckMonoMs + VISIBLE_FRAME_TIMEOUT_MS);
      const oldest = sentFrames.values().next();
      if (!oldest.done) {
        consider(Math.max(oldest.value.sentMonoMs, firstFrameAckedMonoMs) + OUTSTANDING_FRAME_TIMEOUT_MS);
      }
    }
    return earliest;
  };

  let checkDeadlinesNow = (): void => {};

  const scheduleFrameLivenessTimer = (): void => {
    frameLivenessTimer = clearTimer(frameLivenessTimer);
    const deadline = nextFrameLivenessMonoDeadline();
    if (deadline === null) return;
    const nowMono = performance.now();
    const nowWall = Date.now();
    const remHard = hardRemainingMs(nowMono, nowWall);
    if (remHard <= 0) {
      checkDeadlinesNow();
      return;
    }
    const delay = Math.max(1, Math.ceil(Math.min(deadline - nowMono, remHard)));
    frameLivenessTimer = setTimeout(() => {
      frameLivenessTimer = null;
      checkDeadlinesNow();
      if (!isStoppingOrTerminal()) {
        scheduleFrameLivenessTimer();
      }
    }, delay);
  };

  let maybeSendHostStopConfirmation = (): void => {};
  let finalizeUnconfirmedNow = (_reason: string): void => {};

  const runCleanupOnce = (allowHostConfirm: boolean): void => {
    if (cleanupInvoked) return;
    cleanupInvoked = true;
    if (!callbacks.onCleanup) {
      if (role === 'host') {
        zeroSignSecret();
      }
      return;
    }
    try {
      // Report the first local observation separately from signed Stop evidence.
      const res = callbacks.onCleanup(
        /* staff-viewer:begin */
        role === 'viewer' && callbacks.staffViewer ? endStatus?.reason ?? initialStopReason : undefined,
        renewalObservation, consoleNumbers
        /* staff-viewer:end */
      );
      /* staff-viewer:begin */
      if (direct) directCleanup = Promise.resolve(res).then(ok => ok !== false, () => false);
      /* staff-viewer:end */
      if (isPromiseLike(res)) {
        if (!allowHostConfirm) {
          zeroSignSecret();
          res.then(
            () => {},
            () => {},
          );
          return;
        }
        res.then(
          (resolved) => {
            if (isTerminal() || getState() !== 'stopping') {
              zeroSignSecret();
              return;
            }
            checkDeadlinesNow();
            if (isTerminal() || getState() !== 'stopping') {
              zeroSignSecret();
              return;
            }
            if (role === 'host') {
              if (resolved === true && !cleanupFailed) {
                hostCleanupConfirmed = true;
                maybeSendHostStopConfirmation();
              } else {
                zeroSignSecret();
              }
            }
          },
          () => {
            if (isTerminal()) return;
            cleanupFailed = true;
            hostCleanupConfirmed = false;
            zeroSignSecret();
            finalizeUnconfirmedNow('cleanup_failed');
          },
        );
      } else if (role === 'host') {
        if (allowHostConfirm && res === true && !cleanupFailed) {
          hostCleanupConfirmed = true;
        } else {
          zeroSignSecret();
        }
      }
    } catch {
      cleanupFailed = true;
      hostCleanupConfirmed = false;
      zeroSignSecret();
    }
  };

  /* production-host:begin */
  const notifyHostProof = (notify: (proof: HostProofCallbacks) => boolean): boolean => {
    const proof = role === 'host' ? callbacks.hostProof : undefined;
    if (!proof) return true;
    try {
      if (notify(proof) === true) return true;
    } catch {
      // Proof delivery failed. Never include the envelope in an error or status.
    }
    cleanupFailed = true;
    hostCleanupConfirmed = false;
    zeroSignSecret();
    if (!isStoppingOrTerminal()) enterStopping('callback_error', true);
    else if (!isTerminal()) finalizeUnconfirmedNow('callback_error');
    return false;
  };
  /* production-host:end */

  const finalizeTerminal = (status: TunnelEndStatus/* production-host:begin */, rawEndedEvidence?: string/* production-host:end */): void => {
    if (terminal) return;
    /* staff-viewer:begin */
    noteConsoleEnd();
    if (direct) void endDirect();
    /* staff-viewer:end */
    terminal = true;
    revokeGeneration++;
    state = status.state;
    endStatus = Object.freeze(status);

    lifecycleAbort.abort();
    clearAllTimers();
    scheduledNonce = null;
    inflightChallenge = null;
    drainingChallenge = null;
    inFlightFrame = null;
    pendingFrame = null;
    unpaintedSinceMonoMs = null;
    pendingAckFrameIdBytes = null;
    pendingAckSinceMonoMs = null;
    preReadyMediaQueue.length = 0;
    preReadyMediaBytes = 0;
    pendingStopChallenge = null;
    txStream = null;
    rxStream = null;

    zeroSentFrames();
    zeroKxAndSessionSecrets();
    zeroSignSecret();
    detachAndCloseMediaSocket();
    detachAndCloseControlSocket();

    runCleanupOnce(false);

    /* production-host:begin */
    if (rawEndedEvidence !== undefined && !notifyHostProof((proof) => proof.onEvidence('ENDED', rawEndedEvidence))) {
      endStatus = Object.freeze({ ...status, confirmed: false });
    }
    /* production-host:end */
    try {
      callbacks.onEnd?.(endStatus);
    } catch {
      // Session is already terminal.
    }
  };

  finalizeUnconfirmedNow = (reason: string): void => {
    if (isTerminal()) return;
    const endState: 'stopped' | 'expired' = EXPIRY_REASONS.has(reason) ? 'expired' : 'stopped';
    finalizeTerminal({
      state: endState,
      reason,
      confirmed: false,
      signedEnded: false,
      digest: manifest?.digestB64 ?? null,
      endedMs: null,
    });
  };

  const failCryptoTerminally = (reason = 'crypto_error'): void => {
    if (isTerminal()) return;
    zeroSentFrames();
    zeroKxAndSessionSecrets();
    zeroSignSecret();
    if (getState() !== 'stopping' && isSocketOpen(controlWs)) {
      sendControlText('{"type":"stop"}');
    }
    finalizeUnconfirmedNow(reason);
  };

  const isRecordSendAuthorized = (kind: RecordKind): boolean => {
    checkDeadlinesNow();
    if (
      isStoppingOrTerminal() ||
      !txStream ||
      !areBothSocketsOpen() ||
      !mediaAdmittedSent ||
      !isLocalLeaseLive()
    ) {
      return false;
    }
    const cur = getState();
    if (kind === RecordKind.Ready) {
      return cur === 'joining' && !localReadySent && serverReadyReceived;
    }
    if (kind === RecordKind.Lease) {
      return (cur === 'joining' || cur === 'active') && localReadySent;
    }
    if (cur !== 'active' || !localReadySent || !peerReadyReceived || !isPeerLeaseLive()) {
      return false;
    }
    if (kind === RecordKind.Frame) {
      return role === 'host';
    }
    if (kind === RecordKind.FrameAck) {
      return role === 'viewer';
    }
    if (kind === RecordKind.Input) {
      return role === 'viewer' && viewerFirstFramePainted;
    }
    return false;
  };

  const sendEncryptedRecord = (kind: RecordKind, plaintext: Uint8Array): boolean => {
    if (
      !isRecordSendAuthorized(kind) ||
      !txStream ||
      !mediaWs ||
      !txStream.canFit(plaintext.byteLength)
    ) {
      return false;
    }
    const projectedBytes = txStream.encryptedByteLength(plaintext.byteLength);
    if (
      projectedBytes > outboundMaxBytes ||
      mediaWs.bufferedAmount + projectedBytes > maxMediaBufferedBytes
    ) {
      return false;
    }
    let packet: Uint8Array | null;
    try {
      packet = txStream.encrypt(kind, localLeaseSeq, plaintext);
    } catch {
      failCryptoTerminally('crypto_error');
      return false;
    }
    if (!packet) {
      failCryptoTerminally('crypto_error');
      return false;
    }
    if (
      !isRecordSendAuthorized(kind) ||
      !mediaWs ||
      packet.byteLength > outboundMaxBytes ||
      mediaWs.bufferedAmount + packet.byteLength > maxMediaBufferedBytes
    ) {
      return false;
    }
    try {
      mediaWs.send(copyToArrayBuffer(packet));
      /* staff-viewer:begin */
      viewer?.copy(packet);
      /* staff-viewer:end */
      return true;
    } catch {
      return false;
    }
  };

  maybeSendHostStopConfirmation = (): void => {
    if (
      isTerminal() ||
      getState() !== 'stopping' ||
      role !== 'host' ||
      stopConfirmationSent ||
      cleanupFailed ||
      !hostCleanupConfirmed ||
      !pendingStopChallenge ||
      !manifest ||
      !signSecret ||
      !isSocketOpen(controlWs)
    ) {
      return;
    }
    const challengeSnapshot = pendingStopChallenge;
    const nowMono = performance.now();
    const nowWall = Date.now();
    if (
      isHardExpired(nowMono, nowWall) ||
      (stopWindowMonoDeadline > 0 && nowMono >= stopWindowMonoDeadline) ||
      nowWall >= challengeSnapshot.deadlineMs ||
      nowMono >= challengeSnapshot.monoDeadline
    ) {
      pendingStopChallenge = null;
      zeroSignSecret();
      return;
    }

    let signedStopped: string;
    try {
      signedStopped = signJsonEnvelope(
        {
          type: TYPE_STOPPED,
          digest: manifest.digestB64,
          challenge: challengeSnapshot.challenge,
        },
        signSecret,
      );
    } catch {
      failCryptoTerminally('crypto_error');
      return;
    }
    zeroSignSecret();
    pendingStopChallenge = null;

    const postMono = performance.now();
    const postWall = Date.now();
    if (
      isTerminal() ||
      getState() !== 'stopping' ||
      stopConfirmationSent ||
      cleanupFailed ||
      !hostCleanupConfirmed ||
      isHardExpired(postMono, postWall) ||
      (stopWindowMonoDeadline > 0 && postMono >= stopWindowMonoDeadline) ||
      postWall >= challengeSnapshot.deadlineMs ||
      postMono >= challengeSnapshot.monoDeadline ||
      !isSocketOpen(controlWs)
    ) {
      return;
    }

    if (!sendControlText(signedStopped)) {
      finalizeUnconfirmedNow(initialStopReason);
      return;
    }
    stopConfirmationSent = true;
  };

  const enterStopping = (reason: string, requestControlStop: boolean): void => {
    if (isStoppingOrTerminal()) return;
    /* staff-viewer:begin */
    noteConsoleEnd();
    /* staff-viewer:end */
    state = 'stopping';
    /* staff-viewer:begin */
    if (direct) {
      directStopAt = performance.now();
      evidence?.begin(reason === 'local_stop' || reason === 'remote_stop');
      if (requestControlStop && isSocketOpen(controlWs)) {
        if (!sendControlText('{"type":"stop"}')) evidence?.begin(false);
        requestControlStop = false;
      }
      void endDirect().then(async clean => {
        const released = await directCleanup;
        if (!terminal) evidence?.settled(clean && released && !cleanupFailed);
      }).catch(() => finalizeUnconfirmedNow('cleanup_failed'));
    }
    /* staff-viewer:end */
    initialStopReason = reason;
    revokeGeneration++;

    clearOperationalTimers();
    scheduledNonce = null;
    drainingChallenge = inflightChallenge;
    inflightChallenge = null;
    inFlightFrame = null;
    pendingFrame = null;
    unpaintedSinceMonoMs = null;
    pendingAckFrameIdBytes = null;
    pendingAckSinceMonoMs = null;
    preReadyMediaQueue.length = 0;
    preReadyMediaBytes = 0;
    txStream = null;
    rxStream = null;

    zeroSentFrames();
    zeroKxAndSessionSecrets();
    if (role === 'viewer' /* staff-viewer:begin */ && !direct /* staff-viewer:end */) {
      zeroSignSecret();
    }

    // A locally initiated Stop travels on the other socket. Stop consuming
    // media immediately but let the authority see Stop before a media EOF.
    /* staff-viewer:begin */
    if (direct && reason === 'local_stop' && manifest && isSocketOpen(controlWs)) {
      inertTimer = setTimeout(detachAndCloseMediaSocket, Math.max(0, 3000 - (performance.now() - directStopAt)));
    } else
    /* staff-viewer:end */
    detachAndCloseMediaSocket();

    runCleanupOnce(true);
    if (isTerminal()) return;

    if (cleanupFailed) {
      if (requestControlStop && isSocketOpen(controlWs)) {
        sendControlText('{"type":"stop"}');
      }
      finalizeUnconfirmedNow('cleanup_failed');
      return;
    }

    if (!manifest || !isSocketOpen(controlWs)) {
      if (requestControlStop && isSocketOpen(controlWs)) {
        sendControlText('{"type":"stop"}');
      }
      finalizeUnconfirmedNow(reason);
      return;
    }

    if (requestControlStop && !sendControlText('{"type":"stop"}')) {
      finalizeUnconfirmedNow(reason);
      return;
    }

    const nowMono = performance.now();
    const nowWall = Date.now();
    const remHard = hardRemainingMs(nowMono, nowWall);
    if (remHard <= 0) {
      finalizeUnconfirmedNow('hard_expiry');
      return;
    }
    const cappedStopMs = Math.min(/* staff-viewer:begin */direct ? Math.max(0, 8000 - (nowMono - directStopAt)) : /* staff-viewer:end */STOP_CONFIRM_BUDGET_MS, remHard);
    stopWindowMonoDeadline = Math.min(nowMono + cappedStopMs, cfg.hardExpiryMonoDeadline);
    const budgetMs = Math.max(1, Math.ceil(cappedStopMs));
    stopWindowTimer = clearTimer(stopWindowTimer);
    stopWindowTimer = setTimeout(() => {
      stopWindowTimer = null;
      finalizeUnconfirmedNow(initialStopReason);
    }, budgetMs);

    maybeSendHostStopConfirmation();
  };

  checkDeadlinesNow = (): void => {
    if (isTerminal()) return;
    const nowMono = performance.now();
    const nowWall = Date.now();
    const curState = getState();
    /* staff-viewer:begin */
    if (direct) {
      if (nowMono < lastDirectMono || nowWall < lastDirectWall) {
        if (curState === 'stopping') finalizeUnconfirmedNow('clock');
        else enterStopping('clock', true);
        return;
      }
      lastDirectMono = nowMono;
      lastDirectWall = nowWall;
      if (curState === 'active' && (nowMono >= untilMono || nowWall >= untilWall)) {
        enterStopping('lease_expired', true);
        return;
      }
    }
    /* staff-viewer:end */
    if (isHardExpired(nowMono, nowWall)) {
      if (curState === 'stopping') {
        finalizeUnconfirmedNow('hard_expiry');
      } else {
        enterStopping('hard_expiry', true);
      }
      return;
    }
    if (curState === 'stopping') {
      if (
        pendingStopChallenge !== null &&
        (nowWall >= pendingStopChallenge.deadlineMs || nowMono >= pendingStopChallenge.monoDeadline)
      ) {
        pendingStopChallenge = null;
        zeroSignSecret();
      }
      if (stopWindowMonoDeadline > 0 && nowMono >= stopWindowMonoDeadline) {
        finalizeUnconfirmedNow(initialStopReason);
      }
      return;
    }
    if (curState === 'joining') {
      if (nowMono >= joinMonoDeadline) {
        enterStopping('join_timeout', true);
        return;
      }
    }
    if (curState === 'joining' || curState === 'active') {
      if (hasLocalLease && !isLocalLeaseLive(nowMono, nowWall)) {
        /* staff-viewer:begin */
        observeRenewal(hasPeerLease && !isPeerLeaseLive(nowMono, nowWall) ? 'both' : 'viewer',
          nowMono, lastLocalCommit, localLeaseMonoDeadline);
        /* staff-viewer:end */
        enterStopping('lease_expired', true);
        return;
      }
      if (hasPeerLease && !isPeerLeaseLive(nowMono, nowWall)) {
        /* staff-viewer:begin */
        observeRenewal('computer', nowMono, lastPeerCommit, peerLeaseMonoDeadline);
        /* staff-viewer:end */
        enterStopping('lease_expired', true);
        return;
      }
    }
    if (curState === 'active') {
      const firstReady = role === 'viewer' ? viewerFirstFramePainted : hostFirstFrameAcked;
      if (!firstReady && firstFrameMonoDeadline > 0 && nowMono >= firstFrameMonoDeadline) {
        enterStopping('first_frame_timeout', true);
        return;
      }
      const livenessDeadline = nextFrameLivenessMonoDeadline();
      if (livenessDeadline !== null && nowMono >= livenessDeadline) {
        enterStopping(/* staff-viewer:begin */staffConsole ? lateConsolePicture() : /* staff-viewer:end */'progress_timeout', true);
      }
    }
  };

  const isForwardingLive = (): boolean => {
    checkDeadlinesNow();
    return (
      !isTerminal() &&
      getState() === 'active' &&
      localReadySent &&
      peerReadyReceived &&
      areBothSocketsOpen() &&
      isLocalLeaseLive() &&
      isPeerLeaseLive()
    );
  };

  const emitGrantIfLive = (): void => {
    if (!isForwardingLive()) return;
    const nowMono = performance.now();
    const nowWall = Date.now();
    if (
      isHardExpired(nowMono, nowWall) ||
      !isLocalLeaseLive(nowMono, nowWall) ||
      !isPeerLeaseLive(nowMono, nowWall)
    ) {
      checkDeadlinesNow();
      return;
    }
    /* staff-viewer:begin */
    if (direct) {
      if (localLeaseSeq <= localGrant || peerLeaseSeq <= peerGrant) return;
      localGrant = localLeaseSeq;
      peerGrant = peerLeaseSeq;
      untilMono = Math.min(localLeaseMonoDeadline, peerLeaseMonoDeadline);
      untilWall = Math.min(localLeaseWallDeadline, peerLeaseWallDeadline);
    }
    /* staff-viewer:end */
    const rem = effectiveGrantRemainingMs(nowMono, nowWall);
    if (rem < 1) {
      checkDeadlinesNow();
      return;
    }
    /* production-host:begin */
    // The Windows helper waits for a service acknowledgement per grant.
    // Separate control and media renewals can arrive in the same event loop
    // turn. Keep the previous cutoff until both signed leases have advanced.
    if (role === 'host' && callbacks.hostProof) {
      if (localLeaseSeq <= grantedLocalSeq || peerLeaseSeq <= grantedPeerSeq) return;
      grantedLocalSeq = localLeaseSeq;
      grantedPeerSeq = peerLeaseSeq;
    }
    /* production-host:end */
    const nextGrantSeq = lastEmittedGrantSeq + 1;
    if (!isSafePositiveInt(nextGrantSeq)) {
      enterStopping('sequence_overflow', true);
      return;
    }
    lastEmittedGrantSeq = nextGrantSeq;
    try {
      callbacks.onGrant?.(nextGrantSeq, rem);
    } catch {
      enterStopping('callback_error', true);
    }
  };

  const sendChallengeNow = (nonce: string): void => {
    if (isStoppingOrTerminal() || !manifest || !signSecret || inflightChallenge !== null) {
      return;
    }
    checkDeadlinesNow();
    if (
      isStoppingOrTerminal() ||
      !signSecret ||
      !manifest ||
      inflightChallenge !== null ||
      !isSocketOpen(controlWs)
    ) {
      return;
    }

    const nextSeq = lastSentChallengeSeq + 1;
    if (!isSafePositiveInt(nextSeq)) {
      enterStopping('sequence_overflow', true);
      return;
    }

    let envelope: string;
    try {
      envelope = signJsonEnvelope(
        {
          type: TYPE_CHALLENGE_RESPONSE,
          digest: manifest.digestB64,
          role,
          seq: nextSeq,
          nonce,
        },
        signSecret,
      );
    } catch {
      failCryptoTerminally('crypto_error');
      return;
    }

    checkDeadlinesNow();
    if (
      isStoppingOrTerminal() ||
      !signSecret ||
      !manifest ||
      inflightChallenge !== null ||
      !isSocketOpen(controlWs)
    ) {
      return;
    }

    const sentMonoMs = performance.now();
    /* staff-viewer:begin */
    const sentWallMs = Date.now();
    /* staff-viewer:end */
    if (!sendControlText(envelope)) {
      enterStopping('control_send_failed', false);
      finalizeUnconfirmedNow('control_send_failed');
      return;
    }
    lastSentChallengeSeq = nextSeq;
    firstChallengeSent = true;
    lastChallengeSentMonoMs = sentMonoMs;
    inflightChallenge = {
      seq: nextSeq,
      nonce,
      sentMonoMs,
      /* staff-viewer:begin */
      sentWallMs,
      /* staff-viewer:end */
    };
  };

  /* production-host:begin */
  // A timer can be deferred independently of the native message pump and
  // network dispatches. Neither source supplies authority. The only work
  // eligible here is a previously scheduled response to a real nonce.
  const serviceHostChallenge = (): void => {
    if (role !== 'host' || !callbacks.hostProof || scheduledNonce === null ||
        inflightChallenge !== null || !isForwardingLive()) return;
    const late = performance.now() - lastChallengeSentMonoMs - hostPaceMs;
    if (late < 0 || scheduledNonce === null) return;
    peakPaceDelay = Math.max(peakPaceDelay, late);
    const nonce = scheduledNonce;
    scheduledNonce = null;
    challengePaceTimer = clearTimer(challengePaceTimer);
    sendChallengeNow(nonce);
  };
  /* production-host:end */

  /* staff-viewer:begin */
  // A browser can postpone timers while still delivering paint callbacks or
  // peer renewals. All three paths consume the same nonce once. They do not
  // create authority or move a signed cutoff.
  const serviceViewerChallenge = (): void => {
    if (role !== 'viewer' || !callbacks.staffViewer || scheduledNonce === null ||
        inflightChallenge !== null || isStoppingOrTerminal() ||
        performance.now() - lastChallengeSentMonoMs < viewerPaceMs) return;
    checkDeadlinesNow();
    if (isStoppingOrTerminal() || scheduledNonce === null) return;
    const pending = scheduledNonce;
    scheduledNonce = null;
    challengePaceTimer = clearTimer(challengePaceTimer);
    sendChallengeNow(pending);
  };

  const onViewerDisplay = (): void => {
    if (isStoppingOrTerminal()) return;
    const now = performance.now();
    worstDisplayGap = Math.max(worstDisplayGap, now - lastDisplayAt);
    lastDisplayAt = now;
    serviceViewerChallenge();
    if (!isStoppingOrTerminal()) viewerTick = requestAnimationFrame(onViewerDisplay);
  };
  /* staff-viewer:end */

  const handleServerChallenge = (nonce: string): void => {
    if (!manifest) {
      if (getState() === 'stopping') {
        finalizeUnconfirmedNow('invalid_control_message');
      } else {
        enterStopping('invalid_control_message', true);
      }
      return;
    }
    if (seenChallengeNonces.has(nonce)) {
      if (getState() === 'stopping') {
        finalizeUnconfirmedNow('duplicate_challenge_nonce');
      } else {
        enterStopping('duplicate_challenge_nonce', true);
      }
      return;
    }
    seenChallengeNonces.add(nonce);

    if (getState() === 'stopping') {
      return;
    }
    if (scheduledNonce !== null || inflightChallenge !== null) {
      enterStopping('invalid_challenge_state', true);
      return;
    }
    if (!firstChallengeSent) {
      sendChallengeNow(nonce);
      return;
    }
    const elapsed = performance.now() - lastChallengeSentMonoMs;
    /* production-host:begin */
    // Host renewals travel to the viewer in order behind screen updates.
    // Preserve the signed cutoff even if the previous reply arrived late.
    const staffHost = role === 'host' && callbacks.hostProof;
    /* production-host:end */
    const delayMs = Math.max(0, Math.ceil(
      /* staff-viewer:begin */
      // The viewer cannot measure the Windows clock. Leave room for a delayed
      // delivery on that leg even when our own signed lease looks long.
      role === 'viewer' && callbacks.staffViewer ? viewerPaceMs - elapsed :
      /* staff-viewer:end */
      /* production-host:begin */ staffHost ? hostPaceMs - elapsed : /* production-host:end */ CHALLENGE_PACE_MS - elapsed
    ));
    if (delayMs === 0) {
      sendChallengeNow(nonce);
      return;
    }
    scheduledNonce = nonce;
    challengePaceTimer = clearTimer(challengePaceTimer);
    /* staff-viewer:begin */
    if (role === 'viewer' && callbacks.staffViewer) {
      const wake = (): void => {
        if (scheduledNonce !== nonce || isStoppingOrTerminal()) return;
        const remaining = viewerPaceMs - (performance.now() - lastChallengeSentMonoMs);
        if (remaining > 0) {
          challengePaceTimer = setTimeout(wake, Math.ceil(remaining));
          return;
        }
        serviceViewerChallenge();
      };
      challengePaceTimer = setTimeout(wake, delayMs);
      return;
    }
    /* staff-viewer:end */
    challengePaceTimer = setTimeout(function /* production-host:begin */ wakeChallenge /* production-host:end */() {
      /* production-host:begin */
      if (callbacks.hostProof && role === 'host') {
        if (scheduledNonce !== nonce || isStoppingOrTerminal()) return;
        const late = performance.now() - lastChallengeSentMonoMs - hostPaceMs;
        if (late < 0) {
          challengePaceTimer = setTimeout(wakeChallenge, Math.ceil(-late));
          return;
        }
        peakPaceDelay = Math.max(peakPaceDelay, late);
      }
      /* production-host:end */
      /* staff-viewer:begin */
      if (scheduledNonce !== nonce) return;
      /* staff-viewer:end */
      challengePaceTimer = null;
      const pending = scheduledNonce;
      scheduledNonce = null;
      if (pending !== null) {
        sendChallengeNow(pending);
      }
    }, delayMs);
  };

  const maybeActivateSession = (): void => {
    checkDeadlinesNow();
    if (
      isTerminal() ||
      getState() !== 'joining' ||
      !localReadySent ||
      !peerReadyReceived ||
      !areBothSocketsOpen() ||
      !isLocalLeaseLive() ||
      !isPeerLeaseLive()
    ) {
      return;
    }
    joinTimer = clearTimer(joinTimer);
    state = 'active';

    const nowMono = performance.now();
    /* staff-viewer:begin */
    if (role === 'viewer' && callbacks.staffViewer && typeof document !== 'undefined' &&
        typeof requestAnimationFrame === 'function' && typeof cancelAnimationFrame === 'function') {
      lastDisplayAt = nowMono;
      viewerTick = requestAnimationFrame(onViewerDisplay);
    }
    /* staff-viewer:end */
    const nowWall = Date.now();
    const remHard = hardRemainingMs(nowMono, nowWall);
    const cappedFirstFrameMs = Math.min(FIRST_FRAME_BUDGET_MS, remHard);
    firstFrameMonoDeadline = Math.min(nowMono + Math.max(0, cappedFirstFrameMs), cfg.hardExpiryMonoDeadline);
    /* staff-viewer:begin */
    if (staffConsole) firstFrameMonoDeadline = 0; // Counted from each screen instead.
    /* staff-viewer:end */
    const firstFrameBudget = Math.max(1, Math.ceil(cappedFirstFrameMs));
    firstFrameTimer = clearTimer(firstFrameTimer);
    firstFrameTimer = setTimeout(() => {
      firstFrameTimer = null;
      checkDeadlinesNow();
    }, firstFrameBudget);

    try {
      /* staff-viewer:begin */
      if (viewer) {
        viewer.start(peerLeaseSeq);
        if (isStoppingOrTerminal()) return;
        directTick = setInterval(() => {
          try { viewer?.tick(); } catch { enterStopping('callback_error', true); }
        }, 50);
      }
      /* staff-viewer:end */
      callbacks.onActive?.();
    } catch {
      enterStopping('callback_error', true);
      return;
    }

    emitGrantIfLive();
  };

  const acceptPeerLeasePayload = (payload: Uint8Array, expectedWireSeq: number, isInitialReady: boolean): boolean => {
    if (
      isStoppingOrTerminal() ||
      !manifest ||
      payload.byteLength === 0 ||
      payload.byteLength > MAX_AUTHORITY_WIRE_BYTES
    ) {
      return false;
    }
    const recvMono = performance.now();
    const recvWall = Date.now();
    if (isHardExpired(recvMono, recvWall) || (!isInitialReady && !isPeerLeaseLive(recvMono, recvWall))) {
      checkDeadlinesNow();
      return false;
    }
    const rawText = decodeUtf8Strict(payload);
    if (rawText === null) return false;
    const verifiedEnv = verifySignedEnvelope(
      rawText,
      cfg.authorityPublicKeyBytes,
      MAX_AUTHORITY_WIRE_BYTES,
      MAX_AUTHORITY_BODY_BYTES,
    );
    if (!verifiedEnv) return false;

    const minSeq = isInitialReady ? 0 : peerLeaseSeq;
    const lease = (/* staff-viewer:begin */staffConsole ? verifyConsoleLeasePayload : /* staff-viewer:end */verifyLeasePayload)(
      verifiedEnv.parsed,
      manifest.digestB64,
      peerRole,
      cfg.hardExpiryMs,
      minSeq,
    );
    if (!lease || lease.seq !== expectedWireSeq || seenPeerLeaseNonces.has(lease.nonce)) return false;

    checkDeadlinesNow();
    if (isStoppingOrTerminal()) return false;

    const commitMono = performance.now();
    const commitWall = Date.now();
    const curState = getState();
    const firstReady = role === 'viewer' ? viewerFirstFramePainted : hostFirstFrameAcked;
    const livenessDeadline = nextFrameLivenessMonoDeadline();
    if (
      curState !== (isInitialReady ? 'joining' : 'active') ||
      isHardExpired(commitMono, commitWall) ||
      (curState === 'joining' && commitMono >= joinMonoDeadline) ||
      (curState === 'active' &&
        ((!firstReady && firstFrameMonoDeadline > 0 && commitMono >= firstFrameMonoDeadline) ||
          (livenessDeadline !== null && commitMono >= livenessDeadline))) ||
      !isLocalLeaseLive(commitMono, commitWall) ||
      (isInitialReady ? hasPeerLease : !isPeerLeaseLive(commitMono, commitWall))
    ) {
      checkDeadlinesNow();
      return false;
    }
    const wallDeadline = Math.min(
      /* staff-viewer:begin */
      viewerClock?.wallDeadline(lease.expiresMs, recvMono, recvWall) ??
      /* staff-viewer:end */
      lease.expiresMs, cfg.hardExpiryMs,
    );
    if (recvWall >= wallDeadline || commitWall >= wallDeadline || isHardExpired(recvMono, recvWall)) {
      return false;
    }

    const wallRem = wallDeadline - recvWall;
    const cappedRem = Math.min(lease.ttlMs, /* staff-viewer:begin */staffConsole ? CONSOLE_LEASE_MS : /* staff-viewer:end */MAX_LEASE_TTL_MS, wallRem);
    if (cappedRem < 1) return false;

    const monoDeadline = Math.min(recvMono + cappedRem, cfg.hardExpiryMonoDeadline);
    if (
      recvMono >= monoDeadline ||
      recvWall >= wallDeadline ||
      commitMono >= monoDeadline ||
      commitWall >= wallDeadline
    ) {
      return false;
    }

    seenPeerLeaseNonces.add(lease.nonce);
    hasPeerLease = true;
    peerLeaseSeq = lease.seq;
    peerLeaseMonoDeadline = monoDeadline;
    peerLeaseWallDeadline = wallDeadline;
    /* production-host:begin */
    hostPeerAt = commitMono;
    /* production-host:end */
    /* staff-viewer:begin */
    lastPeerCommit = commitMono;
    if (direct) {
      for (const [seq, end] of knownHost) if (commitMono >= end.mono || commitWall >= end.wall) knownHost.delete(seq);
      if (knownHost.size >= 512) return false;
      knownHost.set(lease.seq, {mono:monoDeadline, wall:wallDeadline});
    }
    /* staff-viewer:end */

    const timerDelay = Math.max(1, Math.ceil(Math.min(monoDeadline - commitMono, wallDeadline - commitWall)));
    peerLeaseTimer = clearTimer(peerLeaseTimer);
    peerLeaseTimer = setTimeout(() => {
      peerLeaseTimer = null;
      checkDeadlinesNow();
    }, timerDelay);

    return true;
  };

  const flushPendingAckNow = (): boolean => {
    ackPaceTimer = clearTimer(ackPaceTimer);
    const frameIdBytes = pendingAckFrameIdBytes;
    pendingAckFrameIdBytes = null;
    if (!frameIdBytes) {
      pendingAckSinceMonoMs = null;
      return true;
    }
    if (!isForwardingLive()) return false;
    if (!sendEncryptedRecord(RecordKind.FrameAck, frameIdBytes)) {
      if (!isStoppingOrTerminal()) {
        enterStopping('media_send_failed', true);
      }
      return false;
    }
    pendingAckSinceMonoMs = null;
    lastAckSentMonoMs = performance.now();
    scheduleFrameLivenessTimer();
    return true;
  };

  const scheduleOrSendViewerAck = (frameIdBytes: Uint8Array, immediate: boolean): boolean => {
    if (!isForwardingLive()) return false;
    const nowMono = performance.now();
    const elapsed = nowMono - lastAckSentMonoMs;
    if (immediate || elapsed >= ACK_PACE_MS) {
      ackPaceTimer = clearTimer(ackPaceTimer);
      pendingAckFrameIdBytes = null;
      pendingAckSinceMonoMs = null;
      if (!sendEncryptedRecord(RecordKind.FrameAck, frameIdBytes)) {
        if (!isStoppingOrTerminal()) {
          enterStopping('media_send_failed', true);
        }
        return false;
      }
      lastAckSentMonoMs = performance.now();
      return true;
    }
    pendingAckFrameIdBytes = new Uint8Array(frameIdBytes);
    if (pendingAckSinceMonoMs === null) {
      pendingAckSinceMonoMs = nowMono;
    }
    if (ackPaceTimer === null) {
      const waitMs = Math.max(1, Math.ceil(ACK_PACE_MS - elapsed));
      ackPaceTimer = setTimeout(() => {
        ackPaceTimer = null;
        flushPendingAckNow();
      }, waitMs);
    }
    return true;
  };

  const dispatchNextPendingFrame = (expectedGen: number): void => {
    if (
      revokeGeneration !== expectedGen ||
      inFlightFrame !== null ||
      pendingFrame === null ||
      !isForwardingLive()
    ) {
      return;
    }
    const next = pendingFrame;
    pendingFrame = null;
    dispatchViewerFrame(next);
  };

  const present = (frameId: string, paint: () => boolean): boolean => {
    if (role !== 'viewer' || typeof frameId !== 'string') return false;
    const current = inFlightFrame;
    if (!current || current.settled || current.painting || current.frameId !== frameId) return false;

    const currentGen = revokeGeneration;
    if (typeof paint !== 'function') {
      current.settled = true;
      if (inFlightFrame === current) inFlightFrame = null;
      if (revokeGeneration === currentGen && pendingFrame !== null && isForwardingLive()) {
        queueMicrotask(() => dispatchNextPendingFrame(currentGen));
      }
      return false;
    }

    if (!isForwardingLive() || revokeGeneration !== currentGen) {
      current.settled = true;
      if (inFlightFrame === current) inFlightFrame = null;
      return false;
    }

    current.painting = true;
    let paintOutcome: unknown;
    try {
      paintOutcome = paint();
    } catch {
      current.painting = false;
      current.settled = true;
      if (inFlightFrame === current) inFlightFrame = null;
      enterStopping('callback_error', true);
      return false;
    }
    current.painting = false;

    if (isPromiseLike(paintOutcome)) {
      paintOutcome.then(
        () => {},
        () => {},
      );
      paintOutcome = false;
    }

    if (paintOutcome !== true) {
      current.settled = true;
      if (inFlightFrame === current) inFlightFrame = null;
      if (revokeGeneration === currentGen && pendingFrame !== null && isForwardingLive()) {
        queueMicrotask(() => dispatchNextPendingFrame(currentGen));
      }
      return false;
    }

    current.settled = true;
    if (inFlightFrame === current) inFlightFrame = null;

    if (!isForwardingLive() || revokeGeneration !== currentGen) {
      return false;
    }

    const isFirstFrame = !viewerFirstFramePainted;
    if (!scheduleOrSendViewerAck(current.frameIdBytes, isFirstFrame)) {
      return false;
    }
    const paintedMono = performance.now();
    lastViewerPaintMonoMs = paintedMono;
    if (isFirstFrame) {
      viewerFirstFramePainted = true;
      firstFrameTimer = clearTimer(firstFrameTimer);
    }
    if (pendingFrame !== null) {
      unpaintedSinceMonoMs = isFirstFrame
        ? Math.max(pendingFrame.receivedMonoMs, paintedMono)
        : pendingFrame.receivedMonoMs;
    } else {
      unpaintedSinceMonoMs = null;
    }
    scheduleFrameLivenessTimer();

    if (revokeGeneration === currentGen && pendingFrame !== null && isForwardingLive()) {
      queueMicrotask(() => dispatchNextPendingFrame(currentGen));
    }
    return true;
  };

  const dispatchViewerFrame = (candidate: ViewerFrameCandidate): void => {
    if (!isForwardingLive() || inFlightFrame !== null) return;
    if (!callbacks.onFrame) return;

    const dispatchGen = revokeGeneration;
    const activeFrame: ActiveViewerFrame = {
      ...candidate,
      settled: false,
      painting: false,
    };
    inFlightFrame = activeFrame;

    const canPaint = (): boolean => {
      return (
        revokeGeneration === dispatchGen &&
        inFlightFrame === activeFrame &&
        !activeFrame.settled &&
        isForwardingLive()
      );
    };

    const frameArg: TunnelFrame = Object.freeze({
      frameId: candidate.frameId,
      sequence: candidate.frameSeq,
      peerLeaseSequence: candidate.leaseSeq,
      jpeg: candidate.jpeg,
      canPaint,
      present: (paint: () => boolean): boolean => present(candidate.frameId, paint),
    });

    let callbackResult: boolean | void | Promise<boolean | void>;
    try {
      callbackResult = callbacks.onFrame(frameArg);
    } catch {
      enterStopping('callback_error', true);
      return;
    }

    if (typeof callbackResult === 'boolean') {
      if (revokeGeneration === dispatchGen && inFlightFrame === activeFrame && !activeFrame.settled) {
        activeFrame.settled = true;
        inFlightFrame = null;
        if (pendingFrame !== null && isForwardingLive()) {
          queueMicrotask(() => dispatchNextPendingFrame(dispatchGen));
        }
      }
    } else if (isPromiseLike(callbackResult)) {
      callbackResult.then(
        () => {
          if (revokeGeneration !== dispatchGen || inFlightFrame !== activeFrame || activeFrame.settled) {
            return;
          }
          activeFrame.settled = true;
          inFlightFrame = null;
          if (pendingFrame !== null && isForwardingLive()) {
            queueMicrotask(() => dispatchNextPendingFrame(dispatchGen));
          }
        },
        () => {
          if (revokeGeneration === dispatchGen && !isTerminal()) {
            enterStopping('callback_error', true);
          }
        },
      );
    }
  };

  /* staff-viewer:begin */
  // The lane is ordered, so a message that does not follow from the one before is a fault and never just late.
  const receiveConsole = (payload: Uint8Array): void => {
    const message = decodeConsole(payload, 'host');
    const now = performance.now();
    // Only about the desktop that is shown. Everything else is about a screen that is gone.
    if (message?.op === 'paused' && (consoleScreen?.kind !== 'ordinary' || message.generation !== consoleGeneration || message.mapping !== consoleMapping)) return;
    const follows = message !== null && (
      message.op === 'switch' ? message.generation > consoleGeneration :
      message.generation === consoleGeneration && (
        message.op === 'screen' ? consoleScreenAt === null && message.mapping > consoleMapping :
        message.op === 'paused' || (message.op === 'frame' || message.op === 'tiles') && consoleScreen !== null && message.mapping === consoleMapping && consoleReceivedAt === null &&
          decodeFrameAckPayload(message.frame)?.frameSeq === expectedRxFrameSeq &&
          (message.op === 'frame' || tilesFit(message, consoleScreen, consoleShown?.frame ?? null))));
    if (!staffConsole || !message || !follows) {
      enterStopping('invalid_console_message', true);
      return;
    }
    if (message.op === 'frame' || message.op === 'tiles') {
      if (consoleLastAt === null && consoleScreen?.kind === 'ordinary' && message.op === 'frame') {
        consoleQuality = offersQuality(message.jpeg);
        consoleMovement = consoleScreen.control && offersTabMove(message.jpeg);
      }
      expectedRxFrameSeq++;
      consoleReceivedAt = consoleLastAt = now;
      consoleReceived = { generation: message.generation, mapping: message.mapping, frame: new Uint8Array(message.frame) };
    } else if (message.op !== 'paused') {
      consoleGeneration = message.generation;
      if (message.op === 'screen') consoleMapping = message.mapping;
      consoleScreen = message.op === 'screen' ? message : null;
      consoleQuality = false;
      consoleMovement = false;
      consoleScreenAt = message.op === 'screen' ? now : null;
      consoleReceivedAt = null;
      consoleLastAt = null;
      consolePaintedAt = null;
      consoleAsked = false;
      if (message.op === 'switch') consoleLeft = consoleReceived ?? consoleLeft;
      consoleReceived = consoleShown = null;
    }
    scheduleFrameLivenessTimer();
    try {
      staffConsole.onMessage(message);
    } catch {
      enterStopping('callback_error', true);
    }
  };

  const sendConsole = (message: ConsoleMessage, at = performance.now()): boolean => {
    if (direct) {
      if (!viewer || !isForwardingLive()) return false;
      try {
        const sent = viewer.send(message, at);
        if (sent && message.op === 'ack') {
          viewerFirstFramePainted = true;
          consolePaintedAt = at;
          consoleShown = message;
        }
        return sent;
      } catch { enterStopping('media_send_failed', true); return false; }
    }
    // Whatever the page believes: only the picture that waits can be acknowledged, only the one that was acknowledged takes
    // input, and only the last one of the screen before is cleared, once. Something done before a picture was painted was meant for
    // the one before it, and nobody takes it for that one any more. A new beginning is asked for once, with the last picture that
    // came, and after that nothing else is said about this screen.
    const fits = message.op === 'cleared' ? isPicture(message, consoleLeft) :
      !consoleAsked && (message.op === 'ack' ? consoleReceivedAt !== null && isPicture(message, consoleReceived) :
        message.op === 'moveTab' ? consoleMovement && !tabRequested && isPicture(message, consoleShown) :
        message.op === 'quality' ? consoleQuality && consoleScreen?.kind === 'ordinary' && isPicture(message, consoleShown) :
        message.op === 'input' ? isPicture(message, consoleShown) && consolePaintedAt !== null && at >= consolePaintedAt :
        message.op === 'resync' && isPicture(message, consoleReceived));
    const bytes = staffConsole && fits && isForwardingLive() ? encodeConsole(message, 'viewer') : null;
    if (!bytes || !manifest || !signSecret) return false;
    // The PC compares this time with its own, so an event that waited somewhere on its way is never typed late.
    const painted = message.op === 'input' ? Math.floor(at - consolePaintedAt!) : 0;
    const proof = signConsole(bytes, painted, manifest.digestBytes, signSecret);
    sodium.memzero(bytes); // It can be a key of a password.
    if (!proof) return false;
    const sent = sendEncryptedRecord(message.op === 'input' ? RecordKind.Input : RecordKind.FrameAck, proof);
    sodium.memzero(proof);
    if (!sent) {
      if (!isStoppingOrTerminal()) enterStopping('media_send_failed', true);
      return false;
    }
    if (message.op === 'cleared') consoleLeft = null;
    if (message.op === 'resync') consoleAsked = true;
    if (message.op === 'moveTab') tabRequested = true;
    if (message.op === 'ack') {
      tabRequested = false;
      consoleShown = consoleReceived;
      consolePaintedAt = at;
      consoleReceivedAt = null;
      viewerFirstFramePainted = true;
      scheduleFrameLivenessTimer();
    }
    return true;
  };
  /* staff-viewer:end */

  const processInboundMediaPacket = (packet: Uint8Array): void => {
    if (isStoppingOrTerminal() || !manifest) return;
    checkDeadlinesNow();
    if (isStoppingOrTerminal()) return;

    if (packet.byteLength === 0 || packet.byteLength > inboundMaxBytes) {
      enterStopping('invalid_media_size', true);
      return;
    }

    if (!rxStream) {
      if (!sharedRx || packet.byteLength !== sodium.crypto_secretstream_xchacha20poly1305_HEADERBYTES) {
        enterStopping('invalid_stream_header', true);
        return;
      }
      let opened: RecordStreamRx | null;
      try {
        opened = RecordStreamRx.open(
          packet,
          sharedRx,
          manifest.digestBytes,
          inboundDirection,
          inboundMaxBytes,
        );
      } catch {
        sharedRx = null;
        failCryptoTerminally('crypto_error');
        return;
      }
      sharedRx = null;
      if (!opened) {
        failCryptoTerminally('crypto_error');
        return;
      }
      rxStream = opened;
      return;
    }

    const decrypted = rxStream.decrypt(packet);
    if (!decrypted) {
      enterStopping('media_decrypt_failed', true);
      return;
    }

    if (decrypted.recordIndex === 0) {
      if (decrypted.kind !== RecordKind.Ready || peerReadyReceived) {
        enterStopping('expected_encrypted_ready', true);
        return;
      }
      if (!acceptPeerLeasePayload(decrypted.payload, decrypted.leaseSeq, true)) {
        if (!isStoppingOrTerminal()) {
          enterStopping('invalid_peer_ready_lease', true);
        }
        return;
      }
      peerReadyReceived = true;
      maybeActivateSession();
      return;
    }

    if (!peerReadyReceived || decrypted.kind === RecordKind.Ready) {
      enterStopping('unexpected_media_record', true);
      return;
    }

    if (decrypted.kind === RecordKind.Lease) {
      checkDeadlinesNow();
      if (isStoppingOrTerminal()) return;
      if (!isLocalLeaseLive() || !acceptPeerLeasePayload(decrypted.payload, decrypted.leaseSeq, false)) {
        if (!isStoppingOrTerminal()) {
          enterStopping('invalid_peer_lease_renewal', true);
        }
        return;
      }
      /* staff-viewer:begin */
      serviceViewerChallenge();
      if (viewer && getState() === 'active') viewer.renew(peerLeaseSeq);
      /* staff-viewer:end */
      /* production-host:begin */
      serviceHostChallenge();
      /* production-host:end */
      emitGrantIfLive();
      return;
    }

    if (!isForwardingLive() || decrypted.leaseSeq !== peerLeaseSeq) {
      if (!isStoppingOrTerminal()) {
        enterStopping('unauthenticated_peer_epoch', true);
      }
      return;
    }

    if (role === 'viewer') {
      if (decrypted.kind !== RecordKind.Frame) {
        enterStopping('forbidden_host_record', true);
        return;
      }
      /* staff-viewer:begin */
      if (staffConsole) {
        if (viewer) {
          try { viewer.receive(decrypted.payload); } catch { enterStopping('invalid_console_message', true); }
        } else receiveConsole(decrypted.payload);
        return;
      }
      /* staff-viewer:end */
      const frame = decodeFramePayload(decrypted.payload);
      if (!frame || frame.frameSeq !== expectedRxFrameSeq) {
        enterStopping('invalid_frame_record', true);
        return;
      }
      expectedRxFrameSeq = frame.frameSeq + 1;
      const receivedMonoMs = performance.now();
      if (viewerFirstFramePainted && unpaintedSinceMonoMs === null) {
        unpaintedSinceMonoMs = receivedMonoMs;
        scheduleFrameLivenessTimer();
      }
      const candidate: ViewerFrameCandidate = {
        frameId: frame.frameId,
        frameIdBytes: frame.frameIdBytes,
        frameSeq: frame.frameSeq,
        leaseSeq: decrypted.leaseSeq,
        jpeg: frame.jpeg,
        receivedMonoMs,
      };
      if (inFlightFrame !== null) {
        pendingFrame = candidate;
      } else {
        dispatchViewerFrame(candidate);
      }
      return;
    }

    if (decrypted.kind === RecordKind.FrameAck) {
      const ack = decodeFrameAckPayload(decrypted.payload);
      if (!ack || ack.frameSeq <= lastAckedFrameSeq || ack.frameSeq > lastSentFrameSeq) {
        enterStopping('invalid_frame_ack', true);
        return;
      }
      const expectedEntry = sentFrames.get(ack.frameSeq);
      if (!expectedEntry || !sodium.memcmp(ack.frameNonce, expectedEntry.nonce)) {
        enterStopping('forged_frame_ack', true);
        return;
      }
      for (const [seq, entry] of sentFrames) {
        if (seq <= ack.frameSeq) {
          sodium.memzero(entry.nonce);
          sentFrames.delete(seq);
        }
      }
      lastAckedFrameSeq = ack.frameSeq;
      const ackMono = performance.now();
      lastHostAckMonoMs = ackMono;
      if (!hostFirstFrameAcked) {
        hostFirstFrameAcked = true;
        firstFrameAckedMonoMs = ackMono;
        firstFrameTimer = clearTimer(firstFrameTimer);
      }
      /* production-host:begin */
      frameBudget?.painted(ackMono, ackMono - expectedEntry.sentMonoMs, expectedEntry.wireBytes);
      if (!notifyHostProof((proof) => proof.onFrameAcknowledged(ack.frameSeq))) return;
      /* production-host:end */
      scheduleFrameLivenessTimer();
      return;
    }

    if (decrypted.kind === RecordKind.Input) {
      if (!hostFirstFrameAcked) {
        enterStopping('input_before_first_frame_ack', true);
        return;
      }
      const parsedInput = decodeValidatedInput(decrypted.payload);
      if (!parsedInput) {
        enterStopping('invalid_remote_input', true);
        return;
      }
      if (!isForwardingLive()) return;
      try {
        callbacks.onInput?.(parsedInput);
      } catch {
        enterStopping('callback_error', true);
      }
      return;
    }

    enterStopping('forbidden_viewer_record', true);
  };

  const maybeInitiateEncryptedHandshake = (): void => {
    checkDeadlinesNow();
    if (
      isStoppingOrTerminal() ||
      getState() !== 'joining' ||
      localReadySent ||
      !manifest ||
      !sharedTx ||
      !serverReadyReceived ||
      !isLocalLeaseLive() ||
      currentLocalLeaseWire === null ||
      !mediaAdmittedSent ||
      !areBothSocketsOpen() ||
      !mediaWs
    ) {
      return;
    }

    const leasePayload = encodeUtf8(currentLocalLeaseWire);
    try {
      txStream = new RecordStreamTx(sharedTx, manifest.digestBytes, outboundDirection, outboundMaxBytes);
    } catch {
      sharedTx = null;
      failCryptoTerminally('crypto_error');
      return;
    }
    sharedTx = null;

    checkDeadlinesNow();
    if (
      isStoppingOrTerminal() ||
      getState() !== 'joining' ||
      localReadySent ||
      !txStream ||
      !serverReadyReceived ||
      !isLocalLeaseLive() ||
      !mediaAdmittedSent ||
      !areBothSocketsOpen() ||
      !mediaWs
    ) {
      return;
    }

    const totalHandshakeBytes =
      txStream.header.byteLength + txStream.encryptedByteLength(leasePayload.byteLength);
    if (mediaWs.bufferedAmount + totalHandshakeBytes > maxMediaBufferedBytes) {
      enterStopping('media_buffer_exceeded', true);
      return;
    }

    if (!sendMediaBinaryRaw(txStream.header)) {
      if (!isStoppingOrTerminal()) {
        enterStopping('media_send_failed', true);
      }
      return;
    }
    if (!sendEncryptedRecord(RecordKind.Ready, leasePayload)) {
      if (!isStoppingOrTerminal()) {
        enterStopping('media_send_failed', true);
      }
      return;
    }

    localReadySent = true;

    if (preReadyMediaQueue.length > 0) {
      const queued = preReadyMediaQueue.splice(0, preReadyMediaQueue.length);
      preReadyMediaBytes = 0;
      for (const packet of queued) {
        if (isStoppingOrTerminal()) break;
        processInboundMediaPacket(packet);
      }
    }
  };

  const handleControlMessage = (rawData: unknown/* staff-viewer:begin */, leaseOnly = false/* staff-viewer:end */): void => {
    if (isTerminal()) return;
    checkDeadlinesNow();
    if (isTerminal()) return;

    if (
      typeof rawData !== 'string' ||
      rawData.length === 0 ||
      rawData.length > MAX_CONTROL_TEXT_CHARS ||
      encodeUtf8(rawData).byteLength > MAX_AUTHORITY_WIRE_BYTES
    ) {
      if (getState() === 'stopping') {
        finalizeUnconfirmedNow('invalid_control_message');
      } else {
        enterStopping('invalid_control_message', true);
      }
      return;
    }

    const frame = parseServerControlFrame(rawData);
    if (frame.kind === 'invalid') {
      if (getState() === 'stopping') {
        finalizeUnconfirmedNow('invalid_control_message');
      } else {
        enterStopping('invalid_control_message', true);
      }
      return;
    }

    if (frame.kind === 'challenge') {
      handleServerChallenge(frame.nonce);
      return;
    }

    if (frame.kind === 'ready') {
      if (getState() === 'stopping') {
        if (!manifest || !hadLocalLeaseOrDrained || serverReadyReceived) {
          finalizeUnconfirmedNow('invalid_control_ready');
          return;
        }
        serverReadyReceived = true;
        return;
      }
      if (!manifest || !isLocalLeaseLive() || serverReadyReceived) {
        enterStopping('invalid_control_ready', true);
        return;
      }
      serverReadyReceived = true;
      maybeInitiateEncryptedHandshake();
      return;
    }

    const recvMono = performance.now();
    const recvWall = Date.now();
    const verified = verifySignedEnvelope(
      frame.rawText,
      cfg.authorityPublicKeyBytes,
      MAX_AUTHORITY_WIRE_BYTES,
      MAX_AUTHORITY_BODY_BYTES,
    );
    if (!verified) {
      if (getState() === 'stopping') {
        finalizeUnconfirmedNow('invalid_authority_signature');
      } else {
        enterStopping('invalid_authority_signature', true);
      }
      return;
    }

    const msgType = verified.parsed.type;
    /* staff-viewer:begin */
    if (direct && (msgType === TYPE_STOP || msgType === TYPE_ENDED)) {
      if (!isStoppingOrTerminal()) enterStopping('invalid_control_message', true);
      finalizeUnconfirmedNow('invalid_control_message');
      return;
    }
    if (leaseOnly && msgType !== TYPE_LEASE) {
      if (getState() === 'stopping') finalizeUnconfirmedNow('invalid_lease');
      else enterStopping('invalid_lease', true);
      return;
    }
    /* staff-viewer:end */
    if (msgType === TYPE_MANIFEST) {
      if (manifest !== null || getState() !== 'joining' || !kxSecret) {
        if (getState() === 'stopping') {
          finalizeUnconfirmedNow('duplicate_manifest');
        } else {
          enterStopping('duplicate_manifest', true);
        }
        return;
      }
      const verifiedManifest = (/* staff-viewer:begin */staffConsole ? verifyConsoleManifestPayload : /* staff-viewer:end */verifyManifestPayload)(
        verified.bodyBytes,
        verified.parsed,
        {
          role,
          sid: cfg.sid,
          binding: cfg.binding,
          viewerOrigin: cfg.viewerOrigin,
          hostOrigin: cfg.hostOrigin,
          hardExpiryMs: cfg.hardExpiryMs,
          localKxB64,
          localSignB64,
          authorityPublicKeyB64: cfg.authorityPublicKeyB64,
        },
        Date.now(),
        /* staff-viewer:begin */
        direct ? DIRECT_PAYLOAD : PAYLOAD_CONSOLE,
        /* staff-viewer:end */
      );
      if (!verifiedManifest) {
        enterStopping('invalid_manifest', true);
        return;
      }

      let derived: { sharedRx: Uint8Array; sharedTx: Uint8Array };
      try {
        derived =
          role === 'viewer'
            ? sodium.crypto_kx_client_session_keys(localKxPublic, kxSecret, verifiedManifest.peerKxBytes)
            : sodium.crypto_kx_server_session_keys(localKxPublic, kxSecret, verifiedManifest.peerKxBytes);
      } catch {
        failCryptoTerminally('kx_derivation_failed');
        return;
      } finally {
        if (kxSecret) {
          sodium.memzero(kxSecret);
          kxSecret = null;
        }
      }

      if (
        sodium.is_zero(derived.sharedRx) ||
        sodium.is_zero(derived.sharedTx) ||
        sodium.memcmp(derived.sharedRx, derived.sharedTx)
      ) {
        sodium.memzero(derived.sharedRx);
        sodium.memzero(derived.sharedTx);
        failCryptoTerminally('kx_weak_session_keys');
        return;
      }

      manifest = verifiedManifest;
      /* staff-viewer:begin */
      if (direct && signSecret) {
        try {
          const m = verifiedManifest, publicKey = sodium.crypto_sign_ed25519_sk_to_pk(signSecret);
          if (!sodium.crypto_core_ed25519_is_valid_point(m.peerSignBytes) ||
              !sodium.crypto_core_ed25519_is_valid_point(cfg.authorityPublicKeyBytes)) throw new Error('Invalid signer');
          const keys = directKeys(derived.sharedRx, derived.sharedTx, m.digestBytes);
          derived = keys;
          evidence = new DirectStop(m.digestBytes, cfg.hardExpiryMs, {mono: () => performance.now(), wall: () => Date.now()}, signSecret,
            (who, text, sig) => sodium.crypto_sign_verify_detached(sig, text, who === Sender.Authority ? cfg.authorityPublicKeyBytes :
              who === Sender.Host ? m.peerSignBytes : publicKey),
            wire => {
              if (!isSocketOpen(controlWs) || getState() !== 'stopping' || terminal || isHardExpired() || cleanupFailed) return false;
              controlWs.send(copyToArrayBuffer(wire));
              return true;
            });
          viewer = new DirectViewer(m.digestBytes, m.peerSignBytes, signSecret, keys.picture, {
            surface: direct, profile: verified.parsed.directPair && staffConsole?.profile?.pairPin === verified.parsed.directPair ? staffConsole.profile : undefined,
            now: () => performance.now(), live: isForwardingLive,
            known: seq => {
              const end = knownHost.get(seq);
              return !!end && performance.now() < end.mono && Date.now() < end.wall;
            },
            nextIndex: () => txStream!.pendingIndex,
            send: (wire, input) => sendEncryptedRecord(input ? RecordKind.Input : RecordKind.FrameAck, wire),
            stop: why => enterStopping(why, true),
          });
        } catch {
          sodium.memzero(derived.sharedRx);
          sodium.memzero(derived.sharedTx);
          failCryptoTerminally('kx_derivation_failed');
          return;
        }
      }
      /* staff-viewer:end */
      sharedRx = new Uint8Array(derived.sharedRx);
      sharedTx = new Uint8Array(derived.sharedTx);
      sodium.memzero(derived.sharedRx);
      sodium.memzero(derived.sharedTx);
      /* production-host:begin */
      notifyHostProof((proof) => proof.onEvidence('MANIFEST', frame.rawText));
      /* production-host:end */
      return;
    }

    if (!manifest) {
      finalizeUnconfirmedNow('message_before_manifest');
      return;
    }

    if (msgType === TYPE_LEASE) {
      if (getState() === 'stopping') {
        checkDeadlinesNow();
        if (isTerminal()) return;
        if (!drainingChallenge) {
          finalizeUnconfirmedNow('invalid_lease');
          return;
        }
        const stoppingLease = (/* staff-viewer:begin */staffConsole ? verifyConsoleLeasePayload : /* staff-viewer:end */verifyLeasePayload)(
          verified.parsed,
          manifest.digestB64,
          role,
          cfg.hardExpiryMs,
          lastAcceptedOrDrainedLeaseSeq,
          { seq: drainingChallenge.seq, nonce: drainingChallenge.nonce },
        );
        if (!stoppingLease) {
          finalizeUnconfirmedNow('invalid_lease');
          return;
        }
        drainingChallenge = null;
        hadLocalLeaseOrDrained = true;
        lastAcceptedOrDrainedLeaseSeq = stoppingLease.seq;
        return;
      }

      const settledManifest = manifest;
      const drainOnDeadlineStop = (): void => {
        if (!isTerminal() && getState() === 'stopping' && drainingChallenge) {
          const drained = (/* staff-viewer:begin */staffConsole ? verifyConsoleLeasePayload : /* staff-viewer:end */verifyLeasePayload)(
            verified.parsed,
            settledManifest.digestB64,
            role,
            cfg.hardExpiryMs,
            lastAcceptedOrDrainedLeaseSeq,
            { seq: drainingChallenge.seq, nonce: drainingChallenge.nonce },
          );
          if (drained) {
            drainingChallenge = null;
            hadLocalLeaseOrDrained = true;
            lastAcceptedOrDrainedLeaseSeq = drained.seq;
          }
        }
      };

      checkDeadlinesNow();
      if (isStoppingOrTerminal()) {
        drainOnDeadlineStop();
        return;
      }
      if (!inflightChallenge) {
        enterStopping('unsolicited_lease', true);
        return;
      }

      const challengeSnapshot = inflightChallenge;
      const lease = (/* staff-viewer:begin */staffConsole ? verifyConsoleLeasePayload : /* staff-viewer:end */verifyLeasePayload)(
        verified.parsed,
        settledManifest.digestB64,
        role,
        cfg.hardExpiryMs,
        localLeaseSeq,
        { seq: challengeSnapshot.seq, nonce: challengeSnapshot.nonce },
      );
      if (!lease) {
        enterStopping('invalid_lease', true);
        return;
      }

      checkDeadlinesNow();
      if (isStoppingOrTerminal()) {
        drainOnDeadlineStop();
        return;
      }

      const commitMono = performance.now();
      const commitWall = Date.now();
      const curState = getState();
      const firstReady = role === 'viewer' ? viewerFirstFramePainted : hostFirstFrameAcked;
      const livenessDeadline = nextFrameLivenessMonoDeadline();
      if (
        (curState !== 'joining' && curState !== 'active') ||
        inflightChallenge !== challengeSnapshot ||
        isHardExpired(commitMono, commitWall) ||
        (curState === 'joining' && commitMono >= joinMonoDeadline) ||
        (curState === 'active' &&
          ((!firstReady && firstFrameMonoDeadline > 0 && commitMono >= firstFrameMonoDeadline) ||
            (livenessDeadline !== null && commitMono >= livenessDeadline))) ||
        (hasLocalLease && !isLocalLeaseLive(commitMono, commitWall)) ||
        (hasPeerLease && !isPeerLeaseLive(commitMono, commitWall))
      ) {
        checkDeadlinesNow();
        if (isStoppingOrTerminal()) {
          drainOnDeadlineStop();
        }
        return;
      }
      if (isHardExpired(recvMono, recvWall)) {
        checkDeadlinesNow();
        if (!isStoppingOrTerminal()) {
          enterStopping('hard_expiry', true);
        }
        drainOnDeadlineStop();
        return;
      }
      const wallDeadline = Math.min(
        /* staff-viewer:begin */
        // Charge time spent asleep even if the monotonic clock paused.
        viewerClock ? challengeSnapshot.sentWallMs + lease.ttlMs : cfg.hardExpiryMs,
        viewerClock?.wallDeadline(lease.expiresMs, recvMono, recvWall) ??
        /* staff-viewer:end */
        lease.expiresMs, cfg.hardExpiryMs,
      );
      if (recvWall >= wallDeadline) {
        enterStopping('invalid_lease', true);
        return;
      }

      const sentMonoMs = challengeSnapshot.sentMonoMs;
      const monoSinceSent = sentMonoMs + Math.min(lease.ttlMs, /* staff-viewer:begin */staffConsole ? CONSOLE_LEASE_MS : /* staff-viewer:end */MAX_LEASE_TTL_MS);
      const monoFromRecvWall = recvMono + (wallDeadline - recvWall);
      const monoFromCommitWall = commitMono + (wallDeadline - commitWall);
      const monoDeadline = Math.min(
        monoSinceSent,
        monoFromRecvWall,
        monoFromCommitWall,
        cfg.hardExpiryMonoDeadline,
      );
      if (
        recvMono >= monoDeadline ||
        recvWall >= wallDeadline ||
        commitMono >= monoDeadline ||
        commitWall >= wallDeadline
      ) {
        /* staff-viewer:begin */
        observeRenewal('late_reply', commitMono, sentMonoMs, monoDeadline);
        /* staff-viewer:end */
        enterStopping('lease_expired', true);
        return;
      }

      /* staff-viewer:begin */
      if (!hasLocalLease && role === 'viewer' && callbacks.staffViewer) {
        viewerClock = StaffLeaseClock.fromFirstReply(lease, sentMonoMs, challengeSnapshot.sentWallMs);
      }
      /* staff-viewer:end */
      inflightChallenge = null;
      hasLocalLease = true;
      hadLocalLeaseOrDrained = true;
      localLeaseSeq = lease.seq;
      lastAcceptedOrDrainedLeaseSeq = lease.seq;
      localLeaseMonoDeadline = monoDeadline;
      localLeaseWallDeadline = wallDeadline;
      /* production-host:begin */
      hostLocalAt = commitMono;
      /* production-host:end */
      /* staff-viewer:begin */
      lastLocalCommit = commitMono;
      signedMs = lease.ttlMs;
      replyMs = Math.max(0, Math.min(9999, Math.round(commitMono - sentMonoMs)));
      worstDisplayGap = 0;
      lastDisplayAt = commitMono;
      try {
        staffConsole?.onRenewed?.(commitMono, replyMs);
      } catch {
        enterStopping('callback_error', true);
        return;
      }
      /* staff-viewer:end */
      currentLocalLeaseWire = frame.rawText;

      const timerDelay = Math.max(1, Math.ceil(Math.min(monoDeadline - commitMono, wallDeadline - commitWall)));
      localLeaseTimer = clearTimer(localLeaseTimer);
      localLeaseTimer = setTimeout(() => {
        localLeaseTimer = null;
        checkDeadlinesNow();
      }, timerDelay);

      if (!localReadySent) {
        maybeInitiateEncryptedHandshake();
      } else {
        if (!sendEncryptedRecord(RecordKind.Lease, encodeUtf8(frame.rawText))) {
          if (!isStoppingOrTerminal()) {
            enterStopping('media_send_failed', true);
          }
          return;
        }
        emitGrantIfLive();
      }
      return;
    }

    if (msgType === TYPE_STOP) {
      if (stopNoticeReceived) {
        finalizeUnconfirmedNow('duplicate_stop_notice');
        return;
      }
      const stopNotice = verifyStopNoticePayload(verified.parsed, manifest.digestB64, cfg.hardExpiryMs);
      if (!stopNotice) {
        if (getState() === 'stopping') {
          finalizeUnconfirmedNow('invalid_stop_notice');
        } else {
          enterStopping('invalid_stop_notice', true);
        }
        return;
      }
      stopNoticeReceived = true;

      if (getState() === 'joining' || getState() === 'active') {
        enterStopping('remote_stop', false);
      }
      if (isTerminal()) return;

      const nowMono = performance.now();
      const nowWall = Date.now();
      /* production-host:begin */
      if (!notifyHostProof((proof) => proof.onEvidence('STOP', frame.rawText)) || isTerminal()) return;
      /* production-host:end */
      const remWall = stopNotice.deadlineMs - nowWall;
      const remHard = hardRemainingMs(nowMono, nowWall);
      if (remWall > 0 && remHard > 0) {
        const cappedMs = Math.min(STOP_CONFIRM_BUDGET_MS, remWall, remHard);
        pendingStopChallenge = {
          challenge: stopNotice.challenge,
          deadlineMs: stopNotice.deadlineMs,
          monoDeadline: Math.min(cfg.hardExpiryMonoDeadline, nowMono + cappedMs),
        };
        maybeSendHostStopConfirmation();
      } else {
        zeroSignSecret();
      }
      return;
    }

    if (msgType === TYPE_ENDED) {
      if (endedNoticeReceived) {
        finalizeUnconfirmedNow('duplicate_ended_notice');
        return;
      }
      const ended = verifyEndedNoticePayload(verified.parsed, manifest.digestB64);
      if (!ended) {
        finalizeUnconfirmedNow('invalid_ended_notice');
        return;
      }
      if (
        role === 'host' &&
        ended.confirmed &&
        (!stopConfirmationSent || !hostCleanupConfirmed || cleanupFailed)
      ) {
        finalizeUnconfirmedNow('invalid_ended_notice');
        return;
      }
      endedNoticeReceived = true;

      const endState: 'stopped' | 'expired' =
        ended.reason === 'stop_confirmed' || ended.reason === 'stop_unconfirmed'
          ? 'stopped'
          : 'expired';

      finalizeTerminal({
        state: endState,
        reason: ended.reason,
        confirmed: ended.confirmed,
        signedEnded: true,
        digest: manifest.digestB64,
        endedMs: ended.endedMs,
      }/* production-host:begin */, frame.rawText/* production-host:end */);
      return;
    }

    if (getState() === 'stopping') {
      finalizeUnconfirmedNow('unknown_control_type');
    } else {
      enterStopping('unknown_control_type', true);
    }
  };

  /* staff-viewer:begin */
  const handlePair = (wire: string, lane: 'control' | 'media'): void => {
    if (!paired || isTerminal()) return;
    checkDeadlinesNow();
    if (isTerminal() || (lane === 'media' && isStoppingOrTerminal())) return;
    const pair = paired.read(wire, lane);
    if (pair === 'duplicate') return;
    if (pair === 'invalid' || !hadLocalLeaseOrDrained || seenChallengeNonces.has(pair.nonce)) {
      if (getState() === 'stopping') finalizeUnconfirmedNow('invalid_control_message');
      else enterStopping('invalid_control_message', true);
      return;
    }
    // Only a verified, fresh lease may advance the ordinary state machine.
    // Neither copy can carry a command, Stop proof, readiness or a manifest.
    const previous = lastAcceptedOrDrainedLeaseSeq;
    handleControlMessage(pair.lease, true);
    if (isTerminal() || lastAcceptedOrDrainedLeaseSeq !== previous + 1) return;
    paired.remember(pair);
    if (isStoppingOrTerminal()) return;
    if (lane === 'media') copiesUsed = Math.min(9999, copiesUsed + 1);
    handleServerChallenge(pair.nonce);
  };
  /* staff-viewer:end */

  const handleMediaMessage = (rawData: unknown): void => {
    if (isStoppingOrTerminal()) return;
    checkDeadlinesNow();
    if (isStoppingOrTerminal()) return;

    if (!(rawData instanceof ArrayBuffer)) {
      enterStopping('invalid_media_frame_type', true);
      return;
    }
    const packet = new Uint8Array(rawData);
    if (packet.byteLength === 0 || packet.byteLength > inboundMaxBytes) {
      enterStopping('invalid_media_size', true);
      return;
    }

    if (!localReadySent) {
      if (
        packet.byteLength > MAX_PRE_READY_PACKET_BYTES ||
        preReadyMediaQueue.length >= MAX_PRE_READY_PACKETS ||
        preReadyMediaBytes + packet.byteLength > MAX_PRE_READY_TOTAL_BYTES
      ) {
        enterStopping('pre_ready_buffer_overflow', true);
        return;
      }
      preReadyMediaQueue.push(new Uint8Array(packet));
      preReadyMediaBytes += packet.byteLength;
      return;
    }

    processInboundMediaPacket(packet);
  };

  /* production-host:begin */
  // bufferedAmount only covers the first hop. A fast relay can accept every
  // frame while its slower downstream link queues seconds of stale pictures
  // ahead of the signed lease. Allow one more capture behind a small update,
  // but wait for the viewer's authenticated paint ACK after a large one.
  // Only picture admission uses this limit. Recheck it after async encoding
  // because a paint ACK or the idle cutoff can change the allowance.
  const remainingPictureBytes = (): number => {
    if (!frameBudget) return outboundMaxBytes;
    let remaining = frameBudget.limit(performance.now());
    for (const frame of sentFrames.values()) remaining -= frame.wireBytes;
    return Math.max(0, remaining);
  };

  const hostUploadBusy = (): boolean => {
    if (!callbacks.hostProof) return false;
    if (sentFrames.size >= 2 || (mediaWs && mediaWs.bufferedAmount > MAX_HOST_MEDIA_BYTES)) return true;
    const oldest = sentFrames.values().next();
    return !oldest.done && oldest.value.wireBytes > 8 * 1024;
  };

  const serviceHostTimers = () => {
    if (role !== 'host' || !callbacks.hostProof || !isForwardingLive()) return null;
    serviceHostChallenge();
    if (!isForwardingLive()) return null;
    const now = performance.now();
    const age = (time: number) => time > 0 ? Math.max(0, now - time) : 9_999;
    return {
      localAge: age(hostLocalAt), peerAge: age(hostPeerAt),
      sentAge: age(lastChallengeSentMonoMs), ackAge: age(lastHostAckMonoMs),
      queuedKiB: Math.ceil((mediaWs?.bufferedAmount ?? 0) / 1024),
      frameKiB: Math.ceil((sentFrames.values().next().value?.wireBytes ?? 0) / 1024),
      lateMs: peakPaceDelay,
      pending: inflightChallenge ? 2 : scheduledNonce !== null ? 1 : 0,
    };
  };
  /* production-host:end */

  const sendFrame = (jpegBytes: Uint8Array): boolean => {
    if (
      role !== 'host' ||
      !(jpegBytes instanceof Uint8Array) ||
      jpegBytes.byteLength === 0 ||
      !isForwardingLive() ||
      !txStream ||
      !mediaWs ||
      /* production-host:begin */
      hostUploadBusy() ||
      /* production-host:end */
      sentFrames.size >= MAX_UNACKED_HOST_FRAMES
    ) {
      return false;
    }

    const plainBytes = FRAME_ID_BYTES + jpegBytes.byteLength;
    if (!txStream.canFit(plainBytes)) {
      return false;
    }
    const wireBytes = txStream.encryptedByteLength(plainBytes);
    /* production-host:begin */
    if (frameBudget && wireBytes > remainingPictureBytes()) return false;
    /* production-host:end */
    if (wireBytes > outboundMaxBytes) {
      return false;
    }
    if (mediaWs.bufferedAmount + wireBytes > maxMediaBufferedBytes) {
      enterStopping('media_buffer_exceeded', true);
      return false;
    }

    const nextSeq = lastSentFrameSeq + 1;
    let encoded: ReturnType<typeof encodeFramePayload>;
    try {
      encoded = encodeFramePayload(nextSeq, jpegBytes);
    } catch {
      failCryptoTerminally('crypto_error');
      return false;
    }
    if (!encoded) return false;

    if (!sendEncryptedRecord(RecordKind.Frame, encoded.payload)) {
      sodium.memzero(encoded.frameNonce);
      if (!isStoppingOrTerminal()) {
        enterStopping('media_send_failed', true);
      }
      return false;
    }

    lastSentFrameSeq = nextSeq;
    sentFrames.set(nextSeq, {
      nonce: encoded.frameNonce,
      sentMonoMs: performance.now(),
      /* production-host:begin */
      wireBytes,
      /* production-host:end */
    });
    /* production-host:begin */
    if (!notifyHostProof((proof) => proof.onFrameSent(nextSeq))) return false;
    /* production-host:end */
    if (hostFirstFrameAcked) {
      scheduleFrameLivenessTimer();
    }
    return true;
  };

  const sendInput = (input: RemoteInput): boolean => {
    /* staff-viewer:begin */
    if (staffConsole) return false; // Console input names the picture it belongs to.
    /* staff-viewer:end */
    if (
      role !== 'viewer' ||
      !viewerFirstFramePainted ||
      !isForwardingLive() ||
      !txStream ||
      !mediaWs
    ) {
      return false;
    }

    const encoded = encodeValidatedInput(input);
    if (!encoded || !txStream.canFit(encoded.byteLength)) {
      return false;
    }
    const wireBytes = txStream.encryptedByteLength(encoded.byteLength);
    if (wireBytes > outboundMaxBytes) {
      return false;
    }
    if (mediaWs.bufferedAmount + wireBytes > maxMediaBufferedBytes) {
      enterStopping('media_buffer_exceeded', true);
      return false;
    }

    if (!sendEncryptedRecord(RecordKind.Input, encoded)) {
      if (!isStoppingOrTerminal()) {
        enterStopping('media_send_failed', true);
      }
      return false;
    }
    return true;
  };

  const getSnapshot = (): TunnelSnapshot => {
    const live = isForwardingLive();

    return Object.freeze({
      role,
      state: getState(),
      manifestDigest: manifest?.digestB64 ?? null,
      localLeaseSeq,
      peerLeaseSeq,
      localLeaseRemainingMs: localRemainingMs(),
      peerLeaseRemainingMs: peerRemainingMs(),
      firstFrameReady: role === 'viewer' ? viewerFirstFramePainted : hostFirstFrameAcked,
      canSendFrame: role === 'host' && live && sentFrames.size < MAX_UNACKED_HOST_FRAMES
        /* production-host:begin */ && !hostUploadBusy()/* production-host:end */,
      /* production-host:begin */
      frameBudgetBytes: frameBudget && txStream
        ? Math.max(0, remainingPictureBytes() - txStream.encryptedByteLength(FRAME_ID_BYTES))
        : undefined,
      /* production-host:end */
      canSendInput: role === 'viewer' && live && viewerFirstFramePainted/* staff-viewer:begin */ && (!staffConsole || (consoleShown !== null && !consoleAsked))/* staff-viewer:end */,
      end: endStatus,
    });
  };

  const onLifecycleRevoke = (reason: string): void => {
    if (isStoppingOrTerminal()) return;
    enterStopping(reason, true);
  };

  if (typeof globalThis.addEventListener === 'function') {
    globalThis.addEventListener('pagehide', () => onLifecycleRevoke('pagehide'), {
      signal: lifecycleAbort.signal,
    });
  }
  if (typeof document !== 'undefined' && typeof document.addEventListener === 'function') {
    document.addEventListener('freeze', () => onLifecycleRevoke('freeze'), {
      signal: lifecycleAbort.signal,
    });
  }

  const initialHardRem = Math.max(1, Math.ceil(hardRemainingMs(cfg.startMonoMs, cfg.startWallMs)));
  hardExpiryTimer = setTimeout(() => {
    hardExpiryTimer = null;
    checkDeadlinesNow();
  }, initialHardRem);

  const joinBudget = Math.max(1, Math.ceil(Math.min(INITIAL_JOIN_BUDGET_MS, initialHardRem)));
  joinTimer = setTimeout(() => {
    joinTimer = null;
    checkDeadlinesNow();
  }, joinBudget);

  try {
    controlWs = new WebSocket(cfg.controlUrl);
    /* staff-viewer:begin */
    if (direct) controlWs.binaryType = 'arraybuffer';
    /* staff-viewer:end */
    mediaWs = new WebSocket(cfg.mediaUrl);
    mediaWs.binaryType = 'arraybuffer';
  } catch {
    enterStopping('socket_open_failed', false);
    finalizeUnconfirmedNow('socket_open_failed');
    return Object.freeze({
      role,
      get state(): TunnelState {
        return getState();
      },
      getSnapshot,
      stop: (): void => {},
      sendFrame: (): boolean => false,
      sendInput: (): boolean => false,
      present: (): boolean => false,
    });
  }

  controlWs.onopen = (): void => {
    if (isTerminal() || !isSocketOpen(controlWs) || controlTicket === null) return;
    checkDeadlinesNow();
    if (isStoppingOrTerminal() || getState() !== 'joining' || !isSocketOpen(controlWs) || controlTicket === null) {
      return;
    }
    const ticket = controlTicket;
    controlTicket = null;
    const admission = JSON.stringify({ sid: cfg.sid, ticket/* staff-viewer:begin */, ...(paired ? { reply: 'paired-v1' } : {})/* staff-viewer:end */ });
    if (!sendControlText(admission)) {
      enterStopping('control_admission_failed', false);
      finalizeUnconfirmedNow('control_admission_failed');
    }
  };
  controlWs.onmessage = (event: MessageEvent): void => {
    /* staff-viewer:begin */
    if (direct && event.data instanceof ArrayBuffer) {
      if (terminal) return;
      checkDeadlinesNow();
      if (terminal) return;
      try {
        if (!evidence || !manifest || event.data.byteLength > 2048) throw new Error('Unexpected binary control');
        const end = evidence.receive(new Uint8Array(event.data));
        detachAndCloseMediaSocket();
        if (!isStoppingOrTerminal()) enterStopping('remote_stop', false);
        if (end) finalizeTerminal({...end, state: end.reason.startsWith('stop_') ? 'stopped' : 'expired',
          signedEnded: true, digest: manifest.digestB64});
      } catch {
        if (!isStoppingOrTerminal()) enterStopping('invalid_control_message', true);
        finalizeUnconfirmedNow('invalid_control_message');
      }
      return;
    }
    if (paired && typeof event.data === 'string' && event.data.startsWith('FR1\n')) {
      handlePair(event.data, 'control');
      return;
    }
    /* staff-viewer:end */
    handleControlMessage(event.data);
  };
  controlWs.onerror = (): void => {
    if (isTerminal()) return;
    if (getState() === 'joining' || getState() === 'active') {
      enterStopping('lane_dropped', false);
    }
    finalizeUnconfirmedNow(initialStopReason === 'stop_unconfirmed' ? 'lane_dropped' : initialStopReason);
  };
  controlWs.onclose = (): void => {
    if (isTerminal()) return;
    if (getState() === 'joining' || getState() === 'active') {
      enterStopping('lane_dropped', false);
    }
    finalizeUnconfirmedNow(initialStopReason === 'stop_unconfirmed' ? 'lane_dropped' : initialStopReason);
  };

  mediaWs.onopen = (): void => {
    if (isStoppingOrTerminal() || !isSocketOpen(mediaWs) || mediaTicket === null) return;
    checkDeadlinesNow();
    if (isStoppingOrTerminal() || getState() !== 'joining' || !isSocketOpen(mediaWs) || mediaTicket === null) {
      return;
    }
    const ticket = mediaTicket;
    mediaTicket = null;
    const admission = JSON.stringify({ sid: cfg.sid, ticket });
    const admissionBytes = encodeUtf8(admission).byteLength;
    if (
      !isSocketOpen(mediaWs) ||
      mediaWs.bufferedAmount + admissionBytes > maxMediaBufferedBytes
    ) {
      enterStopping('media_admission_failed', true);
      return;
    }
    try {
      mediaWs.send(admission);
      mediaAdmittedSent = true;
    } catch {
      enterStopping('media_admission_failed', true);
      return;
    }
    maybeInitiateEncryptedHandshake();
  };
  mediaWs.onmessage = (event: MessageEvent): void => {
    /* staff-viewer:begin */
    if (paired && typeof event.data === 'string') {
      handlePair(event.data, 'media');
      return;
    }
    /* staff-viewer:end */
    handleMediaMessage(event.data);
  };
  mediaWs.onerror = (): void => {
    if (isStoppingOrTerminal()) return;
    enterStopping('lane_dropped', true);
  };
  mediaWs.onclose = (): void => {
    if (isStoppingOrTerminal()) return;
    enterStopping('lane_dropped', true);
  };

  return Object.freeze({
    role,
    get state(): TunnelState {
      checkDeadlinesNow();
      return getState();
    },
    getSnapshot,
    /* production-host:begin */
    serviceHostTimers,
    /* production-host:end */
    stop: (): void => {
      if (isStoppingOrTerminal()) return;
      enterStopping('local_stop', true);
    },
    sendFrame,
    sendInput,
    /* staff-viewer:begin */
    sendConsole,
    releaseFailed: () => viewer?.releaseFailed(),
    /* staff-viewer:end */
    present,
  });
}
