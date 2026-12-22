// In-memory relay and host for both Node and browser tests of the encrypted viewer.
import sodium from 'libsodium-wrappers-sumo';
import { openConsoleProof } from '../src/staff-console-proof';
import { CONSOLE_LEASE_MS, type ConsoleMessage, decodeConsole, encodeConsole, PAYLOAD_CONSOLE } from '../src/staff-console-records';
import { type ConsoleNumbers, prepareTunnel, type TunnelEndStatus } from '../src/tunnel-client';
import {
  decodeFixedBase64Url, encodeUtf8, MAX_HOST_MEDIA_BYTES, MAX_VIEWER_MEDIA_BYTES, PURPOSE_STAFF, RecordKind, RecordStreamRx, RecordStreamTx, signJsonEnvelope,
  StreamDirection, toBase64Url, TYPE_LEASE, TYPE_MANIFEST, verifySignedEnvelope,
} from '../src/tunnel-records';

export const id = (sequence: number): number[] => [0, 0, 0, 0, 0, 0, 0, sequence, ...Array<number>(16).fill(sequence)];

export class MemorySocket {
  static readonly OPEN = 1;
  static readonly CONNECTING = 0;
  readyState = 0;
  bufferedAmount = 0;
  onopen?: (() => void) | null;
  onerror?: (() => void) | null;
  onclose?: (() => void) | null;
  onmessage?: ((event: { data: string | ArrayBuffer }) => void) | null;
  readonly sent: Array<string | ArrayBuffer> = [];
  open() { this.readyState = 1; this.onopen?.(); }
  close() { this.readyState = 3; }
  send(data: string | ArrayBuffer) { this.sent.push(data); }
  receive(data: string | ArrayBuffer) { this.onmessage?.({ data }); }
}

export interface Marks {
  readonly beforeReady?: (media: MemorySocket) => void;
  readonly onMessage?: (message: ConsoleMessage) => void;
  readonly onRenewed?: (at: number, delay: number, until: number) => void;
  readonly omitTime?: boolean;
  readonly bootstrap?: Record<string, unknown>;
  readonly manifest?: Record<string, unknown>;
}
export const CONSOLE: Marks = { bootstrap: { payload: PAYLOAD_CONSOLE }, manifest: { payload: PAYLOAD_CONSOLE } };

export async function start(sockets: MemorySocket[], console: boolean, marks: Marks) {
  const token = (byte: number, size = 32) => toBase64Url(new Uint8Array(size).fill(byte));
  const viewer = await prepareTunnel('viewer');
  const hostKx = sodium.crypto_kx_keypair();
  const hostSign = sodium.crypto_sign_keypair();
  const authority = sodium.crypto_sign_keypair();
  const scope = { sid: token(1, 16), binding: token(2), purpose: PURPOSE_STAFF, viewerOrigin: 'https://viewer.example.com', hostOrigin: 'https://frontera-host.invalid', hardExpiryMs: Date.now() + 60_000 } as const;
  const sign = (payload: Record<string, unknown>) => signJsonEnvelope(payload, authority.privateKey);
  const messages: ConsoleMessage[] = [];
  let end: TunnelEndStatus | undefined;
  let cleanup: { trigger?: string; numbers?: ConsoleNumbers } | undefined;
  const renewals: number[] = [];
  const session = viewer.start({ role: 'viewer', ...scope, sourceOrigin: scope.viewerOrigin, socketTarget: 'wss://viewer.example.com', authorityPublicKey: toBase64Url(authority.publicKey), tickets: { control: token(3), media: token(4) }, ...marks.bootstrap },
    { ...(console ? { staffViewer: true as const, ...(marks.omitTime ? {} : { relayTime: { unixMs: Date.now(), sentMono: performance.now() } }), staffConsole: {
        onMessage: (message: ConsoleMessage) => { messages.push(message); marks.onMessage?.(message); },
        onRenewed: (at: number, delay: number, until: number) => { renewals.push(at); marks.onRenewed?.(at, delay, until); },
      } } : {}),
      onCleanup: (trigger, _, numbers) => { cleanup ??= { trigger, numbers }; }, onEnd: (status) => { end = status; } });
  const [control, media] = sockets as [MemorySocket, MemorySocket];
  control.open();
  media.open();
  const manifest = sign({ type: TYPE_MANIFEST, ...scope, viewerKx: viewer.kx, hostKx: toBase64Url(hostKx.publicKey), viewerSign: viewer.sign, hostSign: toBase64Url(hostSign.publicKey), ...marks.manifest });
  control.receive(manifest);
  if (session.state !== 'joining') throw new Error('manifest refused');
  const digestBytes = sodium.crypto_hash_sha256(verifySignedEnvelope(manifest, authority.publicKey)!.bodyBytes);
  const digest = toBase64Url(digestBytes);
  const hardExpiryMs = Number(marks.manifest?.hardExpiryMs ?? scope.hardExpiryMs);
  const lease = (role: string, seq: number, nonce: string, ttlMs = console ? CONSOLE_LEASE_MS : 3_000) =>
    sign({ type: TYPE_LEASE, digest, role, seq, nonce, ttlMs, expiresMs: Math.min(Date.now() + Math.ceil(ttlMs), hardExpiryMs) });
  control.receive(JSON.stringify({ type: 'challenge', nonce: token(5) }));
  control.receive(lease('viewer', 1, token(5)));
  marks.beforeReady?.(media);
  control.receive(JSON.stringify({ type: 'ready' }));
  if (cleanup) throw new Error(cleanup.trigger);
  const keys = sodium.crypto_kx_server_session_keys(hostKx.publicKey, hostKx.privateKey, decodeFixedBase64Url(viewer.kx, 32, true)!);
  const tx = new RecordStreamTx(new Uint8Array(keys.sharedTx), digestBytes, StreamDirection.HostToViewer, MAX_HOST_MEDIA_BYTES);
  const buffer = (bytes: Uint8Array) => Uint8Array.from(bytes).buffer;
  media.receive(buffer(tx.header));
  media.receive(buffer(tx.encrypt(RecordKind.Ready, 1, encodeUtf8(lease('host', 1, token(6))))!));
  const records = media.sent.filter((data): data is ArrayBuffer => data instanceof ArrayBuffer);
  const rx = RecordStreamRx.open(new Uint8Array(records[0]!), new Uint8Array(keys.sharedRx), digestBytes, StreamDirection.ViewerToHost, MAX_VIEWER_MEDIA_BYTES)!;
  if (rx.decrypt(new Uint8Array(records[1]!))?.kind !== RecordKind.Ready) throw new Error('Expected viewer Ready');
  let read = 2;
  let theirs = 1, mine = 1, asked = '';
  const raw = (kind: RecordKind, payload: Uint8Array) => media.receive(buffer(tx.encrypt(kind, theirs, payload)!));
  const nonce = (sequence: number) => {
    const bytes = new Uint8Array(32);
    new DataView(bytes.buffer).setUint32(0, sequence);
    return toBase64Url(bytes);
  };
  const renewPeer = (ttlMs?: number) => { theirs++; raw(RecordKind.Lease, encodeUtf8(lease('host', theirs, nonce(2 * theirs), ttlMs))); };
  const ask = () => JSON.stringify({ type: 'challenge', nonce: asked = nonce(2 * mine + 1) });
  const copy = { // A renewal as the relay sends it over both lanes: the lease, and the next question.
    begin: () => control.receive(ask()),
    next: () => {
      mine++;
      const wire = `FR1\n${lease('viewer', mine, asked)}\n${ask()}`;
      media.receive(wire);
      return wire;
    },
    late: (wire: string) => control.receive(wire),
  };
  const screen = (generation: number, mapping: number): ConsoleMessage => ({ op: 'screen', generation, mapping, kind: 'sign_in', coverage: 'milepost', width: 1280, height: 800, control: true });
  return {
    session, media, messages, renewals, raw, screen, renewPeer, copy, cleanup: () => cleanup,
    renew: () => { control.receive(ask()); mine++; control.receive(lease('viewer', mine, asked)); renewPeer(); },
    host: (message: ConsoleMessage) => raw(RecordKind.Frame, encodeConsole(message, 'host')!),
    frame: (generation: number, mapping: number, sequence: number): ConsoleMessage => ({ op: 'frame', generation, mapping, frame: new Uint8Array(id(sequence)), jpeg: new Uint8Array([1, 2, 3]) }),
    answers: () => {
      const list = media.sent.filter((data): data is ArrayBuffer => data instanceof ArrayBuffer).slice(read).map((packet) => rx.decrypt(new Uint8Array(packet))!);
      read += list.length;
      return list.map((record) => {
        const { kind, leaseSeq } = record;
        if (kind === RecordKind.Lease) {
          const signed = verifySignedEnvelope(new TextDecoder().decode(record.payload), authority.publicKey)?.parsed;
          if (signed?.type !== TYPE_LEASE || signed.role !== 'viewer' || signed.seq !== leaseSeq || signed.digest !== digest) throw new Error('Invalid viewer lease');
          return { kind, leaseSeq, message: null, paintedMs: 0 };
        }
        const proof = openConsoleProof(record.payload, digestBytes, decodeFixedBase64Url(viewer.sign, 32, true)!);
        if (!proof) throw new Error('Invalid viewer signature for this connection');
        return { kind, leaseSeq, message: decodeConsole(proof.message, 'viewer'), paintedMs: proof.paintedMs };
      });
    },
    end: () => end,
  };
}
