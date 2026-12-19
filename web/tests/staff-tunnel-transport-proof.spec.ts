import { expect, test } from '@playwright/test';
import sodium from 'libsodium-wrappers-sumo';
import { prepareTunnel, type HostEvidenceKind, type TunnelEndStatus, type TunnelSession } from '../src/tunnel-client';
import {
  decodeFramePayload,
  encodeUtf8,
  MAX_HOST_MEDIA_BYTES,
  MAX_VIEWER_MEDIA_BYTES,
  PURPOSE_STAFF,
  RecordKind,
  RecordStreamRx,
  RecordStreamTx,
  signJsonEnvelope,
  StreamDirection,
  toBase64Url,
  TYPE_ENDED,
  TYPE_LEASE,
  TYPE_MANIFEST,
  TYPE_STOP,
  TYPE_STOPPED,
  verifySignedEnvelope,
} from '../src/tunnel-records';

const HOST = 'https://frontera-host.invalid';
const VIEWER = 'https://viewer.example.com';
const token = (byte: number, size = 32) => Buffer.alloc(size, byte).toString('base64url');
const asBuffer = (bytes: Uint8Array) => Uint8Array.from(bytes).buffer;

class MemorySocket {
  static readonly OPEN = 1;
  readyState = 0;
  bufferedAmount = 0;
  onopen?: (() => void) | null;
  onerror?: (() => void) | null;
  onmessage?: ((event: { data: string | ArrayBuffer }) => void) | null;
  readonly sent: Array<string | ArrayBuffer> = [];

  open() {
    this.readyState = MemorySocket.OPEN;
    this.onopen?.();
  }
  close() { this.readyState = 3; }
  send(data: string | ArrayBuffer) { this.sent.push(data); }
  receive(data: string | ArrayBuffer) { this.onmessage?.({ data }); }
  records() { return this.sent.filter((data): data is ArrayBuffer => data instanceof ArrayBuffer); }
}

function replaceGlobal(key: string, value: unknown): () => void {
  const before = Object.getOwnPropertyDescriptor(globalThis, key);
  Object.defineProperty(globalThis, key, { configurable: true, value });
  return () => {
    if (before) Object.defineProperty(globalThis, key, before);
    else Reflect.deleteProperty(globalThis, key);
  };
}

async function withTransport(
  run: (fixture: Awaited<ReturnType<typeof startTransport>>) => void,
  rejectedEvidence?: HostEvidenceKind,
) {
  await sodium.ready;
  const sockets: MemorySocket[] = [];
  const restoreSocket = replaceGlobal('WebSocket', class extends MemorySocket {
    constructor() {
      super();
      sockets.push(this);
    }
  });
  const restoreLocation = replaceGlobal('location', { origin: HOST });
  try {
    run(await startTransport(sockets, rejectedEvidence));
  } finally {
    sockets[0]?.onerror?.();
    restoreLocation();
    restoreSocket();
  }
}

async function startTransport(sockets: MemorySocket[], rejectedEvidence?: HostEvidenceKind) {
  const host = await prepareTunnel('host');
  const viewerKx = sodium.crypto_kx_keypair();
  const viewerSign = sodium.crypto_sign_keypair();
  const authority = sodium.crypto_sign_keypair();
  const scope = {
    sid: token(1, 16), binding: token(2), purpose: PURPOSE_STAFF,
    viewerOrigin: VIEWER, hostOrigin: HOST, hardExpiryMs: Date.now() + 60_000,
  } as const;
  const sign = (payload: Record<string, unknown>) => signJsonEnvelope(payload, authority.privateKey);
  const manifest = sign({ type: TYPE_MANIFEST, ...scope, viewerKx: toBase64Url(viewerKx.publicKey), hostKx: host.kx,
    viewerSign: toBase64Url(viewerSign.publicKey), hostSign: host.sign });
  const manifestBody = verifySignedEnvelope(manifest, authority.publicKey)!.bodyBytes;
  const digestBytes = sodium.crypto_hash_sha256(manifestBody);
  const digest = toBase64Url(digestBytes);
  const raw = (envelope: string) => ` \n${envelope}\t `;
  const evidence = { manifest: raw(manifest) };
  const order: string[] = [];
  const sent: number[] = [];
  const grants: number[] = [];
  const acknowledged: number[] = [];
  const envelopes: Partial<Record<HostEvidenceKind, string>> = {};
  let terminal: TunnelEndStatus | undefined;
  let control: MemorySocket;
  const signedStoppedCount = () => control.sent.filter((entry) => typeof entry === 'string' &&
    verifySignedEnvelope(entry, Buffer.from(host.sign, 'base64url'))?.parsed.type === TYPE_STOPPED).length;
  let stoppedBeforeEvidence = false;
  const session: TunnelSession = host.start({
    role: 'host', ...scope, sourceOrigin: HOST, socketTarget: 'wss://relay.example.net',
    authorityPublicKey: toBase64Url(authority.publicKey), tickets: { control: token(3), media: token(4) },
  }, {
    onGrant: (seq) => grants.push(seq),
    hostProof: {
      onEvidence: (kind, rawText) => {
        order.push(kind);
        envelopes[kind] = rawText;
        if (kind === 'STOP') stoppedBeforeEvidence = signedStoppedCount() > 0;
        return kind !== rejectedEvidence;
      },
      onFrameSent: (frame) => { sent.push(frame); return true; },
      onFrameAcknowledged: (frame) => { acknowledged.push(frame); return true; },
    },
    onCleanup: () => { order.push('cleanup'); return true; },
    onEnd: (status) => { order.push('end'); terminal = status; },
  });
  const media = sockets[1]!;
  control = sockets[0]!;
  control.open();
  media.open();

  function activate() {
    control.receive(evidence.manifest);
    const expiresMs = Date.now() + 2_500;
    const lease = (role: 'host' | 'viewer', nonce: string, seq = 1) => sign({
      type: TYPE_LEASE, digest, role, seq, nonce, ttlMs: 2_500, expiresMs,
    });
    control.receive(JSON.stringify({ type: 'challenge', nonce: token(5) }));
    control.receive(lease('host', token(5)));
    control.receive('{"type":"ready"}');
    const viewerKeys = sodium.crypto_kx_client_session_keys(viewerKx.publicKey, viewerKx.privateKey, Buffer.from(host.kx, 'base64url'));
    const tx = new RecordStreamTx(viewerKeys.sharedTx, digestBytes, StreamDirection.ViewerToHost, MAX_VIEWER_MEDIA_BYTES);
    media.receive(asBuffer(tx.header));
    media.receive(asBuffer(tx.encrypt(RecordKind.Ready, 1, encodeUtf8(lease('viewer', token(6))))!));
    expect(session.state).toBe('active');
    const [header, ready] = media.records();
    const rx = RecordStreamRx.open(new Uint8Array(header!), viewerKeys.sharedRx, digestBytes, StreamDirection.HostToViewer, MAX_HOST_MEDIA_BYTES)!;
    expect(rx.decrypt(new Uint8Array(ready!))?.kind).toBe(RecordKind.Ready);
    return {
      grants,
      renewHost() {
        control.receive(JSON.stringify({ type: 'challenge', nonce: token(11) }));
        control.receive(lease('host', token(11), 2));
      },
      renewViewer() {
        media.receive(asBuffer(tx.encrypt(RecordKind.Lease, 2, encodeUtf8(lease('viewer', token(12), 2)))!));
      },
      sendFrame(size = 4) {
        const jpeg = new Uint8Array(size);
        jpeg.set([0xff, 0xd8]);
        jpeg.set([0xff, 0xd9], size - 2);
        expect(session.sendFrame(jpeg)).toBe(true);
        const decrypted = rx.decrypt(new Uint8Array(media.records().at(-1)!));
        return decodeFramePayload(decrypted!.payload)!.frameIdBytes;
      },
      ack(id: Uint8Array, seq = 1) {
        media.receive(asBuffer(tx.encrypt(RecordKind.FrameAck, seq, id)!));
      },
    };
  }

  return {
    activate, control, evidence, envelopes, session, order, sent, acknowledged, signedStoppedCount,
    stopNotice: () => raw(sign({ type: TYPE_STOP, digest, challenge: token(7), deadlineMs: Date.now() + 2_000 })),
    endedNotice: (confirmed: boolean) => raw(sign({ type: TYPE_ENDED, digest,
      reason: confirmed ? 'stop_confirmed' : 'lane_dropped', confirmed, endedMs: Date.now() })),
    tamperedStop: () => raw(sign({ type: TYPE_STOP, digest: token(8), challenge: token(7), deadlineMs: Date.now() + 2_000 })),
    get terminal() { return terminal; },
    get stoppedBeforeEvidence() { return stoppedBeforeEvidence; },
  };
}

for (const first of ['host', 'viewer'] as const) {
  test(`emits one native grant per pair of renewals with ${first} first`, async () => {
    let now = 1000;
    const restore = replaceGlobal('performance', { now: () => now });
    try {
      await withTransport((fx) => {
        const wire = fx.activate();
        expect(wire.grants).toEqual([1]);
        now += 810;
        if (first === 'host') wire.renewHost();
        else wire.renewViewer();
        expect(wire.grants).toEqual([1]);
        now += 1;
        if (first === 'host') wire.renewViewer();
        else wire.renewHost();
        expect(wire.grants).toEqual([1, 2]);
        expect(fx.session.state).toBe('active');
      });
    } finally {
      restore();
    }
  });
}

for (const initiator of ['host', 'viewer'] as const) {
  test(`relays exact signed Stop evidence after local cleanup for the ${initiator} initiator`, async () => {
    await withTransport((fx) => {
      fx.control.receive(fx.evidence.manifest);
      if (initiator === 'host') fx.session.stop();
      const stop = fx.stopNotice();
      fx.control.receive(stop);
      expect(fx.stoppedBeforeEvidence).toBe(false);
      expect(fx.signedStoppedCount()).toBe(1);
      const ended = fx.endedNotice(true);
      fx.control.receive(ended);
      expect(fx.order).toEqual(['MANIFEST', 'cleanup', 'STOP', 'ENDED', 'end']);
      expect(fx.envelopes).toEqual({ MANIFEST: fx.evidence.manifest, STOP: stop, ENDED: ended });
      expect(fx.terminal).toMatchObject({ signedEnded: true, confirmed: true });
      expect(fx.session.getSnapshot().end).toEqual(fx.terminal);
      expect(fx.terminal).not.toHaveProperty('rawText');
    });
  });
}

test('revokes before forwarding a spontaneous signed Ended and leaves a failed post unconfirmed', async () => {
  await withTransport((fx) => {
    fx.control.receive(fx.evidence.manifest);
    const ended = fx.endedNotice(false);
    fx.control.receive(ended);
    expect(fx.order).toEqual(['MANIFEST', 'cleanup', 'ENDED', 'end']);
    expect(fx.envelopes.ENDED).toBe(ended);
    expect(fx.terminal).toMatchObject({ signedEnded: true, confirmed: false });
  });
  await withTransport((fx) => {
    fx.control.receive(fx.evidence.manifest);
    fx.control.receive(fx.stopNotice());
    fx.control.receive(fx.endedNotice(true));
    expect(fx.signedStoppedCount()).toBe(1);
    expect(fx.terminal).toMatchObject({ signedEnded: true, confirmed: false });
  }, 'ENDED');
});

test('never relays malformed, wrong-scope, or unsupported signed outcomes', async () => {
  await withTransport((fx) => {
    fx.control.receive(fx.evidence.manifest.replace('"signature":', '"signature":"bad","signature":'));
    expect(fx.order).toEqual(['cleanup', 'end']);
  });
  await withTransport((fx) => {
    fx.control.receive(fx.evidence.manifest);
    fx.control.receive(fx.tamperedStop());
    expect(fx.order).toEqual(['MANIFEST', 'cleanup']);
    fx.control.receive(fx.endedNotice(true));
    expect(fx.order).toEqual(['MANIFEST', 'cleanup', 'end']);
    expect(fx.terminal).toMatchObject({ signedEnded: false, confirmed: false });
  });
  await withTransport((fx) => {
    fx.control.receive(fx.evidence.manifest);
    fx.control.receive(fx.stopNotice());
    expect(fx.signedStoppedCount()).toBe(0);
    expect(fx.order).toEqual(['MANIFEST', 'cleanup', 'STOP', 'end']);
    expect(fx.terminal).toMatchObject({ signedEnded: false, confirmed: false });
  }, 'STOP');
});

test('caps all unpainted picture bytes, including both envelopes, even if a capture finishes late', async () => {
  await withTransport((fx) => {
    const wire = fx.activate();
    const snapshot = () => fx.session.getSnapshot();
    const overhead = 19 + 17 + 24;
    const available = snapshot().frameBudgetBytes!;
    expect(available + overhead).toBe(40 * 1024);
    const jpeg = new Uint8Array(available);
    jpeg.set([0xff, 0xd8]);
    jpeg.set([0xff, 0xd9], available - 2);
    wire.sendFrame(8192 - overhead);
    expect(snapshot().canSendFrame).toBe(true);
    const left = snapshot().frameBudgetBytes!;
    expect(left + overhead).toBe(32 * 1024);
    expect(fx.session.sendFrame(jpeg)).toBe(false);
    jpeg.set([0xff, 0xd9], left - 1);
    expect(fx.session.sendFrame(jpeg.subarray(0, left + 1))).toBe(false);
    expect(fx.sent).toEqual([1]);
    const id = wire.sendFrame(left);
    expect(snapshot().canSendFrame).toBe(false);
    expect(snapshot().frameBudgetBytes).toBe(0);
    wire.ack(id);
    expect(fx.acknowledged).toEqual([2]);
    expect(snapshot().canSendFrame).toBe(true);
  });
});

test('a laptop with 1636 ms left can receive an idle update and the next renewal on a slow link', async () => {
  let now = 1000;
  const restore = replaceGlobal('performance', { now: () => now });
  try {
    await withTransport((fx) => {
      const wire = fx.activate();
      const snapshot = () => fx.session.getSnapshot();
      const bytes = snapshot().frameBudgetBytes!;
      expect(bytes).toBe(40 * 1024 - 60);
      const id = wire.sendFrame(bytes);
      expect(snapshot().canSendFrame).toBe(false);
      // At 680 kbit/s, allow for the encrypted headers, a small update
      // already in flight and one 260 ms challenge interval.
      const deliveryMs = Math.ceil((bytes + 8192 + 1024) / 85);
      expect(deliveryMs + 260).toBeLessThan(1636);
      now += 410;
      wire.renewHost();
      wire.renewViewer();
      expect(wire.grants).toEqual([1, 2]);
      expect(snapshot().canSendFrame).toBe(false);
      now += deliveryMs - 410;
      wire.ack(id, 2);
      expect(snapshot().canSendFrame).toBe(true);
      expect(snapshot().frameBudgetBytes).toBe(32 * 1024 - 60);
    });
  } finally {
    restore();
  }
});

test('only notifies the exact sequence after the peer lease and nonce pass encrypted ACK validation', async () => {
  await withTransport((fx) => {
    const wire = fx.activate();
    const first = wire.sendFrame();
    const second = wire.sendFrame();
    expect(fx.sent).toEqual([1, 2]);
    expect(fx.acknowledged).toEqual([]);
    wire.ack(second);
    expect(fx.acknowledged).toEqual([2]);
    wire.ack(first);
    expect(fx.acknowledged).toEqual([2]);
    expect(fx.session.state).toBe('stopping');
  });
  await withTransport((fx) => {
    const wire = fx.activate();
    const frame = wire.sendFrame();
    frame[8] = frame[8]! ^ 1;
    wire.ack(frame);
    expect(fx.acknowledged).toEqual([]);
    expect(fx.session.state).toBe('stopping');
  });
  await withTransport((fx) => {
    const wire = fx.activate();
    wire.ack(wire.sendFrame(), 2);
    expect(fx.acknowledged).toEqual([]);
    expect(fx.session.state).toBe('stopping');
  });
});
