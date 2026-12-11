import { parseInput, type RemoteInput } from './input';
import { fingerprint, messageFrom, PeerLease, readIdentity, type Identity, type Invitation, type WireMessage } from './protocol';
import type { HostSurface } from './surfaces';

export type SessionView = {
  joined(identity: Identity): void;
  progress(label: string, detail: string): void;
  ready(): void;
  consent(): void;
  inputs(enabled: boolean): void;
  video(stream: MediaStream | null): void;
  stats(route: string, frame: string, transport: string): void;
  stopped(label: string, detail: string): void;
};

const stopReasons = new Map([
  ['declined', 'The person at the device declined this request.'],
  ['expired', 'The session grant expired.'],
  ['host_disconnected', 'The shared device lost its signaling connection.'],
  ['viewer_disconnected', 'The technician lost their signaling connection.'],
  ['host_stopped', 'The person at the shared device stopped the session.'],
  ['viewer_stopped', 'The technician stopped the session.'],
  ['service_shutdown', 'The local signaling service shut down.'],
]);

async function completeIce(peer: RTCPeerConnection, signal: AbortSignal): Promise<string> {
  if (signal.aborted) throw new Error('The connection closed.');
  if (peer.iceGatheringState !== 'complete') {
    await new Promise<void>((resolve, reject) => {
      const cleanup = () => {
        peer.removeEventListener('icegatheringstatechange', checkState);
        signal.removeEventListener('abort', abort);
        window.clearTimeout(timeout);
      };
      const abort = () => { cleanup(); reject(new Error('The connection closed.')); };
      const checkState = () => {
        if (peer.iceGatheringState === 'complete') { cleanup(); resolve(); }
      };
      const timeout = window.setTimeout(() => { cleanup(); reject(new Error('Gathering network routes timed out.')); }, 15_000);
      peer.addEventListener('icegatheringstatechange', checkState);
      signal.addEventListener('abort', abort, { once: true });
      checkState();
    });
  }
  const sdp = peer.localDescription?.sdp;
  if (!sdp || !sdp.includes('a=candidate:')) throw new Error('No network route could be gathered.');
  return sdp;
}

export class PeerSession {
  private readonly socket: WebSocket;
  private readonly lease: PeerLease;
  private readonly abort = new AbortController();
  private readonly invitation: Pick<Invitation, 'id' | 'role'>;
  private identity?: Identity;
  private peer?: RTCPeerConnection;
  private channel?: RTCDataChannel;
  private sender?: RTCRtpSender;
  private hostTrack?: MediaStreamTrack;
  private stream?: MediaStream;
  private shownStream?: MediaStream;
  private offer?: string;
  private offerPin?: string;
  private answerPin?: string;
  private ready = false;
  private closing = false;
  private ended = false;
  private leaseTimer?: number;
  private stopTimer?: number;
  private statsTimer?: number;
  private connectionTimer?: number;
  private requestAt?: number;
  private firstFrameAt?: number;
  private verifiedRoute?: 'Direct' | 'Relay';
  private wireQueue = Promise.resolve();
  private endDetail = 'The session has ended.';

  constructor(invitation: Invitation, private readonly view: SessionView, private readonly surface?: HostSurface) {
    this.invitation = { id: invitation.id, role: invitation.role };
    this.lease = new PeerLease(invitation.id);
    const url = new URL('/ws', invitation.origin);
    url.protocol = url.protocol === 'https:' ? 'wss:' : 'ws:';
    this.socket = new WebSocket(url);
    let key = invitation.key;
    this.socket.addEventListener('open', () => {
      if (!this.closing) this.send({ type: 'join', ...this.invitation, key });
      key = '';
    }, { once: true });
    this.socket.addEventListener('close', () => {
      key = '';
      if (!this.closing) this.halt('The signaling connection closed.', false);
      if (!this.ended) this.finish(false);
    }, { once: true });
    this.socket.addEventListener('message', event => this.receive(event.data));
    window.addEventListener('pagehide', () => this.halt('This page was closed.', true), { once: true });
    window.addEventListener('offline', () => this.halt('The browser went offline.', true));
    document.addEventListener('freeze', () => this.halt('The browser suspended this page.', true), { once: true });
    if (surface) {
      window.addEventListener('blur', () => surface.input({ type: 'release' }));
      document.addEventListener('visibilitychange', () => { if (document.hidden) surface.input({ type: 'release' }); });
    }
  }

  async request(): Promise<void> {
    if (!this.ready || this.closing || this.peer || this.invitation.role !== 'viewer') return;
    this.requestAt = performance.now();
    this.view.progress('Waiting for approval', 'The person at the shared device needs to accept this request.');
    try {
      const peer = this.createPeer();
      peer.addTransceiver('video', { direction: 'recvonly' });
      this.configureChannel(peer.createDataChannel('frontera-input', { ordered: true }));
      await peer.setLocalDescription(await peer.createOffer());
      const sdp = await completeIce(peer, this.abort.signal);
      if (this.closing) return;
      this.offerPin = fingerprint(sdp);
      if (!this.offerPin) throw new Error('Invalid local offer fingerprint.');
      this.send({ type: 'offer', sdp });
    } catch {
      if (!this.closing) this.halt('The technician could not prepare a network route.', true);
    }
  }

  async accept(): Promise<void> {
    if (!this.ready || this.closing || this.peer || !this.offer || !this.surface || this.invitation.role !== 'host') return;
    const offer = this.offer;
    this.offer = undefined;
    this.view.progress('Preparing the connection', 'Access begins when the session grant and both peers are verified.');
    try {
      const track = await this.surface.prepare();
      if (this.closing) { track.stop(); return; }
      const peer = this.createPeer();
      await peer.setRemoteDescription({ type: 'offer', sdp: offer });
      if (this.closing) return;
      const video = peer.getTransceivers().find(transceiver => transceiver.receiver.track.kind === 'video');
      if (!video) throw new Error('The technician did not offer a video receiver.');
      video.direction = 'sendonly';
      this.sender = video.sender;
      this.hostTrack = track;
      await peer.setLocalDescription(await peer.createAnswer());
      const sdp = await completeIce(peer, this.abort.signal);
      if (this.closing) return;
      this.answerPin = fingerprint(sdp);
      if (!this.answerPin) throw new Error('Invalid local answer fingerprint.');
      this.send({ type: 'answer', sdp });
      this.waitForConnection();
    } catch (error) {
      if (this.closing) return;
      if (error instanceof DOMException && error.name === 'NotAllowedError') this.decline(true);
      else this.halt('The shared device could not prepare the connection.', true);
    }
  }

  decline(nativeDecline = false): void {
    if (this.closing || !this.offer && !nativeDecline) return;
    this.send({ type: 'decline' });
    this.halt('The person at the device declined this request.', false);
  }

  stop(detail = 'You stopped the session.'): void {
    this.halt(detail, true);
  }

  presentedFrame(): void {
    if (!this.active() || !this.shownStream || this.firstFrameAt !== undefined || this.requestAt === undefined) return;
    this.firstFrameAt = Math.round(performance.now() - this.requestAt);
    this.refreshAccess();
  }

  sendInput(input: RemoteInput): boolean {
    const channel = this.channel;
    if (!channel || channel.readyState !== 'open' || !this.active() || !this.verifiedRoute || this.firstFrameAt === undefined) return false;
    if (channel.bufferedAmount > 16_384) {
      this.halt('The connection could no longer deliver input safely.', true);
      return false;
    }
    try {
      channel.send(JSON.stringify(input));
      return true;
    } catch {
      this.halt('The controls lost their connection.', true);
      return false;
    }
  }

  private active(): boolean {
    return !this.closing && this.peer?.connectionState === 'connected' && this.lease.remaining() > 0;
  }

  private receive(payload: unknown): void {
    const receivedAt = performance.now();
    const message = messageFrom(payload);
    if (!message) { this.halt('The signaling service sent an invalid message.', true); return; }
    const type = message.type;
    if (type === 'stop') {
      const reason = typeof message.reason === 'string' ? stopReasons.get(message.reason) : undefined;
      this.halt(reason ?? 'The signaling service ended the session.', false);
      return;
    }
    if (type === 'ended') {
      this.halt('The signaling service ended the session.', false);
      this.finish(message.confirmed === true);
      return;
    }
    if (this.closing) return;
    if (type === 'error') {
      const detail = this.identity ? 'The signaling service rejected the connection.' : 'This invitation is invalid, expired, or already used.';
      this.halt(detail, false);
      this.finish(false);
      return;
    }
    this.wireQueue = this.wireQueue.then(async () => {
      if (!this.closing) await this.handle(message, receivedAt);
    }).catch(() => { this.halt('Session verification failed and access was stopped.', true); });
  }

  private async handle(message: WireMessage, receivedAt: number): Promise<void> {
    const { type, id, role, sdp } = message;
    if (type === 'joined' && !this.identity && id === this.invitation.id && role === this.invitation.role) {
      const identity = readIdentity(message);
      if (!identity) throw new Error('Invalid joined identity');
      this.identity = identity;
      this.view.joined(identity);
      return;
    }
    if (!this.identity) throw new Error('Missing joined identity');
    if (type === 'ready' && !this.ready) {
      this.ready = true;
      this.view.ready();
    } else if (type === 'offer' && this.ready && this.invitation.role === 'host' &&
               typeof sdp === 'string' && !this.offerPin) {
      this.offerPin = fingerprint(sdp);
      if (!this.offerPin) throw new Error('Invalid peer offer fingerprint');
      this.offer = sdp;
      this.view.consent();
    } else if (type === 'answer' && this.invitation.role === 'viewer' && this.peer && this.offerPin &&
               typeof sdp === 'string' && !this.answerPin) {
      this.answerPin = fingerprint(sdp);
      if (!this.answerPin) throw new Error('Invalid peer answer fingerprint');
      await this.peer.setRemoteDescription({ type: 'answer', sdp });
      if (!this.closing) this.waitForConnection();
    } else if (type === 'lease') {
      const now = performance.now();
      if (!this.lease.accept(message, this.offerPin, this.answerPin, receivedAt, now)) throw new Error('Invalid peer lease');
      const remaining = this.lease.remaining(now);
      if (!remaining) throw new Error('Expired peer lease');
      window.clearTimeout(this.leaseTimer);
      this.leaseTimer = window.setTimeout(() => this.halt('The session grant expired.', true), remaining);
      this.surface?.grant(this.lease.sequence, remaining);
      if (this.sender && this.hostTrack && !this.sender.track) await this.sender.replaceTrack(this.hostTrack);
      this.refreshAccess();
    } else {
      throw new Error('Unexpected signaling message');
    }
  }

  private createPeer(): RTCPeerConnection {
    if (!this.identity) throw new Error('Missing joined identity');
    const peer = new RTCPeerConnection({
      bundlePolicy: 'max-bundle',
      iceServers: this.identity.iceServers,
      iceTransportPolicy: this.identity.relay ? 'relay' : 'all',
    });
    this.peer = peer;
    peer.addEventListener('connectionstatechange', () => {
      if (this.closing) return;
      if (['disconnected', 'failed', 'closed'].includes(peer.connectionState)) {
        this.halt('The peer connection was interrupted.', true);
      } else {
        this.refreshAccess();
      }
    });
    peer.addEventListener('datachannel', event => this.configureChannel(event.channel));
    peer.addEventListener('track', event => {
      if (this.closing || this.invitation.role !== 'viewer' || event.track.kind !== 'video' || this.stream) {
        event.track.stop();
        return;
      }
      this.stream = new MediaStream([event.track]);
      event.track.addEventListener('ended', () => this.halt('The shared video track ended.', true), { once: true });
      this.refreshAccess();
    });
    return peer;
  }

  private configureChannel(channel: RTCDataChannel): void {
    if (this.closing || this.channel || channel.label !== 'frontera-input' || !channel.ordered ||
        channel.maxPacketLifeTime !== null || channel.maxRetransmits !== null) {
      channel.close();
      if (!this.closing) this.halt('The peer opened an unexpected control channel.', true);
      return;
    }
    this.channel = channel;
    channel.addEventListener('open', () => this.refreshAccess());
    channel.addEventListener('close', () => { if (!this.closing) this.halt('The controls lost their connection.', true); });
    channel.addEventListener('error', () => { if (!this.closing) this.halt('The controls lost their connection.', true); });
    channel.addEventListener('message', event => {
      if (!this.active()) return;
      const input = parseInput(event.data);
      if (!input || !this.surface) { this.halt('The peer sent an invalid control message.', true); return; }
      this.surface.input(input);
    });
    this.refreshAccess();
  }

  private waitForConnection(): void {
    this.view.progress('Connecting', 'Verifying the peer and network route.');
    this.connectionTimer = window.setTimeout(() => {
      if (!this.active() || !this.verifiedRoute) this.halt('A verified peer connection could not be established.', true);
      else if (!this.surface && this.firstFrameAt === undefined) this.halt('The shared device did not deliver a picture.', true);
    }, 18_000);
  }

  private refreshAccess(): void {
    if (!this.active()) return;
    if (this.stream && this.stream !== this.shownStream) {
      this.shownStream = this.stream;
      this.view.video(this.stream);
    }
    if (this.statsTimer === undefined) {
      void this.updateStats();
      this.statsTimer = window.setInterval(() => { void this.updateStats(); }, 750);
    }
    const showingPicture = this.firstFrameAt !== undefined;
    if (this.verifiedRoute) {
      if (this.surface) this.view.progress('Sharing is active', 'Either participant can stop the session at any time.');
      else if (showingPicture) this.view.progress('Connected to the shared device', 'Either participant can stop the session at any time.');
      else this.view.progress('Peer connected', 'Waiting for the first picture before enabling controls.');
    }
    this.view.inputs(this.channel?.readyState === 'open' && !!this.verifiedRoute && showingPicture);
  }

  private async updateStats(): Promise<void> {
    if (!this.peer || !this.active()) return;
    try {
      const report = await this.peer.getStats();
      if (!this.active()) return;
      const values = new Map<string, Record<string, unknown>>();
      report.forEach(row => values.set(row.id, row));
      const rows = [...values.values()];
      const transport = rows.find(row => row.type === 'transport' && typeof row.selectedCandidatePairId === 'string');
      const pair = typeof transport?.selectedCandidatePairId === 'string' ? values.get(transport.selectedCandidatePairId) :
        rows.find(row => row.type === 'candidate-pair' && row.nominated === true && row.state === 'succeeded');
      const local = typeof pair?.localCandidateId === 'string' ? values.get(pair.localCandidateId) : undefined;
      const remote = typeof pair?.remoteCandidateId === 'string' ? values.get(pair.remoteCandidateId) : undefined;
      const localType = local?.candidateType;
      const remoteType = remote?.candidateType;
      if (typeof localType === 'string' && typeof remoteType === 'string') {
        const route = localType === 'relay' || remoteType === 'relay' ? 'Relay' : 'Direct';
        if (this.identity?.relay !== (route === 'Relay')) {
          this.halt('The selected network route did not match the requested test.', true);
          return;
        }
        const routeChanged = this.verifiedRoute !== route;
        this.verifiedRoute = route;
        if (routeChanged) this.refreshAccess();
      }
      const inbound = rows.find(row => row.type === 'inbound-rtp' && row.kind === 'video');
      const outbound = rows.find(row => row.type === 'outbound-rtp' && row.kind === 'video');
      const video = this.surface ? outbound : inbound;
      const frame = typeof video?.frameWidth === 'number' && typeof video.frameHeight === 'number'
        ? `${video.frameWidth} × ${video.frameHeight}${typeof video.framesPerSecond === 'number' ? ` · ${video.framesPerSecond} fps` : ''}`
        : 'Waiting for video';
      const latency = typeof pair?.currentRoundTripTime === 'number' ? `${Math.round(pair.currentRoundTripTime * 1000)} ms round trip` : 'Measuring round trip';
      this.view.stats(this.verifiedRoute ? `${this.verifiedRoute} · verified` : 'Verifying route', frame,
        this.firstFrameAt === undefined ? latency : `${latency} · first frame ${(this.firstFrameAt / 1000).toFixed(1)} s`);
    } catch {
      // Browser diagnostics may be unavailable during teardown.
    }
  }

  private send(message: WireMessage): void {
    if (this.socket.readyState === WebSocket.OPEN) this.socket.send(JSON.stringify(message));
  }

  private halt(detail: string, notify: boolean): void {
    if (this.closing) return;
    this.closing = true;
    this.endDetail = detail;
    this.abort.abort();
    window.clearTimeout(this.leaseTimer);
    window.clearTimeout(this.connectionTimer);
    window.clearInterval(this.statsTimer);
    this.view.inputs(false);
    this.view.video(null);
    this.stream?.getTracks().forEach(track => track.stop());
    this.stream = undefined;
    this.shownStream = undefined;
    this.channel?.close();
    this.peer?.close();
    this.channel = undefined;
    this.peer = undefined;
    this.sender = undefined;
    this.hostTrack = undefined;
    this.identity = undefined;
    this.offer = undefined;
    this.offerPin = undefined;
    this.answerPin = undefined;
    if (notify) this.send({ type: 'stop' });
    const stopped = this.surface?.stop();
    if (stopped instanceof Promise) void stopped.then(value => { if (value) this.send({ type: 'stopped' }); });
    else if (stopped) this.send({ type: 'stopped' });
    this.view.stopped('Stopping session', `${detail} Waiting for the shared device’s receipt.`);
    this.stopTimer = window.setTimeout(() => this.finish(false), 6_000);
  }

  private finish(confirmed: boolean): void {
    if (this.ended) return;
    this.ended = true;
    window.clearTimeout(this.stopTimer);
    this.socket.close();
    this.view.stopped(confirmed ? 'Session ended · confirmed' : 'Session ended · unconfirmed',
      `${this.endDetail} ${confirmed ? 'The shared device confirmed its shutdown.' : 'A shutdown receipt was unavailable.'}`);
  }
}
