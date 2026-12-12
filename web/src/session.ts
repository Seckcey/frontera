import { parseInput, type RemoteInput } from './input';
import { fingerprint, isManagedRelayIPv4, messageFrom, PeerLease, readIdentity, readManagedEmployeeIdentity, readManagedRelayIdentity, readManagedTestIdentity,
  type Identity, type Invitation, type WireMessage } from './protocol';
import type { HostSurface } from './surfaces';

export type SessionView = {
  joined(identity: Identity): void;
  progress(label: string, detail: string): void;
  ready(): void;
  requestPhase?(phase: 'sending' | 'sent' | 'connecting'): void;
  consent(): void;
  inputs(enabled: boolean): void;
  video(stream: MediaStream | null): void;
  stats(route: string, frame: string, transport: string): void;
  stopped(label: string, detail: string): void;
};

const stopReasons = new Map([
  ['authorization_ended', 'Access to this session ended in Milepost.'],
  ['declined', 'The person at the device declined this request.'],
  ['expired', 'The session grant expired.'],
  ['host_disconnected', 'The shared device lost its signaling connection.'],
  ['viewer_disconnected', 'The technician lost their signaling connection.'],
  ['host_stopped', 'The person at the shared device stopped the session.'],
  ['viewer_stopped', 'The technician stopped the session.'],
  ['interrupted', 'The connection was interrupted.'],
  ['service_shutdown', 'The local signaling service shut down.'],
]);

const assignmentStopReasons = new Map([
  ['authorization_ended', 'Access to this work-from-home session ended.'],
  ['viewer_disconnected', 'The viewer lost their signaling connection.'],
  ['viewer_stopped', 'The viewer stopped the session.'],
]);

type StopSource = 'requested' | 'local-failure' | 'peer-loss' | 'signaling';
export type ManagedSessionMode = 'managed-test' | { kind: 'managed-relay'; trustedIPv4: string } |
  { kind: 'assigned'; trustedIPv4?: string };
const peerLossGraceMs = 150;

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
  private readonly verifyIdentity: typeof readIdentity;
  private readonly requireBothRelayed: boolean;
  private readonly assigned: boolean;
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
  private peerLossTimer?: number;
  private receiptReady = false;
  private requestAt?: number;
  private firstFrameAt?: number;
  private verifiedRoute?: 'Direct' | 'Relay';
  private wireQueue = Promise.resolve();
  private endDetail = 'The session has ended.';
  private provisionalPeerLoss = false;

  constructor(
    invitation: Invitation,
    private readonly view: SessionView,
    private readonly surface?: HostSurface,
    mode: 'attended' | ManagedSessionMode = 'attended',
  ) {
    this.invitation = { id: invitation.id, role: invitation.role };
    this.lease = new PeerLease(invitation.id);
    this.assigned = typeof mode === 'object' && mode.kind === 'assigned';
    this.requireBothRelayed = typeof mode === 'object' && mode.trustedIPv4 !== undefined;
    if (typeof mode === 'object') {
      const { trustedIPv4 } = mode;
      if (mode.kind === 'managed-relay' && isManagedRelayIPv4(mode.trustedIPv4)) {
        this.verifyIdentity = message => readManagedRelayIdentity(message, mode.trustedIPv4);
      } else if (mode.kind === 'assigned' && (trustedIPv4 === undefined || isManagedRelayIPv4(trustedIPv4))) {
        this.verifyIdentity = message => readManagedEmployeeIdentity(message, trustedIPv4);
      } else throw new Error('Invalid managed relay configuration.');
    } else {
      this.verifyIdentity = mode === 'managed-test' ? readManagedTestIdentity : readIdentity;
    }
    const url = new URL('/ws', invitation.origin);
    if (url.username || url.password) throw new Error('Invalid signaling origin.');
    const secure = url.protocol === 'https:';
    if (secure && invitation.role === 'viewer' && typeof mode === 'object' &&
        mode.trustedIPv4 !== undefined && mode.trustedIPv4 !== '127.0.0.1') {
      url.pathname = '/frontera/ws';
    }
    url.protocol = secure ? 'wss:' : 'ws:';
    this.socket = new WebSocket(url);
    let key = invitation.key;
    this.socket.addEventListener('open', () => {
      if (!this.closing) this.send({ type: 'join', ...this.invitation, key });
      key = '';
    }, { once: true });
    this.socket.addEventListener('close', () => {
      key = '';
      if (!this.closing) this.halt('The signaling connection closed.', 'signaling');
      if (!this.ended) this.finish(false);
    }, { once: true });
    this.socket.addEventListener('message', event => this.receive(event.data));
    const pageEvents = { signal: this.abort.signal };
    window.addEventListener('pagehide', () => this.halt('This page was closed.', 'local-failure'), { ...pageEvents, once: true });
    window.addEventListener('offline', () => this.halt('The browser went offline.', 'local-failure'), pageEvents);
    document.addEventListener('freeze', () => this.halt('The browser suspended this page.', 'local-failure'), { ...pageEvents, once: true });
    if (surface) {
      window.addEventListener('blur', () => surface.input({ type: 'release' }), pageEvents);
      document.addEventListener('visibilitychange', () => { if (document.hidden) surface.input({ type: 'release' }); }, pageEvents);
    }
  }

  async request(): Promise<void> {
    if (!this.ready || this.closing || this.peer || this.invitation.role !== 'viewer') return;
    this.requestAt = performance.now();
    this.view.progress('Preparing access request', 'Preparing the network route.');
    this.view.requestPhase?.('sending');
    try {
      const peer = this.createPeer();
      peer.addTransceiver('video', { direction: 'recvonly' });
      this.configureChannel(peer.createDataChannel('frontera-input', { ordered: true }));
      await peer.setLocalDescription(await peer.createOffer());
      const sdp = await completeIce(peer, this.abort.signal);
      if (this.closing) return;
      this.offerPin = fingerprint(sdp);
      if (!this.offerPin) throw new Error('Invalid local offer fingerprint.');
      if (!this.send({ type: 'offer', sdp })) {
        this.halt('The signaling connection closed before the access request was sent.', 'signaling');
        return;
      }
      this.view.progress('Waiting for approval', 'The person at the shared device needs to accept this request.');
      this.view.requestPhase?.('sent');
    } catch {
      if (!this.closing) this.halt(this.assigned ? 'The viewer could not prepare a network route.' :
        'The technician could not prepare a network route.', 'local-failure');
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
      if (!video) throw new Error(this.assigned ? 'The viewer did not offer a video receiver.' : 'The technician did not offer a video receiver.');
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
      else this.halt('The shared device could not prepare the connection.', 'local-failure');
    }
  }

  decline(nativeDecline = false): void {
    if (this.closing || !this.offer && !nativeDecline) return;
    this.send({ type: 'decline' });
    this.halt('The person at the device declined this request.', 'signaling');
  }

  stop(detail?: string): void {
    this.halt(detail ?? 'You stopped the session.', detail === undefined ? 'requested' : 'local-failure');
  }

  presentedFrame(): boolean {
    if (!this.active() || !this.shownStream || this.requestAt === undefined) return false;
    if (this.firstFrameAt === undefined) {
      this.firstFrameAt = Math.round(performance.now() - this.requestAt);
      this.refreshAccess();
    }
    return this.channel?.readyState === 'open' && this.verifiedRoute !== undefined;
  }

  sendInput(input: RemoteInput): boolean {
    const channel = this.channel;
    if (!channel || channel.readyState !== 'open' || !this.active() || !this.verifiedRoute || this.firstFrameAt === undefined) return false;
    if (channel.bufferedAmount > 16_384) {
      this.halt('The connection could no longer deliver input safely.', 'local-failure');
      return false;
    }
    try {
      channel.send(JSON.stringify(input));
      return true;
    } catch {
      this.halt('The controls lost their connection.', 'peer-loss');
      return false;
    }
  }

  private active(): boolean {
    return !this.closing && this.peer?.connectionState === 'connected' && this.lease.remaining() > 0;
  }

  private receive(payload: unknown): void {
    if (this.ended) return;
    const receivedAt = performance.now();
    const message = messageFrom(payload);
    if (!message) { this.halt('The signaling service sent an invalid message.', 'local-failure'); return; }
    const type = message.type;
    if (type === 'stop' || type === 'ended') {
      const reason = typeof message.reason === 'string'
        ? (this.assigned ? assignmentStopReasons.get(message.reason) : undefined) ?? stopReasons.get(message.reason)
        : undefined;
      const peerStop = this.invitation.role === 'host' ? 'viewer_stopped' : 'host_stopped';
      if (!this.closing) this.halt(reason ?? 'The signaling service ended the session.', 'signaling');
      else if (this.provisionalPeerLoss && (message.reason === peerStop || message.reason === 'authorization_ended') && reason) {
        // The peer can close media before its stop reaches this browser over signaling.
        this.endDetail = reason;
        this.provisionalPeerLoss = false;
        if (type === 'stop') this.showStopping();
      }
      if (type === 'stop' && reason && this.peerLossTimer !== undefined) {
        window.clearTimeout(this.peerLossTimer);
        this.peerLossTimer = undefined;
        this.flushReceipt();
      }
      if (type === 'ended') this.finish(message.confirmed === true);
      return;
    }
    if (this.closing) return;
    if (type === 'error') {
      const detail = this.identity ? 'The signaling service rejected the connection.' : 'This invitation is invalid, expired, or already used.';
      this.halt(detail, 'signaling');
      this.finish(false);
      return;
    }
    this.wireQueue = this.wireQueue.then(async () => {
      if (!this.closing) await this.handle(message, receivedAt);
    }).catch(() => { this.halt('Session verification failed and access was stopped.', 'local-failure'); });
  }

  private async handle(message: WireMessage, receivedAt: number): Promise<void> {
    const { type, id, role, sdp } = message;
    if (type === 'joined' && !this.identity && id === this.invitation.id && role === this.invitation.role) {
      const identity = this.verifyIdentity(message);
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
      this.leaseTimer = window.setTimeout(() => this.halt('The session grant expired.', 'local-failure'), remaining);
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
        this.halt('The peer connection was interrupted.', 'peer-loss');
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
      event.track.addEventListener('ended', () => this.halt('The shared video track ended.', 'peer-loss'), { once: true });
      this.refreshAccess();
    });
    return peer;
  }

  private configureChannel(channel: RTCDataChannel): void {
    if (this.closing || this.channel || channel.label !== 'frontera-input' || !channel.ordered ||
        channel.maxPacketLifeTime !== null || channel.maxRetransmits !== null) {
      channel.close();
      if (!this.closing) this.halt('The peer opened an unexpected control channel.', 'local-failure');
      return;
    }
    this.channel = channel;
    channel.addEventListener('open', () => this.refreshAccess());
    channel.addEventListener('close', () => this.halt('The controls lost their connection.', 'peer-loss'));
    channel.addEventListener('error', () => this.halt('The controls lost their connection.', 'peer-loss'));
    channel.addEventListener('message', event => {
      if (!this.active()) return;
      const input = parseInput(event.data);
      if (!input || !this.surface) { this.halt('The peer sent an invalid control message.', 'local-failure'); return; }
      this.surface.input(input);
    });
    this.refreshAccess();
  }

  private waitForConnection(): void {
    this.view.progress('Connecting', 'Verifying the peer and network route.');
    this.view.requestPhase?.('connecting');
    this.connectionTimer = window.setTimeout(() => {
      if (!this.active() || !this.verifiedRoute) this.halt('A verified peer connection could not be established.', 'local-failure');
      else if (!this.surface && this.firstFrameAt === undefined) this.halt('The shared device did not deliver a picture.', 'local-failure');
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
        if (this.identity?.relay !== (route === 'Relay') ||
            (this.requireBothRelayed && (localType !== 'relay' || remoteType !== 'relay'))) {
          this.halt('The selected network route did not match the requested test.', 'local-failure');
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

  private send(message: WireMessage): boolean {
    if (this.socket.readyState !== WebSocket.OPEN) return false;
    this.socket.send(JSON.stringify(message));
    return true;
  }

  private sendShutdown(type: 'stop' | 'interrupt' | 'stopped'): void {
    try { this.send({ type }); } catch {
      // Signaling failure cannot block local shutdown.
    }
  }

  private showStopping(): void {
    this.view.stopped('Stopping session', `${this.endDetail} Waiting for the shared device’s receipt.`);
  }

  private flushReceipt(): void {
    if (!this.receiptReady || this.peerLossTimer !== undefined || this.ended) return;
    this.receiptReady = false;
    this.sendShutdown('stopped');
  }

  private halt(detail: string, source: StopSource): void {
    if (this.closing) return;
    this.closing = true;
    this.endDetail = detail;
    this.provisionalPeerLoss = source === 'peer-loss';
    if (source === 'requested') this.sendShutdown('stop');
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
    if (source === 'local-failure') this.sendShutdown('interrupt');
    if (source === 'peer-loss') {
      // Media is already closed. Let a Stop already queued by the peer reach signaling.
      this.peerLossTimer = window.setTimeout(() => {
        this.peerLossTimer = undefined;
        this.sendShutdown('interrupt');
        this.flushReceipt();
      }, peerLossGraceMs);
    }
    const stopped = this.surface?.stop();
    if (stopped instanceof Promise) void stopped.then(ready => {
      this.receiptReady = ready;
      this.flushReceipt();
    });
    else if (stopped) {
      this.receiptReady = true;
      this.flushReceipt();
    }
    this.showStopping();
    this.stopTimer = window.setTimeout(() => this.finish(false), 6_000);
  }

  private finish(confirmed: boolean): void {
    if (this.ended) return;
    this.ended = true;
    window.clearTimeout(this.stopTimer);
    window.clearTimeout(this.peerLossTimer);
    this.socket.close();
    this.view.stopped(confirmed ? 'Session ended · confirmed' : 'Session ended · unconfirmed',
      `${this.endDetail} ${confirmed ? 'The shared device confirmed its shutdown.' : 'A shutdown receipt was unavailable.'}`);
  }
}
