import sodium from 'libsodium-wrappers-sumo';
import { decodeDirect, decodeScoped, directLane, encodeDirect, Op, Route, Sender, type DirectRecord } from './staff-direct-contract';
import { equal, PictureWindow, sequence, type Scope, type Whole, type Picture } from './staff-picture-window';
import { decodeConsole, encodeConsole, type ConsoleMessage } from './staff-console-records';
import { signConsole, signDirect } from './staff-console-proof';

type Offer = Extract<DirectRecord, {op: typeof Op.Offer}>;
type Screen = Extract<ConsoleMessage, {op: 'screen'}>;
const text = (b: Uint8Array) => new TextDecoder('ascii').decode(b);
const bytes = (s: string) => new TextEncoder().encode(s);
const hash = (b: Uint8Array) => sodium.crypto_hash_sha256(b);
const sameScope = (a: Scope, b: Scope) => a.epoch === b.epoch && a.mapping === b.mapping && a.generation === b.generation && equal(a.digest, b.digest);
const session = (digest: Uint8Array): Scope => ({digest, epoch: 0, generation: 0, mapping: 0});
const scopeOf = ({digest, epoch, generation, mapping}: Scope): Scope => ({digest, epoch, generation, mapping});
const buffer = (data: Uint8Array) => new Uint8Array(data).buffer;
const zero = new Uint8Array(24);

// Supplied only by a qualified pilot environment. No page, URL, SDP attribute,
// remote capability or post-gathering filter can establish profile privacy.
export interface DirectProfile {
  qualified(): boolean;
  allows(address: string, local: boolean): boolean;
  create?(config: RTCConfiguration): RTCPeerConnection;
}
function admitted(profile: DirectProfile, address: string, port: number, local: boolean) {
  const parts = address.split('.');
  if (parts.length !== 4 || parts.some(x => !/^(0|[1-9]\d{0,2})$/.test(x) || +x > 255) ||
      !Number.isInteger(port) || port < 49152 || port > 65535) return false;
  const [a,b] = parts.map(Number);
  return (a === 10 || a === 172 && b! >= 16 && b! <= 31 || a === 192 && b === 168 ||
    a === 100 && b! >= 64 && b! <= 127) && profile.allows(address, local);
}
export function allowedCandidate(value: string, profile: DirectProfile, local: boolean, ufrag: string): boolean {
  if (value.length > 1024 || !/^[\x20-\x7e]+$/.test(value)) return false;
  const f = value.split(' ');
  if (f.length < 8 || f.length % 2 || !/^candidate:[A-Za-z0-9+/]{1,32}$/.test(f[0]!) ||
      f[1] !== '1' || f[2]?.toLowerCase() !== 'udp' || !/^[1-9]\d{0,9}$/.test(f[3]!) || +f[3]! > 0xffffffff ||
      !/^[1-9]\d{4}$/.test(f[5]!) || !admitted(profile, f[4]!, +f[5]!, local) || f[6] !== 'typ' || f[7] !== 'host') return false;
  const seen = new Set<string>();
  for (let i = 8; i < f.length; i += 2) {
    const k = f[i]!, v = f[i + 1]!;
    if (seen.has(k) || !(k === 'ufrag' ? v === ufrag :
        ['generation', 'network-id', 'network-cost'].includes(k) && /^\d{1,9}$/.test(v))) return false;
    seen.add(k);
  }
  return true;
}

function description(sdp: string, offer: boolean) {
  const bad = (): never => { throw new Error('Invalid data description'); };
  if (sdp.length > 12288 || !sdp.endsWith('\r\n')) return bad();
  const lines = sdp.slice(0, -2).split('\r\n');
  if (lines[0] !== 'v=0' || lines.some(l => !/^[\x20-\x7e]{1,1024}$/.test(l))) return bad();
  const fields = new Map<string, string>();
  let media = false;
  for (const line of lines.slice(1)) {
    if (line === 'm=application 9 UDP/DTLS/SCTP webrtc-datachannel' && !media) { media = true; continue; }
    if (/^(o=\S+ \d+ \d+ IN IP4 [\d.]+|s=-|t=0 0|c=IN IP4 [\d.]+|a=msid-semantic: WMS(?: \*)?|a=sendrecv)$/.test(line)) {
      const name = line.slice(0, 2) === 'a=' ? line.split(':')[0]! : line[0]!;
      if (fields.has(name)) return bad();
      if (name === 'o' || name === 'c') {
        const ip = line.split(' ').pop()!.split('.').map(Number);
        if (ip.length !== 4 || !(ip.every(x => !x) || name === 'o' && ip[0] === 127 && !ip[1] && !ip[2] && ip[3] === 1)) return bad();
      }
      fields.set(name, line);
      continue;
    }
    const m = /^a=(group|mid|ice-ufrag|ice-pwd|ice-options|fingerprint|setup|sctp-port|max-message-size):(.+)$/.exec(line);
    if (!m || fields.has(m[1]!) || (!media && ['mid','sctp-port','max-message-size'].includes(m[1]!))) return bad();
    fields.set(m[1]!, m[2]!);
  }
  const get = (k: string) => fields.get(k) ?? '';
  const mid = get('mid'), ufrag = get('ice-ufrag'), pwd = get('ice-pwd'), fp = get('fingerprint');
  if (!media || !get('o') || !get('s') || !get('t') || !get('c') || !/^[A-Za-z0-9_-]{1,32}$/.test(mid) ||
      (get('group') && get('group') !== 'BUNDLE ' + mid) || get('ice-options') !== 'trickle' ||
      !/^[A-Za-z0-9+/]{4,256}$/.test(ufrag) || !/^[A-Za-z0-9+/]{22,256}$/.test(pwd) ||
      !/^sha-256 (?:[\da-fA-F]{2}:){31}[\da-fA-F]{2}$/.test(fp) ||
      !(offer ? get('setup') === 'actpass' : ['active', 'passive'].includes(get('setup'))) ||
      !/^\d{1,5}$/.test(get('sctp-port')) || !+get('sctp-port') || +get('sctp-port') > 65535 ||
      (fields.has('max-message-size') && (!/^\d{1,10}$/.test(get('max-message-size')) ||
        (+get('max-message-size') > 0 && +get('max-message-size') < 16384)))) return bad();
  return {mid, ufrag, pwd, fingerprint: sodium.from_hex(fp.slice(8).replaceAll(':', ''))};
}

type LinkEvents = {
  send(r: DirectRecord): boolean; fail(reason: number): void; live(): boolean;
  picture(wire: Uint8Array): void; hint(): void; invalid(): void;
  fresh(credentials: ReturnType<typeof description>): boolean;
};
export class DirectLink {
  private pc?: RTCPeerConnection;
  private channels = new Map<string, RTCDataChannel>();
  private local?: ReturnType<typeof description>;
  private remote?: ReturnType<typeof description>;
  private localSet = new Set<string>();
  private remoteSet = new Set<string>();
  private localDone = false;
  private remoteDone = false;
  private closed = false;
  private sending = false;
  private pending: (string | null)[] = [];
  private token?: Uint8Array;
  private echoed = false;
  private answered = false;
  private chain = Promise.resolve();
  ready = false;
  constructor(readonly scope: Scope, private profile: DirectProfile, private secret: Uint8Array,
    private host: Uint8Array, private events: LinkEvents) {}
  private live() { return !this.closed && this.events.live() && !this.closed; }
  private fail(reason = 3) { if (!this.closed) this.events.fail(reason); }
  private send(record: DirectRecord) { if (!this.live() || !this.events.send(record)) this.fail(); }

  start(offer: Offer, wire: Uint8Array): void {
    this.chain = this.answer(offer, wire).catch(() => this.fail());
  }
  private async answer(offer: Offer, wire: Uint8Array) {
    const sdp = text(offer.sdp);
    const remote = this.remote = description(sdp, true);
    if (!equal(remote.fingerprint, offer.fingerprint) || !this.events.fresh(remote) || !this.profile.qualified() || !this.live()) return this.fail();
    const config: RTCConfiguration = {iceServers: [], iceCandidatePoolSize: 0, bundlePolicy: 'max-bundle'};
    const pc = this.pc = this.profile.create?.(config) ?? new RTCPeerConnection(config);
    pc.ondatachannel = e => this.channel(e.channel);
    pc.onconnectionstatechange = pc.oniceconnectionstatechange = () => {
      if (['disconnected','closed','failed'].includes(pc.iceConnectionState) ||
          ['disconnected','closed','failed'].includes(pc.connectionState)) this.fail(2);
      else this.probe();
    };
    pc.onicecandidateerror = () => this.fail(2);
    pc.onicecandidate = ({candidate}) => {
      if (!this.live()) return;
      if (candidate?.candidate && (candidate.sdpMid !== remote.mid || candidate.sdpMLineIndex !== 0)) return this.fail();
      const value = candidate?.candidate || null;
      if (!value && (this.pending.includes(null) || this.localDone)) return;
      if (!this.sending) {
        if (this.pending.length >= 33) return this.fail();
        this.pending.push(value);
      } else this.trickle(value);
    };
    await pc.setRemoteDescription({type:'offer', sdp});
    if (!this.live()) return;
    const answer = await pc.createAnswer();
    if (!this.live()) return;
    const local = this.local = description(answer.sdp ?? '', false);
    if (local.mid !== remote.mid || local.ufrag === remote.ufrag || local.pwd === remote.pwd ||
        equal(local.fingerprint, remote.fingerprint) || !this.events.fresh(local) || !this.profile.qualified()) return this.fail();
    const record = {...this.scope, role: Sender.Viewer, op: Op.Answer, fingerprint: local.fingerprint,
      offerHash: hash(wire), sdp: bytes(answer.sdp!)} as const;
    if (!encodeDirect(record)) return this.fail();
    await pc.setLocalDescription(answer);
    if (!this.live()) return;
    this.send(record);
    this.sending = true;
    for (const c of this.pending.splice(0)) this.trickle(c);
  }

  private trickle(value: string | null) {
    if (!this.local || !this.live()) return;
    if (!value && this.localDone) return; // end-of-generation and end-of-gathering
    if (!value) {
      this.localDone = true;
      this.send({...this.scope, role: Sender.Viewer, op: Op.Gathered});
      return;
    }
    if (this.localDone || this.localSet.size >= 32 || this.localSet.has(value) ||
        !allowedCandidate(value, this.profile, true, this.local.ufrag)) return this.fail();
    this.localSet.add(value);
    this.send({...this.scope, role: Sender.Viewer, op: Op.Candidate, candidate: bytes(value)});
  }
  candidate(value: string | null) {
    if (!this.live() || !this.remote || this.remoteDone || (value !== null && (this.remoteSet.size >= 32 ||
        this.remoteSet.has(value) || !allowedCandidate(value, this.profile, false, this.remote.ufrag)))) return this.fail();
    if (value !== null) this.remoteSet.add(value);
    else this.remoteDone = true;
    this.chain = this.chain.then(async () => {
      if (this.live()) await this.pc!.addIceCandidate({candidate: value ?? '', sdpMid: this.remote!.mid, sdpMLineIndex: 0});
    }).catch(() => this.fail(2));
  }
  private channel(ch: RTCDataChannel) {
    const pic = ch.label === 'fc03.picture';
    if (!this.live() || (!pic && !['fc03.probe','fc03.return'].includes(ch.label)) || this.channels.has(ch.label) ||
        ch.protocol !== 'FC03' || ch.negotiated || ch.ordered === pic || ch.maxRetransmits !== null ||
        ch.maxPacketLifeTime !== (pic ? 150 : null)) { ch.close(); return this.fail(); }
    this.channels.set(ch.label, ch);
    ch.binaryType = 'arraybuffer';
    ch.onclose = ch.onerror = () => this.fail();
    ch.onopen = () => this.probe();
    ch.onmessage = ({data}) => {
      if (!this.live()) return;
      if (!(data instanceof ArrayBuffer) || !this.validPair()) return this.fail();
      if (pic) this.events.picture(new Uint8Array(data));
      else if (ch.label === 'fc03.probe') this.receiveProbe(new Uint8Array(data));
      else this.fail();
    };
    this.probe();
  }
  validPair(): boolean {
    try {
      const pc = this.pc, dtls = pc?.sctp?.transport, ice = dtls?.iceTransport;
      const pair = ice?.getSelectedCandidatePair();
      if (!pc || this.closed || !this.profile.qualified() || pc.connectionState !== 'connected' || !dtls ||
          dtls.state !== 'connected' || !ice || !['connected','completed'].includes(ice.state) || !pair ||
          !this.remote || !this.local || this.channels.size !== 3 ||
          [...this.channels.values()].some(c => c.readyState !== 'open')) return false;
      const cert = dtls.getRemoteCertificates()[0];
      if (!cert || !equal(hash(new Uint8Array(cert)), this.remote.fingerprint)) return false;
      for (const local of [true, false]) {
        const c = local ? pair.local : pair.remote;
        if (!c || c.protocol !== 'udp' || c.type !== 'host' || c.component !== 'rtp' || !c.address || !c.port ||
            c.relatedAddress || c.relatedPort || !admitted(this.profile, c.address, c.port, local) ||
            ![...(local ? this.localSet : this.remoteSet)].some(v => {
              const fields = v.split(' ');
              return fields[4] === c.address && Number(fields[5]) === c.port;
            })) return false;
      }
      return true;
    } catch { return false; }
  }
  private probe() {
    if (this.token || !this.live() || !this.validPair()) return;
    this.token = sodium.randombytes_buf(32);
    this.writeProbe(signDirect({...this.scope, role: Sender.Viewer, op: Op.Probe, token: this.token}, this.secret));
  }
  poll() {
    if (this.ready && !this.validPair()) this.fail(2);
    else this.probe();
  }
  private writeProbe(wire: Uint8Array) {
    try { this.channels.get('fc03.probe')!.send(buffer(wire)); } catch { this.fail(); }
  }
  private receiveProbe(wire: Uint8Array) {
    const r = decodeScoped(wire, Sender.Host, 'probe', wire[4] === Op.Hint ? session(this.scope.digest) : this.scope);
    if (!r || (r.op !== Op.Probe && r.op !== Op.EchoProbe && r.op !== Op.Hint)) return this.fail();
    if (!sodium.crypto_sign_verify_detached(r.signature, wire.subarray(0, -64), this.host)) return this.events.invalid();
    if (r.op === Op.Hint) return this.events.hint();
    this.probe();
    if (r.op === Op.Probe) {
      if (this.answered || !this.token || equal(r.token, this.token)) return this.fail();
      this.answered = true;
      this.writeProbe(signDirect({...this.scope, role: Sender.Viewer, op: Op.EchoProbe, token: r.token}, this.secret));
    } else {
      if (!this.token || this.echoed || !equal(r.token, this.token)) return this.fail();
      this.echoed = true;
    }
    if (this.answered && this.echoed && !this.ready && this.live() && this.validPair()) {
      this.ready = true;
      this.send({...this.scope, role: Sender.Viewer, op: Op.DirectReady});
    }
  }
  copy(wire: Uint8Array) {
    const ch = this.channels.get('fc03.return');
    if (this.closed || !this.ready || !ch || ch.bufferedAmount + wire.length > 16384) return;
    try { ch.send(buffer(wire)); } catch { this.fail(); }
  }
  close(hint = false): boolean {
    if (this.closed) return true;
    this.closed = true;
    let clean = true;
    if (hint) {
      try {
        this.channels.get('fc03.probe')?.send(buffer(signDirect({...session(this.scope.digest), role:Sender.Viewer, op:Op.Hint}, this.secret)));
      } catch { /* optional */ }
    }
    for (const ch of this.channels.values()) {
      ch.onclose = ch.onerror = ch.onopen = ch.onmessage = null;
      try { ch.close(); } catch { clean = false; }
    }
    this.channels.clear();
    const pc = this.pc;
    if (pc) {
      pc.ondatachannel = pc.onicecandidate = pc.onicecandidateerror = pc.onconnectionstatechange = pc.oniceconnectionstatechange = null;
      try { pc.close(); clean &&= pc.signalingState === 'closed'; } catch { clean = false; }
    }
    this.pc = undefined;
    this.remote = this.local = undefined;
    this.pending.length = 0;
    this.localSet.clear();
    this.remoteSet.clear();
    return clean;
  }
}

export interface DirectSurface {
  screen(screen: Screen, route: 'WSS' | 'Direct'): void;
  display(picture: Picture, wanted: () => boolean): Promise<void>;
  pause(value: boolean): void;
  clear(): Promise<void>;
  visible(): boolean;
}
export interface DirectIO {
  surface: DirectSurface;
  profile?: DirectProfile;
  now(): number;
  live(): boolean;
  known(lease: number): boolean;
  nextIndex(): number;
  send(bytes: Uint8Array, input: boolean): boolean;
  stop(reason: string): void;
}
type Path = Scope & { route: number; screen: Screen };
type Barrier = Extract<DirectRecord, {op: typeof Op.Barrier}>;

// All mutations, including the continuation after decoding or clearing, run on
// the browser event loop. Signing and publication are synchronous at commit.
export class DirectViewer {
  private hello = 0;
  private eligible = false;
  private active?: Path;
  private retired?: Path;
  private barrier?: Barrier;
  private debt = false;
  private generationTried = 0;
  private iceUsed = new Set<string>();
  private maxEpoch = 0;
  private deadline = Infinity;
  private setupUntil = Infinity;
  private last = 0;
  private progress = 0;
  private lease = 0;
  private first = 1;
  private high = 0;
  private lastId: Uint8Array = zero;
  private shown?: {frame: Uint8Array; at: number};
  private current?: Whole;
  private queued?: Whole;
  private windows?: PictureWindow;
  private link?: DirectLink;
  private copying = false;
  private abandoned = false;
  private burned?: Scope;
  private awaitingFallback = false;
  private closed = false;
  private paused = false;
  private request = 0;
  private pendingRequest = 0;
  private fence = 0;
  private lastFence = 0;
  private seed?: {frame: Uint8Array; at: number};
  private recovery?: {a: Uint8Array; b: Uint8Array};
  private needsWhole = false;
  private source = 0;
  private inputSeq = 0;
  private elapsed = 0;
  private moving = false;
  private asked = false;
  private settlement: Promise<void> = Promise.resolve();
  private clean = true;
  constructor(private digest: Uint8Array, private host: Uint8Array, private secret: Uint8Array,
    private key: Uint8Array, private io: DirectIO) {}

  start(lease: number): void {
    if (this.closed || this.lease) return this.fail();
    this.lease = lease;
    this.last = this.io.now();
    try { this.eligible = this.io.profile?.qualified() === true && typeof RTCPeerConnection !== 'undefined'; }
    catch { this.eligible = false; }
    this.emit({...session(this.digest), role:Sender.Viewer, op:Op.Hello, features:this.eligible ? 15 : 7, chunk:900, lifetime:150, turn:0});
  }
  private fail(reason = 'invalid_console_message'): void {
    if (!this.closed) {
      this.clean = false;
      this.io.stop(reason);
    }
  }
  private live(): boolean {
    if (this.closed || !this.io.live() || this.closed) return false; // checking authority can itself close the viewer
    const now = this.io.now();
    if (now < this.last || now >= this.deadline) { this.fail('picture_stale'); return false; }
    this.last = now;
    return true;
  }
  private write(bytes: Uint8Array | null, input = false): boolean {
    if (bytes && this.live() && this.io.send(bytes, input)) return true;
    this.fail('media_send_failed');
    return false;
  }
  private emit(r: DirectRecord): boolean { return this.write(encodeDirect(r)); }
  renew(lease: number): void {
    if (!this.live() || lease <= this.lease || !this.io.known(lease)) return this.fail('invalid_lease');
    this.lease = lease;
    this.seen();
  }
  private seen() {
    if (this.active && !this.abandoned) this.emit({...scopeOf(this.active), role:Sender.Viewer, op:Op.LeaseSeen, lease:this.lease});
  }
  copy(packet: Uint8Array) {
    if (this.copying && !this.closed && this.link?.validPair()) this.link.copy(packet);
  }
  private dropLink(hint = false) {
    this.copying = false;
    const link = this.link;
    this.link = undefined;
    this.setupUntil = Infinity;
    if (link && !link.close(hint)) this.clean = false;
  }
  private abandon(reason: number, notify = true) {
    const scope = this.link?.scope;
    if (!scope) return;
    this.burned = scope;
    this.dropLink();
    if (!this.clean) return this.fail('cleanup_failed');
    if (this.active?.route === Route.Direct) {
      this.abandoned = true;
      this.suspend();
      this.windows?.clear();
    } else if (this.barrier?.route === Route.Direct) this.awaitingFallback = true;
    if (notify) this.emit({...scope, role:Sender.Viewer, op:Op.Abandon, reason});
  }

  private offer(r: Offer, wire: Uint8Array) {
    const a = this.active;
    if (!a || a.route !== Route.Wss || this.link || r.epoch <= this.maxEpoch ||
        r.generation !== a.generation || r.mapping !== a.mapping) return this.fail();
    this.maxEpoch = r.epoch;
    const attempted = this.generationTried === a.generation;
    this.generationTried = a.generation;
    const scope = scopeOf(r);
    if (attempted || !this.eligible || this.hello !== 15 || a.screen.kind !== 'ordinary' || !this.io.profile) {
      this.burned = scope;
      this.emit({...scope, role:Sender.Viewer, op:Op.Abandon, reason:3});
      return;
    }
    this.setupUntil = this.last + 1500;
    const link: DirectLink = new DirectLink(scope, this.io.profile, this.secret, this.host, {
      live: () => {
        if (this.link !== link || !this.live()) return false;
        if (this.last >= this.setupUntil) { this.abandon(1); return false; }
        return true;
      },
      send: r => {
        if (this.link !== link) return false;
        if (r.op === Op.DirectReady) this.setupUntil = Infinity;
        return this.emit(r);
      },
      fail: why => { if (this.link === link) this.abandon(why); },
      fresh: credentials => {
        // Manifest-local equality checks only. Do not retain raw credentials.
        const tags = [credentials.ufrag, credentials.pwd].map(value => sodium.to_hex(hash(bytes(value))));
        if (tags.some(tag => this.iceUsed.has(tag))) return false;
        for (const tag of tags) this.iceUsed.add(tag);
        return true;
      },
      picture: data => { if (this.link === link) this.piece(data); },
      hint: () => this.io.stop('remote_stop'), invalid: () => this.fail('invalid_authority_signature'),
    });
    this.link = link;
    link.start(r, wire);
  }
  private open(r: Extract<DirectRecord, {op: typeof Op.Open}>) {
    if (this.active || this.debt || r.first <= this.high || !this.hello) return this.fail();
    const screen = decodeConsole(r.screen, 'host');
    if (screen?.op !== 'screen' || screen.kind === 'unknown') return this.fail();
    const prev = this.retired, barrier = this.barrier;
    if (!prev) {
      if (r.route !== Route.Wss || r.epoch !== 1 || r.first !== 1) return this.fail();
    } else {
      if (!barrier || r.generation < prev.generation || (r.generation === prev.generation &&
          (screen.kind !== prev.screen.kind || r.mapping < prev.mapping ||
          (r.mapping === prev.mapping && !equal(r.screen, encodeConsole(prev.screen, 'host')!))))) return this.fail();
      if (this.awaitingFallback ? (r.route !== Route.Wss || r.epoch <= this.maxEpoch) :
          (r.epoch !== barrier.nextEpoch || r.route !== barrier.route)) return this.fail();
      if (r.route === Route.Direct && (!this.link?.ready || !sameScope(this.link.scope, r) || !this.link.validPair())) return this.fail();
    }
    if (!prev) this.deadline = this.last + 12000;
    if (prev?.generation !== r.generation) this.inputSeq = this.elapsed = 0;
    this.barrier = undefined;
    this.awaitingFallback = this.abandoned = this.asked = this.paused = this.needsWhole = this.moving = false;
    this.fence = this.pendingRequest = 0;
    this.recovery = this.seed = undefined;
    this.lastId = zero;
    this.maxEpoch = r.epoch;
    this.first = r.first;
    this.progress = this.last;
    this.source = -Infinity;
    const scope = scopeOf(r);
    this.active = {...scope, screen, route:r.route};
    if (r.route === Route.Direct) {
      this.windows = new PictureWindow(scope, screen, r.first, this.key, seq => this.io.known(seq));
      if (!this.emit({...scope, role:Sender.Viewer, op:Op.CopyFrom, index:this.io.nextIndex() + 1})) return;
      this.copying = true;
    }
    this.seen();
    if (this.live()) this.io.surface.screen(screen, r.route === Route.Direct ? 'Direct' : 'WSS');
  }
  private switch(r: Barrier) {
    const a = this.active!;
    const highest = sequence(r.highest);
    const seen = this.windows?.highest ?? this.lastId;
    if (this.barrier || highest < sequence(seen) || (highest && highest < this.first && a.route === Route.Direct) ||
        (highest === sequence(seen) && !equal(seen, r.highest)) ||
        (r.route === Route.Direct ? !this.link?.ready || r.nextEpoch !== this.link.scope.epoch :
          r.nextEpoch <= this.maxEpoch)) return this.fail();
    this.debt = true;
    this.maxEpoch = r.nextEpoch;
    this.high = Math.max(this.high, highest);
    this.retired = a;
    this.barrier = r;
    this.active = undefined;
    this.shown = this.current = this.queued = undefined;
    this.windows?.clear();
    this.windows = undefined;
    if (r.route === Route.Wss) this.dropLink();
    this.settlement = this.io.surface.clear();
    void this.settlement.then(() => {
      if (!this.live() || this.barrier !== r) return;
      if (!this.clean) return this.fail();
      const proof = signDirect({...r, role:Sender.Viewer, op:Op.Clear}, this.secret);
      if (this.write(proof)) this.debt = false;
    }).catch(() => this.fail('cleanup_failed'));
  }
  receive(wire: Uint8Array): void {
    this.tick();
    if (!this.live()) return;
    const r = decodeDirect(wire, Sender.Host);
    if (!r || directLane(r.op) !== 'media' || !equal(r.digest, this.digest)) return this.fail();
    if (r.op === Op.Hello) {
      if (this.hello) return this.fail();
      this.hello = r.features;
      return;
    }
    if (r.op === Op.Open) return this.open(r);
    if (r.op === Op.Offer) return this.offer(r, wire);
    if (r.op === Op.Candidate || r.op === Op.Gathered || r.op === Op.Abandon) {
      if (this.burned && sameScope(r, this.burned)) return;
      if (!this.link || !sameScope(r, this.link.scope)) return this.fail();
      if (r.op === Op.Abandon) this.abandon(r.reason, false);
      else this.link.candidate(r.op === Op.Gathered ? null : text(r.candidate));
      return;
    }
    const a = this.active;
    if (!a || !sameScope(a, r)) return this.fail();
    if (r.op === Op.Barrier) return this.switch(r);
    if (this.abandoned || this.asked) return;
    switch (r.op) {
      case Op.Pause:
        if (a.screen.kind !== 'ordinary' || r.pause <= this.lastFence || (r.request && r.request !== this.pendingRequest)) return this.fail();
        this.lastFence = this.fence = r.pause;
        if (r.request) this.pendingRequest = 0;
        this.suspend();
        break;
      case Op.Resume:
        if (!this.paused || this.pendingRequest || !this.recovery || this.fence !== r.pause ||
            !equal(this.recovery.a, r.echo) || !equal(this.recovery.b, r.frame) || this.last - this.progress >= 1500) return this.fail();
        this.fence = 0;
        this.paused = false;
        this.seed = this.recovery = undefined;
        this.io.surface.pause(false);
        break;
      case Op.CancelBase:
        if (!this.windows?.cancel(r.frame)) return this.fail();
        break;
      case Op.WssFrame: {
        const picture = decodeConsole(r.picture,'host');
        if (a.route !== Route.Wss || this.current || r.pause !== this.fence || picture?.op !== 'frame' ||
            sequence(picture.frame) !== this.first) return this.fail();
        this.first++;
        this.lastId = picture.frame;
        this.high = sequence(picture.frame);
        if (this.pendingRequest) return; // crossed our request, still consumes its WSS sequence
        this.schedule({picture, echo:r.echo, pause:r.pause, lease:this.lease, proposal:false});
        break;
      }
      default: this.fail();
    }
  }

  private piece(wire: Uint8Array) {
    if (this.active?.route !== Route.Direct || this.abandoned || !this.windows || !this.live()) return;
    const before = sequence(this.windows.highest);
    const whole = this.windows.accept(wire, this.last, this.fence);
    if (sequence(this.windows.highest) > before) this.source = this.last;
    if (whole && !this.pendingRequest) this.schedule(whole);
  }
  private permitted(): boolean {
    if (this.active?.route !== Route.Direct || this.link?.validPair()) return true;
    this.abandon(2);
    return false;
  }
  private schedule(item: Whole) {
    const n = sequence(item.picture.frame);
    if (this.active?.route === Route.Direct && n <= this.high) return;
    if (this.current) {
      if (n > sequence(this.current.picture.frame) && (!this.queued || n > sequence(this.queued.picture.frame))) this.queued = item;
      return;
    }
    const active = this.active;
    const wanted = () => this.current === item && this.active === active && this.live() &&
      this.permitted() && this.io.known(item.lease) && item.pause === this.fence && !this.abandoned && !this.asked && this.io.surface.visible();
    this.current = item;
    void this.io.surface.display(item.picture, wanted).then(() => {
      if (this.active !== active || this.closed) return;
      if (this.current === item) {
        this.current = undefined;
        if (active?.screen.kind !== 'ordinary') this.resync(item.picture);
        else if (active.route === Route.Wss) this.fail('invalid_console_message');
        else if (!this.needsWhole) {
          this.needsWhole = true;
          this.emit({...scopeOf(active), role:Sender.Viewer, op:Op.NeedWhole});
        }
      }
      if (this.current || this.pendingRequest || item.pause !== this.fence) return;
      const next = this.queued;
      this.queued = undefined;
      if (next && this.live() && this.io.known(next.lease)) this.schedule(next);
    }).catch(() => this.fail('callback_error'));
  }
  private resync(picture: Picture) {
    this.send({op:'resync', generation:picture.generation, mapping:picture.mapping, frame:picture.frame}, this.io.now());
  }
  private suspend() {
    this.paused = true;
    this.current = this.queued = undefined;
    this.shown = this.seed = this.recovery = undefined;
    this.io.surface.pause(true);
  }

  tick() {
    if (!this.live()) return;
    this.windows?.expire(this.last);
    if (this.last >= this.setupUntil) this.abandon(1);
    else this.link?.poll();
    const a = this.active;
    if (!a || this.abandoned || this.asked || this.last - this.progress < 1500) return;
    if (a.route === Route.Direct && this.source > this.progress && this.last - this.source < 1500) return this.abandon(4);
    if (a.screen.kind === 'ordinary' && !this.paused) {
      this.suspend();
      this.pendingRequest = ++this.request;
      this.emit({...scopeOf(a), role:Sender.Viewer, op:Op.PauseRequest, request:this.request});
    }
  }

  send(msg: ConsoleMessage, at: number): boolean {
    const a = this.active;
    if (!a || this.asked || this.abandoned || !this.live() || !this.permitted() || !Number.isFinite(at) || at > this.last ||
        msg.generation !== a.generation || msg.mapping !== a.mapping || !('frame' in msg)) return false;
    const ordinary = a.screen.kind === 'ordinary';
    const shown = this.shown;
    const item = this.current;
    const ack = msg.op === 'ack';
    const input = msg.op === 'input';
    if (ack) {
      if (!item || !equal(item.picture.frame, msg.frame) || !this.io.known(item.lease) || !this.io.known(this.lease) ||
          item.pause !== this.fence || !this.io.surface.visible() || at < this.progress || this.pendingRequest) return false;
    } else if (msg.op === 'resync') {
      if (ordinary || !equal(this.lastId, msg.frame)) return false;
    } else {
      if (!shown || !equal(shown.frame,msg.frame) || !this.io.surface.visible() || at < shown.at || this.paused ||
          this.last - this.progress >= 1500 || this.moving) return false;
      if (input) {
        if (!a.screen.control || a.screen.kind === 'uac' || msg.sequence !== this.inputSeq + 1 || msg.elapsedMs < this.elapsed) return false;
      } else if (!ordinary || (msg.op !== 'quality' && (msg.op !== 'moveTab' || !a.screen.control))) return false;
    }
    const inner = encodeConsole(msg,'viewer');
    if (!inner) return false;
    const proof = signConsole(inner, input ? Math.floor(at - shown!.at) : 0, this.digest, this.secret);
    sodium.memzero(inner);
    if (!proof) return false;
    try {
      if (ack) {
        const prior = this.seed;
        const recover = !!this.fence && !!prior && equal(prior.frame, item!.echo) && at >= prior.at && at - prior.at < 1000;
        if (this.windows && !this.windows.painted(item!)) { this.fail(); return false; }
        if (!this.emit({...scopeOf(a), role:Sender.Viewer, op:Op.Ack, lease:this.lease, pause:this.fence, recovery:recover ? 1 : 0, proof})) return false;
        if (this.fence) {
          if (recover) this.recovery = {a:prior!.frame, b:msg.frame.slice()};
          this.seed = {frame:msg.frame.slice(), at:this.io.now()};
        }
        this.shown = {frame:msg.frame.slice(), at};
        this.current = undefined;
        this.deadline = at + 12000;
        this.progress = at;
        this.needsWhole = this.moving = false;
        this.high = sequence(msg.frame);
      } else {
        if (!this.write(proof, input)) return false;
        if (input) { this.inputSeq = msg.sequence; this.elapsed = msg.elapsedMs; }
        if (msg.op === 'moveTab') this.moving = true;
        if (msg.op === 'resync') { this.asked = true; this.current = this.shown = undefined; }
      }
      return true;
    } finally { sodium.memzero(proof); }
  }

  async close(): Promise<boolean> {
    if (this.closed) return false;
    this.closed = true;
    this.dropLink(true);
    this.iceUsed.clear();
    this.active = this.retired = undefined;
    this.windows?.clear();
    this.shown = this.current = this.queued = this.recovery = this.seed = undefined;
    sodium.memzero(this.key);
    try { await Promise.all([this.settlement, this.io.surface.clear()]); }
    catch { this.clean = false; }
    return this.clean && !this.debt;
  }
}
