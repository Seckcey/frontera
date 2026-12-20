// Injected into the line page only. The transparent loopback NAT supplies
// two synthetic interface identities. Neither one is passed to the browser.
import type { DirectProfile } from '../src/staff-direct';
const loop = '127.0.0.1', host = '100.64.0.1', viewer = '100.64.0.2';

export async function qualifiedFronteraProfile(): Promise<DirectProfile> {
  const { listen, gate, stun, attempts } = await (await fetch('/line-udp',{ method:'POST' })).json();
  if (![listen,gate,stun].every(n => Number.isInteger(n) && n >= 49152 && n <= 65535) ||
      new Set([listen,gate,stun]).size !== 3 || ![1,2].includes(attempts)) throw Error('bad fixture ports');
  const observed = { created:0, signalled:0, unexpected:0, channels:0, state:'', ice:'', pair:'',
    sent:0, received:0, firstSent:0, firstReceived:0, local:0, remote:0, selected:0, closed:false,
    legs: [] as {samples:number; sent:number; received:number; closed:boolean}[] };
  return { observed, routed:viewer, qualified:() => true,
    allows:(addr:string,local:boolean) => addr === (local ? viewer : host),
    create(config:RTCConfiguration) {
      if (++observed.created > attempts || config.iceServers?.length ||
          (observed.created > 1 && !observed.closed)) throw Error('unexpected RTC setup');
      observed.closed = false;
      const leg = {samples:0, sent:0, received:0, closed:false};
      observed.legs.push(leg);
      let firstSent = 0, firstReceived = 0, signalled = false;
      const pc = new RTCPeerConnection({...config, iceServers:[{urls:'stun:'+loop+':'+stun}]});
      pc.addEventListener('datachannel', () => observed.channels++);
      pc.addEventListener('connectionstatechange', () => {observed.state=pc.connectionState});
      pc.addEventListener('iceconnectionstatechange', () => {observed.ice=pc.iceConnectionState});
      let handler: ((e:RTCPeerConnectionIceEvent) => void) | undefined;
      Object.defineProperty(pc,'onicecandidate',{set(fn){handler=fn}});
      pc.addEventListener('icecandidate', e => {
        const c = e.candidate;
        if (!c?.candidate) return handler?.(e);
        if (c.protocol !== 'udp' || c.type !== 'srflx' || c.address !== loop || c.port !== gate ||
            signalled) {observed.unexpected++; return;}
        signalled = true;
        observed.signalled++;
        const f = c.candidate.split(' ').slice(0,8);
        f[4] = viewer; f[7] = 'host';
        handler?.(new RTCPeerConnectionIceEvent('icecandidate', {candidate:
          new RTCIceCandidate({...c.toJSON(), candidate:f.join(' ')})}));
      });
      const add = pc.addIceCandidate.bind(pc);
      let peerPort = 0;
      pc.addIceCandidate = async c => {
        if (!c?.candidate) return add(c);
        const f = c.candidate.split(' ');
        if (peerPort || f[4] !== host || Number(f[5]) !== listen || f[2]?.toLowerCase() !== 'udp') throw Error('unexpected peer');
        peerPort = Number(f[5]);
        f[4] = loop; f[5] = String(listen);
        return add({...c,candidate:f.join(' ')});
      };
      const set = pc.setRemoteDescription.bind(pc);
      pc.setRemoteDescription = async d => {
        await set(d);
        const ice = pc.sctp!.transport.iceTransport;
        const selected = ice.getSelectedCandidatePair.bind(ice);
        ice.getSelectedCandidatePair = () => {
          const pair = selected();
          if (!pair) return null;
          const {local:l, remote:r} = pair;
          observed.pair = l.type+'/'+r.type;
          observed.local = l.port ?? 0;
          observed.remote = r.port ?? 0;
          if (l.address !== loop || r.address !== loop || l.port !== gate || r.port !== listen ||
              l.type !== 'srflx' || r.type !== 'host' || !peerPort) return null;
          return {local:{address:viewer, port:gate, protocol:l.protocol, type:'host', component:l.component},
            remote:{address:host, port:peerPort, protocol:r.protocol, type:r.type, component:r.component}} as RTCIceCandidatePair;
        };
      };
      const sample = setInterval(async () => {
        const stats = await pc.getStats().catch(() => undefined);
        if (!stats || leg.closed) return;
        stats.forEach(t => {
          if (t.type !== 'transport' || !t.selectedCandidatePairId) return;
          const p = stats.get(t.selectedCandidatePairId);
          if (!p || p.state !== 'succeeded') return;
          const l = stats.get(p.localCandidateId), r = stats.get(p.remoteCandidateId);
          if (l?.port !== gate || r?.port !== listen || r.address !== loop || l.address !== loop ||
              l.protocol !== 'udp' || r.protocol !== 'udp') {observed.unexpected++; return;}
          if (!leg.samples++) {firstSent=p.bytesSent; firstReceived=p.bytesReceived}
          observed.selected++;
          leg.sent = p.bytesSent - firstSent;
          leg.received = p.bytesReceived - firstReceived;
          observed.sent = observed.legs.reduce((sum,l) => sum+l.sent,0);
          observed.received = observed.legs.reduce((sum,l) => sum+l.received,0);
        });
      },200);
      const close = pc.close.bind(pc);
      pc.close = () => {clearInterval(sample); close(); leg.closed = observed.closed = pc.connectionState === 'closed'};
      return pc;
    }
  } as DirectProfile;
}
