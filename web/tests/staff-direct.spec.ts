import {expect, test} from '@playwright/test';
import sodium from 'libsodium-wrappers-sumo';
import { DirectViewer, approvedPair, allowedCandidate, type DirectProfile } from '../src/staff-direct';
import { decodeDirect, encodeDirect, Op, Sender, pieceContext, directCleared, type DirectRecord } from '../src/staff-direct-contract';
import { openConsoleProof, signDirect } from '../src/staff-console-proof';
import { PictureWindow, sequence, type Picture } from '../src/staff-picture-window';
import { decodeConsole, encodeConsole } from '../src/staff-console-records';
import { RecordStreamTx, RecordKind, StreamDirection } from '../src/tunnel-records';

test.beforeAll(async () => { await sodium.ready; });
const flush = async () => { for (let i=0;i<12;i++) await Promise.resolve(); };
const bytes = (n: number, v=0) => new Uint8Array(n).fill(v);
const ascii = (s: string) => new TextEncoder().encode(s);
const id = (n: number) => {
  const b = bytes(24,n);
  new DataView(b.buffer).setBigUint64(0,BigInt(n));
  return b;
};
const session = {digest:bytes(32,48),epoch:0,generation:0,mapping:0};
const initial = {...session,epoch:1,generation:1,mapping:1};
const proposed = {...initial,epoch:2};
const size = {width:640,height:400};
const frame = (n: number, scope=initial): Picture => ({op:'frame',generation:scope.generation,mapping:scope.mapping,frame:id(n),jpeg:bytes(1900,n)});
const hash = (data:Uint8Array) => sodium.crypto_hash_sha256(data);
const candidate = (local: boolean) => ['candidate:1',1,'UDP',100,[10,0,1,local ? 2 : 1].join('.'),local ? 50001 : 50002,'typ','host'].join(' ');
const remoteCert = bytes(200,60);
function sdp(local=false) {
  const fp = sodium.to_hex(hash(local ? bytes(200,61) : remoteCert)).match(/../g)!.join(':');
  const empty = Array(4).fill(0).join('.');
  return ['v=0','o=- 1 1 IN IP4 '+empty,'s=-','t=0 0','a=group:BUNDLE 0','a=msid-semantic:WMS *','m=application 9 UDP/DTLS/SCTP webrtc-datachannel',
    'c=IN IP4 '+empty,'a=mid:0',local?'a=ice-options:trickle':'a=ice-options:ice2 trickle','a=ice-ufrag:'+(local?'local':'other'),
    'a=ice-pwd:'+(local?'A':'B').repeat(24),'a=fingerprint:sha-256 '+fp,'a=setup:'+(local?'active':'actpass'),'a=sctp-port:5000',''].join('\r\n');
}
function parts(n:number, key:Uint8Array, changes:Record<string,unknown>={}) {
  const body=encodeConsole(frame(n),'host')!;
  return [0,1,2].map(part=>{
    const r={...proposed,role:Sender.Host,op:Op.Piece,lease:1,frame:id(n),...size,codec:1,config:1,flags:1,base:bytes(24),
      total:body.length,part,count:3,wholeHash:hash(body),echo:bytes(24),pause:0,...changes} as const;
    const {nonce,aad}=pieceContext(r)!;
    const sealed=sodium.crypto_aead_xchacha20poly1305_ietf_encrypt(body.subarray(900*part,900*part+900),aad,null,nonce,key);
    return encodeDirect({...r,sealed})!;
  });
}

test('FC03 no slot before authentication, three slots, exact expiry, conflicts, hashes, leases and retirement',()=>{
  const key=sodium.randombytes_buf(32);
  let lease=true;
  const window = new PictureWindow(proposed,size,10,key,n=>n===1 && lease);
  const feed=(b:Uint8Array,at=0)=>window.accept(b,at,0);
  const p=parts(10,key);
  const forged=p[0]!.slice(); forged[200]^=1;
  expect(feed(forged)).toBeNull();
  expect(window.incomplete).toBe(0);
  for(const i of [2,0,0]) expect(feed(p[i]!)).toBeNull();
  expect(feed(p[1]!,249)?.picture).toEqual(frame(10));
  for(let n=11;n<=14;n++) feed(parts(n,key)[0]!,250);
  expect(window.incomplete).toBe(3);
  for(const b of parts(11,key)) expect(feed(b,251)).toBeNull();
  for(const b of parts(12,key)) expect(feed(b,500)).toBeNull();
  expect(window.incomplete).toBe(0);
  const submit=(n:number,change:Record<string,unknown>)=>{
    for (const b of parts(n,key,change)) expect(feed(b,501)).toBeNull();
  };
  feed(parts(15,key)[0]!,501);
  submit(15,{width:641}); submit(15,{});
  submit(16,{wholeHash:bytes(32,21)});submit(17,{width:641});submit(18,{lease:3});
  submit(19,{pause:1});submit(20,{frame:id(21)});
  const a=parts(22,key).map(b=>feed(b,502)).pop()!;
  expect(window.painted(a)).toBeTruthy();
  const invalid = parts(23,key)[0]!.slice(); invalid[89]=3;
  expect(decodeDirect(invalid, Sender.Host)).toBeNull();
  const b=parts(23,key).map(x=>feed(x,503)).pop()!;
  expect(window.painted(b)).toBe(true);
  submit(21,{});
  lease=false;submit(24,{});
  lease=true;window.clear();submit(25,{});
  expect(window.incomplete).toBe(0);
});

class Channel {
  sent:Uint8Array[]=[];
  ordered=true; maxRetransmits=null; maxPacketLifeTime:number|null=null;
  protocol='FC03'; negotiated=false; readyState='open'; bufferedAmount=0;
  onmessage?: (e:{data:ArrayBuffer})=>void;
  onclose?:()=>void;
  constructor(readonly label:string) {
    if (label==='fc03.picture') {this.ordered=false;this.maxPacketLifeTime=150;}
  }
  close(){this.readyState='closed';}
  send(b:ArrayBuffer){this.sent.push(new Uint8Array(b));}
  receive(b:Uint8Array){this.onmessage?.({data:new Uint8Array(b).buffer});}
}

function world(options:{routed?:boolean; masked?:boolean; ambiguous?:boolean; badPin?:boolean; qualified?:boolean; hold?:boolean; staleCert?:boolean; badPair?:boolean; stuck?:boolean; lostAck?:boolean}={}) {
  const host=sodium.crypto_sign_keypair(), viewer=sodium.crypto_sign_keypair();
  const key=sodium.randombytes_buf(32), streamKey=sodium.randombytes_buf(32);
  const tx=new RecordStreamTx(streamKey.slice(),session.digest,StreamDirection.ViewerToHost,16384);
  const socket: Uint8Array[]=[], records: DirectRecord[]=[], painted:number[]=[], sent: string[]=[], failures:string[]=[];
  const routes:string[]=[], paused:boolean[]=[];
  const display: (()=>void)[]=[];
  const pic=new Channel('fc03.picture'), probe=new Channel('fc03.probe'), back=new Channel('fc03.return');
  let refusals=0;
  let at=0, active=true, visible=true, opens=0, releases=0, held=!!options.hold;
  const ip = (local:boolean) => [100,local?65:125,1,local?1:2].join('.');
  const pin = sodium.to_hex(hash(ascii(['FC03',ip(false),ip(true)].join('|'))));
  const line = (local:boolean) => options.routed ? candidate(local).replace(candidate(local).split(' ')[4]!,local && options.masked?'socket.local':ip(local)) : candidate(local);
  const pair=(local:boolean)=>({protocol:'udp',type:'host',component:'rtp',address:line(local).split(' ')[4],port:local?50001:50002});
  const ice={state:'connected',getSelectedCandidatePair:()=>({local:pair(true),remote:{...pair(false),type:options.badPair?'relay':'host'}})};
  const pc:any={
    signalingState:'stable',connectionState:'connected',iceConnectionState:'connected',
    sctp:{transport:{iceTransport:ice,state:'connected',getRemoteCertificates:()=>[options.staleCert?bytes(3):remoteCert]}},
    close(){this.signalingState='closed';},
    async setRemoteDescription(){if(options.stuck) await new Promise(()=>{});},
    async createAnswer(){return {type:'answer',sdp:sdp(true)};},
    async setLocalDescription(){
      if(options.routed) this.onicecandidate({candidate:{candidate:candidate(true),sdpMid:'0',sdpMLineIndex:0}});
      if(options.ambiguous) this.onicecandidate({candidate:{candidate:line(true).replace('50001','50003'),sdpMid:'0',sdpMLineIndex:0}});
      this.onicecandidate({candidate:{candidate:line(true),sdpMid:'0',sdpMLineIndex:0}});
      this.onicecandidate({candidate:null});
    },
    async addIceCandidate(){},
  };
  const profile:DirectProfile={qualified:()=>options.qualified!==false,routed:options.routed ? ip(true) : undefined,
    allows:(address,local)=>!options.routed || (local ? address===ip(true) : approvedPair(address,ip(true),options.badPin?'':pin)),create:config=>{
    expect(config.iceServers).toEqual([]); opens++; return pc;
  }};
  function write(data:Uint8Array,kind=RecordKind.FrameAck) {
    const packet=tx.encrypt(kind,1,data)!;
    socket.push(packet);
    v.copy(packet);
  }
  const v:DirectViewer=new DirectViewer(session.digest,host.publicKey,viewer.privateKey,key,{
    profile, now:()=>at, live:()=>active, known:n=>n===1||n===2, nextIndex:()=>tx.pendingIndex,
    stop:reason=>{failures.push(reason);active=false;void v.close();},
    send:(data,input)=>{
      const r=decodeDirect(data,Sender.Viewer);
      if (r) {
        records.push(r);
        if (r.op===Op.Ack) {
          if (options.lostAck) return false;
          const proof=openConsoleProof(r.proof,session.digest,viewer.publicKey)!;
          const ack=decodeConsole(proof.message,'viewer')!;
          if(ack.op==='ack') sent.push('ack'+sequence(ack.frame));
        }
      } else {
        const proof=openConsoleProof(data,session.digest,viewer.publicKey)!;
        const msg=decodeConsole(proof.message,'viewer')!;
        if(msg.op==='input') sent.push('input'+sequence(msg.frame)+'/'+proof.paintedMs);
      }
      write(data,input?RecordKind.Input:RecordKind.FrameAck);
      return true;
    },
    surface:{
      refused:()=>{refusals++;},visible:()=>visible,screen:(_,route)=>routes.push(route),pause:x=>paused.push(x),
      clear:async()=>{releases++;},
      display:async(p,wanted)=>{
        if(held) await new Promise<void>(resolve=>display.push(resolve));
        if(!wanted())return;
        painted.push(sequence(p.frame));
        v.send({op:'ack',frame:p.frame,generation:p.generation,mapping:p.mapping},at);
      },
    },
  });
  const send=(r:DirectRecord)=>v.receive(encodeDirect(r)!);
  function open(scope=initial,first=1,route=1,kind:'ordinary'|'locked'|'sign_in'|'uac'='ordinary') {
    const screen=encodeConsole({op:'screen',generation:scope.generation,mapping:scope.mapping,kind,coverage:'local',control:kind!=='uac',...size},'host')!;
    send({...scope,role:Sender.Host,op:Op.Open,first,screen,route});
  }
  function begin(kind:'ordinary'|'locked'|'sign_in'|'uac'='ordinary'){
    v.start(1);
    send({...session,role:Sender.Host,op:Op.Hello,features:15,chunk:900,lifetime:150,turn:0});
    open(initial,1,1,kind);
  }
  const offer=(s=sdp(),epoch=2)=>send({...proposed,epoch,op:Op.Offer,role:Sender.Host,sdp:ascii(s),fingerprint:hash(remoteCert)});
  const remote=(value=line(false))=>send({...proposed,op:Op.Candidate,role:Sender.Host,candidate:ascii(value)});
  const channels=()=>{for(const channel of [probe,pic,back])pc.ondatachannel?.({channel});};
  async function prepare(){
    offer();remote();
    send({...proposed,role:Sender.Host,op:Op.Gathered});
    await flush();channels();
  }
  const prove=()=>{
    const p=decodeDirect(probe.sent[0]!,Sender.Viewer);
    if(p?.op!==Op.Probe) throw Error('missing probe');
    probe.receive(signDirect({...proposed,role:Sender.Host,op:Op.Probe,token:bytes(32,40)},host.privateKey));
    probe.receive(signDirect({...proposed,role:Sender.Host,op:Op.EchoProbe,token:p.token},host.privateKey));
  };
  const barrier=(scope=initial,nextEpoch=2,route=2,highest=bytes(24))=>{
    const wire=encodeDirect({...scope,role:Sender.Host,op:Op.Barrier,nextEpoch,route,highest})!;
    v.receive(wire);return wire;
  };
  const wss=(n:number,pause=0,echo=0,scope=initial)=>send({...scope,role:Sender.Host,op:Op.WssFrame,pause,echo:id(echo),picture:encodeConsole(frame(n,scope),'host')!});
  const input=(n:number,seq:number,when=at,scope=initial)=>v.send({generation:scope.generation,mapping:scope.mapping,op:'input',
    sequence:seq,elapsedMs:when,frame:id(n),input:{type:'key',key:'a',vk:65,down:true}},when);
  return {v,session,host,viewer,key,tx,streamKey,socket,records,painted,sent,failures,routes,paused,pic,probe,back,ice,pc,profile,
    blocked:()=>display.length,advance:(ms:number)=>{at+=ms;},hide:()=>{visible=false;},show:()=>{visible=true;},refusals:()=>refusals,opens:()=>opens,clears:()=>releases,setLive:(x:boolean)=>{active=x;},
    release:()=>{held=false;display.splice(0).forEach(done=>done());}, send,open,begin,offer,remote,channels,prepare,prove,barrier,wss,input,write,
    async direct(){
      begin();await prepare();prove();const b=barrier();await flush();
      const clear=records.find(r=>r.op===Op.Clear)!;
      expect(directCleared(b,encodeDirect(clear)!,(_,data,sig)=>sodium.crypto_sign_verify_detached(sig,data,viewer.publicKey))).toBe(true);
      open(proposed,1,2);
    },
  };
}

test.beforeEach(()=>{Object.defineProperty(globalThis,'RTCPeerConnection',{configurable:true,value:class{}});});
test.afterEach(()=>{Reflect.deleteProperty(globalThis,'RTCPeerConnection');});

test('FC03 private pair, probes, lost part, reordered completions, copied lease, late 12, consent loss and WSS reset',async()=>{
  const w=world();await w.direct();
  expect(w.routes).toEqual(['WSS','Direct']);
  const marker=w.records.find(r=>r.op===Op.CopyFrom)!;
  expect(marker).toMatchObject({index:w.socket.length-1});
  for(const b of parts(11,w.key).reverse()) w.pic.receive(b);
  w.advance(35);
  expect(w.input(11,1)).toBe(true);
  expect(w.input(11,1)).toBe(false);
  const omitted=parts(12,w.key);
  w.pic.receive(omitted[0]!);w.pic.receive(omitted[2]!);
  w.write(bytes(64,9),RecordKind.Lease);
  w.v.renew(2);
  for(const b of parts(13,w.key)) w.pic.receive(b);
  for(const b of omitted) w.pic.receive(b);
  expect(w.sent).toEqual(['ack11','input11/35','ack13']);
  expect(w.input(11,2)).toBe(false);
  expect(w.back.sent).toEqual(w.socket.slice(-w.back.sent.length));
  // The native signed reducer suite owns arrival ordering, digest comparison
  // and retirement. Here we check the actual bytes published on both lanes.
  w.back.bufferedAmount=16384;
  const before=w.back.sent.length;
  w.write(bytes(40),RecordKind.Lease);
  expect(w.back.sent).toHaveLength(before);
  w.ice.state='disconnected';w.v.tick();
  expect(w.records.at(-1)).toMatchObject({op:Op.Abandon,reason:2});
  expect(w.input(13,2)).toBe(false);
  w.barrier(proposed,3,1,id(14));await flush();
  const fallback={...initial,epoch:3};
  w.open(fallback,15);w.wss(15,0,0,fallback);
  expect(w.input(15,1)).toBe(false);
  expect(w.input(15,2)).toBe(true);
  expect(w.routes).toEqual(['WSS','Direct','WSS']);
  expect(w.failures).toEqual([]);
  expect(await w.v.close()).toBe(true);
  expect(w.key.every(x=>!x)).toBe(true);
});

test('FC03 setup qualification precedes gathering, single attempt, no sensitive or unknown route',async()=>{
  for(const kind of ['sign_in','locked','uac','ordinary'] as const){
    const w=world({qualified:kind!=='ordinary'});w.begin(kind);w.offer();await flush();
    expect(w.opens()).toBe(0);
    expect(w.records.at(-1)?.op).toBe(Op.Abandon);
    w.wss(1);expect(w.painted).toEqual([1]);
    if(kind==='uac')expect(w.input(1,1)).toBe(false);
    await w.v.close();
  }
  const w=world({stuck:true});w.begin();w.offer();w.advance(1500);w.v.tick();
  expect(w.records).toContainEqual(expect.objectContaining({op:Op.Abandon,reason:1}));
  w.offer(sdp(),3);
  expect(w.opens()).toBe(1);
  expect(w.pc.signalingState).toBe('closed');
  for (const bad of [' TCP ',' relay',' host raddr x',' host tcptype passive',' host generation 0 generation 1']){
    const c=bad===' TCP '?candidate(false).replace(' UDP ',bad):candidate(false).replace(' host',bad);
    expect(allowedCandidate(c,w.profile,false,'other')).toBe(false);
  }
  for (const bad of [sdp()+'a='+candidate(false)+'\r\n',sdp().replace('trickle','none'),sdp().replace('application','audio'),
    sdp().replace('actpass','active'),sdp().replace('sha-256','sha-1'),sdp().replace('mid:0','mid:2'),sdp()+'a=mid:1\r\n']){
    const x=world();x.begin();x.offer(bad);await flush();expect(x.opens()).toBe(0);expect(x.records.at(-1)?.op).toBe(Op.Abandon);
  }
});

for(const why of ['badPair','staleCert','no echo','duplicate channel','after gathered','forged'] as const){
  test('FC03 refuses '+why,async()=>{
    const w=world({[why]:true});w.begin();await w.prepare();
    if(why==='duplicate channel')w.channels();
    if(why==='after gathered')w.remote();
    if(why==='forged')w.probe.receive(signDirect({...proposed,op:Op.Probe,role:Sender.Host,token:bytes(32,7)},w.viewer.privateKey));
    w.advance(1500);w.v.tick();
    expect(w.records.some(r=>r.op===Op.DirectReady)).toBe(false);
    if(why==='forged')expect(w.failures).toHaveLength(1);
    else expect(w.records.some(r=>r.op===Op.Abandon)).toBe(true);
    expect(w.pc.signalingState).toBe('closed');
  });
}

test('FC03 pause request wins a crossing fence and requires a causal fresh pair, including the exact second',async()=>{
  const w=world();w.begin();w.wss(1);w.advance(1499);w.v.tick();
  expect(w.input(1,1)).toBe(true);
  w.advance(1);w.v.tick();
  expect(w.records.at(-1)).toMatchObject({op:Op.PauseRequest,request:1});
  w.wss(2);
  w.send({...initial,op:Op.Pause,role:Sender.Host,pause:1,request:0});
  w.wss(3,1);expect(w.painted).toEqual([1]);
  w.send({...initial,op:Op.Pause,role:Sender.Host,pause:2,request:1});
  w.wss(4,2);w.advance(1000);w.wss(5,2,4);
  w.advance(20);w.wss(6,2,4);
  w.advance(999);w.wss(7,2,6);
  expect(w.records.filter(r=>r.op===Op.Ack).map(r=>r.recovery)).toEqual([0,0,0,0,1]);
  expect(w.input(7,2)).toBe(false);
  w.send({...initial,op:Op.Resume,role:Sender.Host,pause:2,echo:id(6),frame:id(7)});
  expect(w.input(7,2)).toBe(true);
  expect(w.paused.at(-1)).toBe(false);
  expect(w.failures).toEqual([]);
  expect(await w.v.close()).toBe(true);
});

test('FC03 stale Resume, a missed ACK, wrong stamp and lost grant never release an action',async()=>{
  const w=world();w.begin();w.wss(1);
  w.send({...initial,op:Op.Pause,role:Sender.Host,pause:1,request:0});
  w.wss(2,1);w.wss(3,1,2);
  w.send({...initial,op:Op.Pause,role:Sender.Host,pause:2,request:0});
  w.send({...initial,op:Op.Resume,role:Sender.Host,pause:1,echo:id(2),frame:id(3)});
  expect(w.failures).toHaveLength(1);
  expect(w.input(3,1)).toBe(false);
  const x=world();x.begin();x.wss(1);x.advance(12000);x.v.renew(2);
  expect(x.failures).toEqual(['picture_stale']);
  const y=world();y.begin();y.wss(1);
  expect(y.input(1,1,0,{...initial,mapping:2})).toBe(false);
  y.advance(-1);y.v.tick();expect(y.failures).toEqual(['picture_stale']);
  const z=world({hold:true});z.begin();z.wss(1);z.setLive(false);z.release();await flush();
  expect(z.painted).toEqual([]);expect(z.input(1,1)).toBe(false);
});

test('FC03 a fence during decode, a stall with fresh fragments and a hidden direct surface',async()=>{
  const w=world({hold:true});await w.direct();
  for(const b of parts(1,w.key))w.pic.receive(b);
  w.send({...proposed,op:Op.Pause,role:Sender.Host,pause:1,request:0});
  w.release();await flush();expect(w.sent).toEqual([]);
  w.advance(1250);w.pic.receive(parts(2,w.key,{pause:1})[0]!);
  w.advance(250);w.v.tick();
  expect(w.records.at(-1)).toMatchObject({op:Op.Abandon,reason:4});
  expect(w.input(1,1)).toBe(false);
  const x=world();await x.direct();x.hide();
  for(const b of parts(3,x.key))x.pic.receive(b);
  await flush();expect(x.painted).toEqual([]);expect(x.sent).toEqual([]);
  expect(x.records.at(-1)).toMatchObject({op:Op.Visibility, flags:1});
});

for (const route of ['Direct','WSS']) {
  test('FC03 hidden viewer holds '+route+' without acknowledging or typing',async()=>{
    const w=world({hold:true});
    if(route==='Direct') { await w.direct(); for(const b of parts(1,w.key))w.pic.receive(b); }
    else { w.begin(); w.wss(1); }
    w.hide();w.v.tick();w.release();await flush();
    w.advance(12001);w.v.tick();
    expect(w.failures).toEqual([]);
    expect(w.sent).toEqual([]);
    expect(w.input(1,1)).toBe(false);
    expect(w.records.filter(r=>r.op===Op.Visibility)).toHaveLength(1);
    const scope=route==='Direct'?proposed:initial;
    w.send({...scope,op:Op.Pause,role:Sender.Host,pause:1,request:0});
    w.show();w.v.tick();
    expect(w.records.at(-1)).toMatchObject({op:Op.Visibility,flags:0});
    w.send({...scope,op:Op.Pause,role:Sender.Host,pause:2,request:0});
    if(route==='Direct') {for(const b of parts(2,w.key,{pause:2}))w.pic.receive(b);}
    else w.wss(2,2);
    await flush();
    expect(w.sent).toEqual(['ack2']);
    expect(w.input(2,1,12001,scope)).toBe(false);
    expect(w.failures).toEqual([]);
    expect(await w.v.close()).toBe(true);
  });
}

test('FC03 WSS tiles require the exact acknowledged ordinary base',async()=>{
  for(const wrong of [false,true]){
    const w=world();w.begin();w.wss(1);if(wrong)w.wss(2);
    const picture=encodeConsole({op:'tiles',generation:initial.generation,mapping:initial.mapping,
      frame:id(3),base:id(1),tiles:[{index:0,format:'png',data:bytes(1,1)}]},'host')!;
    w.send({...initial,role:Sender.Host,op:Op.WssFrame,pause:0,echo:id(1),picture});
    expect(w.sent).toEqual(wrong?['ack1','ack2']:['ack1']);
    expect(w.failures).toHaveLength(1); // Wrong acknowledged base or a sequence gap.
  }
  const w=world();w.begin();w.wss(1);
  const picture=encodeConsole({op:'tiles',generation:initial.generation,mapping:initial.mapping,
    frame:id(2),base:id(1),tiles:[{index:0,format:'png',data:bytes(1,1)}]},'host')!;
  w.send({...initial,role:Sender.Host,op:Op.WssFrame,pause:0,echo:id(1),picture});
  expect(w.sent).toEqual(['ack1','ack2']);
  expect(w.input(1,1)).toBe(false);
  expect(w.input(2,1)).toBe(true);
  await w.v.close();
});

test('FC03 retire before Clear, burn failed proposal, preserve watchdog and stamp counters',async()=>{
  const w=world();w.begin();w.wss(1);expect(w.input(1,1)).toBe(true);
  await w.prepare();w.prove();w.barrier(initial,2,2,id(1));
  expect(w.input(1,2)).toBe(false);
  w.send({...initial,role:Sender.Host,op:Op.InputRefused,request:1});
  expect(w.refusals()).toBe(1);
  w.ice.state='disconnected';w.v.tick();await flush();
  expect(w.records.filter(r=>r.op===Op.Clear)).toHaveLength(1);
  expect(w.records.filter(r=>r.op===Op.Abandon)).toHaveLength(1);
  const scope={...initial,epoch:3,mapping:2};
  w.open(scope,2);w.wss(2,0,0,scope);
  expect(w.input(2,1,0,scope)).toBe(false);expect(w.input(2,2,0,scope)).toBe(true);
  w.advance(11999);w.barrier(scope,4,1,id(2));await flush();
  w.open({...scope,generation:2,epoch:4},3);w.advance(1);w.v.tick();
  expect(w.failures).toEqual(['picture_stale']);
});

for(const phase of ['admission','hello','WSS','offer','candidate','channels','probe','barrier','cleared','direct','fragment','decode','held','paused']){
  test('FC03 Stop during '+phase+' invalidates every continuation',async()=>{
    const w=world({hold:phase==='decode'});
    if(phase==='hello')w.v.start(1);
    if(['WSS','offer','candidate','channels','probe','barrier','cleared'].includes(phase)){
      w.begin();
      if(phase==='WSS')w.wss(1);
      if(phase==='offer'||phase==='candidate'){w.offer();if(phase==='candidate')w.remote();}
      if(['channels','probe','barrier','cleared'].includes(phase)){
        await w.prepare();if(phase!=='channels')w.prove();
        if(['barrier','cleared'].includes(phase))w.barrier();
        if(phase==='cleared')await flush();
      }
    }
    if(['direct','fragment','decode','held','paused'].includes(phase)){
      await w.direct();
      if(phase==='fragment')w.pic.receive(parts(1,w.key)[0]!);
      if(['decode','held','paused'].includes(phase))for(const b of parts(1,w.key))w.pic.receive(b);
      if(phase==='held')expect(w.input(1,1)).toBe(true);
      if(phase==='paused'){w.advance(1500);w.v.tick();}
    }
    const count=w.socket.length, paints=w.painted.slice(), late=parts(2,w.key);
    const closing=w.v.close();
    w.release();w.advance(1);w.v.tick();w.wss(2);
    for(const b of late)w.pic.receive(b);
    expect(w.input(1,2)).toBe(false);
    await flush();
    expect(await closing).toBe(phase!=='barrier');
    expect(w.socket).toHaveLength(count);
    expect(w.painted).toEqual(paints);
    expect(w.key.every(b=>b===0)).toBe(true);
    if(w.opens())expect(w.pc.signalingState).toBe('closed');
  });
}

test('FC03 never reuses credentials after a changed screen or publishes an unsent ACK',async()=>{
  const w=world();w.begin();await w.prepare();
  w.send({...proposed,role:Sender.Host,op:Op.Abandon,reason:2});
  w.barrier(initial,3,1);await flush();
  const next={...initial,epoch:3,generation:2};
  w.open(next);
  w.send({...next,epoch:4,role:Sender.Host,op:Op.Offer,sdp:ascii(sdp()),fingerprint:hash(remoteCert)});
  await flush();
  expect(w.opens()).toBe(1);
  expect(w.records.at(-1)).toMatchObject({op:Op.Abandon,epoch:4});
  w.wss(1,0,0,next);expect(w.painted).toEqual([1]);
  expect(await w.v.close()).toBe(true);
  const lost=world({lostAck:true});await lost.direct();
  for(const b of parts(1,lost.key))lost.pic.receive(b);
  expect(lost.failures).toEqual(['media_send_failed']);
  expect(lost.input(1,1)).toBe(false);
  expect(lost.sent).toEqual([]);
});

test('FC03 loss of consent after decryption before the visible swap pays no ACK',async()=>{
  const w=world({hold:true});await w.direct();
  for(const b of parts(11,w.key))w.pic.receive(b);
  w.ice.state='failed';
  w.release();await flush();
  expect(w.records.at(-1)).toMatchObject({op:Op.Abandon,reason:2});
  expect(w.painted).toEqual([]);
  expect(w.sent).toEqual([]);
  expect(w.input(11,1)).toBe(false);
});

test('pilot accepts a Chromium data-only answer before candidate gathering', async({page}) => {
  const answer = await page.evaluate(async offer => {
    const pc = new RTCPeerConnection({iceServers:[], iceCandidatePoolSize:0, bundlePolicy:'max-bundle'});
    try {
      await pc.setRemoteDescription({type:'offer',sdp:offer});
      const {sdp} = await pc.createAnswer();
      // No local description is installed. Never gather, log or keep ICE credentials.
      if (!sdp || pc.iceGatheringState !== 'new' || sdp.includes('a=candidate:')) return;
      return sdp.replace(/^a=ice-ufrag:.+$/m,'a=ice-ufrag:local')
        .replace(/^a=ice-pwd:.+$/m,'a=ice-pwd:'+'A'.repeat(24));
    } finally { pc.close(); }
  }, sdp());
  expect(!!answer).toBe(true);
  const w = world({routed:true});
  w.pc.createAnswer = async () => ({type:'answer',sdp:answer});
  await w.direct();
  expect(w.records.some(r => r.op === Op.Answer)).toBe(true);
  expect(w.failures).toEqual([]);
  await w.v.close();
});

for (const masked of [false,true]) test('pilot signals one routed tuple, masked='+masked,async()=>{
  const w=world({routed:true,masked}); await w.direct();
  const sent=w.records.filter(r=>r.op===Op.Candidate);
  expect(sent).toHaveLength(1);
  expect(new TextDecoder().decode(sent[0]!.candidate)).toBe(['candidate:1',1,'UDP',100,[100,65,1,1].join('.'),50001,'typ','host'].join(' '));
  expect(w.routes).toEqual(['WSS','Direct']);
  expect(w.failures).toEqual([]);
});
test('pilot withholds the tuple on an unknown PC or ambiguous masked sockets',async()=>{
  for (const opts of [{badPin:true},{masked:true,ambiguous:true}]) {
    const w=world({routed:true,...opts}); w.begin(); w.offer(); await flush();
    expect(w.records.some(r=>r.op===Op.Candidate)).toBe(false);
    w.remote();await flush();
    expect(w.records.some(r=>r.op===Op.Candidate)).toBe(false);
    expect(w.records.at(-1)?.op).toBe(Op.Abandon);
    expect(w.routes).toEqual(['WSS']);
  }
});
test('FC03 first Open and a delayed presentation respect the exact deadlines',async()=>{
  const w=world(); w.v.start(1); w.advance(12000); w.v.tick();
  expect(w.failures).toEqual(['picture_stale']);
  const x=world({hold:true}); x.begin(); x.wss(1); x.advance(1500); x.release(); await flush();
  expect(x.sent).toEqual([]);
  expect(x.records.at(-1)?.op).toBe(Op.PauseRequest);
});
test('FC03 only one physical decode can remain through repeated pauses',async()=>{
  const w=world({hold:true}); await w.direct();
  for (let n=1;n<=10;++n) {
    w.send({...proposed,op:Op.Pause,role:Sender.Host,pause:n,request:0});
    for(const b of parts(n,w.key,{pause:n}))w.pic.receive(b);
    expect(w.blocked()).toBe(1);
  }
  w.release();await flush();
  expect(w.sent).toEqual(['ack10']);
});
test('FC03 holds B through C until Resume, and never credits a late B',async()=>{
  for (const delay of [40,1500]) {
    const w=world();await w.direct();
    w.send({...proposed,op:Op.Pause,role:Sender.Host,pause:1,request:0});
    for(let n=1;n<=3;++n) for (const b of parts(n,w.key,{pause:1,echo:id(n-1)})) w.pic.receive(b);
    w.advance(delay);
    w.send({...proposed,op:Op.Resume,role:Sender.Host,pause:1,echo:id(1),frame:id(2)});
    expect(w.sent).toEqual(['ack1','ack2']);
    expect(w.input(2,1,delay,proposed)).toBe(delay<1500);
    expect(w.failures).toEqual([]);
  }
});
test('FC03 Abandon crossing Barrier and Open leaves the direct epoch inert and pays both Clears',async()=>{
  const w=world();w.begin();await w.prepare();w.prove();
  w.ice.state='disconnected';w.v.tick();w.barrier();await flush();
  w.open(proposed,1,2);
  w.barrier(proposed,3,1);await flush();
  const scope={...initial,epoch:3};
  w.open(scope,1);w.wss(1,0,0,scope);
  expect(w.records.filter(r=>r.op===Op.Clear)).toHaveLength(2);
  expect(w.routes).toEqual(['WSS','WSS']);expect(w.sent).toEqual(['ack1']);
  expect(w.failures).toEqual([]);
});

test('FC03 holds one early signed probe until the other channels open',async()=>{
  const w=world({routed:true});w.begin();w.offer();w.remote();await flush();
  w.pc.ondatachannel({channel:w.probe});
  w.probe.receive(signDirect({...proposed,role:Sender.Host,op:Op.Probe,token:bytes(32,40)},w.host.privateKey));
  expect(w.probe.sent).toHaveLength(0);
  w.pc.ondatachannel({channel:w.pic});w.pc.ondatachannel({channel:w.back});
  expect(w.probe.sent.map(p=>decodeDirect(p,Sender.Viewer)?.op)).toEqual([Op.Probe,Op.EchoProbe]);
  expect(w.failures).toEqual([]);
});
