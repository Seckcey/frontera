import { expect, test } from '@playwright/test';
import { nativeCommand, parseInput } from '../src/input';
import { fingerprint, nativeInvitation, pairedOperatorOrigin, pairedViewerOrigin, pairingCode, PeerLease, readCapabilities,
  readIdentity, readManagedTestIdentity, readPairedClaim, readPairedSession } from '../src/protocol';

const pin = Array(32).fill('AB').join(':');
const otherPin = Array(32).fill('CD').join(':');
const grant = { type: 'lease', id: 'session-abc', seq: 1, ttlMs: 60_000, offerFingerprint: pin, answerFingerprint: otherPin };

test('monotonic lease checks reject mismatched pins, wrong session, staleness and invalid expiry', () => {
  const lease = new PeerLease(grant.id);
  expect(lease.accept({ ...grant, id: 'session-other' }, pin, otherPin, 100, 100)).toBe(false);
  expect(lease.accept(grant, otherPin, otherPin, 100, 100)).toBe(false);
  expect(lease.accept(grant, pin, pin, 100, 100)).toBe(false);
  expect(lease.accept({ ...grant, ttlMs: 60_001 }, pin, otherPin, 100, 100)).toBe(false);
  expect(lease.accept({ ...grant, ttlMs: 0 }, pin, otherPin, 100, 100)).toBe(false);
  expect(lease.accept(grant, pin, otherPin, 100, 100)).toBe(true);
  expect(lease.accept(grant, pin, otherPin, 200, 200)).toBe(false);
  expect(lease.accept({ ...grant, seq: 2 }, pin, otherPin, 20_100, 20_100)).toBe(true);
  expect(lease.remaining(80_101)).toBe(0);
  expect(lease.accept({ ...grant, seq: 3 }, pin, otherPin, 80_102, 80_102)).toBe(false);
  expect(new PeerLease(grant.id).accept(grant, pin, otherPin, 100, 60_100)).toBe(false);
});

test('managed lease uses the eight-second deadline and cannot be renewed after expiry', () => {
  const lease = new PeerLease(grant.id);
  const shortGrant = { ...grant, ttlMs: 8_000 };
  expect(lease.accept(shortGrant, pin, otherPin, 100, 250)).toBe(true);
  expect(lease.remaining(250)).toBe(7_850);
  expect(lease.accept({ ...shortGrant, seq: 2 }, pin, otherPin, 2_100, 2_150)).toBe(true);
  expect(lease.remaining(10_099)).toBe(1);
  expect(lease.remaining(10_100)).toBe(0);
  expect(lease.accept({ ...shortGrant, seq: 3 }, pin, otherPin, 10_100, 10_100)).toBe(false);
});

test('managed and attended identities are distinct and managed signaling is direct only', () => {
  const attended = { type: 'joined', technician: 'Alex Morgan', business: '8 West Lab', device: 'DEMO-PC', relay: false, iceServers: [] };
  const managed = { ...attended, technician: 'Test technician', business: 'Example client', device: 'Front desk' };
  expect(readIdentity(attended)).toBeDefined();
  expect(readIdentity({ ...managed, mode: 'managed-test' })).toBeUndefined();
  expect(readManagedTestIdentity(managed)).toBeDefined();
  expect(readManagedTestIdentity({ ...attended, mode: 'attended' })).toBeUndefined();
  for (const field of ['technician', 'business', 'device']) {
    expect(readManagedTestIdentity({ ...managed, [field]: 'Other' })).toBeUndefined();
  }
  const iceServers = [{ urls: ['turn:127.0.0.1:3478?transport=udp'], username: 'fixture-turn-user', credential: 'fixture-turn-secret' }];
  expect(readManagedTestIdentity({ ...managed, relay: true, iceServers })).toBeUndefined();
  expect(readManagedTestIdentity({ ...managed, iceServers })).toBeUndefined();
  expect(readManagedTestIdentity({ ...managed, iceServers: undefined })).toBeUndefined();
});

test('strict fixture, SDP and command parsing gates the native boundary', () => {
  const identity = { type: 'joined', technician: 'Alex Morgan', business: '8 West Lab', device: 'DEMO-PC', relay: false, iceServers: [] };
  expect(readIdentity(identity)).toBeDefined();
  for (const key of ['technician', 'business', 'device']) expect(readIdentity({ ...identity, [key]: 'Other' })).toBeUndefined();
  expect(fingerprint(`v=0\r\na=fingerprint:sha-256 ${pin.toLowerCase()}\r\na=fingerprint:sha-256 ${pin}\r\n`)).toBe(pin);
  expect(fingerprint(`a=fingerprint:sha-256 ${pin}\r\na=fingerprint:sha-256 ${otherPin}\r\n`)).toBeUndefined();
  expect(parseInput('key 65 1')).toBeUndefined();
  expect(parseInput(JSON.stringify({ type: 'key', vk: 91, key: 'Meta', down: true }))).toBeUndefined();
  expect(parseInput(JSON.stringify({ type: 'move', x: 0, y: 65536 }))).toBeUndefined();
  expect(parseInput(JSON.stringify({ type: 'wheel', delta: 121 }))).toBeUndefined();
  const typed = parseInput(JSON.stringify({ type: 'key', vk: 65, key: 'a', down: true }));
  expect(typed && nativeCommand(typed)).toBe('key 65 1');
});

test('native invites use a strict host fragment and an authorized local origin', () => {
  const fragment = '#host=sample-session.sample-key-at-least16';
  expect(nativeInvitation(`http://127.0.0.1:3456/${fragment}`)?.origin).toBe('http://127.0.0.1:3456');
  expect(nativeInvitation(`http://localhost:3456/${fragment}`)?.role).toBe('host');
  expect(nativeInvitation(`https://192.168.1.10:8443/${fragment}`)?.origin).toBe('https://192.168.1.10:8443');
  const malformed = [
    `http://127.1:3456/${fragment}`, `http://127.0.0.1.evil.example/${fragment}`,
    `http://localhost@evil.example/${fragment}`, `http://127.0.0.1:3456/foo/${fragment}`,
    `http://localhost:3456/?token=value${fragment}`, `https://user@192.168.1.5/${fragment}`,
    `https://public.example/${fragment}`, `http://192.168.1.5/${fragment}`,
    `http://localhost:3456/${fragment}&suffix=1`, `http://localhost:3456/${fragment.replace('host=', 'viewer=')}`,
  ];
  for (const invitation of malformed) expect(nativeInvitation(invitation)).toBeUndefined();
});

test('paired capabilities validate the role and the exact origin shape', () => {
  const viewerOrigin = 'https://lab-device.example-tailnet.ts.net:8443';
  expect(readCapabilities({ relay: false })).toEqual({ pairing: 'standalone', relay: false });
  expect(readCapabilities({ pairing: 'operator', relay: true, viewerOrigin })).toEqual({ pairing: 'operator', relay: true, viewerOrigin });
  expect(readCapabilities({ pairing: 'viewer', relay: true })).toEqual({ pairing: 'viewer', relay: true });
  expect(readCapabilities({ pairing: 'viewer', relay: false })).toBeUndefined();
  expect(readCapabilities({ pairing: 'viewer', relay: true, viewerOrigin })).toBeUndefined();
  expect(readCapabilities({ pairing: 'unknown', relay: true })).toBeUndefined();
  expect(pairedOperatorOrigin('http://127.0.0.1:47163')).toBe(true);
  for (const origin of ['http://localhost:47163', 'https://127.0.0.1:47163', 'http://127.1:47163', 'http://127.0.0.1:47163/', 'http://127.0.0.1:65536']) {
    expect(pairedOperatorOrigin(origin)).toBe(false);
  }
  for (const origin of [
    'http://lab-device.example-tailnet.ts.net:8443', 'https://lab-device.example-tailnet.ts.net:8443/',
    'https://lab-device.example-tailnet.ts.net:8443?query', 'https://user@lab-device.example-tailnet.ts.net:8443',
    'https://lab-device.example-tailnet.ts.net.evil.example', 'https://lab-device.example-tailnet.ts.net.',
    'https://LAB-DEVICE.example-tailnet.ts.net', 'https://lab-device.example-tailnet.ts.net:08443',
    'https://extra.lab-device.example-tailnet.ts.net', 'https://example-tailnet.ts.net', 'https://-bad.example-tailnet.ts.net',
  ]) {
    expect(pairedViewerOrigin(origin)).toBe(false);
    expect(readCapabilities({ pairing: 'operator', relay: true, viewerOrigin: origin })).toBeUndefined();
  }
});

test('paired response credentials stay separate and leading zeroes survive whitespace normalization', () => {
  const viewerOrigin = 'https://lab-device.example-tailnet.ts.net:8443';
  const session = { id: 'sample-session', hostKey: 'host-sample-key-00000', relay: true, pairCode: '0123456789', viewerOrigin };
  const claim = { id: session.id, viewerKey: 'viewer-sample-key-00000' };
  expect(pairingCode('  01234\u00a056789\t')).toBe('0123456789');
  for (const value of ['01234-56789', '123456789', '001234567890', '０１２３４５６７８９', '012345678a']) {
    expect(pairingCode(value)).toBeUndefined();
  }
  expect(readPairedSession(session, viewerOrigin)).toEqual({ id: session.id, key: session.hostKey, pairCode: session.pairCode });
  expect(readPairedSession({ ...session, viewerKey: claim.viewerKey }, viewerOrigin)).toBeUndefined();
  expect(readPairedSession({ ...session, pairCode: 123456789 }, viewerOrigin)).toBeUndefined();
  expect(readPairedSession(session, 'https://other.example-tailnet.ts.net:8443')).toBeUndefined();
  expect(readPairedClaim(claim, viewerOrigin)).toEqual({ id: claim.id, key: claim.viewerKey, role: 'viewer', origin: viewerOrigin });
  expect(readPairedClaim({ ...claim, hostKey: session.hostKey }, viewerOrigin)).toBeUndefined();
  expect(readPairedClaim({ ...claim, viewerKey: `${claim.viewerKey}#extra` }, viewerOrigin)).toBeUndefined();
  expect(readPairedClaim(claim, 'http://127.0.0.1:1234')).toBeUndefined();
});

test('TURN accepts only canonical UDP URLs for loopback and the Tailscale IPv4 range', () => {
  const identity = { type: 'joined', technician: 'Alex Morgan', business: '8 West Lab', device: 'DEMO-PC', relay: true };
  const server = { username: 'fixture-turn-user', credential: 'fixture-turn-secret' };
  const readUrl = (url: string) => readIdentity({ ...identity, iceServers: [{ ...server, urls: [url] }] });
  for (const url of ['turn:127.0.0.1:1?transport=udp', 'turn:100.64.0.0:3478?transport=udp', 'turn:100.127.255.255:65535?transport=udp']) {
    expect(readUrl(url)?.iceServers[0]?.urls).toBe(url);
  }
  for (const url of [
    'turn:127.0.0.2:3478?transport=udp', 'turn:100.63.255.255:3478?transport=udp', 'turn:100.128.0.0:3478?transport=udp',
    'turn:100.64.256.0:3478?transport=udp', 'turn:100.064.0.0:3478?transport=udp', 'turn:100.64.0.0:03478?transport=udp',
    'turn:100.64.0.0:0?transport=udp', 'turn:100.64.0.0:65536?transport=udp', 'turn:100.64.0.0:3478?transport=tcp',
    'turns:100.64.0.0:3478?transport=udp', 'turn:100.64.0.0:3478', 'turn:100.64.0.0:3478?transport=udp&extra=1',
    'turn:100.64.0.0.evil.example:3478?transport=udp', 'turn:[fd7a:115c:a1e0::1]:3478?transport=udp',
    'turn:100.64.0.0:3478?transport=udp\n',
  ]) expect(readUrl(url)).toBeUndefined();
});
