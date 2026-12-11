import { expect, test } from '@playwright/test';
import { nativeCommand, parseInput } from '../src/input';
import { fingerprint, nativeInvitation, PeerLease, readIdentity } from '../src/protocol';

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
