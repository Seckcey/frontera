// Run with a Node version that supports stripping TypeScript types. No browser.
import assert from 'node:assert/strict';
import { createHash, createHmac, createPublicKey, verify as ed25519 } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import {
  Op, Sender, decodeDirect, encodeDirect, signingBytes, pieceContext, deriveDirectKey, directConfirmed, directCleared, decodeScoped
} from '../src/staff-direct-contract.ts';

const source = readFileSync(new URL('../../native/direct_vectors.txt', import.meta.url), 'ascii');
const sodium = createRequire(import.meta.url)('libsodium-wrappers-sumo');
await sodium.ready;
const digest = Buffer.alloc(32, 0x31);
const kx = Buffer.alloc(32, 0x42);
const keys = new Map(), wires = new Map(), covered = new Set();
const hmac = (key, bytes) => createHmac('sha256', key).update(bytes).digest();
const verify = (role, bytes, sig) => ed25519(null, bytes, keys.get(role), sig);
const equal = (a, b, name) => assert.ok(a && Buffer.from(a).equals(b), name);
let rejected = 0, verdicts = 0, sealed = 0;
for (const line of source.split(/\r?\n/)) {
  if (!line || line.startsWith('#')) continue;
  const fields = line.split(' ');
  const [kind, name, selector, value] = fields;
  if (kind === 'verdict') {
    const [, , expected, elapsed, now, clean, stop, end] = fields;
    assert.equal(directConfirmed(digest, wires.get(stop), wires.get(end),
      { elapsedMs: +elapsed, nowMs: +now, clean: clean === '1' }, verify), expected === '1', name);
    ++verdicts;
    continue;
  }
  assert.equal(fields.length, 4);
  const role = +selector, b = Buffer.from(value, 'hex');
  assert.equal(b.toString('hex'), value);
  if (kind === 'pub') {
    const spki = Buffer.concat([Buffer.from('302a300506032b6570032100', 'hex'), b]);
    keys.set(role, createPublicKey({ key: spki, format: 'der', type: 'spki' }));
  } else if (kind === 'kdf1' || kind === 'kdf2') {
    equal(deriveDirectKey(kx, digest, role, +kind.at(-1), hmac), b, name);
  } else if (kind === 'nonce') {
    const wire = wires.get(name);
    const piece = decodeDirect(wire, role);
    const c = pieceContext(piece);
    equal(c.nonce, b, name);
    equal(c.aad, wire.subarray(0, 182), name);
    const key = deriveDirectKey(kx, digest, role, 2, hmac);
    const open = () => sodium.crypto_aead_xchacha20poly1305_ietf_decrypt(null, piece.sealed, c.aad, c.nonce, key);
    const plain = open();
    assert.equal(plain.length, piece.sealed.length - 16);
    if (piece.count === 1) equal(createHash('sha256').update(plain).digest(), piece.wholeHash, name);
    c.aad[38] ^= 1;
    assert.throws(open, name);
    c.aad[38] ^= 1;
    piece.sealed[0] ^= 1;
    assert.throws(open, name);
    ++sealed;
  } else if (kind === 'bad') {
    assert.equal(decodeDirect(b, role), null, name);
    ++rejected;
  } else {
    assert.ok(kind === 'ok' || kind === 'signed');
    const r = decodeDirect(b, role);
    assert.ok(r, name);
    equal(encodeDirect(r), b, name);
    if (kind === 'signed') {
      equal(signingBytes(r), b.subarray(0, -64), name);
      assert.ok(verify(role, signingBytes(r), r.signature), name);
    }
    if (r.op === Op.Ack) {
      const text = Buffer.concat([Buffer.from('frontera-console-viewer-v2'), digest, r.proof.subarray(0, -64)]);
      assert.ok(verify(Sender.Viewer, text, r.proof.subarray(-64)), name);
    }
    assert.equal(decodeDirect(b, role === 1 ? 2 : 1), null, name);
    assert.equal(encodeDirect({ ...r, epoch: 2 ** 32 }), null, name);
    covered.add(r.op);
    wires.set(name, b);
  }
}
assert.equal(covered.size, Object.keys(Op).length);
const barrier = wires.get('barrier'), clear = wires.get('clear');
assert.ok(directCleared(barrier, clear, verify));
assert.ok(!directCleared(wires.get('empty_barrier'), clear, verify));
for (const i of [6, 38, 42, 46, 53, 78]) {
  const other = Buffer.from(barrier);
  other[i] ^= 1;
  assert.ok(!directCleared(other, clear, verify));
}
assert.equal(decodeScoped(clear, Sender.Viewer, 'control', { digest, epoch: 5, generation: 7, mapping: 9 }), null);
assert.ok(rejected >= 108 && verdicts >= 16 && sealed >= 4);
assert.equal(deriveDirectKey(kx, digest, Sender.Viewer, 2, hmac), null);
console.log('FC03', wires.size, 'round trips,', rejected, 'rejections,', verdicts, 'verdicts,', sealed, 'nonces');
