// What this browser signs about one picture or one event: ASCII "FVI2", how many milliseconds ago the picture was painted
// (4 bytes), the whole FC02 message exactly as it is, and an Ed25519 signature (64 bytes). The signature covers a fixed word, the
// digest of the manifest of this one connection, and everything before itself. The program that faces the network on the PC only
// carries it, and the one that types checks it again. The same format is in native/staff_console_proof.hpp, and both run the cases
// in lab/signin-proof/safety/proof_vectors.txt.

import sodium from 'libsodium-wrappers-sumo';
import { decodeConsole } from './staff-console-records';
import { encodeUtf8 } from './tunnel-records';

const MAGIC = [0x46, 0x56, 0x49, 0x32]; // "FVI2"
const DOMAIN = 'frontera-console-viewer-v2';
const HEAD_BYTES = 8;
const SIGNATURE_BYTES = 64;
const MAX_PROOF_BYTES = 309;

function signedText(manifestDigest: Uint8Array, proof: Uint8Array): Uint8Array {
  const domain = encodeUtf8(DOMAIN);
  const text = new Uint8Array(domain.length + manifestDigest.length + proof.length - SIGNATURE_BYTES);
  text.set(domain);
  text.set(manifestDigest, domain.length);
  text.set(proof.subarray(0, proof.length - SIGNATURE_BYTES), domain.length + manifestDigest.length);
  return text;
}

// `paintedMs` is zero for everything but an input event.
export function signConsole(message: Uint8Array, paintedMs: number, manifestDigest: Uint8Array, secret: Uint8Array): Uint8Array | null {
  const op = decodeConsole(message, 'viewer')?.op;
  const size = HEAD_BYTES + message.length + SIGNATURE_BYTES;
  if (!op || size > MAX_PROOF_BYTES || manifestDigest.length !== 32 || !Number.isInteger(paintedMs) || paintedMs < 0 || paintedMs > 0xffff_ffff
    || (op !== 'input' && paintedMs !== 0)) return null;
  const proof = new Uint8Array(size);
  proof.set(MAGIC);
  new DataView(proof.buffer).setUint32(4, paintedMs);
  proof.set(message, HEAD_BYTES);
  const text = signedText(manifestDigest, proof);
  proof.set(sodium.crypto_sign_detached(text, secret), size - SIGNATURE_BYTES);
  sodium.memzero(text);
  return proof;
}

// What a host reads out of it. Nothing unless the signature is right.
export function openConsoleProof(proof: Uint8Array, manifestDigest: Uint8Array, signer: Uint8Array): { readonly paintedMs: number; readonly message: Uint8Array } | null {
  if (proof.length <= HEAD_BYTES + SIGNATURE_BYTES || proof.length > MAX_PROOF_BYTES || MAGIC.some((byte, at) => proof[at] !== byte)) return null;
  const message = proof.slice(HEAD_BYTES, proof.length - SIGNATURE_BYTES);
  const paintedMs = new DataView(proof.buffer, proof.byteOffset).getUint32(4);
  const op = decodeConsole(message, 'viewer')?.op;
  if (!op || (op !== 'input' && paintedMs !== 0)) return null;
  return sodium.crypto_sign_verify_detached(proof.subarray(proof.length - SIGNATURE_BYTES), signedText(manifestDigest, proof), signer) ? { paintedMs, message } : null;
}
