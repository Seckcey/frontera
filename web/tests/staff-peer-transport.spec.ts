import { expect, test } from '@playwright/test';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import sodium from 'libsodium-wrappers-sumo';
import {
  decodeCanonicalBase64Url,
  decodeFixedBase64Url,
  decodeFrameAckPayload,
  decodeUtf8Strict,
  parseServerControlFrame,
  parseUniqueJsonObject,
} from '../src/tunnel-records';

// The Windows host reads the same cases in lab/signin-proof/safety/transport_tests.cpp.
const CASES = fileURLToPath(new URL('../../lab/signin-proof/safety/transport_vectors.txt', import.meta.url));

test('the browser and the Windows host accept exactly the same messages', async () => {
  await sodium.ready;
  const accepts: Record<string, (raw: Buffer, text: string) => boolean> = {
    json: (_, text) => parseUniqueJsonObject(text) !== null,
    control: (_, text) => parseServerControlFrame(text).kind !== 'invalid',
    base64: (_, text) => decodeCanonicalBase64Url(text, 64) !== null,
    key: (_, text) => decodeFixedBase64Url(text, 32, true) !== null,
    picture: (raw) => decodeFrameAckPayload(new Uint8Array(raw)) !== null,
  };
  const lines = readFileSync(CASES, 'utf8').split(/\r?\n/).filter((line) => line && !line.startsWith('#'));
  expect(lines).toHaveLength(99);
  for (const line of lines) {
    const [kind = '', name, answer, encoded = ''] = line.split(' ');
    const raw = encoded === '-' ? Buffer.alloc(0) : Buffer.from(encoded, 'base64url');
    const text = kind === 'picture' ? '' : decodeUtf8Strict(new Uint8Array(raw));
    expect(text, `${kind} ${name} is text`).not.toBeNull();
    expect(accepts[kind]?.(raw, text ?? ''), `${kind} ${name}`).toBe(answer === 'ok');
  }
});
