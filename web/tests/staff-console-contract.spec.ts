import { expect, test } from '@playwright/test';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { ConsoleState, type ConsoleEnd, type ConsoleObservation, type InputEffect } from '../src/staff-console-state';
import { decodeConsole, encodeConsole, MAX_CONSOLE_MESSAGE_BYTES, type ConsoleDirection, type StopCoverage } from '../src/staff-console-records';

// The Agent keeps a copy of this file and checks the same hash, so the three versions cannot drift apart.
const SHARED_SHA256 = '02ad3e0047535a0e258ad1e781d69c18a7197d9a06b9ab764fda095b8aa4c2ac';
const text = readFileSync(fileURLToPath(new URL('../../native/staff_console_vectors.txt', import.meta.url)), 'utf8').replace(/\r\n/g, '\n');
const lines = text.split('\n').filter(line => line && !line.startsWith('#'));

test('the shared console cases are the agreed copy', () => {
  expect(createHash('sha256').update(text).digest('hex')).toBe(SHARED_SHA256);
});

test('console messages accept and refuse the shared cases and encode to the same bytes', () => {
  const messages = lines.filter(line => line.startsWith('message '));
  expect(messages.length).toBeGreaterThanOrEqual(86);
  for (const line of messages) {
    const [, name, direction, verdict, hex = ''] = line.split(' ') as [string, string, ConsoleDirection, string, string?];
    const bytes = new Uint8Array(Buffer.from(hex, 'hex'));
    const message = decodeConsole(bytes, direction);
    expect(message !== null, name).toBe(verdict === 'ok');
    if (message) expect(encodeConsole(message, direction), name).toEqual(bytes);
  }
});

test('the largest picture fits the existing packet and one byte more does not', () => {
  const frame = new Uint8Array(24);
  frame[7] = frame[8] = 1;
  const picture = (size: number) => encodeConsole({ op: 'frame', generation: 1, mapping: 1, frame, jpeg: new Uint8Array(size).fill(255) }, 'host');
  const largest = picture(MAX_CONSOLE_MESSAGE_BYTES - 13 - 24);
  expect(largest?.length).toBe(262_108);
  expect(decodeConsole(largest!, 'host')?.op).toBe('frame');
  expect(picture(MAX_CONSOLE_MESSAGE_BYTES - 13 - 24 + 1)).toBeNull();
});

function apply(state: ConsoleState, line: string): boolean {
  const [time, event, ...words] = line.split(' ');
  const now = Number(time);
  const n = words.map(Number);
  switch (event) {
    case 'observe': {
      const seen: ConsoleObservation = {
        console: words[0] === '1', session: n[1]!, lock: words[2] as ConsoleObservation['lock'], logon: n[3]!, prelogon: words[4] === '1',
        desktop: words[5] as ConsoleObservation['desktop'], uac: words[6] === '1', context: n[7]!, helper: n[8]!, width: n[9]!, height: n[10]!,
        coverage: words[11] as StopCoverage,
      };
      return state.observe(now, seen);
    }
    case 'screen': return state.screen(now);
    case 'frame': return state.frame(now, n[0]!, n[1] === 1);
    case 'ack': return state.ack(now, n[0]!, n[1]!, n[2]!);
    case 'input': return state.input(now, n[0]!, n[1]!, n[2]!, n[3]!, n[4]!, words[5] as InputEffect, n[6]!);
    case 'grant': return state.grant(now, n[0]!);
    case 'authority': return state.authority(now, n[0] === 1);
    case 'settle': return state.settle(now, n[0]!, n[1] === 1);
    case 'helper_lost': return state.helperLost(now, n[0]!);
    case 'stop': return state.stop(now, words[0] as 'stop' | 'revoked');
    case 'receipt': return state.receipt(now, n[0] === 1);
    case 'tick': state.tick(now); return true;
    default: throw new Error('Unknown event in the shared cases: ' + event);
  }
}

test('the console rules follow every shared trace', () => {
  let state: ConsoleState | undefined;
  let trace = '';
  let traces = 0;
  for (const line of lines.filter(line => !line.startsWith('message '))) {
    if (line.startsWith('trace ')) {
      const [, name, start, hard, grant, generation, mapping] = line.split(' ');
      trace = name!;
      traces += 1;
      state = new ConsoleState(Number(start), Number(hard), Number(grant), Number(generation), Number(mapping));
      continue;
    }
    const [event, expected] = line.split(' => ') as [string, string];
    const accepted = apply(state!, event);
    const reason: ConsoleEnd = state!.reason;
    expect([accepted ? 'ok' : 'no', state!.phase, Number(state!.control), state!.generation, state!.mapping, reason, Number(state!.confirmed)].join(' '),
      trace + ': ' + event).toBe(expected);
  }
  expect(traces).toBeGreaterThanOrEqual(48);
});

test('three quiet minutes stay on one screen with about one picture every two seconds', () => {
  const state = new ConsoleState(0, 185_000, 3_000);
  expect(state.observe(0, { console: true, session: 1, lock: 'locked', logon: 1, prelogon: false, desktop: 'default', uac: false, context: 0,
    helper: 1, width: 1280, height: 800, coverage: 'milepost' }) && state.screen(0)).toBe(true);
  let pictures = 0;
  for (let now = 100; now <= 180_000; now += 100) {
    expect(state.grant(now, now + 3_000)).toBe(true);
    if (!state.needsFrame) continue;
    pictures += 1;
    expect(state.frame(now, pictures, true) && state.ack(now, 1, 1, pictures)).toBe(true);
  }
  expect([state.phase, state.generation]).toEqual(['controlling', 1]);
  expect(pictures).toBeGreaterThanOrEqual(85);
  expect(pictures).toBeLessThanOrEqual(91);
});
