import { expect, test } from '@playwright/test';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { ConsoleState, ViewerScreen, type ConsoleObservation, type ConsoleScope, type Delivery, type FrameRef, type InputEffect, type Owed } from '../src/staff-console-state';
import { decodeConsole, encodeConsole, MAX_CONSOLE_MESSAGE_BYTES, type ConsoleDirection, type ConsoleMessage, type StopCoverage } from '../src/staff-console-records';

// The Agent keeps a copy of this file and checks the same hash, so the three versions cannot drift apart.
const SHARED_SHA256 = '114c26c799cca8ac0b1e3b54784bae1b742ef8050aec02a04bc41bbb76bfa05b';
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
    const bytes = new Uint8Array(Buffer.from(hex === '-' ? '' : hex, 'hex'));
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

const scopeUntil = (hardExpiry: number): ConsoleScope =>
  ({ attempt: 'attempt-a', connection: 'connection-a', binding: 'binding-a', enrollment: 7, hardExpiry });

function picture(generation: number, mapping: number, sequence: number, nonce: number): FrameRef {
  const id = new Uint8Array(24);
  new DataView(id.buffer).setBigUint64(0, BigInt(sequence));
  id[8] = nonce;
  return { generation, mapping, id };
}

function apply(state: ConsoleState, own: ConsoleScope, line: string): boolean {
  const [time, name, ...words] = line.split(' ') as [string, string, ...string[]];
  const now = Number(time);
  const n = words.map(Number);
  const other = name.startsWith('other:'); // Genuine evidence, but for another attempt.
  const scope = other ? { ...own, attempt: 'attempt-b' } : own;
  const frame = (at = 0) => picture(n[at]!, n[at + 1]!, n[at + 2]!, n[at + 3]!);
  switch (other ? name.slice(6) : name) {
    case 'observe': {
      const seen: ConsoleObservation = {
        console: n[0] === 1, session: n[1]!, lock: words[2] as ConsoleObservation['lock'], logon: n[3]!, prelogon: n[4] === 1,
        desktop: words[5] as ConsoleObservation['desktop'], uac: n[6] === 1, context: n[7]!, helper: n[8]!, layout: n[9]!, width: n[10]!,
        height: n[11]!, coverage: words[12] as StopCoverage,
      };
      return state.observe(now, scope, seen);
    }
    case 'screen': return state.screen(now);
    case 'capture': return state.beginCapture(now, { generation: n[0]!, mapping: n[1]! }) !== 0;
    case 'captured': return state.endCapture(now, scope, n[0]!, n[1] === 1);
    case 'returned': return state.returnCapture(now, scope, n[0]!);
    case 'frame': return state.frame(now, scope, n[0]!, frame(1));
    case 'ack': return state.ack(now, frame());
    case 'cleared': return state.cleared(now, frame());
    case 'input': return state.beginInput(now, frame(), n[4]!, n[5]!, words[6] as InputEffect, n[7]!) !== 0;
    case 'done': return state.completeInput(now, scope, n[0]!, words[1] as Delivery);
    case 'grant': return state.grant(now, scope, n[0]!);
    case 'authority': return state.authority(now, scope, n[0] === 1, n[1] === 1);
    case 'settle': return state.settle(now, scope, n[0]!, words[1] as Owed, n[2] === 1);
    case 'helper_exited': return state.helperExited(now, scope, n[0]!);
    case 'stop': return state.stop(now, scope, words[0] as 'stop' | 'revoked');
    case 'receipt': return state.receipt(now, scope, n[0] === 1);
    case 'tick': state.tick(now); return true;
    case 'wants_capture': state.tick(now); return state.needsCapture;
    default: throw new Error('Unknown event in the shared cases: ' + name);
  }
}

test('the console rules follow every shared trace', () => {
  let state: ConsoleState | undefined;
  let scope = scopeUntil(0);
  let trace = '';
  let traces = 0;
  for (const line of lines.filter(line => !line.startsWith('message '))) {
    if (line.startsWith('trace ')) {
      const [, name, start, hard, grant, generation, mapping] = line.split(' ');
      trace = name!;
      traces += 1;
      scope = scopeUntil(Number(hard));
      state = new ConsoleState(scope, Number(start), Number(grant), { generation: Number(generation), mapping: Number(mapping) });
      continue;
    }
    const [event, expected] = line.split(' => ') as [string, string];
    const accepted = apply(state!, scope, event);
    const { generation, mapping } = state!.stamp;
    expect([accepted ? 'ok' : 'no', state!.phase, Number(state!.control), generation, mapping, state!.reason, Number(state!.confirmed)].join(' '),
      trace + ': ' + event).toBe(expected);
  }
  expect(traces).toBeGreaterThanOrEqual(95);
});

const lockScreen: ConsoleObservation = { console: true, session: 1, lock: 'locked', logon: 1, prelogon: false, desktop: 'default', uac: false,
  context: 0, helper: 1, layout: 1, width: 1280, height: 800, coverage: 'milepost' };

test('three quiet minutes stay on one screen without losing control', () => {
  const scope = scopeUntil(185_000);
  const state = new ConsoleState(scope, 0, 3_000);
  expect(state.authority(0, scope, true, true) && state.observe(0, scope, lockScreen) && state.screen(0)).toBe(true);
  let pictures = 0;
  let captures = 0;
  let capture = 0;
  for (let now = 100; now <= 180_000; now += 100) {
    let healthy = state.grant(now, scope, now + 3_000);
    if (state.needsCapture) {
      if (capture) healthy &&= state.returnCapture(now, scope, capture);
      captures += 1;
      capture = state.beginCapture(now, state.stamp);
      healthy &&= state.endCapture(now, scope, capture, true);
    }
    if (state.needsFrame && capture) {
      const frame = picture(state.stamp.generation, state.stamp.mapping, pictures += 1, 1);
      healthy &&= state.frame(now, scope, capture, frame) && state.ack(now, frame);
      capture = 0;
    }
    if (!healthy || !state.control) throw new Error('A healthy quiet screen lapsed at ' + now);
  }
  expect([state.phase, state.stamp.generation]).toEqual(['controlling', 1]);
  expect(pictures).toBeGreaterThanOrEqual(80);
  expect(pictures).toBeLessThanOrEqual(91);
  expect(captures).toBeGreaterThanOrEqual(170);
  expect(captures).toBeLessThanOrEqual(181);
});

test('evidence that differs in one scope field is refused', () => {
  const own = scopeUntil(50_000);
  for (const change of [{ attempt: 'x' }, { connection: 'x' }, { binding: 'x' }, { enrollment: 8 }, { hardExpiry: 50_001 }]) {
    const other = { ...own, ...change };
    const state = new ConsoleState(own, 0, 1_000);
    expect([state.authority(0, other, true, true), state.observe(0, other, lockScreen), state.grant(0, other, 2_000),
      state.helperExited(0, other, 1), state.stop(0, other, 'stop'), state.phase]).toEqual([false, false, false, false, false, 'switching']);
    expect([state.stop(0, own, 'stop'), state.receipt(1, other, true), state.receipt(1, own, true), state.confirmed]).toEqual([true, false, true, true]);
  }
});

test('the viewer acknowledges only the exact picture it painted on the current screen', () => {
  const screen = new ViewerScreen();
  const show = (generation: number, mapping: number): ConsoleMessage =>
    ({ op: 'screen', generation, mapping, kind: 'locked', coverage: 'milepost', width: 1280, height: 800 });
  const frame = (ref: FrameRef): ConsoleMessage => ({ op: 'frame', generation: ref.generation, mapping: ref.mapping, frame: ref.id, jpeg: new Uint8Array([255]) });
  const first = picture(1, 1, 1, 1);
  const second = picture(2, 2, 3, 1);

  expect(screen.receive(frame(first)).decode, 'no picture before its screen').toBeNull();
  expect(screen.receive({ op: 'switch', generation: 1, mapping: 0 }).clear).toBe(true);
  expect(screen.receive(show(1, 1)).clear).toBe(true);
  const decoding = screen.receive(frame(first)).decode!;
  expect(decoding).toEqual(first);
  decoding.id.fill(0); // The page cannot change what the viewer remembers.
  expect(screen.receive(frame(picture(1, 1, 2, 1))).decode, 'one picture at a time').toBeNull();
  expect(screen.mayPaint(picture(1, 1, 1, 2)), 'another identifier').toBe(false);
  expect(screen.mayPaint(first)).toBe(true);
  expect(screen.painted(first, true)).toEqual({ op: 'ack', generation: 1, mapping: 1, frame: first.id });
  expect(screen.painted(first, true), 'one acknowledgment').toBeNull();
  expect(screen.receive(frame(first)).decode, 'a picture that was already shown').toBeNull();

  expect(screen.receive(frame(picture(1, 1, 2, 1))).decode).not.toBeNull();
  expect(screen.receive({ op: 'switch', generation: 2, mapping: 0 }), 'the page says which picture it dropped')
    .toEqual({ clear: true, decode: null, cleared: { op: 'cleared', generation: 1, mapping: 1, frame: picture(1, 1, 2, 1).id } });
  expect(screen.receive({ op: 'switch', generation: 2, mapping: 0 }).cleared, 'once').toBeUndefined();
  expect(screen.mayPaint(picture(1, 1, 2, 1)), 'a slow decode from the old screen').toBe(false);
  expect(screen.painted(picture(1, 1, 2, 1), true)).toBeNull();
  expect(screen.receive({ op: 'switch', generation: 1, mapping: 0 }).clear, 'an old switch').toBe(false);
  expect(screen.receive(show(1, 1)).clear, 'an old screen').toBe(false);
  expect(screen.receive(show(2, 2)).clear).toBe(true);
  expect(screen.receive(frame(picture(2, 2, 2, 1))).decode, 'a number used on the last screen').toBeNull();
  expect(screen.receive(frame(second)).decode).toEqual(second);
  expect(screen.painted(second, false), 'a failed paint is never acknowledged').toBeNull();
  const last = picture(2, 2, 4, 1);
  expect(screen.receive(frame(last)).decode).toEqual(last);
  screen.close();
  expect([screen.mayPaint(last), screen.painted(last, true)], 'nothing after Stop').toEqual([false, null]);
  expect(screen.receive({ op: 'switch', generation: 9, mapping: 0 }).clear).toBe(false);
});

test('identifiers are copied even when they arrive in a shared Buffer', () => {
  const first = picture(1, 1, 1, 1);
  const shared = Buffer.from(first.id);
  const screen = new ViewerScreen();
  screen.receive({ op: 'switch', generation: 1, mapping: 0 });
  screen.receive({ op: 'screen', generation: 1, mapping: 1, kind: 'locked', coverage: 'milepost', width: 1280, height: 800 });
  const decoding = screen.receive({ op: 'frame', generation: 1, mapping: 1, frame: shared, jpeg: new Uint8Array([255]) }).decode!;
  decoding.id[8] = 2;
  shared[8] = 3;
  expect([screen.mayPaint(decoding), screen.mayPaint({ ...first, id: shared }), screen.mayPaint(first)]).toEqual([false, false, true]);

  const wire = Buffer.from(encodeConsole({ op: 'ack', generation: 1, mapping: 1, frame: first.id }, 'viewer')!);
  const ack = decodeConsole(wire, 'viewer');
  wire.fill(0);
  expect(ack).toEqual({ op: 'ack', generation: 1, mapping: 1, frame: first.id });

  const scope = scopeUntil(50_000);
  const state = new ConsoleState(scope, 0, 3_000);
  expect(state.authority(0, scope, true, true) && state.observe(0, scope, lockScreen) && state.screen(0)).toBe(true);
  const capture = state.beginCapture(0, state.stamp);
  const sent = Buffer.from(first.id);
  expect(state.endCapture(0, scope, capture, true) && state.frame(0, scope, capture, { ...first, id: sent })).toBe(true);
  sent[8] = 2;
  expect([state.ack(1, { ...first, id: sent }), state.ack(1, first)]).toEqual([false, true]);
});
