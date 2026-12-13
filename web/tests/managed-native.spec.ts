import { expect, test, type Page, type WebSocketRoute } from '@playwright/test';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

const nativeOrigin = 'https://frontera-host.invalid';
const managedPage = nativeOrigin + '/managed.html';
const signal = 'https://fixture.tailnet.ts.net:9443';
const signalSocket = 'wss://fixture.tailnet.ts.net:9443/ws';
const relay = '100.64.2.3';
const session = Buffer.alloc(16, 1).toString('base64url');
const key = Buffer.alloc(32, 2).toString('base64url');
const offerPin = new Array(32).fill('AB').join(':');
const answerPin = new Array(32).fill('CD').join(':');

type Role = 'STAFF' | 'ASSIGNED';
const packet = (role: Role) => ['MANAGED', role, session, key, signal, relay].join(' ');

async function fixture(page: Page, withBridge = true) {
  const sockets: WebSocketRoute[] = [];
  const messages: Record<string, unknown>[] = [];
  const requests: string[] = [];
  const pageErrors: string[] = [];
  page.on('pageerror', error => pageErrors.push(error.name));
  await page.route(/.*/, async route => {
    const request = route.request();
    const name = request.resourceType() === 'document' ? 'index.html' : new URL(request.url()).pathname.split('/').at(-1);
    if (!name || !['index.html', 'main.js', 'style.css'].includes(name)) {
      requests.push(new URL(request.url()).pathname);
      await route.abort();
      return;
    }
    await route.fulfill({ path: fileURLToPath(new URL(`../dist/${name}`, import.meta.url)) });
  });
  await page.routeWebSocket(/.*/, route => {
    sockets.push(route);
    route.onMessage(message => messages.push(JSON.parse(String(message))));
  });

  if (withBridge) await page.addInitScript(({ answerPin }) => {
    const listeners = new Map<string, Array<(event: unknown) => void>>();
    const commands: string[] = [];
    const peers: { iceTransportPolicy?: string; urls: unknown }[] = [];
    // True closes the whole bridge. A command name fails only that command.
    let broken: boolean | string = false;
    const deliver = (data: unknown) => {
      for (const callback of [...(listeners.get('message') ?? [])]) callback({ data });
    };
    const errors: string[] = [];
    window.addEventListener('unhandledrejection', () => errors.push('Unhandled IPC or signaling promise'));
    const browser = Reflect.get(window, 'chrome') ?? {};
    Reflect.set(window, 'chrome', browser);
    Object.defineProperty(browser, 'webview', { value: {
      addEventListener(type: string, listener: (event: unknown) => void) {
        listeners.set(type, [...(listeners.get(type) ?? []), listener]);
      },
      postMessage(command: string) {
        commands.push(command);
        if (broken === true || broken === command) throw new Error('Fixture bridge closed.');
        if (command === 'frame') queueMicrotask(() => deliver('idle'));
      },
      releaseBuffer() {},
    } });

    // No RTC call can reach the network. The application still drives its real peer and lease state.
    class LocalPeer extends EventTarget {
      readonly iceGatheringState = 'complete';
      connectionState = 'connected';
      localDescription?: RTCSessionDescriptionInit;
      constructor(config?: RTCConfiguration) {
        super();
        peers.push({ iceTransportPolicy: config?.iceTransportPolicy, urls: config?.iceServers?.map(server => server.urls) });
      }
      async setRemoteDescription() {}
      getTransceivers() {
        return [{ receiver: { track: { kind: 'video' } }, sender: { replaceTrack: async () => {} } }];
      }
      async createAnswer() {
        return { type: 'answer', sdp: `a=fingerprint:sha-256 ${answerPin}\r\na=candidate:fixture\r\n` };
      }
      async setLocalDescription(description: RTCSessionDescriptionInit) { this.localDescription = description; }
      async getStats() {
        return new Map([
          ['pair', { id: 'pair', type: 'candidate-pair', nominated: true, state: 'succeeded', localCandidateId: 'local', remoteCandidateId: 'remote' }],
          ['local', { id: 'local', candidateType: 'relay' }],
          ['remote', { id: 'remote', candidateType: 'relay' }],
        ]);
      }
      close() { this.connectionState = 'closed'; }
    }
    Reflect.set(window, 'RTCPeerConnection', LocalPeer);
    Reflect.set(window, 'fixtureNative', {
      deliver, commands, errors, peers, breakBridge: (command?: string) => { broken = command ?? true; },
    });
  }, { answerPin });

  const native = (value: unknown) => page.evaluate(value => Reflect.get(window, 'fixtureNative').deliver(value), value);
  const commands = () => page.evaluate(() => Reflect.get(window, 'fixtureNative').commands as string[]);
  const errors = () => page.evaluate(() => Reflect.get(window, 'fixtureNative').errors as string[]);
  const send = (message: Record<string, unknown>) => sockets[0]?.send(JSON.stringify(message));
  const join = (role: Role, address = relay) => {
    const names = role === 'STAFF'
      ? { technician: 'Test technician', business: 'Example client', device: 'Front desk' }
      : { technician: 'Employee', business: 'Work from home', device: 'Assigned computer' };
    send({
      type: 'joined', id: session, role: 'host', ...names, relay: true,
      iceServers: [{ urls: [`turn:${address}:3478?transport=udp`], username: Buffer.alloc(18, 3).toString('base64url'),
        credential: Buffer.alloc(32, 4).toString('base64url') }],
    });
  };
  const offer = (sdp = `a=fingerprint:sha-256 ${offerPin}\r\n`) => send({ type: 'offer', sdp });
  async function start(role: Role) {
    await native(packet(role));
    await expect.poll(() => messages.some(message => message.type === 'join' && message.role === 'host'
      && message.id === session && message.key === key)).toBe(true);
    expect(sockets.map(socket => socket.url())).toEqual([signalSocket]);
  }
  return { sockets, messages, requests, pageErrors, native, commands, errors, join, offer, send, start };
}

for (const role of ['STAFF', 'ASSIGNED'] as const) test(`native ${role} requires a validated offer and current relay grant`, async ({ page }) => {
  const host = await fixture(page);
  await page.goto(managedPage);
  const waiting = page.locator('#app #managed-waiting');
  const stop = page.getByRole('button', { name: 'Stop session' });
  await expect(waiting).toBeVisible();
  await expect(stop).toBeEnabled();
  await expect(page.locator('.environment')).toHaveText('Managed pilot');
  expect(await page.locator('#app form, #native-link, #native-connect, #accept, #request').count()).toBe(0);
  await page.evaluate(grant => window.dispatchEvent(new MessageEvent('message', { data: grant })), packet(role));
  expect(host.sockets).toHaveLength(0);
  await host.start(role);
  await expect(page.getByRole('heading', { name: role === 'STAFF' ? 'Managed support' : 'Assigned computer' })).toBeVisible();
  host.join(role);
  host.send({ type: 'ready' });
  await expect(page.getByRole('status')).toContainText('Waiting for the viewer');
  expect(await host.commands()).toEqual([]);
  host.offer();
  await expect.poll(host.commands).toEqual(['consent']);
  await host.native('accepted 32 32');
  await expect.poll(() => host.messages.some(message => message.type === 'answer')).toBe(true);
  expect(await host.commands()).toEqual(['consent']);
  host.send({ type: 'lease', id: session, seq: 1, ttlMs: 7_000, offerFingerprint: offerPin, answerFingerprint: answerPin });
  await expect.poll(host.commands).toContain('frame');
  await expect(page.getByRole('status')).toContainText('Sharing is active');
  expect(await page.evaluate(() => Reflect.get(window, 'fixtureNative').peers)).toEqual([
    { iceTransportPolicy: 'relay', urls: [`turn:${relay}:3478?transport=udp`] },
  ]);
  expect((await page.content()).includes(session)).toBe(false);
  expect((await page.content()).includes(key)).toBe(false);
  expect((await page.content()).includes(signal)).toBe(false);
  expect(await page.evaluate(() => [localStorage.length, sessionStorage.length])).toEqual([0, 0]);
  expect(page.url()).toBe(managedPage);
  if (role === 'STAFF') await stop.click();
  else await page.evaluate(() => { location.hash = 'moved'; });
  await expect.poll(host.commands).toContain('stop');
  await expect(page.getByRole('status')).toContainText('Waiting for confirmation that sharing has stopped.');
  const stoppedCommands = await host.commands();
  await host.native('stopped');
  await expect.poll(() => host.messages.some(message => message.type === 'stopped')).toBe(true);
  host.send({ type: 'ended', reason: 'host_stopped', confirmed: true });
  await expect(page.getByRole('status')).toContainText('The session service confirmed the stop.');
  await host.native(packet(role));
  await host.native('accepted 32 32');
  expect(await host.commands()).toEqual(stoppedCommands);
  expect(stoppedCommands.filter(command => command === 'stop')).toHaveLength(1);
  expect(host.sockets).toHaveLength(1);
  expect(host.requests).toEqual([]);
  expect(await host.errors()).toEqual([]);
  expect(host.pageErrors).toEqual([]);
});

test('Stop before any ticket is synchronous and terminal', async ({ page }) => {
  const host = await fixture(page);
  await page.goto(managedPage);
  const stop = page.locator('#app #stop-session');
  await expect(stop).toBeVisible();
  expect(await stop.evaluate(button => {
    (button as HTMLButtonElement).click();
    return Reflect.get(window, 'fixtureNative').commands;
  })).toEqual(['stop']);
  await host.native(packet('STAFF'));
  await expect(stop).toBeDisabled();
  expect(host.sockets).toHaveLength(0);
});

test('reserved managed locations cannot enter attended or operator mode', async ({ page }) => {
  const host = await fixture(page);
  for (const url of [
    managedPage + '?', managedPage + '?mode=operator', managedPage + '#host=invalid', managedPage + '#',
    nativeOrigin + '/%6danaged.html', nativeOrigin + '/managed.html/', nativeOrigin + ':9443/managed.html',
    'https://wrong.tailnet.ts.net/managed.html', 'http://frontera-host.invalid/managed.html',
  ]) {
    await page.goto('about:blank');
    await page.goto(url);
    await expect(page.getByRole('heading', { name: 'Managed connection unavailable' }), url).toBeVisible();
    await host.native(packet('STAFF'));
    expect(await page.locator('form, #native-link, #stop-session').count()).toBe(0);
  }
  expect(host.requests).toEqual([]);
  expect(host.sockets).toHaveLength(0);
  await page.goto(nativeOrigin + '/index.html');
  await expect(page.locator('#native-link')).toBeVisible();
});

test('same-document URL changes cannot deliver a managed ticket', async ({ page }) => {
  const host = await fixture(page);
  for (const change of ['query', 'fragment'] as const) {
    await page.goto('about:blank');
    await page.goto(managedPage);
    await page.evaluate(({ change, message }) => {
      if (change === 'query') history.pushState(null, '', '?resume=1');
      else location.hash = 'moved';
      Reflect.get(window, 'fixtureNative').deliver(message);
    }, { change, message: packet('STAFF') });
    await expect(page.getByRole('status')).toContainText('This page is no longer the managed connection page.');
    await page.evaluate(() => { history.replaceState(null, '', '/managed.html'); });
    await host.native(packet('ASSIGNED'));
    expect(await host.commands()).toEqual(['stop']);
  }
  expect(host.sockets).toHaveLength(0);
});

test('missing WebView bridge fails closed on the exact page', async ({ page }) => {
  const host = await fixture(page, false);
  await page.goto(managedPage);
  await expect(page.getByRole('heading', { name: 'Managed connection unavailable' })).toBeVisible();
  expect(await page.locator('form, #native-link').count()).toBe(0);
  expect(host.requests).toEqual([]);
  expect(host.sockets).toHaveLength(0);
});

test('malformed native tickets cannot open or rearm the connection', async ({ page }) => {
  const host = await fixture(page);
  const good = packet('STAFF');
  for (const value of [
    { data: good }, good + '\n', ' ' + good, good + ' extra', good.replace(' STAFF ', ' VIEWER '),
    good.replace(' STAFF ', '  STAFF '), good.replace(signal, signal + '/'), good.replace(':9443', ':443'),
    good.replace(signal, 'https://fixture.invalid'), good.replace(relay, '127.0.0.1'),
    good.replace(relay, '100.064.2.3'), good.replace(relay, '100.128.2.3'),
    good.replace(session, 'A'.repeat(22)), good.replace(key, key + '='), good.replace(session, session.slice(0, -1) + 'R'),
  ]) {
    await page.goto(managedPage);
    await host.native(value);
    await expect(page.getByRole('status')).toContainText('Connection unavailable');
    await host.native(good);
    expect(await host.commands()).toEqual(['stop']);
  }
  expect(host.sockets).toHaveLength(0);
  expect(host.pageErrors).toEqual([]);
});

test('duplicate handoff shuts down the one in progress', async ({ page }) => {
  const host = await fixture(page);
  await page.goto(managedPage);
  await host.start('STAFF');
  await host.native(packet('ASSIGNED'));
  await expect.poll(host.commands).toEqual(['stop']);
  await host.native(packet('STAFF'));
  expect(host.sockets).toHaveLength(1);
  expect((await page.content()).includes(key)).toBe(false);
});

for (const failure of ['wrong identity', 'wrong TURN route', 'unsigned offer'] as const) {
  test(`before consent: ${failure} ends the managed connection`, async ({ page }) => {
    const host = await fixture(page);
    await page.goto(managedPage);
    await host.start('ASSIGNED');
    host.join(failure === 'wrong identity' ? 'STAFF' : 'ASSIGNED', failure === 'wrong TURN route' ? '100.65.2.3' : relay);
    if (failure === 'unsigned offer') {
      host.send({ type: 'ready' });
      await expect(page.getByRole('status')).toContainText('Waiting for the viewer');
      host.offer('no fingerprint');
    }
    await expect.poll(host.commands).toEqual(['stop']);
    await host.native('accepted 32 32');
    expect(await host.commands()).toEqual(['stop']);
    await expect(page.locator('#stop-session')).toBeDisabled();
  });
}

test('native termination, pagehide and signaling loss prevent late authorization', async ({ page }) => {
  const host = await fixture(page);
  for (const [notice, commands] of [
    ['stopped', []], ['declined', ['stop']], ['error fixture-error', ['stop']],
  ] as const) {
    await page.goto(managedPage);
    await host.native(notice);
    await host.native(packet('STAFF'));
    expect(await host.commands()).toEqual(commands);
    await expect(page.locator('#stop-session')).toBeDisabled();
  }
  expect(host.sockets).toHaveLength(0);
  await page.goto(managedPage);
  await page.evaluate(() => window.dispatchEvent(new PageTransitionEvent('pagehide')));
  await host.native(packet('ASSIGNED'));
  expect(await host.commands()).toEqual(['stop']);
  expect(host.sockets).toHaveLength(0);

  await page.goto(managedPage);
  await host.start('STAFF');
  host.join('STAFF');
  host.send({ type: 'ready' });
  await expect(page.getByRole('status')).toContainText('Waiting for the viewer');
  await host.sockets[0]?.close();
  await expect.poll(host.commands).toEqual(['stop']);
  await expect(page.getByRole('status')).toContainText('The connection closed before the stop could be confirmed.');
  await host.native('accepted 32 32');
  expect(await host.commands()).toEqual(['stop']);
  await expect(page.locator('#stop-session')).toBeDisabled();
});

test('a vanished WebView bridge does not leave an unhandled stop rejection', async ({ page }) => {
  const host = await fixture(page);
  await page.goto(managedPage);
  await host.start('STAFF');
  await page.evaluate(() => Reflect.get(window, 'fixtureNative').breakBridge());
  await page.locator('#stop-session').click();
  await expect.poll(host.commands).toEqual(['stop']);
  await host.sockets[0]?.close();
  await expect(page.getByRole('status')).toContainText('Session ended · unconfirmed');
  await host.native(packet('STAFF'));
  await expect(page.locator('#stop-session')).toBeDisabled();
  expect(await host.errors()).toEqual([]);
  expect(host.pageErrors).toEqual([]);
});

test('a native decline after the verified offer tears down the pending handoff', async ({ page }) => {
  const host = await fixture(page);
  await page.goto(managedPage);
  await host.start('ASSIGNED');
  host.join('ASSIGNED');
  host.send({ type: 'ready' });
  await expect(page.getByRole('status')).toContainText('Waiting for the viewer');
  host.offer();
  await expect.poll(host.commands).toEqual(['consent']);
  await host.native('declined');
  await expect.poll(() => host.messages.some(message => message.type === 'decline')).toBe(true);
  await expect.poll(host.commands).toEqual(['consent', 'stop']);
  await host.native('accepted 32 32');
  await expect(page.locator('#stop-session')).toBeDisabled();
  expect(await host.commands()).toEqual(['consent', 'stop']);
  expect(await host.errors()).toEqual([]);
});

type Host = Awaited<ReturnType<typeof fixture>>;
// The exact notice the Windows helper sends, so the page and the native contract cannot drift.
const localStop = /local_stop_intent\[\] = L"([a-z-]+)";/.exec(
  readFileSync(new URL('../../native/managed_stop.hpp', import.meta.url), 'utf8'))?.[1] ?? '';
// Signaling shutdown messages from the shared device, in order.
const shutdown = (host: Host) => host.messages.map(message => message.type)
  .filter(type => type === 'stop' || type === 'interrupt' || type === 'stopped');
const nativeStops = async (host: Host) => (await host.commands()).filter(command => command === 'stop');

async function share(page: Page, host: Host, role: Role = 'STAFF') {
  await page.goto(managedPage);
  await host.start(role);
  host.join(role);
  host.send({ type: 'ready' });
  await expect(page.getByRole('status')).toContainText('Waiting for the viewer');
  host.offer();
  await expect.poll(host.commands).toEqual(['consent']);
  await host.native('accepted 32 32');
  await expect.poll(() => host.messages.some(message => message.type === 'answer')).toBe(true);
  host.send({ type: 'lease', id: session, seq: 1, ttlMs: 7_000, offerFingerprint: offerPin, answerFingerprint: answerPin });
  await expect.poll(host.commands).toContain('frame');
  await expect(page.getByRole('status')).toContainText('Sharing is active');
  expect(shutdown(host)).toEqual([]);
}

for (const role of ['STAFF', 'ASSIGNED'] as const) test(`native ${role} panel Stop takes the requested stop path once`, async ({ page }) => {
  const host = await fixture(page);
  await share(page, host, role);
  await host.native(localStop);
  await expect.poll(() => shutdown(host)).toEqual(['stop']);
  await expect(page.getByRole('status')).toContainText('Waiting for confirmation that sharing has stopped.');
  await expect(page.locator('#stop-session')).toBeDisabled();
  expect(await nativeStops(host)).toEqual(['stop']);
  // Cleanup is still held. A duplicate intent is neither a second stop nor a receipt.
  await host.native(localStop);
  expect(await nativeStops(host)).toEqual(['stop']);
  expect(shutdown(host)).toEqual(['stop']);
  await host.native('stopped');
  await expect.poll(() => shutdown(host)).toEqual(['stop', 'stopped']);
  host.send({ type: 'ended', reason: 'host_stopped', confirmed: true });
  await expect(page.getByRole('status')).toContainText('The session service confirmed the stop.');
  await host.native(localStop);
  await host.native('stopped');
  expect(shutdown(host)).toEqual(['stop', 'stopped']);
  expect(await nativeStops(host)).toEqual(['stop']);
  expect(host.sockets).toHaveLength(1);
  expect(host.requests).toEqual([]);
  expect(await host.errors()).toEqual([]);
  expect(host.pageErrors).toEqual([]);
});

test('a native panel Stop during setup is requested before its receipt', async ({ page }) => {
  const host = await fixture(page);
  await page.goto(managedPage);
  await host.start('ASSIGNED');
  host.join('ASSIGNED');
  host.send({ type: 'ready' });
  await expect(page.getByRole('status')).toContainText('Waiting for the viewer');
  // With no capture or held input to clean up, the helper sends both notices together.
  await page.evaluate(notices => {
    for (const notice of notices) Reflect.get(window, 'fixtureNative').deliver(notice);
  }, [localStop, 'stopped']);
  await expect.poll(() => shutdown(host)).toEqual(['stop', 'stopped']);
  host.send({ type: 'ended', reason: 'host_stopped', confirmed: true });
  await expect(page.getByRole('status')).toContainText('The session service confirmed the stop.');
  expect(await host.commands()).toEqual(['stop']);
  expect(await host.errors()).toEqual([]);
  expect(host.pageErrors).toEqual([]);
});

test('a native panel Stop without a cleanup receipt never reports one', async ({ page }) => {
  const host = await fixture(page);
  await share(page, host);
  await host.native(localStop);
  await expect.poll(() => shutdown(host)).toEqual(['stop']);
  // NativeSurface waits for cleanup, then the session closes unconfirmed.
  await expect(page.getByRole('status')).toContainText('The connection closed before the stop could be confirmed.');
  expect(shutdown(host)).toEqual(['stop']);
  await host.native('stopped');
  expect(shutdown(host)).toEqual(['stop']);
  expect(await nativeStops(host)).toEqual(['stop']);
  expect(await host.errors()).toEqual([]);
  expect(host.pageErrors).toEqual([]);
});

test('a failed native receipt keeps the requested stop unconfirmed', async ({ page }) => {
  const host = await fixture(page);
  await share(page, host);
  await page.evaluate(() => Reflect.get(window, 'fixtureNative').breakBridge('stop'));
  await host.native(localStop);
  await expect.poll(() => shutdown(host)).toEqual(['stop']);
  expect(await nativeStops(host)).toEqual(['stop']);
  // The page could not ask the helper to confirm, so a later notice is not a receipt.
  await host.native('stopped');
  host.send({ type: 'ended', reason: 'host_stopped', confirmed: false });
  await expect(page.getByRole('status')).toContainText('Session ended · unconfirmed');
  expect(shutdown(host)).toEqual(['stop']);
  expect(await host.errors()).toEqual([]);
  expect(host.pageErrors).toEqual([]);
});

for (const first of ['remote', 'native'] as const) test(`a ${first} stop that arrives first keeps its classification`, async ({ page }) => {
  const host = await fixture(page);
  await share(page, host);
  const remote = () => host.send({ type: 'stop', reason: 'viewer_stopped' });
  if (first === 'remote') {
    remote();
    await expect.poll(() => nativeStops(host)).toEqual(['stop']);
    await host.native(localStop);
  } else {
    await host.native(localStop);
    remote();
  }
  await expect.poll(() => nativeStops(host)).toEqual(['stop']);
  await host.native('stopped');
  const expected = first === 'remote' ? ['stopped'] : ['stop', 'stopped'];
  await expect.poll(() => shutdown(host)).toEqual(expected);
  host.send({ type: 'ended', reason: first === 'remote' ? 'viewer_stopped' : 'host_stopped', confirmed: true });
  await expect(page.getByRole('status')).toContainText('The session service confirmed the stop.');
  expect(shutdown(host)).toEqual(expected);
  expect(await nativeStops(host)).toEqual(['stop']);
  expect(await host.errors()).toEqual([]);
  expect(host.pageErrors).toEqual([]);
});

for (const [name, notices] of [
  ['an unexplained native stop', ['stopped']],
  ['a native hide error', ['error indicator-hidden', 'stopped']],
  ['a native indicator error', ['error indicator', 'stopped']],
  ['a native expiry error', ['error session-lease-expired', 'stopped']],
  ['a native transport error', ['error transport', 'stopped']],
  ['a malformed intent', [`${localStop} `, 'stopped']],
  ['a renamed intent', [localStop.toUpperCase(), 'stopped']],
] as const) test(`${name} after a ticket stays an interruption`, async ({ page }) => {
  const host = await fixture(page);
  await share(page, host);
  for (const notice of notices) await host.native(notice);
  await expect.poll(() => shutdown(host)).toEqual(['interrupt', 'stopped']);
  await expect(page.locator('#stop-session')).toBeDisabled();
  await host.native(localStop);
  expect(shutdown(host)).toEqual(['interrupt', 'stopped']);
  expect(await host.errors()).toEqual([]);
  expect(host.pageErrors).toEqual([]);
});

test('the native Stop intent cannot stand in for a ticket', async ({ page }) => {
  const host = await fixture(page);
  await page.goto(managedPage);
  await host.native(localStop);
  await expect(page.getByRole('status')).toContainText('Connection unavailable');
  await host.native(packet('STAFF'));
  expect(await host.commands()).toEqual(['stop']);
  expect(host.sockets).toHaveLength(0);
  expect(host.pageErrors).toEqual([]);
});
