import { expect, test, type Page, type WebSocketRoute } from '@playwright/test';
import { fileURLToPath } from 'node:url';

const origin = 'https://private-viewer-fixture.invalid';
const relay = '100.64.41.2';
const session = Buffer.alloc(16, 1).toString('base64url');
const viewerKey = Buffer.alloc(32, 2).toString('base64url');
const offerPin = Array(32).fill('A1').join(':');
const answerPin = Array(32).fill('B2').join(':');
const localSDP = 'a=fingerprint:sha-256 ' + offerPin + '\r\na=candidate:fixture\r\n';
const remoteSDP = 'a=fingerprint:sha-256 ' + answerPin + '\r\n';
const device = 'Workstation <img src="/injected" alt="Injected"> ' + 'M'.repeat(260);
const labText = /test document|test session|test picture|test technician|example client|front desk|assigned computer|\bEmployee\b/i;
const profiles = {
  staff: { path: '/frontera.php', title: 'Remote support', wire: { technician: 'Test technician', business: 'Example client', device: 'Front desk' } },
  assigned: { path: '/portal/frontera.php', title: 'Work from home', wire: { technician: 'Employee', business: 'Work from home', device: 'Assigned computer' } },
};
type Profile = keyof typeof profiles;

test.use({
  serviceWorkers: 'block', trace: 'off', video: 'off', screenshot: 'off',
  launchOptions: { args: ['--no-proxy-server', '--disable-background-networking', '--host-resolver-rules=MAP * ~NOTFOUND'] },
});

function iceServers(address: string) {
  return [{
    urls: ['turn:' + address + ':3478?transport=udp'],
    username: Buffer.alloc(18, 3).toString('base64url'),
    credential: Buffer.alloc(32, 4).toString('base64url'),
  }];
}

async function fixture(page: Page, profile: Profile, remoteCandidate = 'relay', portalOrigin = origin) {
  const socketURL = 'wss://' + new URL(portalOrigin).host + '/frontera/ws';
  const unexpected: string[] = [];
  const context = page.context();
  await context.route(/.*/, async route => {
    const url = new URL(route.request().url());
    if (url.origin === portalOrigin && route.request().method() === 'GET') {
      if (Object.values(profiles).some(value => value.path === url.pathname)) {
        await route.fulfill({ contentType: 'text/html; charset=utf-8',
          body: '<!doctype html><meta charset=utf-8><link rel=icon href="data:,"><a href="/computer">Back to computer</a>' });
        return;
      }
      if (url.pathname === '/frontera/managed-relay.js' || url.pathname === '/frontera/managed.css') {
        const asset = url.pathname.split('/').at(-1);
        await route.fulfill({ path: fileURLToPath(new URL('../dist/' + asset, import.meta.url)),
          contentType: asset === 'managed.css' ? 'text/css; charset=utf-8' : 'text/javascript; charset=utf-8' });
        return;
      }
    }
    unexpected.push('HTTP request');
    await route.abort();
  });

  const messages: string[] = [];
  let link: WebSocketRoute | undefined;
  await context.routeWebSocket(/.*/, socket => {
    if (socket.url() !== socketURL || link) {
      unexpected.push('WebSocket request');
      void socket.close();
      return;
    }
    // The browser connects only to Playwright's intercepted socket.
    link = socket;
    socket.onMessage(data => {
      const message = JSON.parse(String(data));
      if (message.type === 'join' && (message.role !== 'viewer' || message.id !== session || message.key !== viewerKey) ||
          message.type === 'offer' && message.sdp !== localSDP) {
        messages.push('invalid frame');
      } else messages.push(message.type);
    });
  });

  // Exercise the real viewer's verification and presentation using a canvas track and inert RTC.
  await page.addInitScript(({ localSDP, remoteCandidate }) => {
    let peer: LocalPeer | undefined;
    class LocalChannel extends EventTarget {
      readonly label = 'frontera-input';
      readonly ordered = true;
      readonly maxPacketLifeTime = null;
      readonly maxRetransmits = null;
      readonly readyState = 'open';
      readonly bufferedAmount = 0;
      send() {}
      close() {}
    }
    class LocalPeer extends EventTarget {
      readonly iceGatheringState = 'complete';
      connectionState = 'new';
      localDescription?: RTCSessionDescriptionInit;
      private ticker?: number;
      private track?: MediaStreamTrack;

      constructor(readonly config: RTCConfiguration) {
        super();
        peer = this;
      }
      addTransceiver() {}
      createDataChannel() { return new LocalChannel(); }
      async createOffer() { return { type: 'offer', sdp: localSDP }; }
      async setLocalDescription(description: RTCSessionDescriptionInit) { this.localDescription = description; }
      async setRemoteDescription() {
        this.connectionState = 'connected';
        this.dispatchEvent(new Event('connectionstatechange'));
      }
      async getStats() {
        return new Map([
          ['pair', { id: 'pair', type: 'candidate-pair', nominated: true, state: 'succeeded', localCandidateId: 'local', remoteCandidateId: 'remote' }],
          ['local', { id: 'local', candidateType: 'relay' }],
          ['remote', { id: 'remote', candidateType: remoteCandidate }],
        ]);
      }
      showPicture() {
        const canvas = document.createElement('canvas');
        const context = canvas.getContext('2d')!;
        const track = canvas.captureStream(15).getVideoTracks()[0];
        this.track = track;
        this.dispatchEvent(Object.assign(new Event('track'), { track }));
        this.ticker = window.setInterval(() => context.fillRect(0, 0, canvas.width, canvas.height), 75);
      }
      close() {
        this.connectionState = 'closed';
        clearInterval(this.ticker);
        this.track?.stop();
      }
    }
    Reflect.set(window, 'RTCPeerConnection', LocalPeer);
    Reflect.set(window, 'fixtureRtc', { showPicture: () => peer?.showPicture(), policy: () => peer?.config.iceTransportPolicy });
  }, { localSDP, remoteCandidate });

  const overlay = page.locator('#frontera-managed');
  const back = page.getByRole('link', { name: 'Back to computer' });
  const status = overlay.locator('#status-label');
  const detail = overlay.locator('#status-detail');
  const placeholder = overlay.locator('#video-placeholder');
  function send(message: Record<string, unknown>) {
    if (!link) throw new Error('The intercepted viewer socket did not open.');
    link.send(JSON.stringify(message));
  }
  return {
    overlay, back, status, detail, placeholder, messages, send,
    async start({ path = profiles[profile].path, binding = portalOrigin, trustedIPv4 = relay } = {}) {
      await page.goto(portalOrigin + path);
      await back.focus();
      return await page.evaluate(async ({ profile, binding, trustedIPv4, session, viewerKey, device }) => {
        const viewer = await import('/frontera/managed-relay.js');
        Reflect.set(window, 'fixtureStops', 0);
        try {
          const start = profile === 'staff' ? viewer.bindManagedRelayViewer(binding, trustedIPv4) :
            viewer.bindManagedEmployeeViewer(binding, trustedIPv4);
          start({ session, viewer_key: viewerKey }, device, () => Reflect.set(window, 'fixtureStops', Number(Reflect.get(window, 'fixtureStops')) + 1));
          return 'started';
        } catch (error) {
          return (error as Error).message;
        }
      }, { profile, binding, trustedIPv4, session, viewerKey, device });
    },
    join(fields = {}) {
      send({ type: 'joined', id: session, role: 'viewer', ...profiles[profile].wire, relay: true, iceServers: iceServers(relay), ...fields });
    },
    async connect() {
      send({ type: 'ready' });
      await expect.poll(() => messages).toEqual(['join', 'offer']);
      send({ type: 'answer', sdp: remoteSDP });
      send({ type: 'lease', id: session, seq: 1, ttlMs: 30_000, offerFingerprint: offerPin, answerFingerprint: answerPin });
    },
    policy() { return page.evaluate(() => Reflect.get(window, 'fixtureRtc').policy()); },
    showPicture() { return page.evaluate(() => Reflect.get(window, 'fixtureRtc').showPicture()); },
    stops() { return page.evaluate(() => Reflect.get(window, 'fixtureStops')); },
    noUnexpectedNetwork() { expect(unexpected).toEqual([]); },
  };
}

for (const profile of ['staff', 'assigned'] as const) {
  const { title } = profiles[profile];
  test(title + ' shows the selected computer and keeps viewer controls accessible at narrow width', async ({ page }) => {
    await page.setViewportSize({ width: 320, height: 580 });
    const f = await fixture(page, profile);
    expect(await f.start()).toBe('started');
    await page.evaluate(() => { document.documentElement.style.fontSize = '200%'; });
    const dialog = page.getByRole('dialog', { name: title, exact: true });
    const heading = dialog.getByRole('heading', { name: title, exact: true });
    const stop = dialog.getByRole('button', { name: 'Stop session' });
    await expect(dialog).toHaveAccessibleDescription(device);
    await expect(dialog.locator('#managed-device')).toHaveText(device);
    await expect(dialog.locator('img, #managed-identity')).toHaveCount(0);
    await expect(dialog).not.toContainText(labText);
    await expect(heading).toBeFocused();
    await expect(f.back).toBeHidden();
    await expect(f.status).toHaveText('Connecting');
    await expect(f.detail).toHaveText('Starting the viewer.');
    await expect(f.placeholder).toHaveText('Waiting for the computer’s screen.');
    await expect(dialog.getByRole('region', { name: 'Remote screen' })).toBeVisible();
    await expect(dialog.getByRole('button', { name: 'Full screen' })).toBeHidden();
    await page.keyboard.press('Shift+Tab');
    await expect(stop).toBeFocused();

    await expect.poll(() => f.messages).toEqual(['join']);
    f.join();
    await expect(f.detail).toHaveText('Waiting for the selected computer.');
    await f.connect();
    await expect(f.status).toHaveText('Peer connected');
    await expect(f.placeholder).toBeVisible();
    expect(await f.policy()).toBe('relay');
    await f.showPicture();
    await expect(f.status).toHaveText('Connected');
    await expect(f.placeholder).toBeHidden();
    const screen = dialog.locator('#remote-video');
    await expect(screen).toHaveAccessibleName('Shared computer screen');
    await expect(screen).toBeInViewport();
    await expect(dialog).not.toContainText(labText);
    expect(await dialog.evaluate(node => node.scrollWidth <= node.clientWidth)).toBe(true);

    await dialog.getByRole('button', { name: 'Zoom in' }).click();
    await expect(dialog.locator('#zoom-level')).toHaveText('125%');
    await dialog.getByRole('button', { name: 'Fit', exact: true }).click();
    await expect(dialog.locator('#zoom-level')).toHaveText('100%');
    const fullscreen = dialog.getByRole('button', { name: 'Full screen', exact: true });
    const exitFullscreen = dialog.getByRole('button', { name: 'Exit full screen', exact: true });
    await fullscreen.click();
    await expect(exitFullscreen).toBeInViewport();
    await expect(stop).toBeInViewport();
    await exitFullscreen.click();
    await expect(fullscreen).toBeEnabled();

    await fullscreen.click();
    await expect(exitFullscreen).toBeInViewport();
    await page.keyboard.press('Tab');
    await expect(stop).toBeFocused();
    await page.keyboard.press('Enter');
    await expect.poll(() => f.messages).toEqual(['join', 'offer', 'stop']);
    await expect(f.status).toHaveText('Stopping session');
    await expect(f.detail).toHaveText('You stopped the session. Waiting for the computer to confirm the session ended.');
    f.send({ type: 'ended', reason: 'viewer_stopped', confirmed: true });
    await expect(f.status).toHaveText('Session ended · confirmed');
    await expect(f.detail).toHaveText('You stopped the session. The computer confirmed the session ended.');
    await expect(f.back).toBeFocused();
    expect(await f.stops()).toBe(1);
    expect(await page.evaluate(() => document.fullscreenElement)).toBeNull();
    f.noUnexpectedNetwork();
  });

  test(title + ' rejects an invalid relay or portal binding before connecting', async ({ page }) => {
    const f = await fixture(page, profile);
    const other = profile === 'staff' ? 'assigned' : 'staff';
    expect(await f.start({ trustedIPv4: '100.064.41.2' })).toBe('Invalid managed relay viewer binding.');
    expect(await f.start({ binding: origin + '/ws?join=fixture' })).toBe('Invalid managed relay viewer binding.');
    expect(await f.start({ path: profiles[other].path })).toBe('The managed viewer requires its configured portal page.');
    expect(await f.start({ binding: 'https://wrong-viewer-fixture.invalid' })).toBe('The managed viewer requires its configured portal page.');
    await expect(f.overlay).toHaveCount(0);
    expect(f.messages).toEqual([]);
    f.noUnexpectedNetwork();
  });

  test(title + ' uses the same-origin socket on a non-default HTTPS port', async ({ page }) => {
    const f = await fixture(page, profile, 'relay', origin + ':8443');
    expect(await f.start()).toBe('started');
    await expect.poll(() => f.messages).toEqual(['join']);
    f.noUnexpectedNetwork();
  });

  test(title + ' keeps the correct authorization detail when the computer gives no Stop receipt', async ({ page }) => {
    const f = await fixture(page, profile);
    expect(await f.start()).toBe('started');
    await expect.poll(() => f.messages).toEqual(['join']);
    f.join();
    const reason = 'authorization_ended';
    const audience = profile === 'staff' ? 'Access to this session ended in Milepost.' : 'Access to this work-from-home session ended.';
    f.send({ type: 'stop', reason });
    await expect(f.detail).toHaveText(audience + ' Waiting for the computer to confirm the session ended.');
    f.send({ type: 'ended', reason, confirmed: false });
    await expect(f.status).toHaveText('Session ended · unconfirmed');
    await expect(f.detail).toHaveText(audience + ' The computer did not confirm the session ended.');
    expect(await f.stops()).toBe(1);
    f.noUnexpectedNetwork();
  });

  const other = profile === 'staff' ? 'assigned' : 'staff';
  for (const [name, fields] of Object.entries({
    'opposite audience': profiles[other].wire,
    'wrong signaling role': { role: 'host' },
    'wrong TURN address': { iceServers: iceServers('100.64.41.3') },
  })) {
    test(title + ' rejects ' + name + ' on the intercepted wire', async ({ page }) => {
      const f = await fixture(page, profile);
      expect(await f.start()).toBe('started');
      await expect.poll(() => f.messages).toEqual(['join']);
      f.join(fields);
      f.send({ type: 'ready' });
      await expect.poll(() => f.messages).toEqual(['join', 'interrupt']);
      f.send({ type: 'ended', confirmed: false });
      await expect(f.status).toHaveText('Session ended · unconfirmed');
      await expect(f.detail).toContainText('Session verification failed and access was stopped.');
      await expect(f.overlay).not.toContainText(labText);
      expect(await f.policy()).toBeUndefined();
      expect(await f.stops()).toBe(1);
      f.noUnexpectedNetwork();
    });
  }
}

test('private support reports a rejected ICE route without the lab copy', async ({ page }) => {
  const f = await fixture(page, 'staff', 'host');
  expect(await f.start()).toBe('started');
  await expect.poll(() => f.messages).toEqual(['join']);
  f.join();
  await f.connect();
  await expect.poll(() => f.messages).toEqual(['join', 'offer', 'interrupt']);
  f.send({ type: 'ended', confirmed: false });
  await expect(f.status).toHaveText('Session ended · unconfirmed');
  await expect(f.detail).toHaveText('The connection did not use the configured relay. The computer did not confirm the session ended.');
  f.noUnexpectedNetwork();
});
