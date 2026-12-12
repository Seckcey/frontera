import { expect, test, type BrowserContext, type Locator, type Page, type Request, type WebSocketRoute } from '@playwright/test';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import type { RemoteInput } from '../src/input';
import { fingerprint, nativeInvitation } from '../src/protocol';

const operatorOrigin = 'http://127.0.0.1:47164';
const viewerOrigin = 'https://mock-machine.mock-tailnet.ts.net:8443';
const web = fileURLToPath(new URL('../dist/', import.meta.url));
const operatorCapability = { relay: true, pairing: 'operator', viewerOrigin };
const viewerCapability = { relay: true, pairing: 'viewer' };
const first = { id: 'test-session-01', hostKey: 'test-host-secret-01', relay: true, pairCode: '0123456789', viewerOrigin };
const second = { ...first, id: 'test-session-02', hostKey: 'test-host-secret-02', pairCode: '0098765432' };
const viewerKey = 'test-viewer-secret-01';

type TestReply = { status: number; json?: unknown; headers?: Record<string, string> };

async function mount(context: BrowserContext, api: (request: Request, url: URL) => TestReply | Promise<TestReply>): Promise<void> {
  const types: Record<string, string> = { '/index.html': 'text/html', '/main.js': 'text/javascript', '/style.css': 'text/css' };
  await context.route('**/*', async route => {
    const request = route.request();
    const url = new URL(request.url());
    if (url.origin !== operatorOrigin && url.origin !== viewerOrigin) { await route.abort(); return; }
    if (url.pathname.startsWith('/api/')) { await route.fulfill(await api(request, url)); return; }
    const name = url.pathname === '/' ? '/index.html' : url.pathname;
    if (types[name]) await route.fulfill({ path: join(web, name.slice(1)), contentType: types[name] });
    else await route.abort();
  });
}

async function enter(page: Page, code: string): Promise<void> {
  await page.getByLabel('One-time code').fill(code);
  await page.getByRole('button', { name: 'Join session' }).click();
}

test('the viewer waits for capabilities and provides an access retry without operator controls', async ({ page, context }) => {
  let release!: () => void;
  const wait = new Promise<void>(resolve => { release = resolve; });
  let attempts = 0;
  await mount(context, async (_request, url) => {
    if (url.pathname !== '/api/capabilities') return { status: 404 };
    attempts++;
    if (attempts === 1) { await wait; return { status: 403 }; }
    return { status: 200, json: viewerCapability };
  });
  await page.goto(viewerOrigin);
  await expect(page.getByRole('heading', { name: 'Connecting to Frontera' })).toBeVisible();
  await expect(page.locator('#create-form, #create-private-form')).toHaveCount(0);
  release();
  await expect(page.getByRole('heading', { name: 'Session access unavailable' })).toBeVisible();
  await expect(page.getByRole('status')).toContainText('Tailscale');
  await expect(page.locator('#create-form, #create-private-form')).toHaveCount(0);
  await page.getByRole('button', { name: 'Retry' }).click();
  await expect(page.getByRole('heading', { name: 'Join a private session' })).toBeVisible();
  await expect(page.getByLabel('One-time code')).toHaveAttribute('inputmode', 'numeric');
  await expect(page.getByRole('button', { name: /Create.*session/ })).toHaveCount(0);
});

test('the default operator starts the host in place and clears an unused invitation on expiry or pagehide', async ({ page, context }, info) => {
  const creates: unknown[] = [];
  const hostJoins: unknown[] = [];
  await mount(context, (request, url) => {
    if (url.pathname === '/api/capabilities') return { status: 200, json: operatorCapability };
    if (url.pathname !== '/api/sessions' || request.method() !== 'POST') return { status: 404 };
    creates.push(request.postDataJSON());
    return { status: 201, json: creates.length === 1 ? first : second };
  });
  await context.routeWebSocket('**/ws', socket => {
    socket.onMessage(payload => {
      const message = JSON.parse(String(payload));
      if (message.type === 'join') {
        hostJoins.push(message);
        socket.send(JSON.stringify({ type: 'joined', id: message.id, role: 'host', technician: 'Alex Morgan', business: '8 West Lab',
          device: 'DEMO-PC', relay: true, iceServers: [{ urls: ['turn:100.65.0.2:3478?transport=udp'], username: 'fixture-turn-user', credential: 'fixture-turn-secret' }] }));
      } else if (message.type === 'interrupt') socket.send(JSON.stringify({ type: 'stop', reason: 'expired' }));
      else if (message.type === 'stopped') socket.send(JSON.stringify({ type: 'ended', reason: 'expired', confirmed: true }));
    });
  });
  await page.clock.install({ time: new Date('2026-12-11T22:00:00Z') });
  await page.setViewportSize({ width: 1366, height: 768 });
  await page.goto(operatorOrigin);
  await page.getByRole('button', { name: 'Create private session' }).click();
  await expect(page.getByRole('heading', { name: 'Share the test document' })).toBeVisible();
  await expect(page.locator('#status-label')).toHaveText('Desktop connected');
  const code = page.getByLabel('One-time code');
  await expect(code).toHaveValue('01234 56789');
  await expect(code).toBeInViewport({ ratio: 1 });
  await expect(page.getByLabel('Private laptop address')).toHaveValue(viewerOrigin);
  await expect(page.getByRole('timer')).toHaveText(/^(2:00|1:59)$/);
  expect(creates).toEqual([{ relay: true }]);
  expect(hostJoins).toEqual([{ type: 'join', id: first.id, role: 'host', key: first.hostKey }]);
  expect(context.pages()).toHaveLength(1);
  expect(page.url()).toBe(`${operatorOrigin}/`);
  await expect(page.getByRole('link', { name: 'Open test host' })).toHaveCount(0);
  await expect(page.getByRole('button', { name: 'Copy Windows host link' })).toHaveCount(0);
  await expect(page.getByRole('link', { name: 'Open technician view' })).toHaveCount(0);
  await expect(page.getByRole('radio')).toHaveCount(0);
  const desktop = info.outputPath('paired-operator-fixture.png');
  await page.screenshot({ path: desktop, fullPage: true });
  console.log(`Paired operator fixture screenshot: ${desktop}`);
  await page.setViewportSize({ width: 390, height: 820 });
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true);
  await page.setViewportSize({ width: 1366, height: 768 });

  await page.clock.fastForward(65_000);
  await expect(page.getByRole('timer')).toHaveText(/^0:5[4-6]$/);
  await page.clock.setSystemTime(new Date('2026-12-11T22:02:01Z'));
  await page.evaluate(() => document.dispatchEvent(new Event('visibilitychange')));
  await expect(page.locator('#status-detail')).toContainText('invitation expired before the laptop joined');
  await expect(page.locator('#pair-code')).toHaveValue('');
  await expect(page.locator('#laptop-address')).toHaveValue('');

  await page.getByRole('link', { name: 'Start another session' }).click();
  await page.getByRole('button', { name: 'Create private session' }).click();
  await expect(code).toHaveValue('00987 65432');
  await expect(page.locator('#status-label')).toHaveText('Desktop connected');
  expect(hostJoins).toHaveLength(2);
  await page.evaluate(() => window.dispatchEvent(new PageTransitionEvent('pagehide', { persisted: true })));
  await expect(page.locator('#pair-code')).toHaveValue('');
  await expect(page.locator('#laptop-address')).toHaveValue('');
  await expect(page.getByRole('link', { name: 'Start another session' })).toBeVisible();
});

test('Windows sharing gets its own code and copy link without opening a browser host', async ({ page, context }) => {
  let creations = 0;
  const joins: unknown[] = [];
  await mount(context, (_request, url) => {
    if (url.pathname === '/api/capabilities') return { status: 200, json: operatorCapability };
    if (url.pathname === '/api/sessions') return { status: 201, json: ++creations === 1 ? first : second };
    return { status: 404 };
  });
  await context.addInitScript(() => {
    Object.defineProperty(navigator, 'clipboard', { value: { writeText: async (value: string) => { Reflect.set(window, 'testCopiedLink', value); } } });
  });
  await context.routeWebSocket('**/ws', socket => { socket.onMessage(payload => joins.push(JSON.parse(String(payload)))); });
  await page.goto(operatorOrigin);
  await page.getByRole('button', { name: 'Set up Windows sharing' }).click();
  await expect(page.getByRole('heading', { name: 'Windows sharing setup' })).toBeVisible();
  await expect(page.getByLabel('One-time code')).toHaveValue('01234 56789');
  await expect(page.getByRole('link', { name: 'Open test host' })).toHaveCount(0);
  await page.getByRole('button', { name: 'Copy Windows host link' }).click();
  await expect(page.locator('#copy-status')).toHaveText('Windows host link copied.');
  const copied = await page.evaluate(() => Reflect.get(window, 'testCopiedLink') as string);
  expect(nativeInvitation(copied)).toEqual({ id: first.id, key: first.hostKey, role: 'host', origin: operatorOrigin });
  expect(context.pages()).toHaveLength(1);
  expect(page.url()).toBe(`${operatorOrigin}/`);
  expect(joins).toHaveLength(0);
  await page.getByRole('button', { name: 'Back to session setup' }).click();
  await expect(page.locator('#pair-code')).toHaveValue('');
  await page.getByRole('button', { name: 'Create private session' }).click();
  await expect(page.getByLabel('One-time code')).toHaveValue('00987 65432');
  await expect.poll(() => joins).toEqual([{ type: 'join', id: second.id, role: 'host', key: second.hostKey }]);
});

test('the paired operator exposes no invitation when the configured and returned origins differ', async ({ page, context }) => {
  await mount(context, (_request, url) => url.pathname === '/api/capabilities' ? { status: 200, json: operatorCapability }
    : { status: 201, json: { ...first, viewerOrigin: 'https://different.mock-tailnet.ts.net:8443' } });
  await page.goto(operatorOrigin);
  await page.getByRole('button', { name: 'Create private session' }).click();
  await expect(page.getByRole('status')).toContainText('Could not create a private session');
  await expect(page.getByRole('link', { name: 'Open test host' })).toHaveCount(0);
  await expect(page.locator('#pair-code')).toHaveValue('');
});

test('the laptop claims only a normalized code, keeps approval separate, and handles replay, expiry and rate limiting', async ({ page, context }, info) => {
  let claimed = false;
  let expired = false;
  let limited = false;
  const claims: unknown[] = [];
  const joins: unknown[] = [];
  let technicianSocket: WebSocketRoute | undefined;
  await mount(context, (request, url) => {
    if (url.pathname === '/api/capabilities') return { status: 200, json: url.origin === viewerOrigin ? viewerCapability : operatorCapability };
    if (url.pathname === '/api/sessions') return { status: 201, json: first };
    if (url.pathname !== '/api/claim' || url.origin !== viewerOrigin || request.method() !== 'POST') return { status: 404 };
    claims.push(request.postDataJSON());
    if (limited) return { status: 429, headers: { 'Retry-After': '7' } };
    if (claimed || expired) return { status: 404 };
    claimed = true;
    return { status: 200, json: { id: first.id, viewerKey } };
  });
  await context.routeWebSocket('**/ws', socket => {
    socket.onMessage(payload => {
      const join = JSON.parse(String(payload));
      joins.push(join);
      if (join.type !== 'join' || join.role !== 'viewer' || join.key !== viewerKey) return;
      technicianSocket = socket;
      socket.send(JSON.stringify({ type: 'joined', id: first.id, role: 'viewer', technician: 'Alex Morgan', business: '8 West Lab',
        device: 'DEMO-PC', relay: true, iceServers: [{ urls: ['turn:100.65.0.2:3478?transport=udp'], username: 'fixture-turn-user', credential: 'fixture-turn-secret' }] }));
    });
  });
  await page.setViewportSize({ width: 1366, height: 768 });
  await page.goto(viewerOrigin);
  await expect(page.getByRole('heading', { name: 'Join a private session' })).toBeVisible();
  const laptop = info.outputPath('paired-laptop-fixture.png');
  await page.screenshot({ path: laptop, fullPage: true });
  console.log(`Paired laptop fixture screenshot: ${laptop}`);
  await enter(page, '01234-56789');
  await expect(page.getByRole('status')).toHaveText('Enter a code with exactly 10 digits.');
  await expect(page.getByLabel('One-time code')).toHaveValue('');
  expect(claims).toEqual([]);
  await enter(page, ' 01234   56789 ');
  await expect(page.getByRole('heading', { name: 'Technician view' })).toBeVisible();
  await expect(page.locator('#video-placeholder')).toContainText('Waiting for the desktop to connect');
  await expect(page.getByRole('button', { name: 'Request access' })).toBeDisabled();
  await expect.poll(() => technicianSocket !== undefined).toBe(true);
  technicianSocket?.send(JSON.stringify({ type: 'ready' }));
  await expect(page.getByRole('button', { name: 'Request access' })).toBeEnabled();
  await expect(page.locator('#video-placeholder')).toContainText('Select Request access');
  await expect(page.getByRole('button', { name: 'Stop session' })).toBeInViewport();
  await expect(page.getByRole('button', { name: 'Expand view' })).toBeHidden();
  await expect(page.locator('.video-stage')).toBeInViewport({ ratio: 1 });
  await expect(page.locator('#remote-video')).toBeHidden();
  await expect(page.getByText('Test names only.')).toBeVisible();
  expect(claims).toEqual([{ code: first.pairCode }]);
  expect(joins).toEqual([{ type: 'join', id: first.id, role: 'viewer', key: viewerKey }]);
  expect(page.url()).toBe(`${viewerOrigin}/`);

  const other = await context.newPage();
  await other.goto(viewerOrigin);
  await enter(other, first.pairCode);
  await expect(other.getByRole('status')).toHaveText('This code is unavailable. Ask for a fresh code and try again.');
  await expect(other.getByLabel('One-time code')).toHaveValue('');
  claimed = false;
  expired = true;
  await enter(other, second.pairCode);
  await expect(other.getByRole('status')).toHaveText('This code is unavailable. Ask for a fresh code and try again.');
  limited = true;
  await enter(other, second.pairCode);
  await expect(other.getByRole('status')).toHaveText('Too many attempts. Try again in 7 seconds.');
  await expect(other.getByLabel('One-time code')).toHaveValue('');
  expect(joins).toHaveLength(1);
  expect(other.url()).toBe(`${viewerOrigin}/`);
});

const pictureControls = '#fullscreen-view:visible, #zoom-in:visible, #zoom-out:visible, #fit-view:visible';

function sentInputs(viewer: Page): Promise<RemoteInput[]> {
  return viewer.evaluate(() => Reflect.get(window, 'testSentInputs') as RemoteInput[]);
}

async function requestFreshTestFrames(host: Page, viewer: Page): Promise<void> {
  const canvas = host.locator('#test-document');
  await expect.poll(() => canvas.evaluate((element: HTMLCanvasElement) => {
    const track = Reflect.get(element, 'testCanvasCaptureTrack') as CanvasCaptureMediaStreamTrack | undefined;
    return track?.readyState === 'live' && track.enabled;
  })).toBe(true);

  const video = viewer.locator('#remote-video');
  await video.evaluate((element: HTMLVideoElement) => {
    delete element.dataset.testFreshFrame;
    element.requestVideoFrameCallback(() => { element.dataset.testFreshFrame = 'received'; });
  });
  // A manually captured canvas needs a changed picture and an explicit frame request.
  await host.bringToFront();
  await canvas.evaluate(async (element: HTMLCanvasElement) => {
    const track = Reflect.get(element, 'testCanvasCaptureTrack') as CanvasCaptureMediaStreamTrack | undefined;
    const drawing = element.getContext('2d');
    if (!drawing || !track || track.readyState !== 'live' || !track.enabled) throw new Error('The test canvas is not sharing.');
    const left = element.width - 40;
    const original = drawing.getImageData(left, 8, 32, 32);
    for (const color of ['#101010', '#ff00cc', '#101058', '#ffff00', '#002400', '#00ffff']) {
      await new Promise<void>(resolve => requestAnimationFrame(() => {
        track.requestFrame();
        drawing.fillStyle = color;
        drawing.fillRect(left, 8, 32, 32);
        resolve();
      }));
    }
    track.requestFrame();
    drawing.putImageData(original, left, 8);
  });
  await viewer.bringToFront();
  await expect(video).toHaveAttribute('data-test-fresh-frame', 'received');
}

async function openVerifiedPairedPicture(host: Page, context: BrowserContext, widescreen = false): Promise<Page> {
  await mount(context, (_request, url) => {
    if (url.pathname === '/api/capabilities') return { status: 200, json: url.origin === viewerOrigin ? viewerCapability : operatorCapability };
    if (url.pathname === '/api/sessions') return { status: 201, json: first };
    if (url.pathname === '/api/claim') return { status: 200, json: { id: first.id, viewerKey } };
    return { status: 404 };
  });
  await context.addInitScript(wide => {
    const send = RTCDataChannel.prototype.send;
    const capture = HTMLCanvasElement.prototype.captureStream;
    let captures = 0;
    Reflect.set(window, 'testCaptureCount', () => captures);
    HTMLCanvasElement.prototype.captureStream = function(frameRate) {
      captures++;
      if (wide) this.height = 540;
      const stream = capture.call(this, frameRate);
      Reflect.set(this, 'testCanvasCaptureTrack', stream.getVideoTracks()[0]);
      return stream;
    };
    const applyLocal = RTCPeerConnection.prototype.setLocalDescription;
    RTCPeerConnection.prototype.setLocalDescription = async function(description?: RTCLocalSessionDescriptionInit) {
      if (description?.type === 'offer') await new Promise<void>(resolve => { Reflect.set(window, 'releaseTestOffer', resolve); });
      await applyLocal.call(this, description);
    };
    const inputs: RemoteInput[] = [];
    Reflect.set(window, 'testSentInputs', inputs);
    RTCDataChannel.prototype.send = function(data: string) {
      if (this.label === 'frontera-input' && typeof data === 'string') inputs.push(JSON.parse(data));
      send.call(this, data);
    };
  }, widescreen);
  // Loop SDP through fixture signaling. Chromium still sends real media from the simulated canvas.
  const peers = new Map<string, WebSocketRoute>();
  const broadcast = (message: object) => { for (const peer of peers.values()) peer.send(JSON.stringify(message)); };
  let offerFingerprint: string | undefined;
  let reason: string | undefined;
  let sendLease: (() => void) | undefined;
  await context.routeWebSocket('**/ws', socket => {
    let role: string;
    socket.onMessage(payload => {
      const message = JSON.parse(String(payload));
      if (message.type === 'join' && message.id === first.id &&
          (message.role === 'host' && message.key === first.hostKey || message.role === 'viewer' && message.key === viewerKey)) {
        role = message.role;
        peers.set(role, socket);
        socket.send(JSON.stringify({ type: 'joined', id: first.id, role, technician: 'Alex Morgan', business: '8 West Lab', device: 'DEMO-PC', relay: false, iceServers: [] }));
        if (peers.size === 2) broadcast({ type: 'ready' });
      } else if (message.type === 'offer' && role === 'viewer') {
        offerFingerprint = fingerprint(message.sdp);
        peers.get('host')?.send(payload);
      } else if (message.type === 'answer' && role === 'host') {
        peers.get('viewer')?.send(payload);
        sendLease = () => broadcast({ type: 'lease', id: first.id, seq: 1, ttlMs: 60_000, offerFingerprint, answerFingerprint: fingerprint(message.sdp) });
      } else if (message.type === 'stop' && role === 'viewer' && !reason) {
        reason = 'viewer_stopped';
        broadcast({ type: 'stop', reason });
      } else if (message.type === 'stopped' && role === 'host' && reason) broadcast({ type: 'ended', reason, confirmed: true });
    });
  });

  await host.setViewportSize({ width: 1366, height: 768 });
  await host.goto(operatorOrigin);
  await host.getByRole('button', { name: 'Create private session' }).click();
  await expect(host.getByRole('heading', { name: 'Share the test document' })).toBeVisible();
  await expect(host.locator('#pair-code')).toHaveValue('01234 56789');
  expect(host.url()).toBe(`${operatorOrigin}/`);
  expect(context.pages()).toHaveLength(1);

  const viewer = await context.newPage();
  await viewer.setViewportSize({ width: 1366, height: 768 });
  await viewer.goto(viewerOrigin);
  await enter(viewer, first.pairCode);
  const expand = viewer.getByRole('button', { name: 'Expand view' });
  const accept = host.getByRole('button', { name: 'Accept access' });
  const captures = () => host.evaluate(() => (Reflect.get(window, 'testCaptureCount') as () => number)());
  await expect(host.locator('#pair-code')).toHaveValue('');
  await expect(host.locator('#laptop-address')).toHaveValue('');
  await expect(accept).toBeHidden();
  expect(await captures()).toBe(0);
  await expect(expand).toBeHidden();
  await expect(viewer.locator(pictureControls)).toHaveCount(0);
  await host.evaluate(() => window.scrollTo(0, document.body.scrollHeight));
  await viewer.getByRole('button', { name: 'Request access' }).click();
  await expect(viewer.locator('#video-placeholder')).toHaveText('Preparing the access request…');
  await expect(accept).toBeHidden();
  await expect.poll(() => viewer.evaluate(() => typeof Reflect.get(window, 'releaseTestOffer') === 'function')).toBe(true);
  await viewer.evaluate(() => (Reflect.get(window, 'releaseTestOffer') as () => void)());
  await expect(viewer.locator('#video-placeholder')).toContainText('Request sent. On the desktop');
  await expect(accept).toBeInViewport({ ratio: 1 });
  await expect(host.getByRole('button', { name: 'Decline' })).toBeInViewport({ ratio: 1 });
  await expect(host.getByRole('button', { name: 'Stop session' })).toBeInViewport({ ratio: 1 });
  await expect(accept).not.toBeFocused();
  expect(await captures()).toBe(0);
  await accept.click();
  await expect(viewer.locator('#video-placeholder')).toHaveText('The desktop accepted. Waiting for the verified shared view.');
  await expect(viewer.locator(pictureControls)).toHaveCount(0);
  await expect.poll(() => sendLease !== undefined).toBe(true);
  sendLease?.();
  await requestFreshTestFrames(host, viewer);
  await expect(expand).toBeVisible();
  await expect(viewer.locator('#video-placeholder')).toBeHidden();
  expect(await captures()).toBe(1);
  return viewer;
}

test('the verified paired picture expands, restores on video loss, and keeps controls at 4K', async ({ page: host, context }) => {
  const viewer = await openVerifiedPairedPicture(host, context);
  const video = viewer.locator('#remote-video');
  const expand = viewer.getByRole('button', { name: 'Expand view' });
  const restore = viewer.getByRole('button', { name: 'Restore view' });
  const normal = await video.boundingBox();
  if (!normal) throw new Error('The verified picture was missing.');
  await expand.click();
  await expect(restore).toHaveAttribute('aria-expanded', 'true');
  const larger = await video.boundingBox();
  if (!larger || larger.width <= normal.width || larger.height <= normal.height) throw new Error('Expansion did not enlarge the picture.');
  await expect(viewer.getByRole('button', { name: 'Stop session' })).toBeInViewport({ ratio: 1 });
  await expect(viewer.getByText('8 West Lab · DEMO-PC · Test names only')).toBeVisible();
  expect(await viewer.evaluate(() => document.fullscreenElement === null)).toBe(true);

  const inputTypes = async () => (await sentInputs(viewer)).map(input => input.type);
  await video.focus();
  await viewer.keyboard.down('Shift');
  const releases = (await inputTypes()).filter(type => type === 'release').length;
  await video.evaluate((element: HTMLVideoElement) => {
    (element.srcObject as MediaStream).getVideoTracks()[0]?.dispatchEvent(new Event('mute'));
  });
  await expect.poll(async () => (await inputTypes()).filter(type => type === 'release').length).toBeGreaterThan(releases);
  await expect(video).toHaveAttribute('tabindex', '-1');
  await expect(video).not.toBeFocused();
  expect(await video.evaluate((element: HTMLVideoElement) => element.inert)).toBe(true);
  const beforeBlockedInput = (await inputTypes()).length;
  await video.evaluate((element: HTMLVideoElement) => {
    const event = new KeyboardEvent('keydown', { key: 'a' });
    Object.defineProperty(event, 'keyCode', { value: 65 });
    element.dispatchEvent(event);
    const bounds = element.getBoundingClientRect();
    element.dispatchEvent(new PointerEvent('pointerdown', { clientX: bounds.left + bounds.width / 2, clientY: bounds.top + bounds.height / 2 }));
  });
  expect(await inputTypes()).toHaveLength(beforeBlockedInput);
  await viewer.keyboard.up('Shift');
  await expect(viewer.getByRole('heading', { name: 'Technician view' })).toBeVisible();
  await expect(restore).toBeHidden();
  await expect(expand).toBeHidden();
  await video.evaluate((element: HTMLVideoElement) => {
    (element.srcObject as MediaStream).getVideoTracks()[0]?.dispatchEvent(new Event('unmute'));
  });
  await requestFreshTestFrames(host, viewer);
  await expect(expand).toBeVisible();
  await expand.click();
  await expect(video).toHaveAttribute('tabindex', '0');
  expect(await video.evaluate((element: HTMLVideoElement) => element.inert)).toBe(false);
  await viewer.setViewportSize({ width: 3840, height: 2160 });
  await expect(viewer.getByRole('button', { name: 'Stop session' })).toBeInViewport({ ratio: 1 });
  await expect(video).toBeInViewport({ ratio: 1 });
  const picture = await video.evaluate((element: HTMLVideoElement) => {
    const bounds = element.getBoundingClientRect();
    const scale = Math.min(bounds.width / element.videoWidth, bounds.height / element.videoHeight);
    const width = element.videoWidth * scale;
    const height = element.videoHeight * scale;
    element.addEventListener('pointerdown', event => { element.dataset.testPointer = String(event.pointerId); });
    return { x: (bounds.width - width) / 2 + width * .47, y: (bounds.height - height) / 2 + height * .34 };
  });
  await video.click({ position: { x: Math.round(picture.x), y: Math.round(picture.y) } });
  await expect(host.locator('#document-activity')).toHaveText('Editing line 1');
  await viewer.keyboard.press('a');
  await expect(host.locator('#document-activity')).toHaveText('Line 1 · 25 characters');
  await viewer.mouse.down();
  const pointerCaptured = () => video.evaluate((element: HTMLVideoElement) => element.hasPointerCapture(Number(element.dataset.testPointer)));
  await expect.poll(pointerCaptured).toBe(true);
  await viewer.keyboard.press('Escape');
  await expect(video).not.toBeFocused();
  await expect.poll(pointerCaptured).toBe(false);
  await viewer.mouse.up();
  await expect(restore).toBeVisible();
  await restore.click();
  await expect(expand).toHaveAttribute('aria-expanded', 'false');
  await viewer.setViewportSize({ width: 1366, height: 768 });
  await expand.click();
  await viewer.getByRole('button', { name: 'Stop session' }).click();
  await expect(viewer.locator('#status-label')).toHaveText('Session ended · confirmed');
  await expect(video).toBeHidden();
  await expect(expand).toBeHidden();
  await expect(restore).toBeHidden();
  await expect(viewer.getByRole('heading', { name: 'Technician view' })).toBeVisible();
});

function fullscreenTarget(viewer: Page): Promise<string | null> {
  return viewer.evaluate(() => document.fullscreenElement?.id ?? null);
}

async function expectFit(stage: Locator): Promise<void> {
  await expect.poll(() => stage.evaluate(element => {
    const video = element.querySelector('video')!;
    const bounds = video.getBoundingClientRect();
    const scale = Math.min(element.clientWidth / video.videoWidth, element.clientHeight / video.videoHeight);
    return Math.max(Math.abs(bounds.width - scale * video.videoWidth), Math.abs(bounds.height - scale * video.videoHeight));
  })).toBeLessThan(2);
}

test('the paired viewer uses native full screen and resizes the wide picture without losing control alignment', async ({ page: host, context }) => {
  const viewer = await openVerifiedPairedPicture(host, context, true);
  const stage = viewer.locator('#video-stage');
  const video = viewer.locator('#remote-video');
  const status = viewer.locator('#status-label');
  const expand = viewer.getByRole('button', { name: 'Expand view' });
  const restore = viewer.getByRole('button', { name: 'Restore view' });
  const fullscreen = viewer.getByRole('button', { name: 'Full screen', exact: true });
  const exit = viewer.getByRole('button', { name: 'Exit full screen' });
  const zoomIn = viewer.getByRole('button', { name: 'Zoom in' });
  const zoomOut = viewer.getByRole('button', { name: 'Zoom out' });
  const fit = viewer.getByRole('button', { name: 'Fit', exact: true });
  const zoomLevel = viewer.locator('#zoom-level');
  const stop = viewer.getByRole('button', { name: 'Stop session' });

  await expect.poll(() => video.evaluate((element: HTMLVideoElement) => element.videoWidth / element.videoHeight)).toBeCloseTo(16 / 9, 2);
  const normalPicture = await video.boundingBox();
  expect(normalPicture).not.toBeNull();
  await fullscreen.click();
  await expect.poll(() => fullscreenTarget(viewer)).toBe('app');
  await expect(status).toHaveText('Connected to the shared device');
  await expect(status).toBeInViewport({ ratio: 1 });
  await expect(exit).toBeInViewport({ ratio: 1 });
  await expect(stop).toBeInViewport({ ratio: 1 });
  await expect(video).toBeInViewport({ ratio: 1 });
  await expect(zoomLevel).toHaveText('100%');
  await expectFit(stage);
  const fittedPicture = await video.boundingBox();
  expect(fittedPicture!.width).toBeGreaterThan(normalPicture!.width);
  expect(fittedPicture!.height).toBeGreaterThan(normalPicture!.height);

  await zoomIn.click();
  await expect(zoomLevel).toHaveText('125%');
  await expect.poll(async () => (await video.boundingBox())!.width / fittedPicture!.width).toBeCloseTo(1.25, 1);
  for (let percent = 150; percent <= 300; percent += 25) {
    await zoomIn.click();
    await expect(zoomLevel).toHaveText(`${percent}%`);
  }
  await expect(zoomIn).toBeDisabled();
  await expect.poll(() => video.evaluate(element => {
    const { width, height } = element.getBoundingClientRect();
    return width / height;
  })).toBeCloseTo(16 / 9, 2);

  const point = await stage.evaluate((element, location) => {
    const video = element.querySelector('video')!;
    const bounds = video.getBoundingClientRect();
    const clip = element.getBoundingClientRect();
    const x = bounds.width * location.x / video.videoWidth;
    const y = bounds.height * location.y / video.videoHeight;
    element.scrollLeft += bounds.left + x - clip.left - element.clientWidth / 2;
    element.scrollTop += bounds.top + y - clip.top - element.clientHeight / 2;
    const panned = video.getBoundingClientRect();
    return { x: panned.left + x, y: panned.top + y, left: element.scrollLeft, top: element.scrollTop };
  }, { x: 460, y: 335 });
  expect(point.left).toBeGreaterThan(0);
  expect(point.top).toBeGreaterThan(0);
  await viewer.mouse.click(point.x, point.y);
  await expect(host.locator('#document-activity')).toHaveText('Editing line 5');
  await expect(stop).toBeInViewport({ ratio: 1 });

  const clipped = await status.evaluate(label => {
    const statusBounds = label.getBoundingClientRect();
    const x = statusBounds.left + statusBounds.width / 2;
    const y = statusBounds.top + statusBounds.height / 2;
    const picture = document.querySelector('#remote-video')!.getBoundingClientRect();
    const inPictureBounds = x > picture.left && x < picture.right && y > picture.top && y < picture.bottom;
    return { x, y, inPictureBounds, overStatus: label.contains(document.elementFromPoint(x, y)) };
  });
  expect(clipped.inPictureBounds).toBe(true);
  expect(clipped.overStatus).toBe(true);
  await video.evaluate((element: HTMLVideoElement) => {
    element.addEventListener('pointerdown', event => { element.dataset.testPointer = String(event.pointerId); }, { once: true });
  });
  await viewer.mouse.down();
  await expect.poll(() => video.evaluate((element: HTMLVideoElement) => element.hasPointerCapture(Number(element.dataset.testPointer)))).toBe(true);
  const beforeDrag = (await sentInputs(viewer)).length;
  // Cross the move throttle so a position inside the clipped picture would otherwise be sent.
  await viewer.waitForTimeout(30);
  await viewer.mouse.move(clipped.x, clipped.y);
  expect(await sentInputs(viewer)).toHaveLength(beforeDrag);
  await viewer.mouse.up();
  expect((await sentInputs(viewer)).slice(beforeDrag)).toEqual([{ type: 'button', button: 0, down: false }]);
  await expect(host.locator('#document-activity')).toHaveText('Editing line 5');

  await fit.click();
  await expect(zoomLevel).toHaveText('100%');
  await expectFit(stage);
  await expect.poll(() => stage.evaluate(element => [element.scrollLeft, element.scrollTop])).toEqual([0, 0]);
  await zoomOut.click();
  await expect(zoomLevel).toHaveText('75%');
  await zoomOut.click();
  await expect(zoomLevel).toHaveText('50%');
  await expect(zoomOut).toBeDisabled();
  await expect.poll(async () => (await video.boundingBox())!.height / fittedPicture!.height).toBeCloseTo(.5, 1);
  await fit.click();

  await video.focus();
  await viewer.keyboard.down('Shift');
  const releases = (await sentInputs(viewer)).filter(input => input.type === 'release').length;
  await viewer.evaluate(() => document.exitFullscreen());
  await expect.poll(() => fullscreenTarget(viewer)).toBeNull();
  await expect.poll(async () => (await sentInputs(viewer)).filter(input => input.type === 'release').length).toBeGreaterThan(releases);
  await expect(video).not.toBeFocused();
  await viewer.keyboard.up('Shift');
  await expect(viewer.getByRole('heading', { name: 'Technician view' })).toBeVisible();
  await expect(expand).toHaveAttribute('aria-expanded', 'false');
  await expect(fullscreen).toBeVisible();

  await expand.click();
  await viewer.setViewportSize({ width: 320, height: 568 });
  await expect(restore).toBeInViewport({ ratio: 1 });
  await expect(stop).toBeInViewport({ ratio: 1 });
  await expectFit(stage);
  await fullscreen.click();
  await expect.poll(() => fullscreenTarget(viewer)).toBe('app');
  await expect.poll(() => viewer.evaluate(() => window.innerWidth)).toBe(320);
  await expect(status).toBeInViewport({ ratio: 1 });
  await expect(exit).toBeInViewport({ ratio: 1 });
  await expect(stop).toBeInViewport({ ratio: 1 });
  await expect(zoomIn).toBeInViewport({ ratio: 1 });
  await expect(video).toBeInViewport({ ratio: 1 });
  await expectFit(stage);
  expect(await viewer.evaluate(() => document.documentElement.scrollWidth)).toBe(320);
  await exit.click();
  await expect.poll(() => fullscreenTarget(viewer)).toBeNull();
  await expect(restore).toHaveAttribute('aria-expanded', 'true');
  await expect(stop).toBeInViewport({ ratio: 1 });

  await fullscreen.click();
  await expect.poll(() => fullscreenTarget(viewer)).toBe('app');
  await stop.click();
  await expect.poll(() => fullscreenTarget(viewer)).toBeNull();
  await expect(viewer.locator('#status-label')).toHaveText('Session ended · confirmed');
  await expect(viewer.getByRole('heading', { name: 'Technician view' })).toBeVisible();
  await expect(viewer.locator(pictureControls)).toHaveCount(0);
  await expect(restore).toBeHidden();
  await expect(video).toBeHidden();
});

for (const unavailable of ['unsupported', 'denied'] as const) {
  test(`the ${unavailable} native full screen fallback remains usable in the tab`, async ({ page: host, context }) => {
    await context.addInitScript(mode => {
      const decline = () => Promise.reject(new DOMException('Full screen denied by the fixture', 'NotAllowedError'));
      Object.defineProperty(Element.prototype, 'requestFullscreen', { value: mode === 'denied' ? decline : undefined, configurable: true });
    }, unavailable);
    const viewer = await openVerifiedPairedPicture(host, context);
    const fullscreen = viewer.getByRole('button', { name: 'Full screen', exact: true });
    const expand = viewer.getByRole('button', { name: 'Expand view' });
    const restore = viewer.getByRole('button', { name: 'Restore view' });
    const stop = viewer.getByRole('button', { name: 'Stop session' });

    await fullscreen.click();
    await expect(viewer.locator('#fullscreen-notice')).toHaveText('Full screen is unavailable. The shared view is expanded in this tab.');
    await expect(viewer.locator('#fullscreen-notice')).toBeVisible();
    await expect(restore).toHaveAttribute('aria-expanded', 'true');
    expect(await fullscreenTarget(viewer)).toBeNull();
    await expect(stop).toBeInViewport({ ratio: 1 });
    await expect(viewer.locator('#remote-video')).toBeInViewport({ ratio: 1 });
    await restore.click();
    await expect(expand).toHaveAttribute('aria-expanded', 'false');
    await stop.click();
    await expect(viewer.locator('#status-label')).toHaveText('Session ended · confirmed');
  });
}

test('a late native full screen entry exits when the verified picture has already been lost', async ({ page: host, context }) => {
  const viewer = await openVerifiedPairedPicture(host, context);
  await viewer.evaluate(() => {
    const request = Element.prototype.requestFullscreen;
    Element.prototype.requestFullscreen = async function(options) {
      // Lose the picture after the click handler requests entry, while its browser activation is still valid.
      await Promise.resolve();
      const video = document.querySelector<HTMLVideoElement>('#remote-video')!;
      (video.srcObject as MediaStream).getVideoTracks()[0]?.dispatchEvent(new Event('mute'));
      await request.call(this, options);
      Reflect.set(window, 'testLateFullscreenRequested', true);
    };
  });
  await viewer.getByRole('button', { name: 'Full screen', exact: true }).click();
  await expect.poll(() => viewer.evaluate(() => Reflect.get(window, 'testLateFullscreenRequested'))).toBe(true);
  await expect.poll(() => fullscreenTarget(viewer)).toBeNull();
  await expect(viewer.getByRole('heading', { name: 'Technician view' })).toBeVisible();
  await expect(viewer.locator(pictureControls)).toHaveCount(0);
  await expect(viewer.getByRole('button', { name: 'Restore view' })).toBeHidden();
  await expect(viewer.getByRole('button', { name: 'Expand view' })).toBeHidden();
  await expect(viewer.locator('#remote-video')).toHaveAttribute('tabindex', '-1');
  await expect(viewer.getByRole('button', { name: 'Stop session' })).toBeInViewport({ ratio: 1 });
});
