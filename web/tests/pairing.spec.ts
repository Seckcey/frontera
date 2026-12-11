import { expect, test, type BrowserContext, type Page, type Request, type WebSocketRoute } from '@playwright/test';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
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

test('the operator shows the correct host and laptop handoff, expires it, and clears it on pagehide', async ({ page, context }, info) => {
  const creates: unknown[] = [];
  await mount(context, (request, url) => {
    if (url.pathname === '/api/capabilities') return { status: 200, json: operatorCapability };
    if (url.pathname !== '/api/sessions' || request.method() !== 'POST') return { status: 404 };
    creates.push(request.postDataJSON());
    return { status: 201, json: creates.length === 1 ? first : second };
  });
  await context.routeWebSocket('**/ws', () => {});
  await page.clock.install({ time: new Date('2026-12-11T22:00:00Z') });
  await page.setViewportSize({ width: 1366, height: 768 });
  await page.goto(operatorOrigin);
  await page.getByRole('button', { name: 'Create private session' }).click();
  const host = page.getByRole('link', { name: 'Open test host' });
  const code = page.getByLabel('One-time code');
  await expect(code).toHaveValue('01234 56789');
  await expect(code).toBeInViewport({ ratio: 1 });
  await expect(page.getByLabel('Private laptop address')).toHaveValue(viewerOrigin);
  await expect(page.getByRole('timer')).toHaveText(/^(2:00|1:59)$/);
  expect(creates).toEqual([{ relay: true }]);
  expect(nativeInvitation(await host.getAttribute('href') ?? '')?.origin).toBe(operatorOrigin);
  await expect(page.getByRole('button', { name: 'Copy Windows host link' })).toBeVisible();
  await expect(page.getByRole('link', { name: 'Open technician view' })).toHaveCount(0);
  await expect(page.getByRole('radio')).toHaveCount(0);
  const popup = page.waitForEvent('popup');
  await host.evaluate((anchor: HTMLAnchorElement) => anchor.click());
  const hostPage = await popup;
  await expect(hostPage.getByRole('heading', { name: 'Share the test document' })).toBeVisible();
  await page.bringToFront();
  await expect(code).toHaveValue('01234 56789');
  await expect(code).toBeInViewport({ ratio: 1 });
  await hostPage.close();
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
  await expect(page.getByRole('heading', { name: 'Invitation expired' })).toBeVisible();
  await expect(page.locator('#pair-code')).toHaveValue('');
  expect(await page.locator('#host-link').getAttribute('href')).toBeNull();

  await page.getByRole('button', { name: 'Create a fresh code' }).click();
  await expect(code).toHaveValue('00987 65432');
  expect(nativeInvitation(await host.getAttribute('href') ?? '')?.id).toBe(second.id);
  await page.evaluate(() => window.dispatchEvent(new PageTransitionEvent('pagehide', { persisted: true })));
  await expect(page.locator('#pair-code')).toHaveValue('');
  await expect(page.locator('#laptop-address')).toHaveValue('');
  expect(await page.locator('#host-link').getAttribute('href')).toBeNull();
  await expect(page.getByRole('button', { name: 'Create private session' })).toBeVisible();
});

test('the paired operator exposes no invitation when the configured and returned origins differ', async ({ page, context }) => {
  await mount(context, (_request, url) => url.pathname === '/api/capabilities' ? { status: 200, json: operatorCapability }
    : { status: 201, json: { ...first, viewerOrigin: 'https://different.mock-tailnet.ts.net:8443' } });
  await page.goto(operatorOrigin);
  await page.getByRole('button', { name: 'Create private session' }).click();
  await expect(page.getByRole('status')).toContainText('Could not create a private session');
  expect(await page.locator('#host-link').getAttribute('href')).toBeNull();
  await expect(page.locator('#pair-code')).toHaveValue('');
});

test('the laptop claims only a normalized code, keeps approval separate, and handles replay, expiry and rate limiting', async ({ page, context }, info) => {
  let claimed = false;
  let expired = false;
  let limited = false;
  const claims: unknown[] = [];
  const joins: unknown[] = [];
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
      socket.send(JSON.stringify({ type: 'joined', id: first.id, role: 'viewer', technician: 'Alex Morgan', business: '8 West Lab',
        device: 'DEMO-PC', relay: true, iceServers: [{ urls: ['turn:100.65.0.2:3478?transport=udp'], username: 'fixture-turn-user', credential: 'fixture-turn-secret' }] }));
      socket.send(JSON.stringify({ type: 'ready' }));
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
  await expect(page.getByRole('button', { name: 'Request access' })).toBeEnabled();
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

test('the verified paired picture expands, restores on video loss, and keeps controls at 4K', async ({ page, context }) => {
  await mount(context, (_request, url) => {
    if (url.pathname === '/api/capabilities') return { status: 200, json: url.origin === viewerOrigin ? viewerCapability : operatorCapability };
    if (url.pathname === '/api/sessions') return { status: 201, json: first };
    if (url.pathname === '/api/claim') return { status: 200, json: { id: first.id, viewerKey } };
    return { status: 404 };
  });
  await context.addInitScript(() => {
    const send = RTCDataChannel.prototype.send;
    const types: string[] = [];
    Reflect.set(window, 'testInputTypes', types);
    RTCDataChannel.prototype.send = function(data: string) {
      if (this.label === 'frontera-input' && typeof data === 'string') types.push(JSON.parse(data).type);
      send.call(this, data);
    };
  });
  // Loop SDP through fixture signaling. Chromium still sends real media from the simulated canvas.
  const peers = new Map<string, WebSocketRoute>();
  const broadcast = (message: object) => { for (const peer of peers.values()) peer.send(JSON.stringify(message)); };
  let offerFingerprint: string | undefined;
  let reason: string | undefined;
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
        broadcast({ type: 'lease', id: first.id, seq: 1, ttlMs: 60_000, offerFingerprint, answerFingerprint: fingerprint(message.sdp) });
      } else if (message.type === 'stop' && role === 'viewer' && !reason) {
        reason = 'viewer_stopped';
        broadcast({ type: 'stop', reason });
      } else if (message.type === 'stopped' && role === 'host' && reason) broadcast({ type: 'ended', reason, confirmed: true });
    });
  });

  await page.goto(operatorOrigin);
  await page.getByRole('button', { name: 'Create private session' }).click();
  const popup = page.waitForEvent('popup');
  await page.getByRole('link', { name: 'Open test host' }).evaluate((anchor: HTMLAnchorElement) => anchor.click());
  const host = await popup;
  await expect(host.getByRole('heading', { name: 'Share the test document' })).toBeVisible();

  const viewer = await context.newPage();
  await viewer.setViewportSize({ width: 1366, height: 768 });
  await viewer.goto(viewerOrigin);
  await enter(viewer, first.pairCode);
  const video = viewer.locator('#remote-video');
  const expand = viewer.getByRole('button', { name: 'Expand view' });
  const restore = viewer.getByRole('button', { name: 'Restore view' });
  await expect(expand).toBeHidden();
  await viewer.getByRole('button', { name: 'Request access' }).click();
  await host.getByRole('button', { name: 'Accept access' }).click();
  await viewer.bringToFront();
  await expect(expand).toBeVisible();
  const normal = await video.boundingBox();
  if (!normal) throw new Error('The verified picture was missing.');
  await expand.click();
  await expect(restore).toHaveAttribute('aria-expanded', 'true');
  const larger = await video.boundingBox();
  if (!larger || larger.width <= normal.width || larger.height <= normal.height) throw new Error('Expansion did not enlarge the picture.');
  await expect(viewer.getByRole('button', { name: 'Stop session' })).toBeInViewport({ ratio: 1 });
  await expect(viewer.getByText('8 West Lab · DEMO-PC · Test names only')).toBeVisible();
  expect(await viewer.evaluate(() => document.fullscreenElement === null)).toBe(true);

  const inputTypes = () => viewer.evaluate(() => Reflect.get(window, 'testInputTypes') as string[]);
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
