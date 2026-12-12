import { expect, test, type BrowserContext, type Page, type WebSocketRoute } from '@playwright/test';
import { fileURLToPath } from 'node:url';
import { fingerprint, type Role } from '../src/protocol';

const origin = 'http://127.0.0.1:42187';
const session = Buffer.alloc(16, 1).toString('base64url');
const hostKey = Buffer.alloc(32, 2).toString('base64url');
const viewerKey = Buffer.alloc(32, 3).toString('base64url');
const name = 'Front desk <computer>';
const devicePage = '<a id="back" href="/computer">Back to computer</a><button id="already-hidden" hidden inert>Hidden</button>';
const managedIdentity = { technician: 'Test technician', business: 'Example client', device: 'Front desk', relay: false, iceServers: [] };
const milepostPage = `
  <style>
    body { margin: 0; }
    #portal-header { position: fixed; inset: 0 0 auto; height: 56px; z-index: 100; background: white; }
    main { padding: 80px 16px 16px; }
    .card { padding: 16px; border: 1px solid #dce4ef; border-radius: 10px; }
  </style>
  <header id="portal-header">Milepost</header>
  <main><section class="card">
    <div id="frontera-request-status" hidden><form id="frontera-status"></form></div>
    <p><a id="back" href="/computer">Back to computer</a></p>
    <button id="already-hidden" hidden inert>Hidden</button>
  </section></main>`;

async function servePageAssets(context: BrowserContext, viewerPage = devicePage): Promise<void> {
  await context.route(`${origin}/**`, async route => {
    const path = new URL(route.request().url()).pathname;
    const asset = /^\/frontera\/(managed(?:-host)?\.js|managed\.css)$/.exec(path)?.[1];
    if (asset) {
      await route.fulfill({
        path: fileURLToPath(new URL(`../dist/${asset}`, import.meta.url)),
        contentType: asset.endsWith('.css') ? 'text/css' : 'text/javascript',
      });
      return;
    }
    await route.fulfill({ contentType: 'text/html', body: path === '/frontera/lab-host' ? '<body></body>' : viewerPage });
  });
}

async function signalPeers(context: BrowserContext) {
  const peers = new Map<Role, WebSocketRoute>();
  let offerFingerprint: string | undefined;
  let answerFingerprint: string | undefined;
  let sequence = 0;
  let reason: string | undefined;
  const send = (peer: WebSocketRoute | undefined, message: Record<string, unknown>) => peer?.send(JSON.stringify(message));
  const broadcast = (message: Record<string, unknown>) => {
    for (const peer of peers.values()) send(peer, message);
  };
  const renew = () => broadcast({
    type: 'lease', id: session, seq: ++sequence, ttlMs: 8_000, offerFingerprint, answerFingerprint,
  });
  const end = (value: string) => {
    if (reason) return;
    reason = value;
    broadcast({ type: 'stop', reason });
  };
  await context.routeWebSocket(/^ws:\/\/127\.0\.0\.1:42187\/ws$/, peer => {
    let role: Role | undefined;
    peer.onMessage(payload => {
      const message = JSON.parse(String(payload));
      if (message.type === 'join' && !role) {
        const joined: Role = message.role === 'host' ? 'host' : 'viewer';
        expect(message.id === session && message.key === (joined === 'host' ? hostKey : viewerKey)).toBe(true);
        role = joined;
        peers.set(joined, peer);
        send(peer, { type: 'joined', id: session, role, ...managedIdentity });
        if (peers.size === 2) broadcast({ type: 'ready' });
      } else if (message.type === 'offer' && role === 'viewer') {
        offerFingerprint = fingerprint(message.sdp);
        send(peers.get('host'), message);
      } else if (message.type === 'answer' && role === 'host') {
        answerFingerprint = fingerprint(message.sdp);
        send(peers.get('viewer'), message);
        renew();
      } else if (message.type === 'stop' && role) {
        end(`${role}_stopped`);
      } else if (message.type === 'stopped' && role === 'host' && reason) {
        broadcast({ type: 'ended', reason, confirmed: true });
      }
    });
  });
  return { renew, end };
}

async function startViewer(page: Page) {
  await page.goto(`${origin}/frontera.php`);
  await page.locator('#back').focus();
  await page.evaluate(async ({ session, viewerKey, name }) => {
    const Socket = WebSocket;
    window.WebSocket = class extends Socket {
      constructor(...args: ConstructorParameters<typeof Socket>) {
        super(...args);
        this.addEventListener('message', ({ data }) => {
          const message = JSON.parse(String(data));
          if (message.type === 'lease') Reflect.set(window, 'testLeaseSequence', message.seq);
        });
      }
    };
    const { startManagedViewer } = await import('/frontera/managed.js');
    Reflect.set(window, 'testStopCount', 0);
    Reflect.set(window, 'testViewer', startManagedViewer({ session, viewer_key: viewerKey }, name, () => {
      Reflect.set(window, 'testStopCount', Number(Reflect.get(window, 'testStopCount')) + 1);
    }));
  }, { session, viewerKey, name });
}

async function startHost(context: BrowserContext) {
  const page = await context.newPage();
  await page.goto(`${origin}/frontera/lab-host`);
  await page.evaluate(async ({ session, hostKey }) => {
    const { startManagedTestHost } = await import('/frontera/managed-host.js');
    if (navigator.mediaDevices) {
      Object.defineProperty(navigator.mediaDevices, 'getDisplayMedia', {
        value: () => { throw new Error('The managed test host must use its synthetic canvas.'); },
      });
    }
    startManagedTestHost({ session, host_key: hostKey });
  }, { session, hostKey });
  return page;
}

test.use({ trace: 'off', video: 'off', screenshot: 'off', viewport: { width: 1366, height: 768 } });

test('managed viewer retains verified controls on renewed leases and restores the portal on Stop', async ({ context, page }) => {
  await servePageAssets(context, milepostPage);
  const signaling = await signalPeers(context);
  const host = await startHost(context);
  await startViewer(page);
  await page.bringToFront();

  const overlay = page.locator('#frontera-managed');
  const video = page.locator('#remote-video');
  const stop = page.getByRole('button', { name: 'Stop session' });
  await expect(overlay.getByRole('heading', { name })).toBeVisible();
  await expect(overlay.getByText('Test document', { exact: true })).toBeVisible();
  await expect(overlay.getByText('Test technician · Example client · Front desk')).toBeVisible();
  await expect(overlay.getByText(/approval/i)).toHaveCount(0);
  await expect(page.locator('#back')).toBeHidden();
  await expect(page.locator('main')).toHaveAttribute('inert', '');
  await expect(video).toHaveAttribute('tabindex', '0');
  await expect.poll(() => video.evaluate((picture: HTMLVideoElement) => [picture.videoWidth, picture.videoHeight])).toEqual([960, 600]);
  const fit = await video.boundingBox();
  expect(fit && fit.width > 1000 && fit.height > 600 && fit.y + fit.height <= 768).toBeTruthy();
  await page.locator('#zoom-in').click();
  await expect(page.locator('#zoom-level')).toHaveText('125%');
  await page.locator('#fit-view').click();
  await expect(page.locator('#zoom-level')).toHaveText('100%');

  await page.locator('#fullscreen-view').click();
  await expect.poll(() => page.evaluate(() => document.fullscreenElement?.id)).toBe('frontera-managed');
  await expect(stop).toBeInViewport({ ratio: 1 });
  await page.locator('#zoom-in').click();
  await video.focus();
  signaling.renew();
  await expect.poll(() => page.evaluate(() => Reflect.get(window, 'testLeaseSequence'))).toBe(2);
  await expect(page.locator('#zoom-level')).toHaveText('125%');
  await expect(video).toBeFocused();
  await page.keyboard.press('a');
  await expect(host.locator('#document-activity')).toHaveText('Line 1 · 25 characters');
  await expect.poll(() => page.evaluate(() => document.fullscreenElement?.id)).toBe('frontera-managed');

  await stop.click();
  await expect(page.locator('#status-label')).toHaveText('Session ended · confirmed');
  await expect(page.locator('#status-detail')).toContainText('The shared device confirmed its shutdown.');
  await expect(host.locator('#status-label')).toHaveText('Session ended · confirmed');
  await expect(host.locator('body > #frontera-managed:not([data-receipt])')).toBeVisible();
  const receipt = page.locator('.card > #frontera-managed[data-receipt]');
  await expect(page.locator('.card > #frontera-managed + #frontera-request-status')).toHaveCount(1);
  await expect(receipt.getByRole('heading', { name })).toBeVisible();
  await expect(receipt).toBeInViewport({ ratio: 1 });
  const receiptBox = await receipt.boundingBox();
  const headerBox = await page.locator('#portal-header').boundingBox();
  expect(receiptBox && headerBox && receiptBox.y >= headerBox.y + headerBox.height).toBeTruthy();
  await expect(video).toBeHidden();
  await expect(page.locator('.card > p > #back')).toBeVisible();
  await expect(page.locator('#back')).toBeFocused();
  await expect(page.locator('#already-hidden')).toHaveAttribute('hidden', '');
  await expect(page.locator('#already-hidden')).toHaveAttribute('inert', '');
  await expect.poll(() => page.evaluate(() => document.fullscreenElement)).toBe(null);
  expect(await page.evaluate(() => Reflect.get(window, 'testStopCount'))).toBe(1);
});

test('managed authorization loss reports the server reason and keeps Stop reachable on a phone', async ({ context, page }) => {
  await page.setViewportSize({ width: 320, height: 650 });
  await servePageAssets(context, milepostPage);
  const signaling = await signalPeers(context);
  const host = await startHost(context);
  await startViewer(page);
  await page.bringToFront();
  await expect(page.locator('#remote-video')).toHaveAttribute('tabindex', '0');
  await expect(page.getByRole('button', { name: 'Stop session' })).toBeInViewport({ ratio: 1 });
  await expect(page.locator('#fit-view')).toBeInViewport({ ratio: 1 });
  signaling.end('authorization_ended');
  await expect(page.locator('#status-label')).toHaveText('Session ended · confirmed');
  await expect(page.locator('#status-detail')).toHaveText('Access to this session ended in Milepost. The shared device confirmed its shutdown.');
  await expect(page.locator('.card > #frontera-managed[data-receipt]')).toBeInViewport({ ratio: 1 });
  await expect(host.locator('#status-label')).toHaveText('Session ended · confirmed');
  await expect(page.getByRole('link', { name: 'Back to computer' })).toBeVisible();
  expect(await page.evaluate(() => Reflect.get(window, 'testStopCount'))).toBe(1);
});

test('managed host and viewer reject the attended identity before negotiating media', async ({ context, page }) => {
  await servePageAssets(context);
  const interruptions = new Set<Role>();
  const negotiations: string[] = [];
  await context.routeWebSocket(/^ws:\/\/127\.0\.0\.1:42187\/ws$/, peer => {
    let role: Role | undefined;
    peer.onMessage(payload => {
      const message = JSON.parse(String(payload));
      if (message.type === 'join' && !role) {
        role = message.role;
        peer.send(JSON.stringify({ type: 'joined', id: session, role, mode: 'attended', technician: 'Alex Morgan',
          business: '8 West Lab', device: 'DEMO-PC', relay: false, iceServers: [] }));
        peer.send(JSON.stringify({ type: 'ready' }));
      } else if (message.type === 'interrupt' && role) {
        interruptions.add(role);
        peer.send(JSON.stringify({ type: 'ended', reason: 'interrupted', confirmed: false }));
      } else if (message.type === 'offer' || message.type === 'answer') {
        negotiations.push(message.type);
      }
    });
  });

  const host = await startHost(context);
  await startViewer(page);
  for (const client of [host, page]) {
    await expect(client.locator('#status-label')).toHaveText('Session ended · unconfirmed');
    await expect(client.locator('#status-detail')).toContainText('Session verification failed and access was stopped.');
    await expect(client.locator('#managed-identity')).toBeHidden();
  }
  expect([...interruptions].sort()).toEqual(['host', 'viewer']);
  expect(negotiations).toEqual([]);
  await expect(page.locator('body > #frontera-managed:not([data-receipt])')).toBeVisible();
  await expect(page.getByRole('link', { name: 'Back to computer' })).toBeVisible();
});

test('managed credentials require nonzero canonical bytes before mounting or opening a socket', async ({ context, page }) => {
  await servePageAssets(context);
  let opened = false;
  await context.routeWebSocket(/^ws:\/\/127\.0\.0\.1:42187\/ws$/, () => { opened = true; });
  await page.goto(`${origin}/frontera.php`);
  const failures = await page.evaluate(async ({ session, viewerKey }) => {
    const { startManagedViewer } = await import('/frontera/managed.js');
    const invalid = [
      { session: 'A'.repeat(22), viewer_key: viewerKey },
      { session: session.slice(0, -1) + 'B', viewer_key: viewerKey },
      { session, viewer_key: 'A'.repeat(43) },
      { session, viewer_key: viewerKey.slice(0, -1) + 'B' },
      { session, viewer_key: viewerKey + '=' },
      { session, viewer_key: viewerKey, origin: location.origin },
      { session, host_key: viewerKey },
    ];
    return invalid.filter(credentials => {
      try { startManagedViewer(credentials, 'Invalid', () => {}); return false; } catch { return true; }
    }).length;
  }, { session, viewerKey });
  expect(failures).toBe(7);
  expect(opened).toBe(false);
  await expect(page.locator('#frontera-managed')).toHaveCount(0);
  await expect(page.getByRole('link', { name: 'Back to computer' })).toBeVisible();
});
