import { expect, test, type BrowserContext, type Page, type WebSocketRoute } from '@playwright/test';
import { spawn, execFileSync, type ChildProcess } from 'node:child_process';
import { mkdtempSync, rmdirSync, statSync, unlinkSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { isAbsolute, join } from 'node:path';
import { fileURLToPath } from 'node:url';

let origin: string;
let subprocess: ChildProcess | undefined;
let scratch: string | undefined;
let generatedBinary: string | undefined;
const web = fileURLToPath(new URL('../dist/', import.meta.url));
const server = fileURLToPath(new URL('../../server/', import.meta.url));

test.beforeAll(async () => {
  scratch = mkdtempSync(join(tmpdir(), 'frontera-web-server-'));
  const suppliedBinary = process.env.FRONTERA_LAB_BINARY;
  if (suppliedBinary && (!isAbsolute(suppliedBinary) || !statSync(suppliedBinary).isFile())) {
    throw new Error('FRONTERA_LAB_BINARY must name an absolute executable file.');
  }
  let binary = suppliedBinary;
  if (!binary) {
    binary = join(scratch, process.platform === 'win32' ? 'frontera-test.exe' : 'frontera-test');
    generatedBinary = binary;
    execFileSync('go', ['build', '-o', binary, '.'], { cwd: server, timeout: 45_000, windowsHide: true, stdio: 'pipe' });
  }
  const args = suppliedBinary ? [] : ['-listen', '127.0.0.1:0', '-web', web, '-test-turn'];
  const child = spawn(binary, args, {
    cwd: scratch, windowsHide: true, stdio: ['ignore', 'pipe', 'pipe'],
  });
  subprocess = child;
  origin = await new Promise<string>((resolve, reject) => {
    const deadline = setTimeout(() => reject(new Error('The local signaling service did not start.')), 8_000);
    let output = '';
    child.stderr.on('data', text => { output += String(text); });
    child.stdout.on('data', text => {
      const value = String(text).trim();
      if (/^http:\/\/127\.0\.0\.1:\d+$/.test(value)) {
        clearTimeout(deadline);
        resolve(value);
      }
    });
    child.once('error', error => { clearTimeout(deadline); reject(error); });
    child.once('exit', () => { clearTimeout(deadline); reject(new Error(output || 'The local signaling service exited.')); });
  });
});

test.afterAll(async () => {
  if (subprocess && subprocess.exitCode === null) {
    await new Promise<void>(resolve => {
      const deadline = setTimeout(resolve, 5_000);
      subprocess?.once('exit', () => { clearTimeout(deadline); resolve(); });
      subprocess?.kill();
    });
  }
  if (generatedBinary) {
    try { unlinkSync(generatedBinary); } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== 'ENOENT') throw error;
    }
  }
  if (scratch) rmdirSync(scratch);
});

async function trackCanvas(context: BrowserContext): Promise<void> {
  await context.addInitScript(() => {
    const capture = HTMLCanvasElement.prototype.captureStream;
    const tracked: MediaStreamTrack[] = [];
    Object.defineProperty(window, 'testTracks', { value: tracked });
    HTMLCanvasElement.prototype.captureStream = function(frameRate) {
      const stream = capture.call(this, frameRate);
      tracked.push(...stream.getTracks());
      return stream;
    };
    if (navigator.mediaDevices) {
      Object.defineProperty(navigator.mediaDevices, 'getDisplayMedia', {
        value: () => { throw new Error('The synthetic test must not request desktop capture.'); },
      });
    }
  });
}

async function tracks(page: Page): Promise<string[]> {
  return page.evaluate(() => (Reflect.get(window, 'testTracks') as MediaStreamTrack[]).map(track => track.readyState));
}

async function trackControlChannel(context: BrowserContext): Promise<void> {
  await context.addInitScript(() => {
    const Peer = RTCPeerConnection;
    window.RTCPeerConnection = class extends Peer {
      constructor(config?: RTCConfiguration) {
        super(config);
        this.addEventListener('datachannel', ({ channel }) => Reflect.set(window, 'testControlChannel', channel));
      }

      createDataChannel(label: string, options?: RTCDataChannelInit): RTCDataChannel {
        const channel = super.createDataChannel(label, options);
        Reflect.set(window, 'testControlChannel', channel);
        return channel;
      }
    };
  });
}

async function create(page: Page, relay = false): Promise<void> {
  await page.goto(origin);
  if (relay) await page.getByRole('radio', { name: /Local relay test/ }).check();
  await page.getByRole('button', { name: 'Create session' }).click();
  await expect(page.getByText(relay ? 'Relay test session ready' : 'Direct session ready')).toBeVisible();
}

async function openRole(page: Page, link: string): Promise<Page> {
  const popup = page.waitForEvent('popup');
  await page.getByRole('link', { name: link }).evaluate((anchor: HTMLAnchorElement) => anchor.click());
  const peer = await popup;
  await peer.waitForLoadState();
  await expect.poll(() => peer.evaluate(() => location.hash === '' && window.opener === null)).toBe(true);
  return peer;
}

async function request(viewer: Page): Promise<void> {
  await viewer.bringToFront();
  await viewer.getByRole('button', { name: 'Request access' }).click();
}

async function connected(host: Page, viewer: Page, relay: boolean): Promise<void> {
  const route = relay ? 'Relay · verified' : 'Direct · verified';
  await viewer.bringToFront();
  await expect(host.locator('#connection-route')).toHaveText(route);
  await expect(viewer.locator('#connection-route')).toHaveText(route);
  await expect(viewer.locator('#remote-video')).toHaveAttribute('tabindex', '0');
  await expect(viewer.locator('#connection-timing')).toContainText('first frame');
}

for (const relay of [false, true]) {
  test(`consented ${relay ? 'relay' : 'direct'} session sends picture and input, then confirms Stop`, async ({ page, context }, info) => {
    await trackCanvas(context);
    if (!relay) {
      await page.goto(origin);
      await expect(page.getByRole('heading', { name: 'Start an attended session' })).toBeVisible();
      const desktop = info.outputPath('operator.png');
      await page.screenshot({ path: desktop });
      console.log(`Operator screenshot: ${desktop}`);
      await page.setViewportSize({ width: 390, height: 820 });
      const mobile = info.outputPath('operator-mobile.png');
      await page.screenshot({ path: mobile, fullPage: true });
      console.log(`Mobile operator screenshot: ${mobile}`);
      await page.setViewportSize({ width: 1320, height: 980 });
    }
    await create(page, relay);
    const host = await openRole(page, 'Open test host');
    const viewer = await openRole(page, 'Open technician view');
    await expect(host.getByRole('heading', { name: 'Incoming access request' })).toBeHidden();
    expect(await tracks(host)).toEqual([]);
    await request(viewer);
    await expect(host.getByRole('heading', { name: 'Incoming access request' })).toBeVisible();
    await expect(host.getByText('Alex Morgan from 8 West Lab is requesting access to DEMO-PC.')).toBeVisible();
    expect(await tracks(host)).toEqual([]);
    await expect(viewer.locator('#remote-video')).toBeHidden();
    if (!relay) {
      const consent = info.outputPath('host-consent.png');
      await host.screenshot({ path: consent });
      console.log(`Host consent screenshot: ${consent}`);
    }
    await host.getByRole('button', { name: 'Accept access' }).click();
    await connected(host, viewer, relay);
    expect(await tracks(host)).toEqual(['live']);

    const video = viewer.locator('#remote-video');
    const bounds = await video.boundingBox();
    if (!bounds) throw new Error('The rendered picture has no size.');
    await video.click({ position: { x: bounds.width * .47, y: bounds.height * .34 } });
    await expect(host.locator('#document-activity')).toHaveText('Editing line 1');
    await viewer.keyboard.press('a');
    await expect(host.locator('#document-activity')).toHaveText('Line 1 · 25 characters');
    await viewer.keyboard.press('b');
    await expect(host.locator('#document-activity')).toHaveText('Line 1 · 26 characters');
    if (!relay) {
      const live = info.outputPath('viewer-live.png');
      await viewer.screenshot({ path: live, fullPage: true });
      console.log(`Live viewer screenshot: ${live}`);
    }
    await viewer.mouse.wheel(0, 120);
    await expect(host.locator('#document-activity')).toHaveText('Scrolled to line 3');
    await viewer.keyboard.down('Shift');
    await viewer.keyboard.press('Escape');
    await viewer.keyboard.up('Shift');
    await expect(video).not.toBeFocused();
    await (relay ? host : viewer).getByRole('button', { name: 'Stop session' }).click();
    await expect(host.locator('#status-label')).toHaveText('Session ended · confirmed');
    await expect(viewer.locator('#status-label')).toHaveText('Session ended · confirmed');
    await expect(host.locator('#status-detail')).toHaveText(relay
      ? 'You stopped the session. The shared device confirmed its shutdown.'
      : 'The technician stopped the session. The shared device confirmed its shutdown.');
    await expect(viewer.locator('#status-detail')).toHaveText(relay
      ? 'The person at the shared device stopped the session. The shared device confirmed its shutdown.'
      : 'You stopped the session. The shared device confirmed its shutdown.');
    await expect(video).toBeHidden();
    expect(await tracks(host)).toEqual(['ended']);
  });
}

for (const stoppingRole of ['viewer', 'host'] as const) {
  test(`a peer interruption before the ${stoppingRole} Stop notice retains the participant's actual reason`, async ({ page, context }) => {
    await trackCanvas(context);
    await trackControlChannel(context);
    const receivingRole = stoppingRole === 'viewer' ? 'host' : 'viewer';
    const endedOnly = stoppingRole === 'host';
    let holdingTerminal = true;
    let receiverSocket: WebSocketRoute | undefined;
    const terminal: Array<{ type: 'stop' | 'ended'; reason: unknown; payload: string }> = [];
    await context.routeWebSocket('**/ws', route => {
      const signaling = route.connectToServer();
      signaling.onMessage(payload => {
        const text = String(payload);
        const message = JSON.parse(text);
        if (message.type === 'joined' && message.role === receivingRole) {
          receiverSocket = route;
          // Keep the browser socket open so the real terminal frames can be delivered after the RTC event.
          signaling.onClose(() => {});
        }
        if (route === receiverSocket && (message.type === 'stop' || message.type === 'ended')) {
          if (holdingTerminal) { terminal.push({ type: message.type, reason: message.reason, payload: text }); return; }
          if (endedOnly && message.type === 'stop') return;
        }
        route.send(payload);
      });
    });
    await create(page);
    const host = await openRole(page, 'Open test host');
    const viewer = await openRole(page, 'Open technician view');
    await request(viewer);
    await host.getByRole('button', { name: 'Accept access' }).click();
    await connected(host, viewer, false);

    const initiator = stoppingRole === 'host' ? host : viewer;
    const receiver = stoppingRole === 'host' ? viewer : host;
    const peerReason = stoppingRole === 'host' ? 'The person at the shared device stopped the session.' : 'The technician stopped the session.';
    await initiator.getByRole('button', { name: 'Stop session' }).click();
    await expect.poll(() => terminal.some(packet => packet.type === 'stop')).toBe(true);
    const stopPacket = terminal.find(packet => packet.type === 'stop');
    expect(stopPacket?.reason).toBe(`${stoppingRole}_stopped`);
    await receiver.evaluate(() => {
      const channel = Reflect.get(window, 'testControlChannel') as RTCDataChannel;
      channel.dispatchEvent(new Event('close'));
    });
    await expect(receiver.locator('#status-label')).toHaveText('Stopping session');
    await expect(receiver.locator('#status-detail')).toHaveText(/^(The controls lost their connection\.|The peer connection was interrupted\.|The shared video track ended\.) Waiting for the shared device’s receipt\.$/);
    await expect(viewer.locator('#remote-video')).toBeHidden();
    expect(await tracks(host)).toEqual(['ended']);
    if (!receiverSocket) throw new Error('The receiving browser socket was unavailable.');
    if (!endedOnly && stopPacket) {
      receiverSocket.send(stopPacket.payload);
      await expect(receiver.locator('#status-detail')).toHaveText(`${peerReason} Waiting for the shared device’s receipt.`);
    }
    await expect.poll(() => terminal.some(packet => packet.type === 'ended')).toBe(true);
    const receipt = terminal.find(packet => packet.type === 'ended');
    expect(receipt?.reason).toBe(`${stoppingRole}_stopped`);
    if (!receipt) throw new Error('The server did not issue a receipt.');
    holdingTerminal = false;
    receiverSocket.send(receipt.payload);

    await expect(initiator.locator('#status-detail')).toHaveText('You stopped the session. The shared device confirmed its shutdown.');
    await expect(receiver.locator('#status-detail')).toHaveText(`${peerReason} The shared device confirmed its shutdown.`);
  });
}

test('a control channel failure retains its local interruption reason', async ({ page, context }) => {
  await trackCanvas(context);
  await trackControlChannel(context);
  await create(page);
  const host = await openRole(page, 'Open test host');
  const viewer = await openRole(page, 'Open technician view');
  await request(viewer);
  await host.getByRole('button', { name: 'Accept access' }).click();
  await connected(host, viewer, false);
  await viewer.evaluate(() => {
    const channel = Reflect.get(window, 'testControlChannel') as RTCDataChannel;
    channel.close();
  });
  await expect(host.locator('#status-label')).toHaveText('Session ended · confirmed');
  await expect(viewer.locator('#status-label')).toHaveText('Session ended · confirmed');
  await expect(host.locator('#status-detail')).toHaveText(/^(The connection was interrupted\.|The controls lost their connection\.|The peer connection was interrupted\.) The shared device confirmed its shutdown\.$/);
  await expect(viewer.locator('#status-detail')).toHaveText('The controls lost their connection. The shared device confirmed its shutdown.');
  await expect(viewer.locator('#remote-video')).toBeHidden();
  expect(await tracks(host)).toEqual(['ended']);
});

test('local refusal ends without capture and consumed links cannot be used again', async ({ page, context }) => {
  await trackCanvas(context);
  await create(page);
  const host = await openRole(page, 'Open test host');
  const viewer = await openRole(page, 'Open technician view');
  await request(viewer);
  await host.getByRole('button', { name: 'Decline' }).click();
  await expect(viewer.locator('#status-label')).toHaveText('Session ended · confirmed');
  await expect(host.locator('#status-detail')).toHaveText('The person at the device declined this request. The shared device confirmed its shutdown.');
  await expect(viewer.locator('#status-detail')).toHaveText('The person at the device declined this request. The shared device confirmed its shutdown.');
  expect(await tracks(host)).toEqual([]);
  const replay = await openRole(page, 'Open test host');
  await expect(replay.locator('#status-detail')).toContainText('already used');
  expect(await tracks(replay)).toEqual([]);
});

test('a wrong device identity blocks consent before capture', async ({ page, context }) => {
  await trackCanvas(context);
  await context.routeWebSocket('**/ws', route => {
    const server = route.connectToServer();
    server.onMessage(payload => {
      const message = JSON.parse(String(payload));
      if (message.type === 'joined' && message.role === 'host') message.device = 'WRONG-PC';
      route.send(JSON.stringify(message));
    });
  });
  await create(page);
  const host = await openRole(page, 'Open test host');
  await expect(host.locator('#status-detail')).toContainText('verification failed');
  await expect(host.getByRole('button', { name: 'Accept access' })).toBeHidden();
  expect(await tracks(host)).toEqual([]);
});

test('a mismatched peer pin ends an approved session without sending a picture', async ({ page, context }) => {
  await trackCanvas(context);
  await context.routeWebSocket('**/ws', route => {
    const signaling = route.connectToServer();
    let role: string;
    signaling.onMessage(payload => {
      const message = JSON.parse(String(payload));
      if (message.type === 'joined') role = message.role;
      if (message.type === 'lease' && role === 'host') message.offerFingerprint = '00:00';
      route.send(JSON.stringify(message));
    });
  });
  await create(page);
  const host = await openRole(page, 'Open test host');
  const viewer = await openRole(page, 'Open technician view');
  await request(viewer);
  await host.getByRole('button', { name: 'Accept access' }).click();
  await expect(host.locator('#status-detail')).toContainText('verification failed');
  await expect(viewer.locator('#status-label')).toHaveText('Session ended · confirmed');
  await expect(viewer.locator('#status-detail')).toHaveText('The connection was interrupted. The shared device confirmed its shutdown.');
  await expect(viewer.locator('#remote-video')).toBeHidden();
  expect(await tracks(host)).toEqual(['ended']);
});

test('loss of active host signaling stops both peers without inventing a receipt', async ({ page, context }) => {
  await trackCanvas(context);
  let hostSocket: WebSocketRoute | undefined;
  await context.routeWebSocket('**/ws', route => {
    const signaling = route.connectToServer();
    signaling.onMessage(payload => {
      const message = JSON.parse(String(payload));
      if (message.type === 'joined' && message.role === 'host') hostSocket = route;
      route.send(payload);
    });
  });
  await create(page);
  const host = await openRole(page, 'Open test host');
  const viewer = await openRole(page, 'Open technician view');
  await request(viewer);
  await host.getByRole('button', { name: 'Accept access' }).click();
  await connected(host, viewer, false);
  if (!hostSocket) throw new Error('The synthetic host socket was unavailable for the interruption test.');
  await hostSocket.close();
  await expect(host.locator('#status-label')).toHaveText('Session ended · unconfirmed');
  await expect(viewer.locator('#status-label')).toHaveText('Session ended · unconfirmed');
  await expect(host.locator('#status-detail')).toHaveText('The signaling connection closed. A shutdown receipt was unavailable.');
  await expect(viewer.locator('#status-detail')).toHaveText(/^(The shared device lost its signaling connection\.|The controls lost their connection\.|The peer connection was interrupted\.|The shared video track ended\.) A shutdown receipt was unavailable\.$/);
  await expect(viewer.locator('#remote-video')).toBeHidden();
  expect(await tracks(host)).toEqual(['ended']);
});

test('the host lease expires and ends capture while signaling is still available', async ({ page, context }) => {
  await trackCanvas(context);
  await context.routeWebSocket('**/ws', route => {
    const signaling = route.connectToServer();
    let host = false;
    signaling.onMessage(payload => {
      const message = JSON.parse(String(payload));
      if (message.type === 'joined') host = message.role === 'host';
      if (host && message.type === 'lease') {
        if (message.seq === 1) route.send(JSON.stringify({ ...message, ttlMs: 5_000 }));
      } else route.send(payload);
    });
  });
  await create(page);
  const host = await openRole(page, 'Open test host');
  const viewer = await openRole(page, 'Open technician view');
  await request(viewer);
  await host.getByRole('button', { name: 'Accept access' }).click();
  await connected(host, viewer, false);
  await expect(host.locator('#status-label')).toHaveText('Session ended · confirmed');
  await expect(host.locator('#status-detail')).toContainText('grant expired');
  await expect(viewer.locator('#remote-video')).toBeHidden();
  expect(await tracks(host)).toEqual(['ended']);
});

for (const localStop of [false, true]) test(`native mock verifies consent and ${localStop ? 'cleans up after the local Stop receipt' : 'waits for the native Stop receipt'}`, async ({ page, context }) => {
  await trackCanvas(context);
  await create(page);
  const hostLink = await page.getByRole('link', { name: 'Open test host' }).getAttribute('href');
  if (!hostLink) throw new Error('The operator did not issue a host link.');
  const host = await context.newPage();
  // This fake HTTPS WebView origin alone needs permission to reach the loopback test service in Chromium.
  await context.grantPermissions(['local-network-access'], { origin: 'https://frontera-host.invalid' });
  await host.route(/^https:\/\/frontera-host\.invalid\//, async route => {
    const name = new URL(route.request().url()).pathname.slice(1);
    if (!['index.html', 'main.js', 'style.css'].includes(name)) { await route.abort(); return; }
    const response = await fetch(`${origin}/${name}`, { redirect: 'error' });
    await route.fulfill({ status: response.status, contentType: response.headers.get('content-type') ?? undefined,
      body: Buffer.from(await response.arrayBuffer()) });
  });
  await host.addInitScript(() => {
    const listeners = new Map<string, Array<(event: unknown) => void>>();
    const commands: string[] = [];
    let releases = 0;
    const deliver = (type: string, event: unknown) => listeners.get(type)?.forEach(listener => listener(event));
    const message = (data: string) => deliver('message', { data });
    const browser = Reflect.get(window, 'chrome') ?? {};
    Reflect.set(window, 'chrome', browser);
    Object.defineProperty(browser, 'webview', { value: {
      addEventListener(type: string, listener: (event: unknown) => void) {
        listeners.set(type, [...(listeners.get(type) ?? []), listener]);
      },
      postMessage(command: string) {
        commands.push(command);
        if (command === 'consent') queueMicrotask(() => message('accepted 320 200'));
        if (command === 'frame') queueMicrotask(() => {
          const pixels = new Uint8Array(320 * 200 * 4).fill(220);
          deliver('sharedbufferreceived', { getBuffer: () => pixels.buffer });
        });
      },
      releaseBuffer() { releases++; },
    } });
    Object.defineProperty(window, 'testBridge', { value: { commands, releases: () => releases, stopped: () => message('stopped') } });
  });
  await host.goto('https://frontera-host.invalid/index.html');
  await expect(host.getByRole('heading', { name: 'Connect the Windows helper' })).toBeVisible();
  await host.getByLabel('Windows host link').evaluate((input: HTMLInputElement, value) => { input.value = value; }, hostLink);
  await host.getByRole('button', { name: 'Connect' }).click();
  await expect(host.locator('#signal-origin')).toHaveText(origin);
  await expect(host.locator('#status-label')).toHaveText('Waiting for the technician');
  const viewer = await openRole(page, 'Open technician view');
  await request(viewer);
  await expect(host.getByText('The primary Windows display and everything visible on it.')).toBeVisible();
  const commandCount = () => host.evaluate(() => Reflect.get(window, 'testBridge').commands.length as number);
  expect(await commandCount()).toBe(0);
  await host.getByRole('button', { name: 'Accept access' }).click();
  await connected(host, viewer, false);
  const observed = await host.evaluate(() => {
    const bridge = Reflect.get(window, 'testBridge');
    return { commands: bridge.commands as string[], releases: bridge.releases() as number };
  });
  expect(observed.commands[0]).toBe('consent');
  expect(observed.commands[1]).toMatch(/^lease 1 \d+$/);
  expect(observed.commands[2]).toBe('frame');
  expect(observed.releases).toBeGreaterThan(0);
  const video = viewer.locator('#remote-video');
  await expect.poll(() => video.evaluate((element: HTMLVideoElement) => {
    const canvas = document.createElement('canvas');
    const context = canvas.getContext('2d');
    if (!context) return false;
    context.drawImage(element, 0, 0);
    return element.videoWidth === 320 && context.getImageData(20, 20, 1, 1).data[0] >= 180;
  })).toBe(true);
  await video.focus();
  await viewer.keyboard.down('Shift');
  await expect.poll(() => host.evaluate(() => Reflect.get(window, 'testBridge').commands.includes('key 16 1'))).toBe(true);
  await viewer.keyboard.press('Escape');
  await viewer.keyboard.up('Shift');
  await expect.poll(() => host.evaluate(() => Reflect.get(window, 'testBridge').commands.includes('release'))).toBe(true);

  if (!localStop) {
    await viewer.getByRole('button', { name: 'Stop session' }).click();
    await expect(host.locator('#status-label')).toHaveText('Stopping session');
    await expect(viewer.locator('#status-label')).toHaveText('Stopping session');
  }
  const beforeReceipt = await host.evaluate(() => {
    const bridge = Reflect.get(window, 'testBridge');
    const count = bridge.commands.length;
    bridge.stopped();
    return count as number;
  });
  await expect(viewer.locator('#status-label')).toHaveText('Session ended · confirmed');
  expect(await tracks(host)).toEqual(['ended']);
  expect(await commandCount()).toBe(beforeReceipt);
});
