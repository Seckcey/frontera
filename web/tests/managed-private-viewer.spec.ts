import { expect, test, type CDPSession, type JSHandle, type Page, type WebSocketRoute } from '@playwright/test';
import { fileURLToPath } from 'node:url';
import type { RemoteInput } from '../src/input';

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
type ViewerModule = Pick<typeof import('../src/managed-relay'), 'bindManagedRelayViewer' | 'bindManagedEmployeeViewer'>;

// Real window activation needs a window manager, so it is checked only in a dedicated headed mode on the
// isolated X display that FRONTERA_ACTIVATION_DISPLAY names. DISPLAY must select that same display.
const activationDisplay = process.env.FRONTERA_ACTIVATION_DISPLAY;
if (activationDisplay !== undefined && (process.platform !== 'linux' ||
    !/^:\d+(?:\.\d+)?$/.test(activationDisplay) || process.env.DISPLAY !== activationDisplay)) {
  throw new Error('FRONTERA_ACTIVATION_DISPLAY must name the isolated local X display that DISPLAY selects.');
}
const launchArgs = ['--no-proxy-server', '--disable-background-networking', '--host-resolver-rules=MAP * ~NOTFOUND'];

test.use({
  serviceWorkers: 'block', trace: 'off', video: 'off', screenshot: 'off',
  // The dedicated activation mode runs headed and keeps Chromium on the isolated X server, even beside Wayland.
  ...(activationDisplay === undefined ? { launchOptions: { args: launchArgs } }
    : { headless: false, launchOptions: { args: [...launchArgs, '--ozone-platform=x11'] } }),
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
    const inputs: RemoteInput[] = [];
    class LocalChannel extends EventTarget {
      readonly label = 'frontera-input';
      readonly ordered = true;
      readonly maxPacketLifeTime = null;
      readonly maxRetransmits = null;
      readonly readyState = 'open';
      readonly bufferedAmount = 0;
      send(message: string) { inputs.push(JSON.parse(message)); }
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
        canvas.width = 320;
        canvas.height = 180;
        const context = canvas.getContext('2d')!;
        const track = canvas.captureStream(15).getVideoTracks()[0];
        this.track = track;
        this.dispatchEvent(Object.assign(new Event('track'), { track }));
        this.ticker = window.setInterval(() => {
          context.fillStyle = '#2240aa';
          context.fillRect(0, 0, canvas.width, canvas.height);
          context.fillStyle = '#e24638';
          context.fillRect(0, 0, 4, canvas.height);
          context.fillStyle = '#45cf65';
          context.fillRect(0, canvas.height - 4, canvas.width, 4);
        }, 75);
      }
      mutePicture(muted: boolean) { this.track?.dispatchEvent(new Event(muted ? 'mute' : 'unmute')); }
      close() {
        this.connectionState = 'closed';
        clearInterval(this.ticker);
        this.track?.stop();
      }
    }
    Reflect.set(window, 'RTCPeerConnection', LocalPeer);
    Reflect.set(window, 'fixtureRtc', {
      showPicture: () => peer?.showPicture(),
      mutePicture: (muted: boolean) => peer?.mutePicture(muted),
      policy: () => peer?.config.iceTransportPolicy,
      inputs,
    });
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
  function renew(seq: number, ttlMs: number) {
    send({ type: 'lease', id: session, seq, ttlMs, offerFingerprint: offerPin, answerFingerprint: answerPin });
  }
  return {
    overlay, back, status, detail, placeholder, messages, send, renew,
    async start({ path = profiles[profile].path, binding = portalOrigin, trustedIPv4 = relay } = {}) {
      await page.goto(portalOrigin + path);
      await back.focus();
      return await page.evaluate(async ({ profile, binding, trustedIPv4, session, viewerKey, device }) => {
        const isViewerModule = (value: unknown): value is ViewerModule => typeof value === 'object' && value !== null &&
          'bindManagedRelayViewer' in value && typeof value.bindManagedRelayViewer === 'function' &&
          'bindManagedEmployeeViewer' in value && typeof value.bindManagedEmployeeViewer === 'function';
        // Only the browser can resolve this URL, so check the module before using either viewer.
        const viewerURL: string = '/frontera/managed-relay.js';
        const viewer: unknown = await import(viewerURL);
        if (!isViewerModule(viewer)) throw new Error('The built module does not export both portal viewers.');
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
      renew(1, 30_000);
    },
    policy() { return page.evaluate(() => Reflect.get(window, 'fixtureRtc').policy()); },
    showPicture() { return page.evaluate(() => Reflect.get(window, 'fixtureRtc').showPicture()); },
    mutePicture(muted: boolean) { return page.evaluate(value => Reflect.get(window, 'fixtureRtc').mutePicture(value), muted); },
    inputs(): Promise<RemoteInput[]> { return page.evaluate(() => Reflect.get(window, 'fixtureRtc').inputs); },
    clearInputs() { return page.evaluate(() => { Reflect.get(window, 'fixtureRtc').inputs.length = 0; }); },
    stops() { return page.evaluate(() => Reflect.get(window, 'fixtureStops')); },
    noUnexpectedNetwork() { expect(unexpected).toEqual([]); },
  };
}

async function connectedFixture(page: Page, profile: Profile) {
  const f = await fixture(page, profile);
  expect(await f.start()).toBe('started');
  await expect.poll(() => f.messages).toEqual(['join']);
  f.join();
  await f.connect();
  await f.showPicture();
  await expect(f.status).toHaveText('Connected');
  return f;
}

function fullscreenTarget(page: Page) {
  return page.evaluate(() => document.fullscreenElement?.id ?? null);
}

type Fixture = Awaited<ReturnType<typeof fixture>>;
type Picture = { stream: MediaStream; track?: MediaStreamTrack };
const keyDown = { type: 'key', key: 'a', vk: 65, down: true };
const buttonDown = { type: 'button', button: 0, down: true };
const released = [{ type: 'release' }];

function pictureInput(page: Page, f: Fixture) {
  const video = f.overlay.locator('#remote-video');
  const fullscreen = f.overlay.getByRole('button', { name: 'Full screen', exact: true });
  const move = (x: number, y: number) => ({
    type: 'move', x: Math.round(x / 1280 * 65535), y: Math.round(y / 800 * 65535),
  });
  return {
    async enterFullscreen() {
      await fullscreen.click();
      await expect.poll(() => fullscreenTarget(page)).toBe('frontera-managed');
    },
    // Outside full screen the toolbar and window size decide where the picture sits, so aim at the middle of its box.
    async center() {
      const box = (await video.boundingBox())!;
      return { x: box.x + box.width / 2, y: box.y + box.height / 2 };
    },
    async hold({ x, y } = { x: 420, y: 340 }) {
      await f.clearInputs();
      await video.focus();
      await page.mouse.move(x, y);
      await page.mouse.down();
      await page.keyboard.down('a');
      await expect.poll(() => f.inputs()).toEqual(expect.arrayContaining([keyDown, buttonDown]));
      await f.clearInputs();
    },
    async checkRelease() {
      await expect.poll(() => f.inputs()).toEqual(released);
      await page.keyboard.up('a');
      await page.mouse.up();
      expect(await f.inputs()).toEqual(released);
    },
    picture() {
      return video.evaluateHandle((node): Picture => {
        const stream = (node as HTMLVideoElement).srcObject as MediaStream;
        return { stream, track: stream.getVideoTracks()[0] };
      });
    },
    samePicture(original: JSHandle<Picture>) {
      return video.evaluate((node, { stream, track }) => {
        const shown = (node as HTMLVideoElement).srcObject as MediaStream | null;
        return { stream: shown === stream, track: shown?.getVideoTracks()[0] === track, live: track?.readyState === 'live' };
      }, original);
    },
    // A stalled picture keeps its live track, so two frames requested only now must also reach the screen.
    async checkNewFrames(original: JSHandle<Picture>) {
      const frames = await video.evaluate((node, { stream, track }) => {
        const shown = node as HTMLVideoElement;
        const presented: { count: number; original: boolean }[] = [];
        return new Promise<typeof presented>(resolve => {
          let request = 0;
          const finish = () => {
            window.clearTimeout(limit);
            shown.cancelVideoFrameCallback(request);
            resolve(presented);
          };
          const watch = () => {
            request = shown.requestVideoFrameCallback((_now, { presentedFrames }) => {
              const current = shown.srcObject as MediaStream | null;
              presented.push({
                count: presentedFrames,
                original: current === stream && current.getVideoTracks()[0] === track && track?.readyState === 'live',
              });
              if (presented.length < 2) watch();
              else finish();
            });
          };
          const limit = window.setTimeout(finish, 5_000);
          watch();
        });
      }, original);
      expect(frames.map(frame => frame.original), 'Two new frames of the original live track arrive within 5 seconds.')
        .toEqual([true, true]);
      const [first, second] = frames;
      if (frames.length !== 2 || first === undefined || second === undefined) {
        throw new Error('The picture did not present exactly two new frames.');
      }
      expect(second.count).toBeGreaterThan(first.count);
    },
    // New key and pointer input reaches the computer, including at the picture's far edge.
    async resume() {
      await page.mouse.click(420, 340);
      await f.clearInputs();
      await page.keyboard.press('b');
      expect(await f.inputs()).toEqual([
        { type: 'key', key: 'b', vk: 66, down: true },
        { type: 'key', key: 'b', vk: 66, down: false },
      ]);
      await f.clearInputs();
      await page.waitForTimeout(30);
      await page.mouse.move(1230, 750);
      expect(await f.inputs()).toEqual([move(1230, 750)]);
      await f.clearInputs();
      await page.mouse.down();
      await page.waitForTimeout(30);
      await page.mouse.move(1278, 798);
      await page.mouse.up();
      expect(await f.inputs()).toEqual([
        move(1230, 750), buttonDown, move(1278, 798), move(1278, 798),
        { type: 'button', button: 0, down: false },
      ]);
    },
  };
}

// Playwright's own DevTools session emulates focus on every page, which hides real window activation.
// A new session starts with that emulation off and ignores a lone request to disable it, so switch it on
// and then off. Run this after the page's last navigation, because navigation can restore the emulation.
// The emulation also keeps a background tab visible until the session that enabled it turns it off. That session
// is Playwright's own and no public call reaches it, so go through the pinned version's in-process client.
async function withoutFocusEmulation(target: Page) {
  const devtools = await target.context().newCDPSession(target);
  await devtools.send('Emulation.setFocusEmulationEnabled', { enabled: true });
  await devtools.send('Emulation.setFocusEmulationEnabled', { enabled: false });
  const own = Reflect.get(target, '_connection')?.toImpl?.(target)?.delegate?._mainFrameSession?._client;
  if (typeof own?.send !== 'function') throw new Error('This Playwright version does not expose its own page session.');
  await own.send('Emulation.setFocusEmulationEnabled', { enabled: false });
  return devtools;
}

function windowOf(devtools: CDPSession) {
  return devtools.send('Browser.getWindowForTarget');
}

// Records only lifecycle labels for window focus, visibility and full screen changes, marking untrusted events.
function watchActivation(target: Page) {
  return target.evaluate(() => {
    const events: string[] = [];
    Reflect.set(window, 'fixtureActivation', events);
    const note = (event: Event, label: string) => { events.push(event.isTrusted ? label : 'untrusted ' + label); };
    for (const type of ['focus', 'blur']) {
      window.addEventListener(type, event => { if (event.target === window) note(event, type); });
    }
    document.addEventListener('visibilitychange', event => note(event, document.visibilityState));
    document.addEventListener('fullscreenchange', event => note(event, document.fullscreenElement ? 'fullscreen' : 'windowed'));
  });
}

function activation(target: Page) {
  return target.evaluate(() => ({
    events: [...(Reflect.get(window, 'fixtureActivation') as string[])],
    hasFocus: document.hasFocus(),
    visible: document.visibilityState === 'visible',
    fullscreen: document.fullscreenElement !== null,
    pictureActive: document.activeElement?.id === 'remote-video',
  }));
}

function resetActivation(target: Page) {
  return target.evaluate(() => { (Reflect.get(window, 'fixtureActivation') as string[]).length = 0; });
}

test('managed full screen fills the viewport, fits on demand, and maps the drawn picture', async ({ page }) => {
  await page.setViewportSize({ width: 1280, height: 800 });
  const f = await connectedFixture(page, 'staff');
  const video = f.overlay.locator('#remote-video');
  const stage = f.overlay.locator('#video-stage');
  const controls = f.overlay.getByRole('button', { name: 'Controls', exact: true });
  const fit = f.overlay.getByRole('button', { name: 'Fit', exact: true });
  const fill = f.overlay.getByRole('button', { name: 'Fill', exact: true });
  const full = f.overlay.getByRole('button', { name: 'Full screen', exact: true });
  const exit = f.overlay.getByRole('button', { name: 'Exit full screen', exact: true });
  const stop = f.overlay.getByRole('button', { name: 'Stop session' });
  await full.click();
  await expect.poll(() => fullscreenTarget(page)).toBe('frontera-managed');
  const viewport = { x: 0, y: 0, width: 1280, height: 800 };
  await expect.poll(() => stage.boundingBox()).toEqual(viewport);
  await expect.poll(() => video.boundingBox()).toEqual(viewport);
  await expect(video).toHaveCSS('object-fit', 'fill');
  expect(await stage.evaluate(node => [node.scrollWidth, node.scrollHeight])).toEqual([1280, 800]);
  await expect(controls).toBeInViewport();
  await expect(exit).toBeInViewport();
  await expect(stop).toBeInViewport();
  await expect(f.overlay.locator('#managed-toolbar')).toHaveCSS('position', 'absolute');
  const exitPosition = (await exit.boundingBox())!;
  const stopPosition = (await stop.boundingBox())!;

  // Check the browser's actual output includes both the left edge and a simulated taskbar.
  const capture = await page.screenshot({ scale: 'css' });
  const edges = await page.evaluate(async data => {
    const image = new Image();
    image.src = 'data:image/png;base64,' + data;
    await image.decode();
    const canvas = document.createElement('canvas');
    canvas.width = image.width;
    canvas.height = image.height;
    const context = canvas.getContext('2d')!;
    context.drawImage(image, 0, 0);
    return {
      left: context.getImageData(5, 400, 1, 1).data[0],
      bottom: context.getImageData(1274, 795, 1, 1).data[1],
    };
  }, capture.toString('base64'));
  expect(edges.left).toBeGreaterThan(160);
  expect(edges.bottom).toBeGreaterThan(160);
  await page.mouse.click(1, 1);
  await page.mouse.click(1279, 799);
  const normalized = (x: number, y: number, width: number, height: number) => ({
    type: 'move', x: Math.round(x / width * 65535), y: Math.round(y / height * 65535),
  });
  expect(await f.inputs()).toEqual(expect.arrayContaining([
    normalized(1, 1, 1280, 800), normalized(1279, 799, 1280, 800),
  ]));

  await controls.hover();
  await expect(controls).toHaveAttribute('aria-expanded', 'true');
  for (const [button, before] of [[exit, exitPosition], [stop, stopPosition]] as const) {
    const after = (await button.boundingBox())!;
    expect(Math.abs(after.x - before.x)).toBeLessThan(.5);
    expect(Math.abs(after.y - before.y)).toBeLessThan(.5);
  }
  await expect(f.overlay.locator('#managed-device')).toBeVisible();
  await fit.click();
  await expect(fit).toHaveAttribute('aria-pressed', 'true');
  await expect.poll(() => video.boundingBox()).toEqual({ ...viewport, y: 40, height: 720 });
  await expect(video).toHaveCSS('object-fit', 'contain');
  await page.mouse.click(1, 41);
  await f.clearInputs();
  await page.mouse.click(1, 20);
  await page.mouse.wheel(0, 120);
  expect(await f.inputs()).toEqual([]);
  await page.mouse.click(1279, 759);
  expect(await f.inputs()).toContainEqual(normalized(1279, 719, 1280, 720));
  await expect(controls).toHaveAttribute('aria-expanded', 'false');

  await controls.click();
  await expect(controls).toHaveAttribute('aria-expanded', 'true');
  await fill.click();
  await expect(fill).toHaveAttribute('aria-pressed', 'true');
  await expect.poll(() => video.boundingBox()).toEqual(viewport);
  await f.overlay.getByRole('button', { name: 'Move to bottom' }).click();
  await expect(f.overlay.getByRole('button', { name: 'Move to top' })).toBeInViewport();
  expect(await video.evaluate(node => document.elementFromPoint(window.innerWidth / 2, 24) === node)).toBe(true);
  await f.overlay.getByRole('button', { name: 'Move to top' }).click();
  await expect(f.overlay.getByRole('button', { name: 'Move to bottom' })).toBeInViewport();
  await f.overlay.getByRole('button', { name: 'Zoom in' }).click();
  await stage.evaluate(node => node.scrollTo(110, 80));
  await expect.poll(() => video.boundingBox()).toEqual({ x: -110, y: -80, width: 1600, height: 1000 });
  await f.clearInputs();
  await page.mouse.click(501, 417);
  expect(await f.inputs()).toContainEqual(normalized(611, 497, 1600, 1000));

  const toggle = (await controls.boundingBox())!;
  await page.mouse.down();
  await f.clearInputs();
  // Leave the move throttle before dragging an already captured pointer onto the overlay.
  await page.waitForTimeout(30);
  await page.mouse.move(toggle.x + toggle.width / 2, toggle.y + toggle.height / 2);
  await page.mouse.up();
  expect(await f.inputs()).toEqual([{ type: 'button', button: 0, down: false }]);

  await page.keyboard.press('Escape');
  await expect.poll(() => fullscreenTarget(page)).toBeNull();
  await page.setViewportSize({ width: 1200, height: 760 });
  await full.click();
  await expect.poll(() => fullscreenTarget(page)).toBe('frontera-managed');
  await expect.poll(() => video.boundingBox()).toEqual({ x: 0, y: 0, width: 1200, height: 760 });
  await f.clearInputs();
  await page.mouse.click(1199, 759);
  expect(await f.inputs()).toContainEqual(normalized(1199, 759, 1200, 760));
  f.noUnexpectedNetwork();
});

test('Escape exits assigned full screen from the picture, controls and other focus', async ({ page }) => {
  const f = await connectedFixture(page, 'assigned');
  const video = f.overlay.locator('#remote-video');
  const stage = f.overlay.locator('#video-stage');
  const full = f.overlay.getByRole('button', { name: 'Full screen', exact: true });
  const controls = f.overlay.getByRole('button', { name: 'Controls', exact: true });
  const zoom = f.overlay.locator('#zoom-level');
  await f.overlay.getByRole('button', { name: 'Zoom in' }).click();
  await expect(zoom).toHaveText('125%');
  await stage.evaluate(node => node.scrollTo(70, 20));
  const before = await stage.evaluate((node): [number, number] => [node.scrollLeft, node.scrollTop]);
  expect(before[0] + before[1]).toBeGreaterThan(0);

  await full.click();
  await expect.poll(() => fullscreenTarget(page)).toBe('frontera-managed');
  await expect(zoom).toHaveText('100%');
  await video.focus();
  await page.keyboard.down('Shift');
  await page.mouse.move(50, 300);
  await page.mouse.down();
  expect(await f.inputs()).toEqual(expect.arrayContaining([
    { type: 'key', key: 'Shift', vk: 16, down: true }, { type: 'button', button: 0, down: true },
  ]));
  await f.clearInputs();
  await page.keyboard.press('Escape');
  await expect.poll(() => fullscreenTarget(page)).toBeNull();
  await expect(full).toBeFocused();
  await page.keyboard.up('Shift');
  await page.mouse.up();
  expect(await f.inputs()).toEqual([{ type: 'release' }]);
  await expect(zoom).toHaveText('125%');
  expect(await stage.evaluate(node => [node.scrollLeft, node.scrollTop])).toEqual(before);

  await page.keyboard.press('Enter');
  await expect.poll(() => fullscreenTarget(page)).toBe('frontera-managed');
  await controls.focus();
  await expect(controls).toHaveAttribute('aria-expanded', 'true');
  await page.keyboard.press('Tab');
  await expect(f.overlay.getByRole('button', { name: 'Fit', exact: true })).toBeFocused();
  await page.keyboard.press('Escape');
  await expect.poll(() => fullscreenTarget(page)).toBeNull();
  await expect(full).toBeFocused();

  await full.click();
  await expect.poll(() => fullscreenTarget(page)).toBe('frontera-managed');
  await stage.focus();
  await page.keyboard.press('Escape');
  await expect.poll(() => fullscreenTarget(page)).toBeNull();
  await expect(full).toBeFocused();

  await full.click();
  await expect.poll(() => fullscreenTarget(page)).toBe('frontera-managed');
  await page.evaluate(() => document.exitFullscreen());
  await expect(full).toBeFocused();
  await expect(zoom).toHaveText('125%');
  expect(await f.inputs()).toEqual([{ type: 'release' }]);
  expect(f.messages).toEqual(['join', 'offer']);
  expect(await f.stops()).toBe(0);
  f.noUnexpectedNetwork();
});

test('managed viewer releases held input through display changes, then resumes on the same track', async ({ page }) => {
  await page.setViewportSize({ width: 1280, height: 800 });
  const f = await connectedFixture(page, 'staff');
  const viewer = pictureInput(page, f);
  const controls = f.overlay.getByRole('button', { name: 'Controls', exact: true });
  const fit = f.overlay.getByRole('button', { name: 'Fit', exact: true });
  const fill = f.overlay.getByRole('button', { name: 'Fill', exact: true });
  const picture = await viewer.picture();

  await viewer.enterFullscreen();
  await controls.click();
  for (const mode of [fit, fill]) {
    await viewer.hold();
    await mode.focus();
    await page.keyboard.press('Enter');
    await expect(mode).toHaveAttribute('aria-pressed', 'true');
    await viewer.checkRelease();
  }

  await viewer.hold();
  await page.evaluate(() => document.exitFullscreen());
  await expect.poll(() => fullscreenTarget(page)).toBeNull();
  await viewer.checkRelease();

  await viewer.enterFullscreen();
  await viewer.hold();
  await page.keyboard.press('Escape');
  await expect.poll(() => fullscreenTarget(page)).toBeNull();
  await viewer.checkRelease();

  await expect(f.status).toHaveText('Connected');
  expect(await viewer.samePicture(picture)).toEqual({ stream: true, track: true, live: true });
  await viewer.enterFullscreen();
  await viewer.resume();
  expect(f.messages).toEqual(['join', 'offer']);
  expect(await f.stops()).toBe(0);
  f.noUnexpectedNetwork();
});

test.describe('managed viewer window activation', () => {
  test.skip(activationDisplay === undefined,
    'Needs the dedicated headed mode: set FRONTERA_ACTIVATION_DISPLAY to the isolated X display that DISPLAY names.');

  test('another active window releases held input once while the viewer stays visible, then the same stream resumes', async ({ page, browser }) => {
    await page.setViewportSize({ width: 1280, height: 800 });
    // A second context always opens its own browser window, so the viewer never becomes a background tab here.
    const elsewhere = await browser.newContext();
    try {
      const other = await elsewhere.newPage();
      const f = await connectedFixture(page, 'staff');
      const viewer = pictureInput(page, f);
      const picture = await viewer.picture();
      const viewerDevtools = await withoutFocusEmulation(page);
      const otherDevtools = await withoutFocusEmulation(other);
      expect((await windowOf(otherDevtools)).windowId).not.toBe((await windowOf(viewerDevtools)).windowId);
      await watchActivation(page);
      await watchActivation(other);
      const windows = async () => ({
        viewer: { ...(await activation(page)), minimized: (await windowOf(viewerDevtools)).bounds.windowState === 'minimized' },
        other: await activation(other),
      });
      const viewerState = (events: string[], hasFocus: boolean) =>
        ({ events, hasFocus, visible: true, fullscreen: true, pictureActive: true, minimized: false });
      const otherState = (events: string[], hasFocus: boolean) =>
        ({ events, hasFocus, visible: true, fullscreen: false, pictureActive: false });

      // Activate the viewer window through the window manager and prove it holds focus and input before leaving.
      await page.bringToFront();
      await expect.poll(async () => {
        const state = await windows();
        return [state.viewer.hasFocus, state.other.hasFocus];
      }, { message: 'The window manager activates the viewer window.' }).toEqual([true, false]);
      await viewer.enterFullscreen();
      await viewer.hold();
      await resetActivation(page);
      await resetActivation(other);
      expect({ ...(await windows()), inputs: await f.inputs() }).toEqual({
        viewer: viewerState([], true), other: otherState([], false), inputs: [],
      });

      // Stay in the other window for longer than one lease while the computer keeps renewing it.
      f.renew(2, 8_000);
      const leftAt = Date.now();
      await other.bringToFront();
      const away = { viewer: viewerState(['blur'], false), other: otherState(['focus'], true), inputs: released };
      await expect.poll(async () => ({ ...(await windows()), inputs: await f.inputs() }), {
        message: 'Only the other window has focus, and the visible viewer released held input once.',
      }).toEqual(away);
      for (let sequence = 3; sequence <= 5; ++sequence) {
        await page.waitForTimeout(3_000);
        f.renew(sequence, 8_000);
      }
      expect(Date.now() - leftAt).toBeGreaterThan(8_000);
      expect({ ...(await windows()), inputs: await f.inputs() }).toEqual(away);
      await expect(f.status).toHaveText('Connected');

      // Raising the viewer can bring the real pointer back over the picture, which it reports as a move.
      const held = async () => (await f.inputs()).filter(input => input.type !== 'move');
      await page.bringToFront();
      await expect.poll(async () => ({ ...(await windows()), held: await held() }), {
        message: 'Only the viewer window has focus again, and no held input returned.',
      }).toEqual({ viewer: viewerState(['blur', 'focus'], true), other: otherState(['focus', 'blur'], false), held: released });
      f.renew(6, 30_000);
      await page.keyboard.up('a');
      await page.mouse.up();
      expect(await held()).toEqual(released);
      await expect(f.status).toHaveText('Connected');
      expect(await viewer.samePicture(picture)).toEqual({ stream: true, track: true, live: true });
      await viewer.checkNewFrames(picture);
      await viewer.resume();
      expect(f.messages).toEqual(['join', 'offer']);
      expect(await f.stops()).toBe(0);
      f.noUnexpectedNetwork();
    } finally {
      await elsewhere.close();
    }
  });

  test('another active tab hides the viewer and releases held input once, then the same stream resumes', async ({ page }) => {
    await page.setViewportSize({ width: 1280, height: 800 });
    const f = await connectedFixture(page, 'staff');
    const viewer = pictureInput(page, f);
    const picture = await viewer.picture();
    // A page in the viewer's own context opens as a second tab of its window, so activating that tab hides the viewer.
    const other = await page.context().newPage();
    const viewerDevtools = await withoutFocusEmulation(page);
    const otherDevtools = await withoutFocusEmulation(other);
    expect((await windowOf(otherDevtools)).windowId).toBe((await windowOf(viewerDevtools)).windowId);
    await watchActivation(page);
    await watchActivation(other);
    // The browser does not promise whether focus or visibility changes first, so compare their events in name order.
    const hides = ['blur', 'hidden'];
    const shows = ['focus', 'visible'];
    const tab = async (target: Page) => {
      const state = await activation(target);
      return { ...state, events: state.events.sort() };
    };
    const tabs = async () => ({
      viewer: await tab(page), other: await tab(other), messages: f.messages, stops: await f.stops(),
    });
    const expectedTabs = (viewerEvents: string[], otherEvents: string[], viewerInFront: boolean) => ({
      viewer: { events: viewerEvents, hasFocus: viewerInFront, visible: viewerInFront, fullscreen: false, pictureActive: true },
      other: { events: otherEvents, hasFocus: !viewerInFront, visible: !viewerInFront, fullscreen: false, pictureActive: false },
      messages: ['join', 'offer'], stops: 0,
    });

    // Return the viewer to the front and prove it holds focus and input before leaving.
    await page.bringToFront();
    await expect.poll(async () => {
      const state = await tabs();
      return [state.viewer.hasFocus, state.viewer.visible, state.other.hasFocus, state.other.visible];
    }, { message: 'Only the viewer tab is visible and focused.' }).toEqual([true, true, false, false]);
    await viewer.hold(await viewer.center());
    await resetActivation(page);
    await resetActivation(other);
    expect({ ...(await tabs()), inputs: await f.inputs() }).toEqual({ ...expectedTabs([], [], true), inputs: [] });

    // Stay in the other tab for longer than one lease while the computer keeps renewing it.
    f.renew(2, 8_000);
    const leftAt = Date.now();
    await other.bringToFront();
    const away = { ...expectedTabs(hides, shows, false), inputs: released };
    await expect.poll(async () => ({ ...(await tabs()), inputs: await f.inputs() }), {
      message: 'Only the other tab is visible and focused, and the hidden viewer released held input once.',
    }).toEqual(away);
    for (let sequence = 3; sequence <= 5; ++sequence) {
      await page.waitForTimeout(3_000);
      f.renew(sequence, 8_000);
    }
    expect(Date.now() - leftAt).toBeGreaterThan(8_000);
    expect({ ...(await tabs()), inputs: await f.inputs() }).toEqual(away);
    await expect(f.status).toHaveText('Connected');

    // Showing the viewer can bring the real pointer back over the picture, which it reports as a move.
    const held = async () => (await f.inputs()).filter(input => input.type !== 'move');
    await resetActivation(page);
    await resetActivation(other);
    await page.bringToFront();
    await expect.poll(async () => ({ ...(await tabs()), held: await held() }), {
      message: 'Only the viewer tab is visible and focused again, and no held input returned.',
    }).toEqual({ ...expectedTabs(shows, hides, true), held: released });
    f.renew(6, 30_000);
    await page.keyboard.up('a');
    await page.mouse.up();
    expect(await held()).toEqual(released);
    await expect(f.status).toHaveText('Connected');
    expect(await viewer.samePicture(picture)).toEqual({ stream: true, track: true, live: true });
    await viewer.checkNewFrames(picture);

    // The shared typing and pointer check expects the picture to fill the screen.
    await viewer.enterFullscreen();
    await viewer.resume();
    expect(f.messages).toEqual(['join', 'offer']);
    expect(await f.stops()).toBe(0);
    f.noUnexpectedNetwork();
  });
});

for (const [event, detail] of [
  ['pagehide', 'This page was closed.'],
  ['freeze', 'The browser suspended this page.'],
  ['expired lease', 'The session grant expired.'],
] as const) {
  test('managed viewer continues to stop on ' + event, async ({ page }) => {
    const f = await connectedFixture(page, 'staff');
    if (event === 'pagehide') await page.evaluate(() => window.dispatchEvent(new PageTransitionEvent('pagehide')));
    else if (event === 'freeze') await page.evaluate(() => document.dispatchEvent(new Event('freeze')));
    else f.renew(2, 350);
    await expect.poll(() => f.messages).toEqual(['join', 'offer', 'interrupt']);
    await expect(f.detail).toContainText(detail);
    f.send({ type: 'ended', confirmed: false });
    await expect(f.detail).toContainText('did not confirm');
    expect(await f.stops()).toBe(1);
    f.noUnexpectedNetwork();
  });
}

test('managed full screen preserves windowed zoom on denial and leaves on picture loss or Stop', async ({ page }) => {
  const f = await connectedFixture(page, 'staff');
  const full = f.overlay.getByRole('button', { name: 'Full screen', exact: true });
  const zoom = f.overlay.locator('#zoom-level');
  await f.overlay.getByRole('button', { name: 'Zoom out' }).click();
  await expect(zoom).toHaveText('75%');
  await f.overlay.evaluate(root => {
    root.requestFullscreen = () => Promise.reject(new DOMException('Fixture denied full screen', 'NotAllowedError'));
  });
  await full.click();
  await expect(f.overlay.locator('#fullscreen-notice')).toHaveText('Full screen is unavailable in this browser.');
  expect(await fullscreenTarget(page)).toBeNull();
  await expect(zoom).toHaveText('75%');
  await f.overlay.evaluate(root => { Reflect.deleteProperty(root, 'requestFullscreen'); });

  await full.click();
  await expect.poll(() => fullscreenTarget(page)).toBe('frontera-managed');
  await f.mutePicture(true);
  await expect.poll(() => fullscreenTarget(page)).toBeNull();
  await expect(full).toBeHidden();
  expect(await f.stops()).toBe(0);
  await f.mutePicture(false);
  await expect(full).toBeVisible();
  expect(await fullscreenTarget(page)).toBeNull();
  await expect(zoom).toHaveText('75%');
  await expect(f.overlay.locator('#fullscreen-notice')).toBeHidden();

  await full.click();
  await expect.poll(() => fullscreenTarget(page)).toBe('frontera-managed');
  await f.overlay.getByRole('button', { name: 'Stop session' }).click();
  await expect.poll(() => fullscreenTarget(page)).toBeNull();
  await expect.poll(() => f.messages).toEqual(['join', 'offer', 'stop']);
  f.send({ type: 'ended', reason: 'viewer_stopped', confirmed: true });
  await expect(f.back).toBeFocused();
  expect(await f.stops()).toBe(1);
  f.noUnexpectedNetwork();
});

test.describe('managed full screen on touch', () => {
  test.use({ hasTouch: true, viewport: { width: 320, height: 568 } });
  test('keeps Fit, Fill, Exit and Stop within reach', async ({ page }) => {
    const f = await connectedFixture(page, 'assigned');
    const controls = f.overlay.getByRole('button', { name: 'Controls', exact: true });
    const fit = f.overlay.getByRole('button', { name: 'Fit', exact: true });
    const fill = f.overlay.getByRole('button', { name: 'Fill', exact: true });
    const fullscreen = f.overlay.getByRole('button', { name: 'Full screen', exact: true });
    const exit = f.overlay.getByRole('button', { name: 'Exit full screen' });
    await fullscreen.tap();
    await expect.poll(() => fullscreenTarget(page)).toBe('frontera-managed');
    await expect(controls).toHaveAttribute('aria-expanded', 'false');
    await controls.tap();
    await expect(controls).toHaveAttribute('aria-expanded', 'true');
    await expect(fit).toBeInViewport({ ratio: 1 });
    await expect(fill).toBeInViewport({ ratio: 1 });
    await expect(exit).toBeInViewport({ ratio: 1 });
    await expect(f.overlay.getByRole('button', { name: 'Stop session' })).toBeInViewport({ ratio: 1 });
    await fit.tap();
    await expect(fit).toHaveAttribute('aria-pressed', 'true');
    await fill.tap();
    await expect(fill).toHaveAttribute('aria-pressed', 'true');
    await controls.tap();
    await expect(controls).toHaveAttribute('aria-expanded', 'false');
    await exit.tap();
    await expect.poll(() => fullscreenTarget(page)).toBeNull();
    await expect(fullscreen).toBeFocused();
    expect(await f.inputs()).toEqual([]);
    f.noUnexpectedNetwork();
  });
});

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
