import { expect, test, type Page } from '@playwright/test';
import { createHash } from 'node:crypto';
import { mkdtemp, readFile, rmdir, unlink } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { buildStaffTunnelHost } from '../build-staff-tunnel-host.mjs';
import { HOST_ORIGIN, HOST_PAGE, HOST_SOCKET_META } from '../src/staff-tunnel-host-protocol';

const PIN = 'wss://127.0.0.1:18443';
const VIEWER = 'https://127.0.0.1:19443';
const BUNDLE = 'staff-tunnel-host.js';
const RUN = '0123456789abcdef0123456789abcdef';
const ATTEMPT = '1123456789abcdef0123456789abcdef';
const csp = `default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; connect-src ${PIN}; base-uri 'none'; form-action 'none'`;

interface Fixture {
  receive(wire: unknown, forged?: boolean): void;
  pixels(wire: unknown, forged?: boolean): void;
  readonly posts: string[];
  readonly sockets: string[];
  readonly released: number[];
}

type FixtureWindow = Window & { fixture: Fixture };

let outputDirectory: string;
let bundle: Buffer;
let manifest: { version: number; purpose: string; js_bytes: number; js_sha256: string };

test.beforeAll(async () => {
  outputDirectory = await mkdtemp(join(tmpdir(), 'frontera-staff-host-'));
  manifest = await buildStaffTunnelHost(outputDirectory);
  bundle = await readFile(join(outputDirectory, BUNDLE));
});

test.afterAll(async () => {
  if (!outputDirectory) return;
  await Promise.allSettled([unlink(join(outputDirectory, BUNDLE)), unlink(join(outputDirectory, 'manifest.json'))]);
  await rmdir(outputDirectory);
});

async function useHostPage(page: Page, pins: readonly string[] = [PIN]): Promise<void> {
  await page.addInitScript(() => {
    type EventData = { source: unknown; data?: unknown; additionalData?: unknown; getBuffer?: () => ArrayBuffer };
    const listeners = new Map<string, (event: EventData) => void>();
    const posts: string[] = [];
    const sockets: string[] = [];
    const released: number[] = [];
    const bridge = {
      addEventListener: (kind: string, listener: (event: EventData) => void) => { listeners.set(kind, listener); },
      postMessage: (wire: string) => { posts.push(wire); },
      releaseBuffer: (buffer: ArrayBuffer) => { released.push(buffer.byteLength); },
    };
    Object.defineProperty(window, 'chrome', { value: { webview: bridge } });
    Object.defineProperty(window, 'WebSocket', { value: class SyntheticSocket {
      static readonly OPEN = 1;
      readonly readyState = 0;
      constructor(target: string) { sockets.push(target); }
      close(): void {}
    } });
    (window as FixtureWindow).fixture = {
      posts, sockets, released,
      receive(wire, forged = false) {
        listeners.get('message')?.({ source: forged ? window : bridge, data: wire });
      },
      pixels(wire, forged = false) {
        listeners.get('sharedbufferreceived')?.({
          source: forged ? window : bridge, additionalData: wire, getBuffer: () => new ArrayBuffer(4),
        });
      },
    };
  });
  await page.route(`${HOST_ORIGIN}/**`, async (route) => {
    if (new URL(route.request().url()).pathname === `/${BUNDLE}`) {
      await route.fulfill({ contentType: 'text/javascript; charset=utf-8', body: bundle });
      return;
    }
    const meta = pins.map((pin) => `<meta name="${HOST_SOCKET_META}" content="${pin}">`).join('');
    await route.fulfill({
      contentType: 'text/html; charset=utf-8', headers: { 'content-security-policy': csp },
      body: `<!doctype html><html lang="en"><head><title>Frontera synthetic host</title>${meta}<script src="/${BUNDLE}" defer></script></head><body></body></html>`,
    });
  });
}

async function posts(page: Page): Promise<string[]> {
  return page.evaluate(() => (window as FixtureWindow).fixture.posts);
}

test('builds a standalone smoke bundle under the one MiB embedded resource limit', async () => {
  expect(bundle.length).toBeGreaterThan(0);
  expect(bundle.length).toBeLessThanOrEqual(1024 * 1024);
  expect(bundle.toString('utf8')).not.toMatch(/^[\t ]*\/\/[#@] sourceMappingURL=/m);
  expect(manifest).toEqual({
    version: 2, purpose: 'synthetic-staff-tunnel-host', js_bytes: bundle.length,
    js_sha256: createHash('sha256').update(bundle).digest('hex'),
  });
  expect(JSON.parse(await readFile(join(outputDirectory, 'manifest.json'), 'utf8'))).toEqual(manifest);
});

test('runs the real bundle with a simulated native bridge and synthetic sockets', async ({ page }) => {
  const errors: Error[] = [];
  page.on('pageerror', (error) => errors.push(error));
  await useHostPage(page);
  await page.goto(HOST_PAGE);
  await expect.poll(() => posts(page)).toEqual(['H2 READY']);

  const prepare = `H2 PREPARE ${RUN} ${PIN}`;
  const wrongTarget = prepare.replace('18443', '18444');
  await page.evaluate(({ prepare, wrongTarget }) => {
    const fixture = (window as FixtureWindow).fixture;
    window.postMessage(prepare, window.location.origin);
    fixture.receive(prepare, true);
    fixture.receive(wrongTarget);
    fixture.pixels('malformed', true);
    fixture.pixels('malformed');
  }, { prepare, wrongTarget });
  expect(await posts(page)).toEqual(['H2 READY']);
  expect(await page.evaluate(() => (window as FixtureWindow).fixture.released)).toEqual([4]);
  await page.evaluate((wire) => (window as FixtureWindow).fixture.receive(wire), prepare);
  const prepared = new RegExp(`^H2 PREPARED ${RUN} ([A-Za-z0-9_-]{43}) ([A-Za-z0-9_-]{43})$`);
  await expect.poll(async () => (await posts(page)).at(-1)).toMatch(prepared);
  const keys = (await posts(page)).at(-1)?.match(prepared);
  expect(keys?.[1]).not.toEqual(keys?.[2]);
  expect(await page.evaluate(() => (window as FixtureWindow).fixture.sockets)).toEqual([]);

  const sid = Buffer.alloc(16, 1).toString('base64url');
  const token = (byte: number): string => Buffer.alloc(32, byte).toString('base64url');
  const expiry = await page.evaluate(() => Date.now() + 60_000);
  const begin = `H2 BEGIN ${RUN} HOST ${ATTEMPT} ${sid} ${token(2)} ${token(3)} ${expiry} ${VIEWER} ${PIN} ${token(4)} ${token(5)}`;
  await page.evaluate(({ begin, prepare }) => {
    const fixture = (window as FixtureWindow).fixture;
    fixture.receive(begin.replace('18443', '18444'));
    fixture.receive(prepare);
    fixture.receive(begin);
    fixture.receive(begin);
  }, { begin, prepare });
  expect(await page.evaluate(() => (window as FixtureWindow).fixture.sockets)).toEqual([
    `${PIN}/frontera/v2/control`, `${PIN}/frontera/v2/media`,
  ]);
  await page.evaluate((run) => (window as FixtureWindow).fixture.receive(`H2 STOP ${run}`), RUN);
  const halted = await posts(page);
  const drainMessage = halted.find((message) => message.startsWith('H2 DRAIN '));
  expect(drainMessage).toMatch(new RegExp(`^H2 DRAIN ${RUN} [0-9a-f]{32}$`));
  expect(halted.slice(-2)).toEqual([drainMessage, `H2 ENDED ${RUN} 0`]);
  await page.evaluate((wire) => (window as FixtureWindow).fixture.receive(wire), drainMessage?.replace(' DRAIN ', ' DRAINED '));
  expect(await posts(page)).toHaveLength(4);
  expect(errors).toEqual([]);
});

test('ignores alternate URLs and duplicate or noncanonical native pins', async ({ page }) => {
  await useHostPage(page);
  for (const url of [`${HOST_PAGE}?q=1`, `${HOST_PAGE}#extra`, `${HOST_ORIGIN}/other.html`]) {
    await page.goto(url);
    expect(await posts(page)).toEqual([]);
  }
  await page.unroute(`${HOST_ORIGIN}/**`);
  await useHostPage(page, [PIN, PIN]);
  await page.goto(HOST_PAGE);
  expect(await posts(page)).toEqual([]);
  await page.unroute(`${HOST_ORIGIN}/**`);
  await useHostPage(page, [PIN.replace('18443', '018443')]);
  await page.goto(HOST_PAGE);
  expect(await posts(page)).toEqual([]);
});
