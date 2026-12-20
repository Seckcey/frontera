import { expect, test, type Page, type Route } from '@playwright/test';
import { build, type Plugin } from 'esbuild';
import { createHash } from 'node:crypto';
import { existsSync } from 'node:fs';
import { readdir, readFile } from 'node:fs/promises';
import { dirname, join } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const specDir = dirname(fileURLToPath(import.meta.url));
const candidateWebRoot = dirname(specDir);
const isNestedLayout = existsSync(join(candidateWebRoot, 'src', 'staff-tunnel-viewer.ts'));
const webRoot = isNestedLayout ? candidateWebRoot : specDir;
const srcDir = isNestedLayout ? join(candidateWebRoot, 'src') : specDir;

const TEST_ORIGIN = 'https://viewer.staff.test';
const ENDPOINT_URL = `${TEST_ORIGIN}/frontera-v2.php`;
const JS_URL = `${TEST_ORIGIN}/frontera-v2-js.php`;
const CSS_URL = `${TEST_ORIGIN}/frontera-v2-css.php`;

const VALID_CSRF = 'csrf_7f3a9d12e4b801c6a5209f8431b7d2e0';
const VALID_HANDLE = '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef';
const FAKE_KX = 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAE';
const FAKE_SIGN = 'BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBM';

// True production CSP (no unsafe-inline, no unsafe-eval).
const PRODUCTION_CSP = [
  "default-src 'none'",
  "script-src 'self' 'wasm-unsafe-eval'",
  "style-src 'self'",
  "connect-src 'self'",
  "base-uri 'none'",
  "form-action 'self'",
].join('; ');

// Blocks all inline scripts and inline styles while allowing Playwright page.evaluate() to drive the injected fake transport.
const HARNESS_NO_INLINE_CSP = [
  "default-src 'none'",
  "script-src 'self' 'wasm-unsafe-eval' 'unsafe-eval'",
  "style-src 'self'",
  "connect-src 'self'",
  "base-uri 'none'",
  "form-action 'self'",
].join('; ');

interface CapturedPost {
  readonly action: string | null;
  readonly csrf: string | null;
  readonly handle: string | null;
  readonly kx: string | null;
  readonly sign: string | null;
  readonly keys: readonly string[];
  readonly accept: string | null;
  readonly contentType: string | null;
  readonly url: string;
  readonly timestampMs: number;
}

interface FakeHarnessSummary {
  readonly prepareCalls: number;
  readonly disposeCalls: number;
  readonly startCalls: number;
  readonly stopCalls: number;
  readonly sentInputs: ReadonlyArray<Record<string, unknown>>;
  readonly bitmapsCreated: number;
  readonly bitmapsClosed: number;
  readonly lastPresentSyncDraw: boolean;
  readonly lastPresentCalled: boolean;
  readonly startedBootstrap: Record<string, unknown> | null;
}

function syntheticViewerHtml(options?: {
  readonly deviceName?: string;
  readonly csrf?: string;
  readonly handle?: string;
  readonly payloadMark?: string;
  readonly pilot?: boolean;
}): string {
  const device = options?.deviceName ?? 'FINANCE-WS-04';
  const csrf = options?.csrf ?? VALID_CSRF;
  const handle = options?.handle ?? VALID_HANDLE;
  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Remote Viewer</title>
  <link rel="stylesheet" href="/frontera-v2-css.php">
  <script src="/frontera-v2-js.php" defer></script>
</head>
<body>
  <div id="ft-root"${options?.pilot ? ' data-direct-browser="Edge/120.0.1.2" data-direct-pair="' + 'ad'.repeat(32) + '"' : ''}${options?.payloadMark === undefined ? '' : ` data-payload="${options.payloadMark}"`}>
    <header>
      <h1 id="ft-device">${device}</h1>
      <p id="ft-status" role="status">Initializing…</p>
      <button id="ft-fullscreen" type="button" disabled>Fullscreen</button>
      <form id="ft-form" method="post" action="/frontera-v2.php">
        <input type="hidden" name="csrf" value="${csrf}">
        <input type="hidden" name="handle" value="${handle}">
        <button id="ft-stop" type="submit" name="action" value="stop">Stop session</button>
      </form>
      <a id="ft-back" href="/computers.php">Back to computer</a>
    </header>
    <main>
      <canvas id="ft-screen" hidden></canvas>
    </main>
  </div>
</body>
</html>`;
}

function sampleBootstrap(): Record<string, unknown> {
  return {
    role: 'viewer',
    sid: 'CCCCCCCCCCCCCCCCCCCCCC',
    binding: 'DDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDD',
    purpose: 'staff',
    viewerOrigin: TEST_ORIGIN,
    hostOrigin: 'https://host.staff.test',
    sourceOrigin: TEST_ORIGIN,
    socketTarget: 'wss://viewer.staff.test',
    authorityPublicKey: 'EEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEE',
    hardExpiryMs: Date.now() + 300_000,
    tickets: {
      control: 'FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFE',
      media: 'GGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGG',
    },
  };
}

function parseCapturedPost(route: Route): CapturedPost {
  const req = route.request();
  const body = req.postData() ?? '';
  const params = new URLSearchParams(body);
  const keys = Array.from(params.keys());
  return {
    action: params.get('action'),
    csrf: params.get('csrf'),
    handle: params.get('handle'),
    kx: params.get('kx'),
    sign: params.get('sign'),
    keys,
    accept: req.headers()['accept'] ?? null,
    contentType: req.headers()['content-type'] ?? null,
    url: req.url(),
    timestampMs: Date.now(),
  };
}

async function buildFakeTransportBundle(options?: {
  readonly initialHoldPrepare?: boolean;
}): Promise<{ js: string; css: string }> {
  const holdPrepLiteral = options?.initialHoldPrepare === true ? 'true' : 'false';
  const fakeTunnelSource = `
    const state = {
      holdPrepare: ${holdPrepLiteral},
      failPrepare: false,
      failStart: false,
      holdBitmapDecode: false,
      prepareCalls: 0,
      disposeCalls: 0,
      startCalls: 0,
      stopCalls: 0,
      canSendInput: false,
      firstFrameReady: false,
      tunnelState: 'joining',
      sentInputs: [],
      sentConsole: [],
      bitmapsCreated: 0,
      bitmapsClosed: 0,
      lastPresentSyncDraw: false,
      lastPresentCalled: false,
      startedBootstrap: null,
      callbacks: null,
      pendingPrepareResolvers: [],
      pendingBitmapResolvers: [],
    };

    const origCreateImageBitmap = globalThis.createImageBitmap.bind(globalThis);
    globalThis.createImageBitmap = async function (...args) {
      if (state.holdBitmapDecode) {
        await new Promise((resolve) => {
          state.pendingBitmapResolvers.push(resolve);
        });
      }
      const bmp = await origCreateImageBitmap(...args);
      state.bitmapsCreated += 1;
      let closed = false;
      const origClose = bmp.close.bind(bmp);
      bmp.close = () => {
        if (!closed) {
          closed = true;
          state.bitmapsClosed += 1;
        }
        origClose();
      };
      return bmp;
    };

    function makePrepared() {
      let disposed = false;
      let started = false;
      return Object.freeze({
        kx: '${FAKE_KX}',
        sign: '${FAKE_SIGN}',
        dispose() {
          disposed = true;
          state.disposeCalls += 1;
        },
        start(bootstrap, callbacks) {
          if (disposed || started) {
            throw new Error('Prepared tunnel already consumed or disposed');
          }
          started = true;
          state.startCalls += 1;
          if (state.failStart) {
            throw new Error('Rejected invalid bootstrap');
          }
          state.startedBootstrap = bootstrap;
          state.callbacks = callbacks ?? {};
          state.tunnelState = 'joining';
          const session = Object.freeze({
            role: 'viewer',
            get state() {
              return state.tunnelState;
            },
            getSnapshot() {
              return Object.freeze({
                role: 'viewer',
                state: state.tunnelState,
                manifestDigest: 'fake-digest',
                localLeaseSeq: 1,
                peerLeaseSeq: 1,
                localLeaseRemainingMs: 2500,
                peerLeaseRemainingMs: 2500,
                firstFrameReady: state.firstFrameReady,
                canSendFrame: false,
                canSendInput: state.canSendInput && state.firstFrameReady && state.tunnelState === 'active',
                end: null,
              });
            },
            stop() {
              state.stopCalls += 1;
              state.canSendInput = false;
              state.tunnelState = 'stopped';
              if (state.callbacks && typeof state.callbacks.onCleanup === 'function') {
                state.callbacks.onCleanup();
              }
            },
            sendFrame() {
              return false;
            },
            sendInput(input) {
              if (!state.canSendInput || !state.firstFrameReady || state.tunnelState !== 'active') {
                return false;
              }
              state.sentInputs.push(input);
              return true;
            },
            sendConsole(message) {
              if (state.tunnelState !== 'active') return false;
              state.sentConsole.push(message);
              return true;
            },
            present() {
              return true;
            },
          });
          return session;
        },
      });
    }

    export async function prepareTunnel(role) {
      if (role !== 'viewer') {
        throw new Error('Expected viewer role');
      }
      state.prepareCalls += 1;
      if (state.holdPrepare) {
        await new Promise((resolve) => {
          state.pendingPrepareResolvers.push(resolve);
        });
      }
      if (state.failPrepare) {
        throw new Error('Simulated key preparation failure');
      }
      return makePrepared();
    }

    globalThis.__ftFakeTransport = {
      configure(opts) {
        Object.assign(state, opts);
      },
      releasePrepare() {
        const list = state.pendingPrepareResolvers.splice(0);
        for (const resolve of list) resolve();
      },
      releaseBitmapDecode() {
        const list = state.pendingBitmapResolvers.splice(0);
        for (const resolve of list) resolve();
      },
      activate(allowInput = true) {
        state.tunnelState = 'active';
        state.canSendInput = allowInput;
        if (state.callbacks && typeof state.callbacks.onActive === 'function') {
          state.callbacks.onActive();
        }
      },
      setCanSendInput(allow) {
        state.canSendInput = Boolean(allow);
      },
      async makeQuadrantJpeg(width, height) {
        const off = document.createElement('canvas');
        off.width = width;
        off.height = height;
        const ctx = off.getContext('2d');
        const hw = Math.floor(width / 2);
        const hh = Math.floor(height / 2);
        ctx.fillStyle = '#e02020';
        ctx.fillRect(0, 0, hw, hh);
        ctx.fillStyle = '#20c040';
        ctx.fillRect(hw, 0, width - hw, hh);
        ctx.fillStyle = '#2050e0';
        ctx.fillRect(0, hh, hw, height - hh);
        ctx.fillStyle = '#f0d020';
        ctx.fillRect(hw, hh, width - hw, height - hh);
        const blob = await new Promise((resolve) => off.toBlob(resolve, 'image/jpeg', 0.92));
        const buf = await blob.arrayBuffer();
        return Array.from(new Uint8Array(buf));
      },
      async pushFrameBytes(byteArray, options = {}) {
        const jpeg = new Uint8Array(byteArray);
        let paintAllowed = options.initialCanPaint !== false;
        const presentAccepts = options.presentResult !== false;
        state.lastPresentSyncDraw = false;
        state.lastPresentCalled = false;

        const frameObj = Object.freeze({
          frameId: options.frameId || 'frame-1',
          sequence: options.sequence || 1,
          peerLeaseSequence: 1,
          jpeg,
          canPaint() {
            return paintAllowed && state.tunnelState === 'active';
          },
          present(paint) {
            state.lastPresentCalled = true;
            if (!paintAllowed || state.tunnelState !== 'active') {
              return false;
            }
            const ok = paint();
            if (ok !== true) {
              return false;
            }
            const screen = document.getElementById('ft-screen');
            if (screen instanceof HTMLCanvasElement && screen.width > 0 && screen.height > 0) {
              const ctx = screen.getContext('2d');
              const sample = ctx ? ctx.getImageData(2, 2, 1, 1).data : null;
              state.lastPresentSyncDraw = Boolean(sample && sample[3] === 255 && screen.hidden === true);
            }
            if (!presentAccepts) {
              return false;
            }
            state.firstFrameReady = true;
            return true;
          },
        });

        const promise = state.callbacks.onFrame(frameObj);
        if (options.revokeWhileDecoding) {
          paintAllowed = false;
          const list = state.pendingBitmapResolvers.splice(0);
          for (const resolve of list) resolve();
        }
        await promise;
      },
      console(message) {
        state.callbacks.staffConsole.onMessage(message);
      },
      renewed(delay) { state.callbacks.staffConsole.onRenewed(performance.now(), delay); },
      pilotEligible: () => state.callbacks?.staffConsole?.profile?.qualified() === true,
      routeScreen(route, generation) {
        state.callbacks.staffConsole.direct.screen({ op:'screen', generation, mapping:1, kind:'ordinary',
          coverage:'local', width:640, height:400, control:true }, route);
      },
      consoleMoves: () => state.sentConsole.flatMap((it) => it.input?.type === 'move' ? [it.input] : []),
      consoleSent: () => state.sentConsole.map((it) => it.op + (it.input ? ' ' + it.input.type : '')),
      plainPictures: () => typeof state.callbacks.onFrame === 'function',
      emitCleanup(trigger, renewal, numbers) {
        if (state.callbacks?.staffViewer) state.callbacks.onCleanup(trigger, renewal, numbers);
      },
      emitEnd(endStatus) {
        state.canSendInput = false;
        state.tunnelState = endStatus.state;
        if (state.callbacks && typeof state.callbacks.onEnd === 'function') {
          state.callbacks.onEnd(endStatus);
        }
      },
      clearInputs() {
        state.sentInputs.length = 0;
      },
      summary() {
        return {
          prepareCalls: state.prepareCalls,
          disposeCalls: state.disposeCalls,
          startCalls: state.startCalls,
          stopCalls: state.stopCalls,
          sentInputs: state.sentInputs.slice(),
          bitmapsCreated: state.bitmapsCreated,
          bitmapsClosed: state.bitmapsClosed,
          lastPresentSyncDraw: state.lastPresentSyncDraw,
          lastPresentCalled: state.lastPresentCalled,
          startedBootstrap: state.startedBootstrap,
        };
      },
    };
  `;

  const fakePlugin: Plugin = {
    name: 'fake-staff-tunnel-client',
    setup(pluginBuild) {
      pluginBuild.onResolve({ filter: /^\.\/tunnel-client$/ }, (args) => {
        if (args.importer.endsWith('staff-tunnel-viewer.ts')) {
          return { path: 'fake-tunnel-client', namespace: 'test-fake' };
        }
        return null;
      });
      pluginBuild.onLoad({ filter: /^fake-tunnel-client$/, namespace: 'test-fake' }, () => {
        return { contents: fakeTunnelSource, loader: 'ts' };
      });
    },
  };

  const jsResult = await build({
    entryPoints: [join(srcDir, 'staff-tunnel-viewer.ts')],
    bundle: true,
    write: false,
    platform: 'browser',
    format: 'iife',
    target: 'es2022',
    sourcemap: false,
    legalComments: 'none',
    plugins: [fakePlugin],
  });

  const cssResult = await build({
    entryPoints: [join(srcDir, 'staff-tunnel-viewer.css')],
    bundle: true,
    write: false,
    target: 'es2022',
    sourcemap: false,
    legalComments: 'none',
  });

  const jsOut = jsResult.outputFiles[0];
  const cssOut = cssResult.outputFiles[0];
  if (!jsOut || !cssOut) {
    throw new Error('Failed to build test bundle');
  }
  return { js: jsOut.text, css: cssOut.text };
}

let realBundleJs = '';
let realBundleCss = '';
let fakeBundleJs = '';
let fakeBundleHoldPrepJs = '';
let fakeBundleCss = '';

test.beforeAll(async () => {
  const buildModuleUrl = pathToFileURL(join(webRoot, 'build-staff-tunnel.mjs')).href;
  const mod = (await import(buildModuleUrl)) as {
    buildStaffTunnel?: () => Promise<Record<string, unknown>>;
  };
  if (typeof mod.buildStaffTunnel === 'function') {
    await mod.buildStaffTunnel();
  }

  const outDir = join(webRoot, 'dist-staff-tunnel');
  realBundleJs = await readFile(join(outDir, 'viewer.js'), 'utf8');
  realBundleCss = await readFile(join(outDir, 'viewer.css'), 'utf8');

  const [fakeNormal, fakeHoldPrep] = await Promise.all([
    buildFakeTransportBundle({ initialHoldPrepare: false }),
    buildFakeTransportBundle({ initialHoldPrepare: true }),
  ]);
  fakeBundleJs = fakeNormal.js;
  fakeBundleHoldPrepJs = fakeHoldPrep.js;
  fakeBundleCss = fakeNormal.css;
});

async function getHarnessSummary(page: Page): Promise<FakeHarnessSummary> {
  return page.evaluate(() => {
    const h = (globalThis as unknown as { __ftFakeTransport: { summary: () => FakeHarnessSummary } })
      .__ftFakeTransport;
    return h.summary();
  });
}

test('packaging outputs self-contained ES2022 bundle, digest manifest, strict CSP compliance and zero backdoors', async ({
  page,
}) => {
  const outDir = join(webRoot, 'dist-staff-tunnel');
  const files = (await readdir(outDir)).sort();
  expect(files).toEqual(['manifest.json', 'viewer.css', 'viewer.js']);

  const [jsBytes, cssBytes, manifestRaw] = await Promise.all([
    readFile(join(outDir, 'viewer.js')),
    readFile(join(outDir, 'viewer.css')),
    readFile(join(outDir, 'manifest.json'), 'utf8'),
  ]);

  const manifest = JSON.parse(manifestRaw) as Record<string, unknown>;
  expect(Object.keys(manifest).sort()).toEqual(['css_sha256', 'js_sha256', 'version']);
  expect(manifest.version).toBe(2);

  const expectedJsHash = createHash('sha256').update(jsBytes).digest('hex').toLowerCase();
  const expectedCssHash = createHash('sha256').update(cssBytes).digest('hex').toLowerCase();
  expect(manifest.js_sha256).toBe(expectedJsHash);
  expect(manifest.css_sha256).toBe(expectedCssHash);
  expect(manifest.js_sha256).toMatch(/^[0-9a-f]{64}$/);
  expect(manifest.css_sha256).toMatch(/^[0-9a-f]{64}$/);

  expect(realBundleJs).not.toContain('sourceMappingURL');
  expect(realBundleCss).not.toContain('sourceMappingURL');
  expect(realBundleJs).not.toContain('__ftFakeTransport');
  expect(realBundleJs).not.toContain('qualifiedFronteraProfile');
  for (const kind of ['frontera_console_v2','frontera_console_v3']) expect(realBundleJs).toContain(kind);
  expect(realBundleJs).not.toMatch(/\bimport\s*\(/);
  expect(realBundleCss).not.toMatch(/@import\b|url\s*\(/i);

  const posts: CapturedPost[] = [];
  const pageErrors: string[] = [];
  const consoleMessages: string[] = [];
  const unexpectedUrls: string[] = [];

  page.on('pageerror', (err) => pageErrors.push(err.message));
  page.on('console', (msg) => consoleMessages.push(msg.text()));

  await page.route('**/*', async (route) => {
    const req = route.request();
    const url = req.url();
    if (url === ENDPOINT_URL && req.method() === 'GET') {
      await route.fulfill({
        status: 200,
        contentType: 'text/html; charset=utf-8',
        headers: { 'Content-Security-Policy': PRODUCTION_CSP },
        body: syntheticViewerHtml(),
      });
      return;
    }
    if (url === CSS_URL && req.method() === 'GET') {
      await route.fulfill({
        status: 200,
        contentType: 'text/css; charset=utf-8',
        body: realBundleCss,
      });
      return;
    }
    if (url === JS_URL && req.method() === 'GET') {
      await route.fulfill({
        status: 200,
        contentType: 'application/javascript; charset=utf-8',
        body: realBundleJs,
      });
      return;
    }
    if (url === ENDPOINT_URL && req.method() === 'POST') {
      const post = parseCapturedPost(route);
      posts.push(post);
      if (post.action === 'connect') {
        await route.fulfill({
          status: 202,
          contentType: 'application/json',
          body: JSON.stringify({ state: 'pending' }),
        });
        return;
      }
      if (post.action === 'progress') {
        await route.fulfill({
          status: 200,
          contentType: 'application/json',
          body: JSON.stringify({ state: 'authorized' }),
        });
        return;
      }
      if (post.action === 'viewer') {
        await route.fulfill({
          status: 503,
          contentType: 'application/json',
          body: JSON.stringify({ state: 'unavailable' }),
        });
        return;
      }
      if (post.action === 'stop') {
        await route.fulfill({
          status: 200,
          contentType: 'application/json',
          body: JSON.stringify({ state: 'stopped' }),
        });
        return;
      }
    }
    unexpectedUrls.push(url);
    await route.abort();
  });

  await page.goto(ENDPOINT_URL);
  await expect(page.locator('#ft-status')).toHaveText('Could not connect to this computer. No connection was opened. Go back to the computer and choose Refresh status.');
  await expect(page.locator('#ft-screen')).toBeHidden();
  await expect(page.locator('#ft-stop')).toBeHidden();
  await expect(page.locator('[style]')).toHaveCount(0);

  expect(unexpectedUrls).toEqual([]);
  expect(pageErrors).toEqual([]);
  for (const logText of consoleMessages) {
    expect(logText).not.toContain(VALID_CSRF);
    expect(logText).not.toContain(VALID_HANDLE);
    expect(logText.toLowerCase()).not.toContain('content security policy');
  }

  expect(posts.map((p) => p.action)).toEqual(['connect', 'progress', 'viewer', 'stop']);
  expect(posts[0]?.keys).toEqual(['csrf', 'handle', 'action']);
  expect(posts[0]?.accept).toBe('application/json');
  expect(posts[0]?.contentType).toContain('application/x-www-form-urlencoded');
  expect(posts[2]?.keys).toEqual(['csrf', 'handle', 'action', 'kx', 'sign']);
  expect(posts[2]?.kx).toMatch(/^[A-Za-z0-9_-]{43}$/);
  expect(posts[2]?.sign).toMatch(/^[A-Za-z0-9_-]{43}$/);
  expect(posts[2]?.kx).not.toBe(posts[2]?.sign);
  expect(page.url()).toBe(ENDPOINT_URL);
});

test('cancellation during connect aborts pending request, disposes prepared keys, sends one independent keepalive stop and ignores late responses', async ({
  page,
}) => {
  const posts: CapturedPost[] = [];
  let releaseConnect: () => void = () => {};
  const connectResponseReady = new Promise<void>((resolve) => {
    releaseConnect = resolve;
  });
  let connectAborted = false;

  page.on('requestfailed', (req) => {
    if (req.url() === ENDPOINT_URL && req.method() === 'POST') {
      const data = new URLSearchParams(req.postData() ?? '');
      if (data.get('action') === 'connect') {
        connectAborted = true;
      }
    }
  });

  await page.route('**/*', async (route) => {
    const req = route.request();
    const url = req.url();
    if (url === ENDPOINT_URL && req.method() === 'GET') {
      await route.fulfill({
        status: 200,
        contentType: 'text/html; charset=utf-8',
        headers: { 'Content-Security-Policy': HARNESS_NO_INLINE_CSP },
        body: syntheticViewerHtml(),
      });
      return;
    }
    if (url === CSS_URL) {
      await route.fulfill({ status: 200, contentType: 'text/css', body: fakeBundleCss });
      return;
    }
    if (url === JS_URL) {
      await route.fulfill({ status: 200, contentType: 'application/javascript', body: fakeBundleJs });
      return;
    }
    if (url === ENDPOINT_URL && req.method() === 'POST') {
      const post = parseCapturedPost(route);
      posts.push(post);
      if (post.action === 'connect') {
        await connectResponseReady;
        try {
          await route.fulfill({
            status: 202,
            contentType: 'application/json',
            body: JSON.stringify({ state: 'pending' }),
          });
        } catch {
          // Request was aborted by viewer Stop.
        }
        return;
      }
      if (post.action === 'stop') {
        await route.fulfill({
          status: 200,
          contentType: 'application/json',
          body: JSON.stringify({ state: 'stopped' }),
        });
        return;
      }
    }
    await route.abort();
  });

  try {
    await page.goto(ENDPOINT_URL);
    await expect.poll(() => posts.filter((p) => p.action === 'connect').length).toBe(1);
    await expect(page.locator('#ft-status')).toHaveText('Connecting to computer…');
    await expect(page.locator('#ft-stop')).toBeEnabled();

    await page.locator('#ft-stop').click();
    await expect.poll(() => connectAborted).toBe(true);
  } finally {
    releaseConnect();
  }

  await expect(page.locator('#ft-status')).toHaveText('Request canceled. No connection was opened.');
  await expect(page.locator('#ft-screen')).toBeHidden();
  await expect(page.locator('#ft-fullscreen')).toBeDisabled();

  // There is nothing left to stop, and nothing sends a second POST.
  await expect(page.locator('#ft-stop')).toBeHidden();
  await page.evaluate(() => document.getElementById('ft-stop')?.click());

  expect(posts.map((p) => p.action)).toEqual(['connect', 'stop']);
  expect(posts[1]?.keys).toEqual(['csrf', 'handle', 'action']);

  const summary = await getHarnessSummary(page);
  expect(summary.prepareCalls).toBe(1);
  expect(summary.disposeCalls).toBe(1);
  expect(summary.startCalls).toBe(0);
});

test('wrong server states and stop during key preparation dispose late keys and report exact unavailable or unconfirmed outcomes', async ({
  page,
}) => {
  // Part A: Wrong state on connect (200 authorized instead of 202 pending) + 503 stop_unconfirmed
  let posts: CapturedPost[] = [];

  await page.route('**/*', async (route) => {
    const req = route.request();
    const url = req.url();
    if (url === ENDPOINT_URL && req.method() === 'GET') {
      await route.fulfill({
        status: 200,
        contentType: 'text/html; charset=utf-8',
        headers: { 'Content-Security-Policy': HARNESS_NO_INLINE_CSP },
        body: syntheticViewerHtml(),
      });
      return;
    }
    if (url === CSS_URL) {
      await route.fulfill({ status: 200, contentType: 'text/css', body: fakeBundleCss });
      return;
    }
    if (url === JS_URL) {
      await route.fulfill({ status: 200, contentType: 'application/javascript', body: fakeBundleJs });
      return;
    }
    if (url === ENDPOINT_URL && req.method() === 'POST') {
      const post = parseCapturedPost(route);
      posts.push(post);
      if (post.action === 'connect') {
        await route.fulfill({
          status: 200,
          contentType: 'application/json',
          body: JSON.stringify({ state: 'authorized' }),
        });
        return;
      }
      if (post.action === 'stop') {
        await route.fulfill({
          status: 503,
          contentType: 'application/json',
          body: JSON.stringify({ state: 'stop_unconfirmed' }),
        });
        return;
      }
    }
    await route.abort();
  });

  await page.goto(ENDPOINT_URL);
  await expect(page.locator('#ft-status')).toHaveText('Could not connect to this computer. Not confirmed: this computer may still be connected. Go back to the computer and choose Refresh status.');
  await expect(page.locator('#ft-stop')).toBeVisible();
  await expect(page.locator('#ft-stop')).toBeEnabled();
  expect(posts.map((p) => p.action)).toEqual(['connect', 'stop']);

  const wrongStateSummary = await getHarnessSummary(page);
  expect(wrongStateSummary.disposeCalls).toBe(1);
  expect(wrongStateSummary.startCalls).toBe(0);

  // Part B: Stop while prepareTunnel('viewer') is still pending; late resolution disposes keys and never calls connect
  posts = [];
  await page.unrouteAll({ behavior: 'ignoreErrors' });
  await page.route('**/*', async (route) => {
    const req = route.request();
    const url = req.url();
    if (url === ENDPOINT_URL && req.method() === 'GET') {
      await route.fulfill({
        status: 200,
        contentType: 'text/html; charset=utf-8',
        headers: { 'Content-Security-Policy': HARNESS_NO_INLINE_CSP },
        body: syntheticViewerHtml(),
      });
      return;
    }
    if (url === CSS_URL) {
      await route.fulfill({ status: 200, contentType: 'text/css', body: fakeBundleCss });
      return;
    }
    if (url === JS_URL) {
      await route.fulfill({
        status: 200,
        contentType: 'application/javascript',
        body: fakeBundleHoldPrepJs,
      });
      return;
    }
    if (url === ENDPOINT_URL && req.method() === 'POST') {
      const post = parseCapturedPost(route);
      posts.push(post);
      if (post.action === 'stop') {
        await route.fulfill({
          status: 200,
          contentType: 'application/json',
          body: JSON.stringify({ state: 'stopped' }),
        });
        return;
      }
    }
    await route.abort();
  });

  await page.goto(ENDPOINT_URL);
  await expect(page.locator('#ft-status')).toHaveText('Preparing secure viewer…');
  await expect(page.locator('#ft-stop')).toBeEnabled();

  await page.locator('#ft-stop').click();
  await expect(page.locator('#ft-status')).toHaveText('Request canceled. No connection was opened.');

  await page.evaluate(() => {
    (
      globalThis as unknown as { __ftFakeTransport: { releasePrepare: () => void } }
    ).__ftFakeTransport.releasePrepare();
  });

  await expect.poll(async () => (await getHarnessSummary(page)).disposeCalls).toBe(1);
  const latePrepSummary = await getHarnessSummary(page);
  expect(latePrepSummary.prepareCalls).toBe(1);
  expect(latePrepSummary.startCalls).toBe(0);
  expect(posts.map((p) => p.action)).toEqual(['stop']);
});

test('non-overlapping 2s progress polling, bounded JPEG painting, bitmap cleanup, Fit/Fill letterboxing input mapping, blur/hidden release, and confirmed Stop', async ({
  page,
}) => {
  const posts: CapturedPost[] = [];
  let progressCount = 0;
  let progressInFlight = 0;
  let maxConcurrentProgress = 0;
  let firstProgressDoneMs = 0;
  let secondProgressStartMs = 0;

  await page.route('**/*', async (route) => {
    const req = route.request();
    const url = req.url();
    if (url === ENDPOINT_URL && req.method() === 'GET') {
      await route.fulfill({
        status: 200,
        contentType: 'text/html; charset=utf-8',
        headers: { 'Content-Security-Policy': HARNESS_NO_INLINE_CSP },
        body: syntheticViewerHtml({ deviceName: 'LAB-CAD-09' }),
      });
      return;
    }
    if (url === CSS_URL) {
      await route.fulfill({ status: 200, contentType: 'text/css', body: fakeBundleCss });
      return;
    }
    if (url === JS_URL) {
      await route.fulfill({ status: 200, contentType: 'application/javascript', body: fakeBundleJs });
      return;
    }
    if (url === ENDPOINT_URL && req.method() === 'POST') {
      const post = parseCapturedPost(route);
      posts.push(post);
      if (post.action === 'connect') {
        await route.fulfill({
          status: 202,
          contentType: 'application/json',
          body: JSON.stringify({ state: 'pending' }),
        });
        return;
      }
      if (post.action === 'progress') {
        progressCount += 1;
        progressInFlight += 1;
        maxConcurrentProgress = Math.max(maxConcurrentProgress, progressInFlight);
        if (progressCount === 1) {
          await new Promise((r) => setTimeout(r, 450));
          firstProgressDoneMs = Date.now();
          progressInFlight -= 1;
          await route.fulfill({
            status: 202,
            contentType: 'application/json',
            body: JSON.stringify({ state: 'pending' }),
          });
          return;
        }
        secondProgressStartMs = Date.now();
        progressInFlight -= 1;
        await route.fulfill({
          status: 200,
          contentType: 'application/json',
          body: JSON.stringify({ state: 'authorized' }),
        });
        return;
      }
      if (post.action === 'viewer') {
        await route.fulfill({
          status: 200,
          contentType: 'application/json',
          body: JSON.stringify({
            state: 'connected',
            bootstrap: sampleBootstrap(),
          }),
        });
        return;
      }
      if (post.action === 'stop') {
        await route.fulfill({
          status: 200,
          contentType: 'application/json',
          body: JSON.stringify({ state: 'stop_confirmed' }),
        });
        return;
      }
    }
    await route.abort();
  });

  await page.goto(ENDPOINT_URL);
  await expect(page.locator('#ft-device')).toHaveText('LAB-CAD-09');
  await expect(page.locator('#ft-back')).toHaveAttribute('href', '/computers.php');

  await expect.poll(async () => (await getHarnessSummary(page)).startCalls).toBe(1);

  expect(maxConcurrentProgress).toBe(1);
  expect(secondProgressStartMs - firstProgressDoneMs).toBeGreaterThanOrEqual(1850);
  expect(posts.map((p) => p.action)).toEqual(['connect', 'progress', 'progress', 'viewer']);
  expect(posts[3]?.kx).toBe(FAKE_KX);
  expect(posts[3]?.sign).toBe(FAKE_SIGN);

  // Activate transport: canvas MUST remain hidden until a valid JPEG is actually painted.
  await page.evaluate(() => {
    (
      globalThis as unknown as { __ftFakeTransport: { activate: (allow: boolean) => void } }
    ).__ftFakeTransport.activate(true);
  });
  await expect(page.locator('#ft-status')).toHaveText('Waiting for remote screen…');
  await expect(page.locator('#ft-screen')).toBeHidden();
  await expect(page.locator('#ft-fullscreen')).toBeDisabled();
  await expect(page.locator('#ft-scale')).toBeDisabled();

  // Invalid / unbounded frames (PNG header and JPEG SOF bomb 10000x10000) are rejected before createImageBitmap.
  await page.evaluate(async () => {
    const h = (
      globalThis as unknown as {
        __ftFakeTransport: {
          pushFrameBytes: (b: number[], opts?: Record<string, unknown>) => Promise<void>;
        };
      }
    ).__ftFakeTransport;
    await h.pushFrameBytes([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
    await h.pushFrameBytes([
      0xff, 0xd8, 0xff, 0xc0, 0x00, 0x0b, 0x08, 0x27, 0x10, 0x27, 0x10, 0x01, 0x01, 0x11, 0x00,
      0xff, 0xd9,
    ]);
  });
  let summary = await getHarnessSummary(page);
  expect(summary.bitmapsCreated).toBe(0);
  await expect(page.locator('#ft-screen')).toBeHidden();

  // Frame whose canPaint() turns false during async createImageBitmap closes bitmap and does NOT present or show live.
  const validJpegBytes = await page.evaluate(async () => {
    const h = (
      globalThis as unknown as {
        __ftFakeTransport: {
          configure: (o: Record<string, unknown>) => void;
          makeQuadrantJpeg: (w: number, h: number) => Promise<number[]>;
          pushFrameBytes: (b: number[], opts?: Record<string, unknown>) => Promise<void>;
        };
      }
    ).__ftFakeTransport;
    const jpeg = await h.makeQuadrantJpeg(200, 80);
    h.configure({ holdBitmapDecode: true });
    await h.pushFrameBytes(jpeg, { frameId: 'revoked-frame', revokeWhileDecoding: true });
    h.configure({ holdBitmapDecode: false });
    return jpeg;
  });

  summary = await getHarnessSummary(page);
  expect(summary.bitmapsCreated).toBe(1);
  expect(summary.bitmapsClosed).toBe(1);
  expect(summary.lastPresentCalled).toBe(false);
  await expect(page.locator('#ft-screen')).toBeHidden();

  // Valid bounded 200x80 JPEG paints synchronously inside present(), closes bitmap, and transitions to live.
  await page.evaluate(async (jpeg) => {
    const h = (
      globalThis as unknown as {
        __ftFakeTransport: {
          pushFrameBytes: (b: number[], opts?: Record<string, unknown>) => Promise<void>;
        };
      }
    ).__ftFakeTransport;
    await h.pushFrameBytes(jpeg, { frameId: 'live-frame-1', sequence: 1 });
  }, validJpegBytes);

  summary = await getHarnessSummary(page);
  expect(summary.bitmapsCreated).toBe(2);
  expect(summary.bitmapsClosed).toBe(2);
  expect(summary.lastPresentCalled).toBe(true);
  expect(summary.lastPresentSyncDraw).toBe(true);

  const canvas = page.locator('#ft-screen');
  await expect(canvas).toBeVisible();
  await expect(page.locator('#ft-fullscreen')).toBeEnabled();
  await expect(page.locator('#ft-scale')).toBeEnabled();
  await expect(page.locator('#ft-scale')).toHaveAttribute('aria-pressed', 'false');
  await expect(page.locator('#ft-status')).toHaveText('Desktop. Click the screen to control it.');

  // Unfocused canvas gates keyboard input.
  await page.keyboard.press('a');
  expect((await getHarnessSummary(page)).sentInputs).toEqual([]);

  const box = await canvas.boundingBox();
  expect(box).not.toBeNull();
  if (!box) {
    throw new Error('Expected visible canvas bounding box');
  }

  // Fit mode letterboxing geometry for 200x80 frame inside ~1304x910 canvas box.
  const scale = Math.min(box.width / 200, box.height / 80);
  const shownWidth = 200 * scale;
  const shownHeight = 80 * scale;
  const imageTop = box.y + (box.height - shownHeight) / 2;
  const imageLeft = box.x + (box.width - shownWidth) / 2;
  expect(imageTop - box.y).toBeGreaterThan(40);

  // Clicking in the top letterbox bar focuses the canvas without sending out-of-image coordinates.
  const letterboxX = box.x + box.width / 2;
  const letterboxY = box.y + 12;
  await page.mouse.click(letterboxX, letterboxY);
  await expect(page.locator('#ft-status')).toHaveText('Desktop. Your keyboard and mouse now go to this computer. Esc releases them.');
  expect((await getHarnessSummary(page)).sentInputs).toEqual([]);

  // Clicking the exact center of the letterboxed image maps to ~(32768, 32768).
  const centerX = imageLeft + shownWidth / 2;
  const centerY = imageTop + shownHeight / 2;
  await page.mouse.click(centerX, centerY);

  summary = await getHarnessSummary(page);
  const centerMoves = summary.sentInputs.filter((i) => i.type === 'move') as Array<{
    type: string;
    x: number;
    y: number;
  }>;
  const centerButtons = summary.sentInputs.filter((i) => i.type === 'button');
  expect(centerMoves.length).toBeGreaterThanOrEqual(1);
  for (const m of centerMoves) {
    expect(Math.abs(m.x - 32768)).toBeLessThanOrEqual(100);
    expect(Math.abs(m.y - 32768)).toBeLessThanOrEqual(100);
  }
  expect(centerButtons).toEqual([
    { type: 'button', button: 0, down: true },
    { type: 'button', button: 0, down: false },
  ]);

  // Switch to Fill mode via dynamic toggle near Fullscreen; former letterbox coordinate now maps accurately.
  await page.evaluate(() => {
    (
      globalThis as unknown as { __ftFakeTransport: { clearInputs: () => void } }
    ).__ftFakeTransport.clearInputs();
  });
  await page.locator('#ft-scale').click();
  await expect(page.locator('#ft-scale')).toHaveAttribute('aria-pressed', 'true');

  await page.mouse.click(letterboxX, letterboxY);
  summary = await getHarnessSummary(page);
  const fillMoves = summary.sentInputs.filter((i) => i.type === 'move') as Array<{
    type: string;
    x: number;
    y: number;
  }>;
  expect(fillMoves.length).toBeGreaterThanOrEqual(1);
  const expectedFillY = Math.round((12 / box.height) * 65535);
  for (const m of fillMoves) {
    expect(Math.abs(m.x - 32768)).toBeLessThanOrEqual(100);
    expect(Math.abs(m.y - expectedFillY)).toBeLessThanOrEqual(140);
  }

  // canSendInput=false gates input even when canvas is focused and visible.
  await page.evaluate(() => {
    const h = (
      globalThis as unknown as {
        __ftFakeTransport: { clearInputs: () => void; setCanSendInput: (v: boolean) => void };
      }
    ).__ftFakeTransport;
    h.clearInputs();
    h.setCanSendInput(false);
  });
  await page.keyboard.press('b');
  expect((await getHarnessSummary(page)).sentInputs).toEqual([]);

  // Re-enable canSendInput, test wheel + held key, then blur releases held key and restores safe status.
  await page.evaluate(() => {
    (
      globalThis as unknown as {
        __ftFakeTransport: { setCanSendInput: (v: boolean) => void };
      }
    ).__ftFakeTransport.setCanSendInput(true);
  });
  await canvas.focus();
  await page.mouse.move(centerX, centerY);
  await page.mouse.wheel(0, 120);
  await page.keyboard.down('a');

  summary = await getHarnessSummary(page);
  expect(summary.sentInputs).toContainEqual({ type: 'wheel', delta: -120 });
  expect(summary.sentInputs).toContainEqual({ type: 'key', key: 'a', vk: 65, down: true });

  await page.evaluate(() => {
    window.dispatchEvent(new Event('blur'));
  });
  await expect(page.locator('#ft-status')).toHaveText('Desktop. Click the screen to control it.');
  summary = await getHarnessSummary(page);
  expect(summary.sentInputs.at(-1)).toEqual({ type: 'release' });
  await page.keyboard.up('a');

  const setPageHidden = (hidden: boolean): Promise<void> =>
    page.evaluate((hidden) => {
      Object.defineProperty(document, 'hidden', { configurable: true, get: () => hidden });
      document.dispatchEvent(new Event('visibilitychange'));
    }, hidden);

  // Visibility alone does not restore input after window blur.
  await setPageHidden(true);
  await expect(page.locator('#ft-status')).toHaveText(
    'Control is paused while this tab is hidden.',
  );
  await setPageHidden(false);
  await expect(page.locator('#ft-status')).toHaveText('Desktop. Click the screen to control it.');
  const inputsWhileBlurred = (await getHarnessSummary(page)).sentInputs;
  await page.keyboard.press('w');
  expect((await getHarnessSummary(page)).sentInputs).toEqual(inputsWhileBlurred);

  // Synthetic blur leaves the canvas focused, so restore window focus explicitly.
  await page.evaluate(() => {
    window.dispatchEvent(new Event('focus'));
  });
  await expect(page.locator('#ft-status')).toHaveText('Desktop. Your keyboard and mouse now go to this computer. Esc releases them.');

  // Hiding a focused page releases its held key and blocks further input.
  const inputsBeforeHidden = (await getHarnessSummary(page)).sentInputs.length;
  const heldKey = { type: 'key', key: 'w', vk: 87, down: true };
  await page.keyboard.down('w');
  expect((await getHarnessSummary(page)).sentInputs.slice(inputsBeforeHidden)).toEqual([heldKey]);

  await setPageHidden(true);
  await expect(page.locator('#ft-status')).toHaveText(
    'Control is paused while this tab is hidden.',
  );
  const inputsAfterRelease = [heldKey, { type: 'release' }];
  expect((await getHarnessSummary(page)).sentInputs.slice(inputsBeforeHidden)).toEqual(
    inputsAfterRelease,
  );

  await page.keyboard.up('w');
  await page.keyboard.press('s');
  expect((await getHarnessSummary(page)).sentInputs.slice(inputsBeforeHidden)).toEqual(
    inputsAfterRelease,
  );

  await setPageHidden(false);
  await expect(page.locator('#ft-status')).toHaveText('Desktop. Your keyboard and mouse now go to this computer. Esc releases them.');

  // Verify narrow width usability and zero inline styles.
  await page.setViewportSize({ width: 360, height: 640 });
  await expect(page.locator('#ft-stop')).toBeVisible();
  await expect(page.locator('[style]')).toHaveCount(0);
  const stopBox = await page.locator('#ft-stop').boundingBox();
  expect(stopBox).not.toBeNull();
  if (stopBox) {
    expect(stopBox.x).toBeGreaterThanOrEqual(0);
    expect(stopBox.x + stopBox.width).toBeLessThanOrEqual(360);
  }

  // Enter actual fullscreen and reach Stop by tabbing backward from the remote screen.
  await page.locator('#ft-fullscreen').click();
  await expect.poll(() => page.evaluate(() => document.fullscreenElement?.id)).toBe('ft-root');
  await canvas.focus();
  await page.keyboard.press('Shift+Tab');
  await expect(page.locator('#ft-back')).toBeFocused();
  await page.keyboard.press('Shift+Tab');
  await expect(page.locator('#ft-stop')).toBeFocused();
  await page.keyboard.press('Enter');
  await expect(page.locator('#ft-status')).toHaveText('Session ended. The computer confirmed that it stopped.');
  await expect(canvas).toBeHidden();
  await expect(page.locator('#ft-scale')).toBeDisabled();
  await expect(page.locator('#ft-fullscreen')).toHaveText('Exit fullscreen');
  await page.locator('#ft-fullscreen').click();
  await expect.poll(() => page.evaluate(() => document.fullscreenElement === null)).toBe(true);
  await expect(page.locator('#ft-fullscreen')).toBeDisabled();

  const clearedDims = await page.evaluate(() => {
    const c = document.getElementById('ft-screen') as HTMLCanvasElement;
    return { width: c.width, height: c.height, hidden: c.hidden };
  });
  expect(clearedDims).toEqual({ width: 0, height: 0, hidden: true });

  // Attempt resurrection via late frame, resume event, and persisted pageshow.
  await page.evaluate(async (jpeg) => {
    const h = (
      globalThis as unknown as {
        __ftFakeTransport: {
          pushFrameBytes: (b: number[], opts?: Record<string, unknown>) => Promise<void>;
        };
      }
    ).__ftFakeTransport;
    await h.pushFrameBytes(jpeg, { frameId: 'late-frame-after-stop', sequence: 2 });
    document.dispatchEvent(new Event('resume'));
    window.dispatchEvent(new PageTransitionEvent('pageshow', { persisted: true }));
  }, validJpegBytes);

  await expect(canvas).toBeHidden();
  await expect(page.locator('#ft-status')).toHaveText('Session ended. The computer confirmed that it stopped.');

  summary = await getHarnessSummary(page);
  expect(summary.stopCalls).toBe(1);
  expect(posts.filter((p) => p.action === 'stop').length).toBe(1);
});

test('transport expiry clears pixels, keeps Stop live, and reports unconfirmed outcome without false confirmation', async ({
  page,
}) => {
  const posts: CapturedPost[] = [];

  await page.route('**/*', async (route) => {
    const req = route.request();
    const url = req.url();
    if (url === ENDPOINT_URL && req.method() === 'GET') {
      await route.fulfill({
        status: 200,
        contentType: 'text/html; charset=utf-8',
        headers: { 'Content-Security-Policy': HARNESS_NO_INLINE_CSP },
        body: syntheticViewerHtml({ deviceName: 'OPS-TERM-02' }),
      });
      return;
    }
    if (url === CSS_URL) {
      await route.fulfill({ status: 200, contentType: 'text/css', body: fakeBundleCss });
      return;
    }
    if (url === JS_URL) {
      await route.fulfill({ status: 200, contentType: 'application/javascript', body: fakeBundleJs });
      return;
    }
    if (url === ENDPOINT_URL && req.method() === 'POST') {
      const post = parseCapturedPost(route);
      posts.push(post);
      if (post.action === 'connect') {
        await route.fulfill({
          status: 202,
          contentType: 'application/json',
          body: JSON.stringify({ state: 'pending' }),
        });
        return;
      }
      if (post.action === 'progress') {
        await route.fulfill({
          status: 200,
          contentType: 'application/json',
          body: JSON.stringify({ state: 'authorized' }),
        });
        return;
      }
      if (post.action === 'viewer') {
        await route.fulfill({
          status: 200,
          contentType: 'application/json',
          body: JSON.stringify({ state: 'connected', bootstrap: sampleBootstrap() }),
        });
        return;
      }
      if (post.action === 'stop') {
        await route.fulfill({
          status: 503,
          contentType: 'application/json',
          body: JSON.stringify({ state: 'stop_unconfirmed' }),
        });
        return;
      }
    }
    await route.abort();
  });

  await page.goto(ENDPOINT_URL);
  await expect.poll(async () => (await getHarnessSummary(page)).startCalls).toBe(1);

  await page.evaluate(async () => {
    const h = (
      globalThis as unknown as {
        __ftFakeTransport: {
          activate: (allow: boolean) => void;
          makeQuadrantJpeg: (w: number, h: number) => Promise<number[]>;
          pushFrameBytes: (b: number[], opts?: Record<string, unknown>) => Promise<void>;
        };
      }
    ).__ftFakeTransport;
    h.activate(true);
    const jpeg = await h.makeQuadrantJpeg(160, 90);
    await h.pushFrameBytes(jpeg, { frameId: 'frame-exp-1', sequence: 1 });
  });

  await expect(page.locator('#ft-screen')).toBeVisible();

  await page.evaluate(() => {
    (
      globalThis as unknown as {
        __ftFakeTransport: { emitEnd: (s: Record<string, unknown>) => void };
      }
    ).__ftFakeTransport.emitEnd({
      state: 'expired',
      reason: 'lease_expired',
      confirmed: false,
      signedEnded: true,
      digest: 'fake-digest',
      endedMs: Date.now(),
    });
  });

  await expect(page.locator('#ft-screen')).toBeHidden();
  await expect(page.locator('#ft-status')).toHaveText('The connection to the computer timed out. Not confirmed: this computer may still be connected. Go back to the computer and choose Refresh status.');
  await expect(page.locator('#ft-stop')).toBeVisible();
  await expect(page.locator('#ft-stop')).toBeEnabled();
  expect(posts.filter((p) => p.action === 'stop').length).toBe(1);
});

type HarnessAction = 'connect' | 'progress' | 'viewer' | 'stop';

function fulfillJson(route: Route, status: number, body: Record<string, unknown>): Promise<void> {
  return route.fulfill({ status, contentType: 'application/json', body: JSON.stringify(body) });
}

async function routeViewerHarness(
  page: Page,
  handlers: Partial<Record<HarnessAction, (route: Route) => Promise<void>>> = {},
  origin = TEST_ORIGIN,
): Promise<CapturedPost[]> {
  const posts: CapturedPost[] = [];
  await page.route('**/*', async (route) => {
    const request = route.request();
    const url = request.url();
    if (url === `${origin}/frontera-v2.php`) {
      if (request.method() === 'GET') {
        await route.fulfill({
          status: 200,
          contentType: 'text/html; charset=utf-8',
          headers: { 'Content-Security-Policy': HARNESS_NO_INLINE_CSP },
          body: syntheticViewerHtml(),
        });
        return;
      }
      if (request.method() === 'POST') {
        const post = parseCapturedPost(route);
        posts.push(post);
        switch (post.action) {
          case 'connect':
            return handlers.connect?.(route) ?? fulfillJson(route, 202, { state: 'pending' });
          case 'progress':
            return handlers.progress?.(route) ?? fulfillJson(route, 200, { state: 'authorized' });
          case 'viewer':
            return handlers.viewer?.(route) ?? fulfillJson(route, 200, {
              state: 'connected',
              bootstrap: sampleBootstrap(),
            });
          case 'stop':
            return handlers.stop?.(route) ?? fulfillJson(route, 200, { state: 'stop_confirmed' });
        }
      }
    }
    if (url === `${origin}/frontera-v2-js.php`) {
      return route.fulfill({ status: 200, contentType: 'application/javascript', body: fakeBundleJs });
    }
    if (url === `${origin}/frontera-v2-css.php`) {
      return route.fulfill({ status: 200, contentType: 'text/css', body: fakeBundleCss });
    }
    return route.abort();
  });
  return posts;
}

function deferRoute() {
  let release: () => void = () => {};
  const ready = new Promise<void>((resolve) => {
    release = resolve;
  });
  return { ready, release };
}

async function emitSignedStopConfirmation(page: Page): Promise<void> {
  await page.evaluate(() => {
    const harness = (
      globalThis as unknown as {
        __ftFakeTransport: { emitEnd: (status: Record<string, unknown>) => void };
      }
    ).__ftFakeTransport;
    harness.emitEnd({
      state: 'stopped',
      reason: 'stop_confirmed',
      confirmed: true,
      signedEnded: true,
      digest: 'fake-digest',
      endedMs: Date.now(),
    });
  });
}

for (const [trigger, message] of [
  ['lease_expired', 'The connection to the computer timed out'],
  ['progress_timeout', 'Screen updates timed out'],
  ['lane_dropped', 'Connection lost'],
  ['remote_stop', 'Stop received from the service'],
  ['hard_expiry', 'Session time limit reached'],
  ['untrusted input must never appear', 'Viewer ended the connection'],
] as const) {
  test(`preserves the first viewer observation after a signed stop for ${trigger}`, async ({ page }) => {
    const posts = await routeViewerHarness(page, {
      stop: (route) => route.abort('failed'),
    });
    await page.goto(ENDPOINT_URL);
    await expect.poll(async () => (await getHarnessSummary(page)).startCalls).toBe(1);
    await page.evaluate((reason) => {
      const fake = (globalThis as unknown as {
        __ftFakeTransport: { emitCleanup: (reason: string) => void };
      }).__ftFakeTransport;
      fake.emitCleanup(reason);
      fake.emitCleanup('first_frame_timeout');
    }, trigger);
    const status = page.locator('#ft-status');
    await expect(status).toHaveText(`${message}. Not confirmed: this computer may still be connected. Go back to the computer and choose Refresh status.`);
    await emitSignedStopConfirmation(page);
    await expect(status).toHaveText(`${message}. Session ended, confirmed by the computer.`);
    await expect(page.locator('#ft-screen')).toBeHidden();
    await expect(page.locator('#ft-stop')).toBeHidden();
    expect(posts.filter((post) => post.action === 'stop').length).toBe(1);
    expect((await getHarnessSummary(page)).stopCalls).toBe(1);
  });
}

// Failed requests of the test itself are logged by the browser, not by the viewer.
function viewerLogs(page: Page): string[] {
  const logs: string[] = [];
  page.on('console', (message) => {
    if (message.type() !== 'error') logs.push(message.text());
  });
  return logs;
}

for (const [source, elapsedMs, windowMs, numbers] of [
  ['computer', 2008, 2000, 'Computer renewal timed out (2008 ms elapsed, 2000 ms available)'],
  ['viewer', 2401, 2400, 'Viewer renewal timed out (2401 ms elapsed, 2400 ms available)'],
  ['both', 3420, 2950, 'Both renewals timed out (viewer waited 3420 ms)'],
  ['late_reply', 3101, 3000, 'Viewer renewal arrived late (3101 ms elapsed, 3000 ms available)'],
  ['untrusted text', 2, 2, null],
  ['viewer', -1, 3001, null],
] as const) {
  test(`only the browser console gets bounded local renewal timing for ${source} at ${elapsedMs} ms`, async ({ page }) => {
    const message = 'The connection to the computer timed out';
    const logs = viewerLogs(page);
    const posts = await routeViewerHarness(page, { stop: (route) => route.abort('failed') });
    await page.goto(ENDPOINT_URL);
    await expect.poll(async () => (await getHarnessSummary(page)).startCalls).toBe(1);
    await page.evaluate((observation) => {
      const fake = (globalThis as unknown as {
        __ftFakeTransport: { emitCleanup: (trigger: string, data?: unknown) => void };
      }).__ftFakeTransport;
      fake.emitCleanup('lease_expired', observation);
      fake.emitCleanup('first_frame_timeout');
    }, { source, elapsedMs, windowMs });
    const status = page.locator('#ft-status');
    await expect(status).toHaveText(`${message}. Not confirmed: this computer may still be connected. Go back to the computer and choose Refresh status.`);
    await emitSignedStopConfirmation(page);
    await expect(status).toHaveText(`${message}. Session ended, confirmed by the computer.`);
    await expect(page.locator('#ft-screen')).toBeHidden();
    expect(posts.filter((post) => post.action === 'stop').length).toBe(1);
    expect(logs).toEqual(numbers === null ? [] : [`Frontera: ${numbers}`]);
  });
}

for (const waiting of ['reply', 'untrusted stage'] as const) {
  test(`renewal details accept only a known viewer stage (${waiting})`, async ({ page }) => {
    const logs = viewerLogs(page);
    const posts = await routeViewerHarness(page, { stop: route => route.abort('failed') });
    await page.goto(ENDPOINT_URL);
    await expect.poll(async () => (await getHarnessSummary(page)).startCalls).toBe(1);
    await page.evaluate((stage) => {
      const fake = (globalThis as unknown as {
        __ftFakeTransport: { emitCleanup: (trigger: string, data: unknown) => void };
      }).__ftFakeTransport;
      fake.emitCleanup('lease_expired', {
        source: 'viewer', elapsedMs: 2803, windowMs: 2801,
        viewer: { waiting: stage, sentMs: 2490, peerMs: 31, displayGapMs: 20, queuedKiB: 0, hidden: false,
          signedMs: 2999, replyMs: 1304, copiesUsed: 3 },
      });
    }, waiting);
    const detail = waiting === 'reply' ?
      ' [waiting for reply, sent 2490 ms ago, peer 31 ms ago, display gap 20 ms, 0 KiB queued, visible, signed 2999 ms, last reply 1304 ms, copies used 3]' : '';
    await expect(page.locator('#ft-status')).toHaveText('The connection to the computer timed out. Not confirmed: this computer may still be connected. Go back to the computer and choose Refresh status.');
    expect(logs).toEqual([`Frontera: Viewer renewal timed out (2803 ms elapsed, 2801 ms available)${detail}`]);
    await expect(page.locator('#ft-screen')).toBeHidden();
    expect(posts.filter(post => post.action === 'stop').length).toBe(1);
  });
}

test('HTTP loopback does not prepare viewer keys or send a POST', async ({ page }) => {
  const loopback = 'http://127.0.0.1';
  const posts = await routeViewerHarness(page, {}, loopback);

  await page.goto(`${loopback}/frontera-v2.php`);
  expect(await page.evaluate(() => window.isSecureContext)).toBe(true);
  await expect(page.locator('#ft-status')).toHaveText('Could not connect to this computer. Go back to the computer and choose Refresh status.');
  expect((await getHarnessSummary(page)).prepareCalls).toBe(0);
  expect(posts).toEqual([]);
});

test('progress renews authorization through joining and live video, then rejects pending after claim', async ({
  page,
}) => {
  let authorized = true;
  const posts = await routeViewerHarness(page, {
    progress: (route) =>
      authorized
        ? fulfillJson(route, 200, { state: 'authorized' })
        : fulfillJson(route, 202, { state: 'pending' }),
  });
  const status = page.locator('#ft-status');
  const canvas = page.locator('#ft-screen');

  await page.goto(ENDPOINT_URL);
  await expect.poll(async () => (await getHarnessSummary(page)).startCalls).toBe(1);
  const viewer = posts.find((post) => post.action === 'viewer');
  expect(viewer).toBeDefined();

  const progressAfterClaim = () =>
    posts.filter((post) => post.action === 'progress' && post.timestampMs > (viewer?.timestampMs ?? 0));
  await expect.poll(() => progressAfterClaim().length).toBeGreaterThanOrEqual(1);
  await expect(status).toHaveText('Joining encrypted tunnel…');
  await expect(canvas).toBeHidden();

  await page.evaluate(async () => {
    const harness = (
      globalThis as unknown as {
        __ftFakeTransport: {
          activate: (allow: boolean) => void;
          makeQuadrantJpeg: (width: number, height: number) => Promise<number[]>;
          pushFrameBytes: (bytes: number[], options: Record<string, unknown>) => Promise<void>;
        };
      }
    ).__ftFakeTransport;
    harness.activate(true);
    await harness.pushFrameBytes(await harness.makeQuadrantJpeg(160, 90), {
      frameId: 'authorization-poll-frame',
      sequence: 1,
    });
  });
  await expect(canvas).toBeVisible();

  await expect.poll(
    () => (progressAfterClaim().at(-1)?.timestampMs ?? 0) - (viewer?.timestampMs ?? 0),
    { timeout: 13_000 },
  ).toBeGreaterThan(8_000);
  await expect(canvas).toBeVisible();

  authorized = false;
  await expect(status).toHaveText('Milepost could not renew this session. Session ended, confirmed by the computer.');
  await expect(canvas).toBeHidden();
  expect((await getHarnessSummary(page)).stopCalls).toBe(1);
  expect(posts.filter((post) => post.action === 'viewer')).toHaveLength(1);
  expect(posts.filter((post) => post.action === 'stop')).toHaveLength(1);
});

test('Stop aborts an in-flight post-claim progress request without waiting or claiming again', async ({
  page,
}) => {
  const heldProgress = deferRoute();
  let polls = 0;
  let abortedProgress = false;
  let attemptedLateReply = false;
  page.on('requestfailed', (request) => {
    const data = new URLSearchParams(request.postData() ?? '');
    if (request.url() === ENDPOINT_URL && data.get('action') === 'progress') {
      abortedProgress = true;
    }
  });
  const posts = await routeViewerHarness(page, {
    progress: async (route) => {
      polls += 1;
      if (polls === 1) {
        await fulfillJson(route, 200, { state: 'authorized' });
        return;
      }
      await heldProgress.ready;
      await fulfillJson(route, 200, { state: 'authorized' }).catch(() => {});
      attemptedLateReply = true;
    },
  });

  try {
    await page.goto(ENDPOINT_URL);
    await expect.poll(() => polls).toBe(2);
    await page.locator('#ft-stop').click();
    await expect.poll(() => abortedProgress).toBe(true);
    await expect(page.locator('#ft-status')).toHaveText('Session ended. The computer confirmed that it stopped.');
  } finally {
    heldProgress.release();
  }

  await expect.poll(() => attemptedLateReply).toBe(true);
  await expect(page.locator('#ft-status')).toHaveText('Session ended. The computer confirmed that it stopped.');
  expect(posts.map((post) => post.action)).toEqual(['connect', 'progress', 'viewer', 'progress', 'stop']);
  expect((await getHarnessSummary(page)).stopCalls).toBe(1);
});

for (const receiptOrder of ['signed-first', 'http-first'] as const) {
  test(`verified signed confirmation survives missing HTTP Stop evidence (${receiptOrder})`, async ({
    page,
  }) => {
    const heldStop = deferRoute();
    const posts = await routeViewerHarness(page, {
      stop: async (route) => {
        if (receiptOrder === 'signed-first') {
          await heldStop.ready;
          await route.fulfill({
            status: 503,
            contentType: 'application/json',
            body: '{"state":',
          });
        } else {
          await route.abort('failed');
        }
      },
    });
    const status = page.locator('#ft-status');

    try {
      await page.goto(ENDPOINT_URL);
      await expect.poll(async () => (await getHarnessSummary(page)).startCalls).toBe(1);
      await page.locator('#ft-stop').click();
      await expect.poll(() => posts.filter((post) => post.action === 'stop').length).toBe(1);
      if (receiptOrder === 'http-first') {
        await expect(status).toHaveText('Not confirmed: this computer may still be connected. Go back to the computer and choose Refresh status.');
      }
      await emitSignedStopConfirmation(page);
    } finally {
      heldStop.release();
    }

    await expect(status).toHaveText('Session ended. The computer confirmed that it stopped.');
    expect((await getHarnessSummary(page)).stopCalls).toBe(1);
  });
}

test('an explicit 503 unconfirmed Stop outcome differs from lost HTTP evidence', async ({ page }) => {
  const heldStop = deferRoute();
  const posts = await routeViewerHarness(page, {
    stop: async (route) => {
      await heldStop.ready;
      await fulfillJson(route, 503, { state: 'stop_unconfirmed' });
    },
  });

  try {
    await page.goto(ENDPOINT_URL);
    await expect.poll(async () => (await getHarnessSummary(page)).startCalls).toBe(1);
    await page.locator('#ft-stop').click();
    await expect.poll(() => posts.filter((post) => post.action === 'stop').length).toBe(1);
    await emitSignedStopConfirmation(page);
  } finally {
    heldStop.release();
  }

  await expect(page.locator('#ft-status')).toHaveText('Not confirmed: this computer may still be connected. Go back to the computer and choose Refresh status.');
});

test('keepalive Stop allows the broker receipt window and times out when no evidence arrives', async ({
  page,
}) => {
  await page.clock.install({ time: new Date('2026-12-01T00:00:00Z') });
  const heldStop = deferRoute();
  let stopAborted = false;
  page.on('requestfailed', (request) => {
    const data = new URLSearchParams(request.postData() ?? '');
    if (request.url() === ENDPOINT_URL && data.get('action') === 'stop') {
      stopAborted = true;
    }
  });
  const posts = await routeViewerHarness(page, {
    stop: async (route) => {
      await heldStop.ready;
      await route.abort().catch(() => {});
    },
  });
  const status = page.locator('#ft-status');

  try {
    await page.goto(ENDPOINT_URL);
    await expect.poll(async () => (await getHarnessSummary(page)).startCalls).toBe(1);
    await page.locator('#ft-stop').click();
    await expect.poll(() => posts.filter((post) => post.action === 'stop').length).toBe(1);

    await page.clock.fastForward(5_250);
    await expect(status).toHaveText('Stopping session…');
    expect(stopAborted).toBe(false);
    await page.clock.fastForward(2_000);
    await expect.poll(() => stopAborted).toBe(true);
    await expect(status).toHaveText('Not confirmed: this computer may still be connected. Go back to the computer and choose Refresh status.');
  } finally {
    heldStop.release();
  }
  expect(posts.filter((post) => post.action === 'stop')).toHaveLength(1);
});

test('a Connect response body that stalls is aborted within the request deadline', async ({ page }) => {
  await page.clock.install({ time: new Date('2026-12-01T00:00:00Z') });
  await page.addInitScript(() => {
    const nativeFetch = window.fetch.bind(window);
    window.fetch = async (input, init) => {
      const response = await nativeFetch(input, init);
      const params = new URLSearchParams(typeof init?.body === 'string' ? init.body : '');
      if (params.get('action') !== 'connect') {
        return response;
      }
      const body = new ReadableStream<Uint8Array>({
        start(controller) {
          document.documentElement.dataset.connectBody = 'reading';
          const signal = init?.signal;
          signal?.addEventListener('abort', () => {
            document.documentElement.dataset.connectBody = 'aborted';
            controller.error(signal?.reason);
          }, { once: true });
          controller.enqueue(new TextEncoder().encode('{"state":'));
        },
      });
      return new Response(body, { status: response.status });
    };
  });
  const posts = await routeViewerHarness(page);

  await page.goto(ENDPOINT_URL);
  await expect(page.locator('html')).toHaveAttribute('data-connect-body', 'reading');
  await page.clock.fastForward(4_100);
  await expect(page.locator('html')).toHaveAttribute('data-connect-body', 'aborted');
  await expect(page.locator('#ft-status')).toHaveText('Could not connect to this computer. Session ended, confirmed by the computer. Go back to the computer and choose Refresh status.');
  expect(posts.map((post) => post.action)).toEqual(['connect', 'stop']);
  expect((await getHarnessSummary(page)).disposeCalls).toBe(1);
});

test('the overall pre-claim deadline cancels an indefinitely pending authorization', async ({
  page,
}) => {
  await page.clock.install({ time: new Date('2026-12-01T00:00:00Z') });
  const posts = await routeViewerHarness(page, {
    progress: (route) => fulfillJson(route, 202, { state: 'pending' }),
  });

  await page.goto(ENDPOINT_URL);
  await expect.poll(() => posts.some((post) => post.action === 'progress')).toBe(true);
  await expect(page.locator('#ft-status')).toHaveText('Waiting for the computer to accept…');
  await page.clock.fastForward(60_000);

  await expect(page.locator('#ft-status')).toHaveText('Could not connect to this computer. Session ended, confirmed by the computer. Go back to the computer and choose Refresh status.');
  expect(posts.some((post) => post.action === 'viewer')).toBe(false);
  expect(posts.filter((post) => post.action === 'stop')).toHaveLength(1);
  expect((await getHarnessSummary(page)).disposeCalls).toBe(1);
});

// ---- a session that follows the Windows screen

const PAYLOAD = 'frontera_console_v2';

interface ConsoleHarness {
  activate: (allow: boolean) => void;
  console: (message: unknown) => void;
  renewed: (delay: number) => void;
  consoleSent: () => string[];
  plainPictures: () => boolean;
  makeQuadrantJpeg: (width: number, height: number) => Promise<number[]>;
  emitCleanup: (trigger: string) => void;
}

async function openWith(page: Page, payloadMark: string | undefined, bootstrapPayload: unknown, pilot = false): Promise<{ posts: URLSearchParams[] }> {
  const posts: URLSearchParams[] = [];
  await page.unrouteAll({ behavior: 'ignoreErrors' });
  await page.route('**/*', async (route) => {
    const req = route.request();
    if (req.url() === CSS_URL) return route.fulfill({ status: 200, contentType: 'text/css', body: fakeBundleCss });
    if (req.url() === JS_URL) return route.fulfill({ status: 200, contentType: 'application/javascript', body: fakeBundleJs });
    if (req.url() !== ENDPOINT_URL) return route.abort();
    if (req.method() === 'GET') {
      return route.fulfill({ status: 200, contentType: 'text/html; charset=utf-8', headers: { 'Content-Security-Policy': HARNESS_NO_INLINE_CSP }, body: syntheticViewerHtml({ payloadMark, pilot }) });
    }
    const post = new URLSearchParams(req.postData() ?? '');
    posts.push(post);
    const [status, body] = ({
      connect: [202, { state: 'pending' }],
      progress: [200, { state: 'authorized' }],
      viewer: [200, { state: 'connected', bootstrap: { ...sampleBootstrap(), ...(bootstrapPayload === undefined ? {} : { payload: bootstrapPayload }) } }],
      stop: [200, { state: 'stop_confirmed' }],
    } as Record<string, [number, unknown]>)[post.get('action') ?? '']!;
    return route.fulfill({ status, contentType: 'application/json', body: JSON.stringify(body) });
  });
  await page.goto(ENDPOINT_URL);
  return { posts };
}

const harness = <T>(page: Page, act: (h: ConsoleHarness) => T | Promise<T>): Promise<T> =>
  page.evaluate(`(${act.toString()})(globalThis.__ftFakeTransport)`) as Promise<T>;

test('a session that follows the Windows screen starts only when the page and the bootstrap agree', async ({ page }) => {
  const mismatch = 'This viewer does not fit this Frontera session. Session ended, confirmed by the computer. Go back to the computer and connect again.';
  for (const mark of ['', 'Console', 'console ', PAYLOAD, 'pictures']) {
    const { posts } = await openWith(page, mark, PAYLOAD);
    await expect(page.locator('#ft-status'), `mark "${mark}"`).toHaveText(mismatch);
    expect(posts.map((it) => it.get('action')), `mark "${mark}"`).toEqual(['stop']);
    expect((await getHarnessSummary(page)).prepareCalls).toBe(0);
  }
  for (const [mark, payload] of [['console', undefined], ['console', 'frontera_console_v1'], ['console', null], [undefined, PAYLOAD], [undefined, '']] as const) {
    const { posts } = await openWith(page, mark, payload);
    const updated = 'This computer needs an updated Frontera viewer. Refresh the page and try again. Session ended, confirmed by the computer.';
    await expect(page.locator('#ft-status'), `${mark} ${payload}`).toHaveText(mark ? updated : mismatch);
    expect(posts.map((it) => it.get('action'))).toEqual(['connect', 'progress', 'viewer', 'stop']);
    const summary = await getHarnessSummary(page);
    expect([summary.startCalls, summary.disposeCalls], 'nothing was opened').toEqual([0, 1]);
  }
});

test('only a session that follows the Windows screen names its payload, and Stop never does', async ({ page }) => {
  const base = ['csrf', 'handle', 'action'];
  for (const [mark, payload] of [['console', PAYLOAD], [undefined, undefined]] as const) {
    const { posts } = await openWith(page, mark, payload);
    await expect.poll(async () => (await getHarnessSummary(page)).startCalls).toBe(1);
    expect(await harness(page, (h) => h.plainPictures())).toBe(mark === undefined);
    await page.locator('#ft-stop').click();
    await expect(page.locator('#ft-status')).toHaveText('Session ended. The computer confirmed that it stopped.');
    const extra = mark ? ['payload'] : [];
    expect(posts.map((it) => [...it.keys()])).toEqual([[...base, ...extra], [...base, ...extra], [...base, 'kx', 'sign', ...extra], base]);
    expect(posts.map((it) => it.get('payload'))).toEqual(mark ? [PAYLOAD, PAYLOAD, PAYLOAD, null] : [null, null, null, null]);
  }
});

test('Stop can be reached on every screen, and the end says why', async ({ page }) => {
  const stop = page.locator('#ft-stop');
  const status = page.locator('#ft-status');
  const reachable = async (): Promise<void> => {
    for (const size of [{ width: 1320, height: 980 }, { width: 480, height: 640 }]) {
      await page.setViewportSize(size);
      await expect(stop).toBeEnabled();
      await stop.click({ trial: true });
    }
  };
  const begin = async (): Promise<void> => {
    await openWith(page, 'console', PAYLOAD);
    await expect.poll(async () => (await getHarnessSummary(page)).startCalls).toBe(1);
    await harness(page, (h) => h.activate(true));
    await expect(status).toHaveText('Waiting for remote screen…');
  };
  const screen = (kind: string, coverage: string, turn: number): Promise<void> => page.evaluate(async ({ kind, coverage, turn }) => {
    const h = (globalThis as unknown as { __ftFakeTransport: ConsoleHarness }).__ftFakeTransport;
    h.console({ op: 'switch', generation: turn, mapping: 0 });
    h.console({ op: 'screen', generation: turn, mapping: turn, kind, coverage, width: 400, height: 250, control: true });
    h.console({ op: 'frame', generation: turn, mapping: turn, frame: new Uint8Array([0, 0, 0, 0, 0, 0, 0, ...Array(17).fill(turn)]), jpeg: new Uint8Array(await h.makeQuadrantJpeg(400, 250)) });
  }, { kind, coverage, turn });

  await begin();
  await reachable();
  await screen('locked', 'milepost', 1);
  await expect(status).toHaveText('Lock screen. Click the screen to control it. The person at the computer has no Stop button on this screen. Only you can stop.');
  await reachable();
  await page.locator('#ft-screen').click();
  await expect(status).toHaveText('Lock screen. Press Enter or click to open the sign-in page. Esc releases your keyboard and mouse. The person at the computer has no Stop button on this screen. Only you can stop.');
  await reachable();
  await screen('uac', 'local', 2);
  await expect(page.locator('#ft-screen')).toBeVisible();
  await expect(status).toHaveText('Windows is showing an administrator prompt. It cannot be answered from here. Somebody at the computer must answer it.');
  await reachable();
  await harness(page, (h) => h.console({ op: 'switch', generation: 3, mapping: 0 }));
  await expect(status).toHaveText('Switching screens…');
  await expect(page.locator('#ft-screen')).toBeHidden();
  await reachable();
  await screen('sign_in', 'milepost', 4);
  await page.locator('#ft-screen').click();
  await page.keyboard.down('a');
  await stop.click();
  await expect(status).toHaveText('Session ended. The computer confirmed that it stopped.');
  await expect(page.locator('#ft-screen')).toBeHidden();
  const sent = await harness(page, (h) => h.consoleSent());
  expect(sent.at(-1), 'held keys are let go').toBe('input release');
  await page.keyboard.up('a');
  await page.keyboard.press('b');
  expect(await harness(page, (h) => h.consoleSent())).toEqual(sent);

  for (const [trigger, text] of [
    ['remote_stop', "Support ended on the computer's side"], ['invalid_console_message', 'The computer sent something this viewer cannot show'],
    ['invalid_manifest', 'This viewer does not fit this Frontera session'], ['first_frame_timeout', 'The first screen update timed out'],
    ['lane_dropped', 'Connection lost'], ['hard_expiry', 'Session time limit reached'],
  ] as const) {
    await begin();
    await page.evaluate((trigger) => (globalThis as unknown as { __ftFakeTransport: ConsoleHarness }).__ftFakeTransport.emitCleanup(trigger), trigger);
    await expect(status, trigger).toHaveText(`${text}. Session ended, confirmed by the computer.${trigger === 'invalid_manifest' ? ' Go back to the computer and connect again.' : ''}`);
    await expect(stop).toBeHidden();
  }
});

// ---- how the end looks and what it offers

interface EndLook { readonly color: string; readonly background: string; readonly mark: string; readonly border: string; readonly size: number }

const endLook = (page: Page): Promise<EndLook> => page.evaluate(() => {
  const end = document.getElementById('ft-end')!;
  const style = getComputedStyle(end);
  return { color: style.color, background: style.backgroundColor, mark: getComputedStyle(end, '::before').content, border: style.borderTopStyle, size: parseFloat(style.fontSize) };
});

// WCAG contrast of the text of an element against its own background.
const contrast = (page: Page, selector: string): Promise<number> => page.evaluate((selector) => {
  const style = getComputedStyle(document.querySelector(selector)!);
  const light = (color: string): number => {
    const [r, g, b] = color.match(/[\d.]+/g)!.map(Number).map((part) => part / 255).map((part) => part <= 0.04045 ? part / 12.92 : ((part + 0.055) / 1.055) ** 2.4) as [number, number, number];
    return 0.2126 * r + 0.7152 * g + 0.0722 * b;
  };
  const [low, high] = [light(style.color), light(style.backgroundColor)].sort((a, b) => a - b) as [number, number];
  return (high + 0.05) / (low + 0.05);
}, selector);

async function started(page: Page, stop: (route: Route) => Promise<void>): Promise<CapturedPost[]> {
  const posts = await routeViewerHarness(page, { stop });
  await page.goto(ENDPOINT_URL);
  await expect.poll(async () => (await getHarnessSummary(page)).startCalls).toBe(1);
  return posts;
}

const CONFIRMED = 'Session ended. The computer confirmed that it stopped.';
const UNCONFIRMED = 'Not confirmed: this computer may still be connected. Go back to the computer and choose Refresh status.';
const stops = (posts: CapturedPost[]): number => posts.filter((post) => post.action === 'stop').length;

test('a confirmed end and one that is not differ at a glance, and the red button is Stop', async ({ page }) => {
  let confirmed = true;
  const stopButton = page.locator('#ft-stop');
  const end = page.locator('#ft-end');
  const looks: EndLook[] = [];
  for (confirmed of [true, false]) {
    await page.unrouteAll({ behavior: 'ignoreErrors' });
    await started(page, (route) => fulfillJson(route, confirmed ? 200 : 503, { state: confirmed ? 'stop_confirmed' : 'stop_unconfirmed' }));
    await expect(end).toBeHidden();
    const buttons = await page.evaluate(() => ['ft-stop', 'ft-scale', 'ft-fullscreen'].map((id) => getComputedStyle(document.getElementById(id)!).backgroundColor));
    expect(buttons[0]).toBe('rgb(125, 48, 55)');
    expect(buttons[1]).toBe(buttons[2]);
    expect(buttons[1]).not.toBe(buttons[0]);
    expect(await contrast(page, '#ft-stop')).toBeGreaterThanOrEqual(4.5);
    await stopButton.hover();
    expect(await stopButton.evaluate((it) => getComputedStyle(it).backgroundColor)).toBe('rgb(151, 61, 66)');
    expect(await contrast(page, '#ft-stop')).toBeGreaterThanOrEqual(4.5);
    await stopButton.click();
    await expect(end).toHaveText(confirmed ? CONFIRMED : UNCONFIRMED);
    await expect(end).toBeInViewport({ ratio: 1 });
    await expect(page.locator('#ft-status'), 'a screen reader hears the same').toHaveText(confirmed ? CONFIRMED : UNCONFIRMED);
    expect(await contrast(page, '#ft-end')).toBeGreaterThanOrEqual(4.5);
    looks.push(await endLook(page));
    if (confirmed) {
      await expect(stopButton).toBeHidden();
      expect(await contrast(page, '#ft-back'), 'the main button').toBeGreaterThanOrEqual(4.5);
      expect(await page.locator('#ft-back').evaluate((it) => getComputedStyle(it).backgroundColor)).toBe('rgb(131, 221, 208)');
      await page.locator('#ft-back').hover();
      expect(await contrast(page, '#ft-back')).toBeGreaterThanOrEqual(4.5);
    }
    await page.setViewportSize({ width: 390, height: 700 });
    await expect(end, 'also on a narrow screen').toBeInViewport({ ratio: 1 });
    await page.setViewportSize({ width: 1320, height: 980 });
  }
  const [yes, no] = looks as [EndLook, EndLook];
  expect([yes.mark, no.mark]).toEqual(['"✓"', '"!"']);
  expect([yes.background, no.background], 'dark green and bright yellow').toEqual(['rgb(23, 63, 58)', 'rgb(244, 201, 93)']);
  for (const key of ['color', 'background', 'border'] as const) expect(yes[key], key).not.toBe(no[key]);
  expect(Math.min(yes.size, no.size)).toBeGreaterThanOrEqual(20);
});

test('Stop can be tried again after an end that is not confirmed, and each press is one request', async ({ page }) => {
  let answer: (route: Route) => Promise<void> = (route) => fulfillJson(route, 503, { state: 'stop_unconfirmed' });
  const posts = await started(page, (route) => answer(route));
  const stop = page.locator('#ft-stop');
  const status = page.locator('#ft-status');
  await stop.focus();
  await page.keyboard.press('Enter');
  await expect(status).toHaveText(UNCONFIRMED);
  await expect(stop).toHaveText('Try Stop again');
  await expect(stop, 'the keyboard finds it again').toBeFocused();
  expect(await page.title()).toBe('Not confirmed · Remote Viewer');

  const held = deferRoute();
  answer = async (route) => { await held.ready; await route.abort('failed'); };
  await stop.click();
  await expect(status).toHaveText('Trying Stop again…');
  await expect(stop).toBeDisabled();
  await page.evaluate(() => document.getElementById('ft-form')!.dispatchEvent(new SubmitEvent('submit', { cancelable: true })));
  expect(stops(posts), 'one at a time').toBe(2);
  await emitSignedStopConfirmation(page);
  held.release();
  await expect(status, 'what Milepost said before still holds without a new answer').toHaveText(UNCONFIRMED);
  await expect(stop).toBeEnabled();

  answer = (route) => fulfillJson(route, 200, { state: 'stop_confirmed' });
  await stop.click();
  await expect(status).toHaveText(CONFIRMED);
  await expect(stop).toBeHidden();
  expect(await page.title()).toBe('Ended · Remote Viewer');
  expect(stops(posts)).toBe(3);
  expect(posts.slice(-2).map((post) => [post.keys, post.handle])).toEqual(Array(2).fill([['csrf', 'handle', 'action'], VALID_HANDLE]));
  expect((await getHarnessSummary(page)).stopCalls, 'the connection itself is stopped once').toBe(1);
});

test('Stop is not offered again when Milepost no longer accepts it from this page', async ({ page }) => {
  for (const code of [403, 409]) {
    await page.unrouteAll({ behavior: 'ignoreErrors' });
    const posts = await started(page, (route) => fulfillJson(route, code, { state: 'unavailable' }));
    await page.locator('#ft-stop').click();
    await expect(page.locator('#ft-status')).toHaveText(UNCONFIRMED);
    await expect(page.locator('#ft-stop')).toBeHidden();
    expect(stops(posts)).toBe(1);
  }
});

test('while a session is live the link says that leaving stops it', async ({ page }) => {
  const held = deferRoute();
  await started(page, async route => {
    await held.ready;
    await fulfillJson(route, 200, { state: 'stop_confirmed' });
  });
  const back = page.locator('#ft-back');
  await expect(back).toHaveText('Back to computer');
  await page.evaluate(async () => {
    const h = (globalThis as unknown as { __ftFakeTransport: { activate: (allow: boolean) => void; makeQuadrantJpeg: (w: number, h: number) => Promise<number[]>; pushFrameBytes: (b: number[]) => Promise<void> } }).__ftFakeTransport;
    h.activate(true);
    await h.pushFrameBytes(await h.makeQuadrantJpeg(160, 90));
  });
  await expect(back).toHaveText('Stop and go back');
  expect(await page.title()).toBe('Remote Viewer');
  await page.locator('#ft-stop').click();
  try {
    await expect(back).toHaveText('Go back while stopping');
    await expect(page.locator('#ft-root')).toHaveAttribute('data-ended', 'pending');
    expect(await page.title()).toBe('Remote Viewer');
  } finally {
    held.release();
  }
  await expect(back).toHaveText('Back to computer');
  expect(await page.title()).toBe('Ended · Remote Viewer');
});

test('no status sentence moves a button or the picture while a session is live', async ({ page }) => {
  const stop = ' The person at the computer has no Stop button on this screen. Only you can stop.';
  const sentences = [
    'Desktop. Click the screen to control it.',
    `Lock screen. Click the screen to control it.${stop}`,
    `Lock screen. Press Enter or click to open the sign-in page. Esc releases your keyboard and mouse.${stop}`,
    `Windows sign-in. Your keyboard and mouse now go to this computer. Esc releases them.${stop}`,
    `Windows sign-in. Typing a password needs a physical keyboard. Sign in from a computer.${stop}`,
    'Typing stopped. Some keys may not have arrived. Click the screen, clear the password box and type it again.',
    'Connection is slow. Waiting for the picture…',
    'Keyboard and mouse are paused until the connection recovers.',
    'Windows changed the sign-in screen while you were typing. Some characters may already be in the box. Click the screen, clear the box and type it again.',
    'Check the sign-in screen before continuing. Some keys may not have arrived. Click the screen to control it.',
    "Waiting for the computer's screen. Something may be covering its Stop button. Windows may also be showing an administrator prompt, which only somebody at the computer can answer.",
    'Windows is showing an administrator prompt. It cannot be answered from here. Somebody at the computer must answer it.',
  ];
  const buttons = '<button id="ft-scale">Fill view</button><button id="ft-fullscreen">Fullscreen</button><form id="ft-form"><button id="ft-stop">Stop</button></form><a id="ft-back" href="#">Stop and go back</a>';
  const text = '<h1 id="ft-device">FINANCE-WS-04</h1><p id="ft-status"></p>';
  const boxes = (sentence: string) => page.evaluate((sentence) => {
    document.getElementById('ft-status')!.textContent = sentence;
    return ['ft-scale', 'ft-fullscreen', 'ft-stop', 'ft-back', 'ft-screen'].map((id) => JSON.stringify(document.getElementById(id)!.getBoundingClientRect()));
  }, sentence);
  // Exercise the full console toolbar, including the longest connection label.
  const name = '<div id="ft-name"><h1 id="ft-device">FINANCE-WS-0423</h1><p id="ft-size">1920 × 1080, now 50 %</p><span id="ft-connection">Interrupted</span></div><p id="ft-status"></p>';
  const toolbar = '<div id="ft-move-tab">Stop tab<button>\u2191</button><button>\u2193</button></div><select id="ft-quality"><option>Sharper text</option></select>' + buttons.replace('<button id="ft-scale">Fill view</button>', '<div id="ft-sizes"><button>Fit</button><button>Actual size</button><button id="ft-scale">Fill view</button></div>');
  const older = sentences.slice(0, 6);
  for (const [where, header, mark, said] of [['Milepost', `<div>${text}</div><div>${buttons}</div>`, '', older], ['one row', text + buttons, '', older],
    ['Windows screen', `<div>${name}</div><div>${toolbar}</div>`, ' data-payload="console"', sentences], ['Windows screen, one row', name + toolbar, ' data-payload="console"', sentences]] as const) {
    await page.setContent(`<!doctype html><style>${fakeBundleCss}</style><main id="ft-root" data-live${mark}><header>${header}</header><canvas id="ft-screen" tabindex="0"></canvas></main>`);
    for (const width of [360, 390, 480, 490, 700, 720, 800, 900, 1020, 1030, 1150, 1210, 1220, 1270, 1290, 1320, 1400, 1410, 1536, 1569, 1713, 1920]) {
      await page.setViewportSize({ width, height: 700 });
      const first = await boxes(sentences[0]!);
      for (const sentence of said) expect(await boxes(sentence), `${where} at ${width}: ${sentence}`).toEqual(first);
    }
  }
});

// ---- the picture of a session that follows the Windows screen: its size, its sharpness and a silent line

type Numbers = Record<string, number | boolean>;
interface LineHarness extends ConsoleHarness { emitCleanup: (trigger: string, renewal?: unknown, numbers?: Numbers) => void; emitEnd: (status: Record<string, unknown>) => void }

const consolePage = async (page: Page): Promise<{ posts: URLSearchParams[] }> => {
  const opened = await openWith(page, 'console', PAYLOAD);
  await expect.poll(async () => (await getHarnessSummary(page)).startCalls).toBe(1);
  await harness(page, (h) => h.activate(true));
  return opened;
};

// A screen of fine lines, so that every pixel is black or white and nothing in between. It is drawn as the host sends it: a whole
// picture first, and then the same pixels as tiles.
const showLines = (page: Page, width: number, height: number, turn = 1, sharp = true, offer = false, movement = false): Promise<void> => page.evaluate(async ({ width, height, turn, sharp, offer, movement }) => {
  const h = (globalThis as unknown as { __ftFakeTransport: ConsoleHarness }).__ftFakeTransport;
  const frame = (sequence: number) => new Uint8Array([0, 0, 0, 0, 0, 0, 0, ...Array(17).fill(sequence)]);
  const acks = () => h.consoleSent().filter((it) => it === 'ack').length;
  const until = async (count: number) => { while (acks() < count) await new Promise((resolve) => setTimeout(resolve, 5)); };
  const before = acks();
  h.console({ op: 'switch', generation: turn, mapping: 0 });
  h.console({ op: 'screen', generation: turn, mapping: turn, kind: 'ordinary', coverage: 'local', width, height, control: true });
  const half = [Math.floor(width / 2), Math.floor(height / 2)] as const;
  const jpeg = new Uint8Array(await h.makeQuadrantJpeg(...half));
  const at = jpeg[3] === 0xe0 ? 4 + new DataView(jpeg.buffer).getUint16(4) : 2;
  h.console({ op: 'frame', generation: turn, mapping: turn, frame: frame(2 * turn),
    jpeg: offer ? new Uint8Array([...jpeg.slice(0, at), 255, 254, 0, 10, ...new TextEncoder().encode('FC02-Q=1'),
      ...(movement ? [255, 254, 0, 10, ...new TextEncoder().encode('FC02-M=1')] : []), ...jpeg.slice(at)]) : jpeg });
  await until(before + 1);
  if (!sharp) return;
  const crc = (data: Uint8Array): number => {
    let sum = 0xffff_ffff;
    for (const byte of data) { sum ^= byte; for (let bit = 0; bit < 8; bit++) sum = sum & 1 ? (sum >>> 1) ^ 0xedb8_8320 : sum >>> 1; }
    return (sum ^ 0xffff_ffff) >>> 0;
  };
  const part = (name: string, data: Uint8Array): Uint8Array => {
    const all = new Uint8Array(12 + data.length);
    const view = new DataView(all.buffer);
    view.setUint32(0, data.length);
    all.set([...name].map((letter) => letter.charCodeAt(0)), 4);
    all.set(data, 8);
    view.setUint32(8 + data.length, crc(all.subarray(4, 8 + data.length)));
    return all;
  };
  const png = async (left: number, top: number, wide: number, high: number): Promise<Uint8Array> => {
    const rows = new Uint8Array(high * (1 + 3 * wide));
    for (let y = 0; y < high; y++) for (let x = 0; x < wide; x++) rows.fill(((left + x) * 7 + (top + y) * 3 + (left + x) * (top + y)) % 5 < 2 ? 0 : 255, y * (1 + 3 * wide) + 1 + 3 * x, y * (1 + 3 * wide) + 4 + 3 * x);
    const packed = new Uint8Array(await new Response(new Blob([rows]).stream().pipeThrough(new CompressionStream('deflate'))).arrayBuffer());
    const header = new Uint8Array([0, 0, wide >> 8, wide & 255, 0, 0, high >> 8, high & 255, 8, 2, 0, 0, 0]);
    return new Uint8Array(await new Blob([new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]), part('IHDR', header), part('IDAT', packed), part('IEND', new Uint8Array())] as BlobPart[]).arrayBuffer());
  };
  const tiles = [];
  for (let top = 0, index = 0; top < height; top += 64) for (let left = 0; left < width; left += 512, index++)
    tiles.push({ index, format: 'png', data: await png(left, top, Math.min(512, width - left), Math.min(64, height - top)) });
  h.console({ op: 'tiles', generation: turn, mapping: turn, frame: frame(2 * turn + 1), base: frame(2 * turn), tiles });
  await until(before + 2);
}, { width, height, turn, sharp, offer, movement });

// How many pixels of the display differ from the ones on the computer, in the part of the picture that can be seen.
// `moved`: the whole picture may be one pixel of the display beside the place that the page has asked for.
async function wrongPixels(page: Page, ratio: number, moved = 0): Promise<{ seen: number; wrong: number }> {
  await page.evaluate(() => { document.getElementById('ft-cover')!.style.display = 'none'; }); // No new pictures come here, so the line counts as silent.
  const shot = (await page.screenshot({ scale: 'device', animations: 'disabled' })).toString('base64');
  return page.evaluate(async ({ shot, ratio, moved }) => {
    const bitmap = await createImageBitmap(await (await new Response(Uint8Array.from(atob(shot), (letter) => letter.charCodeAt(0)))).blob());
    const drawing = new OffscreenCanvas(bitmap.width, bitmap.height);
    const context = drawing.getContext('2d')!;
    context.drawImage(bitmap, 0, 0);
    const canvas = document.getElementById('ft-screen')!.getBoundingClientRect();
    const around = document.getElementById('ft-scroll')!;
    const frame = around.getBoundingClientRect();
    const data = context.getImageData(0, 0, bitmap.width, bitmap.height).data;
    const real = document.querySelector<HTMLCanvasElement>('#ft-screen')!;
    const source = real.getContext('2d')!.getImageData(0, 0, real.width, real.height).data;
    const bars = [around.offsetWidth - around.clientWidth, around.offsetHeight - around.clientHeight] as const;
    const [right, bottom] = [Math.floor((frame.right - bars[0]) * ratio + 0.05), Math.floor((frame.bottom - bars[1]) * ratio + 0.05)];
    const [left, top] = [Math.ceil(frame.left * ratio - 0.05), Math.ceil(frame.top * ratio - 0.05)];
    const compare = (x0: number, y0: number): { seen: number; wrong: number } => {
      let seen = 0, wrong = 0;
      for (let y = Math.max(top, y0); y < Math.min(bottom, y0 + real.height); y++) for (let x = Math.max(left, x0); x < Math.min(right, x0 + real.width); x++) {
        seen++;
        if (Math.abs(data[(y * bitmap.width + x) * 4]! - source[((y - y0) * real.width + x - x0) * 4]!) > 8) wrong++; // At the very edge the browser rounds.
      }
      return { seen, wrong };
    };
    const tries = [];
    for (let down = -moved; down <= moved; down++) for (let across = -moved; across <= moved; across++)
      tries.push(compare(Math.round(canvas.left * ratio) + across, Math.round(canvas.top * ratio) + down));
    return tries.sort((a, b) => a.wrong - b.wrong)[0]!;
  }, { shot, ratio, moved });
}

const boxes = (page: Page) => page.evaluate(() => ['ft-screen', 'ft-fit', 'ft-actual', 'ft-scale', 'ft-fullscreen', 'ft-stop', 'ft-back'].map((id) => JSON.stringify(document.getElementById(id)!.getBoundingClientRect())));
const pressed = (page: Page) => page.evaluate(() => [...document.querySelectorAll('#ft-sizes > button')].filter((it) => it.getAttribute('aria-pressed') === 'true').map((it) => it.textContent));

for (const ratio of [1, 1.25, 1.5] as const) {
  test(`at actual size one pixel of the computer is one pixel here, with the display at ${ratio * 100} %`, async ({ playwright }) => {
    // The browser itself is told the scale, as Windows does it. The one that Playwright can set for a page only enlarges what is
    // already laid out, and then the edges fall elsewhere.
    const browser = await playwright.chromium.launch({ args: [`--force-device-scale-factor=${ratio}`, `--window-size=${Math.round(1_601 / ratio)},${Math.round(1_003 / ratio)}`] });
    try {
      const page = await (await browser.newContext({ viewport: null })).newPage();
      await consolePage(page);
      const [real, width, height] = await page.evaluate(() => [devicePixelRatio, innerWidth * devicePixelRatio, innerHeight * devicePixelRatio] as const);
      expect([real, width > 1_500, height > 850], `${width} x ${height}`).toEqual([ratio, true, true]);
      await showLines(page, 1_280, 720);
      expect(await pressed(page), 'it fits, so this is how it starts').toEqual(['Actual size']);
      await expect(page.locator('#ft-size')).toHaveText('1280 × 720');
      let shown = await wrongPixels(page, ratio);
      expect(shown).toEqual({ seen: 1_280 * 720, wrong: 0 });

      await showLines(page, 1_366, 768, 2); // Odd sizes and odd margins.
      shown = await wrongPixels(page, ratio);
      expect(shown).toEqual({ seen: 1_366 * 768, wrong: 0 });

      await showLines(page, 1_920, 1_080, 3); // Larger than the window. It is made smaller until somebody wants it sharp.
      expect(await pressed(page)).toEqual(['Fit']);
      const taken = await page.evaluate((ratio) => { const it = document.querySelector<HTMLCanvasElement>('#ft-screen')!, box = it.getBoundingClientRect(); return [[it.width, it.height], [box.width * ratio, box.height * ratio].map(Math.round)]; }, ratio);
      expect(taken[0], 'it is made smaller once, with care, and the browser does not do it again').toEqual(taken[1]);
      shown = await wrongPixels(page, ratio);
      expect([shown.wrong, shown.seen]).toEqual([0, taken[0]![0]! * taken[0]![1]!]);
      await page.locator('#ft-actual').click();
      expect(await pressed(page)).toEqual(['Actual size']);
      for (const [left, top] of [[0, 0], [100, 60], [10_000, 10_000]]) {
        await page.evaluate(([left, top]) => document.getElementById('ft-scroll')!.scrollTo(left!, top!), [left, top]);
        shown = await wrongPixels(page, ratio);
        expect(shown.wrong, `scrolled to ${left}, ${top}`).toBe(0);
        expect(shown.seen).toBeGreaterThan(1_000_000);
      }
    } finally {
      await browser.close();
    }
  });
}

test('no pixel is mixed with another one when the page is enlarged after it was laid out', async ({ browser }) => {
  for (const ratio of [1.25, 1.5]) {
    const context = await browser.newContext({ deviceScaleFactor: ratio, viewport: { width: Math.round(1_601 / ratio), height: Math.round(1_003 / ratio) } });
    try {
      const page = await context.newPage();
      await consolePage(page);
      await showLines(page, 1_366, 768);
      expect(await pressed(page)).toEqual(['Actual size']);
      const { seen, wrong } = await wrongPixels(page, ratio, 1);
      expect(seen).toBeGreaterThan(1_000_000);
      expect(wrong, 'only the outermost row and column can end between two pixels of the display').toBeLessThan(1_366 + 768);
    } finally {
      await context.close();
    }
  }
});

test('a page scroll realigns the picture when the stage moves by part of a pixel without resizing', async ({ page }) => {
  await consolePage(page);
  await showLines(page, 800, 600, 1, false);
  const offset = await page.evaluate(() => {
    document.getElementById('ft-stage')!.style.top = `${0.5 / devicePixelRatio}px`;
    window.dispatchEvent(new Event('scroll'));
    const top = document.getElementById('ft-screen')!.getBoundingClientRect().top * devicePixelRatio;
    return Math.abs(top - Math.round(top));
  });
  expect(offset).toBeLessThan(0.05);
});

test('a 1.33.10 desktop receives painted and cleared receipts but no quality preference across switches', async ({ page }) => {
  await consolePage(page);
  await showLines(page, 800, 600, 1, false);
  const quality = page.getByRole('combobox', { name: 'Picture quality' });
  await expect(quality).toBeDisabled();
  await expect(quality).toHaveValue('automatic');
  await expect(page.locator('#ft-screen')).toBeVisible();
  expect(await harness(page, (h) => h.consoleSent())).toEqual(['ack']);
  await showLines(page, 800, 600, 2, false, true);
  await quality.selectOption('text');
  await showLines(page, 800, 600, 3, false);
  await expect(quality).toBeDisabled();
  await expect(quality).toHaveValue('automatic');
  // Every switch retires the old picture, even when its painted receipt was already sent.
  expect(await harness(page, (h) => h.consoleSent())).toEqual(['ack', 'cleared', 'ack', 'quality', 'cleared', 'ack']);
  await showLines(page, 800, 600, 4, false, true);
  await expect(quality).toHaveValue('text');
  expect(await harness(page, (h) => h.consoleSent())).toEqual(['ack', 'cleared', 'ack', 'quality', 'cleared', 'ack', 'cleared', 'ack', 'quality']);
});

test('only a current movement offer enables the Stop tab arrows by keyboard and mouse', async ({ page }) => {
  await consolePage(page);
  const up = page.getByRole('button', { name: 'Move Stop tab up' });
  const down = page.getByRole('button', { name: 'Move Stop tab down' });
  await showLines(page, 800, 600, 1, false, true);
  await expect(up).toBeDisabled();
  await expect(up).toHaveAttribute('title', /Requires .*Stop tab movement support/);
  await showLines(page, 800, 600, 2, false, true, true);
  await up.press('Enter');
  await expect(down).toBeDisabled();
  expect(await down.getAttribute('title')).toContain('Stop tab move requested');
  await expect(page.locator('#ft-status')).toContainText('Stop tab move requested');
  await page.locator('#ft-screen').click();
  await page.keyboard.press('ArrowRight');
  expect((await harness(page, h => h.consoleSent())).some(op => op.startsWith('input'))).toBe(false);
  await showLines(page, 800, 600, 3, false, true, true);
  await expect(page.locator('#ft-status')).not.toContainText('Stop tab');
  await down.click();
  await showLines(page, 800, 600, 4, false);
  await expect(down).toBeDisabled();
  await expect(down).toHaveAttribute('title', /Requires .*Stop tab movement support/);
  expect((await harness(page, h => h.consoleSent())).filter(op => op === 'moveTab')).toHaveLength(2);
  const health = page.locator('#ft-connection');
  await health.focus();
  await expect(page.locator('#ft-delay')).toBeVisible();
  await expect(page.locator('#ft-delay')).toContainText('5 min');
  await health.press('Escape');
  await expect(page.locator('#ft-delay')).toBeHidden();
});

test('held Enter cannot repeat a tab step after a refusal, silence or a switch', async ({ page }) => {
  await consolePage(page);
  await showLines(page, 800, 600, 1, false, true, true);
  const up = page.getByRole('button', { name: 'Move Stop tab up' });
  const status = page.locator('#ft-status');
  const count = () => harness(page, h => h.consoleSent().filter(op => op === 'moveTab').length);
  await up.focus();
  await page.keyboard.down('Enter');
  await expect(up).toBeDisabled();
  await expect(status).toContainText('move requested');
  const picture = (sequence: number) => page.evaluate(async sequence => {
    const h = (globalThis as unknown as { __ftFakeTransport: ConsoleHarness }).__ftFakeTransport;
    const jpeg = new Uint8Array(await h.makeQuadrantJpeg(800, 600));
    const before = h.consoleSent().length;
    h.console({ op: 'frame', generation: 1, mapping: 1, frame: new Uint8Array([0, 0, 0, 0, 0, 0, 0, ...Array(17).fill(sequence)]), jpeg });
    while (h.consoleSent().length === before) await new Promise(resolve => setTimeout(resolve, 5));
    return h.consoleSent().at(-1);
  }, sequence);
  expect(await picture(3)).toBe('ack');
  await expect(up).toBeDisabled();
  await expect(status).toContainText('move requested');
  expect(await picture(4)).toBe('ack');
  await expect(up).toBeEnabled();
  await expect(status).toContainText('Stop tab did not move');
  await expect(status).toContainText('The pointer may be too close. Click the screen to resume control. Move the pointer away from the tab and try again.');
  await page.keyboard.down('Enter');
  expect(await count()).toBe(1);
  await page.keyboard.up('Enter');
  await page.keyboard.down('Enter');
  expect(await count()).toBe(2);
  await expect(page.locator('#ft-root')).toHaveAttribute('data-line', 'slow');
  await expect(up).toBeDisabled();
  await expect(status).toContainText('Waiting for the picture');
  await showLines(page, 800, 600, 3, false, true, true); // The last picture was already number four.
  await expect(up).toBeEnabled();
  await expect(status).not.toContainText('Stop tab');
  await page.keyboard.down('Enter');
  await page.keyboard.up('Enter');
  expect(await count()).toBe(2);
});

test('the indicator omits hidden time and reports a host pause before the banner appears', async ({ page }) => {
  await consolePage(page);
  await showLines(page, 800, 600, 1, false, true, true);
  const up = page.getByRole('button', { name: 'Move Stop tab up' });
  await expect(up).toBeEnabled();
  const health = page.locator('#ft-connection');
  const state = await harness(page, h => {
    h.renewed(63);
    const label = () => document.getElementById('ft-connection')!.dataset.state;
    const good = label();
    h.console({ op: 'paused', generation: 1, mapping: 1, paused: true });
    return [good, label(), document.getElementById('ft-root')!.dataset.line ?? null];
  });
  expect(state).toEqual(['Good', 'Unsteady', null]);
  await expect(up).toBeDisabled();
  expect(await up.getAttribute('title')).toContain('Keyboard and mouse are paused');
  await expect(page.locator('#ft-delay')).toContainText('Frontera service (not the computer) took 63 ms');
  const visibility = (hidden: boolean) => page.evaluate(hidden => {
    Object.defineProperty(document, 'hidden', { configurable: true, value: hidden });
    document.dispatchEvent(new Event('visibilitychange'));
  }, hidden);
  await visibility(true);
  await page.waitForTimeout(1_600);
  await harness(page, h => h.renewed(1_600));
  await visibility(false);
  await expect(health).toHaveAttribute('data-state', 'Checking');
  await harness(page, h => h.renewed(0));
  await expect(page.locator('#ft-delay')).toContainText('last 5 min: 0');
});

test('the three sizes are one choice, follow the window until somebody chooses, and never move a button', async ({ page }) => {
  await page.setViewportSize({ width: 1_400, height: 900 });
  await consolePage(page);
  for (const button of await page.locator('#ft-sizes > button').all()) await expect(button).toBeDisabled();
  const quality = page.getByRole('combobox', { name: 'Picture quality' });
  await expect(quality).toBeDisabled();
  await expect(quality.locator('option')).toHaveText(['Automatic', 'Sharper text', 'Faster']);
  await showLines(page, 1_280, 720, 1, true, true);
  await expect(quality).toBeEnabled();
  await expect(quality).toHaveValue('automatic');
  await quality.selectOption('text');
  await expect(quality).toHaveValue('text');
  await quality.selectOption('automatic');
  const box = async () => { const it = (await page.locator('#ft-screen').boundingBox())!; return [it.width, it.height].map(Math.round); };
  expect([await pressed(page), await box()]).toEqual([['Actual size'], [1_280, 720]]);
  const buttons = (await boxes(page)).slice(1);
  await page.setViewportSize({ width: 1_000, height: 900 });
  await expect.poll(() => pressed(page)).toEqual(['Fit']);
  expect(await box(), 'all of it, in its own proportions').toEqual([1_000, 563]);
  await page.setViewportSize({ width: 1_400, height: 900 });
  await expect.poll(() => pressed(page)).toEqual(['Actual size']);

  await page.locator('#ft-fit').click();
  expect([await pressed(page), (await box())[0]], 'as large as possible').toEqual([['Fit'], 1_400]);
  await page.locator('#ft-scale').click();
  const stage = (await page.locator('#ft-stage').boundingBox())!;
  expect([await pressed(page), await box()]).toEqual([['Fill view'], [stage.width, stage.height].map(Math.round)]);
  expect((await boxes(page)).slice(1)).toEqual(buttons);
  await showLines(page, 1_280, 720, 2);
  expect(await pressed(page), 'the next screen keeps the choice').toEqual(['Fill view']);

  // A click means the same place in every size.
  for (const size of ['#ft-fit', '#ft-actual', '#ft-scale']) {
    await page.locator(size).click();
    const at = (await page.locator('#ft-screen').boundingBox())!;
    await page.mouse.click(at.x + at.width / 4, at.y + at.height / 2);
    const moves = await page.evaluate(() => (globalThis as unknown as { __ftFakeTransport: { consoleMoves: () => { x: number; y: number }[] } }).__ftFakeTransport.consoleMoves());
    const last = moves.at(-1)!;
    expect([Math.abs(last.x - 65_535 / 4) < 120, Math.abs(last.y - 65_535 / 2) < 120], size).toEqual([true, true]);
  }
});

test('the page says how large the screen of the computer is, and when its picture is smaller for longer', async ({ page }) => {
  await page.clock.install();
  await consolePage(page);
  const size = page.locator('#ft-size');
  await expect(size).toHaveText('');
  await showLines(page, 1_920, 1_080, 1, false);
  await expect(size).toHaveText('1920 × 1080');
  await page.clock.runFor(2_100);
  await expect(size).toHaveText('1920 × 1080, now 50 %');
  await expect(size).toHaveAttribute('title', 'The picture comes with 960 × 540 pixels at the moment, to keep up with the connection');
  await page.clock.resume();
  await showLines(page, 1_920, 1_080, 2);
  await expect(size).toHaveText('1920 × 1080');
  await page.clock.runFor(2_100);
  await expect(size, 'it is sharp now').toHaveText('1920 × 1080');
  await page.locator('#ft-stop').click();
  await expect(size).toBeHidden();
});

test('a rough picture turns sharp in its place, without a flash', async ({ page }) => {
  await page.setViewportSize({ width: 1_000, height: 700 });
  await consolePage(page);
  // Everything that could be seen while it changes: another place or size, an empty canvas, a canvas that is not there.
  await page.evaluate(() => {
    const canvas = document.querySelector<HTMLCanvasElement>('#ft-screen')!;
    const seen: string[] = (globalThis as unknown as { seen: string[] }).seen = [];
    const watch = (): void => {
      if (!canvas.hidden) {
        const box = canvas.getBoundingClientRect();
        const [, , , solid] = canvas.getContext('2d')!.getImageData(canvas.width >> 1, canvas.height >> 1, 1, 1).data;
        seen.push(JSON.stringify([box.left, box.top, box.width, box.height, canvas.width, canvas.height, solid, document.getElementById('ft-root')!.getAttribute('data-line')]));
      }
      requestAnimationFrame(watch);
    };
    watch();
  });
  for (const turn of [1, 2]) { // Smaller than the PC's screen, and then at its actual size.
    await page.evaluate(() => { (globalThis as unknown as { seen: string[] }).seen.length = 0; });
    await showLines(page, 1_920, 1_080, turn);
    await page.waitForTimeout(150);
    const seen = new Set(await page.evaluate(() => (globalThis as unknown as { seen: string[] }).seen));
    expect([...seen], 'one and the same all the time').toHaveLength(1);
    expect([...seen][0]).toContain(',255,null]');
    await page.locator('#ft-actual').click();
  }
});

const freshPair = (page: Page, first: number) => page.evaluate(async first => {
  const h = (globalThis as unknown as { __ftFakeTransport: ConsoleHarness }).__ftFakeTransport;
  const jpeg = new Uint8Array(await h.makeQuadrantJpeg(1_280, 720));
  for (const sequence of [first, first + 1]) {
    const acks = h.consoleSent().filter((it) => it === 'ack').length;
    h.console({ op: 'frame', generation: 1, mapping: 1, frame: new Uint8Array([0, 0, 0, 0, 0, 0, 0, ...Array(17).fill(sequence)]), jpeg });
    while (h.consoleSent().filter((it) => it === 'ack').length === acks) await new Promise((resolve) => setTimeout(resolve, 5));
  }
}, first);

test('a silent line moves nothing on the page and leaves the keyboard where it was', async ({ page }) => {
  for (const width of [1_320, 700]) {
    await page.setViewportSize({ width, height: 800 });
    await consolePage(page);
    await showLines(page, 1_280, 720);
    await freshPair(page, 48); // Preparing the tiles can itself take longer than the silence limit.
    await page.locator('#ft-screen').click();
    const status = page.locator('#ft-status');
    const root = page.locator('#ft-root');
    const cover = page.locator('#ft-cover');
    await expect(status).toHaveText('Desktop. Your keyboard and mouse now go to this computer. Esc releases them.');
    await expect(cover).toBeHidden();
    const before = await boxes(page);
    await expect(root).toHaveAttribute('data-line', 'slow');
    expect(await boxes(page), `slow at ${width}`).toEqual(before);
    await expect(status).toHaveText('Connection is slow. Waiting for the picture…');
    await expect(cover).toBeVisible();
    await expect(root).toHaveAttribute('data-line', 'covered');
    expect(await boxes(page), `covered at ${width}`).toEqual(before);
    const look = await cover.evaluate((it) => { const style = getComputedStyle(it); return [style.opacity, style.backgroundColor, style.pointerEvents]; });
    expect(look, 'nothing of the old picture can be seen').toEqual(['1', 'rgb(9, 20, 25)', 'none']);
    expect(await page.evaluate(() => document.activeElement?.id)).toBe('ft-screen');
    await page.locator('#ft-stop').click({ trial: true });
    await page.evaluate(() => { document.getElementById('ft-scroll')!.scrollTop = 0; });

    // Two pictures close together, and everything is as it was.
    await freshPair(page, 50);
    await expect(root).not.toHaveAttribute('data-line', /./);
    expect(await cover.evaluate(it => getComputedStyle(it).transitionDuration)).toBe('0s');
    await expect(status).toHaveText('Desktop. Your keyboard and mouse now go to this computer. Esc releases them.');
    expect(await boxes(page), `back at ${width}`).toEqual(before);
    await expect(cover).toBeHidden();
    await page.locator('#ft-stop').click();
    await expect(page.locator('#ft-end')).toBeVisible();
    await expect(cover, 'and the end is never under it').toBeHidden();
  }
});

test('a pause says so above a picture that stays clear, and moves nothing', async ({ page }) => {
  await consolePage(page);
  await showLines(page, 1_280, 720);
  await freshPair(page, 48); // Start paused on a current picture, even if generating tiles was slow.
  await page.locator('#ft-screen').click();
  const before = await boxes(page);
  const pause = (paused: boolean) => page.evaluate((paused) => (globalThis as unknown as { __ftFakeTransport: ConsoleHarness }).__ftFakeTransport.console({ op: 'paused', generation: 1, mapping: 1, paused }), paused);
  await pause(true);
  const cover = page.locator('#ft-cover');
  await expect(page.locator('#ft-root')).toHaveAttribute('data-line', 'paused');
  await expect(cover).toHaveText('Keyboard and mouse are paused until the connection recovers.');
  await expect(page.locator('#ft-status')).toHaveText('Keyboard and mouse are paused until the connection recovers.');
  const [clear, words, stage] = await page.evaluate(() => [getComputedStyle(document.getElementById('ft-cover')!).backgroundColor, document.querySelector('#ft-cover > p')!.getBoundingClientRect().top, document.getElementById('ft-stage')!.getBoundingClientRect().top] as const);
  expect([clear, words - stage < 40]).toEqual(['rgba(0, 0, 0, 0)', true]);
  expect(await boxes(page)).toEqual(before);
  await pause(false);
  await expect(page.locator('#ft-status')).toHaveText('Desktop. Your keyboard and mouse now go to this computer. Esc releases them.');
  await expect(page.locator('#ft-root')).not.toHaveAttribute('data-line', /./);
  // The line is silent now, as nothing comes here. Then the words are the other ones again.
  await expect(page.locator('#ft-root')).toHaveAttribute('data-line', 'slow');
  await expect(cover).toHaveText('Connection is slow. Waiting for the picture…');
});

test('a session of another version ends before anything is shown, and says what to do', async ({ page }) => {
  const text = 'This computer needs an updated Frontera viewer. Refresh the page and try again.';
  // Milepost refuses to connect this viewer with a computer that speaks another version.
  await page.unrouteAll({ behavior: 'ignoreErrors' });
  const posts = await routeViewerHarness(page, { connect: (route) => fulfillJson(route, 409, { state: 'unavailable' }), stop: (route) => fulfillJson(route, 200, { state: 'stopped' }) });
  await page.goto(ENDPOINT_URL);
  await expect(page.locator('#ft-status'), 'the older kind of page has the older words').toHaveText('Could not connect to this computer. No connection was opened. Go back to the computer and choose Refresh status.');
  await page.route(ENDPOINT_URL, (route) => route.request().method() === 'GET'
    ? route.fulfill({ status: 200, contentType: 'text/html; charset=utf-8', headers: { 'Content-Security-Policy': HARNESS_NO_INLINE_CSP }, body: syntheticViewerHtml({ payloadMark: 'console' }) }) : route.fallback());
  await page.goto(ENDPOINT_URL);
  await expect(page.locator('#ft-status')).toHaveText(`${text} No connection was opened.`);
  expect(posts.map((post) => post.action)).toEqual(['connect', 'stop', 'connect', 'stop']);
  expect((await getHarnessSummary(page)).startCalls).toBe(0);
  // It also looks for itself.
  for (const payload of ['frontera_console_v1', null, undefined]) {
    await openWith(page, 'console', payload);
    await expect(page.locator('#ft-status')).toHaveText(`${text} Session ended, confirmed by the computer.`);
    await expect(page.locator('#ft-screen')).toBeHidden();
    expect((await getHarnessSummary(page)).startCalls).toBe(0);
  }
});

test('the reason comes first, and what only the computer knows is said as that', async ({ page }) => {
  const numbers: Numbers = { localLeaseMs: 8_123, peerLeaseMs: -1, askedMs: 40, replyMs: 12, peerMs: 77, screenMs: 5_000, receivedMs: 100_000, paintedMs: 3, displayGapMs: 16, queuedKiB: 0, copiesUsed: 2, hidden: false };
  const signed = (reason: string, confirmed = reason === 'stop_confirmed') => ({ state: confirmed ? 'stopped' : 'expired', reason, confirmed, signedEnded: true, digest: 'd', endedMs: 1 });
  const logs = viewerLogs(page);
  for (const [trigger, word, ended, text] of [
    ['remote_stop', 'remote_stop', signed('stop_confirmed'), "Support ended on the computer's side."], ['remote_stop', 'remote_stop', signed('lease_expired'), 'The connection to the computer timed out.'],
    ['remote_stop', 'remote_stop', signed('progress_timeout'), 'Milepost could not renew this session.'], ['remote_stop', 'remote_stop', signed('lane_dropped'), 'The connection to the computer was lost.'],
    ['picture_stale', 'picture_stale', signed('stop_confirmed'), 'Screen updates timed out.'], ['frame_timeout', 'frame_timeout', signed('lease_expired'), 'Screen updates timed out.'],
    ['lane_dropped', 'lane_dropped', signed('stop_confirmed'), 'Connection lost.'], ['anything <b>else', 'protocol_error', signed('stop_confirmed'), 'Viewer ended the connection.'],
  ] as const) {
    logs.length = 0;
    await consolePage(page);
    await page.evaluate(({ trigger, numbers, ended }) => {
      const h = (globalThis as unknown as { __ftFakeTransport: LineHarness }).__ftFakeTransport;
      h.emitCleanup(trigger, undefined, numbers);
      h.emitEnd(ended);
    }, { trigger, numbers, ended });
    await expect(page.locator('#ft-status'), `${trigger} ${ended.reason}`).toHaveText(`${text} Session ended, confirmed by the computer.`);
    expect(logs, 'the numbers are there for every reason').toEqual([
      `Frontera: ended, trigger=${word} origin=${word === 'remote_stop' ? 'relay' : 'viewer'} local_lease_left_ms=8123 peer_lease_left_ms=none last_question_ms=40 last_reply_took_ms=12 last_peer_renewal_ms=77 `
        + 'screen_ms=5000 last_picture_ms=99999 last_paint_ms=3 display_gap_ms=16 queued_kib=0 copies_used=2 hidden=false picture_count=0 tile_count=0 paused_count=0 slow_count=0 covered_count=0 resync_count=0 failed_picture_count=0',
      `Frontera: terminal=${ended.reason} confirmed=${ended.confirmed}`]);
  }
});

test('a renewal that came too late is told with the longer limits of this kind of session', async ({ page }) => {
  const logs = viewerLogs(page);
  for (const [windowMs, told] of [[10_000, true], [10_001, false]] as const) {
    logs.length = 0;
    await consolePage(page);
    await page.evaluate((windowMs) => (globalThis as unknown as { __ftFakeTransport: LineHarness }).__ftFakeTransport.emitCleanup('lease_expired', {
      source: 'viewer', elapsedMs: 10_003, windowMs, viewer: { waiting: 'reply', sentMs: 9_743, peerMs: 31, displayGapMs: 20, queuedKiB: 0, hidden: false, signedMs: 10_000, replyMs: 104, copiesUsed: 3 },
    }), windowMs);
    await expect(page.locator('#ft-status')).toContainText('The connection to the computer timed out.');
    expect(logs).toEqual(told ? ['Frontera: Viewer renewal timed out (10003 ms elapsed, 10000 ms available) [waiting for reply, sent 9743 ms ago, peer 31 ms ago, display gap 20 ms, 0 KiB queued, visible, signed 10000 ms, last reply 104 ms, copies used 3]'] : []);
  }
});

test('the progress call outlasts a silent line, one at a time, and ends at once when Milepost says no', async ({ page }) => {
  const seen: { at: number; open: number }[] = [];
  let open = 0;
  let answer: (route: Route, turn: number) => Promise<void> = (route) => fulfillJson(route, 200, { state: 'authorized' });
  const begin = async (): Promise<void> => {
    await page.unrouteAll({ behavior: 'ignoreErrors' });
    seen.length = open = 0;
    let claimed = false;
    await routeViewerHarness(page, {
      stop: (route) => fulfillJson(route, 200, { state: 'stop_confirmed' }),
      viewer: (route) => { claimed = true; return fulfillJson(route, 200, { state: 'connected', bootstrap: { ...sampleBootstrap(), payload: PAYLOAD } }); },
      progress: async (route) => {
        if (!claimed) return fulfillJson(route, 200, { state: 'authorized' });
        seen.push({ at: Date.now(), open: ++open });
        try { await answer(route, seen.length); } catch { /* The page has given it up. */ } finally { open--; }
      },
    });
    await page.route(ENDPOINT_URL, (route) => route.request().method() === 'GET'
      ? route.fulfill({ status: 200, contentType: 'text/html; charset=utf-8', headers: { 'Content-Security-Policy': HARNESS_NO_INLINE_CSP }, body: syntheticViewerHtml({ payloadMark: 'console' }) }) : route.fallback());
    await page.goto(ENDPOINT_URL);
    await expect.poll(async () => (await getHarnessSummary(page)).startCalls).toBe(1);
  };
  const status = page.locator('#ft-status');
  const gap = (from: number, to: number) => seen[to]!.at - seen[from]!.at;
  test.setTimeout(120_000);

  // An answer after eight seconds is in time, and nothing else is asked meanwhile.
  answer = async (route, turn) => { if (turn === 1) await new Promise((resolve) => setTimeout(resolve, 8_000)); await fulfillJson(route, 200, { state: 'authorized' }); };
  await begin();
  await expect.poll(() => seen.length, { timeout: 25_000 }).toBe(3);
  expect([Math.max(...seen.map((it) => it.open)), gap(0, 1) >= 9_900]).toEqual([1, true]);
  await expect(page.locator('#ft-end')).toBeHidden();

  // A request that the line has broken is asked again.
  answer = (route, turn) => turn === 1 || turn === 2 ? route.abort('connectionreset') : fulfillJson(route, 200, { state: 'authorized' });
  await begin();
  await expect.poll(() => seen.length, { timeout: 25_000 }).toBe(4);
  expect([gap(0, 1) >= 1_900, gap(1, 2) >= 1_900]).toEqual([true, true]);
  await expect(page.locator('#ft-end')).toBeHidden();

  // Without any answer it ends after twelve seconds.
  answer = () => new Promise(() => undefined);
  await begin();
  await expect.poll(() => seen.length, { timeout: 10_000 }).toBe(1);
  await expect(status).toHaveText('Milepost could not renew this session. Session ended, confirmed by the computer.', { timeout: 20_000 });
  expect([Date.now() - seen[0]!.at >= 11_900, Date.now() - seen[0]!.at < 14_000, seen.length]).toEqual([true, true, 1]);

  // A no is a no.
  answer = (route) => fulfillJson(route, 503, { state: 'unavailable' });
  await begin();
  await expect(status).toHaveText('Milepost could not renew this session. Session ended, confirmed by the computer.');
  expect([seen.length, Date.now() - seen[0]!.at < 3_000]).toEqual([1, true]);
});

test('FC03 selects exactly the page payload and never confirms on a broker response alone', async ({page}) => {
  await page.clock.install();
  const direct = 'frontera_console_v3';
  const { posts } = await openWith(page, direct, direct);
  await expect.poll(async () => (await getHarnessSummary(page)).startCalls).toBe(1);
  await page.locator('#ft-stop').click();
  await expect.poll(() => posts.filter(p => p.get('action') === 'stop').length).toBe(1);
  // A valid progress renewal can race the click on a busy machine.
  expect(posts.filter(p => p.get('action') !== 'progress').map(p => p.get('action'))).toEqual(['connect','viewer','stop']);
  expect(posts.some(p => p.get('action') === 'progress')).toBe(true);
  for (const post of posts) expect(post.get('payload')).toBe(post.get('action') === 'stop' ? null : direct);
  await expect(page.locator('#ft-root')).toHaveAttribute('data-ended', 'pending');
  await page.clock.fastForward(8001);
  await expect(page.locator('#ft-root')).toHaveAttribute('data-ended', 'unconfirmed');
  await harness(page, h => (h as LineHarness).emitEnd({
    state:'stopped', signedEnded:true, confirmed:true, reason:'stop_confirmed',
  }));
  await expect(page.locator('#ft-root')).toHaveAttribute('data-ended', 'unconfirmed');
});

test('FC03 confirms only when the signed transport result and the broker agree in time', async ({page}) => {
  const direct = 'frontera_console_v3';
  await openWith(page, direct, direct);
  await expect.poll(async () => (await getHarnessSummary(page)).startCalls).toBe(1);
  await page.locator('#ft-stop').click();
  await harness(page, h => (h as LineHarness).emitEnd({
    state:'stopped', signedEnded:true, confirmed:true, reason:'stop_confirmed',
  }));
  await expect(page.locator('#ft-root')).toHaveAttribute('data-ended', 'confirmed');
});

for (const choice of ['allow','decline','different version']) test('FC03 pilot page, '+choice, async ({page}) => {
  await page.addInitScript(version => {
    Object.defineProperty(navigator, 'userAgentData', {value:{
      platform:'Windows', getHighEntropyValues:async () => ({fullVersionList:[{brand:'Microsoft Edge',version}]}),
    }});
  }, choice === 'different version' ? '120.0.1.3' : '120.0.1.2');
  const direct = 'frontera_console_v3', local = [100,80,1,11].join('.');
  const {posts} = await openWith(page,direct,direct,true);
  if (choice !== 'different version') {
    const dialog = page.locator('#ft-pilot');
    await expect(dialog).toBeVisible();
    expect(posts).toHaveLength(0);
    await expect(dialog.getByText('Allow direct this session')).toBeDisabled();
    await dialog.locator('input').fill(local);
    await dialog.getByText(choice === 'allow' ? 'Allow direct this session' : 'Use WebSockets').click();
  }
  await expect.poll(async () => (await getHarnessSummary(page)).startCalls).toBe(1);
  await expect(page.locator('#ft-pilot')).toHaveCount(0);
  type PilotHarness = ConsoleHarness & { pilotEligible():boolean; routeScreen(route:string, generation:number):void };
  expect(await harness(page,h => (h as PilotHarness).pilotEligible())).toBe(choice === 'allow');
  await harness(page,h => { h.activate(true); (h as PilotHarness).routeScreen('WSS',1); });
  await expect(page.locator('#ft-status')).toHaveText(/^WSS /);
  if (choice === 'allow') {
    await harness(page,h => (h as PilotHarness).routeScreen('Direct',2));
    await expect(page.locator('#ft-status')).toHaveText(/^Direct /);
  }
  await page.locator('#ft-stop').click();
  await expect.poll(() => posts.some(p => p.get('action') === 'stop')).toBe(true);
  expect(posts.some(p => p.toString().includes(local))).toBe(false);
});
