import { expect, test, type BrowserContext, type Page } from '@playwright/test';
import { spawn, type ChildProcess } from 'node:child_process';
import { generateKeyPairSync, randomBytes, sign } from 'node:crypto';
import { mkdtempSync, readFileSync, rmdirSync, unlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { pairedOperatorOrigin, readIdentity, readManagedEmployeeIdentity, readManagedRelayIdentity, readManagedTestIdentity } from '../src/protocol';

const nativeOrigin = 'https://frontera-host.invalid';
const viewerPath = '/frontera.php';
const employeePath = '/portal/frontera.php';
const hostPath = '/frontera/relay-lab-host';
const webDir = fileURLToPath(new URL('../dist/', import.meta.url));
const serverDir = fileURLToPath(new URL('../../server/', import.meta.url));
const viewerDocument = '<body><a id="back" href="/computer">Back to computer</a></body>';

test.use({
  trace: 'off', video: 'off', screenshot: 'off', viewport: { width: 1366, height: 768 },
  launchOptions: { args: ['--allow-loopback-in-peer-connection', '--no-proxy-server', '--host-resolver-rules=MAP pilot.example.test 127.0.0.1'] },
});

test('managed relay identity requires the trusted IPv4 and a single scoped TURN credential', () => {
  const identity = { type: 'joined', technician: 'Test technician', business: 'Example client', device: 'Front desk', relay: true };
  const server = {
    urls: ['turn:127.0.0.1:4070?transport=udp'],
    username: Buffer.alloc(18, 1).toString('base64url'), credential: Buffer.alloc(32, 2).toString('base64url'),
  };
  const loopback = { ...identity, iceServers: [server] };
  expect(readManagedRelayIdentity(loopback, '127.0.0.1')).toBeDefined();
  expect(readManagedRelayIdentity(loopback, '100.64.10.1')).toBeUndefined();
  expect(readManagedTestIdentity(loopback)).toBeUndefined();
  expect(readIdentity(loopback)).toBeUndefined();
  expect(readManagedEmployeeIdentity(loopback, '127.0.0.1')).toBeUndefined();

  const employee = { ...loopback, technician: 'Employee', business: 'Work from home', device: 'Assigned computer' };
  expect(readManagedEmployeeIdentity(employee, '127.0.0.1')).toBeDefined();
  expect(readManagedRelayIdentity(employee, '127.0.0.1')).toBeUndefined();
  expect(readManagedEmployeeIdentity(employee, '100.64.10.1')).toBeUndefined();
  expect(readManagedEmployeeIdentity(employee)).toBeUndefined();
  expect(readManagedEmployeeIdentity({ ...employee, relay: false, iceServers: [] })).toBeDefined();

  const privateRelay = { ...identity, iceServers: [{ ...server, urls: ['turn:100.64.10.1:4070?transport=udp'] }] };
  expect(readManagedRelayIdentity(privateRelay, '100.64.10.1')).toBeDefined();
  expect(readManagedRelayIdentity({ ...privateRelay, trustedIPv4: '100.64.10.1' }, '127.0.0.1')).toBeUndefined();
  expect(readManagedRelayIdentity(privateRelay, '100.64.010.1')).toBeUndefined();

  for (const invalid of [
    { ...loopback, relay: false, iceServers: [] },
    { ...loopback, technician: 'Alex Morgan', business: '8 West Lab', device: 'DEMO-PC' },
    { ...loopback, iceServers: [] },
    { ...loopback, iceServers: [server, server] },
    { ...loopback, iceServers: [{ ...server, urls: ['turn:127.0.0.2:4070?transport=udp'] }] },
    { ...loopback, iceServers: [{ ...server, urls: ['turn:127.0.0.1:4070?transport=tcp'] }] },
    { ...loopback, iceServers: [{ ...server, urls: [...server.urls, 'stun:127.0.0.1:4070'] }] },
    { ...loopback, iceServers: [{ ...server, credential: server.credential + '=' }] },
    { ...loopback, iceServers: [{ ...server, username: server.credential, credential: server.username }] },
    { ...loopback, iceServers: [{ ...server, password: 'extra' }] },
  ]) expect(readManagedRelayIdentity(invalid, '127.0.0.1')).toBeUndefined();
});

type Gateway = { admin: string; signal: string; employee?: string; secret: string };

function field(response: Record<string, unknown>, name: string): string {
  const value = response[name];
  if (typeof value !== 'string' || value.length === 0) throw new Error(`Missing relay fixture field ${name}.`);
  return value;
}

function pilotOperations(gateway: Gateway) {
  const device = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
  const { x, y } = device.publicKey.export({ format: 'jwk' });
  if (!x || !y) throw new Error('The synthetic device public key is unavailable.');
  const publicKey = Buffer.concat([Buffer.from([4]), Buffer.from(x, 'base64url'), Buffer.from(y, 'base64url')]).toString('hex');

  async function post(op: string, extra: Record<string, unknown> = {}, user = op === 'poll' || op.startsWith('wfh_') ? undefined : 42) {
    const fields = {
      op, tenant_id: 11, client_id: 21, agent_id: 31, generation: 1,
      ...(user !== undefined ? { user_id: user, role: 'tech' } : {}), ...extra,
    };
    const response = await fetch(`${gateway.admin}/v1/milepost`, {
      method: 'POST', redirect: 'error', signal: AbortSignal.timeout(3_000),
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${gateway.secret}` },
      body: JSON.stringify(fields),
    });
    if (!response.ok) throw new Error(`Relay fixture ${op} returned HTTP ${response.status}.`);
    return await response.json() as Record<string, unknown>;
  }

  return {
    post,
    async invite() {
      expect((await post('poll', { public_key: publicKey })).state).toBe('registered');
      const status = await post('status');
      expect(status.state).toBe('ready');
      const binding = field(status, 'binding');
      const start = await post('connect', { binding });
      expect(start.state).toBe('pending');
      const attempt = field(start, 'attempt');
      const check = await post('poll', { public_key: publicKey });
      expect(check.state).toBe('challenge');
      const challenge = field(check, 'challenge');
      if (!/^[0-9a-f]{308}$/.test(challenge)) throw new Error('The relay fixture device challenge is invalid.');
      const proof = sign('sha256', Buffer.from(challenge, 'hex'), { key: device.privateKey, dsaEncoding: 'ieee-p1363' });
      const host = await post('prove_media', { public_key: publicKey, signature: proof.toString('hex') });
      expect(Object.keys(host).sort()).toEqual(['host_key', 'session', 'state']);
      expect(host.state).toBe('authorized');
      const viewer = await post('viewer', { binding, attempt });
      expect(Object.keys(viewer).sort()).toEqual(['session', 'state', 'viewer_key']);
      expect(viewer.state === 'authorized' && viewer.session === host.session).toBe(true);
      const session = field(host, 'session');
      return {
        session, staff: { binding, attempt },
        host: { session, host_key: field(host, 'host_key') },
        viewer: { session, viewer_key: field(viewer, 'viewer_key') },
      };
    },
    async inviteEmployee() {
      expect((await post('wfh_poll', { public_key: publicKey })).state).toBe('registered');
      const authority = randomBytes(32).toString('hex');
      const assignment = { authority, expires_at: Math.floor(Date.now() / 1000) + 60 };
      const start = await post('wfh_connect', assignment);
      expect(start.state).toBe('pending');
      const scope = { ...assignment, attempt: field(start, 'attempt') };
      const check = await post('wfh_poll', { public_key: publicKey });
      if (check.state !== 'challenge' || check.authority !== authority) throw new Error('The employee device challenge was unavailable.');
      const challenge = field(check, 'challenge');
      const prefix = Buffer.concat([Buffer.from('frontera-employee-device-proof-v1\0\x01'), Buffer.from(authority, 'hex')]).toString('hex');
      if (!/^[0-9a-f]{358}$/.test(challenge) || !challenge.startsWith(prefix)) {
        throw new Error('The employee device challenge had an invalid transcript.');
      }
      const signature = sign('sha256', Buffer.from(challenge, 'hex'), { key: device.privateKey, dsaEncoding: 'ieee-p1363' }).toString('hex');
      const proof = { public_key: publicKey, signature, authority };
      const host = await post('wfh_prove_media', proof);
      expect(Object.keys(host).sort()).toEqual(['host_key', 'session', 'state']);
      expect(host.state).toBe('authorized');
      const viewer = await post('wfh_viewer', scope);
      expect(Object.keys(viewer).sort()).toEqual(['session', 'state', 'viewer_key']);
      expect(viewer.state === 'authorized' && viewer.session === host.session).toBe(true);
      const session = field(host, 'session');
      return {
        scope, proof, session, host: { session, host_key: field(host, 'host_key') },
        viewer: { session, viewer_key: field(viewer, 'viewer_key') },
      };
    },
  };
}

async function mountRelayDocuments(context: BrowserContext, signal: string): Promise<void> {
  const socketOrigin = signal.replace(/^http:/, 'ws:');
  const headers = { 'Content-Security-Policy': `default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self' ${socketOrigin}; media-src blob:` };
  await context.grantPermissions(['local-network-access'], { origin: nativeOrigin });
  await context.grantPermissions(['local-network-access'], { origin: signal });
  await context.route(`${nativeOrigin}/**`, async route => {
    const path = new URL(route.request().url()).pathname;
    if (path === hostPath) await route.fulfill({ contentType: 'text/html', headers, body: '<body></body>' });
    else if (path === '/frontera/managed-relay-host.js') await route.fulfill({ contentType: 'text/javascript', path: join(webDir, 'managed-relay-host.js') });
    else if (path === '/frontera/managed.css') await route.fulfill({ contentType: 'text/css', path: join(webDir, 'managed.css') });
    else await route.abort();
  });
  await context.route(`${signal}${viewerPath}`, route => route.fulfill({ contentType: 'text/html', headers, body: viewerDocument }));
}

function rejectsCrossedRole(page: Page, signal: string, invitation: { session: string; role: string; key: string }) {
  return page.evaluate(({ signal, invitation }) => new Promise<boolean>(resolve => {
    const socket = new WebSocket(signal.replace(/^http:/, 'ws:') + '/ws');
    let rejected = false;
    socket.addEventListener('open', () => socket.send(JSON.stringify({ type: 'join', id: invitation.session, role: invitation.role, key: invitation.key })), { once: true });
    socket.addEventListener('message', event => { rejected = JSON.parse(String(event.data)).type === 'error'; });
    socket.addEventListener('close', () => resolve(rejected), { once: true });
  }), { signal, invitation });
}

const pilotTest = test.extend<{ tlsPilot: boolean; employeePilot: boolean; gateway: Gateway }>({
  tlsPilot: [false, { option: true }],
  employeePilot: [false, { option: true }],
  gateway: async ({ tlsPilot, employeePilot }, use) => {
    const scratch = mkdtempSync(join(tmpdir(), 'frontera-relay-browser-'));
    const secret = randomBytes(32).toString('hex');
    const child: ChildProcess = spawn('go', ['test', '.', '-run', '^TestPilotRelayBrowserFixture$', '-count=1', '-timeout=150s'], {
      cwd: serverDir, windowsHide: true, stdio: 'ignore',
      env: { ...process.env, FRONTERA_PILOT_BROWSER_FIXTURE_DIR: scratch, FRONTERA_PILOT_BROWSER_WEB_DIR: webDir,
        FRONTERA_PILOT_BROWSER_FIXTURE_SECRET: secret, FRONTERA_PILOT_BROWSER_TLS_FIXTURE: tlsPilot ? '1' : '0',
        FRONTERA_PILOT_BROWSER_EMPLOYEE_FIXTURE: employeePilot ? '1' : '0' },
    });
    let spawnFailed = false;
    child.once('error', () => { spawnFailed = true; });
    try {
      let gateway: Gateway | undefined;
      await expect.poll(() => {
        if (spawnFailed || child.exitCode !== null) throw new Error('The Go relay fixture did not start.');
        try {
          const { admin, signal, employee } = JSON.parse(readFileSync(join(scratch, 'ready'), 'utf8')) as Record<string, unknown>;
          if (!pairedOperatorOrigin(admin) || typeof signal !== 'string' || admin === signal) return false;
          if (tlsPilot ? !/^https:\/\/pilot\.example\.test:[1-9][0-9]{0,4}$/.test(signal) || new URL(signal).origin !== signal
            : !pairedOperatorOrigin(signal)) return false;
          if (employeePilot && (!pairedOperatorOrigin(employee) || employee === admin || employee === signal)) return false;
          gateway = { admin, signal, employee: employeePilot ? String(employee) : undefined, secret };
          return true;
        } catch (error) {
          if (error instanceof SyntaxError || (error as NodeJS.ErrnoException).code === 'ENOENT') return false;
          throw error;
        }
      }, { timeout: 20_000 }).toBe(true);
      if (!gateway) throw new Error('The Go relay fixture did not report its origins.');
      await use(gateway);
    } finally {
      const stop = join(scratch, 'stop');
      writeFileSync(stop, '');
      if (child.pid !== undefined && child.exitCode === null && child.signalCode === null) {
        await new Promise<void>((resolve, reject) => {
          const deadline = setTimeout(() => reject(new Error('The Go relay fixture did not stop.')), 8_000);
          child.once('exit', code => {
            clearTimeout(deadline);
            if (code === 0) resolve();
            else reject(new Error('The Go relay fixture exited unsuccessfully.'));
          });
        });
      }
      unlinkSync(stop);
      rmdirSync(scratch);
    }
  },
});

async function checkBoundAssets(page: Page, origin: string, trustedIP: string, employee = false): Promise<void> {
  const paths = ['/frontera/managed.js', '/frontera/managed-relay.js'];
  const [bootstrap, runtime] = await Promise.all(paths.map(path => page.waitForResponse(response => response.url() === origin + path)));
  for (const response of [bootstrap, runtime]) {
    const headers = response.headers();
    expect(response.status()).toBe(200);
    expect(headers['cache-control']).toBe('no-store');
    expect(headers['referrer-policy']).toBe('no-referrer');
    expect(headers['cross-origin-resource-policy']).toBe('same-origin');
    expect(headers['x-content-type-options']).toBe('nosniff');
    expect(headers['content-security-policy']).toContain(`connect-src 'self' ${origin.replace(/^http/, 'ws')}`);
  }
  const binding = employee ? 'bindManagedEmployeeViewer' : 'bindManagedRelayViewer';
  expect(await bootstrap.text() === `import { ${binding} } from '/frontera/managed-relay.js';\n`
    + `export const startManagedViewer = ${binding}(...${JSON.stringify([origin, trustedIP])});\n`).toBe(true);
  expect((await runtime.body()).equals(readFileSync(join(webDir, 'managed-relay.js')))).toBe(true);
}

pilotTest.describe('real loopback pilot relay', () => {
  pilotTest('shows and edits the test document over TURN, with role-bound origins and a confirmed Stop', async ({ context, page, gateway }) => {
    const broker = pilotOperations(gateway);
    await mountRelayDocuments(context, gateway.signal);
    await page.goto(`${gateway.signal}${viewerPath}`);

    const invitation = await broker.invite();
    const host = await context.newPage();
    await host.goto(nativeOrigin + hostPath);
    const progress = setInterval(() => { void broker.post('progress', invitation.staff).catch(() => {}); }, 2_000);
    try {
      expect(await rejectsCrossedRole(page, gateway.signal, { session: invitation.session, role: 'host', key: invitation.host.host_key })).toBe(true);
      expect(await rejectsCrossedRole(host, gateway.signal, { session: invitation.session, role: 'viewer', key: invitation.viewer.viewer_key })).toBe(true);
      await host.evaluate(async ({ credentials, signal }) => {
        if (navigator.mediaDevices) {
          Object.defineProperty(navigator.mediaDevices, 'getDisplayMedia', { value: () => { throw new Error('Fixture must use a canvas.'); } });
        }
        const { startManagedRelayTestHost } = await import('/frontera/managed-relay-host.js');
        startManagedRelayTestHost(credentials, signal);
      }, { credentials: invitation.host, signal: gateway.signal });
      await Promise.all([checkBoundAssets(page, gateway.signal, '127.0.0.1'), page.evaluate(async credentials => {
        const { startManagedViewer } = await import('/frontera/managed.js');
        let mixedRejected = false;
        try { startManagedViewer({ ...credentials, host_key: credentials.viewer_key }, 'Front desk', () => {}); }
        catch { mixedRejected = true; }
        if (!mixedRejected || document.getElementById('frontera-managed')) throw new Error('Mixed credentials were accepted.');
        Reflect.set(window, 'testStopCount', 0);
        startManagedViewer(credentials, 'Front desk', () => {
          Reflect.set(window, 'testStopCount', Number(Reflect.get(window, 'testStopCount')) + 1);
        });
      }, invitation.viewer)]);
      await page.bringToFront();

      const video = page.locator('#remote-video');
      await expect(page.getByText('Test technician · Example client · Front desk')).toBeVisible();
      await expect(video).toHaveAttribute('tabindex', '0');
      await expect.poll(() => video.evaluate((picture: HTMLVideoElement) => [picture.videoWidth, picture.videoHeight])).toEqual([960, 600]);
      await page.getByRole('button', { name: 'Full screen' }).click();
      await expect.poll(() => page.evaluate(() => document.fullscreenElement?.id)).toBe('frontera-managed');
      await video.focus();
      await page.keyboard.press('a');
      await expect(host.locator('#document-activity')).toHaveText('Line 1 · 25 characters');

      const stop = page.getByRole('button', { name: 'Stop session' });
      await expect(stop).toBeInViewport({ ratio: 1 });
      await stop.click();
      await expect(page.locator('#status-label')).toHaveText('Session ended · confirmed');
      await expect(host.locator('#status-label')).toHaveText('Session ended · confirmed');
      await expect(video).toBeHidden();
      await expect.poll(() => page.evaluate(() => document.fullscreenElement)).toBe(null);
      await expect(page.getByRole('link', { name: 'Back to computer' })).toBeVisible();
      expect(await page.evaluate(() => Reflect.get(window, 'testStopCount'))).toBe(1);
      expect((await broker.post('progress', invitation.staff)).state).toBe('unavailable');
    } finally {
      clearInterval(progress);
    }
  });
});

pilotTest.describe('assigned-computer pilot relay', () => {
  pilotTest.use({ employeePilot: true });

  pilotTest('shows the assigned document only on its pinned employee page and confirms Stop', async ({ context, page, gateway }) => {
    const employee = gateway.employee;
    if (!employee) throw new Error('The employee pilot listener is unavailable.');
    await mountRelayDocuments(context, gateway.signal);
    await context.grantPermissions(['local-network-access'], { origin: employee });

    const employeeSocket = employee.replace(/^http:/, 'ws:');
    const headers = { 'Content-Security-Policy': `default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self' ${employeeSocket}; media-src blob:` };
    const document = '<body><a id="back" href="/portal/devices.php">Back to devices</a></body>';
    for (const target of [employee + employeePath, employee + viewerPath, gateway.signal + employeePath]) {
      await context.route(target, route => route.fulfill({ contentType: 'text/html', headers, body: document }));
    }
    for (const wrongPage of [employee + viewerPath, gateway.signal + employeePath]) {
      await page.goto(wrongPage);
      expect(await page.evaluate(async () => {
        const { startManagedViewer } = await import('/frontera/managed.js');
        try { startManagedViewer({}, 'Assigned computer', () => {}); } catch (error) {
          return error instanceof Error && error.message === 'The managed viewer requires its configured portal page.' &&
            !window.document.getElementById('frontera-managed');
        }
        return false;
      })).toBe(true);
    }

    await page.goto(employee + employeePath);
    const host = await context.newPage();
    await host.goto(nativeOrigin + hostPath);
    const staff = await context.newPage();
    await staff.goto(gateway.signal + viewerPath);
    const broker = pilotOperations(gateway);
    const invitation = await broker.inviteEmployee();
    const progress = setInterval(() => { void broker.post('wfh_progress', invitation.scope).catch(() => {}); }, 2_000);
    try {
      expect(await rejectsCrossedRole(staff, gateway.signal, { session: invitation.session, role: 'viewer', key: invitation.viewer.viewer_key })).toBe(true);
      expect(await rejectsCrossedRole(page, employee, { session: invitation.session, role: 'host', key: invitation.host.host_key })).toBe(true);
      await host.evaluate(async ({ credentials, signal }) => {
        if (navigator.mediaDevices) {
          Object.defineProperty(navigator.mediaDevices, 'getDisplayMedia', { value: () => { throw new Error('Fixture must use a canvas.'); } });
        }
        const { startManagedEmployeeRelayTestHost } = await import('/frontera/managed-relay-host.js');
        startManagedEmployeeRelayTestHost(credentials, signal);
      }, { credentials: invitation.host, signal: gateway.signal });

      await Promise.all([checkBoundAssets(page, employee, '127.0.0.1', true), page.evaluate(async credentials => {
        const { startManagedViewer } = await import('/frontera/managed.js');
        Reflect.set(window, 'testStopCount', 0);
        startManagedViewer(credentials, 'Assigned computer', () => {
          Reflect.set(window, 'testStopCount', Number(Reflect.get(window, 'testStopCount')) + 1);
        });
      }, invitation.viewer)]);
      await page.bringToFront();
      await expect(page.locator('#managed-identity')).toHaveText('Employee · Work from home · Assigned computer');
      const video = page.locator('#remote-video');
      await expect(video).toHaveAttribute('tabindex', '0');
      await expect.poll(() => video.evaluate((picture: HTMLVideoElement) => [picture.videoWidth, picture.videoHeight])).toEqual([960, 600]);
      expect(await broker.post('wfh_progress', invitation.scope)).toEqual({ state: 'authorized' });
      await video.focus();
      await page.keyboard.press('a');
      await expect(host.locator('#document-activity')).toHaveText('Line 1 · 25 characters');

      await page.getByRole('button', { name: 'Stop session' }).click();
      await expect(page.locator('#status-label')).toHaveText('Session ended · confirmed');
      await expect(host.locator('#status-label')).toHaveText('Session ended · confirmed');
      await expect(host.locator('#status-detail')).toHaveText('The viewer stopped the session. The shared device confirmed its shutdown.');
      await expect(page.getByRole('link', { name: 'Back to devices' })).toBeVisible();
      expect(await page.evaluate(() => Reflect.get(window, 'testStopCount'))).toBe(1);
      expect((await broker.post('wfh_progress', invitation.scope)).state).toBe('unavailable');
      expect((await broker.post('wfh_prove_media', invitation.proof)).state).toBe('unavailable');
      expect(await rejectsCrossedRole(page, employee, { session: invitation.session, role: 'viewer', key: invitation.viewer.viewer_key })).toBe(true);
    } finally {
      clearInterval(progress);
    }
  });
});

pilotTest.describe('exact TLS pilot viewer', () => {
  pilotTest.use({ tlsPilot: true, ignoreHTTPSErrors: true });

  pilotTest('refuses HTTPS direct mode, a foreign binding and a mismatched relay from the real Go gateway', async ({ context, page, gateway }) => {
    await context.grantPermissions(['local-network-access'], { origin: gateway.signal });
    await context.route(`${gateway.signal}/fixture-direct.js`, route => route.fulfill({
      contentType: 'text/javascript', path: join(webDir, 'managed.js'),
    }));
    await page.goto(gateway.signal + viewerPath);
    expect(await page.evaluate(() => isSecureContext && location.protocol === 'https:')).toBe(true);
    const deniedRoutes = await page.evaluate(async () => {
      const probes = [
        { path: '/ws', method: 'GET' },
        { path: '/frontera/%77s', method: 'GET' },
        { path: '/frontera/ws?probe=1', method: 'GET' },
        { path: '/frontera/ws', method: 'POST' },
      ];
      return await Promise.all(probes.map(async ({ path, method }) =>
        (await fetch(path, { method, credentials: 'omit', redirect: 'error' })).status));
    });
    expect(deniedRoutes).toEqual([404, 404, 404, 404]);

    const socketURLs: string[] = [];
    const commands: string[] = [];
    page.on('websocket', socket => {
      socketURLs.push(socket.url());
      socket.on('framesent', frame => { commands.push(JSON.parse(String(frame.payload)).type); });
    });
    const wrongBindings = await page.evaluate(async () => {
      const { startManagedViewer } = await import('/fixture-direct.js');
      const { bindManagedRelayViewer } = await import('/frontera/managed-relay.js');
      const credentials = { session: btoa('x'.repeat(16)).replace(/=+$/, ''), viewer_key: btoa('y'.repeat(32)).replace(/=+$/, '') };
      const testModes = [
        () => startManagedViewer(credentials, 'Front desk', () => {}),
        () => bindManagedRelayViewer('https://other.example.test', '100.64.10.1')(credentials, 'Front desk', () => {}),
        () => bindManagedRelayViewer(location.origin, '127.0.0.1')(credentials, 'Front desk', () => {}),
        () => bindManagedRelayViewer(location.origin + '?pin=synthetic', '100.64.10.1')(credentials, 'Front desk', () => {}),
      ];
      return testModes.filter(start => {
        try { start(); return false; } catch { return true; }
      }).length;
    });
    expect(wrongBindings).toBe(4);
    await expect(page.locator('#frontera-managed')).toHaveCount(0);
    expect(socketURLs).toHaveLength(0);
    await page.reload();

    const broker = pilotOperations(gateway);
    const invitation = await broker.invite();
    await Promise.all([checkBoundAssets(page, gateway.signal, '100.64.10.1'), page.evaluate(async credentials => {
      const { startManagedViewer } = await import('/frontera/managed.js');
      startManagedViewer(credentials, 'Front desk', () => {});
    }, invitation.viewer)]);
    await expect(page.locator('#status-detail')).toContainText('Session verification failed and access was stopped.');
    await expect(page.locator('#status-label')).toHaveText('Session ended · unconfirmed');
    await expect(page.locator('#remote-video')).toBeHidden();
    expect(socketURLs).toEqual([gateway.signal.replace(/^https:/, 'wss:') + '/frontera/ws']);
    expect(commands).toEqual(['join', 'interrupt']);
    expect((await broker.post('progress', invitation.staff)).state).toBe('unavailable');
  });
});
