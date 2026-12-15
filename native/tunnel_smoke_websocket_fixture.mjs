import { spawn } from 'node:child_process';
import { createHash, generateKeyPairSync, randomBytes, sign, X509Certificate } from 'node:crypto';
import { createServer as createHttpsServer } from 'node:https';
import { createServer as createTcpServer } from 'node:net';
import { isAbsolute } from 'node:path';

const loopback = '127.0.0.1';
const origin = 'https://frontera-host.invalid';
const lanes = new Map([['/frontera/v2/control', 'control'], ['/frontera/v2/media', 'media']]);
const token = (bytes) => randomBytes(bytes).toString('base64url');

function der(tag, ...values) {
  const body = Buffer.concat(values);
  if (body.length < 128) return Buffer.concat([Buffer.from([tag, body.length]), body]);
  const length = body.length < 256 ? [0x81, body.length] : [0x82, body.length >> 8, body.length & 0xff];
  return Buffer.concat([Buffer.from([tag, ...length]), body]);
}

function utcTime(ms) {
  const compact = new Date(ms).toISOString().slice(2, 19).replace(/[-T:]/g, '');
  return der(0x17, Buffer.from(`${compact}Z`, 'ascii'));
}

function disposableCertificate() {
  // An in-memory, short-lived leaf with only the IP SAN and server authentication EKU.
  const { publicKey, privateKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
  const spki = publicKey.export({ format: 'der', type: 'spki' });
  const algorithm = Buffer.from('300d06092a864886f70d01010b0500', 'hex'); // sha256WithRSAEncryption
  const commonName = der(0x30, Buffer.from('0603550403', 'hex'), der(0x0c, Buffer.from('Frontera synthetic WSS fixture')));
  const name = der(0x30, der(0x31, commonName));
  const ipSan = der(0x30, Buffer.from('0603551d11', 'hex'), der(0x04, der(0x30, der(0x87, Buffer.from([127, 0, 0, 1])))));
  const serverAuth = Buffer.from('30130603551d25040c300a06082b06010505070301', 'hex');
  const now = Date.now();
  const body = der(0x30, der(0xa0, Buffer.from('020102', 'hex')),
    der(0x02, Buffer.from([1]), randomBytes(16)), algorithm, name,
    der(0x30, utcTime(now - 60_000), utcTime(now + 600_000)), name, spki, der(0xa3, der(0x30, ipSan, serverAuth)));
  const leaf = der(0x30, body, algorithm, der(0x03, Buffer.from([0]), sign('sha256', body, privateKey)));
  const parsed = new X509Certificate(leaf);
  if (parsed.ca || parsed.checkIP(loopback) !== loopback || !parsed.verify(publicKey)) throw new Error('certificate validation');
  return {
    cert: parsed.toString(),
    key: privateKey.export({ format: 'pem', type: 'pkcs8' }),
    pin: createHash('sha256').update(spki).digest(),
  };
}

function listen(server) {
  return new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen({ host: loopback, port: 0, exclusive: true }, () => {
      server.removeListener('error', reject);
      resolve(server.address().port);
    });
  });
}

const closeServer = (server) => new Promise((resolve) => server.close(() => resolve()));

function listenForAdmissions(server, expected, counts) {
  const sockets = new Set();
  const upgraded = new Map();
  const admitted = new Set();
  let closing = false;
  server.on('connection', (socket) => {
    counts.tcp += 1;
    sockets.add(socket);
    socket.once('close', () => sockets.delete(socket));
    socket.setTimeout(8_000, () => socket.destroy());
  });
  server.on('secureConnection', () => { counts.tls += 1; });
  server.on('tlsClientError', () => { counts.tlsErrors += 1; });
  server.on('request', (_request, response) => {
    counts.rejected += 1;
    response.writeHead(403, { connection: 'close', 'content-length': '0' }).end();
  });
  server.on('upgrade', (request, socket, head) => {
    const lane = lanes.get(request.url);
    const header = (name) => {
      const values = request.headersDistinct[name];
      return values?.length === 1 ? values[0] : undefined;
    };
    const key = header('sec-websocket-key');
    const canonicalKey = key && /^[A-Za-z0-9+/]{22}==$/.test(key) && Buffer.from(key, 'base64').toString('base64') === key;
    if (!lane || upgraded.has(lane) || closing || head.length !== 0 || socket.remoteAddress !== loopback ||
        !socket.encrypted || request.method !== 'GET' || request.httpVersion !== '1.1' || header('origin') !== origin ||
        header('host') !== `${loopback}:${server.address().port}` || header('connection')?.toLowerCase() !== 'upgrade' ||
        header('upgrade')?.toLowerCase() !== 'websocket' || header('sec-websocket-version') !== '13' || !canonicalKey ||
        request.headersDistinct['sec-websocket-protocol']) {
      counts.rejected += 1;
      socket.destroy();
      return;
    }
    upgraded.set(lane, socket);
    counts.upgrades += 1;
    const accept = createHash('sha1').update(`${key}258EAFA5-E914-47DA-95CA-C5AB0DC85B11`).digest('base64');
    socket.on('error', () => socket.destroy());
    socket.write(`HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: ${accept}\r\n\r\n`);
    const admission = Buffer.from(JSON.stringify({ sid: expected.sid, ticket: expected[lane] }), 'ascii');
    // The canonical admission fits in a single masked text frame with a short length.
    let data = Buffer.alloc(0);
    socket.on('data', (chunk) => {
      if (closing) return;
      if (admitted.has(lane) || data.length + chunk.length > admission.length + 6) {
        counts.rejected += 1;
        socket.destroy();
        return;
      }
      data = Buffer.concat([data, chunk]);
      if (data.length < admission.length + 6) return;
      const mask = data.subarray(2, 6);
      const payload = data.subarray(6).map((byte, i) => byte ^ mask[i % 4]);
      if (data[0] !== 0x81 || data[1] !== (0x80 | admission.length) || !payload.equals(admission)) {
        counts.rejected += 1;
        socket.destroy();
        return;
      }
      data = Buffer.alloc(0);
      admitted.add(lane);
      counts.admissions += 1;
      if (admitted.size === lanes.size) {
        closing = true;
        for (const connection of upgraded.values()) connection.end(Buffer.from([0x88, 0x02, 0x03, 0xe8]));
      }
    });
  });
  return () => {
    for (const socket of sockets) socket.destroy();
    for (const socket of upgraded.values()) socket.destroy();
  };
}

function runNative(image, frame) {
  return new Promise((resolve) => {
    const child = spawn(image, ['websocket-handshake'], { windowsHide: true, stdio: ['pipe', 'pipe', 'pipe'] });
    let output = '';
    let failed = false;
    const timeout = setTimeout(() => { failed = true; child.kill(); }, 37_000);
    const read = (data) => {
      if (output.length + data.length > 8_192) {
        failed = true;
        child.kill();
      } else {
        output += data.toString('ascii');
      }
    };
    child.stdout.on('data', read);
    child.stderr.on('data', read);
    child.stdin.on('error', () => { failed = true; });
    child.on('error', () => { failed = true; });
    child.once('close', (code) => {
      clearTimeout(timeout);
      resolve({
        clean: !failed && code === 0 && output.includes('Unconfirmed Stop with zero grant, frame and input accepted.') &&
          output.includes('Matching WebView2 browser process exited.') && output.includes('Private profile cleanup verified.'),
        began: output.includes('Synthetic BEGIN delivered.'),
        certificateDecisions: [...output.matchAll(/Fixture TLS certificate decision=([01]) error=(\d+) spki=(equal|mismatch|unavailable)\./g)]
          .map(([, accepted, error, spki]) => [Number(accepted), Number(error), spki]),
        deniedPermissionEnums: [...output.matchAll(/Fixture permission enum=(\d+)\./g)].map(([, kind]) => Number(kind)),
      });
    });
    child.stdin.end(frame, 'ascii');
  });
}

async function run(image, mode) {
  const { cert, key, pin } = disposableCertificate();
  if (mode === 'wrong') pin[0] ^= 0xff;
  const expected = { sid: token(16), binding: token(32), authority: token(32), control: token(32), media: token(32) };
  const counts = { tcp: 0, tls: 0, tlsErrors: 0, upgrades: 0, admissions: 0, rejected: 0 };
  const viewer = createTcpServer((socket) => socket.destroy());
  const server = createHttpsServer({ cert, key, minVersion: 'TLSv1.2', handshakeTimeout: 6_000, maxHeaderSize: 4_096 });
  const dispose = listenForAdmissions(server, expected, counts);
  let native;
  try {
    const viewerPort = await listen(viewer);
    const hostPort = await listen(server);
    const { sid, binding, authority, control, media } = expected;
    native = await runNative(image, `N4C1 ${hostPort} ${viewerPort} ${pin.toString('hex')} ${sid} ${binding} ${authority} ${control} ${media}\n`);
  } finally {
    dispose();
    await Promise.all([closeServer(viewer), closeServer(server)]);
  }
  let stage = 'fixture_or_native_failure';
  const clean = native?.clean && native.began && counts.rejected === 0;
  const decisions = native?.certificateDecisions ?? [];
  const pinned = decisions.length > 0 && decisions.every(([accepted, , spki]) => accepted === 1 && spki === 'equal');
  const mismatch = decisions.length > 0 && decisions.every(([accepted, , spki]) => accepted === 0 && spki === 'mismatch');
  if (clean && mode === 'match' && pinned && counts.tls >= 1 && counts.upgrades === 2 && counts.admissions === 2) {
    stage = 'both_lanes_admitted';
  } else if (clean && mode === 'wrong' && mismatch && counts.tls === 0 && counts.upgrades === 0 && counts.admissions === 0) {
    stage = 'wrong_pin_rejected';
  } else if (clean && counts.upgrades === 0) {
    stage = counts.tcp === 0 ? 'blocked_before_tls' : 'blocked_before_upgrade';
  }
  console.log(JSON.stringify({ stage, mode, ...counts, ...native }));
  return stage === 'both_lanes_admitted' || stage === 'wrong_pin_rejected';
}

const [, , image, mode] = process.argv;
if (process.platform !== 'win32' || !image || !isAbsolute(image) || !image.toLowerCase().endsWith('.exe') ||
    !['match', 'wrong'].includes(mode) || process.argv.length !== 4) {
  console.error('Usage on Windows: node tunnel_smoke_websocket_fixture.mjs <absolute-smoke-exe> <match|wrong>');
  process.exitCode = 1;
} else {
  try {
    process.exitCode = (await run(image, mode)) ? 0 : 1;
  } catch {
    console.error(JSON.stringify({ stage: 'fixture_setup_failed', mode }));
    process.exitCode = 1;
  }
}
