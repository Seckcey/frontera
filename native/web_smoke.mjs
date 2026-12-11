import { spawn } from 'node:child_process';
import { createHash } from 'node:crypto';
import { createServer } from 'node:http';

const [, , probe, ui] = process.argv;
if (!probe || !ui) throw new Error('Pass the WebView probe executable and packaged UI folder.');

const server = createServer((_request, response) => response.writeHead(404).end());
const connections = new Set();
let upgraded = false;

server.on('connection', socket => {
    connections.add(socket);
    socket.on('close', () => connections.delete(socket));
    socket.on('error', () => socket.destroy());
});

server.on('upgrade', (request, socket) => {
    const key = request.headers['sec-websocket-key'];
    if (upgraded || request.url !== '/probe' || request.headers.origin !== 'https://frontera-host.invalid' ||
        typeof key !== 'string' || !/^[A-Za-z0-9+/]{22}==$/.test(key)) {
        socket.destroy();
        return;
    }
    upgraded = true;
    const accept = createHash('sha1').update(key + '258EAFA5-E914-47DA-95CA-C5AB0DC85B11').digest('base64');
    const payload = Buffer.from('Frontera synthetic probe');
    socket.write(`HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: ${accept}\r\n\r\n`);
    socket.write(Buffer.concat([Buffer.from([0x81, payload.length]), payload]));
});

await new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', resolve);
});

try {
    const child = spawn(probe, [ui, String(server.address().port)], { stdio: 'inherit', windowsHide: true });
    const code = await new Promise((resolve, reject) => {
        child.once('error', reject);
        child.on('exit', resolve);
    });
    if (code !== 0 || !upgraded) {
        console.error(`The WebView probe exited with ${code}. Loopback upgrade observed = ${upgraded}.`);
        process.exitCode = 1;
    }
} finally {
    for (const socket of connections) socket.destroy();
    server.close();
}
