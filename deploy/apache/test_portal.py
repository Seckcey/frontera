"""Disposable HTTPS integration test for the two Frontera Apache portal routes."""

import contextlib
import hashlib
import http.client
import os
from pathlib import Path
import secrets
import signal
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time
from base64 import b64encode, b64decode
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


PORTALS = {"staff": "staff.portal.test", "employee": "employee.portal.test"}
ASSETS = tuple("/frontera/" + name for name in ("managed.js", "managed-relay.js", "managed.css"))
WS_PATH = "/frontera/ws"
WS_GUID = b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
SENTINELS = ("/", "/ws", "/api", "/ready", "/v1/milepost", "/frontera.php", "/portal/frontera.php")
PRIVATE = (
    "Authorization", "Proxy-Authorization", "Proxy", "Cookie", "Cookie2", "Referer",
    "X-Portal-CSRF", "X-CSRF", "X-CSRF-Token", "X-XSRF-Token",
    "X-Portal-Timestamp", "X-Portal-Nonce", "X-Portal-Signature",
    "X-8W-Signature", "X-8W-Timestamp", "X-8W-Nonce",
    "X-8W-Brand-Signature", "X-8W-Brand-Timestamp", "X-8W-Brand-Nonce",
    "X-Central-Signature", "X-Central-Timestamp", "X-Central-Nonce",
    "X-Milepost-Service", "X-Milepost-Timestamp", "X-Milepost-Nonce", "X-Milepost-Sign",
    "X-Milepost-Provisioning", "X-Milepost-Coastmark",
    "CF-Access-Jwt-Assertion", "CF-Access-Authenticated-User-Email",
    "CF-Access-Client-Id", "CF-Access-Client-Secret",
    "CF-Connecting-IP", "CF-Connecting-IPv6", "CF-Pseudo-IPv4", "CF-Ray", "CF-Visitor", "True-Client-IP",
    "Tailscale-User-Login", "Tailscale-User-Name", "Tailscale-User-Profile-Pic",
    "Remote-User", "X-Remote-User", "X-Authenticated-User", "X-Forwarded-User",
    "Forwarded", "X-Forwarded-For", "X-Forwarded-Host", "X-Forwarded-Port",
    "X-Forwarded-Proto", "X-Forwarded-Server", "X-Original-Forwarded-For", "X-Real-IP", "Via",
)
TEST_HEADERS = [(name, "fixture-marker") for name in PRIVATE]


class TestFailure(Exception):
    pass


def check(condition, label):
    if not condition:
        raise TestFailure(label)


def read_exact(reader, length):
    data = reader.read(length)
    if data is None or len(data) != length:
        raise EOFError("short frame")
    return data


def ws_frame(payload, opcode=1, *, masked=False):
    """The test only sends small final frames. Clients must mask their frames."""
    check(len(payload) < 126, "test WebSocket frame exceeds its bound")
    header = bytes((0x80 | opcode, (0x80 if masked else 0) | len(payload)))
    if not masked:
        return header + payload
    mask = secrets.token_bytes(4)
    return header + mask + bytes(value ^ mask[i % 4] for i, value in enumerate(payload))


def read_ws(reader, *, masked=False):
    first, second = read_exact(reader, 2)
    size = second & 0x7f
    check(first in (0x81, 0x88) and bool(second & 0x80) == masked and size < 126,
          "expected a small final WebSocket text or Close frame")
    mask = read_exact(reader, 4) if masked else None
    data = read_exact(reader, size)
    if mask:
        data = bytes(value ^ mask[i % 4] for i, value in enumerate(data))
    return first & 0x0f, data


class GatewayStub(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def request(self):
        self.connection.settimeout(3)
        self.server.requests.append((self.command, self.path, {key.lower(): value for key, value in self.headers.items()}))
        role = self.server.role.encode("ascii")
        if self.command == "GET" and self.path == "/ws" and self.headers.get("Upgrade", "").lower() == "websocket":
            try:
                key = self.headers["Sec-WebSocket-Key"].encode("ascii")
                if len(b64decode(key, validate=True)) != 16 or self.headers.get("Sec-WebSocket-Version") != "13":
                    self.send_error(400)
                    return
                self.send_response_only(101)
                self.send_header("Connection", "Upgrade")
                self.send_header("Upgrade", "websocket")
                self.send_header("Sec-WebSocket-Accept", b64encode(hashlib.sha1(key + WS_GUID).digest()).decode("ascii"))
                self.end_headers()
                self.wfile.write(ws_frame(b"ready:" + role))
                opcode, payload = read_ws(self.rfile, masked=True)
                check(opcode == 1, "test backend expected text")
                self.wfile.write(ws_frame(b"echo:" + role + b":" + payload))
                opcode, payload = read_ws(self.rfile, masked=True)
                if opcode == 8:
                    self.wfile.write(ws_frame(payload, opcode=8))
            except (EOFError, ValueError, AttributeError, OSError, TestFailure):
                pass  # The client asserts the complete exchange.
            finally:
                self.close_connection = True
            return
        if self.command in ("GET", "HEAD") and self.path in ASSETS:
            data = role + b":" + self.path.encode("ascii")
            self.send_response_only(200)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Content-Type", "text/plain")
            self.send_header("Connection", "close")
            self.end_headers()
            if self.command == "GET":
                self.wfile.write(data)
            self.close_connection = True
            return
        self.send_error(404)

    do_GET = do_HEAD = do_POST = do_OPTIONS = do_CONNECT = request


@contextlib.contextmanager
def gateway_stub(role):
    with ThreadingHTTPServer(("127.0.0.1", 0), GatewayStub) as server:
        server.role = role
        server.requests = []
        thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        thread.start()
        try:
            yield server
        finally:
            server.shutdown()
            thread.join(2)
            check(not thread.is_alive(), "test backend did not stop")


def local_port():
    with socket.socket() as reservation:
        reservation.bind(("127.0.0.1", 0))
        return reservation.getsockname()[1]


def tls_pair(root):
    def openssl(*args):
        result = subprocess.run(
            ["/usr/bin/openssl", *args], cwd=root, timeout=10, stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env={"LANG": "C", "PATH": "/usr/bin:/bin"},
        )
        check(result.returncode == 0, "could not create disposable local TLS material")

    openssl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1", "-subj", "/CN=Frontera portal test CA",
            "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign,cRLSign",
            "-keyout", "ca.key", "-out", "ca.pem")
    openssl("req", "-new", "-newkey", "rsa:2048", "-nodes", "-subj", f"/CN={PORTALS['staff']}",
            "-keyout", "leaf.key", "-out", "leaf.csr")
    (root / "leaf.ext").write_text(
        "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\n"
        "extendedKeyUsage=serverAuth\nsubjectAltName=" + ",".join("DNS:" + host for host in PORTALS.values()) + "\n",
        encoding="ascii",
    )
    openssl("x509", "-req", "-in", "leaf.csr", "-CA", "ca.pem", "-CAkey", "ca.key",
            "-set_serial", "1", "-days", "1", "-extfile", "leaf.ext", "-out", "leaf.pem")
    h1 = ssl.create_default_context(cafile=str(root / "ca.pem"))
    h1.set_alpn_protocols(["http/1.1"])
    h2 = ssl.create_default_context(cafile=str(root / "ca.pem"))
    h2.set_alpn_protocols(["h2"])
    return h1, h2


def apache_config(root, modules, include, port, gateways):
    required = ("mpm_event", "authz_core", "dir", "headers", "macro", "proxy",
                "proxy_http", "proxy_wstunnel", "rewrite", "ssl", "http2")
    load = []
    for name in required:
        module = modules / f"mod_{name}.so"
        check(module.is_file(), f"missing Apache module {name}")
        load.append(f'LoadModule {name}_module "{module}"')
    vhosts = []
    for role, name in PORTALS.items():
        site = root / role
        site.mkdir()
        for target in SENTINELS:
            path = site / (target.lstrip("/") or "index.html")
            path.parent.mkdir(exist_ok=True, parents=True)
            path.write_text(f"{role} portal {target}", encoding="ascii")
        vhosts.append(f"""
<VirtualHost 127.0.0.1:{port}>
    ServerName {name}
    DocumentRoot "{site}"
    <Directory "{site}">
        Require all granted
        AllowOverride None
        DirectoryIndex index.html
    </Directory>
    SSLEngine On
    SSLCertificateFile "{root / 'leaf.pem'}"
    SSLCertificateKeyFile "{root / 'leaf.key'}"
    Protocols h2 http/1.1
    Use FronteraPortal {name}:{port} {gateways[role].server_port}
    <Location "/frontera.php">
        Header set X-Portal-Sentinel received "expr=req_novary('X-Portal-CSRF') == 'fixture-marker'"
    </Location>
</VirtualHost>
""")
    conf = root / "httpd.conf"
    conf.write_text("\n".join(load) + f"""
ServerRoot "{root}"
PidFile "{root / 'httpd.pid'}"
Listen 127.0.0.1:{port}
ServerName localhost
User "#{os.geteuid()}"
Group "#{os.getegid()}"
ErrorLog "{root / 'error.log'}"
LogLevel warn
Timeout 4
ServerLimit 1
StartServers 1
ThreadsPerChild 16
MaxRequestWorkers 16
Include "{include}"
""" + "\n".join(vhosts), encoding="utf-8")
    return conf


def tls_socket(ctx, port, name):
    raw = socket.create_connection(("127.0.0.1", port), timeout=3)
    try:
        return ctx.wrap_socket(raw, server_hostname=name)
    except BaseException:
        raw.close()
        raise


def send_http(sock, method, target, authority, headers=(), body=b""):
    fields = [("Host", authority), *headers]
    if not any(name.lower() == "connection" for name, _ in headers):
        fields.append(("Connection", "close"))
    request = "\r\n".join([f"{method} {target} HTTP/1.1", *(f"{n}: {v}" for n, v in fields), "", ""])
    sock.sendall(request.encode("ascii") + body)


def http_request(ctx, port, name, method, target, headers=(), *, authority=None, body=b""):
    with tls_socket(ctx, port, name) as sock:
        send_http(sock, method, target, authority or f"{name}:{port}", headers, body)
        with http.client.HTTPResponse(sock, method=method) as response:
            response.begin()
            return response.status, response.headers, response.read(16_384)


def ws_headers(origin):
    return [
        ("Origin", origin), ("Connection", "Upgrade"), ("Upgrade", "websocket"),
        ("Sec-WebSocket-Version", "13"), ("Sec-WebSocket-Key", b64encode(secrets.token_bytes(16)).decode("ascii")),
    ]


def socket_exchange(ctx, port, role):
    name = PORTALS[role]
    authority = f"{name}:{port}"
    headers = ws_headers("https://" + authority)
    key = headers[-1][1].encode("ascii")
    with tls_socket(ctx, port, name) as sock:
        send_http(sock, "GET", WS_PATH, authority, headers + TEST_HEADERS)
        with http.client.HTTPResponse(sock, method="GET") as response:
            response.begin()
            check(response.status == 101 and response.getheader("Upgrade", "").lower() == "websocket"
                  and response.getheader("Sec-WebSocket-Accept") == b64encode(hashlib.sha1(key + WS_GUID).digest()).decode("ascii"),
                  f"{role} HTTPS WebSocket did not return the correct upgrade")
            prefix = role.encode("ascii")
            check(read_ws(response.fp) == (1, b"ready:" + prefix), f"{role} initial WebSocket frame")
            sock.sendall(ws_frame(b"fixture message", masked=True))
            check(read_ws(response.fp) == (1, b"echo:" + prefix + b":fixture message"), f"{role} WebSocket echo")
            sock.sendall(ws_frame(struct.pack("!H", 1000), opcode=8, masked=True))
            check(read_ws(response.fp)[0] == 8, f"{role} WebSocket Close frame")

def h2_frame(kind, flags, stream, payload=b""):
    return len(payload).to_bytes(3, "big") + bytes((kind, flags)) + struct.pack("!I", stream) + payload


def h2_text(value):
    data = value.encode("ascii")
    check(len(data) < 127, "test HPACK string exceeds its bound")
    return bytes((len(data),)) + data


def h2_get(ctx, port, name, path, body=None):
    # Static HPACK entries for GET and https, then literal authority, path,
    # Origin and Cookie. This probe needs no response header decompression.
    authority = f"{name}:{port}"
    head = b"\x82\x87\x01" + h2_text(authority) + b"\x04" + h2_text(path)
    head += b"\0" + h2_text("origin") + h2_text("https://" + authority)
    head += b"\0" + h2_text("cookie") + h2_text("fixture-marker")
    packet = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" + h2_frame(4, 0, 0)
    packet += h2_frame(1, 5 if body is None else 4, 1, head)
    if body is not None:
        packet += h2_frame(0, 1, 1, body)
    with tls_socket(ctx, port, name) as sock, sock.makefile("rb") as reader:
        check(sock.selected_alpn_protocol() == "h2", "normal assets require HTTP/2 compatibility")
        sock.sendall(packet)
        data = bytearray()
        deadline = time.monotonic() + 4
        for _ in range(24):
            left = deadline - time.monotonic()
            check(left > 0, "HTTP/2 asset response timed out")
            sock.settimeout(left)
            header = read_exact(reader, 9)
            size = int.from_bytes(header[:3], "big")
            check(size <= 16_384, "test HTTP/2 frame exceeds its bound")
            kind, flags = header[3:5]
            stream = int.from_bytes(header[5:], "big") & 0x7fffffff
            payload = read_exact(reader, size)
            if kind == 4 and not flags & 1:
                sock.sendall(h2_frame(4, 1, 0))
            elif stream == 1 and kind == 3:
                return None
            elif stream == 1 and kind in (0, 1):
                if kind == 0:
                    data.extend(payload)
                if flags & 1:
                    return bytes(data)
        raise TestFailure("HTTP/2 response did not end")


def apache_stop(process):
    if process.poll() is None:
        os.killpg(process.pid, signal.SIGTERM)
        try:
            process.wait(timeout=4)
        except subprocess.TimeoutExpired:
            os.killpg(process.pid, signal.SIGKILL)
            process.wait(timeout=2)
    check(process.returncode == 0, "Apache did not exit normally")


@contextlib.contextmanager
def apache_run(binary, conf, root, ctx, port):
    environment = {"LANG": "C", "PATH": "/usr/bin:/bin", "TMPDIR": str(root)}
    if "LD_LIBRARY_PATH" in os.environ:
        environment["LD_LIBRARY_PATH"] = os.environ["LD_LIBRARY_PATH"]
    prefix = [str(binary), "-f", str(conf)]
    syntax = subprocess.run([*prefix, "-t"], timeout=8, stdin=subprocess.DEVNULL,
                            capture_output=True, text=True, env=environment)
    if syntax.returncode:
        # Only startup syntax output from the synthetic configuration is used.
        problem = " ".join(syntax.stderr.splitlines()[-2:])[:500]
        raise TestFailure(f"Apache syntax check failed ({syntax.returncode}) {problem}")
    with (root / "launch.log").open("wb") as log:
        process = subprocess.Popen([*prefix, "-DFOREGROUND"], cwd=root, env=environment,
                                   stdin=subprocess.DEVNULL, stdout=log, stderr=log, start_new_session=True)
        try:
            deadline = time.monotonic() + 7
            while time.monotonic() < deadline:
                check(process.poll() is None, "Apache exited before HTTPS readiness")
                try:
                    status, _, body = http_request(ctx, port, PORTALS["staff"], "GET", "/")
                    if status == 200 and body == b"staff portal /":
                        break
                except (OSError, http.client.HTTPException):
                    time.sleep(0.04)
            else:
                raise TestFailure("Verified local HTTPS did not become ready")
            yield
        finally:
            prior = sys.exception()
            try:
                apache_stop(process)
            except (OSError, subprocess.TimeoutExpired, TestFailure):
                if prior is None:
                    raise
                print("FAIL Apache cleanup after primary failure", file=sys.stderr)


def check_proxy_record(record, method, target, authority, *, with_origin=True):
    verb, path, headers = record
    check((verb, path) == (method, target), "proxied verb or target changed")
    origin = "https://" + authority if with_origin else None
    check(headers.get("host") == authority and headers.get("origin") == origin,
          "the proxy changed the authority or the supplied or absent Origin")
    present = [name for name in PRIVATE if name.lower() in headers]
    check(not present, "sensitive or proxy identity headers reached the gateway: " + ", ".join(present))
    check(headers.get("content-length", "0") == "0" and "transfer-encoding" not in headers,
          "request body framing reached the gateway")


def test_routes(ctx, h2, port, gateways):
    def counts():
        return {role: len(gateway.requests) for role, gateway in gateways.items()}

    for role, name in PORTALS.items():
        authority = f"{name}:{port}"
        origin = "https://" + authority
        other = next(host for host in PORTALS.values() if host != name)
        before = counts()
        for target in SENTINELS:
            status, headers, body = http_request(ctx, port, name, "GET", target, TEST_HEADERS)
            check(status == 200 and body == f"{role} portal {target}".encode(), f"{role} portal sentinel {target}")
            if target == "/frontera.php":
                check(headers.get("X-Portal-Sentinel") == "received", f"{role} portal headers stay available locally")
        check(counts() == before, f"{role} portal requests never use a gateway port")

        records = gateways[role].requests
        headers = [("Origin", origin), *TEST_HEADERS]
        for target in ASSETS:
            for method in ("GET", "HEAD"):
                with_origin = (method, target) != ("GET", "/frontera/managed.css")
                status, _, data = http_request(ctx, port, name, method, target, headers if with_origin else TEST_HEADERS)
                expected = f"{role}:{target}".encode() if method == "GET" else b""
                check(status == 200 and data == expected, f"{role} proxied {method} asset {target}")
                check_proxy_record(records[-1], method, target, authority, with_origin=with_origin)
        check(len(records) == before[role] + 6, f"{role} assets route exactly once")
        other_role = next(key for key in PORTALS if key != role)
        check(len(gateways[other_role].requests) == before[other_role],
              f"{role} assets never cross to the other gateway")

        check(h2_get(h2, port, name, ASSETS[0]) == f"{role}:{ASSETS[0]}".encode(), f"{role} normal HTTP/2 asset GET")
        check_proxy_record(records[-1], "GET", ASSETS[0], authority)
        socket_exchange(ctx, port, role)
        check_proxy_record(records[-1], "GET", "/ws", authority)

        before = counts()
        for target in (ASSETS[0] + "?", ASSETS[0] + "?synthetic=value", ASSETS[0] + "/extra",
                       "/frontera/%6danaged.js", "/frontera%2fmanaged.js",
                       "/frontera//managed.js", "/frontera/./managed.js",
                       "/frontera/ignored/../managed.js", "/frontera/Managed.js"):
            http_request(ctx, port, name, "GET", target, headers)
            check(counts() == before, f"{role} asset alias or query reached a gateway: {target}")
        for target in (WS_PATH + "?x=1", "/frontera/%77s", "/frontera//ws", WS_PATH + "/extra"):
            status, _, _ = http_request(ctx, port, name, "GET", target, ws_headers(origin))
            check(status != 101 and counts() == before, f"{role} signaling alias or query reached a gateway: {target}")
        for method, request_headers, body in (
            ("POST", [("Content-Length", "1")], b"x"),
            ("OPTIONS", [], b""),
            ("GET", [("Content-Length", "1")], b"x"),
            ("GET", [("Transfer-Encoding", "chunked")], b"1\r\nx\r\n0\r\n\r\n"),
        ):
            status, _, _ = http_request(ctx, port, name, method, ASSETS[0], request_headers, body=body)
            check(status >= 400, f"{role} rejected an asset request with a verb or a body outside the contract")
        check(h2_get(h2, port, name, ASSETS[0], body=b"fixture request body") != f"{role}:{ASSETS[0]}".encode(),
              f"{role} HTTP/2 frame body must not reach an asset")
        for upgrade in (
            [],
            ws_headers("https://" + other + f":{port}"),
            ws_headers(origin) + [("Origin", origin)],
            [("Upgrade", "h2c") if key == "Upgrade" else (key, value) for key, value in ws_headers(origin)],
            [(key, value) for key, value in ws_headers(origin) if key != "Sec-WebSocket-Key"],
        ):
            status, _, _ = http_request(ctx, port, name, "GET", WS_PATH, upgrade)
            check(status >= 400, f"{role} rejected HTTP or mismatched/incomplete WebSocket")
        status, _, _ = http_request(ctx, port, name, "GET", ASSETS[0], headers, authority=f"public.portal.test:{port}")
        check(status >= 400, f"{role} rejected unrelated public authority")
        proxy = f"http://127.0.0.1:{gateways[other_role].server_port}{ASSETS[0]}"
        status, _, _ = http_request(ctx, port, name, "GET", proxy, headers)
        check(status >= 400, f"{role} rejected an absolute-form proxy target")
        check(counts() == before, f"{role} rejected requests never reached either gateway")


def main():
    check(sys.platform == "linux" and os.geteuid() != 0 and sys.version_info >= (3, 12),
          "run with non-root Linux Python 3.12+")
    interfaces = {line.split(":", 1)[0].strip() for line in Path("/proc/self/net/dev").read_text().splitlines()[2:]}
    check(interfaces == {"lo"}, "use a disposable network namespace with only lo")
    check(len(sys.argv) == 3, "usage: python3 -I -B test_portal.py /kit/.../apache2 /kit/.../modules")
    binary, modules = (Path(arg) for arg in sys.argv[1:])
    check(binary.is_absolute() and binary.is_file() and modules.is_absolute() and modules.is_dir(),
          "supply the local Apache executable and module directory")
    include = Path(__file__).resolve().with_name("frontera-portal.conf")
    check(include.is_file(), "the Apache include must be alongside this test")
    os.umask(0o077)
    with tempfile.TemporaryDirectory(prefix="frontera-portal-test-", dir="/tmp") as scratch, contextlib.ExitStack() as stack:
        root = Path(scratch)
        ctx, h2 = tls_pair(root)
        gateways = {role: stack.enter_context(gateway_stub(role)) for role in PORTALS}
        port = local_port()
        conf = apache_config(root, modules, include, port, gateways)
        with apache_run(binary, conf, root, ctx, port):
            test_routes(ctx, h2, port, gateways)
    print("PASS Apache syntax, verified HTTPS, two isolated portal routes, HTTP/2 assets and WebSocket echo")


if __name__ == "__main__":
    try:
        main()
    except TestFailure as error:
        sys.exit(f"FAIL {error}")
    except (OSError, ValueError, EOFError, http.client.HTTPException, subprocess.TimeoutExpired) as error:
        sys.exit(f"FAIL local integration runner ({type(error).__name__})")
