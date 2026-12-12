"""Non-root network-none integration of the three private HAProxy links.

Import running_links(root, haproxy, backends) for disposable loopback tests.
The empty owner-only root is a Path in /tmp; backends and the yielded map
use the exact role keys admin, staff and employee with distinct TCP ports.
"""

import argparse
from contextlib import ExitStack, contextmanager
import copy
import hashlib
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import re
import runpy
import socket
import ssl
import stat
import subprocess
import sys
import tempfile
import threading
import time
import traceback
from types import SimpleNamespace


HERE = Path(__file__).resolve().parent
ROLES = ("admin", "staff", "employee")
COMPONENT_ROLES = {"gateway": ROLES, "milepost": ("admin", "staff"), "safeharbor": ("employee",)}
RENDERER = runpy.run_path(str(HERE / "render_links.py"))
# The production validator must only accept a Tailscale IPv4. The test
# substitutes this exact stand-in after rendering; no packet uses it.
TEST_TAILNET_IP = "100.79.46.32"
TEST_BEARER = "Bearer synthetic-fixture-only"


class LinkTestFailure(Exception):
    pass


def check(condition, label):
    if not condition:
        raise LinkTestFailure(label)


def check_environment():
    check(sys.platform == "linux" and os.geteuid() != 0 and sys.version_info >= (3, 12), "expected non-root Linux Python 3.12+")
    interfaces = Path("/proc/self/net/dev").read_text().splitlines()[2:]
    check([line.split(":", 1)[0].strip() for line in interfaces] == ["lo"], "expected a network namespace with only lo")
    check(Path("/tmp").resolve() == Path("/tmp"), "expected a local /tmp directory")


def create_pki(root):
    def openssl(*args):
        proc = subprocess.run(
            ["/usr/bin/openssl", *args], cwd=root, timeout=8, stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env={"LANG": "C", "PATH": "/usr/bin:/bin"},
        )
        check(proc.returncode == 0, "could not generate synthetic link certificates")

    key_args = ("-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes")
    for ca in ("gateway-ca", "portal-ca"):
        openssl("req", "-x509", *key_args, "-days", "1", "-subj", f"/CN=Fixture {ca}",
                "-addext", "basicConstraints=critical,CA:TRUE,pathlen:0", "-addext", "keyUsage=critical,keyCertSign,cRLSign",
                "-keyout", ca + ".key", "-out", ca + ".pem")
    pins = {}
    names = {}
    for serial, role in enumerate(ROLES, start=1):
        names[role] = f"{role}.frontera-links.test"
        for kind, ca in (("server", "gateway-ca"), ("client", "portal-ca")):
            name = names[role] if kind == "server" else f"{role}.portal-client.test"
            leaf = f"{role}-{kind}"
            openssl("req", "-new", *key_args, "-subj", f"/CN={name}",
                    "-keyout", leaf + ".key", "-out", leaf + ".csr")
            ext = root / (leaf + ".ext")
            ext.write_text(f"basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n"
                           f"extendedKeyUsage={kind}Auth\nsubjectAltName=DNS:{name}\n", encoding="ascii")
            openssl("x509", "-req", "-in", leaf + ".csr", "-CA", ca + ".pem", "-CAkey", ca + ".key",
                    "-set_serial", str(serial), "-days", "1", "-extfile", ext.name, "-out", leaf + ".crt")
            cert = (root / (leaf + ".crt")).read_text(encoding="ascii")
            fd = os.open(root / (leaf + ".pem"), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "wb") as pem:
                pem.write(cert.encode("ascii"))
                pem.write((root / (leaf + ".key")).read_bytes())
            if kind == "client":
                pins[role] = hashlib.sha256(ssl.PEM_cert_to_DER_cert(cert)).hexdigest()
    return names, pins


def reserve_port(stack):
    listener = stack.enter_context(socket.socket(socket.AF_INET))
    listener.bind(("127.0.0.1", 0))
    listener.listen()
    return listener


def owns_listeners(pid, ports):
    try:
        inodes = set()
        for fd in (Path("/proc") / str(pid) / "fd").iterdir():
            try:
                match = re.fullmatch(r"socket:\[(\d+)\]", os.readlink(fd))
            except FileNotFoundError:
                continue
            if match:
                inodes.add(match[1])
        needed = {f"0100007F:{port:04X}" for port in ports}
        for line in Path("/proc/self/net/tcp").read_text().splitlines()[1:]:
            fields = line.split()
            if fields[3] == "0A" and fields[9] in inodes:
                needed.discard(fields[1])
        return not needed
    except FileNotFoundError:
        return False


def haproxy_environment(root):
    env = {"LANG": "C", "PATH": "/usr/bin:/bin", "TMPDIR": str(root)}
    if "LD_LIBRARY_PATH" in os.environ:
        env["LD_LIBRARY_PATH"] = os.environ["LD_LIBRARY_PATH"]
    return env


def syntax(haproxy, config):
    return subprocess.run(
        [str(haproxy), "-c", "-dW", "-f", str(config)], cwd=config.parent, timeout=7, stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, env=haproxy_environment(config.parent),
    )


@contextmanager
def start_haproxy(haproxy, config, reservations):
    parsed = syntax(haproxy, config)
    if parsed.returncode:
        summary = re.sub(r"[a-fA-F0-9]{64}", "<sha256>", " ".join(parsed.stdout.splitlines()[-3:]))[:640]
        raise LinkTestFailure(f"HAProxy -c {config.name}: {summary}")
    ports = [listener.getsockname()[1] for listener in reservations]
    for listener in reservations:
        listener.close()
    process = subprocess.Popen(
        [str(haproxy), "-db", "-f", str(config)], cwd=config.parent, stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env=haproxy_environment(config.parent),
    )
    try:
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            check(process.poll() is None, f"HAProxy {config.name} exited during startup")
            if owns_listeners(process.pid, ports):
                break
            time.sleep(0.03)
        else:
            raise LinkTestFailure(f"HAProxy {config.name} did not own its loopback listeners")
        yield
    finally:
        primary = sys.exception()
        try:
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=4)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait(timeout=2)
        except (OSError, subprocess.TimeoutExpired):
            if primary is None:
                raise
            print("FAIL HAProxy cleanup after primary failure", file=sys.stderr)


@contextmanager
def link_fixture(root, haproxy, backends):
    check_environment()
    check(root.is_absolute() and root.resolve(strict=True) == root and root.is_relative_to("/tmp")
          and root != Path("/tmp") and root.is_dir() and root.stat().st_uid == os.geteuid()
          and stat.S_IMODE(root.stat().st_mode) == 0o700 and not any(root.iterdir()),
          "fixture root must be an empty absolute owner-only /tmp directory")
    check(haproxy.is_absolute() and haproxy.is_file() and os.access(haproxy, os.X_OK), "expected a trusted local HAProxy executable")
    check(isinstance(backends, dict) and backends.keys() == set(ROLES)
          and all(type(port) is int and 1 <= port <= 65535 for port in backends.values())
          and len(set(backends.values())) == len(ROLES), "expected three distinct loopback backend port numbers")

    with tempfile.TemporaryDirectory(dir=root, prefix="links-") as work, ExitStack() as stack:
        work = Path(work)
        names, pins = create_pki(work)
        tls_sockets = {role: reserve_port(stack) for role in ROLES}
        local_sockets = {role: reserve_port(stack) for role in ROLES}
        local = {role: local_sockets[role].getsockname()[1] for role in ROLES}
        roles = {
            role: {"gateway_port": tls_sockets[role].getsockname()[1], "local_port": local[role],
                   "go_port": backends[role], "server_name": names[role], "client_sha256": pins[role]}
            for role in ROLES
        }
        plan = {"gateway_ip": TEST_TAILNET_IP, "roles": roles,
                **{part + "_tls_dir": str(work) for part in COMPONENT_ROLES}}
        configs = {}
        for part, part_roles in COMPONENT_ROLES.items():
            production = RENDERER["render_links"](part, plan)
            check(production.count(TEST_TAILNET_IP + ":") == len(part_roles), "unexpected test template bind/target layout")
            local_config = production.replace(TEST_TAILNET_IP + ":", "127.0.0.1:")
            config = work / f"{part}.cfg"
            config.write_text(local_config, encoding="ascii")
            configs[part] = config
            sockets = tls_sockets if part == "gateway" else local_sockets
            stack.enter_context(start_haproxy(haproxy, config, [sockets[role] for role in part_roles]))
        yield work, plan, configs, local


@contextmanager
def running_links(root, haproxy, backends):
    """Yield the local plaintext ports for the real, synthetic-PKI HAProxy links."""
    with link_fixture(root, haproxy, backends) as (_, _, _, local):
        yield local


class AdminStub(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def do_POST(self):
        self.connection.settimeout(3)
        size = int(self.headers.get("Content-Length", "0"))
        check(size <= 4096, "synthetic admin body too large")
        self.server.requests.append((self.path, self.headers, self.rfile.read(size)))
        self.close_connection = True
        if self.headers.get("X-Fixture-Abort") == "yes":
            return
        status = 200 if self.headers.get("Authorization") == TEST_BEARER else 401
        self.send_response_only(status)
        self.send_header("Content-Length", "0")
        self.send_header("Connection", "close")
        self.end_headers()


@contextmanager
def admin_stub():
    with ThreadingHTTPServer(("127.0.0.1", 0), AdminStub) as server:
        server.requests = []
        thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        thread.start()
        try:
            yield server
        finally:
            server.shutdown()
            thread.join(2)
            check(not thread.is_alive(), "admin stub did not stop")


def request(port, method, target, headers=(), body=b"", *, context=None, name=None):
    with ExitStack() as stack:
        sock = stack.enter_context(socket.create_connection(("127.0.0.1", port), timeout=3))
        if context is not None:
            sock = stack.enter_context(context.wrap_socket(sock, server_hostname=name))
            check(sock.version() == "TLSv1.3", "expected TLS 1.3")
        fields = [("Host", f"127.0.0.1:{port}"), ("Connection", "close"), *headers]
        if body:
            fields.append(("Content-Length", str(len(body))))
        message = "\r\n".join([f"{method} {target} HTTP/1.1", *(f"{k}: {v}" for k, v in fields), "", ""])
        sock.sendall(message.encode("ascii") + body)
        with http.client.HTTPResponse(sock, method=method) as response:
            response.begin()
            return response.status, response.read(4096)


def test_plan(plan, haproxy):
    def refused(edit, value):
        candidate = copy.deepcopy(plan)
        target = candidate
        for key in edit[:-1]:
            target = target[key]
        target[edit[-1]] = value
        try:
            RENDERER["render_links"]("gateway", candidate)
        except ValueError:
            return
        raise LinkTestFailure(f"renderer accepted invalid {edit[-1]}")

    for edit, value in (
        (("gateway_ip",), "0.0.0.0"), (("gateway_ip",), "127.0.0.1"),
        (("gateway_ip",), TEST_TAILNET_IP + " "), (("native_host_port",), 7000),
        (("gateway_tls_dir",), "/tmp/../keys"), (("gateway_tls_dir",), "/tmp/key #dir"),
        (("gateway_tls_dir",), "/tmp/${SECRET}"), (("roles", "host"), {}),
        (("roles", "admin", "local_port"), True), (("roles", "admin", "go_port"), 65536),
        (("roles", "admin", "gateway_port"), plan["roles"]["staff"]["gateway_port"]),
        (("roles", "admin", "server_name"), "name)invalid.example"),
        (("roles", "admin", "server_name"), plan["roles"]["employee"]["server_name"]),
        (("roles", "staff", "client_sha256"), plan["roles"]["employee"]["client_sha256"]),
        (("roles", "staff", "client_sha256"), "0" * 64),
    ):
        refused(edit, value)
    try:
        json.loads('{"role":{},"role":{}}', object_pairs_hook=RENDERER["unique_members"])
    except ValueError:
        pass
    else:
        raise LinkTestFailure("renderer accepted a duplicate plan member")
    check(syntax(haproxy, HERE / "gateway.cfg.in").returncode != 0, "HAProxy accepted an unfinished template")


def test_http(local, backends):
    headers = [("Authorization", TEST_BEARER)]
    admin = backends["admin"]
    body = b'{"fixture":true}'
    status, _ = request(local["admin"], "POST", "/v1/milepost", headers, body)
    check(status == 200 and len(admin.requests) == 1, "local admin POST did not reach its own Go port")
    path, sent, data = admin.requests[-1]
    check(path == "/v1/milepost" and sent["Host"] == f"127.0.0.1:{admin.server_port}"
          and sent["Authorization"] == TEST_BEARER and data == body
          and all(h not in sent for h in ("Forwarded", "X-Forwarded-For", "Via", "Origin")),
          "admin link failed exact Host rewrite, body or bearer preservation")
    check(request(local["admin"], "POST", "/v1/milepost", body=body)[0] == 401,
          "admin backend retains bearer authorization")
    before = {role: len(backend.requests) for role, backend in backends.items()}
    for role, method, path, extra, expected in (
        ("admin", "GET", "/v1/milepost", (), 404),
        ("admin", "POST", "/v1/milepost?", (), 404),
        ("admin", "POST", f"http://127.0.0.1:{local['admin']}/v1/milepost", (), 404),
        ("admin", "POST", "/v1/%6dilepost", (), 404),
        ("admin", "POST", "/v1/milepost", (("Origin", ""),), 403),
        ("admin", "POST", "/v1/milepost", (("X_Forwarded_For", "fixture"),), 403),
        ("admin", "POST", "/v1/milepost", (("Tailscale-User-Login", "fixture"),), 403),
        ("admin", "GET", "/frontera/managed.js", (), 404),
        ("staff", "POST", "/v1/milepost", (), 404),
        ("staff", "GET", "/frontera/managed.js?", (), 404),
        ("staff", "GET", "/ws", (), 403),
        ("employee", "POST", "/v1/milepost", (), 404),
        ("employee", "GET", "/ws?fixture=1", (), 404),
        *((role, "GET", "/ready", (), 404) for role in ROLES),
    ):
        status, _ = request(local[role], method, path, headers + list(extra), body if method == "POST" else b"")
        check(status == expected and before == {key: len(backend.requests) for key, backend in backends.items()},
              f"{role} {method} protected route returned {status}, expected {expected} without backend traffic")

    status, _ = request(local["admin"], "POST", "/v1/milepost", headers + [("X-Fixture-Abort", "yes")], body)
    check(status == 502 and len(admin.requests) == before["admin"] + 1,
          "admin response loss must not replay POST to Go")


def tls_client(work, client_role=None, *, version=ssl.TLSVersion.TLSv1_3):
    context = ssl.create_default_context(cafile=str(work / "gateway-ca.pem"))
    context.minimum_version = context.maximum_version = version
    context.set_alpn_protocols(["http/1.1"])
    if client_role is not None:
        context.load_cert_chain(work / f"{client_role}-client.pem")
    return context


def test_tls(work, plan, configs, haproxy, backends):
    target = plan["roles"]["admin"]
    name, port = target["server_name"], target["gateway_port"]
    headers = [("Authorization", TEST_BEARER)]
    check(request(port, "POST", "/v1/milepost", headers, b"{}", context=tls_client(work, "admin"), name=name)[0] == 200,
          "direct authorized TLS 1.3 admin certificate")
    before = {role: len(backend.requests) for role, backend in backends.items()}
    for destination, client_role in (("admin", "employee"), ("staff", "employee"), ("employee", "staff")):
        peer = plan["roles"][destination]
        if destination == "admin":
            request_fields = ("POST", "/v1/milepost", headers, b"{}")
        else:
            request_fields = ("GET", "/frontera/managed.js")
        check(request(peer["gateway_port"], *request_fields, context=tls_client(work, client_role),
                      name=peer["server_name"])[0] == 403
              and {key: len(backend.requests) for key, backend in backends.items()} == before,
              f"same-CA {client_role} certificate must not use the {destination} route")
    for unauthenticated in (tls_client(work), tls_client(work, "admin", version=ssl.TLSVersion.TLSv1_2)):
        try:
            request(port, "POST", "/v1/milepost", headers, b"{}", context=unauthenticated, name=name)
        except (ssl.SSLError, ConnectionResetError, BrokenPipeError, http.client.RemoteDisconnected):
            pass
        else:
            raise LinkTestFailure("missing certificate or TLS 1.2 reached the HTTP boundary")
        check(len(backends["admin"].requests) == before["admin"], "failed TLS admission must not reach Go")

    client = configs["milepost"].read_text(encoding="ascii").split("\nlisten staff\n", maxsplit=1)[0]
    for kind in ("name", "issuer"):
        with ExitStack() as stack:
            reserved = reserve_port(stack)
            local = reserved.getsockname()[1]
            bad_client = client.replace(f"bind 127.0.0.1:{target['local_port']}\n", f"bind 127.0.0.1:{local}\n")
            if kind == "name":
                # Keep the exact acceptable SNI and client pin on both sides.
                # The substitute server presents the staff name under the same trusted CA.
                mismatch = reserve_port(stack)
                wrong_port = mismatch.getsockname()[1]
                original = f"127.0.0.1:{port} "
                changed = f"127.0.0.1:{wrong_port} "
                gateway = configs["gateway"].read_text(encoding="ascii").split("\nlisten staff\n", maxsplit=1)[0]
                check(gateway.count(original) == 1 and bad_client.count(original) == 1,
                      "expected the exact isolated admin endpoint in both configs")
                wrong_gateway = work / "wrong-name-gateway.cfg"
                wrong_gateway.write_text(gateway.replace(original, changed).replace(
                    "/admin-server.pem ", "/staff-server.pem "), encoding="ascii")
                stack.enter_context(start_haproxy(haproxy, wrong_gateway, [mismatch]))
                bad_client = bad_client.replace(original, changed)
            else:
                bad_client = bad_client.replace(f"ca-file {work}/gateway-ca.pem", f"ca-file {work}/portal-ca.pem")
            negative = work / f"invalid-{kind}.cfg"
            negative.write_text(bad_client, encoding="ascii")
            stack.enter_context(start_haproxy(haproxy, negative, [reserved]))
            try:
                status, _ = request(local, "POST", "/v1/milepost", headers, b"{}")
            except (ConnectionResetError, BrokenPipeError, http.client.RemoteDisconnected):
                status = 0
            check(status in (0, 502, 503) and len(backends["admin"].requests) == before["admin"],
                  f"HAProxy client must verify upstream TLS {kind}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("haproxy", type=Path)
    parser.add_argument("apache", type=Path)
    parser.add_argument("apache_modules", type=Path)
    args = parser.parse_args()
    check_environment()
    check(args.apache.is_absolute() and args.apache.is_file()
          and args.apache_modules.is_absolute() and args.apache_modules.is_dir(), "expected trusted local Apache and modules")

    apache_dir = HERE.parent / "apache"
    portal = runpy.run_path(str(apache_dir / "test_portal.py"))
    with tempfile.TemporaryDirectory(prefix="frontera-link-test-", dir="/tmp") as scratch, ExitStack() as stack:
        root = Path(scratch)
        linked = root / "link-fixture"
        linked.mkdir(mode=0o700)
        backends = {"admin": stack.enter_context(admin_stub())}
        backends.update({role: stack.enter_context(portal["gateway_stub"](role)) for role in ("staff", "employee")})
        backend_ports = {role: server.server_port for role, server in backends.items()}
        with link_fixture(linked, args.haproxy, backend_ports) as (work, plan, configs, local):
            test_plan(plan, args.haproxy)
            test_http(local, backends)
            test_tls(work, plan, configs, args.haproxy, backends)
            h1, h2 = portal["tls_pair"](root)
            port = portal["local_port"]()
            routes = {role: SimpleNamespace(server_port=local[role], requests=backends[role].requests)
                      for role in ("staff", "employee")}
            conf = portal["apache_config"](root, args.apache_modules, apache_dir / "frontera-portal.conf", port, routes)
            with portal["apache_run"](args.apache, conf, root, h1, port):
                portal["test_routes"](h1, h2, port, routes)
        check(not any(linked.iterdir()), "link fixture left temporary TLS or config material")
    print("PASS HAProxy syntax, TLS 1.3 roles, admin no-replay, isolated Apache HTTPS/HTTP2 and WebSocket links")


if __name__ == "__main__":
    try:
        main()
    except (LinkTestFailure, ValueError) as error:
        sys.exit(f"FAIL {error}")
    except (OSError, http.client.HTTPException, subprocess.TimeoutExpired) as error:
        steps = [f"{Path(frame.filename).name}:{frame.lineno}" for frame in traceback.extract_tb(error.__traceback__)
                 if Path(frame.filename).name in ("test_links.py", "test_portal.py")]
        sys.exit(f"FAIL link integration runner ({type(error).__name__}, {' > '.join(steps)})")
