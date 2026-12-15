"""Offline Linux lab integration test for staff v2 HAProxy and Apache links.

Usage:
    python3 -IB test_staff_v2_integration.py /kit/bin/issuer-603 /usr/sbin/haproxy /usr/sbin/apache2 /usr/lib/apache2/modules

Exports reusable PKI, plan/config, CLI renderer, backend, and stack helpers
for independent certificate-renewal tests loaded via runpy.
"""

from base64 import b64decode, b64encode
from contextlib import ExitStack, contextmanager
from datetime import timedelta
import hashlib
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import re
import runpy
import secrets
import socket
import ssl
import stat
import struct
import subprocess
import sys
import tempfile
import threading
import time
from types import SimpleNamespace

from cryptography import x509
from cryptography.x509.oid import ExtendedKeyUsageOID


HERE = Path(__file__).resolve().parent
STAFF_ROLES = ("admin", "staff")
ROLE_NAMES = {role: f"{role}.frontera.internal" for role in STAFF_ROLES}
APACHE_ERROR_ID = re.compile(r"\bAH[0-9]{5}\b")
ADMIN_ROUTE = "/v2/milepost"
V2_ROUTES = ("/frontera/v2/control", "/frontera/v2/media")
VIEWER_NAME = "staff.portal.test"
OTHER_PORTAL_NAME = "employee.portal.test"
HOST_TARGET_NAME = "host.relay.test"
HOST_ORIGIN = "https://frontera-host.invalid"
SYNTHETIC_GATEWAY_IP = "127.0.0.1"
SYNTHETIC_EDGE_IP = "198.51.100.24"
SYNTHETIC_BEARER = "Bearer synthetic-staff-v2-fixture"
SYNTHETIC_CSRF = "synthetic-portal-csrf"
REQUIRED_WS_HEADERS = frozenset({
    "host", "origin", "connection", "upgrade", "sec-websocket-key", "sec-websocket-version",
})
CONNECTION_OFFERS = ("Upgrade", "keep-alive, Upgrade", "Upgrade, keep-alive")
SIMULATED_EDGE_HEADERS = (
    ("Sec-WebSocket-Extensions", "permessage-deflate; client_max_window_bits"),
    ("CF-Connecting-IP", SYNTHETIC_EDGE_IP),
    ("CF-Ray", "8000000000000000-TEST"),
    ("CF-unknown", "synthetic-cf-marker"),
    ("CF-Visitor", '{"scheme":"https"}'),
    ("X-Forwarded-For", SYNTHETIC_EDGE_IP),
    ("X-Forwarded-Proto", "https"),
    ("X-Forwarded-Host", "edge.portal.test"),
    ("Forwarded", f"for={SYNTHETIC_EDGE_IP};proto=https"),
    ("X-Real-IP", SYNTHETIC_EDGE_IP),
    ("Via", "1.1 synthetic-edge"),
    ("Cookie", "portal_sid=synthetic-fixture-cookie"),
    ("Authorization", SYNTHETIC_BEARER),
    ("X-Custom-Marker", "synthetic-custom-header"),
    ("User-Agent", "FronteraSyntheticLab/1.0"),
    ("Accept-Language", "en-US,en;q=0.9"),
    ("Cache-Control", "no-cache"),
    ("Pragma", "no-cache"),
    ("X-Tailscale-User-Login", "operator@portal.test"),
    ("Tailscale-User-Login", "operator@portal.test"),
    ("Referer", f"https://{VIEWER_NAME}/"),
    ("X-Portal-CSRF", SYNTHETIC_CSRF),
    ("X-8W-Signature", "synthetic-8w-sig"),
    ("X-Milepost-Sign", "synthetic-milepost-sig"),
)
LOCAL_SENTINELS = (
    "/", "/frontera.php", "/ready", "/ws", "/frontera/ws",
    "/frontera/managed.js", "/v1/milepost", "/v2/milepost",
)
CERT_BLOCK_RE = re.compile(r"-----BEGIN CERTIFICATE-----\n(?:[A-Za-z0-9+/=]+\n)+-----END CERTIFICATE-----\n")
_REFS = None


class StaffV2IntegrationFailure(Exception):
    """Concise integration failure containing no secrets or raw sensitive data."""


def check(condition, label):
    if not condition:
        raise StaffV2IntegrationFailure(label)


def scrub_text(text, limit=240):
    cleaned = re.sub(r"[a-fA-F0-9]{64}", "<sha256>", text)
    cleaned = re.sub(r"/[^\s\"']+", "<path>", cleaned)
    return " ".join(cleaned.split())[:limit]


def clean_env(work):
    env = {"LANG": "C", "PATH": "/usr/bin:/bin", "TMPDIR": str(work)}
    if "LD_LIBRARY_PATH" in os.environ:
        env["LD_LIBRARY_PATH"] = os.environ["LD_LIBRARY_PATH"]
    return env


def load_references():
    global _REFS
    if _REFS is None:
        renderer = runpy.run_path(str(HERE / "render_staff_v2.py"))
        issuer = runpy.run_path(str(HERE / "test_staff_issuer.py"))
        links = runpy.run_path(str(HERE / "test_links.py"))
        portal = runpy.run_path(str(HERE.parent / "apache" / "test_portal.py"))
        _REFS = SimpleNamespace(
            renderer=renderer, issuer=issuer, links=links, portal=portal,
            known_failures=(
                StaffV2IntegrationFailure, links["LinkTestFailure"], portal["TestFailure"],
                issuer["IDENTITY"]["IdentityLinkFailure"], renderer["RenderError"],
            ),
        )
    return _REFS


@contextmanager
def phase(label):
    known = _REFS.known_failures if _REFS is not None else (StaffV2IntegrationFailure,)
    try:
        yield
    except StaffV2IntegrationFailure:
        raise
    except known as error:
        raise StaffV2IntegrationFailure(f"{label}: {scrub_text(str(error))}") from None
    except Exception as error:
        raise StaffV2IntegrationFailure(f"{label} ({type(error).__name__})") from None


def check_owner_dir(path):
    info = path.lstat()
    check(
        stat.S_ISDIR(info.st_mode) and stat.S_IMODE(info.st_mode) == 0o700 and info.st_uid == os.geteuid(),
        "expected owner-only 0700 directory",
    )


def write_owner_file(path, raw_bytes):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as handle:
        handle.write(raw_bytes)
    info = path.lstat()
    check(
        stat.S_ISREG(info.st_mode) and stat.S_IMODE(info.st_mode) == 0o600 and info.st_uid == os.geteuid(),
        "expected owner-only 0600 file",
    )
    return path


def write_owner_json(path, payload):
    return write_owner_file(path, json.dumps(payload).encode("ascii"))


def extract_leaf_sha256(pem_path):
    match = CERT_BLOCK_RE.search(pem_path.read_text(encoding="ascii"))
    check(match is not None, f"missing PEM certificate block in {pem_path.name}")
    return hashlib.sha256(ssl.PEM_cert_to_DER_cert(match.group(0))).hexdigest()


def service_certificate(path, receipt, purpose, *, stem=None):
    check(isinstance(receipt, dict), "invalid issuer certificate receipt")
    fields = {"pem", "der_sha256"} if stem is None else {"pem", "der_sha256", "stem"}
    check(receipt.keys() == fields and receipt.get("stem") == stem, "unexpected issuer certificate fields")
    pem = receipt["pem"]
    check(isinstance(pem, str) and CERT_BLOCK_RE.fullmatch(pem) is not None, "invalid public certificate PEM")
    pin = hashlib.sha256(ssl.PEM_cert_to_DER_cert(pem)).hexdigest()
    check(receipt["der_sha256"] == pin, "issuer receipt did not match independent DER pin")
    raw = pem.encode("ascii")
    cert = x509.load_pem_x509_certificate(raw)
    try:
        lifetime = cert.not_valid_after_utc - cert.not_valid_before_utc
    except AttributeError:
        lifetime = cert.not_valid_after - cert.not_valid_before
    check(lifetime == timedelta(days=90), "issuer certificate validity must be 90 days")
    check(list(cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value) == [purpose],
          "issuer certificate purpose mismatch")
    check(cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca == (stem is None),
          "issuer certificate CA role mismatch")
    try:
        san = list(cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value)
    except x509.ExtensionNotFound:
        san = []
    expected_san = (
        [x509.DNSName(ROLE_NAMES[stem.removesuffix("-server")])]
        if stem is not None and purpose == ExtendedKeyUsageOID.SERVER_AUTH else []
    )
    check(san == expected_san, "issuer certificate SAN mismatch")
    write_owner_file(path, raw)
    return pin


def provision_pki(root, issuer_binary):
    """Issue and stage the exact two 90-day service identities on each side."""
    refs = load_references()
    check_owner_dir(root)
    pki_root = root if not any(root.iterdir()) else root / f"pki-{secrets.token_hex(4)}"
    if pki_root != root:
        pki_root.mkdir(mode=0o700)
    check_owner_dir(pki_root)
    identity = (sys.executable, "-I", "-B", HERE / "prepare_identity.py")
    invoke, inventory = refs.issuer["invoke"], refs.issuer["inventory"]
    roots, tls_dirs, pins = {}, {}, {}
    all_pins = set()
    for site_name, use, purpose in (
        ("gateway", "server", ExtendedKeyUsageOID.SERVER_AUTH),
        ("milepost", "client", ExtendedKeyUsageOID.CLIENT_AUTH),
    ):
        mode = f"{site_name}-staff"
        with phase(f"issue and stage {mode} service batch"):
            site = pki_root / site_name
            inbox = pki_root / f"{site_name}-public-csrs"
            certificates = pki_root / f"{site_name}-public-certs"
            tls = tls_dirs[site_name] = site / "tls"
            for folder in (site, inbox, certificates, tls):
                folder.mkdir(mode=0o700)

            requests, csr_pins = {}, []
            for role in STAFF_ROLES:
                stem = f"{role}-{use}"
                request = site / stem
                common = ("--request-dir", request)
                if use == "server":
                    common += ("--server-name", ROLE_NAMES[role])
                prepared = json.loads(invoke(site, *identity, "request", stem, *common))
                check(prepared == {"status": "identity-request-prepared", "stem": stem},
                      "unexpected identity request receipt")
                csr_name = f"{stem}.csr"
                inventory(request, (csr_name, f"{stem}.key"))
                csr = (request / csr_name).read_bytes()
                write_owner_file(inbox / csr_name, csr)
                csr_pins.append(hashlib.sha256(csr).hexdigest())
                requests[stem] = (role, common)
            inventory(inbox, [f"{stem}.csr" for stem in requests])

            issue = (issuer_binary, mode, inbox)
            invoke(pki_root, *issue, *reversed(csr_pins), refused=True)
            batch = json.loads(invoke(pki_root, *issue, *csr_pins))
            check(batch.keys() == {"mode", "root", "leaves"} and batch["mode"] == mode
                  and [leaf["stem"] for leaf in batch["leaves"]] == list(requests),
                  "expected exactly two ordered service leaf receipts")
            root_cert = roots[site_name] = certificates / "root.crt"
            root_pin = service_certificate(root_cert, batch["root"], purpose)
            check(root_pin not in all_pins, "issuer root pins must be distinct")
            all_pins.add(root_pin)

            role_pins = pins[use] = {}
            for leaf in batch["leaves"]:
                stem = leaf["stem"]
                role, common = requests[stem]
                leaf_cert = certificates / f"{stem}.crt"
                leaf_pin = service_certificate(leaf_cert, leaf, purpose, stem=stem)
                check(leaf_pin not in all_pins, "issuer leaf and root pins must be distinct")
                all_pins.add(leaf_pin)
                staged = json.loads(invoke(
                    site, *identity, "stage", stem, *common, "--tls-dir", tls, "--leaf", leaf_cert,
                    "--issuer-root", root_cert, "--issuer-sha256", root_pin, "--leaf-sha256", leaf_pin,
                ))
                check(staged == {"status": "identity-pem-staged", "stem": stem, "leaf_sha256": leaf_pin},
                      "unexpected identity stage receipt")
                check(extract_leaf_sha256(tls / f"{stem}.pem") == leaf_pin, "staged leaf DER pin mismatch")
                role_pins[role] = leaf_pin

    for site_name, opposite, use, filename in (
        ("gateway", "milepost", "server", "portal-ca.pem"),
        ("milepost", "gateway", "client", "gateway-ca.pem"),
    ):
        tls = tls_dirs[site_name]
        write_owner_file(tls / filename, roots[opposite].read_bytes())
        inventory(tls, (filename, *(f"{role}-{use}.pem" for role in STAFF_ROLES)))
    return SimpleNamespace(
        root=pki_root, tls_dirs=tls_dirs, client_pins=pins["client"], server_pins=pins["server"], names=ROLE_NAMES,
    )


def synthetic_scope():
    seen, scope = set(), {}
    for key in ("tenant_id", "client_id", "agent_id", "staff_user_id"):
        value = secrets.randbelow(900_000) + 100_000
        while value in seen:
            value = secrets.randbelow(900_000) + 100_000
        seen.add(value)
        scope[key] = value
    return scope


def build_links_plan(gateway_tls_dir, milepost_tls_dir, ports, client_pins, *,
                     previous_client_pins=None, gateway_ip=SYNTHETIC_GATEWAY_IP):
    roles = {}
    for role in STAFF_ROLES:
        entry = {
            "gateway_port": ports[f"{role}_gateway"],
            "local_port": ports[f"{role}_local"],
            "server_name": ROLE_NAMES[role],
            "client_sha256": client_pins[role],
        }
        if previous_client_pins is not None:
            entry["previous_client_sha256"] = previous_client_pins[role]
        roles[role] = entry
    return {
        "gateway_ip": gateway_ip,
        "gateway_tls_dir": str(gateway_tls_dir),
        "milepost_tls_dir": str(milepost_tls_dir),
        "host_ingress_port": ports["host_ingress"],
        "roles": roles,
    }


def build_gateway_config(backend_ports, apache_port, host_target_port, secret_file, *,
                         viewer_name=VIEWER_NAME, host_target_name=HOST_TARGET_NAME, scope=None):
    ids = synthetic_scope() if scope is None else dict(scope)
    return {
        "admin_listen": f"127.0.0.1:{backend_ports['admin']}",
        "viewer_listen": f"127.0.0.1:{backend_ports['viewer']}",
        "host_listen": f"127.0.0.1:{backend_ports['host']}",
        "viewer_origin": f"https://{viewer_name}:{apache_port}",
        "host_socket_target": f"wss://{host_target_name}:{host_target_port}",
        "secret_file": str(secret_file),
        **ids,
    }


def render_component_cli(work, component, links_path, config_path, out_path):
    check_owner_dir(work)
    result = subprocess.run(
        [sys.executable, "-I", "-B", str(HERE / "render_staff_v2.py"), component, str(links_path), str(config_path)],
        cwd=work, timeout=10, stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=clean_env(work),
    )
    check(
        result.returncode == 0 and not result.stderr and 0 < len(result.stdout) <= (64 << 10),
        f"CLI renderer failed for {component}",
    )
    return write_owner_file(out_path, result.stdout)


def render_configs_cli(work, links_plan, gateway_config):
    """Render gateway, milepost, and Apache files via CLI with zero post-render edits."""
    check_owner_dir(work)
    links_path = write_owner_json(work / "links.json", links_plan)
    config_path = write_owner_json(work / "config.json", gateway_config)
    outputs = {
        component: render_component_cli(work, component, links_path, config_path, work / filename)
        for component, filename in (
            ("gateway", "gateway-v2.cfg"),
            ("milepost", "milepost-v2.cfg"),
            ("apache", "apache-v2.conf"),
        )
    }
    check(not Path(gateway_config["secret_file"]).exists(), "CLI renderer touched secret_file")
    return SimpleNamespace(links_path=links_path, config_path=config_path, **outputs)


class SyntheticRecordingHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def parse_request(self):
        # A failed parse or blocked body read still means traffic reached this backend.
        with self.server.lock:
            self.server.arrivals += 1
        return super().parse_request()


class SyntheticAdminHandler(SyntheticRecordingHandler):
    def handle_all(self):
        self.connection.settimeout(3)
        raw_len = self.headers.get("Content-Length")
        size = int(raw_len) if raw_len and raw_len.isdigit() else 0
        check(0 <= size <= 4096, "synthetic admin payload exceeded test bound")
        body = self.rfile.read(size) if size else b""
        record = SimpleNamespace(
            method=self.command, path=self.path, version=self.request_version,
            raw_headers=list(self.headers.items()), body=body,
        )
        with self.server.lock:
            self.server.requests.append(record)
            abort_now = self.server.abort_next
            self.server.abort_next = False
        self.close_connection = True
        if abort_now:
            return
        if self.command != "POST" or self.path != ADMIN_ROUTE:
            status, reply = 404, b""
        elif self.headers.get("Authorization") != self.server.expected_bearer:
            status, reply = 401, b""
        else:
            status, reply = 200, b'{"status":"milepost-recorded"}'
        self.send_response_only(status)
        if reply:
            self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(reply)))
        self.send_header("Connection", "close")
        self.end_headers()
        if reply:
            self.wfile.write(reply)

    do_GET = do_HEAD = do_POST = do_PUT = do_DELETE = do_OPTIONS = handle_all


class SyntheticWebSocketHandler(SyntheticRecordingHandler):
    def handle_all(self):
        portal = load_references().portal
        self.connection.settimeout(self.server.frame_timeout)
        raw_len = self.headers.get("Content-Length")
        size = int(raw_len) if raw_len and raw_len.isdigit() else 0
        body = self.rfile.read(min(size, 4096)) if size else b""
        record = SimpleNamespace(
            method=self.command, path=self.path, version=self.request_version,
            raw_headers=list(self.headers.items()), body=body, masked_echo=False, masked_close=False,
        )
        with self.server.lock:
            self.server.requests.append(record)
        self.close_connection = True
        if self.command == "GET" and self.path in V2_ROUTES and self.headers.get("Upgrade", "").lower() == "websocket":
            try:
                key_bytes = self.headers.get("Sec-WebSocket-Key", "").encode("ascii")
                if len(b64decode(key_bytes, validate=True)) != 16 or self.headers.get("Sec-WebSocket-Version") != "13":
                    self.send_response_only(400)
                    self.send_header("Content-Length", "0")
                    self.send_header("Connection", "close")
                    self.end_headers()
                    return
                accept = b64encode(hashlib.sha1(key_bytes + portal["WS_GUID"]).digest()).decode("ascii")
                self.send_response_only(101)
                self.send_header("Connection", "Upgrade")
                self.send_header("Upgrade", "websocket")
                self.send_header("Sec-WebSocket-Accept", accept)
                self.end_headers()
                self.wfile.flush()

                prefix = f"{self.server.role}:{self.path}:".encode("ascii")
                for echo_count in range(self.server.max_echoes + 1):
                    opcode, payload = portal["read_ws"](self.rfile, masked=True)
                    if opcode == 8 and record.masked_echo:
                        record.masked_close = True
                        self.wfile.write(portal["ws_frame"](payload, opcode=8, masked=False))
                        self.wfile.flush()
                        break
                    if opcode != 1 or echo_count == self.server.max_echoes:
                        break
                    record.masked_echo = True
                    self.wfile.write(portal["ws_frame"](prefix + payload, opcode=1, masked=False))
                    self.wfile.flush()
            except (EOFError, ValueError, OSError, portal["TestFailure"]):
                pass
            return

        self.send_response_only(404)
        self.send_header("Content-Length", "0")
        self.send_header("Connection", "close")
        self.end_headers()

    do_GET = do_HEAD = do_POST = do_PUT = do_DELETE = do_OPTIONS = handle_all


@contextmanager
def _run_http_server(handler_cls, **attrs):
    with ThreadingHTTPServer(("127.0.0.1", 0), handler_cls) as server:
        server.requests = []
        server.arrivals = 0
        server.lock = threading.Lock()
        for key, value in attrs.items():
            setattr(server, key, value)
        thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.03}, daemon=True)
        thread.start()
        try:
            yield server
        finally:
            server.shutdown()
            thread.join(2)
            check(not thread.is_alive(), "recording backend server thread did not terminate")


def start_admin_backend(expected_bearer=SYNTHETIC_BEARER):
    return _run_http_server(SyntheticAdminHandler, role="admin", expected_bearer=expected_bearer, abort_next=False)


def start_ws_backend(role, *, max_echoes=1, frame_timeout=3):
    check(role in ("viewer", "host"), "unexpected WebSocket backend role")
    return _run_http_server(
        SyntheticWebSocketHandler, role=role, max_echoes=max_echoes, frame_timeout=frame_timeout,
    )


@contextmanager
def recording_backends(expected_bearer=SYNTHETIC_BEARER):
    with ExitStack() as stack:
        yield {
            "admin": stack.enter_context(start_admin_backend(expected_bearer)),
            "viewer": stack.enter_context(start_ws_backend("viewer")),
            "host": stack.enter_context(start_ws_backend("host")),
        }


def snapshot_counts(backends):
    counts = {}
    for name, server in backends.items():
        with server.lock:
            counts[name] = server.arrivals
    return counts


def last_record(server):
    with server.lock:
        check(bool(server.requests), f"expected recorded request on {server.role} backend")
        return server.requests[-1]


def apache_error_ids(diagnostics):
    codes = sorted(set(APACHE_ERROR_ID.findall(diagnostics)))
    return f" ({', '.join(codes)})" if codes else ""


def apache_startup_ids(apache_dir, error):
    diagnostics = [str(error)]
    for log in (apache_dir / "launch.log", apache_dir / "logs" / "error.log"):
        try:
            with log.open("r", encoding="ascii", errors="ignore") as handle:
                diagnostics.append(handle.read(65536))
        except FileNotFoundError:
            continue
    return apache_error_ids("\n".join(diagnostics))


def apache_syntax(apache_binary, httpd_conf, apache_dir):
    check_owner_dir(apache_dir)
    result = subprocess.run(
        [str(apache_binary), "-f", str(httpd_conf), "-t"],
        cwd=apache_dir, timeout=8, stdin=subprocess.DEVNULL,
        capture_output=True, text=True, env=clean_env(apache_dir),
    )
    if result.returncode != 0:
        raise StaffV2IntegrationFailure(f"apache2 -t exited {result.returncode}{apache_error_ids(result.stderr)}")


def build_viewer_apache_conf(apache_dir, apache_modules, rendered_include, apache_port):
    """Build a local TLS viewer HTTPS VirtualHost configuration including apache-v2.conf."""
    refs = load_references()
    check_owner_dir(apache_dir)
    h1_ctx, h2_ctx = refs.portal["tls_pair"](apache_dir)

    required = (
        "mpm_event", "authz_core", "dir", "headers", "proxy",
        "proxy_http", "proxy_wstunnel", "rewrite", "ssl", "http2",
    )
    load_lines = []
    for name in required:
        mod_file = apache_modules / f"mod_{name}.so"
        check(mod_file.is_file(), f"missing required Apache module {name}")
        load_lines.append(f'LoadModule {name}_module "{mod_file}"')

    run_dir, logs_dir, docroot = apache_dir / "run", apache_dir / "logs", apache_dir / "staff"
    for folder in (run_dir, logs_dir, docroot):
        folder.mkdir(mode=0o700)

    for sentinel in LOCAL_SENTINELS:
        target_path = docroot / (sentinel.lstrip("/") or "index.html")
        target_path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        write_owner_file(target_path, f"staff portal {sentinel}".encode("ascii"))

    conf_text = "\n".join(load_lines) + f"""
ServerRoot "{apache_dir}"
DefaultRuntimeDir "{run_dir}"
PidFile "{run_dir / 'httpd.pid'}"
Listen 127.0.0.1:{apache_port}
ServerName localhost
User "#{os.geteuid()}"
Group "#{os.getegid()}"
ErrorLog "{logs_dir / 'error.log'}"
LogLevel warn
Timeout 4
ServerLimit 1
StartServers 1
ThreadsPerChild 16
MaxRequestWorkers 16

<VirtualHost 127.0.0.1:{apache_port}>
    ServerName {VIEWER_NAME}
    DocumentRoot "{docroot}"
    <Directory "{docroot}">
        Require all granted
        AllowOverride None
        DirectoryIndex index.html
    </Directory>
    SSLEngine On
    SSLCertificateFile "{apache_dir / 'leaf.pem'}"
    SSLCertificateKeyFile "{apache_dir / 'leaf.key'}"
    Protocols h2 http/1.1
    Include "{rendered_include}"
    <Location "/frontera.php">
        Header set X-Portal-Sentinel received "expr=req_novary('X-Portal-CSRF') == '{SYNTHETIC_CSRF}'"
    </Location>
</VirtualHost>
"""
    httpd_conf = write_owner_file(apache_dir / "httpd.conf", conf_text.encode("utf-8"))
    return httpd_conf, h1_ctx, h2_ctx


def check_no_listeners(ports):
    targets = {f"0100007F:{port:04X}" for port in ports}
    deadline = time.monotonic() + 1.5
    while True:
        active = set()
        for line in Path("/proc/self/net/tcp").read_text(encoding="ascii").splitlines()[1:]:
            fields = line.split()
            if len(fields) > 3 and fields[3] == "0A" and fields[1] in targets:
                active.add(fields[1])
        if not active:
            return
        if time.monotonic() >= deadline:
            raise StaffV2IntegrationFailure("listener remnants remained bound after subprocess teardown")
        time.sleep(0.02)


@contextmanager
def staff_v2_lab(root, issuer_binary, haproxy_binary, apache_binary, apache_modules, *,
                 pki=None, previous_client_pins=None):
    """Stand up backends, freshly issued PKI, CLI-rendered HAProxy mTLS pair, and Apache HTTPS."""
    refs = load_references()
    links_mod, portal_mod = refs.links, refs.portal
    check_owner_dir(root)

    for raw_template in ("gateway-v2.cfg.in", "milepost-v2.cfg.in"):
        check(
            links_mod["syntax"](haproxy_binary, HERE / raw_template).returncode != 0,
            f"HAProxy accepted unrendered template {raw_template}",
        )

    all_ports = []
    try:
        with ExitStack() as stack:
            backends = stack.enter_context(recording_backends())
            backend_ports = {name: srv.server_port for name, srv in backends.items()}
            check(len(set(backend_ports.values())) == 3, "backend ports must be distinct")

            reservation_names = (
                "admin_gateway", "staff_gateway", "host_ingress",
                "admin_local", "staff_local", "apache", "host_target",
            )
            reservations = {name: links_mod["reserve_port"](stack) for name in reservation_names}
            ports = {name: sock.getsockname()[1] for name, sock in reservations.items()}
            all_ports = [*backend_ports.values(), *ports.values()]
            check(
                len(set(all_ports)) == len(all_ports) and all(1024 <= port <= 65535 for port in all_ports),
                "expected distinct dynamically reserved unprivileged ports",
            )

            active_pki = provision_pki(root, issuer_binary) if pki is None else pki
            render_dir = root / "rendered"
            render_dir.mkdir(mode=0o700)

            links_plan = build_links_plan(
                active_pki.tls_dirs["gateway"], active_pki.tls_dirs["milepost"],
                ports, active_pki.client_pins, previous_client_pins=previous_client_pins,
            )
            gateway_config = build_gateway_config(
                backend_ports, ports["apache"], ports["host_target"], render_dir / "never-opened-v2.secret",
            )
            rendered = render_configs_cli(render_dir, links_plan, gateway_config)

            stack.enter_context(links_mod["start_haproxy"](
                haproxy_binary, rendered.gateway,
                [reservations["admin_gateway"], reservations["staff_gateway"], reservations["host_ingress"]],
            ))
            stack.enter_context(links_mod["start_haproxy"](
                haproxy_binary, rendered.milepost,
                [reservations["admin_local"], reservations["staff_local"]],
            ))

            apache_dir = root / "apache"
            apache_dir.mkdir(mode=0o700)
            try:
                httpd_conf, viewer_h1, viewer_h2 = build_viewer_apache_conf(
                    apache_dir, apache_modules, rendered.apache, ports["apache"],
                )
                apache_syntax(apache_binary, httpd_conf, apache_dir)
                reservations["apache"].close()
                stack.enter_context(portal_mod["apache_run"](
                    apache_binary, httpd_conf, apache_dir, viewer_h1, ports["apache"],
                ))
            except StaffV2IntegrationFailure as error:
                raise StaffV2IntegrationFailure(f"Apache startup: {error}") from None
            except (portal_mod["TestFailure"], OSError, subprocess.TimeoutExpired) as error:
                identifiers = apache_startup_ids(apache_dir, error)
                raise StaffV2IntegrationFailure(f"Apache startup failed ({type(error).__name__}){identifiers}") from None

            yield SimpleNamespace(
                root=root, pki=active_pki, ports=ports, backend_ports=backend_ports, backends=backends,
                links_plan=links_plan, gateway_config=gateway_config, rendered=rendered,
                apache_dir=apache_dir, httpd_conf=httpd_conf, viewer_h1=viewer_h1, viewer_h2=viewer_h2,
                viewer_authority=f"{VIEWER_NAME}:{ports['apache']}",
                viewer_origin=gateway_config["viewer_origin"],
                host_authority=f"{HOST_TARGET_NAME}:{ports['host_target']}",
                host_origin=HOST_ORIGIN,
            )
    finally:
        if all_ports and sys.exception() is None:
            check_no_listeners(all_ports)


def private_tls_context(ca_pem, client_pem=None, client_key=None, *,
                        check_hostname=True, version=ssl.TLSVersion.TLSv1_3):
    ctx = ssl.create_default_context(cafile=str(ca_pem))
    ctx.check_hostname = check_hostname
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.minimum_version = ctx.maximum_version = version
    ctx.set_alpn_protocols(["http/1.1"])
    if client_pem is not None:
        ctx.load_cert_chain(
            certfile=str(client_pem),
            keyfile=str(client_key) if client_key is not None else None,
        )
    return ctx


def raw_http_request(port, method, target, headers=(), body=b"", *,
                     version="1.1", tls_ctx=None, sni=None, inspect_tls=None):
    with ExitStack() as stack:
        sock = stack.enter_context(socket.create_connection(("127.0.0.1", port), timeout=3))
        if tls_ctx is not None:
            sock = stack.enter_context(tls_ctx.wrap_socket(sock, server_hostname=sni))
            if inspect_tls is not None:
                inspect_tls(sock)
        lines = [f"{method} {target} HTTP/{version}", *(f"{name}: {val}" for name, val in headers), "", ""]
        sock.sendall("\r\n".join(lines).encode("ascii") + body)
        with http.client.HTTPResponse(sock, method="HEAD" if method == "HEAD" else "GET") as response:
            response.begin()
            try:
                data = response.read(16_384)
            except ConnectionResetError:
                if response.status < 400:
                    raise
                data = b""
            return response.status, list(response.getheaders()), data


def fresh_ws_key():
    return b64encode(secrets.token_bytes(16)).decode("ascii")


def canonical_ws_headers(authority, origin, *, key=None, connection="Upgrade", include_simulated=True):
    ws_key = fresh_ws_key() if key is None else key
    headers = [
        ("Host", authority),
        ("Origin", origin),
        ("Connection", connection),
        ("Upgrade", "websocket"),
        ("Sec-WebSocket-Version", "13"),
        ("Sec-WebSocket-Key", ws_key),
    ]
    if include_simulated:
        headers.extend(SIMULATED_EDGE_HEADERS)
    return headers, ws_key


def assert_exact_ws_headers(record, expected_route, expected_host, expected_origin, expected_key):
    check(
        record.method == "GET" and record.path == expected_route and record.version == "HTTP/1.1",
        "unexpected upstream WebSocket request line",
    )
    check(record.body == b"", "unexpected upstream WebSocket request body")
    lowered = [(name.lower(), value) for name, value in record.raw_headers]
    names = [name for name, _ in lowered]
    check(
        len(record.raw_headers) == 6 and len(set(names)) == 6 and set(names) == REQUIRED_WS_HEADERS,
        f"expected exact 6 upstream WSS headers only, saw {sorted(names)}",
    )
    by_name = dict(lowered)
    check(by_name["host"] == expected_host, "upstream WSS Host mismatch")
    check(by_name["origin"] == expected_origin, "upstream WSS Origin mismatch")
    check(by_name["connection"].lower() == "upgrade", "upstream WSS Connection must be normalized Upgrade")
    check(by_name["upgrade"].lower() == "websocket", "upstream WSS Upgrade mismatch")
    check(by_name["sec-websocket-key"] == expected_key, "upstream WSS Sec-WebSocket-Key mismatch")
    check(by_name["sec-websocket-version"] == "13", "upstream WSS Sec-WebSocket-Version mismatch")


def assert_ws_response_headers(headers, key):
    portal = load_references().portal
    accept = b64encode(hashlib.sha1(key.encode("ascii") + portal["WS_GUID"]).digest()).decode("ascii")
    by_name = {}
    for name, value in headers:
        by_name.setdefault(name.lower(), []).append(value)
    check(
        [value.lower() for value in by_name.get("upgrade", [])] == ["websocket"]
        and [value.lower() for value in by_name.get("connection", [])] == ["upgrade"]
        and by_name.get("sec-websocket-accept") == [accept]
        and "sec-websocket-extensions" not in by_name,
        "invalid WebSocket 101 response headers or unexpected extension negotiation",
    )


def ws_upgrade_exchange(port, route, authority, origin, backend, *, connection="Upgrade",
                        tls_ctx=None, sni=None, inspect_tls=None,
                        extra_headers=SIMULATED_EDGE_HEADERS, payload=b"synthetic-v2-frame"):
    portal = load_references().portal
    ws_key = fresh_ws_key()
    headers = [
        ("Host", authority), ("Origin", origin), ("Connection", connection),
        ("Upgrade", "websocket"), ("Sec-WebSocket-Version", "13"), ("Sec-WebSocket-Key", ws_key),
        *extra_headers,
    ]

    with ExitStack() as stack:
        sock = stack.enter_context(socket.create_connection(("127.0.0.1", port), timeout=3))
        if tls_ctx is not None:
            sock = stack.enter_context(tls_ctx.wrap_socket(sock, server_hostname=sni))
            if inspect_tls is not None:
                inspect_tls(sock)
        lines = [f"GET {route} HTTP/1.1", *(f"{name}: {val}" for name, val in headers), "", ""]
        sock.sendall("\r\n".join(lines).encode("ascii"))
        with http.client.HTTPResponse(sock, method="GET") as response:
            response.begin()
            check(response.status == 101, f"expected 101 Switching Protocols on {route}, got {response.status}")
            assert_ws_response_headers(response.getheaders(), ws_key)
            sock.sendall(portal["ws_frame"](payload, opcode=1, masked=True))
            opcode, echoed = portal["read_ws"](response.fp, masked=False)
            check(
                opcode == 1 and echoed == f"{backend.role}:{route}:".encode("ascii") + payload,
                "WebSocket masked echo payload mismatch",
            )
            close_code = struct.pack("!H", 1000)
            sock.sendall(portal["ws_frame"](close_code, opcode=8, masked=True))
            close_op, close_reply = portal["read_ws"](response.fp, masked=False)
            check(close_op == 8 and close_reply == close_code, "WebSocket clean Close handshake failed")

    record = last_record(backend)
    assert_exact_ws_headers(record, route, authority, origin, ws_key)
    check(record.masked_echo and record.masked_close, "backend did not observe masked client text and Close frames")


def verify_admin_routing(lab):
    with phase("admin JSON POST /v2/milepost delivery, Host rewrite, bearer, and no-replay"):
        admin_port = lab.ports["admin_local"]
        admin_backend_port = lab.backend_ports["admin"]
        before = snapshot_counts(lab.backends)
        payload = b'{"milepost":"synthetic-v2","ok":true}'
        headers = [
            ("Host", f"127.0.0.1:{admin_port}"),
            ("Authorization", SYNTHETIC_BEARER),
            ("Content-Type", "application/json"),
            ("Content-Length", str(len(payload))),
            ("Connection", "close"),
        ]
        status, _, resp_body = raw_http_request(admin_port, "POST", ADMIN_ROUTE, headers, payload)
        check(
            status == 200 and json.loads(resp_body) == {"status": "milepost-recorded"},
            "admin POST /v2/milepost failed",
        )
        after = snapshot_counts(lab.backends)
        check(after == {**before, "admin": before["admin"] + 1}, "admin POST did not deliver once to the synthetic admin backend")

        rec = last_record(lab.backends["admin"])
        hosts = [v for k, v in rec.raw_headers if k.lower() == "host"]
        auths = [v for k, v in rec.raw_headers if k.lower() == "authorization"]
        ctypes = [v for k, v in rec.raw_headers if k.lower() == "content-type"]
        leaked = [
            k.lower() for k, _ in rec.raw_headers
            if k.lower() in ("origin", "cookie", "forwarded", "x-forwarded-for", "via")
        ]
        check(
            rec.method == "POST"
            and rec.path == ADMIN_ROUTE
            and hosts == [f"127.0.0.1:{admin_backend_port}"]
            and auths == [SYNTHETIC_BEARER]
            and ctypes == ["application/json"]
            and rec.body == payload
            and not leaked,
            "admin backend saw wrong Host rewrite, bearer, Content-Type, or body",
        )

        unauth_headers = [item for item in headers if item[0] != "Authorization"]
        status, _, _ = raw_http_request(admin_port, "POST", ADMIN_ROUTE, unauth_headers, payload)
        check(
            status == 401 and snapshot_counts(lab.backends) == {**after, "admin": after["admin"] + 1},
            "admin backend missing-bearer check failed",
        )

        pre_abort = snapshot_counts(lab.backends)
        with lab.backends["admin"].lock:
            lab.backends["admin"].abort_next = True
        status, _, _ = raw_http_request(admin_port, "POST", ADMIN_ROUTE, headers, payload)
        check(
            status == 502 and snapshot_counts(lab.backends) == {**pre_abort, "admin": pre_abort["admin"] + 1},
            "admin response drop replayed POST or returned unexpected status",
        )


def verify_viewer_and_host_wss(lab):
    with phase("viewer HTTPS Apache WSS routing and exact 6-header reconstruction"):
        for route in V2_ROUTES:
            for conn_offer in CONNECTION_OFFERS:
                before = snapshot_counts(lab.backends)
                msg = f"synthetic-viewer-{route.rsplit('/', 1)[-1]}-{len(conn_offer)}".encode("ascii")
                ws_upgrade_exchange(
                    lab.ports["apache"], route, lab.viewer_authority, lab.viewer_origin,
                    lab.backends["viewer"], connection=conn_offer,
                    tls_ctx=lab.viewer_h1, sni=VIEWER_NAME, payload=msg,
                )
                check(
                    snapshot_counts(lab.backends) == {**before, "viewer": before["viewer"] + 1},
                    f"viewer HTTPS {route} ({conn_offer}) did not route once exclusively to the synthetic viewer backend",
                )

    with phase("host simulated connector loopback HTTP WSS routing and exact 6-header reconstruction"):
        for route in V2_ROUTES:
            for conn_offer in CONNECTION_OFFERS:
                before = snapshot_counts(lab.backends)
                msg = f"synthetic-host-{route.rsplit('/', 1)[-1]}-{len(conn_offer)}".encode("ascii")
                ws_upgrade_exchange(
                    lab.ports["host_ingress"], route, lab.host_authority, lab.host_origin,
                    lab.backends["host"], connection=conn_offer, payload=msg,
                )
                check(
                    snapshot_counts(lab.backends) == {**before, "host": before["host"] + 1},
                    f"host loopback {route} ({conn_offer}) did not route once exclusively to the synthetic host backend",
                )


def verify_ordinary_vhost_local(lab):
    portal = load_references().portal
    with phase("ordinary viewer HTTPS vhost content and headers stay strictly local"):
        before = snapshot_counts(lab.backends)
        local_headers = [
            ("Host", lab.viewer_authority),
            *(item for item in SIMULATED_EDGE_HEADERS if item[0] != "Sec-WebSocket-Extensions"),
            ("Connection", "close"),
        ]
        for sentinel in LOCAL_SENTINELS:
            status, resp_headers, body = raw_http_request(
                lab.ports["apache"], "GET", sentinel, local_headers,
                tls_ctx=lab.viewer_h1, sni=VIEWER_NAME,
            )
            check(
                status == 200 and body == f"staff portal {sentinel}".encode("ascii"),
                f"ordinary local vhost GET failed on {sentinel}",
            )
            if sentinel == "/frontera.php":
                header_map = {k.lower(): v for k, v in resp_headers}
                check(header_map.get("x-portal-sentinel") == "received", "local vhost lost local portal headers")

        for h2_target in ("/", "/frontera/managed.js"):
            h2_body = portal["h2_get"](lab.viewer_h2, lab.ports["apache"], VIEWER_NAME, h2_target)
            check(h2_body == f"staff portal {h2_target}".encode("ascii"), f"HTTP/2 local GET failed on {h2_target}")

        legacy_ws_headers, _ = canonical_ws_headers(lab.viewer_authority, lab.viewer_origin)
        status, _, _ = raw_http_request(
            lab.ports["apache"], "GET", "/frontera/ws", legacy_ws_headers,
            tls_ctx=lab.viewer_h1, sni=VIEWER_NAME,
        )
        check(status != 101, "legacy /frontera/ws unexpectedly upgraded on v2 viewer vhost")
        check(snapshot_counts(lab.backends) == before, "ordinary local vhost traffic reached a synthetic recording backend")


def verify_rejected_routes_handshakes_and_roles(lab):
    portal = load_references().portal

    def expect_rejected(port, method, target, headers, body=b"", *, version="1.1", tls_ctx=None, sni=None, label):
        before = snapshot_counts(lab.backends)
        status, _, _ = raw_http_request(
            port, method, target, headers, body, version=version, tls_ctx=tls_ctx, sni=sni,
        )
        check(snapshot_counts(lab.backends) == before, f"backend arrival during {label}, HTTP {status}")
        check(400 <= status < 500, f"expected 4xx rejection for {label}, got {status}")

    with phase("rejected WSS routes, queries, origins, hosts, duplicate keys/Origin, subprotocol, and bodies"):
        ingresses = (
            ("viewer-https", lab.ports["apache"], lab.viewer_authority, lab.viewer_origin, lab.viewer_h1, VIEWER_NAME),
            ("staff-local", lab.ports["staff_local"], lab.viewer_authority, lab.viewer_origin, None, None),
            ("host-http", lab.ports["host_ingress"], lab.host_authority, lab.host_origin, None, None),
        )
        for ingress_name, port, authority, origin, tls_ctx, sni in ingresses:
            base_headers, valid_key = canonical_ws_headers(
                authority, origin, include_simulated=(ingress_name != "staff-local"),
            )
            second_key = fresh_ws_key()
            while second_key == valid_key:
                second_key = fresh_ws_key()

            for bad_target in (
                "/frontera/v2/control?",
                "/frontera/v2/control?token=synthetic",
                "/frontera/v2/media?track=1",
                "/frontera/v2/control/extra",
                "/frontera/v2/media/",
                "/frontera/v2/%63ontrol",
                "/frontera/v2/%6dedia",
                "/frontera//v2/control",
                "/frontera/./v2/control",
                "/frontera/v2/ignored/../control",
                "/frontera/v2/Control",
                "/frontera/v2/unknown",
                f"http://127.0.0.1:{port}/frontera/v2/control",
                f"https://{authority}/frontera/v2/control",
            ):
                expect_rejected(
                    port, "GET", bad_target, base_headers, tls_ctx=tls_ctx, sni=sni,
                    label=f"{ingress_name} target {bad_target}",
                )

            if ingress_name != "viewer-https":
                for non_v2 in ("/frontera/ws", "/frontera/managed.js", "/ready", "/v1/milepost", ADMIN_ROUTE):
                    expect_rejected(port, "GET", non_v2, base_headers, label=f"{ingress_name} route {non_v2}")

            for bad_method in ("POST", "HEAD", "OPTIONS", "PUT"):
                expect_rejected(
                    port, bad_method, V2_ROUTES[0], base_headers, tls_ctx=tls_ctx, sni=sni,
                    label=f"{ingress_name} method {bad_method}",
                )
            expect_rejected(
                port, "GET", V2_ROUTES[0], base_headers, version="1.0", tls_ctx=tls_ctx, sni=sni,
                label=f"{ingress_name} HTTP/1.0",
            )

            for bad_host in (
                VIEWER_NAME, HOST_TARGET_NAME, "frontera-host.invalid",
                f"{OTHER_PORTAL_NAME}:{lab.ports['apache']}", f"127.0.0.1:{port}",
                lab.host_authority if authority == lab.viewer_authority else lab.viewer_authority,
            ):
                mutated = [("Host", bad_host) if k == "Host" else (k, v) for k, v in base_headers]
                expect_rejected(
                    port, "GET", V2_ROUTES[0], mutated, tls_ctx=tls_ctx, sni=sni,
                    label=f"{ingress_name} wrong Host",
                )

            for bad_origin in (
                "", f"http://{authority}", f"https://{VIEWER_NAME}",
                f"https://{HOST_TARGET_NAME}:{lab.ports['host_target']}",
                f"https://{OTHER_PORTAL_NAME}:{lab.ports['apache']}", f"{origin}/",
                lab.host_origin if origin == lab.viewer_origin else lab.viewer_origin,
            ):
                mutated = [("Origin", bad_origin) if k == "Origin" else (k, v) for k, v in base_headers]
                expect_rejected(
                    port, "GET", V2_ROUTES[0], mutated, tls_ctx=tls_ctx, sni=sni,
                    label=f"{ingress_name} wrong Origin",
                )

            non_canonical_key = "A" * 21 + "B=="
            short_key = b64encode(b"shortkey").decode("ascii")
            for case_name, hdrs, body in (
                ("missing-origin", [item for item in base_headers if item[0] != "Origin"], b""),
                ("duplicate-same-origin", [*base_headers, ("Origin", origin)], b""),
                ("duplicate-mixed-origin", [*base_headers, ("Origin", "https://other.portal.test")], b""),
                ("duplicate-diff-ws-key", [*base_headers, ("Sec-WebSocket-Key", second_key)], b""),
                ("duplicate-same-ws-key", [*base_headers, ("Sec-WebSocket-Key", valid_key)], b""),
                ("duplicate-upgrade", [*base_headers, ("Upgrade", "websocket")], b""),
                ("duplicate-connection", [*base_headers, ("Connection", "Upgrade")], b""),
                ("duplicate-ws-version", [*base_headers, ("Sec-WebSocket-Version", "13")], b""),
                ("missing-upgrade", [item for item in base_headers if item[0] != "Upgrade"], b""),
                ("wrong-upgrade", [("Upgrade", "h2c") if k == "Upgrade" else (k, v) for k, v in base_headers], b""),
                ("plain-close-conn", [("Connection", "close") if k == "Connection" else (k, v) for k, v in base_headers], b""),
                ("keepalive-only-conn", [("Connection", "keep-alive") if k == "Connection" else (k, v) for k, v in base_headers], b""),
                ("unknown-connection-token", [("Connection", "Upgrade, synthetic-option") if k == "Connection" else (k, v) for k, v in base_headers], b""),
                ("repeated-upgrade-token", [("Connection", "Upgrade, Upgrade") if k == "Connection" else (k, v) for k, v in base_headers], b""),
                ("missing-ws-version", [item for item in base_headers if item[0] != "Sec-WebSocket-Version"], b""),
                ("wrong-ws-version", [("Sec-WebSocket-Version", "12") if k == "Sec-WebSocket-Version" else (k, v) for k, v in base_headers], b""),
                ("missing-ws-key", [item for item in base_headers if item[0] != "Sec-WebSocket-Key"], b""),
                ("short-ws-key", [("Sec-WebSocket-Key", short_key) if k == "Sec-WebSocket-Key" else (k, v) for k, v in base_headers], b""),
                ("bad-pad-ws-key", [("Sec-WebSocket-Key", non_canonical_key) if k == "Sec-WebSocket-Key" else (k, v) for k, v in base_headers], b""),
                ("client-ws-accept", [*base_headers, ("Sec-WebSocket-Accept", "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=")], b""),
                ("subprotocol", [*base_headers, ("Sec-WebSocket-Protocol", "frontera-v2")], b""),
                ("zero-content-length", [*base_headers, ("Content-Length", "0")], b""),
                ("body-content-length", [*base_headers, ("Content-Length", "2")], b"{}"),
                ("chunked-body", [*base_headers, ("Transfer-Encoding", "chunked")], b"0\r\n\r\n"),
                ("trailer-header", [*base_headers, ("Trailer", "X-Synthetic")], b""),
                ("te-header", [*base_headers, ("TE", "trailers")], b""),
                ("expect-header", [*base_headers, ("Expect", "100-continue")], b""),
            ):
                expect_rejected(
                    port, "GET", V2_ROUTES[0], hdrs, body, tls_ctx=tls_ctx, sni=sni,
                    label=f"{ingress_name} {case_name}",
                )

            for alias in ("Sec_WebSocket-Key", "Sec-WebSocket_Version", "sEc_wEbSoCkEt-AcCePt",
                          "Sec-WebSocket_Protocol", "Sec_WebSocket-Extensions", "HTTP2_Settings"):
                expect_rejected(
                    port, "GET", V2_ROUTES[0], [*base_headers, (alias, "synthetic-alias")],
                    tls_ctx=tls_ctx, sni=sni, label=f"{ingress_name} alias {alias}",
                )

        before_h2 = snapshot_counts(lab.backends)
        portal["h2_get"](lab.viewer_h2, lab.ports["apache"], VIEWER_NAME, V2_ROUTES[0])
        check(snapshot_counts(lab.backends) == before_h2, "HTTP/2 GET on WSS route reached a synthetic recording backend")

    with phase("rejected admin routes, framing, forbidden headers, and cross-role route attempts"):
        admin_port = lab.ports["admin_local"]
        admin_base = [
            ("Host", f"127.0.0.1:{admin_port}"),
            ("Authorization", SYNTHETIC_BEARER),
            ("Content-Type", "application/json"),
            ("Connection", "close"),
        ]
        admin_body = b"{}"
        admin_with_len = [*admin_base, ("Content-Length", str(len(admin_body)))]

        for method, target in (
            ("GET", ADMIN_ROUTE), ("HEAD", ADMIN_ROUTE), ("PUT", ADMIN_ROUTE), ("OPTIONS", ADMIN_ROUTE),
            ("POST", "/v1/milepost"), ("POST", "/v2/milepost?"), ("POST", "/v2/milepost?x=1"),
            ("POST", "/v2/%6dilepost"), ("POST", "/v2/milepost/extra"),
            ("POST", f"http://127.0.0.1:{admin_port}{ADMIN_ROUTE}"), ("POST", "/ready"),
            ("GET", V2_ROUTES[0]), ("GET", V2_ROUTES[1]),
        ):
            hdrs = admin_with_len if method == "POST" else admin_base
            expect_rejected(
                admin_port, method, target, hdrs, admin_body if method == "POST" else b"",
                label=f"admin {method} {target}",
            )

        expect_rejected(admin_port, "POST", ADMIN_ROUTE, admin_with_len, admin_body, version="1.0", label="admin HTTP/1.0")
        for bad_hdr in (
            ("Origin", lab.viewer_origin), ("Cookie", "sid=synthetic"),
            ("CF-Connecting-IP", SYNTHETIC_EDGE_IP), ("X-Forwarded-For", SYNTHETIC_EDGE_IP),
            ("X_Forwarded_For", SYNTHETIC_EDGE_IP), ("Tailscale-User-Login", "operator@portal.test"),
            ("Trailer", "X-Test"), ("TE", "trailers"), ("Expect", "100-continue"),
        ):
            hdrs = [item for item in admin_with_len if item[0] != bad_hdr[0]] + [bad_hdr]
            expect_rejected(admin_port, "POST", ADMIN_ROUTE, hdrs, admin_body, label=f"admin forbidden {bad_hdr[0]}")

        expect_rejected(
            admin_port, "POST", ADMIN_ROUTE, [*admin_base, ("Transfer-Encoding", "chunked")],
            b"2\r\n{}\r\n0\r\n\r\n", label="admin chunked Transfer-Encoding",
        )
        for wrong_port, port_name in (
            (lab.ports["staff_local"], "staff-local"),
            (lab.ports["host_ingress"], "host-ingress"),
        ):
            expect_rejected(
                wrong_port, "POST", ADMIN_ROUTE,
                [
                    ("Host", f"127.0.0.1:{wrong_port}"), ("Authorization", SYNTHETIC_BEARER),
                    ("Content-Type", "application/json"), ("Content-Length", "2"), ("Connection", "close"),
                ],
                b"{}", label=f"admin POST crossed to {port_name}",
            )

        for crossed_auth, crossed_origin, origin_label in (
            (lab.viewer_authority, lab.viewer_origin, "viewer-wss-on-admin"),
            (lab.host_authority, lab.host_origin, "host-wss-on-admin"),
        ):
            ws_hdrs, _ = canonical_ws_headers(crossed_auth, crossed_origin, include_simulated=False)
            expect_rejected(admin_port, "GET", V2_ROUTES[0], ws_hdrs, label=origin_label)


def verify_admin_upgrade_handling(lab):
    mp_tls = lab.pki.tls_dirs["milepost"]
    ctx = private_tls_context(mp_tls / "gateway-ca.pem", mp_tls / "admin-client.pem")
    body = b'{"admin_upgrade_gate":true}'
    failures = []

    def ordinary_post(status, reply_headers, reply, arrivals):
        if status != 200 or arrivals != {"admin": 1, "viewer": 0, "host": 0}:
            return False
        request = last_record(lab.backends["admin"])
        request_fields = {}
        for name, value in request.raw_headers:
            request_fields.setdefault(name.lower(), []).append(value)
        connection = [value.lower() for value in request_fields.pop("connection", [])]
        expected = {
            "host": [f"127.0.0.1:{lab.backend_ports['admin']}"],
            "authorization": [SYNTHETIC_BEARER],
            "content-type": ["application/json"],
            "content-length": [str(len(body))],
        }
        reply_marked_upgrade = any(
            name.lower() == "upgrade" or name.lower().startswith("sec-websocket-")
            or (name.lower() == "connection" and "upgrade" in {item.strip().lower() for item in value.split(",")})
            for name, value in reply_headers
        )
        return (
            (request.method, request.path, request.version, request.body) == ("POST", ADMIN_ROUTE, "HTTP/1.1", body)
            and request_fields == expected and connection in ([], ["close"], ["keep-alive"])
            and reply == b'{"status":"milepost-recorded"}' and not reply_marked_upgrade
        )

    with phase("admin paired Upgrade rejection and orphan parsing"):
        for label, port, tls_ctx, sni in (
            ("Milepost admin relay", lab.ports["admin_local"], None, None),
            ("private gateway admin", lab.ports["admin_gateway"], ctx, ROLE_NAMES["admin"]),
        ):
            base = [
                ("Host", f"127.0.0.1:{port}"), ("Authorization", SYNTHETIC_BEARER),
                ("Content-Type", "application/json"), ("Content-Length", str(len(body))),
            ]
            pair = [("Connection", "Upgrade"), ("Upgrade", "websocket")]
            incomplete_pair = "paired Upgrade missing WebSocket key and version"
            for case, extra in (
                ("ordinary POST before Upgrade cases", [("Connection", "close")]),
                ("orphan Upgrade field", [("Connection", "close"), ("Upgrade", "websocket")]),
                ("orphan Connection upgrade token", [("Connection", "Upgrade")]),
                ("paired Upgrade with WebSocket key and version",
                 [*pair, ("Sec-WebSocket-Key", fresh_ws_key()), ("Sec-WebSocket-Version", "13")]),
                (incomplete_pair, pair),
                ("ordinary POST after Upgrade cases", [("Connection", "close")]),
            ):
                before = snapshot_counts(lab.backends)
                disconnected_before_status = False
                try:
                    status, reply_headers, reply = raw_http_request(
                        port, "POST", ADMIN_ROUTE, [*base, *extra], body, tls_ctx=tls_ctx, sni=sni,
                    )
                except (ConnectionError, http.client.RemoteDisconnected, ssl.SSLError, EOFError) as error:
                    status, result, reply_headers, reply = None, type(error).__name__, [], b""
                    disconnected_before_status = isinstance(error, http.client.RemoteDisconnected)
                else:
                    result = f"HTTP {status}"
                after = snapshot_counts(lab.backends)
                arrivals = {name: after[name] - before[name] for name in before}
                details = f"{label} {case}, {result}, arrivals {arrivals}"

                if case.startswith("ordinary POST"):
                    if not ordinary_post(status, reply_headers, reply, arrivals):
                        failures.append(f"{details}, healthy admin control failed")
                    continue
                if status is not None and 400 <= status < 500 and after == before:
                    print(f"OBSERVED {label} rejected {case} ({result}, zero backend arrivals)", flush=True)
                    continue
                if case == incomplete_pair and disconnected_before_status and after == before:
                    print(f"OBSERVED {label} closed incomplete paired Upgrade before HTTP status "
                          "(zero backend arrivals)", flush=True)
                    continue
                if case.startswith("orphan ") and ordinary_post(status, reply_headers, reply, arrivals):
                    print(f"OBSERVED {label} normalized {case} before one ordinary synthetic admin POST", flush=True)
                    continue
                failures.append(details)

    check(not failures, "unexpected admin Upgrade handling. " + ". ".join(failures))


def verify_connection_normalization(lab):
    mp_tls = lab.pki.tls_dirs["milepost"]
    staff_ctx = private_tls_context(mp_tls / "gateway-ca.pem", mp_tls / "staff-client.pem")
    cases = (
        ("Apache viewer", "apache", "viewer", lab.viewer_authority, lab.viewer_origin,
         lab.viewer_h1, VIEWER_NAME),
        ("HAProxy Milepost staff", "staff_local", "viewer", lab.viewer_authority, lab.viewer_origin,
         None, None),
        ("HAProxy gateway staff", "staff_gateway", "viewer", lab.viewer_authority, lab.viewer_origin,
         staff_ctx, ROLE_NAMES["staff"]),
        ("HAProxy host ingress", "host_ingress", "host", lab.host_authority, lab.host_origin, None, None),
    )
    with phase("Connection close token parsing and upstream header reconstruction"):
        for label, port_name, backend_name, authority, origin, ctx, sni in cases:
            for offer in ("Upgrade, close", "close, Upgrade"):
                headers, key = canonical_ws_headers(authority, origin, connection=offer, include_simulated=False)
                before = snapshot_counts(lab.backends)
                status, response_headers, _ = raw_http_request(
                    lab.ports[port_name], "GET", V2_ROUTES[0], headers, tls_ctx=ctx, sni=sni,
                )
                after = snapshot_counts(lab.backends)
                if port_name == "apache" or 400 <= status < 500:
                    check(after == before, f"backend arrival for rejected {label} {offer}, HTTP {status}")
                    check(400 <= status < 500, f"expected {label} to reject {offer}, HTTP {status}")
                    print(f"OBSERVED {label} rejected {offer} (HTTP {status})")
                    continue

                # HAProxy can strip a recognized hop-by-hop token while parsing H1.
                check(status == 101, f"unexpected {label} response to {offer}, HTTP {status}")
                check(after == {**before, backend_name: before[backend_name] + 1},
                      f"{label} normalized {offer} did not go exclusively to its expected backend")
                assert_ws_response_headers(response_headers, key)
                assert_exact_ws_headers(last_record(lab.backends[backend_name]), V2_ROUTES[0], authority, origin, key)
                print(f"OBSERVED {label} normalized {offer} to upstream Connection: Upgrade")


def verify_host_fields(lab):
    mp_tls = lab.pki.tls_dirs["milepost"]
    ca = mp_tls / "gateway-ca.pem"
    staff_ctx = private_tls_context(ca, mp_tls / "staff-client.pem")
    admin_ctx = private_tls_context(ca, mp_tls / "admin-client.pem")
    cases = (
        ("Apache viewer", "apache", "viewer", lab.viewer_authority, lab.viewer_origin,
         lab.viewer_h1, VIEWER_NAME),
        ("HAProxy Milepost staff", "staff_local", "viewer", lab.viewer_authority, lab.viewer_origin,
         None, None),
        ("HAProxy gateway staff", "staff_gateway", "viewer", lab.viewer_authority, lab.viewer_origin,
         staff_ctx, ROLE_NAMES["staff"]),
        ("HAProxy host ingress", "host_ingress", "host", lab.host_authority, lab.host_origin, None, None),
        ("HAProxy gateway admin", "admin_gateway", "admin", f"127.0.0.1:{lab.ports['admin_gateway']}",
         None, admin_ctx, ROLE_NAMES["admin"]),
    )
    alternate_authority = "other.synthetic.test"
    with phase("Host field rejection and identical duplicate observations"):
        for label, port_name, backend_name, authority, origin, ctx, sni in cases:
            if backend_name == "admin":
                method, route, body, key = "POST", ADMIN_ROUTE, b"{}", None
                headers = [
                    ("Authorization", SYNTHETIC_BEARER), ("Content-Type", "application/json"),
                    ("Content-Length", str(len(body))), ("Connection", "close"),
                ]
            else:
                method, route, body = "GET", V2_ROUTES[0], b""
                headers, key = canonical_ws_headers(authority, origin, include_simulated=False)
                headers = [entry for entry in headers if entry[0] != "Host"]

            for case, authorities in (
                ("missing", ()),
                ("conflicting canonical first", (authority, alternate_authority)),
                ("conflicting canonical last", (alternate_authority, authority)),
                ("combined", (f"{authority}, {alternate_authority}",)),
                ("combined identical", (f"{authority}, {authority}",)),
                ("identical fields", (authority, authority)),
            ):
                before = snapshot_counts(lab.backends)
                status, response_headers, _ = raw_http_request(
                    lab.ports[port_name], method, route, [*(("Host", host) for host in authorities), *headers],
                    body, tls_ctx=ctx, sni=sni,
                )
                after = snapshot_counts(lab.backends)
                if case != "identical fields" or port_name == "apache":
                    check(after == before, f"backend arrival for {label} {case} Host, HTTP {status}")
                    check(status == 400 if port_name == "apache" else 400 <= status < 500,
                          f"expected {label} rejection for {case} Host, got {status}")
                elif 400 <= status < 500:
                    check(after == before, f"backend arrival for rejected {label} identical Host, HTTP {status}")
                    print(f"OBSERVED {label} rejected identical Host fields (HTTP {status})")
                else:
                    accepted_status = 200 if backend_name == "admin" else 101
                    check(status == accepted_status, f"unexpected {label} response for identical Host, HTTP {status}")
                    check(after == {**before, backend_name: before[backend_name] + 1},
                          f"{label} identical Host did not go exclusively to its expected backend")
                    rec = last_record(lab.backends[backend_name])
                    if backend_name == "admin":
                        effective = f"127.0.0.1:{lab.backend_ports['admin']}"
                        check([v for k, v in rec.raw_headers if k.lower() == "host"] == [effective],
                              "unexpected Host after admin duplicate normalization and rewrite")
                    else:
                        effective = authority
                        assert_ws_response_headers(response_headers, key)
                        assert_exact_ws_headers(rec, route, effective, origin, key)
                    print(f"OBSERVED {label} normalized identical Host fields to one upstream Host ({effective})")


@contextmanager
def _tls_probe_server(sock, cert_pem, client_ca):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ctx.maximum_version = ssl.TLSVersion.TLSv1_3
    ctx.set_alpn_protocols(["http/1.1"])
    ctx.load_cert_chain(certfile=str(cert_pem))
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.load_verify_locations(cafile=str(client_ca))
    observed = SimpleNamespace(
        sni=[], version=None, alpn=None, peer_pin=None, request=None, application_bytes=0,
        error=None, done=threading.Event(),
    )
    ctx.sni_callback = lambda _ssl_sock, server_name, _ssl_ctx: observed.sni.append(server_name)
    sock.settimeout(5)

    def serve_once():
        try:
            conn, _ = sock.accept()
            with conn:
                conn.settimeout(3)
                with ctx.wrap_socket(conn, server_side=True) as tls_conn:
                    observed.version = tls_conn.version()
                    observed.alpn = tls_conn.selected_alpn_protocol()
                    observed.peer_pin = hashlib.sha256(tls_conn.getpeercert(binary_form=True)).hexdigest()
                    with tls_conn.makefile("rb") as wire:
                        first = wire.readline(4097)
                        observed.application_bytes = len(first)
                        check(first.endswith(b"\r\n") and len(first) <= 4096,
                              "TLS recording peer received an incomplete request line")
                        method, path, version = first.decode("ascii").strip().split(" ")
                        headers = http.client.parse_headers(wire)
                        raw_len = headers.get("Content-Length")
                        size = int(raw_len) if raw_len and raw_len.isdigit() else 0
                        check(0 <= size <= 4096, "TLS recording peer body exceeded test bound")
                        body = wire.read(size)
                        check(len(body) == size, "TLS recording peer received an incomplete body")
                        observed.request = SimpleNamespace(
                            method=method, path=path, version=version,
                            raw_headers=list(headers.items()), body=body,
                        )
                    tls_conn.sendall(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
        except (OSError, ValueError, http.client.HTTPException, StaffV2IntegrationFailure) as error:
            observed.error = type(error).__name__
        finally:
            observed.done.set()

    thread = threading.Thread(target=serve_once, daemon=True)
    thread.start()
    try:
        yield observed
    finally:
        try:
            sock.close()
        except OSError:
            pass
        thread.join(3)
        check(not thread.is_alive(), "TLS probe server thread did not terminate")


def valid_admin_tls_request(lab):
    return (
        "POST", ADMIN_ROUTE,
        [
            ("Host", f"127.0.0.1:{lab.ports['admin_gateway']}"), ("Authorization", SYNTHETIC_BEARER),
            ("Content-Type", "application/json"), ("Content-Length", "2"), ("Connection", "close"),
        ],
        b"{}",
    )


def verify_gateway_tls(lab):
    mp_tls = lab.pki.tls_dirs["milepost"]
    ca_pem = mp_tls / "gateway-ca.pem"

    def inspect_peer(expected_role):
        expected_pin, expected_name = lab.pki.server_pins[expected_role], lab.pki.names[expected_role]

        def _check(tls_sock):
            check(tls_sock.version() == "TLSv1.3", "expected private TLS 1.3 connection")
            check(tls_sock.selected_alpn_protocol() == "http/1.1", "expected private ALPN http/1.1")
            der = tls_sock.getpeercert(binary_form=True)
            check(
                der is not None and hashlib.sha256(der).hexdigest() == expected_pin,
                f"gateway did not present freshly issued {expected_role} server leaf",
            )
            check(
                tls_sock.getpeercert().get("subjectAltName") == (("DNS", expected_name),),
                f"unexpected {expected_role} server leaf SAN",
            )

        return _check

    with phase("direct TLS 1.3 mTLS verifies freshly issued server leaf and SNI per role"):
        admin_gw = lab.ports["admin_gateway"]
        admin_ctx = private_tls_context(ca_pem, mp_tls / "admin-client.pem")
        before = snapshot_counts(lab.backends)
        body = b'{"direct_mtls":true}'
        status, _, _ = raw_http_request(
            admin_gw, "POST", ADMIN_ROUTE,
            [
                ("Host", f"127.0.0.1:{admin_gw}"), ("Authorization", SYNTHETIC_BEARER),
                ("Content-Type", "application/json"), ("Content-Length", str(len(body))), ("Connection", "close"),
            ],
            body, tls_ctx=admin_ctx, sni=lab.pki.names["admin"], inspect_tls=inspect_peer("admin"),
        )
        check(
            status == 200 and snapshot_counts(lab.backends) == {**before, "admin": before["admin"] + 1},
            "direct authorized admin mTLS POST failed",
        )

        staff_gw = lab.ports["staff_gateway"]
        staff_ctx = private_tls_context(ca_pem, mp_tls / "staff-client.pem")
        before = snapshot_counts(lab.backends)
        ws_upgrade_exchange(
            staff_gw, V2_ROUTES[0], lab.viewer_authority, lab.viewer_origin, lab.backends["viewer"],
            tls_ctx=staff_ctx, sni=lab.pki.names["staff"], inspect_tls=inspect_peer("staff"),
            extra_headers=(), payload=b"direct-staff-mtls",
        )
        check(
            snapshot_counts(lab.backends) == {**before, "viewer": before["viewer"] + 1},
            "direct authorized staff mTLS WSS exchange failed",
        )

    with phase("gateway rejects wrong SNI, wrong-role client cert, absent/untrusted cert, and TLS 1.2"):
        admin_req = valid_admin_tls_request(lab)
        staff_ws_headers, _ = canonical_ws_headers(lab.viewer_authority, lab.viewer_origin, include_simulated=False)
        staff_req = ("GET", V2_ROUTES[0], staff_ws_headers, b"")

        before = snapshot_counts(lab.backends)
        for residual in (("X-Unlisted-Metadata", "synthetic"), ("Sec-WebSocket-Extensions", "permessage-deflate")):
            status, _, _ = raw_http_request(
                lab.ports["staff_gateway"], "GET", V2_ROUTES[0], [*staff_ws_headers, residual],
                tls_ctx=private_tls_context(ca_pem, mp_tls / "staff-client.pem"), sni=ROLE_NAMES["staff"],
            )
            check(snapshot_counts(lab.backends) == before, "private staff residual header reached synthetic backend")
            check(status == 403, f"private staff ingress accepted a residual header, HTTP {status}")

        for role, other_role, gw_port, req_tuple in (
            ("admin", "staff", lab.ports["admin_gateway"], admin_req),
            ("staff", "admin", lab.ports["staff_gateway"], staff_req),
        ):
            before = snapshot_counts(lab.backends)
            wrong_role_ctx = private_tls_context(ca_pem, mp_tls / f"{other_role}-client.pem")
            status, _, _ = raw_http_request(
                gw_port, *req_tuple, tls_ctx=wrong_role_ctx, sni=lab.pki.names[role], inspect_tls=inspect_peer(role),
            )
            check(
                status == 403 and snapshot_counts(lab.backends) == before,
                f"gateway accepted wrong-role {other_role} client cert on {role}",
            )

            no_host_check_ctx = private_tls_context(ca_pem, mp_tls / f"{role}-client.pem", check_hostname=False)
            for bad_sni in (lab.pki.names[other_role], "wrong.frontera.internal", None):
                status, _, _ = raw_http_request(gw_port, *req_tuple, tls_ctx=no_host_check_ctx, sni=bad_sni)
                check(
                    status == 403 and snapshot_counts(lab.backends) == before,
                    f"gateway accepted wrong or absent SNI on {role}",
                )

            for bad_ctx in (
                private_tls_context(ca_pem),
                private_tls_context(ca_pem, lab.apache_dir / "leaf.pem", lab.apache_dir / "leaf.key"),
                private_tls_context(ca_pem, mp_tls / f"{role}-client.pem", version=ssl.TLSVersion.TLSv1_2),
            ):
                try:
                    raw_http_request(gw_port, *req_tuple, tls_ctx=bad_ctx, sni=lab.pki.names[role])
                except (ssl.SSLError, ConnectionResetError, BrokenPipeError, EOFError, http.client.RemoteDisconnected):
                    pass
                else:
                    raise StaffV2IntegrationFailure(f"absent/untrusted client cert or TLS 1.2 reached HTTP on {role}")
                check(snapshot_counts(lab.backends) == before, f"failed TLS admission reached synthetic recording backend on {role}")

def verify_milepost_tls(lab, haproxy_binary, issuer_binary):
    links_mod = load_references().links
    mp_tls, gw_tls = lab.pki.tls_dirs["milepost"], lab.pki.tls_dirs["gateway"]
    admin_req = valid_admin_tls_request(lab)
    with phase("Milepost role-specific SNI, private client pins, and pre-gateway HTTP"):
        untrusted_root = lab.root / "untrusted-probe-pki"
        untrusted_root.mkdir(mode=0o700)
        untrusted = provision_pki(untrusted_root, issuer_binary)
        untrusted_gw = untrusted.tls_dirs["gateway"]
        for probe_kind, certs in (
            ("trusted", {role: gw_tls / f"{role}-server.pem" for role in STAFF_ROLES}),
            ("swapped-role-leaf", {"admin": gw_tls / "staff-server.pem", "staff": gw_tls / "admin-server.pem"}),
            ("untrusted-ca-leaf", {role: untrusted_gw / f"{role}-server.pem" for role in STAFF_ROLES}),
        ):
            probe_dir = lab.root / f"probe-{probe_kind}"
            probe_dir.mkdir(mode=0o700)
            with ExitStack() as stack:
                reservations = {
                    f"{role}_{side}": links_mod["reserve_port"](stack)
                    for role in STAFF_ROLES for side in ("gateway", "local")
                }
                probe_ports = {name: sock.getsockname()[1] for name, sock in reservations.items()}
                probe_ports["host_ingress"] = lab.ports["host_ingress"]
                probe_links = build_links_plan(gw_tls, mp_tls, probe_ports, lab.pki.client_pins)
                links_path = write_owner_json(probe_dir / "links.json", probe_links)
                cfg_path = write_owner_json(probe_dir / "config.json", lab.gateway_config)
                milepost_cfg = render_component_cli(
                    probe_dir, "milepost", links_path, cfg_path, probe_dir / "milepost-v2.cfg",
                )
                observations = {
                    role: stack.enter_context(_tls_probe_server(
                        reservations[f"{role}_gateway"], certs[role], gw_tls / "portal-ca.pem",
                    ))
                    for role in STAFF_ROLES
                }
                stack.enter_context(links_mod["start_haproxy"](
                    haproxy_binary, milepost_cfg, [reservations[f"{role}_local"] for role in STAFF_ROLES],
                ))

                staff_headers, ws_key = canonical_ws_headers(lab.viewer_authority, lab.viewer_origin)
                staff_request = "GET", V2_ROUTES[0], staff_headers, b""
                for role, request in (("admin", admin_req), ("staff", staff_request)):
                    obs = observations[role]
                    side = f"{role}_local"
                    try:
                        status, _, _ = raw_http_request(probe_ports[side], *request)
                    except (ConnectionResetError, BrokenPipeError, EOFError, http.client.RemoteDisconnected):
                        status = None

                    check(obs.done.wait(4), f"Milepost TLS probe timed out for {role} during {probe_kind}")
                    check(obs.sni == [lab.pki.names[role]],
                          f"Milepost did not send exact SNI for {role} during {probe_kind}")

                    if probe_kind != "trusted":
                        check(obs.version is None and obs.peer_pin is None and obs.error == "SSLError",
                              f"Milepost did not fail the upstream TLS handshake for {role} during {probe_kind}")
                        check(obs.application_bytes == 0 and obs.request is None,
                              f"Milepost delivered application bytes for {role} during {probe_kind}")
                        check(status in (None, 502, 503), f"unexpected local {role} HTTP result during {probe_kind}")
                        continue

                    check(obs.version == "TLSv1.3" and obs.alpn == "http/1.1"
                          and obs.peer_pin == lab.pki.client_pins[role],
                          f"trusted TLS probe did not receive the exact {role} client leaf")
                    check(obs.application_bytes > 0 and obs.request is not None and obs.error is None,
                          f"trusted TLS probe received no complete {role} request")
                    check(status == 204, f"trusted {role} TLS probe response did not reach the local caller")
                    if role == "staff":
                        assert_exact_ws_headers(obs.request, V2_ROUTES[0], lab.viewer_authority, lab.viewer_origin, ws_key)
                    else:
                        check(obs.request.method == "POST" and obs.request.path == ADMIN_ROUTE
                              and obs.request.version == "HTTP/1.1" and obs.request.body == admin_req[3]
                              and [v for k, v in obs.request.raw_headers if k.lower() == "authorization"] == [SYNTHETIC_BEARER],
                              "trusted admin TLS probe received the wrong POST or body")


def validate_cli_and_environment(argv):
    check(
        sys.flags.isolated and sys.dont_write_bytecode,
        "invoke with isolated Python: python3 -IB test_staff_v2_integration.py ...",
    )
    check(len(argv) == 5, "expected four arguments: issuer haproxy apache2 apache_modules")
    refs = load_references()
    refs.links["check_environment"]()
    check(os.access("/tmp", os.W_OK | os.X_OK), "expected writable /tmp directory")

    issuer_bin, haproxy_bin, apache_bin, apache_modules = (Path(arg) for arg in argv[1:])
    binaries = (issuer_bin, haproxy_bin, apache_bin)
    check(
        all(path.is_absolute() and path.is_file() and os.access(path, os.X_OK) for path in binaries),
        "expected absolute executable paths for issuer, haproxy, and apache2",
    )
    check(
        not issuer_bin.samefile(haproxy_bin)
        and not issuer_bin.samefile(apache_bin)
        and not haproxy_bin.samefile(apache_bin),
        "issuer, haproxy, and apache2 executables must be distinct",
    )
    check(
        apache_modules.is_absolute() and apache_modules.is_dir() and os.access(apache_modules, os.R_OK | os.X_OK),
        "expected absolute readable Apache modules directory",
    )
    return issuer_bin, haproxy_bin, apache_bin, apache_modules


def main(argv=None):
    args = sys.argv if argv is None else list(argv)
    with phase("environment and CLI validation"):
        issuer_bin, haproxy_bin, apache_bin, apache_modules = validate_cli_and_environment(args)

    failures = []
    previous_umask = os.umask(0o077)
    try:
        with tempfile.TemporaryDirectory(prefix="frontera-staff-v2-", dir="/tmp") as scratch:
            root = Path(scratch)
            check_owner_dir(root)
            with staff_v2_lab(root, issuer_bin, haproxy_bin, apache_bin, apache_modules) as lab:
                checks = (
                    ("synthetic admin POST and no replay", verify_admin_routing, ()),
                    ("viewer and host WebSocket routing", verify_viewer_and_host_wss, ()),
                    ("ordinary Apache vhost routing", verify_ordinary_vhost_local, ()),
                    ("route, framing and role rejection", verify_rejected_routes_handshakes_and_roles, ()),
                    ("Host field handling", verify_host_fields, ()),
                    ("Connection normalization evidence", verify_connection_normalization, ()),
                    ("admin paired Upgrade rejection and orphan parsing", verify_admin_upgrade_handling, ()),
                    ("gateway role and certificate admission", verify_gateway_tls, ()),
                    ("Milepost upstream TLS and private HTTP delivery", verify_milepost_tls, (haproxy_bin, issuer_bin)),
                )
                for label, verify, extra in checks:
                    try:
                        with phase(label):
                            verify(lab, *extra)
                    except StaffV2IntegrationFailure as error:
                        failures.append((label, scrub_text(str(error), limit=1200)))
                    else:
                        print(f"PASS {label}", flush=True)
    finally:
        os.umask(previous_umask)

    if failures:
        for label, error in failures:
            print(f"FAIL {label}: {error}", file=sys.stderr, flush=True)
        raise StaffV2IntegrationFailure(f"{len(failures)} synthetic staff v2 verification phases failed")
    print("PASS synthetic staff v2 issuer PKI, proxy routing, private TLS and exact six-header WebSocket delivery")


if __name__ == "__main__":
    try:
        main()
    except StaffV2IntegrationFailure as failure:
        sys.exit(f"FAIL {failure}")
    except Exception as unexpected:
        sys.exit(f"FAIL staff v2 integration runner ({type(unexpected).__name__})")
