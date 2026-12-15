"""Synthetic staff v2 certificate rotation using two real HAProxy masters.

    python3 -IB deploy/links/test_staff_v2_rotation.py /kit/bin/issuer /usr/sbin/haproxy

Run as a non-root user in a Linux network namespace with only loopback.
"""

from contextlib import ExitStack, contextmanager
import hashlib
import http.client
import os
from pathlib import Path
import runpy
import secrets
import signal
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import time
from types import SimpleNamespace


HERE = Path(__file__).resolve().parent
fixture = SimpleNamespace(**runpy.run_path(str(HERE / "test_staff_v2_integration.py")))
check = fixture.check
roles = fixture.STAFF_ROLES
route = fixture.V2_ROUTES[0]
closed_connection = (ConnectionResetError, BrokenPipeError, EOFError, http.client.RemoteDisconnected)


def wait_for(test, message, seconds=5):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        result = test()
        if result:
            return result
        time.sleep(0.025)
    raise fixture.StaffV2IntegrationFailure(message)


def owned_directory(parent, name):
    path = parent / name
    path.mkdir(mode=0o700)
    fixture.check_owner_dir(path)
    return path


def gateway_observations(config):
    # Record only the negotiated synthetic client DER digest and a request tag.
    # These directives are local to this test and do not change requests.
    for section, line in (
        ("global", "    log stdout format raw local0\n"),
        ("defaults", "    log global\n"),
        *(
            (f"listen {role}",
             f"    capture request header {header} len 24\n"
             "    http-request set-var(txn.rotation_peer) ssl_c_der,sha2(256),hex\n"
             f'    log-format "rotation-peer {role} %[capture.req.hdr(0)] %[var(txn.rotation_peer)]"\n')
            for role, header in (("admin", "X-Rotation-Probe"), ("staff", "Sec-WebSocket-Key"))
        ),
    ):
        marker = f"{section}\n"
        check(config.count(marker) == 1, f"missing unique {section} section in rendered gateway config")
        config = config.replace(marker, marker + line, 1)
    return config


def render_generation(root, label, lab, server, client, trusted, *, previous=None):
    work = owned_directory(root, label)
    gateway_tls = owned_directory(work, "gateway-tls")
    milepost_tls = owned_directory(work, "milepost-tls")
    for role in roles:
        for side, kind, source, dest in (
            ("gateway", "server", server, gateway_tls), ("milepost", "client", client, milepost_tls),
        ):
            name = f"{role}-{kind}.pem"
            fixture.write_owner_file(dest / name, (source.tls_dirs[side] / name).read_bytes())
    for side, ca_file, dest in (
        ("gateway", "portal-ca.pem", gateway_tls), ("milepost", "gateway-ca.pem", milepost_tls),
    ):
        bundle = b"".join((pki.tls_dirs[side] / ca_file).read_bytes() for pki in trusted)
        fixture.write_owner_file(dest / ca_file, bundle)
    plan = fixture.build_links_plan(
        gateway_tls, milepost_tls, lab.ports, trusted[-1].client_pins,
        previous_client_pins=None if previous is None else previous.client_pins,
    )
    outputs = fixture.render_configs_cli(work, plan, lab.gateway_config)
    return SimpleNamespace(
        gateway=gateway_observations(outputs.gateway.read_text(encoding="ascii")).encode("ascii"),
        milepost=outputs.milepost.read_bytes(),
        server_ca=milepost_tls / "gateway-ca.pem",
    )


class ReloadingProxy:
    def __init__(self, side, haproxy, work):
        self.side = side
        self.haproxy = haproxy
        self.config = work / "haproxy.cfg"
        self.log = work / "haproxy.log"
        self.links = fixture.load_references().links

    def activate(self, config):
        candidate = fixture.write_owner_file(self.config.with_name("candidate.cfg"), config)
        try:
            if self.links["syntax"](self.haproxy, candidate).returncode != 0:
                return False
            os.replace(candidate, self.config)
            return True
        finally:
            candidate.unlink(missing_ok=True)

    def children(self):
        pid = str(self.process.pid)
        path = Path("/proc") / pid / "task" / pid / "children"
        try:
            return {int(child) for child in path.read_text(encoding="ascii").split()}
        except FileNotFoundError:
            return set()

    def await_worker(self, existing):
        def owns_ports():
            check(self.process.poll() is None, f"{self.side} HAProxy master exited")
            for child in self.children() - existing:
                if self.links["owns_listeners"](child, self.ports):
                    return child
            return None

        return wait_for(owns_ports, f"{self.side} HAProxy worker did not own its loopback listeners")

    def reload(self, config):
        existing = self.children()
        check(self.activate(config), f"{self.side} HAProxy candidate failed validation")
        self.process.send_signal(signal.SIGUSR2)
        self.worker = self.await_worker(existing)

    def reject_invalid_candidate(self):
        original = self.config.stat()
        active = self.config.read_bytes()
        config = active + b"\ndeliberate-invalid-rotation-directive\n"
        check(not self.activate(config), f"{self.side} HAProxy accepted an invalid candidate")
        check(
            self.config.stat().st_ino == original.st_ino and self.config.read_bytes() == active,
            f"{self.side} failed validation replaced the active config",
        )
        check(self.await_worker(set()) == self.worker, f"{self.side} failed validation changed the active worker")

    def await_drain(self):
        wait_for(lambda: self.children() == {self.worker}, f"{self.side} old HAProxy workers did not drain")

    def await_peer(self, role, tag, pin):
        prefix = f"rotation-peer {role} {tag} "

        def receipt():
            for line in self.log.read_text(encoding="ascii", errors="replace").splitlines():
                if line.startswith(prefix):
                    check(line.removeprefix(prefix).lower() == pin, f"incorrect {role} client DER on gateway link")
                    return True
            return False

        wait_for(receipt, f"missing correlated {role} client DER on gateway link")


def stop_proxy(proxy):
    process = proxy.process
    if process.poll() is None:
        process.send_signal(signal.SIGUSR1)
        try:
            process.wait(timeout=3)
        except subprocess.TimeoutExpired:
            pass
    # Popen owns this dedicated session and process group. On a broken reload,
    # a worker can outlive the master, so scope fallback signals to the group.
    for sig, timeout in ((signal.SIGTERM, 2), (signal.SIGKILL, 2)):
        try:
            os.killpg(process.pid, sig)
        except ProcessLookupError:
            break
        if process.poll() is None:
            try:
                process.wait(timeout=timeout)
            except subprocess.TimeoutExpired:
                continue

    def group_stopped():
        process.poll()
        try:
            os.killpg(process.pid, 0)
        except ProcessLookupError:
            return True
        return False

    wait_for(group_stopped, f"{proxy.side} HAProxy process group did not terminate", seconds=2)


@contextmanager
def start_master(root, side, haproxy, config, reservations):
    proxy = ReloadingProxy(side, haproxy, owned_directory(root, side))
    check(proxy.activate(config), f"{side} initial HAProxy config failed validation")
    proxy.ports = [listener.getsockname()[1] for listener in reservations]
    for listener in reservations:
        listener.close()
    fixture.write_owner_file(proxy.log, b"")
    with proxy.log.open("ab") as log:
        proxy.process = subprocess.Popen(
            [str(haproxy), "-W", "-db", "-f", str(proxy.config)],
            cwd=proxy.config.parent, env=fixture.clean_env(proxy.config.parent),
            stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT, start_new_session=True,
        )
        try:
            proxy.worker = proxy.await_worker(set())
            yield proxy
        finally:
            primary = sys.exception()
            try:
                stop_proxy(proxy)
            except (OSError, fixture.StaffV2IntegrationFailure):
                if primary is None:
                    raise
                print(f"FAIL {side} HAProxy cleanup after primary failure", file=sys.stderr, flush=True)


@contextmanager
def held_websocket(lab):
    portal = fixture.load_references().portal
    headers, key = fixture.canonical_ws_headers(lab.viewer_authority, lab.viewer_origin, include_simulated=False)
    before = fixture.snapshot_counts(lab.backends)
    with socket.create_connection(("127.0.0.1", lab.ports["staff_local"]), timeout=4) as sock:
        lines = [f"GET {route} HTTP/1.1", *(f"{name}: {value}" for name, value in headers), "", ""]
        sock.sendall("\r\n".join(lines).encode("ascii"))
        with http.client.HTTPResponse(sock) as response:
            response.begin()
            check(response.status == 101, f"expected local staff WebSocket 101, got {response.status}")
            fixture.assert_ws_response_headers(response.getheaders(), key)
            check(fixture.snapshot_counts(lab.backends) == {**before, "viewer": before["viewer"] + 1},
                  "staff WebSocket must reach the recording viewer once")
            backend = lab.backends["viewer"]
            record = fixture.last_record(backend)
            fixture.assert_exact_ws_headers(record, route, lab.viewer_authority, lab.viewer_origin, key)

            def echo():
                payload = secrets.token_hex(12).encode("ascii")
                sock.sendall(portal["ws_frame"](payload, opcode=1, masked=True))
                opcode, echoed = portal["read_ws"](response.fp, masked=False)
                check(opcode == 1 and echoed == f"viewer:{route}:".encode("ascii") + payload,
                      "held staff WebSocket did not echo its fresh frame")

            yield SimpleNamespace(key=key, echo=echo)
            close = struct.pack("!H", 1000)
            sock.sendall(portal["ws_frame"](close, opcode=8, masked=True))
            check(portal["read_ws"](response.fp, masked=False) == (8, close)
                  and record.masked_echo and record.masked_close,
                  "held staff WebSocket did not complete its masked Close handshake")


def positive_routes(lab, gateway, config, server, client):
    for role in roles:
        server_name = server.names[role]
        ctx = fixture.private_tls_context(config.server_ca, client.tls_dirs["milepost"] / f"{role}-client.pem")

        def inspect_tls(sock):
            der = sock.getpeercert(binary_form=True)
            check(sock.version() == "TLSv1.3" and sock.selected_alpn_protocol() == "http/1.1"
                  and not sock.session_reused and hashlib.sha256(der).hexdigest() == server.server_pins[role],
                  f"fresh TLS connection did not receive the expected {role} server DER")

        port = lab.ports[f"{role}_gateway"]
        before = fixture.snapshot_counts(lab.backends)
        if role == "admin":
            status, _, _ = fixture.raw_http_request(
                port, *fixture.valid_admin_tls_request(lab), tls_ctx=ctx, sni=server_name, inspect_tls=inspect_tls,
            )
            check(status == 200 and fixture.snapshot_counts(lab.backends) == {**before, "admin": before["admin"] + 1},
                  "direct admin mTLS request did not reach its backend once")
        else:
            fixture.ws_upgrade_exchange(
                port, route, lab.viewer_authority, lab.viewer_origin, lab.backends["viewer"],
                tls_ctx=ctx, sni=server_name, inspect_tls=inspect_tls, extra_headers=(),
            )
            check(fixture.snapshot_counts(lab.backends) == {**before, "viewer": before["viewer"] + 1},
                  "direct staff mTLS request did not reach its backend once")

    tag = secrets.token_hex(12)
    method, target, headers, body = fixture.valid_admin_tls_request(lab)
    before = fixture.snapshot_counts(lab.backends)
    status, _, _ = fixture.raw_http_request(
        lab.ports["admin_local"], method, target, [*headers, ("X-Rotation-Probe", tag)], body,
    )
    check(status == 200 and fixture.snapshot_counts(lab.backends) == {**before, "admin": before["admin"] + 1},
          "fresh Milepost admin connection did not reach the recording backend once")
    gateway.await_peer("admin", tag, client.client_pins["admin"])

    with held_websocket(lab) as ws:
        ws.echo()
    gateway.await_peer("staff", ws.key, client.client_pins["staff"])


def rejection_request(lab, role):
    if role == "admin":
        return fixture.valid_admin_tls_request(lab)
    headers, _ = fixture.canonical_ws_headers(lab.viewer_authority, lab.viewer_origin, include_simulated=False)
    return "GET", route, headers, b""


def retired_client_is_denied(lab, config, retired):
    before = fixture.snapshot_counts(lab.backends)
    for role in roles:
        ctx = fixture.private_tls_context(config.server_ca, retired.tls_dirs["milepost"] / f"{role}-client.pem")
        try:
            fixture.raw_http_request(
                lab.ports[f"{role}_gateway"], *rejection_request(lab, role), tls_ctx=ctx, sni=retired.names[role],
            )
        except (ssl.SSLError, *closed_connection):
            pass
        else:
            raise fixture.StaffV2IntegrationFailure(f"retired {role} client CA reached gateway HTTP")
        check(fixture.snapshot_counts(lab.backends) == before, f"retired {role} client reached a recording backend")


def retired_server_is_denied(lab, restored, active, retired):
    # A B client still succeeds against the A server. This isolates the
    # reloaded Milepost trust store as the reason for the failed upstream TLS.
    before = fixture.snapshot_counts(lab.backends)
    for role in roles:
        request = rejection_request(lab, role)
        ctx = fixture.private_tls_context(restored.server_ca, active.tls_dirs["milepost"] / f"{role}-client.pem")

        def inspect_tls(sock):
            der = sock.getpeercert(binary_form=True)
            check(hashlib.sha256(der).hexdigest() == retired.server_pins[role],
                  f"retired-server control did not see the A {role} leaf")

        status, _, _ = fixture.raw_http_request(
            lab.ports[f"{role}_gateway"], *request, tls_ctx=ctx, sni=retired.names[role], inspect_tls=inspect_tls,
        )
        check(status == (200 if role == "admin" else 101), f"A {role} server positive control failed")
        backend = "admin" if role == "admin" else "viewer"
        before[backend] += 1
        check(fixture.snapshot_counts(lab.backends) == before, "A server control reached an unexpected backend")

        try:
            status, _, _ = fixture.raw_http_request(lab.ports[f"{role}_local"], *request)
        except closed_connection:
            status = None
        check(status in (None, 502, 503), f"retired {role} server yielded unexpected HTTP status {status}")
        check(fixture.snapshot_counts(lab.backends) == before, f"retired {role} server received application traffic")


def passed(label):
    print(f"PASS {label}", flush=True)


def rotate(lab, gateway, milepost, old, overlap, new_servers, new_pair, final, old_servers, a, b):
    with fixture.phase("baseline and staged overlap"), ExitStack() as sessions:
        positive_routes(lab, gateway, old, a, a)
        hold_a = sessions.enter_context(held_websocket(lab))
        hold_a.echo()
        a_workers = gateway.worker, milepost.worker

        milepost.reload(overlap.milepost)
        gateway.reload(overlap.gateway)
        positive_routes(lab, gateway, overlap, a, a)
        hold_a.echo()
        passed("generation A and paired trust overlap")

        gateway.reload(new_servers.gateway)
        positive_routes(lab, gateway, new_servers, b, a)
        hold_a.echo()
        milepost.reload(new_pair.milepost)
        positive_routes(lab, gateway, new_pair, b, b)
        hold_b = sessions.enter_context(held_websocket(lab))
        hold_b.echo()
        hold_a.echo()
        passed("rotated gateway servers then Milepost clients with fresh TLS DER checks")

        milepost.reload(overlap.milepost)
        positive_routes(lab, gateway, new_servers, b, a)
        gateway.reload(overlap.gateway)
        positive_routes(lab, gateway, overlap, a, a)
        hold_a.echo()
        hold_b.echo()
        passed("rolled back clients then servers with both WebSockets held")

        gateway.reload(new_servers.gateway)
        positive_routes(lab, gateway, new_servers, b, a)
        milepost.reload(new_pair.milepost)
        positive_routes(lab, gateway, new_pair, b, b)
        hold_a.echo()
        hold_b.echo()

        gateway.reject_invalid_candidate()
        milepost.reject_invalid_candidate()
        positive_routes(lab, gateway, new_pair, b, b)
        hold_a.echo()
        hold_b.echo()
        check(a_workers[0] in gateway.children() and a_workers[1] in milepost.children(),
              "the generation A workers must still hold the original WebSocket")
        passed("failed candidate validation preserved active workers and both WebSockets")

    with fixture.phase("drain and retire A"):
        gateway.await_drain()
        milepost.await_drain()
        gateway.reload(final.gateway)
        milepost.reload(final.milepost)
        positive_routes(lab, gateway, final, b, b)
        retired_client_is_denied(lab, final, a)
        positive_routes(lab, gateway, final, b, b)
        passed("drained old workers and rejected retired client CA on both roles")

    with fixture.phase("reject the old gateway server CA"):
        gateway.reload(old_servers.gateway)
        retired_server_is_denied(lab, old_servers, b, a)
        gateway.reload(final.gateway)
        positive_routes(lab, gateway, final, b, b)
        gateway.await_drain()
        milepost.await_drain()
        passed("retired server CA refused on both roles and B-only links restored")


def rehearse(root, issuer, haproxy):
    refs = fixture.load_references()
    all_ports = []
    try:
        with ExitStack() as stack:
            backends = {
                "admin": stack.enter_context(fixture.start_admin_backend()),
                "viewer": stack.enter_context(fixture.start_ws_backend("viewer", max_echoes=8, frame_timeout=30)),
                "host": stack.enter_context(fixture.start_ws_backend("host")),
            }
            gateway_names = ("admin_gateway", "staff_gateway", "host_ingress")
            milepost_names = ("admin_local", "staff_local")
            reservations = {
                name: refs.links["reserve_port"](stack)
                for name in (*gateway_names, *milepost_names, "apache", "host_target")
            }
            ports = {name: sock.getsockname()[1] for name, sock in reservations.items()}
            backend_ports = {name: server.server_port for name, server in backends.items()}
            all_ports = [*ports.values(), *backend_ports.values()]
            check(len(set(all_ports)) == len(all_ports) and all(1024 <= port <= 65535 for port in all_ports),
                  "expected distinct unprivileged loopback ports")
            gateway_config = fixture.build_gateway_config(
                backend_ports, ports["apache"], ports["host_target"], root / "never-opened.secret",
            )
            lab = SimpleNamespace(
                backends=backends, ports=ports, gateway_config=gateway_config,
                viewer_origin=gateway_config["viewer_origin"], viewer_authority=f"{fixture.VIEWER_NAME}:{ports['apache']}",
            )

            a = fixture.provision_pki(owned_directory(root, "pki-a"), issuer)
            b = fixture.provision_pki(owned_directory(root, "pki-b"), issuer)
            for use in ("server_pins", "client_pins"):
                check(set(getattr(a, use).values()).isdisjoint(getattr(b, use).values()),
                      "the two generated PKI batches must have distinct leaves")
            old = render_generation(root, "a", lab, a, a, (a,))
            overlap = render_generation(root, "overlap-a", lab, a, a, (a, b), previous=a)
            new_servers = render_generation(root, "overlap-b-server", lab, b, a, (a, b), previous=a)
            new_pair = render_generation(root, "overlap-b-pair", lab, b, b, (a, b), previous=a)
            final = render_generation(root, "b", lab, b, b, (b,))
            old_servers = render_generation(root, "retired-server-probe", lab, a, b, (b,))
            # The probe serves A leaves and trusts B clients. A direct B client
            # must trust A to positively demonstrate that the probe is live.
            old_servers.server_ca = a.tls_dirs["milepost"] / "gateway-ca.pem"

            gateway = stack.enter_context(start_master(
                root, "gateway", haproxy, old.gateway, [reservations[name] for name in gateway_names],
            ))
            milepost = stack.enter_context(start_master(
                root, "milepost", haproxy, old.milepost, [reservations[name] for name in milepost_names],
            ))
            rotate(lab, gateway, milepost, old, overlap, new_servers, new_pair, final, old_servers, a, b)
    finally:
        primary = sys.exception()
        if all_ports:
            try:
                fixture.check_no_listeners(all_ports)
            except fixture.StaffV2IntegrationFailure:
                if primary is None:
                    raise
                print("FAIL synthetic loopback listener cleanup after primary failure", file=sys.stderr, flush=True)
    passed("scoped HAProxy masters, workers and loopback listeners cleaned up")


def main(argv):
    check(sys.flags.isolated and sys.dont_write_bytecode, "invoke with isolated Python -IB")
    check(len(argv) == 3, "expected absolute issuer and HAProxy binary paths")
    refs = fixture.load_references()
    with fixture.phase("isolated rehearsal environment"):
        refs.links["check_environment"]()
        issuer, haproxy = (Path(arg) for arg in argv[1:])
        check(all(p.is_absolute() and p.is_file() and os.access(p, os.X_OK) for p in (issuer, haproxy)),
              "expected absolute executable issuer and HAProxy paths")
        check(not issuer.samefile(haproxy), "issuer and HAProxy must be distinct executables")
    old_umask = os.umask(0o077)
    try:
        with tempfile.TemporaryDirectory(prefix="frontera-staff-v2-rotation-", dir="/tmp") as directory:
            with fixture.phase("synthetic HAProxy rotation"):
                rehearse(Path(directory), issuer, haproxy)
    finally:
        os.umask(old_umask)


if __name__ == "__main__":
    try:
        main(sys.argv)
    except fixture.StaffV2IntegrationFailure as error:
        sys.exit(f"FAIL {fixture.scrub_text(str(error), limit=800)}")
    except Exception as error:
        sys.exit(f"FAIL staff v2 rotation runner ({type(error).__name__})")
