"""Qualify an already verified Frontera stage in a disposable Docker lab."""

import argparse
import base64
from contextlib import ExitStack
import errno
import hashlib
import http.client
import json
import os
from pathlib import Path
import platform
import re
import secrets
import signal
import socket
import stat
import subprocess
import sys
import tempfile


LOOPBACK = "127.0.0.1"
HOST_ORIGIN = "https://frontera-host.invalid"
HELPER_SHA256 = "ae8160c1a91fe6074563682bc0ff23b9a31222cb02291836e1aa17057b81bd48"
PORT_FIELDS = ("admin_listen", "viewer_listen", "host_listen")
SUBPROCESS_ENV = {"LANG": "C", "PATH": "/usr/bin:/bin"}


class RuntimeTestError(Exception):
    pass


def require(condition, message):
    if not condition:
        raise RuntimeTestError(message)


def require_isolated_lab():
    require(sys.platform == "linux" and platform.machine() == "x86_64", "Linux x86_64 required")
    require(platform.node() == "frontera-01" and Path("/.dockerenv").is_file(),
            "disposable Docker lab with hostname frontera-01 required")
    require(os.getuid() > 0 and os.getuid() == os.geteuid(), "unprivileged lab account required")
    require({name for _, name in socket.if_nameindex()} == {"lo"},
            "start the lab with only loopback networking (--network none)")


def check_staged_file(path, mode, expected_sha):
    require(path.resolve(strict=True) == path, "staged file path traverses a link")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        require(stat.S_ISREG(info.st_mode) and stat.S_IMODE(info.st_mode) == mode
                and info.st_uid == os.getuid() and info.st_nlink == 1 and 0 < info.st_size <= 64 * 1024 * 1024,
                "staged file has unexpected metadata")
        require(hashlib.file_digest(stream, "sha256").hexdigest() == expected_sha,
                "staged file SHA-256 differs from the pin")


def unique_ports():
    with ExitStack() as sockets:
        reservations = [sockets.enter_context(socket.socket(socket.AF_INET, socket.SOCK_STREAM)) for _ in range(5)]
        for reservation in reservations:
            reservation.bind((LOOPBACK, 0))
        ports = tuple(reservation.getsockname()[1] for reservation in reservations)
    require(len(set(ports)) == 5 and min(ports) > 1023, "could not reserve five distinct loopback ports")
    return ports


def write_private(path, data):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "w", encoding="ascii") as stream:
        os.fchmod(stream.fileno(), 0o600)
        stream.write(data)


def response(port, method, path, headers=None, body=None):
    conn = http.client.HTTPConnection(LOOPBACK, port, timeout=2)
    try:
        conn.request(method, path, body=body, headers={"Connection": "close"} | (headers or {}))
        with conn.getresponse() as reply:
            return reply.status, reply.getheader("Content-Type"), reply.getheader("Cache-Control"), reply.read(64)
    finally:
        conn.close()


def check_status(port, method, path, permitted_status, headers=None, body=None):
    status, _, _, _ = response(port, method, path, headers, body)
    require(status in permitted_status, f"unexpected HTTP {status} for {method} {path}")


def check_routes(ports, viewer_origin, viewer_authority, host_authority):
    admin, viewer, host = ports[:3]
    require(response(admin, "GET", "/readyz") == (200, "application/json", "no-store", b'{"ok":true}'),
            "admin readiness response differed")
    for path in ("/frontera/v2/control", "/frontera/v2/media"):
        check_status(admin, "GET", path, (404,))
    check_status(admin, "GET", "/v2/milepost", (405,))
    for port in (viewer, host):
        check_status(port, "GET", "/readyz", (404,))
        check_status(port, "POST", "/v2/milepost", (404, 405), {"Content-Type": "application/json"}, b"{}")
    for port, other_host, other_origin in ((viewer, host_authority, HOST_ORIGIN),
                                          (host, viewer_authority, viewer_origin)):
        cross_headers = {
            "Host": other_host, "Origin": other_origin, "Connection": "Upgrade", "Upgrade": "websocket",
            "Sec-WebSocket-Version": "13", "Sec-WebSocket-Key": base64.b64encode(secrets.token_bytes(16)).decode("ascii"),
        }
        check_status(port, "GET", "/frontera/v2/control", (403,), cross_headers)


def check_readiness(checker, config, expected_exit):
    result = subprocess.run([sys.executable, "-IB", str(checker), "-config", str(config), "-timeout", "5"],
                            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                            env=SUBPROCESS_ENV, timeout=7)
    require(result.returncode == expected_exit, "staged readiness helper returned an unexpected exit status")


def stop_child(child):
    try:
        if child.poll() is None:
            child.send_signal(signal.SIGTERM)
        return child.wait(timeout=8)
    except (subprocess.TimeoutExpired, KeyboardInterrupt, InterruptedError):
        child.kill()
        child.wait()
        raise


def run_cycle(gateway, checker, config, ports, viewer_origin, viewer_authority, host_authority):
    with subprocess.Popen([str(gateway), "-config", str(config), "-serve"], stdin=subprocess.DEVNULL,
                          stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env=SUBPROCESS_ENV) as child:
        try:
            check_readiness(checker, config, 0)
            check_routes(ports, viewer_origin, viewer_authority, host_authority)
            require(child.poll() is None, "gateway exited before receiving SIGTERM")
        finally:
            exit_status = stop_child(child)
        require(exit_status == 0, "gateway SIGTERM exit was unsuccessful")
    for port in ports:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
            probe.settimeout(1)
            require(probe.connect_ex((LOOPBACK, port)) == errno.ECONNREFUSED,
                    "a loopback port was still open after the owned child exited")
    check_readiness(checker, config, 1)


def run(stage, gateway_sha):
    require_isolated_lab()
    require(stage.is_absolute() and stage.resolve(strict=True) == stage, "canonical staged directory required")
    owner = stage.stat()
    require(stat.S_ISDIR(owner.st_mode) and stat.S_IMODE(owner.st_mode) == 0o700 and owner.st_uid == os.getuid(),
            "staged directory ownership or mode differs")
    require(re.fullmatch(r"[a-f0-9]{64}", gateway_sha) is not None, "expected lowercase gateway SHA-256")
    gateway, checker = stage / "bin/frontera-gateway", stage / "deploy/systemd/check_gateway_ready.py"
    check_staged_file(gateway, 0o700, gateway_sha)
    check_staged_file(checker, 0o600, HELPER_SHA256)
    ports = unique_ports()
    viewer_authority, host_authority = (f"{LOOPBACK}:{port}" for port in ports[3:])
    viewer_origin = f"https://{viewer_authority}"
    with tempfile.TemporaryDirectory(prefix="frontera-runtime-", dir="/tmp") as scratch:
        root = Path(scratch)
        require(stat.S_IMODE(root.stat().st_mode) == 0o700, "private scratch directory required")
        secret, config = root / "broker.secret", root / "gateway.json"
        token = secrets.token_hex(32)
        while token == "0" * 64:
            token = secrets.token_hex(32)
        write_private(secret, token)
        listeners = {field: f"{LOOPBACK}:{port}" for field, port in zip(PORT_FIELDS, ports[:3], strict=True)}
        write_private(config, json.dumps(listeners | {
            "viewer_origin": viewer_origin, "host_socket_target": f"wss://{host_authority}", "secret_file": str(secret),
            "tenant_id": 1, "client_id": 2, "agent_id": 3, "staff_user_id": 4,
        }))
        for cycle in (1, 2):
            run_cycle(gateway, checker, config, ports, viewer_origin, viewer_authority, host_authority)
            print(f"cycle {cycle} passed startup, readiness, audience isolation, and SIGTERM shutdown", flush=True)


def interrupted(_signum, _frame):
    raise InterruptedError("lab test interrupted")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--lab-only", required=True, action="store_true")
    parser.add_argument("--stage", required=True, type=Path)
    parser.add_argument("--gateway-sha256", required=True)
    args = parser.parse_args()
    signal.signal(signal.SIGTERM, interrupted)
    try:
        run(args.stage, args.gateway_sha256)
    except (RuntimeTestError, OSError, subprocess.TimeoutExpired, http.client.HTTPException, KeyboardInterrupt) as exc:
        parser.exit(1, f"staged runtime test: {exc}\n")


if __name__ == "__main__":
    main()
