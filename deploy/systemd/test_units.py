#!/usr/bin/python3 -IB
"""Offline unit lifecycle and gateway readiness verification suite."""

from __future__ import annotations

from contextlib import contextmanager
import http.server
import importlib.util
import io
import json
import os
from pathlib import Path
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import time
from typing import Any, Callable, Iterator
import unittest
from unittest import mock

BASE_DIR = Path(__file__).resolve().parent
HELPER_PATH = BASE_DIR / "check_gateway_ready.py"
GATEWAY_UNIT_PATH = BASE_DIR / "frontera-gateway.service"
GWLINK_UNIT_PATH = BASE_DIR / "frontera-gwlink.service"
MPLINK_UNIT_PATH = BASE_DIR / "frontera-mplink.service"
CERT_CHECK_UNIT_PATH = BASE_DIR / "frontera-cert-check@.service"
CERT_CHECK_TIMER_PATH = BASE_DIR / "frontera-cert-check@.timer"

_SPEC = importlib.util.spec_from_file_location("check_gateway_ready", HELPER_PATH)
if _SPEC is None or _SPEC.loader is None:
    raise RuntimeError("failed to load check_gateway_ready.py")
cgr = importlib.util.module_from_spec(_SPEC)
sys.modules["check_gateway_ready"] = cgr
_SPEC.loader.exec_module(cgr)

ALLOWED_UNIT_SECTIONS = frozenset({"Unit", "Service", "Timer", "Install"})


def parse_systemd_unit(path: Path) -> dict[str, dict[str, list[str]]]:
    raw = path.read_bytes()
    if b"\r" in raw:
        raise AssertionError(f"CRLF line endings forbidden in {path.name}")
    if raw.startswith(b"\xef\xbb\xbf"):
        raise AssertionError(f"UTF-8 BOM forbidden in {path.name}")

    text = raw.decode("utf-8")
    sections: dict[str, dict[str, list[str]]] = {}
    current_section: str | None = None

    for lineno, raw_line in enumerate(text.splitlines(), start=1):
        stripped = raw_line.strip()
        if not stripped or stripped.startswith(("#", ";")):
            continue
        if stripped.startswith("[") and stripped.endswith("]"):
            sec_name = stripped[1:-1]
            if sec_name not in ALLOWED_UNIT_SECTIONS:
                raise AssertionError(f"unexpected section [{sec_name}] at {path.name}:{lineno}")
            if sec_name in sections:
                raise AssertionError(f"duplicate section [{sec_name}] at {path.name}:{lineno}")
            sections[sec_name] = {}
            current_section = sec_name
            continue

        if current_section is None or "=" not in raw_line:
            raise AssertionError(f"malformed directive at {path.name}:{lineno}")
        key, _, value = raw_line.partition("=")
        if not key or any(ch.isspace() for ch in key):
            raise AssertionError(f"invalid directive key at {path.name}:{lineno}")
        sections[current_section].setdefault(key, []).append(value)

    return sections


def parse_systemd_seconds(value: str) -> float:
    if value.endswith("ms"):
        return float(value[:-2]) / 1000.0
    if value.endswith("s"):
        return float(value[:-1])
    if value.endswith("m"):
        return float(value[:-1]) * 60.0
    return float(value)


class _RecordedRequest:
    def __init__(self, method: str, path: str, headers: dict[str, str]) -> None:
        self.method = method
        self.path = path
        self.headers = headers


class _ThreadingHTTPServer(http.server.ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True


class _TemporaryReadyzServer:
    """Ephemeral IPv4 loopback HTTP server on an OS-assigned unprivileged port."""

    def __init__(
        self,
        responder: Callable[[int, _RecordedRequest], tuple[int, dict[str, str], bytes]],
    ) -> None:
        self._responder = responder
        self.requests: list[_RecordedRequest] = []
        self._lock = threading.Lock()
        self._server: _ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None
        self.port: int = 0

    def __enter__(self) -> _TemporaryReadyzServer:
        parent = self

        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def do_GET(self) -> None:  # noqa: N802
                hdrs = {k.lower(): v for k, v in self.headers.items()}
                req = _RecordedRequest(self.command, self.path, hdrs)
                with parent._lock:
                    parent.requests.append(req)
                    attempt_num = len(parent.requests)
                status, extra_headers, body = parent._responder(attempt_num, req)
                self.send_response(status)
                for hk, hv in extra_headers.items():
                    self.send_header(hk, hv)
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, fmt: str, *args: Any) -> None:
                return

        self._server = _ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = int(self._server.server_address[1])
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
        if self._thread is not None:
            self._thread.join(timeout=2.0)


@contextmanager
def _raw_readyz_response(parts: list[bytes], pause: float = 0.0) -> Iterator[tuple[int, threading.Event]]:
    stop = threading.Event()
    first_part_sent = threading.Event()

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        listener.settimeout(1.0)

        def respond() -> None:
            try:
                conn, _ = listener.accept()
                with conn:
                    conn.settimeout(1.0)
                    with conn.makefile("rb") as request:
                        for _ in range(8):
                            if request.readline(512) in (b"\r\n", b""):
                                break
                    for index, part in enumerate(parts):
                        if index and stop.wait(pause):
                            break
                        conn.sendall(part)
                        first_part_sent.set()
            except OSError:
                return

        worker = threading.Thread(target=respond, daemon=True)
        worker.start()
        try:
            yield int(listener.getsockname()[1]), first_part_sent
        finally:
            stop.set()
            worker.join(timeout=2.0)


def _gateway_config(base: Path, port: int = 18480) -> dict[str, str | int]:
    viewer_port, host_port = [candidate for candidate in (18481, 18482, 18483) if candidate != port][:2]
    return {
        "admin_listen": f"127.0.0.1:{port}",
        "viewer_listen": f"127.0.0.1:{viewer_port}",
        "host_listen": f"127.0.0.1:{host_port}",
        "viewer_origin": "https://viewer.frontera.example",
        "host_socket_target": "wss://host.frontera.example",
        "secret_file": str(base / "broker.secret"),
        "tenant_id": 101,
        "client_id": 202,
        "agent_id": 303,
        "staff_user_id": 404,
    }


@contextmanager
def _canonical_temp_dir() -> Iterator[Path]:
    with tempfile.TemporaryDirectory() as tmp:
        yield Path(os.path.realpath(tmp))


@contextmanager
def _non_root_posix_context_if_root_runner() -> Iterator[None]:
    """Allows non-root expectation tests to run even inside a UID-0 container."""
    if hasattr(os, "geteuid") and os.geteuid() == 0:
        real_fstat = os.fstat

        def fake_fstat(fd: int) -> os.stat_result:
            st = real_fstat(fd)
            vals = list(st)
            vals[stat.ST_UID] = 1000
            vals[stat.ST_GID] = 1000
            return os.stat_result(vals)

        with (
            mock.patch.object(cgr, "_current_uids", return_value=(1000, 1000)),
            mock.patch("os.fstat", side_effect=fake_fstat),
        ):
            yield
    else:
        yield


class SystemdUnitTemplateTests(unittest.TestCase):
    def test_certificate_timer_runs_only_the_local_one_shot_checker(self) -> None:
        service = parse_systemd_unit(CERT_CHECK_UNIT_PATH)
        self.assertEqual(set(service), {"Unit", "Service"})
        self.assertNotIn("Wants", service["Unit"])
        self.assertNotIn("Requires", service["Unit"])
        svc = service["Service"]
        expected = {
            "Type": ["oneshot"], "User": ["frontera-%i"], "Group": ["frontera-%i"],
            "DynamicUser": ["no"], "PrivateNetwork": ["yes"], "SystemCallFilter": ["~@network-io"],
            "SystemCallErrorNumber": ["EPERM"],
            "RestrictAddressFamilies": ["AF_UNIX"], "ProtectSystem": ["strict"],
            "NoNewPrivileges": ["yes"], "CapabilityBoundingSet": [""], "AmbientCapabilities": [""],
            "ExecStart": ["/usr/bin/python3 -IB /usr/local/libexec/frontera-v2/check_staff_identity.py %i"],
        }
        for directive, value in expected.items():
            self.assertEqual(svc.get(directive), value)
        for directive in ("ExecStartPre", "ExecStartPost", "ExecReload", "ExecStop", "Restart"):
            self.assertNotIn(directive, svc)
        self.assertLessEqual(parse_systemd_seconds(svc["TimeoutStartSec"][0]), 30)

        timer = parse_systemd_unit(CERT_CHECK_TIMER_PATH)
        self.assertEqual(set(timer), {"Unit", "Timer", "Install"})
        self.assertEqual(timer["Timer"], {
            "OnCalendar": ["daily"], "Persistent": ["yes"], "Unit": ["frontera-cert-check@%i.service"],
        })
        self.assertEqual(timer["Install"], {"WantedBy": ["timers.target"]})

    def test_all_units_are_opt_in_system_units_without_session_or_stock_hooks(self) -> None:
        for unit_path in (GATEWAY_UNIT_PATH, GWLINK_UNIT_PATH, MPLINK_UNIT_PATH):
            self.assertTrue(unit_path.is_file(), f"missing {unit_path.name}")
            raw_text = unit_path.read_text(encoding="utf-8")
            for forbidden in ("PAMName", "user@", "loginctl", "apache2", "httpd", "haproxy.service"):
                self.assertNotIn(forbidden, raw_text)

            parsed = parse_systemd_unit(unit_path)
            self.assertEqual(set(parsed.keys()), {"Unit", "Service", "Install"})
            install = parsed["Install"]
            self.assertEqual(install.get("WantedBy"), ["multi-user.target"])
            self.assertNotIn("Alias", install)
            self.assertNotIn("Also", install)

    def test_separate_static_users_and_security_hardening(self) -> None:
        expected = (
            (GATEWAY_UNIT_PATH, "frontera-gateway"),
            (GWLINK_UNIT_PATH, "frontera-gwlink"),
            (MPLINK_UNIT_PATH, "frontera-mplink"),
        )
        seen_users: set[str] = set()
        for unit_path, expected_user in expected:
            svc = parse_systemd_unit(unit_path)["Service"]
            self.assertEqual(svc.get("User"), [expected_user])
            self.assertEqual(svc.get("Group"), [expected_user])
            self.assertEqual(svc.get("DynamicUser"), ["no"])
            seen_users.add(expected_user)

            self.assertEqual(svc.get("UMask"), ["0077"])
            self.assertEqual(svc.get("NoNewPrivileges"), ["yes"])
            self.assertEqual(svc.get("CapabilityBoundingSet"), [""])
            self.assertEqual(svc.get("AmbientCapabilities"), [""])
            self.assertEqual(svc.get("ProtectSystem"), ["strict"])
            self.assertEqual(svc.get("ProtectHome"), ["yes"])
            self.assertEqual(svc.get("PrivateTmp"), ["yes"])
            self.assertEqual(svc.get("LimitCORE"), ["0"])

            self.assertNotEqual(svc.get("PrivateNetwork"), ["yes"])
            self.assertNotIn("IPAddressDeny", svc)

        self.assertEqual(len(seen_users), 3)
        self.assertNotIn("root", seen_users)

    def test_gateway_unit_lifecycle_and_shutdown_bounds(self) -> None:
        parsed = parse_systemd_unit(GATEWAY_UNIT_PATH)
        svc = parsed["Service"]

        self.assertEqual(svc.get("Type"), ["exec"])
        self.assertEqual(
            svc.get("ExecStartPre"),
            ["/usr/local/libexec/frontera-v2/frontera-gateway -config /etc/frontera-v2/gateway/gateway.json"],
        )
        self.assertEqual(
            svc.get("ExecStart"),
            ["/usr/local/libexec/frontera-v2/frontera-gateway -config /etc/frontera-v2/gateway/gateway.json -serve"],
        )
        self.assertEqual(
            svc.get("ExecStartPost"),
            [
                "/usr/bin/python3 -IB /usr/local/libexec/frontera-v2/check_gateway_ready.py "
                "-config /etc/frontera-v2/gateway/gateway.json"
            ],
        )
        self.assertNotIn("ExecReload", svc)
        self.assertNotIn("StateDirectory", svc)
        self.assertEqual(svc.get("KillSignal"), ["SIGTERM"])

        stop_sec = parse_systemd_seconds(svc["TimeoutStopSec"][0])
        self.assertGreaterEqual(stop_sec, 10.0)
        self.assertLessEqual(stop_sec, 60.0)
        self.assertGreater(stop_sec, 3.5)

        start_sec = parse_systemd_seconds(svc["TimeoutStartSec"][0])
        self.assertGreater(start_sec, cgr.DEFAULT_DEADLINE_SECONDS)
        self.assertLessEqual(start_sec, 60.0)

    def test_haproxy_link_units_master_worker_reload_stop_and_secret_isolation(self) -> None:
        specs = (
            (GWLINK_UNIT_PATH, "/etc/frontera-v2/gwlink/haproxy.cfg", "/etc/frontera-v2/mplink/"),
            (MPLINK_UNIT_PATH, "/etc/frontera-v2/mplink/haproxy.cfg", "/etc/frontera-v2/gwlink/"),
        )
        for unit_path, cfg_path, other_prefix in specs:
            raw_text = unit_path.read_text(encoding="utf-8")
            self.assertNotIn("/etc/frontera-v2/gateway/", raw_text)
            self.assertNotIn("broker.secret", raw_text)
            self.assertNotIn(other_prefix, raw_text)

            parsed = parse_systemd_unit(unit_path)
            unit = parsed["Unit"]
            svc = parsed["Service"]

            self.assertIn("network-online.target", unit["After"][0].split())
            self.assertIn("network-online.target", unit["Wants"][0].split())
            limit_window = parse_systemd_seconds(unit["StartLimitIntervalSec"][0])
            start_burst = int(unit["StartLimitBurst"][0])
            self.assertGreaterEqual(limit_window, 60.0)
            self.assertGreaterEqual(start_burst, 10)

            self.assertEqual(svc.get("Type"), ["exec"])
            self.assertEqual(svc.get("ExecStartPre"), [f"/usr/sbin/haproxy -c -dW -f {cfg_path}"])
            self.assertEqual(svc.get("ExecStart"), [f"/usr/sbin/haproxy -W -db -f {cfg_path}"])
            self.assertEqual(
                svc.get("ExecReload"),
                [
                    f"/usr/sbin/haproxy -c -dW -f {cfg_path}",
                    "/bin/kill -USR2 $MAINPID",
                ],
            )
            self.assertEqual(svc.get("KillMode"), ["mixed"])
            self.assertEqual(svc.get("KillSignal"), ["SIGUSR1"])
            self.assertIn("SIGUSR1", svc["SuccessExitStatus"][0].split())

            stop_sec = parse_systemd_seconds(svc["TimeoutStopSec"][0])
            self.assertGreater(stop_sec, 0.0)
            self.assertLessEqual(stop_sec, 60.0)

            self.assertEqual(svc.get("Restart"), ["on-failure"])
            restart_delay = parse_systemd_seconds(svc["RestartSec"][0])
            self.assertGreaterEqual(restart_delay, 2.0)
            self.assertGreater(start_burst, limit_window / restart_delay)

    def test_frontera01_ordering_reload_gate_and_reverse_shutdown_simulation(self) -> None:
        gw_unit = parse_systemd_unit(GATEWAY_UNIT_PATH)
        link_unit = parse_systemd_unit(GWLINK_UNIT_PATH)
        mp_unit = parse_systemd_unit(MPLINK_UNIT_PATH)

        gw_after = gw_unit["Unit"]["After"][0].split()
        gw_wants = gw_unit["Unit"]["Wants"][0].split()
        link_before = link_unit["Unit"]["Before"][0].split()

        self.assertIn("frontera-gwlink.service", gw_after)
        self.assertIn("frontera-gwlink.service", gw_wants)
        self.assertIn("frontera-gateway.service", link_before)
        self.assertNotIn("frontera-gateway.service", link_unit["Unit"]["After"][0].split())
        self.assertNotIn("Before", mp_unit["Unit"])

        # Simulate systemd startup order and reverse shutdown order on frontera-01.
        startup_order = ["frontera-gwlink.service", "frontera-gateway.service"]
        shutdown_order = list(reversed(startup_order))
        self.assertEqual(shutdown_order[0], "frontera-gateway.service")
        self.assertEqual(shutdown_order[1], "frontera-gwlink.service")

        # Simulate ExecReload sequence: failed validation blocks SIGUSR2 to master.
        reload_cmds = link_unit["Service"]["ExecReload"]
        executed_on_bad_cfg: list[str] = []
        for cmd in reload_cmds:
            executed_on_bad_cfg.append(cmd)
            if cmd.startswith("/usr/sbin/haproxy -c -dW"):
                break  # non-zero exit aborts systemd reload sequence
        self.assertEqual(len(executed_on_bad_cfg), 1)
        self.assertNotIn("-USR2", executed_on_bad_cfg[0])


class ConfigValidationAndSecurityTests(unittest.TestCase):
    def _write_config(self, base: Path, payload: str | bytes, mode: int = 0o600, name: str = "gateway.json") -> Path:
        cfg_path = base / name
        raw = payload.encode("utf-8") if isinstance(payload, str) else payload
        cfg_path.write_bytes(raw)
        os.chmod(cfg_path, mode)
        return cfg_path

    def test_valid_0600_and_0400_config_never_opens_broker_secret(self) -> None:
        with _canonical_temp_dir() as base, _non_root_posix_context_if_root_runner():
            secret_path = base / "broker.secret"
            secret_path.write_bytes(b"top-secret-broker-key\n")
            if os.name == "posix":
                os.chmod(secret_path, 0o000)

            try:
                fixture = json.dumps(_gateway_config(base))
                cfg_path = self._write_config(base, fixture, mode=0o600)

                real_os_open = os.open
                opened_paths: list[str] = []

                def tracked_open(path: Any, flags: int, *args: Any, **kwargs: Any) -> int:
                    opened_paths.append(os.fsdecode(path))
                    return real_os_open(path, flags, *args, **kwargs)

                with mock.patch("os.open", side_effect=tracked_open):
                    host, port = cgr.load_and_validate_config(str(cfg_path))

                self.assertEqual((host, port), ("127.0.0.1", 18480))
                self.assertEqual(opened_paths, [str(cfg_path)])

                os.chmod(cfg_path, 0o400)
                try:
                    self.assertEqual(cgr.load_and_validate_config(str(cfg_path)), ("127.0.0.1", 18480))
                finally:
                    os.chmod(cfg_path, 0o600)
            finally:
                if os.name == "posix":
                    os.chmod(secret_path, 0o600)

    def test_rejects_relative_noncanonical_directory_and_symlink_paths(self) -> None:
        with _canonical_temp_dir() as base, _non_root_posix_context_if_root_runner():
            real_dir = base / "real"
            real_dir.mkdir()
            cfg_path = self._write_config(
                real_dir,
                json.dumps(_gateway_config(base)),
                mode=0o600,
            )

            for invalid_path in (
                "gateway.json",
                "",
                str(real_dir),
                str(real_dir / "missing.json"),
                f"{real_dir}{os.sep}.{os.sep}gateway.json",
                f"{real_dir}{os.sep}..{os.sep}real{os.sep}gateway.json",
                f"{real_dir}{os.sep}{os.sep}gateway.json",
            ):
                with self.assertRaises(cgr.ReadinessError, msg=invalid_path):
                    cgr.load_and_validate_config(invalid_path)

            file_link = base / "link-gateway.json"
            dir_link = base / "link-dir"
            symlink_created = False
            try:
                os.symlink(cfg_path, file_link)
                os.symlink(real_dir, dir_link, target_is_directory=True)
                symlink_created = True
            except OSError:
                symlink_created = False

            if symlink_created:
                with self.assertRaises(cgr.ReadinessError):
                    cgr.load_and_validate_config(str(file_link))
                with self.assertRaises(cgr.ReadinessError):
                    cgr.load_and_validate_config(str(dir_link / "gateway.json"))
            else:
                fake_lnk = os.stat_result((stat.S_IFLNK | 0o777, 0, 0, 1, 1000, 1000, 0, 0, 0, 0))
                with mock.patch("os.lstat", return_value=fake_lnk):
                    with self.assertRaises(cgr.ReadinessError):
                        cgr.load_and_validate_config(str(cfg_path))

    def test_rejects_root_wrong_owner_and_group_or_world_modes(self) -> None:
        if os.name == "posix":
            with _canonical_temp_dir() as base, _non_root_posix_context_if_root_runner():
                cfg_path = self._write_config(base, json.dumps(_gateway_config(base)), mode=0o600)
                for unsafe_mode in (0o644, 0o640, 0o604, 0o444, 0o700, 0o666):
                    os.chmod(cfg_path, unsafe_mode)
                    with self.assertRaises(cgr.ReadinessError, msg=oct(unsafe_mode)):
                        cgr.load_and_validate_config(str(cfg_path))
                os.chmod(cfg_path, 0o600)

        def make_stat(mode_bits: int, uid: int) -> os.stat_result:
            return os.stat_result((stat.S_IFREG | mode_bits, 1, 1, 1, uid, uid, 32, 0, 0, 0))

        cgr._verify_owner_and_mode(make_stat(0o600, 1000), uids=(1000, 1000))
        cgr._verify_owner_and_mode(make_stat(0o400, 1000), uids=(1000, 1000))

        for bad_stat, bad_uids in (
            (make_stat(0o600, 0), (0, 0)),
            (make_stat(0o600, 1000), (0, 0)),
            (make_stat(0o600, 0), (1000, 1000)),
            (make_stat(0o600, 1001), (1000, 1000)),
            (make_stat(0o600, 1000), (1000, 1001)),
            (make_stat(0o640, 1000), (1000, 1000)),
            (make_stat(0o644, 1000), (1000, 1000)),
            (make_stat(0o700, 1000), (1000, 1000)),
        ):
            with self.assertRaises(cgr.ReadinessError):
                cgr._verify_owner_and_mode(bad_stat, uids=bad_uids)

    def test_refuses_duplicate_json_names_bom_and_nonfinite_constants(self) -> None:
        bad_payloads = (
            b'{"admin_listen": "127.0.0.1:18080", "admin_listen": "127.0.0.1:18081"}',
            b'{"admin_listen": "127.0.0.1:18080", "tenant_id": 101, "tenant_id": 102}',
            b'\xef\xbb\xbf{"admin_listen": "127.0.0.1:18080"}',
            b'{"admin_listen": "127.0.0.1:18080", "extra": NaN}',
            b'{"admin_listen": "127.0.0.1:18080", "extra": Infinity}',
            b'[{"admin_listen": "127.0.0.1:18080"}]',
            b'{"admin_listen": "127.0.0.1:18080"}\x00',
        )
        with _canonical_temp_dir() as base, _non_root_posix_context_if_root_runner():
            for idx, payload in enumerate(bad_payloads):
                cfg_path = self._write_config(base, payload, mode=0o600, name=f"bad-{idx}.json")
                with self.assertRaises(cgr.ReadinessError, msg=f"case {idx}"):
                    cgr.load_and_validate_config(str(cfg_path))

    def test_strict_admin_listen_unprivileged_ipv4_loopback(self) -> None:
        self.assertEqual(cgr.parse_admin_listen("127.0.0.1:1024"), ("127.0.0.1", 1024))
        self.assertEqual(cgr.parse_admin_listen("127.0.0.1:65535"), ("127.0.0.1", 65535))

        invalid_listeners: tuple[Any, ...] = (
            None,
            18080,
            "",
            "127.0.0.1:0",
            "127.0.0.1:80",
            "127.0.0.1:443",
            "127.0.0.1:1023",
            "127.0.0.1:65536",
            "127.0.0.1:08080",
            "127.0.0.1:+18080",
            "127.0.0.1:-18080",
            "0.0.0.0:18080",
            "10.0.0.1:18080",
            "192.168.1.1:18080",
            "localhost:18080",
            "[::1]:18080",
            "::1:18080",
            ":18080",
            "127.1:18080",
            "127.00.0.1:18080",
            "127.0.0.0:18080",
            "127.0.0.2:18080",
            "127.1.2.3:18080",
            "127.255.255.255:18080",
            "http://127.0.0.1:18080",
            "127.0.0.1:18080/readyz",
            "127.0.0.1:18080?ready=1",
            "127.0.0.1:18080#ready",
            "admin@127.0.0.1:18080",
            " 127.0.0.1:18080",
            "127.0.0.1:18080 ",
        )
        for bad in invalid_listeners:
            with self.assertRaises(cgr.ReadinessError, msg=repr(bad)):
                cgr.parse_admin_listen(bad)

    def test_config_size_boundary_and_hard_link_rejection(self) -> None:
        with _canonical_temp_dir() as base, _non_root_posix_context_if_root_runner():
            config = json.dumps(_gateway_config(base)).encode("utf-8")
            exact_limit = config.ljust(8192, b" ")
            exact_path = self._write_config(base, exact_limit)
            self.assertEqual(cgr.load_and_validate_config(str(exact_path)), ("127.0.0.1", 18480))

            oversized_path = self._write_config(base, exact_limit + b" ", name="oversized.json")
            with self.assertRaisesRegex(cgr.ReadinessError, "config size"):
                cgr.load_and_validate_config(str(oversized_path))

            os.link(exact_path, base / "alias.json")
            with self.assertRaisesRegex(cgr.ReadinessError, "one link"):
                cgr.load_and_validate_config(str(exact_path))

    def test_cli_defaults_to_fixed_config_path_and_rejects_unknown_flags(self) -> None:
        self.assertEqual(
            cgr._parse_cli_args([]),
            ("/etc/frontera-v2/gateway/gateway.json", cgr.DEFAULT_DEADLINE_SECONDS),
        )
        for bad_args in (
            ["--unknown"],
            ["-config"],
            ["-timeout", "abc"],
            ["-config", "/a", "-config", "/b"],
            ["/a", "/b"],
        ):
            with self.assertRaises(cgr.ReadinessError, msg=repr(bad_args)):
                cgr._parse_cli_args(bad_args)


class LoopbackReadinessProbeTests(unittest.TestCase):
    def _write_ready_config(self, base: Path, port: int) -> Path:
        cfg_path = base / "gateway.json"
        payload = json.dumps(_gateway_config(base, port)).encode("utf-8")
        cfg_path.write_bytes(payload)
        os.chmod(cfg_path, 0o600)
        return cfg_path

    def test_real_loopback_success_ignores_proxies_and_sends_no_credentials(self) -> None:
        def ok_responder(_n: int, _req: _RecordedRequest) -> tuple[int, dict[str, str], bytes]:
            return (200, {"Content-Type": "application/json"}, b'{"ok":true}')

        with _TemporaryReadyzServer(ok_responder) as srv, _canonical_temp_dir() as base:
            self.assertGreaterEqual(srv.port, 1024)
            self.assertLessEqual(srv.port, 65535)
            cfg_path = self._write_ready_config(base, srv.port)

            sub_env = {
                k: v
                for k, v in os.environ.items()
                if k.upper() in ("PATH", "SYSTEMROOT", "WINDIR")
            }
            sub_env.update(
                {
                    "HTTP_PROXY": "http://127.0.0.1:1",
                    "HTTPS_PROXY": "http://127.0.0.1:1",
                    "ALL_PROXY": "http://127.0.0.1:1",
                    "http_proxy": "http://127.0.0.1:1",
                }
            )

            proc = subprocess.run(
                [sys.executable, "-IB", str(HELPER_PATH), "-config", str(cfg_path)],
                capture_output=True,
                text=True,
                env=sub_env,
                timeout=10.0,
                check=False,
            )

            if hasattr(os, "geteuid") and os.geteuid() == 0:
                self.assertEqual(proc.returncode, 1)
                self.assertEqual(proc.stderr, cgr.GENERIC_FAILURE_MESSAGE)
                with _non_root_posix_context_if_root_runner():
                    cgr.check_gateway_ready(str(cfg_path), deadline_seconds=2.0)
            else:
                self.assertEqual(proc.returncode, 0)
                self.assertEqual(proc.stdout, "")
                self.assertEqual(proc.stderr, "")

            self.assertEqual(len(srv.requests), 1)
            req = srv.requests[0]
            self.assertEqual(req.method, "GET")
            self.assertEqual(req.path, "/readyz")
            for cred_hdr in ("authorization", "cookie", "proxy-authorization", "x-api-key"):
                self.assertNotIn(cred_hdr, req.headers)

    def test_transient_503_retries_until_ready(self) -> None:
        def warming_responder(attempt: int, _req: _RecordedRequest) -> tuple[int, dict[str, str], bytes]:
            if attempt < 3:
                return (503, {}, b"")
            return (200, {"Content-Type": "application/json"}, b'{"ok":true}')

        with (
            _TemporaryReadyzServer(warming_responder) as srv,
            _canonical_temp_dir() as base,
            _non_root_posix_context_if_root_runner(),
        ):
            cfg_path = self._write_ready_config(base, srv.port)
            cgr.check_gateway_ready(str(cfg_path), deadline_seconds=2.0)
            self.assertEqual(len(srv.requests), 3)

    def test_refuses_redirects_without_following_target(self) -> None:
        def target_responder(_n: int, _req: _RecordedRequest) -> tuple[int, dict[str, str], bytes]:
            return (200, {"Content-Type": "application/json"}, b'{"ok":true}')

        with _TemporaryReadyzServer(target_responder) as target_srv:
            def redirect_responder(_n: int, _req: _RecordedRequest) -> tuple[int, dict[str, str], bytes]:
                return (
                    302,
                    {"Location": f"http://127.0.0.1:{target_srv.port}/readyz"},
                    b"",
                )

            with (
                _TemporaryReadyzServer(redirect_responder) as redirect_srv,
                _canonical_temp_dir() as base,
                _non_root_posix_context_if_root_runner(),
            ):
                cfg_path = self._write_ready_config(base, redirect_srv.port)
                with self.assertRaises(cgr.ReadinessError):
                    cgr.check_gateway_ready(str(cfg_path), deadline_seconds=1.0)
                self.assertEqual(len(redirect_srv.requests), 1)
                self.assertEqual(len(target_srv.requests), 0)

        def ok_with_location(_n: int, _req: _RecordedRequest) -> tuple[int, dict[str, str], bytes]:
            return (200, {"Location": "/elsewhere", "Content-Type": "application/json"}, b'{"ok":true}')

        with (
            _TemporaryReadyzServer(ok_with_location) as loc_srv,
            _canonical_temp_dir() as base,
            _non_root_posix_context_if_root_runner(),
        ):
            cfg_path = self._write_ready_config(base, loc_srv.port)
            with self.assertRaises(cgr.ReadinessError):
                cgr.check_gateway_ready(str(cfg_path), deadline_seconds=1.0)

    def test_rejects_mismatched_body_or_error_statuses_without_sending_auth(self) -> None:
        json_headers = {"Content-Type": "application/json"}
        failure_cases: tuple[tuple[int, dict[str, str], bytes], ...] = (
            (200, json_headers, b"ok"),
            (200, json_headers, b"ok\n"),
            (200, json_headers, b"OK\n"),
            (200, json_headers, b"ready\n"),
            (200, json_headers, b""),
            (200, json_headers, b'{"status":"ok"}\n'),
            (200, json_headers, b'{"ok":true}\n'),
            (200, json_headers, b'{"ok":true}' + (b"a" * 128)),
            (200, {}, b'{"ok":true}'),
            (200, {"Content-Type": "text/plain"}, b'{"ok":true}'),
            (200, {**json_headers, "Content-Length": "11"}, b'{"ok":true}'),
            (200, {**json_headers, "Transfer-Encoding": "chunked"}, b'{"ok":true}'),
            (401, {"WWW-Authenticate": 'Basic realm="frontera"'}, b"unauthorized\n"),
            (403, {}, b"forbidden\n"),
            (404, {}, b"not found\n"),
            (500, {}, b"internal error\n"),
        )
        for status, extra_headers, body in failure_cases:
            def responder(
                _n: int,
                _req: _RecordedRequest,
                st: int = status,
                hdrs: dict[str, str] = extra_headers,
                bd: bytes = body,
            ) -> tuple[int, dict[str, str], bytes]:
                return (st, hdrs, bd)

            with (
                _TemporaryReadyzServer(responder) as srv,
                _canonical_temp_dir() as base,
                _non_root_posix_context_if_root_runner(),
            ):
                cfg_path = self._write_ready_config(base, srv.port)
                with self.assertRaises(cgr.ReadinessError, msg=f"status={status} body={body!r}"):
                    cgr.check_gateway_ready(str(cfg_path), deadline_seconds=1.0)
                self.assertEqual(len(srv.requests), 1)

    def test_absolute_deadline_applies_during_headers_and_body(self) -> None:
        header = (
            b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
            b"Content-Length: 11\r\nConnection: close\r\n\r\n"
        )
        body = b'{"ok":true}'
        for name, first, remaining in (
            ("headers", header[:16], header[16:] + body),
            ("body", header + body[:1], body[1:]),
        ):
            with self.subTest(phase=name):
                parts = [first, *[bytes((byte,)) for byte in remaining[:5]], remaining[5:]]
                with _raw_readyz_response(parts, pause=0.075) as (port, first_part_sent):
                    with self.assertRaisesRegex(cgr.ReadinessError, "deadline exceeded"):
                        cgr.probe_readyz("127.0.0.1", port, deadline_seconds=0.2)
                    self.assertTrue(first_part_sent.is_set())

    def test_rejects_incomplete_or_unframed_ready_response(self) -> None:
        header = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: close\r\n"
        for length in (b"", b"Content-Length: 12\r\n"):
            with self.subTest(length=length):
                with _raw_readyz_response([header + length + b'\r\n{"ok":true}']) as (port, first_part_sent):
                    with self.assertRaises(cgr.ReadinessError):
                        cgr.probe_readyz("127.0.0.1", port, deadline_seconds=1.0)
                    self.assertTrue(first_part_sent.is_set())

    def test_bounded_deadline_and_generic_error_without_sensitive_leaks(self) -> None:
        stop_event = threading.Event()
        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        listener.bind(("127.0.0.1", 0))
        listener.listen(4)
        hung_port = int(listener.getsockname()[1])

        def accept_and_stall() -> None:
            listener.settimeout(0.2)
            while not stop_event.is_set():
                try:
                    conn, _ = listener.accept()
                except OSError:
                    continue
                try:
                    stop_event.wait(timeout=1.0)
                finally:
                    conn.close()

        stall_thread = threading.Thread(target=accept_and_stall, daemon=True)
        stall_thread.start()
        try:
            with _canonical_temp_dir() as base, _non_root_posix_context_if_root_runner():
                cfg_path = self._write_ready_config(base, hung_port)
                stderr_buf = io.StringIO()
                t0 = time.monotonic()
                with mock.patch("sys.stderr", stderr_buf):
                    rc = cgr.main(["-config", str(cfg_path), "-timeout", "0.25"])
                elapsed = time.monotonic() - t0

                self.assertEqual(rc, 1)
                self.assertLess(elapsed, 2.5)
                err_output = stderr_buf.getvalue()
                self.assertEqual(err_output, cgr.GENERIC_FAILURE_MESSAGE)
                self.assertNotIn(str(cfg_path), err_output)
                self.assertNotIn(str(hung_port), err_output)
                self.assertNotIn("Traceback", err_output)
        finally:
            stop_event.set()
            listener.close()
            stall_thread.join(timeout=2.0)

        # Unreachable ephemeral port fails cleanly with generic message.
        probe_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        probe_sock.bind(("127.0.0.1", 0))
        closed_port = int(probe_sock.getsockname()[1])
        probe_sock.close()

        with _canonical_temp_dir() as base, _non_root_posix_context_if_root_runner():
            cfg_path = self._write_ready_config(base, closed_port)
            stderr_buf = io.StringIO()
            with mock.patch("sys.stderr", stderr_buf):
                rc = cgr.main(["-config", str(cfg_path), "-timeout", "0.2"])
            self.assertEqual(rc, 1)
            self.assertEqual(stderr_buf.getvalue(), cgr.GENERIC_FAILURE_MESSAGE)


if __name__ == "__main__":
    unittest.main()
