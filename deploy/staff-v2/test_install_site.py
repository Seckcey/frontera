#!/usr/bin/python3 -IB
"""Deterministic synthetic unprivileged tests for deploy/staff-v2/install_site.py.

Uses temporary directories and a mocked OS adapter backed by real files on disk.
No root privileges, network listeners, apt/dpkg, Apache changes, or real keys.
"""

from __future__ import annotations

import ast
from datetime import datetime, timedelta, timezone
import errno
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import re
import stat
import struct
import sys
import tempfile
from typing import Any, Callable
import unittest
import zipfile

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID


HERE = Path(__file__).resolve().parent
SYSTEMD_DIR = HERE.parent / "systemd"
LINKS_DIR = HERE.parent / "links"
INSTALL_SCRIPT = HERE / "install_site.py"


def _load_install_site() -> Any:
    spec = importlib.util.spec_from_file_location("install_site", str(INSTALL_SCRIPT))
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules["install_site"] = module
    spec.loader.exec_module(module)
    return module


MOD = _load_install_site()
InstallError = MOD.InstallError
StatInfo = MOD.StatInfo
PasswdEntry = MOD.PasswdEntry
GroupEntry = MOD.GroupEntry
ProcessInfo = MOD.ProcessInfo
InterfaceAddr = MOD.InterfaceAddr
RouteInfo = MOD.RouteInfo
TcpListener = MOD.TcpListener
CmdResult = MOD.CmdResult

FIXED_NOW = datetime(2026, 12, 14, 12, 0, 0, tzinfo=timezone.utc)
SYNTHETIC_SECRET = "a1b2c3d4e5f60718293a4b5c6d7e8f90112233445566778899aabbccddeeff01"
SYNTHETIC_COMMIT = "1234567890abcdef1234567890abcdef12345678"


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def make_elf(kind: int, phdrs: list[int], *, arch: int = 62, tag: bytes = b"ELF0") -> bytes:
    elf = bytearray(64 + 56 * len(phdrs) + 16)
    elf[:7] = b"\x7fELF\x02\x01\x01"
    struct.pack_into("<HH", elf, 16, kind, arch)
    struct.pack_into("<Q", elf, 32, 64)
    struct.pack_into("<HH", elf, 54, 56, len(phdrs))
    for idx, ptype in enumerate(phdrs):
        struct.pack_into("<I", elf, 64 + idx * 56, ptype)
    elf[-len(tag):] = tag
    return bytes(elf)


def read_lf_bytes(path: Path) -> bytes:
    raw = path.read_bytes().replace(b"\r\n", b"\n")
    if not raw.endswith(b"\n"):
        raw += b"\n"
    return raw


def rewrite_haproxy_unit(side: str, raw: bytes) -> bytes:
    text = raw.decode("ascii")
    out: list[str] = []
    section: str | None = None
    env_inserted = False
    for line in text.splitlines():
        if line.startswith("[") and line.endswith("]"):
            section = line
            out.append(line)
            continue
        if section == "[Service]":
            key, sep, value = line.partition("=")
            if sep == "=" and key in MOD.HAPROXY_DIRECTIVES and value.startswith("/usr/sbin/haproxy "):
                if side == "gwlink" and not env_inserted:
                    out.append(MOD.GWLINK_LD_ENV)
                    env_inserted = True
                out.append(f"{key}={MOD.PRIVATE_HAPROXY}{value[len('/usr/sbin/haproxy'):]}")
                continue
        out.append(line)
    return ("\n".join(out) + "\n").encode("ascii")


def make_synthetic_program_zip(side: str) -> tuple[bytes, dict[str, bytes]]:
    haproxy_elf = make_elf(3, [1, 2, 3], tag=b"HAPROXY28")
    gateway_elf = make_elf(2, [1], tag=b"GATEWAYV2")
    liblua_elf = make_elf(3, [1, 2], tag=b"LIBLUA540")

    payload: dict[str, bytes] = {
        MOD.CERT_SERVICE_REL: read_lf_bytes(SYSTEMD_DIR / "frontera-cert-check@.service"),
        MOD.CERT_TIMER_REL: read_lf_bytes(SYSTEMD_DIR / "frontera-cert-check@.timer"),
        MOD.CERT_CHECK_REL: read_lf_bytes(LINKS_DIR / "check_staff_identity.py"),
        MOD.HAPROXY_REL: haproxy_elf,
    }
    if side == "gwlink":
        payload[MOD.GATEWAY_SERVICE_REL] = read_lf_bytes(SYSTEMD_DIR / "frontera-gateway.service")
        payload[MOD.GWLINK_SERVICE_REL] = rewrite_haproxy_unit(
            "gwlink", read_lf_bytes(SYSTEMD_DIR / "frontera-gwlink.service"),
        )
        payload[MOD.GATEWAY_READY_REL] = read_lf_bytes(SYSTEMD_DIR / "check_gateway_ready.py")
        payload[MOD.GATEWAY_REL] = gateway_elf
        payload[MOD.LIBLUA_REL] = liblua_elf
    else:
        payload[MOD.MPLINK_SERVICE_REL] = rewrite_haproxy_unit(
            "mplink", read_lf_bytes(SYSTEMD_DIR / "frontera-mplink.service"),
        )

    modes = MOD.PROGRAM_ALLOWLIST[side]
    files_manifest = [
        {
            "length": len(payload[name]),
            "mode": f"{modes[name]:04o}",
            "path": name,
            "sha256": sha256_hex(payload[name]),
            "source": f"synthetic:{name}",
        }
        for name in sorted(modes)
    ]
    inputs = {
        "kit.zip": "1" * 64,
        "haproxy_2.8.30-0ubuntu0.24.04.2_amd64.deb": "2" * 64,
    }
    if side == "gwlink":
        inputs["liblua5.4-0_5.4.6-3build2_amd64.deb"] = "3" * 64
    manifest = {
        "arch": "amd64",
        "distro": "ubuntu-24.04",
        "files": files_manifest,
        "format": 1,
        "inputs": inputs,
        "side": side,
        "source_commit": SYNTHETIC_COMMIT,
    }
    payload[MOD.MANIFEST_NAME] = (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode("ascii")

    buf = io.BytesIO()
    full_modes = modes | {MOD.MANIFEST_NAME: 0o644}
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_STORED, allowZip64=False) as archive:
        for name in sorted(full_modes):
            info = zipfile.ZipInfo(name, date_time=MOD.ZIP_DATE)
            info.create_system = 3
            info.external_attr = (stat.S_IFREG | full_modes[name]) << 16
            archive.writestr(info, payload[name])
    return buf.getvalue(), payload


def _issue_synthetic_side_pki(kind: str, now: datetime) -> dict[str, Any]:
    mode = MOD.MODES_BY_KIND[kind]
    first = now - timedelta(days=1)
    last = first + timedelta(days=90)
    eku = ExtendedKeyUsageOID.SERVER_AUTH if kind == "server" else ExtendedKeyUsageOID.CLIENT_AUTH

    root_key = ec.generate_private_key(ec.SECP256R1())
    root_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, f"Frontera pilot {mode} issuer")])
    root_cert = (
        x509.CertificateBuilder()
        .subject_name(root_name)
        .issuer_name(root_name)
        .public_key(root_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(first)
        .not_valid_after(last)
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(
            x509.KeyUsage(False, False, False, False, False, True, True, False, False),
            critical=True,
        )
        .add_extension(x509.ExtendedKeyUsage([eku]), critical=False)
        .sign(root_key, hashes.SHA256())
    )
    root_pem = root_cert.public_bytes(serialization.Encoding.PEM)
    root_pin = root_cert.fingerprint(hashes.SHA256()).hex()

    leaves_obj: list[dict[str, str]] = []
    leaf_pems: dict[str, bytes] = {}
    leaf_pins: dict[str, str] = {}
    for role in MOD.ROLES:
        stem = f"{role}-{kind}"
        leaf_key = ec.generate_private_key(ec.SECP256R1())
        builder = (
            x509.CertificateBuilder()
            .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, stem)]))
            .issuer_name(root_name)
            .public_key(leaf_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(first)
            .not_valid_after(last)
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(
                x509.KeyUsage(True, False, False, False, False, False, False, False, False),
                critical=True,
            )
            .add_extension(x509.ExtendedKeyUsage([eku]), critical=False)
        )
        if kind == "server":
            builder = builder.add_extension(
                x509.SubjectAlternativeName([x509.DNSName(MOD.SERVER_NAMES[role])]),
                critical=False,
            )
        leaf_cert = builder.sign(root_key, hashes.SHA256())
        cert_pem = leaf_cert.public_bytes(serialization.Encoding.PEM)
        key_pem = leaf_key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption(),
        )
        pin = leaf_cert.fingerprint(hashes.SHA256()).hex()
        leaf_pems[role] = cert_pem + key_pem
        leaf_pins[role] = pin
        leaves_obj.append({"der_sha256": pin, "pem": cert_pem.decode("ascii"), "stem": stem})

    receipt_obj = {
        "leaves": leaves_obj,
        "mode": mode,
        "root": {"der_sha256": root_pin, "pem": root_pem.decode("ascii")},
    }
    receipt_bytes = (json.dumps(receipt_obj, indent=2, sort_keys=True, ensure_ascii=True) + "\n").encode("ascii")
    return {
        "receipt_obj": receipt_obj,
        "receipt_bytes": receipt_bytes,
        "receipt_sha256": sha256_hex(receipt_bytes),
        "root_pem": root_pem,
        "root_pin": root_pin,
        "leaf_pems": leaf_pems,
        "leaf_pins": leaf_pins,
    }


def _render_template(template_name: str, values: dict[str, str]) -> bytes:
    raw = read_lf_bytes(LINKS_DIR / template_name).decode("ascii")
    rendered = re.sub(r"@([A-Z0-9_]+)@", lambda m: values[m.group(1)], raw)
    assert "@" not in rendered
    return rendered.encode("ascii")


def make_synthetic_fixture_bundle(now: datetime = FIXED_NOW) -> dict[str, Any]:
    gw_pki = _issue_synthetic_side_pki("server", now)
    mp_pki = _issue_synthetic_side_pki("client", now)

    links = {
        "gateway_ip": "100.64.10.20",
        "gateway_tls_dir": "/etc/frontera-v2/gwlink/tls",
        "host_ingress_port": 18440,
        "milepost_tls_dir": "/etc/frontera-v2/mplink/tls",
        "roles": {
            "admin": {
                "client_sha256": mp_pki["leaf_pins"]["admin"],
                "gateway_port": 18441,
                "local_port": 18442,
                "server_name": "admin.frontera.internal",
            },
            "staff": {
                "client_sha256": mp_pki["leaf_pins"]["staff"],
                "gateway_port": 18443,
                "local_port": 18444,
                "server_name": "staff.frontera.internal",
            },
        },
    }
    config = {
        "admin_listen": "127.0.0.1:18451",
        "agent_id": 3,
        "client_id": 2,
        "host_listen": "127.0.0.1:18453",
        "host_socket_target": "wss://host.example.com",
        "secret_file": MOD.GATEWAY_SECRET_PATH,
        "staff_user_id": 4,
        "tenant_id": 1,
        "viewer_listen": "127.0.0.1:18452",
        "viewer_origin": "https://portal.example.com",
    }
    links_bytes = (json.dumps(links, indent=2, sort_keys=True) + "\n").encode("ascii")
    config_bytes = (json.dumps(config, indent=2, sort_keys=True) + "\n").encode("ascii")

    tpl_values = {
        "GATEWAY_IP": links["gateway_ip"],
        "GATEWAY_TLS_DIR": links["gateway_tls_dir"],
        "MILEPOST_TLS_DIR": links["milepost_tls_dir"],
        "HOST_INGRESS_PORT": str(links["host_ingress_port"]),
        "ADMIN_GATEWAY_PORT": str(links["roles"]["admin"]["gateway_port"]),
        "ADMIN_LOCAL_PORT": str(links["roles"]["admin"]["local_port"]),
        "ADMIN_SERVER_NAME": "admin.frontera.internal",
        "ADMIN_CLIENT_PINS": mp_pki["leaf_pins"]["admin"],
        "STAFF_GATEWAY_PORT": str(links["roles"]["staff"]["gateway_port"]),
        "STAFF_LOCAL_PORT": str(links["roles"]["staff"]["local_port"]),
        "STAFF_SERVER_NAME": "staff.frontera.internal",
        "STAFF_CLIENT_PINS": mp_pki["leaf_pins"]["staff"],
        "ADMIN_GO_ADDR": config["admin_listen"],
        "VIEWER_GO_ADDR": config["viewer_listen"],
        "HOST_GO_ADDR": config["host_listen"],
        "VIEWER_HOST": "portal.example.com",
        "VIEWER_ORIGIN": config["viewer_origin"],
        "HOST_ORIGIN": MOD.HOST_ORIGIN,
        "HOST_TARGET_HOST": "host.example.com",
    }

    input_hashes = {
        "config_sha256": sha256_hex(config_bytes),
        "gateway_receipt_sha256": gw_pki["receipt_sha256"],
        "links_sha256": sha256_hex(links_bytes),
        "milepost_receipt_sha256": mp_pki["receipt_sha256"],
    }

    sides_data: dict[str, dict[str, Any]] = {}
    for side in MOD.SIDES:
        spec = MOD.SIDE_SPECS[side]
        prog_zip, _ = make_synthetic_program_zip(side)
        local_pki, peer_pki = (gw_pki, mp_pki) if side == "gwlink" else (mp_pki, gw_pki)
        haproxy_bytes = _render_template("gateway-v2.cfg.in" if side == "gwlink" else "milepost-v2.cfg.in", tpl_values)
        inventory_obj = {
            "active_local_batch": "current",
            "batches": {"current": {"local": local_pki["receipt_obj"], "peer": peer_pki["receipt_obj"]}},
            "config_sha256": sha256_hex(haproxy_bytes),
            "side": side,
            "tls_dir": spec["tls_dir"],
        }
        inventory_bytes = (json.dumps(inventory_obj, indent=2, sort_keys=True, ensure_ascii=True) + "\n").encode("ascii")

        prep_files: dict[str, bytes] = {
            "haproxy.cfg": haproxy_bytes,
            "identity-inventory.json": inventory_bytes,
            f"tls/{spec['peer_ca']}": peer_pki["root_pem"],
            f"tls/admin-{spec['kind']}.pem": local_pki["leaf_pems"]["admin"],
            f"tls/staff-{spec['kind']}.pem": local_pki["leaf_pems"]["staff"],
        }
        if spec["has_apache"]:
            prep_files["apache-v2.conf"] = _render_template("apache-v2.conf.in", tpl_values)

        manifest_obj = {
            "files": [
                {"length": len(prep_files[p]), "mode": "0600", "path": p, "sha256": sha256_hex(prep_files[p])}
                for p in sorted(prep_files)
            ],
            "format": 1,
            "inputs": dict(input_hashes),
            "pins": {
                "gateway_leaves": {f"{r}-server": gw_pki["leaf_pins"][r] for r in MOD.ROLES},
                "gateway_root_sha256": gw_pki["root_pin"],
                "milepost_leaves": {f"{r}-client": mp_pki["leaf_pins"][r] for r in MOD.ROLES},
                "milepost_root_sha256": mp_pki["root_pin"],
            },
            "side": side,
            "tls_dir": spec["tls_dir"],
            "tool": "prepare_links.py",
        }
        manifest_bytes = (json.dumps(manifest_obj, indent=2, sort_keys=True, ensure_ascii=True) + "\n").encode("ascii")
        prep_files[MOD.MANIFEST_NAME] = manifest_bytes

        sides_data[side] = {
            "program_zip": prog_zip,
            "program_zip_sha256": sha256_hex(prog_zip),
            "prepared_files": prep_files,
            "prepared_manifest_sha256": sha256_hex(manifest_bytes),
        }

    return {
        "gw_pki": gw_pki,
        "mp_pki": mp_pki,
        "links": links,
        "config": config,
        "links_bytes": links_bytes,
        "links_sha256": sha256_hex(links_bytes),
        "config_bytes": config_bytes,
        "config_sha256": sha256_hex(config_bytes),
        "secret_bytes": (SYNTHETIC_SECRET + "\n").encode("ascii"),
        "sides": sides_data,
    }


# ---------------------------------------------------------------------------
# Mock OS adapter backed by real TemporaryDirectory files
# ---------------------------------------------------------------------------

class _Handle:
    def __init__(self, vpath: str, real_path: Path, *, is_dir: bool, real_fd: int | None = None) -> None:
        self.vpath = vpath
        self.real_path = real_path
        self.is_dir = is_dir
        self.real_fd = real_fd
        self.holds_lock = False
        self.closed = False


class MockOSAdapter:
    """Faithful mocked Linux OS adapter backed by real temp files on disk."""

    def __init__(self, root: Path, *, side: str, hostname: str) -> None:
        self.root = root.resolve()
        self.side = side
        self.host_name = hostname
        self.etc_hostname: str | None = hostname
        self.sys_platform = "linux"
        self.machine = "x86_64"
        self.py_version = (3, 12, 3)
        self.py_isolated = True
        self.ids = (0, 0, 0, 0)
        self.pid = 4242
        self.umask_value = 0o022
        self.os_release_bytes = b'ID=ubuntu\nVERSION_ID="24.04"\n'
        self.now = FIXED_NOW
        self.bootstrap_path = "/root/install_site.py"
        self.clock_synced = True
        self.disk_free: dict[str, tuple[int, int]] = {
            "/etc": (2 * 1024**3, 100000),
            "/usr/local": (2 * 1024**3, 100000),
            "/var/lib": (2 * 1024**3, 100000),
            "/run": (512 * 1024**2, 100000),
        }

        self._next_vfd = 1000
        self._token_seq = 0
        self._next_sys_id = 990
        self._handles: dict[int, _Handle] = {}
        self.meta: dict[tuple[int, int], tuple[int, int, int, int]] = {}
        self.symlinks: dict[str, str] = {}
        self.nlink_override: dict[str, int] = {}
        self.held_locks: set[str] = set()
        self.fsynced_paths: list[str] = []

        self.passwd: dict[str, PasswdEntry] = {
            "root": PasswdEntry("root", 0, 0, "/root", "/bin/bash"),
            "operator": PasswdEntry("operator", 1000, 1000, "/home/operator", "/bin/bash"),
        }
        self.groups: dict[str, GroupEntry] = {
            "root": GroupEntry("root", 0, ()),
            "operator": GroupEntry("operator", 1000, ()),
        }
        self.account_locked: dict[str, bool] = {}
        self.account_locked_error: dict[str, str] = {}
        self.processes: list[ProcessInfo] = [
            ProcessInfo(pid=1, ppid=0, uids=(0,), gids=(0,), exe="/lib/systemd/systemd", cmdline=("/sbin/init",), comm="systemd"),
            ProcessInfo(pid=4242, ppid=1, uids=(0,), gids=(0,), exe="/usr/bin/python3.12", cmdline=("python3", "-IB", "/root/install_site.py"), comm="python3.12"),
        ]
        self.list_processes_error: str | None = None

        if side == "gwlink":
            self.ifaces = [
                InterfaceAddr("lo", "127.0.0.1", "UNKNOWN"),
                InterfaceAddr("tailscale0", "100.64.10.20", "UNKNOWN"),
            ]
            self.route_map: dict[str, RouteInfo | None] = {}
        else:
            self.ifaces = [
                InterfaceAddr("lo", "127.0.0.1", "UNKNOWN"),
                InterfaceAddr("tailscale0", "100.64.10.30", "UNKNOWN"),
            ]
            self.route_map = {"100.64.10.20": RouteInfo(dev="tailscale0", src="100.64.10.30")}

        self.tcp_listeners: list[TcpListener] = []

        # Systemd simulated state (updated by daemon-reload)
        self.loaded_unit_files: dict[str, str] = {}
        self.extra_units_output = b""
        self.extra_unit_files: dict[str, str] = {}
        self.extra_timers_output = b""
        self.extra_jobs_output = b""
        self.show_overrides: dict[str, dict[str, str]] = {}
        self.systemctl_returncode_overrides: dict[str, int] = {}
        self.user_managers: dict[int, dict[str, Any]] = {1000: {}}
        self.user_manager_discovery_error: str | None = None
        self.analyze_result: CmdResult | None = None
        self.python_crypto_result = CmdResult(0, b"", b"")
        self.dynamic_deps_override: Callable[[str, str | None], CmdResult] | None = None
        self.identity_check_result: CmdResult | None = None
        self.haproxy_check_result: CmdResult | None = None
        self.gateway_check_result: CmdResult | None = None
        self.daemon_reload_returncode = 0

        # Call log & fault injection hooks
        self.calls: list[tuple[str, Any]] = []
        self.hooks: dict[str, Callable[..., None]] = {}

        # Bootstrap basic Linux hierarchy inside tmp root
        for d in (
            "/etc",
            "/etc/systemd",
            "/etc/systemd/system",
            "/etc/apache2",
            "/etc/apache2/conf-enabled",
            "/etc/apache2/sites-enabled",
            "/usr",
            "/usr/local",
            "/usr/local/libexec",
            "/usr/lib",
            "/usr/lib/systemd",
            "/usr/lib/systemd/system",
            "/var",
            "/var/lib",
            "/run",
            "/run/systemd",
            "/run/systemd/system",
            "/run/user",
            "/root",
            "/staging",
        ):
            self.put_dir(d, uid=0, gid=0, mode=0o755)
        self.put_dir("/run/user/1000", uid=1000, gid=1000, mode=0o700)
        self.put_dir("/root", uid=0, gid=0, mode=0o700)
        self.put_file(self.bootstrap_path, INSTALL_SCRIPT.read_bytes(), uid=0, gid=0, mode=0o700)

    def _norm(self, vpath: str) -> str:
        if vpath == "/":
            return "/"
        return "/" + "/".join(p for p in vpath.split("/") if p)

    def _join(self, parent_vpath: str, name: str) -> str:
        return f"/{name}" if parent_vpath == "/" else f"{parent_vpath}/{name}"

    def _to_real(self, vpath: str) -> Path:
        norm = self._norm(vpath)
        if norm == "/":
            return self.root
        return self.root.joinpath(*norm.lstrip("/").split("/"))

    def put_dir(self, vpath: str, *, uid: int = 0, gid: int = 0, mode: int = 0o755) -> Path:
        real = self._to_real(vpath)
        real.mkdir(parents=True, exist_ok=True)
        st = os.lstat(real)
        self.meta[(st.st_dev, st.st_ino)] = (uid, gid, mode, 0)
        return real

    def put_file(self, vpath: str, data: bytes, *, uid: int = 0, gid: int = 0, mode: int = 0o644) -> Path:
        real = self._to_real(vpath)
        real.parent.mkdir(parents=True, exist_ok=True)
        real.write_bytes(data)
        st = os.lstat(real)
        self.meta[(st.st_dev, st.st_ino)] = (uid, gid, mode, 0)
        return real

    def put_symlink(self, vpath: str, target: str) -> None:
        self.symlinks[self._norm(vpath)] = target

    def set_meta(self, vpath: str, *, uid: int | None = None, gid: int | None = None, mode: int | None = None) -> None:
        st = os.lstat(self._to_real(vpath))
        cur_uid, cur_gid, cur_mode, bump = self.meta.get(
            (st.st_dev, st.st_ino),
            (0, 0, 0o755 if stat.S_ISDIR(st.st_mode) else 0o644, 0),
        )
        self.meta[(st.st_dev, st.st_ino)] = (
            cur_uid if uid is None else uid,
            cur_gid if gid is None else gid,
            cur_mode if mode is None else mode,
            bump + 1,
        )

    def _stat_real(self, vpath: str, st: os.stat_result) -> StatInfo:
        default_mode = 0o755 if stat.S_ISDIR(st.st_mode) else 0o644
        uid, gid, mode_bits, bump = self.meta.get((st.st_dev, st.st_ino), (0, 0, default_mode, 0))
        return StatInfo(
            st_dev=st.st_dev,
            st_ino=st.st_ino,
            st_mode=stat.S_IFMT(st.st_mode) | mode_bits,
            st_uid=uid,
            st_gid=gid,
            st_nlink=self.nlink_override.get(self._norm(vpath), st.st_nlink),
            st_size=st.st_size,
            st_mtime_ns=st.st_mtime_ns,
            st_ctime_ns=st.st_ctime_ns + bump,
        )

    def _fire(self, event: str, *args: Any) -> None:
        hook = self.hooks.get(event)
        if hook is not None:
            hook(*args)

    def _alloc_vfd(self, handle: _Handle) -> int:
        vfd = self._next_vfd
        self._next_vfd += 1
        self._handles[vfd] = handle
        return vfd

    # --- Runtime / host methods ---

    def platform_system(self) -> str:
        return self.sys_platform

    def platform_machine(self) -> str:
        return self.machine

    def python_version_info(self) -> tuple[int, ...]:
        return self.py_version

    def python_isolated_no_bytecode(self) -> bool:
        return self.py_isolated

    def current_ids(self) -> tuple[int, int, int, int]:
        return self.ids

    def current_pid(self) -> int:
        return self.pid

    def set_umask(self, mask: int) -> None:
        self.umask_value = mask

    def hostname(self) -> tuple[str, str | None]:
        return (self.host_name, self.etc_hostname)

    def os_release(self) -> bytes:
        return self.os_release_bytes

    def now_utc(self) -> datetime:
        return self.now

    def bootstrap_script_path(self) -> str:
        return self.bootstrap_path

    def random_token(self, nbytes: int = 12) -> str:
        self._token_seq += 1
        return f"{self._token_seq:0{nbytes * 2}x}"

    # --- Filesystem primitives ---

    def open_root_dir(self) -> int:
        st = os.lstat(self.root)
        self.meta.setdefault((st.st_dev, st.st_ino), (0, 0, 0o755, 0))
        return self._alloc_vfd(_Handle("/", self.root, is_dir=True))

    def open_dir(self, parent_fd: int, name: str) -> int:
        parent = self._handles[parent_fd]
        vpath = self._join(parent.vpath, name)
        if vpath in self.symlinks:
            raise OSError(errno.ELOOP, "symlink refused")
        real = parent.real_path / name
        st = os.lstat(real)
        if not stat.S_ISDIR(st.st_mode):
            raise NotADirectoryError(vpath)
        return self._alloc_vfd(_Handle(vpath, real, is_dir=True))

    def open_file_read(self, parent_fd: int, name: str) -> int:
        parent = self._handles[parent_fd]
        vpath = self._join(parent.vpath, name)
        if vpath in self.symlinks:
            raise OSError(errno.ELOOP, "symlink refused")
        real = parent.real_path / name
        if real.is_dir():
            raise IsADirectoryError(vpath)
        real_fd = os.open(real, os.O_RDONLY | getattr(os, "O_BINARY", 0))
        return self._alloc_vfd(_Handle(vpath, real, is_dir=False, real_fd=real_fd))

    def open_file_create_excl(self, parent_fd: int, name: str, mode: int = 0o000) -> int:
        parent = self._handles[parent_fd]
        vpath = self._join(parent.vpath, name)
        self._fire("before_create_file", vpath)
        if vpath in self.symlinks:
            raise FileExistsError(vpath)
        real = parent.real_path / name
        real_fd = os.open(real, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), 0o600)
        st = os.fstat(real_fd)
        self.meta[(st.st_dev, st.st_ino)] = (0, 0, mode, 0)
        vfd = self._alloc_vfd(_Handle(vpath, real, is_dir=False, real_fd=real_fd))
        try:
            self._fire("after_create_file", vpath, vfd)
        except BaseException:
            self.close_fd(vfd)
            raise
        return vfd

    def open_file_append(self, parent_fd: int, name: str) -> int:
        parent = self._handles[parent_fd]
        vpath = self._join(parent.vpath, name)
        if vpath in self.symlinks:
            raise OSError(errno.ELOOP, "symlink refused")
        real = parent.real_path / name
        if not real.exists():
            raise FileNotFoundError(vpath)
        if real.is_dir():
            raise IsADirectoryError(vpath)
        real_fd = os.open(real, os.O_WRONLY | os.O_APPEND | getattr(os, "O_BINARY", 0))
        return self._alloc_vfd(_Handle(vpath, real, is_dir=False, real_fd=real_fd))

    def link_noreplace(self, parent_fd: int, src_name: str, dst_name: str) -> None:
        parent = self._handles[parent_fd]
        src_vpath = self._join(parent.vpath, src_name)
        dst_vpath = self._join(parent.vpath, dst_name)
        self._fire("before_link_file", dst_vpath, src_vpath)
        if src_vpath in self.symlinks:
            raise OSError(errno.ELOOP, "symlink refused")
        if dst_vpath in self.symlinks:
            raise FileExistsError(dst_vpath)
        src_real = parent.real_path / src_name
        dst_real = parent.real_path / dst_name
        if dst_real.exists() or dst_real.is_symlink():
            raise FileExistsError(dst_vpath)
        os.link(src_real, dst_real)
        st = os.lstat(dst_real)
        if (st.st_dev, st.st_ino) in self.meta:
            uid, gid, mode, bump = self.meta[(st.st_dev, st.st_ino)]
            self.meta[(st.st_dev, st.st_ino)] = (uid, gid, mode, bump + 1)
        self._fire("after_link_file", dst_vpath, src_vpath)

    def open_lock_file(self, parent_fd: int, name: str) -> int:
        parent = self._handles[parent_fd]
        vpath = self._join(parent.vpath, name)
        if vpath in self.symlinks:
            raise OSError(errno.ELOOP, "symlink refused")
        real = parent.real_path / name
        real_fd = os.open(real, os.O_RDWR | os.O_CREAT | getattr(os, "O_BINARY", 0), 0o600)
        st = os.fstat(real_fd)
        self.meta.setdefault((st.st_dev, st.st_ino), (0, 0, 0o600, 0))
        return self._alloc_vfd(_Handle(vpath, real, is_dir=False, real_fd=real_fd))

    def flock_exclusive_nb(self, fd: int) -> None:
        handle = self._handles[fd]
        if handle.vpath in self.held_locks:
            raise BlockingIOError("lock held")
        self.held_locks.add(handle.vpath)
        handle.holds_lock = True

    def close_fd(self, fd: int) -> None:
        handle = self._handles.pop(fd, None)
        if handle is None or handle.closed:
            return
        handle.closed = True
        if handle.holds_lock:
            self.held_locks.discard(handle.vpath)
        if handle.real_fd is not None:
            os.close(handle.real_fd)

    def read_all_bounded(self, fd: int, limit: int) -> bytes:
        handle = self._handles[fd]
        assert handle.real_fd is not None
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(handle.real_fd, min(65536, limit + 1 - total))
            if not chunk:
                break
            total += len(chunk)
            MOD.require(total <= limit, "file exceeds maximum byte bound")
            chunks.append(chunk)
        return b"".join(chunks)

    def write_all(self, fd: int, data: bytes) -> None:
        handle = self._handles[fd]
        assert handle.real_fd is not None
        self._fire("before_write", handle.vpath, data)
        view = memoryview(data)
        written = 0
        while written < len(view):
            written += os.write(handle.real_fd, view[written:])
        self._fire("after_write", handle.vpath, data)

    def fsync_fd(self, fd: int) -> None:
        handle = self._handles[fd]
        self.fsynced_paths.append(handle.vpath)
        if handle.real_fd is not None:
            os.fsync(handle.real_fd)

    def fstat(self, fd: int) -> StatInfo:
        handle = self._handles[fd]
        st = os.fstat(handle.real_fd) if handle.real_fd is not None else os.lstat(handle.real_path)
        return self._stat_real(handle.vpath, st)

    def lstat(self, parent_fd: int, name: str) -> StatInfo:
        parent = self._handles[parent_fd]
        vpath = self._join(parent.vpath, name)
        if vpath in self.symlinks:
            target = self.symlinks[vpath]
            return StatInfo(1, abs(hash(vpath)) % 10**9, stat.S_IFLNK | 0o777, 0, 0, 1, len(target), 0, 0)
        return self._stat_real(vpath, os.lstat(parent.real_path / name))

    def fchmod(self, fd: int, mode: int) -> None:
        handle = self._handles[fd]
        st = os.fstat(handle.real_fd) if handle.real_fd is not None else os.lstat(handle.real_path)
        uid, gid, _, bump = self.meta.get((st.st_dev, st.st_ino), (0, 0, mode, 0))
        self.meta[(st.st_dev, st.st_ino)] = (uid, gid, mode, bump + 1)

    def fchown(self, fd: int, uid: int, gid: int) -> None:
        handle = self._handles[fd]
        st = os.fstat(handle.real_fd) if handle.real_fd is not None else os.lstat(handle.real_path)
        _, _, mode, bump = self.meta.get((st.st_dev, st.st_ino), (uid, gid, 0o600, 0))
        self.meta[(st.st_dev, st.st_ino)] = (uid, gid, mode, bump + 1)

    def mkdir(self, parent_fd: int, name: str, mode: int = 0o700) -> None:
        parent = self._handles[parent_fd]
        vpath = self._join(parent.vpath, name)
        self._fire("before_mkdir", vpath)
        if vpath in self.symlinks:
            raise FileExistsError(vpath)
        real = parent.real_path / name
        os.mkdir(real)
        st = os.lstat(real)
        self.meta[(st.st_dev, st.st_ino)] = (0, 0, mode, 0)
        self._fire("after_mkdir", vpath)

    def listdir(self, dir_fd: int) -> list[str]:
        handle = self._handles[dir_fd]
        names = set(os.listdir(handle.real_path))
        prefix = "/" if handle.vpath == "/" else handle.vpath + "/"
        for sym in self.symlinks:
            if sym.startswith(prefix):
                rem = sym[len(prefix):]
                if "/" not in rem and rem:
                    names.add(rem)
        return sorted(names)

    def unlink(self, parent_fd: int, name: str) -> None:
        parent = self._handles[parent_fd]
        vpath = self._join(parent.vpath, name)
        self._fire("before_unlink", vpath)
        if vpath in self.symlinks:
            del self.symlinks[vpath]
            return
        os.unlink(parent.real_path / name)

    def rmdir(self, parent_fd: int, name: str) -> None:
        parent = self._handles[parent_fd]
        vpath = self._join(parent.vpath, name)
        prefix = vpath + "/"
        if any(sym.startswith(prefix) for sym in self.symlinks):
            raise OSError(errno.ENOTEMPTY, "directory not empty")
        os.rmdir(parent.real_path / name)

    def readlink(self, parent_fd: int, name: str) -> str:
        parent = self._handles[parent_fd]
        vpath = self._join(parent.vpath, name)
        if vpath in self.symlinks:
            return self.symlinks[vpath]
        return os.readlink(parent.real_path / name)

    def statvfs_free(self, path: str) -> tuple[int, int]:
        return self.disk_free[path]

    # --- Accounts & processes ---

    def list_passwd(self) -> list[PasswdEntry]:
        return list(self.passwd.values())

    def list_groups(self) -> list[GroupEntry]:
        return list(self.groups.values())

    def is_account_locked(self, name: str) -> bool:
        MOD.require(name in MOD.ALL_MANAGED_ACCOUNTS, "disallowed account lock status query")
        self.calls.append(("is_account_locked", name))
        if name in self.account_locked_error:
            raise InstallError(self.account_locked_error[name])
        MOD.require(name in self.account_locked, f"cannot inspect account lock status for {name}")
        return bool(self.account_locked[name])

    def create_system_group(self, name: str) -> None:
        self._fire("before_create_group", name)
        MOD.require(name not in self.groups, f"group exists: {name}")
        gid = self._next_sys_id
        self._next_sys_id -= 1
        self.groups[name] = GroupEntry(name, gid, ())
        self.calls.append(("groupadd", name))
        self._fire("after_create_group", name)

    def create_system_user(self, name: str, group: str) -> None:
        self._fire("before_create_user", name)
        MOD.require(name not in self.passwd and group in self.groups, f"useradd error: {name}")
        uid = self.groups[group].gid
        self.passwd[name] = PasswdEntry(name, uid, self.groups[group].gid, "/nonexistent", MOD.SYSTEM_NOLOGIN)
        self.account_locked[name] = True
        self.calls.append(("useradd", (name, group)))
        self._fire("after_create_user", name)

    def delete_user(self, name: str) -> None:
        MOD.require(name in self.passwd, f"userdel missing: {name}")
        del self.passwd[name]
        self.account_locked.pop(name, None)
        self.calls.append(("userdel", name))

    def delete_group(self, name: str) -> None:
        MOD.require(name in self.groups, f"groupdel missing: {name}")
        del self.groups[name]
        self.calls.append(("groupdel", name))

    def list_processes(
        self,
        *,
        target_uids: frozenset[int] = frozenset(),
        target_gids: frozenset[int] = frozenset(),
    ) -> list[ProcessInfo]:
        self.calls.append(("list_processes", (frozenset(target_uids), frozenset(target_gids))))
        if self.list_processes_error is not None:
            raise InstallError(self.list_processes_error)
        by_pid = {p.pid: p.ppid for p in self.processes}
        ancestors: set[int] = set()
        cur = self.pid
        while cur > 1 and cur not in ancestors:
            ancestors.add(cur)
            cur = by_pid.get(cur, 0)
        matched: list[ProcessInfo] = []
        for p in self.processes:
            if p.pid in ancestors:
                continue
            uid_match = bool(target_uids and any(u in target_uids for u in p.uids))
            gid_match = bool(target_gids and any(g in target_gids for g in p.gids))
            cgroup_match = MOD._cgroup_has_frontera_unit(p.cgroup)
            exe_match = MOD._is_frontera_exe_or_comm(p.exe, p.comm)
            if uid_match or gid_match or cgroup_match or exe_match:
                matched.append(
                    ProcessInfo(
                        pid=p.pid,
                        ppid=p.ppid,
                        uids=p.uids,
                        gids=p.gids,
                        exe=p.exe,
                        cmdline=(),
                        cgroup=p.cgroup,
                        comm=p.comm,
                    )
                )
        return matched

    # --- Network & clock ---

    def list_ipv4_interfaces(self) -> list[InterfaceAddr]:
        return list(self.ifaces)

    def route_get_ipv4(self, target_ip: str) -> RouteInfo | None:
        return self.route_map.get(target_ip)

    def list_tcp_listeners(self) -> list[TcpListener]:
        return list(self.tcp_listeners)

    def check_clock_synchronized(self) -> bool:
        return self.clock_synced

    # --- Dependency checks ---

    def check_python_cryptography(self) -> CmdResult:
        self.calls.append(("python_crypto", None))
        return self.python_crypto_result

    def check_dynamic_deps(self, binary_path: str, ld_library_path: str | None) -> CmdResult:
        self.calls.append(("dynamic_deps", (binary_path, ld_library_path)))
        if self.dynamic_deps_override is not None:
            return self.dynamic_deps_override(binary_path, ld_library_path)
        if ld_library_path is not None:
            lua_line = f"\tliblua5.4.so.0 => {ld_library_path}/liblua5.4.so.0 (0x00007f0000001000)\n"
        else:
            lua_line = "\tliblua5.4.so.0 => /lib/x86_64-linux-gnu/liblua5.4.so.0 (0x00007f0000001000)\n"
        stdout = (
            "\tlinux-vdso.so.1 (0x00007fff00000000)\n"
            "\tlibssl.so.3 => /lib/x86_64-linux-gnu/libssl.so.3 (0x00007f0000002000)\n"
            "\tlibcrypto.so.3 => /lib/x86_64-linux-gnu/libcrypto.so.3 (0x00007f0000003000)\n"
            + lua_line
            + "\tlibc.so.6 => /lib/x86_64-linux-gnu/libc.so.6 (0x00007f0000004000)\n"
            "\t/lib64/ld-linux-x86-64.so.2 (0x00007f0000005000)\n"
        ).encode("ascii")
        return CmdResult(0, stdout, b"")

    # --- Systemd simulation ---

    def _reload_systemd_from_disk(self) -> None:
        etc_sys = self._to_real(MOD.SYSTEMD_DIR)
        loaded: dict[str, str] = {}
        if etc_sys.is_dir():
            for entry in sorted(os.listdir(etc_sys)):
                if entry.startswith("frontera") and (etc_sys / entry).is_file():
                    text = (etc_sys / entry).read_text(encoding="ascii", errors="replace")
                    loaded[entry] = "disabled" if "[Install]" in text else "static"
        self.loaded_unit_files = loaded

    def run_systemctl(self, args: list[str]) -> CmdResult:
        MOD.require(bool(args) and args[0] in MOD.ALLOWED_SYSTEMCTL_VERBS, "disallowed systemctl verb")
        self.calls.append(("systemctl", tuple(args)))
        verb = args[0]
        if verb in self.systemctl_returncode_overrides and self.systemctl_returncode_overrides[verb] != 0:
            return CmdResult(self.systemctl_returncode_overrides[verb], b"", b"systemctl error\n")
        if verb == "daemon-reload":
            self._fire("before_daemon_reload")
            if self.daemon_reload_returncode != 0:
                return CmdResult(self.daemon_reload_returncode, b"", b"reload error\n")
            self._reload_systemd_from_disk()
            return CmdResult(0, b"", b"")
        if verb == "list-units":
            if args and args[-1] == "user@*.service":
                lines = [f"user@{uid}.service loaded active running User Manager for UID {uid}\n" for uid in sorted(self.user_managers)]
                return CmdResult(0, "".join(lines).encode("ascii"), b"")
            return CmdResult(0, self.extra_units_output, b"")
        if verb == "list-unit-files":
            merged = dict(self.loaded_unit_files)
            merged.update(self.extra_unit_files)
            lines = [f"{name} {state} disabled\n" for name, state in sorted(merged.items())]
            return CmdResult(0, "".join(lines).encode("ascii"), b"")
        if verb == "list-timers":
            return CmdResult(0, self.extra_timers_output, b"")
        if verb == "list-jobs":
            return CmdResult(0, self.extra_jobs_output, b"")
        if verb == "show":
            unit = args[1]
            merged = dict(self.loaded_unit_files)
            merged.update(self.extra_unit_files)
            if unit in merged:
                props = {
                    "LoadState": "loaded",
                    "ActiveState": "inactive",
                    "SubState": "dead",
                    "UnitFileState": merged[unit],
                    "FragmentPath": f"/etc/systemd/system/{unit}",
                    "DropInPaths": "",
                    "Names": unit,
                    "MainPID": "0",
                }
            elif "@" in unit:
                tmpl = unit.split("@", 1)[0] + "@." + unit.rsplit(".", 1)[1]
                if tmpl in merged:
                    props = {
                        "LoadState": "loaded",
                        "ActiveState": "inactive",
                        "SubState": "dead",
                        "UnitFileState": merged[tmpl],
                        "FragmentPath": f"/etc/systemd/system/{tmpl}",
                        "DropInPaths": "",
                        "Names": unit,
                        "MainPID": "0",
                    }
                else:
                    props = {
                        "LoadState": "not-found",
                        "ActiveState": "inactive",
                        "SubState": "dead",
                        "UnitFileState": "",
                        "FragmentPath": "",
                        "DropInPaths": "",
                        "Names": unit,
                        "MainPID": "0",
                    }
            else:
                props = {
                    "LoadState": "not-found",
                    "ActiveState": "inactive",
                    "SubState": "dead",
                    "UnitFileState": "",
                    "FragmentPath": "",
                    "DropInPaths": "",
                    "Names": unit,
                    "MainPID": "0",
                }
            if unit in self.show_overrides:
                props.update(self.show_overrides[unit])
            out = "".join(f"{k}={v}\n" for k, v in props.items()).encode("ascii")
            return CmdResult(0, out, b"")
        return CmdResult(1, b"", b"unknown verb\n")

    def list_systemd_user_managers(self) -> list[int]:
        self.calls.append(("list_user_managers", None))
        if self.user_manager_discovery_error is not None:
            raise InstallError(self.user_manager_discovery_error)
        return sorted(self.user_managers)

    def run_user_systemctl(self, uid: int, args: list[str]) -> CmdResult:
        MOD.require(type(uid) is int and uid >= 0, "invalid user manager uid")
        MOD.require(bool(args) and args[0] in MOD.ALLOWED_USER_SYSTEMCTL_VERBS, "disallowed user systemctl verb")
        self.calls.append(("user_systemctl", (uid, tuple(args))))
        self._fire("user_systemctl", uid, tuple(args))
        cfg = self.user_managers.get(uid)
        if cfg is None:
            return CmdResult(1, b"", b"Failed to connect to bus\n")
        if cfg.get("returncode", 0) != 0:
            return CmdResult(cfg["returncode"], b"", b"user manager error\n")
        verb = args[0]
        if verb == "list-units":
            return CmdResult(0, cfg.get("list_units", b""), b"")
        if verb == "list-unit-files":
            return CmdResult(0, cfg.get("list_unit_files", b""), b"")
        if verb == "list-timers":
            return CmdResult(0, cfg.get("list_timers", b""), b"")
        if verb == "list-jobs":
            return CmdResult(0, cfg.get("list_jobs", b""), b"")
        if verb == "show":
            unit = args[1]
            props = {
                "LoadState": "not-found",
                "ActiveState": "inactive",
                "SubState": "dead",
                "UnitFileState": "",
                "FragmentPath": "",
                "DropInPaths": "",
                "Names": unit,
                "MainPID": "0",
            }
            if unit in cfg.get("show", {}):
                props.update(cfg["show"][unit])
            out = "".join(f"{k}={v}\n" for k, v in props.items()).encode("ascii")
            return CmdResult(0, out, b"")
        return CmdResult(1, b"", b"unknown user verb\n")

    def run_systemd_analyze_verify(self, units: list[str]) -> CmdResult:
        self.calls.append(("systemd-analyze", tuple(units)))
        if self.analyze_result is not None:
            return self.analyze_result
        return CmdResult(0, b"", b"")

    def run_as_service_user(
        self,
        cmd: list[str],
        *,
        uid: int,
        gid: int,
        env: dict[str, str],
        timeout: int = 15,
    ) -> CmdResult:
        MOD.require(uid > 0 and gid > 0, "service test must run non-root")
        MOD.require(bool(cmd) and cmd[0] in MOD.ALLOWED_SERVICE_EXECS, "disallowed exec")
        if cmd[0] == MOD.PRIVATE_GATEWAY:
            MOD.require("-serve" not in cmd, "gateway test must not pass -serve")
        self.calls.append(("service_exec", (tuple(cmd), uid, gid, dict(env))))

        if cmd[0] == MOD.PRIVATE_HAPROXY:
            if self.haproxy_check_result is not None:
                return self.haproxy_check_result
            cfg_path = cmd[-1]
            st = self._stat_real(cfg_path, os.lstat(self._to_real(cfg_path)))
            if st.st_gid != gid or stat.S_IMODE(st.st_mode) != 0o440:
                return CmdResult(1, b"", b"cannot read haproxy.cfg\n")
            return CmdResult(0, b"Configuration file is valid\n", b"")

        if cmd[0] == MOD.SYSTEM_PYTHON:
            if self.identity_check_result is not None:
                return self.identity_check_result
            return CmdResult(0, b"admin 89 ok\nstaff 89 ok\n", b"")

        if cmd[0] == MOD.PRIVATE_GATEWAY:
            if self.gateway_check_result is not None:
                return self.gateway_check_result
            # Mirror Go & readiness rule: reject root-owned gateway.json or secret!
            for p in (MOD.GATEWAY_CONFIG_PATH, MOD.GATEWAY_SECRET_PATH):
                st = self._stat_real(p, os.lstat(self._to_real(p)))
                if st.st_uid != uid or st.st_uid == 0 or stat.S_IMODE(st.st_mode) != 0o400:
                    return CmdResult(1, b"", b"gateway file ownership/mode rejected\n")
            return CmdResult(0, b"", b"")

        return CmdResult(1, b"", b"unexpected command\n")


# ---------------------------------------------------------------------------
# Helpers to stage inputs into MockOSAdapter and build CLI namespaces
# ---------------------------------------------------------------------------

def stage_inputs(adapter: MockOSAdapter, bundle: dict[str, Any], side: str, *, operator_uid: int = 1000) -> dict[str, str]:
    sdata = bundle["sides"][side]
    base = f"/staging/{side}"
    adapter.put_dir(base, uid=operator_uid, gid=operator_uid, mode=0o750)

    prog_path = f"{base}/program-{side}.zip"
    links_path = f"{base}/links.json"
    config_path = f"{base}/config.json"
    gw_rcpt_path = f"{base}/gateway-receipt.json"
    mp_rcpt_path = f"{base}/milepost-receipt.json"
    prep_dir = f"{base}/prepared"

    adapter.put_file(prog_path, sdata["program_zip"], uid=operator_uid, gid=operator_uid, mode=0o644)
    adapter.put_file(links_path, bundle["links_bytes"], uid=operator_uid, gid=operator_uid, mode=0o644)
    adapter.put_file(config_path, bundle["config_bytes"], uid=operator_uid, gid=operator_uid, mode=0o600)
    adapter.put_file(gw_rcpt_path, bundle["gw_pki"]["receipt_bytes"], uid=operator_uid, gid=operator_uid, mode=0o644)
    adapter.put_file(mp_rcpt_path, bundle["mp_pki"]["receipt_bytes"], uid=operator_uid, gid=operator_uid, mode=0o644)

    adapter.put_dir(prep_dir, uid=operator_uid, gid=operator_uid, mode=0o700)
    adapter.put_dir(f"{prep_dir}/tls", uid=operator_uid, gid=operator_uid, mode=0o700)
    for rel, content in sdata["prepared_files"].items():
        adapter.put_file(f"{prep_dir}/{rel}", content, uid=operator_uid, gid=operator_uid, mode=0o600)

    paths = {
        "program_zip": prog_path,
        "program_zip_sha256": sdata["program_zip_sha256"],
        "prepared_dir": prep_dir,
        "prepared_manifest_sha256": sdata["prepared_manifest_sha256"],
        "links": links_path,
        "links_sha256": bundle["links_sha256"],
        "config": config_path,
        "config_sha256": bundle["config_sha256"],
        "gateway_receipt": gw_rcpt_path,
        "gateway_receipt_sha256": bundle["gw_pki"]["receipt_sha256"],
        "milepost_receipt": mp_rcpt_path,
        "milepost_receipt_sha256": bundle["mp_pki"]["receipt_sha256"],
    }
    if side == "gwlink":
        adapter.put_dir("/root/secrets", uid=0, gid=0, mode=0o700)
        sec_path = "/root/secrets/gateway.secret"
        adapter.put_file(sec_path, bundle["secret_bytes"], uid=0, gid=0, mode=0o400)
        paths["secret_file"] = sec_path
    return paths


def replace_file_new_inode(
    adapter: MockOSAdapter,
    vpath: str,
    data: bytes,
    *,
    uid: int,
    gid: int,
    mode: int,
) -> tuple[int, int]:
    """Replace an existing file with a distinct inode (same or different bytes) atomically."""
    real = adapter._to_real(vpath)
    old_st = os.lstat(real)
    tmp_real = real.with_name(f".inode-replace-{real.name}")
    tmp_real.write_bytes(data)
    os.replace(tmp_real, real)
    new_st = os.lstat(real)
    assert (new_st.st_dev, new_st.st_ino) != (old_st.st_dev, old_st.st_ino)
    adapter.meta[(new_st.st_dev, new_st.st_ino)] = (uid, gid, mode, 0)
    return (new_st.st_dev, new_st.st_ino)


def read_journal_records(adapter: MockOSAdapter) -> list[dict[str, Any]]:
    raw = adapter._to_real(MOD.JOURNAL_PATH).read_bytes()
    return [json.loads(line.decode("ascii")) for line in raw.splitlines()]


def parse_args(
    action: str,
    side: str,
    hostname: str,
    staged: dict[str, str] | None = None,
    *,
    confirm_relay_pilot_retired: bool = True,
    confirm_milepost_pilot_retired: bool = True,
    overrides: dict[str, str | None] | None = None,
) -> Any:
    argv = [action, "--side", side, "--hostname", hostname]
    if action in ("plan", "install-disabled"):
        if confirm_relay_pilot_retired:
            argv.append("--confirm-relay-pilot-retired")
        if confirm_milepost_pilot_retired:
            argv.append("--confirm-milepost-pilot-retired")
    if action in ("plan", "install-disabled", "verify-disabled"):
        assert staged is not None
        opts = dict(staged)
        if overrides:
            opts.update(overrides)
        for key in (
            "program_zip", "program_zip_sha256",
            "prepared_dir", "prepared_manifest_sha256",
            "links", "links_sha256",
            "config", "config_sha256",
            "gateway_receipt", "gateway_receipt_sha256",
            "milepost_receipt", "milepost_receipt_sha256",
        ):
            val = opts.get(key)
            if val is not None:
                argv.extend(["--" + key.replace("_", "-"), val])
        if action in ("plan", "install-disabled") and opts.get("secret_file") is not None:
            argv.extend(["--secret-file", opts["secret_file"]])
    return MOD.build_parser().parse_args(argv)


# ---------------------------------------------------------------------------
# Test suite
# ---------------------------------------------------------------------------

class InstallSiteTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.bundle = make_synthetic_fixture_bundle(FIXED_NOW)

    def make_env(self, side: str, hostname: str | None = None) -> tuple[MockOSAdapter, dict[str, str], str]:
        host = hostname or ("frontera-gw-01" if side == "gwlink" else "frontera-mp-01")
        tmp = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        adapter = MockOSAdapter(tmp, side=side, hostname=host)
        staged = stage_inputs(adapter, self.bundle, side)
        return adapter, staged, host

    # --- Full lifecycles for both sides ---

    def test_loader_checks_only_program_files_outside_noexec_run(self) -> None:
        for side in ("gwlink", "mplink"):
            adapter, staged, host = self.make_env(side)
            seen = []

            def inspect_loader(binary: str, lua: str | None) -> CmdResult:
                parent = binary.rsplit("/", 1)[0]
                self.assertTrue(parent.startswith("/usr/local/.frontera-deps-"))
                self.assertEqual(lua, parent if side == "gwlink" else None)
                names = {"haproxy", "liblua5.4.so.0"} if lua else {"haproxy"}
                self.assertEqual(set(os.listdir(adapter._to_real(parent))), names)
                self.assertEqual(len(list(adapter._to_real(MOD.RUN_LOCK_DIR).glob("freeze-*"))), 1)
                seen.append(parent)
                adapter.dynamic_deps_override = None
                return adapter.check_dynamic_deps(binary, lua)

            adapter.dynamic_deps_override = inspect_loader
            MOD.execute(parse_args("plan", side, host, staged), adapter)
            self.assertEqual(len(seen), 1)
            self.assertFalse(adapter._to_real(seen[0]).exists())
            adapter.dynamic_deps_override = lambda *_: CmdResult(1, b"", b"linker refused")
            with self.assertRaisesRegex(InstallError, "dynamic linker dependency resolution failed"):
                MOD.execute(parse_args("install-disabled", side, host, staged), adapter)
            self.assertFalse(list(adapter._to_real("/usr/local").glob(".frontera-deps-*")))
            self.assertFalse(adapter._to_real(MOD.STATE_ROOT).exists())

    def test_gwlink_full_lifecycle_plan_install_verify_rollback(self) -> None:
        adapter, staged, host = self.make_env("gwlink")

        # 1. plan creates zero persistent mutations
        plan_report = MOD.execute(parse_args("plan", "gwlink", host, staged), adapter)
        self.assertEqual(plan_report["status"], "plan_ok")
        self.assertEqual(plan_report["accounts"], ["frontera-gateway", "frontera-gwlink"])
        self.assertNotIn(SYNTHETIC_SECRET, json.dumps(plan_report))
        for absent in (MOD.ETC_ROOT, MOD.LIBEXEC_ROOT, MOD.STATE_ROOT):
            self.assertFalse(adapter._to_real(absent).exists())
        # Freeze workspace cleaned up, only install.lock remains under /run/frontera-v2-install
        self.assertEqual(os.listdir(adapter._to_real(MOD.RUN_LOCK_DIR)), [MOD.RUN_LOCK_NAME])

        # 2. install-disabled
        inst_report = MOD.execute(parse_args("install-disabled", "gwlink", host, staged), adapter)
        self.assertEqual(inst_report["status"], "installed_disabled")
        self.assertEqual(inst_report["runtime_checks"]["identity_days"], {"admin": 89, "staff": 89})
        self.assertTrue(inst_report["runtime_checks"]["gateway_config_ok"])
        self.assertNotIn(SYNTHETIC_SECRET, json.dumps(inst_report))

        # Verify exact ownership and modes on disk
        gw_gid = adapter.groups["frontera-gateway"].gid
        gw_uid = adapter.passwd["frontera-gateway"].uid
        link_gid = adapter.groups["frontera-gwlink"].gid
        expected_modes = [
            (MOD.ETC_ROOT, 0, 0, 0o755),
            ("/etc/frontera-v2/gwlink", 0, link_gid, 0o750),
            ("/etc/frontera-v2/gwlink/tls", 0, link_gid, 0o750),
            ("/etc/frontera-v2/gwlink/haproxy.cfg", 0, link_gid, 0o440),
            ("/etc/frontera-v2/gwlink/identity-inventory.json", 0, link_gid, 0o440),
            ("/etc/frontera-v2/gwlink/tls/admin-server.pem", 0, link_gid, 0o440),
            ("/etc/frontera-v2/gwlink/tls/staff-server.pem", 0, link_gid, 0o440),
            ("/etc/frontera-v2/gwlink/tls/portal-ca.pem", 0, link_gid, 0o440),
            (MOD.GATEWAY_DIR, 0, gw_gid, 0o750),
            (MOD.GATEWAY_CONFIG_PATH, gw_uid, gw_gid, 0o400),
            (MOD.GATEWAY_SECRET_PATH, gw_uid, gw_gid, 0o400),
            (MOD.LIBEXEC_ROOT, 0, 0, 0o755),
            (MOD.LIBEXEC_LIB_DIR, 0, 0, 0o755),
            (MOD.PRIVATE_HAPROXY, 0, 0, 0o755),
            (MOD.PRIVATE_GATEWAY, 0, 0, 0o755),
            (f"/{MOD.LIBLUA_REL}", 0, 0, 0o644),
            (f"/{MOD.CERT_CHECK_REL}", 0, 0, 0o644),
            (f"/{MOD.GATEWAY_READY_REL}", 0, 0, 0o644),
            (f"/{MOD.GWLINK_SERVICE_REL}", 0, 0, 0o644),
            (f"/{MOD.GATEWAY_SERVICE_REL}", 0, 0, 0o644),
            (f"/{MOD.CERT_SERVICE_REL}", 0, 0, 0o644),
            (f"/{MOD.CERT_TIMER_REL}", 0, 0, 0o644),
            (MOD.RECEIPT_PATH, 0, 0, 0o400),
            (MOD.JOURNAL_PATH, 0, 0, 0o600),
        ]
        for path, exp_uid, exp_gid, exp_mode in expected_modes:
            st = adapter._stat_real(path, os.lstat(adapter._to_real(path)))
            self.assertEqual((st.st_uid, st.st_gid, stat.S_IMODE(st.st_mode)), (exp_uid, exp_gid, exp_mode), path)

        # No mplink or apache artifacts on gwlink
        self.assertFalse(adapter._to_real("/etc/frontera-v2/mplink").exists())
        self.assertFalse(adapter._to_real(MOD.INERT_APACHE_PATH).exists())
        self.assertFalse(adapter._to_real(f"/{MOD.MPLINK_SERVICE_REL}").exists())

        # Receipt embeds program_manifest, contains ZERO secret content or secret digest
        receipt_text = adapter._to_real(MOD.RECEIPT_PATH).read_text(encoding="ascii")
        self.assertNotIn(SYNTHETIC_SECRET, receipt_text)
        self.assertNotIn(sha256_hex(self.bundle["secret_bytes"]), receipt_text)
        receipt = json.loads(receipt_text)
        self.assertEqual(len(receipt["program_manifest"]["files"]), 9)
        self.assertEqual(receipt["gateway_secret"]["path"], MOD.GATEWAY_SECRET_PATH)

        # Verify service-user test invocations and cleared environment / LD_LIBRARY_PATH
        service_execs = [payload for kind, payload in adapter.calls if kind == "service_exec"]
        self.assertEqual(len(service_execs), 3)
        hap_cmd, hap_uid, hap_gid, hap_env = service_execs[0]
        self.assertEqual(hap_cmd, (MOD.PRIVATE_HAPROXY, "-c", "-dW", "-f", "/etc/frontera-v2/gwlink/haproxy.cfg"))
        self.assertEqual((hap_uid, hap_gid), (adapter.passwd["frontera-gwlink"].uid, link_gid))
        self.assertEqual(hap_env.get("LD_LIBRARY_PATH"), MOD.LIBEXEC_LIB_DIR)

        id_cmd, id_uid, id_gid, id_env = service_execs[1]
        self.assertEqual(id_cmd, (MOD.SYSTEM_PYTHON, "-IB", MOD.PRIVATE_CERT_CHECK, "gwlink"))
        self.assertNotIn("LD_LIBRARY_PATH", id_env)

        gw_cmd, gw_uid_c, gw_gid_c, gw_env = service_execs[2]
        self.assertEqual(gw_cmd, (MOD.PRIVATE_GATEWAY, "-config", MOD.GATEWAY_CONFIG_PATH))
        self.assertNotIn("-serve", gw_cmd)
        self.assertEqual((gw_uid_c, gw_gid_c), (gw_uid, gw_gid))

        # Verify systemd-analyze called with concrete @gwlink instances in exact expected order
        analyze_calls = [payload for kind, payload in adapter.calls if kind == "systemd-analyze"]
        self.assertEqual(
            analyze_calls[-1],
            (
                "frontera-gwlink.service",
                "frontera-gateway.service",
                "frontera-cert-check@gwlink.timer",
                "frontera-cert-check@gwlink.service",
            ),
        )
        # Journal, staged secret file, and gateway directory were fsynced
        self.assertIn(MOD.JOURNAL_PATH, adapter.fsynced_paths)
        self.assertTrue(
            any(p.startswith(f"{MOD.GATEWAY_DIR}/.secret.stage.") for p in adapter.fsynced_paths),
            "expected staged secret file to be fsynced before publish",
        )
        self.assertIn(MOD.GATEWAY_DIR, adapter.fsynced_paths)

        # Verify systemd units were installed LAST before daemon_reload and receipt published AFTER daemon_reload
        j_recs = read_journal_records(adapter)
        step_begins = [r for r in j_recs if r.get("phase") == "begin"]
        dr_idx = next(i for i, r in enumerate(step_begins) if r["kind"] == "daemon_reload")
        pre_dr_files = [r["path"] for r in step_begins[:dr_idx] if r["kind"] == "file"]
        self.assertEqual(
            pre_dr_files[-4:],
            [
                f"/{MOD.CERT_SERVICE_REL}",
                f"/{MOD.CERT_TIMER_REL}",
                f"/{MOD.GATEWAY_SERVICE_REL}",
                f"/{MOD.GWLINK_SERVICE_REL}",
            ],
        )
        self.assertTrue(all(not p.startswith(f"{MOD.SYSTEMD_DIR}/") for p in pre_dr_files[:-4]))
        self.assertEqual(step_begins[dr_idx + 1]["kind"], "file")
        self.assertEqual(step_begins[dr_idx + 1]["path"], MOD.RECEIPT_PATH)
        self.assertEqual(len(step_begins), dr_idx + 2)

        # Verify read-only local pilot user-unit checks ran without any mutating verbs
        user_sc_calls = [payload for kind, payload in adapter.calls if kind == "user_systemctl"]
        self.assertTrue(user_sc_calls)
        self.assertTrue(all(args[0] in MOD.ALLOWED_USER_SYSTEMCTL_VERBS for _uid, args in user_sc_calls))
        probed_pilot_units = {args[1] for _uid, args in user_sc_calls if args[0] == "show"}
        self.assertTrue(set(MOD.PILOT_USER_UNITS_BY_SIDE["gwlink"]).issubset(probed_pilot_units))

        # 3. verify-disabled succeeds without --secret-file
        ver_report = MOD.execute(parse_args("verify-disabled", "gwlink", host, staged), adapter)
        self.assertEqual(ver_report["status"], "verified_disabled")

        # 4. rollback cleans up everything cleanly
        rb_report = MOD.execute(parse_args("rollback", "gwlink", host), adapter)
        self.assertEqual(rb_report["status"], "rolled_back")
        self.assertEqual(rb_report["preserved"], [])
        self.assertTrue(rb_report["daemon_reloaded"])
        self.assertEqual(adapter._handles, {})
        self.assertEqual(adapter.held_locks, set())
        for removed_path in (MOD.ETC_ROOT, MOD.LIBEXEC_ROOT, MOD.STATE_ROOT, f"/{MOD.GWLINK_SERVICE_REL}"):
            self.assertFalse(adapter._to_real(removed_path).exists())
        self.assertNotIn("frontera-gateway", adapter.passwd)
        self.assertNotIn("frontera-gwlink", adapter.passwd)
        self.assertNotIn("frontera-gateway", adapter.groups)
        self.assertNotIn("frontera-gwlink", adapter.groups)

        # Host is clean again: plan passes
        self.assertEqual(MOD.execute(parse_args("plan", "gwlink", host, staged), adapter)["status"], "plan_ok")

    def test_mplink_full_lifecycle_plan_install_verify_rollback(self) -> None:
        adapter, staged, host = self.make_env("mplink")

        plan_report = MOD.execute(parse_args("plan", "mplink", host, staged), adapter)
        self.assertEqual(plan_report["status"], "plan_ok")
        self.assertEqual(plan_report["accounts"], ["frontera-mplink"])

        inst_report = MOD.execute(parse_args("install-disabled", "mplink", host, staged), adapter)
        self.assertEqual(inst_report["status"], "installed_disabled")
        self.assertFalse(inst_report["runtime_checks"]["gateway_config_ok"])

        mp_gid = adapter.groups["frontera-mplink"].gid
        expected_modes = [
            (MOD.ETC_ROOT, 0, 0, 0o755),
            ("/etc/frontera-v2/mplink", 0, mp_gid, 0o750),
            ("/etc/frontera-v2/mplink/tls", 0, mp_gid, 0o750),
            ("/etc/frontera-v2/mplink/haproxy.cfg", 0, mp_gid, 0o440),
            ("/etc/frontera-v2/mplink/identity-inventory.json", 0, mp_gid, 0o440),
            ("/etc/frontera-v2/mplink/tls/admin-client.pem", 0, mp_gid, 0o440),
            ("/etc/frontera-v2/mplink/tls/staff-client.pem", 0, mp_gid, 0o440),
            ("/etc/frontera-v2/mplink/tls/gateway-ca.pem", 0, mp_gid, 0o440),
            (MOD.PRIVATE_HAPROXY, 0, 0, 0o755),
            (f"/{MOD.CERT_CHECK_REL}", 0, 0, 0o644),
            (f"/{MOD.MPLINK_SERVICE_REL}", 0, 0, 0o644),
            (f"/{MOD.CERT_SERVICE_REL}", 0, 0, 0o644),
            (f"/{MOD.CERT_TIMER_REL}", 0, 0, 0o644),
            (MOD.LIBEXEC_ROOT, 0, 0, 0o755),
            (MOD.INERT_APACHE_PATH, 0, 0, 0o400),
            (MOD.RECEIPT_PATH, 0, 0, 0o400),
            (MOD.JOURNAL_PATH, 0, 0, 0o600),
        ]
        for path, exp_uid, exp_gid, exp_mode in expected_modes:
            st = adapter._stat_real(path, os.lstat(adapter._to_real(path)))
            self.assertEqual((st.st_uid, st.st_gid, stat.S_IMODE(st.st_mode)), (exp_uid, exp_gid, exp_mode), path)

        # No relay/gateway files or accounts on mplink, Apache include paths untouched
        self.assertFalse(adapter._to_real(MOD.GATEWAY_DIR).exists())
        self.assertFalse(adapter._to_real(MOD.LIBEXEC_LIB_DIR).exists())
        self.assertFalse(adapter._to_real(MOD.PRIVATE_GATEWAY).exists())
        self.assertNotIn("frontera-gateway", adapter.passwd)
        self.assertEqual(os.listdir(adapter._to_real("/etc/apache2/conf-enabled")), [])
        self.assertEqual(os.listdir(adapter._to_real("/etc/apache2/sites-enabled")), [])

        receipt = json.loads(adapter._to_real(MOD.RECEIPT_PATH).read_text(encoding="ascii"))
        self.assertEqual(len(receipt["program_manifest"]["files"]), 5)
        self.assertNotIn("gateway_secret", receipt)
        self.assertEqual(receipt["inert_apache_config"]["path"], MOD.INERT_APACHE_PATH)

        # haproxy check on mplink MUST NOT set LD_LIBRARY_PATH; gateway never executed
        service_execs = [payload for kind, payload in adapter.calls if kind == "service_exec"]
        self.assertEqual(len(service_execs), 2)
        hap_cmd, _, _, hap_env = service_execs[0]
        self.assertEqual(hap_cmd, (MOD.PRIVATE_HAPROXY, "-c", "-dW", "-f", "/etc/frontera-v2/mplink/haproxy.cfg"))
        self.assertNotIn("LD_LIBRARY_PATH", hap_env)

        analyze_calls = [payload for kind, payload in adapter.calls if kind == "systemd-analyze"]
        self.assertEqual(
            analyze_calls[-1],
            ("frontera-mplink.service", "frontera-cert-check@mplink.timer", "frontera-cert-check@mplink.service"),
        )

        j_recs = read_journal_records(adapter)
        step_begins = [r for r in j_recs if r.get("phase") == "begin"]
        dr_idx = next(i for i, r in enumerate(step_begins) if r["kind"] == "daemon_reload")
        pre_dr_files = [r["path"] for r in step_begins[:dr_idx] if r["kind"] == "file"]
        self.assertEqual(
            pre_dr_files[-3:],
            [
                f"/{MOD.CERT_SERVICE_REL}",
                f"/{MOD.CERT_TIMER_REL}",
                f"/{MOD.MPLINK_SERVICE_REL}",
            ],
        )
        self.assertTrue(all(not p.startswith(f"{MOD.SYSTEMD_DIR}/") for p in pre_dr_files[:-3]))
        self.assertEqual(step_begins[dr_idx + 1]["path"], MOD.RECEIPT_PATH)

        self.assertEqual(MOD.execute(parse_args("verify-disabled", "mplink", host, staged), adapter)["status"], "verified_disabled")
        rb = MOD.execute(parse_args("rollback", "mplink", host), adapter)
        self.assertEqual(rb["status"], "rolled_back")
        self.assertFalse(adapter._to_real(MOD.INERT_APACHE_PATH).exists())
        self.assertFalse(adapter._to_real(MOD.ETC_ROOT).exists())
        self.assertNotIn("frontera-mplink", adapter.passwd)

    # --- Swapped inputs and pinned mismatches ---

    def test_swapped_inputs_and_side_mixups_refused(self) -> None:
        adapter, gw_staged, host = self.make_env("gwlink")
        mp_staged = stage_inputs(adapter, self.bundle, "mplink")

        # Swapped program zip (mplink zip for gwlink, even with valid matching pin!)
        with self.assertRaisesRegex(InstallError, "program zip"):
            MOD.execute(parse_args("plan", "gwlink", host, gw_staged, overrides={
                "program_zip": mp_staged["program_zip"],
                "program_zip_sha256": mp_staged["program_zip_sha256"],
            }), adapter)

        # Swapped prepared dir (mplink prepared dir for gwlink)
        with self.assertRaisesRegex(InstallError, "prepared directory"):
            MOD.execute(parse_args("plan", "gwlink", host, gw_staged, overrides={
                "prepared_dir": mp_staged["prepared_dir"],
                "prepared_manifest_sha256": mp_staged["prepared_manifest_sha256"],
            }), adapter)

        # Swapped gateway/milepost receipts
        with self.assertRaisesRegex(InstallError, "mode mismatch"):
            MOD.execute(parse_args("plan", "gwlink", host, gw_staged, overrides={
                "gateway_receipt": gw_staged["milepost_receipt"],
                "gateway_receipt_sha256": gw_staged["milepost_receipt_sha256"],
                "milepost_receipt": gw_staged["gateway_receipt"],
                "milepost_receipt_sha256": gw_staged["gateway_receipt_sha256"],
            }), adapter)

        # gwlink missing --secret-file
        with self.assertRaisesRegex(InstallError, "gwlink requires --secret-file"):
            MOD.execute(parse_args("plan", "gwlink", host, gw_staged, overrides={"secret_file": None}), adapter)

        # mplink passed --secret-file
        mp_adapter, mp_only_staged, mp_host = self.make_env("mplink")
        mp_adapter.put_file("/staging/mplink/extra.secret", self.bundle["secret_bytes"], uid=1000, gid=1000, mode=0o400)
        with self.assertRaisesRegex(InstallError, "mplink refuses --secret-file"):
            MOD.execute(parse_args("plan", "mplink", mp_host, mp_only_staged, overrides={
                "secret_file": "/staging/mplink/extra.secret",
            }), mp_adapter)

        # mplink host locally owning gateway_ip (wrong host!)
        mp_adapter.ifaces.append(InterfaceAddr("eth0", "100.64.10.20", "UP"))
        with self.assertRaisesRegex(InstallError, "locally owns links.gateway_ip"):
            MOD.execute(parse_args("plan", "mplink", mp_host, mp_only_staged), mp_adapter)

    def test_pinned_mismatches_tamper_symlinks_and_hardlinks_refused(self) -> None:
        adapter, staged, host = self.make_env("gwlink")
        bad_pin = "f" * 64

        for pin_field in (
            "program_zip_sha256",
            "prepared_manifest_sha256",
            "links_sha256",
            "config_sha256",
            "gateway_receipt_sha256",
            "milepost_receipt_sha256",
        ):
            with self.subTest(pin_field=pin_field):
                with self.assertRaisesRegex(InstallError, "SHA-256 mismatch"):
                    MOD.execute(parse_args("plan", "gwlink", host, staged, overrides={pin_field: bad_pin}), adapter)

        # Independent config modified + pin updated, but prepared manifest still pins original config
        alt_cfg = dict(self.bundle["config"], tenant_id=99)
        alt_cfg_bytes = (json.dumps(alt_cfg, indent=2, sort_keys=True) + "\n").encode("ascii")
        adapter.put_file("/staging/gwlink/alt-config.json", alt_cfg_bytes, uid=1000, gid=1000, mode=0o600)
        with self.assertRaisesRegex(InstallError, "independent pinned inputs"):
            MOD.execute(parse_args("plan", "gwlink", host, staged, overrides={
                "config": "/staging/gwlink/alt-config.json",
                "config_sha256": sha256_hex(alt_cfg_bytes),
            }), adapter)

        # Program zip with extra unexpected entry (even when operator pin matches!)
        extra_buf = io.BytesIO()
        with zipfile.ZipFile(io.BytesIO(self.bundle["sides"]["gwlink"]["program_zip"])) as src, \
             zipfile.ZipFile(extra_buf, "w", compression=zipfile.ZIP_STORED) as dst:
            for item in src.infolist():
                dst.writestr(item, src.read(item))
            dst.writestr("etc/apache2/conf-enabled/bad.conf", b"bad\n")
        extra_bytes = extra_buf.getvalue()
        adapter.put_file("/staging/gwlink/extra.zip", extra_bytes, uid=1000, gid=1000, mode=0o644)
        with self.assertRaisesRegex(InstallError, "unexpected"):
            MOD.execute(parse_args("plan", "gwlink", host, staged, overrides={
                "program_zip": "/staging/gwlink/extra.zip",
                "program_zip_sha256": sha256_hex(extra_bytes),
            }), adapter)

        # Symlink leaf input refused
        adapter.put_symlink("/staging/gwlink/prog-link.zip", staged["program_zip"])
        with self.assertRaisesRegex(InstallError, "single-link regular file"):
            MOD.execute(parse_args("plan", "gwlink", host, staged, overrides={
                "program_zip": "/staging/gwlink/prog-link.zip",
            }), adapter)

        # Symlink ancestor directory refused
        adapter.put_symlink("/staging/link-dir", "/staging/gwlink")
        with self.assertRaisesRegex(InstallError, "cannot read bounded input"):
            MOD.execute(parse_args("plan", "gwlink", host, staged, overrides={
                "program_zip": "/staging/link-dir/program-gwlink.zip",
            }), adapter)

        # Hardlink input (st_nlink == 2) refused
        adapter.nlink_override[staged["links"]] = 2
        with self.assertRaisesRegex(InstallError, "single-link regular file"):
            MOD.execute(parse_args("plan", "gwlink", host, staged), adapter)
        adapter.nlink_override.clear()

        # Secret file with group/world permissions refused
        adapter.set_meta(staged["secret_file"], mode=0o644)
        with self.assertRaisesRegex(InstallError, "0400 or 0600"):
            MOD.execute(parse_args("plan", "gwlink", host, staged), adapter)

    # --- Pilot retirement, conflicts, host/runtime checks ---

    def test_systemd_255_empty_match_and_unrelated_inventory(self) -> None:
        adapter, staged, host = self.make_env("gwlink")
        adapter.extra_unit_files["other-frontera.service"] = "enabled"
        adapter.user_managers[1000] = {"list_unit_files": b"unrelated.service enabled enabled\n"}
        for action in ("plan", "install-disabled", "verify-disabled", "rollback"):
            MOD.execute(parse_args(action, "gwlink", host, staged), adapter)
        for kind, call in adapter.calls:
            if kind not in ("systemctl", "user_systemctl"):
                continue
            args = call if kind == "systemctl" else call[1]
            if args[0] == "list-unit-files":
                self.assertNotIn("frontera*", args)
        adapter.systemctl_returncode_overrides["list-unit-files"] = 1
        with self.assertRaises(InstallError):
            MOD.execute(parse_args("plan", "gwlink", host, staged), adapter)
        adapter.systemctl_returncode_overrides.clear()
        for row in (b"frontera-other.service enabled enabled", b"  frontera-other.service"):
            adapter.user_managers[1000]["list_unit_files"] = row
            with self.assertRaises(InstallError):
                MOD.execute(parse_args("plan", "gwlink", host, staged), adapter)

    def test_pilot_retirement_and_conflict_checks_before_mutation(self) -> None:
        # Missing separate relay or milepost operator confirmations
        adapter, staged, host = self.make_env("gwlink")
        with self.assertRaisesRegex(InstallError, "--confirm-relay-pilot-retired"):
            MOD.execute(
                parse_args("install-disabled", "gwlink", host, staged, confirm_relay_pilot_retired=False),
                adapter,
            )
        self.assertFalse(adapter._to_real(MOD.STATE_ROOT).exists())

        with self.assertRaisesRegex(InstallError, "--confirm-milepost-pilot-retired"):
            MOD.execute(
                parse_args("install-disabled", "gwlink", host, staged, confirm_milepost_pilot_retired=False),
                adapter,
            )
        self.assertFalse(adapter._to_real(MOD.STATE_ROOT).exists())

        # Live pilot unit in systemctl list-units
        adapter, staged, host = self.make_env("gwlink")
        adapter.extra_units_output = b"frontera-pilot.service loaded active running Pilot\n"
        with self.assertRaisesRegex(InstallError, "loaded or active frontera"):
            MOD.execute(parse_args("install-disabled", "gwlink", host, staged), adapter)
        self.assertFalse(adapter._to_real(MOD.STATE_ROOT).exists())

        # Template drop-in directory conflict
        adapter, staged, host = self.make_env("gwlink")
        adapter.put_dir("/etc/systemd/system/frontera-cert-check@.service.d", mode=0o755)
        with self.assertRaisesRegex(InstallError, "conflicting systemd"):
            MOD.execute(parse_args("plan", "gwlink", host, staged), adapter)

        # Instance drop-in directory conflict
        adapter, staged, host = self.make_env("gwlink")
        adapter.put_dir("/etc/systemd/system/frontera-cert-check@gwlink.service.d", mode=0o755)
        with self.assertRaisesRegex(InstallError, "conflicting systemd"):
            MOD.execute(parse_args("plan", "gwlink", host, staged), adapter)

        # Wants/enabled link conflict
        adapter, staged, host = self.make_env("gwlink")
        adapter.put_dir("/etc/systemd/system/multi-user.target.wants", mode=0o755)
        adapter.put_symlink("/etc/systemd/system/multi-user.target.wants/frontera-gwlink.service", "/etc/systemd/system/frontera-gwlink.service")
        with self.assertRaisesRegex(InstallError, "wants/requires"):
            MOD.execute(parse_args("plan", "gwlink", host, staged), adapter)

        # Alias symlink pointing at frontera unit
        adapter, staged, host = self.make_env("gwlink")
        adapter.put_symlink("/etc/systemd/system/support-alias.service", "/etc/systemd/system/frontera-gwlink.service")
        with self.assertRaisesRegex(InstallError, "alias symlink"):
            MOD.execute(parse_args("plan", "gwlink", host, staged), adapter)

        # Queued systemd job conflict
        adapter, staged, host = self.make_env("gwlink")
        adapter.extra_jobs_output = b"99 frontera-pilot.service start waiting\n"
        with self.assertRaisesRegex(InstallError, "systemd job"):
            MOD.execute(parse_args("plan", "gwlink", host, staged), adapter)

        # Occupied TCP port conflicts (specific IPv4, wildcard 0.0.0.0, wildcard IPv6 ::, mapped IPv4)
        for listener in (
            TcpListener("100.64.10.20", 18441, "ipv4"),
            TcpListener("0.0.0.0", 18451, "ipv4"),
            TcpListener("::", 18440, "ipv6"),
            TcpListener("::ffff:127.0.0.1", 18452, "ipv6"),
        ):
            with self.subTest(listener=listener):
                adapter, staged, host = self.make_env("gwlink")
                adapter.tcp_listeners = [listener]
                with self.assertRaisesRegex(InstallError, "TCP listener conflict"):
                    MOD.execute(parse_args("plan", "gwlink", host, staged), adapter)

        # Pre-existing account refused (no adoption)
        adapter, staged, host = self.make_env("gwlink")
        adapter.passwd["frontera-gwlink"] = PasswdEntry("frontera-gwlink", 950, 950, "/nonexistent", MOD.SYSTEM_NOLOGIN)
        with self.assertRaisesRegex(InstallError, "existing account conflict"):
            MOD.execute(parse_args("plan", "gwlink", host, staged), adapter)

        # Pre-existing /etc/frontera-v2 or pilot dir refused (no adoption)
        for existing_path in (MOD.ETC_ROOT, "/etc/frontera-pilot"):
            adapter, staged, host = self.make_env("gwlink")
            adapter.put_dir(existing_path, mode=0o755)
            with self.assertRaisesRegex(InstallError, "path already exists"):
                MOD.execute(parse_args("plan", "gwlink", host, staged), adapter)

        # Running pilot process refused
        adapter, staged, host = self.make_env("gwlink")
        adapter.processes.append(
            ProcessInfo(9001, 1, (999,), (999,), "/usr/local/libexec/frontera/haproxy", ("haproxy", "-f", "/etc/frontera-pilot/haproxy.cfg"))
        )
        with self.assertRaisesRegex(InstallError, "running Frontera or pilot"):
            MOD.execute(parse_args("plan", "gwlink", host, staged), adapter)

        # Conflicting Apache config entry refused
        adapter, staged, host = self.make_env("mplink")
        adapter.put_symlink("/etc/apache2/conf-enabled/frontera-pilot.conf", "../conf-available/frontera-pilot.conf")
        with self.assertRaisesRegex(InstallError, "conflicting Apache"):
            MOD.execute(parse_args("plan", "mplink", host, staged), adapter)

        # Concurrent exclusive host lock conflict refused
        adapter, staged, host = self.make_env("gwlink")
        adapter.held_locks.add(f"{MOD.RUN_LOCK_DIR}/{MOD.RUN_LOCK_NAME}")
        with self.assertRaisesRegex(InstallError, "exclusive host lock"):
            MOD.execute(parse_args("plan", "gwlink", host, staged), adapter)

    def test_runtime_bootstrap_clock_space_and_dependency_checks(self) -> None:
        # Non-root refused
        adapter, staged, host = self.make_env("gwlink")
        adapter.ids = (1000, 1000, 1000, 1000)
        with self.assertRaisesRegex(InstallError, "root real and effective"):
            MOD.execute(parse_args("plan", "gwlink", host, staged), adapter)

        # Wrong hostname refused
        adapter, staged, host = self.make_env("gwlink")
        with self.assertRaisesRegex(InstallError, "live hostname"):
            MOD.execute(parse_args("plan", "gwlink", "other-host", staged), adapter)

        # Wrong Ubuntu version refused
        adapter, staged, host = self.make_env("gwlink")
        adapter.os_release_bytes = b'ID=ubuntu\nVERSION_ID="22.04"\n'
        with self.assertRaisesRegex(InstallError, "Ubuntu 24.04"):
            MOD.execute(parse_args("plan", "gwlink", host, staged), adapter)

        # Non-root bootstrap copy refused
        adapter, staged, host = self.make_env("gwlink")
        adapter.set_meta(adapter.bootstrap_path, uid=1000, gid=1000, mode=0o700)
        with self.assertRaisesRegex(InstallError, "unexpected owner uid"):
            MOD.execute(parse_args("plan", "gwlink", host, staged), adapter)

        # Unsynchronized clock refused
        adapter, staged, host = self.make_env("gwlink")
        adapter.clock_synced = False
        with self.assertRaisesRegex(InstallError, "NTP synchronized"):
            MOD.execute(parse_args("plan", "gwlink", host, staged), adapter)

        # Low disk space refused
        adapter, staged, host = self.make_env("gwlink")
        adapter.disk_free["/usr/local"] = (1024, 10000)
        with self.assertRaisesRegex(InstallError, "insufficient free disk space"):
            MOD.execute(parse_args("plan", "gwlink", host, staged), adapter)

        # Missing shared library on mplink refused
        adapter, staged, host = self.make_env("mplink")
        adapter.dynamic_deps_override = lambda _bin, _ld: CmdResult(
            0, b"\tliblua5.4.so.0 => not found\n\tlibc.so.6 => /lib/x86_64-linux-gnu/libc.so.6 (0x0)\n", b"",
        )
        with self.assertRaisesRegex(InstallError, "missing shared library"):
            MOD.execute(parse_args("plan", "mplink", host, staged), adapter)

        # Missing python3 -IB cryptography refused
        adapter, staged, host = self.make_env("mplink")
        adapter.python_crypto_result = CmdResult(1, b"", b"ModuleNotFoundError\n")
        with self.assertRaisesRegex(InstallError, "cryptography"):
            MOD.execute(parse_args("plan", "mplink", host, staged), adapter)

    def test_verify_disabled_enforces_both_roles_ok_and_strict_systemd_state(self) -> None:
        adapter, staged, host = self.make_env("gwlink")
        MOD.execute(parse_args("install-disabled", "gwlink", host, staged), adapter)

        # check_staff_identity.py exits 0 with warning or critical -> MUST FAIL verify-disabled!
        for bad_out in (
            b"admin 89 ok\nstaff 25 warning\n",
            b"admin 5 critical\nstaff 89 ok\n",
            b"admin 89 ok\n",
        ):
            with self.subTest(bad_out=bad_out):
                adapter.identity_check_result = CmdResult(0, bad_out, b"")
                with self.assertRaises(InstallError):
                    MOD.execute(parse_args("verify-disabled", "gwlink", host, staged), adapter)
        adapter.identity_check_result = None

        # Unexpected drop-in on service or instance -> MUST FAIL
        adapter.show_overrides["frontera-gwlink.service"] = {"DropInPaths": "/etc/systemd/system/frontera-gwlink.service.d/override.conf"}
        with self.assertRaisesRegex(InstallError, "drop-in"):
            MOD.execute(parse_args("verify-disabled", "gwlink", host, staged), adapter)
        adapter.show_overrides.clear()

        # Wrong FragmentPath -> MUST FAIL
        adapter.show_overrides["frontera-gwlink.service"] = {"FragmentPath": "/usr/lib/systemd/system/frontera-gwlink.service"}
        with self.assertRaisesRegex(InstallError, "FragmentPath mismatch"):
            MOD.execute(parse_args("verify-disabled", "gwlink", host, staged), adapter)
        adapter.show_overrides.clear()

        # Enabled or active service -> MUST FAIL
        adapter.show_overrides["frontera-gateway.service"] = {"UnitFileState": "enabled"}
        with self.assertRaisesRegex(InstallError, "UnitFileState mismatch"):
            MOD.execute(parse_args("verify-disabled", "gwlink", host, staged), adapter)
        adapter.show_overrides.clear()

        adapter.show_overrides["frontera-cert-check@gwlink.service"] = {"ActiveState": "active"}
        with self.assertRaisesRegex(InstallError, "must be inactive"):
            MOD.execute(parse_args("verify-disabled", "gwlink", host, staged), adapter)
        adapter.show_overrides.clear()

        # systemd-analyze warning/failure -> MUST FAIL
        adapter.analyze_result = CmdResult(0, b"", b"frontera-gwlink.service: warning\n")
        with self.assertRaisesRegex(InstallError, "systemd-analyze verify"):
            MOD.execute(parse_args("verify-disabled", "gwlink", host, staged), adapter)
        adapter.analyze_result = None

        # Still passes once clean overrides removed
        self.assertEqual(MOD.execute(parse_args("verify-disabled", "gwlink", host, staged), adapter)["status"], "verified_disabled")

    # --- Interrupted steps and rollback ---

    def test_interrupted_steps_unwind_cleanly_via_rollback(self) -> None:
        # Case 1: Interrupted mid-file write during same-dir private staging -> no partial target published!
        adapter, staged, host = self.make_env("gwlink")
        target_interrupt = "/etc/frontera-v2/gwlink/haproxy.cfg"

        def interrupt_before_write(vpath: str, _data: bytes) -> None:
            if vpath.startswith("/etc/frontera-v2/gwlink/.haproxy.cfg.stage."):
                raise InterruptedError("simulated SIGTERM mid-file-write")

        adapter.hooks["before_write"] = interrupt_before_write
        with self.assertRaises(InterruptedError):
            MOD.execute(parse_args("install-disabled", "gwlink", host, staged), adapter)
        adapter.hooks.clear()
        self.assertEqual(adapter._handles, {})
        self.assertEqual(adapter.held_locks, set())

        # Target file was NEVER published as a partial file, and private stage file was cleaned up
        self.assertFalse(adapter._to_real(target_interrupt).exists())
        self.assertEqual(os.listdir(adapter._to_real("/etc/frontera-v2/gwlink")), ["tls"])
        self.assertFalse(adapter._to_real(MOD.RECEIPT_PATH).exists())
        with self.assertRaisesRegex(InstallError, "not in completed state"):
            MOD.execute(parse_args("verify-disabled", "gwlink", host, staged), adapter)

        # Rollback cleanly unwinds earlier completed files, dirs, users, groups, journal
        rb = MOD.execute(parse_args("rollback", "gwlink", host), adapter)
        self.assertEqual(rb["status"], "rolled_back")
        self.assertEqual(rb["preserved"], [])
        self.assertFalse(adapter._to_real(MOD.ETC_ROOT).exists())
        self.assertFalse(adapter._to_real(MOD.LIBEXEC_ROOT).exists())
        self.assertFalse(adapter._to_real(MOD.STATE_ROOT).exists())
        self.assertNotIn("frontera-gateway", adapter.passwd)
        self.assertNotIn("frontera-gwlink", adapter.passwd)

        # Case 2: Interrupted BEFORE creating first user (user not yet created -> clean rollback)
        adapter2, staged2, host2 = self.make_env("gwlink")

        def interrupt_before_first_user(name: str) -> None:
            if name == "frontera-gateway":
                raise InterruptedError("simulated interrupt before user 1")

        adapter2.hooks["before_create_user"] = interrupt_before_first_user
        with self.assertRaises(InterruptedError):
            MOD.execute(parse_args("install-disabled", "gwlink", host2, staged2), adapter2)
        adapter2.hooks.clear()
        self.assertNotIn("frontera-gateway", adapter2.passwd)
        self.assertNotIn("frontera-gwlink", adapter2.passwd)
        rb2 = MOD.execute(parse_args("rollback", "gwlink", host2), adapter2)
        self.assertEqual(rb2["status"], "rolled_back")
        self.assertEqual(rb2["preserved"], [])
        self.assertNotIn("frontera-gateway", adapter2.groups)
        self.assertNotIn("frontera-gwlink", adapter2.groups)

        # Case 3: Interrupted during daemon-reload (after all files & units installed, BEFORE receipt)
        adapter3, staged3, host3 = self.make_env("mplink")
        adapter3.hooks["before_daemon_reload"] = lambda: (_ for _ in ()).throw(InterruptedError("interrupt at reload"))
        with self.assertRaises(InterruptedError):
            MOD.execute(parse_args("install-disabled", "mplink", host3, staged3), adapter3)
        adapter3.hooks.clear()
        self.assertFalse(adapter3._to_real(MOD.RECEIPT_PATH).exists())
        rb3 = MOD.execute(parse_args("rollback", "mplink", host3), adapter3)
        self.assertEqual(rb3["status"], "rolled_back")
        self.assertTrue(rb3["daemon_reloaded"])
        self.assertFalse(adapter3._to_real(MOD.INERT_APACHE_PATH).exists())
        self.assertFalse(adapter3._to_real(MOD.ETC_ROOT).exists())
        self.assertNotIn("frontera-mplink", adapter3.passwd)

    # --- Changed-file, unknown-entry, and in-use account preservation on rollback ---

    def test_changed_file_and_unknown_entry_preserved_on_rollback(self) -> None:
        adapter, staged, host = self.make_env("gwlink")
        MOD.execute(parse_args("install-disabled", "gwlink", host, staged), adapter)

        # Modify haproxy.cfg and drop an unknown file in /etc/frontera-v2/gwlink
        hap_real = adapter._to_real("/etc/frontera-v2/gwlink/haproxy.cfg")
        modified_bytes = hap_real.read_bytes() + b"# operator local edit\n"
        hap_real.write_bytes(modified_bytes)
        unknown_real = adapter.put_file("/etc/frontera-v2/gwlink/unknown-note.txt", b"keep\n", uid=0, gid=0, mode=0o600)

        rb = MOD.execute(parse_args("rollback", "gwlink", host), adapter)
        self.assertEqual(rb["status"], "incomplete_rollback")
        preserved_paths = {item.get("path") for item in rb["preserved"]}
        preserved_names = {item.get("name") for item in rb["preserved"]}

        # Changed file, unknown file, non-empty ancestors, and referenced frontera-gwlink account MUST be preserved
        self.assertIn("/etc/frontera-v2/gwlink/haproxy.cfg", preserved_paths)
        self.assertIn("/etc/frontera-v2/gwlink", preserved_paths)
        self.assertIn(MOD.ETC_ROOT, preserved_paths)
        self.assertIn("frontera-gwlink", preserved_names)
        self.assertEqual(hap_real.read_bytes(), modified_bytes)
        self.assertEqual(unknown_real.read_bytes(), b"keep\n")
        self.assertIn("frontera-gwlink", adapter.passwd)
        self.assertIn("frontera-gwlink", adapter.groups)
        # Journal MUST remain because rollback was incomplete
        self.assertTrue(adapter._to_real(MOD.JOURNAL_PATH).exists())

        # Unchanged gateway files, program files, units, and unused frontera-gateway account WERE cleanly removed
        self.assertFalse(adapter._to_real(MOD.GATEWAY_DIR).exists())
        self.assertFalse(adapter._to_real(MOD.LIBEXEC_ROOT).exists())
        self.assertFalse(adapter._to_real(f"/{MOD.GWLINK_SERVICE_REL}").exists())
        self.assertNotIn("frontera-gateway", adapter.passwd)
        self.assertNotIn("frontera-gateway", adapter.groups)

        # Wrong side rollback refused while journal exists
        with self.assertRaisesRegex(InstallError, "journal side does not match"):
            MOD.execute(parse_args("rollback", "mplink", host), adapter)

        # After operator manually removes the edited & unknown files, retry rollback finishes cleanly
        hap_real.unlink()
        unknown_real.unlink()
        rb2 = MOD.execute(parse_args("rollback", "gwlink", host), adapter)
        self.assertEqual(rb2["status"], "rolled_back")
        self.assertEqual(rb2["preserved"], [])
        self.assertFalse(adapter._to_real(MOD.ETC_ROOT).exists())
        self.assertFalse(adapter._to_real(MOD.STATE_ROOT).exists())
        self.assertNotIn("frontera-gwlink", adapter.passwd)
        self.assertNotIn("frontera-gwlink", adapter.groups)

    def test_rollback_preserves_modified_or_active_account_and_unknown_state_file(self) -> None:
        # Modified user shell preserved on rollback
        adapter, staged, host = self.make_env("mplink")
        MOD.execute(parse_args("install-disabled", "mplink", host, staged), adapter)
        orig = adapter.passwd["frontera-mplink"]
        adapter.passwd["frontera-mplink"] = PasswdEntry(orig.name, orig.uid, orig.gid, orig.home, "/bin/bash")
        rb = MOD.execute(parse_args("rollback", "mplink", host), adapter)
        self.assertEqual(rb["status"], "incomplete_rollback")
        self.assertIn("frontera-mplink", adapter.passwd)
        self.assertIn("frontera-mplink", adapter.groups)
        self.assertTrue(adapter._to_real(MOD.JOURNAL_PATH).exists())

        # Unknown file in /var/lib/frontera-v2/install preserves journal.jsonl and reports incomplete cleanup
        adapter2, staged2, host2 = self.make_env("mplink")
        MOD.execute(parse_args("install-disabled", "mplink", host2, staged2), adapter2)
        stray = adapter2.put_file(f"{MOD.STATE_INSTALL_DIR}/stray.txt", b"evidence\n", uid=0, gid=0, mode=0o600)
        rb2 = MOD.execute(parse_args("rollback", "mplink", host2), adapter2)
        self.assertEqual(rb2["status"], "incomplete_rollback")
        self.assertTrue(stray.exists())
        self.assertTrue(adapter2._to_real(MOD.JOURNAL_PATH).exists())

    # --- CLI strictness (no production test switches or alternate root) ---

    def test_cli_has_no_test_switches_or_alternate_root(self) -> None:
        parser = MOD.build_parser()
        for bad_flag in ("--root", "--alt-root", "--mock", "--test", "--dry-run", "--force", "--skip-checks"):
            with self.subTest(bad_flag=bad_flag):
                with self.assertRaises(SystemExit) as ctx:
                    parser.parse_args(["rollback", "--side", "gwlink", "--hostname", "h1", bad_flag, "/tmp"])
                self.assertEqual(ctx.exception.code, 2)

        # Repeated option refused
        with self.assertRaises(SystemExit) as ctx:
            parser.parse_args(["rollback", "--side", "gwlink", "--side", "mplink", "--hostname", "h1"])
        self.assertEqual(ctx.exception.code, 2)

        # Abbreviated option refused
        with self.assertRaises(SystemExit) as ctx:
            parser.parse_args(["rollback", "--sid", "gwlink", "--hostname", "h1"])
        self.assertEqual(ctx.exception.code, 2)

        # --secret-file rejected on verify-disabled and rollback
        with self.assertRaises(SystemExit) as ctx:
            parser.parse_args(["rollback", "--side", "gwlink", "--hostname", "h1", "--secret-file", "/tmp/s"])
        self.assertEqual(ctx.exception.code, 2)

        # Single legacy --confirm-pilot-retired rejected; confirmation flags rejected on rollback
        with self.assertRaises(SystemExit) as ctx:
            parser.parse_args(["plan", "--side", "gwlink", "--hostname", "h1", "--confirm-pilot-retired"])
        self.assertEqual(ctx.exception.code, 2)
        with self.assertRaises(SystemExit) as ctx:
            parser.parse_args(["rollback", "--side", "gwlink", "--hostname", "h1", "--confirm-relay-pilot-retired"])
        self.assertEqual(ctx.exception.code, 2)

        # Repeated boolean confirmation flag refused
        adapter, staged, host = self.make_env("gwlink")
        argv = ["plan", "--side", "gwlink", "--hostname", host,
                "--confirm-relay-pilot-retired", "--confirm-relay-pilot-retired", "--confirm-milepost-pilot-retired"]
        for key in (
            "program_zip", "program_zip_sha256", "prepared_dir", "prepared_manifest_sha256",
            "links", "links_sha256", "config", "config_sha256",
            "gateway_receipt", "gateway_receipt_sha256", "milepost_receipt", "milepost_receipt_sha256",
            "secret_file",
        ):
            argv.extend(["--" + key.replace("_", "-"), staged[key]])
        with self.assertRaises(SystemExit) as ctx:
            parser.parse_args(argv)
        self.assertEqual(ctx.exception.code, 2)

    # --- Requirement 1: Rollback pre-deletion state/process checks & begin-only ownership safety ---

    def test_rollback_rejects_active_pending_enabled_and_unknown_states_without_mutation(self) -> None:
        adapter, staged, host = self.make_env("gwlink")
        MOD.execute(parse_args("install-disabled", "gwlink", host, staged), adapter)
        gw_uid = adapter.passwd["frontera-gateway"].uid
        gw_gid = adapter.groups["frontera-gateway"].gid

        tracked_paths = (
            "/etc/frontera-v2/gwlink/haproxy.cfg",
            MOD.GATEWAY_CONFIG_PATH,
            MOD.GATEWAY_SECRET_PATH,
            f"/{MOD.GWLINK_SERVICE_REL}",
            f"/{MOD.GATEWAY_SERVICE_REL}",
            MOD.RECEIPT_PATH,
            MOD.JOURNAL_PATH,
        )
        before_bytes = {p: adapter._to_real(p).read_bytes() for p in tracked_paths}

        def assert_unchanged() -> None:
            for p, data in before_bytes.items():
                self.assertTrue(adapter._to_real(p).exists(), p)
                self.assertEqual(adapter._to_real(p).read_bytes(), data, p)
            self.assertIn("frontera-gateway", adapter.passwd)
            self.assertIn("frontera-gwlink", adapter.passwd)
            self.assertIn("frontera-gateway", adapter.groups)
            self.assertIn("frontera-gwlink", adapter.groups)

        def reset_overrides() -> None:
            adapter.show_overrides.clear()
            adapter.extra_unit_files.clear()
            adapter.extra_units_output = b""
            adapter.extra_jobs_output = b""
            adapter.extra_timers_output = b""
            adapter.systemctl_returncode_overrides.clear()
            adapter.list_processes_error = None
            adapter.processes = [p for p in adapter.processes if p.pid in (1, 4242)]

        scenarios: list[tuple[str, Callable[[], None]]] = [
            ("active_service", lambda: adapter.show_overrides.update({"frontera-gwlink.service": {"ActiveState": "active", "SubState": "running"}})),
            ("activating_service", lambda: adapter.show_overrides.update({"frontera-gateway.service": {"ActiveState": "activating"}})),
            ("failed_service", lambda: adapter.show_overrides.update({"frontera-gateway.service": {"ActiveState": "failed", "SubState": "failed"}})),
            ("enabled_in_show", lambda: adapter.show_overrides.update({"frontera-gwlink.service": {"UnitFileState": "enabled"}})),
            ("enabled_in_list_unit_files", lambda: adapter.extra_unit_files.update({"frontera-gwlink.service": "enabled"})),
            ("unknown_load_state", lambda: adapter.show_overrides.update({"frontera-gwlink.service": {"LoadState": "error"}})),
            ("nonzero_main_pid", lambda: adapter.show_overrides.update({"frontera-gwlink.service": {"MainPID": "7777"}})),
            ("pending_job", lambda: setattr(adapter, "extra_jobs_output", b"42 frontera-gwlink.service start waiting\n")),
            ("active_timer", lambda: setattr(adapter, "extra_timers_output", b"Mon frontera-cert-check@gwlink.timer frontera-cert-check@gwlink.service\n")),
            ("drop_in_override", lambda: adapter.show_overrides.update({"frontera-gwlink.service": {"DropInPaths": "/etc/systemd/system/frontera-gwlink.service.d/x.conf"}})),
            ("systemctl_show_error", lambda: adapter.systemctl_returncode_overrides.update({"show": 1})),
            ("systemctl_jobs_error", lambda: adapter.systemctl_returncode_overrides.update({"list-jobs": 1})),
            ("proc_scan_error", lambda: setattr(adapter, "list_processes_error", "cannot inspect /proc")),
            ("associated_uid_process", lambda: adapter.processes.append(
                ProcessInfo(8888, 1, (gw_uid,), (gw_gid,), "/usr/local/libexec/frontera-v2/frontera-gateway", (), comm="frontera-gateway")
            )),
            ("associated_cgroup_process", lambda: adapter.processes.append(
                ProcessInfo(8889, 1, (1000,), (1000,), "/usr/bin/sleep", (), cgroup="0::/system.slice/frontera-gwlink.service", comm="sleep")
            )),
        ]
        for label, apply_fault in scenarios:
            with self.subTest(scenario=label):
                reset_overrides()
                apply_fault()
                with self.assertRaises(InstallError):
                    MOD.execute(parse_args("rollback", "gwlink", host), adapter)
                assert_unchanged()

        reset_overrides()
        rb = MOD.execute(parse_args("rollback", "gwlink", host), adapter)
        self.assertEqual(rb["status"], "rolled_back")

    def test_rollback_preserves_install_when_pilot_returns_or_bus_fails(self) -> None:
        for side, role in (("gwlink", "gateway"), ("mplink", "portal")):
            adapter, staged, host = self.make_env(side)
            MOD.execute(parse_args("install-disabled", side, host, staged), adapter)
            unit = f"frontera-pilot-01a266a6-{role}.service"
            before = {path: path.read_bytes() for path in adapter._to_real("/").rglob("*")
                      if path.is_file() and not path.is_symlink()}
            for state in (
                {"show": {unit: {"LoadState": "loaded", "ActiveState": "active",
                                 "SubState": "running", "MainPID": "7777"}}},
                {"list_jobs": f"42 {unit} start waiting\n".encode()},
                {"returncode": 1},
            ):
                with self.subTest(side=side, state=state):
                    adapter.user_managers[1000] = state
                    with self.assertRaises(InstallError):
                        MOD.execute(parse_args("rollback", side, host), adapter)
                    self.assertEqual(before, {path: path.read_bytes() for path in before})
                    self.assertIn("frontera-" + side, adapter.passwd)
            adapter.user_managers[1000] = {}
            self.assertEqual(MOD.execute(parse_args("rollback", side, host), adapter)["status"], "rolled_back")

    def test_journal_io_failure_freezes_sequence_and_prevents_followup_records(self) -> None:
        from unittest.mock import Mock
        for phase in ("begin", "done", "status"):
            for method in ("write_all", "fsync_fd"):
                with self.subTest(phase=phase, operation=method):
                    disk = Mock()
                    journal = MOD.WriteAheadJournal(disk, 9, state_dirs=[])
                    if phase != "begin":
                        journal.begin("file")
                    if phase == "status":
                        journal.done(1, "file")
                    snapshot = (journal._seq, journal._expecting_done)
                    getattr(disk, method).side_effect = OSError(errno.EIO, "synthetic write failure")
                    with self.assertRaises(OSError):
                        if phase == "begin":
                            journal.begin("file")
                        elif phase == "done":
                            journal.done(1, "file")
                        else:
                            journal.status("completed")
                    self.assertTrue(journal.io_failed)
                    self.assertFalse(journal.terminal)
                    self.assertEqual(snapshot, (journal._seq, journal._expecting_done))
                    calls = list(disk.method_calls)
                    with self.assertRaises(InstallError):
                        journal.status("failed")
                    self.assertEqual(calls, disk.method_calls)

    def test_process_disappearance_is_distinct_from_access_denied(self) -> None:
        from unittest.mock import patch
        adapter = MOD.LinuxOSAdapter()
        with patch.object(adapter, "current_pid", return_value=1), patch.object(MOD.os, "listdir", return_value=["88"]):
            for code in (errno.ENOENT, errno.ESRCH, errno.EPERM, errno.EACCES):
                with patch.object(adapter, "_read_proc_text", side_effect=OSError(code, "test")):
                    if code in (errno.ENOENT, errno.ESRCH):
                        self.assertEqual(adapter.list_processes(), [])
                    else:
                        with self.assertRaisesRegex(InstallError, "process status"):
                            adapter.list_processes()

    def test_rollback_accounts_for_missing_partial_units(self) -> None:
        adapter, staged, host = self.make_env("gwlink")

        # Interrupt after 1st systemd unit is installed, before 2nd unit is staged
        def interrupt_before_second_unit(vpath: str) -> None:
            if vpath.startswith(f"{MOD.SYSTEMD_DIR}/.frontera-cert-check@.timer.stage."):
                raise InterruptedError("interrupt mid-unit install")

        adapter.hooks["before_create_file"] = interrupt_before_second_unit
        with self.assertRaises(InterruptedError):
            MOD.execute(parse_args("install-disabled", "gwlink", host, staged), adapter)
        adapter.hooks.clear()

        self.assertTrue(adapter._to_real(f"/{MOD.CERT_SERVICE_REL}").exists())
        self.assertFalse(adapter._to_real(f"/{MOD.CERT_TIMER_REL}").exists())
        self.assertFalse(adapter._to_real(f"/{MOD.GWLINK_SERVICE_REL}").exists())

        # If a missing/partial unit reports active/enabled, rollback still rejects without mutation
        adapter.show_overrides["frontera-cert-check@gwlink.service"] = {"ActiveState": "active"}
        with self.assertRaises(InstallError):
            MOD.execute(parse_args("rollback", "gwlink", host), adapter)
        self.assertTrue(adapter._to_real(f"/{MOD.CERT_SERVICE_REL}").exists())
        adapter.show_overrides.clear()

        # Once states are cleanly inactive/not-found, partial units roll back cleanly
        rb = MOD.execute(parse_args("rollback", "gwlink", host), adapter)
        self.assertEqual(rb["status"], "rolled_back")
        self.assertTrue(rb["daemon_reloaded"])
        self.assertFalse(adapter._to_real(f"/{MOD.CERT_SERVICE_REL}").exists())
        self.assertFalse(adapter._to_real(MOD.STATE_ROOT).exists())

    def test_rollback_collisions_and_create_before_done_interrupts_preserve_and_retain_accounts(self) -> None:
        # 1. File collision (foreign file appears right before link_noreplace)
        adapter, staged, host = self.make_env("gwlink")
        foreign_bytes = b"foreign-owned-content\n"

        def inject_file_collision(dst_vpath: str, _src_vpath: str) -> None:
            if dst_vpath == "/etc/frontera-v2/gwlink/haproxy.cfg":
                adapter.put_file(dst_vpath, foreign_bytes, uid=0, gid=0, mode=0o600)

        adapter.hooks["before_link_file"] = inject_file_collision
        with self.assertRaises(FileExistsError):
            MOD.execute(parse_args("install-disabled", "gwlink", host, staged), adapter)
        adapter.hooks.clear()

        rb = MOD.execute(parse_args("rollback", "gwlink", host), adapter)
        self.assertEqual(rb["status"], "incomplete_rollback")
        self.assertEqual(adapter._to_real("/etc/frontera-v2/gwlink/haproxy.cfg").read_bytes(), foreign_bytes)
        self.assertIn("frontera-gwlink", adapter.passwd)
        self.assertIn("frontera-gwlink", adapter.groups)
        self.assertTrue(adapter._to_real(MOD.JOURNAL_PATH).exists())

        # 2. Dir collision
        adapter2, staged2, host2 = self.make_env("gwlink")

        def inject_dir_collision(vpath: str) -> None:
            if vpath == "/etc/frontera-v2/gwlink":
                adapter2.put_dir(vpath, uid=0, gid=0, mode=0o755)

        adapter2.hooks["before_mkdir"] = inject_dir_collision
        with self.assertRaises(FileExistsError):
            MOD.execute(parse_args("install-disabled", "gwlink", host2, staged2), adapter2)
        adapter2.hooks.clear()

        rb2 = MOD.execute(parse_args("rollback", "gwlink", host2), adapter2)
        self.assertEqual(rb2["status"], "incomplete_rollback")
        self.assertTrue(adapter2._to_real("/etc/frontera-v2/gwlink").is_dir())
        self.assertIn("frontera-gwlink", adapter2.passwd)
        self.assertIn("frontera-gwlink", adapter2.groups)
        self.assertTrue(adapter2._to_real(MOD.JOURNAL_PATH).exists())

        # 3. User collision
        adapter3, staged3, host3 = self.make_env("gwlink")

        def inject_user_collision(name: str) -> None:
            if name == "frontera-gateway":
                adapter3.passwd[name] = PasswdEntry(name, 950, 950, "/nonexistent", MOD.SYSTEM_NOLOGIN)
                adapter3.account_locked[name] = True

        adapter3.hooks["before_create_user"] = inject_user_collision
        with self.assertRaises(InstallError):
            MOD.execute(parse_args("install-disabled", "gwlink", host3, staged3), adapter3)
        adapter3.hooks.clear()

        rb3 = MOD.execute(parse_args("rollback", "gwlink", host3), adapter3)
        self.assertEqual(rb3["status"], "incomplete_rollback")
        self.assertIn("frontera-gateway", adapter3.passwd)
        self.assertEqual(adapter3.passwd["frontera-gateway"].uid, 950)
        self.assertIn("frontera-gateway", adapter3.groups)
        self.assertTrue(adapter3._to_real(MOD.JOURNAL_PATH).exists())

        # 4. Group collision
        adapter4, staged4, host4 = self.make_env("gwlink")

        def inject_group_collision(name: str) -> None:
            if name == "frontera-gateway":
                adapter4.groups[name] = GroupEntry(name, 951, ())

        adapter4.hooks["before_create_group"] = inject_group_collision
        with self.assertRaises(InstallError):
            MOD.execute(parse_args("install-disabled", "gwlink", host4, staged4), adapter4)
        adapter4.hooks.clear()

        rb4 = MOD.execute(parse_args("rollback", "gwlink", host4), adapter4)
        self.assertEqual(rb4["status"], "incomplete_rollback")
        self.assertIn("frontera-gateway", adapter4.groups)
        self.assertEqual(adapter4.groups["frontera-gateway"].gid, 951)
        self.assertTrue(adapter4._to_real(MOD.JOURNAL_PATH).exists())

        # 5. Create-before-done interrupts (file, unit file, dir, user, group) -> MUST preserve & retain accounts
        # 5a. File create-before-done
        a_f, s_f, h_f = self.make_env("gwlink")
        a_f.hooks["after_link_file"] = lambda dst, _src: (
            (_ for _ in ()).throw(InterruptedError("create-before-done file"))
            if dst == "/etc/frontera-v2/gwlink/haproxy.cfg" else None
        )
        with self.assertRaises(InterruptedError):
            MOD.execute(parse_args("install-disabled", "gwlink", h_f, s_f), a_f)
        a_f.hooks.clear()
        self.assertTrue(a_f._to_real("/etc/frontera-v2/gwlink/haproxy.cfg").exists())
        rb_f = MOD.execute(parse_args("rollback", "gwlink", h_f), a_f)
        self.assertEqual(rb_f["status"], "incomplete_rollback")
        self.assertTrue(a_f._to_real("/etc/frontera-v2/gwlink/haproxy.cfg").exists())
        self.assertIn("frontera-gwlink", a_f.passwd)
        self.assertIn("frontera-gwlink", a_f.groups)

        # 5b. Systemd unit create-before-done retains dependent service account
        a_ufile, s_ufile, h_ufile = self.make_env("gwlink")
        a_ufile.hooks["after_link_file"] = lambda dst, _src: (
            (_ for _ in ()).throw(InterruptedError("create-before-done unit"))
            if dst == f"/{MOD.GWLINK_SERVICE_REL}" else None
        )
        with self.assertRaises(InterruptedError):
            MOD.execute(parse_args("install-disabled", "gwlink", h_ufile, s_ufile), a_ufile)
        a_ufile.hooks.clear()
        rb_ufile = MOD.execute(parse_args("rollback", "gwlink", h_ufile), a_ufile)
        self.assertEqual(rb_ufile["status"], "incomplete_rollback")
        self.assertTrue(a_ufile._to_real(f"/{MOD.GWLINK_SERVICE_REL}").exists())
        self.assertIn("frontera-gwlink", a_ufile.passwd)
        self.assertIn("frontera-gwlink", a_ufile.groups)

        # 5c. Dir create-before-done
        a_d, s_d, h_d = self.make_env("gwlink")
        a_d.hooks["after_mkdir"] = lambda vp: (
            (_ for _ in ()).throw(InterruptedError("create-before-done dir"))
            if vp == "/etc/frontera-v2/gwlink" else None
        )
        with self.assertRaises(InterruptedError):
            MOD.execute(parse_args("install-disabled", "gwlink", h_d, s_d), a_d)
        a_d.hooks.clear()
        rb_d = MOD.execute(parse_args("rollback", "gwlink", h_d), a_d)
        self.assertEqual(rb_d["status"], "incomplete_rollback")
        self.assertTrue(a_d._to_real("/etc/frontera-v2/gwlink").is_dir())
        self.assertIn("frontera-gwlink", a_d.passwd)
        self.assertIn("frontera-gwlink", a_d.groups)

        # 5d. User create-before-done
        a_usr, s_usr, h_usr = self.make_env("gwlink")
        a_usr.hooks["after_create_user"] = lambda name: (
            (_ for _ in ()).throw(InterruptedError("create-before-done user"))
            if name == "frontera-gateway" else None
        )
        with self.assertRaises(InterruptedError):
            MOD.execute(parse_args("install-disabled", "gwlink", h_usr, s_usr), a_usr)
        a_usr.hooks.clear()
        rb_usr = MOD.execute(parse_args("rollback", "gwlink", h_usr), a_usr)
        self.assertEqual(rb_usr["status"], "incomplete_rollback")
        self.assertIn("frontera-gateway", a_usr.passwd)
        self.assertIn("frontera-gateway", a_usr.groups)

        # 5e. Group create-before-done
        a_grp, s_grp, h_grp = self.make_env("gwlink")
        a_grp.hooks["after_create_group"] = lambda name: (
            (_ for _ in ()).throw(InterruptedError("create-before-done group"))
            if name == "frontera-gateway" else None
        )
        with self.assertRaises(InterruptedError):
            MOD.execute(parse_args("install-disabled", "gwlink", h_grp, s_grp), a_grp)
        a_grp.hooks.clear()
        rb_grp = MOD.execute(parse_args("rollback", "gwlink", h_grp), a_grp)
        self.assertEqual(rb_grp["status"], "incomplete_rollback")
        self.assertIn("frontera-gateway", a_grp.groups)

    # --- Requirement 2: Strict journal validation, canonical receipt, identity binding, atomic publish ---

    def test_journal_validation_rejects_truncation_missing_records_tamper_and_replacement(self) -> None:
        adapter, staged, host = self.make_env("gwlink")
        adapter.put_file("/etc/hosts", b"127.0.0.1 localhost\n", uid=0, gid=0, mode=0o644)
        MOD.execute(parse_args("install-disabled", "gwlink", host, staged), adapter)

        j_real = adapter._to_real(MOD.JOURNAL_PATH)
        orig_raw = j_real.read_bytes()
        orig_lines = orig_raw[:-1].split(b"\n")
        orig_recs = [json.loads(ln.decode("ascii")) for ln in orig_lines]

        def encode_recs(recs: list[dict[str, Any]]) -> bytes:
            return b"".join(
                (json.dumps(r, sort_keys=True, separators=(",", ":"), ensure_ascii=True) + "\n").encode("ascii")
                for r in recs
            )

        def write_inplace(data: bytes) -> None:
            j_real.write_bytes(data)

        # 1. Truncated header
        write_inplace(orig_lines[0][:35])
        with self.assertRaises(InstallError):
            MOD.execute(parse_args("verify-disabled", "gwlink", host, staged), adapter)
        with self.assertRaises(InstallError):
            MOD.execute(parse_args("rollback", "gwlink", host), adapter)
        self.assertTrue(adapter._to_real("/etc/frontera-v2/gwlink/haproxy.cfg").exists())

        # 2. Truncated tail (partial last line without trailing LF)
        write_inplace(orig_raw[:-12])
        with self.assertRaises(InstallError):
            MOD.execute(parse_args("verify-disabled", "gwlink", host, staged), adapter)
        with self.assertRaises(InstallError):
            MOD.execute(parse_args("rollback", "gwlink", host), adapter)
        self.assertTrue(adapter._to_real("/etc/frontera-v2/gwlink/haproxy.cfg").exists())

        # 3. Removed completed status record -> verify-disabled MUST reject
        write_inplace(encode_recs(orig_recs[:-1]))
        with self.assertRaisesRegex(InstallError, "not in completed state"):
            MOD.execute(parse_args("verify-disabled", "gwlink", host, staged), adapter)

        # 4. Removed receipt step while keeping completed status (both original and renumbered status seq) -> rejected
        no_receipt_recs = [r for r in orig_recs if r.get("path") != MOD.RECEIPT_PATH]
        write_inplace(encode_recs(no_receipt_recs))
        with self.assertRaises(InstallError):
            MOD.execute(parse_args("verify-disabled", "gwlink", host, staged), adapter)
        with self.assertRaises(InstallError):
            MOD.execute(parse_args("rollback", "gwlink", host), adapter)
        no_receipt_renum = [dict(r) for r in no_receipt_recs]
        no_receipt_renum[-1]["seq"] -= 1
        write_inplace(encode_recs(no_receipt_renum))
        with self.assertRaisesRegex(InstallError, "missing required inventory"):
            MOD.execute(parse_args("verify-disabled", "gwlink", host, staged), adapter)
        with self.assertRaisesRegex(InstallError, "missing required inventory"):
            MOD.execute(parse_args("rollback", "gwlink", host), adapter)

        # 5. Removed a middle done record while leaving subsequent steps -> rejected
        hap_done_idx = next(
            i for i, r in enumerate(orig_recs)
            if r.get("phase") == "done" and r.get("path") == "/etc/frontera-v2/gwlink/haproxy.cfg"
        )
        write_inplace(encode_recs(orig_recs[:hap_done_idx] + orig_recs[hap_done_idx + 1:]))
        with self.assertRaises(InstallError):
            MOD.execute(parse_args("verify-disabled", "gwlink", host, staged), adapter)
        with self.assertRaises(InstallError):
            MOD.execute(parse_args("rollback", "gwlink", host), adapter)

        # 6. Changed file path in journal to /etc/hosts -> rejected BEFORE any mutation
        tampered_path = [dict(r) for r in orig_recs]
        for r in tampered_path:
            if r.get("path") == "/etc/frontera-v2/gwlink/haproxy.cfg":
                r["path"] = "/etc/hosts"
        write_inplace(encode_recs(tampered_path))
        with self.assertRaises(InstallError):
            MOD.execute(parse_args("rollback", "gwlink", host), adapter)
        self.assertTrue(adapter._to_real("/etc/hosts").exists())
        self.assertTrue(adapter._to_real("/etc/frontera-v2/gwlink/haproxy.cfg").exists())

        # 7. Changed account name in journal to operator -> rejected BEFORE any mutation
        tampered_name = [dict(r) for r in orig_recs]
        for r in tampered_name:
            if r.get("kind") == "user" and r.get("name") == "frontera-gwlink":
                r["name"] = "operator"
        write_inplace(encode_recs(tampered_name))
        with self.assertRaises(InstallError):
            MOD.execute(parse_args("rollback", "gwlink", host), adapter)
        self.assertIn("operator", adapter.passwd)

        # 8. Arbitrary unknown kind -> rejected
        bad_kind = list(orig_recs[:-1]) + [{"kind": "exec", "phase": "begin", "seq": orig_recs[-1]["seq"], "cmd": "id"}]
        write_inplace(encode_recs(bad_kind))
        with self.assertRaises(InstallError):
            MOD.execute(parse_args("rollback", "gwlink", host), adapter)

        # 9. Begin/done metadata mismatch -> rejected
        bad_done = [dict(r) for r in orig_recs]
        bad_done[hap_done_idx]["sha256"] = "e" * 64
        write_inplace(encode_recs(bad_done))
        with self.assertRaises(InstallError):
            MOD.execute(parse_args("rollback", "gwlink", host), adapter)

        # 10. Changed installer_sha256 in header -> rejected by both verify-disabled and rollback
        bad_hash = [dict(r) for r in orig_recs]
        bad_hash[0]["installer_sha256"] = "d" * 64
        write_inplace(encode_recs(bad_hash))
        with self.assertRaisesRegex(InstallError, "installer_sha256"):
            MOD.execute(parse_args("verify-disabled", "gwlink", host, staged), adapter)
        with self.assertRaisesRegex(InstallError, "installer_sha256"):
            MOD.execute(parse_args("rollback", "gwlink", host), adapter)

        # Restore original bytes -> verify-disabled passes again
        write_inplace(orig_raw)
        self.assertEqual(MOD.execute(parse_args("verify-disabled", "gwlink", host, staged), adapter)["status"], "verified_disabled")

        # 10b. Changed bootstrap script on disk (running installer hash differs from header) -> rejected
        boot_real = adapter._to_real(adapter.bootstrap_path)
        orig_boot = boot_real.read_bytes()
        boot_real.write_bytes(orig_boot + b"# altered\n")
        with self.assertRaisesRegex(InstallError, "installer_sha256"):
            MOD.execute(parse_args("verify-disabled", "gwlink", host, staged), adapter)
        with self.assertRaisesRegex(InstallError, "installer_sha256"):
            MOD.execute(parse_args("rollback", "gwlink", host), adapter)
        boot_real.write_bytes(orig_boot)

        # 11. Identical-byte replacement of journal.jsonl (new inode, exact same bytes) -> rejected!
        replace_file_new_inode(adapter, MOD.JOURNAL_PATH, orig_raw, uid=0, gid=0, mode=0o600)
        with self.assertRaisesRegex(InstallError, "device/inode binding"):
            MOD.execute(parse_args("verify-disabled", "gwlink", host, staged), adapter)
        with self.assertRaisesRegex(InstallError, "device/inode binding"):
            MOD.execute(parse_args("rollback", "gwlink", host), adapter)

        # 12. Changed state-directory identity (recreated /var/lib/frontera-v2/install) -> rejected!
        adapter_sd, staged_sd, host_sd = self.make_env("mplink")
        MOD.execute(parse_args("install-disabled", "mplink", host_sd, staged_sd), adapter_sd)
        j_sd_raw = adapter_sd._to_real(MOD.JOURNAL_PATH).read_bytes()
        r_sd_raw = adapter_sd._to_real(MOD.RECEIPT_PATH).read_bytes()
        a_sd_raw = adapter_sd._to_real(MOD.INERT_APACHE_PATH).read_bytes()
        inst_real = adapter_sd._to_real(MOD.STATE_INSTALL_DIR)
        old_backup = inst_real.with_name("install-old")
        os.rename(inst_real, old_backup)
        adapter_sd.put_dir(MOD.STATE_INSTALL_DIR, uid=0, gid=0, mode=0o700)
        adapter_sd.put_file(MOD.JOURNAL_PATH, j_sd_raw, uid=0, gid=0, mode=0o600)
        adapter_sd.put_file(MOD.RECEIPT_PATH, r_sd_raw, uid=0, gid=0, mode=0o400)
        adapter_sd.put_file(MOD.INERT_APACHE_PATH, a_sd_raw, uid=0, gid=0, mode=0o400)
        with self.assertRaisesRegex(InstallError, "state install directory identity"):
            MOD.execute(parse_args("verify-disabled", "mplink", host_sd, staged_sd), adapter_sd)
        with self.assertRaisesRegex(InstallError, "state install directory identity"):
            MOD.execute(parse_args("rollback", "mplink", host_sd), adapter_sd)

    def test_verify_disabled_canonical_receipt_inventory_and_identical_byte_replacement(self) -> None:
        adapter, staged, host = self.make_env("gwlink")
        MOD.execute(parse_args("install-disabled", "gwlink", host, staged), adapter)

        # Check header pins tamper rejected (journal only pins dev/ino, so restoring original bytes re-passes)
        j_real = adapter._to_real(MOD.JOURNAL_PATH)
        orig_journal = j_real.read_bytes()
        recs = read_journal_records(adapter)
        recs[0]["pins"] = dict(recs[0]["pins"], links_sha256="a" * 64)
        j_real.write_bytes(
            b"".join((json.dumps(r, sort_keys=True, separators=(",", ":"), ensure_ascii=True) + "\n").encode("ascii") for r in recs)
        )
        with self.assertRaisesRegex(InstallError, "header pins"):
            MOD.execute(parse_args("verify-disabled", "gwlink", host, staged), adapter)
        j_real.write_bytes(orig_journal)
        self.assertEqual(MOD.execute(parse_args("verify-disabled", "gwlink", host, staged), adapter)["status"], "verified_disabled")

        # Receipt field tampering (same inode): time, accounts, units, installer_sha256, extra key, non-canonical JSON
        r_real = adapter._to_real(MOD.RECEIPT_PATH)
        orig_receipt_bytes = r_real.read_bytes()
        orig_receipt = json.loads(orig_receipt_bytes.decode("ascii"))

        def write_receipt_inplace(obj: dict[str, Any], *, compact: bool = False) -> bytes:
            if compact:
                data = (json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True) + "\n").encode("ascii")
            else:
                data = (json.dumps(obj, indent=2, sort_keys=True, ensure_ascii=True) + "\n").encode("ascii")
            r_real.write_bytes(data)
            return data

        bad_time = dict(orig_receipt, installed_utc="2026-12-15T00:00:00+00:00")
        bad_units = dict(orig_receipt, units=list(reversed(orig_receipt["units"])))
        bad_accts = dict(orig_receipt, accounts={"groups": orig_receipt["accounts"]["groups"], "users": []})
        bad_hash = dict(orig_receipt, installer_sha256="c" * 64)
        bad_extra = dict(orig_receipt, extra_field=True)
        for label, obj, compact in (
            ("installed_utc", bad_time, False),
            ("units", bad_units, False),
            ("accounts", bad_accts, False),
            ("installer_sha256", bad_hash, False),
            ("extra_field", bad_extra, False),
            ("non_canonical_json", orig_receipt, True),
        ):
            with self.subTest(receipt_tamper=label):
                write_receipt_inplace(obj, compact=compact)
                with self.assertRaises(InstallError):
                    MOD.execute(parse_args("verify-disabled", "gwlink", host, staged), adapter)

        # Even if journaled receipt hash/size are also rewritten to match tampered receipt, canonical reconstruction rejects!
        forged_bytes = write_receipt_inplace(bad_time, compact=False)
        forged_sha = sha256_hex(forged_bytes)
        forged_recs = [dict(r) for r in read_journal_records(adapter)]
        for r in forged_recs:
            if r.get("path") == MOD.RECEIPT_PATH:
                r["sha256"] = forged_sha
                if "length" in r:
                    r["length"] = len(forged_bytes)
                if "size" in r:
                    r["size"] = len(forged_bytes)
        j_real.write_bytes(
            b"".join((json.dumps(r, sort_keys=True, separators=(",", ":"), ensure_ascii=True) + "\n").encode("ascii") for r in forged_recs)
        )
        with self.assertRaisesRegex(InstallError, "canonical receipt"):
            MOD.execute(parse_args("verify-disabled", "gwlink", host, staged), adapter)

        # Identical-byte replacement of receipt.json (new inode, exact same bytes & 0:0 0400)
        adapter_r, staged_r, host_r = self.make_env("gwlink")
        MOD.execute(parse_args("install-disabled", "gwlink", host_r, staged_r), adapter_r)
        rcpt_r_bytes = adapter_r._to_real(MOD.RECEIPT_PATH).read_bytes()
        replace_file_new_inode(adapter_r, MOD.RECEIPT_PATH, rcpt_r_bytes, uid=0, gid=0, mode=0o400)
        with self.assertRaisesRegex(InstallError, "device/inode identity"):
            MOD.execute(parse_args("verify-disabled", "gwlink", host_r, staged_r), adapter_r)
        rb_r = MOD.execute(parse_args("rollback", "gwlink", host_r), adapter_r)
        self.assertEqual(rb_r["status"], "incomplete_rollback")
        self.assertTrue(adapter_r._to_real(MOD.RECEIPT_PATH).exists())

        # Identical-byte replacement of installed haproxy.cfg -> verify-disabled rejects & rollback preserves
        adapter2, staged2, host2 = self.make_env("gwlink")
        MOD.execute(parse_args("install-disabled", "gwlink", host2, staged2), adapter2)
        link_gid2 = adapter2.groups["frontera-gwlink"].gid
        hap_path = "/etc/frontera-v2/gwlink/haproxy.cfg"
        hap_bytes = adapter2._to_real(hap_path).read_bytes()
        replace_file_new_inode(adapter2, hap_path, hap_bytes, uid=0, gid=link_gid2, mode=0o440)
        with self.assertRaisesRegex(InstallError, "device/inode identity"):
            MOD.execute(parse_args("verify-disabled", "gwlink", host2, staged2), adapter2)
        rb2 = MOD.execute(parse_args("rollback", "gwlink", host2), adapter2)
        self.assertEqual(rb2["status"], "incomplete_rollback")
        self.assertTrue(adapter2._to_real(hap_path).exists())

        # Identical-byte replacement of installed gateway secret -> verify-disabled rejects & rollback preserves
        adapter3, staged3, host3 = self.make_env("gwlink")
        MOD.execute(parse_args("install-disabled", "gwlink", host3, staged3), adapter3)
        gw_uid3 = adapter3.passwd["frontera-gateway"].uid
        gw_gid3 = adapter3.groups["frontera-gateway"].gid
        sec_bytes = adapter3._to_real(MOD.GATEWAY_SECRET_PATH).read_bytes()
        replace_file_new_inode(adapter3, MOD.GATEWAY_SECRET_PATH, sec_bytes, uid=gw_uid3, gid=gw_gid3, mode=0o400)
        with self.assertRaisesRegex(InstallError, "device/inode identity"):
            MOD.execute(parse_args("verify-disabled", "gwlink", host3, staged3), adapter3)
        rb3 = MOD.execute(parse_args("rollback", "gwlink", host3), adapter3)
        self.assertEqual(rb3["status"], "incomplete_rollback")
        self.assertTrue(adapter3._to_real(MOD.GATEWAY_SECRET_PATH).exists())

    def test_journal_atomic_create_receipt_after_verification_and_tracked_leftovers(self) -> None:
        # 1. Interrupt during WriteAheadJournal.create before atomic publish leaves NO journal or state dirs
        adapter, staged, host = self.make_env("gwlink")
        adapter.hooks["before_write"] = lambda vp, _data: (
            (_ for _ in ()).throw(InterruptedError("interrupt staging journal"))
            if ".journal.jsonl.stage." in vp else None
        )
        with self.assertRaises(InterruptedError):
            MOD.execute(parse_args("install-disabled", "gwlink", host, staged), adapter)
        adapter.hooks.clear()
        self.assertFalse(adapter._to_real(MOD.JOURNAL_PATH).exists())
        self.assertFalse(adapter._to_real(MOD.STATE_ROOT).exists())
        self.assertEqual(MOD.execute(parse_args("plan", "gwlink", host, staged), adapter)["status"], "plan_ok")

        # 2. Verification failure prevents receipt publication while preserving rollback recovery
        adapter2, staged2, host2 = self.make_env("gwlink")
        adapter2.identity_check_result = CmdResult(0, b"admin 89 ok\nstaff 10 critical\n", b"")
        with self.assertRaises(InstallError):
            MOD.execute(parse_args("install-disabled", "gwlink", host2, staged2), adapter2)
        adapter2.identity_check_result = None
        self.assertFalse(adapter2._to_real(MOD.RECEIPT_PATH).exists())
        self.assertTrue(adapter2._to_real(MOD.JOURNAL_PATH).exists())
        with self.assertRaisesRegex(InstallError, "not in completed state"):
            MOD.execute(parse_args("verify-disabled", "gwlink", host2, staged2), adapter2)
        rb2 = MOD.execute(parse_args("rollback", "gwlink", host2), adapter2)
        self.assertEqual(rb2["status"], "rolled_back")
        self.assertFalse(adapter2._to_real(MOD.STATE_ROOT).exists())

        # 3. Interrupt after receipt published before completed status preserves rollback recovery
        adapter3, staged3, host3 = self.make_env("mplink")
        adapter3.hooks["before_write"] = lambda vp, data: (
            (_ for _ in ()).throw(InterruptedError("interrupt before completed"))
            if vp == MOD.JOURNAL_PATH and b'"state":"completed"' in data else None
        )
        with self.assertRaises(InterruptedError):
            MOD.execute(parse_args("install-disabled", "mplink", host3, staged3), adapter3)
        adapter3.hooks.clear()
        self.assertTrue(adapter3._to_real(MOD.RECEIPT_PATH).exists())
        with self.assertRaisesRegex(InstallError, "not in completed state"):
            MOD.execute(parse_args("verify-disabled", "mplink", host3, staged3), adapter3)
        rb3 = MOD.execute(parse_args("rollback", "mplink", host3), adapter3)
        self.assertEqual(rb3["status"], "rolled_back")
        self.assertFalse(adapter3._to_real(MOD.RECEIPT_PATH).exists())
        self.assertFalse(adapter3._to_real(MOD.STATE_ROOT).exists())

        # 4. Tracked leftover detected before journal deletion prevents journal removal
        adapter4, staged4, host4 = self.make_env("mplink")
        MOD.execute(parse_args("install-disabled", "mplink", host4, staged4), adapter4)

        def drop_tracked_leftover_after_reload() -> None:
            adapter4.put_file(f"/{MOD.MPLINK_SERVICE_REL}", b"stray-recreated\n", uid=0, gid=0, mode=0o644)

        adapter4.hooks["before_daemon_reload"] = drop_tracked_leftover_after_reload
        rb4 = MOD.execute(parse_args("rollback", "mplink", host4), adapter4)
        adapter4.hooks.clear()
        self.assertEqual(rb4["status"], "incomplete_rollback")
        self.assertTrue(adapter4._to_real(MOD.JOURNAL_PATH).exists())
        self.assertTrue(any(item.get("path") == f"/{MOD.MPLINK_SERVICE_REL}" for item in rb4["preserved"]))

    # --- Requirement 3: Actual pilot user units, scoped process & lock inspection, strict secret preflight ---

    def test_pilot_user_units_separate_confirmations_and_unknown_states(self) -> None:
        # Both sides require BOTH relay and milepost confirmations
        for side in MOD.SIDES:
            adapter, staged, host = self.make_env(side)
            with self.assertRaisesRegex(InstallError, "--confirm-relay-pilot-retired"):
                MOD.execute(parse_args("plan", side, host, staged, confirm_relay_pilot_retired=False), adapter)
            with self.assertRaisesRegex(InstallError, "--confirm-milepost-pilot-retired"):
                MOD.execute(parse_args("plan", side, host, staged, confirm_milepost_pilot_retired=False), adapter)

        # Active transient pilot user units on relay (gateway & ingress) and Milepost (portal)
        for side, unit in (
            ("gwlink", "frontera-pilot-01a266a6-gateway.service"),
            ("gwlink", "frontera-pilot-01a266a6-ingress.service"),
            ("mplink", "frontera-pilot-01a266a6-portal.service"),
        ):
            with self.subTest(side=side, active_pilot=unit):
                adapter, staged, host = self.make_env(side)
                adapter.user_managers[1000] = {
                    "show": {unit: {"LoadState": "loaded", "ActiveState": "active", "SubState": "running", "MainPID": "5150"}},
                }
                with self.assertRaisesRegex(InstallError, "pilot user unit"):
                    MOD.execute(parse_args("install-disabled", side, host, staged), adapter)
                self.assertFalse(adapter._to_real(MOD.STATE_ROOT).exists())
                # Verify strictly read-only user systemctl verbs only (zero pilot modifications)
                user_calls = [payload for kind, payload in adapter.calls if kind == "user_systemctl"]
                self.assertTrue(all(args[0] in MOD.ALLOWED_USER_SYSTEMCTL_VERBS for _u, args in user_calls))

        # Pending user systemd job for pilot unit -> refused before mutation
        adapter, staged, host = self.make_env("gwlink")
        adapter.user_managers[1000] = {"list_jobs": b"88 frontera-pilot-01a266a6-gateway.service start waiting\n"}
        with self.assertRaisesRegex(InstallError, "user systemd job"):
            MOD.execute(parse_args("install-disabled", "gwlink", host, staged), adapter)
        self.assertFalse(adapter._to_real(MOD.STATE_ROOT).exists())

        # Pilot transient unit file on disk under /run/user/1000/systemd/transient -> refused
        adapter_tr, staged_tr, host_tr = self.make_env("mplink")
        adapter_tr.put_dir("/run/user/1000/systemd", uid=1000, gid=1000, mode=0o755)
        adapter_tr.put_dir("/run/user/1000/systemd/transient", uid=1000, gid=1000, mode=0o755)
        adapter_tr.put_file(
            "/run/user/1000/systemd/transient/frontera-pilot-01a266a6-portal.service",
            b"[Unit]\n", uid=1000, gid=1000, mode=0o644,
        )
        with self.assertRaisesRegex(InstallError, "conflicting user systemd"):
            MOD.execute(parse_args("install-disabled", "mplink", host_tr, staged_tr), adapter_tr)
        self.assertFalse(adapter_tr._to_real(MOD.STATE_ROOT).exists())

        # Pilot process detected strictly via cgroup -> refused
        adapter_cg, staged_cg, host_cg = self.make_env("gwlink")
        adapter_cg.processes.append(
            ProcessInfo(
                9100, 1, (1000,), (1000,), "/usr/bin/env", (),
                cgroup="0::/user.slice/user-1000.slice/user@1000.service/app.slice/frontera-pilot-01a266a6-ingress.service",
                comm="env",
            )
        )
        with self.assertRaisesRegex(InstallError, "running Frontera or pilot process"):
            MOD.execute(parse_args("install-disabled", "gwlink", host_cg, staged_cg), adapter_cg)
        self.assertFalse(adapter_cg._to_real(MOD.STATE_ROOT).exists())

        # Unknown pilot user states (activating, failed, error LoadState, unreachable user manager, discovery error)
        unknown_cases: list[tuple[str, Callable[[MockOSAdapter], None]]] = [
            ("activating", lambda a: a.user_managers[1000].update({"show": {"frontera-pilot-01a266a6-gateway.service": {"ActiveState": "activating"}}})),
            ("failed", lambda a: a.user_managers[1000].update({"show": {"frontera-pilot-01a266a6-ingress.service": {"ActiveState": "failed", "SubState": "failed"}}})),
            ("load_error", lambda a: a.user_managers[1000].update({"show": {"frontera-pilot-01a266a6-gateway.service": {"LoadState": "error"}}})),
            ("user_bus_error", lambda a: a.user_managers[1000].update({"returncode": 1})),
            ("discovery_error", lambda a: setattr(a, "user_manager_discovery_error", "unknown user manager state")),
        ]
        for label, apply_state in unknown_cases:
            with self.subTest(unknown_pilot=label):
                a_unk, s_unk, h_unk = self.make_env("gwlink")
                apply_state(a_unk)
                with self.assertRaises(InstallError):
                    MOD.execute(parse_args("install-disabled", "gwlink", h_unk, s_unk), a_unk)
                self.assertFalse(a_unk._to_real(MOD.STATE_ROOT).exists())

        # Fresh pre-mutation re-check: pilot activates AFTER initial preflight, BEFORE journal creation
        a_fresh, s_fresh, h_fresh = self.make_env("gwlink")

        def activate_pilot_late(bin_path: str, ld_path: str | None) -> CmdResult:
            a_fresh.dynamic_deps_override = None
            a_fresh.user_managers[1000] = {
                "show": {"frontera-pilot-01a266a6-gateway.service": {"LoadState": "loaded", "ActiveState": "active", "SubState": "running"}},
            }
            return a_fresh.check_dynamic_deps(bin_path, ld_path)

        a_fresh.dynamic_deps_override = activate_pilot_late
        with self.assertRaisesRegex(InstallError, "pilot user unit"):
            MOD.execute(parse_args("install-disabled", "gwlink", h_fresh, s_fresh), a_fresh)
        self.assertFalse(a_fresh._to_real(MOD.STATE_ROOT).exists())

    def test_process_inspection_and_account_lock_do_not_sweep_secrets(self) -> None:
        # Unrelated connector process carrying credentials in cmdline is never flagged or read
        adapter, staged, host = self.make_env("gwlink")
        adapter.processes.append(
            ProcessInfo(
                7777, 1, (1000,), (1000,), "/usr/bin/python3.12",
                ("python3", "connector.py", "--token=SENSITIVE_CONNECTOR_CRED", "/etc/frontera-unrelated"),
                cgroup="0::/system.slice/connector.service",
                comm="python3.12",
            )
        )
        MOD.execute(parse_args("install-disabled", "gwlink", host, staged), adapter)
        self.assertEqual(MOD.execute(parse_args("verify-disabled", "gwlink", host, staged), adapter)["status"], "verified_disabled")

        # Account lock status boolean: unlocked account rejected by verify-disabled & preserved on rollback
        adapter.account_locked["frontera-gwlink"] = False
        with self.assertRaisesRegex(InstallError, "not locked"):
            MOD.execute(parse_args("verify-disabled", "gwlink", host, staged), adapter)
        rb = MOD.execute(parse_args("rollback", "gwlink", host), adapter)
        self.assertEqual(rb["status"], "incomplete_rollback")
        self.assertIn("frontera-gwlink", adapter.passwd)

        # Confirm production LinuxOSAdapter code neither sweeps /etc/shadow nor reads /proc/<pid>/cmdline
        tree = ast.parse(INSTALL_SCRIPT.read_text(encoding="utf-8"))
        linux_cls = next(n for n in tree.body if isinstance(n, ast.ClassDef) and n.name == "LinuxOSAdapter")
        doc_nodes: set[int] = set()
        for node in ast.walk(linux_cls):
            if isinstance(node, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)) and node.body:
                first = node.body[0]
                if isinstance(first, ast.Expr) and isinstance(first.value, ast.Constant) and isinstance(first.value.value, str):
                    doc_nodes.add(id(first.value))
        code_strings = [
            n.value for n in ast.walk(linux_cls)
            if isinstance(n, ast.Constant) and isinstance(n.value, str) and id(n) not in doc_nodes
        ]
        self.assertFalse(any("cmdline" in s for s in code_strings))
        self.assertFalse(any("shadow" in s for s in code_strings))
        self.assertFalse(hasattr(MOD.LinuxOSAdapter, "get_shadow_password"))

    def test_secret_preflight_format_and_trusted_ownership_ancestry(self) -> None:
        # Valid 64 lowercase hex without LF and with single trailing LF both accepted
        for valid_sec in (
            SYNTHETIC_SECRET.encode("ascii"),
            (SYNTHETIC_SECRET + "\n").encode("ascii"),
        ):
            with self.subTest(valid_len=len(valid_sec)):
                adapter, staged, host = self.make_env("gwlink")
                adapter.put_file(staged["secret_file"], valid_sec, uid=0, gid=0, mode=0o400)
                self.assertEqual(MOD.execute(parse_args("plan", "gwlink", host, staged), adapter)["status"], "plan_ok")

        # Invalid secret formats rejected
        bad_secrets: list[tuple[str, bytes]] = [
            ("all_zeros", b"0" * 64),
            ("all_zeros_lf", b"0" * 64 + b"\n"),
            ("uppercase_hex", b"A" * 64 + b"\n"),
            ("non_hex", b"g" + b"a" * 63 + b"\n"),
            ("too_short", b"a" * 63 + b"\n"),
            ("too_long", b"a" * 65),
            ("double_lf", b"a" * 64 + b"\n\n"),
            ("crlf", b"a" * 64 + b"\r\n"),
            ("leading_space", b" " + b"a" * 64),
            ("trailing_space", b"a" * 64 + b" "),
            ("nul_byte", b"a" * 63 + b"\x00"),
        ]
        for label, bad_bytes in bad_secrets:
            with self.subTest(bad_secret=label):
                adapter, staged, host = self.make_env("gwlink")
                adapter.put_file(staged["secret_file"], bad_bytes, uid=0, gid=0, mode=0o400)
                with self.assertRaises(InstallError):
                    MOD.execute(parse_args("plan", "gwlink", host, staged), adapter)

        # Invalid ownership / untrusted ancestry rejected
        # 1. Non-root owner uid
        adapter, staged, host = self.make_env("gwlink")
        adapter.set_meta(staged["secret_file"], uid=1000, gid=0, mode=0o400)
        with self.assertRaisesRegex(InstallError, "unexpected owner uid"):
            MOD.execute(parse_args("plan", "gwlink", host, staged), adapter)

        # 2. Non-root owner gid
        adapter, staged, host = self.make_env("gwlink")
        adapter.set_meta(staged["secret_file"], uid=0, gid=1000, mode=0o400)
        with self.assertRaisesRegex(InstallError, "unexpected owner gid"):
            MOD.execute(parse_args("plan", "gwlink", host, staged), adapter)

        # 3. Non-root parent directory (even when secret file itself is 0:0 0400)
        adapter, staged, host = self.make_env("gwlink")
        untrusted_sec = "/staging/gwlink/root-owned.secret"
        adapter.put_file(untrusted_sec, self.bundle["secret_bytes"], uid=0, gid=0, mode=0o400)
        with self.assertRaisesRegex(InstallError, "unsafe non-root or writable"):
            MOD.execute(parse_args("plan", "gwlink", host, staged, overrides={"secret_file": untrusted_sec}), adapter)

        # 4. Group-writable root parent directory
        adapter, staged, host = self.make_env("gwlink")
        adapter.put_dir("/root/group-writable", uid=0, gid=0, mode=0o770)
        gw_sec = "/root/group-writable/gateway.secret"
        adapter.put_file(gw_sec, self.bundle["secret_bytes"], uid=0, gid=0, mode=0o400)
        with self.assertRaisesRegex(InstallError, "unsafe non-root or writable"):
            MOD.execute(parse_args("plan", "gwlink", host, staged, overrides={"secret_file": gw_sec}), adapter)

        # 5. Sticky world-writable ancestor (/tmp)
        adapter, staged, host = self.make_env("gwlink")
        adapter.put_dir("/tmp", uid=0, gid=0, mode=0o1777)
        tmp_sec = "/tmp/gateway.secret"
        adapter.put_file(tmp_sec, self.bundle["secret_bytes"], uid=0, gid=0, mode=0o400)
        with self.assertRaisesRegex(InstallError, "unsafe non-root or writable"):
            MOD.execute(parse_args("plan", "gwlink", host, staged, overrides={"secret_file": tmp_sec}), adapter)

    # --- Requirement 4: Non-recursive freeze cleanup & staged no-replace publish ---

    def test_freeze_cleanup_non_recursive_preserves_unknown_and_reports_incomplete(self) -> None:
        # 1. Unknown file dropped inside freeze workspace is preserved and incomplete cleanup fails install BEFORE mutation
        adapter, staged, host = self.make_env("gwlink")
        dropped_paths: list[str] = []

        def drop_unknown_in_freeze(bin_path: str, ld_path: str | None) -> CmdResult:
            adapter.dynamic_deps_override = None
            freeze_root = adapter._to_real(MOD.RUN_LOCK_DIR)
            frozen, = freeze_root.glob("freeze-*")
            freeze_dir = f"{MOD.RUN_LOCK_DIR}/{frozen.name}"
            unknown_vpath = f"{freeze_dir}/unknown-evidence.txt"
            adapter.put_file(unknown_vpath, b"do-not-delete\n", uid=0, gid=0, mode=0o600)
            dropped_paths.append(unknown_vpath)
            return adapter.check_dynamic_deps(bin_path, ld_path)

        adapter.dynamic_deps_override = drop_unknown_in_freeze
        with self.assertRaisesRegex(InstallError, "incomplete freeze"):
            MOD.execute(parse_args("install-disabled", "gwlink", host, staged), adapter)
        self.assertEqual(len(dropped_paths), 1)
        self.assertTrue(adapter._to_real(dropped_paths[0]).exists())
        self.assertEqual(adapter._to_real(dropped_paths[0]).read_bytes(), b"do-not-delete\n")
        self.assertFalse(adapter._to_real(MOD.STATE_ROOT).exists())
        # Exact tracked copies WERE retired even though unknown object and non-empty parent dir stayed preserved
        freeze_dir = dropped_paths[0].rsplit("/", 1)[0]
        self.assertEqual(os.listdir(adapter._to_real(freeze_dir)), ["unknown-evidence.txt"])

        # 2. Modified tracked freeze copy is preserved and reports incomplete freeze cleanup
        adapter2, staged2, host2 = self.make_env("mplink")
        tampered_freeze_file: list[str] = []

        def tamper_tracked_freeze_file(bin_path: str, ld_path: str | None) -> CmdResult:
            adapter2.dynamic_deps_override = None
            adapter2._to_real(bin_path).write_bytes(b"modified-copy\n")
            tampered_freeze_file.append(bin_path)
            return adapter2.check_dynamic_deps(bin_path, ld_path)

        adapter2.dynamic_deps_override = tamper_tracked_freeze_file
        with self.assertRaisesRegex(InstallError, "incomplete freeze"):
            MOD.execute(parse_args("plan", "mplink", host2, staged2), adapter2)
        self.assertEqual(len(tampered_freeze_file), 1)
        self.assertTrue(adapter2._to_real(tampered_freeze_file[0]).exists())
        self.assertEqual(adapter2._to_real(tampered_freeze_file[0]).read_bytes(), b"modified-copy\n")

    def test_write_exclusive_file_stages_privately_and_publishes_noreplace(self) -> None:
        adapter, _staged, _host = self.make_env("gwlink")
        adapter.put_dir("/work", uid=0, gid=0, mode=0o700)
        root_fd = adapter.open_root_dir()
        work_fd = adapter.open_dir(root_fd, "work")
        try:
            # Mid-write failure leaves no partial destination file and cleans up stage file
            adapter.hooks["before_write"] = lambda _vp, _d: (_ for _ in ()).throw(InterruptedError("mid-write"))
            with self.assertRaises(InterruptedError):
                MOD.write_exclusive_file(adapter, work_fd, "target.cfg", b"secret-content\n", 0, 0, 0o400)
            adapter.hooks.clear()
            self.assertEqual(os.listdir(adapter._to_real("/work")), [])

            # Race collision at link_noreplace preserves existing file untouched and cleans up stage file
            adapter.hooks["before_link_file"] = lambda dst, _src: (
                adapter.put_file(dst, b"original-untouched\n", uid=0, gid=0, mode=0o600)
                if dst == "/work/target.cfg" else None
            )
            with self.assertRaises(FileExistsError):
                MOD.write_exclusive_file(adapter, work_fd, "target.cfg", b"new-content\n", 0, 0, 0o400)
            adapter.hooks.clear()
            self.assertEqual(os.listdir(adapter._to_real("/work")), ["target.cfg"])
            self.assertEqual(adapter._to_real("/work/target.cfg").read_bytes(), b"original-untouched\n")
        finally:
            adapter.close_fd(work_fd)
            adapter.close_fd(root_fd)


if __name__ == "__main__":
    unittest.main()
