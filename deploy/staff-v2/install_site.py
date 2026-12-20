#!/usr/bin/python3 -IB
"""Standalone first-install, disabled verification, and rollback for Frontera staff v2.

Runs only as root under Linux x86_64 Python 3.12+ (-IB) on Ubuntu 24.04 from a
root-owned trusted bootstrap copy independently pinned by the operator.
Supports strictly four actions: plan, install-disabled, verify-disabled, and
rollback. Never installs packages, alters Apache/PHP, opens network listeners,
enables/starts services, or logs/stores secret values in argv, receipts, or logs.
"""

from __future__ import annotations

import argparse
from contextlib import ExitStack
from datetime import datetime, timedelta, timezone
import errno
import hashlib
import io
import ipaddress
import json
import os
from pathlib import Path
import platform
import re
import secrets
import signal
import socket
import stat
import struct
import subprocess
import sys
from typing import Any, NamedTuple
import zipfile

try:
    import fcntl
except ImportError:
    fcntl = None

try:
    import grp
    import pwd
except ImportError:
    grp = None
    pwd = None

try:
    from cryptography import x509
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID, SignatureAlgorithmOID
except Exception:
    x509 = None
    InvalidSignature = Exception


# ---------------------------------------------------------------------------
# Fixed paths, allowlists, schemas, and limits
# ---------------------------------------------------------------------------

SIDES = ("gwlink", "mplink")
ROLES = ("admin", "staff")
SERVER_NAMES = {role: f"{role}.frontera.internal" for role in ROLES}

SIDE_SPECS = {
    "gwlink": {
        "kind": "server",
        "local_mode": "gateway-staff",
        "peer_mode": "milepost-staff",
        "tls_dir": "/etc/frontera-v2/gwlink/tls",
        "peer_ca": "portal-ca.pem",
        "service_user": "frontera-gwlink",
        "service_group": "frontera-gwlink",
        "has_gateway": True,
        "has_apache": False,
        "has_liblua": True,
    },
    "mplink": {
        "kind": "client",
        "local_mode": "milepost-staff",
        "peer_mode": "gateway-staff",
        "tls_dir": "/etc/frontera-v2/mplink/tls",
        "peer_ca": "gateway-ca.pem",
        "service_user": "frontera-mplink",
        "service_group": "frontera-mplink",
        "has_gateway": False,
        "has_apache": True,
        "has_liblua": False,
    },
}

MODES_BY_KIND = {"server": "gateway-staff", "client": "milepost-staff"}

# Fixed host paths (never configurable via CLI)
RUN_LOCK_DIR = "/run/frontera-v2-install"
RUN_LOCK_NAME = "install.lock"
STATE_ROOT = "/var/lib/frontera-v2"
STATE_INSTALL_DIR = "/var/lib/frontera-v2/install"
JOURNAL_PATH = "/var/lib/frontera-v2/install/journal.jsonl"
RECEIPT_PATH = "/var/lib/frontera-v2/install/receipt.json"
INERT_APACHE_PATH = "/var/lib/frontera-v2/install/apache-v2.conf.inert"

ETC_ROOT = "/etc/frontera-v2"
GATEWAY_DIR = "/etc/frontera-v2/gateway"
GATEWAY_CONFIG_PATH = "/etc/frontera-v2/gateway/gateway.json"
GATEWAY_SECRET_PATH = "/etc/frontera-v2/gateway/secret"

LIBEXEC_PARENT = "/usr/local/libexec"
LIBEXEC_ROOT = "/usr/local/libexec/frontera-v2"
LIBEXEC_LIB_DIR = "/usr/local/libexec/frontera-v2/lib"
SYSTEMD_DIR = "/etc/systemd/system"

SYSTEMD_SEARCH_DIRS = (
    "/etc/systemd/system",
    "/run/systemd/system",
    "/usr/local/lib/systemd/system",
    "/usr/lib/systemd/system",
)

PILOT_FORBIDDEN_PATHS = (
    "/etc/frontera",
    "/etc/frontera-pilot",
    "/usr/local/libexec/frontera",
    "/usr/local/libexec/frontera-pilot",
    "/var/lib/frontera",
    "/var/lib/frontera-pilot",
    "/opt/frontera",
    "/run/frontera-pilot",
)

PILOT_USER_UNITS_BY_SIDE = {
    "gwlink": (
        "frontera-pilot-01a266a6-gateway.service",
        "frontera-pilot-01a266a6-ingress.service",
    ),
    "mplink": (
        "frontera-pilot-01a266a6-portal.service",
    ),
}
ALL_PILOT_USER_UNITS = (
    "frontera-pilot-01a266a6-gateway.service",
    "frontera-pilot-01a266a6-ingress.service",
    "frontera-pilot-01a266a6-portal.service",
)
ALL_MANAGED_ACCOUNTS = frozenset({
    "frontera-gateway",
    "frontera-gwlink",
    "frontera-mplink",
})
USER_SYSTEMD_SEARCH_DIRS = (
    "/etc/systemd/user",
    "/run/systemd/user",
    "/usr/local/lib/systemd/user",
    "/usr/lib/systemd/user",
)

APACHE_CHECK_DIRS = (
    "/etc/apache2/conf-enabled",
    "/etc/apache2/sites-enabled",
)

HAPROXY_REL = "usr/local/libexec/frontera-v2/haproxy"
LIBLUA_REL = "usr/local/libexec/frontera-v2/lib/liblua5.4.so.0"
GATEWAY_REL = "usr/local/libexec/frontera-v2/frontera-gateway"
GATEWAY_READY_REL = "usr/local/libexec/frontera-v2/check_gateway_ready.py"
CERT_CHECK_REL = "usr/local/libexec/frontera-v2/check_staff_identity.py"
CERT_SERVICE_REL = "etc/systemd/system/frontera-cert-check@.service"
CERT_TIMER_REL = "etc/systemd/system/frontera-cert-check@.timer"
GATEWAY_SERVICE_REL = "etc/systemd/system/frontera-gateway.service"
GWLINK_SERVICE_REL = "etc/systemd/system/frontera-gwlink.service"
MPLINK_SERVICE_REL = "etc/systemd/system/frontera-mplink.service"

PRIVATE_HAPROXY = f"/{HAPROXY_REL}"
PRIVATE_GATEWAY = f"/{GATEWAY_REL}"
PRIVATE_CERT_CHECK = f"/{CERT_CHECK_REL}"
SYSTEM_HAPROXY = "/usr/sbin/haproxy"
SYSTEM_PYTHON = "/usr/bin/python3"
SYSTEM_NOLOGIN = "/usr/sbin/nologin"
GWLINK_LD_ENV = "Environment=LD_LIBRARY_PATH=/usr/local/libexec/frontera-v2/lib"
HAPROXY_DIRECTIVES = ("ExecStartPre", "ExecStart", "ExecReload")

PROGRAM_COMMON_MODES = {
    CERT_SERVICE_REL: 0o644,
    CERT_TIMER_REL: 0o644,
    CERT_CHECK_REL: 0o644,
    HAPROXY_REL: 0o755,
}
PROGRAM_ALLOWLIST = {
    "gwlink": PROGRAM_COMMON_MODES | {
        GATEWAY_SERVICE_REL: 0o644,
        GWLINK_SERVICE_REL: 0o644,
        GATEWAY_READY_REL: 0o644,
        GATEWAY_REL: 0o755,
        LIBLUA_REL: 0o644,
    },
    "mplink": PROGRAM_COMMON_MODES | {
        MPLINK_SERVICE_REL: 0o644,
    },
}
PROGRAM_BINARY_PATHS = frozenset({HAPROXY_REL, LIBLUA_REL, GATEWAY_REL})
ZIP_DATE = (1980, 1, 1, 0, 0, 0)
MANIFEST_NAME = "manifest.json"

FINAL_TLS_DIRS = {
    "gateway_tls_dir": "/etc/frontera-v2/gwlink/tls",
    "milepost_tls_dir": "/etc/frontera-v2/mplink/tls",
}
LINKS_KEYS = {"gateway_ip", "gateway_tls_dir", "milepost_tls_dir", "host_ingress_port", "roles"}
ROLE_KEYS = {"gateway_port", "local_port", "server_name", "client_sha256"}
LISTEN_KEYS = ("admin_listen", "viewer_listen", "host_listen")
SCOPE_KEYS = ("tenant_id", "client_id", "agent_id", "staff_user_id")
CONFIG_KEYS = {*LISTEN_KEYS, "viewer_origin", "host_socket_target", "secret_file", *SCOPE_KEYS}
HOST_ORIGIN = "https://frontera-host.invalid"
RESERVED_HOSTS = {"frontera-host.invalid", "admin.frontera.internal", "staff.frontera.internal"}
FORBIDDEN_TLDS = {"invalid", "localhost"}
PROD_INFRA_NETWORKS = (
    ipaddress.IPv4Network("100.64.0.0/10"),
    ipaddress.IPv4Network("10.0.0.0/8"),
    ipaddress.IPv4Network("172.16.0.0/12"),
    ipaddress.IPv4Network("192.168.0.0/16"),
)

MAX_INT64 = (1 << 63) - 1
MAX_ARTIFACT = 64 * 1024 * 1024
MAX_TEXT = 256 * 1024
RECEIPT_LIMIT = 32 << 10
INVENTORY_LIMIT = 32 << 10
MANIFEST_LIMIT = 32 << 10
CONFIG_LIMIT = 8 << 10
PLAN_LIMIT = 64 << 10
RENDERED_LIMIT = 64 << 10
PEM_LIMIT = 16 << 10
SECRET_MIN = 64
SECRET_MAX = 65
SECRET_READ_LIMIT = 4096
JOURNAL_LIMIT = 2 * 1024 * 1024
OS_RELEASE_LIMIT = 16 * 1024
SCRIPT_SELF_LIMIT = 2 * 1024 * 1024
PROC_TEXT_LIMIT = 64 * 1024

MIN_DISK_FREE_BYTES = 128 * 1024 * 1024
MIN_RUN_FREE_BYTES = 96 * 1024 * 1024
MIN_FREE_INODES = 1000

CERT_TTL = timedelta(days=90)
MIN_CERT_REMAINING = timedelta(days=30)

HEX_PIN = re.compile(r"[0-9a-f]{64}")
SECRET_HEX_RE = re.compile(rb"[0-9a-f]{64}")
COMMIT_HEX = re.compile(r"[0-9a-f]{40}")
DNS_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
DNS_TLD = re.compile(r"[a-z]{2,63}")
PORT_TEXT = re.compile(r"[1-9][0-9]{0,4}")
LOOPBACK_LISTEN = re.compile(r"127\.0\.0\.1:([1-9][0-9]{0,4})")
JSON_STRING = re.compile(r'"(?:[^"\\]|\\.)*"[ \t\r\n]*(:)?')
CERT_PEM_RE = re.compile(rb"-----BEGIN CERTIFICATE-----\n[A-Za-z0-9+/=\n]+-----END CERTIFICATE-----\n")
LOCAL_PEM_RE = re.compile(
    rb"(-----BEGIN CERTIFICATE-----\n[A-Za-z0-9+/=\n]+-----END CERTIFICATE-----\n)"
    rb"(-----BEGIN PRIVATE KEY-----\n[A-Za-z0-9+/=\n]+-----END PRIVATE KEY-----\n)"
)
PROXY_RULE = re.compile(
    r'(?m)^[ \t]*RewriteRule[ \t]+.*[ \t]+"((?:ws|wss|http|https)://[^"]+)"[ \t]+\[P,L,QSD\][ \t]*$'
)
IDENTITY_LINE_RE = re.compile(r"^(admin|staff) ([0-9]+) (ok|warning|critical|expired|missing|invalid)$")

ALLOWED_SYSTEMCTL_VERBS = frozenset({
    "daemon-reload",
    "show",
    "list-units",
    "list-unit-files",
    "list-timers",
    "list-jobs",
})
ALLOWED_USER_SYSTEMCTL_VERBS = frozenset({
    "show",
    "list-units",
    "list-unit-files",
    "list-timers",
    "list-jobs",
})
USER_MANAGER_UNIT_RE = re.compile(r"user@([0-9]+)\.service")
ALLOWED_SERVICE_EXECS = frozenset({
    PRIVATE_HAPROXY,
    SYSTEM_PYTHON,
    PRIVATE_GATEWAY,
})
SYSTEM_LIB_PREFIXES = ("/lib/x86_64-linux-gnu/", "/usr/lib/x86_64-linux-gnu/")
CLEAN_ENV_BASE = {"LANG": "C", "LC_ALL": "C", "PATH": "/usr/sbin:/usr/bin:/sbin:/bin"}
SERVICE_ENV_BASE = {"LANG": "C", "LC_ALL": "C", "PATH": "/usr/bin:/bin"}


# ---------------------------------------------------------------------------
# Errors and typed records
# ---------------------------------------------------------------------------

class InstallError(Exception):
    """Sanitized installation or verification error containing no secret data."""


class StatInfo(NamedTuple):
    st_dev: int
    st_ino: int
    st_mode: int
    st_uid: int
    st_gid: int
    st_nlink: int
    st_size: int
    st_mtime_ns: int
    st_ctime_ns: int


class PasswdEntry(NamedTuple):
    name: str
    uid: int
    gid: int
    home: str
    shell: str


class GroupEntry(NamedTuple):
    name: str
    gid: int
    members: tuple[str, ...]


class ProcessInfo(NamedTuple):
    pid: int
    ppid: int
    uids: tuple[int, ...]
    gids: tuple[int, ...]
    exe: str
    cmdline: tuple[str, ...]
    cgroup: str = ""
    comm: str = ""


class InterfaceAddr(NamedTuple):
    name: str
    ip: str
    state: str


class RouteInfo(NamedTuple):
    dev: str
    src: str | None


class TcpListener(NamedTuple):
    ip: str
    port: int
    family: str


class CmdResult(NamedTuple):
    returncode: int
    stdout: bytes
    stderr: bytes


def require(condition: Any, message: str) -> None:
    if not condition:
        raise InstallError(message)


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def valid_pin(value: Any) -> bool:
    return type(value) is str and HEX_PIN.fullmatch(value) is not None and value != "0" * 64


def valid_hostname(value: Any) -> bool:
    if type(value) is not str or not 1 <= len(value) <= 253:
        return False
    labels = value.split(".")
    return all(DNS_LABEL.fullmatch(label) is not None for label in labels)


def file_state(info: StatInfo) -> tuple[int, ...]:
    return (
        info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_gid,
        info.st_nlink, info.st_size, info.st_mtime_ns, info.st_ctime_ns,
    )


def dir_identity(info: StatInfo) -> tuple[int, ...]:
    return (info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_gid)


def _cgroup_has_frontera_unit(cgroup: str) -> bool:
    for line in cgroup.splitlines():
        parts = line.split(":", 2)
        if len(parts) < 3:
            continue
        for seg in parts[2].split("/"):
            if seg.lower().startswith("frontera"):
                return True
    return False


def _is_frontera_exe_or_comm(exe: str, comm: str) -> bool:
    if exe.startswith(("/usr/local/libexec/frontera", "/opt/frontera")):
        return True
    if os.path.basename(exe).lower().startswith("frontera"):
        return True
    if comm.lower().startswith("frontera"):
        return True
    return False


def _parse_iso_utc(value: Any, label: str) -> datetime:
    require(type(value) is str and bool(value) and len(value) <= 64, label)
    try:
        dt = datetime.fromisoformat(value)
    except ValueError:
        raise InstallError(label) from None
    require(dt.tzinfo is not None and dt.year >= 2024, label)
    return dt


def stat_to_info(st: os.stat_result) -> StatInfo:
    return StatInfo(
        st_dev=st.st_dev,
        st_ino=st.st_ino,
        st_mode=st.st_mode,
        st_uid=st.st_uid,
        st_gid=st.st_gid,
        st_nlink=st.st_nlink,
        st_size=st.st_size,
        st_mtime_ns=st.st_mtime_ns,
        st_ctime_ns=st.st_ctime_ns,
    )


# ---------------------------------------------------------------------------
# Production Linux OS adapter (fixed system paths, zero test switches)
# ---------------------------------------------------------------------------

def _parse_proc_net_tcp(raw: bytes, *, ipv6: bool) -> list[TcpListener]:
    listeners: list[TcpListener] = []
    text = raw.decode("ascii", errors="replace")
    for line in text.splitlines()[1:]:
        cols = line.split()
        if len(cols) < 4 or cols[3].upper() != "0A":
            continue
        hex_ip, sep, hex_port = cols[1].partition(":")
        if sep != ":":
            continue
        try:
            port = int(hex_port, 16)
            if ipv6:
                if len(hex_ip) != 32:
                    continue
                packed = b"".join(
                    struct.pack("<I", int(hex_ip[idx:idx + 8], 16))
                    for idx in range(0, 32, 8)
                )
                ip_str = socket.inet_ntop(socket.AF_INET6, packed)
                listeners.append(TcpListener(ip=ip_str, port=port, family="ipv6"))
            else:
                if len(hex_ip) != 8:
                    continue
                packed = struct.pack("<I", int(hex_ip, 16))
                ip_str = socket.inet_ntop(socket.AF_INET, packed)
                listeners.append(TcpListener(ip=ip_str, port=port, family="ipv4"))
        except (ValueError, OSError):
            continue
    return listeners


class LinuxOSAdapter:
    """Real Linux host adapter used unconditionally by the production CLI."""

    def platform_system(self) -> str:
        return sys.platform

    def platform_machine(self) -> str:
        return platform.machine()

    def python_version_info(self) -> tuple[int, ...]:
        return tuple(sys.version_info[:3])

    def python_isolated_no_bytecode(self) -> bool:
        return bool(sys.flags.isolated and sys.dont_write_bytecode)

    def current_ids(self) -> tuple[int, int, int, int]:
        return (os.getuid(), os.geteuid(), os.getgid(), os.getegid())

    def current_pid(self) -> int:
        return os.getpid()

    def set_umask(self, mask: int) -> None:
        os.umask(mask)

    def hostname(self) -> tuple[str, str | None]:
        live = os.uname().nodename
        etc_name: str | None = None
        try:
            with ExitStack() as stack:
                parent_fd, _ = open_dir_chain(self, stack, ["etc"], require_root_ancestors=True)
                raw, _ = read_bounded_file(self, parent_fd, "hostname", 1024)
                etc_name = raw.decode("ascii").strip()
        except FileNotFoundError:
            etc_name = None
        except (OSError, UnicodeDecodeError, InstallError):
            raise InstallError("unable to verify /etc/hostname") from None
        return live, etc_name

    def os_release(self) -> bytes:
        try:
            with ExitStack() as stack:
                etc_fd, check_etc = open_dir_chain(self, stack, ["etc"], require_root_ancestors=True)
                st = self.lstat(etc_fd, "os-release")
                if stat.S_ISLNK(st.st_mode):
                    target = self.readlink(etc_fd, "os-release")
                    require(
                        target in ("../usr/lib/os-release", "/usr/lib/os-release"),
                        "unexpected /etc/os-release symlink target",
                    )
                    check_etc()
                    usr_lib_fd, check_usr_lib = open_dir_chain(self, stack, ["usr", "lib"], require_root_ancestors=True)
                    raw, _ = read_bounded_file(self, usr_lib_fd, "os-release", OS_RELEASE_LIMIT, exact_owner_uid=0)
                    check_usr_lib()
                    return raw
                raw, _ = read_bounded_file(self, etc_fd, "os-release", OS_RELEASE_LIMIT, exact_owner_uid=0)
                check_etc()
                return raw
        except (OSError, InstallError):
            raise InstallError("cannot read canonical /etc/os-release") from None

    def now_utc(self) -> datetime:
        return datetime.now(timezone.utc)

    def bootstrap_script_path(self) -> str:
        return os.path.abspath(__file__)

    def random_token(self, nbytes: int = 12) -> str:
        return secrets.token_hex(nbytes)

    def open_root_dir(self) -> int:
        return os.open("/", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)

    def open_dir(self, parent_fd: int, name: str) -> int:
        return os.open(
            name,
            os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
            dir_fd=parent_fd,
        )

    def open_file_read(self, parent_fd: int, name: str) -> int:
        return os.open(
            name,
            os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC,
            dir_fd=parent_fd,
        )

    def open_file_create_excl(self, parent_fd: int, name: str, mode: int = 0o000) -> int:
        return os.open(
            name,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
            mode,
            dir_fd=parent_fd,
        )

    def open_file_append(self, parent_fd: int, name: str) -> int:
        return os.open(
            name,
            os.O_WRONLY | os.O_APPEND | os.O_NOFOLLOW | os.O_CLOEXEC,
            dir_fd=parent_fd,
        )

    def link_noreplace(self, parent_fd: int, src_name: str, dst_name: str) -> None:
        os.link(
            src_name,
            dst_name,
            src_dir_fd=parent_fd,
            dst_dir_fd=parent_fd,
            follow_symlinks=False,
        )

    def open_lock_file(self, parent_fd: int, name: str) -> int:
        return os.open(
            name,
            os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC,
            0o600,
            dir_fd=parent_fd,
        )

    def flock_exclusive_nb(self, fd: int) -> None:
        require(fcntl is not None, "fcntl locking is required on Linux")
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)

    def close_fd(self, fd: int) -> None:
        os.close(fd)

    def read_all_bounded(self, fd: int, limit: int) -> bytes:
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(fd, min(65536, limit + 1 - total))
            if not chunk:
                break
            total += len(chunk)
            require(total <= limit, "file exceeds maximum byte bound")
            chunks.append(chunk)
        return b"".join(chunks)

    def write_all(self, fd: int, data: bytes) -> None:
        view = memoryview(data)
        written = 0
        while written < len(view):
            n = os.write(fd, view[written:])
            require(n > 0, "short write while persisting file")
            written += n

    def fsync_fd(self, fd: int) -> None:
        os.fsync(fd)

    def fstat(self, fd: int) -> StatInfo:
        return stat_to_info(os.fstat(fd))

    def lstat(self, parent_fd: int, name: str) -> StatInfo:
        return stat_to_info(os.stat(name, dir_fd=parent_fd, follow_symlinks=False))

    def fchmod(self, fd: int, mode: int) -> None:
        os.fchmod(fd, mode)

    def fchown(self, fd: int, uid: int, gid: int) -> None:
        os.fchown(fd, uid, gid)

    def mkdir(self, parent_fd: int, name: str, mode: int = 0o700) -> None:
        os.mkdir(name, mode, dir_fd=parent_fd)

    def listdir(self, dir_fd: int) -> list[str]:
        return sorted(os.listdir(dir_fd))

    def unlink(self, parent_fd: int, name: str) -> None:
        os.unlink(name, dir_fd=parent_fd)

    def rmdir(self, parent_fd: int, name: str) -> None:
        os.rmdir(name, dir_fd=parent_fd)

    def readlink(self, parent_fd: int, name: str) -> str:
        return os.readlink(name, dir_fd=parent_fd)

    def statvfs_free(self, path: str) -> tuple[int, int]:
        st = os.statvfs(path)
        free_bytes = st.f_bavail * st.f_frsize
        free_inodes = st.f_favail if st.f_files > 0 else 10**9
        return (free_bytes, free_inodes)

    def list_passwd(self) -> list[PasswdEntry]:
        require(pwd is not None, "pwd module is required on Linux")
        return [
            PasswdEntry(e.pw_name, e.pw_uid, e.pw_gid, e.pw_dir, e.pw_shell)
            for e in pwd.getpwall()
        ]

    def list_groups(self) -> list[GroupEntry]:
        require(grp is not None, "grp module is required on Linux")
        return [
            GroupEntry(e.gr_name, e.gr_gid, tuple(e.gr_mem))
            for e in grp.getgrall()
        ]

    def is_account_locked(self, name: str) -> bool:
        require(name in ALL_MANAGED_ACCOUNTS, "disallowed account lock status query")
        res = subprocess.run(
            ["/usr/bin/passwd", "-S", name],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            cwd="/",
            env=dict(CLEAN_ENV_BASE),
            timeout=15,
        )
        require(res.returncode == 0, f"cannot inspect account lock status for {name}")
        lines = [ln.strip() for ln in res.stdout.decode("ascii", errors="replace").splitlines() if ln.strip()]
        require(len(lines) == 1, f"unexpected passwd -S output for {name}")
        cols = lines[0].split()
        require(
            len(cols) >= 2 and cols[0] == name and cols[1] in ("L", "P", "NP"),
            f"unparseable account lock status for {name}",
        )
        return cols[1] == "L"

    def create_system_group(self, name: str) -> None:
        res = subprocess.run(
            ["/usr/sbin/groupadd", "--system", name],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            cwd="/",
            env=dict(CLEAN_ENV_BASE),
            timeout=15,
        )
        require(res.returncode == 0, f"groupadd failed for {name}")

    def create_system_user(self, name: str, group: str) -> None:
        res = subprocess.run(
            [
                "/usr/sbin/useradd",
                "--system",
                "--no-create-home",
                "--home-dir", "/nonexistent",
                "--shell", SYSTEM_NOLOGIN,
                "--gid", group,
                "--no-user-group",
                name,
            ],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            cwd="/",
            env=dict(CLEAN_ENV_BASE),
            timeout=15,
        )
        require(res.returncode == 0, f"useradd failed for {name}")
        lock_res = subprocess.run(
            ["/usr/sbin/usermod", "--lock", name],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            cwd="/",
            env=dict(CLEAN_ENV_BASE),
            timeout=15,
        )
        require(lock_res.returncode == 0, f"usermod --lock failed for {name}")

    def delete_user(self, name: str) -> None:
        res = subprocess.run(
            ["/usr/sbin/userdel", name],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            cwd="/",
            env=dict(CLEAN_ENV_BASE),
            timeout=15,
        )
        require(res.returncode == 0, f"userdel failed for {name}")

    def delete_group(self, name: str) -> None:
        res = subprocess.run(
            ["/usr/sbin/groupdel", name],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            cwd="/",
            env=dict(CLEAN_ENV_BASE),
            timeout=15,
        )
        require(res.returncode == 0, f"groupdel failed for {name}")

    def _read_proc_text(self, path: str, limit: int = PROC_TEXT_LIMIT) -> str:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
        try:
            chunks: list[bytes] = []
            total = 0
            while total < limit:
                chunk = os.read(fd, min(8192, limit - total))
                if not chunk:
                    break
                chunks.append(chunk)
                total += len(chunk)
            return b"".join(chunks).decode("utf-8", errors="replace")
        finally:
            os.close(fd)

    @staticmethod
    def _parse_proc_status(status_text: str) -> tuple[str, int, tuple[int, ...], tuple[int, ...]]:
        comm = ""
        ppid = 0
        uids: tuple[int, ...] = ()
        gids: tuple[int, ...] = ()
        for line in status_text.splitlines():
            if line.startswith("Name:"):
                comm = line.partition(":")[2].strip()
            elif line.startswith("PPid:"):
                parts = line.split()
                if len(parts) >= 2 and parts[1].isdigit():
                    ppid = int(parts[1])
            elif line.startswith("Uid:"):
                uids = tuple(int(v) for v in line.split()[1:] if v.isdigit())
            elif line.startswith("Gid:"):
                gids = tuple(int(v) for v in line.split()[1:] if v.isdigit())
        return comm, ppid, uids, gids

    @staticmethod
    def _is_vanished_proc_error(exc: OSError) -> bool:
        return exc.errno in (errno.ENOENT, errno.ESRCH)

    def list_processes(
        self,
        *,
        target_uids: frozenset[int] = frozenset(),
        target_gids: frozenset[int] = frozenset(),
    ) -> list[ProcessInfo]:
        """Inspect only relevant Frontera/pilot process identities without reading arbitrary /proc/<pid>/cmdline."""
        ancestors: set[int] = set()
        self_pid = self.current_pid()
        cur = self_pid
        while cur > 1 and cur not in ancestors:
            ancestors.add(cur)
            try:
                st_text = self._read_proc_text(f"/proc/{cur}/status")
            except OSError as exc:
                if cur != self_pid and self._is_vanished_proc_error(exc):
                    break
                raise InstallError("cannot inspect /proc process ancestry") from None
            _, cur_ppid, _, _ = self._parse_proc_status(st_text)
            cur = cur_ppid

        procs: list[ProcessInfo] = []
        try:
            entries = os.listdir("/proc")
        except OSError:
            raise InstallError("cannot inspect /proc process table") from None
        for entry in entries:
            if not entry.isdigit():
                continue
            pid = int(entry)
            if pid in ancestors:
                continue
            base = f"/proc/{pid}"
            try:
                status_text = self._read_proc_text(f"{base}/status")
            except OSError as exc:
                if self._is_vanished_proc_error(exc):
                    continue
                raise InstallError("cannot inspect /proc process status") from None
            comm, ppid, uids, gids = self._parse_proc_status(status_text)
            require(bool(uids) and bool(gids), "cannot parse /proc process status")
            uid_match = bool(target_uids and any(u in target_uids for u in uids))
            gid_match = bool(target_gids and any(g in target_gids for g in gids))
            try:
                cgroup = self._read_proc_text(f"{base}/cgroup")
            except OSError as exc:
                if self._is_vanished_proc_error(exc):
                    continue
                raise InstallError("cannot inspect /proc process cgroup") from None
            cgroup_match = _cgroup_has_frontera_unit(cgroup)
            try:
                exe = os.readlink(f"{base}/exe")
            except OSError as exc:
                if self._is_vanished_proc_error(exc):
                    exe = ""
                else:
                    raise InstallError("cannot inspect /proc process executable") from None
            exe_match = _is_frontera_exe_or_comm(exe, comm)
            if not (uid_match or gid_match or cgroup_match or exe_match):
                continue
            procs.append(
                ProcessInfo(
                    pid=pid,
                    ppid=ppid,
                    uids=uids,
                    gids=gids,
                    exe=exe,
                    cmdline=(),
                    cgroup=cgroup,
                    comm=comm,
                )
            )
        return procs

    def list_ipv4_interfaces(self) -> list[InterfaceAddr]:
        res = subprocess.run(
            ["/usr/sbin/ip", "-4", "-j", "addr", "show"],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            cwd="/",
            env=dict(CLEAN_ENV_BASE),
            timeout=15,
        )
        require(res.returncode == 0, "ip -4 -j addr show failed")
        try:
            data = json.loads(res.stdout.decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            raise InstallError("unable to parse ip addr JSON") from None
        addrs: list[InterfaceAddr] = []
        if not isinstance(data, list):
            raise InstallError("unexpected ip addr JSON structure")
        for iface in data:
            if not isinstance(iface, dict):
                continue
            ifname = str(iface.get("ifname", ""))
            state = str(iface.get("operstate", "UNKNOWN")).upper()
            for info in iface.get("addr_info", []):
                if isinstance(info, dict) and info.get("family") == "inet" and isinstance(info.get("local"), str):
                    addrs.append(InterfaceAddr(name=ifname, ip=info["local"], state=state))
        return addrs

    def route_get_ipv4(self, target_ip: str) -> RouteInfo | None:
        res = subprocess.run(
            ["/usr/sbin/ip", "-4", "-j", "route", "get", target_ip],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            cwd="/",
            env=dict(CLEAN_ENV_BASE),
            timeout=15,
        )
        if res.returncode != 0:
            return None
        try:
            data = json.loads(res.stdout.decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            return None
        if not isinstance(data, list) or not data or not isinstance(data[0], dict):
            return None
        dev = data[0].get("dev")
        if not isinstance(dev, str) or not dev:
            return None
        src = data[0].get("prefsrc")
        return RouteInfo(dev=dev, src=src if isinstance(src, str) else None)

    def list_tcp_listeners(self) -> list[TcpListener]:
        listeners: list[TcpListener] = []
        for proc_path, is_v6 in (("/proc/net/tcp", False), ("/proc/net/tcp6", True)):
            try:
                raw = Path(proc_path).read_bytes()
            except FileNotFoundError:
                if is_v6:
                    continue
                raise InstallError("cannot inspect /proc/net/tcp") from None
            except OSError:
                raise InstallError(f"cannot inspect {proc_path}") from None
            listeners.extend(_parse_proc_net_tcp(raw, ipv6=is_v6))
        return listeners

    def check_clock_synchronized(self) -> bool:
        res = subprocess.run(
            ["/usr/bin/timedatectl", "show", "--property=NTPSynchronized", "--value"],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            cwd="/",
            env=dict(CLEAN_ENV_BASE),
            timeout=15,
        )
        return res.returncode == 0 and res.stdout.strip() == b"yes"

    def check_dynamic_deps(self, binary_path: str, ld_library_path: str | None) -> CmdResult:
        env = {"LANG": "C", "LC_ALL": "C"}
        if ld_library_path is not None:
            env["LD_LIBRARY_PATH"] = ld_library_path
        res = subprocess.run(
            ["/lib64/ld-linux-x86-64.so.2", "--list", binary_path],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            cwd="/",
            env=env,
            timeout=15,
        )
        return CmdResult(res.returncode, res.stdout, res.stderr)

    def check_python_cryptography(self) -> CmdResult:
        res = subprocess.run(
            [
                SYSTEM_PYTHON, "-IB", "-c",
                "from cryptography import x509; from cryptography.hazmat.primitives.asymmetric import ec; assert ec.SECP256R1",
            ],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            cwd="/",
            env=dict(SERVICE_ENV_BASE),
            timeout=15,
        )
        return CmdResult(res.returncode, res.stdout, res.stderr)

    def run_systemctl(self, args: list[str]) -> CmdResult:
        require(bool(args) and args[0] in ALLOWED_SYSTEMCTL_VERBS, "disallowed systemctl verb")
        res = subprocess.run(
            ["/usr/bin/systemctl", *args],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            cwd="/",
            env=dict(CLEAN_ENV_BASE),
            timeout=20,
        )
        return CmdResult(res.returncode, res.stdout, res.stderr)

    def list_systemd_user_managers(self) -> list[int]:
        uids: set[int] = set()
        res = self.run_systemctl([
            "list-units", "--type=service", "--all", "--no-legend", "--no-pager", "--plain", "user@*.service",
        ])
        require(res.returncode == 0, "cannot inspect systemd user managers (unknown pilot state)")
        for raw_line in res.stdout.decode("utf-8", errors="replace").splitlines():
            cols = raw_line.split()
            if not cols:
                continue
            require(len(cols) >= 4, "unparseable systemd user manager listing")
            match = USER_MANAGER_UNIT_RE.fullmatch(cols[0])
            if match is None:
                continue
            uid = int(match.group(1))
            if cols[1] == "loaded" and cols[2] == "inactive" and cols[3] == "dead":
                continue
            require(
                cols[1] == "loaded" and cols[2] == "active" and cols[3] == "running",
                f"systemd user manager {cols[0]} is in transitional, failed, or unknown state",
            )
            uids.add(uid)
        try:
            with ExitStack() as stack:
                run_user_fd, _ = open_dir_chain(self, stack, ["run", "user"], require_root_ancestors=True)
                for entry in self.listdir(run_user_fd):
                    if entry.isdigit():
                        st = self.lstat(run_user_fd, entry)
                        if stat.S_ISDIR(st.st_mode):
                            uids.add(int(entry))
        except FileNotFoundError:
            pass
        except OSError:
            raise InstallError("cannot inspect /run/user for local pilot user managers") from None
        return sorted(uids)

    def run_user_systemctl(self, uid: int, args: list[str]) -> CmdResult:
        require(type(uid) is int and uid >= 0, "invalid systemd user manager uid")
        require(bool(args) and args[0] in ALLOWED_USER_SYSTEMCTL_VERBS, "disallowed user systemctl verb")
        res = subprocess.run(
            ["/usr/bin/systemctl", "--user", f"--machine={uid}@.host", *args],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            cwd="/",
            env=dict(CLEAN_ENV_BASE),
            timeout=20,
        )
        return CmdResult(res.returncode, res.stdout, res.stderr)

    def run_systemd_analyze_verify(self, units: list[str]) -> CmdResult:
        res = subprocess.run(
            ["/usr/bin/systemd-analyze", "verify", "--recursive-errors=no", *units],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            cwd="/",
            env=dict(CLEAN_ENV_BASE),
            timeout=20,
        )
        return CmdResult(res.returncode, res.stdout, res.stderr)

    def run_as_service_user(
        self,
        cmd: list[str],
        *,
        uid: int,
        gid: int,
        env: dict[str, str],
        timeout: int = 15,
    ) -> CmdResult:
        require(uid > 0 and gid > 0, "service test must execute as non-root static account")
        require(bool(cmd) and cmd[0] in ALLOWED_SERVICE_EXECS, "disallowed service verification binary")
        if cmd[0] == PRIVATE_GATEWAY:
            require("-serve" not in cmd, "frontera-gateway test must not pass -serve")
        res = subprocess.run(
            cmd,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            cwd="/",
            env=dict(env),
            user=uid,
            group=gid,
            extra_groups=[],
            timeout=timeout,
        )
        return CmdResult(res.returncode, res.stdout, res.stderr)


# ---------------------------------------------------------------------------
# Strict JSON, path, ELF, unit, and X.509 validators
# ---------------------------------------------------------------------------

def unique_members(members: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in members:
        require(key not in result, "duplicate JSON member")
        result[key] = value
    return result


def reject_constant(_token: str) -> Any:
    raise InstallError("non-standard JSON constant")


def parse_strict_json(data: bytes, *, ascii_only: bool = False) -> Any:
    require(isinstance(data, (bytes, bytearray)), "expected JSON bytes")
    require(b"\x00" not in data, "NUL byte in JSON input")
    try:
        text = bytes(data).decode("ascii" if ascii_only else "utf-8")
        require(not text.startswith("\ufeff"), "unexpected UTF-8 BOM in JSON input")
        parsed = json.loads(text, object_pairs_hook=unique_members, parse_constant=reject_constant)
    except InstallError:
        raise
    except (UnicodeError, ValueError, RecursionError):
        raise InstallError("invalid or duplicate JSON input") from None
    require(
        all(not m[1] or "\\" not in m[0] for m in JSON_STRING.finditer(text)),
        "JSON member names must be literal",
    )
    return parsed


def exact_fields(value: Any, *fields: str, label: str = "unexpected JSON object schema") -> dict[str, Any]:
    require(type(value) is dict and value.keys() == set(fields), label)
    return value


def canonical_parts(path: Any) -> list[str]:
    label = "expected canonical absolute local path"
    require(
        isinstance(path, str) and path.startswith("/")
        and not any(ord(ch) < 32 or 127 <= ord(ch) <= 159 for ch in path),
        label,
    )
    parts = path[1:].split("/")
    require(all(part not in ("", ".", "..") for part in parts), label)
    try:
        path.encode("utf-8")
    except UnicodeError:
        raise InstallError(label) from None
    return parts


def paths_overlap(parts_a: list[str], parts_b: list[str]) -> bool:
    prefix = min(len(parts_a), len(parts_b))
    return parts_a[:prefix] == parts_b[:prefix]


def dns_name(value: Any) -> bool:
    if not isinstance(value, str) or not 0 < len(value) <= 253 or "." not in value:
        return False
    labels = value.split(".")
    return (
        all(DNS_LABEL.fullmatch(label) is not None and "xn--" not in label for label in labels)
        and DNS_TLD.fullmatch(labels[-1]) is not None
        and labels[-1] not in FORBIDDEN_TLDS
    )


def valid_prod_gateway_ip(value: Any) -> str:
    require(isinstance(value, str), "invalid gateway IPv4 address")
    try:
        ip = ipaddress.IPv4Address(value)
    except ValueError:
        raise InstallError("invalid gateway IPv4 address") from None
    require(
        str(ip) == value
        and not ip.is_loopback
        and any(ip in net and ip not in (net.network_address, net.broadcast_address) for net in PROD_INFRA_NETWORKS),
        "gateway IPv4 address must be a non-loopback private infrastructure host address",
    )
    return value


def parse_production_endpoint(value: Any, scheme: str) -> tuple[str, str, int]:
    prefix = f"{scheme}://"
    require(isinstance(value, str) and value.startswith(prefix), "invalid production endpoint URL")
    authority = value[len(prefix):]
    require(authority and not any(ch in authority for ch in "/?#@\\ \t\r\n"), "invalid endpoint authority")
    require(LOOPBACK_LISTEN.fullmatch(authority) is None, "production endpoint must not be loopback")
    if ":" in authority:
        host, _, port_text = authority.partition(":")
        require(PORT_TEXT.fullmatch(port_text) is not None, "invalid endpoint port")
        port = int(port_text)
        require(1 <= port <= 65535 and port != 443, "endpoint port must be canonical non-default")
    else:
        host, port = authority, 443
    require(dns_name(host) and host not in RESERVED_HOSTS, "production endpoint must use a non-reserved DNS host")
    return authority, host, port


def check_ascii_lf(raw: bytes, label: str) -> str:
    try:
        text = raw.decode("ascii")
    except UnicodeDecodeError:
        raise InstallError(f"{label} must be ASCII") from None
    require("\r" not in text and text.endswith("\n"), f"{label} must use LF line endings")
    return text


def check_utf8_script(raw: bytes, label: str) -> None:
    require(b"\x00" not in raw, f"{label} contains NUL byte")
    try:
        raw.decode("utf-8")
    except UnicodeDecodeError:
        raise InstallError(f"{label} must be valid UTF-8") from None


def check_elf(data: bytes, *, mode: str) -> None:
    """Validate amd64 ELF headers for dynamic_exec, static_exec, or shared_lib."""
    require(len(data) >= 64 and data[:7] == b"\x7fELF\x02\x01\x01", "binary must be a Linux amd64 ELF")
    kind, arch = struct.unpack_from("<HH", data, 16)
    offset = struct.unpack_from("<Q", data, 32)[0]
    entry_size, count = struct.unpack_from("<HH", data, 54)
    expected_kinds = (3,) if mode == "shared_lib" else (2, 3)
    require(
        kind in expected_kinds and arch == 62 and entry_size == 56 and 0 < count < 64
        and 64 <= offset <= len(data) - entry_size * count,
        "binary has unexpected ELF headers",
    )
    phdrs = {struct.unpack_from("<I", data, offset + idx * entry_size)[0] for idx in range(count)}
    if mode == "shared_lib":
        require({1, 2} <= phdrs and 3 not in phdrs, "shared library has unexpected ELF segments")
    elif mode == "static_exec":
        require(1 in phdrs and not (phdrs & {2, 3}), "gateway binary must be statically linked")
    elif mode == "dynamic_exec":
        require({1, 2, 3} <= phdrs, "executable has unexpected ELF segments")
    else:
        raise InstallError("internal ELF mode error")


def check_haproxy_unit(side: str, raw: bytes) -> None:
    require(side in SIDES, "unsupported side")
    text = check_ascii_lf(raw, "haproxy unit")
    require(SYSTEM_HAPROXY not in text, "unit references system haproxy path")
    other = "mplink" if side == "gwlink" else "gwlink"
    require(
        f"frontera-{other}" not in text and f"/etc/frontera-v2/{other}/" not in text,
        "unit references opposite side",
    )
    section: str | None = None
    service_lines: list[str] = []
    install_lines: list[str] = []
    for line in text.splitlines():
        if line.startswith("[") and line.endswith("]"):
            section = line
            continue
        if section == "[Service]":
            service_lines.append(line)
        elif section == "[Install]":
            install_lines.append(line)
        else:
            require(
                "LD_LIBRARY_PATH" not in line and not line.startswith(("Environment=", "EnvironmentFile=")),
                "unexpected environment directive outside [Service]",
            )
    require(
        f"User=frontera-{side}" in service_lines
        and f"Group=frontera-{side}" in service_lines
        and "DynamicUser=no" in service_lines
        and "NoNewPrivileges=yes" in service_lines
        and "ProtectSystem=strict" in service_lines,
        "haproxy unit security or user/group directives mismatch",
    )
    require("WantedBy=multi-user.target" in install_lines, "haproxy unit [Install] mismatch")
    expected_cfg = f"/etc/frontera-v2/{side}/haproxy.cfg"
    found: list[str] = []
    reload_kill = 0
    env_lines: list[str] = []
    for line in service_lines:
        key, sep, value = line.partition("=")
        if sep != "=":
            continue
        if key in HAPROXY_DIRECTIVES:
            if line == "ExecReload=/bin/kill -USR2 $MAINPID":
                reload_kill += 1
                continue
            require(
                value.startswith(f"{PRIVATE_HAPROXY} ") and value.endswith(f" {expected_cfg}"),
                "unexpected haproxy command in unit",
            )
            found.append(key)
        elif key in ("Environment", "EnvironmentFile") or "LD_LIBRARY_PATH" in line:
            env_lines.append(line)
    require(found == list(HAPROXY_DIRECTIVES) and reload_kill == 1, "unit must have exact 3 private haproxy commands")
    if side == "gwlink":
        require(env_lines == [GWLINK_LD_ENV], "gwlink unit must set exact single LD_LIBRARY_PATH")
    else:
        require(not env_lines and "LD_LIBRARY_PATH" not in text, "mplink unit must not set LD_LIBRARY_PATH")


def check_cert_units(service_raw: bytes, timer_raw: bytes) -> None:
    service_lines = check_ascii_lf(service_raw, "cert-check service").splitlines()
    timer_lines = check_ascii_lf(timer_raw, "cert-check timer").splitlines()
    require(
        f"ExecStart={SYSTEM_PYTHON} -IB {PRIVATE_CERT_CHECK} %i" in service_lines
        and "User=frontera-%i" in service_lines
        and "Group=frontera-%i" in service_lines
        and "DynamicUser=no" in service_lines
        and "[Install]" not in service_lines,
        "cert-check service unit mismatch",
    )
    require(
        "Unit=frontera-cert-check@%i.service" in timer_lines
        and "WantedBy=timers.target" in timer_lines,
        "cert-check timer unit mismatch",
    )


def check_gateway_unit(service_raw: bytes) -> None:
    lines = check_ascii_lf(service_raw, "gateway service").splitlines()
    require(
        "User=frontera-gateway" in lines
        and "Group=frontera-gateway" in lines
        and "DynamicUser=no" in lines
        and f"ExecStartPre={PRIVATE_GATEWAY} -config {GATEWAY_CONFIG_PATH}" in lines
        and f"ExecStart={PRIVATE_GATEWAY} -config {GATEWAY_CONFIG_PATH} -serve" in lines
        and f"ExecStartPost={SYSTEM_PYTHON} -IB /{GATEWAY_READY_REL} -config {GATEWAY_CONFIG_PATH}" in lines
        and "WantedBy=multi-user.target" in lines,
        "gateway service unit mismatch",
    )


def _encode_canonical_program_zip(side: str, payload: dict[str, bytes]) -> bytes:
    modes = PROGRAM_ALLOWLIST[side] | {MANIFEST_NAME: 0o644}
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_STORED, allowZip64=False) as archive:
        for name in sorted(modes):
            member = zipfile.ZipInfo(name, date_time=ZIP_DATE)
            member.create_system = 3
            member.external_attr = (stat.S_IFREG | modes[name]) << 16
            archive.writestr(member, payload[name])
    return buf.getvalue()


def decode_program_zip(side: str, data: bytes, expected_sha256: str) -> tuple[dict[str, bytes], dict[str, Any]]:
    require(side in SIDES, "unsupported side")
    require(0 < len(data) <= MAX_ARTIFACT, "program zip exceeds size bound")
    require(valid_pin(expected_sha256) and sha256_hex(data) == expected_sha256, "program zip SHA-256 mismatch")

    modes = PROGRAM_ALLOWLIST[side] | {MANIFEST_NAME: 0o644}
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            require(
                archive.namelist() == sorted(modes) and not archive.comment,
                "program zip has missing, unexpected, duplicate, or unordered entries",
            )
            payload: dict[str, bytes] = {}
            for member in archive.infolist():
                expected_mode = modes[member.filename]
                limit = MAX_ARTIFACT if member.filename in PROGRAM_BINARY_PATHS else MAX_TEXT
                require(
                    member.create_system == 3
                    and member.external_attr == (stat.S_IFREG | expected_mode) << 16
                    and member.compress_type == zipfile.ZIP_STORED
                    and not member.flag_bits
                    and not member.extra
                    and not member.comment
                    and member.date_time == ZIP_DATE
                    and 0 < member.file_size <= limit
                    and member.file_size == member.compress_size,
                    "unexpected program zip member metadata",
                )
                payload[member.filename] = archive.read(member)
    except zipfile.BadZipFile:
        raise InstallError("invalid program zip archive") from None

    require(data == _encode_canonical_program_zip(side, payload), "non-canonical program zip encoding")

    manifest_raw = payload[MANIFEST_NAME]
    manifest = exact_fields(
        parse_strict_json(manifest_raw, ascii_only=True),
        "arch", "distro", "files", "format", "inputs", "side", "source_commit",
        label="unexpected program manifest schema",
    )
    require(manifest["format"] == 1 and type(manifest["format"]) is int, "unsupported program manifest format")
    require(manifest["arch"] == "amd64", "program manifest arch must be amd64")
    require(manifest["distro"] == "ubuntu-24.04", "program manifest distro must be ubuntu-24.04")
    require(manifest["side"] == side, "program manifest side mismatch")
    require(
        type(manifest["source_commit"]) is str and COMMIT_HEX.fullmatch(manifest["source_commit"]) is not None,
        "invalid program manifest source_commit",
    )

    inputs = manifest["inputs"]
    require(type(inputs) is dict and "kit.zip" in inputs, "invalid program manifest inputs")
    expected_input_count = 3 if side == "gwlink" else 2
    require(len(inputs) == expected_input_count, "unexpected program manifest inputs count")
    for inp_name, inp_pin in inputs.items():
        require(type(inp_name) is str and bool(inp_name) and valid_pin(inp_pin), "invalid program manifest input pin")
    if side == "mplink":
        require(not any("liblua" in name for name in inputs), "mplink program manifest must not reference liblua")

    files_raw = manifest["files"]
    expected_paths = sorted(PROGRAM_ALLOWLIST[side])
    require(type(files_raw) is list and len(files_raw) == len(expected_paths), "program manifest files count mismatch")
    for expected_path, entry in zip(expected_paths, files_raw):
        item = exact_fields(entry, "path", "mode", "length", "sha256", "source", label="unexpected program manifest file entry")
        require(item["path"] == expected_path, "program manifest file path mismatch or order error")
        require(item["mode"] == f"{PROGRAM_ALLOWLIST[side][expected_path]:04o}", "program manifest file mode mismatch")
        file_bytes = payload[expected_path]
        require(type(item["length"]) is int and item["length"] == len(file_bytes), "program manifest file length mismatch")
        require(valid_pin(item["sha256"]) and item["sha256"] == sha256_hex(file_bytes), "program manifest file SHA-256 mismatch")
        require(type(item["source"]) is str and 0 < len(item["source"]) <= 256, "invalid program manifest file source")

    canonical_manifest = (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode("ascii")
    require(manifest_raw == canonical_manifest, "non-canonical program manifest serialization")

    # Binary and unit content verification
    check_elf(payload[HAPROXY_REL], mode="dynamic_exec")
    side_unit_rel = GWLINK_SERVICE_REL if side == "gwlink" else MPLINK_SERVICE_REL
    check_haproxy_unit(side, payload[side_unit_rel])
    check_cert_units(payload[CERT_SERVICE_REL], payload[CERT_TIMER_REL])
    check_utf8_script(payload[CERT_CHECK_REL], "check_staff_identity.py")
    if side == "gwlink":
        check_elf(payload[GATEWAY_REL], mode="static_exec")
        check_elf(payload[LIBLUA_REL], mode="shared_lib")
        check_gateway_unit(payload[GATEWAY_SERVICE_REL])
        check_utf8_script(payload[GATEWAY_READY_REL], "check_gateway_ready.py")

    install_payload = {k: v for k, v in payload.items() if k != MANIFEST_NAME}
    return install_payload, manifest


# --- X.509 and prepared bundle validation ---

def _x509_subject(cn: str) -> Any:
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def _public_der(key: Any) -> bytes:
    return key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)


def _private_pkcs8_pem(key: Any) -> bytes:
    return key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())


def _cert_der_pin(cert: Any) -> str:
    return cert.fingerprint(hashes.SHA256()).hex()


def _cert_validity(cert: Any) -> tuple[datetime, datetime]:
    if hasattr(cert, "not_valid_after_utc"):
        return cert.not_valid_before_utc, cert.not_valid_after_utc
    return (
        cert.not_valid_before.replace(tzinfo=timezone.utc),
        cert.not_valid_after.replace(tzinfo=timezone.utc),
    )


def _get_ext(cert: Any, ext_cls: Any) -> Any:
    try:
        return cert.extensions.get_extension_for_class(ext_cls).value
    except x509.ExtensionNotFound:
        raise InstallError("missing required X.509 extension") from None


def parse_certificate_pem(pem_bytes: bytes) -> Any:
    require(CERT_PEM_RE.fullmatch(pem_bytes) is not None, "expected single canonical LF PEM certificate")
    try:
        return x509.load_pem_x509_certificate(pem_bytes)
    except (ValueError, TypeError):
        raise InstallError("invalid X.509 certificate") from None


def check_cert_profile(cert: Any, kind: str, *, root: Any = None, role: str | None = None, now: datetime) -> None:
    is_root = root is None
    key = cert.public_key()
    require(isinstance(key, ec.EllipticCurvePublicKey) and isinstance(key.curve, ec.SECP256R1), "cert key must be ECDSA P-256")
    require(cert.signature_algorithm_oid == SignatureAlgorithmOID.ECDSA_WITH_SHA256, "cert must use ECDSA-SHA256")
    expected_cn = f"Frontera pilot {MODES_BY_KIND[kind]} issuer" if is_root else f"{role}-{kind}"
    require(cert.subject == _x509_subject(expected_cn), "certificate subject mismatch")
    first, last = _cert_validity(cert)
    require(
        last - first == CERT_TTL and (is_root or (first, last) == _cert_validity(root)),
        "certificate lifetime must be 90 days matching issuer root",
    )
    require(first <= now < last, "certificate is not valid at current host clock")
    require(last - now > MIN_CERT_REMAINING, "certificate remaining validity is 30 days or less (would not report ok)")
    eku = ExtendedKeyUsageOID.SERVER_AUTH if kind == "server" else ExtendedKeyUsageOID.CLIENT_AUTH
    require(list(_get_ext(cert, x509.ExtendedKeyUsage)) == [eku], "certificate EKU mismatch")
    require(
        _get_ext(cert, x509.BasicConstraints) == x509.BasicConstraints(is_root, 0 if is_root else None),
        "certificate BasicConstraints mismatch",
    )
    usage = x509.KeyUsage(not is_root, False, False, False, False, is_root, is_root, False, False)
    require(_get_ext(cert, x509.KeyUsage) == usage, "certificate KeyUsage mismatch")
    try:
        san = list(cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value)
    except x509.ExtensionNotFound:
        san = None
    expected_san = [x509.DNSName(SERVER_NAMES[role])] if not is_root and kind == "server" and role is not None else None
    require(san == expected_san, "certificate SAN mismatch")
    signer = cert if is_root else root
    require(cert.issuer == signer.subject, "certificate issuer mismatch")
    try:
        signer.public_key().verify(cert.signature, cert.tbs_certificate_bytes, ec.ECDSA(hashes.SHA256()))
    except (InvalidSignature, ValueError, TypeError):
        raise InstallError("certificate signature verification failed") from None


def validate_receipt(raw_bytes: bytes, expected_sha256: str, expected_mode: str, now: datetime) -> dict[str, Any]:
    require(valid_pin(expected_sha256) and sha256_hex(raw_bytes) == expected_sha256, "issuer receipt SHA-256 mismatch")
    obj = exact_fields(
        parse_strict_json(raw_bytes, ascii_only=True),
        "mode", "root", "leaves",
        label="unexpected issuer receipt schema",
    )
    require(obj["mode"] == expected_mode, "issuer receipt mode mismatch")
    kind = "server" if expected_mode == "gateway-staff" else "client"

    root_obj = exact_fields(obj["root"], "pem", "der_sha256", label="unexpected issuer root schema")
    require(type(root_obj["pem"]) is str and valid_pin(root_obj["der_sha256"]), "invalid issuer root pin or PEM")
    root_pem = root_obj["pem"].encode("ascii")
    root_cert = parse_certificate_pem(root_pem)
    root_pin = _cert_der_pin(root_cert)
    require(root_pin == root_obj["der_sha256"], "issuer root DER SHA-256 mismatch")
    check_cert_profile(root_cert, kind, now=now)

    leaves_raw = obj["leaves"]
    require(type(leaves_raw) is list and len(leaves_raw) == len(ROLES), "issuer receipt must have exact two ordered leaves")
    leaves: dict[str, Any] = {}
    leaf_pins: dict[str, str] = {}
    normalized_leaves: list[dict[str, str]] = []
    for role, entry in zip(ROLES, leaves_raw):
        leaf_obj = exact_fields(entry, "stem", "pem", "der_sha256", label="unexpected issuer leaf schema")
        stem = f"{role}-{kind}"
        require(leaf_obj["stem"] == stem, "issuer leaf stem order or role mismatch")
        require(type(leaf_obj["pem"]) is str and valid_pin(leaf_obj["der_sha256"]), "invalid issuer leaf pin or PEM")
        pem = leaf_obj["pem"].encode("ascii")
        cert = parse_certificate_pem(pem)
        pin = _cert_der_pin(cert)
        require(pin == leaf_obj["der_sha256"], "issuer leaf DER SHA-256 mismatch")
        check_cert_profile(cert, kind, root=root_cert, role=role, now=now)
        leaves[role] = cert
        leaf_pins[role] = pin
        normalized_leaves.append({"stem": stem, "pem": leaf_obj["pem"], "der_sha256": pin})

    return {
        "mode": expected_mode,
        "kind": kind,
        "file_sha256": expected_sha256,
        "root": root_cert,
        "root_pin": root_pin,
        "root_pem_bytes": root_pem,
        "leaves": leaves,
        "leaf_pins": leaf_pins,
        "raw_obj": {
            "mode": expected_mode,
            "root": {"pem": root_obj["pem"], "der_sha256": root_pin},
            "leaves": normalized_leaves,
        },
    }


def validate_receipt_pair(
    gw_raw: bytes,
    gw_pin: str,
    mp_raw: bytes,
    mp_pin: str,
    now: datetime,
) -> tuple[dict[str, Any], dict[str, Any]]:
    require(valid_pin(gw_pin) and valid_pin(mp_pin) and gw_pin != mp_pin, "receipt pins must be valid and distinct")
    gw = validate_receipt(gw_raw, gw_pin, "gateway-staff", now)
    mp = validate_receipt(mp_raw, mp_pin, "milepost-staff", now)
    seen_pins: set[str] = set()
    seen_keys: set[bytes] = set()
    for receipt in (gw, mp):
        for cert in (receipt["root"], *receipt["leaves"].values()):
            pin = _cert_der_pin(cert)
            pub = _public_der(cert.public_key())
            require(pin not in seen_pins and pub not in seen_keys, "issuer certificates and keys must be distinct across sides")
            seen_pins.add(pin)
            seen_keys.add(pub)
    return gw, mp


def validate_links_and_config(
    links_raw: bytes,
    links_pin: str,
    config_raw: bytes,
    config_pin: str,
    mp_receipt: dict[str, Any],
) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any]]:
    require(valid_pin(links_pin) and sha256_hex(links_raw) == links_pin, "links.json SHA-256 mismatch")
    require(valid_pin(config_pin) and sha256_hex(config_raw) == config_pin, "config.json SHA-256 mismatch")

    links = exact_fields(parse_strict_json(links_raw), *LINKS_KEYS, label="unexpected links plan members")
    gateway_ip = valid_prod_gateway_ip(links["gateway_ip"])
    require(all(links[k] == v for k, v in FINAL_TLS_DIRS.items()), "TLS directories must match fixed canonical paths")
    host_ingress = links["host_ingress_port"]
    require(type(host_ingress) is int and 1024 <= host_ingress <= 65535, "invalid host_ingress_port")

    roles = exact_fields(links["roles"], *ROLES, label="links plan must define exactly admin and staff roles")
    link_ports = [host_ingress]
    for role in ROLES:
        fields = exact_fields(roles[role], *ROLE_KEYS, label="unexpected links role members")
        for key in ("gateway_port", "local_port"):
            require(type(fields[key]) is int and 1024 <= fields[key] <= 65535, "invalid role port")
            link_ports.append(fields[key])
        require(fields["server_name"] == SERVER_NAMES[role], "role server_name mismatch")
        require(
            valid_pin(fields["client_sha256"]) and fields["client_sha256"] == mp_receipt["leaf_pins"][role],
            "links client_sha256 does not match milepost-staff receipt leaf",
        )
    require(len(set(link_ports)) == len(link_ports), "links ports must be distinct")

    config = parse_strict_json(config_raw)
    optional = ("dynamic_fleet",) if isinstance(config, dict) and type(config.get("dynamic_fleet")) is bool else ()
    config = exact_fields(config, *CONFIG_KEYS, *optional, label="unexpected gateway config members")
    for key in SCOPE_KEYS:
        require(type(config[key]) is int and 1 <= config[key] <= MAX_INT64, "invalid gateway scope identifier")
    require(config["secret_file"] == GATEWAY_SECRET_PATH, f"gateway config secret_file must be fixed path {GATEWAY_SECRET_PATH}")

    go_ports: dict[str, int] = {}
    for key in LISTEN_KEYS:
        match = LOOPBACK_LISTEN.fullmatch(config[key]) if isinstance(config[key], str) else None
        require(match is not None and 1024 <= int(match[1]) <= 65535, "invalid Go loopback listener")
        go_ports[key] = int(match[1])
    require(len(set(go_ports.values())) == len(LISTEN_KEYS), "Go loopback listeners must use distinct ports")

    viewer_auth, viewer_name, viewer_port = parse_production_endpoint(config["viewer_origin"], "https")
    host_auth, host_name, host_port = parse_production_endpoint(config["host_socket_target"], "wss")
    require(viewer_auth != host_auth and viewer_name != host_name, "viewer_origin and host_socket_target DNS hosts must be distinct")

    internal_ports = [*link_ports, *go_ports.values()]
    require(
        len(set(internal_ports)) == len(internal_ports)
        and viewer_port not in internal_ports
        and host_port not in internal_ports,
        "port collision across links, Go listeners, and production endpoints",
    )

    meta = {
        "gateway_ip": gateway_ip,
        "viewer_host": viewer_auth,
        "viewer_origin": config["viewer_origin"],
        "host_target_host": host_auth,
        "go_ports": go_ports,
    }
    return links, config, meta


def _matching_exact_line(lines: list[str], directive: str, expected: str) -> None:
    require(
        [line for line in lines if line.strip().split()[:1] == [directive]] == [expected],
        "rendered HAProxy directive does not match expected policy",
    )


def check_rendered_haproxy(
    config_bytes: bytes,
    side: str,
    links: dict[str, Any],
    config: dict[str, Any],
    meta: dict[str, Any],
    mp_receipt: dict[str, Any],
) -> None:
    require(
        config_bytes.endswith(b"\n") and b"\r" not in config_bytes and b"\t" not in config_bytes and b"@" not in config_bytes,
        "rendered HAProxy config has invalid formatting or unreplaced markers",
    )
    try:
        text = config_bytes.decode("ascii")
    except UnicodeError:
        raise InstallError("rendered HAProxy config must be ASCII") from None

    sections: dict[str, list[str]] = {}
    section: str | None = None
    for line in text.split("\n"):
        if not line or line.lstrip().startswith("#"):
            continue
        if not line.startswith(" "):
            require(line not in sections, "duplicate HAProxy section")
            section = line
            sections[section] = []
        else:
            require(section is not None, "indented HAProxy line outside section")
            sections[section].append(line)

    gateway = side == "gwlink"
    expected_sections = ["global", "defaults", "listen admin", "listen staff"] + (["listen host"] if gateway else [])
    require(list(sections) == expected_sections, "unexpected rendered HAProxy sections")

    tls_dir = SIDE_SPECS[side]["tls_dir"]
    allowed_tls: list[str] = []
    for role in ROLES:
        lines = sections[f"listen {role}"]
        role_cfg = links["roles"][role]
        sni = SERVER_NAMES[role]
        if gateway:
            tls_line = (
                f"    bind {meta['gateway_ip']}:{role_cfg['gateway_port']} ssl crt {tls_dir}/{role}-server.pem "
                f"ca-file {tls_dir}/portal-ca.pem verify required ssl-min-ver TLSv1.3 "
                "ssl-max-ver TLSv1.3 no-tls-tickets alpn http/1.1"
            )
            _matching_exact_line(lines, "bind", tls_line)
            policy = (
                f"    http-request deny deny_status 403 unless {{ ssl_fc_sni -m str {sni} }} "
                f"{{ ssl_c_verify eq 0 }} {{ ssl_c_der,sha2(256),hex -m str -i {mp_receipt['leaf_pins'][role]} }}"
            )
            require([line for line in lines if "ssl_c_der" in line] == [policy], "gateway client pin ACL mismatch")
            addr = config["admin_listen"] if role == "admin" else config["viewer_listen"]
            _matching_exact_line(lines, "server", f"    server go-{role} {addr}")
        else:
            _matching_exact_line(lines, "bind", f"    bind 127.0.0.1:{role_cfg['local_port']}")
            tls_line = (
                f"    server gateway-{role} {meta['gateway_ip']}:{role_cfg['gateway_port']} ssl "
                f"crt {tls_dir}/{role}-client.pem ca-file {tls_dir}/gateway-ca.pem "
                f"verify required verifyhost {sni} sni str({sni}) "
                "ssl-min-ver TLSv1.3 ssl-max-ver TLSv1.3 no-ssl-reuse alpn http/1.1"
            )
            _matching_exact_line(lines, "server", tls_line)
        if role == "staff":
            require(
                f"    http-request set-header Host {meta['viewer_host']}" in lines
                and f"    http-request set-header Origin {meta['viewer_origin']}" in lines,
                "rendered staff WebSocket headers mismatch",
            )
        allowed_tls.append(tls_line)

    if gateway:
        host_lines = sections["listen host"]
        _matching_exact_line(host_lines, "bind", f"    bind 127.0.0.1:{links['host_ingress_port']}")
        _matching_exact_line(host_lines, "server", f"    server go-host {config['host_listen']}")
        require(
            f"    http-request set-header Host {meta['host_target_host']}" in host_lines
            and f"    http-request set-header Origin {HOST_ORIGIN}" in host_lines,
            "rendered gateway host headers mismatch",
        )

    all_tls = [
        line for lines in sections.values() for line in lines
        if {"ssl", "crt", "crt-list", "ca-file", "ca-verify-file", "verifyhost"} & set(line.split())
    ]
    require(all_tls == allowed_tls, "unexpected TLS directive in rendered HAProxy config")


def check_rendered_apache(apache_bytes: bytes, links: dict[str, Any], meta: dict[str, Any]) -> None:
    require(
        apache_bytes.endswith(b"\n") and b"\r" not in apache_bytes and b"@" not in apache_bytes,
        "rendered Apache config has invalid formatting or unreplaced markers",
    )
    try:
        text = apache_bytes.decode("ascii")
    except UnicodeError:
        raise InstallError("rendered Apache config must be ASCII") from None
    expected_proxy = f"ws://127.0.0.1:{links['roles']['staff']['local_port']}/frontera/v2/$1"
    require(PROXY_RULE.findall(text) == [expected_proxy] and "ProxyPass" not in text, "rendered Apache proxy rule mismatch")
    require(
        f'RewriteCond "%{{HTTP_HOST}}" "!={meta["viewer_host"]}" [OR]' in text
        and f'RewriteCond "%{{HTTP:Origin}}" "!={meta["viewer_origin"]}" [OR]' in text,
        "rendered Apache viewer origin conditions mismatch",
    )


def check_local_pem(data: bytes, expected_cert: Any) -> None:
    match = LOCAL_PEM_RE.fullmatch(data)
    require(match is not None, "local TLS PEM must contain exact canonical certificate and private key")
    cert_bytes, key_bytes = match[1], match[2]
    require(cert_bytes == expected_cert.public_bytes(serialization.Encoding.PEM), "local TLS certificate mismatch")
    require(_cert_der_pin(parse_certificate_pem(cert_bytes)) == _cert_der_pin(expected_cert), "local TLS DER pin mismatch")
    try:
        key = serialization.load_pem_private_key(key_bytes, password=None)
    except (ValueError, TypeError):
        raise InstallError("invalid local TLS private key") from None
    require(
        isinstance(key, ec.EllipticCurvePrivateKey)
        and isinstance(key.curve, ec.SECP256R1)
        and _public_der(key.public_key()) == _public_der(expected_cert.public_key())
        and key_bytes == _private_pkcs8_pem(key),
        "local TLS private key does not match pinned P-256 leaf",
    )


def check_peer_bundle(data: bytes, expected_root: Any) -> None:
    blocks = CERT_PEM_RE.findall(data)
    require(
        b"".join(blocks) == data and len(blocks) == 1
        and _cert_der_pin(parse_certificate_pem(blocks[0])) == _cert_der_pin(expected_root),
        "peer CA bundle must contain only the pinned peer root certificate",
    )


def validate_secret_bytes(raw: bytes) -> None:
    require(SECRET_MIN <= len(raw) <= SECRET_MAX, "gateway secret must be 64 lowercase hex bytes with optional single LF")
    require(b"\x00" not in raw and b"\r" not in raw, "gateway secret contains forbidden control bytes")
    core = raw[:-1] if raw.endswith(b"\n") else raw
    require(
        len(core) == 64 and SECRET_HEX_RE.fullmatch(core) is not None,
        "gateway secret must be exactly 64 lowercase hex characters with at most one trailing LF",
    )
    require(core != b"0" * 64, "gateway secret must not be all zeros")


def expected_prepared_names(side: str) -> tuple[list[str], list[str]]:
    spec = SIDE_SPECS[side]
    root_files = ["haproxy.cfg", "identity-inventory.json", MANIFEST_NAME]
    if spec["has_apache"]:
        root_files.append("apache-v2.conf")
    tls_files = [spec["peer_ca"], *(f"{role}-{spec['kind']}.pem" for role in ROLES)]
    return sorted(root_files), sorted(tls_files)


def validate_prepared_bundle(
    side: str,
    prepared_files: dict[str, bytes],
    expected_manifest_sha256: str,
    input_hashes: dict[str, str],
    gw_receipt: dict[str, Any],
    mp_receipt: dict[str, Any],
    links: dict[str, Any],
    config: dict[str, Any],
    meta: dict[str, Any],
) -> dict[str, Any]:
    spec = SIDE_SPECS[side]
    manifest_raw = prepared_files[MANIFEST_NAME]
    require(
        valid_pin(expected_manifest_sha256) and sha256_hex(manifest_raw) == expected_manifest_sha256,
        "prepared manifest SHA-256 mismatch",
    )
    manifest = exact_fields(
        parse_strict_json(manifest_raw, ascii_only=True),
        "files", "format", "inputs", "pins", "side", "tls_dir", "tool",
        label="unexpected prepared manifest schema",
    )
    require(manifest["format"] == 1 and type(manifest["format"]) is int, "unsupported prepared manifest format")
    require(manifest["tool"] == "prepare_links.py", "unexpected prepared manifest tool")
    require(manifest["side"] == side, "prepared manifest side mismatch")
    require(manifest["tls_dir"] == spec["tls_dir"], "prepared manifest tls_dir mismatch")

    manifest_inputs = exact_fields(
        manifest["inputs"],
        "config_sha256", "gateway_receipt_sha256", "links_sha256", "milepost_receipt_sha256",
        label="unexpected prepared manifest inputs schema",
    )
    require(manifest_inputs == input_hashes, "prepared manifest input digests do not match independent pinned inputs")

    expected_pins = {
        "gateway_leaves": {f"{r}-server": gw_receipt["leaf_pins"][r] for r in ROLES},
        "gateway_root_sha256": gw_receipt["root_pin"],
        "milepost_leaves": {f"{r}-client": mp_receipt["leaf_pins"][r] for r in ROLES},
        "milepost_root_sha256": mp_receipt["root_pin"],
    }
    require(manifest["pins"] == expected_pins, "prepared manifest certificate pins mismatch")

    payload_files = {k: v for k, v in prepared_files.items() if k != MANIFEST_NAME}
    expected_file_entries = [
        {"length": len(payload_files[path]), "mode": "0600", "path": path, "sha256": sha256_hex(payload_files[path])}
        for path in sorted(payload_files)
    ]
    require(manifest["files"] == expected_file_entries, "prepared manifest file digests mismatch")
    canonical_manifest = (json.dumps(manifest, indent=2, sort_keys=True, ensure_ascii=True) + "\n").encode("ascii")
    require(manifest_raw == canonical_manifest, "non-canonical prepared manifest serialization")

    local_receipt, peer_receipt = (gw_receipt, mp_receipt) if side == "gwlink" else (mp_receipt, gw_receipt)
    haproxy_bytes = payload_files["haproxy.cfg"]
    check_rendered_haproxy(haproxy_bytes, side, links, config, meta, mp_receipt)

    expected_inventory = {
        "active_local_batch": "current",
        "batches": {"current": {"local": local_receipt["raw_obj"], "peer": peer_receipt["raw_obj"]}},
        "config_sha256": sha256_hex(haproxy_bytes),
        "side": side,
        "tls_dir": spec["tls_dir"],
    }
    expected_inventory_bytes = (
        json.dumps(expected_inventory, indent=2, sort_keys=True, ensure_ascii=True) + "\n"
    ).encode("ascii")
    require(payload_files["identity-inventory.json"] == expected_inventory_bytes, "prepared identity-inventory.json mismatch")

    check_peer_bundle(payload_files[f"tls/{spec['peer_ca']}"], peer_receipt["root"])
    for role in ROLES:
        stem = f"{role}-{spec['kind']}.pem"
        check_local_pem(payload_files[f"tls/{stem}"], local_receipt["leaves"][role])

    if spec["has_apache"]:
        check_rendered_apache(payload_files["apache-v2.conf"], links, meta)
    else:
        require("apache-v2.conf" not in payload_files, "gwlink must not contain apache-v2.conf")

    return manifest


# ---------------------------------------------------------------------------
# Anchored filesystem primitives via adapter
# ---------------------------------------------------------------------------

def open_dir_chain(
    adapter: Any,
    stack: ExitStack,
    parts: list[str],
    *,
    require_root_ancestors: bool = False,
    allow_sticky_world: bool = False,
    forbid_write_mask: int = 0o022,
) -> tuple[int, Any]:
    root_fd = adapter.open_root_dir()
    stack.callback(adapter.close_fd, root_fd)
    ancestors: list[tuple[int | None, str | None, int, StatInfo]] = [
        (None, None, root_fd, adapter.fstat(root_fd))
    ]
    current_fd = root_fd
    for part in parts:
        child_fd = adapter.open_dir(current_fd, part)
        stack.callback(adapter.close_fd, child_fd)
        ancestors.append((current_fd, part, child_fd, adapter.fstat(child_fd)))
        current_fd = child_fd

    def check() -> None:
        for parent, name, fd, initial in ancestors:
            info = adapter.fstat(fd)
            require(stat.S_ISDIR(info.st_mode), "expected directory in anchored path")
            require(dir_identity(info) == dir_identity(initial), "directory identity changed during operation")
            if require_root_ancestors:
                require(info.st_uid == 0 and not (info.st_mode & 0o022), "unsafe non-root or writable system directory")
            else:
                if info.st_mode & forbid_write_mask:
                    require(allow_sticky_world and bool(info.st_mode & stat.S_ISVTX), "unsafe writable ancestor directory")
            if parent is not None and name is not None:
                lookup = adapter.lstat(parent, name)
                require(dir_identity(info) == dir_identity(lookup), "directory binding changed during operation")

    check()
    return current_fd, check


def read_bounded_file(
    adapter: Any,
    parent_fd: int,
    name: str,
    limit: int,
    *,
    private_mode_only: bool = False,
    exact_owner_uid: int | None = None,
    exact_owner_gid: int | None = None,
    exact_mode: int | None = None,
) -> tuple[bytes, StatInfo]:
    before = adapter.lstat(parent_fd, name)
    require(
        stat.S_ISREG(before.st_mode) and 0 < before.st_size <= limit and before.st_nlink == 1,
        f"expected bounded single-link regular file for {name}",
    )
    mode = stat.S_IMODE(before.st_mode)
    if exact_owner_uid is not None:
        require(before.st_uid == exact_owner_uid, f"unexpected owner uid for {name}")
    if exact_owner_gid is not None:
        require(before.st_gid == exact_owner_gid, f"unexpected owner gid for {name}")
    if exact_mode is not None:
        require(mode == exact_mode, f"unexpected mode for {name}")
    elif private_mode_only:
        require(mode in (0o400, 0o600), f"private input file must be mode 0400 or 0600: {name}")
    else:
        require(not (mode & 0o002), f"input file must not be world-writable: {name}")

    fd = adapter.open_file_read(parent_fd, name)
    try:
        require(file_state(adapter.fstat(fd)) == file_state(before), f"file changed while opening: {name}")
        data = adapter.read_all_bounded(fd, limit)
        require(
            len(data) == before.st_size
            and file_state(adapter.fstat(fd)) == file_state(before)
            and file_state(adapter.lstat(parent_fd, name)) == file_state(before),
            f"file changed while reading: {name}",
        )
    finally:
        adapter.close_fd(fd)
    return data, before


def create_exclusive_dir(
    adapter: Any,
    parent_fd: int,
    name: str,
    uid: int,
    gid: int,
    mode: int,
) -> StatInfo:
    adapter.mkdir(parent_fd, name, 0o700)
    dir_fd = adapter.open_dir(parent_fd, name)
    try:
        adapter.fchown(dir_fd, uid, gid)
        adapter.fchmod(dir_fd, mode)
        adapter.fsync_fd(dir_fd)
        adapter.fsync_fd(parent_fd)
        info = adapter.fstat(dir_fd)
    finally:
        adapter.close_fd(dir_fd)
    lookup = adapter.lstat(parent_fd, name)
    require(
        stat.S_ISDIR(info.st_mode)
        and info.st_uid == uid
        and info.st_gid == gid
        and stat.S_IMODE(info.st_mode) == mode
        and dir_identity(info) == dir_identity(lookup),
        f"directory metadata verification failed after creation: {name}",
    )
    return info


def write_exclusive_file(
    adapter: Any,
    parent_fd: int,
    name: str,
    data: bytes,
    uid: int,
    gid: int,
    mode: int,
) -> StatInfo:
    """Stage a complete private file in the same directory and publish no-replace only after full writes."""
    try:
        adapter.lstat(parent_fd, name)
    except FileNotFoundError:
        pass
    else:
        raise FileExistsError(name)

    stage_name = f".{name}.stage.{adapter.random_token(12)}"
    fd = adapter.open_file_create_excl(parent_fd, stage_name, 0o000)
    stage_info: StatInfo | None = None
    stage_unlinked = False
    try:
        try:
            stage_info = adapter.fstat(fd)
            adapter.write_all(fd, data)
            adapter.fsync_fd(fd)
            adapter.fchown(fd, uid, gid)
            adapter.fchmod(fd, mode)
            adapter.fsync_fd(fd)
            staged = adapter.fstat(fd)
            require(
                stat.S_ISREG(staged.st_mode)
                and staged.st_nlink == 1
                and staged.st_size == len(data)
                and staged.st_uid == uid
                and staged.st_gid == gid
                and stat.S_IMODE(staged.st_mode) == mode
                and (staged.st_dev, staged.st_ino) == (stage_info.st_dev, stage_info.st_ino),
                f"staged file metadata verification failed: {name}",
            )
        finally:
            adapter.close_fd(fd)

        stage_lookup = adapter.lstat(parent_fd, stage_name)
        require(
            file_state(stage_lookup) == file_state(staged),
            f"staged file changed before publish: {name}",
        )
        adapter.link_noreplace(parent_fd, stage_name, name)
        adapter.unlink(parent_fd, stage_name)
        stage_unlinked = True
        adapter.fsync_fd(parent_fd)
    finally:
        if not stage_unlinked and stage_info is not None:
            try:
                cur_stage = adapter.lstat(parent_fd, stage_name)
                if (
                    stat.S_ISREG(cur_stage.st_mode)
                    and (cur_stage.st_dev, cur_stage.st_ino) == (stage_info.st_dev, stage_info.st_ino)
                ):
                    adapter.unlink(parent_fd, stage_name)
                    adapter.fsync_fd(parent_fd)
            except OSError:
                pass

    lookup = adapter.lstat(parent_fd, name)
    require(
        stat.S_ISREG(lookup.st_mode)
        and lookup.st_nlink == 1
        and lookup.st_size == len(data)
        and lookup.st_uid == uid
        and lookup.st_gid == gid
        and stat.S_IMODE(lookup.st_mode) == mode
        and (lookup.st_dev, lookup.st_ino) == (stage_info.st_dev, stage_info.st_ino),
        f"file metadata verification failed after write: {name}",
    )
    return lookup


def path_exists_lstat(adapter: Any, path: str) -> bool:
    parts = canonical_parts(path)
    try:
        with ExitStack() as stack:
            cur_fd = adapter.open_root_dir()
            stack.callback(adapter.close_fd, cur_fd)
            for part in parts[:-1]:
                cur_fd = adapter.open_dir(cur_fd, part)
                stack.callback(adapter.close_fd, cur_fd)
            adapter.lstat(cur_fd, parts[-1])
            return True
    except FileNotFoundError:
        return False
    except NotADirectoryError:
        return True
    except OSError:
        # ELOOP (symlink intermediate) or EACCES -> treat as conflict/present
        return True


def acquire_host_lock(adapter: Any, stack: ExitStack) -> int:
    run_parts = canonical_parts(RUN_LOCK_DIR)
    run_parent_fd, check_run_parent = open_dir_chain(adapter, stack, run_parts[:-1], require_root_ancestors=True)
    lock_dir_name = run_parts[-1]
    try:
        existing = adapter.lstat(run_parent_fd, lock_dir_name)
    except FileNotFoundError:
        create_exclusive_dir(adapter, run_parent_fd, lock_dir_name, 0, 0, 0o700)
    else:
        require(
            stat.S_ISDIR(existing.st_mode)
            and existing.st_uid == 0
            and existing.st_gid == 0
            and stat.S_IMODE(existing.st_mode) == 0o700,
            "unsafe existing lock directory /run/frontera-v2-install",
        )
    lock_dir_fd = adapter.open_dir(run_parent_fd, lock_dir_name)
    stack.callback(adapter.close_fd, lock_dir_fd)
    lock_dir_info = adapter.fstat(lock_dir_fd)
    require(
        stat.S_ISDIR(lock_dir_info.st_mode)
        and lock_dir_info.st_uid == 0
        and lock_dir_info.st_gid == 0
        and stat.S_IMODE(lock_dir_info.st_mode) == 0o700
        and dir_identity(lock_dir_info) == dir_identity(adapter.lstat(run_parent_fd, lock_dir_name)),
        "lock directory changed while opening",
    )
    lock_fd = adapter.open_lock_file(lock_dir_fd, RUN_LOCK_NAME)
    stack.callback(adapter.close_fd, lock_fd)
    lock_info = adapter.fstat(lock_fd)
    require(
        stat.S_ISREG(lock_info.st_mode)
        and lock_info.st_nlink == 1
        and lock_info.st_uid == 0
        and lock_info.st_gid == 0
        and stat.S_IMODE(lock_info.st_mode) == 0o600
        and dir_identity(lock_info) == dir_identity(adapter.lstat(lock_dir_fd, RUN_LOCK_NAME)),
        "unsafe host lock file metadata",
    )
    try:
        adapter.flock_exclusive_nb(lock_fd)
    except BlockingIOError:
        raise InstallError("another Frontera install_site process holds the exclusive host lock") from None
    except OSError:
        raise InstallError("unable to acquire exclusive host lock") from None
    check_run_parent()
    return lock_dir_fd


# ---------------------------------------------------------------------------
# Root-only input freeze & rehash before any parsing
# ---------------------------------------------------------------------------

class FreezeTracker:
    """Non-recursive tracker that retires only exact tracked freeze copies and preserves unknown objects."""

    def __init__(self, adapter: Any, lock_dir_fd: int, freeze_name: str, *, parent_path: str = RUN_LOCK_DIR) -> None:
        self._parent_path = parent_path
        self._adapter = adapter
        self._lock_dir_fd = lock_dir_fd
        self._lock_dir_info = adapter.fstat(lock_dir_fd)
        self.freeze_name = freeze_name
        self._entries: list[dict[str, Any]] = []
        self._dir_identities: dict[tuple[str, ...], StatInfo] = {}
        self.preserved: list[dict[str, Any]] = []
        self._cleaned = False

    def __enter__(self) -> FreezeTracker:
        return self

    def __exit__(self, _exc_type: Any, exc_val: BaseException | None, _exc_tb: Any) -> bool:
        self.cleanup()
        if not self.preserved:
            return False
        if exc_val is None:
            raise InstallError(
                "incomplete freeze workspace cleanup; preserved unknown or unremovable entries remain"
            )
        primary = (str(exc_val).strip() if isinstance(exc_val, InstallError) else type(exc_val).__name__)[:512]
        if not primary:
            primary = type(exc_val).__name__
        raise InstallError(
            f"{primary}; incomplete freeze workspace cleanup; preserved unknown or unremovable entries remain"
        ) from exc_val

    def record_dir(self, rel_parts: tuple[str, ...], parent_info: StatInfo, info: StatInfo) -> None:
        self._dir_identities[rel_parts] = info
        self._entries.append({
            "kind": "dir",
            "rel_parts": rel_parts,
            "parent_id": (parent_info.st_dev, parent_info.st_ino),
            "info": info,
        })

    def record_file(self, rel_parts: tuple[str, ...], parent_info: StatInfo, info: StatInfo) -> None:
        self._entries.append({
            "kind": "file",
            "rel_parts": rel_parts,
            "parent_id": (parent_info.st_dev, parent_info.st_ino),
            "info": info,
        })

    def cleanup(self) -> list[dict[str, Any]]:
        if self._cleaned:
            return list(self.preserved)
        self._cleaned = True
        adapter = self._adapter
        for entry in reversed(self._entries):
            rel_parts: tuple[str, ...] = entry["rel_parts"]
            kind: str = entry["kind"]
            path_label = f"{self._parent_path}/{'/'.join(rel_parts)}"
            expected_info: StatInfo = entry["info"]
            expected_parent_id: tuple[int, int] = entry["parent_id"]

            with ExitStack() as cstack:
                try:
                    cur_lock_info = adapter.fstat(self._lock_dir_fd)
                    require(
                        dir_identity(cur_lock_info) == dir_identity(self._lock_dir_info),
                        "lock directory identity changed during freeze cleanup",
                    )
                    parent_fd = self._lock_dir_fd
                    walked: list[str] = []
                    for part in rel_parts[:-1]:
                        walked.append(part)
                        child_fd = adapter.open_dir(parent_fd, part)
                        cstack.callback(adapter.close_fd, child_fd)
                        child_info = adapter.fstat(child_fd)
                        tracked_dir = self._dir_identities.get(tuple(walked))
                        require(
                            tracked_dir is not None
                            and dir_identity(child_info) == dir_identity(tracked_dir)
                            and dir_identity(adapter.lstat(parent_fd, part)) == dir_identity(tracked_dir),
                            "freeze ancestor directory identity changed",
                        )
                        parent_fd = child_fd
                    p_info = adapter.fstat(parent_fd)
                    require(
                        (p_info.st_dev, p_info.st_ino) == expected_parent_id,
                        "freeze parent directory identity mismatch",
                    )
                except FileNotFoundError:
                    self.preserved.append({"kind": kind, "path": path_label, "reason": "tracked freeze parent missing"})
                    continue
                except (OSError, InstallError):
                    self.preserved.append({"kind": kind, "path": path_label, "reason": "freeze ancestor verification failed"})
                    continue

                leaf = rel_parts[-1]
                try:
                    cur = adapter.lstat(parent_fd, leaf)
                except FileNotFoundError:
                    self.preserved.append({"kind": kind, "path": path_label, "reason": "tracked freeze copy missing before cleanup"})
                    continue
                except (OSError, InstallError):
                    self.preserved.append({"kind": kind, "path": path_label, "reason": "cannot stat tracked freeze entry"})
                    continue

                if kind == "file":
                    if not stat.S_ISREG(cur.st_mode) or cur.st_nlink != 1 or file_state(cur) != file_state(expected_info):
                        self.preserved.append({"kind": "file", "path": path_label, "reason": "tracked freeze file modified or replaced"})
                        continue
                    try:
                        adapter.unlink(parent_fd, leaf)
                        adapter.fsync_fd(parent_fd)
                    except (OSError, InstallError):
                        self.preserved.append({"kind": "file", "path": path_label, "reason": "failed to unlink tracked freeze file"})
                else:
                    if not stat.S_ISDIR(cur.st_mode) or dir_identity(cur) != dir_identity(expected_info):
                        self.preserved.append({"kind": "dir", "path": path_label, "reason": "tracked freeze directory modified or replaced"})
                        continue
                    try:
                        dir_fd = adapter.open_dir(parent_fd, leaf)
                        try:
                            if dir_identity(adapter.fstat(dir_fd)) != dir_identity(expected_info):
                                self.preserved.append({"kind": "dir", "path": path_label, "reason": "freeze directory changed while opening"})
                                continue
                            remaining = adapter.listdir(dir_fd)
                            if remaining:
                                self.preserved.append({
                                    "kind": "dir",
                                    "path": path_label,
                                    "reason": "freeze directory not empty (unknown or preserved entries remain)",
                                })
                                continue
                        finally:
                            adapter.close_fd(dir_fd)
                        adapter.rmdir(parent_fd, leaf)
                        adapter.fsync_fd(parent_fd)
                    except (OSError, InstallError):
                        self.preserved.append({"kind": "dir", "path": path_label, "reason": "failed to remove tracked freeze directory"})
        return list(self.preserved)


def _freeze_single_file(
    adapter: Any,
    freeze_fd: int,
    tracker: FreezeTracker,
    freeze_dir_name: str,
    freeze_name: str,
    src_path: str,
    limit: int,
    *,
    private_mode_only: bool = False,
    require_root_ancestors: bool = False,
    exact_owner_uid: int | None = None,
    exact_owner_gid: int | None = None,
) -> tuple[bytes, str, StatInfo]:
    parts = canonical_parts(src_path)
    with ExitStack() as src_stack:
        try:
            if require_root_ancestors:
                parent_fd, check_parent = open_dir_chain(
                    adapter, src_stack, parts[:-1], require_root_ancestors=True,
                )
            else:
                parent_fd, check_parent = open_dir_chain(
                    adapter, src_stack, parts[:-1], allow_sticky_world=True, forbid_write_mask=0o002,
                )
            raw, src_info = read_bounded_file(
                adapter, parent_fd, parts[-1], limit,
                private_mode_only=private_mode_only,
                exact_owner_uid=exact_owner_uid,
                exact_owner_gid=exact_owner_gid,
            )
            check_parent()
        except OSError:
            raise InstallError(f"cannot read bounded input file: {freeze_name}") from None
        frozen_written = write_exclusive_file(adapter, freeze_fd, freeze_name, raw, 0, 0, 0o600)
        tracker.record_file((freeze_dir_name, freeze_name), adapter.fstat(freeze_fd), frozen_written)
        # Re-confirm source did not change while copying
        check_parent()
        require(
            file_state(adapter.lstat(parent_fd, parts[-1])) == file_state(src_info),
            f"input file changed during freeze copy: {freeze_name}",
        )

    # Re-read and rehash strictly from root-only frozen storage
    frozen_bytes, frozen_info = read_bounded_file(
        adapter, freeze_fd, freeze_name, limit, exact_owner_uid=0, exact_owner_gid=0, exact_mode=0o600,
    )
    require(
        len(frozen_bytes) == frozen_info.st_size
        and file_state(frozen_info) == file_state(frozen_written),
        "frozen file size or identity mismatch",
    )
    return frozen_bytes, sha256_hex(frozen_bytes), src_info


def _freeze_prepared_dir(
    adapter: Any,
    freeze_fd: int,
    tracker: FreezeTracker,
    freeze_dir_name: str,
    side: str,
    prepared_dir: str,
) -> dict[str, bytes]:
    parts = canonical_parts(prepared_dir)
    expected_root, expected_tls = expected_prepared_names(side)
    frozen_names: list[tuple[str, str, int]] = []
    prep_info = create_exclusive_dir(adapter, freeze_fd, "prepared", 0, 0, 0o700)
    tracker.record_dir((freeze_dir_name, "prepared"), adapter.fstat(freeze_fd), prep_info)
    prep_dst_fd = adapter.open_dir(freeze_fd, "prepared")
    try:
        tls_dir_info = create_exclusive_dir(adapter, prep_dst_fd, "tls", 0, 0, 0o700)
        tracker.record_dir((freeze_dir_name, "prepared", "tls"), adapter.fstat(prep_dst_fd), tls_dir_info)
        tls_dst_fd = adapter.open_dir(prep_dst_fd, "tls")
        try:
            with ExitStack() as src_stack:
                try:
                    parent_fd, check_parent = open_dir_chain(
                        adapter, src_stack, parts[:-1], allow_sticky_world=True, forbid_write_mask=0o002,
                    )
                    src_root_fd = adapter.open_dir(parent_fd, parts[-1])
                    src_stack.callback(adapter.close_fd, src_root_fd)
                    root_info = adapter.fstat(src_root_fd)
                    require(
                        stat.S_ISDIR(root_info.st_mode)
                        and stat.S_IMODE(root_info.st_mode) == 0o700
                        and dir_identity(root_info) == dir_identity(adapter.lstat(parent_fd, parts[-1])),
                        "prepared directory must be an owner-only 0700 directory",
                    )
                    prep_uid = root_info.st_uid
                    require(
                        set(adapter.listdir(src_root_fd)) == {*expected_root, "tls"},
                        "prepared directory has missing, unexpected, or opposite-side entries",
                    )
                    src_tls_fd = adapter.open_dir(src_root_fd, "tls")
                    src_stack.callback(adapter.close_fd, src_tls_fd)
                    tls_info = adapter.fstat(src_tls_fd)
                    require(
                        stat.S_ISDIR(tls_info.st_mode)
                        and tls_info.st_uid == prep_uid
                        and stat.S_IMODE(tls_info.st_mode) == 0o700
                        and dir_identity(tls_info) == dir_identity(adapter.lstat(src_root_fd, "tls"))
                        and set(adapter.listdir(src_tls_fd)) == set(expected_tls),
                        "prepared tls directory has wrong ownership, mode, or entries",
                    )

                    tracked: list[tuple[int, str, StatInfo]] = []
                    for name in expected_root:
                        limit = MANIFEST_LIMIT if name == MANIFEST_NAME else (
                            INVENTORY_LIMIT if name == "identity-inventory.json" else RENDERED_LIMIT
                        )
                        raw, st = read_bounded_file(
                            adapter, src_root_fd, name, limit, private_mode_only=True, exact_owner_uid=prep_uid,
                        )
                        f_info = write_exclusive_file(adapter, prep_dst_fd, name, raw, 0, 0, 0o600)
                        tracker.record_file((freeze_dir_name, "prepared", name), adapter.fstat(prep_dst_fd), f_info)
                        tracked.append((src_root_fd, name, st))
                        frozen_names.append(("root", name, limit))

                    for name in expected_tls:
                        raw, st = read_bounded_file(
                            adapter, src_tls_fd, name, PEM_LIMIT, private_mode_only=True, exact_owner_uid=prep_uid,
                        )
                        f_info = write_exclusive_file(adapter, tls_dst_fd, name, raw, 0, 0, 0o600)
                        tracker.record_file((freeze_dir_name, "prepared", "tls", name), adapter.fstat(tls_dst_fd), f_info)
                        tracked.append((src_tls_fd, name, st))
                        frozen_names.append(("tls", name, PEM_LIMIT))

                    check_parent()
                    require(
                        dir_identity(adapter.fstat(src_root_fd)) == dir_identity(root_info)
                        and dir_identity(adapter.fstat(src_tls_fd)) == dir_identity(tls_info),
                        "prepared directory changed during freeze copy",
                    )
                    for d_fd, fname, f_st in tracked:
                        require(
                            file_state(adapter.lstat(d_fd, fname)) == file_state(f_st),
                            "prepared file changed during freeze copy",
                        )
                except OSError:
                    raise InstallError("cannot read prepared side directory") from None

            # Re-read strictly from root-only frozen storage
            frozen_payload: dict[str, bytes] = {}
            for kind, name, limit in frozen_names:
                target_fd = prep_dst_fd if kind == "root" else tls_dst_fd
                data, _ = read_bounded_file(
                    adapter, target_fd, name, limit, exact_owner_uid=0, exact_owner_gid=0, exact_mode=0o600,
                )
                rel = name if kind == "root" else f"tls/{name}"
                frozen_payload[rel] = data
            return frozen_payload
        finally:
            adapter.close_fd(tls_dst_fd)
    finally:
        adapter.close_fd(prep_dst_fd)


def freeze_and_verify_inputs(
    adapter: Any,
    stack: ExitStack,
    lock_dir_fd: int,
    args: argparse.Namespace,
    bootstrap_path: str,
    now: datetime,
    *,
    require_secret: bool,
) -> dict[str, Any]:
    side = args.side
    spec = SIDE_SPECS[side]

    # Validate non-overlapping canonical input paths vs target paths
    if require_secret:
        if spec["has_gateway"]:
            require(args.secret_file is not None, "gwlink requires --secret-file")
        else:
            require(args.secret_file is None, "mplink refuses --secret-file")
    else:
        require(getattr(args, "secret_file", None) is None, "action does not accept --secret-file")

    single_paths: list[tuple[str, str]] = [
        ("program_zip", args.program_zip),
        ("links", args.links),
        ("config", args.config),
        ("gateway_receipt", args.gateway_receipt),
        ("milepost_receipt", args.milepost_receipt),
    ]
    if require_secret and spec["has_gateway"]:
        single_paths.append(("secret_file", args.secret_file))

    input_parts: dict[str, list[str]] = {label: canonical_parts(p) for label, p in single_paths}
    prepared_parts = canonical_parts(args.prepared_dir)
    bootstrap_parts = canonical_parts(bootstrap_path)

    protected_roots = [
        canonical_parts(ETC_ROOT),
        canonical_parts(LIBEXEC_ROOT),
        canonical_parts(SYSTEMD_DIR),
        canonical_parts(STATE_ROOT),
        canonical_parts(RUN_LOCK_DIR),
    ]
    all_inputs = [*input_parts.values(), prepared_parts]
    for idx, p_a in enumerate(all_inputs):
        for p_b in all_inputs[idx + 1:]:
            require(not paths_overlap(p_a, p_b), "input paths must be distinct and non-overlapping")
        require(not paths_overlap(p_a, bootstrap_parts), "input path must not overlap bootstrap installer")
        for root_p in protected_roots:
            require(not paths_overlap(p_a, root_p), "input path must not overlap fixed install paths")

    # Create ephemeral root-only freeze workspace with non-recursive exact tracking
    freeze_name = f"freeze-{adapter.random_token(12)}"
    tracker = FreezeTracker(adapter, lock_dir_fd, freeze_name)
    stack.enter_context(tracker)
    freeze_info = create_exclusive_dir(adapter, lock_dir_fd, freeze_name, 0, 0, 0o700)
    tracker.record_dir((freeze_name,), adapter.fstat(lock_dir_fd), freeze_info)
    freeze_fd = adapter.open_dir(lock_dir_fd, freeze_name)
    stack.callback(adapter.close_fd, freeze_fd)

    # Freeze and rehash every input BEFORE any parsing
    prog_bytes, prog_sha, prog_stat = _freeze_single_file(
        adapter, freeze_fd, tracker, freeze_name, "program.zip", args.program_zip, MAX_ARTIFACT,
    )
    links_bytes, links_sha, links_stat = _freeze_single_file(
        adapter, freeze_fd, tracker, freeze_name, "links.json", args.links, PLAN_LIMIT,
    )
    config_bytes, config_sha, config_stat = _freeze_single_file(
        adapter, freeze_fd, tracker, freeze_name, "config.json", args.config, CONFIG_LIMIT, private_mode_only=True,
    )
    gw_rcpt_bytes, gw_rcpt_sha, gw_rcpt_stat = _freeze_single_file(
        adapter, freeze_fd, tracker, freeze_name, "gateway-receipt.json", args.gateway_receipt, RECEIPT_LIMIT,
    )
    mp_rcpt_bytes, mp_rcpt_sha, mp_rcpt_stat = _freeze_single_file(
        adapter, freeze_fd, tracker, freeze_name, "milepost-receipt.json", args.milepost_receipt, RECEIPT_LIMIT,
    )

    seen_inodes = {
        (s.st_dev, s.st_ino)
        for s in (prog_stat, links_stat, config_stat, gw_rcpt_stat, mp_rcpt_stat)
    }
    expected_inode_count = 5

    secret_bytes: bytes | None = None
    secret_sha: str | None = None
    if require_secret and spec["has_gateway"]:
        secret_bytes, secret_sha, secret_stat = _freeze_single_file(
            adapter, freeze_fd, tracker, freeze_name, "gateway-secret", args.secret_file, SECRET_READ_LIMIT,
            private_mode_only=True,
            require_root_ancestors=True,
            exact_owner_uid=0,
            exact_owner_gid=0,
        )
        seen_inodes.add((secret_stat.st_dev, secret_stat.st_ino))
        expected_inode_count += 1
        validate_secret_bytes(secret_bytes)

    require(len(seen_inodes) == expected_inode_count, "input files must not alias the same inode")

    prepared_files = _freeze_prepared_dir(adapter, freeze_fd, tracker, freeze_name, side, args.prepared_dir)

    # Verify independent operator-supplied pins BEFORE parsing
    require(valid_pin(args.program_zip_sha256) and prog_sha == args.program_zip_sha256, "program zip SHA-256 mismatch")
    require(valid_pin(args.links_sha256) and links_sha == args.links_sha256, "links SHA-256 mismatch")
    require(valid_pin(args.config_sha256) and config_sha == args.config_sha256, "config SHA-256 mismatch")
    require(
        valid_pin(args.gateway_receipt_sha256) and gw_rcpt_sha == args.gateway_receipt_sha256,
        "gateway receipt SHA-256 mismatch",
    )
    require(
        valid_pin(args.milepost_receipt_sha256) and mp_rcpt_sha == args.milepost_receipt_sha256,
        "milepost receipt SHA-256 mismatch",
    )
    require(
        valid_pin(args.prepared_manifest_sha256)
        and sha256_hex(prepared_files[MANIFEST_NAME]) == args.prepared_manifest_sha256,
        "prepared manifest SHA-256 mismatch",
    )

    # Parse strictly from frozen bytes
    program_payload, program_manifest = decode_program_zip(side, prog_bytes, args.program_zip_sha256)
    gw_receipt, mp_receipt = validate_receipt_pair(
        gw_rcpt_bytes, args.gateway_receipt_sha256, mp_rcpt_bytes, args.milepost_receipt_sha256, now,
    )
    links, config, meta = validate_links_and_config(
        links_bytes, args.links_sha256, config_bytes, args.config_sha256, mp_receipt,
    )
    input_hashes = {
        "config_sha256": config_sha,
        "gateway_receipt_sha256": gw_rcpt_sha,
        "links_sha256": links_sha,
        "milepost_receipt_sha256": mp_rcpt_sha,
    }
    prepared_manifest = validate_prepared_bundle(
        side, prepared_files, args.prepared_manifest_sha256, input_hashes,
        gw_receipt, mp_receipt, links, config, meta,
    )

    return {
        "freeze_tracker": tracker,
        "program_zip_sha256": prog_sha,
        "prepared_manifest_sha256": args.prepared_manifest_sha256,
        "input_hashes": input_hashes,
        "program_payload": program_payload,
        "program_manifest": program_manifest,
        "prepared_files": prepared_files,
        "prepared_manifest": prepared_manifest,
        "links": links,
        "config": config,
        "config_bytes": config_bytes,
        "meta": meta,
        "gw_receipt": gw_receipt,
        "mp_receipt": mp_receipt,
        "secret_bytes": secret_bytes,
        "secret_sha256": secret_sha,
    }


# ---------------------------------------------------------------------------
# Pre-flight runtime, host, dependency, network, and conflict checks
# ---------------------------------------------------------------------------

def parse_os_release(raw: bytes) -> dict[str, str]:
    result: dict[str, str] = {}
    for line in raw.decode("utf-8", errors="replace").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, val = line.partition("=")
        if len(val) >= 2 and val[0] == val[-1] and val[0] in ('"', "'"):
            val = val[1:-1]
        result[key] = val
    return result


def check_runtime_and_bootstrap(adapter: Any, args: argparse.Namespace) -> tuple[str, str]:
    require(adapter.platform_system() == "linux", "Linux host is required")
    require(adapter.platform_machine() == "x86_64", "amd64 (x86_64) architecture is required")
    require(adapter.python_version_info() >= (3, 12), "Python 3.12+ is required")
    require(adapter.python_isolated_no_bytecode(), "Python must run with -I and -B flags")
    require(x509 is not None, "Python cryptography module is required")

    uid, euid, gid, egid = adapter.current_ids()
    require(uid == 0 and euid == 0 and gid == 0 and egid == 0, "root real and effective uid/gid are required")

    os_rel = parse_os_release(adapter.os_release())
    require(os_rel.get("ID") == "ubuntu" and os_rel.get("VERSION_ID") == "24.04", "Ubuntu 24.04 is required")

    require(valid_hostname(args.hostname), "invalid expected hostname format")
    live_host, etc_host = adapter.hostname()
    require(valid_hostname(live_host) and live_host == args.hostname, "live hostname does not match --hostname")
    if etc_host is not None:
        require(etc_host == args.hostname, "/etc/hostname does not match --hostname")

    # Verify trusted root-owned bootstrap copy
    script_path = adapter.bootstrap_script_path()
    script_parts = canonical_parts(script_path)
    for protected in (ETC_ROOT, LIBEXEC_ROOT, STATE_ROOT, RUN_LOCK_DIR):
        require(not paths_overlap(script_parts, canonical_parts(protected)), "bootstrap script cannot reside under install target")
    with ExitStack() as stack:
        try:
            parent_fd, check_parent = open_dir_chain(adapter, stack, script_parts[:-1], require_root_ancestors=True)
            script_bytes, script_info = read_bounded_file(
                adapter, parent_fd, script_parts[-1], SCRIPT_SELF_LIMIT, exact_owner_uid=0, exact_owner_gid=0,
            )
            require(not (stat.S_IMODE(script_info.st_mode) & 0o022), "bootstrap script must not be group/world-writable")
            check_parent()
        except OSError:
            raise InstallError("cannot verify root-owned bootstrap script copy") from None

    adapter.set_umask(0o077)
    return script_path, sha256_hex(script_bytes)


def check_clock_and_space(adapter: Any) -> datetime:
    now = adapter.now_utc()
    require(now.tzinfo is not None and now.year >= 2024, "host clock is invalid")
    require(adapter.check_clock_synchronized(), "host clock is not NTP synchronized")

    space_targets = (
        ("/etc", MIN_DISK_FREE_BYTES),
        ("/usr/local", MIN_DISK_FREE_BYTES),
        ("/var/lib", MIN_DISK_FREE_BYTES),
        ("/run", MIN_RUN_FREE_BYTES),
    )
    for target_path, min_bytes in space_targets:
        try:
            free_bytes, free_inodes = adapter.statvfs_free(target_path)
        except OSError:
            raise InstallError(f"cannot inspect free space on {target_path}") from None
        require(free_bytes >= min_bytes, f"insufficient free disk space on {target_path}")
        require(free_inodes >= MIN_FREE_INODES, f"insufficient free inodes on {target_path}")
    return now


def check_dynamic_deps_output(side: str, result: CmdResult, expected_liblua_path: str | None) -> None:
    require(result.returncode == 0, "dynamic linker dependency resolution failed for haproxy")
    output = result.stdout.decode("utf-8", errors="replace")
    saw_system_lib = False
    saw_liblua = False
    for raw_line in output.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        require("not found" not in line.lower(), f"missing shared library dependency for {side} haproxy")
        if "=>" in line:
            left, _, right = line.partition("=>")
            soname = left.strip()
            rhs_parts = right.strip().split()
            require(bool(rhs_parts) and rhs_parts[0].startswith("/"), "unresolved shared library dependency")
            resolved = rhs_parts[0]
            if side == "gwlink" and soname == "liblua5.4.so.0":
                require(resolved == expected_liblua_path, "gwlink liblua5.4.so.0 did not resolve to private lib directory")
                saw_liblua = True
            else:
                require(
                    resolved.startswith(SYSTEM_LIB_PREFIXES),
                    f"unexpected shared library resolution path for {soname}",
                )
                saw_system_lib = True
    require(saw_system_lib, "haproxy dynamic dependency resolution produced no system libraries")
    if side == "gwlink":
        require(saw_liblua, "gwlink haproxy did not resolve private liblua5.4.so.0")


def check_side_dependencies(adapter: Any, side: str, program_payload: dict[str, bytes]) -> None:
    py_res = adapter.check_python_cryptography()
    require(py_res.returncode == 0, "/usr/bin/python3 -IB cryptography dependency check failed")

    # /run can be noexec. Keep inputs, keys and the lock there. Only the two
    # verified program files need executable mappings on the installation volume.
    parent = "/usr/local"
    with ExitStack() as stack:
        parent_fd, recheck = open_dir_chain(adapter, stack, canonical_parts(parent), require_root_ancestors=True)
        name = f".frontera-deps-{adapter.random_token(12)}"
        path = f"{parent}/{name}"
        tracker = stack.enter_context(FreezeTracker(adapter, parent_fd, name, parent_path=parent))
        info = create_exclusive_dir(adapter, parent_fd, name, 0, 0, 0o700)
        tracker.record_dir((name,), adapter.fstat(parent_fd), info)
        dep_fd = adapter.open_dir(parent_fd, name)
        stack.callback(adapter.close_fd, dep_fd)

        def check_dir() -> None:
            recheck()
            require(
                dir_identity(adapter.fstat(dep_fd)) == dir_identity(info)
                == dir_identity(adapter.lstat(parent_fd, name)),
                "dependency check directory changed",
            )

        check_dir()
        files = [("haproxy", HAPROXY_REL, 0o700)]
        if side == "gwlink":
            files.append(("liblua5.4.so.0", LIBLUA_REL, 0o600))
        for leaf, source, mode in files:
            staged = write_exclusive_file(adapter, dep_fd, leaf, program_payload[source], 0, 0, mode)
            tracker.record_file((name, leaf), info, staged)
        check_dir()
        result = adapter.check_dynamic_deps(f"{path}/haproxy", path if side == "gwlink" else None)
        check_dir()
        check_dynamic_deps_output(side, result, f"{path}/liblua5.4.so.0" if side == "gwlink" else None)


def _listener_conflicts(listener: TcpListener, target_ip: str, target_port: int) -> bool:
    if listener.port != target_port:
        return False
    if listener.ip in ("0.0.0.0", "::", target_ip):
        return True
    try:
        v6 = ipaddress.IPv6Address(listener.ip)
        mapped = v6.ipv4_mapped
        if mapped is not None and str(mapped) in ("0.0.0.0", target_ip):
            return True
    except ValueError:
        pass
    return False


def side_listen_targets(side: str, links: dict[str, Any], config: dict[str, Any], meta: dict[str, Any]) -> list[tuple[str, int]]:
    if side == "gwlink":
        gw_ip = meta["gateway_ip"]
        go_ports = meta["go_ports"]
        return [
            (gw_ip, links["roles"]["admin"]["gateway_port"]),
            (gw_ip, links["roles"]["staff"]["gateway_port"]),
            ("127.0.0.1", links["host_ingress_port"]),
            ("127.0.0.1", go_ports["admin_listen"]),
            ("127.0.0.1", go_ports["viewer_listen"]),
            ("127.0.0.1", go_ports["host_listen"]),
        ]
    return [
        ("127.0.0.1", links["roles"]["admin"]["local_port"]),
        ("127.0.0.1", links["roles"]["staff"]["local_port"]),
    ]


def check_network_and_ports(
    adapter: Any,
    side: str,
    links: dict[str, Any],
    config: dict[str, Any],
    meta: dict[str, Any],
) -> None:
    addrs = adapter.list_ipv4_interfaces()
    active_states = {"UP", "UNKNOWN"}
    has_loopback = any(a.name == "lo" and a.ip == "127.0.0.1" and a.state in active_states for a in addrs)
    require(has_loopback, "loopback interface 127.0.0.1 is not active")

    gw_ip = meta["gateway_ip"]
    non_lo_active = [a for a in addrs if a.name != "lo" and a.state in active_states]

    if side == "gwlink":
        require(
            any(a.ip == gw_ip for a in non_lo_active),
            "gwlink host does not have an active non-loopback interface with links.gateway_ip",
        )
    else:
        require(
            not any(a.ip == gw_ip for a in addrs),
            "mplink host locally owns links.gateway_ip (possible wrong host/side)",
        )
        has_private_iface = False
        for a in non_lo_active:
            try:
                ip_obj = ipaddress.IPv4Address(a.ip)
            except ValueError:
                continue
            if any(ip_obj in net and ip_obj not in (net.network_address, net.broadcast_address) for net in PROD_INFRA_NETWORKS):
                has_private_iface = True
                break
        require(has_private_iface, "mplink host has no active private infrastructure interface")
        route = adapter.route_get_ipv4(gw_ip)
        require(route is not None and route.dev != "lo", "mplink host has no non-loopback route to links.gateway_ip")

    listeners = adapter.list_tcp_listeners()
    for target_ip, target_port in side_listen_targets(side, links, config, meta):
        for listener in listeners:
            require(
                not _listener_conflicts(listener, target_ip, target_port),
                f"TCP listener conflict on {target_ip}:{target_port}",
            )


def _scan_systemd_filesystem(adapter: Any, allowed_etc_units: set[str]) -> None:
    """Verify systemd directories contain only allowed_etc_units and zero drop-ins/aliases/wants."""
    for search_dir in SYSTEMD_SEARCH_DIRS:
        parts = canonical_parts(search_dir)
        is_etc = search_dir == SYSTEMD_DIR
        try:
            with ExitStack() as stack:
                dir_fd, _ = open_dir_chain(adapter, stack, parts, require_root_ancestors=is_etc)
                entries = adapter.listdir(dir_fd)
                for entry in entries:
                    lower = entry.lower()
                    entry_st = adapter.lstat(dir_fd, entry)
                    if is_etc and entry in allowed_etc_units:
                        require(stat.S_ISREG(entry_st.st_mode), f"expected regular unit file: {search_dir}/{entry}")
                        continue
                    if lower.startswith("frontera"):
                        raise InstallError(f"conflicting systemd unit, drop-in, or alias found: {search_dir}/{entry}")
                    if stat.S_ISLNK(entry_st.st_mode):
                        target = adapter.readlink(dir_fd, entry)
                        require("frontera" not in target.lower(), f"conflicting systemd alias symlink: {search_dir}/{entry}")
                    elif stat.S_ISDIR(entry_st.st_mode) and (entry.endswith(".wants") or entry.endswith(".requires")):
                        sub_fd = adapter.open_dir(dir_fd, entry)
                        stack.callback(adapter.close_fd, sub_fd)
                        for sub_entry in adapter.listdir(sub_fd):
                            require(
                                not sub_entry.lower().startswith("frontera"),
                                f"conflicting systemd wants/requires link: {search_dir}/{entry}/{sub_entry}",
                            )
                            sub_st = adapter.lstat(sub_fd, sub_entry)
                            if stat.S_ISLNK(sub_st.st_mode):
                                target = adapter.readlink(sub_fd, sub_entry)
                                require(
                                    "frontera" not in target.lower(),
                                    f"conflicting systemd wants/requires symlink target: {search_dir}/{entry}/{sub_entry}",
                                )
        except FileNotFoundError:
            require(not is_etc, f"required systemd directory missing: {search_dir}")
        except OSError:
            if is_etc:
                raise InstallError(f"cannot inspect {search_dir}") from None


def _parse_systemctl_show(stdout: bytes) -> dict[str, str]:
    props: dict[str, str] = {}
    for line in stdout.decode("utf-8", errors="replace").splitlines():
        if "=" in line:
            key, _, val = line.partition("=")
            props[key] = val
    return props


def _collect_frontera_ids(
    adapter: Any,
    extra_uids: set[int] | frozenset[int] = frozenset(),
    extra_gids: set[int] | frozenset[int] = frozenset(),
) -> tuple[frozenset[int], frozenset[int]]:
    uids = {u for u in extra_uids if u > 0}
    gids = {g for g in extra_gids if g > 0}
    for entry in adapter.list_passwd():
        if entry.name.lower().startswith("frontera"):
            if entry.uid > 0:
                uids.add(entry.uid)
            if entry.gid > 0:
                gids.add(entry.gid)
    for entry in adapter.list_groups():
        if entry.name.lower().startswith("frontera") and entry.gid > 0:
            gids.add(entry.gid)
    return frozenset(uids), frozenset(gids)


def _check_no_pilot_or_frontera_processes(
    adapter: Any,
    *,
    extra_uids: set[int] | frozenset[int] = frozenset(),
    extra_gids: set[int] | frozenset[int] = frozenset(),
) -> None:
    target_uids, target_gids = _collect_frontera_ids(adapter, extra_uids=extra_uids, extra_gids=extra_gids)
    procs = adapter.list_processes(target_uids=target_uids, target_gids=target_gids)
    self_pid = adapter.current_pid()
    for proc in procs:
        if proc.pid == self_pid:
            continue
        if (
            any(u in target_uids for u in proc.uids)
            or any(g in target_gids for g in proc.gids)
            or _cgroup_has_frontera_unit(proc.cgroup)
            or _is_frontera_exe_or_comm(proc.exe, proc.comm)
        ):
            raise InstallError("running Frontera or pilot process detected")


def _scan_user_systemd_dir_readonly(adapter: Any, search_dir: str, *, require_root_ancestors: bool) -> None:
    parts = canonical_parts(search_dir)
    try:
        with ExitStack() as stack:
            if require_root_ancestors:
                dir_fd, _ = open_dir_chain(adapter, stack, parts, require_root_ancestors=True)
            else:
                dir_fd, _ = open_dir_chain(adapter, stack, parts, require_root_ancestors=False, forbid_write_mask=0o002)
            for entry in adapter.listdir(dir_fd):
                lower = entry.lower()
                if lower.startswith("frontera"):
                    raise InstallError(f"conflicting user systemd unit, drop-in, or alias found: {search_dir}/{entry}")
                entry_st = adapter.lstat(dir_fd, entry)
                if stat.S_ISLNK(entry_st.st_mode):
                    target = adapter.readlink(dir_fd, entry)
                    require(
                        "frontera" not in target.lower(),
                        f"conflicting user systemd alias symlink: {search_dir}/{entry}",
                    )
                elif stat.S_ISDIR(entry_st.st_mode) and (entry.endswith(".wants") or entry.endswith(".requires")):
                    sub_fd = adapter.open_dir(dir_fd, entry)
                    stack.callback(adapter.close_fd, sub_fd)
                    for sub_entry in adapter.listdir(sub_fd):
                        require(
                            not sub_entry.lower().startswith("frontera"),
                            f"conflicting user systemd wants/requires link: {search_dir}/{entry}/{sub_entry}",
                        )
                        sub_st = adapter.lstat(sub_fd, sub_entry)
                        if stat.S_ISLNK(sub_st.st_mode):
                            target = adapter.readlink(sub_fd, sub_entry)
                            require(
                                "frontera" not in target.lower(),
                                f"conflicting user systemd wants/requires symlink target: {search_dir}/{entry}/{sub_entry}",
                            )
    except FileNotFoundError:
        return
    except OSError:
        raise InstallError(f"cannot inspect user systemd directory {search_dir} (unknown pilot state)") from None


def frontera_unit_files(adapter: Any, uid: int | None = None) -> CmdResult:
    # systemd 255 returns status 1 for list-unit-files PATTERN with no
    # matches. An empty installation is normal, but a failed query is not.
    # Ask for the unfiltered inventory and match the unit name locally.
    args = ["list-unit-files", "--no-legend", "--no-pager", "--plain"]
    result = adapter.run_systemctl(args) if uid is None else adapter.run_user_systemctl(uid, args)
    if result.returncode:
        return result
    matches = [line for line in result.stdout.splitlines() if line.lstrip().startswith(b"frontera")]
    require(all(len(line.split()) >= 2 for line in matches), "unparseable frontera unit file entry")
    return CmdResult(0, b"\n".join(matches), result.stderr)


def verify_local_pilot_retired_readonly(
    adapter: Any,
    side: str,
    *,
    extra_uids: set[int] | frozenset[int] = frozenset(),
    extra_gids: set[int] | frozenset[int] = frozenset(),
) -> None:
    """Fresh read-only verification of local pilot transient user units, pending jobs, and processes."""
    require(side in SIDES, "unsupported side")
    user_uids = adapter.list_systemd_user_managers()

    for sys_user_dir in USER_SYSTEMD_SEARCH_DIRS:
        _scan_user_systemd_dir_readonly(adapter, sys_user_dir, require_root_ancestors=True)

    for uid in user_uids:
        for rel_sub in ("transient", "user", "units"):
            _scan_user_systemd_dir_readonly(
                adapter, f"/run/user/{uid}/systemd/{rel_sub}", require_root_ancestors=False,
            )

        lu = adapter.run_user_systemctl(uid, ["list-units", "--all", "--no-legend", "--no-pager", "--plain", "frontera*"])
        require(lu.returncode == 0, f"unable to inspect user@{uid} systemd units (unknown pilot state)")
        require(not lu.stdout.strip(), f"loaded or active frontera* user unit found under uid {uid}")

        luf = frontera_unit_files(adapter, uid)
        require(luf.returncode == 0, f"unable to inspect user@{uid} systemd unit files (unknown pilot state)")
        require(not luf.stdout.strip(), f"frontera* user unit file found under uid {uid}")

        lt = adapter.run_user_systemctl(uid, ["list-timers", "--all", "--no-legend", "--no-pager", "frontera*"])
        require(lt.returncode == 0, f"unable to inspect user@{uid} systemd timers (unknown pilot state)")
        require(not lt.stdout.strip(), f"frontera* user timer found under uid {uid}")

        lj = adapter.run_user_systemctl(uid, ["list-jobs", "--no-legend", "--no-pager"])
        require(lj.returncode == 0, f"unable to inspect user@{uid} systemd jobs (unknown pilot state)")
        for line in lj.stdout.decode("utf-8", errors="replace").splitlines():
            require(
                "frontera" not in line.lower(),
                f"pending or active frontera* user systemd job found under uid {uid}",
            )

        # Probe local target pilot units first, plus all pilot user units, requiring exact absent/inactive state
        ordered_pilot_units = list(PILOT_USER_UNITS_BY_SIDE[side]) + [
            u for u in ALL_PILOT_USER_UNITS if u not in PILOT_USER_UNITS_BY_SIDE[side]
        ]
        for unit in ordered_pilot_units:
            res = adapter.run_user_systemctl(uid, [
                "show", unit,
                "--property=LoadState",
                "--property=ActiveState",
                "--property=SubState",
                "--property=UnitFileState",
                "--property=FragmentPath",
                "--property=DropInPaths",
                "--property=MainPID",
            ])
            require(res.returncode == 0, f"unable to verify user@{uid} state for {unit} (unknown pilot state)")
            props = _parse_systemctl_show(res.stdout)
            require(
                props.get("LoadState") == "not-found"
                and props.get("ActiveState") == "inactive"
                and props.get("SubState") == "dead"
                and not props.get("FragmentPath")
                and not props.get("DropInPaths")
                and not props.get("UnitFileState")
                and props.get("MainPID", "0") in ("0", ""),
                f"pilot user unit {unit} is active, loaded, or in unknown state under uid {uid}",
            )

    _check_no_pilot_or_frontera_processes(adapter, extra_uids=extra_uids, extra_gids=extra_gids)


def _check_apache_untouched(adapter: Any) -> None:
    for apache_dir in APACHE_CHECK_DIRS:
        parts = canonical_parts(apache_dir)
        try:
            with ExitStack() as stack:
                dir_fd, _ = open_dir_chain(adapter, stack, parts, require_root_ancestors=False, forbid_write_mask=0o002)
                for entry in adapter.listdir(dir_fd):
                    require(
                        not entry.lower().startswith("frontera"),
                        f"conflicting Apache configuration entry found: {apache_dir}/{entry}",
                    )
                    st = adapter.lstat(dir_fd, entry)
                    if stat.S_ISLNK(st.st_mode):
                        target = adapter.readlink(dir_fd, entry)
                        require(
                            "frontera" not in target.lower(),
                            f"conflicting Apache symlink target found: {apache_dir}/{entry}",
                        )
        except FileNotFoundError:
            continue
        except OSError:
            continue


def check_clean_first_install_conflicts(
    adapter: Any,
    side: str,
    *,
    confirm_relay_pilot_retired: bool,
    confirm_milepost_pilot_retired: bool,
) -> None:
    require(
        confirm_relay_pilot_retired,
        "operator must explicitly confirm relay pilot retirement (frontera-pilot-01a266a6-{gateway,ingress}.service) with --confirm-relay-pilot-retired",
    )
    require(
        confirm_milepost_pilot_retired,
        "operator must explicitly confirm milepost pilot retirement (frontera-pilot-01a266a6-portal.service) with --confirm-milepost-pilot-retired",
    )

    # Refuse any existing v2 or pilot paths (strict first install, no adoption)
    for forbidden in (ETC_ROOT, LIBEXEC_ROOT, STATE_ROOT, *PILOT_FORBIDDEN_PATHS):
        require(not path_exists_lstat(adapter, forbidden), f"refusing install: path already exists ({forbidden})")

    # Verify required parent system directories are canonical root-owned
    for sys_dir in ("/etc", "/etc/systemd/system", "/usr/local", "/var/lib"):
        with ExitStack() as stack:
            try:
                open_dir_chain(adapter, stack, canonical_parts(sys_dir), require_root_ancestors=True)
            except OSError:
                raise InstallError(f"required system directory invalid or missing: {sys_dir}") from None

    # If /usr/local/libexec already exists, verify it is root-owned non-writable directory
    if path_exists_lstat(adapter, LIBEXEC_PARENT):
        with ExitStack() as stack:
            try:
                open_dir_chain(adapter, stack, canonical_parts(LIBEXEC_PARENT), require_root_ancestors=True)
            except OSError:
                raise InstallError("existing /usr/local/libexec has unsafe ownership, type, or permissions") from None

    # Refuse any existing frontera* user or group (no adoption, no pilot/opposite-side remnants)
    for entry in adapter.list_passwd():
        require(not entry.name.lower().startswith("frontera"), f"existing account conflict: {entry.name}")
    for entry in adapter.list_groups():
        require(not entry.name.lower().startswith("frontera"), f"existing group conflict: {entry.name}")

    # Refuse any active/loaded/unknown local pilot user units, pending user jobs, or Frontera/pilot processes
    verify_local_pilot_retired_readonly(adapter, side)

    # Refuse any Apache frontera* enabled config
    _check_apache_untouched(adapter)

    # Refuse any systemd filesystem fragments, drop-ins, aliases, or wants links
    _scan_systemd_filesystem(adapter, allowed_etc_units=set())

    # Refuse any live systemd units, unit-files, timers, or queued jobs for frontera*
    lu = adapter.run_systemctl(["list-units", "--all", "--no-legend", "--no-pager", "--plain", "frontera*"])
    require(lu.returncode == 0 and not lu.stdout.strip(), "existing loaded or active frontera* systemd units found")

    luf = frontera_unit_files(adapter)
    require(luf.returncode == 0 and not luf.stdout.strip(), "existing frontera* systemd unit files found")

    lt = adapter.run_systemctl(["list-timers", "--all", "--no-legend", "--no-pager", "frontera*"])
    require(lt.returncode == 0 and not lt.stdout.strip(), "existing frontera* systemd timers found")

    lj = adapter.run_systemctl(["list-jobs", "--no-legend", "--no-pager"])
    require(lj.returncode == 0, "systemctl list-jobs failed")
    for line in lj.stdout.decode("utf-8", errors="replace").splitlines():
        require("frontera" not in line.lower(), "active or queued frontera* systemd job found")

    concrete_probe = (
        "frontera-gwlink.service",
        "frontera-mplink.service",
        "frontera-gateway.service",
        "frontera-cert-check@gwlink.service",
        "frontera-cert-check@gwlink.timer",
        "frontera-cert-check@mplink.service",
        "frontera-cert-check@mplink.timer",
        *ALL_PILOT_USER_UNITS,
    )
    for unit in concrete_probe:
        res = adapter.run_systemctl([
            "show", unit,
            "--property=LoadState",
            "--property=ActiveState",
            "--property=SubState",
            "--property=UnitFileState",
            "--property=FragmentPath",
            "--property=DropInPaths",
            "--property=MainPID",
        ])
        require(res.returncode == 0, f"systemctl show failed for {unit}")
        props = _parse_systemctl_show(res.stdout)
        require(
            props.get("LoadState") == "not-found"
            and props.get("ActiveState") in ("inactive", "")
            and props.get("SubState", "dead") in ("dead", "")
            and not props.get("FragmentPath")
            and not props.get("DropInPaths")
            and not props.get("UnitFileState")
            and props.get("MainPID", "0") in ("0", ""),
            f"conflicting systemd unit state for {unit}",
        )


# ---------------------------------------------------------------------------
# Write-ahead journal
# ---------------------------------------------------------------------------

def _is_nonneg_int(value: Any) -> bool:
    return type(value) is int and value >= 0


def _done_file_state(done: dict[str, Any]) -> tuple[int, ...]:
    return (
        done["dev"], done["ino"], stat.S_IFREG | int(done["mode"], 8),
        done["uid"], done["gid"], done["nlink"], done["size"],
        done["mtime_ns"], done["ctime_ns"],
    )


def _done_dir_identity(done: dict[str, Any]) -> tuple[int, ...]:
    return (done["dev"], done["ino"], stat.S_IFDIR | int(done["mode"], 8), done["uid"], done["gid"])


def _file_limit_for_path(path: str) -> int:
    if path == GATEWAY_SECRET_PATH:
        return SECRET_MAX
    if path.lstrip("/") in PROGRAM_BINARY_PATHS:
        return MAX_ARTIFACT
    return MAX_TEXT


def expected_journal_plan(side: str, *, create_libexec_parent: bool) -> list[dict[str, Any]]:
    """Fixed ordered side-specific allowlist of journaled install steps (units last, receipt after daemon_reload)."""
    require(side in SIDES, "unsupported side")
    spec = SIDE_SPECS[side]
    plan: list[dict[str, Any]] = []

    acct_names = required_accounts_for_side(side)
    for name in acct_names:
        plan.append({"kind": "group", "name": name})
    for name in acct_names:
        plan.append({"kind": "user", "name": name})

    if create_libexec_parent:
        plan.append({"kind": "dir", "path": LIBEXEC_PARENT, "owner_kind": "root", "mode": "0755"})
    plan.append({"kind": "dir", "path": LIBEXEC_ROOT, "owner_kind": "root", "mode": "0755"})
    if spec["has_liblua"]:
        plan.append({"kind": "dir", "path": LIBEXEC_LIB_DIR, "owner_kind": "root", "mode": "0755"})
    plan.extend([
        {"kind": "dir", "path": ETC_ROOT, "owner_kind": "root", "mode": "0755"},
        {"kind": "dir", "path": f"{ETC_ROOT}/{side}", "owner_kind": "root_side_gid", "mode": "0750"},
        {"kind": "dir", "path": f"{ETC_ROOT}/{side}/tls", "owner_kind": "root_side_gid", "mode": "0750"},
    ])
    if spec["has_gateway"]:
        plan.append({"kind": "dir", "path": GATEWAY_DIR, "owner_kind": "root_gw_gid", "mode": "0750"})

    # Non-unit program files first
    non_unit_program = [p for p in sorted(PROGRAM_ALLOWLIST[side]) if not p.startswith("etc/systemd/system/")]
    unit_program = [p for p in sorted(PROGRAM_ALLOWLIST[side]) if p.startswith("etc/systemd/system/")]
    for rel_path in non_unit_program:
        plan.append({
            "kind": "file",
            "path": f"/{rel_path}",
            "owner_kind": "root",
            "mode": f"{PROGRAM_ALLOWLIST[side][rel_path]:04o}",
            "sensitive": False,
        })

    for cfg_name in ("haproxy.cfg", "identity-inventory.json"):
        plan.append({
            "kind": "file",
            "path": f"{ETC_ROOT}/{side}/{cfg_name}",
            "owner_kind": "root_side_gid",
            "mode": "0440",
            "sensitive": False,
        })

    _, tls_names = expected_prepared_names(side)
    for tls_name in tls_names:
        plan.append({
            "kind": "file",
            "path": f"{ETC_ROOT}/{side}/tls/{tls_name}",
            "owner_kind": "root_side_gid",
            "mode": "0440",
            "sensitive": tls_name != spec["peer_ca"],
        })

    if spec["has_gateway"]:
        plan.append({
            "kind": "file",
            "path": GATEWAY_CONFIG_PATH,
            "owner_kind": "gw_owner",
            "mode": "0400",
            "sensitive": False,
        })
        plan.append({
            "kind": "file",
            "path": GATEWAY_SECRET_PATH,
            "owner_kind": "gw_owner",
            "mode": "0400",
            "sensitive": True,
        })

    if spec["has_apache"]:
        plan.append({
            "kind": "file",
            "path": INERT_APACHE_PATH,
            "owner_kind": "root",
            "mode": "0400",
            "sensitive": False,
        })

    # Systemd unit files LAST before daemon_reload
    for rel_path in unit_program:
        plan.append({
            "kind": "file",
            "path": f"/{rel_path}",
            "owner_kind": "root",
            "mode": f"{PROGRAM_ALLOWLIST[side][rel_path]:04o}",
            "sensitive": False,
        })

    plan.append({"kind": "daemon_reload"})
    plan.append({
        "kind": "file",
        "path": RECEIPT_PATH,
        "owner_kind": "root",
        "mode": "0400",
        "sensitive": False,
    })
    return plan


class WriteAheadJournal:
    """Root-only fsynced JSONL write-ahead journal at /var/lib/frontera-v2/install/journal.jsonl."""

    def __init__(self, adapter: Any, fd: int, *, state_dirs: list[dict[str, Any]]) -> None:
        self._adapter = adapter
        self._fd = fd
        self._seq = 0
        self._expecting_done = False
        self._io_failed = False
        self._terminal = False
        self.state_dirs = [dict(sd) for sd in state_dirs]

    @classmethod
    def create(
        cls,
        adapter: Any,
        stack: ExitStack,
        *,
        side: str,
        hostname: str,
        installer_sha256: str,
        pins: dict[str, str],
        started_utc: str,
        create_libexec_parent: bool,
    ) -> WriteAheadJournal:
        with ExitStack() as dir_stack:
            var_lib_fd, check_var_lib = open_dir_chain(adapter, dir_stack, ["var", "lib"], require_root_ancestors=True)
            var_lib_info = adapter.fstat(var_lib_fd)

            root_info: StatInfo | None = None
            inst_info: StatInfo | None = None
            state_root_fd: int | None = None
            inst_dir_fd: int | None = None
            stage_name: str | None = None
            stage_info: StatInfo | None = None
            stage_unlinked = False
            published = False

            try:
                root_info = create_exclusive_dir(adapter, var_lib_fd, "frontera-v2", 0, 0, 0o700)
                state_root_fd = adapter.open_dir(var_lib_fd, "frontera-v2")
                inst_info = create_exclusive_dir(adapter, state_root_fd, "install", 0, 0, 0o700)
                inst_dir_fd = adapter.open_dir(state_root_fd, "install")

                stage_name = f".journal.jsonl.stage.{adapter.random_token(12)}"
                stage_fd = adapter.open_file_create_excl(inst_dir_fd, stage_name, 0o000)
                try:
                    stage_info = adapter.fstat(stage_fd)
                    state_dirs = [
                        {
                            "path": STATE_ROOT,
                            "dev": root_info.st_dev,
                            "ino": root_info.st_ino,
                            "mode": f"{stat.S_IMODE(root_info.st_mode):04o}",
                            "uid": root_info.st_uid,
                            "gid": root_info.st_gid,
                            "parent_dev": var_lib_info.st_dev,
                            "parent_ino": var_lib_info.st_ino,
                        },
                        {
                            "path": STATE_INSTALL_DIR,
                            "dev": inst_info.st_dev,
                            "ino": inst_info.st_ino,
                            "mode": f"{stat.S_IMODE(inst_info.st_mode):04o}",
                            "uid": inst_info.st_uid,
                            "gid": inst_info.st_gid,
                            "parent_dev": root_info.st_dev,
                            "parent_ino": root_info.st_ino,
                        },
                    ]
                    header = {
                        "action": "install-disabled",
                        "create_libexec_parent": bool(create_libexec_parent),
                        "format": 1,
                        "hostname": hostname,
                        "installer_sha256": installer_sha256,
                        "journal_dev": stage_info.st_dev,
                        "journal_ino": stage_info.st_ino,
                        "journal_path": JOURNAL_PATH,
                        "kind": "header",
                        "pins": dict(pins),
                        "seq": 0,
                        "side": side,
                        "started_utc": started_utc,
                        "state_dirs": state_dirs,
                    }
                    header_bytes = (
                        json.dumps(header, sort_keys=True, separators=(",", ":"), ensure_ascii=True) + "\n"
                    ).encode("ascii")
                    adapter.write_all(stage_fd, header_bytes)
                    adapter.fsync_fd(stage_fd)
                    adapter.fchown(stage_fd, 0, 0)
                    adapter.fchmod(stage_fd, 0o600)
                    adapter.fsync_fd(stage_fd)
                    staged = adapter.fstat(stage_fd)
                    require(
                        stat.S_ISREG(staged.st_mode)
                        and staged.st_nlink == 1
                        and staged.st_size == len(header_bytes)
                        and staged.st_uid == 0
                        and staged.st_gid == 0
                        and stat.S_IMODE(staged.st_mode) == 0o600
                        and (staged.st_dev, staged.st_ino) == (stage_info.st_dev, stage_info.st_ino),
                        "staged journal header verification failed",
                    )
                finally:
                    adapter.close_fd(stage_fd)

                require(
                    file_state(adapter.lstat(inst_dir_fd, stage_name)) == file_state(staged),
                    "staged journal changed before publish",
                )
                adapter.link_noreplace(inst_dir_fd, stage_name, "journal.jsonl")
                published = True
                adapter.unlink(inst_dir_fd, stage_name)
                stage_unlinked = True
                adapter.fsync_fd(inst_dir_fd)

                j_lookup = adapter.lstat(inst_dir_fd, "journal.jsonl")
                require(
                    stat.S_ISREG(j_lookup.st_mode)
                    and j_lookup.st_nlink == 1
                    and j_lookup.st_size == len(header_bytes)
                    and j_lookup.st_uid == 0
                    and j_lookup.st_gid == 0
                    and stat.S_IMODE(j_lookup.st_mode) == 0o600
                    and (j_lookup.st_dev, j_lookup.st_ino) == (stage_info.st_dev, stage_info.st_ino),
                    "published journal metadata verification failed",
                )

                j_fd = adapter.open_file_append(inst_dir_fd, "journal.jsonl")
                try:
                    require(
                        file_state(adapter.fstat(j_fd)) == file_state(j_lookup),
                        "journal changed while reopening for append",
                    )
                except BaseException:
                    adapter.close_fd(j_fd)
                    raise
                stack.callback(adapter.close_fd, j_fd)
                check_var_lib()
                return cls(adapter, j_fd, state_dirs=state_dirs)
            except BaseException:
                if not stage_unlinked and inst_dir_fd is not None and stage_name is not None and stage_info is not None:
                    try:
                        cur_st = adapter.lstat(inst_dir_fd, stage_name)
                        if (
                            stat.S_ISREG(cur_st.st_mode)
                            and (cur_st.st_dev, cur_st.st_ino) == (stage_info.st_dev, stage_info.st_ino)
                        ):
                            adapter.unlink(inst_dir_fd, stage_name)
                            adapter.fsync_fd(inst_dir_fd)
                    except OSError:
                        pass
                if inst_dir_fd is not None:
                    adapter.close_fd(inst_dir_fd)
                    inst_dir_fd = None
                if not published and inst_info is not None and state_root_fd is not None:
                    try:
                        if dir_identity(adapter.lstat(state_root_fd, "install")) == dir_identity(inst_info):
                            check_fd = adapter.open_dir(state_root_fd, "install")
                            try:
                                is_empty = not adapter.listdir(check_fd)
                            finally:
                                adapter.close_fd(check_fd)
                            if is_empty:
                                adapter.rmdir(state_root_fd, "install")
                                adapter.fsync_fd(state_root_fd)
                    except OSError:
                        pass
                if state_root_fd is not None:
                    adapter.close_fd(state_root_fd)
                    state_root_fd = None
                if not published and root_info is not None:
                    try:
                        if dir_identity(adapter.lstat(var_lib_fd, "frontera-v2")) == dir_identity(root_info):
                            check_fd = adapter.open_dir(var_lib_fd, "frontera-v2")
                            try:
                                is_empty = not adapter.listdir(check_fd)
                            finally:
                                adapter.close_fd(check_fd)
                            if is_empty:
                                adapter.rmdir(var_lib_fd, "frontera-v2")
                                adapter.fsync_fd(var_lib_fd)
                    except OSError:
                        pass
                raise
            finally:
                if inst_dir_fd is not None:
                    adapter.close_fd(inst_dir_fd)
                if state_root_fd is not None:
                    adapter.close_fd(state_root_fd)

    @property
    def io_failed(self) -> bool:
        return self._io_failed

    @property
    def terminal(self) -> bool:
        return self._terminal

    def _write_raw(self, record: dict[str, Any]) -> None:
        require(not self._io_failed, "journal writes halted after previous write or fsync error")
        require(not self._terminal, "journal writes halted after terminal status")
        line = (json.dumps(record, sort_keys=True, separators=(",", ":"), ensure_ascii=True) + "\n").encode("ascii")
        try:
            self._adapter.write_all(self._fd, line)
            self._adapter.fsync_fd(self._fd)
        except BaseException:
            self._io_failed = True
            raise

    def begin(self, kind: str, **fields: Any) -> int:
        require(not self._expecting_done, "cannot begin journal step before previous step completed")
        seq = self._seq + 1
        self._write_raw({"seq": seq, "phase": "begin", "kind": kind, **fields})
        self._seq = seq
        self._expecting_done = True
        return seq

    def done(self, seq: int, kind: str, **fields: Any) -> None:
        require(self._expecting_done and seq == self._seq, "journal done sequence mismatch")
        self._write_raw({"seq": seq, "phase": "done", "kind": kind, **fields})
        self._expecting_done = False

    def status(self, state: str, **fields: Any) -> None:
        if state == "completed":
            require(not self._expecting_done, "cannot write completed status while step is open")
        seq = self._seq + 1
        self._write_raw({"seq": seq, "kind": "status", "state": state, **fields})
        self._seq = seq
        self._terminal = True


def _expected_owner_ids(
    owner_kind: str,
    side: str,
    created_uids: dict[str, int],
    created_gids: dict[str, int],
) -> tuple[int, int]:
    if owner_kind == "root":
        return (0, 0)
    if owner_kind == "root_side_gid":
        side_grp = SIDE_SPECS[side]["service_group"]
        require(side_grp in created_gids, f"journal references {side_grp} before group creation completed")
        return (0, created_gids[side_grp])
    if owner_kind == "root_gw_gid":
        require("frontera-gateway" in created_gids, "journal references frontera-gateway before group creation completed")
        return (0, created_gids["frontera-gateway"])
    if owner_kind == "gw_owner":
        require(
            "frontera-gateway" in created_uids and "frontera-gateway" in created_gids,
            "journal references frontera-gateway user before account creation completed",
        )
        return (created_uids["frontera-gateway"], created_gids["frontera-gateway"])
    raise InstallError("internal journal owner kind error")


def load_journal(
    adapter: Any,
    *,
    expected_side: str | None = None,
    expected_hostname: str | None = None,
    expected_installer_sha256: str | None = None,
) -> tuple[dict[str, Any], list[dict[str, Any]], list[dict[str, Any]], StatInfo]:
    """Load and strictly validate entire journal as exact ordered prefix of side allowlist before any mutation."""
    try:
        with ExitStack() as jstack:
            var_lib_fd, check_var_lib = open_dir_chain(adapter, jstack, ["var", "lib"], require_root_ancestors=True)
            var_lib_info = adapter.fstat(var_lib_fd)

            root_fd = adapter.open_dir(var_lib_fd, "frontera-v2")
            jstack.callback(adapter.close_fd, root_fd)
            root_info = adapter.fstat(root_fd)
            require(
                stat.S_ISDIR(root_info.st_mode)
                and root_info.st_uid == 0
                and root_info.st_gid == 0
                and stat.S_IMODE(root_info.st_mode) == 0o700
                and dir_identity(root_info) == dir_identity(adapter.lstat(var_lib_fd, "frontera-v2")),
                "install state root directory must be root-owned 0700",
            )

            inst_fd = adapter.open_dir(root_fd, "install")
            jstack.callback(adapter.close_fd, inst_fd)
            inst_info = adapter.fstat(inst_fd)
            require(
                stat.S_ISDIR(inst_info.st_mode)
                and inst_info.st_uid == 0
                and inst_info.st_gid == 0
                and stat.S_IMODE(inst_info.st_mode) == 0o700
                and dir_identity(inst_info) == dir_identity(adapter.lstat(root_fd, "install")),
                "install state directory must be root-owned 0700",
            )

            raw, j_info = read_bounded_file(
                adapter, inst_fd, "journal.jsonl", JOURNAL_LIMIT,
                exact_owner_uid=0, exact_owner_gid=0, exact_mode=0o600,
            )
            check_var_lib()
            require(
                dir_identity(adapter.fstat(root_fd)) == dir_identity(root_info)
                and dir_identity(adapter.lstat(var_lib_fd, "frontera-v2")) == dir_identity(root_info)
                and dir_identity(adapter.fstat(inst_fd)) == dir_identity(inst_info)
                and dir_identity(adapter.lstat(root_fd, "install")) == dir_identity(inst_info),
                "install state directory binding changed while reading journal",
            )
    except FileNotFoundError:
        raise InstallError("install journal /var/lib/frontera-v2/install/journal.jsonl not found") from None
    except OSError:
        raise InstallError("cannot read install journal") from None

    require(
        bool(raw) and raw.endswith(b"\n") and b"\r" not in raw and b"\x00" not in raw,
        "install journal is empty, truncated, or has invalid line endings",
    )
    raw_lines = raw[:-1].split(b"\n")
    require(bool(raw_lines) and all(bool(ln) for ln in raw_lines), "install journal contains empty line")

    # Parse & validate header strictly
    header_raw = raw_lines[0]
    header_obj = parse_strict_json(header_raw, ascii_only=True)
    header = exact_fields(
        header_obj,
        "action", "create_libexec_parent", "format", "hostname", "installer_sha256",
        "journal_dev", "journal_ino", "journal_path", "kind", "pins", "seq", "side",
        "started_utc", "state_dirs",
        label="invalid or truncated journal header schema",
    )
    require(
        header_raw == json.dumps(header, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii"),
        "non-canonical journal header encoding",
    )
    require(header["kind"] == "header" and type(header["seq"]) is int and header["seq"] == 0, "first journal record must be header")
    require(type(header["format"]) is int and header["format"] == 1, "unsupported journal format")
    require(header["action"] == "install-disabled", "unexpected journal action")
    require(header["side"] in SIDES, "invalid journal side")
    if expected_side is not None:
        require(header["side"] == expected_side, "journal side does not match --side")
    require(valid_hostname(header["hostname"]), "invalid journal hostname")
    if expected_hostname is not None:
        require(header["hostname"] == expected_hostname, "journal hostname does not match --hostname")
    require(valid_pin(header["installer_sha256"]), "invalid journal installer_sha256")
    if expected_installer_sha256 is not None:
        require(
            header["installer_sha256"] == expected_installer_sha256,
            "journal installer_sha256 does not match running bootstrap installer",
        )
    require(type(header["create_libexec_parent"]) is bool, "invalid journal create_libexec_parent flag")
    _parse_iso_utc(header["started_utc"], "invalid journal started_utc")

    pins = exact_fields(
        header["pins"],
        "config_sha256", "gateway_receipt_sha256", "links_sha256",
        "milepost_receipt_sha256", "prepared_manifest_sha256", "program_zip_sha256",
        label="invalid journal header pins schema",
    )
    for pin_val in pins.values():
        require(valid_pin(pin_val), "invalid SHA-256 digest in journal header pins")
    require(
        pins["gateway_receipt_sha256"] != pins["milepost_receipt_sha256"],
        "journal header receipt pins must be distinct",
    )

    # Verify live state-directory identities and journal inode/path binding
    state_dirs = header["state_dirs"]
    require(type(state_dirs) is list and len(state_dirs) == 2, "invalid journal state_dirs")
    sd0 = exact_fields(
        state_dirs[0], "dev", "gid", "ino", "mode", "parent_dev", "parent_ino", "path", "uid",
        label="invalid journal state root descriptor",
    )
    sd1 = exact_fields(
        state_dirs[1], "dev", "gid", "ino", "mode", "parent_dev", "parent_ino", "path", "uid",
        label="invalid journal state install descriptor",
    )
    for sd in (sd0, sd1):
        require(
            _is_nonneg_int(sd["dev"]) and _is_nonneg_int(sd["ino"])
            and _is_nonneg_int(sd["parent_dev"]) and _is_nonneg_int(sd["parent_ino"])
            and type(sd["uid"]) is int and sd["uid"] == 0
            and type(sd["gid"]) is int and sd["gid"] == 0
            and sd["mode"] == "0700",
            "invalid state_dirs metadata in journal header",
        )
    require(sd0["path"] == STATE_ROOT and sd1["path"] == STATE_INSTALL_DIR, "unexpected state_dirs paths in journal header")
    require(
        (sd0["dev"], sd0["ino"]) == (root_info.st_dev, root_info.st_ino)
        and (sd0["parent_dev"], sd0["parent_ino"]) == (var_lib_info.st_dev, var_lib_info.st_ino),
        "journal state root directory identity does not match live /var/lib/frontera-v2",
    )
    require(
        (sd1["dev"], sd1["ino"]) == (inst_info.st_dev, inst_info.st_ino)
        and (sd1["parent_dev"], sd1["parent_ino"]) == (root_info.st_dev, root_info.st_ino),
        "journal state install directory identity does not match live /var/lib/frontera-v2/install",
    )
    require(
        header["journal_path"] == JOURNAL_PATH
        and _is_nonneg_int(header["journal_dev"])
        and _is_nonneg_int(header["journal_ino"])
        and (header["journal_dev"], header["journal_ino"]) == (j_info.st_dev, j_info.st_ino)
        and j_info.st_dev == inst_info.st_dev,
        "journal device/inode binding does not match live journal file",
    )

    # Validate every subsequent record as exact ordered prefix of fixed side-specific allowlist
    side = header["side"]
    plan = expected_journal_plan(side, create_libexec_parent=header["create_libexec_parent"])
    ordered_steps: list[dict[str, Any]] = []
    statuses: list[dict[str, Any]] = []
    expecting_done = False
    saw_status = False
    created_gids: dict[str, int] = {}
    created_uids: dict[str, int] = {}
    known_dirs: dict[str, tuple[int, int]] = {
        STATE_ROOT: (root_info.st_dev, root_info.st_ino),
        STATE_INSTALL_DIR: (inst_info.st_dev, inst_info.st_ino),
    }
    systemd_parent_id: tuple[int, int] | None = None

    for raw_line in raw_lines[1:]:
        require(not saw_status, "unexpected journal record after terminal status")
        rec = parse_strict_json(raw_line, ascii_only=True)
        require(type(rec) is dict and "kind" in rec and "seq" in rec, "malformed journal record")
        require(
            raw_line == json.dumps(rec, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii"),
            "non-canonical journal record encoding",
        )
        kind = rec["kind"]
        seq = rec["seq"]
        require(type(seq) is int and seq > 0, "invalid journal sequence number")

        if kind == "status":
            saw_status = True
            require(seq == len(ordered_steps) + 1, "out-of-order journal status sequence")
            state = rec.get("state")
            if state == "completed":
                exact_fields(rec, "completed_utc", "kind", "seq", "state", label="invalid completed status record")
                _parse_iso_utc(rec["completed_utc"], "invalid journal completed_utc")
                require(
                    not expecting_done and len(ordered_steps) == len(plan),
                    "completed install journal is missing required inventory steps",
                )
            elif state == "failed":
                exact_fields(rec, "failed_utc", "kind", "reason", "seq", "state", label="invalid failed status record")
                _parse_iso_utc(rec["failed_utc"], "invalid journal failed_utc")
                require(type(rec["reason"]) is str and 0 < len(rec["reason"]) <= 512, "invalid journal failure reason")
            else:
                raise InstallError("unknown journal status state")
            statuses.append(rec)
            continue

        phase = rec.get("phase")
        require(phase in ("begin", "done"), "invalid journal step phase")

        if phase == "begin":
            require(not expecting_done, "interleaved journal begin before previous step done")
            slot_idx = len(ordered_steps)
            require(slot_idx < len(plan), "unexpected extra journal step beyond side allowlist")
            require(seq == slot_idx + 1, "out-of-order journal begin sequence")
            slot = plan[slot_idx]
            require(kind == slot["kind"], f"unexpected journal step kind at seq {seq}")

            if kind == "group":
                exact_fields(rec, "kind", "name", "phase", "seq", label="invalid group begin record")
                require(rec["name"] == slot["name"], "unexpected or out-of-order journal group name")
            elif kind == "user":
                exact_fields(rec, "group", "home", "kind", "name", "phase", "seq", "shell", label="invalid user begin record")
                require(
                    rec["name"] == slot["name"]
                    and rec["group"] == slot["name"]
                    and rec["home"] == "/nonexistent"
                    and rec["shell"] == SYSTEM_NOLOGIN
                    and slot["name"] in created_gids,
                    "unexpected or out-of-order journal user metadata",
                )
            elif kind == "dir":
                exact_fields(
                    rec, "gid", "kind", "mode", "parent_dev", "parent_ino", "path", "phase", "seq", "uid",
                    label="invalid dir begin record",
                )
                exp_uid, exp_gid = _expected_owner_ids(slot["owner_kind"], side, created_uids, created_gids)
                require(
                    rec["path"] == slot["path"]
                    and type(rec["uid"]) is int and rec["uid"] == exp_uid
                    and type(rec["gid"]) is int and rec["gid"] == exp_gid
                    and rec["mode"] == slot["mode"]
                    and _is_nonneg_int(rec["parent_dev"]) and _is_nonneg_int(rec["parent_ino"]),
                    "unexpected or mismatched journal dir begin metadata",
                )
                parent_path = "/" + "/".join(canonical_parts(slot["path"])[:-1])
                if parent_path in known_dirs:
                    require(
                        (rec["parent_dev"], rec["parent_ino"]) == known_dirs[parent_path],
                        "journal dir parent identity does not match created parent dir",
                    )
            elif kind == "file":
                exact_fields(
                    rec, "gid", "kind", "length", "mode", "parent_dev", "parent_ino", "path", "phase", "sensitive", "seq", "sha256", "uid",
                    label="invalid file begin record",
                )
                exp_uid, exp_gid = _expected_owner_ids(slot["owner_kind"], side, created_uids, created_gids)
                limit = _file_limit_for_path(slot["path"])
                min_len = SECRET_MIN if slot["path"] == GATEWAY_SECRET_PATH else 1
                require(
                    rec["path"] == slot["path"]
                    and type(rec["uid"]) is int and rec["uid"] == exp_uid
                    and type(rec["gid"]) is int and rec["gid"] == exp_gid
                    and rec["mode"] == slot["mode"]
                    and type(rec["sensitive"]) is bool and rec["sensitive"] is slot["sensitive"]
                    and type(rec["length"]) is int and min_len <= rec["length"] <= limit
                    and valid_pin(rec["sha256"])
                    and _is_nonneg_int(rec["parent_dev"]) and _is_nonneg_int(rec["parent_ino"]),
                    "unexpected or mismatched journal file begin metadata",
                )
                parent_path = "/" + "/".join(canonical_parts(slot["path"])[:-1])
                if parent_path in known_dirs:
                    require(
                        (rec["parent_dev"], rec["parent_ino"]) == known_dirs[parent_path],
                        "journal file parent identity does not match created parent dir",
                    )
                elif parent_path == SYSTEMD_DIR:
                    if systemd_parent_id is None:
                        systemd_parent_id = (rec["parent_dev"], rec["parent_ino"])
                    else:
                        require(
                            (rec["parent_dev"], rec["parent_ino"]) == systemd_parent_id,
                            "inconsistent systemd parent directory identity in journal",
                        )
            elif kind == "daemon_reload":
                exact_fields(rec, "kind", "phase", "seq", label="invalid daemon_reload begin record")
            else:
                raise InstallError("unsupported journal step kind")

            ordered_steps.append({"seq": seq, "kind": kind, "begin": rec, "done": None})
            expecting_done = True
        else:
            require(expecting_done and bool(ordered_steps), "unmatched journal done record")
            cur_step = ordered_steps[-1]
            slot = plan[len(ordered_steps) - 1]
            begin_rec = cur_step["begin"]
            require(seq == cur_step["seq"] and kind == cur_step["kind"], "journal done seq or kind mismatch")

            if kind == "group":
                exact_fields(rec, "gid", "kind", "name", "phase", "seq", label="invalid group done record")
                require(
                    rec["name"] == begin_rec["name"]
                    and type(rec["gid"]) is int and 0 < rec["gid"] < 1000,
                    "journal group done metadata mismatch",
                )
                created_gids[rec["name"]] = rec["gid"]
            elif kind == "user":
                exact_fields(rec, "gid", "kind", "locked", "name", "phase", "seq", "uid", label="invalid user done record")
                require(
                    rec["name"] == begin_rec["name"]
                    and type(rec["uid"]) is int and 0 < rec["uid"] < 1000
                    and type(rec["gid"]) is int and rec["gid"] == created_gids[rec["name"]]
                    and rec["locked"] is True,
                    "journal user done metadata mismatch",
                )
                created_uids[rec["name"]] = rec["uid"]
            elif kind == "dir":
                exact_fields(
                    rec, "dev", "gid", "ino", "kind", "mode", "parent_dev", "parent_ino", "path", "phase", "seq", "uid",
                    label="invalid dir done record",
                )
                require(
                    rec["path"] == begin_rec["path"]
                    and type(rec["uid"]) is int and rec["uid"] == begin_rec["uid"]
                    and type(rec["gid"]) is int and rec["gid"] == begin_rec["gid"]
                    and rec["mode"] == begin_rec["mode"]
                    and _is_nonneg_int(rec["dev"]) and _is_nonneg_int(rec["ino"])
                    and rec["parent_dev"] == begin_rec["parent_dev"]
                    and rec["parent_ino"] == begin_rec["parent_ino"],
                    "journal dir done metadata mismatch",
                )
                known_dirs[rec["path"]] = (rec["dev"], rec["ino"])
            elif kind == "file":
                exact_fields(
                    rec, "ctime_ns", "dev", "gid", "ino", "kind", "mode", "mtime_ns", "nlink",
                    "parent_dev", "parent_ino", "path", "phase", "seq", "sha256", "size", "uid",
                    label="invalid file done record",
                )
                require(
                    rec["path"] == begin_rec["path"]
                    and type(rec["uid"]) is int and rec["uid"] == begin_rec["uid"]
                    and type(rec["gid"]) is int and rec["gid"] == begin_rec["gid"]
                    and rec["mode"] == begin_rec["mode"]
                    and type(rec["nlink"]) is int and rec["nlink"] == 1
                    and type(rec["size"]) is int and rec["size"] == begin_rec["length"]
                    and rec["sha256"] == begin_rec["sha256"]
                    and _is_nonneg_int(rec["dev"]) and _is_nonneg_int(rec["ino"])
                    and type(rec["mtime_ns"]) is int and type(rec["ctime_ns"]) is int
                    and rec["parent_dev"] == begin_rec["parent_dev"]
                    and rec["parent_ino"] == begin_rec["parent_ino"],
                    "journal file done metadata mismatch",
                )
            elif kind == "daemon_reload":
                exact_fields(rec, "kind", "phase", "seq", label="invalid daemon_reload done record")
            else:
                raise InstallError("unsupported journal step kind")

            cur_step["done"] = rec
            expecting_done = False

    return header, ordered_steps, statuses, j_info


# ---------------------------------------------------------------------------
# Account and installed-state verification helpers
# ---------------------------------------------------------------------------

def required_accounts_for_side(side: str) -> list[str]:
    if side == "gwlink":
        return ["frontera-gateway", "frontera-gwlink"]
    return ["frontera-mplink"]


def verify_installed_accounts(adapter: Any, side: str) -> dict[str, dict[str, int]]:
    expected_names = required_accounts_for_side(side)
    expected_set = set(expected_names)
    passwd_list = adapter.list_passwd()
    group_list = adapter.list_groups()

    passwd_by_name = {e.name: e for e in passwd_list}
    group_by_name = {e.name: e for e in group_list}

    # Ensure no opposite-side or stray frontera* accounts/groups exist
    for e in passwd_list:
        if e.name.lower().startswith("frontera"):
            require(e.name in expected_set, f"unexpected frontera account present: {e.name}")
    for e in group_list:
        if e.name.lower().startswith("frontera"):
            require(e.name in expected_set, f"unexpected frontera group present: {e.name}")

    result: dict[str, dict[str, int]] = {}
    for name in expected_names:
        require(name in group_by_name, f"missing expected static group: {name}")
        require(name in passwd_by_name, f"missing expected static user: {name}")
        grp_entry = group_by_name[name]
        pwd_entry = passwd_by_name[name]
        require(0 < grp_entry.gid < 1000, f"group {name} must have system gid")
        require(0 < pwd_entry.uid < 1000, f"user {name} must have system uid")
        require(pwd_entry.gid == grp_entry.gid, f"user {name} primary gid mismatch")
        require(pwd_entry.home == "/nonexistent", f"user {name} home must be /nonexistent")
        require(pwd_entry.shell == SYSTEM_NOLOGIN, f"user {name} shell must be {SYSTEM_NOLOGIN}")
        require(not path_exists_lstat(adapter, "/nonexistent"), "/nonexistent must not exist")

        # Zero supplementary groups for our user, and zero extra members in our group
        require(grp_entry.members == (), f"group {name} must have no supplementary members")
        for g in group_list:
            require(name not in g.members, f"user {name} must have no supplementary group memberships")
        for u in passwd_list:
            if u.name != name:
                require(u.gid != grp_entry.gid, f"unexpected user shares primary gid of {name}")

        require(
            adapter.is_account_locked(name) is True,
            f"user {name} password is not locked",
        )
        result[name] = {"uid": pwd_entry.uid, "gid": grp_entry.gid}
    return result


def build_install_spec(
    side: str,
    bundle: dict[str, Any],
    accounts: dict[str, dict[str, int]],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Return ordered (dirs_spec, files_spec) with fixed paths, owners, and modes."""
    spec = SIDE_SPECS[side]
    side_gid = accounts[spec["service_group"]]["gid"]

    dirs_spec: list[dict[str, Any]] = [
        {"path": LIBEXEC_ROOT, "uid": 0, "gid": 0, "mode": 0o755},
    ]
    if spec["has_liblua"]:
        dirs_spec.append({"path": LIBEXEC_LIB_DIR, "uid": 0, "gid": 0, "mode": 0o755})
    dirs_spec.extend([
        {"path": ETC_ROOT, "uid": 0, "gid": 0, "mode": 0o755},
        {"path": f"{ETC_ROOT}/{side}", "uid": 0, "gid": side_gid, "mode": 0o750},
        {"path": f"{ETC_ROOT}/{side}/tls", "uid": 0, "gid": side_gid, "mode": 0o750},
    ])
    if spec["has_gateway"]:
        gw_gid = accounts["frontera-gateway"]["gid"]
        dirs_spec.append({"path": GATEWAY_DIR, "uid": 0, "gid": gw_gid, "mode": 0o750})

    files_spec: list[dict[str, Any]] = []
    non_unit_program = [p for p in sorted(PROGRAM_ALLOWLIST[side]) if not p.startswith("etc/systemd/system/")]
    unit_program = [p for p in sorted(PROGRAM_ALLOWLIST[side]) if p.startswith("etc/systemd/system/")]

    # Non-unit allowlisted program ZIP files first (binaries, libs, helper scripts)
    for rel_path in non_unit_program:
        mode = PROGRAM_ALLOWLIST[side][rel_path]
        data = bundle["program_payload"][rel_path]
        files_spec.append({
            "path": f"/{rel_path}",
            "uid": 0,
            "gid": 0,
            "owner": "root:root",
            "mode": mode,
            "data": data,
            "sha256": sha256_hex(data),
            "length": len(data),
            "sensitive": False,
            "in_receipt": True,
        })

    # Config and identity inventory under /etc/frontera-v2/<side>
    for cfg_name in ("haproxy.cfg", "identity-inventory.json"):
        data = bundle["prepared_files"][cfg_name]
        files_spec.append({
            "path": f"{ETC_ROOT}/{side}/{cfg_name}",
            "uid": 0,
            "gid": side_gid,
            "owner": f"root:{spec['service_group']}",
            "mode": 0o440,
            "data": data,
            "sha256": sha256_hex(data),
            "length": len(data),
            "sensitive": False,
            "in_receipt": True,
        })

    # Exactly three TLS files under /etc/frontera-v2/<side>/tls
    _, tls_names = expected_prepared_names(side)
    for tls_name in tls_names:
        data = bundle["prepared_files"][f"tls/{tls_name}"]
        files_spec.append({
            "path": f"{ETC_ROOT}/{side}/tls/{tls_name}",
            "uid": 0,
            "gid": side_gid,
            "owner": f"root:{spec['service_group']}",
            "mode": 0o440,
            "data": data,
            "sha256": sha256_hex(data),
            "length": len(data),
            "sensitive": tls_name != spec["peer_ca"],
            "in_receipt": True,
        })

    # Relay-only gateway config + fixed-path secret (gateway-owned 0400)
    if spec["has_gateway"]:
        gw_uid = accounts["frontera-gateway"]["uid"]
        gw_gid = accounts["frontera-gateway"]["gid"]
        cfg_data = bundle["config_bytes"]
        files_spec.append({
            "path": GATEWAY_CONFIG_PATH,
            "uid": gw_uid,
            "gid": gw_gid,
            "owner": "frontera-gateway:frontera-gateway",
            "mode": 0o400,
            "data": cfg_data,
            "sha256": sha256_hex(cfg_data),
            "length": len(cfg_data),
            "sensitive": False,
            "in_receipt": True,
        })
        if bundle["secret_bytes"] is not None:
            sec_data = bundle["secret_bytes"]
            files_spec.append({
                "path": GATEWAY_SECRET_PATH,
                "uid": gw_uid,
                "gid": gw_gid,
                "owner": "frontera-gateway:frontera-gateway",
                "mode": 0o400,
                "data": sec_data,
                "sha256": sha256_hex(sec_data),
                "length": len(sec_data),
                "sensitive": True,
                "in_receipt": False,
            })

    # Milepost-only inert Apache config outside Apache include paths
    if spec["has_apache"]:
        ap_data = bundle["prepared_files"]["apache-v2.conf"]
        files_spec.append({
            "path": INERT_APACHE_PATH,
            "uid": 0,
            "gid": 0,
            "owner": "root:root",
            "mode": 0o400,
            "data": ap_data,
            "sha256": sha256_hex(ap_data),
            "length": len(ap_data),
            "sensitive": False,
            "in_receipt": False,
            "inert_apache": True,
        })

    # Systemd unit files installed LAST (after binaries, configs, TLS, and secrets)
    for rel_path in unit_program:
        mode = PROGRAM_ALLOWLIST[side][rel_path]
        data = bundle["program_payload"][rel_path]
        files_spec.append({
            "path": f"/{rel_path}",
            "uid": 0,
            "gid": 0,
            "owner": "root:root",
            "mode": mode,
            "data": data,
            "sha256": sha256_hex(data),
            "length": len(data),
            "sensitive": False,
            "in_receipt": True,
        })

    return dirs_spec, files_spec


def expected_installed_unit_files(side: str) -> dict[str, str]:
    base = {
        "frontera-cert-check@.service": "static",
        "frontera-cert-check@.timer": "disabled",
    }
    if side == "gwlink":
        return base | {
            "frontera-gateway.service": "disabled",
            "frontera-gwlink.service": "disabled",
        }
    return base | {
        "frontera-mplink.service": "disabled",
    }


def expected_concrete_units(side: str) -> list[dict[str, str]]:
    units = [
        {
            "name": f"frontera-{side}.service",
            "fragment": f"/etc/systemd/system/frontera-{side}.service",
            "unit_file_state": "disabled",
        },
        {
            "name": f"frontera-cert-check@{side}.timer",
            "fragment": "/etc/systemd/system/frontera-cert-check@.timer",
            "unit_file_state": "disabled",
        },
        {
            "name": f"frontera-cert-check@{side}.service",
            "fragment": "/etc/systemd/system/frontera-cert-check@.service",
            "unit_file_state": "static",
        },
    ]
    if side == "gwlink":
        units.insert(1, {
            "name": "frontera-gateway.service",
            "fragment": "/etc/systemd/system/frontera-gateway.service",
            "unit_file_state": "disabled",
        })
    return units


def verify_systemd_disabled(adapter: Any, side: str) -> None:
    expected_unit_files = expected_installed_unit_files(side)
    _scan_systemd_filesystem(adapter, allowed_etc_units=set(expected_unit_files))

    # list-unit-files must match exact allowlist & states
    luf = frontera_unit_files(adapter)
    require(luf.returncode == 0, "systemctl list-unit-files failed")
    seen_unit_files: dict[str, str] = {}
    for line in luf.stdout.decode("utf-8", errors="replace").splitlines():
        cols = line.split()
        if len(cols) >= 2:
            seen_unit_files[cols[0]] = cols[1]
    require(seen_unit_files == expected_unit_files, "loaded systemd unit-files set or enablement state mismatch")

    # No active timers, no queued jobs
    lt = adapter.run_systemctl(["list-timers", "--all", "--no-legend", "--no-pager", "frontera*"])
    require(lt.returncode == 0 and not lt.stdout.strip(), "frontera* timer must not be active")
    lj = adapter.run_systemctl(["list-jobs", "--no-legend", "--no-pager"])
    require(lj.returncode == 0, "systemctl list-jobs failed")
    for line in lj.stdout.decode("utf-8", errors="replace").splitlines():
        require("frontera" not in line.lower(), "unexpected frontera* systemd job found")

    # list-units --all: if any unit is loaded in memory, it must be one of our concrete units and inactive/dead
    concrete = expected_concrete_units(side)
    allowed_concrete = {u["name"] for u in concrete}
    lu = adapter.run_systemctl(["list-units", "--all", "--no-legend", "--no-pager", "--plain", "frontera*"])
    require(lu.returncode == 0, "systemctl list-units failed")
    for line in lu.stdout.decode("utf-8", errors="replace").splitlines():
        cols = line.split()
        if not cols:
            continue
        require(cols[0] in allowed_concrete, f"unexpected loaded systemd unit: {cols[0]}")
        require(len(cols) >= 4 and cols[1] == "loaded" and cols[2] == "inactive" and cols[3] == "dead",
                f"unit must be loaded/inactive/dead: {cols[0]}")

    # Check exact FragmentPath, DropInPaths, ActiveState, SubState, UnitFileState, Names
    for spec in concrete:
        unit_name = spec["name"]
        res = adapter.run_systemctl([
            "show", unit_name,
            "--property=LoadState",
            "--property=ActiveState",
            "--property=SubState",
            "--property=UnitFileState",
            "--property=FragmentPath",
            "--property=DropInPaths",
            "--property=Names",
            "--property=MainPID",
        ])
        require(res.returncode == 0, f"systemctl show failed for {unit_name}")
        props = _parse_systemctl_show(res.stdout)
        require(props.get("LoadState") == "loaded", f"unit {unit_name} is not loaded")
        require(props.get("FragmentPath") == spec["fragment"], f"unit {unit_name} FragmentPath mismatch")
        require(props.get("DropInPaths", "") == "", f"unexpected drop-in on {unit_name}")
        require(props.get("ActiveState") == "inactive", f"unit {unit_name} must be inactive")
        require(props.get("SubState") == "dead", f"unit {unit_name} SubState must be dead")
        require(props.get("UnitFileState") == spec["unit_file_state"], f"unit {unit_name} UnitFileState mismatch")
        require(props.get("Names") == unit_name, f"unexpected alias on {unit_name}")
        require(props.get("MainPID", "0") in ("0", ""), f"unit {unit_name} has active MainPID")

    # Verify opposite-side non-template units remain not-found
    opposite_units = ["frontera-mplink.service"] if side == "gwlink" else ["frontera-gwlink.service", "frontera-gateway.service"]
    for opp in opposite_units:
        res = adapter.run_systemctl(["show", opp, "--property=LoadState", "--property=FragmentPath"])
        require(res.returncode == 0, f"systemctl show failed for {opp}")
        props = _parse_systemctl_show(res.stdout)
        require(props.get("LoadState") == "not-found" and not props.get("FragmentPath"),
                f"opposite-side unit unexpectedly present: {opp}")

    # systemd-analyze verify all units including proper @<side> instances
    analyze_units = [u["name"] for u in concrete]
    an_res = adapter.run_systemd_analyze_verify(analyze_units)
    require(an_res.returncode == 0, "systemd-analyze verify failed")
    require(not an_res.stderr.strip(), "systemd-analyze verify reported warnings or errors")


def parse_identity_check_output(result: CmdResult) -> dict[str, int]:
    require(result.returncode == 0 and not result.stderr, "check_staff_identity.py exited non-zero or wrote stderr")
    try:
        text = result.stdout.decode("ascii")
    except UnicodeDecodeError:
        raise InstallError("check_staff_identity.py output is not ASCII") from None
    lines = text.splitlines()
    require(len(lines) == 2, "check_staff_identity.py must emit exactly two role lines")
    days_by_role: dict[str, int] = {}
    for expected_role, line in zip(ROLES, lines):
        m = IDENTITY_LINE_RE.fullmatch(line)
        require(m is not None, "malformed check_staff_identity.py output line")
        role, days_str, severity = m.group(1), m.group(2), m.group(3)
        require(role == expected_role, "unexpected role order in check_staff_identity.py output")
        require(severity == "ok", f"check_staff_identity.py reported non-ok severity ({severity}) for {role}")
        days = int(days_str)
        require(days >= 30, f"check_staff_identity.py reported insufficient days remaining for {role}")
        days_by_role[role] = days
    return days_by_role


def verify_service_users_runtime(
    adapter: Any,
    side: str,
    accounts: dict[str, dict[str, int]],
) -> dict[str, Any]:
    spec = SIDE_SPECS[side]
    # Re-verify dynamic deps on installed private haproxy
    ld_lib = LIBEXEC_LIB_DIR if side == "gwlink" else None
    expected_liblua = f"{LIBEXEC_LIB_DIR}/liblua5.4.so.0" if side == "gwlink" else None
    dep_res = adapter.check_dynamic_deps(PRIVATE_HAPROXY, ld_lib)
    check_dynamic_deps_output(side, dep_res, expected_liblua)

    side_user = accounts[spec["service_user"]]
    hap_env = dict(SERVICE_ENV_BASE)
    if side == "gwlink":
        hap_env["LD_LIBRARY_PATH"] = LIBEXEC_LIB_DIR
    hap_res = adapter.run_as_service_user(
        [PRIVATE_HAPROXY, "-c", "-dW", "-f", f"{ETC_ROOT}/{side}/haproxy.cfg"],
        uid=side_user["uid"],
        gid=side_user["gid"],
        env=hap_env,
        timeout=15,
    )
    require(hap_res.returncode == 0, f"private haproxy -c -dW -f check failed as {spec['service_user']}")

    id_res = adapter.run_as_service_user(
        [SYSTEM_PYTHON, "-IB", PRIVATE_CERT_CHECK, side],
        uid=side_user["uid"],
        gid=side_user["gid"],
        env=dict(SERVICE_ENV_BASE),
        timeout=20,
    )
    days_by_role = parse_identity_check_output(id_res)

    gateway_checked = False
    if spec["has_gateway"]:
        gw_user = accounts["frontera-gateway"]
        gw_res = adapter.run_as_service_user(
            [PRIVATE_GATEWAY, "-config", GATEWAY_CONFIG_PATH],
            uid=gw_user["uid"],
            gid=gw_user["gid"],
            env=dict(SERVICE_ENV_BASE),
            timeout=15,
        )
        require(gw_res.returncode == 0, "frontera-gateway -config validation failed as frontera-gateway")
        gateway_checked = True

    return {
        "haproxy_config_ok": True,
        "identity_days": days_by_role,
        "gateway_config_ok": gateway_checked,
    }


def verify_installed_filesystem(
    adapter: Any,
    side: str,
    dirs_spec: list[dict[str, Any]],
    files_spec: list[dict[str, Any]],
    accounts: dict[str, dict[str, int]],
    *,
    expect_receipt: bool = True,
    state_dirs: list[dict[str, Any]] | None = None,
    journal_dirs: dict[str, dict[str, Any]] | None = None,
    journal_files: dict[str, dict[str, Any]] | None = None,
    expected_secret_sha256: str | None = None,
    expected_secret_len: int | None = None,
) -> None:
    spec = SIDE_SPECS[side]
    state_install_entries = {"journal.jsonl"}
    if spec["has_apache"]:
        state_install_entries.add("apache-v2.conf.inert")
    if expect_receipt:
        state_install_entries.add("receipt.json")

    expected_entries: dict[str, set[str]] = {
        ETC_ROOT: {side, "gateway"} if spec["has_gateway"] else {side},
        f"{ETC_ROOT}/{side}": {"haproxy.cfg", "identity-inventory.json", "tls"},
        f"{ETC_ROOT}/{side}/tls": set(expected_prepared_names(side)[1]),
        LIBEXEC_ROOT: (
            {"check_gateway_ready.py", "check_staff_identity.py", "frontera-gateway", "haproxy", "lib"}
            if side == "gwlink"
            else {"check_staff_identity.py", "haproxy"}
        ),
        STATE_ROOT: {"install"},
        STATE_INSTALL_DIR: state_install_entries,
    }
    if spec["has_liblua"]:
        expected_entries[LIBEXEC_LIB_DIR] = {"liblua5.4.so.0"}
    if spec["has_gateway"]:
        expected_entries[GATEWAY_DIR] = {"gateway.json", "secret"}

    dir_done_by_path: dict[str, dict[str, Any]] | None = None
    if journal_dirs is not None and state_dirs is not None:
        dir_done_by_path = dict(journal_dirs)
        for sd in state_dirs:
            dir_done_by_path[sd["path"]] = sd

    all_dirs = [
        *dirs_spec,
        {"path": STATE_ROOT, "uid": 0, "gid": 0, "mode": 0o700},
        {"path": STATE_INSTALL_DIR, "uid": 0, "gid": 0, "mode": 0o700},
    ]
    for d in all_dirs:
        parts = canonical_parts(d["path"])
        with ExitStack() as stack:
            try:
                parent_fd, check_parent = open_dir_chain(adapter, stack, parts[:-1], require_root_ancestors=True)
                p_info = adapter.fstat(parent_fd)
                dir_fd = adapter.open_dir(parent_fd, parts[-1])
                stack.callback(adapter.close_fd, dir_fd)
                info = adapter.fstat(dir_fd)
                lookup = adapter.lstat(parent_fd, parts[-1])
                require(
                    stat.S_ISDIR(info.st_mode)
                    and info.st_uid == d["uid"]
                    and info.st_gid == d["gid"]
                    and stat.S_IMODE(info.st_mode) == d["mode"]
                    and dir_identity(info) == dir_identity(lookup),
                    f"installed directory metadata mismatch: {d['path']}",
                )
                if dir_done_by_path is not None:
                    require(d["path"] in dir_done_by_path, f"missing journal directory record: {d['path']}")
                    d_rec = dir_done_by_path[d["path"]]
                    require(
                        dir_identity(info) == _done_dir_identity(d_rec)
                        and (p_info.st_dev, p_info.st_ino) == (d_rec["parent_dev"], d_rec["parent_ino"]),
                        f"installed directory device/inode identity changed: {d['path']}",
                    )
                if d["path"] in expected_entries:
                    require(
                        set(adapter.listdir(dir_fd)) == expected_entries[d["path"]],
                        f"installed directory has missing or unexpected entries: {d['path']}",
                    )
                check_parent()
            except OSError:
                raise InstallError(f"cannot verify installed directory: {d['path']}") from None

    for f in files_spec:
        parts = canonical_parts(f["path"])
        limit = MAX_ARTIFACT if f["path"].lstrip("/") in PROGRAM_BINARY_PATHS else MAX_TEXT
        with ExitStack() as stack:
            try:
                parent_fd, check_parent = open_dir_chain(adapter, stack, parts[:-1], require_root_ancestors=True)
                p_info = adapter.fstat(parent_fd)
                raw, info = read_bounded_file(
                    adapter, parent_fd, parts[-1], limit,
                    exact_owner_uid=f["uid"], exact_owner_gid=f["gid"], exact_mode=f["mode"],
                )
                check_parent()
            except OSError:
                raise InstallError(f"cannot verify installed file: {f['path']}") from None
            require(
                len(raw) == f["length"] and sha256_hex(raw) == f["sha256"],
                f"installed file digest mismatch: {f['path']}",
            )
            if journal_files is not None:
                require(f["path"] in journal_files, f"missing journal file record: {f['path']}")
                f_rec = journal_files[f["path"]]
                require(
                    f_rec["sha256"] == f["sha256"]
                    and f_rec["size"] == f["length"]
                    and file_state(info) == _done_file_state(f_rec)
                    and (p_info.st_dev, p_info.st_ino) == (f_rec["parent_dev"], f_rec["parent_ino"]),
                    f"installed file device/inode identity changed: {f['path']}",
                )

    # Verify gateway secret during verify-disabled (when secret_bytes is not in files_spec)
    if spec["has_gateway"] and not any(f["path"] == GATEWAY_SECRET_PATH for f in files_spec):
        require(expected_secret_sha256 is not None and expected_secret_len is not None,
                "missing journal digest for gateway secret verification")
        gw_uid = accounts["frontera-gateway"]["uid"]
        gw_gid = accounts["frontera-gateway"]["gid"]
        parts = canonical_parts(GATEWAY_SECRET_PATH)
        with ExitStack() as stack:
            try:
                parent_fd, check_parent = open_dir_chain(adapter, stack, parts[:-1], require_root_ancestors=True)
                p_info = adapter.fstat(parent_fd)
                raw, sec_info = read_bounded_file(
                    adapter, parent_fd, parts[-1], SECRET_READ_LIMIT,
                    exact_owner_uid=gw_uid, exact_owner_gid=gw_gid, exact_mode=0o400,
                )
                check_parent()
            except OSError:
                raise InstallError("cannot verify installed gateway secret metadata") from None
            validate_secret_bytes(raw)
            require(
                len(raw) == expected_secret_len and sha256_hex(raw) == expected_secret_sha256,
                "installed gateway secret differs from journaled digest",
            )
            if journal_files is not None:
                require(GATEWAY_SECRET_PATH in journal_files, "missing journal record for gateway secret")
                sec_rec = journal_files[GATEWAY_SECRET_PATH]
                require(
                    file_state(sec_info) == _done_file_state(sec_rec)
                    and (p_info.st_dev, p_info.st_ino) == (sec_rec["parent_dev"], sec_rec["parent_ino"]),
                    "installed gateway secret device/inode identity changed",
                )


def build_receipt_obj(
    *,
    side: str,
    hostname: str,
    installer_sha256: str,
    installed_utc: str,
    accounts: dict[str, dict[str, int]],
    bundle: dict[str, Any],
    files_spec: list[dict[str, Any]],
) -> dict[str, Any]:
    spec = SIDE_SPECS[side]
    installed_files = [
        {
            "length": f["length"],
            "mode": f"{f['mode']:04o}",
            "owner": f["owner"],
            "path": f["path"],
            "sha256": f["sha256"],
        }
        for f in sorted(files_spec, key=lambda item: item["path"])
        if f["in_receipt"]
    ]
    acct_names = required_accounts_for_side(side)
    receipt: dict[str, Any] = {
        "accounts": {
            "groups": [{"gid": accounts[n]["gid"], "name": n} for n in acct_names],
            "users": [
                {
                    "gid": accounts[n]["gid"],
                    "home": "/nonexistent",
                    "name": n,
                    "shell": SYSTEM_NOLOGIN,
                    "uid": accounts[n]["uid"],
                }
                for n in acct_names
            ],
        },
        "format": 1,
        "hostname": hostname,
        "inputs": {
            "config_sha256": bundle["input_hashes"]["config_sha256"],
            "gateway_receipt_sha256": bundle["input_hashes"]["gateway_receipt_sha256"],
            "links_sha256": bundle["input_hashes"]["links_sha256"],
            "milepost_receipt_sha256": bundle["input_hashes"]["milepost_receipt_sha256"],
            "prepared_manifest_sha256": bundle["prepared_manifest_sha256"],
            "program_zip_sha256": bundle["program_zip_sha256"],
        },
        "installed_files": installed_files,
        "installed_utc": installed_utc,
        "installer_sha256": installer_sha256,
        "prepared_manifest": bundle["prepared_manifest"],
        "program_manifest": bundle["program_manifest"],
        "side": side,
        "state": "installed-disabled",
        "units": sorted(expected_installed_unit_files(side)),
    }
    if spec["has_gateway"]:
        # Record only fixed path/owner/mode; NEVER include secret content or secret digest in receipt.
        receipt["gateway_secret"] = {
            "mode": "0400",
            "owner": "frontera-gateway:frontera-gateway",
            "path": GATEWAY_SECRET_PATH,
        }
    if spec["has_apache"]:
        ap_data = bundle["prepared_files"]["apache-v2.conf"]
        receipt["inert_apache_config"] = {
            "length": len(ap_data),
            "mode": "0400",
            "owner": "root:root",
            "path": INERT_APACHE_PATH,
            "sha256": sha256_hex(ap_data),
        }
    return receipt


# ---------------------------------------------------------------------------
# Actions: plan, install-disabled, verify-disabled, rollback
# ---------------------------------------------------------------------------

def do_plan(adapter: Any, args: argparse.Namespace) -> dict[str, Any]:
    bootstrap_path, installer_sha256 = check_runtime_and_bootstrap(adapter, args)
    with ExitStack() as stack:
        lock_dir_fd = acquire_host_lock(adapter, stack)
        now = check_clock_and_space(adapter)
        check_clean_first_install_conflicts(
            adapter, args.side,
            confirm_relay_pilot_retired=args.confirm_relay_pilot_retired,
            confirm_milepost_pilot_retired=args.confirm_milepost_pilot_retired,
        )
        with ExitStack() as freeze_stack:
            bundle = freeze_and_verify_inputs(
                adapter, freeze_stack, lock_dir_fd, args, bootstrap_path, now, require_secret=True,
            )
            check_side_dependencies(adapter, args.side, bundle["program_payload"])
        require(
            not bundle["freeze_tracker"].preserved,
            "incomplete freeze workspace cleanup; preserved unknown or unremovable entries remain",
        )
        check_network_and_ports(adapter, args.side, bundle["links"], bundle["config"], bundle["meta"])

    spec = SIDE_SPECS[args.side]
    planned_accounts = required_accounts_for_side(args.side)
    non_unit_program = [p for p in sorted(PROGRAM_ALLOWLIST[args.side]) if not p.startswith("etc/systemd/system/")]
    unit_program = [p for p in sorted(PROGRAM_ALLOWLIST[args.side]) if p.startswith("etc/systemd/system/")]
    planned_files = [
        {"path": f"/{rel}", "owner": "root:root", "mode": f"{PROGRAM_ALLOWLIST[args.side][rel]:04o}"}
        for rel in non_unit_program
    ]
    planned_files.extend([
        {"path": f"{ETC_ROOT}/{args.side}/haproxy.cfg", "owner": f"root:{spec['service_group']}", "mode": "0440"},
        {"path": f"{ETC_ROOT}/{args.side}/identity-inventory.json", "owner": f"root:{spec['service_group']}", "mode": "0440"},
    ])
    for tls_name in expected_prepared_names(args.side)[1]:
        planned_files.append({
            "path": f"{ETC_ROOT}/{args.side}/tls/{tls_name}",
            "owner": f"root:{spec['service_group']}",
            "mode": "0440",
        })
    if spec["has_gateway"]:
        planned_files.extend([
            {"path": GATEWAY_CONFIG_PATH, "owner": "frontera-gateway:frontera-gateway", "mode": "0400"},
            {"path": GATEWAY_SECRET_PATH, "owner": "frontera-gateway:frontera-gateway", "mode": "0400"},
        ])
    if spec["has_apache"]:
        planned_files.append({"path": INERT_APACHE_PATH, "owner": "root:root", "mode": "0400"})
    for rel in unit_program:
        planned_files.append({
            "path": f"/{rel}",
            "owner": "root:root",
            "mode": f"{PROGRAM_ALLOWLIST[args.side][rel]:04o}",
        })

    return {
        "action": "plan",
        "accounts": planned_accounts,
        "hostname": args.hostname,
        "installer_sha256": installer_sha256,
        "planned_files": planned_files,
        "program_zip_sha256": bundle["program_zip_sha256"],
        "prepared_manifest_sha256": bundle["prepared_manifest_sha256"],
        "side": args.side,
        "status": "plan_ok",
        "units": sorted(expected_installed_unit_files(args.side)),
    }


def do_install_disabled(adapter: Any, args: argparse.Namespace) -> dict[str, Any]:
    bootstrap_path, installer_sha256 = check_runtime_and_bootstrap(adapter, args)
    with ExitStack() as stack:
        lock_dir_fd = acquire_host_lock(adapter, stack)
        now = check_clock_and_space(adapter)
        check_clean_first_install_conflicts(
            adapter, args.side,
            confirm_relay_pilot_retired=args.confirm_relay_pilot_retired,
            confirm_milepost_pilot_retired=args.confirm_milepost_pilot_retired,
        )
        with ExitStack() as freeze_stack:
            bundle = freeze_and_verify_inputs(
                adapter, freeze_stack, lock_dir_fd, args, bootstrap_path, now, require_secret=True,
            )
            check_side_dependencies(adapter, args.side, bundle["program_payload"])
        require(
            not bundle["freeze_tracker"].preserved,
            "incomplete freeze workspace cleanup; preserved unknown or unremovable entries remain",
        )
        check_network_and_ports(adapter, args.side, bundle["links"], bundle["config"], bundle["meta"])

        # Fresh read-only local pilot user-unit, job, and process check immediately before persistent mutation
        verify_local_pilot_retired_readonly(adapter, args.side)

        # Pre-flight passed cleanly; begin atomically published journaled mutations
        all_pins = {
            **bundle["input_hashes"],
            "prepared_manifest_sha256": bundle["prepared_manifest_sha256"],
            "program_zip_sha256": bundle["program_zip_sha256"],
        }
        started_utc = now.isoformat()
        create_libexec_parent = not path_exists_lstat(adapter, LIBEXEC_PARENT)
        journal = WriteAheadJournal.create(
            adapter, stack,
            side=args.side,
            hostname=args.hostname,
            installer_sha256=installer_sha256,
            pins=all_pins,
            started_utc=started_utc,
            create_libexec_parent=create_libexec_parent,
        )

        try:
            # 1. Create static system groups and locked non-login users
            acct_names = required_accounts_for_side(args.side)
            for name in acct_names:
                seq = journal.begin("group", name=name)
                adapter.create_system_group(name)
                gmap = {g.name: g for g in adapter.list_groups()}
                require(name in gmap and 0 < gmap[name].gid < 1000 and gmap[name].members == (),
                        f"created group {name} failed verification")
                journal.done(seq, "group", name=name, gid=gmap[name].gid)

            for name in acct_names:
                seq = journal.begin(
                    "user", name=name, group=name, home="/nonexistent", shell=SYSTEM_NOLOGIN,
                )
                adapter.create_system_user(name, name)
                umap = {u.name: u for u in adapter.list_passwd()}
                gmap = {g.name: g for g in adapter.list_groups()}
                require(name in umap and name in gmap, f"created user {name} missing")
                u = umap[name]
                require(
                    0 < u.uid < 1000 and u.gid == gmap[name].gid
                    and u.home == "/nonexistent" and u.shell == SYSTEM_NOLOGIN
                    and adapter.is_account_locked(name) is True,
                    f"created user {name} failed metadata verification",
                )
                journal.done(seq, "user", name=name, uid=u.uid, gid=u.gid, locked=True)

            accounts = verify_installed_accounts(adapter, args.side)

            # 2. Build fixed directory & file layout (systemd units LAST)
            dirs_spec, files_spec = build_install_spec(args.side, bundle, accounts)
            if create_libexec_parent:
                dirs_spec = [{"path": LIBEXEC_PARENT, "uid": 0, "gid": 0, "mode": 0o755}, *dirs_spec]

            # 3. Create directories exclusively with fsync + journal
            journal_dirs: dict[str, dict[str, Any]] = {}
            for d in dirs_spec:
                parts = canonical_parts(d["path"])
                with ExitStack() as dstack:
                    parent_fd, check_parent = open_dir_chain(adapter, dstack, parts[:-1], require_root_ancestors=True)
                    p_info = adapter.fstat(parent_fd)
                    seq = journal.begin(
                        "dir",
                        path=d["path"],
                        uid=d["uid"],
                        gid=d["gid"],
                        mode=f"{d['mode']:04o}",
                        parent_dev=p_info.st_dev,
                        parent_ino=p_info.st_ino,
                    )
                    info = create_exclusive_dir(adapter, parent_fd, parts[-1], d["uid"], d["gid"], d["mode"])
                    check_parent()
                    done_rec = {
                        "path": d["path"],
                        "dev": info.st_dev,
                        "ino": info.st_ino,
                        "uid": info.st_uid,
                        "gid": info.st_gid,
                        "mode": f"{stat.S_IMODE(info.st_mode):04o}",
                        "parent_dev": p_info.st_dev,
                        "parent_ino": p_info.st_ino,
                    }
                    journal.done(seq, "dir", **done_rec)
                    journal_dirs[d["path"]] = done_rec

            # 4. Stage privately and publish no-replace files exclusively (systemd units LAST) + journal
            journal_files: dict[str, dict[str, Any]] = {}
            for f in files_spec:
                parts = canonical_parts(f["path"])
                with ExitStack() as fstack:
                    parent_fd, check_parent = open_dir_chain(adapter, fstack, parts[:-1], require_root_ancestors=True)
                    p_info = adapter.fstat(parent_fd)
                    seq = journal.begin(
                        "file",
                        path=f["path"],
                        uid=f["uid"],
                        gid=f["gid"],
                        mode=f"{f['mode']:04o}",
                        length=f["length"],
                        sha256=f["sha256"],
                        sensitive=f["sensitive"],
                        parent_dev=p_info.st_dev,
                        parent_ino=p_info.st_ino,
                    )
                    info = write_exclusive_file(adapter, parent_fd, parts[-1], f["data"], f["uid"], f["gid"], f["mode"])
                    check_parent()
                    done_rec = {
                        "path": f["path"],
                        "dev": info.st_dev,
                        "ino": info.st_ino,
                        "uid": info.st_uid,
                        "gid": info.st_gid,
                        "mode": f"{stat.S_IMODE(info.st_mode):04o}",
                        "nlink": info.st_nlink,
                        "size": info.st_size,
                        "mtime_ns": info.st_mtime_ns,
                        "ctime_ns": info.st_ctime_ns,
                        "sha256": f["sha256"],
                        "parent_dev": p_info.st_dev,
                        "parent_ino": p_info.st_ino,
                    }
                    journal.done(seq, "file", **done_rec)
                    journal_files[f["path"]] = done_rec

            # 5. Reload systemd manager configuration ONLY (never enable or start)
            seq = journal.begin("daemon_reload")
            dr_res = adapter.run_systemctl(["daemon-reload"])
            require(dr_res.returncode == 0, "systemctl daemon-reload failed")
            journal.done(seq, "daemon_reload")

            # 6. Complete ALL real verification BEFORE publishing success receipt.json
            verify_installed_filesystem(
                adapter, args.side, dirs_spec, files_spec, accounts,
                expect_receipt=False,
                state_dirs=journal.state_dirs,
                journal_dirs=journal_dirs,
                journal_files=journal_files,
            )
            verify_systemd_disabled(adapter, args.side)
            _check_apache_untouched(adapter)
            verify_local_pilot_retired_readonly(adapter, args.side)
            check_network_and_ports(adapter, args.side, bundle["links"], bundle["config"], bundle["meta"])
            runtime_checks = verify_service_users_runtime(adapter, args.side, accounts)

            # 7. Publish success receipt.json ONLY AFTER all verification passes
            receipt_obj = build_receipt_obj(
                side=args.side,
                hostname=args.hostname,
                installer_sha256=installer_sha256,
                installed_utc=started_utc,
                accounts=accounts,
                bundle=bundle,
                files_spec=files_spec,
            )
            receipt_bytes = (json.dumps(receipt_obj, indent=2, sort_keys=True, ensure_ascii=True) + "\n").encode("ascii")
            receipt_sha = sha256_hex(receipt_bytes)
            r_parts = canonical_parts(RECEIPT_PATH)
            with ExitStack() as rstack:
                parent_fd, check_parent = open_dir_chain(adapter, rstack, r_parts[:-1], require_root_ancestors=True)
                p_info = adapter.fstat(parent_fd)
                seq = journal.begin(
                    "file",
                    path=RECEIPT_PATH,
                    uid=0,
                    gid=0,
                    mode="0400",
                    length=len(receipt_bytes),
                    sha256=receipt_sha,
                    sensitive=False,
                    parent_dev=p_info.st_dev,
                    parent_ino=p_info.st_ino,
                )
                r_info = write_exclusive_file(adapter, parent_fd, r_parts[-1], receipt_bytes, 0, 0, 0o400)
                check_parent()
                journal.done(
                    seq, "file",
                    path=RECEIPT_PATH,
                    dev=r_info.st_dev,
                    ino=r_info.st_ino,
                    uid=0,
                    gid=0,
                    mode="0400",
                    nlink=r_info.st_nlink,
                    size=r_info.st_size,
                    mtime_ns=r_info.st_mtime_ns,
                    ctime_ns=r_info.st_ctime_ns,
                    sha256=receipt_sha,
                    parent_dev=p_info.st_dev,
                    parent_ino=p_info.st_ino,
                )
                expected_state_entries = (
                    {"apache-v2.conf.inert", "journal.jsonl", "receipt.json"}
                    if SIDE_SPECS[args.side]["has_apache"]
                    else {"journal.jsonl", "receipt.json"}
                )
                require(
                    set(adapter.listdir(parent_fd)) == expected_state_entries,
                    "unexpected entries in /var/lib/frontera-v2/install after receipt publish",
                )

            journal.status("completed", completed_utc=adapter.now_utc().isoformat())
        except BaseException as exc:
            if not journal.io_failed and not journal.terminal:
                reason = (str(exc) if isinstance(exc, InstallError) else type(exc).__name__)[:512] or "install_failed"
                try:
                    journal.status("failed", reason=reason, failed_utc=adapter.now_utc().isoformat())
                except Exception:
                    pass
            raise

    return {
        "action": "install-disabled",
        "hostname": args.hostname,
        "installer_sha256": installer_sha256,
        "program_zip_sha256": bundle["program_zip_sha256"],
        "prepared_manifest_sha256": bundle["prepared_manifest_sha256"],
        "receipt_path": RECEIPT_PATH,
        "receipt_sha256": receipt_sha,
        "runtime_checks": runtime_checks,
        "side": args.side,
        "status": "installed_disabled",
        "units": sorted(expected_installed_unit_files(args.side)),
    }


def do_verify_disabled(adapter: Any, args: argparse.Namespace) -> dict[str, Any]:
    bootstrap_path, installer_sha256 = check_runtime_and_bootstrap(adapter, args)
    with ExitStack() as stack:
        lock_dir_fd = acquire_host_lock(adapter, stack)
        now = check_clock_and_space(adapter)
        with ExitStack() as freeze_stack:
            bundle = freeze_and_verify_inputs(
                adapter, freeze_stack, lock_dir_fd, args, bootstrap_path, now, require_secret=False,
            )
        require(
            not bundle["freeze_tracker"].preserved,
            "incomplete freeze workspace cleanup; preserved unknown or unremovable entries remain",
        )

        # Strictly validate entire journal, state-dir identities, installer hash, and journal binding
        header, steps, statuses, _ = load_journal(
            adapter,
            expected_side=args.side,
            expected_hostname=args.hostname,
            expected_installer_sha256=installer_sha256,
        )
        require(
            len(statuses) == 1 and statuses[0].get("state") == "completed",
            "install journal is not in completed state; run rollback",
        )
        expected_plan = expected_journal_plan(args.side, create_libexec_parent=header["create_libexec_parent"])
        require(
            len(steps) == len(expected_plan) and all(step["done"] is not None for step in steps),
            "install journal does not contain complete completed inventory",
        )

        expected_inputs = {
            **bundle["input_hashes"],
            "prepared_manifest_sha256": bundle["prepared_manifest_sha256"],
            "program_zip_sha256": bundle["program_zip_sha256"],
        }
        require(header["pins"] == expected_inputs, "journal header pins do not match operator pins")
        require(header["installer_sha256"] == installer_sha256, "journal installer_sha256 mismatch")

        accounts = verify_installed_accounts(adapter, args.side)

        # Cross-check exact completed inventory of accounts, directories, and files from journal
        journal_groups: dict[str, int] = {}
        journal_users: dict[str, tuple[int, int]] = {}
        journal_dirs: dict[str, dict[str, Any]] = {}
        journal_files: dict[str, dict[str, Any]] = {}
        for step in steps:
            kind = step["kind"]
            done = step["done"]
            if kind == "group":
                journal_groups[done["name"]] = done["gid"]
            elif kind == "user":
                journal_users[done["name"]] = (done["uid"], done["gid"])
            elif kind == "dir":
                journal_dirs[done["path"]] = done
            elif kind == "file":
                journal_files[done["path"]] = done

        for acct_name in required_accounts_for_side(args.side):
            require(
                journal_groups.get(acct_name) == accounts[acct_name]["gid"]
                and journal_users.get(acct_name) == (accounts[acct_name]["uid"], accounts[acct_name]["gid"]),
                f"live account uid/gid does not match journaled identity for {acct_name}",
            )

        dirs_spec, files_spec = build_install_spec(args.side, bundle, accounts)
        if header["create_libexec_parent"]:
            dirs_spec = [{"path": LIBEXEC_PARENT, "uid": 0, "gid": 0, "mode": 0o755}, *dirs_spec]

        expected_dir_paths = {d["path"] for d in dirs_spec}
        expected_file_paths = {f["path"] for f in files_spec} | {RECEIPT_PATH}
        if SIDE_SPECS[args.side]["has_gateway"]:
            expected_file_paths.add(GATEWAY_SECRET_PATH)
        require(set(journal_dirs) == expected_dir_paths, "journaled directory inventory mismatch")
        require(set(journal_files) == expected_file_paths, "journaled file inventory mismatch")

        # Extract journaled secret digest on gwlink without requiring --secret-file
        expected_secret_sha: str | None = None
        expected_secret_len: int | None = None
        if SIDE_SPECS[args.side]["has_gateway"]:
            sec_done = journal_files[GATEWAY_SECRET_PATH]
            expected_secret_sha = sec_done["sha256"]
            expected_secret_len = sec_done["size"]

        # Reconstruct canonical receipt and compare byte-for-byte, digest, and device/inode identity
        expected_receipt_obj = build_receipt_obj(
            side=args.side,
            hostname=args.hostname,
            installer_sha256=installer_sha256,
            installed_utc=header["started_utc"],
            accounts=accounts,
            bundle=bundle,
            files_spec=files_spec,
        )
        expected_receipt_bytes = (
            json.dumps(expected_receipt_obj, indent=2, sort_keys=True, ensure_ascii=True) + "\n"
        ).encode("ascii")
        expected_receipt_sha = sha256_hex(expected_receipt_bytes)
        receipt_done = journal_files[RECEIPT_PATH]
        require(
            receipt_done["sha256"] == expected_receipt_sha and receipt_done["size"] == len(expected_receipt_bytes),
            "journaled receipt digest or length does not match canonical receipt",
        )

        r_parts = canonical_parts(RECEIPT_PATH)
        with ExitStack() as rstack:
            try:
                parent_fd, check_parent = open_dir_chain(adapter, rstack, r_parts[:-1], require_root_ancestors=True)
                p_info = adapter.fstat(parent_fd)
                receipt_raw, receipt_info = read_bounded_file(
                    adapter, parent_fd, r_parts[-1], MAX_TEXT,
                    exact_owner_uid=0, exact_owner_gid=0, exact_mode=0o400,
                )
                check_parent()
            except OSError:
                raise InstallError("cannot read install receipt") from None

        require(receipt_raw == expected_receipt_bytes, "installed receipt.json does not match canonical reconstructed receipt")
        require(sha256_hex(receipt_raw) == receipt_done["sha256"], "installed receipt.json SHA-256 mismatch")
        require(
            file_state(receipt_info) == _done_file_state(receipt_done)
            and (p_info.st_dev, p_info.st_ino) == (receipt_done["parent_dev"], receipt_done["parent_ino"]),
            "installed receipt.json device/inode identity changed",
        )
        receipt = parse_strict_json(receipt_raw, ascii_only=True)
        require(receipt == expected_receipt_obj, "parsed receipt.json does not match reconstructed canonical receipt")

        verify_installed_filesystem(
            adapter, args.side, dirs_spec, files_spec, accounts,
            expect_receipt=True,
            state_dirs=header["state_dirs"],
            journal_dirs=journal_dirs,
            journal_files=journal_files,
            expected_secret_sha256=expected_secret_sha,
            expected_secret_len=expected_secret_len,
        )
        verify_systemd_disabled(adapter, args.side)
        _check_apache_untouched(adapter)
        verify_local_pilot_retired_readonly(adapter, args.side)
        check_network_and_ports(adapter, args.side, bundle["links"], bundle["config"], bundle["meta"])
        runtime_checks = verify_service_users_runtime(adapter, args.side, accounts)

    return {
        "action": "verify-disabled",
        "hostname": args.hostname,
        "installer_sha256": installer_sha256,
        "program_zip_sha256": bundle["program_zip_sha256"],
        "prepared_manifest_sha256": bundle["prepared_manifest_sha256"],
        "runtime_checks": runtime_checks,
        "side": args.side,
        "status": "verified_disabled",
        "units": sorted(expected_installed_unit_files(args.side)),
    }


def _record_retained_owner(retained_uids: set[int], retained_gids: set[int], uid: int | None, gid: int | None) -> None:
    if uid is not None and uid > 0:
        retained_uids.add(uid)
    if gid is not None and gid > 0:
        retained_gids.add(gid)


def _record_retained_unit_accounts(retained_account_names: set[str], side: str, path: str) -> None:
    if path == f"/{GATEWAY_SERVICE_REL}":
        retained_account_names.add("frontera-gateway")
    elif path == f"/{GWLINK_SERVICE_REL}":
        retained_account_names.add("frontera-gwlink")
    elif path == f"/{MPLINK_SERVICE_REL}":
        retained_account_names.add("frontera-mplink")
    elif path in (f"/{CERT_SERVICE_REL}", f"/{CERT_TIMER_REL}"):
        retained_account_names.add(SIDE_SPECS[side]["service_user"])


def _verify_rollback_safe_preconditions(
    adapter: Any,
    side: str,
    steps: list[dict[str, Any]],
) -> None:
    """Verify exact disabled/inactive/no-jobs/no-processes state (accounting for missing partial units) before deletion."""
    expected_unit_files = expected_installed_unit_files(side)
    _scan_systemd_filesystem(adapter, allowed_etc_units=set(expected_unit_files))

    luf = frontera_unit_files(adapter)
    require(luf.returncode == 0, "systemctl list-unit-files failed; refusing rollback in unknown state")
    for raw_line in luf.stdout.decode("utf-8", errors="replace").splitlines():
        cols = raw_line.split()
        if not cols:
            continue
        require(len(cols) >= 2, "unparseable systemctl list-unit-files output; refusing rollback")
        unit_file, state = cols[0], cols[1]
        require(unit_file in expected_unit_files, f"unexpected systemd unit file {unit_file}; refusing rollback")
        require(
            state == expected_unit_files[unit_file],
            f"systemd unit file {unit_file} is not in exact disabled/static state ({state}); refusing rollback",
        )

    lt = adapter.run_systemctl(["list-timers", "--all", "--no-legend", "--no-pager", "frontera*"])
    require(lt.returncode == 0 and not lt.stdout.strip(), "active or loaded frontera* timer detected; refusing rollback")

    lj = adapter.run_systemctl(["list-jobs", "--no-legend", "--no-pager"])
    require(lj.returncode == 0, "systemctl list-jobs failed; refusing rollback in unknown state")
    for line in lj.stdout.decode("utf-8", errors="replace").splitlines():
        require("frontera" not in line.lower(), "pending or active frontera* systemd job detected; refusing rollback")

    concrete = expected_concrete_units(side)
    allowed_concrete = {u["name"] for u in concrete}
    lu = adapter.run_systemctl(["list-units", "--all", "--no-legend", "--no-pager", "--plain", "frontera*"])
    require(lu.returncode == 0, "systemctl list-units failed; refusing rollback in unknown state")
    for raw_line in lu.stdout.decode("utf-8", errors="replace").splitlines():
        cols = raw_line.split()
        if not cols:
            continue
        require(len(cols) >= 4 and cols[0] in allowed_concrete, f"unexpected loaded systemd unit before rollback: {cols[0]}")
        require(
            cols[1] == "loaded" and cols[2] == "inactive" and cols[3] == "dead",
            f"systemd unit {cols[0]} is active, failed, or unknown; refusing rollback",
        )

    for spec in concrete:
        unit_name = spec["name"]
        res = adapter.run_systemctl([
            "show", unit_name,
            "--property=LoadState",
            "--property=ActiveState",
            "--property=SubState",
            "--property=UnitFileState",
            "--property=FragmentPath",
            "--property=DropInPaths",
            "--property=Names",
            "--property=MainPID",
        ])
        require(res.returncode == 0, f"systemctl show failed for {unit_name}; refusing rollback in unknown state")
        props = _parse_systemctl_show(res.stdout)
        load_state = props.get("LoadState", "")
        active_state = props.get("ActiveState", "")
        sub_state = props.get("SubState", "")
        unit_file_state = props.get("UnitFileState", "")
        fragment_path = props.get("FragmentPath", "")
        drop_ins = props.get("DropInPaths", "")
        names = props.get("Names", "")
        main_pid = props.get("MainPID", "0")

        require(main_pid in ("0", ""), f"unit {unit_name} has running MainPID; refusing rollback")
        require(drop_ins == "", f"unexpected drop-in on {unit_name}; refusing rollback")
        if load_state == "loaded":
            require(
                active_state == "inactive"
                and sub_state == "dead"
                and unit_file_state == spec["unit_file_state"]
                and fragment_path == spec["fragment"]
                and names == unit_name,
                f"unit {unit_name} is active, enabled, or modified; refusing rollback",
            )
        elif load_state == "not-found":
            require(
                active_state in ("inactive", "")
                and sub_state in ("dead", "")
                and unit_file_state == ""
                and fragment_path == ""
                and names in ("", unit_name),
                f"missing partial unit {unit_name} is in unexpected or active state; refusing rollback",
            )
        else:
            raise InstallError(f"unit {unit_name} is in unknown or error LoadState ({load_state}); refusing rollback")

    absent_units = (
        (["frontera-mplink.service"] if side == "gwlink" else ["frontera-gwlink.service", "frontera-gateway.service"])
        + list(ALL_PILOT_USER_UNITS)
    )
    for absent in absent_units:
        res = adapter.run_systemctl([
            "show", absent,
            "--property=LoadState",
            "--property=ActiveState",
            "--property=SubState",
            "--property=UnitFileState",
            "--property=FragmentPath",
            "--property=DropInPaths",
            "--property=MainPID",
        ])
        require(res.returncode == 0, f"systemctl show failed for {absent}; refusing rollback in unknown state")
        props = _parse_systemctl_show(res.stdout)
        require(
            props.get("LoadState") == "not-found"
            and props.get("ActiveState") in ("inactive", "")
            and props.get("SubState", "dead") in ("dead", "")
            and not props.get("FragmentPath")
            and not props.get("DropInPaths")
            and not props.get("UnitFileState")
            and props.get("MainPID", "0") in ("0", ""),
            f"opposite-side or pilot unit {absent} is present or active; refusing rollback",
        )

    extra_uids: set[int] = set()
    extra_gids: set[int] = set()
    for step in steps:
        done = step.get("done")
        if not done:
            continue
        if step["kind"] == "user":
            extra_uids.add(done["uid"])
            extra_gids.add(done["gid"])
        elif step["kind"] == "group":
            extra_gids.add(done["gid"])
    verify_local_pilot_retired_readonly(
        adapter,
        side,
        extra_uids=extra_uids,
        extra_gids=extra_gids,
    )


def _rollback_file_step(
    adapter: Any,
    side: str,
    step: dict[str, Any],
    removed: list[dict[str, Any]],
    preserved: list[dict[str, Any]],
    retained_uids: set[int],
    retained_gids: set[int],
    retained_account_names: set[str],
) -> bool:
    """Safely remove one journaled file ONLY with durable completion identity; return True if a systemd unit was removed."""
    begin = step["begin"]
    done = step["done"]
    path = begin["path"]
    parts = canonical_parts(path)
    is_unit = path.startswith(f"{SYSTEMD_DIR}/")
    expected_uid = begin["uid"]
    expected_gid = begin["gid"]
    expected_len = begin["length"]
    parent_dev = begin["parent_dev"]
    parent_ino = begin["parent_ino"]

    def retain_all(cur_uid: int | None = None, cur_gid: int | None = None) -> None:
        _record_retained_owner(retained_uids, retained_gids, cur_uid, cur_gid)
        _record_retained_owner(retained_uids, retained_gids, expected_uid, expected_gid)
        if is_unit:
            _record_retained_unit_accounts(retained_account_names, side, path)

    with ExitStack() as stack:
        try:
            parent_fd, check_parent = open_dir_chain(adapter, stack, parts[:-1], require_root_ancestors=True)
            p_info = adapter.fstat(parent_fd)
        except FileNotFoundError:
            return False
        except (OSError, InstallError):
            preserved.append({"kind": "file", "path": path, "reason": "unsafe or changed parent directory ancestry"})
            retain_all()
            return False

        if (p_info.st_dev, p_info.st_ino) != (parent_dev, parent_ino):
            preserved.append({"kind": "file", "path": path, "reason": "parent directory identity changed"})
            retain_all()
            return False

        try:
            cur = adapter.lstat(parent_fd, parts[-1])
        except FileNotFoundError:
            return False
        except OSError:
            preserved.append({"kind": "file", "path": path, "reason": "cannot stat file"})
            retain_all()
            return False

        # Never delete from intent alone (begin without durable done identity)
        if done is None:
            preserved.append({
                "kind": "file",
                "path": path,
                "reason": "file lacks durable exclusive-creation completion identity (begin-only)",
            })
            retain_all(cur.st_uid, cur.st_gid)
            return False

        if not stat.S_ISREG(cur.st_mode) or cur.st_nlink != 1:
            preserved.append({"kind": "file", "path": path, "reason": "entry is not an unaliased regular file"})
            retain_all(cur.st_uid, cur.st_gid)
            return False

        expected_state = _done_file_state(done)
        if file_state(cur) != expected_state:
            preserved.append({"kind": "file", "path": path, "reason": "file metadata or identity changed"})
            retain_all(cur.st_uid, cur.st_gid)
            return False

        # Rehash content to verify bytes are unchanged
        try:
            fd = adapter.open_file_read(parent_fd, parts[-1])
            try:
                if file_state(adapter.fstat(fd)) != expected_state:
                    raise InstallError("file changed while opening for rollback check")
                data = adapter.read_all_bounded(fd, max(expected_len, 1))
            finally:
                adapter.close_fd(fd)
        except (OSError, InstallError):
            preserved.append({"kind": "file", "path": path, "reason": "unable to rehash file before removal"})
            retain_all(cur.st_uid, cur.st_gid)
            return False
        if len(data) != expected_len or sha256_hex(data) != done["sha256"]:
            preserved.append({"kind": "file", "path": path, "reason": "file content digest changed"})
            retain_all(cur.st_uid, cur.st_gid)
            return False

        # Re-check binding right before unlink
        try:
            check_parent()
            recheck = adapter.lstat(parent_fd, parts[-1])
            if file_state(recheck) != file_state(cur):
                preserved.append({"kind": "file", "path": path, "reason": "file changed immediately before unlink"})
                retain_all(recheck.st_uid, recheck.st_gid)
                return False
            adapter.unlink(parent_fd, parts[-1])
            adapter.fsync_fd(parent_fd)
        except (OSError, InstallError):
            preserved.append({"kind": "file", "path": path, "reason": "failed to unlink verified file"})
            retain_all(cur.st_uid, cur.st_gid)
            return False

        removed.append({"kind": "file", "path": path})
        return is_unit


def _rollback_dir_step(
    adapter: Any,
    step: dict[str, Any],
    removed: list[dict[str, Any]],
    preserved: list[dict[str, Any]],
    retained_uids: set[int],
    retained_gids: set[int],
) -> None:
    begin = step["begin"]
    done = step["done"]
    path = begin["path"]
    parts = canonical_parts(path)
    expected_uid = begin["uid"]
    expected_gid = begin["gid"]
    parent_dev = begin["parent_dev"]
    parent_ino = begin["parent_ino"]

    def retain_all(cur_uid: int | None = None, cur_gid: int | None = None) -> None:
        _record_retained_owner(retained_uids, retained_gids, cur_uid, cur_gid)
        _record_retained_owner(retained_uids, retained_gids, expected_uid, expected_gid)

    with ExitStack() as stack:
        try:
            parent_fd, check_parent = open_dir_chain(adapter, stack, parts[:-1], require_root_ancestors=True)
            p_info = adapter.fstat(parent_fd)
        except FileNotFoundError:
            return
        except (OSError, InstallError):
            preserved.append({"kind": "dir", "path": path, "reason": "unsafe or changed parent directory ancestry"})
            retain_all()
            return

        if (p_info.st_dev, p_info.st_ino) != (parent_dev, parent_ino):
            preserved.append({"kind": "dir", "path": path, "reason": "parent directory identity changed"})
            retain_all()
            return

        try:
            cur = adapter.lstat(parent_fd, parts[-1])
        except FileNotFoundError:
            return
        except OSError:
            preserved.append({"kind": "dir", "path": path, "reason": "cannot stat directory"})
            retain_all()
            return

        # Never delete from intent alone (begin without durable done identity)
        if done is None:
            preserved.append({
                "kind": "dir",
                "path": path,
                "reason": "directory lacks durable exclusive-creation completion identity (begin-only)",
            })
            retain_all(cur.st_uid, cur.st_gid)
            return

        if not stat.S_ISDIR(cur.st_mode):
            preserved.append({"kind": "dir", "path": path, "reason": "entry is no longer a directory"})
            retain_all(cur.st_uid, cur.st_gid)
            return

        expected_id = _done_dir_identity(done)
        if dir_identity(cur) != expected_id:
            preserved.append({"kind": "dir", "path": path, "reason": "directory identity, owner, or mode changed"})
            retain_all(cur.st_uid, cur.st_gid)
            return

        try:
            dir_fd = adapter.open_dir(parent_fd, parts[-1])
            try:
                fd_info = adapter.fstat(dir_fd)
                if dir_identity(fd_info) != dir_identity(cur):
                    preserved.append({"kind": "dir", "path": path, "reason": "directory changed while opening"})
                    retain_all(cur.st_uid, cur.st_gid)
                    return
                entries = adapter.listdir(dir_fd)
                if entries:
                    preserved.append({"kind": "dir", "path": path, "reason": "directory not empty (preserved or unknown entries remain)"})
                    retain_all(cur.st_uid, cur.st_gid)
                    return
            finally:
                adapter.close_fd(dir_fd)
            check_parent()
            recheck = adapter.lstat(parent_fd, parts[-1])
            if dir_identity(recheck) != expected_id:
                preserved.append({"kind": "dir", "path": path, "reason": "directory changed immediately before removal"})
                retain_all(recheck.st_uid, recheck.st_gid)
                return
            adapter.rmdir(parent_fd, parts[-1])
            adapter.fsync_fd(parent_fd)
        except (OSError, InstallError):
            preserved.append({"kind": "dir", "path": path, "reason": "failed to remove verified empty directory"})
            retain_all(cur.st_uid, cur.st_gid)
            return

        removed.append({"kind": "dir", "path": path})


def _rollback_user_step(
    adapter: Any,
    step: dict[str, Any],
    removed: list[dict[str, Any]],
    preserved: list[dict[str, Any]],
    retained_uids: set[int],
    retained_gids: set[int],
    retained_account_names: set[str],
) -> None:
    begin = step["begin"]
    done = step["done"]
    name = begin["name"]
    passwd_by_name = {u.name: u for u in adapter.list_passwd()}
    if name not in passwd_by_name:
        return
    user = passwd_by_name[name]
    groups = adapter.list_groups()

    def retain_user_and_group() -> None:
        if user.uid > 0:
            retained_uids.add(user.uid)
        if user.gid > 0:
            retained_gids.add(user.gid)
        retained_account_names.add(name)
        retained_account_names.add(begin["group"])
        if done is not None and done["gid"] > 0:
            retained_gids.add(done["gid"])

    # Never delete from intent alone (begin without durable done identity)
    if done is None:
        preserved.append({
            "kind": "user",
            "name": name,
            "reason": "user lacks durable exclusive-creation completion identity (begin-only)",
        })
        retain_user_and_group()
        return

    if user.uid != done["uid"] or user.gid != done["gid"]:
        preserved.append({"kind": "user", "name": name, "reason": "user uid/gid changed"})
        retain_user_and_group()
        return
    if user.home != "/nonexistent" or user.shell != SYSTEM_NOLOGIN:
        preserved.append({"kind": "user", "name": name, "reason": "user home or shell modified"})
        retain_user_and_group()
        return
    if any(name in g.members for g in groups):
        preserved.append({"kind": "user", "name": name, "reason": "user has supplementary group memberships"})
        retain_user_and_group()
        return
    try:
        locked = adapter.is_account_locked(name)
    except (OSError, InstallError):
        preserved.append({"kind": "user", "name": name, "reason": "unable to verify user password lock status"})
        retain_user_and_group()
        return
    if locked is not True:
        preserved.append({"kind": "user", "name": name, "reason": "user password state modified"})
        retain_user_and_group()
        return
    if user.uid in retained_uids or user.gid in retained_gids or name in retained_account_names:
        preserved.append({"kind": "user", "name": name, "reason": "account still referenced by preserved paths or units"})
        retain_user_and_group()
        return
    procs = adapter.list_processes(target_uids=frozenset({user.uid}), target_gids=frozenset({user.gid}))
    if any(user.uid in p.uids or user.gid in p.gids for p in procs):
        preserved.append({"kind": "user", "name": name, "reason": "account has active running processes"})
        retain_user_and_group()
        return

    try:
        adapter.delete_user(name)
    except (OSError, InstallError):
        preserved.append({"kind": "user", "name": name, "reason": "userdel failed"})
        retain_user_and_group()
        return
    removed.append({"kind": "user", "name": name})


def _rollback_group_step(
    adapter: Any,
    step: dict[str, Any],
    removed: list[dict[str, Any]],
    preserved: list[dict[str, Any]],
    retained_gids: set[int],
    retained_account_names: set[str],
) -> None:
    begin = step["begin"]
    done = step["done"]
    name = begin["name"]
    groups = {g.name: g for g in adapter.list_groups()}
    if name not in groups:
        return
    group = groups[name]

    # Never delete from intent alone (begin without durable done identity)
    if done is None:
        preserved.append({
            "kind": "group",
            "name": name,
            "reason": "group lacks durable exclusive-creation completion identity (begin-only)",
        })
        if group.gid > 0:
            retained_gids.add(group.gid)
        retained_account_names.add(name)
        return

    if group.gid != done["gid"]:
        preserved.append({"kind": "group", "name": name, "reason": "group gid changed"})
        return
    if group.members:
        preserved.append({"kind": "group", "name": name, "reason": "group has supplementary members"})
        return
    if any(u.gid == group.gid for u in adapter.list_passwd()):
        preserved.append({"kind": "group", "name": name, "reason": "group is still primary group of an existing user"})
        return
    if group.gid in retained_gids or name in retained_account_names:
        preserved.append({"kind": "group", "name": name, "reason": "group still referenced by preserved paths, units, or users"})
        return
    procs = adapter.list_processes(target_gids=frozenset({group.gid}))
    if any(group.gid in p.gids for p in procs):
        preserved.append({"kind": "group", "name": name, "reason": "group has active running processes"})
        return

    try:
        adapter.delete_group(name)
    except (OSError, InstallError):
        preserved.append({"kind": "group", "name": name, "reason": "groupdel failed"})
        return
    removed.append({"kind": "group", "name": name})


def _verify_no_tracked_leftovers(
    adapter: Any,
    steps: list[dict[str, Any]],
    preserved: list[dict[str, Any]],
) -> None:
    """Confirm zero tracked files, directories, users, or groups remain before deleting the journal."""
    live_users = {u.name for u in adapter.list_passwd()}
    live_groups = {g.name for g in adapter.list_groups()}
    for step in steps:
        kind = step["kind"]
        begin = step["begin"]
        if kind == "file":
            if path_exists_lstat(adapter, begin["path"]):
                preserved.append({"kind": "file", "path": begin["path"], "reason": "tracked file still exists before journal deletion"})
        elif kind == "dir":
            if path_exists_lstat(adapter, begin["path"]):
                preserved.append({"kind": "dir", "path": begin["path"], "reason": "tracked directory still exists before journal deletion"})
        elif kind == "user":
            if begin["name"] in live_users:
                preserved.append({"kind": "user", "name": begin["name"], "reason": "tracked user still exists before journal deletion"})
        elif kind == "group":
            if begin["name"] in live_groups:
                preserved.append({"kind": "group", "name": begin["name"], "reason": "tracked group still exists before journal deletion"})


def _cleanup_journal_and_state_dirs(
    adapter: Any,
    header: dict[str, Any],
    j_info: StatInfo,
    removed: list[dict[str, Any]],
    preserved: list[dict[str, Any]],
) -> None:
    state_dirs = header.get("state_dirs")
    if type(state_dirs) is not list or len(state_dirs) != 2:
        preserved.append({"kind": "dir", "path": STATE_ROOT, "reason": "journal missing state_dirs metadata"})
        return

    # Verify /var/lib/frontera-v2 and /var/lib/frontera-v2/install contain no unknown entries BEFORE unlinking journal
    root_sd, inst_sd = state_dirs[0], state_dirs[1]
    j_parts = canonical_parts(JOURNAL_PATH)
    with ExitStack() as stack:
        try:
            root_fd, check_root = open_dir_chain(adapter, stack, canonical_parts(STATE_ROOT), require_root_ancestors=True)
            root_cur = adapter.fstat(root_fd)
            expected_root_id = _done_dir_identity(root_sd)
            if dir_identity(root_cur) != expected_root_id:
                preserved.append({"kind": "dir", "path": STATE_ROOT, "reason": "state root identity changed"})
                return
            if set(adapter.listdir(root_fd)) != {"install"}:
                preserved.append({"kind": "dir", "path": STATE_ROOT, "reason": "unknown entries present in /var/lib/frontera-v2"})
                return

            inst_fd = adapter.open_dir(root_fd, "install")
            stack.callback(adapter.close_fd, inst_fd)
            inst_cur = adapter.fstat(inst_fd)
            expected_inst_id = _done_dir_identity(inst_sd)
            if dir_identity(inst_cur) != expected_inst_id:
                preserved.append({"kind": "dir", "path": STATE_INSTALL_DIR, "reason": "state install dir identity changed"})
                return
            if set(adapter.listdir(inst_fd)) != {"journal.jsonl"}:
                preserved.append({
                    "kind": "dir",
                    "path": STATE_INSTALL_DIR,
                    "reason": "unknown entries present in /var/lib/frontera-v2/install",
                })
                return

            cur_j = adapter.lstat(inst_fd, j_parts[-1])
            if (
                file_state(cur_j) != file_state(j_info)
                or (cur_j.st_dev, cur_j.st_ino) != (header["journal_dev"], header["journal_ino"])
            ):
                preserved.append({"kind": "file", "path": JOURNAL_PATH, "reason": "journal changed during rollback"})
                return
            check_root()
            adapter.unlink(inst_fd, j_parts[-1])
            adapter.fsync_fd(inst_fd)
            removed.append({"kind": "file", "path": JOURNAL_PATH})
        except (OSError, InstallError):
            preserved.append({"kind": "file", "path": JOURNAL_PATH, "reason": "failed to verify or unlink journal"})
            return

    # Remove /var/lib/frontera-v2/install and /var/lib/frontera-v2 in reverse order if unchanged and empty
    for sd in reversed(state_dirs):
        synthetic_step = {
            "kind": "dir",
            "begin": {
                "path": sd["path"],
                "uid": sd["uid"],
                "gid": sd["gid"],
                "mode": sd["mode"],
                "parent_dev": sd["parent_dev"],
                "parent_ino": sd["parent_ino"],
            },
            "done": sd,
        }
        _rollback_dir_step(adapter, synthetic_step, removed, preserved, set(), set())


def do_rollback(adapter: Any, args: argparse.Namespace) -> dict[str, Any]:
    _, installer_sha256 = check_runtime_and_bootstrap(adapter, args)
    with ExitStack() as stack:
        acquire_host_lock(adapter, stack)
        header, steps, _, j_info = load_journal(
            adapter,
            expected_side=args.side,
            expected_hostname=args.hostname,
            expected_installer_sha256=installer_sha256,
        )

        # Verify exact disabled/inactive/no-jobs/no-processes state BEFORE any deletion
        _verify_rollback_safe_preconditions(adapter, args.side, steps)

        removed: list[dict[str, Any]] = []
        preserved: list[dict[str, Any]] = []
        retained_uids: set[int] = set()
        retained_gids: set[int] = set()
        retained_account_names: set[str] = set()
        need_daemon_reload = False
        daemon_reload_attempted = False
        daemon_reloaded = False

        # Strictly reverse journal steps:
        # receipt -> daemon_reload -> systemd units -> non-unit files -> (daemon-reload if needed) -> dirs -> users -> groups
        for step in reversed(steps):
            kind = step["kind"]
            if kind == "daemon_reload":
                need_daemon_reload = True
                continue
            if kind != "file" and need_daemon_reload and not daemon_reload_attempted:
                daemon_reload_attempted = True
                dr_res = adapter.run_systemctl(["daemon-reload"])
                if dr_res.returncode != 0:
                    preserved.append({"kind": "daemon_reload", "reason": "systemctl daemon-reload failed during rollback"})
                else:
                    daemon_reloaded = True
            if kind == "file":
                if _rollback_file_step(
                    adapter, args.side, step, removed, preserved,
                    retained_uids, retained_gids, retained_account_names,
                ):
                    need_daemon_reload = True
            elif kind == "dir":
                _rollback_dir_step(adapter, step, removed, preserved, retained_uids, retained_gids)
            elif kind == "user":
                _rollback_user_step(
                    adapter, step, removed, preserved,
                    retained_uids, retained_gids, retained_account_names,
                )
            elif kind == "group":
                _rollback_group_step(
                    adapter, step, removed, preserved,
                    retained_gids, retained_account_names,
                )

        if need_daemon_reload and not daemon_reload_attempted:
            daemon_reload_attempted = True
            dr_res = adapter.run_systemctl(["daemon-reload"])
            if dr_res.returncode != 0:
                preserved.append({"kind": "daemon_reload", "reason": "systemctl daemon-reload failed during rollback"})
            else:
                daemon_reloaded = True

        # Only remove journal and /var/lib/frontera-v2 state dirs when cleanup is 100% complete with zero tracked leftovers
        if not preserved:
            _verify_no_tracked_leftovers(adapter, steps, preserved)
        if not preserved:
            _cleanup_journal_and_state_dirs(adapter, header, j_info, removed, preserved)

    status = "rolled_back" if not preserved else "incomplete_rollback"
    return {
        "action": "rollback",
        "daemon_reloaded": daemon_reloaded,
        "hostname": args.hostname,
        "installer_sha256": installer_sha256,
        "preserved": preserved,
        "removed": removed,
        "side": args.side,
        "status": status,
    }


# ---------------------------------------------------------------------------
# CLI parser and entrypoint (no test switches or alternate root in CLI)
# ---------------------------------------------------------------------------

class StrictArgumentParser(argparse.ArgumentParser):
    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, allow_abbrev=False, **kwargs)

    def error(self, _message: str) -> None:
        self.exit(2, "FAIL invalid install_site arguments (see --help)\n")


class SingleValue(argparse.Action):
    def __call__(self, parser: argparse.ArgumentParser, namespace: argparse.Namespace, values: Any, option_string: str | None = None) -> None:
        if getattr(namespace, self.dest) is not None:
            parser.error("repeated option")
        setattr(namespace, self.dest, values)


class SingleFlag(argparse.Action):
    def __init__(self, option_strings: list[str], dest: str, **kwargs: Any) -> None:
        super().__init__(option_strings=option_strings, dest=dest, nargs=0, default=False, **kwargs)

    def __call__(self, parser: argparse.ArgumentParser, namespace: argparse.Namespace, values: Any, option_string: str | None = None) -> None:
        if getattr(namespace, self.dest, False):
            parser.error("repeated option")
        setattr(namespace, self.dest, True)


def build_parser() -> StrictArgumentParser:
    parser = StrictArgumentParser(prog="install_site.py", description=__doc__)
    subparsers = parser.add_subparsers(dest="action", required=True)

    pinned_input_options = (
        "program-zip",
        "program-zip-sha256",
        "prepared-dir",
        "prepared-manifest-sha256",
        "links",
        "links-sha256",
        "config",
        "config-sha256",
        "gateway-receipt",
        "gateway-receipt-sha256",
        "milepost-receipt",
        "milepost-receipt-sha256",
    )

    for action in ("plan", "install-disabled", "verify-disabled", "rollback"):
        cmd = subparsers.add_parser(action)
        cmd.add_argument("--side", choices=SIDES, required=True, action=SingleValue)
        cmd.add_argument("--hostname", required=True, action=SingleValue)
        if action in ("plan", "install-disabled"):
            cmd.add_argument("--confirm-relay-pilot-retired", action=SingleFlag)
            cmd.add_argument("--confirm-milepost-pilot-retired", action=SingleFlag)
            cmd.add_argument("--secret-file", default=None, action=SingleValue)
        if action in ("plan", "install-disabled", "verify-disabled"):
            for opt in pinned_input_options:
                cmd.add_argument("--" + opt, required=True, action=SingleValue)
    return parser


def execute(args: argparse.Namespace, adapter: Any) -> dict[str, Any]:
    if args.action == "plan":
        return do_plan(adapter, args)
    if args.action == "install-disabled":
        return do_install_disabled(adapter, args)
    if args.action == "verify-disabled":
        return do_verify_disabled(adapter, args)
    if args.action == "rollback":
        return do_rollback(adapter, args)
    raise InstallError("unknown action")


def _handle_sigterm(_signum: int, _frame: Any) -> None:
    raise InterruptedError("interrupted by SIGTERM")


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    signal.signal(signal.SIGTERM, _handle_sigterm)
    try:
        report = execute(args, LinuxOSAdapter())
    except InstallError as err:
        sys.stderr.write(f"FAIL {err}\n")
        return 1
    except (InterruptedError, KeyboardInterrupt):
        sys.stderr.write("FAIL operation interrupted\n")
        return 1
    except OSError:
        sys.stderr.write("FAIL host filesystem or OS operation error\n")
        return 1
    except Exception:
        sys.stderr.write("FAIL install_site could not complete safely\n")
        return 1

    print(json.dumps(report, sort_keys=True, separators=(",", ":")))
    if report.get("status") == "incomplete_rollback":
        sys.stderr.write("FAIL rollback incomplete; preserved unknown or modified entries remain\n")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
