"""No-listener rehearsal for a staged Linux gateway and its private links.

Usage: python3 -I -B test_gateway_staging.py RELEASE GATEWAY_SHA256 HAPROXY RELAY_IPV4
Supply canonical absolute paths to the prepared release and trusted HAProxy
binary. The relay IPv4 must actually be assigned to the local Tailscale adapter.
"""

from contextlib import contextmanager
import copy
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import runpy
import secrets
import stat
import subprocess
import sys
import tempfile


HERE = Path(__file__).resolve().parent
GO_PORTS = {"admin": 23031, "staff": 23032, "employee": 23033}
HOST_PORT = 23034
TAILNET = ipaddress.IPv4Network("100.64.0.0/10")
OK = b'{"ok":true,"activation":"not-attempted"}\n'
NO_RELAY = b'{"ok":false,"activation":"not-attempted","error":"relay-ip"}\n'


class StageFailure(Exception):
    pass


def require(condition):
    if not condition:
        raise ValueError


@contextmanager
def stage(name):
    try:
        yield
    except StageFailure:
        raise
    except Exception:
        raise StageFailure(name) from None


def canonical(path):
    return path.is_absolute() and path.resolve(strict=True) == path


def private_entry(path, mode, file_type):
    require(canonical(path))
    info = path.lstat()
    require(info.st_uid == os.geteuid() and stat.S_IFMT(info.st_mode) == file_type
            and stat.S_IMODE(info.st_mode) == mode)


def command(argv, root, *, loader=None, fd=None):
    env = {"PATH": "/usr/bin:/bin", "LANG": "C", "TMPDIR": str(root)}
    if loader is not None:
        env["LD_LIBRARY_PATH"] = str(loader)
    result = subprocess.run(
        argv, executable=f"/proc/self/fd/{fd}" if fd is not None else None,
        pass_fds=(fd,) if fd is not None else (), cwd=root, env=env, timeout=10,
        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
    )
    require(len(result.stdout) <= (64 << 10))
    return result


def write_json(path, value):
    path.write_text(json.dumps(value, separators=(",", ":")) + "\n", encoding="ascii")


def make_profile(root, relay):
    secret = root / "broker-secret"
    secret.write_text(secrets.token_hex(32) + "\n", encoding="ascii")
    viewer_ip, host_ip = [ip for ip in ("100.64.10.2", "100.64.10.3", "100.64.10.4") if ip != relay][:2]
    profile = root / "pilot.json"
    write_json(profile, {
        "admin_listen": f"127.0.0.1:{GO_PORTS['admin']}",
        "signal_listen": f"127.0.0.1:{GO_PORTS['staff']}",
        "viewer_origin": "https://staff.staging.invalid",
        "employee_signal_listen": f"127.0.0.1:{GO_PORTS['employee']}",
        "employee_origin": "https://employee.staging.invalid",
        "host_signal_listen": f"127.0.0.1:{HOST_PORT}",
        "host_origin": "https://example-host.fixture-tailnet.ts.net",
        "secret_file": str(secret),
        "scope": {"tenant_id": 11, "client_id": 23, "agent_id": 31, "staff_user_id": 42},
        "viewer_ip": viewer_ip,
        "host_ip": host_ip,
        "relay_ip": relay,
    })
    return profile


def check_links(root, haproxy, pilot, relay):
    with stage("synthetic-pki"):
        create_pki = runpy.run_path(str(HERE / "test_links.py"))["create_pki"]
        names, pins = create_pki(root)
    renderer = [sys.executable, "-I", "-B", str(HERE / "render_links.py")]
    with stage("links-bind"):
        blueprint = {f"{component}_tls_dir": str(root) for component in ("gateway", "milepost", "safeharbor")}
        blueprint["roles"] = {
            role: {"gateway_port": 24031 + i, "local_port": 25031 + i,
                   "server_name": names[role], "client_sha256": pins[role]}
            for i, role in enumerate(GO_PORTS)
        }
        source = root / "blueprint.json"
        write_json(source, blueprint)
        bound = command([*renderer, "bind", source, pilot], root)
        expected = copy.deepcopy(blueprint)
        expected["gateway_ip"] = relay
        for role, go_port in GO_PORTS.items():
            expected["roles"][role]["go_port"] = go_port
        require(bound.returncode == 0 and json.loads(bound.stdout) == expected)
        plan = root / "bound.json"
        plan.write_bytes(bound.stdout)
    with stage("links-recheck"):
        rechecked = command([*renderer, "bind", plan, pilot], root)
        require(rechecked.returncode == 0 and json.loads(rechecked.stdout) == expected)
    with stage("links-refusal"):
        mismatched = root / "mismatched.json"
        swapped = copy.deepcopy(expected)
        swapped["roles"]["admin"]["go_port"] = GO_PORTS["staff"]
        swapped["roles"]["staff"]["go_port"] = GO_PORTS["admin"]
        substituted = copy.deepcopy(expected)
        substituted["roles"]["employee"]["go_port"] = HOST_PORT
        for invalid in (swapped, substituted):
            write_json(mismatched, invalid)
            rejected = command([*renderer, "bind", mismatched, pilot], root)
            require(rejected.returncode != 0 and not rejected.stdout)
    for component in ("gateway", "milepost", "safeharbor"):
        with stage("render-" + component):
            rendered = command([*renderer, component, plan], root)
            require(rendered.returncode == 0 and rendered.stdout)
            config = root / f"{component}.cfg"
            config.write_bytes(rendered.stdout)
        with stage("haproxy-" + component):
            checked = command([haproxy, "-c", "-dW", "-f", config], root, loader=haproxy.parent)
            require(checked.returncode == 0)


def rehearsal():
    with stage("environment"):
        require(sys.platform == "linux" and sys.version_info >= (3, 12) and os.geteuid() != 0
                and sys.flags.isolated and sys.dont_write_bytecode
                and Path("/tmp").resolve() == Path("/tmp"))
    with stage("arguments"):
        require(len(sys.argv) == 5)
        release, pin, haproxy, relay = sys.argv[1:]
        release, haproxy = Path(release), Path(haproxy)
        address = ipaddress.IPv4Address(relay)
        require(re.fullmatch(r"[0-9a-f]{64}", pin) and str(address) == relay and address in TAILNET
                and address not in (TAILNET.network_address, TAILNET.broadcast_address))
    web = release / "web/dist"
    binary = release / "frontera"
    with stage("staged-inputs"):
        for directory in (release, release / "web", web):
            private_entry(directory, 0o700, stat.S_IFDIR)
        for asset in ("managed.js", "managed-relay.js", "managed.css"):
            private_entry(web / asset, 0o600, stat.S_IFREG)
        private_entry(binary, 0o700, stat.S_IFREG)
        # The dynamic loader treats these characters as separators or tokens.
        require(canonical(haproxy) and haproxy.is_file() and os.access(haproxy, os.X_OK)
                and not any(char in str(haproxy.parent) for char in ":;$"))
    with stage("gateway-pin"):
        fd = os.open(binary, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
        gateway = os.fdopen(fd, "rb")
    with gateway:
        with stage("gateway-pin"):
            info = os.fstat(fd)
            require(stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid()
                    and stat.S_IMODE(info.st_mode) == 0o700 and gateway.read(4) == b"\x7fELF")
            gateway.seek(0)
            require(hashlib.file_digest(gateway, "sha256").hexdigest() == pin)
        previous_umask = os.umask(0o077)
        try:
            with tempfile.TemporaryDirectory(dir="/tmp", prefix="frontera-staging-") as scratch:
                root = Path(scratch)
                with stage("synthetic-profile"):
                    pilot = make_profile(root, relay)
                check_links(root, haproxy, pilot, relay)
                with stage("gateway-dry-check"):
                    checked = command([binary, "-pilot-file", pilot, "-web", web], root, fd=fd)
                    if checked.returncode == 1 and checked.stdout == NO_RELAY:
                        raise StageFailure("gateway-relay-ip")
                    require(checked.returncode == 0 and checked.stdout == OK)
        finally:
            os.umask(previous_umask)


if __name__ == "__main__":
    try:
        rehearsal()
    except StageFailure as error:
        sys.exit(f"FAIL {error}")
    except KeyboardInterrupt:
        sys.exit("FAIL interrupted")
    except Exception:
        sys.exit("FAIL local-rehearsal")
    print("FRONTERA-GATEWAY-STAGING-OK")
