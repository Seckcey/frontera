"""Read the dedicated host route configuration after the gateway's no-launch check."""

from dataclasses import dataclass
import ipaddress
import json
import os
from pathlib import Path
import re
import runpy
import selectors
import signal
import stat
import subprocess
import sys
import time


TAILSCALE = "/usr/bin/tailscale"
STATUS = (TAILSCALE, "status", "--json")
SERVE_STATUS = (TAILSCALE, "serve", "status", "--json")
STATUS_LIMIT = 4 << 20
SERVE_LIMIT = 64 << 10


class RouteFailure(Exception):
    pass


def require(condition, reason):
    if not condition:
        raise RouteFailure(reason)


@dataclass(frozen=True)
class HostRoute:
    name: str
    port: int
    target: str
    relay_ip: str
    host_ip: str
    viewer_ip: str


def colocated_reader():
    path = Path(__file__).resolve().with_name("render_links.py")
    require(path.resolve(strict=True) == path and path.is_file(), "trusted pilot reader unavailable")
    return runpy.run_path(str(path))


def pilot_route(renderer, data):
    try:
        relay_ip, _, _ = renderer["pilot_binding"](data)
        _, profile = renderer["read_bind_json"](data)
    except (ValueError, RecursionError):
        raise RouteFailure("invalid private pilot profile") from None
    label = renderer["DNS_LABEL"].pattern
    origin = re.fullmatch(rf"https://({label}\.{label}\.ts\.net)(?::([1-9][0-9]{{0,4}}))?", profile["host_origin"])
    require(origin is not None, "invalid canonical host origin")
    port = int(origin[2]) if origin[2] is not None else 443
    require(port <= 65535 and origin[2] != "443", "invalid canonical host origin port")

    network = renderer["TAILNET"]
    addresses = (relay_ip, profile["host_ip"], profile["viewer_ip"])
    for value in addresses:
        try:
            ip = ipaddress.IPv4Address(value)
        except ValueError:
            raise RouteFailure("invalid private pilot role address") from None
        require(str(ip) == value and ip in network and ip not in (network.network_address, network.broadcast_address),
                "invalid private pilot role address")
    require(len(set(addresses)) == 3, "private pilot role addresses must be distinct")
    return HostRoute(origin[1], port, profile["host_signal_listen"], *addresses)


def open_tailscale():
    path = Path(TAILSCALE)
    require(path.resolve(strict=True) == path, "installed Tailscale executable unavailable")
    before = path.lstat()
    reason = "expected a root-owned local Tailscale executable"
    require(stat.S_ISREG(before.st_mode) and before.st_uid == 0 and not before.st_mode & 0o022
            and before.st_mode & 0o111, reason)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    try:
        after = os.fstat(fd)
        require(os.path.samestat(before, after) and after.st_uid == 0 and after.st_mode == before.st_mode, reason)
        return fd
    except BaseException:
        os.close(fd)
        raise


def run_status(argv, fd, limit):
    require(argv in (STATUS, SERVE_STATUS), "unexpected Tailscale command")
    deadline = time.monotonic() + 5
    process = subprocess.Popen(
        argv, executable=f"/proc/self/fd/{fd}", pass_fds=(fd,), start_new_session=True,
        cwd="/", env={"LANG": "C", "PATH": "/usr/bin:/bin"}, bufsize=0,
        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
    )
    data = bytearray()
    try:
        with selectors.DefaultSelector() as selector:
            selector.register(process.stdout, selectors.EVENT_READ)
            while True:
                left = deadline - time.monotonic()
                require(left > 0 and selector.select(left), "local Tailscale status timed out")
                chunk = os.read(process.stdout.fileno(), min(65536, limit - len(data) + 1))
                if not chunk:
                    break
                data.extend(chunk)
                require(len(data) <= limit, "local Tailscale status exceeded its limit")
        left = deadline - time.monotonic()
        require(left > 0 and process.wait(timeout=left) == 0, "local Tailscale status unavailable")
        return bytes(data)
    except subprocess.TimeoutExpired:
        raise RouteFailure("local Tailscale status timed out") from None
    finally:
        try:
            if process.poll() is None:
                try:
                    os.killpg(process.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                process.wait(timeout=1)
        finally:
            process.stdout.close()


def read_tailscale():
    fd = open_tailscale()
    try:
        return run_status(STATUS, fd, STATUS_LIMIT), run_status(SERVE_STATUS, fd, SERVE_LIMIT)
    finally:
        os.close(fd)


def status_json(renderer, raw):
    def reject_constant(_value):
        raise ValueError

    try:
        return json.loads(raw.decode("utf-8"), object_pairs_hook=renderer["unique_members"], parse_constant=reject_constant)
    except (ValueError, RecursionError):
        raise RouteFailure("invalid local Tailscale status JSON") from None


def check_identity(route, status):
    require(isinstance(status, dict) and status.get("BackendState") == "Running", "local Tailscale is not running")
    local = status.get("Self")
    tailnet = status.get("CurrentTailnet")
    require(isinstance(local, dict) and local.get("Online") is True and local.get("DNSName") == route.name + ".",
            "local Tailscale node does not match the host origin")
    require(isinstance(tailnet, dict) and tailnet.get("MagicDNSEnabled") is True, "the current tailnet has no enabled MagicDNS")
    domains = status.get("CertDomains")
    require(isinstance(domains, list) and all(isinstance(name, str) and name for name in domains)
            and len(set(domains)) == len(domains) and route.name in domains, "local certificate domain does not match")

    peers = status.get("Peer")
    require(isinstance(peers, dict), "local Tailscale peer status unavailable")
    wanted = {route.relay_ip, route.host_ip, route.viewer_ip}
    found = {}
    for node in (local, *peers.values()):
        require(isinstance(node, dict), "invalid Tailscale node status")
        addresses = node.get("TailscaleIPs")
        if addresses is None and node is not local:
            continue
        require(isinstance(addresses, list) and all(isinstance(ip, str) for ip in addresses), "invalid Tailscale node addresses")
        roles = [value for value in addresses if value in wanted]
        if node is local:
            require(roles == [route.relay_ip], "local Tailscale address does not match the relay")
        if not roles:
            continue
        require(len(roles) == 1 and roles[0] not in found, "ambiguous private pilot role address")
        node_id = node.get("ID")
        require(isinstance(node_id, str) and node_id and node.get("Online") is True
                and node_id not in found.values(), "private pilot roles require distinct online Tailscale nodes")
        found[roles[0]] = node_id
    require(set(found) == wanted, "a required private pilot peer is unavailable")


def route_result(mode, route, serve):
    if mode == "plan":
        require(isinstance(serve, dict) and not serve, "Tailscale Serve must be empty for a plan")
        return {"status": "serve-empty", "activation": "not-attempted",
                "argv": [TAILSCALE, "serve", f"--tls-terminated-tcp={route.port}", f"tcp://{route.target}"]}
    require(mode == "check", "expected plan or check")
    foreground = serve.get("Foreground") if isinstance(serve, dict) and serve.keys() == {"Foreground"} else None
    require(isinstance(foreground, dict) and len(foreground) == 1, "expected one foreground Serve session only")
    session, routes = next(iter(foreground.items()))
    expected = {"TCP": {str(route.port): {"TCPForward": route.target, "TerminateTLS": route.name}}}
    require(isinstance(session, str) and session and routes == expected, "foreground host route configuration differs")
    return {"status": "serve-foreground-matches", "activation": "not-attempted"}


def main():
    require(len(sys.argv) == 3 and sys.argv[1] in ("plan", "check"),
            "usage: python3 -I -B check_host_route.py plan|check /abs/pilot.json")
    require(sys.platform == "linux" and sys.version_info >= (3, 12) and os.geteuid() != 0
            and sys.flags.isolated and sys.dont_write_bytecode, "expected non-root Linux Python 3.12+ with -I -B")
    mode, path = sys.argv[1:]
    renderer = colocated_reader()
    try:
        data = renderer["read_bind_file"](path, renderer["PILOT_LIMIT"], protected=True)
    except (OSError, ValueError):
        raise RouteFailure("cannot read the protected pilot profile") from None
    route = pilot_route(renderer, data)
    status, serve = read_tailscale()
    check_identity(route, status_json(renderer, status))
    print(json.dumps(route_result(mode, route, status_json(renderer, serve)), separators=(",", ":")))


if __name__ == "__main__":
    try:
        main()
    except RouteFailure as error:
        sys.exit(f"FAIL {error}")
    except (Exception, KeyboardInterrupt):
        sys.exit("FAIL local host route configuration check unavailable")
