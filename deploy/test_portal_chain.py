"""Run the synthetic portal chain through Apache and the local HAProxy links."""

import argparse
from contextlib import contextmanager
import json
import os
from pathlib import Path
import runpy
import select
import signal
import socket
import subprocess
import sys
import tempfile
import time
from types import SimpleNamespace


ROLES = {"admin", "staff", "employee"}
LISTEN = b"FRONTERA-LISTEN "
MAX_LINE = 256
PASS = "PASS private portal chain through Apache and mutually authenticated loopback links"


class TestFailure(Exception):
    pass


def check(condition, message):
    if not condition:
        raise TestFailure(message)


def check_environment():
    check(sys.flags.isolated and sys.dont_write_bytecode, "run with Python -I -B")
    check(sys.platform == "linux" and sys.version_info >= (3, 12)
          and os.geteuid() != 0 and set(os.getresuid()) == {os.geteuid()},
          "expected non-root Linux Python 3.12+")
    interfaces = [line.split(":", 1)[0].strip()
                  for line in Path("/proc/self/net/dev").read_text(encoding="ascii").splitlines()[2:]]
    check(interfaces == ["lo"] and Path("/tmp").resolve(strict=True) == Path("/tmp"),
          "expected a disposable loopback-only network namespace and local /tmp")


def kit_file(path):
    check(path.is_absolute() and path.is_relative_to("/kit") and path.resolve(strict=True) == path and path.is_file(),
          "expected the reviewed fixture files mounted under /kit")
    return path


def local_input(path, *, executable=False):
    check(path.is_absolute(), "the fixture inputs require absolute paths")
    path = path.resolve(strict=True)
    if executable:
        check(path.is_file() and os.access(path, os.X_OK), "expected an executable lab fixture input")
    else:
        check(path.is_dir(), "expected a local lab fixture directory")
    return path


def checked_ports(ports):
    check(type(ports) is dict and ports.keys() == ROLES
          and all(type(port) is int and 1024 <= port <= 65535 for port in ports.values())
          and len(set(ports.values())) == len(ROLES), "expected three distinct loopback backend ports")
    return ports


def read_backends(line):
    check(line.startswith(LISTEN), "missing Go listener announcement")
    payload = line[len(LISTEN):-1]
    try:
        ports = checked_ports(json.loads(payload.decode("ascii")))
    except (UnicodeError, ValueError):
        raise TestFailure("invalid Go listener announcement") from None
    check(payload == json.dumps(ports, separators=(",", ":")).encode("ascii"),
          "Go listener announcement must contain one compact port map")
    return ports


def read_line(output, buffer, deadline):
    while b"\n" not in buffer:
        left = deadline - time.monotonic()
        check(left > 0 and len(buffer) < MAX_LINE and select.select([output], [], [], left)[0],
              "Go fixture output exceeded its time or size limit")
        part = os.read(output.fileno(), MAX_LINE - len(buffer))
        check(part, "Go fixture exited before completing the exchange")
        buffer.extend(part)
    end = buffer.index(b"\n") + 1
    line = bytes(buffer[:end])
    del buffer[:end]
    return line


def stop_group(child, signal_number):
    try:
        os.killpg(child.pid, signal_number)
    except ProcessLookupError:
        pass


@contextmanager
def go_test(binary, scratch, ca, web, port):
    environment = {
        "LANG": "C", "PATH": "/usr/bin:/bin", "TMPDIR": str(scratch),
        "FRONTERA_PORTAL_CHAIN": "1", "FRONTERA_PORTAL_PORT": str(port),
        "FRONTERA_PORTAL_CA": str(ca), "FRONTERA_PORTAL_WEB": str(web),
    }
    child = subprocess.Popen(
        [str(binary), "-test.run=^TestPilotPortalChain$", "-test.count=1", "-test.timeout=60s"],
        cwd=scratch, env=environment, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL, bufsize=0, start_new_session=True,
    )
    try:
        yield child
    finally:
        child.stdin.close()
        try:
            try:
                child.wait(timeout=2)
            except subprocess.TimeoutExpired:
                stop_group(child, signal.SIGTERM)
                try:
                    child.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    stop_group(child, signal.SIGKILL)
                    child.wait(timeout=2)
        finally:
            child.stdout.close()


def check_portal_boundaries(apache, tls, port):
    portals = apache["PORTALS"]
    request = apache["http_request"]
    for role, host in portals.items():
        for target in apache["SENTINELS"]:
            status, _, body = request(tls, port, host, "GET", target)
            check(status == 200 and body == f"{role} portal {target}".encode("ascii"),
                  "a normal portal route did not reach its local sentinel")
        other = next(name for name in portals.values() if name != host)
        headers = apache["ws_headers"](f"https://{other}:{port}")
        status, _, _ = request(tls, port, host, "GET", apache["WS_PATH"], headers)
        check(status == 403, "the portal did not reject a crossed WebSocket origin")


def finish_exchange(child, buffer, admin, deadline):
    check(child.poll() is None and not buffer and not select.select([child.stdout], [], [], 0)[0],
          "Go fixture wrote unexpected output before the admin link")
    line = f"{admin}\n".encode("ascii")
    check(child.stdin.write(line) == len(line), "could not send the admin link port")
    child.stdin.close()
    check(read_line(child.stdout, buffer, deadline) == b"FRONTERA-CHAIN-OK\n", "Go fixture did not complete the portal chain")
    check(read_line(child.stdout, buffer, deadline) == b"PASS\n", "Go test did not pass")
    check(child.wait(timeout=max(0, deadline - time.monotonic())) == 0, "Go test did not exit successfully")
    check(not buffer and select.select([child.stdout], [], [], 1)[0] and os.read(child.stdout.fileno(), 1) == b"",
          "unexpected trailing Go fixture output")


def test_chain(haproxy, apache_binary, modules, binary, web):
    check_environment()
    haproxy, apache_binary, binary = (local_input(path, executable=True) for path in (haproxy, apache_binary, binary))
    modules, web = (local_input(path) for path in (modules, web))
    directory = kit_file(Path(__file__)).parent
    links = runpy.run_path(str(kit_file(directory / "links/test_links.py")))
    apache = runpy.run_path(str(kit_file(directory / "apache/test_portal.py")))
    include = kit_file(directory / "apache/frontera-portal.conf")
    check(not any(character in '"\\' or ord(character) < 32 for character in str(modules) + str(include)),
          "Apache fixture paths cannot contain configuration delimiters")
    os.umask(0o077)
    with tempfile.TemporaryDirectory(prefix="frontera-portal-chain-", dir="/tmp") as temporary:
        scratch = Path(temporary)
        link_root, apache_root = scratch / "links", scratch / "apache"
        link_root.mkdir(0o700)
        apache_root.mkdir(0o700)
        tls, _ = apache["tls_pair"](apache_root)
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as reservation:
            reservation.bind(("127.0.0.1", 0))
            port = reservation.getsockname()[1]
            deadline = time.monotonic() + 63
            with go_test(binary, scratch, apache_root / "ca.pem", web, port) as child:
                buffer = bytearray()
                backends = read_backends(read_line(child.stdout, buffer, min(deadline, time.monotonic() + 10)))
                check(port not in backends.values(), "Go backend overlaps the reserved Apache port")
                with links["running_links"](link_root, haproxy, backends) as result:
                    check(child.poll() is None and time.monotonic() < deadline, "Go test ended before Apache startup")
                    linked = checked_ports(result)
                    check(port not in linked.values() and not set(linked.values()) & set(backends.values()),
                          "Apache, Go and local link ports must be disjoint")
                    gateways = {role: SimpleNamespace(server_port=linked[role]) for role in apache["PORTALS"]}
                    conf = apache["apache_config"](apache_root, modules, include, port, gateways)
                    reservation.close()
                    with apache["apache_run"](apache_binary, conf, apache_root, tls, port):
                        check_portal_boundaries(apache, tls, port)
                        finish_exchange(child, buffer, linked["admin"], deadline)


class ArgumentParser(argparse.ArgumentParser):
    def error(self, _message):
        self.exit(2, "FAIL expected five absolute fixture inputs (see --help)\n")


def main():
    parser = ArgumentParser(prog="test_portal_chain.py", description=__doc__)
    for name in ("haproxy", "apache2", "apache_modules", "server_test", "web_dist"):
        parser.add_argument(name, type=Path)
    args = parser.parse_args()
    try:
        test_chain(args.haproxy, args.apache2, args.apache_modules, args.server_test, args.web_dist)
    except TestFailure as error:
        print(f"FAIL {error}", file=sys.stderr)
        return 1
    except (Exception, KeyboardInterrupt):
        print("FAIL isolated portal chain setup, execution or cleanup", file=sys.stderr)
        return 1
    print(PASS)
    return 0


if __name__ == "__main__":
    sys.exit(main())
