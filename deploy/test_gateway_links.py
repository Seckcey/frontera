"""Run the packaged gateway and real PHP bridge through disposable local links."""

import argparse
import importlib.util
import json
import os
import re
import select
import signal
import subprocess
import sys
import tempfile
import time
from contextlib import contextmanager
from pathlib import Path


ROLES = ("admin", "staff", "employee")
MAX_LINE = 256
PASS = b"PASS linked packaged gateway assets, private routes, staff and assigned proofs, one-use grants and pre-attachment Stop\n"


class TestFailure(Exception):
    pass


def check(condition, message):
    if not condition:
        raise TestFailure(message)


def check_environment():
    check(sys.flags.isolated and sys.dont_write_bytecode, "run with Python -I -B")
    check(sys.platform == "linux" and os.geteuid() != 0 and set(os.getresuid()) == {os.geteuid()},
          "expected a non-root Linux test owner")
    interfaces = [
        line.split(":", 1)[0].strip()
        for line in Path("/proc/self/net/dev").read_text(encoding="ascii").splitlines()
        if ":" in line
    ]
    temporary = Path("/tmp")
    check(interfaces == ["lo"] and temporary.resolve(strict=True) == temporary and temporary.is_dir(),
          "expected a loopback-only network namespace and local /tmp")


def checked_kit_file(path):
    check(path.is_absolute() and path.is_relative_to("/kit") and path.resolve(strict=True) == path and path.is_file(),
          "expected canonical test code under the trusted /kit directory")
    return path


def load_running_links(directory):
    path = checked_kit_file(directory / "links/test_links.py")
    spec = importlib.util.spec_from_file_location("frontera_local_links", path)
    check(spec is not None and spec.loader is not None, "could not load the local test links")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    check(callable(getattr(module, "running_links", None)), "the local link context is unavailable")
    return module.running_links


def read_line(stream, timeout):
    deadline = time.monotonic() + timeout
    line = bytearray()
    while b"\n" not in line:
        remaining = deadline - time.monotonic()
        check(len(line) < MAX_LINE and remaining > 0 and select.select([stream], [], [], remaining)[0],
              "PHP readiness or result exceeded its bound")
        chunk = os.read(stream.fileno(), MAX_LINE - len(line))
        check(chunk, "PHP exited before completing the link exchange")
        line.extend(chunk)
    check(line.endswith(b"\n") and line.count(b"\n") == 1, "unexpected data in the PHP link exchange")
    return bytes(line)


def checked_ports(ports):
    check(type(ports) is dict and set(ports) == set(ROLES), "expected exact admin, staff and employee port roles")
    values = list(ports.values())
    check(all(type(port) is int and 1024 <= port <= 65535 for port in values) and len(set(values)) == 3,
          "expected three distinct unprivileged loopback ports")
    return {role: ports[role] for role in ROLES}


def port_line(ports):
    return (json.dumps(ports, separators=(",", ":")) + "\n").encode("ascii")


def stop_group(process, sig):
    try:
        os.killpg(process.pid, sig)
    except ProcessLookupError:
        pass


@contextmanager
def php_smoke(script, release, sha256, bridge):
    process = subprocess.Popen(
        ["/usr/bin/php", str(script), str(release), sha256, str(bridge), "--links"],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
        bufsize=0, start_new_session=True, cwd="/tmp", env={"LANG": "C", "PATH": "/usr/bin:/bin"},
    )
    complete = False
    try:
        yield process
        complete = True
    finally:
        process.stdin.close()
        try:
            # EOF first allows PHP to run its own gateway and scratch cleanup.
            try:
                process.wait(timeout=6)
            except subprocess.TimeoutExpired:
                stop_group(process, signal.SIGTERM)
                try:
                    process.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    stop_group(process, signal.SIGKILL)
                    process.wait(timeout=2)
        finally:
            if not complete:
                stop_group(process, signal.SIGKILL)
            process.stdout.close()


def test_gateway_links(haproxy, release, sha256, bridge):
    check_environment()
    directory = checked_kit_file(Path(__file__)).parent
    script = checked_kit_file(directory / "test_gateway_milepost.php")
    bridge = checked_kit_file(bridge)
    check(haproxy.is_absolute(), "expected an absolute HAProxy executable")
    haproxy = haproxy.resolve(strict=True)
    check(haproxy.is_file() and os.access(haproxy, os.X_OK), "expected an executable HAProxy file")
    check(release.is_absolute() and re.fullmatch(r"[0-9a-f]{64}", sha256),
          "expected an absolute prepared release and the gateway SHA-256 pin")
    running_links = load_running_links(directory)
    with tempfile.TemporaryDirectory(prefix="frontera-gateway-links-", dir="/tmp") as scratch:
        with php_smoke(script, release, sha256, bridge) as process:
            line = read_line(process.stdout, 12)
            backends = checked_ports(json.loads(line))
            check(line == port_line(backends), "noncanonical PHP backend port map")
            with running_links(Path(scratch), haproxy, backends) as result:
                linked = checked_ports(result)
                check(not set(backends.values()) & set(linked.values()), "link ports overlap the Go gateway")
                response = port_line(linked)
                check(process.stdin.write(response) == len(response), "could not send the linked port map")
                process.stdin.close()
                check(read_line(process.stdout, 35) == PASS, "the linked PHP smoke did not complete its checks")
                check(process.wait(timeout=5) == 0, "the linked PHP smoke exited unsuccessfully")
                check(select.select([process.stdout], [], [], 1)[0] and os.read(process.stdout.fileno(), 1) == b"",
                      "unexpected trailing PHP smoke output")


class ArgumentParser(argparse.ArgumentParser):
    def error(self, _message):
        self.exit(2, "FAIL expected HAProxy, prepared release, gateway SHA-256 and bridge path (see --help)\n")


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("haproxy", type=Path)
    parser.add_argument("release", type=Path)
    parser.add_argument("gateway_sha256")
    parser.add_argument("bridge", type=Path)
    args = parser.parse_args()
    try:
        test_gateway_links(args.haproxy, args.release, args.gateway_sha256, args.bridge)
    except TestFailure as error:
        print(f"FAIL {error}", file=sys.stderr)
        return 1
    except (Exception, KeyboardInterrupt):
        print("FAIL isolated gateway link setup or smoke test", file=sys.stderr)
        return 1
    print(PASS.decode("ascii").strip())
    return 0


if __name__ == "__main__":
    sys.exit(main())
