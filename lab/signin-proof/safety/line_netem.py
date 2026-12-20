"""Linux only. This controller creates its OWN netns before any networking command.

Normally launched as namespace root by unshare -Ur. An administrator may
instead run a reviewed copy once via sudo. No viewer, test binary or build
runs as namespace root. Do not install this script setuid.
"""
import ctypes
import json
import os
from pathlib import Path
import select
import signal
import subprocess
import sys
import time


def private_network(viewer_udp=None):
    before = os.stat("/proc/self/ns/net")
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.unshare(0x40000000) != 0:  # CLONE_NEWNET
        raise OSError(ctypes.get_errno(), "cannot create private network namespace")
    if os.path.samestat(before, os.stat("/proc/self/ns/net")):
        raise RuntimeError("unchanged network namespace")
    names = [row.split(":")[0].strip() for row in Path("/proc/net/dev").read_text().splitlines()[2:]]
    if names != ["lo"]:
        raise RuntimeError("unexpected network interfaces")
    run("ip", "link", "set", "dev", "lo", "mtu", "1500", "up")
    run("ethtool", "-K", "lo", "tso", "off", "gso", "off", "gro", "off")
    run("tc", "qdisc", "add", "dev", "lo", "root", "handle", "1:", "prio", "bands", "3",
        "priomap", *(["0"] * 16))
    viewer_filters(viewer_udp)


def viewer_filters(viewer_udp=None):
    # Only the isolated fixture may supply the selected browser port.
    if viewer_udp is not None and (type(viewer_udp) is not int or not 49152 <= viewer_udp <= 65535):
        raise ValueError("expected ephemeral viewer UDP port")
    # No qdisc on host-to-relay traffic. Match the viewer port in both
    # directions, including TCP ACKs, renewals and HTTP progress.
    for i, field in enumerate(("sport", "dport")):
        change(i, 0, 0, 100000, "add")
        run("tc", "filter", "add", "dev", "lo", "parent", "1:", "protocol", "ip", "prio", str(i+1),
            "u32", "match", "ip", "protocol", "6", "0xff", "match", "ip", field, "28877", "0xffff",
            "flowid", "1:"+str(i+2))
        if viewer_udp is not None:
            # TCP uses the gateway port. Direct UDP uses the opposite end,
            # feeding the very same directional qdiscs, with no second pass.
            run("tc", "filter", "add", "dev", "lo", "parent", "1:", "protocol", "ip", "prio", str(i+3),
                "u32", "match", "ip", "protocol", "17", "0xff", "match", "ip", ("dport", "sport")[i],
                str(viewer_udp), "0xffff", "flowid", "1:"+str(i+2))


def run(*args):
    subprocess.run(args, check=True, stdout=sys.stderr, timeout=5)


def change(d, ms, probability, rate, action="change"):
    if not 0 <= ms <= 1000 or not 0 <= probability <= 1 or not 1 <= rate <= 100000:
        raise ValueError("invalid impairment")
    run("tc", "qdisc", action, "dev", "lo", "parent", "1:"+str(d+2), "handle", str(d+2)+"0:",
        "netem", "limit", "2000", "delay", f"{int(ms)}ms", "loss", "random",
        f"{float(probability)*100:.6f}%", "rate", f"{int(rate)}kbit")


def counters():
    values = json.loads(subprocess.check_output(["tc","-j","-s","qdisc","show","dev","lo"]))
    rows = {item["handle"]: item for item in values if item["kind"] == "netem"}
    return [[int(rows[h][key]) for key in ("packets", "drops")] for h in ("20:", "30:")]


def wait_until(at):
    time.sleep(max(0, at - time.monotonic()))


def apply(plan, start, child):
    epoch = time.monotonic() + start/1000 - time.time()
    previous = [None, None]
    late = 0
    for slot in plan["slots"]:
        due = epoch + slot["at"]/1000
        wait_until(due)
        if child.poll() is not None:
            break
        for d in (0, 1):
            # No synthetic RTO here. Linux TCP owns recovery and backoff.
            setting = slot["delay"][d], slot["loss"][d], plan["kbps"][d]
            if setting != previous[d]:
                change(d, *setting)
                previous[d] = setting
                late = max(late, round(1000 * (time.monotonic()-due)))
    if child.poll() is None:
        wait_until(epoch + plan["duration"]/1000)
    for d in (0, 1):
        change(d, 0, 0, 100000)
    return late


def main():
    if sys.platform != "linux" or os.geteuid() != 0:
        raise SystemExit("needs the private user namespace or the reviewed one-run admin launcher")
    sudo_ids = os.getenv("SUDO_UID"), os.getenv("SUDO_GID")
    os.environ.clear()
    os.environ["PATH"] = "/usr/sbin:/usr/bin:/sbin:/bin"
    directory, browser, uid, gid, how = sys.argv[1:]
    directory = Path(directory)
    if not directory.is_absolute() or not Path(browser).is_absolute() or int(uid) <= 0 or int(gid) <= 0:
        raise ValueError("absolute paths and non-root IDs required")
    plan = json.loads(sys.stdin.buffer.read(2 << 20))
    if plan["mode"] != "netem" or not 1000 <= plan["duration"] <= 600000:
        raise ValueError("expected lab plan")
    if how == "user":
        if sudo_ids != (None, None) or Path("/proc/self/uid_map").read_text().split() != ["0",uid,"1"]:
            raise ValueError("user mode requires an ordinary user's one-ID namespace")
        # Map back to the caller in a nested user namespace. No network
        # privileges in the parent netns. Chrome keeps its own sandbox.
        launch = ["unshare","--user","--map-user="+uid,"--map-group="+gid,"--"]
    elif how == "admin":
        if (uid, gid) != sudo_ids:
            raise ValueError("can only drop privileges back to the calling account")
        launch = ["setpriv","--reuid="+uid,"--regid="+gid,"--clear-groups","--"]
    else:
        raise ValueError("expected user or admin")
    private_network(plan.get("viewerUdp"))
    env = dict(PATH=os.environ["PATH"], HOME=str(directory), TMPDIR=str(directory), GOMAXPROCS="2",
               FRONTERA_INTEROP_HOST=str(directory/"line_peer"), FRONTERA_INTEROP_BROWSER=browser,
               FRONTERA_INTEROP_PAGE=str(directory/"page.js"), FRONTERA_LINE_PLAN=str(directory/"plan.json"),
               FRONTERA_LINE_RECORD=str(directory/"record.json"))
    child = subprocess.Popen(launch + [str(directory/"line.test"), "-test.run=^TestConsoleBrowser$",
                                      "-test.v", "-test.timeout=12m"], env=env, stdin=subprocess.DEVNULL,
                             stdout=subprocess.PIPE, start_new_session=True, bufsize=0)
    late = None
    try:
        deadline = time.monotonic() + 35
        while select.select([child.stdout], [], [], max(0, deadline-time.monotonic()))[0]:
            line = child.stdout.readline()
            if not line:
                break
            if line.startswith(b"NETEM_START "):
                start = int(line.split()[1])
                if abs(start - time.time()*1000) > 2000:
                    raise RuntimeError("bad test clock")
                late = apply(plan, start, child)
                break
            sys.stderr.buffer.write(line)
        else:
            raise RuntimeError("viewer startup timed out")
        tail, _ = child.communicate(timeout=50)
        sys.stderr.buffer.write(tail)
        if child.returncode or late is None:
            raise RuntimeError("test did not finish")
        stats = counters()
        if not all(n for n,_ in stats):
            raise RuntimeError("both netem filters must see traffic")
        print(json.dumps(dict(max_change_lag_ms=late, packets=[n for n,_ in stats],
                              dropped=[d for _,d in stats])))
    finally:
        if child.poll() is None:
            os.killpg(child.pid, signal.SIGTERM)
            try:
                child.wait(timeout=3)
            except subprocess.TimeoutExpired:
                os.killpg(child.pid, signal.SIGKILL)
                child.wait()
        # The anonymous namespace, its sole interface and all qdiscs
        # disappear with the last process. Never clean up a global qdisc.


if __name__ == "__main__":
    main()
