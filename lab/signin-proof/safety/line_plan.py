"""Translate the two ping observations into a common, version-independent test clock."""
from bisect import bisect_right
from math import ceil
from pathlib import Path
import argparse
import hashlib
import json
import random
import re

PROFILES = ("dec20", "dec19", "dec19-25", "dec19-37.5", "dec19-50")
RATES = {"normal": [100000, 20000], "4/1": [4000, 1000]}
SHARES = {"split": .5, "down": 1., "up": 0.}


def december20(text):
    # Only the summary survived. Fit the recorded seconds into 18 three-second
    # windows. Multiple misses in one second still occupy different probe slots.
    sent, lost, median, _, p95, worst = map(int, re.findall(r"\d+", text.splitlines()[0]))
    if (sent, lost, median, p95, worst) != (965, 41, 41, 355, 782):
        raise ValueError("wrong December 20 summary")
    groups = [[] for _ in range(18)]
    for minute, sec, number, rtt in re.findall(r"05:(\d+):(\d+)(?:x(\d+)| (\d+) ms)", text):
        second = 60 * (int(minute) - 44) + int(sec) - 40
        group = round((second - 1.5) / 13.5)
        groups[group].extend([int(rtt) if rtt else None] * int(number or 1))
    if sum(g.count(None) for g in groups) != lost or max(x for g in groups for x in g if x) != worst:
        raise ValueError("incomplete December 20 summary")
    # Fill unknown replies, retaining the measured median and nearest-rank p95.
    extra = sent - lost - ceil(.95 * (sent - lost)) - sum(bool(x) for g in groups for x in g)
    probes = []
    for i, events in enumerate(groups):
        count = round((i + 1) * sent / 18) - round(i * sent / 18)
        n = (i + 1) * extra // 18 - i * extra // 18
        burst = events + [360 + (i * 17 + j) % 40 for j in range(n)] + [p95]
        burst += [260, 171, 92, 295, 195, 110, 215, 121, 65, 49, 44, 42][:12-len(burst)]
        if len(burst) != 12:
            raise ValueError("too many probes for the burst")
        for j in range(count):
            ms = i * 13500 + round(j * 13500 / count)
            probes.append((ms, burst[j-16] if 16 <= j < 28 else (38, 41, 41, 41, 43)[j % 5]))
    return probes


def december19(text):
    # These are reply timestamps. Subtract RTT to reconstruct the send clock
    # and interpolate only the missing sequence numbers, not the received RTTs.
    rows = re.findall(r"\[([\d.]+)\].*?seq=(\d+).*?time=([\d.]+)", text)
    data = {int(seq): (float(at)*1000 - float(ms), float(ms)) for at, seq, ms in rows}
    if len(data) != 3257 or max(data) != 3311:
        raise ValueError("incomplete December 19 trace")
    points = []
    for seq in sorted(data):
        when, ms = data[seq]
        at = round(when - data[1][0])
        if points:
            delta = (at - prev) / (seq - last)
            points.extend((round(prev + j*delta), None) for j in range(1, seq-last))
        points.append((at, ms))
        last, prev = seq, at
    return points


def plan(folder, profile, seconds, direction="split", rate="normal", seed=61, mode="ordered",
         pipe=False, single=False, offset=None):
    if profile not in PROFILES or not 1 <= seconds <= 600:
        raise ValueError("bad profile or length")
    dec20 = profile == "dec20"
    path = Path(folder) / ("line-2026-12-20.txt" if dec20 else "laptop-line-2026-12-19.txt")
    source = path.read_bytes()
    probes = (december20 if dec20 else december19)(source.decode("utf-8-sig"))
    period = 13500 if dec20 else 64000
    duration = 1000 * seconds
    if offset is None:
        # Short trace slice includes the cluster from seq 1408 through 1437.
        offset = 0 if dec20 or seconds > 300 else (275000 if profile == "dec19" else 22000)
    if offset < 0 or (not dec20 and offset + duration > probes[-1][0]):
        raise ValueError("slice lies outside trace")
    if dec20:
        probes = [(at + shift, rtt) for shift in range(0, duration + offset, 243000) for at, rtt in probes]
    fraction = float(profile.split("-")[1])/100 if "-" in profile else None
    share = SHARES[direction]
    rng = random.Random(seed)
    windows = []
    # In the trace, the extended cluster starts at seq 1408, before the main spike.
    for i in range(1 + (duration + offset)//period):
        if dec20:
            a, b = 4000+i*period, 7000+i*period
        elif fraction is not None:
            a = 29900+i*period
            b = a + (5800 if i == 4 else 3400)
        else:
            if i >= 10:
                break
            start, end = [(150,166),(469,485),(788,803),(1106,1121),(1408,1437),
                          (1736,1752),(2055,2074),(2374,2390),(2692,2710),(3010,3026)][i]
            a, b = probes[start-1][0], probes[end-1][0]
        if a < offset + duration and b > offset:
            windows.append([a-offset, b-offset])
    slots, missed = [], []
    begin = bisect_right([t for t, _ in probes], offset) - 1
    for at, measured in probes[begin:]:
        t = max(0, at - offset)
        if t >= duration:
            break
        in_burst = any(a <= t < b for a, b in windows)
        # Stress variants replace the holes, never add loss on top of them.
        p = (fraction if in_burst else 0.) if fraction is not None else float(measured is None)
        # A ping observes one round trip, not independent p loss in each direction.
        if p == 1:
            down = (direction == "down" or (direction == "split" and len(windows) > 0 and
                    (sum(t >= a for a, _ in windows) % 2 == 1)))
            loss = [float(down), float(not down)]
        else:
            loss = [1-(1-p)**share, 1-(1-p)**(1-share)]
        rtt = round(measured or (355 if dec20 else 380))
        # The asymmetric cases assign all excess and loss to one direction.
        base = min(rtt, 41 if dec20 else 38)
        down_ms = round(base / 2 + (rtt-base)*share)
        slots.append(dict(at=t, delay=[down_ms, rtt-down_ms], loss=loss, retry=[0,0]))
        missed.append([rng.random() < risk for risk in loss])
    if fraction is not None:
        # Stratify the ordered line so even a two-burst run gets the requested
        # fraction (nearest probe). Use the same ranking at all severities.
        # Netem uses the independent per-direction probabilities above.
        for a, b in windows:
            group = [i for i, s in enumerate(slots) if a <= s["at"] < b]
            # Losses in the source tend to be adjacent. Rank pairs of probes
            # together, assigning each pair to a single direction.
            pairs = [group[j:j+2] for j in range(0,len(group),2)]
            rng.shuffle(pairs)
            group = [i for pair in pairs for i in pair]
            for rank, i in enumerate(group):
                lost = rank < round(len(group)*fraction)
                if rank % 2 == 0:
                    down = rng.random() < share
                missed[i] = [lost and down, lost and not down]
    times = [s["at"] for s in slots]
    for i, slot in enumerate(slots):
        if mode == "datagram":
            # A successful TCP retry can land in another slot. Keep the
            # original one-way delay for disposable traffic on the same link.
            slot["udpDelay"] = slot["delay"].copy()
        for d in (0,1):
            j, rto, wait = i, 250, 0
            while missed[j][d]:
                wait += rto
                rto = min(4000, rto*2)
                if slot["at"] + wait >= duration:
                    break
                j = bisect_right(times, slot["at"] + wait) - 1
            if wait:
                slot["retry"][d] = wait
                if mode in ("ordered", "datagram"):
                    slot["delay"][d] = slots[j]["delay"][d]  # successful retry
    return dict(profile=profile, seed=seed, offset=offset, duration=duration, cycle=period,
                source=hashlib.sha256(source).hexdigest(), mode=mode, direction=direction,
                kbps=RATES[rate], port="line-pipe" if pipe or mode=="netem" else "line",
                singleProcess=single, windows=windows, slots=slots)


def set_viewer_port(result, port):
    """A selected port belongs only to the isolated v3 netem fixture."""
    if port is None:
        return
    if (result.get("mode") != "netem" or result.get("payload") != "frontera_console_v3" or
            type(port) is not int or not 49152 <= port <= 65535):
        raise ValueError("expected selected ephemeral UDP port for v3 netem")
    result["viewerUdp"] = port


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("folder")
    parser.add_argument("profile", choices=PROFILES)
    parser.add_argument("seconds", type=int)
    parser.add_argument("output", type=Path)
    parser.add_argument("--seed", type=int, default=61)
    parser.add_argument("--rate", choices=RATES, default="normal")
    parser.add_argument("--direction", choices=SHARES, default="split")
    parser.add_argument("--offset", type=int, help="start ms within source")
    parser.add_argument("--mode", choices=("ordered","datagram","netem"), default="ordered")
    parser.add_argument("--payload", choices=("frontera_console_v2", "frontera_console_v3"))
    parser.add_argument("--viewer-udp", type=int, help="selected viewer socket in the isolated v3 netem fixture")
    parser.add_argument("--pipe", action="store_true")
    parser.add_argument("--single", action="store_true")
    parser.add_argument("--clean-line", action="store_true")
    parser.add_argument("--cut-at", type=int, default=0)
    parser.add_argument("--restore-at", type=int, default=0)
    parser.add_argument("--stop-at", type=int, default=0)
    args = vars(parser.parse_args())
    output = args.pop("output")
    payload = args.pop("payload")
    port = args.pop("viewer_udp")
    clean, cut = args.pop("clean_line"), args.pop("cut_at")
    restore = args.pop("restore_at")
    stop = args.pop("stop_at")
    result = plan(**args)
    if clean:
        result["windows"] = []
        result["cleanLine"] = True
        for s in result["slots"]:
            s.update(delay=[0,0], retry=[0,0], loss=[0,0], udpDelay=[0,0])
    if cut:
        if result["mode"] != "datagram" or not 0 < cut < result["duration"]:
            parser.error("cut requires a datagram run and a time inside the run")
        result["cutAt"] = cut
    if restore:
        if not 0 < cut < restore < result["duration"]:
            parser.error("restore requires a preceding cut within the run")
        result["restoreAt"] = restore
    if stop:
        if not 1000 <= stop <= result["duration"] - 8000:
            parser.error("keep the line active through the eight-second Stop observation")
        result["stopAt"] = stop
    if payload:
        result["payload"] = payload
    set_viewer_port(result, port)
    output.write_text(json.dumps(result, separators=(",",":")), encoding="utf-8")
