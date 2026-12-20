"""Reduce an observed test run to one stable JSON line. No payloads or keystrokes."""
import argparse
import hashlib
import json
import math
from pathlib import Path

FRESH_MS = 350
SIGNED = "ended signed confirmed stop_confirmed"


def union(intervals):
    out = []
    for a, b in sorted(intervals, key=lambda pair: pair[0]):
        if b <= a:
            continue
        if out and a <= out[-1][1]:
            out[-1][1] = max(out[-1][1], b)
        else:
            out.append([a, b])
    return out


def spans(edges, start, end, initial, include):
    """Convert state changes to disjoint half-open intervals in the measured window."""
    result = []
    last, state = 0, initial
    for ts, new in [*edges, [start + end, initial]]:
        t = min(end, max(0, ts - start))
        if include(state):
            result.append([last, t])
        last, state = t, new
    return union(result)


def length(intervals):
    return sum(b-a for a, b in intervals)


def percentile(values):
    return sorted(values)[math.ceil(.95*len(values))-1] if values else None


def motion_times(paints, covers, start, end, cycle):
    # A changing picture is fresh only until 350 ms after its *source*
    # timestamp. A new ACK for an old image buys no extra time. Covers hide
    # even a fresh picture. Never charge the resting half for missing motion.
    fresh = []
    previous = -1
    for ts, mark in paints:
        if mark < previous or mark > max(0, ts-start) + 50:
            raise ValueError("unreadable or reversed canvas timecode")
        previous = mark
        fresh.append((max(ts-start, 0), min(mark+FRESH_MS, end)))
    good = union(fresh)
    unavailable = union([*covers, *zip([0]+[b for _, b in good], [a for a, _ in good]+[end])])
    moving = [(a, min(a+cycle, end)) for a in range(0, end, cycle*2)]
    gaps = union((max(a, lo), min(b, hi)) for a, b in unavailable for lo, hi in moving)
    return length(moving), length(gaps)


def routes(view):
    # Open is the viewer's actual selection. Never infer it from the profile,
    # an offer, probes, or whether the line happened to carry UDP.
    previous, selected, fallbacks = -1, [], 0
    for ts, route in view.get("routes", []):
        if type(ts) is not int or not 0 <= ts <= view["until"] or ts < previous or route not in ("WSS", "Direct"):
            raise ValueError("invalid viewer route")
        if not selected and route != "WSS":
            raise ValueError("missing initial WSS")
        previous = ts
        if not selected or selected[-1] != route:
            fallbacks += int(bool(selected) and route == "WSS")
            selected.append(route)
    return dict(selected=selected or ["unknown"], direct="Direct" in selected, fallback_count=fallbacks)


def check_udp(plan, record, route, direct_ms):
    """Retain failed observations, but never credit them to Direct."""
    if plan["mode"] != "datagram":
        return None
    udp = record.get("UDP") or {}
    ice = record["Viewer"].get("rtc") or {}
    packets = udp.get("Packets", [])
    errors = []
    attempts = 2 if plan.get("restoreAt") else 1
    legs = ice.get("legs", [])
    if (ice.get("created") != attempts or ice.get("signalled") != attempts or ice.get("unexpected") != 0 or
            ice.get("channels") != 3*attempts or ice.get("pair") != "srflx/host" or
            [ice.get("remote"), ice.get("local")] != udp.get("Ports") or
            ice.get("selected", 0) < 2 or ice.get("sent", 0) <= ice.get("firstSent", 0) or
            ice.get("received", 0) <= ice.get("firstReceived", 0) or
            record["Host"].count("line-pair") != attempts or record["Host"].count("line-probe") < 2*attempts):
        errors.append("unverified selected pair or probes")
    # The viewer reports before Stop. Every previous connection must be closed.
    if (attempts == 2 or "legs" in ice) and (len(legs) != attempts or
            any(l["samples"] < 2 or min(l["sent"], l["received"]) <= 0 for l in legs) or
            any(not l["closed"] for l in legs[:-1])):
        errors.append("missing traffic or closure on selected pair")
    if (udp.get("Wrong") != 0 or not udp.get("Stun") or len(packets) != 2 or
            any(not p["Submitted"] or not p["Delivered"] or not p["WireBytes"] or p["Overflow"] or
                p["Submitted"] != p["Delivered"]+p["Dropped"]+p["Expired"] for p in packets)):
        errors.append("unverified line")
    if any(max(s["loss"]) > 0 for s in plan["slots"]) and not any(p["Dropped"] for p in packets):
        errors.append("no observed loss")
    cut = bool(plan.get("cutAt"))
    if (not direct_ms or route["fallback_count"] != int(cut) or bool(udp.get("Cut")) != cut or
            (attempts == 2 and route["selected"] != ["WSS", "Direct", "WSS", "Direct"]) or
            (not cut and direct_ms != plan["duration"])):
        errors.append("wrong route or fallback")
    return dict(accepted=not errors, errors=errors, packets=packets, reordered=udp.get("Reordered"),
                cut=udp.get("Cut"), pair=ice.get("pair"), selected_samples=ice.get("selected"),
                sent_delta=ice.get("sent",0)-ice.get("firstSent",0),
                received_delta=ice.get("received",0)-ice.get("firstReceived",0))


def count(plan, record, version, revision, browser):
    # For Stop faults the extra scheduled tail carries the actual exchange.
    if plan.get("stopAt"):
        plan = dict(plan, duration=plan["stopAt"])
    payload = plan.get("payload", "frontera_console_v2")
    if payload not in ("frontera_console_v2", "frontera_console_v3"):
        raise ValueError("unknown line payload")
    start = record["Start"]
    view = record["Viewer"]
    host = record["Host"]
    route = routes(view)
    if route["direct"] and payload != "frontera_console_v3":
        raise ValueError("direct on a legacy session")
    if route["selected"] == ["unknown"]:
        route["outcome"] = "unknown"
    elif route["fallback_count"]:
        route["outcome"] = "fallback"
    else:
        route["outcome"] = "direct" if route["direct"] else "WSS only"
    if not start or view["fault"] or not view["paints"]:
        raise ValueError("no usable desktop window")
    if not host or host[-1] != "finished" or not any(w.startswith("ended ") for w in host):
        raise ValueError("missing host accounting")
    stop = view["stopping"]
    end = min(plan["duration"], view["until"] - start)
    if end <= 0:
        raise ValueError("ended before the first observation")
    clean = record["End"] == SIGNED and SIGNED in host and "account complete" in host
    completed = stop and end == plan["duration"]
    direct_ms = length(spans(view.get("routes", []), start, end, "WSS", lambda s: s == "Direct"))
    udp = check_udp(plan, record, route, direct_ms)
    keys = view["keys"]
    delivered = set()
    clean_deliveries = set()
    previous = -1
    stale = repeated = 0
    pauses = [[int(fields[1]), fields[2] == "1"] for fields in map(str.split,host) if fields[0]=="pause"]
    blocked = spans(view["controls"], start, end, False, lambda live: not live)
    # Continue watching the host while the final inputs drain.
    through_stop = max([view["until"], *[int(s.split()[2]) for s in host if s.startswith("key ")]])+1
    host_pauses = spans(pauses, start, through_stop-start, False, bool)
    for word in host:
        fields = word.split()
        if fields[0] != "key":
            continue
        idx, when, wrong = map(int, fields[1:])
        duplicate = idx in delivered
        repeated += int(duplicate)
        if idx < 0 or idx >= len(keys) or not keys[idx][1]:
            stale += 1
            continue
        # Independent cross-check against the actual attempt, even after the
        # last scheduled key. The Windows observer also checks signed picture
        # age, stamp, frame identity and the local dispatch deadline.
        fired = keys[idx][0]
        age = when - fired
        during_pause = any(a <= fired-start < b for a,b in blocked)
        crossed = any(fired-start < a <= when-start or a <= when-start < b for a,b in host_pauses)
        invalid = bool(wrong) or during_pause or crossed or age >= 1000 or age < -10 or (not duplicate and idx < previous)
        stale += int(invalid)
        if not invalid and not duplicate:
            clean_deliveries.add(idx)
        previous = max(previous, idx)
        delivered.add(idx)
    if completed and (not delivered or len(keys) < end//250-1):
        raise ValueError("keyboard observation missing or test driver starved")
    if completed and payload == "frontera_console_v3":
        # Each uninterrupted selection must deliver a visible picture and a
        # successful action. A pre-measurement bootstrap is not a measured leg.
        legs = []
        for ts, name in view.get("routes", []):
            if not legs or legs[-1][1] != name:
                legs.append((ts, name))
        if not legs or (plan.get("viewerUdp") is not None and not route["direct"]):
            raise ValueError("missing route evidence")
        for i, (ts, name) in enumerate(legs):
            lo = max(start, ts)
            hi = min(start+end, legs[i+1][0] if i+1 < len(legs) else start+end)
            if lo < hi and (not any(lo <= t < hi for t, _ in view["paints"]) or
                            not any(lo <= keys[j][0] < hi for j in clean_deliveries)):
                raise ValueError("incomplete paint or input evidence on " + name)
    looks = view["looks"]
    def visual(select):
        return spans(looks, start, end, "live", select)
    cover = visual(lambda s: s == "covered")
    veil = visual(lambda s: s == "slow")
    message = visual(lambda s: s == "paused")
    warning = union(veil + message)
    interrupted = union(cover + warning)
    suspended = spans(pauses, start, end, False, bool)
    moving, missed = motion_times(view["paints"], cover, start, end, plan["cycle"])
    post = []
    for a, b in interrupted:
        overlaps = [finish for begin, finish in plan["windows"] if begin < b and finish > a]
        if overlaps:
            post.append(max(0, b - max(overlaps)))
    raw = dict(session_ends=int(not stop), full_covers=len(cover), veils_or_messages=len(warning),
               motion_missing_ms=missed, control_unavailable_ms=length(union(blocked+suspended)),
               keys_refused=len(keys)-len(delivered), stale=stale, repeated=repeated)
    slots = plan["slots"]
    fingerprint = hashlib.sha256(json.dumps(slots, separators=(",",":"), sort_keys=True).encode()).hexdigest()
    # Never turn a truncated session into a fictitious ten-minute observation.
    # Replaying the exceptional trace cut as if it occurred every two minutes
    # would over-weight that one cluster. Supply only the observations there.
    exceptional_cut = end < 600000 and any(
        b-a >= 5700 and a < end for a, b in plan["windows"])
    balanced = end == 600000 or (end >= 2*plan["cycle"] and end % (2*plan["cycle"]) == 0)
    comparable = completed and not exceptional_cut and balanced
    omitted = "ended early" if not completed else "exceptional slice" if exceptional_cut else "partial cycle"
    rates = {k:round(v*600000/end, 2) for k,v in raw.items()} if comparable else None
    return dict(schema="frontera-line-v1", route=route, payload=payload, version=version, revision=revision, browser=browser,
                profile=plan["profile"], mode=plan["mode"], seed=plan["seed"],
                direction=plan["direction"], kbps=plan["kbps"], offset_ms=plan["offset"],
                trace_sha256=plan["source"], schedule_sha256=fingerprint, start_ms=start,
                host="linux-stand-in" if plan["mode"] == "netem" else "windows-interop",
                host_sockets="go" if plan["port"]=="line-pipe" else "winhttp",
                chrome_single_process=plan["singleProcess"], planned_ms=plan["duration"],
                observed_ms=end, moving_ms=moving, fresh_limit_ms=FRESH_MS,
                bursts=sum(a < end for a, _ in plan["windows"]),
                retry_slots=[sum(s["retry"][i] > 0 for s in slots) for i in (0,1)] if plan["mode"]=="ordered" else None,
                raw=raw, direct_ms=direct_ms, direct_percent=round(100*direct_ms/end, 2), udp_check=udp,
                clean_line=bool(plan.get("cleanLine")), cut_at_ms=plan.get("cutAt"), restore_at_ms=plan.get("restoreAt"),
                stop_at_ms=plan.get("stopAt"),
                per_600s=rates, scaled=comparable and end!=600000,
                rate_omitted=None if comparable else omitted,
                attempted=len(keys), keyboard_deliveries=len(delivered),
                viewer_refused=sum(not sent for _, sent in keys),
                sent_without_delivery=sum(sent for _, sent in keys)-len(delivered),
                paints=sum(start <= t < start+end for t, _ in view["paints"]),
                veils=len(veil), pause_messages=len(message), interruptions=len(interrupted),
                cover_ms=length(cover), warning_ms=length(warning), viewer_blocked_ms=length(blocked),
                host_suspended_ms=length(suspended), interruption_p95_ms=percentile([b-a for a,b in interrupted]),
                after_burst_p95_ms=percentile(post), stop_confirmed=clean,
                viewer_end=record["End"], host_end=next(w for w in host if w.startswith("ended ")),
                input_ok=not (stale or repeated))


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("plan", type=Path)
    cli.add_argument("record", type=Path)
    cli.add_argument("version")
    cli.add_argument("revision")
    cli.add_argument("browser")
    cli.add_argument("--netem", type=Path)
    args = cli.parse_args()
    result = count(json.loads(args.plan.read_bytes()), json.loads(args.record.read_bytes()),
                   args.version, args.revision, args.browser)
    if result["mode"] == "netem":
        if not args.netem:
            raise ValueError("missing kernel counters")
        result["netem"] = json.loads(args.netem.read_bytes())
    print(json.dumps(result, separators=(",",":")))
    if args.netem and not sum(result["netem"]["dropped"]):
        raise SystemExit("no kernel drops recorded")
    if result["udp_check"] and not result["udp_check"]["accepted"]:
        raise SystemExit("UDP rejected: " + ", ".join(result["udp_check"]["errors"]))
    if not result["input_ok"] or not result["stop_confirmed"] or result["raw"]["session_ends"]:
        raise SystemExit(1)
