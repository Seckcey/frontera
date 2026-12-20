"""Offline checks. Set LINE_TRACES to also exercise the two private input files."""
import os
from pathlib import Path
import statistics
import unittest
from unittest.mock import patch

import line_count
import line_netem
import line_plan


class Measurements(unittest.TestCase):
    def setUp(self):
        self.plan = dict(profile="dec20", cycle=2000, duration=4000, slots=[], source="fixture",
                         windows=[[1000, 1700]], direction="split", mode="ordered", port="line",
                         singleProcess=False, seed=61, kbps=[4000, 1000], offset=0)
        self.record = dict(Start=10000, End=line_count.SIGNED, Host=["account complete",line_count.SIGNED,"finished"],
                           Viewer=dict(stopping=True, until=16000, fault="", keys=[[10000+250*i, i!=3] for i in range(16)],
                           paints=[[10000,0],[10500,500],[12000,2000],[13000,2000]],
                           looks=[[11000,"slow"],[11200,"covered"],[11800,"live"],[12500,"paused"],[12600,"live"]],
                           controls=[[10000,True],[11000,False],[11750,True]]))
        self.record["Host"][:0] = ["key 0 10052 0", "key 1 10275 0","pause 11500 1","pause 12100 0"]

    def reduce(self):
        return line_count.count(self.plan,self.record,"unit","fixture","fixture")

    def test_partitions(self):
        row = self.reduce()
        self.assertEqual(row["raw"], dict(session_ends=0,full_covers=1,veils_or_messages=2,
                         motion_missing_ms=1300,control_unavailable_ms=1100,keys_refused=14,stale=0,repeated=0))
        self.assertEqual((row["viewer_refused"],row["sent_without_delivery"]),(1,13))
        self.assertEqual(row["per_600s"]["full_covers"],150)
        self.assertEqual(row["after_burst_p95_ms"],100)

    def test_stale_duplicate_and_early_end(self):
        self.record["Host"][:0] = ["key 0 11001 0","key 1 10270 1"]
        self.record["Viewer"].update(stopping=False, until=13000)
        self.record["End"] = "ended unsigned unconfirmed lane_dropped"
        row = self.reduce()
        self.assertEqual((row["raw"]["stale"],row["raw"]["repeated"],row["raw"]["session_ends"]),(2,2,1))
        self.assertFalse(row["input_ok"] or row["stop_confirmed"])
        self.assertIsNone(row["per_600s"])

    def test_motion_uses_source_not_ack(self):
        self.assertEqual(line_count.motion_times([[500,0],[1000,0]],[],0,3000,1500),(1500,1500))
        self.assertEqual(line_count.motion_times([[20,0],[220,200]],[[100,200]],0,500,500),(500,120))
        with self.assertRaises(ValueError):
            line_count.motion_times([[50,5000]],[],0,2000,1000)

    def test_input_sent_before_host_suspension_must_not_arrive_after(self):
        self.record["Viewer"]["controls"] = [[10000,True]]
        self.record["Host"].insert(2, "key 5 12110 0")
        self.assertEqual(self.reduce()["raw"]["stale"],1)

    def test_datagram_plan_preserves_both_clocks(self):
        # The retry lands in a faster slot. Only TCP gets that propagation delay.
        with patch("line_plan.Path.read_bytes", return_value=b"synthetic"), \
             patch("line_plan.december20", return_value=[(0, 20), (1, None), (251, 80)]):
            def slots(mode):
                return line_plan.plan(".", "dec20", 1, "up", mode=mode)["slots"]
            mixed, ordered, raw = slots("datagram"), slots("ordered"), slots("netem")
        self.assertEqual(mixed[1]["retry"], [0, 250])
        self.assertNotEqual(mixed[1]["delay"], mixed[1]["udpDelay"])
        self.assertEqual([s.pop("udpDelay") for s in mixed], [s["delay"] for s in raw])
        self.assertEqual(mixed, ordered)

    def test_no_extrapolation_for_an_exception_or_partial_cycle(self):
        self.plan["windows"] = [[1000,6800]]
        self.assertEqual(self.reduce()["rate_omitted"],"exceptional slice")
        self.plan.update(cycle=3000, windows=[])
        self.assertEqual(self.reduce()["rate_omitted"],"partial cycle")

    def test_actual_route_and_early_exit(self):
        self.assertEqual(self.reduce()["route"]["selected"], ["unknown"])
        v = self.record["Viewer"]
        v.update(routes=[[9900, "WSS"]])
        self.assertEqual(self.reduce()["route"]["outcome"], "WSS only")
        v.update(routes=[[9900, "WSS"], [10200, "Direct"]])
        with self.assertRaises(ValueError):
            self.reduce()
        self.plan["payload"] = "frontera_console_v3"
        self.assertEqual(self.reduce()["route"]["outcome"], "direct")
        v.update(routes=[[9900, "WSS"], [10200, "Direct"], [10300, "Direct"], [10450, "WSS"]],
                 stopping=False, until=13000)
        row = self.reduce()
        self.assertEqual(row["route"], dict(selected=["WSS", "Direct", "WSS"], direct=True, fallback_count=1, outcome="fallback"))
        self.assertEqual(row["raw"]["session_ends"], 1)
        for bad in ([[0, "Direct"]], [[2, "WSS"], [1, "Direct"]], [[0, "other"]], [[13001, "WSS"]]):
            v["routes"] = bad
            with self.assertRaises(ValueError):
                self.reduce()

    def test_udp_requires_measured_traffic_and_the_selected_pair(self):
        plan = dict(mode="datagram", duration=4000, slots=[dict(loss=[1,0])])
        packets = [dict(Submitted=3, Delivered=2, Dropped=1, Expired=0, WireBytes=2000, Overflow=0)
                   for _ in range(2)]
        ice = dict(created=1, signalled=1, channels=3, unexpected=0, pair="srflx/host", local=51001,
                   remote=51000, selected=4, sent=200, received=300, firstSent=10, firstReceived=20)
        self.record["Viewer"]["rtc"] = ice
        self.record["UDP"] = dict(Packets=packets, Stun=1, Ports=[51000,51001], Wrong=0, Cut=0)
        self.record["Host"] += ["line-pair", "line-probe", "line-probe"]
        def accepted(n=0):
            return line_count.check_udp(plan, self.record, dict(fallback_count=n), 4000)["accepted"]
        self.assertTrue(accepted())
        self.assertFalse(accepted(1))
        for key, bad in (("local", 51002), ("unexpected", 1), ("received", 20), ("signalled", 2)):
            with patch.dict(ice, {key: bad}):
                self.assertFalse(accepted())
        with patch.dict(packets[0], Submitted=0):
            self.assertFalse(accepted())
        with patch.dict(packets[0], Dropped=0, Delivered=3), patch.dict(packets[1], Dropped=0, Delivered=3):
            self.assertFalse(accepted())
        plan["cutAt"] = 1500
        self.record["UDP"]["Cut"] = 80
        self.assertFalse(accepted())
        self.assertTrue(accepted(1))
        plan["restoreAt"] = 3000
        route = dict(fallback_count=1, selected=["WSS", "Direct", "WSS", "Direct"])
        def restored():
            return line_count.check_udp(plan, self.record, route, 2500)["accepted"]
        self.assertFalse(restored())
        ice.update(created=2, signalled=2, channels=6, legs=[
            dict(samples=5, sent=200, received=300, closed=True),
            dict(samples=4, sent=100, received=150, closed=False)])
        self.record["Host"] += ["line-pair", "line-probe", "line-probe"]
        self.assertTrue(restored())
        with patch.dict(ice["legs"][1], received=0):
            self.assertFalse(restored())
        with patch.dict(ice["legs"][0], closed=False):
            self.assertFalse(restored())

    def test_selected_viewer_port(self):
        plan = dict(mode="netem", payload="frontera_console_v3")
        for bad in (False, 49151, 65536, "port"):
            with self.assertRaises(ValueError):
                line_plan.set_viewer_port(plan, bad)
        for invalid in (dict(mode="ordered"), dict(payload="frontera_console_v2")):
            with self.assertRaises(ValueError):
                line_plan.set_viewer_port({**plan, **invalid}, 54001)
        line_plan.set_viewer_port(plan, 54001)
        self.assertEqual(plan["viewerUdp"], 54001)

    def test_every_leg_needs_paint_and_input(self):
        self.plan["payload"] = "frontera_console_v3"
        v = self.record["Viewer"]
        v["routes"] = [[9900, "WSS"], [10200, "Direct"]]
        v["paints"] = v["paints"][1:]
        with self.assertRaises(ValueError):
            self.reduce()
        v["paints"].insert(0, [10000, 0])
        self.record["Host"].pop(1)
        with self.assertRaises(ValueError):
            self.reduce()

    def test_viewer_leg_filters(self):
        with patch("line_netem.run") as run:
            for bad in (False, 49151, 65536, "port"):
                with self.assertRaises(ValueError):
                    line_netem.viewer_filters(bad)
            run.assert_not_called()
            line_netem.viewer_filters(54001)
            rules = [call.args for call in run.call_args_list if call.args[1] == "filter"]
            self.assertEqual(len(rules), 4)
            self.assertEqual([(r[-9], r[-5], r[-4], r[-1]) for r in rules],
                             [("6","sport","28877","1:2"), ("17","dport","54001","1:2"),
                              ("6","dport","28877","1:3"), ("17","sport","54001","1:3")])

    def test_only_private_namespace(self):
        # No real kernel call. A denied unshare or unchanged namespace never
        # reaches ip, ethtool or tc, even when the caller is privileged.
        with patch("line_netem.ctypes.CDLL") as libc, patch("line_netem.run") as run, \
             patch("line_netem.os.stat") as stat:
            libc.return_value.unshare.return_value = -1
            with self.assertRaises(OSError):
                line_netem.private_network()
            libc.return_value.unshare.return_value = 0
            stat.return_value.st_ino = 12
            stat.return_value.st_dev = 2
            with self.assertRaises(RuntimeError):
                line_netem.private_network()
            run.assert_not_called()


@unittest.skipUnless(os.environ.get("LINE_TRACES"),"private traces not supplied")
class Traces(unittest.TestCase):
    folder = Path(os.getenv("LINE_TRACES", "."))

    def test_summary(self):
        probes = line_plan.december20((self.folder/"line-2026-12-20.txt").read_text(encoding="utf-8-sig"))
        replies = sorted(value for _,value in probes if value is not None)
        self.assertEqual((len(probes), len(replies), statistics.median(replies), replies[877], max(replies)),
                         (965,924,41,355,782))

    def test_trace(self):
        p = line_plan.plan(self.folder,"dec19",600)
        self.assertEqual(len(p["windows"]),9)
        self.assertTrue(any(5700 <= b-a < 6000 for a,b in p["windows"]))
        self.assertTrue(any(sum(s["delay"])==985 for s in p["slots"]))
        for profile in line_plan.PROFILES:
            for direction in ("up","down","split"):
                a = line_plan.plan(self.folder,profile,128,direction)
                self.assertEqual(a,line_plan.plan(self.folder,profile,128,direction))
                if direction != "split":
                    quiet = 0 if direction == "up" else 1
                    self.assertFalse(any(s["retry"][quiet] or s["loss"][quiet] for s in a["slots"]))
                if "-" in profile:
                    for lo, hi in a["windows"]:
                        slots = [s for s in a["slots"] if lo <= s["at"] < hi]
                        lost = sum(any(s["retry"]) for s in slots)
                        self.assertEqual(lost, round(len(slots)*float(profile.split("-")[1])/100))

    def test_real_drop_plan_has_no_doubled_rtt(self):
        for direction in ("down","up","split"):
            p = line_plan.plan(self.folder,"dec19-37.5",600,direction,mode="netem")
            slots = [s for s in p["slots"] if any(s["loss"])]
            self.assertTrue(slots)
            for s in slots:
                a,b = s["loss"]
                self.assertAlmostEqual(1-(1-a)*(1-b),.375)
                self.assertLessEqual(sum(s["delay"]),985)


if __name__ == "__main__":
    unittest.main()
