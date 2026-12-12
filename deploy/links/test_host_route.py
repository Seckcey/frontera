"""Exercise only synthetic inputs and process doubles for the host route checker."""

from contextlib import redirect_stdout
import io
import json
from pathlib import Path
import runpy
import stat
from types import SimpleNamespace
import unittest
from unittest.mock import MagicMock, Mock, call, patch


CHECKER = runpy.run_path(str(Path(__file__).resolve().with_name("check_host_route.py")))
GLOBALS = CHECKER["main"].__globals__
RENDERER = CHECKER["colocated_reader"]()
REFUSAL = CHECKER["RouteFailure"]
NODE = "gateway-test.sample-tailnet.ts.net"
RELAY, HOST, VIEWER = "100.85.0.1", "100.85.0.2", "100.85.0.3"
ADMIN, STAFF, EMPLOYEE, HELPER = (f"127.0.0.1:{port}" for port in range(23001, 23005))


def profile():
    return {
        "admin_listen": ADMIN, "signal_listen": STAFF, "employee_signal_listen": EMPLOYEE,
        "host_signal_listen": HELPER, "host_origin": "https://" + NODE,
        "viewer_origin": "https://staff.test.invalid", "employee_origin": "https://employee.test.invalid",
        "secret_file": "/unused/synthetic-broker-path", "relay_ip": RELAY, "host_ip": HOST, "viewer_ip": VIEWER,
        "scope": {"tenant_id": 82, "client_id": 95, "agent_id": 101, "staff_user_id": 118},
    }


def peer(identity, *addresses):
    return {"ID": identity, "Online": True, "TailscaleIPs": list(addresses)}


def network():
    return {
        "Version": "synthetic-version", "BackendState": "Running",
        "Self": {**peer("synthetic-relay-id", RELAY, "fd7a:115c:a1e0::1"), "DNSName": NODE + "."},
        "CurrentTailnet": {"MagicDNSEnabled": True, "Name": "synthetic-tailnet-name"},
        "CertDomains": [NODE],
        "Peer": {"synthetic-key-1": peer("synthetic-host-id", HOST),
                 "synthetic-key-2": peer("synthetic-viewer-id", VIEWER)},
    }


def serve(route, *, target=None):
    return {"Foreground": {"synthetic-session-id": {"TCP": {str(route.port): {
        "TCPForward": route.target if target is None else target, "TerminateTLS": route.name,
    }}}}}


def encode(value):
    return json.dumps(value, separators=(",", ":")).encode("ascii")


class HostRouteTests(unittest.TestCase):
    def setUp(self):
        self.route = CHECKER["pilot_route"](RENDERER, encode(profile()))

    def test_plan_and_check_outputs_are_exact_and_private(self):
        CHECKER["check_identity"](self.route, network())
        self.assertEqual(CHECKER["route_result"]("plan", self.route, {}), {
            "status": "serve-empty", "activation": "not-attempted",
            "argv": ["/usr/bin/tailscale", "serve", "--tls-terminated-tcp=443", "tcp://" + HELPER],
        })
        self.assertEqual(CHECKER["route_result"]("check", self.route, serve(self.route)), {
            "status": "serve-foreground-matches", "activation": "not-attempted",
        })
        chosen = CHECKER["pilot_route"](RENDERER, encode({**profile(), "host_origin": "https://" + NODE + ":8443"}))
        CHECKER["check_identity"](chosen, network())
        self.assertEqual(CHECKER["route_result"]("plan", chosen, {})["argv"][2], "--tls-terminated-tcp=8443")
        CHECKER["route_result"]("check", chosen, serve(chosen))
        with self.assertRaises(REFUSAL):
            CHECKER["route_result"]("check", chosen, serve(self.route))

    def test_profile_literal_origin_addresses_and_listeners(self):
        for origin in ("http://" + NODE, "https://" + NODE + ":443", "https://" + NODE + ":08443",
                       "https://" + NODE + ":65536", "https://" + NODE + ".", "https://" + NODE + "/",
                       "https://" + NODE + "?q=x", "https://probe@" + NODE, "https://" + NODE.upper(),
                       "https://another." + NODE, "https://gateway-test.example.invalid"):
            with self.subTest(origin=origin), self.assertRaises(REFUSAL):
                CHECKER["pilot_route"](RENDERER, encode({**profile(), "host_origin": origin}))
        for field, value in (("host_ip", VIEWER), ("viewer_ip", RELAY), ("relay_ip", "100.085.0.1"),
                             ("viewer_ip", "127.0.0.1"), ("host_signal_listen", ADMIN),
                             ("host_signal_listen", "127.0.0.1:023004"), ("employee_signal_listen", HELPER)):
            with self.subTest(field=field), self.assertRaises(REFUSAL):
                CHECKER["pilot_route"](RENDERER, encode({**profile(), field: value}))
        raw = encode(profile())
        for altered in (raw + b"{}", raw.replace(b'"host_origin"', br'"\u0068ost_origin"'),
                        b'{"host_signal_listen":"127.0.0.1:23005",' + raw[1:]):
            with self.assertRaisesRegex(REFUSAL, "invalid private pilot profile"):
                CHECKER["pilot_route"](RENDERER, altered)

    def test_tailscale_status_requires_local_dns_cert_and_running_state(self):
        for outer, field, value in (
            (None, "BackendState", "NeedsLogin"), ("Self", "Online", 1),
            ("Self", "DNSName", NODE), ("Self", "DNSName", "unrelated.sample-tailnet.ts.net."),
            ("Self", "TailscaleIPs", [HOST]), ("Self", "TailscaleIPs", [RELAY, VIEWER]),
            ("CurrentTailnet", "MagicDNSEnabled", False), ("CurrentTailnet", "MagicDNSEnabled", "true"),
            (None, "CertDomains", [NODE + "."]), (None, "CertDomains", [NODE, NODE]),
            (None, "Self", None), (None, "Peer", []),
        ):
            data = network()
            (data[outer] if outer else data)[field] = value
            with self.subTest(field=field), self.assertRaises(REFUSAL):
                CHECKER["check_identity"](self.route, data)

    def test_missing_offline_and_ambiguous_peers(self):
        for replacements in (
            {"synthetic-key-2": peer("same-peer-has-both-roles", HOST, VIEWER)},
            {"synthetic-key-2": peer("synthetic-host-id", VIEWER)},
            {"synthetic-key-1": peer("synthetic-relay-id", HOST)},
            {"synthetic-key-2": peer("synthetic-viewer-id", VIEWER, VIEWER)},
            {"synthetic-key-3": {**peer("offline-duplicate", HOST), "Online": False}},
            {"synthetic-key-3": peer("relay-conflict", RELAY)},
            {"synthetic-key-2": {**peer("synthetic-viewer-id", VIEWER), "Online": False}},
            {"synthetic-key-1": peer("synthetic-host-id", "100.85.0.8")},
            {"synthetic-key-2": {"Online": True, "TailscaleIPs": [VIEWER]}},
        ):
            data = network()
            data["Peer"].update(replacements)
            with self.subTest(replacements=replacements), self.assertRaises(REFUSAL):
                CHECKER["check_identity"](self.route, data)

    def test_serve_only_allows_exactly_one_matching_foreground_route(self):
        valid = serve(self.route)
        for configured in (valid, [], False, None, {"TCP": {}}, {"Foreground": {}}, {"AllowFunnel": {}}):
            with self.subTest(configured=configured), self.assertRaises(REFUSAL):
                CHECKER["route_result"]("plan", self.route, configured)
        for target in (ADMIN, STAFF, EMPLOYEE, "tcp://" + HELPER, "0.0.0.0:23004"):
            with self.subTest(target=target), self.assertRaises(REFUSAL):
                CHECKER["route_result"]("check", self.route, serve(self.route, target=target))
        for extra in ({"TCP": valid["Foreground"]["synthetic-session-id"]["TCP"]}, {"AllowFunnel": {}}, {"Web": {}}):
            with self.subTest(extra=extra), self.assertRaises(REFUSAL):
                CHECKER["route_result"]("check", self.route, {**valid, **extra})
        for field, value in (("ProxyProtocol", 1), ("ProxyProtocol", 0), ("HTTPS", True), ("TerminateTLS", NODE + ".")):
            configured = serve(self.route)
            configured["Foreground"]["synthetic-session-id"]["TCP"]["443"][field] = value
            with self.subTest(field=field), self.assertRaises(REFUSAL):
                CHECKER["route_result"]("check", self.route, configured)
        configured = serve(self.route)
        configured["Foreground"]["synthetic-session-id"]["TCP"]["444"] = configured["Foreground"]["synthetic-session-id"]["TCP"]["443"]
        with self.assertRaises(REFUSAL):
            CHECKER["route_result"]("check", self.route, configured)
        configured = serve(self.route)
        configured["Foreground"]["additional"] = configured["Foreground"]["synthetic-session-id"]
        with self.assertRaises(REFUSAL):
            CHECKER["route_result"]("check", self.route, configured)

    def test_json_rejects_duplicate_and_non_json_status(self):
        for raw in (b'{"Self":{},"Self":{}}', b'{"Peer":{"node":{"Online":true,"\\u004fnline":false}}}',
                    b'{"Foreground":{"id":{"TCP":{"443":{},"443":{}}}}}', b'{"Forged":NaN}',
                    b'{}{}', b'\xff', b'{"bad":"synthetic-secret-text"'):
            with self.subTest(raw=raw), self.assertRaisesRegex(REFUSAL, "^invalid local Tailscale status JSON$"):
                CHECKER["status_json"](RENDERER, raw)

    def test_main_keeps_profile_and_status_inputs_private(self):
        read_pilot = Mock(return_value=encode(profile()))
        read_tailscale = Mock(return_value=(encode(network()), b"{}"))
        system = SimpleNamespace(argv=["check_host_route.py", "plan", "/private/pilot.json"],
                                 platform="linux", version_info=(3, 12), dont_write_bytecode=True,
                                 flags=SimpleNamespace(isolated=True))
        with patch.dict(GLOBALS, {"sys": system, "os": SimpleNamespace(geteuid=lambda: 1234),
                                  "colocated_reader": lambda: {**RENDERER, "read_bind_file": read_pilot},
                                  "read_tailscale": read_tailscale}), redirect_stdout(io.StringIO()) as output:
            CHECKER["main"]()
        read_pilot.assert_called_once_with("/private/pilot.json", RENDERER["PILOT_LIMIT"], protected=True)
        read_tailscale.assert_called_once_with()
        text = output.getvalue()
        self.assertEqual(json.loads(text), CHECKER["route_result"]("plan", self.route, {}))
        for private in (NODE, RELAY, HOST, VIEWER, "synthetic-", "/private/", ADMIN, STAFF, EMPLOYEE):
            self.assertNotIn(private, text)


class QueryTests(unittest.TestCase):
    def test_only_the_two_fixed_queries_are_selected(self):
        query = Mock(side_effect=[b"status", b"serve"])
        close = Mock()
        with patch.dict(GLOBALS, {"open_tailscale": lambda: 19, "run_status": query,
                                  "os": SimpleNamespace(close=close)}):
            self.assertEqual(CHECKER["read_tailscale"](), (b"status", b"serve"))
        self.assertEqual(query.call_args_list, [
            call(("/usr/bin/tailscale", "status", "--json"), 19, 4 << 20),
            call(("/usr/bin/tailscale", "serve", "status", "--json"), 19, 64 << 10),
        ])
        close.assert_called_once_with(19)
        process = Mock()
        with patch.dict(GLOBALS, {"subprocess": SimpleNamespace(Popen=process)}), self.assertRaises(REFUSAL):
            CHECKER["run_status"](("/usr/bin/tailscale", "serve", "--tls-terminated-tcp=443"), 19, 2048)
        process.assert_not_called()

    def test_queries_bound_output_and_time_and_hide_stderr(self):
        for chunks, selection, expected in (([b"{}", b""], [True], None),
                                            ([b"xxxx"], [True], "exceeded its limit"),
                                            ([], [], "status timed out")):
            proc = Mock(pid=87)
            proc.poll.return_value = None if expected else 0
            proc.wait.return_value = 0
            proc.stdout.fileno.return_value = 10
            launch = Mock(return_value=proc)
            transport = SimpleNamespace(Popen=launch, DEVNULL=-3, PIPE=-1,
                                        TimeoutExpired=GLOBALS["subprocess"].TimeoutExpired)
            selector = MagicMock()
            selector.__enter__.return_value.select.return_value = selection
            select_api = SimpleNamespace(DefaultSelector=lambda: selector, EVENT_READ=1)
            system = SimpleNamespace(read=Mock(side_effect=chunks), killpg=Mock())
            with patch.dict(GLOBALS, {"subprocess": transport, "selectors": select_api, "os": system,
                                      "signal": SimpleNamespace(SIGKILL=9)}):
                if expected:
                    with self.assertRaisesRegex(REFUSAL, expected):
                        CHECKER["run_status"](CHECKER["STATUS"], 19, 2)
                    system.killpg.assert_called_once_with(87, 9)
                else:
                    self.assertEqual(CHECKER["run_status"](CHECKER["STATUS"], 19, 2), b"{}")
                    system.killpg.assert_not_called()
            self.assertEqual(launch.call_args.kwargs["executable"], "/proc/self/fd/19")
            self.assertEqual(launch.call_args.kwargs["stderr"], transport.DEVNULL)
            self.assertEqual(launch.call_args.kwargs["stdin"], transport.DEVNULL)
            proc.stdout.close.assert_called_once()

    def test_executable_pin_refuses_wrong_owner_permissions_and_swapped_inode(self):
        valid = SimpleNamespace(st_mode=stat.S_IFREG | 0o755, st_uid=0, st_dev=1, st_ino=2)
        executable = MagicMock()
        executable.resolve.return_value = executable
        system = SimpleNamespace(O_RDONLY=0, O_NOFOLLOW=1, O_NONBLOCK=2, O_CLOEXEC=4,
                                 path=SimpleNamespace(samestat=lambda a, b: (a.st_dev, a.st_ino) == (b.st_dev, b.st_ino)),
                                 open=Mock(return_value=19), close=Mock(), fstat=Mock(return_value=valid))
        with patch.dict(GLOBALS, {"Path": lambda _: executable, "os": system}):
            for mode, uid in ((stat.S_IFLNK | 0o777, 0), (stat.S_IFREG | 0o755, 1000), (stat.S_IFREG | 0o775, 0)):
                executable.lstat.return_value = SimpleNamespace(st_mode=mode, st_uid=uid)
                with self.assertRaises(REFUSAL):
                    CHECKER["open_tailscale"]()
            system.open.assert_not_called()
            executable.lstat.return_value = valid
            self.assertEqual(CHECKER["open_tailscale"](), 19)
            system.fstat.return_value = SimpleNamespace(**{**vars(valid), "st_ino": 3})
            with self.assertRaises(REFUSAL):
                CHECKER["open_tailscale"]()
            system.close.assert_called_once_with(19)


if __name__ == "__main__":
    unittest.main()
