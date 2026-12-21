"""Offline staff v2 link renderer schema, ACL, overlap, and CLI tests."""

from copy import deepcopy
import json
import os
from pathlib import Path
import re
import runpy
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch


RENDERER = Path(__file__).with_name("render_staff_v2.py").resolve()
CORE = runpy.run_path(str(RENDERER))
OLD_PINS = {"admin": "1" * 64, "staff": "2" * 64}
NEW_PINS = {"admin": "a" * 64, "staff": "b" * 64}
MAX_INT64 = (1 << 63) - 1


def make_links(*, phase="old", gateway_ip="100.70.20.33"):
    roles = {}
    for index, role in enumerate(("admin", "staff"), start=1):
        entry = {
            "gateway_port": 23000 + index,
            "local_port": 24000 + index,
            "server_name": f"{role}.frontera.internal",
            "client_sha256": OLD_PINS[role] if phase == "old" else NEW_PINS[role],
        }
        if phase == "overlap":
            entry["previous_client_sha256"] = OLD_PINS[role]
        roles[role] = entry
    return {
        "gateway_ip": gateway_ip,
        "gateway_tls_dir": "/fixture/gateway/tls",
        "milepost_tls_dir": "/fixture/milepost/tls",
        "host_ingress_port": 25001,
        "roles": roles,
    }


def make_config(*, synthetic=False):
    return {
        "admin_listen": "127.0.0.1:21001",
        "viewer_listen": "127.0.0.1:21002",
        "host_listen": "127.0.0.1:21003",
        "viewer_origin": "https://127.0.0.1:28443" if synthetic else "https://staff.portal.test",
        "host_socket_target": "wss://127.0.0.1:29443" if synthetic else "wss://host.relay.test",
        "secret_file": "/fixture/never-opened-v2.secret",
        "tenant_id": 11,
        "client_id": 23,
        "agent_id": 31,
        "staff_user_id": 42,
    }


def render(component, links=None, config=None):
    return CORE["render_staff_v2"](
        component,
        make_links() if links is None else links,
        make_config() if config is None else config,
    )


class StaffV2RendererTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory(prefix="frontera-staff-v2-"))).resolve()
        self.links = make_links()
        self.config = make_config()

    def test_fleet_build_checks_msi_wake_target(self):
        check = runpy.run_path(str(RENDERER.with_name("check_fleet_build.py")))["check_build"]
        config = self.config | {"dynamic_fleet": True}
        expected = config["host_socket_target"]
        def verify(targets, raw=json.dumps(config).encode()):
            check(raw, targets)

        verify([expected])
        for targets in ([], [expected, expected], [expected + ":8443"], ["wss://other.relay.test"],
                        [expected + "/"], [expected.upper()], ["[WAKE]"]):
            with self.subTest(targets=targets), self.assertRaises(ValueError):
                verify(targets)
        with self.assertRaises(ValueError):
            verify([expected], json.dumps(self.config).encode())
        with self.assertRaises(ValueError):
            verify([expected], b'{"host_socket_target":"wss://wrong.test",' + json.dumps(config).encode()[1:])

    @unittest.skipUnless(sys.platform == "win32", "Windows MSI database")
    def test_fleet_build_reads_finished_database(self):
        import ctypes

        # Only a synthetic Registry table. No product, actions or installation.
        package = self.root / "fixture.msi"
        msi = ctypes.WinDLL("msi.dll")
        db = ctypes.c_uint()
        self.assertEqual(msi.MsiOpenDatabaseW(str(package), ctypes.c_void_p(3), ctypes.byref(db)), 0)
        try:
            for sql in (
                "CREATE TABLE `Registry` (`Registry` CHAR(72) NOT NULL, `Root` SHORT NOT NULL, "
                "`Key` CHAR(255) NOT NULL, `Name` CHAR(255), `Value` CHAR(255) PRIMARY KEY `Registry`)",
                "INSERT INTO `Registry` (`Registry`, `Root`, `Key`, `Name`, `Value`) VALUES "
                "('regWakeTarget', 2, 'SOFTWARE\\8WestIT\\Agent', 'FronteraWakeTarget', 'wss://host.relay.test')",
            ):
                view = ctypes.c_uint()
                self.assertEqual(msi.MsiDatabaseOpenViewW(db, sql, ctypes.byref(view)), 0)
                try:
                    self.assertEqual(msi.MsiViewExecute(view, 0), 0)
                finally:
                    msi.MsiCloseHandle(view)
            self.assertEqual(msi.MsiDatabaseCommit(db), 0)
        finally:
            msi.MsiCloseHandle(db)
        script = RENDERER.with_name("check_fleet_build.py")
        for host, status in (("host", 0), ("other", 1)):
            config = self.config | {"dynamic_fleet": True, "host_socket_target": f"wss://{host}.relay.test"}
            plan = self.json_file(host + ".json", config)
            result = subprocess.run([sys.executable, "-IB", script, plan, package], capture_output=True)
            self.assertEqual(result.returncode, status, result.stderr)
            self.assertNotIn(b".relay.test", result.stdout + result.stderr)

    def json_file(self, name, value, mode=0o600):
        path = self.root / name
        path.write_text(json.dumps(value), encoding="ascii")
        path.chmod(mode)
        return path

    def cli(self, *args):
        return subprocess.run(
            [sys.executable, "-I", "-B", str(RENDERER), *args],
            cwd=self.root,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=10,
        )

    def assert_refused(self, result, *forbidden_substrings):
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(result.stdout, b"")
        self.assertTrue(result.stderr.startswith(b"FAIL "))
        for item in forbidden_substrings:
            self.assertNotIn(str(item).encode("utf-8"), result.stderr)

    def test_all_three_outputs_across_old_overlap_new_and_synthetic_lab(self):
        milepost_outputs = set()
        apache_outputs = set()
        for phase, admin_pins, staff_pins in (
            ("old", OLD_PINS["admin"], OLD_PINS["staff"]),
            ("overlap", f"{NEW_PINS['admin']} {OLD_PINS['admin']}", f"{NEW_PINS['staff']} {OLD_PINS['staff']}"),
            ("new", NEW_PINS["admin"], NEW_PINS["staff"]),
        ):
            with self.subTest(phase=phase):
                links = make_links(phase=phase)
                gw = render("gateway", links, self.config)
                mp = render("milepost", links, self.config)
                ap = render("apache", links, self.config)
                milepost_outputs.add(mp)
                apache_outputs.add(ap)

                admin_section, staff_section, host_section = gw.split("listen ")[1:]
                self.assertIn(f"ssl_c_der,sha2(256),hex -m str -i {admin_pins} }}", admin_section)
                self.assertNotIn(OLD_PINS["staff"], admin_section)
                self.assertNotIn(NEW_PINS["staff"], admin_section)
                self.assertIn(f"ssl_c_der,sha2(256),hex -m str -i {staff_pins} }}", staff_section)
                self.assertNotIn(OLD_PINS["admin"], staff_section)
                self.assertNotIn(NEW_PINS["admin"], staff_section)
                self.assertNotIn("ssl_c_der", host_section)

                for output in (gw, mp, ap):
                    self.assertTrue(output.isascii())
                    self.assertNotIn("@", output)
                    for absent in (
                        self.config["secret_file"], "never-opened-v2.secret",
                        "employee", "safeharbor", "/v1/milepost", "/frontera/ws",
                        "managed.js", "managed-relay.js", "managed.css", "turn",
                    ):
                        self.assertNotIn(absent, output.lower() if absent == "turn" else output)

        self.assertEqual(len(milepost_outputs), 1)
        self.assertEqual(len(apache_outputs), 1)

        lab_links = make_links(phase="overlap", gateway_ip="127.0.0.1")
        lab_cfg = make_config(synthetic=True)
        gw_lab = render("gateway", lab_links, lab_cfg)
        mp_lab = render("milepost", lab_links, lab_cfg)
        ap_lab = render("apache", lab_links, lab_cfg)
        self.assertIn("bind 127.0.0.1:23001 ssl crt /fixture/gateway/tls/admin-server.pem", gw_lab)
        self.assertIn("req.fhdr(Host) -m str 127.0.0.1:28443", gw_lab)
        self.assertIn("req.fhdr(Origin) -m str https://127.0.0.1:28443", gw_lab)
        self.assertIn("req.fhdr(Host) -m str 127.0.0.1:29443", gw_lab)
        self.assertIn("req.fhdr(Origin) -m str https://frontera-host.invalid", gw_lab)
        self.assertIn("req.fhdr(Host) -m str 127.0.0.1:28443", mp_lab)
        self.assertIn("http-request set-header Origin https://127.0.0.1:28443", mp_lab)
        self.assertIn('RewriteCond "%{HTTP_HOST}" "!=127.0.0.1:28443"', ap_lab)
        self.assertIn('RewriteCond "%{HTTP:Origin}" "!=https://127.0.0.1:28443"', ap_lab)

        custom_dns = {
            **self.config,
            "viewer_origin": "https://staff.portal.test:8443",
            "host_socket_target": "wss://host.relay.test:8443",
        }
        gw_dns = render("gateway", make_links(gateway_ip="10.20.30.40"), custom_dns)
        self.assertIn("bind 10.20.30.40:23001 ssl", gw_dns)
        self.assertIn("req.fhdr(Host) -m str staff.portal.test:8443", gw_dns)
        self.assertIn("req.fhdr(Host) -m str host.relay.test:8443", gw_dns)

        boundary_links = make_links(gateway_ip="10.20.30.40")
        boundary_links["host_ingress_port"] = 1024
        boundary_links["roles"]["admin"]["gateway_port"] = 1025
        boundary_links["roles"]["admin"]["local_port"] = 1026
        boundary_links["roles"]["staff"]["gateway_port"] = 1027
        boundary_links["roles"]["staff"]["local_port"] = 65535
        boundary_cfg = {
            **self.config,
            "admin_listen": "127.0.0.1:1028",
            "viewer_listen": "127.0.0.1:1029",
            "host_listen": "127.0.0.1:65534",
            "viewer_origin": "https://staff.portal.io",
            "host_socket_target": f"wss://host.relay.{'a' * 63}",
        }
        self.assertIn("req.fhdr(Host) -m str staff.portal.io", render("gateway", boundary_links, boundary_cfg))

    def test_fleet_wake_is_host_only(self):
        config = {**make_config(), "dynamic_fleet": True}
        gw = render("gateway", config=config)
        head, host = gw.split("listen host")
        self.assertNotIn("/frontera/v2/wake", head)
        self.assertIn("/frontera/v2/wake", host)
        self.assertNotIn("/frontera/v2/wake", render("milepost", config=config))
        self.assertIn("maxconn 2176", host)
        self.assertIn("req.hdr_ip(CF-Connecting-IP) if wake_request", host)
        self.assertLess(host.index("del-header ^.*$"), host.index("set-header X-Frontera-Wake-Source"))
        self.assertNotIn("X-Frontera-Wake-Source", head)

    def test_exact_route_acls_headers_and_tls_directives(self):
        gw = render("gateway")
        mp = render("milepost")
        ap = render("apache")
        conn_haproxy = "^[[:blank:]]*(upgrade|keep-alive[[:blank:]]*,[[:blank:]]*upgrade|upgrade[[:blank:]]*,[[:blank:]]*keep-alive)[[:blank:]]*$"
        conn_apache = r"^[ \t]*(upgrade|keep-alive[ \t]*,[ \t]*upgrade|upgrade[ \t]*,[ \t]*keep-alive)[ \t]*$"

        self.assertIn("tune.ssl.cachesize 0", gw)
        self.assertIn("timeout tunnel 1h", gw)
        self.assertNotIn("req.hdr_cnt(", gw)
        self.assertNotIn("req.hdr_cnt(", mp)
        admin_sec, staff_sec, host_sec = gw.split("listen ")[1:]
        mp_preamble, mp_admin, mp_staff = mp.split("listen ")

        for needle in (
            "bind 100.70.20.33:23001 ssl crt /fixture/gateway/tls/admin-server.pem ca-file /fixture/gateway/tls/portal-ca.pem verify required ssl-min-ver TLSv1.3 ssl-max-ver TLSv1.3 no-tls-tickets alpn http/1.1",
            "{ ssl_fc_sni -m str admin.frontera.internal } { ssl_c_verify eq 0 }",
            "unless { method POST } { url -m str /v2/milepost }",
            "unless { req.ver -m str 1.1 } { req.fhdr_cnt(Host) eq 1 }",
            "req.fhdr_cnt(Transfer-Encoding) gt 0",
            "req.fhdr_cnt(Trailer) gt 0",
            "http-request deny deny_status 403 if { req.fhdr_cnt(Upgrade) gt 0 }",
            "cf-[^,]*|tailscale|tailscale-[^,]*|x-tailscale|x-tailscale-[^,]*",
            "if { req.fhdr_cnt(Connection) gt 1 } or { req.fhdr_cnt(Connection) eq 1 } !{ req.fhdr(Connection) -m reg -i ^[[:blank:]]*(keep-alive|close)[[:blank:]]*$ }",
            "http-request set-header Host 127.0.0.1:21001",
            "server go-admin 127.0.0.1:21001",
        ):
            self.assertIn(needle, admin_sec)
        self.assertNotIn("|authorization|", admin_sec)
        self.assertNotIn("|content-type|", admin_sec)

        name = "(host|origin|connection|upgrade|sec-websocket-key|sec-websocket-version)"
        self.assertIn(f"acl staff_header_set req.hdr_names -m reg -i ^{name}(,{name}){{5}}$", staff_sec)
        self.assertIn("http-request deny deny_status 403 unless staff_header_set", staff_sec)
        for absent in ("cf-[^,]*", "x-forwarded-[^,]*", "host_forbidden", "X-Forwarded-Host", "X-Forwarded-Origin"):
            self.assertNotIn(absent, host_sec)
        for absent in ("cf-[^,]*", "staff_forbidden", "X-Forwarded-Host", "X-Forwarded-Origin"):
            self.assertNotIn(absent, mp_staff)

        for section, bind_line, host_val, origin_val, backend in (
            (
                staff_sec,
                "bind 100.70.20.33:23002 ssl crt /fixture/gateway/tls/staff-server.pem ca-file /fixture/gateway/tls/portal-ca.pem verify required ssl-min-ver TLSv1.3 ssl-max-ver TLSv1.3 no-tls-tickets alpn http/1.1",
                "staff.portal.test",
                "https://staff.portal.test",
                "server go-staff 127.0.0.1:21002",
            ),
            (
                host_sec,
                "bind 127.0.0.1:25001\n",
                "host.relay.test",
                "https://frontera-host.invalid",
                "server go-host 127.0.0.1:21003",
            ),
            (
                mp_staff,
                "bind 127.0.0.1:24002\n",
                "staff.portal.test",
                "https://staff.portal.test",
                "server gateway-staff 100.70.20.33:23002 ssl crt /fixture/milepost/tls/staff-client.pem ca-file /fixture/milepost/tls/gateway-ca.pem verify required verifyhost staff.frontera.internal sni str(staff.frontera.internal) ssl-min-ver TLSv1.3 ssl-max-ver TLSv1.3 no-ssl-reuse alpn http/1.1",
            ),
        ):
            for needle in (
                bind_line,
                "unless { method GET } { url -m str /frontera/v2/control /frontera/v2/media"
                + (" /frontera/v2/wake" if section == host_sec else "") + " }",
                f"unless {{ req.fhdr_cnt(Host) eq 1 }} {{ req.fhdr(Host) -m str {host_val} }}",
                f"unless {{ req.fhdr_cnt(Origin) eq 1 }} {{ req.fhdr(Origin) -m str {origin_val} }}",
                "unless { req.ver -m str 1.1 }",
                "{ req.fhdr_cnt(Content-Length) gt 0 }",
                "{ req.fhdr_cnt(Transfer-Encoding) gt 0 }",
                "{ req.fhdr_cnt(Trailer) gt 0 }",
                "{ req.fhdr_cnt(Sec-WebSocket-Protocol) gt 0 }",
                "{ req.fhdr_cnt(Sec-WebSocket-Accept) gt 0 }",
                "unless { req.fhdr_cnt(Upgrade) eq 1 } { req.fhdr(Upgrade) -m str -i websocket }",
                f"unless {{ req.fhdr_cnt(Connection) eq 1 }} {{ req.fhdr(Connection) -m reg -i {conn_haproxy} }}",
                "unless { req.fhdr_cnt(Sec-WebSocket-Version) eq 1 } { req.fhdr(Sec-WebSocket-Version) -m str 13 }",
                "unless { req.fhdr_cnt(Sec-WebSocket-Key) eq 1 } { req.fhdr(Sec-WebSocket-Key) -m reg ^[A-Za-z0-9+/]{21}[AQgw]==$ }",
                "http-request set-var(txn.ws_key) req.fhdr(Sec-WebSocket-Key)",
                "http-request del-header ^.*$ -m reg",
                f"http-request set-header Host {host_val}",
                f"http-request set-header Origin {origin_val}",
                "http-request set-header Upgrade websocket",
                "http-request set-header Connection Upgrade",
                "http-request set-header Sec-WebSocket-Version 13",
                "http-request set-header Sec-WebSocket-Key %[var(txn.ws_key)]",
                backend,
            ):
                self.assertIn(needle, section)
            self.assertNotIn("sec-[^,]*", section)
            self.assertNotIn("Sec-WebSocket-Extensions", section)

        for section in (host_sec, mp_staff):
            alias_acl = next(line for line in section.splitlines() if "acl ws_header_alias" in line)
            alias_pattern = re.compile(alias_acl.split()[-1], re.IGNORECASE)
            for suffix in ("Accept", "Extensions", "Key", "Protocol", "Version"):
                for prefix, sep in (("Sec_WebSocket", "-"), ("Sec-WebSocket", "_"), ("Sec_WebSocket", "_")):
                    field = prefix + sep + suffix
                    self.assertIsNotNone(alias_pattern.search(f"host,{field},origin"), field)
                    self.assertIn(f'RewriteCond "%{{HTTP:{field}}}" "!^$"', ap)
            for field in ("Content_Length", "Transfer_Encoding", "HTTP2_Settings"):
                self.assertIsNotNone(alias_pattern.search(field), field)
            for field in ("Sec-WebSocket-Extensions", "X_Custom_Marker", "CF-Ray"):
                self.assertIsNone(alias_pattern.search(field), field)
            self.assertIn("http-request deny deny_status 400 if ws_header_alias", section)

        for needle in ("mode tcp", "timeout client 1h", "timeout server 1h"):
            self.assertIn(needle, mp_preamble)
        self.assertIn("bind 127.0.0.1:24001", mp_admin)
        self.assertIn(
            "server gateway-admin 100.70.20.33:23001 ssl crt /fixture/milepost/tls/admin-client.pem ca-file /fixture/milepost/tls/gateway-ca.pem verify required verifyhost admin.frontera.internal sni str(admin.frontera.internal) ssl-min-ver TLSv1.3 ssl-max-ver TLSv1.3 no-ssl-reuse alpn http/1.1",
            mp_admin,
        )
        self.assertNotIn("mode http", mp_admin)
        self.assertNotIn("http-request", mp_admin)
        self.assertIn("mode http", mp_staff)
        self.assertIn("timeout tunnel 1h", mp_staff)

        for needle in (
            "RewriteEngine On",
            'RewriteCond "%{THE_REQUEST}" "!^GET /frontera/v2/(control|media) HTTP/1\\.1$"',
            'RewriteCond "%{HTTPS}" "!=on" [OR]',
            'RewriteCond "%{HTTP_HOST}" "!=staff.portal.test" [OR]',
            'RewriteCond "%{HTTP:Origin}" "!=https://staff.portal.test" [OR]',
            'RewriteCond "%{HTTP:Content-Length}" "!^$" [OR]',
            'RewriteCond "%{HTTP:Sec-WebSocket-Protocol}" "!^$" [OR]',
            'RewriteCond "%{HTTP:Sec-WebSocket-Accept}" "!^$" [OR]',
            f'RewriteCond "%{{HTTP:Connection}}" "!{conn_apache}" [NC,OR]',
            'RewriteRule "^/frontera/v2/(control|media)$" "ws://127.0.0.1:24002/frontera/v2/$1" [P,L,QSD]',
            '<LocationMatch "^/frontera/v2/(control|media)$">',
            "ProxyPreserveHost On",
            "ProxyAddHeaders Off",
            "Header unset Via",
            "Header always unset Via",
            'RequestHeader set Connection "Upgrade"',
        ):
            self.assertIn(needle, ap)
        rewrite, location = ap.split('<LocationMatch "^/frontera/v2/(control|media)$">')
        self.assertNotIn("RequestHeader unset", rewrite)
        self.assertTrue(location.rstrip().endswith("</LocationMatch>"))
        for name in ("Cookie", "Cookie2", "Authorization", "Proxy-Authorization", "Proxy_Authorization"):
            self.assertIn(f"RequestHeader unset {name}\n", location)
        for absent in ("ProxyRequests", "ProxyVia", "%{HTTP:Sec-WebSocket-Extensions}", "/v2/milepost"):
            self.assertNotIn(absent, ap)

        conn_pattern = re.compile(conn_apache, re.IGNORECASE)
        for valid_conn in ("Upgrade", "upgrade", "keep-alive, Upgrade", "Upgrade, keep-alive", " keep-alive , upgrade ", "UPGRADE\t,\tKEEP-ALIVE"):
            self.assertIsNotNone(conn_pattern.fullmatch(valid_conn), valid_conn)
        for invalid_conn in ("", "keep-alive", "close", "keep-alive, Upgrade, keep-alive", "Upgrade, close", "Upgrade, Upgrade"):
            self.assertIsNone(conn_pattern.fullmatch(invalid_conn), invalid_conn)

    def test_closed_schemas_int64_bounds_and_strict_json(self):
        for bad_component in ("", "safeharbor", "gateway-staff", "milepost-staff", "bind", "bind-staff"):
            with self.subTest(component=bad_component), self.assertRaises(ValueError):
                render(bad_component)

        admin_only_overlap = make_links(phase="old")
        admin_only_overlap["roles"]["admin"]["previous_client_sha256"] = NEW_PINS["admin"]
        staff_only_overlap = make_links(phase="old")
        staff_only_overlap["roles"]["staff"]["previous_client_sha256"] = NEW_PINS["staff"]

        for label, bad_links in (
            ("extra_safeharbor", {**self.links, "safeharbor_tls_dir": "/fixture/safeharbor/tls"}),
            ("missing_host_ingress", {k: v for k, v in self.links.items() if k != "host_ingress_port"}),
            ("extra_employee_role", {**self.links, "roles": {**self.links["roles"], "employee": deepcopy(self.links["roles"]["staff"])}}),
            ("missing_staff_role", {**self.links, "roles": {"admin": deepcopy(self.links["roles"]["admin"])}}),
            ("legacy_go_port_in_role", {**self.links, "roles": {**self.links["roles"], "admin": {**self.links["roles"]["admin"], "go_port": 21001}}}),
            ("admin_half_overlap", admin_only_overlap),
            ("staff_half_overlap", staff_only_overlap),
        ):
            with self.subTest(links_case=label), self.assertRaises(ValueError):
                render("gateway", bad_links, self.config)

        for key in self.config:
            with self.subTest(missing_config_key=key), self.assertRaises(ValueError):
                trimmed = deepcopy(self.config)
                del trimmed[key]
                render("gateway", self.links, trimmed)

        for legacy_key, legacy_val in (
            ("scope", {"tenant_id": 1, "client_id": 2, "agent_id": 3, "staff_user_id": 4}),
            ("signal_listen", "127.0.0.1:21009"),
            ("employee_signal_listen", "127.0.0.1:21009"),
            ("host_signal_listen", "127.0.0.1:21009"),
            ("employee_origin", "https://employee.portal.test"),
            ("host_origin", "https://frontera-host.invalid"),
            ("relay_ip", "100.70.20.33"),
            ("viewer_ip", "100.70.20.31"),
            ("host_ip", "100.70.20.32"),
        ):
            with self.subTest(legacy_key=legacy_key), self.assertRaises(ValueError):
                render("gateway", self.links, {**self.config, legacy_key: legacy_val})

        for scope_key in ("tenant_id", "client_id", "agent_id", "staff_user_id"):
            render("apache", self.links, {**self.config, scope_key: 1})
            render("apache", self.links, {**self.config, scope_key: MAX_INT64})
            for bad_id in (True, False, 0, -1, -MAX_INT64, MAX_INT64 + 1, 1.0, "11", None):
                with self.subTest(scope_key=scope_key, bad_id=bad_id), self.assertRaises(ValueError):
                    render("gateway", self.links, {**self.config, scope_key: bad_id})

        for raw_json in (
            b'{"a":1,"a":2}',
            b'{"roles":{"admin":{},"admin":{}}}',
            b'{"\\u0061dmin_listen":"127.0.0.1:21001"}',
            b'{"nan":NaN}',
            b'\xef\xbb\xbf{}',
            b'\xff',
        ):
            with self.subTest(raw_json=raw_json), self.assertRaises(ValueError):
                CORE["read_json_bytes"](raw_json)

    def test_malformed_ips_origins_paths_pins_and_port_conflicts(self):
        for bad_ip in (
            "8.8.8.8", "1.1.1.1", "203.0.113.10", "192.0.2.1", "169.254.169.254",
            "224.0.0.1", "0.0.0.0", "255.255.255.255", "100.64.0.0", "100.127.255.255",
            "127.0.0.0", "127.255.255.255", "::1", "100.070.20.33", "gateway.frontera.internal",
        ):
            with self.subTest(bad_ip=bad_ip), self.assertRaises(ValueError):
                render("milepost", {**self.links, "gateway_ip": bad_ip}, self.config)

        for field, bad_url in (
            ("viewer_origin", "http://staff.portal.test"),
            ("viewer_origin", "wss://staff.portal.test"),
            ("viewer_origin", "https://Staff.Portal.Test"),
            ("viewer_origin", "HTTPS://staff.portal.test"),
            ("viewer_origin", "https://staff.portal.test:443"),
            ("viewer_origin", "https://staff.portal.test:08443"),
            ("viewer_origin", "https://staff.portal.test:0"),
            ("viewer_origin", "https://staff.portal.test:65536"),
            ("viewer_origin", "https://staff.portal.test/"),
            ("viewer_origin", "https://staff.portal.test/frontera/v2/control"),
            ("viewer_origin", "https://staff.portal.test?x=1"),
            ("viewer_origin", "https://staff.portal.test#frag"),
            ("viewer_origin", "https://user@staff.portal.test"),
            ("viewer_origin", "https://staff.portal.test."),
            ("viewer_origin", "https://localhost:8443"),
            ("viewer_origin", "https://127.0.0.1"),
            ("viewer_origin", "https://127.0.0.1:443"),
            ("viewer_origin", "https://127.0.0.1:1023"),
            ("viewer_origin", "https://127.0.0.1:01024"),
            ("viewer_origin", "https://100.70.20.31:8443"),
            ("viewer_origin", "https://[::1]:8443"),
            ("viewer_origin", "https://frontera-host.invalid"),
            ("viewer_origin", "https://portal.invalid"),
            ("viewer_origin", "https://sub.frontera-host.invalid"),
            ("viewer_origin", "https://staff.localhost"),
            ("viewer_origin", "https://staff.portal.localhost"),
            ("viewer_origin", "https://xn--staff-kva.portal.test"),
            ("viewer_origin", "https://staff.xn--portal-kva.test"),
            ("viewer_origin", "https://staff.sub-xn--puny.test"),
            ("viewer_origin", "https://staff.portal.xn--p1ai"),
            ("viewer_origin", "https://staff.portal.a"),
            ("viewer_origin", f"https://staff.portal.{'a' * 64}"),
            ("viewer_origin", "https://staff.portal.c0m"),
            ("viewer_origin", "https://staff.portal.123"),
            ("viewer_origin", "https://staff.portal.ab-cd"),
            ("viewer_origin", "https://staff.frontera.internal"),
            ("host_socket_target", "https://host.relay.test"),
            ("host_socket_target", "ws://host.relay.test"),
            ("host_socket_target", "wss://HOST.relay.test"),
            ("host_socket_target", "wss://host.relay.test:443"),
            ("host_socket_target", "wss://host.relay.test/"),
            ("host_socket_target", "wss://host.relay.test/frontera/v2/control"),
            ("host_socket_target", "wss://127.0.0.1"),
            ("host_socket_target", "wss://127.0.0.1:443"),
            ("host_socket_target", "wss://127.0.0.1:1"),
            ("host_socket_target", "wss://127.0.0.1:01024"),
            ("host_socket_target", "wss://10.0.0.2:9443"),
            ("host_socket_target", "wss://frontera-host.invalid"),
            ("host_socket_target", "wss://relay.invalid"),
            ("host_socket_target", "wss://host.localhost"),
            ("host_socket_target", "wss://xn--host-kva.relay.test"),
            ("host_socket_target", "wss://host.xn--relay-kva.test"),
            ("host_socket_target", "wss://host.relay.xn--p1ai"),
            ("host_socket_target", "wss://host.relay.z"),
            ("host_socket_target", f"wss://host.relay.{'z' * 64}"),
            ("host_socket_target", "wss://host.relay.t3st"),
            ("host_socket_target", "wss://admin.frontera.internal"),
            ("host_socket_target", "wss://staff.portal.test"),
            ("host_socket_target", "wss://staff.portal.test:9443"),
        ):
            with self.subTest(field=field, bad_url=bad_url), self.assertRaises(ValueError):
                render("apache", self.links, {**self.config, field: bad_url})

        for bad_path in ("relative/tls", "/", "/fixture/tls/", "/fixture//tls", "/fixture/../tls", "/fixture/unsafe tls", "/fixture/tls\n", "/fixture/@tls"):
            with self.subTest(bad_tls_dir=bad_path), self.assertRaises(ValueError):
                render("gateway", {**self.links, "gateway_tls_dir": bad_path}, self.config)
            with self.subTest(bad_secret_path=bad_path):
                if "@" in bad_path or " " in bad_path:
                    continue
                with self.assertRaises(ValueError):
                    render("gateway", self.links, {**self.config, "secret_file": bad_path})
        for char in ("\x00", "\n", "\x7f", "\x80", "\x9f", "\ud800"):
            with self.subTest(char=repr(char)), self.assertRaises(ValueError):
                render("gateway", self.links, {**self.config, "secret_file": f"/fixture/secret{char}"})

        for bad_listen in (
            "0.0.0.0:21001", "localhost:21001", "[127.0.0.1]:21001", "127.0.0.1:021001",
            "127.0.0.1:0", "127.0.0.1:1", "127.0.0.1:80", "127.0.0.1:443", "127.0.0.1:1023", "127.0.0.1:65536",
        ):
            with self.subTest(bad_listen=bad_listen), self.assertRaises(ValueError):
                render("gateway", self.links, {**self.config, "viewer_listen": bad_listen})

        overlap = make_links(phase="overlap")
        for label, mutator in (
            ("wrong_sni", lambda d: d["roles"]["admin"].__setitem__("server_name", "staff.frontera.internal")),
            ("upper_sni", lambda d: d["roles"]["admin"].__setitem__("server_name", "ADMIN.frontera.internal")),
            ("zero_pin", lambda d: d["roles"]["admin"].__setitem__("client_sha256", "0" * 64)),
            ("upper_pin", lambda d: d["roles"]["admin"].__setitem__("client_sha256", "A" * 64)),
            ("short_pin", lambda d: d["roles"]["admin"].__setitem__("client_sha256", "a" * 63)),
            ("same_role_old_new", lambda d: d["roles"]["admin"].__setitem__("previous_client_sha256", NEW_PINS["admin"])),
            ("cross_role_new_new", lambda d: d["roles"]["admin"].__setitem__("client_sha256", NEW_PINS["staff"])),
            ("cross_role_old_old", lambda d: d["roles"]["admin"].__setitem__("previous_client_sha256", OLD_PINS["staff"])),
            ("cross_role_prev_to_cur", lambda d: d["roles"]["admin"].__setitem__("previous_client_sha256", NEW_PINS["staff"])),
            ("cross_role_cur_to_prev", lambda d: d["roles"]["staff"].__setitem__("client_sha256", OLD_PINS["admin"])),
        ):
            with self.subTest(pin_case=label), self.assertRaises(ValueError):
                candidate = deepcopy(overlap)
                mutator(candidate)
                render("gateway", candidate, self.config)

        for label, links_mod, cfg_mod in (
            ("privileged_host_ingress", lambda d: d.__setitem__("host_ingress_port", 1023), lambda c: None),
            ("bool_host_ingress", lambda d: d.__setitem__("host_ingress_port", True), lambda c: None),
            ("same_gateway_port", lambda d: d["roles"]["admin"].__setitem__("gateway_port", 23002), lambda c: None),
            ("same_local_port", lambda d: d["roles"]["admin"].__setitem__("local_port", 24002), lambda c: None),
            ("gateway_vs_local", lambda d: d["roles"]["admin"].__setitem__("gateway_port", 24001), lambda c: None),
            ("host_ingress_vs_go", lambda d: d.__setitem__("host_ingress_port", 21003), lambda c: None),
            ("host_ingress_vs_local", lambda d: d.__setitem__("host_ingress_port", 24002), lambda c: None),
            ("go_listen_dup", lambda d: None, lambda c: c.__setitem__("viewer_listen", "127.0.0.1:21001")),
            ("local_vs_go", lambda d: d["roles"]["staff"].__setitem__("local_port", 21002), lambda c: None),
            ("role_on_443", lambda d: d["roles"]["admin"].__setitem__("gateway_port", 443), lambda c: (
                c.__setitem__("viewer_origin", "https://staff.portal.test:8443"),
                c.__setitem__("host_socket_target", "wss://host.relay.test:9443"),
            )),
            ("privileged_admin_gateway_port", lambda d: d["roles"]["admin"].__setitem__("gateway_port", 1023), lambda c: None),
            ("privileged_admin_local_port", lambda d: d["roles"]["admin"].__setitem__("local_port", 1023), lambda c: None),
            ("privileged_staff_local_port", lambda d: d["roles"]["staff"].__setitem__("local_port", 80), lambda c: None),
            ("viewer_port_vs_local", lambda d: None, lambda c: c.__setitem__("viewer_origin", "https://staff.portal.test:24002")),
            ("host_target_vs_ingress", lambda d: None, lambda c: c.__setitem__("host_socket_target", "wss://127.0.0.1:25001")),
            ("lab_loopback_same_port", lambda d: None, lambda c: (
                c.__setitem__("viewer_origin", "https://127.0.0.1:28443"),
                c.__setitem__("host_socket_target", "wss://127.0.0.1:28443"),
            )),
            ("lab_loopback_vs_dns_same_port", lambda d: None, lambda c: (
                c.__setitem__("viewer_origin", "https://127.0.0.1:28443"),
                c.__setitem__("host_socket_target", "wss://host.relay.test:28443"),
            )),
        ):
            with self.subTest(port_case=label), self.assertRaises(ValueError):
                l_copy, c_copy = deepcopy(self.links), deepcopy(self.config)
                links_mod(l_copy)
                cfg_mod(c_copy)
                render("gateway", l_copy, c_copy)

    def test_template_integrity_guards_and_silent_cli_failures(self):
        gw_template = RENDERER.with_name("gateway-v2.cfg.in").read_text(encoding="ascii")
        for mutated in (
            gw_template + "\nlisten employee\n    bind 127.0.0.1:29999\n",
            gw_template.replace("listen host\n", "listen host\n    bind 0.0.0.0:25001\n", 1),
            gw_template.replace("127.0.0.1:@HOST_INGRESS_PORT@", "127.0.0.1:@HOST_INGRESS_PORT@,127.0.0.1:25999", 1),
        ):
            with patch.object(Path, "read_text", return_value=mutated), self.assertRaises(ValueError):
                render("gateway")

        ap_template = RENDERER.with_name("apache-v2.conf.in").read_text(encoding="ascii")
        with patch.object(Path, "read_text", return_value=ap_template + "\nProxyPass / http://127.0.0.1:8080/\n"):
            with self.assertRaises(ValueError):
                render("apache")

        secret_marker = "TOP-SECRET-VALUE-998877"
        secret_arg_path = "/sensitive/dir/private-secret.json"
        self.assert_refused(self.cli(secret_marker), secret_marker)
        self.assert_refused(self.cli("gateway", secret_arg_path, secret_marker), secret_arg_path, secret_marker)

    def test_config_validation_and_alias_checks_precede_any_links_read(self):
        render_files = CORE["render_files"]
        links_path, config_path = "/fixture/links.json", "/fixture/config.json"
        cases = (
            (self.config, True),
            ({**self.config, "secret_file": links_path}, False),
            ({**self.config, "secret_file": config_path}, False),
            ({**self.config, "secret_file": "/fixture/./links.json"}, False),
            ({**self.config, "viewer_listen": "127.0.0.1:80"}, False),
        )
        for config, accepted in cases:
            config_raw = json.dumps(config).encode("ascii")
            links_raw = json.dumps(self.links).encode("ascii")
            with self.subTest(config=config), patch.object(sys, "platform", "linux"), \
                    patch.object(os, "geteuid", return_value=1000, create=True), \
                    patch.dict(render_files.__globals__) as globals_:
                reads = []
                def read_file(path, _limit, *, protected):
                    reads.append((path, protected))
                    return config_raw if path == config_path else links_raw
                globals_["read_input_file"] = read_file
                if accepted:
                    self.assertIn("listen admin", render_files("gateway", links_path, config_path))
                    self.assertEqual(reads, [(config_path, True), (links_path, False)])
                else:
                    with self.assertRaises(ValueError):
                        render_files("gateway", links_path, config_path)
                    self.assertEqual(reads, [(config_path, True)])

    @unittest.skipUnless(sys.platform == "linux" and os.geteuid() != 0, "real file ownership CLI requires non-root Linux")
    def test_linux_cli_renders_without_opening_secret_and_enforces_file_guards(self):
        absent_secret = self.root / "never-created.secret"
        links_path = self.json_file("links.json", make_links(phase="overlap"))
        cfg_data = {**self.config, "secret_file": str(absent_secret)}
        cfg_path = self.json_file("config.json", cfg_data)

        for component in ("gateway", "milepost", "apache"):
            with self.subTest(component=component):
                result = self.cli(component, str(links_path), str(cfg_path))
                self.assertEqual(result.returncode, 0)
                self.assertEqual(result.stderr, b"")
                self.assertEqual(
                    result.stdout.decode("ascii").replace("\r\n", "\n"),
                    render(component, make_links(phase="overlap"), cfg_data),
                )
                self.assertFalse(absent_secret.exists())

        cfg_path.chmod(0o400)
        self.assertEqual(self.cli("gateway", str(links_path), str(cfg_path)).returncode, 0)
        for mode in (0o640, 0o700, 0o4600, 0o2600, 0o1600):
            with self.subTest(mode=oct(mode)):
                cfg_path.chmod(mode)
                self.assert_refused(self.cli("gateway", str(links_path), str(cfg_path)), cfg_path, links_path, absent_secret)
        cfg_path.chmod(0o600)

        alias = self.root / "links-hardlink.json"
        os.link(links_path, alias)
        self.assert_refused(self.cli("gateway", str(alias), str(cfg_path)), alias, links_path)
        alias.unlink()

        symlink_cfg = self.root / "config-symlink.json"
        symlink_cfg.symlink_to(cfg_path)
        self.assert_refused(self.cli("gateway", str(links_path), str(symlink_cfg)), symlink_cfg, cfg_path)

        bad_secret_cfg = self.json_file("bad-secret-config.json", {**self.config, "secret_file": str(links_path)})
        self.assert_refused(self.cli("gateway", str(links_path), str(bad_secret_cfg)), links_path, bad_secret_cfg)


if __name__ == "__main__":
    unittest.main()
