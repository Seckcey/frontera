"""Offline checks for binding a links blueprint to a private pilot profile."""

import copy
import json
import os
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch


TOOL = Path(__file__).resolve().with_name("render_links.py")
RENDERER = runpy.run_path(str(TOOL))
LINUX_OWNER = sys.platform == "linux" and os.geteuid() != 0
BACKENDS = {"admin": 13001, "staff": 13002, "employee": 13003}
RELAY = "100.101.70.10"


def blueprint():
    return {
        **{name: "/review/links/" + name for name in RENDERER["TLS_DIRS"]},
        "roles": {
            role: {"gateway_port": 14000 + index, "local_port": 15000 + index,
                   "server_name": role + ".links.invalid", "client_sha256": str(index) * 64}
            for index, role in enumerate(BACKENDS, 1)
        },
    }


def profile(secret="/review/unused-synthetic-secret"):
    return {
        "admin_listen": "127.0.0.1:13001",
        "signal_listen": "127.0.0.1:13002",
        "employee_signal_listen": "127.0.0.1:13003",
        "host_signal_listen": "127.0.0.1:13004",
        "viewer_origin": "https://staff.portal.invalid",
        "employee_origin": "https://employee.portal.invalid",
        "host_origin": "https://host.fixture-tailnet.ts.net",
        "secret_file": secret,
        "scope": {"tenant_id": 181, "client_id": 271, "agent_id": 371, "staff_user_id": 471},
        "viewer_ip": "100.101.70.8",
        "host_ip": "100.101.70.9",
        "relay_ip": RELAY,
    }


def encoded(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode("ascii")


def bound(plan, fields=None):
    address, ports, _ = RENDERER["pilot_binding"](encoded(profile() if fields is None else fields))
    return RENDERER["bind_plan"](plan, address, ports)


class BindingTests(unittest.TestCase):
    def test_blueprint_projects_only_gateway_address_and_role_ports(self):
        plan = blueprint()
        original = copy.deepcopy(plan)
        address, ports, _ = RENDERER["pilot_binding"](encoded(profile()))
        self.assertEqual((address, ports), (RELAY, BACKENDS))
        with patch.object(Path, "read_text", side_effect=AssertionError("bind read a template")):
            result = RENDERER["bind_plan"](plan, address, ports)
        expected = copy.deepcopy(plan)
        expected["gateway_ip"] = RELAY
        for role, port in BACKENDS.items():
            expected["roles"][role]["go_port"] = port
        self.assertEqual(result, expected)
        self.assertEqual(plan, original)
        for private in (b"secret", b"origin", b"scope", b"host_ip", b"viewer_ip", b"13004",
                        b"100.101.70.8", b"100.101.70.9"):
            self.assertNotIn(private, encoded(result))

        gateway = RENDERER["render_links"]("gateway", result)
        for role, port in BACKENDS.items():
            self.assertIn(f"127.0.0.1:{port}", gateway)
            self.assertIn(f"{RELAY}:{expected['roles'][role]['gateway_port']}", gateway)
        for component in ("milepost", "safeharbor"):
            self.assertIn(RELAY + ":", RENDERER["render_links"](component, result))
        self.assertNotIn("127.0.0.1:13004", gateway)

    def test_complete_plan_recheck_rejects_crossed_or_replaced_values(self):
        correct = bound(blueprint())
        self.assertEqual(bound(json.loads(encoded(correct))), correct)
        for field, value in (("relay_ip", "100.101.70.12"),
                             ("signal_listen", "127.0.0.1:13007")):
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, "does not match"):
                bound(correct, {**profile(), field: value})
        for first, second in (("admin", "staff"), ("staff", "employee")):
            crossed = copy.deepcopy(correct)
            left, right = crossed["roles"][first], crossed["roles"][second]
            left["go_port"], right["go_port"] = right["go_port"], left["go_port"]
            with self.subTest(first=first, second=second), self.assertRaisesRegex(ValueError, "does not match"):
                bound(crossed)
        with self.assertRaisesRegex(ValueError, "does not match"):
            bound(correct, {**profile(), "signal_listen": "127.0.0.1:13004", "host_signal_listen": "127.0.0.1:13002"})

    def test_partial_overrides_and_extra_fields_are_rejected(self):
        partial_role = blueprint()
        partial_role["roles"]["admin"]["go_port"] = 13001
        missing_role = bound(blueprint())
        del missing_role["roles"]["employee"]["go_port"]
        extra_role = blueprint()
        extra_role["roles"]["host"] = {}
        for plan in (partial_role, missing_role, extra_role, {**blueprint(), "gateway_ip": RELAY},
                     {**blueprint(), "viewer_origin": "https://unexpected.invalid"}):
            with self.subTest(plan=plan), self.assertRaises(ValueError):
                bound(plan)

    def test_binding_reuses_existing_plan_validation(self):
        for field, value in (("gateway_port", True), ("local_port", 15002),
                             ("server_name", "bad name.invalid"), ("client_sha256", "0" * 64)):
            plan = blueprint()
            plan["roles"]["admin"][field] = value
            with self.subTest(field=field), self.assertRaises(ValueError):
                bound(plan)
        with self.assertRaises(ValueError):
            bound({**blueprint(), "gateway_tls_dir": "/review/../keys"})
        for alias in ("127.0.0.1", "100.101.70.010", "100.64.0.0", "100.127.255.255"):
            with self.subTest(alias=alias), self.assertRaises(ValueError):
                bound(blueprint(), {**profile(), "relay_ip": alias})

    def test_exact_loopback_ports_include_hidden_host(self):
        for value in ("127.0.0.1:0", "127.0.0.1:065535", "127.0.0.1:65536", "127.0.0.1:１",
                      "127.0.0.1:13004 ", "[127.0.0.1]:13004", "127.0.0.2:13004", "0.0.0.0:13004", None):
            with self.subTest(value=value), self.assertRaises(ValueError):
                bound(blueprint(), {**profile(), "host_signal_listen": value})
        with self.assertRaisesRegex(ValueError, "must be distinct"):
            bound(blueprint(), {**profile(), "host_signal_listen": profile()["employee_signal_listen"]})
        low = bound(blueprint(), {**profile(), "admin_listen": "127.0.0.1:1", "host_signal_listen": "127.0.0.1:65535"})
        self.assertEqual(low["roles"]["admin"]["go_port"], 1)

    def test_profile_rejects_extra_fields_escaped_keys_and_duplicates(self):
        raw = encoded(profile())
        for data in (raw + b"{}", b"\xff" + raw, raw.replace(b'"tenant_id":181', b'"tenant_id":181,"tenant_id":191'),
                     raw.replace(b'"admin_listen"', br'"\u0061dmin_listen"'),
                     raw.replace(b'"staff_user_id"', br'"staff_user_i\u0064"'),
                     b'{"admin_listen":"127.0.0.1:13001",' + raw[1:],
                     b'{"\\u0061dmin_listen":"127.0.0.1:13001",' + raw[1:],
                     encoded({**profile(), "unexpected": "synthetic"}),
                     encoded({**profile(), "scope": {**profile()["scope"], "extra": 1}})):
            with self.subTest(data=data), self.assertRaises(ValueError):
                RENDERER["pilot_binding"](data)
        with self.assertRaises(ValueError):
            RENDERER["read_bind_json"](b'{"roles":{"admin":{},"admin":{}}}')

    def test_lexical_paths_and_unsupported_platform(self):
        self.assertEqual(RENDERER["canonical_parts"]("/review/pilot.json"), ["review", "pilot.json"])
        for path in ("pilot.json", "/review/../pilot.json", "//review/pilot.json", "/review/./pilot.json",
                     "/review/pilot.json/", "/review/bad\x00name", "/review/bad\udcff"):
            with self.subTest(path=path), self.assertRaises(ValueError):
                RENDERER["canonical_parts"](path)
        if not LINUX_OWNER:
            with self.assertRaisesRegex(ValueError, "non-root Linux"):
                RENDERER["bind_files"]("/unused/links.json", "/unused/pilot.json")


@unittest.skipUnless(LINUX_OWNER, "Linux non-root descriptor and permission checks")
class BindFileTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.standalone = self.root / TOOL.name
        self.standalone.write_bytes(TOOL.read_bytes())
        self.plan = self.root / "links.json"
        self.pilot = self.root / "pilot.json"
        self.secret = self.root / "unused-synthetic-secret"
        self.plan.write_bytes(encoded(blueprint()))
        self.pilot.write_bytes(encoded(profile(str(self.secret))))
        self.pilot.chmod(0o600)

    def cli(self, *, pilot=None, links=None):
        return subprocess.run([sys.executable, "-I", "-B", str(self.standalone), "bind", str(links or self.plan),
                               str(pilot or self.pilot)], capture_output=True, timeout=5)

    def refused(self, **paths):
        result = self.cli(**paths)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(result.stdout, b"")
        self.assertTrue(result.stderr.startswith(b"FAIL "))
        self.assertNotIn(os.fsencode(self.root), result.stderr)
        self.assertNotIn(b"unused-synthetic-secret", result.stderr)
        return result

    def test_cli_round_trip_with_no_secret_or_template_reads(self):
        before = self.pilot.read_bytes()
        self.pilot.chmod(0o400)
        result = self.cli()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, encoded(bound(blueprint())) + b"\n")
        self.assertEqual(result.stderr, b"")
        self.assertFalse(self.secret.exists())
        self.assertEqual(self.pilot.read_bytes(), before)
        self.plan.write_bytes(result.stdout)
        self.assertEqual(self.cli().stdout, result.stdout)

    def test_file_mode_symlinks_special_files_and_size(self):
        for mode in (0o640, 0o604, 0o200):
            with self.subTest(mode=mode):
                self.pilot.chmod(mode)
                self.refused()
        self.pilot.chmod(0o600)
        alias = self.root / "alias.json"
        alias.symlink_to(self.pilot)
        self.refused(pilot=alias)
        ancestor = self.root / "ancestor"
        ancestor.symlink_to(self.root, target_is_directory=True)
        self.refused(pilot=ancestor / self.pilot.name)
        self.refused(pilot=str(self.root) + "/./" + self.pilot.name)
        fifo = self.root / "fifo"
        os.mkfifo(fifo, 0o600)
        self.refused(pilot=fifo)
        self.pilot.write_bytes(b" " * (RENDERER["PILOT_LIMIT"] + 1))
        self.refused()

    def test_secret_path_and_hard_link_are_rejected_as_links_inputs(self):
        self.secret.write_bytes(b"synthetic contents must not be read as a plan\n")
        self.secret.chmod(0o600)
        self.assertIn(b"cannot be the broker secret", self.refused(links=self.secret).stderr)
        alias = self.root / "secret-alias.json"
        os.link(self.secret, alias)
        self.assertIn(b"hard-link alias", self.refused(links=alias).stderr)


if __name__ == "__main__":
    unittest.main()
