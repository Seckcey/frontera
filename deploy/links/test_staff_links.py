"""Offline staff-only link schema and compatibility tests."""

from copy import deepcopy
import json
import os
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch


RENDERER = Path(__file__).with_name("render_links.py").resolve()
CORE = runpy.run_path(str(RENDERER))
STAFF_ROLES = ("admin", "staff")
ALL_ROLES = (*STAFF_ROLES, "employee")
PILOT = {
    "admin_listen": "127.0.0.1:21001",
    "signal_listen": "127.0.0.1:21002",
    "employee_signal_listen": "127.0.0.1:21003",
    "host_signal_listen": "127.0.0.1:21004",
    "viewer_origin": "https://staff.portal.test",
    "employee_origin": "https://employee.portal.test",
    "host_origin": "https://host.fixture.ts.net",
    "viewer_ip": "100.70.20.31",
    "host_ip": "100.70.20.32",
    "relay_ip": "100.70.20.33",
    "secret_file": "/fixture/never-read.secret",
    "scope": {"tenant_id": 11, "client_id": 23, "agent_id": 31, "staff_user_id": 42},
}


def blueprint(*, full=False):
    result = {
        "gateway_tls_dir": "/fixture/gateway/tls",
        "milepost_tls_dir": "/fixture/milepost/tls",
        "roles": {
            role: {
                "gateway_port": 23000 + index, "local_port": 24000 + index,
                "server_name": f"{role}.frontera.internal", "client_sha256": str(index) * 64,
            }
            for index, role in enumerate(ALL_ROLES if full else STAFF_ROLES, start=1)
        },
    }
    if full:
        result["safeharbor_tls_dir"] = "/fixture/safeharbor/tls"
        result["roles"]["employee"]["server_name"] = "employee.legacy.test"
    return result


def binding(pilot=PILOT, *, staff_only=True):
    return CORE["pilot_binding"](json.dumps(pilot).encode("ascii"), staff_only=staff_only)


def expected_plan(*, full=False):
    result = blueprint(full=full)
    result["gateway_ip"] = "100.70.20.33"
    for index, row in enumerate(result["roles"].values(), start=1):
        row["go_port"] = 21000 + index
    return result


def render(component, plan):
    return CORE["render_links"](component, plan)


class StaffLinksTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory(prefix="frontera-staff-links-"))).resolve()
        self.plan = expected_plan()

    def json_file(self, name, value):
        path = self.root / name
        path.write_text(json.dumps(value), encoding="ascii")
        path.chmod(0o600)
        return path

    def cli(self, *args):
        return subprocess.run(
            [sys.executable, "-I", "-B", str(RENDERER), *args], cwd=self.root,
            stdin=subprocess.DEVNULL, capture_output=True, timeout=10,
        )

    def assert_refused(self, result):
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(result.stdout, b"")
        self.assertTrue(result.stderr.startswith(b"FAIL "))

    def test_staff_binding_derives_two_roles_and_rechecks_exact_mapping(self):
        relay, ports, _ = binding()
        self.assertEqual(ports, {"admin": 21001, "staff": 21002})
        source = blueprint()
        self.assertEqual(CORE["bind_plan"](source, relay, ports, staff_only=True), self.plan)
        self.assertEqual(source, blueprint())
        self.assertEqual(CORE["bind_plan"](self.plan, relay, ports, staff_only=True), self.plan)
        for path, value in (
            (("gateway_ip",), "100.70.20.30"),
            (("roles", "admin", "go_port"), 21003),
            (("roles", "staff", "go_port"), 21004),
        ):
            with self.subTest(path=path, value=value):
                changed = deepcopy(self.plan)
                if len(path) == 1:
                    changed[path[0]] = value
                else:
                    changed[path[0]][path[1]][path[2]] = value
                with self.assertRaises(ValueError):
                    CORE["bind_plan"](changed, relay, ports, staff_only=True)
        swapped = deepcopy(self.plan)
        swapped["roles"]["admin"]["go_port"], swapped["roles"]["staff"]["go_port"] = 21002, 21001
        with self.assertRaises(ValueError):
            CORE["bind_plan"](swapped, relay, ports, staff_only=True)

    def test_unused_pilot_listeners_still_validate(self):
        for field, value in (
            ("employee_signal_listen", PILOT["host_signal_listen"]),
            ("host_signal_listen", PILOT["admin_listen"]),
            ("host_signal_listen", "[127.0.0.1]:21004"),
            ("employee_signal_listen", "127.0.0.1:021003"),
            ("host_signal_listen", "127.0.0.1:65536"),
            ("employee_signal_listen", None),
        ):
            with self.subTest(field=field, value=value), self.assertRaises(ValueError):
                changed = {**PILOT, field: value}
                if value is None:
                    del changed[field]
                binding(changed)

    def test_staff_schema_rejects_extra_roles_members_and_blended_blueprints(self):
        relay, ports, _ = binding()
        for plan in (
            {**self.plan, "safeharbor_tls_dir": "/fixture/safeharbor/tls"},
            {**self.plan, "roles": {**self.plan["roles"], "employee": expected_plan(full=True)["roles"]["employee"]}},
            {**self.plan, "roles": {"admin": self.plan["roles"]["admin"]}},
            {**self.plan, "roles": {**self.plan["roles"], "admin": {**self.plan["roles"]["admin"], "pin": "x"}}},
            expected_plan(full=True),
        ):
            with self.assertRaises(ValueError):
                render("gateway-staff", plan)
            with self.assertRaises(ValueError):
                CORE["bind_plan"](plan, relay, ports, staff_only=True)
        for source in (
            {**blueprint(), "safeharbor_tls_dir": "/fixture/safeharbor/tls"},
            {**blueprint(), "roles": {**blueprint()["roles"], "admin": self.plan["roles"]["admin"]}},
            blueprint(full=True),
        ):
            with self.assertRaises(ValueError):
                CORE["bind_plan"](source, relay, ports, staff_only=True)
        for component in ("gateway", "milepost", "safeharbor", "safeharbor-staff"):
            with self.subTest(component=component), self.assertRaises(ValueError):
                render(component, self.plan)

    def test_staff_tls_names_ports_paths_and_pins_are_closed(self):
        for field, value in (
            ("server_name", "staff.frontera.internal"),
            ("server_name", "admin.somewhere.test"),
            ("server_name", "ADMIN.frontera.internal"),
            ("server_name", "admin.frontera.internal."),
            ("client_sha256", self.plan["roles"]["staff"]["client_sha256"]),
            ("client_sha256", "0" * 64),
            ("client_sha256", "A" * 64),
            ("gateway_port", self.plan["roles"]["staff"]["gateway_port"]),
            ("local_port", self.plan["roles"]["staff"]["local_port"]),
            ("go_port", self.plan["roles"]["staff"]["go_port"]),
            ("go_port", True),
            ("local_port", 65536),
        ):
            with self.subTest(field=field, value=value), self.assertRaises(ValueError):
                changed = deepcopy(self.plan)
                changed["roles"]["admin"][field] = value
                render("gateway-staff", changed)
        for changed in (
            {**self.plan, "gateway_ip": "127.0.0.1"},
            {**self.plan, "gateway_tls_dir": "/fixture/../tls"},
            {**self.plan, "milepost_tls_dir": "/fixture/unsafe tls"},
        ):
            with self.assertRaises(ValueError):
                render("milepost-staff", changed)

    def test_legacy_output_and_exact_staff_listener_bytes(self):
        full = expected_plan(full=True)
        relay, ports, _ = binding(staff_only=False)
        self.assertEqual(ports, {"admin": 21001, "staff": 21002, "employee": 21003})
        self.assertEqual(CORE["bind_plan"](blueprint(full=True), relay, ports), full)
        self.assertEqual(CORE["bind_plan"](full, relay, ports), full)
        with self.assertRaises(ValueError):
            CORE["bind_plan"](blueprint(), relay, ports)

        values = {key.upper(): value for key, value in full.items() if key != "roles"}
        values.update({f"{role.upper()}_{key.upper()}": str(value)
                       for role, fields in full["roles"].items() for key, value in fields.items()})
        full_path = self.json_file("full.json", full)
        for component in ("gateway", "milepost", "safeharbor"):
            with self.subTest(component=component):
                expected = RENDERER.with_name(f"{component}.cfg.in").read_text(encoding="ascii")
                for token, value in values.items():
                    expected = expected.replace(f"@{token}@", value)
                self.assertEqual(render(component, full), expected)
                result = self.cli(component, full_path)
                self.assertEqual(result.returncode, 0)
                self.assertEqual(result.stdout.decode("ascii").replace("\r\n", "\n"), expected)

        plan_path = self.json_file("staff.json", self.plan)
        for component, old in (
            ("gateway-staff", render("gateway", full).split("listen employee\n", 1)[0]),
            ("milepost-staff", render("milepost", full)),
        ):
            with self.subTest(component=component):
                result = self.cli(component, plan_path)
                self.assertEqual(result.returncode, 0)
                self.assertEqual(result.stdout.decode("ascii").replace("\r\n", "\n"), old)
                self.assertNotIn("employee", old)
                self.assertNotIn("safeharbor", old)
                self.assertNotIn(PILOT["secret_file"], old)
                self.assert_refused(self.cli(component, full_path))
        self.assertIn("listen employee\n", render("gateway", full))
        self.assert_refused(self.cli("safeharbor-staff", plan_path))

    def test_staff_template_rejects_extra_frontend(self):
        template = RENDERER.with_name("gateway.cfg.in").read_text(encoding="ascii")
        changed = template.replace("listen staff\n", "  frontend extra\n\nlisten staff\n")
        self.assertNotEqual(changed, template)
        with patch.object(Path, "read_text", return_value=changed), self.assertRaises(ValueError):
            render("gateway-staff", self.plan)

    def test_staff_templates_reject_missing_or_additional_binds(self):
        extra = "\tbind\t127.0.0.1:23456\n"
        for name in ("gateway", "milepost"):
            template = RENDERER.with_name(f"{name}.cfg.in").read_text(encoding="ascii")
            first_bind = next(line for line in template.splitlines() if line.lstrip().startswith("bind "))
            address = first_bind.split()[1]
            for label, changed in (
                ("preamble", template.replace("defaults\n", "defaults\n" + extra, 1)),
                ("admin", template.replace("listen admin\n", "listen admin\n" + extra, 1)),
                ("staff", template.replace("listen staff\n", "listen staff\n" + extra, 1)),
                ("missing", template.replace(first_bind, "", 1)),
                ("address list", template.replace(address, address + ",127.0.0.1:23456", 1)),
            ):
                with self.subTest(component=name, mutation=label):
                    self.assertNotEqual(changed, template)
                    with patch.object(Path, "read_text", return_value=changed), self.assertRaisesRegex(ValueError, "bind"):
                        render(name + "-staff", self.plan)

    def test_malformed_render_usage_includes_all_modes(self):
        result = self.cli("gateway-staff")
        self.assert_refused(result)
        self.assertIn(b"gateway|milepost|safeharbor|gateway-staff|milepost-staff plan.json", result.stderr)

    def test_duplicate_members_fail_in_render_and_binding(self):
        text = json.dumps(self.plan)
        plan = self.root / "duplicate.json"
        for fragment in ('"roles": {', '"admin": {', '"go_port": 21001'):
            if fragment.endswith("{"):
                duplicate = text.replace(fragment, fragment[:-1] + "null, " + fragment, 1)
            else:
                duplicate = text.replace(fragment, fragment + ", " + fragment, 1)
            self.assertNotEqual(duplicate, text)
            plan.write_text(duplicate, encoding="ascii")
            self.assert_refused(self.cli("gateway-staff", plan))
            with self.assertRaises(ValueError):
                CORE["read_bind_json"](duplicate.encode("ascii"))

    @unittest.skipUnless(sys.platform == "linux" and os.geteuid() != 0, "real bind CLI requires non-root Linux")
    def test_bind_cli_uses_protected_files_without_reading_the_secret(self):
        absent_secret = self.root / "deliberately-absent.secret"
        pilot = self.json_file("pilot.json", {**PILOT, "secret_file": str(absent_secret)})
        source = self.json_file("blueprint.json", blueprint())
        bound = self.cli("bind-staff", source, pilot)
        self.assertEqual(bound.returncode, 0)
        self.assertEqual(json.loads(bound.stdout), self.plan)
        self.assertNotIn(str(absent_secret).encode(), bound.stdout)
        complete = self.json_file("staff.json", json.loads(bound.stdout))
        rechecked = self.cli("bind-staff", complete, pilot)
        self.assertEqual(rechecked.returncode, 0)
        self.assertEqual(rechecked.stdout, bound.stdout)

        full = self.json_file("full.json", blueprint(full=True))
        legacy = self.cli("bind", full, pilot)
        self.assertEqual(legacy.returncode, 0)
        self.assertEqual(json.loads(legacy.stdout), expected_plan(full=True))
        self.assert_refused(self.cli("bind", source, pilot))
        self.assert_refused(self.cli("bind-staff", full, pilot))

        pilot.chmod(0o640)
        self.assert_refused(self.cli("bind-staff", source, pilot))
        pilot = self.json_file("pilot.json", {**PILOT, "secret_file": str(source)})
        self.assert_refused(self.cli("bind-staff", source, pilot))


if __name__ == "__main__":
    unittest.main()
