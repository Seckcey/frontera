"""Package checks and unprivileged staging regressions using synthetic fixtures."""

from contextlib import contextmanager
import io
import json
import os
from pathlib import Path
import runpy
import stat
import struct
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
import warnings
import zipfile


HERE = Path(__file__).resolve().parent
BUILDER = runpy.run_path(str(HERE / "build_kit.py"))
KIT = BUILDER["KIT"]
GLOBALS = KIT["run"].__globals__
KitError = KIT["KitError"]
NAME = "frontera-staff-v2-test"


def fixture_payload():
    elf = bytearray(120)
    elf[:7] = b"\x7fELF\x02\x01\x01"
    struct.pack_into("<HH", elf, 16, 2, 62)
    struct.pack_into("<Q", elf, 32, 64)
    struct.pack_into("<HH", elf, 54, 56, 1)
    struct.pack_into("<I", elf, 64, 1)
    payload = {name: name.encode("ascii") for name in KIT["MODES"]}
    payload[KIT["GATEWAY"]] = bytes(elf)
    payload[KIT["MANIFEST"]] = KIT["manifest_bytes"](payload)
    return payload


class PackageTests(unittest.TestCase):
    def setUp(self):
        self.payload = fixture_payload()
        self.package = BUILDER["encode_package"](self.payload)
        self.sha = KIT["digest"](self.package)
        self.enterContext(patch.dict(GLOBALS, GATEWAY_SHA256=KIT["digest"](self.payload[KIT["GATEWAY"]])))

    def test_identical_inputs_produce_identical_package(self):
        reversed_payload = dict(reversed(list(self.payload.items())))
        self.assertEqual(BUILDER["encode_package"](reversed_payload), self.package)
        self.assertEqual(KIT["decode_package"](self.package, self.sha), self.payload)

    def test_external_package_pin_detects_tamper(self):
        with self.assertRaisesRegex(KitError, "package SHA-256 mismatch"):
            KIT["decode_package"](self.package + b"x", self.sha)

    def test_changed_payload_needs_matching_manifest(self):
        self.payload["deploy/links/render_staff_v2.py"] += b"tamper"
        package = BUILDER["encode_package"](self.payload)
        with self.assertRaisesRegex(KitError, "manifest mismatch"):
            KIT["decode_package"](package, KIT["digest"](package))

    def test_pinned_binary_cannot_be_replaced(self):
        self.payload[KIT["GATEWAY"]] += b"tamper"
        self.payload[KIT["MANIFEST"]] = KIT["manifest_bytes"](self.payload)
        package = BUILDER["encode_package"](self.payload)
        with self.assertRaisesRegex(KitError, "unexpected gateway SHA-256"):
            KIT["decode_package"](package, KIT["digest"](package))

    def test_package_refuses_traversal_duplicate_or_symlink(self):
        for kind in ("traversal", "duplicate", "symlink"):
            with self.subTest(kind=kind):
                target = io.BytesIO()
                with zipfile.ZipFile(io.BytesIO(self.package)) as current, zipfile.ZipFile(target, "w") as altered:
                    for member in current.infolist():
                        data = current.read(member)
                        if kind == "symlink" and member.filename == KIT["GATEWAY"]:
                            member.external_attr = (stat.S_IFLNK | 0o777) << 16
                        altered.writestr(member, data)
                    if kind == "traversal":
                        altered.writestr("../escape", b"payload")
                    elif kind == "duplicate":
                        with warnings.catch_warnings():
                            warnings.simplefilter("ignore", UserWarning)
                            altered.writestr(KIT["GATEWAY"], b"payload")
                package = target.getvalue()
                with self.assertRaises(KitError):
                    KIT["decode_package"](package, KIT["digest"](package))

    def test_wrong_host_and_architecture(self):
        with patch.object(KIT["platform"], "system", return_value="Linux"):
            with patch.object(KIT["platform"], "machine", return_value="aarch64"):
                with self.assertRaisesRegex(KitError, "x86_64"):
                    KIT["check_host"]()
            with patch.object(KIT["platform"], "machine", return_value="x86_64"):
                with patch.object(KIT["platform"], "node", return_value="wrong-host"):
                    with self.assertRaisesRegex(KitError, "hostname"):
                        KIT["check_host"]()

    def test_arm_and_dynamic_elf_files_are_refused(self):
        gateway = bytearray(self.payload[KIT["GATEWAY"]])
        struct.pack_into("<H", gateway, 18, 183)
        with self.assertRaisesRegex(KitError, "unexpected ELF headers"):
            KIT["check_gateway_elf"](gateway)
        struct.pack_into("<H", gateway, 18, 62)
        struct.pack_into("<I", gateway, 64, 3)
        with self.assertRaisesRegex(KitError, "statically linked"):
            KIT["check_gateway_elf"](gateway)


@unittest.skipUnless(sys.platform == "linux" and os.getuid() > 0, "requires an unprivileged Linux user")
class StageTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.payload = fixture_payload()
        self.package = self.root / "package.zip"
        package = BUILDER["encode_package"](self.payload)
        self.package.write_bytes(package)
        self.sha = KIT["digest"](package)
        self.target = self.root / NAME
        self.enterContext(patch.dict(GLOBALS, home_directory=self.fixture_home,
                                     GATEWAY_SHA256=KIT["digest"](self.payload[KIT["GATEWAY"]])))
        self.enterContext(patch.object(KIT["platform"], "node", return_value="frontera-01"))

    @contextmanager
    def fixture_home(self):
        with KIT["open_fd"](self.root, KIT["directory_flags"]()) as descriptor:
            yield self.root, descriptor

    def run_kit(self, action, name=NAME):
        return KIT["run"](action, name, self.package, self.sha)

    def test_stock_stage_verify_reentry_and_rollback(self):
        with patch.dict(GLOBALS, smoke=lambda *_: None):
            self.assertEqual(self.run_kit("stage"), self.target)
        self.assertEqual(stat.S_IMODE(self.target.stat().st_mode), 0o700)
        self.assertEqual(self.run_kit("verify"), self.target)
        with self.assertRaises(FileExistsError):
            self.run_kit("stage")
        self.assertEqual(self.run_kit("rollback"), self.target)
        self.assertEqual(set(self.root.iterdir()), {self.package})

    def test_partial_write_failure_removes_only_owned_entries(self):
        original = GLOBALS["write_owned"]

        def fail_after_write(*args):
            original(*args)
            if args[1] == "check_staff_identity.py":
                raise OSError("synthetic write failure")

        kept = self.root / "keep.txt"
        kept.write_text("keep", encoding="ascii")
        with patch.dict(GLOBALS, write_owned=fail_after_write):
            with self.assertRaisesRegex(OSError, "synthetic write failure"):
                self.run_kit("stage")
        self.assertEqual(set(self.root.iterdir()), {self.package, kept})

    def test_changed_or_extra_file_refuses_rollback_before_removing_anything(self):
        with patch.dict(GLOBALS, smoke=lambda *_: None):
            self.run_kit("stage")
        changed = self.target / "deploy/links/gateway-v2.cfg.in"
        extra = self.target / "extra"
        changed.write_bytes(b"x" * len(self.payload["deploy/links/gateway-v2.cfg.in"]))
        with self.assertRaisesRegex(KitError, "file contents differ"):
            self.run_kit("rollback")
        self.assertTrue((self.target / KIT["GATEWAY"]).is_file())
        changed.write_bytes(self.payload["deploy/links/gateway-v2.cfg.in"])
        extra.write_bytes(b"keep")
        with self.assertRaisesRegex(KitError, "unexpected entries"):
            self.run_kit("rollback")
        self.assertEqual(extra.read_bytes(), b"keep")
        self.assertTrue(changed.is_file())

    def test_link_and_traversal_refusals(self):
        with self.assertRaisesRegex(KitError, "invalid stage directory name"):
            self.run_kit("stage", "../escape")
        outside = self.root / "outside"
        outside.mkdir()
        self.target.symlink_to(outside, target_is_directory=True)
        with self.assertRaises(FileExistsError):
            self.run_kit("stage")
        with self.assertRaises(OSError):
            self.run_kit("rollback")
        self.target.unlink()
        with patch.dict(GLOBALS, smoke=lambda *_: None):
            self.run_kit("stage")
        file = self.target / KIT["GATEWAY"]
        hardlink = outside / "hardlink"
        os.link(file, hardlink)
        with self.assertRaisesRegex(KitError, "metadata differs"):
            self.run_kit("rollback")
        file.unlink()
        file.symlink_to(hardlink)
        with self.assertRaises(OSError):
            self.run_kit("rollback")
        self.assertEqual(hardlink.read_bytes(), self.payload[KIT["GATEWAY"]])

    def test_smoke_uses_nobind_arguments_and_cleans_after_error(self):
        calls = []

        def launch(args, **kwargs):
            self.assertEqual(args[:2], ["/proc/self/fd/42", "-config"])
            self.assertEqual(len(args), 3)
            self.assertEqual(kwargs["timeout"], 10)
            self.assertEqual(kwargs["pass_fds"], (42,))
            config = Path(args[2])
            self.assertEqual(stat.S_IMODE(config.parent.stat().st_mode), 0o700)
            self.assertEqual(stat.S_IMODE(config.stat().st_mode), 0o600)
            data = json.loads(config.read_text(encoding="ascii"))
            secret = Path(data["secret_file"])
            self.assertEqual(stat.S_IMODE(secret.stat().st_mode), 0o600)
            self.assertRegex(secret.read_text(encoding="ascii"), r"^[0-9a-f]{64}$")
            self.assertNotEqual(secret.read_text(encoding="ascii"), "0" * 64)
            self.assertEqual(len({data[f"{role}_listen"] for role in ("admin", "viewer", "host")}), 3)
            calls.append(data["tenant_id"])
            if len(calls) > 1:
                raise subprocess.TimeoutExpired(args, 10)
            return subprocess.CompletedProcess(args, 0)

        with patch.object(subprocess, "run", side_effect=launch):
            with self.assertRaises(subprocess.TimeoutExpired):
                KIT["smoke"](42, self.root)
        self.assertEqual(calls, [1, 0])
        self.assertEqual(set(self.root.iterdir()), {self.package})


if __name__ == "__main__":
    unittest.main()
