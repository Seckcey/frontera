"""Deterministic per-side program artifact builder tests (synthetic + CLI real packages)."""

import argparse
from contextlib import redirect_stderr, redirect_stdout
import gzip
import io
import json
import os
from pathlib import Path
import re
import runpy
import stat
import struct
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import patch
import warnings
import zipfile


HERE = Path(__file__).resolve().parent
SYSTEMD_DIR = HERE.parent / "systemd"
BUILD_SITE_SCRIPT = HERE / "build_site.py"
SITE = runpy.run_path(str(BUILD_SITE_SCRIPT))
SITE_GLOBALS = SITE["build"].__globals__
KIT = SITE["KIT"]
KIT_GLOBALS = SITE["KIT_GLOBALS"]
BUILDER = runpy.run_path(str(HERE / "build_kit.py"))
KitError = SITE["KitError"]
REAL_INPUTS = None


def make_elf(kind, phdrs, *, arch=62, tag=b"ELF0"):
    elf = bytearray(64 + 56 * len(phdrs) + 8)
    elf[:7] = b"\x7fELF\x02\x01\x01"
    struct.pack_into("<HH", elf, 16, kind, arch)
    struct.pack_into("<Q", elf, 32, 64)
    struct.pack_into("<HH", elf, 54, 56, len(phdrs))
    for idx, ptype in enumerate(phdrs):
        struct.pack_into("<I", elf, 64 + idx * 56, ptype)
    elf[-len(tag):] = tag
    return bytes(elf)


def read_unit(name):
    return (SYSTEMD_DIR / name).read_bytes().replace(b"\r\n", b"\n")


def fixture_kit():
    payload = {name: f"# {name}\n".encode("ascii") for name in KIT["MODES"]}
    payload[KIT["GATEWAY"]] = make_elf(2, [1], tag=b"GW01")
    for unit in (
        "frontera-cert-check@.service",
        "frontera-cert-check@.timer",
        "frontera-gateway.service",
        "frontera-gwlink.service",
        "frontera-mplink.service",
    ):
        payload[f"deploy/systemd/{unit}"] = read_unit(unit)
    payload[KIT["MANIFEST"]] = KIT["manifest_bytes"](payload)
    return BUILDER["encode_package"](payload), payload


def make_tar(entries):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:", format=tarfile.GNU_FORMAT) as archive:
        root = tarfile.TarInfo("./")
        root.type = tarfile.DIRTYPE
        root.mode = 0o755
        archive.addfile(root)
        for kind, name, value in entries:
            info = tarfile.TarInfo(name)
            if kind == "file":
                info.type = tarfile.REGTYPE
                info.mode = 0o755 if name.endswith("/haproxy") else 0o644
                info.size = len(value)
                archive.addfile(info, io.BytesIO(value))
            elif kind == "symlink":
                info.type = tarfile.SYMTYPE
                info.mode = 0o777
                info.linkname = value
                archive.addfile(info)
            elif kind == "dir":
                info.type = tarfile.DIRTYPE
                info.mode = 0o755
                archive.addfile(info)
            elif kind == "hardlink":
                info.type = tarfile.LNKTYPE
                info.linkname = value
                archive.addfile(info)
    return buf.getvalue()


def make_tar_gz(entries):
    out = io.BytesIO()
    with gzip.GzipFile(filename="", mode="wb", fileobj=out, mtime=0) as gz:
        gz.write(make_tar(entries))
    return out.getvalue()


def make_deb(data_entries):
    control = (
        b"Package: frontera-test\nVersion: 1.0\nArchitecture: amd64\n"
        b"Maintainer: test <test@example.invalid>\nDescription: synthetic test\n"
    )
    members = [
        ("debian-binary", b"2.0\n"),
        ("control.tar.gz", make_tar_gz([("file", "./control", control)])),
        ("data.tar.gz", make_tar_gz(data_entries)),
    ]
    out = bytearray(b"!<arch>\n")
    for name, content in members:
        header = f"{name:<16}{0:<12}{0:<6}{0:<6}{'100644':<8}{len(content):<10}`\n".encode("ascii")
        out.extend(header)
        out.extend(content)
        if len(content) % 2:
            out.extend(b"\n")
    return bytes(out)


def rewrite_zip(raw, mutator):
    out = io.BytesIO()
    with zipfile.ZipFile(io.BytesIO(raw)) as src, zipfile.ZipFile(out, "w") as dst:
        mutator(src, dst)
    return out.getvalue()


def tamper_artifact_with_manifest(side, raw_artifact, mutator):
    _, payload = SITE["decode_artifact"](side, raw_artifact, SITE["digest"](raw_artifact))
    mutator(payload)
    payload[SITE["MANIFEST"]] = SITE["manifest_bytes"](side, payload)
    rebuilt = SITE["encode_artifact"](side, payload)
    return rebuilt, SITE["digest"](rebuilt)


def inject_unit_exec_post(raw_unit, marker):
    if marker not in raw_unit:
        raise AssertionError(f"expected marker {marker!r} in unit")
    return raw_unit.replace(marker, marker + b"ExecStartPost=/bin/true\n", 1)


def assert_closed_artifact(test, side, raw):
    expected_modes = SITE["SIDE_MODES"][side] | {SITE["MANIFEST"]: 0o644}
    with zipfile.ZipFile(io.BytesIO(raw)) as archive:
        test.assertEqual(archive.namelist(), sorted(expected_modes))
        test.assertEqual(archive.comment, b"")
        for info in archive.infolist():
            mode = expected_modes[info.filename]
            test.assertEqual(info.external_attr, (stat.S_IFREG | mode) << 16)
            test.assertEqual(info.compress_type, zipfile.ZIP_STORED)
            test.assertEqual(info.date_time, SITE["ZIP_DATE"])
        unit = archive.read(SITE["side_unit_dest"](side)).decode("ascii")
        test.assertNotIn("/usr/sbin/haproxy", unit)
        test.assertEqual(unit.count("/usr/local/libexec/frontera-v2/haproxy "), 3)
        if side == "gwlink":
            test.assertEqual(unit.count(SITE["GWLINK_LD_ENV"]), 1)
            test.assertIn(SITE["LIBLUA_DEST"], archive.namelist())
            test.assertIn(SITE["GATEWAY_DEST"], archive.namelist())
            test.assertNotIn("etc/systemd/system/frontera-mplink.service", archive.namelist())
        else:
            test.assertNotIn("LD_LIBRARY_PATH", unit)
            test.assertNotIn(SITE["LIBLUA_DEST"], archive.namelist())
            test.assertNotIn(SITE["GATEWAY_DEST"], archive.namelist())
            test.assertNotIn(SITE["GATEWAY_READY_DEST"], archive.namelist())
            test.assertNotIn(SITE["GATEWAY_SERVICE_DEST"], archive.namelist())
            test.assertNotIn("etc/systemd/system/frontera-gwlink.service", archive.namelist())
        for forbidden in ("apache", "cfg.in", "render_staff_v2", ".key", "secret"):
            test.assertFalse(any(forbidden in name for name in archive.namelist()))
        manifest = json.loads(archive.read(SITE["MANIFEST"]).decode("ascii"))
        test.assertEqual(manifest["side"], side)
        test.assertEqual([item["path"] for item in manifest["files"]], sorted(SITE["SIDE_MODES"][side]))


class ArtifactUnitTests(unittest.TestCase):
    def setUp(self):
        self.kit_bytes, self.kit_payload = fixture_kit()
        self.haproxy = make_elf(3, [1, 2, 3], tag=b"HAP1")
        self.liblua = make_elf(3, [1, 2], tag=b"LUA1")
        self.enterContext(patch.dict(KIT_GLOBALS, GATEWAY_SHA256=SITE["digest"](self.kit_payload[KIT["GATEWAY"]])))
        self.enterContext(patch.dict(
            SITE_GLOBALS,
            HAPROXY_BIN_SHA256=SITE["digest"](self.haproxy),
            LIBLUA_SO_SHA256=SITE["digest"](self.liblua),
        ))

    def make_payload(self, side):
        payload = {dest: self.kit_payload[src] for dest, src in SITE["SIDE_KIT_MAP"][side].items()}
        payload[SITE["side_unit_dest"](side)] = SITE["rewrite_haproxy_unit"](
            side, self.kit_payload[SITE["side_unit_src"](side)]
        )
        payload[SITE["HAPROXY_DEST"]] = self.haproxy
        if side == "gwlink":
            payload[SITE["LIBLUA_DEST"]] = self.liblua
        payload[SITE["MANIFEST"]] = SITE["manifest_bytes"](side, payload)
        return payload

    def test_pinned_constants_unchanged(self):
        self.assertEqual(SITE["KIT_SHA256"], "b5927153006d4f3c7c051ab4624df9b4924faee960cc2cf3097bc8d361fa3669")
        self.assertEqual(SITE["HAPROXY_DEB_SHA256"], "d433060cb3aa92cb719c93e6aba0f83185403f67923e61a583c0b2f642f1600b")
        self.assertEqual(SITE["HAPROXY_BIN_SHA256"], "c95bbeef9fd6d4fe5f5ae927c347dbbd9c72dcdef894bb9f9196542c1801454b")
        self.assertEqual(SITE["LIBLUA_DEB_SHA256"], "6a520259e5b06e86191a25af6d448387cdd2b3d291a0aa956ce272e84d071260")
        self.assertEqual(SITE["LIBLUA_SO_SHA256"], "4b7546b6feee8838bda664963fb00d5c8bcdbd6d6de9fc3286b06cb33ca6d594")

    def test_deterministic_encoding_and_allowlist_for_both_sides(self):
        for side in ("gwlink", "mplink"):
            with self.subTest(side=side):
                payload = self.make_payload(side)
                first = SITE["encode_artifact"](side, payload)
                second = SITE["encode_artifact"](side, dict(reversed(list(payload.items()))))
                self.assertEqual(first, second)
                sha, decoded = SITE["decode_artifact"](side, first, SITE["digest"](first))
                self.assertEqual(sha, SITE["digest"](first))
                self.assertEqual(decoded, payload)
                assert_closed_artifact(self, side, first)

    def test_cross_side_mixup_and_tamper_refused(self):
        gw_zip = SITE["encode_artifact"]("gwlink", self.make_payload("gwlink"))
        mp_zip = SITE["encode_artifact"]("mplink", self.make_payload("mplink"))
        with self.assertRaisesRegex(KitError, "unexpected, missing, duplicate or unordered"):
            SITE["decode_artifact"]("mplink", gw_zip)
        with self.assertRaisesRegex(KitError, "unexpected, missing, duplicate or unordered"):
            SITE["decode_artifact"]("gwlink", mp_zip)
        with self.assertRaisesRegex(KitError, "SHA-256 mismatch"):
            SITE["decode_artifact"]("gwlink", gw_zip, "0" * 64)
        with self.assertRaisesRegex(KitError, "non-canonical"):
            SITE["decode_artifact"]("gwlink", b"prepended" + gw_zip)
        with self.assertRaises((KitError, zipfile.BadZipFile)):
            SITE["decode_artifact"]("gwlink", gw_zip + b"trailing")

        payload = self.make_payload("gwlink")
        payload[SITE["CERT_CHECK_DEST"]] += b"# tamper\n"
        tampered = SITE["encode_artifact"]("gwlink", payload)
        with self.assertRaisesRegex(KitError, "manifest mismatch"):
            SITE["decode_artifact"]("gwlink", tampered)

        for key in (SITE["HAPROXY_DEST"], SITE["LIBLUA_DEST"], SITE["GATEWAY_DEST"]):
            with self.subTest(key=key):
                bad = self.make_payload("gwlink")
                bad[key] = bad[key] + b"X"
                bad[SITE["MANIFEST"]] = SITE["manifest_bytes"]("gwlink", bad)
                with self.assertRaisesRegex(KitError, "SHA-256"):
                    SITE["decode_artifact"]("gwlink", SITE["encode_artifact"]("gwlink", bad))

    def test_unexpected_entries_duplicates_traversal_and_symlinks_in_zip_refused(self):
        gw_zip = SITE["encode_artifact"]("gwlink", self.make_payload("gwlink"))
        mp_zip = SITE["encode_artifact"]("mplink", self.make_payload("mplink"))

        def copy_all(src, dst, *, skip=None, symlink_key=None, compress=None):
            for info in src.infolist():
                if info.filename == skip:
                    continue
                data = src.read(info)
                if info.filename == symlink_key:
                    info.external_attr = (stat.S_IFLNK | 0o777) << 16
                if compress is not None:
                    info.compress_type = compress
                dst.writestr(info, data)

        cases = [
            ("gwlink", rewrite_zip(gw_zip, lambda s, d: (copy_all(s, d), d.writestr("etc/apache2/v2.conf", b"x")))),
            ("mplink", rewrite_zip(mp_zip, lambda s, d: (copy_all(s, d), d.writestr(SITE["LIBLUA_DEST"], self.liblua)))),
            ("gwlink", rewrite_zip(gw_zip, lambda s, d: copy_all(s, d, skip=SITE["LIBLUA_DEST"]))),
            ("gwlink", rewrite_zip(gw_zip, lambda s, d: (copy_all(s, d), d.writestr("../escape", b"x")))),
            ("gwlink", rewrite_zip(gw_zip, lambda s, d: (copy_all(s, d), d.writestr("/usr/sbin/haproxy", b"x")))),
            ("gwlink", rewrite_zip(gw_zip, lambda s, d: copy_all(s, d, symlink_key=SITE["LIBLUA_DEST"]))),
            ("gwlink", rewrite_zip(gw_zip, lambda s, d: copy_all(s, d, compress=zipfile.ZIP_DEFLATED))),
        ]
        for side, bad_zip in cases:
            with self.assertRaises(KitError):
                SITE["decode_artifact"](side, bad_zip)

        def add_dup(src, dst):
            copy_all(src, dst)
            with warnings.catch_warnings():
                warnings.simplefilter("ignore", UserWarning)
                dst.writestr(SITE["HAPROXY_DEST"], self.haproxy)

        with self.assertRaises(KitError):
            SITE["decode_artifact"]("gwlink", rewrite_zip(gw_zip, add_dup))

    def test_unit_validation_rejects_env_and_path_mixups(self):
        gw_unit = SITE["rewrite_haproxy_unit"]("gwlink", self.kit_payload[SITE["side_unit_src"]("gwlink")])
        mp_unit = SITE["rewrite_haproxy_unit"]("mplink", self.kit_payload[SITE["side_unit_src"]("mplink")])
        env = SITE["GWLINK_LD_ENV"].encode("ascii")
        with self.assertRaisesRegex(KitError, "single LD_LIBRARY_PATH"):
            SITE["check_haproxy_unit"]("gwlink", gw_unit.replace(env + b"\n", b""))
        with self.assertRaisesRegex(KitError, "single LD_LIBRARY_PATH"):
            SITE["check_haproxy_unit"]("gwlink", gw_unit.replace(env, env + b"\n" + env))
        with self.assertRaisesRegex(KitError, "must not set LD_LIBRARY_PATH"):
            SITE["check_haproxy_unit"]("mplink", mp_unit.replace(b"LimitCORE=0\n", b"LimitCORE=0\n" + env + b"\n"))
        with self.assertRaisesRegex(KitError, "wrong side"):
            SITE["check_haproxy_unit"]("gwlink", mp_unit)
        with self.assertRaisesRegex(KitError, "system haproxy"):
            SITE["check_haproxy_unit"]("mplink", self.kit_payload[SITE["side_unit_src"]("mplink")])

    def test_tar_extraction_handles_liblua_symlink_and_refuses_hazards(self):
        good_lua = make_tar([
            ("file", "./usr/lib/x86_64-linux-gnu/liblua5.4.so.0.0.0", self.liblua),
            ("symlink", "./usr/lib/x86_64-linux-gnu/liblua5.4.so.0", "liblua5.4.so.0.0.0"),
        ])
        self.assertEqual(
            SITE["extract_from_tar"](good_lua, SITE["LIBLUA_TAR_PATH"], allow_sibling_symlink=True),
            self.liblua,
        )
        bad_cases = [
            (make_tar([("symlink", "./usr/sbin/haproxy", "other")]), "usr/sbin/haproxy", False),
            (make_tar([("hardlink", "./usr/sbin/haproxy", "./usr/sbin/other")]), "usr/sbin/haproxy", False),
            (make_tar([("file", "./usr/sbin/haproxy", self.haproxy), ("file", "usr/sbin/haproxy", self.haproxy)]),
             "usr/sbin/haproxy", False),
            (make_tar([("file", "../escape", b"x"), ("file", "./usr/sbin/haproxy", self.haproxy)]),
             "usr/sbin/haproxy", False),
            (make_tar([("symlink", "./usr/lib/x86_64-linux-gnu/liblua5.4.so.0", "../../etc/passwd")]),
             SITE["LIBLUA_TAR_PATH"], True),
            (make_tar([("symlink", "./usr/lib/x86_64-linux-gnu/liblua5.4.so.0", "/usr/lib/x86_64-linux-gnu/liblua5.4.so.0.0.0")]),
             SITE["LIBLUA_TAR_PATH"], True),
            (make_tar([
                ("file", "./usr/lib/x86_64-linux-gnu/liblua5.4.so.0.0.0", self.liblua),
                ("symlink", "./usr/lib/x86_64-linux-gnu/liblua5.4.so.0.0", "liblua5.4.so.0.0.0"),
                ("symlink", "./usr/lib/x86_64-linux-gnu/liblua5.4.so.0", "liblua5.4.so.0.0"),
            ]), SITE["LIBLUA_TAR_PATH"], True),
        ]
        for tar_bytes, target, allow_sym in bad_cases:
            with self.assertRaises(KitError):
                SITE["extract_from_tar"](tar_bytes, target, allow_sibling_symlink=allow_sym)

    def test_elf_and_runtime_guards(self):
        arm = make_elf(3, [1, 2, 3], arch=183)
        with self.assertRaisesRegex(KitError, "ELF headers"):
            SITE["check_elf"](arm, shared=False)
        with self.assertRaisesRegex(KitError, "ELF segments"):
            SITE["check_elf"](self.liblua, shared=False)
        with self.assertRaisesRegex(KitError, "ELF segments"):
            SITE["check_elf"](self.haproxy, shared=True)

        with patch.object(SITE["platform"], "system", return_value="Linux"):
            with patch.object(SITE["platform"], "machine", return_value="aarch64"):
                with self.assertRaisesRegex(KitError, "x86_64"):
                    SITE["check_runtime"]()
            with patch.object(SITE["platform"], "machine", return_value="x86_64"):
                with patch.object(os, "getuid", return_value=0, create=True), \
                     patch.object(os, "geteuid", return_value=0, create=True), \
                     patch.object(os, "getgid", return_value=0, create=True), \
                     patch.object(os, "getegid", return_value=0, create=True):
                    with self.assertRaisesRegex(KitError, "non-root"):
                        SITE["check_runtime"]()
                with patch.object(os, "getuid", return_value=1000, create=True), \
                     patch.object(os, "geteuid", return_value=0, create=True), \
                     patch.object(os, "getgid", return_value=1000, create=True), \
                     patch.object(os, "getegid", return_value=1000, create=True):
                    with self.assertRaisesRegex(KitError, "non-root"):
                        SITE["check_runtime"]()

    def test_kit_byte_check_covers_all_files_and_refuses_modified_checker_or_unit(self):
        reload_marker = b"ExecReload=/bin/kill -USR2 $MAINPID\n"
        gw_exec_marker = (
            b"ExecStart=/usr/local/libexec/frontera-v2/frontera-gateway "
            b"-config /etc/frontera-v2/gateway/gateway.json -serve\n"
        )
        for side in ("gwlink", "mplink"):
            with self.subTest(side=side):
                covered = set(SITE["SIDE_KIT_MAP"][side]) | {SITE["side_unit_dest"](side), SITE["HAPROXY_DEST"]}
                if side == "gwlink":
                    covered.add(SITE["LIBLUA_DEST"])
                self.assertEqual(covered, set(SITE["SIDE_MODES"][side]))

                payload = self.make_payload(side)
                SITE["check_kit_bytes"](side, payload, self.kit_payload)
                raw = SITE["encode_artifact"](side, payload)

                bad_checker, bad_checker_sha = tamper_artifact_with_manifest(
                    side, raw,
                    lambda p: p.__setitem__(SITE["CERT_CHECK_DEST"], p[SITE["CERT_CHECK_DEST"]] + b"# tampered\n"),
                )
                _, decoded_checker = SITE["decode_artifact"](side, bad_checker, bad_checker_sha)
                with self.assertRaisesRegex(KitError, re.escape(f"artifact {SITE['CERT_CHECK_DEST']} differs from kit")):
                    SITE["check_kit_bytes"](side, decoded_checker, self.kit_payload)

                unit_key = SITE["side_unit_dest"](side)
                bad_unit, bad_unit_sha = tamper_artifact_with_manifest(
                    side, raw,
                    lambda p, k=unit_key: p.__setitem__(k, inject_unit_exec_post(p[k], reload_marker)),
                )
                _, decoded_unit = SITE["decode_artifact"](side, bad_unit, bad_unit_sha)
                with self.assertRaisesRegex(KitError, "side unit differs from kit"):
                    SITE["check_kit_bytes"](side, decoded_unit, self.kit_payload)

                bad_cert_unit, bad_cert_sha = tamper_artifact_with_manifest(
                    side, raw,
                    lambda p: p.__setitem__(
                        SITE["CERT_SERVICE_DEST"], p[SITE["CERT_SERVICE_DEST"]] + b"ExecStartPost=/bin/true\n"
                    ),
                )
                _, decoded_cert_unit = SITE["decode_artifact"](side, bad_cert_unit, bad_cert_sha)
                with self.assertRaisesRegex(KitError, re.escape(f"artifact {SITE['CERT_SERVICE_DEST']} differs from kit")):
                    SITE["check_kit_bytes"](side, decoded_cert_unit, self.kit_payload)

        gw_raw = SITE["encode_artifact"]("gwlink", self.make_payload("gwlink"))
        bad_ready, bad_ready_sha = tamper_artifact_with_manifest(
            "gwlink", gw_raw,
            lambda p: p.__setitem__(SITE["GATEWAY_READY_DEST"], p[SITE["GATEWAY_READY_DEST"]] + b"# tampered\n"),
        )
        _, decoded_ready = SITE["decode_artifact"]("gwlink", bad_ready, bad_ready_sha)
        with self.assertRaisesRegex(KitError, re.escape(f"artifact {SITE['GATEWAY_READY_DEST']} differs from kit")):
            SITE["check_kit_bytes"]("gwlink", decoded_ready, self.kit_payload)

        bad_gw_unit, bad_gw_unit_sha = tamper_artifact_with_manifest(
            "gwlink", gw_raw,
            lambda p: p.__setitem__(
                SITE["GATEWAY_SERVICE_DEST"],
                inject_unit_exec_post(p[SITE["GATEWAY_SERVICE_DEST"]], gw_exec_marker),
            ),
        )
        _, decoded_gw_unit = SITE["decode_artifact"]("gwlink", bad_gw_unit, bad_gw_unit_sha)
        with self.assertRaisesRegex(KitError, re.escape(f"artifact {SITE['GATEWAY_SERVICE_DEST']} differs from kit")):
            SITE["check_kit_bytes"]("gwlink", decoded_gw_unit, self.kit_payload)

    def test_verify_api_and_cli_refuse_missing_or_malformed_anchors(self):
        fake_sha = "a" * 64
        with patch.dict(SITE_GLOBALS, check_runtime=lambda: None):
            with self.assertRaises(TypeError):
                SITE["verify"]("gwlink", Path("unused.zip"))
            with self.assertRaises(TypeError):
                SITE["verify"]("gwlink", Path("unused.zip"), fake_sha)
            for bad_sha in (None, "", "   "):
                with self.assertRaisesRegex(KitError, "verify requires --artifact-sha256"):
                    SITE["verify"]("gwlink", Path("unused.zip"), bad_sha, Path("kit.zip"))
            for bad_kit in (None, ""):
                with self.assertRaisesRegex(KitError, "verify requires --kit"):
                    SITE["verify"]("gwlink", Path("unused.zip"), fake_sha, bad_kit)
            with self.assertRaisesRegex(KitError, "verify requires --artifact-sha256"):
                SITE["verify"]("gwlink", Path("unused.zip"), None, None)
            for malformed_sha in ("not-a-sha", "A" * 64, fake_sha + "\n"):
                with self.assertRaisesRegex(KitError, "artifact SHA-256 mismatch"):
                    SITE["verify"]("gwlink", Path("unused.zip"), malformed_sha, Path("kit.zip"))

            cli_cases = [
                (["verify", "--side", "gwlink", "--artifact", "a.zip"], 2, ("--artifact-sha256", "--kit")),
                (["verify", "--side", "gwlink", "--artifact", "a.zip", "--artifact-sha256", fake_sha], 2, ("--kit",)),
                (["verify", "--side", "gwlink", "--artifact", "a.zip", "--kit", "kit.zip"], 2, ("--artifact-sha256",)),
                (["verify", "--side", "gwlink", "--artifact", "a.zip", "--artifact-sha256", fake_sha, "--kit", ""],
                 2, ("--kit",)),
                (["verify", "--side", "gwlink", "--artifact", "a.zip", "--artifact-sha256", "", "--kit", "kit.zip"],
                 1, ("verify requires --artifact-sha256",)),
            ]
            for argv, expected_code, needles in cli_cases:
                with self.subTest(argv=argv):
                    out, err = io.StringIO(), io.StringIO()
                    with redirect_stdout(out), redirect_stderr(err):
                        with self.assertRaises(SystemExit) as cm:
                            SITE["main"](argv)
                    self.assertEqual(cm.exception.code, expected_code)
                    self.assertNotIn("verified", out.getvalue())
                    for needle in needles:
                        self.assertIn(needle, err.getvalue())


@unittest.skipUnless(
    sys.platform == "linux" and getattr(os, "getuid", lambda: 0)() > 0 and Path(SITE["DPKG_DEB"]).is_file(),
    "requires unprivileged Linux with dpkg-deb",
)
class SyntheticBuildTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        kit_bytes, kit_payload = fixture_kit()
        self.haproxy = make_elf(3, [1, 2, 3], tag=b"HAP2")
        self.liblua = make_elf(3, [1, 2], tag=b"LUA2")
        self.kit = self.root / "kit.zip"
        self.haproxy_deb = self.root / SITE["HAPROXY_DEB_NAME"]
        self.liblua_deb = self.root / SITE["LIBLUA_DEB_NAME"]
        self.kit.write_bytes(kit_bytes)
        self.haproxy_deb.write_bytes(make_deb([
            ("file", "./etc/haproxy/haproxy.cfg", b"ignored\n"),
            ("symlink", "./usr/share/doc/haproxy/link", "copyright"),
            ("file", "./usr/sbin/haproxy", self.haproxy),
        ]))
        self.liblua_deb.write_bytes(make_deb([
            ("file", "./usr/lib/x86_64-linux-gnu/liblua5.4.so.0.0.0", self.liblua),
            ("symlink", "./usr/lib/x86_64-linux-gnu/liblua5.4.so.0", "liblua5.4.so.0.0.0"),
        ]))
        self.enterContext(patch.dict(KIT_GLOBALS, GATEWAY_SHA256=SITE["digest"](kit_payload[KIT["GATEWAY"]])))
        self.enterContext(patch.dict(
            SITE_GLOBALS,
            KIT_SHA256=SITE["digest"](kit_bytes),
            HAPROXY_DEB_SHA256=SITE["digest"](self.haproxy_deb.read_bytes()),
            HAPROXY_BIN_SHA256=SITE["digest"](self.haproxy),
            LIBLUA_DEB_SHA256=SITE["digest"](self.liblua_deb.read_bytes()),
            LIBLUA_SO_SHA256=SITE["digest"](self.liblua),
        ))

    def test_end_to_end_gwlink_and_mplink_determinism_and_verify(self):
        gw1, gw2 = self.root / "gw1.zip", self.root / "gw2.zip"
        sha1 = SITE["build"]("gwlink", self.kit, self.haproxy_deb, self.liblua_deb, gw1)
        sha2 = SITE["build"]("gwlink", self.kit, self.haproxy_deb, self.liblua_deb, gw2)
        self.assertEqual(sha1, sha2)
        self.assertEqual(gw1.read_bytes(), gw2.read_bytes())
        assert_closed_artifact(self, "gwlink", gw1.read_bytes())
        self.assertEqual(SITE["verify"]("gwlink", gw1, sha1, self.kit)[0], sha1)

        mp1, mp2 = self.root / "mp1.zip", self.root / "mp2.zip"
        msha1 = SITE["build"]("mplink", self.kit, self.haproxy_deb, None, mp1)
        msha2 = SITE["build"]("mplink", self.kit, self.haproxy_deb, None, mp2)
        self.assertEqual(msha1, msha2)
        self.assertEqual(mp1.read_bytes(), mp2.read_bytes())
        assert_closed_artifact(self, "mplink", mp1.read_bytes())
        self.assertEqual(SITE["verify"]("mplink", mp1, msha1, self.kit)[0], msha1)

    def test_unverified_deb_never_invokes_dpkg_deb(self):
        bad = self.root / "bad.deb"
        bad.write_bytes(self.haproxy_deb.read_bytes() + b"x")
        with patch.object(subprocess, "run") as mock_run:
            with self.assertRaisesRegex(KitError, "vendor deb SHA-256 mismatch"):
                SITE["build"]("mplink", self.kit, bad, None, self.root / "out.zip")
            mock_run.assert_not_called()

    def test_mixups_and_tamper_refused(self):
        with self.assertRaisesRegex(KitError, "mplink refuses --liblua-deb"):
            SITE["build"]("mplink", self.kit, self.haproxy_deb, self.liblua_deb, self.root / "o1.zip")
        with self.assertRaisesRegex(KitError, "gwlink requires --liblua-deb"):
            SITE["build"]("gwlink", self.kit, self.haproxy_deb, None, self.root / "o2.zip")
        with self.assertRaisesRegex(KitError, "vendor deb SHA-256 mismatch"):
            SITE["build"]("gwlink", self.kit, self.liblua_deb, self.haproxy_deb, self.root / "o3.zip")

        bad_kit = self.root / "bad-kit.zip"
        bad_kit.write_bytes(self.kit.read_bytes() + b"x")
        with self.assertRaisesRegex(KitError, "package SHA-256 mismatch"):
            SITE["build"]("mplink", bad_kit, self.haproxy_deb, None, self.root / "o4.zip")

        bad_bin_deb = self.root / "bad-bin.deb"
        bad_bin_deb.write_bytes(make_deb([("file", "./usr/sbin/haproxy", self.haproxy + b"X")]))
        with patch.dict(SITE_GLOBALS, HAPROXY_DEB_SHA256=SITE["digest"](bad_bin_deb.read_bytes())):
            with self.assertRaisesRegex(KitError, "SHA-256 mismatch"):
                SITE["build"]("mplink", self.kit, bad_bin_deb, None, self.root / "o5.zip")

    def test_symlinks_hardlinks_and_preexisting_output_refused(self):
        existing = self.root / "existing.zip"
        existing.write_bytes(b"keep-me")
        with self.assertRaises(FileExistsError):
            SITE["build"]("mplink", self.kit, self.haproxy_deb, None, existing)
        self.assertEqual(existing.read_bytes(), b"keep-me")

        existing_dir = self.root / "existing-dir"
        existing_dir.mkdir()
        with self.assertRaises(FileExistsError):
            SITE["build"]("mplink", self.kit, self.haproxy_deb, None, existing_dir)

        dangling_target = self.root / "never-create.zip"
        dangling_link = self.root / "dangling.zip"
        dangling_link.symlink_to(dangling_target)
        with self.assertRaises(FileExistsError):
            SITE["build"]("mplink", self.kit, self.haproxy_deb, None, dangling_link)
        self.assertFalse(dangling_target.exists())

        link_dir = self.root / "link-dir"
        link_dir.symlink_to(existing_dir, target_is_directory=True)
        with self.assertRaisesRegex(KitError, "output parent traverses a link"):
            SITE["build"]("mplink", self.kit, self.haproxy_deb, None, link_dir / "out.zip")

        kit_link = self.root / "kit-link.zip"
        kit_link.symlink_to(self.kit)
        with self.assertRaisesRegex(KitError, "traverses a link"):
            SITE["build"]("mplink", kit_link, self.haproxy_deb, None, self.root / "o6.zip")

        deb_link = self.root / "deb-link.deb"
        deb_link.symlink_to(self.haproxy_deb)
        with self.assertRaisesRegex(KitError, "traverses a link"):
            SITE["build"]("mplink", self.kit, deb_link, None, self.root / "o7.zip")

        deb_hardlink = self.root / "deb-hardlink.deb"
        os.link(self.haproxy_deb, deb_hardlink)
        with self.assertRaisesRegex(KitError, "regular file"):
            SITE["build"]("mplink", self.kit, deb_hardlink, None, self.root / "o8.zip")

    def run_main(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        code = 0
        with redirect_stdout(out), redirect_stderr(err):
            try:
                SITE["main"](list(map(str, argv)))
            except SystemExit as exc:
                code = exc.code if isinstance(exc.code, int) else 1
        return code, out.getvalue(), err.getvalue()

    def test_verify_requires_both_anchors_and_rejects_bad_anchors(self):
        gw1 = self.root / "gw-anchor.zip"
        mp1 = self.root / "mp-anchor.zip"
        gw_sha = SITE["build"]("gwlink", self.kit, self.haproxy_deb, self.liblua_deb, gw1)
        mp_sha = SITE["build"]("mplink", self.kit, self.haproxy_deb, None, mp1)

        code, out, err = self.run_main(
            "verify", "--side", "gwlink", "--artifact", gw1, "--artifact-sha256", gw_sha, "--kit", self.kit
        )
        self.assertEqual(code, 0, err)
        self.assertEqual(out.strip(), f"verified gwlink {gw_sha}")

        code, out, err = self.run_main(
            "verify", "--side", "mplink", "--artifact", mp1, "--artifact-sha256", mp_sha, "--kit", self.kit
        )
        self.assertEqual(code, 0, err)
        self.assertEqual(out.strip(), f"verified mplink {mp_sha}")

        for side, art, sha in (("gwlink", gw1, gw_sha), ("mplink", mp1, mp_sha)):
            with self.subTest(side=side):
                with self.assertRaises(TypeError):
                    SITE["verify"](side, art)
                with self.assertRaises(TypeError):
                    SITE["verify"](side, art, sha)
                with self.assertRaisesRegex(KitError, "verify requires --artifact-sha256"):
                    SITE["verify"](side, art, None, self.kit)
                with self.assertRaisesRegex(KitError, "verify requires --artifact-sha256"):
                    SITE["verify"](side, art, "", self.kit)
                with self.assertRaisesRegex(KitError, "verify requires --kit"):
                    SITE["verify"](side, art, sha, None)
                with self.assertRaisesRegex(KitError, "verify requires --kit"):
                    SITE["verify"](side, art, sha, "")
                with self.assertRaisesRegex(KitError, "verify requires --artifact-sha256"):
                    SITE["verify"](side, art, None, None)

                code, out, err = self.run_main("verify", "--side", side, "--artifact", art)
                self.assertEqual(code, 2)
                self.assertNotIn("verified", out)
                self.assertIn("--artifact-sha256", err)
                self.assertIn("--kit", err)

                code, out, err = self.run_main(
                    "verify", "--side", side, "--artifact", art, "--artifact-sha256", sha
                )
                self.assertEqual(code, 2)
                self.assertNotIn("verified", out)
                self.assertIn("--kit", err)

                code, out, err = self.run_main(
                    "verify", "--side", side, "--artifact", art, "--kit", self.kit
                )
                self.assertEqual(code, 2)
                self.assertNotIn("verified", out)
                self.assertIn("--artifact-sha256", err)

                code, out, err = self.run_main(
                    "verify", "--side", side, "--artifact", art, "--artifact-sha256", "", "--kit", self.kit
                )
                self.assertEqual(code, 1)
                self.assertNotIn("verified", out)
                self.assertIn("verify requires --artifact-sha256", err)

                code, out, err = self.run_main(
                    "verify", "--side", side, "--artifact", art, "--artifact-sha256", sha, "--kit", ""
                )
                self.assertEqual(code, 2)
                self.assertNotIn("verified", out)
                self.assertIn("--kit", err)

        with self.assertRaisesRegex(KitError, "artifact SHA-256 mismatch"):
            SITE["verify"]("gwlink", gw1, "0" * 64, self.kit)
        with self.assertRaisesRegex(KitError, "artifact SHA-256 mismatch"):
            SITE["verify"]("gwlink", gw1, mp_sha, self.kit)

        bad_kit = self.root / "bad-verify-kit.zip"
        bad_kit.write_bytes(self.kit.read_bytes() + b"x")
        with self.assertRaisesRegex(KitError, "package SHA-256 mismatch"):
            SITE["verify"]("gwlink", gw1, gw_sha, bad_kit)

        kit_link = self.root / "verify-kit-link.zip"
        kit_link.symlink_to(self.kit)
        with self.assertRaisesRegex(KitError, "package path traverses a link"):
            SITE["verify"]("gwlink", gw1, gw_sha, kit_link)

    def test_verify_refuses_modified_checker_and_unit_with_regenerated_manifest_and_sha(self):
        gw1 = self.root / "gw-tamper-src.zip"
        mp1 = self.root / "mp-tamper-src.zip"
        SITE["build"]("gwlink", self.kit, self.haproxy_deb, self.liblua_deb, gw1)
        SITE["build"]("mplink", self.kit, self.haproxy_deb, None, mp1)
        reload_marker = b"ExecReload=/bin/kill -USR2 $MAINPID\n"
        gw_exec_marker = (
            b"ExecStart=/usr/local/libexec/frontera-v2/frontera-gateway "
            b"-config /etc/frontera-v2/gateway/gateway.json -serve\n"
        )

        cases = [
            ("gwlink", gw1, "gw-bad-checker.zip",
             lambda p: p.__setitem__(SITE["CERT_CHECK_DEST"], p[SITE["CERT_CHECK_DEST"]] + b"# tampered\n"),
             f"artifact {SITE['CERT_CHECK_DEST']} differs from kit"),
            ("gwlink", gw1, "gw-bad-ready.zip",
             lambda p: p.__setitem__(SITE["GATEWAY_READY_DEST"], p[SITE["GATEWAY_READY_DEST"]] + b"# tampered\n"),
             f"artifact {SITE['GATEWAY_READY_DEST']} differs from kit"),
            ("gwlink", gw1, "gw-bad-unit.zip",
             lambda p: p.__setitem__(
                 SITE["side_unit_dest"]("gwlink"),
                 inject_unit_exec_post(p[SITE["side_unit_dest"]("gwlink")], reload_marker),
             ),
             "side unit differs from kit"),
            ("gwlink", gw1, "gw-bad-cert-unit.zip",
             lambda p: p.__setitem__(
                 SITE["CERT_SERVICE_DEST"], p[SITE["CERT_SERVICE_DEST"]] + b"ExecStartPost=/bin/true\n"
             ),
             f"artifact {SITE['CERT_SERVICE_DEST']} differs from kit"),
            ("gwlink", gw1, "gw-bad-gateway-unit.zip",
             lambda p: p.__setitem__(
                 SITE["GATEWAY_SERVICE_DEST"],
                 inject_unit_exec_post(p[SITE["GATEWAY_SERVICE_DEST"]], gw_exec_marker),
             ),
             f"artifact {SITE['GATEWAY_SERVICE_DEST']} differs from kit"),
            ("mplink", mp1, "mp-bad-checker.zip",
             lambda p: p.__setitem__(SITE["CERT_CHECK_DEST"], p[SITE["CERT_CHECK_DEST"]] + b"# tampered\n"),
             f"artifact {SITE['CERT_CHECK_DEST']} differs from kit"),
            ("mplink", mp1, "mp-bad-unit.zip",
             lambda p: p.__setitem__(
                 SITE["side_unit_dest"]("mplink"),
                 inject_unit_exec_post(p[SITE["side_unit_dest"]("mplink")], reload_marker),
             ),
             "side unit differs from kit"),
        ]
        for side, src_path, filename, mutator, expected_reason in cases:
            with self.subTest(case=filename):
                tampered_bytes, tampered_sha = tamper_artifact_with_manifest(side, src_path.read_bytes(), mutator)
                # Structural decode + recomputed artifact SHA succeeds without kit anchoring.
                SITE["decode_artifact"](side, tampered_bytes, tampered_sha)
                tampered_path = self.root / filename
                tampered_path.write_bytes(tampered_bytes)
                with self.assertRaisesRegex(KitError, re.escape(expected_reason)):
                    SITE["verify"](side, tampered_path, tampered_sha, self.kit)
                code, out, err = self.run_main(
                    "verify", "--side", side, "--artifact", tampered_path,
                    "--artifact-sha256", tampered_sha, "--kit", self.kit,
                )
                self.assertEqual(code, 1)
                self.assertNotIn("verified", out)
                self.assertIn(expected_reason, err)

    def test_verify_negative_cases_reach_specific_errors_with_both_anchors(self):
        gw1 = self.root / "gw-neg.zip"
        mp1 = self.root / "mp-neg.zip"
        gw_sha = SITE["build"]("gwlink", self.kit, self.haproxy_deb, self.liblua_deb, gw1)
        mp_sha = SITE["build"]("mplink", self.kit, self.haproxy_deb, None, mp1)

        with self.assertRaisesRegex(KitError, "unexpected, missing, duplicate or unordered artifact paths"):
            SITE["verify"]("mplink", gw1, gw_sha, self.kit)
        with self.assertRaisesRegex(KitError, "unexpected, missing, duplicate or unordered artifact paths"):
            SITE["verify"]("gwlink", mp1, mp_sha, self.kit)

        prefixed = self.root / "gw-prefixed.zip"
        prefixed.write_bytes(b"x" + gw1.read_bytes())
        prefixed_sha = SITE["digest"](prefixed.read_bytes())
        with self.assertRaisesRegex(KitError, "artifact SHA-256 mismatch"):
            SITE["verify"]("gwlink", prefixed, gw_sha, self.kit)
        with self.assertRaisesRegex(KitError, "non-canonical artifact zip encoding"):
            SITE["verify"]("gwlink", prefixed, prefixed_sha, self.kit)

        extra = self.root / "gw-extra.zip"
        extra.write_bytes(rewrite_zip(gw1.read_bytes(), lambda s, d: (
            [d.writestr(i, s.read(i)) for i in s.infolist()],
            d.writestr("etc/apache2/unexpected.conf", b"x"),
        )))
        extra_sha = SITE["digest"](extra.read_bytes())
        with self.assertRaisesRegex(KitError, "unexpected, missing, duplicate or unordered artifact paths"):
            SITE["verify"]("gwlink", extra, extra_sha, self.kit)

        art_link = self.root / "gw-art-link.zip"
        art_link.symlink_to(gw1)
        with self.assertRaisesRegex(KitError, "input path traverses a link"):
            SITE["verify"]("gwlink", art_link, gw_sha, self.kit)


class RealPackageTests(unittest.TestCase):
    def setUp(self):
        if REAL_INPUTS is None:
            self.skipTest("pass --kit, --haproxy-deb, and --liblua-deb via CLI")
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()

    def run_cli(self, *args):
        return subprocess.run(
            [sys.executable, "-IB", str(BUILD_SITE_SCRIPT), *map(str, args)],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=60,
        )

    def assert_cli_fails(self, expected_reason, *args):
        res = self.run_cli(*args)
        self.assertNotEqual(res.returncode, 0, f"expected failure for {args!r}, stdout={res.stdout!r}")
        self.assertNotIn("verified", res.stdout)
        self.assertIn(expected_reason, res.stderr)
        return res

    def test_real_packages_build_verify_determinism_and_negatives(self):
        kit, hap, lua = REAL_INPUTS.kit, REAL_INPUTS.haproxy_deb, REAL_INPUTS.liblua_deb

        gw1, gw2 = self.root / "gw1.zip", self.root / "gw2.zip"
        r1 = self.run_cli("build", "--side", "gwlink", "--kit", kit, "--haproxy-deb", hap,
                          "--liblua-deb", lua, "--output", gw1)
        self.assertEqual(r1.returncode, 0, r1.stderr)
        r2 = self.run_cli("build", "--side", "gwlink", "--kit", kit, "--haproxy-deb", hap,
                          "--liblua-deb", lua, "--output", gw2)
        self.assertEqual(r2.returncode, 0, r2.stderr)
        self.assertEqual(gw1.read_bytes(), gw2.read_bytes())
        assert_closed_artifact(self, "gwlink", gw1.read_bytes())
        gw_sha = SITE["digest"](gw1.read_bytes())
        with zipfile.ZipFile(gw1) as archive:
            self.assertEqual(SITE["digest"](archive.read(SITE["HAPROXY_DEST"])), SITE["HAPROXY_BIN_SHA256"])
            self.assertEqual(SITE["digest"](archive.read(SITE["LIBLUA_DEST"])), SITE["LIBLUA_SO_SHA256"])
            self.assertEqual(SITE["digest"](archive.read(SITE["GATEWAY_DEST"])), KIT_GLOBALS["GATEWAY_SHA256"])
        rv = self.run_cli("verify", "--side", "gwlink", "--artifact", gw1,
                          "--artifact-sha256", gw_sha, "--kit", kit)
        self.assertEqual(rv.returncode, 0, rv.stderr)
        self.assertEqual(rv.stdout.strip(), f"verified gwlink {gw_sha}")

        mp1, mp2 = self.root / "mp1.zip", self.root / "mp2.zip"
        m1 = self.run_cli("build", "--side", "mplink", "--kit", kit, "--haproxy-deb", hap, "--output", mp1)
        self.assertEqual(m1.returncode, 0, m1.stderr)
        m2 = self.run_cli("build", "--side", "mplink", "--kit", kit, "--haproxy-deb", hap, "--output", mp2)
        self.assertEqual(m2.returncode, 0, m2.stderr)
        self.assertEqual(mp1.read_bytes(), mp2.read_bytes())
        assert_closed_artifact(self, "mplink", mp1.read_bytes())
        mp_sha = SITE["digest"](mp1.read_bytes())
        with zipfile.ZipFile(mp1) as archive:
            self.assertEqual(SITE["digest"](archive.read(SITE["HAPROXY_DEST"])), SITE["HAPROXY_BIN_SHA256"])
        mv = self.run_cli("verify", "--side", "mplink", "--artifact", mp1,
                          "--artifact-sha256", mp_sha, "--kit", kit)
        self.assertEqual(mv.returncode, 0, mv.stderr)
        self.assertEqual(mv.stdout.strip(), f"verified mplink {mp_sha}")

        # Missing or bad trust anchors on public verify
        res = self.assert_cli_fails("--artifact-sha256", "verify", "--side", "gwlink", "--artifact", gw1)
        self.assertIn("--kit", res.stderr)
        self.assert_cli_fails("--kit", "verify", "--side", "gwlink", "--artifact", gw1,
                              "--artifact-sha256", gw_sha)
        self.assert_cli_fails("--artifact-sha256", "verify", "--side", "gwlink", "--artifact", gw1,
                              "--kit", kit)
        self.assert_cli_fails("--kit", "verify", "--side", "mplink", "--artifact", mp1,
                              "--artifact-sha256", mp_sha)
        self.assert_cli_fails("--artifact-sha256", "verify", "--side", "mplink", "--artifact", mp1,
                              "--kit", kit)
        self.assert_cli_fails("verify requires --artifact-sha256", "verify", "--side", "gwlink",
                              "--artifact", gw1, "--artifact-sha256", "", "--kit", kit)
        self.assert_cli_fails("--kit", "verify", "--side", "gwlink", "--artifact", gw1,
                              "--artifact-sha256", gw_sha, "--kit", "")
        self.assert_cli_fails("artifact SHA-256 mismatch", "verify", "--side", "gwlink",
                              "--artifact", gw1, "--artifact-sha256", "0" * 64, "--kit", kit)

        # Mixups (pass both anchors for verify cases to reach the intended mixup error)
        self.assert_cli_fails("mplink refuses --liblua-deb", "build", "--side", "mplink", "--kit", kit,
                              "--haproxy-deb", hap, "--liblua-deb", lua,
                              "--output", self.root / "m-bad.zip")
        self.assert_cli_fails("gwlink requires --liblua-deb", "build", "--side", "gwlink", "--kit", kit,
                              "--haproxy-deb", hap, "--output", self.root / "g-bad.zip")
        self.assert_cli_fails("vendor deb SHA-256 mismatch", "build", "--side", "gwlink", "--kit", kit,
                              "--haproxy-deb", lua, "--liblua-deb", hap,
                              "--output", self.root / "swap.zip")
        self.assert_cli_fails("unexpected, missing, duplicate or unordered artifact paths",
                              "verify", "--side", "mplink", "--artifact", gw1,
                              "--artifact-sha256", gw_sha, "--kit", kit)
        self.assert_cli_fails("unexpected, missing, duplicate or unordered artifact paths",
                              "verify", "--side", "gwlink", "--artifact", mp1,
                              "--artifact-sha256", mp_sha, "--kit", kit)

        # Tamper copies, modified checker/unit with regenerated manifest & SHA, and unexpected entry
        tampered_kit = self.root / "tampered-kit.zip"
        tampered_kit.write_bytes(kit.read_bytes() + b"x")
        self.assert_cli_fails("package SHA-256 mismatch", "build", "--side", "mplink", "--kit", tampered_kit,
                              "--haproxy-deb", hap, "--output", self.root / "tk.zip")
        self.assert_cli_fails("package SHA-256 mismatch", "verify", "--side", "gwlink", "--artifact", gw1,
                              "--artifact-sha256", gw_sha, "--kit", tampered_kit)
        tampered_hap = self.root / "tampered-hap.deb"
        tampered_hap.write_bytes(hap.read_bytes() + b"x")
        self.assert_cli_fails("vendor deb SHA-256 mismatch", "build", "--side", "mplink", "--kit", kit,
                              "--haproxy-deb", tampered_hap, "--output", self.root / "th.zip")
        tampered_lua = self.root / "tampered-lua.deb"
        tampered_lua.write_bytes(lua.read_bytes() + b"x")
        self.assert_cli_fails("vendor deb SHA-256 mismatch", "build", "--side", "gwlink", "--kit", kit,
                              "--haproxy-deb", hap, "--liblua-deb", tampered_lua,
                              "--output", self.root / "tl.zip")
        tampered_art = self.root / "tampered-art.zip"
        tampered_art.write_bytes(b"x" + gw1.read_bytes())
        tampered_art_sha = SITE["digest"](tampered_art.read_bytes())
        self.assert_cli_fails("artifact SHA-256 mismatch", "verify", "--side", "gwlink",
                              "--artifact", tampered_art, "--artifact-sha256", gw_sha, "--kit", kit)
        self.assert_cli_fails("non-canonical artifact zip encoding", "verify", "--side", "gwlink",
                              "--artifact", tampered_art, "--artifact-sha256", tampered_art_sha, "--kit", kit)
        extra_zip = self.root / "extra.zip"
        extra_zip.write_bytes(rewrite_zip(gw1.read_bytes(), lambda s, d: (
            [d.writestr(i, s.read(i)) for i in s.infolist()],
            d.writestr("etc/apache2/unexpected.conf", b"x"),
        )))
        extra_sha = SITE["digest"](extra_zip.read_bytes())
        self.assert_cli_fails("unexpected, missing, duplicate or unordered artifact paths",
                              "verify", "--side", "gwlink", "--artifact", extra_zip,
                              "--artifact-sha256", extra_sha, "--kit", kit)

        for side, src_art, name in (("gwlink", gw1, "tampered-gw-checker.zip"),
                                    ("mplink", mp1, "tampered-mp-checker.zip")):
            tampered_checker_bytes, tampered_checker_sha = tamper_artifact_with_manifest(
                side, src_art.read_bytes(),
                lambda p: p.__setitem__(SITE["CERT_CHECK_DEST"], p[SITE["CERT_CHECK_DEST"]] + b"# tampered\n"),
            )
            SITE["decode_artifact"](side, tampered_checker_bytes, tampered_checker_sha)
            tampered_checker = self.root / name
            tampered_checker.write_bytes(tampered_checker_bytes)
            self.assert_cli_fails(f"artifact {SITE['CERT_CHECK_DEST']} differs from kit",
                                  "verify", "--side", side, "--artifact", tampered_checker,
                                  "--artifact-sha256", tampered_checker_sha, "--kit", kit)

        reload_marker = b"ExecReload=/bin/kill -USR2 $MAINPID\n"
        for side, src_art, name in (("gwlink", gw1, "tampered-gw-unit.zip"),
                                    ("mplink", mp1, "tampered-mp-unit.zip")):
            unit_key = SITE["side_unit_dest"](side)
            tampered_unit_bytes, tampered_unit_sha = tamper_artifact_with_manifest(
                side, src_art.read_bytes(),
                lambda p, k=unit_key: p.__setitem__(k, inject_unit_exec_post(p[k], reload_marker)),
            )
            SITE["decode_artifact"](side, tampered_unit_bytes, tampered_unit_sha)
            tampered_unit = self.root / name
            tampered_unit.write_bytes(tampered_unit_bytes)
            self.assert_cli_fails("side unit differs from kit",
                                  "verify", "--side", side, "--artifact", tampered_unit,
                                  "--artifact-sha256", tampered_unit_sha, "--kit", kit)

        # Pre-existing output and symlinks
        pre = self.root / "preexisting.zip"
        pre.write_bytes(b"preserve")
        self.assert_cli_fails("output already exists", "build", "--side", "mplink", "--kit", kit,
                              "--haproxy-deb", hap, "--output", pre)
        self.assertEqual(pre.read_bytes(), b"preserve")

        dangling_target = self.root / "no-write.zip"
        dangling = self.root / "dangling-out.zip"
        dangling.symlink_to(dangling_target)
        self.assert_cli_fails("output already exists", "build", "--side", "mplink", "--kit", kit,
                              "--haproxy-deb", hap, "--output", dangling)
        self.assertFalse(dangling_target.exists())

        kit_link = self.root / "kit-symlink.zip"
        kit_link.symlink_to(kit.resolve())
        self.assert_cli_fails("package path traverses a link", "build", "--side", "mplink",
                              "--kit", kit_link, "--haproxy-deb", hap, "--output", self.root / "sl.zip")
        self.assert_cli_fails("package path traverses a link", "verify", "--side", "gwlink",
                              "--artifact", gw1, "--artifact-sha256", gw_sha, "--kit", kit_link)
        art_link = self.root / "art-symlink.zip"
        art_link.symlink_to(gw1)
        self.assert_cli_fails("input path traverses a link", "verify", "--side", "gwlink",
                              "--artifact", art_link, "--artifact-sha256", gw_sha, "--kit", kit)


def parse_cli_paths(argv):
    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument("--kit", type=Path)
    parser.add_argument("--haproxy-deb", type=Path)
    parser.add_argument("--liblua-deb", type=Path)
    known, rest = parser.parse_known_args(argv)
    provided = (known.kit, known.haproxy_deb, known.liblua_deb)
    if any(item is not None for item in provided):
        if not all(item is not None for item in provided):
            parser.error("pass all of --kit, --haproxy-deb, and --liblua-deb together")
        return known, rest
    return None, rest


if __name__ == "__main__":
    REAL_INPUTS, remaining = parse_cli_paths(sys.argv[1:])
    unittest.main(argv=[sys.argv[0], *remaining])
