"""Offline tests using synthetic archive bytes and disposable directories."""

import contextlib
import gzip
import hashlib
import importlib.util
import io
import json
import os
import stat
import struct
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest import mock


SPEC = importlib.util.spec_from_file_location("prepare_gateway", Path(__file__).with_name("prepare_gateway.py"))
gateway = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(gateway)
REVISION = "a" * 40


def elf(machine=62):
    ident = b"\x7fELF\x02\x01\x01" + bytes(9)
    header = struct.pack("<HHIQQQIHHHHHH", 2, machine, 1, 0x400000, 64, 0, 0, 64, 56, 1, 0, 0, 0)
    return ident + header + bytes(56)


PAYLOAD = {name: elf() if name == "frontera" else name.encode("ascii") for name in gateway.FILES}


def member(name, body, **changes):
    header = tarfile.TarInfo(name)
    header.size = len(body)
    header.mode = gateway.FILES.get(name, (0o600, 0))[0]
    for key, value in changes.items():
        setattr(header, key, value)
    return header.tobuf(tarfile.USTAR_FORMAT, "ascii", "strict") + body + bytes(-len(body) % gateway.BLOCK)


def compress(plain):
    # Python releases differ in the OS byte, so use the approved Linux
    # gzip -n -9 header with the synthetic deflate stream and checksum.
    packed = gzip.compress(plain, compresslevel=9, mtime=0)
    return gateway.GZIP_HEADER + packed[10:]


def archive_bytes(overrides=None):
    overrides = overrides or {}
    return compress(b"".join(overrides.get(name, member(name, body)) for name, body in PAYLOAD.items()) + bytes(1024))


def sha(data):
    return hashlib.sha256(data).hexdigest()


class ArchiveTests(unittest.TestCase):
    def test_snapshot_and_pin(self):
        archive = archive_bytes()
        self.assertEqual(gateway.read_release(archive, sha(archive)), PAYLOAD)
        with self.assertRaisesRegex(gateway.PreparationError, "does not match the pin"):
            gateway.read_release(b"invalid gzip", sha(archive))
        with self.assertRaisesRegex(gateway.PreparationError, "lowercase"):
            gateway.read_release(archive, sha(archive).upper())

    def test_rejects_unexpected_names_and_aliases(self):
        name = "web/dist/managed.js"
        body = PAYLOAD[name]
        for path in ("../outside", "/frontera", "./" + name, "web//dist/managed.js", "web/dist/../" + name, "frontera"):
            with self.subTest(path=path), self.assertRaisesRegex(gateway.PreparationError, "unexpected or duplicate"):
                packed = archive_bytes({name: member(path, body)})
                gateway.read_release(packed, sha(packed))
        # The decoded path equals the expected path, but the USTAR prefix
        # representation was absent from the reviewed GNU tar records.
        record = bytearray(member("managed.js", body))
        record[345:353] = b"web/dist"
        record[148:156] = b" " * 8
        record[148:156] = f"{sum(record[:512]):06o}\0 ".encode("ascii")
        packed = archive_bytes({name: bytes(record)})
        with self.assertRaisesRegex(gateway.PreparationError, "unexpected USTAR metadata"):
            gateway.read_release(packed, sha(packed))

    def test_rejects_unreviewed_members_and_modes(self):
        name = "web/dist/managed.js"
        body = PAYLOAD[name]
        for fields in (
            {"type": tarfile.SYMTYPE, "linkname": "frontera"},
            {"type": tarfile.LNKTYPE, "linkname": "frontera"},
            {"type": tarfile.FIFOTYPE},
            {"type": tarfile.DIRTYPE},
            {"linkname": "frontera"},
            {"mode": 0o660},
            {"uid": 1000},
            {"mtime": 1},
        ):
            with self.subTest(fields=fields), self.assertRaisesRegex(gateway.PreparationError, "unexpected USTAR metadata"):
                packed = archive_bytes({name: member(name, body, **fields)})
                gateway.read_release(packed, sha(packed))

    def test_rejects_invalid_executable_and_empty_file(self):
        for image in (b"not ELF", elf(183)):
            with self.subTest(image=image[:7]), self.assertRaisesRegex(gateway.PreparationError, "Linux amd64"):
                packed = archive_bytes({"frontera": member("frontera", image)})
                gateway.read_release(packed, sha(packed))
        name = "web/dist/managed.css"
        packed = archive_bytes({name: member(name, b"")})
        with self.assertRaisesRegex(gateway.PreparationError, "member size"):
            gateway.read_release(packed, sha(packed))

    def test_rejects_extra_truncated_and_oversized_data(self):
        plain = b"".join(member(name, body) for name, body in PAYLOAD.items())
        padded = bytearray(plain)
        padded[gateway.BLOCK + len(PAYLOAD["frontera"])] = 1
        for invalid in (
            compress(plain + bytes(512)),
            compress(plain + bytes(1024) + member("extra", b"data")),
            compress(padded + bytes(1024)),
            archive_bytes() + archive_bytes(),
            archive_bytes()[:-1],
            archive_bytes() + b"\0",
        ):
            with self.subTest(size=len(invalid)), self.assertRaises(gateway.PreparationError):
                gateway.read_release(invalid, sha(invalid))
        with mock.patch.object(gateway, "MAX_TAR", len(plain)):
            packed = archive_bytes()
            with self.assertRaisesRegex(gateway.PreparationError, "oversized"):
                gateway.read_release(packed, sha(packed))

    def test_cli_usage_errors_do_not_echo_arguments(self):
        err = io.StringIO()
        with contextlib.redirect_stderr(err), self.assertRaises(SystemExit) as exit_result:
            gateway.main(["sensitive-unexpected-value"])
        self.assertEqual(exit_result.exception.code, 2)
        self.assertNotIn("sensitive-unexpected-value", err.getvalue())

    def test_elevated_execution_is_refused_before_opening_any_paths(self):
        for action in ("stage", "verify"):
            out, err = io.StringIO(), io.StringIO()
            with mock.patch.object(gateway.sys, "platform", "linux"), mock.patch.object(
                gateway.os, "geteuid", return_value=0, create=True,
            ), contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                code = gateway.main([
                    action, "--archive", "/unused", "--sha256", "a" * 64, "--destination", "/unused",
                ])
            self.assertEqual(code, 1)
            self.assertEqual(out.getvalue(), "")
            self.assertIn("non-root gateway owner", err.getvalue())


@unittest.skipUnless(
    sys.platform.startswith("linux") and os.geteuid() != 0,
    "requires a non-root Linux owner with directory descriptors and renameat2",
)
class StageAndVerifyTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="frontera-gateway-test-")
        self.addCleanup(temporary.cleanup)
        self.base = Path(temporary.name)
        self.parent = self.base / "review"
        self.parent.mkdir(mode=0o700)
        self.destination = self.parent / "version"
        self.archive = self.base / f"frontera-gateway-linux-amd64-review-{REVISION}.tar.gz"
        bundle = archive_bytes()
        self.archive.write_bytes(bundle)
        self.pin = sha(bundle)

    def invoke(self, action, *, archive=None, destination=None, pin=None):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = gateway.main([
                action, "--archive", str(archive or self.archive), "--sha256", pin or self.pin,
                "--destination", str(destination or self.destination),
            ])
        return code, out.getvalue(), err.getvalue()

    def failed(self, action, expected, **kwargs):
        code, out, err = self.invoke(action, **kwargs)
        self.assertEqual(code, 1, (out, err))
        self.assertEqual(out, "")
        self.assertIn(expected, err)
        self.assertNotIn(str(self.base), err)

    def stage(self):
        code, out, err = self.invoke("stage")
        self.assertEqual(code, 0, err)
        self.assertEqual(err, "")
        self.assertEqual(json.loads(out), {
            "action": "stage", "source_label": REVISION, "archive_sha256": self.pin,
            "file_count": 4, "status": "prepared", "activation": "not-attempted",
        })

    def test_stage_verify_exact_private_tree(self):
        self.stage()
        for directory in (self.destination, self.destination / "web", self.destination / "web/dist"):
            self.assertEqual(stat.S_IMODE(directory.stat().st_mode), 0o700)
            self.assertEqual(directory.stat().st_uid, os.geteuid())
        before = {}
        for name, body in PAYLOAD.items():
            path = self.destination / name
            self.assertEqual(path.read_bytes(), body)
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), gateway.FILES[name][0])
            self.assertEqual(path.stat().st_uid, os.geteuid())
            before[name] = gateway.file_state(path.stat())
        code, out, err = self.invoke("verify")
        self.assertEqual(code, 0, err)
        self.assertEqual(json.loads(out)["status"], "prepared-verified")
        self.assertEqual(before, {name: gateway.file_state((self.destination / name).stat()) for name in PAYLOAD})

    def test_bad_pin_existing_output_and_incomplete_tree(self):
        self.failed("stage", "does not match the pin", pin="0" * 64)
        self.assertEqual(list(self.parent.iterdir()), [])
        self.destination.mkdir()
        sentinel = self.destination / "unrelated"
        sentinel.write_text("retain")
        self.failed("stage", "destination already exists")
        self.failed("verify", "specified paths")
        self.assertEqual(sentinel.read_text(), "retain")

    def test_destination_race_never_overwrites_empty_directory(self):
        publish = gateway.publish_directory
        identities = []

        def race(parent, temporary, destination):
            os.mkdir(destination, 0o700, dir_fd=parent)
            identities.append(self.destination.stat().st_ino)
            publish(parent, temporary, destination)

        with mock.patch.object(gateway, "publish_directory", side_effect=race):
            self.failed("stage", "destination already exists")
        self.assertEqual(list(self.parent.iterdir()), [self.destination])
        self.assertEqual(list(self.destination.iterdir()), [])
        self.assertEqual(identities, [self.destination.stat().st_ino])

    def test_replaced_parent_is_detected_before_publication(self):
        inspect = gateway.verify_tree
        moved = self.base / "moved-parent"
        prior = self.parent / "prior"
        prior.write_text("retain prior")
        replacement = self.parent / "replacement"

        def replace(stack, root, files):
            check = inspect(stack, root, files)
            self.parent.rename(moved)
            self.parent.mkdir(mode=0o700)
            replacement.write_text("retain replacement")
            return check

        with mock.patch.object(gateway, "verify_tree", side_effect=replace):
            self.failed("stage", "a path changed")
        self.assertEqual(list(moved.iterdir()), [moved / prior.name])
        self.assertEqual((moved / prior.name).read_text(), "retain prior")
        self.assertEqual(list(self.parent.iterdir()), [replacement])
        self.assertEqual(replacement.read_text(), "retain replacement")

    def test_failed_write_cleans_only_owned_scratch(self):
        sentinel = self.parent / "unrelated"
        sentinel.write_text("retain")
        with mock.patch.object(gateway.os, "write", side_effect=OSError("synthetic failure")):
            self.failed("stage", "specified paths")
        self.assertEqual(list(self.parent.iterdir()), [sentinel])
        self.assertEqual(sentinel.read_text(), "retain")

    def test_unsafe_paths_and_parent_permissions(self):
        self.parent.chmod(0o750)
        self.failed("stage", "destination parent must be owner-only")
        self.parent.chmod(0o700)
        alias = self.base / "alias"
        alias.symlink_to(self.parent, target_is_directory=True)
        self.failed("stage", "specified paths", destination=alias / "version")
        self.failed("stage", "aliases or traversal", destination=str(self.parent) + "/../bad")
        archive_link = self.parent / self.archive.name
        archive_link.symlink_to(self.archive)
        self.failed("stage", "specified paths", archive=archive_link)
        archive_link.unlink()
        self.assertEqual(list(self.parent.iterdir()), [])

    def test_verify_rejects_changed_bytes_modes_and_extra_entries(self):
        self.stage()
        asset = self.destination / "web/dist/managed.js"
        saved = asset.read_bytes()
        asset.write_bytes(bytes([saved[0] ^ 1]) + saved[1:])
        self.failed("verify", "file bytes differ")
        asset.write_bytes(saved)
        asset.chmod(0o644)
        self.failed("verify", "owner, mode, or size differs")
        asset.chmod(0o600)
        asset.parent.chmod(0o755)
        self.failed("verify", "directory has unsafe ownership or mode")
        asset.parent.chmod(0o700)
        extra = self.destination / ".unrelated"
        extra.write_text("retain")
        self.failed("verify", "unexpected entries")
        self.assertEqual(extra.read_text(), "retain")

    def test_verify_rejects_file_links(self):
        self.stage()
        asset = self.destination / "frontera"
        alias = self.base / "alias"
        os.link(asset, alias)
        self.failed("verify", "file type, owner, mode, or size differs")
        asset.unlink()
        asset.symlink_to(alias)
        self.failed("verify", "specified paths")
        self.assertEqual(alias.read_bytes(), PAYLOAD["frontera"])


if __name__ == "__main__":
    unittest.main()
