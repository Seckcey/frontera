#!/usr/bin/python3 -IB
"""Synthetic certificate expiry, trust overlap and protected input tests."""

from contextlib import ExitStack, redirect_stderr, redirect_stdout
from copy import deepcopy
from datetime import datetime, timedelta, timezone
import hashlib
import io
import json
import os
from pathlib import Path
import runpy
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID

HERE = Path(__file__).resolve().parent
CHECK = SimpleNamespace(**runpy.run_path(str(HERE / "check_staff_identity.py")))
RENDER = runpy.run_path(str(HERE / "render_staff_v2.py"))["render_staff_v2"]
START = datetime(2026, 1, 10, 12, tzinfo=timezone.utc)


def make_batch(kind, start, *, names=None):
    names = names or {}
    root_key = ec.generate_private_key(ec.SECP256R1())
    root_name = CHECK.subject(f"Frontera pilot {CHECK.MODES[kind]} issuer")
    purpose = ExtendedKeyUsageOID.SERVER_AUTH if kind == "server" else ExtendedKeyUsageOID.CLIENT_AUTH

    def sign(subject, public, is_root, san):
        builder = (
            x509.CertificateBuilder().subject_name(subject).issuer_name(root_name)
            .public_key(public).serial_number(x509.random_serial_number())
            .not_valid_before(start).not_valid_after(start + timedelta(days=90))
            .add_extension(x509.BasicConstraints(is_root, 0 if is_root else None), critical=True)
            .add_extension(x509.KeyUsage(not is_root, False, False, False, False, is_root, is_root, False, False),
                           critical=True)
            .add_extension(x509.ExtendedKeyUsage([purpose]), critical=False)
        )
        if san is not None:
            builder = builder.add_extension(x509.SubjectAlternativeName([x509.DNSName(san)]), critical=False)
        return builder.sign(root_key, hashes.SHA256())

    def receipt(cert):
        return {"pem": cert.public_bytes(serialization.Encoding.PEM).decode("ascii"),
                "der_sha256": CHECK.der_pin(cert)}

    root = sign(root_name, root_key.public_key(), True, None)
    leaves, pems = [], {}
    for role in CHECK.ROLES:
        stem = f"{role}-{kind}"
        key = ec.generate_private_key(ec.SECP256R1())
        san = names.get(role, CHECK.server_name(role) if kind == "server" else None)
        leaf = sign(CHECK.subject(stem), key.public_key(), False, san)
        leaves.append({"stem": stem, **receipt(leaf)})
        pem_key = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                    serialization.NoEncryption())
        pems[role] = leaf.public_bytes(serialization.Encoding.PEM) + pem_key
    return SimpleNamespace(
        receipt={"mode": CHECK.MODES[kind], "root": receipt(root), "leaves": leaves}, pems=pems,
    )


class SyntheticFiles:
    def __init__(self, inputs):
        self.base = ()
        self.inputs = inputs
        self.opened = []
        self.confirmed = False

    def directory(self, parent, name, local):
        return (*parent, name)

    def read(self, parent, name, limit, *, protected=False):
        self.opened.append((*parent, name))
        try:
            return self.inputs[(*parent, name)]
        except KeyError:
            raise CHECK.MissingInput() from None

    def confirm(self):
        self.confirmed = True


def check_cli_flags(isolated, no_bytecode):
    if not isolated or not no_bytecode:
        raise RuntimeError("The installed identity checker requires isolated Python without bytecode. "
                           "Run python3 -IB -m unittest discover -s deploy/links on Linux with cryptography.")


class IdentityEnvironmentTests(unittest.TestCase):
    def test_cli_flags_are_explained(self):
        for isolated, no_bytecode in ((False, True), (True, False), (False, False)):
            with self.subTest(isolated=isolated, no_bytecode=no_bytecode):
                with self.assertRaisesRegex(RuntimeError, "python3 -IB"):
                    check_cli_flags(isolated, no_bytecode)


class IdentityTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        check_cli_flags(sys.flags.isolated, sys.dont_write_bytecode)
        cls.a = {kind: make_batch(kind, START) for kind in ("client", "server")}
        cls.b = {kind: make_batch(kind, START + timedelta(days=20)) for kind in ("client", "server")}

    def generation(self, side, current, previous=None, active="current", *, base=None):
        base = base or f"{CHECK.BASE}/{side}"
        kind = CHECK.SIDES[side]
        opposite = "server" if kind == "client" else "client"
        raw = {"current": current}
        if previous is not None:
            raw["previous"] = previous
        batches = {name: {"local": batch[kind].receipt, "peer": batch[opposite].receipt} for name, batch in raw.items()}
        roles = {}
        for i, role in enumerate(CHECK.ROLES):
            entry = {
                "gateway_port": 18180 + i,
                "local_port": 18182 + i,
                "server_name": CHECK.server_name(role),
                "client_sha256": current["client"].receipt["leaves"][i]["der_sha256"],
            }
            if previous is not None:
                entry["previous_client_sha256"] = previous["client"].receipt["leaves"][i]["der_sha256"]
            roles[role] = entry
        parts = ("generations", "example")
        tls_dir = "/".join((base, *parts))
        plan = {
            "gateway_ip": "127.0.0.1", "roles": roles, "host_ingress_port": 18184,
            "gateway_tls_dir": tls_dir if side == "gwlink" else "/etc/frontera-v2/gwlink/generations/example",
            "milepost_tls_dir": tls_dir if side == "mplink" else "/etc/frontera-v2/mplink/generations/example",
        }
        go_config = {
            "admin_listen": "127.0.0.1:18185", "viewer_listen": "127.0.0.1:18186",
            "host_listen": "127.0.0.1:18187", "viewer_origin": "https://staff.example.test",
            "host_socket_target": "wss://frontera.example.test", "secret_file": "/never-read.secret",
            "tenant_id": 1, "client_id": 2, "agent_id": 3, "staff_user_id": 4,
        }
        config = RENDER("gateway" if side == "gwlink" else "milepost", plan, go_config).encode("ascii")
        info = deepcopy({
            "side": side, "config_sha256": hashlib.sha256(config).hexdigest(), "tls_dir": tls_dir,
            "active_local_batch": active, "batches": batches,
        })
        ca_name = "portal-ca.pem" if side == "gwlink" else "gateway-ca.pem"
        inputs = {
            ("haproxy.cfg",): config,
            (*parts, ca_name): "".join(pair["peer"]["root"]["pem"] for pair in batches.values()).encode("ascii"),
            **{(*parts, f"{role}-{kind}.pem"): raw[active][kind].pems[role] for role in CHECK.ROLES},
        }
        return SimpleNamespace(side=side, kind=kind, base=base, info=info, inputs=inputs, parts=parts, ca_name=ca_name)

    def inspect(self, data, *, now=START + timedelta(days=45)):
        data.inputs[("identity-inventory.json",)] = json.dumps(data.info).encode()
        files = SyntheticFiles(data.inputs)
        results = CHECK.inspect(data.side, files, data.base, now)
        self.assertTrue(files.confirmed)
        self.assertEqual(set(files.opened), set(data.inputs))
        return results

    def test_complete_batch_lifecycle_includes_split_cutover_and_rollback(self):
        for label, current, previous, gw_active, mp_active, days in (
            ("A", self.a, None, "current", "current", 45),
            ("A with overlap", self.b, self.a, "previous", "previous", 45),
            ("servers B, clients A", self.b, self.a, "current", "previous", 45),
            ("B with overlap", self.b, self.a, "current", "current", 45),
            ("rollback clients then servers", self.b, self.a, "previous", "previous", 45),
            ("B only", self.b, None, "current", "current", 65),
        ):
            for side, active in (("gwlink", gw_active), ("mplink", mp_active)):
                with self.subTest(label=label, side=side):
                    self.assertEqual(self.inspect(self.generation(side, current, previous, active)),
                                     {"admin": (days, "ok"), "staff": (days, "ok")})

    def test_warning_and_critical_use_actual_duration_and_old_overlap_expiry(self):
        end = START + timedelta(days=90)
        group = self.generation("gwlink", self.b, self.a)
        for left, expected in (
            (timedelta(days=30, microseconds=1), (30, "ok")),
            (timedelta(days=30), (30, "warning")),
            (timedelta(days=7, microseconds=1), (7, "warning")),
            (timedelta(days=7), (7, "critical")),
            (timedelta(microseconds=1), (0, "critical")),
            (timedelta(0), (0, "expired")),
            (timedelta(seconds=-1), (0, "expired")),
        ):
            with self.subTest(left=left):
                self.assertEqual(self.inspect(group, now=end - left), dict.fromkeys(CHECK.ROLES, expected))
        with self.assertRaises(CHECK.IdentityError):
            self.inspect(group, now=START + timedelta(days=19))
        self.assertEqual(self.inspect(self.generation("gwlink", self.b), now=end + timedelta(days=1)),
                         dict.fromkeys(CHECK.ROLES, (19, "warning")))

    def test_refuses_incomplete_duplicate_or_misbound_public_receipts(self):
        for label in ("missing role", "wrong mode", "cross-role", "pin", "direct signer", "duplicate batch", "extra batch"):
            with self.subTest(label=label):
                data = self.generation("gwlink", self.b, self.a)
                peer = data.info["batches"]["current"]["peer"]
                leaves = peer["leaves"]
                if label == "missing role":
                    leaves.pop()
                elif label == "wrong mode":
                    peer["mode"] = "gateway-staff"
                elif label == "cross-role":
                    leaves.reverse()
                    leaves[0]["stem"], leaves[1]["stem"] = "admin-client", "staff-client"
                elif label == "pin":
                    leaves[0]["der_sha256"] = leaves[1]["der_sha256"]
                elif label == "direct signer":
                    leaves[0] = self.a["client"].receipt["leaves"][0]
                elif label == "duplicate batch":
                    data.info["batches"]["previous"] = data.info["batches"]["current"]
                else:
                    data.info["batches"]["old"] = data.info["batches"]["previous"]
                with self.assertRaises((CHECK.IdentityError, InvalidSignature)):
                    self.inspect(data)

    def test_leaf_requires_correct_san_and_local_private_key(self):
        for side in CHECK.SIDES:
            data = self.generation(side, self.b)
            admin = (*data.parts, "admin-" + data.kind + ".pem")
            staff = (*data.parts, "staff-" + data.kind + ".pem")
            staff_key = data.inputs[staff].split(b"-----BEGIN PRIVATE KEY-----", 1)[1]
            cert = data.inputs[admin].split(b"-----BEGIN PRIVATE KEY-----", 1)[0]
            data.inputs[admin] = cert + b"-----BEGIN PRIVATE KEY-----" + staff_key
            with self.subTest(side=side):
                self.assertEqual(self.inspect(data), {"admin": ("unknown", "invalid"), "staff": (65, "ok")})
        for kind in ("client", "server"):
            wrong = make_batch(kind, START, names={"admin": "unexpected.example.test"})
            with self.subTest(kind=kind), self.assertRaises(CHECK.IdentityError):
                CHECK.parse_receipt(wrong.receipt, kind)

    def test_refuses_extra_duplicate_and_retired_peer_roots(self):
        for side in CHECK.SIDES:
            for variant in ("extra", "duplicate", "retired", "missing"):
                data = self.generation(side, self.b)
                ca = (*data.parts, data.ca_name)
                active_pem = data.inputs[ca]
                old_kind = "client" if data.kind == "server" else "server"
                old_pem = self.a[old_kind].receipt["root"]["pem"].encode()
                replacements = {"extra": active_pem + old_pem, "duplicate": active_pem * 2,
                                "retired": old_pem, "missing": b""}
                data.inputs[ca] = replacements[variant]
                with self.subTest(side=side, variant=variant), self.assertRaises(CHECK.IdentityError):
                    self.inspect(data)

    def test_refuses_stale_config_wrong_tls_paths_or_pin_order(self):
        for side, problem in (("gwlink", "digest"), ("gwlink", "stale"), ("gwlink", "swapped"),
                              ("mplink", "cert"), ("mplink", "ca"), ("mplink", "hostname")):
            data = self.generation(side, self.b)
            config = data.inputs[("haproxy.cfg",)]
            if problem == "digest":
                new = config + b"# unapproved change\n"
            elif problem == "stale":
                p = self.b["client"].receipt["leaves"][0]["der_sha256"].encode()
                q = self.a["client"].receipt["leaves"][0]["der_sha256"].encode()
                new = config.replace(p + b" }", p + b" " + q + b" }", 1)
            elif problem == "swapped":
                p, q = (leaf["der_sha256"].encode() for leaf in self.b["client"].receipt["leaves"])
                new = config.replace(p + b" }", q + b" }", 1)
            else:
                replacements = {"cert": (b"/admin-client.pem", b"/staff-client.pem"),
                                "ca": (b"/gateway-ca.pem", b"/other-ca.pem"),
                                "hostname": (b"verifyhost admin.", b"verifyhost staff.")}
                new = config.replace(*replacements[problem], 1)
            self.assertNotEqual(config, new)
            data.inputs[("haproxy.cfg",)] = new
            if problem != "digest":
                data.info["config_sha256"] = hashlib.sha256(new).hexdigest()
            with self.subTest(side=side, problem=problem), self.assertRaises(CHECK.IdentityError):
                self.inspect(data)

    def test_refuses_outside_noncanonical_and_wrong_side_inventory(self):
        for value in ("/etc/frontera-v2/mplink/generation", "/etc/frontera-v2/gwlink/gens/../active",
                      "/etc/frontera-v2/gwlink//active", "/etc/frontera-v2/gwlink/active "):
            data = self.generation("gwlink", self.b)
            data.info["tls_dir"] = value
            with self.subTest(value=value), self.assertRaises(CHECK.IdentityError):
                self.inspect(data)
        data = self.generation("gwlink", self.b)
        data.info["side"] = "mplink"
        with self.assertRaises(CHECK.IdentityError):
            self.inspect(data)
        data = self.generation("gwlink", self.b)
        data.info["active_local_batch"] = "previous"
        with self.assertRaises(CHECK.IdentityError):
            self.inspect(data)
        with self.assertRaises(CHECK.IdentityError):
            CHECK.parse_inventory(b'{"side":"gwlink","side":"gwlink"}', "gwlink", data.base)

    def test_malformed_cli_never_prints_raw_input_or_exceptions(self):
        with redirect_stdout(io.StringIO()) as out, redirect_stderr(io.StringIO()) as err:
            self.assertEqual(CHECK.main(["path-with-deliberate-marker"]), 1)
        self.assertEqual(out.getvalue(), "admin unknown invalid\nstaff unknown invalid\n")
        self.assertEqual(err.getvalue(), "")

    def invoke_cli(self, data, files, **overrides):
        data.inputs[("identity-inventory.json",)] = json.dumps(data.info).encode()
        clock = SimpleNamespace(now=lambda _: START + timedelta(days=45))
        globals_ = CHECK.main.__globals__
        account = SimpleNamespace(pw_uid=1234, pw_gid=1234)
        replacements = {"LinkFiles": mock.Mock(return_value=files), "datetime": clock, **overrides}
        with (mock.patch.dict(globals_, replacements),
              mock.patch.object(os, "geteuid", return_value=account.pw_uid),
              mock.patch.object(os, "getegid", return_value=account.pw_gid),
              mock.patch.object(CHECK.pwd, "getpwnam", return_value=account),
              redirect_stdout(io.StringIO()) as out, redirect_stderr(io.StringIO()) as err):
            rc = CHECK.main([data.side])
        return rc, out.getvalue(), err.getvalue()

    def test_cli_measures_admin_when_staff_file_is_missing_or_malformed(self):
        for label in ("missing", "invalid"):
            with self.subTest(label=label):
                data = self.generation("gwlink", self.b)
                path = (*data.parts, "staff-server.pem")
                if label == "missing":
                    del data.inputs[path]
                else:
                    data.inputs[path] = b"malformed-private-sentinel"
                self.assertEqual(self.invoke_cli(data, SyntheticFiles(data.inputs)),
                                 (1, f"admin 65 ok\nstaff unknown {label}\n", ""))

    def test_cli_shared_missing_and_unexpected_errors_use_fixed_output(self):
        data = self.generation("gwlink", self.b)
        files = SyntheticFiles(data.inputs)
        config = data.inputs.pop(("haproxy.cfg",))
        self.assertEqual(self.invoke_cli(data, files), (1, "admin unknown missing\nstaff unknown missing\n", ""))
        data.inputs[("haproxy.cfg",)] = config
        expected = (1, "admin unknown invalid\nstaff unknown invalid\n", "")
        unexpected = mock.Mock(side_effect=RuntimeError("dependency-error-private-sentinel"))
        self.assertEqual(self.invoke_cli(data, files, check_peer_bundle=unexpected), expected)
        self.assertEqual(self.invoke_cli(data, files, x509=None), expected)
        files.confirm = mock.Mock(side_effect=FileNotFoundError("changed-path-private-sentinel"))
        self.assertEqual(self.invoke_cli(data, files), expected)

    @unittest.skipUnless(os.name == "posix" and os.geteuid() == 0, "real ownership test needs isolated Linux root")
    def test_root_approved_inputs_and_link_owner_cannot_replace_anchor(self):
        with tempfile.TemporaryDirectory(prefix="frontera-cert-check-", dir="/run") as raw:
            root = Path(raw)
            root.chmod(0o755)
            base = root / "gwlink"
            base.mkdir(0o750)
            base.chmod(0o750)
            uid, gid = 65534, 65534
            os.chown(base, 0, gid)
            data = self.generation("gwlink", self.b, base=str(base))
            data.inputs[("identity-inventory.json",)] = json.dumps(data.info).encode()
            generation = base.joinpath(*data.parts)
            generation.mkdir(parents=True)
            generation.parent.chmod(0o755)
            generation.chmod(0o700)
            os.chown(generation, uid, gid)
            for parts, contents in data.inputs.items():
                path = base.joinpath(*parts)
                path.write_bytes(contents)
                path.chmod(0o440 if len(parts) == 1 else 0o400)
                os.chown(path, 0 if len(parts) == 1 else uid, gid)

            def inspect_as_link():
                original_group = os.getegid()
                os.setegid(gid)
                os.seteuid(uid)
                try:
                    with ExitStack() as stack:
                        files = CHECK.LinkFiles(stack, uid, gid, str(base))
                        return CHECK.inspect("gwlink", files, str(base), START + timedelta(days=45))
                finally:
                    os.seteuid(0)
                    os.setegid(original_group)

            self.assertEqual(inspect_as_link(), dict.fromkeys(CHECK.ROLES, (65, "ok")))
            staff = generation / "staff-server.pem"
            staff.rename(generation / "staff-disconnected.pem")
            self.assertEqual(inspect_as_link(), {"admin": (65, "ok"), "staff": ("unknown", "missing")})
            (generation / "staff-disconnected.pem").rename(staff)
            inventory = base / "identity-inventory.json"
            inventory.chmod(0o660)
            with self.assertRaises(CHECK.IdentityError):
                inspect_as_link()
            inventory.chmod(0o440)
            os.chown(inventory, uid, gid)
            with self.assertRaises(CHECK.IdentityError):
                inspect_as_link()
            os.chown(inventory, 0, gid)
            alias = base / "alias.json"
            inventory.rename(alias)
            inventory.symlink_to(alias)
            with self.assertRaises(CHECK.IdentityError):
                inspect_as_link()
            inventory.unlink()
            alias.rename(inventory)
            base.chmod(0o770)
            with self.assertRaises(CHECK.IdentityError):
                inspect_as_link()


if __name__ == "__main__":
    unittest.main()
