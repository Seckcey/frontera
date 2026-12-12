"""Synthetic identity preparation tests for a disposable, loopback-only Linux namespace."""

import base64
from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import runpy
import stat
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest


SCRIPT = Path(__file__).resolve().with_name("prepare_identity.py")
CHECKER = runpy.run_path(str(SCRIPT))
RENDERER = runpy.run_path(str(SCRIPT.with_name("render_links.py")))
LINUX_OWNER = sys.platform == "linux" and sys.version_info >= (3, 12) and os.geteuid() != 0


def run(*args):
    return subprocess.run([sys.executable, "-I", "-B", str(SCRIPT), *map(str, args)],
                          capture_output=True, timeout=15)


class ArgumentTests(unittest.TestCase):
    def test_only_the_six_role_stems_and_literal_server_dns(self):
        profile = CHECKER["role_profile"]
        for role in ("admin", "staff", "employee"):
            self.assertTrue(profile(RENDERER, role + "-server", role + ".fixture.invalid"))
            self.assertFalse(profile(RENDERER, role + "-client", None))
        for stem, dns in (("root-server", "a.test"), ("admin-client", "a.test"),
                          ("admin-server", None), ("staff-server", "*.test"), ("staff-server", "https://a.test"),
                          ("employee-server", "A.test"), ("employee-server", "a.test.")):
            with self.subTest(stem=stem, dns=dns), self.assertRaises(CHECKER["IdentityError"]):
                profile(RENDERER, stem, dns)

    def test_option_abbreviations_and_repeated_values_are_refused(self):
        fields = {
            "--request-dir": "/synthetic/request", "--tls-dir": "/synthetic/tls", "--leaf": "/synthetic/leaf",
            "--issuer-root": "/synthetic/ca", "--leaf-sha256": "a" * 64, "--issuer-sha256": "b" * 64,
            "--server-name": "synthetic-name.test",
        }
        arguments = [item for pair in fields.items() for item in pair]
        for option, value in fields.items():
            with self.subTest(option=option):
                result = run("stage", "admin-server", *arguments, option + "=" + value)
                self.assertEqual(result.returncode, 2)
                self.assertEqual(result.stdout, b"")
                self.assertEqual(result.stderr.strip(), b"FAIL invalid identity arguments (see --help)")
        result = run("request", "admin-server", "--request-dir", "/synthetic/request", "--server-nam", "synthetic-name.test")
        self.assertEqual(result.returncode, 2)
        self.assertEqual(result.stderr.strip(), b"FAIL invalid identity arguments (see --help)")

    def test_exact_single_pem_envelope(self):
        pem = b"-----BEGIN CERTIFICATE-----\r\nYWJj\r\n-----END CERTIFICATE-----\r\n"
        self.assertEqual(CHECKER["one_pem"](pem, b"CERTIFICATE"), pem)
        for wrong in (pem + pem, b"extra text\n" + pem, pem + b"-----BEGIN PRIVATE KEY-----",
                      pem.replace(b"END CERTIFICATE", b"END PRIVATE KEY")):
            with self.assertRaises(CHECKER["IdentityError"]):
                CHECKER["one_pem"](wrong, b"CERTIFICATE")


@unittest.skipUnless(LINUX_OWNER, "non-root Linux synthetic key and descriptor tests")
class IdentityTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        interfaces = [line.split(":", 1)[0].strip()
                      for line in Path("/proc/self/net/dev").read_text(encoding="ascii").splitlines()[2:]]
        if interfaces != ["lo"] or Path("/tmp").resolve() != Path("/tmp"):
            raise unittest.SkipTest("use a networkless disposable Linux namespace with local /tmp")
        if CHECKER["x509"] is None:
            raise RuntimeError("python3-cryptography is required in the Linux test kit")
        cls.x509 = CHECKER["x509"]
        cls.ec = CHECKER["ec"]
        cls.serialization = CHECKER["serialization"]
        cls.hashes = CHECKER["hashes"]
        cls.now = datetime.now(timezone.utc)

    def setUp(self):
        self.scratch = tempfile.TemporaryDirectory(prefix="frontera-synthetic-identity-", dir="/tmp")
        self.addCleanup(self.scratch.cleanup)
        self.root = Path(self.scratch.name)
        self.ca_key, self.ca, self.ca_path = self.make_root("fixture-ca")

    def make_root(self, name, expired=False):
        x = self.x509
        key = self.ec.generate_private_key(self.ec.SECP256R1())
        subject = CHECKER["subject"](name)
        cert = (x.CertificateBuilder().subject_name(subject).issuer_name(subject).public_key(key.public_key())
                .serial_number(x.random_serial_number()).not_valid_before(self.now - timedelta(days=3))
                .not_valid_after(self.now - timedelta(days=1) if expired else self.now + timedelta(days=3))
                .add_extension(x.BasicConstraints(True, 0), critical=True)
                .add_extension(x.KeyUsage(False, False, False, False, False, True, True, False, False), critical=True)
                .add_extension(x.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
                .sign(key, self.hashes.SHA256()))
        path = self.root / (name + ".pem")
        path.write_bytes(cert.public_bytes(self.serialization.Encoding.PEM))
        return key, cert, path

    def successful(self, result):
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stderr, b"")
        return json.loads(result.stdout)

    def refused(self, result, message=None):
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(result.stdout, b"")
        self.assertTrue(result.stderr.startswith(b"FAIL "), result.stderr)
        self.assertNotIn(os.fsencode(self.root), result.stderr)
        self.assertNotIn(b"fixture.invalid", result.stderr)
        if message:
            self.assertIn(message.encode("ascii"), result.stderr)

    def request(self, stem="admin-server"):
        job = Path(tempfile.mkdtemp(dir=self.root))
        directory = job / "request"
        tls = job / "tls"
        tls.mkdir(mode=0o700)
        extra = ("--server-name", stem + ".fixture.invalid") if stem.endswith("-server") else ()
        receipt = self.successful(run("request", stem, "--request-dir", directory, *extra))
        self.assertEqual(receipt, {"status": "identity-request-prepared", "stem": stem})
        return SimpleNamespace(stem=stem, directory=directory, tls=tls, extra=extra,
                               key=directory / (stem + ".key"), csr=directory / (stem + ".csr"))

    def issue(self, job, *, changed=None, subject=None, public=None, signing_key=None, expired=False, name="returned"):
        x = self.x509
        request = x.load_pem_x509_csr(job.csr.read_bytes())
        key = public if public is not None else request.public_key()
        cert = (x.CertificateBuilder().subject_name(subject if subject is not None else request.subject)
                .issuer_name(self.ca.subject).public_key(key).serial_number(x.random_serial_number())
                .not_valid_before(self.now - timedelta(days=2))
                .not_valid_after(self.now - timedelta(days=1) if expired else self.now + timedelta(days=1)))
        changed = changed or {}
        for ext in request.extensions:
            if type(ext.value) not in changed:
                cert = cert.add_extension(ext.value, ext.critical)
        for ext in changed.values():
            cert = cert.add_extension(ext, critical=False)
        cert = (cert.add_extension(x.AuthorityKeyIdentifier.from_issuer_public_key(self.ca_key.public_key()), False)
                .add_extension(x.SubjectKeyIdentifier.from_public_key(key), False)
                .sign(signing_key or self.ca_key, self.hashes.SHA256()))
        path = job.directory.parent / (name + ".pem")
        path.write_bytes(cert.public_bytes(self.serialization.Encoding.PEM))
        return path, cert.fingerprint(self.hashes.SHA256()).hex()

    def stage(self, job, returned, **replacements):
        values = {"request-dir": job.directory, "tls-dir": job.tls, "leaf": returned[0], "leaf-sha256": returned[1],
                  "issuer-root": self.ca_path, "issuer-sha256": self.ca.fingerprint(self.hashes.SHA256()).hex()}
        values.update(replacements)
        arguments = [item for name, value in values.items() for item in ("--" + name, value)]
        return run("stage", job.stem, *arguments, *job.extra)

    def test_all_six_identities_and_no_overwriting_or_root_copy(self):
        for role in ("admin", "staff", "employee"):
            for kind in ("server", "client"):
                stem = f"{role}-{kind}"
                with self.subTest(stem=stem):
                    job = self.request(stem)
                    request_key, request_csr = job.key.read_bytes(), job.csr.read_bytes()
                    self.assertEqual(sorted(p.name for p in job.directory.iterdir()), sorted([job.key.name, job.csr.name]))
                    self.assertEqual(stat.S_IMODE(job.directory.stat().st_mode), 0o700)
                    self.assertEqual(stat.S_IMODE(job.key.stat().st_mode), 0o600)
                    self.assertEqual(stat.S_IMODE(job.csr.stat().st_mode), 0o600)
                    self.assertEqual(self.x509.load_pem_x509_csr(request_csr).subject, CHECKER["subject"](stem))
                    opposite = job.tls / ("portal-ca.pem" if kind == "server" else "gateway-ca.pem")
                    opposite.write_bytes(self.ca_path.read_bytes())
                    returned = self.issue(job)
                    self.assertEqual(self.successful(self.stage(job, returned)),
                                     {"status": "identity-pem-staged", "stem": stem, "leaf_sha256": returned[1]})
                    output = job.tls / (stem + ".pem")
                    expected = returned[0].read_bytes() + request_key
                    self.assertEqual(output.read_bytes(), expected)
                    self.assertEqual(stat.S_IMODE(output.stat().st_mode), 0o600)
                    self.assertEqual(output.stat().st_nlink, 1)
                    self.assertEqual(opposite.read_bytes(), self.ca_path.read_bytes())
                    self.assertEqual(sorted(p.name for p in job.tls.iterdir()), sorted([output.name, opposite.name]))
                    self.refused(self.stage(job, returned), "already exists")
                    self.refused(run("request", stem, "--request-dir", job.directory, *job.extra), "already exists")
                    self.assertEqual(job.key.read_bytes(), request_key)
                    self.assertEqual(job.csr.read_bytes(), request_csr)
                    self.assertEqual(output.read_bytes(), expected)

    def test_wrong_pins_role_key_and_leaf_extensions(self):
        job = self.request()
        returned = self.issue(job)
        for pin in ("leaf-sha256", "issuer-sha256"):
            with self.subTest(pin=pin):
                self.refused(self.stage(job, returned, **{pin: "0" * 64}), "independent DER pin")
        x = self.x509
        foreign = self.ec.generate_private_key(self.ec.SECP256R1())
        self.refused(self.stage(job, self.issue(job, subject=CHECKER["subject"]("staff-server"))), "request key and role")
        self.refused(self.stage(job, self.issue(job, public=foreign.public_key())), "request key and role")
        for identities, eku, basic in (
            ([x.DNSName("*.fixture.invalid")], None, None),
            ([x.DNSName(job.extra[1]), x.DNSName("extra.fixture.invalid")], None, None),
            ([x.DNSName("swapped.fixture.invalid")], None, None),
            (None, x.ExtendedKeyUsage([CHECKER["purpose"](False)]), None),
            (None, x.ExtendedKeyUsage([CHECKER["purpose"](True), CHECKER["purpose"](False)]), None),
            (None, None, x.BasicConstraints(True, 0)),
        ):
            changed = {}
            if identities is not None:
                changed[x.SubjectAlternativeName] = x.SubjectAlternativeName(identities)
            if eku is not None:
                changed[x.ExtendedKeyUsage] = eku
            if basic is not None:
                changed[x.BasicConstraints] = basic
            self.refused(self.stage(job, self.issue(job, changed=changed)))
        self.assertEqual(list(job.tls.iterdir()), [])
        client = self.request("employee-client")
        self.refused(self.stage(client, self.issue(client, changed={
            x.SubjectAlternativeName: x.SubjectAlternativeName([x.DNSName("extra.fixture.invalid")])})),
            "wrong subject alternative name")

    def test_bad_csr_signature_and_wrong_private_key(self):
        job = self.request()
        returned = self.issue(job)
        original = job.csr.read_bytes()
        changed = bytearray(self.x509.load_pem_x509_csr(original).public_bytes(self.serialization.Encoding.DER))
        changed[-1] ^= 1
        job.csr.write_bytes(b"-----BEGIN CERTIFICATE REQUEST-----\n" + base64.encodebytes(changed)
                            + b"-----END CERTIFICATE REQUEST-----\n")
        self.refused(self.stage(job, returned), "signed request")
        job.csr.write_bytes(original)
        job.key.write_bytes(CHECKER["private_bytes"](self.ec.generate_private_key(self.ec.SECP256R1())))
        self.refused(self.stage(job, returned), "signed request")
        self.assertEqual(list(job.tls.iterdir()), [])

    def test_strict_openssl_rejects_copied_issuer_subject_and_expired_chain(self):
        job = self.request()
        foreign = self.ec.generate_private_key(self.ec.SECP256R1())
        self.refused(self.stage(job, self.issue(job, signing_key=foreign)), "direct certificate chain did not verify")
        self.refused(self.stage(job, self.issue(job, expired=True)), "direct certificate chain did not verify")
        self.ca_key, self.ca, self.ca_path = self.make_root("expired-fixture-ca", expired=True)
        self.refused(self.stage(job, self.issue(job)), "direct certificate chain did not verify")
        self.assertEqual(list(job.tls.iterdir()), [])

    def test_unsafe_paths_aliases_permissions_and_pem_bundle(self):
        job = self.request()
        returned = self.issue(job)
        alias = self.root / "leaf-alias.pem"
        alias.symlink_to(returned[0])
        self.refused(self.stage(job, returned, leaf=alias))
        root_alias = self.root / "other-path"
        root_alias.symlink_to(job.tls, target_is_directory=True)
        self.refused(self.stage(job, returned, **{"tls-dir": root_alias}))
        self.refused(self.stage(job, returned, **{"tls-dir": str(job.tls) + "/../tls"}))
        job.tls.chmod(0o750)
        self.refused(self.stage(job, returned), "owner-only identity directory")
        job.tls.chmod(0o700)
        job.key.chmod(0o640)
        self.refused(self.stage(job, returned), "owner-only unaliased request file")
        job.key.chmod(0o600)
        hardlink = job.directory / "other-key"
        os.link(job.key, hardlink)
        self.refused(self.stage(job, returned), "owner-only unaliased request file")
        hardlink.unlink()
        returned[0].write_bytes(returned[0].read_bytes() + self.ca_path.read_bytes())
        self.refused(self.stage(job, returned), "exactly one PEM object")
        returned[0].write_bytes(b"x" * (CHECKER["CERT_LIMIT"] + 1))
        self.refused(self.stage(job, returned), "bounded regular identity file")
        self.assertEqual(list(job.tls.iterdir()), [])


if __name__ == "__main__":
    unittest.main()
