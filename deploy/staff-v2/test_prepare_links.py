#!/usr/bin/python3 -IB
"""Offline synthetic test suite for deploy/staff-v2/prepare_links.py.

Usage:
    python3 -IB deploy/staff-v2/test_prepare_links.py [/abs/path/to/frontera-issuer]
    python3 -IB deploy/staff-v2/test_prepare_links.py --issuer /abs/path/to/frontera-issuer
    python3 -IB -m unittest deploy/staff-v2/test_prepare_links.py
"""

from contextlib import ExitStack
from datetime import datetime, timedelta, timezone
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import runpy
import shutil
import stat
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID


HERE = Path(__file__).resolve().parent
DEPLOY_DIR = HERE.parent
REPO_ROOT = DEPLOY_DIR.parent
LINKS_DIR = DEPLOY_DIR / "links"
ISSUER_DIR = DEPLOY_DIR / "issuer"

PREPARE_LINKS = HERE / "prepare_links.py"
PREPARE_IDENTITY = LINKS_DIR / "prepare_identity.py"
RENDER_STAFF_V2 = LINKS_DIR / "render_staff_v2.py"
CHECK_STAFF_IDENTITY = LINKS_DIR / "check_staff_identity.py"

ROLES = ("admin", "staff")
SERVER_NAMES = {role: f"{role}.frontera.internal" for role in ROLES}
FINAL_GW_TLS = "/etc/frontera-v2/gwlink/tls"
FINAL_MP_TLS = "/etc/frontera-v2/mplink/tls"
SYNTHETIC_GW_IP = "100.64.42.10"
SYNTHETIC_VIEWER_ORIGIN = "https://viewer.synthetic.test"
SYNTHETIC_HOST_TARGET = "wss://relay.synthetic.test"

_CLI_ISSUER = None


def sha256_hex(data):
    return hashlib.sha256(data).hexdigest()


def clean_env(work):
    return {"LANG": "C", "PATH": "/usr/bin:/bin", "TMPDIR": str(work)}


def write_file(path, data, mode=0o600):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, mode)
    try:
        os.fchmod(fd, mode)
        with os.fdopen(os.dup(fd), "wb") as handle:
            handle.write(data)
    finally:
        os.close(fd)
    return path


def write_json(path, obj, mode=0o600):
    raw = (json.dumps(obj, indent=2, sort_keys=True) + "\n").encode("ascii")
    return write_file(path, raw, mode=mode)


def flip_hex(digest):
    return ("1" if digest[0] == "0" else "0") + digest[1:]


def load_prepare_links_module():
    spec = importlib.util.spec_from_file_location("prepare_links_under_test", str(PREPARE_LINKS))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


_FAULTY_PREPARE_IDENTITY_BODY = r'''
import json
import os
from pathlib import Path
import subprocess
import sys


def arg_value(flag):
    idx = sys.argv.index(flag)
    return sys.argv[idx + 1]


def run_real():
    return subprocess.run(
        [sys.executable, "-I", "-B", REAL_PREPARE_IDENTITY, *sys.argv[1:]],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env={"LANG": "C", "PATH": "/usr/bin:/bin"},
        cwd="/",
        timeout=15,
    )


def write_exact(target, data, file_mode=0o600):
    fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, file_mode)
    try:
        os.fchmod(fd, file_mode)
        with os.fdopen(os.dup(fd), "wb") as handle:
            handle.write(data)
    finally:
        os.close(fd)


def main():
    stem = sys.argv[2]
    if stem != TARGET_STEM:
        res = run_real()
        sys.stdout.buffer.write(res.stdout)
        sys.stderr.buffer.write(res.stderr)
        sys.exit(res.returncode)

    tls_dir = Path(arg_value("--tls-dir"))
    leaf_pin = arg_value("--leaf-sha256")
    pem_path = tls_dir / f"{stem}.pem"
    receipt = json.dumps(
        {"status": "identity-pem-staged", "stem": stem, "leaf_sha256": leaf_pin},
        separators=(",", ":"),
    ).encode("ascii") + b"\n"

    if MODE == "fail-leave-sentinel-pem":
        write_exact(pem_path, SENTINEL, 0o600)
        sys.stderr.write("FAIL simulated child failure\n")
        sys.exit(1)

    if MODE == "fail-after-real-pem":
        res = run_real()
        if res.returncode != 0:
            sys.stderr.buffer.write(res.stderr)
            sys.exit(res.returncode)
        sys.stderr.write("FAIL simulated post-stage failure\n")
        sys.exit(1)

    if MODE == "succeed-wrong-pem":
        write_exact(pem_path, SENTINEL, 0o600)
        sys.stdout.buffer.write(receipt)
        sys.exit(0)

    if MODE == "succeed-loose-mode-pem":
        res = run_real()
        if res.returncode != 0:
            sys.stderr.buffer.write(res.stderr)
            sys.exit(res.returncode)
        os.chmod(pem_path, 0o644)
        sys.stdout.buffer.write(receipt)
        sys.exit(0)

    if MODE == "swap-tls-after-success":
        res = run_real()
        if res.returncode != 0:
            sys.stderr.buffer.write(res.stderr)
            sys.exit(res.returncode)
        moved_tls = tls_dir.parent / "tls-moved"
        os.rename(tls_dir, moved_tls)
        os.mkdir(tls_dir, 0o700)
        write_exact(tls_dir / "keep-swapped.txt", SENTINEL, 0o600)
        write_exact(tls_dir / "admin-server.pem", SENTINEL, 0o600)
        sys.stdout.buffer.write(res.stdout)
        sys.exit(0)

    if MODE == "swap-output-after-success":
        res = run_real()
        if res.returncode != 0:
            sys.stderr.buffer.write(res.stderr)
            sys.exit(res.returncode)
        out_dir = tls_dir.parent
        moved_out = out_dir.parent / (out_dir.name + "-moved")
        os.rename(out_dir, moved_out)
        os.mkdir(out_dir, 0o700)
        os.mkdir(out_dir / "tls", 0o700)
        write_exact(out_dir / "keep-swapped-out.txt", SENTINEL, 0o600)
        sys.stdout.buffer.write(res.stdout)
        sys.exit(0)

    sys.stderr.write("FAIL unknown test mode\n")
    sys.exit(2)


if __name__ == "__main__":
    main()
'''


def write_faulty_prepare_identity(path, *, mode, target_stem="staff-server", sentinel=b"unexpected-pem\n"):
    header = (
        "#!/usr/bin/python3 -IB\n"
        f"REAL_PREPARE_IDENTITY = {str(PREPARE_IDENTITY)!r}\n"
        f"MODE = {mode!r}\n"
        f"TARGET_STEM = {target_stem!r}\n"
        f"SENTINEL = {sentinel!r}\n"
    )
    return write_file(path, (header + _FAULTY_PREPARE_IDENTITY_BODY).encode("utf-8"), mode=0o700)


def resolve_or_build_issuer(scratch):
    configured = _CLI_ISSUER or os.environ.get("FRONTERA_ISSUER")
    if configured:
        candidate = Path(configured)
        if not (candidate.is_absolute() and candidate.is_file() and os.access(candidate, os.X_OK)):
            raise RuntimeError("configured issuer binary must be an absolute executable file")
        return str(candidate)

    go_bin = shutil.which("go")
    if not go_bin:
        for fallback in ("/usr/local/go/bin/go", "/usr/bin/go"):
            if Path(fallback).is_file() and os.access(fallback, os.X_OK):
                go_bin = fallback
                break
    if not go_bin:
        raise RuntimeError(
            "no issuer binary provided and Go toolchain not found; pass /abs/path/to/frontera-issuer"
        )

    bin_dir = scratch / "issuer-build"
    bin_dir.mkdir(mode=0o700)
    out_bin = bin_dir / "frontera-issuer"
    go_cache = bin_dir / "gocache"
    go_path = bin_dir / "gopath"
    go_home = bin_dir / "gohome"
    for folder in (go_cache, go_path, go_home):
        folder.mkdir(mode=0o700)

    env = {
        "LANG": "C",
        "PATH": os.environ.get("PATH", "/usr/local/go/bin:/usr/bin:/bin"),
        "HOME": str(go_home),
        "GOCACHE": str(go_cache),
        "GOPATH": str(go_path),
        "GOPROXY": "off",
        "CGO_ENABLED": "0",
    }
    has_mod = (ISSUER_DIR / "go.mod").is_file() or (REPO_ROOT / "go.mod").is_file()
    if has_mod:
        cmd = [go_bin, "build", "-o", str(out_bin), "."]
    else:
        env["GO111MODULE"] = "off"
        sources = sorted(str(p) for p in ISSUER_DIR.glob("*.go") if not p.name.endswith("_test.go"))
        if not sources:
            raise RuntimeError("deploy/issuer Go sources not found")
        cmd = [go_bin, "build", "-o", str(out_bin), *sources]

    result = subprocess.run(
        cmd,
        cwd=ISSUER_DIR,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=env,
        timeout=60,
    )
    if result.returncode != 0 or not out_bin.is_file():
        raise RuntimeError("failed to build offline frontera-issuer binary")
    return str(out_bin)


def issue_synthetic_batch(base_dir, issuer_bin):
    """Create isolated local gw/mp request dirs and issue real 90-day staff receipts."""
    base_dir.mkdir(mode=0o700)
    gw_host = base_dir / "gw-host"
    mp_host = base_dir / "mp-host"
    public_dir = base_dir / "public"
    for folder in (gw_host, mp_host, public_dir):
        folder.mkdir(mode=0o700)

    gw_requests = gw_host / "requests"
    mp_requests = mp_host / "requests"
    gw_requests.mkdir(mode=0o700)
    mp_requests.mkdir(mode=0o700)

    receipts = {}
    receipt_paths = {}
    receipt_pins = {}

    for mode, kind, req_root in (
        ("gateway-staff", "server", gw_requests),
        ("milepost-staff", "client", mp_requests),
    ):
        inbox = public_dir / f"{mode}-csrs"
        inbox.mkdir(mode=0o700)
        csr_pins = []
        for role in ROLES:
            stem = f"{role}-{kind}"
            stem_dir = req_root / stem
            cmd = [
                sys.executable, "-I", "-B", str(PREPARE_IDENTITY),
                "request", stem, "--request-dir", str(stem_dir),
            ]
            if kind == "server":
                cmd.extend(["--server-name", SERVER_NAMES[role]])
            res = subprocess.run(
                cmd, cwd=base_dir, stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                env=clean_env(base_dir), timeout=15,
            )
            if res.returncode != 0 or res.stderr:
                raise AssertionError(f"prepare_identity request failed for {stem}")
            reply = json.loads(res.stdout.decode("ascii"))
            assert reply == {"status": "identity-request-prepared", "stem": stem}
            csr_bytes = (stem_dir / f"{stem}.csr").read_bytes()
            write_file(inbox / f"{stem}.csr", csr_bytes, mode=0o600)
            csr_pins.append(sha256_hex(csr_bytes))

        issued = subprocess.run(
            [issuer_bin, mode, str(inbox), *csr_pins],
            cwd=base_dir, stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            env=clean_env(base_dir), timeout=15,
        )
        if issued.returncode != 0 or issued.stderr:
            raise AssertionError(f"issuer failed for {mode}")
        raw_receipt = issued.stdout
        rpath = write_file(public_dir / f"{mode}-receipt.json", raw_receipt, mode=0o600)
        receipt_paths[mode] = rpath
        receipt_pins[mode] = sha256_hex(raw_receipt)
        receipts[mode] = json.loads(raw_receipt.decode("ascii"))

    client_pins = {
        leaf["stem"].removesuffix("-client"): leaf["der_sha256"]
        for leaf in receipts["milepost-staff"]["leaves"]
    }
    links_obj = {
        "gateway_ip": SYNTHETIC_GW_IP,
        "gateway_tls_dir": FINAL_GW_TLS,
        "milepost_tls_dir": FINAL_MP_TLS,
        "host_ingress_port": 24105,
        "roles": {
            "admin": {
                "gateway_port": 24101,
                "local_port": 24102,
                "server_name": SERVER_NAMES["admin"],
                "client_sha256": client_pins["admin"],
            },
            "staff": {
                "gateway_port": 24103,
                "local_port": 24104,
                "server_name": SERVER_NAMES["staff"],
                "client_sha256": client_pins["staff"],
            },
        },
    }
    secret_file = base_dir / "never-created-broker.secret"
    config_obj = {
        "admin_listen": "127.0.0.1:24106",
        "viewer_listen": "127.0.0.1:24107",
        "host_listen": "127.0.0.1:24108",
        "viewer_origin": SYNTHETIC_VIEWER_ORIGIN,
        "host_socket_target": SYNTHETIC_HOST_TARGET,
        "secret_file": str(secret_file),
        "tenant_id": 1001,
        "client_id": 2002,
        "agent_id": 3003,
        "staff_user_id": 4004,
    }
    links_path = write_json(public_dir / "links.json", links_obj, mode=0o600)
    config_path = write_json(public_dir / "config.json", config_obj, mode=0o600)

    return SimpleNamespace(
        base_dir=base_dir,
        gw_requests=gw_requests,
        mp_requests=mp_requests,
        gw_receipt=receipt_paths["gateway-staff"],
        gw_receipt_pin=receipt_pins["gateway-staff"],
        gw_receipt_obj=receipts["gateway-staff"],
        mp_receipt=receipt_paths["milepost-staff"],
        mp_receipt_pin=receipt_pins["milepost-staff"],
        mp_receipt_obj=receipts["milepost-staff"],
        links_path=links_path,
        links_obj=links_obj,
        config_path=config_path,
        config_obj=config_obj,
        secret_file=secret_file,
    )


def build_forged_receipt(mode, ttl_days, keys_by_role=None, *, offset_days=0):
    """Build a synthetic self-signed receipt with configurable lifetime for negative tests."""
    kind = "server" if mode == "gateway-staff" else "client"
    eku = ExtendedKeyUsageOID.SERVER_AUTH if kind == "server" else ExtendedKeyUsageOID.CLIENT_AUTH
    start = datetime.now(timezone.utc).replace(microsecond=0) - timedelta(minutes=1) + timedelta(days=offset_days)
    end = start + timedelta(days=ttl_days)

    root_key = ec.generate_private_key(ec.SECP256R1())
    root_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, f"Frontera pilot {mode} issuer")])
    root_cert = (
        x509.CertificateBuilder()
        .subject_name(root_name)
        .issuer_name(root_name)
        .public_key(root_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(start)
        .not_valid_after(end)
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=False, content_commitment=False, key_encipherment=False,
                data_encipherment=False, key_agreement=False, key_cert_sign=True,
                crl_sign=True, encipher_only=False, decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(x509.ExtendedKeyUsage([eku]), critical=False)
        .sign(root_key, hashes.SHA256())
    )
    root_pem = root_cert.public_bytes(serialization.Encoding.PEM).decode("ascii")
    leaves = []
    for role in ROLES:
        stem = f"{role}-{kind}"
        pub = (
            keys_by_role[role] if keys_by_role is not None
            else ec.generate_private_key(ec.SECP256R1()).public_key()
        )
        builder = (
            x509.CertificateBuilder()
            .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, stem)]))
            .issuer_name(root_name)
            .public_key(pub)
            .serial_number(x509.random_serial_number())
            .not_valid_before(start)
            .not_valid_after(end)
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(
                x509.KeyUsage(
                    digital_signature=True, content_commitment=False, key_encipherment=False,
                    data_encipherment=False, key_agreement=False, key_cert_sign=False,
                    crl_sign=False, encipher_only=False, decipher_only=False,
                ),
                critical=True,
            )
            .add_extension(x509.ExtendedKeyUsage([eku]), critical=False)
        )
        if kind == "server":
            builder = builder.add_extension(
                x509.SubjectAlternativeName([x509.DNSName(SERVER_NAMES[role])]), critical=False
            )
        leaf_cert = builder.sign(root_key, hashes.SHA256())
        leaves.append({
            "stem": stem,
            "pem": leaf_cert.public_bytes(serialization.Encoding.PEM).decode("ascii"),
            "der_sha256": leaf_cert.fingerprint(hashes.SHA256()).hex(),
        })
    return {
        "mode": mode,
        "root": {"pem": root_pem, "der_sha256": root_cert.fingerprint(hashes.SHA256()).hex()},
        "leaves": leaves,
    }


class StagedLinkFiles:
    """Adapter allowing check_staff_identity.inspect() to verify a non-root staged dir."""

    def __init__(self, stack, root_path):
        self.stack = stack
        self.uid = os.geteuid()
        self.directories = []
        self.files = []
        flags = os.O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
        self.base = os.open(root_path, flags)
        self.stack.callback(os.close, self.base)
        info = os.fstat(self.base)
        assert stat.S_ISDIR(info.st_mode) and info.st_uid == self.uid and stat.S_IMODE(info.st_mode) == 0o700
        self.base_info = info

    def _state(self, info):
        return (
            info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_gid,
            info.st_nlink, info.st_size, info.st_mtime_ns, info.st_ctime_ns,
        )

    def directory(self, parent, name, local):
        flags = os.O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
        fd = os.open(name, flags, dir_fd=parent)
        self.stack.callback(os.close, fd)
        info = os.fstat(fd)
        assert stat.S_ISDIR(info.st_mode) and info.st_uid == self.uid and stat.S_IMODE(info.st_mode) == 0o700
        self.directories.append((parent, name, fd, info))
        return fd

    def read(self, directory, name, limit, *, protected=False):
        before = os.stat(name, dir_fd=directory, follow_symlinks=False)
        assert (
            stat.S_ISREG(before.st_mode)
            and before.st_nlink == 1
            and 0 < before.st_size <= limit
            and before.st_uid == self.uid
            and stat.S_IMODE(before.st_mode) == 0o600
        )
        self.files.append((directory, name, before))
        fd = os.open(name, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=directory)
        with os.fdopen(fd, "rb") as stream:
            assert self._state(os.fstat(stream.fileno())) == self._state(before)
            data = stream.read(limit + 1)
            assert len(data) == before.st_size
            assert self._state(os.fstat(stream.fileno())) == self._state(before)
        return data

    def confirm(self):
        for directory, name, info in self.files:
            assert self._state(os.stat(name, dir_fd=directory, follow_symlinks=False)) == self._state(info)
        for parent, name, fd, info in self.directories:
            current = os.fstat(fd)
            assert os.path.samestat(current, info) and current.st_mode == info.st_mode
            assert os.path.samestat(current, os.stat(name, dir_fd=parent, follow_symlinks=False))
        assert os.path.samestat(os.fstat(self.base), self.base_info)


def check_test_checkout(tool):
    # Run the actual trust checks before creating batches or changing the umask.
    try:
        with ExitStack() as stack:
            tool.trusted_siblings(stack).confirm()
    except (tool.PrepareError, OSError) as exc:
        raise RuntimeError(
            "Run python3 -IB from a trusted checkout. Tools and ancestors must be owned by root or "
            "the test user. Tools and non-sticky directories must not be group- or world-writable. "
            "Use a private checkout under sticky /tmp. Trust check failed: " + str(exc)
        ) from exc


class PrepareEnvironmentTests(unittest.TestCase):
    def test_unsafe_checkout_explains_ancestry(self):
        tool = load_prepare_links_module()
        with mock.patch.object(tool, "trusted_siblings", side_effect=tool.PrepareError("unsafe or changed directory ancestry")):
            with self.assertRaisesRegex(RuntimeError, "non-sticky.*group.*writable"):
                check_test_checkout(tool)


class PrepareLinksTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if sys.platform != "linux" or sys.version_info < (3, 12) or os.geteuid() == 0:
            raise unittest.SkipTest("requires non-root Linux Python 3.12+")
        tool = load_prepare_links_module()
        tool.check_environment()
        check_test_checkout(tool)
        cls._old_umask = os.umask(0o077)
        cls._scratch_obj = tempfile.TemporaryDirectory(prefix="frontera-prepare-links-", dir="/tmp")
        cls.scratch = Path(cls._scratch_obj.name)
        cls.issuer_bin = resolve_or_build_issuer(cls.scratch)
        cls.checker = runpy.run_path(str(CHECK_STAFF_IDENTITY))
        cls.batch_a = issue_synthetic_batch(cls.scratch / "batch-a", cls.issuer_bin)
        cls.batch_b = issue_synthetic_batch(cls.scratch / "batch-b", cls.issuer_bin)
        cls._counter = 0

    @classmethod
    def tearDownClass(cls):
        if hasattr(cls, "_scratch_obj"):
            cls._scratch_obj.cleanup()
        if hasattr(cls, "_old_umask"):
            os.umask(cls._old_umask)

    def next_dir(self, label):
        type(self)._counter += 1
        return self.scratch / f"case-{self._counter}-{label}"

    def build_args(self, action, side, out_dir, batch=None, *, include_request=True, **overrides):
        b = self.batch_a if batch is None else batch
        params = {
            "output-dir": str(out_dir),
            "gateway-receipt": str(b.gw_receipt),
            "gateway-receipt-sha256": b.gw_receipt_pin,
            "milepost-receipt": str(b.mp_receipt),
            "milepost-receipt-sha256": b.mp_receipt_pin,
            "links": str(b.links_path),
            "config": str(b.config_path),
        }
        if include_request:
            params["request-dir"] = str(b.gw_requests if side == "gwlink" else b.mp_requests)
        for key, value in overrides.items():
            flag = key.replace("_", "-")
            if value is None:
                params.pop(flag, None)
            else:
                params[flag] = str(value)
        argv = [action, side]
        for flag, value in params.items():
            argv.extend([f"--{flag}", value])
        return argv

    def run_tool(self, argv, *, python_flags=("-I", "-B"), tool=None):
        script = PREPARE_LINKS if tool is None else tool
        return subprocess.run(
            [sys.executable, *python_flags, str(script), *argv],
            cwd=self.scratch,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=clean_env(self.scratch),
            timeout=25,
        )

    def copy_tool_tree(self, base_dir, *, include_prepare_identity=True):
        deploy_copy = base_dir / "deploy"
        staff_dir = deploy_copy / "staff-v2"
        links_dir = deploy_copy / "links"
        deploy_copy.mkdir(mode=0o700)
        staff_dir.mkdir(mode=0o700)
        links_dir.mkdir(mode=0o700)
        tool_copy = write_file(staff_dir / "prepare_links.py", PREPARE_LINKS.read_bytes(), mode=0o700)
        for name in (
            "prepare_identity.py",
            "render_staff_v2.py",
            "render_links.py",
            "gateway-v2.cfg.in",
            "milepost-v2.cfg.in",
            "apache-v2.conf.in",
        ):
            if name == "prepare_identity.py" and not include_prepare_identity:
                continue
            mode = 0o700 if name.endswith(".py") else 0o600
            write_file(links_dir / name, (LINKS_DIR / name).read_bytes(), mode=mode)
        return deploy_copy, staff_dir, links_dir, tool_copy

    def assert_fails(self, argv, *, expected_code=None, out_dir=None, python_flags=("-I", "-B"), tool=None):
        result = self.run_tool(argv, python_flags=python_flags, tool=tool)
        if expected_code is None:
            self.assertNotEqual(result.returncode, 0, f"expected failure, stdout={result.stdout!r}")
        else:
            self.assertEqual(result.returncode, expected_code)
        self.assertEqual(result.stdout, b"")
        self.assertTrue(result.stderr.startswith(b"FAIL "), f"unexpected stderr: {result.stderr!r}")
        self.assertNotIn(b"PRIVATE KEY", result.stderr)
        self.assertNotIn(str(self.batch_a.secret_file).encode("ascii"), result.stderr)
        if out_dir is not None:
            self.assertFalse(Path(out_dir).exists(), "failed prepare must not leave output directory")
        return result

    def assert_succeeds(self, argv, *, tool=None):
        result = self.run_tool(argv, tool=tool)
        self.assertEqual(result.returncode, 0, f"unexpected failure: {result.stderr!r}")
        self.assertEqual(result.stderr, b"")
        self.assertNotIn(b"PRIVATE KEY", result.stdout)
        self.assertNotIn(str(self.batch_a.secret_file).encode("ascii"), result.stdout)
        return json.loads(result.stdout.decode("ascii"))

    def render_expected(self, component, batch=None):
        b = self.batch_a if batch is None else batch
        res = subprocess.run(
            [sys.executable, "-I", "-B", str(RENDER_STAFF_V2), component, str(b.links_path), str(b.config_path)],
            cwd=self.scratch, stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            env=clean_env(self.scratch), timeout=15,
        )
        self.assertEqual(res.returncode, 0)
        return res.stdout

    def verify_with_check_staff_identity(self, side, out_dir):
        with ExitStack() as stack:
            files = StagedLinkFiles(stack, out_dir)
            results = self.checker["inspect"](
                side, files, f"/etc/frontera-v2/{side}", datetime.now(timezone.utc)
            )
        self.assertEqual(set(results), set(ROLES))
        for role in ROLES:
            days, severity = results[role]
            self.assertEqual(severity, "ok")
            self.assertIsInstance(days, int)
            self.assertGreaterEqual(days, 88)
            self.assertLessEqual(days, 90)

    def assert_private_tree(self, out_dir, expected_root_files, expected_tls_files):
        info = out_dir.lstat()
        self.assertTrue(stat.S_ISDIR(info.st_mode))
        self.assertEqual(stat.S_IMODE(info.st_mode), 0o700)
        self.assertEqual(set(os.listdir(out_dir)), {*expected_root_files, "tls"})

        tls_dir = out_dir / "tls"
        tls_info = tls_dir.lstat()
        self.assertTrue(stat.S_ISDIR(tls_info.st_mode))
        self.assertEqual(stat.S_IMODE(tls_info.st_mode), 0o700)
        self.assertEqual(set(os.listdir(tls_dir)), set(expected_tls_files))

        for name in expected_root_files:
            st = (out_dir / name).lstat()
            self.assertTrue(stat.S_ISREG(st.st_mode))
            self.assertEqual(stat.S_IMODE(st.st_mode), 0o600)
            self.assertEqual(st.st_nlink, 1)
        for name in expected_tls_files:
            st = (tls_dir / name).lstat()
            self.assertTrue(stat.S_ISREG(st.st_mode))
            self.assertEqual(stat.S_IMODE(st.st_mode), 0o600)
            self.assertEqual(st.st_nlink, 1)

    def test_gwlink_prepare_verify_check_and_rollback(self):
        out_dir = self.next_dir("gwlink-ok")
        summary = self.assert_succeeds(self.build_args("prepare", "gwlink", out_dir))
        self.assertEqual(summary["action"], "prepare")
        self.assertEqual(summary["side"], "gwlink")
        self.assertEqual(summary["status"], "ok")
        self.assertEqual(summary["tls_dir"], FINAL_GW_TLS)
        self.assertFalse(self.batch_a.secret_file.exists())

        expected_root = ["haproxy.cfg", "identity-inventory.json", "manifest.json"]
        expected_tls = ["admin-server.pem", "portal-ca.pem", "staff-server.pem"]
        self.assert_private_tree(out_dir, expected_root, expected_tls)

        haproxy_bytes = (out_dir / "haproxy.cfg").read_bytes()
        self.assertEqual(haproxy_bytes, self.render_expected("gateway"))
        self.assertEqual(summary["config_sha256"], sha256_hex(haproxy_bytes))
        self.assertEqual(
            (out_dir / "tls" / "portal-ca.pem").read_text(encoding="ascii"),
            self.batch_a.mp_receipt_obj["root"]["pem"],
        )

        # Ensure Milepost private keys never appear anywhere in gwlink output.
        mp_keys = [
            (self.batch_a.mp_requests / f"{role}-client" / f"{role}-client.key").read_bytes()
            for role in ROLES
        ]
        for path in [*(out_dir / n for n in expected_root), *(out_dir / "tls" / n for n in expected_tls)]:
            blob = path.read_bytes()
            for mp_key in mp_keys:
                self.assertNotIn(mp_key, blob)

        self.verify_with_check_staff_identity("gwlink", out_dir)

        # Verify succeeds both without and with --request-dir.
        v1 = self.assert_succeeds(self.build_args("verify", "gwlink", out_dir, include_request=False))
        v2 = self.assert_succeeds(self.build_args("verify", "gwlink", out_dir, include_request=True))
        self.assertEqual(v1["action"], "verify")
        self.assertEqual(v2["action"], "verify")

        # Re-preparing to existing output directory is refused without modifying it.
        before_manifest = (out_dir / "manifest.json").read_bytes()
        self.assert_fails(self.build_args("prepare", "gwlink", out_dir))
        self.assertEqual((out_dir / "manifest.json").read_bytes(), before_manifest)

        # Unchanged-only rollback removes the prepared directory cleanly.
        rb = self.assert_succeeds(self.build_args("rollback", "gwlink", out_dir, include_request=False))
        self.assertEqual(rb["action"], "rollback")
        self.assertFalse(out_dir.exists())

        # Subsequent verify or rollback fails cleanly.
        self.assert_fails(self.build_args("verify", "gwlink", out_dir, include_request=False))
        self.assert_fails(self.build_args("rollback", "gwlink", out_dir, include_request=False))

    def test_mplink_prepare_verify_check_and_rollback(self):
        out_dir = self.next_dir("mplink-ok")
        summary = self.assert_succeeds(self.build_args("prepare", "mplink", out_dir))
        self.assertEqual(summary["action"], "prepare")
        self.assertEqual(summary["side"], "mplink")
        self.assertEqual(summary["tls_dir"], FINAL_MP_TLS)
        self.assertFalse(self.batch_a.secret_file.exists())

        expected_root = ["apache-v2.conf", "haproxy.cfg", "identity-inventory.json", "manifest.json"]
        expected_tls = ["admin-client.pem", "gateway-ca.pem", "staff-client.pem"]
        self.assert_private_tree(out_dir, expected_root, expected_tls)

        self.assertEqual((out_dir / "haproxy.cfg").read_bytes(), self.render_expected("milepost"))
        self.assertEqual((out_dir / "apache-v2.conf").read_bytes(), self.render_expected("apache"))
        self.assertEqual(
            (out_dir / "tls" / "gateway-ca.pem").read_text(encoding="ascii"),
            self.batch_a.gw_receipt_obj["root"]["pem"],
        )

        # Ensure gateway private keys never appear anywhere in mplink output.
        gw_keys = [
            (self.batch_a.gw_requests / f"{role}-server" / f"{role}-server.key").read_bytes()
            for role in ROLES
        ]
        for path in [*(out_dir / n for n in expected_root), *(out_dir / "tls" / n for n in expected_tls)]:
            blob = path.read_bytes()
            for gw_key in gw_keys:
                self.assertNotIn(gw_key, blob)

        self.verify_with_check_staff_identity("mplink", out_dir)
        self.assert_succeeds(self.build_args("verify", "mplink", out_dir, include_request=False))
        self.assert_succeeds(self.build_args("verify", "mplink", out_dir, include_request=True))
        self.assert_succeeds(self.build_args("rollback", "mplink", out_dir, include_request=False))
        self.assertFalse(out_dir.exists())

    def test_environment_and_cli_restrictions(self):
        out_dir = self.next_dir("env-cli")
        argv = self.build_args("prepare", "gwlink", out_dir)
        self.assert_fails(argv, out_dir=out_dir, python_flags=("-B",))
        self.assert_fails(argv, out_dir=out_dir, python_flags=("-I",))
        self.assert_fails(argv + ["--links", str(self.batch_a.links_path)], expected_code=2, out_dir=out_dir)
        self.assert_fails(
            self.build_args("prepare", "gwlink", out_dir, include_request=False),
            expected_code=2,
            out_dir=out_dir,
        )
        self.assert_fails(["prepare", "safeharbor", "--output-dir", str(out_dir)], expected_code=2, out_dir=out_dir)
        self.assert_fails(
            ["prepare", "gwlink", "--output", str(out_dir)], expected_code=2, out_dir=out_dir
        )
        self.assert_fails(
            self.build_args("prepare", "gwlink", "/etc/frontera-v2/gwlink/staged"),
        )
        self.assert_fails(
            self.build_args("prepare", "gwlink", "relative/output"),
        )

    def test_pin_mismatches_and_tampered_receipts(self):
        # Wrong independent receipt pins (flipped hex, zeros, uppercase, short).
        for bad_pin in (
            flip_hex(self.batch_a.gw_receipt_pin),
            "0" * 64,
            self.batch_a.gw_receipt_pin.upper(),
            self.batch_a.gw_receipt_pin[:63],
        ):
            out = self.next_dir("bad-gw-pin")
            self.assert_fails(
                self.build_args("prepare", "gwlink", out, gateway_receipt_sha256=bad_pin), out_dir=out
            )
        out = self.next_dir("bad-mp-pin")
        self.assert_fails(
            self.build_args("prepare", "gwlink", out, milepost_receipt_sha256=flip_hex(self.batch_a.mp_receipt_pin)),
            out_dir=out,
        )

        scratch = self.next_dir("tampered-receipts")
        scratch.mkdir(mode=0o700)

        # Receipt with mismatched internal der_sha256 (even with matching outer file pin).
        bad_der = json.loads(json.dumps(self.batch_a.gw_receipt_obj))
        bad_der["leaves"][0]["der_sha256"] = flip_hex(bad_der["leaves"][0]["der_sha256"])
        bad_der_path = write_json(scratch / "bad-der.json", bad_der)
        out = self.next_dir("bad-der-out")
        self.assert_fails(
            self.build_args(
                "prepare", "gwlink", out,
                gateway_receipt=bad_der_path,
                gateway_receipt_sha256=sha256_hex(bad_der_path.read_bytes()),
            ),
            out_dir=out,
        )

        # Spliced leaf signed by batch B root inside batch A receipt (invalid issuer signature).
        spliced = json.loads(json.dumps(self.batch_a.gw_receipt_obj))
        spliced["leaves"][1] = self.batch_b.gw_receipt_obj["leaves"][1]
        spliced_path = write_json(scratch / "spliced-leaf.json", spliced)
        out = self.next_dir("spliced-leaf-out")
        self.assert_fails(
            self.build_args(
                "prepare", "gwlink", out,
                gateway_receipt=spliced_path,
                gateway_receipt_sha256=sha256_hex(spliced_path.read_bytes()),
            ),
            out_dir=out,
        )

        # Forged 30-day receipt using local request public keys and valid signatures (wrong TTL).
        gw_pub_keys = {
            role: x509.load_pem_x509_csr(
                (self.batch_a.gw_requests / f"{role}-server" / f"{role}-server.csr").read_bytes()
            ).public_key()
            for role in ROLES
        }
        short_ttl = build_forged_receipt("gateway-staff", ttl_days=30, keys_by_role=gw_pub_keys)
        short_ttl_path = write_json(scratch / "short-ttl.json", short_ttl)
        out = self.next_dir("short-ttl-out")
        self.assert_fails(
            self.build_args(
                "prepare", "gwlink", out,
                gateway_receipt=short_ttl_path,
                gateway_receipt_sha256=sha256_hex(short_ttl_path.read_bytes()),
            ),
            out_dir=out,
        )

        # Forged expired 90-day receipt must also be refused.
        expired = build_forged_receipt("gateway-staff", ttl_days=90, keys_by_role=gw_pub_keys, offset_days=-91)
        expired_path = write_json(scratch / "expired.json", expired)
        out = self.next_dir("expired-out")
        self.assert_fails(
            self.build_args(
                "prepare", "gwlink", out,
                gateway_receipt=expired_path,
                gateway_receipt_sha256=sha256_hex(expired_path.read_bytes()),
            ),
            out_dir=out,
        )

        # Actual issuer 72-hour 3-leaf gateway mode receipt must be refused.
        emp_req = scratch / "employee-server"
        res = subprocess.run(
            [
                sys.executable, "-I", "-B", str(PREPARE_IDENTITY),
                "request", "employee-server", "--request-dir", str(emp_req),
                "--server-name", "employee.frontera.internal",
            ],
            cwd=scratch, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            env=clean_env(scratch), timeout=15,
        )
        self.assertEqual(res.returncode, 0)
        three_inbox = scratch / "three-leaf-csrs"
        three_inbox.mkdir(mode=0o700)
        three_pins = []
        for role, src in (
            ("admin", self.batch_a.gw_requests / "admin-server" / "admin-server.csr"),
            ("staff", self.batch_a.gw_requests / "staff-server" / "staff-server.csr"),
            ("employee", emp_req / "employee-server.csr"),
        ):
            data = src.read_bytes()
            write_file(three_inbox / f"{role}-server.csr", data)
            three_pins.append(sha256_hex(data))
        three_issued = subprocess.run(
            [self.issuer_bin, "gateway", str(three_inbox), *three_pins],
            cwd=scratch, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            env=clean_env(scratch), timeout=15,
        )
        self.assertEqual(three_issued.returncode, 0)
        three_path = write_file(scratch / "three-leaf-receipt.json", three_issued.stdout)
        out = self.next_dir("three-leaf-out")
        self.assert_fails(
            self.build_args(
                "prepare", "gwlink", out,
                gateway_receipt=three_path,
                gateway_receipt_sha256=sha256_hex(three_issued.stdout),
            ),
            out_dir=out,
        )

        # Same receipt passed for both gateway and milepost must be refused.
        dup_path = write_file(scratch / "dup-gw.json", self.batch_a.gw_receipt.read_bytes())
        out = self.next_dir("dup-receipt-out")
        self.assert_fails(
            self.build_args(
                "prepare", "gwlink", out,
                milepost_receipt=dup_path,
                milepost_receipt_sha256=self.batch_a.gw_receipt_pin,
            ),
            out_dir=out,
        )

    def test_cross_role_and_cross_side_binding_rejections(self):
        scratch = self.next_dir("cross-role")
        scratch.mkdir(mode=0o700)

        # Swapped gateway and milepost receipts (with matching swapped pins).
        out = self.next_dir("swapped-receipts")
        self.assert_fails(
            self.build_args(
                "prepare", "gwlink", out,
                gateway_receipt=self.batch_a.mp_receipt,
                gateway_receipt_sha256=self.batch_a.mp_receipt_pin,
                milepost_receipt=self.batch_a.gw_receipt,
                milepost_receipt_sha256=self.batch_a.gw_receipt_pin,
            ),
            out_dir=out,
        )

        # Swapped leaf order inside receipt.
        reordered = json.loads(json.dumps(self.batch_a.gw_receipt_obj))
        reordered["leaves"] = [reordered["leaves"][1], reordered["leaves"][0]]
        reordered_path = write_json(scratch / "reordered.json", reordered)
        out = self.next_dir("reordered-leaves")
        self.assert_fails(
            self.build_args(
                "prepare", "gwlink", out,
                gateway_receipt=reordered_path,
                gateway_receipt_sha256=sha256_hex(reordered_path.read_bytes()),
            ),
            out_dir=out,
        )

        # Cross-role client_sha256 swap in links.json (admin pin <-> staff pin).
        swapped_links = json.loads(json.dumps(self.batch_a.links_obj))
        a_pin = swapped_links["roles"]["admin"]["client_sha256"]
        s_pin = swapped_links["roles"]["staff"]["client_sha256"]
        swapped_links["roles"]["admin"]["client_sha256"] = s_pin
        swapped_links["roles"]["staff"]["client_sha256"] = a_pin
        swapped_links_path = write_json(scratch / "swapped-links.json", swapped_links)
        for side in ("gwlink", "mplink"):
            out = self.next_dir(f"swapped-links-{side}")
            self.assert_fails(
                self.build_args("prepare", side, out, links=swapped_links_path), out_dir=out
            )

        # Unrelated batch B links pins paired with batch A receipts.
        out = self.next_dir("wrong-batch-links")
        self.assert_fails(
            self.build_args("prepare", "gwlink", out, links=self.batch_b.links_path), out_dir=out
        )

        # Links plan with overlap previous_client_sha256 rejected for single-batch prepare.
        overlap_links = json.loads(json.dumps(self.batch_a.links_obj))
        for role in ROLES:
            overlap_links["roles"][role]["previous_client_sha256"] = (
                self.batch_b.links_obj["roles"][role]["client_sha256"]
            )
        overlap_path = write_json(scratch / "overlap-links.json", overlap_links)
        out = self.next_dir("overlap-links")
        self.assert_fails(
            self.build_args("prepare", "gwlink", out, links=overlap_path), out_dir=out
        )

        # Opposite side request directory refused on both sides.
        out = self.next_dir("wrong-side-req-gw")
        self.assert_fails(
            self.build_args("prepare", "gwlink", out, request_dir=self.batch_a.mp_requests), out_dir=out
        )
        out = self.next_dir("wrong-side-req-mp")
        self.assert_fails(
            self.build_args("prepare", "mplink", out, request_dir=self.batch_a.gw_requests), out_dir=out
        )

        # Request directory from batch B paired with batch A receipts.
        out = self.next_dir("wrong-batch-req")
        self.assert_fails(
            self.build_args("prepare", "gwlink", out, request_dir=self.batch_b.gw_requests), out_dir=out
        )

        # Request directory containing an extra role subdirectory.
        extra_req = scratch / "extra-req"
        shutil.copytree(self.batch_a.gw_requests, extra_req)
        (extra_req / "admin-client").mkdir(mode=0o700)
        out = self.next_dir("extra-role-req")
        self.assert_fails(
            self.build_args("prepare", "gwlink", out, request_dir=extra_req), out_dir=out
        )

    def test_non_loopback_canonical_tls_and_strict_schemas(self):
        scratch = self.next_dir("schemas")
        scratch.mkdir(mode=0o700)

        bad_links_cases = [
            ("loopback-ip-1", {"gateway_ip": "127.0.0.1"}),
            ("loopback-ip-2", {"gateway_ip": "127.0.1.5"}),
            ("public-ip", {"gateway_ip": "198.51.100.10"}),
            ("net-addr-ip", {"gateway_ip": "100.64.0.0"}),
            ("non-canon-gw-tls", {"gateway_tls_dir": "/tmp/gw-tls"}),
            ("trailing-slash-tls", {"gateway_tls_dir": FINAL_GW_TLS + "/"}),
            ("swapped-tls-dirs", {"gateway_tls_dir": FINAL_MP_TLS, "milepost_tls_dir": FINAL_GW_TLS}),
            ("wrong-mp-tls", {"milepost_tls_dir": "/etc/frontera-v2/mplink/other"}),
            ("extra-key", {"extra_field": 1}),
            ("bool-port", {"host_ingress_port": True}),
            ("port-collision", {"host_ingress_port": 24101}),
        ]
        for label, updates in bad_links_cases:
            obj = json.loads(json.dumps(self.batch_a.links_obj))
            obj.update(updates)
            path = write_json(scratch / f"links-{label}.json", obj)
            out = self.next_dir(f"links-{label}")
            self.assert_fails(self.build_args("prepare", "gwlink", out, links=path), out_dir=out)

        bad_config_cases = [
            ("loopback-viewer", {"viewer_origin": "https://127.0.0.1:24443"}),
            ("loopback-host", {"host_socket_target": "wss://127.0.0.1:24444"}),
            ("localhost-viewer", {"viewer_origin": "https://viewer.localhost"}),
            ("invalid-host", {"host_socket_target": "wss://relay.invalid"}),
            ("reserved-viewer", {"viewer_origin": "https://admin.frontera.internal"}),
            ("default-port", {"viewer_origin": "https://viewer.synthetic.test:443"}),
            ("same-dns-host", {"host_socket_target": "wss://viewer.synthetic.test:24445"}),
            ("extra-cfg-key", {"unexpected": "x"}),
            ("secret-aliases-links", {"secret_file": str(self.batch_a.links_path)}),
            ("secret-aliases-req", {"secret_file": str(self.batch_a.gw_requests)}),
            ("go-port-collision", {"admin_listen": "127.0.0.1:24105"}),
        ]
        for label, updates in bad_config_cases:
            obj = json.loads(json.dumps(self.batch_a.config_obj))
            obj.update(updates)
            path = write_json(scratch / f"cfg-{label}.json", obj)
            out = self.next_dir(f"cfg-{label}")
            self.assert_fails(self.build_args("prepare", "gwlink", out, config=path), out_dir=out)

        # Raw JSON edge cases: BOM, duplicate key, escaped member name, NaN.
        valid_links_text = json.dumps(self.batch_a.links_obj)
        raw_cases = [
            ("bom", b"\xef\xbb\xbf" + valid_links_text.encode("utf-8")),
            ("dup-key", ('{"gateway_ip":"100.64.42.10",' + valid_links_text[1:]).encode("ascii")),
            ("escaped-key", valid_links_text.replace('"gateway_ip"', '"ga\\u0074eway_ip"', 1).encode("ascii")),
            ("nan", valid_links_text.replace("24105", "NaN", 1).encode("ascii")),
        ]
        for label, raw in raw_cases:
            path = write_file(scratch / f"raw-{label}.json", raw)
            out = self.next_dir(f"raw-{label}")
            self.assert_fails(self.build_args("prepare", "gwlink", out, links=path), out_dir=out)

        # Path aliasing: output_dir inside request_dir, secret_file aliasing output_dir.
        out_inside_req = self.batch_a.gw_requests / "nested-out"
        self.assert_fails(self.build_args("prepare", "gwlink", out_inside_req))
        alias_out = self.next_dir("secret-alias-out")
        cfg_alias = write_json(
            scratch / "cfg-alias-out.json",
            {**self.batch_a.config_obj, "secret_file": str(alias_out)},
        )
        self.assert_fails(
            self.build_args("prepare", "gwlink", alias_out, config=cfg_alias), out_dir=alias_out
        )

    def test_strict_permissions_symlinks_hardlinks_and_no_overwrite(self):
        scratch = self.next_dir("perms")
        scratch.mkdir(mode=0o700)

        # Loose config.json (0644) must be refused.
        loose_cfg = write_file(scratch / "loose-config.json", self.batch_a.config_path.read_bytes(), mode=0o644)
        out = self.next_dir("loose-cfg-out")
        self.assert_fails(self.build_args("prepare", "gwlink", out, config=loose_cfg), out_dir=out)

        # Loose request dir (0755), loose stem dir (0755), loose private key (0644).
        for label, rel, bad_mode in (
            ("req-root", ".", 0o755),
            ("stem-dir", "admin-server", 0o755),
            ("priv-key", "admin-server/admin-server.key", 0o644),
        ):
            copy_req = scratch / f"req-{label}"
            shutil.copytree(self.batch_a.gw_requests, copy_req)
            os.chmod(copy_req / rel, bad_mode)
            out = self.next_dir(f"bad-perm-{label}")
            self.assert_fails(
                self.build_args("prepare", "gwlink", out, request_dir=copy_req), out_dir=out
            )
            os.chmod(copy_req / rel, 0o700 if (copy_req / rel).is_dir() else 0o600)

        # World-writable non-sticky parent directory for output must be refused.
        ww_parent = scratch / "world-writable"
        ww_parent.mkdir(mode=0o700)
        os.chmod(ww_parent, 0o777)
        try:
            out = ww_parent / "out"
            self.assert_fails(self.build_args("prepare", "gwlink", out), out_dir=out)
        finally:
            os.chmod(ww_parent, 0o700)

        # Symlink inputs and symlink output target must be refused.
        sym_links = scratch / "links.sym"
        os.symlink(self.batch_a.links_path, sym_links)
        out = self.next_dir("sym-links-out")
        self.assert_fails(self.build_args("prepare", "gwlink", out, links=sym_links), out_dir=out)

        sym_cfg = scratch / "config.sym"
        os.symlink(self.batch_a.config_path, sym_cfg)
        out = self.next_dir("sym-cfg-out")
        self.assert_fails(self.build_args("prepare", "gwlink", out, config=sym_cfg), out_dir=out)

        sym_rcpt = scratch / "receipt.sym"
        os.symlink(self.batch_a.gw_receipt, sym_rcpt)
        out = self.next_dir("sym-rcpt-out")
        self.assert_fails(self.build_args("prepare", "gwlink", out, gateway_receipt=sym_rcpt), out_dir=out)

        sym_req = scratch / "req.sym"
        os.symlink(self.batch_a.gw_requests, sym_req)
        out = self.next_dir("sym-req-out")
        self.assert_fails(self.build_args("prepare", "gwlink", out, request_dir=sym_req), out_dir=out)

        real_target = scratch / "real-target"
        real_target.mkdir(mode=0o700)
        sym_out = scratch / "out.sym"
        os.symlink(real_target, sym_out)
        self.assert_fails(self.build_args("prepare", "gwlink", sym_out))
        self.assertTrue(sym_out.is_symlink() and real_target.is_dir())

        dangling_target = scratch / "dangling-target"
        dangling_sym = scratch / "dangling.sym"
        os.symlink(dangling_target, dangling_sym)
        self.assert_fails(self.build_args("prepare", "gwlink", dangling_sym))
        self.assertTrue(dangling_sym.is_symlink() and not dangling_target.exists())

        # Hardlinked inputs (links, config, receipt, private key) must be refused.
        hl_links = write_file(scratch / "hl-links-orig.json", self.batch_a.links_path.read_bytes())
        os.link(hl_links, scratch / "hl-links-alias.json")
        out = self.next_dir("hl-links-out")
        self.assert_fails(self.build_args("prepare", "gwlink", out, links=hl_links), out_dir=out)

        hl_cfg = write_file(scratch / "hl-cfg-orig.json", self.batch_a.config_path.read_bytes())
        os.link(hl_cfg, scratch / "hl-cfg-alias.json")
        out = self.next_dir("hl-cfg-out")
        self.assert_fails(self.build_args("prepare", "gwlink", out, config=hl_cfg), out_dir=out)

        hl_rcpt = write_file(scratch / "hl-rcpt-orig.json", self.batch_a.gw_receipt.read_bytes())
        os.link(hl_rcpt, scratch / "hl-rcpt-alias.json")
        out = self.next_dir("hl-rcpt-out")
        self.assert_fails(self.build_args("prepare", "gwlink", out, gateway_receipt=hl_rcpt), out_dir=out)

        hl_req = scratch / "hl-req"
        shutil.copytree(self.batch_a.gw_requests, hl_req)
        os.link(hl_req / "admin-server" / "admin-server.key", scratch / "leaked-key-hardlink")
        out = self.next_dir("hl-key-out")
        self.assert_fails(self.build_args("prepare", "gwlink", out, request_dir=hl_req), out_dir=out)

        # Existing file or existing directory at --output-dir is never overwritten or removed.
        existing_file = write_file(scratch / "existing-file", b"keep-me\n")
        self.assert_fails(self.build_args("prepare", "gwlink", existing_file))
        self.assertEqual(existing_file.read_bytes(), b"keep-me\n")

        existing_dir = scratch / "existing-dir"
        existing_dir.mkdir(mode=0o700)
        marker = write_file(existing_dir / "keep.txt", b"sentinel\n")
        self.assert_fails(self.build_args("prepare", "gwlink", existing_dir))
        self.assertEqual(marker.read_bytes(), b"sentinel\n")

    def test_changed_output_blocks_verify_and_rollback(self):
        scratch = self.next_dir("mut-scratch")
        scratch.mkdir(mode=0o700)

        def check_mutation(label, side, mutate):
            out = self.next_dir(f"mut-{side}-{label}")
            self.assert_succeeds(self.build_args("prepare", side, out))
            mutate(out)
            self.assert_fails(self.build_args("verify", side, out, include_request=False))
            self.assert_fails(self.build_args("rollback", side, out, include_request=False))
            self.assertTrue(out.is_dir(), f"refused rollback must not delete changed output ({label})")

        def tamper_haproxy_and_manifest(out):
            cfg = out / "haproxy.cfg"
            new_cfg = cfg.read_bytes() + b"# tampered\n"
            cfg.write_bytes(new_cfg)
            mf_path = out / "manifest.json"
            mf = json.loads(mf_path.read_text(encoding="ascii"))
            for item in mf["files"]:
                if item["path"] == "haproxy.cfg":
                    item["length"] = len(new_cfg)
                    item["sha256"] = sha256_hex(new_cfg)
            mf_path.write_text(json.dumps(mf, indent=2, sort_keys=True) + "\n", encoding="ascii")

        def replace_with_symlink(out):
            target = write_file(scratch / f"sym-target-{self._counter}.cfg", (out / "haproxy.cfg").read_bytes())
            (out / "haproxy.cfg").unlink()
            os.symlink(target, out / "haproxy.cfg")

        mutations = [
            ("haproxy-edit", "gwlink", lambda o: (o / "haproxy.cfg").write_bytes((o / "haproxy.cfg").read_bytes() + b"\n")),
            ("inventory-edit", "gwlink", lambda o: (o / "identity-inventory.json").write_bytes((o / "identity-inventory.json").read_bytes() + b"\n")),
            ("peer-ca-edit", "gwlink", lambda o: (o / "tls" / "portal-ca.pem").write_bytes((o / "tls" / "portal-ca.pem").read_bytes() + b"\n")),
            ("local-pem-edit", "gwlink", lambda o: (o / "tls" / "admin-server.pem").write_bytes((o / "tls" / "admin-server.pem").read_bytes() + b"\n")),
            ("manifest-edit", "gwlink", lambda o: (o / "manifest.json").write_bytes((o / "manifest.json").read_bytes() + b"\n")),
            ("coordinated-tamper", "gwlink", tamper_haproxy_and_manifest),
            ("extra-root-file", "gwlink", lambda o: write_file(o / "stray.txt", b"x")),
            ("extra-tls-file", "gwlink", lambda o: write_file(o / "tls" / "stray.pem", b"x")),
            ("missing-ca", "gwlink", lambda o: (o / "tls" / "portal-ca.pem").unlink()),
            ("loose-cfg-mode", "gwlink", lambda o: os.chmod(o / "haproxy.cfg", 0o644)),
            ("loose-pem-mode", "gwlink", lambda o: os.chmod(o / "tls" / "admin-server.pem", 0o644)),
            ("loose-tls-dir", "gwlink", lambda o: os.chmod(o / "tls", 0o755)),
            ("loose-out-dir", "gwlink", lambda o: os.chmod(o, 0o755)),
            ("hardlink-cfg", "gwlink", lambda o: os.link(o / "haproxy.cfg", scratch / f"hl-{self._counter}.cfg")),
            ("symlink-cfg", "gwlink", replace_with_symlink),
            ("apache-edit", "mplink", lambda o: (o / "apache-v2.conf").write_bytes((o / "apache-v2.conf").read_bytes() + b"\n")),
        ]
        for label, side, mutate in mutations:
            check_mutation(label, side, mutate)

        # Wrong side, mismatched batch, or symlinked output dir must block verify and rollback.
        out = self.next_dir("wrong-side-rollback")
        self.assert_succeeds(self.build_args("prepare", "gwlink", out))
        sym_prepared = scratch / "prepared-alias.sym"
        os.symlink(out, sym_prepared)
        self.assert_fails(self.build_args("verify", "gwlink", sym_prepared, include_request=False))
        self.assert_fails(self.build_args("rollback", "gwlink", sym_prepared, include_request=False))
        self.assert_fails(self.build_args("verify", "mplink", out, include_request=False))
        self.assert_fails(self.build_args("rollback", "mplink", out, include_request=False))
        self.assert_fails(self.build_args("verify", "gwlink", out, batch=self.batch_b, include_request=False))
        self.assert_fails(self.build_args("rollback", "gwlink", out, batch=self.batch_b, include_request=False))
        self.assertTrue(out.is_dir() and sym_prepared.is_symlink())
        # Still rolls back cleanly when given the original matching side and pins.
        self.assert_succeeds(self.build_args("rollback", "gwlink", out, include_request=False))
        self.assertFalse(out.exists())

    def test_partial_failure_cleans_up_new_output(self):
        scratch = self.next_dir("partial-fail")
        scratch.mkdir(mode=0o700)
        bad_req = scratch / "req"
        shutil.copytree(self.batch_a.gw_requests, bad_req)
        # Keep admin-server valid and staff-server.csr valid, but swap staff-server.key
        # to a different P-256 key so prepare_identity.py fails on the second leaf.
        other_key = ec.generate_private_key(ec.SECP256R1()).private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
        key_path = bad_req / "staff-server" / "staff-server.key"
        key_path.write_bytes(other_key)
        os.chmod(key_path, 0o600)

        out = self.next_dir("partial-out")
        result = self.assert_fails(
            self.build_args("prepare", "gwlink", out, request_dir=bad_req), out_dir=out
        )
        self.assertNotIn(b"incomplete cleanup", result.stderr.lower())

    def test_group_writable_nonsticky_ancestor_tool_template_and_plan(self):
        scratch = self.next_dir("group-write")
        scratch.mkdir(mode=0o700)

        # Group-writable non-sticky ancestor for output dir or links plan must be refused.
        gw_parent = scratch / "gw-parent"
        gw_parent.mkdir(mode=0o700)
        links_in_gw_parent = write_file(
            gw_parent / "links.json", self.batch_a.links_path.read_bytes(), mode=0o600
        )
        os.chmod(gw_parent, 0o775)
        try:
            out_in_gw = gw_parent / "out"
            self.assert_fails(self.build_args("prepare", "gwlink", out_in_gw), out_dir=out_in_gw)
            out_links_anc = self.next_dir("gw-links-anc-out")
            self.assert_fails(
                self.build_args("prepare", "gwlink", out_links_anc, links=links_in_gw_parent),
                out_dir=out_links_anc,
            )
        finally:
            os.chmod(gw_parent, 0o700)

        # Group-writable or world-writable links.json plan must be refused; 0644 operator-owned succeeds.
        for label, bad_mode in (("group-rw", 0o660), ("group-rwr", 0o664), ("world-w", 0o602)):
            bad_links = write_file(
                scratch / f"links-{label}.json", self.batch_a.links_path.read_bytes(), mode=bad_mode
            )
            out = self.next_dir(f"bad-links-{label}")
            self.assert_fails(self.build_args("prepare", "gwlink", out, links=bad_links), out_dir=out)

        ok_links = write_file(scratch / "links-0644.json", self.batch_a.links_path.read_bytes(), mode=0o644)
        out_ok_links = self.next_dir("ok-links-0644")
        self.assert_succeeds(self.build_args("prepare", "gwlink", out_ok_links, links=ok_links))
        self.assert_succeeds(
            self.build_args("rollback", "gwlink", out_ok_links, links=ok_links, include_request=False)
        )
        self.assertFalse(out_ok_links.exists())

        # Isolated tool tree under sticky /tmp: baseline and 0755/0644 succeed,
        # while group-writable non-sticky tool ancestors and group-writable tools/templates fail.
        deploy_copy, staff_dir, links_dir, tool_copy = self.copy_tool_tree(scratch)
        out_base = self.next_dir("tool-copy-ok")
        self.assert_succeeds(self.build_args("prepare", "gwlink", out_base), tool=tool_copy)
        self.assert_succeeds(
            self.build_args("rollback", "gwlink", out_base, include_request=False), tool=tool_copy
        )
        self.assertFalse(out_base.exists())

        for anc in (deploy_copy, staff_dir, links_dir):
            os.chmod(anc, 0o775)
            try:
                out = self.next_dir(f"gw-tool-anc-{anc.name}")
                self.assert_fails(self.build_args("prepare", "gwlink", out), out_dir=out, tool=tool_copy)
            finally:
                os.chmod(anc, 0o700)

        tool_cases = [
            (tool_copy, 0o770, 0o700),
            (links_dir / "prepare_identity.py", 0o770, 0o700),
            (links_dir / "render_staff_v2.py", 0o775, 0o700),
            (links_dir / "render_links.py", 0o660, 0o700),
            (links_dir / "gateway-v2.cfg.in", 0o664, 0o600),
            (links_dir / "milepost-v2.cfg.in", 0o660, 0o600),
            (links_dir / "apache-v2.conf.in", 0o664, 0o600),
        ]
        for path, bad_mode, restore_mode in tool_cases:
            os.chmod(path, bad_mode)
            try:
                out = self.next_dir(f"gw-tool-{path.name}")
                self.assert_fails(self.build_args("prepare", "gwlink", out), out_dir=out, tool=tool_copy)
            finally:
                os.chmod(path, restore_mode)

        # Readable non-writable 0755/0644 tool tree under sticky /tmp still succeeds.
        for anc in (deploy_copy, staff_dir, links_dir):
            os.chmod(anc, 0o755)
        for path, _, restore_mode in tool_cases:
            os.chmod(path, 0o755 if restore_mode == 0o700 else 0o644)
        try:
            out_ro = self.next_dir("tool-copy-0755")
            self.assert_succeeds(self.build_args("prepare", "gwlink", out_ro), tool=tool_copy)
            self.assert_succeeds(
                self.build_args("rollback", "gwlink", out_ro, include_request=False), tool=tool_copy
            )
            self.assertFalse(out_ro.exists())
        finally:
            for path, _, restore_mode in tool_cases:
                os.chmod(path, restore_mode)
            for anc in (links_dir, staff_dir, deploy_copy):
                os.chmod(anc, 0o700)

    def test_wrong_plan_and_tool_owner(self):
        pl = load_prepare_links_module()
        links_real = os.stat(self.batch_a.links_path, follow_symlinks=False)
        links_key = (links_real.st_dev, links_real.st_ino)
        foreign_uid = os.geteuid() + 1

        def fake_stat(info, *, uid=None, mode=None):
            return SimpleNamespace(
                st_mode=info.st_mode if mode is None else mode,
                st_ino=info.st_ino,
                st_dev=info.st_dev,
                st_nlink=info.st_nlink,
                st_uid=info.st_uid if uid is None else uid,
                st_gid=info.st_gid,
                st_size=info.st_size,
                st_atime_ns=info.st_atime_ns,
                st_mtime_ns=info.st_mtime_ns,
                st_ctime_ns=info.st_ctime_ns,
            )

        real_stat = os.stat
        real_fstat = os.fstat
        real_open = os.open

        # Wrong plan owner (neither root nor operator) must be rejected BEFORE opening links.json.
        opened_links = []

        def stat_foreign_plan(path, *args, **kwargs):
            info = real_stat(path, *args, **kwargs)
            if (info.st_dev, info.st_ino) == links_key:
                return fake_stat(info, uid=foreign_uid)
            return info

        def spy_open(path, *args, **kwargs):
            if path == self.batch_a.links_path.name or path == str(self.batch_a.links_path):
                opened_links.append(path)
            return real_open(path, *args, **kwargs)

        out = self.next_dir("wrong-plan-owner")
        args = pl.build_parser().parse_args(self.build_args("prepare", "gwlink", out))
        with ExitStack() as stack:
            siblings = pl.trusted_siblings(stack)
            with mock.patch.object(os, "stat", side_effect=stat_foreign_plan), \
                 mock.patch.object(os, "open", side_effect=spy_open):
                with self.assertRaises(pl.PrepareError):
                    pl.load_and_validate_inputs(stack, args, siblings)
        self.assertEqual(opened_links, [], "wrong-owner links plan must be rejected before opening")
        self.assertFalse(out.exists())

        # Root-owned 0644 links plan must be accepted by anchored stat check.
        def stat_root_plan(path, *args, **kwargs):
            info = real_stat(path, *args, **kwargs)
            if (info.st_dev, info.st_ino) == links_key:
                return fake_stat(info, uid=0, mode=stat.S_IFREG | 0o644)
            return info

        def fstat_root_plan(fd):
            info = real_fstat(fd)
            if (info.st_dev, info.st_ino) == links_key:
                return fake_stat(info, uid=0, mode=stat.S_IFREG | 0o644)
            return info

        out_root = self.next_dir("root-plan-owner")
        args_root = pl.build_parser().parse_args(self.build_args("prepare", "gwlink", out_root))
        with ExitStack() as stack:
            siblings = pl.trusted_siblings(stack)
            with mock.patch.object(os, "stat", side_effect=stat_root_plan), \
                 mock.patch.object(os, "fstat", side_effect=fstat_root_plan):
                ctx = pl.load_and_validate_inputs(stack, args_root, siblings)
            self.assertEqual(ctx.input_hashes["links_sha256"], sha256_hex(self.batch_a.links_path.read_bytes()))
        self.assertFalse(out_root.exists())

        # Wrong owner on a trusted sibling tool/template must also be refused.
        scratch = self.next_dir("wrong-tool-owner")
        scratch.mkdir(mode=0o700)
        _, _, links_dir, _ = self.copy_tool_tree(scratch)
        tmpl_path = links_dir / "gateway-v2.cfg.in"
        tmpl_real = real_stat(tmpl_path, follow_symlinks=False)
        tmpl_key = (tmpl_real.st_dev, tmpl_real.st_ino)

        def stat_foreign_tmpl(path, *args, **kwargs):
            info = real_stat(path, *args, **kwargs)
            if (info.st_dev, info.st_ino) == tmpl_key:
                return fake_stat(info, uid=foreign_uid)
            return info

        with ExitStack() as stack:
            with mock.patch.object(os, "stat", side_effect=stat_foreign_tmpl):
                with self.assertRaises(pl.PrepareError):
                    pl.verify_trusted_script(stack, str(tmpl_path))

    def test_child_failure_preserves_unexpected_owner_pem(self):
        # Case A: Failing child leaves an unexpected same-name owner-owned 0600 regular file.
        scratch_a = self.next_dir("child-fail-sentinel")
        scratch_a.mkdir(mode=0o700)
        _, _, links_a, tool_a = self.copy_tool_tree(scratch_a, include_prepare_identity=False)
        sentinel = b"unexpected-owner-pem-sentinel\n"
        write_faulty_prepare_identity(
            links_a / "prepare_identity.py",
            mode="fail-leave-sentinel-pem",
            target_stem="staff-server",
            sentinel=sentinel,
        )
        out_a = scratch_a / "out"
        res_a = self.assert_fails(self.build_args("prepare", "gwlink", out_a), tool=tool_a)
        self.assertIn(b"incomplete cleanup", res_a.stderr.lower())
        self.assertNotIn(str(out_a).encode("ascii"), res_a.stderr)
        self.assertTrue(out_a.is_dir() and (out_a / "tls").is_dir())
        self.assertEqual(os.listdir(out_a), ["tls"])
        self.assertEqual(os.listdir(out_a / "tls"), ["staff-server.pem"])
        self.assertEqual((out_a / "tls" / "staff-server.pem").read_bytes(), sentinel)

        # Case B: Failing child leaves a real PEM before exiting non-zero; must still NOT enroll/delete.
        scratch_b = self.next_dir("child-fail-real-pem")
        scratch_b.mkdir(mode=0o700)
        _, _, links_b, tool_b = self.copy_tool_tree(scratch_b, include_prepare_identity=False)
        write_faulty_prepare_identity(
            links_b / "prepare_identity.py",
            mode="fail-after-real-pem",
            target_stem="staff-server",
        )
        out_b = scratch_b / "out"
        res_b = self.assert_fails(self.build_args("prepare", "gwlink", out_b), tool=tool_b)
        self.assertIn(b"incomplete cleanup", res_b.stderr.lower())
        self.assertNotIn(str(out_b).encode("ascii"), res_b.stderr)
        self.assertTrue(out_b.is_dir() and (out_b / "tls").is_dir())
        self.assertEqual(os.listdir(out_b), ["tls"])
        self.assertEqual(os.listdir(out_b / "tls"), ["staff-server.pem"])
        self.assertTrue((out_b / "tls" / "staff-server.pem").is_file())

    def test_child_success_with_wrong_pem_preserves_entry(self):
        # Case A: Child returns exit 0 + exact receipt, but writes leaf cert + wrong P-256 private key.
        scratch_a = self.next_dir("child-ok-wrong-pem")
        scratch_a.mkdir(mode=0o700)
        _, _, links_a, tool_a = self.copy_tool_tree(scratch_a, include_prepare_identity=False)
        staff_leaf_pem = self.batch_a.gw_receipt_obj["leaves"][1]["pem"].encode("ascii")
        wrong_key_pem = ec.generate_private_key(ec.SECP256R1()).private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
        wrong_pem = staff_leaf_pem + wrong_key_pem
        write_faulty_prepare_identity(
            links_a / "prepare_identity.py",
            mode="succeed-wrong-pem",
            target_stem="staff-server",
            sentinel=wrong_pem,
        )
        out_a = scratch_a / "out"
        res_a = self.assert_fails(self.build_args("prepare", "gwlink", out_a), tool=tool_a)
        self.assertIn(b"incomplete cleanup", res_a.stderr.lower())
        self.assertNotIn(str(out_a).encode("ascii"), res_a.stderr)
        self.assertTrue(out_a.is_dir() and (out_a / "tls").is_dir())
        self.assertEqual(os.listdir(out_a), ["tls"])
        self.assertEqual(os.listdir(out_a / "tls"), ["staff-server.pem"])
        self.assertEqual((out_a / "tls" / "staff-server.pem").read_bytes(), wrong_pem)

        # Case B: Child returns exit 0 + exact receipt with valid PEM content, but wrong mode (0644).
        scratch_b = self.next_dir("child-ok-loose-pem")
        scratch_b.mkdir(mode=0o700)
        _, _, links_b, tool_b = self.copy_tool_tree(scratch_b, include_prepare_identity=False)
        write_faulty_prepare_identity(
            links_b / "prepare_identity.py",
            mode="succeed-loose-mode-pem",
            target_stem="staff-server",
        )
        out_b = scratch_b / "out"
        res_b = self.assert_fails(self.build_args("prepare", "gwlink", out_b), tool=tool_b)
        self.assertIn(b"incomplete cleanup", res_b.stderr.lower())
        self.assertNotIn(str(out_b).encode("ascii"), res_b.stderr)
        self.assertTrue(out_b.is_dir() and (out_b / "tls").is_dir())
        self.assertEqual(os.listdir(out_b), ["tls"])
        self.assertEqual(os.listdir(out_b / "tls"), ["staff-server.pem"])
        self.assertEqual(stat.S_IMODE((out_b / "tls" / "staff-server.pem").lstat().st_mode), 0o644)

    def test_swapped_output_and_tls_after_success_preserved(self):
        # Case A: tls directory swapped after child succeeds; neither moved tls nor replacement tls is deleted.
        scratch_a = self.next_dir("swap-tls-after-ok")
        scratch_a.mkdir(mode=0o700)
        _, _, links_a, tool_a = self.copy_tool_tree(scratch_a, include_prepare_identity=False)
        sentinel_a = b"do-not-delete-swapped-tls\n"
        write_faulty_prepare_identity(
            links_a / "prepare_identity.py",
            mode="swap-tls-after-success",
            target_stem="staff-server",
            sentinel=sentinel_a,
        )
        out_a = scratch_a / "out"
        res_a = self.assert_fails(self.build_args("prepare", "gwlink", out_a), tool=tool_a)
        self.assertIn(b"incomplete cleanup", res_a.stderr.lower())
        self.assertNotIn(str(out_a).encode("ascii"), res_a.stderr)
        self.assertEqual(set(os.listdir(out_a)), {"tls", "tls-moved"})
        self.assertEqual(set(os.listdir(out_a / "tls-moved")), {"admin-server.pem", "staff-server.pem"})
        self.assertEqual((out_a / "tls" / "keep-swapped.txt").read_bytes(), sentinel_a)
        self.assertEqual((out_a / "tls" / "admin-server.pem").read_bytes(), sentinel_a)

        # Case B: output directory swapped after child succeeds; neither moved output nor replacement is deleted.
        scratch_b = self.next_dir("swap-out-after-ok")
        scratch_b.mkdir(mode=0o700)
        _, _, links_b, tool_b = self.copy_tool_tree(scratch_b, include_prepare_identity=False)
        sentinel_b = b"do-not-delete-swapped-out\n"
        write_faulty_prepare_identity(
            links_b / "prepare_identity.py",
            mode="swap-output-after-success",
            target_stem="staff-server",
            sentinel=sentinel_b,
        )
        out_b = scratch_b / "out"
        moved_out_b = scratch_b / "out-moved"
        res_b = self.assert_fails(self.build_args("prepare", "gwlink", out_b), tool=tool_b)
        self.assertIn(b"incomplete cleanup", res_b.stderr.lower())
        self.assertNotIn(str(out_b).encode("ascii"), res_b.stderr)
        self.assertTrue(moved_out_b.is_dir())
        self.assertEqual(set(os.listdir(moved_out_b / "tls")), {"admin-server.pem", "staff-server.pem"})
        self.assertTrue(any(name.startswith("_stage-") for name in os.listdir(moved_out_b)))
        self.assertTrue((out_b / "tls").is_dir())
        self.assertEqual((out_b / "keep-swapped-out.txt").read_bytes(), sentinel_b)

        # Case C: Swapping tls or output after both leaves succeed and static files are written.
        pl = load_prepare_links_module()
        real_build_manifest = pl.build_manifest_bytes

        scratch_c1 = self.next_dir("swap-tls-post-leaves")
        scratch_c1.mkdir(mode=0o700)
        out_c1 = scratch_c1 / "out"
        moved_tls_c1 = scratch_c1 / "tls-moved"
        args_c1 = pl.build_parser().parse_args(self.build_args("prepare", "gwlink", out_c1))

        def swap_tls_on_manifest(*m_args, **m_kwargs):
            os.rename(out_c1 / "tls", moved_tls_c1)
            os.mkdir(out_c1 / "tls", 0o700)
            write_file(out_c1 / "tls" / "keep-post-tls.txt", b"keep-post-tls\n", mode=0o600)
            return real_build_manifest(*m_args, **m_kwargs)

        with ExitStack() as stack:
            siblings = pl.trusted_siblings(stack)
            ctx = pl.load_and_validate_inputs(stack, args_c1, siblings)
            with mock.patch.object(pl, "build_manifest_bytes", side_effect=swap_tls_on_manifest):
                with self.assertRaises(pl.PrepareError) as err_c1:
                    pl.run_prepare(stack, args_c1, siblings, ctx)
        self.assertIn("incomplete cleanup", str(err_c1.exception).lower())
        self.assertEqual(os.listdir(out_c1), ["tls"])
        self.assertEqual(
            set(os.listdir(moved_tls_c1)),
            {"admin-server.pem", "portal-ca.pem", "staff-server.pem"},
        )
        self.assertEqual((out_c1 / "tls" / "keep-post-tls.txt").read_bytes(), b"keep-post-tls\n")

        scratch_c2 = self.next_dir("swap-out-post-leaves")
        scratch_c2.mkdir(mode=0o700)
        out_c2 = scratch_c2 / "out"
        moved_c2 = scratch_c2 / "out-moved"
        args_c2 = pl.build_parser().parse_args(self.build_args("prepare", "gwlink", out_c2))

        def swap_out_on_manifest(*m_args, **m_kwargs):
            os.rename(out_c2, moved_c2)
            os.mkdir(out_c2, 0o700)
            write_file(out_c2 / "keep-post-out.txt", b"keep-post-out\n", mode=0o600)
            return real_build_manifest(*m_args, **m_kwargs)

        with ExitStack() as stack:
            siblings = pl.trusted_siblings(stack)
            ctx = pl.load_and_validate_inputs(stack, args_c2, siblings)
            with mock.patch.object(pl, "build_manifest_bytes", side_effect=swap_out_on_manifest):
                with self.assertRaises(pl.PrepareError) as err_c2:
                    pl.run_prepare(stack, args_c2, siblings, ctx)
        self.assertIn("incomplete cleanup", str(err_c2.exception).lower())
        self.assertEqual(
            set(os.listdir(moved_c2 / "tls")),
            {"admin-server.pem", "portal-ca.pem", "staff-server.pem"},
        )
        self.assertEqual(set(os.listdir(moved_c2)), {"haproxy.cfg", "identity-inventory.json", "tls"})
        self.assertEqual((out_c2 / "keep-post-out.txt").read_bytes(), b"keep-post-out\n")


def _extract_issuer_arg(argv):
    global _CLI_ISSUER
    remaining = [argv[0]]
    index = 1
    while index < len(argv):
        arg = argv[index]
        if arg == "--issuer":
            if index + 1 >= len(argv):
                raise SystemExit("FAIL --issuer requires an absolute path")
            _CLI_ISSUER = argv[index + 1]
            index += 2
        elif arg.startswith("--issuer="):
            _CLI_ISSUER = arg.split("=", 1)[1]
            index += 1
        elif arg.startswith("/") and _CLI_ISSUER is None:
            _CLI_ISSUER = arg
            index += 1
        else:
            remaining.append(arg)
            index += 1
    return remaining


if __name__ == "__main__":
    unittest.main(argv=_extract_issuer_arg(sys.argv))
