"""Prepare one local Frontera link identity for a separate private issuer."""

import argparse
from contextlib import ExitStack
import json
import os
from pathlib import Path
import re
import runpy
import secrets
import stat
import subprocess
import sys

try:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
except (ImportError, OSError):
    x509 = None


CERT_LIMIT = 64 << 10
REQUEST_LIMIT = 16 << 10


class IdentityError(Exception):
    pass


def require(condition, message):
    if not condition:
        raise IdentityError(message)


def open_directory(stack, parts, *, private=False):
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    directory = os.open("/", flags)
    stack.callback(os.close, directory)
    ancestors = [(None, None, directory)]
    for part in parts:
        child = os.open(part, flags, dir_fd=directory)
        stack.callback(os.close, child)
        ancestors.append((directory, part, child))
        directory = child

    def check():
        uid = os.geteuid()
        for parent, name, fd in ancestors:
            info = os.fstat(fd)
            require(info.st_uid in (0, uid) and (not info.st_mode & 0o022 or info.st_mode & stat.S_ISVTX),
                    "unsafe identity directory ancestry")
            if parent is not None:
                require(os.path.samestat(info, os.stat(name, dir_fd=parent, follow_symlinks=False)),
                        "an identity directory changed")
        if private:
            require(info.st_uid == uid and not info.st_mode & 0o7077, "expected an owner-only identity directory")

    check()
    return directory, check


def read_file(directory, name, limit, *, private=False):
    def state(info):
        return (info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_nlink,
                info.st_size, info.st_mtime_ns, info.st_ctime_ns)

    before = os.stat(name, dir_fd=directory, follow_symlinks=False)
    require(stat.S_ISREG(before.st_mode) and 0 < before.st_size <= limit, "expected a bounded regular identity file")
    if private:
        require(before.st_uid == os.geteuid() and before.st_nlink == 1
                and before.st_mode & 0o400 and not before.st_mode & 0o7077,
                "expected an owner-only unaliased request file")
    fd = os.open(name, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=directory)
    with os.fdopen(fd, "rb") as source:
        require(state(os.fstat(fd)) == state(before), "an identity input changed while opening")
        data = source.read(limit + 1)
        require(len(data) == before.st_size and state(os.fstat(fd)) == state(before)
                and state(os.stat(name, dir_fd=directory, follow_symlinks=False)) == state(before),
                "an identity input changed while reading")
        return data


def read_public(renderer, path):
    parts = renderer["canonical_parts"](path)
    with ExitStack() as stack:
        directory, check = open_directory(stack, parts[:-1])
        data = read_file(directory, parts[-1], CERT_LIMIT)
        check()
    return data


def write_private(directory, name, data):
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC
    fd = os.open(name, flags, 0o600, dir_fd=directory)
    try:
        with os.fdopen(fd, "wb") as output:
            output.write(data)
            output.flush()
            os.fsync(output.fileno())
    except BaseException:
        os.unlink(name, dir_fd=directory)
        raise


def one_pem(data, label):
    require(re.fullmatch(rb"-----BEGIN " + label + rb"-----\r?\n[A-Za-z0-9+/=\r\n]+-----END "
                         + label + rb"-----", data.strip(b" \t\r\n")), "expected exactly one PEM object of the required type")
    return data


def role_profile(renderer, stem, server_name):
    roles = {role + "-" + use for role in renderer["ROLES"] for use in ("server", "client")}
    require(stem in roles, "unknown link identity")
    server = stem.endswith("-server")
    require(renderer["dns_name"](server_name) if server else server_name is None,
            "use one literal DNS name for a server identity only")
    return server


def subject(stem):
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, stem)])


def purpose(server):
    return ExtendedKeyUsageOID.SERVER_AUTH if server else ExtendedKeyUsageOID.CLIENT_AUTH


def private_bytes(key):
    return key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())


def public_bytes(key):
    return key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)


def signing_usage():
    return x509.KeyUsage(True, False, False, False, False, False, False, False, False)


def identity_extensions(item, server, server_name):
    extensions = item.extensions
    basic = extensions.get_extension_for_class(x509.BasicConstraints).value
    usage = extensions.get_extension_for_class(x509.KeyUsage).value
    eku = extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
    require(not basic.ca and basic.path_length is None and usage.digital_signature
            and not usage.key_cert_sign and not usage.crl_sign and list(eku) == [purpose(server)],
            "identity is not a leaf with the exact link purpose")
    try:
        san = list(extensions.get_extension_for_class(x509.SubjectAlternativeName).value)
    except x509.ExtensionNotFound:
        san = None
    require(san == [x509.DNSName(server_name)] if server else san is None, "identity has the wrong subject alternative name")


def make_request(renderer, args, server):
    key = ec.generate_private_key(ec.SECP256R1())
    csr = x509.CertificateSigningRequestBuilder().subject_name(subject(args.stem))
    csr = csr.add_extension(x509.BasicConstraints(False, None), critical=True)
    csr = csr.add_extension(signing_usage(), critical=True)
    csr = csr.add_extension(x509.ExtendedKeyUsage([purpose(server)]), critical=False)
    if server:
        csr = csr.add_extension(x509.SubjectAlternativeName([x509.DNSName(args.server_name)]), critical=False)
    request = csr.sign(key, hashes.SHA256()).public_bytes(serialization.Encoding.PEM)
    parts = renderer["canonical_parts"](args.request_dir)
    with ExitStack() as stack:
        parent, check = open_directory(stack, parts[:-1])
        check()
        name = parts[-1]
        os.mkdir(name, 0o700, dir_fd=parent)
        directory = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=parent)
        stack.callback(os.close, directory)
        info = os.fstat(directory)
        require(info.st_uid == os.geteuid() and stat.S_IMODE(info.st_mode) == 0o700, "unsafe new request directory")
        write_private(directory, args.stem + ".key", private_bytes(key))
        write_private(directory, args.stem + ".csr", request)
        check()
        require(os.path.samestat(info, os.stat(name, dir_fd=parent, follow_symlinks=False)), "the new request directory changed")
    return {"status": "identity-request-prepared", "stem": args.stem}


def pinned_certificate(renderer, path, expected):
    cert = x509.load_pem_x509_certificate(one_pem(read_public(renderer, path), b"CERTIFICATE"))
    require(cert.fingerprint(hashes.SHA256()).hex() == expected, "certificate does not match its independent DER pin")
    return cert


def verify_chain(leaf, root, server):
    require(root.subject == root.issuer and leaf.issuer == root.subject
            and root.extensions.get_extension_for_class(x509.BasicConstraints).value.ca
            and root.extensions.get_extension_for_class(x509.KeyUsage).value.key_cert_sign,
            "expected a direct certificate chain to the pinned issuer root")
    with os.fdopen(os.memfd_create("frontera-public-root", os.MFD_CLOEXEC), "w+b") as trust:
        trust.write(root.public_bytes(serialization.Encoding.PEM))
        trust.flush()
        trust.seek(0)
        result = subprocess.run(
            ["/usr/bin/openssl", "verify", "-no-CAfile", "-no-CApath", "-no-CAstore", "-x509_strict",
             "-check_ss_sig", "-verify_depth", "0", "-purpose", "sslserver" if server else "sslclient",
             "-trusted", f"/proc/self/fd/{trust.fileno()}"],
            input=leaf.public_bytes(serialization.Encoding.PEM), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            env={"LANG": "C", "PATH": "/usr/bin:/bin", "OPENSSL_CONF": "/dev/null"},
            pass_fds=(trust.fileno(),), cwd="/", timeout=8,
        )
    require(result.returncode == 0, "the pinned direct certificate chain did not verify for the link purpose")


def stage_identity(renderer, args, server):
    require(renderer["literal_directory"](args.tls_dir), "expected an absolute literal TLS directory")
    require(all(renderer["HEX_PIN"].fullmatch(pin) for pin in (args.issuer_sha256, args.leaf_sha256)),
            "expected full lowercase certificate DER SHA-256 pins")
    with ExitStack() as stack:
        request, check_request = open_directory(stack, renderer["canonical_parts"](args.request_dir), private=True)
        target, check_target = open_directory(stack, renderer["canonical_parts"](args.tls_dir), private=True)
        secret = read_file(request, args.stem + ".key", REQUEST_LIMIT, private=True)
        key = serialization.load_pem_private_key(one_pem(secret, b"PRIVATE KEY"), password=None)
        require(isinstance(key, ec.EllipticCurvePrivateKey) and isinstance(key.curve, ec.SECP256R1),
                "expected the local P-256 request key")
        public_request = read_file(request, args.stem + ".csr", REQUEST_LIMIT, private=True)
        csr = x509.load_pem_x509_csr(one_pem(public_request, b"CERTIFICATE REQUEST"))
        public_key = public_bytes(key.public_key())
        expected_subject = subject(args.stem)
        require(csr.is_signature_valid and csr.subject == expected_subject and public_bytes(csr.public_key()) == public_key,
                "the signed request does not bind the local key and link role")
        identity_extensions(csr, server, args.server_name)
        root = pinned_certificate(renderer, args.issuer_root, args.issuer_sha256)
        leaf = pinned_certificate(renderer, args.leaf, args.leaf_sha256)
        require(leaf.subject == expected_subject and public_bytes(leaf.public_key()) == public_key,
                "the returned certificate does not match the request key and role")
        identity_extensions(leaf, server, args.server_name)
        verify_chain(leaf, root, server)

        check_request()
        check_target()
        temporary = "." + args.stem + "-" + secrets.token_hex(12) + ".tmp"
        write_private(target, temporary, leaf.public_bytes(serialization.Encoding.PEM) + private_bytes(key))
        try:
            check_target()
            os.link(temporary, args.stem + ".pem", src_dir_fd=target, dst_dir_fd=target, follow_symlinks=False)
        finally:
            os.unlink(temporary, dir_fd=target)
    return {"status": "identity-pem-staged", "stem": args.stem, "leaf_sha256": args.leaf_sha256}


class ArgumentParser(argparse.ArgumentParser):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, allow_abbrev=False, **kwargs)

    def error(self, _message):
        self.exit(2, "FAIL invalid identity arguments (see --help)\n")


class SingleValue(argparse.Action):
    def __call__(self, parser, namespace, values, option_string=None):
        if getattr(namespace, self.dest) is not None:
            parser.error("repeated option")
        setattr(namespace, self.dest, values)


def main():
    parser = ArgumentParser(prog="prepare_identity.py", description=__doc__)
    modes = parser.add_subparsers(dest="mode", required=True)
    for mode in ("request", "stage"):
        command = modes.add_parser(mode)
        command.add_argument("stem")
        command.add_argument("--request-dir", required=True, action=SingleValue)
        command.add_argument("--server-name", action=SingleValue)
        if mode == "stage":
            for option in ("tls-dir", "leaf", "issuer-root", "leaf-sha256", "issuer-sha256"):
                command.add_argument("--" + option, required=True, action=SingleValue)
    args = parser.parse_args()
    require(sys.platform == "linux" and sys.version_info >= (3, 12) and os.geteuid() != 0
            and sys.flags.isolated and sys.dont_write_bytecode and x509 is not None,
            "expected non-root Linux Python 3.12+ with cryptography and -I -B")
    renderer_path = Path(__file__).resolve().with_name("render_links.py")
    require(renderer_path.resolve(strict=True) == renderer_path, "trusted link validators unavailable")
    renderer = runpy.run_path(str(renderer_path))
    server = role_profile(renderer, args.stem, args.server_name)
    os.umask(0o077)
    result = make_request(renderer, args, server) if args.mode == "request" else stage_identity(renderer, args, server)
    print(json.dumps(result, separators=(",", ":")))


if __name__ == "__main__":
    try:
        main()
    except IdentityError as error:
        sys.exit(f"FAIL {error}")
    except FileExistsError:
        sys.exit("FAIL identity output already exists")
    except (Exception, KeyboardInterrupt):
        sys.exit("FAIL identity files or certificate verification could not be completed")
