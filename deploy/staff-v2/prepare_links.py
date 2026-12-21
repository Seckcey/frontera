#!/usr/bin/python3 -IB
"""Offline non-privileged preparation, verification, and rollback for staff v2 links.

Prepares one side (gwlink or mplink) into a brand-new private output directory
using independently pinned public gateway-staff and milepost-staff issuer
receipts, an existing local private request directory from prepare_identity.py,
and non-secret links and gateway JSON plans. Private keys stay local and are
never generated or copied to the opposite side.
"""

import argparse
from contextlib import ExitStack
from datetime import datetime, timedelta, timezone
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import signal
import stat
import subprocess
import sys
from types import SimpleNamespace

try:
    import fcntl
except ImportError:
    fcntl = None

try:
    from cryptography import x509
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID, SignatureAlgorithmOID
except Exception:
    x509 = None
    InvalidSignature = Exception


BASE_INSTALL_DIR = ("etc", "frontera-v2")
FINAL_TLS_DIRS = {
    "gateway_tls_dir": "/etc/frontera-v2/gwlink/tls",
    "milepost_tls_dir": "/etc/frontera-v2/mplink/tls",
}
SIDES = {
    "gwlink": {
        "kind": "server", "local_mode": "gateway-staff", "peer_mode": "milepost-staff",
        "tls_dir": FINAL_TLS_DIRS["gateway_tls_dir"], "peer_ca": "portal-ca.pem",
        "render_component": "gateway", "render_apache": False,
    },
    "mplink": {
        "kind": "client", "local_mode": "milepost-staff", "peer_mode": "gateway-staff",
        "tls_dir": FINAL_TLS_DIRS["milepost_tls_dir"], "peer_ca": "gateway-ca.pem",
        "render_component": "milepost", "render_apache": True,
    },
}
MODES = {"server": "gateway-staff", "client": "milepost-staff"}
ROLES = ("admin", "staff")
SERVER_NAMES = {role: f"{role}.frontera.internal" for role in ROLES}
LINKS_KEYS = {"gateway_ip", "gateway_tls_dir", "milepost_tls_dir", "host_ingress_port", "roles"}
ROLE_KEYS = {"gateway_port", "local_port", "server_name", "client_sha256"}
LISTEN_KEYS = ("admin_listen", "viewer_listen", "host_listen")
SCOPE_KEYS = ("tenant_id", "client_id", "agent_id", "staff_user_id")
CONFIG_KEYS = {*LISTEN_KEYS, "viewer_origin", "host_socket_target", "secret_file", *SCOPE_KEYS}
HOST_ORIGIN = "https://frontera-host.invalid"
RESERVED_HOSTS = {"frontera-host.invalid", "admin.frontera.internal", "staff.frontera.internal"}
FORBIDDEN_TLDS = {"invalid", "localhost"}
PROD_INFRA_NETWORKS = (
    ipaddress.IPv4Network("100.64.0.0/10"),
    ipaddress.IPv4Network("10.0.0.0/8"),
    ipaddress.IPv4Network("172.16.0.0/12"),
    ipaddress.IPv4Network("192.168.0.0/16"),
)

HEX_PIN = re.compile(r"[0-9a-f]{64}")
DNS_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
DNS_TLD = re.compile(r"[a-z]{2,63}")
PATH_PART = re.compile(r"[A-Za-z0-9_.-]+")
PORT_TEXT = re.compile(r"[1-9][0-9]{0,4}")
LOOPBACK_LISTEN = re.compile(r"127\.0\.0\.1:([1-9][0-9]{0,4})")
JSON_STRING = re.compile(r'"(?:[^"\\]|\\.)*"[ \t\r\n]*(:)?')
CERT_PEM_RE = re.compile(rb"-----BEGIN CERTIFICATE-----\n[A-Za-z0-9+/=\n]+-----END CERTIFICATE-----\n")
LOCAL_PEM_RE = re.compile(
    rb"(-----BEGIN CERTIFICATE-----\n[A-Za-z0-9+/=\n]+-----END CERTIFICATE-----\n)"
    rb"(-----BEGIN PRIVATE KEY-----\n[A-Za-z0-9+/=\n]+-----END PRIVATE KEY-----\n)"
)
CSR_PEM_RE = re.compile(
    rb"-----BEGIN CERTIFICATE REQUEST-----\r?\n[A-Za-z0-9+/=\r\n]+-----END CERTIFICATE REQUEST-----"
)
PROXY_RULE = re.compile(
    r'(?m)^[ \t]*RewriteRule[ \t]+.*[ \t]+"((?:ws|wss|http|https)://[^"]+)"[ \t]+\[P,L,QSD\][ \t]*$'
)

MAX_INT64 = (1 << 63) - 1
RECEIPT_LIMIT = INVENTORY_LIMIT = MANIFEST_LIMIT = 32 << 10
CONFIG_LIMIT = 8 << 10
PLAN_LIMIT = RENDERED_LIMIT = 64 << 10
REQUEST_LIMIT = PEM_LIMIT = 16 << 10
CERT_TTL = timedelta(days=90)
MANIFEST_FORMAT = 1


class PrepareError(Exception):
    """Static validation or staging error containing no secrets or untrusted values."""


def require(condition, message):
    if not condition:
        raise PrepareError(message)


def sha256_hex(data):
    return hashlib.sha256(data).hexdigest()


def valid_pin(value):
    return type(value) is str and HEX_PIN.fullmatch(value) is not None and value != "0" * 64


def unique_members(members):
    result = {}
    for key, value in members:
        require(key not in result, "duplicate JSON member")
        result[key] = value
    return result


def reject_constant(_token):
    raise PrepareError("non-standard JSON constant")


def parse_strict_json(data, *, ascii_only=False):
    require(isinstance(data, (bytes, bytearray)), "expected JSON byte input")
    try:
        text = bytes(data).decode("ascii" if ascii_only else "utf-8")
        require(not text.startswith("\ufeff"), "unexpected UTF-8 BOM in JSON input")
        parsed = json.loads(text, object_pairs_hook=unique_members, parse_constant=reject_constant)
    except PrepareError:
        raise
    except (UnicodeError, ValueError, RecursionError):
        raise PrepareError("invalid or duplicate JSON input") from None
    require(all(not m[1] or "\\" not in m[0] for m in JSON_STRING.finditer(text)),
            "JSON member names must be literal")
    return parsed


def exact_fields(value, *fields, label="unexpected JSON object schema"):
    require(type(value) is dict and value.keys() == set(fields), label)
    return value


def canonical_parts(path, *, literal=False):
    label = "expected canonical absolute local path"
    require(isinstance(path, str) and path.startswith("/")
            and not any(ord(ch) < 32 or 127 <= ord(ch) <= 159 for ch in path), label)
    parts = path[1:].split("/")
    require(all(part not in ("", ".", "..") for part in parts), label)
    if literal:
        require(all(PATH_PART.fullmatch(part) is not None for part in parts),
                "expected canonical literal local path")
    try:
        path.encode("utf-8")
    except UnicodeError:
        raise PrepareError(label) from None
    return parts


def paths_overlap(parts_a, parts_b):
    prefix = min(len(parts_a), len(parts_b))
    return parts_a[:prefix] == parts_b[:prefix]


def file_state(info):
    return (info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_gid,
            info.st_nlink, info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def dir_identity(info):
    return (info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_gid)


def check_environment():
    require(
        sys.platform == "linux" and sys.version_info >= (3, 12)
        and os.getuid() > 0 and os.getuid() == os.geteuid() and os.getgid() == os.getegid()
        and sys.flags.isolated and sys.dont_write_bytecode
        and fcntl is not None and x509 is not None,
        "expected non-root Linux Python 3.12+ with cryptography and -IB",
    )


def open_directory(stack, parts, *, private=False):
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    directory = os.open("/", flags)
    stack.callback(os.close, directory)
    ancestors = [(None, None, directory, os.fstat(directory))]
    for part in parts:
        child = os.open(part, flags, dir_fd=directory)
        stack.callback(os.close, child)
        ancestors.append((directory, part, child, os.fstat(child)))
        directory = child

    def check():
        uid = os.geteuid()
        for parent, name, fd, initial in ancestors:
            try:
                info = os.fstat(fd)
            except OSError:
                raise PrepareError("unsafe or changed directory ancestry") from None
            require(
                stat.S_ISDIR(info.st_mode) and info.st_uid in (0, uid)
                and (not (info.st_mode & 0o022) or bool(info.st_mode & stat.S_ISVTX))
                and dir_identity(info) == dir_identity(initial),
                "unsafe or changed directory ancestry",
            )
            if parent is not None:
                try:
                    lookup = os.stat(name, dir_fd=parent, follow_symlinks=False)
                except OSError:
                    raise PrepareError("directory entry changed") from None
                require(dir_identity(info) == dir_identity(lookup), "directory entry changed")
        if private:
            try:
                leaf = os.fstat(directory)
            except OSError:
                raise PrepareError("expected an owner-only 0700 private directory") from None
            require(leaf.st_uid == uid and stat.S_IMODE(leaf.st_mode) == 0o700,
                    "expected an owner-only 0700 private directory")

    check()
    return directory, check, ancestors[-1][3]


def check_dir_binding(parent_check, parent_fd, name, dir_fd, initial_info, *, uid=None, exact_mode=None):
    parent_check()
    try:
        info = os.fstat(dir_fd)
        lookup = os.stat(name, dir_fd=parent_fd, follow_symlinks=False)
    except OSError:
        raise PrepareError("held directory binding through parent changed") from None
    require(
        stat.S_ISDIR(info.st_mode)
        and dir_identity(info) == dir_identity(initial_info)
        and dir_identity(lookup) == dir_identity(initial_info)
        and (uid is None or info.st_uid == uid)
        and (exact_mode is None or stat.S_IMODE(info.st_mode) == exact_mode),
        "held directory binding through parent changed",
    )


def read_bounded(directory, name, limit, *, private=False, trusted=False, exact_mode=None,
                 hold_stack=None, return_fd=False):
    require(not return_fd or hold_stack is not None, "return_fd requires hold_stack")
    before = os.stat(name, dir_fd=directory, follow_symlinks=False)
    require(stat.S_ISREG(before.st_mode) and 0 < before.st_size <= limit and before.st_nlink == 1,
            "expected a bounded unaliased regular file")
    uid, mode = os.geteuid(), stat.S_IMODE(before.st_mode)
    if exact_mode is not None:
        require(before.st_uid == uid and mode == exact_mode, "unexpected file ownership or mode")
    elif private:
        require(before.st_uid == uid and mode in (0o400, 0o600), "expected an owner-only private file")
    elif trusted:
        require(before.st_uid in (0, uid) and not (before.st_mode & 0o022),
                "trusted input file must be owned by root or operator without group or world write")
    else:
        require(not (before.st_mode & 0o022), "input file must not be group- or world-writable")
    fd = os.open(name, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=directory)
    if hold_stack is not None:
        hold_stack.callback(os.close, fd)
    try:
        require(file_state(os.fstat(fd)) == file_state(before), "file changed while opening")
        with os.fdopen(os.dup(fd), "rb") as source:
            data = source.read(limit + 1)
        require(
            len(data) == before.st_size and file_state(os.fstat(fd)) == file_state(before)
            and file_state(os.stat(name, dir_fd=directory, follow_symlinks=False)) == file_state(before),
            "file changed while reading",
        )
    finally:
        if hold_stack is None:
            os.close(fd)
    if return_fd:
        return data, before, fd
    return data, before


def read_path_anchored(stack, path, limit, *, private=False, trusted=False):
    parts = canonical_parts(path)
    parent, check_parent, _ = open_directory(stack, parts[:-1])
    name = parts[-1]
    data, before, fd = read_bounded(
        parent, name, limit, private=private, trusted=trusted, hold_stack=stack, return_fd=True
    )
    check_parent()

    def confirm():
        check_parent()
        try:
            current = os.stat(name, dir_fd=parent, follow_symlinks=False)
            held = os.fstat(fd)
        except OSError:
            raise PrepareError("input file changed during operation") from None
        require(file_state(current) == file_state(before) and file_state(held) == file_state(before),
                "input file changed during operation")

    return data, before, confirm


def write_private_file(directory, name, data, created, *, hold_stack=None, check_dir=None):
    if check_dir is not None:
        check_dir()
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC
    fd = os.open(name, flags, 0o600, dir_fd=directory)
    if hold_stack is not None:
        hold_stack.callback(os.close, fd)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(os.dup(fd), "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        info = os.fstat(fd)
    finally:
        try:
            recorded = os.fstat(fd)
        finally:
            if hold_stack is None:
                os.close(fd)
        created.append((directory, name, recorded, fd if hold_stack is not None else None, check_dir))
    if check_dir is not None:
        check_dir()
    try:
        after = os.stat(name, dir_fd=directory, follow_symlinks=False)
    except OSError:
        raise PrepareError("output file changed while writing") from None
    require(file_state(after) == file_state(info) and info.st_size == len(data)
            and info.st_nlink == 1 and stat.S_IMODE(info.st_mode) == 0o600,
            "output file changed while writing")
    return info


def verify_trusted_script(stack, path):
    parts = canonical_parts(path)
    try:
        parent, check_parent, _ = open_directory(stack, parts[:-1])
        name = parts[-1]
        info = os.stat(name, dir_fd=parent, follow_symlinks=False)
    except OSError:
        raise PrepareError("cannot access trusted sibling tool") from None
    require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1
            and info.st_uid in (0, os.geteuid()) and not (info.st_mode & 0o022),
            "trusted sibling tool has unsafe ownership, link count, or permissions")
    try:
        fd = os.open(name, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=parent)
    except OSError:
        raise PrepareError("cannot open trusted sibling tool") from None
    stack.callback(os.close, fd)
    try:
        held = os.fstat(fd)
    except OSError:
        raise PrepareError("cannot inspect trusted sibling tool") from None
    require(file_state(held) == file_state(info), "trusted sibling tool changed while verifying")
    check_parent()

    def confirm():
        check_parent()
        try:
            current = os.stat(name, dir_fd=parent, follow_symlinks=False)
            current_held = os.fstat(fd)
        except OSError:
            raise PrepareError("trusted sibling tool changed during operation") from None
        require(file_state(current) == file_state(info) and file_state(current_held) == file_state(info),
                "trusted sibling tool changed during operation")

    return path, confirm


def trusted_siblings(stack):
    self_path = os.path.abspath(__file__)
    try:
        resolved = Path(self_path).resolve(strict=True)
    except OSError:
        raise PrepareError("cannot resolve script path") from None
    require(resolved == Path(self_path), "script path traverses a symlink")
    confirms = []
    _, confirm_self = verify_trusted_script(stack, self_path)
    confirms.append(confirm_self)
    links_dir = Path(self_path).parent.parent / "links"
    prepare_identity, confirm_pi = verify_trusted_script(stack, str(links_dir / "prepare_identity.py"))
    render_staff_v2, confirm_rs = verify_trusted_script(stack, str(links_dir / "render_staff_v2.py"))
    confirms.extend([confirm_pi, confirm_rs])
    for support in ("render_links.py", "gateway-v2.cfg.in", "milepost-v2.cfg.in", "apache-v2.conf.in"):
        _, confirm_support = verify_trusted_script(stack, str(links_dir / support))
        confirms.append(confirm_support)

    def confirm_all():
        for confirm in confirms:
            confirm()

    return SimpleNamespace(
        prepare_identity=prepare_identity,
        render_staff_v2=render_staff_v2,
        confirm=confirm_all,
    )


def dns_name(value):
    if not isinstance(value, str) or not 0 < len(value) <= 253 or "." not in value:
        return False
    labels = value.split(".")
    return (all(DNS_LABEL.fullmatch(label) is not None and "xn--" not in label for label in labels)
            and DNS_TLD.fullmatch(labels[-1]) is not None and labels[-1] not in FORBIDDEN_TLDS)


def valid_prod_gateway_ip(value):
    require(isinstance(value, str), "invalid gateway IPv4 address")
    try:
        ip = ipaddress.IPv4Address(value)
    except ValueError:
        raise PrepareError("invalid gateway IPv4 address") from None
    require(str(ip) == value and not ip.is_loopback
            and any(ip in net and ip not in (net.network_address, net.broadcast_address)
                    for net in PROD_INFRA_NETWORKS),
            "gateway IPv4 address must be a non-loopback private infrastructure host address")
    return value


def parse_production_endpoint(value, scheme):
    prefix = f"{scheme}://"
    require(isinstance(value, str) and value.startswith(prefix), "invalid production endpoint URL")
    authority = value[len(prefix):]
    require(authority and not any(ch in authority for ch in "/?#@\\ \t\r\n"), "invalid endpoint authority")
    require(LOOPBACK_LISTEN.fullmatch(authority) is None, "production endpoint must not be loopback")
    if ":" in authority:
        host, _, port_text = authority.partition(":")
        require(PORT_TEXT.fullmatch(port_text) is not None, "invalid endpoint port")
        port = int(port_text)
        require(1 <= port <= 65535 and port != 443, "endpoint port must be canonical non-default")
    else:
        host, port = authority, 443
    require(dns_name(host) and host not in RESERVED_HOSTS, "production endpoint must use a non-reserved DNS host")
    return authority, host, port


def subject(name):
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])


def public_bytes(key):
    return key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)


def private_bytes(key):
    return key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())


def der_pin(cert):
    return cert.fingerprint(hashes.SHA256()).hex()


def validity(cert):
    if hasattr(cert, "not_valid_after_utc"):
        return cert.not_valid_before_utc, cert.not_valid_after_utc
    return (cert.not_valid_before.replace(tzinfo=timezone.utc),
            cert.not_valid_after.replace(tzinfo=timezone.utc))


def get_extension(item, value_type):
    try:
        return item.extensions.get_extension_for_class(value_type).value
    except x509.ExtensionNotFound:
        raise PrepareError("missing required X.509 extension") from None


def parse_certificate_pem(pem_bytes):
    require(CERT_PEM_RE.fullmatch(pem_bytes) is not None, "expected exactly one canonical LF PEM certificate")
    try:
        return x509.load_pem_x509_certificate(pem_bytes)
    except (ValueError, TypeError):
        raise PrepareError("invalid X.509 certificate") from None


def check_cert_profile(cert, kind, *, root=None, role=None, now=None):
    is_root = root is None
    key = cert.public_key()
    require(isinstance(key, ec.EllipticCurvePublicKey) and isinstance(key.curve, ec.SECP256R1),
            "certificate key must be ECDSA P-256")
    require(cert.signature_algorithm_oid == SignatureAlgorithmOID.ECDSA_WITH_SHA256,
            "certificate must be signed with ECDSA-SHA256")
    expected_cn = f"Frontera pilot {MODES[kind]} issuer" if is_root else f"{role}-{kind}"
    require(cert.subject == subject(expected_cn), "certificate subject does not match expected role")
    first, last = validity(cert)
    require(last - first == CERT_TTL and (is_root or (first, last) == validity(root)),
            "certificate lifetime must be 90 days matching its issuer root")
    if now is not None:
        require(first <= now < last, "certificate is not currently valid")
    eku = ExtendedKeyUsageOID.SERVER_AUTH if kind == "server" else ExtendedKeyUsageOID.CLIENT_AUTH
    require(list(get_extension(cert, x509.ExtendedKeyUsage)) == [eku], "certificate EKU mismatch")
    require(get_extension(cert, x509.BasicConstraints) == x509.BasicConstraints(is_root, 0 if is_root else None),
            "certificate BasicConstraints mismatch")
    usage = x509.KeyUsage(not is_root, False, False, False, False, is_root, is_root, False, False)
    require(get_extension(cert, x509.KeyUsage) == usage, "certificate KeyUsage mismatch")
    try:
        san = list(cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value)
    except x509.ExtensionNotFound:
        san = None
    expected_san = [x509.DNSName(SERVER_NAMES[role])] if not is_root and kind == "server" else None
    require(san == expected_san, "certificate SAN mismatch")
    signer = cert if is_root else root
    require(cert.issuer == signer.subject, "certificate issuer mismatch")
    try:
        signer.public_key().verify(cert.signature, cert.tbs_certificate_bytes, ec.ECDSA(hashes.SHA256()))
    except (InvalidSignature, ValueError, TypeError):
        raise PrepareError("certificate signature verification failed") from None


def verify_chain_openssl(leaf, root, kind, role):
    server = kind == "server"
    with os.fdopen(os.memfd_create("frontera-public-root", os.MFD_CLOEXEC), "w+b") as trust:
        trust.write(root.public_bytes(serialization.Encoding.PEM))
        trust.flush()
        trust.seek(0)
        cmd = [
            "/usr/bin/openssl", "verify", "-no-CAfile", "-no-CApath", "-no-CAstore",
            "-x509_strict", "-check_ss_sig", "-verify_depth", "0",
            "-purpose", "sslserver" if server else "sslclient",
            "-trusted", f"/proc/self/fd/{trust.fileno()}",
        ]
        if server:
            cmd.extend(["-verify_hostname", SERVER_NAMES[role]])
        result = subprocess.run(
            cmd, input=leaf.public_bytes(serialization.Encoding.PEM),
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            env={"LANG": "C", "PATH": "/usr/bin:/bin", "OPENSSL_CONF": "/dev/null"},
            pass_fds=(trust.fileno(),), cwd="/", timeout=8,
        )
    require(result.returncode == 0, "certificate chain failed strict OpenSSL verification")


def validate_receipt(raw_bytes, expected_file_pin, expected_mode, now):
    require(valid_pin(expected_file_pin) and sha256_hex(raw_bytes) == expected_file_pin,
            "issuer receipt does not match its independent SHA-256 pin")
    obj = exact_fields(parse_strict_json(raw_bytes, ascii_only=True), "mode", "root", "leaves",
                       label="unexpected issuer receipt schema")
    require(obj["mode"] == expected_mode, "issuer receipt mode mismatch")
    kind = "server" if expected_mode == "gateway-staff" else "client"

    root_obj = exact_fields(obj["root"], "pem", "der_sha256", label="unexpected issuer root schema")
    require(type(root_obj["pem"]) is str and valid_pin(root_obj["der_sha256"]), "invalid issuer root pin or PEM")
    root_pem = root_obj["pem"].encode("ascii")
    root_cert = parse_certificate_pem(root_pem)
    root_pin = der_pin(root_cert)
    require(root_pin == root_obj["der_sha256"], "issuer root DER SHA-256 mismatch")
    check_cert_profile(root_cert, kind, now=now)

    leaves_raw = obj["leaves"]
    require(type(leaves_raw) is list and len(leaves_raw) == len(ROLES),
            "issuer receipt must contain exactly two ordered leaves")
    leaves, leaf_pins, leaf_pems, normalized_leaves = {}, {}, {}, []
    for role, entry in zip(ROLES, leaves_raw):
        leaf_obj = exact_fields(entry, "stem", "pem", "der_sha256", label="unexpected issuer leaf schema")
        stem = f"{role}-{kind}"
        require(leaf_obj["stem"] == stem, "issuer leaf stem order or role mismatch")
        require(type(leaf_obj["pem"]) is str and valid_pin(leaf_obj["der_sha256"]), "invalid issuer leaf pin or PEM")
        pem = leaf_obj["pem"].encode("ascii")
        cert = parse_certificate_pem(pem)
        pin = der_pin(cert)
        require(pin == leaf_obj["der_sha256"], "issuer leaf DER SHA-256 mismatch")
        check_cert_profile(cert, kind, root=root_cert, role=role, now=now)
        verify_chain_openssl(cert, root_cert, kind, role)
        leaves[role], leaf_pins[role], leaf_pems[role] = cert, pin, pem
        normalized_leaves.append({"stem": stem, "pem": leaf_obj["pem"], "der_sha256": pin})

    return SimpleNamespace(
        mode=expected_mode, kind=kind, file_sha256=expected_file_pin,
        root=root_cert, root_pin=root_pin, root_pem_bytes=root_pem,
        leaves=leaves, leaf_pins=leaf_pins, leaf_pem_bytes=leaf_pems,
        raw_obj={"mode": expected_mode, "root": {"pem": root_obj["pem"], "der_sha256": root_pin},
                 "leaves": normalized_leaves},
    )


def validate_receipt_pair(gw_raw, gw_pin, mp_raw, mp_pin, now):
    require(valid_pin(gw_pin) and valid_pin(mp_pin) and gw_pin != mp_pin,
            "gateway and milepost receipt pins must be valid and distinct")
    gw = validate_receipt(gw_raw, gw_pin, "gateway-staff", now)
    mp = validate_receipt(mp_raw, mp_pin, "milepost-staff", now)
    seen_pins, seen_keys = set(), set()
    for receipt in (gw, mp):
        for cert in (receipt.root, *receipt.leaves.values()):
            pin, key = der_pin(cert), public_bytes(cert.public_key())
            require(pin not in seen_pins and key not in seen_keys,
                    "issuer roots and leaves must be distinct across both sides")
            seen_pins.add(pin)
            seen_keys.add(key)
    return gw, mp


def validate_links_and_config(links_raw, config_raw, mp_receipt):
    links = exact_fields(parse_strict_json(links_raw), *LINKS_KEYS, label="unexpected links plan members")
    gateway_ip = valid_prod_gateway_ip(links["gateway_ip"])
    require(all(links[k] == v for k, v in FINAL_TLS_DIRS.items()),
            "TLS directories must match canonical fixed final paths")
    host_ingress = links["host_ingress_port"]
    require(type(host_ingress) is int and 1024 <= host_ingress <= 65535, "invalid host_ingress_port")

    roles = exact_fields(links["roles"], *ROLES, label="links plan must define exactly admin and staff roles")
    link_ports = [host_ingress]
    for role in ROLES:
        fields = exact_fields(roles[role], *ROLE_KEYS, label="unexpected links role members")
        for key in ("gateway_port", "local_port"):
            require(type(fields[key]) is int and 1024 <= fields[key] <= 65535, "invalid role port")
            link_ports.append(fields[key])
        require(fields["server_name"] == SERVER_NAMES[role], "role server_name must match fixed staff identity")
        require(valid_pin(fields["client_sha256"]) and fields["client_sha256"] == mp_receipt.leaf_pins[role],
                "links client_sha256 does not match milepost-staff receipt leaf")
    require(len(set(link_ports)) == len(link_ports), "links ports must be distinct")

    config = parse_strict_json(config_raw)
    optional = ("dynamic_fleet",) if isinstance(config, dict) and type(config.get("dynamic_fleet")) is bool else ()
    config = exact_fields(config, *CONFIG_KEYS, *optional, label="unexpected gateway config members")
    for key in SCOPE_KEYS:
        require(type(config[key]) is int and 1 <= config[key] <= MAX_INT64, "invalid scope identifier")
    secret_parts = canonical_parts(config["secret_file"])

    go_ports = []
    for key in LISTEN_KEYS:
        match = LOOPBACK_LISTEN.fullmatch(config[key]) if isinstance(config[key], str) else None
        require(match is not None and 1024 <= int(match[1]) <= 65535, "invalid Go loopback listener")
        go_ports.append(int(match[1]))
    require(len(set(go_ports)) == len(LISTEN_KEYS), "Go listeners must use distinct ports")

    viewer_auth, viewer_name, viewer_port = parse_production_endpoint(config["viewer_origin"], "https")
    host_auth, host_name, host_port = parse_production_endpoint(config["host_socket_target"], "wss")
    require(viewer_auth != host_auth and viewer_name != host_name,
            "viewer_origin and host_socket_target DNS hosts must be distinct")

    internal_ports = [*link_ports, *go_ports]
    require(len(set(internal_ports)) == len(internal_ports)
            and viewer_port not in internal_ports and host_port not in internal_ports,
            "port collision across links, Go listeners, and production endpoints")

    meta = SimpleNamespace(
        gateway_ip=gateway_ip, viewer_host=viewer_auth, viewer_origin=config["viewer_origin"],
        host_target_host=host_auth, secret_parts=secret_parts,
    )
    return links, config, meta


def validate_request_dir(stack, request_dir, side, local_receipt):
    kind = SIDES[side]["kind"]
    expected_stems = [f"{role}-{kind}" for role in ROLES]
    root_fd, check_root, root_info = open_directory(stack, canonical_parts(request_dir), private=True)
    require(set(os.listdir(root_fd)) == set(expected_stems),
            "request directory must contain exactly the two local role subdirectories")
    uid, tracked, seen_keys, stem_dirs = os.geteuid(), [], set(), {}
    expected_eku = ExtendedKeyUsageOID.SERVER_AUTH if kind == "server" else ExtendedKeyUsageOID.CLIENT_AUTH

    for role, stem in zip(ROLES, expected_stems):
        stem_fd = os.open(stem, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=root_fd)
        stack.callback(os.close, stem_fd)
        stem_info = os.fstat(stem_fd)
        require(
            stat.S_ISDIR(stem_info.st_mode) and stem_info.st_uid == uid and stat.S_IMODE(stem_info.st_mode) == 0o700
            and dir_identity(stem_info) == dir_identity(os.stat(stem, dir_fd=root_fd, follow_symlinks=False)),
            "role request subdirectory must be owner-only 0700",
        )
        key_name, csr_name = f"{stem}.key", f"{stem}.csr"
        require(set(os.listdir(stem_fd)) == {key_name, csr_name},
                "role request subdirectory must contain only its key and CSR")
        key_info = os.stat(key_name, dir_fd=stem_fd, follow_symlinks=False)
        require(
            stat.S_ISREG(key_info.st_mode) and 0 < key_info.st_size <= REQUEST_LIMIT and key_info.st_nlink == 1
            and key_info.st_uid == uid and stat.S_IMODE(key_info.st_mode) in (0o400, 0o600),
            "local private key must be an owner-only unaliased regular file",
        )
        csr_bytes, csr_info = read_bounded(stem_fd, csr_name, REQUEST_LIMIT, private=True, hold_stack=stack)
        require(CSR_PEM_RE.fullmatch(csr_bytes.strip(b" \t\r\n")) is not None, "invalid local CSR PEM")
        try:
            csr = x509.load_pem_x509_csr(csr_bytes)
        except (ValueError, TypeError):
            raise PrepareError("invalid local CSR") from None
        key = csr.public_key()
        require(csr.is_signature_valid and csr.subject == subject(stem)
                and isinstance(key, ec.EllipticCurvePublicKey) and isinstance(key.curve, ec.SECP256R1),
                "local CSR does not bind the local P-256 key and role")
        key_der = public_bytes(key)
        require(key_der == public_bytes(local_receipt.leaves[role].public_key()) and key_der not in seen_keys,
                "local CSR public key does not uniquely match pinned issuer leaf")
        seen_keys.add(key_der)
        basic, usage = get_extension(csr, x509.BasicConstraints), get_extension(csr, x509.KeyUsage)
        require(not basic.ca and basic.path_length is None and usage.digital_signature
                and not usage.key_cert_sign and not usage.crl_sign
                and list(get_extension(csr, x509.ExtendedKeyUsage)) == [expected_eku],
                "local CSR extensions do not match link profile")
        try:
            san = list(csr.extensions.get_extension_for_class(x509.SubjectAlternativeName).value)
        except x509.ExtensionNotFound:
            san = None
        require(san == ([x509.DNSName(SERVER_NAMES[role])] if kind == "server" else None),
                "local CSR SAN does not match link profile")
        tracked.append((stem, stem_fd, stem_info, key_name, key_info, csr_name, csr_info))
        stem_dirs[role] = f"{request_dir}/{stem}"

    def confirm():
        check_root()
        require(dir_identity(os.fstat(root_fd)) == dir_identity(root_info), "request directory changed")
        for stem, stem_fd, stem_info, key_name, key_info, csr_name, csr_info in tracked:
            require(
                dir_identity(os.fstat(stem_fd)) == dir_identity(stem_info)
                and dir_identity(os.stat(stem, dir_fd=root_fd, follow_symlinks=False)) == dir_identity(stem_info)
                and file_state(os.stat(key_name, dir_fd=stem_fd, follow_symlinks=False)) == file_state(key_info)
                and file_state(os.stat(csr_name, dir_fd=stem_fd, follow_symlinks=False)) == file_state(csr_info),
                "local request directory changed during operation",
            )

    confirm()
    return stem_dirs, confirm


def invoke_render_staff_v2(script, component, links_path, config_path):
    res = subprocess.run(
        [sys.executable, "-I", "-B", script, component, links_path, config_path],
        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        env={"LANG": "C", "PATH": "/usr/bin:/bin"}, cwd="/", timeout=15,
    )
    require(res.returncode == 0 and not res.stderr and 0 < len(res.stdout) <= RENDERED_LIMIT,
            "trusted render_staff_v2.py failed")
    return res.stdout


def invoke_prepare_identity(script, stem, req_dir, tls_dir, leaf_path, root_path, leaf_pin, root_pin, server_name):
    cmd = [
        sys.executable, "-I", "-B", script, "stage", stem,
        "--request-dir", req_dir, "--tls-dir", tls_dir,
        "--leaf", leaf_path, "--issuer-root", root_path,
        "--leaf-sha256", leaf_pin, "--issuer-sha256", root_pin,
    ]
    if server_name is not None:
        cmd.extend(["--server-name", server_name])
    try:
        res = subprocess.run(
            cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            env={"LANG": "C", "PATH": "/usr/bin:/bin"}, cwd="/", timeout=15,
        )
    except (OSError, subprocess.SubprocessError):
        raise PrepareError("trusted prepare_identity.py failed to stage local PEM") from None
    require(res.returncode == 0 and not res.stderr and 0 < len(res.stdout) <= 4096,
            "trusted prepare_identity.py failed to stage local PEM")
    require(parse_strict_json(res.stdout, ascii_only=True)
            == {"status": "identity-pem-staged", "stem": stem, "leaf_sha256": leaf_pin},
            "unexpected prepare_identity.py receipt")


def matching_exact_line(lines, directive, expected):
    require([line for line in lines if line.strip().split()[:1] == [directive]] == [expected],
            "rendered HAProxy directive did not match expected policy")


def check_rendered_haproxy(config_bytes, side, links, config, meta, mp_receipt):
    require(config_bytes.endswith(b"\n") and b"\r" not in config_bytes
            and b"\t" not in config_bytes and b"@" not in config_bytes,
            "rendered HAProxy config has invalid formatting or unreplaced markers")
    try:
        text = config_bytes.decode("ascii")
    except UnicodeError:
        raise PrepareError("rendered HAProxy config must be ASCII") from None

    sections, section = {}, None
    for line in text.split("\n"):
        if not line or line.lstrip().startswith("#"):
            continue
        if not line.startswith(" "):
            require(line not in sections, "duplicate HAProxy section")
            section = line
            sections[section] = []
        else:
            require(section is not None, "indented HAProxy line outside section")
            sections[section].append(line)

    gateway = side == "gwlink"
    expected_sections = ["global", "defaults", "listen admin", "listen staff"] + (["listen host"] if gateway else [])
    require(list(sections) == expected_sections, "unexpected rendered HAProxy sections")

    tls_dir, allowed_tls = SIDES[side]["tls_dir"], []
    for role in ROLES:
        lines, role_cfg, sni = sections[f"listen {role}"], links["roles"][role], SERVER_NAMES[role]
        if gateway:
            tls_line = (
                f"    bind {meta.gateway_ip}:{role_cfg['gateway_port']} ssl crt {tls_dir}/{role}-server.pem "
                f"ca-file {tls_dir}/portal-ca.pem verify required ssl-min-ver TLSv1.3 "
                "ssl-max-ver TLSv1.3 no-tls-tickets alpn http/1.1"
            )
            matching_exact_line(lines, "bind", tls_line)
            policy = (
                f"    http-request deny deny_status 403 unless {{ ssl_fc_sni -m str {sni} }} "
                f"{{ ssl_c_verify eq 0 }} {{ ssl_c_der,sha2(256),hex -m str -i {mp_receipt.leaf_pins[role]} }}"
            )
            require([line for line in lines if "ssl_c_der" in line] == [policy], "gateway client pin ACL mismatch")
            addr = config["admin_listen"] if role == "admin" else config["viewer_listen"]
            matching_exact_line(lines, "server", f"    server go-{role} {addr}")
        else:
            matching_exact_line(lines, "bind", f"    bind 127.0.0.1:{role_cfg['local_port']}")
            tls_line = (
                f"    server gateway-{role} {meta.gateway_ip}:{role_cfg['gateway_port']} ssl "
                f"crt {tls_dir}/{role}-client.pem ca-file {tls_dir}/gateway-ca.pem "
                f"verify required verifyhost {sni} sni str({sni}) "
                "ssl-min-ver TLSv1.3 ssl-max-ver TLSv1.3 no-ssl-reuse alpn http/1.1"
            )
            matching_exact_line(lines, "server", tls_line)
        if role == "staff":
            require(f"    http-request set-header Host {meta.viewer_host}" in lines
                    and f"    http-request set-header Origin {meta.viewer_origin}" in lines,
                    "rendered staff WebSocket headers mismatch")
        allowed_tls.append(tls_line)

    if gateway:
        host_lines = sections["listen host"]
        matching_exact_line(host_lines, "bind", f"    bind 127.0.0.1:{links['host_ingress_port']}")
        matching_exact_line(host_lines, "server", f"    server go-host {config['host_listen']}")
        require(f"    http-request set-header Host {meta.host_target_host}" in host_lines
                and f"    http-request set-header Origin {HOST_ORIGIN}" in host_lines,
                "rendered gateway host headers mismatch")

    all_tls = [line for lines in sections.values() for line in lines
               if {"ssl", "crt", "crt-list", "ca-file", "ca-verify-file", "verifyhost"} & set(line.split())]
    require(all_tls == allowed_tls, "unexpected TLS directive in rendered HAProxy config")


def check_rendered_apache(apache_bytes, links, meta):
    require(apache_bytes.endswith(b"\n") and b"\r" not in apache_bytes and b"@" not in apache_bytes,
            "rendered Apache config has invalid formatting or unreplaced markers")
    try:
        text = apache_bytes.decode("ascii")
    except UnicodeError:
        raise PrepareError("rendered Apache config must be ASCII") from None
    expected_proxy = f"ws://127.0.0.1:{links['roles']['staff']['local_port']}/frontera/v2/$1"
    require(PROXY_RULE.findall(text) == [expected_proxy] and "ProxyPass" not in text,
            "rendered Apache proxy rule mismatch")
    require(f'RewriteCond "%{{HTTP_HOST}}" "!={meta.viewer_host}" [OR]' in text
            and f'RewriteCond "%{{HTTP:Origin}}" "!={meta.viewer_origin}" [OR]' in text,
            "rendered Apache viewer origin conditions mismatch")


def check_local_pem(data, expected_cert):
    match = LOCAL_PEM_RE.fullmatch(data)
    require(match is not None, "staged local PEM must contain exact canonical certificate and private key")
    cert_bytes, key_bytes = match[1], match[2]
    require(cert_bytes == expected_cert.public_bytes(serialization.Encoding.PEM),
            "staged local certificate bytes do not match pinned leaf")
    require(der_pin(parse_certificate_pem(cert_bytes)) == der_pin(expected_cert), "staged local DER pin mismatch")
    try:
        key = serialization.load_pem_private_key(key_bytes, password=None)
    except (ValueError, TypeError):
        raise PrepareError("staged local private key is invalid") from None
    require(isinstance(key, ec.EllipticCurvePrivateKey) and isinstance(key.curve, ec.SECP256R1)
            and public_bytes(key.public_key()) == public_bytes(expected_cert.public_key())
            and key_bytes == private_bytes(key),
            "staged local private key does not match pinned P-256 leaf in canonical PKCS#8 PEM")


def check_peer_bundle(data, expected_root_cert):
    blocks = CERT_PEM_RE.findall(data)
    require(b"".join(blocks) == data and len(blocks) == 1
            and der_pin(parse_certificate_pem(blocks[0])) == der_pin(expected_root_cert),
            "peer trust bundle must contain only the pinned peer issuer root certificate")


def build_inventory_bytes(side, haproxy_sha256, local_receipt, peer_receipt):
    inventory = {
        "active_local_batch": "current",
        "batches": {"current": {"local": local_receipt.raw_obj, "peer": peer_receipt.raw_obj}},
        "config_sha256": haproxy_sha256,
        "side": side,
        "tls_dir": SIDES[side]["tls_dir"],
    }
    data = (json.dumps(inventory, indent=2, sort_keys=True, ensure_ascii=True) + "\n").encode("ascii")
    require(len(data) <= INVENTORY_LIMIT, "identity inventory exceeds size limit")
    return data


def build_manifest_bytes(side, input_hashes, gw_receipt, mp_receipt, payloads):
    manifest = {
        "files": [
            {"length": len(payloads[path]), "mode": "0600", "path": path, "sha256": sha256_hex(payloads[path])}
            for path in sorted(payloads)
        ],
        "format": MANIFEST_FORMAT,
        "inputs": dict(input_hashes),
        "pins": {
            "gateway_leaves": {f"{r}-server": gw_receipt.leaf_pins[r] for r in ROLES},
            "gateway_root_sha256": gw_receipt.root_pin,
            "milepost_leaves": {f"{r}-client": mp_receipt.leaf_pins[r] for r in ROLES},
            "milepost_root_sha256": mp_receipt.root_pin,
        },
        "side": side,
        "tls_dir": SIDES[side]["tls_dir"],
        "tool": "prepare_links.py",
    }
    data = (json.dumps(manifest, indent=2, sort_keys=True, ensure_ascii=True) + "\n").encode("ascii")
    require(len(data) <= MANIFEST_LIMIT, "manifest exceeds size limit")
    return data


def expected_output_names(side):
    spec = SIDES[side]
    root_files = ["haproxy.cfg", "identity-inventory.json", "manifest.json"]
    if spec["render_apache"]:
        root_files.append("apache-v2.conf")
    tls_files = [spec["peer_ca"], *(f"{role}-{spec['kind']}.pem" for role in ROLES)]
    return sorted(root_files), sorted(tls_files)


def verify_output_dir(stack, parent_fd, check_parent, out_fd, output_name, side, ctx,
                      *, expected_out_info=None, expected_tls_info=None):
    check_parent()
    uid, spec = os.geteuid(), SIDES[side]
    try:
        out_info = os.fstat(out_fd)
        out_lookup = os.stat(output_name, dir_fd=parent_fd, follow_symlinks=False)
    except OSError:
        raise PrepareError("cannot inspect output directory") from None
    require(
        stat.S_ISDIR(out_info.st_mode) and out_info.st_uid == uid and stat.S_IMODE(out_info.st_mode) == 0o700
        and file_state(out_lookup) == file_state(out_info)
        and (expected_out_info is None or dir_identity(out_info) == dir_identity(expected_out_info)),
        "output directory ownership, mode, or identity differs",
    )

    def check_out():
        check_dir_binding(check_parent, parent_fd, output_name, out_fd, out_info, uid=uid, exact_mode=0o700)

    root_files, tls_files = expected_output_names(side)
    try:
        out_names = set(os.listdir(out_fd))
    except OSError:
        raise PrepareError("cannot list output directory") from None
    require(out_names == {*root_files, "tls"}, "output directory has missing or unexpected entries")

    try:
        tls_fd = os.open("tls", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=out_fd)
    except OSError:
        raise PrepareError("cannot open output tls directory") from None
    stack.callback(os.close, tls_fd)
    try:
        tls_info = os.fstat(tls_fd)
        tls_lookup = os.stat("tls", dir_fd=out_fd, follow_symlinks=False)
        tls_names = set(os.listdir(tls_fd))
    except OSError:
        raise PrepareError("cannot inspect output tls directory") from None
    require(
        stat.S_ISDIR(tls_info.st_mode) and tls_info.st_uid == uid and stat.S_IMODE(tls_info.st_mode) == 0o700
        and file_state(tls_lookup) == file_state(tls_info)
        and (expected_tls_info is None or dir_identity(tls_info) == dir_identity(expected_tls_info))
        and tls_names == set(tls_files),
        "output tls directory metadata or entries differ",
    )

    def check_tls():
        check_dir_binding(check_out, out_fd, "tls", tls_fd, tls_info, uid=uid, exact_mode=0o700)

    checked, payloads = [], {}
    for name in tls_files:
        check_tls()
        try:
            data, info, fd = read_bounded(
                tls_fd, name, PEM_LIMIT, exact_mode=0o600, hold_stack=stack, return_fd=True
            )
        except OSError:
            raise PrepareError("output tls file disappeared or is unreadable") from None
        rel = f"tls/{name}"
        if name == spec["peer_ca"]:
            require(data == ctx.expected_static[rel], "peer trust bundle contents differ")
            check_peer_bundle(data, ctx.peer_receipt.root)
        else:
            check_local_pem(data, ctx.local_receipt.leaves[name.removesuffix(f"-{spec['kind']}.pem")])
        payloads[rel] = data
        checked.append((tls_fd, name, info, fd, check_tls))
    checked.append((out_fd, "tls", tls_info, tls_fd, check_tls))

    manifest_data = manifest_info = manifest_fd = None
    for name in root_files:
        check_out()
        limit = MANIFEST_LIMIT if name == "manifest.json" else (
            INVENTORY_LIMIT if name == "identity-inventory.json" else RENDERED_LIMIT
        )
        try:
            data, info, fd = read_bounded(
                out_fd, name, limit, exact_mode=0o600, hold_stack=stack, return_fd=True
            )
        except OSError:
            raise PrepareError("output file disappeared or is unreadable") from None
        if name == "manifest.json":
            manifest_data, manifest_info, manifest_fd = data, info, fd
        else:
            require(data == ctx.expected_static[name], "output file contents differ")
            payloads[name] = data
            checked.append((out_fd, name, info, fd, check_out))

    parse_strict_json(manifest_data, ascii_only=True)
    require(manifest_data == build_manifest_bytes(side, ctx.input_hashes, ctx.gw_receipt, ctx.mp_receipt, payloads),
            "manifest contents differ from verified output")
    checked.extend([
        (out_fd, "manifest.json", manifest_info, manifest_fd, check_out),
        (parent_fd, output_name, out_info, out_fd, check_out),
    ])

    check_tls()
    for directory, name, info, handle, check_binding in checked:
        check_binding()
        try:
            current = os.stat(name, dir_fd=directory, follow_symlinks=False)
            held = os.fstat(handle)
        except OSError:
            raise PrepareError("output entry changed during verification") from None
        require(
            file_state(current) == file_state(info) and file_state(held) == file_state(info),
            "output entry changed during verification",
        )
    return checked


def remove_one_entry(entry):
    directory, name, info, handle, check_binding = entry
    try:
        check_binding()
        current = os.stat(name, dir_fd=directory, follow_symlinks=False)
        if stat.S_ISDIR(info.st_mode):
            require(
                handle is not None
                and stat.S_ISDIR(current.st_mode)
                and dir_identity(current) == dir_identity(info)
                and dir_identity(os.fstat(handle)) == dir_identity(info)
                and os.listdir(handle) == [],
                "output directory changed or non-empty during removal",
            )
            os.rmdir(name, dir_fd=directory)
        else:
            require(
                handle is not None
                and stat.S_ISREG(current.st_mode)
                and file_state(current) == file_state(info)
                and file_state(os.fstat(handle)) == file_state(info),
                "output file changed during removal",
            )
            os.unlink(name, dir_fd=directory)
    except OSError:
        raise PrepareError("output entry changed or could not be removed") from None


def remove_entries(entries, *, precheck=True):
    if precheck:
        for directory, name, info, handle, check_binding in entries:
            check_binding()
            try:
                current = os.stat(name, dir_fd=directory, follow_symlinks=False)
                held = os.fstat(handle)
            except OSError:
                raise PrepareError("output entry changed before rollback") from None
            require(
                file_state(current) == file_state(info) and file_state(held) == file_state(info),
                "output entry changed before rollback",
            )
    for entry in entries:
        remove_one_entry(entry)


def cleanup_tracked_entries(entries):
    incomplete = False
    for entry in entries:
        try:
            remove_one_entry(entry)
        except PrepareError:
            incomplete = True
    return incomplete


def load_and_validate_inputs(stack, args, siblings):
    require(args.side in SIDES, "unknown link side")
    output_parts = canonical_parts(args.output_dir, literal=True)
    require(tuple(output_parts[:2]) != BASE_INSTALL_DIR,
            "output directory must be a new staging directory outside /etc/frontera-v2")
    file_parts = [canonical_parts(p) for p in (args.gateway_receipt, args.milepost_receipt, args.links, args.config)]
    req_parts = canonical_parts(args.request_dir) if args.request_dir is not None else None
    require(len({tuple(p) for p in file_parts}) == len(file_parts), "input file paths must be distinct")
    for parts in file_parts:
        require(not paths_overlap(parts, output_parts), "output directory must not overlap any input path")
        if req_parts is not None:
            require(not paths_overlap(parts, req_parts), "request directory must not overlap any input file")
    if req_parts is not None:
        require(not paths_overlap(req_parts, output_parts), "output directory must not overlap request directory")

    try:
        gw_raw, gw_stat, confirm_gw = read_path_anchored(stack, args.gateway_receipt, RECEIPT_LIMIT)
        mp_raw, mp_stat, confirm_mp = read_path_anchored(stack, args.milepost_receipt, RECEIPT_LIMIT)
        links_raw, links_stat, confirm_links = read_path_anchored(stack, args.links, PLAN_LIMIT, trusted=True)
        config_raw, config_stat, confirm_config = read_path_anchored(stack, args.config, CONFIG_LIMIT, private=True)
    except OSError:
        raise PrepareError("cannot read required local input files") from None

    require(len({(s.st_dev, s.st_ino) for s in (gw_stat, mp_stat, links_stat, config_stat)}) == 4,
            "input files must not alias the same file")

    gw_receipt, mp_receipt = validate_receipt_pair(
        gw_raw, args.gateway_receipt_sha256, mp_raw, args.milepost_receipt_sha256, datetime.now(timezone.utc)
    )
    links, config, meta = validate_links_and_config(links_raw, config_raw, mp_receipt)
    for parts in (*file_parts, output_parts, *((req_parts,) if req_parts is not None else ())):
        require(not paths_overlap(meta.secret_parts, parts), "secret_file must not alias any input or output path")

    spec = SIDES[args.side]
    local_receipt, peer_receipt = (gw_receipt, mp_receipt) if args.side == "gwlink" else (mp_receipt, gw_receipt)
    stem_dirs, confirm_req = None, None
    if args.request_dir is not None:
        try:
            stem_dirs, confirm_req = validate_request_dir(stack, args.request_dir, args.side, local_receipt)
        except OSError:
            raise PrepareError("cannot read local private request directory") from None

    haproxy_bytes = invoke_render_staff_v2(siblings.render_staff_v2, spec["render_component"], args.links, args.config)
    apache_bytes = (
        invoke_render_staff_v2(siblings.render_staff_v2, "apache", args.links, args.config)
        if spec["render_apache"] else None
    )

    confirm_siblings = getattr(siblings, "confirm", None)

    def confirm_all_inputs():
        if confirm_siblings is not None:
            confirm_siblings()
        for confirm in (confirm_gw, confirm_mp, confirm_links, confirm_config):
            confirm()
        if confirm_req is not None:
            confirm_req()

    confirm_all_inputs()
    check_rendered_haproxy(haproxy_bytes, args.side, links, config, meta, mp_receipt)
    if apache_bytes is not None:
        check_rendered_apache(apache_bytes, links, meta)

    haproxy_sha256 = sha256_hex(haproxy_bytes)
    peer_ca_bytes = peer_receipt.root_pem_bytes
    check_peer_bundle(peer_ca_bytes, peer_receipt.root)
    expected_static = {
        "haproxy.cfg": haproxy_bytes,
        "identity-inventory.json": build_inventory_bytes(args.side, haproxy_sha256, local_receipt, peer_receipt),
        f"tls/{spec['peer_ca']}": peer_ca_bytes,
    }
    if apache_bytes is not None:
        expected_static["apache-v2.conf"] = apache_bytes

    input_hashes = {
        "config_sha256": sha256_hex(config_raw),
        "gateway_receipt_sha256": gw_receipt.file_sha256,
        "links_sha256": sha256_hex(links_raw),
        "milepost_receipt_sha256": mp_receipt.file_sha256,
    }
    return SimpleNamespace(
        output_parts=output_parts, gw_receipt=gw_receipt, mp_receipt=mp_receipt,
        local_receipt=local_receipt, peer_receipt=peer_receipt, haproxy_sha256=haproxy_sha256,
        expected_static=expected_static, input_hashes=input_hashes, stem_dirs=stem_dirs,
        confirm_all_inputs=confirm_all_inputs,
    )


def run_prepare(stack, args, siblings, ctx):
    parent_fd, check_parent, _ = open_directory(stack, ctx.output_parts[:-1])
    output_name, uid, spec = ctx.output_parts[-1], os.geteuid(), SIDES[args.side]
    kind = spec["kind"]
    confirm_siblings = getattr(siblings, "confirm", None)

    os.mkdir(output_name, 0o700, dir_fd=parent_fd)
    try:
        out_fd = os.open(output_name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=parent_fd)
    except OSError:
        raise PrepareError(
            "link preparation failed with incomplete cleanup; newly created output directory changed"
        ) from None
    stack.callback(os.close, out_fd)
    try:
        fcntl.flock(out_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        out_info = os.fstat(out_fd)

        def check_out():
            check_dir_binding(check_parent, parent_fd, output_name, out_fd, out_info, uid=uid, exact_mode=0o700)

        require(
            out_info.st_uid == uid and stat.S_IMODE(out_info.st_mode) == 0o700 and os.listdir(out_fd) == [],
            "unsafe newly created output directory",
        )
        check_out()
    except (OSError, PrepareError):
        raise PrepareError(
            "link preparation failed with incomplete cleanup; preserved unexpected or changed entries"
        ) from None

    output_entry = (parent_fd, output_name, out_info, out_fd, check_out)
    tls_entry, stage_entry = None, None
    stage_files, tls_files, root_files = [], [], []
    try:
        os.mkdir("tls", 0o700, dir_fd=out_fd)
        tls_fd = os.open("tls", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=out_fd)
        stack.callback(os.close, tls_fd)
        tls_info = os.fstat(tls_fd)

        def check_tls():
            check_dir_binding(check_out, out_fd, "tls", tls_fd, tls_info, uid=uid, exact_mode=0o700)

        require(
            tls_info.st_uid == uid and stat.S_IMODE(tls_info.st_mode) == 0o700 and os.listdir(tls_fd) == [],
            "unsafe newly created tls directory",
        )
        check_tls()
        tls_entry = (out_fd, "tls", tls_info, tls_fd, check_tls)

        stage_name = "_stage-" + secrets.token_hex(12)
        os.mkdir(stage_name, 0o700, dir_fd=out_fd)
        stage_fd = os.open(stage_name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=out_fd)
        stack.callback(os.close, stage_fd)
        stage_info = os.fstat(stage_fd)

        def check_stage():
            check_dir_binding(check_out, out_fd, stage_name, stage_fd, stage_info, uid=uid, exact_mode=0o700)

        require(
            stage_info.st_uid == uid and stat.S_IMODE(stage_info.st_mode) == 0o700 and os.listdir(stage_fd) == [],
            "unsafe temporary certificate staging directory",
        )
        check_stage()
        stage_entry = (out_fd, stage_name, stage_info, stage_fd, check_stage)

        staged_pems = {}
        write_private_file(
            stage_fd, "root.crt", ctx.local_receipt.root_pem_bytes, stage_files,
            hold_stack=stack, check_dir=check_stage,
        )
        root_crt = f"{args.output_dir}/{stage_name}/root.crt"
        tls_dir_path = f"{args.output_dir}/tls"
        for role in ROLES:
            stem = f"{role}-{kind}"
            pem_name = f"{stem}.pem"
            write_private_file(
                stage_fd, f"{stem}.crt", ctx.local_receipt.leaf_pem_bytes[role], stage_files,
                hold_stack=stack, check_dir=check_stage,
            )
            check_tls()
            check_stage()
            if confirm_siblings is not None:
                confirm_siblings()
            try:
                os.stat(pem_name, dir_fd=tls_fd, follow_symlinks=False)
            except FileNotFoundError:
                pass
            except OSError:
                raise PrepareError("cannot inspect tls directory before staging local PEM") from None
            else:
                raise PrepareError("staged local PEM already exists before child invocation")

            invoke_prepare_identity(
                siblings.prepare_identity, stem, ctx.stem_dirs[role], tls_dir_path,
                f"{args.output_dir}/{stage_name}/{stem}.crt", root_crt,
                ctx.local_receipt.leaf_pins[role], ctx.local_receipt.root_pin,
                SERVER_NAMES[role] if kind == "server" else None,
            )

            check_tls()
            check_stage()
            if confirm_siblings is not None:
                confirm_siblings()
            try:
                pem_bytes, pem_info, pem_fd = read_bounded(
                    tls_fd, pem_name, PEM_LIMIT, exact_mode=0o600, hold_stack=stack, return_fd=True
                )
            except OSError:
                raise PrepareError("staged local PEM is missing or unreadable") from None
            check_local_pem(pem_bytes, ctx.local_receipt.leaves[role])
            check_tls()
            check_stage()
            try:
                current_pem = os.stat(pem_name, dir_fd=tls_fd, follow_symlinks=False)
                held_pem = os.fstat(pem_fd)
            except OSError:
                raise PrepareError("staged local PEM changed during verification") from None
            require(
                file_state(current_pem) == file_state(pem_info) and file_state(held_pem) == file_state(pem_info),
                "staged local PEM changed during verification",
            )
            tls_files.append((tls_fd, pem_name, pem_info, pem_fd, check_tls))
            staged_pems[f"tls/{pem_name}"] = pem_bytes

        stage_cleanup = [*reversed(stage_files), stage_entry]
        stage_files, stage_entry = [], None
        if cleanup_tracked_entries(stage_cleanup):
            raise PrepareError("temporary staging cleanup was incomplete; preserved unexpected or changed entries")

        write_private_file(
            tls_fd, spec["peer_ca"], ctx.expected_static[f"tls/{spec['peer_ca']}"], tls_files,
            hold_stack=stack, check_dir=check_tls,
        )
        for name in ("haproxy.cfg", "identity-inventory.json"):
            write_private_file(
                out_fd, name, ctx.expected_static[name], root_files,
                hold_stack=stack, check_dir=check_out,
            )
        if spec["render_apache"]:
            write_private_file(
                out_fd, "apache-v2.conf", ctx.expected_static["apache-v2.conf"], root_files,
                hold_stack=stack, check_dir=check_out,
            )

        manifest_bytes = build_manifest_bytes(
            args.side, ctx.input_hashes, ctx.gw_receipt, ctx.mp_receipt, {**ctx.expected_static, **staged_pems}
        )
        write_private_file(
            out_fd, "manifest.json", manifest_bytes, root_files,
            hold_stack=stack, check_dir=check_out,
        )
        verify_output_dir(
            stack, parent_fd, check_parent, out_fd, output_name, args.side, ctx,
            expected_out_info=out_info, expected_tls_info=tls_info,
        )
        check_tls()
        for directory, name, info, handle, check_binding in (*tls_files, *root_files):
            check_binding()
            try:
                current = os.stat(name, dir_fd=directory, follow_symlinks=False)
                held = os.fstat(handle)
            except OSError:
                raise PrepareError("staged output file changed before completion") from None
            require(
                file_state(current) == file_state(info) and file_state(held) == file_state(info),
                "staged output file changed before completion",
            )
        ctx.confirm_all_inputs()
    except BaseException:
        cleanup = [
            *reversed(stage_files),
            *((stage_entry,) if stage_entry is not None else ()),
            *reversed(tls_files),
            *((tls_entry,) if tls_entry is not None else ()),
            *reversed(root_files),
            output_entry,
        ]
        if cleanup_tracked_entries(cleanup):
            raise PrepareError(
                "link preparation failed with incomplete cleanup; preserved unexpected or changed entries"
            ) from None
        raise


def run_verify_or_rollback(stack, args, ctx):
    parent_fd, check_parent, _ = open_directory(stack, ctx.output_parts[:-1])
    output_name = ctx.output_parts[-1]
    try:
        out_fd = os.open(output_name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=parent_fd)
    except OSError:
        raise PrepareError("cannot open existing output directory") from None
    stack.callback(os.close, out_fd)
    fcntl.flock(out_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    checked = verify_output_dir(stack, parent_fd, check_parent, out_fd, output_name, args.side, ctx)
    ctx.confirm_all_inputs()
    if args.action == "rollback":
        remove_entries(checked, precheck=True)


def interrupted(_signum, _frame):
    raise InterruptedError("interrupted")


class ArgumentParser(argparse.ArgumentParser):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, allow_abbrev=False, **kwargs)

    def error(self, _message):
        self.exit(2, "FAIL invalid prepare_links arguments (see --help)\n")


class SingleValue(argparse.Action):
    def __call__(self, parser, namespace, values, option_string=None):
        if getattr(namespace, self.dest) is not None:
            parser.error("repeated option")
        setattr(namespace, self.dest, values)


def build_parser():
    parser = ArgumentParser(prog="prepare_links.py", description=__doc__)
    subparsers = parser.add_subparsers(dest="action", required=True)
    for action in ("prepare", "verify", "rollback"):
        cmd = subparsers.add_parser(action)
        cmd.add_argument("side", choices=tuple(SIDES))
        for option in (
            "output-dir", "gateway-receipt", "gateway-receipt-sha256",
            "milepost-receipt", "milepost-receipt-sha256", "links", "config",
        ):
            cmd.add_argument("--" + option, required=True, action=SingleValue)
        cmd.add_argument("--request-dir", required=(action == "prepare"), action=SingleValue)
    return parser


def main(argv=None):
    args = build_parser().parse_args(argv)
    check_environment()
    os.umask(0o077)
    signal.signal(signal.SIGTERM, interrupted)
    with ExitStack() as stack:
        siblings = trusted_siblings(stack)
        ctx = load_and_validate_inputs(stack, args, siblings)
        if args.action == "prepare":
            run_prepare(stack, args, siblings, ctx)
        else:
            run_verify_or_rollback(stack, args, ctx)

    root_files, tls_files = expected_output_names(args.side)
    summary = {
        "action": args.action,
        "config_sha256": ctx.haproxy_sha256,
        "files": sorted([*root_files, *(f"tls/{name}" for name in tls_files)]),
        "gateway_receipt_sha256": ctx.gw_receipt.file_sha256,
        "milepost_receipt_sha256": ctx.mp_receipt.file_sha256,
        "side": args.side,
        "status": "ok",
        "tls_dir": SIDES[args.side]["tls_dir"],
    }
    print(json.dumps(summary, sort_keys=True, separators=(",", ":")))


if __name__ == "__main__":
    try:
        main()
    except PrepareError as error:
        sys.exit(f"FAIL {error}")
    except FileExistsError:
        sys.exit("FAIL output directory already exists")
    except (Exception, KeyboardInterrupt):
        sys.exit("FAIL link preparation could not be completed")
