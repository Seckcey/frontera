#!/usr/bin/python3 -IB
"""Check a staff link's local identities against its approved public inventory.

The root-owned, link-group-readable identity-inventory.json contains side,
config_sha256, tls_dir, active_local_batch and batches. Each named batch
(current and optional previous) contains local and peer public issuer receipts
in the exact gateway-staff and milepost-staff formats. During overlap either
batch can be active locally. The active and previous gateway client ACL pins
follow the inventory's current/previous order independently of local selection.

The checker reports two lines: role, whole days until the earliest relevant
expiry (or unknown), and severity. It does not change any files or services.
"""

from contextlib import ExitStack
from datetime import datetime, timedelta, timezone
import hashlib
import json
import os
from pathlib import PurePosixPath
import re
import stat
import sys

try:
    import pwd
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID, SignatureAlgorithmOID
except Exception:
    # A missing or broken dependency follows the same bounded CLI failure path.
    x509 = None


BASE = "/etc/frontera-v2"
SIDES = {"gwlink": "server", "mplink": "client"}
MODES = {"server": "gateway-staff", "client": "milepost-staff"}
ROLES = ("admin", "staff")
PIN = re.compile(r"[0-9a-f]{64}")
FIELD = re.compile(r"[A-Za-z0-9_.-]+")
ENDPOINT = r"(?:[0-9]{1,3}\.){3}[0-9]{1,3}:[0-9]{4,5}"
CERT = rb"-----BEGIN CERTIFICATE-----\n[A-Za-z0-9+/=\n]+-----END CERTIFICATE-----\n"
KEY = rb"-----BEGIN PRIVATE KEY-----\n[A-Za-z0-9+/=\n]+-----END PRIVATE KEY-----\n"
INVENTORY_LIMIT = 32 * 1024
CONFIG_LIMIT = 64 * 1024
PEM_LIMIT = 16 * 1024


class IdentityError(Exception):
    pass


class MissingInput(IdentityError):
    pass


def require(condition):
    if not condition:
        raise IdentityError()


def state(info):
    return (info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_gid,
            info.st_nlink, info.st_size, info.st_mtime_ns, info.st_ctime_ns)


class LinkFiles:
    """Bounded reads through anchored Linux directory descriptors."""

    def __init__(self, stack, uid, gid, base):
        self.stack, self.uid, self.gid = stack, uid, gid
        self.directories, self.files = [], []
        self.base = self.directory(None, "/", False)
        for part in PurePosixPath(base).parts[1:]:
            self.base = self.directory(self.base, part, False)

    def directory(self, parent, name, local):
        flags = os.O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
        try:
            fd = os.open(name, flags, dir_fd=parent)
        except FileNotFoundError:
            raise MissingInput() from None
        self.stack.callback(os.close, fd)
        info = os.fstat(fd)
        require(stat.S_ISDIR(info.st_mode))
        if local and info.st_uid == self.uid:
            require(not info.st_mode & 0o7077)
        else:
            require(info.st_uid == 0 and not info.st_mode & 0o7022)
        self.directories.append((parent, name, fd, info))
        return fd

    def read(self, directory, name, limit, *, protected=False):
        try:
            before = os.stat(name, dir_fd=directory, follow_symlinks=False)
        except FileNotFoundError:
            self.files.append((directory, name, None))
            raise MissingInput() from None
        self.files.append((directory, name, before))
        require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1 and 0 < before.st_size <= limit)
        if protected or before.st_uid == 0:
            require(before.st_uid == 0 and before.st_gid == self.gid
                    and stat.S_IMODE(before.st_mode) in (0o440, 0o640))
        else:
            require(before.st_uid == self.uid and stat.S_IMODE(before.st_mode) in (0o400, 0o600))
        flags = os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC
        fd = os.open(name, flags, dir_fd=directory)
        with os.fdopen(fd, "rb") as stream:
            require(state(os.fstat(stream.fileno())) == state(before))
            data = stream.read(limit + 1)
            require(len(data) == before.st_size and state(os.fstat(stream.fileno())) == state(before))
        return data

    def confirm(self):
        for directory, name, info in self.files:
            try:
                current = os.stat(name, dir_fd=directory, follow_symlinks=False)
            except FileNotFoundError:
                require(info is None)
            else:
                require(info is not None and state(current) == state(info))
        for parent, name, fd, info in self.directories:
            current = os.fstat(fd)
            require(os.path.samestat(current, info) and current.st_mode == info.st_mode
                    and current.st_uid == info.st_uid and current.st_gid == info.st_gid)
            require(os.path.samestat(current, os.stat(name, dir_fd=parent, follow_symlinks=False)))


def exact_fields(value, *fields):
    require(type(value) is dict and value.keys() == set(fields))
    return value


def unique_fields(pairs):
    result = dict(pairs)
    require(len(result) == len(pairs))
    return result


def pin(value):
    require(type(value) is str and PIN.fullmatch(value))
    return value


def parse_inventory(data, side, base):
    info = exact_fields(json.loads(data.decode("ascii"), object_pairs_hook=unique_fields),
                        "side", "config_sha256", "tls_dir", "active_local_batch", "batches")
    require(info["side"] == side)
    pin(info["config_sha256"])
    path = info["tls_dir"]
    require(type(path) is str and path.startswith(base + "/"))
    parts = path[len(base) + 1:].split("/")
    require(1 <= len(parts) <= 8 and all(FIELD.fullmatch(part) and part not in (".", "..") for part in parts))
    batches = info["batches"]
    require(type(batches) is dict and set(batches) in ({"current"}, {"current", "previous"}))
    active = info["active_local_batch"]
    require(type(active) is str and active in batches)
    return info, parts


def subject(name):
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])


def server_name(role):
    return f"{role}.frontera.internal"


def public_bytes(key):
    return key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)


def der_pin(cert):
    return cert.fingerprint(hashes.SHA256()).hex()


def certificate(data):
    require(re.fullmatch(CERT, data))
    return x509.load_pem_x509_certificate(data)


def receipt_cert(receipt):
    require(type(receipt["pem"]) is str)
    cert = certificate(receipt["pem"].encode("ascii"))
    require(der_pin(cert) == pin(receipt["der_sha256"]))
    return cert


def validity(cert):
    # The Ubuntu baseline has cryptography releases both with and without the
    # timezone-aware properties. Older releases expose these values as naive UTC.
    if hasattr(cert, "not_valid_after_utc"):
        return cert.not_valid_before_utc, cert.not_valid_after_utc
    return (cert.not_valid_before.replace(tzinfo=timezone.utc),
            cert.not_valid_after.replace(tzinfo=timezone.utc))


def extension(cert, value_type):
    return cert.extensions.get_extension_for_class(value_type).value


def check_signature(cert, signer):
    require(cert.issuer == signer.subject)
    signer.public_key().verify(cert.signature, cert.tbs_certificate_bytes, ec.ECDSA(hashes.SHA256()))


def check_cert(cert, kind, root=None, role=None):
    is_root = root is None
    key = cert.public_key()
    require(isinstance(key, ec.EllipticCurvePublicKey) and isinstance(key.curve, ec.SECP256R1))
    require(cert.signature_algorithm_oid == SignatureAlgorithmOID.ECDSA_WITH_SHA256)
    require(cert.subject == subject(f"Frontera pilot {MODES[kind]} issuer" if is_root else f"{role}-{kind}"))
    first, last = validity(cert)
    require(last - first == timedelta(days=90) and (is_root or (first, last) == validity(root)))
    eku = ExtendedKeyUsageOID.SERVER_AUTH if kind == "server" else ExtendedKeyUsageOID.CLIENT_AUTH
    require(list(extension(cert, x509.ExtendedKeyUsage)) == [eku])
    require(extension(cert, x509.BasicConstraints) == x509.BasicConstraints(is_root, 0 if is_root else None))
    usage = x509.KeyUsage(not is_root, False, False, False, False, is_root, is_root, False, False)
    require(extension(cert, x509.KeyUsage) == usage)
    try:
        san = list(extension(cert, x509.SubjectAlternativeName))
    except x509.ExtensionNotFound:
        san = None
    require(san == ([x509.DNSName(server_name(role))] if not is_root and kind == "server" else None))
    check_signature(cert, cert if is_root else root)


def parse_receipt(value, kind):
    value = exact_fields(value, "mode", "root", "leaves")
    require(value["mode"] == MODES[kind])
    root = receipt_cert(exact_fields(value["root"], "pem", "der_sha256"))
    check_cert(root, kind)
    leaves = value["leaves"]
    require(type(leaves) is list and len(leaves) == len(ROLES))
    by_role = {}
    for role, leaf in zip(ROLES, leaves):
        leaf = exact_fields(leaf, "pem", "der_sha256", "stem")
        require(leaf["stem"] == f"{role}-{kind}")
        cert = receipt_cert(leaf)
        check_cert(cert, kind, root, role)
        by_role[role] = cert
    return root, by_role


def parse_batches(raw, kind):
    opposite = "client" if kind == "server" else "server"
    all_pins, all_keys = set(), set()
    batches = {}
    for name in ("current", "previous"):
        if name not in raw:
            continue
        batch = exact_fields(raw[name], "local", "peer")
        local = parse_receipt(batch["local"], kind)
        peer = parse_receipt(batch["peer"], opposite)
        for root, leaves in (local, peer):
            for cert in (root, *leaves.values()):
                cert_pin = der_pin(cert)
                cert_key = public_bytes(cert.public_key())
                require(cert_pin not in all_pins and cert_key not in all_keys)
                all_pins.add(cert_pin)
                all_keys.add(cert_key)
        batches[name] = {"local": local, "peer": peer}
    return batches


def matching_line(lines, directive, expected):
    found = [line for line in lines if line.strip().split()[:1] == [directive]]
    require(len(found) == 1 and re.fullmatch(expected, found[0]))


def check_link_config(config, side, path, batches):
    require(config.endswith(b"\n") and b"\r" not in config and b"\t" not in config)
    sections = {}
    section = None
    for line in config.decode("ascii").split("\n"):
        if not line or line.lstrip().startswith("#"):
            continue
        if not line.startswith(" "):
            require(line not in sections)
            section = line
            sections[section] = []
        else:
            require(section is not None)
            sections[section].append(line)

    gateway = side == "gwlink"
    names = ["global", "defaults", "listen admin", "listen staff"]
    require(list(sections) == (names + ["listen host"] if gateway else names))
    allowed_tls = []
    tls_path = re.escape(path)
    for role in ROLES:
        lines = sections[f"listen {role}"]
        sni = re.escape(server_name(role))
        if gateway:
            tls = (rf"    bind {ENDPOINT} ssl crt {tls_path}/{role}-server\.pem "
                   rf"ca-file {tls_path}/portal-ca\.pem verify required ssl-min-ver TLSv1\.3 "
                   r"ssl-max-ver TLSv1\.3 no-tls-tickets alpn http/1\.1")
            matching_line(lines, "bind", tls)
            pins = " ".join(der_pin(batch["peer"][1][role]) for batch in batches.values())
            policy = (f"    http-request deny deny_status 403 unless {{ ssl_fc_sni -m str {server_name(role)} }} "
                      f"{{ ssl_c_verify eq 0 }} {{ ssl_c_der,sha2(256),hex -m str -i {pins} }}")
            require([line for line in lines if "ssl_c_der" in line] == [policy])
        else:
            tls = (rf"    server gateway-{role} {ENDPOINT} ssl crt {tls_path}/{role}-client\.pem "
                   rf"ca-file {tls_path}/gateway-ca\.pem verify required verifyhost {sni} sni str\({sni}\) "
                   r"ssl-min-ver TLSv1\.3 ssl-max-ver TLSv1\.3 no-ssl-reuse alpn http/1\.1")
            matching_line(lines, "server", tls)
        allowed_tls.append(tls)
    all_tls = [line for lines in sections.values() for line in lines
               if {"ssl", "crt", "crt-list", "ca-file", "ca-verify-file", "verifyhost"} & set(line.split())]
    require(len(all_tls) == len(allowed_tls)
            and all(re.fullmatch(expected, seen) for expected, seen in zip(allowed_tls, all_tls)))


def check_local_leaf(data, expected):
    match = re.fullmatch(b"(" + CERT + b")(" + KEY + b")", data)
    require(match is not None)
    cert = certificate(match[1])
    require(der_pin(cert) == der_pin(expected))
    key = serialization.load_pem_private_key(match[2], password=None)
    require(isinstance(key, ec.EllipticCurvePrivateKey) and isinstance(key.curve, ec.SECP256R1))
    require(public_bytes(key.public_key()) == public_bytes(cert.public_key()))


def check_peer_bundle(data, batches):
    blocks = re.findall(CERT, data)
    require(b"".join(blocks) == data and len(blocks) == len(batches))
    pins = {der_pin(certificate(block)) for block in blocks}
    require(pins == {der_pin(batch["peer"][0]) for batch in batches.values()})


def expiry(certs, now):
    windows = [validity(cert) for cert in certs]
    require(all(first <= now for first, _ in windows))
    left = min(last - now for _, last in windows)
    if left <= timedelta(0):
        return 0, "expired"
    if left <= timedelta(days=7):
        return left.days, "critical"
    if left <= timedelta(days=30):
        return left.days, "warning"
    return left.days, "ok"


def inspect(side, files, base, now):
    info, parts = parse_inventory(
        files.read(files.base, "identity-inventory.json", INVENTORY_LIMIT, protected=True), side, base,
    )
    kind = SIDES[side]
    batches = parse_batches(info["batches"], kind)
    config = files.read(files.base, "haproxy.cfg", CONFIG_LIMIT)
    require(hashlib.sha256(config).hexdigest() == info["config_sha256"])
    check_link_config(config, side, info["tls_dir"], batches)

    tls = files.base
    for index, part in enumerate(parts):
        tls = files.directory(tls, part, local=index == len(parts) - 1)
    ca_name = "portal-ca.pem" if side == "gwlink" else "gateway-ca.pem"
    check_peer_bundle(files.read(tls, ca_name, PEM_LIMIT), batches)
    active_leaves = batches[info["active_local_batch"]]["local"][1]
    results = {
        role: expiry([cert for batch in batches.values() for root, leaves in batch.values()
                      for cert in (root, leaves[role])], now)
        for role in ROLES
    }
    for role in ROLES:
        try:
            check_local_leaf(files.read(tls, f"{role}-{kind}.pem", PEM_LIMIT), active_leaves[role])
        except MissingInput:
            results[role] = ("unknown", "missing")
        except Exception:
            results[role] = ("unknown", "invalid")
    try:
        files.confirm()
    except Exception:
        # This is a changed or unverifiable snapshot even if a path disappeared.
        raise IdentityError() from None
    return results


def main(argv=None):
    args = sys.argv[1:] if argv is None else argv
    try:
        require(x509 is not None and sys.platform == "linux" and sys.flags.isolated and sys.dont_write_bytecode)
        require(len(args) == 1 and args[0] in SIDES and os.geteuid() != 0)
        side = args[0]
        account = pwd.getpwnam(f"frontera-{side}")
        require(os.geteuid() == account.pw_uid and os.getegid() == account.pw_gid)
        base = f"{BASE}/{side}"
        with ExitStack() as stack:
            files = LinkFiles(stack, account.pw_uid, account.pw_gid, base)
            results = inspect(side, files, base, datetime.now(timezone.utc))
    except MissingInput:
        results = dict.fromkeys(ROLES, ("unknown", "missing"))
    except Exception:
        # No exception details or untrusted input belong in the journal.
        results = dict.fromkeys(ROLES, ("unknown", "invalid"))
    for role, (days, severity) in results.items():
        print(role, days, severity)
    return int(any(severity in ("invalid", "missing", "expired") for _, severity in results.values()))


if __name__ == "__main__":
    sys.exit(main())
