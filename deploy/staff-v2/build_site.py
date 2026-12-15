"""Build and verify deterministic per-side Frontera staff v2 program artifacts."""

import argparse
import io
import json
import os
from pathlib import Path
import platform
import re
import runpy
import stat
import struct
import subprocess
import tarfile
import zipfile


INSTALLER = Path(__file__).resolve().with_name("stage_kit.py")
KIT = runpy.run_path(str(INSTALLER))
KIT_GLOBALS = KIT["decode_package"].__globals__
KitError = KIT["KitError"]
require = KIT["require"]
digest = KIT["digest"]
open_fd = KIT["open_fd"]
read_bytes = KIT["read_bytes"]

SIDES = ("gwlink", "mplink")
MANIFEST = "manifest.json"
ZIP_DATE = KIT["ZIP_DATE"]
MAX_ARTIFACT = 64 * 1024 * 1024
MAX_TEXT = 256 * 1024
DPKG_DEB = "/usr/bin/dpkg-deb"

KIT_SHA256 = "b5927153006d4f3c7c051ab4624df9b4924faee960cc2cf3097bc8d361fa3669"
HAPROXY_DEB_NAME = "haproxy_2.8.30-0ubuntu0.24.04.2_amd64.deb"
HAPROXY_DEB_SHA256 = "d433060cb3aa92cb719c93e6aba0f83185403f67923e61a583c0b2f642f1600b"
HAPROXY_BIN_SHA256 = "c95bbeef9fd6d4fe5f5ae927c347dbbd9c72dcdef894bb9f9196542c1801454b"
LIBLUA_DEB_NAME = "liblua5.4-0_5.4.6-3build2_amd64.deb"
LIBLUA_DEB_SHA256 = "6a520259e5b06e86191a25af6d448387cdd2b3d291a0aa956ce272e84d071260"
LIBLUA_SO_SHA256 = "4b7546b6feee8838bda664963fb00d5c8bcdbd6d6de9fc3286b06cb33ca6d594"

HAPROXY_DEST = "usr/local/libexec/frontera-v2/haproxy"
LIBLUA_DEST = "usr/local/libexec/frontera-v2/lib/liblua5.4.so.0"
GATEWAY_DEST = "usr/local/libexec/frontera-v2/frontera-gateway"
GATEWAY_READY_DEST = "usr/local/libexec/frontera-v2/check_gateway_ready.py"
CERT_CHECK_DEST = "usr/local/libexec/frontera-v2/check_staff_identity.py"
CERT_SERVICE_DEST = "etc/systemd/system/frontera-cert-check@.service"
CERT_TIMER_DEST = "etc/systemd/system/frontera-cert-check@.timer"
GATEWAY_SERVICE_DEST = "etc/systemd/system/frontera-gateway.service"

PRIVATE_HAPROXY = f"/{HAPROXY_DEST}"
SYSTEM_HAPROXY = "/usr/sbin/haproxy"
GWLINK_LD_ENV = "Environment=LD_LIBRARY_PATH=/usr/local/libexec/frontera-v2/lib"
HAPROXY_DIRECTIVES = ("ExecStartPre", "ExecStart", "ExecReload")
LIBLUA_TAR_PATH = "usr/lib/x86_64-linux-gnu/liblua5.4.so.0"
LIBLUA_LINK_RE = re.compile(r"liblua5\.4\.so\.0\.[0-9]+(?:\.[0-9]+)*")
BINARY_PATHS = frozenset({HAPROXY_DEST, LIBLUA_DEST, GATEWAY_DEST})

COMMON_MODES = {
    CERT_SERVICE_DEST: 0o644,
    CERT_TIMER_DEST: 0o644,
    CERT_CHECK_DEST: 0o644,
    HAPROXY_DEST: 0o755,
}
SIDE_MODES = {
    "gwlink": COMMON_MODES | {
        GATEWAY_SERVICE_DEST: 0o644,
        "etc/systemd/system/frontera-gwlink.service": 0o644,
        GATEWAY_READY_DEST: 0o644,
        GATEWAY_DEST: 0o755,
        LIBLUA_DEST: 0o644,
    },
    "mplink": COMMON_MODES | {
        "etc/systemd/system/frontera-mplink.service": 0o644,
    },
}
COMMON_KIT_MAP = {
    CERT_SERVICE_DEST: "deploy/systemd/frontera-cert-check@.service",
    CERT_TIMER_DEST: "deploy/systemd/frontera-cert-check@.timer",
    CERT_CHECK_DEST: "deploy/links/check_staff_identity.py",
}
SIDE_KIT_MAP = {
    "gwlink": COMMON_KIT_MAP | {
        GATEWAY_SERVICE_DEST: "deploy/systemd/frontera-gateway.service",
        GATEWAY_READY_DEST: "deploy/systemd/check_gateway_ready.py",
        GATEWAY_DEST: KIT["GATEWAY"],
    },
    "mplink": COMMON_KIT_MAP,
}
FILE_SOURCES = {
    "gwlink": {
        CERT_SERVICE_DEST: "kit:deploy/systemd/frontera-cert-check@.service",
        CERT_TIMER_DEST: "kit:deploy/systemd/frontera-cert-check@.timer",
        GATEWAY_SERVICE_DEST: "kit:deploy/systemd/frontera-gateway.service",
        "etc/systemd/system/frontera-gwlink.service": "kit:deploy/systemd/frontera-gwlink.service+rewrite",
        GATEWAY_READY_DEST: "kit:deploy/systemd/check_gateway_ready.py",
        CERT_CHECK_DEST: "kit:deploy/links/check_staff_identity.py",
        GATEWAY_DEST: f"kit:{KIT['GATEWAY']}",
        HAPROXY_DEST: f"deb:{HAPROXY_DEB_NAME}:/usr/sbin/haproxy",
        LIBLUA_DEST: f"deb:{LIBLUA_DEB_NAME}:/{LIBLUA_TAR_PATH}",
    },
    "mplink": {
        CERT_SERVICE_DEST: "kit:deploy/systemd/frontera-cert-check@.service",
        CERT_TIMER_DEST: "kit:deploy/systemd/frontera-cert-check@.timer",
        "etc/systemd/system/frontera-mplink.service": "kit:deploy/systemd/frontera-mplink.service+rewrite",
        CERT_CHECK_DEST: "kit:deploy/links/check_staff_identity.py",
        HAPROXY_DEST: f"deb:{HAPROXY_DEB_NAME}:/usr/sbin/haproxy",
    },
}


def side_unit_src(side):
    return f"deploy/systemd/frontera-{side}.service"


def side_unit_dest(side):
    return f"etc/systemd/system/frontera-{side}.service"


def check_runtime():
    require(platform.system() == "Linux" and platform.machine() == "x86_64",
            "Linux x86_64 is required")
    require(os.getuid() > 0 and os.getuid() == os.geteuid() and os.getgid() == os.getegid(),
            "unprivileged non-root account is required")


def load_regular_file(path, limit=MAX_ARTIFACT):
    raw = os.fspath(path)
    require(raw and not raw.endswith(("/", os.sep)), "input path must be a regular file")
    resolved = Path(os.path.abspath(raw))
    require(resolved.resolve(strict=True) == resolved, "input path traverses a link")
    with open_fd(resolved, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK) as descriptor:
        info = os.fstat(descriptor)
        require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1, "input must be a regular file")
        return read_bytes(descriptor, limit)


def check_elf(data, *, shared):
    require(len(data) >= 64 and data[:7] == b"\x7fELF\x02\x01\x01",
            "binary must be a Linux amd64 ELF")
    kind, arch = struct.unpack_from("<HH", data, 16)
    offset = struct.unpack_from("<Q", data, 32)[0]
    entry_size, count = struct.unpack_from("<HH", data, 54)
    expected_kinds = (3,) if shared else (2, 3)
    require(kind in expected_kinds and arch == 62 and entry_size == 56 and 0 < count < 64
            and 64 <= offset <= len(data) - entry_size * count,
            "binary has unexpected ELF headers")
    phdrs = {struct.unpack_from("<I", data, offset + idx * entry_size)[0] for idx in range(count)}
    if shared:
        require({1, 2} <= phdrs and 3 not in phdrs, "shared library has unexpected ELF segments")
    else:
        require({1, 2, 3} <= phdrs, "executable has unexpected ELF segments")


def check_ascii_lf(raw, label):
    try:
        text = raw.decode("ascii")
    except UnicodeDecodeError as exc:
        raise KitError(f"{label} must be ASCII") from exc
    require("\r" not in text and text.endswith("\n"), f"{label} must use LF line endings")
    return text


def check_utf8_text(raw):
    require(b"\x00" not in raw, "script contains NUL byte")
    try:
        raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise KitError("script must be valid UTF-8") from exc


def check_haproxy_unit(side, raw):
    require(side in SIDES, "unsupported side")
    text = check_ascii_lf(raw, "haproxy unit")
    require(SYSTEM_HAPROXY not in text, "unit still references system haproxy path")
    other = "mplink" if side == "gwlink" else "gwlink"
    require(f"frontera-{other}" not in text and f"/etc/frontera-v2/{other}/" not in text,
            "unit references wrong side")
    section = None
    service_lines = []
    for line in text.splitlines():
        if line.startswith("[") and line.endswith("]"):
            section = line
            continue
        if section == "[Service]":
            service_lines.append(line)
        else:
            require("LD_LIBRARY_PATH" not in line
                    and not line.startswith(("Environment=", "EnvironmentFile=")),
                    "unexpected environment outside [Service]")
    require(f"User=frontera-{side}" in service_lines and f"Group=frontera-{side}" in service_lines,
            "unit service user or group mismatch")
    expected_cfg = f"/etc/frontera-v2/{side}/haproxy.cfg"
    found = []
    reload_kill = 0
    env_lines = []
    for line in service_lines:
        key, sep, value = line.partition("=")
        if sep != "=":
            continue
        if key in HAPROXY_DIRECTIVES:
            if line == "ExecReload=/bin/kill -USR2 $MAINPID":
                reload_kill += 1
                continue
            require(value.startswith(f"{PRIVATE_HAPROXY} ") and value.endswith(f" {expected_cfg}"),
                    "unexpected haproxy command in unit")
            found.append(key)
        elif key in ("Environment", "EnvironmentFile") or "LD_LIBRARY_PATH" in line:
            env_lines.append(line)
    require(found == list(HAPROXY_DIRECTIVES) and reload_kill == 1,
            "unit must have exact 3 private haproxy commands")
    if side == "gwlink":
        require(env_lines == [GWLINK_LD_ENV], "gwlink unit must have single LD_LIBRARY_PATH")
    else:
        require(not env_lines and "LD_LIBRARY_PATH" not in text,
                "mplink unit must not set LD_LIBRARY_PATH")


def rewrite_haproxy_unit(side, raw):
    require(side in SIDES, "unsupported side")
    text = check_ascii_lf(raw, "source haproxy unit")
    require(PRIVATE_HAPROXY not in text and "LD_LIBRARY_PATH" not in text,
            "source unit already rewritten or contains LD_LIBRARY_PATH")
    section = None
    out = []
    replaced = []
    env_inserted = False
    for line in text.splitlines():
        if line.startswith("[") and line.endswith("]"):
            section = line
            out.append(line)
            continue
        if section == "[Service]":
            key, sep, value = line.partition("=")
            if sep == "=" and key in HAPROXY_DIRECTIVES and value.startswith(f"{SYSTEM_HAPROXY} "):
                if side == "gwlink" and not env_inserted:
                    out.append(GWLINK_LD_ENV)
                    env_inserted = True
                out.append(f"{key}={PRIVATE_HAPROXY}{value[len(SYSTEM_HAPROXY):]}")
                replaced.append(key)
                continue
        out.append(line)
    require(replaced == list(HAPROXY_DIRECTIVES), "expected exact 3 haproxy unit commands")
    if side == "gwlink":
        require(env_inserted, "failed to insert gwlink LD_LIBRARY_PATH")
    rewritten = ("\n".join(out) + "\n").encode("ascii")
    check_haproxy_unit(side, rewritten)
    return rewritten


def check_cert_units(service_raw, timer_raw):
    service_lines = check_ascii_lf(service_raw, "cert-check service").splitlines()
    timer_lines = check_ascii_lf(timer_raw, "cert-check timer").splitlines()
    require(f"ExecStart=/usr/bin/python3 -IB /{CERT_CHECK_DEST} %i" in service_lines,
            "cert-check service ExecStart mismatch")
    require("Unit=frontera-cert-check@%i.service" in timer_lines,
            "cert-check timer Unit mismatch")


def check_gateway_unit(service_raw):
    lines = check_ascii_lf(service_raw, "gateway service").splitlines()
    cfg = "/etc/frontera-v2/gateway/gateway.json"
    require(f"ExecStartPre=/{GATEWAY_DEST} -config {cfg}" in lines
            and f"ExecStart=/{GATEWAY_DEST} -config {cfg} -serve" in lines
            and f"ExecStartPost=/usr/bin/python3 -IB /{GATEWAY_READY_DEST} -config {cfg}" in lines,
            "gateway service commands mismatch")


def fsys_tarfile(deb_bytes):
    fd = os.memfd_create("frontera-deb", os.MFD_CLOEXEC)
    try:
        view = memoryview(deb_bytes)
        written = 0
        while written < len(view):
            written += os.write(fd, view[written:])
        os.lseek(fd, 0, os.SEEK_SET)
        result = subprocess.run(
            [DPKG_DEB, "--fsys-tarfile", f"/proc/self/fd/{fd}"],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=30,
            env={"LANG": "C", "LC_ALL": "C", "PATH": "/usr/bin:/bin"},
            pass_fds=(fd,),
        )
    finally:
        os.close(fd)
    require(result.returncode == 0, "dpkg-deb --fsys-tarfile failed")
    require(0 < len(result.stdout) <= MAX_ARTIFACT, "package filesystem tar exceeds size limit")
    return result.stdout


def normalize_tar_path(member):
    raw = member.name
    if raw in (".", "./"):
        require(member.isdir(), "invalid root tar entry")
        return ""
    name = raw[2:] if raw.startswith("./") else raw
    if member.isdir() and name.endswith("/"):
        name = name[:-1]
    require(name and not name.startswith("/") and not name.endswith("/")
            and "\\" not in name and "\x00" not in name,
            "unsafe tar member path")
    require(all(part not in ("", ".", "..") for part in name.split("/")),
            "non-canonical tar member path")
    return name


def extract_from_tar(tar_bytes, target_path, *, allow_sibling_symlink):
    with tarfile.open(fileobj=io.BytesIO(tar_bytes), mode="r:") as archive:
        members = {}
        for member in archive.getmembers():
            name = normalize_tar_path(member)
            if not name:
                continue
            require(name not in members, "duplicate tar member path")
            members[name] = member
        member = members.get(target_path)
        require(member is not None, f"missing {target_path} in package")
        if allow_sibling_symlink and member.issym():
            require(LIBLUA_LINK_RE.fullmatch(member.linkname) is not None,
                    "unexpected liblua symlink target")
            parent = target_path.rpartition("/")[0]
            member = members.get(f"{parent}/{member.linkname}")
            require(member is not None and member.isreg(),
                    "liblua symlink target must be a regular file")
        else:
            require(member.isreg(), f"{target_path} must be a regular file")
        require(0 < member.size <= MAX_ARTIFACT, "extracted member exceeds size limit")
        stream = archive.extractfile(member)
        require(stream is not None, "unable to read extracted member")
        with stream:
            data = stream.read(member.size + 1)
        require(len(data) == member.size, "extracted member size mismatch")
        return data


def extract_verified_deb(deb_path, deb_sha, target_path, member_sha, *,
                         allow_sibling_symlink, shared_elf):
    deb_bytes = load_regular_file(deb_path, MAX_ARTIFACT)
    require(digest(deb_bytes) == deb_sha, "vendor deb SHA-256 mismatch")
    tar_bytes = fsys_tarfile(deb_bytes)
    extracted = extract_from_tar(tar_bytes, target_path,
                                 allow_sibling_symlink=allow_sibling_symlink)
    require(digest(extracted) == member_sha, f"extracted {target_path} SHA-256 mismatch")
    check_elf(extracted, shared=shared_elf)
    return extracted


def manifest_bytes(side, payload):
    require(side in SIDES, "unsupported side")
    modes = SIDE_MODES[side]
    sources = FILE_SOURCES[side]
    files = [
        {"path": name, "mode": f"{modes[name]:04o}", "length": len(payload[name]),
         "sha256": digest(payload[name]), "source": sources[name]}
        for name in sorted(modes)
    ]
    inputs = {"kit.zip": KIT_SHA256, HAPROXY_DEB_NAME: HAPROXY_DEB_SHA256}
    if side == "gwlink":
        inputs[LIBLUA_DEB_NAME] = LIBLUA_DEB_SHA256
    manifest = {
        "arch": "amd64",
        "distro": "ubuntu-24.04",
        "files": files,
        "format": 1,
        "inputs": inputs,
        "side": side,
        "source_commit": KIT_GLOBALS["SOURCE_COMMIT"],
    }
    return (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode("ascii")


def encode_artifact(side, payload):
    require(side in SIDES, "unsupported side")
    modes = SIDE_MODES[side] | {MANIFEST: 0o644}
    require(set(payload) == set(modes), "artifact payload keys mismatch")
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_STORED, allowZip64=False) as archive:
        for name in sorted(modes):
            member = zipfile.ZipInfo(name, date_time=ZIP_DATE)
            member.create_system = 3
            member.external_attr = (stat.S_IFREG | modes[name]) << 16
            archive.writestr(member, payload[name])
    return buf.getvalue()


def decode_artifact(side, data, artifact_sha=None):
    require(side in SIDES, "unsupported side")
    require(0 < len(data) <= MAX_ARTIFACT, "artifact exceeds size limit")
    actual_sha = digest(data)
    if artifact_sha is not None:
        require(isinstance(artifact_sha, str) and KIT["SHA256"].fullmatch(artifact_sha) is not None
                and actual_sha == artifact_sha,
                "artifact SHA-256 mismatch")
    modes = SIDE_MODES[side] | {MANIFEST: 0o644}
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        require(archive.namelist() == sorted(modes) and not archive.comment,
                "unexpected, missing, duplicate or unordered artifact paths")
        payload = {}
        for member in archive.infolist():
            mode = modes[member.filename]
            limit = MAX_ARTIFACT if member.filename in BINARY_PATHS else MAX_TEXT
            require(member.create_system == 3
                    and member.external_attr == (stat.S_IFREG | mode) << 16
                    and member.compress_type == zipfile.ZIP_STORED and not member.flag_bits
                    and not member.extra and not member.comment and member.date_time == ZIP_DATE
                    and 0 < member.file_size <= limit and member.file_size == member.compress_size,
                    "unexpected artifact member metadata")
            payload[member.filename] = archive.read(member)
    require(payload[MANIFEST] == manifest_bytes(side, payload), "artifact manifest mismatch")
    require(digest(payload[HAPROXY_DEST]) == HAPROXY_BIN_SHA256, "unexpected haproxy SHA-256")
    check_elf(payload[HAPROXY_DEST], shared=False)
    check_haproxy_unit(side, payload[side_unit_dest(side)])
    check_cert_units(payload[CERT_SERVICE_DEST], payload[CERT_TIMER_DEST])
    check_utf8_text(payload[CERT_CHECK_DEST])
    if side == "gwlink":
        require(digest(payload[GATEWAY_DEST]) == KIT_GLOBALS["GATEWAY_SHA256"],
                "unexpected gateway SHA-256")
        KIT["check_gateway_elf"](payload[GATEWAY_DEST])
        require(digest(payload[LIBLUA_DEST]) == LIBLUA_SO_SHA256, "unexpected liblua5.4.so.0 SHA-256")
        check_elf(payload[LIBLUA_DEST], shared=True)
        check_gateway_unit(payload[GATEWAY_SERVICE_DEST])
        check_utf8_text(payload[GATEWAY_READY_DEST])
    require(data == encode_artifact(side, payload), "non-canonical artifact zip encoding")
    return actual_sha, payload


def check_kit_bytes(side, payload, kit_payload):
    require(side in SIDES, "unsupported side")
    for dest, src in SIDE_KIT_MAP[side].items():
        require(payload[dest] == kit_payload[src], f"artifact {dest} differs from kit")
    expected_unit = rewrite_haproxy_unit(side, kit_payload[side_unit_src(side)])
    require(payload[side_unit_dest(side)] == expected_unit, "side unit differs from kit")


def check_output_path(output):
    raw = os.fspath(output)
    require(raw and not raw.endswith(("/", os.sep)), "output path must be a file")
    path = Path(os.path.abspath(raw))
    require(path != Path("/") and path.name not in ("", ".", ".."), "invalid output path")
    parent = path.parent
    require(parent.resolve(strict=True) == parent, "output parent traverses a link")
    try:
        os.lstat(path)
    except FileNotFoundError:
        return path
    raise FileExistsError(f"output already exists: {path}")


def write_artifact(output, data):
    path = check_output_path(output)
    dir_flags = KIT["directory_flags"]()
    file_flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
    with open_fd(path.parent, dir_flags) as parent_fd:
        require(path.parent.resolve(strict=True) == path.parent, "output parent traverses a link")
        created_info = None
        with open_fd(path.name, file_flags, 0o644, parent=parent_fd) as fd:
            try:
                created_info = os.fstat(fd)
                with os.fdopen(os.dup(fd), "wb") as stream:
                    stream.write(data)
            except BaseException:
                if created_info is not None:
                    try:
                        now = os.stat(path.name, dir_fd=parent_fd, follow_symlinks=False)
                        if (now.st_dev, now.st_ino) == (created_info.st_dev, created_info.st_ino):
                            os.unlink(path.name, dir_fd=parent_fd)
                    except OSError:
                        pass
                raise


def build(side, kit_path, haproxy_deb, liblua_deb, output):
    check_runtime()
    require(side in SIDES, "unsupported side")
    if side == "gwlink":
        require(liblua_deb is not None, "gwlink requires --liblua-deb")
    else:
        require(liblua_deb is None, "mplink refuses --liblua-deb")
    check_output_path(output)
    kit_payload = KIT["load_package"](kit_path, KIT_SHA256)
    haproxy_bytes = extract_verified_deb(
        haproxy_deb, HAPROXY_DEB_SHA256, "usr/sbin/haproxy", HAPROXY_BIN_SHA256,
        allow_sibling_symlink=False, shared_elf=False,
    )
    payload = {dest: kit_payload[src] for dest, src in SIDE_KIT_MAP[side].items()}
    payload[side_unit_dest(side)] = rewrite_haproxy_unit(side, kit_payload[side_unit_src(side)])
    payload[HAPROXY_DEST] = haproxy_bytes
    if side == "gwlink":
        payload[LIBLUA_DEST] = extract_verified_deb(
            liblua_deb, LIBLUA_DEB_SHA256, LIBLUA_TAR_PATH, LIBLUA_SO_SHA256,
            allow_sibling_symlink=True, shared_elf=True,
        )
    payload[MANIFEST] = manifest_bytes(side, payload)
    artifact = encode_artifact(side, payload)
    require(len(artifact) <= MAX_ARTIFACT, "artifact exceeds size limit")
    artifact_sha = digest(artifact)
    _, decoded = decode_artifact(side, artifact, artifact_sha)
    check_kit_bytes(side, decoded, kit_payload)
    write_artifact(output, artifact)
    return artifact_sha


def verify(side, artifact_path, artifact_sha, kit_path):
    check_runtime()
    require(side in SIDES, "unsupported side")
    require(isinstance(artifact_sha, str) and bool(artifact_sha.strip()),
            "verify requires --artifact-sha256")
    require(kit_path is not None and isinstance(kit_path, (str, os.PathLike)),
            "verify requires --kit")
    kit_raw = os.fspath(kit_path)
    require(isinstance(kit_raw, str) and bool(kit_raw), "verify requires --kit")
    require(not kit_raw.endswith(("/", os.sep)), "package must be a regular file")
    require(KIT["SHA256"].fullmatch(artifact_sha) is not None, "artifact SHA-256 mismatch")
    kit_payload = KIT["load_package"](kit_path, KIT_SHA256)
    data = load_regular_file(artifact_path, MAX_ARTIFACT)
    actual_sha, payload = decode_artifact(side, data, artifact_sha)
    check_kit_bytes(side, payload, kit_payload)
    return actual_sha, payload


def nonempty_path(raw):
    if not raw:
        raise argparse.ArgumentTypeError("path must not be empty")
    return Path(raw)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="action", required=True)

    p_build = sub.add_parser("build", help="build and verify a per-side program artifact zip")
    p_build.add_argument("--side", choices=SIDES, required=True)
    p_build.add_argument("--kit", type=Path, required=True)
    p_build.add_argument("--haproxy-deb", type=Path, required=True)
    p_build.add_argument("--liblua-deb", type=Path, default=None)
    p_build.add_argument("--output", type=Path, required=True)

    p_verify = sub.add_parser("verify", help="strictly verify a per-side program artifact zip")
    p_verify.add_argument("--side", choices=SIDES, required=True)
    p_verify.add_argument("--artifact", type=Path, required=True)
    p_verify.add_argument("--artifact-sha256", required=True)
    p_verify.add_argument("--kit", type=nonempty_path, required=True)

    args = parser.parse_args(argv)
    try:
        if args.action == "build":
            artifact_sha = build(args.side, args.kit, args.haproxy_deb, args.liblua_deb, args.output)
            print(f"side {args.side}")
            print(f"source_commit {KIT_GLOBALS['SOURCE_COMMIT']}")
            print(f"kit_sha256 {KIT_SHA256}")
            print(f"artifact_sha256 {artifact_sha}")
        else:
            artifact_sha, _ = verify(args.side, args.artifact, args.artifact_sha256, args.kit)
            print(f"verified {args.side} {artifact_sha}")
    except (KitError, OSError, ValueError, KeyError, subprocess.SubprocessError,
            tarfile.TarError, zipfile.BadZipFile) as exc:
        parser.exit(1, f"frontera staff v2 site {args.action}: {exc}\n")


if __name__ == "__main__":
    main()
