"""Stage the pinned Frontera staff v2 package as an unprivileged user."""

import argparse
from contextlib import contextmanager, ExitStack
import hashlib
import io
import json
import os
from pathlib import Path
import platform
import re
import secrets
import signal
import stat
import struct
import subprocess
import tempfile
import zipfile


SOURCE_COMMIT = "9d85816b551ad9deed426592aaeb96dcdaef1afa"
GATEWAY_SHA256 = "6637f3b0ee0a7c30877001f858f5ec597a1d9e80bbc758965d226b2c8245eab1"
GATEWAY = "bin/frontera-gateway"
MANIFEST = "manifest.json"
MODES = {
    GATEWAY: 0o700,
    "deploy/links/apache-v2.conf.in": 0o600,
    "deploy/links/check_staff_identity.py": 0o600,
    "deploy/links/gateway-v2.cfg.in": 0o600,
    "deploy/links/milepost-v2.cfg.in": 0o600,
    "deploy/links/render_staff_v2.py": 0o600,
    "deploy/systemd/check_gateway_ready.py": 0o600,
    "deploy/systemd/frontera-cert-check@.service": 0o600,
    "deploy/systemd/frontera-cert-check@.timer": 0o600,
    "deploy/systemd/frontera-gateway.service": 0o600,
    "deploy/systemd/frontera-gwlink.service": 0o600,
    "deploy/systemd/frontera-mplink.service": 0o600,
}
MAX_PACKAGE = 64 * 1024 * 1024
ZIP_DATE = (1980, 1, 1, 0, 0, 0)
SHA256 = re.compile(r"[a-f0-9]{64}")
STAGE_NAME = re.compile(r"frontera-staff-v2-[a-z0-9][a-z0-9-]{0,39}")


class KitError(Exception):
    pass


def require(condition, message):
    if not condition:
        raise KitError(message)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def manifest_bytes(payload):
    files = [
        {"path": name, "mode": f"{MODES[name]:04o}", "length": len(payload[name]),
         "sha256": digest(payload[name])}
        for name in sorted(MODES)
    ]
    manifest = {"format": 1, "source_commit": SOURCE_COMMIT, "files": files}
    return (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode("ascii")


def check_gateway_elf(data):
    require(len(data) >= 64 and data[:7] == b"\x7fELF\x02\x01\x01",
            "gateway must be a Linux amd64 ELF executable")
    kind, arch = struct.unpack_from("<HH", data, 16)
    offset = struct.unpack_from("<Q", data, 32)[0]
    entry_size, count = struct.unpack_from("<HH", data, 54)
    require(kind in (2, 3) and arch == 62 and entry_size == 56 and 0 < count < 64
            and 64 <= offset <= len(data) - entry_size * count,
            "gateway has unexpected ELF headers")
    kinds = {struct.unpack_from("<I", data, offset + index * entry_size)[0] for index in range(count)}
    require(1 in kinds and not (kinds & {2, 3}), "gateway must be statically linked")


@contextmanager
def open_fd(path, flags, mode=0o600, *, parent=None):
    descriptor = os.open(path, flags, mode, dir_fd=parent)
    try:
        yield descriptor
    finally:
        os.close(descriptor)


def read_bytes(descriptor, limit):
    require(os.fstat(descriptor).st_size <= limit, "file exceeds size limit")
    with os.fdopen(os.dup(descriptor), "rb") as stream:
        data = stream.read(limit + 1)
    require(len(data) <= limit, "file exceeds size limit")
    return data


def decode_package(data, package_sha):
    require(SHA256.fullmatch(package_sha) is not None and digest(data) == package_sha,
            "package SHA-256 mismatch")
    modes = MODES | {MANIFEST: 0o600}
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        require(archive.namelist() == sorted(modes) and not archive.comment,
                "unexpected, missing, duplicate or unordered package paths")
        payload = {}
        for member in archive.infolist():
            mode = modes[member.filename]
            limit = MAX_PACKAGE if member.filename == GATEWAY else 256 * 1024
            require(member.create_system == 3
                    and member.external_attr == (stat.S_IFREG | mode) << 16
                    and member.compress_type == zipfile.ZIP_STORED and not member.flag_bits
                    and not member.extra and not member.comment and member.date_time == ZIP_DATE
                    and 0 < member.file_size <= limit and member.file_size == member.compress_size,
                    "unexpected package member metadata")
            payload[member.filename] = archive.read(member)
    require(payload[MANIFEST] == manifest_bytes(payload), "package manifest mismatch")
    require(digest(payload[GATEWAY]) == GATEWAY_SHA256, "unexpected gateway SHA-256")
    check_gateway_elf(payload[GATEWAY])
    return payload


def load_package(path, package_sha):
    path = Path(os.path.abspath(path))
    require(path.resolve(strict=True) == path, "package path traverses a link")
    with open_fd(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK) as descriptor:
        info = os.fstat(descriptor)
        require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1, "package must be a regular file")
        data = read_bytes(descriptor, MAX_PACKAGE)
    return decode_package(data, package_sha)


def check_host():
    require(platform.system() == "Linux" and platform.machine() == "x86_64",
            "Linux x86_64 is required")
    require(platform.node() == "frontera-01", "expected hostname frontera-01")
    require(os.getuid() > 0 and os.getuid() == os.geteuid(), "unprivileged account required")


def directory_flags():
    return os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW


@contextmanager
def home_directory():
    import pwd

    user_id = os.getuid()
    configured = pwd.getpwuid(user_id).pw_dir
    home = Path(configured)
    require(home.is_absolute() and home != Path("/") and str(home) == configured
            and ".." not in home.parts, "account home must be a canonical absolute path")
    with ExitStack() as descriptors:
        directory = descriptors.enter_context(open_fd("/", directory_flags()))
        for part in home.parts[1:]:
            directory = descriptors.enter_context(open_fd(part, directory_flags(), parent=directory))
            info = os.fstat(directory)
            require(info.st_uid in (0, user_id) and not (info.st_mode & 0o022),
                    "account home has an unsafe ancestor")
        require(os.fstat(directory).st_uid == user_id, "account does not own its home")
        yield home, directory


def tree_files(payload):
    files = {}
    for name in payload:
        parent, _, leaf = name.rpartition("/")
        files.setdefault(parent, {})[leaf] = name
        while parent:
            parent, _, directory = parent.rpartition("/")
            files.setdefault(parent, {})[directory] = None
    return files


def checked_dir(descriptor):
    info = os.fstat(descriptor)
    require(info.st_uid == os.getuid() and stat.S_IMODE(info.st_mode) == 0o700,
            "stage directory ownership or mode differs")
    return info


def unchanged(parent, name, before):
    now = os.stat(name, dir_fd=parent, follow_symlinks=False)
    require((now.st_dev, now.st_ino, now.st_mode, now.st_uid)
            == (before.st_dev, before.st_ino, before.st_mode, before.st_uid),
            "stage entry changed during operation")
    if not stat.S_ISDIR(now.st_mode):
        require((now.st_size, now.st_mtime_ns, now.st_ctime_ns, now.st_nlink)
                == (before.st_size, before.st_mtime_ns, before.st_ctime_ns, before.st_nlink),
                "stage file changed during operation")


def verify_tree(descriptors, directory, path, layout, payload, checked):
    checked_dir(directory)
    entries = layout[path]
    require(set(os.listdir(directory)) == set(entries), "stage has missing or unexpected entries")
    for leaf, name in sorted(entries.items()):
        if name is None:
            child = descriptors.enter_context(open_fd(leaf, directory_flags(), parent=directory))
            verify_tree(descriptors, child, f"{path}/{leaf}".lstrip("/"), layout, payload, checked)
            checked.append((directory, leaf, os.fstat(child), None))
        else:
            item = descriptors.enter_context(open_fd(leaf, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK,
                                                     parent=directory))
            before = os.fstat(item)
            mode = MODES.get(name, 0o600)
            require(stat.S_ISREG(before.st_mode) and before.st_uid == os.getuid()
                    and before.st_nlink == 1 and stat.S_IMODE(before.st_mode) == mode
                    and before.st_size == len(payload[name]), "stage file metadata differs")
            require(read_bytes(item, before.st_size) == payload[name], "stage file contents differ")
            unchanged(directory, leaf, before)
            checked.append((directory, leaf, before, name, item))


def remove_owned(entries):
    for parent, leaf, info, *_ in entries:
        unchanged(parent, leaf, info)
    for parent, leaf, info, *_ in entries:
        unchanged(parent, leaf, info)
        if stat.S_ISDIR(info.st_mode):
            os.rmdir(leaf, dir_fd=parent)
        else:
            os.unlink(leaf, dir_fd=parent)


def write_owned(directory, leaf, data, mode, created):
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
    with open_fd(leaf, flags, mode, parent=directory) as descriptor:
        try:
            os.fchmod(descriptor, mode)
            with os.fdopen(os.dup(descriptor), "wb") as stream:
                stream.write(data)
        finally:
            created.append((directory, leaf, os.fstat(descriptor)))


def create_tree(descriptors, directory, path, layout, payload, created):
    for leaf, name in sorted(layout[path].items()):
        if name is None:
            os.mkdir(leaf, 0o700, dir_fd=directory)
            entry = (directory, leaf, os.stat(leaf, dir_fd=directory, follow_symlinks=False))
            try:
                child = descriptors.enter_context(open_fd(leaf, directory_flags(), parent=directory))
                create_tree(descriptors, child, f"{path}/{leaf}".lstrip("/"), layout, payload, created)
            finally:
                created.append(entry)
        else:
            write_owned(directory, leaf, payload[name], MODES.get(name, 0o600), created)


def smoke(gateway_fd, home):
    with ExitStack() as cleanup:
        root = Path(tempfile.mkdtemp(prefix=".frontera-smoke-", dir=home))
        cleanup.callback(root.rmdir)
        secret_file = root / "secret"
        secret = secrets.token_hex(32)
        while secret == "0" * 64:
            secret = secrets.token_hex(32)
        config = {
            "admin_listen": "127.0.0.1:45101",
            "viewer_listen": "127.0.0.1:45102",
            "host_listen": "127.0.0.1:45103",
            "viewer_origin": "https://127.0.0.1:45104",
            "host_socket_target": "wss://127.0.0.1:45105",
            "secret_file": str(secret_file),
            "tenant_id": 1, "client_id": 2, "agent_id": 3, "staff_user_id": 4,
        }
        config_file = root / "gateway.json"
        invalid_file = root / "invalid.json"
        for filename, data in ((secret_file, secret), (config_file, json.dumps(config)),
                               (invalid_file, json.dumps(config | {"tenant_id": 0}))):
            with open_fd(filename, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW) as descriptor:
                cleanup.callback(filename.unlink)
                with os.fdopen(os.dup(descriptor), "w", encoding="ascii") as stream:
                    stream.write(data)
        for filename, expected in ((config_file, 0), (invalid_file, 1)):
            result = subprocess.run(
                [f"/proc/self/fd/{gateway_fd}", "-config", str(filename)],
                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                timeout=10, env={"LANG": "C", "PATH": "/usr/bin:/bin"}, pass_fds=(gateway_fd,),
            )
            require(result.returncode == expected, "gateway configuration smoke check failed")


def verify_stage(descriptors, parent, target, name, layout, payload):
    checked = []
    verify_tree(descriptors, target, "", layout, payload, checked)
    checked.append((parent, name, os.fstat(target), None))
    for directory, leaf, entry, *_ in checked:
        unchanged(directory, leaf, entry)
    return checked


def run(action, name, package, package_sha):
    check_host()
    import fcntl

    require(STAGE_NAME.fullmatch(name) is not None, "invalid stage directory name")
    payload = load_package(package, package_sha)
    layout = tree_files(payload)
    with home_directory() as (home, parent), ExitStack() as descriptors:
        created = []
        if action == "stage":
            os.mkdir(name, 0o700, dir_fd=parent)
            created.append((parent, name, os.stat(name, dir_fd=parent, follow_symlinks=False)))
        try:
            target = descriptors.enter_context(open_fd(name, directory_flags(), parent=parent))
            fcntl.flock(target, fcntl.LOCK_EX | fcntl.LOCK_NB)
            checked_dir(target)
            if action == "stage":
                create_tree(descriptors, target, "", layout, payload, created)
            checked = verify_stage(descriptors, parent, target, name, layout, payload)
            if action == "stage":
                gateway_fd = next(entry[4] for entry in checked if entry[3] == GATEWAY)
                smoke(gateway_fd, home)
                verify_stage(descriptors, parent, target, name, layout, payload)
            elif action == "rollback":
                remove_owned(checked)
        except BaseException:
            if created:
                remove_owned(created[1:] + created[:1])
            raise
    return home / name


def interrupted(_signum, _frame):
    raise InterruptedError("interrupted")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("stage", "verify", "rollback"))
    parser.add_argument("--package", type=Path, required=True)
    parser.add_argument("--package-sha256", required=True)
    parser.add_argument("--name", required=True)
    args = parser.parse_args()
    try:
        signal.signal(signal.SIGTERM, interrupted)
        path = run(args.action, args.name, args.package, args.package_sha256)
    except (KitError, OSError, RuntimeError, subprocess.TimeoutExpired, zipfile.BadZipFile, KeyboardInterrupt) as exc:
        parser.exit(1, f"frontera staff v2 {args.action}: {exc}\n")
    print(f"{args.action} complete for {SOURCE_COMMIT} at {path}")


if __name__ == "__main__":
    main()
