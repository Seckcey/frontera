"""Stage or verify the pinned Frontera gateway review bundle on Linux."""

import argparse
import ctypes
import errno
import hashlib
import json
import os
import re
import stat
import struct
import sys
import tarfile
import zlib
from contextlib import ExitStack


MIB = 1024 * 1024
BLOCK = 512
FILES = {
    "frontera": (0o700, 16 * MIB),
    "web/dist/managed.js": (0o600, MIB),
    "web/dist/managed-relay.js": (0o600, MIB),
    "web/dist/managed.css": (0o600, MIB),
}
MAX_ARCHIVE = 20 * MIB
MAX_TAR = sum(limit for _, limit in FILES.values()) + 10 * BLOCK + tarfile.RECORDSIZE
GZIP_HEADER = bytes.fromhex("1f8b0800000000000203")
ARCHIVE_NAME = re.compile(r"frontera-gateway-linux-amd64-review-([a-f0-9]{40})\.tar\.gz")
SHA256 = re.compile(r"[a-f0-9]{64}")


class PreparationError(Exception):
    """An error whose message can be printed without exposing paths or data."""


def require(condition, message):
    if not condition:
        raise PreparationError(message)


def read_release(snapshot, pin):
    """Check the pin before decoding the bounded immutable archive snapshot."""
    require(SHA256.fullmatch(pin), "expected a lowercase SHA-256 pin")
    require(0 < len(snapshot) <= MAX_ARCHIVE, "archive size is outside the review limit")
    require(hashlib.sha256(snapshot).hexdigest() == pin, "archive SHA-256 does not match the pin")
    require(snapshot.startswith(GZIP_HEADER), "archive is not the reviewed gzip format")
    decoder = zlib.decompressobj(16 + zlib.MAX_WBITS)
    try:
        data = decoder.decompress(snapshot, MAX_TAR + 1)
    except zlib.error:
        raise PreparationError("invalid gzip archive") from None
    require(
        len(data) <= MAX_TAR and decoder.eof and not decoder.unused_data and not decoder.unconsumed_tail,
        "gzip archive is incomplete, oversized, or has extra data",
    )
    require(len(data) % BLOCK == 0, "invalid USTAR block length")
    payload = memoryview(data)
    files = {}
    offset = 0
    for _ in FILES:
        header = data[offset : offset + BLOCK]
        try:
            member = tarfile.TarInfo.frombuf(header, encoding="ascii", errors="strict")
        except (tarfile.HeaderError, UnicodeError):
            raise PreparationError("invalid USTAR member header") from None
        require(member.name in FILES and member.name not in files, "unexpected or duplicate archive member")
        mode, limit = FILES[member.name]
        require(0 < member.size <= limit, "archive member size is outside the review limit")
        # GNU tar's reviewed record contains only the name, size and mode.
        # Comparing all header bytes also rejects aliases and extension records.
        expected = tarfile.TarInfo(member.name)
        expected.mode, expected.size = mode, member.size
        require(header == expected.tobuf(tarfile.USTAR_FORMAT, "ascii", "strict"), "unexpected USTAR metadata")
        start = offset + BLOCK
        end = start + member.size
        offset = (end + BLOCK - 1) // BLOCK * BLOCK
        require(offset <= len(data) and not any(payload[end:offset]), "invalid archive member padding")
        files[member.name] = payload[start:end]
    require(
        2 * BLOCK <= len(data) - offset <= tarfile.RECORDSIZE + BLOCK and not any(payload[offset:]),
        "invalid USTAR terminator or extra archive data",
    )
    require_linux_amd64(files["frontera"])
    return files


def require_linux_amd64(image):
    invalid = "gateway is not a Linux amd64 executable"
    require(len(image) >= 64 and image[:7] == b"\x7fELF\x02\x01\x01" and image[7] in (0, 3), invalid)
    kind, machine, version, entry, phoff = struct.unpack_from("<HHIQQ", image, 16)
    ehsize, phsize, phnum = struct.unpack_from("<HHH", image, 52)
    require(
        kind in (2, 3) and machine == 62 and version == 1 and entry != 0 and
        ehsize == 64 and phsize == 56 and 0 < phnum < 65535 and 64 <= phoff <= len(image) - phsize * phnum,
        invalid,
    )


def path_parts(path):
    parts = path[1:].split("/")
    require(
        path.startswith("/") and all(part not in ("", ".", "..") for part in parts)
        and not any(ord(char) < 32 or ord(char) == 127 for char in path),
        "expected an absolute path without aliases or traversal",
    )
    return parts


def hold(stack, fd):
    stack.callback(os.close, fd)
    return fd


def open_dir(stack, name, parent=None):
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    return hold(stack, os.open(name, flags, dir_fd=parent))


def inode(info):
    return info.st_dev, info.st_ino


def at(parent, name):
    return os.stat(name, dir_fd=parent, follow_symlinks=False)


def require_same_entry(parent, name, fd):
    require(inode(at(parent, name)) == inode(os.fstat(fd)), "a path changed during inspection or staging")


def open_parent(stack, parts, private=False):
    root = open_dir(stack, "/")
    current = root
    parents = []
    uid = os.geteuid()

    def require_trusted(fd):
        info = os.fstat(fd)
        require(
            info.st_uid in (0, uid) and (not info.st_mode & 0o022 or info.st_mode & stat.S_ISVTX),
            "unsafe ancestor directory",
        )

    require_trusted(root)
    for part in parts[:-1]:
        child = open_dir(stack, part, current)
        require_trusted(child)
        parents.append((current, part, child))
        current = child

    def check():
        require_trusted(root)
        for parent, name, fd in parents:
            require_same_entry(parent, name, fd)
            require_trusted(fd)
        if private:
            info = os.fstat(current)
            require(info.st_uid == uid and not info.st_mode & 0o7077, "destination parent must be owner-only")

    check()
    return current, check


def read_fd(fd, limit):
    with os.fdopen(os.dup(fd), "rb") as stream:
        return stream.read(limit + 1)


def file_state(info):
    return inode(info), info.st_mode, info.st_uid, info.st_nlink, info.st_size, info.st_mtime_ns, info.st_ctime_ns


def load_archive(parts, pin):
    match = ARCHIVE_NAME.fullmatch(parts[-1])
    require(match, "unexpected gateway archive filename")
    with ExitStack() as stack:
        parent, check = open_parent(stack, parts)
        fd = hold(stack, os.open(parts[-1], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent))
        info = os.fstat(fd)
        require(
            stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and 0 < info.st_size <= MAX_ARCHIVE,
            "expected an ordinary bounded archive",
        )
        snapshot = read_fd(fd, MAX_ARCHIVE)
        require(file_state(info) == file_state(os.fstat(fd)), "archive changed during inspection")
        require_same_entry(parent, parts[-1], fd)
        check()
    return match.group(1), read_release(snapshot, pin)


def verify_tree(stack, root, files):
    web = open_dir(stack, "web", root)
    dist = open_dir(stack, "dist", web)
    directories = {
        "": (root, {"frontera", "web"}),
        "web": (web, {"dist"}),
        "web/dist": (dist, {path.rsplit("/", 1)[1] for path in FILES if "/" in path}),
    }
    uid = os.geteuid()
    checked = []

    def check_directories():
        require_same_entry(root, "web", web)
        require_same_entry(web, "dist", dist)
        for directory, expected in directories.values():
            info = os.fstat(directory)
            require(info.st_uid == uid and stat.S_IMODE(info.st_mode) == 0o700, "prepared directory has unsafe ownership or mode")
            # Each scan starts at offset zero without changing a held descriptor.
            with ExitStack() as scan:
                scanning = open_dir(scan, ".", directory)
                with os.scandir(scanning) as entries:
                    names = set()
                    for entry in entries:
                        require(entry.name in expected, "prepared tree contains unexpected entries")
                        names.add(entry.name)
            require(names == expected, "prepared tree is incomplete")

    check_directories()
    for path, data in files.items():
        folder, _, name = path.rpartition("/")
        directory, _ = directories[folder]
        fd = hold(stack, os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory))
        info = os.fstat(fd)
        require(
            stat.S_ISREG(info.st_mode) and info.st_uid == uid and info.st_nlink == 1
            and stat.S_IMODE(info.st_mode) == FILES[path][0] and info.st_size == len(data),
            "prepared file type, owner, mode, or size differs",
        )
        require(read_fd(fd, len(data)) == data, "prepared file bytes differ from the pinned archive")
        checked.append((directory, name, fd, file_state(info)))

    def check():
        check_directories()
        for directory, name, fd, original in checked:
            require_same_entry(directory, name, fd)
            require(file_state(os.fstat(fd)) == original, "prepared file changed during verification")

    check()
    return check


def publish_directory(parent, temporary, destination):
    # POSIX rename alone can replace an existing empty directory.
    try:
        rename = ctypes.CDLL(None, use_errno=True).renameat2
    except AttributeError:
        raise PreparationError("atomic no-overwrite staging is unavailable") from None
    rename.argtypes = (ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint)
    rename.restype = ctypes.c_int
    if rename(parent, os.fsencode(temporary), parent, os.fsencode(destination), 1) != 0:
        code = ctypes.get_errno()
        if code in (errno.EEXIST, errno.ENOTEMPTY):
            raise PreparationError("destination already exists")
        raise PreparationError("could not publish a fresh destination atomically")


def stage(stack, parent, destination, files, check_parent):
    try:
        at(parent, destination)
    except FileNotFoundError:
        pass
    else:
        raise PreparationError("destination already exists")
    created = []
    previous_mask = os.umask(0o077)

    def make_dir(directory, name):
        os.mkdir(name, 0o700, dir_fd=directory)
        created.append((directory, name, inode(at(directory, name)), True))
        return open_dir(stack, name, directory)

    try:
        temporary = ".frontera-stage-" + os.urandom(12).hex()
        root = make_dir(parent, temporary)
        web = make_dir(root, "web")
        dist = make_dir(web, "dist")
        for path, data in files.items():
            folder, _, name = path.rpartition("/")
            directory = dist if folder else root
            fd = hold(stack, os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=directory))
            created.append((directory, name, inode(os.fstat(fd)), False))
            while data:
                written = os.write(fd, data)
                require(written > 0, "could not finish the staged file")
                data = data[written:]
            os.fchmod(fd, FILES[path][0])
            os.fsync(fd)
        for directory in (dist, web, root):
            os.fsync(directory)
        check_tree = verify_tree(stack, root, files)
        check_parent()
        require_same_entry(parent, temporary, root)
        publish_directory(parent, temporary, destination)
        created.clear()
        os.fsync(parent)
        require_same_entry(parent, destination, root)
        check_tree()
        check_parent()
    finally:
        os.umask(previous_mask)
        # No recursive deletion, including on races or partial filesystem errors.
        for directory, name, owned, is_dir in reversed(created):
            try:
                if inode(at(directory, name)) == owned:
                    if is_dir:
                        os.rmdir(name, dir_fd=directory)
                    else:
                        os.unlink(name, dir_fd=directory)
            except OSError:
                pass


class ArgumentParser(argparse.ArgumentParser):
    def error(self, _message):
        self.exit(2, "frontera-gateway: invalid arguments (see --help)\n")


def main(argv=None):
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("stage", "verify"))
    parser.add_argument("--archive", required=True)
    parser.add_argument("--sha256", required=True)
    parser.add_argument("--destination", required=True)
    args = parser.parse_args(argv)
    try:
        require(sys.platform.startswith("linux"), "gateway staging and verification require Linux")
        require(os.geteuid() != 0, "run as the non-root gateway owner")
        require(SHA256.fullmatch(args.sha256), "expected a lowercase SHA-256 pin")
        archive_parts = path_parts(args.archive)
        destination_parts = path_parts(args.destination)
        source, files = load_archive(archive_parts, args.sha256)
        with ExitStack() as stack:
            parent, check_parent = open_parent(stack, destination_parts, private=True)
            destination = destination_parts[-1]
            if args.action == "stage":
                stage(stack, parent, destination, files, check_parent)
            else:
                root = open_dir(stack, destination, parent)
                verify_tree(stack, root, files)
                require_same_entry(parent, destination, root)
                check_parent()
    except PreparationError as error:
        print(f"frontera-gateway: {error}", file=sys.stderr)
        return 1
    except (OSError, ValueError):
        print("frontera-gateway: could not safely read or prepare the specified paths", file=sys.stderr)
        return 1
    print(json.dumps({
        "action": args.action, "source_label": source, "archive_sha256": args.sha256,
        "file_count": len(files), "status": "prepared" if args.action == "stage" else "prepared-verified",
        "activation": "not-attempted",
    }, separators=(",", ":")))
    return 0


if __name__ == "__main__":
    sys.exit(main())
