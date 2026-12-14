#!/usr/bin/python3 -IB
"""Bounded local loopback readiness check for frontera-gateway."""

from __future__ import annotations

import http.client
import json
import math
import os
from pathlib import Path
import re
import socket
import stat
import sys
import time
from typing import Any

DEFAULT_CONFIG_PATH = "/etc/frontera-v2/gateway/gateway.json"
READYZ_PATH = "/readyz"
EXPECTED_STATUS = 200
EXPECTED_CONTENT_TYPE = "application/json"
EXPECTED_BODY = b'{"ok":true}'

MIN_UNPRIVILEGED_PORT = 1024
MAX_PORT = 65535

MAX_CONFIG_BYTES = 8 * 1024
MAX_RESPONSE_BYTES = 64

DEFAULT_DEADLINE_SECONDS = 5.0
MAX_DEADLINE_SECONDS = 10.0
MAX_ATTEMPT_TIMEOUT_SECONDS = 1.0
POLL_INTERVAL_SECONDS = 0.05

ALLOWED_CONFIG_MODES = frozenset({0o400, 0o600})
GENERIC_FAILURE_MESSAGE = "gateway readiness check failed\n"

_PORT_RE = re.compile(r"^[1-9][0-9]{3,4}$")


class ReadinessError(Exception):
    """Internal readiness check failure; never exposed verbatim on stderr."""


def _current_uids() -> tuple[int, int] | None:
    if hasattr(os, "getuid") and hasattr(os, "geteuid"):
        return (os.getuid(), os.geteuid())
    return None


def _validate_canonical_no_symlink_path(raw_path: str) -> None:
    if not isinstance(raw_path, str) or not raw_path:
        raise ReadinessError("empty config path")
    if "\x00" in raw_path or raw_path.strip() != raw_path:
        raise ReadinessError("malformed config path")
    if not os.path.isabs(raw_path):
        raise ReadinessError("config path must be absolute")
    if raw_path.endswith(("/", "\\")):
        raise ReadinessError("config path must not end with separator")
    if "//" in raw_path or "\\\\" in raw_path:
        raise ReadinessError("duplicate path separators")

    raw_segments = [seg for seg in re.split(r"[\\/]", raw_path) if seg]
    if any(seg in (".", "..") for seg in raw_segments):
        raise ReadinessError("relative segment in config path")

    if os.path.normpath(raw_path) != raw_path:
        raise ReadinessError("non-canonical config path")

    target = Path(raw_path)
    parts = target.parts
    if len(parts) < 2:
        raise ReadinessError("invalid config file location")

    current = Path(parts[0])
    try:
        root_stat = os.lstat(current)
    except OSError as exc:
        raise ReadinessError("unable to stat root component") from exc
    if stat.S_ISLNK(root_stat.st_mode) or not stat.S_ISDIR(root_stat.st_mode):
        raise ReadinessError("invalid root component")

    for part in parts[1:-1]:
        current = current / part
        try:
            st = os.lstat(current)
        except OSError as exc:
            raise ReadinessError("unable to stat parent component") from exc
        if stat.S_ISLNK(st.st_mode):
            raise ReadinessError("symlink directory component")
        if not stat.S_ISDIR(st.st_mode):
            raise ReadinessError("non-directory parent component")

    final_path = current / parts[-1]
    try:
        final_stat = os.lstat(final_path)
    except OSError as exc:
        raise ReadinessError("unable to stat config path") from exc
    if stat.S_ISLNK(final_stat.st_mode):
        raise ReadinessError("config file is a symlink")
    if not stat.S_ISREG(final_stat.st_mode):
        raise ReadinessError("config path is not a regular file")

    if os.path.realpath(raw_path) != raw_path:
        raise ReadinessError("realpath mismatch")


def _verify_owner_and_mode(
    st: os.stat_result,
    uids: tuple[int, int] | None = None,
) -> None:
    effective_uids = _current_uids() if uids is None else uids
    if effective_uids is not None:
        ruid, euid = effective_uids
        if ruid <= 0 or euid <= 0 or ruid != euid:
            raise ReadinessError("process must run as non-root static user")
        if st.st_uid <= 0 or st.st_uid != euid:
            raise ReadinessError("config owner must match non-root service uid")
        mode = stat.S_IMODE(st.st_mode)
        if mode not in ALLOWED_CONFIG_MODES:
            raise ReadinessError("config permissions must be 0400 or 0600")


def _read_protected_config_bytes(config_path: str) -> bytes:
    _validate_canonical_no_symlink_path(config_path)

    flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_BINARY", 0)
    )
    try:
        fd = os.open(config_path, flags)
    except OSError as exc:
        raise ReadinessError("unable to open config") from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
            raise ReadinessError("config must have one link to a regular file")
        _verify_owner_and_mode(st)
        if st.st_size <= 0 or st.st_size > MAX_CONFIG_BYTES:
            raise ReadinessError("invalid config size")

        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(fd, 8192)
            if not chunk:
                break
            total += len(chunk)
            if total > MAX_CONFIG_BYTES:
                raise ReadinessError("config exceeds size bound")
            chunks.append(chunk)
        raw = b"".join(chunks)
        if len(raw) != st.st_size:
            raise ReadinessError("concurrent config size change")
    except ReadinessError:
        raise
    except OSError as exc:
        raise ReadinessError("error reading config") from exc
    finally:
        os.close(fd)

    if raw.startswith(b"\xef\xbb\xbf") or b"\x00" in raw:
        raise ReadinessError("invalid config encoding markers")
    return raw


def _strict_object_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for key, value in pairs:
        if not isinstance(key, str) or key in obj:
            raise ReadinessError("duplicate JSON key refused")
        obj[key] = value
    return obj


def _reject_json_constants(_token: str) -> Any:
    raise ReadinessError("non-finite JSON constant refused")


def parse_admin_listen(value: Any) -> tuple[str, int]:
    if not isinstance(value, str):
        raise ReadinessError("admin_listen must be a string")
    host, _, port_str = value.partition(":")
    if host != "127.0.0.1" or not _PORT_RE.fullmatch(port_str):
        raise ReadinessError("admin_listen must use canonical 127.0.0.1:port")
    port = int(port_str)
    if port < MIN_UNPRIVILEGED_PORT or port > MAX_PORT:
        raise ReadinessError("admin_listen port must be in 1024..65535")
    return host, port


def parse_and_validate_config(raw: bytes) -> tuple[str, int]:
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ReadinessError("config is not valid UTF-8") from exc

    try:
        parsed = json.loads(
            text,
            object_pairs_hook=_strict_object_pairs,
            parse_constant=_reject_json_constants,
        )
    except ReadinessError:
        raise
    except Exception as exc:
        raise ReadinessError("invalid config JSON") from exc

    if not isinstance(parsed, dict):
        raise ReadinessError("top-level config must be a JSON object")

    return parse_admin_listen(parsed.get("admin_listen"))


def load_and_validate_config(config_path: str = DEFAULT_CONFIG_PATH) -> tuple[str, int]:
    raw = _read_protected_config_bytes(config_path)
    return parse_and_validate_config(raw)


class _DeadlineSocket(socket.socket):
    def __init__(self, deadline: float) -> None:
        super().__init__(socket.AF_INET, socket.SOCK_STREAM)
        self.deadline = deadline

    def set_remaining_timeout(self) -> None:
        remaining = self.deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("HTTP attempt deadline exceeded")
        self.settimeout(remaining)

    def recv_into(self, buffer: Any, nbytes: int = 0, flags: int = 0) -> int:
        # HTTPResponse's buffered reader uses this on every underlying socket read.
        self.set_remaining_timeout()
        return super().recv_into(buffer, nbytes, flags)


class _LoopbackHTTPConnection(http.client.HTTPConnection):
    """Direct IPv4 loopback HTTP/1.1 connection without DNS, proxies, or redirects."""

    def __init__(self, host: str, port: int, deadline: float) -> None:
        super().__init__(host, port)
        self.deadline = deadline

    def connect(self) -> None:
        sock = _DeadlineSocket(self.deadline)
        try:
            sock.set_remaining_timeout()
            sock.connect((self.host, self.port))
            sock.set_remaining_timeout()
        except Exception:
            sock.close()
            raise
        self.sock = sock


def probe_readyz(
    host: str,
    port: int,
    deadline_seconds: float = DEFAULT_DEADLINE_SECONDS,
) -> None:
    checked_host, checked_port = parse_admin_listen(f"{host}:{port}")
    if (
        isinstance(deadline_seconds, bool)
        or not isinstance(deadline_seconds, (int, float))
        or not math.isfinite(deadline_seconds)
        or deadline_seconds <= 0.0
        or deadline_seconds > MAX_DEADLINE_SECONDS
    ):
        raise ReadinessError("invalid readiness deadline")

    if READYZ_PATH != "/readyz" or "?" in READYZ_PATH or "#" in READYZ_PATH:
        raise ReadinessError("invalid readyz path")

    deadline = time.monotonic() + float(deadline_seconds)

    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0.0:
            raise ReadinessError("readiness deadline exceeded")

        attempt_deadline = min(deadline, time.monotonic() + MAX_ATTEMPT_TIMEOUT_SECONDS)
        conn = _LoopbackHTTPConnection(checked_host, checked_port, attempt_deadline)
        try:
            conn.putrequest("GET", READYZ_PATH, skip_host=False, skip_accept_encoding=True)
            conn.putheader("Connection", "close")
            conn.endheaders()

            with conn.getresponse() as resp:
                if resp.getheader("Location") is not None or 300 <= resp.status < 400:
                    raise ReadinessError("HTTP redirect refused")
                if resp.status not in (EXPECTED_STATUS, 503):
                    raise ReadinessError("unexpected readyz HTTP status")

                lengths = resp.headers.get_all("Content-Length", [])
                if resp.getheader("Transfer-Encoding") is not None or len(lengths) != 1:
                    raise ReadinessError("unexpected readyz response framing")
                length = lengths[0]
                if not re.fullmatch(r"0|[1-9][0-9]?", length) or int(length) > MAX_RESPONSE_BYTES:
                    raise ReadinessError("invalid or oversized readyz response length")

                # With a bounded Content-Length, read() rejects a premature EOF.
                body = resp.read()
                if time.monotonic() >= attempt_deadline:
                    raise TimeoutError("HTTP attempt deadline exceeded")
                if resp.status == EXPECTED_STATUS:
                    if resp.getheader("Content-Type") != EXPECTED_CONTENT_TYPE:
                        raise ReadinessError("unexpected readyz response content type")
                    if body != EXPECTED_BODY:
                        raise ReadinessError("unexpected readyz response body")
                    return
        except ReadinessError:
            raise
        except (
            ConnectionError,
            TimeoutError,
            socket.timeout,
            http.client.RemoteDisconnected,
        ):
            pass
        except (http.client.HTTPException, OSError) as exc:
            raise ReadinessError("HTTP protocol or socket error") from exc
        finally:
            conn.close()

        remaining = deadline - time.monotonic()
        if remaining <= 0.0:
            raise ReadinessError("readiness deadline exceeded")
        time.sleep(min(POLL_INTERVAL_SECONDS, remaining))


def check_gateway_ready(
    config_path: str = DEFAULT_CONFIG_PATH,
    deadline_seconds: float = DEFAULT_DEADLINE_SECONDS,
) -> None:
    host, port = load_and_validate_config(config_path)
    probe_readyz(host, port, deadline_seconds=deadline_seconds)


def _parse_cli_args(argv: list[str]) -> tuple[str, float]:
    config_path: str | None = None
    deadline: float | None = None

    idx = 0
    while idx < len(argv):
        arg = argv[idx]
        if arg in ("-config", "--config"):
            if config_path is not None or idx + 1 >= len(argv):
                raise ReadinessError("invalid -config argument")
            config_path = argv[idx + 1]
            idx += 2
        elif arg in ("-timeout", "--timeout"):
            if deadline is not None or idx + 1 >= len(argv):
                raise ReadinessError("invalid -timeout argument")
            try:
                deadline = float(argv[idx + 1])
            except ValueError as exc:
                raise ReadinessError("non-numeric timeout") from exc
            idx += 2
        elif not arg.startswith("-") and config_path is None:
            config_path = arg
            idx += 1
        else:
            raise ReadinessError("unexpected CLI argument")

    resolved_path = DEFAULT_CONFIG_PATH if config_path is None else config_path
    resolved_deadline = DEFAULT_DEADLINE_SECONDS if deadline is None else deadline
    return (resolved_path, resolved_deadline)


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    try:
        config_path, deadline = _parse_cli_args(args)
        check_gateway_ready(config_path=config_path, deadline_seconds=deadline)
        return 0
    except Exception:
        try:
            sys.stderr.write(GENERIC_FAILURE_MESSAGE)
            sys.stderr.flush()
        except Exception:
            pass
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
