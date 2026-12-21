"""Check the finished Windows Agent MSI against the proposed gateway config offline."""

from contextlib import ExitStack
import ctypes
from pathlib import Path
import runpy
import sys


RENDER = runpy.run_path(str(Path(__file__).with_name("render_staff_v2.py")))


def read_targets(package):
    # Read the database directly. Never run an installer action or open a session.
    msi = ctypes.WinDLL("msi.dll")
    with ExitStack() as stack:
        def handle(call, *args):
            result = ctypes.c_uint()
            if call(*args, ctypes.byref(result)):
                raise ValueError("MSI query failed")
            stack.callback(msi.MsiCloseHandle, result)
            return result

        db = handle(msi.MsiOpenDatabaseW, str(package.resolve(strict=True)), None)
        sql = ("SELECT `Value` FROM `Registry` WHERE `Root` = 2 "
               "AND `Key` = 'SOFTWARE\\8WestIT\\Agent' AND `Name` = 'FronteraWakeTarget'")
        view = handle(msi.MsiDatabaseOpenViewW, db, sql)
        if msi.MsiViewExecute(view, 0):
            raise ValueError("MSI query failed")
        record = handle(msi.MsiViewFetch, view)
        value = ctypes.create_unicode_buffer(268)
        size = ctypes.c_uint(len(value))
        if msi.MsiRecordGetStringW(record, 1, value, ctypes.byref(size)):
            raise ValueError("Invalid wake target")
        extra = ctypes.c_uint()
        if msi.MsiViewFetch(view, ctypes.byref(extra)) != 259:  # ERROR_NO_MORE_ITEMS
            if extra.value:
                msi.MsiCloseHandle(extra)
            raise ValueError("Ambiguous wake target")
        return [value.value]


def check_build(raw, targets):
    config = RENDER["read_json_bytes"](raw)
    RENDER["config_values"](config)
    if not config.get("dynamic_fleet") or targets != [config["host_socket_target"]]:
        raise ValueError("Expected one matching dynamic fleet wake target")


def main(args):
    if len(args) != 2:
        sys.exit("Usage: python -IB check_fleet_build.py gateway.json agent.msi")
    try:
        with Path(args[0]).open("rb") as stream:
            limit = RENDER["CONFIG_LIMIT"]
            raw = stream.read(limit + 1)
        if len(raw) > limit:
            raise ValueError("Oversized gateway config")
        check_build(raw, read_targets(Path(args[1])))
    except (AttributeError, OSError, ValueError):
        sys.exit("FAIL check the gateway config and the MSI FronteraWakeTarget against host_socket_target")
    print("PASS fleet MSI wake target matches gateway")


if __name__ == "__main__":
    main(sys.argv[1:])
