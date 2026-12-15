"""Build the deterministic Frontera staff v2 staging package from pinned inputs."""

import argparse
import io
import json
from pathlib import Path
import runpy
import stat
import subprocess
import zipfile


INSTALLER = Path(__file__).with_name("stage_kit.py")
KIT = runpy.run_path(str(INSTALLER))
GO_VERSION = "go1.27.5"
GO_ENTRY = "github.com/Seckcey/frontera/server/cmd/frontera-gateway"


def git_blob(repo, path):
    selector = f"{KIT['SOURCE_COMMIT']}:{path}"
    result = subprocess.run(
        ["git", "--no-replace-objects", "-C", str(repo), "cat-file", "blob", selector],
        check=True, stdout=subprocess.PIPE, timeout=10,
    )
    return result.stdout


def check_go_build(gateway):
    result = subprocess.run(["go", "version", "-m", "-json", str(gateway.resolve())],
                            check=True, stdout=subprocess.PIPE, timeout=30)
    info = json.loads(result.stdout)
    settings = {item["Key"]: item["Value"] for item in info["Settings"]}
    expected = {"-buildmode": "exe", "-compiler": "gc", "-trimpath": "true",
                "CGO_ENABLED": "0", "GOARCH": "amd64", "GOOS": "linux", "GOAMD64": "v1"}
    KIT["require"](info["GoVersion"] == GO_VERSION and info["Path"] == GO_ENTRY
                   and all(settings.get(key) == value for key, value in expected.items())
                   and not any(key.startswith("vcs") for key in settings),
                   "unexpected gateway Go build metadata")


def encode_package(payload):
    package = io.BytesIO()
    modes = KIT["MODES"] | {KIT["MANIFEST"]: 0o600}
    with zipfile.ZipFile(package, "w", compression=zipfile.ZIP_STORED, allowZip64=False) as archive:
        for name in sorted(modes):
            member = zipfile.ZipInfo(name, date_time=KIT["ZIP_DATE"])
            member.create_system = 3
            member.external_attr = (stat.S_IFREG | modes[name]) << 16
            archive.writestr(member, payload[name])
    return package.getvalue()


def build(repo, gateway, gateway_sha, output):
    KIT["require"](gateway_sha == KIT["GATEWAY_SHA256"], "unexpected gateway SHA-256 pin")
    with gateway.open("rb") as stream:
        gateway_data = stream.read(KIT["MAX_PACKAGE"] + 1)
    KIT["require"](len(gateway_data) <= KIT["MAX_PACKAGE"], "gateway exceeds size limit")
    KIT["require"](KIT["digest"](gateway_data) == gateway_sha, "gateway SHA-256 mismatch")
    KIT["check_gateway_elf"](gateway_data)
    check_go_build(gateway)
    payload = {name: git_blob(repo, name) for name in KIT["MODES"] if name != KIT["GATEWAY"]}
    payload[KIT["GATEWAY"]] = gateway_data
    payload[KIT["MANIFEST"]] = KIT["manifest_bytes"](payload)
    package = encode_package(payload)
    package_sha = KIT["digest"](package)
    KIT["require"](len(package) <= KIT["MAX_PACKAGE"], "package exceeds size limit")
    KIT["decode_package"](package, package_sha)
    with output.open("xb") as stream:
        stream.write(package)
    return package_sha


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", type=Path, required=True)
    parser.add_argument("--gateway", type=Path, required=True)
    parser.add_argument("--gateway-sha256", required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    try:
        package_sha = build(args.repo, args.gateway, args.gateway_sha256, args.output)
    except (KIT["KitError"], OSError, ValueError, KeyError, subprocess.SubprocessError) as exc:
        parser.exit(1, f"frontera staff v2 kit build: {exc}\n")
    print(f"source_commit {KIT['SOURCE_COMMIT']}")
    print(f"gateway_sha256 {args.gateway_sha256}")
    print(f"package_sha256 {package_sha}")
    print(f"installer_sha256 {KIT['digest'](INSTALLER.read_bytes())}")


if __name__ == "__main__":
    main()
