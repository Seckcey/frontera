# Frontera staff v2 staging and disabled installation

Use the inert staging procedure to verify a package without installing services. The separate disabled installation section applies only after both pilot environments are retired. Activation, client signing and endpoint rollout remain separate. Keep the existing remote access service and unrelated workloads running.

The configuration, certificate, route and validation contracts are in [STAFF-GATEWAY.md](STAFF-GATEWAY.md). Record the reviewed source revision, artifact digests, target-specific paths, account ownership, ports, certificate identities, release owner and rollback plan before a system installation. Do not put secrets, private keys, certificates with private keys, or production plans in source control or logs.

## Offline package build and verification

Use the reviewed tools from the exact release on Linux x86_64 as a non-root user, with Python 3.12 or newer invoked with `-IB`, cryptography, OpenSSL, executable `/proc/self/fd`, and `/usr/bin/dpkg-deb`. Create fresh output files in an existing parent directory. Preserve the reviewed sibling layout: `deploy/staff-v2/{build_site.py,stage_kit.py,prepare_links.py}` and `deploy/links/{prepare_identity.py,render_staff_v2.py,render_links.py,gateway-v2.cfg.in,milepost-v2.cfg.in,apache-v2.conf.in}` under the same reviewed root. Obtain and independently confirm the reviewed tool, kit, Ubuntu HAProxy and Lua package pins via the release owner. The builder enforces its pinned kit and package hashes and validates extracted binaries. The gateway-side package includes the gateway and private HAProxy/Lua; the Milepost-side package contains its own private HAProxy and link files. These artifacts are offline only: building or verifying them installs and starts nothing. Use fresh output paths and do not put secrets in artifacts.

The commands below illustrate the interface; substitute absolute paths to independently verified inputs. The Lua package is needed for `gwlink`; omit that option for `mplink`. Stop on any error.

```sh
python3 -IB /reviewed/deploy/staff-v2/build_site.py build --side gwlink --kit /input/kit.zip \
  --haproxy-deb /input/haproxy.deb --liblua-deb /input/liblua.deb --output /output/gwlink.zip
python3 -IB /reviewed/deploy/staff-v2/build_site.py build --side mplink --kit /input/kit.zip \
  --haproxy-deb /input/haproxy.deb --output /output/mplink.zip
python3 -IB /reviewed/deploy/staff-v2/build_site.py verify --side gwlink --artifact /output/gwlink.zip \
  --artifact-sha256 '<independently-approved-gwlink-sha256>' --kit /input/kit.zip
python3 -IB /reviewed/deploy/staff-v2/build_site.py verify --side mplink --artifact /output/mplink.zip \
  --artifact-sha256 '<independently-approved-mplink-sha256>' --kit /input/kit.zip
```

The recorded kit SHA-256 is `b5927153006d4f3c7c051ab4624df9b4924faee960cc2cf3097bc8d361fa3669`; the recorded gateway-side artifact is `38fa68f7055b753e4520bb9bba6731e83aa1eefd2ae48ef9d95aec7f193727cb`, and the Milepost-side artifact is `2131f06efb0c8f27aa73437c4fadd87cb4f4572b49a63d911d0405b8bb0357d4`. Independently confirm the applicable release pins; do not treat this document or a digest supplied with an artifact as the trust channel. 8 West IT maintains the private HAProxy and Lua packages and checks certificate expiry locally on the servers.

## Offline link preparation

On each side, run the reviewed `prepare_links.py` with its trusted, unchanged sibling tools from the same release as an unprivileged user. Supply independently pinned public issuer receipts for both sides, reviewed non-secret links and gateway JSON plans, and the local private request directory. The request directory is a mode `0700` parent containing exactly two separately created role directories: `admin-server` and `staff-server` for `gwlink`, or `admin-client` and `staff-client` for `mplink`; each contains its matching `.key` and `.csr` created by `prepare_identity.py`. The config must be caller-owned and mode `0400` or `0600`. Keep each side's private keys local; never transfer them to the other side. Confirm the receipts, trust roots, identity roles, expiry, plans and hashes through the release owner. The helper requires safe canonical paths, a new private output directory outside `/etc/frontera-v2`, and non-overlapping inputs. Its output contains private material: protect it and never publish or log it.

```sh
python3 -IB /reviewed/deploy/staff-v2/prepare_links.py prepare gwlink \
  --output-dir /private/new-output --gateway-receipt /private/gateway-receipt.json \
  --gateway-receipt-sha256 '<trusted-gateway-receipt-sha256>' \
  --milepost-receipt /private/milepost-receipt.json \
  --milepost-receipt-sha256 '<trusted-milepost-receipt-sha256>' \
  --links /private/links.json --config /private/gateway.json --request-dir /private/local-requests
```

Use `mplink` and that host's local request directory for the other side. For `verify`, use the same side, output, receipts, independently trusted pins and plans; `--request-dir` is optional. For `rollback`, use those same inputs and replace `prepare` with `rollback`; omit `--request-dir` if it is unavailable. Verify first, stop on refusal or changed entries, and investigate rather than deleting manually. Rollback removes only an unchanged helper output, not installed files, issuer receipts, the original request directory or a running system. These operations neither install nor activate a service.

## Inert staging on frontera-01

The following creation and rollback examples are historical or for a verified fresh host only. On the current target, both the older `01a277c3` receipt and stage and the newer `01a2783f` receipt and stage already exist; preserve both. The kit pinned `b5927153006d4f3c7c051ab4624df9b4924faee960cc2cf3097bc8d361fa3669` was staged to the latter at 05:55 UTC on December 15. For the current target, use the independently approved matching `01a2783f` receipt and stage with `ACTION=verify` only, after the prerequisites and independent checks below; do not recreate, restage or roll back either tree. The original `01a277c3` commands below must not be run against these occupied paths.

Use the `seckcey` account on the verified `frontera-01` host. The staging script requires Linux x86_64, an unprivileged account, an executable `/proc/self/fd`, and a canonical user-owned home with no group- or world-writable ancestors. Confirm these requirements on the target. The observed target was Ubuntu 24.04.5, systemd 255.4, Python 3.12.3 and Python cryptography 41.0.7. Recheck the live host before proceeding. The peer Milepost host was observed on Ubuntu 24.04.4 with Apache 2.4.58. Recheck it independently before installing anything there.

Before staging, record the pilot's state, invocation IDs and listening ports on the target. The original pilot cutoff is **December 15, 2026 at 18:22:20 UTC**. This procedure does not extend it. Compare the same observations after staging and stop if the pilot changed unexpectedly. Inspect v2 service and timer state as well. A missing unit is different from an installed, inactive unit.

Connect separately and verify the SSH host identity through the established trusted channel.

```sh
ssh seckcey@frontera-01
```

Run these read-only checks and retain the output securely, without exposing private network details in public logs.

```sh
hostname
uname -m
lsb_release -ds
systemctl --version | head -n 1
python3 --version
python3 -c 'import cryptography; print(cryptography.__version__)'
systemctl --user show frontera-pilot-01a266a6-gateway.service frontera-pilot-01a266a6-ingress.service \
  -p Id -p ActiveState -p SubState -p InvocationID
systemctl list-unit-files 'frontera-*.service' 'frontera-*.timer'
systemctl list-units --all 'frontera-*.service' 'frontera-*.timer'
ss -lnt
readlink /proc/self/fd/0
namei -l "$HOME"
```

Confirm `/proc/self/fd` supports execution as used by the reviewed staging script, the home and its ancestors satisfy the script's ownership and permissions checks, and all observations match the approved target. The checks above do not themselves prove execution through `/proc/self/fd`. Stop if prerequisites differ or pilot ownership and cutoff cannot be confirmed.

The release owner must independently supply approved SHA-256 values for **both** the exact `stage_kit.py` and `kit.zip` through a trusted channel. Do not derive expected values from the transferred files. Use the matching reviewed installer and package for the same release.

Create a fresh receipt directory and transfer the reviewed files over verified SSH without overwriting existing paths. The following is run from a trusted Linux shell holding the two reviewed local files. Substitute their absolute paths and verify the host key through the established channel first. If the directory or either file already exists, stop and investigate instead of reusing it. Do not put secrets in this archive.

```sh
ssh seckcey@frontera-01 'umask 077; mkdir "$HOME/frontera-receipt-01a277c3" && chmod 700 "$HOME/frontera-receipt-01a277c3"' &&
ssh seckcey@frontera-01 'umask 077; set -C; cat > "$HOME/frontera-receipt-01a277c3/stage_kit.py"' < /absolute/path/to/reviewed/stage_kit.py &&
ssh seckcey@frontera-01 'umask 077; set -C; cat > "$HOME/frontera-receipt-01a277c3/kit.zip"' < /absolute/path/to/reviewed/kit.zip
```

These creation and stage steps apply only to the initial empty paths. If the receipt or stage already exists, skip creation and staging entirely. Establish the identity and integrity of the existing receipt through the trusted independent pins. If the staged tree exists, use `verify` below. If the receipt exists but the staged tree is absent, verify the receipt independently and establish why the tree is absent before staging. An absent tree is not a successful verification. Stop if the existing state cannot be verified.

Stop if any command fails. Confirm the receipt directory is owned by `seckcey` with mode `0700` and both ordinary files have mode `0600`, then preserve it and the independent pins. Reconnect as `seckcey` and set the following variables to the independently received lowercase hashes. The stage name is fixed for this operation.

```sh
RECEIPT="$HOME/frontera-receipt-01a277c3"
STAGE_NAME=frontera-staff-v2-01a277c3
INSTALLER_SHA256='<independently-approved-installer-sha256>'
PACKAGE_SHA256='<independently-approved-package-sha256>'
stat -c '%U %a %F %n' "$RECEIPT" "$RECEIPT/stage_kit.py" "$RECEIPT/kit.zip"
```

Run the following whole block before **each** operation. Change only `ACTION` to `stage`, `verify` or `rollback`. Both pins must each be exactly 64 lowercase hexadecimal characters, and both independent digest checks must succeed in that same block before Python can run. Stop and investigate any failure. Run without `sudo`.

```sh
ACTION=stage
[ "${#INSTALLER_SHA256}" -eq 64 ] &&
[ "${#PACKAGE_SHA256}" -eq 64 ] &&
printf '%s\n' "$INSTALLER_SHA256" | grep -Ex '[0-9a-f]{64}' >/dev/null &&
printf '%s\n' "$PACKAGE_SHA256" | grep -Ex '[0-9a-f]{64}' >/dev/null &&
printf '%s  %s\n' "$INSTALLER_SHA256" "$RECEIPT/stage_kit.py" | sha256sum --strict -c - &&
printf '%s  %s\n' "$PACKAGE_SHA256" "$RECEIPT/kit.zip" | sha256sum --strict -c - &&
python3 -IB "$RECEIPT/stage_kit.py" "$ACTION" \
  --package "$RECEIPT/kit.zip" --package-sha256 "$PACKAGE_SHA256" --name "$STAGE_NAME"
```

Use `stage` once for a new directory, then repeat the entire block with `ACTION=verify`. The script creates the stage directly beneath the account's home, checks the package and file tree and runs a local gateway configuration smoke check. `verify` checks the tree against the pinned package. These checks do not start the gateway or prove live service health. Repeat the pilot, invocation ID, v2 unit and port observations above and compare with the baseline.

To remove this unchanged staged tree, repeat the whole block with `ACTION=rollback`, the same account, name and package pin. The script checks the tree before removal and refuses changed or unexpected entries. If it refuses, stop and investigate. Do not use wildcard deletion or remove unrelated files. This rollback covers only the inert staged tree, not a system installation.

For the current target, independently obtain both matching hashes from the release owner. Run this complete verify-only block without sudo; stop on any failure. It does not stage or modify either existing tree.

```sh
RECEIPT="$HOME/frontera-receipt-01a2783f"
STAGE_NAME=frontera-staff-v2-01a2783f
INSTALLER_SHA256='<independently-approved-installer-sha256>'
PACKAGE_SHA256='<independently-approved-package-sha256>'
[ "${#INSTALLER_SHA256}" -eq 64 ] &&
[ "${#PACKAGE_SHA256}" -eq 64 ] &&
printf '%s\n' "$INSTALLER_SHA256" | grep -Ex '[0-9a-f]{64}' >/dev/null &&
printf '%s\n' "$PACKAGE_SHA256" | grep -Ex '[0-9a-f]{64}' >/dev/null &&
printf '%s  %s\n' "$INSTALLER_SHA256" "$RECEIPT/stage_kit.py" | sha256sum --strict -c - &&
printf '%s  %s\n' "$PACKAGE_SHA256" "$RECEIPT/kit.zip" | sha256sum --strict -c - &&
python3 -IB "$RECEIPT/stage_kit.py" verify \
  --package "$RECEIPT/kit.zip" --package-sha256 "$PACKAGE_SHA256" --name "$STAGE_NAME"
```

Preserve both existing receipts and stages.
## Install the private services disabled

The receipt and stage above remain inert. Use the separate `install_site.py` from the pinned Linux archive for the system installation. The installer does not issue identities, install system packages, start services, publish endpoints, edit Apache or modify Milepost PHP.

**Before installation** verify retirement on both hosts. Expiry alone leaves configuration behind. Close the pilot through its operator procedure and verify removal of its PHP and Apache overlays, transient units, listeners and foreground forwarding. Preserve both inert stages, the unrelated remote access service and all rollback receipts. Record the owner and reserve the release window. A v2 profile cannot coexist with the pilot, even disabled.

### Host inputs

Use Ubuntu 24.04 amd64 with systemd, a synchronized clock, Python 3.12 or newer, Python cryptography, iproute2 and the required dynamic libraries. Check `hostname`, `uname -m`, `systemctl --version`, `timedatectl show -p NTPSynchronized --value`, `python3 -IB -c 'import cryptography; print(cryptography.__version__)'`, `df -h` and `ss -lnt`. Reconfirm the private address, route, loopback listeners, ownership and Apache module set. Keep gateway ingress closed until the release window. Starting the gateway link can expose the host listener immediately.

Use the matching private program zip on each host. Both include a private HAProxy binary. The gateway package carries private Lua. Milepost uses the host Lua library. Leave the stock HAProxy package, service and any existing mask untouched. The installer creates accounts, directories and unit files exclusively. Do not pre-create them.

| Host role | Side | Installed accounts | Service units | Local certificate timer |
| --- | --- | --- | --- | --- |
| Relay | `gwlink` | `frontera-gateway`, `frontera-gwlink` | `frontera-gwlink.service`, `frontera-gateway.service` | `frontera-cert-check@gwlink.timer` |
| Milepost | `mplink` | `frontera-mplink` | `frontera-mplink.service` | `frontera-cert-check@mplink.timer` |

Prepare the inputs in the preceding offline procedure. Each side keeps its own key material. For issuance use the corresponding `gateway-staff` or `milepost-staff` mode with exactly the public admin and staff requests and their independently verified SHA-256 pins in that order. Keep the private issuer separate. Verify both public receipts and the side's prepared manifest before installing. The plans must agree on the exact tenant, client, device and staff assignment, the viewer origin, host socket, role pins and addresses. Use a new root-owned gateway secret file, mode 0400 under a root-only directory, with exactly 64 lowercase hexadecimal characters and an optional final LF. Supply the same value through protected Milepost configuration. Never put the value in command arguments or logs.

### Run one step at a time

Use a root Bash shell on the verified host. Place the trusted LF copy of the installer under `/root/frontera-release` with root ownership, mode 0500 and no writable ancestors. Set `SIDE` to the row above and `EXPECTED_HOST` to the independently recorded exact host name. Set `INPUT` to the absolute protected local input directory containing the side zip, `prepared/`, `links.json`, `config.json`, `gateway-receipt.json` and `milepost-receipt.json`. Supply the digest variables below from the independently checked release record. Keep the same inputs and installer through verification and recovery. Use a separate directory for each role. The two retirement flags attest actual operator checks.

```bash
umask 077
site_step() (
  set -eu
  tool=/root/frontera-release/install_site.py
  test "$(hostname)" = "${EXPECTED_HOST:?}"
  case "${SIDE:?}" in gwlink|mplink) ;; *) exit 2 ;; esac
  printf '%s  %s\n' "${INSTALLER_SHA:?}" "$tool" | sha256sum --strict -c -
  args=("$1" --side "$SIDE" --hostname "$EXPECTED_HOST")
  case "$1" in
    plan|install-disabled)
      args+=(--confirm-relay-pilot-retired --confirm-milepost-pilot-retired)
      if [[ "$SIDE" = gwlink ]]; then
        args+=(--secret-file /root/frontera-release/gateway.secret)
      fi ;;
    verify-disabled|rollback) ;;
    *) exit 2 ;;
  esac
  if [[ "$1" != rollback ]]; then
    args+=(--program-zip "${INPUT:?}/$SIDE.zip" --program-zip-sha256 "${PROGRAM_SHA:?}"
           --prepared-dir "$INPUT/prepared" --prepared-manifest-sha256 "${PREPARED_SHA:?}"
           --links "$INPUT/links.json" --links-sha256 "${LINKS_SHA:?}"
           --config "$INPUT/config.json" --config-sha256 "${CONFIG_SHA:?}"
           --gateway-receipt "$INPUT/gateway-receipt.json" --gateway-receipt-sha256 "${GATEWAY_RECEIPT_SHA:?}"
           --milepost-receipt "$INPUT/milepost-receipt.json" --milepost-receipt-sha256 "${MILEPOST_RECEIPT_SHA:?}")
  fi
  /usr/bin/python3 -IB "$tool" "${args[@]}"
)
```

1. Run `site_step plan` on both hosts. Require `plan_ok` and compare the exact planned files and accounts with the release record. Resolve any ownership, dependency, pilot, job or port conflict before proceeding.
2. Run `site_step install-disabled` on one host. Require `installed_disabled` and preserve the root-only journal and receipt under `/var/lib/frontera-v2/install/`. Record receipt paths, modes, owners, SHA-256 values and installed identities privately. The Apache include on Milepost is still inert.
3. Run `site_step verify-disabled` and require `verified_disabled`. Inspect the two role expiry results even when the command succeeds. Check every service and timer above with `systemctl is-active` and `systemctl is-enabled`. Expect inactive and disabled, with the certificate check service static. Verify no new listener. Repeat installation and verification for the second host. Retain both receipts before any activation.
4. On failure stop the sequence. If an installation journal exists, inspect it privately. After verifying all related units are inactive and disabled and no session or pilot is present, run `site_step rollback` on the affected host with the same installer. Require `rolled_back` and verify no installed service, account, listener or unplanned file remains. For `incomplete_rollback` preserve the journal and changed objects for reconciliation. Never force deletion. Roll back the second host first when both need reversal.

The installer validates HAProxy as its service account, checks identity inventories, validates gateway configuration on the relay and checks systemd units. To repeat local checks while disabled use these commands on the applicable host.

```sh
# Relay
sudo -u frontera-gateway /usr/local/libexec/frontera-v2/frontera-gateway -config /etc/frontera-v2/gateway/gateway.json
sudo -u frontera-gwlink env LD_LIBRARY_PATH=/usr/local/libexec/frontera-v2/lib /usr/local/libexec/frontera-v2/haproxy -c -dW -f /etc/frontera-v2/gwlink/haproxy.cfg
sudo -u frontera-gwlink /usr/bin/python3 -IB /usr/local/libexec/frontera-v2/check_staff_identity.py gwlink

# Milepost
sudo -u frontera-mplink /usr/local/libexec/frontera-v2/haproxy -c -dW -f /etc/frontera-v2/mplink/haproxy.cfg
sudo -u frontera-mplink /usr/bin/python3 -IB /usr/local/libexec/frontera-v2/check_staff_identity.py mplink
sudo apache2ctl configtest
```

8 West IT checks certificate expiry locally on the servers. Inspect both roles, including any retained identities. Investigate invalid or missing material and plan renewal on warning or critical status. This build does not create tickets or send email.

## Activation and recovery

Activation requires a reviewed, target-specific cutover and rollback sequence, a verified previous state, available operator access and completed acceptance checks. Frankie confirmed Cloudflare permits this use and has published the hostname route to the connector. Verify the actual tunnel and ingress rules before binding the target listener: it can become publicly reachable. Connector readiness and synthetic rule matching do not establish a working live session.

A separately reviewed target-specific procedure must specify activation order and rollback; do not activate using this staging guide or an unreviewed installer. The intended dependency order starts with the gateway link, followed by the gateway, the independent Milepost link and reviewed routes. Check local readiness, service logs, role separation, private administrative access, negative routes and the synthetic end-to-end path at each stage. Validate boot and restart behavior, local certificate expiry checks, host cleanup and signed Stop outcomes, and the actual supported browser and client acceptance before calling the release complete. Local readiness alone is insufficient. No user or endpoint rollout is included in this staging procedure.

If activation fails, stop new admissions, handle active sessions and report any unconfirmed cleanup. Withdraw the new ingress, stop the affected v2 services in the reviewed reverse dependency order, restore the verified prior files and configuration, and validate the previous service and ownership before reopening traffic. Preserve AWS RustDesk and the pilot while it is active; do not restore or extend a retired pilot. Record the exact action and outcome. System rollback depends on the reviewed installation-specific backup and cannot be performed by the staging script.
