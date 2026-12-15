# Frontera staff v2 inert staging procedure

This is a draft inert staging procedure for review against the exact release artifacts and target hosts. System installation and activation are pending separate target-specific procedures. This procedure stages inert files only. It does not install system services, publish a route, enroll an endpoint, or establish an accepted remote session. Keep the existing pilot and AWS RustDesk running. Keep pilot files, certificates, ports and services separate from v2. Do not install or activate a v2 system profile, even disabled, alongside the pilot. Do not extend the pilot.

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

The recorded kit SHA-256 is `b5927153006d4f3c7c051ab4624df9b4924faee960cc2cf3097bc8d361fa3669`; the recorded gateway-side artifact is `38fa68f7055b753e4520bb9bba6731e83aa1eefd2ae48ef9d95aec7f193727cb`, and the Milepost-side artifact is `2131f06efb0c8f27aa73437c4fadd87cb4f4572b49a63d911d0405b8bb0357d4`. Independently confirm the applicable release pins; do not treat this document or a digest supplied with an artifact as the trust channel. 8 West IT owns private HAProxy and Lua updates and certificate warnings through its usual support queue. Alert wiring and delivery verification remain pending.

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
## Preparing a disabled system installation

Independent target preparation may proceed with an authorized privileged operator, preflight, review and a verified rollback plan. Preserve the pilot and do not extend it or mix pilot and v2 profiles. Hold conflicting service or profile cutover until separate pilot retirement and a verified handoff. The staging script does not perform it. Establish a verified backup and recovery plan for any files or configuration to be changed, including the Milepost Apache configuration and ingress. Verify the existing pilot, active work, port availability and ownership first.

1. Verify the exact approved artifact, host identity, OS and dependency versions. The original templates target HAProxy 2.8 and Apache 2.4 and call `/usr/sbin/haproxy`; the verified private per-side packages instead contain rewritten units for their private HAProxy binary. Review the chosen exact profile and do not mix their paths or assumptions. A system HAProxy was not found in the recorded frontera-01 inspection. The current private package profile uses `/usr/local/libexec/frontera-v2/haproxy` and a gateway-side-only private Lua library. Do not install stock HAProxy for this profile. Preserve the pilot files and do not restore or extend a retired pilot. Verify Apache proxy, rewrite and header modules on Milepost. Verify Python and `cryptography` where the certificate checker runs.
2. A reviewed target-specific installation procedure must specify distinct static service accounts and groups `frontera-gateway`, `frontera-gwlink` and `frontera-mplink` on their respective hosts. It must specify the protected `/etc/frontera-v2` configuration and TLS directories and `/usr/local/libexec/frontera-v2` executables; do not pre-create accounts or paths or run an unreviewed installer. Follow the ownership, mode, canonical-path and secret requirements in STAFF-GATEWAY.md. Give each link account only the required role-specific certificate and key access. Independently verify certificate identities, trust, expiry and pins on both hosts. Keep the administrative route private.
3. Prepare the reviewed gateway and links JSON inputs and render the gateway, Milepost and Apache configurations as described in STAFF-GATEWAY.md. Check the actual addresses, distinct ports, origins, role pins and paths. Test access as each service account and protect rendered files and secrets. Validate each HAProxy configuration with its installed binary, the gateway configuration with the exact binary, and Apache configuration with its normal configuration test. Check the systemd units with `systemd-analyze verify` and verify that the supplied units and timers are disabled and inactive before any activation. Resolve any errors before proceeding.
4. Install only the reviewed files and units to their documented paths with the agreed ownership and modes. Keep units, timers and new routes disabled while verifying target configuration and dependencies. Record exact installed hashes and compare them with approved artifacts. Copying unit files does not start or enable them. Confirm actual unit states rather than assuming them.

The following commands illustrate target-specific checks after the pilot boundary and after reviewed files are installed, while the v2 units remain disabled and inactive. They must be run on the respective hosts by the authorized administrator. They apply to the original system-HAProxy templates, not the private package profile; validate the private binary, library environment and rewritten units using the separately reviewed profile procedure. They are not staging commands and do not establish role-boundary acceptance by themselves.

```sh
# frontera-01, gateway configuration and identity
sudo -u frontera-gateway /usr/local/libexec/frontera-v2/frontera-gateway -config /etc/frontera-v2/gateway/gateway.json
sudo -u frontera-gwlink /usr/sbin/haproxy -c -dW -f /etc/frontera-v2/gwlink/haproxy.cfg
sudo -u frontera-gwlink /usr/bin/python3 -IB /usr/local/libexec/frontera-v2/check_staff_identity.py gwlink

# Milepost, link and Apache configuration
sudo -u frontera-mplink /usr/sbin/haproxy -c -dW -f /etc/frontera-v2/mplink/haproxy.cfg
sudo -u frontera-mplink /usr/bin/python3 -IB /usr/local/libexec/frontera-v2/check_staff_identity.py mplink
sudo apache2ctl configtest
```

Inspect actual unit files, dependencies and `systemctl is-enabled` and `systemctl is-active` for each installed service and timer on its host. A checker result of missing, invalid or expired needs investigation. The certificate check establishes local identity and expiry evidence, not role-boundary or alert-delivery acceptance. Offline rendering and configuration checks do not establish installed state. A process restart test does not establish systemd restart recovery or boot behavior. Test each separately in the approved environment before release.

## Activation and recovery

Activation requires a reviewed, target-specific cutover and rollback sequence, a verified previous state, available operator access and completed acceptance checks. Frankie confirmed Cloudflare permits this use and has published the hostname route to the connector. Verify the actual tunnel and ingress rules before binding the target listener: it can become publicly reachable. Connector readiness and synthetic rule matching do not establish a working live session.

A separately reviewed target-specific procedure must specify activation order and rollback; do not activate using this staging guide or an unreviewed installer. The intended dependency order starts with the gateway link, followed by the gateway, the independent Milepost link and reviewed routes. Check local readiness, service logs, role separation, private administrative access, negative routes and the synthetic end-to-end path at each stage. Validate boot and restart behavior, certificate expiry alert delivery, host cleanup and signed Stop outcomes, and the actual supported browser and client acceptance before calling the release complete. Local readiness alone is insufficient. No user or endpoint rollout is included in this staging procedure.

If activation fails, stop new admissions, handle active sessions and report any unconfirmed cleanup. Withdraw the new ingress, stop the affected v2 services in the reviewed reverse dependency order, restore the verified prior files and configuration, and validate the previous service and ownership before reopening traffic. Preserve AWS RustDesk and the pilot while it is active; do not restore or extend a retired pilot. Record the exact action and outcome. System rollback depends on the reviewed installation-specific backup and cannot be performed by the staging script.
