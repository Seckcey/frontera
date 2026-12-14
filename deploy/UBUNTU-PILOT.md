# Private Ubuntu gateway review

This guide stages a reviewed gateway kit for inspection. It does not activate a service, sign files or establish a pilot. Keep the existing RustDesk service on AWS running unchanged. The separate disposable Linux test `deploy/test_gateway_milepost.php` makes loopback-only HTTP connections to the actual package inside an isolated network namespace.

## Before staging

Use an ordinary non-root account on Ubuntu 24.04 x86_64 with Python 3.12 and its standard library. Check the OS, architecture, Python and installed Tailscale version with the existing system tools. Tailscale connectivity and the intended private network are needed for a later pilot, not for staging.

Obtain the four-file review kit and the independently reviewed archive SHA-256 and source revision through the agreed private review channel. The archive name has the form `frontera-gateway-linux-amd64-review-<lowercase 40-character revision>.tar.gz`. Review the supplied hashes independently. A hash does not authenticate its own source. Keep the archive and preparation tool in trusted local locations. Choose an existing owner-only parent directory owned by the non-root operator and a new absolute version directory beneath it. Keep any previous reviewed version separately so it remains available for rollback.

The archive contains `frontera` with mode `0700`, plus `web/dist/managed.js`, `web/dist/managed-relay.js` and `web/dist/managed.css` with mode `0600`.

The approved Linux kit uses a single GNU `gzip -n -9` stream containing deterministic numeric-owner USTAR records with uid, gid and mtime all zero. The preparation receipt's `source_label` comes from the filename and does not prove a commit. Independently verify source provenance. Check the preparation script's SHA-256 against the independently provided release copy with Git LF line endings.

```sh
sha256sum '<absolute archive path>' '<absolute path to prepare_gateway.py>'
```

```sh
cat /etc/os-release
uname -m
python3 --version
tailscale version
```

## Stage and verify

Replace the placeholders with the absolute path to the trusted preparation tool, the supplied archive, its independently checked lowercase SHA-256 and the version directory. Run each command as the same non-root owner. Stage requires a destination that does not yet exist. Verify uses that exact existing destination. Stop if either command reports an error.

```sh
python3 -I '<absolute path to prepare_gateway.py>' stage --archive '<absolute archive path>' --sha256 '<lowercase archive SHA-256>' --destination '<absolute new version directory>'
```

```sh
python3 -I '<absolute path to prepare_gateway.py>' verify --archive '<absolute archive path>' --sha256 '<lowercase archive SHA-256>' --destination '<absolute version directory>'
```

Record the reviewed revision, archive hash and verification result privately. Staging a new version does not replace a previous version or start anything. Recheck the prepared files before later use. A verification result is not evidence of a live route or endpoint acceptance.

## Check a private pilot file

For the file-mode candidate, prepare one owner-only regular JSON file as the non-root gateway owner. Use the same file for the check and any later separately approved supervised launch. Keep the broker secret in its separate owner-only regular file and put only that file's absolute path in `secret_file`. Use canonical absolute paths with no symlinks for the file, secret and web directory, and keep the file and secret outside the web directory. Use four distinct unbracketed `127.0.0.1:port` listeners and distinct canonical HTTPS origins. The example is synthetic. Replace every address, origin, scope and path with independently reviewed values. The relay IPv4 must actually be assigned to the local Tailscale interface for the check to succeed. Do not copy these example values into an activation.

```json
{
  "admin_listen": "127.0.0.1:23001",
  "signal_listen": "127.0.0.1:23002",
  "viewer_origin": "https://staff.example.invalid",
  "employee_signal_listen": "127.0.0.1:23003",
  "employee_origin": "https://employee.example.invalid",
  "host_signal_listen": "127.0.0.1:23004",
  "host_origin": "https://example-host.example-tailnet.ts.net",
  "secret_file": "/review/private/broker-secret",
  "scope": {"tenant_id": 1, "client_id": 2, "agent_id": 3, "staff_user_id": 4},
  "viewer_ip": "100.64.0.11",
  "host_ip": "100.64.0.12",
  "relay_ip": "100.64.0.10"
}
```

Run the staged gateway as its non-root owner, using absolute paths to the reviewed JSON file and staged `web/dist`. A previously staged package may predate file mode. Verify that the reviewed gateway build includes it before use. Without `-pilot`, the candidate checks the file, scope, secret, web assets, route settings and local Tailscale relay interface and opens no listener. Successful output is `{"ok":true,"activation":"not-attempted"}`. It does not prove ports are free, remote reachability, certificate trust or an endpoint session.

```sh
'<absolute staged gateway path>' -pilot-file '<absolute config file>' -web '<absolute staged gateway web/dist>'
```

After separate approval for a supervised launch, the same invocation also needs an explicit `-pilot`. Review the private bridge routes, portal role origins and matching Windows helper origin and relay pins first. Attended support stays separate. Follow the ordering, health, Stop and rollback checklist below.

```sh
'<absolute staged gateway path>' -pilot -pilot-file '<absolute config file>' -web '<absolute staged gateway web/dist>'
```

The file-mode candidate and this future procedure do not establish a live pilot or change existing infrastructure by themselves.

## Focused disposable tests

From the release copy, run the Python test as a non-root Linux user. Its staging checks require Linux and a non-root owner. Review the output for skipped checks as well as failures.

```sh
python3 -I -B '<absolute path to test_prepare_gateway.py>'
```

For the separate integration check, use a disposable non-root Linux container with networking set to none, a writable and executable `/tmp`, and the reviewed test and real Milepost bridge source mounted read-only under `/kit`. Create a new owner-only `0700` staging parent under `/tmp`, then prepare a temporary release beneath it with the stage and verify steps above. `/tmp` itself is not an owner-only staging parent. Supply the release's independently checked gateway executable SHA-256. The test requires 64-bit PHP 8.3 or newer with cURL, OpenSSL and `proc_open` available.

```sh
php /kit/deploy/test_gateway_milepost.php '<absolute prepared release under /tmp>' '<lowercase gateway executable SHA-256>' /kit/portal/lib/frontera_bridge.php
```

The integration check calls the real bridge with synthetic clients using loopback HTTP in the isolated namespace. It does not test WebRTC or a connected computer. These checks do not establish a private route or live acceptance.

The separate `deploy/apache/test_portal.py` check uses disposable HTTPS and synthetic role-specific backends in a non-root, loopback-only Linux namespace. Apache 2.4.58 on Ubuntu 24.04.4 was tested with synthetic TLS, HTTP/2 assets, WebSocket 101 and echo, and portal sentinels. It does not activate a site or establish a live route. The runner takes the absolute Apache executable and module directory, requires Python 3.12 or newer and `/usr/bin/openssl`, and expects `frontera-portal.conf` beside the test. It also loads `mpm_event`, `authz_core`, `dir` and `http2` for its isolated configuration.

```sh
python3 -I -B '<absolute path to test_portal.py>' '<absolute Apache executable>' '<absolute Apache module directory>'
```

## Prepare the private links offline

`deploy/links/render_links.py` renders three standalone HAProxy 2.8 configurations from one reviewed JSON plan. The additional Ubuntu package is `haproxy`. Avoid starting or enabling its default service during staging. Check Python and `haproxy -v` as the non-root operator. Keep the templates beside the renderer and use an owner-only working directory. The configs are review artifacts. Distinct Tailscale reachability and authentication between the intended hosts, actual runtime exposure and signing remain separate and unverified.

For an unprivileged Ubuntu 24.04 amd64 prerequisite review, open a fresh dedicated Bash session as a non-root user in a new private workspace. Simulate the package transaction first. A fresh staging test identified `haproxy` 2.8.30-0ubuntu0.24.04.2 and `liblua5.4-0` 5.4.6-3build2 as missing. These observations are not permanent version pins. Check the APT SHA-256 shown for each exact proposed version against independent review before downloading or using it. Replace the version placeholders.

```bash
umask 077
set -euo pipefail
set -o noclobber
apt-get --simulate --no-install-recommends install haproxy
apt-cache show 'haproxy=<approved version>'
apt-cache show 'liblua5.4-0=<approved version>'
```

After independently reviewing both APT SHA-256 values, continue in the same dedicated Bash session.

```bash
mkdir -m 700 '<new download directory>'
cd '<new download directory>'
apt-get download 'haproxy=<approved version>' 'liblua5.4-0=<approved version>'
sha256sum '<reviewed haproxy deb>' '<reviewed liblua deb>'
```

Compare the downloaded package hashes with the independently approved APT SHA-256 values. In Bash, use the reviewed amd64 package filenames to extract just these two files into a new empty owner-only `tools` directory. Stop if either pipeline fails.

```bash
mkdir -m 700 tools
dpkg-deb --fsys-tarfile '<reviewed haproxy deb>' | tar -xOf - ./usr/sbin/haproxy > tools/haproxy
dpkg-deb --fsys-tarfile '<reviewed liblua deb>' | tar -xOf - ./usr/lib/x86_64-linux-gnu/liblua5.4.so.0.0.0 > tools/liblua5.4.so.0
chmod 0700 tools/haproxy
chmod 0600 tools/liblua5.4.so.0
```

Check both extracted file hashes against independently approved values before executing the binary.

```sh
sha256sum tools/haproxy tools/liblua5.4.so.0
```

Restrict the library path to this child process for the version check.

```sh
env -i PATH=/usr/bin:/bin LANG=C LD_LIBRARY_PATH="$(pwd -P)/tools" ./tools/haproxy -v
```

This is a local review with no package installation, service, routing, TLS issuance or rollout. A later installation is separate.

After the staged archive is verified, an optional non-root, no-listener rehearsal checks the staged gateway together with the private links. Use Python 3.12, OpenSSL, the independently checked HAProxy binary and its `liblua5.4.so.0` in the same parent directory, and one IPv4 actually assigned to the local Tailscale interface. Supply the separately verified lowercase SHA-256 of the staged `frontera` executable. This is different from the archive hash. Keep `test_gateway_staging.py`, `test_links.py`, `render_links.py` and all three `.cfg.in` templates together.

```sh
python3 -I -B '<absolute path to test_gateway_staging.py>' '<absolute staged release directory>' '<lowercase gateway executable SHA-256>' '<absolute privately extracted HAProxy binary>' '<local Tailscale IPv4>'
```

The expected successful output is `FRONTERA-GATEWAY-STAGING-OK`. The rehearsal uses temporary synthetic credentials and does not activate a listener or prove real connectivity.

Each role has a separate gateway listener and certificate. The gateway host needs `admin-server.pem`, `staff-server.pem`, `employee-server.pem` and `portal-ca.pem` in its TLS directory. Milepost needs `admin-client.pem`, `staff-client.pem` and `gateway-ca.pem` in its own TLS directory. Safeharbor needs `employee-client.pem` and `gateway-ca.pem` in its own TLS directory. Each server or client PEM contains that role's certificate and private key. Only the role's owner should hold its protected private key. Both ends validate the appropriate private CA. Use distinct serverAuth leaves with role-specific DNS SANs and separate clientAuth leaves. Do not use wildcard role certificates. The gateway checks the client leaf certificate's DER SHA-256 for each role. Each client checks the role's gateway server identity and CA.

For private link identities, use non-root Ubuntu Linux with Python 3.12, `python3-cryptography` 41.0.7 and OpenSSL 3.0.x. Keep `prepare_identity.py` beside the trusted `render_links.py`. Check the installed versions before use.

```sh
python3 --version
python3 -I -B -c 'import cryptography; print(cryptography.__version__)'
openssl version
```

Create a new request for each `admin-server`, `staff-server`, `employee-server`, `admin-client`, `staff-client` or `employee-client` role on its intended host. The tool creates a new `0700` request directory under a trusted private local parent, with `0600` files for the P-256 `<stem>.key` retained on that host and the public `<stem>.csr` for the trusted private issuer. It issues no certificate. The server example below needs the literal role DNS name. Client requests omit `--server-name`.

```sh
python3 -I -B '<absolute path to prepare_identity.py>' request admin-server --request-dir '<absolute new private request directory>' --server-name '<role server DNS name>'
```

Use separate private issuing roots for gateway and portal identities. The issuer checks each CSR out of band. Each leaf needs exact `CN=<stem>`, `CA=false` and only its matching serverAuth or clientAuth EKU. A server leaf has exactly one DNS SAN for its role. A client leaf has no SAN. Independently approve the public DER SHA-256 pins for the leaf and its direct same-side issuing root. Supply single-certificate PEM files, not chain bundles.

The strict direct profile requires current certificate dates, a self-signed root with critical CA capability, keyCertSign and subject key identifier, and a leaf with authority key identifier, digitalSignature, no certificate or CRL signing, and one matching EKU. The tool uses [OpenSSL strict verification](https://docs.openssl.org/3.0/man1/openssl-verification-options/) without system trust or an online revocation lookup.

```sh
python3 -I -B '<absolute path to prepare_identity.py>' stage admin-server --request-dir '<absolute request directory>' --tls-dir '<absolute private TLS directory>' --leaf '<absolute leaf PEM>' --issuer-root '<absolute same-side root PEM>' --leaf-sha256 '<approved lowercase leaf DER SHA-256>' --issuer-sha256 '<approved lowercase root DER SHA-256>' --server-name '<role server DNS name>'
```

Use the same stem and server name as the request. Client staging omits `--server-name`. Stage checks the leaf and matching key, then writes `<stem>.pem` into an existing owner-only `0700` TLS directory without overwriting. It does not install trust roots. The same-side root used for issuance verification is separate from the opposite side's public root required by the runtime templates. Verify that runtime root independently and use the approved client leaf pins in the plan. These private links do not use Azure signing certificates or Tailscale HTTPS certificates. Keep the prior working version until any later change is approved. On failure, leave it in place and remove only this task's identified temporary material.

### Pilot-only issuer alternative

When no private CA is available, the local `frontera-issuer` can issue two separate, short-lived pilot batches from public requests. The gateway batch requires exactly `admin-server.csr`, `staff-server.csr` and `employee-server.csr` in a dedicated directory. Their fixed DNS names are respectively `admin.frontera.internal`, `staff.frontera.internal` and `employee.frontera.internal`. The Milepost batch requires exactly `admin-client.csr` and `staff-client.csr` in a separate directory. Each request must match the tool's fixed role profile. Independently approve the lowercase SHA-256 of each complete CSR PEM file before use. Supply the pins in the fixed order shown.

```sh
'<absolute issuer executable>' gateway '<absolute gateway request directory>' '<approved admin-server CSR PEM SHA-256>' '<approved staff-server CSR PEM SHA-256>' '<approved employee-server CSR PEM SHA-256>'
```

```sh
'<absolute issuer executable>' milepost '<absolute Milepost request directory>' '<approved admin-client CSR PEM SHA-256>' '<approved staff-client CSR PEM SHA-256>'
```

Each run creates a separate in-memory issuer key for that batch and does not export it. The root and leaves are valid for 72 hours from issuance. Standard output is JSON containing public certificate PEMs and their DER SHA-256 pins. Those certificate pins differ from the input CSR PEM file hashes. Protect and independently verify the output before staging it with `prepare_identity.py`. The gateway and Milepost batches create different trust roots for their respective directions. Do not install either root in system trust. This issuer does not create a third client identity or grant assigned employee access.

Plan renewal and cutover before expiry. A new batch creates a new root, so review the affected peer trust and pins together. Keep the prior working version until an authorized cutover, retain a reviewed backout and clean up only task-owned temporary files. These local steps do not activate a route.

### Offline staff-only issuer modes

The staged issuer adds `gateway-staff` and `milepost-staff` modes for offline staff-only batches. Each takes an absolute dedicated request directory containing exactly two public CSR files and their independently approved lowercase SHA-256 hashes of the complete CSR PEM files, in admin then staff order. For `gateway-staff`, use `admin-server.csr` and `staff-server.csr`. For `milepost-staff`, use `admin-client.csr` and `staff-client.csr`. The gateway names remain `admin.frontera.internal` and `staff.frontera.internal`.

Each batch creates a separate in-memory issuer key and returns public certificates and DER pins. Its root and leaves have a fixed 90-day lifetime. The CSR input hashes and certificate output pins are different. Protect and independently verify the output before staging. Plan rotation across all affected trusted links before expiry, including peer roots and leaf pins. Retain the prior working version and a reviewed rollback for any later authorized cutover. These offline modes do not establish live adoption or automatic renewal.

For supplemental checks, use the isolated non-root Linux container with networking set to none and disposable `/tmp`. Mount the reviewed scripts, tests, templates and `deploy/apache/test_portal.py` under `/kit`. These tests do not activate a route.

```sh
python3 -I -B /kit/deploy/links/test_prepare_identity.py
```

```sh
python3 -I -B /kit/deploy/links/test_identity_links.py /usr/sbin/haproxy
```

To inspect a public client leaf certificate's pin in Bash, enable pipeline failure reporting and hash its DER encoding. Compare the result with the independently approved client leaf pin.

```bash
set -o pipefail
openssl x509 -in '<public client leaf certificate>' -outform DER | openssl dgst -sha256
```

The plan has `gateway_ip`, `gateway_tls_dir`, `milepost_tls_dir`, `safeharbor_tls_dir` and exactly three `roles`. Each role has `gateway_port` for the gateway Tailscale listener, `local_port` for the portal host's loopback listener, `go_port` for the gateway's loopback backend, `server_name` for its TLS server identity and `client_sha256` for the lowercase client leaf DER pin. Each role's value must be distinct within each of those five fields. The gateway address must be a canonical Tailscale IPv4. The following is synthetic illustration only. Replace every value with independently reviewed inputs before rendering.

```json
{
  "gateway_ip": "100.64.0.10",
  "gateway_tls_dir": "/review/gateway",
  "milepost_tls_dir": "/review/milepost",
  "safeharbor_tls_dir": "/review/safeharbor",
  "roles": {
    "admin": {"gateway_port": 21001, "local_port": 22001, "go_port": 23001, "server_name": "admin.example.invalid", "client_sha256": "1111111111111111111111111111111111111111111111111111111111111111"},
    "staff": {"gateway_port": 21002, "local_port": 22002, "go_port": 23002, "server_name": "staff.example.invalid", "client_sha256": "2222222222222222222222222222222222222222222222222222222222222222"},
    "employee": {"gateway_port": 21003, "local_port": 22003, "go_port": 23003, "server_name": "employee.example.invalid", "client_sha256": "3333333333333333333333333333333333333333333333333333333333333333"}
  }
}
```

For an actual private plan, first run the gateway's no-`-pilot` file check above and proceed only on success. Prepare a blueprint using the example's shape with `gateway_ip` and every role's `go_port` omitted. On non-root Linux, bind the blueprint to the same owner-only pilot file using canonical absolute paths. The binder takes the relay address and admin, staff and employee backend ports from the pilot file. Keep the original pilot file and broker secret local. Protect the blueprint, generated plan and each rendered output separately.

In a dedicated private directory, use `umask 077` and a new output name. The no-clobber setting prevents overwriting an existing plan. Proceed only if the command exits successfully. Inspect and remove only a partial output belonging to this task if it fails.

```sh
umask 077
(set -C; python3 -I -B '<absolute path to render_links.py>' bind '<absolute blueprint.json path>' '<absolute pilot.json path>' > '<new private plan.json path>')
```

Before rendering, recheck the completed plan against that same pilot file. A successful exit confirms the plan's relay address and role-specific backend ports still match. Stop on an error.

```sh
python3 -I -B '<absolute path to render_links.py>' bind '<absolute plan.json path>' '<absolute pilot.json path>' > /dev/null
```

The ordinary role renderer below does not perform this binding. Binding checks the file shape and role mapping, and does not replace the gateway's semantic pilot-file validation.

For each of `gateway`, `milepost` and `safeharbor`, render to a new private config file and check it using the role's local certificate files. The placeholders below name the selected role and local files. Run the check on each intended host after the needed certificates are available, without starting a service.

```sh
(set -C; python3 -I -B '<absolute path to render_links.py>' '<gateway|milepost|safeharbor>' '<absolute plan path>' > '<new private config path>')
```

```sh
haproxy -c -dW -f '<private config path>'
```

### Staff-only links

For the staff-only path, use a blueprint with only `gateway_tls_dir`, `milepost_tls_dir` and the `admin` and `staff` roles. Give each role its independently approved client leaf pin, server name, gateway port and local port. Omit `gateway_ip` and both `go_port` fields from the blueprint. Do not add a placeholder employee pin or Safeharbor entry. The staff-only server names must match the issuer's fixed admin and staff role names.

First run the gateway's no-`-pilot` check on the protected pilot file. That file still requires all four distinct gateway loopback ports, including employee and host ports. Then bind the staff blueprint to it in a restricted directory, with `umask 077` and a new output name. Continue only on success.

```sh
umask 077
(set -C; python3 -I -B '<absolute path to render_links.py>' bind-staff '<absolute staff blueprint path>' '<absolute pilot file path>' > '<new private staff plan path>')
```

Recheck an existing bound staff plan against the same pilot file with `bind-staff` before use. It checks the relay address and the admin and staff backend ports. It does not replace the gateway's semantic profile validation. Protect the plan and outputs separately, and keep the pilot file and broker secret local.

```sh
python3 -I -B '<absolute path to render_links.py>' bind-staff '<absolute staff plan path>' '<absolute pilot file path>' > /dev/null
```

Render the `gateway-staff` and `milepost-staff` components from the bound plan to separate new private files using the same no-overwrite and `haproxy -c -dW` checks above. The gateway uses `admin-server.pem` and `staff-server.pem` with the appropriate peer root. The issuer still produces three public server certificates in its gateway batch. This path uses only the two named server PEMs and the two approved client identities. It creates no employee route or third client identity.

```sh
(set -C; python3 -I -B '<absolute path to render_links.py>' '<gateway-staff|milepost-staff>' '<absolute staff plan path>' > '<new private config path>')
```

The staff-only renderer has an offline synthetic test. Run it from the source root in an isolated non-root Linux environment. Review its output without treating it as live-route evidence.

```sh
python3 -I -B deploy/links/test_staff_links.py
```

The Milepost admin local port feeds its protected bridge and the gateway sets the exact admin loopback Host. The staff and employee local ports are the respective Apache role-loopback ports. The links preserve the viewer Host and Origin. The gateway checks the role and limits routes before forwarding to the corresponding Go loopback port. Keep admin separate from browser routing.

Run isolated controls only by explicit choice in a disposable, non-root Linux container with networking set to none, writable executable `/tmp` and the reviewed source mounted read-only under `/kit`. The second check also needs the prepared release under `/tmp`, its independently checked gateway executable hash and 64-bit PHP with cURL, OpenSSL and `proc_open`. The first checks Apache through the links to synthetic role backends. The second checks the real PHP bridge through the links to the packaged Go gateway, including real assets, ticket-free WebSocket checks, synthetic proofs and Stop before attachment.

```sh
python3 -I -B /kit/deploy/links/test_links.py '<absolute HAProxy binary>' '<absolute Apache executable>' '<absolute Apache module directory>'
```

```sh
python3 -I -B /kit/deploy/test_gateway_links.py '<absolute HAProxy binary>' '<prepared release under /tmp>' '<lowercase gateway executable SHA-256>' /kit/portal/lib/frontera_bridge.php
```

For the separate portal-chain procedure, compile the server test binary from the Frontera `server` directory and use a disposable non-root Linux environment with only loopback networking. Mount the reviewed fixture under `/kit`, use a private writable `/tmp`, and supply absolute paths to the reviewed HAProxy and Apache executables, Apache modules, compiled test binary and staged web assets. The fixture also supports a source copy under `/kit/<name>/deploy`.

```sh
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go test -mod=readonly -c -trimpath -buildvcs=false -o '<absolute server.test path>' .
```

```sh
python3 -I -B /kit/deploy/test_portal_chain.py '<absolute HAProxy binary>' '<absolute Apache executable>' '<absolute Apache module directory>' '<absolute server.test path>' '<absolute staged web/dist>'
```

This procedure uses actual Go gateway handlers in the test binary with synthetic credentials and loopback relay through real Apache HTTPS and HAProxy private links for staff and employee. Apache and HAProxy carry browser signaling. UDP TURN media is separate. The procedure does not use the deployed gateway binary, Tailscale, the PHP UI or real hardware. The packaged gateway smoke above remains a separate check.

Both checks passed in a disposable Ubuntu 24.04.4 environment with HAProxy 2.8.30, Apache 2.4.58 and PHP 8.3.6. They use synthetic certificates and do not establish cross-host WebRTC, real client certificates, signing or a production change. For a later authorized supervised pilot, verify the gateway and its protected listeners first, then the gateway link, each portal-side link and finally the reviewed portal routing. Check role isolation, health and Stop at each step. Stop in reverse order, restore the previous reviewed routing and version, and remove only resources created for that task. Keep existing shared HAProxy configuration, services and tunnels untouched.

## Later supervised pilot checklist

The following is a review checklist for a separately authorized private pilot. It is not an activation command or a complete reverse-proxy configuration.

1. Confirm the reviewed kit, protected non-root service identity, current configuration, rollback owner and independent hashes. Review the secret separately. The Linux secret file must be a regular file owned by the running user, readable only by that user. Keep its value out of notes and command history.
2. Verify four distinct `127.0.0.1` loopback listener ports and the protected routes below. Existing options do not configure production reverse proxies or establish an off-box portal connection. Each off-box link needs its own private, authenticated encrypted transport. The standalone link source provides a design for these connections. Actual reachability and authentication still require verification. The admin link must terminate locally with the expected admin Host and add no forwarding headers.
3. For Milepost, review `managed_preview` and the matching `session_pilot` nomination. The legacy `managed_pilot` key takes precedence and suppresses session offers. Employee access separately needs `wfh_sessions` and current assignments. A nomination is discovery and scope, not session authorization.
4. Review the intended private Tailscale network, exact portal origins, Windows helper pins and two authorized device IPv4 addresses. The built-in TURN relay binds to the gateway's Tailscale IPv4 and restricts clients to the named viewer and host IPv4 addresses. No coturn or Cloudflare change is needed for this pilot.
5. Confirm health and both participants' visible Stop controls with synthetic data first. A matching host receipt is needed for confirmed termination. Record an unconfirmed outcome honestly. Real endpoint acceptance is a separate supervised check.
6. If anything is unexpected, send SIGTERM to the identified supervised foreground process and recheck readiness and that its listeners and relay are closed. Restore the previously reviewed version and configuration through the separately reviewed procedure. On a first installation with no previous version, leave the gateway stopped and remove only the pilot's own separately identified routing through the reviewed rollback procedure. Preserve prior files and leave unrelated services alone.

| Argument | Purpose for later review |
| --- | --- |
| `-pilot` | Select the private pilot mode. |
| `-pilot-admin-listen` | Private loopback admin listener for protected PHP requests to `/v1/milepost`. Never expose it through Serve. |
| `-pilot-signal-listen`, `-pilot-viewer-origin` | Staff loopback listener and exact HTTPS portal origin. |
| `-pilot-employee-signal-listen`, `-pilot-employee-origin` | Separate employee loopback listener and exact HTTPS portal origin. |
| `-pilot-host-signal-listen`, `-pilot-host-origin` | Separate loopback host listener and exact HTTPS origin pinned into the Windows helper. |
| `-pilot-secret-file`, `-pilot-scope` | Owner-only secret file and the exact scope fields `tenant_id`, `client_id`, `agent_id` and `staff_user_id`. |
| `-web` | The staged `web/dist` directory. |
| `-pilot-relay`, `-pilot-relay-ip` | Explicit `private` built-in TURN mode and the gateway's local Tailscale IPv4. |
| `-pilot-viewer-ip`, `-pilot-host-ip` | The two permitted client Tailscale IPv4 addresses. |

Both managed HTTPS viewers use same-origin `GET /frontera/ws`, mapped to the role-specific loopback `/ws`. The only portal asset routes sent to the gateway are `/frontera/managed.js`, `/frontera/managed-relay.js` and `/frontera/managed.css`. All other site routes, including `/ws`, `/ready` and PHP, stay with the portal. A direct staff gateway `GET /ready` reports `ready` true while healthy. The employee gateway listener does not expose `/ready`. The separate pinned native host origin uses `/ws`. Attended and HTTP loopback routes are unchanged. Preserve the expected Host and Origin and add no proxy identity or forwarding headers. The admin listener stays separate.

For a later reviewed Apache change, include the template once at server scope using `Include "<absolute path to frontera-portal.conf>"`. Inside each relevant existing HTTPS virtual host, before catch-all rewrites, use `Use FronteraPortal <canonical-host[:port]> <role-loopback-port>`. Replace the placeholders with the exact canonical authority and that role's distinct local loopback port. The include requires Apache modules `macro`, `rewrite`, `headers`, `proxy`, `proxy_http` and `proxy_wstunnel`, with SSL for the HTTPS virtual hosts. Keep stock `ProxyVia Off`. Keep portal identity headers and catch-all proxy rules away from these exact gateway routes. No production configuration change is established here.

Review and test the Apache change separately from gateway staging and real activation. Retain the prior site configuration and a reviewed rollback. If an isolated check fails, restore the prior configuration in that test environment and confirm ordinary portal routes remain intact. A real site change and rollback require separate supervised review.

Use the exact canonical private HTTPS origins for the reviewed route. A default HTTPS origin omits an explicit `:443`.

## Plan the host TLS route

Run the trusted staged gateway's no-`-pilot` profile check above first. Use that fully validated owner-only pilot file and keep it local. Privately confirm the host origin and both peer addresses against their intended device roles separately. Keep trusted copies of `check_host_route.py` and `render_links.py` together. On a dedicated VM with no existing Serve configuration, run the planner as a non-root user with Python 3.12 or newer. The command takes the profile path and puts no secret value on the command line.

```sh
python3 -I -B '<absolute path to check_host_route.py>' plan '<absolute pilot file path>'
```

Plan is read-only. It checks local Tailscale identity and online peers and requires empty Serve configuration. Its `argv` describes a foreground TLS-terminated TCP route to the profile's `host_signal_listen` only. It does not use a background option or PROXY protocol. Review the result privately. Do not execute JSON or unchecked output directly.

Start the reviewed foreground route only after supervised authorization and after confirming the dedicated host listener is healthy. Include the potential public certificate transparency disclosure in that review. Tailscale publishes the certificate DNS name in a public ledger. Do not route the admin listener, use HTTP Serve or Funnel, or change policy or services. Keep the Serve terminal open.

From a second shell, check the foreground configuration with the same profile. The result is redacted and describes configuration only. It does not prove credentials, network reachability or a session.

```sh
python3 -I -B '<absolute path to check_host_route.py>' check '<absolute pilot file path>'
```

Stop the task's foreground Serve with Ctrl+C before stopping the gateway. Recheck that Serve is empty and no unrelated state changed. Do not use a global reset. Follow the health and rollback checklist above. This procedure does not establish an activated route. See the official [Serve reference](https://tailscale.com/docs/reference/tailscale-cli/serve) and [HTTPS certificate guidance](https://tailscale.com/docs/how-to/set-up-https-certificates).

From the source root, the synthetic unit tests use process doubles and do not establish a real route.

```sh
python3 -I -B deploy/links/test_host_route.py
```
