# Disabled staff gateway review candidate

This describes the review candidate through `60f2a52`. Installation and production release remain pending. Keep the units and timers disabled and do not replace the existing pilot. The first deployment requires a separately reviewed install procedure, target-specific checks, rollback and approval of the remaining gates below.

## Boundaries and routes

The intended relay and video service is self-hosted on `frontera-01`. Staff use the Milepost HTTPS origin in a normal browser. Viewer control and media WebSockets use that same origin. The intended host connection uses HTTPS/WSS through a separate host-facing name. This design does not require an endpoint VPN, changes to the browser or laptop, or changes to AWS RustDesk.

Browser traffic passes through the Milepost HTTPS vhost, the generated Apache include and the Milepost staff HAProxy loopback listener. It then crosses a TLS 1.3 mutual TLS link to the gateway staff listener and reaches the gateway viewer loopback listener. Host traffic passes through HTTPS/WSS ingress and the gateway host HAProxy loopback listener to the gateway host loopback listener. Only GET `/frontera/v2/control` and `/frontera/v2/media` are admitted to these paths. The gateway validates the respective Host and Origin, and the private links reconstruct the six WebSocket handshake headers. The host Origin is fixed to `https://frontera-host.invalid`. This value identifies the expected Origin and is reserved from use as a public service address.

Administrative POST `/v2/milepost` is a separate Milepost loopback-to-gateway mTLS link and gateway loopback listener. Do not publish it, `/readyz`, or the Go listeners via the host ingress. Each private role has its own certificate and fixed TLS server identity. Staff credentials cannot substitute for admin credentials. The broker coordinates scoped admission, renewable grants and signed Stop outcomes. A confirmed Stop requires host cleanup evidence. A missing receipt leaves the outcome unconfirmed. These source controls do not establish customer acceptance or real identity and device authorization.

## Configuration inputs

The gateway reads a UTF-8 JSON object with exactly these ten members. Duplicate and unknown members are rejected.

| Member | Requirement |
| --- | --- |
| `admin_listen`, `viewer_listen`, `host_listen` | Three distinct canonical `127.0.0.1:port` listeners, ports 1024 to 65535. |
| `viewer_origin` | Canonical HTTPS origin for the staff browser, without path, query or fragment. |
| `host_socket_target` | Canonical WSS origin for the host, without path, query or fragment. Ordinary endpoint DNS names must differ from the viewer hostname. Synthetic loopback may share the host with a distinct port. |
| `secret_file` | Canonical absolute path to the separate broker secret. |
| `tenant_id`, `client_id`, `agent_id`, `staff_user_id` | Positive signed 64-bit integers defining this gateway's scope. |

The renderer also requires a links JSON object with exactly `gateway_ip`, `host_ingress_port`, `gateway_tls_dir`, `milepost_tls_dir` and `roles`. `gateway_ip` is a canonical private infrastructure IPv4 address. Synthetic loopback is supported for tests. TLS directories are literal absolute paths. `roles` contains exactly `admin` and `staff`, each with `gateway_port`, `local_port`, `server_name`, and lowercase nonzero 64-hex `client_sha256`. The server names are exactly `admin.frontera.internal` and `staff.frontera.internal`. An optional `previous_client_sha256` must be present for both roles together. All current and previous pins must differ. Ports are unprivileged, and link, host-ingress and Go listener ports must all differ and not collide with endpoint ports. Synthetic loopback origins have additional distinct-port rules. See `deploy/links/render_staff_v2.py` for the complete validation contract.

Run the gateway renderer on non-root Linux with `python3 -IB deploy/links/render_staff_v2.py gateway /absolute/links.json /absolute/gateway.json`. Use `milepost` or `apache` in place of `gateway` for the other components. Select one component per invocation. Output is written to standard output, so protect the destination. It reads both bounded regular JSON inputs without symlinks or hard links. The gateway JSON must be owned by the invoking user with mode `0400` or `0600`. Keep plans, certificates and secrets out of source control and logs.

The gateway itself must run as an unprivileged user. Its configuration and secret are distinct ordinary single-link files owned by that user, mode `0400` or `0600`, on canonical paths without symlinks. The secret is 64 lowercase hexadecimal characters with at least one nonzero character, optionally followed by one newline. The systemd unit expects `/etc/frontera-v2/gateway/gateway.json`, `/usr/local/libexec/frontera-v2/frontera-gateway`, and `/usr/local/libexec/frontera-v2/check_gateway_ready.py`. The `frontera-gateway`, `frontera-gwlink`, and `frontera-mplink` users and groups are distinct static accounts in their respective units. The `frontera-gwlink` user and group run the gateway link using `/etc/frontera-v2/gwlink/haproxy.cfg`. They need read access to that configuration and gateway TLS files `admin-server.pem`, `staff-server.pem` and `portal-ca.pem`. The `frontera-mplink` user and group run the Milepost link using `/etc/frontera-v2/mplink/haproxy.cfg`. They need read access to that configuration and Milepost TLS files `admin-client.pem`, `staff-client.pem` and `gateway-ca.pem`. Protect private keys and maintain separate role identities.

## Preparation and checks

The templates target HAProxy 2.8 and Apache 2.4. The synthetic integration used HAProxy 2.8.30 on Ubuntu 24.04 and Apache 2.4.58. The service build used Go 1.27.5 and unit verification used systemd 255.4. Validate the actual target versions, Apache proxy/rewrite/header modules, certificates, network reachability and configuration before considering activation. The gateway unit orders after the gateway link and uses a config preflight followed by a bounded local `/readyz` check. The HAProxy units validate configuration before starting and before reload. A readiness response establishes local service readiness only.

For a future isolated installation, build and independently review the gateway binary from `server/cmd/frontera-gateway` and develop a separate release procedure with a pinned artifact and SHA-256. The earlier pilot archive and its preparation script belong to the pilot. Preserve the pilot and use a separately reviewed v2 gateway artifact. Prepare dedicated accounts, protected directories, role certificates, and rendered link and Apache configurations. Verify target paths, file access and users. Install the reviewed v2 files and units in a disabled state, then check configuration and dependencies without exposing routes. The gateway link precedes the gateway. The Milepost link is independent. Copying the units alone neither enables nor starts them. Verify their actual state on the target. Activation, boot behavior and route publication remain separate gates.

Before any release, obtain provider confirmation that the intended interactive encrypted WSS media use satisfies the applicable [Cloudflare application services terms](https://www.cloudflare.com/service-specific-terms-application-services/), and verify [WebSocket support](https://developers.cloudflare.com/network/websockets/) and the actual [Tunnel ingress configuration](https://developers.cloudflare.com/cloudflare-one/networks/connectors/cloudflare-tunnel/do-more-with-tunnels/local-management/configuration-file/). Offline cloudflared 2026.11.1 CLI validation and rule matching used synthetic `host.relay.test` with `^/frontera/v2/(control|media)$` to `http://127.0.0.1:28050`. The CLI matched the configured `http_status:404` catchall for admin, readiness, a wrong hostname and extra suffixes. No HTTP response was observed in this offline check. This is local configuration evidence. Live Cloudflare and real Chrome acceptance tests remain pending.

Also verify the exact candidate end to end with synthetic identities and data, both role boundaries and negative routes, certificate rotation overlap and expiry alert delivery, boot and restart behavior, host cleanup and signed Stop, and real client acceptance. Preserve a verified previous release and configuration. If an activated future release fails, stop new admissions, handle active sessions and report any unconfirmed cleanup, withdraw its ingress and restore the reviewed previous files and configuration under the release procedure. Verify health and ownership before restoring service. Do not infer rollback success from a unit status alone.

## Certificate overlap rehearsal

The synthetic rotation runner requires a non-root Linux user, Python 3.12 or newer, and `cryptography` available to Python under `-IB`. It also requires `/usr/bin/openssl` with the certificate generation and verification options used by the tests, an executable reviewed issuer, and HAProxy. Use a network namespace with only loopback, mounted procfs and a writable local `/tmp`. Prepare the isolated environment and dependencies before running the following command from the checkout root. Substitute the absolute issuer and HAProxy paths for the examples.

```bash
python3 -IB deploy/links/test_staff_v2_rotation.py /kit/bin/issuer /usr/sbin/haproxy
```

The rehearsal creates synthetic certificate generations A and B and runs two HAProxy masters. It adds both trust generations, rotates gateway servers and then Milepost clients, checks fresh TLS certificate fingerprints, rolls clients and servers back while holding two WebSockets, and checks that a rejected configuration leaves active workers and sockets intact. It drains old workers and checks rejection of retired client and server CAs before restoring B-only links. The runner cleans up its own processes and loopback listeners. The recorded Linux run and repeat passed. This evidence applies to the synthetic rehearsal, not a live rotation or a boot test.

## Certificate expiry check

`deploy/links/check_staff_identity.py` reads a trusted local inventory and the actual rendered HAProxy configuration and TLS files. It requires Linux, Python 3 with `cryptography`, isolated `-IB` execution, and the matching unprivileged `frontera-gwlink` or `frontera-mplink` account. Each side has its own root-owned, link-group-readable `identity-inventory.json` at `/etc/frontera-v2/<side>/identity-inventory.json`. This is a protected public certificate inventory and must be independently reviewed against the approved issuer receipts and rendered configuration. It contains no private keys. Use a root-owned single-link inventory with group `frontera-<side>` and mode `0440` or `0640`. Follow the checker's ownership and path requirements for the configuration, parent directories, TLS directory and certificate files.

The JSON object has exactly `side`, `config_sha256`, `tls_dir`, `active_local_batch` and `batches`. The side is `gwlink` or `mplink`, the hash is the lowercase SHA-256 of that side's exact `haproxy.cfg`, and the canonical TLS directory is beneath that side's `/etc/frontera-v2` directory. `batches` contains `current` and optionally `previous`. Each batch contains exactly `local` and `peer` public issuer receipts. A receipt has `mode`, `root` and `leaves`. The root has `pem` and `der_sha256`. The ordered admin and staff leaves each have `stem`, `pem` and `der_sha256`. On `gwlink`, local receipts use `gateway-staff` with `admin-server` and `staff-server` stems, and peer receipts use `milepost-staff` with `admin-client` and `staff-client` stems. On `mplink` these local and peer assignments reverse. Certificate PEM values are JSON strings. Pins identify certificate DER, not CSR hashes. The checker verifies the receipts, keys, trust bundle, rendered paths and gateway client pin order.

During overlap `active_local_batch` may be `current` or `previous` independently on each side. The gateway client ACL lists current and then previous pins, regardless of which local batch is active. Include both peer roots in the matching trust bundle. Expiry considers both batches until the previous batch is deliberately retired. Preserve and review both sides' old certificates, pins, configurations and rollback sequence until cutover is accepted. The checker reads local state and does not rotate certificates or send alerts.

For each role the checker writes one bounded line with its role, whole days to earliest relevant expiry and severity, such as `admin 45 ok`. At 30 days or less severity is `warning`, at seven days or less it is `critical`, and expired certificates report `0 expired`. Missing or invalid inputs report `unknown missing` or `unknown invalid`. Invalid, missing and expired results exit nonzero. Warning and critical results exit zero, so monitoring must inspect the actual severity text. A future alert integration must be separately configured and verified.

The template service invokes `/usr/bin/python3 -IB /usr/local/libexec/frontera-v2/check_staff_identity.py` with the side as its instance, under the corresponding non-root link account. The companion persistent daily timer is supplied for each side but remains disabled and uninstalled for this review candidate. The checker and unit tests can be run from the checkout root with Python 3 and `cryptography` available.

```bash
python3 -IB deploy/links/test_check_staff_identity.py
python3 -IB deploy/systemd/test_units.py
```

The ownership test within the checker suite requires Linux root inside a disposable isolated test environment, a writable disposable `/run`, and permission to change file ownership and switch effective UID and GID. It is skipped under a non-root runner, which yields ten passing tests and one skip when the others pass. The recorded isolated Linux root run and repeat passed all 11 checker tests and 20 unit tests. Root is only for that isolated ownership test. The deployed checker requires the matching non-root link account.

For the recorded unit verification, the service and timer templates were staged in `/etc/systemd/system` inside a temporary container with their expected executable dependencies present. From there the instance names were verified without activation.

```bash
systemd-analyze verify --man=no frontera-cert-check@gwlink.service frontera-cert-check@mplink.service frontera-cert-check@gwlink.timer frontera-cert-check@mplink.timer
```

Verification passed with systemd 255.4. These checks did not start the timers or verify boot behavior, actual alert delivery or target installation.

## Evidence limits

Synthetic Linux tests exercised routing, role certificates, rejection and six-header delivery. On the tested HAProxy 2.8.30 Ubuntu build, identical duplicate Host fields were normalized to one upstream Host at each tested listener. The H1 parser also normalized `Upgrade, close` and `close, Upgrade` to `Connection: Upgrade` at the staff and host listeners. The tested Apache viewer rejected these forms. At both admin links, orphan Upgrade fields or orphan Connection upgrade tokens were normalized before an ordinary synthetic POST, while a paired WebSocket upgrade with key and version was rejected and an incomplete paired upgrade closed with zero backend arrivals. These observations apply to the tested build and inputs. Raw-header rejection requires separate verification. Retest the exact deployed proxy build. Live provider, Windows Chrome, boot, alert delivery, real PHP integration and client acceptance remain separate gates.
