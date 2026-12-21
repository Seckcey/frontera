# Dynamic fleet option

Keep the existing static pilot operational during rollout. Under `dynamic_fleet`, only a private authenticated console registration carrying `fleet=true` selects a 150-second lease and renewable grants. The nominated pilot retains the existing 45-second lease and fixed deadline. The first authenticated poll is due within 15 seconds. Dynamic clients refresh every 60 seconds while idle.

The host-only WSS route `/frontera/v2/wake` accepts a lease-bound hint subscription. Only trust `CF-Connecting-IP` when the upstream ingress overwrites it and the proxy accepts connections exclusively from that ingress. Verify this before activation. The loopback proxy strips client headers and rebuilds `X-Frontera-Wake-Source` on this route only. The relay allows one second to read the subscription, with eight incomplete handshakes per IPv4 address or IPv6 /64 and 64 overall. Missing source headers count only toward the total. Malformed or repeated source headers are rejected. IPv4-mapped IPv6 uses the same bucket as native IPv4. A new subscription authenticated against the current lease replaces the old one and releases its handshake slot.

A status request records demand for 60 seconds on that PC's current fleet lease, even without a socket. With a linked socket it can wait up to 900 ms for a fresh authenticated report. When the socket is blocked, a single Connect on the updated computer page checks status for up to 65 seconds. A fresh idle report with an explicit negative hint still waits for the next demand response. Only then can the page obtain a launch target. A ready status keeps requesting fast polls for up to 65 seconds to cover viewer preparation. Connect wakes a linked socket once the ticket exists, including a socket linked during launch. Escape cancels the wait. A report aged three seconds or more cannot admit a connection. The 60-second launch ticket starts only after Connect succeeds. For a non-fleet registration the relay checks the nominated technician at Connect.

When wake fails, the Agent schedules another authenticated poll 45 to 55 seconds from the last poll. A silent socket cannot defer the independent 60-second poll. With the original portal, the Agent follows a fallback report with three one-second polls so a launch can be picked up. This adds up to three requests per failed idle cycle even without a technician.

The updated private bridge sends `wake_hint: true` on fleet console polls. Only for a fleet lease and an opted-in poll does the relay add boolean `wake_pending` to the registered echo. True requests the three fast polls. False avoids the extra fallback traffic. A healthy silent socket reaching the scheduled minute never counts as a failure with either reply shape. Only an accepted in-order report consumes demand. The original bridge and fixed pilot keep their exact replies. Never list the old pilot Agent as a fleet release.

## Offline build and setup checks

On Windows, after building each Agent MSI, run `python -IB deploy/links/check_fleet_build.py gateway.json agent.msi` against the proposed dynamic gateway configuration. Require exit code zero before promotion. It compares the single machine registry value in the finished MSI with the exact validated `host_socket_target`, including any port. It neither installs the MSI nor reads the gateway secret.

For the link tests use non-root Linux, Python 3.12+ with cryptography available under `-IB`, and Go in PATH. Run `python3 -IB -m unittest discover -s deploy/links` and `python3 -IB -m unittest discover -s deploy/staff-v2` from the repository root. Use a private checkout under sticky `/tmp` or another trusted parent. Tools and ancestors must belong to root or the operator. Tools and non-sticky directories must have no group or world write bits.

The signed fleet console marker `hardExpiryMs=253402300799000` means no fixed end. A grant lasts at most 60 seconds and each extension requires current authorization. Stop, loss of a grant and the existing signed lease checks still apply. A relay revoke acknowledgment does not confirm cleanup on Windows. Keep the scope switched off and verify sessions after an unconfirmed withdrawal. A removal, demotion or unconfirmed withdrawal can take up to one grant interval after Milepost learns about it, plus any delay receiving ID changes.

Only a later fleet grant refreshes the relay's cumulative per-lane byte and frame allowances. Per-frame, rate, queue, progress and signed media lease limits stay in force. A late renewal cannot restart an ended session. One viewer accepts ordinary desktops, fixed console sessions and the exact signed renewable console marker.

The loopback `/readyz` handler reports lifecycle readiness, including when all 2,048 device slots or ten session slots are occupied. A full gateway declines additional work. Draining or shutting down the gateway makes it unavailable.

## Lab check

From the repository root on Linux run `bash lab/run-fleet-load.sh` with the Go toolchain in `server/go.mod` and at least 8,192 file descriptors available. The script raises only its own soft limit if necessary. It starts disposable loopback listeners and uses synthetic identities, the private HTTP handler in process and real WebSockets for the relay. The timed test lasts about 80 seconds and has a three-minute timeout after building.

The test holds 2,000 idle subscriptions and ten additional sessions, drops one idle connection and exercises a 50-second fallback. It checks fresh reports, all idle reconnects, at least 30 grant renewals, at least 3,000 bidirectional media exchanges, signed Stop receipts for all ten sessions and slot recovery. The test prints counts and the slowest ten-session batch. Test the edge, TLS, proxy, portal, Windows programs and real network separately.

## Activation and recovery

1. Keep fleet offers and the protected profile off. The idle readiness check requires relay revision `3e739a4` or later. Include the subsequent viewer preparation and launch wake fixes before enabling fleet traffic. Retain the prior proxy, binary, configuration and viewer. Verify backups, compatible portal readers and the reviewed viewer hashes. Verify ordinary desktop and fixed pilot sessions.
2. Drain the gateway. Install the compatible gateway and host-only proxy route. Check the static configuration first, then use `dynamic_fleet: true` without `additional_devices`. Check the trusted source, private readiness, viewer isolation, signed Stop and withdrawal. Repeat the fixed pilot test.
3. Verify the lab result, Linux race and gateway tests, signed upgrade and forward recovery packages, and physical acceptance. Verify update failure stops offers. Enable the approved fleet together only after these checks.
4. To withdraw, disable offers and the affected scope, revoke access, check termination and drain. Keep any unconfirmed withdrawal disabled. Restore the prior proxy, binary and configuration together and verify the static pilot and ordinary path. Keep the compatible viewer until all renewable sessions have ended. Recover upgraded PCs with the signed forward recovery release and preserve existing remote support settings.
