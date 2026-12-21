# Dynamic fleet option

Keep the existing static pilot operational during rollout. Under `dynamic_fleet`, only a private authenticated console registration carrying `fleet=true` selects a 150-second lease and renewable grants. The nominated pilot retains the existing 45-second lease and fixed deadline. The first authenticated poll is due within 15 seconds. Dynamic clients refresh every 60 seconds while idle.

The host-only WSS route `/frontera/v2/wake` accepts a lease-bound hint subscription. Only trust `CF-Connecting-IP` when the upstream ingress overwrites it and the proxy accepts connections exclusively from that ingress. Verify this before activation. The loopback proxy strips client headers and rebuilds `X-Frontera-Wake-Source` on this route only. Missing addresses share the loopback bucket. Allow eight incomplete handshakes per IPv4 address or IPv6 /64 and 64 overall for up to three seconds. IPv4-mapped IPv6 uses the same bucket as native IPv4. Authenticated subscriptions release their handshake slots.

On a wake failure, the Agent schedules its next idle poll 45 to 55 seconds from the last poll, inside the 60-second launch window. Only genuine demand or active sessions use one-second polling. A status request waits up to 900 ms for a fresh authenticated report. A report aged three seconds or more cannot admit a connection. A disconnected or stale PC can still have a valid registration.

The signed fleet console marker `hardExpiryMs=253402300799000` means no fixed end. A grant lasts at most 60 seconds and each extension requires current authorization. Stop, loss of a grant and the existing signed lease checks still apply. A relay revoke acknowledgment does not confirm cleanup on Windows. Keep the scope switched off and verify sessions after an unconfirmed withdrawal. A removal, demotion or unconfirmed withdrawal can take up to one grant interval after Milepost learns about it, plus any delay receiving ID changes.

Only a later fleet grant refreshes the relay's cumulative per-lane byte and frame allowances. Per-frame, rate, queue, progress and signed media lease limits stay in force. A late renewal cannot restart an ended session. One viewer accepts ordinary desktops, fixed console sessions and the exact signed renewable console marker.

The loopback `/readyz` handler reports lifecycle readiness, including when all 2,048 device slots or ten session slots are occupied. A full gateway declines additional work. Draining or shutting down the gateway makes it unavailable.

## Lab check

From the repository root on Linux run `bash lab/run-fleet-load.sh` with the Go toolchain in `server/go.mod` and at least 8,192 file descriptors available. The script raises only its own soft limit if necessary. It starts disposable loopback listeners and uses synthetic identities, the private HTTP handler in process and real WebSockets for the relay. The timed test lasts about 80 seconds and has a three-minute timeout after building.

The test holds 2,000 idle subscriptions and ten additional sessions, drops one idle connection and exercises a 50-second fallback. It checks fresh reports, all idle reconnects, at least 30 grant renewals, at least 3,000 bidirectional media exchanges, signed Stop receipts for all ten sessions and slot recovery. The test prints counts and the slowest ten-session batch. Test the edge, TLS, proxy, portal, Windows programs and real network separately.

## Activation and recovery

1. Keep fleet offers and the protected profile off. Retain the prior proxy, binary, configuration and viewer. Verify backups, compatible portal readers and the reviewed viewer hashes. Verify ordinary desktop and fixed pilot sessions.
2. Drain the gateway. Install the compatible gateway and host-only proxy route. Check the static configuration first, then use `dynamic_fleet: true` without `additional_devices`. Check the trusted source, private readiness, viewer isolation, signed Stop and withdrawal. Repeat the fixed pilot test.
3. Verify the lab result, Linux race and gateway tests, signed upgrade and forward recovery packages, and physical acceptance. Verify update failure stops offers. Enable the approved fleet together only after these checks.
4. To withdraw, disable offers and the affected scope, revoke access, check termination and drain. Keep any unconfirmed withdrawal disabled. Restore the prior proxy, binary and configuration together and verify the static pilot and ordinary path. Keep the compatible viewer until all renewable sessions have ended. Recover upgraded PCs with the signed forward recovery release and preserve existing remote support settings.
