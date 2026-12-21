# Managed Milepost access

## Staff support on Windows

Use RustDesk normally. In Milepost, select **RustDesk didn't connect?** then **Connect with Frontera**, or use **Connect with Frontera** directly when offered. The sign-in option reads **Connect with Frontera (8 West ID sign-in)**.

The private Windows pilot uses the Milepost v2 tunnel. It requires current enrollment, staff access to the computer, standing approval for screen and control, and the selected machine and approved installer. The portal rechecks the enrollment, role, approval and installed parts. The Agent and viewer negotiate `frontera_console_v2`. The viewer and PC can move from 1.35.0 to 1.40.0 in either order. See the [Windows pilot procedure](native/packaging/WINDOWS-PILOT.md) for matching packages and recovery.

A technician can follow the Windows desktop through lock and sign-in. The compact tab starts with **Stop** visible on the right edge. Drag it vertically, fold it to a connected indicator or click the handle to show Stop again. Only the person at the PC can fold it. To request one step from the viewer, move the pointer away from the right edge and press **Alt+Up** or **Alt+Down**. On lock and sign-in only the technician can stop. Ordinary support outside the console pilot retains **Pause** and **Stop**.

In Westy, **Pause new Frontera sessions** keeps new requests out while the current connection continues. Choose **Allow Frontera sessions again** to resume. **Stop Westy computer control** applies to Westy separately.

Hiding or minimizing the viewer pauses keyboard and mouse input. In a test that simulated 12.6 seconds with the tab hidden, the Windows pilot viewer kept acknowledging pictures. Longer periods are unverified. The session still needs to renew.

Outside the Windows pilot, return to the viewer and click the desktop if needed. Control can resume even if the picture has not changed. In the pilot, control waits for the viewer to display a picture received after you return.

In the pilot, input pauses after 1.5 seconds without a fresh desktop. The viewer covers a stale desktop at five seconds and a stale protected screen at three. Stop, a screen change or loss of permission clears it immediately. Check what reached the computer before repeating a recent action.

If Stop is unconfirmed, the computer may still be connected. Choose **Refresh status**. Allow about a minute for cleanup and report a persistent problem. Reconnect when Ready. Viewing can resume while control waits for verified release of held input.

## Employee assignment source work

The `wfh_devices` service action lists only explicitly configured, current assignments for the authenticated customer owner, admin or staff identity. It rechecks the customer binding and current enrolled, online, non-isolated Windows device and returns an opaque reference and label. `mp_frontera_wfh_recheck` resolves that reference against a fresh binding and assignment. Expired, revoked, duplicate or changed assignments do not grant access. This list and `wfh_check` remain point-in-time eligibility checks and do not create a grant. A separate opt-in connection path uses the current employee assignment and signed device proof for connect, progress, viewer and Stop operations. The service rechecks assignment, customer binding and device state. Attempts and viewers are bounded by assignment expiry, proof freshness and session deadlines. Stop ends media access, with endpoint termination confirmed only by a matching host receipt. Safeharbor shows progress and provides Cancel and Stop. The native session source accepts an assigned handoff. A live employee connection remains unverified. Synthetic tests do not establish customer deployment.

The opt-in paired employee listener is source work. No employee listener is present by default. When configured in the isolated pilot, the staff and assigned employee browsers use separate listeners, pinned origins and browser paths for the same enrolled destination. The employee path has its own viewer binding and cannot use the staff browser origin. These boundaries use synthetic identities in the fixtures and do not establish real employee identity, Windows endpoint integration or real-pilot acceptance.

Private relay source also supports the optional pair `-pilot-host-signal-listen` and `-pilot-host-origin` for a distinct host signaling route. It accepts the native host on `/ws` through a separate loopback listener and a distinct pinned HTTPS origin, leaving the staff and assigned browser origins separate. The Windows helper's managed signaling origin and relay address are pinned together at build time. When the host route is omitted, the native host uses the staff-side listener. This is source and fixture work and does not activate a service or certificate.

Both managed HTTPS viewers use same-origin `GET /frontera/ws`, mapped to their separate role-specific loopback `/ws` routes. The Apache include covers that route and the three Frontera assets while ordinary portal routes remain with the portal. Native signaling stays on its separate pinned origin. Attended and HTTP loopback behavior is unchanged. Private reachability and authentication were exercised for the supervised staff pilot. Employee access remains unverified live.

The private [Ubuntu gateway review guide](deploy/UBUNTU-PILOT.md) covers staged review and a separate future pilot checklist.

## Separate managed relay fixtures

Earlier browser and attended helper observations are preserved in the history of this file at `689306a`. The following tests cover the separate managed relay and assignment paths.

The Frontera `web/tests/managed-relay.spec.ts` fixture exercises separate staff and employee browser origins with a synthetic native-origin host and real loopback TURN WebRTC. It checks wrong-page and wrong-role refusal without consuming valid keys, input, receipt-based Stop and replay refusal. With Playwright Chromium and Go available, run `npm ci`, `npm run build` and `npx playwright test tests/managed-relay.spec.ts` from the Frontera `web` directory. On Windows PowerShell use `npm.cmd` and `npx.cmd`.

The staff and employee browser fixtures also support `MP_FRONTERA_TEST_READINESS=1` on Windows with their respective explicit CNG test harnesses. The staff harness uses `--fixture-readiness-stdio` and the assigned harness uses `--fixture-assigned-readiness-stdio`. These paths exercise readiness and an exact repoll through local PHP and Go with synthetic browser journeys.

A separate loopback fixture starts real Safeharbor PHP pages and JavaScript, a signed Milepost endpoint and the Go broker. From the Milepost checkout, with the web bundle built, Playwright Chromium, Go and PHP CLI with PDO SQLite, mbstring, cURL and OpenSSL available, run `node portal/tests/frontera_wfh_browser_test.mjs "<Frontera server directory>" "<Safeharbor app directory>"` using local paths. Its default browser path uses one origin and a loopback transport seam with synthetic employee data, issuer feed, P-256 device and document. It covers typing, fullscreen, host-confirmed Stop and an unconfirmed result after assignment removal.

The optional combined employee relay fixture uses assigned transport and a synthetic document over WebRTC and loopback TURN. It keeps the PHP control page routes same-origin and uses separate loopback ports for private admin and staff, employee and native-origin host signaling. Set `MP_FRONTERA_TEST_RELAY=1` before the same command. In PowerShell, set `$env:MP_FRONTERA_TEST_RELAY = '1'` and remove it afterward with `Remove-Item Env:MP_FRONTERA_TEST_RELAY`. The separate `MP_FRONTERA_TEST_READINESS=1` option still requires the explicit Windows CNG harness. These disposable fixtures do not establish private TLS, a real installed Windows endpoint or customer acceptance. Check results for the revisions actually run.

## Existing source context

The pinned Milepost remote handoff checks signed-in admin or technician roles and resolves the device within the tenant. It is the existing remote flow. Frontera integration is separate. See [remote handoff](https://github.com/Seckcey/8westit_webapp/blob/c6fe0df577595a6f269b4881fcae521c4600453e/portal/public/remote.php#L14-L45).

The pinned enrollment path handles device enrollment and reattachment. Existing enrollment evidence records receipts and checks customer continuity. Those pieces inform the proposed binding and do not establish the new access flow. See [enrollment](https://github.com/Seckcey/8westit_webapp/blob/c6fe0df577595a6f269b4881fcae521c4600453e/portal/public/api/enroll.php#L174-L275) and [enrollment evidence](https://github.com/Seckcey/8westit_webapp/blob/c6fe0df577595a6f269b4881fcae521c4600453e/portal/lib/enrollment_evidence.php#L4-L17).

The pinned customer-device access rules distinguish seeing company computers from what a role may do. The employee access path remains separate from managed MSP support. See [customer device access](https://github.com/Seckcey/8westit_webapp/blob/c6fe0df577595a6f269b4881fcae521c4600453e/portal/lib/customer_device_access.php#L11-L32).
