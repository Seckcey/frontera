# Private Windows pilot preparation

## 1.40.0 private build preparation

The forward set is Agent 1.40.0, Westy 0.1.43 and helper 0.1.26 with the matching peer, verifier, catalog and two notices. Only the signed, approved set can advertise `frontera_console_v3`. Leave 1.33.10 through 1.35.0 on their original v2 route and Stop protocol. The older instructions below describe those builds.

### Offline checks

Use the shared low-priority build queue, an x64 MSVC 14.52.37025 developer shell and new private output directories. Use cached dependencies with network restore disabled. Neither installed services nor a desktop are needed.

1. Run `native/Test-FronteraDirect.ps1 -SodiumDirectory <verified-sodium-root> -OutputDirectory <new-output>`. It checks the kit reader with synthetic files, runs both vector sets, the state and transport tests, and the helper against a simulated desktop. It links two offline images for import inspection. Never install or package those images.
2. Build the Agent's `FronteraTunnel.Tests` project. Run its executable separately with `--console-contract`, `--console-wire` and `--direct-offline`. Run `agent/installer/tests/Test-FronteraDirectInventory.ps1` for version checks and `native/packaging/Test-FronteraCoreInventory.ps1 -AgentDirectory <agent-folder>` to compare the signed MSI reader with WiX.
3. In `agent/FronteraTunnel.StopProof.Tests`, build the offline signature verifier with `go build -p 1 -o <private-output>/verifier.exe .`. Use `GOPROXY=off`, `GOTOOLCHAIN=local` and `GOMAXPROCS=2`. Compile the StopProof test project's sources with `agent/FronteraTunnel.DirectTests/DirectVectors.cs` and entry point `DirectVectors`. Give that runner the exact `native/direct_vectors.txt` and verifier paths.
4. Run `FronteraTunnel.Tests.exe --direct-peer <new-output>/played-proofs.txt <private-output>/verifier.exe`. These five independent decisions use fresh synthetic keys. The temporary file contains public test keys and signed records only. The cases exercise both timely positives, a wrong signer, absent receipts and the exact exclusive cutoff.

### Real peer build, after dependency approval

Supply local checkouts of [libdatachannel 0.25.0](https://github.com/paullouisageneau/libdatachannel/commit/af4d275e6a61ba3da7ed83dec8d2edb63f51a2bc) with its pinned libjuice, usrsctp and plog submodules and [OpenSSL 3.5.10](https://github.com/openssl/openssl/commit/938b2b47eb2a7c2d12fd0f23aa14b560249883ca). The adapter follows the [C API](https://github.com/paullouisageneau/libdatachannel/blob/v0.25.0/DOC.md). Only the peer links these libraries.

Run `native/Build-FronteraRtc.ps1 -DataChannelSource <rtc> -OpenSslSource <ssl> -OutputDirectory <new-output>` with CMake, Perl, NMake, Git and tar available. The script archives the pinned revisions locally, builds the static x64 /MT data-only kit and records the notices, source and file digests. Retain these archives and review the inventory independently. Pass the approved digest and kit to the existing native build using `-RtcInventorySha256 <digest> -RtcDirectory <new-output>/kit -SodiumDirectory <verified-sodium-root>`. Supply the usual product inputs separately.

Before a pilot, verify the real imports, private route, fallback, Stop and joined viewer behavior. Both final packages must be under 30,000,000 bytes each. Confirm the approved recovery components for Agent 1.40.1 and Westy 0.1.44, withdraw new v3 grants and settle active attempts before replacing the set. The recovery rehearsal uses the existing pre-console source and assumes no recovery helper.

## 1.35.0 candidate

On the shared desktop, drag the words on the Stop tab up or down. The right arrow folds the tab to a narrow button that still says someone is connected. Drag that button to move it, or click once to bring Stop back. For the keyboard, press Ctrl+Alt+F10 (Ctrl+Shift+F10 if the first shortcut is taken) and use Up, Down, Home or End. Enter activates the focused button. Folding and resizing stay local. A steady blue edge appears when Windows can exclude it from capture.

Click a viewer **Stop tab** arrow or use Tab and Enter or Space to request one vertical step. The PC discards competing steps, including repeats within a second, queued input, touch or pen contact, and a pointer within 48 display-independent pixels of either position. Input pauses for new proof after a move. Two fresh pictures on the same screen let the viewer report a declined step. A receipt already in flight cannot extend the step's 250 ms deadline.

If the Stop tab did not move, the pointer may be too close. The PC also checks the technician's pointer, even on a headless PC. Move the pointer away from the tab and try again. After touch or pen input, you may need to move the mouse first.

Windows can deliver a press between the final check and the move. For about 400 ms a second window at the old position keeps Stop clickable and absorbs other clicks there without taking focus. During that time a press on either Stop ends the session immediately, even if the release lands elsewhere. A folded handle can still reveal Stop. This cannot protect a later click after that window closes or an event Windows directs elsewhere. Before signing, check repeated steps against real mouse, touch and pen input, including a click at the old position over a harmless test button.

Package the helper with `-ProductVersion 0.1.24`. Install the matching Agent 1.35.0, Westy 0.1.39, console helper and media peer together. The viewer and PCs can be updated or rolled back in either order with 1.33.10 and 1.34.0. The viewer enables quality only after acknowledging the first ordinary desktop JPEG carrying the peer's `FC02-Q=1` comment. Without that offer it sends no preference. The new viewer requires a second consecutive comment FC02-M=1 for movement. On a desktop with control it sends FC02 op 11 with the current stamp, acknowledged frame and one byte (0 up, 1 down), signed inside the encrypted FrameAck record. The peer forwards the original proof over the private FHP1 link. The helper checks it independently. Older viewers ignore the new comment. The Agent requests a tab position only from helpers with resource 42003. Without a request the helper keeps the original reply length.

Automatic keeps the existing picture settings. Sharper text spends more of the available picture budget on detail. Faster limits picture size and defers optional sharpening until the picture is still. The choice applies to the ordinary desktop. Lock, sign-in and approval keep their existing settings.

The peer keeps the selected quality for follow-up pictures after a step or a delayed renewal. Only line recovery uses the smaller budget. The next usable capture starts after the painted receipt, even within a single clock tick. A fresh picture uncovers immediately. Focus the connection label for the viewer's round trip to the Frontera service and renewal gaps while the tab was visible. This includes browser and service time and excludes the computer's connection.

## Picture delivery in Helper 0.1.20

On December 18 a computer renewal expired after 2,734 ms with a 93 KiB
picture still awaiting acknowledgment. Pictures and signed renewals travel
in order. A relay can accept a picture while delivery to the laptop is
still slow. The local queue may already be empty. In a lab simulation,
a drop to 240 kbit/s reproduced this timeout with 90 and 92 KiB pictures.
The tower does not measure the speed of the laptop connection.

The helper starts with a 40 KiB allowance for pictures awaiting display.
It adjusts between 32 and 48 KiB using verified display acknowledgments.
Both pictures count if a small update is still outstanding. The helper
includes encrypted record overhead, checks the allowance again after
encoding and skips a picture that no longer fits. It tries full resolution
first. Busy screens can look softer while the helper reduces image size.
The signed deadlines, required renewals, cleanup checks and Stop are
unchanged. A sustained interruption can still end the session.

Keep the signed 0.1.19 installer and its verification records available for
supervised recovery. Upgrade only the idle pilot tower. Keep Agent 1.33.7,
Companion 0.1.32, the deployed viewer and the single-device relay unchanged.
Check the installed signatures and Ready status before the laptop connects.
During a 15-minute run, read text, open Start, move the pointer, type in a
scratch window and include three idle minutes. Use Stop and check both
cleanup on the tower and confirmation in Milepost. Reconnect and repeat
Stop without restarting the Agent. A timed-out session does not qualify.

## Viewer timing and capture shutdown in Helper 0.1.19

The laptop lost its own renewal after 12 minutes and 42 seconds on
December 18. The Windows helper was still receiving its own signed replies.
At the last sample the computer had waited 2,460 ms for the viewer's
renewal and 2,598 ms for a picture acknowledgment. These measurements do
not establish whether the delay began in the laptop or on the network.

Both the staff viewer and Windows host can answer a fresh challenge after
260 ms. This keeps each side below the relay's limit of four answers per
second. With the old 400 ms Windows interval, a delayed reply with 475 ms
left sometimes expired before the next 100 ms wake could send a response.
The host still needs both signed renewals to advance for each new grant.
A timer, a native wake on Windows, a viewer display update or a verified
peer renewal can service the same pending challenge only once. None changes
the signed deadline or revives an expired grant.

If a timeout occurs, copy the entire status message before closing the tab.
It can include the wait stage, time since the request and computer
renewal, largest display callback gap
since the last local renewal, queued bytes in KiB and tab visibility. Those
measurements remain local and cannot confirm Stop.

An idle capture thread can expire just before the Windows link watchdog.
Both paths stop sharing immediately. When no capture or buffer is outstanding,
the helper can complete the existing cleanup handshake in either order.
Missing work, an actual worker fault, a missing drain or missing signed
evidence still precludes confirmation.

Use this private upgrade on the pilot tower only. Verify publisher and
receipt matches with Agent 1.33.7 and Companion 0.1.32 before upgrading the
helper. Retain the signed 0.1.18 installer, its verification records and
the previous viewer files and configuration together for supervised recovery.
Do not change the enrollment or update holds. Verify the new helper, its
UI files, the Agent check-in and the original device selection. Follow the
live acceptance checks below before any wider rollout.

## Windows renewals in the 0.1.18 helper

At 21:13 UTC on December 18 the laptop reported a computer renewal timeout
after 2,747 ms with 2,746 ms available. The final transport grant on Windows
was 2,438 ms old. The last screen request was 2,604 ms old. The Agent was
still responding. Windows released input but the service did not confirm
Stop. The existing event cannot identify the cause of the gap.

With the old host, delaying the browser's renewal and screen timers together
reproduced a computer timeout. The live Windows panel now posts a wake-up at
most every 100 ms. A verified viewer renewal can also wake a pending response.
The host answers only an existing challenge after the normal 400 ms interval.
It requests a frame only if one is due. The original deadlines, consent
checks, input release, signed Stop evidence and independent watchdog remain
in effect. A wake-up cannot start a session or extend a grant.

On Stop, Windows Application event 8201 adds the following measurements.
The values are local to the helper. No screen contents, input, keys, device
names or session identifiers are logged.

* `pulseAge` is the age in ms of the last timing report from the embedded
  browser. Other values describe that sample. Ages saturate and 9999 can
  mean no measurement.
* `local`, `peer`, `sent` and `ack` measure ms since the computer renewal,
  viewer renewal, challenge response and acknowledged picture respectively.
* `queueKB` and `frameKB` give the local media queue and oldest unacknowledged
  picture sizes in KiB. They do not measure a queue elsewhere on the route.
* `paceLate` and `frameLate` are peak timer delays in ms. `pending` is 0 for
  no challenge, 1 for scheduled or 2 for awaiting a response. `frameState`
  is 0 for idle, 1 for capture, 2 for encoding or 3 for awaiting paint.
  `hidden` records the browser's document visibility flag.

### Install and recover the matched private pair

The publisher certificate changed when Microsoft signed Helper 0.1.18.
Keep the requirement for the same publisher certificate across all three
programs. This release pairs Helper 0.1.18 at `076be60d` with Agent 1.33.7
and Companion 0.1.32 at `7437e772`. Only version numbers and the corresponding
test expectation changed in the Agent and Companion source. The pilot viewer
remains at `934f7b75`. Keep these installers private.

1. Use the supervised Windows upgrade on the pilot tower only. Verify both
   installers against their receipts, the existing enrollment, the idle
   desktop, zero queued or running tower jobs and no open support attempt.
   Keep the previous two signed installers and their verification receipts
   together. Check RustDesk is running and leave it running.
2. After Windows elevation, recheck the tower and exit the old Agent service
   process before verifying the files. Install the core package first.
   Wait for the new service to start, then stop it and wait for its process
   to exit. Check the two new executables and all five installed helper
   files before the helper upgrade. Use the no-restart option for both
   installers. Record each result and verify the Agent is running again.
3. Verify the three installed executables, helper UI, publisher, product
   registrations, Agent check-in and the original device in Milepost. Keep
   the pilot scope unchanged. If an installer fails, preserve its result,
   check the actual versions and keep Frontera out of service until a
   matched set verifies. For supervised recovery use the original Agent
   1.33.6 and Companion 0.1.31 core with Helper 0.1.17 and their original
   certificate pin. Preserve enrollment. Never accept a mixed set.

The old host reproduced a computer timeout and an unconfirmed Stop when
screen and renewal timers were both delayed. The new host ran for over
15 minutes with 54 simulated viewer interruptions, 1,894 grants and 335
pictures. The test used two browser clients and a simulated Windows
bridge. Delayed confirmation passed when delivered in order. A missing
receipt correctly left Stop unconfirmed.

For live acceptance connect through Milepost on the laptop. Check the
picture, Start menu, typing and mouse input. Include at least three idle
minutes in a 15-minute run, check a screen change, use visible Stop, and
verify confirmation, helper exit and Ready. Reconnect and Stop a second
time without restarting the Agent. Leave fleet rollout on hold until
these live checks pass.

## Viewer renewal with the installed 0.1.17 helper

On December 18 the laptop stopped after 78 seconds. The viewer had 1,523 ms
available and observed expiry at 1,537 ms. The portal confirmed Stop and the
tower returned to Ready on the same Agent process. A synthetic viewer clock
1,475 ms ahead combined with a 1,350 ms delay sending a renewal reproduced
the 1,523 ms window. Either condition alone passed. The laptop clock and
the actual path delay were not measured.

The first signed viewer reply has to pass the original deadlines. The viewer
uses the request time and the verified gateway expiry minus the signed
remaining lifetime to estimate how far its clock is ahead. The estimate
charges the whole outbound delay, reserves another 100 ms and corrects at
most two seconds. It is fixed for that connection. Later signed renewals
use the same time reference for the two parties. A verified computer renewal
can also wake a deferred viewer timer once its normal 400 ms wait has passed.

The gateway still sets expiry. The viewer still counts time from the request,
honors shorter grants, and stops if either previous deadline has passed.
The separate session limit, visible Stop, signed confirmation and Windows
clock settings stay unchanged. A stale or missing receipt must never produce
a confirmed Stop.

Deploy only the private viewer script, its matching manifest and script hash
under the existing release locks. Keep the prior three files together for
rollback. The installed helper, Agent and Companion stay in place. Open a
fresh viewer from the computer page after the change. Check readable text,
input, idle time beyond 15 minutes, deliberate Stop and a new connection
without restarting the Agent. Record the live result separately from lab tests.

## Screen delivery in the 0.1.17 candidate

The laptop reported a computer renewal timeout with 1,636 ms available.
Milepost confirmed the remote Stop. Windows separately logged a pipe closure
before it could confirm its final cleanup write. Check the helper exit, local
cleanup and availability for a new session independently of the viewer result.

Screen updates and computer renewals share an ordered connection. Even one
large image can hold a renewal past its deadline. The production helper starts
with a 56 KiB JPEG budget and limits it to that size after a second without
a paint acknowledgement. It uses authenticated paint round trips to adjust
between 32 and 96 KiB. It tries the full resolution first and reduces quality
and dimensions as needed. A picture larger than 8 KiB on the wire must be
acknowledged before another picture can follow. Small pictures still have
a two-picture limit. Stop and signed renewals do not wait for a paint.

Validate both a slow connection and an outage. The synthetic 680 kbit/s test
with a viewer clock 1.35 seconds ahead reproduced a computer renewal timeout
on 0.1.16. A 231,606-byte update queued for 2,725 ms. The new helper sent a
48,461-byte update in 570 ms. These are lab conditions. The laptop's actual
clock offset and delivery rate are unknown. A longer interruption must still
clear the picture and stop the connection. No signed cutoff changes.

For pilot acceptance, check the laptop for at least 15 minutes, including
idle time, legible text, a visible response to input, deliberate Stop and
a fresh connection without an Agent restart. Retain signed helper 0.1.16
and its verification receipt for supervised rollback on an idle tower.

## Laptop renewal observations with helper 0.1.16

The signed tower update installed on December 18 at 00:12 UTC. The next
laptop connection lasted 8 minutes 7 seconds. The viewer reported a renewal
timeout and confirmed Stop. Windows had a 340 ms old grant and had waited
2,008 ms since the last frame request. Faster renewals alone did not prevent
the failure. These numbers do not establish which renewal expired.

The viewer now distinguishes a missing computer renewal, a missing viewer
renewal, both deadlines passing, and a reply arriving too late. Elapsed time
starts at the last accepted renewal on that side, or at the request for a
late reply. The available time is the remaining monotonic deadline at that
point. The wall clock may also end the session. The viewer displays this
information locally. It never sends it with Stop. Copy the full message if
a session ends early. Confirmation describes the shutdown only.

## Staff host renewal after the second laptop timeout

After the clock correction, the laptop reported a renewal timeout at 11 minutes
38 seconds. This time Windows completed cleanup and the tower returned to Ready.
The event showed a recent grant but no new screen request for about two seconds.
The live record cannot distinguish a delayed host message from a viewer delay.

The lab reproduced the message by holding the tower's outbound screen and
renewal messages in order for 2.4 seconds. The new staff host requests renewal
every 400 milliseconds even when its own clock is accurate. Previously it could
wait 800 milliseconds. The signed three-second maximum and the separate
30-minute session limit still apply. An interruption that runs past a signed
deadline must still end the connection and clear the picture.

The change is in the host script embedded in the Windows helper. It requires
a new reviewed, signed helper. The browser viewer has the same bytes as the
pilot release. Verify both prompt and interrupted Stop, a fresh connection
without an Agent restart, and idle time beyond 15 minutes on the laptop.

## Recovery after a connection timeout

The installed tower helper is 0.1.15. The next candidate changes the helper's
cleanup after a link deadline. If the browser never sends DRAIN, the helper
reserves the last second of the existing 2.5-second window to report verified
input release and screen buffer return. It reports incomplete work. A normal
DRAIN still uses the full confirmation path. This change does not renew access,
alter a signed deadline, or turn an unconfirmed Stop into a confirmed one.

For an early disconnect, compare the Windows clock with the relay and Milepost.
The signed transport lease lasts at most three seconds. A tower clock 2.65 seconds
ahead leaves at most 350 milliseconds before network and processing delays.
Check Windows Time with `w32tm /query /status` and measure the offset with
`w32tm /stripchart /computer:time.windows.com /samples:5 /dataonly` on a
standalone PC using that provider. Use the organization's configured source on
managed devices. Correct the clock while idle and verify the offset again.

Before accepting the candidate, test normal Stop and an interrupted connection.
Check that the helper exits, held input is released, Milepost returns to Ready,
and a fresh connection succeeds without restarting the Agent. Keep the previous
signed installer available. The missing-DRAIN test covers one teardown failure.
It does not prove recovery if the service closes the pipe before local evidence
arrives.

## Staff pilot on 17 December 2026

The tower received 0.1.14 with Agent 1.33.5 and Companion 0.1.30. The old and new signing certificates differ. Keep all three programs on the same verified certificate. If an upgrade needs to release the signature library, wait for the Agent process to exit and recheck the files exclusively before running the helper installer.

Typing and repeated Windows Start clicks worked. The connection ended after 86 seconds with a capture deadline while a renewed grant was arriving. The tower clock measured about 1.56 seconds ahead of the gateway. A simulated fast clock and independently paced renewals reproduced a missed deadline. The test cannot establish the exact timing of every message on the live connection.

The 0.1.15 candidate requests a host lease every 400 ms instead of 800 ms when less than two seconds of the signed lease are usable at the host. The helper still needs both signed leases to renew before it can issue the next native grant. Neither clock can extend an expired grant. The current pilot still has a separate 30-minute session ceiling.

Repeat the laptop Start and typing checks, stay idle for at least three minutes, and confirm Stop at both ends. Keep the signed 0.1.14 installer for recovery. Do not expand the pilot while the live check is open.

### Earlier 0.1.14 candidate

Helper 0.1.13 installed on the tower. The first live Start test ended on a transport deadline with a clear panel and an unconfirmed Stop. A slow downstream link reproduced a failure in the lab even with an empty local send queue. The incident log by itself cannot establish network speed or identify the failing hop.

The 0.1.14 candidate waits for an authenticated paint acknowledgement before sending another picture after a large update. It permits at most two unacknowledged pictures, and only when the first is 64 KiB or smaller on the wire. The receiver still verifies the frame and lease. Renewal and Stop records remain independent of picture admission. No deadline or authority changed. Event 8201 records the ages of the initial native paint proof and latest accepted browser grant, and the grant's original time to live, in milliseconds. An age of 9998 means at least 9998 ms. An age of 9999 means unavailable. The initial proof alone cannot measure ongoing viewer activity.

Repeat the laptop Start, typing, idle and Stop checks before wider release. Keep the signed 0.1.13 installer as the rollback copy.

## Staff pilot on 16 December 2026

On the tower, helper 0.1.12 ended a session when the operator opened Windows Start. The last frame was recent and cleanup completed. A separate local check with no sharing found that Windows diverted both button hits for about 47 ms while the panel remained unobscured. This reproduced a reason to stop in the old code. The previous event cannot identify which panel check failed.

During active staff sharing, only a failed button hit with an intact panel and a complete, clear scan may delay the existing single reinspection by 120 ms. The UI thread does not dispatch new remote input, frames or visibility replies during the wait. Cancellation and local button input interrupt it. No deadline moves. The desktop, work area, panel, captions, both button hits and all covering windows must pass again. A persistent failure ends the session. A covered or unreadable panel gets no delay.

The local numeric event 8201 now includes `panel`. Zero means no panel failure was recorded. Codes 1 through 7 identify structure, incomplete scan, missed button, actual overlap, display, desktop and work area respectively. They include no window titles, identities, keystrokes or picture data.

Before expanding the pilot, check the laptop picture and input, open and close Start several times, allow a three-minute idle interval, then use Stop. Verify the operator sees confirmation, the helper exits, and the tower returns to Ready. Keep the previous verified installer available. This candidate is private and has no fleet release approval.

## Historical status, 14 December 2026 at 15:30 UTC

Private source candidate `5e4d7a61` is based on `647f46bc`. Gemini 4 Carbon High corrected the Opus candidate after the coding switch, and Astra approved the corrected revision. It has not been deployed. Signed helper 0.1.4 remains installed.

The original shaped-window regression failed five of five before the fix and passed five of five with it. Extended tests passed five of five. A one-pixel obstruction still blocks, the coordinate regression rejected the earlier wrong limit, and smoke checks passed. The shaped-window tests used real Windows regions with simulated DWM geometry and center hits. There is no proof the geometry bug caused the earlier laptop disconnect.

The approved separate local tower trial failed. It ended early after 155.5 seconds and 2,448 expanded samples, with zero recoveries. Windows reported overlap on the toggle and Stop twice while both button centers remained reachable. No sample showed that the shape check helped. The trial closed, no helper was running and RustDesk was still running. Stability remains failed and real deliberate Stop proof remains open.

Two later no-sharing diagnostic trials reached the planned 178-second end with 2,799 and 2,805 expanded samples, no recoveries, no observed use of the shape correction and no recurrence captured. The results are inconclusive.

A local **No sharing** test checks visibility without a remote connection or screen sharing. The pilot depends on the foreground private pilot terminal. The normal Milepost route does not serve the pilot viewer, so a separate Chrome profile directs the laptop to the private route without changing system-wide DNS. Incognito is not required. This arrangement is temporary until the managed service and normal viewer access are qualified. There is no release date.

## Historical checkpoint, 14 December 2026 at 11:44 UTC

This guide covers a supervised private pilot. As of 14 December 2026 at 11:44 UTC, the signed core and separate helper 0.1.3 remain installed on the approved desktop. Real sessions showed a picture and typing. Two unexpected endings and a conflicting Stop receipt remain under investigation. A later session shared for over 102 seconds with Stop visible and enabled in compact and expanded layouts. The operator confirmed clicking the tower panel Stop through RustDesk. Device observation recorded cause 10 and the viewer reported computer confirmation. The helper exited and Ready returned. Milepost recorded this Stop as unconfirmed, conflicting with the viewer. The live discrepancy's cause remains unproven. The independently approved server correction at `cf21942dc46a511a0dff8745e7f50ea11710d6ea` is source only and passed isolated regression checks. One successful session does not establish stability. Customer distribution and rollout remain unverified. The noninstallable core and Frontera helper review MSIs are for inspection. They cannot serve as the signed installation media.

Private helper source commit `22021447e78acdad1f645f4844a935fec6d8e67e` is independently approved but not installed. It suspends work on a managed visibility failure for one immediate full fresh check and resumes only if clear with unchanged desktop, display and work area. Persistent or uncertain blockage ends access. Stop takes priority, stale input and frames are dropped, and owed releases are honored. It does not automatically raise the window, delay or replay work. Isolated desktop qualification used simulated DWM geometry and visibility readings. Live behavior remains unverified. Human acceptance needs a later approved build, a real stability retest and agreement between portal and viewer.

Preserve the current installation, RustDesk, user windows and original private link. The private cutoff remains 15 December 2026 at 18:22:20 UTC. This record does not authorize reinstall, signing, refresh, restart, public release, employee activation or rollout.

## Local candidate record, 12 December 2026

The private candidate contains Agent `1.31.1`, Companion `0.1.24` and a separate Frontera helper MSI `0.1.0`. All three executables and both MSIs passed local SignTool verification for the 8 West Ventures, LLC publisher and approved Microsoft Artifact Signing profile with trusted timestamps. The executables matched one publisher leaf and the reviewed unsigned inputs with signing-only differences. The helper signed-set check covered four cabinet members. The core candidate covered twelve cabinet members and 38 logical streams compared after signing. Local private `records/signing-verification.json` contains the results.

Those earlier offline candidate checks alone did not establish distribution approval, deployment, installation, customer activity or a real Milepost laptop test. Later review must preserve the existing service, enrollment and RustDesk path.

That candidate is the earlier snapshot. At that checkpoint the private desktop had Agent `1.31.1`, Companion `0.1.24` and helper `0.1.3`. Helper `0.1.1` was installed and checked earlier. Preserve the `0.1.0` and `0.1.1` evidence. Do not perform an unreviewed downgrade.

Select **Full screen** in the managed viewer. **Controls > Fit** preserves proportions, while **Fill** can stretch the picture. **Move to bottom** and **Move to top** move the controls. **Exit** or **Esc** leaves fullscreen without disconnecting. In the current pilot, the operator confirmed Full screen, Esc, Fill, Fit and monitor focus and return. The helper and usable Stop must remain visible throughout sharing.

The signed private 0.1.2 candidate creates the managed request window topmost. Installer returned 3010 and queued replacement. After a manual restart, the original pinned signed 0.1.2 installer repaired missing files only with `/fp` and `/norestart`, completing with exit `0` at 04:35:28 UTC on December 13. Subsequent checks matched all four helper files to the signed set, verified the installed Agent `1.31.1` and Companion `0.1.24` offline, found no pending helper operations and restored the tray.

At 04:43:50 UTC, a public-path request that received a 404 had a confirmed Stop before viewer issuance. The first successful private post-boot session shared for about 23 seconds, confirmed fullscreen, ended with a helper lease or screen message and had a confirmed Stop. Frankie confirmed typing in a second private Chrome session that was active for over one minute. The observer then saw the helper minimized, Stop disabled and the terminal reason unavailable, followed by exit 0 without a matching Stop confirmation in the portal. Frankie observed disconnects when clicking another laptop monitor. The cause and order of disconnect and minimization remain undetermined. A screenshot showed the large helper and sharing bar. At that checkpoint desktop-initiated Stop and Esc were unverified. A missing or invalid receipt remains unconfirmed. Later pilot observations are summarized above. Live employee access and customer rollout remain unverified.

For a future 3010, save work and restart manually. Verify all four installed file hashes. If any file is missing, use the pinned original signed installer for a standard missing-file repair and verify again. Do not edit pending rename registry entries or copy runtime files. Confirm service, tray, unchanged enrollment and RustDesk. Re-establish and verify the private route within its pilot lifetime and check readiness before a test. For later upgrades, pause new sessions, confirm idle and use the optional [supervised preflight](README.md#offline-windows-pilot-host-check) immediately before the upgrade. Resume only after verification.

## Before a supervised pilot

1. Confirm the selected computer's existing Milepost enrollment and working RustDesk path. Preserve both throughout the work. Record the installed agent and Companion versions through the [offline host check](README.md#offline-windows-pilot-host-check) and reconcile candidate versions with intervening releases.
2. Obtain independently approved signed core and separate helper delivery evidence, including their exact hashes, versions and publisher evidence. Before installation, verify both packages through their respective reviewed checks and verify the three signed delivery executables against their approved hashes and the same exact publisher leaf certificate. Artifact Signing certificates renew daily, so check the actual leaf on all three even when the publisher name matches. See [Microsoft's certificate guidance](https://learn.microsoft.com/en-us/azure/artifact-signing/concept-certificate-management).
3. After installation or rollout is explicitly authorized, follow the separately reviewed delivery procedure in this order. Apply the approved core update while preserving the existing enrollment, then apply the approved separate helper package. Do not modify signed installers, create a second enrollment or change RustDesk settings. Use the offline host check to verify the installed copies against the approved signed hashes, versions and same publisher leaf. Check service state and existing enrollment before enabling any pilot setting.
4. Use an unlocked ordinary Windows console with the non-elevated interactive Westy Companion running. Confirm the private route and scoped authorization separately. The helper window and usable Stop must remain visible while sharing. A participant can pause new sessions in Companion or stop an active session in the helper.
5. During supervised acceptance, check the visible window, sharing and Stop on both ends. After disconnect, confirm what each endpoint actually reports. A missing or invalid endpoint receipt is unconfirmed. Record that outcome without asserting termination on the remote computer.

## Prepare and compare the private core candidate

Use a clean, complete reviewed Milepost Git checkout on a fixed local drive without reparse points. Its commit and independently reviewed inventory must match the actual build-copy bytes, including line endings. Avoid running these tools through OneDrive reparse points. Prepare the previously reviewed unsigned inputs and separately signed agent, Companion and helper set as described in the [packaging guide](README.md). The core builder verifies that signed set before using its signed agent and Companion. Supply the trusted WiX 5.0.2 executable and Util extension, the original pinned RustDesk installer and an existing private output parent for a new candidate directory. Preserve the vendor signature and the original enrollment placeholder.

`PayloadSha256` contains exactly seven independently approved unsigned input hashes, keyed by `EightWestAgentExe`, `SharpSnmpLibDll`, `WestyDesktopExe`, `WestyDesktopConfig`, `WestyWebViewCore`, `WestyWebViewForms` and `WestyWebViewLoader`. The builder reads the reviewed source's project versions and produces an unsigned `agent-template-core.msi` candidate. It checks the extra embedded agent and Companion copies and the WiX 5.0.2 Util binary before MSI signing. Replace every placeholder with a separately reviewed local value.

```powershell
.\native\packaging\Build-FronteraCoreCandidate.ps1 -ReviewDirectory '<absolute unsigned helper review directory>' -ReviewedSourceId '<40-character reviewed Frontera source ID>' -ExpectedReviewManifestSha256 '<approved helper manifest SHA-256>' -SignedDirectory '<absolute signed helper directory>' -ExpectedSignedExeSha256 '<approved signed helper SHA-256>' -UnsignedAgentExecutable '<absolute unsigned agent path>' -SignedAgentExecutable '<absolute signed agent path>' -ExpectedUnsignedAgentExeSha256 '<approved unsigned agent SHA-256>' -ExpectedSignedAgentExeSha256 '<approved signed agent SHA-256>' -UnsignedCompanionExecutable '<absolute unsigned Companion path>' -SignedCompanionExecutable '<absolute signed Companion path>' -ExpectedUnsignedCompanionExeSha256 '<approved unsigned Companion SHA-256>' -ExpectedSignedCompanionExeSha256 '<approved signed Companion SHA-256>' -MilepostRoot '<absolute clean Milepost checkout>' -MilepostSourceId '<40-character reviewed Milepost source ID>' -InventorySha256 '<approved source inventory SHA-256>' -InputDirectory '<absolute core input directory>' -PayloadSha256 @{EightWestAgentExe='<approved SHA-256>'; SharpSnmpLibDll='<approved SHA-256>'; WestyDesktopExe='<approved SHA-256>'; WestyDesktopConfig='<approved SHA-256>'; WestyWebViewCore='<approved SHA-256>'; WestyWebViewForms='<approved SHA-256>'; WestyWebViewLoader='<approved SHA-256>'} -RustDeskInstaller '<absolute original RustDesk installer>' -WixExe '<absolute WiX executable>' -UtilExtension '<absolute WiX Util extension>' -OutputParent '<absolute private output parent>'
```

For the private pilot, use the same Microsoft Artifact Signing account and profile used by 8 West, with private local copies, the approved signer identity, SHA-256 and a trusted timestamp. Signing and later distribution are separate steps. Signing does not authorize rollout or activation. Keep the approved unsigned candidate unchanged and verify the independently signed core MSI against it. Both files must be named `agent-template-core.msi` in separate locations on fixed local drives. Supply independently approved, distinct hashes.

```powershell
.\native\packaging\Test-FronteraCoreSignedMsi.ps1 -MsiPath '<absolute unsigned agent-template-core.msi path>' -ExpectedMsiSha256 '<approved unsigned MSI SHA-256>' -SignedMsiPath '<absolute signed agent-template-core.msi path>' -ExpectedSignedMsiSha256 '<approved signed MSI SHA-256>'
```

The verifier compares logical installer storage and checks the signed MSI's publisher and timestamp offline. Its receipt remains not for distribution. Confirm publisher evidence independently. Synthetic comparisons do not establish real signed provenance, installation or deployment. Preserve earlier review evidence and recovery materials.

## Offline trust evidence

The host check uses strict offline verification. Missing cached revocation evidence can prevent verification without establishing that a certificate was revoked. Other trust failures remain separate. [Microsoft documents the Windows trust flags](https://learn.microsoft.com/en-us/windows/win32/api/wintrust/ns-wintrust-wintrust_data) used for cache-only retrieval.

In a fresh x64 Windows PowerShell 5.1 session, `Update-FronteraPublisherEvidence.ps1` checks one artifact offline by default. Use an absolute fixed-drive path and independently approved signed-file and publisher leaf DER SHA-256 pins. Supported original names are `EightWestAgent.exe`, `WestyDesktop.exe`, `Frontera.exe`, `agent-template-core.msi` and `FronteraHelper.msi`. Verify the installer publisher independently. Repeat for each artifact under review.

```powershell
.\native\packaging\Update-FronteraPublisherEvidence.ps1 -ArtifactPath '<absolute artifact path>' -ExpectedSignedSha256 '<approved signed artifact SHA-256>' -ExpectedPublisherLeafDerSha256 '<approved publisher leaf DER SHA-256>'
```

`publisher-evidence-verified-offline` reports successful strict offline verification. `offline-revocation-evidence-missing` identifies missing cached evidence. Only when both approved pins match and missing cached revocation evidence is the sole problem may the explicit `-RefreshRevocationEvidence` switch request status through normal Windows certificate chain facilities and repeat strict offline verification. The receipt reports whether retrieval was requested. Refresh is never automatic and does not weaken trust requirements. Pin mismatch, rejected signatures and failed refresh remain failures.

## Contain and recover

Pause new Frontera sessions in Companion and Stop any active session. Verify the observed outcome, including an unconfirmed result when the receipt is missing. Withdraw the pilot settings through the authorized configuration owner and revert the separate helper only when authorized. Leave RustDesk and the existing enrollment intact.

A retained signed predecessor is recovery evidence. Do not perform an unreviewed downgrade. If core recovery is needed, use the established reviewed recovery procedure. Do not uninstall the core or change enrollment or registry settings as a shortcut. Keep the pilot contained until the recovery outcome is verified.
