# Private two-computer lab

This attended lab connects a Windows laptop used by the technician, a Windows desktop used as the shared device, and the Ubuntu 24.04 amd64 VM reached through the `frontera-01` SSH alias. Use it only with the people and equipment participating in this test. The participant names are synthetic and real identities are not verified. A cross-network synthetic document session was reported successful using the earlier separate-tab flow. A cross-network Windows session from the laptop was also reported successful using the preceding `70cb7db` lab. The Windows report does not separately verify native Stop or establish full hardware acceptance or pilot readiness. Do not use customer data or customer devices.

The separate local Windows lab and SSH-only direct VM lab remain available in the source checkout guides. The default local lab is unchanged.

## Before starting

Use the supplied `Frontera-Private-Lab-x64.zip` on the desktop and extract `Frontera-Private-Lab/` into a location for this test. The folder contains `Start-FronteraLab.ps1`, `Frontera.exe`, its `ui/` folder, `licenses/`, this guide and `Frontera-Ubuntu-Lab-amd64.tar.gz`. The Ubuntu archive contains `Frontera-Ubuntu-Lab/run-paired.sh` and the lab service and web assets.

The desktop and laptop need Tailscale running on the same private tailnet. Use the exact Tailscale computer name for the online laptop. The laptop needs Tailscale IPv4 and IPv6 addresses. Both devices must belong to the same Tailscale user and have the access required by that tailnet. Use Chrome or Edge on the laptop and an interactive standard Windows user session on the desktop. The native helper requires the Microsoft Edge WebView2 Runtime on the desktop. The desktop needs Windows PowerShell 5.1, Tailscale, OpenSSH and SCP, and a working noninteractive OpenSSH login to `frontera-01` with its host key already verified. The SSH alias must have no configured port forwards. The desktop needs a Tailscale certificate domain and available TCP ports 47163, 47164 and 8443. Stop if the SSH host key is unknown or changed and verify it through a trusted channel. The VM must have Tailscale available on `tailscale0`, Bash, `jq` and GNU coreutils, and sufficient access for the desktop and laptop. Its Tailscale identity lookup must resolve both devices to the same user.

## Start the lab

On the desktop, open PowerShell in `Frontera-Private-Lab/` and start the supplied launcher. Replace the placeholder with the laptop Tailscale computer name.

```powershell
.\Start-FronteraLab.ps1 -Laptop <Tailscale-computer-name>
```

The launcher checks the device identities, archive hash and setup service before continuing. Follow its preflight and keep its window open. The default lab window is 90 minutes. An optional `-Minutes` value may be 15 to 120 minutes. The desktop setup page uses `http://127.0.0.1:47163` through SSH. The laptop uses the **Private laptop address** shown on the setup page through temporary Tailscale Serve HTTPS on the desktop at port 8443. Serve forwards through SSH to the VM viewer listener on loopback port 47164. The viewer port does not expose the setup page. The service checks the Tailscale-provided login and client address against the selected laptop, along with the expected HTTPS origin. Those checks do not verify the displayed technician name. The VM also provides a forced, session-isolated Pion TURN relay on its private Tailscale interface. This relay is for the paired lab.

## Try the synthetic document

1. On the desktop setup page, select **Create private session**. The simulated document opens in the same tab. Use its **Private laptop address** and **One-time code**, shown as ten digits in two groups of five. The address and code clear when the laptop joins or the invitation expires.
2. On the laptop, open the **Private laptop address** in Chrome or Edge. Enter all ten digits, including any leading zero, and select **Join session**, then **Request access**.
3. On the desktop, return to that same tab. Review the request and select **Accept access**, or select **Decline**.
4. On the laptop, wait for the picture and verified relay route. Click the synthetic document and try a short piece of text and scrolling. After the verified picture appears, use the viewer controls described below. Press Escape to release controls.
5. Select **Stop session** at either end and check whether the result is confirmed or unconfirmed. Confirmed requires a host receipt.

Complete the invitation, request and approval within two minutes. The active grant lasts up to 60 seconds and renews every 20 seconds. A session ends after 30 minutes at most. **Start another session** creates a separate session.

## Adjust the viewer

After an active picture and route are verified, **Expand view** makes the picture larger in the page and **Restore view** returns to the earlier layout. Select **Full screen** to use the screen for the viewer. Select **Exit full screen** or press Escape to leave it. Escape also releases remote keys and pointer control. If full screen is unavailable or denied, the viewer expands in the tab instead. The compact viewer toolbar keeps **Stop session** available.

**Fit** sizes the picture to the available space and follows window size changes. **Zoom in** and **Zoom out** adjust the picture relative to fit. Use the local scrollbars to move around a magnified picture. Scrolling the focused picture with the mouse wheel still sends scrolling to the shared device.

## Try the attended Windows host

For a separate fresh session, sit at the desktop. Protect anything visible on the primary screen and open a clean, empty Notepad document. Start `Frontera.exe` as a standard user and keep its window visible. Return to the initial setup page and select **Set up Windows sharing**. Use the new code and select **Copy Windows host link**. Paste the link into the helper and select **Connect**. On the laptop open the private address, enter the new code, select **Join session** and then **Request access**. Review and select **Accept access** in the helper interface, then select **Allow screen and control** in the separate native prompt. Try short text in the prepared Notepad. Keep the helper visible and do not minimize it while sharing. Use **Stop** on the sharing banner to end the session. Check the reported end status. Launch a fresh helper process for the next Windows host test.

The helper shares the primary screen and permits control after approval. The updated viewer controls need verification on both test PCs. The reported successful Windows session does not establish acceptance of all hardware behavior or native Stop. Stop immediately if the screen or control behavior is unexpected.

## Problems and cleanup

Previously opened lab tabs do not update automatically when a new lab is supplied. Refreshing an active session disconnects it. Stop the session first, then open the updated lab and use a fresh pairing.

If the document invitation expires or the code is unavailable, select **Start another session** on the desktop. For Windows sharing setup, select **Create a fresh code**. The new code belongs to a separate session. The laptop can select **Enter a new code** after a session ends. If **Accept access** does not appear on the shared computer, check that the laptop has selected **Join session** and then **Request access**, and return to the desktop tab showing the simulated document. If the invitation has expired, start another session. If **viewer access denied** appears on the desktop or another device, open the private address on the designated laptop. Do not change permissions to make the desktop viewer work. If the laptop cannot reach the private address, check Tailscale connectivity and the launcher output. Use **Retry** when offered. If approval or connection fails, stop the test and review the displayed error before trying a fresh session.

Stop active sessions at both ends and close their tabs. Press Ctrl+C in the launcher window when the test is finished and check its cleanup output. The launcher stops its temporary Serve instance and requests the VM lab shutdown. Look for **Verified removal of the private VM directory.** in the output. If cleanup reports an error or does not confirm removal, retain the output for investigation and do not start another run until the temporary resources are understood. Do not remove an unidentified directory or another Serve configuration.

This lab uses no new DNS, firewall rules, sudo, coturn, permanent service, Tailscale Funnel or AWS changes. Ending the temporary lab is the rollback. RustDesk on AWS stays running.