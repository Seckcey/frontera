# Frontera attended proof

Frontera is an early local lab proof of an attended remote session. It is not ready for production or customer use. The browser lab shares only a synthetic document. [LAB.md](LAB.md) explains how to try the prebuilt local package.

[VM-LAB.md](VM-LAB.md) explains the private Ubuntu VM lab.

[PAIRED-LAB.md](PAIRED-LAB.md) explains the private two-computer attended lab.

[MILEPOST-ACCESS.md](MILEPOST-ACCESS.md) records the managed endpoint access direction.

## What is here

The Go service serves the TypeScript web app and provides WebSocket signaling. The two browser peers use WebRTC for video and input. The default local lab supports a direct peer connection and a loopback Pion TURN fixture. The separate paired lab uses a private session-isolated Pion TURN relay on the VM Tailscale interface. See the paired guide for its scope and setup.

A separate, unprivileged Windows helper, `Frontera.exe`, uses WebView2 and DXGI for an attended primary-display experiment. It is separate from the browser-only lab package. A cross-network Windows session was reported successful using the preceding `70cb7db` lab. Native Stop and full hardware acceptance remain unverified. Use it only in a controlled attended lab. It is not an unattended agent.

The service creates one-use host and technician invitations for a local test session. The displayed technician, business and device are fixed synthetic labels. Real identities are not verified yet. The service associates a session ID and WebRTC peer fingerprints with a short lease. The current lease is at most 60 seconds, with renewal every 20 seconds while active. This test mechanism does not provide production account, business, device or Windows-session authorization. A confirmed stop depends on a host receipt. If a receipt is unavailable, the result is unconfirmed.

The browser lab and its local service assume a trusted test machine. They do not authenticate real users or establish tenant isolation. Do not expose the lab to the internet or use actual customer data. For a separate lab-only direct connection on a trusted private LAN, configure `-listen`, `-origin`, `-tls-cert` and `-tls-key`, and disable the local test TURN fixture with `-test-turn=false`. No production suite integration, Cloudflare connection, unattended access or work-from-home feature is present.

## Build and test on Windows

Use Windows 11 x64, [Go 1.27.5](https://go.dev/doc/install), Node.js and npm, and a supported Playwright Chromium installation. Node.js v26.4.0 was used on the review PC. Commands below start in the checkout root in PowerShell. They download development dependencies and browser binaries when needed.

```powershell
Set-Location web
npm.cmd ci
npx.cmd playwright install chromium
npm.cmd test
Set-Location ..\server
go test ./...
go build -o ..\Frontera-Lab.exe .
Set-Location ..
```

`npm.cmd test` builds `web/dist` before running the browser tests. The lab executable expects the `web/dist` directory beside it. Run the lab using [LAB.md](LAB.md). These commands describe how to run tests. Check the results for the revision being used. To verify a prebuilt Windows lab package with the browser tests, set `FRONTERA_LAB_BINARY` to the absolute path of its `Frontera-Lab.exe` before running `npm.cmd test`. Keep the matching `web/dist` beside the executable.

The opt-in paired live test is skipped when its two environment variables are unset. To run it separately, configure an isolated test computer where the same browser is intentionally authorized to reach both the operator and viewer origins, then replace both placeholders with the exact running lab origins. A locked-down operator-only browser cannot run both roles. From the `web` folder in PowerShell run the following.

```powershell
$env:FRONTERA_PAIRED_OPERATOR = '<operator origin>'
$env:FRONTERA_PAIRED_VIEWER = '<viewer origin>'
npx.cmd playwright test tests/paired-live.spec.ts
```

Clear those variables after the test or close the terminal. This test uses the synthetic document.

To build the separate native helper, first build `web/dist` as above. Install Visual Studio 2026 Build Tools with MSVC and a Windows SDK, the Evergreen WebView2 runtime, and Microsoft.Web.WebView2 SDK 1.0.4258.31 in the standard per-user NuGet cache. The script accepts `-VisualStudioPath` for a different Build Tools installation. For the SDK, download [Microsoft.Web.WebView2 1.0.4258.31](https://www.nuget.org/packages/Microsoft.Web.WebView2/1.0.4258.31), extract the package and place its contents in `%USERPROFILE%\.nuget\packages\microsoft.web.webview2\1.0.4258.31` so that `build/native` is directly inside that folder.

```powershell
powershell.exe -NoProfile -File .\native\build.ps1 -Test -Smoke -SmokeLoopback
```

The result is `native/build/Frontera.exe` with its sibling `ui` folder. Run it unelevated in an interactive Windows session for controlled lab work. The smoke checks exercise the bundled UI and a synthetic WebView2 loopback bridge. Compilation and automated checks do not establish live capture, input, lock, stop or hardware acceptance.

## Future network plan

RustDesk remains running on AWS untouched. The owner has an Ubuntu Proxmox VM for Frontera. No VM packages are required for the local lab. Ubuntu packages `ca-certificates`, `curl` and `openssl` are optional preparation. Hold `coturn` and `cloudflared` installation for a separate reviewed install and rollback procedure.

After authentication work, the proposed outbound `cloudflared` connection would serve HTTPS and WebSocket signaling for `frontera.8westit.com`. Do not tunnel the current lab. A normal published Cloudflare Tunnel does not provide native browser TURN transport. See [Cloudflare published application protocols](https://developers.cloudflare.com/cloudflare-one/networks/connectors/cloudflare-tunnel/routing-to-tunnel/protocols/).

A separate future coturn software relay is proposed at DNS-only `turn.8westit.com`. There is no relay file to save today. The public IP is dynamic, so DDNS and coturn's advertised address must both follow changes. NAT forwarding is viable only with a routable public address and matching advertised address. DNS-only TURN exposes the public IP. If the connection is behind carrier-grade NAT, use a publicly reachable relay instead. See the [coturn project](https://github.com/coturn/coturn). This service is planned and has not been deployed.
