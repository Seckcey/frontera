<!-- Local historical reference from 4caca62. Verify current source and test results for the revision in use. -->

# Frontera attended proof

Frontera is an early local lab proof of an attended remote session. It is not ready for production or customer use. The browser lab shares only a synthetic document. [LAB.md](../LAB.md) explains how to try the prebuilt local package.

[VM-LAB.md](../VM-LAB.md) explains the private Ubuntu VM lab.

[PAIRED-LAB.md](../PAIRED-LAB.md) explains the private two-computer attended lab.

[MILEPOST-ACCESS.md](../MILEPOST-ACCESS.md) records the managed endpoint access direction.

[STAFF-GATEWAY.md](STAFF-GATEWAY.md) describes the disabled staff gateway review candidate and its release gates.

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

`npm.cmd test` builds `web/dist` before running the browser tests. The lab executable expects the `web/dist` directory beside it. Run the lab using [LAB.md](../LAB.md). These commands describe how to run tests. Check the results for the revision being used. To verify a prebuilt Windows lab package with the browser tests, set `FRONTERA_LAB_BINARY` to the absolute path of its `Frontera-Lab.exe` before running `npm.cmd test`. Keep the matching `web/dist` beside the executable.

## Synthetic staff transport proof

The separate v2 transport proof uses a viewer and host on distinct HTTPS loopback origins. A local reverse proxy forwards separate secure WebSocket connections for control and media to the relay. The proxy strips cookies and forwarding or authorization headers before the relay. The browser peers verify signed session records and use application-level cryptography for media and input. The synthetic host sends bounded JPEG frames from a generated canvas. Input is blocked until the first frame is ready.

The fixture supplies its own temporary role cookies and trusted registration service. It does not establish real staff identity, account or device authorization, or user consent. The application assets and registration service are trusted by this proof. Application encryption does not protect against a compromised asset or registration service. A real integration must establish authorization and consent before starting a session.

The tests exercise viewer and host Stop, confirmed cleanup and an unconfirmed result when host cleanup fails. They also exercise expiry and interrupted media, with blank pictures and no further input or frames after cleanup. A confirmed result in this fixture is evidence of its synthetic host cleanup, not confirmation of cleanup on a real endpoint.

The intended product direction is self-hosted video on `frontera-01` with ordinary Windows Chrome and no endpoint Tailscale requirement. This local proof does not establish access through a real Tunnel provider, regular Windows behavior, helper or app integration, production readiness or endpoint rollout. It does not activate Frontera or change RustDesk.

To run the opt-in proof, follow the isolated VM setup in `/srv/8west/testing/README.md`. Use a separate task directory and synthetic data. Prepare Go 1.27.5, Node.js, npm and the Playwright Chromium headless shell in that environment. Node 24.18.0 and Playwright 1.65.2 were used for this proof. Install dependencies and the browser before entering a network-isolated test environment. From the copied checkout root on the VM, run the following with a private temporary directory.

```bash
(
set -eu
task_tmp="$(mktemp -d)"
trap 'rm -rf -- "$task_tmp"' EXIT
(cd server && go test -c -o "$task_tmp/tunnel.test" ./internal/tunnel)
export FRONTERA_TUNNEL_BINARY="$task_tmp/tunnel.test"
cd web
npm run build
npx playwright test tests/tunnel-browser.spec.ts --reporter=list
)
```

Run `npm ci` and `npx playwright install chromium --only-shell` during dependency preparation. The binary path must be absolute. Without it the end-to-end fixture cases are skipped. Playwright builds a temporary fixture asset and starts and stops the Go fixture for each case. Do not run the fixture directly or print or retain its startup output, which contains private role cookies. Do not enable traces, video, screenshots or other recording for this test. Remove task-created test artifacts after inspecting the results and stop any task containers as directed by the VM guide.

In the headed synthetic Chrome check, the first end-to-end fixture case automatically places the viewer and host in separate visible windows on an isolated display and records bounded fixture lifecycle, trusted pointer and frame counters. Prepare the full Playwright Chromium browser with `npx playwright install chromium`, Xvfb, and the dependencies above. From the copied checkout root, with an isolated 3200 by 1400 X display available, run the following.

```bash
(
set -eu
task_tmp="$(mktemp -d)"
trap 'rm -rf -- "$task_tmp"' EXIT
(cd server && go test -c -o "$task_tmp/tunnel.test" ./internal/tunnel)
export FRONTERA_TUNNEL_BINARY="$task_tmp/tunnel.test"
cd web
npm run build
xvfb-run -a -s '-screen 0 3200x1400x24' npx playwright test tests/staff-tunnel-viewer.spec.ts tests/tunnel-browser.spec.ts --headed --reporter=list
)
```

The Linux headed run passed 24 tests with Google Chrome for Testing 159.0.8154.6 under Xvfb. A separate Playwright headless shell run passed the same 24 tests. Each run included 14 viewer tests with mocked HTTP, including a real-bundle packaging and CSP case, three transport unit tests and seven real synthetic WebSocket fixture cases. These checks do not establish ordinary Windows Chrome behavior, provider acceptance, the real PHP integration path or customer acceptance.

Build the exact artifacts intended for staging with the standard `web/node_modules` dependency directory and record their hashes. An observed build using symlinked dependency paths changed two generated comment lines in the JavaScript bundle. Pin and review the actual staged files, since a different dependency path can change their hashes even when the source is the same.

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
