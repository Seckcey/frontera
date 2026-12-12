# Developing Frontera

Frontera is an early attended-session prototype. The local browser lab shares a synthetic document and assumes a trusted test computer. It does not verify real identities or provide tenant isolation. Do not expose it publicly or use customer data.

## Browser lab

Install Go 1.27.5, Node.js, npm and a Chromium-based browser. From the repository root:

```sh
cd web
npm ci
npm run build
cd ../server
go run . -web ../web/dist
```

Open the printed local address. Choose **Direct connection** or **Local relay test**, create a session and open the test host and technician views. In the technician view request access, then accept it in the host view. The invitations are one-use. Complete approval and initial connection within two minutes.

Type and scroll in the synthetic document. The viewer includes fit, zoom and full screen. Escape releases remote controls and exits full screen. Select **Stop session** in either tab. A confirmed result requires a host receipt; otherwise it is unconfirmed. Stop the service with Ctrl+C. Lab sessions have a 30-minute maximum.

## Tests

From the repository root, install Playwright Chromium and run the browser checks:

```sh
cd web
npm ci
npx playwright install chromium
npm test
```

`npm test` builds the web bundle before running Playwright. In a separate shell run the Go tests:

```sh
cd server
go test ./...
```

On Windows, use `npm.cmd` and `npx.cmd` if PowerShell blocks the script wrappers. The optional paired live browser test is skipped without its explicitly configured test origins. Run it only with intentionally authorized synthetic test peers. Check results for the exact revision being evaluated.

## Separate Windows helper

The unprivileged Windows helper is an attended primary-display experiment using WebView2 and DXGI. It is separate from the synthetic browser host. Use it only in a controlled attended lab. Native Stop, capture and input across hardware and Windows session conditions still need independent acceptance.

On Windows 11 x64, first build `web/dist` as above. Install Visual Studio 2026 Build Tools with MSVC and a Windows SDK, the Evergreen WebView2 runtime, and Microsoft.Web.WebView2 SDK 1.0.4258.31 in the standard per-user NuGet cache. The package's `build/native` directory must be under `%USERPROFILE%\.nuget\packages\microsoft.web.webview2\1.0.4258.31`. The build script accepts `-VisualStudioPath` if Build Tools is elsewhere. From the repository root in PowerShell:

```powershell
powershell.exe -NoProfile -File .\native\build.ps1 -Test -Smoke -SmokeLoopback
```

The output is `native/build/Frontera.exe` with its sibling `ui` folder. Automated smoke checks exercise the bundled UI and a synthetic WebView2 loopback bridge. A successful build or smoke test does not prove live capture, input, lock, Stop or hardware acceptance.
