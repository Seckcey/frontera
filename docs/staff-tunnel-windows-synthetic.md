# Synthetic staff tunnel tests on Windows

These tests use synthetic data and disposable resources. They do not authorize a live session, desktop capture, OS input, endpoint rollout or production changes. Use the development VM's testing instructions for isolated containers, databases and cleanup. Do not reuse the private bridge from a previous run.

## Build the standalone host bundle

Use the lockfile-pinned dependencies in an isolated test copy. If they are absent, run `npm ci` from its `web` directory. Then build from that directory.

```powershell
npx tsc --noEmit
node build-staff-tunnel-host.mjs
```

The separate output is `dist/staff-tunnel-host/staff-tunnel-host.js` and `manifest.json`. The builder checks the size, absence of external imports and source maps, and records byte count and SHA-256. Compare the file's hash and length with the manifest and with the exact reviewed revision before embedding it. The smoke build currently requires the reviewed 584,967-byte bundle with SHA-256 `e808332e7160eba4a8e318416686c5d9199c8012386c24d16a442731411e4b8f`. A different build requires a new review. The bundle is test-only and separate from the normal web build.

## Isolated WebView2 smoke

The recorded runs used Visual Studio 2026 Build Tools 18.13, the WebView2 SDK and static loader 1.0.4258.31, and WebView2 runtime 158.0.4370.61. The smoke build requires the SDK in the local NuGet cache, a fresh ordinary directory under `LOCALAPPDATA`, and the exact reviewed bundle. From the service repository, substitute local paths in these commands.

```powershell
.\native\build-tunnel-smoke.ps1 -BuildDirectory $buildDir -HostBundle $bundlePath
& (Join-Path $buildDir 'FronteraTunnelSmoke.exe') watchdog
& (Join-Path $buildDir 'FronteraTunnelSmoke.exe') startup-stop
& (Join-Path $buildDir 'FronteraTunnelSmoke.exe') idle-stop
& (Join-Path $buildDir 'FronteraTunnelSmoke.exe') preparing-stop
& (Join-Path $buildDir 'FronteraTunnelSmoke.exe') prepared-stop
& (Join-Path $buildDir 'FronteraTunnelSmoke.exe') preparation-expiry
```

Check each exit code and success message. The watchdog must report that its isolated child was terminated and its job emptied. For WebView scenarios, confirm the expected READY/PREPARE/PREPARED and drain state, the matching browser process exit, and private profile cleanup. Compare disposable profile counts before and after. Investigate any remaining process or profile before cleanup. Never remove an unrelated profile. The program uses a private desktop and disposable InPrivate profile. These scenarios reach preparation and Stop or expiry only. They do not issue BEGIN, establish a network session, capture a desktop or send input.

## Other test layers

Run `staff-tunnel-host-state.spec.ts` and `staff-tunnel-host-browser.spec.ts` with the pinned Playwright dependencies to test the web state machine and embedded bundle. They use a mock WebView and do not prove a real socket or native integration. Run the native C++ protocol tests, including `tunnel_web_protocol_tests.cpp`, separately with C++20 and warnings treated as errors. Pass the path to `native/tunnel_web_vectors.txt` to the H2 test executable. These tests exercise protocol validation and timing. The .NET Framework 4.8 `agent/FronteraTunnel.Tests` executable in the agent repository tests its separate native-agent state and authorization logic. Build it in Release and run its output alongside the browser and C++ tests.

A separate experiment used installed Windows Chrome 154.0.8037.58 headless with a disposable profile, synthetic PHP/MySQL and Go fixtures, a loopback relay, and a synthetic host. It observed encrypted media and synthetic input, two renewals over at least 62 seconds, Stop and canvas cleanup. An interrupted run also closed the disposable browser and fixture. The Linux synthetic host required an origin-scoped local-network permission. This experiment did not use the native WebView host and does not prove end-to-end Windows native integration. Go 1.27.5 built the synthetic helper used in the recorded browser tests. These results do not establish production or provider behavior.