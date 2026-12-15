# Synthetic staff tunnel tests on Windows

These tests use synthetic data and disposable resources. They do not authorize a live session, desktop capture, OS input, endpoint rollout or production changes. Use the development VM's testing instructions for isolated containers, databases and cleanup. Do not reuse the private bridge from a previous run.

## Build the standalone host bundle

Use the lockfile-pinned dependencies in an isolated test copy. If they are absent, run `npm ci` from its `web` directory. Then build from that directory.

```powershell
npx tsc --noEmit
if ($LASTEXITCODE -ne 0) { throw 'Type check failed' }
node build-staff-tunnel-host.mjs
if ($LASTEXITCODE -ne 0) { throw 'Host bundle build failed' }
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

## Offline authorization, pipe and media fixtures

Use reviewed, isolated copies of the service and agent repositories. The commands below need a Windows x64 host, .NET SDK with .NET Framework 4.8 reference assemblies, Go, and Visual Studio C++ Build Tools. Restore dependencies into the test copy before disconnecting for an offline run. Use fresh build output paths for each run. The pipe build requires a new ordinary directory under `LOCALAPPDATA`. Set `$serviceRoot`, `$agentRoot`, `$pipeBuild` and `$proofExe` to local paths before running. Check every command's exit code and each fixture's success message.

Build the private pipe child from the service repository and its parent from the agent repository. Run all six modes from the agent repository.

```powershell
& "$serviceRoot\native\build-tunnel-pipe.ps1" -BuildDirectory $pipeBuild
dotnet build "$agentRoot\agent\FronteraTunnel.PipeFixture\FronteraTunnel.PipeFixture.csproj" -c Release --no-restore
if ($LASTEXITCODE -ne 0) { throw 'Pipe parent build failed' }
$parent = Join-Path $agentRoot 'agent\FronteraTunnel.PipeFixture\bin\Release\net48\FronteraTunnel.PipeFixture.exe'
$child = Join-Path $pipeBuild 'FronteraTunnelPipeChild.exe'
foreach ($mode in @('--ordered', '--wrong-peer', '--stale-stage', '--pipe-eof', '--missing-begin', '--partial-eof')) {
    & $parent $child $mode
    if ($LASTEXITCODE -ne 0) { throw "Pipe fixture failed: $mode" }
}
```

Each mode must report `PASS private Windows foreground pipe` followed by its mode. The fixture uses anonymous pipes, a private desktop and simulated visibility. It checks ordered exchange, wrong peer, stale authorization, missing BEGIN and two EOF cases. Its drain is unsigned. It does not demonstrate a browser session or signed Stop.

The Stop-proof fixture uses checked-in synthetic vectors and a local Go verifier. Build and test it from the agent repository, then run the .NET checks with the verifier's absolute path.

```powershell
Push-Location "$agentRoot\agent\FronteraTunnel.StopProof.Tests"
go test ./...
if ($LASTEXITCODE -ne 0) { throw 'Go proof tests failed' }
go build -o $proofExe .
if ($LASTEXITCODE -ne 0) { throw 'Go verifier build failed' }
Pop-Location
dotnet build "$agentRoot\agent\FronteraTunnel.StopProof.Tests\checks\FronteraTunnel.StopProof.Checks.csproj" -c Release --no-restore
if ($LASTEXITCODE -ne 0) { throw 'Stop-proof checks build failed' }
$checks = Join-Path $agentRoot 'agent\FronteraTunnel.StopProof.Tests\checks\bin\Release\net48\FronteraTunnel.StopProof.Checks.exe'
& $checks $proofExe
if ($LASTEXITCODE -ne 0) { throw 'Stop-proof checks failed' }
```

The success message is `Synthetic net48 Stop proof checks passed.` These checks cover scope, replay, independently confirmed Ended, signed unconfirmed Ended, cancellation and deadline boundaries. They are offline verification of synthetic evidence, not a receipt from a live session.

The portable media adapter checks can be built with a C++20 compiler. For example, from a fresh task-owned isolated Linux test copy of the service repository with GCC available, create a new output directory inside that copy:

```sh
mkdir build-media-fixture &&
g++ -std=c++20 -Wall -Wextra -Werror -O2 native/tunnel_web_media_tests.cpp -o build-media-fixture/frontera-media-tests &&
./build-media-fixture/frontera-media-tests
```

Expect `Passed 419 deterministic media adapter checks.` These exercise authorization, timing, buffer and drain behavior with deterministic callbacks. They do not demonstrate WebView shared-buffer delivery or desktop capture.

## Recorded synthetic Windows evidence

The broker-only fixture used a Windows CNG key with isolated synthetic PHP, MySQL and Go services. It matched staff status to that key, created a pending attempt, staged BEGIN and observed BEGUN and the 12-second join expiry. It used no WebSocket lanes and established local drain without a signed Stop. Its controlled final clock samples establish the expiry boundary, not physical teardown.

A separate WebView2 fixture issued a dummy synthetic BEGIN and tested certificate pinning. With the matching SPKI, both WebSocket lanes were admitted. With the wrong pin, neither lane was admitted. The smoke regressions also passed and their disposable profile directories were empty. These runs did not establish a grant, media delivery or signed Stop.

The six private pipe modes passed twice. The Stop-proof Go tests and synthetic .NET checks passed. The portable media suite passed five times with GCC, once with address and undefined-behavior sanitizers, and on Windows with MSVC. These results apply to the reviewed fixture revisions and their separate test conditions.

## Integrated Windows synthetic fixture

The integrated child build uses the exact reviewed host bundle, MSVC, the cached WebView2 SDK, and a new ordinary output directory under `LOCALAPPDATA`. The parent requires .NET Framework 4.8 reference assemblies restored in advance. With `$serviceRoot`, `$agentRoot`, `$bundlePath` and a fresh `$integratedBuild` set, build and run the offline protocol self-test:

```powershell
& "$serviceRoot\native\build-tunnel-integrated.ps1" -BuildDirectory $integratedBuild -HostBundle $bundlePath
dotnet build "$agentRoot\agent\FronteraTunnel.IntegratedFixture\FronteraTunnel.IntegratedFixture.csproj" -c Release --no-restore
if ($LASTEXITCODE -ne 0) { throw 'Integrated parent build failed' }
$parent = Join-Path $agentRoot 'agent\FronteraTunnel.IntegratedFixture\bin\Release\net48\FronteraTunnel.IntegratedFixture.exe'
& $parent --self-test
if ($LASTEXITCODE -ne 0) { throw 'Integrated protocol self-test failed' }
```

Expect `PASS integrated fixture protocol checks`. The full integrated run also requires the coordinated synthetic portal, relay, Chrome viewer and local verifier fixtures. It is not started by the self-test. Prepare these in a fresh isolated lab copy with separate synthetic data, loopback listeners and task-owned resources. Verify the reviewed source and executable hashes before a run, then verify the task's browser profiles, processes and containers are cleaned up.

For fault scenarios, build a separate test-only bundle in a fresh private output directory. Use the same lockfile-pinned web dependencies and run from `web`.

```powershell
node build-staff-tunnel-fault-host.mjs $faultBundleDir
if ($LASTEXITCODE -ne 0) { throw 'Fault host bundle build failed' }
```

The builder prints the byte count and SHA-256. The integrated fault build requires the reviewed `staff-tunnel-fault-host.js` of 586,572 bytes and SHA-256 `0a5c30833bfc1a8fd1a132469f5c798137f6584664a1553b9fb37bc06a5aa2a5`. Use a fresh, separate build directory and pass `-FaultFixture` with this bundle to `build-tunnel-integrated.ps1`. The resulting `FronteraTunnelFaultChild.exe` is reserved for fault modes. The ordinary integrated child uses the ordinary bundle and remains separate. Check the build exit code and compare the bundle to the reviewed revision before use. The fault bundle is not a normal web build or a shipping artifact.

The coordinated fixture supports four additional synthetic faults after painting and synthetic input have been observed.

- `panel` hides the isolated native panel and checks visibility loss revokes sharing.
- `expiry` narrows an authentic transport grant and checks revocation at its independently observed cutoff.
- `encode` holds a synthetic frame encoding operation past drain. The late continuation must wipe its pixel and encoded buffers without sending a frame.
- `release` holds a shared-buffer delivery past drain. Its late release closes the held buffer without sending a frame.

The child checks that revocation is latched within 250 ms of the fault cause and that subsequent frame and input challenges are rejected. The browser checks canvas clearance within 3 seconds and stable clearance afterward. These are separate observations with their own clocks and deadlines. A late cleanup is not a timely drain receipt. In the `encode` and `release` cases the local result is `0 1 0 0` for local, receipt, drain and Ended. The verified signed unconfirmed Ended is evidence of an unconfirmed outcome, not a positive Ended. Verification requires a previously verified Stop, matching scope and manifest, and bounded observation. The signed Ended time must lie within the permitted Stop window, while observation must finish before the fixed or hard cutoff. The fixed upper bound of 8 seconds applies only to observing unconfirmed evidence. It does not extend the original 3-second Stop proof budget or the 2.5-second drain deadline. The `panel` and `expiry` cases report `1 1 1 1` and independently verified confirmed Ended.

The four fault runs passed with their reviewed synthetic fixture revisions. Each observed native revocation, browser clearance, independent proof, PHP Stop, four gateway upgrades and isolated teardown. The integrated protocol suite passed 76 checks on each of five runs, and the joint protocol unit suite passed 21 tests. These results apply only to those reviewed revisions and test conditions.

In an earlier set of four integrated Windows runs, all passed with the reviewed fixture. In all four, Chrome painted native memory-only pixels and the host observed synthetic input. The host, viewer and withheld-proof runs sustained streaming for at least 62 seconds, including two renewals and a fresh canvas repaint. Host and viewer Stop each produced the local receipt and drain with independently verified Ended, a PHP Stop and a cleared viewer canvas. The host case required the isolated native Stop button's nonce echo and matching acknowledgment. With the Stop proof withheld, the owner kept receipt and drain unconfirmed while PHP and the browser independently confirmed Stop. Interrupting host control revoked sharing and reported `0 0 0 0` for local, receipt, drain and Ended. The four gateway upgrades and isolated teardown passed in each run. The task's profile and temporary directories were empty, and its containers, launcher and child were gone after cleanup.

The latest eight-run matrix passed on the reviewed fixture revisions. It included the four fault cases and regressions for viewer Stop, host Stop, withheld proof and interrupted host control. The viewer, host and withheld-proof runs streamed for at least 62 seconds with at least two renewals. The interrupted run reported `0 0 0 0`. No task browser profiles, fixture processes or containers remained. One 1,355-byte Edge BITS temporary file remained registered to Windows in the viewer test scratch directory and was left alone.

These are synthetic fixture results. They do not establish real endpoint behavior, desktop capture, OS input, production deployment or provider acceptance.
