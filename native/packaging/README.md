# Native attended candidate review

See the private [Windows pilot preparation guide](WINDOWS-PILOT.md) for supervised delivery, acceptance and recovery boundaries.

This utility stages an unsigned attended Windows candidate for review and can verify a separately signed candidate. The staged output is explicitly **not for distribution**. No signing result or release is established by this documentation. Obtain the reviewed source ID and approved hashes from independent trusted review.

The private source also contains a Windows foreground status-only mode. It authenticates signed installed peers, accepts one proof per accepted process and provides visible status with an accessible Stop control. This mode does not share a screen. Source presence and this review utility do not establish a signed installation, live private networking or production release.

## Native UI build boundary

The packaged native build embeds the three UI assets and also requires matching `ui/index.html`, `ui/main.js` and `ui/style.css` sidecars at startup. The WebView serves the embedded bytes for the allowed requests without mapping a folder into the page. The sidecars must be ordinary matching files. Packaged WebView startup fails when the required files do not match. The status-only mode does not present the WebView.

For the current Windows screen pilot, see [installation and signed recovery](WINDOWS-PILOT.md).

### Legacy attended tray startup

The private on-demand source uses the existing Westy Companion tray in an unlocked ordinary Windows console. A healthy tray and an exact scoped heartbeat permit readiness checks. Readiness grants no access and shares no screen. For a pending authorized request, the installed tray opens the visible helper with exact `--support-request` using a distinct protocol. The attempt is bound to the process and Windows session, and the challenge is checked again before proof. The protected signed agent, Companion and configured helper must share the same verified publisher leaf certificate. The helper must remain visible with a usable native Stop throughout sharing. Companion offers **Pause new Frontera sessions** and **Allow Frontera sessions again** for new requests. Each helper process accepts one role, technician or assigned employee, in both managed modes. Manual `--support-session`, `--support-status` and attended sharing remain separate.

The service has up to 12 seconds to match the presented window. A request-started helper has 15 seconds to receive BEGIN. These are startup limits and do not set the full session length. The local grant lasts 30 seconds and renews every 20 seconds. The helper closes eight seconds after capture and input cleanup. Local Stop ends its work. An endpoint result without the required receipt remains unconfirmed.

The build accepts `-ManagedSignalOrigin` and `-ManagedRelayIPv4` together or neither. The default build has no active managed route. The configured helper carries the neutral RCDATA 204 availability marker. For a configured synthetic build, `-Smoke` adds a hidden WebView check for the managed waiting page and its actual Stop control. The native session protocol fixture accepts the guarded `--synthetic-session-stdio` and `--synthetic-request-stdio` switches and the optional `--stop-on-post-renew-check` argument. These are offline synthetic checks and do not establish a signed installation, live pilot or real desktop session.

The attended helper requires a visible primary-monitor sharing notice and usable Stop control before sharing starts and while it continues. If the notice or control is missing, obscured or otherwise unusable, the helper prevents sharing or stops the session. The geometry checks are synthetic. Actual hardware and desktop acceptance and endpoint Stop receipts remain separate.

The native build `-Test` checks the UI bundle and sidecar handling. `-Smoke` exercises WebView startup and a synthetic sidecar replacement after the initial check. `-SmokeLoopback` adds a local WebView loopback probe. These checks do not establish live desktop capture, endpoint acceptance or signing.

`-CompileOnly` produces a separate compile-only executable without the bundled UI. It cannot run the packaged UI smoke checks and is not a usable packaged candidate. Unsigned staging records the reviewed candidate files and their hashes. It does not establish signing, runtime acceptance or distribution approval.

For a reproducibility comparison, use two distinct clean source trees and build the web bundle fresh from its lock file in each. Use the same native SDK, Visual Studio Build Tools, package versions and private route pins for both packaged builds. `.gitattributes` pins `web/index.html` to LF. The native build uses MSVC `/d1trimfile` and linker `/Brepro /INCREMENTAL:NO`. These switches are toolchain-specific. They were tested with MSVC 19.51.36248. Check build warnings and compare the four output files from the two distinct build directories.

```powershell
.\native\packaging\FronteraReproducibleBuild.Tests.ps1 -FirstBuildDirectory '<absolute first build directory>' -SecondBuildDirectory '<absolute second build directory>'
```

Matching hashes cover `Frontera.exe` and the three UI files. They do not establish source provenance or signing.

## Stage

On Windows with PowerShell 5.1 or newer, supply the full lowercase 40-character reviewed commit ID, an existing native build directory and an existing review parent on a fixed local drive. Use distinct locations, with the review parent outside the build directory. Replace the placeholders with reviewed local paths and the independently established ID.

```powershell
.\native\packaging\FronteraNativeReview.ps1 -Stage `
  -BuildDirectory '<absolute build directory>' `
  -ReviewParent '<absolute review parent>' `
  -ReviewedSourceId '<40-character reviewed source ID>'
```

Before creating output, Stage compares the locked sidecars with the neutral embedded UI resources. Stage then creates a new `frontera-unsigned-review-<source ID>` directory. It copies only `Frontera.exe` and `ui/index.html`, `ui/main.js`, `ui/style.css`, then writes `review-manifest.json` last. The deterministic manifest binds the supplied source ID and file paths, sizes and SHA-256 hashes. Record the returned manifest hash and unsigned executable hash independently. The operator supplies the source ID. Establish independently that the build came from that commit.

Inputs must be nonempty local files with no reparse-point ancestors. The UI directory must contain exactly those three files. The executable must be an unsigned x64 Windows GUI PE. Staging refuses an existing candidate and does not overwrite it. A failure may leave a partial new review directory. Inspect and handle only the directory owned by the task.

## Verify a separately signed candidate

Keep the unsigned review and signed candidate in separate existing local directories. The signed candidate must contain only `Frontera.exe` and the exact three reviewed UI files. Provide the independently approved review-manifest hash and signed-executable hash separately, along with the same trusted source ID.

```powershell
.\native\packaging\FronteraNativeReview.ps1 -Verify `
  -ReviewDirectory '<absolute unsigned review directory>' `
  -SignedDirectory '<absolute signed candidate directory>' `
  -ReviewedSourceId '<40-character reviewed source ID>' `
  -ExpectedReviewManifestSha256 '<approved manifest SHA-256>' `
  -ExpectedSignedExeSha256 '<approved signed executable SHA-256>'
```

Verification repeats the neutral embedded-resource comparison against the locked sidecars in the unsigned review. It checks the external pins, manifest and reviewed payload, exact signed UI bytes, and executable lineage limited to the allowed signing fields, zero alignment padding and embedded signature. It requires a trusted Authenticode publisher of 8 West Ventures, LLC and one trusted timestamp. Verification uses cached/offline Windows trust information. An unavailable or untrusted chain can therefore cause rejection even when a signature might validate online. A successful check reports an offline verified candidate. Distribution approval, live endpoint acceptance and signing remain separate.

## Verify the helper and agent together

`-VerifyPair` repeats the helper review above and checks separately supplied unsigned and signed `EightWestAgent.exe` files. Supply independently approved SHA-256 pins for both agent files, as well as the reviewed helper manifest and signed helper pins. The tool checks that the signed agent retains the reviewed image apart from permitted Authenticode signing changes. The two agent inputs must each be named `EightWestAgent.exe` and satisfy the same local path protections.

```powershell
.\native\packaging\FronteraNativeReview.ps1 -VerifyPair `
  -ReviewDirectory '<absolute unsigned helper review directory>' `
  -SignedDirectory '<absolute signed helper candidate directory>' `
  -ReviewedSourceId '<40-character reviewed helper source ID>' `
  -ExpectedReviewManifestSha256 '<approved helper manifest SHA-256>' `
  -ExpectedSignedExeSha256 '<approved signed helper SHA-256>' `
  -UnsignedAgentExecutable '<absolute unsigned EightWestAgent.exe path>' `
  -SignedAgentExecutable '<absolute signed EightWestAgent.exe path>' `
  -ExpectedUnsignedAgentExeSha256 '<approved unsigned agent SHA-256>' `
  -ExpectedSignedAgentExeSha256 '<approved signed agent SHA-256>'
```

Each signed executable must pass offline Authenticode verification for the required publisher with one trusted timestamp. The helper and service must have the same verified publisher leaf certificate. The result describes the supplied executable pair. It does not verify an installer or installation layout and does not establish installation or release.

If cached offline revocation evidence is missing, verification rejects the candidate because it cannot establish the required certificate status. Missing evidence alone does not mean the certificate is revoked. Other trust errors, including affirmative revocation, remain separate failures. The check does not fetch revocation evidence online.

## Verify the three-executable set

`-VerifySet` repeats the helper and agent checks, adds separately pinned unsigned and signed `WestyDesktop.exe` inputs, and requires the configured neutral RCDATA 204 marker in the reviewed helper. It checks signing-only changes for the Companion and requires all three signed executables to have the same verified publisher leaf certificate DER. Each signed executable requires offline trust and a trusted timestamp. `-Stage`, `-Verify` and `-VerifyPair` remain available for their narrower reviews.

```powershell
.\native\packaging\FronteraNativeReview.ps1 -VerifySet `
  -ReviewDirectory '<absolute unsigned helper review directory>' `
  -SignedDirectory '<absolute signed helper candidate directory>' `
  -ReviewedSourceId '<40-character reviewed helper source ID>' `
  -ExpectedReviewManifestSha256 '<approved helper manifest SHA-256>' `
  -ExpectedSignedExeSha256 '<approved signed helper SHA-256>' `
  -UnsignedAgentExecutable '<absolute unsigned EightWestAgent.exe path>' `
  -SignedAgentExecutable '<absolute signed EightWestAgent.exe path>' `
  -ExpectedUnsignedAgentExeSha256 '<approved unsigned agent SHA-256>' `
  -ExpectedSignedAgentExeSha256 '<approved signed agent SHA-256>' `
  -UnsignedCompanionExecutable '<absolute unsigned WestyDesktop.exe path>' `
  -SignedCompanionExecutable '<absolute signed WestyDesktop.exe path>' `
  -ExpectedUnsignedCompanionExeSha256 '<approved unsigned Companion SHA-256>' `
  -ExpectedSignedCompanionExeSha256 '<approved signed Companion SHA-256>'
```

The source and synthetic checks do not establish a validated signed success case, installation or release.

## Optional pre-signing input check

`Test-FronteraPilotInputs.ps1` checks a configured unsigned helper review and separately supplied unsigned agent and Companion before signing. Supply independently reviewed SHA-256 pins and source IDs. It checks that both Windows ProductVersions contain the same reviewed Milepost source ID, that each supplied three-part version is higher than its previous version, and that the executable metadata and helper review match the supplied inputs.

```powershell
.\native\packaging\Test-FronteraPilotInputs.ps1 -ReviewDirectory '<absolute unsigned helper review directory>' -ReviewedSourceId '<40-character reviewed Frontera source ID>' -ExpectedReviewManifestSha256 '<approved helper manifest SHA-256>' -UnsignedAgentExecutable '<absolute unsigned agent path>' -UnsignedCompanionExecutable '<absolute unsigned Companion path>' -ExpectedUnsignedAgentExeSha256 '<approved unsigned agent SHA-256>' -ExpectedUnsignedCompanionExeSha256 '<approved unsigned Companion SHA-256>' -MilepostSourceId '<40-character reviewed Milepost source ID>' -AgentVersion '<agent x.y.z>' -CompanionVersion '<Companion x.y.z>' -PreviousAgentVersion '<previous agent x.y.z>' -PreviousCompanionVersion '<previous Companion x.y.z>'
```

This check can catch a repeated version or mismatched build. It cannot authenticate source provenance by itself, approve or sign a build, inspect installed endpoints or authorize distribution.

## Stage private unsigned signing inputs

`New-FronteraSigningInputs.ps1` repeats the offline input inspection and copies the three verified unsigned executables into a new local handoff directory. Use an existing restricted private output parent on a fixed local drive. It must not be any source executable folder or a folder beneath one. A common parent of separate input folders is allowed. The configured helper contains private route details. Protect the handoff and keep the original inputs unchanged. The tool creates a directory named for both reviewed source IDs, with the three executables under `payload` and a separate `unsigned-inputs.json`. It refuses to reuse an existing directory. A failed attempt may leave a partial directory for inspection.

```powershell
.\native\packaging\New-FronteraSigningInputs.ps1 -ReviewDirectory '<absolute unsigned helper review directory>' -ReviewedSourceId '<40-character reviewed Frontera source ID>' -ExpectedReviewManifestSha256 '<approved helper manifest SHA-256>' -UnsignedAgentExecutable '<absolute unsigned agent path>' -UnsignedCompanionExecutable '<absolute unsigned Companion path>' -ExpectedUnsignedAgentExeSha256 '<approved unsigned agent SHA-256>' -ExpectedUnsignedCompanionExeSha256 '<approved unsigned Companion SHA-256>' -MilepostSourceId '<40-character reviewed Milepost source ID>' -AgentVersion '<agent x.y.z>' -CompanionVersion '<Companion x.y.z>' -PreviousAgentVersion '<previous agent x.y.z>' -PreviousCompanionVersion '<previous Companion x.y.z>' -OutputParent '<absolute private output parent>'
```

The returned receipt identifies the staged directory, `unsigned_inputs_manifest_sha256` and status `frontera-unsigned-signing-inputs-staged-offline`. It marks the inputs unsigned, not for distribution and not authorized for signing. Independently verify the returned manifest pin and the executable pins. This is local staging only. Before any separately authorized packaging, verify each signed executable against the approved unsigned input and signing-only changes. Building and signing the core and helper MSIs are later, separate steps.

## Programs for the Windows screen

A connection that follows the Windows screen needs two more programs, `Frontera.Console.exe` and `Frontera.Peer.exe`. The native build makes them when it gets the folder `libsodium` of the reviewed package `libsodium-1.0.22-msvc.zip`. It links only the static library with the reviewed SHA-256 and puts both programs with the license of libsodium into `console` in the build directory. Each program has one list of sources, resources and libraries in `native/console_build.ps1`.

```powershell
.\native\build.ps1 -Test -BuildDirectory '<absolute build directory>' -SodiumDirectory '<absolute path>\libsodium'
.\native\packaging\FronteraConsoleSet.Tests.ps1 -ConsoleDirectory '<absolute build directory>\console'
```

They are installed by the Agent's private pilot package, not by the helper MSI. `Build-FronteraCoreCandidate.ps1` takes `-UnsignedConsoleDirectory`, `-SignedConsoleDirectory` and `-ConsoleSha256` together. The signed folder holds exactly the two signed programs, `frontera-console.json`, its signed catalog `frontera-console.cat` and the license. The digests are `UnsignedPeer`, `UnsignedConsole`, `SignedPeer`, `SignedConsole` and `Manifest`. The builder checks that signing changed nothing else, that the manifest names the signed Agent and both signed programs, that the catalog vouches for the manifest, and that all signatures use the certificate of the Agent. Check the signed installer with `Test-FronteraCoreSignedMsi.ps1 -Console`. Milepost's `docs/frontera/SIGNING.md` has the whole order.

## Offline Windows pilot host check

In a fresh x64 Windows PowerShell 5.1 session, `Test-FronteraPilotHost.ps1` inspects the standard local installation without changing it. Keep the script beside its review support files. Inventory reports component presence and readable versions, helper UI completeness and the local agent service state.

```powershell
.\native\packaging\Test-FronteraPilotHost.ps1 -Inventory
```

Inventory is a sanitized observation. A missing file is reported as absent. An unreadable or unsafe file, or an unreadable version, can be unknown. `ui_complete` false can mean missing or unreadable files. Service state is separately reported as running, stopped, missing or unknown. A running service alone does not establish readiness or a session.

For offline verification, independently obtain the approved signed executable SHA-256 values and publisher leaf DER SHA-256, and confirm the expected three-part agent and Companion versions. Supply those reviewed values as pins.

```powershell
.\native\packaging\Test-FronteraPilotHost.ps1 -Verify -ExpectedSignedAgentExeSha256 '<approved signed agent SHA-256>' -ExpectedSignedCompanionExeSha256 '<approved signed Companion SHA-256>' -ExpectedSignedHelperExeSha256 '<approved signed helper SHA-256>' -ExpectedPublisherLeafDerSha256 '<approved publisher leaf DER SHA-256>' -ExpectedAgentVersion '<agent x.y.z>' -ExpectedCompanionVersion '<Companion x.y.z>'
```

Verify checks the pinned installed executables, versions, helper layout, configured marker and matching embedded UI, offline signature and timestamp evidence, and the same publisher leaf for all three. It reports the service state separately. Missing offline trust evidence can prevent verification. This check does not establish provenance by itself, launch the service, approve distribution or prove a live desktop session.

For an optional supervised helper upgrade, first pause new sessions in Companion and confirm that no session is active. Immediately before the intended upgrade, run `-SupervisedUpgradePreflight` in a fresh x64 Windows PowerShell 5.1 session, with the support files beside the script. Supply independently approved pins for the **currently installed** signed agent, Companion and helper executables and publisher leaf, their installed agent and Companion versions, and the installed helper's product code and version. Use installed values, not the incoming candidate's pins. For example:

```powershell
.\native\packaging\Test-FronteraPilotHost.ps1 -SupervisedUpgradePreflight -ExpectedSignedAgentExeSha256 '<installed agent SHA-256>' -ExpectedSignedCompanionExeSha256 '<installed Companion SHA-256>' -ExpectedSignedHelperExeSha256 '<installed helper SHA-256>' -ExpectedPublisherLeafDerSha256 '<installed publisher leaf DER SHA-256>' -ExpectedAgentVersion '<installed agent x.y.z>' -ExpectedCompanionVersion '<installed Companion x.y.z>' -ExpectedInstalledHelperProductCode '<installed helper product code in braces>' -ExpectedInstalledHelperProductVersion '<installed helper x.y.z>'
```

The check verifies the installed set offline, checks registration, pending helper file operations, helper and Installer activity, and briefly tests exclusive access to the four helper files. Exit `0` with `no-blocker-observed` means only that no blocker was observed at that sample. Exit `1` means `busy` or `indeterminate`. Inspect the receipt and resolve or investigate before proceeding. The check does not pause sessions, lock the machine against subsequent activity, install anything or guarantee an upgrade without a restart. Keep the pause in place through upgrade and post-install verification. If Installer returns `3010`, a restart is required. Follow the [pilot recovery guidance](WINDOWS-PILOT.md#manual-restart-and-signed-repair) and verify the installed files before resuming.

## Synthetic checks

`FronteraNativeReview.Tests.ps1` takes `-BuildDirectory` for an existing suitable unsigned native build. Include `-UnsignedAgentExecutable` to exercise the additional agent and pair checks. Include `-UnsignedCompanionExecutable` as well to exercise set checks with a configured helper build. Optionally add `-LegacyUnsignedExecutable` with a genuine older pre-embedding unsigned helper to exercise its rejection during Stage.

```powershell
.\native\packaging\FronteraNativeReview.Tests.ps1 `
  -BuildDirectory '<absolute unsigned native build directory>' `
  -UnsignedAgentExecutable '<absolute unsigned EightWestAgent.exe path>' `
  -UnsignedCompanionExecutable '<absolute unsigned WestyDesktop.exe path>' `
  -LegacyUnsignedExecutable '<absolute older unsigned helper path>'
```

The synthetic harness covers deterministic staging, payload and manifest integrity, path and overwrite protections, executable lineage and malformed or untrusted signature rejection. The harness uses deliberately invalid signature material and cannot establish a real signing result. Check the output for the exact revision and machine under review.

## Separate helper MSI

The private package source builds a separate x64 per-machine helper MSI containing `Frontera.exe` and the three reviewed `ui` files. The existing core MSI is unchanged. The builder requires Windows PowerShell 5.1, local WiX 5.0.2 and an existing fixed-drive output parent without reparse points. Use independently reviewed source and hash pins. It creates a new output directory and refuses an existing one.

Review mode inspects the configured unsigned review and builds version `0.0.1` as a deliberately noninstallable review MSI. The builder calls the separate offline package audit before publishing the output. WiX may report WIX1008 warnings for the intentionally suppressed review installation actions.

```powershell
.\native\packaging\Build-FronteraPackage.ps1 -Review -OutputParent '<absolute output parent>' -ReviewDirectory '<absolute unsigned review directory>' -ReviewedSourceId '<40-character reviewed source ID>' -ExpectedReviewManifestSha256 '<approved manifest SHA-256>'
```

Candidate mode takes an explicit Windows Installer version and requires the full `-VerifySet` check on the separately supplied signed helper, agent and Companion before building. The result is an unsigned MSI candidate that requires its own separate signature and review. No signed success case has been established.

```powershell
.\native\packaging\Build-FronteraPackage.ps1 -Candidate -ProductVersion '<major.minor.build>' -OutputParent '<absolute output parent>' -ReviewDirectory '<absolute unsigned review directory>' -ReviewedSourceId '<40-character reviewed source ID>' -ExpectedReviewManifestSha256 '<approved manifest SHA-256>' -SignedDirectory '<absolute signed helper directory>' -ExpectedSignedExeSha256 '<approved signed helper SHA-256>' -UnsignedAgentExecutable '<absolute unsigned EightWestAgent.exe path>' -SignedAgentExecutable '<absolute signed EightWestAgent.exe path>' -ExpectedUnsignedAgentExeSha256 '<approved unsigned agent SHA-256>' -ExpectedSignedAgentExeSha256 '<approved signed agent SHA-256>' -UnsignedCompanionExecutable '<absolute unsigned WestyDesktop.exe path>' -SignedCompanionExecutable '<absolute signed WestyDesktop.exe path>' -ExpectedUnsignedCompanionExeSha256 '<approved unsigned Companion SHA-256>' -ExpectedSignedCompanionExeSha256 '<approved signed Companion SHA-256>'
```

The independent read-only offline audit accepts an unsigned MSI, an externally established MSI SHA-256, the product version and the corresponding payload directory. It checks package metadata and installer tables, the selected review or candidate contract, and the embedded cabinet against the four supplied payload files. Review mode also checks the review manifest. The example is for review mode.

```powershell
.\native\packaging\Test-FronteraPackage.ps1 -Review -MsiPath '<absolute review MSI path>' -ExpectedMsiSha256 '<approved MSI SHA-256>' -ProductVersion '0.0.1' -PayloadDirectory '<absolute reviewed payload directory>'
```

Use `-Candidate` with the candidate version and signed helper payload for a candidate audit. The builder and audit do not sign, install or release the MSI. The helper package adds no service or autorun.

For a separately signed candidate MSI, the candidate audit also accepts `-SignedMsiPath` and `-ExpectedSignedMsiSha256` together. It checks the unsigned and signed MSI contents and offline installer signature trust. This paired MSI proof covers installer trust and does not verify the three executable signatures or their lineage. The installer publisher is verified independently of the executable publisher.

The synthetic package tests build and inspect review fixtures with WiX 5.0.2. Supply the configured unsigned review and independently established pins. The tests also accept `-MsiPath` and `-ExpectedMsiSha256` together to inspect an existing review MSI. `-UnconfiguredBuildDirectory` is optional for an additional rejection check.

```powershell
.\native\packaging\FronteraPackage.Tests.ps1 -ReviewDirectory '<absolute unsigned review directory>' -ReviewedSourceId '<40-character reviewed source ID>' -ExpectedReviewManifestSha256 '<approved manifest SHA-256>'
```

## Offline signed-set review

After separate signing, `Test-FronteraSignedSet.ps1` checks the three executable signatures and signing lineage through `-VerifySet` while holding the helper payload read-only. It then checks the unsigned and signed MSI pair and matches the cabinet content to that held payload. The three runtime executables require the same trusted publisher leaf certificate. The installer publisher must pass its own offline trust verification. Supply all paths and independently approved hashes for the exact files under review.

```powershell
.\native\packaging\Test-FronteraSignedSet.ps1 -ReviewDirectory '<absolute unsigned review directory>' -SignedDirectory '<absolute signed helper directory>' -ReviewedSourceId '<40-character reviewed source ID>' -ExpectedReviewManifestSha256 '<approved manifest SHA-256>' -ExpectedSignedExeSha256 '<approved signed helper SHA-256>' -UnsignedAgentExecutable '<absolute unsigned agent path>' -SignedAgentExecutable '<absolute signed agent path>' -ExpectedUnsignedAgentExeSha256 '<approved unsigned agent SHA-256>' -ExpectedSignedAgentExeSha256 '<approved signed agent SHA-256>' -UnsignedCompanionExecutable '<absolute unsigned Companion path>' -SignedCompanionExecutable '<absolute signed Companion path>' -ExpectedUnsignedCompanionExeSha256 '<approved unsigned Companion SHA-256>' -ExpectedSignedCompanionExeSha256 '<approved signed Companion SHA-256>' -ProductVersion '<major.minor.build>' -MsiPath '<absolute unsigned MSI path>' -ExpectedMsiSha256 '<approved unsigned MSI SHA-256>' -SignedMsiPath '<absolute signed MSI path>' -ExpectedSignedMsiSha256 '<approved signed MSI SHA-256>'
```

From the repository root on Windows PowerShell 5.1, the focused `native/packaging/FronteraSignedPackage.Tests.ps1` takes a review MSI, its hash and the review directory. `native/packaging/FronteraSignedSet.Tests.ps1` takes a fixed local scratch parent, the review directory and its source and manifest pins, the unsigned agent and Companion, and the unsigned review MSI. These synthetic checks do not establish a signed success path. All resulting artifacts and receipts are for review only. Installation, pilot and release remain unverified.
