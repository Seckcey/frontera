# Private Windows pilot preparation

This guide covers a supervised private pilot. The signed candidate was installed on the approved desktop and one staff session showed a live picture and typing with host-confirmed staff Stop. Customer distribution and rollout remain unverified. The noninstallable core and Frontera helper review MSIs are for inspection. They cannot serve as the signed installation media.

## Local candidate record, 12 December 2026

The private candidate contains Agent `1.31.1`, Companion `0.1.24` and a separate Frontera helper MSI `0.1.0`. All three executables and both MSIs passed local SignTool verification for the 8 West Ventures, LLC publisher and approved Microsoft Artifact Signing profile with trusted timestamps. The executables matched one publisher leaf and the reviewed unsigned inputs with signing-only differences. The helper signed-set check covered four cabinet members. The core candidate covered twelve cabinet members and 38 logical streams compared after signing. Local private `records/signing-verification.json` contains the results.

Those earlier offline candidate checks alone did not establish distribution approval, deployment, installation, customer activity or a real Milepost laptop test. Later review must preserve the existing service, enrollment and RustDesk path.

That candidate is the earlier snapshot. The private desktop has Agent `1.31.1` and Companion `0.1.24`. Helper `0.1.1` was installed and checked. Preserve the `0.1.0` and `0.1.1` evidence. The installer blocks a direct downgrade.

Select **Full screen** in the managed viewer. **Controls > Fit** preserves proportions, while **Fill** can stretch the picture. **Move to bottom** and **Move to top** move the controls. **Exit** or **Esc** is intended to leave fullscreen without disconnecting. The helper and usable Stop must remain visible throughout sharing.

The signed private 0.1.2 candidate creates the managed request window topmost. Installer returned 3010 and queued replacement. After a manual restart, the original pinned signed 0.1.2 installer repaired missing files only with `/fp` and `/norestart`, completing with exit `0` at 04:35:28 UTC on December 13. Subsequent checks matched all four helper files to the signed set, verified the installed Agent `1.31.1` and Companion `0.1.24` offline, found no pending helper operations and restored the tray.

At 04:43:50 UTC, a public-path request that received a 404 had a confirmed Stop before viewer issuance. The first successful private post-boot session shared for about 23 seconds, confirmed fullscreen, ended with a helper lease or screen message and had a confirmed Stop. Frankie confirmed typing in a second private Chrome session that was active for over one minute. The observer then saw the helper minimized, Stop disabled and the terminal reason unavailable, followed by exit 0 without a matching Stop confirmation in the portal. Frankie observed disconnects when clicking another laptop monitor. The cause and order of disconnect and minimization remain undetermined. A screenshot showed the large helper and sharing bar. Desktop-initiated Stop and Esc remain unverified. A missing or invalid receipt remains unconfirmed. Live employee access and customer rollout remain unverified.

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

The core MSI's upgrade rules block a direct downgrade. A retained signed predecessor is recovery evidence, not an instruction to install it over a newer agent. If core recovery is needed, use the established reviewed recovery procedure. Do not uninstall the core or change enrollment or registry settings as a shortcut. Keep the pilot contained until the recovery outcome is verified.
