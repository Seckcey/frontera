# Private Windows pilot preparation

This is a preparation guide for a separately authorized supervised pilot. A signed delivery, installation, live session and rollout have not been established. The noninstallable core and Frontera helper review MSIs are for inspection. They cannot serve as the signed installation media.

## Before a supervised pilot

1. Confirm the selected computer's existing Milepost enrollment and working RustDesk path. Preserve both throughout the work. Record the installed agent and Companion versions through the [offline host check](README.md#offline-windows-pilot-host-check) and reconcile candidate versions with intervening releases.
2. Obtain independently approved signed core and separate helper delivery evidence, including their exact hashes, versions and publisher evidence. Before installation, verify both packages through their respective reviewed checks and verify the three signed delivery executables against their approved hashes and the same exact publisher leaf certificate. Artifact Signing certificates renew daily, so check the actual leaf on all three even when the publisher name matches. See [Microsoft's certificate guidance](https://learn.microsoft.com/en-us/azure/artifact-signing/concept-certificate-management).
3. After installation or rollout is explicitly authorized, follow the separately reviewed delivery procedure in this order. Apply the approved core update while preserving the existing enrollment, then apply the approved separate helper package. Do not modify signed installers, create a second enrollment or change RustDesk settings. Use the offline host check to verify the installed copies against the approved signed hashes, versions and same publisher leaf. Check service state and existing enrollment before enabling any pilot setting.
4. Use an unlocked ordinary Windows console with the non-elevated interactive Westy Companion running. Confirm the private route and scoped authorization separately. The helper window and usable Stop must remain visible while sharing. A participant can pause new sessions in Companion or stop an active session in the helper.
5. During supervised acceptance, check the visible window, sharing and Stop on both ends. After disconnect, confirm what each endpoint actually reports. A missing or invalid endpoint receipt is unconfirmed. Record that outcome without asserting termination on the remote computer.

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
