# Native attended candidate review

This utility stages an unsigned attended Windows candidate for review and can verify a separately signed candidate. The staged output is explicitly **not for distribution**. No signing result or release is established by this documentation. Obtain the reviewed source ID and approved hashes from independent trusted review.

The private source also contains a Windows foreground status-only mode. It authenticates signed installed peers, accepts one proof per accepted process and provides visible status with an accessible Stop control. This mode does not share a screen. Source presence and this review utility do not establish a signed installation, live private networking or production release.

## Stage

On Windows with PowerShell 5.1 or newer, supply the full lowercase 40-character reviewed commit ID, an existing native build directory and an existing review parent on a fixed local drive. Use distinct locations, with the review parent outside the build directory. Replace the placeholders with reviewed local paths and the independently established ID.

```powershell
.\native\packaging\FronteraNativeReview.ps1 -Stage `
  -BuildDirectory '<absolute build directory>' `
  -ReviewParent '<absolute review parent>' `
  -ReviewedSourceId '<40-character reviewed source ID>'
```

Stage creates a new `frontera-unsigned-review-<source ID>` directory. It copies only `Frontera.exe` and `ui/index.html`, `ui/main.js`, `ui/style.css`, then writes `review-manifest.json` last. The deterministic manifest binds the supplied source ID and file paths, sizes and SHA-256 hashes. Record the returned manifest hash and unsigned executable hash independently. The operator supplies the source ID. Establish independently that the build came from that commit.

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

Verification checks the external pins, manifest and reviewed payload, exact UI bytes, and executable lineage limited to the allowed signing fields, zero alignment padding and embedded signature. It requires a trusted Authenticode publisher of 8 West Ventures, LLC and one trusted timestamp. Verification uses cached/offline Windows trust information. An unavailable or untrusted chain can therefore cause rejection even when a signature might validate online. A successful check reports an offline verified candidate. Distribution approval, live endpoint acceptance and signing remain separate.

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

Each signed executable must pass offline Authenticode verification for the required publisher with one trusted timestamp. The helper and service must have the same verified publisher leaf certificate. The result describes the supplied executable pair. It does not verify a sidecar or installer and does not establish installation or release.

If cached offline revocation evidence is missing, verification rejects the candidate because it cannot establish the required certificate status. Missing evidence alone does not mean the certificate is revoked. Other trust errors, including affirmative revocation, remain separate failures. The check does not fetch revocation evidence online.

## Synthetic checks

`FronteraNativeReview.Tests.ps1` takes `-BuildDirectory` for an existing suitable unsigned native build. Include `-UnsignedAgentExecutable` to exercise the additional agent and pair checks with a suitable unsigned agent build.

```powershell
.\native\packaging\FronteraNativeReview.Tests.ps1 `
  -BuildDirectory '<absolute unsigned native build directory>' `
  -UnsignedAgentExecutable '<absolute unsigned EightWestAgent.exe path>'
```

The synthetic harness covers deterministic staging, payload and manifest integrity, path and overwrite protections, executable lineage and malformed or untrusted signature rejection. The harness uses deliberately invalid signature material and cannot establish a real signing result. Check the output for the exact revision and machine under review.
