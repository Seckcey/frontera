#Requires -Version 5.1
[CmdletBinding(PositionalBinding = $false)]
param(
    [string]$ArtifactPath,
    [string]$ExpectedSignedSha256,
    [string]$ExpectedPublisherLeafDerSha256,
    [switch]$RefreshRevocationEvidence
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Get-PublisherArtifactPath([string]$Value) {
    if ($Value -cnotmatch '\A[A-Za-z]:[\\/]' -or $Value.Substring(2) -match '[:*?<>"|\x00-\x1f]') {
        throw 'An absolute fixed-drive artifact path is required.'
    }
    $path = $Value.Replace('/', '\')
    if ($path -cne [IO.Path]::GetFullPath($path) -or $path.Substring(3) -match '[. ](?:\\|\z)' -or
        [IO.DriveInfo]::new([IO.Path]::GetPathRoot($path)).DriveType -ne [IO.DriveType]::Fixed) {
        throw 'The artifact path must be canonical and on a fixed local drive.'
    }
    $names = @('EightWestAgent.exe', 'WestyDesktop.exe', 'Frontera.exe', 'FronteraHelper.msi', 'agent-template-core.msi')
    if ($names -cnotcontains [IO.Path]::GetFileName($path)) { throw 'Use the original pilot artifact name.' }
    return $path
}

$status = 'unsupported-platform'
$retrievalRequested = $false
$held = [Collections.Generic.List[IDisposable]]::new()
try {
    if ($PSVersionTable.PSEdition -cne 'Desktop' -or $PSVersionTable.PSVersion.Major -ne 5 -or
        [Runtime.InteropServices.RuntimeInformation]::ProcessArchitecture -ne 'X64') {
        throw 'Expected x64 Windows PowerShell 5.1.'
    }
    $status = 'invalid-approval-pins'
    if ($ExpectedSignedSha256 -cnotmatch '\A[0-9a-fA-F]{64}\z' -or $ExpectedPublisherLeafDerSha256 -cnotmatch '\A[0-9a-fA-F]{64}\z') {
        throw 'Both independent SHA-256 pins are required.'
    }
    $status = 'invalid-artifact-or-path'
    $path = Get-PublisherArtifactPath $ArtifactPath
    if (!('Frontera.Packaging.PackageAudit' -as [type])) {
        Add-Type -Path (Join-Path $PSScriptRoot 'FronteraPackageAudit.cs')
    }
    if (!('Frontera.Packaging.NativeReview' -as [type])) {
        Add-Type -Path (Join-Path $PSScriptRoot 'FronteraNativeReview.cs')
    }
    $ancestors = [Collections.Generic.Stack[string]]::new()
    for ($directory = [IO.Path]::GetDirectoryName($path); $null -ne $directory; $directory = [IO.Path]::GetDirectoryName($directory)) {
        $ancestors.Push($directory)
    }
    foreach ($directory in $ancestors) { $held.Add([Frontera.Packaging.PackageAudit]::HoldDirectory($directory)) }
    $file = [Frontera.Packaging.NativeReview]::OpenPublisherEvidenceFile($path)
    $held.Add($file)
    [Frontera.Packaging.PackageAudit]::RequireOrdinaryFile($file, $path)
    if ($file.Length -le 0 -or $file.Length -gt 32MB) { throw 'The artifact is outside the inspection size limit.' }

    $outcome = [Frontera.Packaging.NativeReview]::UpdatePublisherEvidence(
        $file, $path, $ExpectedSignedSha256, $ExpectedPublisherLeafDerSha256, [bool]$RefreshRevocationEvidence).ToString()
    $retrievalRequested = $outcome -cin @('VerifiedAfterRefresh', 'RefreshFailed')
    [Frontera.Packaging.PackageAudit]::RequireOrdinaryFile($file, $path)
    $status = switch -CaseSensitive ($outcome) {
        'VerifiedOffline' { 'publisher-evidence-verified-offline' }
        'VerifiedAfterRefresh' { 'publisher-evidence-verified-offline' }
        'MissingRevocationEvidence' { 'offline-revocation-evidence-missing' }
        'SignedPinMismatch' { 'signed-artifact-pin-mismatch' }
        'PublisherPinMismatch' { 'publisher-pin-mismatch' }
        'SignatureRejected' { 'signature-or-chain-rejected' }
        'RefreshFailed' { 'offline-revocation-refresh-failed' }
        default { 'verification-failed' }
    }
} catch {
    # Report the stage only. Paths and provider exception text stay local.
} finally {
    for ($index = $held.Count - 1; $index -ge 0; $index--) { $held[$index].Dispose() }
}

ConvertTo-Json -Compress -InputObject ([ordered]@{ status = $status; retrieval_requested = $retrievalRequested })
if ($status -ceq 'publisher-evidence-verified-offline') { exit 0 }
exit 1
