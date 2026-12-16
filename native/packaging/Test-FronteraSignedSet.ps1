#Requires -Version 5.1
[CmdletBinding(PositionalBinding = $false)]
param(
    [Parameter(Mandatory)][string]$ReviewDirectory,
    [Parameter(Mandatory)][string]$SignedDirectory,
    [Parameter(Mandatory)][ValidatePattern('\A[0-9a-f]{40}\z')][string]$ReviewedSourceId,
    [Parameter(Mandatory)][ValidatePattern('\A[0-9a-fA-F]{64}\z')][string]$ExpectedReviewManifestSha256,
    [Parameter(Mandatory)][ValidatePattern('\A[0-9a-fA-F]{64}\z')][string]$ExpectedSignedExeSha256,
    [Parameter(Mandatory)][string]$UnsignedAgentExecutable,
    [Parameter(Mandatory)][string]$SignedAgentExecutable,
    [Parameter(Mandatory)][ValidatePattern('\A[0-9a-fA-F]{64}\z')][string]$ExpectedUnsignedAgentExeSha256,
    [Parameter(Mandatory)][ValidatePattern('\A[0-9a-fA-F]{64}\z')][string]$ExpectedSignedAgentExeSha256,
    [Parameter(Mandatory)][string]$UnsignedCompanionExecutable,
    [Parameter(Mandatory)][string]$SignedCompanionExecutable,
    [Parameter(Mandatory)][ValidatePattern('\A[0-9a-fA-F]{64}\z')][string]$ExpectedUnsignedCompanionExeSha256,
    [Parameter(Mandatory)][ValidatePattern('\A[0-9a-fA-F]{64}\z')][string]$ExpectedSignedCompanionExeSha256,
    [Parameter(Mandatory)]
    [ValidatePattern('\A(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,4})\z')]
    [string]$ProductVersion,
    [Parameter(Mandatory)][string]$MsiPath,
    [Parameter(Mandatory)][ValidatePattern('\A[0-9a-fA-F]{64}\z')][string]$ExpectedMsiSha256,
    [Parameter(Mandatory)][string]$SignedMsiPath,
    [Parameter(Mandatory)][ValidatePattern('\A[0-9a-fA-F]{64}\z')][string]$ExpectedSignedMsiSha256
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Assert-LockedHelperFiles([string]$Directory, $Streams) {
    $paths = @('Frontera.exe', 'ui/index.html', 'ui/main.js', 'ui/style.css')
    if ($Streams -is [Collections.IDictionary] -and $Streams.Contains('BouncyCastle.Cryptography.dll')) {
        $paths += 'BouncyCastle.Cryptography.dll'
    }
    if ($Streams -isnot [Collections.IDictionary] -or $Streams.Count -ne $paths.Count) { throw 'The executable verifier did not hold the helper payload.' }
    foreach ($file in $paths) {
        $stream = $Streams[$file]
        if ($stream -isnot [IO.FileStream] -or !$stream.CanRead -or $stream.CanWrite) {
            throw 'The executable verifier did not hold the helper payload read-only.'
        }
        [Frontera.Packaging.NativeReview]::RequireLocalFileIdentity($stream, (Join-Path $Directory $file))
    }
}

function Test-CanonicalSha256($Value) {
    return $Value -is [string] -and $Value -cmatch '\A[0-9a-f]{64}\z'
}

function Get-VerifiedMsiCode($Value) {
    $identifier = [guid]::Empty
    if ($Value -isnot [string] -or ![guid]::TryParseExact($Value, 'B', [ref]$identifier) -or $identifier -eq [guid]::Empty) {
        throw 'The MSI audit receipt contains an invalid installer identity.'
    }
    return $identifier.ToString('B').ToUpperInvariant()
}

function Confirm-FronteraMsi([pscustomobject]$ExecutableProof, [string]$VerifiedDirectory, $Streams) {
    if ($null -eq $ExecutableProof -or $ExecutableProof.status -isnot [string] -or
        $ExecutableProof.status -cne 'signed-executable-set-verified-offline' -or
        $ExecutableProof.publisher -isnot [string] -or $ExecutableProof.publisher -cne '8 West Ventures, LLC' -or
        $ExecutableProof.executable_matches_reviewed_image -isnot [bool] -or !$ExecutableProof.executable_matches_reviewed_image -or
        $ExecutableProof.frontera_availability_marker_verified -isnot [bool] -or !$ExecutableProof.frontera_availability_marker_verified -or
        !(Test-CanonicalSha256 $ExecutableProof.unsigned_exe_sha256) -or
        !(Test-CanonicalSha256 $ExecutableProof.publisher_leaf_der_sha256)) {
        throw 'A complete signed executable set receipt is required before the MSI audit.'
    }
    foreach ($field in $signedSetExecutablePins.Keys) {
        if ($ExecutableProof.$field -isnot [string] -or $ExecutableProof.$field -cne $signedSetExecutablePins[$field]) {
            throw "The signed executable set receipt does not match the required $field pin."
        }
    }

    Assert-LockedHelperFiles $VerifiedDirectory $Streams
    $auditArguments = @{
        Candidate = $true
        MsiPath = $MsiPath
        ExpectedMsiSha256 = $ExpectedMsiSha256
        PayloadDirectory = $VerifiedDirectory
        ProductVersion = $ProductVersion
        SignedMsiPath = $SignedMsiPath
        ExpectedSignedMsiSha256 = $ExpectedSignedMsiSha256
    }
    $msiProof = & $signedSetMsiAudit @auditArguments
    Assert-LockedHelperFiles $VerifiedDirectory $Streams
    if ($null -eq $msiProof -or $msiProof -isnot [pscustomobject] -or $msiProof.status -isnot [string] -or
        $msiProof.status -cne 'frontera-helper-signed-msi-verified-offline' -or
        $msiProof.signing_verified -isnot [bool] -or !$msiProof.signing_verified -or
        $msiProof.not_for_distribution -isnot [bool] -or !$msiProof.not_for_distribution -or
        $msiProof.cabinet_members_checked -isnot [int] -or $msiProof.cabinet_members_checked -ne $Streams.Count -or
        $msiProof.product_version -isnot [string] -or $msiProof.product_version -cne $ProductVersion -or
        !(Test-CanonicalSha256 $msiProof.msi_publisher_leaf_der_sha256)) {
        throw 'A complete signed MSI audit receipt is required.'
    }
    if ($msiProof.msi_sha256 -isnot [string] -or $msiProof.msi_sha256 -cne $ExpectedMsiSha256.ToLowerInvariant() -or
        $msiProof.signed_msi_sha256 -isnot [string] -or $msiProof.signed_msi_sha256 -cne $ExpectedSignedMsiSha256.ToLowerInvariant()) {
        throw 'The MSI audit receipt does not match both externally approved MSI pins.'
    }

    [pscustomobject]@{
        status = 'frontera-helper-signed-set-verified-offline'
        not_for_distribution = $true
        reviewed_source_id = $ExecutableProof.reviewed_source_id
        review_manifest_sha256 = $ExecutableProof.review_manifest_sha256
        unsigned_exe_sha256 = $ExecutableProof.unsigned_exe_sha256
        signed_exe_sha256 = $ExecutableProof.signed_exe_sha256
        milepost_unsigned_exe_sha256 = $ExecutableProof.milepost_unsigned_exe_sha256
        milepost_signed_exe_sha256 = $ExecutableProof.milepost_signed_exe_sha256
        westy_desktop_unsigned_exe_sha256 = $ExecutableProof.westy_desktop_unsigned_exe_sha256
        westy_desktop_signed_exe_sha256 = $ExecutableProof.westy_desktop_signed_exe_sha256
        executable_publisher_leaf_der_sha256 = $ExecutableProof.publisher_leaf_der_sha256
        msi_publisher_leaf_der_sha256 = $msiProof.msi_publisher_leaf_der_sha256
        msi_sha256 = $msiProof.msi_sha256
        signed_msi_sha256 = $msiProof.signed_msi_sha256
        product_version = $msiProof.product_version
        product_code = Get-VerifiedMsiCode $msiProof.product_code
        package_code = Get-VerifiedMsiCode $msiProof.package_code
        upgrade_code = Get-VerifiedMsiCode $msiProof.upgrade_code
        cabinet_members_checked = $msiProof.cabinet_members_checked
    }
}

$versionParts = $ProductVersion.Split('.')
if ([int]$versionParts[0] -gt 255 -or [int]$versionParts[1] -gt 255 -or [int]$versionParts[2] -gt 65535) {
    throw 'ProductVersion is outside the Windows Installer version range.'
}
$signedSetMsiAudit = Join-Path $PSScriptRoot 'Test-FronteraPackage.ps1'
$signedSetExecutablePins = [ordered]@{
    reviewed_source_id = $ReviewedSourceId
    review_manifest_sha256 = $ExpectedReviewManifestSha256.ToLowerInvariant()
    signed_exe_sha256 = $ExpectedSignedExeSha256.ToLowerInvariant()
    milepost_unsigned_exe_sha256 = $ExpectedUnsignedAgentExeSha256.ToLowerInvariant()
    milepost_signed_exe_sha256 = $ExpectedSignedAgentExeSha256.ToLowerInvariant()
    westy_desktop_unsigned_exe_sha256 = $ExpectedUnsignedCompanionExeSha256.ToLowerInvariant()
    westy_desktop_signed_exe_sha256 = $ExpectedSignedCompanionExeSha256.ToLowerInvariant()
}
$signedSetArguments = @{
    VerifySet = $true
    WithLockedPayload = {
        param($verification, $helperDirectory, $locked)
        Confirm-FronteraMsi $verification $helperDirectory $locked
    }
}
foreach ($parameter in $PSBoundParameters.Keys) {
    if ($parameter -in @(
        'ReviewDirectory', 'SignedDirectory', 'ReviewedSourceId', 'ExpectedReviewManifestSha256', 'ExpectedSignedExeSha256',
        'UnsignedAgentExecutable', 'SignedAgentExecutable', 'ExpectedUnsignedAgentExeSha256', 'ExpectedSignedAgentExeSha256',
        'UnsignedCompanionExecutable', 'SignedCompanionExecutable', 'ExpectedUnsignedCompanionExeSha256', 'ExpectedSignedCompanionExeSha256'
    )) { $signedSetArguments[$parameter] = $PSBoundParameters[$parameter] }
}
$signedSetReceipt = & (Join-Path $PSScriptRoot 'FronteraNativeReview.ps1') @signedSetArguments
if ($null -eq $signedSetReceipt -or $signedSetReceipt -isnot [pscustomobject] -or $signedSetReceipt.status -isnot [string] -or
    $signedSetReceipt.status -cne 'frontera-helper-signed-set-verified-offline') {
    throw 'The verifier did not complete the locked signed set audit.'
}
return $signedSetReceipt
