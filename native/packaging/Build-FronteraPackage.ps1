#Requires -Version 5.1
[CmdletBinding()]
param(
    [Parameter(Mandatory, ParameterSetName = 'Review')][switch]$Review,
    [Parameter(Mandatory, ParameterSetName = 'Candidate')][switch]$Candidate,
    [Parameter(Mandatory, ParameterSetName = 'Candidate')]
    [ValidatePattern('\A(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,4})\z')]
    [string]$ProductVersion,
    [Parameter(Mandatory)][string]$OutputParent,
    [Parameter(Mandatory)][string]$ReviewDirectory,
    [Parameter(Mandatory)][ValidatePattern('\A[0-9a-f]{40}\z')][string]$ReviewedSourceId,
    [Parameter(Mandatory)][ValidatePattern('\A[0-9a-fA-F]{64}\z')][string]$ExpectedReviewManifestSha256,
    [Parameter(Mandatory, ParameterSetName = 'Candidate')][string]$SignedDirectory,
    [Parameter(Mandatory, ParameterSetName = 'Candidate')][ValidatePattern('\A[0-9a-fA-F]{64}\z')][string]$ExpectedSignedExeSha256,
    [Parameter(Mandatory, ParameterSetName = 'Candidate')][string]$UnsignedAgentExecutable,
    [Parameter(Mandatory, ParameterSetName = 'Candidate')][string]$SignedAgentExecutable,
    [Parameter(Mandatory, ParameterSetName = 'Candidate')][ValidatePattern('\A[0-9a-fA-F]{64}\z')][string]$ExpectedUnsignedAgentExeSha256,
    [Parameter(Mandatory, ParameterSetName = 'Candidate')][ValidatePattern('\A[0-9a-fA-F]{64}\z')][string]$ExpectedSignedAgentExeSha256,
    [Parameter(Mandatory, ParameterSetName = 'Candidate')][string]$UnsignedCompanionExecutable,
    [Parameter(Mandatory, ParameterSetName = 'Candidate')][string]$SignedCompanionExecutable,
    [Parameter(Mandatory, ParameterSetName = 'Candidate')][ValidatePattern('\A[0-9a-fA-F]{64}\z')][string]$ExpectedUnsignedCompanionExeSha256,
    [Parameter(Mandatory, ParameterSetName = 'Candidate')][ValidatePattern('\A[0-9a-fA-F]{64}\z')][string]$ExpectedSignedCompanionExeSha256
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Get-FixedPackageDirectory([string]$Path) {
    if ($Path -notmatch '\A[A-Za-z]:[\\/]' -or $Path.Substring(2) -match '[:*?\x00-\x1f]' -or
        ($Path.Substring(3).TrimEnd('\', '/') -split '[\\/]') -match '[. ]$') {
        throw 'Use a fixed local output directory without traversal or alternate file syntax.'
    }
    $full = [IO.Path]::GetFullPath($Path)
    $drive = [IO.DriveInfo]::new([IO.Path]::GetPathRoot($full))
    if ($drive.DriveType -ne [IO.DriveType]::Fixed) { throw 'Use a fixed local output drive.' }
    $item = Get-Item -LiteralPath $full -Force
    if ($item -isnot [IO.DirectoryInfo]) { throw 'The output parent must be an existing directory.' }
    for ($ancestor = $item; $null -ne $ancestor; $ancestor = $ancestor.Parent) {
        if ($ancestor.Attributes -band [IO.FileAttributes]::ReparsePoint) {
            throw 'Reparse points are prohibited in output paths.'
        }
    }
    return $item.FullName
}

function Copy-LockedPackageFile([IO.FileStream]$Source, [string]$Path) {
    $destination = [IO.Path]::GetFullPath($Path)
    $output = [IO.File]::Open($destination, 'CreateNew', 'Write', 'None')
    try {
        [Frontera.Packaging.NativeReview]::RequireLocalFileIdentity($output, $destination)
        $Source.Position = 0
        $Source.CopyTo($output)
    } finally { $output.Dispose() }
}

function Get-LockedPackageHash([IO.FileStream]$Stream) {
    $sha = [Security.Cryptography.SHA256]::Create()
    try {
        $Stream.Position = 0
        return [BitConverter]::ToString($sha.ComputeHash($Stream)).Replace('-', '').ToLowerInvariant()
    } finally { $sha.Dispose() }
}

function Remove-PackageScratch([string]$Path) {
    $directory = Get-FixedPackageDirectory $Path
    foreach ($entry in Get-ChildItem -LiteralPath $directory -Force) {
        if ($entry.Attributes -band [IO.FileAttributes]::ReparsePoint) {
            throw 'A reparse point was found inside the build scratch.'
        }
        if ($entry -is [IO.DirectoryInfo]) { Remove-PackageScratch $entry.FullName }
        else { [IO.File]::Delete($entry.FullName) }
    }
    [IO.Directory]::Delete($directory, $false)
}

function New-VerifiedFronteraMsi($Receipt, [string]$OriginalPayloadDirectory, $Streams) {
    $expectedReceipt = if ($buildIsReview) { 'configured-unsigned-review-inspected-offline' } else { 'signed-executable-set-verified-offline' }
    if ($Receipt.status -cne $expectedReceipt -or !$Receipt.frontera_availability_marker_verified) {
        throw 'The helper payload did not pass its required offline verification.'
    }
    [Frontera.Packaging.NativeReview]::CreateNewDirectory($packageScratch)
    try {
        $null = Get-FixedPackageDirectory $packageScratch
        foreach ($relative in @('payload', 'payload/ui', 'intermediate', 'publish')) {
            [Frontera.Packaging.NativeReview]::CreateNewDirectory((Join-Path $packageScratch $relative))
        }
        $staff = $Streams.Contains('BouncyCastle.Cryptography.dll')
        foreach ($file in $Streams.Keys) {
            Copy-LockedPackageFile $Streams[$file] (Join-Path (Join-Path $packageScratch 'payload') $file)
        }
        $localSource = Join-Path $packageScratch 'FronteraHelper.wxs'
        [IO.File]::Copy($packageWixSource, $localSource, $false)

        # The binder reads only the verified copy under a fixed, relative bind root.
        $define = if ($buildIsReview) { 'FronteraReview=1' } else { 'FronteraVersion=' + $packageVersion }
        $extraDefines = @()
        if ($staff) { $extraDefines = @('-d', 'FronteraStaffV2=1') }
        Push-Location -LiteralPath $packageScratch
        try {
            & $packageWix build -arch x64 -b 'Payload=payload' -d $define @extraDefines -intermediatefolder 'intermediate' -pdbtype none 'FronteraHelper.wxs' -out $packageFileName | Out-Host
            if ($LASTEXITCODE -ne 0) { throw "WiX failed with exit code $LASTEXITCODE." }
        } finally { Pop-Location }

        $builtPath = Join-Path $packageScratch $packageFileName
        $builtMsi = [IO.File]::Open($builtPath, 'Open', 'Read', 'Read')
        try {
            [Frontera.Packaging.NativeReview]::RequireLocalFileIdentity($builtMsi, $builtPath)
            $msiHash = Get-LockedPackageHash $builtMsi
            $auditMode = if ($buildIsReview) { 'Review' } else { 'Candidate' }
            $audit = @{
                MsiPath = $builtPath; PayloadDirectory = $OriginalPayloadDirectory
                ProductVersion = $packageVersion; ExpectedMsiSha256 = $msiHash
            }
            $audit[$auditMode] = $true
            $proof = & $packageAudit @audit
            if ($proof.status -cne ('frontera-helper-' + $auditMode.ToLowerInvariant() + '-verified-offline') -or
                $proof.msi_sha256 -cne $msiHash) {
                throw 'The independent package audit did not confirm this MSI.'
            }
            $publish = Join-Path $packageScratch 'publish'
            Copy-LockedPackageFile $builtMsi (Join-Path $publish $packageFileName)
        } finally { $builtMsi.Dispose() }

        # Publish the complete file atomically on the same drive. Directory.Move refuses an existing target.
        [IO.Directory]::Move($publish, $packageTarget)
        $status = if ($buildIsReview) { 'noninstallable-review-msi-built-offline' } else { 'unsigned-msi-candidate-built-offline' }
        return [pscustomobject]@{
            status = $status
            msi_path = Join-Path $packageTarget $packageFileName
            msi_sha256 = $msiHash
            product_version = $packageVersion
            reviewed_source_id = $Receipt.reviewed_source_id
            review_manifest_sha256 = $Receipt.review_manifest_sha256
            not_for_distribution = $true
            requires_msi_signature = !$buildIsReview
        }
    } finally {
        $cleanup = Get-FixedPackageDirectory $packageScratch
        if ($cleanup -ine $packageScratch -or [IO.Directory]::GetParent($cleanup).FullName -ine $packageParent) {
            throw 'The build scratch no longer resolves to its authorized output directory.'
        }
        Remove-PackageScratch $cleanup
    }
}

$buildIsReview = $PSCmdlet.ParameterSetName -eq 'Review'
if (($buildIsReview -and !$Review) -or (!$buildIsReview -and !$Candidate)) {
    throw 'Specify either -Review or -Candidate with the switch enabled.'
}
$packageVersion = '0.0.1'
if (!$buildIsReview) {
    $packageVersion = $ProductVersion
    $parts = $packageVersion.Split('.')
    if ([int]$parts[0] -gt 255 -or [int]$parts[1] -gt 255 -or [int]$parts[2] -gt 65535) {
        throw 'ProductVersion is outside the Windows Installer version range.'
    }
}

$packageParent = Get-FixedPackageDirectory $OutputParent
$directoryName = if ($buildIsReview) { 'frontera-helper-review-' + $ReviewedSourceId } else { 'frontera-helper-candidate-' + $packageVersion }
$packageFileName = if ($buildIsReview) { 'FronteraHelperReview.msi' } else { 'FronteraHelper.msi' }
$packageTarget = Join-Path $packageParent $directoryName
if (Test-Path -LiteralPath $packageTarget) { throw 'The package output directory already exists.' }
$packageScratch = Join-Path $packageParent ('.frontera-helper-build-' + [guid]::NewGuid().ToString('N'))
$packageWixSource = Join-Path $PSScriptRoot 'FronteraHelper.wxs'
$packageAudit = Join-Path $PSScriptRoot 'Test-FronteraPackage.ps1'
$packageWix = Join-Path ([Environment]::GetFolderPath('UserProfile')) '.dotnet/tools/wix.exe'
if (!(Test-Path -LiteralPath $packageWix -PathType Leaf)) { throw 'The local WiX 5.0.2 executable is required.' }
$toolVersion = & $packageWix --version
if ($LASTEXITCODE -ne 0 -or $toolVersion -cnotmatch '\A5\.0\.2(?:\+[0-9a-fA-F]+)?\z') {
    throw 'The local WiX executable must be version 5.0.2.'
}

$verifyArguments = @{
    ReviewDirectory = $ReviewDirectory; ReviewedSourceId = $ReviewedSourceId
    ExpectedReviewManifestSha256 = $ExpectedReviewManifestSha256
    WithLockedPayload = {
        param($receipt, $originalPayload, $locked)
        New-VerifiedFronteraMsi $receipt $originalPayload $locked
    }
}
if ($buildIsReview) {
    $verifyArguments.InspectReview = $true
} else {
    $verifyArguments.VerifySet = $true
    foreach ($parameter in @(
        'SignedDirectory', 'ExpectedSignedExeSha256',
        'UnsignedAgentExecutable', 'SignedAgentExecutable', 'ExpectedUnsignedAgentExeSha256', 'ExpectedSignedAgentExeSha256',
        'UnsignedCompanionExecutable', 'SignedCompanionExecutable', 'ExpectedUnsignedCompanionExeSha256', 'ExpectedSignedCompanionExeSha256'
    )) { $verifyArguments[$parameter] = $PSBoundParameters[$parameter] }
}
& (Join-Path $PSScriptRoot 'FronteraNativeReview.ps1') @verifyArguments
