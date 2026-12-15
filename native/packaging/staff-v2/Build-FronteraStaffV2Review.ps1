#Requires -Version 5.1
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$OutputParent,
    [Parameter(Mandatory)][string]$PayloadDirectory,
    [Parameter(Mandatory)][string]$BouncyCastlePath,
    [Parameter(Mandatory)][string]$BundlePath,
    [Parameter(Mandatory)][string]$InputPinsPath,
    [Parameter(Mandatory)][ValidatePattern('\A[0-9a-fA-F]{64}\z')][string]$ExpectedInputPinsSha256
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'ReviewInputs.ps1')

function Remove-ReviewScratchEntry([string]$Path) {
    $attributes = [IO.File]::GetAttributes($Path)
    if ($attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'The owned review scratch contains a reparse point.' }
    if ($attributes -band [IO.FileAttributes]::Directory) {
        foreach ($entry in [IO.Directory]::EnumerateFileSystemEntries($Path)) { Remove-ReviewScratchEntry $entry }
        [IO.Directory]::Delete($Path, $false)
    } else { [IO.File]::Delete($Path) }
}

$locks = New-ReviewLocks
$stageLocks = New-ReviewLocks
$scratch = $null
try {
    $parent = Hold-ReviewDirectory $locks $OutputParent
    $target = Join-Path $parent 'frontera-staff-v2-offline-review'
    if (Test-Path -LiteralPath $target) { throw 'The offline review output directory already exists.' }
    $inputs = Read-ReviewInputs $locks $PayloadDirectory $BouncyCastlePath $BundlePath $InputPinsPath $ExpectedInputPinsSha256
    $wix = Get-ReviewLocalPath (Join-Path ([Environment]::GetFolderPath('UserProfile')) '.dotnet/tools/wix.exe')
    $null = Open-ReviewFile $locks $wix 4MB
    $version = & $wix --version
    if ($LASTEXITCODE -ne 0 -or $version -cnotmatch '\A5\.0\.2(?:\+[0-9a-fA-F]+)?\z') { throw 'WiX 5.0.2 is required.' }

    $definition = Open-ReviewFile $locks (Join-Path $PSScriptRoot 'FronteraStaffV2Review.wxs') 64KB
    $scratchPath = Join-Path $parent ('.staff-v2-review-' + [guid]::NewGuid().ToString('N'))
    [Frontera.Packaging.NativeReview]::CreateNewDirectory($scratchPath)
    $scratch = $scratchPath
    foreach ($sub in @('payload', 'payload/ui', 'intermediate', 'deliverable')) {
        [Frontera.Packaging.NativeReview]::CreateNewDirectory((Join-Path $scratch $sub))
    }
    $stage = Hold-ReviewDirectory $stageLocks (Join-Path $scratch 'payload')
    $null = Hold-ReviewDirectory $stageLocks (Join-Path $stage 'ui')
    foreach ($name in $reviewPayloadPaths) {
        $stageFile = Join-Path $stage $name
        Write-ReviewCopy $inputs.Files[$name] $stageFile
        $staged = Open-ReviewFile $stageLocks $stageFile 8MB
        if ((Get-ReviewSha $staged) -cne $inputs.FileFacts[$name].sha256) { throw 'A staged payload file differs.' }
    }
    $stageDefinition = Join-Path $scratch 'FronteraStaffV2Review.wxs'
    Write-ReviewCopy $definition $stageDefinition
    $null = Open-ReviewFile $stageLocks $stageDefinition 64KB

    $deliverable = Hold-ReviewDirectory $stageLocks (Join-Path $scratch 'deliverable')
    $msiName = 'FronteraStaffV2OfflineReview.msi'
    $msi = Join-Path $deliverable $msiName
    & $wix build -arch x64 -b "Payload=$stage" -intermediatefolder (Join-Path $scratch 'intermediate') -pdbtype none $stageDefinition -out $msi | Out-Host
    if ($LASTEXITCODE -ne 0) { throw 'WiX failed to build the offline review MSI.' }
    $package = Open-ReviewFile $stageLocks $msi 24MB
    $msiHash = Get-ReviewSha $package

    $audit = Join-Path $PSScriptRoot 'Test-FronteraStaffV2Review.ps1'
    $request = @{
        MsiPath = $msi; ExpectedMsiSha256 = $msiHash; PayloadDirectory = $PayloadDirectory
        BouncyCastlePath = $BouncyCastlePath; BundlePath = $BundlePath
        InputPinsPath = $InputPinsPath; ExpectedInputPinsSha256 = $ExpectedInputPinsSha256
    }
    $proof = & $audit @request
    if ($proof.status -cne 'unsigned-noninstallable-offline-review' -or $proof.msi_sha256 -cne $msiHash) {
        throw 'The independent MSI audit did not confirm the exact package.'
    }

    $manifestName = 'review-manifest.json'
    $manifest = Join-Path $deliverable $manifestName
    $json = [IO.MemoryStream]::new($reviewUtf8.GetBytes((ConvertTo-ReviewJson $proof)), $false)
    try { Write-ReviewCopy $json $manifest } finally { $json.Dispose() }
    $manifestHash = Get-ReviewSha (Open-ReviewFile $stageLocks $manifest 8KB)
    $null = & $audit @request -ManifestPath $manifest -ExpectedManifestSha256 $manifestHash

    Close-ReviewLocks $stageLocks
    $stageLocks = New-ReviewLocks
    if ([IO.Directory]::GetParent((Get-ReviewLocalPath $deliverable)).FullName -ine $scratch -or
        [IO.Directory]::GetParent((Get-ReviewLocalPath $target)).FullName -ine $parent) {
        throw 'Review output no longer resolves to the owned output directory.'
    }
    [IO.Directory]::Move($deliverable, $target)
    [pscustomobject]@{
        status = $proof.status
        msi_path = Join-Path $target $msiName
        msi_sha256 = $msiHash
        review_manifest_path = Join-Path $target $manifestName
        review_manifest_sha256 = $manifestHash
    }
} finally {
    Close-ReviewLocks $stageLocks
    if ($null -ne $scratch) {
        $resolved = Get-ReviewLocalPath $scratch
        if ([IO.Directory]::GetParent($resolved).FullName -ine $parent -or
            [IO.Path]::GetFileName($resolved) -cnotmatch '\A\.staff-v2-review-[0-9a-f]{32}\z') {
            throw 'The review scratch is outside the authorized output parent.'
        }
        Remove-ReviewScratchEntry $resolved
    }
    Close-ReviewLocks $locks
}
