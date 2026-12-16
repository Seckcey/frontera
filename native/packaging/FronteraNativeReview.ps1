#Requires -Version 5.1
[CmdletBinding(DefaultParameterSetName = 'Stage')]
param(
    [Parameter(Mandatory, ParameterSetName = 'Stage')][switch]$Stage,
    [Parameter(Mandatory, ParameterSetName = 'Stage')][string]$BuildDirectory,
    [Parameter(Mandatory, ParameterSetName = 'Stage')][string]$ReviewParent,
    [Parameter(Mandatory, ParameterSetName = 'Verify')][switch]$Verify,
    [Parameter(Mandatory, ParameterSetName = 'VerifyPair')][switch]$VerifyPair,
    [Parameter(Mandatory, ParameterSetName = 'VerifySet')][switch]$VerifySet,
    [Parameter(Mandatory, ParameterSetName = 'InspectReview')][switch]$InspectReview,
    [Parameter(Mandatory, ParameterSetName = 'Verify')]
    [Parameter(Mandatory, ParameterSetName = 'VerifyPair')]
    [Parameter(Mandatory, ParameterSetName = 'VerifySet')]
    [Parameter(Mandatory, ParameterSetName = 'InspectReview')][string]$ReviewDirectory,
    [Parameter(Mandatory, ParameterSetName = 'Verify')]
    [Parameter(Mandatory, ParameterSetName = 'VerifyPair')]
    [Parameter(Mandatory, ParameterSetName = 'VerifySet')][string]$SignedDirectory,
    [Parameter(Mandatory, ParameterSetName = 'Verify')]
    [Parameter(Mandatory, ParameterSetName = 'VerifyPair')]
    [Parameter(Mandatory, ParameterSetName = 'VerifySet')]
    [Parameter(Mandatory, ParameterSetName = 'InspectReview')][ValidatePattern('\A[0-9a-fA-F]{64}\z')]
    [string]$ExpectedReviewManifestSha256,
    [Parameter(Mandatory, ParameterSetName = 'Verify')]
    [Parameter(Mandatory, ParameterSetName = 'VerifyPair')]
    [Parameter(Mandatory, ParameterSetName = 'VerifySet')][ValidatePattern('\A[0-9a-fA-F]{64}\z')]
    [string]$ExpectedSignedExeSha256,
    [Parameter(Mandatory, ParameterSetName = 'VerifyPair')]
    [Parameter(Mandatory, ParameterSetName = 'VerifySet')][string]$UnsignedAgentExecutable,
    [Parameter(Mandatory, ParameterSetName = 'VerifyPair')]
    [Parameter(Mandatory, ParameterSetName = 'VerifySet')][string]$SignedAgentExecutable,
    [Parameter(Mandatory, ParameterSetName = 'VerifyPair')]
    [Parameter(Mandatory, ParameterSetName = 'VerifySet')][ValidatePattern('\A[0-9a-fA-F]{64}\z')]
    [string]$ExpectedUnsignedAgentExeSha256,
    [Parameter(Mandatory, ParameterSetName = 'VerifyPair')]
    [Parameter(Mandatory, ParameterSetName = 'VerifySet')][ValidatePattern('\A[0-9a-fA-F]{64}\z')]
    [string]$ExpectedSignedAgentExeSha256,
    [Parameter(Mandatory, ParameterSetName = 'VerifySet')][string]$UnsignedCompanionExecutable,
    [Parameter(Mandatory, ParameterSetName = 'VerifySet')][string]$SignedCompanionExecutable,
    [Parameter(Mandatory, ParameterSetName = 'VerifySet')][ValidatePattern('\A[0-9a-fA-F]{64}\z')]
    [string]$ExpectedUnsignedCompanionExeSha256,
    [Parameter(Mandatory, ParameterSetName = 'VerifySet')][ValidatePattern('\A[0-9a-fA-F]{64}\z')]
    [string]$ExpectedSignedCompanionExeSha256,
    [Parameter(ParameterSetName = 'InspectReview')]
    [Parameter(ParameterSetName = 'VerifySet')][scriptblock]$WithLockedPayload,
    [Parameter(Mandatory)][ValidatePattern('\A[0-9a-f]{40}\z')][string]$ReviewedSourceId
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if ($PSCmdlet.ParameterSetName -eq 'InspectReview' -and !$InspectReview) {
    throw 'Use -InspectReview with the switch enabled.'
}
if ($ReviewedSourceId -cnotmatch '\A[0-9a-f]{40}\z') {
    throw 'Use the complete lowercase reviewed Git commit ID.'
}
if (-not ('Frontera.Packaging.NativeReview' -as [type])) {
    Add-Type -Path (Join-Path $PSScriptRoot 'FronteraNativeReview.cs')
}

$payloadPaths = @('Frontera.exe', 'ui/index.html', 'ui/main.js', 'ui/style.css')
$rootEntries = @('Frontera.exe', 'ui')
$providerName = 'BouncyCastle.Cryptography.dll'
$uiNames = @('index.html', 'main.js', 'style.css')
$manifestName = 'review-manifest.json'
$reviewName = 'frontera-unsigned-review-' + $ReviewedSourceId

function Get-LocalPath([string]$Path, [bool]$Directory) {
    if ($Path -notmatch '\A[A-Za-z]:[\\/]' -or $Path.Substring(2) -match '[:*?\x00-\x1f]' -or
        ($Path.Substring(3).TrimEnd('\', '/') -split '[\\/]') -match '[. ]$') {
        throw 'Use a fixed local drive path without traversal or alternate file syntax.'
    }
    $fullPath = [IO.Path]::GetFullPath($Path)
    $drive = New-Object IO.DriveInfo([IO.Path]::GetPathRoot($fullPath))
    if ($drive.DriveType -ne [IO.DriveType]::Fixed) { throw 'Only fixed local drives are supported.' }

    $item = Get-Item -LiteralPath $fullPath -Force
    if ([bool]$item.PSIsContainer -ne $Directory) { throw 'Unexpected payload file type.' }
    $ancestor = $item
    while ($null -ne $ancestor) {
        if ($ancestor.Attributes -band [IO.FileAttributes]::ReparsePoint) {
            throw 'Reparse points are prohibited in candidate paths.'
        }
        $ancestor = if ($ancestor -is [IO.DirectoryInfo]) { $ancestor.Parent } else { $ancestor.Directory }
    }
    return $item.FullName
}

function Require-Entries([string]$Directory, [string[]]$Expected) {
    $actual = @(Get-ChildItem -LiteralPath $Directory -Force)
    if ($actual.Count -ne $Expected.Count) { throw 'The candidate contains unexpected or missing entries.' }
    foreach ($entry in $actual) {
        if ($Expected -cnotcontains $entry.Name) { throw 'The candidate contains an unexpected entry.' }
    }
}

function Open-LockedFile([string]$Path) {
    $fullPath = Get-LocalPath $Path $false
    $stream = [IO.File]::Open($fullPath, 'Open', 'Read', 'Read')
    try {
        [Frontera.Packaging.NativeReview]::RequireLocalFileIdentity($stream, $fullPath)
        if ($stream.Length -eq 0) { throw 'The candidate contains an empty payload file.' }
        return $stream
    } catch {
        $stream.Dispose()
        throw
    }
}

function Open-LockedExecutable([string]$Path, [string]$Name, [string]$Product) {
    $stream = Open-LockedFile $Path
    if ([IO.Path]::GetFileName($stream.Name) -cne $Name) {
        $stream.Dispose()
        throw "The $Product inputs must be named $Name."
    }
    return $stream
}

function Open-Payload([string]$Root) {
    $ui = Get-LocalPath (Join-Path $Root 'ui') $true
    Require-Entries $ui $uiNames
    $streams = [ordered]@{}
    try {
        foreach ($path in $payloadPaths) { $streams[$path] = Open-LockedFile (Join-Path $Root $path) }
        return $streams
    } catch {
        foreach ($stream in $streams.Values) { $stream.Dispose() }
        throw
    }
}

function Require-EmbeddedUi($Streams, [bool]$RequireAvailability = $false) {
    if ($staffPayload) {
        [Frontera.Packaging.NativeReview]::RequireStaffPayload(
            $Streams['Frontera.exe'], $Streams['ui/index.html'], $Streams['ui/main.js'], $Streams['ui/style.css'],
            $Streams[$providerName], $false)
    } elseif ($RequireAvailability) {
        [Frontera.Packaging.NativeReview]::RequireConfiguredEmbeddedUi(
            $Streams['Frontera.exe'], $Streams['ui/index.html'], $Streams['ui/main.js'], $Streams['ui/style.css'])
    } else {
        [Frontera.Packaging.NativeReview]::RequireEmbeddedUi(
            $Streams['Frontera.exe'], $Streams['ui/index.html'], $Streams['ui/main.js'], $Streams['ui/style.css'])
    }
}

function Get-SignatureEvidence([IO.FileStream]$Executable, [string]$Label) {
    try {
        return [Frontera.Packaging.NativeReview]::VerifySignatureEvidenceOffline($Executable, $Executable.Name)
    } catch {
        throw ($Label + ' executable. ' + $_.Exception.GetBaseException().Message)
    }
}

function Get-StreamHash([IO.Stream]$Stream) {
    $sha = [Security.Cryptography.SHA256]::Create()
    try {
        $Stream.Position = 0
        return [BitConverter]::ToString($sha.ComputeHash($Stream)).Replace('-', '').ToLowerInvariant()
    } finally {
        $Stream.Position = 0
        $sha.Dispose()
    }
}

function Get-PayloadRecords($Streams) {
    $records = [ordered]@{}
    foreach ($path in $payloadPaths) {
        $stream = $Streams[$path]
        $records[$path] = [ordered]@{ path = $path; length = $stream.Length; sha256 = (Get-StreamHash $stream) }
    }
    return $records
}

function Get-Manifest($Records) {
    $manifest = [ordered]@{
        schema = 'frontera-native-review-v1'
        reviewed_source_id = $ReviewedSourceId
        status = 'unsigned-review'
        not_for_distribution = $true
        files = @($Records.Values)
    }
    $json = ConvertTo-Json -InputObject $manifest -Depth 4 -Compress
    return ,([Text.Encoding]::UTF8.GetBytes($json + [char]10))
}

function Get-BytesHash([byte[]]$Bytes) {
    $stream = New-Object IO.MemoryStream(,$Bytes)
    try { return Get-StreamHash $stream }
    finally { $stream.Dispose() }
}

function Copy-NewFile([string]$Path, [IO.Stream]$Source) {
    $parent = Get-LocalPath ([IO.Path]::GetDirectoryName($Path)) $true
    $fullPath = Join-Path $parent ([IO.Path]::GetFileName($Path))
    $output = [IO.File]::Open($fullPath, 'CreateNew', 'Write', 'None')
    try {
        [Frontera.Packaging.NativeReview]::RequireLocalFileIdentity($output, $fullPath)
        $Source.Position = 0
        $Source.CopyTo($output)
    } finally { $output.Dispose() }
}

$payloadRoot = if ($PSCmdlet.ParameterSetName -eq 'Stage') { $BuildDirectory } else { $ReviewDirectory }
$staffPayload = [IO.File]::Exists([IO.Path]::Combine((Get-LocalPath $payloadRoot $true), $providerName))
if ($staffPayload) {
    $payloadPaths += $providerName
    $rootEntries += $providerName
}

if ($PSCmdlet.ParameterSetName -eq 'Stage') {
    $source = Get-LocalPath $BuildDirectory $true
    $parent = Get-LocalPath $ReviewParent $true
    if ($parent.Equals($source, [StringComparison]::OrdinalIgnoreCase) -or
        $parent.StartsWith($source.TrimEnd('\') + '\', [StringComparison]::OrdinalIgnoreCase)) {
        throw 'The unsigned-review folder must be outside the build.'
    }
    $payload = Open-Payload $source
    try {
        Require-EmbeddedUi $payload
        $records = Get-PayloadRecords $payload
        $manifest = Get-Manifest $records
        $candidate = Join-Path $parent $reviewName
        [Frontera.Packaging.NativeReview]::CreateNewDirectory($candidate)
        $null = Get-LocalPath $candidate $true
        [Frontera.Packaging.NativeReview]::CreateNewDirectory((Join-Path $candidate 'ui'))
        foreach ($path in $payloadPaths) { Copy-NewFile (Join-Path $candidate $path) $payload[$path] }
        # A completed manifest is the last file written. Existing files are never opened for writing.
        $content = New-Object IO.MemoryStream(,$manifest)
        try { Copy-NewFile (Join-Path $candidate $manifestName) $content }
        finally { $content.Dispose() }
        Require-Entries $candidate ($rootEntries + $manifestName)
        Require-Entries (Join-Path $candidate 'ui') $uiNames
        return [pscustomobject]@{
            status = 'unsigned-review'
            not_for_distribution = $true
            directory = $candidate
            reviewed_source_id = $ReviewedSourceId
            review_manifest_sha256 = (Get-BytesHash $manifest)
            unsigned_exe_sha256 = $records['Frontera.exe'].sha256
        }
    } finally {
        foreach ($stream in $payload.Values) { $stream.Dispose() }
    }
}

$review = Get-LocalPath $ReviewDirectory $true
$reviewOnly = $PSCmdlet.ParameterSetName -eq 'InspectReview'
$reviewSet = $PSCmdlet.ParameterSetName -eq 'VerifySet'
$reviewAgent = $reviewSet -or $PSCmdlet.ParameterSetName -eq 'VerifyPair'
Require-Entries $review ($rootEntries + $manifestName)
if (!$reviewOnly) {
    $signed = Get-LocalPath $SignedDirectory $true
    Require-Entries $signed $rootEntries
}
$unsignedPayload = Open-Payload $review
$manifestFile = $null
try {
    Require-EmbeddedUi $unsignedPayload ($reviewSet -or $reviewOnly)
    $reviewedRecords = Get-PayloadRecords $unsignedPayload
    $manifestFile = Open-LockedFile (Join-Path $review $manifestName)
    $manifestPin = $ExpectedReviewManifestSha256.ToLowerInvariant()
    if ((Get-StreamHash $manifestFile) -cne $manifestPin -or (Get-BytesHash (Get-Manifest $reviewedRecords)) -cne $manifestPin) {
        throw 'The review manifest, reviewed source ID and payload must match the external manifest pin.'
    }
    if ($reviewOnly) {
        $inspection = [pscustomobject]@{
            status = 'configured-unsigned-review-inspected-offline'
            directory = $review
            reviewed_source_id = $ReviewedSourceId
            review_manifest_sha256 = $manifestPin
            unsigned_exe_sha256 = $reviewedRecords['Frontera.exe'].sha256
            frontera_availability_marker_verified = $true
            not_for_distribution = $true
        }
        if ($null -ne $WithLockedPayload) { return (& $WithLockedPayload $inspection $review $unsignedPayload) }
        return $inspection
    }

    $signedPayload = Open-Payload $signed
    $additionalExecutables = [ordered]@{}
    try {
        $signedRecords = Get-PayloadRecords $signedPayload
        $signedHash = $signedRecords['Frontera.exe'].sha256
        if ($signedHash -cne $ExpectedSignedExeSha256.ToLowerInvariant()) {
            throw 'The signed executable does not match the externally approved signed bytes.'
        }
        foreach ($path in $payloadPaths | Select-Object -Skip 1) {
            $before = $reviewedRecords[$path]
            $after = $signedRecords[$path]
            if ($after.sha256 -cne $before.sha256 -or $after.length -ne $before.length) {
                throw 'A signed-candidate sidecar differs from the reviewed bytes.'
            }
        }
        $executable = $signedPayload['Frontera.exe']
        [Frontera.Packaging.NativeReview]::RequireSigningOnlyChanges($unsignedPayload['Frontera.exe'], $executable)
        if ($reviewAgent) {
            $additionalExecutables['unsignedAgent'] = Open-LockedExecutable $UnsignedAgentExecutable 'EightWestAgent.exe' 'Milepost'
            $additionalExecutables['signedAgent'] = Open-LockedExecutable $SignedAgentExecutable 'EightWestAgent.exe' 'Milepost'
            $unsignedAgentHash = Get-StreamHash $additionalExecutables['unsignedAgent']
            $signedAgentHash = Get-StreamHash $additionalExecutables['signedAgent']
            if ($unsignedAgentHash -cne $ExpectedUnsignedAgentExeSha256.ToLowerInvariant()) {
                throw 'The reviewed Milepost executable does not match the externally approved unsigned bytes.'
            }
            if ($signedAgentHash -cne $ExpectedSignedAgentExeSha256.ToLowerInvariant()) {
                throw 'The signed Milepost executable does not match the externally approved signed bytes.'
            }
            [Frontera.Packaging.NativeReview]::RequireAgentSigningOnlyChanges(
                $additionalExecutables['unsignedAgent'], $additionalExecutables['signedAgent'])
        }
        if ($reviewSet) {
            $additionalExecutables['unsignedCompanion'] = Open-LockedExecutable $UnsignedCompanionExecutable 'WestyDesktop.exe' 'WestyDesktop'
            $additionalExecutables['signedCompanion'] = Open-LockedExecutable $SignedCompanionExecutable 'WestyDesktop.exe' 'WestyDesktop'
            $unsignedCompanionHash = Get-StreamHash $additionalExecutables['unsignedCompanion']
            $signedCompanionHash = Get-StreamHash $additionalExecutables['signedCompanion']
            if ($unsignedCompanionHash -cne $ExpectedUnsignedCompanionExeSha256.ToLowerInvariant()) {
                throw 'The reviewed WestyDesktop executable does not match the externally approved unsigned bytes.'
            }
            if ($signedCompanionHash -cne $ExpectedSignedCompanionExeSha256.ToLowerInvariant()) {
                throw 'The signed WestyDesktop executable does not match the externally approved signed bytes.'
            }
            [Frontera.Packaging.NativeReview]::RequireCompanionSigningOnlyChanges(
                $additionalExecutables['unsignedCompanion'], $additionalExecutables['signedCompanion'])
        }

        $result = [ordered]@{
            status = 'signed-candidate-verified-offline'
            reviewed_source_id = $ReviewedSourceId
            review_manifest_sha256 = $manifestPin
            unsigned_exe_sha256 = $reviewedRecords['Frontera.exe'].sha256
            signed_exe_sha256 = $signedHash
            executable_matches_reviewed_image = $true
            publisher = '8 West Ventures, LLC'
        }
        if ($reviewAgent) {
            $fronteraEvidence = Get-SignatureEvidence $executable 'Frontera'
            $agentEvidence = Get-SignatureEvidence $additionalExecutables['signedAgent'] 'Milepost'
            $result['authenticode_verification_time_utc'] = $fronteraEvidence.TimestampUtc
            $result['milepost_authenticode_verification_time_utc'] = $agentEvidence.TimestampUtc
            $result['milepost_unsigned_exe_sha256'] = $unsignedAgentHash
            $result['milepost_signed_exe_sha256'] = $signedAgentHash
            $result['publisher_leaf_der_sha256'] = $fronteraEvidence.PublisherLeafDerSha256
            if ($reviewSet) {
                $companionEvidence = Get-SignatureEvidence $additionalExecutables['signedCompanion'] 'WestyDesktop'
                [Frontera.Packaging.NativeReview]::RequireSamePublisherLeaf($fronteraEvidence, $agentEvidence, $companionEvidence)
                $result.status = 'signed-executable-set-verified-offline'
                $result['westy_desktop_authenticode_verification_time_utc'] = $companionEvidence.TimestampUtc
                $result['westy_desktop_unsigned_exe_sha256'] = $unsignedCompanionHash
                $result['westy_desktop_signed_exe_sha256'] = $signedCompanionHash
                $result['frontera_availability_marker_verified'] = $true
            } else {
                [Frontera.Packaging.NativeReview]::RequireSamePublisherLeaf($fronteraEvidence, $agentEvidence)
                $result.status = 'signed-executable-pair-verified-offline'
            }
        } else {
            $result['authenticode_verification_time_utc'] = [Frontera.Packaging.NativeReview]::VerifySignatureOffline(
                $executable, (Join-Path $signed 'Frontera.exe'))
        }
        $verification = [pscustomobject]$result
        if ($null -ne $WithLockedPayload) { return (& $WithLockedPayload $verification $signed $signedPayload) }
        return $verification
    } finally {
        foreach ($stream in $additionalExecutables.Values) { $stream.Dispose() }
        foreach ($stream in $signedPayload.Values) { $stream.Dispose() }
    }
} finally {
    if ($null -ne $manifestFile) { $manifestFile.Dispose() }
    foreach ($stream in $unsignedPayload.Values) { $stream.Dispose() }
}
