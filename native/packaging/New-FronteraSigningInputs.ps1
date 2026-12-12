#Requires -Version 5.1
[CmdletBinding(PositionalBinding = $false)]
param(
    [Parameter(Mandatory)][string]$ReviewDirectory,
    [Parameter(Mandatory)][ValidatePattern('\A[0-9a-f]{40}\z')][string]$ReviewedSourceId,
    [Parameter(Mandatory)][ValidatePattern('\A[0-9a-fA-F]{64}\z')][string]$ExpectedReviewManifestSha256,
    [Parameter(Mandatory)][string]$UnsignedAgentExecutable,
    [Parameter(Mandatory)][string]$UnsignedCompanionExecutable,
    [Parameter(Mandatory)][ValidatePattern('\A[0-9a-fA-F]{64}\z')][string]$ExpectedUnsignedAgentExeSha256,
    [Parameter(Mandatory)][ValidatePattern('\A[0-9a-fA-F]{64}\z')][string]$ExpectedUnsignedCompanionExeSha256,
    [Parameter(Mandatory)][ValidatePattern('\A[0-9a-f]{40}\z')][string]$MilepostSourceId,
    [Parameter(Mandatory)][string]$AgentVersion,
    [Parameter(Mandatory)][string]$CompanionVersion,
    [Parameter(Mandatory)][string]$PreviousAgentVersion,
    [Parameter(Mandatory)][string]$PreviousCompanionVersion,
    [Parameter(Mandatory)][string]$OutputParent
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Write-SigningInputs($Verified, $Executables) {
    if ($Verified.status -cne 'frontera-pilot-unsigned-inputs-inspected-offline' -or
        !$Verified.unsigned -or !$Verified.not_for_distribution) {
        throw 'The locked unsigned inputs must pass offline verification.'
    }
    $parentPath = $OutputParent.Replace('/', '\')
    if ($parentPath -cnotmatch '\A[A-Za-z]:\\' -or $parentPath.Substring(2) -match '[:*?<>"|\x00-\x1f]') {
        throw 'Use an existing canonical fixed-drive output parent.'
    }
    if ($parentPath.Length -gt 3) { $parentPath = $parentPath.TrimEnd('\') }
    if ($parentPath -ine [IO.Path]::GetFullPath($parentPath) -or $parentPath.Substring(3) -match '[. ](?:\\|\z)' -or
        [IO.DriveInfo]::new([IO.Path]::GetPathRoot($parentPath)).DriveType -ne [IO.DriveType]::Fixed) {
        throw 'Use an existing canonical fixed-drive output parent.'
    }
    foreach ($executable in $Executables.Values) {
        $reviewPath = [IO.Path]::GetDirectoryName($executable.Name)
        if ($parentPath -ieq $reviewPath -or $parentPath.StartsWith($reviewPath.TrimEnd('\') + '\', [StringComparison]::OrdinalIgnoreCase)) {
            throw 'The handoff directory must be outside the original executable review directories.'
        }
    }

    $pins = [ordered]@{
        'EightWestAgent.exe' = $Verified.unsigned_agent_exe_sha256
        'WestyDesktop.exe' = $Verified.unsigned_companion_exe_sha256
        'Frontera.exe' = $Verified.unsigned_helper_exe_sha256
    }
    $manifest = [ordered]@{
        schema = 'frontera-unsigned-signing-inputs-v1'
        unsigned = $true
        signing_authorized = $false
        not_for_distribution = $true
        reviewed_source_id = $Verified.reviewed_source_id
        milepost_source_id = $Verified.milepost_source_id
        review_manifest_sha256 = $Verified.review_manifest_sha256
        agent_version = $Verified.agent_version
        previous_agent_version = $Verified.previous_agent_version
        companion_version = $Verified.companion_version
        previous_companion_version = $Verified.previous_companion_version
        files = @(foreach ($name in $pins.Keys) { [ordered]@{ filename = $name; sha256 = $pins[$name] } })
    }
    $bytes = [Text.Encoding]::UTF8.GetBytes((ConvertTo-Json -InputObject $manifest -Depth 4 -Compress) + [char]10)
    $manifestPin = Get-BytesHash $bytes

    $held = [Collections.Generic.List[IDisposable]]::new()
    try {
        $ancestors = [Collections.Generic.Stack[string]]::new()
        for ($path = $parentPath; $null -ne $path; $path = [IO.Path]::GetDirectoryName($path)) { $ancestors.Push($path) }
        foreach ($path in $ancestors) { $held.Add([Frontera.Packaging.PackageAudit]::HoldDirectory($path)) }
        $parentPath = Get-LocalPath $parentPath $true
        $name = 'frontera-unsigned-inputs-' + $Verified.reviewed_source_id + '-' + $Verified.milepost_source_id
        $candidate = Join-Path $parentPath $name
        [Frontera.Packaging.NativeReview]::CreateNewDirectory($candidate)
        $held.Add([Frontera.Packaging.PackageAudit]::HoldDirectory($candidate))
        $payload = Join-Path $candidate 'payload'
        [Frontera.Packaging.NativeReview]::CreateNewDirectory($payload)
        $held.Add([Frontera.Packaging.PackageAudit]::HoldDirectory($payload))

        foreach ($name in $pins.Keys) {
            $destination = Join-Path $payload $name
            Copy-NewFile $destination $Executables[$name]
            $copy = Open-LockedFile $destination
            $held.Add($copy)
            [Frontera.Packaging.PackageAudit]::RequireOrdinaryFile($copy, $destination)
            if ((Get-StreamHash $copy) -cne $pins[$name]) { throw 'A copied executable does not match the verified unsigned input.' }
        }
        Require-Entries $payload @($pins.Keys)
        Require-Entries $candidate @('payload')
        $manifestPath = Join-Path $candidate 'unsigned-inputs.json'
        $content = [IO.MemoryStream]::new($bytes, $false)
        try { Copy-NewFile $manifestPath $content }
        finally { $content.Dispose() }
        $publishedManifest = Open-LockedFile $manifestPath
        $held.Add($publishedManifest)
        [Frontera.Packaging.PackageAudit]::RequireOrdinaryFile($publishedManifest, $manifestPath)
        if ((Get-StreamHash $publishedManifest) -cne $manifestPin) { throw 'The written unsigned inputs manifest differs.' }
        Require-Entries $candidate @('payload', 'unsigned-inputs.json')
        Require-Entries $payload @($pins.Keys)
        return [pscustomobject]@{
            status = 'frontera-unsigned-signing-inputs-staged-offline'
            directory = $candidate
            unsigned_inputs_manifest_sha256 = $manifestPin
            unsigned = $true
            signing_authorized = $false
            not_for_distribution = $true
        }
    } finally {
        for ($index = $held.Count - 1; $index -ge 0; $index--) { $held[$index].Dispose() }
    }
}

$inspectionArgs = @{
    WithLockedExecutables = {
        param($receipt, $streams)
        Write-SigningInputs $receipt $streams
    }
}
foreach ($parameter in @('ReviewDirectory', 'ReviewedSourceId', 'ExpectedReviewManifestSha256',
    'UnsignedAgentExecutable', 'UnsignedCompanionExecutable', 'ExpectedUnsignedAgentExeSha256',
    'ExpectedUnsignedCompanionExeSha256', 'MilepostSourceId', 'AgentVersion', 'CompanionVersion',
    'PreviousAgentVersion', 'PreviousCompanionVersion')) {
    $inspectionArgs[$parameter] = $PSBoundParameters[$parameter]
}
$staged = & (Join-Path $PSScriptRoot 'Test-FronteraPilotInputs.ps1') @inspectionArgs
if ($null -eq $staged -or $staged.status -cne 'frontera-unsigned-signing-inputs-staged-offline') {
    throw 'The verifier did not complete the locked unsigned inputs handoff.'
}
return $staged
