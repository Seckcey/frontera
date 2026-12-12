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
    [scriptblock]$WithLockedExecutables
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Get-PilotVersion([string]$Value, [string]$Label) {
    if ($Value -cnotmatch '\A(0|[1-9][0-9]{0,4})\.(0|[1-9][0-9]{0,4})\.(0|[1-9][0-9]{0,4})\z') {
        throw "$Label must use a canonical x.y.z version."
    }
    $parsed = [version]$Value
    if ($parsed.Major -gt 65535 -or $parsed.Minor -gt 65535 -or $parsed.Build -gt 65535) {
        throw "$Label is outside the executable version range."
    }
    return $parsed
}

function Assert-PilotMetadata([IO.FileStream]$File, [string]$AssemblyName, [string]$Product, [string]$ReleaseVersion) {
    $expectedFileVersion = [version]($ReleaseVersion + '.0')
    $expectedProductVersion = $ReleaseVersion + '+' + $MilepostSourceId
    [Frontera.Packaging.PackageAudit]::RequireOrdinaryFile($File, $File.Name)
    try {
        $resource = [Diagnostics.FileVersionInfo]::GetVersionInfo($File.Name)
        # Gets the manifest identity from disk without loading an assembly into an AppDomain.
        $managed = [Reflection.AssemblyName]::GetAssemblyName($File.Name)
    } catch { throw "Could not read the $Product executable version resource and managed manifest." }
    [Frontera.Packaging.PackageAudit]::RequireOrdinaryFile($File, $File.Name)
    if ($resource.CompanyName -cne '8 West Ventures, LLC' -or $resource.ProductName -cne $Product -or
        $resource.OriginalFilename -cne ($AssemblyName + '.exe')) {
        throw "$Product version resource company, product or original filename differs."
    }
    if ($resource.ProductVersion -cne $expectedProductVersion) {
        throw "$Product ProductVersion must contain the reviewed Milepost source revision and version."
    }
    $numericVersion = [version]::new($resource.FileMajorPart, $resource.FileMinorPart,
        $resource.FileBuildPart, $resource.FilePrivatePart)
    if ($resource.FileVersion -cne $expectedFileVersion.ToString() -or $numericVersion -ne $expectedFileVersion) {
        throw "$Product FileVersion does not match the requested version."
    }
    if ($managed.Name -cne $AssemblyName -or $managed.Version -ne $expectedFileVersion) {
        throw "$Product managed assembly name or version differs."
    }
}

if ($MilepostSourceId -cnotmatch '\A[0-9a-f]{40}\z') {
    throw 'Use the complete lowercase reviewed Milepost Git commit ID.'
}
$candidateAgentVersion = Get-PilotVersion $AgentVersion 'AgentVersion'
if ($candidateAgentVersion.Major -gt 255 -or $candidateAgentVersion.Minor -gt 255) {
    throw 'AgentVersion is outside the Agent MSI major or minor version range.'
}
if ($candidateAgentVersion -le (Get-PilotVersion $PreviousAgentVersion 'PreviousAgentVersion')) {
    throw 'AgentVersion must be greater than PreviousAgentVersion.'
}
if ((Get-PilotVersion $CompanionVersion 'CompanionVersion') -le (Get-PilotVersion $PreviousCompanionVersion 'PreviousCompanionVersion')) {
    throw 'CompanionVersion must be greater than PreviousCompanionVersion.'
}
if (!('Frontera.Packaging.PackageAudit' -as [type])) {
    Add-Type -Path (Join-Path $PSScriptRoot 'FronteraPackageAudit.cs')
}

# The verifier has unbound pair parameters with these public names in InspectReview mode.
$pilotAgentPath = $UnsignedAgentExecutable
$pilotCompanionPath = $UnsignedCompanionExecutable
$pilotAgentHash = $ExpectedUnsignedAgentExeSha256.ToLowerInvariant()
$pilotCompanionHash = $ExpectedUnsignedCompanionExeSha256.ToLowerInvariant()
$inspectionArguments = @{
    InspectReview = $true
    ReviewDirectory = $ReviewDirectory
    ReviewedSourceId = $ReviewedSourceId
    ExpectedReviewManifestSha256 = $ExpectedReviewManifestSha256
    WithLockedPayload = {
        param($helperProof, $reviewedDirectory, $helperStreams)
        if ($helperProof.status -cne 'configured-unsigned-review-inspected-offline' -or
            !$helperProof.frontera_availability_marker_verified) {
            throw 'The configured unsigned helper review is required.'
        }
        $agent = Open-LockedExecutable $pilotAgentPath 'EightWestAgent.exe' 'Milepost'
        $companion = $null
        try {
            $companion = Open-LockedExecutable $pilotCompanionPath 'WestyDesktop.exe' 'WestyDesktop'
            $agentHash = Get-StreamHash $agent
            $companionHash = Get-StreamHash $companion
            if ($agentHash -cne $pilotAgentHash) {
                throw 'The unsigned Milepost agent does not match its SHA-256 pin.'
            }
            if ($companionHash -cne $pilotCompanionHash) {
                throw 'The unsigned WestyDesktop companion does not match its SHA-256 pin.'
            }
            [Frontera.Packaging.NativeReview]::RequireUnsignedAgentImage($agent)
            [Frontera.Packaging.NativeReview]::RequireUnsignedCompanionImage($companion)
            Assert-PilotMetadata $agent 'EightWestAgent' 'Milepost Agent' $AgentVersion
            Assert-PilotMetadata $companion 'WestyDesktop' 'Westy Desktop Companion' $CompanionVersion
            $receipt = [pscustomobject]@{
                status = 'frontera-pilot-unsigned-inputs-inspected-offline'
                unsigned = $true
                not_for_distribution = $true
                reviewed_source_id = $helperProof.reviewed_source_id
                review_manifest_sha256 = $helperProof.review_manifest_sha256
                unsigned_helper_exe_sha256 = $helperProof.unsigned_exe_sha256
                milepost_source_id = $MilepostSourceId
                unsigned_agent_exe_sha256 = $agentHash
                unsigned_companion_exe_sha256 = $companionHash
                agent_version = $AgentVersion
                previous_agent_version = $PreviousAgentVersion
                companion_version = $CompanionVersion
                previous_companion_version = $PreviousCompanionVersion
            }
            if ($null -ne $WithLockedExecutables) {
                $executables = [ordered]@{
                    'EightWestAgent.exe' = $agent
                    'WestyDesktop.exe' = $companion
                    'Frontera.exe' = $helperStreams['Frontera.exe']
                }
                [Frontera.Packaging.PackageAudit]::RequireOrdinaryFile(
                    $executables['Frontera.exe'], (Join-Path $reviewedDirectory 'Frontera.exe'))
                return (& $WithLockedExecutables $receipt $executables)
            }
            return $receipt
        } finally {
            if ($null -ne $companion) { $companion.Dispose() }
            $agent.Dispose()
        }
    }
}
$inspection = & (Join-Path $PSScriptRoot 'FronteraNativeReview.ps1') @inspectionArguments
if ($null -eq $WithLockedExecutables -and
    ($null -eq $inspection -or $inspection.status -cne 'frontera-pilot-unsigned-inputs-inspected-offline')) {
    throw 'The verifier did not complete the locked pilot input inspection.'
}
return $inspection
