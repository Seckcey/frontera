#Requires -Version 5.1
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$ScratchParent,
    [Parameter(Mandatory)][string]$ReviewDirectory,
    [Parameter(Mandatory)][string]$ReviewedSourceId,
    [Parameter(Mandatory)][string]$ExpectedReviewManifestSha256,
    [Parameter(Mandatory)][string]$UnsignedAgentExecutable,
    [Parameter(Mandatory)][string]$UnsignedCompanionExecutable,
    [Parameter(Mandatory)][string]$ExpectedUnsignedAgentExeSha256,
    [Parameter(Mandatory)][string]$ExpectedUnsignedCompanionExeSha256,
    [Parameter(Mandatory)][string]$MilepostSourceId,
    [Parameter(Mandatory)][string]$AgentVersion,
    [Parameter(Mandatory)][string]$CompanionVersion,
    [Parameter(Mandatory)][string]$PreviousAgentVersion,
    [Parameter(Mandatory)][string]$PreviousCompanionVersion
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$utility = Join-Path $PSScriptRoot 'Test-FronteraPilotInputs.ps1'
$parent = Get-Item -LiteralPath $ScratchParent -Force
if ($parent -isnot [IO.DirectoryInfo] -or $parent.FullName -notmatch '\A[A-Za-z]:\\' -or
    [IO.DriveInfo]::new($parent.Root.FullName).DriveType -ne [IO.DriveType]::Fixed) {
    throw 'Use a fixed local test scratch parent.'
}
for ($ancestor = $parent; $null -ne $ancestor; $ancestor = $ancestor.Parent) {
    if ($ancestor.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Reparse points are prohibited in test scratch.' }
}
$workspace = Join-Path $parent.FullName ('frontera-pilot-inputs-test-' + [guid]::NewGuid().ToString('N'))
$null = New-Item -ItemType Directory -Path $workspace
$script:checks = 0
$inputs = @{}
foreach ($name in $PSBoundParameters.Keys) {
    if ($name -ne 'ScratchParent') { $inputs[$name] = $PSBoundParameters[$name] }
}

function Check([bool]$Good, [string]$Name) {
    if (!$Good) { throw $Name }
    $script:checks++
}

function Refuse([string]$Pattern, [string]$Name, [scriptblock]$Operation) {
    try { $null = & $Operation }
    catch {
        $reason = $_.Exception.GetBaseException().Message
        Check ($reason -match $Pattern) ($Name + ' produced an unexpected rejection. ' + $reason)
        return
    }
    throw "Unexpected acceptance: $Name"
}

function Refuse-Override([string]$Field, [string]$Value, [string]$Pattern) {
    $bad = $inputs.Clone()
    $bad[$Field] = $Value
    Refuse $Pattern ("Refuses unexpected " + $Field + '.') { & $utility @bad }
}

function Hash-File([string]$Path) {
    return (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant()
}

function New-TestImage([string]$Label, [string]$Name, [byte[]]$Image) {
    $folder = (New-Item -ItemType Directory -Path (Join-Path $workspace $Label)).FullName
    $path = Join-Path $folder $Name
    [IO.File]::WriteAllBytes($path, $Image)
    return $path
}

function Refuse-TestImage([string]$Role, [string]$Path, [string]$Pattern) {
    $bad = $inputs.Clone()
    $bad['Unsigned' + $Role + 'Executable'] = $Path
    $bad['ExpectedUnsigned' + $Role + 'ExeSha256'] = Hash-File $Path
    Refuse $Pattern ("Refuses the repinned " + $Role + ' fixture in ' + [IO.Path]::GetDirectoryName($Path) + '.') { & $utility @bad }
}

function Edit-WideFixtureString([byte[]]$Image, [string]$Value, [int]$Character, [uint16]$Replacement) {
    $text = [Text.Encoding]::Unicode.GetString($Image)
    $position = $text.IndexOf($Value, [StringComparison]::Ordinal)
    if ($position -lt 0) { throw 'Expected a version string or signature in the test image.' }
    while ($position -ge 0) {
        [BitConverter]::GetBytes($Replacement).CopyTo($Image, ($position + $Character) * 2)
        $position = $text.IndexOf($Value, $position + 1, [StringComparison]::Ordinal)
    }
}

function New-StructuralSignature([byte[]]$Image) {
    $optional = [BitConverter]::ToInt32($Image, 0x3c) + 24
    $certificateDirectory = if ([BitConverter]::ToUInt16($Image, $optional) -eq 0x10b) { $optional + 128 } else { $optional + 144 }
    $offset = [int](8 * [Math]::Ceiling($Image.Length / 8.0))
    $result = New-Object byte[] ($offset + 16)
    $Image.CopyTo($result, 0)
    [BitConverter]::GetBytes([uint32]$offset).CopyTo($result, $certificateDirectory)
    [BitConverter]::GetBytes([uint32]16).CopyTo($result, $certificateDirectory + 4)
    [BitConverter]::GetBytes([uint32]16).CopyTo($result, $offset)
    [BitConverter]::GetBytes([uint16]0x0200).CopyTo($result, $offset + 4)
    [BitConverter]::GetBytes([uint16]2).CopyTo($result, $offset + 6)
    [Text.Encoding]::ASCII.GetBytes('NOT CMS!').CopyTo($result, $offset + 8)
    return ,$result
}

function Remove-TestDirectory([IO.DirectoryInfo]$Directory) {
    if ($Directory.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Unexpected reparse point in test scratch.' }
    foreach ($entry in $Directory.EnumerateFileSystemInfos()) {
        if ($entry.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Unexpected reparse point in test scratch.' }
        if ($entry -is [IO.DirectoryInfo]) { Remove-TestDirectory $entry }
        else { [IO.File]::Delete($entry.FullName) }
    }
    [IO.Directory]::Delete($Directory.FullName, $false)
}

try {
    $receipt = & $utility @inputs
    Check ($receipt.status -ceq 'frontera-pilot-unsigned-inputs-inspected-offline' -and $receipt.unsigned -and $receipt.not_for_distribution -and
        $receipt.milepost_source_id -ceq $MilepostSourceId -and $receipt.reviewed_source_id -ceq $ReviewedSourceId -and
        $receipt.review_manifest_sha256 -ceq $ExpectedReviewManifestSha256.ToLowerInvariant() -and
        $receipt.unsigned_helper_exe_sha256 -ceq (Hash-File (Join-Path $ReviewDirectory 'Frontera.exe')) -and
        $receipt.unsigned_agent_exe_sha256 -ceq $ExpectedUnsignedAgentExeSha256.ToLowerInvariant() -and
        $receipt.unsigned_companion_exe_sha256 -ceq $ExpectedUnsignedCompanionExeSha256.ToLowerInvariant() -and
        $receipt.agent_version -ceq $AgentVersion -and $receipt.companion_version -ceq $CompanionVersion -and
        $receipt.previous_agent_version -ceq $PreviousAgentVersion -and $receipt.previous_companion_version -ceq $PreviousCompanionVersion) (
        'The real helper and both reviewed unsigned executables yield the exact pinned provenance.')
    $loaded = @([AppDomain]::CurrentDomain.GetAssemblies() | Where-Object { $_.GetName().Name -in @('EightWestAgent','WestyDesktop') })
    Check ($loaded.Count -eq 0) 'Neither executable was loaded as an assembly.'

    Refuse-Override 'ExpectedReviewManifestSha256' ('0' * 64) 'external manifest pin'
    Refuse-Override 'ExpectedUnsignedAgentExeSha256' ('0' * 64) 'agent does not match its SHA-256 pin'
    Refuse-Override 'ExpectedUnsignedCompanionExeSha256' ('0' * 64) 'companion does not match its SHA-256 pin'
    Refuse-Override 'PreviousAgentVersion' $AgentVersion 'AgentVersion must be greater'
    Refuse-Override 'PreviousCompanionVersion' $CompanionVersion 'CompanionVersion must be greater'
    Refuse-Override 'AgentVersion' '1.01.0' 'AgentVersion must use a canonical'
    Refuse-Override 'CompanionVersion' '1.1.0.0' 'CompanionVersion must use a canonical'
    Refuse-Override 'PreviousAgentVersion' '65536.0.0' 'outside the executable version range'
    Refuse-Override 'AgentVersion' '256.0.0' 'outside the Agent MSI'
    Refuse-Override 'AgentVersion' '1.256.0' 'outside the Agent MSI'
    Refuse-Override 'MilepostSourceId' ('A' * 40) 'lowercase reviewed Milepost'
    $differentSource = if ($MilepostSourceId -ceq ('0' * 40)) { '1' * 40 } else { '0' * 40 }
    Refuse-Override 'MilepostSourceId' $differentSource 'ProductVersion must contain the reviewed Milepost source'

    $agentBytes = [IO.File]::ReadAllBytes($UnsignedAgentExecutable)
    $companionBytes = [IO.File]::ReadAllBytes($UnsignedCompanionExecutable)
    Refuse-TestImage 'Agent' (New-TestImage 'wrong-agent-name' 'renamed.exe' $agentBytes) 'must be named EightWestAgent.exe'
    Refuse-TestImage 'Companion' (New-TestImage 'wrong-companion-name' 'renamed.exe' $companionBytes) 'must be named WestyDesktop.exe'
    Refuse-TestImage 'Agent' (New-TestImage 'companion-as-agent' 'EightWestAgent.exe' $companionBytes) 'PE32 i386 console managed'
    Refuse-TestImage 'Companion' (New-TestImage 'agent-as-companion' 'WestyDesktop.exe' $agentBytes) 'x64 Windows GUI managed'
    Refuse-TestImage 'Agent' (New-TestImage 'agent-with-certificate-table' 'EightWestAgent.exe' (New-StructuralSignature $agentBytes)) 'embedded signature state'
    Refuse-TestImage 'Companion' (New-TestImage 'companion-with-certificate-table' 'WestyDesktop.exe' (New-StructuralSignature $companionBytes)) 'embedded signature state'
    $linkSource = New-TestImage 'hardlink-source' 'test-data.bin' $agentBytes
    $linkPath = Join-Path ([IO.Path]::GetDirectoryName($linkSource)) 'EightWestAgent.exe'
    $null = New-Item -ItemType HardLink -Path $linkPath -Target $linkSource
    Refuse-TestImage 'Agent' $linkPath 'ordinary local file'

    $altered = [byte[]]$agentBytes.Clone()
    Edit-WideFixtureString $altered ($AgentVersion + '+' + $MilepostSourceId) $AgentVersion.Length 0
    Refuse-TestImage 'Agent' (New-TestImage 'missing-source' 'EightWestAgent.exe' $altered) 'ProductVersion must contain the reviewed Milepost source'
    $altered = [byte[]]$companionBytes.Clone()
    Edit-WideFixtureString $altered 'Westy Desktop Companion' 0 ([uint16][char]'X')
    Refuse-TestImage 'Companion' (New-TestImage 'product-name' 'WestyDesktop.exe' $altered) 'version resource company, product or original filename differs'
    $altered = [byte[]]$companionBytes.Clone()
    Edit-WideFixtureString $altered ($CompanionVersion + '.0') ($CompanionVersion.Length + 1) ([uint16][char]'1')
    Refuse-TestImage 'Companion' (New-TestImage 'file-version' 'WestyDesktop.exe' $altered) 'FileVersion does not match'
    $altered = [byte[]]$companionBytes.Clone()
    $fixedVersionSignature = [Text.Encoding]::Unicode.GetString([BitConverter]::GetBytes([uint32]0xfeef04bdL))
    Edit-WideFixtureString $altered $fixedVersionSignature 6 1
    $numericVersionFixture = New-TestImage 'numeric-file-version' 'WestyDesktop.exe' $altered
    $resource = [Diagnostics.FileVersionInfo]::GetVersionInfo($numericVersionFixture)
    Check ($resource.FileVersion -ceq ($CompanionVersion + '.0') -and $resource.FilePrivatePart -eq 1) 'The numeric file version fixture preserves the version string.'
    Refuse-TestImage 'Companion' $numericVersionFixture 'FileVersion does not match'
    $altered = [byte[]]$agentBytes.Clone()
    $decoded = [Text.Encoding]::ASCII.GetString($altered)
    $identity = ([string][char]0) + 'EightWestAgent' + ([string][char]0)
    $offset = $decoded.IndexOf($identity, [StringComparison]::Ordinal)
    if ($offset -lt 0) { throw 'The managed assembly name is absent from the test image.' }
    while ($offset -ge 0) {
        $altered[$offset + 1] = [byte][char]'X'
        $offset = $decoded.IndexOf($identity, $offset + 1, [StringComparison]::Ordinal)
    }
    Refuse-TestImage 'Agent' (New-TestImage 'assembly-name' 'EightWestAgent.exe' $altered) 'managed assembly name or version differs'

    Write-Output "Frontera unsigned pilot inputs: $script:checks checks passed."
} finally {
    $scratch = Get-Item -LiteralPath $workspace -Force
    if ($scratch.FullName -ine $workspace -or $scratch.Parent.FullName -ine $parent.FullName) {
        throw 'Test scratch no longer resolves to its original location.'
    }
    Remove-TestDirectory $scratch
}
