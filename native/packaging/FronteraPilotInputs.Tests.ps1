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

function Test-SigningHandoff($Verified) {
    $stage = Join-Path $PSScriptRoot 'New-FronteraSigningInputs.ps1'
    $expected = [ordered]@{
        'EightWestAgent.exe' = $Verified.unsigned_agent_exe_sha256
        'WestyDesktop.exe' = $Verified.unsigned_companion_exe_sha256
        'Frontera.exe' = $Verified.unsigned_helper_exe_sha256
    }
    $reviewFiles = @('Frontera.exe', 'review-manifest.json', 'ui/index.html', 'ui/main.js', 'ui/style.css')
    if (Test-Path -LiteralPath (Join-Path $ReviewDirectory 'BouncyCastle.Cryptography.dll')) {
        $reviewFiles += 'BouncyCastle.Cryptography.dll'
    }
    $sourcePaths = @($UnsignedAgentExecutable, $UnsignedCompanionExecutable)
    foreach ($path in $reviewFiles) {
        $sourcePaths += (Join-Path $ReviewDirectory $path)
    }
    $original = @{}
    foreach ($path in $sourcePaths) { $original[$path] = Hash-File $path }

    $callback = & $utility @inputs -WithLockedExecutables {
        param($checked, $open)
        [pscustomobject]@{
            status = $checked.status
            names = @($open.Keys)
            readable = @($open.Values | Where-Object { $_ -is [IO.FileStream] -and $_.CanRead -and !$_.CanWrite }).Count
            streams = @($open.Values)
        }
    }
    Check ($callback.status -ceq $Verified.status -and ($callback.names -join ',') -ceq ($expected.Keys -join ',') -and
        $callback.readable -eq 3 -and @($callback.streams | Where-Object CanRead).Count -eq 0) (
        'The optional callback sees the three validated read-only streams and the verifier closes them afterwards.')

    $destination = (New-Item -ItemType Directory -Path (Join-Path $workspace 'handoff')).FullName
    $other = (New-Item -ItemType Directory -Path (Join-Path $workspace 'handoff-repeat')).FullName
    $result = & $stage @inputs -OutputParent $destination
    $candidate = Join-Path $destination ('frontera-unsigned-inputs-' + $ReviewedSourceId + '-' + $MilepostSourceId)
    Check ($result.status -ceq 'frontera-unsigned-signing-inputs-staged-offline' -and $result.directory -ceq $candidate -and
        $result.unsigned -eq $true -and $result.signing_authorized -eq $false -and $result.not_for_distribution -eq $true) (
        'The offline handoff reports its source-specific location and no signing authority.')

    $manifestPath = Join-Path $candidate 'unsigned-inputs.json'
    $payloadPath = Join-Path $candidate 'payload'
    Check ((@(Get-ChildItem -LiteralPath $candidate -Force | Select-Object -ExpandProperty Name | Sort-Object) -join ',') -ceq
        'payload,unsigned-inputs.json') 'The handoff root has exactly the manifest and payload directory.'
    Check ((@(Get-ChildItem -LiteralPath $payloadPath -Force | Select-Object -ExpandProperty Name | Sort-Object) -join ',') -ceq
        'EightWestAgent.exe,Frontera.exe,WestyDesktop.exe') 'Payload contains only the three unsigned EXEs.'
    $raw = [IO.File]::ReadAllText($manifestPath, [Text.UTF8Encoding]::new($false, $true))
    $manifest = ConvertFrom-Json -InputObject $raw
    $fields = 'schema,unsigned,signing_authorized,not_for_distribution,reviewed_source_id,milepost_source_id,review_manifest_sha256,agent_version,previous_agent_version,companion_version,previous_companion_version,files'
    Check (($manifest.PSObject.Properties.Name -join ',') -ceq $fields -and
        $manifest.schema -ceq 'frontera-unsigned-signing-inputs-v1' -and
        $manifest.unsigned -is [bool] -and $manifest.unsigned -and
        $manifest.signing_authorized -is [bool] -and !$manifest.signing_authorized -and
        $manifest.not_for_distribution -is [bool] -and $manifest.not_for_distribution -and
        ($manifest.files.filename -join ',') -ceq ($expected.Keys -join ',') -and
        $raw.EndsWith([string][char]10) -and $raw -notmatch '[A-Za-z]:[\\/]|credential|secret') (
        'The manifest contains only its defined unsigned provenance fields and no local paths or secret fields.')
    foreach ($field in @('reviewed_source_id', 'milepost_source_id', 'review_manifest_sha256',
        'agent_version', 'previous_agent_version', 'companion_version', 'previous_companion_version')) {
        Check ($manifest.$field -ceq $Verified.$field) ('The manifest preserves the verified ' + $field + '.')
    }
    foreach ($entry in $manifest.files) {
        Check (($entry.PSObject.Properties.Name -join ',') -ceq 'filename,sha256' -and
            $entry.sha256 -ceq $expected[$entry.filename] -and
            (Hash-File (Join-Path $payloadPath $entry.filename)) -ceq $entry.sha256) (
            'The staged bytes and manifest pin match for ' + $entry.filename + '.')
    }
    $manifestPin = Hash-File $manifestPath
    $repeat = & $stage @inputs -OutputParent $other
    Check ($manifestPin -ceq $result.unsigned_inputs_manifest_sha256 -and
        $repeat.unsigned_inputs_manifest_sha256 -ceq $manifestPin -and
        (Hash-File (Join-Path $repeat.directory 'unsigned-inputs.json')) -ceq $manifestPin) (
        'The on-disk UTF-8 manifest hash is deterministic across different output parents.')
    Refuse 'create a new review directory' 'A repeated handoff refuses its existing destination.' {
        & $stage @inputs -OutputParent $destination
    }
    Check ((Hash-File $manifestPath) -ceq $manifestPin) 'Refusing a repeat leaves the original handoff intact.'

    $reject = (New-Item -ItemType Directory -Path (Join-Path $workspace 'handoff-negative')).FullName
    $bad = $inputs.Clone()
    $bad.ExpectedReviewManifestSha256 = '0' * 64
    Refuse 'external manifest pin' 'A stale review pin fails before staging.' { & $stage @bad -OutputParent $reject }
    $bad = $inputs.Clone()
    $altered = [IO.File]::ReadAllBytes($UnsignedAgentExecutable)
    $altered[0] = $altered[0] -bxor 1
    $bad.UnsignedAgentExecutable = New-TestImage 'stale-agent-handoff' 'EightWestAgent.exe' $altered
    Refuse 'agent does not match its SHA-256 pin' 'Stale executable bytes fail before staging.' { & $stage @bad -OutputParent $reject }
    Refuse 'canonical fixed-drive output parent' 'An output path with traversal is rejected.' {
        & $stage @inputs -OutputParent ($reject + '\..\' + [IO.Path]::GetFileName($reject))
    }
    $alias = Join-Path $workspace 'handoff-junction'
    try {
        $null = New-Item -ItemType Junction -Path $alias -Target $reject
        Refuse 'without aliases' 'An aliased output parent is rejected.' { & $stage @inputs -OutputParent $alias }
    } finally {
        if ([IO.Directory]::Exists($alias)) { [IO.Directory]::Delete($alias, $false) }
    }
    Check (@(Get-ChildItem -LiteralPath $reject -Force).Count -eq 0) 'Preflight failures create no output.'

    $commonParent = Join-Path $workspace 'local-reviewed-inputs'
    $localReview = Join-Path $commonParent ('frontera-unsigned-review-' + $ReviewedSourceId)
    $null = [IO.Directory]::CreateDirectory((Join-Path $localReview 'ui'))
    foreach ($path in $reviewFiles) {
        [IO.File]::Copy((Join-Path $ReviewDirectory $path), (Join-Path $localReview $path))
    }
    $agentReview = Join-Path $commonParent 'agent-review'
    $companionReview = Join-Path $commonParent 'companion-review'
    $agentChild = Join-Path $agentReview 'child'
    $companionChild = Join-Path $companionReview 'child'
    $null = [IO.Directory]::CreateDirectory($agentChild)
    $null = [IO.Directory]::CreateDirectory($companionChild)
    $bad = $inputs.Clone()
    $bad.ReviewDirectory = $localReview
    $bad.UnsignedAgentExecutable = Join-Path $agentReview 'EightWestAgent.exe'
    $bad.UnsignedCompanionExecutable = Join-Path $companionReview 'WestyDesktop.exe'
    [IO.File]::Copy($UnsignedAgentExecutable, $bad.UnsignedAgentExecutable)
    [IO.File]::Copy($UnsignedCompanionExecutable, $bad.UnsignedCompanionExecutable)
    foreach ($forbidden in @($localReview, (Join-Path $localReview 'ui'), $agentReview, $agentChild, $companionReview, $companionChild)) {
        Refuse 'outside the original executable review directories' 'Handoff staging refuses to write inside a source review.' {
            & $stage @bad -OutputParent $forbidden
        }
    }
    Check (@(Get-ChildItem -LiteralPath (Join-Path $localReview 'ui') -Force).Count -eq 3) 'The scratch helper review remains untouched.'
    Check (@(Get-ChildItem -LiteralPath $agentReview -Force).Count -eq 2 -and
        @(Get-ChildItem -LiteralPath $companionReview -Force).Count -eq 2 -and
        @(Get-ChildItem -LiteralPath $agentChild -Force).Count -eq 0 -and
        @(Get-ChildItem -LiteralPath $companionChild -Force).Count -eq 0) 'The scratch agent and companion reviews remain untouched.'
    $commonHandoff = & $stage @bad -OutputParent $commonParent
    Check ([IO.Path]::GetDirectoryName($commonHandoff.directory) -ceq $commonParent -and
        $commonHandoff.unsigned_inputs_manifest_sha256 -ceq $manifestPin) 'The separate reviews can share a common parent with the handoff.'
    foreach ($path in $sourcePaths) {
        Check ((Hash-File $path) -ceq $original[$path]) 'A reviewed source file was left byte-for-byte intact.'
    }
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

    Test-SigningHandoff $receipt
    Write-Output "Frontera unsigned pilot inputs: $script:checks checks passed."
} finally {
    $scratch = Get-Item -LiteralPath $workspace -Force
    if ($scratch.FullName -ine $workspace -or $scratch.Parent.FullName -ine $parent.FullName) {
        throw 'Test scratch no longer resolves to its original location.'
    }
    Remove-TestDirectory $scratch
}
