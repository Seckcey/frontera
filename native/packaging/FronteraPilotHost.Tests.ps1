#Requires -Version 5.1
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$ScratchParent,
    [Parameter(Mandatory)][string]$UnsignedAgentExecutable,
    [Parameter(Mandatory)][string]$UnsignedCompanionExecutable,
    [Parameter(Mandatory)][string]$ConfiguredUnsignedHelperDirectory
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$script:checks = 0

function Check([bool]$Good, [string]$Name) {
    if (!$Good) { throw $Name }
    $script:checks++
}

function Check-Failure($Result, [string]$Text) {
    Check ($Result.status -ceq 'verification-failed' -and $Result.detail.Contains($Text)) (
        'Expected refusal for ' + $Text + ', got ' + ($Result | ConvertTo-Json -Compress))
}

function Get-FixtureHash([string]$Path) {
    return (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant()
}

function Write-StructuralTrailer([string]$Original, [string]$Destination) {
    # A certificate-table record with false CMS data exercises the signed
    # resource parser without signing a test binary or trusting a certificate.
    $before = [IO.File]::ReadAllBytes($Original)
    $optional = [BitConverter]::ToInt32($before, 0x3c) + 24
    $security = $optional + 144
    $offset = [int](8 * [Math]::Ceiling($before.Length / 8.0))
    $after = New-Object byte[] ($offset + 16)
    $before.CopyTo($after, 0)
    [BitConverter]::GetBytes([uint32]$offset).CopyTo($after, $security)
    [BitConverter]::GetBytes([uint32]16).CopyTo($after, $security + 4)
    [BitConverter]::GetBytes([uint32]16).CopyTo($after, $offset)
    [BitConverter]::GetBytes([uint16]0x0200).CopyTo($after, $offset + 4)
    [BitConverter]::GetBytes([uint16]2).CopyTo($after, $offset + 6)
    [Text.Encoding]::ASCII.GetBytes('NOT CMS!').CopyTo($after, $offset + 8)
    [IO.File]::WriteAllBytes($Destination, $after)
}

function Remove-TestDirectory([IO.DirectoryInfo]$Directory) {
    if ($Directory.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Unexpected test scratch reparse point.' }
    foreach ($entry in $Directory.EnumerateFileSystemInfos()) {
        if ($entry.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Unexpected test scratch reparse point.' }
        if ($entry -is [IO.DirectoryInfo]) { Remove-TestDirectory $entry }
        else { [IO.File]::Delete($entry.FullName) }
    }
    [IO.Directory]::Delete($Directory.FullName, $false)
}

$utility = Join-Path $PSScriptRoot 'Test-FronteraPilotHost.ps1'
$command = Get-Command -Name $utility
Check (@($command.ParameterSets.Name | Sort-Object) -join ',' -ceq 'Inventory,SupervisedUpgradePreflight,Verify' -and
    !$command.Parameters.ContainsKey('Root') -and !$command.Parameters.ContainsKey('SkipTrust')) 'The public command exposes only the fixed inspection modes.'
$inventory = $command.ParameterSets | Where-Object Name -CEQ 'Inventory'
Check ((@($inventory.Parameters | Where-Object IsMandatory | ForEach-Object Name) -join ',') -ceq 'Inventory') (
    'Inventory still requires only its mode switch.')
$verify = $command.ParameterSets | Where-Object Name -CEQ 'Verify'
$mandatory = @($verify.Parameters | Where-Object IsMandatory | ForEach-Object Name | Sort-Object)
Check (($mandatory -join ',') -ceq
    'ExpectedAgentVersion,ExpectedCompanionVersion,ExpectedPublisherLeafDerSha256,ExpectedSignedAgentExeSha256,ExpectedSignedCompanionExeSha256,ExpectedSignedHelperExeSha256,Verify') (
    'All independent receipts are mandatory for verification.')
$upgrade = $command.ParameterSets | Where-Object Name -CEQ 'SupervisedUpgradePreflight'
$upgradeMandatory = @($upgrade.Parameters | Where-Object IsMandatory | ForEach-Object Name | Sort-Object)
Check (($upgradeMandatory -join ',') -ceq
    'ExpectedAgentVersion,ExpectedCompanionVersion,ExpectedInstalledHelperProductCode,ExpectedInstalledHelperProductVersion,ExpectedPublisherLeafDerSha256,ExpectedSignedAgentExeSha256,ExpectedSignedCompanionExeSha256,ExpectedSignedHelperExeSha256,SupervisedUpgradePreflight') (
    'The supervised mode requires independent installed product code and version plus all pinned inputs.')

# Load only the script's private functions into this test scope. The installed
# path resolver, service reader and public entrypoint are never invoked here.
$tokens = $null
$errors = $null
$ast = [Management.Automation.Language.Parser]::ParseFile($utility, [ref]$tokens, [ref]$errors)
Check (!$errors.Count) 'The host check parses successfully.'
$definitions = $ast.EndBlock.Statements | Where-Object { $_ -is [Management.Automation.Language.FunctionDefinitionAst] }
. ([scriptblock]::Create(($definitions.Extent.Text -join [Environment]::NewLine)))
if (!('Frontera.Packaging.PackageAudit' -as [type])) { Add-Type -Path (Join-Path $PSScriptRoot 'FronteraPackageAudit.cs') }
if (!('Frontera.Packaging.NativeReview' -as [type])) { Add-Type -Path (Join-Path $PSScriptRoot 'FronteraNativeReview.cs') }

$parent = Get-Item -LiteralPath $ScratchParent -Force
if ($parent -isnot [IO.DirectoryInfo] -or $parent.FullName -notmatch '\A[A-Za-z]:\\' -or
    [IO.DriveInfo]::new($parent.Root.FullName).DriveType -ne [IO.DriveType]::Fixed) {
    throw 'Use a fixed local test scratch parent.'
}
for ($ancestor = $parent; $null -ne $ancestor; $ancestor = $ancestor.Parent) {
    if ($ancestor.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Reparse points are prohibited in test scratch.' }
}
$workspace = Join-Path $parent.FullName ('frontera-pilot-host-test-' + [guid]::NewGuid().ToString('N'))
$null = New-Item -ItemType Directory -Path $workspace
try {
    $root = Join-Path $workspace 'candidate'
    $missing = Get-PilotInventory $root
    Check ($missing.status -ceq 'inventory' -and $missing.components.agent.present -eq $false -and
        $missing.components.companion.present -eq $false -and $missing.components.helper.present -eq $false -and
        !$missing.ui_complete) 'A missing tree is reported without assuming installation.'

    $paths = Get-PilotExePaths $root
    $ui = Join-Path $root 'Frontera\ui'
    $null = [IO.Directory]::CreateDirectory((Join-Path $root 'Westy'))
    $null = [IO.Directory]::CreateDirectory($ui)
    [IO.File]::Copy($UnsignedAgentExecutable, $paths.agent)
    [IO.File]::Copy($UnsignedCompanionExecutable, $paths.companion)
    $unsignedHelper = Join-Path $ConfiguredUnsignedHelperDirectory 'Frontera.exe'
    [IO.File]::Copy($unsignedHelper, $paths.helper)
    $provider = Join-Path $ConfiguredUnsignedHelperDirectory 'BouncyCastle.Cryptography.dll'
    if ([IO.File]::Exists($provider)) {
        $installedProvider = Join-Path $root 'Frontera\BouncyCastle.Cryptography.dll'
        [IO.File]::Copy($provider, $installedProvider)
    }
    foreach ($name in @('index.html', 'main.js', 'style.css')) {
        [IO.File]::Copy((Join-Path (Join-Path $ConfiguredUnsignedHelperDirectory 'ui') $name), (Join-Path $ui $name))
    }
    $versions = @{
        agent = ([version][Diagnostics.FileVersionInfo]::GetVersionInfo($paths.agent).FileVersion).ToString(3)
        companion = ([version][Diagnostics.FileVersionInfo]::GetVersionInfo($paths.companion).FileVersion).ToString(3)
    }
    $observed = Get-PilotInventory $root
    Check ($observed.components.agent.present -and $observed.components.companion.present -and
        $observed.components.helper.present -and $observed.ui_complete -and
        $observed.components.agent.version -ceq $versions.agent -and $observed.components.companion.version -ceq $versions.companion) (
        'Inventory reports exact presence and safe numeric versions.')
    Check ($observed.components.helper.version -eq $null -or $observed.components.helper.version -cmatch '^\d+\.\d+\.\d+(?:\.\d+)?$') (
        'Helper inventory reports only a numeric version or null.')

    $pins = @{ publisher = '1' * 64 }
    foreach ($role in $paths.Keys) { $pins[$role] = Get-FixtureHash $paths[$role] }
    foreach ($role in $paths.Keys) {
        $bad = $pins.Clone()
        $bad[$role] = '0' * 64
        Check-Failure (Test-PinnedPilotFiles $root $bad $versions) "The $role executable does not match"
    }
    foreach ($role in @('agent', 'companion')) {
        $bad = $versions.Clone()
        $bad[$role] = if ($versions[$role] -ceq '0.0.0') { '1.0.0' } else { '0.0.0' }
        Check-Failure (Test-PinnedPilotFiles $root $pins $bad) "The $role version differs"
    }
    Check-Failure (Test-PinnedPilotFiles $root $pins $versions) 'signed helper image'

    Write-StructuralTrailer $unsignedHelper $paths.helper
    $pins.helper = Get-FixtureHash $paths.helper
    if ([IO.File]::Exists($provider)) {
        [IO.File]::WriteAllText($installedProvider, 'test')
        Check-Failure (Test-PinnedPilotFiles $root $pins $versions) 'signed helper image'
        [IO.File]::Delete($installedProvider)
        Check-Failure (Test-PinnedPilotFiles $root $pins $versions) 'signed helper image'
        [IO.File]::Copy($provider, $installedProvider)
    }
    Check-Failure (Test-PinnedPilotFiles $root $pins $versions) 'agent signature or timestamp'
    foreach ($role in @('agent', 'companion')) {
        $reader = [IO.File]::Open($paths[$role], 'Open', 'Read', 'Read')
        try {
            Check-Failure (Test-PinnedPilotFiles $root $pins $versions) 'agent signature or timestamp'
        } finally { $reader.Dispose() }
        $exclusive = [IO.File]::Open($paths[$role], 'Open', 'Read', 'None')
        try {
            Check-Failure (Test-PinnedPilotFiles $root $pins $versions) 'missing, unreadable or unsafe'
        } finally { $exclusive.Dispose() }
    }
    $style = Join-Path $ui 'style.css'
    $original = [IO.File]::ReadAllBytes($style)
    $different = [byte[]]$original.Clone()
    $different[0] = $different[0] -bxor 1
    [IO.File]::WriteAllBytes($style, $different)
    Check-Failure (Test-PinnedPilotFiles $root $pins $versions) 'embedded UI did not match'
    [IO.File]::WriteAllBytes($style, $original)

    $extra = Join-Path $ui 'unexpected.txt'
    [IO.File]::WriteAllText($extra, 'synthetic')
    Check-Failure (Test-PinnedPilotFiles $root $pins $versions) 'layout differs'
    Check ([IO.File]::ReadAllText($extra) -ceq 'synthetic') 'The read-only verifier preserves unexpected files.'
    [IO.File]::Delete($extra)

    $alias = Join-Path $workspace 'agent-alias.bin'
    $null = New-Item -ItemType HardLink -Path $alias -Target $paths.agent
    Check-Failure (Test-PinnedPilotFiles $root $pins $versions) 'missing, unreadable or unsafe'
    $unsafe = Get-PilotInventory $root
    Check ($null -eq $unsafe.components.agent.present -and $null -eq $unsafe.components.agent.version) (
        'Inventory does not report a trusted presence or version for an aliased file.')

    Write-Output "Frontera pilot host check: $script:checks assertions passed."
} finally {
    $scratch = Get-Item -LiteralPath $workspace -Force
    if ($scratch.FullName -ine $workspace -or $scratch.Parent.FullName -ine $parent.FullName) {
        throw 'Test scratch no longer resolves to its original location.'
    }
    Remove-TestDirectory $scratch
}
