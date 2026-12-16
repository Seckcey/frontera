#Requires -Version 5.1
[CmdletBinding(DefaultParameterSetName = 'Build')]
param(
    [Parameter(Mandatory)][string]$ReviewDirectory,
    [Parameter(Mandatory)][ValidatePattern('\A[0-9a-f]{40}\z')][string]$ReviewedSourceId,
    [Parameter(Mandatory)][ValidatePattern('\A[0-9a-fA-F]{64}\z')][string]$ExpectedReviewManifestSha256,
    [Parameter(Mandatory, ParameterSetName = 'Existing')][string]$MsiPath,
    [Parameter(Mandatory, ParameterSetName = 'Existing')][ValidatePattern('\A[0-9a-fA-F]{64}\z')]
    [string]$ExpectedMsiSha256,
    [string]$UnconfiguredBuildDirectory
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$auditor = Join-Path $PSScriptRoot 'Test-FronteraPackage.ps1'
$wix = Join-Path ([Environment]::GetFolderPath('UserProfile')) '.dotnet/tools/wix.exe'
$version = & $wix --version
if ($LASTEXITCODE -ne 0 -or $version -cnotmatch '\A5\.0\.2(?:\+[0-9a-fA-F]+)?\z') { throw 'WiX 5.0.2 is required.' }

$temp = [IO.Path]::GetFullPath([IO.Path]::GetTempPath())
$workspace = Join-Path $temp ('frontera-msi-audit-tests-' + [Guid]::NewGuid().ToString('N'))
$null = New-Item -ItemType Directory -Path $workspace
$script:passed = 0

function Check([bool]$Good, [string]$Name) {
    if (!$Good) { throw $Name }
    $script:passed++
}

function Refuse([string]$Pattern, [string]$Name, [scriptblock]$Operation) {
    try { $null = & $Operation }
    catch {
        Check ($_.Exception.GetBaseException().Message -match $Pattern) (
            $Name + ' produced an unexpected rejection. ' + $_.Exception.GetBaseException().Message)
        return
    }
    throw "Unexpected acceptance: $Name"
}

function Hash-File([string]$Path) {
    return (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant()
}

function Audit-Review([string]$Path, [string]$Hash, [string]$Payload = $ReviewDirectory, [string]$Version = '0.0.1') {
    & $auditor -MsiPath $Path -PayloadDirectory $Payload -ProductVersion $Version -ExpectedMsiSha256 $Hash -Review
}

function Release-TestCom($Object) {
    if ($null -ne $Object -and [Runtime.InteropServices.Marshal]::IsComObject($Object)) {
        [void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($Object)
    }
}

function Invoke-TestDatabase([string]$Path, [int]$Mode, [scriptblock]$Action) {
    $installer = New-Object -ComObject WindowsInstaller.Installer
    $database = $null
    try {
        $database = $installer.OpenDatabase($Path, $Mode)
        & $Action $database $installer
        if ($Mode -eq 1) { $null = $database.Commit() }
    } finally {
        Release-TestCom $database
        Release-TestCom $installer
    }
}

function New-TestCopy([string]$Name, [string]$Sql = '') {
    $copy = Join-Path $workspace ($Name + '.msi')
    [IO.File]::Copy($baseline, $copy)
    if ($Sql) {
        Invoke-TestDatabase $copy 1 {
            param($database)
            $view = $database.OpenView($Sql)
            try { $null = $view.Execute() }
            finally { try { $null = $view.Close() } finally { Release-TestCom $view } }
        }
    }
    return $copy
}

function Copy-FixturePayload([string]$From, [string]$Name) {
    $root = Join-Path $workspace $Name
    $null = New-Item -ItemType Directory -Path (Join-Path $root 'ui')
    $files = @('Frontera.exe', 'ui/index.html', 'ui/main.js', 'ui/style.css')
    if ([IO.File]::Exists((Join-Path $From 'BouncyCastle.Cryptography.dll'))) { $files += 'BouncyCastle.Cryptography.dll' }
    foreach ($file in $files) {
        [IO.File]::Copy((Join-Path $From $file), (Join-Path $root $file))
    }
    return $root
}

function New-BlockedFixtureMsi([string]$Payload, [string]$Label) {
    $out = Join-Path $workspace ($Label + '.msi')
    $intermediate = Join-Path $workspace ($Label + '-intermediate')
    # This independent fixture build always takes the author's noninstallable Review branch.
    $arguments = @('build', (Join-Path $PSScriptRoot 'FronteraHelper.wxs'), '-arch', 'x64',
        '-b', "Payload=$Payload", '-d', 'FronteraReview=1', '-intermediatefolder', $intermediate,
        '-pdbtype', 'none', '-out', $out)
    if ([IO.File]::Exists((Join-Path $Payload 'BouncyCastle.Cryptography.dll'))) { $arguments += @('-d','FronteraStaffV2=1') }
    & $wix @arguments | Out-Null
    if ($LASTEXITCODE -ne 0 -or ![IO.File]::Exists($out)) { throw 'Could not build the blocked WiX fixture.' }
    return $out
}

function Read-FixtureCabinet([string]$Path) {
    Invoke-TestDatabase $Path 0 {
        param($database)
        $view = $database.OpenView('SELECT `Data` FROM `_Streams` WHERE `Name`=''frontera.cab''')
        $stream = [IO.MemoryStream]::new()
        $record = $null
        try {
            $null = $view.Execute()
            $record = $view.Fetch()
            if ($null -eq $record) { throw 'Missing cabinet in the test fixture.' }
            while ($true) {
                $chunk = [string]$record.ReadStream(1, 65536, 1)
                if (!$chunk.Length) { break }
                $bytes = [Text.Encoding]::GetEncoding(28591).GetBytes($chunk)
                $stream.Write($bytes, 0, $bytes.Length)
                if ($stream.Length -gt 24MB) { throw 'Cabinet exceeds the test bound.' }
            }
            return ,($stream.ToArray())
        } finally {
            $stream.Dispose()
            Release-TestCom $record
            try { $null = $view.Close() } finally { Release-TestCom $view }
        }
    }
}

function Set-FixtureCabinet([string]$Path, [string]$Label, [byte[]]$Bytes) {
    $cabinet = Join-Path $workspace ($Label + '.cab')
    [IO.File]::WriteAllBytes($cabinet, $Bytes)
    Invoke-TestDatabase $Path 1 {
        param($database, $installer)
        $view = $database.OpenView('UPDATE `_Streams` SET `Data`=? WHERE `Name`=''frontera.cab''')
        $record = $null
        try {
            $record = $installer.CreateRecord(1)
            $null = $record.SetStream(1, $cabinet)
            $null = $view.Execute($record)
        } finally {
            Release-TestCom $record
            try { $null = $view.Close() } finally { Release-TestCom $view }
        }
    }
}

try {
    $manifestHash = Hash-File (Join-Path $ReviewDirectory 'review-manifest.json')
    Check ($manifestHash -ceq $ExpectedReviewManifestSha256.ToLowerInvariant()) 'The reviewed fixture manifest must match its independent pin.'
    if ($PSCmdlet.ParameterSetName -eq 'Build') {
        $buildArgs = @{
            Review = $true; ReviewDirectory = $ReviewDirectory; ReviewedSourceId = $ReviewedSourceId
            ExpectedReviewManifestSha256 = $manifestHash; OutputParent = $workspace
        }
        $built = & (Join-Path $PSScriptRoot 'Build-FronteraPackage.ps1') @buildArgs
        Check ($built.status -ceq 'noninstallable-review-msi-built-offline') 'The real builder produced only a blocked review package.'
        $baseline = $built.msi_path
        $hash = $built.msi_sha256
    } else {
        $baseline = $MsiPath
        $hash = $ExpectedMsiSha256
    }
    $expectedCount = if ([IO.File]::Exists((Join-Path $ReviewDirectory 'BouncyCastle.Cryptography.dll'))) { 5 } else { 4 }
    $verified = Audit-Review $baseline $hash
    Check ($verified.status -ceq 'frontera-helper-review-verified-offline' -and $verified.architecture -ceq 'x64' -and
        $verified.scope -ceq 'per-machine' -and $verified.msi_sha256 -ceq $hash.ToLowerInvariant() -and
        $verified.components_checked -eq $expectedCount -and $verified.cabinet_members_checked -eq $expectedCount -and
        $verified.reviewed_source_id -ceq $ReviewedSourceId -and $verified.review_manifest_sha256 -ceq $manifestHash -and
        !$verified.signing_verified -and $verified.not_for_distribution) 'The genuine review content matches its pinned native files.'
    Refuse 'MSI SHA-256' 'A wrong MSI pin is refused' { Audit-Review $baseline ('0' * 64) }
    Refuse 'ProductVersion' 'A wrong review version is refused' { Audit-Review $baseline $hash $ReviewDirectory '0.0.2' }
    Refuse 'switch enabled' 'An explicitly false Review switch is refused' {
        & $auditor -MsiPath $baseline -PayloadDirectory $ReviewDirectory -ExpectedMsiSha256 $hash -ProductVersion '0.0.1' -Review:$false
    }
    $candidateFiles = Copy-FixturePayload $ReviewDirectory 'candidate-files'
    Refuse 'switch enabled' 'An explicitly false Candidate switch is refused' {
        & $auditor -MsiPath $baseline -PayloadDirectory $candidateFiles -ExpectedMsiSha256 $hash -ProductVersion '0.0.1' -Candidate:$false
    }
    Refuse 'payload directory' 'A Candidate cannot contain an unsigned review manifest' {
        & $auditor -MsiPath $baseline -PayloadDirectory $ReviewDirectory -ExpectedMsiSha256 $hash -ProductVersion '0.0.1' -Candidate
    }
    Refuse 'summary|Property' 'A review package is refused when passed off as a Candidate' {
        & $auditor -MsiPath $baseline -PayloadDirectory $candidateFiles -ExpectedMsiSha256 $hash -ProductVersion '0.0.1' -Candidate
    }
    Refuse 'traversal|aliased' 'A noncanonical payload path is refused' {
        Audit-Review $baseline $hash ($ReviewDirectory.TrimEnd('\', '/') + '\.')
    }
    $aliasSource = New-TestCopy 'ordinary-copy'
    $alias = Join-Path $workspace 'hardlink.msi'
    $null = New-Item -ItemType HardLink -Path $alias -Target $aliasSource
    Refuse 'ordinary local files' 'A byte-identical hardlink is refused' { Audit-Review $alias $hash }

    $versionDrift = New-TestCopy 'version-drift' 'UPDATE `Property` SET `Value`=''0.0.2'' WHERE `Property`=''ProductVersion'''
    Refuse 'Property' 'Re-pinning an MSI cannot conceal a wrong declared version' { Audit-Review $versionDrift (Hash-File $versionDrift) }
    $pathDrift = New-TestCopy 'path-drift' 'UPDATE `Directory` SET `DefaultDir`=''Different'' WHERE `Directory`=''FronteraUiDir'''
    Refuse 'Directory' 'Re-pinning an MSI cannot change the actual install path' { Audit-Review $pathDrift (Hash-File $pathDrift) }
    $componentDrift = New-TestCopy 'component-drift' 'UPDATE `Component` SET `Attributes`=0 WHERE `Component`=''FronteraHostComponent'''
    Refuse 'Component' 'A component must have its exact x64 attributes' { Audit-Review $componentDrift (Hash-File $componentDrift) }
    $additionalTable = New-TestCopy 'unexpected-table' 'CREATE TABLE `CustomAction` (`Action` CHAR(72) NOT NULL PRIMARY KEY `Action`)'
    Refuse 'MSI table list' 'A custom-action table is outside the table contract' { Audit-Review $additionalTable (Hash-File $additionalTable) }
    $actionDrift = New-TestCopy 'admin-action' 'INSERT INTO `AdminExecuteSequence` (`Action`, `Sequence`) VALUES (''InstallFiles'', 4000)'
    Refuse 'AdminExecuteSequence' 'The review cannot contain the administrative payload action' { Audit-Review $actionDrift (Hash-File $actionDrift) }
    $conditionDrift = New-TestCopy 'condition-drift' 'UPDATE `LaunchCondition` SET `Description`=''A different block message.'' WHERE `Condition`=''0'''
    Refuse 'LaunchCondition' 'The review has the exact blocking condition and message' { Audit-Review $conditionDrift (Hash-File $conditionDrift) }
    $mediaDrift = New-TestCopy 'external-media' 'UPDATE `Media` SET `Cabinet`=''external.cab'' WHERE `DiskId`=1'
    Refuse 'Media' 'The package may only reference its inline cabinet' { Audit-Review $mediaDrift (Hash-File $mediaDrift) }

    $alteredPayload = Copy-FixturePayload $ReviewDirectory 'altered-sidecar'
    $altered = Join-Path $alteredPayload 'ui/main.js'
    $changed = [IO.File]::ReadAllBytes($altered)
    $changed[0] = $changed[0] -bxor 1
    [IO.File]::WriteAllBytes($altered, $changed)
    $alteredMsi = New-BlockedFixtureMsi $alteredPayload 'altered-review'
    $bodyDrift = New-TestCopy 'cabinet-payload'
    Set-FixtureCabinet $bodyDrift 'altered-body' (Read-FixtureCabinet $alteredMsi)
    Refuse 'Cabinet member bytes differ' 'A valid same-size cabinet substitution fails the actual decoded-byte comparison' {
        Audit-Review $bodyDrift (Hash-File $bodyDrift)
    }

    [byte[]]$cabinet = Read-FixtureCabinet $baseline
    $directory = [Text.Encoding]::ASCII.GetString($cabinet, 0, [BitConverter]::ToInt32($cabinet, 36))
    foreach ($mutation in @(
        @{ Label = 'duplicate-member'; From = 'FronteraStyle'; To = 'FronteraIndex' },
        @{ Label = 'nonliteral-member'; From = 'FronteraExe'; To = 'test/inside' }
    )) {
        [byte[]]$cabinetCopy = $cabinet.Clone()
        $location = $directory.IndexOf($mutation.From + [char]0, [StringComparison]::Ordinal)
        if ($location -lt 0 -or $mutation.From.Length -ne $mutation.To.Length) { throw 'Cannot locate a synthetic cabinet member.' }
        [byte[]]$name = [Text.Encoding]::ASCII.GetBytes($mutation.To)
        [Array]::Copy($name, 0, $cabinetCopy, $location, $name.Length)
        $copy = New-TestCopy $mutation.Label
        Set-FixtureCabinet $copy $mutation.Label $cabinetCopy
        Refuse 'Cabinet member name' 'Duplicate or nonliteral cabinet members are refused' { Audit-Review $copy (Hash-File $copy) }
    }
    [byte[]]$additional = $cabinet.Clone()
    $additional[28] = $expectedCount + 1
    $extraMember = New-TestCopy 'extra-member-count'
    Set-FixtureCabinet $extraMember 'extra-member-count' $additional
    Refuse 'expected members' 'An extra cabinet member count is refused' { Audit-Review $extraMember (Hash-File $extraMember) }

    if ($expectedCount -eq 5) {
        $stage = Join-Path $PSScriptRoot 'FronteraNativeReview.ps1'
        $bad = Copy-FixturePayload $ReviewDirectory 'wrong-provider'
        $provider = Join-Path $bad 'BouncyCastle.Cryptography.dll'
        $data = [IO.File]::ReadAllBytes($provider)
        $data[100] = $data[100] -bxor 1
        [IO.File]::WriteAllBytes($provider, $data)
        Refuse 'Bouncy Castle' 'A modified provider cannot enter a fresh manifest' {
            & $stage -Stage -BuildDirectory $bad -ReviewedSourceId $ReviewedSourceId -ReviewParent $workspace
        }
        $substitute = New-BlockedFixtureMsi $bad 'substituted-provider'
        $wrongProvider = New-TestCopy 'provider-cabinet'
        Set-FixtureCabinet $wrongProvider 'provider-body' (Read-FixtureCabinet $substitute)
        Refuse 'Cabinet member bytes differ' 'Decoded provider bytes must match the approved DLL' {
            Audit-Review $wrongProvider (Hash-File $wrongProvider)
        }
        $missing = Copy-FixturePayload $ReviewDirectory 'missing-provider'
        [IO.File]::Delete((Join-Path $missing 'BouncyCastle.Cryptography.dll'))
        [IO.File]::Copy((Join-Path $ReviewDirectory 'review-manifest.json'), (Join-Path $missing 'review-manifest.json'))
        Refuse 'manifest|embedded|resource' 'A staff helper without the provider cannot be inspected for signing' {
            & $stage -InspectReview -ReviewDirectory $missing -ReviewedSourceId $ReviewedSourceId -ExpectedReviewManifestSha256 $manifestHash
        }
    }
    if ($UnconfiguredBuildDirectory) {
        $stageArgs = @{
            Stage = $true; BuildDirectory = $UnconfiguredBuildDirectory
            ReviewParent = $workspace; ReviewedSourceId = ('9' * 40)
        }
        $plain = & (Join-Path $PSScriptRoot 'FronteraNativeReview.ps1') @stageArgs
        $unconfigured = New-BlockedFixtureMsi $plain.directory 'unconfigured-review'
        Refuse 'availability marker' 'The real review audit requires the configured availability marker' {
            Audit-Review $unconfigured (Hash-File $unconfigured) $plain.directory
        }
    }
    Check ((Hash-File $baseline) -ceq $hash.ToLowerInvariant()) 'All negative changes were confined to disposable copies.'
    "Frontera package content audit: $script:passed checks passed."
} finally {
    $item = Get-Item -LiteralPath $workspace -Force
    if ($item.FullName -ine $workspace -or $item.Parent.FullName -ine $temp.TrimEnd('\') -or
        ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'Cannot verify the disposable cleanup path.' }
    Remove-Item -LiteralPath $item.FullName -Recurse -Force
}
