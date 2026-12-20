#Requires -Version 5.1
[CmdletBinding(PositionalBinding = $false)]
param(
    [Parameter(Mandatory)][string]$MsiPath,
    [Parameter(Mandatory)][ValidatePattern('\A[0-9a-fA-F]{64}\z')][string]$ExpectedMsiSha256,
    [Parameter(Mandatory)][string]$SignedMsiPath,
    [Parameter(Mandatory)][ValidatePattern('\A[0-9a-fA-F]{64}\z')][string]$ExpectedSignedMsiSha256,
    # The private pilot that also carries the programs for the Windows screen.
    [switch]$Console
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Get-CoreMsiPath([string]$Value) {
    if ($Value -cnotmatch '\A[A-Za-z]:[\\/]' -or $Value.Substring(2) -match '[:*?<>"|\x00-\x1f]') {
        throw 'Use an absolute fixed local MSI path.'
    }
    $path = $Value.Replace('/', '\')
    if ($path -ine [IO.Path]::GetFullPath($path) -or $path.Substring(3) -match '[. ](?:\\|\z)' -or
        [IO.DriveInfo]::new([IO.Path]::GetPathRoot($path)).DriveType -ne [IO.DriveType]::Fixed) {
        throw 'Use an absolute canonical fixed local MSI path.'
    }
    if ([IO.Path]::GetFileName($path) -cne 'agent-template-core.msi') { throw 'Both files must be named agent-template-core.msi.' }
    return $path
}

function Open-PinnedCoreMsi([string]$Path, [string]$Pin) {
    $ancestors = [Collections.Generic.Stack[string]]::new()
    for ($parent = [IO.Path]::GetDirectoryName($Path); $null -ne $parent; $parent = [IO.Path]::GetDirectoryName($parent)) {
        $ancestors.Push($parent)
    }
    foreach ($parent in $ancestors) { $held.Add([Frontera.Packaging.PackageAudit]::HoldDirectory($parent)) }
    $stream = [Frontera.Packaging.NativeReview]::OpenPublisherEvidenceFile($Path)
    $held.Add($stream)
    [Frontera.Packaging.PackageAudit]::RequireOrdinaryFile($stream, $Path)
    if ($stream.Length -le 0 -or $stream.Length -ge 30000000) { throw 'The MSI size must be below 30,000,000 bytes.' }
    $sha = [Security.Cryptography.SHA256]::Create()
    try {
        $hash = [BitConverter]::ToString($sha.ComputeHash($stream)).Replace('-', '')
        if ($hash -ine $Pin) { throw 'An MSI does not match its independent SHA-256 pin.' }
    } finally {
        $stream.Position = 0
        $sha.Dispose()
    }
    return $stream
}

function Release-CoreCom($Value) {
    if ($null -ne $Value) { [void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($Value) }
}

function Read-CoreMsiRows([string]$Query) {
    $view = $database.OpenView($Query)
    try {
        $null = $view.Execute()
        $count = 0
        while ($null -ne ($row = $view.Fetch())) {
            try {
                if (++$count -gt 64) { throw 'Unexpected Milepost core table size.' }
                [pscustomobject]@{
                    Values = @(for ($i = 1; $i -le $row.FieldCount(); $i++) { [string]$row.StringData($i) })
                }
            } finally { Release-CoreCom $row }
        }
    } finally {
        try { $null = $view.Close() } finally { Release-CoreCom $view }
    }
}

function Assert-CoreMsiSeal {
    $names = @('Manufacturer', 'ProductName', 'ProductVersion', 'MSIFASTINSTALL', 'MP_PACKAGE_LAYOUT',
        'MP_PACKAGE_SOURCE', 'MP_PACKAGE_PAYLOADS', 'MP_PACKAGE_FEATURES', 'MP_PACKAGE_VERSIONS', 'MP_PACKAGE_MODULES')
    $filter = ($names | ForEach-Object { '`Property`=''' + $_ + '''' }) -join ' OR '
    $rows = @(Read-CoreMsiRows ('SELECT `Property`,`Value` FROM `Property` WHERE ' + $filter))
    $properties = @{}
    foreach ($row in $rows) { $properties.Add($row.Values[0], $row.Values[1]) }
    if ($properties.Count -ne $names.Length -or $properties.Manufacturer -cne '8 West Ventures, LLC' -or
        $properties.ProductName -cne 'Milepost Agent' -or $properties.MSIFASTINSTALL -cne '7' -or
        $properties.MP_PACKAGE_LAYOUT -cne 'core-v2' -or $properties.MP_PACKAGE_SOURCE -cnotmatch '\A[a-f0-9]{40}\z' -or
        $properties.MP_PACKAGE_PAYLOADS -cnotmatch '\A\s*\[\s*\]\s*\z') {
        throw 'Unexpected Milepost core seal properties.'
    }
    try {
        $features = ConvertFrom-Json -InputObject $properties.MP_PACKAGE_FEATURES
        $versions = ConvertFrom-Json -InputObject $properties.MP_PACKAGE_VERSIONS
        $modules = (ConvertFrom-Json -InputObject ('{"pins":' + $properties.MP_PACKAGE_MODULES + '}')).pins
        if (($features.included -join ',') -cne 'agent,companion,remote' -or
            $features.agent_exe_sha256 -cnotmatch '\A[a-f0-9]{64}\z' -or
            $features.companion_exe_sha256 -cnotmatch '\A[a-f0-9]{64}\z' -or
            $features.source_inventory_sha256 -cnotmatch '\A[a-f0-9]{64}\z' -or
            $versions.agent -cnotmatch '\A\d+\.\d+\.\d+\z' -or $versions.companion -cnotmatch '\A\d+\.\d+\.\d+\z' -or
            $versions.msi -cne ($versions.agent + '.0') -or $versions.msi -cne $properties.ProductVersion -or
            $modules -isnot [array] -or ($modules.name -join ',') -cne 'execution,computer_use') {
            throw 'Invalid seal values.'
        }
        if ($Console -and ($versions.agent -cne '1.40.0' -or $versions.companion -cne '0.1.43')) { throw 'Wrong pilot versions.' }
        if (!$Console -and ($versions.agent -ceq '1.40.0' -or ($versions.agent -ceq '1.40.1' -and $versions.companion -cne '0.1.44'))) {
            throw 'Wrong recovery versions.'
        }
        foreach ($module in $modules) {
            if ($module.version -isnot [string] -or !$module.version -or
                $module.sha256 -cnotmatch '\A[a-f0-9]{64}\z' -or
                ($module.bytes -isnot [int] -and $module.bytes -isnot [long]) -or $module.bytes -le 0) {
                throw 'Invalid module pin.'
            }
        }
    } catch { throw 'Unexpected sealed Milepost core feature, version or module metadata.' }
}

function Assert-CoreMsiShape([string]$Path) {
    $installer = $database = $summary = $null
    try {
        $installer = New-Object -ComObject WindowsInstaller.Installer
        $database = $installer.OpenDatabase($Path, 0)
        $summary = $database.SummaryInformation(0)
        if ([string]$summary.Property(7) -cnotmatch '\Ax64;[0-9]+(?:,[0-9]+)*\z' -or [int]$summary.Property(15) -ne 2) {
            throw 'Expected the x64 compressed Milepost core database.'
        }
        $media = @(Read-CoreMsiRows 'SELECT `DiskId`,`LastSequence`,`Cabinet` FROM `Media`')
        $expected = @(
            'EightWestAgentExe|EightWestAgent.exe|cmpAgentExe',
            'SharpSnmpLibDll|SharpSnmpLib.dll|cmpSharpSnmpLib',
            'RustDeskSetup|rustdesk-setup.exe|cmpRustDeskSetup',
            'CuaRuntimeLicense|CUA-LICENSE.txt|cmpCuaLicense',
            'CuaRuntimeNotice|CUA-NOTICE.txt|cmpCuaNotice'
        ) + $(if ($Console) {
            'FronteraConsoleExe|Frontera.Console.exe|cmpFronteraConsole', 'FronteraPeerExe|Frontera.Peer.exe|cmpFronteraPeer',
            'FronteraConsoleCatalog|frontera-console.cat|cmpFronteraConsoleCatalog',
            'FronteraConsoleManifest|frontera-console.json|cmpFronteraConsoleManifest',
            'FronteraSodiumLicense|libsodium-LICENSE.txt|cmpFronteraSodiumLicense',
            'FronteraRtcNotices|Frontera-RTC-NOTICES.txt|cmpFronteraRtcNotices'
        } else { @() }) + @(
            'CodexRuntimeLicense|LICENSE|cmpCodexLicense',
            'CodexRuntimeNotice|NOTICE|cmpCodexNotice',
            'WestyWebViewCore|Microsoft.Web.WebView2.Core.dll|cmpWestyWebViewCore',
            'WestyWebViewForms|Microsoft.Web.WebView2.WinForms.dll|cmpWestyWebViewForms',
            'WestyWebViewLoader|WebView2Loader.dll|cmpWestyWebViewLoader',
            'WestyDesktopExe|WestyDesktop.exe|cmpWestyDesktop',
            'WestyDesktopConfig|WestyDesktop.exe.config|cmpWestyConfig'
        )
        if ($media.Count -ne 1 -or ($media[0].Values -join '|') -cne "1|$($expected.Count)|#core.cab") {
            throw 'Expected the single embedded Milepost core cabinet.'
        }
        $files = @(Read-CoreMsiRows 'SELECT `File`,`FileName`,`Component_`,`Sequence` FROM `File` ORDER BY `Sequence`')
        if ($files.Count -ne $expected.Length) { throw 'Unexpected Milepost core File table.' }
        $components = @('cmpRegConfig')
        for ($i = 0; $i -lt $expected.Length; $i++) {
            $id, $name, $component, $sequence = $files[$i].Values
            $shortAndLong = $name.Split('|')
            if ($shortAndLong.Count -gt 2 -or ($id + '|' + $shortAndLong[-1] + '|' + $component) -cne $expected[$i] -or
                $sequence -cne [string]($i + 1)) { throw 'Unexpected Milepost core File table.' }
            $components += $component
        }
        $actualComponents = @(Read-CoreMsiRows 'SELECT `Component` FROM `Component`' | ForEach-Object { $_.Values[0] })
        if ($actualComponents.Count -ne $components.Count -or
            (Compare-Object -CaseSensitive $components $actualComponents)) { throw 'Unexpected Milepost core Component table.' }
        Assert-CoreMsiSeal
    } finally {
        Release-CoreCom $summary
        Release-CoreCom $database
        Release-CoreCom $installer
    }
}

$originalPath = Get-CoreMsiPath $MsiPath
$signedPath = Get-CoreMsiPath $SignedMsiPath
if ($originalPath -ieq $signedPath -or $ExpectedMsiSha256 -ieq $ExpectedSignedMsiSha256) {
    throw 'Unsigned and signed MSI paths and independent SHA-256 pins must be distinct.'
}
foreach ($source in @('FronteraPackageAudit', 'FronteraNativeReview', 'FronteraCoreSignedMsi')) {
    $type = 'Frontera.Packaging.' + ($source -replace '^Frontera', '')
    if (!($type -as [type])) { Add-Type -Path (Join-Path $PSScriptRoot ($source + '.cs')) }
}
$held = [Collections.Generic.List[IDisposable]]::new()
try {
    $original = Open-PinnedCoreMsi $originalPath $ExpectedMsiSha256
    $signed = Open-PinnedCoreMsi $signedPath $ExpectedSignedMsiSha256
    $count = [Frontera.Packaging.CoreSignedMsi]::Compare($originalPath, $original.Length, $signedPath, $signed.Length, $Console.IsPresent)
    Assert-CoreMsiShape $originalPath
    try { $evidence = [Frontera.Packaging.NativeReview]::VerifySignatureEvidenceOffline($signed, $signedPath) }
    catch { throw 'Strict offline publisher and timestamp verification failed for the signed core MSI.' }
    [Frontera.Packaging.PackageAudit]::RequireOrdinaryFile($original, $originalPath)
    [Frontera.Packaging.PackageAudit]::RequireOrdinaryFile($signed, $signedPath)
    ConvertTo-Json -Compress -InputObject ([ordered]@{
        status = 'frontera-core-signed-msi-content-verified-offline'
        msi_sha256 = $ExpectedMsiSha256.ToLowerInvariant()
        signed_msi_sha256 = $ExpectedSignedMsiSha256.ToLowerInvariant()
        msi_publisher_leaf_der_sha256 = $evidence.PublisherLeafDerSha256
        logical_streams_compared = $count
        signing_only_content_match = $true
        signing_verified = $true
        not_for_distribution = $true
    })
} finally {
    for ($i = $held.Count - 1; $i -ge 0; $i--) { $held[$i].Dispose() }
}
