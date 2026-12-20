#Requires -Version 5.1
[CmdletBinding()]
param([string]$MilepostRoot)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Check-CoreTest([bool]$Ok, [string]$Label) {
    if (!$Ok) { throw "Failed $Label." }
    $script:coreChecks++
}
function Refuse-CoreTest([scriptblock]$Action, [string]$Label, [string]$Message) {
    $failure = $null
    try { $null = & $Action } catch { $failure = $_ }
    Check-CoreTest ($null -ne $failure -and $failure.Exception.Message -match $Message) $Label
}

$script:coreChecks = 0
$builder = Join-Path $PSScriptRoot 'Build-FronteraCoreCandidate.ps1'
$tokens = $null
$errors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile($builder, [ref]$tokens, [ref]$errors)
Check-CoreTest ($errors.Count -eq 0) 'candidate parsing'
# Only import the read-only or synthetic-fixture helpers. Never invoke the builder entry point.
$unitHelpers = @('Get-CoreLocalPath', 'Test-CoreWithin', 'Assert-CoreSource', 'Assert-CoreInventory', 'Get-CoreVersion', 'Assert-CoreWixDefaults',
    'Get-CoreBuildInputs', 'Open-CoreInput', 'Get-CoreHash', 'Copy-CoreInput', 'Set-CorePrivateDirectory',
    'Remove-CoreScratch', 'Assert-CoreCabinet', 'Assert-CoreSignedSet', 'Assert-CoreUnsignedStreamNames', 'Assert-CoreEmbeddedPe')
foreach ($node in $ast.EndBlock.Statements) {
    if ($node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $unitHelpers -ccontains $node.Name) {
        . ([scriptblock]::Create($node.Extent.Text))
    }
}
$bodyCommands = @($ast.FindAll({
    param($node)
    $node -is [System.Management.Automation.Language.CommandAst] -and $node.GetCommandName() -eq 'New-CoreCandidate'
}, $true))
Check-CoreTest (($bodyCommands.Extent.Text -join '|') -ceq 'New-CoreCandidate $verifiedSet $coreSpec $desktopStreams $null|New-CoreCandidate $verifiedSet $coreSpec $desktopStreams $console') 'verified callback, without and with the console programs'
Refuse-CoreTest {
    $common = @{ ReviewedSourceId = 'a' * 40; MilepostSourceId = 'a' * 40 }
    foreach ($name in 'ExpectedReviewManifestSha256', 'ExpectedSignedExeSha256', 'ExpectedUnsignedAgentExeSha256', 'ExpectedSignedAgentExeSha256',
        'ExpectedUnsignedCompanionExeSha256', 'ExpectedSignedCompanionExeSha256', 'InventorySha256') { $common[$name] = 'a' * 64 }
    foreach ($name in 'ReviewDirectory', 'SignedDirectory', 'UnsignedAgentExecutable', 'SignedAgentExecutable', 'UnsignedCompanionExecutable',
        'SignedCompanionExecutable', 'MilepostRoot', 'InputDirectory', 'FronteraWakeTarget', 'WixExe', 'UtilExtension', 'OutputParent') { $common[$name] = 'C:\none' }
    & $builder @common -PayloadSha256 @{} -SignedConsoleDirectory 'C:\none'
} 'console programs without their approved digests' 'together, or none'
if (-not ('Frontera.Packaging.NativeReview' -as [type])) {
    Add-Type -Path (Join-Path $PSScriptRoot 'FronteraNativeReview.cs')
}

# Replace only Git observations in this test script. No Git mutation or packager invocation is needed.
function Invoke-CoreGit([string]$Root, [string[]]$Arguments) {
    switch ($Arguments -join ' ') {
        'rev-parse --show-toplevel' { return $Root }
        'rev-parse HEAD' { return $script:headFixture }
        'status --porcelain=v1 --untracked-files=all --ignore-submodules=none' { return $script:statusFixture }
        'ls-files -v' { return $script:indexFixture }
        default { throw 'Unexpected source-check command.' }
    }
}

function Get-MpPackageSourceHash([string]$Root) { return $script:inventoryFixture }

function Write-CoreCabFixture([string]$Path, [string[]]$Names, [uint32]$Size) {
    $length = 44
    foreach ($name in $Names) { $length += 17 + $name.Length }
    $cab = [byte[]]::new($length)
    [Text.Encoding]::ASCII.GetBytes('MSCF').CopyTo($cab, 0)
    [BitConverter]::GetBytes([uint32]$length).CopyTo($cab, 8)
    [BitConverter]::GetBytes([uint32]44).CopyTo($cab, 16)
    [BitConverter]::GetBytes([uint16]1).CopyTo($cab, 26)
    [BitConverter]::GetBytes([uint16]$Names.Count).CopyTo($cab, 28)
    $at = 44
    foreach ($name in $Names) {
        [BitConverter]::GetBytes($Size).CopyTo($cab, $at)
        [Text.Encoding]::ASCII.GetBytes($name).CopyTo($cab, $at + 16)
        $at += 17 + $name.Length
    }
    [IO.File]::WriteAllBytes($Path, $cab)
}

$tempParent = Get-CoreLocalPath ([IO.Path]::GetTempPath()) -Directory
$root = Join-Path $tempParent ('Frontera core candidate synthetic ' + [guid]::NewGuid().ToString('N'))
[Frontera.Packaging.NativeReview]::CreateNewDirectory($root)
try {
    Set-CorePrivateDirectory $root
    $acl = Get-Acl -LiteralPath $root
    Check-CoreTest ($acl.AreAccessRulesProtected -and @($acl.Access).Count -eq 1) 'private scratch ACL'

    $script:headFixture = 'a' * 40
    $script:statusFixture = @()
    $script:indexFixture = @('H agent/installer/Product.wxs')
    Assert-CoreSource $root $script:headFixture
    $script:inventoryFixture = '1' * 64
    Assert-CoreInventory $root ('1' * 64)
    $script:inventoryFixture = '2' * 64
    Assert-CoreSource $root $script:headFixture
    Refuse-CoreTest { Assert-CoreInventory $root ('1' * 64) } 'changed inventory under the exact source ID' 'inventory differs'
    Refuse-CoreTest { Assert-CoreSource $root ('b' * 40) } 'different reviewed HEAD' 'exact reviewed source'
    $script:statusFixture = @('?? synthetic-change')
    Refuse-CoreTest { Assert-CoreSource $root $script:headFixture } 'dirty checkout' 'must be clean'
    $script:statusFixture = @()
    $script:indexFixture = @('S agent/installer/Product.wxs')
    Refuse-CoreTest { Assert-CoreSource $root $script:headFixture } 'hidden index path' 'must be clean'

    $project = Join-Path $root 'fixture.csproj'
    [IO.File]::WriteAllText($project, '<Project><PropertyGroup><Version>1.2.3</Version></PropertyGroup></Project>')
    Check-CoreTest ((Get-CoreVersion $project) -ceq '1.2.3') 'canonical source version'
    [IO.File]::WriteAllText($project, '<Project><PropertyGroup><Version>1.2.3</Version><Version>1.2.4</Version></PropertyGroup></Project>')
    Refuse-CoreTest { Get-CoreVersion $project } 'ambiguous source version' 'exactly one'

    $placeholder = '8WESTIT-ENROLLKEY-PLACEHOLDER-' + ('0' * 34)
    $version = '1.2.3.0'
    $wixText = @"
<?define EnrollDefault = "$placeholder" ?>
<?define AgentVersion = "$version" ?>
"@
    if ($MilepostRoot) {
        $mp = Get-CoreLocalPath $MilepostRoot -Directory
        $sourceWxs = Get-CoreLocalPath (Join-Path $mp 'agent/installer/Product.wxs')
        $version = (Get-CoreVersion (Join-Path $mp 'agent/EightWestAgent/EightWestAgent.csproj')) + '.0'
        Assert-CoreWixDefaults $sourceWxs $version $placeholder
        $wixText = [IO.File]::ReadAllText($sourceWxs)
    }
    $wxs = Join-Path $root 'wix-defaults-fixture.wxs'
    [IO.File]::WriteAllText($wxs, $wixText)
    Assert-CoreWixDefaults $wxs $version $placeholder
    [IO.File]::WriteAllText($wxs, $wixText.Replace($placeholder, 'f' * 64))
    Refuse-CoreTest { Assert-CoreWixDefaults $wxs $version $placeholder } 'altered enrollment default' 'exact enrollment placeholder'
    [IO.File]::WriteAllText($wxs, $wixText.Replace('AgentVersion = "' + $version + '"', 'AgentVersion = "0.0.0.0"'))
    Refuse-CoreTest { Assert-CoreWixDefaults $wxs $version $placeholder } 'altered WiX version default' 'reviewed version'

    $westy = Join-Path $root 'Westy'
    [Frontera.Packaging.NativeReview]::CreateNewDirectory($westy)
    $layout = [ordered]@{
        EightWestAgentExe = 'EightWestAgent.exe'; SharpSnmpLibDll = 'SharpSnmpLib.dll'
        WestyDesktopExe = 'Westy/WestyDesktop.exe'; WestyDesktopConfig = 'Westy/WestyDesktop.exe.config'
        WestyWebViewCore = 'Westy/Microsoft.Web.WebView2.Core.dll'; WestyWebViewForms = 'Westy/Microsoft.Web.WebView2.WinForms.dll'
        WestyWebViewLoader = 'Westy/WebView2Loader.dll'
    }
    $pins = @{}
    foreach ($key in $layout.Keys) {
        $file = Join-Path $root $layout[$key]
        [IO.File]::WriteAllText($file, "synthetic $key")
        $pins[$key] = (Get-FileHash -LiteralPath $file).Hash
    }
    $inputs = Get-CoreBuildInputs $root $pins
    Check-CoreTest ($inputs.Count -eq 7 -and $inputs['WestyWebViewLoader'].Hash -ceq $pins['WestyWebViewLoader'].ToLowerInvariant()) 'exact reviewed input layout'
    $extra = $pins.Clone()
    $extra['Frontera.exe'] = 'a' * 64
    Refuse-CoreTest { Get-CoreBuildInputs $root $extra } 'unexpected payload key' 'seven independently'
    $badPin = $pins.Clone()
    $badPin['SharpSnmpLibDll'] = 'invalid'
    Refuse-CoreTest { Get-CoreBuildInputs $root $badPin } 'incorrect payload pin format' 'malformed'

    $copy = Join-Path $root 'synthetic-copy'
    $locked = Open-CoreInput $inputs['EightWestAgentExe'].Path
    try {
        Refuse-CoreTest { Copy-CoreInput $locked $copy ('b' * 64) } 'wrong locked hash' 'differs from its approved hash'
        Check-CoreTest (!(Test-Path -LiteralPath $copy)) 'no output after wrong locked hash'
        $copied = Copy-CoreInput $locked $copy $inputs['EightWestAgentExe'].Hash
        Check-CoreTest ($copied.Hash -ceq $inputs['EightWestAgentExe'].Hash -and $copied.Length -eq $locked.Length) 'verified locked input copy'
        $overwritten = $false
        try { $null = Copy-CoreInput $locked $copy $inputs['EightWestAgentExe'].Hash; $overwritten = $true } catch { }
        Check-CoreTest (!$overwritten) 'existing output refusal'
    } finally { $locked.Dispose() }

    $spec = [pscustomobject]@{
        HelperSource = 'a' * 40; HelperManifest = 'a' * 64; HelperHash = 'b' * 64; Inputs = $inputs
        SignedAgentHash = 'c' * 64; SignedCompanionHash = 'd' * 64
    }
    $receipt = [pscustomobject]@{
        status = 'signed-executable-set-verified-offline'; frontera_availability_marker_verified = $true
        reviewed_source_id = $spec.HelperSource; review_manifest_sha256 = $spec.HelperManifest
        signed_exe_sha256 = $spec.HelperHash; milepost_unsigned_exe_sha256 = $inputs['EightWestAgentExe'].Hash
        westy_desktop_unsigned_exe_sha256 = $inputs['WestyDesktopExe'].Hash
        milepost_signed_exe_sha256 = $spec.SignedAgentHash; westy_desktop_signed_exe_sha256 = $spec.SignedCompanionHash
    }
    Assert-CoreSignedSet $receipt $spec
    $receipt.milepost_signed_exe_sha256 = 'e' * 64
    Refuse-CoreTest { Assert-CoreSignedSet $receipt $spec } 'substituted signed Agent' 'not bound'
    $receipt.milepost_signed_exe_sha256 = $spec.SignedAgentHash
    $receipt.status = 'signed-executable-pair-verified-offline'
    Refuse-CoreTest { Assert-CoreSignedSet $receipt $spec } 'pair instead of full signed set' 'not bound'

    $members = [ordered]@{}
    foreach ($id in @($layout.Keys) + @('FronteraExe','FronteraDll','FronteraIndex','FronteraMain','FronteraStyle','CodexRuntimeLicense','CodexRuntimeNotice','CuaRuntimeLicense','CuaRuntimeNotice')) {
        $members[$id] = [pscustomobject]@{Length = 40}
    }
    $cab = Join-Path $root 'cabinet-header-fixture.cab'
    $memberNames = @($members.Keys)
    Write-CoreCabFixture $cab $memberNames 40
    Assert-CoreCabinet $cab $members
    $cabinets = $memberNames.Clone()
    $cabinets[1] = $cabinets[0]
    Write-CoreCabFixture $cab $cabinets 40
    Refuse-CoreTest { Assert-CoreCabinet $cab $members } 'duplicate cabinet member' 'differs'
    $cabinets[1] = '../wrong'
    Write-CoreCabFixture $cab $cabinets 40
    Refuse-CoreTest { Assert-CoreCabinet $cab $members } 'noncanonical cabinet member' 'differs'
    Write-CoreCabFixture $cab $memberNames 41
    Refuse-CoreTest { Assert-CoreCabinet $cab $members } 'wrong cabinet size' 'differs'

    $streamNames = @('core.cab', 'Binary.CompanionUpdateHelper', 'Icon.WestyDesktop.exe',
        'Binary.Wix4UtilCA_X64', ([string][char]5 + 'SummaryInformation'))
    Assert-CoreUnsignedStreamNames $streamNames
    Refuse-CoreTest { Assert-CoreUnsignedStreamNames ($streamNames + 'Binary.Unreviewed') } 'extra MSI stream' 'exactly the five'
    Refuse-CoreTest { Assert-CoreUnsignedStreamNames ($streamNames + ([string][char]5 + 'DigitalSignature')) } 'pre-signed MSI stream' 'exactly the five'
    $icon = Join-Path $root 'fixture-icon.pe'
    $util = Join-Path $root 'fixture-util.pe'
    [IO.File]::Copy($inputs['EightWestAgentExe'].Path, $icon, $false)
    [IO.File]::WriteAllText($util, 'synthetic changed WiX Util binary')
    Refuse-CoreTest { Assert-CoreEmbeddedPe $icon $util $inputs['WestyDesktopExe'].Hash } 'swapped Agent bytes in icon' 'icon stream differs'
    [IO.File]::Copy($inputs['WestyDesktopExe'].Path, $icon, $true)
    Refuse-CoreTest { Assert-CoreEmbeddedPe $icon $util $inputs['WestyDesktopExe'].Hash } 'changed WiX Util CA binary' 'Util custom action differs'

    $publish = Join-Path $root 'publish'
    [Frontera.Packaging.NativeReview]::CreateNewDirectory($publish)
    $sentinel = Join-Path $publish 'verified-copy.txt'
    [IO.File]::WriteAllText($sentinel, 'synthetic candidate')
    Remove-CoreScratch $root $root $publish
    Check-CoreTest (@(Get-ChildItem -LiteralPath $root -Force).Count -eq 1 -and
        [IO.File]::ReadAllText($sentinel) -ceq 'synthetic candidate') 'cleanup preserves only the verified publication folder'
} finally {
    Remove-CoreScratch $root $root ''
}
Check-CoreTest (!(Test-Path -LiteralPath $root)) 'synthetic scratch cleanup'
Write-Output "PASS $script:coreChecks synthetic Core candidate checks."
