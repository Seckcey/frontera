#Requires -Version 5.1
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$ReviewDirectory,
    [Parameter(Mandatory)][ValidatePattern('\A[0-9a-f]{40}\z')][string]$ReviewedSourceId,
    [Parameter(Mandatory)][ValidatePattern('\A[0-9a-fA-F]{64}\z')][string]$ExpectedReviewManifestSha256,
    [Parameter(Mandatory)][string]$SignedDirectory,
    [Parameter(Mandatory)][ValidatePattern('\A[0-9a-fA-F]{64}\z')][string]$ExpectedSignedExeSha256,
    [Parameter(Mandatory)][string]$UnsignedAgentExecutable,
    [Parameter(Mandatory)][string]$SignedAgentExecutable,
    [Parameter(Mandatory)][ValidatePattern('\A[0-9a-fA-F]{64}\z')][string]$ExpectedUnsignedAgentExeSha256,
    [Parameter(Mandatory)][ValidatePattern('\A[0-9a-fA-F]{64}\z')][string]$ExpectedSignedAgentExeSha256,
    [Parameter(Mandatory)][string]$UnsignedCompanionExecutable,
    [Parameter(Mandatory)][string]$SignedCompanionExecutable,
    [Parameter(Mandatory)][ValidatePattern('\A[0-9a-fA-F]{64}\z')][string]$ExpectedUnsignedCompanionExeSha256,
    [Parameter(Mandatory)][ValidatePattern('\A[0-9a-fA-F]{64}\z')][string]$ExpectedSignedCompanionExeSha256,
    [Parameter(Mandatory)][string]$MilepostRoot,
    [Parameter(Mandatory)][ValidatePattern('\A[0-9a-f]{40}\z')][string]$MilepostSourceId,
    [Parameter(Mandatory)][ValidatePattern('\A[0-9a-f]{64}\z')][string]$InventorySha256,
    [Parameter(Mandatory)][string]$InputDirectory,
    [Parameter(Mandatory)][hashtable]$PayloadSha256,
    [Parameter(Mandatory)][string]$RustDeskInstaller,
    [Parameter(Mandatory)][string]$WixExe,
    [Parameter(Mandatory)][string]$UtilExtension,
    [Parameter(Mandatory)][string]$OutputParent,
    # Together, for the private pilot that also carries the programs for the Windows screen: the folder `console` of the native
    # build, the same two programs signed next to their manifest and its signed catalog, and their five approved digests.
    [string]$UnsignedConsoleDirectory,
    [string]$SignedConsoleDirectory,
    [hashtable]$ConsoleSha256
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Get-CoreLocalPath([string]$Path, [switch]$Directory) {
    if ($Path -notmatch '\A[A-Za-z]:[\\/]' -or $Path.Substring(2) -match '[:*?\x00-\x1f]' -or
        ($Path.Substring(3).TrimEnd('\', '/') -split '[\\/]') -match '[. ]$') {
        throw 'Use absolute fixed-drive paths without traversal or alternate file syntax.'
    }
    $full = [IO.Path]::GetFullPath($Path)
    if (([IO.DriveInfo]::new([IO.Path]::GetPathRoot($full))).DriveType -ne [IO.DriveType]::Fixed) {
        throw 'Core candidate inputs and output must be on fixed local drives.'
    }
    $item = Get-Item -LiteralPath $full -Force
    if (($item -is [IO.DirectoryInfo]) -ne $Directory.IsPresent -or $item.LinkType -eq 'HardLink') {
        throw 'An unexpected directory or hard link was supplied.'
    }
    for ($ancestor = $item; $null -ne $ancestor;) {
        if ($ancestor.Attributes -band ([IO.FileAttributes]::ReparsePoint -bor [IO.FileAttributes]::Device)) {
            throw 'Core candidate paths must not traverse reparse points or devices.'
        }
        $ancestor = if ($ancestor -is [IO.DirectoryInfo]) { $ancestor.Parent } else { $ancestor.Directory }
    }
    return $item.FullName
}

function Test-CoreWithin([string]$Path, [string]$Root) {
    return $Path -ieq $Root -or $Path.StartsWith($Root.TrimEnd('\') + '\', [StringComparison]::OrdinalIgnoreCase)
}

function Invoke-CoreGit([string]$Root, [string[]]$Arguments) {
    $result = & git.exe --no-optional-locks -c core.fsmonitor=false -C $Root @Arguments
    if ($LASTEXITCODE -ne 0) { throw 'Git could not verify the Milepost checkout.' }
    return $result
}

function Assert-CoreSource([string]$Root, [string]$SourceId) {
    $top = @(Invoke-CoreGit $Root @('rev-parse', '--show-toplevel'))
    $head = @(Invoke-CoreGit $Root @('rev-parse', 'HEAD'))
    if ($top.Count -ne 1 -or (Get-CoreLocalPath $top[0] -Directory) -ine $Root -or
        $head.Count -ne 1 -or $head[0] -cne $SourceId) {
        throw 'Milepost must be the exact reviewed source checkout.'
    }
    if (@(Invoke-CoreGit $Root @('status', '--porcelain=v1', '--untracked-files=all', '--ignore-submodules=none')).Count -ne 0 -or
        @(Invoke-CoreGit $Root @('ls-files', '-v') | Where-Object { $_ -cmatch '^[a-zS] ' }).Count -ne 0) {
        throw 'Milepost must be clean with every tracked path subject to verification.'
    }
}

function Assert-CoreInventory([string]$Root, [string]$Expected) {
    if ((Get-MpPackageSourceHash $Root) -cne $Expected) {
        throw 'The on-disk Milepost source inventory differs from the approved hash.'
    }
}

function Get-CoreVersion([string]$Project) {
    $xml = New-Object Xml.XmlDocument
    $xml.XmlResolver = $null
    $xml.Load($Project)
    $values = @($xml.SelectNodes('/Project/PropertyGroup/Version'))
    if ($values.Count -ne 1 -or $values[0].InnerText -cnotmatch '\A(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,4})\z' -or
        [int]$Matches[1] -gt 255 -or [int]$Matches[2] -gt 255 -or [int]$Matches[3] -gt 65535) {
        throw 'The reviewed project must supply exactly one canonical installer version.'
    }
    return [string]$values[0].InnerText
}

function Assert-CoreExeVersion([string]$Path, [string]$Version, [string]$SourceId) {
    $actual = (Get-Item -LiteralPath $Path).VersionInfo
    if ($actual.FileVersion -cne ($Version + '.0') -or $actual.ProductVersion -cne ($Version + '+' + $SourceId)) {
        throw 'An executable does not have the reviewed Milepost version and source suffix.'
    }
}

function Assert-CoreWixDefaults([string]$Path, [string]$Version, [string]$Placeholder) {
    $text = [IO.File]::ReadAllText($Path)
    if ($text -cnotmatch ('(?m)^[ \t]*<\?define EnrollDefault = "' + [regex]::Escape($Placeholder) + '" \?>[ \t\r]*$') -or
        $text -cnotmatch ('(?m)^[ \t]*<\?define AgentVersion = "' + [regex]::Escape($Version) + '" \?>[ \t\r]*$')) {
        throw 'The unchanged WiX source must declare the reviewed version and exact enrollment placeholder.'
    }
}

function Get-CoreBuildInputs([string]$InputRoot, [hashtable]$Pins) {
    $layout = [ordered]@{
        EightWestAgentExe = 'EightWestAgent.exe'
        SharpSnmpLibDll = 'SharpSnmpLib.dll'
        WestyDesktopExe = 'Westy\WestyDesktop.exe'
        WestyDesktopConfig = 'Westy\WestyDesktop.exe.config'
        WestyWebViewCore = 'Westy\Microsoft.Web.WebView2.Core.dll'
        WestyWebViewForms = 'Westy\Microsoft.Web.WebView2.WinForms.dll'
        WestyWebViewLoader = 'Westy\WebView2Loader.dll'
    }
    if (Compare-Object -CaseSensitive @($layout.Keys) @($Pins.Keys)) {
        throw 'Supply the seven independently approved core input hashes by exact MSI File ID.'
    }
    $items = [ordered]@{}
    foreach ($key in $layout.Keys) {
        if ($Pins[$key] -isnot [string] -or $Pins[$key] -notmatch '\A[a-fA-F0-9]{64}\z') {
            throw "A core input hash pin is malformed for $key."
        }
        $items[$key] = [pscustomobject]@{
            Path = Get-CoreLocalPath (Join-Path $InputRoot $layout[$key])
            Hash = $Pins[$key].ToLowerInvariant()
        }
    }
    return $items
}

function Open-CoreInput([string]$Path) {
    $resolved = Get-CoreLocalPath $Path
    $stream = [IO.File]::Open($resolved, 'Open', 'Read', 'Read')
    try {
        [Frontera.Packaging.NativeReview]::RequireLocalFileIdentity($stream, $resolved)
        if ($stream.Length -le 0) { throw 'A core candidate input is empty.' }
        return $stream
    } catch {
        $stream.Dispose()
        throw
    }
}

function Get-CoreHash([IO.FileStream]$Stream) {
    $Stream.Position = 0
    return (Get-FileHash -InputStream $Stream -Algorithm SHA256).Hash.ToLowerInvariant()
}

function Copy-CoreInput([IO.FileStream]$InputFile, [string]$Destination, [string]$Expected) {
    if ((Get-CoreHash $InputFile) -cne $Expected) { throw 'A locked core input differs from its approved hash.' }
    $dest = [IO.File]::Open($Destination, 'CreateNew', 'Write', 'None')
    try {
        [Frontera.Packaging.NativeReview]::RequireLocalFileIdentity($dest, $Destination)
        $InputFile.Position = 0
        $InputFile.CopyTo($dest)
    } finally {
        $dest.Dispose()
    }
    $copy = Open-CoreInput $Destination
    try {
        if ((Get-CoreHash $copy) -cne $Expected) { throw 'A staged core input differs from its approved hash.' }
        return [pscustomobject]@{ Path = $Destination; Hash = $Expected; Length = $copy.Length }
    } finally {
        $copy.Dispose()
    }
}

function Set-CorePrivateDirectory([string]$Path) {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    try {
        $owner = $identity.User
        $acl = [Security.AccessControl.DirectorySecurity]::new()
        $acl.SetOwner($owner)
        $acl.SetAccessRuleProtection($true, $false)
        $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($owner, 'FullControl',
            'ContainerInherit, ObjectInherit', 'None', 'Allow'))
        [IO.Directory]::SetAccessControl($Path, $acl)
    } finally {
        $identity.Dispose()
    }
}

function Remove-CoreScratch([string]$Path, [string]$Root, [string]$Keep) {
    $directory = Get-CoreLocalPath $Path -Directory
    if ($directory -ine $Path -or !(Test-CoreWithin $directory $Root)) { throw 'Unexpected core scratch path.' }
    foreach ($entry in Get-ChildItem -LiteralPath $directory -Force) {
        if ($entry.FullName -ieq $Keep) { continue }
        if ($entry -is [IO.DirectoryInfo]) { Remove-CoreScratch $entry.FullName $Root '' }
        else {
            $file = Get-CoreLocalPath $entry.FullName
            if (!(Test-CoreWithin $file $Root)) { throw 'Unexpected core scratch file.' }
            [IO.File]::Delete($file)
        }
    }
    if (!$Keep) { [IO.Directory]::Delete($directory, $false) }
}


function Assert-CoreMsiUnsigned([string]$Path) {
    $signature = Get-AuthenticodeSignature -LiteralPath $Path
    if ($signature.Status -ne 'NotSigned' -or $null -ne $signature.SignerCertificate) {
        throw 'Only an unsigned Core MSI candidate can be produced.'
    }
}

function Assert-CoreCabinet([string]$Cabinet, [System.Collections.IDictionary]$Members) {
    $bytes = [IO.File]::ReadAllBytes($Cabinet)
    if ($bytes.Length -lt 36 -or [BitConverter]::ToUInt32($bytes, 0) -ne 0x4643534D -or
        [BitConverter]::ToUInt32($bytes, 8) -ne $bytes.Length -or [BitConverter]::ToUInt16($bytes, 30) -ne 0 -or
        [BitConverter]::ToUInt16($bytes, 28) -ne $Members.Count) {
        throw 'Expected a single inline cabinet with the exact Core file count.'
    }
    $cursor = [int][BitConverter]::ToUInt32($bytes, 16)
    $folders = [BitConverter]::ToUInt16($bytes, 26)
    if ($folders -lt 1 -or $cursor -ne 36 + 8 * $folders) { throw 'Invalid cabinet directory.' }
    $seen = @()
    for ($i = 0; $i -lt $Members.Count; $i++) {
        if ($cursor -gt $bytes.Length - 17 -or [BitConverter]::ToUInt16($bytes, $cursor + 8) -ge $folders) {
            throw 'Invalid inline cabinet member.'
        }
        $start = $cursor + 16
        $end = [Array]::IndexOf($bytes, [byte]0, $start, [Math]::Min(80, $bytes.Length - $start))
        if ($end -le $start) { throw 'Invalid inline cabinet file name.' }
        $name = [Text.Encoding]::ASCII.GetString($bytes, $start, $end - $start)
        if ($Members.Keys -cnotcontains $name -or $seen -ccontains $name -or
            [BitConverter]::ToUInt32($bytes, $cursor) -ne $Members[$name].Length) {
            throw 'The inline cabinet file inventory differs from the reviewed payload.'
        }
        $seen += $name
        $cursor = $end + 1
    }
}

function Assert-CoreUnsignedStreamNames([string[]]$Actual) {
    $expected = @('core.cab', 'Binary.CompanionUpdateHelper', 'Icon.WestyDesktop.exe',
        'Binary.Wix4UtilCA_X64', ([string][char]5 + 'SummaryInformation'))
    if ($Actual.Count -ne $expected.Count -or (Compare-Object -CaseSensitive $Actual $expected)) {
        throw 'Unsigned Core MSI must have exactly the five approved streams.'
    }
}

function Assert-CoreEmbeddedPe([string]$IconPath, [string]$UtilPath, [string]$SignedCompanionHash) {
    # The x64 custom-action resource from the reviewed WiX Util 5.0.2 toolchain.
    $wix502UtilCaSha256 = '7aacd4c18710e9bc4ff2034895a0a0c8f80f21809fb177d520e93f7688216e6d'
    $icon = Open-CoreInput $IconPath
    try {
        if ((Get-CoreHash $icon) -cne $SignedCompanionHash) {
            throw 'The embedded Westy icon stream differs from the verified signed Companion.'
        }
    } finally { $icon.Dispose() }
    $util = Open-CoreInput $UtilPath
    try {
        if ((Get-CoreHash $util) -cne $wix502UtilCaSha256) {
            throw 'The embedded Util custom action differs from the reviewed WiX 5.0.2 x64 binary.'
        }
    } finally { $util.Dispose() }
}

function Assert-CoreMedia([string]$Msi, $Spec, [System.Collections.IDictionary]$Members, [string]$Work) {
    # An older Milepost source, as the way back has it, does not know the pilot's switch.
    $pilot = if ($Spec.UnsignedConsole) { @{ FronteraConsole = $true } } else { @{} }
    $proof = Test-MilepostMsi -Path $Msi -Version $Spec.MsiVersion @pilot
    $features = ConvertFrom-Json $proof.Seal.MP_PACKAGE_FEATURES
    $versions = ConvertFrom-Json $proof.Seal.MP_PACKAGE_VERSIONS
    if ($proof.Seal.MP_PACKAGE_SOURCE -cne $Spec.SourceId -or $features.source_inventory_sha256 -cne $Spec.Inventory -or
        $features.agent_exe_sha256 -cne $Spec.SignedAgentHash -or $features.companion_exe_sha256 -cne $Spec.SignedCompanionHash -or
        $versions.agent -cne $Spec.AgentVersion -or $versions.companion -cne $Spec.CompanionVersion -or
        $versions.msi -cne $Spec.MsiVersion) {
        throw 'Core MSI seal differs from the approved source or signed payload.'
    }
    $cabinet = Join-Path $Work 'core.cab'
    $icon = Join-Path $Work 'companion-icon.pe'
    $util = Join-Path $Work 'wix-util.pe'
    $installer = $null
    $database = $null
    try {
        $installer = New-Object -ComObject WindowsInstaller.Installer
        $database = $installer.OpenDatabase($Msi, 0)
        $names = @(Get-MpMsiRows $database 'SELECT `Name` FROM `_Streams`' | ForEach-Object { $_.Values[0] })
        Assert-CoreUnsignedStreamNames $names
        $key = Get-MpMsiScalar $database 'SELECT `Value` FROM `Property` WHERE `Property`=''ENROLLKEY'''
        $tokens = @(Get-MpMsiRows $database 'SELECT `Value` FROM `Property` WHERE `Property`=''ENROLLTOKEN''')
        if ($key -cne $Spec.Placeholder -or $tokens.Count -gt 1 -or ($tokens.Count -eq 1 -and $tokens[0].Values[0])) {
            throw 'The Core MSI must carry only the original enrollment placeholder.'
        }
        Write-MpMsiStream -Database $database -Query 'SELECT `Data` FROM `_Streams` WHERE `Name`=''core.cab''' -Destination $cabinet
        Write-MpMsiStream -Database $database -Query 'SELECT `Data` FROM `Icon` WHERE `Name`=''WestyDesktop.exe''' -Destination $icon
        Write-MpMsiStream -Database $database -Query 'SELECT `Data` FROM `Binary` WHERE `Name`=''Wix4UtilCA_X64''' -Destination $util
    } finally {
        foreach ($item in @($database, $installer)) {
            if ($null -ne $item) { [void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($item) }
        }
    }
    Assert-CoreEmbeddedPe $icon $util $Spec.SignedCompanionHash
    Assert-CoreCabinet $cabinet $Members
    $expand = Join-Path ([Environment]::SystemDirectory) 'expand.exe'
    foreach ($name in $Members.Keys) {
        & $expand "-F:$name" $cabinet $Work | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "Could not read the exact cabinet member $name." }
        $member = Open-CoreInput (Join-Path $Work $name)
        try {
            if ((Get-CoreHash $member) -cne $Members[$name].Hash) {
                throw "Cabinet member $name differs from the staged payload."
            }
        } finally { $member.Dispose() }
    }
}

function Assert-CoreSignedSet($Receipt, $Spec) {
    if ($Receipt.status -cne 'signed-executable-set-verified-offline' -or
        $Receipt.frontera_availability_marker_verified -ne $true -or
        $Receipt.reviewed_source_id -cne $Spec.HelperSource -or $Receipt.review_manifest_sha256 -cne $Spec.HelperManifest -or
        $Receipt.signed_exe_sha256 -cne $Spec.HelperHash -or
        $Receipt.milepost_unsigned_exe_sha256 -cne $Spec.Inputs['EightWestAgentExe'].Hash -or
        $Receipt.westy_desktop_unsigned_exe_sha256 -cne $Spec.Inputs['WestyDesktopExe'].Hash -or
        $Receipt.milepost_signed_exe_sha256 -cne $Spec.SignedAgentHash -or
        $Receipt.westy_desktop_signed_exe_sha256 -cne $Spec.SignedCompanionHash) {
        throw 'The offline signed-set verification is not bound to these approved inputs.'
    }
}

function New-CoreCandidate($Receipt, $Spec, $Console) {
    Assert-CoreSignedSet $Receipt $Spec
    $files = [ordered]@{}
    $scratch = Join-Path $Spec.Parent ('.frontera-core-build-' + [guid]::NewGuid().ToString('N'))
    $created = $false
    $previousTemp = $env:TEMP
    $previousTmp = $env:TMP
    $failure = $null
    $result = $null
    try {
        foreach ($key in $Spec.Inputs.Keys) {
            $files[$key] = Open-CoreInput $Spec.Inputs[$key].Path
            if ((Get-CoreHash $files[$key]) -cne $Spec.Inputs[$key].Hash) { throw "Core input hash differs for $key." }
        }
        $files['SignedAgent'] = Open-CoreInput $Spec.SignedAgent
        $files['SignedCompanion'] = Open-CoreInput $Spec.SignedCompanion
        Assert-CoreExeVersion $files['EightWestAgentExe'].Name $Spec.AgentVersion $Spec.SourceId
        Assert-CoreExeVersion $files['WestyDesktopExe'].Name $Spec.CompanionVersion $Spec.SourceId
        Assert-CoreExeVersion $files['SignedAgent'].Name $Spec.AgentVersion $Spec.SourceId
        Assert-CoreExeVersion $files['SignedCompanion'].Name $Spec.CompanionVersion $Spec.SourceId
        $files['InstallerSource'] = Open-CoreInput $Spec.Wxs
        $files['RustDeskSetup'] = Open-CoreInput $Spec.RustDesk
        foreach ($key in $Spec.Notices.Keys) { $files[$key] = Open-CoreInput $Spec.Notices[$key] }

        [Frontera.Packaging.NativeReview]::CreateNewDirectory($scratch)
        $created = $true
        $null = Get-CoreLocalPath $scratch -Directory
        Set-CorePrivateDirectory $scratch
        foreach ($dir in @('agent', 'agent/installer', 'agent/bin', 'agent/bin/Westy', 'agent/bin/Westy/runtimes',
            'agent/bin/Westy/runtimes/win-x64', 'agent/bin/Westy/runtimes/win-x64/native',
            'agent/EndpointRuntime', 'agent/EndpointRuntime/upstream', 'agent/CuaRuntime', 'agent/CuaRuntime/upstream',
            'intermediate', 'temp', 'audit', 'publish')) {
            [Frontera.Packaging.NativeReview]::CreateNewDirectory((Join-Path $scratch $dir))
        }
        $publish = Join-Path $scratch 'publish'
        Set-CorePrivateDirectory $publish
        $privateTemp = Join-Path $scratch 'temp'
        $env:TEMP = $privateTemp
        $env:TMP = $privateTemp

        $bin = Join-Path $scratch 'agent/bin'
        $inst = Join-Path $scratch 'agent/installer'
        $westy = Join-Path $bin 'Westy'
        $wxs = Join-Path $inst 'Product.wxs'
        $null = Copy-CoreInput $files['InstallerSource'] $wxs (Get-CoreHash $files['InstallerSource'])
        Assert-CoreWixDefaults $wxs $Spec.MsiVersion $Spec.Placeholder
        $members = [ordered]@{
            EightWestAgentExe = Copy-CoreInput $files['SignedAgent'] (Join-Path $bin 'EightWestAgent.exe') $Spec.SignedAgentHash
            WestyDesktopExe = Copy-CoreInput $files['SignedCompanion'] (Join-Path $westy 'WestyDesktop.exe') $Spec.SignedCompanionHash
            RustDeskSetup = Copy-CoreInput $files['RustDeskSetup'] (Join-Path $inst 'rustdesk-setup.exe') $Spec.RustDeskPin
        }
        $dependencies = [ordered]@{
            SharpSnmpLibDll = 'SharpSnmpLib.dll'
            WestyDesktopConfig = 'Westy/WestyDesktop.exe.config'
            WestyWebViewCore = 'Westy/Microsoft.Web.WebView2.Core.dll'
            WestyWebViewForms = 'Westy/Microsoft.Web.WebView2.WinForms.dll'
            WestyWebViewLoader = 'Westy/runtimes/win-x64/native/WebView2Loader.dll'
        }
        foreach ($key in $dependencies.Keys) {
            $members[$key] = Copy-CoreInput $files[$key] (Join-Path $bin $dependencies[$key]) $Spec.Inputs[$key].Hash
        }
        foreach ($key in $Spec.Notices.Keys) {
            $members[$key] = Copy-CoreInput $files[$key] (Join-Path $scratch $Spec.NoticePaths[$key]) (Get-CoreHash $files[$key])
        }
        $consoleDefine = @()
        $sizeLimit = 30000000
        if ($Console) {
            $consoleBin = Join-Path $bin 'console'
            [Frontera.Packaging.NativeReview]::CreateNewDirectory($consoleBin)
            foreach ($entry in @('FronteraPeerExe', 'Frontera.Peer.exe'), @('FronteraConsoleExe', 'Frontera.Console.exe'),
                @('FronteraConsoleManifest', 'frontera-console.json'), @('FronteraConsoleCatalog', 'frontera-console.cat'),
                @('FronteraSodiumLicense', 'libsodium-LICENSE.txt'), @('FronteraRtcNotices', 'Frontera-RTC-NOTICES.txt')) {
                $members[$entry[0]] = Copy-CoreInput $Console[$entry[1]] (Join-Path $consoleBin $entry[1]) (Get-CoreHash $Console[$entry[1]])
            }
            $helperVersion = [Diagnostics.FileVersionInfo]::GetVersionInfo($members['FronteraConsoleExe'].Path).ProductVersion
            Assert-MpFronteraVersion $Spec.AgentVersion $Spec.CompanionVersion $helperVersion $true
            $consoleDefine = @('-d', "FronteraConsoleBin=$consoleBin")
        }
        Assert-MpSharpSnmpPublisher $members['SharpSnmpLibDll'].Path
        $null = & $Spec.RustDeskVerifier -Path $members['RustDeskSetup'].Path -ExpectedSha256 $Spec.RustDeskPin

        $wix = $Spec.Wix
        $wixVersion = @(& $wix --version)
        if ($LASTEXITCODE -ne 0 -or $wixVersion.Count -ne 1 -or $wixVersion[0] -cnotmatch '\A5\.0\.2(?:\+[0-9a-fA-F]+)?\z') {
            throw 'Core candidate packaging requires the local WiX 5.0.2 executable.'
        }
        $msiName = 'agent-template-core.msi'
        $msi = Join-Path $scratch $msiName
        Push-Location -LiteralPath $scratch
        try {
            # Preserve the production binder layout and definitions; use the explicit local Util extension.
            & $wix build -arch x64 $wxs -ext $Spec.Util '-d' "EnrollDefault=$($Spec.Placeholder)" '-d' "AgentVersion=$($Spec.MsiVersion)" `
                '-d' "WestyBin=$westy" @consoleDefine -b $bin -b $inst -intermediatefolder (Join-Path $scratch 'intermediate') -pdbtype none -o $msi | Out-Null
            if ($LASTEXITCODE -ne 0) { throw 'Core candidate WiX build failed.' }
        } finally {
            Pop-Location
        }
        if ((Get-Item -LiteralPath $msi).Length -ge $sizeLimit) { throw 'Core MSI exceeds the reviewed size limit.' }
        Assert-CoreMsiUnsigned $msi
        . $Spec.Validator -MsiPath $msi
        $null = Set-MpCoreSeal -MsiPath $msi -AgentExe $members['EightWestAgentExe'].Path -CompanionExe $members['WestyDesktopExe'].Path `
            -SourceCommit $Spec.SourceId -InventoryHash $Spec.Inventory
        Assert-CoreMedia $msi $Spec $members (Join-Path $scratch 'audit')
        Assert-CoreMsiUnsigned $msi
        Assert-CoreSource $Spec.MilepostRoot $Spec.SourceId
        Assert-CoreInventory $Spec.MilepostRoot $Spec.Inventory

        $msiStream = Open-CoreInput $msi
        try { $built = Copy-CoreInput $msiStream (Join-Path $publish $msiName) (Get-CoreHash $msiStream) }
        finally { $msiStream.Dispose() }
        Remove-CoreScratch $scratch $scratch $publish
        [IO.Directory]::Move($publish, $Spec.Destination)
        $result = [pscustomobject]@{
            status = 'unsigned-core-msi-candidate-built-offline'
            msi_path = Join-Path $Spec.Destination $msiName
            msi_sha256 = $built.Hash
            bytes = $built.Length
            payload_count = $members.Count
            milepost_source_id = $Spec.SourceId
            inventory_sha256 = $Spec.Inventory
            product_version = $Spec.MsiVersion
            console_candidate_sha256 = if ($Console) { $members['FronteraConsoleManifest'].Hash } else { $null }
            companion_version = $Spec.CompanionVersion
            unsigned = $true
            not_for_distribution = $true
            requires_msi_signature = $true
        }
    } catch {
        $failure = $_
    } finally {
        $env:TEMP = $previousTemp
        $env:TMP = $previousTmp
        foreach ($stream in $files.Values) { $stream.Dispose() }
        if ($created) {
            try { Remove-CoreScratch $scratch $scratch '' }
            catch {
                if (!$failure) { $failure = $_ } else { Write-Warning 'Core scratch cleanup also failed.' }
            }
        }
    }
    if ($failure) { throw $failure }
    return $result
}


if (@(@($UnsignedConsoleDirectory, $SignedConsoleDirectory, $ConsoleSha256) | Where-Object { $_ }).Count -notin 0, 3) {
    throw 'Supply both console folders and their digests together, or none of them.'
}
$mpRoot = Get-CoreLocalPath $MilepostRoot -Directory
$nativeRoot = Get-CoreLocalPath ([IO.Directory]::GetParent($PSScriptRoot).Parent.FullName) -Directory
$inputRoot = Get-CoreLocalPath $InputDirectory -Directory
$parent = Get-CoreLocalPath $OutputParent -Directory
$reviewRoot = Get-CoreLocalPath $ReviewDirectory -Directory
$signedRoot = Get-CoreLocalPath $SignedDirectory -Directory
$agentUnsigned = Get-CoreLocalPath $UnsignedAgentExecutable
$agentSigned = Get-CoreLocalPath $SignedAgentExecutable
$companionUnsigned = Get-CoreLocalPath $UnsignedCompanionExecutable
$companionSigned = Get-CoreLocalPath $SignedCompanionExecutable
$rustDesk = Get-CoreLocalPath $RustDeskInstaller
$consoleRoots = @(@($UnsignedConsoleDirectory, $SignedConsoleDirectory) | Where-Object { $_ } | ForEach-Object { Get-CoreLocalPath $_ -Directory })
$wix = Get-CoreLocalPath $WixExe
$util = Get-CoreLocalPath $UtilExtension

if ($MilepostSourceId -cnotmatch '\A[0-9a-f]{40}\z' -or $InventorySha256 -cnotmatch '\A[0-9a-f]{64}\z') {
    throw 'Supply the independently approved lowercase Milepost source and inventory hash.'
}
foreach ($protected in @($mpRoot, $nativeRoot, $inputRoot, $reviewRoot, $signedRoot) + $consoleRoots + @(
    [IO.Path]::GetDirectoryName($agentSigned), [IO.Path]::GetDirectoryName($companionSigned),
    [IO.Path]::GetDirectoryName($rustDesk), [IO.Path]::GetDirectoryName($wix), [IO.Path]::GetDirectoryName($util))) {
    if (Test-CoreWithin $parent $protected) { throw 'The output parent must be outside the source and input trees.' }
}
if ([IO.Path]::GetFileName($wix) -ine 'wix.exe' -or [IO.Path]::GetFileName($util) -ine 'WixToolset.Util.wixext.dll' -or
    (Get-Item -LiteralPath $util).VersionInfo.FileVersion -cne '5.0.2.0') {
    throw 'Supply the trusted local WiX 5.0.2 executable and matching Util extension.'
}
$destination = Join-Path $parent ('frontera-core-unsigned-' + $MilepostSourceId)
if (Test-Path -LiteralPath $destination) { throw 'The unsigned Core candidate output already exists.' }

Assert-CoreSource $mpRoot $MilepostSourceId
$mpCore = Get-CoreLocalPath (Join-Path $mpRoot 'agent/installer/CorePackage.ps1')
. $mpCore
Assert-CoreInventory $mpRoot $InventorySha256
$inputs = Get-CoreBuildInputs $inputRoot $PayloadSha256
if ($inputs['EightWestAgentExe'].Path -ine $agentUnsigned -or $inputs['WestyDesktopExe'].Path -ine $companionUnsigned -or
    $inputs['EightWestAgentExe'].Hash -cne $ExpectedUnsignedAgentExeSha256.ToLowerInvariant() -or
    $inputs['WestyDesktopExe'].Hash -cne $ExpectedUnsignedCompanionExeSha256.ToLowerInvariant()) {
    throw 'The signed set must derive from the exact approved unsigned Core input files.'
}
$manifestPath = Get-CoreLocalPath (Join-Path $mpRoot 'agent/signing/signing-manifest.json')
$manifest = Get-Content -LiteralPath $manifestPath -Raw | ConvertFrom-Json
$rustDeskPins = @($manifest.artifacts | Where-Object { $_.logicalName -ceq 'rustdesk-bundled-installer' })
if ($rustDeskPins.Count -ne 1 -or $rustDeskPins[0].pinnedSha256 -notmatch '\A[a-fA-F0-9]{64}\z' -or
    $rustDeskPins[0].neverResign -ne $true) {
    throw 'The unchanged RustDesk vendor pin is missing or invalid.'
}
$agentProject = Get-CoreLocalPath (Join-Path $mpRoot 'agent/EightWestAgent/EightWestAgent.csproj')
$companionProject = Get-CoreLocalPath (Join-Path $mpRoot 'agent/WestyDesktop/WestyDesktop.csproj')
$agentVersion = Get-CoreVersion $agentProject
$companionVersion = Get-CoreVersion $companionProject
if ($agentVersion -eq '1.40.0' -and !$consoleRoots.Count) { throw 'The forward build requires the complete console set.' }
if ($agentVersion -eq '1.40.1' -and ($companionVersion -cne '0.1.44' -or $consoleRoots.Count)) {
    throw 'Recovery must use the matching pre-console set.'
}
$noticePaths = [ordered]@{
    CodexRuntimeLicense = 'agent/EndpointRuntime/upstream/LICENSE'
    CodexRuntimeNotice = 'agent/EndpointRuntime/upstream/NOTICE'
    CuaRuntimeLicense = 'agent/CuaRuntime/upstream/CUA-LICENSE.txt'
    CuaRuntimeNotice = 'agent/CuaRuntime/upstream/CUA-NOTICE.txt'
}
$notices = [ordered]@{}
foreach ($key in $noticePaths.Keys) { $notices[$key] = Get-CoreLocalPath (Join-Path $mpRoot $noticePaths[$key]) }

$coreSpec = [pscustomobject]@{
    MilepostRoot = $mpRoot; SourceId = $MilepostSourceId; Inventory = $InventorySha256
    AgentVersion = $agentVersion; MsiVersion = "$agentVersion.0"; CompanionVersion = $companionVersion
    Parent = $parent; Destination = $destination; Wix = $wix; Util = $util; Inputs = $inputs
    Notices = $notices; NoticePaths = $noticePaths; RustDesk = $rustDesk
    SignedAgent = $agentSigned; SignedAgentHash = $ExpectedSignedAgentExeSha256.ToLowerInvariant()
    SignedCompanion = $companionSigned; SignedCompanionHash = $ExpectedSignedCompanionExeSha256.ToLowerInvariant()
    HelperSource = $ReviewedSourceId; HelperHash = $ExpectedSignedExeSha256.ToLowerInvariant()
    HelperManifest = $ExpectedReviewManifestSha256.ToLowerInvariant()
    Wxs = Get-CoreLocalPath (Join-Path $mpRoot 'agent/installer/Product.wxs')
    Validator = Get-CoreLocalPath (Join-Path $mpRoot 'agent/Test-MilepostMsi.ps1')
    RustDeskVerifier = Get-CoreLocalPath (Join-Path $mpRoot 'agent/Test-RustDeskInstaller.ps1')
    RustDeskPin = $rustDeskPins[0].pinnedSha256.ToLowerInvariant()
    UnsignedConsole = if ($consoleRoots.Count) { $consoleRoots[0] } else { $null }
    SignedConsole = if ($consoleRoots.Count) { $consoleRoots[1] } else { $null }
    ConsolePins = $ConsoleSha256
    Placeholder = '8WESTIT-ENROLLKEY-PLACEHOLDER-' + ('0' * 34)
}
$verify = @{
    VerifySet = $true
    ReviewDirectory = $reviewRoot; SignedDirectory = $signedRoot; ReviewedSourceId = $ReviewedSourceId
    ExpectedReviewManifestSha256 = $ExpectedReviewManifestSha256; ExpectedSignedExeSha256 = $ExpectedSignedExeSha256
    UnsignedAgentExecutable = $agentUnsigned; SignedAgentExecutable = $agentSigned
    ExpectedUnsignedAgentExeSha256 = $ExpectedUnsignedAgentExeSha256; ExpectedSignedAgentExeSha256 = $ExpectedSignedAgentExeSha256
    UnsignedCompanionExecutable = $companionUnsigned; SignedCompanionExecutable = $companionSigned
    ExpectedUnsignedCompanionExeSha256 = $ExpectedUnsignedCompanionExeSha256
    ExpectedSignedCompanionExeSha256 = $ExpectedSignedCompanionExeSha256
    WithLockedPayload = {
        param($verifiedSet)
        # The verifier also holds both signed Milepost executables read-only for this callback.
        if (!$coreSpec.UnsignedConsole) { return New-CoreCandidate $verifiedSet $coreSpec }
        . (Join-Path $PSScriptRoot 'FronteraConsoleSet.ps1')
        Invoke-WithConsoleSet $coreSpec.UnsignedConsole $coreSpec.SignedConsole $coreSpec.ConsolePins $coreSpec.SignedAgentHash `
            $verifiedSet.publisher_leaf_der_sha256 { param($agent, $peer, $helper) Get-MpFronteraConsoleManifest $agent $peer $helper } {
            param($console)
            New-CoreCandidate $verifiedSet $coreSpec $console
        }
    }
}
& (Join-Path $PSScriptRoot 'FronteraNativeReview.ps1') @verify
