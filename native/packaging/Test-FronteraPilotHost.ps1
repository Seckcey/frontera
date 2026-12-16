#Requires -Version 5.1
[CmdletBinding(DefaultParameterSetName = 'Inventory', PositionalBinding = $false)]
param(
    [Parameter(Mandatory, ParameterSetName = 'Inventory')][switch]$Inventory,
    [Parameter(Mandatory, ParameterSetName = 'Verify')][switch]$Verify,
    [Parameter(Mandatory, ParameterSetName = 'SupervisedUpgradePreflight')][switch]$SupervisedUpgradePreflight,
    [Parameter(Mandatory, ParameterSetName = 'Verify')]
    [Parameter(Mandatory, ParameterSetName = 'SupervisedUpgradePreflight')]
    [ValidatePattern('\A[0-9a-fA-F]{64}\z')][string]$ExpectedSignedAgentExeSha256,
    [Parameter(Mandatory, ParameterSetName = 'Verify')]
    [Parameter(Mandatory, ParameterSetName = 'SupervisedUpgradePreflight')]
    [ValidatePattern('\A[0-9a-fA-F]{64}\z')][string]$ExpectedSignedCompanionExeSha256,
    [Parameter(Mandatory, ParameterSetName = 'Verify')]
    [Parameter(Mandatory, ParameterSetName = 'SupervisedUpgradePreflight')]
    [ValidatePattern('\A[0-9a-fA-F]{64}\z')][string]$ExpectedSignedHelperExeSha256,
    [Parameter(Mandatory, ParameterSetName = 'Verify')]
    [Parameter(Mandatory, ParameterSetName = 'SupervisedUpgradePreflight')]
    [ValidatePattern('\A[0-9a-fA-F]{64}\z')][string]$ExpectedPublisherLeafDerSha256,
    [Parameter(Mandatory, ParameterSetName = 'Verify')]
    [Parameter(Mandatory, ParameterSetName = 'SupervisedUpgradePreflight')]
    [ValidatePattern('\A(0|[1-9][0-9]{0,4})\.(0|[1-9][0-9]{0,4})\.(0|[1-9][0-9]{0,4})\z')][string]$ExpectedAgentVersion,
    [Parameter(Mandatory, ParameterSetName = 'Verify')]
    [Parameter(Mandatory, ParameterSetName = 'SupervisedUpgradePreflight')]
    [ValidatePattern('\A(0|[1-9][0-9]{0,4})\.(0|[1-9][0-9]{0,4})\.(0|[1-9][0-9]{0,4})\z')][string]$ExpectedCompanionVersion,
    [Parameter(Mandatory, ParameterSetName = 'SupervisedUpgradePreflight')]
    [ValidatePattern('\A\{[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}\}\z')][string]$ExpectedInstalledHelperProductCode,
    [Parameter(Mandatory, ParameterSetName = 'SupervisedUpgradePreflight')]
    [ValidatePattern('\A(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,4})\z')][string]$ExpectedInstalledHelperProductVersion
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Get-PilotInstallRoot {
    $programFiles = [Environment]::GetFolderPath(
        [Environment+SpecialFolder]::ProgramFiles, [Environment+SpecialFolderOption]::DoNotVerify)
    if ($programFiles -cnotmatch '\A[A-Za-z]:\\' -or [IO.Path]::GetFullPath($programFiles) -cne $programFiles -or
        [IO.DriveInfo]::new([IO.Path]::GetPathRoot($programFiles)).DriveType -ne [IO.DriveType]::Fixed) {
        throw 'Invalid machine Program Files location.'
    }
    return [IO.Path]::Combine($programFiles, '8 West IT', 'Agent')
}

function Get-PilotExePaths([string]$Root) {
    return [ordered]@{
        agent = [IO.Path]::Combine($Root, 'EightWestAgent.exe')
        companion = [IO.Path]::Combine($Root, 'Westy', 'WestyDesktop.exe')
        helper = [IO.Path]::Combine($Root, 'Frontera', 'Frontera.exe')
    }
}

function Hold-PilotDirectory([string]$Path, $Held, $Directories) {
    if ($Directories.ContainsKey($Path)) { return }
    $parent = [IO.Path]::GetDirectoryName($Path)
    if ($null -ne $parent) { Hold-PilotDirectory $parent $Held $Directories }
    # Check one component at a time with its parent already held.
    $attributes = [IO.File]::GetAttributes($Path)
    if (!($attributes -band [IO.FileAttributes]::Directory) -or ($attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw 'Unexpected installation directory type.'
    }
    $Held.Add([Frontera.Packaging.PackageAudit]::HoldDirectory($Path))
    $Directories[$Path] = $true
}

function Open-PilotFile([string]$Path, [long]$Limit, $Held, $Directories) {
    Hold-PilotDirectory ([IO.Path]::GetDirectoryName($Path)) $Held $Directories
    $attributes = [IO.File]::GetAttributes($Path)
    if ($attributes -band ([IO.FileAttributes]::Directory -bor [IO.FileAttributes]::ReparsePoint -bor [IO.FileAttributes]::Device)) {
        throw 'Unexpected installation file type.'
    }
    $stream = [IO.File]::Open($Path, 'Open', 'Read', 'Read')
    $Held.Add($stream)
    [Frontera.Packaging.PackageAudit]::RequireOrdinaryFile($stream, $Path)
    if ($stream.Length -le 0 -or $stream.Length -gt $Limit) { throw 'Installation file is outside its size limit.' }
    return $stream
}

function Close-PilotHandles($Held) {
    for ($index = $Held.Count - 1; $index -ge 0; $index--) { $Held[$index].Dispose() }
}

function Read-PilotVersion([IO.FileStream]$File) {
    $info = [Diagnostics.FileVersionInfo]::GetVersionInfo($File.Name)
    [Frontera.Packaging.PackageAudit]::RequireOrdinaryFile($File, $File.Name)
    if ([string]::IsNullOrEmpty($info.FileVersion)) { return $null }
    $version = [version]::new($info.FileMajorPart, $info.FileMinorPart, $info.FileBuildPart, $info.FilePrivatePart)
    if ($info.FileVersion -cne $version.ToString(4) -and
        ($version.Revision -ne 0 -or $info.FileVersion -cne $version.ToString(3))) { return $null }
    return $version
}

function Get-PilotInventory([string]$Root) {
    $held = [Collections.Generic.List[IDisposable]]::new()
    $directories = @{}
    $components = [ordered]@{}
    $paths = Get-PilotExePaths $Root
    try {
        foreach ($role in $paths.Keys) {
            $observation = [ordered]@{ present = $null; version = $null }
            try {
                $file = Open-PilotFile $paths[$role] 32MB $held $directories
                $observation.present = $true
                try {
                    $version = Read-PilotVersion $file
                    if ($null -ne $version) {
                        $observation.version = if ($version.Revision -eq 0) { $version.ToString(3) } else { $version.ToString(4) }
                    }
                } catch { }
            } catch [IO.FileNotFoundException], [IO.DirectoryNotFoundException] {
                $observation.present = $false
            } catch { }
            $components[$role] = $observation
        }
        $uiComplete = $true
        foreach ($name in @('index.html', 'main.js', 'style.css')) {
            try { $null = Open-PilotFile ([IO.Path]::Combine($Root, 'Frontera', 'ui', $name)) 1MB $held $directories }
            catch { $uiComplete = $false; break }
        }
        return [ordered]@{ status = 'inventory'; components = $components; ui_complete = $uiComplete }
    } finally { Close-PilotHandles $held }
}

function Test-PilotEntries([string]$Directory, [string[]]$Names) {
    $count = 0
    foreach ($item in [IO.Directory]::EnumerateFileSystemEntries($Directory)) {
        if ($Names -cnotcontains [IO.Path]::GetFileName($item) -or ++$count -gt $Names.Count) { return $false }
    }
    return $count -eq $Names.Count
}

function Get-PilotFileHash([IO.FileStream]$File) {
    $hash = [Security.Cryptography.SHA256]::Create()
    try {
        $File.Position = 0
        return [BitConverter]::ToString($hash.ComputeHash($File)).Replace('-', '').ToLowerInvariant()
    } finally {
        $File.Position = 0
        $hash.Dispose()
    }
}

function Test-PinnedPilotFiles([string]$Root, $Pins, $Versions, [hashtable]$HelperObservations = $null) {
    $held = [Collections.Generic.List[IDisposable]]::new()
    $directories = @{}
    $files = @{}
    $sidecars = @{}
    $paths = Get-PilotExePaths $Root
    $failure = 'Required installation files are missing, unreadable or unsafe.'
    try {
        foreach ($role in $paths.Keys) { $files[$role] = Open-PilotFile $paths[$role] 32MB $held $directories }
        $helper = [IO.Path]::GetDirectoryName($paths.helper)
        $ui = [IO.Path]::Combine($helper, 'ui')
        foreach ($name in @('index.html', 'main.js', 'style.css')) {
            $sidecars[$name] = Open-PilotFile ([IO.Path]::Combine($ui, $name)) 1MB $held $directories
        }
        $entries = @('Frontera.exe', 'ui')
        $provider = 'BouncyCastle.Cryptography.dll'
        $providerPath = [IO.Path]::Combine($helper, $provider)
        if ([IO.File]::Exists($providerPath)) {
            $sidecars[$provider] = Open-PilotFile $providerPath 5MB $held $directories
            $entries += $provider
        }
        $failure = 'The helper installation layout differs from the reviewed layout.'
        if (!(Test-PilotEntries $helper $entries) -or !(Test-PilotEntries $ui @('index.html', 'main.js', 'style.css'))) {
            throw $failure
        }
        foreach ($role in $paths.Keys) {
            $failure = "The $role executable does not match its SHA-256 pin."
            if ((Get-PilotFileHash $files[$role]) -cne $Pins[$role]) { throw $failure }
        }
        foreach ($role in @('agent', 'companion')) {
            $failure = "The $role version differs from the expected version."
            $version = Read-PilotVersion $files[$role]
            if ($version -ne [version]($Versions[$role] + '.0')) { throw $failure }
        }
        $failure = 'The signed helper image, availability marker or embedded UI did not match.'
        if ($sidecars.ContainsKey($provider)) {
            [Frontera.Packaging.NativeReview]::RequireStaffPayload(
                $files.helper, $sidecars['index.html'], $sidecars['main.js'], $sidecars['style.css'], $sidecars[$provider], $true)
        } else {
            [Frontera.Packaging.NativeReview]::RequireSignedConfiguredEmbeddedUi(
                $files.helper, $sidecars['index.html'], $sidecars['main.js'], $sidecars['style.css'])
        }
        $proof = @{}
        foreach ($role in $paths.Keys) {
            $failure = "The $role signature or timestamp could not be verified offline."
            $proof[$role] = [Frontera.Packaging.NativeReview]::VerifySignatureEvidenceOffline($files[$role], $paths[$role])
        }
        $failure = 'The three executable publisher certificates differ or do not match the expected leaf pin.'
        [Frontera.Packaging.NativeReview]::RequireSamePublisherLeaf($proof.helper, $proof.agent, $proof.companion)
        if ($proof.helper.PublisherLeafDerSha256 -cne $Pins.publisher) { throw $failure }
        $failure = 'An installation path changed during verification.'
        foreach ($role in $paths.Keys) {
            [Frontera.Packaging.NativeReview]::RequireLocalFileIdentity($files[$role], $paths[$role])
            [Frontera.Packaging.PackageAudit]::RequireOrdinaryFile($files[$role], $paths[$role])
        }
        foreach ($file in $sidecars.Values) { [Frontera.Packaging.PackageAudit]::RequireOrdinaryFile($file, $file.Name) }
        if (!(Test-PilotEntries $helper $entries) -or !(Test-PilotEntries $ui @('index.html', 'main.js', 'style.css'))) {
            throw $failure
        }
        if ($null -ne $HelperObservations) {
            $failure = 'The installed helper file identities could not be retained.'
            $HelperObservations['Frontera.exe'] = @{
                identity = [Frontera.Packaging.HelperUpgradeProbe]::FileIdentity($files.helper)
                sha256 = $Pins.helper
            }
            foreach ($name in $sidecars.Keys) {
                $HelperObservations[$name] = @{
                    identity = [Frontera.Packaging.HelperUpgradeProbe]::FileIdentity($sidecars[$name])
                    sha256 = Get-PilotFileHash $sidecars[$name]
                }
            }
        }
        return [ordered]@{
            status = 'pinned-files-verified-offline'
            agent_version = $Versions.agent; companion_version = $Versions.companion
            verified_executables = 3; ui_complete = $true
        }
    } catch {
        return [ordered]@{ status = 'verification-failed'; detail = $failure }
    } finally { Close-PilotHandles $held }
}

function New-PilotUpgradeReceipt([string]$Status, [string]$Reason) {
    return [ordered]@{
        status = $Status
        reason = $Reason
        checked_at_utc = [DateTime]::UtcNow.ToString('o', [Globalization.CultureInfo]::InvariantCulture)
    }
}

function Get-PilotUpgradeState([string]$Helper, [string]$Product, [string]$Version) {
    $state = [Frontera.Packaging.HelperUpgradeProbe]::ReadIdle()
    if ($state -ne [Frontera.Packaging.HelperUpgradeState]::Clear) { return $state }
    $state = [Frontera.Packaging.HelperUpgradeProbe]::ReadPendingOperations($Helper)
    if ($state -ne [Frontera.Packaging.HelperUpgradeState]::Clear) { return $state }
    return [Frontera.Packaging.HelperUpgradeProbe]::ReadRegistration($Product, $Version)
}

function ConvertTo-PilotUpgradeReceipt([Frontera.Packaging.HelperUpgradeState]$State) {
    switch ($State) {
        'HelperRunning' { return New-PilotUpgradeReceipt 'busy' 'helper-running' }
        'InstallerBusy' { return New-PilotUpgradeReceipt 'busy' 'installer-active' }
        'InstallerExecuteMutexPresent' { return New-PilotUpgradeReceipt 'busy' 'installer-execute-mutex-present' }
        'PendingHelperOperation' { return New-PilotUpgradeReceipt 'busy' 'pending-helper-operation' }
        'IdleIndeterminate' { return New-PilotUpgradeReceipt 'indeterminate' 'idle-state-unverified' }
        'PendingIndeterminate' { return New-PilotUpgradeReceipt 'indeterminate' 'pending-file-state-unverified' }
        'RegistrationMismatch' { return New-PilotUpgradeReceipt 'indeterminate' 'installed-product-mismatch' }
        'RegistrationIndeterminate' { return New-PilotUpgradeReceipt 'indeterminate' 'installed-registration-unverified' }
        default { return New-PilotUpgradeReceipt 'indeterminate' 'upgrade-state-unverified' }
    }
}

function ConvertFrom-PilotExclusiveError([Exception]$Failure) {
    $cause = $Failure.GetBaseException()
    if ($cause -is [ComponentModel.Win32Exception] -and $cause.NativeErrorCode -eq 32) {
        return New-PilotUpgradeReceipt 'busy' 'helper-file-sharing-violation'
    }
    return New-PilotUpgradeReceipt 'indeterminate' 'helper-file-unverified'
}

function Test-ExclusivePilotHelperFiles([string]$Helper, [hashtable]$Expected) {
    $held = [Collections.Generic.List[IDisposable]]::new()
    $directories = @{}
    $ui = [IO.Path]::Combine($Helper, 'ui')
    $leaves = @('index.html', 'main.js', 'style.css')
    try {
        $rootFiles = @('Frontera.exe')
        if ($Expected.ContainsKey('BouncyCastle.Cryptography.dll')) { $rootFiles += 'BouncyCastle.Cryptography.dll' }
        # Only directory handles are held across the probes. The baseline file handles are already closed.
        Hold-PilotDirectory $ui $held $directories
        if (!(Test-PilotEntries $Helper ($rootFiles + 'ui')) -or !(Test-PilotEntries $ui $leaves)) {
            return New-PilotUpgradeReceipt 'indeterminate' 'helper-layout-changed'
        }
        foreach ($name in $rootFiles + $leaves) {
            if (!$Expected.ContainsKey($name)) { return New-PilotUpgradeReceipt 'indeterminate' 'helper-proof-unavailable' }
            $directory = if ($rootFiles -ccontains $name) { $Helper } else { $ui }
            $path = [IO.Path]::Combine($directory, $name)
            $limit = if ($name -ceq 'Frontera.exe') { 32MB } elseif ($name -ceq 'BouncyCastle.Cryptography.dll') { 5MB } else { 1MB }
            $file = $null
            try {
                $file = [Frontera.Packaging.HelperUpgradeProbe]::OpenExclusiveRead($path)
                [Frontera.Packaging.PackageAudit]::RequireOrdinaryFile($file, $path)
                if ($file.Length -le 0 -or $file.Length -gt $limit -or
                    [Frontera.Packaging.HelperUpgradeProbe]::FileIdentity($file) -cne $Expected[$name].identity -or
                    (Get-PilotFileHash $file) -cne $Expected[$name].sha256) {
                    return New-PilotUpgradeReceipt 'indeterminate' 'helper-payload-changed'
                }
            } catch {
                return ConvertFrom-PilotExclusiveError $_.Exception
            } finally {
                if ($null -ne $file) { $file.Dispose() }
            }
        }
        if (!(Test-PilotEntries $Helper ($rootFiles + 'ui')) -or !(Test-PilotEntries $ui $leaves)) {
            return New-PilotUpgradeReceipt 'indeterminate' 'helper-layout-changed'
        }
        return $null
    } catch {
        return New-PilotUpgradeReceipt 'indeterminate' 'helper-layout-unverified'
    } finally { Close-PilotHandles $held }
}

function Test-SupervisedPilotUpgrade([string]$Root, $Pins, $Versions, [string]$Product, [string]$Version) {
    $helper = [IO.Path]::Combine($Root, 'Frontera')
    $clear = [Frontera.Packaging.HelperUpgradeState]::Clear
    $before = Get-PilotUpgradeState $helper $Product $Version
    if ($before -ne $clear) { return ConvertTo-PilotUpgradeReceipt $before }

    $observed = @{}
    $baseline = Test-PinnedPilotFiles $Root $Pins $Versions $observed
    if ($baseline.status -cne 'pinned-files-verified-offline') {
        return New-PilotUpgradeReceipt 'indeterminate' 'installed-set-unverified'
    }
    $exclusiveBlocker = Test-ExclusivePilotHelperFiles $helper $observed
    $after = Get-PilotUpgradeState $helper $Product $Version
    if ($null -ne $exclusiveBlocker -and $exclusiveBlocker.status -ceq 'busy') { return $exclusiveBlocker }
    if ($after -ne $clear) { return ConvertTo-PilotUpgradeReceipt $after }
    if ($null -ne $exclusiveBlocker) { return $exclusiveBlocker }
    return New-PilotUpgradeReceipt 'no-blocker-observed' 'clear-at-sample'
}

function Get-PilotLocalServiceState {
    $service = $null
    try {
        Add-Type -AssemblyName System.ServiceProcess
        $service = [System.ServiceProcess.ServiceController]::new('EightWestAgent', '.')
        switch ($service.Status.ToString()) {
            'Running' { return 'running' }
            'Stopped' { return 'stopped' }
            default { return 'unknown' }
        }
    } catch {
        $cause = $_.Exception.GetBaseException()
        if ($cause -is [System.ComponentModel.Win32Exception] -and $cause.NativeErrorCode -eq 1060) { return 'missing' }
        return 'unknown'
    } finally {
        if ($null -ne $service) { $service.Dispose() }
    }
}

try {
    if ($PSVersionTable.PSEdition -cne 'Desktop' -or $PSVersionTable.PSVersion.Major -ne 5 -or
        [Runtime.InteropServices.RuntimeInformation]::ProcessArchitecture -ne 'X64') {
        throw 'Expected x64 Windows PowerShell 5.1.'
    }
    $inspect = $PSCmdlet.ParameterSetName -ceq 'Inventory'
    $supervised = $PSCmdlet.ParameterSetName -ceq 'SupervisedUpgradePreflight'
    if (($inspect -and !$Inventory) -or ($supervised -and !$SupervisedUpgradePreflight) -or
        (!$inspect -and !$supervised -and !$Verify)) { throw 'Select an enabled inspection mode.' }
    $root = Get-PilotInstallRoot
    if (!('Frontera.Packaging.PackageAudit' -as [type])) {
        Add-Type -Path (Join-Path $PSScriptRoot 'FronteraPackageAudit.cs')
    }
    if ($inspect) {
        $receipt = Get-PilotInventory $root
    } else {
        if (!('Frontera.Packaging.NativeReview' -as [type])) {
            Add-Type -Path (Join-Path $PSScriptRoot 'FronteraNativeReview.cs')
        }
        $pins = @{
            agent = $ExpectedSignedAgentExeSha256.ToLowerInvariant(); companion = $ExpectedSignedCompanionExeSha256.ToLowerInvariant()
            helper = $ExpectedSignedHelperExeSha256.ToLowerInvariant(); publisher = $ExpectedPublisherLeafDerSha256.ToLowerInvariant()
        }
        $versions = @{ agent = $ExpectedAgentVersion; companion = $ExpectedCompanionVersion }
        if ($supervised) {
            if (!('Frontera.Packaging.HelperUpgradeProbe' -as [type])) {
                Add-Type -Path (Join-Path $PSScriptRoot 'FronteraHelperUpgradeProbe.cs')
            }
            $receipt = Test-SupervisedPilotUpgrade $root $pins $versions $ExpectedInstalledHelperProductCode $ExpectedInstalledHelperProductVersion
        } else {
            $receipt = Test-PinnedPilotFiles $root $pins $versions
        }
    }
    if (!$supervised) { $receipt['service_state'] = Get-PilotLocalServiceState }
    ConvertTo-Json -InputObject $receipt -Depth 4 -Compress
    if ($supervised) {
        if ($receipt.status -ceq 'no-blocker-observed') { exit 0 }
        exit 1
    }
    if ($receipt.status -ceq 'verification-failed') { exit 1 }
} catch {
    if ($PSCmdlet.ParameterSetName -ceq 'SupervisedUpgradePreflight') {
        ConvertTo-Json -InputObject (New-PilotUpgradeReceipt 'indeterminate' 'preflight-unavailable') -Depth 4 -Compress
        exit 1
    }
    [Console]::Error.WriteLine('Frontera pilot host check could not read the local installation. Use x64 Windows PowerShell 5.1 with an enabled mode.')
    exit 1
}
