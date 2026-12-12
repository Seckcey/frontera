#Requires -Version 5.1
[CmdletBinding(DefaultParameterSetName = 'Inventory', PositionalBinding = $false)]
param(
    [Parameter(Mandatory, ParameterSetName = 'Inventory')][switch]$Inventory,
    [Parameter(Mandatory, ParameterSetName = 'Verify')][switch]$Verify,
    [Parameter(Mandatory, ParameterSetName = 'Verify')][ValidatePattern('\A[0-9a-fA-F]{64}\z')][string]$ExpectedSignedAgentExeSha256,
    [Parameter(Mandatory, ParameterSetName = 'Verify')][ValidatePattern('\A[0-9a-fA-F]{64}\z')][string]$ExpectedSignedCompanionExeSha256,
    [Parameter(Mandatory, ParameterSetName = 'Verify')][ValidatePattern('\A[0-9a-fA-F]{64}\z')][string]$ExpectedSignedHelperExeSha256,
    [Parameter(Mandatory, ParameterSetName = 'Verify')][ValidatePattern('\A[0-9a-fA-F]{64}\z')][string]$ExpectedPublisherLeafDerSha256,
    [Parameter(Mandatory, ParameterSetName = 'Verify')]
    [ValidatePattern('\A(0|[1-9][0-9]{0,4})\.(0|[1-9][0-9]{0,4})\.(0|[1-9][0-9]{0,4})\z')][string]$ExpectedAgentVersion,
    [Parameter(Mandatory, ParameterSetName = 'Verify')]
    [ValidatePattern('\A(0|[1-9][0-9]{0,4})\.(0|[1-9][0-9]{0,4})\.(0|[1-9][0-9]{0,4})\z')][string]$ExpectedCompanionVersion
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

function Test-PinnedPilotFiles([string]$Root, $Pins, $Versions) {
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
        $failure = 'The helper installation layout differs from the reviewed layout.'
        if (!(Test-PilotEntries $helper @('Frontera.exe', 'ui')) -or !(Test-PilotEntries $ui @('index.html', 'main.js', 'style.css'))) {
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
        [Frontera.Packaging.NativeReview]::RequireSignedConfiguredEmbeddedUi(
            $files.helper, $sidecars['index.html'], $sidecars['main.js'], $sidecars['style.css'])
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
        if (!(Test-PilotEntries $helper @('Frontera.exe', 'ui')) -or !(Test-PilotEntries $ui @('index.html', 'main.js', 'style.css'))) {
            throw $failure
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
    if (($inspect -and !$Inventory) -or (!$inspect -and !$Verify)) { throw 'Select an enabled inspection mode.' }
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
        $receipt = Test-PinnedPilotFiles $root $pins $versions
    }
    $receipt['service_state'] = Get-PilotLocalServiceState
    ConvertTo-Json -InputObject $receipt -Depth 4 -Compress
    if ($receipt.status -ceq 'verification-failed') { exit 1 }
} catch {
    [Console]::Error.WriteLine('Frontera pilot host check could not read the local installation. Use x64 Windows PowerShell 5.1 with an enabled mode.')
    exit 1
}
