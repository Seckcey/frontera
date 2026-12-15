#Requires -Version 5.1
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$TestParent,
    [Parameter(Mandatory)][string]$MsiPath,
    [Parameter(Mandatory)][ValidatePattern('\A[0-9a-fA-F]{64}\z')][string]$MsiSha256,
    [Parameter(Mandatory)][string]$ManifestPath,
    [Parameter(Mandatory)][ValidatePattern('\A[0-9a-fA-F]{64}\z')][string]$ManifestSha256,
    [Parameter(Mandatory)][string]$PayloadDirectory,
    [Parameter(Mandatory)][string]$BouncyCastlePath,
    [Parameter(Mandatory)][string]$WrongFrameworkDll,
    [Parameter(Mandatory)][string]$BundlePath,
    [Parameter(Mandatory)][string]$InputPinsPath,
    [Parameter(Mandatory)][ValidatePattern('\A[0-9a-fA-F]{64}\z')][string]$InputPinsSha256
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'ReviewInputs.ps1')

$testAudit = Join-Path $PSScriptRoot 'Test-FronteraStaffV2Review.ps1'
$base = @{
    MsiPath = $MsiPath; ExpectedMsiSha256 = $MsiSha256; ManifestPath = $ManifestPath; ExpectedManifestSha256 = $ManifestSha256
    PayloadDirectory = $PayloadDirectory; BouncyCastlePath = $BouncyCastlePath; BundlePath = $BundlePath
    InputPinsPath = $InputPinsPath; ExpectedInputPinsSha256 = $InputPinsSha256
}

function Audit-Case($Overrides = @{}) {
    $arguments = $base.Clone()
    foreach ($key in $Overrides.Keys) { $arguments[$key] = $Overrides[$key] }
    return & $testAudit @arguments
}

function Refuse-Case([string]$Label, [string]$Message, [scriptblock]$Action) {
    try { $null = & $Action }
    catch {
        if ($_.Exception.Message -notmatch $Message) { throw }
        "PASS $Label"
        return
    }
    throw "Unexpected audit acceptance for $Label."
}

function Test-FileSha([string]$File) { return (Get-FileHash -LiteralPath $File -Algorithm SHA256).Hash }

function Release-TestCom($Object) {
    if ($null -ne $Object -and [Runtime.InteropServices.Marshal]::IsComObject($Object)) {
        [void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($Object)
    }
}

function With-MutantMsi([scriptblock]$Change) {
    [IO.File]::Copy($MsiPath, $mutantMsi, $true)
    $installer = $database = $null
    try {
        $installer = New-Object -ComObject WindowsInstaller.Installer
        $database = $installer.OpenDatabase($mutantMsi, 1)
        $null = & $Change $database $installer
        $null = $database.Commit()
    } finally { Release-TestCom $database; Release-TestCom $installer }
    Audit-Case @{ MsiPath = $mutantMsi; ExpectedMsiSha256 = (Test-FileSha $mutantMsi) }
}

function Set-ReviewRow($Database, [string]$Sql) {
    $view = $Database.OpenView($Sql)
    try { $null = $view.Execute() }
    finally { try { $null = $view.Close() } finally { Release-TestCom $view } }
}

function Set-ReviewCabinetMutation($Database, $Installer, [scriptblock]$Mutation) {
    $read = $Database.OpenView('SELECT `Data` FROM `_Streams` WHERE `Name`=?')
    $write = $query = $row = $parameters = $null
    $buffer = [IO.MemoryStream]::new()
    $encoding = [Text.Encoding]::GetEncoding(28591)
    try {
        $query = $Installer.CreateRecord(1)
        $query.StringData(1) = 'frontera-staff-v2-review.cab'
        $null = $read.Execute($query)
        $row = $read.Fetch()
        while ($true) {
            $part = [string]$row.ReadStream(1, 65536, 1)
            if (!$part.Length) { break }
            $converted = $encoding.GetBytes($part)
            $buffer.Write($converted, 0, $converted.Length)
        }
        [byte[]]$bytes = $buffer.ToArray()
        $null = & $Mutation $bytes
        [IO.File]::WriteAllBytes($mutantCabinet, $bytes)
        $write = $Database.OpenView('UPDATE `_Streams` SET `Data`=? WHERE `Name`=?')
        $parameters = $Installer.CreateRecord(2)
        $null = $parameters.SetStream(1, $mutantCabinet)
        $parameters.StringData(2) = 'frontera-staff-v2-review.cab'
        $null = $write.Execute($parameters)
    } finally {
        $buffer.Dispose()
        Release-TestCom $query
        Release-TestCom $row
        Release-TestCom $parameters
        try { $null = $read.Close() } finally { Release-TestCom $read }
        if ($null -ne $write) { try { $null = $write.Close() } finally { Release-TestCom $write } }
    }
}

$locks = New-ReviewLocks
$testRoot = $null
try {
    $parent = Hold-ReviewDirectory $locks $TestParent
    $scratch = Join-Path $parent ('.staff-v2-review-tests-' + [guid]::NewGuid().ToString('N'))
    [Frontera.Packaging.NativeReview]::CreateNewDirectory($scratch)
    $testRoot = $scratch
    $mutantMsi = Join-Path $testRoot 'mutant.msi'
    $mutantCabinet = Join-Path $testRoot 'mutant.cab'
    $copy = Join-Path $testRoot 'mutant.payload'
    $hardSource = Join-Path $testRoot 'ordinary.dll'
    $hardAlias = Join-Path $testRoot 'alias.dll'
    $junction = Join-Path $testRoot 'alias-dir'

    $proof = Audit-Case
    if ($proof.status -cne 'unsigned-noninstallable-offline-review' -or $proof.files.Count -ne 5) {
        throw 'The exact review package and detached manifest failed.'
    }
    'PASS exact MSI, five decoded files, resources and detached manifest'

    Refuse-Case 'wrong MSI pin' 'MSI SHA-256' { Audit-Case @{ ExpectedMsiSha256 = ('0' * 64) } }
    Refuse-Case 'wrong pins digest' 'input pins SHA-256' { Audit-Case @{ ExpectedInputPinsSha256 = ('0' * 64) } }
    Refuse-Case 'wrong framework DLL' 'net461 DLL pin' { Audit-Case @{ BouncyCastlePath = $WrongFrameworkDll } }

    [byte[]]$library = [IO.File]::ReadAllBytes($BouncyCastlePath)
    $library[$library.Length - 1] = $library[$library.Length - 1] -bxor 1
    [IO.File]::WriteAllBytes($copy, $library)
    Refuse-Case 'same-size modified DLL' 'net461 DLL pin' { Audit-Case @{ BouncyCastlePath = $copy } }

    [byte[]]$bundle = [IO.File]::ReadAllBytes($BundlePath)
    $bundle[$bundle.Length - 1] = $bundle[$bundle.Length - 1] -bxor 1
    [IO.File]::WriteAllBytes($copy, $bundle)
    Refuse-Case 'same-size modified JavaScript' 'JavaScript bundle pin' { Audit-Case @{ BundlePath = $copy } }

    $altered = [IO.File]::ReadAllText($InputPinsPath)
    $pin = (ConvertFrom-Json -InputObject $altered).resources.rcdata_42003_sha256
    $altered = $altered.Replace($pin, ('0' * 64))
    [IO.File]::WriteAllText($copy, $altered, $reviewUtf8)
    Refuse-Case 'wrong neutral RCDATA manifest pin' 'RCDATA 42003 or 42004' {
        Audit-Case @{ InputPinsPath = $copy; ExpectedInputPinsSha256 = (Test-FileSha $copy) }
    }

    [IO.File]::Copy($BouncyCastlePath, $hardSource, $false)
    $null = New-Item -ItemType HardLink -Path $hardAlias -Target $hardSource
    Refuse-Case 'hard-linked DLL alias' 'ordinary unique entry' { Audit-Case @{ BouncyCastlePath = $hardAlias } }
    $null = New-Item -ItemType Junction -Path $junction -Target ([IO.Path]::GetDirectoryName($BundlePath))
    Refuse-Case 'junction input directory' 'ordinary unique entry|different location' {
        Audit-Case @{ BundlePath = (Join-Path $junction ([IO.Path]::GetFileName($BundlePath))) }
    }
    Refuse-Case 'traversal path alias' 'traversal' {
        Audit-Case @{ BundlePath = ([IO.Path]::GetDirectoryName($BundlePath) + '\.\' + [IO.Path]::GetFileName($BundlePath)) }
    }

    Refuse-Case 'launch condition weakened' 'LaunchCondition' {
        With-MutantMsi {
            param($db)
            Set-ReviewRow $db 'DELETE FROM `LaunchCondition` WHERE `Condition`=''0'''
            Set-ReviewRow $db 'INSERT INTO `LaunchCondition` (`Condition`,`Description`) VALUES (''1'',''Altered review condition'')'
        }
    }
    Refuse-Case 'admin install action restored' 'AdminExecuteSequence' {
        With-MutantMsi {
            param($db)
            Set-ReviewRow $db 'DELETE FROM `AdminExecuteSequence` WHERE `Action`=''InstallValidate'''
            Set-ReviewRow $db 'INSERT INTO `AdminExecuteSequence` (`Action`,`Sequence`) VALUES (''InstallFiles'',1400)'
        }
    }
    Refuse-Case 'advertise publish action restored' 'AdvtExecuteSequence' {
        With-MutantMsi {
            param($db)
            Set-ReviewRow $db 'DELETE FROM `AdvtExecuteSequence` WHERE `Action`=''InstallValidate'''
            Set-ReviewRow $db 'INSERT INTO `AdvtExecuteSequence` (`Action`,`Sequence`) VALUES (''PublishProduct'',1400)'
        }
    }
    Refuse-Case 'legacy upgrade action inserted' 'InstallExecuteSequence' {
        With-MutantMsi {
            param($db)
            Set-ReviewRow $db 'DELETE FROM `InstallExecuteSequence` WHERE `Action`=''ValidateProductID'''
            Set-ReviewRow $db 'INSERT INTO `InstallExecuteSequence` (`Action`,`Sequence`) VALUES (''RemoveExistingProducts'',700)'
        }
    }
    Refuse-Case 'DLL key path redirected' 'Component' {
        With-MutantMsi { param($db) Set-ReviewRow $db 'UPDATE `Component` SET `KeyPath`=''StaffV2Exe'' WHERE `Component`=''StaffV2Crypto''' }
    }
    Refuse-Case 'wrong install directory alias' 'Directory' {
        With-MutantMsi { param($db) Set-ReviewRow $db 'UPDATE `Directory` SET `DefaultDir`=''Other'' WHERE `Directory`=''StaffV2Home''' }
    }
    Refuse-Case 'external cabinet' 'Media' {
        With-MutantMsi { param($db) Set-ReviewRow $db 'UPDATE `Media` SET `Cabinet`=''other.cab'' WHERE `DiskId`=1' }
    }
    Refuse-Case 'cabinet sixth member' 'cabinet header or file count' {
        With-MutantMsi { param($db,$installer) Set-ReviewCabinetMutation $db $installer { param($bytes) $bytes[28] = 6 } }
    }
    Refuse-Case 'same-size different decoded cabinet bytes' 'Decompressed cabinet member bytes differ' {
        With-MutantMsi {
            param($db,$installer)
            Set-ReviewCabinetMutation $db $installer {
                param($bytes)
                $start = [BitConverter]::ToInt32($bytes, 36)
                [Array]::Clear($bytes, $start, 4)
                $bytes[$start + 8] = $bytes[$start + 8] -bxor 1
            }
        }
    }
    Refuse-Case 'cabinet block checksum changed' 'cabinet block checksum' {
        With-MutantMsi {
            param($db,$installer)
            Set-ReviewCabinetMutation $db $installer {
                param($bytes)
                $start = [BitConverter]::ToInt32($bytes, 36)
                $bytes[$start] = $bytes[$start] -bxor 1
            }
        }
    }

    $drift = [IO.File]::ReadAllText($ManifestPath)
    [IO.File]::WriteAllText($copy, $drift.Replace('unsigned-noninstallable-offline-review', 'unknown'), $reviewUtf8)
    Refuse-Case 'detached manifest content changed' 'separate review manifest differs' {
        Audit-Case @{ ManifestPath = $copy; ExpectedManifestSha256 = (Test-FileSha $copy) }
    }
} finally {
    try {
        if ($null -ne $testRoot) {
            $resolved = Get-ReviewLocalPath $testRoot
            if ([IO.Directory]::GetParent($resolved).FullName -ine $parent -or
                [IO.Path]::GetFileName($resolved) -cnotmatch '\A\.staff-v2-review-tests-[0-9a-f]{32}\z') {
                throw 'The test scratch is outside the authorized output parent.'
            }
            if ([IO.Directory]::Exists($junction)) { [IO.Directory]::Delete($junction, $false) }
            foreach ($entry in [IO.Directory]::EnumerateFiles($resolved)) { [IO.File]::Delete($entry) }
            [IO.Directory]::Delete($resolved, $false)
        }
    } finally { Close-ReviewLocks $locks }
}
