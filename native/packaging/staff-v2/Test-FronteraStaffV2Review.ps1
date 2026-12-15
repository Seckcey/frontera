#Requires -Version 5.1
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$MsiPath,
    [Parameter(Mandatory)][ValidatePattern('\A[0-9a-fA-F]{64}\z')][string]$ExpectedMsiSha256,
    [Parameter(Mandatory)][string]$PayloadDirectory,
    [Parameter(Mandatory)][string]$BouncyCastlePath,
    [Parameter(Mandatory)][string]$BundlePath,
    [Parameter(Mandatory)][string]$InputPinsPath,
    [Parameter(Mandatory)][ValidatePattern('\A[0-9a-fA-F]{64}\z')][string]$ExpectedInputPinsSha256,
    [string]$ManifestPath,
    [ValidatePattern('\A[0-9a-fA-F]{64}\z')][string]$ExpectedManifestSha256
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'ReviewInputs.ps1')

if ($PSBoundParameters.ContainsKey('ManifestPath') -ne $PSBoundParameters.ContainsKey('ExpectedManifestSha256')) {
    throw 'Specify both the review manifest path and its SHA-256.'
}
$product = '8 West Frontera Staff v2 (Offline Review)'
$productId = '{7E15A20A-34CC-462C-B09F-E898E9E1B93C}'
$upgradeId = '{A0C6A2CE-3F7D-495C-95F5-1A9DB9B1C6F2}'
$cabinetName = 'frontera-staff-v2-review.cab'
$summaryStream = [string][char]5 + 'SummaryInformation'
$knownStreams = @($cabinetName, $summaryStream)
$reviewFileIds = @('StaffV2Exe', 'StaffV2Dll', 'StaffV2IndexHtml', 'StaffV2MainJs', 'StaffV2StyleCss')
$reviewComponents = @('StaffV2Host', 'StaffV2Crypto', 'StaffV2Index', 'StaffV2Main', 'StaffV2Style')

function Release-ReviewCom($Object) {
    if ($null -ne $Object -and [Runtime.InteropServices.Marshal]::IsComObject($Object)) {
        [void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($Object)
    }
}

function Read-ReviewMsiRows($Database, [string]$Sql, [string[]]$PermitControls = @()) {
    $view = $Database.OpenView($Sql)
    try {
        $null = $view.Execute()
        $count = 0
        while ($null -ne ($record = $view.Fetch())) {
            try {
                if (++$count -gt 256) { throw 'The MSI table exceeds its review bound.' }
                $cells = @(for ($i = 1; $i -le $record.FieldCount(); $i++) {
                    $cell = [string]$record.StringData($i)
                    if ($cell -match '[\x00-\x1f^]' -and $PermitControls -cnotcontains $cell) {
                        throw 'An unexpected MSI table field was found.'
                    }
                    $cell
                })
                $cells -join '^'
            } finally { Release-ReviewCom $record }
        }
    } finally {
        try { $null = $view.Close() } finally { Release-ReviewCom $view }
    }
}

function Assert-ReviewRows([string]$Label, [string[]]$Actual, [string[]]$Expected) {
    if ($Actual.Count -ne $Expected.Count) { throw "Unexpected $Label rows." }
    [Array]::Sort($Actual, [StringComparer]::Ordinal)
    [Array]::Sort($Expected, [StringComparer]::Ordinal)
    for ($i = 0; $i -lt $Actual.Count; $i++) {
        if ($Actual[$i] -cne $Expected[$i]) { throw "Unexpected $Label rows." }
    }
}

function Assert-ReviewTable($Database, [string]$Table, [string[]]$Rows) {
    Assert-ReviewRows $Table @(Read-ReviewMsiRows $Database ('SELECT * FROM `' + $Table + '`')) $Rows
}

function Assert-ReviewSchema($Database, [string]$Table, [string]$Expected) {
    [string[]]$rows = @(Read-ReviewMsiRows $Database ('SELECT * FROM `' + $Table + '`'))
    [Array]::Sort($rows, [StringComparer]::Ordinal)
    if ((Get-ReviewBytesSha ([Text.Encoding]::UTF8.GetBytes(($rows -join [char]10)))) -cne $Expected) {
        throw "Unexpected $Table schema."
    }
}

function Read-ReviewCabinet($Database, $Installer) {
    $view = $Database.OpenView('SELECT `Data` FROM `_Streams` WHERE `Name`=?')
    $query = $row = $extra = $null
    $buffer = [IO.MemoryStream]::new()
    $encoding = [Text.Encoding]::GetEncoding(28591, [Text.EncoderFallback]::ExceptionFallback, [Text.DecoderFallback]::ExceptionFallback)
    try {
        $query = $Installer.CreateRecord(1)
        $query.StringData(1) = $cabinetName
        $null = $view.Execute($query)
        $row = $view.Fetch()
        if ($null -eq $row -or $row.FieldCount() -ne 1) { throw 'Expected one embedded review cabinet.' }
        while ($true) {
            # msiReadStreamBytes preserves each byte as one code point.
            $part = [string]$row.ReadStream(1, 65536, 1)
            if (!$part.Length) { break }
            if ($buffer.Length + $part.Length -gt 24MB) { throw 'The embedded cabinet exceeds its bound.' }
            $bytes = $encoding.GetBytes($part)
            $buffer.Write($bytes, 0, $bytes.Length)
        }
        $extra = $view.Fetch()
        if (!$buffer.Length -or $null -ne $extra) { throw 'The embedded review cabinet is absent or ambiguous.' }
        return ,($buffer.ToArray())
    } finally {
        $buffer.Dispose()
        Release-ReviewCom $extra
        Release-ReviewCom $row
        Release-ReviewCom $query
        try { $null = $view.Close() } finally { Release-ReviewCom $view }
    }
}

function Assert-ReviewSequences($Database) {
    $cost = @('CostInitialize^^800', 'FileCost^^900', 'CostFinalize^^1000')
    $check = @('LaunchConditions^^100', 'ValidateProductID^^700')
    Assert-ReviewTable $Database 'AdminUISequence' $cost
    Assert-ReviewTable $Database 'AdminExecuteSequence' ($cost + 'InstallValidate^^1400')
    Assert-ReviewTable $Database 'AdvtExecuteSequence' @('CostInitialize^^800', 'CostFinalize^^1000', 'InstallValidate^^1400')
    Assert-ReviewTable $Database 'InstallUISequence' ($cost + $check + 'ExecuteAction^^1300')
    Assert-ReviewTable $Database 'InstallExecuteSequence' ($cost + $check + @(
        'InstallValidate^^1400', 'InstallInitialize^^1500', 'ProcessComponents^^1600', 'UnpublishFeatures^^1800',
        'RemoveFiles^^3500', 'RemoveFolders^^3600', 'CreateFolders^^3700', 'InstallFiles^^4000',
        'RegisterUser^^6000', 'RegisterProduct^^6100', 'PublishFeatures^^6300', 'PublishProduct^^6400', 'InstallFinalize^^6600'
    ))
}

function Assert-ReviewPayloadTables($Database, $Files) {
    Assert-ReviewTable $Database 'Directory' @(
        'TARGETDIR^^SourceDir', 'ProgramFiles64Folder^TARGETDIR^PFiles64',
        'StaffV2Company^ProgramFiles64Folder^8WESTIT|8 West IT', 'StaffV2Agent^StaffV2Company^Agent',
        'StaffV2Home^StaffV2Agent^Frontera', 'StaffV2Ui^StaffV2Home^ui'
    )
    Assert-ReviewTable $Database 'Feature' @('StaffV2ReviewFeature^^Frontera Staff v2 Offline Review^^2^1^^8')
    Assert-ReviewTable $Database 'FeatureComponents' @($reviewComponents | ForEach-Object { "StaffV2ReviewFeature^$_" })
    $guids = @('{13D6CB8C-61F2-4C0F-A7DB-3A65FAEBFB9F}', '{95A3893A-3266-4915-A052-C4A77B14D3BC}',
        '{BE1ACFC0-3603-4F4C-9E08-A0082F942744}', '{A310E7DC-B516-4B04-935E-6C044B61C28A}', '{A59FE4C2-7679-440D-A76C-EC89CAAF4BCB}')
    $names = @('Frontera.exe', 'BCCRYPT.DLL|BouncyCastle.Cryptography.dll', 'INDEX.HTM|index.html', 'main.js', 'style.css')
    $sequence = @(2, 1, 3, 4, 5)
    $componentRows = @()
    $fileRows = @()
    $hashRows = @()
    $md5 = [Security.Cryptography.MD5]::Create()
    try {
        for ($i = 0; $i -lt $reviewFileIds.Count; $i++) {
            $component = $reviewComponents[$i]
            $fileId = $reviewFileIds[$i]
            $dir = if ($i -lt 2) { 'StaffV2Home' } else { 'StaffV2Ui' }
            $file = $Files[$reviewPayloadPaths[$i]]
            $componentRows += "$component^$($guids[$i])^$dir^256^^$fileId"
            $versionFields = if ($i -eq 1) { '2.7.0.16391^0' } else { '^' }
            $fileRows += "$fileId^$component^$($names[$i])^$($file.Length)^$versionFields^512^$($sequence[$i])"
            if ($i -ne 1) {
                # MSI uses MD5 here for unversioned file bookkeeping. The decoded cabinet is compared independently.
                $file.Position = 0
                $digest = $md5.ComputeHash($file)
                $file.Position = 0
                $parts = @(0, 4, 8, 12 | ForEach-Object { [BitConverter]::ToInt32($digest, $_) })
                $hashRows += "$fileId^0^" + ($parts -join '^')
            }
        }
    } finally { $md5.Dispose() }
    Assert-ReviewTable $Database 'Component' $componentRows
    Assert-ReviewTable $Database 'File' $fileRows
    Assert-ReviewTable $Database 'MsiFileHash' $hashRows
    Assert-ReviewTable $Database 'Media' @("1^5^^#$cabinetName^^")
}

$locks = New-ReviewLocks
$installer = $database = $summary = $null
try {
    $package = Open-ReviewFile $locks $MsiPath 24MB
    $msiHash = Get-ReviewSha $package
    if ($msiHash -ine $ExpectedMsiSha256) { throw 'The MSI SHA-256 differs from the expected review image.' }
    $inputs = Read-ReviewInputs $locks $PayloadDirectory $BouncyCastlePath $BundlePath $InputPinsPath $ExpectedInputPinsSha256
    $installer = New-Object -ComObject WindowsInstaller.Installer
    $database = $installer.OpenDatabase((Get-ReviewLocalPath $MsiPath), 0)
    $summary = $database.SummaryInformation(0)
    $summaryFields = [ordered]@{
        '1' = '1252'; '2' = 'Installation Database'; '3' = $product; '4' = '8 West Ventures, LLC'; '5' = 'Installer'
        '6' = "This installer database contains the logic and data required to install $product."
        '7' = 'x64;0'; '8' = ''; '10' = ''; '11' = ''; '14' = '500'; '15' = '2'; '16' = ''; '17' = ''
        '18' = 'WiX Toolset (5.0.2.0)'; '19' = '2'
    }
    foreach ($field in $summaryFields.Keys) {
        if ([string]$summary.Property([int]$field) -cne $summaryFields[$field]) { throw 'Unexpected MSI summary or architecture.' }
    }
    $packageId = [string]$summary.Property(9)
    if ($packageId -cnotmatch '\A\{[0-9A-F]{8}-[0-9A-F]{4}-4[0-9A-F]{3}-[89AB][0-9A-F]{3}-[0-9A-F]{12}\}\z' -or
        $packageId -ceq $productId -or $packageId -ceq $upgradeId) { throw 'The review package identifier is invalid.' }
    Assert-ReviewRows 'MSI table list' @(Read-ReviewMsiRows $database 'SELECT `Name` FROM `_Tables`') @(
        'Property', 'Media', 'LaunchCondition', 'File', 'Component', 'Directory', 'Feature', 'FeatureComponents',
        'AdminUISequence', 'AdminExecuteSequence', 'AdvtExecuteSequence', 'InstallUISequence', 'InstallExecuteSequence',
        'MsiFileHash', '_Validation'
    )
    Assert-ReviewRows 'MSI stream list' @(Read-ReviewMsiRows $database 'SELECT `Name` FROM `_Streams`' $knownStreams) $knownStreams
    Assert-ReviewRows 'MSI storage list' @(Read-ReviewMsiRows $database 'SELECT `Name` FROM `_Storages`') @()
    Assert-ReviewSchema $database '_Columns' 'fc9458eff3b9ecddbed07db229730700afa2d139575ab580863c5fbe53654056'
    Assert-ReviewSchema $database '_Validation' '39be42b1b181df5ddd61d575ef8e17e25a59494befa3a4b056fac510a5734839'
    Assert-ReviewTable $database 'Property' @('ALLUSERS^1', 'Manufacturer^8 West Ventures, LLC', "ProductCode^$productId",
        'ProductLanguage^0', "ProductName^$product", 'ProductVersion^0.0.1', "UpgradeCode^$upgradeId")
    Assert-ReviewTable $database 'LaunchCondition' @('0^This Frontera Staff v2 offline review package cannot be installed.')
    Assert-ReviewSequences $database
    Assert-ReviewPayloadTables $database $inputs.Files
    [byte[]]$cabinet = Read-ReviewCabinet $database $installer
    $streams = [IO.FileStream[]]@($reviewPayloadPaths | ForEach-Object { $inputs.Files[$_] })
    [Frontera.Packaging.StaffV2.ReviewAssets]::RequireCabinet($cabinet, $reviewFileIds, $streams)
    $proof = [ordered]@{
        schema = 'frontera-staff-v2-offline-review-v1'
        status = 'unsigned-noninstallable-offline-review'
        source = $inputs.Source
        input_pins_sha256 = $inputs.PinsSha256
        msi_sha256 = $msiHash
        cabinet_sha256 = Get-ReviewBytesSha $cabinet
        files = $inputs.FileFacts
        resources = $inputs.Resources
    }
    if ($PSBoundParameters.ContainsKey('ManifestPath')) {
        $manifest = Open-ReviewFile $locks $ManifestPath 8KB
        if ((Get-ReviewSha $manifest) -ine $ExpectedManifestSha256 -or
            (Read-ReviewText $manifest) -cne (ConvertTo-ReviewJson $proof)) {
            throw 'The separate review manifest differs from the audited package and pinned inputs.'
        }
    }
    return ,$proof
} finally {
    Release-ReviewCom $summary
    Release-ReviewCom $database
    Release-ReviewCom $installer
    Close-ReviewLocks $locks
}
