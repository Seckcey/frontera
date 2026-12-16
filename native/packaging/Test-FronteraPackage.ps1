#Requires -Version 5.1
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$MsiPath,
    [Parameter(Mandatory)][string]$PayloadDirectory,
    [Parameter(Mandatory)][ValidatePattern('\A(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,4})\z')]
    [string]$ProductVersion,
    [Parameter(Mandatory)][ValidatePattern('\A[0-9a-fA-F]{64}\z')][string]$ExpectedMsiSha256,
    [Parameter(Mandatory, ParameterSetName = 'Review')][switch]$Review,
    [Parameter(Mandatory, ParameterSetName = 'Candidate')][switch]$Candidate,
    [Parameter(ParameterSetName = 'Candidate')][ValidateNotNullOrEmpty()][string]$SignedMsiPath,
    [Parameter(ParameterSetName = 'Candidate')][ValidatePattern('\A[0-9a-fA-F]{64}\z')]
    [string]$ExpectedSignedMsiSha256
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$isReview = $PSCmdlet.ParameterSetName -eq 'Review'
if (($isReview -and !$Review) -or (!$isReview -and !$Candidate)) {
    throw 'Specify either -Review or -Candidate with the switch enabled.'
}
$pairedAudit = $PSBoundParameters.ContainsKey('SignedMsiPath')
if ($pairedAudit -ne $PSBoundParameters.ContainsKey('ExpectedSignedMsiSha256')) {
    throw 'Specify both signed MSI path and SHA-256 pin together.'
}
if ($pairedAudit -and $ExpectedMsiSha256 -ieq $ExpectedSignedMsiSha256) {
    throw 'Unsigned and signed MSI SHA-256 pins must be distinct.'
}
$parts = $ProductVersion.Split('.')
if ([int]$parts[0] -gt 255 -or [int]$parts[1] -gt 255 -or [int]$parts[2] -gt 65535 -or
    ($isReview -and $ProductVersion -cne '0.0.1')) {
    throw 'ProductVersion is outside the package variant contract.'
}
if (!('Frontera.Packaging.PackageAudit' -as [type])) {
    Add-Type -Path (Join-Path $PSScriptRoot 'FronteraPackageAudit.cs')
}
if (!('Frontera.Packaging.NativeReview' -as [type])) {
    Add-Type -Path (Join-Path $PSScriptRoot 'FronteraNativeReview.cs')
}

$held = [Collections.Generic.List[IDisposable]]::new()
$payloadPaths = @('Frontera.exe', 'ui/index.html', 'ui/main.js', 'ui/style.css')
$manifestName = 'review-manifest.json'
$componentIds = @('FronteraHostComponent', 'FronteraIndexComponent', 'FronteraMainComponent', 'FronteraStyleComponent')
$fileIds = @('FronteraExe', 'FronteraIndex', 'FronteraMain', 'FronteraStyle')
$guids = if ($isReview) {
    @('{642AD181-A62F-443A-9854-6A9A1B9ECF13}', '{94357487-D099-467E-BE96-EA12227C4663}',
      '{B7961FC3-2222-44F9-9DF8-982235C908C7}', '{80CA1E6A-3B82-47AF-BF89-A6A8C6BCD9DE}',
      '{F744BD8D-3768-4FA0-8482-0A76BC050D11}')
} else {
    @('{F53D597C-7D26-49FF-ABFE-8F630B069BDB}', '{B2CC9718-0C8A-4655-B344-8DEF65C5A6F1}',
      '{C1E602A4-2590-4C33-A8CB-E34A8BE65D2C}', '{C5013022-3762-491C-9BBB-1EAAE5A21A3E}',
      '{F9BF5009-94BB-4AD0-87D9-A5C3BD1885B2}')
}
$productName = if ($isReview) { '8 West Frontera Helper (Noninstallable Review)' } else { '8 West Frontera Helper' }
$publisher = '8 West Ventures, LLC'
$guidPattern = '\A\{[0-9A-F]{8}-[0-9A-F]{4}-4[0-9A-F]{3}-[89AB][0-9A-F]{3}-[0-9A-F]{12}\}\z'

function Get-PackagePath([string]$Value, [bool]$Directory) {
    if ($Value -cnotmatch '\A[A-Za-z]:[\\/]' -or $Value.Substring(3) -match '[:*?<>"|\x00-\x1f]') {
        throw 'Use a fixed local drive path without traversal or alternate file syntax.'
    }
    $path = $Value.Replace('/', '\')
    $root = [IO.Path]::GetPathRoot($path)
    $leaf = $path.Substring(3)
    if ($Directory) { $leaf = $leaf.TrimEnd('\') }
    if ((!$Directory -or $leaf.Length) -and (($leaf -split '\\') -match '(^$|[. ]$)')) {
        throw 'Use a fixed local drive path without empty, traversal or aliased components.'
    }
    if ([IO.DriveInfo]::new($root).DriveType -ne [IO.DriveType]::Fixed) { throw 'Only fixed local drives are supported.' }
    return [IO.Path]::GetFullPath($root + $leaf)
}

function Lock-DirectoryChain([string]$Path) {
    $drive = [IO.Path]::GetPathRoot($Path)
    $held.Add([Frontera.Packaging.PackageAudit]::HoldDirectory($drive))
    $directory = $drive
    if ($Path.Length -gt $drive.Length) {
        foreach ($part in $Path.Substring($drive.Length).Split('\')) {
            $directory = [IO.Path]::Combine($directory, $part)
            $held.Add([Frontera.Packaging.PackageAudit]::HoldDirectory($directory))
        }
    }
}

function Open-PackageInput([string]$Path, [long]$Limit) {
    $stream = [IO.File]::Open($Path, 'Open', 'Read', 'Read')
    $held.Add($stream)
    [Frontera.Packaging.PackageAudit]::RequireOrdinaryFile($stream, $Path)
    if ($stream.Length -le 0 -or $stream.Length -gt $Limit) { throw 'Package or payload length is outside its bounds.' }
    return $stream
}

function Open-PinnedMsi([string]$Value, [string]$ExpectedHash, [string]$Label) {
    $path = Get-PackagePath $Value $false
    if ([IO.Path]::GetExtension($path) -ine '.msi') { throw 'Use a package with an .msi filename.' }
    Lock-DirectoryChain ([IO.Path]::GetDirectoryName($path))
    $stream = Open-PackageInput $path 24MB
    $hash = Get-StreamHash $stream
    if ($hash -cne $ExpectedHash.ToLowerInvariant()) { throw "$Label SHA-256 differs from the expected package pin." }
    [pscustomobject]@{ Path = $path; Sha256 = $hash; Stream = $stream }
}

function Assert-PayloadEntries([string]$Root) {
    $expectedRoot = @('Frontera.exe', 'ui')
    if ($staff) { $expectedRoot += $providerName }
    if ($isReview) { $expectedRoot += $manifestName }
    $actualRoot = @([IO.Directory]::EnumerateFileSystemEntries($Root) | ForEach-Object { [IO.Path]::GetFileName($_) })
    $actualUi = @([IO.Directory]::EnumerateFileSystemEntries((Join-Path $Root 'ui')) | ForEach-Object { [IO.Path]::GetFileName($_) })
    Assert-ExactRows 'payload directory' $actualRoot $expectedRoot
    Assert-ExactRows 'payload ui directory' $actualUi @('index.html', 'main.js', 'style.css')
}

function Get-StreamHash([IO.Stream]$Stream) {
    $sha = [Security.Cryptography.SHA256]::Create()
    try {
        $Stream.Position = 0
        return [BitConverter]::ToString($sha.ComputeHash($Stream)).Replace('-', '').ToLowerInvariant()
    } finally {
        $Stream.Position = 0
        $sha.Dispose()
    }
}

function Assert-ReviewManifest([IO.FileStream]$Manifest, $Files) {
    $utf8 = [Text.UTF8Encoding]::new($false, $true)
    $reader = [IO.StreamReader]::new($Manifest, $utf8, $false, 1024, $true)
    try { $text = $reader.ReadToEnd() }
    finally { $reader.Dispose() }
    $parsed = ConvertFrom-Json -InputObject $text
    if ($parsed.reviewed_source_id -isnot [string] -or $parsed.reviewed_source_id -cnotmatch '\A[0-9a-f]{40}\z') {
        throw 'Review manifest has no canonical reviewed source ID.'
    }
    $expected = [ordered]@{
        schema = 'frontera-native-review-v1'
        reviewed_source_id = $parsed.reviewed_source_id
        status = 'unsigned-review'
        not_for_distribution = $true
        files = @(
            foreach ($path in $payloadPaths) {
                [ordered]@{ path = $path; length = $Files[$path].Length; sha256 = (Get-StreamHash $Files[$path]) }
            }
        )
    }
    if ($text -cne ((ConvertTo-Json -InputObject $expected -Depth 4 -Compress) + [char]10)) {
        throw 'Review manifest differs from the locked payload files.'
    }
    return $parsed.reviewed_source_id
}

function Release-PackageCom($Object) {
    if ($null -ne $Object -and [Runtime.InteropServices.Marshal]::IsComObject($Object)) {
        [void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($Object)
    }
}

function Read-MsiRows([string]$Query, [string[]]$AllowedStreamNames = @()) {
    $view = $database.OpenView($Query)
    try {
        $null = $view.Execute()
        $rows = 0
        while ($null -ne ($record = $view.Fetch())) {
            try {
                if (++$rows -gt 256) { throw 'Windows Installer table exceeds the package row bound.' }
                $values = @(for ($i = 1; $i -le $record.FieldCount(); $i++) {
                    $value = [string]$record.StringData($i)
                    if ($value -match '[\x00-\x1f^]' -and $AllowedStreamNames -cnotcontains $value) {
                        throw 'Windows Installer table contains an unexpected field.'
                    }
                    $value
                })
                $values -join '^'
            } finally { Release-PackageCom $record }
        }
    } finally {
        try { $null = $view.Close() } finally { Release-PackageCom $view }
    }
}

function Assert-ExactRows([string]$Label, [string[]]$Actual, [string[]]$Expected) {
    if ($Actual.Count -ne $Expected.Count) { throw "Unexpected $Label rows." }
    [Array]::Sort($Actual, [StringComparer]::Ordinal)
    [Array]::Sort($Expected, [StringComparer]::Ordinal)
    for ($index = 0; $index -lt $Expected.Count; $index++) {
        if ($Actual[$index] -cne $Expected[$index]) { throw "Unexpected $Label rows." }
    }
}

function Assert-MsiTable([string]$Table, [string[]]$Expected) {
    Assert-ExactRows $Table @(Read-MsiRows ('SELECT * FROM `' + $Table + '`')) $Expected
}

function Assert-MsiMetadata([string]$Query, [string]$ExpectedSha256, [string]$Label) {
    [string[]]$rows = @(Read-MsiRows $Query)
    [Array]::Sort($rows, [StringComparer]::Ordinal)
    $bytes = [IO.MemoryStream]::new([Text.Encoding]::UTF8.GetBytes(($rows -join [char]10)), $false)
    try {
        if ((Get-StreamHash $bytes) -cne $ExpectedSha256) { throw "Unexpected $Label rows." }
    } finally { $bytes.Dispose() }
}

function Get-MsiStreamNames([bool]$Signed) {
    $names = @('frontera.cab', ([string][char]5 + 'SummaryInformation'))
    if ($Signed) { $names += @(([string][char]5 + 'DigitalSignature'), ([string][char]5 + 'MsiDigitalSignatureEx')) }
    return $names
}

function Read-MsiStream([string]$Name, [long]$Limit) {
    $view = $database.OpenView('SELECT `Data` FROM `_Streams` WHERE `Name`=?')
    $parameter = $null
    $record = $null
    $extra = $null
    $buffer = [IO.MemoryStream]::new()
    $bytesEncoding = [Text.Encoding]::GetEncoding(28591, [Text.EncoderFallback]::ExceptionFallback, [Text.DecoderFallback]::ExceptionFallback)
    try {
        $parameter = $installer.CreateRecord(1)
        $parameter.StringData(1) = $Name
        $null = $view.Execute($parameter)
        $record = $view.Fetch()
        if ($null -eq $record -or $record.FieldCount() -ne 1) { throw 'Expected one MSI stream.' }
        while ($true) {
            # msiReadStreamBytes preserves one byte per returned code point.
            $chunk = [string]$record.ReadStream(1, 65536, 1)
            if (!$chunk.Length) { break }
            if ($buffer.Length + $chunk.Length -gt $Limit) { throw 'MSI stream exceeds its bound.' }
            $encoded = $bytesEncoding.GetBytes($chunk)
            $buffer.Write($encoded, 0, $encoded.Length)
        }
        $extra = $view.Fetch()
        if (!$buffer.Length -or $null -ne $extra) { throw 'MSI stream is empty or ambiguous.' }
        return ,($buffer.ToArray())
    } finally {
        $buffer.Dispose()
        Release-PackageCom $extra
        Release-PackageCom $record
        Release-PackageCom $parameter
        try { $null = $view.Close() } finally { Release-PackageCom $view }
    }
}

function Get-MsiStreamDigest([byte[]]$Bytes) {
    $buffer = [IO.MemoryStream]::new($Bytes, $false)
    try { return (Get-StreamHash $buffer) }
    finally { $buffer.Dispose() }
}

function Assert-Sequences {
    $costing = @('CostInitialize^^800', 'FileCost^^900', 'CostFinalize^^1000')
    $checks = @('FindRelatedProducts^^25', 'LaunchConditions^^100', 'ValidateProductID^^700', 'MigrateFeatureStates^^1200')
    $adminUi = $costing
    $adminExecute = $costing + 'InstallValidate^^1400'
    $advertise = @('CostInitialize^^800', 'CostFinalize^^1000', 'InstallValidate^^1400')
    if (!$isReview) {
        $adminUi += 'ExecuteAction^^1300'
        $adminExecute += @('InstallInitialize^^1500', 'InstallAdminPackage^^3900', 'InstallFiles^^4000', 'InstallFinalize^^6600')
        $advertise += @('InstallInitialize^^1500', 'PublishFeatures^^6300', 'PublishProduct^^6400', 'InstallFinalize^^6600')
    }
    Assert-MsiTable 'AdminUISequence' $adminUi
    Assert-MsiTable 'AdminExecuteSequence' $adminExecute
    Assert-MsiTable 'AdvtExecuteSequence' $advertise
    Assert-MsiTable 'InstallUISequence' ($costing + $checks + 'ExecuteAction^^1300')
    Assert-MsiTable 'InstallExecuteSequence' ($costing + $checks + @(
        'InstallValidate^^1400', 'InstallInitialize^^1500', 'RemoveExistingProducts^^1501',
        'ProcessComponents^^1600', 'UnpublishFeatures^^1800', 'RemoveFiles^^3500',
        'RemoveFolders^^3600', 'CreateFolders^^3700', 'InstallFiles^^4000',
        'RegisterUser^^6000', 'RegisterProduct^^6100', 'PublishFeatures^^6300',
        'PublishProduct^^6400', 'InstallFinalize^^6600'
    ))
}

function Assert-InstalledFiles($Files) {
    Assert-MsiTable 'Directory' @(
        'TARGETDIR^^SourceDir',
        'ProgramFiles64Folder^TARGETDIR^PFiles64',
        'FronteraCompanyDir^ProgramFiles64Folder^qyrydu3c|8 West IT',
        'FronteraAgentDir^FronteraCompanyDir^Agent',
        'FronteraInstallDir^FronteraAgentDir^Frontera',
        'FronteraUiDir^FronteraInstallDir^ui'
    )
    Assert-MsiTable 'Feature' @('FronteraFeature^^Frontera Helper^^2^1^^8')
    Assert-MsiTable 'FeatureComponents' @($componentIds | ForEach-Object { "FronteraFeature^$_" })
    $names = @('Frontera.exe', 'tvaq1nyk.htm|index.html', 'main.js', 'style.css')
    $sequence = @(1, 2, 3, 4)
    if ($staff) {
        $names += 'BCCRYPT.DLL|BouncyCastle.Cryptography.dll'
        $sequence = @(2, 3, 4, 5, 1)
    }
    $componentRows = @()
    $fileRows = @()
    $hashRows = @()
    $legacyHash = [Security.Cryptography.MD5]::Create()
    try {
        for ($i = 0; $i -lt $fileIds.Count; $i++) {
            $component = $componentIds[$i]
            $fileId = $fileIds[$i]
            $dir = if ($i -eq 0 -or $fileId -ceq 'FronteraDll') { 'FronteraInstallDir' } else { 'FronteraUiDir' }
            $file = $Files[$payloadPaths[$i]]
            $componentRows += "$component^$($guids[$i + 1])^$dir^256^^$fileId"
            if ($fileId -ceq 'FronteraDll') {
                $fileRows += "$fileId^$component^$($names[$i])^$($file.Length)^2.7.0.16391^0^512^$($sequence[$i])"
                continue
            }
            $fileRows += "$fileId^$component^$($names[$i])^$($file.Length)^^^512^$($sequence[$i])"
            # This legacy field is MSI bookkeeping. The payload is compared byte-for-byte separately.
            $file.Position = 0
            $digest = $legacyHash.ComputeHash($file)
            $file.Position = 0
            $hashParts = @(0, 4, 8, 12 | ForEach-Object { [BitConverter]::ToInt32($digest, $_) })
            $hashRows += "$fileId^0^" + ($hashParts -join '^')
        }
    } finally { $legacyHash.Dispose() }
    Assert-MsiTable 'Component' $componentRows
    Assert-MsiTable 'File' $fileRows
    Assert-MsiTable 'MsiFileHash' $hashRows
    Assert-MsiTable 'Media' @("1^$($fileIds.Count)^^#frontera.cab^^")
}

function Read-MsiContent([string]$Path, $Files, [bool]$Signed, [bool]$CompareBytes) {
    $installer = $database = $summary = $null
    try {
        $installer = New-Object -ComObject WindowsInstaller.Installer
        $database = $installer.OpenDatabase($Path, 0)
        $summary = $database.SummaryInformation(0)
        $summaryFields = [ordered]@{
            '1' = '1252'; '2' = 'Installation Database'; '3' = $productName; '4' = $publisher; '5' = 'Installer'
            '6' = "This installer database contains the logic and data required to install $productName."
            '7' = 'x64;0'; '8' = ''; '10' = ''; '11' = ''; '14' = '500'; '15' = '2'
            '16' = ''; '17' = ''; '18' = 'WiX Toolset (5.0.2.0)'; '19' = '2'
        }
        foreach ($field in $summaryFields.Keys) {
            if ([string]$summary.Property([int]$field) -cne $summaryFields[$field]) { throw 'Unexpected MSI summary or architecture.' }
        }
        $packageCode = [string]$summary.Property(9)
        $upgradeCode = $guids[0]
        $tables = @(
            'Property', 'Media', 'Upgrade', 'LaunchCondition', 'File', 'Component', 'Directory', 'Feature',
            'FeatureComponents', 'AdminUISequence', 'AdminExecuteSequence', 'AdvtExecuteSequence',
            'InstallUISequence', 'InstallExecuteSequence', 'MsiFileHash', '_Validation'
        )
        Assert-ExactRows 'MSI table list' @(Read-MsiRows 'SELECT `Name` FROM `_Tables`') $tables
        $streamNames = @(Get-MsiStreamNames $Signed)
        Assert-ExactRows 'MSI stream list' @(Read-MsiRows 'SELECT `Name` FROM `_Streams`' $streamNames) $streamNames
        Assert-ExactRows 'MSI storage list' @(Read-MsiRows 'SELECT `Name` FROM `_Storages`') @()
        # The two static WiX 5.0.2 manifests are sorted ordinally and hashed to pin all column types and validation rows.
        Assert-MsiMetadata 'SELECT * FROM `_Columns`' '050f4b8b84bcdb219da6f6b22b28cd1d7af6435c119e768b4f0b56799958b905' 'MSI schema'
        Assert-MsiMetadata 'SELECT * FROM `_Validation`' '65619334daef6c851268267dc48ada01ca35d5a5a4006de252ab72467ba94e96' 'MSI validation'

        $identifiers = @(Read-MsiRows 'SELECT `Value` FROM `Property` WHERE `Property`=''ProductCode''')
        if ($identifiers.Count -ne 1 -or $identifiers[0] -cnotmatch $guidPattern -or $packageCode -cnotmatch $guidPattern -or
            $identifiers[0] -ceq $packageCode -or $guids -ccontains $identifiers[0] -or $guids -ccontains $packageCode) {
            throw 'Product and package codes must be distinct generated GUIDs.'
        }
        $productCode = $identifiers[0]
        Assert-MsiTable 'Property' @(
            'ALLUSERS^1', "Manufacturer^$publisher", "ProductCode^$productCode", 'ProductLanguage^0',
            "ProductName^$productName", "ProductVersion^$ProductVersion", "UpgradeCode^$upgradeCode",
            'SecureCustomProperties^WIX_DOWNGRADE_DETECTED;WIX_UPGRADE_DETECTED'
        )
        Assert-MsiTable 'Upgrade' @(
            "$upgradeCode^^$ProductVersion^^1^^WIX_UPGRADE_DETECTED",
            "$upgradeCode^$ProductVersion^^^2^^WIX_DOWNGRADE_DETECTED"
        )
        $conditions = @('NOT WIX_DOWNGRADE_DETECTED^A newer version of [ProductName] is already installed.')
        if ($isReview) { $conditions += '0^This Frontera review package cannot be installed.' }
        Assert-MsiTable 'LaunchCondition' $conditions
        Assert-Sequences
        Assert-InstalledFiles $files
        try {
            if ($staff) {
                [Frontera.Packaging.NativeReview]::RequireStaffPayload(
                    $files['Frontera.exe'], $files['ui/index.html'], $files['ui/main.js'], $files['ui/style.css'],
                    $files[$providerName], !$isReview)
            } elseif ($isReview) {
                [Frontera.Packaging.NativeReview]::RequireConfiguredEmbeddedUi(
                    $files['Frontera.exe'], $files['ui/index.html'], $files['ui/main.js'], $files['ui/style.css'])
            } else {
                # Only the expected PE certificate-table structure. Publisher and timestamp trust are separate checks.
                [Frontera.Packaging.NativeReview]::RequireSignedConfiguredEmbeddedUi(
                    $files['Frontera.exe'], $files['ui/index.html'], $files['ui/main.js'], $files['ui/style.css'])
            }
        } catch { throw ('Configured helper image, embedded UI or availability marker differs. ' + $_.Exception.GetBaseException().Message) }
        $cabinet = Read-MsiStream 'frontera.cab' 24MB
        [Frontera.Packaging.PackageAudit]::RequireCabinet($cabinet,
            $files['Frontera.exe'], $files['ui/index.html'], $files['ui/main.js'], $files['ui/style.css'], $files[$providerName])
        $summaryHash = $cabinetHash = $null
        if ($CompareBytes) {
            $summaryHash = Get-MsiStreamDigest (Read-MsiStream ([string][char]5 + 'SummaryInformation') 64KB)
            $cabinetHash = Get-MsiStreamDigest $cabinet
        }
        if ($Signed) {
            foreach ($name in @(([string][char]5 + 'DigitalSignature'), ([string][char]5 + 'MsiDigitalSignatureEx'))) {
                $null = Read-MsiStream $name 24MB
            }
        }
        [pscustomobject]@{
            ProductCode = $productCode; PackageCode = $packageCode; UpgradeCode = $upgradeCode
            SummarySha256 = $summaryHash; CabinetSha256 = $cabinetHash
        }
    } finally {
        Release-PackageCom $summary
        Release-PackageCom $database
        Release-PackageCom $installer
    }
}

function Assert-MsiPair($Unsigned, $Signed) {
    if ($Unsigned.ProductCode -cne $Signed.ProductCode -or $Unsigned.PackageCode -cne $Signed.PackageCode -or
        $Unsigned.UpgradeCode -cne $Signed.UpgradeCode) { throw 'Signed MSI product, package or upgrade code differs.' }
    if ($Unsigned.SummarySha256 -cne $Signed.SummarySha256) { throw 'Signed MSI raw summary stream differs.' }
    if ($Unsigned.CabinetSha256 -cne $Signed.CabinetSha256) { throw 'Signed MSI raw cabinet stream differs.' }
}

try {
    $unsigned = Open-PinnedMsi $MsiPath $ExpectedMsiSha256 'MSI'
    if ($pairedAudit) {
        $signedPath = Get-PackagePath $SignedMsiPath $false
        if ($signedPath -ieq $unsigned.Path) { throw 'Unsigned and signed MSI paths must be distinct.' }
        $signed = Open-PinnedMsi $signedPath $ExpectedSignedMsiSha256 'Signed MSI'
    }

    $payload = Get-PackagePath $PayloadDirectory $true
    Lock-DirectoryChain (Join-Path $payload 'ui')
    $providerName = 'BouncyCastle.Cryptography.dll'
    $staff = [IO.File]::Exists((Join-Path $payload $providerName))
    if ($staff) {
        $payloadPaths += $providerName
        $componentIds += 'FronteraDllComponent'
        $fileIds += 'FronteraDll'
        $guids += if ($isReview) { '{769AECCB-43A5-42D1-8560-A536997BB328}' } else { '{BEC469AC-A056-4783-9178-3D7612D330AC}' }
    }
    Assert-PayloadEntries $payload
    $files = @{}
    foreach ($relative in $payloadPaths) {
        $limit = if ($relative -ceq 'Frontera.exe') { 16MB } elseif ($relative -ceq $providerName) { 5MB } else { 1MB }
        $files[$relative] = Open-PackageInput (Join-Path $payload ($relative.Replace('/', '\'))) $limit
    }
    $reviewSource = $reviewHash = $null
    if ($isReview) {
        $manifest = Open-PackageInput (Join-Path $payload $manifestName) 16KB
        $reviewSource = Assert-ReviewManifest $manifest $files
        $reviewHash = Get-StreamHash $manifest
    }

    $originalContent = Read-MsiContent $unsigned.Path $files $false $pairedAudit
    $status = if ($isReview) { 'frontera-helper-review-verified-offline' } else { 'frontera-helper-candidate-verified-offline' }
    $receipt = [ordered]@{
        status = $status; msi_path = $unsigned.Path; msi_sha256 = $unsigned.Sha256
        architecture = 'x64'; scope = 'per-machine'; product_version = $ProductVersion
        product_code = $originalContent.ProductCode; upgrade_code = $originalContent.UpgradeCode; package_code = $originalContent.PackageCode
        reviewed_source_id = $reviewSource; review_manifest_sha256 = $reviewHash
        components_checked = $fileIds.Count; cabinet_members_checked = $fileIds.Count; signing_verified = $false; not_for_distribution = $true
    }
    if ($pairedAudit) {
        $signedContent = Read-MsiContent $signed.Path $files $true $true
        Assert-MsiPair $originalContent $signedContent
        $evidence = [Frontera.Packaging.NativeReview]::VerifySignatureEvidenceOffline($signed.Stream, $signed.Path)
        $receipt['status'] = 'frontera-helper-signed-msi-verified-offline'
        $receipt['signed_msi_sha256'] = $signed.Sha256
        $receipt['msi_publisher_leaf_der_sha256'] = $evidence.PublisherLeafDerSha256
        $receipt['signing_verified'] = $true
    }
    Assert-PayloadEntries $payload
    [pscustomobject]$receipt
} finally {
    for ($i = $held.Count - 1; $i -ge 0; --$i) { $held[$i].Dispose() }
}
