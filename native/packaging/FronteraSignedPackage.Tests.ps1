#Requires -Version 5.1
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$ReviewMsi,
    [Parameter(Mandatory)][ValidatePattern('\A[0-9a-fA-F]{64}\z')][string]$ReviewMsiSha256,
    [Parameter(Mandatory)][string]$ReviewDirectory
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$audit = Join-Path $PSScriptRoot 'Test-FronteraPackage.ps1'
$script:passed = 0

function Check([bool]$Pass, [string]$Message) {
    if (!$Pass) { throw $Message }
    $script:passed++
}

function Refuse([string]$Pattern, [scriptblock]$Operation) {
    try { $null = & $Operation }
    catch {
        $message = $_.Exception.GetBaseException().Message
        Check ($message -match $Pattern) ("Unexpected refusal: " + $message)
        return
    }
    throw "Audit unexpectedly accepted a case meant to fail for $Pattern."
}

function Hash-File([string]$Path) {
    return (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant()
}

# Exercise the actual production comparison and byte reader independently of the signing gate.
# Only function declarations are loaded. The audit entry point cannot run in this test scope.
$tokens = $parseErrors = $null
$ast = [Management.Automation.Language.Parser]::ParseFile($audit, [ref]$tokens, [ref]$parseErrors)
if ($parseErrors) { throw 'Could not parse the auditor.' }
$testFunctions = @(
    'Release-PackageCom', 'Read-MsiRows', 'Assert-ExactRows', 'Get-MsiStreamNames',
    'Read-MsiStream', 'Get-StreamHash', 'Get-MsiStreamDigest', 'Assert-MsiPair'
)
foreach ($name in $testFunctions) {
    $declaration = @($ast.EndBlock.Statements | Where-Object {
        $_ -is [Management.Automation.Language.FunctionDefinitionAst] -and $_.Name -ceq $name
    })
    if ($declaration.Count -ne 1) { throw "Expected one auditor helper named $name." }
    . ([scriptblock]::Create($declaration[0].Extent.Text))
}

function Read-FixtureStreams([string]$Path) {
    $installer = New-Object -ComObject WindowsInstaller.Installer
    $database = $null
    try {
        $database = $installer.OpenDatabase($Path, 0)
        $names = @(Get-MsiStreamNames $false)
        [pscustomobject]@{
            Names = @(Read-MsiRows 'SELECT `Name` FROM `_Streams`' $names)
            Cabinet = Read-MsiStream 'frontera.cab' 24MB
            Summary = Read-MsiStream ([string][char]5 + 'SummaryInformation') 64KB
        }
    } finally {
        Release-PackageCom $database
        Release-PackageCom $installer
    }
}

function Rewrite-FixtureMetadata([string]$Path, [string]$CabinetPath) {
    $installer = New-Object -ComObject WindowsInstaller.Installer
    $database = $view = $parameter = $summary = $null
    try {
        $database = $installer.OpenDatabase($Path, 1)
        if ($CabinetPath) {
            $view = $database.OpenView('UPDATE `_Streams` SET `Data`=? WHERE `Name`=''frontera.cab''')
            $parameter = $installer.CreateRecord(1)
            $null = $parameter.SetStream(1, $CabinetPath)
            $null = $view.Execute($parameter)
            $null = $view.Close()
        } else {
            $summary = $database.SummaryInformation(20)
            $summary.Property(13) = [datetime]::new(2025, 1, 2, 3, 4, 5)
            $null = $summary.Persist()
        }
        $null = $database.Commit()
    } finally {
        Release-PackageCom $summary
        Release-PackageCom $parameter
        Release-PackageCom $view
        Release-PackageCom $database
        Release-PackageCom $installer
    }
}

$base = @{
    MsiPath = $ReviewMsi; ExpectedMsiSha256 = $ReviewMsiSha256
    PayloadDirectory = $ReviewDirectory; ProductVersion = '0.0.1'
}
$files = @('Frontera.exe', 'ui/index.html', 'ui/main.js', 'ui/style.css')
if ([IO.File]::Exists((Join-Path $ReviewDirectory 'BouncyCastle.Cryptography.dll'))) {
    $files += 'BouncyCastle.Cryptography.dll'
}
$review = & $audit @base -Review
Check ($review.status -ceq 'frontera-helper-review-verified-offline' -and !$review.signing_verified -and
    $review.cabinet_members_checked -eq $files.Count -and $null -eq $review.PSObject.Properties['signed_msi_sha256']) 'Review keeps its existing content-only receipt.'

Refuse 'both signed MSI path and SHA-256' { & $audit @base -Candidate -SignedMsiPath $ReviewMsi }
Refuse 'both signed MSI path and SHA-256' { & $audit @base -Candidate -ExpectedSignedMsiSha256 ('a' * 64) }
Refuse 'parameter set' { & $audit @base -Review -SignedMsiPath $ReviewMsi -ExpectedSignedMsiSha256 ('a' * 64) }
Refuse 'switch enabled' { & $audit @base -Candidate:$false -SignedMsiPath $ReviewMsi -ExpectedSignedMsiSha256 ('a' * 64) }
Refuse 'pins must be distinct' { & $audit @base -Candidate -SignedMsiPath $ReviewMsi -ExpectedSignedMsiSha256 $ReviewMsiSha256 }
Refuse 'paths must be distinct' { & $audit @base -Candidate -SignedMsiPath $ReviewMsi -ExpectedSignedMsiSha256 ('a' * 64) }

$temp = [IO.Path]::GetFullPath([IO.Path]::GetTempPath())
$workspace = Join-Path $temp ('frontera-signed-msi-test-' + [guid]::NewGuid().ToString('N'))
$null = New-Item -ItemType Directory -Path $workspace
try {
    # Every copy retains the baseline review's unconditional block and suppressed actions.
    $changedSummary = Join-Path $workspace 'summary-copy.msi'
    $changedCabinet = Join-Path $workspace 'cabinet-copy.msi'
    [IO.File]::Copy($ReviewMsi, $changedSummary)
    [IO.File]::Copy($ReviewMsi, $changedCabinet)
    Rewrite-FixtureMetadata $changedSummary ''
    Refuse 'Signed MSI SHA-256' { & $audit @base -Candidate -SignedMsiPath $changedSummary -ExpectedSignedMsiSha256 ('a' * 64) }

    $originalStreams = Read-FixtureStreams $ReviewMsi
    $original = [pscustomobject]@{
        ProductCode = $review.product_code; PackageCode = $review.package_code; UpgradeCode = $review.upgrade_code
        SummarySha256 = Get-MsiStreamDigest $originalStreams.Summary
        CabinetSha256 = Get-MsiStreamDigest $originalStreams.Cabinet
    }
    Assert-MsiPair $original $original.PSObject.Copy()
    Check $true 'Identical verified content can proceed to the distinct MSI trust gate.'
    foreach ($property in @('ProductCode', 'PackageCode', 'UpgradeCode')) {
        $changedIdentity = $original.PSObject.Copy()
        $changedIdentity.$property = '{00000000-0000-4000-8000-000000000000}'
        Refuse 'product, package or upgrade code differs' { Assert-MsiPair $original $changedIdentity }
    }
    $summaryCopy = $original.PSObject.Copy()
    $summaryCopy.SummarySha256 = Get-MsiStreamDigest (Read-FixtureStreams $changedSummary).Summary
    Refuse 'raw summary stream differs' { Assert-MsiPair $original $summaryCopy }

    # Changing the CAB's set ID preserves all decoded files, but changes the raw stream.
    [byte[]]$cabinet = $originalStreams.Cabinet.Clone()
    $cabinet[32] = $cabinet[32] -bxor 1
    $replacement = Join-Path $workspace 'substitute.cab'
    [IO.File]::WriteAllBytes($replacement, $cabinet)
    Rewrite-FixtureMetadata $changedCabinet $replacement
    $stillReview = & $audit -MsiPath $changedCabinet -ExpectedMsiSha256 (Hash-File $changedCabinet) -PayloadDirectory $ReviewDirectory -ProductVersion '0.0.1' -Review
    Check ($stillReview.cabinet_members_checked -eq $files.Count) 'A content-equivalent CAB still passes the isolated content-only audit.'
    $cabinetCopy = $original.PSObject.Copy()
    $cabinetCopy.CabinetSha256 = Get-MsiStreamDigest (Read-FixtureStreams $changedCabinet).Cabinet
    Refuse 'raw cabinet stream differs' { Assert-MsiPair $original $cabinetCopy }

    $signedNames = @(Get-MsiStreamNames $true)
    $signature = [string][char]5 + 'DigitalSignature'
    $extended = [string][char]5 + 'MsiDigitalSignatureEx'
    Assert-ExactRows 'signature stream' ($originalStreams.Names + @($signature, $extended)) $signedNames
    Check $true 'Only the expected two Windows Installer signature stream names are permitted.'
    Refuse 'signature stream' { Assert-ExactRows 'signature stream' ($originalStreams.Names + $signature) $signedNames }
    Refuse 'signature stream' { Assert-ExactRows 'signature stream' ($originalStreams.Names + @($signature, $extended, 'extra')) $signedNames }
    Refuse 'signature stream' { Assert-ExactRows 'signature stream' ($originalStreams.Names + @($signature, $extended.ToUpperInvariant())) $signedNames }
    Refuse 'unsigned stream' { Assert-ExactRows 'unsigned stream' ($originalStreams.Names + @($signature, $extended)) @(Get-MsiStreamNames $false) }

    $payload = Join-Path $workspace 'candidate-files'
    $null = New-Item -ItemType Directory -Path (Join-Path $payload 'ui')
    foreach ($relative in $files) {
        [IO.File]::Copy((Join-Path $ReviewDirectory $relative), (Join-Path $payload $relative))
    }
    $base.PayloadDirectory = $payload
    Refuse 'summary|Property' {
        & $audit @base -Candidate -SignedMsiPath $changedSummary -ExpectedSignedMsiSha256 (Hash-File $changedSummary)
    }

    $stream = [IO.File]::Open($ReviewMsi, 'Open', 'Read', 'Read')
    try {
        Refuse 'Offline Authenticode verification failed' {
            [Frontera.Packaging.NativeReview]::VerifySignatureEvidenceOffline($stream, $stream.Name)
        }
    } finally { $stream.Dispose() }
    Check ((Hash-File $ReviewMsi) -ceq $ReviewMsiSha256.ToLowerInvariant()) 'The independently pinned review package was never modified.'
    "Frontera paired MSI audit: $script:passed checks passed."
} finally {
    $item = Get-Item -LiteralPath $workspace -Force
    if ($item.FullName -ine $workspace -or $item.Parent.FullName -ine $temp.TrimEnd('\') -or
        ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'Cannot verify the disposable cleanup path.' }
    Remove-Item -LiteralPath $item.FullName -Recurse -Force
}
