#Requires -Version 5.1
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$ScratchParent,
    [Parameter(Mandatory)][string]$ReviewDirectory,
    [Parameter(Mandatory)][string]$ReviewedSourceId,
    [Parameter(Mandatory)][string]$ExpectedReviewManifestSha256,
    [Parameter(Mandatory)][string]$UnsignedAgentExecutable,
    [Parameter(Mandatory)][string]$UnsignedCompanionExecutable,
    [Parameter(Mandatory)][string]$UnsignedReviewMsi
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$wrapper = Join-Path $PSScriptRoot 'Test-FronteraSignedSet.ps1'
$parent = Get-Item -LiteralPath $ScratchParent -Force
if ($parent -isnot [IO.DirectoryInfo] -or $parent.FullName -notmatch '\A[A-Za-z]:\\' -or
    [IO.DriveInfo]::new($parent.Root.FullName).DriveType -ne [IO.DriveType]::Fixed) {
    throw 'Use a fixed local test scratch parent.'
}
for ($ancestor = $parent; $null -ne $ancestor; $ancestor = $ancestor.Parent) {
    if ($ancestor.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Reparse points are prohibited in test scratch.' }
}
$workspace = Join-Path $parent.FullName ('frontera-signed-set-test-' + [guid]::NewGuid().ToString('N'))
$null = New-Item -ItemType Directory -Path $workspace
$files = @('Frontera.exe', 'ui/index.html', 'ui/main.js', 'ui/style.css')
if (Test-Path -LiteralPath (Join-Path $ReviewDirectory 'BouncyCastle.Cryptography.dll')) {
    $files += 'BouncyCastle.Cryptography.dll'
}
$script:checks = 0

function Check([bool]$Good, [string]$Name) {
    if (!$Good) { throw $Name }
    $script:checks++
}

function Refuse([string]$Pattern, [string]$Name, [scriptblock]$Operation) {
    try { $null = & $Operation }
    catch {
        $reason = $_.Exception.GetBaseException().Message
        Check ($reason -match $Pattern) ($Name + ' produced an unexpected rejection. ' + $reason)
        return
    }
    throw "Unexpected acceptance: $Name"
}

function Hash-File([string]$Path) {
    return (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant()
}

function Copy-FixturePayload([string]$Path) {
    $null = New-Item -ItemType Directory -Path (Join-Path $Path 'ui')
    foreach ($file in $files) { [IO.File]::Copy((Join-Path $ReviewDirectory $file), (Join-Path $Path $file)) }
}

function Remove-TestDirectory([IO.DirectoryInfo]$Directory) {
    if ($Directory.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Unexpected reparse point in test scratch.' }
    foreach ($entry in $Directory.EnumerateFileSystemInfos()) {
        if ($entry.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Unexpected reparse point in test scratch.' }
        if ($entry -is [IO.DirectoryInfo]) { Remove-TestDirectory $entry }
        else { [IO.File]::Delete($entry.FullName) }
    }
    [IO.Directory]::Delete($Directory.FullName, $false)
}

try {
    $unsigned = Join-Path $workspace 'unsigned-input'
    Copy-FixturePayload $unsigned
    $arguments = @{
        ReviewDirectory = $ReviewDirectory; SignedDirectory = $unsigned; ReviewedSourceId = $ReviewedSourceId
        ExpectedReviewManifestSha256 = $ExpectedReviewManifestSha256
        ExpectedSignedExeSha256 = Hash-File (Join-Path $unsigned 'Frontera.exe')
        UnsignedAgentExecutable = $UnsignedAgentExecutable; SignedAgentExecutable = $UnsignedAgentExecutable
        ExpectedUnsignedAgentExeSha256 = Hash-File $UnsignedAgentExecutable
        ExpectedSignedAgentExeSha256 = Hash-File $UnsignedAgentExecutable
        UnsignedCompanionExecutable = $UnsignedCompanionExecutable; SignedCompanionExecutable = $UnsignedCompanionExecutable
        ExpectedUnsignedCompanionExeSha256 = Hash-File $UnsignedCompanionExecutable
        ExpectedSignedCompanionExeSha256 = Hash-File $UnsignedCompanionExecutable
        ProductVersion = '0.0.1'
        MsiPath = $UnsignedReviewMsi; ExpectedMsiSha256 = Hash-File $UnsignedReviewMsi
        SignedMsiPath = $UnsignedReviewMsi; ExpectedSignedMsiSha256 = Hash-File $UnsignedReviewMsi
    }
    $cmd = Get-Command -Name $wrapper
    $mandatory = @($cmd.ParameterSets[0].Parameters | Where-Object IsMandatory).Name
    Check ($cmd.ParameterSets.Count -eq 1 -and !$cmd.Parameters.ContainsKey('WithLockedPayload') -and
        !(Compare-Object -ReferenceObject @($arguments.Keys) -DifferenceObject $mandatory)) 'Every input and pin is mandatory in the sole wrapper mode.'
    $shell = Join-Path $env:SystemRoot 'System32/WindowsPowerShell/v1.0/powershell.exe'
    $missingPin = @('-NoProfile', '-NonInteractive', '-File', $wrapper)
    foreach ($key in $arguments.Keys) {
        if ($key -ne 'ExpectedSignedMsiSha256') { $missingPin += @(('-' + $key), $arguments[$key]) }
    }
    $previousExit = Get-Variable -Name LASTEXITCODE -Scope Global -ErrorAction SilentlyContinue
    $previousExitValue = if ($null -ne $previousExit) { $previousExit.Value }
    $ErrorActionPreference = 'Continue'
    try {
        $bindingFailure = & $shell @missingPin 2>&1
        $bindingExit = $LASTEXITCODE
    } finally {
        $ErrorActionPreference = 'Stop'
        if ($null -eq $previousExit) { Remove-Variable -Name LASTEXITCODE -Scope Global -ErrorAction SilentlyContinue }
        else { $global:LASTEXITCODE = $previousExitValue }
    }
    Check ($bindingExit -ne 0 -and ($bindingFailure | Out-String) -match 'ExpectedSignedMsiSha256') 'A real noninteractive invocation rejects an omitted final MSI pin.'
    foreach ($mode in @('Review', 'Candidate', 'VerifySet', 'WithLockedPayload')) {
        $bad = $arguments.Clone()
        $bad[$mode] = $true
        Refuse ('parameter name.+{0}' -f $mode) "A caller cannot set $mode." { & $wrapper @bad }
    }
    $bad = $arguments.Clone()
    $bad.ExpectedSignedMsiSha256 = 'invalid'
    Refuse 'does not match' 'A malformed final MSI pin fails binding.' { & $wrapper @bad }
    $bad = $arguments.Clone()
    $bad.ProductVersion = '256.1.2'
    Refuse 'outside the Windows Installer version range' 'An invalid product version never reaches a verifier.' { & $wrapper @bad }
    $bad = $arguments.Clone()
    $bad.ExpectedReviewManifestSha256 = '0' * 64
    Refuse 'external manifest pin' 'The real verifier rejects the wrong review manifest pin.' { & $wrapper @bad }
    $bad = $arguments.Clone()
    $bad.ExpectedSignedExeSha256 = '0' * 64
    Refuse 'externally approved signed bytes' 'The real verifier rejects the wrong helper executable pin.' { & $wrapper @bad }
    Refuse 'required embedded signature state' 'Real unsigned artifacts never enter the paired MSI audit.' { & $wrapper @arguments }
    $realChecks = $script:checks

    # The copies and the plain receipt objects below are only wrapper composition fixtures.
    # The production scripts remain untouched and no trusted signature is created.
    $fixture = Join-Path $workspace 'synthetic-contract'
    $fixturePayload = Join-Path $fixture 'verified-directory'
    Copy-FixturePayload $fixturePayload
    $fixtureWrapper = Join-Path $fixture 'Test-FronteraSignedSet.ps1'
    [IO.File]::Copy($wrapper, $fixtureWrapper)
    $arguments.MsiPath = Join-Path $fixture 'simulated-unsigned.msi'
    $arguments.SignedMsiPath = Join-Path $fixture 'simulated-final.msi'
    $arguments.ExpectedMsiSha256 = 'A' * 64
    $arguments.ExpectedSignedMsiSha256 = 'B' * 64
    $signedSetFixture = @{
        CallerArguments = $arguments; Directory = $fixturePayload; Active = $false; AuditCalls = 0
        SkipCallback = $false; OmitMsiProof = $false; ReleaseStream = $false
        ExeProof = @{
            status = 'signed-executable-set-verified-offline'; publisher = '8 West Ventures, LLC'
            reviewed_source_id = $arguments.ReviewedSourceId; review_manifest_sha256 = $arguments.ExpectedReviewManifestSha256.ToLowerInvariant()
            unsigned_exe_sha256 = $arguments.ExpectedSignedExeSha256; signed_exe_sha256 = $arguments.ExpectedSignedExeSha256
            milepost_unsigned_exe_sha256 = $arguments.ExpectedUnsignedAgentExeSha256; milepost_signed_exe_sha256 = $arguments.ExpectedSignedAgentExeSha256
            westy_desktop_unsigned_exe_sha256 = $arguments.ExpectedUnsignedCompanionExeSha256
            westy_desktop_signed_exe_sha256 = $arguments.ExpectedSignedCompanionExeSha256
            executable_matches_reviewed_image = $true; frontera_availability_marker_verified = $true
            publisher_leaf_der_sha256 = '1' * 64
        }
        MsiProof = @{
            status = 'frontera-helper-signed-msi-verified-offline'; signing_verified = $true; not_for_distribution = $true
            product_version = $arguments.ProductVersion; cabinet_members_checked = $files.Count; msi_publisher_leaf_der_sha256 = '2' * 64
            msi_sha256 = $arguments.ExpectedMsiSha256.ToLowerInvariant(); signed_msi_sha256 = $arguments.ExpectedSignedMsiSha256.ToLowerInvariant()
            product_code = '{B5EDF0EF-89E0-43F0-A0E7-2732EC7F6B41}'; package_code = '{B1C40488-968B-4F06-BFD5-17CCFBB3C53C}'
            upgrade_code = '{F53D597C-7D26-49FF-ABFE-8F630B069BDB}'
        }
    }

    $exeStub = {
        [CmdletBinding()]
        param([switch]$VerifySet, [scriptblock]$WithLockedPayload, $ReviewDirectory, $SignedDirectory, $ReviewedSourceId,
              $ExpectedReviewManifestSha256, $ExpectedSignedExeSha256, $UnsignedAgentExecutable, $SignedAgentExecutable,
              $ExpectedUnsignedAgentExeSha256, $ExpectedSignedAgentExeSha256, $UnsignedCompanionExecutable, $SignedCompanionExecutable,
              $ExpectedUnsignedCompanionExeSha256, $ExpectedSignedCompanionExeSha256)
        if (!$VerifySet -or $null -eq $WithLockedPayload -or $PSBoundParameters.Count -ne 15) { throw 'Synthetic VerifySet received the wrong mode.' }
        foreach ($key in $PSBoundParameters.Keys) {
            if ($key -notin @('VerifySet', 'WithLockedPayload') -and $PSBoundParameters[$key] -cne $signedSetFixture.CallerArguments[$key]) {
                throw 'Synthetic VerifySet received the wrong input.'
            }
        }
        $receipt = [pscustomobject]$signedSetFixture.ExeProof
        if ($signedSetFixture.SkipCallback) { return $receipt }
        $locks = [ordered]@{}
        try {
            foreach ($file in $files) {
                $locks[$file] = [IO.File]::Open((Join-Path $signedSetFixture.Directory $file), 'Open', 'Read', 'Read')
            }
            $signedSetFixture.Active = $true
            $signedSetFixture.CurrentStreams = $locks
            return (& $WithLockedPayload $receipt $signedSetFixture.Directory $locks)
        } finally {
            $signedSetFixture.Active = $false
            foreach ($stream in $locks.Values) { $stream.Dispose() }
        }
    }
    $msiStub = {
        [CmdletBinding()]
        param([switch]$Candidate, $MsiPath, $ExpectedMsiSha256, $PayloadDirectory, $ProductVersion, $SignedMsiPath, $ExpectedSignedMsiSha256)
        if (!$Candidate -or !$signedSetFixture.Active -or $PayloadDirectory -cne $signedSetFixture.Directory -or $PSBoundParameters.Count -ne 7) {
            throw 'Synthetic MSI audit was not invoked in the verified directory while the callback held the payload.'
        }
        foreach ($key in @('MsiPath','ExpectedMsiSha256','ProductVersion','SignedMsiPath','ExpectedSignedMsiSha256')) {
            if ($PSBoundParameters[$key] -cne $signedSetFixture.CallerArguments[$key]) { throw 'Synthetic MSI audit received the wrong input.' }
        }
        $opened = $null
        try { $opened = [IO.File]::Open((Join-Path $PayloadDirectory 'Frontera.exe'), 'Open', 'ReadWrite', 'None') }
        catch {
            if (($_.Exception.GetBaseException().HResult -band 0xffff) -ne 32) { throw }
        }
        if ($null -ne $opened) { $opened.Dispose(); throw 'Synthetic MSI audit found an unlocked helper.' }
        $signedSetFixture.AuditCalls++
        if ($signedSetFixture.ReleaseStream) { $signedSetFixture.CurrentStreams['Frontera.exe'].Dispose() }
        if (!$signedSetFixture.OmitMsiProof) { return [pscustomobject]$signedSetFixture.MsiProof }
    }
    [IO.File]::WriteAllText((Join-Path $fixture 'FronteraNativeReview.ps1'), $exeStub.ToString())
    [IO.File]::WriteAllText((Join-Path $fixture 'Test-FronteraPackage.ps1'), $msiStub.ToString())

    $syntheticReceipt = & $fixtureWrapper @arguments
    Check ($syntheticReceipt.status -ceq 'frontera-helper-signed-set-verified-offline' -and $signedSetFixture.AuditCalls -eq 1 -and
        !$signedSetFixture.Active -and $syntheticReceipt.not_for_distribution -and
        $syntheticReceipt.executable_publisher_leaf_der_sha256 -ceq ('1' * 64) -and
        $syntheticReceipt.msi_publisher_leaf_der_sha256 -ceq ('2' * 64) -and
        $syntheticReceipt.msi_sha256 -ceq ('a' * 64) -and $syntheticReceipt.signed_msi_sha256 -ceq ('b' * 64) -and
        $syntheticReceipt.package_code -ceq $signedSetFixture.MsiProof.package_code) 'Synthetic receipt composition holds both independent publisher evidence values.'

    $signedSetFixture.SkipCallback = $true
    Refuse 'did not complete the locked signed set audit' 'A lone executable receipt cannot become a signed set.' { & $fixtureWrapper @arguments }
    Check ($signedSetFixture.AuditCalls -eq 1) 'The MSI audit is never called outside the locked callback.'
    $signedSetFixture.SkipCallback = $false
    $signedSetFixture.ExeProof.milepost_signed_exe_sha256 = '3' * 64
    Refuse 'milepost_signed_exe_sha256 pin' 'A mismatched executable receipt cannot reach MSI audit.' { & $fixtureWrapper @arguments }
    Check ($signedSetFixture.AuditCalls -eq 1) 'The MSI audit is skipped for mismatched executable evidence.'
    $signedSetFixture.ExeProof.milepost_signed_exe_sha256 = $arguments.ExpectedSignedAgentExeSha256
    $signedSetFixture.OmitMsiProof = $true
    Refuse 'complete signed MSI audit receipt' 'A missing audit receipt cannot become a signed set.' { & $fixtureWrapper @arguments }
    $signedSetFixture.OmitMsiProof = $false
    $signedSetFixture.ReleaseStream = $true
    Refuse 'did not hold the helper payload read-only' 'A stream released during the audit invalidates the aggregate receipt.' { & $fixtureWrapper @arguments }
    $signedSetFixture.ReleaseStream = $false

    foreach ($field in @('msi_sha256','signed_msi_sha256')) {
        $saved = $signedSetFixture.MsiProof[$field]
        $signedSetFixture.MsiProof[$field] = '3' * 64
        Refuse 'both externally approved MSI pins' "A synthetic mismatch in $field is refused." { & $fixtureWrapper @arguments }
        $signedSetFixture.MsiProof[$field] = $saved
    }
    foreach ($case in @(
        @{ Field = 'status'; Value = 'frontera-helper-candidate-verified-offline' }
        @{ Field = 'signing_verified'; Value = $false }
        @{ Field = 'signing_verified'; Value = 'true' }
        @{ Field = 'not_for_distribution'; Value = $false }
        @{ Field = 'cabinet_members_checked'; Value = 3 }
        @{ Field = 'product_version'; Value = '1.0.0' }
        @{ Field = 'msi_publisher_leaf_der_sha256'; Value = 'invalid' }
    )) {
        $saved = $signedSetFixture.MsiProof[$case.Field]
        $signedSetFixture.MsiProof[$case.Field] = $case.Value
        Refuse 'complete signed MSI audit receipt' ('Rejects invalid synthetic ' + $case.Field + '.') { & $fixtureWrapper @arguments }
        $signedSetFixture.MsiProof[$case.Field] = $saved
    }
    $signedSetFixture.MsiProof.upgrade_code = '{00000000-0000-0000-0000-000000000000}'
    Refuse 'invalid installer identity' 'An empty upgrade identity is refused.' { & $fixtureWrapper @arguments }

    # Keep the synthetic executable callback isolated while exercising the real MSI auditor's refusals.
    $compositionChecks = $script:checks - $realChecks
    foreach ($file in @('Test-FronteraPackage.ps1', 'FronteraPackageAudit.cs')) {
        [IO.File]::Copy((Join-Path $PSScriptRoot $file), (Join-Path $fixture $file), $true)
    }
    $arguments.MsiPath = $UnsignedReviewMsi
    $arguments.SignedMsiPath = Join-Path $fixture 'unsigned-as-final.msi'
    $originalPin = Hash-File $UnsignedReviewMsi
    $altered = [IO.File]::ReadAllBytes($UnsignedReviewMsi) + [byte]0
    [IO.File]::WriteAllBytes($arguments.SignedMsiPath, $altered)
    $finalPin = Hash-File $arguments.SignedMsiPath
    $arguments.ExpectedMsiSha256 = 'a' * 64
    $arguments.ExpectedSignedMsiSha256 = $finalPin
    Refuse 'MSI SHA-256 differs from the expected package pin' 'The real audit rejects an incorrect original MSI pin in the callback.' { & $fixtureWrapper @arguments }
    $arguments.ExpectedMsiSha256 = $originalPin
    $arguments.ExpectedSignedMsiSha256 = 'b' * 64
    Refuse 'Signed MSI SHA-256 differs from the expected package pin' 'The real audit rejects an incorrect final MSI pin in the callback.' { & $fixtureWrapper @arguments }
    $arguments.ExpectedSignedMsiSha256 = $originalPin
    Refuse 'Unsigned and signed MSI SHA-256 pins must be distinct' 'One original hash cannot serve as the signed MSI pin.' { & $fixtureWrapper @arguments }
    $arguments.ExpectedSignedMsiSha256 = $finalPin
    Refuse 'Unexpected MSI summary or architecture' 'Matching pins do not let the unsigned review MSI substitute for the candidate.' { & $fixtureWrapper @arguments }

    Write-Output ('Frontera signed set: {0} real refusal and binding checks, {1} synthetic composition checks, {2} isolated real MSI refusal checks passed.' -f
        $realChecks, $compositionChecks, ($script:checks - $realChecks - $compositionChecks))
} finally {
    $scratch = Get-Item -LiteralPath $workspace -Force
    if ($scratch.FullName -ine $workspace -or $scratch.Parent.FullName -ine $parent.FullName) {
        throw 'Test scratch no longer resolves to its original location.'
    }
    Remove-TestDirectory $scratch
}
