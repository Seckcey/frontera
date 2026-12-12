#Requires -Version 5.1
[CmdletBinding(DefaultParameterSetName = 'Synthetic')]
param(
    [Parameter(Mandatory)][string]$ScratchParent,
    [Parameter(Mandatory, ParameterSetName = 'WithSignedArtifact')][string]$SignedArtifactPath,
    [Parameter(Mandatory, ParameterSetName = 'WithSignedArtifact')][string]$ExpectedSignedSha256,
    [Parameter(Mandatory, ParameterSetName = 'WithSignedArtifact')][string]$ExpectedPublisherLeafDerSha256
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$script:checks = 0
$utility = Join-Path $PSScriptRoot 'Update-FronteraPublisherEvidence.ps1'

function Check([bool]$Condition, [string]$Name) {
    if (!$Condition) { throw $Name }
    $script:checks++
}

function Invoke-OfflineCheck($Inputs) {
    $previousExit = Get-Variable -Scope Global -Name LASTEXITCODE -ValueOnly -ErrorAction SilentlyContinue
    try {
        $output = & $utility @Inputs
        $code = $LASTEXITCODE
        $result = ConvertFrom-Json -InputObject $output
        Check (($result.PSObject.Properties.Name -join ',') -ceq 'status,retrieval_requested' -and
            $result.status -is [string] -and $result.retrieval_requested -is [bool] -and !$result.retrieval_requested) (
            'The offline result contains only its status and a false retrieval indicator.')
        return @{ Status = $result.status; ExitCode = $code }
    } finally {
        $global:LASTEXITCODE = [int]$previousExit
    }
}

function Check-Refusal($Inputs, [string]$Status, [string]$Name) {
    $state = Invoke-OfflineCheck $Inputs
    Check ($state.Status -ceq $Status -and $state.ExitCode -eq 1) ($Name + ' returned ' + $state.Status)
}

function Check-SignerClassification {
    $type = [Frontera.Packaging.NativeReview]
    $marshal = [Runtime.InteropServices.Marshal]
    $signer = $type.GetNestedType('Signer', [Reflection.BindingFlags]::NonPublic)
    $inspect = $type.GetMethod('InspectSignerChain', [Reflection.BindingFlags]'Static,NonPublic')
    $strict = $type.GetMethod('RequireTrustedSigner', [Reflection.BindingFlags]'Static,NonPublic')
    Check ($strict.GetParameters().Count -eq 2) 'The original strict verifier guard remains callable.'
    $size = $marshal::SizeOf([type]$signer)
    $signerBuffer = $marshal::AllocHGlobal($size)
    $chain = $marshal::AllocHGlobal(12)
    try {
        $marshal::Copy((New-Object byte[] $size), 0, $signerBuffer, $size)
        $marshal::WriteInt32($signerBuffer, $size)
        $marshal::WriteInt32($signerBuffer, $marshal::OffsetOf($signer, 'CertificateCount').ToInt32(), 1)
        $errorOffset = $marshal::OffsetOf($signer, 'Error').ToInt32()
        $chainOffset = $marshal::OffsetOf($signer, 'Chain').ToInt32()
        $marshal::WriteInt32($chain, 12)
        foreach ($case in @(
            @('publisher', 0, 0, $true, 'trusted'),
            @('publisher', 0x00000040, 0, $true, 'missing'),
            @('timestamp', 0x01000000, 0x80092012, $true, 'missing'),
            @('publisher', 0x01000040, 0, $true, 'missing'),
            @('timestamp', 0, 0x80092013, $true, 'missing'),
            @('timestamp', 0x01000044, 0, $true, 'rejected'),
            @('publisher', 0x01000040, 0x80092010, $true, 'rejected'),
            @('timestamp', 0x01000040, 0x800B010C, $true, 'rejected'),
            @('publisher', 0x01000060, 0, $true, 'rejected'),
            @('publisher', 0x01000040, 0x800B0101, $true, 'rejected'),
            @('publisher', 0, 0, $false, 'rejected')
        )) {
            $role, $flags, $signerError, $chainAvailable, $expected = $case
            $marshal::WriteInt32($chain, 4, $flags)
            $marshal::WriteInt32($signerBuffer, $errorOffset, $signerError)
            $marshal::WriteIntPtr($signerBuffer, $chainOffset, $(if ($chainAvailable) { $chain } else { [IntPtr]::Zero }))
            $arguments = [object[]]@($signerBuffer, $role, $true, $false)
            try {
                $null = $inspect.Invoke($null, $arguments)
                $outcome = if ($arguments[3]) { 'missing' } else { 'trusted' }
            } catch {
                if ($_.Exception.GetBaseException() -isnot [IO.InvalidDataException]) { throw }
                $outcome = 'rejected'
            }
            Check ($outcome -ceq $expected) (
                'Unexpected ' + $role + ' classification for flags 0x' + $flags.ToString('X8'))
        }
    } finally {
        $marshal::FreeHGlobal($chain)
        $marshal::FreeHGlobal($signerBuffer)
    }
}

if (!('Frontera.Packaging.NativeReview' -as [type])) {
    Add-Type -Path (Join-Path $PSScriptRoot 'FronteraNativeReview.cs')
}
Check-SignerClassification

$parent = Get-Item -LiteralPath $ScratchParent -Force
if ($parent -isnot [IO.DirectoryInfo] -or $parent.FullName -cnotmatch '\A[A-Za-z]:\\' -or
    [IO.DriveInfo]::new($parent.Root.FullName).DriveType -ne [IO.DriveType]::Fixed) {
    throw 'Use a fixed local test scratch parent.'
}
for ($ancestor = $parent; $null -ne $ancestor; $ancestor = $ancestor.Parent) {
    if ($ancestor.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Use an ordinary test scratch path.' }
}
$workspace = Join-Path $parent.FullName ('frontera-publisher-evidence-test-' + [guid]::NewGuid().ToString('N'))
[Frontera.Packaging.NativeReview]::CreateNewDirectory($workspace)
$fixture = Join-Path $workspace 'Frontera.exe'
$junction = Join-Path $workspace 'junction'
$hardLink = Join-Path $workspace 'EightWestAgent.exe'
try {
    $build = @{
        TypeDefinition = 'public static class UnsignedEvidenceFixture { public static void Main() {} }'
        OutputType = 'ConsoleApplication'; OutputAssembly = $fixture
    }
    Add-Type @build
    $hash = (Get-FileHash -LiteralPath $fixture -Algorithm SHA256).Hash
    $lastWrite = [IO.File]::GetLastWriteTimeUtc($fixture)
    $inputs = @{ ArtifactPath = $fixture; ExpectedSignedSha256 = $hash; ExpectedPublisherLeafDerSha256 = 'A' * 64 }
    Check-Refusal $inputs 'signature-or-chain-rejected' 'A repinned unsigned executable'
    $bad = $inputs.Clone()
    $bad.ExpectedSignedSha256 = 'B' * 64
    Check-Refusal $bad 'signed-artifact-pin-mismatch' 'A mismatched signed-file pin'
    $bad = $inputs.Clone()
    $bad.Remove('ExpectedPublisherLeafDerSha256')
    Check-Refusal $bad 'invalid-approval-pins' 'An omitted publisher pin'
    $bad.ExpectedPublisherLeafDerSha256 = $fixture
    Check-Refusal $bad 'invalid-approval-pins' 'A malformed publisher pin without a value leak'
    foreach ($path in @('Frontera.exe', ('\\?\' + $fixture), ($fixture + ':extra'),
        (Join-Path $workspace '.\Frontera.exe'), (Join-Path $workspace 'unknown.exe'), (Join-Path $workspace 'EightWestAgent.msi'))) {
        $bad = $inputs.Clone()
        $bad.ArtifactPath = $path
        Check-Refusal $bad 'invalid-artifact-or-path' 'A relative, aliased or unsupported path'
    }

    $null = New-Item -ItemType Junction -Path $junction -Target $workspace
    $bad = $inputs.Clone()
    $bad.ArtifactPath = Join-Path $junction 'Frontera.exe'
    Check-Refusal $bad 'invalid-artifact-or-path' 'An aliased ancestor'
    $null = New-Item -ItemType HardLink -Path $hardLink -Target $fixture
    $bad.ArtifactPath = $hardLink
    Check-Refusal $bad 'invalid-artifact-or-path' 'An aliased file with a matching pin and supported name'
    [IO.File]::Delete($hardLink)

    foreach ($name in @('FronteraHelper.msi', 'agent-template-core.msi')) {
        $bad = $inputs.Clone()
        $bad.ArtifactPath = Join-Path $workspace $name
        [IO.File]::WriteAllBytes($bad.ArtifactPath, [byte[]]@(0xD0, 0xCF, 0x11, 0xE0))
        $bad.ExpectedSignedSha256 = (Get-FileHash -LiteralPath $bad.ArtifactPath -Algorithm SHA256).Hash
        Check-Refusal $bad 'signature-or-chain-rejected' 'A malformed installer using a supported filename'
    }

    Check ((Get-FileHash -LiteralPath $fixture -Algorithm SHA256).Hash -ceq $hash -and
        [IO.File]::GetLastWriteTimeUtc($fixture) -eq $lastWrite) 'The inspected executable was unchanged.'

    if ($PSCmdlet.ParameterSetName -ceq 'WithSignedArtifact') {
        $inputs = @{
            ArtifactPath = $SignedArtifactPath; ExpectedSignedSha256 = $ExpectedSignedSha256
            ExpectedPublisherLeafDerSha256 = $ExpectedPublisherLeafDerSha256
        }
        $state = Invoke-OfflineCheck $inputs
        Check (($state.Status -ceq 'publisher-evidence-verified-offline' -and $state.ExitCode -eq 0) -or
            ($state.Status -ceq 'offline-revocation-evidence-missing' -and $state.ExitCode -eq 1)) (
            'The signed input did not reach offline proof or the revocation-only decision. ' + $state.Status)
        $first = if ($ExpectedPublisherLeafDerSha256[0] -ceq '0') { '1' } else { '0' }
        $inputs.ExpectedPublisherLeafDerSha256 = $first + $ExpectedPublisherLeafDerSha256.Substring(1)
        Check-Refusal $inputs 'publisher-pin-mismatch' 'A trusted signature with a mismatched publisher pin'
    }
} finally {
    if ([IO.Directory]::Exists($junction)) { [IO.Directory]::Delete($junction, $false) }
    foreach ($entry in [IO.Directory]::EnumerateFiles($workspace)) { [IO.File]::Delete($entry) }
    [IO.Directory]::Delete($workspace, $false)
}
Write-Output ('Frontera publisher evidence: ' + $script:checks + ' offline assertions passed.')
