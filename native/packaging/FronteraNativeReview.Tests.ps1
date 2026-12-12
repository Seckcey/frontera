#Requires -Version 5.1
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$BuildDirectory,
    [string]$UnsignedAgentExecutable
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$utility = Join-Path $PSScriptRoot 'FronteraNativeReview.ps1'
$sourceId = '1111111111111111111111111111111111111111'
$tempParent = (Resolve-Path -LiteralPath ([IO.Path]::GetTempPath())).ProviderPath.TrimEnd('\')
$root = Join-Path $tempParent ('frontera-packaging-tests-' + [guid]::NewGuid().ToString('N'))
$null = New-Item -ItemType Directory -Path $root
$script:passed = 0

function Check([bool]$Condition, [string]$Name) {
    if (!$Condition) { throw $Name }
    $script:passed++
}

function Refuse([string]$Pattern, [string]$Name, [scriptblock]$Operation) {
    try { $null = & $Operation }
    catch {
        Check ($_.Exception.Message -match $Pattern) $Name
        return
    }
    throw "Unexpected acceptance: $Name"
}

function Hash([string]$Path) {
    return (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant()
}

function New-TestFolder([string]$Name) {
    return (New-Item -ItemType Directory -Path (Join-Path $root $Name)).FullName
}

function Copy-Inputs([string]$Source, [string]$Destination) {
    $null = New-Item -ItemType Directory -Path (Join-Path $Destination 'ui')
    foreach ($file in @('Frontera.exe', 'ui/index.html', 'ui/main.js', 'ui/style.css')) {
        Copy-Item -LiteralPath (Join-Path $Source $file) -Destination (Join-Path $Destination $file)
    }
}

function Write-StructuralTrailer([string]$Original, [string]$Destination, [switch]$NonzeroPadding) {
    # The trailer body is deliberately invalid CMS data. Only structural lineage can pass.
    $before = [IO.File]::ReadAllBytes($Original)
    $pe = [BitConverter]::ToInt32($before, 0x3c)
    $securityDirectory = switch ([BitConverter]::ToUInt16($before, $pe + 24)) {
        0x020b { $pe + 24 + 144 }
        0x010b { $pe + 24 + 128 }
        default { throw 'Unexpected test image type.' }
    }
    $pad = (8 - $before.Length % 8) % 8
    $offset = $before.Length + $pad
    $after = New-Object byte[] ($offset + 16)
    $before.CopyTo($after, 0)
    [BitConverter]::GetBytes([uint32]42).CopyTo($after, $pe + 24 + 64)
    [BitConverter]::GetBytes([uint32]$offset).CopyTo($after, $securityDirectory)
    [BitConverter]::GetBytes([uint32]16).CopyTo($after, $securityDirectory + 4)
    [BitConverter]::GetBytes([uint32]16).CopyTo($after, $offset)
    [BitConverter]::GetBytes([uint16]0x200).CopyTo($after, $offset + 4)
    [BitConverter]::GetBytes([uint16]2).CopyTo($after, $offset + 6)
    [Text.Encoding]::ASCII.GetBytes('NOT CMS!').CopyTo($after, $offset + 8)
    if ($NonzeroPadding) {
        Check ($pad -gt 0) 'The padding test uses a nonaligned original length.'
        $after[$before.Length] = 1
    }
    [IO.File]::WriteAllBytes($Destination, $after)
}

function Compare-StructuralImages([string]$Before, [string]$After, [switch]$Agent) {
    $a = [IO.File]::OpenRead($Before)
    try {
        $b = [IO.File]::OpenRead($After)
        try {
            if ($Agent) { [Frontera.Packaging.NativeReview]::RequireAgentSigningOnlyChanges($a, $b) }
            else { [Frontera.Packaging.NativeReview]::RequireSigningOnlyChanges($a, $b) }
        }
        finally { $b.Dispose() }
    } finally { $a.Dispose() }
}

function Test-SignatureEvidence {
    # The private chain guard consumes synthetic provider-sized buffers. No test trust entry or replacement signature is used.
    $marshal = [Runtime.InteropServices.Marshal]
    $review = [Frontera.Packaging.NativeReview]
    $signer = $review.GetNestedType('Signer', [Reflection.BindingFlags]::NonPublic)
    $guard = $review.GetMethod('RequireTrustedSigner', [Reflection.BindingFlags]'Static,NonPublic')
    $signerSize = $marshal::SizeOf([type]$signer)
    $signerBuffer = $marshal::AllocHGlobal($signerSize)
    $chain = $marshal::AllocHGlobal(12)
    try {
        $marshal::Copy((New-Object byte[] $signerSize), 0, $signerBuffer, $signerSize)
        $marshal::WriteInt32($signerBuffer, $signerSize)
        $marshal::WriteInt32($signerBuffer, $marshal::OffsetOf($signer, 'CertificateCount').ToInt32(), 1)
        $chainOffset = $marshal::OffsetOf($signer, 'Chain').ToInt32()
        $signerErrorOffset = $marshal::OffsetOf($signer, 'Error').ToInt32()
        $marshal::WriteIntPtr($signerBuffer, $chainOffset, $chain)
        $marshal::WriteInt32($chain, 12)
        foreach ($case in @(
            @('publisher', 0x01000040, 0, 'missing offline revocation evidence'),
            @('timestamp', 0x01000040, 0, 'missing offline revocation evidence'),
            @('publisher', 0, 0x80092013, 'missing offline revocation evidence'),
            @('publisher', 0x00000004, 0, 'a certificate is revoked'),
            @('timestamp', 0x01000044, 0, 'a certificate is revoked'),
            @('timestamp', 0x01000040, 0x800b010c, 'a certificate is revoked'),
            @('publisher', 0x01000040, 0x80092010, 'a certificate is revoked'),
            @('publisher', 0x01000041, 0, 'certificate chain verification failed'),
            @('timestamp', 0x01000040, 0x800b0101, 'certificate chain verification failed')
        )) {
            $role, $chainFlags, $signerError, $reason = $case
            $marshal::WriteInt32($chain, 4, $chainFlags)
            $marshal::WriteInt32($signerBuffer, $signerErrorOffset, $signerError)
            $diagnostic = '{0} failed offline verification.+{1}.+chain error 0x{2:X8}, signer error 0x{3:X8}' -f $role, $reason, $chainFlags, $signerError
            Refuse $diagnostic 'The chain rejection preserves the signer role, reason and exact codes.' {
                $guard.Invoke($null, [object[]]@($signerBuffer, $role))
            }
        }
        $marshal::WriteIntPtr($signerBuffer, $chainOffset, [IntPtr]::Zero)
        $marshal::WriteInt32($signerBuffer, $signerErrorOffset, 0x80092010)
        Refuse 'publisher.+a certificate is revoked.+chain unavailable, signer error 0x80092010' 'An explicit signer revocation is reported even without a chain.' {
            $guard.Invoke($null, [object[]]@($signerBuffer, 'publisher'))
        }
    } finally {
        $marshal::FreeHGlobal($chain)
        $marshal::FreeHGlobal($signerBuffer)
    }

    $evidence = $review.GetNestedType('SignatureEvidence')
    $create = $evidence.GetConstructors([Reflection.BindingFlags]'Instance,NonPublic')[0]
    $one = $create.Invoke([object[]]@('2026-12-09T22:31:32.364Z', ('1' * 64)))
    $other = $create.Invoke([object[]]@('2026-12-09T22:31:32.364Z', ('2' * 64)))
    Refuse 'same verified publisher leaf' 'The pair predicate rejects different verified DER digests.' {
        [Frontera.Packaging.NativeReview]::RequireSamePublisherLeaf($one, $other)
    }
    [Frontera.Packaging.NativeReview]::RequireSamePublisherLeaf($one, $one)
    Check $true 'The pair predicate accepts an equal verified DER digest.'
}

try {
    $firstParent = New-TestFolder 'first'
    $secondParent = New-TestFolder 'second'
    $first = & $utility -Stage -BuildDirectory $BuildDirectory -ReviewParent $firstParent -ReviewedSourceId $sourceId
    $second = & $utility -Stage -BuildDirectory $BuildDirectory -ReviewParent $secondParent -ReviewedSourceId $sourceId
    $manifest = Join-Path $first.directory 'review-manifest.json'
    Check ($first.status -ceq 'unsigned-review' -and $first.not_for_distribution) 'Stage explicitly marks the candidate unsigned and not for distribution.'
    Check ($first.review_manifest_sha256 -ceq $second.review_manifest_sha256 -and (Hash $manifest) -ceq $first.review_manifest_sha256) 'Staging is deterministic.'
    Check ($first.unsigned_exe_sha256 -ceq (Hash (Join-Path $BuildDirectory 'Frontera.exe'))) 'Staged executable has the exact build hash.'
    $entries = @(Get-ChildItem -LiteralPath $first.directory -Force)
    Check ($entries.Count -eq 3 -and @($entries.Name | Where-Object { $_ -cnotin @('Frontera.exe', 'ui', 'review-manifest.json') }).Count -eq 0) 'Compiler and test artifacts are not copied.'
    $manifestObject = Get-Content -LiteralPath $manifest -Raw | ConvertFrom-Json
    Check ($manifestObject.files.Count -eq 4 -and $manifestObject.reviewed_source_id -ceq $sourceId) 'Manifest records the externally supplied reviewed source ID and four payload files.'
    foreach ($item in $manifestObject.files) {
        $stagedFile = Join-Path $first.directory $item.path
        Check ($item.length -eq (Get-Item -LiteralPath $stagedFile).Length -and $item.sha256 -ceq (Hash $stagedFile) -and
            $item.sha256 -ceq (Hash (Join-Path $BuildDirectory $item.path))) "Exact stage bytes for $($item.path)"
    }

    Refuse 'create a new review directory' 'An existing candidate cannot be overwritten.' {
        & $utility -Stage -BuildDirectory $BuildDirectory -ReviewParent $firstParent -ReviewedSourceId $sourceId
    }
    Check ((Hash $manifest) -ceq $first.review_manifest_sha256) 'Overwrite refusal preserves the original manifest.'
    Refuse 'traversal' 'Parent traversal is rejected before path normalization.' {
        & $utility -Stage -BuildDirectory ($BuildDirectory + '\..\build') -ReviewParent $firstParent -ReviewedSourceId $sourceId
    }

    $badBuild = New-TestFolder 'bad-build'
    Copy-Inputs $first.directory $badBuild
    $badParent = New-TestFolder 'bad-parent'
    Refuse 'outside the build' 'Staging cannot write below the build directory.' {
        & $utility -Stage -BuildDirectory $badBuild -ReviewParent (Join-Path $badBuild 'ui') -ReviewedSourceId $sourceId
    }
    $extraUi = Join-Path $badBuild 'ui/extra.js'
    [IO.File]::WriteAllText($extraUi, 'unexpected')
    Refuse 'unexpected or missing' 'An extra UI payload is rejected.' {
        & $utility -Stage -BuildDirectory $badBuild -ReviewParent $badParent -ReviewedSourceId $sourceId
    }
    [IO.File]::Delete($extraUi)
    $missing = Join-Path $badBuild 'ui/style.css'
    [IO.File]::Delete($missing)
    Refuse 'unexpected or missing' 'A missing UI payload is rejected.' {
        & $utility -Stage -BuildDirectory $badBuild -ReviewParent $badParent -ReviewedSourceId $sourceId
    }
    Copy-Item -LiteralPath (Join-Path $first.directory 'ui/style.css') -Destination $missing
    [IO.File]::WriteAllText((Join-Path $badBuild 'Frontera.exe'), 'Invalid PE bytes')
    Refuse 'x64 Windows GUI PE' 'A non-PE binary is rejected.' {
        & $utility -Stage -BuildDirectory $badBuild -ReviewParent $badParent -ReviewedSourceId $sourceId
    }
    Check (@(Get-ChildItem -LiteralPath $badParent -Force).Count -eq 0) 'Bad inputs do not allocate an unsigned candidate.'

    $empty = New-TestFolder 'empty'
    $junction = Join-Path $root 'junction'
    try {
        $null = New-Item -ItemType Junction -Path $junction -Target $empty
        Refuse 'Reparse points' 'A reparse-point input root is rejected.' {
            & $utility -Stage -BuildDirectory $junction -ReviewParent $badParent -ReviewedSourceId $sourceId
        }
    } finally {
        if (Test-Path -LiteralPath $junction) { [IO.Directory]::Delete($junction, $false) }
    }

    $signed = New-TestFolder 'structural-trailer'
    Copy-Inputs $first.directory $signed
    $unsignedExe = Join-Path $first.directory 'Frontera.exe'
    $signedExe = Join-Path $signed 'Frontera.exe'
    Write-StructuralTrailer $unsignedExe $signedExe
    Compare-StructuralImages $unsignedExe $signedExe
    Check $true 'Structural lineage accepts only the documented signing fields and appended table.'
    $verify = @{
        Verify = $true; ReviewDirectory = $first.directory; SignedDirectory = $signed; ReviewedSourceId = $sourceId
        ExpectedReviewManifestSha256 = $first.review_manifest_sha256; ExpectedSignedExeSha256 = (Hash $signedExe)
    }
    Refuse 'Offline Authenticode verification failed' 'The structural test trailer cannot pass real signature verification.' {
        & $utility @verify
    }

    $wrongApproval = $verify.Clone()
    $wrongApproval.ExpectedSignedExeSha256 = '0' * 64
    Refuse 'externally approved signed bytes' 'An incorrect external signed hash is rejected.' { & $utility @wrongApproval }
    $wrongApproval = $verify.Clone()
    $wrongApproval.ExpectedReviewManifestSha256 = '0' * 64
    Refuse 'external manifest pin' 'An incorrect external manifest hash is rejected.' { & $utility @wrongApproval }
    $wrongApproval = $verify.Clone()
    $wrongApproval.ReviewedSourceId = '2' * 40
    Refuse 'external manifest pin' 'A different reviewed source ID cannot substitute for the approved one.' { & $utility @wrongApproval }

    $signedStyle = Join-Path $signed 'ui/style.css'
    $style = [IO.File]::ReadAllBytes($signedStyle)
    [IO.File]::AppendAllText($signedStyle, '/* changed */')
    Refuse 'differs from the reviewed bytes' 'Changed signed-candidate UI is rejected.' { & $utility @verify }
    [IO.File]::WriteAllBytes($signedStyle, $style)

    $image = [IO.File]::ReadAllBytes($signedExe)
    $pe = [BitConverter]::ToInt32($image, 0x3c)
    $firstSection = $pe + 24 + [BitConverter]::ToUInt16($image, $pe + 20)
    $raw = [BitConverter]::ToInt32($image, $firstSection + 20)
    $image[$raw] = $image[$raw] -bxor 1
    [IO.File]::WriteAllBytes($signedExe, $image)
    $verify.ExpectedSignedExeSha256 = Hash $signedExe
    Refuse 'outside the allowed signing fields' 'Even a correct external hash cannot authorize differently built executable bytes.' {
        & $utility @verify
    }

    $unaligned = Join-Path $root 'unaligned.bin'
    $padded = Join-Path $root 'padded.bin'
    $image = [IO.File]::ReadAllBytes($unsignedExe)
    if ($image.Length % 8 -eq 0) { $image += [byte]42 }
    [IO.File]::WriteAllBytes($unaligned, $image)
    Write-StructuralTrailer $unaligned $padded
    Compare-StructuralImages $unaligned $padded
    Check $true 'Structural lineage accepts required zero alignment padding.'
    Write-StructuralTrailer $unaligned $padded -NonzeroPadding
    Refuse 'padding must contain only zero bytes' 'Nonzero signing alignment padding is rejected.' {
        Compare-StructuralImages $unaligned $padded
    }

    Test-SignatureEvidence
    if ($UnsignedAgentExecutable) {
        $agentBefore = (Resolve-Path -LiteralPath $UnsignedAgentExecutable).ProviderPath
        $agentAfter = Join-Path (New-TestFolder 'agent-trailer') 'EightWestAgent.exe'
        Write-StructuralTrailer $agentBefore $agentAfter
        Compare-StructuralImages $agentBefore $agentAfter -Agent
        Check $true 'The reviewed managed agent accepts only the Authenticode structure changes.'
        Refuse 'x64 Windows GUI PE' 'The Frontera verifier still refuses a managed console agent.' {
            Compare-StructuralImages $agentBefore $agentAfter
        }

        Write-StructuralTrailer $unsignedExe $signedExe
        Refuse 'PE32 i386 console managed' 'The Milepost verifier refuses the native GUI helper.' {
            Compare-StructuralImages $unsignedExe $signedExe -Agent
        }
        $pair = @{
            VerifyPair = $true; ReviewDirectory = $first.directory; SignedDirectory = $signed; ReviewedSourceId = $sourceId
            ExpectedReviewManifestSha256 = $first.review_manifest_sha256; ExpectedSignedExeSha256 = (Hash $signedExe)
            UnsignedAgentExecutable = $agentBefore; SignedAgentExecutable = $agentAfter
            ExpectedUnsignedAgentExeSha256 = (Hash $agentBefore); ExpectedSignedAgentExeSha256 = (Hash $agentAfter)
        }
        Refuse 'Frontera executable.+Offline Authenticode verification failed' 'Structural trailers cannot qualify an offline pair.' {
            & $utility @pair
        }
        $badPair = $pair.Clone()
        $badPair.ExpectedReviewManifestSha256 = '0' * 64
        Refuse 'external manifest pin' 'Pair verification applies the helper manifest pin.' { & $utility @badPair }
        $badPair = $pair.Clone()
        $badPair.ExpectedUnsignedAgentExeSha256 = '0' * 64
        Refuse 'externally approved unsigned bytes' 'Pair verification applies the unsigned Milepost pin.' { & $utility @badPair }
        $badPair = $pair.Clone()
        $badPair.ExpectedSignedAgentExeSha256 = '0' * 64
        Refuse 'signed Milepost executable.+externally approved signed bytes' 'Pair verification applies the signed Milepost pin.' { & $utility @badPair }
        $badPair = $pair.Clone()
        $badPair.SignedAgentExecutable = $agentBefore
        $badPair.ExpectedSignedAgentExeSha256 = Hash $agentBefore
        Refuse 'PE32 i386 console managed.+embedded signature state' 'A matching pin cannot make an unsigned agent signed.' { & $utility @badPair }

        $agentImage = [IO.File]::ReadAllBytes($agentAfter)
        $agentPe = [BitConverter]::ToInt32($agentImage, 0x3c)
        $agentSection = $agentPe + 24 + [BitConverter]::ToUInt16($agentImage, $agentPe + 20)
        $agentRaw = [BitConverter]::ToInt32($agentImage, $agentSection + 20)
        $agentImage[$agentRaw] = $agentImage[$agentRaw] -bxor 1
        [IO.File]::WriteAllBytes($agentAfter, $agentImage)
        $pair.ExpectedSignedAgentExeSha256 = Hash $agentAfter
        Refuse 'outside the allowed signing fields' 'A newly pinned signed agent cannot change a reviewed code byte.' {
            & $utility @pair
        }
    }

    Write-Output "Frontera offline packaging: $passed assertions passed."
} finally {
    $fixed = (Resolve-Path -LiteralPath $root).ProviderPath
    $item = Get-Item -LiteralPath $fixed
    if ($fixed -ceq $root -and [IO.Path]::GetDirectoryName($fixed) -ieq $tempParent -and
        !($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        Remove-Item -LiteralPath $fixed -Recurse -ErrorAction Stop
    }
}
