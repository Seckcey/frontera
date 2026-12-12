#Requires -Version 5.1
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$BuildDirectory,
    [string]$UnsignedAgentExecutable,
    [string]$UnsignedCompanionExecutable,
    [string]$LegacyUnsignedExecutable
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if ($UnsignedCompanionExecutable -and !$UnsignedAgentExecutable) {
    throw 'Set tests require both unsigned companion and agent executables and a configured helper build.'
}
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

function Get-NumericResources([byte[]]$Image, [int]$Directory) {
    # Offsets in the genuine test build are used only to produce disposable mutations.
    $named = [BitConverter]::ToUInt16($Image, $Directory + 12)
    $count = [BitConverter]::ToUInt16($Image, $Directory + 14)
    $entries = @{}
    for ($index = 0; $index -lt $count; $index++) {
        $entry = $Directory + 16 + 8 * ($named + $index)
        $id = [int][BitConverter]::ToUInt32($Image, $entry)
        $entries[$id] = @{
            Entry = $entry
            Child = [int]([BitConverter]::ToUInt32($Image, $entry + 4) -band [uint32]0x7fffffff)
        }
    }
    return $entries
}

function Get-UiResourceLayout([byte[]]$Image) {
    $pe = [BitConverter]::ToInt32($Image, 0x3c)
    $resource = $pe + 24 + 128
    $rva = [BitConverter]::ToInt32($Image, $resource)
    $count = [BitConverter]::ToUInt16($Image, $pe + 6)
    $sections = $pe + 24 + [BitConverter]::ToUInt16($Image, $pe + 20)
    $owner = -1
    $neighbor = -1
    for ($index = 0; $index -lt $count; $index++) {
        $section = $sections + 40 * $index
        $address = [BitConverter]::ToInt32($Image, $section + 12)
        $size = [BitConverter]::ToInt32($Image, $section + 16)
        if ($rva -ge $address -and $rva -lt $address + $size) { $owner = $section }
        elseif ($size -gt 0 -and $size -lt [BitConverter]::ToInt32($Image, $resource + 4)) { $neighbor = $section }
    }
    Check ($owner -ge 0 -and $neighbor -ge 0) 'The genuine helper exposes resource and neighboring sections for mutation.'
    $base = [BitConverter]::ToInt32($Image, $owner + 20) + $rva - [BitConverter]::ToInt32($Image, $owner + 12)
    $types = Get-NumericResources $Image $base
    $names = Get-NumericResources $Image ($base + $types[10].Child)
    $indexLanguage = Get-NumericResources $Image ($base + $names[201].Child)
    $scriptLanguage = Get-NumericResources $Image ($base + $names[202].Child)
    $entry = $base + $indexLanguage[0].Child
    $layout = @{
        Directory = $resource; Rva = $rva; Section = $owner; Neighbor = $neighbor; Root = $base
        IndexId = $names[201].Entry; ScriptId = $names[202].Entry; IndexLanguage = $indexLanguage[0].Entry
        IndexEntry = $entry; ScriptEntry = $base + $scriptLanguage[0].Child
        IndexBytes = $base + [BitConverter]::ToInt32($Image, $entry) - $rva
    }
    if ($names.ContainsKey(204)) {
        $language = (Get-NumericResources $Image ($base + $names[204].Child))[0]
        $marker = $base + $language.Child
        $layout.MarkerId = $names[204].Entry
        $layout.MarkerLanguage = $language.Entry
        $layout.MarkerEntry = $marker
        $layout.MarkerBytes = $base + [BitConverter]::ToInt32($Image, $marker) - $rva
    }
    return $layout
}

function Test-EmbeddedUi([string]$Source, [string]$Legacy) {
    $build = New-TestFolder 'resource-build'
    $parent = New-TestFolder 'resource-review'
    Copy-Inputs $Source $build
    $exe = Join-Path $build 'Frontera.exe'
    $original = [IO.File]::ReadAllBytes($exe)
    $layout = Get-UiResourceLayout $original
    $resource = 'read-only embedded Frontera UI resource bundle'
    $mismatch = 'embedded Frontera UI differs from its locked sidecar'

    $cases = @(
        @{ Name = 'Changed embedded bytes with equal length'; Error = $mismatch; Change = {
                param($image) $image[$layout.IndexBytes] = $image[$layout.IndexBytes] -bxor 1
            } }
        @{ Name = 'Reordered embedded resources'; Error = $mismatch; Change = {
                param($image)
                $first = [BitConverter]::ToUInt32($image, $layout.IndexId + 4)
                $second = [BitConverter]::ToUInt32($image, $layout.ScriptId + 4)
                [BitConverter]::GetBytes($second).CopyTo($image, $layout.IndexId + 4)
                [BitConverter]::GetBytes($first).CopyTo($image, $layout.ScriptId + 4)
            } }
        @{ Name = 'A missing UI ordinal'; Error = $resource; Change = {
                param($image) [BitConverter]::GetBytes([uint32]200).CopyTo($image, $layout.IndexId)
            } }
        @{ Name = 'An ambiguous duplicate UI ordinal'; Error = $resource; Change = {
                param($image) [BitConverter]::GetBytes([uint32]201).CopyTo($image, $layout.ScriptId)
            } }
        @{ Name = 'A non-neutral UI language'; Error = $resource; Change = {
                param($image) [BitConverter]::GetBytes([uint32]1033).CopyTo($image, $layout.IndexLanguage)
            } }
        @{ Name = 'A missing resource directory in an otherwise valid PE'; Error = $resource; Change = {
                param($image) [Array]::Clear($image, $layout.Directory, 8)
            } }
        @{ Name = 'A resource table shorter than its root entries'; Error = $resource; Change = {
                param($image) [BitConverter]::GetBytes([uint32]16).CopyTo($image, $layout.Directory + 4)
            } }
        @{ Name = 'An empty embedded payload'; Error = $resource; Change = {
                param($image) [BitConverter]::GetBytes([uint32]0).CopyTo($image, $layout.IndexEntry + 4)
            } }
        @{ Name = 'An oversized embedded payload'; Error = $resource; Change = {
                param($image) [BitConverter]::GetBytes([uint32]((1024 * 1024) + 1)).CopyTo($image, $layout.IndexEntry + 4)
            } }
        @{ Name = 'A payload RVA outside the resource table'; Error = $resource; Change = {
                param($image) [BitConverter]::GetBytes([uint32]($layout.Rva - 4)).CopyTo($image, $layout.IndexEntry)
            } }
        @{ Name = 'A writable resource section'; Error = $resource; Change = {
                param($image)
                $flags = [BitConverter]::ToUInt32($image, $layout.Section + 36) -bor [uint32]2147483648
                [BitConverter]::GetBytes([uint32]$flags).CopyTo($image, $layout.Section + 36)
            } }
        @{ Name = 'An executable resource section'; Error = $resource; Change = {
                param($image)
                $flags = [BitConverter]::ToUInt32($image, $layout.Section + 36) -bor [uint32]0x20000000
                [BitConverter]::GetBytes([uint32]$flags).CopyTo($image, $layout.Section + 36)
            } }
        @{ Name = 'An ambiguous mapped resource section'; Error = $resource; Change = {
                param($image) [BitConverter]::GetBytes([uint32]$layout.Rva).CopyTo($image, $layout.Neighbor + 12)
            } }
        @{ Name = 'An ambiguous resource file range'; Error = $resource; Change = {
                param($image) [BitConverter]::GetBytes([uint32]$layout.Root).CopyTo($image, $layout.Neighbor + 20)
            } }
    )
    foreach ($case in $cases) {
        $changed = [byte[]]$original.Clone()
        & $case.Change $changed
        [IO.File]::WriteAllBytes($exe, $changed)
        Refuse $case.Error $case.Name {
            & $utility -Stage -BuildDirectory $build -ReviewParent $parent -ReviewedSourceId $sourceId
        }
    }
    if ($Legacy) {
        Copy-Item -LiteralPath $Legacy -Destination $exe -Force
        $legacyImage = [IO.File]::OpenRead($exe)
        try { [Frontera.Packaging.NativeReview]::RequireImage($legacyImage, $false) }
        finally { $legacyImage.Dispose() }
        Refuse $resource 'A genuine pre-bundle helper passes the PE check but cannot Stage.' {
            & $utility -Stage -BuildDirectory $build -ReviewParent $parent -ReviewedSourceId $sourceId
        }
    }
    $index = Join-Path $build 'ui/index.html'
    $script = Join-Path $build 'ui/main.js'
    $sidecar = [IO.File]::ReadAllBytes($script)
    [IO.File]::WriteAllBytes($exe, $original)
    [IO.File]::AppendAllText($script, '/* stale */')
    Refuse $mismatch 'An otherwise valid helper cannot Stage with a stale sidecar.' {
        & $utility -Stage -BuildDirectory $build -ReviewParent $parent -ReviewedSourceId $sourceId
    }

    $aliased = [byte[]]$original.Clone()
    [Array]::Copy($original, $layout.IndexEntry, $aliased, $layout.ScriptEntry, 16)
    [IO.File]::WriteAllBytes($exe, $aliased)
    [IO.File]::WriteAllBytes($script, [IO.File]::ReadAllBytes($index))
    Refuse $resource 'Even matching sidecars cannot authorize overlapping embedded payloads.' {
        & $utility -Stage -BuildDirectory $build -ReviewParent $parent -ReviewedSourceId $sourceId
    }
    Check (@(Get-ChildItem -LiteralPath $parent -Force).Count -eq 0) 'The embedded UI checks run before Stage creates a directory.'
    [IO.File]::WriteAllBytes($exe, $original)
    [IO.File]::WriteAllBytes($script, $sidecar)
    $fixed = & $utility -Stage -BuildDirectory $build -ReviewParent $parent -ReviewedSourceId $sourceId
    Check ($fixed.status -ceq 'unsigned-review') 'Restoring the exact resources and sidecars permits Stage.'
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

function Compare-StructuralImages([string]$Before, [string]$After, [switch]$Agent, [switch]$Companion) {
    $a = [IO.File]::OpenRead($Before)
    try {
        $b = [IO.File]::OpenRead($After)
        try {
            if ($Agent) { [Frontera.Packaging.NativeReview]::RequireAgentSigningOnlyChanges($a, $b) }
            elseif ($Companion) { [Frontera.Packaging.NativeReview]::RequireCompanionSigningOnlyChanges($a, $b) }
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
    $one = $create.Invoke([object[]]@('2026-12-09T22:31:32.364Z', ([byte[]]@(0x30, 1, 1))))
    $same = $create.Invoke([object[]]@('2026-12-09T22:31:33.364Z', ([byte[]]@(0x30, 1, 1))))
    $other = $create.Invoke([object[]]@('2026-12-09T22:31:32.364Z', ([byte[]]@(0x30, 1, 2))))
    Refuse 'same verified publisher leaf' 'The pair predicate rejects different verified DER bytes.' {
        [Frontera.Packaging.NativeReview]::RequireSamePublisherLeaf($one, $other)
    }
    [Frontera.Packaging.NativeReview]::RequireSamePublisherLeaf($one, $same)
    Check ($one.PublisherLeafDerSha256 -ceq $same.PublisherLeafDerSha256) 'The pair accepts matching verified certificate bytes.'
    [Frontera.Packaging.NativeReview]::RequireSamePublisherLeaf($one, $same, $same)
    Check $true 'The set accepts matching verified certificate bytes even when timestamps differ.'
    Refuse 'WestyDesktop.+same verified publisher leaf' 'The companion must have the exact verified certificate bytes.' {
        [Frontera.Packaging.NativeReview]::RequireSamePublisherLeaf($one, $same, $other)
    }
    Refuse 'same verified publisher leaf' 'Adding the companion never bypasses the existing pair comparison.' {
        [Frontera.Packaging.NativeReview]::RequireSamePublisherLeaf($one, $other, $same)
    }
    Refuse 'WestyDesktop.+same verified publisher leaf' 'The set cannot succeed without third signature evidence.' {
        [Frontera.Packaging.NativeReview]::RequireSamePublisherLeaf($one, $same, $null)
    }
}

function Test-ExecutableSet($Pair, [string]$UnsignedHelper, [string]$SignedHelper) {
    $companionBefore = (Resolve-Path -LiteralPath $UnsignedCompanionExecutable).ProviderPath
    $companionAfter = Join-Path (New-TestFolder 'companion-trailer') 'WestyDesktop.exe'
    Write-StructuralTrailer $companionBefore $companionAfter
    Compare-StructuralImages $companionBefore $companionAfter -Companion
    Check $true 'The actual x64 GUI managed companion accepts signing-only structural lineage.'
    Refuse 'x64 Windows GUI PE' 'Native Frontera verification rejects the managed GUI companion.' {
        Compare-StructuralImages $companionBefore $companionAfter
    }
    Refuse 'PE32 i386 console managed' 'The companion cannot satisfy the agent image type.' {
        Compare-StructuralImages $companionBefore $companionAfter -Agent
    }
    Refuse 'x64 Windows GUI managed WestyDesktop' 'The PE32 console agent cannot satisfy the companion image type.' {
        Compare-StructuralImages $Pair.UnsignedAgentExecutable $Pair.SignedAgentExecutable -Companion
    }
    Refuse 'x64 Windows GUI managed WestyDesktop' 'The native x64 helper cannot satisfy the managed companion image type.' {
        Compare-StructuralImages $UnsignedHelper $SignedHelper -Companion
    }

    $set = $Pair.Clone()
    $set.Remove('VerifyPair')
    $set.VerifySet = $true
    $set.UnsignedCompanionExecutable = $companionBefore
    $set.SignedCompanionExecutable = $companionAfter
    $set.ExpectedUnsignedCompanionExeSha256 = Hash $companionBefore
    $set.ExpectedSignedCompanionExeSha256 = Hash $companionAfter
    Refuse 'Frontera executable.+Offline Authenticode verification failed' 'A well-formed set of structural trailers cannot pass real signature verification.' {
        & $utility @set
    }
    $bad = $set.Clone()
    $bad.ExpectedUnsignedCompanionExeSha256 = '0' * 64
    Refuse 'reviewed WestyDesktop executable.+externally approved unsigned bytes' 'Set requires the independent reviewed companion pin.' { & $utility @bad }
    $bad = $set.Clone()
    $bad.ExpectedSignedCompanionExeSha256 = '0' * 64
    Refuse 'signed WestyDesktop executable.+externally approved signed bytes' 'Set requires the independent signed companion pin.' { & $utility @bad }
    $bad = $set.Clone()
    $bad.SignedCompanionExecutable = $companionBefore
    $bad.ExpectedSignedCompanionExeSha256 = Hash $companionBefore
    Refuse 'x64 Windows GUI managed WestyDesktop.+embedded signature state' 'A pin cannot turn an unsigned companion into a signed companion.' { & $utility @bad }

    $badPath = Join-Path (New-TestFolder 'wrong-companion-name') 'Another.exe'
    Copy-Item -LiteralPath $companionAfter -Destination $badPath
    $bad = $set.Clone()
    $bad.SignedCompanionExecutable = $badPath
    Refuse 'must be named WestyDesktop.exe' 'Matching signed bytes cannot substitute for the required file name.' { & $utility @bad }
    $bad = $set.Clone()
    $bad.UnsignedCompanionExecutable = $badPath
    $bad.ExpectedUnsignedCompanionExeSha256 = Hash $badPath
    Refuse 'must be named WestyDesktop.exe' 'The reviewed companion must also have the required file name.' { & $utility @bad }

    $image = [IO.File]::ReadAllBytes($companionAfter)
    $optional = [BitConverter]::ToInt32($image, 0x3c) + 24
    $lastReviewedByte = (Get-Item -LiteralPath $companionBefore).Length - 1
    $image[$lastReviewedByte] = $image[$lastReviewedByte] -bxor 1
    [IO.File]::WriteAllBytes($companionAfter, $image)
    $bad = $set.Clone()
    $bad.ExpectedSignedCompanionExeSha256 = Hash $companionAfter
    Refuse 'outside the allowed signing fields' 'A new signed pin cannot authorize a modified companion image.' { & $utility @bad }
    [BitConverter]::GetBytes([uint32]0).CopyTo($image, $optional + 112 + 14 * 8)
    [IO.File]::WriteAllBytes($companionAfter, $image)
    Refuse 'x64 Windows GUI managed WestyDesktop' 'A PE32+ GUI header cannot substitute for its locked CLR metadata.' {
        Compare-StructuralImages $companionBefore $companionAfter -Companion
    }
    Write-StructuralTrailer $companionBefore $companionAfter

    $helper = [IO.File]::ReadAllBytes($UnsignedHelper)
    $layout = Get-UiResourceLayout $helper
    Check ($layout.ContainsKey('MarkerEntry')) 'The configured test build has the neutral availability slot.'
    $mutations = @(
        @{ Name = 'missing'; Pattern = 'unambiguous read-only embedded Frontera UI'; Edit = {
            param($image) [BitConverter]::GetBytes([uint32]205).CopyTo($image, $layout.MarkerId)
        } }
        @{ Name = 'nonneutral'; Pattern = 'unambiguous read-only embedded Frontera UI'; Edit = {
            param($image) [BitConverter]::GetBytes([uint32]1033).CopyTo($image, $layout.MarkerLanguage)
        } }
        @{ Name = 'different'; Pattern = 'availability marker differs'; Edit = {
            param($image) $image[$layout.MarkerBytes] = $image[$layout.MarkerBytes] -bxor 1
        } }
        @{ Name = 'too-short'; Pattern = 'availability marker differs'; Edit = {
            param($image) [BitConverter]::GetBytes([uint32]19).CopyTo($image, $layout.MarkerEntry + 4)
        } }
        @{ Name = 'aliased'; Pattern = 'unambiguous read-only embedded Frontera UI'; Edit = {
            param($image) [Array]::Copy($image, $layout.IndexEntry, $image, $layout.MarkerEntry, 16)
        } }
    )
    foreach ($mutation in $mutations) {
        $build = New-TestFolder ('set-build-' + $mutation.Name)
        Copy-Inputs $set.ReviewDirectory $build
        $image = [byte[]]$helper.Clone()
        & $mutation.Edit $image
        [IO.File]::WriteAllBytes((Join-Path $build 'Frontera.exe'), $image)
        $review = & $utility -Stage -BuildDirectory $build -ReviewParent (New-TestFolder ('set-review-' + $mutation.Name)) -ReviewedSourceId $sourceId
        Check ($review.status -ceq 'unsigned-review') 'Stage still permits a helper with a matching UI triplet.'
        $bad = $set.Clone()
        $bad.ReviewDirectory = $review.directory
        $bad.ExpectedReviewManifestSha256 = $review.review_manifest_sha256
        Refuse $mutation.Pattern ('Set refuses the ' + $mutation.Name + ' marker even with a pinned review.') { & $utility @bad }
    }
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
    Test-EmbeddedUi $first.directory $LegacyUnsignedExecutable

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

    $staleUnsignedUi = Join-Path $second.directory 'ui/index.html'
    $staleManifest = Join-Path $second.directory 'review-manifest.json'
    $staleManifestObject = Get-Content -LiteralPath $staleManifest -Raw | ConvertFrom-Json
    $changedUi = [IO.File]::ReadAllBytes($staleUnsignedUi)
    $changedUi[0] = $changedUi[0] -bxor 1
    [IO.File]::WriteAllBytes($staleUnsignedUi, $changedUi)
    $staleManifestObject.files[1].sha256 = Hash $staleUnsignedUi
    $json = ConvertTo-Json -InputObject $staleManifestObject -Depth 4 -Compress
    [IO.File]::WriteAllBytes($staleManifest, [Text.Encoding]::UTF8.GetBytes($json + [char]10))
    $staleSigned = New-TestFolder 'stale-signed'
    Copy-Inputs $second.directory $staleSigned
    $staleSignedExe = Join-Path $staleSigned 'Frontera.exe'
    Write-StructuralTrailer (Join-Path $second.directory 'Frontera.exe') $staleSignedExe
    $staleReview = $verify.Clone()
    $staleReview.ReviewDirectory = $second.directory
    $staleReview.SignedDirectory = $staleSigned
    $staleReview.ExpectedReviewManifestSha256 = Hash $staleManifest
    $staleReview.ExpectedSignedExeSha256 = Hash $staleSignedExe
    Refuse 'embedded Frontera UI differs from its locked sidecar' 'Unsigned Verify rejects stale UI even when its manifest and signed sidecars agree.' {
        & $utility @staleReview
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

        if ($UnsignedCompanionExecutable) { Test-ExecutableSet $pair $unsignedExe $signedExe }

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
