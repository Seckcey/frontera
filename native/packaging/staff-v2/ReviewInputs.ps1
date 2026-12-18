Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (!('Frontera.Packaging.StaffV2.ReviewAssets' -as [type])) {
    Add-Type -Path (Join-Path $PSScriptRoot 'ReviewAssets.cs')
}
if (!('Frontera.Packaging.NativeReview' -as [type])) {
    Add-Type -Path (Join-Path (Split-Path -Parent $PSScriptRoot) 'FronteraNativeReview.cs')
}

$reviewPayloadPaths = @('Frontera.exe', 'BouncyCastle.Cryptography.dll', 'ui/index.html', 'ui/main.js', 'ui/style.css')
$reviewDllSha256 = '4f96977e9c67334742c683410b3a361258219f0d3084a5e0bc10fba96cf23a0d'
$reviewScriptSha256 = '287a22a25533309f89a6f17017ff8f4899e87a80cd2a2329740e5cebf9634ac6'
$reviewScriptLength = 592198
$reviewUtf8 = [Text.UTF8Encoding]::new($false, $true)

function New-ReviewLocks {
    [pscustomobject]@{
        Directories = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
        Handles = [Collections.Generic.List[IDisposable]]::new()
    }
}

function Close-ReviewLocks($Locks) {
    for ($i = $Locks.Handles.Count - 1; $i -ge 0; $i--) { $Locks.Handles[$i].Dispose() }
}

function Get-ReviewLocalPath([string]$Value) {
    if ($Value -cnotmatch '\A[A-Za-z]:[\\/]' -or $Value.Substring(3) -match '[:*?<>""|\x00-\x1f]') {
        throw 'Review inputs require a canonical fixed-drive path.'
    }
    $path = $Value.Replace('/', '\')
    if ($path.Length -gt 3 -and ($path.Substring(3).Split('\') -match '(^$|[. ]$)')) {
        throw 'Review paths cannot use empty components, traversal or trailing aliases.'
    }
    $root = [IO.Path]::GetPathRoot($path)
    if (![string]::Equals($path, [IO.Path]::GetFullPath($path), [StringComparison]::OrdinalIgnoreCase) -or
        [IO.DriveInfo]::new($root).DriveType -ne [IO.DriveType]::Fixed) {
        throw 'Review inputs require a canonical fixed-drive path.'
    }
    return $path
}

function Hold-ReviewDirectory($Locks, [string]$Value) {
    $path = Get-ReviewLocalPath $Value
    $lineage = [Collections.Generic.Stack[string]]::new()
    for ($dir = [IO.DirectoryInfo]::new($path); $null -ne $dir; $dir = $dir.Parent) { $lineage.Push($dir.FullName) }
    while ($lineage.Count) {
        $current = $lineage.Pop()
        if (!$Locks.Directories.Contains($current)) {
            $Locks.Handles.Add([Frontera.Packaging.StaffV2.ReviewAssets]::HoldDirectory($current))
            [void]$Locks.Directories.Add($current)
        }
    }
    return $path
}

function Open-ReviewFile($Locks, [string]$Value, [long]$Limit) {
    $path = Get-ReviewLocalPath $Value
    $null = Hold-ReviewDirectory $Locks ([IO.Path]::GetDirectoryName($path))
    $file = [Frontera.Packaging.StaffV2.ReviewAssets]::OpenFile($path)
    $Locks.Handles.Add($file)
    if ($file.Length -lt 1 -or $file.Length -gt $Limit) { throw 'Review file length exceeds its bound.' }
    return $file
}

function Get-ReviewSha([IO.Stream]$Stream) {
    $sha = [Security.Cryptography.SHA256]::Create()
    try {
        $Stream.Position = 0
        return [BitConverter]::ToString($sha.ComputeHash($Stream)).Replace('-', '').ToLowerInvariant()
    } finally { $Stream.Position = 0; $sha.Dispose() }
}

function Get-ReviewBytesSha([byte[]]$Bytes) {
    $stream = [IO.MemoryStream]::new($Bytes, $false)
    try { return (Get-ReviewSha $stream) } finally { $stream.Dispose() }
}

function Read-ReviewText([IO.FileStream]$Stream) {
    $reader = [IO.StreamReader]::new($Stream, $reviewUtf8, $false, 1024, $true)
    try { return $reader.ReadToEnd() } finally { $reader.Dispose(); $Stream.Position = 0 }
}

function ConvertTo-ReviewJson($Value) {
    return ((ConvertTo-Json -InputObject $Value -Depth 8 -Compress) + [char]10)
}

function Write-ReviewCopy([IO.Stream]$Source, [string]$Destination) {
    $dest = Get-ReviewLocalPath $Destination
    $target = [IO.File]::Open($dest, 'CreateNew', 'Write', 'None')
    try {
        [Frontera.Packaging.NativeReview]::RequireLocalFileIdentity($target, $dest)
        $Source.Position = 0
        $Source.CopyTo($target)
    } finally { $target.Dispose(); $Source.Position = 0 }
}

function Read-ReviewInputs($Locks, [string]$PayloadDirectory, [string]$BouncyCastlePath,
        [string]$BundlePath, [string]$InputPinsPath, [string]$ExpectedInputPinsSha256) {
    $root = Hold-ReviewDirectory $Locks $PayloadDirectory
    $pinStream = Open-ReviewFile $Locks $InputPinsPath 8KB
    $pinsHash = Get-ReviewSha $pinStream
    if ($pinsHash -ine $ExpectedInputPinsSha256) { throw 'Reviewed input pins SHA-256 differs.' }
    $pinText = Read-ReviewText $pinStream
    $pins = ConvertFrom-Json -InputObject $pinText
    $source = [ordered]@{
        native = $pins.source.native; browser = $pins.source.browser; agent = $pins.source.agent
    }
    foreach ($revision in $source.Values) {
        if ($revision -isnot [string] -or $revision -cnotmatch '\A[0-9a-f]{40}\z') { throw 'Reviewed source revision is missing or invalid.' }
    }
    if ($pins.resources.rcdata_42003_sha256 -cnotmatch '\A[0-9a-f]{64}\z' -or
        $pins.resources.rcdata_42004_sha256 -cne $reviewScriptSha256) { throw 'Reviewed staff resource pins differ.' }
    $trustedFiles = [ordered]@{}
    $files = [ordered]@{}
    foreach ($file in $reviewPayloadPaths) {
        $path = if ($file -ceq 'BouncyCastle.Cryptography.dll') { $BouncyCastlePath } else { Join-Path $root $file }
        $stream = Open-ReviewFile $Locks $path 8MB
        $digest = Get-ReviewSha $stream
        if ($file -ceq 'BouncyCastle.Cryptography.dll') {
            if ($stream.Length -ne 4885392 -or $digest -cne $reviewDllSha256 -or
                ([Reflection.AssemblyName]::GetAssemblyName((Get-ReviewLocalPath $path)).FullName -cne
                    'BouncyCastle.Cryptography, Version=2.0.0.0, Culture=neutral, PublicKeyToken=072edcf4a5328938')) {
                throw 'The approved Bouncy Castle 2.7.0 net461 DLL pin differs.'
            }
        }
        $trustedFiles[$file] = [ordered]@{ length = $stream.Length; sha256 = $digest }
        $files[$file] = $stream
    }

    $resources = [ordered]@{
        rcdata_42003_sha256 = $pins.resources.rcdata_42003_sha256
        rcdata_42004_sha256 = $reviewScriptSha256
    }
    $canonicalPins = [ordered]@{
        schema = 'frontera-staff-v2-inputs-v1'; source = $source; files = $trustedFiles; resources = $resources
    }
    if ($pinText -cne (ConvertTo-ReviewJson $canonicalPins)) { throw 'The canonical reviewed input pins differ from the locked files.' }

    $script = Open-ReviewFile $Locks $BundlePath 1MB
    if ($script.Length -ne $reviewScriptLength -or (Get-ReviewSha $script) -cne $reviewScriptSha256) {
        throw 'The independent production JavaScript bundle pin differs.'
    }
    [Frontera.Packaging.NativeReview]::RequireEmbeddedUi($files['Frontera.exe'], $files['ui/index.html'],
        $files['ui/main.js'], $files['ui/style.css'])
    $image = Get-ReviewLocalPath (Join-Path $root 'Frontera.exe')
    $manifest = [Frontera.Packaging.StaffV2.ReviewAssets]::ReadNeutralResource($image, 42003, 768)
    $bundle = [Frontera.Packaging.StaffV2.ReviewAssets]::ReadNeutralResource($image, 42004, 1MB)
    if ((Get-ReviewBytesSha $manifest) -cne $resources.rcdata_42003_sha256 -or
        $bundle.Length -ne $script.Length -or (Get-ReviewBytesSha $bundle) -cne $reviewScriptSha256) {
        throw 'Neutral RCDATA 42003 or 42004 differs from its reviewed pin.'
    }
    $nativeManifest = [Text.Encoding]::ASCII.GetString($manifest)
    $expectedSuffix = [string][char]10 + "bytes=$reviewScriptLength" + [char]10 + "sha256=$reviewScriptSha256" + [char]10 + 'wasm=1' + [char]10
    if ($nativeManifest -cnotmatch '\AFRONTERA-STAFF-HOST-1\nviewer=https://[a-z0-9.-]+(?::[0-9]+)?\nsocket=wss://[a-z0-9.-]+(?::[0-9]+)?\n' -or
        !$nativeManifest.EndsWith($expectedSuffix, [StringComparison]::Ordinal) -or $nativeManifest.Split([char]10).Length -ne 7) {
        throw 'Neutral staff manifest does not bind the exact bundled JavaScript.'
    }
    [pscustomobject]@{
        Files = $files; Source = $source; FileFacts = $trustedFiles; Resources = $resources; PinsSha256 = $pinsHash
    }
}
