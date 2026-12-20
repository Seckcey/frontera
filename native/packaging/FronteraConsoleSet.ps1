# The signed programs for the Windows screen, as they go into the Agent's installer: both programs, their manifest, its catalog
# and the upstream notices. Uses FronteraNativeReview.cs, which the caller has loaded.

function Open-ConsoleFile([string]$Directory, [string]$Name) {
    $stream = [Frontera.Packaging.NativeReview]::OpenPublisherEvidenceFile((Join-Path $Directory $Name))
    if ($stream.Length -le 0) { $stream.Dispose(); throw "The console file $Name is empty." }
    return $stream
}

# A file that was opened like that does not know its own name, and Windows needs it: it tells a catalog from a program by its ending.
function Get-ConsoleEvidence([IO.FileStream]$Stream, [string]$Directory, [string]$Name) {
    return [Frontera.Packaging.NativeReview]::VerifySignatureEvidenceOffline($Stream, (Join-Path $Directory $Name))
}

function Get-ConsoleHash([IO.FileStream]$Stream) {
    $Stream.Position = 0
    try { return (Get-FileHash -InputStream $Stream -Algorithm SHA256).Hash.ToLowerInvariant() } finally { $Stream.Position = 0 }
}

# Checks everything while it holds the files open, and then calls Then with them. `Pins` holds the approved digests of the unsigned
# and signed programs and of the manifest. `AgentHash` and `PublisherLeaf` come from the verified signed Agent of the same package.
function Invoke-WithConsoleSet([string]$UnsignedDirectory, [string]$SignedDirectory, [hashtable]$Pins, [string]$AgentHash,
        [string]$PublisherLeaf, [scriptblock]$ExpectedManifest, [scriptblock]$Then) {
    $pinNames = 'UnsignedPeer', 'UnsignedConsole', 'SignedPeer', 'SignedConsole', 'Manifest'
    if (!$Pins -or (Compare-Object -CaseSensitive $pinNames @($Pins.Keys)) -or @($Pins.Values | Where-Object { $_ -cnotmatch '\A[0-9a-f]{64}\z' }).Count) {
        throw 'Supply the five approved lowercase console digests.'
    }
    $names = 'Frontera.Peer.exe', 'Frontera.Console.exe', 'frontera-console.json', 'frontera-console.cat', 'libsodium-LICENSE.txt', 'Frontera-RTC-NOTICES.txt'
    $present = @(Get-ChildItem -LiteralPath $SignedDirectory -Force | ForEach-Object { $_.Name })
    if (Compare-Object -CaseSensitive $names $present) { throw 'The signed console folder must hold exactly the two programs, the manifest, its catalog and both notices.' }
    $held = [Collections.Generic.List[IDisposable]]::new()
    try {
        $signed = [ordered]@{}
        foreach ($name in $names) { $signed[$name] = Open-ConsoleFile $SignedDirectory $name; $held.Add($signed[$name]) }
        foreach ($notice in 'libsodium-LICENSE.txt','Frontera-RTC-NOTICES.txt') {
            $original = Open-ConsoleFile $UnsignedDirectory $notice
            $held.Add($original)
            if (!$original.Length -or (Get-ConsoleHash $original) -cne (Get-ConsoleHash $signed[$notice])) { throw "Mismatched $notice." }
        }
        foreach ($program in @('Frontera.Peer.exe', 'Peer', 'RequirePeerSigningOnlyChanges'), @('Frontera.Console.exe', 'Console', 'RequireSigningOnlyChanges')) {
            $name, $pin, $compare = $program
            $unsigned = Open-ConsoleFile $UnsignedDirectory $name
            $held.Add($unsigned)
            if ((Get-ConsoleHash $unsigned) -cne $Pins["Unsigned$pin"] -or (Get-ConsoleHash $signed[$name]) -cne $Pins["Signed$pin"]) {
                throw "$name does not match its approved digests."
            }
            [Frontera.Packaging.NativeReview]::$compare($unsigned, $signed[$name])
        }
        if ((Get-ConsoleHash $signed['frontera-console.json']) -cne $Pins.Manifest) { throw 'The console manifest does not match its approved digest.' }
        $reader = [IO.StreamReader]::new($signed['frontera-console.json'], [Text.UTF8Encoding]::new($false, $true), $false, 1024, $true)
        try { $manifest = $reader.ReadToEnd() } finally { $reader.Dispose(); $signed['frontera-console.json'].Position = 0 }
        if ($manifest -cne (& $ExpectedManifest $AgentHash $Pins.SignedPeer $Pins.SignedConsole)) { throw 'The console manifest does not name this signed Agent and these signed programs.' }
        foreach ($name in 'Frontera.Peer.exe', 'Frontera.Console.exe', 'frontera-console.cat') {
            $evidence = Get-ConsoleEvidence $signed[$name] $SignedDirectory $name
            if ($evidence.PublisherLeafDerSha256 -cne $PublisherLeaf) { throw "$name is signed with another certificate than the Agent." }
        }
        $vouched = Test-ConsoleCatalog (Join-Path $SignedDirectory 'frontera-console.cat') $signed['frontera-console.json']
        if (!$vouched) { throw 'The catalog does not vouch for exactly this console manifest.' }
        return (& $Then $signed)
    } finally {
        for ($i = $held.Count - 1; $i -ge 0; $i--) { $held[$i].Dispose() }
    }
}

# Windows compares a catalog with a whole folder, so the manifest gets a folder of its own.
function Test-ConsoleCatalog([string]$Catalog, [IO.FileStream]$Manifest) {
    $alone = Join-Path ([IO.Path]::GetTempPath()) ('frontera-console-manifest-' + [guid]::NewGuid().ToString('N'))
    [Frontera.Packaging.NativeReview]::CreateNewDirectory($alone)
    try {
        $copy = [IO.File]::Open((Join-Path $alone 'frontera-console.json'), 'CreateNew', 'Write', 'None')
        try { $Manifest.Position = 0; $Manifest.CopyTo($copy) } finally { $copy.Dispose(); $Manifest.Position = 0 }
        $result = Test-FileCatalog -CatalogFilePath $Catalog -Path $alone -Detailed
        return [string]$result.Status -ceq 'Valid' -and [string]$result.HashAlgorithm -ceq 'SHA256' -and $result.CatalogItems.Count -eq 1
    } finally { Remove-Item -LiteralPath $alone -Recurse -Force }
}
