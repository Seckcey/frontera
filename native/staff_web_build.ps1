function Get-FronteraStaffHostname([string] $Origin, [string] $Scheme) {
    $label = '[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?'
    $pattern = '\A' + $Scheme + '://(' + $label + '(?:\.' + $label + ')+)(?::([1-9][0-9]{0,4}))?\z'
    if ($Origin -cnotmatch $pattern) { throw "Staff host requires a canonical $Scheme origin." }
    $name = $Matches[1]
    $port = $Matches[2]
    $labels = $name.Split('.')
    if ($name.Length -gt 253 -or $labels[-1] -cnotmatch '\A[a-z]{2,63}\z' -or
        ($labels | Where-Object { $_.StartsWith('xn--', [StringComparison]::Ordinal) }) -or
        ($port -and ([int]$port -eq 443 -or [int]$port -gt 65535))) {
        throw "Staff host requires a canonical public DNS origin."
    }
    foreach ($reserved in @('alt', 'arpa', 'corp', 'example', 'home', 'internal', 'intranet', 'invalid', 'lan', 'local',
                            'localdomain', 'localhost', 'loopback', 'mail', 'onion', 'private', 'test', 'localtest.me', 'lvh.me',
                            'nip.io', 'sslip.io', 'traefik.me', 'vcap.me', 'xip.io', 'home.arpa', 'example.com', 'example.net', 'example.org')) {
        if ($name -ceq $reserved -or $name.EndsWith('.' + $reserved, [StringComparison]::Ordinal)) {
            throw "Staff host does not accept reserved DNS names."
        }
    }
    return $name
}

function Read-FronteraStaffBytes([string] $Path, [int] $Limit) {
    $stream = [IO.File]::Open($Path, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read)
    try {
        $length = $stream.Length
        if ($length -lt 1 -or $length -gt $Limit) { throw 'Staff host input exceeds its file size limit.' }
        $reader = [IO.BinaryReader]::new($stream, [Text.Encoding]::UTF8, $true)
        try {
            $bytes = $reader.ReadBytes([int]$length)
            if ($bytes.Length -ne $length) { throw 'Staff host input changed while reading.' }
            return ,$bytes
        } finally { $reader.Dispose() }
    } finally { $stream.Dispose() }
}

function New-FronteraStaffResource([string] $BundleDirectory, [string] $Viewer, [string] $Socket,
                                    [string] $ReviewedSha256, [bool] $Wasm, [string] $ResourceScript) {
    $viewerHost = Get-FronteraStaffHostname $Viewer 'https'
    $socketHost = Get-FronteraStaffHostname $Socket 'wss'
    if ($viewerHost -ceq $socketHost -or $ReviewedSha256 -cnotmatch '\A[a-f0-9]{64}\z') {
        throw 'Staff host requires distinct public DNS hosts and an explicitly reviewed JS SHA-256.'
    }
    Assert-FronteraOrdinaryLocation $BundleDirectory
    $manifestPath = Join-Path $BundleDirectory 'manifest.json'
    $bundlePath = Join-Path $BundleDirectory 'staff-tunnel-production-host.js'
    foreach ($entry in @($manifestPath, $bundlePath)) {
        $info = Get-Item -LiteralPath $entry
        if ($info.PSIsContainer -or $info.LinkType -eq 'HardLink' -or
            ($info.Attributes -band [IO.FileAttributes]::ReparsePoint) -or $info.Length -lt 1 -or $info.Length -gt 1MB) {
            throw 'Staff host bundle and manifest require ordinary bounded files.'
        }
    }
    $manifest = Read-FronteraStaffBytes $manifestPath 4096
    $raw = Read-FronteraStaffBytes $bundlePath 1MB
    $hash = [Security.Cryptography.SHA256]::Create()
    try { $actual = [BitConverter]::ToString($hash.ComputeHash($raw)).Replace('-', '').ToLowerInvariant() }
    finally { $hash.Dispose() }
    if ($actual -cne $ReviewedSha256) { throw 'Staff host JS does not match the reviewed SHA-256.' }
    $sourcePage = 'https://frontera-host.invalid/staff-tunnel-host.html'
    $viewerMeta = 'frontera-viewer-origin'
    $socketMeta = 'frontera-host-socket'
    $byteCount = $raw.Length.ToString([Globalization.CultureInfo]::InvariantCulture)
    # Match the fixed Neon JSON.stringify manifest format byte for byte before staging content.
    $expectedManifest = @(
        '{'
        '  "version": 2,'
        '  "purpose": "production-staff-tunnel-host",'
        '  "js_file": "staff-tunnel-production-host.js",'
        ('  "source_page": "' + $sourcePage + '",')
        ('  "viewer_origin_meta": "' + $viewerMeta + '",')
        ('  "host_socket_meta": "' + $socketMeta + '",')
        '  "max_js_bytes": 1048576,'
        ('  "js_bytes": ' + $byteCount + ',')
        ('  "js_sha256": "' + $actual + '"')
        '}'
        ''
    ) -join "`n"
    if ([Convert]::ToBase64String($manifest) -cne [Convert]::ToBase64String([Text.Encoding]::ASCII.GetBytes($expectedManifest))) {
        throw 'Staff host manifest bytes do not match the canonical production manifest.'
    }
    $script = [Text.UTF8Encoding]::new($false, $true).GetString($raw)
    if ($script -match 'sourceMappingURL\s*=|frontera-synthetic-socket-target|\bsynthetic\b|\b127\.0\.0\.1\b|__frontera|fault[_-]?hook|inject[_-]?fault|allow[_-]?loopback|enable[_-]?fixtures?') {
        throw 'Staff host JS contains a fixture or debug marker.'
    }
    foreach ($identifier in @($sourcePage, $viewerMeta, $socketMeta)) {
        if (!$script.Contains($identifier)) { throw 'Staff host JS lacks production identifiers.' }
    }
    $stage = New-Item -ItemType Directory -Path ('staff-resource-' + [guid]::NewGuid().ToString('N'))
    Push-Location -LiteralPath $stage.FullName
    try {
        $pinManifest = "FRONTERA-STAFF-HOST-1`nviewer=$Viewer`nsocket=$Socket`nbytes=$byteCount`nsha256=$actual`nwasm=$([int]$Wasm)`n"
        [IO.File]::WriteAllBytes((Join-Path $stage.FullName 'staff-host.js'), $raw)
        [IO.File]::WriteAllText((Join-Path $stage.FullName 'staff-host.manifest'), $pinManifest, [Text.Encoding]::ASCII)
        $resource = Join-Path $stage.FullName 'staff-web.res'
        & rc.exe /nologo /fo $resource $ResourceScript
        if ($LASTEXITCODE -ne 0) { throw 'Staff host resource compilation failed.' }
        return $resource
    } finally {
        Pop-Location
    }
}
