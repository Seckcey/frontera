param([Parameter(Mandatory)] [string] $BuildDirectory)

$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'staff_web_build.ps1')

function Assert-StaffRejected([scriptblock] $Action, [string] $Expected, [string] $Case) {
    try { $null = & $Action }
    catch {
        if ($_.Exception.Message -ceq $Expected) { return }
        throw
    }
    throw "Staff package unexpectedly accepted $Case."
}

$checked = 0
$rejectedNames = @('device.localdomain', 'device.intranet', 'device.loopback', 'device.mail', 'device.private',
                   'localtest.me', 'lvh.me', 'nip.io', 'sslip.io', 'traefik.me', 'vcap.me', 'xip.io')
foreach ($name in $rejectedNames) {
    Assert-StaffRejected { Get-FronteraStaffHostname "https://$name" 'https' } 'Staff host does not accept reserved DNS names.' $name
    Assert-StaffRejected { Get-FronteraStaffHostname "wss://edge.${name}:9443" 'wss' } 'Staff host does not accept reserved DNS names.' $name
    $checked += 2
}
if ((Get-FronteraStaffHostname 'https://notnip.io' 'https') -cne 'notnip.io' -or
    (Get-FronteraStaffHostname 'wss://nip.io.frontera-offline-qualification.com:9443' 'wss') -cne 'nip.io.frontera-offline-qualification.com') {
    throw 'Staff host suffix checks crossed a DNS domain boundary.'
}
$checked += 2

$folder = New-Item -ItemType Directory -Path (Join-Path $BuildDirectory ('staff-manifest-tests-' + [guid]::NewGuid().ToString('N')))
$bundle = Join-Path $folder.FullName 'staff-tunnel-production-host.js'
$manifest = Join-Path $folder.FullName 'manifest.json'
$body = 'const hostPage="https://frontera-host.invalid/staff-tunnel-host.html", viewMeta="frontera-viewer-origin", socketMeta="frontera-host-socket";'
[IO.File]::WriteAllText($bundle, $body, [Text.Encoding]::ASCII)
$sha256 = (Get-FileHash -LiteralPath $bundle -Algorithm SHA256).Hash.ToLowerInvariant()
$canonical = @"
{
  "version": 2,
  "purpose": "production-staff-tunnel-host",
  "js_file": "staff-tunnel-production-host.js",
  "source_page": "https://frontera-host.invalid/staff-tunnel-host.html",
  "viewer_origin_meta": "frontera-viewer-origin",
  "host_socket_meta": "frontera-host-socket",
  "max_js_bytes": 1048576,
  "js_bytes": $($body.Length),
  "js_sha256": "$sha256"
}
"@
$canonical = $canonical.Replace("`r`n", "`n") + "`n"
$readPackage = { New-FronteraStaffResource $folder.FullName 'https://viewer.frontera-offline-qualification.com' `
    'wss://host.frontera-offline-qualification.com:9443' $sha256 $false (Join-Path $PSScriptRoot 'staff_web_bundle.rc') }
foreach ($case in @(
    @{ name = 'same-line duplicate purpose'; content = $canonical.Replace('"purpose":', '"purpose":"other", "purpose":') }
    @{ name = 'escaped duplicate purpose'; content = $canonical.Replace('"purpose":', '"\u0070urpose":"other", "purpose":') }
    @{ name = 'array-valued JS filename'; content = $canonical.Replace('"js_file": "staff-tunnel-production-host.js"', '"js_file": ["staff-tunnel-production-host.js"]') }
    @{ name = 'JSON numeric string'; content = $canonical.Replace('"version": 2', '"version": "2"') }
    @{ name = 'CRLF manifest'; content = $canonical.Replace("`n", "`r`n") }
    @{ name = 'UTF-8 BOM'; content = [string][char]0xFEFF + $canonical }
)) {
    [IO.File]::WriteAllText($manifest, $case.content, [Text.UTF8Encoding]::new($false, $true))
    Assert-StaffRejected $readPackage 'Staff host manifest bytes do not match the canonical production manifest.' $case.name
    ++$checked
}

Write-Output "Frontera staff host packaging: $checked offline checks passed."
