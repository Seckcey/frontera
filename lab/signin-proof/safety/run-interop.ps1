# A real browser, the real relay and the real Windows host program with the real encryption, all on this PC and on loopback only.
# -Page is web/tests/console-interop-page.ts, bundled with esbuild. The browser runs without a window and with an empty profile of its own.
param([Parameter(Mandatory)][string]$Out, [Parameter(Mandatory)][string]$Sodium, [Parameter(Mandatory)][string]$Page,
    [string]$Browser = 'C:\Program Files\Google\Chrome\Application\chrome.exe', [int]$Count = 1,
    [string]$VisualStudioPath = 'C:\Program Files (x86)\Microsoft Visual Studio\18\BuildTools',
    [switch]$BuildOnly, [switch]$TestSocketAdapter, [switch]$HeadlessShell, [switch]$V3,
    [string]$RtcDirectory, [string]$RtcInventorySha256)
$ErrorActionPreference = 'Stop'
$root = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\..\..'))
$native = Join-Path $root 'native'
$Out = [IO.Path]::GetFullPath($Out)
if (($Out + '\').StartsWith($root, [StringComparison]::OrdinalIgnoreCase)) { throw 'Build outside the repository.' }
New-Item -ItemType Directory -Force $Out | Out-Null
$library = Join-Path $Sodium 'x64\Release\v143\static\libsodium.lib'
if ((Get-FileHash -LiteralPath $library -Algorithm SHA256).Hash -ne '62815491F5EF88E83A14194358D8E9A6CD01B7F43B646FCB59A647BD12C88621') { throw 'Not the reviewed libsodium.' }
$test = Join-Path $Out 'console_browser_test.exe'
Push-Location (Join-Path $root 'server')
try { & go test -c -o $test ./internal/tunnel; if ($LASTEXITCODE -ne 0) { throw 'The relay did not build.' } } finally { Pop-Location }
& (Join-Path $VisualStudioPath 'Common7\Tools\Launch-VsDevShell.ps1') -Arch amd64 -HostArch amd64 -SkipAutomaticLocation | Out-Null
Push-Location $Out
try {
    . (Join-Path $native 'console_build.ps1')
    $parts = @('staff_console_attempt', 'staff_peer_control', 'staff_console_encoder', 'staff_peer_transport', 'staff_peer_records', 'staff_direct_host', 'staff_rtc_peer', 'staff_rtc_profile', 'staff_peer_sockets', 'staff_peer_crypto', 'staff_shared_helper', 'secure_console_signature') + $fronteraShared | ForEach-Object { Join-Path $native "$_.cpp" }
    $rtc = @((Join-Path $PSScriptRoot 'played_rtc.cpp'))
    $libs = @()
    if ($RtcDirectory -or $RtcInventorySha256) {
        $target = Join-Path $Out ('rtc-' + [guid]::NewGuid().ToString('N'))
        $libs = @(Copy-FronteraRtc $RtcDirectory $RtcInventorySha256 $target) + @('secur32.lib','ncrypt.lib')
        $parts = $parts | Where-Object { (Split-Path -Leaf $_) -ne 'staff_rtc_profile.cpp' }
        $rtc = @('/DFRONTERA_LINE_RTC','/DRTC_STATIC','/DRTC_ENABLE_MEDIA=0','/DRTC_ENABLE_WEBSOCKET=0',
            "/I$target\include", "$native\staff_rtc_datachannel.cpp", "$PSScriptRoot\line_rtc.cpp")
    }
    & cl.exe /nologo /std:c++20 /EHsc /W4 /WX /permissive- /utf-8 /O2 /MT /MP2 /DUNICODE /D_UNICODE /DFRONTERA_TEST_CERTIFICATE /DSODIUM_STATIC "/I$(Join-Path $Sodium 'include')" (Join-Path $PSScriptRoot 'interop_host.cpp') @rtc @parts /Feinterop_host.exe /link $library @libs iphlpapi.lib ws2_32.lib winhttp.lib crypt32.lib bcrypt.lib user32.lib gdi32.lib advapi32.lib shcore.lib ole32.lib oleaut32.lib windowscodecs.lib
    if ($LASTEXITCODE -ne 0) { throw 'interop_host did not build.' }
} finally { Pop-Location }
if ($BuildOnly) { return }
$env:FRONTERA_INTEROP_HOST = Join-Path $Out 'interop_host.exe'
$env:FRONTERA_INTEROP_PAGE = [IO.Path]::GetFullPath($Page)
$env:FRONTERA_INTEROP_BROWSER = $Browser
$env:FRONTERA_INTEROP_V3 = if ($V3) { '1' } else { '0' }
$env:FRONTERA_INTEROP_PIPE = if ($TestSocketAdapter) { '1' } else { '0' }
$env:FRONTERA_INTEROP_SHELL = if ($HeadlessShell) { '1' } else { '0' }
& $test '-test.run=^TestConsoleBrowser$' '-test.v' "-test.count=$Count" '-test.timeout=20m'
if ($LASTEXITCODE -ne 0) { throw 'The browser test failed.' }
