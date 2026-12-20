# Builds and runs the socket tests against a loopback server that this script starts and stops. Nothing leaves this PC, and no
# certificate is installed. -Out is a folder outside the repository.
param([Parameter(Mandatory)][string]$Out, [string]$VisualStudioPath = 'C:\Program Files (x86)\Microsoft Visual Studio\18\BuildTools')
$ErrorActionPreference = 'Stop'
$root = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\..\..'))
$Out = [IO.Path]::GetFullPath($Out)
if (($Out + '\').StartsWith($root, [StringComparison]::OrdinalIgnoreCase)) { throw 'Build outside the repository.' }
New-Item -ItemType Directory -Force $Out | Out-Null
$server = Join-Path $Out 'peer_socket_server.exe'
Push-Location (Join-Path $root 'server')
try { & go test -c -o $server ./internal/tunnel; if ($LASTEXITCODE -ne 0) { throw 'The server did not build.' } } finally { Pop-Location }
& (Join-Path $VisualStudioPath 'Common7\Tools\Launch-VsDevShell.ps1') -Arch amd64 -HostArch amd64 -SkipAutomaticLocation | Out-Null
Push-Location $Out
try {
    & cl.exe /nologo /std:c++20 /EHsc /W4 /WX /permissive- /utf-8 /O2 /MT /DUNICODE /D_UNICODE /DFRONTERA_TEST_CERTIFICATE (Join-Path $PSScriptRoot 'socket_tests.cpp') (Join-Path $PSScriptRoot 'fake_crypto.cpp') "$root\native\staff_peer_sockets.cpp" /Fesocket_tests.exe /link winhttp.lib crypt32.lib bcrypt.lib
    if ($LASTEXITCODE -ne 0) { throw 'socket_tests did not build.' }
    # The product never has the test door.
    & cl.exe /nologo /c /std:c++20 /EHsc /W4 /WX /permissive- /utf-8 /O2 /MT /DUNICODE /D_UNICODE "$root\native\staff_peer_sockets.cpp" /Foproduct_sockets.obj
    if ($LASTEXITCODE -ne 0) { throw 'The product sockets did not build.' }
} finally { Pop-Location }

$start = New-Object Diagnostics.ProcessStartInfo $server, '-test.run=^TestPeerSocketFixture$'
$start.UseShellExecute = $false
$start.CreateNoWindow = $true
$start.RedirectStandardInput = $start.RedirectStandardOutput = $true
$start.EnvironmentVariables['FRONTERA_PEER_SOCKETS'] = '1'
$process = [Diagnostics.Process]::Start($start)
try {
    $line = $process.StandardOutput.ReadLine()
    if ($line -notmatch '^PEER_SOCKETS=(\d+) ([0-9a-f]{64})$') { throw "The server did not start: $line" }
    & (Join-Path $Out 'socket_tests.exe') $Matches[1] $Matches[2]
    $code = $LASTEXITCODE
} finally {
    $process.StandardInput.Close()
    if (-not $process.WaitForExit(5000)) { $process.Kill() }
}
if ($code -ne 0) { throw 'The socket tests failed.' }
