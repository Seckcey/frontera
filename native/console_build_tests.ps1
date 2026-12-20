# Checks the two programs as they were built, and that nothing but the reviewed library can be linked. Both programs do nothing
# unless the Agent or Windows starts them, so running them here only shows that they load and refuse.
param([Parameter(Mandatory)][string] $BuildDirectory, [Parameter(Mandatory)][string] $SodiumDirectory)
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'console_build.ps1')
$passed = 0
function Check([bool] $Good, [string] $Name) { if (!$Good) { throw "Console build: $Name" }; $script:passed++ }
function Refuse([string] $Pattern, [string] $Name, [scriptblock] $Operation) {
    $message = ''
    try { $null = & $Operation } catch { $message = $_.Exception.Message }
    Check ($message -match $Pattern) "$Name ($message)"
}

$console = Join-Path $BuildDirectory 'console'
Check (!(Compare-Object -CaseSensitive @('Frontera-RTC-NOTICES.txt','Frontera.Console.exe','Frontera.Peer.exe','libsodium-LICENSE.txt') @(Get-ChildItem -LiteralPath $console -File | ForEach-Object Name))) 'the folder holds exactly two programs and two notices'
Check ((Get-Content -Raw -LiteralPath (Join-Path $console 'libsodium-LICENSE.txt')) -match 'ISC License[\s\S]+Frank Denis') 'the license is the one of libsodium'

# Programs, their Windows subsystem, what they answer when started by hand, and the Windows libraries that they may need.
$system = 'KERNEL32.dll', 'USER32.dll', 'GDI32.dll', 'ADVAPI32.dll', 'api-ms-win-shcore-scaling-l1-1-1.dll', 'ole32.dll', 'OLEAUT32.dll',
          'POWRPROF.dll', 'WTSAPI32.dll', 'WINHTTP.dll', 'CRYPT32.dll', 'bcrypt.dll', 'dwmapi.dll', 'd2d1.dll', 'DWrite.dll'
foreach ($case in @('Frontera.Console.exe', 2, 1), @('Frontera.Peer.exe', 3, 2)) {
    $program = Join-Path $console $case[0]
    $bytes = [IO.File]::ReadAllBytes($program)
    $header = [BitConverter]::ToInt32($bytes, 0x3c)
    Check ([BitConverter]::ToUInt16($bytes, $header + 4) -eq 0x8664 -and [BitConverter]::ToUInt16($bytes, $header + 24 + 68) -eq $case[1]) "$($case[0]) is x64 with its own subsystem"
    $needed = @(& dumpbin.exe /nologo /dependents $program | ForEach-Object { if ($_ -match '^\s+(\S+\.dll)\s*$') { $Matches[1] } })
    $allowed = $system
    if ($case[0] -ceq 'Frontera.Peer.exe') { $allowed += 'WS2_32.dll','IPHLPAPI.dll','Secur32.dll','ncrypt.dll' }
    else { Check (!($needed | Where-Object { $_ -match '^(WINHTTP|WININET|WS2_32|IPHLPAPI|DNSAPI)\.' })) 'helper stays offline' }
    Check ($LASTEXITCODE -eq 0 -and $needed.Count -gt 0 -and !($needed | Where-Object { $allowed -notcontains $_ })) "$($case[0]) needs only Windows itself: $($needed -join ' ')"
    $process = Start-Process -FilePath $program -PassThru -WindowStyle Hidden
    $null = $process.Handle # Keeps the exit code readable.
    if (!$process.WaitForExit(10000)) { $process.Kill(); throw "Console build: $($case[0]) did not end by itself." }
    Check ($process.ExitCode -eq $case[2]) "$($case[0]) refuses to work by itself ($($process.ExitCode))"
}

Check ((Get-Content -Raw -LiteralPath (Join-Path $console 'Frontera-RTC-NOTICES.txt')) -match 'libdatachannel 0.25.0.*OpenSSL 3.5.10') 'RTC notices'
Check ((Get-FronteraConsoleMarker (Join-Path $console 'Frontera.Console.exe')) -ceq $fronteraConsoleMarker) 'the helper carries exactly the marker that the Agent looks for'
Check ((Get-Item -LiteralPath (Join-Path $console 'Frontera.Console.exe')).VersionInfo.ProductVersion -ceq '0.1.26') 'the console helper identifies the new build'
Check ($null -eq (Get-FronteraConsoleMarker (Join-Path $console 'Frontera.Peer.exe'))) 'and the peer does not'

$scratch = Join-Path $BuildDirectory ('console-checks-' + [guid]::NewGuid().ToString('N'))
$fake = Join-Path $scratch 'libsodium'
$into = Join-Path $scratch 'into'
New-Item -ItemType Directory -Path (Join-Path $fake 'x64\Release\v143\static'), (Join-Path $fake 'include'), $into | Out-Null
try {
    Refuse 'must hold the include files' 'an empty folder is refused' { Copy-FronteraSodium $fake $into }
    Copy-Item -LiteralPath (Join-Path $SodiumDirectory 'include\sodium.h') -Destination (Join-Path $fake 'include')
    $library = Join-Path $fake 'x64\Release\v143\static\libsodium.lib'
    $bytes = [IO.File]::ReadAllBytes((Join-Path $SodiumDirectory 'x64\Release\v143\static\libsodium.lib'))
    $bytes[$bytes.Length - 1] = $bytes[$bytes.Length - 1] -bxor 1
    [IO.File]::WriteAllBytes($library, $bytes)
    Refuse 'not the reviewed' 'one changed bit in the library is refused' { Copy-FronteraSodium $fake $into }
    Check (@(Get-ChildItem -LiteralPath $into).Count -eq 0) 'a refused library leaves no copy'
    Refuse 'also requires the reviewed SodiumDirectory' 'an RTC-only request cannot silently skip the peer' {
        & "$PSScriptRoot\build.ps1" -CompileOnly -RtcDirectory $fake -BuildDirectory $into
    }
    foreach ($variable in 'CL','_CL_','LINK','_LINK_') {
        $saved = [Environment]::GetEnvironmentVariable($variable)
        try {
            [Environment]::SetEnvironmentVariable($variable, '/DFRONTERA_TEST_CERTIFICATE')
            Refuse 'Unexpected compiler or linker options' "implicit $variable is refused" { New-FronteraConsolePrograms $SodiumDirectory @('/nologo') $into }
        } finally { [Environment]::SetEnvironmentVariable($variable, $saved) }
    }
    foreach ($define in '/DFRONTERA_PEER_FIXTURE', '/DFRONTERA_TEST_CERTIFICATE') {
        Refuse 'never built with a fixture' "$define is refused" { New-FronteraConsolePrograms $SodiumDirectory @('/nologo', $define) $into }
    }
} finally { Remove-Item -LiteralPath $scratch -Recurse -Force }
Write-Output "PASS $passed console build checks."
