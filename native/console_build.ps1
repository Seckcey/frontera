# The two programs behind a connection that follows the Windows screen: the console helper and the media peer. Their names are
# the ones that the Agent looks for, see FronteraConsoleInstallation.cs in Milepost.
$fronteraSodiumSha256 = '62815491f5ef88e83a14194358d8e9a6cd01b7f43b646fcb59a647bd12c88621' # x64, Release, v143, static, from libsodium-1.0.22-msvc.zip

# The folder `libsodium` of that package. Returns the private copy of the library that was checked, so a later change cannot be linked.
function Copy-FronteraSodium([string] $SodiumDirectory, [string] $Destination) {
    $library = Join-Path $SodiumDirectory 'x64\Release\v143\static\libsodium.lib'
    foreach ($file in $library, (Join-Path $SodiumDirectory 'include\sodium.h')) {
        if (!(Test-Path -LiteralPath $file -PathType Leaf)) { throw 'The libsodium folder must hold the include files and the static x64 release library.' }
    }
    $copy = Join-Path $Destination 'libsodium.lib'
    Copy-Item -LiteralPath $library -Destination $copy -Force
    if ((Get-FileHash -LiteralPath $copy -Algorithm SHA256).Hash -ine $fronteraSodiumSha256) {
        Remove-Item -LiteralPath $copy -Force
        throw 'libsodium.lib is not the reviewed 1.0.22 library.'
    }
    return $copy
}

# Builds both into <Output>\console, next to the license of libsodium, and returns the paths of the programs.
function New-FronteraConsolePrograms([string] $SodiumDirectory, [string[]] $Flags, [string] $Output) {
    if ($Flags -match 'FIXTURE|TEST') { throw 'The product is never built with a fixture or test define.' }
    $console = Join-Path $Output 'console'
    $work = Join-Path $Output 'console-work'
    New-Item -ItemType Directory -Force -Path $console, $work | Out-Null
    $sodium = Copy-FronteraSodium ([IO.Path]::GetFullPath($SodiumDirectory)) $work
    $shared = 'secure_console_helper', 'secure_console_display', 'secure_console_link', 'secure_console_capture', 'secure_console_observation',
              'secure_console_page', 'record_pipe', 'staff_peer_link'
    $peer = 'staff_peer_main', 'staff_peer_crypto', 'staff_console_attempt', 'staff_console_attempt_run', 'staff_console_encoder', 'staff_peer_control',
            'staff_peer_control_pipe', 'staff_peer_records', 'staff_peer_sockets', 'staff_peer_transport', 'staff_shared_helper'
    $libraries = 'user32.lib', 'gdi32.lib', 'advapi32.lib', 'shcore.lib', 'ole32.lib', 'oleaut32.lib'
    $flags = @($Flags) + '/permissive-' + "/d1trimfile:$PSScriptRoot"
    $link = '/link', '/Brepro', '/INCREMENTAL:NO'
    Push-Location -LiteralPath $work
    try {
        $sources = @('secure_console_helper_main') + $shared | ForEach-Object { Join-Path $PSScriptRoot "$_.cpp" }
        & cl.exe @flags @sources "/Fe$console\Frontera.Console.exe" @link /SUBSYSTEM:WINDOWS @libraries | Out-Host
        if ($LASTEXITCODE -ne 0) { throw 'The console helper did not build.' }
        $sources = $peer + $shared | ForEach-Object { Join-Path $PSScriptRoot "$_.cpp" }
        & cl.exe @flags /DSODIUM_STATIC "/I$(Join-Path $SodiumDirectory 'include')" @sources "/Fe$console\Frontera.Peer.exe" @link `
            /SUBSYSTEM:CONSOLE $sodium winhttp.lib crypt32.lib bcrypt.lib windowscodecs.lib @libraries | Out-Host
        if ($LASTEXITCODE -ne 0) { throw 'The media peer did not build.' }
    } finally { Pop-Location }
    Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'notices\libsodium-LICENSE.txt') -Destination $console -Force
    return (Join-Path $console 'Frontera.Console.exe'), (Join-Path $console 'Frontera.Peer.exe')
}
