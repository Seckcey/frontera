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

# What each program is made of. A new source, resource or library belongs in the list of its program and nowhere else.
$fronteraShared = 'secure_console_helper', 'secure_console_input', 'secure_console_display', 'secure_console_link', 'secure_console_capture', 'secure_console_observation',
                  'secure_console_page', 'record_pipe', 'staff_peer_link'
$fronteraWindows = 'bcrypt.lib', 'user32.lib', 'gdi32.lib', 'advapi32.lib', 'shcore.lib', 'ole32.lib', 'oleaut32.lib'
$fronteraConsolePrograms = @(
    @{
        Name = 'Frontera.Console.exe'; Subsystem = 'WINDOWS'; Sodium = $true # Only to check what the technician's browser has signed.
        Sources = @('secure_console_helper_main', 'secure_console_panel', 'secure_console_input_windows', 'secure_console_signature') + $fronteraShared
        Resources = @('secure_console_helper') # Names of .rc files, without the ending.
        Libraries = $fronteraWindows
    }
    @{
        Name = 'Frontera.Peer.exe'; Subsystem = 'CONSOLE'; Sodium = $true
        Sources = @('staff_peer_main', 'staff_peer_crypto', 'staff_console_attempt', 'staff_console_attempt_run', 'staff_console_encoder',
                    'staff_peer_control', 'staff_peer_control_pipe', 'staff_peer_records', 'staff_peer_sockets', 'staff_peer_transport',
                    'staff_direct_host', 'staff_rtc_peer', 'staff_rtc_profile', 'staff_rtc_datachannel', 'staff_shared_helper') + $fronteraShared
        Resources = @()
        Libraries = @('winhttp.lib', 'crypt32.lib', 'windowscodecs.lib', 'iphlpapi.lib', 'ws2_32.lib', 'secur32.lib', 'ncrypt.lib') + $fronteraWindows
    }
)

# Says what the reviewed helper can do. The Agent reads the same from the file before it starts it, see FronteraPanelMarker.cs.
$fronteraConsoleMarker = 'FRONTERA-CONSOLE-1 HELPER 1'

# The marker in a program, or nothing. It is read as Windows does it, and the program is never run for that.
function Get-FronteraConsoleMarker([string] $Program) {
    if (!('FronteraConsoleResource' -as [type])) {
        Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class FronteraConsoleResource
{
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)] private static extern IntPtr LoadLibraryEx(string path, IntPtr file, uint flags);
    [DllImport("kernel32.dll")] private static extern bool FreeLibrary(IntPtr module);
    [DllImport("kernel32.dll", EntryPoint = "FindResourceExW")] private static extern IntPtr FindResource(IntPtr module, IntPtr type, IntPtr name, ushort language);
    [DllImport("kernel32.dll")] private static extern uint SizeofResource(IntPtr module, IntPtr resource);
    [DllImport("kernel32.dll")] private static extern IntPtr LoadResource(IntPtr module, IntPtr resource);
    [DllImport("kernel32.dll")] private static extern IntPtr LockResource(IntPtr data);
    public static byte[] Read(string path, int type, int name)
    {
        const uint dataOnly = 0x2 | 0x20;
        var module = LoadLibraryEx(path, IntPtr.Zero, dataOnly);
        if (module == IntPtr.Zero) throw new System.ComponentModel.Win32Exception();
        try
        {
            var resource = FindResource(module, new IntPtr(type), new IntPtr(name), 0);
            if (resource == IntPtr.Zero) return null;
            var bytes = new byte[SizeofResource(module, resource)];
            Marshal.Copy(LockResource(LoadResource(module, resource)), bytes, 0, bytes.Length);
            return bytes;
        }
        finally { FreeLibrary(module); }
    }
}
'@
    }
    $bytes = [FronteraConsoleResource]::Read([IO.Path]::GetFullPath($Program), 10, 42002) # RT_RCDATA
    if ($bytes) { return [Text.Encoding]::ASCII.GetString($bytes) }
}

# Builds both into <Output>\console, next to the license of libsodium, and returns the paths of the programs.
function New-FronteraConsolePrograms([string] $SodiumDirectory, [string[]] $Flags, [string] $Output, [string] $RtcDirectory, [string] $RtcInventorySha256) {
    if ($Flags -match 'FIXTURE|TEST') { throw 'The product is never built with a fixture or test define.' }
    $SodiumDirectory = [IO.Path]::GetFullPath($SodiumDirectory)
    $console = Join-Path $Output 'console'
    $work = Join-Path $Output 'console-work'
    New-Item -ItemType Directory -Force -Path $console, $work | Out-Null
    $library = Copy-FronteraSodium $SodiumDirectory $work
    $kit = Join-Path $work ('rtc-' + [guid]::NewGuid().ToString('N'))
    $rtcLibraries = @(Copy-FronteraRtc $RtcDirectory $RtcInventorySha256 $kit)
    Copy-Item -LiteralPath "$kit\Frontera-RTC-NOTICES.txt" -Destination $console -Force
    Push-Location -LiteralPath $work
    try {
        foreach ($program in $fronteraConsolePrograms) {
            $sources = @($program.Sources | ForEach-Object { Join-Path $PSScriptRoot "$_.cpp" })
            $compile = @($Flags) + '/permissive-' + "/d1trimfile:$PSScriptRoot"
            $link = @($program.Libraries)
            if ($program.Name -ceq 'Frontera.Peer.exe') {
                $compile += '/DRTC_STATIC', '/DRTC_ENABLE_MEDIA=0', '/DRTC_ENABLE_WEBSOCKET=0', "/I$kit\include"
                # Only the matched private pilot build can initiate ICE. Pass
                # lower-case SHA256 of ASCII FC03|hostIPv4|viewerIPv4, never the addresses.
                if ($env:FRONTERA_RTC_PAIR_SHA256) {
                    if ($env:FRONTERA_RTC_PAIR_SHA256 -cnotmatch '^[0-9a-f]{64}$') { throw 'Invalid RTC pair commitment.' }
                    $compile += "/DFRONTERA_RTC_PAIR_SHA256=$env:FRONTERA_RTC_PAIR_SHA256"
                }
                $link += $rtcLibraries
            }
            if ($program.Sodium) {
                $compile += '/DSODIUM_STATIC', "/I$(Join-Path $SodiumDirectory 'include')"
                $link += $library
            }
            foreach ($resource in $program.Resources) {
                & rc.exe /nologo /fo "$resource.res" (Join-Path $PSScriptRoot "$resource.rc") | Out-Host
                if ($LASTEXITCODE -ne 0) { throw "$resource.rc did not compile." }
                $link += "$resource.res"
            }
            & cl.exe @compile @sources "/Fe$(Join-Path $console $program.Name)" /link /Brepro /INCREMENTAL:NO "/SUBSYSTEM:$($program.Subsystem)" @link | Out-Host
            if ($LASTEXITCODE -ne 0) { throw "$($program.Name) did not build." }
        }
    } finally { Pop-Location }
    Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'notices\libsodium-LICENSE.txt') -Destination $console -Force
    return @($fronteraConsolePrograms | ForEach-Object { Join-Path $console $_.Name })
}

# The kit digest is an input from the reviewed build, never read from a sibling checksum file.
function Copy-FronteraRtc([string]$Source, [string]$Digest, [string]$Destination) {
    if (!$Source -or $Digest -cnotmatch '^[0-9a-f]{64}$' -or (Test-Path -LiteralPath $Destination)) { throw 'Missing or invalid RTC build inputs.' }
    $null = New-Item -ItemType Directory -Path $Destination,"$Destination\include\rtc","$Destination\lib"
    $manifest = "$Destination\rtc-inventory.json"
    Copy-Item -LiteralPath "$Source\rtc-inventory.json" -Destination $manifest
    if ((Get-FileHash -LiteralPath $manifest).Hash -ine $Digest) { throw 'RTC inventory mismatch.' }
    $info = Get-Content -LiteralPath $manifest -Raw | ConvertFrom-Json
    if ($info.profile -cne 'FC03-data-only-v1' -or $info.arch -cne 'x64' -or $info.crt -cne 'MT' -or $info.toolset -cne '14.52.37025' -or
        $info.toolset -cne $env:VCToolsVersion -or $info.recipe_sha256 -ine (Get-FileHash -LiteralPath "$PSScriptRoot\Build-FronteraRtc.ps1").Hash -or
        $info.sources.libdatachannel.revision -cne 'af4d275e6a61ba3da7ed83dec8d2edb63f51a2bc' -or
        $info.sources.openssl.revision -cne '938b2b47eb2a7c2d12fd0f23aa14b560249883ca') { throw 'Wrong RTC build profile.' }
    $sources = 'libdatachannel','openssl','libjuice','usrsctp','plog'
    if (Compare-Object -CaseSensitive $sources @($info.sources.PSObject.Properties.Name)) { throw 'RTC source list mismatch.' }
    foreach ($dep in $sources) {
        if ($info.sources.$dep.revision -cnotmatch '^[a-f0-9]{40}$' -or $info.sources.$dep.archive_sha256 -cnotmatch '^[a-f0-9]{64}$') {
            throw "Missing revision or archive digest for $dep."
        }
    }
    $inputs = 'include/rtc/rtc.h','include/rtc/version.h','lib/datachannel-static.lib','lib/juice.lib','lib/usrsctp.lib','lib/libssl.lib','lib/libcrypto.lib','Frontera-RTC-NOTICES.txt'
    if (Compare-Object -CaseSensitive $inputs @($info.files.PSObject.Properties.Name)) { throw 'RTC file list mismatch.' }
    foreach ($relative in $inputs) {
        $file = Join-Path $Destination $relative
        Copy-Item -LiteralPath (Join-Path $Source $relative) -Destination $file
        if ((Get-FileHash -LiteralPath $file).Hash -ine $info.files.$relative) { throw "RTC digest mismatch for $relative." }
        if ($relative.EndsWith('.lib')) { $file }
    }
}
