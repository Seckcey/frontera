# Windowless offline suite. Run in an x64 developer shell with cached libsodium.
# Output is private and disposable. Neither Windows program is started.
[CmdletBinding()]
param([Parameter(Mandatory)][string]$SodiumDirectory, [Parameter(Mandatory)][string]$OutputDirectory)
$ErrorActionPreference = 'Stop'
[Diagnostics.Process]::GetCurrentProcess().PriorityClass = 'Idle'
. "$PSScriptRoot\console_build.ps1"
$src = $PSScriptRoot
$out = [IO.Path]::GetFullPath($OutputDirectory)
if (Test-Path -LiteralPath $out) { throw 'Use a new output directory.' }
$null = New-Item -ItemType Directory -Path $out
$lib = Copy-FronteraSodium $SodiumDirectory $out
$flags = '/nologo','/std:c++20','/W4','/WX','/EHsc','/MT','/utf-8','/permissive-','/DSODIUM_STATIC','/DUNICODE','/D_UNICODE',"/I$src","/I$SodiumDirectory\include"
function Assert-NativeExit { if ($LASTEXITCODE -ne 0) { throw "Offline check failed ($LASTEXITCODE)." } }
# Synthetic text inputs stay separate from the compiler and linker. Exercise
# the same copy-and-check function used for every product build.
function Test-KitInventory {
    $root = "$out\inventory-only"
    $null = New-Item -ItemType Directory -Path "$root\include\rtc","$root\lib"
    $sources = [ordered]@{}
    foreach ($name in 'libdatachannel','openssl','usrsctp','libjuice','plog') {
        $sources[$name] = [ordered]@{revision='a'*40; archive_sha256='b'*64}
    }
    $sources.libdatachannel.revision = 'af4d275e6a61ba3da7ed83dec8d2edb63f51a2bc'
    $sources.openssl.revision = '938b2b47eb2a7c2d12fd0f23aa14b560249883ca'
    $files = [ordered]@{}
    foreach ($part in 'include/rtc/rtc.h','include/rtc/version.h','lib/datachannel-static.lib','lib/juice.lib','lib/usrsctp.lib','lib/libssl.lib','lib/libcrypto.lib','Frontera-RTC-NOTICES.txt') {
        Set-Content -LiteralPath "$root\$part" -Value "Fixture only $part" -Encoding Ascii
        $files[$part] = (Get-FileHash -LiteralPath "$root\$part").Hash.ToLowerInvariant()
    }
    $recipe = (Get-FileHash -LiteralPath "$src\Build-FronteraRtc.ps1").Hash
    $info = [ordered]@{profile='FC03-data-only-v1'; arch='x64'; crt='MT'; sources=$sources; files=$files; toolset='14.52.37025'; recipe_sha256=$recipe}
    $manifest = "$root\rtc-inventory.json"
    $cases = 'valid','digest','revision','crt','recipe','missing','extra','replaced'
    foreach ($case in $cases) {
        $copy = $info | ConvertTo-Json -Depth 6 | ConvertFrom-Json
        switch ($case) {
            revision { $copy.sources.openssl.revision = 'c'*40 }
            crt { $copy.crt = 'MD' }
            recipe { $copy.recipe_sha256 = 'a'*64 }
            missing { $copy.sources.PSObject.Properties.Remove('libjuice') }
            extra { Add-Member -InputObject $copy.files -NotePropertyName 'unlisted.lib' -NotePropertyValue ('b'*64) }
            replaced { Add-Content -LiteralPath "$root\lib\juice.lib" -Value 'changed' -Encoding Ascii }
        }
        $copy | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $manifest -Encoding Ascii
        $hash = (Get-FileHash -LiteralPath $manifest).Hash.ToLowerInvariant()
        if ($case -eq 'digest') { $hash = '0'*64 }
        $failure = ''
        try { $libs = @(Copy-FronteraRtc $root $hash "$out\check-$case") } catch { $failure = $_.Exception.Message }
        if ($case -eq 'valid') {
            if ($failure -or $libs.Count -ne 5) { throw "Valid inventory rejected. $failure" }
        } elseif ($failure -notmatch 'RTC (inventory mismatch|build profile|source list mismatch|file list mismatch|digest mismatch)') {
            throw "Missing inventory refusal for $case. $failure"
        }
    }
    Write-Output "$($cases.Count) RTC inventory checks passed"
}
Test-KitInventory
Push-Location -LiteralPath $out
try {
    foreach ($case in 'staff_console_protocol','staff_console_state','staff_direct_contract') {
        $fixture = if ($case -eq 'staff_direct_contract') { 'direct_vectors.txt' } else { 'staff_console_vectors.txt' }
        & cl.exe @flags "$src\${case}_tests.cpp" $lib "/Fe$case.exe"
        Assert-NativeExit
        & ".\$case.exe" "$src\$fixture"
        Assert-NativeExit
    }
    $files = @($fronteraConsolePrograms.Sources | Sort-Object -Unique | Where-Object { $_ -ne 'staff_rtc_datachannel' } | ForEach-Object { "$src\$_.cpp" })
    & cl.exe @flags /c @files
    Assert-NativeExit
    & cl.exe @flags "$src\staff_direct_host_tests.cpp" staff_direct_host.obj staff_rtc_peer.obj staff_peer_records.obj staff_peer_crypto.obj staff_peer_transport.obj secure_console_input.obj secure_console_signature.obj secure_console_page.obj secure_console_link.obj staff_peer_link.obj record_pipe.obj bcrypt.lib user32.lib $lib /Fe:host-played.exe
    Assert-NativeExit
    & '.\host-played.exe'
    Assert-NativeExit
    & '.\host-played.exe' --evidence | Set-Content -LiteralPath 'played-proofs.txt' -Encoding Ascii
    Assert-NativeExit
    # Force an unqualified profile in this link check. The executable cannot be packaged as a peer.
    Set-Content -LiteralPath played.cpp -Encoding Ascii -Value @(
        '#include "staff_rtc_played.hpp"',
        'namespace frontera::staff_peer {',
        'std::unique_ptr<RtcPort> create_test_port() { return std::make_unique<PlayedRtc>(); }',
        'RtcOptions private_rtc() { return {{},create_test_port}; }',
        '}')
    & cl.exe @flags /c played.cpp
    Assert-NativeExit
    foreach ($program in $fronteraConsolePrograms) {
        $objects = @($program.Sources | ForEach-Object { if ($_ -eq 'staff_rtc_datachannel') { 'played.obj' } else { "$_.obj" } })
        $libraries = $program.Libraries
        foreach ($resource in $program.Resources) {
            & rc.exe /nologo /fo "$resource.res" "$src\$resource.rc"
            Assert-NativeExit
            $objects += "$resource.res"
        }
        $helper = $program.Name -ceq 'Frontera.Console.exe'
        $image = if ($helper) { 'offline-helper.exe' } else { 'offline-played-peer.exe' }
        & link.exe /nologo /Brepro /INCREMENTAL:NO "/SUBSYSTEM:$($program.Subsystem)" "/OUT:$image" @objects @libraries $lib
        Assert-NativeExit
        $deps = @(& dumpbin.exe /nologo /dependents $image | ForEach-Object { if ($_ -match '^\s+(\S+\.dll)\s*$') { $Matches[1] } })
        Assert-NativeExit
        $item = Get-Item -LiteralPath $image
        if (!$deps.Count -or ($helper -and ($deps -match '^(WINHTTP|WININET|WS2_32|IPHLPAPI|DNSAPI)\.' -or $item.VersionInfo.ProductVersion -cne '0.1.26'))) {
            throw 'Helper isolation, version or import check failed.'
        }
        Write-Output "$image $($item.Length) bytes, imports $($deps -join ', ')"
    }
} finally { Pop-Location }
