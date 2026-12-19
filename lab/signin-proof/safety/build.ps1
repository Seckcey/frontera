# Builds the isolated peer fixture. Output goes to the folder given, never into the repository.
param([Parameter(Mandatory)][string]$Out, [switch]$Test,
    [string]$VisualStudioPath = 'C:\Program Files (x86)\Microsoft Visual Studio\18\BuildTools')
$ErrorActionPreference = 'Stop'
$repository = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\..\..')).TrimEnd('\') + '\'
$Out = [IO.Path]::GetFullPath($Out)
if (($Out + '\').StartsWith($repository, [StringComparison]::OrdinalIgnoreCase)) { throw 'Build outside the repository.' }
New-Item -ItemType Directory -Force $Out | Out-Null
& (Join-Path $VisualStudioPath 'Common7\Tools\Launch-VsDevShell.ps1') -Arch amd64 -HostArch amd64 -SkipAutomaticLocation | Out-Null
$link = Join-Path $PSScriptRoot '..\..\..\native\staff_peer_link.cpp'
$flags = '/nologo', '/std:c++20', '/EHsc', '/W4', '/WX', '/permissive-', '/utf-8', '/O2', '/MT', '/DUNICODE', '/D_UNICODE'
Push-Location $Out
try {
    foreach ($name in 'peer_fixture', 'peer_tests') {
        & cl.exe @flags (Join-Path $PSScriptRoot "$name.cpp") $link "/Fe$name.exe" /link advapi32.lib user32.lib
        if ($LASTEXITCODE -ne 0) { throw "$name did not build." }
    }
    & cl.exe @flags (Join-Path $PSScriptRoot 'observation_tests.cpp') (Join-Path $PSScriptRoot '..\..\..\native\secure_console_observation.cpp') /Feobservation_tests.exe /link advapi32.lib user32.lib shcore.lib
    if ($LASTEXITCODE -ne 0) { throw 'observation_tests did not build.' }
    & cl.exe @flags (@('safety_tests', 'safety_race', 'safety_marker', 'safety_results') | ForEach-Object { Join-Path $PSScriptRoot "$_.cpp" }) /Fesafety_tests.exe /link user32.lib
    if ($LASTEXITCODE -ne 0) { throw 'safety_tests did not build.' }
    $native = Join-Path $PSScriptRoot '..\..\..\native'
    $transport = (Join-Path $PSScriptRoot 'transport_tests.cpp'), "$native\staff_peer_transport.cpp", "$native\staff_peer_records.cpp"
    & cl.exe @flags $transport (Join-Path $PSScriptRoot 'fake_crypto.cpp') /Fetransport_tests.exe /link bcrypt.lib
    if ($LASTEXITCODE -ne 0) { throw 'transport_tests did not build.' }
    $page = "$native\secure_console_page.cpp"
    & cl.exe @flags (Join-Path $PSScriptRoot 'page_tests.cpp') $page /Fepage_tests.exe
    if ($LASTEXITCODE -ne 0) { throw 'page_tests did not build.' }
    & cl.exe @flags (Join-Path $PSScriptRoot 'capture_tests.cpp') "$native\secure_console_capture.cpp" "$native\secure_console_observation.cpp" $page /Fecapture_tests.exe /link user32.lib gdi32.lib advapi32.lib shcore.lib ole32.lib oleaut32.lib
    if ($LASTEXITCODE -ne 0) { throw 'capture_tests did not build.' }
    & cl.exe @flags (Join-Path $PSScriptRoot 'control_tests.cpp') "$native\staff_peer_control_pipe.cpp" "$native\staff_peer_control.cpp" "$native\staff_peer_link.cpp" /Fecontrol_tests.exe /link advapi32.lib
    if ($LASTEXITCODE -ne 0) { throw 'control_tests did not build.' }
    & cl.exe @flags (Join-Path $PSScriptRoot 'encoder_tests.cpp') "$native\staff_console_encoder.cpp" "$native\staff_peer_transport.cpp" "$native\staff_peer_records.cpp" "$native\secure_console_capture.cpp" "$native\secure_console_observation.cpp" $page (Join-Path $PSScriptRoot 'fake_crypto.cpp') /Feencoder_tests.exe /link bcrypt.lib user32.lib gdi32.lib advapi32.lib shcore.lib ole32.lib oleaut32.lib windowscodecs.lib
    if ($LASTEXITCODE -ne 0) { throw 'encoder_tests did not build.' }
    & cl.exe @flags (Join-Path $PSScriptRoot 'attempt_tests.cpp') "$native\staff_console_attempt.cpp" "$native\staff_peer_control.cpp" "$native\staff_console_encoder.cpp" "$native\staff_peer_transport.cpp" "$native\staff_peer_records.cpp" "$native\secure_console_capture.cpp" "$native\secure_console_observation.cpp" $page (Join-Path $PSScriptRoot 'fake_crypto.cpp') /Feattempt_tests.exe /link bcrypt.lib user32.lib gdi32.lib advapi32.lib shcore.lib ole32.lib oleaut32.lib windowscodecs.lib
    if ($LASTEXITCODE -ne 0) { throw 'attempt_tests did not build.' }
    & cl.exe @flags (Join-Path $PSScriptRoot 'helper_tests.cpp') "$native\secure_console_helper.cpp", "$native\secure_console_display.cpp" "$native\secure_console_link.cpp" "$native\record_pipe.cpp" "$native\staff_shared_helper.cpp" "$native\secure_console_capture.cpp" "$native\secure_console_observation.cpp" $page "$native\staff_peer_link.cpp" /Fehelper_tests.exe /link user32.lib gdi32.lib advapi32.lib shcore.lib ole32.lib oleaut32.lib
    if ($LASTEXITCODE -ne 0) { throw 'helper_tests did not build.' }
    # With the test encryption, so this one is for the isolated test machine only. The product needs staff_peer_crypto.cpp.
    $service = 'staff_peer_main', 'staff_console_attempt', 'staff_console_attempt_run', 'staff_console_encoder', 'staff_peer_control', 'staff_peer_control_pipe', 'staff_peer_link', 'staff_peer_records', 'staff_peer_sockets', 'staff_peer_transport', 'staff_shared_helper', 'secure_console_link', 'secure_console_helper', 'secure_console_display', 'secure_console_capture', 'secure_console_observation', 'record_pipe' | ForEach-Object { "$native\$_.cpp" }
    & cl.exe @flags /DFRONTERA_PEER_FIXTURE @service $page (Join-Path $PSScriptRoot 'fake_crypto.cpp') /Feconsole_peer_fixture.exe /link winhttp.lib crypt32.lib bcrypt.lib user32.lib gdi32.lib advapi32.lib shcore.lib ole32.lib oleaut32.lib windowscodecs.lib
    if ($LASTEXITCODE -ne 0) { throw 'console_peer_fixture did not build.' }
    $helper = "$native\secure_console_helper_main.cpp", "$native\secure_console_helper.cpp", "$native\secure_console_display.cpp", "$native\secure_console_link.cpp", "$native\record_pipe.cpp", "$native\secure_console_capture.cpp", "$native\secure_console_observation.cpp", $page, "$native\staff_peer_link.cpp"
    $libraries = 'user32.lib', 'gdi32.lib', 'advapi32.lib', 'shcore.lib', 'ole32.lib', 'oleaut32.lib'
    & cl.exe @flags /DFRONTERA_HELPER_FIXTURE @helper /Fehelper_fixture.exe /link /SUBSYSTEM:WINDOWS @libraries
    if ($LASTEXITCODE -ne 0) { throw 'helper_fixture did not build.' }
    $viewer = "$PSScriptRoot\viewer_fixture.cpp", "$native\staff_shared_helper.cpp", "$native\secure_console_helper.cpp", "$native\secure_console_display.cpp", "$native\secure_console_link.cpp", "$native\record_pipe.cpp", "$native\secure_console_capture.cpp", "$native\secure_console_observation.cpp", $page, "$native\staff_peer_link.cpp"
    & cl.exe @flags @viewer /Feviewer_fixture.exe /link /SUBSYSTEM:CONSOLE @libraries
    if ($LASTEXITCODE -ne 0) { throw 'viewer_fixture did not build.' }
    & cl.exe @flags @helper /Fefrontera_console_helper.exe /link /SUBSYSTEM:WINDOWS @libraries # The product. Nothing installs it yet.
    if ($LASTEXITCODE -ne 0) { throw 'The helper did not build.' }
    if ($Test) {
        & .\page_tests.exe (Join-Path $PSScriptRoot 'page_vectors.txt')
        if ($LASTEXITCODE -ne 0) { throw 'The page tests failed.' }
        & .\capture_tests.exe
        if ($LASTEXITCODE -ne 0) { throw 'The capture tests failed.' }
        & .\encoder_tests.exe
        if ($LASTEXITCODE -ne 0) { throw 'The encoder tests failed.' }
        & .\attempt_tests.exe
        if ($LASTEXITCODE -ne 0) { throw 'The attempt tests failed.' }
        & .\helper_tests.exe (Join-Path $PSScriptRoot 'helper_vectors.txt')
        if ($LASTEXITCODE -ne 0) { throw 'The helper tests failed.' }
        & .\transport_tests.exe (Join-Path $PSScriptRoot 'transport_vectors.txt')
        if ($LASTEXITCODE -ne 0) { throw 'The transport tests failed.' }
        & .\control_tests.exe (Join-Path $PSScriptRoot 'control_vectors.txt')
        if ($LASTEXITCODE -ne 0) { throw 'The control tests failed.' }
        & .\peer_tests.exe (Join-Path $PSScriptRoot 'peer_vectors.txt')
        if ($LASTEXITCODE -ne 0) { throw 'The peer tests failed.' }
        & .\observation_tests.exe (Join-Path $PSScriptRoot 'observation_vectors.txt')
        if ($LASTEXITCODE -ne 0) { throw 'The observation tests failed.' }
        & .\safety_tests.exe
        if ($LASTEXITCODE -ne 0) { throw 'The safety tests failed.' }
    }
} finally { Pop-Location }
