# Builds the isolated fixtures and the tests of everything behind the Windows screen. Output goes to the folder given, never into
# the repository. With -Sodium, the folder of the unpacked libsodium 1.0.22 (msvc), everything that encrypts or checks signatures is
# built with real sodium and a played RTC, and -Test runs the same tests again with it. Without it a helper can look
# and never type.
param([Parameter(Mandatory)][string]$Out, [switch]$Test, [string]$Sodium,
    [switch]$Windowless, [string]$VisualStudioPath = 'C:\Program Files (x86)\Microsoft Visual Studio\18\BuildTools')
$ErrorActionPreference = 'Stop'
$repository = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\..\..')).TrimEnd('\') + '\'
$Out = [IO.Path]::GetFullPath($Out)
if (($Out + '\').StartsWith($repository, [StringComparison]::OrdinalIgnoreCase)) { throw 'Build outside the repository.' }
New-Item -ItemType Directory -Force $Out | Out-Null
& (Join-Path $VisualStudioPath 'Common7\Tools\Launch-VsDevShell.ps1') -Arch amd64 -HostArch amd64 -SkipAutomaticLocation | Out-Null
$native = Join-Path $repository 'native'
. (Join-Path $native 'console_build.ps1') # What the two products are made of. The fixtures are made of the same.
$flags = '/nologo', '/std:c++20', '/EHsc', '/W4', '/WX', '/permissive-', '/utf-8', '/O2', '/MT', '/MP2', '/DUNICODE', '/D_UNICODE'
$windows = 'iphlpapi.lib', 'ws2_32.lib', 'winhttp.lib', 'crypt32.lib', 'bcrypt.lib', 'user32.lib', 'gdi32.lib', 'advapi32.lib', 'shcore.lib', 'ole32.lib', 'oleaut32.lib', 'windowscodecs.lib'

# One program. Sources without a folder are from native, or with -Lab first from here.
function Build([string]$Name, [string[]]$Lab, [string[]]$Sources, [string[]]$More = @(), [string[]]$Link = @()) {
    if ($Sources -contains 'staff_peer_transport') {
        $Sources = @($Sources | Where-Object { $_ -ne 'staff_rtc_datachannel' })
        $Sources = @($Sources + 'staff_direct_host' + 'staff_rtc_peer' + 'staff_rtc_profile' | Select-Object -Unique)
        $Lab = @($Lab) + 'played_rtc'
    }
    $files = @($Lab | Where-Object { $_ } | ForEach-Object { Join-Path $PSScriptRoot "$_.cpp" }) + @($Sources | Where-Object { $_ } | ForEach-Object { Join-Path $native "$_.cpp" })
    $work = Join-Path $Out "obj\$Name" # A folder for each, because the same source is built with different defines.
    New-Item -ItemType Directory -Force $work | Out-Null
    & cl.exe @flags @More @files "/Fo$work\" "/Fe$Name.exe" /link @Link @windows
    if ($LASTEXITCODE -ne 0) { throw "$Name did not build." }
}
function Run([string]$Name, [string]$Cases) {
    if ($Cases) { & ".\$Name.exe" (Join-Path $PSScriptRoot $Cases) } else { & ".\$Name.exe" }
    if ($LASTEXITCODE -ne 0) { throw "$Name failed." }
}

$page = 'secure_console_page'
$capture = 'secure_console_capture', 'secure_console_observation', $page
$transport = 'staff_peer_transport', 'staff_peer_records'
$attempt = @('staff_console_attempt', 'staff_peer_control', 'staff_console_encoder') + $transport + $capture
$product = @{}
foreach ($program in $fronteraConsolePrograms) { $product[$program.Name] = $program }
$peer = @($product['Frontera.Peer.exe'].Sources | Where-Object { $_ -ne 'staff_peer_crypto' })
$helper = @($product['Frontera.Console.exe'].Sources | Where-Object { $_ -ne 'secure_console_signature' })
$ends = @($fronteraShared) + 'staff_shared_helper' # Both ends of the link between helper and peer.

Push-Location $Out
try {
    Build peer_fixture peer_fixture staff_peer_link
    Build peer_tests peer_tests staff_peer_link
    Build observation_tests observation_tests secure_console_observation
    Build safety_tests ('safety_tests', 'safety_race', 'safety_marker', 'safety_results') @()
    Build transport_tests ('transport_tests', 'fake_crypto') $transport
    Build page_tests page_tests $page
    Build capture_tests capture_tests $capture
    Build control_tests control_tests ('staff_peer_control_pipe', 'staff_peer_control', 'staff_peer_link')
    Build encoder_tests ('encoder_tests', 'fake_crypto') (@('staff_console_encoder') + $transport + $capture)
    Build attempt_tests ('attempt_tests', 'fake_crypto') $attempt
    Build helper_tests helper_tests $ends
    Build handoff_tests handoff_tests $ends
    Build panel_tests panel_tests ('secure_console_panel', 'secure_console_observation')
    Build input_tests ('input_tests', 'fake_crypto') (@('secure_console_input', 'secure_console_link') + $capture)
    Build input_windows_tests input_windows_tests (@('secure_console_input', 'secure_console_input_windows', 'secure_console_link') + $capture)
    # With the test encryption, so this one is for the isolated test machine only.
    Build console_peer_fixture fake_crypto $peer '/DFRONTERA_PEER_FIXTURE'

    $resources = @(foreach ($resource in $product['Frontera.Console.exe'].Resources) {
        & rc.exe /nologo /fo "$resource.res" (Join-Path $native "$resource.rc")
        if ($LASTEXITCODE -ne 0) { throw "$resource.rc did not compile." }
        "$resource.res"
    })
    $window = @('/SUBSYSTEM:WINDOWS') + $resources
    $programs = @()
    if ($Sodium) {
        $library = Copy-FronteraSodium ([IO.Path]::GetFullPath($Sodium)) $Out
        $with = '/DSODIUM_STATIC', "/I$(Join-Path $Sodium 'include')"
        Build transport_real ('transport_tests', 'viewer_crypto') ($transport + 'staff_peer_crypto') $with $library
        Build attempt_real ('attempt_tests', 'viewer_crypto') ($attempt + 'staff_peer_crypto') $with $library
        Build input_real ('input_tests', 'viewer_crypto') (@('secure_console_input', 'secure_console_signature', 'secure_console_link', 'staff_peer_crypto') + $capture) ($with + '/DFRONTERA_REAL') $library
        Build console_peer_real @() ($peer + 'staff_peer_crypto') ($with + '/DFRONTERA_PEER_FIXTURE' + '/DFRONTERA_TEST_CERTIFICATE') $library
        Build helper_fixture @() ($helper + 'secure_console_signature') ($with + '/DFRONTERA_HELPER_FIXTURE') (@($library) + $window)
        Build viewer_fixture viewer_fixture ($ends + 'staff_peer_crypto') $with $library
        # Link both exact source lists, substituting only the played RTC.
        # These deliberately have no packageable product path or name.
        Build offline_helper @() ($helper + 'secure_console_signature') $with (@($library) + $window)
        Build offline_peer @() ($peer + 'staff_peer_crypto') $with $library
        Build line_peer line_peer ($transport + 'staff_peer_crypto') $with $library
        $programs += Join-Path $Out 'offline_helper.exe'
    } else {
        Build helper_fixture fake_signature $helper '/DFRONTERA_HELPER_FIXTURE' $window
        Build viewer_fixture ('viewer_fixture', 'fake_crypto') $ends
    }
    foreach ($program in $programs + (Join-Path $Out 'helper_fixture.exe')) {
        if ((Get-FronteraConsoleMarker $program) -cne $fronteraConsoleMarker) { throw "$program does not carry the marker that the Agent looks for." }
    }
    Write-Output "The marker is in $($programs.Count + 1) helper program(s)."

    if ($Test) {
        Run page_tests page_vectors.txt
        Run capture_tests
        Run encoder_tests
        Run attempt_tests
        Run helper_tests helper_vectors.txt
        Run handoff_tests
        if (!$Windowless) { Run panel_tests }
        Run input_tests proof_vectors.txt
        Run input_windows_tests # Without its switch it only reads. Nothing is typed and no window appears.
        Run transport_tests transport_vectors.txt
        if ($Sodium) {
            Run transport_real transport_vectors.txt
            Run attempt_real
            Run input_real proof_vectors.txt
        }
        Run control_tests control_vectors.txt
        Run peer_tests peer_vectors.txt
        Run observation_tests observation_vectors.txt
        Run safety_tests
    }
} finally { Pop-Location }
