[CmdletBinding()]
param(
    [switch] $Test,
    [switch] $Smoke,
    [switch] $SmokeLoopback,
    [switch] $SmokeManagedPanel,
    [switch] $CompileOnly,
    [string] $BuildDirectory,
    [string] $ManagedSignalOrigin,
    [string] $ManagedRelayIPv4,
    [string] $StaffHostBundleDirectory,
    [string] $StaffHostViewerOrigin,
    [string] $StaffHostSocketOrigin,
    [string] $StaffHostReviewedSha256,
    [switch] $StaffHostWebAssembly,
    [switch] $StaffMedia,
    # The folder `libsodium` of the reviewed package. With it, the two programs for the Windows screen are built as well.
    [string] $SodiumDirectory,
    [string] $RtcDirectory,
    [string] $RtcInventorySha256,
    [string] $VisualStudioPath = 'C:\Program Files (x86)\Microsoft Visual Studio\18\BuildTools'
)

$ErrorActionPreference = 'Stop'

$fronteraStaffInputs = @($StaffHostBundleDirectory, $StaffHostViewerOrigin, $StaffHostSocketOrigin, $StaffHostReviewedSha256 |
    Where-Object { ![string]::IsNullOrEmpty($_) })
$fronteraHasStaff = $fronteraStaffInputs.Count -ne 0 -or $StaffHostWebAssembly.IsPresent
if ($StaffMedia -and (!$fronteraHasStaff -or $CompileOnly)) {
    throw 'Staff media requires the pinned production host and a complete packaged build.'
}
if ($fronteraHasStaff -and $fronteraStaffInputs.Count -ne 4) {
    throw 'Staff host packaging requires its production bundle, both approved origins and the reviewed JS SHA-256.'
}
if ($fronteraHasStaff) {
    $StaffHostBundleDirectory = [IO.Path]::GetFullPath($StaffHostBundleDirectory)
    . (Join-Path $PSScriptRoot 'staff_web_build.ps1')
}
if (($RtcDirectory -or $RtcInventorySha256) -and !$SodiumDirectory) { throw 'The RTC peer also requires the reviewed SodiumDirectory.' }
if ($SodiumDirectory) {
    $SodiumDirectory = [IO.Path]::GetFullPath($SodiumDirectory)
    if (!$RtcDirectory -or !$RtcInventorySha256) { throw "A product console build requires the pinned RTC kit and inventory hash." }
    $RtcDirectory = [IO.Path]::GetFullPath($RtcDirectory)
    . (Join-Path $PSScriptRoot 'console_build.ps1')
    Assert-FronteraCompilerEnvironment
}

if (($Smoke -or $SmokeLoopback -or $SmokeManagedPanel) -and $CompileOnly) {
    throw 'Smoke testing requires the packaged web build.'
}

$fronteraHasOrigin = $PSBoundParameters.ContainsKey('ManagedSignalOrigin')
$fronteraHasRelay = $PSBoundParameters.ContainsKey('ManagedRelayIPv4')
if ($fronteraHasOrigin -ne $fronteraHasRelay) {
    throw 'Managed signal origin and relay IPv4 must be supplied together.'
}
if ($fronteraHasOrigin) {
    $fronteraDnsLabel = '[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?'
    $fronteraOriginPattern = '\Ahttps://' + $fronteraDnsLabel + '\.' + $fronteraDnsLabel + '\.ts\.net(?::([1-9][0-9]{0,4}))?\z'
    if ($ManagedSignalOrigin -cnotmatch $fronteraOriginPattern -or
        ($Matches[1] -and ([int]$Matches[1] -eq 443 -or [int]$Matches[1] -gt 65535))) {
        throw 'Managed signal origin must be a canonical HTTPS Tailnet origin with an optional nondefault port.'
    }
    if ($ManagedRelayIPv4 -cnotmatch '\A100\.([1-9][0-9]{1,2})\.(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})\z' -or
        [int]$Matches[1] -lt 64 -or [int]$Matches[1] -gt 127 -or [int]$Matches[2] -gt 255 -or [int]$Matches[3] -gt 255) {
        throw 'Managed relay must be a canonical IPv4 address in 100.64.0.0/10.'
    }
}

$fronteraDevShell = Join-Path $VisualStudioPath 'Common7\Tools\Launch-VsDevShell.ps1'
if (!(Test-Path -LiteralPath $fronteraDevShell -PathType Leaf)) {
    throw 'MSVC Build Tools and a Windows SDK are required. Use -VisualStudioPath to locate the installation.'
}

$fronteraWebView = Join-Path $env:USERPROFILE '.nuget\packages\microsoft.web.webview2\1.0.4258.31\build\native'
$fronteraLoader = Join-Path $fronteraWebView 'x64\WebView2LoaderStatic.lib'
if (!(Test-Path -LiteralPath $fronteraLoader -PathType Leaf)) {
    throw 'The local NuGet cache must contain Microsoft.Web.WebView2 1.0.4258.31.'
}

& $fronteraDevShell -Arch amd64 -HostArch amd64 -SkipAutomaticLocation
$fronteraBuild = if ($BuildDirectory) { [IO.Path]::GetFullPath($BuildDirectory) } else { Join-Path $PSScriptRoot 'build' }
$fronteraOutput = 'Frontera.exe'
if ($CompileOnly) {
    $fronteraBuild = Join-Path $fronteraBuild 'compile-only'
    $fronteraOutput = 'Frontera.CompileOnly.exe'
}

$fronteraAssets = @('index.html', 'main.js', 'style.css')
$fronteraEmbeddedAssets = @()
if (!$CompileOnly) {
    $fronteraDist = Join-Path (Split-Path -Parent $PSScriptRoot) 'web\dist'
    $fronteraUi = Join-Path $fronteraBuild 'ui'
    foreach ($fronteraAsset in $fronteraAssets) {
        $fronteraSource = Join-Path $fronteraDist $fronteraAsset
        $fronteraInfo = Get-Item -LiteralPath $fronteraSource -ErrorAction SilentlyContinue
        if (!$fronteraInfo -or $fronteraInfo.PSIsContainer -or
            ($fronteraInfo.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
            $fronteraInfo.Length -le 0 -or $fronteraInfo.Length -gt 1MB) {
            throw "Missing or invalid web/dist/$fronteraAsset. Build the complete web bundle first."
        }
    }
}

# Managed panel fixture markers exist only in its separate executable and renderer driver.
function Assert-FronteraReleaseUnmarked([string[]] $Paths, [string[]] $Markers = @(
        'frontera-panel-smoke', 'probe frame', 'probe draw ', 'Frontera.ManagedPanelSmoke', 'FronteraWebViewSmoke', '--isolated-stall')) {
    $latin1 = [Text.Encoding]::GetEncoding(28591)
    foreach ($path in $Paths) {
        # Latin-1 maps each byte to one character, so both ASCII and UTF-16LE text can be found.
        $text = $latin1.GetString([IO.File]::ReadAllBytes($path))
        foreach ($marker in $Markers) {
            $wide = -join ($marker.ToCharArray() | ForEach-Object { [string]$_ + [char]0 })
            if ($text.Contains($marker) -or $text.Contains($wide)) {
                throw "Release output $([IO.Path]::GetFileName($path)) contains a fixture marker."
            }
        }
    }
}

# An ordinary last directory can still sit behind a redirected parent, so check the whole path.
function Assert-FronteraOrdinaryLocation([string] $Path) {
    # The final '.' removes a trailing separator, which would report a junction's target instead.
    $full = [IO.Path]::GetFullPath($Path + '\.')
    for ($part = [IO.DirectoryInfo]::new($full); $null -ne $part; $part = $part.Parent) {
        if ($part.Exists -and ($part.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
            throw 'Managed panel fixture output must not go through a junction, symbolic link or mounted folder.'
        }
    }
}

if ($SmokeManagedPanel) { Assert-FronteraOrdinaryLocation $fronteraBuild }
New-Item -ItemType Directory -Path $fronteraBuild -Force | Out-Null

$fronteraPinsOwned = $false
$fronteraPinsGuard = $null
Push-Location -LiteralPath $fronteraBuild
try {
    $fronteraFlags = @(
        '/nologo', '/std:c++20', '/W4', '/WX', '/EHsc', '/O2', '/MT', '/utf-8',
        '/DUNICODE', '/D_UNICODE', '/D_WIN32_WINNT=0x0A00', '/DWINVER=0x0A00'
    )
    # Force this exact, freshly written file into the two executables. The pins
    # are never resolved through C++ include search or supplied at runtime.
    $fronteraPinsHeader = Join-Path ([IO.Path]::GetTempPath()) ('frontera-route-pins-' + [guid]::NewGuid().ToString('N') + '.hpp')
    $fronteraOrigin = if ($fronteraHasOrigin -and !$CompileOnly) { $ManagedSignalOrigin } else { '' }
    $fronteraRelay = if ($fronteraHasRelay -and !$CompileOnly) { $ManagedRelayIPv4 } else { '' }
    $fronteraPinsText = @"
#pragma once
namespace frontera::managed {
inline constexpr wchar_t compiled_origin[] = L"$fronteraOrigin";
inline constexpr wchar_t compiled_relay[] = L"$fronteraRelay";
}
"@
    $fronteraPinWriter = [IO.File]::Open($fronteraPinsHeader, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
    $fronteraPinsOwned = $true
    try {
        $fronteraPinBytes = [Text.Encoding]::ASCII.GetBytes($fronteraPinsText)
        $fronteraPinWriter.Write($fronteraPinBytes, 0, $fronteraPinBytes.Length)
    } finally {
        $fronteraPinWriter.Dispose()
    }
    $fronteraPinsGuard = [IO.File]::Open($fronteraPinsHeader, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read)
    $fronteraPinReader = [IO.StreamReader]::new($fronteraPinsGuard, [Text.Encoding]::ASCII, $false, 1024, $true)
    try {
        if ($fronteraPinsGuard.Length -ne $fronteraPinBytes.Length -or
            ![String]::Equals($fronteraPinReader.ReadToEnd(), $fronteraPinsText, [StringComparison]::Ordinal)) {
            throw 'The generated managed route file changed before compilation.'
        }
    } finally {
        $fronteraPinReader.Dispose()
    }
    $fronteraHeaders = Join-Path $fronteraWebView 'include'
    $fronteraAvailability = if ($fronteraOrigin -and $fronteraRelay) { 'present' } else { 'absent' }
    if (!$CompileOnly) {
        New-Item -ItemType Directory -Path $fronteraUi -Force | Out-Null
        $fronteraInfo = Get-Item -LiteralPath $fronteraUi
        if (!$fronteraInfo.PSIsContainer -or ($fronteraInfo.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
            throw 'The target UI directory must be an ordinary directory.'
        }
        foreach ($fronteraAsset in $fronteraAssets) {
            $fronteraInfo = Get-Item -LiteralPath (Join-Path $fronteraUi $fronteraAsset) -ErrorAction SilentlyContinue
            if ($fronteraInfo -and ($fronteraInfo.PSIsContainer -or $fronteraInfo.LinkType -eq 'HardLink' -or
                ($fronteraInfo.Attributes -band [IO.FileAttributes]::ReparsePoint))) {
                throw 'The target UI sidecars must be ordinary files.'
            }
        }
        foreach ($fronteraAsset in $fronteraAssets) {
            Copy-Item -LiteralPath (Join-Path $fronteraDist $fronteraAsset) `
                -Destination (Join-Path $fronteraUi $fronteraAsset) -Force
        }
        # Run rc beside the staged sidecars so its relative resource paths are stable.
        Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'ui_bundle.rc') -Destination '.\ui_bundle.rc' -Force
        $fronteraResourceFlags = @()
        if ($fronteraAvailability -eq 'present') { $fronteraResourceFlags = @('/d', 'FRONTERA_MANAGED_AVAILABILITY') }
        & rc.exe /nologo @fronteraResourceFlags /fo ui_bundle.res ui_bundle.rc
        if ($LASTEXITCODE -ne 0) { throw 'Frontera UI resource compilation failed.' }
        $fronteraEmbeddedAssets = @('.\ui_bundle.res')
    }
    $panelDefines = @()
    if ($StaffMedia) {
        $panelDefines = @('/d', 'FRONTERA_STAFF_MEDIA')
        $fronteraFlags += '/DFRONTERA_STAFF_MEDIA'
    }
    & rc.exe /nologo @panelDefines /fo tunnel_panel.res (Join-Path $PSScriptRoot 'tunnel_panel.rc')
    if ($LASTEXITCODE -ne 0) { throw 'Frontera tunnel panel resource compilation failed.' }
    $fronteraStaffResources = @()
    if ($fronteraHasStaff) {
        $fronteraStaffResources = @(New-FronteraStaffResource $StaffHostBundleDirectory $StaffHostViewerOrigin $StaffHostSocketOrigin `
                                      $StaffHostReviewedSha256 $StaffHostWebAssembly.IsPresent (Join-Path $PSScriptRoot 'staff_web_bundle.rc'))
    }
    $fronteraSources = @('host.cpp', 'foreground.cpp', 'foreground_trust.cpp', 'desktop.cpp', 'web_surface.cpp', 'ui_bundle.cpp',
                         'session_link.cpp', 'tunnel_panel.cpp', 'tunnel_panel_link.cpp', 'staff_web_profile.cpp',
                         'staff_web_resources.cpp', 'staff_web_surface.cpp') | ForEach-Object {
        Join-Path $PSScriptRoot $_
    }
    if ($StaffMedia) {
        $fronteraSources += @('staff_panel_link.cpp', 'staff_desktop.cpp', 'staff_panel_session.cpp') |
            ForEach-Object { Join-Path $PSScriptRoot $_ }
    }
    $fronteraWebLibraries = @($fronteraLoader, 'user32.lib', 'ole32.lib', 'oleaut32.lib', 'shlwapi.lib', 'version.lib', 'advapi32.lib')
    & cl.exe @fronteraFlags "/d1trimfile:$PSScriptRoot" "/I$fronteraHeaders" "/FI$fronteraPinsHeader" @fronteraSources "/Fe$fronteraOutput" /link /Brepro /INCREMENTAL:NO /SUBSYSTEM:WINDOWS `
        .\tunnel_panel.res @fronteraStaffResources @fronteraEmbeddedAssets @fronteraWebLibraries d3d11.lib dxgi.lib gdi32.lib wtsapi32.lib dwmapi.lib `
        shell32.lib wintrust.lib crypt32.lib uuid.lib powrprof.lib bcrypt.lib
    if ($LASTEXITCODE -ne 0) { throw 'Frontera host compilation failed.' }
    $fronteraReleaseOutputs = @(Join-Path $fronteraBuild $fronteraOutput)
    if (!$CompileOnly) {
        $fronteraReleaseOutputs += $fronteraAssets | ForEach-Object { Join-Path $fronteraUi $_ }
    }
    Assert-FronteraReleaseUnmarked $fronteraReleaseOutputs
    if ($SodiumDirectory) {
        $fronteraConsole = New-FronteraConsolePrograms $SodiumDirectory $fronteraFlags $fronteraBuild $RtcDirectory $RtcInventorySha256
        # Every name that belongs to the isolated test machine has this word in it.
        Assert-FronteraReleaseUnmarked $fronteraConsole @('Fixture')
        if ($Test) {
            & (Join-Path $PSScriptRoot 'Test-FronteraDirect.ps1') -SodiumDirectory $SodiumDirectory -OutputDirectory (Join-Path $fronteraBuild ('offline-' + [guid]::NewGuid().ToString('N')))
            & (Join-Path $PSScriptRoot 'console_build_tests.ps1') -BuildDirectory $fronteraBuild -SodiumDirectory $SodiumDirectory
        }
    }

    if ($Test) {
        & (Join-Path $PSScriptRoot 'staff_web_build_tests.ps1') -BuildDirectory $fronteraBuild
        & cl.exe @fronteraFlags (Join-Path $PSScriptRoot 'staff_web_tests.cpp') (Join-Path $PSScriptRoot 'staff_web_resources.cpp') `
            (Join-Path $PSScriptRoot 'staff_web_profile.cpp') '/Festaff_web_tests.exe' /link bcrypt.lib crypt32.lib advapi32.lib shell32.lib ole32.lib uuid.lib
        if ($LASTEXITCODE -ne 0) { throw 'Frontera staff host policy test compilation failed.' }
        $fronteraStaffExpected = if ($fronteraHasStaff) { 'present' } else { 'absent' }
        & '.\staff_web_tests.exe' (Join-Path $fronteraBuild $fronteraOutput) $fronteraStaffExpected
        if ($LASTEXITCODE -ne 0) { throw 'Frontera staff host policy tests failed.' }

        if ($StaffMedia) {
            & cl.exe @fronteraFlags (Join-Path $PSScriptRoot 'staff_panel_session_tests.cpp') '/Festaff_panel_session_tests.exe'
            if ($LASTEXITCODE -ne 0) { throw 'Staff panel session tests did not compile.' }
            & '.\staff_panel_session_tests.exe'
            if ($LASTEXITCODE -ne 0) { throw 'Staff panel session tests failed.' }
            $flowSources = @('staff_panel_flow_tests.cpp', 'staff_panel_link.cpp', 'foreground_trust.cpp',
                             'staff_desktop.cpp', 'desktop.cpp') | ForEach-Object { Join-Path $PSScriptRoot $_ }
            & cl.exe @fronteraFlags @flowSources '/Festaff_panel_flow_tests.exe' /link user32.lib ole32.lib advapi32.lib `
                d3d11.lib dxgi.lib gdi32.lib wtsapi32.lib dwmapi.lib shell32.lib wintrust.lib crypt32.lib uuid.lib powrprof.lib bcrypt.lib
            if ($LASTEXITCODE -ne 0) { throw 'Staff panel flow tests did not compile.' }
            & '.\staff_panel_flow_tests.exe'
            if ($LASTEXITCODE -ne 0) { throw 'Staff panel flow tests failed.' }
        }
        & cl.exe @fronteraFlags (Join-Path $PSScriptRoot 'tunnel_panel_tests.cpp') '/Fetunnel_panel_tests.exe'
        if ($LASTEXITCODE -ne 0) { throw 'Frontera tunnel panel test compilation failed.' }
        & '.\tunnel_panel_tests.exe' (Join-Path $fronteraBuild $fronteraOutput)
        if ($LASTEXITCODE -ne 0) { throw 'Frontera tunnel panel tests failed.' }

        $fronteraTests = Join-Path $PSScriptRoot 'protocol_tests.cpp'
        & cl.exe @fronteraFlags "/FI$fronteraPinsHeader" $fronteraTests '/Feprotocol_tests.exe'
        if ($LASTEXITCODE -ne 0) { throw 'Frontera test compilation failed.' }
        & '.\protocol_tests.exe'
        if ($LASTEXITCODE -ne 0) { throw 'Frontera protocol tests failed.' }

        $fronteraRequestWindowTests = Join-Path $PSScriptRoot 'request_window_tests.cpp'
        & cl.exe @fronteraFlags $fronteraRequestWindowTests '/Ferequest_window_tests.exe' /link user32.lib gdi32.lib
        if ($LASTEXITCODE -ne 0) { throw 'Frontera request window test compilation failed.' }
        & '.\request_window_tests.exe'
        if ($LASTEXITCODE -ne 0) { throw 'Frontera hidden request window tests failed.' }

        $fronteraForegroundTests = Join-Path $PSScriptRoot 'foreground_protocol_tests.cpp'
        & cl.exe @fronteraFlags $fronteraForegroundTests '/Feforeground_protocol_tests.exe'
        if ($LASTEXITCODE -ne 0) { throw 'Frontera foreground test compilation failed.' }
        & '.\foreground_protocol_tests.exe'
        if ($LASTEXITCODE -ne 0) { throw 'Frontera foreground protocol tests failed.' }
        & cl.exe @fronteraFlags (Join-Path $PSScriptRoot 'session_protocol_tests.cpp') '/Fesession_protocol_tests.exe'
        if ($LASTEXITCODE -ne 0) { throw 'Frontera managed session protocol test compilation failed.' }
        & '.\session_protocol_tests.exe'
        if ($LASTEXITCODE -ne 0) { throw 'Frontera managed session protocol tests failed.' }
        foreach ($consoleTests in 'staff_console_protocol_tests', 'staff_console_state_tests') {
            & cl.exe @fronteraFlags (Join-Path $PSScriptRoot "$consoleTests.cpp") "/Fe$consoleTests.exe"
            if ($LASTEXITCODE -ne 0) { throw "$consoleTests compilation failed." }
            & ".\$consoleTests.exe" (Join-Path $PSScriptRoot 'staff_console_vectors.txt')
            if ($LASTEXITCODE -ne 0) { throw "$consoleTests failed." }
        }
        & cl.exe @fronteraFlags (Join-Path $PSScriptRoot 'ui_bundle_tests.cpp') (Join-Path $PSScriptRoot 'ui_bundle.cpp') `
            '/Feui_bundle_tests.exe' /link @fronteraEmbeddedAssets
        if ($LASTEXITCODE -ne 0) { throw 'Frontera UI bundle test compilation failed.' }
        if ($CompileOnly) {
            & '.\ui_bundle_tests.exe' --unbound
        } else {
            $fronteraUiTestDirectory = Join-Path $fronteraBuild ('frontera-ui-check-' + [guid]::NewGuid().ToString('N'))
            & '.\ui_bundle_tests.exe' $fronteraUi $fronteraUiTestDirectory
            if ($LASTEXITCODE -ne 0) { throw 'Frontera packaged UI bundle tests failed.' }
            $fronteraUiAlias = Join-Path $fronteraBuild ('frontera-ui-alias-' + [guid]::NewGuid().ToString('N'))
            New-Item -ItemType Junction -Path $fronteraUiAlias -Target $fronteraUi | Out-Null
            try {
                & '.\ui_bundle_tests.exe' --reject $fronteraUiAlias
            } finally {
                [IO.Directory]::Delete($fronteraUiAlias)
            }
        }
        if ($LASTEXITCODE -ne 0) { throw 'Frontera UI bundle tests failed.' }
        & '.\ui_bundle_tests.exe' --availability (Join-Path $fronteraBuild $fronteraOutput) $fronteraAvailability
        if ($LASTEXITCODE -ne 0) { throw 'Frontera helper availability resource test failed.' }
    }

    if ($Smoke -or $SmokeLoopback) {
        $fronteraProbeSources = @('web_smoke.cpp', 'web_surface.cpp', 'ui_bundle.cpp') | ForEach-Object {
            Join-Path $PSScriptRoot $_
        }
        & cl.exe @fronteraFlags "/I$fronteraHeaders" "/FI$fronteraPinsHeader" @fronteraProbeSources '/Feweb_smoke.exe' /link @fronteraEmbeddedAssets @fronteraWebLibraries
        if ($LASTEXITCODE -ne 0) { throw 'Frontera WebView2 probe compilation failed.' }
        $fronteraProbe = Join-Path $fronteraBuild 'web_smoke.exe'
        if ($Smoke) {
            & $fronteraProbe $fronteraUi
            if ($LASTEXITCODE -ne 0) { throw "Frontera WebView2 startup probe exited with code $LASTEXITCODE." }
            if ($fronteraOrigin) {
                & $fronteraProbe $fronteraUi --managed-waiting
                if ($LASTEXITCODE -ne 0) { throw "Frontera WebView2 managed waiting probe exited with code $LASTEXITCODE." }
            }
            $fronteraSwap = Join-Path $fronteraBuild ('frontera-swap-' + [guid]::NewGuid().ToString('N'))
            [IO.Directory]::CreateDirectory($fronteraSwap) | Out-Null
            try {
                foreach ($fronteraAsset in $fronteraAssets) {
                    [IO.File]::Copy((Join-Path $fronteraUi $fronteraAsset), (Join-Path $fronteraSwap $fronteraAsset))
                }
                & $fronteraProbe $fronteraSwap --swap-after-check
                if ($LASTEXITCODE -ne 0) { throw "Frontera WebView2 sidecar replacement probe exited with code $LASTEXITCODE." }
            } finally {
                foreach ($fronteraAsset in $fronteraAssets) {
                    [IO.File]::Delete((Join-Path $fronteraSwap $fronteraAsset))
                    [IO.File]::Delete((Join-Path $fronteraSwap ($fronteraAsset + '.before')))
                }
                [IO.Directory]::Delete($fronteraSwap)
            }
        }
        if ($SmokeLoopback) {
            & node.exe (Join-Path $PSScriptRoot 'web_smoke.mjs') $fronteraProbe $fronteraUi
            if ($LASTEXITCODE -ne 0) { throw 'Frontera WebView2 loopback probe failed.' }
        }
    }
    if ($SmokeManagedPanel) {
        # Use distinct embedded resources and a separate executable. The test
        # bridge and driver are never embedded in Frontera.exe. Every run writes
        # only into a new ordinary subdirectory, never through a redirected path.
        Assert-FronteraOrdinaryLocation $fronteraBuild
        $fronteraPanelBuild = Join-Path $fronteraBuild ('managed-panel-smoke-' + [guid]::NewGuid().ToString('N'))
        $fronteraPanelUi = Join-Path $fronteraPanelBuild 'ui'
        foreach ($fronteraPanelDirectory in @($fronteraPanelBuild, $fronteraPanelUi)) {
            if (Test-Path -LiteralPath $fronteraPanelDirectory) { throw 'The managed panel fixture directory must be new.' }
            # Without -Force, New-Item refuses an existing path.
            $fronteraInfo = New-Item -ItemType Directory -Path $fronteraPanelDirectory
            Assert-FronteraOrdinaryLocation $fronteraPanelDirectory
            if (!$fronteraInfo.PSIsContainer -or
                ![String]::Equals($fronteraInfo.FullName.TrimEnd('\'), $fronteraPanelDirectory, [StringComparison]::OrdinalIgnoreCase) -or
                @(Get-ChildItem -LiteralPath $fronteraPanelDirectory -Force).Count -ne 0) {
                throw 'The managed panel fixture directory must be a fresh ordinary directory.'
            }
        }
        # Prove that the check refuses a location behind a junction without writing through it.
        $fronteraPanelAlias = Join-Path $fronteraPanelBuild 'alias'
        New-Item -ItemType Junction -Path $fronteraPanelAlias -Target $fronteraPanelUi | Out-Null
        try {
            $fronteraRefused = $false
            try { Assert-FronteraOrdinaryLocation (Join-Path $fronteraPanelAlias 'nested') } catch { $fronteraRefused = $true }
            if (!$fronteraRefused) { throw 'The managed panel fixture accepted a redirected location.' }
        } finally {
            [IO.Directory]::Delete($fronteraPanelAlias)
        }
        Push-Location -LiteralPath $fronteraPanelBuild
        try {
            $fronteraWeb = Split-Path -Parent $fronteraDist
            $fronteraEsbuild = Join-Path $fronteraWeb 'node_modules\esbuild\bin\esbuild'
            $fronteraTsc = Join-Path $fronteraWeb 'node_modules\typescript\bin\tsc'
            $fronteraPanelDriver = Join-Path $PSScriptRoot 'managed_panel_smoke.ts'
            & node.exe $fronteraTsc --noEmit --strict --noUncheckedIndexedAccess --target es2022 `
                --module esnext --moduleResolution bundler $fronteraPanelDriver
            if ($LASTEXITCODE -ne 0) { throw 'Frontera managed panel renderer fixture typecheck failed.' }
            & node.exe $fronteraEsbuild $fronteraPanelDriver --bundle --format=esm --target=es2022 --log-level=error `
                --legal-comments=none "--outfile=$(Join-Path $fronteraPanelUi 'main.js')"
            if ($LASTEXITCODE -ne 0) { throw 'Frontera managed panel renderer fixture bundling failed.' }
            foreach ($fronteraSidecar in @('index.html', 'style.css')) {
                Copy-Item -LiteralPath (Join-Path $fronteraUi $fronteraSidecar) -Destination $fronteraPanelUi
            }
            Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'ui_bundle.rc') -Destination '.\ui_bundle.rc' -Force
            & rc.exe /nologo /fo ui_bundle.res ui_bundle.rc
            if ($LASTEXITCODE -ne 0) { throw 'Frontera managed panel fixture resource compilation failed.' }
            $fronteraPanelSources = @('managed_panel_smoke.cpp', 'web_surface.cpp', 'ui_bundle.cpp') | ForEach-Object {
                Join-Path $PSScriptRoot $_
            }
            & cl.exe @fronteraFlags /DFRONTERA_MANAGED_PANEL_SMOKE "/I$fronteraHeaders" "/FI$fronteraPinsHeader" `
                @fronteraPanelSources /Femanaged_panel_smoke.exe /link .\ui_bundle.res @fronteraWebLibraries gdi32.lib
            if ($LASTEXITCODE -ne 0) { throw 'Frontera managed panel fixture compilation failed.' }
            & '.\managed_panel_smoke.exe' $fronteraPanelUi
            if ($LASTEXITCODE -ne 0) { throw "Frontera managed panel WebView2 fixture exited with code $LASTEXITCODE." }
            # A child that never finishes must be ended with its whole job at the timeout.
            & '.\managed_panel_smoke.exe' --timeout-check
            if ($LASTEXITCODE -ne 0) { throw "Frontera managed panel fixture timeout cleanup exited with code $LASTEXITCODE." }
        } finally {
            Pop-Location
        }
    }
    Assert-FronteraReleaseUnmarked $fronteraReleaseOutputs
    Write-Output (Join-Path $fronteraBuild $fronteraOutput)
} finally {
    try {
        if ($fronteraPinsGuard) { $fronteraPinsGuard.Dispose() }
        if ($fronteraPinsOwned) { [IO.File]::Delete($fronteraPinsHeader) }
    } finally {
        Pop-Location
    }
}
