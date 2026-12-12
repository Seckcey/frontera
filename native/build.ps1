[CmdletBinding()]
param(
    [switch] $Test,
    [switch] $Smoke,
    [switch] $SmokeLoopback,
    [switch] $CompileOnly,
    [string] $BuildDirectory,
    [string] $VisualStudioPath = 'C:\Program Files (x86)\Microsoft Visual Studio\18\BuildTools'
)

$ErrorActionPreference = 'Stop'

if (($Smoke -or $SmokeLoopback) -and $CompileOnly) {
    throw 'Smoke testing requires the packaged web build.'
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
New-Item -ItemType Directory -Path $fronteraBuild -Force | Out-Null

Push-Location -LiteralPath $fronteraBuild
try {
    $fronteraFlags = @(
        '/nologo', '/std:c++20', '/W4', '/WX', '/EHsc', '/O2', '/MT', '/utf-8',
        '/DUNICODE', '/D_UNICODE', '/D_WIN32_WINNT=0x0A00', '/DWINVER=0x0A00'
    )
    $fronteraHeaders = Join-Path $fronteraWebView 'include'
    $fronteraSources = @('host.cpp', 'foreground.cpp', 'foreground_trust.cpp', 'desktop.cpp', 'web_surface.cpp') | ForEach-Object {
        Join-Path $PSScriptRoot $_
    }
    $fronteraWebLibraries = @($fronteraLoader, 'user32.lib', 'ole32.lib', 'oleaut32.lib', 'shlwapi.lib', 'version.lib', 'advapi32.lib')
    & cl.exe @fronteraFlags "/I$fronteraHeaders" @fronteraSources '/FeFrontera.exe' /link /SUBSYSTEM:WINDOWS `
        @fronteraWebLibraries d3d11.lib dxgi.lib gdi32.lib wtsapi32.lib dwmapi.lib shell32.lib wintrust.lib crypt32.lib uuid.lib powrprof.lib
    if ($LASTEXITCODE -ne 0) { throw 'Frontera host compilation failed.' }

    if ($Test) {
        $fronteraTests = Join-Path $PSScriptRoot 'protocol_tests.cpp'
        & cl.exe @fronteraFlags $fronteraTests '/Feprotocol_tests.exe'
        if ($LASTEXITCODE -ne 0) { throw 'Frontera test compilation failed.' }
        & '.\protocol_tests.exe'
        if ($LASTEXITCODE -ne 0) { throw 'Frontera protocol tests failed.' }

        $fronteraForegroundTests = Join-Path $PSScriptRoot 'foreground_protocol_tests.cpp'
        & cl.exe @fronteraFlags $fronteraForegroundTests '/Feforeground_protocol_tests.exe'
        if ($LASTEXITCODE -ne 0) { throw 'Frontera foreground test compilation failed.' }
        & '.\foreground_protocol_tests.exe'
        if ($LASTEXITCODE -ne 0) { throw 'Frontera foreground protocol tests failed.' }
    }

    if (!$CompileOnly) {
        $fronteraDist = Join-Path (Split-Path -Parent $PSScriptRoot) 'web\dist'
        $fronteraUi = Join-Path $fronteraBuild 'ui'
        $fronteraAssets = @('index.html', 'main.js', 'style.css')
        foreach ($fronteraAsset in $fronteraAssets) {
            $fronteraSource = Join-Path $fronteraDist $fronteraAsset
            if (!(Test-Path -LiteralPath $fronteraSource -PathType Leaf)) {
                throw "Missing web/dist/$fronteraAsset. Build the web bundle first."
            }
        }
        New-Item -ItemType Directory -Path $fronteraUi -Force | Out-Null
        foreach ($fronteraAsset in $fronteraAssets) {
            Copy-Item -LiteralPath (Join-Path $fronteraDist $fronteraAsset) `
                -Destination (Join-Path $fronteraUi $fronteraAsset) -Force
        }
    }

    if ($Smoke -or $SmokeLoopback) {
        $fronteraProbeSources = @('web_smoke.cpp', 'web_surface.cpp') | ForEach-Object {
            Join-Path $PSScriptRoot $_
        }
        & cl.exe @fronteraFlags "/I$fronteraHeaders" @fronteraProbeSources '/Feweb_smoke.exe' /link @fronteraWebLibraries
        if ($LASTEXITCODE -ne 0) { throw 'Frontera WebView2 probe compilation failed.' }
        $fronteraProbe = Join-Path $fronteraBuild 'web_smoke.exe'
        if ($Smoke) {
            & $fronteraProbe $fronteraUi
            if ($LASTEXITCODE -ne 0) { throw "Frontera WebView2 startup probe exited with code $LASTEXITCODE." }
        }
        if ($SmokeLoopback) {
            & node.exe (Join-Path $PSScriptRoot 'web_smoke.mjs') $fronteraProbe $fronteraUi
            if ($LASTEXITCODE -ne 0) { throw 'Frontera WebView2 loopback probe failed.' }
        }
    }
    Write-Output (Join-Path $fronteraBuild 'Frontera.exe')
} finally {
    Pop-Location
}
