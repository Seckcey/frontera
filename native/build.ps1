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

New-Item -ItemType Directory -Path $fronteraBuild -Force | Out-Null

Push-Location -LiteralPath $fronteraBuild
try {
    $fronteraFlags = @(
        '/nologo', '/std:c++20', '/W4', '/WX', '/EHsc', '/O2', '/MT', '/utf-8',
        '/DUNICODE', '/D_UNICODE', '/D_WIN32_WINNT=0x0A00', '/DWINVER=0x0A00'
    )
    $fronteraHeaders = Join-Path $fronteraWebView 'include'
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
        & rc.exe /nologo /fo ui_bundle.res ui_bundle.rc
        if ($LASTEXITCODE -ne 0) { throw 'Frontera UI resource compilation failed.' }
        $fronteraEmbeddedAssets = @('.\ui_bundle.res')
    }
    $fronteraSources = @('host.cpp', 'foreground.cpp', 'foreground_trust.cpp', 'desktop.cpp', 'web_surface.cpp', 'ui_bundle.cpp') | ForEach-Object {
        Join-Path $PSScriptRoot $_
    }
    $fronteraWebLibraries = @($fronteraLoader, 'user32.lib', 'ole32.lib', 'oleaut32.lib', 'shlwapi.lib', 'version.lib', 'advapi32.lib')
    & cl.exe @fronteraFlags "/I$fronteraHeaders" @fronteraSources "/Fe$fronteraOutput" /link /SUBSYSTEM:WINDOWS `
        @fronteraEmbeddedAssets @fronteraWebLibraries d3d11.lib dxgi.lib gdi32.lib wtsapi32.lib dwmapi.lib shell32.lib wintrust.lib crypt32.lib uuid.lib powrprof.lib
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
    }

    if ($Smoke -or $SmokeLoopback) {
        $fronteraProbeSources = @('web_smoke.cpp', 'web_surface.cpp', 'ui_bundle.cpp') | ForEach-Object {
            Join-Path $PSScriptRoot $_
        }
        & cl.exe @fronteraFlags "/I$fronteraHeaders" @fronteraProbeSources '/Feweb_smoke.exe' /link @fronteraEmbeddedAssets @fronteraWebLibraries
        if ($LASTEXITCODE -ne 0) { throw 'Frontera WebView2 probe compilation failed.' }
        $fronteraProbe = Join-Path $fronteraBuild 'web_smoke.exe'
        if ($Smoke) {
            & $fronteraProbe $fronteraUi
            if ($LASTEXITCODE -ne 0) { throw "Frontera WebView2 startup probe exited with code $LASTEXITCODE." }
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
    Write-Output (Join-Path $fronteraBuild $fronteraOutput)
} finally {
    Pop-Location
}
