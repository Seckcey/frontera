[CmdletBinding()]
param(
    [Parameter(Mandatory)] [string] $BuildDirectory,
    [Parameter(Mandatory)] [string] $HostBundle,
    [string] $VisualStudioPath = 'C:\Program Files (x86)\Microsoft Visual Studio\18\BuildTools'
)

$ErrorActionPreference = 'Stop'
$fronteraExpectedHash = 'E808332E7160EBA4A8E318416686C5D9199C8012386C24D16A442731411E4B8F'
$fronteraSource = Get-Item -LiteralPath $HostBundle
if ($fronteraSource.PSIsContainer -or ($fronteraSource.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
    $fronteraSource.Length -ne 584967 -or (Get-FileHash -LiteralPath $fronteraSource.FullName).Hash -cne $fronteraExpectedHash) {
    throw 'Supply the exact reviewed standalone host JS bundle.'
}

$fronteraBuild = [IO.Path]::GetFullPath($BuildDirectory).TrimEnd('\')
$fronteraLocal = [IO.Path]::GetFullPath($env:LOCALAPPDATA).TrimEnd('\') + '\'
if (!$fronteraBuild.StartsWith($fronteraLocal, [StringComparison]::OrdinalIgnoreCase) -or
    (Test-Path -LiteralPath $fronteraBuild)) {
    throw 'The synthetic build output must be a new directory under LOCALAPPDATA.'
}
for ($fronteraPart = [IO.DirectoryInfo]::new($fronteraBuild); $fronteraPart; $fronteraPart = $fronteraPart.Parent) {
    if ($fronteraPart.Exists -and ($fronteraPart.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw 'The synthetic build output must have ordinary parent directories.'
    }
}

$fronteraDevShell = Join-Path $VisualStudioPath 'Common7\Tools\Launch-VsDevShell.ps1'
$fronteraWebView = Join-Path $env:USERPROFILE '.nuget\packages\microsoft.web.webview2\1.0.4258.31\build\native'
$fronteraLoader = Join-Path $fronteraWebView 'x64\WebView2LoaderStatic.lib'
if (!(Test-Path -LiteralPath $fronteraDevShell -PathType Leaf) -or !(Test-Path -LiteralPath $fronteraLoader -PathType Leaf)) {
    throw 'MSVC and the locally cached Microsoft.Web.WebView2 1.0.4258.31 are required.'
}

& $fronteraDevShell -Arch amd64 -HostArch amd64 -SkipAutomaticLocation
New-Item -ItemType Directory -Path $fronteraBuild | Out-Null
Push-Location -LiteralPath $fronteraBuild
try {
    [IO.File]::Copy($fronteraSource.FullName, (Join-Path $fronteraBuild 'staff-tunnel-host.js'))
    foreach ($fronteraResource in @('tunnel_smoke_bundle.rc', 'tunnel_smoke_bundle.hpp')) {
        [IO.File]::Copy((Join-Path $PSScriptRoot $fronteraResource), (Join-Path $fronteraBuild $fronteraResource))
    }
    $fronteraBundle = [IO.File]::Open((Join-Path $fronteraBuild 'staff-tunnel-host.js'), 'Open', 'Read', 'Read')
    try {
        if ($fronteraBundle.Length -ne 584967 -or (Get-FileHash -InputStream $fronteraBundle).Hash -cne $fronteraExpectedHash) {
            throw 'The staging copy of the host bundle changed.'
        }
        & rc.exe /nologo /fo tunnel_smoke_bundle.res tunnel_smoke_bundle.rc
        if ($LASTEXITCODE -ne 0) { throw 'Integrated child resource build failed.' }
    } finally {
        $fronteraBundle.Dispose()
    }

    $fronteraFlags = @('/nologo', '/std:c++20', '/W4', '/WX', '/EHsc', '/O2', '/MT', '/utf-8',
        '/DUNICODE', '/D_UNICODE', '/D_WIN32_WINNT=0x0A00', '/DWINVER=0x0A00')
    $fronteraHeaders = Join-Path $fronteraWebView 'include'
    $fronteraIntegratedSources = @('tunnel_integrated_child.cpp', 'tunnel_integrated_pipe.cpp', 'tunnel_smoke_profile.cpp', 'tunnel_web_surface.cpp') |
        ForEach-Object { Join-Path $PSScriptRoot $_ }
    & cl.exe @fronteraFlags "/d1trimfile:$PSScriptRoot" "/I$fronteraHeaders" @fronteraIntegratedSources '/FeFronteraTunnelIntegratedChild.exe' `
        /link /Brepro /INCREMENTAL:NO /SUBSYSTEM:CONSOLE '.\tunnel_smoke_bundle.res' $fronteraLoader user32.lib ole32.lib `
        oleaut32.lib shlwapi.lib version.lib advapi32.lib bcrypt.lib crypt32.lib uuid.lib
    if ($LASTEXITCODE -ne 0) { throw 'Integrated child build failed.' }
    Get-FileHash -LiteralPath (Join-Path $fronteraBuild 'FronteraTunnelIntegratedChild.exe')
} finally {
    Pop-Location
}
