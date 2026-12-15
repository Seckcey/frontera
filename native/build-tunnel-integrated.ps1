[CmdletBinding()]
param(
    [Parameter(Mandatory)] [string] $BuildDirectory,
    [Parameter(Mandatory)] [string] $HostBundle,
    [string] $VisualStudioPath = 'C:\Program Files (x86)\Microsoft Visual Studio\18\BuildTools',
    [switch] $FaultFixture
)

$ErrorActionPreference = 'Stop'
if ($FaultFixture) {
    $fronteraExpectedHash = '0A5C30833BFC1A8FD1A132469F5C798137F6584664A1553B9FB37BC06A5AA2A5'
    $fronteraBundleLength = 586572
    $fronteraBundleName = 'staff-tunnel-fault-host.js'
    $fronteraResources = @('tunnel_fault_bundle.rc')
    $fronteraChildName = 'FronteraTunnelFaultChild.exe'
} else {
    $fronteraExpectedHash = 'E808332E7160EBA4A8E318416686C5D9199C8012386C24D16A442731411E4B8F'
    $fronteraBundleLength = 584967
    $fronteraBundleName = 'staff-tunnel-host.js'
    $fronteraResources = @('tunnel_smoke_bundle.rc', 'tunnel_smoke_bundle.hpp')
    $fronteraChildName = 'FronteraTunnelIntegratedChild.exe'
}
$fronteraSource = Get-Item -LiteralPath $HostBundle
if ($fronteraSource.PSIsContainer -or ($fronteraSource.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
    $fronteraSource.Length -ne $fronteraBundleLength -or (Get-FileHash -LiteralPath $fronteraSource.FullName).Hash -cne $fronteraExpectedHash) {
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
    $fronteraStagedBundle = Join-Path $fronteraBuild $fronteraBundleName
    [IO.File]::Copy($fronteraSource.FullName, $fronteraStagedBundle)
    foreach ($fronteraResource in $fronteraResources) {
        [IO.File]::Copy((Join-Path $PSScriptRoot $fronteraResource), (Join-Path $fronteraBuild $fronteraResource))
    }
    $fronteraBundle = [IO.File]::Open($fronteraStagedBundle, 'Open', 'Read', 'Read')
    try {
        if ($fronteraBundle.Length -ne $fronteraBundleLength -or (Get-FileHash -InputStream $fronteraBundle).Hash -cne $fronteraExpectedHash) {
            throw 'The staging copy of the host bundle changed.'
        }
        & rc.exe /nologo /fo tunnel_integrated_bundle.res $fronteraResources[0]
        if ($LASTEXITCODE -ne 0) { throw 'Integrated child resource build failed.' }
    } finally {
        $fronteraBundle.Dispose()
    }

    $fronteraFlags = @('/nologo', '/std:c++20', '/W4', '/WX', '/EHsc', '/O2', '/MT', '/utf-8',
        '/DUNICODE', '/D_UNICODE', '/D_WIN32_WINNT=0x0A00', '/DWINVER=0x0A00')
    if ($FaultFixture) { $fronteraFlags += '/DFRONTERA_TUNNEL_FAULT_FIXTURE' }
    $fronteraHeaders = Join-Path $fronteraWebView 'include'
    $fronteraIntegratedSources = @('tunnel_integrated_child.cpp', 'tunnel_integrated_pipe.cpp', 'tunnel_smoke_profile.cpp', 'tunnel_web_surface.cpp') |
        ForEach-Object { Join-Path $PSScriptRoot $_ }
    & cl.exe @fronteraFlags "/d1trimfile:$PSScriptRoot" "/I$fronteraHeaders" @fronteraIntegratedSources "/Fe$fronteraChildName" `
        /link /Brepro /INCREMENTAL:NO /SUBSYSTEM:CONSOLE '.\tunnel_integrated_bundle.res' $fronteraLoader user32.lib ole32.lib `
        oleaut32.lib shlwapi.lib version.lib advapi32.lib bcrypt.lib crypt32.lib uuid.lib
    if ($LASTEXITCODE -ne 0) { throw 'Integrated child build failed.' }
    Get-FileHash -LiteralPath (Join-Path $fronteraBuild $fronteraChildName)
} finally {
    Pop-Location
}
