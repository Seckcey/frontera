[CmdletBinding()]
param(
    [Parameter(Mandatory)] [string] $BuildDirectory,
    [string] $VisualStudioPath = 'C:\Program Files (x86)\Microsoft Visual Studio\18\BuildTools'
)

$ErrorActionPreference = 'Stop'
$fronteraBuild = [IO.Path]::GetFullPath($BuildDirectory).TrimEnd('\')
$fronteraLocal = [IO.Path]::GetFullPath($env:LOCALAPPDATA).TrimEnd('\') + '\'
if (!$fronteraBuild.StartsWith($fronteraLocal, [StringComparison]::OrdinalIgnoreCase) -or
    (Test-Path -LiteralPath $fronteraBuild)) {
    throw 'The fixture build output must be a new directory under LOCALAPPDATA.'
}
for ($fronteraPart = [IO.DirectoryInfo]::new($fronteraBuild); $fronteraPart; $fronteraPart = $fronteraPart.Parent) {
    if ($fronteraPart.Exists -and ($fronteraPart.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw 'The fixture build output must have ordinary parent directories.'
    }
}
$fronteraDevShell = Join-Path $VisualStudioPath 'Common7\Tools\Launch-VsDevShell.ps1'
if (!(Test-Path -LiteralPath $fronteraDevShell -PathType Leaf)) { throw 'MSVC Build Tools are required.' }
& $fronteraDevShell -Arch amd64 -HostArch amd64 -SkipAutomaticLocation
New-Item -ItemType Directory -Path $fronteraBuild | Out-Null
Push-Location -LiteralPath $fronteraBuild
try {
    $fronteraFlags = @('/nologo', '/std:c++20', '/W4', '/WX', '/EHsc', '/O2', '/MT', '/utf-8',
        '/DUNICODE', '/D_UNICODE', '/D_WIN32_WINNT=0x0A00', '/DWINVER=0x0A00')
    & cl.exe @fronteraFlags "/d1trimfile:$PSScriptRoot" (Join-Path $PSScriptRoot 'tunnel_pipe_smoke.cpp') '/FeFronteraTunnelPipeChild.exe' `
        /link /Brepro /INCREMENTAL:NO /SUBSYSTEM:CONSOLE user32.lib
    if ($LASTEXITCODE -ne 0) { throw 'Private pipe child build failed.' }
    Get-FileHash -LiteralPath (Join-Path $fronteraBuild 'FronteraTunnelPipeChild.exe')
} finally {
    Pop-Location
}
