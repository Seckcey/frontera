#Requires -Version 5.1
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$FirstBuildDirectory,
    [Parameter(Mandatory)][string]$SecondBuildDirectory
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Get-BuildOutputDirectory([string]$Path) {
    if ($Path -notmatch '\A[A-Za-z]:[\\/]' -or $Path.Substring(2).Contains(':')) {
        throw 'Use absolute build output paths on fixed local drives.'
    }
    $full = [IO.Path]::GetFullPath($Path)
    $drive = [IO.DriveInfo]::new([IO.Path]::GetPathRoot($full))
    if ($drive.DriveType -ne [IO.DriveType]::Fixed) {
        throw 'Use absolute build output paths on fixed local drives.'
    }
    $directory = Get-Item -LiteralPath $full -Force -ErrorAction SilentlyContinue
    if (!$directory -or !$directory.PSIsContainer) {
        throw 'Each build output must have its own directory and ui subdirectory.'
    }
    for ($ancestor = $directory; $null -ne $ancestor; $ancestor = $ancestor.Parent) {
        if ($ancestor.Attributes -band [IO.FileAttributes]::ReparsePoint) {
            throw 'Build output paths must not traverse reparse points.'
        }
    }
    return $directory.FullName
}

function Get-BuildPayloadHash([string]$Directory, [string]$Member) {
    $file = Get-Item -LiteralPath (Join-Path $Directory $Member) -Force -ErrorAction SilentlyContinue
    if (!$file -or $file.PSIsContainer -or ($file.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
        $file.LinkType -eq 'HardLink' -or $file.Length -le 0) {
        throw "Both build outputs must contain an ordinary nonempty $Member file."
    }
    $stream = [IO.File]::Open($file.FullName, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read)
    try {
        [Frontera.Packaging.NativeReview]::RequireLocalFileIdentity($stream, $file.FullName)
        return (Get-FileHash -InputStream $stream -Algorithm SHA256).Hash
    } finally {
        $stream.Dispose()
    }
}

$first = Get-BuildOutputDirectory $FirstBuildDirectory
$second = Get-BuildOutputDirectory $SecondBuildDirectory
if ($first.TrimEnd('\') -ieq $second.TrimEnd('\')) {
    throw 'Choose two distinct build output directories.'
}
$null = Get-BuildOutputDirectory (Join-Path $first 'ui')
$null = Get-BuildOutputDirectory (Join-Path $second 'ui')
if (-not ('Frontera.Packaging.NativeReview' -as [type])) {
    Add-Type -Path (Join-Path $PSScriptRoot 'FronteraNativeReview.cs')
}

foreach ($member in @('Frontera.exe', 'ui/index.html', 'ui/main.js', 'ui/style.css')) {
    $left = Get-BuildPayloadHash $first $member
    $right = Get-BuildPayloadHash $second $member
    if ($left -cne $right) { throw "Build outputs differ for $member." }
}
Write-Output 'PASS all four Frontera package files match by SHA-256.'
