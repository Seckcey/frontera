#Requires -Version 5.1
# Checks what the signing kit accepts as the signed programs for the Windows screen. `ConsoleDirectory` is the folder `console` of a
# native build. Nothing is signed here, so the last step, a real signature, can only be shown to be refused.
param([Parameter(Mandatory)][string]$ConsoleDirectory)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (-not ('Frontera.Packaging.NativeReview' -as [type])) { Add-Type -Path (Join-Path $PSScriptRoot 'FronteraNativeReview.cs') }
. (Join-Path $PSScriptRoot 'FronteraConsoleSet.ps1')
$script:passed = 0
function Check([bool]$Good, [string]$Name) { if (!$Good) { throw "Console set: $Name" }; $script:passed++ }
function Refuse([string]$Pattern, [string]$Name, [scriptblock]$Operation) {
    $message = ''
    try { $null = & $Operation } catch { $message = $_.Exception.GetBaseException().Message }
    Check ($message -match $Pattern) "$Name ($message)"
}
function Get-Digest([string]$Path) { return (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant() }
# The shape of a signed file with a worthless signature.
function Write-Trailer([string]$From, [string]$To) {
    $bytes = [IO.File]::ReadAllBytes($From)
    $start = ($bytes.Length + 7) -band -8
    $result = New-Object byte[] ($start + 16)
    $bytes.CopyTo($result, 0)
    $directory = [BitConverter]::ToInt32($bytes, 0x3c) + 24 + 112 + 32
    [BitConverter]::GetBytes([uint32]$start).CopyTo($result, $directory)
    [BitConverter]::GetBytes([uint32]16).CopyTo($result, $directory + 4)
    [BitConverter]::GetBytes([uint32]16).CopyTo($result, $start)
    [BitConverter]::GetBytes([uint16]0x0200).CopyTo($result, $start + 4)
    [BitConverter]::GetBytes([uint16]0x0002).CopyTo($result, $start + 6)
    [IO.File]::WriteAllBytes($To, $result)
}
$unsigned = (Resolve-Path -LiteralPath $ConsoleDirectory).Path
$root = Join-Path ([IO.Path]::GetTempPath()) ('frontera-console-set-' + [guid]::NewGuid().ToString('N'))
$signed = Join-Path $root 'signed'
$alone = Join-Path $root 'alone'
$null = New-Item -ItemType Directory -Path $signed, $alone
try {
    foreach ($name in 'Frontera.Peer.exe', 'Frontera.Console.exe') { Write-Trailer (Join-Path $unsigned $name) (Join-Path $signed $name) }
    Copy-Item -LiteralPath (Join-Path $unsigned 'Frontera-RTC-NOTICES.txt') -Destination $signed
    Copy-Item -LiteralPath (Join-Path $unsigned 'libsodium-LICENSE.txt') -Destination $signed
    $expected = { param($agent, $peer, $helper) "agent $agent peer $peer helper $helper" }
    $agent = 'a' * 64
    $pins = @{
        UnsignedPeer = Get-Digest "$unsigned\Frontera.Peer.exe"; UnsignedConsole = Get-Digest "$unsigned\Frontera.Console.exe"
        SignedPeer = Get-Digest "$signed\Frontera.Peer.exe"; SignedConsole = Get-Digest "$signed\Frontera.Console.exe"
    }
    $manifest = "$alone\frontera-console.json"
    [IO.File]::WriteAllText($manifest, (& $expected $agent $pins.SignedPeer $pins.SignedConsole))
    $null = New-FileCatalog -Path $alone -CatalogFilePath "$signed\frontera-console.cat" -CatalogVersion 2.0
    Copy-Item -LiteralPath $manifest -Destination $signed
    $pins.Manifest = Get-Digest $manifest
    $open = { param([hashtable]$with = $pins, [string]$of = $agent) Invoke-WithConsoleSet $unsigned $signed $with $of ('b' * 64) $expected { throw 'Never reached.' } }

    # Everything fits except the signature itself, which is the last thing to be asked.
    Refuse 'Offline Authenticode verification failed' 'a worthless signature is refused' { & $open }
    foreach ($name in @($pins.Keys)) {
        $bad = $pins.Clone(); $bad[$name] = '0' * 64
        Refuse 'approved digest' "another digest for $name is refused" { & $open $bad }
        $bad = $pins.Clone(); $bad.Remove($name)
        Refuse 'five approved' "a missing digest for $name is refused" { & $open $bad }
    }
    Refuse 'does not name this signed Agent' 'the manifest of another Agent is refused' { & $open $pins ('c' * 64) }

    $extra = "$signed\other.dll"
    [IO.File]::WriteAllText($extra, 'x')
    Refuse 'exactly the two programs' 'another file in the folder is refused' { & $open }
    Remove-Item -LiteralPath $extra

    # A program that is not the reviewed one, with an approved digest that somebody took from the wrong file.
    $peer = [IO.File]::ReadAllBytes("$signed\Frontera.Peer.exe")
    $peer[0x2000] = $peer[0x2000] -bxor 1
    [IO.File]::WriteAllBytes("$signed\Frontera.Peer.exe", $peer)
    $bad = $pins.Clone(); $bad.SignedPeer = Get-Digest "$signed\Frontera.Peer.exe"
    Refuse 'differs outside the allowed signing fields' 'a changed program is refused' { & $open $bad }

    $held = @(foreach ($file in "$unsigned\Frontera.Peer.exe", "$unsigned\Frontera.Console.exe") { [IO.File]::Open($file, 'Open', 'Read', 'Read') })
    try {
        Refuse 'Frontera media peer' 'the helper cannot pass for the peer' { [Frontera.Packaging.NativeReview]::RequirePeerSigningOnlyChanges($held[1], $held[1]) }
        Refuse 'Windows GUI PE' 'the peer cannot pass for the helper' { [Frontera.Packaging.NativeReview]::RequireSigningOnlyChanges($held[0], $held[0]) }
    } finally { $held | ForEach-Object { $_.Dispose() } }

    $file = [IO.File]::Open($manifest, 'Open', 'Read', 'Read')
    try { Check (Test-ConsoleCatalog "$signed\frontera-console.cat" $file) 'the catalog vouches for its manifest' } finally { $file.Dispose() }
    [IO.File]::AppendAllText($manifest, ' ')
    $file = [IO.File]::Open($manifest, 'Open', 'Read', 'Read')
    try { Check (!(Test-ConsoleCatalog "$signed\frontera-console.cat" $file)) 'one more space and it does not' } finally { $file.Dispose() }
    # The kit can read the signature of a catalog at all, opened the way it opens every file: one from Windows gets as far as the
    # question who signed it.
    $inbox = Get-ChildItem -LiteralPath "$env:WINDIR\System32\CatRoot\{F750E6C3-38EE-11D1-85E5-00C04FC295EE}" -Filter '*.cat' | Select-Object -First 1
    Copy-Item -LiteralPath $inbox.FullName -Destination "$root\windows.cat"
    $file = Open-ConsoleFile $root 'windows.cat'
    try { Refuse 'publisher is not 8 West|offline verification' 'a catalog of another publisher is refused' { Get-ConsoleEvidence $file $root 'windows.cat' } }
    finally { $file.Dispose() }
} finally { Remove-Item -LiteralPath $root -Recurse -Force }
Write-Output "PASS $script:passed console set checks."
