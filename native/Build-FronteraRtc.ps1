#Requires -Version 5.1
# Offline build. Supply the two local Git checkouts, including the three
# submodule objects, and an unused private output path. Never fetch on demand.
[CmdletBinding()]
param([Parameter(Mandatory)][string]$DataChannelSource,
      [Parameter(Mandatory)][string]$OpenSslSource,
      [Parameter(Mandatory)][string]$OutputDirectory)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
[Diagnostics.Process]::GetCurrentProcess().PriorityClass = 'Idle'
$env:GIT_NO_LAZY_FETCH = '1'
$env:GIT_NO_REPLACE_OBJECTS = '1'
$rtc = 'af4d275e6a61ba3da7ed83dec8d2edb63f51a2bc'
$ssl = '938b2b47eb2a7c2d12fd0f23aa14b560249883ca'
$toolset = '14.52.37025'
if ($env:VSCMD_ARG_TGT_ARCH -ne 'x64' -or $env:VCToolsVersion -ne $toolset) { throw 'Use the pinned x64 MSVC developer environment.' }
foreach ($tool in 'git','tar.exe','perl','cl.exe','nmake.exe','cmake.exe','dumpbin.exe') { $null = Get-Command $tool -CommandType Application -ErrorAction Stop }
function Invoke-RtcTool([string]$Tool, [string[]]$Arguments) {
    & $Tool @Arguments | Out-Host
    if ($LASTEXITCODE -ne 0) { throw "$Tool failed with $LASTEXITCODE." }
}
function Get-RtcDigest([string]$Path) { (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant() }
$DataChannelSource = (Resolve-Path -LiteralPath $DataChannelSource).Path
$OpenSslSource = (Resolve-Path -LiteralPath $OpenSslSource).Path
$out = [IO.Path]::GetFullPath($OutputDirectory)
if (Test-Path -LiteralPath $out) { throw 'Supply a new empty output location.' }
foreach ($base in $DataChannelSource,$OpenSslSource,(Split-Path -Parent $PSScriptRoot)) {
    if ($out.StartsWith($base.TrimEnd('\') + '\',[StringComparison]::OrdinalIgnoreCase)) { throw 'Build outside source trees.' }
}
$prefix = "$out\openssl"
$dist = "$out\kit"
$null = New-Item -ItemType Directory -Path $out,"$dist\include\rtc","$dist\lib"
$inventory = [ordered]@{}
$notices = [Text.StringBuilder]::new()
$null = $notices.AppendLine('Frontera Peer | libdatachannel 0.25.0 | OpenSSL 3.5.10 | x64 /MT')
$null = $notices.AppendLine('Unmodified source for each component is available at the exact revision linked below. The respective upstream licenses continue to apply.')
function Export-RtcRevision($Name,$Source,$Ref,$Destination,$Project) {
    $head = & git -C $Source rev-parse --verify HEAD
    if ($LASTEXITCODE -or $Ref -cnotmatch '^[0-9a-f]{40}$' -or $head -cne $Ref) { throw "Wrong $Name checkout." }
    $archive = "$out\$Name.tar"
    Invoke-RtcTool 'git' @('-C',$Source,'archive','--format=tar',"--output=$archive",$Ref)
    $null = New-Item -ItemType Directory -Force -Path $Destination
    Invoke-RtcTool 'tar.exe' @('-xf',$archive,'-C',$Destination)
    $url = "https://github.com/$Project/tree/$Ref"
    $inventory[$Name] = [ordered]@{revision=$Ref; source=$url; archive_sha256=Get-RtcDigest $archive}
    $null = $notices.AppendLine().AppendLine("$Name $url")
    $licenses = @(Get-ChildItem -LiteralPath $Destination -File | Where-Object { $_.Name -match '^(LICEN[CS]E|COPYING|NOTICE)(\..*)?$' } | Sort-Object Name)
    if (!($licenses | Where-Object { $_.Name -match '^(LICEN[CS]E|COPYING)' })) { throw "Review upstream license for $Name." }
    foreach ($license in $licenses) { $null = $notices.AppendLine([IO.File]::ReadAllText($license.FullName)) }
}
Export-RtcRevision 'libdatachannel' $DataChannelSource $rtc "$out\rtc" 'paullouisageneau/libdatachannel'
Export-RtcRevision 'openssl' $OpenSslSource $ssl "$out\ssl" 'openssl/openssl'
# The pinned parent tree, never a moving branch or an ambient system package, selects each dependency.
$deps = [ordered]@{libjuice='paullouisageneau/libjuice'; usrsctp='sctplab/usrsctp'; plog='SergiusTheBest/plog'}
foreach ($name in $deps.Keys) {
    $link = & git -C $DataChannelSource ls-tree $rtc -- "deps/$name"
    if ($LASTEXITCODE -or $link -cnotmatch "^160000 commit ([0-9a-f]{40})\s+deps/$name$") { throw "Missing pinned gitlink for $name." }
    Export-RtcRevision $name "$DataChannelSource\deps\$name" $Matches[1] "$out\rtc\deps\$name" $deps[$name]
}
Push-Location -LiteralPath "$out\ssl"
try {
    Invoke-RtcTool 'perl' @('Configure','VC-WIN64A','no-shared','no-asm','no-module','no-tests','no-autoload-config',"--prefix=$prefix",'--libdir=lib')
    Invoke-RtcTool 'nmake.exe' @('/NOLOGO','build_sw')
    Invoke-RtcTool 'nmake.exe' @('/NOLOGO','install_sw')
} finally { Pop-Location }
$choices = @('-S',"$out\rtc",'-B',"$out\build",'-G','NMake Makefiles',
    '-DCMAKE_BUILD_TYPE=Release','-DCMAKE_POLICY_DEFAULT_CMP0091=NEW','-DCMAKE_MSVC_RUNTIME_LIBRARY=MultiThreaded',
    '-DCMAKE_POLICY_VERSION_MINIMUM=3.10','-DFETCHCONTENT_FULLY_DISCONNECTED=ON','-DBUILD_SHARED_LIBS=OFF','-DBUILD_SHARED_DEPS_LIBS=OFF',
    '-DNO_MEDIA=ON','-DNO_WEBSOCKET=ON','-DNO_TESTS=ON','-DNO_EXAMPLES=ON','-DNO_SERVER=ON','-DUSE_NICE=OFF',
    '-DUSE_SYSTEM_JUICE=OFF','-DUSE_SYSTEM_USRSCTP=OFF','-DUSE_SYSTEM_PLOG=OFF','-DUSE_MBEDTLS=OFF','-DUSE_GNUTLS=OFF',
    '-DOPENSSL_USE_STATIC_LIBS=ON','-DOPENSSL_MSVC_STATIC_RT=ON',"-DOPENSSL_ROOT_DIR=$prefix",
    "-DOPENSSL_INCLUDE_DIR=$prefix\include","-DOPENSSL_SSL_LIBRARY=$prefix\lib\libssl.lib","-DOPENSSL_CRYPTO_LIBRARY=$prefix\lib\libcrypto.lib")
Invoke-RtcTool 'cmake.exe' $choices
Invoke-RtcTool 'cmake.exe' @('--build',"$out\build",'--target','datachannel-static','--parallel','1')
foreach ($header in 'rtc.h','version.h') {
    Copy-Item -LiteralPath "$out\rtc\include\rtc\$header" -Destination "$dist\include\rtc"
}
foreach ($library in 'datachannel-static','usrsctp','juice','libssl','libcrypto') {
    $root = if ($library -like 'lib*') { "$prefix\lib" } else { "$out\build" }
    $pattern = if ($library -eq 'juice') { '^(lib)?juice(-static)?\.lib$' } else { "^$library\.lib$" }
    $matchesFound = @(Get-ChildItem -LiteralPath $root -File -Recurse | Where-Object { $_.Name -match $pattern })
    if ($matchesFound.Count -ne 1) { throw "Expected a single static library for $library." }
    $file = "$dist\lib\$library.lib"
    Copy-Item -LiteralPath $matchesFound[0].FullName -Destination $file
    $headers = & dumpbin.exe /nologo /headers $file | Select-String 'machine \('
    if ($LASTEXITCODE -or !$headers -or ($headers -notmatch '8664 machine \(x64\)')) { throw "$library is not exclusively x64." }
    $crt = (& dumpbin.exe /nologo /directives $file | Select-String 'DEFAULTLIB|RuntimeLibrary') -join ' '
    if ($LASTEXITCODE -or $crt -match 'MSVCRT|LIBCMTD|MD_Dynamic|/DEFAULTLIB:"?MSVCP') { throw "Check /MT on $library." }
    if ($library -in 'libssl','libcrypto') {
        # OpenSSL compiles its static libraries with /Zl, so they name no runtime at all. With /MD they would import it from a DLL.
        $imports = @(& dumpbin.exe /nologo /symbols $file | Select-String 'UNDEF.*\b__imp_(malloc|free|realloc|memcpy|strlen|abort|fopen|_errno|__stdio_common_\w+)\b')
        if ($LASTEXITCODE -or $crt -or $imports.Count) { throw "Check /MT on $library." }
    } elseif ($crt -notmatch 'LIBCMT|MT_Static') { throw "Check /MT on $library." }
}
[IO.File]::WriteAllText("$dist\Frontera-RTC-NOTICES.txt",$notices.ToString(),[Text.UTF8Encoding]::new($false))
$files = [ordered]@{}
foreach ($file in (Get-ChildItem -LiteralPath $dist -File -Recurse | Sort-Object FullName)) {
    $files[$file.FullName.Substring($dist.Length+1).Replace('\','/')] = Get-RtcDigest $file.FullName
}
$info = [ordered]@{profile='FC03-data-only-v1'; toolset=$toolset; arch='x64'; crt='MT'; sources=$inventory; files=$files;
    cmake=(& cmake.exe --version | Select-Object -First 1); recipe_sha256=Get-RtcDigest $PSCommandPath}
[IO.File]::WriteAllText("$dist\rtc-inventory.json",($info | ConvertTo-Json -Depth 6),[Text.UTF8Encoding]::new($false))
[pscustomobject]@{Directory=$dist; InventorySha256=Get-RtcDigest "$dist\rtc-inventory.json"}
