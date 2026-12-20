# One invocation builds once and runs the selected profiles in sequence.
# Only JSON rows on success output. Raw synthetic observations stay under -Out.
param(
    [Parameter(Mandatory)][string]$Traces,
    [Parameter(Mandatory)][string]$Version,
    [string]$Out = (Join-Path $env:TEMP 'frontera-line'),
    [string]$Sodium = 'D:\projects\_deps\libsodium-1.0.22\unpacked\libsodium',
    [string]$Browser = 'C:\Program Files\Google\Chrome\Application\chrome.exe',
    [ValidateSet('dec20','dec19','dec19-25','dec19-37.5','dec19-50')]
    [string[]]$Profiles = @('dec20','dec19','dec19-25','dec19-37.5','dec19-50'),
    [ValidateRange(0,600)][int]$Seconds = 0,
    [ValidateRange(-1,665000)][int]$OffsetMs = -1,
    [ValidateSet('normal','4/1')][string]$Rate = 'normal',
    [ValidateSet('split','up','down')][string]$Direction = 'split',
    [int]$Seed = 61,
    [ValidateSet('frontera_console_v2','frontera_console_v3')][string]$Payload = 'frontera_console_v2',
    [string]$ProfileModule,
    [string]$RtcDirectory, [string]$RtcInventorySha256,
    [switch]$CleanLine, [ValidateRange(0,599999)][int]$CutAtMs = 0,
    [ValidateRange(0,599999)][int]$RestoreAtMs = 0,
    [ValidateRange(0,592000)][int]$StopAtMs = 0,
    [switch]$HostPipe
)
$ErrorActionPreference = 'Stop'
$root = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\..\..'))
$Out = [IO.Path]::GetFullPath($Out)
if (($Out+'\').StartsWith($root+'\',[StringComparison]::OrdinalIgnoreCase)) {throw 'Select an output directory outside the checkout.'}
$Traces = (Resolve-Path -LiteralPath $Traces).Path
$Browser = (Resolve-Path -LiteralPath $Browser).Path
$process = Get-Process -Id $PID
$priority = $process.PriorityClass
$mutex = [Threading.Mutex]::new($false,'Local\FronteraConsoleLineTest')
$owned = $false
$names = 'TEMP','TMP','GOCACHE','GOMAXPROCS','FRONTERA_INTEROP_HOST','FRONTERA_INTEROP_PAGE',
    'FRONTERA_INTEROP_BROWSER','FRONTERA_LINE_PLAN','FRONTERA_LINE_RECORD'
$prior = @{}
foreach ($name in $names) { $prior[$name] = [Environment]::GetEnvironmentVariable($name) }
try {
    try { $owned = $mutex.WaitOne(0) } catch [Threading.AbandonedMutexException] { $owned = $true }
    if (!$owned) {throw 'Another line run is active.'}
    $process.PriorityClass = 'BelowNormal'
    New-Item -ItemType Directory -Force -Path $Out | Out-Null
    $env:TEMP = $env:TMP = $Out
    $env:GOMAXPROCS = '2'
    $env:GOCACHE = Join-Path $Out 'go-cache'
    $page = Join-Path $Out 'page.js'
    $revision = git -C $root rev-parse HEAD
    if ($LASTEXITCODE) {throw 'Cannot identify the tested checkout.'}
    $flags = @()
    if ($HostPipe) {$flags += '--pipe'}
    if ($OffsetMs -ge 0) {$flags += @('--offset', $OffsetMs)}
    if ([IO.Path]::GetFileName($Browser) -eq 'chrome-headless-shell.exe') {
        $flags += '--single'
        $label = (& $Browser '--version' | Out-String).Trim()
    } else {
        $label = (Get-Item -LiteralPath $Browser).VersionInfo.ProductName + ' ' + (Get-Item -LiteralPath $Browser).VersionInfo.ProductVersion
    }
    $rtc = @{}
    if ($RtcDirectory -or $RtcInventorySha256) {
        if (!$RtcDirectory -or !$RtcInventorySha256 -or $Payload -ne 'frontera_console_v3' -or $ProfileModule) {
            throw 'Select v3 and the pinned RTC kit only. The loopback test supplies its own profile.'
        }
        $rtc = @{RtcDirectory=(Resolve-Path -LiteralPath $RtcDirectory).Path; RtcInventorySha256=$RtcInventorySha256}
        $ProfileModule = Join-Path $root 'web\tests\console-udp-profile.ts'
        $flags += @('--mode','datagram')
    }
    if ($CleanLine) {$flags += '--clean-line'}
    if ($CutAtMs) {$flags += @('--cut-at',$CutAtMs)}
    if ($RestoreAtMs) {$flags += @('--restore-at',$RestoreAtMs)}
    if ($StopAtMs) {$flags += @('--stop-at',$StopAtMs)}
    $provider = '--define:qualifiedFronteraProfile=undefined'
    if ($Payload -eq 'frontera_console_v3' -and $ProfileModule) {
        $provider = '--inject:' + (Resolve-Path -LiteralPath $ProfileModule).Path
    }
    & (Join-Path $root 'web\node_modules\.bin\esbuild.cmd') (Join-Path $root 'web\tests\console-line-page.ts') --bundle --platform=browser --target=es2022 $provider "--outfile=$page"
    if ($LASTEXITCODE) {throw 'Build the test page with the locked web dependencies.'}
    & (Join-Path $PSScriptRoot 'run-interop.ps1') -Out $Out -Sodium $Sodium -Page $page -Browser $Browser -BuildOnly @rtc |
        ForEach-Object { [Console]::Error.WriteLine($_) }
    $env:FRONTERA_INTEROP_HOST = Join-Path $Out 'interop_host.exe'
    $env:FRONTERA_INTEROP_PAGE = $page
    $env:FRONTERA_INTEROP_BROWSER = $Browser
    foreach ($profile in $Profiles) {
        $duration = if ($Seconds) {$Seconds} elseif ($profile -eq 'dec20') {243} else {128}
        $stem = Join-Path $Out ($profile + '-' + [Guid]::NewGuid().ToString('N'))
        $env:FRONTERA_LINE_PLAN = "$stem.plan.json"
        $env:FRONTERA_LINE_RECORD = "$stem.record.json"
        & python (Join-Path $PSScriptRoot 'line_plan.py') $Traces $profile $duration $env:FRONTERA_LINE_PLAN --payload $Payload --direction $Direction --seed $Seed --rate $Rate @flags
        if ($LASTEXITCODE) {throw 'Invalid test schedule.'}
        & (Join-Path $Out 'console_browser_test.exe') '-test.run=^TestConsoleBrowser$' '-test.v' '-test.timeout=12m' |
            ForEach-Object { [Console]::Error.WriteLine($_) }
        if ($LASTEXITCODE -or !(Test-Path -LiteralPath $env:FRONTERA_LINE_RECORD)) {throw "Incomplete $profile run."}
        & python (Join-Path $PSScriptRoot 'line_count.py') $env:FRONTERA_LINE_PLAN $env:FRONTERA_LINE_RECORD $Version $revision $label
        if ($LASTEXITCODE) {throw "$profile did not qualify. Inspect the observation and the Stop results."}
    }
} finally {
    foreach ($name in $names) { [Environment]::SetEnvironmentVariable($name,$prior[$name]) }
    if ($owned) { $mutex.ReleaseMutex() }
    $mutex.Dispose()
    $process.PriorityClass = $priority
}
