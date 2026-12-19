# Runs the isolated peer fixture on the test machine, as SYSTEM. Registers two temporary services and removes them.
#   -Step Install    copies the binaries from -Source and registers the services
#   -Step Run        suite, then the two ways of losing the owner
#   -Step ArmBoot    the owner starts by itself at the next restart
#   -Step ReadBoot   prints the restart result
#   -Step Remove     removes everything, also after a failed run
param([Parameter(Mandatory)][ValidateSet('Install', 'Run', 'ArmBoot', 'ReadBoot', 'Remove')][string]$Step,
    [string]$Source, [Parameter(Mandatory)][string]$ExpectedComputer)
$ErrorActionPreference = 'Stop'
if ($env:COMPUTERNAME -ne $ExpectedComputer) { throw "Wrong computer: $env:COMPUTERNAME" }
if ([Security.Principal.WindowsIdentity]::GetCurrent().User.Value -ne 'S-1-5-18') { throw 'Run as SYSTEM.' }

$folder = Join-Path $env:ProgramFiles 'FronteraPeerFixture'
$results = Join-Path $folder 'results'
$peer = 'FronteraPeerFixture'
$owner = 'FronteraPeerFixtureOwner'

function Invoke-Sc { & "$env:SystemRoot\System32\sc.exe" @args | Out-Null; if ($LASTEXITCODE -ne 0) { throw "sc $($args[0]) failed: $LASTEXITCODE" } }
function Wait-Until([scriptblock]$Condition, [int]$Seconds) {
    $until = [DateTime]::UtcNow.AddSeconds($Seconds)
    while (-not (& $Condition)) { if ([DateTime]::UtcNow -gt $until) { return $false }; Start-Sleep -Milliseconds 100 }
    return $true
}
function Start-Plan([string]$Plan) {
    Remove-Item (Join-Path $results "$Plan.txt") -ErrorAction SilentlyContinue
    (Get-Service $owner).Start(@($Plan))
}

switch ($Step) {
    'Install' {
        if (Get-Service $peer, $owner -ErrorAction SilentlyContinue) { throw 'The fixture is already registered. Remove it first.' }
        New-Item -ItemType Directory -Force $folder | Out-Null
        Copy-Item (Join-Path $Source 'peer_fixture.exe'), (Join-Path $Source 'FronteraPeerFixtureOwner.exe'), (Join-Path $Source 'pin.txt') $folder
        $pin = (Get-Content (Join-Path $folder 'pin.txt') -Raw).Trim()
        if ((Get-FileHash (Join-Path $folder 'peer_fixture.exe')).Hash -ne $pin) { throw 'The peer is not the reviewed build.' }
        Invoke-Sc create $peer binPath= "`"$folder\peer_fixture.exe`"" type= own start= demand obj= 'NT AUTHORITY\LocalService'
        Invoke-Sc sidtype $peer restricted
        Invoke-Sc create $owner binPath= "`"$folder\FronteraPeerFixtureOwner.exe`"" type= own start= demand obj= LocalSystem
        'installed'
    }
    'Run' {
        Start-Plan 'suite'
        if (-not (Wait-Until { (Get-Service $owner).Status -eq 'Stopped' } 180)) { 'suite FAIL did not finish' }
        Get-Content (Join-Path $results 'suite.txt')
        foreach ($plan in 'hold', 'hold-nojob') {
            Start-Plan $plan
            $file = Join-Path $results "$plan.txt"
            if (-not (Wait-Until { (Test-Path $file) -and (Get-Content $file -Raw) -match 'holding owner=\d+ peer=\d+' } 15)) { "$plan FAIL never Ready"; continue }
            $null = (Get-Content $file -Raw) -match 'owner=(\d+) peer=(\d+)'
            $ownerId = [int]$Matches[1]; $peerId = [int]$Matches[2]
            $clock = [Diagnostics.Stopwatch]::StartNew()
            Stop-Process -Id $ownerId -Force
            $gone = Wait-Until { -not (Get-Process -Id $peerId -ErrorAction SilentlyContinue) } 10
            "owner-killed-$plan $(if ($gone) { 'pass' } else { 'FAIL' }) peer gone after ms=$($clock.ElapsedMilliseconds)"
            $null = Wait-Until { (Get-Service $owner).Status -eq 'Stopped' -and (Get-Service $peer).Status -eq 'Stopped' } 10
        }
        "processes-left $(if (Get-Process peer_fixture, FronteraPeerFixtureOwner -ErrorAction SilentlyContinue) { 'FAIL' } else { 'pass' })"
    }
    'ArmBoot' {
        Remove-Item (Join-Path $results 'boot.txt') -ErrorAction SilentlyContinue
        Invoke-Sc config $owner binPath= "`"$folder\FronteraPeerFixtureOwner.exe`" boot" start= auto
        'armed'
    }
    'ReadBoot' {
        $file = Join-Path $results 'boot.txt'
        if (-not (Wait-Until { (Test-Path $file) -and (Get-Content $file -Tail 1) -eq 'end' } 90)) { throw 'No restart result.' }
        "booted $((Get-CimInstance Win32_OperatingSystem).LastBootUpTime.ToUniversalTime().ToString('u'))"
        Get-Content $file
    }
    'Remove' {
        foreach ($name in $owner, $peer) {
            $service = Get-Service $name -ErrorAction SilentlyContinue
            if (-not $service) { continue }
            if ($service.Status -ne 'Stopped') { Stop-Service $name -Force -ErrorAction SilentlyContinue }
            Invoke-Sc delete $name
        }
        Get-Process peer_fixture, FronteraPeerFixtureOwner -ErrorAction SilentlyContinue | Stop-Process -Force
        if (Test-Path $folder) { $null = Wait-Until { try { Remove-Item $folder -Recurse -Force -ErrorAction Stop; $true } catch { $false } } 15 }
        "removed $(if ((Test-Path $folder) -or (Get-Service $peer, $owner -ErrorAction SilentlyContinue)) { 'FAIL' } else { 'pass' })"
    }
}
