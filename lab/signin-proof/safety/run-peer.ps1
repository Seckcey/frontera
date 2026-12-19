# Runs the isolated peer fixture on the test machine, as SYSTEM. Registers two temporary services and removes them.
#   -Step Install    copies the reviewed binaries from -Source and registers the services
#   -Step Refusals   proves that a wrong build or a prepared folder is never registered. Run before Install.
#   -Step Run        suite, then the two ways of losing the owner
#   -Step ArmBoot    the owner starts by itself at the next restart
#   -Step ReadBoot   prints the restart result
#   -Step Screens    real helpers on the secure screen that is there now, then the loss of their owner
#   -Step Watch      starts following the screen while somebody changes it; -Step WatchEnd stops that and prints the result
#   -Step Remove     removes everything, also after a failed run
param([Parameter(Mandatory)][ValidateSet('Refusals', 'Install', 'Run', 'ArmBoot', 'ReadBoot', 'Screens', 'Watch', 'WatchEnd', 'Remove')][string]$Step,
    [string]$Source, [string]$PeerHash, [string]$OwnerHash, [string]$HelperHash, [string]$ViewerHash, [Parameter(Mandatory)][string]$ExpectedComputer)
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
function Assert-Hash([string]$File, [string]$Expected) {
    if ($Expected -notmatch '^[0-9A-Fa-f]{64}$' -or (Get-FileHash -LiteralPath $File -Algorithm SHA256).Hash -ne $Expected) { throw "Not the reviewed build: $(Split-Path $File -Leaf)" }
}
function Install-Fixture([string]$PeerBuild, [string]$OwnerBuild) {
    if (Get-Service $peer, $owner -ErrorAction SilentlyContinue) { throw 'The fixture is already registered. Remove it first.' }
    if (Test-Path -LiteralPath $folder) { throw 'The fixture folder already exists. Remove it first.' }
    for ($at = Get-Item -LiteralPath $env:ProgramFiles; $at; $at = $at.Parent) { if ($at.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Program Files is redirected.' } }
    Assert-Hash (Join-Path $Source 'peer_fixture.exe') $PeerBuild
    Assert-Hash (Join-Path $Source 'FronteraPeerFixtureOwner.exe') $OwnerBuild
    try {
        New-Item -ItemType Directory $folder | Out-Null
        Copy-Item (Join-Path $Source 'peer_fixture.exe'), (Join-Path $Source 'FronteraPeerFixtureOwner.exe') $folder
        [IO.File]::WriteAllText((Join-Path $folder 'pin.txt'), $PeerBuild)
        if ($HelperHash) {
            foreach ($tool in @('helper_fixture.exe', $HelperHash), @('viewer_fixture.exe', $ViewerHash)) {
                Copy-Item (Join-Path $Source $tool[0]) $folder
                Assert-Hash (Join-Path $folder $tool[0]) $tool[1]
            }
            [IO.File]::WriteAllText((Join-Path $folder 'helper-pin.txt'), $HelperHash)
        }
        New-Item -ItemType Directory $results | Out-Null
        # Check the copies that will run, in the folder they will run from.
        Assert-Hash (Join-Path $folder 'peer_fixture.exe') $PeerBuild
        Assert-Hash (Join-Path $folder 'FronteraPeerFixtureOwner.exe') $OwnerBuild
        $trusted = 'S-1-5-18', 'S-1-5-32-544', 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464'
        foreach ($item in @(Get-Item -LiteralPath $folder) + @(Get-ChildItem -LiteralPath $folder)) {
            if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'The fixture folder is redirected.' }
            $acl = Get-Acl -LiteralPath $item.FullName
            $writers = $acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier]) | Where-Object {
                $_.AccessControlType -eq 'Allow' -and -not ($_.PropagationFlags -band 2) -and ([int64]$_.FileSystemRights -band 0x500D0156) -and $trusted -notcontains $_.IdentityReference.Value }
            if ($writers -or $trusted -notcontains $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value) { throw "Others can change $($item.Name)." }
        }
        Set-FixtureService $peer "`"$folder\peer_fixture.exe`"" 'NT AUTHORITY\LocalService'
        Invoke-Sc sidtype $peer restricted
        Set-FixtureService $owner "`"$folder\FronteraPeerFixtureOwner.exe`"" 'LocalSystem'
    } catch { Remove-Fixture | Out-Null; throw }
}
function Set-FixtureService([string]$Name, [string]$Path, [string]$Account) {
    $made = Invoke-CimMethod Win32_Service -MethodName Create -Arguments @{ Name = $Name; DisplayName = $Name; PathName = $Path; ServiceType = [byte]16; ErrorControl = [byte]0; StartMode = 'Manual'; DesktopInteract = $false; StartName = $Account; StartPassword = $(if ($Account -eq 'LocalSystem') { $null } else { '' }) }
    if ($made.ReturnValue -ne 0) { throw "$Name was not registered: $($made.ReturnValue)" }
    if ((Get-CimInstance Win32_Service -Filter "Name='$Name'").PathName -cne $Path) { throw "$Name has the wrong path." }
}
function Remove-Fixture {
    foreach ($name in $owner, $peer) {
        $service = Get-Service $name -ErrorAction SilentlyContinue
        if (-not $service) { continue }
        if ($service.Status -ne 'Stopped') { Stop-Service $name -Force -ErrorAction SilentlyContinue }
        Invoke-Sc delete $name
    }
    Get-Process peer_fixture, FronteraPeerFixtureOwner, helper_fixture, viewer_fixture -ErrorAction SilentlyContinue | Stop-Process -Force
    if (Test-Path $folder) { $null = Wait-Until { try { Remove-Item $folder -Recurse -Force -ErrorAction Stop; $true } catch { $false } } 15 }
    "removed $(if ((Test-Path $folder) -or (Get-Service $peer, $owner -ErrorAction SilentlyContinue)) { 'FAIL' } else { 'pass' })"
}
function Test-Refusal([string]$Name, [scriptblock]$Try, [string]$Because) {
    $said = ''
    try { & $Try } catch { $said = "$_" }
    "$Name $(if ($said -like $Because -and -not (Get-Service $peer, $owner -ErrorAction SilentlyContinue)) { 'pass' } else { 'FAIL' }) $said"
}
function Start-Plan([string]$Plan) {
    Remove-Item (Join-Path $results "$Plan.txt") -ErrorAction SilentlyContinue
    (Get-Service $owner).Start(@($Plan))
}

switch ($Step) {
    'Refusals' {
        $wrong = '0' * 64
        Test-Refusal 'wrong-owner-build-refused' { Install-Fixture $PeerHash $wrong } 'Not the reviewed build: FronteraPeerFixtureOwner.exe'
        Test-Refusal 'wrong-peer-build-refused' { Install-Fixture $wrong $OwnerHash } 'Not the reviewed build: peer_fixture.exe'
        New-Item -ItemType Directory $folder | Out-Null
        Test-Refusal 'prepared-folder-refused' { Install-Fixture $PeerHash $OwnerHash } 'The fixture folder already exists*'
        Remove-Item $folder
        New-Item -ItemType Junction $folder -Target $env:PUBLIC | Out-Null
        Test-Refusal 'redirected-folder-refused' { Install-Fixture $PeerHash $OwnerHash } 'The fixture folder already exists*'
        [IO.Directory]::Delete($folder)
    }
    'Install' { Install-Fixture $PeerHash $OwnerHash; 'installed' }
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
        $boot = (Get-CimInstance Win32_OperatingSystem).LastBootUpTime.ToUniversalTime().Ticks
        [IO.File]::WriteAllText((Join-Path $results 'armed.txt'), "$([guid]::NewGuid().ToString('N')) $boot")
        $changed = Invoke-CimMethod (Get-CimInstance Win32_Service -Filter "Name='$owner'") -MethodName Change -Arguments @{ PathName = "`"$folder\FronteraPeerFixtureOwner.exe`" boot"; StartMode = 'Automatic' }
        $now = Get-CimInstance Win32_Service -Filter "Name='$owner'"
        if ($changed.ReturnValue -ne 0 -or $now.StartMode -ne 'Auto' -or $now.PathName -notlike '*" boot') { throw "Not armed: $($changed.ReturnValue)" }
        'armed'
    }
    'ReadBoot' {
        $file = Join-Path $results 'boot.txt'
        if (-not (Wait-Until { (Test-Path $file) -and (Get-Content $file -Tail 1) -eq 'end' } 90)) { throw 'No restart result.' }
        $armed = [IO.File]::ReadAllText((Join-Path $results 'armed.txt')).Trim()
        $boot = (Get-CimInstance Win32_OperatingSystem).LastBootUpTime.ToUniversalTime()
        "fresh-restart $(if ((Get-Content $file -TotalCount 1) -ceq "run $armed" -and [math]::Abs($boot.Ticks - [long]$armed.Split(' ')[1]) -gt 300000000) { 'pass' } else { 'FAIL' }) booted $($boot.ToString('u'))"
        Get-Content $file | Select-Object -Skip 1
        "peer-service-exit-code $((Get-CimInstance Win32_Service -Filter "Name='$peer'").ServiceSpecificExitCode)"
    }
    'Screens' {
        Start-Plan 'screens'
        if (-not (Wait-Until { (Get-Service $owner).Status -eq 'Stopped' } 200)) { 'screens FAIL did not finish' }
        Get-Content (Join-Path $results 'screens.txt')
        Start-Plan 'hold-helper'
        $file = Join-Path $results 'hold-helper.txt'
        if (-not (Wait-Until { (Test-Path $file) -and (Get-Content $file -Raw) -match 'owner=(\d+) peer=(\d+)' } 15)) { 'hold-helper FAIL never showed anything'; return }
        $null = (Get-Content $file -Raw) -match 'owner=(\d+) peer=(\d+)'
        $ownerId = [int]$Matches[1]; $helperId = [int]$Matches[2]
        $clock = [Diagnostics.Stopwatch]::StartNew()
        Stop-Process -Id $ownerId -Force
        $gone = Wait-Until { -not (Get-Process -Id $helperId -ErrorAction SilentlyContinue) } 10
        "owner-killed-helper $(if ($gone) { 'pass' } else { 'FAIL' }) helper gone after ms=$($clock.ElapsedMilliseconds)"
        $null = Wait-Until { (Get-Service $owner).Status -eq 'Stopped' } 10
    }
    'Watch' { Start-Plan 'watch'; if (Wait-Until { Test-Path (Join-Path $results 'watch.txt.live') } 15) { 'watching' } else { 'watch FAIL did not start' } }
    'WatchEnd' {
        [IO.File]::WriteAllText((Join-Path $results 'stop.txt'), '')
        if (-not (Wait-Until { (Get-Service $owner).Status -eq 'Stopped' } 20)) { 'watch FAIL did not finish' }
        Get-Content (Join-Path $results 'watch.txt')
    }
    'Remove' { Remove-Fixture }
}
