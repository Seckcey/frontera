# Runs the safety matrix on the isolated Windows test machine, as LocalSystem, and prints a summary. It needs no account,
# touches no real screen and leaves nothing behind.
param([Parameter(Mandatory)][int]$ExpectedCases, [Parameter(Mandatory)][string]$Source, [Parameter(Mandatory)][string]$Hash, [Parameter(Mandatory)][string]$ExpectedComputer)
$ErrorActionPreference = 'Stop'
if ($env:COMPUTERNAME -ne $ExpectedComputer) { throw 'Wrong computer.' }
if ([Security.Principal.WindowsIdentity]::GetCurrent().User.Value -ne 'S-1-5-18') { throw 'Run as LocalSystem.' }
$folder = Join-Path $env:ProgramFiles 'FronteraSafety'
if (Test-Path -LiteralPath $folder) { throw 'An earlier run is still here.' }
New-Item -ItemType Directory $folder | Out-Null
$passed = $false
try {
    $program = Join-Path $folder 'safety_tests.exe'
    $results = Join-Path $folder 'results.jsonl'
    Copy-Item -LiteralPath $Source $program
    if ((Get-FileHash -LiteralPath $program -Algorithm SHA256).Hash -ne $Hash) { throw 'Not the reviewed build.' }
    $run = Start-Process $program "`"$results`"" -PassThru -NoNewWindow -RedirectStandardOutput "$folder\out.txt" -RedirectStandardError "$folder\err.txt"
    $null = $run.Handle # Keeps the exit code readable.
    if (-not $run.WaitForExit(120000)) { $run.Kill(); $run.WaitForExit(); throw 'The matrix did not finish.' }
    Get-Content "$folder\out.txt", "$folder\err.txt"
    $cases = @(Get-Content $results | ConvertFrom-Json)
    $cases | Group-Object case, verdict | ForEach-Object { "$($_.Name): $($_.Count)" }
    $sum = $cases | Measure-Object unexpected, stalePaints, staleAnswers, mixedPictures, redirectedReleases, outstanding -Sum
    ($sum | ForEach-Object { "$($_.Property)=$($_.Sum)" }) -join ' '
    $passed = $run.ExitCode -eq 0 -and $cases.Count -eq $ExpectedCases -and -not ($cases | Where-Object verdict -ne 'pass') -and -not ($sum | Where-Object Sum -ne 0)
    "safety-matrix $(if ($passed) { 'pass' } else { 'FAIL' }) cases=$($cases.Count)"
} finally { Remove-Item -LiteralPath $folder -Recurse -Force }
$left = (Test-Path -LiteralPath $folder) -or (Get-Process safety_tests -ErrorAction SilentlyContinue)
"left-behind $(if ($left) { 'FAIL' } else { 'none' })"
if (-not $passed -or $left) { exit 1 }
