#requires -Version 5.1
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [ValidatePattern('\A[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\z')]
    [string] $Laptop,

    [ValidateRange(15, 120)]
    [int] $Minutes = 90
)

$ErrorActionPreference = 'Stop'

function New-LabProcess($Executable, [string[]] $Arguments) {
    $info = New-Object System.Diagnostics.ProcessStartInfo
    $info.FileName = $Executable
    $info.WorkingDirectory = $PSScriptRoot
    # Windows PowerShell 5.1 uses a command line string for native arguments.
    $quoted = foreach ($argument in $Arguments) {
        '"' + ($argument -replace '(\\*)"', '$1$1\"' -replace '(\\+)$', '$1$1') + '"'
    }
    $info.Arguments = $quoted -join ' '
    $info.UseShellExecute = $false
    $info.CreateNoWindow = $true
    $info.WindowStyle = [System.Diagnostics.ProcessWindowStyle]::Hidden
    $info.RedirectStandardInput = $true
    $info.RedirectStandardOutput = $true
    $info.RedirectStandardError = $true
    $child = New-Object System.Diagnostics.Process
    $child.StartInfo = $info
    return $child
}

function Stop-LabProcess($Child, [int] $GraceMilliseconds = 0) {
    if ($null -eq $Child -or $null -eq $Child.StandardInput) { return }
    try { $Child.StandardInput.Close() } catch [System.IO.IOException] { }
    if ($Child.WaitForExit($GraceMilliseconds)) { return }
    try { $Child.Kill() } catch { if (!$Child.HasExited) { throw } }
    if (!$Child.WaitForExit(5000)) { throw 'A lab helper did not stop.' }
}

function Invoke-LabCommand($Executable, [string[]] $Arguments, [int] $Seconds, [string] $Failure) {
    $child = New-LabProcess $Executable $Arguments
    try {
        if (!$child.Start()) { throw $Failure }
        $child.StandardInput.Close()
        $stdout = $child.StandardOutput.ReadToEndAsync()
        $stderr = $child.StandardError.ReadToEndAsync()
        $deadline = [DateTime]::UtcNow.AddSeconds($Seconds)
        while (!$child.HasExited -and [DateTime]::UtcNow -lt $deadline) { Start-Sleep -Milliseconds 100 }
        if (!$child.HasExited -or $child.ExitCode -ne 0 -or !$stdout.Wait(2000)) { throw $Failure }
        return $stdout.Result
    } finally {
        try { Stop-LabProcess $child } finally { $child.Dispose() }
    }
}

function Get-TailnetAddress($Addresses, [switch] $IPv6) {
    $valid = @(foreach ($raw in $Addresses) {
        $parsed = $null
        if ($raw -isnot [string] -or $raw -cnotmatch '\A[0-9a-fA-F:.]+\z' -or
            ![System.Net.IPAddress]::TryParse($raw, [ref] $parsed)) { continue }
        $bytes = $parsed.GetAddressBytes()
        if ($IPv6) {
            if ($bytes.Length -eq 16 -and $parsed.ToString() -cmatch '\Afd7a:115c:a1e0:') { $parsed.ToString() }
        } elseif ($bytes.Length -eq 4 -and $bytes[0] -eq 100 -and $bytes[1] -ge 64 -and $bytes[1] -le 127 -and
                  $parsed.ToString() -ceq $raw) {
            $raw
        }
    })
    if ($valid.Count -ne 1) { throw 'Expected one Tailscale address of the requested family per device.' }
    return $valid[0]
}

function Test-ServePortInUse($Config) {
    foreach ($section in @($Config.TCP, $Config.Web, $Config.AllowFunnel)) {
        foreach ($entry in $section.PSObject.Properties) {
            if ($entry.Name -match '(?:\A|:)8443\z') { return $true }
        }
    }
    foreach ($entry in $Config.Foreground.PSObject.Properties) {
        if (Test-ServePortInUse $entry.Value) { return $true }
    }
    return $false
}

function Get-PairedServeId($Config, [string] $HostPort, [string] $Target) {
    foreach ($entry in $Config.Foreground.PSObject.Properties) {
        $scope = $entry.Value
        if ($scope.TCP.'8443'.HTTPS -eq $true -and $scope.Web.$HostPort.Handlers.'/'.Proxy -ceq $Target -and
            !$scope.AllowFunnel.$HostPort) {
            $entry.Name
        }
    }
}

function Assert-LocalPortsFree([int[]] $Ports) {
    $listeners = [System.Net.NetworkInformation.IPGlobalProperties]::GetIPGlobalProperties().GetActiveTcpListeners()
    foreach ($listener in $listeners) {
        if ($listener.Port -in $Ports) { throw "Local TCP port $($listener.Port) is already in use." }
    }
}

function Get-ServeConfig {
    $json = Invoke-LabCommand $tailscale @('serve', 'status', '--json') 10 'Could not read the Tailscale Serve configuration.'
    return ConvertFrom-Json -InputObject $json
}

function Invoke-LabProbe([string] $Origin) {
    $request = [System.Net.HttpWebRequest] [System.Net.WebRequest]::Create("$Origin/api/capabilities")
    $request.Proxy = $null
    $request.AllowAutoRedirect = $false
    $request.Timeout = 1500
    $request.ReadWriteTimeout = 1500
    try {
        $response = $request.GetResponse()
    } catch [System.Net.WebException] {
        $response = $_.Exception.Response
        if ($null -eq $response) { return }
    }
    try {
        $reader = New-Object System.IO.StreamReader($response.GetResponseStream())
        try {
            return [pscustomobject]@{ Status = [int] $response.StatusCode; Body = $reader.ReadLine() }
        } finally { $reader.Dispose() }
    } finally { $response.Dispose() }
}

$tailscale = (Get-Command tailscale.exe -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1).Source
if (!$tailscale) { $tailscale = Join-Path $env:ProgramFiles 'Tailscale\tailscale.exe' }
if (!(Test-Path -LiteralPath $tailscale -PathType Leaf)) { throw 'Tailscale for Windows is required.' }
$ssh = (Get-Command ssh.exe -CommandType Application | Select-Object -First 1).Source
$scp = (Get-Command scp.exe -CommandType Application | Select-Object -First 1).Source
$archiveName = 'Frontera-Ubuntu-Lab-amd64.tar.gz'
$archive = Join-Path $PSScriptRoot $archiveName
if (!(Test-Path -LiteralPath $archive -PathType Leaf)) { throw "$archiveName must be next to this script." }
$sha256 = (Get-FileHash -LiteralPath $archive -Algorithm SHA256).Hash.ToLowerInvariant()
if ($sha256 -cnotmatch '\A[a-f0-9]{64}\z') { throw 'Could not hash the Ubuntu lab archive.' }

$statusJson = Invoke-LabCommand $tailscale @('status', '--json') 10 'Could not read Tailscale device status.'
$status = ConvertFrom-Json -InputObject $statusJson
if ($status.BackendState -cne 'Running' -or $status.Self.UserID -le 0) { throw 'Connect and sign in to Tailscale first.' }
$peers = @($status.Peer.PSObject.Properties | ForEach-Object { $_.Value } | Where-Object {
    $_.Online -eq $true -and $_.UserID -eq $status.Self.UserID -and $_.HostName -ieq $Laptop
})
if ($peers.Count -ne 1) { throw 'Expected one online Tailscale laptop with that exact name and the same device owner.' }
$viewerIP = Get-TailnetAddress $peers[0].TailscaleIPs
$viewerIP6 = Get-TailnetAddress $peers[0].TailscaleIPs -IPv6
$hostIP = Get-TailnetAddress $status.Self.TailscaleIPs
if ($hostIP -ceq $viewerIP) { throw 'The desktop and laptop must have distinct Tailscale addresses.' }
$certDomain = @($status.CertDomains)[0]
$label = '[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?'
if ($certDomain -isnot [string] -or $certDomain -cnotmatch "\A$label\.$label\.ts\.net\z" -or
    $certDomain -cne ([string] $status.Self.DNSName).TrimEnd('.')) {
    throw 'Tailscale must report an HTTPS certificate domain for this desktop.'
}
$operatorOrigin = 'http://127.0.0.1:47163'
$viewerHostPort = "${certDomain}:8443"
$viewerOrigin = "https://$viewerHostPort"
$serveTarget = 'http://127.0.0.1:47164'

Assert-LocalPortsFree @(47163, 47164, 8443)
if (Test-ServePortInUse (Get-ServeConfig)) { throw 'Tailscale Serve port 8443 is already configured.' }

$sshOptions = @(
    '-oBatchMode=yes', '-oStrictHostKeyChecking=yes', '-oUpdateHostKeys=no', '-oForwardAgent=no',
    '-oForwardX11=no', '-oTunnel=no', '-oPermitLocalCommand=no', '-oRemoteCommand=none',
    '-oControlMaster=no', '-oControlPath=none', '-oGatewayPorts=no', '-oConnectTimeout=10',
    '-oServerAliveInterval=10', '-oServerAliveCountMax=2', '-oExitOnForwardFailure=yes', '-oClearAllForwardings=no'
)
$sshConfig = Invoke-LabCommand $ssh ($sshOptions + @('-G', 'frontera-01')) 10 'Could not resolve the frontera-01 SSH alias.'
if ($sshConfig -match '(?im)^(?:localforward|remoteforward|dynamicforward)\s') {
    throw 'The frontera-01 SSH alias must have no configured port forwards.'
}
if ($sshConfig -match '(?im)^(?:forkafterauthentication|stdinnull)\s+yes\s*$') {
    throw 'The frontera-01 SSH connection must stay in the foreground with standard input enabled.'
}

# The SSH channel owns one directory from allocation through verified cleanup.
$bootstrap = @'
set -euo pipefail
umask 077
work=''
identity=''
fail() { printf 'Frontera VM: %s\n' "$1" >&2; exit 1; }
cleanup() {
    if [[ -z $work ]]; then return; fi
    if [[ ! $work =~ ^/tmp/frontera-pair\.[a-zA-Z0-9]{8}$ || ! -d $work || -L $work || ! -O $work ||
          $(stat -c '%a:%d:%i' -- "$work") != "$identity" ]]; then
        fail 'Refused cleanup because the private VM directory changed.'
    fi
    rm -rf --one-file-system -- "$work" || fail 'Could not remove the private VM directory.'
    [[ ! -e $work && ! -L $work ]] || fail 'Could not verify removal of the private VM directory.'
    printf 'FRONTERA_VM_CLEANED\n'
}
trap cleanup EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM
work=$(mktemp -d /tmp/frontera-pair.XXXXXXXX)
identity=$(stat -c '%a:%d:%i' -- "$work")
[[ $identity == 700:* ]] || fail 'The VM directory is not private.'
printf '%s\n' "$work"
if ! IFS= read -r -t 150 action; then exit 0; fi
[[ $action == start ]] || fail 'Unexpected startup signal.'
archive="$work/Frontera-Ubuntu-Lab-amd64.tar.gz"
[[ -f $archive && ! -L $archive ]] || fail 'The uploaded archive is missing.'
digest=$(sha256sum -- "$archive")
[[ ${digest%% *} == "$1" ]] || fail 'The Ubuntu archive SHA256 did not match.'
tar -xzf "$archive" --no-same-owner --no-same-permissions -C "$work"
cd -- "$work/Frontera-Ubuntu-Lab"
[[ -f ./run-paired.sh && ! -L ./run-paired.sh && -f ./frontera-lab && ! -L ./frontera-lab &&
   -f web/dist/index.html ]] || fail 'The Ubuntu archive lacks the paired lab files.'
chmod u+x -- ./frontera-lab
bash ./run-paired.sh "${@:2}"
'@
$bootstrap = $bootstrap.Replace("`r`n", "`n").Replace("'", "'\''")
$remoteCommand = "bash -c '$bootstrap' -- $sha256 $Minutes $viewerOrigin $viewerIP $viewerIP6 $hostIP"
$remote = $null
$pathTask = $null
$remoteOutput = $null
$remoteErrors = $null
$serve = $null
$serveId = $null
$cleanupFailed = $false
try {
    $remote = New-LabProcess $ssh ($sshOptions + @(
        '-T', '-L', '127.0.0.1:47163:127.0.0.1:47163', '-L', '127.0.0.1:47164:127.0.0.1:47164',
        'frontera-01', $remoteCommand
    ))
    if (!$remote.Start()) { throw 'Could not start the frontera-01 SSH connection.' }
    $pathTask = $remote.StandardOutput.ReadLineAsync()
    $remoteErrors = $remote.StandardError.ReadToEndAsync()
    $deadline = [DateTime]::UtcNow.AddSeconds(20)
    while (!$pathTask.IsCompleted -and [DateTime]::UtcNow -lt $deadline) { Start-Sleep -Milliseconds 100 }
    if (!$pathTask.IsCompleted) { throw 'No private VM directory was reported by the SSH connection.' }
    $remoteDir = $pathTask.Result
    $remoteOutput = $remote.StandardOutput.ReadToEndAsync()
    if ($remoteDir -cnotmatch '\A/tmp/frontera-pair\.[a-zA-Z0-9]{8}\z') {
        throw 'SSH did not allocate the expected private VM directory. Check the alias, key and connection.'
    }
    $null = Invoke-LabCommand $scp ($sshOptions + @('-B', '-q', ".\$archiveName", "frontera-01:$remoteDir/$archiveName")) `
        120 'Could not copy the Ubuntu archive to the private VM directory.'
    $remote.StandardInput.Write("start`n")
    $remote.StandardInput.Flush()

    $operatorReady = $false
    $deadline = [DateTime]::UtcNow.AddSeconds(35)
    while (!$remote.HasExited -and [DateTime]::UtcNow -lt $deadline) {
        $probe = Invoke-LabProbe $operatorOrigin
        if ($probe.Status -eq 200) {
            $capabilities = ConvertFrom-Json -InputObject $probe.Body
            $operatorReady = $capabilities.pairing -ceq 'operator' -and $capabilities.relay -eq $true -and
                $capabilities.viewerOrigin -ceq $viewerOrigin
            if ($operatorReady) { break }
        }
        Start-Sleep -Milliseconds 250
    }
    if (!$operatorReady -or $remote.HasExited) { throw 'The paired operator did not become ready through SSH.' }

    Assert-LocalPortsFree @(8443)
    if (Test-ServePortInUse (Get-ServeConfig)) { throw 'Tailscale Serve port 8443 is already configured.' }
    $serve = New-LabProcess $tailscale @('serve', '--https=8443', $serveTarget)
    if (!$serve.Start()) { throw 'Could not start foreground Tailscale Serve.' }
    $serve.StandardInput.Close()
    $serveOutput = $serve.StandardOutput.ReadToEndAsync()
    $serveErrors = $serve.StandardError.ReadToEndAsync()

    $published = $false
    $deadline = [DateTime]::UtcNow.AddSeconds(25)
    while (!$remote.HasExited -and !$serve.HasExited -and [DateTime]::UtcNow -lt $deadline) {
        if ($null -eq $serveId) {
            $ids = @(Get-PairedServeId (Get-ServeConfig) $viewerHostPort $serveTarget)
            if ($ids.Count -gt 1) { throw 'More than one matching foreground Tailscale Serve route was found.' }
            if ($ids.Count -eq 1) { $serveId = $ids[0] }
        }
        if ($null -ne $serveId) {
            $probe = Invoke-LabProbe $viewerOrigin
            $published = $probe.Status -eq 403 -and $probe.Body -ceq 'viewer access denied'
            if ($published) { break }
        }
        Start-Sleep -Milliseconds 250
    }
    if (!$published -or $serve.HasExited -or $remote.HasExited) { throw 'Private Tailscale HTTPS did not reach the paired viewer.' }

    Write-Host "Operator on this desktop  $operatorOrigin"
    Write-Host "Viewer on the laptop     $viewerOrigin"
    Write-Host 'Keep this window open. Press Ctrl+C here to stop the lab.'
    while (!$remote.HasExited -and !$serve.HasExited) { Start-Sleep -Milliseconds 250 }
    if (!$remote.HasExited -or $remote.ExitCode -ne 0) { throw 'A lab connection ended unexpectedly.' }
} finally {
    if ($null -ne $serve) {
        try { Stop-LabProcess $serve } catch {
            $cleanupFailed = $true
            [Console]::Error.WriteLine('Could not stop the owned Tailscale Serve process.')
        } finally { $serve.Dispose() }
    }
    if ($null -ne $remote) {
        try {
            Stop-LabProcess $remote 45000
            if ($null -eq $remoteOutput -and $pathTask.IsCompleted -and !$pathTask.IsFaulted) {
                $remoteOutput = $remote.StandardOutput.ReadToEndAsync()
            }
            if ($null -ne $remoteOutput -and $remoteOutput.Wait(2000) -and
                $remoteOutput.Result -cmatch '(?m)^FRONTERA_VM_CLEANED\r?$') {
                [Console]::WriteLine('Verified removal of the private VM directory.')
            } else {
                $cleanupFailed = $true
                [Console]::Error.WriteLine('The SSH connection did not confirm private VM directory cleanup.')
            }
            if ($null -ne $remoteErrors -and $remoteErrors.Wait(2000)) {
                foreach ($line in ($remoteErrors.Result -split '\r?\n')) {
                    if ($line -cmatch '^Frontera VM: ') { [Console]::Error.WriteLine($line) }
                }
            }
        } catch {
            $cleanupFailed = $true
            [Console]::Error.WriteLine('Could not verify shutdown of the owned VM lab connection.')
        } finally { $remote.Dispose() }
    }
    if ($null -ne $serve) {
        try {
            $deadline = [DateTime]::UtcNow.AddSeconds(5)
            do {
                $config = Get-ServeConfig
                if ($null -eq $serveId) {
                    $active = Test-ServePortInUse $config
                } else {
                    $active = $null -ne $config.Foreground -and $null -ne $config.Foreground.PSObject.Properties[$serveId]
                }
                if ($active) { Start-Sleep -Milliseconds 250 }
            } while ($active -and [DateTime]::UtcNow -lt $deadline)
            if ($active) { throw 'The paired foreground route remained active.' }
        } catch {
            $cleanupFailed = $true
            [Console]::Error.WriteLine('Could not verify removal of the paired Tailscale Serve route.')
        }
    }
}
if ($cleanupFailed) { throw 'Lab shutdown checks did not complete.' }
