# Offline. Compare the compiled cabinet reader with the WiX source and
# both packaging readers. No MSI, service, signing key or installer needed.
[CmdletBinding()]
param([Parameter(Mandatory)][string]$AgentDirectory)
$ErrorActionPreference = 'Stop'
$root = $PSScriptRoot
$wix = [xml][IO.File]::ReadAllText((Join-Path $AgentDirectory 'installer\Product.wxs'))
Add-Type -Path "$root\FronteraCoreSignedMsi.cs"
$type = [Frontera.Packaging.CoreSignedMsi]
$members = [Reflection.BindingFlags]'NonPublic,Static'
$core = $type.GetField('CoreFiles',$members).GetValue($null)
$pilot = $type.GetField('ConsoleFiles',$members).GetValue($null)
if ($type.GetField('FileLimit',$members).GetRawConstantValue() -ne 30000000) { throw 'Wrong MSI size limit.' }
if ($core.Count -ne 12 -or $pilot.Count -ne 6) { throw 'Unexpected cabinet member counts.' }
$all = @($wix.SelectNodes("//*[local-name()='File']") | ForEach-Object Id)
$extras = @($wix.SelectNodes("//*[local-name()='ComponentGroup' and @Id='FronteraConsoleComponents']//*[local-name()='File']") | ForEach-Object Id)
if ((Compare-Object -CaseSensitive ($core + $pilot) $all) -or (Compare-Object -CaseSensitive $pilot $extras)) {
    throw 'WiX and the signed MSI cabinet reader disagree.'
}
foreach ($path in "$root\Build-FronteraCoreCandidate.ps1","$root\Test-FronteraCoreSignedMsi.ps1","$AgentDirectory\Test-MilepostMsi.ps1") {
    $body = [IO.File]::ReadAllText($path)
    foreach ($id in $pilot) {
        if (!$body.Contains($id)) { throw "Missing pilot member $id in $path." }
    }
}
Write-Output "Cabinet reader and WiX agree on $($core.Count) core and $($pilot.Count) console files."
