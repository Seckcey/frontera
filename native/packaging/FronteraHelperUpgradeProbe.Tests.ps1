#Requires -Version 5.1
[CmdletBinding()]
param([Parameter(Mandatory)][string]$ScratchParent)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$script:checks = 0

function Check([bool]$Good, [string]$Name) {
    if (!$Good) { throw $Name }
    $script:checks++
}

function Check-Receipt($Value, [string]$Status, [string]$Reason, [string]$Name) {
    $keys = if ($Value -is [Collections.IDictionary]) { $Value.Keys } else { $Value.PSObject.Properties.Name }
    $checkedAt = [DateTime]::MinValue
    Check (($keys -join ',') -ceq 'status,reason,checked_at_utc' -and
        $Value.status -ceq $Status -and $Value.reason -ceq $Reason -and
        [DateTime]::TryParseExact($Value.checked_at_utc, 'o', [Globalization.CultureInfo]::InvariantCulture,
            [Globalization.DateTimeStyles]::RoundtripKind, [ref]$checkedAt) -and
        $checkedAt.Kind -eq [DateTimeKind]::Utc) $Name
}

Add-Type -Path (Join-Path $PSScriptRoot 'FronteraHelperUpgradeProbe.cs')
Add-Type -Path (Join-Path $PSScriptRoot 'FronteraPackageAudit.cs')
$probe = [Frontera.Packaging.HelperUpgradeProbe]
$state = [Frontera.Packaging.HelperUpgradeState]
$importPolicy = @($probe.Assembly.GetCustomAttributes([Runtime.InteropServices.DefaultDllImportSearchPathsAttribute], $false))
Check ($importPolicy.Count -eq 1 -and $importPolicy[0].Paths -eq [Runtime.InteropServices.DllImportSearchPath]::System32) (
    'Probe imports resolve from Windows System32.')

# Decode only synthetic buffers. These strings are never opened or written.
$synthetic = 'D:\Synthetic Pilot\Agent\Frontera'
$lose = [char]0
$unrelated = 'D:\Synthetic Pilot\Agent\Frontera-shadow\other.exe'
$pendingCases = @(
    @{ name = 'empty MULTI_SZ'; data = "$lose"; outcome = $state::Clear }
    @{ name = 'empty double terminator'; data = "$lose$lose"; outcome = $state::Clear }
    @{ name = 'trailing empty destination means delete'; data = "\??\$synthetic\Frontera.exe$lose$lose"; outcome = $state::PendingHelperOperation }
    @{ name = 'delete with extra MULTI_SZ terminator'; data = "\??\$synthetic\ui\main.js$lose$lose$lose"; outcome = $state::PendingHelperOperation }
    @{ name = 'NT rename source'; data = "\??\$synthetic\ui$lose$unrelated$lose$lose"; outcome = $state::PendingHelperOperation }
    @{ name = 'replace destination NT prefix'; data = "$unrelated$lose!\??\$synthetic\ui\style.css$lose$lose"; outcome = $state::PendingHelperOperation }
    @{ name = 'extended DOS destination'; data = "$unrelated$lose\\?\$synthetic$lose"; outcome = $state::PendingHelperOperation }
    @{ name = 'case-insensitive path'; data = "$unrelated$lose$($synthetic.ToLowerInvariant())\UI\Main.JS$lose"; outcome = $state::PendingHelperOperation }
    @{ name = 'operation on ancestor'; data = "D:\Synthetic Pilot\Agent$lose$unrelated$lose"; outcome = $state::PendingHelperOperation }
    @{ name = 'nested record after an empty destination'; data = "$unrelated$lose$lose$unrelated$lose!\??\$synthetic\ui\index.html$lose$lose"; outcome = $state::PendingHelperOperation }
    @{ name = 'unrelated similar names'; data = "$unrelated$lose\??\D:\Synthetic Pilot\Agent\Frontera.old$lose$lose"; outcome = $state::Clear }
    @{ name = 'unrelated deletion'; data = "$unrelated$lose$lose$lose"; outcome = $state::Clear }
    @{ name = 'unterminated operation'; data = "$unrelated$lose"; outcome = $state::PendingIndeterminate }
    @{ name = 'missing source'; data = "$lose$unrelated$lose$lose"; outcome = $state::PendingIndeterminate }
    @{ name = 'empty replacement marker'; data = "$unrelated$lose!$lose$lose"; outcome = $state::PendingIndeterminate }
    @{ name = 'ambiguous namespace'; data = "$unrelated$lose\Device\NestedVolume\unrelated.exe$lose$lose"; outcome = $state::PendingIndeterminate }
    @{ name = 'unresolved short name'; data = "$unrelated$lose\??\D:\SYNTHE~1\Agent\Frontera$lose$lose"; outcome = $state::PendingIndeterminate }
    @{ name = 'ambiguous traversal'; data = "$unrelated$lose\??\D:\some\..\Frontera$lose$lose"; outcome = $state::PendingIndeterminate }
    @{ name = 'invalid source with known affected destination'; data = "\Device\Unknown\source$lose\??\$synthetic$lose"; outcome = $state::PendingHelperOperation }
)
foreach ($case in $pendingCases) {
    Check ($probe::InspectPendingBuffer([Text.Encoding]::Unicode.GetBytes($case.data), $synthetic) -eq $case.outcome) $case.name
}
Check ($probe::InspectPendingBuffer([byte[]](1, 2, 3), $synthetic) -eq $state::PendingIndeterminate) 'An odd length is malformed.'
Check ($probe::InspectPendingBuffer([byte[]](0, 216, 0, 0), $synthetic) -eq $state::PendingIndeterminate) 'Invalid UTF-16 is malformed.'
Check ($probe::InspectPendingBuffer([byte[]]::new(1MB + 2), $synthetic) -eq $state::PendingIndeterminate) 'An oversized buffer is indeterminate.'
$tooManyPairs = [Text.Encoding]::Unicode.GetBytes("$unrelated$lose$lose" * 2049)
Check ($probe::InspectPendingBuffer($tooManyPairs, $synthetic) -eq $state::PendingIndeterminate) 'Excess rename pairs are indeterminate.'

# Windows can prefix a queued deletion source with a literal *1 or *2. Only an exact path inside the checked
# root's drive beside an empty destination is read; every other marked form still holds.
function Get-PendingState([string]$Data, [string]$Root = $synthetic) {
    $probe::InspectPendingBuffer([Text.Encoding]::Unicode.GetBytes($Data), $Root)
}
$staleOne = 'D:\Synthetic Pilot\Other\stale-1.tmp'
$staleTwo = 'D:\Synthetic Pilot\Other\stale-2.tmp'
$unknownPair = "\Device\NestedVolume\unrelated.exe$lose$lose"
$markedCases = @(
    @{ name = '*1 unrelated deletion'; data = "*1\??\$staleOne$lose$lose"; outcome = $state::Clear }
    @{ name = '*2 unrelated deletion'; data = "*2\??\$staleTwo$lose$lose"; outcome = $state::Clear }
    @{ name = '*1 deletion with extra MULTI_SZ terminator'; data = "*1\??\$staleOne$lose$lose$lose"; outcome = $state::Clear }
    @{ name = '*2 deletion with extra MULTI_SZ terminator'; data = "*2\??\$staleTwo$lose$lose$lose"; outcome = $state::Clear }
    @{ name = 'marked deletions among ordinary pairs'; data = "$unrelated$lose$lose*1\??\$staleOne$lose$lose$unrelated$lose\??\$staleTwo$lose*2\??\$staleTwo$lose$lose"; outcome = $state::Clear }
    @{ name = '*1 deletion of the helper root'; data = "*1\??\$synthetic$lose$lose"; outcome = $state::PendingHelperOperation }
    @{ name = '*2 deletion of the helper root with extra terminator'; data = "*2\??\$synthetic$lose$lose$lose"; outcome = $state::PendingHelperOperation }
    @{ name = '*1 deletion of a mixed-case descendant'; data = "*1\??\D:\SYNTHETIC PILOT\agent\Frontera\UI\Main.JS$lose$lose"; outcome = $state::PendingHelperOperation }
    @{ name = '*2 deletion of a mixed-case descendant'; data = "*2\??\D:\synthetic pilot\Agent\FRONTERA\ui$lose$lose"; outcome = $state::PendingHelperOperation }
    @{ name = '*1 deletion of a mixed-case ancestor'; data = "*1\??\D:\Synthetic Pilot\AGENT$lose$lose"; outcome = $state::PendingHelperOperation }
    @{ name = '*2 deletion of a mixed-case ancestor'; data = "*2\??\D:\synthetic pilot$lose$lose"; outcome = $state::PendingHelperOperation }
    @{ name = 'unknown pair before a marked hit'; data = "$unknownPair*2\??\$synthetic\ui\index.html$lose$lose"; outcome = $state::PendingHelperOperation }
    @{ name = 'marked hit before an unknown pair'; data = "*1\??\$synthetic\ui\style.css$lose$lose$unknownPair"; outcome = $state::PendingHelperOperation }
    @{ name = 'held marked form before a marked hit'; data = "*2\??\d:\Synthetic Pilot\Other\held.tmp$lose$lose*1\??\$synthetic\Frontera.exe$lose$lose"; outcome = $state::PendingHelperOperation }
)
foreach ($case in $markedCases) { Check ((Get-PendingState $case.data) -eq $case.outcome) $case.name }
$otherDriveRoot = 'e:\Synthetic Pilot\Agent\Frontera'
Check ((Get-PendingState "*2\??\E:\Synthetic Pilot\Other\stale-2.tmp$lose$lose" $otherDriveRoot) -eq $state::Clear -and
    (Get-PendingState "*2\??\$staleTwo$lose$lose" $otherDriveRoot) -eq $state::PendingIndeterminate) (
    'Marked deletions are read only on the checked root''s own canonical drive.')

# Each held form differs from an exact *1 deletion that clears, so the hold comes from the named detail.
$exactMarked = Get-PendingState "*1\??\$staleOne$lose$lose"
$markedHolds = @(
    @{ name = 'lower-case marked drive'; data = "*1\??\d:\Synthetic Pilot\Other\stale-1.tmp$lose$lose" }
    @{ name = 'marked path on another drive'; data = "*2\??\E:\Synthetic Pilot\Other\stale-2.tmp$lose$lose" }
    @{ name = 'marked drive root'; data = "*1\??\D:\$lose$lose" }
    @{ name = 'marked trailing separator'; data = "*2\??\D:\Synthetic Pilot\Other\$lose$lose" }
    @{ name = 'marked traversal'; data = "*1\??\D:\Synthetic Pilot\Other\..\Agent\Frontera$lose$lose" }
    @{ name = 'marked doubled separator'; data = "*2\??\D:\Synthetic Pilot\\Other\stale-2.tmp$lose$lose" }
    @{ name = 'marked alternate data stream'; data = "*1\??\D:\Synthetic Pilot\Agent\Frontera:synthetic$lose$lose" }
    @{ name = 'marked UNC path'; data = "*2\??\UNC\Synthetic Server\Share\stale-2.tmp$lose$lose" }
    @{ name = 'marked control character'; data = "*1\??\D:\Synthetic Pilot\Other\stale$([char]9)1.tmp$lose$lose" }
    @{ name = 'marked short name'; data = "*2\??\D:\SYNTHE~1\Agent\Frontera$lose$lose" }
    @{ name = 'marked reserved name'; data = "*1\??\D:\Synthetic Pilot\Other\CON.tmp$lose$lose" }
    @{ name = 'other marker'; data = "*3\??\$staleOne$lose$lose" }
    @{ name = 'longer marker'; data = "*12\??\$staleOne$lose$lose" }
    @{ name = 'spaced marker'; data = "*1 \??\$staleOne$lose$lose" }
    @{ name = 'nested marker'; data = "*1\??\*2\??\$staleOne$lose$lose" }
    @{ name = 'marker before a repeated NT prefix'; data = "*2\??\\??\$staleTwo$lose$lose" }
    @{ name = 'marker with an extended prefix'; data = "*1\\?\$staleOne$lose$lose" }
    @{ name = 'replacement-decorated marker'; data = "!*2\??\$staleTwo$lose$lose" }
    @{ name = 'marker in a destination'; data = "$unrelated$lose*1\??\$staleOne$lose" }
    @{ name = 'replacement marker in a destination'; data = "$unrelated$lose!*2\??\$staleTwo$lose" }
    @{ name = 'marked source with a destination'; data = "*1\??\$staleOne$lose$staleTwo$lose" }
    @{ name = 'unterminated marked pair'; data = "*2\??\$staleTwo$lose" }
    @{ name = 'marked destination without a source'; data = "$lose*1\??\$staleOne$lose$lose" }
)
foreach ($case in $markedHolds) {
    Check ($exactMarked -eq $state::Clear -and (Get-PendingState $case.data) -eq $state::PendingIndeterminate) $case.name
}

# Nine unrelated deletions with each marker, among ordinary and unknown pairs, keep the existing precedence.
$markedMix = -join (1..9 | ForEach-Object {
    "*1\??\D:\Synthetic Pilot\Other\first-$_.tmp$lose$lose$unrelated$lose$lose*2\??\D:\Synthetic Pilot\Other\second-$_.tmp$lose$lose"
})
Check ((Get-PendingState $markedMix) -eq $state::Clear -and
    (Get-PendingState "$markedMix$unknownPair") -eq $state::PendingIndeterminate -and
    (Get-PendingState "*1\??\d:\Synthetic Pilot\Other\held.tmp$lose$lose$markedMix") -eq $state::PendingIndeterminate) (
    'Nine unrelated deletions with each marker clear only when no other pair is unknown.')
$laterFirst = Get-PendingState "$markedMix$unknownPair$markedMix*1\??\$synthetic\ui$lose$lose"
$laterSecond = Get-PendingState "*2\??\E:\Synthetic Pilot\held.tmp$lose$lose$markedMix*2\??\D:\Synthetic Pilot\Agent$lose$lose$markedMix"
Check ($laterFirst -eq $state::PendingHelperOperation -and $laterSecond -eq $state::PendingHelperOperation) (
    'A later marked touch blocks after nine of each marker and unknown pairs.')

# Drive the existing private resolver overload with fixed synthetic answers. Nothing is opened or resolved locally.
Add-Type -TypeDefinition @'
using System;
using System.Collections.Generic;

namespace Frontera.Packaging.Tests
{
    public sealed class SyntheticPendingResolver
    {
        public readonly List<string> Seen = new List<string>();
        public readonly List<string> Unverified = new List<string>();
        public readonly Dictionary<string, string> Moves = new Dictionary<string, string>(StringComparer.Ordinal);

        public Func<string, string> Callback() { return Resolve; }

        // Like the local resolver, null means unverified; otherwise return the same or another verified path.
        private string Resolve(string path)
        {
            Seen.Add(path);
            string moved;
            if (Unverified.Contains(path)) return null;
            return Moves.TryGetValue(path, out moved) ? moved : path;
        }
    }
}
'@
$inspectResolved = $probe.GetMethod('InspectPendingBuffer', [Reflection.BindingFlags]'NonPublic, Static', $null,
    [Type[]]@([byte[]], [string], [Func[string, string]]), $null)
function Get-ResolvedPendingState([string]$Data, $Resolver) {
    $inspectResolved.Invoke($null, @([Text.Encoding]::Unicode.GetBytes($Data), $synthetic, $Resolver.Callback()))
}

$resolver = [Frontera.Packaging.Tests.SyntheticPendingResolver]::new()
$outcome = Get-ResolvedPendingState ("*1\??\$staleOne$lose$lose*2\??\d:\Synthetic Pilot\Other\held.tmp$lose$lose" +
    "*2\??\D:\Synthetic Pilot\OTHER\Stale-2.TMP$lose$lose") $resolver
Check ($outcome -eq $state::PendingIndeterminate -and ($resolver.Seen -join '|') -ceq "$staleOne|D:\Synthetic Pilot\OTHER\Stale-2.TMP") (
    'Both markers pass exact normalized paths to the resolver, and a held form never reaches it.')

$resolver = [Frontera.Packaging.Tests.SyntheticPendingResolver]::new()
$resolver.Unverified.Add($staleOne)
$resolver.Unverified.Add($staleTwo)
$outcome = Get-ResolvedPendingState "*1\??\$staleOne$lose$lose*2\??\$staleTwo$lose$lose" $resolver
Check ($outcome -eq $state::PendingIndeterminate -and ($resolver.Seen -join '|') -ceq "$staleOne|$staleTwo") (
    'An unverified resolution of either marker holds.')

$resolver = [Frontera.Packaging.Tests.SyntheticPendingResolver]::new()
$resolver.Unverified.Add($staleOne)
$resolver.Moves['D:\Synthetic Alias\Frontera'] = $synthetic
$resolver.Moves['D:\Synthetic Alias\ui'] = "$synthetic\ui"
$movedFirst = Get-ResolvedPendingState "*1\??\$staleOne$lose$lose*1\??\D:\Synthetic Alias\Frontera$lose$lose" $resolver
$movedSecond = Get-ResolvedPendingState "*2\??\$staleOne$lose$lose*2\??\D:\Synthetic Alias\ui$lose$lose" $resolver
Check ($movedFirst -eq $state::PendingHelperOperation -and $movedSecond -eq $state::PendingHelperOperation) (
    'Either marker blocks after an unverified pair when its path resolves into the helper root.')

$resolver = [Frontera.Packaging.Tests.SyntheticPendingResolver]::new()
$resolver.Unverified.Add("$synthetic\ui\main.js")
Check ((Get-ResolvedPendingState "*2\??\$synthetic\ui\main.js$lose$lose" $resolver) -eq $state::PendingHelperOperation) (
    'A marked touch blocks before resolution even when the resolver cannot verify it.')

$product = '{7EDC6AB9-22FB-4033-937D-4275BC552901}'
$other = '{BC3E21BA-AA4A-4F14-A670-D48ECE74CA45}'
Check ($probe::InspectRegistration(@($product), @('0.1.1'), $product.ToLowerInvariant(), '0.1.1') -eq $state::Clear) (
    'One machine registration matches the product and version.')
Check ($probe::InspectRegistration(@($product), @('0.1.2'), $product, '0.1.1') -eq $state::RegistrationMismatch) (
    'A separately registered newer version blocks use of old approval.')
Check ($probe::InspectRegistration(@($other), @('0.1.1'), $product, '0.1.1') -eq $state::RegistrationMismatch) 'Wrong product.'
Check ($probe::InspectRegistration(@($product, $other), @('0.1.1', '0.1.1'), $product, '0.1.1') -eq $state::RegistrationMismatch) 'Ambiguous registrations.'
Check ($probe::InspectRegistration(@(), @(), $product, '0.1.1') -eq $state::RegistrationMismatch) 'No machine registration.'
Check ($probe::InspectRegistration(@($product), @('broken'), $product, '0.1.1') -eq $state::RegistrationIndeterminate) 'Unreadable registered version.'
Check ($probe::InspectRegistration(@($product), @('0.1.1.0'), $product, '0.1.1') -eq $state::RegistrationIndeterminate) 'An ambiguous registered version is indeterminate.'
Check ($probe::InspectRegistration(@('broken'), @('0.1.1'), $product, '0.1.1') -eq $state::RegistrationIndeterminate) 'An unclear registered product code is indeterminate.'
Check ($probe::InspectRegistration(@($product), @(), $product, '0.1.1') -eq $state::RegistrationIndeterminate) 'Incomplete registration evidence is indeterminate.'
Check ($probe::InspectRegistration(@($product), @('0.1.1'), $product, '256.1.1') -eq $state::RegistrationIndeterminate) 'An out-of-range expected MSI version is indeterminate.'
Check ($probe::InspectIdle($true, $false, $false) -eq $state::HelperRunning) 'A running helper blocks the probe.'
Check ($probe::InspectIdle($false, $false, $true) -eq $state::InstallerExecuteMutexPresent) 'The presence of an execute mutex blocks the probe.'
Check ($probe::InspectIdle($false, $true, $false) -eq $state::IdleIndeterminate) 'An Installer process alone does not establish its state.'
Check ($probe::InspectIdle($false, $false, $null) -eq $state::IdleIndeterminate) 'An inaccessible execute mutex is indeterminate.'
Check ($probe::InspectIdle($null, $false, $false) -eq $state::IdleIndeterminate) 'An unreadable helper process list is indeterminate.'
Check ($probe::InspectIdle($false, $false, $false) -eq $state::Clear) 'Known absence is eligible to continue.'

# Load private functions only. Exclude all entry points for actual local state.
$tokens = $null
$errors = $null
$scriptPath = Join-Path $PSScriptRoot 'Test-FronteraPilotHost.ps1'
$ast = [Management.Automation.Language.Parser]::ParseFile($scriptPath, [ref]$tokens, [ref]$errors)
Check (!$errors.Count) 'The host check parses.'
$definitions = $ast.EndBlock.Statements | Where-Object {
    $_ -is [Management.Automation.Language.FunctionDefinitionAst] -and
    $_.Name -cnotin @('Get-PilotInstallRoot', 'Get-PilotLocalServiceState', 'Get-PilotUpgradeState')
}
. ([scriptblock]::Create(($definitions.Extent.Text -join [Environment]::NewLine)))

$parent = Get-Item -LiteralPath $ScratchParent -Force
if ($parent -isnot [IO.DirectoryInfo] -or $parent.FullName -notmatch '\A[A-Za-z]:\\' -or
    [IO.DriveInfo]::new($parent.Root.FullName).DriveType -ne [IO.DriveType]::Fixed) {
    throw 'Use a fixed local test scratch parent.'
}
for ($ancestor = $parent; $null -ne $ancestor; $ancestor = $ancestor.Parent) {
    if ($ancestor.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Reparse points are prohibited in test scratch.' }
}
$workspace = Join-Path $parent.FullName ('frontera-helper-upgrade-test-' + [guid]::NewGuid().ToString('N'))
$null = New-Item -ItemType Directory -Path $workspace
try {
    $root = Join-Path $workspace 'Agent'
    $helper = Join-Path $root 'Frontera'
    $ui = Join-Path $helper 'ui'
    $null = [IO.Directory]::CreateDirectory($ui)

    $expected = @{}
    $paths = @{}
    foreach ($name in @('Frontera.exe', 'index.html', 'main.js', 'style.css')) {
        $directory = if ($name -ceq 'Frontera.exe') { $helper } else { $ui }
        $path = Join-Path $directory $name
        $paths[$name] = $path
        [IO.File]::WriteAllText($path, "synthetic $name")
        $file = [IO.File]::OpenRead($path)
        try {
            $expected[$name] = @{ identity = $probe::FileIdentity($file); sha256 = Get-PilotFileHash $file }
        } finally { $file.Dispose() }
    }
    Check ($null -eq (Test-ExclusivePilotHelperFiles $helper $expected)) 'All four ordinary files match and can be opened exclusively.'

    foreach ($name in @('Frontera.exe', 'index.html', 'main.js', 'style.css')) {
        $pin = [IO.File]::Open($paths[$name], 'Open', 'Read', 'Read')
        try {
            $otherReader = [IO.File]::Open($paths[$name], 'Open', 'Read', 'Read')
            $otherReader.Dispose()
            Check-Receipt (Test-ExclusivePilotHelperFiles $helper $expected) 'busy' 'helper-file-sharing-violation' (
                "Exclusive read detects the share-read pin for $name.")
            foreach ($otherName in $paths.Keys) {
                if ($otherName -ceq $name) { continue }
                $released = [IO.File]::Open($paths[$otherName], 'Open', 'Read', 'None')
                $released.Dispose()
            }
        } finally { $pin.Dispose() }
        Check ($null -eq (Test-ExclusivePilotHelperFiles $helper $expected)) "Releasing the $name reader clears the probe."
    }

    $provider = 'BouncyCastle.Cryptography.dll'
    $providerPath = Join-Path $helper $provider
    [IO.File]::WriteAllText($providerPath, 'synthetic provider')
    $reader = [IO.File]::OpenRead($providerPath)
    try {
        $expected[$provider] = @{ identity = $probe::FileIdentity($reader); sha256 = Get-PilotFileHash $reader }
        Check-Receipt (Test-ExclusivePilotHelperFiles $helper $expected) 'busy' 'helper-file-sharing-violation' 'Provider in use blocks replacement.'
    } finally { $reader.Dispose() }
    Check ($null -eq (Test-ExclusivePilotHelperFiles $helper $expected)) 'All five staff files are free.'
    [IO.File]::Delete($providerPath)
    Check-Receipt (Test-ExclusivePilotHelperFiles $helper $expected) 'indeterminate' 'helper-layout-changed' 'Provider must stay present.'
    $expected.Remove($provider)

    foreach ($code in @(32, 5, 2, 3, 33)) {
        $failure = [ComponentModel.Win32Exception]::new($code, 'Private synthetic OS detail.')
        $wrapped = [Reflection.TargetInvocationException]::new($failure)
        $status = if ($code -eq 32) { 'busy' } else { 'indeterminate' }
        $reason = if ($code -eq 32) { 'helper-file-sharing-violation' } else { 'helper-file-unverified' }
        Check-Receipt (ConvertFrom-PilotExclusiveError $failure) $status $reason "Direct native error $code is sanitized."
        Check-Receipt (ConvertFrom-PilotExclusiveError $wrapped) $status $reason "Wrapped native error $code is sanitized."
    }
    $unknownError = [IO.IOException]::new('Private synthetic I/O detail.', 0x80070020)
    Check-Receipt (ConvertFrom-PilotExclusiveError $unknownError) 'indeterminate' 'helper-file-unverified' (
        'An I/O exception with a related HRESULT does not assert a native sharing violation.')

    $extra = Join-Path $ui 'extra.txt'
    [IO.File]::WriteAllText($extra, 'synthetic')
    Check-Receipt (Test-ExclusivePilotHelperFiles $helper $expected) 'indeterminate' 'helper-layout-changed' (
        'An extra leaf invalidates the probed layout.')
    [IO.File]::Delete($extra)

    $index = $paths['index.html']
    $originalBytes = [IO.File]::ReadAllBytes($index)
    $changedBytes = [byte[]]$originalBytes.Clone()
    $changedBytes[0] = $changedBytes[0] -bxor 1
    [IO.File]::WriteAllBytes($index, $changedBytes)
    Check-Receipt (Test-ExclusivePilotHelperFiles $helper $expected) 'indeterminate' 'helper-payload-changed' (
        'A same-sized change to a file is refused.')
    [IO.File]::WriteAllBytes($index, $originalBytes)

    $old = Join-Path $workspace 'previous-index'
    [IO.File]::Move($index, $old)
    Check-Receipt (Test-ExclusivePilotHelperFiles $helper $expected) 'indeterminate' 'helper-layout-changed' (
        'A missing leaf invalidates the probed layout.')
    [IO.File]::Copy($old, $index)
    Check-Receipt (Test-ExclusivePilotHelperFiles $helper $expected) 'indeterminate' 'helper-payload-changed' (
        'An identical replacement with a different file identity is refused.')
    [IO.File]::Delete($index)
    [IO.File]::Move($old, $index)

    $large = [IO.File]::Open($index, 'Open', 'Write', 'None')
    try { $large.SetLength(1MB + 1) } finally { $large.Dispose() }
    Check-Receipt (Test-ExclusivePilotHelperFiles $helper $expected) 'indeterminate' 'helper-payload-changed' (
        'A file outside its size limit is refused.')
    [IO.File]::WriteAllBytes($index, $originalBytes)

    $alias = Join-Path $workspace 'index-alias'
    $null = New-Item -ItemType HardLink -Path $alias -Target $index
    Check-Receipt (Test-ExclusivePilotHelperFiles $helper $expected) 'indeterminate' 'helper-file-unverified' (
        'An additional hard link makes the file unsafe to verify.')
    [IO.File]::Delete($alias)

    $corePaths = Get-PilotExePaths $root
    $null = [IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($corePaths.companion))
    $corePins = [Collections.Generic.List[IDisposable]]::new()
    try {
        foreach ($role in @('agent', 'companion')) {
            [IO.File]::WriteAllText($corePaths[$role], "synthetic $role")
            $corePins.Add([IO.File]::Open($corePaths[$role], 'Open', 'Read', 'None'))
        }
        Check ($null -eq (Test-ExclusivePilotHelperFiles $helper $expected)) (
            'The helper probe leaves the Agent and Companion alone even when both are open exclusively.')
    } finally { Close-PilotHandles $corePins }

    function Invoke-MockedUpgrade($Before, $After, [string]$Baseline, [string]$ProbeBlocker) {
        $events = [Collections.Generic.List[string]]::new()
        $states = [Collections.Generic.Queue[object]]::new()
        $states.Enqueue($Before)
        $states.Enqueue($After)
        function Get-PilotUpgradeState {
            $events.Add('state')
            return $states.Dequeue()
        }
        function Test-PinnedPilotFiles {
            $events.Add('baseline')
            return @{ status = $Baseline }
        }
        function Test-ExclusivePilotHelperFiles {
            $events.Add('exclusive')
            if ($ProbeBlocker) { return New-PilotUpgradeReceipt 'busy' $ProbeBlocker }
        }
        $receipt = Test-SupervisedPilotUpgrade $root @{} @{} $product '0.1.1'
        return @{ receipt = $receipt; trace = $events -join ',' }
    }
    $baselineOk = 'pinned-files-verified-offline'
    $result = Invoke-MockedUpgrade $state::Clear $state::Clear $baselineOk ''
    Check ($result.trace -ceq 'state,baseline,exclusive,state') 'The clear path brackets the file checks with state samples.'
    Check-Receipt $result.receipt 'no-blocker-observed' 'clear-at-sample' 'The clear path returns the exact UTC receipt.'

    $activities = @(
        @{ state = $state::HelperRunning; reason = 'helper-running' }
        @{ state = $state::InstallerBusy; reason = 'installer-active' }
        @{ state = $state::InstallerExecuteMutexPresent; reason = 'installer-execute-mutex-present' }
    )
    foreach ($activity in $activities) {
        $result = Invoke-MockedUpgrade $activity.state $state::Clear $baselineOk ''
        Check ($result.trace -ceq 'state') "Initial $($activity.reason) stops before checking files."
        Check-Receipt $result.receipt 'busy' $activity.reason "Initial $($activity.reason) blocks the probe."
        $result = Invoke-MockedUpgrade $state::Clear $activity.state $baselineOk ''
        Check ($result.trace -ceq 'state,baseline,exclusive,state') "Final $($activity.reason) is sampled after checking files."
        Check-Receipt $result.receipt 'busy' $activity.reason "Final $($activity.reason) blocks the probe."
    }

    $result = Invoke-MockedUpgrade $state::Clear $state::Clear 'verification-failed' ''
    Check ($result.trace -ceq 'state,baseline') 'A failed baseline prevents exclusive opens.'
    Check-Receipt $result.receipt 'indeterminate' 'installed-set-unverified' 'The baseline failure hides verification detail.'
    $result = Invoke-MockedUpgrade $state::Clear $state::PendingHelperOperation $baselineOk ''
    Check-Receipt $result.receipt 'busy' 'pending-helper-operation' 'Newly pending helper operations block the result.'
    $result = Invoke-MockedUpgrade $state::Clear $state::RegistrationIndeterminate $baselineOk ''
    Check-Receipt $result.receipt 'indeterminate' 'installed-registration-unverified' 'Unreadable final registration is indeterminate.'
    $result = Invoke-MockedUpgrade $state::Clear $state::Clear $baselineOk 'helper-file-sharing-violation'
    Check ($result.trace -ceq 'state,baseline,exclusive,state') 'A known lock still gets a final state sample.'
    Check-Receipt $result.receipt 'busy' 'helper-file-sharing-violation' 'The known lock is preserved after the final state read.'

    # Exercise the real parameter binding, file probes and process exit using a disposable entrypoint.
    # Replace only host-state reads and trust verification with synthetic evidence.
    $replaced = @('Get-PilotInstallRoot', 'Get-PilotLocalServiceState', 'Get-PilotUpgradeState', 'Test-PinnedPilotFiles')
    $entryDefinitions = $definitions | Where-Object { $_.Name -cnotin $replaced }
    $entry = $ast.EndBlock.Statements | Where-Object { $_ -is [Management.Automation.Language.TryStatementAst] }
    $stubs = @'
function Get-PilotInstallRoot { Join-Path $PSScriptRoot 'Agent' }
function Get-PilotLocalServiceState { throw 'Synthetic test must never query service state.' }
function Get-PilotUpgradeState([string]$Helper, [string]$Product, [string]$Version) {
    switch ($Version) {
        '0.1.1' { return [Frontera.Packaging.HelperUpgradeState]::Clear }
        '0.1.2' { return [Frontera.Packaging.HelperUpgradeState]::HelperRunning }
        '0.1.3' { return [Frontera.Packaging.HelperUpgradeState]::RegistrationMismatch }
        default { throw 'Private synthetic host-state detail.' }
    }
}
function Test-PinnedPilotFiles($Root, $Pins, $Versions, $HelperObservations) {
    $expected = Import-Clixml -LiteralPath (Join-Path $PSScriptRoot 'expectations.xml')
    foreach ($name in $expected.Keys) { $HelperObservations[$name] = $expected[$name] }
    return @{ status = 'pinned-files-verified-offline' }
}
'@
    $entryFixture = Join-Path $workspace 'Test-SyntheticPilotHost.ps1'
    $fixtureLines = @(
        '#Requires -Version 5.1'
        $ast.ParamBlock.Extent.Text
        'Set-StrictMode -Version Latest'
        '$ErrorActionPreference = ''Stop'''
        $entryDefinitions.Extent.Text
        $stubs
        $entry.Extent.Text
    )
    [IO.File]::WriteAllText($entryFixture, ($fixtureLines -join [Environment]::NewLine))
    Export-Clixml -LiteralPath (Join-Path $workspace 'expectations.xml') -InputObject $expected
    foreach ($source in @('FronteraPackageAudit.cs', 'FronteraNativeReview.cs', 'FronteraHelperUpgradeProbe.cs')) {
        Copy-Item -LiteralPath (Join-Path $PSScriptRoot $source) -Destination $workspace
    }

    $child = Join-Path $PSHOME 'powershell.exe'
    $arguments = @(
        '-NoLogo', '-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', $entryFixture,
        '-SupervisedUpgradePreflight', '-ExpectedInstalledHelperProductCode', $product,
        '-ExpectedSignedAgentExeSha256', ('1' * 64), '-ExpectedSignedCompanionExeSha256', ('2' * 64),
        '-ExpectedSignedHelperExeSha256', ('3' * 64), '-ExpectedPublisherLeafDerSha256', ('4' * 64),
        '-ExpectedAgentVersion', '1.2.3', '-ExpectedCompanionVersion', '1.2.3'
    )
    $entryCases = @(
        @{ version = '0.1.1'; code = 0; status = 'no-blocker-observed'; reason = 'clear-at-sample' }
        @{ version = '0.1.2'; code = 1; status = 'busy'; reason = 'helper-running' }
        @{ version = '0.1.3'; code = 1; status = 'indeterminate'; reason = 'installed-product-mismatch' }
        @{ version = '0.1.4'; code = 1; status = 'indeterminate'; reason = 'preflight-unavailable' }
    )
    foreach ($case in $entryCases) {
        $lines = @(& $child @arguments -ExpectedInstalledHelperProductVersion $case.version 2>&1)
        $exitCode = $LASTEXITCODE
        Check ($exitCode -eq $case.code -and $lines.Count -eq 1 -and $lines[0] -is [string]) (
            "The process returns exit $($case.code) and one JSON line for $($case.reason).")
        Check-Receipt (ConvertFrom-Json -InputObject $lines[0]) $case.status $case.reason (
            "The serialized receipt for $($case.reason) contains only the exact status, reason and UTC time.")
    }
} finally {
    $resolved = (Resolve-Path -LiteralPath $workspace).ProviderPath
    if ($resolved -cne $workspace -or !$resolved.StartsWith($parent.FullName.TrimEnd('\') + '\', [StringComparison]::Ordinal)) {
        throw 'Unexpected test cleanup location.'
    }
    foreach ($entry in (Get-ChildItem -LiteralPath $resolved -Recurse -Force)) {
        if ($entry.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Unexpected reparse point in test scratch.' }
    }
    [IO.Directory]::Delete($resolved, $true)
}
Write-Output ("Frontera helper-upgrade preflight: {0} checks passed." -f $script:checks)
