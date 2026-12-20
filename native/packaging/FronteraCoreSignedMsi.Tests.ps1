#Requires -Version 5.1
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$PriorSignedMsi,
    [Parameter(Mandatory)][ValidatePattern('\A[0-9a-fA-F]{64}\z')][string]$ExpectedPriorSignedMsiSha256,
    # An unsigned pilot that carries the programs for the Windows screen, from Milepost's Build-FronteraPilot.ps1.
    [string]$ConsoleMsi
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$script:checks = 0

function Check([bool]$Condition, [string]$Name) {
    if (!$Condition) { throw $Name }
    $script:checks++
}

function Refuse([string]$Expected, [string]$Name, [scriptblock]$Operation) {
    try { $null = & $Operation }
    catch {
        $message = $_.Exception.GetBaseException().Message
        Check ($message -match $Expected) ($Name + ' returned the wrong refusal. ' + $message)
        return
    }
    throw ('Unexpected acceptance: ' + $Name)
}

function Get-Hash([string]$Path) {
    return (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant()
}

function Compare-Fixtures([string]$Original, [string]$Candidate) {
    return [Frontera.Packaging.CoreSignedMsi]::Compare($Original, [IO.FileInfo]::new($Original).Length,
        $Candidate, [IO.FileInfo]::new($Candidate).Length)
}

function Copy-Fixture([string]$Label, [string]$Original) {
    $directory = [IO.Directory]::CreateDirectory((Join-Path $workspace $Label))
    $path = Join-Path $directory.FullName 'agent-template-core.msi'
    [IO.File]::Copy($Original, $path)
    return $path
}

function Remove-TestDirectory([IO.DirectoryInfo]$Directory) {
    if ($Directory.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Unexpected reparse point in test scratch.' }
    foreach ($entry in $Directory.EnumerateFileSystemInfos()) {
        if ($entry.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Unexpected reparse point in test scratch.' }
        if ($entry -is [IO.DirectoryInfo]) { Remove-TestDirectory $entry }
        else { [IO.File]::Delete($entry.FullName) }
    }
    [IO.Directory]::Delete($Directory.FullName, $false)
}

if (!('Frontera.Packaging.CoreSignedMsi' -as [type])) {
    Add-Type -Path (Join-Path $PSScriptRoot 'FronteraCoreSignedMsi.cs')
}
if (!('Frontera.Packaging.NativeReview' -as [type])) {
    Add-Type -Path (Join-Path $PSScriptRoot 'FronteraNativeReview.cs')
}
if (!('CoreMsiTestStorage' -as [type])) {
    Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
using System.Runtime.InteropServices.ComTypes;

public static class CoreMsiTestStorage
{
    [ComImport, Guid("0000000b-0000-0000-c000-000000000046"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    private interface IWritableStorage
    {
        void CreateStream([MarshalAs(UnmanagedType.LPWStr)] string name, int mode, int zero, int zero2, out IStream stream);
        void OpenStream([MarshalAs(UnmanagedType.LPWStr)] string name, IntPtr reserved, int mode, int zero, out IStream stream);
        void CreateStorage([MarshalAs(UnmanagedType.LPWStr)] string name, int mode, int zero, int zero2, out IWritableStorage storage);
        void OpenStorage();
        void CopyTo();
        void MoveElementTo();
        void Commit(int flags);
        void Revert();
        void EnumElements();
        void DestroyElement([MarshalAs(UnmanagedType.LPWStr)] string name);
        void RenameElement();
        void SetElementTimes();
        void SetClass(ref Guid clsid);
    }

    [DllImport("ole32.dll", ExactSpelling = true, CharSet = CharSet.Unicode)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern int StgOpenStorage(string path, IntPtr priority, int mode,
        IntPtr exclude, int zero, out IWritableStorage storage);

    public static void Edit(string path, string action, string name, int offset)
    {
        IWritableStorage root = null, child = null;
        IStream stream = null;
        const int readWrite = 0x12;
        try
        {
            Marshal.ThrowExceptionForHR(StgOpenStorage(path, IntPtr.Zero, readWrite, IntPtr.Zero, 0, out root));
            if (action == "remove") root.DestroyElement(name);
            else if (action == "class") { Guid clsid = Guid.Empty; root.SetClass(ref clsid); }
            else if (action == "storage") root.CreateStorage(name, readWrite, 0, 0, out child);
            else
            {
                if (action == "extra") root.CreateStream(name, readWrite, 0, 0, out stream);
                else root.OpenStream(name, IntPtr.Zero, readWrite, 0, out stream);
                if (action == "fake")
                {
                    stream.SetSize(0);
                    stream.Write(new byte[] { 0x01, 0x02, 0x03, 0x04 }, 4, IntPtr.Zero);
                }
                else if (action == "extra") stream.Write(new byte[] { 1 }, 1, IntPtr.Zero);
                else
                {
                    var value = new byte[1];
                    stream.Seek(offset, 0, IntPtr.Zero);
                    stream.Read(value, 1, IntPtr.Zero);
                    stream.Seek(offset, 0, IntPtr.Zero);
                    value[0] ^= 1;
                    stream.Write(value, 1, IntPtr.Zero);
                }
            }
            if (stream != null) { Marshal.FinalReleaseComObject(stream); stream = null; }
            root.Commit(0);
        }
        finally
        {
            if (stream != null) Marshal.FinalReleaseComObject(stream);
            if (child != null) Marshal.FinalReleaseComObject(child);
            if (root != null) Marshal.FinalReleaseComObject(root);
        }
    }
}
'@
}

$sourceHash = Get-Hash $PriorSignedMsi
Check ($sourceHash -ieq $ExpectedPriorSignedMsiSha256) 'The predecessor matches its supplied test fixture pin.'
$audit = Join-Path $PSScriptRoot 'Test-FronteraCoreSignedMsi.ps1'
$pack = [Frontera.Packaging.CoreSignedMsi].GetMethod('PackedName', [Reflection.BindingFlags]'Static,NonPublic')
$cabinet = $pack.Invoke($null, [object[]]@('core.cab'))
$table = [string][char]0x4840 + $pack.Invoke($null, [object[]]@('Property'))
$binary = $pack.Invoke($null, [object[]]@('Binary.CompanionUpdateHelper'))
$signature = [string][char]5 + 'DigitalSignature'
$signatureEx = [string][char]5 + 'MsiDigitalSignatureEx'
$summary = [string][char]5 + 'SummaryInformation'

$localProfile = [Environment]::GetFolderPath([Environment+SpecialFolder]::LocalApplicationData)
$testParent = Get-Item -LiteralPath (Join-Path $localProfile 'Temp') -Force
if ($testParent -isnot [IO.DirectoryInfo] -or $testParent.FullName -notmatch '\A[A-Za-z]:\\' -or
    [IO.DriveInfo]::new($testParent.Root.FullName).DriveType -ne [IO.DriveType]::Fixed) { throw 'Use the fixed local user profile temp directory.' }
for ($part = $testParent; $null -ne $part; $part = $part.Parent) {
    if ($part.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'The test temp path must be ordinary.' }
}
$workspace = Join-Path $testParent.FullName ('frontera-core-msi-storage-test-' + [guid]::NewGuid().ToString('N'))
[Frontera.Packaging.NativeReview]::CreateNewDirectory($workspace)
try {
    $projection = Copy-Fixture 'unsigned-projection' $PriorSignedMsi
    [CoreMsiTestStorage]::Edit($projection, 'remove', $signature, 0)
    [CoreMsiTestStorage]::Edit($projection, 'remove', $signatureEx, 0)
    # Structural comparison only. The projection is not an independently reviewed unsigned package.
    $streamCount = Compare-Fixtures $projection $PriorSignedMsi
    Check ($streamCount -gt 12) 'The predecessor and its test projection compare across the full logical inventory.'

    $fake = Copy-Fixture 'invalid-signature' $PriorSignedMsi
    [CoreMsiTestStorage]::Edit($fake, 'fake', $signature, 0)
    Check ((Compare-Fixtures $projection $fake) -eq $streamCount) 'A signature-only structural match cannot attest signature validity.'
    $inputs = @{
        MsiPath = $projection; ExpectedMsiSha256 = Get-Hash $projection
        SignedMsiPath = $fake; ExpectedSignedMsiSha256 = Get-Hash $fake
    }
    Refuse 'Strict offline publisher and timestamp' 'Fake nonempty signature streams cannot pass the public audit.' { & $audit @inputs }

    foreach ($mutation in @(
        @('summary', 'flip', $summary, 0, 'contents differ'),
        @('table', 'flip', $table, 0, 'contents differ'),
        @('cabinet', 'flip', $cabinet, 4096, 'contents differ'),
        @('embedded-binary', 'flip', $binary, 0, 'contents differ'),
        @('extra-stream', 'extra', 'UnexpectedFixtureStream', 0, 'stream inventory'),
        @('substorage', 'storage', 'UnexpectedFixtureStorage', 0, 'class or element inventory'),
        @('other-class', 'class', '', 0, 'class or element inventory'),
        @('missing-extension', 'remove', $signatureEx, 0, 'lacks the two expected')
    )) {
        $label, $action, $name, $offset, $expected = $mutation
        $edited = Copy-Fixture $label $fake
        [CoreMsiTestStorage]::Edit($edited, $action, $name, $offset)
        Refuse $expected ('Structural audit refused ' + $label) { Compare-Fixtures $projection $edited }
        [IO.File]::Delete($edited)
    }
    $badCabinet = Copy-Fixture 'bad-cabinet-count' $projection
    [CoreMsiTestStorage]::Edit($badCabinet, 'flip', $cabinet, 28)
    Refuse '16 Milepost core members' 'An invalid cabinet member count fails the unsigned shape gate.' {
        Compare-Fixtures $badCabinet $fake
    }
    Refuse 'unsigned MSI contains signature streams' 'A signed package cannot serve as an unsigned baseline.' {
        Compare-Fixtures $fake $PriorSignedMsi
    }

    foreach ($pinName in @('ExpectedMsiSha256', 'ExpectedSignedMsiSha256')) {
        $bad = $inputs.Clone()
        $bad[$pinName] = '0' * 64
        Refuse 'independent SHA-256 pin' ('Wrong public pin rejected for ' + $pinName) { & $audit @bad }
    }
    $bad = $inputs.Clone()
    $bad.ExpectedSignedMsiSha256 = $bad.ExpectedMsiSha256
    Refuse 'must be distinct' 'Identical expected package pins are rejected.' { & $audit @bad }
    $bad = $inputs.Clone()
    $bad.SignedMsiPath = $bad.MsiPath
    Refuse 'must be distinct' 'The same path cannot serve as both packages.' { & $audit @bad }
    $bad.SignedMsiPath = Join-Path $workspace 'wrong.msi'
    Refuse 'must be named agent-template-core' 'Alternate filenames are rejected before access.' { & $audit @bad }

    $linkedPath = Join-Path ([IO.Directory]::CreateDirectory((Join-Path $workspace 'hardlink'))).FullName 'agent-template-core.msi'
    $null = New-Item -ItemType HardLink -Path $linkedPath -Target $fake
    $bad.SignedMsiPath = $linkedPath
    Refuse 'without aliases' 'A hard-linked MSI is rejected.' { & $audit @bad }
    [IO.File]::Delete($linkedPath)
    $large = Copy-Fixture 'size-limit' $projection
    $sizeFixture = [IO.File]::Open($large, 'Open', 'Write', 'None')
    try { $sizeFixture.SetLength(30000000) } finally { $sizeFixture.Dispose() }
    $bad.SignedMsiPath = $large
    Refuse 'below 30,000,000 bytes' 'The configured size boundary is exclusive.' { & $audit @bad }
    if ($ConsoleMsi) {
        $pilot = Copy-Fixture 'console-unsigned' $ConsoleMsi
        $trailer = Copy-Fixture 'console-signed' $ConsoleMsi
        foreach ($name in $signature, $signatureEx) {
            [CoreMsiTestStorage]::Edit($trailer, 'extra', $name, 0)
            [CoreMsiTestStorage]::Edit($trailer, 'fake', $name, 0)
        }
        $console = @{
            MsiPath = $pilot; ExpectedMsiSha256 = Get-Hash $pilot
            SignedMsiPath = $trailer; ExpectedSignedMsiSha256 = Get-Hash $trailer
        }
        Refuse 'Strict offline publisher and timestamp' 'The pilot with the console programs fits in everything but its signature.' { & $audit @console -Console }
        Refuse 'below 30,000,000 bytes|16 Milepost core members|File table|class or element' 'The console programs are refused in an ordinary package.' { & $audit @console }
        Refuse 'with the 21 Milepost core members' 'An ordinary package is refused as a pilot with console programs.' { & $audit @inputs -Console }
    }
    Check ((Get-Hash $PriorSignedMsi) -ceq $sourceHash) 'The genuine predecessor stayed byte-for-byte unchanged.'
    Write-Output "Frontera core MSI offline audit: $script:checks checks passed ($streamCount unchanged storage streams)."
} finally {
    $scratch = Get-Item -LiteralPath $workspace -Force
    if ($scratch.FullName -ine $workspace -or $scratch.Parent.FullName -ine $testParent.FullName) {
        throw 'Test scratch no longer resolves to its original location.'
    }
    Remove-TestDirectory $scratch
}
