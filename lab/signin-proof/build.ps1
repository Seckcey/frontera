# Builds the throwaway proof. Output goes to the folder given, never into the repository.
param([Parameter(Mandatory)][string]$Out)
$ErrorActionPreference = 'Stop'
$source = Join-Path $PSScriptRoot 'signin_proof.cpp'
New-Item -ItemType Directory -Force $Out | Out-Null
& 'C:\Program Files (x86)\Microsoft Visual Studio\18\BuildTools\Common7\Tools\Launch-VsDevShell.ps1' -Arch amd64 -HostArch amd64 -SkipAutomaticLocation | Out-Null
Push-Location $Out
try {
    cl.exe /nologo /std:c++20 /EHsc /MT /O1 /W4 /utf-8 /DUNICODE /D_UNICODE $source (Join-Path $PSScriptRoot '..\..\native\secure_console_observation.cpp') (Join-Path $PSScriptRoot '..\..\native\secure_console_capture.cpp') (Join-Path $PSScriptRoot '..\..\native\secure_console_page.cpp') (Join-Path $PSScriptRoot '..\..\native\staff_console_encoder.cpp') /Fe:signin_proof.exe /link /SUBSYSTEM:CONSOLE user32.lib advapi32.lib shcore.lib oleaut32.lib ole32.lib gdi32.lib bcrypt.lib windowscodecs.lib
    if ($LASTEXITCODE) { throw "Build failed: $LASTEXITCODE" }
    Get-Item signin_proof.exe | Select-Object Length, FullName | Format-List
} finally { Pop-Location }
