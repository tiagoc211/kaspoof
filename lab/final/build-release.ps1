# build-release.ps1 - build and package a versioned kaspoof release (G6/v2).
# Produces OutDir\kaspoof-<version>\ , kaspoof-<version>.zip, kaspoof-Setup-<version>.exe and sha256 files.
#
# By default all four x64 binaries are built from source under -Repo:
#   lab\CfgCtl.cpp, lab\ProcCtl.cpp, lab\driver\OemCfgFilter.c, lab\uefi\OemCfgUefi.c
# Use -UsePrebuilt to package existing binaries instead (or pass explicit paths).
#
# Layout of kaspoof-<version>\ (deployed by install-release.ps1):
#   install-release.ps1
#   OemCfgLab\lab\...        runtime tree: kaspoof.ps1, edid-override.ps1,
#                            netcfg.ps1, audits/probes, driver\ (INF + install/
#                            sign scripts), uefi\ (stage-uefi.ps1, collect-uefi.ps1)
#   OemCfgData\cfgctl.exe    x64 user-mode identity layer
#   OemCfgData\procctl.exe   x64 process memory / thread-control layer
#   OemCfgData\driver\OemCfgFilter-x64.sys   x64 DiskDrive filter (UNSIGNED: the
#                            installer signs it on the target with a fresh local
#                            test cert; the private key never ships)
#   OemCfgData\uefi\oemcfg-x64.efi           x64 UEFI SMBIOS loader
#   SOURCE-HASHES.txt        sha256 of the source inputs used for this build
#   RELEASE-NOTES.txt
#   MANIFEST.txt             sha256 per packaged file
#
# The package is test-signed by design (Secure Boot off + testsigning on).
param(
    [string]$Version = '2.1.4',
    [ValidateSet('x64', 'arm64')][string]$Arch = 'x64',
    [string]$OutDir = 'C:\ProgramData\OemCfg\release',
    [string]$Repo = 'C:\OemCfgLab',
    [string]$Cfgctl = '',
    [string]$Procctl = '',
    [string]$DriverX64 = '',
    [string]$UefiX64 = '',
    [string]$BuildDir = 'C:\ProgramData\OemCfg\release-build',
    [switch]$UsePrebuilt,
    [string]$NotesFile = ''
)
$ErrorActionPreference = 'Stop'
$suffix = if ($Arch -eq 'x64') { '' } else { '-' + $Arch }
$name = 'kaspoof-' + $Version + $suffix

function Require-File([string]$path) {
    if (-not (Test-Path -LiteralPath $path)) { throw "missing input: $path" }
}

if ($UsePrebuilt) {
    if (-not $Cfgctl) { $Cfgctl = 'C:\ProgramData\OemCfg\cfgctl.exe' }
    if (-not $Procctl) { $Procctl = 'C:\ProgramData\OemCfg\procctl.exe' }
    if (-not $DriverX64) { $DriverX64 = 'C:\ProgramData\OemCfg\driver\OemCfgFilter-' + $Arch + '.sys' }
    if (-not $UefiX64) { $UefiX64 = 'C:\ProgramData\OemCfg\uefi\oemcfg-' + $Arch + '.efi' }
    foreach ($p in @($Cfgctl, $Procctl, $DriverX64, $UefiX64)) { Require-File $p }
} else {
    $srcCfgCtl = Join-Path $Repo 'lab\CfgCtl.cpp'
    $srcProcCtl = Join-Path $Repo 'lab\ProcCtl.cpp'
    $srcDriver = Join-Path $Repo 'lab\driver\OemCfgFilter.c'
    $srcUefi = Join-Path $Repo 'lab\uefi\OemCfgUefi.c'
    foreach ($p in @($srcCfgCtl, $srcProcCtl, $srcDriver, $srcUefi)) { Require-File $p }
    foreach ($b in @(
        (Join-Path $Repo 'lab\build-cfgctl.ps1'),
        (Join-Path $Repo 'lab\build-procctl.ps1'),
        (Join-Path $Repo 'lab\driver\build-filter.ps1'),
        (Join-Path $Repo 'lab\uefi\build-uefi.ps1')
    )) { Require-File $b }

    if (Test-Path -LiteralPath $BuildDir) { Remove-Item -LiteralPath $BuildDir -Recurse -Force }
    New-Item -ItemType Directory -Force -Path $BuildDir, (Join-Path $BuildDir 'driver'), (Join-Path $BuildDir 'uefi') | Out-Null
    Copy-Item -LiteralPath $srcCfgCtl -Destination (Join-Path $BuildDir 'CfgCtl.cpp') -Force
    Copy-Item -LiteralPath $srcProcCtl -Destination (Join-Path $BuildDir 'ProcCtl.cpp') -Force
    Copy-Item -LiteralPath $srcDriver -Destination (Join-Path $BuildDir 'driver\OemCfgFilter.c') -Force
    Copy-Item -LiteralPath $srcUefi -Destination (Join-Path $BuildDir 'uefi\OemCfgUefi.c') -Force

    function Invoke-BuildStep([string]$label, [string]$script, [string[]]$scriptArgs) {
        $out = & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $script @scriptArgs 2>&1 | Out-String
        if ($LASTEXITCODE -ne 0) { throw ("build step " + $label + " failed (rc=" + $LASTEXITCODE + "): " + $out.Trim()) }
        $last = @($out -split "`r?`n" | Where-Object { $_.Trim() } | Select-Object -Last 1)
        Write-Output ("build[" + $label + "]: " + $(if ($last.Count) { $last[0].Trim() } else { 'ok' }))
    }

    $driverOutName = 'OemCfgFilter-' + $Arch + '.sys'
    $uefiOutName = 'oemcfg-' + $Arch + '.efi'
    Invoke-BuildStep 'cfgctl' (Join-Path $Repo 'lab\build-cfgctl.ps1') @('-Arch', $Arch, '-Root', $BuildDir)
    Invoke-BuildStep 'procctl' (Join-Path $Repo 'lab\build-procctl.ps1') @('-Arch', $Arch, '-Root', $BuildDir)
    Invoke-BuildStep 'driver' (Join-Path $Repo 'lab\driver\build-filter.ps1') @('-Arch', $Arch, '-Src', (Join-Path $BuildDir 'driver\OemCfgFilter.c'), '-Out', (Join-Path $BuildDir $driverOutName))
    Invoke-BuildStep 'uefi' (Join-Path $Repo 'lab\uefi\build-uefi.ps1') @('-Arch', $Arch, '-Src', (Join-Path $BuildDir 'uefi\OemCfgUefi.c'), '-Out', (Join-Path $BuildDir $uefiOutName))

    $Cfgctl = Join-Path $BuildDir 'cfgctl.exe'
    $Procctl = Join-Path $BuildDir 'procctl.exe'
    $DriverX64 = Join-Path $BuildDir ('OemCfgFilter-' + $Arch + '.sys')
    $UefiX64 = Join-Path $BuildDir ('oemcfg-' + $Arch + '.efi')
    foreach ($p in @($Cfgctl, $Procctl, $DriverX64, $UefiX64)) { Require-File $p }
}

$stage = Join-Path $OutDir $name
if (Test-Path -LiteralPath $stage) { Remove-Item -LiteralPath $stage -Recurse -Force }
New-Item -ItemType Directory -Force -Path $stage, (Join-Path $stage 'OemCfgLab\lab'), (Join-Path $stage 'OemCfgData') | Out-Null

function Copy-Into([string]$src, [string]$rel) {
    if (-not (Test-Path -LiteralPath $src)) { throw "missing input: $src" }
    $dst = Join-Path $stage $rel
    $dir = Split-Path -Parent $dst
    if (-not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Force -Path $dir | Out-Null }
    Copy-Item -LiteralPath $src -Destination $dst -Force
}

# installer
Copy-Into (Join-Path $Repo 'lab\final\install-release.ps1') 'install-release.ps1'

# runtime tree (OemCfgLab\lab\...)
Copy-Into (Join-Path $Repo 'lab\final\kaspoof.ps1') 'OemCfgLab\lab\final\kaspoof.ps1'
foreach ($t in 'edid-override.ps1', 'netcfg.ps1', 'consistency-check.ps1', 'leak-audit.ps1', 'fs-leak-audit.ps1', 'uefi-audit.ps1', 'ioctl-fuzz.ps1', 'wow64-probe.ps1', 'disk-probe.ps1') {
    Copy-Into (Join-Path $Repo ('lab\' + $t)) ('OemCfgLab\lab\' + $t)
}
foreach ($t in 'install-filter.ps1', 'sign-filter.ps1', 'OemCfgFilter.inf') {
    Copy-Into (Join-Path $Repo ('lab\driver\' + $t)) ('OemCfgLab\lab\driver\' + $t)
}
foreach ($t in 'stage-uefi.ps1', 'collect-uefi.ps1') {
    Copy-Into (Join-Path $Repo ('lab\uefi\' + $t)) ('OemCfgLab\lab\uefi\' + $t)
}

# binaries (x64)
Copy-Into $Cfgctl 'OemCfgData\cfgctl.exe'
Copy-Into $Procctl 'OemCfgData\procctl.exe'
Copy-Into $DriverX64 ('OemCfgData\driver\OemCfgFilter-' + $Arch + '.sys')
Copy-Into $UefiX64 ('OemCfgData\uefi\oemcfg-' + $Arch + '.efi')
$iconFile = Join-Path $Repo 'lab\final\kaspoof.ico'
Require-File $iconFile
Copy-Into $iconFile 'OemCfgLab\lab\final\kaspoof.ico'

# normal-app launcher (WinExe, requireAdministrator, no console)
# Prefer Roslyn csc from VS Build Tools so /deterministic works; fall back to
# the .NET Framework csc only if Roslyn is not installed.
$csc = $null
$cscDeterministic = $false
$vswhere = 'C:\Program Files (x86)\Microsoft Visual Studio\Installer\vswhere.exe'
if (Test-Path -LiteralPath $vswhere) {
    $vs = & $vswhere -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath | Select-Object -First 1
    if ($vs) {
        foreach ($rel in @('MSBuild\Current\Bin\Roslyn\csc.exe', 'MSBuild\Current\Bin\Roslyn\bincore\csc.exe')) {
            $cand = Join-Path $vs $rel
            if (Test-Path -LiteralPath $cand) { $csc = $cand; $cscDeterministic = $true; break }
        }
    }
}
if (-not $csc) {
    foreach ($cand in @(
        (Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'),
        (Join-Path $env:WINDIR 'Microsoft.NET\Framework\v4.0.30319\csc.exe')
    )) {
        if (Test-Path -LiteralPath $cand) { $csc = $cand; break }
    }
}
if (-not $csc) { throw 'csc.exe (.NET Framework 4.x) not found; cannot build kaspoof.exe launcher' }
$cscFlags = @('/nologo')
if ($cscDeterministic) { $cscFlags += '/deterministic+'; $cscFlags += '/debug-' }
$launcherSrc = Join-Path $Repo 'lab\final\KaspoofLauncher.cs'
$launcherManifest = Join-Path $Repo 'lab\final\KaspoofLauncher.manifest'
Require-File $launcherSrc
Require-File $launcherManifest
$launcherExe = Join-Path $stage 'OemCfgLab\kaspoof.exe'
$cout = & $csc @cscFlags /target:winexe /optimize+ "/win32manifest:$launcherManifest" "/win32icon:$iconFile" /r:System.Windows.Forms.dll "/out:$launcherExe" $launcherSrc 2>&1 | Out-String
if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $launcherExe)) {
    throw ("launcher build failed: " + $cout.Trim())
}
Write-Output ("built_launcher=" + $launcherExe + " csc=" + (Split-Path $csc -Leaf) + " deterministic=" + $cscDeterministic)

# optional docs (copied only when present)
$docCount = 0
foreach ($d in @('README.md', 'docs\v2-roadmap.md', 'docs\release-steps.md', 'docs\decisions.md', 'docs\residuals.md', 'docs\threat-model.md', 'docs\token-formats.md', 'docs\signing.md', 'docs\rename-plan.md', 'docs\rnd-notes.md', 'docs\v2-plan.md')) {
    $p = Join-Path $Repo $d
    if (Test-Path -LiteralPath $p) {
        $rel = if ($d -eq 'README.md') { 'README.md' } else { 'docs\' + (Split-Path $d -Leaf) }
        Copy-Into $p $rel
        $docCount++
    }
}
if ($NotesFile -and (Test-Path -LiteralPath $NotesFile)) { Copy-Into $NotesFile 'RELEASE-NOTES.md' }

$sourceHashLines = @()
foreach ($s in @('lab\CfgCtl.cpp', 'lab\ProcCtl.cpp', 'lab\driver\OemCfgFilter.c', 'lab\uefi\OemCfgUefi.c', 'lab\final\kaspoof.ps1', 'lab\final\kaspoof.ico', 'lab\netcfg.ps1', 'lab\edid-override.ps1', 'lab\consistency-check.ps1')) {
    $sp = Join-Path $Repo $s
    if (Test-Path -LiteralPath $sp) {
        $h = (Get-FileHash -LiteralPath $sp -Algorithm SHA256).Hash.ToLower()
        $sourceHashLines += ($h + '  ' + ($s -replace '\\', '/'))
    }
}
Set-Content -LiteralPath (Join-Path $stage 'SOURCE-HASHES.txt') -Value $sourceHashLines -Encoding ASCII

$notes = @(
    ('kaspoof ' + $Version + ' - HWID Lab v2 release'),
    'built: reproducible (source hashes in SOURCE-HASHES.txt)',
    '',
    'REQUIREMENTS: Secure Boot OFF, testsigning ON (self-signed test driver), VBS/HVCI OFF, BitLocker off/suspended.',
    'The filter driver ships UNSIGNED; install-release.ps1 signs it on the target machine with a fresh local',
    'test certificate (CN=OEM Configuration Filter).',
    '',
    'INSTALL (elevated PowerShell, from the extracted folder):',
    '  .\install-release.ps1            # copies files to C:\OemCfgLab + C:\ProgramData\OemCfg, signs driver, installs filter',
    '  C:\OemCfgLab\kaspoof.exe                # GUI -> New identity -> Apply -> Restart now',
    '  or:  powershell -File C:\OemCfgLab\lab\final\kaspoof.ps1 -Mode new-identity',
    '',
    'VERIFY AFTER RESTART:',
    '  powershell -File C:\OemCfgLab\lab\final\kaspoof.ps1 -Mode verify',
    '  powershell -File C:\OemCfgLab\lab\final\kaspoof.ps1 -Mode verify -Json',
    '',
    'CLI: status | verify | new-identity | restore | deep-clean | preflight | repair | backup-seed | restore-seed | profile-*',
    'GUI: English.',
    '',
    'FILES: OemCfgLab\lab (runtime tree), OemCfgData (cfgctl.exe, procctl.exe, unsigned x64 driver, x64 UEFI app), SOURCE-HASHES.txt, MANIFEST.txt.'
)
Set-Content -LiteralPath (Join-Path $stage 'RELEASE-NOTES.txt') -Value $notes -Encoding UTF8

$manifest = @()
$stageFiles = @(Get-ChildItem -LiteralPath $stage -Recurse -File | ForEach-Object {
    [pscustomobject]@{ File = $_; Rel = $_.FullName.Substring($stage.Length).TrimStart('\') }
} | Sort-Object Rel)
foreach ($sf in $stageFiles) {
    $h = (Get-FileHash -LiteralPath $sf.File.FullName -Algorithm SHA256).Hash.ToLower()
    $manifest += ($h + '  ' + $sf.Rel)
}
Set-Content -LiteralPath (Join-Path $stage 'MANIFEST.txt') -Value $manifest -Encoding ASCII

$zip = Join-Path $OutDir ($name + '.zip')
if (Test-Path -LiteralPath $zip) { Remove-Item -LiteralPath $zip -Force }
# Deterministic zip: sorted entries, normalized forward slashes, fixed timestamp,
# fixed deflate level. Compress-Archive embeds file mtimes and is not reproducible.
Add-Type -AssemblyName System.IO.Compression
$fixedZipTime = [DateTimeOffset]::Parse('2000-01-01T00:00:00+00:00')
$zipEntries = @(Get-ChildItem -LiteralPath $stage -Recurse -File | ForEach-Object {
    [pscustomobject]@{ File = $_; Rel = ($name + '/' + $_.FullName.Substring($stage.Length).TrimStart('\').Replace('\', '/')) }
} | Sort-Object Rel)
$zipFs = [IO.File]::Open($zip, [IO.FileMode]::Create, [IO.FileAccess]::ReadWrite, [IO.FileShare]::None)
try {
    $zipArc = New-Object IO.Compression.ZipArchive($zipFs, [IO.Compression.ZipArchiveMode]::Create, $false)
    try {
        foreach ($ze in $zipEntries) {
            $entry = $zipArc.CreateEntry($ze.Rel, [IO.Compression.CompressionLevel]::Optimal)
            $entry.LastWriteTime = $fixedZipTime
            $in = [IO.File]::OpenRead($ze.File.FullName)
            try {
                $out = $entry.Open()
                try { $in.CopyTo($out) } finally { $out.Dispose() }
            } finally { $in.Dispose() }
        }
    } finally { $zipArc.Dispose() }
} finally { $zipFs.Dispose() }
$zipHash = (Get-FileHash -LiteralPath $zip -Algorithm SHA256).Hash.ToLower()
Set-Content -LiteralPath ($zip + '.sha256') -Value ($zipHash + '  ' + $name + '.zip') -Encoding ASCII

# single-file self-extracting installer (embeds the release zip)
$setupSrc = Join-Path $Repo 'lab\final\KaspoofSetup.cs'
$setupManifest = Join-Path $Repo 'lab\final\KaspoofSetup.manifest'
Require-File $setupSrc
Require-File $setupManifest
$setupExe = Join-Path $OutDir ('kaspoof-Setup-' + $Version + $suffix + '.exe')
if (Test-Path -LiteralPath $setupExe) { Remove-Item -LiteralPath $setupExe -Force }
$sout = & $csc @cscFlags /target:winexe /optimize+ "/win32manifest:$setupManifest" "/win32icon:$iconFile" /r:System.Windows.Forms.dll /r:System.IO.Compression.FileSystem.dll "/resource:$zip,KaspoofPayload.zip" "/out:$setupExe" $setupSrc 2>&1 | Out-String
if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $setupExe)) {
    throw ("setup build failed: " + $sout.Trim())
}
$setupHash = (Get-FileHash -LiteralPath $setupExe -Algorithm SHA256).Hash.ToLower()
Set-Content -LiteralPath ($setupExe + '.sha256') -Value ($setupHash + '  ' + (Split-Path -Leaf $setupExe)) -Encoding ASCII

Write-Output ('release=' + $name)
Write-Output ('zip=' + $zip + ' bytes=' + (Get-Item -LiteralPath $zip).Length)
Write-Output ('zip_sha256=' + $zipHash)
Write-Output ('setup=' + $setupExe + ' bytes=' + (Get-Item -LiteralPath $setupExe).Length)
Write-Output ('setup_sha256=' + $setupHash)
Write-Output ('files=' + ((Get-ChildItem -LiteralPath $stage -Recurse -File | ForEach-Object { $_.FullName.Substring($stage.Length).TrimStart('\') }) -join ','))
Write-Output ('manifest_lines=' + $manifest.Count)
Write-Output ('docs_copied=' + $docCount)
Write-Output ('driver_sha256=' + (Get-FileHash -LiteralPath (Join-Path $stage ('OemCfgData\driver\OemCfgFilter-' + $Arch + '.sys')) -Algorithm SHA256).Hash.ToLower())
Write-Output ('uefi_sha256=' + (Get-FileHash -LiteralPath (Join-Path $stage ('OemCfgData\uefi\oemcfg-' + $Arch + '.efi')) -Algorithm SHA256).Hash.ToLower())
