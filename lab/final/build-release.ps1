# build-release.ps1
param(
    [string]$Version = '5.0.1',
    [ValidateSet('x64', 'arm64')][string]$Arch = 'x64',
    [string]$OutDir = 'C:\ProgramData\Microsoft\Windows\CacheData\release',
    [string]$Repo = '',
    [string]$Cfgctl = '',
    [string]$Procctl = '',
    [string]$UefiX64 = '',
    [string]$FilterDriver = '',
    [string]$Loader = '',
    [string]$VulnDriver = '',
    [string]$BuildDir = 'C:\ProgramData\Microsoft\Windows\CacheData\release-build',
    [switch]$UsePrebuilt,
    [string]$NotesFile = ''
)
$ErrorActionPreference = 'Stop'
if (-not $Repo) { $Repo = Split-Path -Parent (Split-Path -Parent $PSScriptRoot) }
$suffix = if ($Arch -eq 'x64') { '' } else { '-' + $Arch }
$name = 'kaspoof-' + $Version + $suffix
$byovd = ($Arch -eq 'x64')

function Require-File([string]$path) {
    if (-not (Test-Path -LiteralPath $path)) { throw "missing input: $path" }
}

if ($UsePrebuilt) {
    if (-not $Cfgctl) { $Cfgctl = 'C:\ProgramData\Microsoft\Windows\CacheData\devctl.exe' }
    if (-not $Procctl) { $Procctl = 'C:\ProgramData\Microsoft\Windows\CacheData\procmod.exe' }
    if (-not $UefiX64) { $UefiX64 = 'C:\ProgramData\Microsoft\Windows\CacheData\uefi\fwcfg-' + $Arch + '.efi' }
    if ($byovd) {
        if (-not $FilterDriver) { $FilterDriver = 'C:\ProgramData\Microsoft\Windows\CacheData\driver\storflt.sys' }
        if (-not $Loader) { $Loader = 'C:\ProgramData\Microsoft\Windows\CacheData\drvldr.exe' }
        if (-not $VulnDriver) { $VulnDriver = 'C:\ProgramData\Microsoft\Windows\CacheData\driver\iqvw64e.sys' }
    }
    $need = @($Cfgctl, $Procctl, $UefiX64)
    if ($byovd) { $need += @($FilterDriver, $Loader, $VulnDriver) }
    foreach ($p in $need) { Require-File $p }
} else {
    $srcCfgCtl = Join-Path $Repo 'lab\CfgCtl.cpp'
    $srcProcCtl = Join-Path $Repo 'lab\ProcCtl.cpp'
    $srcUefi = Join-Path $Repo 'lab\uefi\OemCfgUefi.c'
    foreach ($p in @($srcCfgCtl, $srcProcCtl, $srcUefi)) { Require-File $p }
    $buildScripts = @(
        (Join-Path $Repo 'lab\build-cfgctl.ps1'),
        (Join-Path $Repo 'lab\build-procctl.ps1'),
        (Join-Path $Repo 'lab\uefi\build-uefi.ps1')
    )
    if ($byovd) {
        $srcFilter = Join-Path $Repo 'lab\driver\OemCfgFilter.c'
        $srcFilterHeader = Join-Path $Repo 'lab\driver\OemCfgNet.h'
        $srcRuntime = Join-Path $Repo 'lab\driver\OemCfgRuntime.c'
        $srcRuntimeHdr = Join-Path $Repo 'lab\driver\OemCfgRuntime.h'
        $srcLoader = Join-Path $Repo 'lab\driver\byovd\OemCfgLoader.cpp'
        $srcVuln = Join-Path $Repo 'lab\driver\byovd\iqvw64e.sys'
        foreach ($p in @($srcFilter, $srcFilterHeader, $srcRuntime, $srcRuntimeHdr, $srcLoader, $srcVuln)) { Require-File $p }
        $buildScripts += @(
            (Join-Path $Repo 'lab\driver\build-filter.ps1'),
            (Join-Path $Repo 'lab\driver\byovd\build-loader.ps1')
        )
    }
    foreach ($b in $buildScripts) { Require-File $b }

    if (Test-Path -LiteralPath $BuildDir) { Remove-Item -LiteralPath $BuildDir -Recurse -Force }
    New-Item -ItemType Directory -Force -Path $BuildDir, (Join-Path $BuildDir 'uefi') | Out-Null
    Copy-Item -LiteralPath $srcCfgCtl -Destination (Join-Path $BuildDir 'CfgCtl.cpp') -Force
    Copy-Item -LiteralPath $srcProcCtl -Destination (Join-Path $BuildDir 'ProcCtl.cpp') -Force
    Copy-Item -LiteralPath $srcUefi -Destination (Join-Path $BuildDir 'uefi\OemCfgUefi.c') -Force

    function Invoke-BuildStep([string]$label, [string]$script, [string[]]$scriptArgs) {
        $out = & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $script @scriptArgs 2>&1 | Out-String
        if ($LASTEXITCODE -ne 0) { throw ("build step " + $label + " failed (rc=" + $LASTEXITCODE + "): " + $out.Trim()) }
        $last = @($out -split "`r?`n" | Where-Object { $_.Trim() } | Select-Object -Last 1)
        Write-Output ("build[" + $label + "]: " + $(if ($last.Count) { $last[0].Trim() } else { 'ok' }))
    }

    $uefiOutName = 'fwcfg-' + $Arch + '.efi'
    Invoke-BuildStep 'cfgctl' (Join-Path $Repo 'lab\build-cfgctl.ps1') @('-Arch', $Arch, '-Root', $BuildDir)
    Invoke-BuildStep 'procctl' (Join-Path $Repo 'lab\build-procctl.ps1') @('-Arch', $Arch, '-Root', $BuildDir)
    Invoke-BuildStep 'uefi' (Join-Path $Repo 'lab\uefi\build-uefi.ps1') @('-Arch', $Arch, '-Src', (Join-Path $BuildDir 'uefi\OemCfgUefi.c'), '-Out', (Join-Path $BuildDir $uefiOutName))
    if ($byovd) {
        Invoke-BuildStep 'filter' (Join-Path $Repo 'lab\driver\build-filter.ps1') @('-Src', $srcFilter, '-RuntimeSrc', $srcRuntime, '-Out', (Join-Path $BuildDir 'storflt.sys'), '-Arch', 'x64')
        Invoke-BuildStep 'loader' (Join-Path $Repo 'lab\driver\byovd\build-loader.ps1') @('-Src', $srcLoader, '-Out', (Join-Path $BuildDir 'drvldr.exe'), '-FilterSys', (Join-Path $BuildDir 'storflt.sys'), '-VulnSys', $srcVuln, '-Arch', 'x64')
    }

    $Cfgctl = Join-Path $BuildDir 'devctl.exe'
    $Procctl = Join-Path $BuildDir 'procmod.exe'
    $UefiX64 = Join-Path $BuildDir ('fwcfg-' + $Arch + '.efi')
    $need = @($Cfgctl, $Procctl, $UefiX64)
    if ($byovd) {
        $FilterDriver = Join-Path $BuildDir 'storflt.sys'
        $Loader = Join-Path $BuildDir 'drvldr.exe'
        $VulnDriver = Join-Path $Repo 'lab\driver\byovd\iqvw64e.sys'
        $need += @($FilterDriver, $Loader, $VulnDriver)
    }
    foreach ($p in $need) { Require-File $p }
}

$stage = Join-Path $OutDir $name
if (Test-Path -LiteralPath $stage) { Remove-Item -LiteralPath $stage -Recurse -Force }
New-Item -ItemType Directory -Force -Path $stage, (Join-Path $stage 'app\sys\uefi'), (Join-Path $stage 'data\uefi') | Out-Null

function Copy-Into([string]$src, [string]$rel) {
    if (-not (Test-Path -LiteralPath $src)) { throw "missing input: $src" }
    $dst = Join-Path $stage $rel
    $dir = Split-Path -Parent $dst
    if (-not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Force -Path $dir | Out-Null }
    Copy-Item -LiteralPath $src -Destination $dst -Force
}

# installer
Copy-Into (Join-Path $Repo 'lab\final\install-release.ps1') 'install-release.ps1'

# runtime tree (neutral names: app\sys\...)
Copy-Into (Join-Path $Repo 'lab\final\kaspoof.ps1') 'app\sys\host.ps1'
$runtimeMap = @{
    'edid-override.ps1' = 'displaycfg.ps1'
    'netcfg.ps1' = 'netapply.ps1'
    'consistency-check.ps1' = 'diag.ps1'
    'full-audit.ps1' = 'full-audit.ps1'
    'leak-audit.ps1' = 'audit-r.ps1'
    'fs-leak-audit.ps1' = 'audit-f.ps1'
    'footprint-audit.ps1' = 'footprint.ps1'
    'uefi-audit.ps1' = 'uefi-audit.ps1'
    'ioctl-fuzz.ps1' = 'ioctl-fuzz.ps1'
    'wow64-probe.ps1' = 'wow64-probe.ps1'
    'disk-probe.ps1' = 'disk-probe.ps1'
}
foreach ($t in @($runtimeMap.Keys)) {
    Copy-Into (Join-Path $Repo ('lab\' + $t)) ('app\sys\' + $runtimeMap[$t])
}
foreach ($t in 'stage-uefi.ps1', 'collect-uefi.ps1') {
    $dstName = if ($t -eq 'stage-uefi.ps1') { 'stage.ps1' } else { 'collect.ps1' }
    Copy-Into (Join-Path $Repo ('lab\uefi\' + $t)) ('app\sys\uefi\' + $dstName)
}

# binaries (x64 / arm64)
Copy-Into $Cfgctl 'data\devctl.exe'
Copy-Into $Procctl 'data\procmod.exe'
Copy-Into $UefiX64 ('data\uefi\fwcfg-' + $Arch + '.efi')
if ($byovd) {
    Copy-Into $Loader 'data\drvldr.exe'
}
$iconFile = Join-Path $Repo 'lab\final\kaspoof.ico'
Require-File $iconFile
Copy-Into $iconFile 'app\app.ico'

# normal-app launcher (WinExe, requireAdministrator, no console)
# Prefer Roslyn csc from VS Build Tools so /deterministic works; fall back to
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
if (-not $csc) { throw 'csc.exe (.NET Framework 4.x) not found; cannot build application launcher' }
$cscFlags = @('/nologo')
if ($cscDeterministic) { $cscFlags += '/deterministic+'; $cscFlags += '/debug-' }
$launcherSrc = Join-Path $Repo 'lab\final\KaspoofLauncher.cs'
$launcherManifest = Join-Path $Repo 'lab\final\KaspoofLauncher.manifest'
Require-File $launcherSrc
Require-File $launcherManifest
$launcherExe = Join-Path $stage 'app\winapp.exe'
$cout = & $csc @cscFlags /target:winexe /optimize+ "/win32manifest:$launcherManifest" "/win32icon:$iconFile" /r:System.Windows.Forms.dll "/out:$launcherExe" $launcherSrc 2>&1 | Out-String
if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $launcherExe)) {
    throw ("launcher build failed: " + $cout.Trim())
}
Write-Output ("built_launcher=" + $launcherExe + " csc=" + (Split-Path $csc -Leaf) + " deterministic=" + $cscDeterministic)

# Version stamps (deterministic) let installer/status/preflight/verify detect
# legacy or mixed-version installs (e.g. 5.0.1 runtime vs old ProgramData).
$versionText = "version=" + $Version + "`r`n"
foreach ($vrel in @('VERSION.txt', 'app\VERSION.txt', 'data\VERSION.txt')) {
    $vpath = Join-Path $stage $vrel
    $vdir = Split-Path -Parent $vpath
    if (-not (Test-Path -LiteralPath $vdir)) { New-Item -ItemType Directory -Force -Path $vdir | Out-Null }
    [IO.File]::WriteAllText($vpath, $versionText, [Text.Encoding]::ASCII)
}

$sourceHashLines = @()
$sourceList = @('lab\CfgCtl.cpp', 'lab\ProcCtl.cpp', 'lab\uefi\OemCfgUefi.c', 'lab\final\kaspoof.ps1', 'lab\final\kaspoof.ico', 'lab\netcfg.ps1', 'lab\edid-override.ps1', 'lab\consistency-check.ps1', 'lab\footprint-audit.ps1', 'lab\full-audit.ps1')
if ($byovd) { $sourceList += @('lab\driver\OemCfgFilter.c', 'lab\driver\OemCfgRuntime.c', 'lab\driver\OemCfgRuntime.h', 'lab\driver\OemCfgNet.h', 'lab\driver\byovd\OemCfgLoader.cpp', 'lab\driver\byovd\iqvw64e.sys') }
foreach ($s in $sourceList) {
    $sp = Join-Path $Repo $s
    if (Test-Path -LiteralPath $sp) {
        $h = (Get-FileHash -LiteralPath $sp -Algorithm SHA256).Hash.ToLower()
        $sourceHashLines += ($h + '  ' + ($s -replace '\\', '/'))
    }
}
Set-Content -LiteralPath (Join-Path $stage 'SOURCE-HASHES.txt') -Value $sourceHashLines -Encoding ASCII

$notes = @(
    ('kaspoof ' + $Version + ' (' + $Arch + ')'),
    '',
    'Files: app\sys, data, VERSION.txt, MANIFEST.txt, SOURCE-HASHES.txt.',
    'CLI: status | verify | new-identity | load-driver | unload-driver | restore | deep-clean | preflight | posture | repair | backup-seed | restore-seed | profile-*'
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
$sout = & $csc @cscFlags /target:winexe /optimize+ "/win32manifest:$setupManifest" "/win32icon:$iconFile" /r:System.Windows.Forms.dll /r:System.IO.Compression.FileSystem.dll "/resource:$zip,Payload.zip" "/out:$setupExe" $setupSrc 2>&1 | Out-String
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
Write-Output ('uefi_sha256=' + (Get-FileHash -LiteralPath (Join-Path $stage ('data\uefi\fwcfg-' + $Arch + '.efi')) -Algorithm SHA256).Hash.ToLower())
