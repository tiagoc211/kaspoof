# build-release.ps1 - package a versioned OemCfg release (G6).
# Produces OutDir\OemCfg-<version>\ , OemCfg-<version>.zip and .zip.sha256.
#
# Layout of OemCfg-<version>\ (deployed by install-release.ps1):
#   install-release.ps1
#   OemCfgLab\lab\...        runtime tree: OemCfg.ps1, edid-override.ps1,
#                            netcfg.ps1, audits/probes, driver\ (INF + install/
#                            sign scripts), uefi\ (stage-uefi.ps1, collect-uefi.ps1)
#   OemCfgData\cfgctl.exe    x64 user-mode identity layer
#   OemCfgData\procctl.exe   x64 process memory / thread-control layer
#   OemCfgData\driver\OemCfgFilter-x64.sys   x64 DiskDrive filter (UNSIGNED: the
#                            installer signs it on the target with a fresh local
#                            test cert; the private key never ships)
#   OemCfgData\uefi\oemcfg-x64.efi           x64 UEFI SMBIOS loader
#   docs\...                 README, decisions, residuals, threat-model,
#                            token-formats, signing, rename-plan, rnd-notes, v2-plan
#   RELEASE-NOTES.md         copied from -NotesFile when given
#   MANIFEST.txt             sha256 per file
#
# The package is test-signed by design (docs/decisions.md D-01): Secure Boot
# off + testsigning on are product requirements.
param(
    [string]$Version = '1.0.0',
    [string]$OutDir = 'C:\ProgramData\OemCfg\release',
    [string]$Repo = 'C:\OemCfgLab',
    [string]$Cfgctl = 'C:\ProgramData\OemCfg\cfgctl.exe',
    [string]$Procctl = 'C:\ProgramData\OemCfg\procctl.exe',
    [string]$DriverX64 = 'C:\ProgramData\OemCfg\driver\OemCfgFilter-x64.sys',
    [string]$UefiX64 = 'C:\ProgramData\OemCfg\uefi\oemcfg-x64.efi',
    [string]$NotesFile = ''
)
$ErrorActionPreference = 'Stop'
$name = 'OemCfg-' + $Version
$stage = Join-Path $OutDir $name
if (Test-Path -LiteralPath $stage) { Remove-Item -LiteralPath $stage -Recurse -Force }
New-Item -ItemType Directory -Force -Path $stage, (Join-Path $stage 'OemCfgLab\lab'), (Join-Path $stage 'OemCfgData'), (Join-Path $stage 'docs') | Out-Null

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
Copy-Into (Join-Path $Repo 'lab\final\OemCfg.ps1') 'OemCfgLab\lab\final\OemCfg.ps1'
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
Copy-Into $DriverX64 'OemCfgData\driver\OemCfgFilter-x64.sys'
Copy-Into $UefiX64 'OemCfgData\uefi\oemcfg-x64.efi'

# docs
foreach ($d in 'README.md', 'docs\decisions.md', 'docs\residuals.md', 'docs\threat-model.md', 'docs\token-formats.md', 'docs\signing.md', 'docs\rename-plan.md', 'docs\rnd-notes.md', 'docs\v2-plan.md') {
    $p = Join-Path $Repo $d
    if (Test-Path -LiteralPath $p) { Copy-Into $p ('docs\' + (Split-Path $d -Leaf)) }
}
if ($NotesFile -and (Test-Path -LiteralPath $NotesFile)) { Copy-Into $NotesFile 'RELEASE-NOTES.md' }
if (Test-Path -LiteralPath (Join-Path $Repo 'README.md')) { Copy-Into (Join-Path $Repo 'README.md') 'README.md' }

$notes = @(
    ('OemCfg ' + $Version + ' - HWID Lab v1 release'),
    ('built ' + (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')),
    '',
    'REQUIREMENTS: Secure Boot OFF, testsigning ON (self-signed test driver), VBS/HVCI OFF, BitLocker off/suspended.',
    'The filter driver ships UNSIGNED; install-release.ps1 signs it on the target machine with a fresh local',
    'test certificate (CN=OEM Configuration Filter) - see docs/signing.md (D-01: no certificate purchase).',
    '',
    'INSTALL (elevated PowerShell, from the extracted folder):',
    '  .\install-release.ps1            # copies files to C:\OemCfgLab + C:\ProgramData\OemCfg, signs driver, installs filter',
    '  C:\OemCfgLab\lab\final\OemCfg.ps1    # GUI -> New identity -> Apply -> Restart now',
    '  or:  powershell -File C:\OemCfgLab\lab\final\OemCfg.ps1 -Mode new-identity',
    '',
    'CLI: status | new-identity | restore | preflight | repair | deep-clean | backup-seed | restore-seed | profile-*',
    'GUI strings: en / pt-BR (auto by UI culture; -Lang en|pt-BR to force).',
    '',
    'FILES: OemCfgLab\lab (runtime tree), OemCfgData (cfgctl.exe, procctl.exe, unsigned x64 driver, x64 UEFI app), docs, MANIFEST.txt.'
)
Set-Content -LiteralPath (Join-Path $stage 'RELEASE-NOTES.txt') -Value $notes -Encoding UTF8

$manifest = @()
Get-ChildItem -LiteralPath $stage -Recurse -File | Sort-Object FullName | ForEach-Object {
    $rel = $_.FullName.Substring($stage.Length).TrimStart('\')
    $h = (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash.ToLower()
    $manifest += ($h + '  ' + $rel)
}
Set-Content -LiteralPath (Join-Path $stage 'MANIFEST.txt') -Value $manifest -Encoding ASCII

$zip = Join-Path $OutDir ($name + '.zip')
if (Test-Path -LiteralPath $zip) { Remove-Item -LiteralPath $zip -Force }
Compress-Archive -Path $stage -DestinationPath $zip -Force
$zipHash = (Get-FileHash -LiteralPath $zip -Algorithm SHA256).Hash.ToLower()
Set-Content -LiteralPath ($zip + '.sha256') -Value ($zipHash + '  ' + $name + '.zip') -Encoding ASCII

Write-Output ('release=' + $name)
Write-Output ('zip=' + $zip + ' bytes=' + (Get-Item -LiteralPath $zip).Length)
Write-Output ('zip_sha256=' + $zipHash)
Write-Output ('files=' + ((Get-ChildItem -LiteralPath $stage -Recurse -File | ForEach-Object { $_.FullName.Substring($stage.Length).TrimStart('\') }) -join ','))
Write-Output ('manifest_lines=' + $manifest.Count)
