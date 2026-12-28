# build-release.ps1 - package a versioned hwid-lab release (G6).
# Creates OutDir\HwidLab-<version>\ + HwidLab-<version>.zip + .zip.sha256 with a
# MANIFEST.txt (sha256 per file) and RELEASE-NOTES.txt.
# The package is test-signed by design (see docs/decisions.md D-01): Secure Boot
# off + testsigning on are product requirements.
param(
    [string]$Version = '',
    [string]$OutDir = 'C:\ProgramData\hwidlab\release',
    [string]$Repo = 'C:\hwid-lab',
    [string]$Hwidctl = 'C:\ProgramData\hwidlab\hwidctl.exe',
    [string]$Driver = 'C:\ProgramData\hwidlab\driver\HwidDisk-x64.sys',
    [string]$ExtraToolsDir = 'C:\ProgramData\hwidlab'
)
$ErrorActionPreference = 'Stop'
if (-not $Version) { $Version = '0.1.0-' + (Get-Date -Format 'yyyyMMdd') }
$name = 'HwidLab-' + $Version
$stage = Join-Path $OutDir $name
if (Test-Path -LiteralPath $stage) { Remove-Item -LiteralPath $stage -Recurse -Force }
New-Item -ItemType Directory -Force -Path $stage, (Join-Path $stage 'bin'), (Join-Path $stage 'driver'), (Join-Path $stage 'tools'), (Join-Path $stage 'docs') | Out-Null

function Copy-Into([string]$src, [string]$rel) {
    if (-not (Test-Path -LiteralPath $src)) { throw "missing input: $src" }
    $dst = Join-Path $stage $rel
    $dir = Split-Path -Parent $dst
    if (-not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Force -Path $dir | Out-Null }
    Copy-Item -LiteralPath $src -Destination $dst -Force
}

Copy-Into (Join-Path $Repo 'lab\final\HwidLab.ps1') 'HwidLab.ps1'
Copy-Into $Hwidctl 'bin\hwidctl.exe'
Copy-Into $Driver 'driver\HwidDisk.sys'
Copy-Into (Join-Path $Repo 'lab\driver\HwidDisk.inf') 'driver\HwidDisk.inf'
Copy-Into (Join-Path $Repo 'lab\driver\install-hwiddisk.ps1') 'driver\install-hwiddisk.ps1'
Copy-Into (Join-Path $Repo 'lab\driver\sign-hwidecho.ps1') 'driver\sign-hwidecho.ps1'
Copy-Into (Join-Path $Repo 'lab\mac-spoof.ps1') 'tools\mac-spoof.ps1'
foreach ($t in 'consistency-check.ps1', 'uefi-audit.ps1', 'leak-audit.ps1', 'fs-leak-audit.ps1') {
    $p = Join-Path $Repo ('lab\' + $t)
    if (-not (Test-Path -LiteralPath $p)) { $p = Join-Path $ExtraToolsDir $t }
    Copy-Into $p ('tools\' + $t)
}
foreach ($d in 'README.md', 'docs\decisions.md', 'docs\residuals.md', 'docs\threat-model.md', 'docs\token-formats.md', 'docs\signing.md') {
    $p = Join-Path $Repo $d
    if (Test-Path -LiteralPath $p) { Copy-Into $p ('docs\' + (Split-Path $d -Leaf)) }
}

$notes = @(
    ('hwid-lab release ' + $Version),
    ('built ' + (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')),
    '',
    'REQUIREMENTS: Secure Boot OFF, testsigning ON (self-signed test driver), VBS/HVCI OFF, BitLocker off/suspended.',
    'Driver is test-signed (CN=HWID Lab Test Signing) - see docs/signing.md (D-01: no certificate purchase).',
    '',
    'QUICK START (elevated PowerShell from this folder):',
    '  .\HwidLab.ps1 -Mode preflight        # checks',
    '  .\HwidLab.ps1 -Mode new-identity     # random seed + apply + restart',
    '  .\HwidLab.ps1 -Mode status           # per-layer status',
    '  .\HwidLab.ps1 -Mode repair -NoReboot # drift check / self-heal',
    '  .\HwidLab.ps1 -Mode restore          # undo all layers + restart',
    '  .\HwidLab.ps1 -Mode backup-seed -Path .\seed-backup.txt',
    '  .\HwidLab.ps1                       # GUI',
    '',
    'FILES: HwidLab.ps1 (GUI+CLI), bin/hwidctl.exe, driver/HwidDisk.sys+inf+installer, tools/ (mac spoof + audits), docs/.',
    'MANIFEST.txt lists SHA-256 for every packaged file.'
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
