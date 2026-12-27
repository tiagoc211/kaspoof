# make-signing-package.ps1 - build the attestation-signing package for HwidDisk.
#   - copies the built x64 HwidDisk.sys as HwidDisk.sys next to HwidDisk.inf
#   - runs Inf2Cat (/os:10_X64) to validate and generate HwidDisk.cat
#   - packs HwidDisk.inf + HwidDisk.sys into HwidDisk.cab (makecab) for
#     Microsoft Partner Center attestation submission
#   - optional: -TestSign signs the catalog with the lab test cert so the
#     package can be smoke-tested on a test-signed VM
# Usage: powershell -File make-signing-package.ps1 [-Sys C:\...\HwidDisk-x64.sys] [-Out C:\ProgramData\hwidlab\signpkg] [-TestSign]
param(
    [string]$Sys = 'C:\ProgramData\hwidlab\driver\HwidDisk-x64.sys',
    [string]$Inf = 'C:\ProgramData\hwidlab\HwidDisk.inf',
    [string]$Out = 'C:\ProgramData\hwidlab\signpkg',
    [switch]$TestSign,
    [string]$Pfx = 'C:\ProgramData\hwidlab\driver\hwidlab-test.pfx',
    [string]$PfxPass = 'hwidlab'
)
$ErrorActionPreference = 'Stop'
$inf2cat = Get-ChildItem 'C:\Program Files (x86)\Windows Kits\10\bin' -Recurse -Filter Inf2Cat.exe -ErrorAction SilentlyContinue | Where-Object { $_.FullName -match '\\x86\\' } | Select-Object -First 1
if (-not $inf2cat) { throw 'Inf2Cat.exe not found under Windows Kits\10\bin' }
$signtool = Get-ChildItem 'C:\Program Files (x86)\Windows Kits\10\bin' -Recurse -Filter signtool.exe -ErrorAction SilentlyContinue | Where-Object { $_.FullName -match '\\x64\\' } | Select-Object -First 1
Remove-Item -LiteralPath $Out -Recurse -Force -ErrorAction SilentlyContinue
New-Item -ItemType Directory -Path $Out -Force | Out-Null
Copy-Item -LiteralPath $Inf -Destination (Join-Path $Out 'HwidDisk.inf') -Force
Copy-Item -LiteralPath $Sys -Destination (Join-Path $Out 'HwidDisk.sys') -Force
& $inf2cat.FullName /driver:$Out /os:10_X64 /verbose 2>&1 | Select-Object -Last 10
Write-Output ("inf2cat_rc=" + $LASTEXITCODE)
if ($LASTEXITCODE -ne 0) { exit 1 }
$cat = Join-Path $Out 'HwidDisk.cat'
Write-Output ("cat_present=" + (Test-Path -LiteralPath $cat))
if ($TestSign) {
    if (-not $signtool) { throw 'signtool.exe not found' }
    & $signtool.FullName sign /fd SHA256 /f $Pfx /p $PfxPass $cat | Select-Object -Last 3
    Write-Output ("testsign_rc=" + $LASTEXITCODE)
}
# Partner Center wants a .cab (not .zip). makecab writes to the current directory.
Push-Location $Out
try {
    & makecab.exe /D CompressionType=LZX /D CompressionMemory=21 HwidDisk.inf HwidDisk.cab | Select-Object -Last 2 | Out-Null
    Write-Output ("cab_rc=" + $LASTEXITCODE + " present=" + (Test-Path (Join-Path $Out 'HwidDisk.cab')) + " size=" + (Get-Item (Join-Path $Out 'HwidDisk.cab') -ErrorAction SilentlyContinue).Length)
} finally { Pop-Location }
Write-Output ("files=" + ((Get-ChildItem $Out | ForEach-Object { $_.Name + ':' + $_.Length }) -join ' '))
