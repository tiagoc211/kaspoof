# verify-reproducible-build.ps1 - build the same release twice and compare hashes.
# Requires the same prerequisites as build-release.ps1 (VS Build Tools + WDK).
param(
    [string]$Repo = '',
    [string]$Version = '5.0.1',
    [ValidateSet('x64', 'arm64')][string]$Arch = 'arm64',
    [string]$WorkRoot = 'C:\ProgramData\Microsoft\Windows\CacheData\repro-check'
)
$ErrorActionPreference = 'Stop'
if (-not $Repo) { $Repo = Split-Path -Parent (Split-Path -Parent $PSScriptRoot) }
$suffix = if ($Arch -eq 'x64') { '' } else { '-' + $Arch }
$buildDir = Join-Path $WorkRoot 'build'
$a = Join-Path $WorkRoot 'a'
$b = Join-Path $WorkRoot 'b'
foreach ($d in @($WorkRoot, $a, $b)) {
    if (Test-Path -LiteralPath $d) { Remove-Item -LiteralPath $d -Recurse -Force -ErrorAction SilentlyContinue }
}
New-Item -ItemType Directory -Force -Path $WorkRoot, $a, $b | Out-Null
$script = Join-Path $PSScriptRoot 'build-release.ps1'
if (-not (Test-Path -LiteralPath $script)) { throw "build-release.ps1 not found next to $PSCommandPath" }
foreach ($out in @($a, $b)) {
    $res = & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $script -Version $Version -Arch $Arch -Repo $Repo -OutDir $out -BuildDir $buildDir 2>&1 | Out-String
    if ($LASTEXITCODE -ne 0) { throw ("build failed for " + $out + ": " + $res.Trim()) }
}
$files = @(
    ('kaspoof-' + $Version + $suffix + '.zip'),
    ('kaspoof-Setup-' + $Version + $suffix + '.exe')
)
$failed = 0
foreach ($f in $files) {
    $pa = Join-Path $a $f
    $pb = Join-Path $b $f
    if (-not (Test-Path -LiteralPath $pa) -or -not (Test-Path -LiteralPath $pb)) { throw "missing build artifact: $f" }
    $ha = (Get-FileHash -LiteralPath $pa -Algorithm SHA256).Hash.ToLower()
    $hb = (Get-FileHash -LiteralPath $pb -Algorithm SHA256).Hash.ToLower()
    if ($ha -ne $hb) { $failed++ }
    Write-Output ($f + ' sha256=' + $ha + ' match=' + ($ha -eq $hb))
}
Write-Output ('reproducible=' + ($failed -eq 0) + ' arch=' + $Arch + ' version=' + $Version)
if ($failed -ne 0) { exit 1 }
