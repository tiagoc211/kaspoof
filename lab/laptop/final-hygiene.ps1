# final-hygiene.ps1 - post-migration cleanup + re-audit on the laptop (LAB-73).
# 1. replaces C:\ProgramData\Microsoft\Windows\CacheData\app with the runtime-only tree (no docs / TestMatrix /
#    needle builder / .c sources - they carry example original identifiers)
# 2. removes temp migration artifacts and audit by-products
# 3. deep-clean (WER LiveKernelEvent reports, temp, event logs, ...)
# 4. leak-audit + fs-leak-audit + uefi-audit, upload reports, remove needles/reports
param(
    [string]$Relay = 'http://192.168.1.71:8765',
    [string]$NewPd = 'C:\ProgramData\Microsoft\Windows\CacheData',
    [string]$NewRepo = 'C:\ProgramData\Microsoft\Windows\CacheData\app',
    [string]$Token = '081ff81925a8adf4ee62a111'
)
$ErrorActionPreference = 'Continue'
function Say([string]$m) { Write-Output $m }

# ---- 1. runtime-only repo tree ---------------------------------------------
Remove-Item -LiteralPath $NewRepo -Recurse -Force -ErrorAction SilentlyContinue
$zip = Join-Path $NewPd 'OemCfgLab.zip'
& curl.exe -fsS --max-time 90 -o $zip ($Relay + '/OemCfgLab.zip') 2>$null
if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $zip)) { Say 'zip_download_failed=True'; exit 1 }
Expand-Archive -LiteralPath $zip -DestinationPath 'C:\' -Force
Remove-Item -LiteralPath $zip -Force
Say ("repo_files=" + @(Get-ChildItem -LiteralPath $NewRepo -Recurse -File).Count + " repo_has_docs=" + (Test-Path (Join-Path $NewRepo 'docs')) + " repo_sources=" + @(Get-ChildItem -LiteralPath $NewRepo -Recurse -Include *.c, *.cpp -ErrorAction SilentlyContinue).Count + " app_ok=" + (Test-Path (Join-Path $NewRepo 'lab\final\OemCfg.ps1')))

# ---- 2. temp / by-products -------------------------------------------------
Remove-Item -LiteralPath 'C:\Windows\Temp\oemcfg-mig' -Recurse -Force -ErrorAction SilentlyContinue
foreach ($f in 'leak-audit.txt', 'fs-leak-report.txt', 'audit-needles.txt', 'chids.txt', 'OemCfgLab.zip', 'config.original.txt', 'chids-before.txt', 'chids-after.txt', 'chids-tmp.txt') {
    Remove-Item -LiteralPath (Join-Path $NewPd $f) -Force -ErrorAction SilentlyContinue
}
if (Test-Path -LiteralPath (Join-Path $NewPd 'uefi\out')) { Remove-Item -LiteralPath (Join-Path $NewPd 'uefi\out') -Recurse -Force -ErrorAction SilentlyContinue }
Say ("temp_dir_gone=" + (-not (Test-Path 'C:\Windows\Temp\oemcfg-mig')) + " pd_files=" + ((Get-ChildItem -LiteralPath $NewPd | ForEach-Object Name) -join ',') + " uefi_files=" + ((Get-ChildItem -LiteralPath (Join-Path $NewPd 'uefi') | ForEach-Object Name) -join ','))

# ---- 3. deep-clean ---------------------------------------------------------
$dc = & powershell.exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $NewRepo 'lab\final\OemCfg.ps1') -Mode deep-clean 2>&1 | Out-String
Say ("deep_clean_rc=" + $LASTEXITCODE)
($dc -split "`r?`n" | Where-Object { $_ -match '^(eventlog|wer_cleaned|ps_history|uefi_out|hardwareconfig|setup_leftover|own_artifacts)' }) | ForEach-Object { Say ("  " + $_.Trim()) }

# ---- 4. audits -------------------------------------------------------------
$needles = Join-Path $NewPd 'audit-needles.txt'
& curl.exe -fsS --max-time 60 -o $needles ($Relay + '/audit-needles.txt') 2>$null
if (-not (Test-Path -LiteralPath $needles)) { Say 'needles_download_failed=True'; exit 1 }
$la = Join-Path $NewRepo 'lab\leak-audit.ps1'
$fa = Join-Path $NewRepo 'lab\fs-leak-audit.ps1'
$ua = Join-Path $NewRepo 'lab\uefi-audit.ps1'
$repL = Join-Path $NewPd 'leak-audit.txt'
$repF = Join-Path $NewPd 'fs-leak-report.txt'
Say '--- leak-audit'
& powershell.exe -NoProfile -ExecutionPolicy Bypass -File $la -Needles $needles -Report $repL | Select-String -Pattern '^(total_hits|needles|keys_scanned|labels_hit|label\t)' | ForEach-Object { Say ("  " + $_.Line) }
Say '--- fs-leak-audit'
& powershell.exe -NoProfile -ExecutionPolicy Bypass -File $fa -Needles $needles -Report $repF | Select-String -Pattern '^(total_hits|files_scanned|skipped_large|needles|fs_audit_seconds|label\t)' | ForEach-Object { Say ("  " + $_.Line) }
Say '--- uefi-audit'
& powershell.exe -NoProfile -ExecutionPolicy Bypass -File $ua -ChidOut (Join-Path $NewPd 'chids.txt') | Select-String -Pattern '^(smbios=|raw\.type1|uefivar|acpi=|chid\.count|chid\.changed)' | ForEach-Object { Say ("  " + $_.Line) }
foreach ($pair in @(@($repL, 'lab73-leak-audit.txt'), @($repF, 'lab73-fs-leak-report.txt'))) {
    if (Test-Path -LiteralPath $pair[0]) { & curl.exe -fsS --max-time 60 -X POST -H ("X-Hwid-Token: " + $Token) --data-binary ("@" + $pair[0]) ($Relay + '/upload/' + $pair[1]) 2>$null | Out-Null }
}
Remove-Item -LiteralPath $repL, $repF, $needles, (Join-Path $NewPd 'chids.txt') -Force -ErrorAction SilentlyContinue
Say ("reports_removed=" + (-not (Test-Path -LiteralPath $repL)) + " needles_removed=" + (-not (Test-Path -LiteralPath $needles)) + " pd_files_after=" + ((Get-ChildItem -LiteralPath $NewPd | ForEach-Object Name) -join ','))
Say 'hygiene_done=True'
