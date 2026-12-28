# verify-rename.ps1 - post-reboot verification (+ optional cleanup of the old
# footprint) for the H2/M14 migration on the live laptop.
param(
    [string]$Relay = 'http://192.168.1.71:8765',
    [string]$OldPd = 'C:\ProgramData\hwidlab',
    [string]$NewPd = 'C:\ProgramData\OemCfg',
    [string]$OldRepo = 'C:\hwid-lab',
    [string]$NewRepo = 'C:\OemCfgLab',
    [switch]$Cleanup,
    [switch]$Audit
)
$ErrorActionPreference = 'Continue'
$App = Join-Path $NewRepo 'lab\final\OemCfg.ps1'
function Say([string]$m) { Write-Output $m }
$ok = $true

# ---- 1. preflight / status / consistency -----------------------------------
$pre = & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $App -Mode preflight 2>&1 | Out-String
Say ("preflight_rc=" + $LASTEXITCODE)
($pre -split "`r?`n" | Where-Object { $_.Trim() }) | ForEach-Object { Say ("  " + $_.Trim()) }
if ($pre -notmatch 'unified=True') { $ok = $false }
$st = & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $App -Mode status 2>&1 | Out-String
Say ("status_rc=" + $LASTEXITCODE)
($st -split "`r?`n" | Where-Object { $_.Trim() }) | ForEach-Object { Say ("  " + $_.Trim()) }
if ($st -notmatch 'SPOOF ACTIVE') { $ok = $false }

$cons = & powershell.exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $NewRepo 'lab\consistency-check.ps1') 2>&1 | Out-String
($cons -split "`r?`n" | Where-Object { $_ -match '^(FAIL|SUMMARY)' }) | ForEach-Object { Say ("  " + $_.Trim()) }
if ($cons -notmatch 'SUMMARY pass=\d+ fail=0') { $ok = $false }

$rep = & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $App -Mode repair -NoReboot 2>&1 | Out-String
Say ("repair_rc=" + $LASTEXITCODE)
($rep -split "`r?`n" | Where-Object { $_.Trim() }) | ForEach-Object { Say ("  " + $_.Trim()) }

# driver/service facts
$svc = Get-Service -Name OemCfgFilter -ErrorAction SilentlyContinue
$drv = 'C:\Windows\System32\drivers\OemCfgFilter.sys'
$sig = if (Test-Path -LiteralPath $drv) { Get-AuthenticodeSignature -LiteralPath $drv } else { $null }
$uf = @((Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Class\{4D36E967-E325-11CE-BFC1-08002BE10318}' -ErrorAction SilentlyContinue).UpperFilters)
Say ("svc_new=" + $(if ($svc) { [string]$svc.Status } else { 'Absent' }) + " drv_sig=" + $(if ($sig) { [string]$sig.Status } else { 'missing' }) + " drv_size=" + $(if (Test-Path -LiteralPath $drv) { (Get-Item -LiteralPath $drv).Length } else { 0 }) + " upper_filters=" + ($uf -join ','))
if (-not $svc -or [string]$svc.Status -ne 'Running' -or -not $sig -or [string]$sig.Status -ne 'Valid' -or $uf -notcontains 'OemCfgFilter') { $ok = $false }
Say ("old_service_present=" + [bool](Get-Service -Name HwidDisk -ErrorAction SilentlyContinue))

# ---- 2. cleanup old footprint (only if healthy) ----------------------------
if ($Cleanup) {
    if (-not $ok) { Say 'cleanup_skipped=not healthy' }
    else {
        # old files / dirs
        foreach ($f in 'C:\Windows\System32\drivers\HwidDisk.sys', 'C:\Windows\System32\drivers\HwidEcho.sys') {
            if (Test-Path -LiteralPath $f) { Remove-Item -LiteralPath $f -Force -ErrorAction SilentlyContinue }
            Say ("removed_file=" + $f + " gone=" + (-not (Test-Path -LiteralPath $f)))
        }
        foreach ($d in $OldPd, $OldRepo) {
            if (Test-Path -LiteralPath $d) { Remove-Item -LiteralPath $d -Recurse -Force -ErrorAction SilentlyContinue }
            Say ("removed_dir=" + $d + " gone=" + (-not (Test-Path -LiteralPath $d)))
        }
        foreach ($d in 'C:\ProgramData\hwidlab', 'C:\hwid-lab') {
            if (Test-Path -LiteralPath $d) { Remove-Item -LiteralPath $d -Recurse -Force -ErrorAction SilentlyContinue }
        }
        # old ESP dir / old firmware entry
        & bcdedit.exe /enum firmware > $null 2>&1
        $fw = @(& bcdedit.exe /enum firmware 2>$null)
        $oldId = $null; $cur = $null; $desc = ''
        foreach ($line in $fw) {
            $t = [string]$line
            if ($t -match '^\s*identifier\s+(\{[0-9a-fA-F\-]+\})') { $cur = $Matches[1]; $desc = ''; continue }
            if ($t -match '^\s*description\s+(.+?)\s*$') { $desc = $Matches[1].Trim(); continue }
            if ($desc -eq 'HWID Lab UEFI SMBIOS') { $oldId = $cur }
        }
        if ($oldId) { & bcdedit.exe /delete $oldId /f 2>&1 | Out-Null; Say ("old_fw_entry_deleted=" + ($LASTEXITCODE -eq 0)) } else { Say 'old_fw_entry_deleted=n/a' }
        & mountvol.exe S: /s | Out-Null
        try {
            if (Test-Path -LiteralPath 'S:\EFI\hwidlab') { Remove-Item -LiteralPath 'S:\EFI\hwidlab' -Recurse -Force -ErrorAction SilentlyContinue }
            Say ("old_esp_gone=" + (-not (Test-Path -LiteralPath 'S:\EFI\hwidlab')) + " new_esp=" + ((Get-ChildItem -LiteralPath 'S:\EFI\OemCfg' -ErrorAction SilentlyContinue | ForEach-Object Name) -join ','))
        } finally { & mountvol.exe S: /d | Out-Null }
        # scheduled task name
        $oldTask = Get-ScheduledTask -TaskName 'HwidLab-T3Code' -ErrorAction SilentlyContinue
        if ($oldTask) { Unregister-ScheduledTask -TaskName 'HwidLab-T3Code' -Confirm:$false -ErrorAction SilentlyContinue }
        Say ("tasks_now=" + ((Get-ScheduledTask | Where-Object { $_.TaskName -match 'T3Code|Hwid|OemCfg' } | ForEach-Object TaskName) -join ','))
    }
}

# ---- 3. audits -------------------------------------------------------------
if ($Audit -and $ok) {
    $tok = '081ff81925a8adf4ee62a111'
    $needles = Join-Path $NewPd 'audit-needles.txt'
    & curl.exe -fsS --max-time 60 -o $needles ($Relay + '/audit-needles.txt') 2>$null
    if (Test-Path -LiteralPath $needles) {
        $la = Join-Path $NewRepo 'lab\leak-audit.ps1'
        $fa = Join-Path $NewRepo 'lab\fs-leak-audit.ps1'
        $ua = Join-Path $NewRepo 'lab\uefi-audit.ps1'
        if (-not (Test-Path -LiteralPath $la)) { & curl.exe -fsS -o $la ($Relay + '/leak-audit.ps1') 2>$null }
        if (-not (Test-Path -LiteralPath $fa)) { & curl.exe -fsS -o $fa ($Relay + '/fs-leak-audit.ps1') 2>$null }
        if (-not (Test-Path -LiteralPath $ua)) { & curl.exe -fsS -o $ua ($Relay + '/uefi-audit.ps1') 2>$null }
        $r1 = & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $la -Needles $needles -Report (Join-Path $NewPd 'leak-audit.txt') -Upload ($Relay + '/upload/rename-leak-audit.txt') -Token $tok 2>&1 | Out-String
        Say ("--- leak-audit ---")
        ($r1 -split "`r?`n" | Where-Object { $_ -match 'TOTAL|total|hits|upload' } | Select-Object -Last 8) | ForEach-Object { Say ("  " + $_.Trim()) }
        $r2 = & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $fa -Needles $needles -Report (Join-Path $NewPd 'fs-leak-report.txt') -Upload ($Relay + '/upload/rename-fs-leak-report.txt') -Token $tok 2>&1 | Out-String
        Say ("--- fs-leak-audit ---")
        ($r2 -split "`r?`n" | Where-Object { $_ -match 'TOTAL|total|hits|files|upload' } | Select-Object -Last 8) | ForEach-Object { Say ("  " + $_.Trim()) }
        $r3 = & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $ua -ChidOut (Join-Path $NewPd 'chids.txt') 2>&1 | Out-String
        Say ("--- uefi-audit ---")
        ($r3 -split "`r?`n" | Where-Object { $_ -match 'SUMMARY|FAIL|T4|T22|T43|T11|BootOrder|SecureBoot|PK|no identity|identity' } | Select-Object -First 20) | ForEach-Object { Say ("  " + $_.Trim()) }
        # the needles file holds raw original identifiers: keep it out of ProgramData
        Remove-Item -LiteralPath $needles -Force -ErrorAction SilentlyContinue
        foreach ($f in 'leak-audit.txt', 'fs-leak-report.txt') {
            $p = Join-Path $NewPd $f
            if (Test-Path -LiteralPath $p) { & curl.exe -fsS --max-time 60 -X POST -H ("X-Hwid-Token: " + $tok) --data-binary ("@" + $p) ($Relay + '/upload/rename-' + $f) 2>$null | Out-Null; Remove-Item -LiteralPath $p -Force -ErrorAction SilentlyContinue }
        }
        Say ("needles_removed=" + (-not (Test-Path -LiteralPath $needles)))
    } else { Say 'audit_skipped=needles download failed' }
}

Say ("verify_ok=" + $ok)
