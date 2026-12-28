# finish-rename.ps1 - complete the H2/M14 migration after migrate-rename.ps1
# stopped at its boot-entry verification (the new entry, bootsequence and the
# new ESP files were already staged by stage-uefi.ps1). Runs with -NoReboot;
# the caller restarts afterwards.
param(
    [string]$OldPd = 'C:\ProgramData\hwidlab',
    [string]$NewPd = 'C:\ProgramData\OemCfg',
    [string]$NewRepo = 'C:\OemCfgLab',
    [string]$Relay = 'http://192.168.1.71:8765'
)
$ErrorActionPreference = 'Continue'
function Say([string]$m) { Write-Output $m }
$ok = $true

# refresh the C:\OemCfgLab tree from the relay zip (latest scripts/docs)
$zip = Join-Path $NewPd 'OemCfgLab.zip'
& curl.exe -fsS --max-time 90 -o $zip ($Relay + '/OemCfgLab.zip') 2>$null
if ($LASTEXITCODE -eq 0 -and (Test-Path -LiteralPath $zip)) {
    Expand-Archive -LiteralPath $zip -DestinationPath 'C:\' -Force
    Remove-Item -LiteralPath $zip -Force
    Say ("repo_refreshed=" + (Test-Path -LiteralPath (Join-Path $NewRepo 'lab\laptop\finish-rename.ps1')) + " files=" + @(Get-ChildItem -LiteralPath $NewRepo -Recurse -File).Count)
} else { Say 'repo_refresh_failed' }

# ---- parse firmware entries (identifier, device, path, description) --------
$entries = @(); $cur = $null
foreach ($line in @(& bcdedit.exe /enum firmware 2>$null)) {
    $t = [string]$line
    if ($t -match '^\s*identifier\s+(\{[0-9a-fA-F\-]+\})') {
        if ($cur) { $entries += $cur }
        $cur = @{ id = $Matches[1]; desc = ''; path = '' }
        continue
    }
    if ($null -eq $cur) { continue }
    if ($t -match '^\s*description\s+(.+?)\s*$') { $cur.desc = $Matches[1].Trim(); continue }
    if ($t -match '^\s*path\s+(.+?)\s*$') { $cur.path = $Matches[1].Trim(); continue }
}
if ($cur) { $entries += $cur }
$new = @($entries | Where-Object { $_.desc -eq 'OEM Configuration Table Loader' -and $_.path -eq '\EFI\OemCfg\oemcfg.efi' }) | Select-Object -First 1
$old = @($entries | Where-Object { $_.desc -eq 'HWID Lab UEFI SMBIOS' }) | Select-Object -First 1
$bsLine = @(& bcdedit.exe /enum '{fwbootmgr}' 2>$null | Where-Object { [string]$_ -match '^\s*bootsequence\s+(\{[^}]+\})' } | Select-Object -First 1)
$bs = ''
if ($bsLine -and ([string]$bsLine -match '^\s*bootsequence\s+(\{[^}]+\})')) { $bs = $Matches[1] }
Say ("new_entry_desc_ok=" + [bool]$new + " new_path_ok=" + [bool]($new -and $new.path -eq '\EFI\OemCfg\oemcfg.efi') + " bootsequence_is_new=" + [bool]($new -and $bs -eq $new.id) + " old_entry_present=" + [bool]$old)
if (-not $new -or $bs -ne $new.id) { Say 'finish_ok=False (new entry/bootsequence wrong)'; exit 1 }

# ---- facts about the new install before touching the old one ----------------
$svc = Get-Service -Name OemCfgFilter -ErrorAction SilentlyContinue
$seed = ''
try { $seed = [string](Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Services\OemCfgFilter\Parameters' -Name Seed -ErrorAction Stop).Seed } catch { }
$uf = @((Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Class\{4D36E967-E325-11CE-BFC1-08002BE10318}').UpperFilters)
$sys = 'C:\Windows\System32\drivers\OemCfgFilter.sys'
$sig = if (Test-Path -LiteralPath $sys) { Get-AuthenticodeSignature -LiteralPath $sys } else { $null }
$cfg = ''
& mountvol.exe S: /s | Out-Null
try { if (Test-Path 'S:\EFI\OemCfg\config.txt') { $cfg = ((Get-Content 'S:\EFI\OemCfg\config.txt') -join ' | ') } } finally { & mountvol.exe S: /d | Out-Null }
Say ("svc_present=" + [bool]$svc + " start_type=" + $(if ($svc) { [string](Get-CimInstance Win32_SystemDriver -Filter "Name='OemCfgFilter'" -ErrorAction SilentlyContinue).StartMode } else { '' }) + " seed_len=" + $seed.Length + " upper_filters=" + ($uf -join ',') + " sys_sig=" + $(if ($sig) { [string]$sig.Status } else { 'missing' }) + " sys_subject_neutral=" + [bool]($sig -and $sig.SignerCertificate -and $sig.SignerCertificate.Subject -eq 'CN=OEM Configuration Filter') + " esp_config=" + $cfg)
if (-not $svc -or $seed.Length -eq 0 -or ($uf -notcontains 'OemCfgFilter') -or ($uf -contains 'HwidDisk') -or -not $sig -or [string]$sig.Status -ne 'Valid' -or $cfg -notmatch ('seed=' + [regex]::Escape($seed))) { Say 'finish_ok=False (new install facts mismatch)'; exit 1 }

# ---- delete old firmware entry + old ESP dir --------------------------------
if ($old -and $old.id -ne $new.id) {
    & bcdedit.exe /delete $old.id 2>&1 | Out-Null
    if ($LASTEXITCODE -ne 0) { & bcdedit.exe /delete $old.id /f 2>&1 | Out-Null }
    Say ("old_fw_entry_deleted=" + ($LASTEXITCODE -eq 0))
} else { Say 'old_fw_entry_deleted=n/a' }
& mountvol.exe S: /s | Out-Null
try {
    if (Test-Path -LiteralPath 'S:\EFI\hwidlab') { Remove-Item -LiteralPath 'S:\EFI\hwidlab' -Recurse -Force -ErrorAction SilentlyContinue }
    Say ("old_esp_gone=" + (-not (Test-Path -LiteralPath 'S:\EFI\hwidlab')) + " new_esp_files=" + ((Get-ChildItem -LiteralPath 'S:\EFI\OemCfg' -ErrorAction SilentlyContinue | ForEach-Object Name) -join ','))
} finally { & mountvol.exe S: /d | Out-Null }

# ---- Defender exclusion folder rename ---------------------------------------
try {
    $mp = @((Get-MpPreference).ExclusionPath)
    if ($mp -contains $OldPd) { Remove-MpPreference -ExclusionPath $OldPd -ErrorAction SilentlyContinue }
    if ($mp -notcontains $NewPd) { Add-MpPreference -ExclusionPath $NewPd -ErrorAction SilentlyContinue }
    $mp2 = @((Get-MpPreference).ExclusionPath)
    Say ("mp_exclusion_new=" + ($mp2 -contains $NewPd) + " old_gone=" + (-not ($mp2 -contains $OldPd)) + " other_kept=" + ($mp2 -contains 'C:\UnlockTool'))
} catch { Say ("mp_update_error=" + $_.Exception.Message) }

# ---- scheduled task rename (T3 Code logon agent) ----------------------------
try {
    $t = Get-ScheduledTask -TaskName 'HwidLab-T3Code' -ErrorAction SilentlyContinue
    $nt0 = Get-ScheduledTask -TaskName 'T3Code-Startup' -ErrorAction SilentlyContinue
    if ($nt0) { Say ("task_already_renamed=True new=" + $nt0.TaskName + ":" + $nt0.State) }
    elseif ($t) {
        Register-ScheduledTask -TaskName 'T3Code-Startup' -Action $t.Actions -Trigger $t.Triggers -Principal $t.Principal -Settings $t.Settings -Force | Out-Null
        $nt = Get-ScheduledTask -TaskName 'T3Code-Startup' -ErrorAction SilentlyContinue
        if ($nt) {
            Unregister-ScheduledTask -TaskName 'HwidLab-T3Code' -Confirm:$false -ErrorAction SilentlyContinue
            Say ("task_renamed=True new=" + $nt.TaskName + ":" + $nt.State + " old_present=" + [bool](Get-ScheduledTask -TaskName 'HwidLab-T3Code' -ErrorAction SilentlyContinue) + " exec=" + $nt.Actions[0].Execute)
        } else { Say 'task_renamed=False (new task missing)' }
    } else { Say 'task_renamed=n/a (old task not found)' }
} catch { Say ("task_rename_error=" + $_.Exception.Message) }

# ---- confirm armed boot order + remaining old bits --------------------------
$fw2 = @(& bcdedit.exe /enum firmware 2>$null)
Say ("fw_desc_lines=" + ((($fw2 | Select-String -Pattern '^\s*description\s+' | ForEach-Object { ($_.Line.Trim() -replace '^description\s+', '') }) -join ' | ')))
Say ("old_pd_present=" + (Test-Path -LiteralPath $OldPd) + " old_repo_present=" + (Test-Path -LiteralPath 'C:\hwid-lab') + " old_sys_present=" + (Test-Path -LiteralPath 'C:\Windows\System32\drivers\HwidDisk.sys') + " old_echo_present=" + (Test-Path -LiteralPath 'C:\Windows\System32\drivers\HwidEcho.sys') + " old_task_present=" + [bool](Get-ScheduledTask -TaskName 'HwidLab-T3Code' -ErrorAction SilentlyContinue))
Say 'finish_ok=True'
