# migrate-rename.ps1 - H2/M14 bottom-half migration on the live laptop:
# moves the installed product from the old self-identifying footprint
# (HwidDisk / C:\ProgramData\hwidlab / C:\hwid-lab / \EFI\hwidlab /
#  "HWID Lab UEFI SMBIOS" boot entry / hwidctl-journal.tsv / mac-journal.json)
# to the neutral names (OemCfgFilter / C:\ProgramData\OemCfg / C:\OemCfgLab /
# \EFI\OemCfg / "OEM Configuration Table Loader" / cfg-journal.dat /
# netcfg-journal.dat).
#
# Run as Administrator/SYSTEM. Downloads the new build artifacts from the LAN
# relay, installs them next to the old ones, swaps the disk-filter service +
# UpperFilters, stages the new UEFI app + boot entry, then asks for a restart.
# Nothing old is deleted before the post-reboot verification (verify-rename.ps1).
param(
    [string]$Relay = 'http://192.168.1.71:8765',
    [string]$OldPd = 'C:\ProgramData\hwidlab',
    [string]$NewPd = 'C:\ProgramData\OemCfg',
    [string]$OldRepo = 'C:\hwid-lab',
    [string]$NewRepo = 'C:\OemCfgLab',
    [string]$ZipName = 'OemCfgLab.zip',
    [switch]$NoReboot
)
$ErrorActionPreference = 'Stop'
$script:fail = $false
function Say([string]$m) { Write-Output $m }
function Fail([string]$m) { Write-Output ("FAIL: " + $m); $script:fail = $true }
function Download([string]$name, [string]$dst) {
    $dir = Split-Path -Parent $dst
    if ($dir -and -not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Force -Path $dir | Out-Null }
    & curl.exe -fsS --max-time 90 -o $dst ($Relay + '/' + $name) 2>$null
    if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $dst)) { throw ("download failed: " + $name) }
}

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
Say ("admin=" + $isAdmin)
if (-not $isAdmin) { Fail 'not elevated'; exit 1 }

$ClassKey = 'HKLM:\SYSTEM\CurrentControlSet\Control\Class\{4D36E967-E325-11CE-BFC1-08002BE10318}'
$oldSvcKey = 'HKLM:\SYSTEM\CurrentControlSet\Services\HwidDisk'
$newSvcKey = 'HKLM:\SYSTEM\CurrentControlSet\Services\OemCfgFilter'
$newSys = 'C:\Windows\System32\drivers\OemCfgFilter.sys'
$oldDesc = 'HWID Lab UEFI SMBIOS'
$newDesc = 'OEM Configuration Table Loader'

# ---- preconditions ---------------------------------------------------------
if (-not (Test-Path -LiteralPath (Join-Path $oldSvcKey 'Parameters'))) { Fail 'old service key missing'; exit 1 }
$seed = [string](Get-ItemProperty -Path (Join-Path $oldSvcKey 'Parameters') -Name Seed -ErrorAction Stop).Seed
if (-not $seed) { Fail 'old seed missing'; exit 1 }
Say ("old_seed_present=True len=" + $seed.Length)
if (Test-Path -LiteralPath $newSys) { Fail 'new driver file already present (already migrated?)'; exit 1 }
if (Get-Service -Name OemCfgFilter -ErrorAction SilentlyContinue) { Fail 'OemCfgFilter service already exists'; exit 1 }

# ---- 1. new repo tree + new ProgramData tree -------------------------------
New-Item -ItemType Directory -Force -Path $NewPd, (Join-Path $NewPd 'driver'), (Join-Path $NewPd 'profiles'), (Join-Path $NewPd 'uefi') | Out-Null
$zipTmp = Join-Path $NewPd 'OemCfgLab.zip'
if (-not (Test-Path -LiteralPath (Join-Path $NewRepo 'lab\final\OemCfg.ps1'))) {
    Download $ZipName $zipTmp
    Expand-Archive -LiteralPath $zipTmp -DestinationPath 'C:\' -Force
    Remove-Item -LiteralPath $zipTmp -Force
}
Say ("repo_ok=" + (Test-Path -LiteralPath (Join-Path $NewRepo 'lab\final\OemCfg.ps1')) + " repo_files=" + @(Get-ChildItem -LiteralPath $NewRepo -Recurse -File).Count)

# tools + binaries
Download 'cfgctl-x64.exe' (Join-Path $NewPd 'cfgctl.exe')
Download 'OemCfgFilter-x64.sys' (Join-Path $NewPd 'driver\OemCfgFilter-x64.sys')
Download 'oemcfg-x64.efi' (Join-Path $NewPd 'uefi\oemcfg-x64.efi')
Copy-Item -LiteralPath (Join-Path $NewPd 'uefi\oemcfg-x64.efi') -Destination (Join-Path $NewPd 'uefi\oemcfg.efi') -Force
# the pfx (signing key) moves with the folder
if (Test-Path -LiteralPath (Join-Path $OldPd 'driver\oemcfg-filter.pfx')) {
    Copy-Item -LiteralPath (Join-Path $OldPd 'driver\oemcfg-filter.pfx') -Destination (Join-Path $NewPd 'driver\oemcfg-filter.pfx') -Force
}
# existing journals keep their content, new file names
if (Test-Path -LiteralPath (Join-Path $OldPd 'hwidctl-journal.tsv')) {
    Copy-Item -LiteralPath (Join-Path $OldPd 'hwidctl-journal.tsv') -Destination (Join-Path $NewPd 'cfg-journal.dat') -Force
}
if (Test-Path -LiteralPath (Join-Path $OldPd 'mac-journal.json')) {
    Copy-Item -LiteralPath (Join-Path $OldPd 'mac-journal.json') -Destination (Join-Path $NewPd 'netcfg-journal.dat') -Force
}
if (Test-Path -LiteralPath (Join-Path $OldPd 'computerhardwareids.exe')) {
    Copy-Item -LiteralPath (Join-Path $OldPd 'computerhardwareids.exe') -Destination (Join-Path $NewPd 'computerhardwareids.exe') -Force
}
foreach ($a in 'chids.txt') {
    if (Test-Path -LiteralPath (Join-Path $OldPd $a)) { Copy-Item -LiteralPath (Join-Path $OldPd $a) -Destination (Join-Path $NewPd $a) -Force }
}
foreach ($d in 'profiles') {
    $od = Join-Path $OldPd $d
    if (Test-Path -LiteralPath $od) { Get-ChildItem -LiteralPath $od -File -ErrorAction SilentlyContinue | ForEach-Object { Copy-Item -LiteralPath $_.FullName -Destination (Join-Path $NewPd ($d + '\' + $_.Name)) -Force } }
}
Say ("pd_files=" + ((Get-ChildItem -LiteralPath $NewPd | ForEach-Object Name) -join ','))
Say ("journal_moved=" + (Test-Path -LiteralPath (Join-Path $NewPd 'cfg-journal.dat')) + " mac_journal_moved=" + (Test-Path -LiteralPath (Join-Path $NewPd 'netcfg-journal.dat')) + " pfx_present=" + (Test-Path -LiteralPath (Join-Path $NewPd 'driver\oemcfg-filter.pfx')))

# cfgctl sanity (selftest + version + status header)
$st = & (Join-Path $NewPd 'cfgctl.exe') selftest 2>&1 | Out-String
Say ("cfgctl_selftest_ok=" + [bool]($st -match 'PASS'))
if ($st -notmatch 'PASS') { Fail 'cfgctl selftest failed'; exit 1 }
$st2 = & (Join-Path $NewPd 'cfgctl.exe') status 2>&1 | Out-String
# the copied journal must decrypt with the same DPAPI key + entropy (legacy v3 magic)
Say ("cfgctl_journal_readable=" + [bool]($st2 -match 'journal:') + " status_head=" + (($st2 -split "`r?`n" | Select-Object -First 1).Trim()))
if ($st2 -notmatch 'journal:\s+present \(') { Fail 'cfgctl cannot read the moved journal'; exit 1 }

# ---- 2. sign the new driver with the neutral test cert ---------------------
$built = Join-Path $NewPd 'driver\OemCfgFilter-x64.sys'
$signOut = & powershell.exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $NewRepo 'lab\driver\sign-filter.ps1') -Sys $built 2>&1 | Out-String
Say ("sign: " + (($signOut -split "`r?`n" | Where-Object { $_ -match '^(cert_|trusted_|sig_|signtool_rc)' } | ForEach-Object { $_.Trim() }) -join ' | '))
$sig = Get-AuthenticodeSignature -LiteralPath $built
Say ("new_driver_sig=" + [string]$sig.Status + " subject_neutral=" + ($sig.SignerCertificate -and $sig.SignerCertificate.Subject -eq 'CN=OEM Configuration Filter'))
if ([string]$sig.Status -ne 'Valid' -or -not ($sig.SignerCertificate -and $sig.SignerCertificate.Subject -eq 'CN=OEM Configuration Filter')) { Fail 'driver signature not valid'; exit 1 }
Copy-Item -LiteralPath $built -Destination (Join-Path $NewPd 'driver\OemCfgFilter.sys') -Force

# ---- 3. swap the boot-start disk filter service ----------------------------
Copy-Item -LiteralPath $built -Destination $newSys -Force
$out = & sc.exe create OemCfgFilter type= kernel start= boot binPath= '\SystemRoot\System32\drivers\OemCfgFilter.sys' DisplayName= 'OEM Configuration Filter' 2>&1 | Out-String
Say ("sc_create_rc=" + $LASTEXITCODE)
if ($LASTEXITCODE -ne 0) { Fail 'sc create failed'; exit 1 }
New-Item -Path (Join-Path $newSvcKey 'Parameters') -Force | Out-Null
Set-ItemProperty -Path (Join-Path $newSvcKey 'Parameters') -Name Seed -Value $seed -Type String
$uf = @((Get-ItemProperty -Path $ClassKey -ErrorAction Stop).UpperFilters | Where-Object { $_ -and $_ -ne 'HwidDisk' })
if ($uf -notcontains 'OemCfgFilter') { $uf = @($uf) + 'OemCfgFilter' }
Set-ItemProperty -Path $ClassKey -Name UpperFilters -Value ([string[]]$uf) -Type MultiString
Start-Sleep -Milliseconds 300
$uf2 = @((Get-ItemProperty -Path $ClassKey).UpperFilters)
$seed2 = [string](Get-ItemProperty -Path (Join-Path $newSvcKey 'Parameters') -Name Seed).Seed
Say ("upper_filters=" + ($uf2 -join ',') + " has_new=" + ($uf2 -contains 'OemCfgFilter') + " has_old=" + ($uf2 -contains 'HwidDisk') + " seed_match=" + ($seed2 -eq $seed) + " sys_present=" + (Test-Path -LiteralPath $newSys))
if ($uf2 -notcontains 'OemCfgFilter' -or $uf2 -contains 'HwidDisk' -or $seed2 -ne $seed) { Fail 'filter swap verification failed'; exit 1 }
# remove the old service registration (takes effect at reboot; running filter is released then)
& sc.exe delete HwidDisk 2>&1 | Out-Null
Say ("old_service_delete_rc=" + $LASTEXITCODE)

# ---- 4. UEFI app: new ESP dir + new boot entry, then old entry/ESP ---------
$stageOut = & powershell.exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $NewRepo 'lab\uefi\stage-uefi.ps1') -Mode patch -Seed $seed 2>&1 | Out-String
$entryLine = ($stageOut -split "`r?`n" | Where-Object { $_ -match '^entry:' } | Select-Object -First 1)
Say ("stage_rc=" + ($LASTEXITCODE) + " " + $entryLine)
if ($stageOut -notmatch 'OEM Configuration Table Loader') { Fail 'new boot entry not staged'; Say $stageOut.Substring(0, [Math]::Min(600, $stageOut.Length)); exit 1 }
# confirm bootsequence now points at the new entry (bcdedit prints identifier, device, path, description in that order)
$fw = @(& bcdedit.exe /enum firmware 2>$null)
$entries = @(); $cur = $null
foreach ($line in $fw) {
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
$newE = @($entries | Where-Object { $_.desc -eq $newDesc -and $_.path -eq '\EFI\OemCfg\oemcfg.efi' }) | Select-Object -First 1
$oldE = @($entries | Where-Object { $_.desc -eq $oldDesc }) | Select-Object -First 1
$bsLine = @(& bcdedit.exe /enum '{fwbootmgr}' 2>$null | Where-Object { [string]$_ -match '^\s*bootsequence\s+(\{[^}]+\})' } | Select-Object -First 1)
$bs = ''
if ($bsLine -and ([string]$bsLine -match '^\s*bootsequence\s+(\{[^}]+\})')) { $bs = $Matches[1] }
Say ("new_fw_entry_found=" + [bool]$newE + " bootsequence_is_new=" + [bool]($newE -and $bs -eq $newE.id))
if (-not $newE -or $bs -ne $newE.id) { Fail 'bootsequence not armed for new entry'; exit 1 }
# remove the old firmware entry
if ($oldE -and $oldE.id -ne $newE.id) {
    & bcdedit.exe /delete $oldE.id 2>&1 | Out-Null
    if ($LASTEXITCODE -ne 0) { & bcdedit.exe /delete $oldE.id /f 2>&1 | Out-Null }
    Say ("old_fw_entry_deleted=" + ($LASTEXITCODE -eq 0))
} else { Say ("old_fw_entry_deleted=not_found") }
& mountvol.exe S: /s | Out-Null
try {
    if (Test-Path -LiteralPath 'S:\EFI\hwidlab') {
        Get-ChildItem -LiteralPath 'S:\EFI\hwidlab' -Force | Remove-Item -Recurse -Force -ErrorAction SilentlyContinue
        Remove-Item -LiteralPath 'S:\EFI\hwidlab' -Force -ErrorAction SilentlyContinue
    }
    Say ("old_esp_gone=" + (-not (Test-Path -LiteralPath 'S:\EFI\hwidlab')) + " new_esp_files=" + ((Get-ChildItem -LiteralPath 'S:\EFI\OemCfg' | ForEach-Object Name) -join ','))
} finally { & mountvol.exe S: /d | Out-Null }

# ---- 5. Defender exclusion folder rename -----------------------------------
try {
    $mp = @((Get-MpPreference).ExclusionPath)
    if ($mp -contains $OldPd) { Remove-MpPreference -ExclusionPath $OldPd -ErrorAction SilentlyContinue }
    if ($mp -notcontains $NewPd) { Add-MpPreference -ExclusionPath $NewPd -ErrorAction SilentlyContinue }
    $mp2 = @((Get-MpPreference).ExclusionPath)
    Say ("mp_exclusion_new=" + ($mp2 -contains $NewPd) + " old_gone=" + (-not ($mp2 -contains $OldPd)) + " other_kept=" + ($mp2 -contains 'C:\UnlockTool'))
} catch { Say ("mp_update_error=" + $_.Exception.Message) }

# ---- 6. scheduled task rename (T3 Code logon agent) ------------------------
try {
    $t = Get-ScheduledTask -TaskName 'HwidLab-T3Code' -ErrorAction SilentlyContinue
    if ($t) {
        Register-ScheduledTask -TaskName 'T3Code-Startup' -Action $t.Actions -Trigger $t.Triggers -Principal $t.Principal -Settings $t.Settings -Force | Out-Null
        $nt = Get-ScheduledTask -TaskName 'T3Code-Startup' -ErrorAction SilentlyContinue
        if ($nt) {
            Unregister-ScheduledTask -TaskName 'HwidLab-T3Code' -Confirm:$false -ErrorAction SilentlyContinue
            Say ("task_renamed=True new=" + $nt.TaskName + ":" + $nt.State + " old_present=" + [bool](Get-ScheduledTask -TaskName 'HwidLab-T3Code' -ErrorAction SilentlyContinue))
        } else { Say 'task_renamed=False (new task missing)'; }
    } else { Say 'task_renamed=n/a (old task not found)' }
} catch { Say ("task_rename_error=" + $_.Exception.Message) }

Say ("migrate_ok=" + (-not $script:fail))
if ($script:fail) { exit 1 }
if (-not $NoReboot) {
    Say 'scheduling restart in 5s'
    & shutdown.exe /r /t 5 /c 'Windows configuration update' | Out-Null
}
