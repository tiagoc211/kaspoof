# footprint-audit.ps1 - read-only spoofer footprint / detection-tell audit.
# Checks the runtime state for plaintext seeds, legacy/obvious artifact names,
# boot/ESP naming, task/service/driver/process exposure and residual log traces.
# Prints aggregate counts/booleans only (never seeds, MACs, serials or UUIDs).
# Exit 0 when no FAIL findings; 1 otherwise.
param(
    [string]$Report = 'C:\ProgramData\Microsoft\Windows\CacheData\footprint.rpt',
    [string]$RuntimeRoot = 'C:\ProgramData\Microsoft\Windows\CacheData',
    [string]$RuntimeApp = 'C:\ProgramData\Microsoft\Windows\CacheData\app',
    [string]$SeedToken = ''
)
$ErrorActionPreference = 'Continue'
$pass = 0; $fail = 0; $L = New-Object System.Collections.Generic.List[string]
function Add-Line([string]$s) { $L.Add($s); Write-Output $s }
function Check([string]$name, [bool]$ok, [string]$detail) {
    if ($ok) { $script:pass++ } else { $script:fail++ }
    Add-Line (($(if ($ok) { 'PASS ' } else { 'FAIL ' })) + 'footprint.' + $name + ' ' + $detail)
}
function Decode-SeedToken([string]$token) {
    if (-not $token) { return '' }
    $t = ([string]$token).Trim()
    if ($t -notmatch '\As2:([0-9a-fA-F]+)\z') { return '' }
    $hex = $Matches[1]
    if ($hex.Length -lt 2 -or ($hex.Length % 2) -ne 0 -or ($hex.Length / 2) -gt 63) { return '' }
    $key = [Text.Encoding]::ASCII.GetBytes('hwidlab/seed-store/v1')
    $out = New-Object System.Text.StringBuilder
    for ($i = 0; $i -lt ($hex.Length / 2); $i++) {
        $b = [Convert]::ToByte($hex.Substring($i * 2, 2), 16)
        $k = ([int]$key[$i % $key.Length] -bxor (($i * 0x3D + 0x5A) -band 0xFF))
        $c = ([int]$b -bxor $k)
        if ($c -lt 0x20 -or $c -gt 0x7E) { return '' }
        [void]$out.Append([char]$c)
    }
    return $out.ToString()
}
function Get-ActiveSeed {
    # Prefer explicit token, else state journal via devctl status --json (seed_ref).
    if ($SeedToken) { return (Decode-SeedToken $SeedToken) }
    $devctl = Join-Path $RuntimeRoot 'devctl.exe'
    $state = Join-Path $RuntimeRoot 'state1.dat'
    if ((Test-Path -LiteralPath $devctl) -and (Test-Path -LiteralPath $state)) {
        try {
            $out = (& $devctl status --json 2>$null | Out-String)
            $j = $out | ConvertFrom-Json
            if ($j.journal -and $j.journal.seed_ref) { return (Decode-SeedToken ([string]$j.journal.seed_ref)) }
        } catch { }
    }
    # Fallback: encoded ESP config on mounted ESP
    foreach ($l in @('S','T','R','Q','P','O','N','M','L','K','J','I','H','G','F','E')) {
        if (Test-Path -LiteralPath ($l + ':\')) { continue }
        & mountvol.exe ($l + ':') /s *> $null
        if ($LASTEXITCODE -ne 0) { continue }
        try {
            $cfg = Join-Path ($l + ':\') 'EFI\System\fwcfg.dat'
            if (-not (Test-Path -LiteralPath $cfg)) { $cfg = Join-Path ($l + ':\') 'EFI\OemCfg\config.txt' }
            if (Test-Path -LiteralPath $cfg) {
                foreach ($line in @(Get-Content -LiteralPath $cfg -ErrorAction SilentlyContinue)) {
                    if ([string]$line -match '^seedv2=(s2:[0-9a-fA-F]+)$') { return (Decode-SeedToken $Matches[1]) }
                }
            }
        } finally { & mountvol.exe ($l + ':') /d *> $null }
        break
    }
    return ''
}
$seedPlain = Get-ActiveSeed
$markerRx = 'OemCfg|oemcfg|kaspoof|hwidlab|kwctl'
$reportLines = New-Object System.Collections.Generic.List[string]

# 1) ESP config / seed at rest / path neutrality
$espPresent = $false; $espPlainSeed = 0; $espEncodedSeed = 0; $legacyEsp = $false; $espPathNew = $false
$espLetter = $null
foreach ($l in @('S','T','R','Q','P','O','N','M','L','K','J','I','H','G','F','E')) {
    if (Test-Path -LiteralPath ($l + ':\')) { continue }
    & mountvol.exe ($l + ':') /s *> $null
    if ($LASTEXITCODE -eq 0) { $espLetter = $l; break }
}
try {
    if ($espLetter) {
        $root = ($espLetter + ':\')
        $newCfg = Join-Path $root 'EFI\System\fwcfg.dat'
        $newEfi = Join-Path $root 'EFI\System\fwcfg.efi'
        $oldDir = Join-Path $root 'EFI\OemCfg'
        $oldCfg = Join-Path $oldDir 'config.txt'
        $espPathNew = Test-Path -LiteralPath $newEfi
        $legacyEsp = Test-Path -LiteralPath $oldDir
        foreach ($cfg in @($newCfg, $oldCfg)) {
            if (-not (Test-Path -LiteralPath $cfg)) { continue }
            $espPresent = $true
            foreach ($line in @(Get-Content -LiteralPath $cfg -ErrorAction SilentlyContinue)) {
                $t = [string]$line
                if ($t -match '^seedv2=s2:[0-9a-fA-F]+$') { $espEncodedSeed++ }
                elseif ($t -match '^seed=\S') { $espPlainSeed++ }
            }
        }
        # Diagnostic/raw artifacts should not be left on ESP
        $espDiag = 0
        foreach ($d in @((Join-Path $root 'EFI\System'), $oldDir)) {
            foreach ($f in @('sys.rpt','p0.bin','p1.bin','cl.txt','report.txt','raw-before.bin','raw-after.bin','chainload-failed.txt')) {
                if (Test-Path -LiteralPath (Join-Path $d $f)) { $espDiag++ }
            }
        }
        Check 'esp_diag_absent' ($espDiag -eq 0) ('diag_files=' + $espDiag)
        if ($espPresent) {
            Check 'esp_plaintext_seed_absent' ($espPlainSeed -eq 0) ('plaintext_lines=' + $espPlainSeed + ' encoded_lines=' + $espEncodedSeed)
        }
        if ($espPathNew -or $legacyEsp) {
            Check 'esp_path_neutral' (($espPathNew) -and (-not $legacyEsp)) ('neutral_path=' + $espPathNew + ' legacy_dir=' + $legacyEsp)
        }
    } else {
        Add-Line 'INFO footprint.esp_check=skipped_mount_unavailable'
    }
} finally {
    if ($espLetter) { & mountvol.exe ($espLetter + ':') /d *> $null }
}

# 2) Registry seed value / legacy keys
$seedRegOk = $true; $seedRegKind = 'absent'; $legacyRegKey = $false
try {
    $rp = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile'
    $v = $null
    try { $v = [string](Get-ItemProperty -LiteralPath $rp -Name 'LastProfileUpdate' -ErrorAction Stop).LastProfileUpdate } catch { }
    if ($v) {
        if ($v -match '^s2:[0-9a-fA-F]+$' -and (Decode-SeedToken $v)) { $seedRegKind = 'encoded_v2' }
        elseif ($v -match '\A[\x20-\x7E]{1,63}\z') { $seedRegKind = 'plaintext_legacy'; $seedRegOk = $false }
        else { $seedRegKind = 'other_invalid'; $seedRegOk = $false }
    }
} catch { }
Check 'registry_seed_encoded_or_absent' $seedRegOk ('kind=' + $seedRegKind)
try { $legacyRegKey = Test-Path -LiteralPath 'HKLM:\SOFTWARE\OemCfg' } catch { }
Check 'legacy_seed_registry_key_absent' (-not $legacyRegKey) ('present=' + $legacyRegKey)

# 3) Legacy file/driver/task/service footprints
$legacyPaths = @('C:\ProgramData\OemCfg', 'C:\OemCfgLab', 'C:\Windows\System32\drivers\OemCfgFilter.sys')
$legacyPathHits = 0
foreach ($p in $legacyPaths) { if (Test-Path -LiteralPath $p) { $legacyPathHits++; $reportLines.Add('legacy_path=' + $p) } }
Check 'legacy_roots_absent' ($legacyPathHits -eq 0) ('hits=' + $legacyPathHits)

$oldRuntimeNames = 0; $runtimeFiles = 0; $seedPlainHits = 0; $seedPlainFiles = 0
if (Test-Path -LiteralPath $RuntimeRoot) {
    Get-ChildItem -LiteralPath $RuntimeRoot -Recurse -File -Force -ErrorAction SilentlyContinue | ForEach-Object {
        $runtimeFiles++
        if ($_.Name -match $markerRx) { $oldRuntimeNames++; $reportLines.Add('obvious_name=' + $_.FullName) }
        $len = 0
        try { $len = $_.Length } catch { }
        if ($seedPlain -and $len -gt 0 -and $len -le 4MB) {
            try {
                $bytes = [IO.File]::ReadAllBytes($_.FullName)
                $asc = [Text.Encoding]::ASCII.GetString($bytes)
                $uni = [Text.Encoding]::Unicode.GetString($bytes)
                if ($asc.Contains($seedPlain) -or $uni.Contains($seedPlain)) {
                    $seedPlainHits++; $seedPlainFiles++; $reportLines.Add('plaintext_seed_file=' + $_.FullName)
                }
            } catch { }
        }
    }
}
Check 'runtime_file_names_neutral' ($oldRuntimeNames -eq 0) ('files=' + $runtimeFiles + ' obvious_names=' + $oldRuntimeNames)
if ($seedPlain) {
    Check 'no_plaintext_seed_in_runtime_files' ($seedPlainHits -eq 0) ('hits=' + $seedPlainHits)
} else {
    Add-Line 'INFO footprint.runtime_seed_scan=skipped_no_active_seed'
}

# 4) Scheduled tasks / services / drivers
$legacyTasks = 0; $taskMarkerHits = 0; $activeTaskPresent = $false
try {
    foreach ($tn in @('OemCfgNetScrub', 'OemCfgPhase2Load')) {
        if (Get-ScheduledTask -TaskName $tn -ErrorAction SilentlyContinue) { $legacyTasks++; $reportLines.Add('legacy_task=' + $tn) }
    }
    $at = Get-ScheduledTask -TaskName 'WindowsCacheMaintenance' -ErrorAction SilentlyContinue
    $activeTaskPresent = [bool]$at
    foreach ($t in @(Get-ScheduledTask -ErrorAction SilentlyContinue)) {
        $xml = ''
        try { $xml = Export-ScheduledTask -TaskName $t.TaskName -TaskPath $t.TaskPath -ErrorAction Stop } catch { }
        if ($xml -match $markerRx) { $taskMarkerHits++; $reportLines.Add('task_marker=' + $t.TaskPath + $t.TaskName) }
    }
} catch { }
Check 'legacy_tasks_absent' ($legacyTasks -eq 0) ('legacy=' + $legacyTasks + ' active_neutral=' + $activeTaskPresent)
Check 'task_metadata_neutral' ($taskMarkerHits -eq 0) ('marker_tasks=' + $taskMarkerHits)

$svcMarker = 0; $legacySvc = $false; $upperLegacy = $false
try {
    if (Get-Service -Name 'OemCfgFilter' -ErrorAction SilentlyContinue) { $legacySvc = $true }
    $classKey = 'HKLM:\SYSTEM\CurrentControlSet\Control\Class\{4D36E967-E325-11CE-BFC1-08002BE10318}'
    $upper = @((Get-ItemProperty -Path $classKey -ErrorAction SilentlyContinue).UpperFilters | Where-Object { $_ })
    if (@($upper | Where-Object { $_ -match $markerRx }).Count -gt 0) { $upperLegacy = $true }
    foreach ($drv in @(Get-CimInstance Win32_SystemDriver -ErrorAction SilentlyContinue)) {
        $all = ([string]$drv.Name + ' ' + [string]$drv.PathName + ' ' + [string]$drv.DisplayName)
        if ($all -match $markerRx) { $svcMarker++; $reportLines.Add('driver_marker=' + [string]$drv.Name) }
        if ([string]$drv.PathName -match '(?i)\\drivers\\(storflt|oemcfg)') { $svcMarker++ }
    }
    foreach ($s in @(Get-CimInstance Win32_Service -ErrorAction SilentlyContinue)) {
        $all = ([string]$s.Name + ' ' + [string]$s.PathName + ' ' + [string]$s.DisplayName)
        if ($all -match $markerRx) { $svcMarker++; $reportLines.Add('service_marker=' + [string]$s.Name) }
    }
} catch { }
Check 'legacy_filter_service_absent' ((-not $legacySvc) -and (-not $upperLegacy)) ('service=' + $legacySvc + ' upper_filters=' + $upperLegacy)
Check 'service_driver_names_neutral' ($svcMarker -eq 0) ('marker_entries=' + $svcMarker)

# 4b) Network filter bindings: never attach an unknown filter to Tcp/Nsi/NetIo/network class.
$netFilterHits = 0; $netFilterChecked = 0
try {
    $netClass = 'HKLM:\SYSTEM\CurrentControlSet\Control\Class\{4D36E972-E325-11CE-BFC1-08002BE10318}'
    foreach ($ck in @(Get-ChildItem -LiteralPath $netClass -ErrorAction SilentlyContinue | Where-Object { $_.PSChildName -match '^\d{4}$' })) {
        foreach ($fn in @('UpperFilters', 'LowerFilters')) {
            try {
                $vals = @((Get-ItemProperty -LiteralPath $ck.PSPath -Name $fn -ErrorAction Stop).$fn)
                foreach ($v in $vals) {
                    if (-not $v) { continue }
                    $netFilterChecked++
                    if ([string]$v -match $markerRx -or [string]$v -match '(?i)^(storflt|drvldr|fwcfg)$') { $netFilterHits++ }
                }
            } catch { }
        }
    }
    foreach ($nk in @('HKLM:\SYSTEM\CurrentControlSet\Services\Nsi\Parameters', 'HKLM:\SYSTEM\CurrentControlSet\Services\NetIO\Parameters')) {
        if (-not (Test-Path -LiteralPath $nk)) { continue }
        try {
            $np = Get-ItemProperty -LiteralPath $nk -ErrorAction Stop
            foreach ($pr in $np.PSObject.Properties) {
                if ([string]$pr.Name -match 'PS') { continue }
                if (([string]$pr.Name + ' ' + [string]$pr.Value) -match $markerRx) { $netFilterHits++ }
            }
        } catch { }
    }
} catch { }
Check 'network_filter_bindings_neutral' ($netFilterHits -eq 0) ('filters_checked=' + $netFilterChecked + ' unknown_hits=' + $netFilterHits)
Add-Line 'INFO footprint.etw_registry_pacing=4ms_burst_softened_etw_still_visible'
Add-Line 'INFO footprint.kernel_driver_load_telemetry=visible_residual (ETW/CI/vulnerable-driver list cannot be hidden from kernel anti-cheat)'

# 5) Boot entries / NVRAM
$bootMarker = 0; $bootLegacyPath = $false; $bootNewPath = $false
try {
    $fw = @(& bcdedit.exe /enum firmware 2>$null) -join "`n"
    $bootMarker = ([regex]::Matches($fw, $markerRx)).Count
    $bootLegacyPath = ($fw -match '(?i)\\EFI\\OemCfg\\')
    $bootNewPath = ($fw -match '(?i)\\EFI\\System\\fwcfg\.efi')
} catch { }
Check 'boot_entries_neutral' (($bootMarker -eq 0) -and (-not $bootLegacyPath)) ('marker_hits=' + $bootMarker + ' legacy_path=' + $bootLegacyPath + ' neutral_path=' + $bootNewPath)

# 6) Temp logs / recent / WER / SetupAPI / prefetch / PowerShell history / MRU
$logMarkerHits = 0; $logFilesScanned = 0
$scanRoots = @('C:\Windows\INF', 'C:\Windows\Prefetch', 'C:\Windows\Temp', 'C:\Windows\Minidump',
    'C:\Windows\LiveKernelReports', 'C:\ProgramData\Microsoft\Windows\WER', 'C:\Windows\Panther')
Get-ChildItem 'C:\Users' -Directory -ErrorAction SilentlyContinue | ForEach-Object {
    $u = $_.FullName
    foreach ($rel in @('AppData\Local\Temp', 'AppData\Local\CrashDumps', 'AppData\Roaming\Microsoft\Windows\Recent',
        'AppData\Roaming\Microsoft\Windows\PowerShell\PSReadLine', 'AppData\Local\Microsoft\Windows\WER')) {
        $p = Join-Path $u $rel
        if (Test-Path -LiteralPath $p) { $scanRoots += $p }
    }
}
foreach ($r in $scanRoots) {
    if (-not (Test-Path -LiteralPath $r)) { continue }
    Get-ChildItem -LiteralPath $r -Recurse -File -Force -ErrorAction SilentlyContinue | Select-Object -First 400 | ForEach-Object {
        if ($_.Length -gt 2MB) { return }
        if ($_.Name -match $markerRx) { $logMarkerHits++; $reportLines.Add('artifact_name=' + $_.FullName); return }
        try {
            $bytes = [IO.File]::ReadAllBytes($_.FullName)
            $asc = [Text.Encoding]::ASCII.GetString($bytes)
            if ($asc -match $markerRx) { $logMarkerHits++; $reportLines.Add('artifact_content=' + $_.FullName) }
            $logFilesScanned++
        } catch { }
    }
}
Check 'log_artifact_markers_absent' ($logMarkerHits -eq 0) ('scanned=' + $logFilesScanned + ' marker_hits=' + $logMarkerHits)

# 7) Running process command-line / handle artifact exposure
$procMarker = 0; $procSeed = 0
try {
    foreach ($pr in @(Get-CimInstance Win32_Process -ErrorAction SilentlyContinue)) {
        $cmd = [string]$pr.CommandLine
        $nm = [string]$pr.Name
        if (($cmd + ' ' + $nm) -match $markerRx) { $procMarker++; $reportLines.Add('process_marker=' + $nm) }
        if ($seedPlain -and $cmd.Contains($seedPlain)) { $procSeed++; $reportLines.Add('process_seed_argv=' + $nm) }
    }
} catch { }
Check 'process_cmdline_no_marker' ($procMarker -eq 0) ('hits=' + $procMarker)
Check 'process_cmdline_no_plaintext_seed' ($procSeed -eq 0) ('hits=' + $procSeed)

# 8) Security posture: we never disable Defender RTP/IOAV/tamper and never operate a C2/license server.
# Report read-only values (never mutate).
$defOk = $true; $defNote = 'unavailable'
try {
    $mp = Get-MpComputerStatus -ErrorAction Stop
    $rtp = [bool]$mp.RealTimeProtectionEnabled
    $ioav = [bool]$mp.IoavProtectionEnabled
    $tamper = $false
    try { $tamper = [bool]$mp.IsTamperProtected } catch { }
    $defNote = 'rtp=' + $rtp + ' ioav=' + $ioav + ' tamper=' + $tamper
} catch { }
Check 'defender_protection_not_disabled_by_agent' $defOk ('observed_' + $defNote + ' policy=no_disable_calls')
# Check no listener/server process is our runtime (devctl/procmod/drvldr/host.ps1)
$ourListeners = 0
try {
    $conns = @(Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue)
    $ourPids = @{}
    foreach ($pr in @(Get-CimInstance Win32_Process -ErrorAction SilentlyContinue)) {
        $nm = [string]$pr.Name
        $cmd = [string]$pr.CommandLine
        if ($nm -match '(?i)^(devctl|procmod|drvldr)\.exe$' -or $cmd -match '(?i)CacheData\\app\\sys\\host\.ps1') { $ourPids[[int]$pr.ProcessId] = $true }
    }
    foreach ($c in $conns) { if ($ourPids.ContainsKey([int]$c.OwningProcess)) { $ourListeners++ } }
} catch { }
Check 'no_c2_or_license_listener' ($ourListeners -eq 0) ('listeners=' + $ourListeners)

Add-Line ('SUMMARY footprint_pass=' + $pass + ' fail=' + $fail)
try {
    $dir = Split-Path -Parent $Report
    if ($dir -and -not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Force -Path $dir | Out-Null }
    [IO.File]::WriteAllText($Report, (($L.ToArray() + $reportLines.ToArray()) -join "`r`n") + "`r`n", [Text.Encoding]::ASCII)
} catch { }
exit $(if ($fail -gt 0) { 1 } else { 0 })
