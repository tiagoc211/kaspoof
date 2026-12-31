# install-release.ps1 - V4 BYOVD installer for Windows x64 / ARM64.
#
# V3 BYOVD uses user-mode layers, the UEFI SMBIOS loader, and (on x64) a runtime
# disk filter loaded through a signed vulnerable driver:
#   - no testsigning, no local driver signing; DSE stays ON
#   - Secure Boot must be OFF so the unsigned UEFI SMBIOS loader can run
#   - x64 BYOVD requires Memory Integrity/HVCI OFF and the vulnerable driver
#     blocklist disabled
#
# What it does:
#   1. copies app\ -> C:\ProgramData\Microsoft\Windows\CacheData\app (neutral runtime tree) and data\ ->
#      C:\ProgramData\Microsoft\Windows\CacheData (devctl.exe, procmod.exe, fwcfg.efi, drvldr.exe); migrates legacy state
#   2. cleans up a legacy V2 OemCfgFilter driver registration/cert if present
#   3. creates the normal-app shortcut to winapp.exe
# Then run:  C:\ProgramData\Microsoft\Windows\CacheData\app\winapp.exe  ->  New identity -> Apply -> Restart -> Load disk driver (Phase 2)
# v4.5.23: automatic Phase 2 task removed; two-phase is manual by design.
param(
    [string]$Source = $PSScriptRoot,
    [string]$Repo = 'C:\ProgramData\Microsoft\Windows\CacheData\app',
    [string]$Pd = 'C:\ProgramData\Microsoft\Windows\CacheData',
    [ValidateSet('auto', 'x64', 'arm64')][string]$Arch = 'auto',
    [switch]$NoInstall,
    [switch]$SkipSign
)
$ErrorActionPreference = 'Stop'
$ReleaseVersion = '5.0.1'
function Say([string]$m) { Write-Output $m }
function Read-ReleaseVersionFile([string]$Path) {
    if (-not (Test-Path -LiteralPath $Path)) { return '' }
    try {
        foreach ($line in @(Get-Content -LiteralPath $Path -ErrorAction Stop)) {
            $t = ([string]$line).Trim()
            if (-not $t -or $t.StartsWith('#')) { continue }
            if ($t -match '^(?i)version\s*[=:]\s*(\S+)$') { return $Matches[1].Trim() }
            if ($t -match '^([0-9]+(?:\.[0-9]+)+)$') { return $Matches[1] }
        }
    } catch { }
    return ''
}

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
Say ("admin=" + $isAdmin)
if (-not $isAdmin) { throw 'run install-release.ps1 from an elevated PowerShell' }
if (-not (Test-Path -LiteralPath (Join-Path $Source 'app\sys\host.ps1'))) { throw ('release payload not found under ' + $Source) }
if (-not (Test-Path -LiteralPath (Join-Path $Source 'data\devctl.exe'))) { throw 'release payload incomplete (data\devctl.exe missing)' }
if (-not (Test-Path -LiteralPath (Join-Path $Source 'app\sys\diag.ps1'))) { throw 'release payload incomplete (app\sys\diag.ps1 missing)' }
$arch = if ($Arch -eq 'auto') {
    $pa = $env:PROCESSOR_ARCHITECTURE
    try { $pa = [string](Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Environment' -Name PROCESSOR_ARCHITECTURE -ErrorAction Stop).PROCESSOR_ARCHITECTURE } catch { }
    if ($pa -match 'ARM64' -or $env:PROCESSOR_ARCHITEW6432 -match 'ARM64') { 'arm64' } else { 'x64' }
} else { $Arch }
$uefiLeaf = 'fwcfg-' + $arch + '.efi'
if (-not (Test-Path -LiteralPath (Join-Path $Source ('data\uefi\' + $uefiLeaf)))) { throw ('release payload missing uefi\' + $uefiLeaf) }
Say ('arch=' + $arch)
$payloadVersion = Read-ReleaseVersionFile (Join-Path $Source 'VERSION.txt')
if (-not $payloadVersion) { $payloadVersion = Read-ReleaseVersionFile (Join-Path $Source 'data\VERSION.txt') }
if (-not $payloadVersion) { $payloadVersion = Read-ReleaseVersionFile (Join-Path $Source 'app\VERSION.txt') }
if (-not $payloadVersion) { $payloadVersion = $ReleaseVersion }
Say ('payload_version=' + $payloadVersion + ' installer_version=' + $ReleaseVersion)
if (-not (Test-Path -LiteralPath (Join-Path $Source 'data\procmod.exe'))) { Say 'warning: data\procmod.exe missing (process memory/thread-control layer will be unavailable)' }
$prevRepoVersion = Read-ReleaseVersionFile (Join-Path $Repo 'VERSION.txt')
$prevDataVersion = Read-ReleaseVersionFile (Join-Path $Pd 'VERSION.txt')
$hadLegacyInstall = (Test-Path -LiteralPath (Join-Path $Pd 'cfg-journal.dat')) -or (Test-Path -LiteralPath (Join-Path $Repo 'kaspoof.ps1')) -or
                    (Test-Path -LiteralPath (Join-Path $Repo 'lab\final\kaspoof.ps1')) -or (Test-Path -LiteralPath 'C:\OemCfgLab')
$hadExistingInstall = (Test-Path -LiteralPath (Join-Path $Pd 'state1.dat')) -or (Test-Path -LiteralPath (Join-Path $Repo 'sys\host.ps1')) -or $hadLegacyInstall
if ($hadExistingInstall) {
    $prevMixed = $false
    if ($prevRepoVersion -and ($prevRepoVersion -ne $payloadVersion)) { $prevMixed = $true }
    if ($prevDataVersion -and ($prevDataVersion -ne $payloadVersion)) { $prevMixed = $true }
    if ($prevRepoVersion -and $prevDataVersion -and ($prevRepoVersion -ne $prevDataVersion)) { $prevMixed = $true }
    if ((-not $prevRepoVersion -or -not $prevDataVersion) -and -not $hadLegacyInstall) { $prevMixed = $true }
    Say ('installed_version_before repo=' + $(if ($prevRepoVersion) { $prevRepoVersion } else { 'missing_legacy' }) +
        ' data=' + $(if ($prevDataVersion) { $prevDataVersion } else { 'missing_legacy' }) +
        ' mixed_version_before=' + $prevMixed + ' legacy_install=' + $hadLegacyInstall)
}

# 0) environment status/preconditions
# Secure Boot must be OFF because the SMBIOS loader is an unsigned UEFI app.
# DSE does not need to be disabled: V3 has no kernel driver and works with
# normal DSE (testsigning OFF). If testsigning was left on by a V2 install,
# turn it off so Windows returns to normal driver signature enforcement.
$tsVal = 'unknown'
try {
    $tsLine = @(& bcdedit.exe /enum '{current}' 2>$null | Where-Object { [string]$_ -match '^\s*testsigning\s+(\S+)' } | Select-Object -First 1)
    $tsVal = if ($tsLine -and ([string]$tsLine -match '^\s*testsigning\s+(\S+)')) { $Matches[1] } else { 'not_set' }
    Say ("testsigning=" + $tsVal)
} catch { Say 'testsigning=unknown' }
if (@('Yes', 'Sim') -contains $tsVal) {
    & bcdedit.exe /set testsigning off *> $null
    Say ("testsigning_disabled=" + ($LASTEXITCODE -eq 0) + " (normal DSE; active after restart)")
}
$sb = $false
try { $sb = [bool](Confirm-SecureBootUEFI -ErrorAction Stop); Say ("secure_boot=" + $sb) } catch { Say 'secure_boot=unknown' }
if ($sb) {
    throw 'Secure Boot is enabled. V3 uses an unsigned UEFI SMBIOS loader; disable Secure Boot in BIOS/UEFI, then run setup again. (DSE/testsigning is not required.)'
}
if ((Test-Path -LiteralPath (Join-Path $Pd 'state1.dat')) -or (Test-Path -LiteralPath (Join-Path $Repo 'sys\host.ps1'))) { Say 'existing_install=True (files updated in place; journals/state are kept)' }

# Security environment baseline (v4.5.20): save original registry values and
# Defender exclusion existence once (never overwrite) so kaspoof restore/
# uninstall can put them back exactly. Baseline tracks whether each exclusion
# preexisted and whether we actually added it across repeated install/update.
$SecurityBaseline = Join-Path $Pd 'env.json'
# legacy path file name: security-baseline.json (migrated to env.json)
function Get-InstallRegState([string]$Path, [string]$Name) {
    $keyExisted = Test-Path -LiteralPath $Path
    $existed = $false; $val = $null
    if ($keyExisted) {
        try {
            $p = Get-ItemProperty -LiteralPath $Path -Name $Name -ErrorAction Stop
            if ($null -ne $p.PSObject.Properties[$Name]) { $existed = $true; $val = $p.$Name }
        } catch { }
    }
    return @{ key_existed = [bool]$keyExisted; existed = [bool]$existed; value = $val }
}
function Get-HvciVbsEffectiveState {
    $r = @{ known = $false; hvci = $false; vbs = $false }
    try {
        $dg = Get-CimInstance -Namespace 'root\Microsoft\Windows\DeviceGuard' -ClassName Win32_DeviceGuard -ErrorAction Stop
        if ($null -ne $dg) {
            $r.known = $true
            $r.hvci = (@($dg.SecurityServicesRunning) -contains 2)
            $r.vbs = ([int]$dg.VirtualizationBasedSecurityStatus -eq 2)
        }
    } catch { }
    return $r
}
function Test-InstallRegNonZero($Value) {
    if ($null -eq $Value) { return $false }
    $s = ([string]$Value).Trim()
    if ($s -eq '' -or $s -eq '0' -or $s -ieq 'false') { return $false }
    return $true
}
function Get-InstallRegOriginal([string]$Path, [string]$Name) {
    $st = Get-InstallRegState $Path $Name
    $kind = ''
    if ($st.existed) {
        try { $kind = [string](Get-Item -LiteralPath $Path).GetValueKind($Name) } catch { $kind = '' }
    }
    return [ordered]@{ path = $Path; name = $Name; key_existed = [bool]$st.key_existed; existed = [bool]$st.existed; value = $st.value; kind = $kind }
}
function Get-InstallDefenderExclusions {
    $list = @()
    try { $list = @((Get-MpPreference -ErrorAction Stop).ExclusionPath | Where-Object { $_ }) } catch { $list = @() }
    return @($list)
}
function Test-InstallPathExcluded($Excl, [string]$Path) {
    $norm = $Path.TrimEnd('\')
    foreach ($x in @($Excl)) {
        if ($x -and ($x.ToString().TrimEnd('\') -ieq $norm)) { return $true }
    }
    return $false
}
function Read-InstallSecurityBaseline {
    if (-not (Test-Path -LiteralPath $SecurityBaseline)) { return $null }
    try {
        $b = Get-Content -LiteralPath $SecurityBaseline -Raw -ErrorAction Stop | ConvertFrom-Json
        if ($b -and (@('win-state-env-v2', 'oemcfg-security-baseline-v1') -contains [string]$b.format)) { return $b }
    } catch { }
    return $null
}
function Write-InstallSecurityBaseline($Doc) {
    if (-not (Test-Path -LiteralPath $Pd)) { New-Item -ItemType Directory -Force -Path $Pd | Out-Null }
    $tmp = $SecurityBaseline + '.tmp'
    [IO.File]::WriteAllText($tmp, ($Doc | ConvertTo-Json -Depth 6), [Text.Encoding]::UTF8)
    Move-Item -LiteralPath $tmp -Destination $SecurityBaseline -Force
}
function Set-InstallBaselineExclusionAdded([string]$Path, [bool]$Added) {
    $b = Read-InstallSecurityBaseline
    if ($null -eq $b) { return }
    $changed = $false
    $exclusions = @($b.exclusions)
    foreach ($e in $exclusions) {
        if ($null -eq $e -or -not $e.path) { continue }
        if ($e.path.ToString().TrimEnd('\') -ieq $Path.TrimEnd('\')) {
            $curAdded = $false
            if ($null -ne $e.PSObject.Properties['added'] -and $null -ne $e.added) { $curAdded = [bool]$e.added }
            if ($curAdded -ne $Added) {
                $e | Add-Member -NotePropertyName added -NotePropertyValue ([bool]$Added) -Force
                $changed = $true
            }
        }
    }
    if ($changed) {
        $b | Add-Member -NotePropertyName exclusions -NotePropertyValue @($exclusions) -Force
        Write-InstallSecurityBaseline $b
    }
}
function Save-InstallSecurityBaseline {
    $specs = @(
        @{ path = 'HKLM:\SYSTEM\CurrentControlSet\Control\CI\Config'; name = 'VulnerableDriverBlocklistEnable' },
        @{ path = 'HKLM:\SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity'; name = 'Enabled' },
        @{ path = 'HKLM:\SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity'; name = 'Locked' },
        @{ path = 'HKLM:\SYSTEM\CurrentControlSet\Control\DeviceGuard'; name = 'EnableVirtualizationBasedSecurity' }
    )
    $curExcl = @(Get-InstallDefenderExclusions)
    if (Test-Path -LiteralPath $SecurityBaseline) {
        Say 'security_baseline_preexisting=True (kept)'
        $existing = Read-InstallSecurityBaseline
        if ($null -eq $existing) { Say 'security_baseline_unreadable=True (not overwritten)'; return }
        $changed = $false
        $values = @($existing.values)
        foreach ($spec in $specs) {
            $found = $false
            foreach ($v in $values) {
                if ($v -and ([string]$v.path -eq $spec.path) -and ([string]$v.name -eq $spec.name)) { $found = $true; break }
            }
            if (-not $found) { $values += (Get-InstallRegOriginal $spec.path $spec.name); $changed = $true }
        }
        $exclusions = @($existing.exclusions)
        foreach ($p in @($Repo, $Pd)) {
            $found = $false
            foreach ($e in $exclusions) {
                if ($e -and $e.path -and ($e.path.ToString().TrimEnd('\') -ieq $p.TrimEnd('\'))) { $found = $true; break }
            }
            if (-not $found) {
                $pre = Test-InstallPathExcluded $curExcl $p
                $exclusions += [ordered]@{ path = $p; preexisted = [bool]$pre; added = $false }
                $changed = $true
            }
        }
        if ($changed) {
            $existing | Add-Member -NotePropertyName values -NotePropertyValue @($values) -Force
            $existing | Add-Member -NotePropertyName exclusions -NotePropertyValue @($exclusions) -Force
            Write-InstallSecurityBaseline $existing
        }
        return
    }
    $excl = @()
    foreach ($p in @($Repo, $Pd)) {
        $pre = Test-InstallPathExcluded $curExcl $p
        $excl += [ordered]@{ path = $p; preexisted = [bool]$pre; added = $false }
    }
    $vals = @()
    foreach ($spec in $specs) { $vals += (Get-InstallRegOriginal $spec.path $spec.name) }
    $obj = [ordered]@{
        format = 'win-state-env-v2'
        createdUtc = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
        values = @($vals)
        exclusions = @($excl)
    }
    Write-InstallSecurityBaseline $obj
    Say 'security_baseline_created=True'
}

# 0a) x64 BYOVD prerequisites: configure automatically (takes effect after restart)
if ($arch -eq 'x64') {
    $baselineOk = $false
    try {
        Save-InstallSecurityBaseline
        $baselineOk = ($null -ne (Read-InstallSecurityBaseline))
    } catch { Say ('security_baseline_save_failed=' + $_.Exception.Message) }
    if (-not $baselineOk) {
        Say 'security_env_skipped=baseline_unavailable'
    } else {
    try {
        $ciKey = 'HKLM:\SYSTEM\CurrentControlSet\Control\CI\Config'
        $blState = Get-InstallRegState $ciKey 'VulnerableDriverBlocklistEnable'
        $was = if ($blState.existed) { [string]$blState.value } else { 'unset' }
        if ($blState.existed -and -not (Test-InstallRegNonZero $blState.value)) {
            Say ('vulnerable_driver_blocklist=0 was=' + $was + ' action=noop (already 0)')
        } else {
            if (-not $blState.key_existed) { New-Item -Path $ciKey -Force | Out-Null }
            Set-ItemProperty -Path $ciKey -Name 'VulnerableDriverBlocklistEnable' -Value ([int]0) -Type DWord
            Say ('vulnerable_driver_blocklist=0 was=' + $was + ' action=set (active after restart)')
        }
    } catch { Say ('vulnerable_driver_blocklist_set_failed=' + $_.Exception.Message) }
    try {
        $hvciKey = 'HKLM:\SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity'
        $dgKey = 'HKLM:\SYSTEM\CurrentControlSet\Control\DeviceGuard'
        $eff = Get-HvciVbsEffectiveState
        $hvciChanged = 0
        $en = Get-InstallRegState $hvciKey 'Enabled'
        $needHvci = ($en.existed -and (Test-InstallRegNonZero $en.value)) -or
                    (-not $en.existed -and (-not $eff.known -or $eff.hvci))
        if ($needHvci) {
            if (-not (Test-Path -LiteralPath $hvciKey)) { New-Item -Path $hvciKey -Force | Out-Null }
            Set-ItemProperty -Path $hvciKey -Name 'Enabled' -Value ([int]0) -Type DWord
            $hvciChanged++
        }
        $lo = Get-InstallRegState $hvciKey 'Locked'
        if ($lo.existed -and (Test-InstallRegNonZero $lo.value)) {
            Set-ItemProperty -Path $hvciKey -Name 'Locked' -Value ([int]0) -Type DWord
            $hvciChanged++
        }
        $vbs = Get-InstallRegState $dgKey 'EnableVirtualizationBasedSecurity'
        $needVbs = ($vbs.existed -and (Test-InstallRegNonZero $vbs.value)) -or
                   (-not $vbs.existed -and (-not $eff.known -or $eff.vbs))
        if ($needVbs) {
            if (-not (Test-Path -LiteralPath $dgKey)) { New-Item -Path $dgKey -Force | Out-Null }
            Set-ItemProperty -Path $dgKey -Name 'EnableVirtualizationBasedSecurity' -Value ([int]0) -Type DWord
            $hvciChanged++
        }
        if ($hvciChanged -gt 0) {
            Say ('hvci_vbs=disabled_pending_restart changed=' + $hvciChanged + ' (Memory Integrity/VBS OFF after restart)')
        } else {
            Say ('hvci_vbs=already_off effective_known=' + [bool]$eff.known + ' hvci_running=' + [bool]$eff.hvci + ' vbs_running=' + [bool]$eff.vbs)
        }
    } catch { Say ('hvci_vbs_set_failed=' + $_.Exception.Message) }
    try {
        $curExcl = @(Get-InstallDefenderExclusions)
        $added = 0; $failed = 0
        foreach ($p in @($Repo, $Pd)) {
            if (Test-InstallPathExcluded $curExcl $p) { continue }
            try {
                Add-MpPreference -ExclusionPath $p -ErrorAction Stop
                $after = @(Get-InstallDefenderExclusions)
                if (Test-InstallPathExcluded $after $p) {
                    Set-InstallBaselineExclusionAdded $p $true
                    $added++
                } else { $failed++ }
            } catch { $failed++ }
        }
        $preCount = 0
        $bDoc = Read-InstallSecurityBaseline
        foreach ($e in @($bDoc.exclusions)) { if ($e -and [bool]$e.preexisted) { $preCount++ } }
        Say ('defender_exclusions=' + ($failed -eq 0) + ' added=' + $added + ' preexisting=' + $preCount + ' failed=' + $failed)
    } catch { Say ('defender_exclusions=False error=' + $_.Exception.Message) }
    }
}

# 0) stop an existing runtime filter (BYOVD loader) before refreshing payload
$oldLoader = Join-Path $Pd 'drvldr.exe'
if (Test-Path -LiteralPath $oldLoader) { try { & $oldLoader remove 2>&1 | Out-Null } catch { } }
foreach ($legacyLoader in @('C:\ProgramData\OemCfg\OemCfgLoader.exe', 'C:\OemCfgLab\OemCfgLoader.exe')) {
    if (Test-Path -LiteralPath $legacyLoader) { try { & $legacyLoader remove 2>&1 | Out-Null } catch { } }
}

# 0b) migrate legacy OemCfg state to neutral root/filenames (journals/state kept)
$legacyPd = 'C:\ProgramData\OemCfg'
$legacyRepo = 'C:\OemCfgLab'
foreach ($d in $Repo, $Pd, (Join-Path $Pd 'uefi'), (Join-Path $Pd 'profiles')) { New-Item -ItemType Directory -Force -Path $d | Out-Null }
$stateMap = @{
    'cfg-journal.dat' = 'state1.dat'; 'netcfg-journal.dat' = 'state2.dat'
    'edid-journal.dat' = 'state3.dat'; 'procctl-journal.dat' = 'state4.dat'
    'security-baseline.json' = 'env.json'; 'config.original.txt' = 'config.orig'
    'last-verify.txt' = 'verify.cache'; 'leak-audit.txt' = 'audit-r.dat'
    'fs-leak-report.txt' = 'audit-f.dat'; 'audit-needles.txt' = 'needles.dat'
}
$migrated = 0
if (Test-Path -LiteralPath $legacyPd) {
    foreach ($oldName in $stateMap.Keys) {
        $oldPath = Join-Path $legacyPd $oldName
        $newPath = Join-Path $Pd $stateMap[$oldName]
        if ((Test-Path -LiteralPath $oldPath) -and -not (Test-Path -LiteralPath $newPath)) {
            try { Copy-Item -LiteralPath $oldPath -Destination $newPath -Force; $migrated++ } catch { }
        }
    }
    $oldProfiles = Join-Path $legacyPd 'profiles'
    if (Test-Path -LiteralPath $oldProfiles) {
        foreach ($pf in @(Get-ChildItem -LiteralPath $oldProfiles -File -Filter '*.seed' -ErrorAction SilentlyContinue)) {
            $dstPf = Join-Path $Pd ('profiles\' + $pf.BaseName + '.dat')
            if (-not (Test-Path -LiteralPath $dstPf)) { try { Copy-Item -LiteralPath $pf.FullName -Destination $dstPf -Force; $migrated++ } catch { } }
        }
    }
}
Say ('legacy_state_migrated=' + $migrated)

# 1) copy the runtime tree (includes loader + driver payload on x64)
foreach ($d in $Repo, $Pd, (Join-Path $Pd 'uefi'), (Join-Path $Pd 'profiles')) { New-Item -ItemType Directory -Force -Path $d | Out-Null }
$payloadRepoRoot = Join-Path $Source 'app'
$payloadRepoSet = @{}
foreach ($pf in @(Get-ChildItem -LiteralPath $payloadRepoRoot -Recurse -File -Force)) {
    $rel = $pf.FullName.Substring($payloadRepoRoot.Length).TrimStart('\').ToLowerInvariant()
    $payloadRepoSet[$rel] = $true
}
Copy-Item -Path (Join-Path $Source 'app\*') -Destination $Repo -Recurse -Force
Copy-Item -Path (Join-Path $Source 'data\*') -Destination $Pd -Recurse -Force
Copy-Item -LiteralPath (Join-Path $Pd ('uefi\' + $uefiLeaf)) -Destination (Join-Path $Pd 'uefi\fwcfg.efi') -Force
# Remove stale runtime-tree files that are no longer part of the payload so an
# in-place upgrade cannot leave mixed old/new scripts or helper artifacts.
$staleRepoRemoved = 0
foreach ($tf in @(Get-ChildItem -LiteralPath $Repo -Recurse -File -Force -ErrorAction SilentlyContinue)) {
    $rel = $tf.FullName.Substring($Repo.Length).TrimStart('\')
    if ($rel -ieq 'VERSION.txt') { continue }
    if (-not $payloadRepoSet.ContainsKey($rel.ToLowerInvariant())) {
        Remove-Item -LiteralPath $tf.FullName -Force -ErrorAction SilentlyContinue
        if (-not (Test-Path -LiteralPath $tf.FullName)) { $staleRepoRemoved++ }
    }
}
# v4: the loader embeds the filter/vulnerable payload; remove legacy plain .sys copies
# and known obsolete ProgramData helper/log artifacts (journals, profiles,
# security baseline and current uefi payload are preserved).
$stalePd = @(
    'driver\OemCfgFilter.sys', 'driver\storflt.sys', 'driver\iqvw64e.sys', 'loader.log', 'phase2-autoload.log', 'config.original.txt',
    'OemCfg.ps1', 'kaspoof.ps1', 'netcfg.ps1', 'CfgCtl.cpp', 'ProcCtl.cpp', 'cfgctl.obj', 'procctl.obj',
    'inventory.exe', 'inventory.obj', 'Inventory.cpp', 'OemCfgNet.c', 'OemCfgNet.inf', 'OemCfgNet.sys',
    'OemCfgNet.cat', 'OemCfgFilter.c', 'CfgEcho.sys', 'disk-probe.ps1', 'nvme_variants.ps1',
    'mac-apply.log', 'mac-revert.log', 'mac-apply-run.ps1', 'mac-revert-run.ps1',
    'unify-run.log', 'unify-run.ps1', 'rebuild-mac-journal.ps1', 'idtest.log', 'j.log',
    'laptop-provision.json', 'computerhardwareids.exe', 'cfgctl-restore.log', 'cfgctl-apply.log',
    'procctl-journal.dat.tmp', 'winget-Git.Git.err.log', 'winget-Git.Git.out.log',
    'winget-Python.Python.3.12.err.log', 'winget-Python.Python.3.12.out.log',
    'uefi\oemcfg.efi'
)
$stalePdRemoved = 0
foreach ($rel in $stalePd) {
    $fp = Join-Path $Pd $rel
    if (Test-Path -LiteralPath $fp) {
        Remove-Item -LiteralPath $fp -Force -ErrorAction SilentlyContinue
        if (-not (Test-Path -LiteralPath $fp)) { $stalePdRemoved++ }
    }
}
# Remove stale alternate-architecture UEFI leaf and diagnostic output copies.
foreach ($uf in @(Get-ChildItem -LiteralPath (Join-Path $Pd 'uefi') -File -Force -ErrorAction SilentlyContinue | Where-Object { ($_.Name -like 'fwcfg-*.efi' -and $_.Name -ine $uefiLeaf) -or $_.Name -like 'oemcfg-*.efi' })) {
    Remove-Item -LiteralPath $uf.FullName -Force -ErrorAction SilentlyContinue
    if (-not (Test-Path -LiteralPath $uf.FullName)) { $stalePdRemoved++ }
}
$uefiOutDir = Join-Path $Pd 'uefi\out'
if (Test-Path -LiteralPath $uefiOutDir) {
    Get-ChildItem -LiteralPath $uefiOutDir -Force -ErrorAction SilentlyContinue | ForEach-Object {
        Remove-Item -LiteralPath $_.FullName -Recurse -Force -ErrorAction SilentlyContinue
        if (-not (Test-Path -LiteralPath $_.FullName)) { $stalePdRemoved++ }
    }
}
# Remove legacy footprint trees after migration/copy (best effort; old rollout cleanup)
foreach ($legacyRoot in @($legacyPd, $legacyRepo)) {
    if ((Test-Path -LiteralPath $legacyRoot) -and ($legacyRoot -ine $Pd) -and ($legacyRoot -ine $Repo)) {
        try { Remove-Item -LiteralPath $legacyRoot -Recurse -Force -ErrorAction SilentlyContinue } catch { }
    }
}
# Write authoritative version stamps into both installed trees so status/
# preflight/verify can detect old or mixed-version installs.
foreach ($vf in @((Join-Path $Repo 'VERSION.txt'), (Join-Path $Pd 'VERSION.txt'))) {
    [IO.File]::WriteAllText($vf, ("version=" + $payloadVersion + "`r`n"), [Text.Encoding]::ASCII)
}
$repoVerAfter = Read-ReleaseVersionFile (Join-Path $Repo 'VERSION.txt')
$pdVerAfter = Read-ReleaseVersionFile (Join-Path $Pd 'VERSION.txt')
if (($repoVerAfter -ne $payloadVersion) -or ($pdVerAfter -ne $payloadVersion)) {
    throw ('mixed version detected after install: repo=' + $repoVerAfter + ' data=' + $pdVerAfter + ' expected=' + $payloadVersion)
}
Say ("version_after=" + $repoVerAfter + " version_match=True mixed_version_after=False stale_repo_files_removed=" + $staleRepoRemoved + " stale_pd_files_removed=" + $stalePdRemoved)
Say ("repo_files=" + @(Get-ChildItem -LiteralPath $Repo -Recurse -File).Count + " pd_files=" + ((Get-ChildItem -LiteralPath $Pd | ForEach-Object Name) -join ','))

# 2) clean up legacy V2 kernel filter/cert if upgrading from 2.x
$legacy = $false
try {
    $classKey = 'HKLM:\SYSTEM\CurrentControlSet\Control\Class\{4D36E967-E325-11CE-BFC1-08002BE10318}'
    $upper = @((Get-ItemProperty -Path $classKey -ErrorAction SilentlyContinue).UpperFilters | Where-Object { $_ })
    $kept = @($upper | Where-Object { $_ -ne 'OemCfgFilter' })
    if ($kept.Count -ne $upper.Count) {
        if ($kept.Count -eq 0) { Remove-ItemProperty -Path $classKey -Name UpperFilters -ErrorAction SilentlyContinue }
        else { Set-ItemProperty -Path $classKey -Name UpperFilters -Value ([string[]]$kept) -Type MultiString }
        $legacy = $true
    }
} catch { }
foreach ($svcName in @('OemCfgFilter', 'OemCfgByovd', 'OemCfgNet')) {
    try {
        if (Get-Service -Name $svcName -ErrorAction SilentlyContinue) {
            & sc.exe delete $svcName *> $null
            $legacy = $true
        }
    } catch { }
}
$legacySys = 'C:\Windows\System32\drivers\OemCfgFilter.sys'
if (Test-Path -LiteralPath $legacySys) { Remove-Item -LiteralPath $legacySys -Force -ErrorAction SilentlyContinue; $legacy = $true }
$legacyCerts = 0
foreach ($store in @('Cert:\LocalMachine\My', 'Cert:\LocalMachine\Root', 'Cert:\LocalMachine\TrustedPublisher')) {
    try {
        foreach ($c in @(Get-ChildItem $store -ErrorAction SilentlyContinue | Where-Object { $_.Subject -eq 'CN=OEM Configuration Filter' })) {
            Remove-Item -LiteralPath $c.PSPath -Force -ErrorAction SilentlyContinue
            $legacyCerts++
        }
    } catch { }
}
Say ("legacy_filter_removed=" + $legacy + " legacy_certs_removed=" + $legacyCerts)
if ($legacy) { Say 'legacy_filter_note=restart after applying a new identity (or run Restore originals if replacing an active V2 identity)' }

# 2b) v4.5.23: remove legacy automatic Phase 2 task from earlier 4.5.22 builds;
# Phase 2 is manual by design (never loads here).
try {
    $p2Name = 'OemCfgPhase2Load'
    $p2Task = Get-ScheduledTask -TaskName $p2Name -ErrorAction SilentlyContinue
    if ($p2Task) { Unregister-ScheduledTask -TaskName $p2Name -Confirm:$false -ErrorAction SilentlyContinue }
    $p2Gone = -not [bool](Get-ScheduledTask -TaskName $p2Name -ErrorAction SilentlyContinue)
    if (-not $p2Gone) {
        try { & schtasks.exe /Delete /TN $p2Name /F *> $null } catch { }
        $p2Gone = -not [bool](Get-ScheduledTask -TaskName $p2Name -ErrorAction SilentlyContinue)
    }
    if ($p2Gone) { Remove-Item -LiteralPath (Join-Path $Pd 'phase2-autoload.log') -Force -ErrorAction SilentlyContinue }
    foreach ($oldTask in @('OemCfgNetScrub')) {
        try {
            $ot = Get-ScheduledTask -TaskName $oldTask -ErrorAction SilentlyContinue
            if ($ot) { Unregister-ScheduledTask -TaskName $oldTask -Confirm:$false -ErrorAction SilentlyContinue }
        } catch { }
    }
    Say ('legacy_phase2_autoload_removed=' + $p2Gone)
} catch { Say ('legacy_phase2_autoload_error=' + $_.Exception.Message) }

# 3) normal-app shortcut (neutral name; removes legacy kaspoof shortcut)
$appExe = Join-Path $Repo 'winapp.exe'
if (Test-Path -LiteralPath $appExe) {
    $shortcutCount = 0
    try {
        $wsh = New-Object -ComObject WScript.Shell
        $dirs = @(
            [Environment]::GetFolderPath('CommonDesktopDirectory'),
            [Environment]::GetFolderPath('CommonPrograms')
        )
        foreach ($d in $dirs) {
            if (-not $d -or -not (Test-Path -LiteralPath $d)) { continue }
            $oldLnk = Join-Path $d 'kaspoof.lnk'
            if (Test-Path -LiteralPath $oldLnk) { Remove-Item -LiteralPath $oldLnk -Force -ErrorAction SilentlyContinue }
            $lnk = $wsh.CreateShortcut((Join-Path $d 'winapp.lnk'))
            $lnk.TargetPath = $appExe
            $lnk.WorkingDirectory = $Repo
            $lnk.Description = 'Windows application launcher'
            $lnk.IconLocation = ($appExe + ',0')
            $lnk.Save()
            $shortcutCount++
        }
    } catch { Say ('shortcut_error=' + $_.Exception.Message) }
    Say ("app_exe=" + $appExe + " shortcuts_created=" + $shortcutCount)
} else {
    Say 'app_exe_missing=True'
}
Say 'next: open winapp.exe -> New identity -> Apply -> Restart now'
Say '      after restart: run manual Load disk driver (Phase 2):'
Say '      powershell -File C:\ProgramData\Microsoft\Windows\CacheData\app\sys\host.ps1 -Mode load-driver'
Say 'install_done=True'
