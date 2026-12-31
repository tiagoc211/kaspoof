# kaspoof.ps1 - kaspoof desktop app (WinForms UI + CLI core).
#
# Flow (all layers share one master seed):
#   New identity : generate random seed -> revert old -> stage SMBIOS ESP seed,
#                  cfgctl apply --seed (registry incl. computer name/ProductId/
#                  InstallDate, CPU registry caches, GPU name + VBIOS registry
#                  values, NetworkList profiles, MountedDevices volume-GUID
#                  aliases, all fixed NTFS volumes)
#                  -> mac-spoof apply (Wi-Fi 2, Ethernet 2, no restart) -> prompt
#                  Restart. One reboot activates SMBIOS (UEFI pre-boot), computer
#                  name, MACs, mounted volume serials and volume-GUID aliases.
#   Status       : compares the four layer seeds and prints derived tokens.
#   Restore      : cfgctl restore, mac-spoof revert, SMBIOS config -> probe,
#                  legacy disk-filter cleanup -> prompt Restart (originals return).
#   V3 BYOVD     : user-mode layers + UEFI SMBIOS loader + unsigned disk filter
#                  loaded at runtime through a signed vulnerable driver (BYOVD).
#                  DSE stays ON; Secure Boot stays OFF (unsigned UEFI loader).
#                  Two-phase: apply -> restart -> Load disk driver (Phase 2).
#
# Modes: -Mode gui (default) | status | verify | audit | full-audit | new-identity | restore |
#        uninstall | deep-clean | preflight | posture | repair | load-driver | unload-driver |
#        backup-seed | restore-seed |
#        profile-save | profile-list | profile-apply | profile-delete
#        -Seed <hex> for new-identity (default: 128-bit random 16-byte hex,
#        master-<32 hex> = 39 printable ASCII chars inside the 1-63 contract)
#        -Path <file> for backup-seed / restore-seed
#        -Name <profile> for profile-* modes
#        -Adapters <names> override auto-detected physical network adapters
#        -DryRun (with new-identity: show plan, change nothing)
#        -Json (with status/verify) / -NoReboot (CLI: do not schedule Restart)
#        -PurgeVss / -PurgeUsn / -PurgeEventLogs (with deep-clean: destructive opt-in trace cleanup;
#        full event-log wipe is opt-in only, targeted network/registry scrub runs by default)
#        -HideTpm (with new-identity: opt-in UEFI ACPI TPM2/TCPA + SMBIOS Type 43 hiding;
#        refused while BitLocker protection is On; restore/probe boot restores TPM visibility)
param(
    [ValidateSet('gui', 'status', 'verify', 'audit', 'full-audit', 'new-identity', 'restore', 'uninstall', 'deep-clean', 'preflight', 'posture', 'repair', 'load-driver', 'unload-driver', 'backup-seed', 'restore-seed', 'profile-save', 'profile-list', 'profile-apply', 'profile-delete')]
    [string]$Mode = 'gui',
    [string]$Seed = '',
    [string]$Path = '',
    [string]$Name = '',
    [string[]]$Adapters = @(),
    [switch]$DryRun,
    [switch]$Json,
    [switch]$NoReboot,
    [switch]$PurgeVss,
    [switch]$PurgeUsn,
    [switch]$PurgeEventLogs,
    [switch]$HideTpm,
    [switch]$SppIdentifiers,
    [switch]$ProductKeys,
    [switch]$SppTokens,
    [switch]$SkipMsa,
    [switch]$MachineSid
)

$ErrorActionPreference = 'Stop'
$AppTitle = 'System Configuration'
$AppVersion = '5.0.1'
$Repo = 'C:\ProgramData\Microsoft\Windows\CacheData\app'
$Hwidctl = 'C:\ProgramData\Microsoft\Windows\CacheData\devctl.exe'
$DiskLoader = 'C:\ProgramData\Microsoft\Windows\CacheData\drvldr.exe'
$DiskFilter = 'C:\ProgramData\Microsoft\Windows\CacheData\driver\storflt.sys'
$VulnDriver = 'C:\ProgramData\Microsoft\Windows\CacheData\driver\iqvw64e.sys'
$MacSpoof = Join-Path $Repo 'sys\netapply.ps1'
$HwidJournal = 'C:\ProgramData\Microsoft\Windows\CacheData\state1.dat'
$MacJournal = 'C:\ProgramData\Microsoft\Windows\CacheData\state2.dat'
$EdidJournal = 'C:\ProgramData\Microsoft\Windows\CacheData\state3.dat'
$GpuLiveMap = 'C:\ProgramData\Microsoft\Windows\CacheData\gpu-live-map.dat'
$ProcJournal = 'C:\ProgramData\Microsoft\Windows\CacheData\state4.dat'
$ProcCtl = 'C:\ProgramData\Microsoft\Windows\CacheData\procmod.exe'
$EdidScript = Join-Path $Repo 'sys\displaycfg.ps1'
$SavedSmbios = 'C:\ProgramData\Microsoft\Windows\CacheData\config.orig'
$SecurityBaseline = 'C:\ProgramData\Microsoft\Windows\CacheData\env.json'
$EspDirRel = 'EFI\System'
$EspEfiName = 'fwcfg.efi'
$EspCfgName = 'fwcfg.dat'
$UefiEntryPath = '\EFI\System\fwcfg.efi'
$LegacyUefiEntryPath = '\EFI\OemCfg\oemcfg.efi'
$LegacyBootresEntryPath = '\EFI\Microsoft\Boot\bootres.efi'
$UefiCfgDir = 'EFI\System'
$UefiCfgName = 'fwcfg.dat'
$UefiCfgKey = [Text.Encoding]::ASCII.GetBytes('OemCfgCfgV2Key!!')
$RepoVersionFile = Join-Path $Repo 'VERSION.txt'
$DataVersionFile = 'C:\ProgramData\Microsoft\Windows\CacheData\VERSION.txt'
$LegacyUefiEntryDesc = 'OEM Configuration Table Loader'

function Test-Admin {
    return ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
        [Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Test-ValidSeed([string]$s) {
    if ($null -eq $s) { return $false }
    if ($s.Length -lt 1 -or $s.Length -gt 63) { return $false }
    return ($s -match '\A[\x20-\x7E]{1,63}\z')
}
function Protect-SeedToken([string]$seed) {
    $key = [Text.Encoding]::ASCII.GetBytes('hwidlab/seed-store/v1')
    $sb = [Text.Encoding]::UTF8.GetBytes($seed)
    $out = New-Object System.Text.StringBuilder
    [void]$out.Append('s2:')
    for ($i = 0; $i -lt $sb.Length; $i++) {
        $k = ([int]$key[$i % $key.Length] -bxor (($i * 0x3D + 0x5A) -band 0xFF))
        $c = ([int]$sb[$i] -bxor $k)
        [void]$out.Append($c.ToString('x2'))
    }
    return $out.ToString()
}
function Unprotect-SeedToken([string]$token) {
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
    $s = $out.ToString()
    if (-not (Test-ValidSeed $s)) { return '' }
    return $s
}
function Get-SeedFingerprint([string]$seed) {
    if (-not $seed) { return '<none>' }
    $sha = [Security.Cryptography.SHA256]::Create()
    try {
        $h = $sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($seed))
        return (([BitConverter]::ToString($h) -replace '-', '').ToLower().Substring(0, 12))
    } finally { $sha.Dispose() }
}

function Normalize-NetGuid([string]$g) {
    if ($null -eq $g) { return '' }
    return (([string]$g).Trim().Trim([char[]]'{}').ToUpperInvariant())
}

function Get-FreeEspDriveLetter {
    foreach ($l in @('S','T','R','Q','P','O','N','M','L','K','J','I','H','G','F','E')) {
        if (-not (Test-Path -LiteralPath ($l + ':\'))) { return $l }
    }
    return ''
}

function Mount-Esp {
    # Choose a free temporary drive letter instead of assuming S: is unused.
    foreach ($l in @('S','T','R','Q','P','O','N','M','L','K','J','I','H','G','F','E')) {
        if (Test-Path -LiteralPath ($l + ':\')) { continue }
        & mountvol.exe ($l + ':') /s *> $null
        if ($LASTEXITCODE -eq 0) { return $l }
    }
    return ''
}

function Dismount-Esp([string]$letter) {
    if ($letter) { & mountvol.exe ($letter + ':') /d *> $null }
}

function Read-UefiConfigLines([string]$path) {
    $bytes = [IO.File]::ReadAllBytes($path)
    if ($bytes.Length -ge 4 -and $bytes[0] -eq 0x4F -and $bytes[1] -eq 0x43 -and $bytes[2] -eq 0x46 -and $bytes[3] -eq 0x31) {
        $plain = New-Object byte[] ($bytes.Length - 4)
        for ($i = 4; $i -lt $bytes.Length; $i++) {
            $plain[$i - 4] = [byte]($bytes[$i] -bxor $UefiCfgKey[($i - 4) % $UefiCfgKey.Length])
        }
        return @([Text.Encoding]::ASCII.GetString($plain) -split "`r?`n")
    }
    return @([Text.Encoding]::ASCII.GetString($bytes) -split "`r?`n")
}
function Write-UefiConfigFile([string]$path, [string]$text) {
    $plain = [Text.Encoding]::ASCII.GetBytes($text)
    $out = New-Object byte[] (4 + $plain.Length)
    [Text.Encoding]::ASCII.GetBytes('OCF1').CopyTo($out, 0)
    for ($i = 0; $i -lt $plain.Length; $i++) {
        $out[4 + $i] = [byte]($plain[$i] -bxor $UefiCfgKey[$i % $UefiCfgKey.Length])
    }
    [IO.File]::WriteAllBytes($path, $out)
}
function Get-SmbiosConfig {
    # returns hashtable @{mode=...; seed=...; tpm=...; raw=@(...)} or $null
    $res = @{ mode = ''; seed = ''; tpm = ''; raw = @() }
    $ok = $false
    $letter = Mount-Esp
    if (-not $letter) { return $null }
    try {
        $cands = @(
            (Join-Path ($letter + ':\') (Join-Path $EspDirRel $EspCfgName)),
            ($letter + ':\EFI\Microsoft\Boot\bootres.dat'),
            ($letter + ':\EFI\OemCfg\config.txt'))
        foreach ($cfg in $cands) {
            if (-not (Test-Path -LiteralPath $cfg)) { continue }
            $lines = @(Read-UefiConfigLines $cfg)
            $res.raw = $lines
            foreach ($l in $lines) {
                if ($l -match '^mode=(.*)$') { $res.mode = $Matches[1].Trim() }
                if ($l -match '^seedv2=(.*)$') { $res.seed = Unprotect-SeedToken $Matches[1].Trim() }
                elseif ($l -match '^seed=(.*)$') { $res.seed = $Matches[1].Trim() }
                if ($l -match '^tpm=(.*)$') { $res.tpm = $Matches[1].Trim() }
            }
            if ($res.seed -and -not (Test-ValidSeed $res.seed)) { $res.seed = '' }
            $ok = $true
            break
        }
    } catch { } finally {
        Dismount-Esp $letter
    }
    if ($ok) { return $res } else { return $null }
}

function Set-SmbiosConfig([string]$newMode, [string]$newSeed, [string]$newTpm = '') {
    if ($newSeed -and -not (Test-ValidSeed $newSeed)) {
        throw 'invalid seed: must be 1-63 printable ASCII characters (no control/newline/NUL)'
    }
    if ($newTpm -and $newTpm -ne 'hide') { throw 'invalid tpm config (only hide is supported)' }
    $lines = @("mode=$newMode")
    if ($newSeed) { $lines += ("seedv2=" + (Protect-SeedToken $newSeed)) }
    if ($newTpm -eq 'hide') { $lines += 'tpm=hide' }
    $lines += 'report=0'
    $letter = Mount-Esp
    if (-not $letter) { throw 'mountvol /s failed (no free drive letter)' }
    try {
        $dir = Join-Path ($letter + ':\') $EspDirRel
        if (-not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Force -Path $dir | Out-Null }
        # carry original SystemUUID NVRAM backup lines (obfuscated config; not printed)
        foreach ($cp in @((Join-Path $dir $UefiCfgName), ($letter + ':\EFI\OemCfg\config.txt'))) {
            if (-not (Test-Path -LiteralPath $cp)) { continue }
            foreach ($ln in @(Read-UefiConfigLines $cp)) {
                $t = ([string]$ln).Trim()
                if ($t -match '^orig_nvram=' -or $t -match '^orig_nvram_layout=') { $lines += $t }
            }
        }
        $lines = @($lines | Select-Object -Unique)
        # keep a one-time backup of the pre-spoof config (probe/default) for reference
        if (-not (Test-Path -LiteralPath $SavedSmbios)) {
            $oldCfg = Join-Path $dir $EspCfgName
            if (-not (Test-Path -LiteralPath $oldCfg)) { $oldCfg = ($letter + ':\EFI\OemCfg\config.txt') }
            if (Test-Path -LiteralPath $oldCfg) { Copy-Item -LiteralPath $oldCfg -Destination $SavedSmbios -Force }
        }
        Write-UefiConfigFile (Join-Path $dir $EspCfgName) (($lines -join "`r`n") + "`r`n")
        foreach ($legacyDir in @(($letter + ':\EFI\OemCfg'), ($letter + ':\EFI\Microsoft\Boot'))) {
            if (-not (Test-Path -LiteralPath $legacyDir)) { continue }
            foreach ($legacyFile in @('oemcfg.efi', 'config.txt', 'bootres.efi', 'bootres.dat')) {
                Remove-Item -LiteralPath (Join-Path $legacyDir $legacyFile) -Force -ErrorAction SilentlyContinue
            }
            if ($legacyDir -like '*\EFI\OemCfg') { Remove-Item -LiteralPath $legacyDir -Recurse -Force -ErrorAction SilentlyContinue }
        }
    } finally {
        Dismount-Esp $letter
    }
}

function Get-HwidctlJournalState {
    $r = @{ exists = $false; parsed = $false; records = 0; seed = ''; error = '' }
    $r.exists = Test-Path -LiteralPath $HwidJournal
    if (-not $r.exists) { return $r }
    if (-not (Test-Path -LiteralPath $Hwidctl)) { $r.error = 'cfgctl.exe missing'; return $r }
    try {
        $prev = $ErrorActionPreference
        $ErrorActionPreference = 'Continue'
        try { $out = & powershell.exe -NoProfile -Command "& '$Hwidctl' status --json" 2>$null }
        finally { $ErrorActionPreference = $prev }
        $j = ($out -join "`n") | ConvertFrom-Json
        if ($j -and $j.journal -and $j.journal.exists) {
            $r.parsed = [bool]$j.journal.parsed
            if ($r.parsed) {
                $r.records = [int]$j.journal.records
                $seedVal = ''
                if ($j.journal.PSObject.Properties.Name -contains 'seed_ref' -and $j.journal.seed_ref) {
                    $seedVal = Unprotect-SeedToken ([string]$j.journal.seed_ref)
                } elseif ($j.journal.PSObject.Properties.Name -contains 'seed' -and $j.journal.seed) {
                    $seedVal = [string]$j.journal.seed
                }
                $r.seed = $seedVal
                if (-not $r.seed) { $r.parsed = $false; $r.error = 'journal parsed without seed' }
            } else {
                $r.error = [string]$j.journal.error
                if (-not $r.error) { $r.error = 'journal unreadable' }
            }
        } else {
            $r.error = 'journal status unavailable'
        }
    } catch { $r.error = 'journal status unreadable' }
    return $r
}
function Get-HwidctlSeed {
    $st = Get-HwidctlJournalState
    if ($st.exists -and $st.parsed -and $st.seed) { return [string]$st.seed }
    return ''
}
function Read-VersionStamp([string]$Path) {
    $r = @{ present = $false; version = ''; error = '' }
    if (-not (Test-Path -LiteralPath $Path)) { return $r }
    $r.present = $true
    try {
        foreach ($line in @(Get-Content -LiteralPath $Path -ErrorAction Stop)) {
            $t = ([string]$line).Trim()
            if (-not $t -or $t.StartsWith('#')) { continue }
            if ($t -match '^(?i)version\s*[=:]\s*(\S+)$') { $r.version = $Matches[1].Trim(); break }
            if ($t -match '^([0-9]+(?:\.[0-9]+)+)$') { $r.version = $Matches[1]; break }
        }
        if (-not $r.version) { $r.error = 'version missing in stamp' }
    } catch { $r.error = 'version stamp unreadable' }
    return $r
}
function Get-InstalledScriptVersion {
    $p = Join-Path $Repo 'sys\host.ps1'
    try {
        if (-not (Test-Path -LiteralPath $p)) { return '' }
        $m = Select-String -LiteralPath $p -Pattern '^\$AppVersion\s*=\s*''([^'']+)''' -List -ErrorAction Stop
        if ($m -and $m.Matches.Count -gt 0) { return [string]$m.Matches[0].Groups[1].Value }
    } catch { }
    return ''
}
function Get-VersionState {
    $repo = Read-VersionStamp $RepoVersionFile
    $data = Read-VersionStamp $DataVersionFile
    $scriptVer = Get-InstalledScriptVersion
    $app = [string]$script:AppVersion
    $states = @()
    $missing = @()
    if ($repo.present) { $states += [string]$repo.version } else { $missing += 'repo_stamp' }
    if ($data.present) { $states += [string]$data.version } else { $missing += 'data_stamp' }
    if ($scriptVer) { $states += $scriptVer }
    $anyStamp = ($repo.present -or $data.present)
    $installedScript = Test-Path -LiteralPath (Join-Path $Repo 'lab\final\kaspoof.ps1')
    $mixed = $false; $mismatch = @()
    if ($anyStamp) {
        if (-not $repo.present -or -not $data.present) { $mixed = $true; $mismatch += 'partial_stamps' }
        foreach ($v in @($states)) {
            if (-not $v -or $v -ne $app) { $mixed = $true; $mismatch += 'component_mismatch' }
        }
        if ($repo.present -and $data.present -and $repo.version -ne $data.version) { $mixed = $true; $mismatch += 'repo_data_mismatch' }
    } elseif ($installedScript) {
        $mixed = $true; $mismatch += 'legacy_install_missing_stamps'
    } elseif ($scriptVer -and $scriptVer -ne $app) {
        $mixed = $true; $mismatch += 'script_version_mismatch'
    }
    if ($installedScript -and -not $scriptVer) { $mixed = $true; $mismatch += 'legacy_script_no_version' }
    if ($installedScript -and $scriptVer -and ($scriptVer -ne $app)) { $mixed = $true; $mismatch += 'script_version_mismatch' }
    return @{
        app = $app; repo_present = [bool]$repo.present; repo_version = [string]$repo.version
        data_present = [bool]$data.present; data_version = [string]$data.version
        script_version = $scriptVer; stamps_present = $anyStamp
        mixed = $mixed; missing = @($missing); mismatch = @($mismatch | Sort-Object -Unique)
    }
}
function Convert-MacJournalXor([string]$seed, [byte[]]$data) {
    $sha = [Security.Cryptography.SHA256]::Create()
    try {
        $key = $sha.ComputeHash([Text.Encoding]::UTF8.GetBytes("hwidlab/mac-journal/v2/$seed"))
        $out = New-Object byte[] $data.Length
        $pos = 0
        while ($pos -lt $data.Length) {
            for ($i = 0; $i -lt $key.Length -and $pos -lt $data.Length; $i++) {
                $out[$pos] = [byte]($data[$pos] -bxor $key[$i]); $pos++
            }
            if ($pos -lt $data.Length) { $key = $sha.ComputeHash($key) }
        }
        return ,$out
    } finally { $sha.Dispose() }
}

function Get-MacJournalState {
    # reads state2.dat: v2 (obfuscated "# netcfg journal v2") or legacy v1 JSON.
    # Returns explicit exists/valid/empty/corrupt so an empty or corrupt leftover
    # file is reported honestly and never counted as an active spoof layer.
    $r = @{ exists = $false; valid = $false; empty = $false; corrupt = $false; entries = @(); seed = ''; error = '' }
    if (-not (Test-Path -LiteralPath $MacJournal)) { return $r }
    $r.exists = $true
    try {
        $raw = Get-Content -LiteralPath $MacJournal -Raw -ErrorAction Stop
        if (-not $raw -or $raw.Trim().Length -eq 0) { $r.empty = $true; $r.error = 'empty file'; return $r }
        $parsed = $null
        if ($raw.StartsWith('# win-state journal v2') -or $raw.StartsWith('# netcfg journal v2') -or $raw.StartsWith('# mac journal v2')) {
            $lines = @($raw -split "`r?`n")
            $seedStr = ''
            $headerFound = $false
            if ($lines.Count -gt 1 -and $lines[1] -match '^# seedv2 (s2:[0-9a-fA-F]+)$') {
                $headerFound = $true
                $seedStr = Unprotect-SeedToken $Matches[1]
            } elseif ($lines.Count -gt 1 -and $lines[1] -match '^# seed ([0-9a-fA-F]+)$') {
                $headerFound = $true
                $seedHex = $Matches[1]
                for ($i = 0; $i + 1 -lt $seedHex.Length; $i += 2) {
                    $seedStr += [char][Convert]::ToByte($seedHex.Substring($i, 2), 16)
                }
            }
            if (-not $headerFound) { $r.corrupt = $true; $r.error = 'seed header missing or invalid'; return $r }
            if (-not (Test-ValidSeed $seedStr)) { $r.corrupt = $true; $r.error = 'seed header invalid'; return $r }
            if ($lines.Count -lt 3) { $r.corrupt = $true; $r.error = 'body missing'; return $r }
            $blob = (($lines[2..($lines.Count - 1)]) -join '').Trim()
            if (-not $blob) { $r.corrupt = $true; $r.error = 'body empty'; return $r }
            $plain = Convert-MacJournalXor $seedStr ([Convert]::FromBase64String($blob))
            $parsed = ([Text.Encoding]::UTF8.GetString($plain)) | ConvertFrom-Json
        } else {
            $parsed = $raw | ConvertFrom-Json
        }
        if ($null -eq $parsed) { $r.corrupt = $true; $r.error = 'unparseable JSON'; return $r }
        $good = @()
        foreach ($e in @($parsed)) {
            if ($null -eq $e) { continue }
            if ($e -is [string] -or $e -is [ValueType]) { continue }
            if ($e.guid -or $e.seed -or $e.spoof) { $good += $e }
        }
        if ($good.Count -eq 0) { $r.empty = $true; $r.error = 'no entries'; return $r }
        $seed = ''
        foreach ($e in $good) { if ($e.seed) { $seed = [string]$e.seed; break } }
        if (-not $seed) { $r.corrupt = $true; $r.error = 'entry seed missing'; return $r }
        if (-not (Test-ValidSeed $seed)) { $r.corrupt = $true; $r.error = 'entry seed invalid'; return $r }
        $r.entries = @($good); $r.seed = $seed; $r.valid = $true
        return $r
    } catch {
        $r.corrupt = $true; $r.error = 'unreadable or malformed'
        return $r
    }
}
function Get-MacJournalEntries {
    return @((Get-MacJournalState).entries)
}
function Get-MacSeed {
    return [string]((Get-MacJournalState).seed)
}
function Get-MacEntries {
    return @((Get-MacJournalState).entries)
}
function Get-NetLiveRuntimeInfo {
    # Live kernel network identity layer diagnostics (counts/booleans only).
    $r = @{ active = $false; plan_present = $false; plan_entries = 0; sites = 0; mac_sites = 0; bt_sites = 0; guid_sites = 0; pnp_sites = 0; failed = 0 }
    $r.plan_present = Test-Path -LiteralPath 'C:\ProgramData\Microsoft\Windows\CacheData\netplan.dat'
    if (-not (Test-Path -LiteralPath $DiskLoader)) { return $r }
    try {
        $prevEapNet = $ErrorActionPreference
        $ErrorActionPreference = 'Continue'
        try { $out = (& $DiskLoader stats 2>$null | Out-String) }
        finally { $ErrorActionPreference = $prevEapNet }
        if ($out -match 'net_live_active=(\d+)') { $r.active = ([int]$Matches[1] -ne 0) }
        if ($out -match 'net_plan_entries=(\d+)') { $r.plan_entries = [int]$Matches[1] }
        if ($out -match 'net_sites=(\d+)') { $r.sites = [int]$Matches[1] }
        if ($out -match 'net_mac_sites=(\d+)') { $r.mac_sites = [int]$Matches[1] }
        if ($out -match 'net_bt_sites=(\d+)') { $r.bt_sites = [int]$Matches[1] }
        if ($out -match 'net_guid_sites=(\d+)') { $r.guid_sites = [int]$Matches[1] }
        if ($out -match 'net_pnp_sites=(\d+)') { $r.pnp_sites = [int]$Matches[1] }
        if ($out -match 'net_failed=(\d+)') { $r.failed = [int]$Matches[1] }
    } catch { }
    return $r
}
function Get-NetPermanentResidualInfo {
    # Report only counts/booleans: PermanentAddress is the original hardware MAC
    # cached in the NDIS miniport/IF block (not a live OID query) and cannot be
    # changed by NetworkAddress in user mode. Never emits raw MAC bytes.
    $res = @{ differing = 0; total = 0; present = 0; matches_spoof = 0; spoof_checked = 0 }
    try {
        $spoofByGuid = @{}
        foreach ($e in @(Get-MacEntries)) {
            if ($e.guid -and $e.spoof) { $spoofByGuid[(Normalize-NetGuid ([string]$e.guid))] = ([string]$e.spoof).ToUpperInvariant() }
        }
        foreach ($na in @(Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object { $_.Status -ne 'Not Present' })) {
            $res.total++
            $cur = (([string]$na.MacAddress) -replace '[^0-9A-Fa-f]', '').ToUpper()
            $perm = (([string]$na.PermanentAddress) -replace '[^0-9A-Fa-f]', '').ToUpper()
            if ($perm.Length -eq 12 -and $cur.Length -eq 12 -and $perm -ne $cur) { $res.differing++ }
            if ($perm.Length -eq 12) {
                $res.present++
                $g = Normalize-NetGuid ([string]$na.InterfaceGuid)
                if ($g -and $spoofByGuid.ContainsKey($g)) {
                    $res.spoof_checked++
                    if ($perm -eq [string]$spoofByGuid[$g]) { $res.matches_spoof++ }
                }
            }
        }
    } catch { }
    return $res
}
function Test-BluetoothPanAdapter($na) {
    if (-not $na) { return $false }
    try {
        $n = [string]$na.Name
        $d = [string]$na.InterfaceDescription
        $p = [string]$na.PNPDeviceID
        if ($n -match '(?i)bluetooth|personal area network') { return $true }
        if ($d -match '(?i)bluetooth|personal area network|BTHPAN|BthPan') { return $true }
        if ($p -match '(?i)BTHENUM|BTHPAN|MS_BTHPAN') { return $true }
    } catch { }
    return $false
}
function Test-VirtualNetAdapter($na) {
    if (-not $na) { return $false }
    try {
        $n = [string]$na.Name
        $d = [string]$na.InterfaceDescription
        $p = [string]$na.PNPDeviceID
        if ($n -match '(?i)wi-?fi direct virtual|hosted network virtual|virtual wi-?fi|\bWAN Miniport\b') { return $true }
        if ($d -match '(?i)wi-?fi direct virtual|hosted network virtual|virtual wi-?fi|VWIFIMP|\bWAN Miniport\b') { return $true }
        if ($p -match '(?i)VWIFIMP|MS_WAN|WAN Miniport') { return $true }
    } catch { }
    return $false
}
function Get-PhysicalAdapterNames {
    # Include physical Ethernet/Wi-Fi plus Bluetooth PAN adapters (previously
    # filtered out) and any present virtual Wi-Fi Direct/WAN adapter with a
    # real MAC. netcfg identifies each class and attempts NetworkAddress
    # spoofing/scrub safely; vwifimp/wanarp services are left untouched because
    # this registry-keyword path doesn't need to stop them.
    $all = @(Get-NetAdapter -ErrorAction SilentlyContinue |
        Where-Object {
            $_.Status -ne 'Not Present' -and
            ([string]$_.Name -notmatch '(?i)^(loopback|isatap|teredo|pseudo|kernel debug)') -and
            ((([string]$_.MacAddress) -replace '[^0-9A-Fa-f]', '') -match '^(?!000000000000$|ffffffffffff$)[0-9A-Fa-f]{12}$')
        } | Sort-Object ifIndex)
    $seen = @{}
    $names = @()
    foreach ($a in $all) {
        $nm = [string]$a.Name
        if (-not $nm) { continue }
        $k = $nm.ToLowerInvariant()
        if (-not $seen.ContainsKey($k)) { $seen[$k] = $true; $names += $nm }
    }
    return @($names)
}
function Get-SpoofAdapterNames {
    if ($Adapters -and @($Adapters).Count -gt 0) {
        $list = @()
        foreach ($a in @($Adapters)) {
            $list += @(($a -split ',') | ForEach-Object { $_.Trim() } | Where-Object { $_ })
        }
        return @($list)
    }
    return @(Get-PhysicalAdapterNames)
}
function Get-RestoreAdapterNames {
    $list = @()
    try {
        foreach ($e in @(Get-MacJournalEntries)) { if ($e.name) { $list += [string]$e.name } }
    } catch { }
    $list = @($list | Select-Object -Unique)
    if ($list.Count -eq 0) { $list = @(Get-PhysicalAdapterNames) }
    return @($list)
}

function Get-EdidSeed {    if (-not (Test-Path -LiteralPath $EdidJournal) -or -not (Test-Path -LiteralPath $EdidScript)) { return '' }
    try {
        $out = & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $EdidScript -Action status -Journal $EdidJournal 2>$null
        foreach ($l in @($out)) {
            if ([string]$l -match '^journal=present seed_ref=(s2:[0-9a-fA-F]+)') { return (Unprotect-SeedToken $Matches[1]) }
            if ([string]$l -match '^journal=present seed=(.*)$') { return $Matches[1].Trim() }
        }
    } catch { }
    return ''
}

function Get-ProcCtlInfo {
    $info = @{ exists = (Test-Path -LiteralPath $ProcJournal); records = 0; error = '' }
    if (-not $info.exists) { return $info }
    if (-not (Test-Path -LiteralPath $ProcCtl)) { $info.error = 'procmod.exe missing'; return $info }
    try {
        $out = & $ProcCtl status --journal $ProcJournal --json 2>$null | Out-String
        if ($LASTEXITCODE -eq 0 -and $out.Trim().Length -gt 0) {
            $j = $out | ConvertFrom-Json
            $info.records = [int]$j.records
            if ($j.error) { $info.error = [string]$j.error }
        } else {
            $info.error = 'journal unreadable'
        }
    } catch { $info.error = $_.Exception.Message }
    return $info
}

function Add-ProcCtlRestoreLog([System.Collections.Generic.List[string]]$Log) {
    if (-not (Test-Path -LiteralPath $ProcJournal)) {
        $Log.Add('[procctl restore] no journal - nothing to undo')
        return
    }
    if (-not (Test-Path -LiteralPath $ProcCtl)) {
        $Log.Add('[procctl restore] journal present but procmod.exe missing')
        return
    }
    $r = & $ProcCtl restore --journal $ProcJournal 2>&1 | Out-String
    $tail = ($r -split "`r?`n" | Where-Object { $_ -match '^(restore|error)' } | Select-Object -Last 1)
    $Log.Add('[procctl restore] rc=' + $LASTEXITCODE + ' ' + (($tail + '').Trim()))
}

function Get-DiskSeed {
    try {
        $v = [string](Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile' -Name LastProfileUpdate -ErrorAction Stop).LastProfileUpdate
        if ($v -match '^s2:') { return (Unprotect-SeedToken $v) }
        if (Test-ValidSeed $v) { return $v }
        return ''
    } catch { return '' }
}
function Get-SecurityRegState([string]$Path, [string]$Name) {
    $keyExisted = Test-Path -LiteralPath $Path
    $existed = $false
    $val = $null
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
function Get-AttestationSummary($tpmState) {
    $r = @{ secure_boot = 'unknown'; tpm2 = $false; tpm_present = $false; vbs = 'unknown'; hvci = $false; iommu = 'unverified_firmware' }
    try { $r.secure_boot = [string](Confirm-SecureBootUEFI -ErrorAction Stop) } catch { }
    if ($null -ne $tpmState) {
        $r.tpm_present = [bool]$tpmState.present
        $r.tpm2 = ([bool]$tpmState.present -and [bool]$tpmState.ready)
    }
    try {
        $dg = Get-HvciVbsEffectiveState
        if ($dg.known) {
            $r.vbs = [string]$dg.vbs
            $r.hvci = [bool]$dg.hvci
        }
    } catch { }
    return $r
}
function Test-SecurityRegNonZero($Value) {
    if ($null -eq $Value) { return $false }
    $s = ([string]$Value).Trim()
    if ($s -eq '' -or $s -eq '0' -or $s -ieq 'false') { return $false }
    return $true
}
function Get-RegOriginalState([string]$Path, [string]$Name) {
    $st = Get-SecurityRegState $Path $Name
    $kind = ''
    if ($st.existed) {
        try { $kind = [string](Get-Item -LiteralPath $Path).GetValueKind($Name) } catch { $kind = '' }
    }
    return [ordered]@{ path = $Path; name = $Name; key_existed = [bool]$st.key_existed; existed = [bool]$st.existed; value = $st.value; kind = $kind }
}
function Get-SecurityDefenderExclusions {
    $list = @()
    try { $list = @((Get-MpPreference -ErrorAction Stop).ExclusionPath | Where-Object { $_ }) } catch { $list = @() }
    return @($list)
}
function Test-SecurityPathExcluded($Excl, [string]$Path) {
    $norm = $Path.TrimEnd('\')
    foreach ($x in @($Excl)) {
        if ($x -and ($x.ToString().TrimEnd('\') -ieq $norm)) { return $true }
    }
    return $false
}
function Read-SecurityBaseline {
    if (-not (Test-Path -LiteralPath $SecurityBaseline)) { return $null }
    try {
        $b = Get-Content -LiteralPath $SecurityBaseline -Raw -ErrorAction Stop | ConvertFrom-Json
        if ($b -and (@('win-state-env-v2', 'oemcfg-security-baseline-v1') -contains [string]$b.format)) { return $b }
    } catch { }
    return $null
}
function Write-SecurityBaseline($Doc) {
    $dir = Split-Path -Parent $SecurityBaseline
    if ($dir -and -not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Force -Path $dir | Out-Null }
    $tmp = $SecurityBaseline + '.tmp'
    [IO.File]::WriteAllText($tmp, ($Doc | ConvertTo-Json -Depth 6), [Text.Encoding]::UTF8)
    Move-Item -LiteralPath $tmp -Destination $SecurityBaseline -Force
}
function Set-SecurityBaselineExclusionAdded([string]$Path, [bool]$Added) {
    $b = Read-SecurityBaseline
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
        Write-SecurityBaseline $b
    }
}

function Save-SecurityBaseline([System.Collections.Generic.List[string]]$Log) {
    $specs = @(
        @{ path = 'HKLM:\SYSTEM\CurrentControlSet\Control\CI\Config'; name = 'VulnerableDriverBlocklistEnable' },
        @{ path = 'HKLM:\SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity'; name = 'Enabled' },
        @{ path = 'HKLM:\SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity'; name = 'Locked' },
        @{ path = 'HKLM:\SYSTEM\CurrentControlSet\Control\DeviceGuard'; name = 'EnableVirtualizationBasedSecurity' }
    )
    $curExcl = @(Get-SecurityDefenderExclusions)
    if (Test-Path -LiteralPath $SecurityBaseline) {
        if ($Log) { $Log.Add('[env] security baseline already present (kept)') }
        $existing = Read-SecurityBaseline
        if ($null -eq $existing) {
            if ($Log) { $Log.Add('[env] security baseline unreadable (not overwritten)') }
            return $false
        }
        $changed = $false
        $values = @($existing.values)
        foreach ($spec in $specs) {
            $found = $false
            foreach ($v in $values) {
                if ($v -and ([string]$v.path -eq $spec.path) -and ([string]$v.name -eq $spec.name)) { $found = $true; break }
            }
            if (-not $found) { $values += (Get-RegOriginalState $spec.path $spec.name); $changed = $true }
        }
        $exclusions = @($existing.exclusions)
        foreach ($p in @($Repo, 'C:\ProgramData\Microsoft\Windows\CacheData')) {
            $found = $false
            foreach ($e in $exclusions) {
                if ($e -and $e.path -and ($e.path.ToString().TrimEnd('\') -ieq $p.TrimEnd('\'))) { $found = $true; break }
            }
            if (-not $found) {
                $pre = Test-SecurityPathExcluded $curExcl $p
                $exclusions += [ordered]@{ path = $p; preexisted = [bool]$pre; added = $false }
                $changed = $true
            }
        }
        if ($changed) {
            $existing | Add-Member -NotePropertyName values -NotePropertyValue @($values) -Force
            $existing | Add-Member -NotePropertyName exclusions -NotePropertyValue @($exclusions) -Force
            Write-SecurityBaseline $existing
        }
        return $false
    }
    $excl = @()
    foreach ($p in @($Repo, 'C:\ProgramData\Microsoft\Windows\CacheData')) {
        $pre = Test-SecurityPathExcluded $curExcl $p
        $excl += [ordered]@{ path = $p; preexisted = [bool]$pre; added = $false }
    }
    $vals = @()
    foreach ($spec in $specs) { $vals += (Get-RegOriginalState $spec.path $spec.name) }
    $obj = [ordered]@{
        format = 'win-state-env-v2'
        createdUtc = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
        values = @($vals)
        exclusions = @($excl)
    }
    Write-SecurityBaseline $obj
    if ($Log) { $Log.Add('[env] security baseline saved') }
    return $true
}

function Restore-ByovdEnvironment([System.Collections.Generic.List[string]]$Log) {
    if (-not (Test-Path -LiteralPath $SecurityBaseline)) {
        if ($Log) { $Log.Add('[env] security baseline absent; registry/exclusions left unchanged') }
        return
    }
    try { $b = Get-Content -LiteralPath $SecurityBaseline -Raw -ErrorAction Stop | ConvertFrom-Json }
    catch {
        if ($Log) { $Log.Add('[env] security baseline unreadable; registry/exclusions left unchanged') }
        return
    }
    if (-not $b -or (@('win-state-env-v2', 'oemcfg-security-baseline-v1') -notcontains [string]$b.format)) {
        if ($Log) { $Log.Add('[env] security baseline wrong format; left unchanged') }
        return
    }
    $valRestored = 0; $valFailed = 0
    foreach ($v in @($b.values)) {
        if ($null -eq $v) { continue }
        try {
            $path = [string]$v.path
            $name = [string]$v.name
            if ([bool]$v.existed) {
                if (-not (Test-Path -LiteralPath $path)) { New-Item -Path $path -Force | Out-Null }
                $kind = 'DWord'
                if ($null -ne $v.PSObject.Properties['kind'] -and [string]$v.kind) { $kind = [string]$v.kind }
                if (@('String', 'ExpandString', 'Binary', 'DWord', 'MultiString', 'QWord') -notcontains $kind) { $kind = 'DWord' }
                if ($kind -eq 'DWord') {
                    Set-ItemProperty -LiteralPath $path -Name $name -Value ([int]$v.value) -Type DWord -ErrorAction Stop
                } else {
                    Set-ItemProperty -LiteralPath $path -Name $name -Value $v.value -Type $kind -ErrorAction Stop
                }
            } else {
                if (Test-Path -LiteralPath $path) {
                    $present = $false
                    try {
                        $p = Get-ItemProperty -LiteralPath $path -Name $name -ErrorAction Stop
                        $present = $null -ne $p.PSObject.Properties[$name]
                    } catch { $present = $false }
                    if ($present) { Remove-ItemProperty -LiteralPath $path -Name $name -ErrorAction Stop }
                    if (-not [bool]$v.key_existed) {
                        try {
                            $k = Get-Item -LiteralPath $path -ErrorAction Stop
                            if (@($k.GetValueNames()).Count -eq 0 -and @($k.GetSubKeyNames()).Count -eq 0) {
                                Remove-Item -LiteralPath $path -Force -ErrorAction SilentlyContinue
                            }
                        } catch { }
                    }
                }
            }
            $valRestored++
        } catch { $valFailed++ }
    }
    $excRemoved = 0; $excKept = 0; $excFailed = 0
    $curExcl = @(Get-SecurityDefenderExclusions)
    foreach ($e in @($b.exclusions)) {
        if ($null -eq $e) { continue }
        if ([bool]$e.preexisted) { $excKept++; continue }
        $wasAdded = $true
        if ($null -ne $e.PSObject.Properties['added']) { $wasAdded = [bool]$e.added }
        if (-not $wasAdded) { $excKept++; continue }
        try {
            if (Test-SecurityPathExcluded $curExcl ([string]$e.path)) {
                Remove-MpPreference -ExclusionPath ([string]$e.path) -ErrorAction Stop
                $excRemoved++
            }
        } catch { $excFailed++ }
    }
    if ($valFailed -eq 0 -and $excFailed -eq 0) {
        Remove-Item -LiteralPath $SecurityBaseline -Force -ErrorAction SilentlyContinue
    }
    if ($Log) {
        $Log.Add('[env] restored registry=' + ($valFailed -eq 0) + ' values_restored=' + $valRestored + ' values_failed=' + $valFailed +
                 ' exclusions_removed=' + $excRemoved + ' exclusions_kept_preexisting=' + $excKept +
                 ' exclusions_failed=' + $excFailed + ' baseline_removed=' + (-not (Test-Path -LiteralPath $SecurityBaseline)))
    }
}

function Set-ByovdEnvironment([System.Collections.Generic.List[string]]$Log) {
    if (-not (Test-Path -LiteralPath $DiskLoader)) { return }
    $null = Save-SecurityBaseline $Log
    $bDoc = Read-SecurityBaseline
    if ($null -eq $bDoc) {
        $Log.Add('[env] security baseline unavailable; security changes skipped')
        return
    }
    try {
        $ciKey = 'HKLM:\SYSTEM\CurrentControlSet\Control\CI\Config'
        $blState = Get-SecurityRegState $ciKey 'VulnerableDriverBlocklistEnable'
        $was = if ($blState.existed) { [string]$blState.value } else { 'unset' }
        if ($blState.existed -and -not (Test-SecurityRegNonZero $blState.value)) {
            $Log.Add('[env] VulnerableDriverBlocklistEnable=0 was=' + $was + ' action=noop (already 0)')
        } else {
            if (-not $blState.key_existed) { New-Item -Path $ciKey -Force | Out-Null }
            Set-ItemProperty -Path $ciKey -Name 'VulnerableDriverBlocklistEnable' -Value ([int]0) -Type DWord
            $Log.Add('[env] VulnerableDriverBlocklistEnable=0 was=' + $was + ' action=set (active after restart)')
        }
    } catch { $Log.Add('[env] blocklist set failed: ' + $_.Exception.Message) }
    try {
        $hvciKey = 'HKLM:\SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity'
        $dgKey = 'HKLM:\SYSTEM\CurrentControlSet\Control\DeviceGuard'
        $eff = Get-HvciVbsEffectiveState
        $hvciChanged = 0
        $en = Get-SecurityRegState $hvciKey 'Enabled'
        $needHvci = ($en.existed -and (Test-SecurityRegNonZero $en.value)) -or
                    (-not $en.existed -and (-not $eff.known -or $eff.hvci))
        if ($needHvci) {
            if (-not (Test-Path -LiteralPath $hvciKey)) { New-Item -Path $hvciKey -Force | Out-Null }
            Set-ItemProperty -Path $hvciKey -Name 'Enabled' -Value ([int]0) -Type DWord
            $hvciChanged++
        }
        $lo = Get-SecurityRegState $hvciKey 'Locked'
        if ($lo.existed -and (Test-SecurityRegNonZero $lo.value)) {
            Set-ItemProperty -Path $hvciKey -Name 'Locked' -Value ([int]0) -Type DWord
            $hvciChanged++
        }
        $vbs = Get-SecurityRegState $dgKey 'EnableVirtualizationBasedSecurity'
        $needVbs = ($vbs.existed -and (Test-SecurityRegNonZero $vbs.value)) -or
                   (-not $vbs.existed -and (-not $eff.known -or $eff.vbs))
        if ($needVbs) {
            if (-not (Test-Path -LiteralPath $dgKey)) { New-Item -Path $dgKey -Force | Out-Null }
            Set-ItemProperty -Path $dgKey -Name 'EnableVirtualizationBasedSecurity' -Value ([int]0) -Type DWord
            $hvciChanged++
        }
        if ($hvciChanged -gt 0) {
            $Log.Add('[env] hvci_vbs=disabled_pending_restart changed=' + $hvciChanged + ' (active after restart)')
        } else {
            $Log.Add('[env] hvci_vbs=already_off effective_known=' + [bool]$eff.known + ' hvci_running=' + [bool]$eff.hvci + ' vbs_running=' + [bool]$eff.vbs)
        }
    } catch { $Log.Add('[env] HVCI/VBS set failed: ' + $_.Exception.Message) }
    try {
        $curExcl = @(Get-SecurityDefenderExclusions)
        $added = 0; $failed = 0
        foreach ($p in @($Repo, 'C:\ProgramData\Microsoft\Windows\CacheData')) {
            if (Test-SecurityPathExcluded $curExcl $p) { continue }
            try {
                Add-MpPreference -ExclusionPath $p -ErrorAction Stop
                $after = @(Get-SecurityDefenderExclusions)
                if (Test-SecurityPathExcluded $after $p) {
                    Set-SecurityBaselineExclusionAdded $p $true
                    $added++
                } else { $failed++ }
            } catch { $failed++ }
        }
        $preCount = 0
        foreach ($e in @($bDoc.exclusions)) { if ($e -and [bool]$e.preexisted) { $preCount++ } }
        $Log.Add('[env] Defender exclusions=' + ($failed -eq 0) + ' added=' + $added + ' preexisting=' + $preCount + ' failed=' + $failed + ' (real-time/tamper untouched)')
    } catch { $Log.Add('[env] Defender exclusions=False: ' + $_.Exception.Message) }
}

function Invoke-DiskLoader([string[]]$LoaderArgs) {
    if (-not (Test-Path -LiteralPath $DiskLoader)) { throw ('disk loader not found: ' + $DiskLoader) }
    $out = & $DiskLoader @LoaderArgs 2>&1 | Out-String
    return @{ rc = $LASTEXITCODE; out = $out.Trim() }
}
function Invoke-ProcessCaptureStdin([string]$FileName, [string]$Arguments, [string]$StdinText) {
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $FileName
    $psi.Arguments = $Arguments
    $psi.UseShellExecute = $false
    $psi.RedirectStandardInput = $true
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.CreateNoWindow = $true
    $p = [System.Diagnostics.Process]::Start($psi)
    try {
        $outTask = $p.StandardOutput.ReadToEndAsync()
        $errTask = $p.StandardError.ReadToEndAsync()
        $p.StandardInput.Write($StdinText + "`n")
        $p.StandardInput.Close()
        $p.WaitForExit()
        return @{ rc = $p.ExitCode; text = (($outTask.Result + $errTask.Result).Trim()) }
    } finally { $p.Dispose() }
}
function Invoke-DiskLoaderStdin([string]$SeedText) {
    if (-not (Test-Path -LiteralPath $DiskLoader)) { throw ('disk loader not found: ' + $DiskLoader) }
    # Seed is passed on stdin (not argv) so it does not appear in process command line / telemetry.
    # Legacy argv call removed: Invoke-DiskLoader @('load', $seedText)
    $p = Invoke-ProcessCaptureStdin $DiskLoader 'load --stdin' $SeedText
    return @{ rc = $p.rc; out = $p.text }
}
function Get-DiskDriverInfo {
    $seed = Get-DiskSeed
    $loaded = $false
    $loader = Test-Path -LiteralPath $DiskLoader
    if ($loader) {
        try {
            $r = Invoke-DiskLoader @('status')
            $loaded = [bool]($r.out -match 'driver_loaded=True')
        } catch { }
    }
    return @{ loaded = $loaded; seed = $seed; loader = $loader; payload = $loader; filter = (Test-Path -LiteralPath $DiskFilter); vuln = (Test-Path -LiteralPath $VulnDriver) }
}
function Test-PhysicalDiskUniqueIdsMatch {
    # Returns $true/$false when both cmdlets are available, $null otherwise.
    try {
        $g = @(Get-Disk -ErrorAction Stop | Sort-Object Number)
        $p = @(Get-PhysicalDisk -ErrorAction Stop | Sort-Object DeviceId)
        if ($g.Count -eq 0 -or $p.Count -eq 0) { return $null }
        foreach ($gd in $g) {
            $pd = $p | Where-Object { [string]$_.DeviceId -eq [string]$gd.Number } | Select-Object -First 1
            if ($pd -and ([string]$gd.UniqueId) -ne ([string]$pd.UniqueId)) { return $false }
        }
        return $true
    } catch { return $null }
}
function Invoke-RefreshStorageCache {
    # Filter now derives spaceport GET_DRIVE_INFO replies; refresh the user-mode
    # storage provider cache so Get-PhysicalDisk picks up the new UniqueId.
    # If the provider host still holds boot-time objects, restart smphost (not
    # spaceport; never Reset-PhysicalDisk, which is destructive).
    $notes = @()
    try {
        if (Get-Command Update-StorageProviderCache -ErrorAction SilentlyContinue) {
            Update-StorageProviderCache -DiscoveryLevel Full -ErrorAction SilentlyContinue | Out-Null
            Update-StorageProviderCache -DiscoveryLevel Full -ErrorAction SilentlyContinue | Out-Null
            $notes += 'storage_cache=refreshed'
        } else {
            $notes += 'storage_cache=cmdlet_missing'
        }
        if (Get-Command Update-HostStorageCache -ErrorAction SilentlyContinue) {
            Update-HostStorageCache -ErrorAction SilentlyContinue | Out-Null
        }
    } catch {
        $notes += ('storage_cache=error:' + $_.Exception.Message)
    }
    $match = Test-PhysicalDiskUniqueIdsMatch
    if ($match -eq $false) {
        try {
            Get-Service -Name smphost -ErrorAction Stop | Out-Null
            Restart-Service -Name smphost -Force -ErrorAction Stop
            $notes += 'smphost=restarted'
            if (Get-Command Update-StorageProviderCache -ErrorAction SilentlyContinue) {
                Update-StorageProviderCache -DiscoveryLevel Full -ErrorAction SilentlyContinue | Out-Null
                Update-StorageProviderCache -DiscoveryLevel Full -ErrorAction SilentlyContinue | Out-Null
            }
            if (Get-Command Update-HostStorageCache -ErrorAction SilentlyContinue) {
                Update-HostStorageCache -ErrorAction SilentlyContinue | Out-Null
            }
            $match = Test-PhysicalDiskUniqueIdsMatch
        } catch {
            $notes += ('smphost_restart=error:' + $_.Exception.Message)
        }
    }
    if ($match -eq $true) { $notes += 'physicaldisk_uniqueid=synced' }
    elseif ($match -eq $false) { $notes += 'physicaldisk_uniqueid=mismatch' }
    else { $notes += 'physicaldisk_uniqueid=unknown' }
    return ($notes -join ' ')
}
function Remove-LegacyPhase2Task {
    # v4.5.23: auto-load removed; clean up OemCfgPhase2Load from earlier builds.
    $name = 'OemCfgPhase2Load'
    try {
        $t = Get-ScheduledTask -TaskName $name -ErrorAction SilentlyContinue
        if ($t) { Unregister-ScheduledTask -TaskName $name -Confirm:$false -ErrorAction Stop }
        return (-not [bool](Get-ScheduledTask -TaskName $name -ErrorAction SilentlyContinue))
    } catch {
        try { & schtasks.exe /Delete /TN $name /F *> $null } catch { }
        return (-not [bool](Get-ScheduledTask -TaskName $name -ErrorAction SilentlyContinue))
    }
}
function Invoke-LoadDiskDriver([string]$seedText) {
    if (-not (Test-Admin)) { throw 'Administrator rights are required.' }
    if (-not (Test-Path -LiteralPath $DiskLoader)) { throw ('disk loader not found: ' + $DiskLoader) }
    if (-not $seedText) { $seedText = Get-CurrentSeed }
    if (-not $seedText) { $seedText = Get-DiskSeed }
    if (-not $seedText) { throw 'no active seed found (apply a new identity first)' }
    if (-not (Test-ValidSeed $seedText)) {
        throw 'invalid seed: must be 1-63 printable ASCII characters (no control/newline/NUL)'
    }
    # Idempotent manual Phase 2: if a prior manual load-driver already loaded
    # the filter this boot with the same seed, refresh storage cache and no-op
    # instead of double-loading (which the loader rejects as already loaded).
    $di = Get-DiskDriverInfo
    if ($di.loaded) {
        if ($di.seed -and ([string]$di.seed -ne $seedText)) {
            throw 'disk driver already loaded with a different seed (restart required to reload)'
        }
        $cacheLine = Invoke-RefreshStorageCache
        $match = if ([string]$di.seed -eq $seedText) { 'True' } else { 'unknown' }
        $netLine = ''
        try {
            $nr = Invoke-DiskLoader @('net-apply')
            if ($nr.rc -eq 0 -and $nr.out -match 'net_live_active') { $netLine = [Environment]::NewLine + $nr.out }
        } catch { }
        return ('driver_loaded=True driver_already_loaded=True seed_match=' + $match + [Environment]::NewLine + $cacheLine + $netLine)
    }
    $r = Invoke-DiskLoaderStdin $seedText
    if ($r.rc -ne 0) {
        throw ('disk driver load failed (rc=' + $r.rc + '): ' + $r.out)
    }
    $cacheLine = Invoke-RefreshStorageCache
    return ($r.out + [Environment]::NewLine + $cacheLine)
}
function Invoke-UnloadDiskDriver([switch]$RemoveService) {
    if (-not (Test-Path -LiteralPath $DiskLoader)) { return @{ ok = $false; out = 'loader_missing=True' } }
    $cmd = if ($RemoveService) { 'remove' } else { 'unload' }
    $r = Invoke-DiskLoader @($cmd)
    return @{ ok = ($r.rc -eq 0); out = $r.out }
}
function Get-DerivedNetMac([string]$seed, [string]$orig12, [switch]$Wireless) {
    # Keep in lockstep with netcfg.ps1 Get-DerivedMac / CfgCtl DeriveMacFromOriginal:
    # preserve a valid global-unicast OUI; otherwise use the curated real-OUI
    # fallback keyed by seed/original. Wireless adapters then set the LAA bit
    # (unicast stays set) because Native 802.11 drivers ignore a global
    # NetworkAddress; Ethernet stays globally administered.
    # Wireless golden vector: seed-a, 00:1b:21:aa:bb:cc -> 02-1B-21-0B-DC-16.
    $ouis = @('001b21', '00e04c', '001018', '3c5282', '50eb71', 'b42e99', 'f48e38', '2cf05d')
    $sha = [Security.Cryptography.SHA256]::Create()
    try {
        $norm = ([string]$orig12).ToLowerInvariant()
        $isHex = ($norm -match '^[0-9a-f]{12}$')
        $valid = $false
        if ($isHex) {
            $b0 = [Convert]::ToByte($norm.Substring(0, 2), 16)
            $oui0 = $norm.Substring(0, 6)
            $valid = ($norm -ne '000000000000' -and $norm -ne 'ffffffffffff' -and
                $oui0 -ne '000000' -and $oui0 -ne 'ffffff' -and (($b0 -band 0x03) -eq 0))
        }
        $result = ''
        if ($valid) {
            $oui = $norm.Substring(0, 6)
            $origTail = $norm.Substring(6, 6)
            for ($attempt = 0; $attempt -lt 32; $attempt++) {
                $dom = 'hwidlab/net/v2/' + $seed + ':' + $norm
                if ($attempt -gt 0) { $dom += ':' + $attempt }
                $h = $sha.ComputeHash([Text.Encoding]::ASCII.GetBytes($dom))
                $tail = (($h[0..2] | ForEach-Object { $_.ToString('x2') }) -join '')
                if ($tail -ne $origTail) { $result = $oui + $tail; break }
            }
        }
        if (-not $result) {
            $key = if ($isHex) { $norm } else { 'invalid:' + $norm }
            $last = ''
            for ($attempt = 0; $attempt -lt 32; $attempt++) {
                $dom = 'hwidlab/net/v2/fallback/' + $seed + ':' + $key
                if ($attempt -gt 0) { $dom += ':' + $attempt }
                $h = $sha.ComputeHash([Text.Encoding]::ASCII.GetBytes($dom))
                $idx = [int]$h[0] % $ouis.Count
                $tail = (($h[1..3] | ForEach-Object { $_.ToString('x2') }) -join '')
                $last = $ouis[$idx] + $tail
                if (-not $isHex -or $last -ne $norm) { $result = $last; break }
            }
            if (-not $result) {
                if ($last.Length -eq 12) {
                    $b = [Convert]::ToByte($last.Substring(10, 2), 16)
                    $result = $last.Substring(0, 10) + (($b -bxor 1).ToString('x2'))
                } else {
                    $result = $last
                }
            }
        }
        if ($Wireless -and $result.Length -eq 12) {
            $b0 = [Convert]::ToByte($result.Substring(0, 2), 16)
            $b0 = (($b0 -bor 0x02) -band 0xFE)
            $result = $b0.ToString('x2') + $result.Substring(2)
        }
        return $result
    } finally { $sha.Dispose() }
}
function Get-DerivedSiblingNetMac([string]$seed, [string]$orig12, [string]$prefix10, [switch]$Wireless) {
    # Keep in lockstep with netcfg.ps1 Get-SiblingMacCandidate /
    # Get-DerivedSiblingMac for adapters whose originals share the first 5 MAC
    # bytes (Wi-Fi + Bluetooth PAN). Mirrors the hwidlab/net/v2/sibling/ domain,
    # shared-first-5 derivation, additive last-byte delta and LAA class bit.
    $ouis = @('001b21', '00e04c', '001018', '3c5282', '50eb71', 'b42e99', 'f48e38', '2cf05d')
    $sha = [Security.Cryptography.SHA256]::Create()
    try {
        $orig = ([string]$orig12).ToLowerInvariant()
        $prefix = ([string]$prefix10).ToLowerInvariant()
        if ($orig -notmatch '^[0-9a-f]{12}$' -or $prefix -notmatch '^[0-9a-f]{10}$') { return '' }
        if ($orig.Substring(0, 10) -ne $prefix) { return '' }
        for ($attempt = 0; $attempt -lt 32; $attempt++) {
            $dom = 'hwidlab/net/v2/sibling/' + $seed + ':' + $prefix
            if ($attempt -gt 0) { $dom += ':' + $attempt }
            $h = $sha.ComputeHash([Text.Encoding]::ASCII.GetBytes($dom))
            $b0 = [Convert]::ToByte($prefix.Substring(0, 2), 16)
            $oui0 = $prefix.Substring(0, 6)
            $valid = ($oui0 -ne '000000' -and $oui0 -ne 'ffffff' -and (($b0 -band 0x03) -eq 0))
            if ($valid) {
                $shared5 = $oui0 + (($h[0..1] | ForEach-Object { $_.ToString('x2') }) -join '')
                $delta = [int]$h[2]
            } else {
                $idx = [int]$h[0] % $ouis.Count
                $shared5 = $ouis[$idx] + (($h[1..2] | ForEach-Object { $_.ToString('x2') }) -join '')
                $delta = [int]$h[3]
            }
            $lastByte = [Convert]::ToByte($orig.Substring(10, 2), 16)
            $newLast = (($lastByte + $delta) % 256)
            $cand = $shared5 + $newLast.ToString('x2')
            if ($Wireless) {
                $c0 = [Convert]::ToByte($cand.Substring(0, 2), 16)
                $c0 = (($c0 -bor 0x02) -band 0xFE)
                $cand = $c0.ToString('x2') + $cand.Substring(2)
            }
            if ($cand -ne $orig) { return $cand }
        }
        return ''
    } finally { $sha.Dispose() }
}

function Get-LastVerifySummary {
    $cache = 'C:\ProgramData\Microsoft\Windows\CacheData\verify.cache'
    if (-not (Test-Path -LiteralPath $cache)) { return 'not_run (run -Mode verify)' }
    try {
        $t = (Get-Content -LiteralPath $cache -ErrorAction Stop | Select-Object -First 1)
        if ($t) { return [string]$t }
    } catch { }
    return 'unknown'
}

function Get-LeakAuditSummary {
    $reg = 'C:\ProgramData\Microsoft\Windows\CacheData\audit-r.dat'
    $fs = 'C:\ProgramData\Microsoft\Windows\CacheData\audit-f.dat'
    $parts = @()
    if (Test-Path -LiteralPath $reg) {
        $m = Select-String -LiteralPath $reg -Pattern '^total_hits=' | Select-Object -First 1
        $parts += 'registry=' + $(if ($m) { ($m.Line -replace '^total_hits=', '') } else { '?' })
    } else { $parts += 'registry=not_run' }
    if (Test-Path -LiteralPath $fs) {
        $m = Select-String -LiteralPath $fs -Pattern '^total_hits=' | Select-Object -First 1
        $parts += 'filesystem=' + $(if ($m) { ($m.Line -replace '^total_hits=', '') } else { '?' })
    } else { $parts += 'filesystem=not_run' }
    return ($parts -join ' ')
}

function Get-FootprintSummary {
    $rpt = 'C:\ProgramData\Microsoft\Windows\CacheData\footprint.rpt'
    if (-not (Test-Path -LiteralPath $rpt)) { return 'footprint=not_run' }
    $m = Select-String -LiteralPath $rpt -Pattern '^SUMMARY footprint_' | Select-Object -Last 1
    if ($m) { return (($m.Line -replace '^SUMMARY ', '') -replace ' ', ' ') }
    return 'footprint=unknown'
}
function Get-TpmStateInfo {
    $r = @{ present = $false; ready = $false; enabled = $false; activated = $false; off = $true; probe = 'unavailable' }
    try {
        $t = Get-Tpm -ErrorAction Stop
        $r.present = [bool]$t.TpmPresent
        $r.ready = [bool]$t.TpmReady
        $r.enabled = [bool]$t.TpmEnabled
        $r.activated = [bool]$t.TpmActivated
        $r.probe = 'get-tpm'
    } catch {
        try {
            $wt = Get-CimInstance -Namespace 'root\cimv2\security\microsofttpm' -ClassName Win32_Tpm -ErrorAction Stop
            if ($null -ne $wt) {
                $r.present = [bool]$wt.IsEnabled_InitialValue
                $r.ready = [bool]$wt.IsReady_InitialValue
                $r.enabled = [bool]$wt.IsEnabled_InitialValue
                $r.activated = [bool]$wt.IsActivated_InitialValue
                $r.probe = 'win32_tpm'
            }
        } catch { }
    }
    $r.off = (-not $r.present) -or (-not $r.ready)
    return $r
}

function Get-TpmCacheInfo {
    $r = @{ certEntries = 0; ekPubPresent = $false; adminCacheEntries = 0; measuredLogs = 0 }
    try {
        $tpmEnd = 'HKLM:\SYSTEM\CurrentControlSet\Services\TPM\WMI\Endorsement'
        foreach ($ts in @('EKCertStore', 'EKCertStoreECC')) {
            $tp = Join-Path $tpmEnd ($ts + '\Certificates')
            if (Test-Path -LiteralPath $tp) {
                $r.certEntries += @(Get-ChildItem -LiteralPath $tp -ErrorAction SilentlyContinue).Count
            }
        }
        try {
            $ek = Get-ItemProperty -LiteralPath $tpmEnd -Name EKPub -ErrorAction Stop
            if ($null -ne $ek.PSObject.Properties['EKPub'] -and $null -ne $ek.EKPub) { $r.ekPubPresent = $true }
        } catch { }
        $tpmAdmin = 'HKLM:\SYSTEM\CurrentControlSet\Services\TPM\WMI\Admin'
        try {
            $a = Get-ItemProperty -LiteralPath $tpmAdmin -ErrorAction SilentlyContinue
            foreach ($vn in @('SRKPub', 'WindowsAIKPub', 'PlatformQuoteKeys')) {
                if ($null -ne $a -and $null -ne $a.PSObject.Properties[$vn] -and $null -ne $a.$vn) { $r.adminCacheEntries++ }
            }
        } catch { }
        foreach ($kn in @('SRKPub', 'WindowsAIKPub', 'PlatformQuoteKeys')) {
            if (Test-Path -LiteralPath (Join-Path $tpmAdmin $kn)) { $r.adminCacheEntries++ }
        }
        $ica = Join-Path $tpmAdmin 'IntermediateCACertStore\Certificates'
        if (Test-Path -LiteralPath $ica) {
            $r.adminCacheEntries += @(Get-ChildItem -LiteralPath $ica -ErrorAction SilentlyContinue).Count
        }
        $mb = 'C:\Windows\Logs\MeasuredBoot'
        if (Test-Path -LiteralPath $mb) {
            $r.measuredLogs = @(Get-ChildItem -LiteralPath $mb -Filter '*.log' -File -ErrorAction SilentlyContinue).Count
        }
    } catch { }
    return $r
}

function Get-SecurityPostureState {
    # Honest anti-cheat/security posture telemetry. Modern AC (EAC/Rust/FACEIT/
    # Ricochet/ACE/EA/Vanguard) may require Secure Boot, TPM 2.0, IOMMU/DMA
    # Guard, VBS/HVCI and may flag disabled security features or the BYOVD /
    # unsigned-UEFI flow. This function only reports observed state and warns;
    # it never fakes compliance or mutates security settings.
    $r = @{
        secure_boot_known = $false; secure_boot = $false
        tpm_present = $false; tpm_ready = $false; tpm_enabled = $false; tpm_activated = $false; tpm_off = $true
        testsigning = 'not_set'; nointegritychecks = 'not_set'; dse_enabled = $true
        hvci_registry = 'unset'; hvci_locked = 'unset'; vbs_registry = 'unset'
        hvci_running = $false; vbs_running = $false; vbs_status = 0; vbs_status_known = $false
        blocklist = 'unset'; blocklist_disabled = $false
        dma_protection_capability = $false; dma_available_properties = ''
        kernel_dma_protection = 'unknown'; ci_policy_enforcement = 'unknown'; usermode_ci_policy_enforcement = 'unknown'
        virtualization_firmware = $false; vm_monitor_extensions = $false; slat = $false; iommu_vmm = 'unknown'
        memory_encryption_msr = 'unknown_user_mode_residual'
        ac_compatible = $false; warnings = @()
    }
    try { $r.secure_boot = [bool](Confirm-SecureBootUEFI -ErrorAction Stop); $r.secure_boot_known = $true } catch { }
    $tpm = Get-TpmStateInfo
    $r.tpm_present = [bool]$tpm.present; $r.tpm_ready = [bool]$tpm.ready
    $r.tpm_enabled = [bool]$tpm.enabled; $r.tpm_activated = [bool]$tpm.activated; $r.tpm_off = [bool]$tpm.off
    $ts = Get-TestsigningState
    $r.testsigning = $ts.testsigning; $r.nointegritychecks = $ts.nointegritychecks; $r.dse_enabled = [bool]$ts.dse_enabled
    $blState = Get-SecurityRegState 'HKLM:\SYSTEM\CurrentControlSet\Control\CI\Config' 'VulnerableDriverBlocklistEnable'
    $r.blocklist = if ($blState.existed) { [string]$blState.value } else { 'unset' }
    $r.blocklist_disabled = ($blState.existed -and -not (Test-SecurityRegNonZero $blState.value))
    $hvciKey = 'HKLM:\SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity'
    $hvciEn = Get-SecurityRegState $hvciKey 'Enabled'
    $hvciLo = Get-SecurityRegState $hvciKey 'Locked'
    $vbsEn = Get-SecurityRegState 'HKLM:\SYSTEM\CurrentControlSet\Control\DeviceGuard' 'EnableVirtualizationBasedSecurity'
    $r.hvci_registry = if ($hvciEn.existed) { [string]$hvciEn.value } else { 'unset' }
    $r.hvci_locked = if ($hvciLo.existed) { [string]$hvciLo.value } else { 'unset' }
    $r.vbs_registry = if ($vbsEn.existed) { [string]$vbsEn.value } else { 'unset' }
    $eff = Get-HvciVbsEffectiveState
    $r.hvci_running = [bool]$eff.hvci; $r.vbs_running = [bool]$eff.vbs
    try {
        $dg = Get-CimInstance -Namespace 'root\Microsoft\Windows\DeviceGuard' -ClassName Win32_DeviceGuard -ErrorAction Stop
        if ($null -ne $dg) {
            try { $r.vbs_status = [int]$dg.VirtualizationBasedSecurityStatus; $r.vbs_status_known = $true } catch { }
            try {
                $avail = @($dg.AvailableSecurityProperties)
                $r.dma_available_properties = (($avail | ForEach-Object { [string]$_ }) -join ',')
                $r.dma_protection_capability = ($avail -contains 3)
            } catch { }
            try { if ($null -ne $dg.PSObject.Properties['CodeIntegrityPolicyEnforcementStatus']) { $r.ci_policy_enforcement = [string]$dg.CodeIntegrityPolicyEnforcementStatus } } catch { }
            try { if ($null -ne $dg.PSObject.Properties['UsermodeCodeIntegrityPolicyEnforcementStatus']) { $r.usermode_ci_policy_enforcement = [string]$dg.UsermodeCodeIntegrityPolicyEnforcementStatus } } catch { }
        }
    } catch { }
    try {
        $kdp = Get-SecurityRegState 'HKLM:\SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\KernelDmaProtection' 'Enabled'
        if ($kdp.existed) { $r.kernel_dma_protection = if ((Test-SecurityRegNonZero $kdp.value)) { 'on' } else { 'off' } }
    } catch { }
    try {
        $proc = Get-CimInstance Win32_Processor -ErrorAction Stop | Select-Object -First 1
        if ($null -ne $proc) {
            try { $r.virtualization_firmware = [bool]$proc.VirtualizationFirmwareEnabled } catch { }
            try { $r.vm_monitor_extensions = [bool]$proc.VMMonitorModeExtensions } catch { }
            try { $r.slat = [bool]$proc.SecondLevelAddressTranslationExtensions } catch { }
        }
    } catch { }
    $warnings = @()
    if ($r.secure_boot_known -and -not $r.secure_boot) { $warnings += 'secure_boot_off_required_by_unsigned_uefi_loader' }
    if (-not $r.secure_boot_known) { $warnings += 'secure_boot_unknown' }
    if (-not $r.tpm_ready) { $warnings += 'tpm2_not_ready_or_disabled' }
    if (-not $r.dse_enabled) { $warnings += 'testsigning_or_nointegritychecks_enabled' }
    if (-not $r.hvci_running) { $warnings += 'hvci_not_running' }
    if (-not $r.vbs_running) { $warnings += 'vbs_not_running' }
    if ($r.blocklist_disabled) { $warnings += 'vulnerable_driver_blocklist_disabled_for_byovd' }
    if (Test-Path -LiteralPath $DiskLoader) { $warnings += 'byovd_vulnerable_driver_loader_staged_detectable' }
    if (-not $r.dma_protection_capability) { $warnings += 'dma_protection_capability_not_reported' }
    if ($r.kernel_dma_protection -ne 'on') { $warnings += 'kernel_dma_protection_not_confirmed_on' }
    $warnings += 'memory_encryption_msr_not_readable_in_user_mode'
    $warnings += 'disabled_security_features_or_byovd_are_detectable_statistical_anomaly_risk'
    $r.warnings = @($warnings | Sort-Object -Unique)
    $r.ac_compatible = [bool]($r.secure_boot -and $r.tpm_ready -and $r.dse_enabled -and $r.hvci_running -and $r.vbs_running -and
        (-not $r.blocklist_disabled) -and (-not (Test-Path -LiteralPath $DiskLoader)))
    return $r
}
function Format-PostureReport($p) {
    $L = New-Object System.Collections.Generic.List[string]
    $L.Add('posture_secure_boot=' + [bool]$p.secure_boot + ' secure_boot_known=' + [bool]$p.secure_boot_known)
    $L.Add('posture_tpm2_ready=' + [bool]$p.tpm_ready + ' tpm_present=' + [bool]$p.tpm_present + ' tpm_off=' + [bool]$p.tpm_off)
    $L.Add('posture_testsigning=' + $p.testsigning + ' nointegritychecks=' + $p.nointegritychecks + ' dse_enabled=' + [bool]$p.dse_enabled)
    $L.Add('posture_hvci_registry=' + $p.hvci_registry + ' hvci_locked=' + $p.hvci_locked + ' vbs_registry=' + $p.vbs_registry +
        ' hvci_running=' + [bool]$p.hvci_running + ' vbs_running=' + [bool]$p.vbs_running +
        ' vbs_status=' + $p.vbs_status + ' vbs_status_known=' + [bool]$p.vbs_status_known)
    $L.Add('posture_blocklist=' + $p.blocklist + ' blocklist_disabled=' + [bool]$p.blocklist_disabled)
    $L.Add('posture_dma_protection_capability=' + [bool]$p.dma_protection_capability +
        ' dma_available_properties=' + $(if ($p.dma_available_properties) { $p.dma_available_properties } else { 'unknown' }) +
        ' posture_kernel_dma_protection=' + $p.kernel_dma_protection)
    $L.Add('posture_ci_policy_enforcement=' + $p.ci_policy_enforcement + ' usermode_ci_policy_enforcement=' + $p.usermode_ci_policy_enforcement +
        ' virtualization_firmware=' + [bool]$p.virtualization_firmware + ' vm_monitor_extensions=' + [bool]$p.vm_monitor_extensions +
        ' slat=' + [bool]$p.slat)
    $L.Add('posture_virtualization_level=' + $p.vbs_status + ' posture_memory_encryption_msr=' + $p.memory_encryption_msr)
    $L.Add('posture_ac_compatible=' + [bool]$p.ac_compatible)
    $L.Add('posture_warnings=' + $(if (@($p.warnings).Count -gt 0) { (@($p.warnings) -join ',') } else { 'none' }))
    $L.Add('posture_note=modern_ac_eac_rust_faceit_ricochet_ace_ea_vanguard_may_require_secure_boot_tpm2_iommu_dma_guard_vbs_hvci_and_flag_disabled_security_features; this_flow_requires_secure_boot_off_tpm_off_hvci_vbs_off_blocklist_0_unsigned_uefi_and_byovd_on_x64; no_fake_compliance')
    return @($L.ToArray())
}

function Test-MacLayerExpected {
    if ((Get-MacJournalState).valid) { return $true }
    if (-not (Test-Path -LiteralPath $MacSpoof)) { return $false }
    try { return (@(Get-PhysicalAdapterNames).Count -gt 0) } catch { return $false }
}

function Test-EdidLayerExpected {
    if (Test-Path -LiteralPath $EdidJournal) { return $true }
    if (-not (Test-Path -LiteralPath $EdidScript)) { return $false }
    try {
        $root = 'HKLM:\SYSTEM\CurrentControlSet\Enum\DISPLAY'
        foreach ($m in @(Get-ChildItem -LiteralPath $root -ErrorAction SilentlyContinue)) {
            foreach ($inst in @(Get-ChildItem -LiteralPath $m.PSPath -ErrorAction SilentlyContinue)) {
                $dp = Join-Path $inst.PSPath 'Device Parameters'
                try {
                    $e = (Get-ItemProperty -LiteralPath $dp -Name EDID -ErrorAction Stop).EDID
                    if ($e -and $e.Length -ge 128) { return $true }
                } catch { }
            }
        }
    } catch { }
    return $false
}

function Get-StatusReport {
    $L = New-Object System.Collections.Generic.List[string]
    $smb = Get-SmbiosConfig
    $smbSeed = if ($smb -and $smb.mode -eq 'patch') { [string]$smb.seed } else { '' }
    $smbMode = if ($smb) { $smb.mode } else { '(no config)' }
    $ctlState = Get-HwidctlJournalState
    $ctlSeed = if ($ctlState.parsed) { [string]$ctlState.seed } else { '' }
    $procInfo = Get-ProcCtlInfo
    $macState = Get-MacJournalState
    $macSeed = if ($macState.valid) { [string]$macState.seed } else { '' }
    $macEntries = @($macState.entries)
    $edidSeed = Get-EdidSeed
    $diskInfo = Get-DiskDriverInfo
    $diskExpected = $diskInfo.loader
    $ctlJournal = ($ctlState.exists -and $ctlState.parsed)
    $macExpected = Test-MacLayerExpected
    $edidExpected = Test-EdidLayerExpected
    $fwState = Get-FwBootState
    $smbActive = ($smb -and $smb.mode -eq 'patch' -and [bool]$smbSeed)
    $staleProbeEntry = ((-not $smbActive) -and (
        ($fwState.entryIds.Count -gt 0) -or $fwState.oursInOrder -or $fwState.oursFirst -or $fwState.bootSeqIsOurs))
    $verState = Get-VersionState
    $postureState = Get-SecurityPostureState
    $seedList = @(@($smbSeed, $ctlSeed, $macSeed, $edidSeed) | Where-Object { $_ -ne '' })
    if ($diskInfo.loaded -and $diskInfo.seed) { $seedList += [string]$diskInfo.seed }
    $seeds = @($seedList)
    $seedConsistent = ($seeds.Count -ge 2) -and (@($seeds | Sort-Object -Unique).Count -eq 1)
    $coreMissing = @()
    if (-not $smbSeed) { $coreMissing += 'smbios' }
    if (-not $ctlJournal -or -not $ctlSeed) { $coreMissing += 'cfgctl' }
    if ($macExpected -and (-not $macSeed -or $macEntries.Count -lt 1)) { $coreMissing += 'mac' }
    if ($edidExpected -and -not $edidSeed) { $coreMissing += 'edid' }
    if ($diskInfo.loaded -and -not $diskInfo.seed) { $coreMissing += 'disk_seed' }
    $unified = $seedConsistent -and ($coreMissing.Count -eq 0)
    $missing = @($coreMissing)
    if ($diskExpected -and -not $diskInfo.loaded) { $missing += 'disk_phase2' }
    if ($missing.Count -eq 0 -and -not $unified) { $missing += 'seed_mismatch' }
    # Only a valid parsed journal/JOURNAL-backed layer counts as active; stale
    # empty/corrupt MAC or cfgctl journals are reported but never flip an
    # otherwise ORIGINAL machine into PARTIAL/PENDING.
    $macJournalActive = ($macState.exists -and $macState.valid)
    $anyActive = ($seeds.Count -gt 0) -or $ctlJournal -or $macJournalActive -or
                 [bool]$edidSeed -or $diskInfo.loaded -or $smbActive
    $missingReport = if ($anyActive) { @($missing) } else { @() }
    $macJournalDesc = if (-not $macState.exists) { 'absent' } elseif ($macState.valid) { 'present' } elseif ($macState.empty) { 'empty(ignored)' } else { 'corrupt(ignored)' }
    $ctlJournalDesc = if (-not $ctlState.exists) { 'absent' } elseif ($ctlState.parsed) { 'present' } else { 'unreadable(ignored)' }

    $L.Add('=== SEED ===')
    $L.Add('smbios   : mode=' + $smbMode + ' seed_present=' + [bool]$smbSeed)
    $L.Add('diskdrv  : loaded=' + $diskInfo.loaded + ' loader=' + $diskInfo.loader + ' payload=' + $diskInfo.payload + ' seed_present=' + [bool]$diskInfo.seed)
    $L.Add('cfgctl  : journal=' + $ctlJournalDesc + ' seed_present=' + [bool]$ctlSeed + $(if ($ctlState.error) { ' error=' + $ctlState.error } else { '' }) + $(if ($ctlState.parsed) { ' records=' + $ctlState.records } else { '' }))
    $L.Add('proc    : journal=' + $(if ($procInfo.exists) { 'present' } else { 'absent' }) + ' patches=' + $(if ($procInfo.exists) { [string]$procInfo.records } else { '0' }) + $(if ($procInfo.error) { ' error=' + $procInfo.error } else { '' }))
    $L.Add('mac      : expected=' + $macExpected + ' journal=' + $macJournalDesc + ' entries=' + $macEntries.Count + ' seed_present=' + [bool]$macSeed + $(if ($macState.error) { ' error=' + $macState.error } else { '' }))
    $L.Add('edid     : expected=' + $edidExpected + ' journal=' + $(if (Test-Path -LiteralPath $EdidJournal) { 'present' } else { 'absent' }) + ' seed_present=' + [bool]$edidSeed)
    $L.Add('uefi     : config=' + $smbMode + ' entry=' + [bool]$fwState.entryId + ' path_ok=' + ($fwState.entryId -and ($fwState.entryPath -ieq $UefiEntryPath)) +
           ' in_order=' + $fwState.oursInOrder + ' first=' + $fwState.oursFirst + ' entries=' + $fwState.entryIds.Count +
           ' duplicates=' + $fwState.duplicates + ' bootsequence_arm=' + $fwState.bootSeqIsOurs +
           ' stale_probe_entry=' + $staleProbeEntry + ' stale_bootsequence=' + $fwState.staleBootSeq)
    $L.Add('version  : app=' + $verState.app + ' repo=' + $(if ($verState.repo_present) { $verState.repo_version } else { 'missing' }) +
           ' data=' + $(if ($verState.data_present) { $verState.data_version } else { 'missing' }) +
           ' mixed=' + [bool]$verState.mixed + ' stamps_present=' + [bool]$verState.stamps_present)
    $L.Add('posture  : ac_compatible=' + [bool]$postureState.ac_compatible + ' warnings=' + (@($postureState.warnings) -join ',') + ' (honest; no fake compliance)')
    $L.Add('gpu_live : map=' + $(if (Test-Path -LiteralPath $GpuLiveMap) { 'present' } else { 'absent' }) + ' kernel_hooks=edid+pnp_id+pci_config+vendor_ioctl (runtime filter after load-driver)')
    $L.Add('unified  : ' + $(if ($unified) { 'YES' } else { 'NO' }))
    $L.Add('missing  : ' + $(if ($missingReport.Count -gt 0) { ($missingReport -join ',') } else { 'none' }))
    if ($macState.exists -and -not $macState.valid) { $L.Add('warnings : mac_journal=' + $(if ($macState.empty) { 'empty' } else { 'corrupt' }) + ' ignored=True (not an active layer)') }
    if ($ctlState.exists -and -not $ctlState.parsed) { $L.Add('warnings : cfgctl_journal=unreadable ignored=True (not an active layer)') }
    if ((Test-Path -LiteralPath $EdidJournal) -and -not $edidSeed) { $L.Add('warnings : edid_journal=unreadable_or_empty ignored=True (not an active layer)') }
    if ($staleProbeEntry) { $L.Add('warnings : stale_probe_entry=True (restore/uninstall or run repair to clean)') }
    if ($fwState.duplicates -gt 0) { $L.Add('warnings : uefi_duplicate_entries=' + $fwState.duplicates) }
    if ($verState.mixed) { $L.Add('warnings : mixed_version=' + [bool]$verState.mixed + ' components=' + ($verState.mismatch -join ',')) }
    $L.Add('verify   : ' + (Get-LastVerifySummary))
    $L.Add('leak     : ' + (Get-LeakAuditSummary))
    $L.Add('footprint: ' + (Get-FootprintSummary))
    $tpmState = Get-TpmStateInfo
    $tpmCache = Get-TpmCacheInfo
    $tpmHideTxt = if ($smb -and [string]$smb.tpm -eq 'hide') { 'true' } else { 'false' }
    $L.Add('tpm      : present=' + $tpmState.present + ' ready=' + $tpmState.ready + ' off=' + $tpmState.off + ' ek_cert_cache_entries=' + $tpmCache.certEntries + ' ekpub_present=' + $tpmCache.ekPubPresent + ' admin_cache_entries=' + $tpmCache.adminCacheEntries + ' measured_logs=' + $tpmCache.measuredLogs + ' uefi_hide=' + $tpmHideTxt + ' (registry/measured-log caches: scrub-net re-scrubs; hardware EK/TBS residual unless UEFI hide or firmware TPM off)')
    $att = Get-AttestationSummary $tpmState
    $L.Add('attest   : secure_boot=' + $att.secure_boot + ' tpm2=' + $att.tpm2 + ' vbs=' + $att.vbs + ' hvci=' + $att.hvci + ' iommu=' + $att.iommu + ' tpm2_and_secure_boot_met=' + (($att.secure_boot -eq 'True') -and [bool]$att.tpm2) + ' (EAC/FACEIT/Ricochet/ACE require TPM2+Secure Boot; Vanguard/EA may require IOMMU/VBS/HVCI; kaspoof needs Secure Boot OFF and optionally hides TPM via -HideTpm; hardware/attestation requirements are not spoofed)')
    $L.Add('')

    $L.Add('=== CURRENT VIEW (derived values) ===')
    try {
        $os = Get-CimInstance Win32_OperatingSystem -ErrorAction Stop
        $L.Add('computer : name_present=' + [bool]$os.CSName + ' name_len=' + ([string]$os.CSName).Length + '   (registry staged: present=' + [bool](Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\ComputerName\ComputerName' -ErrorAction SilentlyContinue) + ')')
        $L.Add('productId: present=' + [bool]$os.SerialNumber + ' len=' + ([string]$os.SerialNumber).Length)
        $L.Add('install  : ' + $os.InstallDate.ToString('yyyy-MM-dd'))
    } catch { $L.Add('os view failed: ' + $_.Exception.Message) }
    try {
        $vols = @(Get-CimInstance Win32_LogicalDisk -ErrorAction Stop | Where-Object { $_.DriveType -eq 3 } | Sort-Object DeviceID)
        $L.Add('volumes  : ' + (($vols | ForEach-Object { $_.DeviceID + '=' + (Get-SeedFingerprint ([string]$_.VolumeSerialNumber)) }) -join '  '))
    } catch { }
    try {
        $nics = @(Get-NetAdapter -ErrorAction Stop | Sort-Object ifIndex)
        $L.Add('network  : ' + (($nics | ForEach-Object { $_.Name + '=' + (Get-SeedFingerprint ([string]$_.MacAddress)) }) -join '  '))
    } catch { }
    $permInfo = Get-NetPermanentResidualInfo
    $netLive = Get-NetLiveRuntimeInfo
    $L.Add('permanent: differs=' + $permInfo.differing + '/' + $permInfo.total +
           ' present=' + $permInfo.present + ' matches_spoof=' + $permInfo.matches_spoof + '/' + $permInfo.spoof_checked +
           ' writable=False (hardware/NDIS cached PermanentAddress; unchanged by NetworkAddress; documented residual)')
    $L.Add('netlive  : active=' + $netLive.active + ' net_live.plan_present=' + $netLive.plan_present +
           ' plan_entries=' + $netLive.plan_entries + ' sites=' + $netLive.sites +
           ' mac_sites=' + $netLive.mac_sites + ' bt_sites=' + $netLive.bt_sites +
           ' guid_sites=' + $netLive.guid_sites + ' pnp_sites=' + $netLive.pnp_sites +
           ' failed=' + $netLive.failed + ' (kernel NDIS/OID/BD_ADDR patch; firmware BD_ADDR + PCI config space residual)')
    try {
        $disks = @(Get-Disk -ErrorAction Stop | Sort-Object Number)
        foreach ($d in $disks) { $L.Add('disk' + $d.Number + '    : serial_fp=' + (Get-SeedFingerprint ([string]$d.SerialNumber)) + ' uniqueId_fp=' + (Get-SeedFingerprint ([string]$d.UniqueId)) + ' model_len=' + ([string]$d.Model).Length) }
    } catch { }
    try {
        $gpu = Get-CimInstance Win32_VideoController -ErrorAction Stop | Select-Object -First 1
        $sha = [Security.Cryptography.SHA256]::Create()
        try {
            $h = { param($t) ([BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes([string]$t))) -replace '-', '').ToLower().Substring(0, 8) }
            $L.Add('gpu      : name_sha8=' + (& $h $gpu.Name) + ' compat_sha8=' + (& $h $gpu.AdapterCompatibility) +
                ' driver_sha8=' + (& $h $gpu.DriverVersion) + ' pnp_sha8=' + (& $h $gpu.PNPDeviceID) +
                ' (hashes only; live kernel filter covers GPU/monitor queries after load-driver)')
        } finally { $sha.Dispose() }
    } catch { }
    try {
        $cpuWmi = Get-CimInstance Win32_Processor -ErrorAction Stop | Select-Object -First 1
        $cpuReg = Get-ItemProperty 'HKLM:\HARDWARE\DESCRIPTION\System\CentralProcessor\0' -ErrorAction SilentlyContinue
        if ($cpuWmi) {
            $cpuCacheMatch = [bool]($cpuReg -and ([string]$cpuReg.ProcessorNameString -eq [string]$cpuWmi.Name))
            $cpuIdPresent = [bool]($cpuWmi.ProcessorId -match '^[0-9A-Fa-f]{16}$')
            $cpuMicrocode = [bool]($cpuReg -and $null -ne $cpuReg.PSObject.Properties['Update Revision'])
            $L.Add('cpu      : ' + [string]$cpuWmi.Name + ' cores=' + [string]$cpuWmi.NumberOfCores +
                   ' threads=' + [string]$cpuWmi.NumberOfLogicalProcessors +
                   ' mhz=' + [string]$cpuWmi.CurrentClockSpeed + '/' + [string]$cpuWmi.MaxClockSpeed +
                   ' id_present=' + $cpuIdPresent + ' name_cache_match=' + $cpuCacheMatch +
                   ' microcode_cache=' + $cpuMicrocode + ' (id value hidden; direct CPUID/MSR hardware residual)')
        }
    } catch { }
    try {
        $memWmi = @(Get-CimInstance Win32_PhysicalMemory -ErrorAction Stop)
        $L.Add('memory   : dimms=' + $memWmi.Count + ' serial_present=' + [bool]($memWmi | Where-Object { $_.SerialNumber }) + ' (values hidden; direct SPD SMBus hardware residual, virtual cache via driver IOCTL)')
    } catch { }
    if ($diskInfo.loaded -and -not $diskInfo.seed) { $L.Add(''); $L.Add('STATE: RESTART REQUIRED (runtime disk filter still attached until restart)') }
    elseif ($unified -and $diskExpected -and -not $diskInfo.loaded) { $L.Add(''); $L.Add('STATE: PHASE 2 PENDING (run Load disk driver to activate disk identity)') }
    elseif ($unified) { $L.Add(''); $L.Add('STATE: SPOOF ACTIVE (all required layers active and seeds match)') }
    elseif (-not $anyActive) { $L.Add(''); $L.Add('STATE: ORIGINAL (no layer spoofer active)') }
    else { $L.Add(''); $L.Add('STATE: PARTIAL / PENDING SEED (missing=' + $(if ($missingReport.Count -gt 0) { $missingReport -join ',' } else { 'none' }) + '; restart required or layers out of sync)') }
    return ($L -join [Environment]::NewLine)
}

function Invoke-Logged([string]$Label, [scriptblock]$Action) {
    $out = & $Action 2>&1 | Out-String
    return ("[" + $Label + "] `n" + $out.Trim())
}

function Invoke-NativeCapture([scriptblock]$Action) {
    # Native stderr must not become a terminating error under EAP=Stop; the
    # caller inspects rc explicitly (same pattern used by the apply path).
    $prev = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    $rc = 0
    try {
        $out = & $Action 2>&1 | Out-String
        if ($null -ne $LASTEXITCODE) { $rc = $LASTEXITCODE }
    } finally {
        $ErrorActionPreference = $prev
    }
    return @{ rc = $rc; text = $out }
}

function Invoke-NewIdentity([string]$newSeed, [switch]$NoRebootFlag, [switch]$HideTpm) {
    $log = New-Object System.Collections.Generic.List[string]
    if (-not (Test-Admin)) { throw 'Administrator rights are required.' }
    if (-not $newSeed) {
        # 128-bit default entropy (16 random bytes -> 32 hex chars); the
        # resulting 'master-...' seed is 39 printable ASCII chars, well inside
        # the strict 1-63 printable-ASCII seed contract. Custom -Seed values
        # are still accepted unchanged if they satisfy Test-ValidSeed.
        $bytes = New-Object byte[] 16
        $rng = [Security.Cryptography.RandomNumberGenerator]::Create()
        $rng.GetBytes($bytes); $rng.Dispose()
        $newSeed = 'master-' + (($bytes | ForEach-Object { $_.ToString('x2') }) -join '')
    }
    if (-not (Test-ValidSeed $newSeed)) {
        throw 'invalid seed: must be 1-63 printable ASCII characters (no control/newline/NUL)'
    }
    $log.Add('New master seed fingerprint: ' + (Get-SeedFingerprint $newSeed))

    # 1) undo any existing spoof (originals become the baseline again)
    Add-ProcCtlRestoreLog $log
    $null = Remove-LegacyPhase2Task
    $oldTaskRemoved = Remove-NetScrubTask
    if ($oldTaskRemoved) { $log.Add('[net-scrub] previous task removed before restore=True') }
    $du = Invoke-UnloadDiskDriver -RemoveService
    if ($du.out -notmatch 'loader_missing') { $log.Add('[runtime-filter] detach skipped at runtime (filter stays attached until restart)') }
    if (Test-Path -LiteralPath $HwidJournal) {
        if (-not (Test-Path -LiteralPath $Hwidctl)) {
            throw ('existing spoof restore failed before new identity (journal kept, rc=1): cfgctl.exe missing')
        }
        $r = Invoke-NativeCapture { & $Hwidctl restore }
        $rTail = (($r.text -split "`r?`n" | Where-Object { $_.Trim() } | Select-Object -Last 1))
        $log.Add('[cfgctl restore] rc=' + $r.rc + ' ' + $rTail)
        if ($r.rc -ne 0) {
            throw ('existing spoof restore failed before new identity (journal kept, rc=' + $r.rc + '): ' + $rTail)
        }
    }
    # 1b) clean up any legacy V2 boot filter registration
    if (Remove-LegacyDiskFilter) { $log.Add('[legacy-filter] removed=True') }

    # 1c) auto-configure x64 BYOVD prerequisites (applied on the upcoming restart)
    Set-ByovdEnvironment $log

    # 2) stage boot-time layers for the next boot
    $tpmCfg = ''
    $prevSmbCfg = Get-SmbiosConfig
    if ($HideTpm) {
        try {
            $blVols = @(Get-BitLockerVolume -ErrorAction Stop)
            $blOn = @($blVols | Where-Object {
                [string]$_.ProtectionStatus -eq 'On' -or
                ([string]$_.VolumeStatus -eq 'FullyEncrypted' -and [string]$_.ProtectionStatus -ne 'Off')
            })
            if ($blOn.Count -gt 0) {
                throw 'refusing -HideTpm: BitLocker protection is On (suspend/disable BitLocker or use firmware TPM-off)'
            }
        } catch {
            if ($_.Exception.Message -like 'refusing*') { throw }
            $log.Add('[tpm-hide] bitlocker_probe=unavailable (continuing; explicit opt-in)')
        }
        $tpmCfg = 'hide'
        $log.Add('[tpm-hide] opt-in UEFI ACPI TPM2/TCPA + SMBIOS Type 43 hiding enabled; restore/probe boot shows TPM again; TPM-bound Windows Hello PIN may be unavailable until restore')
    } elseif ($prevSmbCfg -and [string]$prevSmbCfg.tpm -eq 'hide') {
        $tpmCfg = 'hide'
    }
    $stageUefi = Join-Path $Repo 'sys\uefi\stage.ps1'
    try {
        if (Test-Path -LiteralPath $stageUefi) {
            # stage-uefi writes the OCF1 ESP config and re-arms the one-shot firmware boot entry
            $stageArg = '-NoProfile -ExecutionPolicy Bypass -File "' + $stageUefi + '" -Mode patch -SeedStdin -NoReport'
            if ($tpmCfg -eq 'hide') { $stageArg += ' -Tpm hide' }
            $sr = Invoke-ProcessCaptureStdin 'powershell.exe' $stageArg $newSeed
            $r = $sr.text
            $stageRc = $sr.rc
            if ($stageRc -ne 0) {
                throw ('stage-uefi failed rc=' + $stageRc + ' ' + (($r -split "`r?`n" | Where-Object { $_.Trim() } | Select-Object -Last 3) -join ' '))
            }
            $cfgNow = Get-SmbiosConfig
            if (-not $cfgNow -or $cfgNow.mode -ne 'patch' -or [string]$cfgNow.seed -ne $newSeed) {
                throw 'stage-uefi did not produce ESP config mode=patch with the requested seed'
            }
            if ($tpmCfg -eq 'hide' -and [string]$cfgNow.tpm -ne 'hide') {
                throw 'stage-uefi did not produce ESP config tpm=hide'
            }
            $log.Add('[smbios] staged via stage-uefi (rc=' + $stageRc + ') ESP config mode=patch verified (active after restart)' + $(if ($tpmCfg -eq 'hide') { ' tpm=hide' } else { '' }))
        } else {
            Set-SmbiosConfig -newMode 'patch' -newSeed $newSeed -newTpm $tpmCfg
            $cfgNow = Get-SmbiosConfig
            if (-not $cfgNow -or $cfgNow.mode -ne 'patch' -or [string]$cfgNow.seed -ne $newSeed) {
                throw 'ESP config verification failed after Set-SmbiosConfig'
            }
            if ($tpmCfg -eq 'hide' -and [string]$cfgNow.tpm -ne 'hide') {
                throw 'ESP config verification failed: tpm=hide missing'
            }
            $log.Add('[smbios] ESP config mode=patch verified (active after restart)' + $(if ($tpmCfg -eq 'hide') { ' tpm=hide' } else { '' }))
        }
    } catch {
        $stageErr = $_.Exception.Message
        $rb = Invoke-RestoreOriginals -NoRebootFlag
        $rbTail = (($rb -split "`r?`n") | Where-Object { $_.Trim() } | Select-Object -Last 3) -join ' | '
        throw ("smbios stage failed (staged layers rolled back to originals): " + $stageErr + " | rollback: " + $rbTail)
    }

    # 3) apply live user-mode layers with the new seed
    # Native stderr must not become a terminating error before rc is checked
    # (Windows PowerShell 5.1 with $ErrorActionPreference = Stop would throw here
    # and skip the staged-layer rollback below).
    $applyArgs = @('apply', '--seed-stdin')
    # safe default ARP + network cache scrub
    if ($SppIdentifiers) { $applyArgs += '--spp-identifiers' }
    if ($ProductKeys) { $applyArgs += '--product-keys' }
    if ($SppTokens) { $applyArgs += '--spp-tokens' }
    if ($SkipMsa) { $applyArgs += '--skip-msa' }
    if ($MachineSid) { $applyArgs += '--machine-sid' }
    # Disk/volume PnP, service Enum, DeviceClasses, DeviceContainers and
    # MountPoints2 registry layers are user-mode and run on x64 and ARM64
    # (only kernel raw IOCTL/raw-read patching needs the x64 BYOVD loader).
    $cr = Invoke-ProcessCaptureStdin $Hwidctl ($applyArgs -join ' ') $newSeed
    $r = $cr.text
    $rc = $cr.rc
    $tail = ($r -split "`r?`n" | Where-Object { $_ -match 'journal:|apply ok|already exists|error|^tpm:' } | Select-Object -Last 3) -join ' | '
    $log.Add('[cfgctl apply] rc=' + $rc + ' ' + $tail)
    if ($rc -eq 0 -and -not (Test-Path -LiteralPath $HwidJournal)) {
        $rc = 1
        $r += "`njournal missing after apply"
    }
    if ($rc -ne 0) {
        # cfgctl rolls its own journal back; now undo the boot-time layers we
        # staged earlier in this function so the machine is left in ORIGINAL.
        $rb = Invoke-RestoreOriginals -NoRebootFlag
        $rbTail = (($rb -split "`r?`n") | Where-Object { $_.Trim() } | Select-Object -Last 3) -join ' | '
        throw ("cfgctl apply failed (staged layers rolled back to originals): " + (($r -split "`r?`n" | Select-Object -Last 2) -join ' ') + ' | rollback: ' + $rbTail)
    }
    try {
        $scrubTask = Ensure-NetScrubTask
        $log.Add('[net-scrub] task registered=' + $scrubTask)
        if ($scrubTask) {
            $scr = Invoke-NativeCapture { & $Hwidctl scrub-net --quiet }
            $log.Add('[cfgctl scrub-net] rc=' + $scr.rc)
            if ($scr.rc -ne 0) { throw ('cfgctl scrub-net failed rc=' + $scr.rc) }
        }

        $prevEap = $ErrorActionPreference
        $ErrorActionPreference = 'Continue'
        try {
            # 4) MACs (no adapter restart here: the Restart activates them, avoids dropping the network mid-apply)
            # Auto-detect physical adapters unless -Adapters was supplied. NOTE:
            # -Adapter must be one comma-joined token for powershell.exe -File;
            # mac-spoof re-derives from its journaled originals (never from a spoofed MAC).
            $spoofAdapters = @(Get-SpoofAdapterNames)
            if ($spoofAdapters.Count -gt 0) {
                $adapterArg = ($spoofAdapters -join ',')
                $macArg = '-NoProfile -ExecutionPolicy Bypass -File "' + $MacSpoof + '" -Action apply -SeedStdin -Adapter "' + $adapterArg + '" -NoRestart'
                $mr = Invoke-ProcessCaptureStdin 'powershell.exe' $macArg $newSeed
                $r = $mr.text
                $macRc = $mr.rc
                $log.Add('[mac-spoof apply] ' + (($r -split "`r?`n" | Where-Object { $_ -match '^adapter=' } | ForEach-Object { $_.Trim() }) -join ' | '))
                if ($macRc -ne 0) {
                    $tailMac = (($r -split "`r?`n" | Where-Object { $_.Trim() } | Select-Object -Last 3) -join ' ')
                    throw ('mac-spoof apply failed rc=' + $macRc + ' ' + $tailMac)
                }
                $macBad = @($r -split "`r?`n" | Where-Object {
                    $_ -match '^adapter=' -and $_ -notmatch 'skipped_unsupported=True' -and
                    ($_ -match 'registry_set=False' -or $_ -match 'class_key_found=False')
                })
                if ($macBad.Count -gt 0) {
                    throw 'mac-spoof apply did not set NetworkAddress on all selected adapters'
                }
                if ($r -match 'permanent_residual=True' -or $r -match 'permanent_differs=True') {
                    $log.Add('[mac-spoof apply] residual: NDIS cached PermanentAddress not writable; remains hardware-backed on at least one adapter')
                }
                if ($r -match 'driver_honors_keyword=False') {
                    $log.Add('[mac-spoof apply] residual: an adapter driver ignored NetworkAddress (registry set, live MAC unchanged; Bluetooth PAN/virtual adapter limitation)')
                }
            } else {
                $log.Add('[mac-spoof apply] no physical adapters found; skipped')
            }

            # 4b) monitor EDID override (block 0 identity fields; timing descriptors untouched)
            if (Test-Path -LiteralPath $EdidScript) {
                $edidArg = '-NoProfile -ExecutionPolicy Bypass -File "' + $EdidScript + '" -Action apply -SeedStdin -Journal "' + $EdidJournal + '"'
                $er = Invoke-ProcessCaptureStdin 'powershell.exe' $edidArg $newSeed
                $r = $er.text
                $edidRc = $er.rc
                $log.Add('[edid] ' + ((($r -split "`r?`n") | Where-Object { $_ -match '^(applied:|monitors=|override_written|pnp_)' } | ForEach-Object { $_.Trim() }) -join ' | '))
                if ($edidRc -ne 0) {
                    $tailEdid = (($r -split "`r?`n" | Where-Object { $_.Trim() } | Select-Object -Last 3) -join ' ')
                    throw ('edid apply failed rc=' + $edidRc + ' ' + $tailEdid)
                }
                if ($r -match 'monitors=[1-9]' -and $r -notmatch 'override_written=True' -and $r -notmatch 'apply_skipped=True') {
                    throw 'edid apply did not write override/journal'
                }
            }
        } finally {
            $ErrorActionPreference = $prevEap
        }
    } catch {
        $rb = Invoke-RestoreOriginals -NoRebootFlag
        $rbTail = (($rb -split "`r?`n") | Where-Object { $_.Trim() } | Select-Object -Last 3) -join ' | '
        throw ("post-apply layer failed (staged layers rolled back to originals): " + $_.Exception.Message + " | rollback: " + $rbTail)
    }

    # 5) state check
    $st = Get-StatusReport
    $unified = $st -match 'unified  : YES'
    $log.Add('unified seed now: ' + $(if ($unified) { 'YES' } else { 'NO (pending layers activate after restart)' }))
    Clear-Artifacts
    if (-not $NoRebootFlag) {
        $log.Add('')
        if (Test-Path -LiteralPath $DiskLoader) {
            $log.Add('RESTART REQUIRED: SMBIOS (pre-boot), computer name, MACs, mounted volume serials and volume-GUID aliases activate after a restart. Then run Load disk driver (Phase 2).')
        } else {
            $log.Add('RESTART REQUIRED: SMBIOS (pre-boot), computer name, MACs, mounted volume serials and volume-GUID aliases activate after a restart.')
        }
    }
    return ($log -join [Environment]::NewLine)
}

function Invoke-Uninstall([switch]$NoRebootFlag) {
    $log = New-Object System.Collections.Generic.List[string]
    $log.Add('[uninstall] restoring identity layers')
    $restoreText = Invoke-RestoreOriginals -NoRebootFlag
    foreach ($ln in ($restoreText -split "`r?`n")) { if ($ln.Trim()) { $log.Add($ln) } }

    $netTaskRemoved = Remove-NetScrubTask
    $legacyTaskRemoved = Remove-LegacyPhase2Task
    $log.Add('[uninstall] scheduled_tasks_removed net_scrub=' + $netTaskRemoved + ' legacy_phase2=' + $legacyTaskRemoved)
    try {
        $fw = Get-FwBootState
        $cl = Clear-FwBootEntries $fw
        $log.Add('[uninstall] fw_order_reset=' + $cl.order_ok + ' bootsequence_cleared=' + $cl.bootsequence_cleared +
            ' entry_removed=' + ($cl.total -eq 0 -or $cl.removed -eq $cl.total) + ' entries_removed=' + $cl.removed + '/' + $cl.total)
    } catch { $log.Add('[uninstall] fw_cleanup_error=' + $_.Exception.Message) }
    try {
        $espLetter = Mount-Esp
        if ($espLetter) {
            try {
                foreach ($espRel in @($EspDirRel, 'EFI\OemCfg', 'EFI\Microsoft\Boot')) {
                    $espDirPath = Join-Path ($espLetter + ':\') $espRel
                    if ($espRel -eq 'EFI\Microsoft\Boot') {
                        foreach ($f in @('bootres.efi', 'bootres.dat')) {
                            $fp = Join-Path $espDirPath $f
                            if (Test-Path -LiteralPath $fp) { Remove-Item -LiteralPath $fp -Force -ErrorAction SilentlyContinue }
                        }
                    } elseif (Test-Path -LiteralPath $espDirPath) {
                        Remove-Item -LiteralPath $espDirPath -Recurse -Force -ErrorAction SilentlyContinue
                    }
                }
                foreach ($extra in @('startup.nsh')) {
                    $ep = Join-Path ($espLetter + ':\') $extra
                    if (Test-Path -LiteralPath $ep) { Remove-Item -LiteralPath $ep -Force -ErrorAction SilentlyContinue }
                }
            } finally { Dismount-Esp $espLetter }
            $log.Add('[uninstall] esp_removed=' + (-not (Test-Path -LiteralPath ($espLetter + ':\EFI\OemCfg'))))
        }
    } catch { $log.Add('[uninstall] esp_cleanup_error=' + $_.Exception.Message) }

    $removedShortcuts = 0
    foreach ($d in @([Environment]::GetFolderPath('CommonDesktopDirectory'), [Environment]::GetFolderPath('CommonPrograms'))) {
        if (-not $d -or -not (Test-Path -LiteralPath $d)) { continue }
        foreach ($lnkName in @('winapp.lnk', 'kaspoof.lnk', 'OemCfgLab.lnk', 'OemCfg.lnk')) {
            $lnk = Join-Path $d $lnkName
            if (Test-Path -LiteralPath $lnk) { Remove-Item -LiteralPath $lnk -Force -ErrorAction SilentlyContinue; if (-not (Test-Path -LiteralPath $lnk)) { $removedShortcuts++ } }
        }
    }
    $log.Add('[uninstall] shortcuts_removed=' + $removedShortcuts)

    $certRemoved = 0
    foreach ($store in @('Cert:\LocalMachine\My', 'Cert:\LocalMachine\Root', 'Cert:\LocalMachine\TrustedPublisher')) {
        try {
            foreach ($c in @(Get-ChildItem $store -ErrorAction SilentlyContinue | Where-Object { $_.Subject -eq 'CN=OEM Configuration Filter' })) {
                Remove-Item -LiteralPath $c.PSPath -Force -ErrorAction SilentlyContinue
                $certRemoved++
            }
        } catch { }
    }
    $log.Add('[uninstall] certs_removed=' + $certRemoved)

    if (Test-Path -LiteralPath $SecurityBaseline) {
        $log.Add('[uninstall] security_baseline_present=True; cleanup_scheduled=False (restore incomplete; baseline kept for retry)')
    } else {
        $cleanup = 'ping 127.0.0.1 -n 4 >nul & rmdir /s /q "C:\ProgramData\Microsoft\Windows\CacheData\app" & rmdir /s /q "C:\ProgramData\Microsoft\Windows\CacheData" & rmdir /s /q "C:\ProgramData\OemCfg" & rmdir /s /q "C:\OemCfgLab" & del /f /q "C:\Windows\System32\drivers\OemCfgFilter.sys" >nul 2>&1'
        try {
            Start-Process -FilePath 'cmd.exe' -ArgumentList '/c', $cleanup -WindowStyle Hidden | Out-Null
            $log.Add('[uninstall] cleanup_scheduled=True cleanup_scope=repo+programdata+legacy_driver')
        } catch { $log.Add('[uninstall] cleanup_schedule_error=' + $_.Exception.Message) }
    }
    $log.Add('uninstall_staged=True')
    return ($log -join [Environment]::NewLine)
}

function Remove-LegacyDiskFilter {
    # Clean up a legacy V2 boot-start class filter registration/file if present.
    # The BYOVD payload under C:\ProgramData\Microsoft\Windows\CacheData\driver is kept intact; the
    # runtime service key is removed by drvldr.exe remove/unload.
    $changed = $false
    $classKey = 'HKLM:\SYSTEM\CurrentControlSet\Control\Class\{4D36E967-E325-11CE-BFC1-08002BE10318}'
    try {
        $upper = @((Get-ItemProperty -Path $classKey -ErrorAction SilentlyContinue).UpperFilters | Where-Object { $_ })
        $kept = @($upper | Where-Object { $_ -ne 'OemCfgFilter' })
        if ($kept.Count -ne $upper.Count) {
            if ($kept.Count -eq 0) { Remove-ItemProperty -Path $classKey -Name UpperFilters -ErrorAction SilentlyContinue }
            else { Set-ItemProperty -Path $classKey -Name UpperFilters -Value ([string[]]$kept) -Type MultiString }
            $changed = $true
        }
    } catch { }
    foreach ($f in @('C:\Windows\System32\drivers\OemCfgFilter.sys')) {
        if (Test-Path -LiteralPath $f) { Remove-Item -LiteralPath $f -Force -ErrorAction SilentlyContinue; $changed = $true }
    }
    return $changed
}

function Set-PropertyChecked([string]$Path, [string]$Name, $Value) {
    if (-not (Test-Path -LiteralPath $Path)) { New-Item -Path $Path -Force | Out-Null }
    Set-ItemProperty -Path $Path -Name $Name -Value $Value -Type String
}

function Invoke-RestoreOriginals([switch]$NoRebootFlag) {
    $log = New-Object System.Collections.Generic.List[string]
    if (-not (Test-Admin)) { throw 'Administrator rights are required.' }
    Add-ProcCtlRestoreLog $log
    $legacyTaskRemoved = Remove-LegacyPhase2Task
    $log.Add('[phase2] legacy autoload task removed=' + $legacyTaskRemoved)
    # Stop the boot scrub task BEFORE restoring so it cannot race journal
    # restore and re-apply ARP/network/monitor values after originals return.
    $scrubRemoved = Remove-NetScrubTask
    $log.Add('[net-scrub] task removed=' + $scrubRemoved)
    $cfgRestoreRc = 0
    $cfgRestoreTail = ''
    if (Test-Path -LiteralPath $HwidJournal) {
        if (-not (Test-Path -LiteralPath $Hwidctl)) {
            $cfgRestoreRc = 1
            $cfgRestoreTail = 'cfgctl.exe missing'
            $log.Add('[cfgctl restore] rc=1 cfgctl.exe missing (journal kept at ' + $HwidJournal + ')')
        } else {
            $r = Invoke-NativeCapture { & $Hwidctl restore }
            $cfgRestoreRc = $r.rc
            $cfgRestoreTail = (($r.text -split "`r?`n" | Where-Object { $_.Trim() } | Select-Object -Last 2) -join ' ')
            $log.Add('[cfgctl restore] rc=' + $r.rc + ' ' + (($r.text -split "`r?`n" | Where-Object { $_.Trim() } | Select-Object -Last 1)))
        }
    } else { $log.Add('[cfgctl restore] no journal - nothing to undo') }
    $scrubRemoved = Remove-NetScrubTask
    $log.Add('[net-scrub] task removed=' + $scrubRemoved)
    $macRestoreState = Get-MacJournalState
    if ($macRestoreState.exists -and -not $macRestoreState.valid) {
        Remove-Item -LiteralPath $MacJournal -Force -ErrorAction SilentlyContinue
        $log.Add('[mac-spoof revert] stale ' + $(if ($macRestoreState.empty) { 'empty' } else { 'corrupt' }) + ' journal removed=' + (-not (Test-Path -LiteralPath $MacJournal)))
    }
    if (Test-Path -LiteralPath $MacSpoof) {
        $revertAdapters = @(Get-RestoreAdapterNames)
        if ($revertAdapters.Count -gt 0) {
            $r = Invoke-NativeCapture { & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $MacSpoof -Action revert -Adapter ($revertAdapters -join ',') -NoRestart }
            if ($r.rc -ne 0) { $log.Add('[mac-spoof revert] rc=' + $r.rc) }
            $log.Add('[mac-spoof revert] ' + (($r.text -split "`r?`n" | Where-Object { $_ -match '^adapter=' } | ForEach-Object { $_.Trim() }) -join ' | '))
        } else {
            $log.Add('[mac-spoof revert] no adapters found; skipped')
        }
    }
    if (Test-Path -LiteralPath $EdidScript) {
        $r = Invoke-NativeCapture { & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $EdidScript -Action revert -Journal $EdidJournal }
        if ($r.rc -ne 0) { $log.Add('[edid revert] rc=' + $r.rc) }
        $log.Add('[edid revert] ' + ((($r.text -split "`r?`n") | Where-Object { $_ -match '^(reverted:|journal_removed|pnp_)' } | ForEach-Object { $_.Trim() }) -join ' | '))
    }
    try {
        $stageUefi = Join-Path $Repo 'sys\uefi\stage.ps1'
        if (Test-Path -LiteralPath $stageUefi) {
            $r = Invoke-NativeCapture { & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $stageUefi -Mode 'probe' -NoReport }
            $log.Add('[smbios] staged via stage-uefi mode=probe no-seed (rc=' + $r.rc + ') (UEFI app stops patching -> original SMBIOS after restart; seed removed from ESP config)')
        } else {
            Set-SmbiosConfig -newMode 'probe' -newSeed ''
            $log.Add('[smbios] ESP config mode=probe no-seed (UEFI app stops patching -> original SMBIOS after restart; seed removed from ESP config)')
        }
    } catch { $log.Add('[smbios] ESP update failed: ' + $_.Exception.Message) }
    Remove-Item -LiteralPath $SavedSmbios -Force -ErrorAction SilentlyContinue
    $du = Invoke-UnloadDiskDriver -RemoveService
    if ($du.out -notmatch 'loader_missing') { $log.Add('[runtime-filter] service removed; runtime filter stays attached until restart (seed registry value removed)') }
    if (Remove-LegacyDiskFilter) { $log.Add('[legacy-filter] removed=True') }
    Restore-ByovdEnvironment $log
    Clear-Artifacts
    if (-not $NoRebootFlag) {
        $log.Add('')
        $log.Add('RESTART REQUIRED to finish restoring originals (SMBIOS, runtime disk filter, computer name, MACs).')
    }
    if ($cfgRestoreRc -ne 0) {
        throw ('cfgctl restore incomplete (journal kept, rc=' + $cfgRestoreRc + '); re-run restore after resolving the failure: ' + $cfgRestoreTail)
    }
    if (Test-Path -LiteralPath $GpuLiveMap) { Remove-Item -LiteralPath $GpuLiveMap -Force -ErrorAction SilentlyContinue }
    $log.Add('[gpu-live] map_removed=' + (-not (Test-Path -LiteralPath $GpuLiveMap)))
    return ($log -join [Environment]::NewLine)
}

function Clear-Artifacts {
    # Remove spoiler traces (logs, helper scripts, backup config) left by earlier
    # lab runs. Essential binaries, the driver and the obfuscated journals stay.
    $junk = @(
        'C:\ProgramData\Microsoft\Windows\CacheData\cfgctl-restore.log', 'C:\ProgramData\Microsoft\Windows\CacheData\cfgctl-apply.log',
        'C:\ProgramData\Microsoft\Windows\CacheData\unify-run.log', 'C:\ProgramData\Microsoft\Windows\CacheData\unify-run.ps1',
        'C:\ProgramData\Microsoft\Windows\CacheData\rebuild-mac-journal.ps1', 'C:\ProgramData\Microsoft\Windows\CacheData\idtest.log',
        'C:\ProgramData\Microsoft\Windows\CacheData\j.log', 'C:\ProgramData\Microsoft\Windows\CacheData\config.orig',
        'C:\ProgramData\Microsoft\Windows\CacheData\mac-revert.log', 'C:\ProgramData\Microsoft\Windows\CacheData\mac-apply.log',
        'C:\ProgramData\Microsoft\Windows\CacheData\OemCfg.ps1', 'C:\ProgramData\Microsoft\Windows\CacheData\kaspoof.ps1', 'C:\ProgramData\Microsoft\Windows\CacheData\netcfg.ps1',
        'C:\ProgramData\Microsoft\Windows\CacheData\CfgCtl.cpp', 'C:\ProgramData\Microsoft\Windows\CacheData\ProcCtl.cpp', 'C:\ProgramData\Microsoft\Windows\CacheData\procctl.obj',
        'C:\ProgramData\Microsoft\Windows\CacheData\state4.dat.tmp', 'C:\ProgramData\Microsoft\Windows\CacheData\OemCfgNet.c', 'C:\ProgramData\Microsoft\Windows\CacheData\OemCfgNet.inf',
        'C:\ProgramData\Microsoft\Windows\CacheData\OemCfgFilter.c', 'C:\ProgramData\Microsoft\Windows\CacheData\OemCfgNet.sys', 'C:\ProgramData\Microsoft\Windows\CacheData\OemCfgNet.cat',
        'C:\ProgramData\Microsoft\Windows\CacheData\loader.log', 'C:\ProgramData\Microsoft\Windows\CacheData\CfgEcho.sys', 'C:\ProgramData\Microsoft\Windows\CacheData\disk-probe.ps1', 'C:\ProgramData\Microsoft\Windows\CacheData\nvme_variants.ps1',
        'C:\ProgramData\Microsoft\Windows\CacheData\mac-apply-run.ps1', 'C:\ProgramData\Microsoft\Windows\CacheData\mac-apply.log',
        'C:\ProgramData\Microsoft\Windows\CacheData\mac-revert-run.ps1', 'C:\ProgramData\Microsoft\Windows\CacheData\mac-revert.log',
        'C:\ProgramData\Microsoft\Windows\CacheData\cfgctl.obj', 'C:\ProgramData\Microsoft\Windows\CacheData\Inventory.cpp', 'C:\ProgramData\Microsoft\Windows\CacheData\inventory.exe',
        'C:\ProgramData\Microsoft\Windows\CacheData\inventory.obj', 'C:\ProgramData\Microsoft\Windows\CacheData\laptop-provision.json',
        'C:\ProgramData\Microsoft\Windows\CacheData\winget-Git.Git.err.log', 'C:\ProgramData\Microsoft\Windows\CacheData\winget-Git.Git.out.log',
        'C:\ProgramData\Microsoft\Windows\CacheData\winget-Python.Python.3.12.err.log', 'C:\ProgramData\Microsoft\Windows\CacheData\winget-Python.Python.3.12.out.log',
        'C:\ProgramData\Microsoft\Windows\CacheData\phase2-autoload.log'
    )
    foreach ($f in $junk) { Remove-Item -LiteralPath $f -Force -ErrorAction SilentlyContinue }
    # Remove legacy footprint files/dirs from earlier versions (best effort).
    foreach ($legacyRoot in @('C:\ProgramData\OemCfg', 'C:\OemCfgLab')) {
        if ((Test-Path -LiteralPath $legacyRoot) -and ($legacyRoot -notmatch 'CacheData')) {
            try {
                $hasState = (Test-Path -LiteralPath (Join-Path $legacyRoot 'cfg-journal.dat')) -or
                            (Test-Path -LiteralPath (Join-Path $legacyRoot 'netcfg-journal.dat')) -or
                            (Test-Path -LiteralPath (Join-Path $legacyRoot 'edid-journal.dat'))
                if (-not $hasState) { Remove-Item -LiteralPath $legacyRoot -Recurse -Force -ErrorAction SilentlyContinue }
            } catch { }
        }
    }
}

function Clear-DeepTraces {
    param([switch]$PurgeVss, [switch]$PurgeUsn, [switch]$PurgeEventLogs)
    # Deeper OS-artifact cleanup: SetupAPI/update logs, crash dumps, prefetch,
    # PowerShell history, temp files, targeted network/registry identity copies
    # and our own leftovers. Does not touch installed programs or game/anti-cheat
    # data. Full event logs are NOT wiped by default (residual documented);
    # -PurgeEventLogs / -PurgeVss / -PurgeUsn are destructive opt-ins.
    $done = New-Object System.Collections.Generic.List[string]
    if ($PurgeEventLogs) {
        foreach ($l in @('Setup', 'System', 'Application')) {
            & wevtutil.exe cl $l *> $null
            $done.Add('eventlog ' + $l + ' cleared=' + ($LASTEXITCODE -eq 0))
        }
    } else {
        $done.Add('eventlog full_wipe=skipped (opt-in -PurgeEventLogs; targeted cleanup only)')
    }
    # Default targeted event-log channels that record setup/task/power/device
    # activity (full System/Application/Setup wipe stays opt-in above).
    $evtCleared = 0
    $evtTried = 0
    foreach ($ch in @('Windows PowerShell', 'Microsoft-Windows-PowerShell/Operational',
        'Microsoft-Windows-TaskScheduler/Operational', 'Microsoft-Windows-User Profile Service/Operational',
        'Microsoft-Windows-WMI-Activity/Operational', 'Microsoft-Windows-DeviceSetupManager/Admin',
        'Microsoft-Windows-DeviceSetupManager/Operational', 'Microsoft-Windows-Kernel-PnP/Configuration',
        'Microsoft-Windows-DriverFrameworks-UserMode/Operational')) {
        $evtTried++
        try { & wevtutil.exe cl $ch *> $null; if ($LASTEXITCODE -eq 0) { $evtCleared++ } } catch { }
    }
    $done.Add('eventlog_targeted_channels_cleared=' + $evtCleared + '/' + $evtTried)
    if ($PurgeVss) {
        $vout = & vssadmin.exe delete shadows /all /quiet 2>&1 | Out-String
        $vrc = $LASTEXITCODE
        $lout = & vssadmin.exe list shadows 2>&1 | Out-String
        $guidRx = '\{[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\}'
        $vleft = @($lout -split "`r?`n" | Where-Object { $_ -match 'Shadow Copy ID:' -or ($_ -match $guidRx -and $_ -notmatch 'Volume') }).Count
        $done.Add('vss_shadows delete_rc=' + $vrc + ' remaining=' + $vleft + ' purged=' + ($vleft -eq 0))
    }
    if ($PurgeUsn) {
        $usnDrives = @(Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=3' -ErrorAction SilentlyContinue |
            Where-Object { [string]$_.FileSystem -eq 'NTFS' } | ForEach-Object { [string]$_.DeviceID })
        foreach ($d in $usnDrives) {
            $root = $d + '\'
            & fsutil.exe usn queryjournal $root *> $null
            $had = ($LASTEXITCODE -eq 0)
            if ($had) {
                & fsutil.exe usn deletejournal /D $d *> $null
                $drc = $LASTEXITCODE
                & fsutil.exe usn queryjournal $root *> $null
                $gone = ($LASTEXITCODE -ne 0)
                $done.Add('usn_journal ' + $d + ' existed=True deleted=' + $gone + ' rc=' + $drc)
            } else {
                $done.Add('usn_journal ' + $d + ' existed=False')
            }
        }
    }
    # SetupAPI logs (device install history: serials/model paths/old names).
    Get-ChildItem -Path 'C:\Windows\INF\setupapi*.log' -File -Force -ErrorAction SilentlyContinue | ForEach-Object {
        $full = $_.FullName
        Remove-Item -LiteralPath $full -Force -ErrorAction SilentlyContinue
        $done.Add('removed ' + $_.Name + '=' + (-not (Test-Path -LiteralPath $full)))
    }
    if (Test-Path -LiteralPath 'C:\Windows\MEMORY.DMP') {
        Remove-Item -LiteralPath 'C:\Windows\MEMORY.DMP' -Force -ErrorAction SilentlyContinue
        $done.Add('removed MEMORY.DMP=' + (-not (Test-Path -LiteralPath 'C:\Windows\MEMORY.DMP')))
    }
    foreach ($pat in @('C:\Windows\Minidump\*', 'C:\Windows\LiveKernelReports\*', 'C:\Windows\Prefetch\*.pf')) {
        $n = 0
        Get-ChildItem -Path $pat -Recurse -Force -ErrorAction SilentlyContinue | ForEach-Object {
            Remove-Item -LiteralPath $_.FullName -Recurse -Force -ErrorAction SilentlyContinue; $n++
        }
        $done.Add('cleaned ' + $pat + ' count=' + $n)
    }
    $hist = 0
    Get-ChildItem -Path 'C:\Users' -Directory -ErrorAction SilentlyContinue | ForEach-Object {
        $h = Join-Path $_.FullName 'AppData\Roaming\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt'
        if (Test-Path -LiteralPath $h) { Remove-Item -LiteralPath $h -Force -ErrorAction SilentlyContinue; $hist++ }
    }
    $done.Add('ps_history_removed=' + $hist)
    # PowerShell PSReadLine directories (all files, all users) and Windows Temp leftovers.
    $psDirCleaned = 0
    Get-ChildItem -Path 'C:\Users' -Directory -ErrorAction SilentlyContinue | ForEach-Object {
        foreach ($rel in @('AppData\Roaming\Microsoft\Windows\PowerShell\PSReadLine', 'AppData\Roaming\Microsoft\Windows\PowerShell')) {
            $pd = Join-Path $_.FullName $rel
            if (Test-Path -LiteralPath $pd) {
                Get-ChildItem -LiteralPath $pd -File -Force -ErrorAction SilentlyContinue | ForEach-Object {
                    Remove-Item -LiteralPath $_.FullName -Force -ErrorAction SilentlyContinue; $psDirCleaned++
                }
            }
        }
    }
    $done.Add('ps_history_files_removed=' + $psDirCleaned)
    # User Recent files, JumpLists, CrashDumps (per profile) and Explorer caches.
    $recentRemoved = 0; $jumpRemoved = 0; $crashRemoved = 0; $thumbRemoved = 0
    Get-ChildItem -Path 'C:\Users' -Directory -ErrorAction SilentlyContinue | ForEach-Object {
        $u = $_.FullName
        $rec = Join-Path $u 'AppData\Roaming\Microsoft\Windows\Recent'
        if (Test-Path -LiteralPath $rec) {
            Get-ChildItem -LiteralPath $rec -Force -ErrorAction SilentlyContinue | ForEach-Object {
                Remove-Item -LiteralPath $_.FullName -Recurse -Force -ErrorAction SilentlyContinue; $recentRemoved++
            }
        }
        foreach ($jrel in @('AppData\Roaming\Microsoft\Windows\Recent\AutomaticDestinations', 'AppData\Roaming\Microsoft\Windows\Recent\CustomDestinations')) {
            $jd = Join-Path $u $jrel
            if (Test-Path -LiteralPath $jd) {
                Get-ChildItem -LiteralPath $jd -File -Force -ErrorAction SilentlyContinue | ForEach-Object {
                    Remove-Item -LiteralPath $_.FullName -Force -ErrorAction SilentlyContinue; $jumpRemoved++
                }
            }
        }
        $cd = Join-Path $u 'AppData\Local\CrashDumps'
        if (Test-Path -LiteralPath $cd) {
            Get-ChildItem -LiteralPath $cd -Force -ErrorAction SilentlyContinue | ForEach-Object {
                Remove-Item -LiteralPath $_.FullName -Force -ErrorAction SilentlyContinue; $crashRemoved++
            }
        }
        $ex = Join-Path $u 'AppData\Local\Microsoft\Windows\Explorer'
        if (Test-Path -LiteralPath $ex) {
            Get-ChildItem -LiteralPath $ex -Force -ErrorAction SilentlyContinue | ForEach-Object {
                Remove-Item -LiteralPath $_.FullName -Recurse -Force -ErrorAction SilentlyContinue; $thumbRemoved++
            }
        }
    }
    $done.Add('recent_files_removed=' + $recentRemoved + ' jumplists_removed=' + $jumpRemoved + ' crashdumps_removed=' + $crashRemoved + ' explorer_cache_removed=' + $thumbRemoved)
    # Registry MRU/Recent/TypedPaths/UserAssist/ComDlg32/MountPoints2 cleanup for
    # current user and loaded interactive hives under HKU.
    $mruCleaned = 0; $mruFailed = 0
    $mruKeys = @(
        'Software\Microsoft\Windows\CurrentVersion\Explorer\RunMRU',
        'Software\Microsoft\Windows\CurrentVersion\Explorer\RecentDocs',
        'Software\Microsoft\Windows\CurrentVersion\Explorer\TypedPaths',
        'Software\Microsoft\Windows\CurrentVersion\Explorer\ComDlg32\OpenSavePidlMRU',
        'Software\Microsoft\Windows\CurrentVersion\Explorer\ComDlg32\OpenSaveMRU',
        'Software\Microsoft\Windows\CurrentVersion\Explorer\ComDlg32\LastVisitedPidlMRU',
        'Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist',
        'Software\Microsoft\Windows\CurrentVersion\Explorer\MountPoints2',
        'Software\Microsoft\Windows\CurrentVersion\Search\RecentApps',
        'Software\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Compatibility Assistant\Store',
        'Software\Classes\Local Settings\Software\Microsoft\Windows\Shell\MuiCache',
        'Software\Microsoft\Windows\CurrentVersion\Explorer\FeatureUsage\AppSwitched'
    )
    $hiveRoots = @('HKCU:')
    try {
        foreach ($sid in @(Get-ChildItem 'Registry::HKEY_USERS' -ErrorAction SilentlyContinue | Where-Object { $_.PSChildName -match '^S-1-5-21-' })) {
            $hiveRoots += ('Registry::HKEY_USERS\' + $sid.PSChildName)
        }
    } catch { }
    foreach ($hr in ($hiveRoots | Select-Object -Unique)) {
        foreach ($rel in $mruKeys) {
            $kp = $hr + '\' + $rel
            try {
                if ($hr -eq 'HKCU:' -and -not (Test-Path -LiteralPath ('Registry::HKEY_CURRENT_USER\' + $rel))) { continue }
                if ($hr -ne 'HKCU:' -and -not (Test-Path -LiteralPath ($kp))) { continue }
                if ($hr -eq 'HKCU:') { $real = 'Registry::HKEY_CURRENT_USER\' + $rel } else { $real = $kp }
                $key = Get-Item -LiteralPath $real -ErrorAction Stop
                foreach ($vn in @($key.GetValueNames())) {
                    if ($vn -in @('MRUList', 'MRUListEx', 'PID', 'Version')) { continue }
                    try { Remove-ItemProperty -LiteralPath $real -Name $vn -Force -ErrorAction Stop; $mruCleaned++ } catch { $mruFailed++ }
                }
                foreach ($sk in @(Get-ChildItem -LiteralPath $real -ErrorAction SilentlyContinue)) {
                    try { Remove-Item -LiteralPath $sk.PSPath -Recurse -Force -ErrorAction Stop; $mruCleaned++ } catch { $mruFailed++ }
                }
                foreach ($shortcutName in @('MRUList', 'MRUListEx')) {
                    try { Remove-ItemProperty -LiteralPath $real -Name $shortcutName -Force -ErrorAction SilentlyContinue } catch { }
                }
            } catch { }
        }
    }
    $done.Add('mru_recent_registry_cleaned=' + $mruCleaned + ' failed=' + $mruFailed)
    # LogonUI last-user hints (username footprint) best-effort; profile folder/SID
    # itself cannot be safely renamed and remains a documented residual.
    $logonCleaned = 0
    $logonKey = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Authentication\LogonUI'
    if (Test-Path -LiteralPath $logonKey) {
        foreach ($vn in @('LastLoggedOnUser', 'LastLoggedOnSAMUser', 'LastLoggedOnDisplayName', 'LastLoggedOnUserSID')) {
            try {
                if ($null -ne (Get-ItemProperty -LiteralPath $logonKey -Name $vn -ErrorAction SilentlyContinue)) {
                    Remove-ItemProperty -LiteralPath $logonKey -Name $vn -Force -ErrorAction SilentlyContinue
                    $logonCleaned++
                }
            } catch { }
        }
    }
    $done.Add('logonui_user_hints_removed=' + $logonCleaned)
    # Steam local footprint: logs, htmlcache and loginusers.vdf (account names /
    # SteamIDs local cache). Account/SteamID server-side identity is not modifiable;
    # userdata saves are intentionally preserved.
    $steamRemoved = 0
    $steamDirs = New-Object System.Collections.Generic.List[string]
    foreach ($rk in @('HKCU:\Software\Valve\Steam', 'HKLM:\SOFTWARE\WOW6432Node\Valve\Steam')) {
        foreach ($vn in @('SteamPath', 'InstallPath')) {
            try {
                $sv = [string](Get-ItemProperty -LiteralPath $rk -Name $vn -ErrorAction Stop).$vn
                if ($sv) { $steamDirs.Add($sv) }
            } catch { }
        }
    }
    Get-ChildItem 'C:\Users' -Directory -ErrorAction SilentlyContinue | ForEach-Object {
        foreach ($rel in @('AppData\Local\Steam', 'AppData\Roaming\Steam')) {
            $sd = Join-Path $_.FullName $rel
            if (Test-Path -LiteralPath $sd) { $steamDirs.Add($sd) }
        }
    }
    foreach ($sd in @($steamDirs | Select-Object -Unique)) {
        foreach ($sub in @('logs', 'appcache\httpcache', 'htmlcache')) {
            $sp = Join-Path $sd $sub
            if (Test-Path -LiteralPath $sp) {
                Get-ChildItem -LiteralPath $sp -Force -ErrorAction SilentlyContinue | ForEach-Object {
                    Remove-Item -LiteralPath $_.FullName -Recurse -Force -ErrorAction SilentlyContinue; $steamRemoved++
                }
            }
        }
        $lu = Join-Path $sd 'config\loginusers.vdf'
        if (Test-Path -LiteralPath $lu) { Remove-Item -LiteralPath $lu -Force -ErrorAction SilentlyContinue; if (-not (Test-Path -LiteralPath $lu)) { $steamRemoved++ } }
    }
    $done.Add('steam_local_history_removed=' + $steamRemoved)
    # Stale device metadata cache entries (device history cache, rebuilt by Windows).
    $dmcRemoved = 0
    foreach ($dmc in @('C:\ProgramData\Microsoft\Windows\DeviceMetadataCache\dmrccache', 'C:\Windows\System32\DriverStore\FileRepository\DeviceMetadata')) {
        if (Test-Path -LiteralPath $dmc) {
            Get-ChildItem -LiteralPath $dmc -Force -ErrorAction SilentlyContinue | ForEach-Object {
                Remove-Item -LiteralPath $_.FullName -Recurse -Force -ErrorAction SilentlyContinue; $dmcRemoved++
            }
        }
    }
    $done.Add('device_metadata_cache_removed=' + $dmcRemoved)
    # Prefetch ReadyBoot traces and Windows Temp leftovers (ours + generic setup temp).
    $pfExtra = 0
    foreach ($pat in @('C:\Windows\Prefetch\ReadyBoot\*', 'C:\Windows\Prefetch\ReadyBoot\*.etl')) {
        Get-ChildItem -Path $pat -Force -ErrorAction SilentlyContinue | ForEach-Object {
            Remove-Item -LiteralPath $_.FullName -Recurse -Force -ErrorAction SilentlyContinue; $pfExtra++
        }
    }
    $done.Add('prefetch_readboot_cleaned=' + $pfExtra)
    foreach ($root in @('C:\Windows\Temp', $env:TEMP)) {
        Get-ChildItem -Path $root -Force -ErrorAction SilentlyContinue | Where-Object { $_.Name -match '(?i)^(~df|win-|oemcfg|kaspoof|drvldr|devctl|procmod|hwid|win-state|winsetup|task-.*\.xml$)' } | ForEach-Object {
            Remove-Item -LiteralPath $_.FullName -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
    Get-ChildItem -Path $env:TEMP -Filter '*hwid*' -Force -ErrorAction SilentlyContinue | ForEach-Object {
        Remove-Item -LiteralPath $_.FullName -Recurse -Force -ErrorAction SilentlyContinue
    }
    # Residual copies of identifiers outside the journaled layers: app caches,
    # stale hardware-config history and feature-update leftovers. Best-effort:
    # protected keys are reported as not removed, never forced.
    $regVals = @(
        @{ Path = 'HKLM:\SOFTWARE\TeamViewer'; Name = 'LastMACUsed' },
        @{ Path = 'HKLM:\SOFTWARE\WOW6432Node\TeamViewer'; Name = 'LastMACUsed' },
        @{ Path = 'HKCU:\Software\Microsoft\OneDrive'; Name = 'MachineGuidCollection' },
        @{ Path = 'HKCU:\Software\Microsoft\OneDrive'; Name = 'HostNameCollection' },
        @{ Path = 'HKCU:\Software\Microsoft\OneDrive'; Name = 'UserDomainCollection' },
        @{ Path = 'HKLM:\SOFTWARE\Microsoft\MSLicensing\HardwareID'; Name = 'ClientHWID' },
        @{ Path = 'HKLM:\SYSTEM\CurrentControlSet\Control\SecureBoot\Servicing\DeviceAttributes'; Name = 'OEMModelSKU' },
        @{ Path = 'HKLM:\SYSTEM\CurrentControlSet\Control\SecureBoot\Servicing\DeviceAttributes'; Name = 'OEMModelSystemFamily' },
        @{ Path = 'HKLM:\SYSTEM\CurrentControlSet\Control\SystemInformation'; Name = 'ComputerHardwareIds' },
        @{ Path = 'HKLM:\SYSTEM\CurrentControlSet\Control\SystemInformation'; Name = 'ComputerHardwareId' }
    )
    foreach ($r in $regVals) {
        if (-not (Test-Path -LiteralPath $r.Path)) { continue }
        $had = $null -ne (Get-ItemProperty -LiteralPath $r.Path -Name $r.Name -ErrorAction SilentlyContinue)
        if ($had) { Remove-ItemProperty -LiteralPath $r.Path -Name $r.Name -Force -ErrorAction SilentlyContinue }
        $gone = $null -eq (Get-ItemProperty -LiteralPath $r.Path -Name $r.Name -ErrorAction SilentlyContinue)
        $done.Add('reg_cache ' + $r.Name + ' removed=' + (-not $had -or $gone))
    }
    foreach ($k in @('HKCU:\Software\Microsoft\DeveloperTools\HardwareCache')) {
        if (Test-Path -LiteralPath $k) { Remove-Item -LiteralPath $k -Recurse -Force -ErrorAction SilentlyContinue }
        $done.Add('reg_cache ' + (Split-Path $k -Leaf) + ' removed=' + (-not (Test-Path -LiteralPath $k)))
    }
    try {
        $curUuid = [string](Get-CimInstance Win32_ComputerSystemProduct).UUID
        $hcRemoved = 0; $hcFailed = 0
        Get-ChildItem 'HKLM:\SYSTEM\HardwareConfig' -ErrorAction SilentlyContinue | Where-Object { $_.PSChildName -match '^\{[0-9a-fA-F-]{36}\}$' } | ForEach-Object {
            if ($curUuid -and ($_.PSChildName.Trim('{', '}') -ne $curUuid)) {
                try { Remove-Item -LiteralPath $_.PSPath -Recurse -Force -ErrorAction Stop; $hcRemoved++ } catch { $hcFailed++ }
            }
        }
        $done.Add('hardwareconfig_stale_removed=' + $hcRemoved + ' failed=' + $hcFailed)
    } catch { $done.Add('hardwareconfig_error=' + $_.Exception.Message) }
    # Current docked-hardware profile is rebuilt from live SMBIOS at the next
    # boot; drop it so a boot that ran with unpatched SMBIOS cannot leave the
    # original SKU/family/UUID hashes behind.
    try {
        $hcCur = 'HKLM:\SYSTEM\HardwareConfig\Current'
        # While a spoof journal is active, Current holds restore targets and is
        # rewritten by ScrubOemCaches; deleting it makes cfgctl restore fail to
        # reopen the key. Skip until the spoof journal has been restored.
        if (Test-Path -LiteralPath $HwidJournal) {
            $done.Add('hardwareconfig_profile_cleared=skipped_active_journal')
        } else {
            if (Test-Path -LiteralPath $hcCur) { Remove-Item -LiteralPath $hcCur -Recurse -Force -ErrorAction SilentlyContinue }
            if (Test-Path -LiteralPath 'HKLM:\SYSTEM\HardwareConfig') { Remove-ItemProperty -LiteralPath 'HKLM:\SYSTEM\HardwareConfig' -Name 'LastConfig' -Force -ErrorAction SilentlyContinue }
            $done.Add('hardwareconfig_profile_cleared=' + (-not (Test-Path -LiteralPath $hcCur)))
        }
    } catch { $done.Add('hardwareconfig_profile_error=' + $_.Exception.Message) }
    foreach ($k in @('HKLM:\SYSTEM\Setup\Upgrade\PnP', 'HKLM:\SYSTEM\Setup\Upgrade\NetworkDriverBackup')) {
        $existed = Test-Path -LiteralPath $k
        if ($existed) { Remove-Item -LiteralPath $k -Recurse -Force -ErrorAction SilentlyContinue }
        $done.Add('setup_leftover ' + (Split-Path $k -Leaf) + ' existed=' + $existed + ' removed=' + (-not (Test-Path -LiteralPath $k)))
    }
    $srcOs = @(Get-ChildItem 'HKLM:\SYSTEM\Setup' -ErrorAction SilentlyContinue | Where-Object { $_.PSChildName -like 'Source OS*' })
    $srcN = 0
    foreach ($s in $srcOs) { try { Remove-Item -LiteralPath $s.PSPath -Recurse -Force -ErrorAction Stop; $srcN++ } catch { } }
    $done.Add('setup_leftover SourceOS removed=' + $srcN + '/' + $srcOs.Count)
    # Setup\Upgrade\PnP is ACL-protected on some systems: if the tree delete was
    # denied, best-effort remove values/children individually so old device
    # instance paths (disk/network serial/model copies) do not remain.
    $pnpKey = 'HKLM:\SYSTEM\Setup\Upgrade\PnP'
    if (Test-Path -LiteralPath $pnpKey) {
        $pnpRemoved = 0; $pnpKept = 0
        try {
            foreach ($vn in @((Get-Item -LiteralPath $pnpKey -ErrorAction Stop).Property | Where-Object { $_ })) {
                try { Remove-ItemProperty -LiteralPath $pnpKey -Name $vn -Force -ErrorAction Stop; $pnpRemoved++ } catch { $pnpKept++ }
            }
        } catch { }
        try {
            foreach ($sk in @(Get-ChildItem -LiteralPath $pnpKey -ErrorAction SilentlyContinue)) {
                try { Remove-Item -LiteralPath $sk.PSPath -Recurse -Force -ErrorAction Stop; $pnpRemoved++ } catch { $pnpKept++ }
            }
        } catch { }
        $done.Add('setup_pnp_values_removed=' + $pnpRemoved + ' remaining=' + $pnpKept)
    }
    if (Test-Path -LiteralPath $GpuLiveMap) {
        if (Test-Path -LiteralPath $HwidJournal) {
            $done.Add('gpu_live_map_removed=skipped_active_journal')
        } else {
            Remove-Item -LiteralPath $GpuLiveMap -Force -ErrorAction SilentlyContinue
            $done.Add('gpu_live_map_removed=' + (-not (Test-Path -LiteralPath $GpuLiveMap)))
        }
    }
    # Targeted network identity copies: DHCP cache, NDI keyword default,
    # DHCPv6 DUID, NetworkList signature gateway MAC/DNS suffix. Idempotent and
    # seed-derived via CfgCtl scrub-net (no-op without an active journal/seed).
    try {
        if ((Test-Path -LiteralPath $Hwidctl) -and (Test-Path -LiteralPath $HwidJournal)) {
            $scrDc = Invoke-NativeCapture { & $Hwidctl scrub-net --quiet }
            $done.Add('network_copies_scrubbed=' + ($scrDc.rc -eq 0) + ' rc=' + $scrDc.rc)
        } else {
            $done.Add('network_copies_scrubbed=skipped_no_active_journal')
        }
    } catch { $done.Add('network_copies_error=' + $_.Exception.Message) }
    # Sync every adapter class key's Ndi\Params\NetworkAddress\default to the
    # active spoofed NetworkAddress, even for adapters not present in netcfg's
    # adapter list (fallback when scrub-net was skipped/unavailable).
    try {
        $netClass = 'HKLM:\SYSTEM\CurrentControlSet\Control\Class\{4D36E972-E325-11CE-BFC1-08002BE10318}'
        $ndiFixed = 0
        foreach ($ck in @(Get-ChildItem -LiteralPath $netClass -ErrorAction SilentlyContinue)) {
            if ($ck.PSChildName -notmatch '^\d{4}$') { continue }
            $na = $null
            try { $na = [string](Get-ItemProperty -LiteralPath $ck.PSPath -Name 'NetworkAddress' -ErrorAction Stop).NetworkAddress } catch { }
            if (-not $na) { continue }
            $paramPath = Join-Path $ck.PSPath 'Ndi\Params\NetworkAddress'
            if (-not (Test-Path -LiteralPath $paramPath)) { continue }
            $cur = ''
            $hadDefault = $false
            try {
                $dp = Get-ItemProperty -LiteralPath $paramPath -Name 'default' -ErrorAction Stop
                $hadDefault = $null -ne $dp.default
                $cur = [string]$dp.default
            } catch { }
            if (-not $hadDefault -or $cur.ToUpper() -ne $na.ToUpper()) {
                try {
                    if ($hadDefault) { Set-ItemProperty -LiteralPath $paramPath -Name 'default' -Value $na -ErrorAction Stop }
                    else { New-ItemProperty -LiteralPath $paramPath -Name 'default' -Value $na -PropertyType String -Force -ErrorAction Stop | Out-Null }
                    $ndiFixed++
                } catch { }
            }
        }
        $done.Add('nic_param_default_synced=' + $ndiFixed)
    } catch { $done.Add('nic_param_default_error=' + $_.Exception.Message) }
    # WER reports, feature-update logs, old probe output copies and our test temp files.
    foreach ($d in @('C:\ProgramData\Microsoft\Windows\WER', 'C:\ProgramData\Microsoft\Windows\WER\ReportArchive', 'C:\ProgramData\Microsoft\Windows\WER\ReportQueue', 'C:\ProgramData\Microsoft\Windows\WER\Temp')) {
        if (Test-Path -LiteralPath $d) { Get-ChildItem -LiteralPath $d -Force -ErrorAction SilentlyContinue | Remove-Item -Recurse -Force -ErrorAction SilentlyContinue }
    }
    Get-ChildItem 'C:\Users' -Directory -ErrorAction SilentlyContinue | ForEach-Object {
        $w = Join-Path $_.FullName 'AppData\Local\Microsoft\Windows\WER'
        if (Test-Path -LiteralPath $w) { Get-ChildItem -LiteralPath $w -Force -ErrorAction SilentlyContinue | Remove-Item -Recurse -Force -ErrorAction SilentlyContinue }
    }
    $done.Add('wer_cleaned=True')
    $up = 0
    foreach ($f in @('C:\Windows\INF\setupapi.upgrade.log', 'C:\Windows\Panther\FolderMoveLog.TXT', 'C:\Windows\Panther\WinSetupMon.log', 'C:\Windows\Panther\Rollback\FolderMoveLog.TXT', 'C:\Windows\Panther\Journals\FolderMoveLog.TXT', 'C:\Windows\Panther\monitor\WinSetupMon.log', 'C:\Windows\Panther\Rollback\EFI\Microsoft\Recovery\BCD')) {
        if (Test-Path -LiteralPath $f) { Remove-Item -LiteralPath $f -Force -ErrorAction SilentlyContinue; if (-not (Test-Path -LiteralPath $f)) { $up++ } }
    }
    foreach ($pat in @('C:\Windows\Panther\APPRAISER_*', 'C:\Windows\Panther\*_APPRAISER_*', 'C:\Windows\Logs\MoSetup\*.log', 'C:\Windows\System32\LogFiles\Scm\SCM.EVM*')) {
        Get-ChildItem -Path $pat -Force -ErrorAction SilentlyContinue | ForEach-Object {
            $full = $_.FullName
            Remove-Item -LiteralPath $full -Force -ErrorAction SilentlyContinue
            if (-not (Test-Path -LiteralPath $full)) { $up++ }
        }
    }
    $done.Add('setup_update_logs_removed=' + $up)
    $uo = 0
    if (Test-Path -LiteralPath 'C:\ProgramData\Microsoft\Windows\CacheData\uefi\out') {
        Get-ChildItem -LiteralPath 'C:\ProgramData\Microsoft\Windows\CacheData\uefi\out' -Force -ErrorAction SilentlyContinue | ForEach-Object {
            Remove-Item -LiteralPath $_.FullName -Recurse -Force -ErrorAction SilentlyContinue; $uo++
        }
    }
    $done.Add('uefi_out_cleared=' + $uo)
    $uefiDiag = 0
    try {
        $espLetter = Mount-Esp
        if ($espLetter) {
            try {
                foreach ($drel in @($EspDirRel, 'EFI\OemCfg', 'EFI\Microsoft\Boot')) {
                    foreach ($f in @('sys.rpt', 'p0.bin', 'p1.bin', 'cl.txt', 'report.txt', 'raw-before.bin', 'raw-after.bin', 'chainload-failed.txt', 'bootres.dat')) {
                        $p = Join-Path ($espLetter + ':\') (Join-Path $drel $f)
                        if (Test-Path -LiteralPath $p) {
                            Remove-Item -LiteralPath $p -Force -ErrorAction SilentlyContinue
                            if (-not (Test-Path -LiteralPath $p)) { $uefiDiag++ }
                        }
                    }
                }
            } finally { Dismount-Esp $espLetter }
        }
    } catch { }
    $done.Add('uefi_diag_removed=' + $uefiDiag)
    $tp = 0
    Get-ChildItem 'C:\Users' -Directory -ErrorAction SilentlyContinue | ForEach-Object {
        $td = Join-Path $_.FullName 'AppData\Local\Temp'
        if (-not (Test-Path -LiteralPath $td)) { return }
        # Windows SDK / WDK installer logs (contain the pre-spoof computer name)
        foreach ($sd in @('windowssdk', 'wdk')) {
            $sp = Join-Path $td $sd
            if (Test-Path -LiteralPath $sp) { Remove-Item -LiteralPath $sp -Recurse -Force -ErrorAction SilentlyContinue; $tp++ }
        }
        Get-ChildItem -LiteralPath $td -Force -ErrorAction SilentlyContinue | Where-Object { $_.Name -match '^(full-|noarp-|failinject-|p2|status-|hwid|smbios|disk-probe|smart-probe|consistency|uefi-audit|fs-leak|leak-audit|chids|audit-|ata-proto|nvme-cmd|find-hdr|find-chid|find-tools|pkg-test|inf-|vm-|make-|dd_setup_.*(winsdksetup|Windows_Driver_Kit))' } | ForEach-Object {
            Remove-Item -LiteralPath $_.FullName -Recurse -Force -ErrorAction SilentlyContinue; $tp++
        }
        # Explorer thumbnail cache DBs (old volume serial / paths; rebuilt automatically)
        $th = Join-Path $_.FullName 'AppData\Local\Microsoft\Windows\Explorer'
        if (Test-Path -LiteralPath $th) {
            Get-ChildItem -LiteralPath $th -Filter 'thumbcache_*.db' -Force -ErrorAction SilentlyContinue | ForEach-Object {
                Remove-Item -LiteralPath $_.FullName -Force -ErrorAction SilentlyContinue; $tp++
            }
        }
    }
    $done.Add('temp_lab_outputs_removed=' + $tp)
    Clear-Artifacts
    $done.Add('own_artifacts_cleared=True')
    return ($done -join [Environment]::NewLine)
}

function Ensure-NetScrubTask {
    # Neutral task name/description; legacy OemCfgNetScrub is removed below and
    # boot scrub still covers TPM EK registry caches via cfgctl scrub-net.
    # on restore/install. Task XML uses a randomized temp name and is deleted.
    $name = 'WindowsCacheMaintenance'
    try {
        if (Get-ScheduledTask -TaskName 'OemCfgNetScrub' -ErrorAction SilentlyContinue) {
            Unregister-ScheduledTask -TaskName 'OemCfgNetScrub' -Confirm:$false -ErrorAction SilentlyContinue
        }
    } catch { }
    $tmp = Join-Path $env:TEMP ('~df' + [IO.Path]::GetRandomFileName() + '.tmp')
    try {
        # Boot triggers at 20s and 60s (the second pass catches TPM/network
        # caches repopulated by delayed post-boot services) + logon + 1-minute
        # fallback + DHCP/network event triggers.
        $sub = '&lt;QueryList&gt;' +
            '&lt;Query Id="0" Path="Microsoft-Windows-Dhcp-Client/Admin"&gt;' +
            '&lt;Select Path="Microsoft-Windows-Dhcp-Client/Admin"&gt;*[System[(EventID=50036 or EventID=50037 or EventID=50038 or EventID=50039 or EventID=50040 or EventID=50041)]]&lt;/Select&gt;' +
            '&lt;/Query&gt;' +
            '&lt;Query Id="1" Path="Microsoft-Windows-NetworkProfile/Operational"&gt;' +
            '&lt;Select Path="Microsoft-Windows-NetworkProfile/Operational"&gt;*[System[(EventID=10000 or EventID=10001 or EventID=4004 or EventID=4002)]]&lt;/Select&gt;' +
            '&lt;/Query&gt;&lt;/QueryList&gt;'
        $xml = @'
<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo><Description>Windows network and device cache maintenance (network + device registry copies + display + TPM registry caches)</Description></RegistrationInfo>
  <Triggers>
    <BootTrigger><Enabled>true</Enabled><Delay>PT20S</Delay></BootTrigger>
    <BootTrigger><Enabled>true</Enabled><Delay>PT60S</Delay></BootTrigger>
    <LogonTrigger><Enabled>true</Enabled></LogonTrigger>
    <TimeTrigger><StartBoundary>2025-01-01T00:00:00</StartBoundary><Enabled>true</Enabled><Repetition><Interval>PT1M</Interval><StopAtDurationEnd>false</StopAtDurationEnd></Repetition></TimeTrigger>
    <EventTrigger><Enabled>true</Enabled><Subscription>__SUBSCRIPTION__</Subscription></EventTrigger>
  </Triggers>
  <Principals><Principal id="Author"><UserId>S-1-5-18</UserId><RunLevel>HighestAvailable</RunLevel></Principal></Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <AllowHardTerminate>true</AllowHardTerminate>
    <StartWhenAvailable>true</StartWhenAvailable>
    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>
    <IdleSettings><StopOnIdleEnd>false</StopOnIdleEnd></IdleSettings>
    <AllowStartOnDemand>true</AllowStartOnDemand>
    <Enabled>true</Enabled>
    <Hidden>true</Hidden>
    <RunOnlyIfIdle>false</RunOnlyIfIdle>
    <WakeToRun>false</WakeToRun>
    <ExecutionTimeLimit>PT5M</ExecutionTimeLimit>
    <Priority>7</Priority>
  </Settings>
  <Actions Context="Author">
    <Exec><Command>__CFGCTL__</Command><Arguments>scrub-net --quiet</Arguments></Exec>
    <Exec><Command>__POWERSHELL__</Command><Arguments>-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File "__NETCFG_SCRIPT__" -Action reapply -NoRestart</Arguments></Exec>
    <Exec><Command>__POWERSHELL__</Command><Arguments>-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File "__EDID_SCRIPT__" -Action reapply -Journal "C:\ProgramData\Microsoft\Windows\CacheData\state3.dat"</Arguments></Exec>
  </Actions>
</Task>
'@
        $psExe = Join-Path $env:WINDIR 'System32\WindowsPowerShell\v1.0\powershell.exe'
        $edidScript = Join-Path $Repo 'sys\displaycfg.ps1'
        $netcfgScript = Join-Path $Repo 'sys\netapply.ps1'
        $xml = $xml.Replace('__SUBSCRIPTION__', $sub).Replace('__CFGCTL__', $Hwidctl).Replace('__POWERSHELL__', $psExe).Replace('__EDID_SCRIPT__', $edidScript).Replace('__NETCFG_SCRIPT__', $netcfgScript)
        Set-Content -LiteralPath $tmp -Value $xml -Encoding Unicode
        $out = & schtasks.exe /Create /TN $name /XML $tmp /F 2>&1 | Out-String
        $rc = $LASTEXITCODE
        Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue
        if ($rc -ne 0) { return $false }
        return [bool](Get-ScheduledTask -TaskName $name -ErrorAction SilentlyContinue)
    } catch {
        Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue
        return $false
    }
}
function Remove-NetScrubTask {
    $ok = $true
    foreach ($name in @('WindowsCacheMaintenance', 'OemCfgNetScrub')) {
        try {
            $t = Get-ScheduledTask -TaskName $name -ErrorAction SilentlyContinue
            if ($t) { Unregister-ScheduledTask -TaskName $name -Confirm:$false -ErrorAction Stop }
        } catch {
            try { & schtasks.exe /Delete /TN $name /F *> $null } catch { }
        }
        if ([bool](Get-ScheduledTask -TaskName $name -ErrorAction SilentlyContinue)) { $ok = $false }
    }
    return $ok
}

function ConvertTo-BcdFields([string[]]$Lines) {
    $fields = New-Object System.Collections.ArrayList
    foreach ($line in @($Lines)) {
        $t = [string]$line
        if ($t.Trim().Length -eq 0) { continue }
        if ($t -match '^[\s\-=]+$') { continue }
        if ($t -match '^\s+(.+?)\s*$' -and $fields.Count -gt 0) {
            $cont = $Matches[1].Trim()
            $vals = @($cont -split '\s+' | Where-Object { $_ })
            $fields[$fields.Count - 1].values += $vals
            $fields[$fields.Count - 1].raw += ' ' + $cont
            continue
        }
        if ($t -match '^\s*(\S+)\s*(.*?)\s*$') {
            $label = $Matches[1]
            $rest = $Matches[2].Trim()
            $vals = @()
            if ($rest) { $vals = @($rest -split '\s+' | Where-Object { $_ }) }
            [void]$fields.Add(@{ label = $label; raw = $t.Trim(); values = $vals })
        }
    }
    return @($fields.ToArray())
}

function Get-BcdGuidValues($field) {
    $rx = '\{[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\}'
    return @([regex]::Matches([string]$field.raw, $rx) | ForEach-Object { $_.Value })
}

function Split-BcdBlocks([string[]]$Lines) {
    $blocks = New-Object System.Collections.ArrayList
    $cur = New-Object System.Collections.ArrayList
    foreach ($line in @($Lines)) {
        $t = [string]$line
        if ($t.Trim().Length -eq 0) {
            if ($cur.Count -gt 0) { [void]$blocks.Add(@($cur.ToArray())); $cur.Clear() }
            continue
        }
        [void]$cur.Add($t)
    }
    if ($cur.Count -gt 0) { [void]$blocks.Add(@($cur.ToArray())) }
    return @($blocks.ToArray())
}

function Get-FwBootState {
    $r = @{
        entryId = ''; entryIds = @(); entryPath = ''; order = @(); oursInOrder = $false; oursFirst = $false
        ok = $false; duplicates = 0; bootSeq = ''; bootSeqIsOurs = $false; staleBootSeq = $false; error = ''
    }
    try {
        $fw = @(& bcdedit.exe /enum firmware 2>$null)
        # bcdedit prints identifier, device, path, description; parse English
        # labels first, then fall back to brace-GUID / EFI-path patterns for
        # localized output.
        $entries = @(); $cur = $null
        foreach ($line in $fw) {
            $t = [string]$line
            if ($t -match '^\s*identifier\s+(\{[^}]+\})') {
                if ($cur) { $entries += $cur }
                $cur = @{ id = $Matches[1]; desc = ''; path = '' }
                continue
            }
            if ($null -eq $cur) { continue }
            if ($t -match '^\s*description\s+(.+?)\s*$') { $cur.desc = $Matches[1].Trim(); continue }
            if ($t -match '^\s*path\s+(.+?)\s*$') { $cur.path = $Matches[1].Trim(); continue }
        }
        if ($cur) { $entries += $cur }
        if ($entries.Count -eq 0) {
            foreach ($blk in @(Split-BcdBlocks $fw)) {
                $bFields = @(ConvertTo-BcdFields $blk)
                $id = ''; $path = ''; $desc = ''
                foreach ($f in $bFields) {
                    $guids = @(Get-BcdGuidValues $f)
                    if (-not $id -and $guids.Count -eq 1 -and $f.label -notmatch '^(displayorder|bootsequence|inherit|default|resumeobject|toolsdisplayorder)$') { $id = $guids[0] }
                    if (-not $path -and ([string]$f.raw -match '(\\EFI\\[^\s]+\.efi)')) { $path = $Matches[1] }
                    if (-not $desc -and ([string]$f.raw -match [regex]::Escape($LegacyUefiEntryDesc))) { $desc = $LegacyUefiEntryDesc }
                }
                if ($id) { $entries += @{ id = $id; desc = $desc; path = $path } }
            }
        }
        $oursAll = @($entries | Where-Object { $_.path -ieq $UefiEntryPath -or $_.path -ieq $LegacyUefiEntryPath -or $_.path -ieq $LegacyBootresEntryPath -or $_.desc -ieq $LegacyUefiEntryDesc })
        $r.entryIds = @($oursAll | ForEach-Object { $_.id } | Sort-Object -Unique)
        $r.duplicates = [Math]::Max(0, $r.entryIds.Count - 1)
        $ours = @($oursAll | Where-Object { $_.path -ieq $UefiEntryPath }) | Select-Object -First 1
        if (-not $ours) { $ours = @($oursAll | Where-Object { $_.path -ieq $LegacyUefiEntryPath }) | Select-Object -First 1 }
        if (-not $ours) { $ours = @($oursAll | Where-Object { $_.path -ieq $LegacyBootresEntryPath }) | Select-Object -First 1 }
        if (-not $ours) { $ours = @($oursAll | Where-Object { $_.desc -ieq $LegacyUefiEntryDesc }) | Select-Object -First 1 }
        if ($ours) { $r.entryId = $ours.id; $r.entryPath = $ours.path }
        $ord = @(& bcdedit.exe /enum '{fwbootmgr}' 2>$null)
        $collect = $false
        foreach ($line in $ord) {
            $t = [string]$line
            if ($t -match '^\s*displayorder\s+(.*)$') { $collect = $true; $rest = $Matches[1].Trim(); if ($rest) { $r.order += @($rest -split '\s+') }; continue }
            if ($collect) {
                if ($t -match '^\s+(\{[0-9a-fA-F\-]+\})') { $r.order += $Matches[1] }
                elseif ($t -match '^\s*$') { continue } else { $collect = $false }
            }
        }
        # Locale-resilient fallback for displayorder/bootsequence fields.
        $fwFields = @(ConvertTo-BcdFields $ord)
        $guidFields = @()
        foreach ($f in $fwFields) {
            if ([string]$f.raw -match '\{fwbootmgr\}') { continue }
            $gv = @(Get-BcdGuidValues $f)
            if ($gv.Count -gt 0) { $guidFields += @{ guids = $gv; raw = [string]$f.raw } }
        }
        if ($r.order.Count -eq 0 -and $guidFields.Count -gt 0) {
            $r.order = @($guidFields[0].guids)
        }
        $bootSeq = ''
        foreach ($line in $ord) {
            $t = [string]$line
            if ($t -match '^\s*(?:bootsequence|only)\s+(\{[^}]+\})') { $bootSeq = $Matches[1]; break }
        }
        if (-not $bootSeq -and $guidFields.Count -ge 2) {
            $bootSeq = $guidFields[$guidFields.Count - 1].guids[0]
        }
        $r.bootSeq = $bootSeq
        if ($bootSeq) { $r.bootSeqIsOurs = ($r.entryIds -contains $bootSeq) }
        if ($bootSeq -and $r.entryId -and ($bootSeq -ne $r.entryId) -and $r.bootSeqIsOurs) { $r.staleBootSeq = $true }
        if ($r.entryId) {
            $r.oursInOrder = ($r.order -contains $r.entryId)
            if ($r.order.Count -gt 0) { $r.oursFirst = ($r.order[0] -eq $r.entryId) }
            # ok requires our loader FIRST in BootOrder with no duplicate/stale
            # entries: it then runs (and patches SMBIOS) at every boot.
            $r.ok = ($r.oursInOrder -and $r.oursFirst -and ($r.entryPath -ieq $UefiEntryPath) -and ($r.duplicates -eq 0))
        }
    } catch { $r.error = $_.Exception.Message }
    return $r
}
function Test-StaleUefiProbeEntry($fw, $smb) {
    if (-not $fw) { return $false }
    $patchActive = ($smb -and $smb.mode -eq 'patch' -and [bool]$smb.seed)
    if ($patchActive) { return $false }
    return [bool]((@($fw.entryIds).Count -gt 0) -or $fw.oursInOrder -or $fw.oursFirst -or $fw.bootSeqIsOurs)
}
function Clear-FwBootEntries($fw) {
    # Remove every firmware entry referencing our ESP path/legacy description,
    # clear any stale bootsequence, and put {bootmgr} first again.
    $removed = 0; $ids = @()
    if ($fw -and $fw.entryIds) { $ids = @($fw.entryIds) }
    & bcdedit.exe /set '{fwbootmgr}' displayorder '{bootmgr}' /addfirst *> $null
    $orderOk = ($LASTEXITCODE -eq 0)
    & bcdedit.exe /deletevalue '{fwbootmgr}' bootsequence *> $null
    $seqCleared = ($LASTEXITCODE -eq 0)
    foreach ($id in $ids) {
        if (-not $id) { continue }
        & bcdedit.exe /delete $id *> $null
        if ($LASTEXITCODE -eq 0) { $removed++ }
    }
    return @{ removed = $removed; total = $ids.Count; order_ok = $orderOk; bootsequence_cleared = $seqCleared }
}

function Get-CurrentSeed {
    $smb = Get-SmbiosConfig
    $cands = @()
    if ($smb -and $smb.mode -eq 'patch' -and $smb.seed) { $cands += [string]$smb.seed }
    $cs = Get-HwidctlSeed; if ($cs) { $cands += $cs }
    $ms = Get-MacSeed; if ($ms) { $cands += $ms }
    $es = Get-EdidSeed; if ($es) { $cands += $es }
    if (-not $cands.Count) { return '' }
    return ($cands | Group-Object | Sort-Object Count -Descending | Select-Object -First 1).Name
}

function Get-TestsigningState {
    $r = @{ testsigning = 'not_set'; nointegritychecks = 'not_set'; dse_enabled = $true; probe = 'bcdedit' }
    try {
        $cur = @(& bcdedit.exe /enum '{current}' 2>$null)
        foreach ($line in $cur) {
            $t = [string]$line
            if ($t -match '^\s*testsigning\s+(\S+)') { $r.testsigning = $Matches[1] }
            elseif ($t -match '^\s*nointegritychecks\s+(\S+)') { $r.nointegritychecks = $Matches[1] }
        }
    } catch { $r.testsigning = 'unknown'; $r.probe = 'unavailable' }
    $tsOn = @('Yes', 'Sim', 'On') -contains $r.testsigning
    $niOn = @('Yes', 'Sim', 'On') -contains $r.nointegritychecks
    $r.dse_enabled = -not ($tsOn -or $niOn)
    return $r
}
function Get-BitLockerPrereqState {
    $r = @{ available = $false; protection = 'unavailable'; volume_status = ''; lock_status = ''; ok = $true; reason = 'unavailable' }
    try {
        $v = Get-BitLockerVolume -MountPoint 'C:' -ErrorAction Stop
        $r.available = $true
        $r.protection = [string]$v.ProtectionStatus
        $r.volume_status = [string]$v.VolumeStatus
        $r.lock_status = [string]$v.LockStatus
        if ($r.lock_status -eq 'Locked') { $r.ok = $false; $r.reason = 'locked' }
        elseif ($r.protection -eq 'On') { $r.ok = $false; $r.reason = 'enabled' }
        else { $r.reason = 'off_or_suspended' }
    } catch { }
    return $r
}
function Get-AvPrereqState {
    $r = @{ defender_available = $false; enabled = $false; realtime = $false; av_products = 0; exclusions = @(); exclusions_ok = $false }
    $r.exclusions = @(Get-SecurityDefenderExclusions)
    $r.exclusions_ok = (Test-SecurityPathExcluded $r.exclusions $Repo) -and (Test-SecurityPathExcluded $r.exclusions 'C:\ProgramData\Microsoft\Windows\CacheData')
    try {
        $mp = Get-MpComputerStatus -ErrorAction Stop
        $r.defender_available = $true
        $r.enabled = [bool]$mp.AntivirusEnabled
        $r.realtime = [bool]$mp.RealTimeProtectionEnabled
    } catch { }
    try {
        $avs = @(Get-CimInstance -Namespace 'root\SecurityCenter2' -ClassName AntiVirusProduct -ErrorAction Stop)
        $r.av_products = @($avs).Count
    } catch { }
    return $r
}

function Invoke-Preflight {
    $L = New-Object System.Collections.Generic.List[string]
    $isAdmin = Test-Admin
    $L.Add('admin=' + $isAdmin)
    $smb = Get-SmbiosConfig
    $L.Add('smbios_config=' + $(if ($smb) { 'mode=' + $smb.mode + ' seed_present=' + [bool]$smb.seed + ' tpm=' + $(if ([string]$smb.tpm) { [string]$smb.tpm } else { 'normal' }) } else { 'missing' }))
    $fw = Get-FwBootState
    $staleProbe = Test-StaleUefiProbeEntry $fw $smb
    $L.Add('fw_boot_entry=' + [bool]$fw.entryId + ' in_order=' + $fw.oursInOrder + ' first=' + $fw.oursFirst +
        ' entries=' + $fw.entryIds.Count + ' duplicates=' + $fw.duplicates + ' path_ok=' + [bool]($fw.entryId -and ($fw.entryPath -ieq $UefiEntryPath)) +
        ' stale_probe_entry=' + $staleProbe + ' stale_bootsequence=' + $fw.staleBootSeq)
    $tsPre = Get-TestsigningState
    $L.Add('testsigning=' + $tsPre.testsigning + ' nointegritychecks=' + $tsPre.nointegritychecks + ' dse_enabled=' + $tsPre.dse_enabled)
    $seeds = @()
    $preMissing = @()
    if ($smb -and $smb.seed -and $smb.mode -eq 'patch') { $seeds += [string]$smb.seed } else { $preMissing += 'smbios' }
    $cs = Get-HwidctlSeed; if ($cs) { $seeds += $cs } else { $preMissing += 'cfgctl' }
    $mu = Get-MacSeed; if ($mu) { $seeds += $mu } elseif (Test-MacLayerExpected) { $preMissing += 'mac' }
    $es = Get-EdidSeed; if ($es) { $seeds += $es } elseif (Test-EdidLayerExpected) { $preMissing += 'edid' }
    $uniq = @($seeds | Sort-Object -Unique)
    $preUnified = ($preMissing.Count -eq 0) -and ($seeds.Count -ge 2) -and ($uniq.Count -eq 1)
    $L.Add('seed_layers=' + $seeds.Count + ' distinct=' + $uniq.Count + ' unified=' + $preUnified + ' missing=' + $(if ($preMissing.Count -gt 0) { $preMissing -join ',' } else { 'none' }))
    $di = Get-DiskDriverInfo
    $L.Add('disk_loader=' + $di.loader + ' disk_payload_embedded=' + $di.payload)
    $L.Add('disk_driver_loaded=' + $di.loaded)
    $blReg = Get-SecurityRegState 'HKLM:\SYSTEM\CurrentControlSet\Control\CI\Config' 'VulnerableDriverBlocklistEnable'
    $blRaw = if ($blReg.existed) { [string]$blReg.value } else { 'unset' }
    $blDisabled = ($blReg.existed -and -not (Test-SecurityRegNonZero $blReg.value))
    $L.Add('blocklist_enable=' + $blRaw + ' blocklist_disabled=' + $blDisabled)
    $hvciKey = 'HKLM:\SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity'
    $dgKey = 'HKLM:\SYSTEM\CurrentControlSet\Control\DeviceGuard'
    $hvciEn = Get-SecurityRegState $hvciKey 'Enabled'
    $hvciLocked = Get-SecurityRegState $hvciKey 'Locked'
    $vbsEn = Get-SecurityRegState $dgKey 'EnableVirtualizationBasedSecurity'
    $effSec = Get-HvciVbsEffectiveState
    $hvciRegOff = ((-not $hvciEn.existed) -or (-not (Test-SecurityRegNonZero $hvciEn.value))) -and
                  ((-not $hvciLocked.existed) -or (-not (Test-SecurityRegNonZero $hvciLocked.value))) -and
                  ((-not $vbsEn.existed) -or (-not (Test-SecurityRegNonZero $vbsEn.value)))
    $hvciEffOff = (-not $effSec.known) -or ((-not $effSec.hvci) -and (-not $effSec.vbs))
    $hvciVbsOk = $hvciRegOff -and $hvciEffOff
    $L.Add('hvci_registry_enable=' + $(if ($hvciEn.existed) { [string]$hvciEn.value } else { 'unset' }) +
        ' hvci_locked=' + $(if ($hvciLocked.existed) { [string]$hvciLocked.value } else { 'unset' }) +
        ' vbs_registry_enable=' + $(if ($vbsEn.existed) { [string]$vbsEn.value } else { 'unset' }) +
        ' effective_known=' + [bool]$effSec.known + ' hvci_running=' + [bool]$effSec.hvci + ' vbs_running=' + [bool]$effSec.vbs +
        ' hvci_vbs_ok=' + $hvciVbsOk)
    $L.Add('security_baseline_present=' + (Test-Path -LiteralPath $SecurityBaseline))
    $ctlPre = Get-HwidctlJournalState
    $macPre = Get-MacJournalState
    $L.Add('cfgctl_journal=' + [bool]($ctlPre.exists -and $ctlPre.parsed) + ' cfgctl_journal_exists=' + $ctlPre.exists +
        ' cfgctl_journal_state=' + $(if (-not $ctlPre.exists) { 'absent' } elseif ($ctlPre.parsed) { 'valid' } else { 'unreadable' }) +
        $(if ($ctlPre.error) { ' cfgctl_journal_error=' + $ctlPre.error } else { '' }))
    $tpmPre = Get-TpmStateInfo
    $L.Add('tpm_present=' + $tpmPre.present + ' tpm_ready=' + $tpmPre.ready + ' tpm_off=' + $tpmPre.off + ' tpm_probe=' + $tpmPre.probe)
    $attPre = Get-AttestationSummary $tpmPre
    $L.Add('attest_secure_boot=' + $attPre.secure_boot + ' attest_tpm2=' + $attPre.tpm2 + ' attest_vbs=' + $attPre.vbs + ' attest_hvci=' + $attPre.hvci + ' attest_iommu=' + $attPre.iommu + ' anti_cheat_requirements_note=EAC/FACEIT/Ricochet/ACE_need_TPM2+SecureBoot;Vanguard/EA_may_need_IOMMU/VBS/HVCI;not_spoofed')
    $L.Add('procctl_present=' + (Test-Path -LiteralPath $ProcCtl))
    $L.Add('procctl_journal=' + (Test-Path -LiteralPath $ProcJournal))
    $L.Add('mac_journal=' + $macPre.valid + ' mac_journal_exists=' + $macPre.exists +
        ' mac_journal_state=' + $(if (-not $macPre.exists) { 'absent' } elseif ($macPre.valid) { 'valid' } elseif ($macPre.empty) { 'empty' } else { 'corrupt' }) +
        $(if ($macPre.error) { ' mac_journal_error=' + $macPre.error } else { '' }))
    $L.Add('edid_journal=' + [bool]((Test-Path -LiteralPath $EdidJournal) -and (Get-EdidSeed)))
    $blPre = Get-BitLockerPrereqState
    $L.Add('bitlocker_c=' + $blPre.protection + ' bitlocker_available=' + $blPre.available + ' volume_status=' + $blPre.volume_status +
        ' lock_status=' + $blPre.lock_status + ' bitlocker_ok=' + $blPre.ok + ' bitlocker_reason=' + $blPre.reason)
    $sbKnown = $false; $sbVal = $false
    try { $sbVal = [bool](Confirm-SecureBootUEFI -ErrorAction Stop); $sbKnown = $true; $L.Add('secure_boot=' + $sbVal) } catch { $L.Add('secure_boot=unknown') }
    $avPre = Get-AvPrereqState
    $L.Add('av_products=' + $avPre.av_products + ' defender_available=' + $avPre.defender_available +
        ' defender_enabled=' + $avPre.enabled + ' defender_realtime=' + $avPre.realtime +
        ' av_exclusions_ok=' + $avPre.exclusions_ok)
    $verPre = Get-VersionState
    $L.Add('version_app=' + $verPre.app + ' version_repo=' + $(if ($verPre.repo_present) { $verPre.repo_version } else { 'missing' }) +
        ' version_data=' + $(if ($verPre.data_present) { $verPre.data_version } else { 'missing' }) +
        ' version_mixed=' + [bool]$verPre.mixed + ' version_stamps_missing=' + (($verPre.missing | Measure-Object).Count -gt 0))
    $pending = $false
    if (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') { $pending = $true }
    if (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired') { $pending = $true }
    $L.Add('pending_reboot=' + $pending)
    $hasDiskLoader = Test-Path -LiteralPath $DiskLoader
    $prereqFailures = @(); $prereqWarnings = @()
    if (-not $isAdmin) { $prereqFailures += 'not_admin' }
    if ($sbKnown -and $sbVal) { $prereqFailures += 'secure_boot_enabled' }
    if (-not $sbKnown) { $prereqWarnings += 'secure_boot_unknown' }
    if (-not $tsPre.dse_enabled) { $prereqFailures += 'testsigning_or_integrity_off' }
    if ($tsPre.testsigning -eq 'unknown') { $prereqWarnings += 'testsigning_unknown' }
    if (-not $blPre.ok) { $prereqFailures += ('bitlocker_' + $blPre.reason) }
    if (-not $blPre.available) { $prereqWarnings += 'bitlocker_unknown' }
    if (-not $hvciVbsOk) { $prereqFailures += 'hvci_vbs_enabled' }
    if (-not $effSec.known) { $prereqWarnings += 'hvci_vbs_effective_unknown' }
    if ($hasDiskLoader) {
        if ($blReg.existed -and (Test-SecurityRegNonZero $blReg.value)) { $prereqFailures += 'vulnerable_driver_blocklist_enabled' }
        if (-not $blReg.existed) { $prereqWarnings += 'vulnerable_driver_blocklist_unset' }
    }
    if (-not $tpmPre.off) { $prereqWarnings += 'tpm_enabled_residual' }
    if ($staleProbe) { $prereqWarnings += 'stale_uefi_probe_entry' }
    if ($fw.duplicates -gt 0) { $prereqFailures += 'uefi_duplicate_entries' }
    if ($avPre.defender_available -and -not $avPre.exclusions_ok) { $prereqWarnings += 'defender_exclusions_missing' }
    if ($verPre.mixed) { $prereqFailures += 'mixed_version' }
    if (($verPre.missing | Measure-Object).Count -gt 0) { $prereqWarnings += 'version_stamps_missing' }
    $prereqFailures = @($prereqFailures | Sort-Object -Unique)
    $prereqWarnings = @($prereqWarnings | Sort-Object -Unique)
    $L.Add('prereq_failures=' + $(if ($prereqFailures.Count -gt 0) { $prereqFailures -join ',' } else { 'none' }))
    $L.Add('prereq_warnings=' + $(if ($prereqWarnings.Count -gt 0) { $prereqWarnings -join ',' } else { 'none' }))
    $L.Add('prereq_ready=' + ($prereqFailures.Count -eq 0))
    $posture = Get-SecurityPostureState
    foreach ($pl in @(Format-PostureReport $posture)) { $L.Add($pl) }
    $bg = Test-BootReadiness
    $L.Add('boot_ready=' + $bg.ok + ' failures=' + ($bg.failures -join ','))
    return ($L -join [Environment]::NewLine)
}

function Invoke-Repair {
    if (-not (Test-Admin)) { throw 'Administrator rights are required.' }
    $L = New-Object System.Collections.Generic.List[string]
    $needReboot = $false
    $smb = Get-SmbiosConfig
    $ctlState = Get-HwidctlJournalState
    $macState = Get-MacJournalState
    $cs = if ($ctlState.parsed) { [string]$ctlState.seed } else { '' }
    $ms = if ($macState.valid) { [string]$macState.seed } else { '' }
    $eds = Get-EdidSeed
    $expected = Get-CurrentSeed
    $fw = Get-FwBootState
    $staleProbe = Test-StaleUefiProbeEntry $fw $smb
    $stage = Join-Path $Repo 'sys\uefi\stage.ps1'
    $repairTpm = if ($smb) { [string]$smb.tpm } else { '' }
    if ($repairTpm -ne 'hide') { $repairTpm = '' }
    if ($macState.exists -and -not $macState.valid) {
        $staleKind = if ($macState.empty) { 'empty' } else { 'corrupt' }
        $L.Add('[mac] stale ' + $staleKind + ' journal ignored (error=' + $macState.error + '); removing stale file')
        Remove-Item -LiteralPath $MacJournal -Force -ErrorAction SilentlyContinue
    }
    if (-not $expected) {
        if ($staleProbe) {
            $cl = Clear-FwBootEntries $fw
            $L.Add('[smbios] stale probe/firmware entry/order cleaned entries_removed=' + $cl.removed + '/' + $cl.total +
                ' order_reset=' + $cl.order_ok + ' bootsequence_cleared=' + $cl.bootsequence_cleared)
            $L.Add('reboot_required=True')
            return ($L -join [Environment]::NewLine)
        }
        throw 'no seed found in any layer (SMBIOS config, cfgctl, MAC journal)'
    }
    $L.Add('expected_seed_fp=' + (Get-SeedFingerprint $expected))
    $verRep = Get-VersionState
    if ($verRep.mixed) {
        $L.Add('[version] mixed=True app=' + $verRep.app + ' components=' + ($verRep.mismatch -join ',') + ' action=reinstall_required')
    }
    if (-not $fw.ok) {
        if (Test-Path -LiteralPath $stage) {
            $repairStageArg = '-NoProfile -ExecutionPolicy Bypass -File "' + $stage + '" -Mode patch -SeedStdin -NoReport'
            if ($repairTpm -eq 'hide') { $repairStageArg += ' -Tpm hide' }
            $sr = Invoke-ProcessCaptureStdin 'powershell.exe' $repairStageArg $expected
            $src = $sr.rc
            $L.Add('[smbios] boot entry/order repaired via stage-uefi (rc=' + $src + ')' + $(if ($repairTpm -eq 'hide') { ' tpm=hide preserved' } else { '' }))
            if ($src -ne 0) {
                throw ('stage-uefi failed during repair rc=' + $src + ': ' + (($sr.text -split "`r?`n" | Where-Object { $_.Trim() } | Select-Object -Last 3) -join ' '))
            }
            $needReboot = $true
        } else { $L.Add('[smbios] boot entry/order wrong and stage script missing') }
    } else {
        if ($smb -and $smb.mode -eq 'patch' -and [string]$smb.seed -eq $expected) { $L.Add('[smbios] ok (mode=patch, seed matches, boot entry ' + $(if ($fw.oursFirst) { 'first' } else { 'in order' }) + ')') }
        else {
            Set-SmbiosConfig -newMode 'patch' -newSeed $expected -newTpm $repairTpm
            $L.Add('[smbios] ESP config rewritten to mode=patch with expected seed' + $(if ($repairTpm -eq 'hide') { ' tpm=hide preserved' } else { '' }))
            $needReboot = $true
        }
    }
    Set-ByovdEnvironment $L
    if (Test-Path -LiteralPath $DiskLoader) {
        $di = Get-DiskDriverInfo
        if (-not $di.loaded -or $di.seed -ne $expected) {
            $null = Invoke-UnloadDiskDriver -RemoveService
            try {
                $null = Invoke-LoadDiskDriver -seedText $expected
                $L.Add('[runtime-filter] runtime filter loaded with expected seed')
            } catch { $L.Add('[runtime-filter] load failed: ' + $_.Exception.Message) }
        } else { $L.Add('[runtime-filter] ok (runtime filter loaded, seed matches)') }
    }
    if (Remove-LegacyDiskFilter) { $L.Add('[legacy-filter] removed=True') }
    try {
        $tsRep = Get-TestsigningState
        if (-not $tsRep.dse_enabled) {
            & bcdedit.exe /set testsigning off *> $null
            & bcdedit.exe /deletevalue nointegritychecks *> $null
            $L.Add('[test-signing] testsigning=' + $tsRep.testsigning + ' / nointegritychecks=' + $tsRep.nointegritychecks + ' -> disabled (normal DSE; takes effect after restart)')
            $needReboot = $true
        } else { $L.Add('[test-signing] testsigning=' + $tsRep.testsigning) }
    } catch { $L.Add('[test-signing] check failed: ' + $_.Exception.Message) }
    $repairApply = @('apply', '--seed-stdin')
    if ($SppIdentifiers) { $repairApply += '--spp-identifiers' }
    if ($ProductKeys) { $repairApply += '--product-keys' }
    if ($SppTokens) { $repairApply += '--spp-tokens' }
    if ($SkipMsa) { $repairApply += '--skip-msa' }
    if ($MachineSid) { $repairApply += '--machine-sid' }
    if (Test-Path -LiteralPath $HwidJournal) {
        if (-not (Test-Path -LiteralPath $Hwidctl)) { throw ('cfgctl.exe missing; cannot restore/repair journal at ' + $HwidJournal) }
        $restoreArgs = @('restore')
        $rr = Invoke-NativeCapture { & $Hwidctl @restoreArgs }
        $rTail = (($rr.text -split "`r?`n" | Where-Object { $_.Trim() } | Select-Object -Last 2) -join ' ')
        $L.Add('[cfgctl restore] rc=' + $rr.rc + ' ' + $rTail)
        if ($rr.rc -ne 0) {
            throw ('cfgctl restore failed during repair (journal kept, rc=' + $rr.rc + '): ' + $rTail)
        }
        $ra = Invoke-ProcessCaptureStdin $Hwidctl ($repairApply -join ' ') $expected
        $aTail = (($ra.text -split "`r?`n" | Where-Object { $_.Trim() } | Select-Object -Last 2) -join ' ')
        $L.Add('[cfgctl] refreshed with expected seed (rc=' + $ra.rc + ') ' + $aTail)
        if ($ra.rc -ne 0) {
            throw ('cfgctl apply failed during repair (rc=' + $ra.rc + '): ' + $aTail)
        }
    } else {
        $ra = Invoke-ProcessCaptureStdin $Hwidctl ($repairApply -join ' ') $expected
        $aTail = (($ra.text -split "`r?`n" | Where-Object { $_.Trim() } | Select-Object -Last 2) -join ' ')
        $L.Add('[cfgctl] journal missing -> applied expected seed (rc=' + $ra.rc + ') ' + $aTail)
        if ($ra.rc -ne 0) {
            throw ('cfgctl apply failed during repair (rc=' + $ra.rc + '): ' + $aTail)
        }
    }
    $present = @(Get-SpoofAdapterNames | Where-Object { Get-NetAdapter -Name $_ -ErrorAction SilentlyContinue })
    if ((Test-Path -LiteralPath $MacSpoof) -and $present.Count -gt 0) {
        if ($ms -eq $expected) { $L.Add('[mac] ok (journal seed matches)') }
        else {
            $rcArg = '-NoProfile -ExecutionPolicy Bypass -File "' + $MacSpoof + '" -Action apply -SeedStdin -Adapter "' + ($present -join ',') + '" -NoRestart'
            $mr = Invoke-ProcessCaptureStdin 'powershell.exe' $rcArg $expected
            $L.Add('[mac] applied expected seed rc=' + $mr.rc + ': ' + ((($mr.text -split "`r?`n" | Where-Object { $_ -match '^adapter=' }) -join ' | ')))
            if ($mr.rc -ne 0) { throw ('mac-spoof apply failed during repair rc=' + $mr.rc) }
        }
    } else { $L.Add('[mac] adapters not present on this machine; skipped') }
    if (Test-Path -LiteralPath $EdidScript) {
        if ($eds -eq $expected) {
            # v4.5.12: re-run idempotent apply to refresh the monitor Enum\DISPLAY
            # value/orphan scrub if PnP re-enumerated or recreated original strings.
            $reArg = '-NoProfile -ExecutionPolicy Bypass -File "' + $EdidScript + '" -Action apply -SeedStdin -Journal "' + $EdidJournal + '"'
            $er = Invoke-ProcessCaptureStdin 'powershell.exe' $reArg $expected
            $pnp = ((($er.text -split "`r?`n") | Where-Object { $_ -match '^(pnp_scrub:|pnp_prior_restored:)' } | ForEach-Object { $_.Trim() }) -join ' | ')
            $L.Add('[edid] ok (journal seed matches) rc=' + $er.rc + $(if ($pnp) { '; ' + $pnp } else { '' }))
            if ($er.rc -ne 0) { throw ('edid apply failed during repair rc=' + $er.rc) }
        }
        else {
            $reArg = '-NoProfile -ExecutionPolicy Bypass -File "' + $EdidScript + '" -Action apply -SeedStdin -Journal "' + $EdidJournal + '"'
            $er = Invoke-ProcessCaptureStdin 'powershell.exe' $reArg $expected
            $L.Add('[edid] applied expected seed rc=' + $er.rc + ': ' + ((($er.text -split "`r?`n") | Where-Object { $_ -match '^(applied:|monitors=|override_written|pnp_)' } | ForEach-Object { $_.Trim() }) -join ' | '))
            if ($er.rc -ne 0) { throw ('edid apply failed during repair rc=' + $er.rc) }
            if ($er.text -match 'override_written=True') { $needReboot = $true }
        }
    }
    $scrubTask = Ensure-NetScrubTask
    $L.Add('[net-scrub] task registered=' + $scrubTask)
    if ($scrubTask) {
        $scr = Invoke-NativeCapture { & $Hwidctl scrub-net --quiet }
        $L.Add('[cfgctl scrub-net] rc=' + $scr.rc)
    }
    $st = Get-StatusReport
    $L.Add('unified_after=' + [bool]($st -match 'unified  : YES'))
    $L.Add('reboot_required=' + $needReboot)
    Clear-Artifacts
    return ($L -join [Environment]::NewLine)
}

function Protect-SeedText([string]$text, [string]$entropyText = 'win-state-backup-v2') {
    Add-Type -AssemblyName System.Security -ErrorAction SilentlyContinue
    $bytes = [Text.Encoding]::UTF8.GetBytes($text)
    $entropy = [Text.Encoding]::UTF8.GetBytes($entropyText)
    $enc = [System.Security.Cryptography.ProtectedData]::Protect($bytes, $entropy, [System.Security.Cryptography.DataProtectionScope]::CurrentUser)
    return [Convert]::ToBase64String($enc)
}
function Unprotect-SeedText([string]$b64, [string]$entropyText = 'win-state-backup-v2') {
    Add-Type -AssemblyName System.Security -ErrorAction SilentlyContinue
    $enc = [Convert]::FromBase64String($b64)
    $entropy = [Text.Encoding]::UTF8.GetBytes($entropyText)
    $bytes = [System.Security.Cryptography.ProtectedData]::Unprotect($enc, $entropy, [System.Security.Cryptography.DataProtectionScope]::CurrentUser)
    return [Text.Encoding]::UTF8.GetString($bytes)
}
function Invoke-BackupSeed([string]$OutPath) {
    if (-not $OutPath) { throw 'backup-seed requires -Path <file>' }
    $seed = Get-CurrentSeed
    if (-not $seed) { throw 'no active seed found to back up' }
    $obj = [ordered]@{ format = 'win-state-backup-v2'; seed = $seed; seed_fp = (Get-SeedFingerprint $seed); exportedAt = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ') }
    $blob = Protect-SeedText ($obj | ConvertTo-Json -Compress)
    $dir = Split-Path -Parent $OutPath
    if ($dir -and -not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Force -Path $dir | Out-Null }
    $tmp = $OutPath + '.tmp'
    [IO.File]::WriteAllText($tmp, (@('WIN-STATE-BACKUP-V2', $blob) -join "`r`n") + "`r`n", [Text.Encoding]::ASCII)
    Move-Item -LiteralPath $tmp -Destination $OutPath -Force
    return ('seed_backup_written=True protection=dpapi-current-user bytes=' + (Get-Item -LiteralPath $OutPath).Length + ' seed_fp=' + (Get-SeedFingerprint $seed))
}
function Invoke-RestoreSeed([string]$InPath, [switch]$NoRebootFlag) {
    if (-not $InPath -or -not (Test-Path -LiteralPath $InPath)) { throw 'restore-seed requires an existing -Path file' }
    $lines = @(Get-Content -LiteralPath $InPath | Where-Object { $_ -and $_.Trim() })
    if ($lines.Count -lt 2 -or @('WIN-STATE-BACKUP-V2', 'OEMCFG-SEED-V1', 'HWIDLAB-SEED-V1') -notcontains $lines[0].Trim()) { throw 'not a valid seed backup file' }
    $hdr = $lines[0].Trim()
    $ent = if ($hdr -eq 'WIN-STATE-BACKUP-V2') { 'win-state-backup-v2' } else { 'hwidlab-seed-v1' }
    $obj = (Unprotect-SeedText $lines[1].Trim() $ent) | ConvertFrom-Json
    $seed = [string]$obj.seed
    if (-not $seed) { throw 'seed backup has no seed value' }
    if (-not (Test-ValidSeed $seed)) {
        throw 'seed backup has an invalid seed (expected 1-63 printable ASCII characters)'
    }
    if ($obj.PSObject.Properties.Name -contains 'seed_fp' -and $obj.seed_fp) {
        if ([string]$obj.seed_fp -ne (Get-SeedFingerprint $seed)) { throw 'seed backup fingerprint mismatch' }
    }
    return (Invoke-NewIdentity -newSeed $seed -NoRebootFlag:$NoRebootFlag)
}
function Get-StatusJson {
    $text = Get-StatusReport
    $smb = Get-SmbiosConfig
    $state = (($text -split "`r?`n" | Where-Object { $_ -match '^STATE:' } | Select-Object -First 1) + '')
    $missingLine = (($text -split "`r?`n" | Where-Object { $_ -match '^missing  : ' } | Select-Object -First 1) + '')
    $missing = ($missingLine -replace '^missing\s*:\s*', '').Trim()
    $procInfo = Get-ProcCtlInfo
    $permInfo = Get-NetPermanentResidualInfo
    $ctlSt = Get-HwidctlJournalState
    $macSt = Get-MacJournalState
    $fwSt = Get-FwBootState
    $verSt = Get-VersionState
    $postSt = Get-SecurityPostureState
    $staleProbe = Test-StaleUefiProbeEntry $fwSt $smb
    $macStateName = if (-not $macSt.exists) { 'absent' } elseif ($macSt.valid) { 'valid' } elseif ($macSt.empty) { 'empty' } else { 'corrupt' }
    $ctlStateName = if (-not $ctlSt.exists) { 'absent' } elseif ($ctlSt.parsed) { 'valid' } else { 'unreadable' }
    $netLive = Get-NetLiveRuntimeInfo
    $obj = [ordered]@{
        format = 'win-state-status-v2'
        timestamp = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
        seed_fp = (Get-SeedFingerprint (Get-CurrentSeed))
        unified = [bool]($text -match 'unified  : YES')
        state = $state.Trim()
        missing = $missing
        smbios = @{ mode = $(if ($smb) { $smb.mode } else { '' }); seed_present = [bool]($smb -and $smb.seed); seed_fp = (Get-SeedFingerprint $(if ($smb) { [string]$smb.seed } else { '' })); tpm = $(if ($smb) { [string]$smb.tpm } else { '' }) }
        attest = (Get-AttestationSummary (Get-TpmStateInfo))
        disk = @{ loaded = (Get-DiskDriverInfo).loaded; seed_fp = (Get-SeedFingerprint (Get-DiskSeed)); loader_present = (Test-Path -LiteralPath $DiskLoader) }
        cfgctl = @{ journal = [bool]($ctlSt.exists -and $ctlSt.parsed); journal_exists = $ctlSt.exists; journal_state = $ctlStateName; journal_error = $ctlSt.error; records = $ctlSt.records; seed_fp = (Get-SeedFingerprint $(if ($ctlSt.parsed) { [string]$ctlSt.seed } else { '' })) }
        procctl = @{ present = (Test-Path -LiteralPath $ProcCtl); journal = $procInfo.exists; records = $procInfo.records; error = $procInfo.error }
        mac = @{ journal = [bool]$macSt.valid; journal_exists = $macSt.exists; journal_state = $macStateName; journal_error = $macSt.error; entries = @($macSt.entries).Count; seed_fp = (Get-SeedFingerprint $(if ($macSt.valid) { [string]$macSt.seed } else { '' })); permanent_differs = $permInfo.differing; permanent_present = $permInfo.present; permanent_matches_spoof = $permInfo.matches_spoof; permanent_writable = $false; adapters = $permInfo.total; permanent_residual = 'hardware_ndis_miniport_cache'; net_live_plan_present = $netLive.plan_present }
        net_live = @{ active = $netLive.active; plan_present = $netLive.plan_present; plan_entries = $netLive.plan_entries; sites = $netLive.sites; mac_sites = $netLive.mac_sites; bt_sites = $netLive.bt_sites; guid_sites = $netLive.guid_sites; pnp_sites = $netLive.pnp_sites; failed = $netLive.failed }
        edid = @{ journal = (Test-Path -LiteralPath $EdidJournal); seed_fp = (Get-SeedFingerprint (Get-EdidSeed)) }
        uefi = @{ entry_present = [bool]$fwSt.entryId; entry_path_ok = [bool]($fwSt.entryId -and ($fwSt.entryPath -ieq $UefiEntryPath)); in_order = $fwSt.oursInOrder; first = $fwSt.oursFirst; entries = $fwSt.entryIds.Count; duplicates = $fwSt.duplicates; bootsequence_armed = $fwSt.bootSeqIsOurs; stale_bootsequence = $fwSt.staleBootSeq; stale_probe_entry = $staleProbe }
        version = @{ app = $verSt.app; repo = $verSt.repo_version; repo_present = $verSt.repo_present; data = $verSt.data_version; data_present = $verSt.data_present; mixed = $verSt.mixed; mismatch = @($verSt.mismatch) }
        posture = @{ secure_boot = $postSt.secure_boot; secure_boot_known = $postSt.secure_boot_known; tpm2_ready = $postSt.tpm_ready; tpm_off = $postSt.tpm_off; testsigning = $postSt.testsigning; nointegritychecks = $postSt.nointegritychecks; dse_enabled = $postSt.dse_enabled; hvci_running = $postSt.hvci_running; vbs_running = $postSt.vbs_running; vbs_status = $postSt.vbs_status; blocklist = $postSt.blocklist; blocklist_disabled = $postSt.blocklist_disabled; dma_protection_capability = $postSt.dma_protection_capability; kernel_dma_protection = $postSt.kernel_dma_protection; ci_policy_enforcement = $postSt.ci_policy_enforcement; virtualization_level = $postSt.vbs_status; memory_encryption_msr = $postSt.memory_encryption_msr; ac_compatible = $postSt.ac_compatible; warnings = @($postSt.warnings) }
        security = @{ baseline_present = (Test-Path -LiteralPath $SecurityBaseline); blocklist_enable = [string](Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\CI\Config' -Name VulnerableDriverBlocklistEnable -ErrorAction SilentlyContinue).VulnerableDriverBlocklistEnable; hvci_registry_enable = [string](Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity' -Name Enabled -ErrorAction SilentlyContinue).Enabled }
        verify = (Get-LastVerifySummary)
        leak_audit = (Get-LeakAuditSummary)
        report = $text
    }
    return ($obj | ConvertTo-Json -Depth 5)
}

function Invoke-Verify {
    $check = Join-Path $Repo 'sys\diag.ps1'
    if (-not (Test-Path -LiteralPath $check)) { throw ('diagnostics script not found: ' + $check) }
    $out = & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $check 2>&1 | Out-String
    $rc = $LASTEXITCODE
    $script:VerifyExitCode = $rc
    $lines = @($out -split "`r?`n")
    $summary = @($lines | Where-Object { $_ -match '^SUMMARY ' } | Select-Object -Last 1)
    $fails = @($lines | Where-Object { $_ -match '^FAIL ' })
    $permResidual = @($lines | Where-Object { $_ -match '^INFO nic\.permanent_differs=1\b' }).Count
    $origResidual = @($lines | Where-Object { $_ -match '^INFO original_residual=' }).Count
    $verLine = @($lines | Where-Object { $_ -match '^INFO version\.' } | Select-Object -Last 1)
    $cacheLine = 'pass_fail=' + $(if ($summary.Count) { (([string]$summary[0]) -replace '^SUMMARY ', '') } else { 'unknown' }) + ' exit=' + $rc + ' residual=' + $origResidual + ' permanent_mac_residual=' + $permResidual + ' at=' + (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
    try { Set-Content -LiteralPath 'C:\ProgramData\Microsoft\Windows\CacheData\verify.cache' -Value $cacheLine -Encoding ASCII } catch { }
    if ($Json) {
        $obj = [ordered]@{
            format = 'win-state-verify-v2'
            timestamp = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
            exit_code = $rc
            ok = ($rc -eq 0)
            summary = $(if ($summary.Count) { [string]$summary[0] } else { '' })
            fail_count = $fails.Count
            failures = $fails
            residual = @{ permanent_mac = $permResidual; permanent_mac_source = 'hardware_ndis_miniport_cache'; permanent_mac_writable = $false; registry_copies = 'scrubbed_by_netcfg'; original_baseline = $origResidual; version = $(if ($verLine.Count) { [string]$verLine[0] } else { '' }) }
            output = $out
        }
        return ($obj | ConvertTo-Json -Depth 5)
    }
    return $out
}

function Invoke-FullAudit {
    # Read-only comprehensive audit (sys\full-audit.ps1 in installed runtime;
    # lab\full-audit.ps1 in a source checkout): PASS/FAIL/INFO with
    # hashes/counts only, mapped in docs\audit-coverage-matrix.md.
    $auditScript = Join-Path $Repo 'sys\full-audit.ps1'
    if (-not (Test-Path -LiteralPath $auditScript)) {
        $auditScript = Join-Path $Repo 'lab\full-audit.ps1'
    }
    if (-not (Test-Path -LiteralPath $auditScript)) {
        $auditScript = Join-Path $PSScriptRoot '..\..\lab\full-audit.ps1'
    }
    if (-not (Test-Path -LiteralPath $auditScript)) { throw ('full-audit.ps1 not found: ' + $auditScript) }
    $prev = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $out = & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $auditScript 2>&1 | Out-String
        $rc = $LASTEXITCODE
    } finally {
        $ErrorActionPreference = $prev
    }
    $script:FullAuditExitCode = $rc
    return $out
}

function Invoke-Audit {
    $lines = New-Object System.Collections.Generic.List[string]
    # Footprint audit runs first and needs no identifier needles; no raw values printed.
    $fpScript = Join-Path $Repo 'sys\footprint.ps1'
    if (-not (Test-Path -LiteralPath $fpScript)) { $fpScript = Join-Path $Repo 'sys\footprint-audit.ps1' }
    if (Test-Path -LiteralPath $fpScript) {
        $out = & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $fpScript -Report 'C:\ProgramData\Microsoft\Windows\CacheData\footprint.rpt' 2>&1 | Out-String
        foreach ($ln in ($out -split "`r?`n")) {
            if ($ln -match '^(PASS|FAIL|INFO|SUMMARY) ') { $lines.Add('footprint.' + $ln.Trim()) }
        }
    } else { $lines.Add('footprint.script_missing=True') }
    $needles = 'C:\ProgramData\Microsoft\Windows\CacheData\needles.dat'
    if (-not (Test-Path -LiteralPath $needles)) {
        $lines.Add('needles_missing=True (expected C:\ProgramData\Microsoft\Windows\CacheData\needles.dat)')
        return ($lines -join [Environment]::NewLine)
    }
    $regScript = Join-Path $Repo 'sys\audit-r.ps1'
    $fsScript = Join-Path $Repo 'sys\audit-f.ps1'
    if (Test-Path -LiteralPath $regScript) {
        $out = & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $regScript -Needles $needles -Report 'C:\ProgramData\Microsoft\Windows\CacheData\audit-r.dat' 2>&1 | Out-String
        foreach ($ln in ($out -split "`r?`n")) { if ($ln -match '^(audit_seconds|total_hits|needles|keys_scanned|values_scanned|labels_hit)=') { $lines.Add('registry.' + $ln.Trim()) } }
    } else { $lines.Add('registry.script_missing=True') }
    if (Test-Path -LiteralPath $fsScript) {
        $out = & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $fsScript -Needles $needles -Report 'C:\ProgramData\Microsoft\Windows\CacheData\audit-f.dat' 2>&1 | Out-String
        foreach ($ln in ($out -split "`r?`n")) { if ($ln -match '^(fs_audit_seconds|total_hits|files_scanned|bytes_scanned|needles)=') { $lines.Add('filesystem.' + $ln.Trim()) } }
    } else { $lines.Add('filesystem.script_missing=True') }
    return ($lines -join [Environment]::NewLine)
}

$ProfileDir = 'C:\ProgramData\Microsoft\Windows\CacheData\profiles'
function Get-ProfilePath([string]$ProfileName) {
    if (-not $ProfileName -or $ProfileName -notmatch '^[A-Za-z0-9][A-Za-z0-9._-]{0,39}$') { throw 'profile name must match [A-Za-z0-9][A-Za-z0-9._-]{0,39}' }
    $newPath = Join-Path $ProfileDir ($ProfileName + '.dat')
    $legacyPath = Join-Path $ProfileDir ($ProfileName + '.seed')
    if ((Test-Path -LiteralPath $newPath) -or -not (Test-Path -LiteralPath $legacyPath)) { return $newPath }
    return $legacyPath
}
function Protect-WithEntropy([string]$text, [string]$entropyText) {
    Add-Type -AssemblyName System.Security -ErrorAction SilentlyContinue
    $bytes = [Text.Encoding]::UTF8.GetBytes($text)
    $ent = [Text.Encoding]::UTF8.GetBytes($entropyText)
    $enc = [System.Security.Cryptography.ProtectedData]::Protect($bytes, $ent, [System.Security.Cryptography.DataProtectionScope]::CurrentUser)
    return [Convert]::ToBase64String($enc)
}
function Unprotect-WithEntropy([string]$b64, [string]$entropyText) {
    Add-Type -AssemblyName System.Security -ErrorAction SilentlyContinue
    $enc = [Convert]::FromBase64String($b64)
    $ent = [Text.Encoding]::UTF8.GetBytes($entropyText)
    $bytes = [System.Security.Cryptography.ProtectedData]::Unprotect($enc, $ent, [System.Security.Cryptography.DataProtectionScope]::CurrentUser)
    return [Text.Encoding]::UTF8.GetString($bytes)
}
function Invoke-ProfileSave([string]$ProfileName) {
    $path = Get-ProfilePath $ProfileName
    $seed = Get-CurrentSeed
    if (-not $seed) { throw 'no active seed found to save' }
    if (-not (Test-Path -LiteralPath $ProfileDir)) { New-Item -ItemType Directory -Force -Path $ProfileDir | Out-Null }
    $obj = [ordered]@{ format = 'win-state-profile-v2'; name = $ProfileName; seed = $seed; seed_fp = (Get-SeedFingerprint $seed); savedAt = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ') }
    $blob = Protect-WithEntropy ($obj | ConvertTo-Json -Compress) 'win-state-profile-v2'
    $newPath = if ($path.EndsWith('.seed')) { Join-Path $ProfileDir ($ProfileName + '.dat') } else { $path }
    [IO.File]::WriteAllText($newPath, (@('WIN-STATE-PROFILE-V2', $blob) -join "`r`n") + "`r`n", [Text.Encoding]::ASCII)
    if ($path -ne $newPath -and (Test-Path -LiteralPath $path)) { Remove-Item -LiteralPath $path -Force -ErrorAction SilentlyContinue }
    return ('profile_saved=True name=' + $ProfileName + ' bytes=' + (Get-Item -LiteralPath $newPath).Length + ' protection=dpapi-current-user')
}
function Read-ProfileSeed([string]$ProfileName) {
    $path = Get-ProfilePath $ProfileName
    if (-not (Test-Path -LiteralPath $path)) { throw ('profile not found: ' + $ProfileName) }
    $lines = @(Get-Content -LiteralPath $path | Where-Object { $_ -and $_.Trim() })
    if ($lines.Count -lt 2 -or @('WIN-STATE-PROFILE-V2', 'OEMCFG-PROFILE-V1', 'HWIDLAB-PROFILE-V1') -notcontains $lines[0].Trim()) { throw 'not a valid profile file' }
    $ent = if ($lines[0].Trim() -eq 'WIN-STATE-PROFILE-V2') { 'win-state-profile-v2' } else { 'hwidlab-profile-v1' }
    $obj = ((Unprotect-WithEntropy $lines[1].Trim() $ent) | ConvertFrom-Json)
    if ($obj.PSObject.Properties.Name -contains 'seed_fp' -and $obj.seed_fp -and ([string]$obj.seed_fp -ne (Get-SeedFingerprint ([string]$obj.seed)))) { throw 'profile seed fingerprint mismatch' }
    return $obj
}
function Invoke-ProfileList {
    if (-not (Test-Path -LiteralPath $ProfileDir)) { return 'profiles=none' }
    $cur = Get-CurrentSeed
    $lines = New-Object System.Collections.Generic.List[string]
    $n = 0
    Get-ChildItem -LiteralPath $ProfileDir -ErrorAction SilentlyContinue | Where-Object { $_.Name -match '\.(dat|seed)$' } | Sort-Object Name | ForEach-Object {
        $nm = $_.BaseName
        try {
            $obj = Read-ProfileSeed $nm
            $sd = [string]$obj.seed
            $h = ([BitConverter]::ToString(([Security.Cryptography.SHA256]::Create()).ComputeHash([Text.Encoding]::UTF8.GetBytes($sd))) -replace '-', '').ToLower()
            $lines.Add('profile=' + $nm + ' saved=' + $obj.savedAt + ' seed_hash10=' + $h.Substring(0, 10) + ' active=' + ($sd -eq $cur))
            $n++
        } catch { $lines.Add('profile=' + $nm + ' error=unreadable') }
    }
    if ($n -eq 0 -and $lines.Count -eq 0) { return 'profiles=none' }
    return ($lines -join [Environment]::NewLine)
}
function Invoke-ProfileApply([string]$ProfileName, [switch]$NoRebootFlag) {
    $obj = Read-ProfileSeed $ProfileName
    $seed = [string]$obj.seed
    if (-not $seed) { throw 'profile has no seed' }
    return (Invoke-NewIdentity -newSeed $seed -NoRebootFlag:$NoRebootFlag)
}
function Invoke-ProfileDelete([string]$ProfileName) {
    $path = Get-ProfilePath $ProfileName
    if (-not (Test-Path -LiteralPath $path)) { throw ('profile not found: ' + $ProfileName) }
    Remove-Item -LiteralPath $path -Force
    return ('profile_deleted=True name=' + $ProfileName)
}
function Get-NewIdentityPlan([string]$SeedIn) {
    $useSeed = if ($SeedIn) { $SeedIn } else { 'master-<random 16 bytes>' }
    $L = New-Object System.Collections.Generic.List[string]
    $L.Add('dry_run=True (no changes made)')
    $L.Add('requested_seed_present=' + [bool]$SeedIn)
    $L.Add('requested_seed_fp=' + (Get-SeedFingerprint $(if ($SeedIn) { $SeedIn } else { '' })))
    $L.Add('current_seed_present=' + [bool](Get-CurrentSeed))
    $L.Add('current_seed_fp=' + (Get-SeedFingerprint (Get-CurrentSeed)))
    $L.Add('plan_1=procctl restore (if a journal exists)')
    $L.Add('plan_2=cfgctl restore (if a journal exists)')
    $L.Add('plan_3=cfgctl apply --seed-stdin (secret supplied on stdin) (user-mode disk/volume registry layers run on x64 and ARM64)')
    $L.Add('plan_4=SMBIOS ESP config -> mode=patch seedv2=token (active after restart)')
    $ap = @(Get-SpoofAdapterNames | Where-Object { Get-NetAdapter -Name $_ -ErrorAction SilentlyContinue })
    $L.Add('plan_5=mac-spoof apply on adapters=' + $(if ($ap.Count) { $ap -join ',' } else { '(none present)' }))
    $L.Add('plan_6=EDID override (monitor identity, block 0) + Enum\DISPLAY value/binary-cache/orphan-key scrub + gpu-live-map for kernel EDID/PNP-ID/PCI-config/vendor-IOCTL hooks seed_present=True (active PnP key path/kernel ID residual)')
    if (Test-Path -LiteralPath $DiskLoader) { $L.Add('plan_7=after restart: run manual driver load (runtime disk filter, Phase 2)') }
    $L.Add('reboot_required=True')
    return ($L -join [Environment]::NewLine)
}

function Test-SystemArm64 {
    $pa = ''
    try { $pa = [string](Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Environment' -Name PROCESSOR_ARCHITECTURE -ErrorAction Stop).PROCESSOR_ARCHITECTURE } catch { }
    if (-not $pa) { $pa = [string]$env:PROCESSOR_ARCHITECTURE }
    if (-not $pa) { $pa = [string]$env:PROCESSOR_ARCHITEW6432 }
    return ($pa -match 'ARM64')
}

function Test-BootReadiness {
    $failures = @()
    $smb = Get-SmbiosConfig
    if ($smb -and $smb.mode -eq 'patch') {
        $fw = Get-FwBootState
        if (-not $fw.entryId) { $failures += 'uefi_entry_missing' }
        else {
            if (-not $fw.oursInOrder) { $failures += 'uefi_entry_not_in_order' }
            if (-not $fw.oursFirst) { $failures += 'uefi_entry_not_first' }
            if ($fw.entryPath -ine $UefiEntryPath) { $failures += 'uefi_entry_path_bad' }
            if ($fw.duplicates -gt 0) { $failures += 'uefi_entry_duplicate' }
        }
        if ($fw.staleBootSeq) { $failures += 'uefi_stale_bootsequence' }
    }
    try {
        $ts = Get-TestsigningState
        if (@('Yes', 'Sim', 'On') -contains $ts.testsigning) { $failures += 'testsigning_enabled' }
        if (@('Yes', 'Sim', 'On') -contains $ts.nointegritychecks) { $failures += 'nointegritychecks_enabled' }
        if ($ts.testsigning -eq 'unknown') { $failures += 'testsigning_unknown' }
    } catch { $failures += 'testsigning_unknown' }
    try {
        if (Confirm-SecureBootUEFI -ErrorAction Stop) { $failures += 'secure_boot_on' }
    } catch { }
    # The BYOVD runtime disk loader is x64-only; ARM64 is user-mode-only (no loader expected).
    if (-not (Test-SystemArm64) -and -not (Test-Path -LiteralPath $DiskLoader)) { $failures += 'disk_loader_missing' }
    return @{ ok = ($failures.Count -eq 0); failures = $failures }
}

function Start-Restart([switch]$Gui) {
    $smb = Get-SmbiosConfig
    if ($smb -and $smb.mode -eq 'patch') {
        $g = Test-BootReadiness
        if (-not $g.ok) {
            $msg = 'Refusing to restart: boot readiness check failed (' + ($g.failures -join ', ') + ').'
            if ($Gui) {
                [System.Windows.Forms.MessageBox]::Show($msg, 'System Configuration', 'OK', 'Error') | Out-Null
            } else {
                Write-Output ('BOOT_GUARD_FAILED=' + ($g.failures -join ','))
            }
            return $false
        }
    }
    & shutdown.exe /r /t 5 /c "System Configuration: restarting to apply changes" | Out-Null
    return $true
}

# ---------------------------------------------------------------------------
# CLI modes
# ---------------------------------------------------------------------------
if ($Mode -eq 'load-driver') {
    try { Write-Output (Invoke-LoadDiskDriver -seedText $Seed) }
    catch { Write-Output ("error: " + $_.Exception.Message); exit 1 }
    exit 0
}
if ($Mode -eq 'unload-driver') {
    try {
        $r = Invoke-UnloadDiskDriver -RemoveService
        Write-Output $r.out
        exit $(if ($r.ok) { 0 } else { 1 })
    } catch { Write-Output ("error: " + $_.Exception.Message); exit 1 }
}
if ($Mode -eq 'status') {
    if ($Json) { Write-Output (Get-StatusJson) } else { Write-Output (Get-StatusReport) }
    exit 0
}
if ($Mode -eq 'verify') {
    try { $txt = Invoke-Verify; Write-Output $txt }
    catch { Write-Output ("error: " + $_.Exception.Message); exit 1 }
    exit $(if ($script:VerifyExitCode -eq 0) { 0 } else { 1 })
}
if ($Mode -eq 'audit') {
    try { Write-Output (Invoke-Audit) } catch { Write-Output ("error: " + $_.Exception.Message); exit 1 }
    exit 0
}
if ($Mode -eq 'full-audit') {
    $script:FullAuditExitCode = 1
    try { Write-Output (Invoke-FullAudit) } catch { Write-Output ("error: " + $_.Exception.Message); exit 1 }
    exit $(if ($script:FullAuditExitCode -eq 0) { 0 } else { 1 })
}
if ($Mode -eq 'uninstall') {
    try { $txt = Invoke-Uninstall -NoRebootFlag:$NoReboot; Write-Output $txt }
    catch { Write-Output ("error: " + $_.Exception.Message); exit 1 }
    if (-not $NoReboot) { if (-not (Start-Restart)) { exit 1 } }
    exit 0
}
if ($Mode -eq 'preflight') {
    try { Write-Output (Invoke-Preflight) } catch { Write-Output ("error: " + $_.Exception.Message); exit 1 }
    exit 0
}
if ($Mode -eq 'posture') {
    try { Write-Output (Format-PostureReport (Get-SecurityPostureState)) } catch { Write-Output ("error: " + $_.Exception.Message); exit 1 }
    exit 0
}
if ($Mode -eq 'repair') {
    try { $txt = Invoke-Repair; Write-Output $txt }
    catch { Write-Output ("error: " + $_.Exception.Message); exit 1 }
    if (($txt -match 'reboot_required=True') -and (-not $NoReboot)) { if (-not (Start-Restart)) { exit 1 } }
    exit 0
}
if ($Mode -eq 'backup-seed') {
    try { Write-Output (Invoke-BackupSeed -OutPath $Path) } catch { Write-Output ("error: " + $_.Exception.Message); exit 1 }
    exit 0
}
if ($Mode -eq 'restore-seed') {
    try { $txt = Invoke-RestoreSeed -InPath $Path -NoRebootFlag:$NoReboot; Write-Output $txt }
    catch { Write-Output ("error: " + $_.Exception.Message); exit 1 }
    if (-not $NoReboot) { if (-not (Start-Restart)) { exit 1 } }
    exit 0
}
if ($Mode -eq 'new-identity') {
    if ($DryRun) { Write-Output (Get-NewIdentityPlan -SeedIn $Seed); exit 0 }
    try { $txt = Invoke-NewIdentity -newSeed $Seed -NoRebootFlag:$NoReboot -HideTpm:$HideTpm; Write-Output $txt }
    catch { Write-Output ("error: " + $_.Exception.Message); exit 1 }
    if (-not $NoReboot) { if (-not (Start-Restart)) { exit 1 } }
    exit 0
}
if ($Mode -eq 'profile-save') {
    try { Write-Output (Invoke-ProfileSave $Name) } catch { Write-Output ("error: " + $_.Exception.Message); exit 1 }
    exit 0
}
if ($Mode -eq 'profile-list') {
    try { Write-Output (Invoke-ProfileList) } catch { Write-Output ("error: " + $_.Exception.Message); exit 1 }
    exit 0
}
if ($Mode -eq 'profile-apply') {
    try { $txt = Invoke-ProfileApply $Name -NoRebootFlag:$NoReboot; Write-Output $txt } catch { Write-Output ("error: " + $_.Exception.Message); exit 1 }
    if (-not $NoReboot) { if (-not (Start-Restart)) { exit 1 } }
    exit 0
}
if ($Mode -eq 'profile-delete') {
    try { Write-Output (Invoke-ProfileDelete $Name) } catch { Write-Output ("error: " + $_.Exception.Message); exit 1 }
    exit 0
}
if ($Mode -eq 'deep-clean') {
    try { Write-Output (Clear-DeepTraces -PurgeVss:$PurgeVss -PurgeUsn:$PurgeUsn -PurgeEventLogs:$PurgeEventLogs) } catch { Write-Output ("error: " + $_.Exception.Message); exit 1 }
    exit 0
}
if ($Mode -eq 'restore') {
    try { $txt = Invoke-RestoreOriginals -NoRebootFlag:$NoReboot; Write-Output $txt }
    catch { Write-Output ("error: " + $_.Exception.Message); exit 1 }
    if (-not $NoReboot) { if (-not (Start-Restart)) { exit 1 } }
    exit 0
}

# ---------------------------------------------------------------------------
# GUI strings (English)
$script:Str = @{
    subtitle           = 'Hardware identity workshop - all layers derive from one master seed'
    tab_status         = 'Status'
    tab_new            = 'New identity'
    tab_restore        = 'Restore originals'
    tab_process        = 'Processes'
    btn_proc_refresh   = 'Refresh list'
    btn_proc_suspend   = 'Suspend threads'
    btn_proc_resume    = 'Resume threads'
    btn_proc_threads   = 'Threads'
    btn_proc_modules   = 'Modules'
    btn_proc_regions   = 'Regions'
    btn_proc_restore   = 'Restore all patches'
    lbl_proc_addr      = 'Address (hex)'
    lbl_proc_len       = 'Length'
    lbl_proc_hex       = 'Patch bytes (hex)'
    btn_proc_read      = 'Read memory'
    btn_proc_patch     = 'Patch memory'
    proc_no_sel        = 'Select a process first.'
    proc_missing       = 'procmod.exe not found at '
    proc_confirm_patch = 'Apply a journaled memory patch to the selected process?'
    btn_refresh        = 'Refresh status'
    btn_new            = 'New identity...'
    btn_restore_tab    = 'Restore originals...'
    btn_deep_clean     = 'Deep clean traces'
    st_deep_cleaning   = 'Deep cleaning artifact traces...'
    st_deep_done       = 'Deep clean finished '
    st_deep_failed     = 'Deep clean failed: '
    btn_preflight      = 'Preflight checks'
    st_preflight_done  = 'Preflight finished '
    st_preflight_failed= 'Preflight failed: '
    btn_repair         = 'Repair drift'
    msg_repair         = 'Check every layer against the master seed and repair drift (may rewrite SMBIOS config / boot entry / journals; can require a restart). Continue?'
    cap_repair         = 'System Configuration - Repair'
    st_repairing       = 'Repairing drift...'
    st_repair_done     = 'Repair finished '
    st_repair_failed   = 'Repair failed: '
    btn_backup         = 'Backup seed...'
    btn_verify         = 'Verify consistency'
    st_verify_done     = 'Consistency check done '
    st_verify_failed   = 'Verification failed: '
    dlg_backup_title   = 'Save DPAPI-protected state backup (current user)'
    st_backup_failed   = 'Backup failed: '
    lbl_seed           = 'Master seed (leave empty to generate a random one):'
    btn_gen            = 'Generate random seed'
    btn_apply          = 'Apply new identity'
    btn_load_driver    = 'Load disk driver (Phase 2)'
    st_loading_driver  = 'Loading disk driver...'
    st_driver_loaded   = 'Disk driver loaded '
    st_driver_failed   = 'Disk driver load failed: '
    btn_restart        = 'Restart now'
    lbl_restore        = 'Undo every layer: cfgctl restore, MAC revert, SMBIOS app -> probe mode, EDID override revert.'
    btn_restore_go     = 'Restore originals'
    btn_uninstall      = 'Uninstall'
    btn_purge_traces   = 'Purge VSS + USN traces'
    msg_purge_traces   = 'Delete all VSS shadow copies and NTFS USN change journals? This is destructive and cannot be undone. Continue?'
    cap_purge_traces   = 'System Configuration - Purge traces'
    st_purging_traces  = 'Purging VSS/USN traces...'
    st_purge_done      = 'Trace purge finished '
    st_purge_failed    = 'Trace purge failed: '
    msg_uninstall      = 'Restore all originals, remove the filter/UEFI loader, shortcuts, certificates and runtime files, then restart? Continue?'
    st_uninstalling    = 'Uninstalling...'
    st_uninstall_staged= 'Uninstall staged - restart the computer to finish.'
    st_uninstall_failed= 'Uninstall failed'
    st_refreshed       = 'Status refreshed '
    st_applying        = 'Applying new identity...'
    st_new_staged      = 'New identity staged - restart the computer, then click Load disk driver (Phase 2).'
    st_apply_failed    = 'Apply failed'
    msg_restore        = 'Undo every layer and restore the original hardware identifiers? The computer name and SMBIOS change back after the restart (a T3/remote link may need to be re-established). Continue?'
    cap_restore        = 'System Configuration - Restore originals'
    st_restoring       = 'Restoring originals...'
    st_restore_staged  = 'Restore staged - restart the computer to finish.'
    st_restore_failed  = 'Restore failed'
}
function T([string]$key) {
    $v = $script:Str[$key]
    if ($null -eq $v) { return $key }
    return $v
}

# GUI (WinForms)
# ---------------------------------------------------------------------------
Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing
[System.Windows.Forms.Application]::EnableVisualStyles()

$form = New-Object System.Windows.Forms.Form
$form.Text = $AppTitle
$iconPath = Join-Path $Repo 'app.ico'
if (Test-Path -LiteralPath $iconPath) {
    try { $form.Icon = New-Object System.Drawing.Icon($iconPath) } catch { }
}
$form.Size = New-Object System.Drawing.Size(900, 700)
$form.FormBorderStyle = 'FixedSingle'
$form.MaximizeBox = $false
$form.StartPosition = 'CenterScreen'
$form.BackColor = [System.Drawing.Color]::FromArgb(24, 26, 32)
$form.ForeColor = [System.Drawing.Color]::FromArgb(230, 232, 236)
$form.Font = New-Object System.Drawing.Font('Segoe UI', 9.5)

$title = New-Object System.Windows.Forms.Label
$title.Text = 'System Configuration'
$title.Font = New-Object System.Drawing.Font('Segoe UI', 18, [System.Drawing.FontStyle]::Bold)
$title.ForeColor = [System.Drawing.Color]::FromArgb(120, 200, 255)
$title.Location = New-Object System.Drawing.Point(18, 10)
$title.AutoSize = $true
$form.Controls.Add($title)

$sub = New-Object System.Windows.Forms.Label
$sub.Text = T 'subtitle'
$sub.ForeColor = [System.Drawing.Color]::FromArgb(150, 156, 168)
$sub.Location = New-Object System.Drawing.Point(150, 22)
$sub.AutoSize = $true
$form.Controls.Add($sub)

$tabs = New-Object System.Windows.Forms.TabControl
$tabs.Location = New-Object System.Drawing.Point(16, 54)
$tabs.Size = New-Object System.Drawing.Size(852, 566)
$form.Controls.Add($tabs)

function New-TabPage([string]$name) {
    $p = New-Object System.Windows.Forms.TabPage
    $p.Text = $name
    $p.BackColor = [System.Drawing.Color]::FromArgb(32, 35, 43)
    $p.ForeColor = [System.Drawing.Color]::FromArgb(230, 232, 236)
    return $p
}
function New-Button([string]$text, [int]$x, [int]$y, [int]$w = 220, [int]$h = 34) {
    $b = New-Object System.Windows.Forms.Button
    $b.Text = $text
    $b.Location = New-Object System.Drawing.Point($x, $y)
    $b.Size = New-Object System.Drawing.Size($w, $h)
    $b.FlatStyle = 'Flat'
    $b.BackColor = [System.Drawing.Color]::FromArgb(48, 90, 150)
    $b.ForeColor = [System.Drawing.Color]::White
    $b.FlatAppearance.BorderColor = [System.Drawing.Color]::FromArgb(80, 140, 220)
    return $b
}
function New-TextBox([int]$x, [int]$y, [int]$w, [int]$h) {
    $t = New-Object System.Windows.Forms.TextBox
    $t.Location = New-Object System.Drawing.Point($x, $y)
    $t.Size = New-Object System.Drawing.Size($w, $h)
    $t.Multiline = $true
    $t.ReadOnly = $true
    $t.ScrollBars = 'Vertical'
    $t.BackColor = [System.Drawing.Color]::FromArgb(18, 20, 25)
    $t.ForeColor = [System.Drawing.Color]::FromArgb(200, 230, 205)
    $t.Font = New-Object System.Drawing.Font('Consolas', 9.5)
    $t.WordWrap = $false
    return $t
}

# ---- Tab 1: Status
$tabStatus = New-TabPage (T 'tab_status')
$txtStatus = New-TextBox 12 12 820 420
$tabStatus.Controls.Add($txtStatus)
$btnRefresh = New-Button (T 'btn_refresh') 12 444 194
$tabStatus.Controls.Add($btnRefresh)
$btnNewTab = New-Button (T 'btn_new') 218 444 194
$btnNewTab.Add_Click({ $tabs.SelectedTab = $tabNew })
$tabStatus.Controls.Add($btnNewTab)
$btnRestoreTab = New-Button (T 'btn_restore_tab') 424 444 194
$btnRestoreTab.Add_Click({ $tabs.SelectedTab = $tabRestore })
$tabStatus.Controls.Add($btnRestoreTab)
$btnDeepClean = New-Button (T 'btn_deep_clean') 630 444 194
$btnDeepClean.Add_Click({
    $statusLine.Text = (T 'st_deep_cleaning')
    [System.Windows.Forms.Application]::DoEvents()
    try { $txtStatus.Text = (Clear-DeepTraces) + [Environment]::NewLine + [Environment]::NewLine + (Get-StatusReport); $statusLine.Text = (T 'st_deep_done') + (Get-Date -Format HH:mm:ss) }
    catch { $statusLine.Text = (T 'st_deep_failed') + $_.Exception.Message }
})
$tabStatus.Controls.Add($btnDeepClean)
$btnPreflight = New-Button (T 'btn_preflight') 12 486 194
$btnPreflight.Add_Click({
    try {
        $txtStatus.Text = (Invoke-Preflight) + [Environment]::NewLine + [Environment]::NewLine + (Get-StatusReport)
        $statusLine.Text = (T 'st_preflight_done') + (Get-Date -Format HH:mm:ss)
    } catch { $statusLine.Text = (T 'st_preflight_failed') + $_.Exception.Message }
})
$tabStatus.Controls.Add($btnPreflight)
$btnRepair = New-Button (T 'btn_repair') 218 486 194
$btnRepair.Add_Click({
    $ans = [System.Windows.Forms.MessageBox]::Show((T 'msg_repair'), (T 'cap_repair'), 'YesNo', 'Question')
    if ($ans -ne 'Yes') { return }
    $statusLine.Text = (T 'st_repairing')
    [System.Windows.Forms.Application]::DoEvents()
    try {
        $txtStatus.Text = (Invoke-Repair) + [Environment]::NewLine + [Environment]::NewLine + (Get-StatusReport)
        $statusLine.Text = (T 'st_repair_done') + (Get-Date -Format HH:mm:ss)
    } catch { $statusLine.Text = (T 'st_repair_failed') + $_.Exception.Message }
})
$tabStatus.Controls.Add($btnRepair)
$btnBackupSeed = New-Button (T 'btn_backup') 424 486 194
$btnBackupSeed.Add_Click({
    $dlg = New-Object System.Windows.Forms.SaveFileDialog
    $dlg.FileName = 'win-state-backup.dat'
    $dlg.Filter = 'State backup (*.dat)|*.dat|All files (*.*)|*.*'
    $dlg.Title = (T 'dlg_backup_title')
    if ($dlg.ShowDialog() -eq 'OK') {
        try { $statusLine.Text = (Invoke-BackupSeed -OutPath $dlg.FileName) } catch { $statusLine.Text = (T 'st_backup_failed') + $_.Exception.Message }
    }
})
$tabStatus.Controls.Add($btnBackupSeed)
$btnVerify = New-Button (T 'btn_verify') 630 486 194
$btnVerify.Add_Click({
    try {
        $txtStatus.Text = (Invoke-Verify) + [Environment]::NewLine + [Environment]::NewLine + (Get-StatusReport)
        $statusLine.Text = (T 'st_verify_done') + (Get-Date -Format HH:mm:ss)
    } catch { $statusLine.Text = (T 'st_verify_failed') + $_.Exception.Message }
})
$tabStatus.Controls.Add($btnVerify)
$tabs.TabPages.Add($tabStatus)

# ---- Tab 2: New identity
$tabNew = New-TabPage (T 'tab_new')
$lblSeed = New-Object System.Windows.Forms.Label
$lblSeed.Text = (T 'lbl_seed')
$lblSeed.Location = New-Object System.Drawing.Point(14, 16)
$lblSeed.AutoSize = $true
$tabNew.Controls.Add($lblSeed)
$txtSeed = New-Object System.Windows.Forms.TextBox
$txtSeed.Location = New-Object System.Drawing.Point(14, 40)
$txtSeed.Size = New-Object System.Drawing.Size(430, 26)
$txtSeed.BackColor = [System.Drawing.Color]::FromArgb(18, 20, 25)
$txtSeed.ForeColor = [System.Drawing.Color]::FromArgb(230, 232, 236)
$tabNew.Controls.Add($txtSeed)
$btnGen = New-Button (T 'btn_gen') 454 38 180 28
$btnGen.Add_Click({
    # 128-bit default entropy, same contract as Invoke-NewIdentity.
    $bytes = New-Object byte[] 16
    $rng = [Security.Cryptography.RandomNumberGenerator]::Create()
    $rng.GetBytes($bytes); $rng.Dispose()
    $txtSeed.Text = 'master-' + (($bytes | ForEach-Object { $_.ToString('x2') }) -join '')
})
$tabNew.Controls.Add($btnGen)
$btnApply = New-Button (T 'btn_apply') 14 78 220
$tabNew.Controls.Add($btnApply)
$btnRestart = New-Button (T 'btn_restart') 244 78 140
$btnRestart.Enabled = $false
$btnRestart.Add_Click({ [void](Start-Restart -Gui) })
$tabNew.Controls.Add($btnRestart)
$btnLoadDriver = New-Button (T 'btn_load_driver') 394 78 240
$btnLoadDriver.Add_Click({
    $btnLoadDriver.Enabled = $false
    $statusLine.Text = (T 'st_loading_driver')
    [System.Windows.Forms.Application]::DoEvents()
    try {
        $txtNewLog.Text = (Invoke-LoadDiskDriver -seedText '') + [Environment]::NewLine + [Environment]::NewLine + (Get-StatusReport)
        $statusLine.Text = (T 'st_driver_loaded') + (Get-Date -Format HH:mm:ss)
    } catch {
        $txtNewLog.Text = (T 'st_driver_failed') + $_.Exception.Message
    }
    $btnLoadDriver.Enabled = $true
})
$tabNew.Controls.Add($btnLoadDriver)
$txtNewLog = New-TextBox 12 122 820 404
$tabNew.Controls.Add($txtNewLog)
$tabs.TabPages.Add($tabNew)

# ---- Tab 3: Restore
$tabRestore = New-TabPage (T 'tab_restore')
$lblRestore = New-Object System.Windows.Forms.Label
$lblRestore.Text = (T 'lbl_restore')
$lblRestore.Location = New-Object System.Drawing.Point(14, 16)
$lblRestore.AutoSize = $true
$tabRestore.Controls.Add($lblRestore)
$btnRestoreGo = New-Button (T 'btn_restore_go') 14 46 220
$tabRestore.Controls.Add($btnRestoreGo)
$btnRestart2 = New-Button (T 'btn_restart') 244 46 140
$btnRestart2.Enabled = $false
$btnRestart2.Add_Click({ [void](Start-Restart -Gui) })
$tabRestore.Controls.Add($btnRestart2)
$txtRestoreLog = New-TextBox 12 92 820 360
$tabRestore.Controls.Add($txtRestoreLog)
$btnUninstall = New-Button (T 'btn_uninstall') 14 468 220
$btnUninstall.Add_Click({
    $ans = [System.Windows.Forms.MessageBox]::Show((T 'msg_uninstall'), $AppTitle, 'YesNo', 'Warning')
    if ($ans -ne 'Yes') { return }
    $statusLine.Text = (T 'st_uninstalling')
    [System.Windows.Forms.Application]::DoEvents()
    try {
        $txtRestoreLog.Text = Invoke-Uninstall -NoRebootFlag
        $btnRestart2.Enabled = $true
        $statusLine.Text = (T 'st_uninstall_staged')
    } catch {
        $txtRestoreLog.Text = 'ERROR: ' + $_.Exception.Message
        $statusLine.Text = (T 'st_uninstall_failed')
    }
})
$tabRestore.Controls.Add($btnUninstall)
$btnPurgeTraces = New-Button (T 'btn_purge_traces') 244 468 220
$btnPurgeTraces.Add_Click({
    $ans = [System.Windows.Forms.MessageBox]::Show((T 'msg_purge_traces'), (T 'cap_purge_traces'), 'YesNo', 'Warning')
    if ($ans -ne 'Yes') { return }
    $statusLine.Text = (T 'st_purging_traces')
    [System.Windows.Forms.Application]::DoEvents()
    try {
        $txtRestoreLog.Text = (Clear-DeepTraces -PurgeVss -PurgeUsn) + [Environment]::NewLine + [Environment]::NewLine + (Get-StatusReport)
        $statusLine.Text = (T 'st_purge_done') + (Get-Date -Format HH:mm:ss)
    } catch {
        $txtRestoreLog.Text = 'ERROR: ' + $_.Exception.Message
        $statusLine.Text = (T 'st_purge_failed') + $_.Exception.Message
    }
})
$tabRestore.Controls.Add($btnPurgeTraces)
$tabs.TabPages.Add($tabRestore)

# ---- Tab 4: Processes (procctl layer)
$tabProcess = New-TabPage (T 'tab_process')
$procList = New-Object System.Windows.Forms.ListView
$procList.Location = New-Object System.Drawing.Point(12, 12)
$procList.Size = New-Object System.Drawing.Size(440, 430)
$procList.View = 'Details'
$procList.FullRowSelect = $true
$procList.HideSelection = $false
$procList.MultiSelect = $false
$procList.BackColor = [System.Drawing.Color]::FromArgb(18, 20, 25)
$procList.ForeColor = [System.Drawing.Color]::FromArgb(200, 230, 205)
[void]$procList.Columns.Add('PID', 64)
[void]$procList.Columns.Add('THR', 48)
[void]$procList.Columns.Add('IMAGE', 256)
$tabProcess.Controls.Add($procList)

$btnProcRefresh = New-Button (T 'btn_proc_refresh') 470 12 172 30
$tabProcess.Controls.Add($btnProcRefresh)
$btnProcSuspend = New-Button (T 'btn_proc_suspend') 652 12 180 30
$tabProcess.Controls.Add($btnProcSuspend)
$btnProcResume = New-Button (T 'btn_proc_resume') 470 46 172 30
$tabProcess.Controls.Add($btnProcResume)
$btnProcThreads = New-Button (T 'btn_proc_threads') 652 46 180 30
$tabProcess.Controls.Add($btnProcThreads)
$btnProcModules = New-Button (T 'btn_proc_modules') 470 80 172 30
$tabProcess.Controls.Add($btnProcModules)
$btnProcRegions = New-Button (T 'btn_proc_regions') 652 80 180 30
$tabProcess.Controls.Add($btnProcRegions)
$btnProcRestore = New-Button (T 'btn_proc_restore') 470 114 362 30
$tabProcess.Controls.Add($btnProcRestore)

$lblProcAddr = New-Object System.Windows.Forms.Label
$lblProcAddr.Text = (T 'lbl_proc_addr')
$lblProcAddr.Location = New-Object System.Drawing.Point(470, 154)
$lblProcAddr.AutoSize = $true
$tabProcess.Controls.Add($lblProcAddr)
$txtProcAddr = New-Object System.Windows.Forms.TextBox
$txtProcAddr.Location = New-Object System.Drawing.Point(470, 176)
$txtProcAddr.Size = New-Object System.Drawing.Size(150, 24)
$txtProcAddr.BackColor = [System.Drawing.Color]::FromArgb(18, 20, 25)
$txtProcAddr.ForeColor = [System.Drawing.Color]::FromArgb(230, 232, 236)
$tabProcess.Controls.Add($txtProcAddr)
$lblProcLen = New-Object System.Windows.Forms.Label
$lblProcLen.Text = (T 'lbl_proc_len')
$lblProcLen.Location = New-Object System.Drawing.Point(630, 154)
$lblProcLen.AutoSize = $true
$tabProcess.Controls.Add($lblProcLen)
$txtProcLen = New-Object System.Windows.Forms.TextBox
$txtProcLen.Location = New-Object System.Drawing.Point(630, 176)
$txtProcLen.Size = New-Object System.Drawing.Size(76, 24)
$txtProcLen.Text = '64'
$txtProcLen.BackColor = [System.Drawing.Color]::FromArgb(18, 20, 25)
$txtProcLen.ForeColor = [System.Drawing.Color]::FromArgb(230, 232, 236)
$tabProcess.Controls.Add($txtProcLen)
$lblProcHex = New-Object System.Windows.Forms.Label
$lblProcHex.Text = (T 'lbl_proc_hex')
$lblProcHex.Location = New-Object System.Drawing.Point(470, 208)
$lblProcHex.AutoSize = $true
$tabProcess.Controls.Add($lblProcHex)
$txtProcHex = New-Object System.Windows.Forms.TextBox
$txtProcHex.Location = New-Object System.Drawing.Point(470, 228)
$txtProcHex.Size = New-Object System.Drawing.Size(362, 24)
$txtProcHex.BackColor = [System.Drawing.Color]::FromArgb(18, 20, 25)
$txtProcHex.ForeColor = [System.Drawing.Color]::FromArgb(230, 232, 236)
$tabProcess.Controls.Add($txtProcHex)
$btnProcRead = New-Button (T 'btn_proc_read') 470 260 172 30
$tabProcess.Controls.Add($btnProcRead)
$btnProcPatch = New-Button (T 'btn_proc_patch') 652 260 180 30
$tabProcess.Controls.Add($btnProcPatch)
$txtProcLog = New-TextBox 12 450 820 76
$tabProcess.Controls.Add($txtProcLog)
$tabs.TabPages.Add($tabProcess)

function Invoke-ProcCtl([string[]]$ProcArgs) {
    if (-not (Test-Path -LiteralPath $ProcCtl)) {
        return @{ rc = 127; text = ((T 'proc_missing') + $ProcCtl) }
    }
    $out = & $ProcCtl @ProcArgs 2>&1 | Out-String
    $rc = $LASTEXITCODE
    return @{ rc = $rc; text = $out.Trim() }
}
function Update-ProcessList {
    $procList.Items.Clear()
    if (-not (Test-Path -LiteralPath $ProcCtl)) { $txtProcLog.Text = (T 'proc_missing') + $ProcCtl; return }
    $res = Invoke-ProcCtl -ProcArgs @('list')
    $count = 0
    foreach ($line in ($res.text -split "`r?`n")) {
        if ([string]$line -match '^\s*(\d+)\s+(\d+)\s+(\d+)\s+(.+?)\s*$') {
            $item = New-Object System.Windows.Forms.ListViewItem($Matches[1])
            [void]$item.SubItems.Add($Matches[3])
            [void]$item.SubItems.Add($Matches[4])
            $item.Tag = [int]$Matches[1]
            [void]$procList.Items.Add($item)
            $count++
        }
    }
    $txtProcLog.Text = 'processes=' + $count
}
function Get-ProcSelectedPid {
    if ($procList.SelectedItems.Count -eq 0) { $txtProcLog.Text = (T 'proc_no_sel'); return 0 }
    return [int]$procList.SelectedItems[0].Tag
}
function Show-ProcResult([string]$label, $res) {
    $txtProcLog.Text = '[' + $label + '] rc=' + $res.rc + [Environment]::NewLine + $res.text
}
$btnProcRefresh.Add_Click({ Update-ProcessList })
$btnProcSuspend.Add_Click({
    $pid0 = Get-ProcSelectedPid; if ($pid0 -le 0) { return }
    Show-ProcResult 'suspend' (Invoke-ProcCtl -ProcArgs @('suspend', '--pid', [string]$pid0))
})
$btnProcResume.Add_Click({
    $pid0 = Get-ProcSelectedPid; if ($pid0 -le 0) { return }
    Show-ProcResult 'resume' (Invoke-ProcCtl -ProcArgs @('resume', '--pid', [string]$pid0))
})
$btnProcThreads.Add_Click({
    $pid0 = Get-ProcSelectedPid; if ($pid0 -le 0) { return }
    Show-ProcResult 'threads' (Invoke-ProcCtl -ProcArgs @('threads', '--pid', [string]$pid0))
})
$btnProcModules.Add_Click({
    $pid0 = Get-ProcSelectedPid; if ($pid0 -le 0) { return }
    Show-ProcResult 'modules' (Invoke-ProcCtl -ProcArgs @('modules', '--pid', [string]$pid0))
})
$btnProcRegions.Add_Click({
    $pid0 = Get-ProcSelectedPid; if ($pid0 -le 0) { return }
    Show-ProcResult 'regions' (Invoke-ProcCtl -ProcArgs @('regions', '--pid', [string]$pid0))
})
$btnProcRestore.Add_Click({
    Show-ProcResult 'restore' (Invoke-ProcCtl -ProcArgs @('restore', '--journal', $ProcJournal))
})
$btnProcRead.Add_Click({
    $pid0 = Get-ProcSelectedPid; if ($pid0 -le 0) { return }
    $addr = $txtProcAddr.Text.Trim(); $len = $txtProcLen.Text.Trim()
    if (-not $addr -or -not $len) { $txtProcLog.Text = 'address and length are required'; return }
    Show-ProcResult 'read' (Invoke-ProcCtl -ProcArgs @('read', '--pid', [string]$pid0, '--address', $addr, '--length', $len))
})
$btnProcPatch.Add_Click({
    $pid0 = Get-ProcSelectedPid; if ($pid0 -le 0) { return }
    $addr = $txtProcAddr.Text.Trim(); $hex = $txtProcHex.Text.Trim()
    if (-not $addr -or -not $hex) { $txtProcLog.Text = 'address and patch hex are required'; return }
    $ans = [System.Windows.Forms.MessageBox]::Show((T 'proc_confirm_patch'), $AppTitle, 'YesNo', 'Warning')
    if ($ans -ne 'Yes') { return }
    Show-ProcResult 'patch' (Invoke-ProcCtl -ProcArgs @('patch', '--pid', [string]$pid0, '--address', $addr, '--hex', $hex, '--journal', $ProcJournal))
})

$statusLine = New-Object System.Windows.Forms.Label
$statusLine.Location = New-Object System.Drawing.Point(18, 628)
$statusLine.Size = New-Object System.Drawing.Size(852, 24)
$statusLine.ForeColor = [System.Drawing.Color]::FromArgb(150, 156, 168)
$form.Controls.Add($statusLine)

function Refresh-Status {
    try { $txtStatus.Text = Get-StatusReport; $statusLine.Text = (T 'st_refreshed') + (Get-Date -Format HH:mm:ss) }
    catch { $txtStatus.Text = 'error: ' + $_.Exception.Message }
}
$btnRefresh.Add_Click({ Refresh-Status })

$btnApply.Add_Click({
    $btnApply.Enabled = $false; $btnGen.Enabled = $false
    $statusLine.Text = (T 'st_applying')
    [System.Windows.Forms.Application]::DoEvents()
    try {
        $txtNewLog.Text = Invoke-NewIdentity -newSeed $txtSeed.Text.Trim() -NoRebootFlag
        $txtSeed.Text = ''
        $btnRestart.Enabled = $true
        $statusLine.Text = (T 'st_new_staged')
    } catch {
        $txtNewLog.Text = "ERROR: " + $_.Exception.Message
        $statusLine.Text = (T 'st_apply_failed')
    }
    $btnApply.Enabled = $true; $btnGen.Enabled = $true
})

$btnRestoreGo.Add_Click({
    $confirm = [System.Windows.Forms.MessageBox]::Show((T 'msg_restore'), (T 'cap_restore'), 'YesNo', 'Warning')
    if ($confirm -ne 'Yes') { return }
    $btnRestoreGo.Enabled = $false
    $statusLine.Text = (T 'st_restoring')
    [System.Windows.Forms.Application]::DoEvents()
    try {
        $txtRestoreLog.Text = Invoke-RestoreOriginals -NoRebootFlag
        $btnRestart2.Enabled = $true
        $statusLine.Text = (T 'st_restore_staged')
    } catch {
        $txtRestoreLog.Text = "ERROR: " + $_.Exception.Message
        $statusLine.Text = (T 'st_restore_failed')
    }
    $btnRestoreGo.Enabled = $true
})

$form.Add_Shown({ Refresh-Status; Update-ProcessList })
[void]$form.ShowDialog()
