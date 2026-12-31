# Stage the firmware boot application on the ESP using neutral paths and an
# obfuscated OCF1 config:
#   \EFI\System\fwcfg.efi  (application)
#   \EFI\System\fwcfg.dat  (OCF1 obfuscated mode/seedv2/tpm/fields/config)
# The firmware entry keeps the generic description "Windows Boot Manager" and
# is made FIRST in the firmware boot order so the app runs at every boot
# (patch SMBIOS+ACPI, chainload bootmgfw.efi). Legacy OemCfg/Microsoft-boot
# copies, duplicate/legacy entries and stale diagnostic files are removed. If
# Secure Boot is enabled the unsigned loader cannot run: patch mode refuses,
# probe/restore removes any staged loader entry/files instead of risking a loop.
#
# -Mode probe|patch, -Seed <text>, -Fields <decimal bitmask> (optional),
# -Acpi 0|1 (optional), -Chain skip (diagnostic), -NoReport (production uses
# report=0; verbose report/raw dumps are opt-in). Never prints the raw seed.
param(
    [string]$Mode = 'probe',
    [string]$Seed = '',
    [string]$Fields = '',
    [string]$Acpi = '',
    [string]$Chain = '',
    [ValidateSet('', 'hide')][string]$Tpm = '',
    [switch]$NoReport,
    [switch]$SeedStdin
)
if ($SeedStdin) {
    $Seed = [Console]::In.ReadLine()
    if ($null -eq $Seed) { $Seed = '' }
    $Seed = ([string]$Seed).Trim()
}
$ErrorActionPreference = 'Stop'
# Shared seed contract (v4.5.20): 1..63 printable ASCII characters, no
# control/newline/NUL. Patch mode requires a seed; probe/restore may omit it.
if ($Seed -ne '') {
    if ($Seed -notmatch '\A[\x20-\x7E]{1,63}\z') {
        throw 'invalid -Seed: must be 1-63 printable ASCII characters (no control/newline/NUL)'
    }
}
if ($Mode -eq 'patch' -and -not $Seed) {
    throw 'invalid -Seed: mode=patch requires a seed (1-63 printable ASCII characters)'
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

# Opt-in TPM2 ACPI/SMBIOS hiding. Refuse while BitLocker protection is On so
# an encrypted volume cannot drop into recovery when the TPM device disappears.
# Windows Hello PIN users must be warned by the caller (opt-in only).
if ($Tpm -eq 'hide') {
    try {
        $blVols = @(Get-BitLockerVolume -ErrorAction Stop)
        $blOn = @($blVols | Where-Object {
            [string]$_.ProtectionStatus -eq 'On' -or
            ([string]$_.VolumeStatus -eq 'FullyEncrypted' -and [string]$_.ProtectionStatus -ne 'Off')
        })
        if ($blOn.Count -gt 0) {
            throw 'refusing -Tpm hide: BitLocker protection is On (s suspend/disable BitLocker or use firmware TPM-off)'
        }
    } catch {
        if ($_.Exception.Message -like 'refusing*') { throw }
        Write-Output 'tpm_hide_bitlocker_probe=unavailable (continuing; explicit opt-in)'
    }
}
$uefiDir = 'C:\ProgramData\Microsoft\Windows\CacheData\uefi'
$desc = 'Windows Boot Manager'
$legacyDesc = 'OEM Configuration Table Loader'
# Neutral ESP path/filename (no product/OemCfg naming). Legacy paths are
# migrated in place and old footprint directories are removed.
$entryPath = '\EFI\System\fwcfg.efi'
$legacyEntryPath = '\EFI\OemCfg\oemcfg.efi'
$legacyBootresPath = '\EFI\Microsoft\Boot\bootres.efi'
$EspDirRel = 'EFI\System'
$EspCfgName = 'fwcfg.dat'
$espDirRel = $EspDirRel
$legacyEspDirRel = 'EFI\OemCfg'
$cfgName = 'fwcfg.dat'
$efiName = 'fwcfg.efi'
$keepFiles = @('fwcfg.efi', 'fwcfg.dat')
$diagFiles = @('sys.rpt', 'p0.bin', 'p1.bin', 'cl.txt', 'report.txt', 'raw-before.bin', 'raw-after.bin', 'chainload-failed.txt')
$cfgKey = [Text.Encoding]::ASCII.GetBytes('OemCfgCfgV2Key!!')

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
function Get-FwMgrState([string[]]$Lines) {
    $res = @{ order = @(); bootSeq = $null }
    $inOrder = $false
    foreach ($line in @($Lines)) {
        $t = [string]$line
        if ($t -match '^\s*displayorder\s+(\{[^}]+\})') { $inOrder = $true; $res.order += $Matches[1]; continue }
        if ($inOrder -and $t -match '^\s+(\{[^}]+\})\s*$') { $res.order += $Matches[1]; continue }
        if ($t -match '^\s*\S') { $inOrder = $false }
        if ($t -match '^\s*only\s+(\{[^}]+\})') { $res.bootSeq = $Matches[1] }
        if ($t -match '^\s*bootsequence\s+(\{[^}]+\})') { $res.bootSeq = $Matches[1]; $inOrder = $false }
    }
    if ($res.order.Count -eq 0 -or -not $res.bootSeq) {
        $guidFields = @()
        foreach ($f in @(ConvertTo-BcdFields $Lines)) {
            if ([string]$f.raw -match '\{fwbootmgr\}') { continue }
            $gv = @(Get-BcdGuidValues $f)
            if ($gv.Count -gt 0) { $guidFields += @{ guids = $gv } }
        }
        if ($res.order.Count -eq 0 -and $guidFields.Count -gt 0) { $res.order = @($guidFields[0].guids) }
        if (-not $res.bootSeq -and $guidFields.Count -ge 2) { $res.bootSeq = $guidFields[$guidFields.Count - 1].guids[0] }
    }
    return $res
}
function Get-FwEntries {
    $fw = @(& bcdedit.exe /enum firmware 2>$null)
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
            $id = ''; $path = ''; $descVal = ''
            foreach ($f in @(ConvertTo-BcdFields $blk)) {
                $gv = @(Get-BcdGuidValues $f)
                if (-not $id -and $gv.Count -eq 1 -and $f.label -notmatch '^(displayorder|bootsequence|inherit|default|resumeobject|toolsdisplayorder)$') { $id = $gv[0] }
                if (-not $path -and ([string]$f.raw -match '(\\EFI\\[^\s]+\.efi)')) { $path = $Matches[1] }
                if (-not $descVal -and ([string]$f.raw -match [regex]::Escape($legacyDesc))) { $descVal = $legacyDesc }
                elseif (-not $descVal -and ([string]$f.raw -match [regex]::Escape($desc))) { $descVal = $desc }
            }
            if ($id) { $entries += @{ id = $id; desc = $descVal; path = $path } }
        }
    }
    return @($entries)
}
function Remove-LegacyEntries([string]$keepId) {
    $removed = 0
    foreach ($e in @(Get-FwEntries)) {
        if ($keepId -and $e.id -ieq $keepId) { continue }
        $isOurs = ($e.path -ieq $entryPath) -or ($e.path -ieq $legacyEntryPath) -or ($e.path -ieq $legacyBootresPath) -or ($e.desc -ieq $legacyDesc)
        if (-not $isOurs) { continue }
        & bcdedit.exe /delete $e.id *> $null
        if ($LASTEXITCODE -eq 0) { $removed++ }
    }
    return $removed
}
function Set-NormalBootOrder {
    & bcdedit.exe /deletevalue '{fwbootmgr}' bootsequence *> $null
    & bcdedit.exe /set '{fwbootmgr}' displayorder '{bootmgr}' /addfirst *> $null
}
function Read-ObfConfigLines([string]$path) {
    if (-not (Test-Path -LiteralPath $path)) { return @() }
    $bytes = [IO.File]::ReadAllBytes($path)
    if ($bytes.Length -ge 4 -and $bytes[0] -eq 0x4F -and $bytes[1] -eq 0x43 -and $bytes[2] -eq 0x46 -and $bytes[3] -eq 0x31) {
        $plain = New-Object byte[] ($bytes.Length - 4)
        for ($i = 4; $i -lt $bytes.Length; $i++) {
            $plain[$i - 4] = [byte]($bytes[$i] -bxor $cfgKey[($i - 4) % $cfgKey.Length])
        }
        return @([Text.Encoding]::ASCII.GetString($plain) -split "`r?`n")
    }
    return @([Text.Encoding]::ASCII.GetString($bytes) -split "`r?`n")
}
function Write-ObfConfig([string]$path, [string]$text) {
    $plain = [Text.Encoding]::ASCII.GetBytes($text)
    $out = New-Object byte[] (4 + $plain.Length)
    [Text.Encoding]::ASCII.GetBytes('OCF1').CopyTo($out, 0)
    for ($i = 0; $i -lt $plain.Length; $i++) {
        $out[4 + $i] = [byte]($plain[$i] -bxor $cfgKey[$i % $cfgKey.Length])
    }
    [IO.File]::WriteAllBytes($path, $out)
}

# Secure Boot state: unsigned UEFI app requires Secure Boot OFF.
$secureBoot = $null
try { $secureBoot = [bool](Confirm-SecureBootUEFI -ErrorAction Stop) } catch { $secureBoot = $null }
if ($secureBoot -eq $true -and $Mode -eq 'patch') {
    throw 'Secure Boot is enabled: unsigned UEFI loader cannot run; disable Secure Boot in firmware before staging'
}

# Choose a free temporary drive letter instead of assuming S: is unused.
$espLetter = $null
foreach ($l in @('S','T','R','Q','P','O','N','M','L','K','J','I','H','G','F','E')) {
    if (Test-Path -LiteralPath ($l + ':\')) { continue }
    & mountvol.exe ($l + ':') /s *> $null
    if ($LASTEXITCODE -eq 0) { $espLetter = $l; break }
}
if (-not $espLetter) { throw 'mountvol /s failed: no free temporary drive letter' }
$espRoot = ($espLetter + ':\')
$espDir = Join-Path $espRoot $espDirRel
$legacyEspDir = Join-Path $espRoot $legacyEspDirRel
try {
    if ($secureBoot -eq $true) {
        # Probe/restore with Secure Boot ON cannot run the unsigned app: remove
        # staged files and entries so firmware falls back to Windows cleanly.
        foreach ($f in $keepFiles + $diagFiles) {
            Remove-Item -LiteralPath (Join-Path $espDir $f) -Force -ErrorAction SilentlyContinue
        }
        if (Test-Path -LiteralPath $legacyEspDir) {
            Remove-Item -LiteralPath $legacyEspDir -Recurse -Force -ErrorAction SilentlyContinue
        }
        $legacyBootresDir = Join-Path $espRoot 'EFI\Microsoft\Boot'
        foreach ($lf in @('bootres.efi', 'bootres.dat')) {
            Remove-Item -LiteralPath (Join-Path $legacyBootresDir $lf) -Force -ErrorAction SilentlyContinue
        }
        $removed = Remove-LegacyEntries ''
        Set-NormalBootOrder
        Write-Output ('secure_boot=True action=loader_removed entries_removed=' + $removed)
        exit 0
    }
    New-Item -ItemType Directory -Force -Path $espDir | Out-Null
    # Preserve the original SystemUUID NVRAM backup lines across patch/probe
    # rewrites (obfuscated OCF1 config; never printed).
    $carry = New-Object System.Collections.ArrayList
    foreach ($cp in @((Join-Path $espDir $cfgName), (Join-Path $legacyEspDir 'config.txt'))) {
        if (-not (Test-Path -LiteralPath $cp)) { continue }
        foreach ($ln in @(Read-ObfConfigLines $cp)) {
            $t = ([string]$ln).Trim()
            if ($t -match '^orig_nvram=' -or $t -match '^orig_nvram_layout=') {
                if (-not $carry.Contains($t)) { [void]$carry.Add($t) }
            }
        }
    }
    # Remove legacy footprint directory entirely (old oemcfg.efi + plaintext config).
    if (Test-Path -LiteralPath $legacyEspDir) {
        Remove-Item -LiteralPath $legacyEspDir -Recurse -Force -ErrorAction SilentlyContinue
    }
    $legacyBootresDir = Join-Path $espRoot 'EFI\Microsoft\Boot'
    foreach ($lf in @('bootres.efi', 'bootres.dat')) {
        Remove-Item -LiteralPath (Join-Path $legacyBootresDir $lf) -Force -ErrorAction SilentlyContinue
    }
    # Clean stale diagnostic files in the neutral dir; never touch other files.
    foreach ($f in $diagFiles) {
        Remove-Item -LiteralPath (Join-Path $espDir $f) -Force -ErrorAction SilentlyContinue
    }
    Copy-Item (Join-Path $uefiDir $efiName) (Join-Path $espDir $efiName) -Force
    Remove-Item (Join-Path $espRoot 'startup.nsh') -ErrorAction SilentlyContinue
    $cfg = "mode=$Mode`r`n"
    if ($Seed -ne '') { $cfg += "seedv2=" + (Protect-SeedToken $Seed) + "`r`n" }
    if ($Fields -ne '') { $cfg += "fields=$Fields`r`n" }
    if ($Acpi -ne '') { $cfg += "acpi=$Acpi`r`n" }
    if ($Tpm -eq 'hide') { $cfg += "tpm=hide`r`n" }
    if ($Chain -eq 'skip') { $cfg += "chain=skip`r`n" }
    if ($NoReport) { $cfg += "report=0`r`n" } else { $cfg += "report=1`r`n" }
    foreach ($ln in $carry) { $cfg += ([string]$ln + "`r`n") }
    Write-ObfConfig (Join-Path $espDir $cfgName) $cfg
    Get-ChildItem $espDir -File | Where-Object { $keepFiles -contains $_.Name -or $diagFiles -contains $_.Name } |
        Select-Object Name, Length | Format-Table -AutoSize | Out-String | Write-Output
    # Never echo the raw seed/config; only sanitized metadata.
    $acpiShow = if ($Acpi -ne '') { $Acpi } else { 'default' }
    Write-Output ('config: format=ocf1 mode=' + $Mode + ' seed_present=' + [bool]$Seed + ' fields=' + $(if ($Fields) { $Fields } else { 'default' }) + ' acpi=' + $acpiShow + ' report=' + $(if ($NoReport) { '0' } else { '1' }) + ' nvram_backup_present=' + ($carry.Count -gt 0))
} finally {
    & mountvol.exe ($espLetter + ':') /d *> $null
}

$entries = @(Get-FwEntries)
$existing = @($entries | Where-Object { $_.path -ieq $entryPath }) | Select-Object -First 1
if (-not $existing) { $existing = @($entries | Where-Object { $_.path -ieq $legacyEntryPath -or $_.path -ieq $legacyBootresPath }) | Select-Object -First 1 }
if (-not $existing) { $existing = @($entries | Where-Object { $_.desc -ieq $legacyDesc }) | Select-Object -First 1 }
$id = $null
if ($existing) {
    $id = $existing.id
    if ($existing.path -ine $entryPath) {
        & bcdedit.exe /set $id path $entryPath | Out-Null
        if ($LASTEXITCODE -ne 0) { throw 'bcdedit /set path failed' }
    }
    if ($existing.desc -ine $desc) {
        $descOut = (& bcdedit.exe /set $id description $desc 2>&1 | Out-String)
        if ($LASTEXITCODE -ne 0) {
            Write-Output 'description_update=skipped (bcdedit firmware description update unavailable; keeping existing entry description)'
        }
    }
}
if (-not $id) {
    $out = (& bcdedit.exe /copy '{bootmgr}' /d $desc) -join "`n"
    if ($LASTEXITCODE -ne 0) { throw 'bcdedit /copy failed' }
    if ($out -notmatch '(\{[0-9a-fA-F\-]{36}\})') { throw 'could not parse new bcd entry id' }
    $id = $Matches[1]
    & bcdedit.exe /set $id path $entryPath | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'bcdedit /set path failed' }
}
$staleEntries = @($entries | Where-Object { $_.id -and ($_.id -ne $id) -and (($_.path -ieq $entryPath) -or ($_.path -ieq $legacyEntryPath) -or ($_.path -ieq $legacyBootresPath) -or ($_.desc -ieq $legacyDesc)) })
$staleRemoved = 0
$staleSeen = @{}
foreach ($se in $staleEntries) {
    if ($staleSeen.ContainsKey($se.id)) { continue }
    $staleSeen[$se.id] = $true
    & bcdedit.exe /delete $se.id *> $null
    if ($LASTEXITCODE -eq 0) { $staleRemoved++ }
}
$removed = Remove-LegacyEntries $id
Write-Output ("stale_entries_removed=" + $staleRemoved)
Write-Output ("entry_path=" + $entryPath)
Write-Output ("entry_configured=True legacy_entries_removed=" + $removed)
# Put the loader FIRST in the firmware boot order so it runs at EVERY boot
# (the app patches SMBIOS+ACPI and chainloads Windows each time; without this a
# one-shot bootsequence only covers one boot and later boots see real firmware).
& bcdedit.exe /set '{fwbootmgr}' displayorder $id /addfirst 2>&1 | Out-Null
$fwMgr = @(& bcdedit.exe /enum '{fwbootmgr}' 2>&1)
$state = Get-FwMgrState $fwMgr
if ($state.order.Count -eq 0 -or $state.order[0] -ine $id) { throw 'bcdedit displayorder /addfirst failed' }
& bcdedit.exe /set '{fwbootmgr}' bootsequence $id 2>&1 | Out-Null
$fwMgr2 = @(& bcdedit.exe /enum '{fwbootmgr}' 2>&1)
$state2 = Get-FwMgrState $fwMgr2
if ($state2.bootSeq -ine $id) { throw 'bcdedit bootsequence failed' }
$finalEntries = @(Get-FwEntries)
$newMatches = @($finalEntries | Where-Object { $_.path -ieq $entryPath }).Count
$oldMatches = @($finalEntries | Where-Object { $_.path -ieq $legacyEntryPath -or $_.path -ieq $legacyBootresPath }).Count
if ($newMatches -ne 1) { throw ('firmware entry verification failed: matching neutral path count=' + $newMatches) }
if ($oldMatches -ne 0) { throw ('firmware entry verification failed: legacy path still present count=' + $oldMatches) }
$bmNow = (@(& bcdedit.exe /enum '{bootmgr}' 2>$null) -join "`n")
$bmOk = [bool]($bmNow -match '(?im)^\s*path\s+\\EFI\\Microsoft\\Boot\\bootmgfw\.efi\s*$')
if (-not $bmOk) { throw 'Windows Boot Manager path invariant failed after staging' }
Write-Output ("boot_order_first=True bootsequence_set=True neutral_entries=" + $newMatches + " legacy_entries=" + $oldMatches + " duplicate_entries_removed=" + $removed + " bootmgr_preserved=True winre_untouched=True")
