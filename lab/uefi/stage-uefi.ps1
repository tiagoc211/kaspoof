# Stage oemcfg.efi on the ESP as a firmware boot application: bcdedit copy of
# {bootmgr} + path override, entry made FIRST in the firmware boot order (so
# the app runs at every boot: patch SMBIOS, chainload bootmgfw.efi) and
# bootsequence set for the immediate next boot.
#
# The entry uses a generic description ("Windows Boot Manager") to blend in
# with the normal firmware entry; existing legacy entries named "OEM
# Configuration Table Loader" are recognized and renamed in place. The ESP
# path \EFI\OemCfg\oemcfg.efi remains visible in NVRAM/bcdedit (unavoidable:
# firmware must load an actual file from the ESP). Stale diagnostic/staging
# files in \EFI\OemCfg are removed leaving only oemcfg.efi + config.txt.
#
# -Mode probe|patch, -Seed <text>, -Fields <decimal bitmask> (optional),
# -Chain skip (diagnostic: app returns to firmware instead of chainloading;
# recovery is `vmctl stop --vm work --kill` followed by `vmctl start --vm work`,
# because bootsequence is already consumed), -NoReport (do not write ESP
# diagnostic report.txt; production uses this).
param(
    [string]$Mode = 'probe',
    [string]$Seed = 'phase3-lab07-vm',
    [string]$Fields = '',
    [string]$Chain = '',
    [switch]$NoReport
)
$ErrorActionPreference = 'Stop'
$uefiDir = 'C:\ProgramData\OemCfg\uefi'
$desc = 'Windows Boot Manager'
$legacyDesc = 'OEM Configuration Table Loader'
$entryPath = '\EFI\OemCfg\oemcfg.efi'
$espDir = 'S:\EFI\OemCfg'
$keepFiles = @('oemcfg.efi', 'config.txt')

& mountvol S: /s
if ($LASTEXITCODE -ne 0) { throw "mountvol /s failed: $LASTEXITCODE" }
try {
    New-Item -ItemType Directory -Force -Path $espDir | Out-Null
    # Clean up leftover diagnostic/staging files from earlier boots/versions.
    Get-ChildItem -LiteralPath $espDir -File -Force -ErrorAction SilentlyContinue |
        Where-Object { $keepFiles -notcontains $_.Name } |
        Remove-Item -Force -ErrorAction SilentlyContinue
    Copy-Item (Join-Path $uefiDir 'oemcfg.efi') (Join-Path $espDir 'oemcfg.efi') -Force
    Remove-Item 'S:\startup.nsh' -ErrorAction SilentlyContinue
    $cfg = "mode=$Mode`r`nseed=$Seed`r`n"
    if ($Fields -ne '') { $cfg += "fields=$Fields`r`n" }
    if ($Chain -eq 'skip') { $cfg += "chain=skip`r`n" }
    if ($NoReport) { $cfg += "report=0`r`n" } else { $cfg += "report=1`r`n" }
    [IO.File]::WriteAllText((Join-Path $espDir 'config.txt'), $cfg, [Text.Encoding]::ASCII)
    Get-ChildItem $espDir | Select-Object Name, Length | Format-Table -AutoSize | Out-String | Write-Output
    Write-Output ("config: " + $cfg.Trim() -replace "`r`n", ' | ')
} finally {
    & mountvol S: /d
}

# Reuse an existing entry (matched by our path or the legacy description), else
# copy {bootmgr} with the generic description.
$fw = @(& bcdedit.exe /enum firmware)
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
$existing = @($entries | Where-Object { $_.path -ieq $entryPath }) | Select-Object -First 1
if (-not $existing) { $existing = @($entries | Where-Object { $_.desc -ieq $legacyDesc }) | Select-Object -First 1 }
$id = $null
if ($existing) {
    $id = $existing.id
    if ($existing.path -ine $entryPath) {
        & bcdedit.exe /set $id path $entryPath | Out-Null
        if ($LASTEXITCODE -ne 0) { throw 'bcdedit /set path failed' }
    }
    if ($existing.desc -ine $desc) {
        # Best-effort: some firmware/bcdedit builds reject updating the
        # description of an existing firmware entry ("device does not exist")
        # even though path/displayorder updates work. Keep the legacy
        # description rather than failing staging/restore.
        $descOut = (& bcdedit.exe /set $id description $desc 2>&1 | Out-String)
        if ($LASTEXITCODE -ne 0) {
            Write-Output 'description_update=skipped (bcdedit firmware description update unavailable; keeping existing entry description)'
        }
    }
}
if (-not $id) {
    $out = (& bcdedit.exe /copy '{bootmgr}' /d $desc) -join "`n"
    Write-Output $out
    if ($LASTEXITCODE -ne 0) { throw 'bcdedit /copy failed' }
    if ($out -notmatch '(\{[0-9a-fA-F\-]{36}\})') { throw "could not parse new id from: $out" }
    $id = $Matches[1]
    & bcdedit.exe /set $id path $entryPath | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'bcdedit /set path failed' }
    # /copy /d already set the generic description; no separate description
    # write is needed (and some firmware rejects it).
}
Write-Output "entry: $id"
& bcdedit.exe /enum $id
# Put the loader FIRST in the firmware boot order so it runs at EVERY boot
# (the app patches SMBIOS and chainloads Windows each time; without this a
# one-shot bootsequence only covers one boot and later boots see the real
# SMBIOS again). bootsequence additionally forces the immediate next boot.
#
# Some firmware expose an unrelated invalid entry that makes bcdedit print
# "A device that does not exist was specified" and return exit code 1 even
# though the displayorder/bootsequence write succeeded. Verify actual state
# from bcdedit /enum '{fwbootmgr}' before treating the write as failed.
& bcdedit.exe /set '{fwbootmgr}' displayorder $id /addfirst 2>&1 | Out-Null
$fwMgr = @(& bcdedit.exe /enum '{fwbootmgr}' 2>&1)
$order = @(); $bootSeq = $null; $inOrder = $false
foreach ($line in $fwMgr) {
    $t = [string]$line
    if ($t -match '^\s*displayorder\s+(\{[^}]+\})') { $inOrder = $true; $order += $Matches[1]; continue }
    if ($inOrder -and $t -match '^\s+(\{[^}]+\})\s*$') { $order += $Matches[1]; continue }
    if ($t -match '^\s*\S') { $inOrder = $false }
    if ($t -match '^\s*only\s+(\{[^}]+\})') { $bootSeq = $Matches[1] }
    if ($t -match '^\s*bootsequence\s+(\{[^}]+\})') { $bootSeq = $Matches[1]; $inOrder = $false }
}
if ($order.Count -eq 0 -or $order[0] -ine $id) { throw 'bcdedit displayorder /addfirst failed' }
& bcdedit.exe /set '{fwbootmgr}' bootsequence $id 2>&1 | Out-Null
$fwMgr2 = @(& bcdedit.exe /enum '{fwbootmgr}' 2>&1)
$bootSeq = $null
foreach ($line in $fwMgr2) {
    $t = [string]$line
    if ($t -match '^\s*bootsequence\s+(\{[^}]+\})') { $bootSeq = $Matches[1] }
}
if ($bootSeq -ine $id) { throw 'bcdedit bootsequence failed' }
$fwMgr2
Write-Output '--- firmware entries referencing our ESP path ---'
& bcdedit.exe /enum firmware 2>&1 | Select-String -Pattern 'OemCfg|OEM Configuration' -Context 2,2
