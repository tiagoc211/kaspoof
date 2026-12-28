# Stage oemcfg.efi on the ESP as a firmware boot application: bcdedit copy of
# {bootmgr} + path override, entry made FIRST in the firmware boot order (so
# the app runs at every boot: patch SMBIOS, chainload bootmgfw.efi) and
# bootsequence set for the immediate next boot.
# -Mode probe|patch, -Seed <text>, -Fields <decimal bitmask> (optional),
# -Chain skip (diagnostic: app writes its report and returns to the firmware
# instead of chainloading Windows; recovery is `vmctl stop --vm work --kill`
# followed by `vmctl start --vm work`, because bootsequence is already consumed).
param(
    [string]$Mode = 'probe',
    [string]$Seed = 'phase3-lab07-vm',
    [string]$Fields = '',
    [string]$Chain = ''
)
$ErrorActionPreference = 'Stop'
$uefiDir = 'C:\ProgramData\OemCfg\uefi'
$desc = 'OEM Configuration Table Loader'

& mountvol S: /s
if ($LASTEXITCODE -ne 0) { throw "mountvol /s failed: $LASTEXITCODE" }
try {
    New-Item -ItemType Directory -Force -Path 'S:\EFI\OemCfg' | Out-Null
    Copy-Item (Join-Path $uefiDir 'oemcfg.efi') 'S:\EFI\OemCfg\oemcfg.efi' -Force
    foreach ($f in 'report.txt', 'raw-before.bin', 'raw-after.bin', 'chainload-failed.txt') {
        Remove-Item (Join-Path 'S:\EFI\OemCfg' $f) -ErrorAction SilentlyContinue
    }
    Remove-Item 'S:\startup.nsh' -ErrorAction SilentlyContinue
    $cfg = "mode=$Mode`r`nseed=$Seed`r`n"
    if ($Fields -ne '') { $cfg += "fields=$Fields`r`n" }
    if ($Chain -eq 'skip') { $cfg += "chain=skip`r`n" }
    [IO.File]::WriteAllText('S:\EFI\OemCfg\config.txt', $cfg, [Text.Encoding]::ASCII)
    Get-ChildItem 'S:\EFI\OemCfg' | Select-Object Name, Length | Format-Table -AutoSize | Out-String | Write-Output
    Write-Output ("config: " + $cfg.Trim() -replace "`r`n", ' | ')
} finally {
    & mountvol S: /d
}

# Reuse an existing entry with our description, else copy {bootmgr}.
$fw = & bcdedit.exe /enum firmware
$id = $null; $cur = $null
foreach ($line in $fw) {
    if ($line -match '^\s*identifier\s+(\{[0-9a-fA-F\-]+\})') { $cur = $Matches[1] }
    elseif ($line -match ('^\s*description\s+' + [regex]::Escape($desc) + '\s*$')) { $id = $cur; break }
}
if (-not $id) {
    $out = (& bcdedit.exe /copy '{bootmgr}' /d $desc) -join "`n"
    Write-Output $out
    if ($LASTEXITCODE -ne 0) { throw 'bcdedit /copy failed' }
    if ($out -notmatch '(\{[0-9a-fA-F\-]{36}\})') { throw "could not parse new id from: $out" }
    $id = $Matches[1]
    & bcdedit.exe /set $id path '\EFI\OemCfg\oemcfg.efi'
    if ($LASTEXITCODE -ne 0) { throw 'bcdedit /set path failed' }
}
Write-Output "entry: $id"
& bcdedit.exe /enum $id
# Put the loader FIRST in the firmware boot order so it runs at EVERY boot
# (the app patches SMBIOS and chainloads Windows each time; without this a
# one-shot bootsequence only covers one boot and later boots see the real
# SMBIOS again). bootsequence additionally forces the immediate next boot.
& bcdedit.exe /set '{fwbootmgr}' displayorder $id /addfirst
if ($LASTEXITCODE -ne 0) { throw 'bcdedit displayorder /addfirst failed' }
& bcdedit.exe /set '{fwbootmgr}' bootsequence $id
if ($LASTEXITCODE -ne 0) { throw 'bcdedit bootsequence failed' }
& bcdedit.exe /enum '{fwbootmgr}'
Write-Output '--- firmware entries mentioning HWID ---'
& bcdedit.exe /enum firmware | Select-String -Pattern 'OEM Configuration' -Context 2,2
