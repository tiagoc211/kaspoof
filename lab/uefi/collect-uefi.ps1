# Read probe/patch output from the neutral ESP directory and copy it to
# C:\ProgramData\Microsoft\Windows\CacheData\uefi\out. Read-only with respect to
# the ESP (temporary mount, then dismount). Never prints the raw seed; OCF1
# config is decoded only to show non-secret metadata (seed_present boolean).
$ErrorActionPreference = 'Stop'
$outDir = 'C:\ProgramData\Microsoft\Windows\CacheData\uefi\out'
New-Item -ItemType Directory -Force -Path $outDir | Out-Null
foreach ($f in 'sys.rpt', 'cl.txt', 'fwcfg.dat', 'p0.bin', 'p1.bin') {
    Remove-Item (Join-Path $outDir $f) -ErrorAction SilentlyContinue
}
$espDirRel = 'EFI\System'
$cfgName = 'fwcfg.dat'
$cfgKey = [Text.Encoding]::ASCII.GetBytes('OemCfgCfgV2Key!!')
$letter = $null
foreach ($l in @('S','T','R','Q','P','O','N','M','L','K','J','I','H','G','F','E')) {
    if (Test-Path -LiteralPath ($l + ':\')) { continue }
    & mountvol.exe ($l + ':') /s *> $null
    if ($LASTEXITCODE -eq 0) { $letter = $l; break }
}
if (-not $letter) { throw 'mountvol /s failed: no free temporary drive letter' }
try {
    $espRoot = ($letter + ':\')
    $espDir = Join-Path $espRoot $espDirRel
    if (-not (Test-Path -LiteralPath $espDir)) {
        Write-Output ('--- ' + $espDir + ' missing ---')
        exit 0
    }
    Write-Output ('--- ' + $espDir + ' ---')
    Get-ChildItem -LiteralPath $espDir -File -Force | Select-Object Name, Length, LastWriteTime | Format-Table -AutoSize | Out-String | Write-Output
    $legacy = Join-Path $espRoot 'EFI\OemCfg'
    $legacyBoot = Join-Path $espRoot 'EFI\Microsoft\Boot'
    Write-Output ('legacy_dir_present=' + (Test-Path -LiteralPath $legacy) + ' legacy_bootres_present=' + ((Test-Path -LiteralPath (Join-Path $legacyBoot 'bootres.efi')) -or (Test-Path -LiteralPath (Join-Path $legacyBoot 'bootres.dat'))))
    foreach ($f in 'sys.rpt', 'cl.txt', $cfgName, 'p0.bin', 'p1.bin') {
        $p = Join-Path $espDir $f
        if (-not (Test-Path -LiteralPath $p)) { Write-Output ("--- $f MISSING ---"); continue }
        if ($f -eq $cfgName) {
            $bytes = [IO.File]::ReadAllBytes($p)
            $text = ''
            if ($bytes.Length -ge 4 -and $bytes[0] -eq 0x4F -and $bytes[1] -eq 0x43 -and $bytes[2] -eq 0x46 -and $bytes[3] -eq 0x31) {
                $plain = New-Object byte[] ($bytes.Length - 4)
                for ($i = 4; $i -lt $bytes.Length; $i++) {
                    $plain[$i - 4] = [byte]($bytes[$i] -bxor $cfgKey[($i - 4) % $cfgKey.Length])
                }
                $text = [Text.Encoding]::ASCII.GetString($plain)
            } else { $text = [Text.Encoding]::ASCII.GetString($bytes) }
            $mode = ''; $seedPresent = $false; $reportVal = ''; $fields = ''; $acpi = ''; $nvBackup = $false; $tpm = ''
            foreach ($ln in ($text -split "`r?`n")) {
                if ($ln -match '^mode=(.*)$') { $mode = $Matches[1].Trim() }
                elseif ($ln -match '^seedv2=(.*)$' -or $ln -match '^seed=(.*)$') { $seedPresent = ($Matches[1].Trim().Length -gt 0) }
                elseif ($ln -match '^report=(.*)$') { $reportVal = $Matches[1].Trim() }
                elseif ($ln -match '^fields=(.*)$') { $fields = $Matches[1].Trim() }
                elseif ($ln -match '^acpi=(.*)$') { $acpi = $Matches[1].Trim() }
                elseif ($ln -match '^tpm=(.*)$') { $tpm = $Matches[1].Trim() }
                elseif ($ln -match '^orig_nvram=') { $nvBackup = $true }
            }
            Write-Output ("--- $f (ocf1=" + ($bytes.Length -ge 4 -and $bytes[0] -eq 0x4F) + ") ---")
            Write-Output ('config: mode=' + $mode + ' seed_present=' + $seedPresent + ' fields=' + $(if ($fields) { $fields } else { 'default' }) + ' acpi=' + $(if ($acpi) { $acpi } else { 'default' }) + ' tpm=' + $(if ($tpm) { $tpm } else { 'normal' }) + ' report=' + $reportVal + ' nvram_backup_present=' + $nvBackup)
            Copy-Item -LiteralPath $p -Destination (Join-Path $outDir 'config.txt') -Force
        } else {
            Write-Output ("--- $f ---")
            if ($f -like '*.rpt' -or $f -like '*.txt') { Get-Content -LiteralPath $p -Raw | Write-Output }
            Copy-Item -LiteralPath $p -Destination (Join-Path $outDir $f) -Force
            Write-Output ("{0}: {1} bytes" -f $f, (Get-Item -LiteralPath $p).Length)
        }
    }
} finally {
    if ($letter) { & mountvol.exe ($letter + ':') /d *> $null }
}
