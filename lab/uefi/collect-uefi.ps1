# Read smbios/ACPI probe/patch output from the ESP and copy it to
# C:\ProgramData\OemCfg\uefi\out. Read-only with respect to the ESP (mounts it
# read-only, then dismounts). Never prints the raw seed; OCF1 config is decoded
# only to show non-secret metadata.
$ErrorActionPreference = 'Stop'
$outDir = 'C:\ProgramData\OemCfg\uefi\out'
New-Item -ItemType Directory -Force -Path $outDir | Out-Null
foreach ($f in 'report.txt', 'chainload-failed.txt', 'config.txt', 'raw-before.bin', 'raw-after.bin') {
    Remove-Item (Join-Path $outDir $f) -ErrorAction SilentlyContinue
}
$espDirRel = 'EFI\Microsoft\Boot'
$cfgName = 'bootres.dat'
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
    Write-Output ('legacy_dir_present=' + (Test-Path -LiteralPath $legacy))
    foreach ($f in 'report.txt', 'chainload-failed.txt', $cfgName) {
        $p = Join-Path $espDir $f
        if (Test-Path -LiteralPath $p) {
            if ($f -eq $cfgName) {
                $bytes = [IO.File]::ReadAllBytes($p)
                $text = ''
                if ($bytes.Length -ge 4 -and $bytes[0] -eq 0x4F -and $bytes[1] -eq 0x43 -and $bytes[2] -eq 0x46 -and $bytes[3] -eq 0x31) {
                    $plain = New-Object byte[] ($bytes.Length - 4)
                    for ($i = 4; $i -lt $bytes.Length; $i++) {
                        $plain[$i - 4] = [byte]($bytes[$i] -bxor $cfgKey[($i - 4) % $cfgKey.Length])
                    }
                    $text = [Text.Encoding]::ASCII.GetString($plain)
                } else {
                    $text = [Text.Encoding]::ASCII.GetString($bytes)
                }
                $mode = ''; $seedPresent = $false; $reportVal = ''; $fields = ''; $acpi = ''; $nvBackup = $false
                foreach ($ln in ($text -split "`r?`n")) {
                    if ($ln -match '^mode=(.*)$') { $mode = $Matches[1].Trim() }
                    elseif ($ln -match '^seed=(.*)$') { $seedPresent = ($Matches[1].Trim().Length -gt 0) }
                    elseif ($ln -match '^report=(.*)$') { $reportVal = $Matches[1].Trim() }
                    elseif ($ln -match '^fields=(.*)$') { $fields = $Matches[1].Trim() }
                    elseif ($ln -match '^acpi=(.*)$') { $acpi = $Matches[1].Trim() }
                    elseif ($ln -match '^orig_nvram=') { $nvBackup = $true }
                }
                Write-Output ("--- $f (ocf1=" + ($bytes.Length -ge 4 -and $bytes[0] -eq 0x4F) + ") ---")
                Write-Output ('config: mode=' + $mode + ' seed_present=' + $seedPresent + ' fields=' + $(if ($fields) { $fields } else { 'default' }) + ' acpi=' + $(if ($acpi) { $acpi } else { 'default' }) + ' report=' + $reportVal + ' nvram_backup_present=' + $nvBackup)
                Copy-Item -LiteralPath $p -Destination (Join-Path $outDir 'config.txt') -Force
            } else {
                Write-Output ("--- $f ---")
                Get-Content -LiteralPath $p -Raw | Write-Output
                $outName = $f
                if ($f -eq $cfgName) { $outName = 'config.txt' }
                Copy-Item -LiteralPath $p -Destination (Join-Path $outDir $outName) -Force
            }
        } else {
            Write-Output ("--- $f MISSING ---")
        }
    }
    foreach ($f in 'raw-before.bin', 'raw-after.bin') {
        $p = Join-Path $espDir $f
        if (Test-Path -LiteralPath $p) {
            Copy-Item -LiteralPath $p -Destination (Join-Path $outDir $f) -Force
            Write-Output ("{0}: {1} bytes" -f $f, (Get-Item -LiteralPath $p).Length)
        } else {
            Write-Output "$f MISSING"
        }
    }
} finally {
    & mountvol.exe ($letter + ':') /d *> $null
}
