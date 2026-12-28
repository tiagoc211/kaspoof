# Read smbios probe/patch output from the ESP and copy it to C:\ProgramData\OemCfg\uefi\out.
# Read-only with respect to the ESP (mounts it read-only, then dismounts).
$ErrorActionPreference = 'Stop'
$outDir = 'C:\ProgramData\OemCfg\uefi\out'
New-Item -ItemType Directory -Force -Path $outDir | Out-Null
foreach ($f in 'report.txt', 'chainload-failed.txt', 'config.txt', 'raw-before.bin', 'raw-after.bin') {
    Remove-Item (Join-Path $outDir $f) -ErrorAction SilentlyContinue
}
& mountvol S: /s
if ($LASTEXITCODE -ne 0) { throw "mountvol /s failed: $LASTEXITCODE" }
try {
    if (-not (Test-Path 'S:\EFI\OemCfg')) {
        Write-Output '--- S:\EFI\OemCfg missing ---'
        exit 0
    }
    Write-Output '--- S:\EFI\OemCfg ---'
    Get-ChildItem 'S:\EFI\OemCfg' -Force | Select-Object Name, Length, LastWriteTime | Format-Table -AutoSize | Out-String | Write-Output
    foreach ($f in 'report.txt', 'chainload-failed.txt', 'config.txt') {
        $p = Join-Path 'S:\EFI\OemCfg' $f
        if (Test-Path $p) {
            Copy-Item $p (Join-Path $outDir $f) -Force
            Write-Output "--- $f ---"
            Get-Content -Raw $p | Write-Output
        } else {
            Write-Output "--- $f MISSING ---"
        }
    }
    foreach ($f in 'raw-before.bin', 'raw-after.bin') {
        $p = Join-Path 'S:\EFI\OemCfg' $f
        if (Test-Path $p) {
            Copy-Item $p (Join-Path $outDir $f) -Force
            Write-Output ("{0}: {1} bytes" -f $f, (Get-Item $p).Length)
        } else {
            Write-Output "$f MISSING"
        }
    }
} finally {
    & mountvol S: /d
}
