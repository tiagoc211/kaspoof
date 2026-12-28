# install-release.ps1 - first-run installer for a new x64 Windows machine.
#
# Prerequisites (see docs/signing.md, decisions D-01): Secure Boot OFF,
# testsigning ON (bcdedit /set testsigning on; reboot), VBS/HVCI OFF, and
# BitLocker off/suspended while changing boot-critical pieces. The filter
# driver is self-signed on THIS machine by sign-filter.ps1 (needs signtool.exe
# from the Windows SDK/WDK); the private key never leaves the machine.
#
# What it does:
#   1. copies OemCfgLab\ -> C:\OemCfgLab (runtime tree the app expects) and
#      OemCfgData\ -> C:\ProgramData\OemCfg (cfgctl.exe, driver, UEFI app)
#   2. signs OemCfgFilter-x64.sys with a fresh local test cert
#      (CN=OEM Configuration Filter, trusted in Root + TrustedPublisher)
#   3. registers the boot-start DiskDrive upper filter (OemCfgFilter) and
#      appends it to the DiskDrive class UpperFilters (active after restart)
# Then run:  C:\OemCfgLab\kaspoof.exe  ->  New identity -> Apply -> Restart
param(
    [string]$Source = $PSScriptRoot,
    [string]$Repo = 'C:\OemCfgLab',
    [string]$Pd = 'C:\ProgramData\OemCfg',
    [ValidateSet('auto', 'x64', 'arm64')][string]$Arch = 'auto',
    [switch]$NoInstall,
    [switch]$SkipSign
)
$ErrorActionPreference = 'Stop'
function Say([string]$m) { Write-Output $m }

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
Say ("admin=" + $isAdmin)
if (-not $isAdmin) { throw 'run install-release.ps1 from an elevated PowerShell' }
if (-not (Test-Path -LiteralPath (Join-Path $Source 'OemCfgLab\lab\final\kaspoof.ps1'))) { throw ('release payload not found under ' + $Source) }
if (-not (Test-Path -LiteralPath (Join-Path $Source 'OemCfgData\cfgctl.exe'))) { throw 'release payload incomplete (OemCfgData\cfgctl.exe missing)' }
$arch = if ($Arch -eq 'auto') {
    $pa = $env:PROCESSOR_ARCHITECTURE
    try { $pa = [string](Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Environment' -Name PROCESSOR_ARCHITECTURE -ErrorAction Stop).PROCESSOR_ARCHITECTURE } catch { }
    if ($pa -match 'ARM64' -or $env:PROCESSOR_ARCHITEW6432 -match 'ARM64') { 'arm64' } else { 'x64' }
} else { $Arch }
$driverLeaf = 'OemCfgFilter-' + $arch + '.sys'
$uefiLeaf = 'oemcfg-' + $arch + '.efi'
if (-not (Test-Path -LiteralPath (Join-Path $Source ('OemCfgData\driver\' + $driverLeaf)))) { throw ('release payload missing driver\' + $driverLeaf) }
if (-not (Test-Path -LiteralPath (Join-Path $Source ('OemCfgData\uefi\' + $uefiLeaf)))) { throw ('release payload missing uefi\' + $uefiLeaf) }
Say ('arch=' + $arch)
if (-not (Test-Path -LiteralPath (Join-Path $Source 'OemCfgData\procctl.exe'))) { Say 'warning: OemCfgData\procctl.exe missing (process memory/thread-control layer will be unavailable)' }

# 0) environment preconditions (required before installing a test-signed driver)
$tsVal = 'unknown'
try {
    $tsLine = @(& bcdedit.exe /enum '{current}' 2>$null | Where-Object { [string]$_ -match '^\s*testsigning\s+(\S+)' } | Select-Object -First 1)
    $tsVal = if ($tsLine -and ([string]$tsLine -match '^\s*testsigning\s+(\S+)')) { $Matches[1] } else { 'not_set' }
    Say ("testsigning=" + $tsVal)
} catch { Say 'testsigning=unknown' }
$sb = $false
try { $sb = [bool](Confirm-SecureBootUEFI -ErrorAction Stop); Say ("secure_boot=" + $sb) } catch { Say 'secure_boot=unknown' }
if ($tsVal -notin @('Yes', 'Sim')) {
    throw "testsigning is required before installing kaspoof. Run 'bcdedit /set testsigning on', restart Windows, then run setup again."
}
if ($sb) {
    throw 'Secure Boot is enabled. Disable Secure Boot in BIOS/UEFI, then run setup again.'
}
if ((Test-Path -LiteralPath (Join-Path $Pd 'cfg-journal.dat')) -or (Get-Service -Name OemCfgFilter -ErrorAction SilentlyContinue)) { Say 'existing_install=True (files updated in place; journals/seed are kept)' }

# 1) copy the runtime tree
foreach ($d in $Repo, $Pd, (Join-Path $Pd 'driver'), (Join-Path $Pd 'uefi'), (Join-Path $Pd 'profiles')) { New-Item -ItemType Directory -Force -Path $d | Out-Null }
Copy-Item -Path (Join-Path $Source 'OemCfgLab\*') -Destination $Repo -Recurse -Force
Copy-Item -Path (Join-Path $Source 'OemCfgData\*') -Destination $Pd -Recurse -Force
Copy-Item -LiteralPath (Join-Path $Pd ('uefi\' + $uefiLeaf)) -Destination (Join-Path $Pd 'uefi\oemcfg.efi') -Force
Say ("repo_files=" + @(Get-ChildItem -LiteralPath $Repo -Recurse -File).Count + " pd_files=" + ((Get-ChildItem -LiteralPath $Pd | ForEach-Object Name) -join ','))

# 2) sign the x64 filter driver with a fresh local test certificate
$unsigned = Join-Path $Pd ('driver\' + $driverLeaf)
$signed = Join-Path $Pd 'driver\OemCfgFilter.sys'
if (-not $SkipSign) {
    $out = & powershell.exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $Repo 'lab\driver\sign-filter.ps1') -Sys $unsigned -Pfx (Join-Path $Pd 'driver\oemcfg-filter.pfx') -Cer (Join-Path $Pd 'driver\oemcfg-filter.cer') 2>&1 | Out-String
    ($out -split "`r?`n" | Where-Object { $_ -match '^(signtool_arch|signtool_missing|cert_created|trusted_|sig_status|sig_subject_match)' } | ForEach-Object { Say ('  ' + $_.Trim()) })
    if ($LASTEXITCODE -ne 0) { throw 'driver signing failed - install the Windows SDK/WDK (signtool.exe) and re-run, or pass -SkipSign to copy files only' }
    Copy-Item -LiteralPath $unsigned -Destination $signed -Force
    Say ("signed_driver=" + (Test-Path -LiteralPath $signed) + " sig=" + (Get-AuthenticodeSignature -LiteralPath $signed).Status)
}

# 3) register the boot-start DiskDrive class upper filter
if (-not $NoInstall) {
    if (-not (Test-Path -LiteralPath $signed)) { throw 'signed driver missing (run without -SkipSign first)' }
    $out2 = & powershell.exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $Repo 'lab\driver\install-filter.ps1') -Action install -Built $signed 2>&1 | Out-String
    ($out2 -split "`r?`n" | Where-Object { $_ -match '^(isAdmin|service_existed|service_created|sc_create_rc|sc_config_rc|sys_swap|seed_preserved|upper_filters_after|upper_filters_ok|sys_file_after|reboot_required)' } | ForEach-Object { Say ('  ' + $_.Trim()) })
    if ($out2 -notmatch 'upper_filters_ok=True') { throw 'filter install failed (see output above)' }
    Say 'next: open kaspoof.exe -> New identity -> Apply -> Restart now'
    Say '      or CLI: powershell -File C:\OemCfgLab\lab\final\kaspoof.ps1 -Mode new-identity'
} else {
    Say 'no_install=True (files copied/signed only)'
}

# normal-app shortcut (double-click kaspoof.exe or Start Menu shortcut)
$appExe = Join-Path $Repo 'kaspoof.exe'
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
            $lnk = $wsh.CreateShortcut((Join-Path $d 'kaspoof.lnk'))
            $lnk.TargetPath = $appExe
            $lnk.WorkingDirectory = $Repo
            $lnk.Description = 'kaspoof'
            $lnk.IconLocation = ($appExe + ',0')
            $lnk.Save()
            $shortcutCount++
        }
    } catch { Say ('shortcut_error=' + $_.Exception.Message) }
    Say ("app_exe=" + $appExe + " shortcuts_created=" + $shortcutCount)
} else {
    Say 'app_exe_missing=True'
}
Say 'install_done=True'
