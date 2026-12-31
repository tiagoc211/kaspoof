# build-release.ps1 - build and package a versioned kaspoof release (G6/v2).
# Produces OutDir\kaspoof-<version>\ , kaspoof-<version>.zip, kaspoof-Setup-<version>.exe and sha256 files.
#
# V3.1 BYOVD (x64) / V3 Free (arm64): user-mode layers + UEFI SMBIOS loader + runtime disk filter
# loaded through a signed vulnerable driver (DSE stays ON, Secure Boot OFF).
# ARM64 keeps the user-mode-only V3 Free payload (no x64 vulnerable driver).
# Built from source under -Repo:
#   lab\CfgCtl.cpp, lab\ProcCtl.cpp, lab\uefi\OemCfgUefi.c
#   x64: lab\driver\OemCfgFilter.c, lab\driver\OemCfgNet.h, lab\driver\byovd\OemCfgLoader.cpp
# Use -UsePrebuilt to package existing binaries instead (or pass explicit paths).
#
# Layout of kaspoof-<version>\ (deployed by install-release.ps1):
#   install-release.ps1
#   app\sys\...              neutral runtime tree: host.ps1, displaycfg.ps1,
#                            netapply.ps1, audits/probes, uefi\ (stage.ps1,
#                            collect.ps1)
#   data\devctl.exe          user-mode identity layer
#   data\procmod.exe         process memory / thread-control layer
#   data\uefi\fwcfg-<arch>.efi        UEFI SMBIOS loader
#   data\drvldr.exe           BYOVD runtime loader (x64, embeds XORed
#                                           filter + vulnerable driver; no plain .sys)
#   SOURCE-HASHES.txt        sha256 of the source inputs used for this build
#   RELEASE-NOTES.txt
#   MANIFEST.txt             sha256 per packaged file
#
# V3 Free requires Secure Boot OFF only for the unsigned UEFI SMBIOS loader;
# DSE can stay ON and testsigning is not required.
param(
    [string]$Version = '5.0.1',
    [ValidateSet('x64', 'arm64')][string]$Arch = 'x64',
    [string]$OutDir = 'C:\ProgramData\Microsoft\Windows\CacheData\release',
    [string]$Repo = '',
    [string]$Cfgctl = '',
    [string]$Procctl = '',
    [string]$UefiX64 = '',
    [string]$FilterDriver = '',
    [string]$Loader = '',
    [string]$VulnDriver = '',
    [string]$BuildDir = 'C:\ProgramData\Microsoft\Windows\CacheData\release-build',
    [switch]$UsePrebuilt,
    [string]$NotesFile = ''
)
$ErrorActionPreference = 'Stop'
if (-not $Repo) { $Repo = Split-Path -Parent (Split-Path -Parent $PSScriptRoot) }
$suffix = if ($Arch -eq 'x64') { '' } else { '-' + $Arch }
$name = 'kaspoof-' + $Version + $suffix
$byovd = ($Arch -eq 'x64')

function Require-File([string]$path) {
    if (-not (Test-Path -LiteralPath $path)) { throw "missing input: $path" }
}

if ($UsePrebuilt) {
    if (-not $Cfgctl) { $Cfgctl = 'C:\ProgramData\Microsoft\Windows\CacheData\devctl.exe' }
    if (-not $Procctl) { $Procctl = 'C:\ProgramData\Microsoft\Windows\CacheData\procmod.exe' }
    if (-not $UefiX64) { $UefiX64 = 'C:\ProgramData\Microsoft\Windows\CacheData\uefi\fwcfg-' + $Arch + '.efi' }
    if ($byovd) {
        if (-not $FilterDriver) { $FilterDriver = 'C:\ProgramData\Microsoft\Windows\CacheData\driver\storflt.sys' }
        if (-not $Loader) { $Loader = 'C:\ProgramData\Microsoft\Windows\CacheData\drvldr.exe' }
        if (-not $VulnDriver) { $VulnDriver = 'C:\ProgramData\Microsoft\Windows\CacheData\driver\iqvw64e.sys' }
    }
    $need = @($Cfgctl, $Procctl, $UefiX64)
    if ($byovd) { $need += @($FilterDriver, $Loader, $VulnDriver) }
    foreach ($p in $need) { Require-File $p }
} else {
    $srcCfgCtl = Join-Path $Repo 'lab\CfgCtl.cpp'
    $srcProcCtl = Join-Path $Repo 'lab\ProcCtl.cpp'
    $srcUefi = Join-Path $Repo 'lab\uefi\OemCfgUefi.c'
    foreach ($p in @($srcCfgCtl, $srcProcCtl, $srcUefi)) { Require-File $p }
    $buildScripts = @(
        (Join-Path $Repo 'lab\build-cfgctl.ps1'),
        (Join-Path $Repo 'lab\build-procctl.ps1'),
        (Join-Path $Repo 'lab\uefi\build-uefi.ps1')
    )
    if ($byovd) {
        $srcFilter = Join-Path $Repo 'lab\driver\OemCfgFilter.c'
        $srcRuntime = Join-Path $Repo 'lab\driver\OemCfgRuntime.c'
        $srcRuntimeHdr = Join-Path $Repo 'lab\driver\OemCfgRuntime.h'
        $srcLoader = Join-Path $Repo 'lab\driver\byovd\OemCfgLoader.cpp'
        $srcVuln = Join-Path $Repo 'lab\driver\byovd\iqvw64e.sys'
        foreach ($p in @($srcFilter, $srcRuntime, $srcRuntimeHdr, $srcLoader, $srcVuln)) { Require-File $p }
        $srcFilterHeader = Join-Path $Repo 'lab\driver\OemCfgNet.h'
        $srcLoader = Join-Path $Repo 'lab\driver\byovd\OemCfgLoader.cpp'
        $srcVuln = Join-Path $Repo 'lab\driver\byovd\iqvw64e.sys'
        foreach ($p in @($srcFilter, $srcFilterHeader, $srcLoader, $srcVuln)) { Require-File $p }
        $buildScripts += @(
            (Join-Path $Repo 'lab\driver\build-filter.ps1'),
            (Join-Path $Repo 'lab\driver\byovd\build-loader.ps1')
        )
    }
    foreach ($b in $buildScripts) { Require-File $b }

    if (Test-Path -LiteralPath $BuildDir) { Remove-Item -LiteralPath $BuildDir -Recurse -Force }
    New-Item -ItemType Directory -Force -Path $BuildDir, (Join-Path $BuildDir 'uefi') | Out-Null
    Copy-Item -LiteralPath $srcCfgCtl -Destination (Join-Path $BuildDir 'CfgCtl.cpp') -Force
    Copy-Item -LiteralPath $srcProcCtl -Destination (Join-Path $BuildDir 'ProcCtl.cpp') -Force
    Copy-Item -LiteralPath $srcUefi -Destination (Join-Path $BuildDir 'uefi\OemCfgUefi.c') -Force

    function Invoke-BuildStep([string]$label, [string]$script, [string[]]$scriptArgs) {
        $out = & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $script @scriptArgs 2>&1 | Out-String
        if ($LASTEXITCODE -ne 0) { throw ("build step " + $label + " failed (rc=" + $LASTEXITCODE + "): " + $out.Trim()) }
        $last = @($out -split "`r?`n" | Where-Object { $_.Trim() } | Select-Object -Last 1)
        Write-Output ("build[" + $label + "]: " + $(if ($last.Count) { $last[0].Trim() } else { 'ok' }))
    }

    $uefiOutName = 'fwcfg-' + $Arch + '.efi'
    Invoke-BuildStep 'cfgctl' (Join-Path $Repo 'lab\build-cfgctl.ps1') @('-Arch', $Arch, '-Root', $BuildDir)
    Invoke-BuildStep 'procctl' (Join-Path $Repo 'lab\build-procctl.ps1') @('-Arch', $Arch, '-Root', $BuildDir)
    Invoke-BuildStep 'uefi' (Join-Path $Repo 'lab\uefi\build-uefi.ps1') @('-Arch', $Arch, '-Src', (Join-Path $BuildDir 'uefi\OemCfgUefi.c'), '-Out', (Join-Path $BuildDir $uefiOutName))
    if ($byovd) {
        Invoke-BuildStep 'filter' (Join-Path $Repo 'lab\driver\build-filter.ps1') @('-Src', $srcFilter, '-RuntimeSrc', $srcRuntime, '-Out', (Join-Path $BuildDir 'OemCfgFilter.sys'), '-Arch', 'x64')
        Invoke-BuildStep 'loader' (Join-Path $Repo 'lab\driver\byovd\build-loader.ps1') @('-Src', $srcLoader, '-Out', (Join-Path $BuildDir 'OemCfgLoader.exe'), '-FilterSys', (Join-Path $BuildDir 'OemCfgFilter.sys'), '-VulnSys', $srcVuln, '-Arch', 'x64')
        Invoke-BuildStep 'filter' (Join-Path $Repo 'lab\driver\build-filter.ps1') @('-Src', $srcFilter, '-Out', (Join-Path $BuildDir 'storflt.sys'), '-Arch', 'x64')
        Invoke-BuildStep 'loader' (Join-Path $Repo 'lab\driver\byovd\build-loader.ps1') @('-Src', $srcLoader, '-Out', (Join-Path $BuildDir 'drvldr.exe'), '-FilterSys', (Join-Path $BuildDir 'storflt.sys'), '-VulnSys', $srcVuln, '-Arch', 'x64')
    }

    $Cfgctl = Join-Path $BuildDir 'devctl.exe'
    $Procctl = Join-Path $BuildDir 'procmod.exe'
    $UefiX64 = Join-Path $BuildDir ('fwcfg-' + $Arch + '.efi')
    $need = @($Cfgctl, $Procctl, $UefiX64)
    if ($byovd) {
        $FilterDriver = Join-Path $BuildDir 'storflt.sys'
        $Loader = Join-Path $BuildDir 'drvldr.exe'
        $VulnDriver = Join-Path $Repo 'lab\driver\byovd\iqvw64e.sys'
        $need += @($FilterDriver, $Loader, $VulnDriver)
    }
    foreach ($p in $need) { Require-File $p }
}

$stage = Join-Path $OutDir $name
if (Test-Path -LiteralPath $stage) { Remove-Item -LiteralPath $stage -Recurse -Force }
New-Item -ItemType Directory -Force -Path $stage, (Join-Path $stage 'app\sys\uefi'), (Join-Path $stage 'data\uefi') | Out-Null

function Copy-Into([string]$src, [string]$rel) {
    if (-not (Test-Path -LiteralPath $src)) { throw "missing input: $src" }
    $dst = Join-Path $stage $rel
    $dir = Split-Path -Parent $dst
    if (-not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Force -Path $dir | Out-Null }
    Copy-Item -LiteralPath $src -Destination $dst -Force
}

# installer
Copy-Into (Join-Path $Repo 'lab\final\install-release.ps1') 'install-release.ps1'

# runtime tree (neutral names: app\sys\...)
Copy-Into (Join-Path $Repo 'lab\final\kaspoof.ps1') 'app\sys\host.ps1'
$runtimeMap = @{
    'edid-override.ps1' = 'displaycfg.ps1'
    'netcfg.ps1' = 'netapply.ps1'
    'consistency-check.ps1' = 'diag.ps1'
    'full-audit.ps1' = 'full-audit.ps1'
    'leak-audit.ps1' = 'audit-r.ps1'
    'fs-leak-audit.ps1' = 'audit-f.ps1'
    'footprint-audit.ps1' = 'footprint.ps1'
    'uefi-audit.ps1' = 'uefi-audit.ps1'
    'ioctl-fuzz.ps1' = 'ioctl-fuzz.ps1'
    'wow64-probe.ps1' = 'wow64-probe.ps1'
    'disk-probe.ps1' = 'disk-probe.ps1'
}
foreach ($t in @($runtimeMap.Keys)) {
    Copy-Into (Join-Path $Repo ('lab\' + $t)) ('app\sys\' + $runtimeMap[$t])
}
foreach ($t in 'stage-uefi.ps1', 'collect-uefi.ps1') {
    $dstName = if ($t -eq 'stage-uefi.ps1') { 'stage.ps1' } else { 'collect.ps1' }
    Copy-Into (Join-Path $Repo ('lab\uefi\' + $t)) ('app\sys\uefi\' + $dstName)
}

# binaries (x64 / arm64)
Copy-Into $Cfgctl 'data\devctl.exe'
Copy-Into $Procctl 'data\procmod.exe'
Copy-Into $UefiX64 ('data\uefi\fwcfg-' + $Arch + '.efi')
if ($byovd) {
    Copy-Into $Loader 'data\drvldr.exe'
}
$iconFile = Join-Path $Repo 'lab\final\kaspoof.ico'
Require-File $iconFile
Copy-Into $iconFile 'app\app.ico'

# normal-app launcher (WinExe, requireAdministrator, no console)
# Prefer Roslyn csc from VS Build Tools so /deterministic works; fall back to
# the .NET Framework csc only if Roslyn is not installed.
$csc = $null
$cscDeterministic = $false
$vswhere = 'C:\Program Files (x86)\Microsoft Visual Studio\Installer\vswhere.exe'
if (Test-Path -LiteralPath $vswhere) {
    $vs = & $vswhere -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath | Select-Object -First 1
    if ($vs) {
        foreach ($rel in @('MSBuild\Current\Bin\Roslyn\csc.exe', 'MSBuild\Current\Bin\Roslyn\bincore\csc.exe')) {
            $cand = Join-Path $vs $rel
            if (Test-Path -LiteralPath $cand) { $csc = $cand; $cscDeterministic = $true; break }
        }
    }
}
if (-not $csc) {
    foreach ($cand in @(
        (Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'),
        (Join-Path $env:WINDIR 'Microsoft.NET\Framework\v4.0.30319\csc.exe')
    )) {
        if (Test-Path -LiteralPath $cand) { $csc = $cand; break }
    }
}
if (-not $csc) { throw 'csc.exe (.NET Framework 4.x) not found; cannot build application launcher' }
$cscFlags = @('/nologo')
if ($cscDeterministic) { $cscFlags += '/deterministic+'; $cscFlags += '/debug-' }
$launcherSrc = Join-Path $Repo 'lab\final\KaspoofLauncher.cs'
$launcherManifest = Join-Path $Repo 'lab\final\KaspoofLauncher.manifest'
Require-File $launcherSrc
Require-File $launcherManifest
$launcherExe = Join-Path $stage 'app\winapp.exe'
$cout = & $csc @cscFlags /target:winexe /optimize+ "/win32manifest:$launcherManifest" "/win32icon:$iconFile" /r:System.Windows.Forms.dll "/out:$launcherExe" $launcherSrc 2>&1 | Out-String
if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $launcherExe)) {
    throw ("launcher build failed: " + $cout.Trim())
}
Write-Output ("built_launcher=" + $launcherExe + " csc=" + (Split-Path $csc -Leaf) + " deterministic=" + $cscDeterministic)

# optional docs (copied only when present)
$docCount = 0
foreach ($d in @('README.md', 'docs\v2-roadmap.md', 'docs\release-steps.md', 'docs\audit-coverage-matrix.md', 'docs\decisions.md', 'docs\residuals.md', 'docs\threat-model.md', 'docs\token-formats.md', 'docs\signing.md', 'docs\rename-plan.md', 'docs\rnd-notes.md', 'docs\v2-plan.md')) {
    $p = Join-Path $Repo $d
    if (Test-Path -LiteralPath $p) {
        $rel = if ($d -eq 'README.md') { 'README.md' } else { 'docs\' + (Split-Path $d -Leaf) }
        Copy-Into $p $rel
        $docCount++
    }
}
if ($NotesFile -and (Test-Path -LiteralPath $NotesFile)) { Copy-Into $NotesFile 'RELEASE-NOTES.md' }

# Version stamps (deterministic) let installer/status/preflight/verify detect
# legacy or mixed-version installs (e.g. 5.0.1 runtime vs old ProgramData).
$versionText = "version=" + $Version + "`r`n"
foreach ($vrel in @('VERSION.txt', 'OemCfgLab\VERSION.txt', 'OemCfgData\VERSION.txt')) {
    $vpath = Join-Path $stage $vrel
    $vdir = Split-Path -Parent $vpath
    if (-not (Test-Path -LiteralPath $vdir)) { New-Item -ItemType Directory -Force -Path $vdir | Out-Null }
    [IO.File]::WriteAllText($vpath, $versionText, [Text.Encoding]::ASCII)
}

$sourceHashLines = @()
$sourceList = @('lab\CfgCtl.cpp', 'lab\ProcCtl.cpp', 'lab\uefi\OemCfgUefi.c', 'lab\final\kaspoof.ps1', 'lab\final\kaspoof.ico', 'lab\netcfg.ps1', 'lab\edid-override.ps1', 'lab\consistency-check.ps1', 'lab\footprint-audit.ps1', 'lab\full-audit.ps1', 'docs\audit-coverage-matrix.md')
if ($byovd) { $sourceList += @('lab\driver\OemCfgFilter.c', 'lab\driver\byovd\OemCfgLoader.cpp', 'lab\driver\byovd\iqvw64e.sys') }
foreach ($s in $sourceList) {
    $sp = Join-Path $Repo $s
    if (Test-Path -LiteralPath $sp) {
        $h = (Get-FileHash -LiteralPath $sp -Algorithm SHA256).Hash.ToLower()
        $sourceHashLines += ($h + '  ' + ($s -replace '\\', '/'))
    }
}
Set-Content -LiteralPath (Join-Path $stage 'SOURCE-HASHES.txt') -Value $sourceHashLines -Encoding ASCII

$notes = @(
    ('kaspoof ' + $Version + ' - HWID Lab release (' + $(if ($byovd) { 'x64 BYOVD experimental' } else { 'ARM64 V3 Free user-mode only' }) + ')'),
    'built: reproducible (source hashes in SOURCE-HASHES.txt)',
    'x64 loader V4: manual mapping (no service/NtLoadDriver for OemCfgFilter; DSE never toggled).',
    'x64 stealth: filter/vulnerable driver embedded XOR in loader (no plain .sys installed),',
    '  no loader.log, random temp file + service name for the vulnerable driver, wipe/delete,',
    '  mapped filter PE header wiped in kernel memory, seed stored in an existing Windows key.',
    '  V4.1 trace cleanup: PiDDBCacheTable, CI hash bucket list, MmUnloadedDrivers and WdFilter',
    '  RuntimeDriversList cleaned while volatile driver is loaded; same-name temp file overwritten;',
    '  filter strings XOR-decoded and control device/symlink names derived from the seed.',
    '  V4.2 loader hardening: sensitive loader strings XOR-decoded at runtime, rolling-XOR embedded',
    '  payloads, random executable pool tag per load, no fixed temp/service-name prefix.',
    '  V4.3: disk filter seed moved out of HKLM\SOFTWARE\OemCfg into the existing',
    '  CurrentVersion\Multimedia\SystemProfile key (value LastProfileUpdate); legacy key removed.',
    '  V4.4: disk/partition layout IOCTLs patched: GPT DiskId, GPT/MBR partition GUIDs and MBR',
    '  disk signature are seed-derived consistently across Get-Disk/Get-Partition/MSFT_* WMI.',
    '  V4.5: raw low-offset disk reads containing a primary GPT header are patched in the filter',
    '  (DiskGUID, partition GUIDs when full entry array present, MBR signature, GPT CRCs fixed).',
    '  V4.5.1: filter also patches Storage Spaces spaceport drive-info replies so Get-PhysicalDisk.UniqueId matches Get-Disk; load-driver refreshes the provider cache.',
    '  V4.5.2: CfgCtl diskpnp derives Enum\SCSI value surfaces (FriendlyName/DeviceDesc/HardwareID/',
    '  CompatibleIDs/Mfg) from the mirror model; PnP instance ID/Enum key path remains residual.',
    '  V4.5.3: NTFS backup boot sector volume serial (last logical sector) patched, verified, journaled and restored with the primary VBR.',
    '  V4.5.4: MountedDevices \??\Volume{GUID} aliases renamed to seed-derived GUIDs (drive letters and DMIO data unchanged).',
    '  V4.5.5: raw disk reads also patch validated backup GPT headers/full entry arrays and MBR-only sector 0; partial arrays untouched.',
    '  V4.5.6: filter derives storage adapter serial/FRU/NVMe namespace IDs; CfgCtl scrubs identifier-named storage controller registry values.',
    '  V4.5.7: permanent NIC MAC reported as residual; exact MAC copies in adapter/NDI/Enum/Control/NetworkCards registry scrubbed and journaled.',
    '  V4.5.8: CfgCtl nicpnp derives network-class/Enum display, vendor and HardwareID copies (binding values untouched).',
    '  V4.5.9: DUID, NDI defaults, stale NetworkList signature MAC/DNS suffix scrubbed; deep-clean targeted cleanup, event-log wipe opt-in.',
    '  V4.5.10: GPU registry PCI identity copies (HardwareID/CompatibleIDs/MatchingDeviceId) derived as decoys; PNPDeviceID/Enum path residual.',
    '  V4.5.11: GPU VBIOS registry values (BiosString/VideoBiosVersion/VideoBiosDate) derived and re-scrubbed after boot; NVAPI/PCI residual.',
    '  V4.5.12: monitor Enum\DISPLAY registry values and stale keys scrubbed from derived EDID; active PnP key path/kernel PNPDeviceID residual.',
    '  V4.5.13: cached TPM EK leaf certificates (EKCertStore/EKCertStoreECC) and EKPub registry caches scrubbed journaledly; hardware TPM residual.',
    '  V4.5.14: SMBIOS Type 2/3/4/11/22 fields, cached OEM registry copies and stale UUID keys scrubbed; ACPI/MSDM tables remain unmodified.',
    '  V4.5.15: cosmetic CPU ProcessorNameString and microcode registry caches derived and re-scrubbed after boot; CPUID/hardware specs residual.',
    '  V4.5.16: SMBIOS Type 17 memory manufacturer/serial/asset/part/firmware/JEDEC IDs derived; direct SPD SMBus reads remain original.',
    '  V4.5.17: SMBIOS Type 2/3 asset + Type 3 OEM field derived; UEFI report/raw diagnostics opt-in and stale files removed; generic boot description.',
    '  V4.5.18: SMBIOS Type 3 Chassis Serial Number derived for any non-empty value (including placeholder "Chassis Serial Number"); cached chassis serial copies synced.',
    '  V4.5.19: TPM EK cache scrub re-runs after boot via scrub-net/OemCfgNetScrub; TPM-off/absent is handled cleanly and stale Endorsement caches are still removed; --skip-tpm honored in journal; hardware EK/TPM2 challenge residual remains if TPM stays enabled in firmware.',
    '  V4.5.20: corrected storage property/protocol IDs (AdapterSerial=57, NVMe=3), canonical storage-id derivations across surfaces, UEFI/CfgCtl placeholder parity, strict 1-63 printable-ASCII seed contract with fail-closed driver/loader, write-ahead/transactional EDID+netcfg journals with safe planned-orphan recovery, stage-verification/rollback and strict unified status, security baseline restore, locale-resilient bcdedit/VSS + dynamic ESP mount letter, and volume-GUID identity checks before VBR restore writes.',
    '  V4.5.21: storage filter architecture v2: PnP GUID_DEVINTERFACE_DISK notifications attach hot-plugged/new disks (including disk numbers above the bounded initial scan) with dedupe tracking, a coalesced KTIMER/KDPC retry worker attaches later spaceport, NVMe admin Identify via IOCTL_STORAGE_PROTOCOL_COMMAND, SAT ATA PASS-THROUGH 0x85/0xA1 IDENTIFY, VPD 0x89 ATA Information, and new stats counters.',
    '  V4.5.22: OemCfgPhase2Load scheduled task (SYSTEM boot/logon trigger with bounded retries) runs an idempotent auto-load-driver mode after reboot to load the x64 BYOVD disk filter and refresh storage provider cache/spaceport; manual load-driver detects already-loaded matching seed and refreshes/no-ops; task registered on apply/repair/upgrade and removed on restore/uninstall/rollback; sanitized booleans/counts/rc logged to phase2-autoload.log; status/preflight/JSON report task state; early pre-task user-mode/EDR still sees original disk (two-phase residual).',
    '  V4.5.23: removed automatic Phase 2 auto-load task/mode/status; two-phase is manual again (Apply -> Restart -> load-driver), keeping idempotent manual load-driver + storage cache sync and cleaning legacy OemCfgPhase2Load task/log on upgrade/apply/restore.',
    '  V4.5.24: realistic global-unicast MAC derivation: preserve valid adapter/gateway OUI and derive last 3 bytes from versioned SHA-256 hwidlab/net/v2/ (retry on collision, never original); LAA/multicast/all-zero/all-FF/zero-or-FF OUI originals use a deterministic curated real globally administered OUI fallback keyed by seed/original (no 02: LAA fallback and no bit-cleared fake OUI); netcfg journal/restore/reapply/idempotence unchanged (always re-derives from journaled original); CfgCtl ARP/gateway, NetworkList signature cache, DHCP gateway cache and DHCPv6 DUID link-layer use matching derivation; Ndi default + registry copies aligned; NDIS PermanentAddress miniport cache remains residual. Validation fix: wireless/Native 802.11 adapters (MediaType 802.11 / NdisPhysicalMedium 9 / Wi-Fi|Wireless|WLAN name or description) derive the same canonical MAC with the LAA bit (0x02) set on the first octet so Windows honors NetworkAddress; Ethernet stays globally administered, CfgCtl gateway/DUID remain global.',
    '  V4.5.25: per-disk realistic storage firmware revision: versioned "revision-v2" domain derives a deterministic 8-char canonical token per disk (normalized original revision prefix shared across NVMe Identify FR 8B, ATA firmware 8B, descriptor ProductRevision, STORAGE_HW_FIRMWARE_INFO Revision[16] NUL-padded and SCSI INQUIRY 4B prefix; zero/short/placeholder revisions fall back to model/serial context), mirrored by CfgCtl diskpnp; no global 4-char token or 4-char+padding in 8-byte fields.',
    '  V4.5.26: SMBIOS remaining field coverage: Type 0 BIOS vendor/version/release date (valid date-shaped derivation), Type 1/2/3 manufacturer/product/version and Type 4 processor manufacturer/version strings; per-field domains with occurrence-indexed Type 2/3/4/22 structures; Type 3 chassis serial v4.5.18 policy preserved; Processor Family/CPUID/SPD/ACPI remain hardware residuals; CfgCtl derives cached SystemInformation/BIOS/HardwareConfig copies only when existing values match firmware originals (empty/placeholder skipped).',
    '  V4.5.27: GPU registry PCI/display decoys now select deterministic real-GPU catalog identities (known vendor VEN preserved, matching model/vendor/type display strings per display class key, journaled/restored/scrubbed idempotently); monitor Enum\DISPLAY EDID scrub audit replaces all block-0 0xFC/0xFF descriptors and consistency reports GPU/monitor values as hashes/counts only; direct PCI/DXGI/NVAPI/NVML/driver-version and active PnP key paths remain residual. Validation fix: spaceport GET_DRIVE_INFO parses the +0xA58 identifier table (NumberOfIdentifiers/Size/ListOffset) and derives binary STORAGE_IDENTIFIER payloads (SATA/RAID 8-byte NAA), fixing Get-PhysicalDisk.UniqueId drift when preceding variable-length strings move the list; legacy +0xCAA raw fallback retained for older/synthetic records.',
    '  V5.0.1: firmware/UEFI layer: copy-on-write ACPI namespace rewrite (RSDP/XSDT/RSDT/DSDT/SSDT/FADT/table OEM IDs + checksums, FADT DSDT pointers), MSDM product-key derivation (validated OA3 shape), SLIC header identity, vendor AML _HID/_CID PNP derivation, config acpi/acpi_msdm/acpi_pnp gates, validation/verify fail-safe; SystemUUID NVRAM sync (layout detect/readback/OCF1 backup+restore, nvram gate), Boot####/BootOrder/BootCurrent/BCD v1/WinRE/ESP footprint audit, firmware EK cache vs live TPM EK hash/boolean, loader staging relocated to neutral \EFI\Microsoft\Boot\bootres.efi + OCF1-obfuscated bootres.dat, legacy \EFI\OemCfg cleanup, duplicate/legacy entry removal, Secure Boot-off guard, stale diagnostics cleanup, report/collect no raw seed/IDs; consistency/audit ACPI hashes/checksums/MSDM shape + host vectors; real-hardware validation pending.',
    '  V5.1 live GPU/monitor layer: CfgCtl extends the journaled GPU UUID/registry layer with board serial, driver version/date (string + FILETIME), WMI Win32_VideoController metadata copies, binary UTF-16 caches and obfuscated gpu-live-map.dat (removed on rollback/restore/deep-clean); OemCfgLoader loads the map into OemCfgFilter via IOCTL so the runtime kernel filter patches GPU vendor IOCTL replies (GPU-<uuid> tokens, canonical/binary UUID map, board serial/driver-version/date/PCI/display string map), PnP query-ID device paths (PNPDeviceID/Enum key path after re-enumeration), PCI config space VEN/DEV/SUBSYS/REV reads, monitor EDID block-0 replies/extension-preserving and monitor ID/WMI queries; edid-override scrubs binary UTF-16 monitor PnP caches and adds live EDID/monitor-ID metadata; consistency reports hashes/counts/booleans plus kernel attach/patch counters and WMI driver/monitor checks; restore removes map/overrides; live boot-enumerated PNP key paths and opaque vendor/firmware ROM identifiers remain documented residuals.',
    '  V5.1 live GPU/monitor layer: CfgCtl extends the journaled GPU UUID/registry layer with board serial, driver version/date (string + FILETIME), WMI Win32_VideoController metadata copies, binary UTF-16 caches and obfuscated gpu-live-map.dat (removed on rollback/restore/deep-clean); OemCfgLoader loads the map into OemCfgFilter via IOCTL so the runtime kernel filter patches GPU vendor IOCTL replies (GPU-<uuid> tokens, canonical/binary UUID map, board serial/driver-version/date/PCI/display string map), PnP query-ID device paths (PNPDeviceID/Enum key path after re-enumeration), PCI config space VEN/DEV/SUBSYS/REV reads, monitor EDID block-0 replies/extension-preserving and monitor ID/WMI queries; edid-override scrubs binary UTF-16 monitor PnP caches and adds live EDID/monitor-ID metadata; consistency reports hashes/counts/booleans plus kernel attach/patch counters and WMI driver/monitor checks; restore removes map/overrides; live boot-enumerated PNP key paths and opaque vendor/firmware ROM identifiers remain documented residuals. Plausibility: NVIDIA GPU UUIDs use driver SHA1 v5 (PDI/chipId), AMD unique_id only when existing 16-hex (GFX9+), board-serial placeholders skipped, EDID registered PNP/valid product/paired serials/week-year/all-block checksums, EAC class0000/CPU cache and FACEIT NVIDIA UUID/monitor checks in consistency.',
    '  V5.0.1: restore hotfix: registry value restore recreates the self-healing SYSTEM\HardwareConfig\Current key if deep-clean/trace purge removed it after apply; deep-clean skips deleting Current/LastConfig while cfg-journal.dat is active; restore/mac/edid/smbios native calls run with EAP=Continue and a non-zero cfgctl restore rc is surfaced with the journal kept instead of aborting on stderr.',
    '  V5.0.1 disk/volume full coverage: driver raw GPT/MBR read patching now handles buffered (non-MDL) and chained-MDL reads, per-disk cached partial/entry-array-only views with consistent derived GPT array/header CRCs, Spaceport identifier CodeSet 2/3/4 payloads plus GUID tokens, ATA WWN and ProtocolSpecific ATA Identify, NVMe IEEE OUI; CfgCtl scrubs/derives Services\disk|partmgr|EhStorClass|volsnap|volmgr|USBSTOR Enum paths, Enum\STORAGE\Volume(+Snapshot) values, DeviceClasses/volume-class value copies, ContainerIDs + DeviceContainers keys, per-user MountPoints2 keys and USBSTOR serial paths, replayed idempotently from the journal; MountedDevices alias names renamed while binary volume IDs stay original for boot safety (documented residual: needs boot-start filter or on-disk GPT/MBR rewrite, not attempted); user-mode disk/volume layers run on ARM64 too; supplemental EAC/HWID coverage adds HARDWARE\DEVICEMAP\Scsi LUN Identifier/SerialNumber scrubbing, printable non-blank/space-padded NVMe 20B SN + 40B MN/real model capacity-class fallbacks with no NUL/blank/000...000, unique non-zero GPT GUIDs/valid CRCs, and DeviceMap/BCD/CPU consistency reporting; BCD store is not raw-edited (boot-critical), and PNPDeviceID/kernel Enum key paths, NDIS/raw bus and server-side identity remain kernel/bus-only.',
    '  V5.0.1: network apply fix: define $restartName from the resolved adapter name in the apply loop (review regression left it undefined, causing Get-NetAdapter -Name $null ParameterBindingValidationException after the first adapter); apply now completes all selected adapters including renamed/non-ASCII names, with rollback/revert covered.',
    '  V5.0.1: TPM attestation layer: CfgCtl journal/restore + boot re-scrub now covers Endorsement EKCert/EKPub caches, Admin SRKPub/WindowsAIKPub/PlatformQuoteKeys values/subkeys + IntermediateCACertStore Certificates entries, and Windows measured-boot log files (file journal records); consistent with TPM on/off. Opt-in UEFI tpm=hide (kaspoof -HideTpm, BitLocker-guarded, default off) builds a relocated ACPI XSDT/RSDT copy without TPM2/TCPA tables (valid checksums) and drops SMBIOS Type 43 on the patched copy; restore/probe boot restores TPM visibility. Read-only diagnostics cover local TPM inventory presence (state/mfg/fw/spec, live EK key/cert counts, EKPub SHA-8, Admin/AIK/quote/IntermediateCA, measured logs) without raw keys/certs/thumbprints/issuers; no EK/cert chain is fabricated, and the firmware NVRAM EK copy remains a hardware residual. Hardware-rooted EK/AIK/SRK/PCR/direct TPM-TBS challenges (incl. FACEIT EK SHA-256) remain residual while TPM is enabled and not hidden; EAC/FACEIT/Ricochet/ACE require TPM2+Secure Boot and Vanguard/EA may require IOMMU/VBS/HVCI (kaspoof needs Secure Boot OFF/clears VBS/HVCI/blocklist, so these are reported honestly, not spoofed); Windows Hello NGC containers/owner auth/BitLocker/root CA stores untouched; consistency/audit/status report counts/booleans only.',
    '  kernel runtime hook prototype (post-5.0.1 layer): reusable OemCfgRuntime.c/.h linked into the BYOVD-mapped filter: x64 inline detour planner/trampoline (rel32 or 14-byte absolute indirect jump, strict decoder, rejects control-flow/unsupported/out-of-range RIP-relative prologues), writable-MDL alias + KeIpiGenericCall cross-CPU barrier, exact-byte restore guard, journaled kernel data-patch engine with expected-byte guard/idempotence/exact restore, PE export resolver for follow-up driver hooks, init self-test of hook+trampoline+patch+guard+restore, stats fields appended after the v4.5.21 prefix (loader stats prints runtime_*), live restore-all IOCTL on unload (filter stays attached), DSE ON/manual two-phase/no auto-load/no Defender-tamper/no C2/license; docs/kernel-runtime-hooks.md feasibility matrix (CPUID requires hypervisor/SMM/firmware; PatchGuard-protected text/tables excluded; NDIS/WMI/GPU/SMBus/ACPI targets need per-surface resolvers/decoders and are documented residual/hardware-backed); host decoder/plan/journal vectors normal+ASAN/UBSAN.',
    '  kernel runtime hook prototype (post-5.0.1 layer): reusable OemCfgRuntime.c/.h linked into the BYOVD-mapped filter: x64 inline detour planner/trampoline (rel32 or 14-byte absolute indirect jump, strict decoder, rejects control-flow/unsupported/out-of-range RIP-relative prologues), writable-MDL alias + KeIpiGenericCall cross-CPU barrier, exact-byte restore guard, journaled kernel data-patch engine with expected-byte guard/idempotence/exact restore, PE export resolver for follow-up driver hooks, init self-test of hook+trampoline+patch+guard+restore, stats fields appended after the v4.5.21 prefix (loader stats prints runtime_*), live restore-all IOCTL on unload (filter stays attached), DSE ON/manual two-phase/no auto-load/no Defender-tamper/no C2/license; docs/kernel-runtime-hooks.md feasibility matrix (CPUID requires hypervisor/SMM/firmware; PatchGuard-protected text/tables excluded; NDIS/WMI/GPU/SMBus/ACPI targets need per-surface resolvers/decoders and are documented residual/hardware-backed); host decoder/plan/journal vectors normal+ASAN/UBSAN; EAC supplement: kernel WMI query wrapper IoWMIOpenBlock/IoWMIQueryAllData (no interception), seed-derived journaled SharedUserData+0x274 ProcessorFeatures tail derivation (defined PF 0..45 preserved, 0/1 shape, exact restore; direct CPUID residual), HookInstallExport helper, loader KLDR FullDllName+BaseDllName clear/buffer scrub so MiRememberUnloadedDriver skips MmUnloadedDrivers preserving MmLastUnloadedDriver list consistency; no unknown TCP/Nsi/NetIo filters; ETW/CI/pool-scan residuals and EAC direct-registry gaps DeviceMap\Scsi/WAT AdminObject Store MachineId documented in docs/kernel-runtime-hooks.md.',
    '  V5.0.1: status/verify/preflight/repair/install robustness: empty/corrupt MAC/cfgctl journals are reported as ignored stale files and never flip ORIGINAL status to PARTIAL/PENDING; UEFI firmware state reports duplicate/stale probe entries and stale bootsequence with repair/uninstall cleanup and stage-uefi stale-entry removal; consistency-check treats ORIGINAL baseline variances (ProductId copies, disk WMI model, GPU DriverDesc/AdapterString, SMBIOS/registry caches, NIC/monitor/netprof baselines) as explicit INFO residual while ACTIVE journal mismatches stay FAIL; preflight reports admin/Secure Boot/TPM/BitLocker/testsigning+DSE/HVCI+VBS/AV+exclusions/vulnerable-driver-blocklist plus version stamps; mixed-version detection compares 5.0.1 runtime/ProgramData VERSION.txt stamps and installed script; Invoke-Repair checks cfgctl restore/apply rc via native capture; installer/upgrade/uninstall remove stale runtime/ProgramData files, legacy services/tasks and write/verify version stamps.',
    '  V5.0.1: anti-cheat posture and EAC/ACE path coverage: explicit preflight/posture mode reports Secure Boot/TPM2/IOMMU-DMA capability/Kernel DMA protection/CI policy enforcement/virtualization level/memory-encryption-MSR residual with honest warnings (modern AC may require secure boot+TPM2+IOMMU+DMA guard+VBS/HVCI and may flag disabled security features or unsigned UEFI/BYOVD; no fake compliance); CfgCtl journals/derives WAT AdminObject\Store MachineId and Hardware\DeviceMap\Scsi Identifier/SerialNumber (mirrors disk model/serial derivation, scrub-net replay) alongside SusClientId/SusClientIdValidation; consistency-check reports WAT/SusClientId shapes+hashes, SusClientIdValidation length/hash, DeviceMap\Scsi model/serial match counts, and read-only KUSER_SHARED_DATA (SharedUserData) ProcessorFeatures hash as residual.',
    '  V5.0.1: CPU/SPD identity layer: shared 16-profile CPU catalog (Intel/AMD/ARM/virtual/generic; seed-selected hwidlab/cpu-profile/v2, suffix preserved, collision advance) aligned across CfgCtl journaled registry/WMI caches (ProcessorNameString, Identifier, VendorIdentifier, ProcessorId, FeatureSet, ~MHz, microcode revisions, PROCESSOR_* env copies; scrub-net replay; logs hide derived CPU IDs), UEFI + live SMBIOS Type 4 (family/family2/CPUID ProcessorId/version/manufacturer/clocks/cores/threads) and Type 7 cache sizes, x64 BYOVD helper virtual CPUID provider + safe virtualized DDR4 SPD cache/read/patch for SMBus 0x50..0x57 (control IOCTLs 0x00222008/0x00222004/0x0022200C; DSE ON, Secure Boot OFF, no firmware flash), CPU/SPD consistency booleans/hashes only; residuals: direct ring-3 CPUID not trapped globally (hypervisor/firmware needed), direct MSR/core/clock/live env hardware-backed, direct SMBus port/MMIO reads by third-party kernel drivers bypass virtual SPD cache, SPD writes/DDR5 1024B not attempted, ARM64 user-mode/UEFI only.',
    '  V5.0.1: activation/SPP local coverage extension: opt-in --product-keys (DPID3/DPID4 CDKeyBytes PKEY2009 marker/hashes/CRC32 + BackupProductKeyDefault/BackupProductKey, journaled/scrubbed), opt-in --spp-tokens (journaled byte-exact backup/restore tokens.dat/data.dat/cache.dat; tokens.dat v3 same-length metadata rewrite with recomputed content/block/global SHA-256; sppsvc stop/start; data.dat encrypted/integrity-protected backup/restore only), default-on local MSA/GDID IdentityCRL LID/PUID/GDID/DeviceId/Property + NegativeCache + OneSettings/DiagTrack/telemetry caches (--skip-msa opt-out), expanded ProductId copies + WOW MSLicensing + SPP ClientMachineID; consistency reports product-key/token-store/WMI/SPP/MSA/telemetry hashes/counts only; server-side MSA/activation identities, firmware ACPI MSDM and encrypted physical store derived WMI state cannot be changed locally.',
    '  V5.0.1: supplemental EAC/HWID activation surfaces: WAT AdminObject Store MachineId; Windows Update SusClientId/PingID/ClientId/WUClientId/AccountDomainSid native+WOW and SusClientIdValidation drop-on-rotate (scrub re-drops); opt-in --machine-sid SECURITY/SAM machine SID + local ProfileList SID key moves with journal/restore (high risk, default skipped); DUID/OneSettings caches; BCD object GUIDs boot-critical reported hash/count only (not rewritten) and server-side identities impossible locally.',
    '  V5.0.1: restore hotfix: registry value restore recreates the self-healing SYSTEM\HardwareConfig\Current key if deep-clean/trace purge removed it after apply; deep-clean skips deleting Current/LastConfig while state1.dat is active; restore/mac/edid/smbios native calls run with EAP=Continue and a non-zero cfgctl restore rc is surfaced with the journal kept instead of aborting on stderr.',
    '  V5.0.1: network apply fix: define $restartName from the resolved adapter name in the apply loop (review regression left it undefined, causing Get-NetAdapter -Name $null ParameterBindingValidationException after the first adapter); apply now completes all selected adapters including renamed/non-ASCII names, with rollback/revert covered.',
    '  V5.0.1: footprint/detection-tell hardening: seed-at-rest v2 token (seedv2=s2:<hex>, shared UEFI/CfgCtl/PowerShell/driver/loader) replaces plaintext seed on ESP fwcfg.dat and in the registry LastProfileUpdate value; no raw seed is printed in status/log/JSON/journals/backups/profiles; loader/cfgctl/netcfg/edid/stage receive seed via stdin (no seed in process command line) and loader wipes copies; neutral runtime layout C:\ProgramData\Microsoft\Windows\CacheData + app\sys (devctl.exe, procmod.exe, drvldr.exe, fwcfg.efi), hidden neutral scheduled task WindowsCacheMaintenance, neutral ESP path \EFI\System\fwcfg.efi + generic Windows Boot Manager description, neutral winc: control device prefix, neutral journal/backup/profile headers; install/apply/restore/deep-clean migrate or remove legacy OemCfg paths/tasks/services/ESP; deep-clean defaults cover user MRU/Recent/JumpLists/PS history/CrashDumps/WER/SetupAPI/Prefetch ReadyBoot/targeted event-log channels/Explorer cache/temp; footprint-audit + consistency footprint checks; no Defender RTP/IOAV/tamper disabling and no C2/license server.',
    '  V5.0.1: residual footprint limits documented: s2 token is machine-local obfuscation (not a hardware secret), active seed exists in process memory during apply, neutral ESP path/fwcfg.dat remains visible in NVRAM/ESP (unsigned UEFI boot app), pre-existing OS/EDR telemetry, hardware-backed surfaces (TPM/ACPI/CPUID/SPD/NDIS/GPU/firmware) and the mapped kernel filter until reboot remain residuals; full event-log wipe/VSS/USN purge stay opt-in.',
    '  V5.0.1: supplemental detection-research hardening: registry mutation pacing (4ms) in CfgCtl/netcfg/edid softens ETW-visible write/delete bursts against SMBIOS/ACPI/network/Bluetooth/class paths; consistency/footprint audit verifies no unknown network filter bindings on Tcp/Nsi/NetIo/network class paths; filter patch pool tag is seed-derived (no constant tag); loader best-effort clears MmLastUnloadedDriver when exported and reports trace_last_unloaded while keeping PiDDBCacheTable/CI hash/MmUnloadedDrivers/WdFilter cleanup results honest; deep-clean adds Steam local logs/htmlcache/loginusers.vdf, MuiCache/FeatureUsage MRU, LogonUI last-user hints and DeviceMetadataCache; ETW/kernel driver-load telemetry, vulnerable-driver CI/blocklist telemetry, mapped filter devices and failed trace cleanups remain visible detection limits (no ETW tamper/Defender disable/C2).',
    '  V5.0.1: full audit/measurement layer: lab/full-audit.ps1 and kaspoof -Mode full-audit emit read-only PASS/FAIL/INFO/LIST over every documented identifier surface/residual (network PermanentAddress/BD_ADDR + native NDIS OID corroboration, GPU live/UUID/PCI/PNP/EDID + board serial/AMD unique_id, CPUID/ProcessorId/SPD, TPM module/EK cert/AIK/NVRAM EK, ACPI/MSDM/SLIC/firmware/ESP, disk PnP/Volumes/USB/MountedDevices/raw/full 64-bit NTFS serial, boot configuration BootOrder/Boot####/BCD GUIDs/WinRE/ESP, system info MachineGuid/HwProfileGuid/machine+profile SIDs/WU Client ID/WAT AdminObject Store/firmware key, battery interface+Type 22, activation/SPP/tokens/MSA caches, ARP/neighbors IPv4/IPv6 + saved profile gateway MACs, EAC kernel registry paths/SharedUserData+0x274/IoWMI/CHID recomputation from SMBIOS, footprints/seed/tasks/files/event logs) with hashes/counts only and no raw IDs; docs/audit-coverage-matrix.md maps each check ID (158) to layer/status/tests; consistency-check reports audit.full_audit_available; build-release includes full-audit.ps1 and the matrix.',
    '  V5.0.0: GPU UUID cache layer: reachable registry/cache copies (display Enum instances + Device Parameters, display class keys, Control\Video adapter keys, NVIDIA Global/CoProcManager native + WOW6432Node ClientUUID/PersistenceIdentifier/ChipsetMatchID caches) derive deterministic v4 UUIDs and GPU-<uuid> tokens from the seed, journal/restore exact originals and scrub idempotently from journal originals; consistency reports copies/counts/hashes and shape only; derived_v4 is INFO-only (never false-FAIL in ORIGINAL/--skip-gpu/read-only keys); live kernel-driver/DXGI/NVAPI/NVML GPU UUID remains residual.',
    '  V5.0.1: supplemental EAC/HWID-Privacy CPU+SPD: helper derives SharedUserData ProcessorFeatures 0x7FFE0000+0x274 (0x40 bytes; bytes 56..63 seed booleans, 0..55 preserved) changing EAC HWID_HashProcessorFeatures hash, saves/restores originals via IOCTL 0x00222010/DriverUnload (proc_features_active/restored stats; consistency hash/ones only); HWID-Privacy ProcessorNameString/ProcessorId/CPUID vendor-family-model-stepping aligned + per-slot Win32_PhysicalMemory/SPD serials via Type 17/virtual SPD cache; direct ring-3 CPUID and direct SMBus hardware reads remain residuals.',
    '  V5.0.0: NIC permanent-MAC layer: broader journaled registry copy scrub (class/Ndi, Control\Network, Tcpip/Tcpip6 interfaces, Enum, service key, NetworkCards) with boot/periodic reapply write-ahead for new copies, GUID brace/case normalization, honest NDIS evidence from Get-NetAdapter/MSFT_NetAdapter.PermanentAddress and MIB_IF_ROW2.PermanentPhysicalAddress, Bluetooth PAN/virtual adapters attempt class-key NetworkAddress safely or report skipped_unsupported, shared-prefix Wi-Fi/Bluetooth PAN sibling MACs stay coherent (same 5-byte prefix and preserved last-byte delta, LAA/global class rules), vwifimp/wanarp services deliberately left untouched; live NDIS PermanentAddress remains residual.',
    '  V5.0.0: New identity default seed is 128-bit random (16 bytes -> 32 hex chars, master-<32hex> = 39 printable ASCII chars inside the 1-63 printable-ASCII contract); custom 1-63 printable-ASCII seeds remain accepted unchanged; seed/ESP config still stored in plaintext on ESP and seed registry value (documented residual).',
    '  V5.0.0: activation/licensing registry cache layer: DigitalProductId v2/v3 (ProductId aligned to CurrentVersion ProductId source, HardwareIdStatic/Dynamic + static/dynamic checksum fields, CRC32), DigitalProductId4 (AdvancedPid, ActivationId GUID copy, Hash256), SoftwareProtectionPlatform HardwareHash/HardwareID/ActivationID/InstallationID live identifier values default-safe skipped and only behind explicit --spp-identifiers opt-in (--skip-spp forces skip; scrub guard never overwrites a refreshed value; ActivationId and HardwareID/HardwareHash share domains with DPID4/DPID3), MSLicensing ClientHWID (prefix preserved); CDKeyBytes, BackupProductKeyDefault, SPP tokens.dat/live WMI activation state and product key bytes remain residual/untouched.',
    '  V5.0.0: SMBIOS/UEFI+user-mode coherence: system UUID keeps the existing RFC4122 system-uuid hash for first 10 bytes and uses the same Ethernet/global netcfg v2 MAC derivation for its last 6 bytes (UEFI loader and CfgCtl mirror the same vectors; Wi-Fi LAA suffix edge differs by one bit and stays documented residual), Type 1 system serial/BIOS serial share the system-serial domain; immediate mssmbios\Data\SMBiosData cache patch/restore/scrub from journaled originals (registry cache is the single validated source (registry cache is the single validated source; raw/cache mismatch prefers cache without split-brain; firmware raw table stays original until UEFI reboot; Type 127 trailing padding trimmed to UEFI table shape)), consistency reports SMBIOS cache alignment hashes/booleans only, GPU derived_v4 INFO-only.',
    '  V5.0.0: disk serial realism: filter preserves a bounded manufacturer prefix (generic <=6 alnum, Windows NVMe OUI-style 4x4 hex serial first two groups = 8 alnum), entropy cap derives at least half the alnum characters / preserves <= half (preserve 0 when alnum < 8), keeps punctuation/case classes and all-hex serials hex-shaped, handles placeholder/short/empty safely; same derivation across StorageDeviceProperty/descriptor/NVMe/ATA/VPD/spaceport surfaces.',
    '  V5.0.0: security baseline no-op minimization and exact restore tracking: HVCI/VBS values cleared when explicit value is enabled or effective state (Win32_DeviceGuard) is enabled/unknown, vulnerable-driver blocklist set to 0 only when not already 0, Defender exclusions added only if missing and baseline tracks preexisted/added per path so restore removes only ones kaspoof added; no Defender real-time/IOAV/behavior/tamper changes; restore removes baseline only after registry+exclusion restore succeeds.',
    '  V5.0.0 restore fix: registry value restore recreates the self-healing SYSTEM\HardwareConfig\Current key if deep-clean/trace purge removed it after apply; deep-clean skips deleting Current/LastConfig while state1.dat is active; restore/mac/edid/smbios native calls run with EAP=Continue and a non-zero cfgctl restore rc is surfaced with the journal kept instead of aborting on stderr. Verified on LAPTOP restore path after apply-before-reboot (170 records undone, journal removed, Current recreated).',
    '  V5.0.0: cross-layer gaps/residuals remain documented: live kernel NDIS PermanentAddress/Bluetooth BD_ADDR, firmware raw SMBIOS/ACPI/MSDM, live GPU driver/DXGI/NVAPI/NVML UUIDs, live SPP/WMI activation state/tokens.dat and product-key bytes, temp two-phase flow before UEFI reboot (user-mode SMBIOS cache only until reboot). Real-hardware V5 validation is pending/not done: the LAPTOP state was changed by the Sync run (hostname/MachineGuid/volume serials plus AsIO3.sys/Asusgio3) and must be re-baselined or reimaged first.',
    '  Post-5.0.1 network/monitor residual layer: ARP/gateway neighbor enabled by default and safe for IPv4 and IPv6 (per-family route-checked, gateway-row-only replace, verified with dynamic/IPv6 ResolveIpNetEntry2 fallback, journaled original state/MAC restore, scrub-net reapply after reboot, no raw gateway/MAC output); InterfaceGuid/NetCfgInstanceId rotation intentionally disabled (miniport binding) with honest residual; nicpnp covers Bluetooth/virtual/WAN class keys without hardware-ID tokens (PCI/USB IDs derived); static DNS Domain/SearchList + all OneSettings deviceid copies + DUID copies + new saved NetworkList profiles/signature DnsSuffix/gateway MAC scrubbed with write-ahead journal + consistency profile GUID v4/derived name/gateway/suffix checks for boot-discovered persistent values; OemCfgNetScrub 20s boot delay + DHCP 50036-50041/NetworkProfile event triggers + removed before cfgctl restore; Bluetooth/virtual keyword_limit reporting with vwifimp/wanarp untouched; monitor EDID replaces all block-0 0xFC Name/0xFF Serial descriptors with plausibility enforcement (registered PNP code, valid product, numeric+text serial changed together, allowed week/year, checksum), reapply restores EDID/EDID_OVERRIDE when PnP resets it, consistency checks live plausibility/journal-derived EDID/serial-change/Name/Serial/no-original-tokens; host tests added; hardware validation pending.',
    '',
    'REQUIREMENTS: UEFI, Secure Boot OFF (unsigned UEFI SMBIOS loader), BitLocker OFF/suspended.',
    'DSE / Driver Signature Enforcement stays ON (testsigning OFF).',
    'TPM: prefer TPM OFF/disabled in BIOS/UEFI firmware; the layers work cleanly with TPM absent/disabled. Optional',
    '  kaspoof new-identity -HideTpm stages UEFI tpm=hide (ACPI TPM2/TCPA table + SMBIOS T43 hidden, BitLocker guarded,',
    '  restored by restore/probe boot); otherwise a hardware TPM left enabled can still answer direct TPM/TBS/TPM2 quote',
    '  or EK credential challenges (hardware-rooted residual).'
)
if ($byovd) {
    $notes += @(
        'x64 BYOVD extras auto-configured before restart: VulnerableDriverBlocklistEnable=0, HVCI/VBS OFF,',
        '  Defender exclusions for C:\ProgramData\Microsoft\Windows\CacheData\app + C:\ProgramData\Microsoft\Windows\CacheData. Secure Boot must still be disabled',
        '  manually in BIOS/UEFI (unsigned UEFI SMBIOS loader). Third-party AV/EDR may need an exclusion.',
        '',
        'INSTALL (elevated PowerShell, from the extracted folder):',
        '  .\install-release.ps1            # copies files to C:\ProgramData\Microsoft\Windows\CacheData\app + C:\ProgramData\Microsoft\Windows\CacheData',
        '  C:\ProgramData\Microsoft\Windows\CacheData\app\winapp.exe                # GUI -> New identity -> Apply -> Restart now',
        '  or:  powershell -File C:\ProgramData\Microsoft\Windows\CacheData\app\sys\host.ps1 -Mode new-identity',
        '',
        'TWO-PHASE (x64 BYOVD; phase 2 manual once per boot):',
        '  After restart run manual Load disk driver (Phase 2) to load the disk filter and sync storage cache:',
        '  powershell -File C:\ProgramData\Microsoft\Windows\CacheData\app\sys\host.ps1 -Mode load-driver (or GUI button; idempotent refresh)',
        '  Then: powershell -File C:\ProgramData\Microsoft\Windows\CacheData\app\sys\host.ps1 -Mode verify',
        '  Model/SerialNumber/FirmwareVersion/UniqueId of Get-Disk, Win32_DiskDrive and raw IOCTLs are spoofed;',
        '  Get-PhysicalDisk.UniqueId is synced through spaceport drive-info patching (EUI/NAA hex forms);',
        '  residuals: PNPDeviceID, Enum\SCSI/instance IDs, non-hex provider ID formats / missing spaceport.',
        '',
        'RESTORE / UNLOAD: kaspoof -Mode restore (then reboot). unload-driver removes the service but the runtime',
        '  filter stays attached until restart; there is no safe live detach from the storage stack.',
        '',
        'THIRD-PARTY: embedded iqvw64e.sys is an Intel-signed vulnerable driver extracted from TheCruZ/kdmapper',
        '  (MIT project resource); redistribution/licensing and AV/blocklist behaviour must be reviewed.',
        '  It is NOT our code and may be blocked by future Windows/AV updates. Use on machines you control.'
    )
} else {
    $notes += @(
        '',
        'ARM64 V3 Free: user-mode layers only; no kernel driver / no raw disk IOCTL spoof.',
        '  User-mode disk/volume registry layers (Enum\SCSI/service Enum/Storage/DeviceClasses/ContainerIDs/',
        '  MountedDevices aliases/MountPoints2) run on ARM64; raw disk serial/model/firmware/UniqueId/',
        '  PNPDeviceID remain original; only NTFS volume serial (VBR) is derived.',
        '',
        'INSTALL (elevated PowerShell, from the extracted folder):',
        '  .\install-release.ps1',
        '  C:\ProgramData\Microsoft\Windows\CacheData\app\winapp.exe  ->  New identity -> Apply -> Restart now',
        '',
        'VERIFY AFTER RESTART:',
        '  powershell -File C:\ProgramData\Microsoft\Windows\CacheData\app\sys\host.ps1 -Mode verify'
    )
}
$notes += @(
    '',
    'CLI: status | verify | new-identity | load-driver | unload-driver | restore | deep-clean | preflight | repair | backup-seed | restore-seed | profile-*',
    'GUI: English.',
    '',
    'FILES: app\sys (runtime tree), data (devctl.exe, procmod.exe, UEFI SMBIOS app' + $(if ($byovd) { ', drvldr.exe (embedded encrypted filter/vulnerable driver)' } else { '' }) + '), SOURCE-HASHES.txt, MANIFEST.txt.'
)
Set-Content -LiteralPath (Join-Path $stage 'RELEASE-NOTES.txt') -Value $notes -Encoding UTF8

$manifest = @()
$stageFiles = @(Get-ChildItem -LiteralPath $stage -Recurse -File | ForEach-Object {
    [pscustomobject]@{ File = $_; Rel = $_.FullName.Substring($stage.Length).TrimStart('\') }
} | Sort-Object Rel)
foreach ($sf in $stageFiles) {
    $h = (Get-FileHash -LiteralPath $sf.File.FullName -Algorithm SHA256).Hash.ToLower()
    $manifest += ($h + '  ' + $sf.Rel)
}
Set-Content -LiteralPath (Join-Path $stage 'MANIFEST.txt') -Value $manifest -Encoding ASCII

$zip = Join-Path $OutDir ($name + '.zip')
if (Test-Path -LiteralPath $zip) { Remove-Item -LiteralPath $zip -Force }
# Deterministic zip: sorted entries, normalized forward slashes, fixed timestamp,
# fixed deflate level. Compress-Archive embeds file mtimes and is not reproducible.
Add-Type -AssemblyName System.IO.Compression
$fixedZipTime = [DateTimeOffset]::Parse('2000-01-01T00:00:00+00:00')
$zipEntries = @(Get-ChildItem -LiteralPath $stage -Recurse -File | ForEach-Object {
    [pscustomobject]@{ File = $_; Rel = ($name + '/' + $_.FullName.Substring($stage.Length).TrimStart('\').Replace('\', '/')) }
} | Sort-Object Rel)
$zipFs = [IO.File]::Open($zip, [IO.FileMode]::Create, [IO.FileAccess]::ReadWrite, [IO.FileShare]::None)
try {
    $zipArc = New-Object IO.Compression.ZipArchive($zipFs, [IO.Compression.ZipArchiveMode]::Create, $false)
    try {
        foreach ($ze in $zipEntries) {
            $entry = $zipArc.CreateEntry($ze.Rel, [IO.Compression.CompressionLevel]::Optimal)
            $entry.LastWriteTime = $fixedZipTime
            $in = [IO.File]::OpenRead($ze.File.FullName)
            try {
                $out = $entry.Open()
                try { $in.CopyTo($out) } finally { $out.Dispose() }
            } finally { $in.Dispose() }
        }
    } finally { $zipArc.Dispose() }
} finally { $zipFs.Dispose() }
$zipHash = (Get-FileHash -LiteralPath $zip -Algorithm SHA256).Hash.ToLower()
Set-Content -LiteralPath ($zip + '.sha256') -Value ($zipHash + '  ' + $name + '.zip') -Encoding ASCII

# single-file self-extracting installer (embeds the release zip)
$setupSrc = Join-Path $Repo 'lab\final\KaspoofSetup.cs'
$setupManifest = Join-Path $Repo 'lab\final\KaspoofSetup.manifest'
Require-File $setupSrc
Require-File $setupManifest
$setupExe = Join-Path $OutDir ('kaspoof-Setup-' + $Version + $suffix + '.exe')
if (Test-Path -LiteralPath $setupExe) { Remove-Item -LiteralPath $setupExe -Force }
$sout = & $csc @cscFlags /target:winexe /optimize+ "/win32manifest:$setupManifest" "/win32icon:$iconFile" /r:System.Windows.Forms.dll /r:System.IO.Compression.FileSystem.dll "/resource:$zip,KaspoofPayload.zip" "/out:$setupExe" $setupSrc 2>&1 | Out-String
if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $setupExe)) {
    throw ("setup build failed: " + $sout.Trim())
}
$setupHash = (Get-FileHash -LiteralPath $setupExe -Algorithm SHA256).Hash.ToLower()
Set-Content -LiteralPath ($setupExe + '.sha256') -Value ($setupHash + '  ' + (Split-Path -Leaf $setupExe)) -Encoding ASCII

Write-Output ('release=' + $name)
Write-Output ('zip=' + $zip + ' bytes=' + (Get-Item -LiteralPath $zip).Length)
Write-Output ('zip_sha256=' + $zipHash)
Write-Output ('setup=' + $setupExe + ' bytes=' + (Get-Item -LiteralPath $setupExe).Length)
Write-Output ('setup_sha256=' + $setupHash)
Write-Output ('files=' + ((Get-ChildItem -LiteralPath $stage -Recurse -File | ForEach-Object { $_.FullName.Substring($stage.Length).TrimStart('\') }) -join ','))
Write-Output ('manifest_lines=' + $manifest.Count)
Write-Output ('docs_copied=' + $docCount)
Write-Output ('uefi_sha256=' + (Get-FileHash -LiteralPath (Join-Path $stage ('data\uefi\fwcfg-' + $Arch + '.efi')) -Algorithm SHA256).Hash.ToLower())
