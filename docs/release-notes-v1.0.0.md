# HWID Lab — OEM Configuration v1.0.0

Release date: 2026-12-28 · Artifact: `OemCfg-1.0.0.zip` (+ `OemCfg-1.0.0.zip.sha256`)

A Windows hardware-identity workshop: **one master seed derives every spoofed
identifier across five layers**, all journaled, reversible and verified by a
59-check cross-view consistency harness.

## Highlights

- **Five identity layers from one seed**
  - **SMBIOS (pre-boot):** UEFI loader `\EFI\OemCfg\oemcfg.efi`
    (`OEM Configuration Table Loader`, first in firmware boot order) patches
    system serial/UUID/SKU/family, baseboard, chassis, memory serials/parts and
    OEM strings, then chainloads Windows. CHIDs rotate.
  - **Storage (kernel):** `OemCfgFilter.sys` — a registered, boot-start
    DiskDrive class upper filter (no hooks, no code patching, Driver Verifier +
    600-IOCTL fuzz clean) rewriting storage IOCTL replies: model / serial /
    firmware across StorageDeviceProperty, UniqueId, pass-through
    INQUIRY/VPD, ATA IDENTIFY, SMART, firmware-info and PnP FriendlyName.
    Models come from real vendor catalogs matched by media class, capacity and
    string length.
  - **Registry / volumes (user mode):** `cfgctl.exe` — DPAPI machine-scope v3
    journal: MachineGuid, HwProfileGuid, telemetry id, ProductId, InstallDate,
    computer name, HP OEM property copies, Dhcpv6DUID, SusClientId, disk PnP
    FriendlyNames, NTFS VBR serials.
  - **Network:** `NetworkAddress` keyword on the adapter class key — derived
    locally-administered `02:` MACs for Wi-Fi and Ethernet.
  - **Monitor EDID:** derived block-0 identity (vendor PNP ID, product code,
    serial, week/year, name + serial text descriptors) written to the
    documented `EDID_OVERRIDE` locations; video timing descriptors stay
    byte-identical; DPAPI journal, revert restores the original bytes.
- **Safety & operations:** profiles (DPAPI seed presets), `new-identity -DryRun`,
  drift `repair`, `backup-seed` / `restore-seed`, `deep-clean` (WER, Panther,
  setupapi, event logs, temp, stale PnP caches), `restore` that undoes every
  layer.
- **GUI + CLI** in one script (`OemCfg.ps1`), GUI localized **en / pt-BR**
  (auto by UI culture, `-Lang en|pt-BR`), confirmation guards for restore and
  repair.
- **Neutral footprint:** service/driver/INF `OemCfgFilter`, `C:\ProgramData\OemCfg`,
  runtime tree `C:\OemCfgLab`, ESP `\EFI\OemCfg\oemcfg.efi`, boot entry
  `OEM Configuration Table Loader`, journals `cfg-journal.dat` /
  `netcfg-journal.dat`, self-signed cert `CN=OEM Configuration Filter`
  (per-machine, nothing shipped with a private key).
- **Release package** with a first-run installer: `install-release.ps1` copies
  the runtime tree, creates a local test certificate, signs the x64 driver on
  the target and registers the filter; then run `OemCfg.ps1` → New identity →
  Apply → Restart.

## Requirements

- x64 Windows 11 (validated on 26H2, build 26300). Windows 10 is untested.
- **Secure Boot OFF**, **testsigning ON** (`bcdedit /set testsigning on`),
  **HVCI / VBS OFF**, BitLocker off/suspended while changing boot-critical
  pieces.
- `signtool.exe` (Windows SDK / WDK) on the target machine for the per-machine
  driver signing step.

## Install

```powershell
# elevated PowerShell, after extracting OemCfg-1.0.0.zip and verifying its SHA-256
.\install-release.ps1
C:\OemCfgLab\lab\final\OemCfg.ps1        # GUI: New identity -> Apply -> Restart now
# or: powershell -File C:\OemCfgLab\lab\final\OemCfg.ps1 -Mode new-identity
```

Package layout: `install-release.ps1`, `OemCfgLab\lab\…` (runtime tree:
`final\OemCfg.ps1`, `edid-override.ps1`, `netcfg.ps1`, audits/probes,
`driver\{install-filter.ps1,sign-filter.ps1,OemCfgFilter.inf}`,
`uefi\{stage-uefi.ps1,collect-uefi.ps1}`), `OemCfgData\cfgctl.exe`,
`OemCfgData\driver\OemCfgFilter-x64.sys` (unsigned; signed on target),
`OemCfgData\uefi\oemcfg-x64.efi`, `docs\`, `RELEASE-NOTES.txt`,
`RELEASE-NOTES.md`, `MANIFEST.txt`.

## Verification summary (see `docs/decisions.md`, `lab/TestMatrix.csv`)

- Reference laptop (HP OMEN 15, x64, Windows 11 26H2): live migration to the
  neutral footprint, one reboot → all layers unified, **consistency 59 pass /
  0 fail**, `SPOOF ACTIVE`, repair no drift (LAB-68/69/70/73).
- VM fresh-install cycle (disposable Windows 11 ARM64): install → new-identity
  → reboot → spoof active → restore → originals (LAB-69).
- Monitor EDID layer: derived block validated byte-for-byte against an
  independent reference; display functional across reboots (LAB-72).
- Leak audits on the laptop after deep-clean: **registry 204 hits**
  (down from 332), **filesystem 27 hits** (old computer name in the user's own
  Recent/jump-list MRU; down from 507) (LAB-73).
- R&D spike (not in the release runtime): Storport virtual miniport that owns
  disk PnP identity at the source — a working 32 MiB RAM-backed NTFS volume
  whose `Enum\SCSI`, HardwareIDs, `Services\disk\Enum`, `Win32_DiskDrive` and
  `Get-Disk` all carry the derived identity (LAB-71/74, `lab/vminiport/`).

## Known limitations (full list: `docs/residuals.md`)

- TPM EK/EKcert/AIK, PCI IDs/VBIOS/GPU, ACPI/NVRAM tables, CPUID, USB/SD
  serials and the Bluetooth radio address are **not** changed.
- Disk **PnP device path** (`Enum\SCSI\Disk&Ven_…`, HardwareIDs,
  `Services\disk|partmgr|EhStorClass\Enum`, DeviceClasses,
  `Win32_DiskDrive.PNPDeviceID`) remains the physical disk's own identity; it
  is built below any class filter. The virtual-miniport route is R&D only.
- Monitor EDID: Windows consumed only the monitor **name** on the reference
  panel; manufacturer/product code/serial/date and the `DISPLAY\…` PnP path
  remain hardware-derived.
- Test-signing is visible by design (`testsigning=Yes`, self-signed cert,
  driver service, runtime scripts).
- **Scope:** no anti-cheat-specific evasion, no driver hiding, no kernel hooks,
  no "undetected" claims (decision D-09). Deeper routes are evaluated in
  `docs/rnd-notes.md`.

## What's next

`docs/v2-plan.md` — source-level disk identity for data disks (virtual
miniport with persistent backing store), broader hardware matrix (USB/SD,
second OEM machine, Windows 10), final restore drill, and release-signing path.
