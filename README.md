# HWID Lab — OEM Configuration (v1.0.0)

A Windows **hardware-identity workshop**: one master seed derives every spoofed
identifier across five independent layers. Everything is journaled, reversible
and checked by a 59-point cross-view consistency harness.

> **Release:** `v1.0.0` — artifact `OemCfg-1.0.0.zip` on the GitHub Releases page
> (SHA-256 attached as `.sha256`). Detailed notes: [`docs/release-notes-v1.0.0.md`](docs/release-notes-v1.0.0.md).

## What it changes (all from one master seed)

| Layer | Mechanism | Identity changed |
|---|---|---|
| **SMBIOS** (pre-boot) | UEFI loader `\EFI\OemCfg\oemcfg.efi`, firmware entry `OEM Configuration Table Loader` first in boot order; patches the SMBIOS configuration tables, then chainloads Windows | System serial / UUID / SKU / family, baseboard serial, chassis serial, memory serials + part numbers, OEM strings; CHIDs rotate |
| **Storage** (kernel filter) | `OemCfgFilter.sys` — DiskDrive class upper filter (registered, boot-start; no hooks) rewrites reply buffers | Disk model / serial / firmware across StorageDeviceProperty, UniqueId, pass-through INQUIRY/VPD, ATA IDENTIFY, SMART, firmware-info and the PnP FriendlyName; models come from real vendor catalogs matched by media class + capacity + length |
| **Registry / user-mode** | `cfgctl.exe` — journaled (DPAPI machine-scope v3) registry + VBR layer | MachineGuid, HwProfileGuid, telemetry id, ProductId, InstallDate, computer name, HP OEM property copies, Dhcpv6DUID, SusClientId, disk PnP FriendlyNames, NTFS volume serials |
| **Network** | `NetworkAddress` keyword on the adapter class key (`netcfg.ps1`) | Locally-administered `02:` MACs for Wi-Fi / Ethernet derived from the seed |
| **Monitor EDID** | `EDID_OVERRIDE` registry blocks (`edid-override.ps1`), video timings untouched | Vendor PNP ID, product code, serial, week/year, monitor name + serial descriptors in block 0 |

Profiles (DPAPI seed presets), dry-run planning, drift repair, seed backup and
a deep-clean pass (WER, Panther, setupapi, temp, event logs) are built in.

## Requirements (hard)

- **Secure Boot OFF**, **testsigning ON**, **HVCI/VBS OFF**, BitLocker off/suspended while changing boot-critical pieces.
- x64 Windows 11 (validated on 26H2, build 26300). Windows 10 not tested.
- The filter driver is **self-signed on the target machine** with a fresh local test certificate (`CN=OEM Configuration Filter`) — no certificate purchase, no private key shipped (`docs/signing.md`, decision D-01). Signing needs `signtool.exe` from the Windows SDK/WDK.

## Install & quick start

```powershell
# 1. verify + extract OemCfg-1.0.0.zip, then from an elevated PowerShell in that folder:
.\install-release.ps1          # copies files to C:\OemCfgLab + C:\ProgramData\OemCfg, signs driver, installs the filter
# 2. run the app (GUI), New identity -> Apply -> Restart now
C:\OemCfgLab\lab\final\OemCfg.ps1
# or CLI:
powershell -File C:\OemCfgLab\lab\final\OemCfg.ps1 -Mode new-identity
```

GUI strings are English / pt-BR (auto by UI culture; `-Lang en|pt-BR` to force).
Other CLI modes: `status | restore | preflight | repair | deep-clean |
backup-seed | restore-seed | profile-save | profile-list | profile-apply |
profile-delete` (`-DryRun` on `new-identity`; `-Json` on `status`).

`Restore originals` undoes every layer (registry journal replay, MAC revert,
SMBIOS back to probe mode, EDID blocks restored, filter removed) — the computer
name returns to the original after the restart.

## What it does **not** change (honest residuals)

- **Firmware/hardware anchors:** TPM EK/EKcert/AIK, PCI IDs / VBIOS / GPU name,
  ACPI tables + NVRAM, CPUID, USB/SD serials, Bluetooth radio address.
- **Disk PnP device path** (`Enum\SCSI\Disk&Ven_…&Prod_…`, HardwareIDs,
  `Services\disk|partmgr|EhStorClass\Enum`, DeviceClasses, `Win32_DiskDrive.PNPDeviceID`)
  is built by the port driver from the physical device's own INQUIRY, below the
  filter. The virtual-miniport research spike in `lab/vminiport/` shows how to
  own that identity at the source (R&D only).
- **Monitor EDID is partially consumed:** on the reference laptop panel Windows
  took the monitor *name* from the override; manufacturer, product code, serial,
  date and the `DISPLAY\AUO23ED` PnP path stay hardware-derived.
- **Test-signing is visible** (`testsigning=Yes`, self-signed cert, driver
  service/scripts/runtime tree) — by design under D-01.
- **Leak audits:** registry 204 hits, filesystem 27 (old computer name in the
  user's own Recent MRU), consistency 59 pass / 0 fail on the reference laptop.
  The full list is in [`docs/residuals.md`](docs/residuals.md).
- **Scope:** no anti-cheat-specific evasion, no driver hiding, no kernel hooks,
  no "undetected" claims (decision D-09). Every deeper route (TPM, PCI,
  hypervisor, firmware) is evaluated and documented in
  [`docs/rnd-notes.md`](docs/rnd-notes.md).

## Repository layout

| Path | Contents |
|---|---|
| `lab/final/OemCfg.ps1` | desktop app: WinForms GUI (en / pt-BR) + CLI core |
| `lab/final/build-release.ps1`, `install-release.ps1` | release builder + first-run installer |
| `lab/CfgCtl.cpp` | user-mode registry / volume identity layer (`cfgctl.exe`, selftest) |
| `lab/driver/OemCfgFilter.c`, `OemCfgFilter.inf` | DiskDrive class upper filter |
| `lab/uefi/OemCfgUefi.c`, `stage-uefi.ps1` | UEFI SMBIOS loader |
| `lab/edid-override.ps1`, `lab/netcfg.ps1` | monitor EDID and NIC MAC layers |
| `lab/vminiport/` | R&D: Storport virtual miniport (source-level disk identity) |
| `lab/laptop/` | migration / hygiene scripts used on the reference laptop |
| `lab/TestMatrix.csv` | 85 test cases, LAB-00 … LAB-75 |
| `docs/` | decisions (ADR), backlog, token formats, residuals, threat model, signing, rename plan, R&D notes, v2 plan |
| `tests/` | pytest suite |
| `vmctl`, `src/`, `config/` | disposable Windows ARM64 lab VM harness (`docs/lab-readme-dev.md`) |

Development-lab instructions (VM toolchain, build scripts, test harness) live in
[`docs/lab-readme-dev.md`](docs/lab-readme-dev.md) and [`AGENTS.md`](AGENTS.md).

## Status and what's next

- Backlog: **86/91 done or evaluated**; the remaining five need extra hardware or
  your decision (USB/SD media, second PC, Windows 10, final restore drill with
  T3 re-link, OEM-specific keys).
- **v2 direction:** see [`docs/v2-plan.md`](docs/v2-plan.md) — persistent
  data-disk identity through the virtual miniport, deeper domain research,
  broader hardware matrix, release signing path.
