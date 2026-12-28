# R&D notes — evaluation outcomes for L2–L7 and M1–M15

Status 2026-12-28. Each item below was evaluated against the stop conditions
recorded in `docs/backlog.md`; where a prototype was not built the reason and
the evidence are given. Items marked **decision** are closed as evaluated;
none of the unbuilt prototypes is required for the product under the current
requirements (Secure Boot off, test-signed driver — `docs/decisions.md` D-01).

| ID | Evaluation outcome | Evidence / stop condition hit |
|---|---|---|
| L2 / M15 kernel SMBIOS (`mssmbios` cache) | **Negative.** `Services\mssmbios\Data\SMBiosData` is the raw SMBIOS buffer, but patching the Type-1 UUID in the registry cache does not change WMI/`GetSystemFirmwareTable` output. Remaining routes: UEFI app signing / db enrollment / shim-MOK (needs BIOS access or MS UEFI CA) or undocumented kernel firmware-table interception (PatchGuard/HVCI risk). | LAB-57 (cache byte flip → `wmi_uuid_after_cache_patch` unchanged). Stop condition hit → not needed because Secure Boot stays off (D-01) |
| L3 / M1 TPM deep interception | **Evaluated, not pursued.** EK/EKcert/AIK are derived from the TPM's internal endorsement seed; a TBS/PDO filter could feed naive readers fake metadata but cannot answer `TPM2_ActivateCredential`/Quote challenges; altering TPM responses breaks BitLocker/Windows Hello. | Standard docs: EK private key never leaves TPM; `docs/threat-model.md` hard limit #1 |
| L4 / M2 GPU deep | **Evaluated, not pursued.** GPU UUID/board serial are read through vendor kernel driver IOCTLs (NVAPI/NVML); no supported override; PCI config-space spoofing breaks driver binding. Consistency guard retained (D-03). | Cross-referenced in research: no verified persistent method; `docs/threat-model.md` #4 |
| M3 PCI bus filter | **Evaluated, not pursued.** `IRP_MN_READ_CONFIG`/`WRITE_CONFIG` interception is technically possible, but GPU INF binding uses the real VEN/DEV at start; post-start overlay needs timing tricks and risks BSOD/boot failure. | Stop condition (driver binding) hit |
| M4 UEFI NVRAM | **Audited.** Standard EFI variables visible: BootOrder/BootCurrent/SecureBoot(=0)/PK present; KEK/db/dbx queried under image-security GUID; no UUID/serial-bearing variable found. Vendor variables cannot be enumerated without their vendor GUIDs; writing NVRAM is risky and not needed. | LAB-58 (`uefi-audit.ps1` v3) |
| L5 / D3 port/miniport storage filter | **Spike built (see below): a Storport virtual miniport enumerates a SCSI disk PDO whose PnP identity comes from the miniport's INQUIRY data.** Not adopted into the product: the spike LUN is a 64 MiB read-only zero disk, it does **not** forward I/O to the physical disk, and there is still no supported miniport-level *filter*; using it for the real/boot disk means becoming the disk path (read/write forwarding, boot/dump/crashdump, BitLocker, updates). | LAB-45 rename experiment (class filters cannot change the PDO ID) + LAB-71 VMiniport spike on the work VM |
| M6 DMA hardware | **Not pursued.** Requires FPGA/DMA hardware; outside software-only scope; no hardware available. | Hardware prerequisite |
| M7 External firmware routes | **Not pursued.** DMIEdit/BIOS reflash, SSD MP tools, NIC EEPROM/flasher, HDMI EDID emulator: hardware-specific, bricking risk; owner declined BIOS flash (AGENTS). | Decision; outside software product |
| L6 GPT disk/partition GUIDs | **Evaluated, not pursued.** Disk GUID can be changed with `diskpart uniqueid disk`, but partition GUIDs are referenced by BCD/mounted volumes/BitLocker; boot-risk outweighs low detection value. Documented residual. | `docs/residuals.md` §A |
| M8 display / EDID kernel route | **Implemented (B4, LAB-72) without a kernel filter**, using Microsoft's documented `EDID_OVERRIDE` registry route (hardware-key `EDID_OVERRIDE` block `0` + `Device Parameters\EDID_OVERRIDE`, monitor driver reads it at start). `lab/edid-override.ps1` derives block 0 identity fields from the seed (vendor PNP ID, product code, serial, week/year, name/serial text descriptors only in empty/unknown slots), keeps all video timing DTDs byte-identical and recomputes the checksum; journaled (DPAPI machine scope) and reversible; integrated as the 5th layer in `OemCfg.ps1`. | LAB-72 (laptop), preview validated byte-for-byte against a Python reference |
| M9 / B8 USB filter driver | **Evaluated, deferred.** A USB hub/device filter could alter USB serial/Container IDs, but affects every USB device (input/boot keyboard) and needs careful PnP handling; not in current product scope. | Scoped as optional R&D |
| M10 / B11 Bluetooth | **Negative.** PAN adapter MAC keyword ignored by the PAN driver (LAB-37); radio BD_ADDR is controller state not exposed as a Windows-spoofable setting. Documented residual. | LAB-37 |
| M11 storage protocol completeness | **Audited.** IOCTL paths covered: StorageDeviceProperty/UniqueId/IdProperty/ProtocolSpecific, SCSI_PASS_THROUGH(_DIRECT) INQUIRY (+VPD 0x80/0x83), ATA_PASS_THROUGH(_DIRECT) IDENTIFY, SMART_RCV_DRIVE_DATA IDENTIFY, IOCTL_STORAGE_FIRMWARE_GET_INFO; NVMe ProtocolSpecific and IOCTL_STORAGE_PROTOCOL_COMMAND return err=1 on this stack; WOW64 32-bit identical. | LAB-45/47/51/54, `lab/disk-probe.ps1`, `lab/wow64-probe.ps1` |
| M12 Windows identity deep | **Done partially.** `Dhcpv6DUID` + `SusClientId` spoofed (hwidctl v11b, LAB-62). Advertising ID (HKCU per-user), NetworkList/interface/BCD GUIDs, machine SID, `SusClientIdValidation` left untouched and documented. | `docs/residuals.md` §A |
| M13 registry/WMI/OS caches | **Done.** Deep-clean v2/v3 cleans WER, Panther update logs, MoSetup, SCM.EVM, setupapi.upgrade, SDK/WDK installer logs, temp lab outputs, UEFI probe outputs, thumbcache; fs audit 507→27 (remaining = user's Recent MRU per D-07). WMI repository scanned clean. | LAB-52/53 |
| M14 / H2 footprint rename | **Done (LAB-68/69/70).** Cert subject `CN=OEM Configuration Filter` (earlier), then service/driver/INF `OemCfgFilter`, `C:\ProgramData\OemCfg`, `C:\OemCfgLab` (runtime-only tree), `\EFI\OemCfg\oemcfg.efi`, boot entry `OEM Configuration Table Loader`, journals `cfg-journal.dat` / `netcfg-journal.dat`, tools `cfgctl.exe` / `netcfg.ps1` / `OemCfg.ps1`, scheduled task `T3Code-Startup`, Defender exclusion moved. Verified on the VM from scratch and migrated live on the laptop (one reboot, unified seed, consistency 59/0). | `docs/rename-plan.md`, LAB-68/69/70 |

## L5/D3 follow-up — Storport virtual miniport spike (LAB-71)

Question: can disk identity be fixed at the *source* (the layer that supplies
the INQUIRY data the port driver turns into `Enum\SCSI\Disk&Ven_..&Prod_..`,
`HardwareID`, `Services\disk\Enum`, `PNPDeviceID`) instead of patching IOCTL
replies in a class filter?

What was built: `lab/vminiport/VMiniport.c` (~500 lines, plain WDM + Storport
import lib, `/W4 /WX` clean), a Storport **virtual miniport**
(`HW_INITIALIZATION_DATA.FeatureSupport = STOR_FEATURE_VIRTUAL_MINIPORT`,
`AdapterInterfaceType = Internal`, `HwBuildIo = NULL`,
`HwFindAdapter/HwInitialize/HwStartIo/HwResetBus/HwAdapterControl/HwFreeAdapterResources`).
It exposes one LUN whose identity (vendor/product/revision/serial) is read
from `Services\<svc>\Parameters` and answered from a small SCSI target:
INQUIRY (standard + EVPD 0x00/0x80/0x83/0xB0), TEST UNIT READY, REQUEST SENSE,
READ CAPACITY(10/16), MODE SENSE(6/10), REPORT LUNS, READ(10/12/16) → zeros,
writes → WRITE PROTECTED, 64 MiB.

How it is loaded (important): a VMiniport is **not** a plain SCM-loaded
service. It needs a PnP devnode for the adapter. On the VM the driver package
was installed by creating a root-enumerated SCSIAdapter-class device
(`Enum\ROOT\OemVStore\0000`: `HardwareID=Root\OemVStore`,
`ClassGUID={4d36e97b-…}`, `Service=OemVStore`, `Capabilities=0x30`) plus a
boot-start service `OemVStore` (image `System32\drivers\OemVStore.sys`,
`Group=SCSI Miniport`, `Parameters\{Vendor,Product,Revision,Serial}`) — the
same shape as `ROOT\SPACEPORT\0000` on stock Windows. First attempt (plain
`sc create` + `sc start`) loaded the driver but created no adapter; the root
devnode is required.

Observed on the work VM (arm64, testsigning on) after reboot:

- `SCSIAdapter` device `ROOT\OEMVSTORE\0000` "OEM Virtual Store" — OK.
- New disk PDO `SCSI\DISK&VEN_ATA&PROD_WDC_WD10EZEX-08W\1&33F589A1&0&000000`
  (friendly name "ATA WDC WD10EZEX-08W SCSI Disk Device"), born from the
  configured INQUIRY strings; `Enum\SCSI\Disk&Ven_ATA&Prod_WDC_WD10EZEX-08W`;
  `Win32_DiskDrive.PNPDeviceID` = `SCSI\DISK&VEN_ATA&PROD_WDC_WD10EZEX-08W\…`.
- HardwareID list `SCSI\DiskATA_____WDC_WD10EZEX-08WLQ2S`,
  `SCSI\DiskATA_____WDC_WD10EZEX-08W`, `SCSI\DiskATA_____`,
  `SCSI\ATA_____WDC_WD10EZEX-08WL`, `ATA_____WDC_WD10EZEX-08WL`, `GenDisk`.
- `Services\disk\Enum` and `Services\partmgr\Enum` both list the new PDO
  identity; `Get-Disk` shows model `WDC WD10EZEX-08W`, serial
  `VMSPIKE0001XYZ` (VPD 0x80), firmware `LQ2S`, 64 MiB.
- Evidence: `runs/spike-vminiport/` (probe outputs + built `VMiniport-arm64.sys`).

Caveats / why it is not in the product yet:

- The LUN is a **separate empty read-only disk**, not the physical disk. The
  original disk and its real PDO stay exactly as they are; it demonstrates the
  mechanism, not a replacement for `OemCfgFilter`.
- No forwarding: a product version would have to serve the real data — either
  forward SRBs to the physical disk FDO (offset-mapped by LUN/target) or back
  the virtual disk with a file/VHD or raw disk — and support write, flush,
  SMART/ATA passthrough, IOCTL passthrough, >2 TiB (READ/WRITE(16)), etc.
- Boot disk: needs the virtual miniport as the boot path (boot-start, crash
  dump, hibernation, updates, BitLocker/volume arrival ordering). High risk;
  not attempted.
- `Get-Disk` reports `BusType = Fibre Channel` (Storport virtual adapter
  default) and the disk arrives RAW — both would need polish.
- A miniport-level *filter* (intercepting the physical miniport's INQUIRY
  before Storport builds the PDO) is not a supported Storport interface; the
  only documented interception point above the miniport is the class filter
  we already have.

Verdict: **source-level disk PNP identity is feasible via a virtual miniport**
(mechanism proven), but turning it into a pass-through identity layer for the
real disks — especially the boot disk — is a multi-week project with real data
loss risk. Recorded as evaluated R&D; the registry leak audit residual
(~105 disk-PNP hits) stays documented.

### Phase 2a (LAB-74): RAM-backed writable LUN — storage I/O works on the identity disk

Change to `lab/vminiport/VMiniport.c`: the LUN is no longer read-only zeros —
it owns a 32 MiB non-paged pool store (`ExAllocatePool2`, freed in
`HwFreeAdapterResources`), READ(10/12/16) copies from it, WRITE(10/12/16)
copies into it (FUA ignored — the store is memory), LBA range checked, MODE
SENSE caching page reports WCE=1, capacity 32 MiB (`VM_BLOCKS 0x10000`).
INQUIRY/VPD identity still comes from `Parameters\{Vendor,Product,Revision,Serial}`.
Built `/W4 /WX` clean, signed (`sig_status=Valid`), replaced on the VM.

VM test (`lab/vminiport/io-test.ps1`, `runs/spike-vminiport/`):

- `Get-Disk` disk1 = `WDC WD10EZEX-08W`, 33,554,432 B, fw `LQ2S`, serial
  `VMSPIKE0001XYZ`, PNP `\\?\scsi#disk&ven_ata&prod_wdc_wd10ezex-08w#1&33f589a1&0&000000#...`.
- `Initialize-Disk -PartitionStyle MBR` → `New-Partition -AssignDriveLetter`
  → `Format-Volume -FileSystem NTFS` → volume **F:** 32,436,224 B mounted.
- Copied `notepad.exe` (327,168 B) to `F:\copy.bin`: SHA-256 matches source;
  wrote an 8 MiB random file (`hash 04FE8F679920…`), deleted it; `chkdsk F:` →
  "Windows has scanned the file system and found no problems", 0 KB bad
  sectors. (`chkdsk` also printed its "insufficient storage … shadow copy"
  banner — VSS on a tiny volume, harmless.) Free space ≈ 25 MB after files.
- `Get-PhysicalDisk`: friendly/model `WDC WD10EZEX-08W`, serial
  `VMSPIKE0001XYZ`, bus Fibre Channel. `Win32_DiskDrive` idx 1:
  `ATA WDC WD10EZEX-08W SCSI Disk Device`, serial `VMSPIKE0001XYZ`, fw `LQ2S`,
  PNP `SCSI\DISK&VEN_ATA&PROD_WDC_WD10EZEX-08W\1&33F589A1&0&000000`, 1
  partition. PnP friendly name `ATA WDC WD10EZEX-08W SCSI Disk Device`.

So a virtual miniport can present a **working, formatted, writable volume**
whose every PnP/WMI/storage view carries the seed-derived identity. The
driver cannot be stopped (`sc stop` → 1052, Storport VMiniport ignores stop),
so a new build needs a reboot (file replace works on the running image).

Still missing for product (phase 2b): the store is **volatile RAM** — no
backing file / physical-disk forwarding yet (needs a PASSIVE worker or a
second disk as backing); no UNMAP / GET LBA STATUS / WRITE SAME; SCSI
passthrough is deliberately not forwarded; no boot/dump support; `BusType =
Fibre Channel`; no multi-LUN; no locking across concurrent overlapping I/O;
not stress-tested. Product shape: optional identity layer for a **data** disk
(`OemCfgFilter` keeps covering the boot disk), identity derived from the same
master seed + catalog rules.

## External reference: competitor feature profile (Saturn — owner's static analysis, 2026-12-28)

Not verified by us; based on imports/strings of a packed client ("saturn-auth")
analysed by the owner. Recorded as a comparison baseline for v2, **not** as a
design target for anything excluded by D-09/D-16.

| Competitor feature (claimed/likely from imports) | Our v1.0.0 | Notes |
|---|---|---|
| Disk/physical-drive serials, raw device access, SetupAPI storage enum | Yes — `OemCfgFilter.sys` patches IOCTL replies (no raw-device patching needed) | Their driver likely patches at kernel level too; our identity is response-level until VMiniport 2b |
| Disk model / firmware / ATA-SMART-NVMe identity | Yes (catalog models, VPD/INQUIRY/IDENTIFY/SMART/firmware-info) | — |
| Volume serial / volume identity | NTFS volumes (VBR patch, journaled) | Non-NTFS not covered |
| SMBIOS / BIOS serial / UUID / SKU / baseboard / DIMM | Yes — pre-boot UEFI table replacement (all processes/kernel see it) | Their imports (`GetSystemFirmwareTable`, `GetFirmwareEnvironmentVariableW`) are user-mode reads — could be HWID scan for licensing, not spoofing |
| UEFI variables / firmware-backed IDs | Not changed; audited (no identity-bearing vars found) | Residual (B2/M4) |
| MAC / network adapter | `NetworkAddress` keyword, Wi-Fi + Ethernet | BT radio untouched |
| ARP / gateway neighbour entry | Gateway ARP entry journaled + patched (`cfgctl`, `--skip-arp` exists) | Broader neighbour table not touched |
| GPU identity | Consistency guard only (name matches real PCI ID) | D-03; DXGI/vendor paths not faked |
| TPM-backed identity | Untouched | Cannot forge EK/EKcert/Quote; `tbs.dll` imports in a client are most likely HWID/licence reads |
| Windows registry machine IDs / computer name | Yes (MachineGuid, HwProfileGuid, telemetry, ProductId, InstallDate, name, HP keys, DUID, SusClientId, profiles) | Journaled |
| Service/driver management | Only our own filter service install/uninstall | — |
| Process anti-debug / anti-cheat handling (RPM/WPM, thread control) | No — out of scope for the product (D-09); generic lab-only `ProcCtl` tool (LAB-76, `docs/procctl.md`) only exercises enumeration/read/freeze/journaled patch-restore against its own child, does not target games/anti-cheat | Not built into the product |
| Temp staging / cleanup, PS history wipe | deep-clean (temp, WER, Panther, PSReadLine history, event logs) | No staging dirs |
| Persistence | Persistent across reboots until `restore` | Their "IDs last until reboot" is a session-only model; an optional ephemeral mode is a possible v2 UX idea, not a requirement |
| Licence key/trial + HWID-bound auth (client) | Not applicable (no commercial licensing) | — |

Takeaways for v2: breadth over ours is mostly in domains we deliberately keep
as residuals (TPM, GPU, UEFI vars) or in out-of-scope kernel hooking/surface;
the one legitimate gap where their kernel help likely wins is **storage PnP
identity at the source** — exactly what VMiniport 2b targets. Feature-count is
not the same as engineering quality: our differentiators stay determinism,
59-view consistency, realistic tokens, journaled reversibility, leak audits and
documented residuals.

## Process memory + thread control lab tool (ProcCtl, LAB-76, 2026-12-28)

`lab/ProcCtl.cpp` (+ `lab/build-procctl.ps1`) implements the generic mechanics
behind that competitor capability as a **lab-only** tool, isolated from the
product layers: process/module/thread/region enumeration, module+RVA address
resolution, protected memory read/write with page-protection save/restore,
thread freeze/resume (including spawned-thread passes), and a DPAPI
machine-scope journal that records original/patched bytes and process identity
before a write, verifies after write, rolls back on failure, and restores in
reverse order (PID-reuse safe; stale records dropped). Guards refuse the current
process and core system images; protected/PPL processes are unsupported.

`procctl.exe selftest` spawns a benign child target and passes **43 checks** on
arm64 (work VM, `runs/20261228T032422Z-build-procctl-arm64/`) and x64 (dedicated
laptop, temporary folder removed, `runs/realhw/phase3/procctl-x64-log2.txt`).
Design, commands and limitations: `docs/procctl.md`. It is a testable
building-block reference, not a game/anti-cheat-targeting or evasion feature,
and is not wired into `OemCfg.ps1`/release.

## Residual prototype ideas (not needed for product, tracked in backlog notes)

None of the evaluated prototypes above has a positive expected value under the
current requirements without new hardware (second machine, USB/SD media, DMA
card) or firmware access (BIOS key enrollment). The only remaining soft
footprint is the test-signing flag / self-signed test cert
(`docs/signing.md` D-01); the tool-name rename is done (`docs/rename-plan.md`).
