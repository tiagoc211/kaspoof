# BYOVD disk filter loader

`OemCfgLoader.exe` (V4) embeds XOR-obfuscated copies of the signed Intel
Ethernet diagnostics driver `iqvw64e.sys` and the runtime filter
`OemCfgFilter.sys` (no plain `.sys` files are installed). At load time it writes
`iqvw64e.sys` to a temporary file with a random name, registers it under a
random service name, uses its kernel read/write primitives to manually map the
filter into executable kernel pool (PE relocations/imports, `IoCreateDriver`,
seeded from `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile\LastProfileUpdate`; `load <seed>` requires a valid 1–63 printable-ASCII seed and the filter fails closed when the registry seed is missing/invalid), then overwrites/deletes the
temporary driver file, removes the random service key and unloads the
vulnerable driver. While its kernel primitives are available the loader also
cleans the vulnerable driver's traces: `PiDDBCacheTable` entry, CI
`g_KernelHashBucketList` entry, `KLDR_DATA_TABLE_ENTRY.BaseDllName` length
(MmUnloadedDrivers) and WdFilter `RuntimeDriversList`/array/count. The temp
file name matches the random service name, and the file is overwritten over
its full size before deletion. After `IoCreateDriver` succeeds the mapped
image's PE header is zeroed in kernel memory; sensitive filter strings are
XOR-decoded at runtime and the control device/symlink names are derived from
the seed. The loader's own sensitive strings (vulnerable device path, registry
paths, trace-cleanup/format labels, module/export names) are also XOR-decoded
at runtime, embedded blobs use a positional rolling XOR, and the executable
pool tag is randomized per load. No `NtLoadDriver` for the filter, no service
registration for the filter, no `loader.log`, no `PsLoadedModuleList` module
entry and no `ci.dll!g_CiOptions` patch (DSE stays enabled the whole time). The
mapped image remains until reboot. The filter also patches
`IOCTL_DISK_GET_DRIVE_LAYOUT_EX` / `IOCTL_DISK_GET_PARTITION_INFO_EX` so GPT
`DiskId`, GPT/MBR partition GUIDs and the MBR disk signature are derived from
the seed (while partition type GUIDs are preserved). Raw low-offset disk reads
(IRP_MJ_READ) containing a valid primary GPT header are also patched in the
filter: GPT DiskGUID, partition GUIDs when the complete entry array is in the
same buffer, the MBR signature, and both GPT CRCs. V4.5.5 extends this to a
validated backup GPT header (`MyLBA != 1`, `AlternateLBA = 1`, valid header CRC
and sector-size relation) and full primary/backup entry arrays in the same
buffer as their header, plus a validated MBR-only sector-0 signature; partial
or entry-array-only reads, buffered (non-MDL) and chained-MDL reads are left
unchanged so GPT CRCs stay consistent. V4.5.6 also derives printable ASCII
storage-adapter serial (wide), ASCII FRU IDs, NVMe namespace NGUID/EUI64
(`CNS=0`) and Ex protocol-specific replies; topology/health properties and
binary/checksummed FRUs are preserved. In v4.5.1 the filter
also attaches above `\Device\spaceport` and patches
`IOCTL_SPACEPORT_GET_DRIVE_INFO` (0xE70408) / `GET_DRIVES` (0xE70404) replies:
printable `eui.`/`naa.`/bare UniqueId runs use the same `"uid-id"`/`"uid"`
derivation as `StorageDeviceUniqueIdProperty` (matching `Get-Disk.UniqueId`),
and the identifier table at `+0xA58` (count/size/list offset) is parsed to
derive binary `STORAGE_IDENTIFIER` payloads such as the 8-byte NAA of
SATA/RAID disks; the legacy fixed `+0xCAA` raw NAA fallback remains for
synthetic/older records without a valid table. `load-driver` refreshes the
storage provider cache and restarts `smphost` only on mismatch. Validated on
LAPTOP (4.5.27): `physicaldisk_uniqueid=synced`, both disks match, verify
113/0; restore returns originals and ORIGINAL 109/0.

Requirements:
- x64 Windows, administrator, Secure Boot OFF (unsigned UEFI SMBIOS loader),
  DSE ON, Memory Integrity/HVCI OFF.
- The vulnerable driver must not be blocked by the Microsoft Vulnerable Driver
  Blocklist (`HKLM\SYSTEM\CurrentControlSet\Control\CI\Config\VulnerableDriverBlocklistEnable=0`)
  or by antivirus/EDR; add a local exclusion for the lab folder if needed.
- `iqvw64e.sys` is a third-party signed Intel binary extracted from the
  `TheCruZ/kdmapper` project resource (`intel_driver_resource.hpp`; kdmapper is
  MIT, the Intel driver redistribution terms are separate and need review).
  The IOCTL protocol/case values follow the public kdmapper implementation.
- The runtime filter is never detached live: `unload-driver`/restore only remove
  the service key and the filter stays attached until reboot (deleting live
  storage-stack filters breaks cached handles and can kill csrss/0xEF).
- `Update-StorageProviderCache -DiscoveryLevel Full` after load is required to
  refresh Get-PhysicalDisk Model/Serial/Firmware; `load-driver` runs it twice
  and restarts `smphost` on a UniqueId mismatch so `Get-PhysicalDisk.UniqueId`
  picks up the spaceport reply patch. Residual: non-EUI/NAA/provider-native
  identifier formats and hosts where `\Device\spaceport` cannot be attached
  (`OemCfgLoader stats` reports `spaceport_attached` / `spaceport_patched`).

The filter is two-phase: apply + reboot stages SMBIOS/user-mode layers and the
disk filter is loaded on demand after each boot (`kaspoof -Mode load-driver`).

TPM residual and TPM-off deployment (v4.5.19): CfgCtl still only scrubs the
Windows registry EK identity caches (`Endorsement\EKCertStore`/`EKCertStoreECC`
leaf certificates and `EKPub`) journaledly and issues no TPM/TBS commands.
`scrub-net` (run by `OemCfgNetScrub` at boot/logon and every minute) now
re-scrubs those caches after Windows repopulates them, honoring the journal
`--skip-tpm` marker and working cleanly when TPM is absent/disabled while
still cleaning stale Endorsement state. If TPM remains enabled in firmware, a
direct TPM2 quote/credential challenge to the hardware EK/TPM key can still
answer; disabling TPM in BIOS/UEFI firmware is the reliable way to remove that
evidence, and the user-mode layers support that mode cleanly. No clear/disable/
ownership/AIK/SRK/BitLocker/Windows Hello or PCR state is touched. Validated
on LAPTOP with TPM on (4.5.19): active `verify`/consistency 98/0, TPM caches
0/absent and `EKPub` absent after boot re-scrub, idempotent second `scrub-net`,
restore returned apply-time EK certs/EKPub and ORIGINAL 100/0; firmware TPM-off
validated on LAPTOP (4.5.22 cycle): Get-Tpm present/ready false, service
Stopped, consistency `tpm.off=True layer_active=True` caches 0/EKPub absent,
active 98/0; restore with TPM off restored apply-time EK certs/EKPub and
ORIGINAL 100/0. `--skip-tpm` remains host-tested only.

V4.5.20 hardening: `StorageAdapterSerialNumberProperty` is 57 (53 is
topology and left untouched) and NVMe protocol-specific parsing accepts only
`ProtocolTypeNvme=3` (ATA=2 untouched). All storage identifier surfaces use
one canonical byte derivation (`uid-id` with top-nibble preservation) and
printable `eui.`/`naa.`/bare hex tokens decode/re-encode through the same
bytes, so `StorageDeviceIdProperty`/`StorageDeviceUniqueIdProperty`, VPD 0x83,
spaceport raw/printable and NVMe NGUID/EUI64 agree; vendor strings share the
`vendor` domain. The driver and loader no longer fall back to a default seed;
a missing/invalid seed means no derived storage values. CfgCtl volume journal
records also store the volume GUID path and restore refuses to write if the
drive letter now maps to a different volume (legacy no-GUID journals keep the
drive-letter fallback). Validated on LAPTOP (4.5.20, active vs restored):
NVMe protocol-specific property 50 with `ProtocolTypeNvme=3` changed, adapter
serial property 57 changed, topology property 53 stayed identical,
UniqueId/DeviceId/DeviceProperty changed, active verify/consistency 98/0 and
restored ORIGINAL 100/0.

V4.5.21 storage filter architecture v2: dynamic disk attachment replaces the
one-shot `Harddisk0..63` scan. `OemCfgFilter.sys` registers
`IoRegisterPlugPlayNotification` for `GUID_DEVINTERFACE_DISK` with
`PNPNOTIFY_DEVICE_INTERFACE_INCLUDE_EXISTING_INTERFACES`, so existing/new/
hot-plugged disks (including numbers above the initial bounded 0..255 scan)
attach automatically without re-running `load-driver`; attachments are
deduped by target/filter pointer in a mutex+spinlock-protected bounded
512-entry tracker (duplicate/invalid/full attempts report
`attach_duplicates`/`attach_failed` and never create a second filter device).
A coalesced `KTIMER`/`KDPC` 1-second retry worker with bounded backoff (every
tick for 10s, 5s up to 60s, then 30s) attaches `\Device\spaceport` /
`\??\spaceport` if it appears after load and rescans disks (0..255) if PnP
notification registration failed; the work item is only queued when a retry
is actually due. `DriverUnload` unregisters notifications, cancels the timer,
drains/frees the work item, deletes attached filter devices and removes the
control device/symlink; the BYOVD loader still intentionally never unloads
live filters (reboot required). Central storage IOCTL coverage is extended:
`IOCTL_STORAGE_PROTOCOL_COMMAND` (verified `0x002DD3C0` =
`CTL_CODE(0x2D, 0x04F0, METHOD_BUFFERED, FILE_READ_ACCESS|FILE_WRITE_ACCESS)`)
handles NVMe admin IDENTIFY (opcode 0x06, CommandSpecific=1, success
ReturnStatus; `STORAGE_PROTOCOL_STATUS_SUCCESS=1` is required, pending/error
responses are left untouched) for CNS=1 Controller and CNS=0 Namespace with full
offset/length validation reusing the existing NVMe Identify patch functions;
SAT SCSI ATA PASS-THROUGH (0x85/0xA1) IDENTIFY DEVICE/PACKET DEVICE
(0xEC/0xA1) data-in replies reuse the ATA Identify patch; `IOCTL_ATA_PASS_THROUGH(_DIRECT)`
accepts 0xEC/0xA1 with hardened buffer bounds; VPD page 0x89 (ATA Information)
patches its embedded 512-byte IDENTIFY block at +60. `OemCfgLoader stats`
keeps all existing fields/`spaceport_attached`/`spaceport_patched` semantics
and appends `attached_dynamic`, `attached_pnp`, `attached_retry`,
`attach_attempts`, `attach_duplicates`, `attach_failed`,
`pnp_notify_registered`, `pnp_notify_events`, `spaceport_retries`,
`protocol_cmd_requests`, `protocol_cmd_patched`, `scsi_ata_patched` and
`vpd89_patched` (loader change is stats struct/output only; CLI unchanged).
Host vectors (normal + ASAN/UBSAN) cover name parsing, tracker dedupe/remove/
capacity, retry cadence, ProtocolCommand malformed/bounds cases, SAT ATA
pass-through and VPD 0x89 valid/malformed pages. Validated on LAPTOP x64 in
the combined 4.5.22 build: PnP notification registered, existing 2 disks +
spaceport attached, active verify/consistency 98/0; after fixing the WDK
arrival GUID (`CB3A4004-46F0-11D0-B08F-00609713053F`) and adding a bounded
rescan on arrival, temporary VHD attach raised `attached 3->4` with
`attached_dynamic=1`, `attached_pnp=1`, `attach_failed=0`, detach
`detached=1` (`attached` counter is cumulative). NVMe
`IOCTL_STORAGE_PROTOCOL_COMMAND` admin Identify is rejected by Windows 26H2
(`ioctl_err:317`) both active and original/flags0/adapter; active dispatch was
confirmed (`protocol_cmd_requests 0->8`) and response patching is covered by
host/WDK vectors; SCSI SAT ATA/VPD 0x89 are host/ASAN-tested only on the NVMe
unit. Residuals: tracker caps at 512 attachments; later-spaceport retry not
hardware-exercised; NVMe passthrough covers only admin IDENTIFY CNS 0/1;
SAT/VPD 0x89 depend on port/miniport CDB forwarding and leave SAT-layer
vendor/product/revision strings and non-identify ATA/SCSI commands untouched.

V4.5.25 per-disk firmware revision: the filter no longer emits one global
4-char seed-only firmware revision for every disk. `OemCfgFilterDeriveCanonicalRevision`
uses the versioned `"revision-v2"` domain
(`hwidlab/disk-field/v1/revision-v2:<seed>:<context>`) to produce a
deterministic 8-char Crockford token per disk from the pre-patch original
identity context. Realistic field shapes are preserved: NVMe Identify
Controller FR is 8 chars, ATA IDENTIFY firmware is 8 chars (word-swapped),
descriptor ProductRevision is up to 8 chars NUL-terminated, SCSI standard
INQUIRY revision is the 4-char prefix of the same canonical token, and
STORAGE_HW_FIRMWARE_INFO Revision[16] is 8 chars + NUL padding (no 4-char
tokens with trailing spaces/garbage in 8-byte fields). The shared context is
the normalized original revision (trimmed printable ASCII, case-folded first 4
chars) because those surfaces do not all carry model/serial; when the original
revision is empty/zero/short/generic (`1.0`, numeric-only, all-same, `NONE`,
...) the context includes normalized original model and serial, so two disks
with different model/serial/revision get different tokens while placeholder
disks still separate by identity. CfgCtl `diskpnp` mirrors the 8-char token
for Enum\SCSI revision values. Host vectors (normal + ASAN/UBSAN) cover
distinct disks, repeated determinism, same-disk cross-surface agreement,
placeholder/zero originals and bounds/padding; all existing storage-surface
patches and tests are preserved. Validated in the combined 4.5.27 x64/arm64
build on LAPTOP: both disks show distinct 8-char firmware tokens,
`Get-Disk.FirmwareVersion == Get-PhysicalDisk.FirmwareVersion` 2/2 and
consistency disk firmware checks 4 PASS / 0 FAIL; restore returns original
firmware.

V4.5.23 manual two-phase: automatic Phase 2 (`OemCfgPhase2Load` task,
`auto-load-driver`/`phase2-task` modes, auto-load status fields/log) added in
4.5.22 was removed per deployment preference; two-phase is again manual
(Apply → Restart → `load-driver`). Legacy `OemCfgPhase2Load` task/log are
removed best-effort on upgrade/apply/restore. Manual `load-driver` remains
idempotent when the matching filter is already loaded (refreshes storage
provider cache/spaceport without double-loading); spoofing coverage/IDs are
unchanged. Validated on LAPTOP (TPM off): no auto task registered, post-reboot
stayed `PHASE 2 PENDING`, manual load reached `SPOOF ACTIVE` 98/0, second
manual load idempotent, restore returned ORIGINAL 100/0.

V4.5.24 realistic MAC derivation: `netcfg.ps1` `Get-DerivedMac` now preserves
a valid original globally administered unicast vendor OUI and derives the last
3 bytes from versioned `SHA-256("hwidlab/net/v2/" + seed + ":" + orig12)` with
deterministic retry so the result is always different, unicast and globally
administered (no `02:` LAA tell). LAA/multicast/all-zero/all-FF/zero-or-FF-OUI
originals use a curated fallback of real globally administered OUIs keyed by
seed/original (`00:1B:21`, `3C:52:82`, `50:EB:71` Intel; `00:E0:4C` Realtek;
`00:10:18` Broadcom; `B4:2E:99` GIGA-BYTE; `F4:8E:38` Dell; `2C:F0:5D`
Micro-Star) rather than clearing bits to create a fake/unassigned vendor OUI.
`CfgCtl.cpp` uses the same algorithm/fallback list for historical
`DefaultGatewayMac` signatures and a seed-keyed real-OUI fallback for active
ARP/NetworkList signature/DHCP gateway cache plus the DHCPv6 DUID link-layer
address, so cached network signatures stay consistent. Journal, restore,
reapply and idempotence are preserved (re-derive from the journaled original,
never from an already-spoofed MAC). Residual unchanged:
`Get-NetAdapter.PermanentAddress` / NDIS miniport cached hardware MAC cannot be
changed in user mode and remains reported via `permanent_differs`. Validation
fix (combined 4.5.27 LAPTOP run): Ethernet stays globally administered, while
wireless adapters (`MediaType` 802.11 / `NdisPhysicalMedium=9` / Wi-Fi,
Wireless or WLAN name/description) use the same canonical derivation with the
LAA bit `0x02` set on the first octet (unicast bit stays 0, OUI bytes 1-2 and
tail preserved), because Windows Native 802.11 ignored a globally administered
`NetworkAddress` and kept the original MAC. `consistency-check.ps1` enforces
the adapter-class bits only when `NetworkAddress` is present (ORIGINAL
hardware Wi-Fi MACs are normally global-unicast). LAPTOP validated: Wi-Fi 2
`mac_class=laa_unicast`, Ethernet 2 `global_unicast`, both `mac ==
NetworkAddress`, NDI defaults matched, active consistency 113/0, restore
returned hardware MACs and ORIGINAL 109/0; CfgCtl gateway/DUID paths remain
globally administered.

V4.5.26 SMBIOS remaining field coverage: the UEFI loader now also derives
Type 0 BIOS vendor/version/release date (date-shaped originals derive valid
`MM/DD/YYYY`, `YYYY-MM-DD` or `MM/DD/YY` dates), Type 1 manufacturer/product/
version, Type 2 manufacturer/product/version, Type 3 manufacturer/version and
Type 4 processor manufacturer/version strings, alongside the existing
serial/UUID/SKU/family/asset/OEM/Type 17/Type 22 fields. Type 2/3/4/22
multi-structure tables derive distinct per-occurrence values (`base` for
occurrence 0, `base:<n>` after), while single-structure outputs remain
deterministic; empty/unset and placeholder fields keep the placeholder-skip
policy (except the v4.5.18 Type 3 chassis serial rule). Processor Family enum
(`0x06`) and Processor ID CPUID (`0x08..0x0F`) are intentionally hardware-
backed and documented residuals; ACPI/MSDM and direct SPD SMBus reads remain
unmodified. CfgCtl mirrors the same derivation/date/indexed domains and
updates cached `SystemInformation`, `HardwareConfig` and
`HARDWARE\DESCRIPTION\System\BIOS` copies only when the existing value
matches the firmware original and the field is non-empty/non-placeholder
(BIOSReleaseDate/ChassisManufacturer/ChassisVersion also re-synced post-boot).
Host UEFI/CfgCtl selftest vectors cover every new field. Validated in the
combined 4.5.27 build on LAPTOP: active consistency 113/0 with 36 PASS checks
across BIOS/System/BaseBoard/Chassis/biosreg/sysinfo/hardwareconfig and 0 FAIL;
restore returns originals and ORIGINAL stays 109/0.

V4.5.27 GPU registry catalog realism/consistency + monitor audit: CfgCtl no
longer invents arbitrary decoy PCI IDs for `Enum\PCI` display `HardwareID`/
`CompatibleIDs` and display-class `MatchingDeviceId`. It derives a
deterministic identity from a small curated catalog of real GPU PCI IDs
(NVIDIA/AMD/Intel, discrete/integrated entries with matching canonical model
names). Policy: a known original PCI vendor VEN is authoritative and preserved;
otherwise vendor/type are inferred from `Mfg`/`DeviceDesc`. Candidate tiers
prefer same vendor+type, then same vendor, then same type, then any catalog
entry; the start index is SHA-256 of seed + original PCI tuple + preferences,
the original effective identity is skipped, and a different model name is
preferred. Malformed/absent PCI identities are a safe no-op; unknown/empty/
placeholder GPUs deterministically fall back to a catalog entry. Enum
`DeviceDesc`/`Mfg` and class `DriverDesc`/`ProviderName`/`HardwareInformation.
AdapterString`/`ChipType`/`VideoProcessor` align to the same selected catalog
model/vendor per matching original VEN/DEV (multiple GPUs keep distinct class
entries), so registry PCI copies and display strings describe one coherent real
GPU. Every change is journaled/restored, and `scrub-net` replays GPU
PCI/display/VBIOS values from journal originals idempotently. VBIOS
`BiosString`/`VideoBiosVersion`/`VideoBiosDate` retain the existing
format-preserving token/date transform via shared `BuildDerivedVbiosData`
(no-digit/empty values remain no-ops; no catalog override is invented where no
entry exists). Monitor audit: EDID block-0 rewrite now replaces all `0xFC`/
`0xFF` text descriptors (duplicates included); string/multi-string registry
value copies in active `Enum\DISPLAY` model/instance/Device Parameters and
monitor class keys are scrubbed from the same derived EDID identity, while
binary blobs/Properties, EDID extension blocks, other descriptor tags and the
active PnP key path/kernel `PNPDeviceID` stay untouched/documented residuals.
`consistency-check.ps1` reports GPU/monitor values as hashes/counts/booleans
only (no raw IDs) and checks class/Enum PCI agreement. Residuals: direct PCI
config space, DXGI, NVAPI/NVML/NV-SMI VBIOS/UUID/board serial, driver
version/date, GPU/monitor active PnP key paths and live kernel `PNPDeviceID`
remain hardware/vendor-driver backed and require kernel graphics/vendor driver
or hypervisor. Validated in the combined 4.5.27 build on LAPTOP: active
verify/consistency 113/0, `gpu.classMatchingIdMatchesHwid` PASS, GPU/monitor
INFO hash/boolean-only (`monitor.count=1 pnp_hwid_match=1 override_matched=1`,
monitor checks 7/7 PASS); restore returns originals and post-reboot ORIGINAL
109/0. Validation fix: the spaceport drive-info reply carries a
`STORAGE_IDENTIFIER` table header at `+0xA58` (NumberOfIdentifiers, Size,
ListOffset); the filter now validates that walk and derives each binary
`STORAGE_IDENTIFIER` payload (e.g. SATA/RAID 8-byte NAA) while skipping it in
the printable passes, so `Get-PhysicalDisk.UniqueId` follows the actual
variable-offset table instead of a stale fixed `+0xCAA` raw field (legacy
`+0xCAA` fallback retained for synthetic/older records). LAPTOP
`Get-Disk.UniqueId == Get-PhysicalDisk.UniqueId` 2/2,
`physicaldisk_uniqueid=synced`, `spaceport_patched=6`.

UEFI SMBIOS loader footprint (v4.5.17–v4.5.18): the firmware entry uses the
generic description `Windows Boot Manager`; `stage-uefi.ps1` migrates legacy
`OEM Configuration Table Loader` entries and removes leftover staging files so
only `oemcfg.efi` + `config.txt` remain on the ESP. Verbose `report.txt` and
raw dumps are opt-in diagnostics (`report=1`/`raw=1`) and stale copies are
cleaned at boot and deep-clean. The loader derives SMBIOS Type 1
serial/UUID/SKU/Family, Type 2 serial/asset, Type 3 serial/asset/OEM-defined,
Type 4 serial/asset/part, Type 11 known-token OEM strings, Type 17 memory
manufacturer/serial/asset/part/firmware/JEDEC IDs (populated DIMMs only) and
Type 22 battery serial. Since v4.5.18 the Type 3 Chassis Serial Number (offset
`0x07`) is derived for any non-empty original value under `chassis-serial`,
including generic firmware placeholders such as `Chassis Serial Number` that
Windows exposes as `Win32_SystemEnclosure.SerialNumber`; empty/unset chassis
serial and other placeholder surfaces keep the placeholder-preserving policy.
CfgCtl mirrors the same derivation and aligns cached `ChassisSerialNumber`
copies in `SystemInformation`, `HardwareConfig` and
`HARDWARE\DESCRIPTION\System\BIOS` (validated on LAPTOP: WMI chassis serial
changed from the placeholder, `smbios.chassis.*` 4/4 PASS, restore returned
placeholder; cached copies were absent on this unit). ACPI/AML tables (including `MSDM`/`SLIC`)
are not rewritten. Residual: the ESP path `\EFI\OemCfg\oemcfg.efi` stays
visible in firmware NVRAM/`bcdedit /enum firmware` and `config.txt` holds
mode/seed — unavoidable for an unsigned UEFI boot application.
