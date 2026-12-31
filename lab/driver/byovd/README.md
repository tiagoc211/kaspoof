# BYOVD disk filter loader

`OemCfgLoader.exe` (V4; deployed under the neutral name `drvldr.exe`) embeds
XOR-obfuscated copies of the signed Intel Ethernet diagnostics driver
`iqvw64e.sys` and the runtime filter `OemCfgFilter.sys` (deployed as
`storflt.sys`; no plain `.sys` files are installed). At load time it writes
`iqvw64e.sys` to a temporary file with a random name, registers it under a
random service name, uses its kernel read/write primitives to manually map the
filter into executable kernel pool (PE relocations/imports, `IoCreateDriver`,
seeded from `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile\LastProfileUpdate`; the value stores only the seed-at-rest token `s2:<hex>` — never plaintext — and `load --stdin` (or legacy `load <seed>`) requires a valid 1–63 printable-ASCII seed; the filter fails closed when the registry token is missing/invalid), then overwrites/deletes the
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
buffer as their header, plus a validated MBR-only sector-0 signature. V5.0.1
adds buffered (non-MDL) reads, chained-MDL reads (bounded non-paged scatter
gather) and a bounded per-disk GPT layout/cache so partial array and full
entry-array-only reads are patched consistently with the derived array/header
CRC after the layout has been observed; a standalone array read before any
header is still left untouched (no self-describing CRC/layout), and a header
served before the derived array CRC is known marks the cache stale so a later
standalone array read is never made inconsistent with it. Paging I/O is left
unchanged so the file-system cache never sees mixed sectors. V5.0.1 also
cover spaceport `STORAGE_IDENTIFIER` CodeSet 2/3/4 payloads (ASCII/UTF-8/
UTF-16) plus canonical GUID tokens, ATA IDENTIFY WWN (words 108..111),
ProtocolSpecific ATA Identify, and NVMe Identify Controller IEEE OUI bytes;
non-NAA/EUI binary payloads use the same canonical uid-id bytes. V4.5.6 also derives printable ASCII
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

Post-5.0.1 network/monitor residual layer (host-tested + ARM64 VM E2E; real
x64 hardware validation pending): live ARP/gateway neighbor spoofing (IPv4 + IPv6) is opt-in via
`cfgctl apply --arp-spoof` and disabled by default because a permanent static
derived gateway MAC breaks routed connectivity (ARM64 E2E: ping=False with the
spoof, ping=True after removing it). By default the live neighbor remains
hardware/network-resolved and consistency reports the honest residual
`live_gateway_neighbor_hardware_resolved_default_safe`; NetworkList signature
`DefaultGatewayMac` and DHCP gateway cache are still derived by default. The
opt-in path keeps per-family route checks, `ResolveIpNetEntry2` IPv6 fallback,
gateway-row-only replace (no full cache flush), verify/dynamic fallback,
journaled original state/MAC restore, scrub-net route-matched reapply and
static-only `arp`/`arp6` consistency checks; output prints booleans/states only. InterfaceGuid/NetCfgInstanceId rotation remains
intentionally disabled because renaming the binding GUID breaks NDIS miniport
add after reboot (`interface_guid_rotation_safe=False
reason=miniport_binding_preserved`). NIC PnP/PCI/USB class/Enum descriptive and
HardwareID copies now also cover installed network class keys without a
hardware-ID token (Bluetooth PAN/virtual/WAN); live `PNPDeviceID`/Enum paths
remain kernel-enumerated residuals. Static DNS `Domain`/`SearchList`
(global+per-interface Tcpip/Tcpip6), all reachable OneSettings `deviceid`
copies (native+WOW6432Node), DUID global/per-interface copies and newly created
NetworkList saved profiles/signature `DnsSuffix`/active gateway MAC are scrubbed
idempotently (profile rename/repoint is write-ahead journaled; active consistency
checks profile GUID v4/derived name and signature gateway/suffix; interface GUID
remains binding residual);
boot-discovered persistent values are write-ahead journaled
(original/ABSENT) before mutation so restore remains exact. `OemCfgNetScrub`
has 20s and 60s boot settle passes (second pass catches delayed TPM/network cache repopulation), logon trigger, 1-minute fallback, DHCP-Client/Admin
50036–50041 and NetworkProfile event triggers, and the task is removed before
`cfgctl restore` to avoid the scrub-vs-restore race. Bluetooth PAN/virtual
adapters keep the journaled `NetworkAddress` keyword attempt and report
`driver_honors_keyword`/`keyword_limit` honestly while `vwifimp`/`wanarp`
services and Bluetooth radio `BD_ADDR`/permanent NDIS MAC stay untouched
residuals. Monitor EDID now replaces all block-0 0xFC Name and 0xFF Serial
descriptors, enforces plausibility (registered PNP code, valid product code,
numeric+text serial changed together from the new numeric serial, allowed
week/year, checksum), journals original names/serials, and `edid-override.ps1 reapply`
re-applies EDID/EDID_OVERRIDE when PnP resets them (skipping a changed
monitor); consistency checks live EDID plausibility (registered mfg/product/week/year/
checksum), journal-derived EDID, numeric+text serial change, Name/Serial
descriptors and absence of original tokens in active Enum\DISPLAY/class keys, while live
display-miniport/kernel PnPDeviceID, active Enum\DISPLAY key paths, EDID
extension blocks and other descriptor tags remain documented residuals. Host
tests pass; ARM64 VM E2E passed for the combined build; real x64 hardware
validation is pending and output/logs/tests never print raw identifiers. FACEIT/HWID-Privacy alignment covers IPv4+IPv6 neighbor
entries, saved-network profile GUID + gateway MAC, profile/interface-adjacent
GUID copies, NIC descriptive/current MAC surfaces, DUID, OneSettings and live
EDID plausibility/Name/Serial; live NDIS OID/permanent MAC, interface GUID
rotation, Bluetooth radio BD_ADDR and display-miniport/kernel PnP IDs remain
hardware/firmware/bus-backed residuals.
V5.0.1 disk/volume full coverage (host-validated; hardware E2E pending):
- Driver raw reads: buffered (non-MDL), chained-MDL (bounded non-paged scatter
  gather), cached partial/entry-array-only GPT views with recomputed header
  and array CRCs; paging I/O untouched; stale-header guard keeps previously
  delivered headers consistent. Spaceport STORAGE_IDENTIFIER CodeSet 2/3/4
  payloads + canonical GUID tokens, ATA WWN, ProtocolSpecific ATA Identify
  and NVMe IEEE OUI derived. New loader stats counters: `spaceport_id_entries`,
  `raw_reads_patched`, `raw_reads_buffered`, `raw_reads_chained`,
  `raw_reads_skipped`, `gpt_cache_hits`, `ata_wwwn_patched`,
  `nvme_ieee_patched`.
- User-mode CfgCtl disk/volume layer (same on x64 and ARM64; no loader needed):
  `Services\disk|partmgr|EhStorClass|volsnap|volmgr|...\Enum` path copies,
  `Enum\STORAGE\Volume(+Snapshot)` / DeviceClasses / volume-class value
  copies, ContainerID values + `Control\DeviceContainers` key moves, per-user
  `MountPoints2` volume-GUID keys/values, USBSTOR serial path parts and
  MountedDevices alias replay are journaled/restored and replayed idempotently
  by `scrub-net` (`disk_volume_updated`). MountedDevices binary volume-ID blobs
  remain original for boot safety (boot-time mount manager matches them before
  the manual Phase 2 filter loads; a boot-start block filter or on-disk GPT/MBR
  rewrite would be required). Kernel PNPDeviceID/Enum instance key paths, USB
  bus instance serials and ARM64 raw disk identity remain kernel/bus residuals.

Supplemental EAC/HWID plausibility (V5.0.1): blank/zero/NUL-only disk serial
fields now get a deterministic printable, non-blank, non-all-same/non-`000...000`
space-padded token (NVMe 20-byte SN, ATA/VPD/SCSI serial fields); blank/zero
model fields select a real catalog model (capacity-class coherent where the
original model discloses capacity; NVMe 40-byte MN space-padded); GPT derived
DiskGUID/partition GUIDs are unique/non-zero with valid primary/backup CRCs.
User-mode CfgCtl also scrubs `HARDWARE\DEVICEMAP\Scsi` LUN
`Identifier`/`SerialNumber` values (EAC scan surface) and the existing CPU
layer covers `HARDWARE\DESCRIPTION\System\CentralProcessor\0`; BCD store is
boot-critical and not raw-edited (device elements follow derived volume IDs),
while MBR/GPT/volume serial/alias/volume-GUID copies are covered.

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
  (`OemCfgLoader stats` reports `spaceport_attached` / `spaceport_patched` and
V5.0.1 adds `spaceport_id_entries`, `raw_reads_patched`, `raw_reads_buffered`,
`raw_reads_chained`, `raw_reads_skipped`, `gpt_cache_hits`, `ata_wwwn_patched`
and `nvme_ieee_patched`).

The filter is two-phase: apply + reboot stages SMBIOS/user-mode layers and the
disk filter is loaded on demand after each boot (`kaspoof -Mode load-driver`).

TPM residual and TPM-off deployment (v4.5.19 + V5.0.1): CfgCtl scrubs
Windows registry EK/Admin attestation caches journaledly and issues no
TPM/TBS commands: `Endorsement\EKCertStore`/`EKCertStoreECC` leaf
certificates + `EKPub`, `Admin\SRKPub`/`WindowsAIKPub`/`PlatformQuoteKeys`
values/subkeys + `IntermediateCACertStore\Certificates` entries, and
`C:\Windows\Logs\MeasuredBoot\*.log` files (new file journal kind,
restored exactly). `scrub-net` (run by `OemCfgNetScrub` at boot/logon and
every minute) re-scrubs those caches/logs after Windows repopulates them,
honoring the journal `--skip-tpm` marker and working cleanly when TPM is
absent/disabled while still cleaning stale state. V5.0.1 adds opt-in UEFI
`tpm=hide` (`stage-uefi.ps1 -Tpm hide`, `kaspoof -Mode new-identity -HideTpm`,
default off, refused while BitLocker protection is On): it installs a
relocated ACPI XSDT/RSDT copy with TPM2/TCPA entries removed (lengths,
checksums and RSDP updated; invalid input fails safe) and drops SMBIOS Type 43
from the patched copy, hiding the TPM device from PnP/TBS/attestation for that
boot without changing firmware; restore/probe boot restores visibility. If TPM
remains enabled and unhidden, direct TPM/TBS/TPM2 quote/credential/EK
challenges still answer from hardware (`Get-TpmEndorsementKeyInfo`, TBS,
NCrypt, live PCRs) and Windows Hello NGC containers/BitLocker keys/owner auth/
root CA stores/live `.evtx` logs are deliberately untouched; the firmware NVRAM
EK certificate copy is also hardware-rooted (safe rewrite needs platform/owner-
auth TPM2 NV commands) and is only masked by `tpm=hide` or firmware TPM-off.
Read-only diagnostics (HWID-Privacy-style inventory) report TPM state/
manufacturer/fw/spec presence, live EK public-key/cert counts, EKPub SHA-8
prefix and Admin caches without raw keys/certs/thumbprints/issuers; no
fabricated EK/cert chain is ever substituted.
Anti-cheat requirements are flagged honestly: EAC/FACEIT/Ricochet/ACE require
TPM2 + Secure Boot (FACEIT sends EK SHA-256); Vanguard/EA may require
IOMMU/VBS/HVCI; kaspoof requires Secure Boot OFF and clears VBS/HVCI/blocklist,
so those requirements are not met/spoofed by design. Disabling TPM in
BIOS/UEFI firmware is the persistent complete mitigation. Validated on LAPTOP
with TPM on (4.5.19): active `verify`/consistency 98/0, TPM caches 0/absent
and `EKPub` absent after boot re-scrub, idempotent second `scrub-net`, restore
returned apply-time EK certs/EKPub and ORIGINAL 100/0; firmware TPM-off
validated on LAPTOP (4.5.22 cycle): Get-Tpm present/ready false, service
Stopped, consistency `tpm.off=True layer_active=True` caches 0/EKPub absent,
active 98/0; restore with TPM off restored apply-time EK certs/EKPub and
ORIGINAL 100/0. V5.0.1 TPM additions are host-tested (pytest + UEFI ACPI
vectors); hardware validation pending. `--skip-tpm` remains host-tested only.

V5.0.1 footprint / detection-tell layer: seed-at-rest v2 token
`seedv2=s2:<hex>` (shared UEFI/CfgCtl/PowerShell/driver/loader; legacy plaintext
is read-only migration and overwritten) replaces plaintext seed in ESP
`fwcfg.dat` and the registry `LastProfileUpdate` value; CfgCtl/journal/netcfg/
edid/status/logs emit only `seed_fp`/`seed_ref`, never raw seeds. Seed is
passed to loader/scripts/cfgctl via stdin (`load --stdin`, `-SeedStdin`,
`--seed-stdin`) and wiped from loader memory; no seed is placed in process
command lines by kaspoof. Runtime deployment uses neutral
`C:\ProgramData\Microsoft\Windows\CacheData` (`app\sys\...`, `devctl.exe`,
`procmod.exe`, `drvldr.exe`, `fwcfg.efi`), neutral hidden task
`WindowsCacheMaintenance`, neutral ESP path `\EFI\System\fwcfg.efi` +
`fwcfg.dat` with generic `Windows Boot Manager` description and `winc:`
control device prefix; legacy `OemCfg`/`kaspoof` paths, tasks, service/cert/
sys, ESP config and shortcuts are migrated/removed. Deep-clean defaults cover
Recent/JumpLists/CrashDumps/MRU/PS history/SetupAPI/Prefetch/WER/targeted event
logs/temp/Explorer caches (full event-log wipe and VSS/USN purge remain
opt-in). `lab/footprint-audit.ps1` and consistency footprint checks report
counts/booleans only; no Defender RTP/IOAV/tamper disabling and no C2/license
server. Residuals: `s2:` is machine-local obfuscation (recoverable by a
privileged admin/EDR with memory access during active apply/load), the active
seed still exists in process memory during apply/load, the neutral ESP path
and `fwcfg.dat` remain visible in NVRAM/ESP (unsigned UEFI boot app), pre-existing
OS/EDR telemetry, hardware-backed identifiers and the mapped filter until
reboot remain residual; the loader embeds BYOVD payload by design.

Supplemental detection-research hardening (V5.0.1): registry mutations are
paced (4 ms) in CfgCtl and netcfg/edid scrub loops to soften ETW-visible
write/delete bursts; filter patch allocations use a seed-derived pool tag
instead of a fixed tag; the loader best-effort clears `MmLastUnloadedDriver`
when exported and prints truthful `trace_last_unloaded` status alongside the
existing PiDDBCacheTable/CI hash/MmUnloadedDrivers/WdFilter results. Footprint
and consistency audits check that no unknown filter binding is attached to
network class UpperFilters/LowerFilters or Nsi/NetIo parameters. Deep-clean
also removes Steam local logs/htmlcache/httpcache/loginusers.vdf, MuiCache/
FeatureUsage MRU, LogonUI last-user hints and DeviceMetadataCache. Honest
limits: ETW registry telemetry, driver-load/vulnerable-driver (`iqvw64e`)
CI/blocklist/process-driver telemetry, mapped filter/device objects and any
failed trace-cleanup attempt remain detectable by kernel anti-cheat; this code
does not patch ETW, does not disable Defender RTP/IOAV/tamper, has no
C2/license server and uses no VMProtect-style evasion. `MmLastUnloadedDriver`
is only cleared when the expected export is present; `MmUnloadedDrivers`/
pool/header correlation and driver-load list entries remain build/monitor
dependent. Steam account/SteamID is server-side; user profile folder/SID and
`C:\Users` path are not safely renameable.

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
backed and documented residuals; direct SPD SMBus reads remain (ACPI/MSDM/
SLIC rewritten copy-on-write by the V5.0.1 UEFI layer)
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

UEFI firmware loader footprint (V5.0.1): staging relocated from
`\EFI\OemCfg\oemcfg.efi` + plaintext `config.txt` to neutral
`\EFI\Microsoft\Boot\bootres.efi` + OCF1-obfuscated `bootres.dat`;
`stage-uefi.ps1` migrates legacy entries/files, deletes duplicate/legacy
entries, keeps one generic-description `Windows Boot Manager` entry first in
`{fwbootmgr}` displayorder, verifies path/order/bootsequence, removes stale
diagnostics, never echoes the seed, and guards Secure Boot (patch refuses when
ON; probe/restore removes staged loader files/entries). Verbose `report.txt`
and raw dumps are opt-in (`report=1`/`raw=1`); reports/collect output never
print raw seeds/identifiers/keys. The loader derives SMBIOS Type 1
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
placeholder; cached copies were absent on this unit). V5.0.1 adds copy-on-write
ACPI namespace rewriting from the same seed: RSDP/XSDT/RSDT OEM IDs, all
copied table OEMID/OEM Table ID, FADT DSDT pointer rewrite, DSDT/SSDT AML
vendor string `_HID`/`_CID` derivation (standard IDs/non-string forms kept),
MSDM product-key derivation (validated metadata/key shape), SLIC header
identity with body preserved, full checksum recomputation and install only
after internal verification; any failure leaves the original ACPI namespace
intact. SystemUUID NVRAM is synchronized with the SMBIOS Type 1 UUID (layout
detected, readback verified, original value/absent state/layout backed up
OCF1-obfuscated in config and restored in probe mode; read-only variable
reported safely). Boot####/BootOrder/BootCurrent, Windows Boot Manager path,
WinRE recovery link/files, ESP partition/footprint, BCD version-1 object GUIDs
and firmware EK cache vs live TPM EK are audited hash/boolean-only; version-1
BCD GUIDs (MAC/creation date) are boot-critical residual. Residual: neutral
Boot#### NVRAM entry/path remains visible in `bcdedit /enum firmware`,
physical firmware flash is untouched, non-string/package AML IDs and Windows
ACPI device instance/PNP paths/driver bindings are not rewritten, OCF1
obfuscation uses a static key in source, read-only SystemUUID/missing NVRAM
write access and real-hardware validation of the V5.0.1 firmware layer are
pending (host-side vectors only).
placeholder; cached copies were absent on this unit). ACPI/AML tables (including `MSDM`/`SLIC`)
are not rewritten. Residual: the ESP path `\EFI\OemCfg\oemcfg.efi` stays
visible in firmware NVRAM/`bcdedit /enum firmware`; V5.0.1 moves to neutral
`\EFI\System\fwcfg.efi` + `fwcfg.dat` (`seedv2=s2:` token) — still visible
to a firmware/ESP reader (unavoidable for an unsigned UEFI boot application).

## V5.0.1 hotfix (5.0.1)

V5.0.1 fixes two V5.0.0 regressions: restore recreates the self-healing
`SYSTEM\HardwareConfig\Current` key after deep-clean and reports non-zero
`cfgctl restore` instead of aborting on native stderr, and `netcfg.ps1` apply
defines `$restartName = [string]$a.Name` in the apply loop (previously null,
causing `Get-NetAdapter -Name $null` `ParameterBindingValidationException`
after the first adapter, including renamed/non-ASCII adapter names). Artifacts
are in `runs/release-5.0.1/SHA256SUMS.txt` (not pushed); host tests and
x64/arm64 reproducibility pass, full real-hardware E2E remains pending.

## V5.0.0 identity realism, activation and cross-layer coherence

Version defaults in `lab/final/build-release.ps1` and
`lab/final/verify-reproducible-build.ps1` are `5.0.0`. V5 adds registry/cache
layers on top of the validated 4.5.27 surfaces; host contract/vector tests pass
(full `PYTHONPATH=src python3 -m pytest -q`, CfgCtl x64 MSVC selftest 315 checks
PASS on the VM, driver normal + ASAN/UBSAN vectors, UEFI/SMBIOS vectors). Full V5
real-hardware E2E validation is pending/not done: the LAPTOP was left changed by
the Sync run (hostname, `MachineGuid`, C:/D:/E: volume serials, `AsIO3.sys` /
`Asusgio3` service) and must be re-baselined or reimaged. The V5 restore-path
hotfix was validated on LAPTOP (apply before reboot, then restore; 170 records
undone, journal/task/netcfg-journal/service removed, `HardwareConfig\Current`
recreated, ESP staged `mode=probe` no seed); reboot verification is pending. V5.0.0 x64/arm64
builds and `verify-reproducible-build.ps1` checks completed with
`reproducible=True` for both architectures; local artifacts/hashes are recorded
in `runs/release-5.0.0/SHA256SUMS.txt` (not pushed). Last validated hardware
release remains 4.5.27.

**GPU UUID cache layer.** CfgCtl derives reachable GPU UUID registry/cache copies
from the seed (`hwidlab/gpu-uuid/v1/`, RFC4122 v4 shape): display
`Enum\PCI` display-class instances and their `Device Parameters`, display class
keys, `Control\Video\{GUID}\0000` adapter keys, and NVIDIA vendor Global caches
(`ClientUUID`, `PersistenceIdentifier`, `ChipsetMatchID`, native + WOW6432Node
Global/CoProcManager). It handles `GPU-<uuid>` tokens, `UserModeDriverGUID`,
canonical UUID/GUID text with braces/case preserved, and string/multi-string/
binary-UTF16 values while skipping protected binding names (`ContainerID`,
`ParentIdPrefix`, `ClassGUID`, `Driver`, `Service`, `NetCfgInstanceId`). Exact
originals are journaled/restored and `scrub-net` replays idempotently from
journal originals. `consistency-check.ps1` reports counts, hashes and
shape/derived-v4 booleans only (no raw UUIDs); `derived_v4` is INFO-only (never false-FAIL in ORIGINAL, `--skip-gpu`, or read-only
keys), so original hardware UUIDs are informational.
Residual: the live GPU UUID returned by the graphics kernel driver, DXGI,
NVAPI/NVML/NV-SMI and board serial remain hardware/vendor-driver backed.

**Permanent MAC copies, NDIS evidence, reapply and adapter coverage.**
`netcfg.ps1` rewrites original-MAC copies across class/Ndi, `Control\Network`,
Tcpip/Tcpip6 interface keys, Enum device key, driver service key and
NetworkCards (string bare/dash/colon/embedded tokens or 6-byte binary), with
write-ahead journaling and exact revert. New `reapply` mode replays
NetworkAddress/NDI/copies without adapter restart, journals newly found copies
before mutating and never flips `createdParamKey`/`origDefault` metadata;
GUID comparisons normalize braces/case (`Normalize-NetGuid`). Status, verify
JSON and consistency report honest NDIS evidence (`Get-NetAdapter` /
`MSFT_NetAdapter.PermanentAddress`, `MIB_IF_ROW2.PermanentPhysicalAddress` via
`GetIfTable2`) plus `permanent_matches_spoof`/`permanent_residual` bools; no
bogus registry `PermanentAddress` keyword is written and live NDIS miniport
cached `PermanentAddress` remains a documented residual (hardware-backed;
requires signed miniport/IM or WMI provider, not done). Bluetooth PAN and
virtual adapters (Wi-Fi Direct/VWIFIMP, WAN Miniport, virtual/ROOT) classify
separately, attempt class-key NetworkAddress + copy scrub where reachable, and
report `skipped_unsupported=True` without failing apply when no class key is
available; a driver that ignores the keyword is reported honestly
(`driver_honors_keyword=False`/`mac_equals_spoof=False`) and consistency emits
INFO residual instead of FAIL; revert resolves renamed adapters by journal GUID;
sibling plan skips `Not Present` ghost adapters. `vwifimp`/`wanarp`
shared services are intentionally left untouched (no stop/restart/service-state
mutation). Wi-Fi/Bluetooth PAN sibling adapters sharing the original first 5
bytes derive a coherent shared prefix with preserved last-byte delta and
LAA/global class rules (ordinary Ethernet derivation unchanged; CfgCtl UUID-MAC
alignment preserved). Bluetooth radio `BD_ADDR` stays hardware/firmware backed.

**Seed default.** `new-identity` without `-Seed` now uses 128-bit entropy: 16
random bytes -> `master-` + 32 hex chars (39 printable ASCII chars), inside the
strict 1-63 printable-ASCII seed contract; custom 1-63 printable seeds remain
accepted unchanged. Residual: seed/config is still stored in plaintext on the
ESP (`config.txt`) and in the registry seed value.

**Activation/licensing caches.** CfgCtl adds `DigitalProductId` v2 (50-byte
ProductId copy) and v3 (164-byte ProductId aligned to the shared
`CurrentVersion\ProductId` source, HardwareIdStatic/Dynamic, static/dynamic
BIOS/volume/RAM/video checksum fields, CRC32), `DigitalProductId4` (1272-byte
AdvancedPid, ActivationId GUID copy, Hash256 with cd-key hash preserved) under
CurrentVersion/WOW6432Node and DefaultProductKey2 keys, and MSLicensing
`HardwareID\ClientHWID` (first 4 bytes preserved). Shared content-keyed domains
keep DPID4 ActivationId aligned with SPP ActivationID and DPID3 hardware IDs
aligned with SPP HardwareID/HardwareHash. SoftwareProtectionPlatform live
identifier values (HardwareHash/HardwareID/ActivationID/InstallationID) are
default-safe skipped and only planned with explicit `--spp-identifiers` opt-in
(`--skip-spp` forces skip); the scrub guard rewrites only when the current
value is the untouched original, never clobbering a refreshed SPP value. All
changes are journaled/restored and replay idempotently. Residual/untouched:
`CDKeyBytes`, `BackupProductKeyDefault`, SPP `tokens.dat`/token store, live WMI
activation/licensing state and installed product-key bytes are intentionally
preserved to avoid activation damage.

**Activation/SPP local coverage completion (post-5.0.1).** CfgCtl also covers
`DefaultProductKey` + WOW6432Node DPID/DPID4/ProductId copies, IE Registration
WOW ProductId, WOW `MSLicensing\HardwareID\ClientHWID`, SPP `ClientMachineID`,
and default-on local MSA/GDID/OneSettings/DiagTrack/telemetry registry caches
(HKCU/HKU `.DEFAULT`/`S-1-5-18` IdentityCRL LID/PUID/GDID/DeviceId, Token
DeviceId copies, Property LID renames/blobs, NegativeCache PUID caches;
`--skip-msa` opts out), all journaled/restored/scrubbed. Opt-in
`--product-keys` derives DPID3/DPID4 `CDKeyBytes` (PKEY2009 N marker, CRC32,
CDKey256Hash/Hash256) and `BackupProductKeyDefault`/`BackupProductKey`. Opt-in
`--spp-tokens` journals exact byte-for-byte backups of `tokens.dat`, `data.dat`
and `cache.dat`, validates/rewrites tokens.dat v3 metadata with same-length
replacements and recomputed SHA-256 hashes, restarts `sppsvc`, and restores the
exact files; `data.dat` is encrypted/integrity-protected and backup/restore-only.
Consistency reports product-key/token-store/WMI/SPP/MSA/telemetry hashes and
counts only. Locally impossible/server-side identities: MSA PUID/GDID and
device registration at Microsoft, activation/reactivation at Microsoft servers,
encrypted physical store derived WMI state, and firmware ACPI MSDM key; no
online/server-side claims are made.

**SMBIOS UUID<->Ethernet MAC coherence and live cache.** UEFI loader and CfgCtl
mirror the same vectors: system UUID first 10 standard bytes use the existing
`hwidlab/smbios/v1/system-uuid` hash with RFC4122 v4/variant bits and the last
6 bytes use the Ethernet/global netcfg v2 MAC derivation from the original UUID
suffix (curated fallback for invalid/LAA suffixes); a Wi-Fi LAA sibling suffix
differs by the LAA bit and stays a documented edge residual. Type 1 system
serial/BIOS serial share the `system-serial` content-keyed domain. CfgCtl
patches the live `mssmbios\Data\SMBiosData` cache immediately with the same
field derivation, journals/restores the exact original blob and `scrub-net`/
`scrub-oem` replay derived-vs-original safely; registry cache is the single validated source (raw/cache mismatch prefers the cache, not split-brain; firmware raw table remains original until UEFI reboot; Type 127 trailing padding trimmed to UEFI shape).
Consistency reports `smbios.cache_alignment`, header validity, cache-vs-raw
UUID/serial booleans and hashes only (no raw blobs), and GPU `derived_v4` is
INFO-only (no false-FAIL in ORIGINAL/`--skip-gpu`/read-only keys). Residual:
firmware raw SMBIOS/ACPI/MSDM/SLIC,
non-primary structure caches, and the pre-reboot window where only the Windows
cache is patched.

**Disk serial manufacturer-prefix realism.** The disk filter preserves a
bounded manufacturer prefix in derived serials: generic serials keep at most 6
leading alnum chars (e.g. `JR1000` from `JR1000BNKPDMVE`), Windows NVMe OUI-style
4x4 hex serials keep the first two groups = 8 alnum (e.g.
`0025_38B9_`), entropy cap preserves <= half the alnum chars (0 when alnum < 8;
minimum derivation ensures short strings change), punctuation/case/digit
classes are kept and all-hex tails stay hex; empty/all-same/placeholder text
preserves 0 alnum and punctuation-only input is unchanged. The same derivation
is used across descriptor/ATA/NVMe/VPD/spaceport surfaces; normal + ASAN/UBSAN
vectors cover it.

**Security baseline no-op minimization and exact restore tracking.** Installer
and `kaspoof` save original security values once and merge missing entries
without overwriting; HVCI/VBS values are cleared when the explicit value is
enabled or effective state (Win32_DeviceGuard) is enabled/unknown (baseline
restores exact key/value deletion), blocklist is set to 0 only when not already 0
(`action=noop`/`set`), Defender exclusions are added only when missing and the
baseline tracks `preexisted`/`added` per path. Restore removes only exclusions
kaspoof added, restores/removes exact registry values including key-existed
state, deletes the baseline only once restore succeeds and uninstall keeps the
baseline if restore is incomplete. Defender real-time/IOAV/behavior/tamper
protection is never changed (no `Set-MpPreference`/TamperProtection changes).

**Cross-layer gaps/residuals.** Still original/hardware-backed: live kernel
NDIS PermanentAddress and Bluetooth radio BD_ADDR, firmware raw SMBIOS/ACPI/
MSDM, live GPU kernel-driver/DXGI/NVAPI/NVML UUIDs, live SPP/WMI activation
state/tokens.dat/product-key bytes, and the temporary two-phase flow before UEFI
reboot (user-mode SMBIOS cache only until reboot; disk filter manual load after
reboot). No layer claims to change these live values.

**Kernel runtime patch/hook prototype (post-5.0.1 layer).** `OemCfgRuntime.c/.h`
is compiled into the same manually mapped `OemCfgFilter.sys` image (no new
service, driver file, scheduled task or auto-load; DSE stays ON; no
Defender-tamper/C2/license code). It provides a reusable x64 inline-detour
planner/trampoline/restorer (5-byte rel32 when within +/-2 GiB, otherwise
14-byte absolute indirect jump; strict decoder rejects control-flow/unsupported/
out-of-range RIP-relative prologues; exact-byte restore with guard), a journaled
kernel data-patch engine (expected-byte guard, idempotence, confirmed exact
restore), a PE export resolver, and an init self-test of hook + trampoline +
patch/guard/restore. `OEMCFG_STATS` appends `runtime_*` counters after the
existing v4.5.21 prefix (loader `stats` prints them); `OemCfgLoader unload/remove`
sends the new control-device `OEMCFG_IOCTL_RUNTIME_RESTORE` (`0x00222014`) so
runtime hooks/patches are restored live while the disk filter remains attached
until reboot. `consistency-check.ps1` reports `INFO runtime_hook.*` counts and
`runtime.selftest_ok` when loaded. No domain hooks are installed beyond the
private self-test; `docs/kernel-runtime-hooks.md` has the full feasibility
matrix (CPUID requires a hypervisor/SMM/firmware; PatchGuard-protected core
text/tables are never patched; NDIS/WMI/NSI/DXGI/NVAPI/NVML/SMBus/ACPI/
Bluetooth targets need per-surface resolvers and ABI decoders; TPM/PCI/firmware
remain hardware-backed). Windows x64 WDK build/reproducibility and
real-hardware validation for this prototype are pending; host decoder/plan/
journal vectors pass normal + ASAN/UBSAN.

**EAC-facing supplement (2026 research notes).** The runtime helper now also
provides `OemCfgRuntimeWmiQueryAll` wrapping `IoWMIOpenBlock` +
`IoWMIQueryAllData` + `ObDereferenceObject` (kernel WMI query helper; it does
not intercept another driver's kernel WMI calls, which would need a
PatchGuard-sensitive `ntoskrnl` hook or a flagged TCP/Nsi/NetIo provider
filter), a seed-derived journaled SharedUserData `ProcessorFeatures` patch
(kernel alias `0xFFFFF78000000274`, 64 bytes: defined PF indices 0..45 are
preserved and only currently-unused trailing bytes 46..63 are derived 0/1 so
the EAC 0x40-byte hash changes while `IsProcessorFeaturePresent` answers stay
valid; exact restore on unload/restore-all; direct CPUID remains hardware), and
`OemCfgRuntimeHookInstallExport` for fixed non-PatchGuard NDIS/GPU/SMBus driver
query hooks. No unknown device filters are added on TCP/Nsi/NetIo (EAC flags
them). Loader trace hardening now clears both KLDR `FullDllName` (`+0x48`) and
`BaseDllName` (`+0x58`) and zeroes both name buffers before unload, so
`MiRememberUnloadedDriver` skips the `MmUnloadedDrivers` entry and
`MmLastUnloadedDriver`/list consistency stays intact; ETW/CI telemetry from
loading the signed vulnerable helper and executable-pool/pool-tag scanning
remain documented residuals (no ETW/CI/event-log/tamper erasure, no
anti-forensics). EAC direct-registry reads: `SystemInformation`, `BIOS`,
covered `Control\Class` values and `WindowsUpdate\SusClientId` are covered by
the user-mode journaled layers; `HARDWARE\DEVICEMAP\Scsi\...\Logical Unit Id 0`
`Identifier`/`SerialNumber` and `Windows Activation Technologies\AdminObject\
Store\MachineId` are explicitly documented as not yet covered by V5.0.1 CfgCtl
(see `docs/kernel-runtime-hooks.md`). Host vectors cover the ProcessorFeatures
derivation; Windows validation still pending.

## V5.0.1 CPU and SPD helper

`OemCfgFilter.sys` (mapped by the same `OemCfgLoader.exe`, DSE ON / Secure Boot
OFF, no service or boot driver) now also runs a lightweight CPU/SPD helper:

- **CPU profile / virtual CPUID**: derives the shared 16-entry CPU profile
  (ProcessorId EDX:EAX text, SMBIOS Type 4 CPUID/family/version/manufacturer/
  clocks/cores, microcode registry caches and Type 7 cache sizes are aligned
  by CfgCtl/UEFI; journaled, restored and boot-scrubbed)
  catalog (`hwidlab/cpu-profile/v2/<seed>:<vendor_class>`, suffix preserved,
  collision advance) from real CPUID vendor/brand + seed. Exposes virtual CPUID
  identity leaves (0 vendor, 1 signature/feature/flags, 7, 0x16 clocks,
  0x80000000/1, 0x80000002..4 brand string) through the seed-derived control
  device IOCTL `0x00222008` (`{leaf,subleaf} -> {leaf,subleaf,regs[4]}`);
  non-identity leaves are left untouched. It does not install a global CPUID
  fault/hypervisor trap, so direct ring-3/inline CPUID execution by third-party
  software remains hardware-original (documented residual).
- **Virtualized SPD cache**: parses the current patched
  `mssmbios\Data\SMBiosData` Type 17 populated DIMM records and builds a
  512-byte DDR4 SPD image per DIMM (manufacturer/serial/part/JEDEC IDs at
  `0x140..0x161`, CRC16 at `0x7E`/`0xFE`, timing/template bytes preserved).
  IOCTL `0x00222004` serves SMBus-style reads for addresses `0x50..0x57`;
  IOCTL `0x0022200C` format-preservingly patches an existing SPD snapshot and
  repairs CRCs. Direct hardware SMBus port/MMIO reads by third-party kernel
  drivers bypass this cache (residual); SPD writes, DDR5 1024-byte / SPD-hub
  banking and raw timing bytes are not attempted.
- `OemCfgLoader stats` appends `cpuid_hook_active`, `cpuid_requests`,
  `cpuid_patched`, `spd_cache_slots`, `spd_reads_served`, `spd_patched` after
  all existing fields (prefix order preserved). Host vectors:
  `tests/test_cpu_spd_vectors.c` (normal + ASAN/UBSAN) and
  `tests/test_cpu_spd_contract.py`; registry/WMI/SMBIOS alignment lives in
  `CfgCtl.cpp` / `OemCfgUefi.c` (journaled, restored, boot-scrubbed) and
  `consistency-check.ps1` reports booleans/hashes only.

### EAC SharedUserData processor-feature hash (supplemental)

`HWID_HashProcessorFeatures` in EAC-collected evidence hashes
`KUSER_SHARED_DATA` at `0x7FFE0000 + 0x274` for `0x40` bytes. At load the
helper reads the kernel alias of that 0x40-byte `ProcessorFeatures[64]` region,
preserves active bytes 0..55, derives high reserved slots 56..63 as
seed-based booleans (0/1) and writes them back under SEH, changing the hash
while keeping active x64 feature flags intact. Originals are kept in kernel
memory and restored via IOCTL `0x00222010` (`restore-processor-features`) or
`DriverUnload`; the mutation is runtime-only and reboot restores the shared
page. Loader stats append `proc_features_active` and `proc_features_restored`;
consistency-check reports `INFO cpu.shared_userdata_features` hash/ones/len
only. Residual: direct CPUID/ProcessorId execution by EAC or other user-mode
tools is still hardware-original because no hypervisor/CPUID-faulting trap is
installed; HWID-Privacy CPU items are aligned through registry/SMBIOS Type 4
and the virtual CPUID IOCTL, and per-slot memory serials through Type 17 plus
the virtual SPD cache IOCTL (direct SMBus reads still hardware).
kaspoof CLI opt-ins: `-ProductKeys`, `-SppTokens`, `-SppIdentifiers`, `-SkipMsa`.
kaspoof CLI opt-ins: `-ProductKeys`, `-SppTokens`, `-SppIdentifiers`, `-SkipMsa`, `-MachineSid`.

**Supplemental EAC/HWID additions.** CfgCtl also derives/journals/scrubs the
WAT `AdminObject\Store\MachineId` (EAC hashes it), Windows Update
`SusClientId`, `PingID`, `ClientId`/`ClientID`, `WUClientId`, `AccountDomainSid`
and drops `SusClientIdValidation` (348-byte blob bound to the old
SusClientId; scrub keeps it removed so Windows regenerates it), and the
existing DHCPv6 DUID/OneSettings caches. Opt-in `--machine-sid` derives
SECURITY/SAM machine SID components and moves local-machine ProfileList SID
keys with journaled restore (high risk: local account/profile ACLs; default
skipped). BCD object GUIDs are boot-critical and only reported hash/count by
consistency (not rewritten); server-side MSA/activation identities remain
impossible locally.
## V5.1 live GPU/monitor hooks (in tree)

`OemCfgFilter.sys` now also attaches best-effort to PCI/display/monitor and
vendor GPU control device objects and applies a seed-derived live identity map
loaded by `OemCfgLoader.exe` (`gpu-live-map.dat` -> `OEMCFG_IOCTL_GPU_MAP`,
obfuscated and removed by cfgctl rollback/restore/deep-clean). Live coverage:
GPU vendor/NVAPI/NVML/NV-SMI ASCII/UTF-16 `GPU-<uuid>` tokens + mapped binary
UUIDs and board-serial/driver-version/date/PCI/display strings; PnP query-ID
DeviceID replies (PNPDeviceID/Enum key path for re-enumerated or hotplugged
GPUs/monitors); PCI config-space VEN/DEV/SUBSYS/REV reads (BARs/capabilities
and non-GPU devices untouched); monitor EDID block-0 replies (extension blocks
preserved), monitor ID text and WMI buffers; per-boot derived UUID/EDID/monitor
ID caches keep rewrites idempotent. `OemCfgLoader stats` appends
`gpu_map_entries`, `pci_attached`, `gpu_vendor_attached`, `monitor_attached`,
`gpu_live_ioctls`, `gpu_live_patched`, `monitor_ioctls`,
`monitor_ioctl_patched`, `gpu_pnp_ids_patched`, `monitor_pnp_ids_patched`,
`pci_config_reads`, `pci_config_patched`, `monitor_edid_patched` and
`gpu_attach_retries` (prefix fields unchanged). `CfgCtl` mirrors board serial,
driver version/date (string + FILETIME) and WMI display metadata journaling/
restore/scrub; `edid-override.ps1` additionally scrubs binary UTF-16 monitor
PnP/WMI cache copies. Residual: the runtime BYOVD filter loads after boot
enumeration, so existing boot-time `PNPDeviceID`/active Enum key paths stay
kernel/bus-enumerated until re-enumeration (live config/EDID/vendor IOCTL
queries and re-enumerated/hotplug devices are covered); opaque vendor-only
binary reply formats not in the derived map, firmware VBIOS ROM contents and
EDID extension descriptors remain vendor/firmware-backed.

Plausibility hardening (2026 research): NVIDIA GPU UUID generation mirrors the
open-gpu-kernel-modules `gpu_uuid.c` SHA1 v5 message using a derived PDI and the
catalog GPU chip ID (no random v4 `GPU-` UUIDs); AMD `unique_id` is a 16-hex
format-preserving transform only when the value already exists (GFX9+); board
serial placeholders are skipped; EDID uses registered PNP codes, valid product
codes, paired numeric/text serial changes, valid week/non-future year and
all-block checksums; consistency reports EAC/FACEIT-relevant hashes and
booleans only.
**V5 live network hardware identity layer (OemCfgNet.h).** The manually-mapped
filter now includes a feature-gated network identity module. `netcfg.ps1`
writes an encrypted `C:\ProgramData\OemCfg\netplan.dat` (`# netplan v1` seed
header + XOR-chained base64 payload; `hwidlab/netplan/v1/` key stream) with
`MAC|flags|orig|spoof|guid`, `BT|...`, optional opt-in `GUID|...` and derived
`PNP|...` lines. `OemCfgLoader load <seed>` validates/decrypts it and sends
`OEMCFG_IOCTL_NET_APPLY` (0x00222010) to the filter; `net-apply`, `net-restore`
(0x00222014), `net-status` (0x00222018) commands and `stats` `net_live_*`
counters are additive; `unload`/`remove` send `NET_RESTORE` before cleaning
keys. Without a plan file the filter does no network patching. The kernel
module discovers `NDIS_MINIPORT_BLOCK` candidates from `ndis.sys` writable
sections (validated `NDIS_OBJECT_HEADER` Type=0x11 + bounded block/pointer
chain), patches NDIS miniport/general-attributes/`NDIS_IF_BLOCK` cached
current+permanent MAC copies, provides `OID_802_3_PERMANENT_ADDRESS` /
`OID_802_3_CURRENT_ADDRESS` reply patching, scans curated NIC/virtual/Bluetooth
driver device extensions (including `vwifimp`/`wanarp`/`bthpan`/`BTHPORT`/
`BTHUSB`/`BthEnum`, both BD_ADDR byte orders), and supports opt-in GUID and
PNP hardware-ID string copies. Every write records exact original bytes in a
bounded site table and is restored by `NET_RESTORE`/`DriverUnload`; failures
are counted (`net_failed`) and no raw MAC/UUID/BD_ADDR is logged. `netcfg.ps1`
also adds Bluetooth radio discovery (PnP `DEVPKEY_Bluetooth_RadioAddress` or
local `BTHPORT\Parameters\Keys\<BD_ADDR>` parent), journaled
`bluetooth_radio` record + key-parent rename + BTHPORT value scrub, sibling
prefix coherence with Wi-Fi/PAN, derived PNP copy tokens, and explicit
`-LiveGuid` opt-in (default off). `CfgCtl nicpnp` adds journaled
`Control\Network\{class}\{guid}\Connection\PnpInstanceID` token rewrite and
network Enum `ContainerID` v4 derivation with a journaled
`Control\DeviceContainers\{GUID}` keytree move when readable/target-free.
`consistency-check.ps1` reports `net_live.loader`/`net_live.permanent_surfaces`/
`net_live.bluetooth_radio`/`netpnp.*` counts/booleans/hashes only and checks
`GetIfTable2` (`MIB_IF_ROW2.PermanentPhysicalAddress`), `Get-NetAdapter`/
`MSFT_NetAdapter`/`MSFT_NetAdapterHardwareInfo`, and OID evidence; `kaspoof`
status reports `netlive` counters. Host vectors (`tests/
test_net_identity_vectors.c`) and contracts cover derivation, plan validation,
buffer/OID/Bluetooth patching, journal/restore and no-AV-tamper. Hardware E2E
for this layer is pending.

**EAC-facing supplemental paths.** UEFI loader best-effort syncs an existing
EFI_GLOBAL `SystemUUID` NVRAM variable to the derived SMBIOS Type 1 UUID with
its existing attributes (probe mode writes the original SMBIOS UUID back);
absent/read-only firmware variables stay residual. CfgCtl journals/scrubs
`HARDWARE\DeviceMap\Scsi\...\Logical Unit Id N` `Identifier`/`SerialNumber`,
`CentralProcessor\0` `Identifier`, and WAT `AdminObject\Store` `MachineId`
(with existing SystemInformation/CHID, BIOS, GPU/NIC class, WindowsUpdate
`SusClientId`, `ProductId`/`InstallDate` layers); consistency reports those
paths, DeviceMap Scsi counts, EFI SystemUUID-vs-SMBIOS match state, and kernel
residuals (`SharedUserData+0x274` CPUID-feature hash, CPUID/MSR, raw
firmware/ACPI kernel WMI via `IoWMIOpenBlock`/`IoWMIQueryAllData`, PCI/USB
config space). `SystemUUID` absent/read-only or vendor-specific NVRAM,
CPUID-feature hash (needs hypervisor/CPUID faulting), and firmware raw
SMBIOS/ACPI/TPM/ACPI anchors remain hardware/firmware-only.

**Cross-layer gaps/residuals.** Still original/hardware/firmware-backed: actual
PCI/USB config-space `VEN_/DEV_/SUBSYS_/REV_`/`VID_/PID_` IDs and PnP
`PNPDeviceID`/Enum instance paths (need signed bus/miniport or firmware/ACPI
changes), Bluetooth controller firmware BD_ADDR/HCI `Read_BD_ADDR` (only the
OS-visible cached BD_ADDR/BTHPORT copies are patched), firmware raw SMBIOS/
ACPI/MSDM, live GPU kernel-driver/DXGI/NVAPI/NVML UUIDs, live SPP/WMI
activation state/tokens.dat/product-key bytes, live InterfaceGuid/
NetCfgInstanceId rewrite (explicit `-LiveGuid` opt-in, default off because
binding/Tcpip mapping risk, unvalidated), vendor-private NIC caches outside the
curated extension scan, and the two-phase pre-load window (network/disk live
patch happens only after manual Phase 2 `load-driver`; UEFI reboot needed for
raw SMBIOS). Kernel patching relies on build-adaptive NDIS header/pointer
scanning, so version-specific layouts should be validated on real hardware.
