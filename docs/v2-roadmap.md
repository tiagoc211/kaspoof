# kaspoof v2 roadmap

## V4 stealth block (4.0.0, x64)

- [x] Embed XOR-obfuscated `iqvw64e.sys` + `OemCfgFilter.sys` in
  `OemCfgLoader.exe`; installer/package no longer ships plain `.sys` files and
  removes legacy copies.
- [x] Stop writing `loader.log`; loader deletes legacy `loader.log`.
- [x] Random temporary vulnerable-driver file path and random service name;
  overwrite/delete the temp file and remove the service key after use.
- [x] Wipe the mapped filter PE header in kernel memory after `IoCreateDriver`.
- [x] Move disk seed from `Services\OemCfgFilter\Parameters` to
  `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile` value `LastProfileUpdate`; no filter service key is created.
- [x] Real x64 hardware E2E (LAPTOP, 4.0.0 loader): manual map succeeded
  (`attached=2`), `STATE: SPOOF ACTIVE`, verify 82/2 (only
  `Get-PhysicalDisk.UniqueId`), no `.sys`, no `loader.log`, no
  `Services\OemCfgFilter`, no `Services\OemCfgByovd`.
- [x] Trace cleanup while the vulnerable driver is loaded: remove its
  `PiDDBCacheTable` entry (with `PiDDBLock`), unlink/free its
  `g_KernelHashBucketList` entry (with `g_HashCacheLock`), zero
  `KLDR_DATA_TABLE_ENTRY.BaseDllName.Length` before unload
  (`MmUnloadedDrivers`), and unlink it from WdFilter `RuntimeDriversList` /
  array / count. Temp file name now matches the random service name, and the
  file is overwritten over its full size before delete.
- [x] Real x64 hardware validation (LAPTOP, Windows 10.0.26300):
  `trace_piddb=cleaned trace_hash=cleaned trace_unloaded=cleaned
  trace_wdfilter=cleaned`; second `load` after install still `STATE: SPOOF
  ACTIVE`, verify 82/2, no leftover service/temp/log/sys artifacts.
- [x] Mapped filter strings obfuscated (XOR decoded at runtime) and control
  device/symlink names derived from the seed (16 hex) instead of fixed
  `OemCfgFilterCtl`; loader derives the same path.
- [x] Loader hardening (4.2.0): all sensitive loader literals XOR-decoded at
  runtime (`\\.\Nal`, `trace_piddb=...`, `manual_map=...`, `SOFTWARE\OemCfg` (legacy key now removed),
  service/registry prefixes, kernel module names, `NtAddAtom`/export names,
  `kwctl:`, default seed); embedded filter/vulnerable blobs use positional
  rolling XOR; executable pool tag randomized per load; temp file/service name
  no longer use a fixed `oc` prefix. Real x64 validation: `test-traces` all
  `cleaned`, full `load-driver` with instrumented filter still 82/2.
- [ ] `Get-PhysicalDisk.UniqueId` sync (4.5.1 implemented, real x64
  verification pending): root cause is the cached identifier returned by the
  Storage Spaces `spaceport.sys` control device (`IOCTL_SPACEPORT_GET_DRIVE_INFO`
  0xE70408 / `GET_DRIVES` 0xE70404), not a live VPD/StorageDeviceIdProperty
  query. The filter now attaches above `\Device\spaceport` and derives cached
  ASCII/UTF-16/raw identifier copies in those METHOD_BUFFERED replies with the
  same `uid-id` byte derivation (top-nibble preserved) used for
  `StorageDeviceIdProperty`, so `Get-PhysicalDisk.UniqueId` should match
  `Get-Disk.UniqueId`; `load-driver` refreshes the provider cache twice and
  restarts `smphost` on mismatch. Residuals: identifier formats other than
  EUI/NAA hex tokens, or hosts where `\Device\spaceport` is unavailable/denied;
  verify `OemCfgLoader stats` reports `spaceport_attached=1` and
  `spaceport_patched>0` on real hardware.
- [x] Seed registry artifact removed (4.3.0): seed moved from the bespoke
  `HKLM\SOFTWARE\OemCfg\Seed` key into an existing Windows key
  (`CurrentVersion\Multimedia\SystemProfile`, value `LastProfileUpdate`);
  legacy `SOFTWARE\OemCfg` is deleted on load/remove and no longer created.
- [x] Disk layout / partition IDs (4.4.0): filter patches
  `IOCTL_DISK_GET_DRIVE_LAYOUT_EX` and `IOCTL_DISK_GET_PARTITION_INFO_EX` —
  GPT `DiskId`, GPT/MBR partition GUIDs (`PartitionId`) and MBR disk
  `Signature` are seed-derived; `PartitionType` is preserved. Real x64
  validation: all 2 disk GUIDs and 6 partition GUIDs changed from the captured
  baseline and matched across `Get-Disk`/`Get-Partition`/`MSFT_Disk`/
  `MSFT_Partition`; verify still 82/2, `SPOOF ACTIVE`.
- [x] Raw GPT/MBR read patching (4.5.0): filter intercepts low-offset
  `IRP_MJ_READ` completions; when a valid primary GPT header is present it
  derives DiskGUID, derives partition GUIDs if the full entry array is in the
  same buffer, derives the MBR signature, and recomputes both GPT CRCs. Real
  x64 validation: raw `\\.\PhysicalDrive0` first 64KB read changed DiskGUID,
  both partition GUIDs and MBR signature; header/entry-array CRC32 both valid;
  raw bytes matched Get-Disk/Get-Partition GUID bytes; verify still 82/2.
  Residual: backup GPT at the end of disk and entry-array-only/partial reads
  are not fully covered.
- [ ] Disk PnP `Enum\SCSI` value surfaces (4.5.2, code complete; Windows build
  and real-hardware validation pending): CfgCtl `diskpnp` now derives
  `FriendlyName`, `DeviceDesc`, `HardwareID`, `CompatibleIDs`, `Mfg` and
  model-bearing disk class strings from the same mirror model token (and the
  canonical derived revision shared with the filter). REG_MULTI_SZ values are
  journaled/restored like REG_SZ; generic IDs (`SCSI\GenDisk`, `GenDisk`,
  `SCSI\Disk`) are preserved. Residual: the kernel-enumerated PnP instance ID /
  `Enum\SCSI` device key path, `Win32_DiskDrive.PNPDeviceID`, and
  `Services\disk|partmgr|EhStorClass\Enum` still contain the original
  vendor/model. They cannot be safely rewritten in user mode: renaming the
  instance breaks live `Get-Disk`, and PnP re-enumerates the original path at
  reboot (LAB-45/71); a port/miniport-level stack is required.
- [ ] Remaining V4 stealth: reduce identity residuals
  (`Get-PhysicalDisk.UniqueId`, disk `PNPDeviceID`/instance ID, permanent MAC,
  GPU/TPM/ACPI/CPUID, backup GPT / partial raw reads), two-phase window, and
  environment footprint.
  `Get-PhysicalDisk.UniqueId` update (v4.5.1): provider caches it in
  `smphost`/`WmiPrvSE` from the spaceport cached drive record rather than a
  live disk IOCTL; the filter now patches `IOCTL_SPACEPORT_GET_DRIVE_INFO` /
  `GET_DRIVES` replies and `load-driver` refreshes the provider cache. Real
  hardware validation and non-EUI/NAA provider formats remain residual.

## V3 BYOVD architecture (3.2.x, x64)

- [x] Runtime disk filter `OemCfgFilter.sys` loaded on demand through a signed
  vulnerable driver (BYOVD, x64 iqvw64e.sys) with **DSE ON**:
  `OemCfgLoader.exe` manually maps the unsigned filter into executable kernel
  pool (PE sections/relocations/imports + `IoCreateDriver`), without
  `NtLoadDriver`, service key or `PsLoadedModuleList` entry, and without
  toggling `ci.dll!g_CiOptions`. No `testsigning`, no `UpperFilters`, no
  boot-start service.
- [x] Two-phase flow: apply + restart (SMBIOS pre-boot, user-mode layers), then
  `kaspoof -Mode load-driver` / GUI **Load disk driver (Phase 2)** after each
  boot to attach the filter to `\Device\HarddiskN\DRN` dynamically.
- [x] Secure Boot must stay **OFF** (unsigned UEFI SMBIOS loader). x64 BYOVD
  requires Memory Integrity/HVCI OFF and the Vulnerable Driver Blocklist off.
- [x] User-mode layers kept: `CfgCtl` (registry, GPU consistency, disk PnP
  `FriendlyName` restored, NetworkList `netprof`, volumes/VBR, ARP, OEM/WU/ad-ID,
  `scrub-net`), `netcfg` MAC, `edid-override`, `procctl`, `OemCfgNetScrub`.
- [x] Disk filter re-enabled for serial/model/firmware/UniqueId/NVMe/SCSI/ATA
  identity via runtime attach; `PNPDeviceID` / `Enum\SCSI` remain residual.
- [x] ARM64 keeps the user-mode-only V3 Free payload (no x64 vulnerable driver).
- [ ] Full boot-start signed disk filter remains a paid-path option (Microsoft
  attestation/WHQL EV signing) — not part of V3 BYOVD Free.
- [x] Runtime lifecycle: `unload-driver` does **not** detach live filter devices
  (deleting disk-stack filters with open cached handles killed csrss/0xEF);
  the filter stays attached until reboot and the service key is removed.
- [x] `Update-StorageProviderCache -DiscoveryLevel Full` after load refreshes
  `Get-PhysicalDisk` Model/SerialNumber/FirmwareVersion from the filter.
- [ ] `Get-PhysicalDisk.UniqueId` (4.5.1): filter intercepts `\Device\spaceport`
  drive-info replies and `load-driver` refreshes/restarts the provider cache so
  the cached UniqueId matches the derived `StorageDeviceIdProperty` value.
  Pending real x64 validation; residual for non-EUI/NAA identifier formats or
  if the spaceport device is absent/inaccessible (`Get-Disk.UniqueId`,
  `Win32_DiskDrive` and raw IOCTLs remain spoofed independently).
- [x] Real x64 hardware E2E (LAPTOP, Windows 10.0.26300, DSE ON, Secure Boot
  OFF, HVCI OFF, blocklist OFF): original verify 88/0 → apply seed
  `byovd-e2e-final` → reboot → `STATE: PHASE 2 PENDING`, verify 76/8 (disk
  original vs staged registry model) → `load-driver` (`ci_options=0x6 →
  offset=0x4`, storage cache refreshed) → `STATE: SPOOF ACTIVE`, Get-PhysicalDisk
  Model/Serial/FW match Get-Disk, verify 82/2 (only Get-PhysicalDisk.UniqueId)
  → `restore -NoReboot` → `STATE: RESTART REQUIRED` → reboot → `STATE: ORIGINAL`,
  loader not loaded, service/task/journal absent, verify 88/0.

## Phase 1 — Product hardening

- [x] **Automated boot/lifecycle test**
  - [x] VM apply → reboot → verify (seed `vm-e2e-20261228-1`, 40 pass / 0 fail)
  - [x] Real x64 DESKTOP apply → reboot → verify (53 pass / 0 fail; preflight boot_ready=True)
  - [x] Real x64 DESKTOP lifecycle with 2.0.7: upgrade install preserved seed/journals →
    restore originals → reboot `STATE: ORIGINAL` (61 pass / 0 fail, original computer name
    and hardware MACs) → reapply same seed (filter reinstalled) → reboot `verify` 53/0,
    `preflight boot_ready=True`, both NIC Ndi defaults match spoofed NetworkAddress
  - [x] Scripted clean machine → `kaspoof-Setup-2.0.7-arm64.exe` → apply → reboot → verify
    (fresh reset, seed `lifecycle-vm-fresh1`; 39 pass / 1 fail — the single diff is the
    VM-only VirtIO `gpu.name==class.AdapterString` reset after boot; `-Mode repair` heals
    it live to 40/0. Disk, registry, MAC/journal and seed layers all pass.)
  - [x] Scripted upgrade from previous install → reboot → verify
    (re-ran setup while active; `existing_install=True`, seed/journal preserved, 39/1
    same VM GPU quirk, disk/MAC fine)
  - [x] Scripted `Restore originals` → reboot → verify clean → reapply
    (after restore: `STATE: ORIGINAL`, service/UpperFilters/sys removed, computer name and
    hardware MAC restored, NetworkAddress and created Ndi default removed. Re-apply
    re-installs the filter via `Invoke-NewIdentity` and patches disks after reboot.)
  - [x] Scripted failed-apply rollback and recovery
    (`CFGCTL_FAIL_AFTER=5` with `new-identity`: cfgctl rolls back its journal and
    `Invoke-NewIdentity` reverts the staged UEFI/filter/MAC layers to `STATE: ORIGINAL`;
    fixed Windows PowerShell 5.1 native-stderr termination that skipped the rollback.
    Recovery: normal `new-identity` → reboot → verify 39/1 VM GPU quirk, disk/MAC/seed pass.)
  - [x] Deterministic builds: MSVC `/Brepro` across cfgctl/procctl/driver/UEFI,
    Roslyn `csc /deterministic+ /debug-`, fixed release notes and deterministic
    sorted zip payload; `verify-reproducible-build.ps1` double-build hash check
    passes on ARM64 + x64 (2.1.4 repeated builds matched zip/setup SHA-256).
  - [x] Automated VM E2E harness: `lab/final/e2e_vm.py` covers fresh install,
    apply/reboot/verify, restore/reboot ORIGINAL, failed-apply rollback, reapply,
    upgrade preserving seed/journals/task, uninstall/reboot clean. Verified on
    ARM64 VM: `[e2e] OK`, all seven phases.
  - [x] EventLog\State trace value is optional: CfgCtl skips planning
    `LastComputerName` when the key is not writable (some systems protect it even
    from elevated admins) and restore tolerates legacy 2.1.4 journal records for
    that value instead of failing the whole apply/rollback.
  - [x] Fixed lifecycle bugs found during the run:
    - `Invoke-NewIdentity` now reinstalls `OemCfgFilter` when restore/uninstall removed it
    - `netcfg.ps1` keeps `Ndi\Params\NetworkAddress\default` synced to the current seed
      spoof (and journals/restores the pre-existing default)
    - `netcfg.ps1` writes journal as a JSON array even with one adapter; status shows entries

- [x] **Installer / preflight guards**
  - [x] Verify `OemCfgFilter` service exists and is `BOOT_START`
  - [x] Verify signed driver binary is present and valid
  - [x] Verify DiskDrive `UpperFilters` contains `OemCfgFilter`
  - [x] Never `sc delete`/recreate a running boot service (hot-swap sys + reuse service)
  - [x] Verify UEFI loader boot entry/path; fix parser so `{bootmgr}` doesn't overwrite entry fields
  - [x] `Start-Restart` refuses restart if boot readiness fails while SMBIOS patch is staged
  - [x] `install-release.ps1` refuses install when testsigning is off or Secure Boot is enabled

- [x] **Make verification visible in the app**
  - [x] Status shows last consistency result + registry/filesystem leak-audit summary
  - [x] `-Mode verify` writes `last-verify.txt` and reports consistency separately
  - [x] `-Mode audit` runs `leak-audit.ps1` + `fs-leak-audit.ps1` when needles exist
  - [x] GUI Verify consistency button

- [x] **Finish uninstall / restore UX**
  - [x] Restore cleanly reverts identity surfaces (existing journaled restore path)
  - [x] `-Mode uninstall` + Restore-tab **Uninstall kaspoof** button:
    restores originals, removes UEFI loader entry/ESP dir, shortcuts, test certs,
    and schedules runtime/ProgramData removal

- [x] **Document residuals and release steps honestly** (`docs/release-steps.md`)

## Phase 2 — High-value, low-risk identifiers

- [ ] **Permanent NIC MAC leak check/fix**
  - [x] Probed: `Get-NetAdapter PermanentAddress` still reports hardware MAC
    (`Win32_NetworkAdapter.PermanentAddress` is empty on tested DESKTOP)
  - [x] Added `INFO nic.permanent_differs` to `consistency-check.ps1`
  - [x] Tried NDIS 6.30 LWF fix (resurrected OemCfgNet, intercept only
    `OID_802_3_PERMANENT_ADDRESS`, answer with the adapter's current netcfg-derived MAC):
    driver installed, bound and attached on ARM64 VM, data path/current MAC intact, but
    `Get-NetAdapter PermanentAddress` and CIM `MSFT_NetAdapter` still returned the hardware
    MAC. Instrumented counters showed zero `OID_802_3_PERMANENT_ADDRESS` /
    `OID_802_3_CURRENT_ADDRESS` queries reached the filter after boot: NDIS/NetAdapterCim
    read the miniport's cached permanent address, not a live OID. The LWF was removed.
  - [ ] Remaining fix would need a non-LWF approach (miniport-level or WMI provider);
    deferred and documented as residual.

- [ ] **Network profile / interface GUIDs**
  - [x] `NetworkList\Profiles\*` and `Signatures\*` (CfgCtl `netprof` layer):
    renames profile keys to derived UUIDv4s, rewrites signature `ProfileGuid`
    references, derives `ProfileName`/`Description`/`FirstNetwork`,
    `DateCreated`/`DateLastConnected`, signature `DefaultGatewayMac` (matching the
    ARP spoof for the active gateway, deterministic locally administered MACs for
    historical networks) and `DnsSuffix`. Journaled as full registry-tree
    snapshots (`keytree` records) so restore puts original profile keys/values back.
    Verified on ARM64 VM (48/1 → repair 49/0 → restore original → reapply 48/1) and
    real x64 DESKTOP 2.1.0: post-reboot verify 70/0, both profiles renamed to
    `Network-*`, both signatures rematched, active connection profile shows the derived
    name with internet + gateway ping; restore → reboot verified 78/0 original profiles;
    reapply → reboot 70/0 active. Failed-apply rollback also restores keytree records.
  - [x] Volatile DHCP cache scrubber: CfgCtl `scrub-net` (idempotent) rewrites
    `DhcpGatewayHardware` and `DhcpDomain`/`DhcpDomainSearchList` to match the
    NetworkList signature values; `OemCfgNetScrub` scheduled task has boot/logon +
    1-minute fallback + event triggers (DHCP-Client/Admin 50041 and NetworkProfile
    transitions) registered as SYSTEM; removed by restore/uninstall and no-ops when no
    seed/journal exists. Initial 2.1.2 2-minute polling had a transient post-renewal
    verify window; 2.1.4 adds event triggers + 1-minute fallback. Verified on VM: after reboot DHCP cache matches signature gateway
    MAC + DNS suffix and ping works; manual re-run reports 0 updates; restore removes the
    task and ORIGINAL state/DHCP values return. consistency-check validates DHCP cache
    values against NetworkList signatures. Verified on real x64 DESKTOP 2.1.2: task
    present with 4 triggers (boot/logon/1-min/event) and ran after boot (LastTaskResult=0), DHCP cache matches
    active unmanaged signature by ProfileGuid + gateway MAC + DNS suffix, `verify`
    84 pass / 0 fail, internet gateway ping OK.
  - [x] Connection/network profile names (covered by the above; `Get-NetConnectionProfile`
    name matches the registry `ProfileName`)
  - [ ] Adapter `NetCfgInstanceId` / interface GUIDs — attempted on fresh ARM64 VM
    with a full reference sweep (class `NetCfgInstanceId`/Linkage, Control\Network,
    Tcpip/Tcpip6 Interfaces+Adapters+IpConfig, NetBT, NdisCap/Psched/WFPLWFS,
    DeviceClasses, Linkage Export/Bind/Route, WcmSvc CMPOL, NetworkCards); after
    reboot the miniport fails with `CM_PROB_FAILED_ADD` (problem 31, status
    0xC0000001) and the adapter disappears. Kept deferred/not enabled; needs
    deeper NDIS/miniport-level work.

- [x] **Windows Update / user IDs**
  - [x] Delete `SusClientIdValidation` (journaled) so it is reissued
  - [x] Derive per-user Advertising ID (`HKCU\...\AdvertisingInfo\Id`) from seed
  - [ ] `DPId4` / `WppRecorder_TraceGuid`: absent on tested machines; not added
  - [x] `SusClientIdValidation` deleted journaled on apply; note: Windows recreates the value after reboot (observed on DESKTOP; verify content/association to old SusClientId separately)
  - [x] Advertising ID hash changes on apply and persists across reboot

- [x] **Other OEM vendor copies / cached BIOS values**
  - [x] Probed `HKLM\HARDWARE\DESCRIPTION\System\BIOS`: matches current SMBIOS on
    tested machines; added 6 consistency checks against WMI
  - [x] HP/Hewlett-Packard `CommonInfo`/`System Properties` copies are deleted
    journaledly (restore brings them back)
  - [ ] Dell/Lenovo/ASUS/etc. keys: not present on tested DESKTOP; not added

## Phase 3 — Riskier / higher-effort surfaces (assessed; feasible items implemented)

- [ ] **Disk PNP identity**
  - [ ] `Win32_DiskDrive.PNPDeviceID` (kernel-enumerated instance ID; registry value rewrites cannot change it)
  - [x] `Enum\SCSI\...` value surfaces: `FriendlyName`, `DeviceDesc`, `HardwareID`,
    `CompatibleIDs`, `Mfg` and model-bearing disk class strings derived from the
    mirror model token/canonical revision by CfgCtl `diskpnp` (4.5.2, journaled,
    generic `SCSI\GenDisk` preserved; Windows build/real-hardware validation pending)
  - [ ] `Enum\SCSI\Disk&Ven_…&Prod_…` key path / PnP instance ID (kernel/bus-enumerated)
  - [ ] `Services\disk|partmgr|EhStorClass\Enum` (full device instance paths; repointing breaks binding)
  - Assessed (LAB-45/71 + 2.1.0 probe): renaming `Enum\SCSI` breaks `Get-Disk`
    live and PnP re-enumerates the original instance at reboot (orphan duplicate);
    the disk instance ID is generated by the port/miniport at enumeration before
    DiskDrive filters load. Registry/upper-filter approaches are not viable;
    would need a port/miniport-level virtual storage stack. Value surfaces inside
    the instance are covered by 4.5.2; instance ID / path remains residual.

- [ ] **USB identity**
  - [ ] USB device serials
  - [ ] `USBSTOR` instance IDs
  - [ ] PnP Device Container IDs
  - Assessed: USBSTOR/USB instance IDs are bus-enumeration strings; a class
    filter cannot rewrite the existing device instance ID. Kept deferred.

- [ ] **Monitor EDID hardware fields**
  - [x] Manufacturer/product/serial/week/year (`edid-override.ps1` derived EDID
    block 0 + override keys); consistency-check now validates EDID header/checksum,
    manufacturer/date validity, override checksum and override==Device Parameters
    EDID when the EDID journal is present. Verified on DESKTOP 2.1.0 with updated
    consistency-check: 82 pass / 0 fail (12 monitor checks across 2 monitors).
  - [ ] `DISPLAY\…` PnP instance path — still hardware/EDID-enumeration keyed;
    would need display-miniport/EDID bus-level work. Kept residual.

- [x] **Optional trace cleanup**
  - [x] VSS shadow copies (destructive, opt-in): `-Mode deep-clean -PurgeVss` /
    GUI **Purge VSS + USN traces** button calls `vssadmin delete shadows /all /quiet`
    and reports remaining count.
  - [x] USN journal references (destructive, opt-in): `-Mode deep-clean -PurgeUsn`
    deletes the USN change journal on every fixed NTFS volume (`fsutil usn
    deletejournal /D`) and reports per-volume result. Verified on VM: USN journal
    deleted (`rc=0`), VSS command with 0 shadows reports remaining=0. Not run on
    DESKTOP (destructive opt-in; DESKTOP had 10 shadow copies pending). 

## Documented residuals — do not chase unless a target requires them

- [ ] TPM EK / EK certificate / AIK / measured boot
- [ ] CPUID / `Win32_Processor.ProcessorId`
- [ ] GPU PCI ID / `PNPDeviceID` / VBIOS / driver version/date / GPU UUID / board serial
- [ ] Bluetooth radio `BD_ADDR` / firmware-only MACs
- [ ] ACPI tables / `MSDM` / firmware NVRAM copies
- [ ] `DigitalProductId` / Windows activation blobs
- [ ] Server-side identities (MSA PUID/GDID, activation, remote service registrations)
- [ ] Permanent NIC MAC via `Get-NetAdapter PermanentAddress` (hardware-backed; LWF OID interception confirmed ineffective — NDIS/CIM cache)
- [ ] Adapter interface GUIDs / `NetCfgInstanceId` (renaming breaks NDIS miniport add in VM test; not enabled)
- [ ] Disk `PNPDeviceID` / Enum\SCSI instance path and `Services\disk|partmgr|EhStorClass\Enum` (kernel/bus-enumerated; 4.5.2 derives the Enum\SCSI value surfaces, runtime filter intercepts storage IOCTLs only)
- [ ] USB serials / Container IDs, Bluetooth radio, display-miniport EDID fields
