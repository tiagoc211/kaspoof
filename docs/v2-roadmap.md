# kaspoof v2 roadmap

## V5.0.1 firmware/UEFI surface expansion (ACPI, MSDM/SLIC, PNP, footprint)

Host-side implementation integrated into `lab/uefi/OemCfgUefi.c`,
`lab/uefi/stage-uefi.ps1`, `lab/uefi/collect-uefi.ps1`,
`lab/final/kaspoof.ps1`, `lab/uefi-audit.ps1` and
`lab/consistency-check.ps1` (no real-hardware validation claimed here; see
`docs/release-steps.md` for pending validation status).

- [x] **ACPI namespace copy-on-write rewrite**: patch mode reads the firmware
  RSDP (ACPI 2.0/1.0 config table), validates RSDP/XSDT/RSDT/table headers and
  checksums, builds a complete low-4GB runtime workspace copy containing a new
  RSDP, new XSDT and/or RSDT, copied FADT/DSDT/SSDT/MSDM/SLIC/OEM tables,
  rewrites FADT `DSDT`/`X_DSDT` to the copied DSDT (FACS bytes/pointers stay
  original), updates all XSDT/RSDT entries, and recomputes every ACPI checksum
  (RSDP first-20 + extended, XSDT/RSDT/table headers). Original firmware tables
  are never modified. The new RSDP is installed via
  `InstallConfigurationTable` (ACPI 2.0 and/or 1.0 GUIDs, rollback on failure)
  only after the built namespace passes validation; any validation/checksum/
  workspace/install error leaves the original ACPI namespace intact and boot
  continues. Config `acpi=0` disables ACPI patching.
- [x] **ACPI OEM IDs and AML OEM PNP IDs**: every copied table header OEMID
  (6 bytes) and OEM Table ID (8 bytes), plus RSDP OEMID, XSDT/RSDT OEMID/Table
  ID, are derived with format/length-preserving `hwidlab/acpi/v1/` domains
  (occurrence-indexed per signature; signature/OEM revision/creator ID/creator
  revision preserved; all-space/NUL fields kept). Vendor-specific AML
  `_HID`/`_CID` string literals in DSDT/SSDT/PSDT are derived in place with the
  same byte length (content-keyed `acpi-pnp:<orig>` domain so equal originals
  match across tables and distinct HIDs stay distinct); standard
  `PNP`/`ACPI`/`INT`/`ARM`/`MSFT`/`LNX`/`AMD`/`GOOG`/`NVDA`/`PRP`/`THE` IDs and
  non-string EisaId/integer/package encodings are left untouched. `acpi_pnp=0`
  disables AML PNP rewriting.
- [x] **MSDM/SLIC**: MSDM payload metadata (`version=1`, `data_type=1`,
  `data_length=29`) and 5x5 key shape are validated; the 29-char OA3 product
  key is derived from seed preserving hyphens and digit/letter classes using
  the standard 24-symbol Product Key alphabet (metadata preserved; malformed
  tables keep the original key and still recompute the checksum). SLIC header
  OEMID/OEM Table ID are derived while its internal SLIC marker/license body
  and `MSFT` creator stay intact. Config `acpi_msdm=0` disables key rewriting.
- [x] **Firmware/UEFI footprint**: loader staging moved from obvious
  `\EFI\OemCfg\oemcfg.efi` + plaintext `config.txt` to neutral
  `\EFI\Microsoft\Boot\bootres.efi` + OCF1 XOR-obfuscated `bootres.dat`
  (config never holds plaintext `seed=` on disk; reports/diagnostics never
  print raw seeds/identifiers/keys; legacy `\EFI\OemCfg` files/config remain
  readable only for migration and are deleted by staging/restore/uninstall).
  `stage-uefi.ps1` migrates/reuses one entry with the generic description
  `Windows Boot Manager`, deletes duplicate/legacy entries, keeps the neutral
  entry first in `{fwbootmgr}` displayorder, verifies path/order/bootsequence,
  removes stale diagnostics and old files, and never echoes the seed. Secure
  Boot is checked: patch mode refuses when Secure Boot is ON; probe/restore
  removes staged loader files/entries and restores normal boot order instead of
  risking a boot loop. Probe mode makes no table changes and is idempotent.
- [x] **Boot-time consistency checks**: UEFI app verifies rebuilt SMBIOS/ACPI
  structures, checksums, RSDP/XSDT/RSDT pointers and re-reads the installed
  config table before chainload; `uefi-audit.ps1` reports ACPI table
  signature/length/checksum hashes and MSDM key shape/hash plus neutral/legacy
  entry presence and Secure Boot-off boolean; `consistency-check.ps1` adds
  `acpi.table_checksums_valid`, `acpi.oemids_present`, `acpi.msdm.key_shape`
  and hash-only `INFO acpi.audit...` output. New host vectors
  `tests/test_uefi_acpi.c` / `tests/test_uefi_acpi.py` cover full rewrite,
  checksums, original-table immutability, FADT DSDT pointer rewrite, AML PNP
  matching/standard preservation, MSDM key shape/malformed cases, SLIC body
  preservation, deterministic/seeded derivation and validation failures.
- [x] **SystemUUID NVRAM cross-check**: SMBIOS Type 1 UUID and firmware
  `SystemUUID` UEFI variable (EFI global GUID) are kept coherent. Patch mode
  reads the existing variable, detects its byte layout (EFI_GUID raw vs
  standard byte order) against the original SMBIOS Type 1 raw UUID, writes the
  derived UUID via `RuntimeServices->SetVariable`, verifies readback, and
  stores the original variable bytes/absent state + layout in the OCF1
  obfuscated config (`orig_nvram=`, `orig_nvram_layout=`, never printed) so
  probe/restore can restore the exact original NVRAM value/deletion. Stage/
  kaspoof/collect preserve those backup lines across patch/probe rewrites;
  `nvram=0` disables the layer. If the firmware variable is read-only the app
  reports `write_failed` and leaves boot safe; `uefi-audit`/consistency compare
  `SystemUUID` NVRAM vs SMBIOS/WMI (`matches_smbios`, `matches_wmi`, layout/
  hash only, no raw UUIDs). Host vectors cover both raw/standard layouts,
  layout override, absent-variable default and config hex parsing.
- [x] **Boot####/BootOrder/BootCurrent, BCD/WinRE/ESP footprint audit**:
  UEFI audit reads BootOrder/BootCurrent and all Boot#### EFI_LOAD_OPTION
  variables via NtQuerySystemEnvironmentValueEx, reporting presence/counts,
  order-reference validity, current-in-order and path hashes only. `uefi-audit`
  and `consistency-check` report Windows Boot Manager path invariant
  (`bootmgfw.efi`), WinRE recovery link/files (`recoverysequence`/
  `recoveryenabled`/Winre.wim/ReAgent.xml), ESP partition count/hash and
  read-only ESP footprint (neutral app/config present, OCF1 config, legacy
  `\EFI\OemCfg` absent, WinRE BCD present), plus BCD object GUID total and
  version-1 object count/hash (`v1_objects`). Generated Windows BCD object
  GUIDs (version-1 GUIDs encode NIC MAC/creation date) are audited and
  documented as boot-critical residual (renaming them would break Windows
  Boot Manager); staging verifies `{bootmgr}` path and WinRE remain untouched.
- [x] **Firmware NVRAM EK cache vs live TPM EK**: audit/consistency report
  firmware/registry Endorsement `EKPub` cache presence/hash alongside a
  best-effort live `Get-TpmEndorsementKeyInfo` hash and
  `cache_matches_live` boolean (no raw EK), complementing the existing
  journaled EK cache scrub and TPM-off handling; hardware TPM EK/NV index
  remains firmware/hardware-backed.
- **Residual (firmware/boot-layer)**: the firmware boot entry path/Boot####
  variable remains visible in `bcdedit /enum firmware` NVRAM (obfuscated to a
  neutral Microsoft boot path/description, but must exist for firmware to load
  the unsigned app); Secure Boot must remain OFF; physical firmware flash/SPI
  contents and firmware password/measured-boot PCRs are not modified; ACPI AML
  device instance paths in Windows, non-string/package EisaId IDs, functional
  ACPI device bindings, and OEM drivers that hard-code ACPI IDs remain outside
  safe in-place rewriting; firmware-provided OVMF/vendor tables not exposed
  through XSDT/RSDT (e.g. FACS bytes) are untouched; Windows caches/registry
  copies, device driver interpretation of derived MSDM key (digital license
  still hardware/activation-service backed), and live activation state remain
  separate residuals. Real-hardware UEFI/ACPI validation has not been run in
  this worktree (host vectors only); validate on a disposable machine with
  known-good recovery media first.
## V5.1 live GPU and monitor identities (in tree; seed/version defaults unchanged)

- [x] **GPU registry/WMI metadata**: board serial, driver version/date (`DriverVersion`/`DriverDate`/`DriverDateData`) and display metadata copies derived format-preservingly, journaled/restored and idempotently re-scrubbed (`gpu_metadata_updated`); WMI `Win32_VideoController` driver fields and display strings agree with derived class/Enum registry copies. `gpu-live-map.dat` carries original->derived text, binary UUID and PCI pairs; removed on rollback/restore/deep-clean.
- [x] **Runtime kernel filter live hooks** (`OemCfgFilter.c` + `OemCfgLoader.cpp`): map config IOCTL; best-effort attach to PCI/display/monitor/vendor GPU device objects; GPU vendor IOCTL reply patching (`GPU-<uuid>`, binary UUID, mapped strings); PnP query-ID DeviceID patching; PCI config read patching (VEN/DEV/SUBSYS/REV); monitor EDID block-0 patching (extension blocks preserved), monitor ID text and WMI buffer patching; idempotent per-boot caches; stats counters in loader/driver structs.
- [x] **Monitor live/cache fields**: `edid-override.ps1` scrubs binary UTF-16 PnP/WMI cache copies alongside string values/orphan keys (exact journal/restore, idempotent reapply); live EDID and monitor PNP-ID/WMI queries handled by the kernel filter; consistency validates `WmiMonitorID` hashes/booleans against derived EDID and reports key-path match booleans.
- [x] **Plausibility hardening**: NVIDIA `GPU-<uuid>` uses NVIDIA's SHA1 v5 algorithm with derived PDI + mapped catalog chip ID (no random v4); AMD `unique_id` only rewritten when existing 16-hex (GFX9+ rule, never invented); board-serial placeholders skipped; EDID registered-PNP-only vendor list, product code validation, numeric+text serial pair change, week/year validation and all-block checksum validation; consistency adds EAC-scanned display class `0000` DriverDesc and CPU `CentralProcessor\0` checks plus FACEIT NVIDIA-UUID/EDID summaries.
- [x] **Docs/consistency/diagnostics**: consistency reports hashes/counts/booleans only (driver version/date WMI-registry checks, board serial hashes, kernel map/attach/patch counters, optional `nvidia-smi` UUID/serial/driver hashes, monitor WMI matches); never raw GPU/monitor identifiers. `docs/release-steps.md` and BYOVD README updated.
- [ ] **Real-hardware validation**: pending re-baselined LAPTOP; host pytest + C vectors (normal/ASAN/UBSAN) pass only. Residuals: active boot-enumerated PNP key paths (`PNPDeviceID`/Enum path) because the runtime BYOVD filter loads after boot enumeration (re-enumerated/hotplug devices and live PCI config/vendor IOCTL/monitor EDID queries covered), opaque vendor binary formats not represented by the derived map, firmware VBIOS ROM/attested firmware identifiers, and EDID extension descriptors (block 0 only).
## V5 live network hardware identity layer (kernel/runtime, 5.0.x)

- [x] **Live NDIS/miniport/IF-block runtime patching (`OemCfgFilter` +
  `OemCfgNet.h`)**: the existing manually-mapped BYOVD filter now hosts a
  feature-gated network identity module loaded through the existing loader
  path (no boot service, no UpperFilters, no signing, DSE stays ON). A plan
  from the encrypted `C:\ProgramData\OemCfg\netplan.dat` sidecar is sent via
  `OEMCFG_IOCTL_NET_APPLY`; without a plan the layer is a complete no-op.
  The helper discovers `NDIS_MINIPORT_BLOCK` candidates from `ndis.sys`
  writable sections (validated NDIS object header + bounded pointer chain),
  patches miniport block/general-attributes/NDIS_IF_BLOCK cached current and
  permanent MAC copies, NDIS OID reply buffers (`OID_802_3_PERMANENT_ADDRESS`
  / `OID_802_3_CURRENT_ADDRESS` helpers) and curated NIC/virtual-adapter
  (`e1iexpress`, `e1dexpress`, `e1rexpress`, `igc`, `rt640x64`, `rt68cx21`,
  `rtwlane*`, `Netwtw*`, Broadcom/Mellanox/Hyper-V/VMware, `vwifimp`,
  `wanarp`, `bthpan`, `usb8023`) driver device-extension MAC copies. This
  covers `Get-NetAdapter.PermanentAddress`, `MSFT_NetAdapter.PermanentAddress`
  / `MSFT_NetAdapterHardwareInfo` address fields, `MIB_IF_ROW2.
  PermanentPhysicalAddress` via `GetIfTable2`, and live OID queries while the
  filter is loaded. `vwifimp`/`wanarp` service state is never stopped,
  restarted or reconfigured (memory-only patches; connectivity preserved).
  Every write is snapshot-first in a bounded site table and restored exactly
  by `OEMCFG_IOCTL_NET_RESTORE` (loader `unload`/`remove`) and `DriverUnload`.
- [x] **Bluetooth radio BD_ADDR and PAN adapter runtime coverage**: netcfg
  discovers local radio addresses from the PnP radio property or local
  `BTHPORT\Parameters\Keys\<BD_ADDR>` parent keys, derives a coherent LAA
  unicast address (sharing the Wi-Fi/PAN sibling prefix derivation), journals
  an encrypted `bluetooth_radio` record, renames the local BTHPORT key parent
  (journaled, restored by revert) and scrubs BTHPORT value copies. The kernel
  helper scans BTHPORT/BTHUSB/BthEnum/bthpan driver extensions for the
  original BD_ADDR in both byte orders. Bluetooth PAN adapters that ignore
  the registry NetworkAddress keyword are covered by the NDIS/miniport patch
  using the same journaled plan (live MAC/current/permanent change without
  touching adapter services).
- [x] **Encrypted runtime netplan + journal/restore**: `netcfg.ps1` writes an
  XOR-chained encrypted sidecar (`# netplan v1`, seed header, base64 payload)
  after the MAC journal write-ahead and removes it with the last journal
  entry; lines carry only plan entries (`MAC`, `BT`, optional opt-in `GUID`,
  derived `PNP` hardware-ID copy tokens). `OemCfgLoader` adds `net-plan`
  validation/decrypt (`hwidlab/netplan/v1/` domain), `net-apply`,
  `net-restore`, `net-status`, appends `net_live_*` counters to `stats`, and
  restores live bytes on `unload`/`remove`; `kaspoof` reports `netlive`
  counts/booleans only (no raw IDs).
- [x] **NIC PNP/Container/HardwareID safe copies (CfgCtl `nicpnp` + kernel
  PNP string plan)**: journaled derived `Control\Network\{class}\{guid}\
  Connection\PnpInstanceID` (`VEN_/DEV_/SUBSYS_/REV_`, USB `VID_/PID_` token
  rewrite), journaled derived network Enum `ContainerID` v4 GUID values with
  a journaled `Control\DeviceContainers\{GUID}` keytree move when readable
  and target-free, plus kernel plan support for PNP hardware-ID string copies
  in adapter/BT driver extensions. Boot `scrub-net` re-derives PnpInstanceID
  and ContainerID values from journal originals idempotently.
- [x] **Adapter InterfaceGuid / NetCfgInstanceId opt-in live path**: derived
  v4 interface GUIDs and kernel plan `GUID` entries exist behind explicit
  `netcfg.ps1 -LiveGuid` opt-in (default off because live GUID rewrite can
  break user-mode NetCfg/Tcpip mappings; user-mode registry binding keys are
  never renamed). `Get-DerivedNetGuid` and `OemCfgNetDeriveGuid` share the
  `hwidlab/net-guid/v1/<domain>:<orig>:<seed>` v4 derivation; consistency
  reports `interface_guid_live=opt_in` and residual status honestly.
- [x] **Consistency checks + host vectors**: `consistency-check.ps1` adds
  `net_live.loader`, `net_live.permanent_surfaces` (`GetIfTable2`/
  `MIB_IF_ROW2.PermanentPhysicalAddress`, `MSFT_NetAdapter`,
  `MSFT_NetAdapterHardwareInfo`, OID evidence), `net_live.bluetooth_radio`,
  and `netpnp.pnpinstanceid_total`/`containerid_v4_count`/
  `devicecontainers_v4_count` with counts/booleans/hashes only; new host
  vectors (`tests/test_net_identity_vectors.c`) cover MAC/GUID/PNP
  derivations, plan validation, NDIS IF/miniport buffer patching, OID replies,
  Bluetooth endian handling and header validation (normal + ASAN/UBSAN).
  `tests/test_net_identity_contract.py` locks the integration/journal/restore
  and no-AV-tamper contract.
- [x] **EAC/firmware supplemental paths**: UEFI loader best-effort syncs an
  existing EFI_GLOBAL_VARIABLE `SystemUUID` NVRAM variable to the derived
  SMBIOS Type 1 UUID with original variable attributes (probe mode writes the
  original SMBIOS UUID back) so firmware-vs-SMBIOS cross-checks stay coherent;
  absent/read-only variables remain documented residual. CfgCtl journals and
  derives `HARDWARE\DeviceMap\Scsi\...\Logical Unit Id N` `Identifier`/
  `SerialNumber` copies (scrub-net replays from journaled originals),
  `HARDWARE\DESCRIPTION\System\CentralProcessor\0` `Identifier` (in addition
  to `ProcessorNameString`/microcode caches), and the WAT
  `Windows Activation Technologies\AdminObject\Store` `MachineId` value
  (v4 GUID). Existing SystemInformation (incl. CHID cache delete), BIOS, GPU
  `Control\Class\{4d36e968}\0000`, NIC class (`{4d36e972}`), WindowsUpdate
  `SusClientId`, and `CurrentVersion` `ProductId`/`InstallDate` coverage is
  unchanged and reported by consistency checks. Live NDIS/WMI kernel queries
  (including `IoWMIOpenBlock`/`IoWMIQueryAllData` for NDIS classes) are served
  by the patched cached NDIS structures; `SharedUserData+0x274`
  processor-feature hash, CPUID/MSR values, direct kernel WMI calls for
  raw firmware/ACPI providers, and final TPM/ACPI identities remain
  hardware/firmware-backed residuals (patching the shared page or faking CPUID
  requires hypervisor/CPUID-faulting, not done).
- [ ] **Hardware/firmware-only residuals (exact reasons)**: actual PCI/USB
  config space `VEN_/DEV_/SUBSYS_/REV_`/`VID_/PID_` reads and PnP bus
  re-enumeration (`PNPDeviceID`/`Enum` instance paths) are generated by the
  PCI/USB/ACPI bus drivers/firmware; changing them needs a signed bus filter/
  NDIS miniport or firmware/ACPI table changes, so only persisted/registered
  HardwareID/PnpInstanceID copies and live NDIS/WMI address caches are
  covered; `MSFT_NetAdapterHardwareInfo` PCI VendorId/DeviceId/SubsystemId/
  Revision numeric properties remain bus/config-space-backed (the provider's
  PNPDeviceID and NDIS address surfaces are checked/patched). The
  Bluetooth controller's firmware BD_ADDR/HCI `Read_BD_ADDR` and vendor
  firmware remain hardware-backed; only the OS-visible cached BD_ADDR and
  BTHPORT key/value copies are patched. Live `InterfaceGuid`/`NetCfgInstanceId`
  is opt-in and unvalidated on real hardware (default off to preserve
  connectivity); vendor-specific NIC driver private caches outside the
  curated extension scan or miniport blocks bypass the patch. Kernel network
  patching happens only after manual Phase 2 `load-driver` (pre-load window
  remains original), has not yet been hardware-validated in this cycle, and
  relies on Windows build-specific NDIS block offsets detected by pattern/
  header scanning; restore is exact for recorded sites only.

## V5.0.1 hotfix (5.0.1)

`5.0.1` fixes two V5.0.0 regressions and is the current build/verify default.
It also carries the status/verify/preflight/repair/install robustness layer
(host-tested; see `docs/release-steps.md` for validation state):
- **Honest status journals**: `netcfg-journal.dat` is parsed as an explicit
  absent/valid/empty/corrupt state; an empty or corrupt leftover MAC journal is
  reported with a warning and never counted as an active layer, so an otherwise
  ORIGINAL machine no longer reports `STATE: PARTIAL / PENDING SEED`. The same
  valid-parsed gating is applied to the cfgctl journal (`journal unreadable` is
  reported and ignored for active-state calculation). Status/JSON/preflight/repair
  expose the state, entries, seed presence and error; repair removes stale
  corrupt/empty MAC journal files; restore/uninstall also remove them.
- **UEFI firmware boot state**: `Get-FwBootState` reports entry presence, path
  validity, first/in-order, duplicate entry count, bootsequence arm/stale state
  and stale probe-entry detection (config not in patch mode while our ESP entry
  or bootsequence remains). `stage-uefi.ps1` deletes duplicate/stale entries
  pointing at our ESP path or legacy description before arming; repair cleans
  stale probe entry/order/bootsequence even with no active seed, repairs patch
  mode via `stage-uefi` (with rc capture) and verifies readiness including
  first-position and duplicate checks; uninstall removes all our entries and
  resets firmware order.
- **Active-aware verify/consistency gating**: `consistency-check.ps1` uses
  `CheckBaseline` for baseline-variable cross-view surfaces (SMBIOS vs WMI,
  cached BIOS/SystemInformation/HardwareConfig/HP copies, productId copies incl.
  DefaultProductKey2 and IE Registration, disk WMI/raw model/serial/fw/UniqueId,
  GPU DriverDesc/ChipType/AdapterString/class matching/UUID shape, monitor
  PnP/override, NIC NetworkAddress/class/default, NetworkList/DHCP/profile
  links, telemetry/event-log history, install date). With no active spoof
  journal these mismatches are emitted as explicit `INFO original_residual=...`
  with reason + short hashes and counted in `SUMMARY ... residual=N`; with an
  active `cfg-journal.dat` the same mismatch remains `FAIL` with
  `active_journal=True`.
- **Mixed-version detection**: build-release writes deterministic `VERSION.txt`
  (`version=5.0.1`) stamps into the package root, `OemCfgLab` and `OemCfgData`;
  installer writes/verifies both installed stamps and reports before/after
  legacy/mixed state; kaspoof status/JSON/preflight/repair compare the 5.0.1
  app version, installed runtime/ProgramData stamps and installed script
  version; consistency-check fails a present-but-mismatched/partial stamp pair
  and reports stems absent for source checkouts.
- **Preflight prerequisites**: reports admin, Secure Boot (known/unknown),
  TPM present/ready/off, BitLocker protection/volume/lock state, testsigning +
  nointegritychecks/DSE state, HVCI/VBS registry values + Win32_DeviceGuard
  effective state/locked, AV product count + Defender enabled/realtime +
  repo/ProgramData exclusion presence, vulnerable-driver blocklist value, UEFI
  duplicates/stale probe, pending reboot, version state and both
  `prereq_failures`/`prereq_warnings` with `prereq_ready` and existing
  `boot_ready`; x64-only checks are keyed on the disk loader presence.
- **Repair restore error handling**: `Invoke-Repair` calls `cfgctl restore`
  through `Invoke-NativeCapture` (EAP=Continue) and checks the exit code before
  re-applying; a non-zero restore keeps the journal and aborts with the
  sanitized tail. cfgctl apply/scrub-net, mac-spoof and EDID repair calls also
  capture rc; missing `cfgctl.exe` is reported explicitly in new-identity,
  restore and repair.
- **Installer/upgrade/uninstall cleanup**: installer mirrors the payload tree
  (removing stale runtime files no longer shipped), clears known obsolete
  ProgramData artifacts/alternate-arch UEFI leaf/out, legacy services
  (`OemCfgFilter`, `OemCfgByovd`, `OemCfgNet`), legacy tasks/certs/sys/logs,
  preserves journals/profiles/security baseline, and writes version stamps;
  uninstall removes both scheduled tasks, all firmware entries/order reset,
  ESP files, legacy shortcuts/certs and schedules verified scoped cleanup.
- **Anti-cheat posture and EAC/ACE paths (supplemental research)**: new
  `-Mode posture` and preflight/status/verify posture reporting expose Secure
  Boot, TPM 2.0 ready/off, testsigning/nointegritychecks/DSE, HVCI/VBS registry
  + effective state, vulnerable-driver blocklist, DMA protection capability
  (`Win32_DeviceGuard.AvailableSecurityProperties` contains 3), Kernel DMA
  Protection registry (`DeviceGuard\Scenarios\KernelDmaProtection\Enabled`),
  CI policy enforcement fields, virtualization level, and
  `memory_encryption_msr` as an explicit `unknown_user_mode_residual`. Honest warnings state that
  modern AC (EAC/Rust/FACEIT/Ricochet/ACE/EA/Vanguard) may require Secure
  Boot + TPM2 + IOMMU/DMA Guard + VBS/HVCI and may flag disabled security
  features or the unsigned-UEFI/BYOVD flow; `posture_ac_compatible` is
  computed from observed state (no fake compliance). CfgCtl now journals and
  derives EAC-read `WAT\AdminObject\Store\MachineId` (native + WOW6432) and
  `HARDWARE\DeviceMap\Scsi\...\Identifier`/`SerialNumber` (mirroring disk
  model/serial derivation, replayed by `scrub-net`) alongside existing
  `SusClientId` derivation and journaled `SusClientIdValidation` deletion.
  Consistency-check reports WAT MachineId shape/hash, SusClientId shape/hash,
  SusClientIdValidation length/hash (deleted on apply, Windows may regenerate),
  DeviceMap\Scsi identifier/serial match counts vs disk views, and hashes
  KUSER_SHARED_DATA +0x274 ProcessorFeatures (`SharedUserData` read-only shared
  page; EAC hashes it; cannot be rewritten in user mode, documented residual).
`5.0.1` fixes two V5.0.0 regressions, adds the footprint/detection-tell
hardening layer, and is the current build/verify default.

**Footprint / detection-tell layer (V5.0.1):**
- **Seed at rest**: a shared v2 token `s2:<hex>` (XOR/position stream over
  `hwidlab/seed-store/v1`, printable-ASCII contract unchanged) is implemented
  in UEFI, CfgCtl, PowerShell, netcfg/edid and the loader/driver. The ESP
  config writes `seedv2=s2:...` (never `seed=<plaintext>`) and the registry
  `LastProfileUpdate` value stores only `s2:...`; legacy plaintext ESP/registry
  values are accepted read-only for migration and overwritten on the next
  apply/load. CfgCtl journal v2 headers use `# seedv2 s2:...`, netcfg uses
  `# seedv2 s2:...`, EDID journal stores `seed_ref`, and status/JSON/logs print
  only `seed_fp` fingerprints or `seed_ref` tokens (never the raw seed). The
  loader/CfgCtl/netcfg/edid/stage-uefi accept seed via stdin (`--stdin` /
  `--seed-stdin` / `-SeedStdin`) so kaspoof no longer puts the seed in process
  command lines; loader wipes plaintext copies. Backup/profile files use
  neutral `WIN-STATE-*` DPAPI headers, omit the computer name, and include
  only a `seed_fp` fingerprint; legacy headers remain readable.
- **Neutral naming + migration**: deployed runtime is
  `C:\ProgramData\Microsoft\Windows\CacheData` + `app\sys\...`
  (`devctl.exe`, `procmod.exe`, `drvldr.exe`, `fwcfg.efi`, `host.ps1`,
  `netapply.ps1`, `displaycfg.ps1`, `diag.ps1`, `footprint.ps1`). Scheduled
  task is hidden neutral `WindowsCacheMaintenance` (neutral description,
  randomized temp XML); ESP path is `\EFI\System\fwcfg.efi` + `fwcfg.dat`
  with generic `Windows Boot Manager` description; filter control device
  prefix is `winc:<derived>`; journal magic headers are `win-state ...`;
  launcher/setup manifests/messages/temp dirs are neutral. Install/apply/
  restore/deep-clean migrate legacy `C:\ProgramData\OemCfg` /
  `C:\OemCfgLab` state to neutral disks/files and remove legacy roots,
  `OemCfgFilter` service/cert/sys, legacy tasks, legacy ESP directory/path,
  and old shortcuts best-effort.
- **Deep-clean defaults**: targeted event-log channels (PowerShell, Task
  Scheduler, User Profile Service, WMI, DeviceSetupManager, Kernel-PnP,
  DriverFrameworks; full Setup/System/Application wipe stays opt-in), all-user
  PowerShell PSReadLine history, Refresh/Recent/JumpLists, CrashDumps,
  Windows/Panther/SetupAPI logs, WER, Prefetch + ReadyBoot, Explorer caches,
  temp leftovers, `RecentDocs`/`RunMRU`/`TypedPaths`/`ComDlg32` MRU/`UserAssist`/
  `MountPoints2`/AppCompat `Store` registry entries for loaded user hives.
  VSS/USN purge and full event-log wipe remain opt-in.
- **Verification**: `lab/footprint-audit.ps1` (read-only, aggregate
  counts/booleans only) and `consistency-check.ps1` footprint checks cover ESP
  plaintext-seed absence/neutral path/diag absence, encoded registry seed,
  legacy path/task/service/filter absence, runtime filename neutrality,
  boot-entry neutrality, plaintext seed scans, marker scans in logs/processes,
  no C2/license listener, and Defender protection policy checks. No Defender
  RTP/IOAV/behavior/tamper disabling and no C2/license server are added.

**Regression hotfixes (V5.0.1):**
- Restore recreates Windows' self-healing `HKLM\SYSTEM\HardwareConfig\Current`
  key after deep-clean removed it while a spoof journal was active; deep-clean
  skips deleting `Current`/`LastConfig` while `cfg-journal.dat` exists;
  restore/mac/edid/smbios native calls use `EAP=Continue` and a non-zero
  `cfgctl restore` rc is reported with the journal kept.
- `netcfg.ps1` apply defines `$restartName = [string]$a.Name` in the apply loop
  (review regression caused `Get-NetAdapter -Name $null`
  `ParameterBindingValidationException` after the first adapter, including
  renamed/non-ASCII adapter names); all selected adapters apply again.
- TPM attestation layer (V5.0.1, host-side): CfgCtl journal/restore + boot
  re-scrub now covers Endorsement EK leaf certs/`EKPub`, Admin `SRKPub`/
  `WindowsAIKPub`/`PlatformQuoteKeys` values/subkeys + `IntermediateCACertStore`
  certificate entries, and measured-boot log files (new file journal record
  kind). Opt-in UEFI `tpm=hide` (`stage-uefi -Tpm hide`, `kaspoof -HideTpm`,
  BitLocker-guarded, default off) builds a relocated ACPI XSDT/RSDT copy
  without TPM2/TCPA entries (checksums/RSDP updated, fail-safe) and drops
  SMBIOS Type 43 from the patched copy; restore/probe boot restores visibility.
  Consistency/audit/status report counts/booleans only, including read-only
  HWID-Privacy-style inventory (TPM state/manufacturer/fw/spec presence, live
  EK public-key/cert counts, EKPub SHA-8 cache prefix, Admin SRKPub/
  WindowsAIKPub/PlatformQuoteKeys/IntermediateCA presence) without raw keys/
  cert serials/thumbprints/issuers. No fabricated EK/cert chain is ever
  substituted, so key/cert mismatch detection stays honest. Firmware NVRAM EK
  cert copy is a hardware residual (safe rewrite needs platform/owner-auth
  TPM2 NV commands; mitigated only by UEFI `tpm=hide`/firmware TPM-off).
  Hardware-rooted EK/NV EK cert/AIK/SRK/owner-auth/real PCR/direct
  TPM-TBS-TPM2-NCrypt challenges (incl. FACEIT EK SHA-256) remain residual
  while TPM is enabled and unhidden; Hello NGC containers, BitLocker keys,
  root CA stores and locked event logs untouched. Anti-cheat requirements are
  flagged honestly: EAC/FACEIT/Ricochet/ACE require TPM2 + Secure Boot;
  Vanguard/EA may require IOMMU/VBS/HVCI; kaspoof needs Secure Boot OFF and
  clears VBS/HVCI/blocklist, so these are not met/spoofed by design.
  Real-hardware validation of `tpm=hide`/Admin/measured-log paths pending;
  host pytest + UEFI vectors cover them.

- Full audit/measurement layer: `lab/full-audit.ps1` (+ `kaspoof -Mode
  full-audit`) is a read-only PASS/FAIL/INFO/LIST audit over every documented
  identifier surface/residual (network PermanentAddress/BD_ADDR + native
  MIB_IF_ROW2 corroboration, GPU live/UUID/PCI/PNP/EDID incl. board serial/AMD
  unique_id/NVML, CPUID/ProcessorId/SPD, TPM module/EK cert/AIK/NVRAM EK,
  ACPI/MSDM/SLIC/firmware/ESP, disk PNP/Volumes/USB/MountedDevices/raw/full
  64-bit NTFS serial, boot configuration BootOrder/Boot####/BCD GUIDs/WinRE/ESP,
  system information MachineGuid/HwProfileGuid/machine+profile SIDs/WU Client
  ID/WAT AdminObject Store/firmware key, battery interface+Type 22,
  activation/SPP/tokens/MSA local caches, ARP/neighbors IPv4/IPv6 + saved
  profile gateway MACs, EAC kernel registry paths/SharedUserData+0x274/IoWMI,
  CHID/ComputerHardwareIds recomputation from SMBIOS, footprints/seed/tasks/
  files/event logs) with hashes/counts/booleans only and no raw IDs.
  `docs/audit-coverage-matrix.md` maps each check ID (158) to layer/status/test
  and lists hardware/firmware/bus/server-only residuals with exact reasons;
  `consistency-check.ps1` reports `audit.full_audit_available`;
  `build-release.ps1` packages the script+matrix; `tests/test_full_audit_contract.py`
  locks matrix/script/test contracts.
- Host tests/contracts updated for `5.0.1`; artifacts and hashes are in
  `runs/release-5.0.1/SHA256SUMS.txt` (not pushed). Full V5 hardware E2E
  remains pending until the laptop is re-baselined/reimaged.
- Status/verify/preflight/repair/install robustness layer is host-tested
  (`tests/test_status_verify_robustness_contract.py`) only; no hardware
  validation is claimed for this layer in this environment.

## V5.0.1 CPU and SPD identity layer

Implements the local CPU + SPD layer, integrated across `CfgCtl.cpp`,
`OemCfgUefi.c`, the x64 BYOVD runtime helper `OemCfgFilter.c`/`OemCfgLoader.cpp`
and `consistency-check.ps1`. DSE stays ON, Secure Boot stays OFF, no firmware
is flashed and no auto-load task is added (manual two-phase remains).

- **Shared CPU identity profile model**: 16 curated real CPU profiles (Intel,
  AMD, ARM/Qualcomm, virtual, generic) selected deterministically by
  `SHA-256("hwidlab/cpu-profile/v2/" + seed + ":" + vendor_class)[0] % count`
  with the original ` @ x.xxGHz` suffix preserved and deterministic collision
  advance when the selected profile equals the original. Each profile carries
  vendor, SMBIOS/WMI manufacturer, brand string, CPUID family/model/stepping
  signature, EDX feature flags, SMBIOS Processor Family (0x06) and Family 2
  (0x28), cores/threads, base/max clock, L1/L2/L3 cache sizes and microcode
  revision. The exact catalog and rule are mirrored in all three layers; host
  golden vectors are in `tests/test_cpu_spd_vectors.c` and
  `tests/test_cpu_spd_contract.py`.
- **CfgCtl registry/WMI caches (journaled)**: every
  `HARDWARE\DESCRIPTION\System\CentralProcessor\<N>` key now derives
  `ProcessorNameString`, `Identifier` (vendor-family-model-stepping text),
  `VendorIdentifier`, `ProcessorId` (EDX:EAX uppercase hex),
  `FeatureSet`, `~MHz`, and `Update Revision` / `Previous Update Revision`
  (profile microcode mixed with seed, zero-padded shape preserved). Registry
  `Session Manager\Environment` copies `PROCESSOR_IDENTIFIER`,
  `PROCESSOR_LEVEL`, `PROCESSOR_REVISION` are aligned journaledly. Apply hides
  CPU identity values in logs (`<derived CPU identity>`), restore puts exact
  originals back, and `scrub-net` idempotently re-derives all journaled CPU
  values after boot because the volatile HARDWARE hive is rebuilt from CPUID.
- **SMBIOS Type 4 + Type 7 alignment**: UEFI and live `mssmbios\Data\SMBiosData`
  rewrite Type 4 Processor Information fields: family (0x06), CPUID
  signature/feature bytes at 0x08..0x0F (`Win32_Processor.ProcessorId` /
  CPUID-format source), canonical profile manufacturer (0x07) and version
  (0x10, matching `ProcessorNameString`), external/max/current clocks
  (0x12/0x14/0x16), core/enabled/thread counts (0x23..0x25 and 0x2A..0x2E),
  Family 2 (0x28), and existing indexed serial/asset/part domains. Type 7 cache
  structures have 16-bit and 32-bit installed/max sizes derived from the same
  profile (level 1/2/3). CfgCtl supports variable-length canonical strings by
  rebuilding the RawSMBIOSData table (header length updated, Type 127 kept,
  journal/restore exact).
- **x64 runtime helper (existing BYOVD loader)**: `OemCfgFilter.sys` now derives
  the same CPU profile at DriverEntry from real CPUID vendor/brand + seed and
  exposes a virtual CPUID leaf provider (leaf 0 vendor, leaf 1
  signature/feature/flags, leaf 7, leaf 0x16 clocks, 0x80000000/1 and
  0x80000002..4 brand string) via control IOCTL `0x00222008`; non-identity
  leaves are not intercepted. It also builds a safe virtualized DDR4 SPD cache
  (512-byte images, identity fields at 0x140..0x161 from the already-patched
  SMBIOS Type 17 records, CRC16 at 0x7E and 0xFE) for populated DIMMs and serves
  0x50..0x57 SMBus-style reads via IOCTL `0x00222004`; IOCTL `0x0022200C`
  format-preservingly patches an existing SPD snapshot and repairs CRCs.
  `OemCfgLoader stats` prints `cpuid_hook_active/cpuid_requests/cpuid_patched/
  spd_cache_slots/spd_reads_served/spd_patched`.
- **EAC SharedUserData processor-feature hash (supplemental finding)**:
  EAC's `HWID_HashProcessorFeatures` hashes `KUSER_SHARED_DATA` at
  `0x7FFE0000 + 0x274` for `0x40` bytes (`ProcessorFeatures[64]`). The x64
  helper now derives bytes 56..63 (unused/reserved high slots on x64) as
  deterministic seed-based booleans while preserving active feature bytes
  0..55, changing the 0x40-byte hash without altering active x64 feature
  semantics. The original 64 bytes are saved in kernel memory and restored by
  control IOCTL `0x00222010` or `DriverUnload` (runtime-only; reboot restores
  the shared page). Loader stats append `proc_features_active` /
  `proc_features_restored`; consistency reports `INFO
  cpu.shared_userdata_features` as length/ones/hash only.
- **HWID-Privacy CPU and memory inventory mapping**: ProcessorNameString,
  ProcessorId and CPUID vendor/family/model/stepping are covered by the
  aligned registry caches, SMBIOS Type 4 fields and the helper's virtual CPUID
  leaves; per-slot `Win32_PhysicalMemory`/SPD serials and memory identity are
  covered by SMBIOS Type 17 plus the helper's virtualized SPD cache. Direct
  SPD SMBus reads and direct ring-3 CPUID execution remain documented hardware
  residuals below.
- **Consistency reporting**: `consistency-check.ps1` now parses `SmbiosType4`
  and `SmbiosMemory` in C# and reports CPU/SPD alignment as booleans/hashes only
  (`cpu.name_cache_matches_wmi`, `cpu.env_identifier==reg`,
  `cpu.processor_id_shape`, registry ProcessorId shape, `INFO cpu.smbios_alignment`,
  `INFO spd.type17_alignment`, `INFO spd.type17.present`) plus explicit residual
  lines. No raw CPUID/ProcessorId/serial/part strings are printed.
- **Honest hardware/firmware residuals**: direct ring-3/inline CPUID instructions
  are not trapped globally (requires a hypervisor/CPUID-faulting VM-exit or
  firmware); direct MSR reads (actual microcode), real scheduler core/thread
  topology, P-state/clock hardware, and live per-process environment blocks
  remain hardware/restart-bound. WMI providers that read SMBIOS Type 4 /
  registry caches are covered; a provider that executes CPUID directly still
  sees hardware CPUID leaves. Direct SPD SMBus EEPROM reads via chipset I/O
  ports/MMIO by third-party kernel drivers bypass the driver's virtual SPD
  cache (only the control-device IOCTL path serves the derived cache); SPD
  writes, DDR5 1024-byte/SPD-hub banking and raw hardware timing bytes are not
  attempted, and firmware SPD remains original. ARM64 keeps user-mode/UEFI-only
  coverage (no kernel helper). SMBIOS Type 4/7 changes are volatile pre-boot /
  cache changes; a normal reboot restores firmware tables.


## Activation / SPP local coverage extension (post-5.0.1, host-side)

- [x] **Registry activation surface expansion**: `DigitalProductId` /
  `DigitalProductId4` now cover CurrentVersion, DefaultProductKey,
  DefaultProductKey2 and WOW6432Node equivalents; `ProductId` copies cover
  CurrentVersion, DefaultProductKey, DefaultProductKey2, WOW6432Node,
  Internet Explorer Registration (native + WOW) aligned to the shared
  CurrentVersion ProductId source. `MSLicensing\HardwareID\ClientHWID` is
  covered for native + WOW6432Node, and SPP `ClientMachineID` is included in
  the live identifier value set.
- [x] **Opt-in product key layer (`--product-keys`)**: journaled derivation of
  DPID3/DPID4 `CDKeyBytes` (15-byte base24 + zero pad, PKEY2009 `N` marker
  round-trip, CDKey256Hash and Hash256 recompute, DPID3 CRC32 recompute) and
  SPP `BackupProductKeyDefault`/`BackupProductKey` text (format-preserving
  5x5 key, same hyphen/case layout). Default-safe skipped; `--skip-spp`
  forces skip; scrub replays from journal originals.
- [x] **Opt-in SPP token store handling (`--spp-tokens`)**: exact byte-for-byte
  journaled backup/restore of `tokens.dat`, `data.dat`, `cache.dat` (Win8/10/11
  2.0 + legacy paths) with sha256-only logging. `tokens.dat` v3 container is
  parsed/validated (header/global hash, per-block SHA-256, content SHA-256);
  metadata entries get same-length identifier/product-key replacements with
  content/block/global SHA-256 recomputed. `data.dat` is encrypted/integrity
  protected and is backup/restore-only (never rewritten). `sppsvc` is stopped
  and restarted around store writes/restores; `--spp-tokens` implies SPP live
  identifier values; scrub replays idempotently from journal originals.
- [x] **Default-on local MSA/GDID/OneSettings/telemetry caches (`--skip-msa`
  opt-out)**: derive HKCU/HKU `.DEFAULT`/`S-1-5-18` IdentityCRL
  `ExtendedProperties\LID` and PUID/GDID/DeviceId values, recursive
  `Immersive\production\Token\*\DeviceId` copies, `Immersive\production\Property`
  value-name/blob renames (journaled delete+set), `NegativeCache` PUID-keyed
  subkey cache removal (journaled keytree), OneSettings recursive
  deviceid/puid/gdid values, DiagTrack/Telemetry device-id values, SQMClient
  MachineId, AdvertisingInfo Id; journal/restore/scrub replay included.
- [x] **SPP WMI / consistency checks (hash/count only)**: consistency reports
  DPID3/DPID4 product-key hashes and match booleans, `CDKey256Hash`, token store
  presence/len/sha8/v3_valid/entries, SoftwareLicensingProduct count/status and
  ActivationID/HardwareID/InstallationID hashes, SoftwareLicensingService
  ClientMachineID/OA3 key hashes (OA3 firmware MSDM residual), SPP live
  identifier coherence booleans, and local MSA/GDID/OneSettings/telemetry
  hashes/counts. No raw IDs/keys/UUIDs are printed.
- [ ] **Cannot-fix locally / server-side**: MSA account PUID/GDID ownership and
  device registration at Microsoft, activation/license state and reactivation
  at Microsoft activation servers, WMI `SoftwareLicensingProduct` state derived
  from the signed/encrypted physical store `data.dat`, firmware ACPI `MSDM`
  product key, and remote service registrations cannot be changed locally by a
  user-mode tool; local writes can only alter local copies and must not be
  claimed to change the server-side identity. Changing `data.dat` would break
  its RSA/AES/HMAC integrity and activation, so it is backup/restore-only.

- [x] **Supplemental EAC/HWID surface additions (post-5.0.1)**: WAT
  `AdminObject\Store\MachineId` (EAC `GetMachineId` hashes it) is derived/
  journaled/scrubbed; Windows Update `SusClientId`, `PingID`,
  `ClientId`/`ClientID`, `WUClientId`, `AccountDomainSid` native+WOW are
  derived and `SusClientIdValidation` (348-byte blob bound to old
  SusClientId) is dropped/kept deleted on scrub so Windows regenerates it;
  `--machine-sid` opt-in derives SECURITY/SAM machine SID components and
  moves local-machine ProfileList SID keys consistently (journaled keytree
  moves, exact restore, high-risk opt-in); DUID/OneSettings caches already
  covered. Residual: BCD object GUIDs are boot-critical (bootmgr/BCD element
  references; renaming can leave Windows unbootable) and reported hash/count
  only in consistency, not rewritten; encrypted physical store WMI state and
  server-side MSA/activation identities impossible locally.

## Post-5.0.1 network/monitor residual layer (host-tested + ARM64 VM E2E; real x64 hardware validation pending)

This follow-up closes the remaining safe locally-spoofable network/user-mode
and monitor residual surfaces while keeping the two-phase manual flow, journal/
restore/idempotent scrub and host-side validation only (no hardware/V5
validation claim yet):

- **ARP/gateway neighbor (IPv4 + IPv6, opt-in)**: live default-gateway neighbor
  spoofing is opt-in via `cfgctl apply --arp-spoof` (kaspoof apply/repair do not
  enable it). A permanent static neighbor with a derived MAC routes packets to
  a MAC the gateway does not own and breaks connectivity until restore (ARM64
  E2E: ping=False with static spoof, ping=True after removing it). Default-safe
  behavior leaves the live neighbor hardware/network-resolved and reports the
  honest residual `live_gateway_neighbor_hardware_resolved_default_safe`, while
  NetworkList signature `DefaultGatewayMac` and DHCP gateway cache remain
  derived. The opt-in path keeps the full safe machinery: per-family route
  checks, `ResolveIpNetEntry2` IPv6 fallback, gateway-row-only replace (no
  whole-interface flush/reset), recheck/verify/dynamic fallback, journaled
  original state/MAC, restore of permanent entries or re-resolve of dynamic
  ARP, and `scrub-net`/`OemCfgNetScrub` reapply only when the current default
  route ifIndex+gateway still match. Consistency checks `arp.*`/`arp6.*` static
  invariants only when a permanent static gateway row is present; output prints
  booleans/states only, never raw gateway/MAC values.
- **Adapter InterfaceGuid/NetCfgInstanceId**: safe rotation remains NOT
  attempted. Renaming the binding GUID/class `NetCfgInstanceId` requires a full
  PnP reference sweep and breaks NDIS miniport add after reboot (adapter
  disappears / `CM_PROB_FAILED_ADD`); netcfg/CfgCtl preserve these binding keys
  (including the GUID copy paths), report `interface_guid_rotation_safe=False
  reason=miniport_binding_preserved` and keep the safer NetworkList profile
  GUID/name, MAC, DUID, DNS and PnP descriptive surfaces covered below.
- **NIC PnP/PCI/USB IDs**: `nicpnp` now also covers installed network class
  keys without a hardware-ID token (Bluetooth PAN / virtual / WAN miniports)
  and preserves the existing journaled class/Enum `DriverDesc`/`ProviderName`/
  `ComponentId`/`MatchingDeviceId`/`DeviceDesc`/`FriendlyName`/`Mfg`/
  `HardwareID`/`CompatibleIDs` PCI/USB `VEN_/DEV_/SUBSYS_/REV_/VID_/PID_`
  derivations plus NetworkCards Description. Live `PNPDeviceID`/Enum instance
  paths remain kernel-enumerated residuals.
- **DHCP/DUID/NetworkList/DNS/OneSettings cache races**: CfgCtl apply now
  journals and derives static DNS `Domain`/`SearchList` values (global and
  per-interface Tcpip/Tcpip6) alongside DUID and OneSettings; `scrub-net`
  re-derives static DNS, all reachable OneSettings `deviceid` copies (including
  WOW6432Node), DUID global/per-interface copies, and any newly created saved
  NetworkList profiles (derived UUID/name/date + signature ProfileGuid/Description/
  FirstNetwork repoint) and signature `DnsSuffix`/active gateway
  `DefaultGatewayMac`; active consistency checks profile GUID version 4/derived
  name, signature gateway global-unicast and derived DNS suffix. Interface GUID
  remains binding-protected residual (profile GUIDs/MAC/DHCP/DNS are spoofed).
  Boot-time persistent mutations discovered after apply are write-ahead
  appended to the DPAPI journal before the first write so restore still
  recovers the exact original/absent state; volatile DHCP caches remain
  regenerated/aligned idempotently. `AddStaticDnsSuffixPlan`,
  `AddOneSettingsPlan`, `ScrubDnsSuffixList`, `JournalEnsureRegRecord` and
  selftest vectors cover the new fixed behavior.
- **OemCfgNetScrub boot timing**: task now has a 20-second BootTrigger settle
  delay, logon trigger, 1-minute fallback, DHCP-Client/Admin event IDs
  50036–50041 and NetworkProfile events 10000/10001/4004/4002, and runs
  `cfgctl scrub-net`, `netcfg.ps1 reapply` and `edid-override.ps1 reapply`.
  Restore removes the task BEFORE `cfgctl restore` (and before replacing an
  existing spoof in new-identity) so the boot scrubber cannot race journal
  restore and re-apply ARP/network/monitor values after originals return.
  Consistency validates task presence/actions/triggers and network cache
  agreement when the cfg journal is active.
- **Bluetooth/virtual adapter keyword limits**: class-key resolution has a
  read-only PnP `Driver` fallback for adapters without a matching
  `NetCfgInstanceId` copy; Bluetooth PAN/virtual/WAN adapters still attempt the
  journaled `NetworkAddress`/NDI/copy scrub and report `driver_honors_keyword`
  plus `keyword_limit` honestly. `vwifimp`/`wanarp` services remain untouched
  (no stop/restart mutation); drivers that ignore the keyword stay a documented
  residual (Bluetooth radio BD_ADDR/permanent NDIS MAC are hardware backed).
- **Monitor EDID/display-miniport/kernel PnP + Name/Serial descriptors**:
  `edid-override.ps1` collects all block-0 0xFC Name and 0xFF Serial
  descriptors (replacing every one, not just the first), enforces EDID
  plausibility (registered PNP code, valid non-zero/non-FFFF product code,
  numeric and 0xFF text serial changed together from the new numeric serial,
  week in 0/1..54/0xFF, valid year, recomputed checksum), journals original
  names/serials plus derived serial text, and `reapply` now idempotently
  restores EDID/EDID_OVERRIDE from the journal when Windows/PnP resets them,
  while leaving a mismatched/changed monitor EDID untouched. Status/apply/
  preview emit hashes, lengths and booleans instead of raw monitor identifiers.
  Consistency checks live EDID plausibility (registered mfg/product/week/year/
  checksum), journal-derived EDID equality, numeric+text serial changed
  together, Name descriptor matches derived hwid, Serial descriptor matches
  journal, and absence of original hwid/name/serial tokens in active
  Enum\DISPLAY/Device Parameters/monitor class keys. Live display-miniport/kernel `PNPDeviceID` and active
  `Enum\DISPLAY\<hwid>\<instance>` key paths remain hardware/bus-enumerated
  residuals; EDID extension blocks and other descriptor tags stay untouched.
- **FACEIT/HWID-Privacy surface alignment**: covers IPv4+IPv6 neighbor
  entries, saved-network profile GUID + gateway MAC, profile/interface-adjacent
  registry GUID copies, NIC descriptive/current MAC names and registry ID
  copies, DHCPv6 DUID, OneSettings, and live EDID plausibility/Name/Serial
  descriptors. Live NDIS OID/permanent MAC corroboration, interface GUID
  rotation, Bluetooth radio BD_ADDR and display-miniport/kernel PnP IDs remain
  hardware/firmware/bus-backed residuals with exact reasons documented.
- **Host tests**: `tests/test_network_monitor_residual_contract.py` plus
  existing contract suites pass; no real-machine identifiers are printed in
  output/logs/tests. Hardware validation of this follow-up remains pending.

## V5.0.1 disk/volume runtime coverage (node implementation branch)

Implemented on the disk/volume full-runtime-coverage branch (host-validated;
real-hardware E2E pending):

- [x] **Raw GPT/MBR read coverage**: driver read completion now handles direct
  single-MDL, chained-MDL (bounded non-paged scatter/gather) and buffered
  non-MDL reads; paging I/O remains untouched. Per-disk bounded GPT cache
  (keyed by filter device object, spinlocked) stores validated entry-array
  layout and derived array CRC so full entry-array-only and partial array
  reads are patched consistently with the header array/header CRC once the
  layout was observed, while a standalone array read before any header stays
  untouched and a header served before the derived CRC marks the cache stale
  (prevents returning an array inconsistent with a previously delivered
  header). GPT header/entry CRCs are recomputed for every patched view; MBR
  disk signature remains offset-0 validated only. Host vectors + ASAN/UBSAN
  cover cached entry-only/partial/header ordering, chained segments,
  buffered path, 4Kn/backup GPT and stale-header safety.
- [x] **NVMe/ATA/SCSI/Spaceport gaps**: Spaceport identifier table now derives
  CodeSet 2 (ASCII), 3 (UTF-8) and 4 (UTF-16LE) payloads in addition to binary
  CodeSet 1, handles >64-byte binary payloads, canonical GUID tokens and
  `eui.`/`naa.`/bare tokens consistently with `StorageDeviceIdProperty` /
  `UniqueId`; ATA IDENTIFY WWN words 108..111 derived preserving NAA nibble;
  `StorageDeviceProtocolSpecificProperty` ATA Identify (proto=2, DataType=1,
  512 bytes) patched through the ATA path; NVMe Identify Controller IEEE OUI
  bytes 73..75 mapped to a deterministic real-vendor OUI on full 4096-byte
  Identify blocks. Loader stats exposes new counters. Residuals: SAT/VPD 0x83
  translation-layer vendor/product strings and non-Identify ATA/SCSI commands;
  NVMe non-Identify/admin passthrough; spaceport reply layouts that do not
  expose the +0xA58 identifier table still fall back to documented token/raw
  scans; binary checksummed FRU blobs unchanged (checksum validity).
- [x] **PnP/service/volume registry surfaces**: CfgCtl `diskpnp` still derives
  `Enum\SCSI` value surfaces (`FriendlyName`/`DeviceDesc`/`HardwareID`/
  `CompatibleIDs`/`Mfg` + disk class values), and now also rewrites
  `Services\disk|partmgr|EhStorClass|volsnap|volmgr|volmgrx|storport|stornvme|
  storahci|USBSTOR|UASPStor\Enum` cached device-instance path strings
  (derived model/revision, USBSTOR shared serial derivation), scrubs
  `Enum\STORAGE\Volume`/`VolumeSnapshot` and volume-class/DeviceClasses
  disk+volume interface value copies (volume GUID aliases + disk paths),
  scrubs volsnap/volmgr service tree string values containing volume/disk
  identities, and derives ContainerID values across Enum buses with matching
  `Control\DeviceContainers\{GUID}` key-tree moves. All changes are
  journaled (reg/keytree) and replayed idempotently by `scrub-net` from the
  journaled originals (`disk_volume_updated`). Logs print sanitized paths
  (no raw GUIDs/device model instance paths).
- [x] **MountedDevices + per-user MountPoints2**: MountedDevices
  `\??\Volume{GUID}` alias names remain derived from the same
  disk-part/volume-guid domains (journaled delete/add, replayed by scrub; old
  aliases removed if recreated), and binary volume-ID blobs (GPT `DMIO:ID:`,
  MBR 12-byte signature+offset, UTF-16 device-path) have a tested pure
  derivation helper (`DeriveMountedVolumeBlob`) matching the filter's
  disk-part/disk-sig derivations. Binary blobs are intentionally **not**
  rewritten in MountedDevices while on-disk GPT/MBR remains original: the
  boot-time mount manager matches them before the manual Phase 2 filter loads,
  so rewriting would break volume mounting (boot safety). Per-user
  `HKU\<SID>\...\Explorer\MountPoints2` volume-GUID keys are renamed and
  GUID strings in values/tree rewritten via journaled keytree moves/reg
  records; loaded hives are covered (unloaded users' hives are a documented
  residual until their next logon/apply).
- [x] **USB serials/ContainerIDs**: USBSTOR service/instance path strings
  rewrite the serial segment using the same `DerivedStorageSerial` mirror as
  the driver serial-pattern/prefix/NVMe-OUI rules, and ContainerIDs across
  Enum (USB/disk/etc.) are derived with matching DeviceContainers keys. The
  kernel CIM instance IDs (`USBSTOR\...\<serial>`) and live USB/SCSI/ATA
  serial queries at the bus/miniport level remain kernel/bus-enumerated.
- [x] **ARM64 + build/consistency**: user-mode disk/volume registry layers no
  longer get skipped automatically when the x64 loader is absent
  (`kaspoof.ps1` no longer adds `--skip-diskpnp`); ARM64 builds/tests run the
  same user-mode layers. `consistency-check.ps1` reports counts/shapes/hashes
  for MountedDevices blobs/aliases, STORAGE\Volume friendly names,
  service Enums, MountPoints2, DeviceClasses and ContainerIDs (no raw values)
  with explicit residual INFO lines; `OemCfgLoader stats` adds the new
  counters. Host contract/vector/unit tests added (including driver ASAN/UBSAN
  vectors; CfgCtl selftest helpers). Real-hardware E2E remains pending because
  LAPTOP has not been re-baselined/reimaged.

- [x] **EAC/HWID supplemental surfaces + plausibility (2026 research)**: DeviceMap
  `HARDWARE\DEVICEMAP\Scsi\Scsi Port N\Scsi Bus N\Target Id N\
  Logical Unit Id N` `Identifier`/`SerialNumber` values are derived with the
  shared model/serial/path rules (journaled, restored, replayed by scrub-net;
  LUN topology key names preserved); EAC's
  `HARDWARE\DESCRIPTION\System\CentralProcessor\0` scan is covered by the
  existing CPU registry cache layer (CPUID remains hardware). Plausibility
  hardening: blank/zero/NUL-only disk serial fields now receive deterministic
  printable non-blank, non-all-same/non-`000...` space-padded tokens (NVMe SN
  20B, ATA/VPD serials, SCSI serial), blank/zero model fields select a real
  catalog model coherent with capacity class where disclosed (NVMe MN 40B
  space-padded, ATA/SCSI fixed fields), firmware remains an 8-char/4-char
  canonical token, derived GPT DiskGUID/partition GUIDs are non-zero/distinct
  with primary/backup header+array CRCs valid. BCD/GPT/MBR/volume identities:
  GPT/MBR raw/layout/signature/partition GUIDs/CRCs, volume serials (VBR +
  backup), MountedDevices volume aliases/volume-GUID copies and volume
  service/DeviceClasses/MountPoints2 copies are covered; the BCD store itself
  is boot-critical and is not raw-edited (its device elements reference the
  derived volume identities; BCD object GUIDs are boot configuration IDs, not
  hardware IDs) and `consistency-check.ps1` reports BCD availability/volume
  reference counts only. Disk LUN/partition numbers and MBR partition-table
  geometry are preserved (topology/boot stability) while their identity
  strings/signatures are derived. Residual: BCD raw hive rewrite would require
  offline NTFS/BCD-store editing with boot-recovery risk; EAC/ACE also collect
  disk model/serial/firmware/GUID/MBR/GPT hashes built from these covered
  surfaces.

**Genuinely kernel/bus/firmware/server-only or unsafe-to-change residuals:**
- Live `PNPDeviceID` and `Enum\*\<dev>\<instance>` key paths are kernel
  Plug-and-Play device instance IDs; renaming registry keys breaks live
  binding and PnP recreates the original path at reboot (port/miniport/bus
  filter needed). Value surfaces are covered; key path is not.
- `Win32_DiskDrive.PNPDeviceID` / `Get-Disk`/`Get-PhysicalDisk` PNP paths and
  USB bus-enumerated serial instance IDs derive from hardware descriptors via
  USBSTOR/USB stack; only copies/value surfaces are scrub-able in user mode.
- MountedDevices binary volume IDs must match on-disk GPT/MBR at early boot
  before the manual Phase 2 runtime filter; changing them requires a
  boot-start block filter or coordinated pre-boot on-disk GPT/MBR rewrite with
  full crash-safe backup/restore (not implemented; boot safety priority).
- Live NDIS permanent MAC / Bluetooth BD_ADDR, raw block device IOCTL/SCSI/ATA
  identity without the loaded x64 filter (all raw disk identity on ARM64),
  disk firmware/health/SMART vendor logs, controller PCI config space, disk
  encryption/Opal, Storage Spaces/RAID provider internal servers/daemon caches
  beyond the filter/spaceport reply, and server/license-side identities are
  outside user-mode registry reach.
- Host tests/contracts updated for `5.0.1` (including
  `tests/test_footprint_contract.py` and UEFI/driver seed-token vectors);
  artifacts and hashes are in `runs/release-5.0.1/SHA256SUMS.txt` (not pushed).
  Full V5 hardware E2E remains pending until the laptop is re-baselined/
  reimaged.

**Supplemental detection-research hardening (2026):** anti-cheat telemetry
flags ETW-visible registry write/delete bursts (SMBIOS/ACPI/network/Bluetooth/
class paths), unknown filter devices on Tcp/Nsi/NetIo, driver-load telemetry,
failed cleanup attempts, inconsistent PiDDBCacheTable/MmUnloadedDrivers/
MmLastUnloadedDriver/pool-tag traces, and vulnerable-driver (`AsIO3`/`iqvw64e`)
CI/blocklist/process-driver telemetry. V5.0.1 responds with:
- 4 ms pacing around CfgCtl registry writes/deletes plus netcfg/edid scrub
  writes to soften burst shape (telemetry still observes the writes).
- filter patch-context pool tag derived from the active seed (removes fixed
  constant tag) and loader best-effort `MmLastUnloadedDriver` clear when the
  kernel exports it, with truthful `trace_last_unloaded` result; existing
  PiDDBCacheTable/CI hash/MmUnloadedDrivers/WdFilter cleanup statuses remain
  honest (`cleaned`/`not_found`/`failed`/`skipped`).
- footprint/consistency audits verify no unknown network filter bindings on
  network class `UpperFilters`/`LowerFilters` or `Nsi`/`NetIo` parameters (this
  runtime never attaches a network filter; only storage/spaceport devices).
- deep-clean additionally removes Steam local `logs`, `appcache/httpcache`,
  `htmlcache` and `config/loginusers.vdf` (local account/SteamID cache; user
  saves preserved), `MuiCache`/`FeatureUsage` MRU, LogonUI last-user hints and
  DeviceMetadataCache entries.
- Honest limits: this does not hide registry ETW, kernel driver-load telemetry,
  vulnerable-driver CI/blocklist/process-driver telemetry, or mapped filter
  devices from kernel anti-cheat; no ETW patch/tamper, no Defender RTP/IOAV/
  tamper disable, no C2/license server and no VMProtect-style evasion is used.
  Failed trace cleanups or a monitored `iqvw64e` load remain detectable by
  design and are reported rather than concealed.

**Footprint residuals (documented):** the `s2:` token is machine-local
obfuscation, not a cryptographic secret — a privileged admin/EDR can still
recover the active seed from process memory during apply/load (stdin avoids
argv exposure but not same-user memory inspection) or reverse the static key
in the binaries; DPAPI seed backup is bound to the current Windows user;
acquiring a seed remains admin-level and the active spoof requires the journal
to restore. The neutral ESP path `\EFI\System\fwcfg.efi` / `fwcfg.dat`
remains visible in NVRAM/bcdedit and the ESP (an unsigned UEFI boot
application must live on the ESP; cryptographic attestation of the loader is
out of scope with Secure Boot OFF). Existing Windows/EDR telemetry from before
install, hardware-backed identities (TPM, ACPI/MSDM, CPUID, SPD SMBus, NDIS
PermanentAddress, live GPU/DXGI/NVAPI/NVML, firmware raw SMBIOS until reboot),
the mapped kernel filter until reboot, and task/action paths visible to admins
in Task Scheduler remain residuals. No fresh kernel driver image or service is
left on disk; the loader's embedded payload is still a BYOVD requirement.
Steam account/SteamID identity is server-side and cannot be changed; deep-clean
only removes local Steam logs/config login-users caches. The Windows user
profile folder name/SID and `C:\Users` path cannot be safely renamed; LogonUI
last-user hints and MRU/Recent are cleaned best-effort. Kernel anti-cheat can
still observe ETW registry operations, driver loads/vulnerable-driver telemetry,
loaded filter devices, and any failed trace-cleanup attempt even with pacing
and cleanup. `MmUnloadedDrivers`/`MmLastUnloadedDriver` cleanup is
best-effort/build-dependent (only cleared when the expected export/pattern is
present); pool tags/headers and driver-load list entries can still be
correlated by a kernel monitor.

## V5.0 identity realism, activation and cross-layer coherence (5.0.0)

V5.0.0 is the post-4.5.27 release line. The build/verify scripts default to
version `5.0.0`; no code logic changed for the version/docs update itself.
Host-side contract/vector suites pass (`PYTHONPATH=src python3 -m pytest -q`),
CfgCtl x64 MSVC selftest reports `315` checks PASS (VM), disk-serial prefix
vectors pass normal + ASAN/UBSAN, and UEFI/SMBIOS vectors pass. Full real-hardware
V5 E2E validation is **pending/not done**: the LAPTOP state was changed by the
Sync run (hostname, `MachineGuid`, C:/D:/E: volume serials, plus `AsIO3.sys` /
`Asusgio3` service) and must be re-baselined or reimaged before full V5
hardware runs; V4.5.27 remains the last real-laptop validated release. Only the
V5 restore-path hotfix was exercised on LAPTOP (apply before reboot, then
restore; reboot verification pending). V5.0.0
Windows x64/arm64 builds and `verify-reproducible-build.ps1` double-builds
completed with `reproducible=True` for both architectures; local package hashes
are recorded in `runs/release-5.0.0/SHA256SUMS.txt` (not pushed).

- [x] **GPU UUID cache layer**: CfgCtl derives reachable registry/cache GPU
  UUID copies from the seed with versioned `hwidlab/gpu-uuid/v1/` domain
  (RFC4122 v4 shape): display `Enum\PCI` display-class instances and their
  `Device Parameters` subkeys, display class keys, `Control\Video\{GUID}\0000`
  adapter keys, and NVIDIA vendor global caches (`ClientUUID`,
  `PersistenceIdentifier`, `ChipsetMatchID`; native + WOW6432Node Global and
  CoProcManager). Covers `GPU-<uuid>` tokens, `UserModeDriverGUID`, canonical
  UUID/GUID values (braces/case preserved), string/multi-string/binary-UTF16
  encodings; protected binding names (`ContainerID`, `ParentIdPrefix`,
  `ClassGUID`, `Driver`, `Service`, `NetCfgInstanceId`) are skipped. Values are
  journaled/restored exactly and `scrub-net` replays idempotently from
  journaled originals. `consistency-check.ps1` reports copies/counts/hashes and
  shape/derived-v4 booleans only (no raw UUIDs); `derived_v4` is reported as INFO only (never false-FAIL in
  ORIGINAL, `--skip-gpu`, or unwritable/read-only GPU keys).
  Residual: live GPU UUID queried from the graphics kernel driver / DXGI /
  NVAPI / NVML remains hardware/vendor-driver backed.
- [x] **Permanent MAC registry copies, status, NDIS evidence and reapply**:
  `netcfg.ps1` scrubs original-MAC copies (string/bare/dash/colon/embedded
  text or 6-byte binary) across class/Ndi, `Control\Network`, Tcpip/Tcpip6
  Interface keys, Enum device key, driver service key and NetworkCards, with
  write-ahead journaling and exact revert; new `reapply` mode replays
  NetworkAddress/NDI/registry copies at boot without adapter restart and
  journals newly discovered copies before mutation. GUIDs are compared with
  brace/case normalization (`Normalize-NetGuid`). Status/consistency/JSON
  report honest NDIS evidence (`Get-NetAdapter`/`MSFT_NetAdapter.PermanentAddress`
  and `MIB_IF_ROW2.PermanentPhysicalAddress` via `GetIfTable2`) and
  `permanent_matches_spoof`/`permanent_residual` booleans; no bogus
  `PermanentAddress` keyword is written. Bluetooth PAN and virtual adapters
  (Wi-Fi Direct/VWIFIMP, WAN Miniport, virtual/ROOT classes) attempt the
  class-key NetworkAddress keyword and copy scrub when reachable, otherwise
  report `skipped_unsupported=True` without failing apply; `vwifimp`/`wanarp`
  services are intentionally left untouched (no stop/restart/service-state
  mutation). Shared-prefix Wi-Fi/Bluetooth PAN sibling adapters keep a coherent
  derived 5-byte prefix and preserve their original last-byte delta (LAA/global
  class rules honored; ordinary Ethernet derivation unchanged). Residual in
  user mode: live NDIS cached `PermanentAddress` (`Get-NetAdapter`,
  `MSFT_NetAdapter`, `MIB_IF_ROW2`) and OS-visible Bluetooth radio BD_ADDR
  remain hardware/firmware backed until the V5 live network runtime helper
  (`OemCfgNet.h`) is loaded in Phase 2; firmware/controller BD_ADDR and PCI/USB
  config space remain hardware-only.
- [x] **128-bit default seed**: `new-identity` without `-Seed` generates 16
  random bytes (128-bit) -> `master-` + 32 hex chars = 39 printable ASCII
  characters, inside the strict 1-63 printable-ASCII seed contract; custom
  `-Seed` values (1-63 printable ASCII) remain accepted unchanged. Residual:
  the seed/config is stored in plaintext on the ESP (`config.txt`) and in the
  registry seed value.
- [x] **Activation/licensing registry cache layer**: CfgCtl plans and journals
  `DigitalProductId` v2 (50-byte ProductId copy) and v3 (164-byte ProductId
  aligned to the shared `CurrentVersion\ProductId` source, HardwareIdStatic/
  Dynamic, static/dynamic BIOS/volume/RAM/video checksum fields, CRC32),
  `DigitalProductId4` (1272-byte AdvancedPid, ActivationId GUID copy, Hash256
  with cd-key hash preserved), under CurrentVersion + WOW6432Node and
  DefaultProductKey2 keys. Content-keyed shared domains keep DPID4 ActivationId
  and SPP ActivationID coherent, and DPID3 hardware IDs and SPP HardwareID/
  HardwareHash coherent. `SoftwareProtectionPlatform` live identifier values
  (HardwareHash/HardwareID/ActivationID/InstallationID) are default-safe
  skipped and only planned with explicit `--spp-identifiers` opt-in
  (`--skip-spp` forces skip); the scrub guard only writes when the current
  value is the untouched original (never clobbers a refreshed SPP value).
  `MSLicensing\HardwareID\ClientHWID` is derived format-preservingly with its
  first 4 bytes kept. All changes are journaled/restored and `scrub-net`
  replays idempotently. Residual/untouched: `CDKeyBytes`,
  `BackupProductKeyDefault`, SPP `tokens.dat`/token store, live WMI licensing
  activation state and installed product-key bytes are intentionally not
  modified (activation/re-key risk).
- [x] **SMBIOS UUID<->Ethernet MAC coherence, serial relation and live cache**:
  UEFI loader and CfgCtl mirror the same derivation: SMBIOS Type 1 UUID keeps
  the existing `hwidlab/smbios/v1/system-uuid` hash for its first 10 standard
  bytes (RFC4122 v4/variant bits) and derives the last 6 bytes with the same
  Ethernet/global netcfg v2 MAC derivation from the original UUID suffix
  (documented curated fallback for invalid/LAA suffixes); Wi-Fi LAA suffix
  matches differ by the LAA bit (edge residual). BIOS (`Win32_BIOS.SerialNumber`)
  and system serial (`CSProduct.IdentifyingNumber`, Type 1 `0x07`) share the
  content-keyed `system-serial` domain so equal originals remain equal.
  CfgCtl also patches the live `mssmbios\Data\SMBiosData` cache immediately
  (same fields/format), journals the exact original blob, restores it
  byte-for-byte, and `scrub-net`/`scrub-oem` replay derived-vs-original safely;
  registry cache is the single validated source (raw/cache mismatch prefers the cache instead of split-brain; firmware raw table remains original
  until UEFI reboot; Type 127 trailing padding trimmed to UEFI shape). Cached UUID registry copies are derived from the original
  UUID suffix and stale HardwareConfig UUID keys are removed. Consistency
  reports `smbios.cache_alignment`, cache/raw header validity, cache-vs-raw
  UUID/serial equality and hashes only (no raw blobs), plus GPU
  `derived_v4` active-only reporting. Residual: firmware raw table stays
  original until reboot, ACPI/MSDM/SLIC rewritten per-boot in the V5.0.1
  firmware/UEFI layer, SystemUUID NVRAM synchronized with obfuscated backup/
  restore (read-only firmware variable and persistent NVRAM caveats documented),
  non-primary structure caches and Wi-Fi LAA suffix edge as documented.
- [x] **Disk serial manufacturer-prefix realism**: the disk filter preserves a
  bounded leading manufacturer prefix in derived serials (generic serials keep
  at most 6 leading alnum chars, e.g. `JR1000...`; Windows NVMe OUI-style
  4x4 hex group serials keep the first two groups = 8 alnum, e.g.
  `0025_38B9_`), derives the tail with the shared format-preserving pattern
  mapping (entropy cap: preserve <= half the alnum chars and 0 when alnum < 8;
  minimum derivation at least half, short strings still changed), keeps
  punctuation/case/digit classes and keeps all-hex serials hex-shaped;
  empty/all-same/placeholder text preserves 0 alnum and punctuation-only input
  stays stable. Same derivation across all storage surfaces; test vectors plus
  ASAN/UBSAN pass.
- [x] **Security baseline no-op minimization and exact restore tracking**:
  installer and `kaspoof` save original security values once and merge missing
  entries without overwriting; HVCI/VBS values are cleared when explicit value is enabled or effective state is
  enabled/unknown (Win32_DeviceGuard); baseline restores exact values/keys, vulnerable
  driver blocklist is set to 0 only when not already 0 (`action=noop`/`set`),
  Defender exclusions are added only when missing and baseline tracks
  `preexisted` and `added` per path; restore removes only exclusions kaspoof
  added, restores/removes exact registry values (including key-existed state)
  and deletes the baseline only after restore succeeds; uninstall keeps the
  baseline if restore is incomplete. No Defender real-time/IOAV/behavior/
  tamper-protection changes (`Set-MpPreference`/TamperProtection absent).
- [x] **V5 review hardening**: consistency reports Bluetooth/virtual adapters
  that ignore `NetworkAddress` and non-v4/unwritable GPU UUIDs as INFO residual
  instead of false-FAIL; DPID3 ProductId check is active-journal/non-empty only;
  netcfg revert resolves renamed adapters by journal GUID; sibling MAC plan
  skips `Not Present` ghost adapters; descriptor serial uses the same 256-byte
  trim/derive path and zero-fills trailing bytes; SMBIOS source is the validated
  registry cache (raw/cache mismatch no longer split-brain) and Type 127
  trailing padding is trimmed to the UEFI table shape; HVCI/VBS effective state
  is checked via Win32_DeviceGuard when explicit values are absent.
- [x] **V5.0.0 restore hotfix (LAPTOP restore path validated)**: restore
  recreates Windows' self-healing `HKLM\SYSTEM\HardwareConfig\Current` when
  deep-clean removed it after apply (`IsRestoreSelfHealingKey`); deep-clean
  skips deleting `Current`/`LastConfig` while `cfg-journal.dat` is active;
  restore native calls use `EAP=Continue` and a non-zero `cfgctl restore` rc
  is reported with the journal kept. LAPTOP restore undid 170 journal records,
  removed the journal/task/netcfg-journal/service, recreated `Current`, and
  staged ESP `mode=probe` no seed; reboot verification remains pending.
- [ ] **Real-hardware validation (pending/not done)**: LAPTOP must be
  re-baselined or reimaged because the Sync run changed hostname, MachineGuid,
  C:/D:/E: volume serials, and left `AsIO3.sys`/`Asusgio3`; no V5 hardware E2E
  was performed. V5.0.0 x64/arm64 builds and reproducibility checks completed
  (`reproducible=True` both); artifacts/hashes in `runs/release-5.0.0/`.
- [ ] **Cross-layer coherence gaps/residuals**: live kernel NDIS PermanentAddress
  and Bluetooth radio MAC, firmware raw SMBIOS/ACPI/MSDM, live GPU
  driver/DXGI/NVAPI/NVML UUIDs, live activation/SPP WMI state and product-key
  bytes, and the temporary two-phase window (user-mode SMBIOS cache only until
  UEFI reboot; disk filter manual load after reboot) remain documented
  residuals; no cross-layer claim beyond what each layer writes/journaled.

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
- [x] `Get-PhysicalDisk.UniqueId` sync (4.5.1 validated on real x64 LAPTOP;
  v4.5.27 validation fix): cached identifier comes from Storage Spaces
  `spaceport.sys` (`IOCTL_SPACEPORT_GET_DRIVE_INFO` 0xE70408 / `GET_DRIVES`
  0xE70404). The filter attaches above `\Device\spaceport`, applies the same
  `"uid-id"` canonical bytes derivation (top-nibble preserved) as
  `StorageDeviceUniqueIdProperty`, parses the drive-info identifier table
  header at `+0xA58` (NumberOfIdentifiers/Size/ListOffset) and derives binary
  `STORAGE_IDENTIFIER` payloads (e.g. SATA/RAID 8-byte NAA; NVMe printable
  `eui.`/`naa.`/bare tokens and UTF-16 copies still derived by printable
  passes), with the legacy fixed `+0xCAA` raw NAA fallback retained for
  synthetic/older records; `load-driver` refreshes the provider cache and
  restarts `smphost` on mismatch. LAPTOP validation (combined 4.5.27):
  `storage_cache=refreshed physicaldisk_uniqueid=synced`, both disks match
  (`Get-Disk.UniqueId == Get-PhysicalDisk.UniqueId` 2/2), active consistency
  113/0, `OemCfgLoader stats` `spaceport_attached=1 spaceport_patched=6`.
  Residuals: non-NAA/EUI provider formats, or hosts where `\Device\spaceport`
  is unavailable/denied.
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
- [x] Raw GPT/MBR read patching (4.5.0; backup/full-array/MBR-only extended and
  validated in 4.5.5): filter intercepts `IRP_MJ_READ` completions; validated
  primary/backup GPT headers and full entry arrays in the same buffer, MBR
  signature, and both GPT CRCs. LAPTOP validation on both disks: primary and
  backup DiskGUID/partition GUIDs match Get-Disk/Get-Partition, CRCs valid,
  MBR-only sector 0 matches, partial entry-array-only read remains original.
  Residual: partial/entry-array-only reads, buffered (non-MDL) or chained-MDL
  reads are left unchanged.
- [x] Disk PnP `Enum\SCSI` value surfaces (4.5.2 validated on LAPTOP):
  CfgCtl `diskpnp` derives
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
  (`Get-PhysicalDisk.UniqueId`, disk/network/GPU/monitor `PNPDeviceID` and PnP
  instance paths, permanent NIC MAC, hardware TPM EK/TPM2, ACPI/MSDM tables,
  CPUID/hardware CPU specs, direct RAM SPD SMBus, GPU NVAPI/NVML/PCI config,
  partial/buffered raw disk reads), two-phase window, and environment
  footprint.
  `Get-PhysicalDisk.UniqueId` update (v4.5.1): provider caches it in
  `smphost`/`WmiPrvSE` from the spaceport cached drive record rather than a
  live disk IOCTL; the filter patches `IOCTL_SPACEPORT_GET_DRIVE_INFO` /
  `GET_DRIVES` replies and `load-driver` refreshes the provider cache
  (validated on LAPTOP; non-NAA/EUI provider formats remain residual).

## V4.5 identity surface expansion (4.5.1–4.5.27)

Each point was implemented on an isolated branch/worktree as `4.5.N` against
the `4.5.0` baseline and then merged in order into the combined `4.5.17`
release; `4.5.18` is the Chassis serial follow-up and `4.5.19` the TPM
follow-up on top of that. Host-side vector/selftest coverage is present where
applicable; the combined Windows x64/arm64 builds and
`verify-reproducible-build.ps1` double-build checks pass for 4.5.17 and 4.5.19
(4.5.19 x64/arm64 `reproducible=True`, cfgctl selftest 158 checks), and the
combined 4.5.17 package was validated on real x64 LAPTOP hardware (ORIGINAL
verify 100/0 → apply → reboot → load-driver → SPOOF ACTIVE
verify/consistency 94/0 → restore → reboot → ORIGINAL verify 100/0; see
`docs/release-steps.md` for per-surface results and residual/absent fields).
The combined 4.5.27 package (4.5.24–4.5.27) was validated on x64 LAPTOP with
TPM off and manual two-phase: ORIGINAL 109/0 → apply → reboot → manual
`load-driver` (`spaceport_patched=6`, storage cache synced) → SPOOF ACTIVE
verify/consistency 113/0 with distinct per-disk 8-char firmware, matching
`Get-Disk`/`Get-PhysicalDisk` UniqueId 2/2, wireless LAA/Ethernet global
adapter MACs, SMBIOS cached-field 36 PASS/0 FAIL and GPU/monitor checks PASS →
restore → reboot → ORIGINAL 109/0. 4.5.27 validation also added the WiFi LAA
class split (Native 802.11 ignores global NetworkAddress) and spaceport
identifier-table parsing; details in `docs/release-steps.md` and
`lab/driver/byovd/README.md`.
The combined 4.5.19 package was validated on x64 LAPTOP with TPM enabled
(active/restored verify+consistency 98/0 and 100/0, chassis serial placeholder
derived, boot-time EK cache re-scrub, restore returns original TPM caches) and
with TPM disabled in firmware (active `tpm.off=True`, layer active, caches 0/
EKPub absent, 98/0; restore originals and ORIGINAL 100/0). 4.5.21/4.5.22 were
validated in the same combined cycle (see below).

- [x] **4.5.1 — `Get-PhysicalDisk.UniqueId`**: filter attaches above
  `\Device\spaceport` and patches `IOCTL_SPACEPORT_GET_DRIVE_INFO` (0xE70408) /
  `GET_DRIVES` (0xE70404) replies: printable `eui.`/`naa.`/bare UniqueId runs
  use the same `"uid"` transform as `StorageDeviceUniqueIdProperty` (so
  `Get-Disk.UniqueId` and `Get-PhysicalDisk.UniqueId` match), and the raw NAA
  identifier field in the drive record (offset `+0xAA`, 8 bytes for NAA type
  2/5, 16 for type 6) uses the `"uid-id"` derivation when no printable token is
  present; `load-driver` refreshes the provider cache twice and restarts
  `smphost` on mismatch. Validated on LAPTOP: `storage_cache=refreshed
  physicaldisk_uniqueid=synced`, both disks match, `verify 94/0`,
  `OemCfgLoader stats` `spaceport_attached=1 spaceport_patched=5`. Residuals:
  non-NAA/EUI provider formats and hosts where the spaceport device is
  absent/denied.
- [x] **4.5.2 — Disk PnP `Enum\SCSI` value surfaces**: CfgCtl `diskpnp`
  derives `FriendlyName`, `DeviceDesc`, `HardwareID`, `CompatibleIDs`, `Mfg`
  and model-bearing disk class strings from the mirror model token/canonical
  revision; `REG_MULTI_SZ` journaled/restored; generic `SCSI\GenDisk`/
  `GenDisk`/`SCSI\Disk` preserved. Residual: kernel-enumerated
  `PNPDeviceID`/`Enum\SCSI` instance key path and
  `Services\disk|partmgr|EhStorClass\Enum` cannot be renamed safely in user
  mode (breaks live disk/PnP binding; needs port/miniport stack).
- [x] **4.5.3 — NTFS backup boot sector**: CfgCtl parses/bounds NTFS BPB
  geometry, patches the volume serial at 0x48 in the primary VBR and the backup
  boot sector in the final partition sector at `totalSectors * bytesPerSector`
  (on 512e/4Kn disks the backup sector is outside the mounted volume's exposed
  length, so reads/writes use aligned 4096-byte blocks with
  `FSCTL_ALLOW_EXTENDED_DASD_IO`), verifies the full block writes, and
  journals/restores both (`volume-backup`; old `volume`-only journals still
  restore the primary). Validated on LAPTOP: C/D/E primary+backup serials
  changed, matched, and restored. Residuals: BitLocker must be unlocked;
  geometry change between apply and restore fails safely with journal kept;
  pre-4.5.3 journals only restore the primary VBR.
- [x] **4.5.4 — MountedDevices volume-GUID aliases**: fixed GPT/MBR
  `\??\Volume{GUID}` value names renamed to seed-derived GUIDs (GPT uses the
  filter's `disk-part` derivation, MBR a `volume-guid` domain), journaled as
  ordinary `reg` records; `\DosDevices\*` letters and binary `DMIO:ID:` data
  untouched so boot-time mount matching works; new aliases visible after
  reboot. Windows 11 24H2/26H2 UTF-16LE device-interface-path data aliases are
  also recognized (name renamed with a `volume-guid` domain, data unchanged;
  validated on LAPTOP: volume alias name/data digest changed and restore
  returned the original alias). Residual: original partition/signature bytes
  remain in MountedDevices data, `Enum\STORAGE\Volume`, DeviceClasses/volsnap/
  service Enum PnP paths and per-user `MountPoints2` keep original volume GUIDs.
- [x] **4.5.5 — Raw GPT/MBR read extension**: raw disk reads now also patch a
  validated backup GPT header (`MyLBA != 1`, `AlternateLBA = 1`, valid header
  CRC/sector-size relation) and full primary/backup entry arrays in the same
  buffer as their header (partition GUIDs + both GPT CRCs), plus a validated
  MBR-only sector-0 disk signature. Validated on LAPTOP both disks: primary
  GPT DiskGUID/entries matched Get-Disk/Get-Partition, primary+backup header
  and entry-array CRCs valid, backup GPT DiskGUID/entries matched, MBR-only
  read matched sector 0, partial entry-array-only read remained original.
  Residual: partial/entry-array-only reads, buffered (non-MDL) or chained-MDL
  reads are left unchanged to preserve GPT CRC consistency.
- [x] **4.5.6 — Storage controllers / extra storage properties**: filter derives
  storage adapter serial (wide ASCII), ASCII FRU IDs, NVMe namespace NGUID/
  EUI64 (`CNS=0`), `StorageAdapterProtocolSpecificPropertyEx` and
  `StorageDeviceProtocolSpecificPropertyEx`; CfgCtl adds a journaled
  `storagectrl` layer scrubbing identifier-named `REG_SZ` values on storage
  controller (`SCSIAdapter`/`HDC`) class/Enum keys only. Residual: controller
  PCI VEN/DEV/SUBSYS/REV IDs, PnP instance paths, `HardwareID`/`CompatibleIDs`
  and driver `Enum` caches stay hardware/boot-enumerated; non-ASCII adapter
  serials, binary/checksummed FRUs, topology/health properties and direct
  controller-handle queries stay original.
- [x] **4.5.7 — Permanent NIC MAC mitigation/reporting**: `netcfg` scrubs and
  journals exact original-MAC copies (text/binary formats) in adapter
  class/Ndi tree, Enum device key, `Control\Network`, Tcpip/Tcpip6 interface
  keys and `NetworkCards`; `kaspoof` status/verify/consistency report
  `permanent_differs` / `permanent_mac_residual=N` without printing the MAC.
  Residual: `Get-NetAdapter.PermanentAddress` / `MSFT_NetAdapterHardwareInfo`
  still return the NDIS miniport cached hardware MAC; changing it needs a
  signed NDIS miniport/filter driver or WMI provider.
- [x] **4.5.8 — NIC/Wi-Fi/Bluetooth/USB network-class scrub**: CfgCtl `nicpnp`
  derives network-class (`{4d36e972-...}`) `DriverDesc`/`ProviderName`/
  `ComponentId`/`MatchingDeviceId`, matching net Enum instances
  (`DeviceDesc`/`FriendlyName`/`Mfg`/`HardwareID`/`CompatibleIDs` on
  PCI/USB/BTH/BTHENUM/BTHLE/ACPI buses) and legacy `NetworkCards\*\Description`;
  binding values (`NetCfgInstanceId`, `Linkage`/`Service`/`Driver`,
  `PnpInstanceID`, `ContainerID`) and instance keys untouched; journaled and
  re-applied by `scrub-net`. Residual: NIC `PNPDeviceID`/Enum key paths, PCI/USB
  config-space IDs, standalone USB/Bluetooth PnP IDs/serials and Bluetooth
  radio `BD_ADDR` remain kernel/bus-enumerated.
- [x] **4.5.9 — MAC/serial copies/history + targeted deep-clean**: apply
  journals adapter `Ndi\Params\NetworkAddress\default` sync and scrubs
  per-interface `Dhcpv6DUID`; `scrub-net` rebuilds stale/new NetworkList
  signature `DefaultGatewayMac` (direct ARP for active gateway) and `DnsSuffix`;
  `deep-clean` adds targeted SetupAPI logs, best-effort protected
  `Setup\Upgrade\PnP` values/children, TeamViewer `LastMACUsed` and
  `scrub-net`; full event-log wipe is opt-in via `-PurgeEventLogs` only.
  Residual: disk/network PnP instance paths and HardwareID/DeviceDesc copies in
  `Enum\SCSI`/`Services`/`DeviceClasses`/`DeviceContainers`/`SWD\*`,
  ACL-protected `Setup\Upgrade\PnP`, user MRU/jumplists, WMI repository
  caches, permanent MAC and hardware TPM/GPU/CPUID/SPD.
- [x] **4.5.10 — GPU PCI registry decoy identity**: CfgCtl derives
  deterministic format-valid `VEN_/DEV_/SUBSYS_/REV_` values per display device
  and rewrites `Enum\PCI\*` `HardwareID`/`CompatibleIDs` and display-class
  `MatchingDeviceId` (journaled), alongside existing DeviceDesc/Mfg/class
  alignment. Residual: kernel/PnP `PNPDeviceID`/`Enum\PCI` key path and PCI
  config space remain hardware; PnP may refresh values on re-enumeration;
  derived decoy IDs do not match INF strings/real GPU; VBIOS/driver
  version/date/GPU UUID/board serial remain original.
- [x] **4.5.11 — GPU VBIOS registry values**: CfgCtl derives display-class
  `HardwareInformation.BiosString`, `VideoBiosVersion`, `VideoBiosDate` and the
  volatile `HARDWARE\DESCRIPTION\System` cache with a format-preserving
  version/date transform; journaled/restored, and boot task `OemCfgNetScrub`
  re-derives volatile values. Residual: direct NVAPI/NVML/NV-SMI
  VBIOS/UUID/board-serial queries, PCI config space,
  `Win32_VideoController.PNPDeviceID` and driver version/date remain
  hardware/vendor-driver backed.
- [x] **4.5.12 — Monitor `Enum\DISPLAY` registry scrub**: `edid-override.ps1`
  derives monitor hardware ID from derived EDID block 0 and rewrites matching
  string values in active `Enum\DISPLAY` instance/model/Device Parameters and
  monitor class keys (`HardwareID`/`CompatibleIDs`/`DeviceDesc`/`Mfg`/
  `FriendlyName`/`DriverDesc`/`MatchingDeviceId`), journaled in journal v2
  (`pnp` section; v1 readable) and restored by `revert`; stale orphan
  `Enum\DISPLAY` model/instance keys snapshotted/deleted when the
  present-monitor list is available. `Read-RegTree` skips ACL-protected child
  keys (`Properties`) instead of aborting; `-Action reapply` re-scrubs PnP
  values after boot and is executed by the `OemCfgNetScrub` task (validated on
  LAPTOP: HardwareID matched derived EDID automatically after reboot). Residual:
  live kernel `PNPDeviceID` and active `Enum\DISPLAY\<hwid>\<instance>` key
  path remain EDID/hardware keyed; orphan deletion may fail on ACL-protected
  children (`orphan_delete_failed=1`), and PnP re-enumeration may still rewrite
  values before the next task tick.
- [x] **4.5.13 — TPM EK registry caches**: CfgCtl removes cached leaf EK
  certificates (`Endorsement\EKCertStore` / `EKCertStoreECC` `Certificates\*`)
  and cached `EKPub` under
  `SYSTEM\CurrentControlSet\Services\TPM\WMI\Endorsement` via journaled
  keytree/value records (restorable; `--skip-tpm` available), without issuing
  TPM commands. Validated on LAPTOP: EK leaf cert caches scrubbed (count 1→0)
  and restored; `EKPub` cache was repopulated by Windows after reboot (still
  present after boot). Residual: hardware EK/EKPub/EK cert remain readable via
  TPM/`Get-TpmEndorsementKeyInfo`, OS may repopulate cache values, TPM NV EK
  cert, AIK/SRK, owner/endorsement auth, measured boot/PCR logs and root/
  intermediate stores untouched/hardware-backed.
- [x] **4.5.14 — SMBIOS/OEM tables/IDs + cached OEM/UUID scrub**: UEFI loader
  fixes Type 3 layout offsets (0x06 version, 0x07 serial, 0x08 asset, 0x0E OEM), derives Type 2/3 asset tags, Type 4
  processor serial/asset/part, Type 22 battery serial and Type 11 OEM strings
  only where known serial/UUID tokens occur; CfgCtl aligns cached
  `SystemInformation`/`HardwareConfig\Current`/`HARDWARE\DESCRIPTION\System\BIOS`
  OEM fields with live SMBIOS, journaled-deletes CHID caches and Secure Boot
  servicing `OEMModelSKU`/`OEMModelSystemFamily`, removes stale HardwareConfig
  UUID keys and refreshes `mssmbios\Data\SMBiosData` copy via
  `scrub-net`/`scrub-oem`; consistency-check compares Type 2/3 vs WMI and
  reports ACPI/MSDM presence (hashes/lengths only). Residual: ACPI tables
  themselves (`MSDM` key, DSDT/SSDT, FADT/xSDT OEM IDs) and ACPI PnP `ACPI\...`
  IDs are not modified at runtime (boot-critical to replace XSDT/RSDP).
- [x] **4.5.15 — CPU registry/WMI cosmetic caches**: CfgCtl derives
  `ProcessorNameString` under
  `HARDWARE\DESCRIPTION\System\CentralProcessor\<N>` from a seed-selected
  real-CPU catalog preserving vendor/tier and clock suffix, and derives
  `Update Revision` / `Previous Update Revision` microcode cache blobs when
  present (journaled/restored); `scrub-net` re-applies volatile HARDWARE-hive
  values after boot; consistency-check reports
  `INFO cpu.name_cache_matches_wmi`. Validated on LAPTOP: ProcessorNameString
  and Update/Previous Update Revision caches changed, were restored, and
  `Win32_Processor.Name` followed the derived cache on this build. Residual:
  direct CPUID, `Win32_Processor.ProcessorId`, vendor/family/model/stepping,
  cores/threads/clock/cache, actual microcode revision, `PROCESSOR_*`
  environment and SMBIOS Type 4 stay hardware; some WMI views may read CPUID
  directly.
- [x] **4.5.16 — RAM SPD / SMBIOS Type 17**: UEFI loader derives every populated
  DIMM identity field — manufacturer, serial, asset tag, part number, firmware
  version and module/controller JEDEC IDs — using per-DIMM index and
  format-preserving domains (`memory-manufacturer:<n>`, `memory-serial:<n>`,
  `memory-asset:<n>`, `memory-part:<n>`, `memory-firmware:<n>`,
  `memory-mfg-id:<n>`, `memory-prod-id:<n>`, `memory-ctrl-*:<n>`); existing
  serial/part values/domains unchanged; empty slots (`Size==0`), placeholders,
  capacity/speed/voltage/technology and slot labels preserved. Validated on
  LAPTOP: populated DIMM manufacturer/serial/asset/part changed and restored
  (firmware/JEDEC fields absent on this unit; covered by host vectors). Residual:
  direct SPD EEPROM reads over SMBus/I2C (0x50–0x57) bypass SMBIOS and remain
  hardware-original (SPD write is unsafe/not done; filter sees no SMBus I/O).
- [x] **4.5.17 — SMBIOS/ACPI leftover UUID coverage + UEFI footprint**: UEFI
  loader derives Type 2 asset, Type 3 serial (0x07)/asset (0x08) and 4-byte
  OEM-defined field (0x0E, when set and structure len >= 0x12), plus Type
  1/3/17 fields above; verbose `report.txt` and
  raw-before/after dumps are opt-in (`report=1`/`raw=1`, off by default), stale
  diagnostics removed at boot and by `stage-uefi.ps1`, leaving only
  `oemcfg.efi` + `config.txt`; firmware boot entry uses generic description
  `Windows Boot Manager` (legacy `OEM Configuration Table Loader` entries
  migrated). Validated on LAPTOP: ESP held only `oemcfg.efi`+`config.txt` with
  `report=0`/`mode=patch` (probe on restore), no report/raw files, entry
  description `Windows Boot Manager`, unique path entry first in
  `{fwbootmgr}`; `stage-uefi.ps1` verifies bcdedit state before failing and
  tolerates firmware that rejects description updates. Residual: ESP path
  `\EFI\OemCfg\oemcfg.efi` remains visible in firmware NVRAM/`bcdedit /enum
  firmware` and `config.txt` holds mode/seed (unavoidable for unsigned UEFI
  app); ACPI tables (MSDM/SLIC/OEM/AML) are intentionally not rewritten.
- [x] **4.5.18 — SMBIOS Type 3 Chassis Serial placeholder fallback**: UEFI
  loader derives any non-empty Type 3 Serial Number at `0x07` under
  `chassis-serial`, including generic firmware placeholders such as
  `Chassis Serial Number` that Windows reports as
  `Win32_SystemEnclosure.SerialNumber`; empty/unset chassis serial stays
  unchanged and other placeholder surfaces (chassis asset, system/baseboard
  serials, memory, battery) keep the 4.5.17 placeholder-preserving policy. Type
  3 type byte/version offsets, asset tag and OEM zero/FF-unset/set behavior are
  preserved, and placeholder text is not added to Type 11 OEM-token scrubbing.
  CfgCtl mirrors the same helper and aligns cached `ChassisSerialNumber` copies
  in `SystemInformation`, `HardwareConfig\Current` and
  `HARDWARE\DESCRIPTION\System\BIOS` (including placeholder-origin caches);
  `consistency-check.ps1` compares cached chassis serial/asset values against
  WMI and `uefi-audit.ps1` continues to report Type 3 serial/asset/OEM hashes.
  Host-side vectors cover non-placeholder/placeholder/empty serials,
  repeated/seed-separated derivation, Type 3 offsets and OEM unset/set; CfgCtl
  selftest covers the helper vector. Validated on LAPTOP with the combined
  4.5.19 build (TPM on): WMI `Win32_SystemEnclosure.SerialNumber` changed from
  the `Chassis Serial Number` placeholder (len 21, non-placeholder), all four
  `smbios.chassis.*` consistency checks PASS, active verify/consistency 98/0,
  and restore returned the placeholder. Cached `ChassisSerialNumber` values
  were absent on this unit (0), so the cached-copy alignment path is covered by
  host vectors/selftest only on this hardware.
- [x] **4.5.19 — TPM EK cache re-scrub, TPM-off handling + attestation residual**:
  CfgCtl keeps the non-destructive TPM layer (removes cached leaf EK
  certificates under `Endorsement\EKCertStore`/`EKCertStoreECC`
  `Certificates\*` and cached `EKPub`, journaled for restore; no TPM/TBS
  commands) and records a `tpm-layer active|skipped` journal header so
  `--skip-tpm`/`--skip-registry` opt-outs are preserved (legacy journals infer
  from Endorsement records). `scrub-net` (driven by `OemCfgNetScrub` at boot/
  logon and 1-minute ticks) idempotently re-scrubs EK caches Windows
  repopulates after boot, is a clean no-op when TPM is absent/disabled, and
  still removes stale `Endorsement` caches even if the TPM device/service is
  absent. `restore` still restores apply-time originals. `consistency-check.ps1`
  reports TPM present/ready/enabled/activated/off, service state, EK cert cache
  counts, `EKPub` presence/hash and layer-active status, and fails (`Check`)
  when the TPM layer is active but stale EK cert/`EKPub` caches remain (even
  when TPM is disabled); `uefi-audit.ps1` reports TPM off/cache summary. CfgCtl
  selftest covers TPM path/value allow-listing, EKPub/keytree journaling and
  absent skip, marker active/skipped roundtrip, legacy journal inference and
  `--skip-tpm`/`--skip-registry` markers. Residual: if TPM remains enabled in
  firmware, direct TPM/TBS/TPM2 quote/credential or EK challenges still prove
  the hardware identity; user-mode cannot change or hide that key without
  unsafe TPM clear/disable/ownership changes (and pre-boot UEFI TPM command
  manipulation is boot-risk/vendor-specific, not implemented; hiding PnP/
  registry visibility is cosmetic against direct TPM/TBS/TPM2/NCrypt PCP
  queries). Disabling TPM in BIOS/UEFI firmware is the reliable complete
  mitigation for that evidence and the layers support TPM-off cleanly. Windows may repopulate caches between
  task ticks (brief window); TPM NV EK cert, EK key pair, AIK/SRK,
  owner/endorsement auth, PCR/measured-boot logs, `Admin\SRKPub`,
  `WindowsAIKPub`, `PlatformQuoteKeys`, `IntermediateCACertStore` and root/
  intermediate CA stores remain untouched/hardware-backed. Validated on
  LAPTOP with TPM enabled: upgrade/legacy journal inference and clean apply
  (`layerKnown=True`, `layerActive=True`), post-boot EK/EKPub re-scrub
  (`ek_cert_cache_entries=0`, `ekpub_present=False`), idempotent second
  `scrub-net`, active verify/consistency 98/0, and restore bringing back
  `EKCertStore=1`/`EKCertStoreECC=1`/`EKPub` with ORIGINAL 100/0. Firmware
  TPM-off validated on LAPTOP: `Get-Tpm` present/ready false, service Stopped,
  consistency `tpm.off=True layer_active=True layer_known=True`, caches 0/
  `EKPub` absent/`stale_ek_cache_clear=True`, active 98/0; restore with TPM off
  restored apply-time caches (1/1/EKPub) and ORIGINAL 100/0; apply/scrub-net/
  restore exit 0 without TPM device/service; `--skip-tpm` remains host-tested.
- [x] **4.5.20 — correctness/hardening follow-up (P0 review findings)**:
  driver `StorageAdapterSerialNumberProperty` corrected to 57 (`53` is
  `StorageAdapterPhysicalTopologyProperty`, never treated as adapter serial)
  and NVMe protocol-specific parsing corrected to `ProtocolTypeNvme=3`
  (`ProtocolTypeAta=2` left untouched); canonical storage identifier
  derivation unified (`uid-id` bytes + hex decode/re-encode for printable
  tokens) across `StorageDeviceIdProperty`/`StorageDeviceUniqueIdProperty`,
  VPD 0x83, spaceport raw/printable and NVMe namespace NGUID/EUI64, with
  `vendor` unified for StorageDeviceProperty/SCSI INQUIRY; VPD 0x80 >256-byte
  page padding regression vector added. UEFI `is_placeholder` and CfgCtl
  `IsSmbiosPlaceholder` lists are now identical (including the six previously
  divergent asset/placeholder strings) while preserving the v4.5.18 Type 3
  chassis-serial policy. Shared seed contract is non-empty printable ASCII
  (0x20..0x7E) 1–63 chars (existing 23-char seeds valid), enforced in
  CfgCtl `--seed`/apply, UEFI config (`seed_valid`), `OemCfgLoader load`,
  stage-uefi.ps1 and kaspoof; driver/loader no longer fall back to a default
  seed and fail closed on missing/invalid seeds. EDID and netcfg layers now
  persist atomic write-ahead journals before the first mutation (planned PnP/
  registry scrub originals included) with partial-apply recovery/PermanentAddress
  fallback; kaspoof checks stage-uefi exit/config and verifies live layer
  effects, rolls back staged layers on failure, and `unified`/STATE now require
  the expected SMBIOS/cfgctl/MAC/EDID layers (and disk loader seed when loaded)
  and report `missing:` explicitly. Security env changes (`VulnerableDriver
  BlocklistEnable`, HVCI/VBS, Defender exclusions) save a non-overwritten
  baseline under `C:\ProgramData\OemCfg\security-baseline.json` and
  restore/uninstall put originals back; restore/probe ESP config no longer
  carries the old seed. bcdedit parsing has locale-resilient GUID/EFI-path
  fallbacks, vssadmin shadow counting accepts GUID patterns, and ESP staging
  selects a free temporary drive letter instead of assuming `S:`. CfgCtl
  volume journal records include the volume GUID path and restore refuses VBR
  writes when the drive letter maps to a different volume (legacy no-GUID
  journals keep the documented fallback). Validated on LAPTOP with the combined
  4.5.20 build (TPM on): ORIGINAL 100/0 → fail-closed seed checks → apply
  134 records + write-ahead cfg/netcfg/edid journals + `PHASE 2 PENDING`
  (`missing=disk_phase2`) → load-driver (`physicaldisk_uniqueid=synced`,
  spaceport 1/5, trace clean) → `SPOOF ACTIVE`, `unified=YES`, `missing=none`,
  verify/consistency 98/0, UniqueId/SerialNumber matches 2/2, TPM caches 0/
  EKPub absent, chassis serial derived, ESP mode=patch → restore (after an
  EDID orphan-key journal fix: record only actually deleted keys and skip
  still-existing planned orphan on revert) → ORIGINAL 100/0, journals/task/
  baseline absent, ESP probe/report=0 without seed, TPM originals restored,
  chassis placeholder restored. Probe confirmed property 50 NVMe proto=3 and
  property 57 adapter serial changed active vs original while property 53
  topology remained identical. Residuals: legacy no-GUID volume journals,
  first-run security baseline on pre-4.5.20 installs captures current values,
  localized bcdedit fallback source-tested only, ACL-protected orphan display
  key deletion remains residual.
- [x] **4.5.21 — storage filter architecture v2 (dynamic attach + broader central storage IOCTLs)**:
  `OemCfgFilter.sys` no longer relies only on the one-shot `Harddisk0..63`
  scan in `DriverEntry`. It registers `IoRegisterPlugPlayNotification` for
  `GUID_DEVINTERFACE_DISK` (`PNPNOTIFY_DEVICE_INTERFACE_INCLUDE_EXISTING_INTERFACES`)
  so existing and hot-plugged/new disks (including names above the bounded
  initial scan) attach automatically with dedupe tracking by target/filter
  pointer (mutex + spinlock, bounded 512-entry tracker), and an initial
  0..255 name scan remains as fallback. A coalesced `KTIMER`/`KDPC` 1s-tick
  retry worker with bounded backoff (1s for 10 ticks, 5s up to 60s, 30s
  thereafter) attaches `\Device\spaceport`/`\??\spaceport` if it appears
  after load and rescans disks if PnP notification registration failed;
  `DriverUnload` unregisters notifications, cancels the timer, drains/frees
  the work item and deletes attachments (the BYOVD loader still intentionally
  never unloads live filters). Added `IOCTL_STORAGE_PROTOCOL_COMMAND`
  (`0x002DD3C0`) NVMe admin IDENTIFY handling for CNS=1 Controller and CNS=0
  Namespace (bounded `STORAGE_PROTOCOL_COMMAND` offsets/lengths, admin
  CommandSpecific, success ReturnStatus only), SAT SCSI ATA PASS-THROUGH
  (0x85/0xA1) IDENTIFY DEVICE/PACKET DEVICE (0xEC/0xA1) data-in, and VPD page
  0x89 (ATA Information) embedded IDENTIFY patching; extended
  `IOCTL_ATA_PASS_THROUGH(_DIRECT)` to 0xA1 and hardened data-buffer bounds.
  `OemCfgLoader stats` now also reports `attach_attempts/attach_duplicates/
  attach_failed/attached_dynamic/attached_pnp/attached_retry/
  pnp_notify_registered/pnp_notify_events/spaceport_retries/
  protocol_cmd_requests/protocol_cmd_patched/scsi_ata_patched/vpd89_patched`
  while preserving existing fields and `spaceport_attached`/`spaceport_patched`
  semantics (loader change is stats struct/output only; load interface
  unchanged). Host vectors cover disk-name parsing, tracker dedupe/remove/
  capacity, retry cadence, ProtocolCommand parser bounds/malformed cases,
  SAT ATA pass-through accepted/rejected cases and VPD 0x89 valid/malformed
  pages (normal + ASAN/UBSAN). Validated on LAPTOP in combined 4.5.22 build:
  `pnp_notify_registered=1`, existing 2 disks + spaceport attached
  (`attached=3`, `spaceport_attached=1`, `spaceport_patched=9..15`), active
  verify/consistency 98/0; fixing two validation findings (PnP arrival GUID
  corrected to `CB3A4004-46F0-11D0-B08F-00609713053F` + bounded rescan on
  arrival, and NVMe `STORAGE_PROTOCOL_STATUS_SUCCESS=1`) enabled dynamic VHD
  attach: `attached 3->4`, `attached_dynamic=1`, `attached_pnp=1`,
  `attach_attempts 7->10`, `attach_duplicates 4->6`, `pnp_notify_events 2->3`,
  `attach_failed=0`; detach `detached=1` (`attached` counter is cumulative).
  NVMe `IOCTL_STORAGE_PROTOCOL_COMMAND` admin Identify is rejected by Windows
  26H2 with `ioctl_err:317` both active/original and flags0/adapter; active
  filter dispatch confirmed `protocol_cmd_requests 0->8`, response patching
  remains host/WDK-vector covered. Residuals: tracker caps at 512; NVMe
  passthrough covers only admin IDENTIFY CNS 0/1; SCSI SAT ATA/VPD 0x89
  host-tested only on NVMe unit and depend on port/miniport CDB forwarding;
  SAT-layer vendor/product/revision and non-identify ATA/SCSI commands remain
  unpatched; later-spaceport retry path still not exercised on hardware.
- [x] **4.5.22 — early automatic Phase 2 autoload/sync (two-phase preserved)**:
  `new-identity` apply (and `repair`/upgrade install) registers scheduled task
  `OemCfgPhase2Load` only when a staged active identity exists (cfgctl journal
  seed == SMBIOS ESP config `mode=patch` valid seed) and the x64
  `OemCfgLoader.exe` exists; restore/uninstall and apply rollback remove the
  task. Task runs as SYSTEM (`S-1-5-18`, highest privileges) with a 15 s delayed
  `BootTrigger` plus 10 s delayed `LogonTrigger` fallback,
  `StartWhenAvailable=true`, `IgnoreNew`, 5-minute execution limit and bounded
  retries (3 attempts / 10 s delay) so boot/login never hangs. The hidden
  action runs `kaspoof.ps1 -Mode auto-load-driver`, which validates the active
  seed (rejects missing/invalid/mismatched seed, probe/restored/original
  state), reuses the manual `load-driver` load + storage-provider/spaceport
  cache refresh path, no-ops cleanly (exit 0, no GUI) on restored/original,
  no-seed, ARM64, or missing-loader states, and writes only sanitized
  booleans/counts/rc to `C:\ProgramData\OemCfg\phase2-autoload.log` (no seed or
  raw IDs). Manual `-Mode load-driver` stays supported and idempotent:
  `driver_loaded=True` with matching seed refreshes/no-ops instead of
  double-loading (different loaded seed fails safely). Status report,
  preflight, status JSON (`phase2_autoload`) and consistency-check INFO expose
  auto-load task presence/enabled/boot/logon triggers/action/last-result/log
  booleans; `STATE: PHASE 2 PENDING` remains valid before loader completion and
  successful autoload yields `STATE: SPOOF ACTIVE` when seed/layers match.
  Source-contract host tests added. Validated on LAPTOP x64: apply registered
  the task (post-apply `PHASE 2 PENDING`/`missing=disk_phase2`, task last result
  267011 not yet run); after reboot auto-load succeeded without manual
  `load-driver` (`phase2-autoload.log` `result=loaded attempt=1 ... rc=0
  storage_cache_refreshed=True uniqueid_synced=True`, `LastTaskResult=0`),
  `STATE: SPOOF ACTIVE`, `unified=YES`, `missing=none`, verify/consistency
  98/0; manual `load-driver` idempotent (`driver_already_loaded=True
  seed_match=True`, attached count unchanged); restore removed the task,
  returned ORIGINAL 100/0 with task/journals/baseline absent and clean no-op
  on original; TPM-off active/restore passed. Residual: early user-mode/EDR
  before task completion still sees original disk identity (two-phase window
  reduced, not eliminated).
- [x] **4.5.25 — per-disk realistic storage firmware revision**:
  replaces the single global 4-char seed-only revision with a deterministic
  per-disk canonical 8-char Crockford token under the versioned `"revision-v2"`
  domain (`hwidlab/disk-field/v1/revision-v2:<seed>:<context>`). Context uses
  the normalized original firmware revision (trimmed printable ASCII,
  case-folded first 4 chars) shared across NVMe Identify Controller FR (8
  bytes), ATA IDENTIFY firmware (8 bytes, word order preserved), descriptor
  ProductRevision, STORAGE_HW_FIRMWARE_INFO Revision[16] (8 chars + NUL
  padding) and SCSI standard INQUIRY revision (4-char prefix of the same
  token); when the original revision is empty/zero/short/generic ("1.0",
  numeric-only, all-same, NONE/...) the context falls back to normalized
  original revision + model + serial so placeholder disks still separate by
  identity instead of collapsing to one global token. CfgCtl `diskpnp`
  mirrors the 8-char token using the original PnP revision/model. Host vectors
  (normal + ASAN/UBSAN) cover two different disks, repeated determinism,
  same-disk cross-surface agreement, placeholder/zero safety and field
  bounds/padding; all existing storage patches/tests remain unchanged.
  Validated in the combined 4.5.27 x64/arm64 build on LAPTOP: both disks show
  distinct per-disk 8-char firmware tokens, `Get-Disk.FirmwareVersion ==
  Get-PhysicalDisk.FirmwareVersion` 2/2 and consistency disk firmware checks
  4 PASS / 0 FAIL; restore returns original firmware.
- [x] **4.5.23 — restore manual two-phase (remove auto-load)**:
  removed the automatic Phase 2 `OemCfgPhase2Load` task registration/wiring and
  the `auto-load-driver`/`phase2-task` modes plus status/preflight/JSON/
  consistency auto-load fields and `phase2-autoload.log` writer added in
  4.5.22. Two-phase is manual again: Apply → Restart → `load-driver`; spoofing
  coverage and IDs are identical to manual load in 4.5.22. Legacy
  `OemCfgPhase2Load` tasks/logs from 4.5.22 are removed best-effort on
  upgrade/apply/restore. Manual `load-driver` keeps the idempotent
  `driver_already_loaded=True seed_match=True` refresh/storage sync and
  existing PHASE 2 PENDING/SPOOF ACTIVE status semantics. Host/contract tests
  cover the removal and manual path. Validated on LAPTOP (TPM off): legacy
  dummy `OemCfgPhase2Load` removed by install; apply registered no task and
  post-reboot stayed `PHASE 2 PENDING`/`missing=disk_phase2`; manual
  `load-driver` reached `SPOOF ACTIVE` 98/0 (`attached=3`, spaceport 1/5,
  storage cache synced), second manual load idempotent; auto-load mode
  rejected by ValidateSet; restore returned ORIGINAL 100/0 with no task/log/
  journals/baseline and TPM originals restored.
- [x] **4.5.24 — realistic global-unicast MAC derivation (preserve vendor OUI)**:
  `lab/netcfg.ps1` `Get-DerivedMac` no longer emits `02:` locally administered
  tokens. Valid globally administered unicast originals (unicast bit0=0,
  global bit1=0, not all-zero/all-FF, OUI not 00:00:00/FF:FF:FF) keep their
  real 3-byte vendor OUI and derive the last 3 bytes from versioned
  `SHA-256("hwidlab/net/v2/" + seed + ":" + orig12lower)` with a deterministic
  `:attempt` retry on collision so the result always differs from the original.
  LAA/multicast/all-zero/all-FF/zero-FF-OUI originals use a deterministic
  curated real globally administered OUI fallback keyed by seed/original
  (`hwidlab/net/v2/fallback/`, 8 real OUIs: Intel `00:1B:21`/`3C:52:82`/
  `50:EB:71`, Realtek `00:E0:4C`, Broadcom `00:10:18`, GIGA-BYTE `B4:2E:99`,
  Dell `F4:8E:38`, Micro-Star `2C:F0:5D`; last 3 bytes from hash) — bits are
  never blindly cleared to invent an unassigned/vendor-mismatched OUI and no
  derived MAC is LAA/multicast/all-zero/FF. Journal/restore/reapply and
  idempotence are unchanged (re-derived from journaled original, never from
  an already-spoofed MAC; no-journal partial-apply recovery uses
  `PermanentAddress` whenever live differs). `lab/CfgCtl.cpp`
  `DeriveMacFromOriginal`/`DeriveGatewayMac` share the exact algorithm/fallback
  list with `netcfg.ps1`; active gateway ARP + NetworkList signature +
  `DhcpGatewayHardware` cache use the same seed-only real-OUI `DeriveMac`
  fallback, and `DeriveDhcpv6Duid` link-layer address uses the same global
  fallback (no `02:` LAA). Shared golden vectors/OUI-fallback/determinism/
  cache-matching host contract tests and CfgCtl selftests added. Validation
  fix (combined 4.5.27 LAPTOP run): Ethernet adapters stay globally
  administered, while wireless/Native 802.11 adapters (`MediaType` 802.11 /
  `NdisPhysicalMedium=9` / Wi-Fi|Wireless|WLAN name or description) derive the
  same canonical MAC with the LAA bit `0x02` set on the first octet (unicast
  stays 0, OUI bytes 1-2 and tail preserved); Windows Native 802.11 ignored a
  globally administered `NetworkAddress` and kept the original MAC. CfgCtl
  gateway/DUID paths remain globally administered. LAPTOP validation: Wi-Fi 2
  `mac_class=laa_unicast`, Ethernet 2 `global_unicast`, both `mac ==
  NetworkAddress`, NDI default matches, class consistency checks pass (active
  113/0), restore returns hardware MACs and ORIGINAL 109/0. Residual unchanged:
  `Get-NetAdapter.PermanentAddress`/NDIS miniport cache stays hardware-backed
  and is reported via `permanent_differs`.
- [x] **4.5.26 — SMBIOS remaining field coverage (Type 0/1/2/3/4 + multi-structure indexing)**:
  UEFI loader derives Type 0 BIOS vendor/version/release date (date-like
  originals keep valid `MM/DD/YYYY`, `YYYY-MM-DD` or `MM/DD/YY` shapes),
  Type 1 System manufacturer/product/version (alongside serial/UUID/SKU/
  family), Type 2 Baseboard manufacturer/product/version, Type 3 Chassis
  manufacturer/version (alongside serial/asset/OEM; v4.5.18 chassis-serial
  policy unchanged) and Type 4 Processor manufacturer/version strings
  (serial/asset/part kept; Processor Family enum and CPUID at `0x08..0x0F`
  stay hardware-backed). Each new/changed field uses its own domain;
  multi-instance Type 2/3/4/22 structures derive by occurrence index (base
  domain for occurrence 0 so single-structure outputs stay unchanged,
  `domain:<n>` for later occurrences). Empty/unset and placeholder strings
  skip except the v4.5.18 Type 3 serial rule; `fields=256` gates Type 0 BIOS
  strings (default mask `0x1FF`). CfgCtl mirrors derivation/date/indexing and
  plans cached SystemInformation/HardwareConfig/BIOS copies for the new fields
  only when the existing REG_SZ matches the firmware original and the field
  is non-empty/non-placeholder; post-boot scrub also syncs BIOSReleaseDate,
  ChassisManufacturer and ChassisVersion. Host UEFI/CfgCtl selftest vectors
  cover every new field, placeholders/empty, date shapes, deterministic and
  seed-separated output, multi-structure indexing, Type 3 policy and Type 4
  family/CPUID preservation. Windows x64/arm64 build + LAPTOP validation
  pending (see `docs/release-steps.md`); residuals: CPUID/Processor Family
  enum, ACPI/MSDM, SPD SMBus, vendor kernel caches and non-primary SMBIOS
  structure caches outside Windows registry views. Validated on LAPTOP in the
  combined 4.5.27 run: active consistency 113/0 with 36 PASS checks across
  BIOS/System/BaseBoard/Chassis/biosreg/sysinfo/hardwareconfig and 0 FAIL;
  restore returns originals and post-reboot ORIGINAL 109/0.
- [x] **4.5.27 — GPU catalog realism/consistency + monitor registry audit**:
  CfgCtl replaces arbitrary decoy `VEN_/DEV_/SUBSYS_/REV_` values with a
  deterministic choice from a curated catalog of real GPU PCI identities
  (NVIDIA/AMD/Intel, discrete/integrated entries with matching canonical model
  names). Policy: a known original PCI vendor (`10DE`/`1002`/`8086`) is
  authoritative and its vendor VEN is preserved; otherwise the original
  vendor/type is inferred from `Mfg`/`DeviceDesc`. Candidate tiers prefer
  same vendor+type, then same vendor, then same type, then any catalog entry;
  selection starts at a SHA-256-derived index over seed + original PCI tuple +
  preferences, excludes the original effective identity, and prefers a
  different model name. Malformed/absent PCI identities are a safe no-op;
  unknown/empty/placeholder GPUs deterministically fall back to a catalog
  entry. Enum `DeviceDesc`/`Mfg` and display-class `DriverDesc`/
  `ProviderName`/`AdapterString`/`ChipType`/`VideoProcessor` align to the same
  catalog model/vendor per matching original VEN/DEV (multi-GPU class keys no
  longer share one canonical model), so `HardwareID`/`CompatibleIDs`/
  `MatchingDeviceId` and display strings describe one coherent real GPU; all
  changes are journaled/restored. VBIOS `BiosString`/`VideoBiosVersion`/
  `VideoBiosDate` keep the existing format-preserving token/date derivation
  (shared `BuildDerivedVbiosData` for apply and scrub, including no-digit/
  empty no-op behavior), and `scrub-net` replays GPU PCI/display/VBIOS values
  from journal originals idempotently. Monitor audit: EDID block-0 rewrite now
  replaces every `0xFC`/`0xFF` text descriptor (duplicate descriptors cannot
  retain originals); string/multi-string registry copies in active
  `Enum\DISPLAY` model/instance/Device Parameters and monitor class keys are
  scrubbed from the same derived identity, while binary blobs/Properties,
  extension blocks, other descriptor tags and the active PnP key path/kernel
  `PNPDeviceID` remain untouched/documented residuals. `consistency-check.ps1`
  reports GPU/monitor values as hashes/counts/booleans only (no raw IDs) and
  checks class/Enum PCI agreement. Host-side tests/vectors cover catalog
  validity, known-vendor preservation, deterministic/seed behavior,
  placeholder/unknown/empty handling, surface consistency, journal/restore
  parity and VBIOS plan/scrub parity. Residuals: direct PCI config space, DXGI,
  NVAPI/NVML/NV-SMI VBIOS/UUID/board serial, driver version/date, active PnP
  key paths/kernel `PNPDeviceID`, monitor EDID extension blocks/binary copies
  and active monitor key path remain hardware/vendor-driver backed (needs
  kernel graphics/vendor driver or hypervisor). Validated on LAPTOP in the
  combined 4.5.27 run: active verify/consistency 113/0, `gpu.classMatchingIdMatchesHwid`
  PASS, GPU/monitor INFO hash/boolean-only (`monitor.count=1 pnp_hwid_match=1
  override_matched=1`, monitor checks 7/7 PASS), restore returns originals and
  post-reboot ORIGINAL 109/0. Validation also fixed spaceport UniqueId sync
  for SATA/RAID disks: the reply identifier table header at `+0xA58`
  (NumberOfIdentifiers/Size/ListOffset) is parsed and binary
  STORAGE_IDENTIFIER payloads are derived (and skipped by the printable
  passes), so disk0's 8-byte NAA is patched regardless of variable preceding
  strings (legacy `+0xCAA` raw fallback retained for synthetic/older records);
  LAPTOP `Get-Disk.UniqueId == Get-PhysicalDisk.UniqueId` 2/2 and
  `physicaldisk_uniqueid=synced`.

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
- [x] `Get-PhysicalDisk.UniqueId` (4.5.1 validated on LAPTOP): filter
  intercepts `\Device\spaceport` drive-info replies (printable UniqueId runs
  via `"uid"`, raw NAA field via `"uid-id"`) and `load-driver` refreshes/restarts
  the provider cache so cached UniqueId matches derived `StorageDeviceIdProperty`
  value. Residual for non-NAA/EUI identifier formats or if the spaceport device
  is absent/inaccessible (`Get-Disk.UniqueId`, `Win32_DiskDrive` and raw IOCTLs
  remain spoofed independently).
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
    derived active-gateway cache MAC; deterministic globally administered
    OUI-preserving MACs for historical networks from 4.5.24, with curated
    real-OUI fallback for LAA/invalid originals; earlier builds used locally
    administered `02:` MACs) and `DnsSuffix`. Journaled as full registry-tree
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
    generic `SCSI\GenDisk` preserved; validated on LAPTOP)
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

- [ ] TPM EK / EK certificate / AIK / measured boot — hardware-backed; 4.5.13
  scrubs Windows registry EK leaf-cert caches (`EKCertStore`/
  `EKCertStoreECC`) and `EKPub` journaledly; 4.5.19 adds boot-time `scrub-net`/
  `OemCfgNetScrub` re-scrub and TPM-off/absent handling; V5.0.1 expands
  journaled scrub/restore/re-scrub to Admin `SRKPub`/`WindowsAIKPub`/
  `PlatformQuoteKeys` values and subkeys, `IntermediateCACertStore`
  certificate entries, and `C:\Windows\Logs\MeasuredBoot\*.log` files
  (file journal records; consistency checks stale caches/logs only when the
  TPM layer is active). Honest residual: if TPM remains enabled and unhidden,
  the hardware EK key pair/NV EK cert, AIK/SRK private keys, owner/auth state,
  live PCR/measured-boot values and direct TPM/TBS/TPM2/NCrypt
  quote/credential/EK challenges still prove the hardware identity. V5.0.1
  adds opt-in UEFI `tpm=hide` (`kaspoof -HideTpm`): a relocated ACPI XSDT/RSDT
  copy omits TPM2/TCPA table entries (checksums/RSDP updated, invalid input
  fails safe) and SMBIOS Type 43 is dropped from the patched copy for that
  boot, hiding the TPM device from PnP/TBS/attestation; it is default off,
  BitLocker-guarded, never modifies firmware, and restore/probe boot restores
  visibility (a TPM-bound Windows Hello PIN needs TPM present; Hello NGC
  containers/BitLocker keys/owner-auth/root CA stores/live event logs are
  deliberately untouched). Windows may repopulate caches/logs between task
  ticks; disabling TPM in BIOS/UEFI firmware remains the persistent complete
  mitigation. The firmware NVRAM EK certificate copy, hardware EK/Windows AIK/
  SRK private material and FACEIT's hardware EK SHA-256 remain hardware-rooted
  unless TPM is hidden/disabled; Secure Boot/TPM2/VBS/HVCI/IOMMU anti-cheat
  requirements are never spoofed and are reported honestly as booleans.
- [ ] CPUID / `Win32_Processor.ProcessorId` / CPU vendor-family-model-stepping,
  core/clock/cache specs, actual microcode revision — V5.0.1 covers the local
  surfaces with a shared 16-profile CPU catalog: CfgCtl journaled registry/WMI
  caches (`ProcessorNameString`, `Identifier`, `VendorIdentifier`,
  `ProcessorId`, `FeatureSet`, `~MHz`, microcode caches, `PROCESSOR_*` env
  copies + boot `scrub-net` replay), UEFI + live SMBIOS Type 4
  CPUID/family/Family2/version/manufacturer/clocks/cores/threads and Type 7
  cache sizes, and x64 BYOVD helper virtual CPUID leaves via control IOCTL
  `0x00222008`. Residual: direct ring-3/inline CPUID instructions are not
  trapped globally (requires hypervisor/CPUID-faulting VM-exit or firmware),
  direct MSR microcode, real scheduler topology, live process environments
  and WMI providers/tools (including EAC CPUID/ProcessorId collection) that
  execute CPUID directly remain hardware-original; EAC's SharedUserData
  processor-feature hash is changed only through the helper's reserved-slot
  derivation above (best-effort runtime component, no hypervisor).
- [ ] GPU PCI ID / `PNPDeviceID` / VBIOS / driver version/date / GPU UUID / board
  serial — 4.5.10 derived registry PCI ID copies (`HardwareID`/`CompatibleIDs`/
  `MatchingDeviceId` as decoys), 4.5.11 derived registry VBIOS strings
  (`BiosString`/`VideoBiosVersion`/`VideoBiosDate` + volatile cache), 4.5.27
  selects coherent real-GPU catalog identities with matching registry display
  strings/VBIOS and idempotent scrub, and V5.0.0 adds reachable GPU UUID
  registry/cache copies (display Enum/Device Parameters/class/`Control\Video`/
  NVIDIA Global `ClientUUID`/`PersistenceIdentifier`/`ChipsetMatchID`) with
  journal/restore/scrub and hash/count-only consistency; live kernel-driver/
  DXGI/NVAPI/NVML GPU UUID, direct PCI config space, NV-SMI queries, kernel
  `PNPDeviceID`/`Enum\PCI` path, board serial and driver version/date remain
  hardware/vendor backed.
- [ ] Bluetooth radio `BD_ADDR` / firmware-only MACs (4.5.8 scrubs only
  network-class/Enum display, vendor and HardwareID registry copies; radio
  address and standalone Bluetooth/USB PnP paths/config IDs remain
  kernel/bus-enumerated)
- [x] ACPI tables / `MSDM` / ACPI PnP OEM IDs / firmware boot footprint —
  V5.0.1 firmware/UEFI expansion implements copy-on-write RSDP/XSDT/RSDT/FADT/
  DSDT/SSDT/MSDM/SLIC/OEM table rewriting, AML vendor `_HID`/`_CID` string
  derivation, MSDM key derivation, neutral boot path/config obfuscation,
  duplicate/legacy entry cleanup, Secure Boot-off guard and boot-time
  consistency checks; residual: visible neutral Boot#### NVRAM entry, physical
  flash, non-string/package AML IDs and device driver binding effects, visible
  version-1 BCD object GUIDs (boot-critical to rename), read-only SystemUUID
  NVRAM variables and real-hardware validation pending (see V5.0.1 firmware
  section above).
- [x] Bluetooth radio OS-visible `BD_ADDR` / BTHPORT copies (V5 netcfg
  `bluetooth_radio` journal record + local BTHPORT key parent rename/value
  scrub + kernel helper scans BTHPORT/BTHUSB/BthEnum/bthpan extensions in both
  byte orders). Residual: controller firmware BD_ADDR/HCI `Read_BD_ADDR` and
  standalone Bluetooth/USB PnP paths/config IDs remain hardware/firmware/bus
  enumerated (4.5.8 scrubs network-class/Enum display, vendor and HardwareID
  registry copies).
- [ ] ACPI tables / `MSDM` / ACPI PnP OEM IDs / firmware NVRAM copies — 4.5.14
  and 4.5.17 cover SMBIOS Type 2/3/4/11/22 fields, OEM-string token copies,
  cached Windows OEM/UUID registry values and the generic UEFI boot entry
  description; actual ACPI XSDT/RSDP/MSDM/SLIC/AML table replacement is not
  implemented (boot-critical) and the ESP path `\EFI\OemCfg\oemcfg.efi`
  remains visible in firmware NVRAM/`bcdedit /enum firmware` (4.5.17).
- [ ] Direct RAM SPD EEPROM reads over SMBus/I2C (0x50–0x57): SMBIOS Type 17 is
  spoofed (4.5.16) and V5.0.1 adds a safe virtualized DDR4 SPD cache in the
  x64 BYOVD helper built from the patched Type 17 records (control IOCTL
  `0x00222004` serves 0x50..0x57 reads; IOCTL `0x0022200C` patches existing
  SPD snapshots + CRCs). Residual: third-party kernel drivers reading chipset
  SMBus I/O ports/MMIO bypass this cache and still see hardware SPD; SPD
  writes, DDR5 1024-byte/SPD-hub banking and raw timing bytes are not
  attempted; ARM64 has no kernel helper.
- [ ] `DigitalProductId` / Windows activation blobs / live activation state —
  V5.0.0 derives journaled `DigitalProductId` v2/v3 and `DigitalProductId4`
  registry caches (ProductId alignment, AdvancedPid, ActivationId, Hash256),
  optional default-safe SPP identifier values (`--spp-identifiers`, `--skip-spp`,
  scrub guard) and `MSLicensing\HardwareID\ClientHWID`; post-5.0.1 adds
  opt-in product-key bytes (`--product-keys`: CDKeyBytes/BackupProductKeyDefault)
  and token store handling (`--spp-tokens`: tokens.dat v3 same-length rewrite +
  exact journaled backup/restore of tokens.dat/data.dat/cache.dat), default-on
  local MSA/GDID/OneSettings/telemetry caches (`--skip-msa` opt-out), expanded
  ProductId copies/ClientMachineID, and WMI hash-count consistency. Remaining
  locally-impossible/untouched: encrypted `data.dat` physical store and live
  WMI state derived from it, firmware ACPI MSDM key, and server-side identities.
- [ ] Server-side identities (MSA PUID/GDID, activation, remote service registrations)
  — cannot be changed locally; local MSA/telemetry registry caches are spoofed
  only as local copies while the account/server-side PUID/GDID remains
  Microsoft-assigned.
- [ ] Permanent NIC MAC via `Get-NetAdapter PermanentAddress` /
  `MSFT_NetAdapterHardwareInfo` (hardware-backed NDIS miniport cache; LWF OID
  interception confirmed ineffective; 4.5.7 scrubs/journals registry/NDI copies
  and reports `permanent_differs` as residual; V5.0.0 broadens journaled
  registry copy scrub/reapply, adds GUID normalization and honest NDIS
  evidence from `MSFT_NetAdapter.PermanentAddress`/`MIB_IF_ROW2.
  PermanentPhysicalAddress`, attempts Bluetooth PAN/virtual class-key
  NetworkAddress or skips safely, keeps Wi-Fi/Bluetooth sibling MACs coherent
  and leaves `vwifimp`/`wanarp` untouched; live NDIS `PermanentAddress` still
  cannot change without a signed miniport/IM driver or WMI provider)
- [ ] Adapter interface GUIDs / `NetCfgInstanceId` (renaming breaks NDIS miniport add in VM test; not enabled)
- [x] Permanent NIC MAC via `Get-NetAdapter PermanentAddress` /
  `MSFT_NetAdapterHardwareInfo` / `MIB_IF_ROW2.PermanentPhysicalAddress` /
  NDIS OIDs: V5 adds the manually-mapped kernel network helper (`OemCfgNet.h`)
  loaded through the existing BYOVD loader, patching NDIS miniport/IF-block/
  driver-extension cached addresses and OID replies with exact restore
  snapshots and encrypted journaled netplan (no service stop/restart). Still
  residual before manual Phase 2 load / without the helper: signed-miniport
  or WMI-provider path is not needed for the runtime patch, but kernel offset
  discovery is build-adaptive and hardware E2E validation is pending. Registry
  copy scrub/journal/reapply and sibling/Bluetooth PAN/vwifimp/wanarp handling
  remain as in V5.0.0 (services untouched).
- [~] Adapter interface GUIDs / `NetCfgInstanceId` (V5 derives v4 GUIDs and
  kernel plan `GUID` entries behind explicit `-LiveGuid` opt-in; default off
  because user-mode key renaming broke NDIS miniport add in VM test and live
  GUID rewrite can break NetCfg/Tcpip mappings; binding keys untouched)
- [ ] Disk `PNPDeviceID` / `Enum\SCSI` instance key path and
  `Services\disk|partmgr|EhStorClass\Enum` (kernel/bus-enumerated; 4.5.2
  derives the `Enum\SCSI` value surfaces, 4.5.6 derives
  controller identifier-named registry values, runtime filter intercepts
  storage IOCTLs only; renaming instance keys breaks PnP/binding)
- [~] NIC/Wi-Fi `PNPDeviceID` / Enum key paths / PCI & USB VEN_DEV config-space
  IDs / `Control\Network\...\PnpInstanceID` / `ContainerID`: 4.5.8 `nicpnp`
  derives class/Enum display, vendor and HardwareID copies; V5 also derives
  journaled `Connection\PnpInstanceID` and network Enum `ContainerID` v4 GUID
  values + safe `Control\DeviceContainers` keytree move, and the kernel plan
  can patch PNP hardware-ID string copies in NIC/BT driver extensions.
  Residual: live Enum key paths/`PNPDeviceID`/PCI+USB config space VEN_DEV IDs
  remain kernel/bus/firmware-enumerated (need signed bus filter/miniport or
  firmware/ACPI changes).
- [ ] GPU/monitor active PnP key paths and live kernel `PNPDeviceID`
  (`Enum\PCI`, `Enum\DISPLAY\<hwid>\<instance>`), `Win32_VideoController` and
  WMI monitor fields; 4.5.10/4.5.12 mitigate only persisted registry copies.
- [ ] MountedDevices binary volume IDs (`DMIO:ID:` partition GUID/signature
  bytes), `Enum\STORAGE\Volume` / DeviceClasses / volsnap PnP keys and
  per-user `MountPoints2` volume-GUID entries (4.5.4 renames only the journaled
  `\??\Volume{GUID}` aliases, including Windows 11 26H2 UTF-16 path-data
  aliases, leaving data untouched; binary IDs must match boot-time on-disk
  partitions and renaming Enum keys breaks volume PnP).
- [ ] USB serials / Container IDs, standalone USB/Bluetooth PnP IDs, Bluetooth
  radio, display-miniport EDID fields
- [ ] Raw disk reads: partial / entry-array-only reads, buffered (non-MDL) or
  chained-MDL reads are left unchanged (4.5.0/4.5.5 patch validated primary/
  backup GPT headers and full entry arrays in the same buffer plus MBR-only
  sector 0; preserving GPT CRC consistency is intentional).
- [ ] Cross-layer residuals (V5.0.1): live kernel NDIS `PermanentAddress` and
  Bluetooth radio `BD_ADDR`, live firmware flash/SPI and non-XSDT table bytes
  (raw firmware SMBIOS/ACPI rewritten per-boot copy-on-write; original firmware
  flash remains), live GPU kernel-driver/DXGI/NVAPI/NVML UUIDs, live
  activation/SPP WMI state, `tokens.dat` and product-key bytes, and the
  temporary two-phase flow without UEFI (user-mode SMBIOS cache only until
  reboot; manual disk filter load after reboot). ESP config is now OCF1
  obfuscated with a neutral path (`bootres.dat`); the static obfuscation key is
  in source and the registry/journal seed storage remains a documented residual
  (no cryptographic secrecy claim).
- [ ] Cross-layer residuals (V5.0.0 + post-5.0.1): live kernel NDIS `PermanentAddress` and
  Bluetooth radio `BD_ADDR`, firmware raw SMBIOS/ACPI/MSDM (Windows cache is
  patched immediately, raw firmware table original until UEFI reboot), live GPU
  kernel-driver/DXGI/NVAPI/NVML UUIDs, live WMI activation state / encrypted
  `data.dat` physical store (backup/restore only; local `tokens.dat` metadata is
  opt-in `--spp-tokens` and product keys opt-in `--product-keys`), server-side
  MSA/activation identities, and the temporary two-phase flow without
  UEFI (user-mode SMBIOS cache only until reboot; manual disk filter load after
  reboot). Public plaintext ESP `config.txt`/registry seed storage remains a
  documented residual.
- [~] Cross-layer residuals (V5.0.x): live kernel NDIS `PermanentAddress` and
  Bluetooth radio OS-visible `BD_ADDR` are covered by the optional
  manually-mapped network helper after Phase 2 `load-driver` (before load and
  without the helper they remain original; controller firmware BD_ADDR/HCI
  remains hardware-backed); firmware raw SMBIOS/ACPI/MSDM (Windows cache is
  patched immediately, raw firmware table original until UEFI reboot), live GPU
  kernel-driver/DXGI/NVAPI/NVML UUIDs, live activation/SPP WMI state,
  `tokens.dat` and product-key bytes, PCI/USB config space/PnP instance paths,
  and the temporary two-phase flow without UEFI (user-mode SMBIOS cache only
  until reboot; manual disk/network filter load after reboot) remain
  documented residuals. Public plaintext ESP `config.txt`/registry seed storage
  remains a documented residual.
  reboot). Public plaintext ESP `config.txt`/registry seed storage is closed
  by the V5.0.1 footprint layer (`seedv2=s2:` token + neutral ESP path); the
  neutral ESP path, token obfuscation-not-cryptography, process-memory seed
  during apply and pre-existing OS/EDR telemetry remain documented residuals.
- [x] Windows validation status: combined `4.5.17` x64/arm64 builds and
  reproducibility pass; real x64 LAPTOP E2E validated (ORIGINAL 100/0 →
  apply/reboot/load-driver → SPOOF ACTIVE verify+consistency 94/0 → restore +
  reboot → ORIGINAL 100/0), with per-surface results and residuals in
  `docs/release-steps.md`. Host-side tests cover SMBIOS/UEFI vectors (including
  corrected Type 3 offsets), driver derivation/spaceport UniqueId vectors and
  CfgCtl selftest.
- [x] Windows validation status for `4.5.18` Chassis serial fallback and
  `4.5.19` TPM follow-up (TPM-on): combined Windows x64/arm64 build +
  reproducibility pass (x64/arm64 `reproducible=True`, cfgctl selftest 158);
  real x64 LAPTOP validation passed — Type 3 placeholder chassis serial
  derived (WMI non-placeholder, `smbios.chassis.*` 4/4 PASS, restore reverts),
  TPM-on legacy-journal upgrade and clean apply with boot EKPub/cert re-scrub,
  idempotent `scrub-net`, restore of `EKCertStore=1`/`EKCertStoreECC=1`/`EKPub`;
  active 98/0 and restored ORIGINAL 100/0. Cached `ChassisSerialNumber` copies
  were absent on this unit (covered by host vectors).
- [x] Firmware TPM-off hardware validation for `4.5.19`–`4.5.22` on LAPTOP
  (TPM Device/State disabled in BIOS/UEFI, user confirmed off): Get-Tpm
  present/ready false, service Stopped, consistency `tpm.off=True`,
  `layer_active=True`, `layer_known=True`, `ek_cert_cache_entries=0`,
  `ekpub_present=False`, `stale_ek_cache=False`, active 98/0; apply/scrub-net/
  restore exit 0 without TPM device/service; restore with TPM off returned
  apply-time Endorsement originals (`EKCertStore=1`, `EKCertStoreECC=1`,
  `EKPub` present) and ORIGINAL 100/0; Phase 2 auto-load/restore worked with
  TPM off. `--skip-tpm` remains host-tested only; direct TPM/TBS challenge
  impossible while firmware TPM is truly off.

## Kernel runtime patch/hook prototype (post-5.0.1 layer)

- [x] Reusable `OemCfgRuntime.c/.h` kernel runtime component linked into the
  existing BYOVD-mapped filter image (DSE ON, manual two-phase, no auto-load,
  no new service/file/task, no Defender-tamper/C2/license): x64 inline detour
  planner/trampoline (rel32 or 14-byte absolute indirect jump, strict decoder,
  control-flow/unsupported/range failures closed), exact restore guard,
  journaled data-patch engine, PE export resolver, init self-test, MDL/IPI
  safe code write, appended `runtime_*` stats, live restore-all IOCTL on
  loader `unload/remove`.
- [x] Host vectors (normal + ASAN/UBSAN) cover decoder cases, rel32/abs14
  plans, trampoline RIP-relative relocation/NOP padding, rejection cases, and
  data patch apply/guard/idempotence/restore/conflict; contract checks cover
  build/loader/stats/consistency/docs; `consistency-check.ps1` reports
  `INFO runtime_hook.*` and `runtime.selftest_ok` when loaded.
- [ ] Domain kernel hooks are not installed beyond the private self-test;
  precise feasibility matrix in `docs/kernel-runtime-hooks.md`:
  - CPUID interception: **impossible without hypervisor/SMM/firmware** (ring-3
    `cpuid` cannot be trapped by a kernel driver).
  - PatchGuard-protected core kernel text/tables (SSDT/IDT/MSRs/ntoskrnl):
    excluded.
  - NDIS WMI/cached permanent MAC, `\Device\Nsi` rows, DXGI/D3DKMT/NVAPI/NVML/
    NV-SMI, SMBus/SPD, ACPI/MSDM raw tables, Bluetooth radio BD_ADDR, PnP
    instance paths: need per-surface fixed target resolvers/ABI decoders on
    top of the engine (or signed bus/vendor drivers / hypervisor for complete
    coverage); not claimed in this prototype.
  - TPM attestation, direct PCI config, firmware/ACPI/AML and server-side
    identities remain hardware/firmware/server-backed.
- [ ] Windows x64 WDK compile/reproducibility and real-hardware validation for
  this prototype: pending (host-only worktree; not run on VM/relay/DESKTOP).

- [x] Supplemental EAC-facing helper/research accounting (post-5.0.1 layer):
  kernel WMI query wrapper (`IoWMIOpenBlock`/`IoWMIQueryAllData`), seed-derived
  journaled `SharedUserData+0x274` `ProcessorFeatures` patch preserving defined
  PF indices `0..45` (only unused trailing bytes `46..63` derived; exact
  restore; CPUID still hardware), `OemCfgRuntimeHookInstallExport` for fixed
  non-PG NDIS/GPU/SMBus hooks, and loader unloaded-driver trace hardening
  (`FullDllName`/`BaseDllName` clear + buffer scrub so `MmUnloadedDrivers` is
  skipped and `MmLastUnloadedDriver`/list consistency is preserved).
- [ ] EAC kernel-derived residuals documented in `docs/kernel-runtime-hooks.md`:
  direct kernel WMI interception needs `ntoskrnl` PatchGuard-sensitive hook or
  signed provider (TCP/Nsi/NetIo unknown filters flagged); ETW/CI/
  `PiDDBCacheTable`/`MmUnloadedDrivers`/`MmLastUnloadedDriver`/pool-tag scanning
  residuals; direct registry reads (`DeviceMap\Scsi` Identifier/SerialNumber
  and WAT `AdminObject\Store\MachineId` not yet covered by V5.0.1 CfgCtl,
  needs journaled registry layer); direct CPUID, NDIS/GPU/SMBus hardware/
  vendor paths, and complete coverage require hypervisor/signed driver/
  firmware.
kaspoof CLI exposes the activation opt-ins as `-ProductKeys`, `-SppTokens`, `-SppIdentifiers` and `-SkipMsa` (defaults unchanged; use with `-Mode new-identity` / `-Mode repair`).
kaspoof CLI exposes the activation opt-ins as `-ProductKeys`, `-SppTokens`, `-SppIdentifiers` and `-SkipMsa`, `-MachineSid` (defaults unchanged; use with `-Mode new-identity` / `-Mode repair`).
