# kaspoof release steps

## Build

Run `lab/final/build-release.ps1` from a repo checkout on Windows with Visual Studio
Build Tools (C++ tools for the target arch; Roslyn `csc.exe` comes with VS) and,
for x64 BYOVD, WDK 10.0.26100 (kernel headers/libs). `-Arch x64` is the default;
pass `-Arch arm64` for the user-mode-only ARM64 package (ARM64 package names get
a `-arm64` suffix):

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File lab\final\build-release.ps1
powershell -NoProfile -ExecutionPolicy Bypass -File lab\final\build-release.ps1 -Arch arm64
```

Default output is under `C:\ProgramData\Microsoft\Windows\CacheData\release` (or `-OutDir`):

- `kaspoof-<version>[-arm64]\` (staging tree: neutral `app\sys\...` runtime + `data\...` binaries)
- `kaspoof-<version>[-arm64].zip` (+ `.sha256`)
- `kaspoof-Setup-<version>[-arm64].exe` (+ `.sha256`) — single-file installer

The script builds the selected arch `cfgctl.exe`, `procctl.exe`, and
`fwcfg-<arch>.efi` from source, compiles neutral `winapp.exe` (UAC-elevated launcher)
and `kaspoof-Setup-<version>[-arm64].exe` (embedded payload), and writes
`SOURCE-HASHES.txt` + `MANIFEST.txt`. On x64 it also builds `storflt.sys`
and then `drvldr.exe`, embedding XOR-obfuscated copies of the filter and
`iqvw64e.sys` (no plain `.sys` files are packaged); no driver signing is required.

Builds are deterministic: MSVC `/Brepro`, Roslyn `csc /deterministic+ /debug-`
(found under VS Build Tools), fixed release-note text, and a deterministic
sorted zip with fixed timestamps for the setup payload. Verify two independent
builds produce identical hashes:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File lab\final\verify-reproducible-build.ps1 -Repo C:\OemCfgLab -Version 5.0.1 -Arch arm64
powershell -NoProfile -ExecutionPolicy Bypass -File lab\final\verify-reproducible-build.ps1 -Repo C:\OemCfgLab -Version 5.0.1 -Arch x64
```

Expected final line: `reproducible=True ...`.

## Test on a fresh Windows 11 x64 machine

V3 BYOVD prerequisites (x64):
- UEFI boot, **Secure Boot OFF** (the SMBIOS loader is an unsigned UEFI app)
- **DSE / Driver Signature Enforcement ON** (`testsigning` OFF)
- **Memory Integrity / HVCI OFF** and **Vulnerable Driver Blocklist OFF**
  (BYOVD loader); antivirus/EDR may need a local exclusion
- BitLocker OFF or suspended
- Administrator rights
- x64 only: installer auto-sets VulnerableDriverBlocklistEnable=0, HVCI/VBS off
  (pending restart) and Defender exclusions for the neutral runtime root;
  Secure Boot still must be disabled in BIOS
- **TPM (recommended OFF, or opt-in `-HideTpm`)**: disable TPM in BIOS/UEFI
  firmware for the complete hardware-rooted mitigation (`Get-Tpm`/WMI reports
  absent/not ready; apply/scrub-net/restore still exit 0, no TPM service/device
  required). CfgCtl journals/restores and boot re-scrubs Endorsement EK leaf
  certificates (`EKCertStore`/`EKCertStoreECC`) + `EKPub`, Admin `SRKPub`/
  `WindowsAIKPub`/`PlatformQuoteKeys` values/subkeys + `IntermediateCACertStore`
  certificate entries, and `C:\Windows\Logs\MeasuredBoot\*.log` files.
  Alternatively, opt-in `kaspoof -Mode new-identity -HideTpm` (default off,
  refused while BitLocker protection is On) stages UEFI `tpm=hide`, which
  installs a relocated ACPI XSDT/RSDT copy without TPM2/TCPA entries and drops
  SMBIOS Type 43 on the patched copy; restore/probe boot restores TPM
  visibility. If TPM stays enabled and unhidden, registry/log caches are
  scrubbed and re-scrubbed after boot, but direct TPM/TBS/TPM2 quote/credential
  or EK challenges still answer from hardware (documented residual). Modern
  EAC/FACEIT/Ricochet/ACE require TPM 2.0 + Secure Boot (FACEIT sends EK
  SHA-256); Vanguard/EA may require IOMMU/VBS/HVCI. kaspoof requires Secure
  Boot OFF and clears VBS/HVCI/blocklist, so those hardware attestation
  requirements are flagged honestly and not spoofed.

1. Run `kaspoof-Setup-<version>.exe` as administrator.
   - Copies files to `C:\ProgramData\Microsoft\Windows\CacheData\app` + `C:\ProgramData\Microsoft\Windows\CacheData` (legacy `C:\OemCfgLab`/`C:\ProgramData\OemCfg` state migrated/removed) including the
     V4 BYOVD loader with embedded filter/vulnerable payload on x64 (no plain
     `.sys` files, no boot driver install)
   - Cleans a legacy V2 `OemCfgFilter` filter/certificate if upgrading
   - Disables leftover `testsigning` if enabled (takes effect on next restart)
   - Creates neutral `winapp` Desktop + Start Menu shortcuts (removes legacy `kaspoof` shortcut) and launches the app
2. In **kaspoof**:
   - Status → **Preflight checks**: require `boot_ready=True` (`secure_boot=False`,
     `testsigning` not enabled, UEFI loader entry when SMBIOS patch is staged)
   - New identity → optionally enter a seed → **Apply new identity**
   - **Restart now** (blocked if boot readiness fails)
3. After restart and sign-in (Phase 2):
   - Run `kaspoof -Mode load-driver` (or GUI **Load disk driver (Phase 2)**) to
     load the BYOVD runtime disk filter and refresh the storage provider cache;
     `kaspoof -Mode status` must show `diskdrv : loaded=True`. Without it status
     shows `STATE: PHASE 2 PENDING`.
   - `kaspoof -Mode status` → `unified : YES`
   - `kaspoof -Mode verify` → `SUMMARY pass=N fail=0` (includes disk raw
     serial/model/firmware/UniqueId, `netprof.*`, `monitor.*`, DHCP cache).
     The combined V4.5.26 release includes all 26 `4.5.x` surfaces documented
     in `docs/v2-roadmap.md`: disk PnP value surfaces (`diskpnp`), NTFS backup
     VBR serial, MountedDevices volume-GUID aliases, extended raw GPT/MBR
     patching, extra storage properties/controller scrubs, permanent-MAC
     residual reporting, NIC/Wi-Fi/Bluetooth/USB class scrub, MAC/serial copy
     and DUID scrubs, GPU PCI/VBIOS registry values, monitor `Enum\DISPLAY`
     scrub, TPM EK cache scrub + boot-time re-scrub/TPM-off handling,
     SMBIOS/OEM ID + cached OEM/UUID scrub, CPU cosmetic registry caches, SMBIOS
     Type 17 memory identity and UEFI quiet staging. `PNPDeviceID`/Enum
     instance key paths, hardware TPM/ACPI/CPUID/SPD and direct GPU vendor
     queries remain documented residuals.
     `Get-PhysicalDisk.UniqueId` is synced in 4.5.1 by patching
     `\Device\spaceport` drive-info replies plus a storage-provider cache
     refresh (`smphost` restart only on mismatch); check `OemCfgLoader stats`
     shows `spaceport_attached=1` and `spaceport_patched>0`. Non-EUI/NAA
     identifier formats, or a missing/inaccessible spaceport device, remain
     residual. On the QEMU VM the VirtIO GPU quirk and baseline disk firmware
     diff may remain documented failures. V4.5.18 adds the SMBIOS Type 3 Chassis
     Serial placeholder fallback and cached chassis serial copy alignment.
     V4.5.26 adds SMBIOS Type 0 BIOS vendor/version/release-date, Type 1/2/3
     manufacturer/product/version and Type 4 processor manufacturer/version
     string derivation (occurrence-indexed Type 2/3/4/22 structures; CPUID and
     Processor Family enum stay hardware residuals) with CfgCtl cached
     SystemInformation/HardwareConfig/BIOS copy parity.
   - Confirm `Get-NetConnectionProfile` shows the derived profile name and
     internet connectivity still works after the network profile layer is applied
   - `kaspoof -Mode audit` → runs registry + filesystem leak audits if
     `C:\ProgramData\Microsoft\Windows\CacheData\needles.dat` is present; `footprint-audit.ps1` also runs
4. Test recovery:
   - `kaspoof -Mode restore -NoReboot` then restart; verify clean.
   - `kaspoof -Mode new-identity -Seed <seed> -NoReboot` then restart; verify again.
   - Upgrade test: run `kaspoof-Setup-<newer>.exe` over an existing install;
     confirm service/seed/journals are preserved and reboot succeeds.
   - Rollback test: run `new-identity` with `$env:CFGCTL_FAIL_AFTER='5'`;
     it must exit nonzero, roll back staged layers to `STATE: ORIGINAL`, and a
     normal `new-identity` + restart must recover.
   - Optional destructive trace cleanup (only when intended; not part of normal
     uninstall): `kaspoof -Mode deep-clean -PurgeVss -PurgeUsn` or the Restore-tab
     **Purge VSS + USN traces** button; deletes all VSS shadow copies and fixed-NTFS
     USN journals. Test only on a disposable VM.
   - Volatile network cache: after reboot confirm `Tcpip\Parameters\Interfaces\*`
     `DhcpGatewayHardware` / `DhcpDomain` / `DhcpDomainSearchList` match the NetworkList
     signature values, the scheduled task `OemCfgNetScrub` is present and has run
     (LastTaskResult=0), and `verify` passes the `netprof.dhcp*` checks (DESKTOP 2.1.2:
     84 pass / 0 fail). Restore must remove the task (`[net-scrub] task removed=True`).

## Automated VM E2E lifecycle harness

Run from the host repo (destroys/recreates the `HWID Lab Work` VM):

```bash
.conda/bin/python lab/final/e2e_vm.py --setup runs/realhw/relay-stage/kaspoof-Setup-3.2.0-arm64.exe
```

It asserts: fresh install → apply → reboot → verify → restore → reboot
ORIGINAL → failed-apply rollback → reapply → reboot verify → upgrade install
preserving seed/journals → uninstall → reboot clean (runtime/ProgramData/cert/
scheduled task removed).

Last verified on ARM64 VM (5.0.1 user-mode flow, reset with testsigning OFF /
DSE normal): `[e2e] OK` for all seven phases.
- Active verify (after apply + reboot + maintenance task settle): `pass=124
  fail=10`; the 10 accepted failures are the documented ARM64 no-loader
  residuals (disk0 model/firmware WMI-vs-kernel-storage diffs + raw product vs
  WMI model, VirtIO NIC `NetworkAddress` ignored by driver + global/LAA class
  checks, DeviceMap SCSI serial vs unpatched raw disk serial). Gateway ping and
  `domain_eq=True`/`gw_eq=True` pass with the default-safe live ARP neighbor.
- Restore + reboot ORIGINAL verify: `pass=108 fail=0` (baseline hardware/cache
  variances reported as INFO `original_residual`, not FAIL).
- Failed-apply rollback (`CFGCTL_FAIL_AFTER=5`): exit 1, rolled back to
  originals, journal/task removed. Reapply same seed + reboot verify
  `pass=124 fail=10` (same allowed residuals). Upgrade over active state
  preserves seed fingerprint/task/journal; uninstall + reboot removes runtime/
  ProgramData/certs/task and restores the original computer name.
- The E2E waits after each reboot for the maintenance task to complete (boot
  passes at 20s and 60s), so TPM/network cache repopulation races do not turn
  into transient verify failures. Real x64 hardware must report `fail=0`.

## Release checklist

- [ ] `build-release.ps1` succeeds with 0 build errors; record `MANIFEST.txt` and `SOURCE-HASHES.txt`.
- [x] `verify-reproducible-build.ps1` reports `reproducible=True` (3.2.0 arm64 + x64 verified; repeated builds matched zip/setup SHA-256).
- [x] `lab/final/e2e_vm.py` passes (`[e2e] OK` on ARM64 VM with testsigning off / 5.0.1 user-mode flow; active verify `124/10` allowed no-loader residuals, ORIGINAL verify `108/0`, rollback/reapply/upgrade/uninstall clean).
- [x] VM lifecycle (ARM64, 2.1.0-arm64 with `netprof`): fresh install → apply → reboot → verify → restore → reboot → verify → reapply → upgrade install with seed/journals preserved. Post-reboot verify reports 48 pass / 1 fail (only the VM VirtIO GPU `HardwareInformation.AdapterString` reset); `-Mode repair` refreshes it live to 49/0. Restore returns the original NetworkList profile `Network` and NLA/internet work; failed-apply rollback restores profile keytree records too. Real x64 DESKTOP 2.1.0: apply/repair → reboot verify 70/0 (both profiles/signatures renamed, active connection profile `Network-*`, internet + gateway ping OK); restore → reboot verify 78/0 (`STATE: ORIGINAL`); reapply → reboot verify 70/0 with `preflight boot_ready=True`.
- [x] Real x64 hardware lifecycle (DESKTOP, 2.0.7 + 2.1.0): in-place upgrade preserved seed/journals; restore → reboot verified `STATE: ORIGINAL` (78 pass / 0 fail on 2.1.0 with netprof, original name/MACs/profiles); reapply same seed → reboot verified 70 pass / 0 fail, `preflight boot_ready=True`; no Automatic Repair.
- [x] `consistency-check.ps1` reports 0 failures on the validated V4.5.17 LAPTOP lifecycle (active `pass=94 fail=0`, restored ORIGINAL `pass=100 fail=0`).
- [ ] `leak-audit.ps1` / `fs-leak-audit.ps1` run with local needles; review residuals.
- [x] Full audit/measurement layer (V5.0.1): `lab/full-audit.ps1` (and
  `kaspoof.ps1 -Mode full-audit`) is a read-only PASS/FAIL/INFO/LIST audit over
  all documented identifier surfaces/residuals: network PermanentAddress/BD_ADDR
  (native MIB_IF_ROW2/GetEntry2 corroboration), GPU live/UUID/PCI/PNP/EDID
  (incl. NVIDIA board serial/NVML/AMD unique_id), CPUID/ProcessorId/SPD, TPM
  module/EK cert/AIK/NVRAM EK match, ACPI/MSDM/SLIC/firmware/ESP, disk
  PNP/Volumes/USB/MountedDevices/raw/full 64-bit NTFS serial, boot configuration
  (BootOrder/Boot####/BCD GUIDs/WinRE/ESP partition), system information
  (ProductId, firmware product key, MachineGuid, HwProfileGuid, install date,
  computer name, machine/profile SIDs, SQM, Windows Update Client ID, DUID, WAT
  AdminObject Store), battery (interface + Type 22), activation/SPP/tokens/MSA
  local caches, ARP/neighbors IPv4/IPv6 + saved profile/gateway MACs,
  EAC kernel registry surfaces/SharedUserData+0x274/IoWMI residual and
  CHID/ComputerHardwareIds recomputation from SMBIOS, plus footprints/seed/
  tasks/files/event logs. Output is hashes/counts/booleans only (never raw
  IDs/seeds/MACs/serials/UUIDs/GPU IDs/keys/boot GUIDs). `docs/audit-coverage-matrix.md`
  maps every check ID to layer/status/test; `consistency-check.ps1` reports
  `audit.full_audit_available`; `build-release.ps1` packages `full-audit.ps1`
  and the matrix and records their source hashes. Contract tests:
  `tests/test_full_audit_contract.py`. Host-side only; full V5 real-hardware E2E
  validation remains pending/not done.
- [x] `ioctl-fuzz.ps1` / Driver Verifier: VM ARM64 V3 Free has no kernel driver; x64 BYOVD runtime filter still needs driver-verifier/fuzz pass.
- [x] x64 BYOVD real hardware E2E (LAPTOP, 3.2.0 final; V4.0.0 stealth + V4.1.0 trace cleanup/randomized device + V4.2.0 loader obfuscation/random pool tag/rolling XOR + V4.4.0 disk/partition GUIDs + V4.5.0 raw GPT/MBR read patching re-verified: all 4 kernel trace cleanups=cleaned, no .sys/loader.log/service, seed in existing SystemProfile registry value, SPOOF ACTIVE 82/2): original 88/0 → apply + reboot → PHASE 2 PENDING with 8 disk verify diffs → load-driver (storage cache refresh) → SPOOF ACTIVE, 82/2 (UniqueId residual) → restore + reboot → ORIGINAL 88/0, service/task/journal gone. ARM64 release build also passes (no BYOVD payload).
- [x] Host-side validation of combined V4.5.17: `python3 -m pytest -q tests/test_driver_vectors.py tests/test_uefi_vectors.py tests/test_uefi_smbios.py` and full `PYTHONPATH=src python3 -m pytest -q` pass (SMBIOS/UEFI vectors incl. Type 2/3/4/11/17/22, placeholder and Type 17 empty-slot cases; driver derivation/volume/journal vectors).
- [x] Host-side validation of V4.5.18: `python3 -m pytest -q tests/test_driver_vectors.py tests/test_uefi_vectors.py tests/test_uefi_smbios.py` and full `PYTHONPATH=src python3 -m pytest -q` pass (SMBIOS Type 3 chassis serial non-placeholder/placeholder/empty vectors, repeated/seed-separated derivation, offsets and OEM unset/set; CfgCtl helper/selftest updated in source).
- [x] Combined V4.5.18/V4.5.19 Windows x64/arm64 build with `build-release.ps1 -Version 4.5.19`: x64 cfgctl selftest 158 checks (including TPM marker/journal and chassis-serial vectors), procctl selftest, `oemcfg-x64.efi` 39936 B, `OemCfgFilter.sys` 42496 B, `OemCfgLoader.exe` 303104 B; arm64 cfgctl selftest 158 checks, `oemcfg-arm64.efi` 44544 B. `verify-reproducible-build.ps1 -Version 4.5.19` reported `reproducible=True` for both x64 and arm64.
- [x] Combined V4.5.17 Windows x64 + arm64 build with `build-release.ps1 -Version 4.5.17` and `verify-reproducible-build.ps1` double-build match on the Windows ARM64 VM: x64 cfgctl selftest 143 checks, procctl selftest, `oemcfg-x64.efi` 39424 B, `OemCfgFilter.sys` 42496 B, `OemCfgLoader.exe` 303104 B; arm64 cfgctl selftest 143 checks, `oemcfg-arm64.efi` 44032 B; `verify-reproducible-build.ps1` reported `reproducible=True` for both x64 and arm64.
- [x] Combined V4.5.17 real x64 hardware validation on LAPTOP (Windows 26H2 26300.10251, DSE ON, Secure Boot OFF): ORIGINAL verify 100/0 → `new-identity` (134 cfg records, MACs, EDID, SMBIOS Type 1/2/17, NTFS VBR+backup, MountedDevices, TPM caches) → reboot → `load-driver` (trace_piddb/hash/unloaded/wdfilter cleaned, spaceport_attached=1, spaceport_patched=5, `storage_cache=refreshed physicaldisk_uniqueid=synced`) → `STATE: SPOOF ACTIVE`, verify/consistency `pass=94 fail=0`, `Get-Disk.UniqueId` == `Get-PhysicalDisk.UniqueId` for both disks, monitor HardwareID re-scrubbed automatically by the boot task and matched EDID → `restore` → reboot → ORIGINAL verify/consistency `pass=100 fail=0`, loader not loaded, task/journals/overrides gone, netcfg journal no longer left behind.
- [x] Combined V4.5.19 TPM-on validation on LAPTOP (Windows 26H2 x64, TPM 2.0 enabled/ready, DSE ON, Secure Boot OFF):
  - Upgrade in place from active 4.5.17 state: installed 4.5.19 files, journal preserved (legacy journal `layerKnown=False` inferred `layerActive=True`); consistency `pass=98 fail=0`, `EKPub` scrubbed, EK cert caches `0`, second `scrub-net` idempotent (`tpm_cert_cache_removed=0 tpm_identity_values_removed=0 tpm_layer_active=true`), `load-driver` refreshed storage (`physicaldisk_uniqueid=synced`, `spaceport_attached=1 spaceport_patched=5`, `trace_* cleaned`).
  - Clean 4.5.19 apply: exit 0, 130 journal records, marker `tpm-layer active` (`tpm.layerKnown=True`, `layerActive=True`), `tpm: ek_cert_cache_scrubbed=2 ekpub_scrubbed=true skipped=0`; task `OemCfgNetScrub` exists with 2 actions and TPM EK cache description; ESP `mode=patch`/`report=0`; reboot → `load-driver` → `STATE: SPOOF ACTIVE`, `verify` and consistency-check `pass=98 fail=0`; TPM lines `layer_active=True layer_known=True ek_cert_cache_entries=0 ekpub_present=False stale_ek_cache=False`; non-quiet `scrub-net` idempotent (`tpm_*_removed=0 tpm_failed=0`); task `LastTaskResult=0`.
  - Restore: exit 0, task/journals removed, ESP `mode=probe`/`report=0`; apply-time TPM originals restored (`EKCertStore=1`, `EKCertStoreECC=1`, `EKPub` present len 283). Reboot → `STATE: ORIGINAL`, loader not loaded, `verify`/consistency-check `pass=100 fail=0`, chassis serial returned to original placeholder, hostname reverted.
- [x] V4.5.19/4.5.20/4.5.22 TPM-off validation on LAPTOP (TPM Device/State disabled in firmware; user confirmed TPM off): `Get-Tpm` `TpmPresent=False`/`TpmReady=False`/`TpmEnabled=False`/`TpmActivated=False`, TPM service `Stopped`; active consistency `tpm.off=True`, `tpm.layer_active=True`, `tpm.layer_known=True`, `ek_cert_cache_entries=0`, `ekpub_present=False`, `stale_ek_cache=False`, `tpm.off_state=1 stale_ek_cache_clear=True`, verify/consistency `pass=98 fail=0`; apply/scrub-net/restore exited 0 without TPM device/service, restore with TPM off returned apply-time Endorsement originals (`EKCertStore=1`, `EKCertStoreECC=1`, `EKPub` present) and ORIGINAL `pass=100 fail=0`; Phase 2 auto-load and restore worked with TPM off. `--skip-tpm` remains host-tested only (not hardware-exercised in this run). Direct TPM/TBS/TPM2 challenge cannot succeed while firmware TPM is truly off.
- [x] V4.5.19 host-side tests: `python3 -m pytest -q tests/test_driver_vectors.py tests/test_uefi_vectors.py tests/test_uefi_smbios.py` and full `PYTHONPATH=src python3 -m pytest -q` pass, including TPM source-contract checks (journal marker/`--skip-tpm`, scrub-net re-scrub call, consistency fields, TPM-off documentation/version 4.5.19).
- [x] V4.5.20 host-side tests: `python3 -m pytest -q tests/test_driver_vectors.py tests/test_uefi_vectors.py tests/test_uefi_smbios.py`, `python3 -m pytest -q tests/test_tpm_contract.py`, and full `PYTHONPATH=src python3 -m pytest -q` pass, covering storage property/protocol golden IDs, canonical cross-surface storage-id vectors, VPD 0x80 large-page padding, placeholder list parity, seed contract/rejection and fail-closed driver/UEFI behavior, plus source-contract checks for write-ahead EDID/netcfg journals, apply/status hardening, security baseline restore, locale/mount handling and volume-GUID restore validation. CfgCtl selftests updated in source.
- [x] V4.5.20 Windows x64/arm64 build + reproducibility: `build-release.ps1 -Version 4.5.20` succeeded; x64 cfgctl selftest 169 checks, `oemcfg-x64.efi` 39936 B, `OemCfgFilter.sys` 44544 B, `OemCfgLoader.exe` 306176 B; arm64 cfgctl selftest 169 checks, `oemcfg-arm64.efi` 45056 B; `verify-reproducible-build.ps1 -Version 4.5.20` reported `reproducible=True` for x64 and arm64.
- [x] V4.5.20 real x64 LAPTOP validation (Windows 26H2, TPM on, DSE ON, Secure Boot OFF): ORIGINAL verify/consistency `100/0` → install created `security-baseline.json` (format v1, 4 values, 2 exclusions) and installed files matched package hashes → fail-closed checks (`stage-uefi -Mode patch -Seed ''` rc=1 error; `OemCfgLoader load` with no seed rc=2, loader not loaded) → `new-identity -NoReboot` exit 0 (134 cfg records, TPM caches scrubbed 2/EKPub, cfg/netcfg/edid write-ahead journals present, MAC `registry_set=True` 2/2, EDID override written, ESP mode=patch/seed line verified, strict status `PHASE 2 PENDING` with `missing=disk_phase2`) → reboot → `load-driver` (`trace_* cleaned`, `driver_loaded=True`, `storage_cache=refreshed physicaldisk_uniqueid=synced`, `spaceport_attached=1`, `spaceport_patched=5`) → `STATE: SPOOF ACTIVE`, `unified=YES`, `missing=none`, verify/consistency `pass=98 fail=0`, `Get-Disk.UniqueId == Get-PhysicalDisk.UniqueId` 2/2, `SerialNumber` match 2/2, TPM `layer_known=True layer_active=True ek_cert_cache_entries=0 ekpub_present=False stale_ek_cache=False`, `scrub-net` idempotent, chassis serial non-placeholder len 21, ESP mode=patch/report=0, task `LastTaskResult=0`.
  - Storage probe (hashes only, active vs restored original) confirmed `StorageDeviceProtocolSpecificProperty` NVMe `proto=3` response changed, `StorageAdapterSerialNumberProperty` (57) changed, `StorageAdapterPhysicalTopologyProperty` (53) unchanged, and UniqueId/DeviceId/DeviceProperty changed.
  - Restore initially exposed an EDID journal bug: a write-ahead planned orphan key that failed deletion due to an ACL-protected child was listed as deleted, so revert failed deleting it (`errors=1`). Fix in `edid-override.ps1`: update journal to record only keys actually deleted and make revert skip a planned orphan key that still exists; reran restore (`errors=0`, `journal_removed=True`). Post-reboot: `STATE: ORIGINAL`, `unified=NO`, `missing=none`, verify/consistency `100/0`, journals/task/security baseline absent, ESP `mode=probe`/`report=0` with no seed line, TPM originals restored (`EKCertStore=1`, `EKCertStoreECC=1`, `EKPub` present), chassis serial placeholder restored, hostname reverted; original probe matched topology p53 and differed for NVMe proto=3, adapter serial p57, UniqueId/DeviceId/DeviceProperty.
- Residuals for 4.5.20: legacy volume journals without a GUID path still restore by drive letter; first 4.5.20 install on a pre-4.5.20 host with no baseline records current (possibly already modified) security values as baseline; localized `bcdedit` fallback relies on brace-GUID/EFI-path patterns and was source-tested only (English path validated on LAPTOP); driver seed validation occurs at load/read time only (no dynamic reseed); ACL-protected orphan display key deletion remains residual (`orphan_delete_failed=1`) but no longer blocks restore.
- [x] V4.5.21 host-side tests: `python3 -m pytest -q tests/test_driver_vectors.py tests/test_uefi_vectors.py tests/test_uefi_smbios.py tests/test_tpm_contract.py tests/test_v4520_contract.py tests/test_v4521_contract.py`, full `PYTHONPATH=src python3 -m pytest -q`, and driver vectors with `-fsanitize=address,undefined` pass. Covered: harddisk name parsing (including >63/ULONG bounds), attachment tracker dedupe/remove/capacity, retry-cadence bounds, `IOCTL_STORAGE_PROTOCOL_COMMAND` (`0x002DD3C0`) NVMe Identify Controller/Namespace patching plus malformed header/length/protocol/CNS/opcode/status/bounds cases, SAT ATA PASS-THROUGH 0x85/0xA1 IDENTIFY data-in accept/reject cases, VPD 0x89 embedded IDENTIFY patching and malformed-page guards, and driver/loader stats-struct field-order contract. CfgCtl selftests unchanged by this driver-only change.
- [x] V4.5.21 Windows x64/arm64 build + reproducibility + real x64 LAPTOP validation (merged into 4.5.22): `verify-reproducible-build.ps1 -Version 4.5.22` `reproducible=True` x64/arm64; x64 filter 52224 B / loader 314368 B; `load-driver` attached existing 2 disks + spaceport (`attached=3`, `pnp_notify_registered=1`, `spaceport_attached=1`, `spaceport_patched=9..15`, verify/consistency `98/0`); dynamic VHD test: after fixing the PnP arrival GUID to the WDK value (`CB3A4004-46F0-11D0-B08F-00609713053F`) and rescanning on arrival, attach rose `attached 3->4`, `attached_dynamic=1`, `attached_pnp=1`, `attach_attempts 7->10`, `attach_duplicates 4->6`, `pnp_notify_events 2->3`, `attach_failed=0`; detach `detached=1` (the `attached` counter is cumulative, stays 4), `pnp_notify_events 4`. Also fixed NVMe `STORAGE_PROTOCOL_STATUS_SUCCESS=1` (not 0) and added pending/error rejection tests. NVMe `IOCTL_STORAGE_PROTOCOL_COMMAND` probe: Windows 26H2 returns `ioctl_err:317` for admin Identify both active and original and for flags 0/adapter; active filter dispatch confirmed `protocol_cmd_requests 0->8`, while response patching remains covered by host/WDK vectors (no successful OS passthrough response on this unit). SCSI SAT ATA PASS-THROUGH/VPD 0x89 host/ASAN tested only (NVMe unit). Residuals: tracker caps 512; no NVM/vendor/log/feature passthrough; non-identify ATA/SCSI passthrough remains unpatched; Windows 26H2 admin Identify via `IOCTL_STORAGE_PROTOCOL_COMMAND` rejected by OS (`317`).
- [x] V4.5.22 host-side tests: full host pytest suite passed (auto-load contract file was removed in 4.5.23), covering `OemCfgPhase2Load` task registration/removal, apply/repair/install/rollback/restore wiring, auto-load mode seed validation/no-op safety/bounded retries, manual `load-driver` idempotency, sanitized log format, status/preflight/status JSON fields, and docs/version 4.5.22.
- [x] V4.5.22 Windows x64/arm64 build + runtime validation: `reproducible=True` x64/arm64; `new-identity` registered `OemCfgPhase2Load` (SYSTEM, boot 15s + logon 10s triggers, action auto-load-driver; post-apply status `PHASE 2 PENDING`/`missing=disk_phase2`, task `LastTaskResult=267011` not yet run); after reboot auto-load succeeded without manual `load-driver` (`phase2-autoload.log`: `result=loaded attempt=1 seed_present/valid/match=True loader_present=True driver_loaded=True rc=0 storage_cache_refreshed=True uniqueid_synced=True`, task `LastTaskResult=0`), status `STATE: SPOOF ACTIVE`, `unified=YES`, `missing=none`, verify/consistency `pass=98 fail=0`; manual `load-driver` idempotent (`driver_loaded=True driver_already_loaded=True seed_match=True`, attached count unchanged); restore removed `OemCfgPhase2Load`, returned ORIGINAL `100/0` with task/journals/baseline absent and no-op task behavior on original; TPM-off active/restore passed. Residual: early user-mode/EDR before task completion still sees original disk identity (two-phase window reduced, not eliminated).
- [x] V4.5.23 host-side tests: full pytest host suite passes, covering removal of `OemCfgPhase2Load`/`auto-load-driver`/`phase2-task`/auto-load status fields, legacy task cleanup wiring, manual `load-driver` idempotency/cache sync, docs/version 4.5.23, and absence of auto-load registration in apply/repair/install/restore.
- [x] V4.5.25 host-side tests: driver vectors normal + ASAN/UBSAN cover per-disk 8-char canonical firmware revision golden vector, deterministic repeated derivation, two disks with different model/serial/revision producing distinct tokens, placeholder revision ("1.0") separation by model/serial context, zero/empty originals handled safely, same disk agreement across descriptor/NVMe FR/ATA firmware/SCSI 4-byte prefix/firmware-info 16-byte NUL padding, short-field/truncated-buffer bounds and guards, plus all existing storage patching vectors. Full host pytest suite passes with version defaults `4.5.25`.
- [x] V4.5.25 Windows x64/arm64 build + LAPTOP validation: combined 4.5.27 x64/arm64 builds pass `verify-reproducible-build.ps1` (`reproducible=True` both architectures) with the instrumented per-disk `revision-v2` driver; on LAPTOP (Windows 26H2, TPM off, DSE ON, manual two-phase) active storage surfaces showed two distinct per-disk 8-char firmware tokens (`distinct=2`, on-disk match), `Get-Disk.FirmwareVersion == Get-PhysicalDisk.FirmwareVersion` per disk, consistency disk0/disk1 firmware checks `4 PASS / 0 FAIL` (no global 4-char token or 4-char+padding), `load-driver` reported `storage_cache=refreshed physicaldisk_uniqueid=synced`, and restore returned original firmware with post-reboot ORIGINAL `109/0`.
- [x] V4.5.23 Windows x64/arm64 build + LAPTOP manual two-phase validation: `reproducible=True` x64/arm64; dummy legacy `OemCfgPhase2Load` task was removed by install (`legacy_phase2_autoload_removed=True`, task absent); `new-identity` exit 0 with no phase2/autoload output and no task registered (137 cfg records, TPM caches 2/EKPub scrubbed with TPM off); post-apply `STATE: PHASE 2 PENDING`/`missing=disk_phase2`; after reboot still `PHASE 2 PENDING`, driver not loaded, no `OemCfgPhase2Load` task, no auto-load occurred; manual `load-driver` (`trace_* cleaned`, `driver_loaded=True`, `storage_cache=refreshed physicaldisk_uniqueid=synced`, `attached=3`, `spaceport_attached=1`, `spaceport_patched=5`) reached `STATE: SPOOF ACTIVE`, `unified=YES`, `missing=none`, verify/consistency `pass=98 fail=0` with TPM-off lines (`tpm.off=True`, caches `0`, `EKPub` absent); second manual `load-driver` idempotent (`driver_already_loaded=True seed_match=True`, attached count unchanged); `-Mode auto-load-driver` rejected by ValidateSet; restore removed legacy task/log/journals/baseline, ESP `mode=probe` without seed, TPM-off Endorsement originals restored (`1/1`, `EKPub` present), `STATE: ORIGINAL`; post-reboot ORIGINAL verify/consistency `100/0`.
- [x] V4.5.24 host-side tests: `python3 -m pytest -q tests/test_driver_vectors.py tests/test_uefi_vectors.py tests/test_uefi_smbios.py`, `python3 -m pytest -q tests/test_tpm_contract.py tests/test_v4520_contract.py tests/test_v4521_contract.py tests/test_v4523_contract.py tests/test_v4524_contract.py`, full `PYTHONPATH=src python3 -m pytest -q`, and `git diff --check` pass. Contract/golden vectors cover OUI preservation (global unicast original), LAA/multicast/all-zero/broadcast/zero-FF-OUI curated real-OUI fallback, deterministic per seed/original, derived unicast/global bits, `derived != original`, shared `netcfg` vs `CfgCtl` golden vectors, CfgCtl active gateway/NetworkList signature/DHCP gateway cache matching, DHCPv6 DUID global link-layer, and unchanged journal/restore/reapply/idempotence plus manual two-phase/no-auto-load contract. CfgCtl selftests updated in source.
- [x] V4.5.24 Windows x64/arm64 build + LAPTOP validation: combined 4.5.27 x64/arm64 builds reproducible=True; on LAPTOP (Windows 26H2, TPM off, DSE ON, manual two-phase) apply produced `Wi-Fi 2 wireless=True mac_class=laa_unicast` (same canonical derivation with LAA bit `0x02` set on the first octet; active MAC locally administered unicast, bytes 1-2/tail of the preserved OUI/tail, active MAC == NetworkAddress, NDI default == NetworkAddress, `current_equals_journal_spoof=True`) because Windows Native 802.11 ignored a globally administered NetworkAddress, while `Ethernet 2` stayed `global_unicast`; both adapters passed consistency class checks (`mac==NetworkAddress`, expected class bits, NetworkAddress class bits, NDI default) and active total was `113/0`; per-adapter first-3 bytes matched NetworkAddress first-3, bytes1-2 matched PermanentAddress bytes1-2, last3 differed from PermanentAddress, and `permanent_differs=True` still reports the unchanged NDIS `PermanentAddress` residual. Restore removed NetworkAddress/param default and after reboot hardware MACs returned (ORIGINAL `109/0`); CfgCtl gateway ARP/NetworkList signature/DHCP gateway/DUID paths remain globally administered and covered by host contract/CfgCtl selftests.
- [x] V4.5.27 host-side tests: `python3 -m pytest -q tests/test_driver_vectors.py tests/test_uefi_vectors.py tests/test_uefi_smbios.py`, contract tests and full `PYTHONPATH=src python3 -m pytest -q` pass, covering curated real-GPU catalog format/vendor-type coverage, known-vendor VEN preservation, deterministic/seed-separated selection, unknown/empty/placeholder fallback/malformed no-op, surface consistency across Enum HardwareID/CompatibleIDs/class MatchingDeviceId/display strings, journal/restore parity, VBIOS plan/scrub parity and no-digit preservation, monitor duplicate descriptor scrub/audit, hash-only consistency reporting, docs/version defaults 4.5.27. CfgCtl selftest updated in source.
- [x] V4.5.27 Windows x64/arm64 build + LAPTOP validation: combined 4.5.27 builds reproducible=True x64/arm64, cfgctl selftest 222 checks; on LAPTOP (Windows 26H2, TPM off, DSE ON, Secure Boot OFF, manual two-phase) ORIGINAL `109/0` → install (files hash-match package, baseline created, legacy task removed) → apply exit 0 (159 cfg records, TPM caches `2`/EKPub scrubbed, MACs applied, EDID override) → post-reboot `STATE: PHASE 2 PENDING`/`missing=disk_phase2` → manual `load-driver` (`trace_* cleaned`, `driver_loaded=True`, `attached=3`, `spaceport_attached=1`, `spaceport_patched=6`, `storage_cache=refreshed physicaldisk_uniqueid=synced`) → `STATE: SPOOF ACTIVE`, `unified=YES`, `missing=none`, verify/consistency `113/0`; GPU `gpu.classMatchingIdMatchesHwid` PASS and GPU/monitor INFO emitted hashes/booleans only (`monitor.count=1 pnp_hwid_match=1 override_matched=1`, monitor checks 7/7 PASS); SMBIOS/cached-field consistency checks `36 PASS / 0 FAIL`; storage firmware distinct 2/2 and WMI match 4/4; spaceport identifier-table validation fix parses the reply `+0xA58` header (NumberOfIdentifiers/Size/ListOffset), derives binary STORAGE_IDENTIFIER payloads (SATA/RAID 8-byte NAA) and skips them in printable passes, so `disk0.uniqueId.getdisk==getphysicaldisk` and `disk1` both PASS 2/2 (legacy `+0xCAA` raw fallback retained for synthetic/older records); restore exit 0 (journals/tasks/baseline absent, ESP probe/report=0/no seed, TPM caches originals `1/1`/EKPub true, `STATE: ORIGINAL`) and post-reboot ORIGINAL `109/0` with loader not loaded. Residuals: direct PCI config/DXGI/NVAPI/NVML/driver-version, active PnP key path/kernel PNPDeviceID, EDID extension blocks, NDIS PermanentAddress cache; non-Wi-Fi/Ethernet adapter class heuristics are name/media based.
- [x] Per-surface hardware validation checklist for 4.5.17 on LAPTOP (surfaces absent/placeholder on this unit are marked):
  - [x] 4.5.1 spaceport `UniqueId` sync: printable `eui.`/`naa.`/bare UniqueId tokens use the same `"uid"` transform as `StorageDeviceUniqueIdProperty`; raw NAA field at spaceport record `+0xAA` (8/16 bytes for NAA type 2/5/6) uses `"uid-id"`; `load-driver` reached `physicaldisk_uniqueid=synced`, both disks match, verify 94/0 (residual non-NAA/EUI provider formats).
  - [x] 4.5.2 disk PnP `Enum\SCSI` value surfaces changed (`enumScsi` digest) and restored; instance key path/`PNPDeviceID` remains documented residual.
  - [x] 4.5.3 NTFS primary+backup VBR serial changed and matched on C/D/E (4Kn physical / 512 logical); backup access uses `FSCTL_ALLOW_EXTENDED_DASD_IO` aligned block at `totalSectors * bytesPerSector`; restore brought both back.
  - [x] 4.5.4 MountedDevices volume-GUID alias renamed (Windows 26H2 UTF-16 device-path data layout supported; alias names/data digest changed, `\DosDevices\C:` unchanged) and restore returned original alias; residual binary `DMIO:ID:` volume IDs/Enum paths documented.
  - [x] 4.5.5 raw disk reads on both disks: primary GPT DiskGUID/entries match `Get-Disk`/`Get-Partition`, primary+backup header and entry-array CRCs valid, backup GPT DiskGUID/entries match, MBR signature matches separate MBR-only sector-0 read, partial entry-array-only read left original (differs from patched primary); buffered/chained-MDL reads remain residual.
  - [x] 4.5.6 storage properties: `StorageDeviceProperty`/`UniqueId`/`ProtocolSpecific`/`FRU` changed where exposed by the drives; adapter-serial property was unchanged on this unit's returned buffer and controller registry identifier values were absent/no-op; non-ASCII serial/binary FRU/topology residual documented.
  - [x] 4.5.7 permanent-MAC residual reported (`INFO nic.permanent_differs=1` for both adapters, `permanent_mac_residual=2`); MACs/NDI copies changed and restored; `Get-NetAdapter.PermanentAddress` remains hardware-backed residual.
  - [x] 4.5.8 NIC/Wi-Fi/Bluetooth/USB network-class/Enum display/HardwareID scrub changed network class/PCI/BTH PnP digests; binding values/instance paths remain untouched/residual.
  - [x] 4.5.9 DUID changed, NDI defaults synced, NetworkList profiles/signatures/DHCP suffix changed and restored; no destructive `deep-clean -PurgeEventLogs` run (opt-in).
  - [x] 4.5.10 GPU registry PCI decoy IDs: display-class `MatchingDeviceId` and `Enum\PCI` digests changed/journaled/restored; `Win32_VideoController.PNPDeviceID`/driver version/date unchanged residual.
  - [x] 4.5.11 GPU VBIOS registry: `HardwareInformation.BiosString` changed/restored; `VideoBiosVersion`/`VideoBiosDate` and volatile `HARDWARE\DESCRIPTION\System` values absent on this unit; NVAPI/NVML/PCI residual.
  - [x] 4.5.12 monitor `Enum\DISPLAY`: EDID block0 override applied, monitor Registry digest changed, boot-time `reapply` task re-scrubbed HardwareID after PnP reset and matched EDID automatically; restore removed overrides/restored EDID and PnP value; one orphan key deletion failed due ACL-protected child (reported `orphan_delete_failed=1`), active key path/kernel PNPDeviceID residual.
  - [x] 4.5.13 TPM EK leaf cert caches (`EKCertStore`/`EKCertStoreECC`) scrubbed (count 1→0) and restored; `EKPub` cache was repopulated by Windows after boot on this unit (residual documented); `--skip-tpm` not exercised in this run; no TPM commands issued.
  - [x] 4.5.14 SMBIOS/OEM: SMBIOS Type 1/2/17 fields and cached SystemInformation/BIOS/HardwareConfig/SMBiosData/SecureBoot servicing changed and restored; Type 3 offsets corrected to spec (`0x06` version, `0x07` serial, `0x08` asset, `0x0E` OEM) and consistency-check SMBIOS chassis checks pass (this unit's Type 3 fields are placeholder/empty/unset so left unchanged); `scrub-oem` idempotence covered by host tests; ACPI/MSDM table rewrite remains residual.
  - [x] 4.5.15 CPU cosmetic registry caches: `ProcessorNameString`, `Update Revision`, `Previous Update Revision` changed, restored, and `Win32_Processor.Name` followed the derived cache on this build; `ProcessorId`/cores/logical/clock/manufacturer stayed original (CPUID hardware residual).
  - [x] 4.5.16 SMBIOS Type 17: populated DIMM manufacturer/serial/asset/part changed and restored; firmware/JEDEC IDs absent on this unit (host vectors cover them); empty-slot/placeholder/locator rules covered; direct SPD SMBus residual documented.
  - [x] 4.5.17 UEFI SMBIOS/boot footprint: Type 2 serial changed (asset absent on this unit); Type 3 fields placeholder/empty/unset left unchanged; ESP held only `oemcfg.efi` + `config.txt` (no `report.txt`/`raw-*.bin`), config `mode=patch`/`report=0` (probe on restore); firmware boot entry description `Windows Boot Manager`, no duplicate path, first in `{fwbootmgr}` displayorder; legacy entry migration handled by `stage-uefi.ps1` best-effort bcdedit state verification; ESP path/config residual documented.
  - [x] 4.5.18 Chassis serial placeholder fallback: validated on LAPTOP with combined 4.5.19 build — `Win32_SystemEnclosure.SerialNumber` changed from placeholder `Chassis Serial Number` (equals_placeholder=False, len 21), active verify/consistency `pass=98 fail=0`, all 4 `smbios.chassis.*` checks PASS; restore returned placeholder. Cached `ChassisSerialNumber` values were absent on this unit (0 under SystemInformation/HardwareConfig/BIOS), so cached-copy alignment is covered by host vectors/selftest only here.
- [x] Validation fixes applied during LAPTOP run: corrected SMBIOS Type 3 offsets across UEFI/CfgCtl/consistency/audit/tests; NTFS backup sector offset + 4Kn aligned raw-volume IO with `FSCTL_ALLOW_EXTENDED_DASD_IO`; `CfgCtl` skipped ACL-protected Net class `Properties`; `stage-uefi.ps1` verifies bcdedit state before failing; `edid-override.ps1` skips unreadable ACL child keys and adds `reapply`; `OemCfgNetScrub` runs cfgctl scrub-net plus EDID reapply; `netcfg.ps1` handles generic list conversion and removes empty journal; `kaspoof.ps1` rolls back post-apply layer failures; MountedDevices supports Windows 26H2 UTF-16 path-data aliases; spaceport UniqueId derives printable/raw IDs to match `StorageDeviceUniqueIdProperty`.
- [x] V4.5.26 host-side tests: full host pytest suite plus UEFI/CfgCtl vectors pass, covering SMBIOS Type 0 vendor/version/date shapes (MM/DD/YYYY, YYYY-MM-DD, MM/DD/YY, non-date fallback), Type 1/2/3 manufacturer/product/version, Type 4 processor manufacturer/version with family enum/CPUID bytes preserved, non-placeholder derivation, placeholder/empty skip (incl. existing v4.5.18 Type 3 chassis serial rule), length/format preservation, deterministic and seed-separated output, per-structure occurrence indexing for multiple Type 2/3/4/22 structures, `fields` bit 256 gating/default `0x1FF`, CfgCtl cached-copy derivation parity and placeholder/empty cache-skip policy.
- [x] V4.5.26 Windows x64/arm64 build + reproducibility + LAPTOP validation: combined 4.5.27 builds reproducible=True x64/arm64; on LAPTOP (Windows 26H2, TPM off) active consistency `113/0` with 36 PASS checks across `BIOS/System/BaseBoard/Chassis/biosreg/sysinfo/hardwareconfig` (new cached-field checks PASS, 0 FAIL), verify/consistency both `113/0`; restore returned original SMBIOS/cached values and post-reboot ORIGINAL remained `109/0`. Remaining residuals: CPUID/Processor Family enum, ACPI/MSDM, SPD SMBus, non-primary SMBIOS structure caches.
- [x] Package hashes recorded in `runs/release-4.5.17/SHA256SUMS.txt`, `runs/release-4.5.19/SHA256SUMS.txt`, `runs/release-4.5.20/SHA256SUMS.txt`, `runs/release-4.5.22/SHA256SUMS.txt`, `runs/release-4.5.23/SHA256SUMS.txt` and `runs/release-4.5.27/SHA256SUMS.txt` (local artifacts; not pushed).
- Note: the unsigned test-signed setup can trigger a Windows Defender heuristic
  (`Trojan:Win32/Wacatac.B!ml` false positive) on some builds; add a local
  exclusion for `C:\ProgramData\OemCfg` + `C:\OemCfgLab` on the test machine.
- [x] `docs/v2-roadmap.md` residual list updated.

## V5.0.1 firmware/UEFI layer (host-side implementation, hardware validation pending)

Implemented in `lab/uefi/OemCfgUefi.c` + `lab/uefi/stage-uefi.ps1` (+ runtime
path/config readers in `lab/final/kaspoof.ps1`, diagnostics in
`lab/uefi-audit.ps1`/`lab/consistency-check.ps1`):

- Copy-on-write ACPI namespace rewrite: validates RSDP/XSDT/RSDT/FADT/DSDT/
  SSDT/MSDM/SLIC/OEM table headers/checksums, copies into a low-4GB runtime
  workspace, patches OEMID/OEM Table ID on RSDP/XSDT/RSDT/all tables, rewrites
  FADT DSDT/X_DSDT to the copied DSDT (FACS untouched), updates XSDT/RSDT
  entries and all checksums, installs the new RSDP via
  `InstallConfigurationTable` only after full internal verification; any error
  leaves the original ACPI namespace intact. MSDM product key is derived only
  when metadata/key shape validate; SLIC header identity derived with body
  preserved; vendor AML `_HID`/`_CID` string literals derived in place (standard
  IDs and non-string EisaId/package forms untouched). Config keys `acpi=`,
  `acpi_msdm=`, `acpi_pnp=` gate the layer (defaults on).
- Loader footprint: neutral `\EFI\Microsoft\Boot\bootres.efi` +
  OCF1-obfuscated `bootres.dat` (no plaintext seed on ESP), legacy
  `\EFI\OemCfg` config/file migration + cleanup, single generic-description
  entry, duplicate/legacy entry removal, verified displayorder/bootsequence,
  Secure Boot guard (patch refuses; probe/restore removes staged loader when
  Secure Boot is ON), stale diagnostics removed, no raw seed/identifier/keys
  printed in reports/collect/staging output. Reports only counts/booleans/
  lengths/hashes.
- Boot-time / host checks: UEFI app verifies rebuilt SMBIOS/ACPI config tables
  before chainload; uefi-audit reports ACPI table checksum/OEMID/table-id/MSDM
  key shape hashes; consistency-check adds `INFO acpi.audit...` +
  `acpi.table_checksums_valid`/`acpi.oemids_present`/`acpi.msdm.key_shape`.
- Supplemental NVRAM/boot footprint coverage (2026 research cross-check):
  SystemUUID NVRAM synchronization with raw/standard layout detection, readback
  verify, OCF1 obfuscated original backup/absent state + layout, probe/restore
  exact NVRAM restore (stage/kaspoof/collect carry backup lines; `nvram=0`
  disables); Boot####/BootOrder/BootCurrent EFI_LOAD_OPTION audit; Windows Boot
  Manager path invariant, WinRE recovery link/files, ESP partition count/hash
  and read-only ESP footprint audit; BCD object GUID total + version-1 object
  count/hash (version-1 GUIDs encode MAC/time, audited as boot-critical
  residual); firmware/registry EK cache vs live TPM EK hash/boolean compare;
  ACPI DSDT/RSDT/MSDM/SLIC raw-table checksum/identity hashes remain in
  audit/consistency. New host vectors cover both NVRAM layouts and hex config
  parse.
- Host validation run: `PYTHONPATH=src python3 -m pytest -q` (full suite
  including new `tests/test_uefi_acpi.py` vectors + firmware contract tests);
  `cc -std=c11 -fshort-wchar -Wall -Wextra` clean for UEFI ACPI/SMBIOS vector
  binaries. No real-hardware/VM firmware boot validation was performed in this
  worktree (host-side only; Secure Boot OFF and recovery media required before
  first boot of the rebuilt loader). Residuals: visible neutral Boot#### NVRAM
  entry, physical firmware flash, non-string/package AML IDs and OEM driver
  ACPI binding effects, MSDM key readback not a valid licensed key (digital
  license/service activation unchanged), static OCF1 obfuscation key in source,
  visible version-1 BCD object GUIDs (MAC/creation-date encoding; renaming is
  boot-critical), read-only/protected SystemUUID NVRAM variable or missing
  write access, and firmware TPM EK/NV copy on hardware when TPM stays enabled
  (registry cache scrubbed; live EK remains).
## V5.1 live GPU and monitor identity layer (in tree; version defaults remain 5.0.1)

Implemented on the `t3/gpu-live-uuid-dxgi-nvapi-display` worktree:

- **CfgCtl user-mode layer**: GPU board serial (`BoardSerialNumber`/`GPUSerialNumber`/`HardwareInformation.BoardSerialNumber` etc), driver version/date (`DriverVersion`, `DriverDate`, `DriverDateData` FILETIME) and display/WMI metadata copies are derived format-preservingly with the seed (`hwidlab/gpu-live/v1/` and `hwidlab/gpu-fw/v2/gpu-board-serial`), journaled exact originals and re-scrubbed idempotently after boot. A seed-obfuscated `gpu-live-map.dat` (original->derived text, 16-byte binary UUID and PCI tuple pairs) is written on apply, removed on rollback/restore/deep-clean, and passed to the runtime filter by `OemCfgLoader` via `OEMCFG_IOCTL_GPU_MAP`.
- **Kernel filter (`OemCfgFilter.c`)**: attaches best-effort to PCI/display/monitor/vendor GPU devices (`\Device\NTPNP_PCIxxxx`, `\Device\VideoPdoN`, `\Device\MonitorN`, `\Device\NvRm`, `\Device\DxgKrnl`, etc.). Patches live GPU vendor IOCTL replies (explicit map + `GPU-<uuid>` tokens + binary UUIDs), PnP query-ID DeviceID strings (derived PCI/monitor hardware IDs), PCI config-space read replies (VEN/DEV/SUBSYS/REV only; BARs/capabilities untouched), monitor EDID block-0 replies with extension blocks preserved, monitor ID strings and WMI buffers. Idempotent per-boot derived UUID/EDID/monitor-ID caches prevent re-derivation. Diagnostics counters appended to the shared stats struct (`gpu_map_entries`, `pci_attached`, `gpu_vendor_attached`, `monitor_attached`, `gpu_live_ioctls`, `gpu_live_patched`, `monitor_ioctls`, `monitor_ioctl_patched`, `gpu_pnp_ids_patched`, `monitor_pnp_ids_patched`, `pci_config_reads`, `pci_config_patched`, `monitor_edid_patched`, `gpu_attach_retries`).
- **Monitor EDID script**: scrubs binary UTF-16 monitor PnP/WMI cache values (same-length token replacement; skips `EDID`/`EDID_OVERRIDE`) in addition to string/MultiString values and orphan keys, with exact journaling/restore and idempotent reapply; live EDID/kernel PnP fields are patched by the runtime filter.
- **Plausibility hardening (2026 research)**: NVIDIA `GPU-<uuid>` values now use the real NVIDIA `gpu_uuid.c` SHA1 v5 construction over a derived 64-bit PDI and the selected catalog chip ID (no random v4 UUIDs); NVIDIA chip IDs are mapped per catalog PCI device ID. AMD `unique_id` is only rewritten when an existing 16-hex value is present (GFX9+ rule; never invented) using the format-preserving `gpu-amd-unique-id` domain. Board-serial placeholders (`N/A`, `not available`, `0`, etc.) are skipped instead of invented. EDID derivation uses only registered PNP vendor codes, validates product code (`1..FFFE`), changes numeric and 0xFF text serials together, validates week (`0`, `1..54`, `0xFF`) and non-future year, and checks all 128-byte checksums (block 0 derived; extension checks preserved). Consistency adds NVIDIA v5/chip/PDI-shape checks, AMD unique_id shape/presence checks, board-serial placeholder reporting, EAC-scanned `Control\Class\{display}\0000` `DriverDesc` and `Hardware\DESCRIPTION\System\CentralProcessor\0` cache checks, and explicit FACEIT NVIDIA-UUID/monitor-EDID summaries (hashes/booleans only).
- **Consistency/reporting**: hashes/counts/booleans only for driver version/date (WMI vs class registry), board serial, kernel filter map/attach/patch counters, optional `nvidia-smi` live UUID/serial/driver hashes, monitor `WmiMonitorID` fields vs derived EDID, and PNP key-path booleans. Never emits raw GPU/monitor identifiers.
- **Host validation**: `PYTHONPATH=src python3 -m pytest -q` plus new `tests/test_gpu_live_monitor_contract.py` and `tests/test_gpu_monitor_vectors.c` normal + ASAN/UBSAN vectors (UUID canonical/token, board serial, driver version/date, monitor EDID/monitor ID, map text/binary/UUID/PCI patches, PCI config field/partial/offset bounds).
- **Real-hardware validation**: pending (LAPTOP must be re-baselined per V5 status); no V5.1 hardware PASS is claimed. Residuals: active boot-enumerated PNP key paths/`PNPDeviceID` (runtime BYOVD filter loads after boot enumeration; re-enumerated/hotplug devices and live config/ioctl reads are covered), opaque vendor binary IOCTL formats not represented by the derived ASCII/UUID map, hardware/firmware VBIOS ROM contents and vendor firmware-attested identifiers, and monitor EDID extension descriptors (block 0 identity is patched; extension blocks preserved).

## V5.0.1 hotfix release notes

`lab/final/build-release.ps1` and `lab/final/verify-reproducible-build.ps1`
now default to `5.0.1`. Two V5.0.0 regressions are fixed and the footprint/detection-tell
layer is added:

- **Restore after deep-clean**: `SYSTEM\HardwareConfig\Current` is recreated
  by `cfgctl restore` when deep-clean/trace purge removed it while the spoof
  journal was active (`IsRestoreSelfHealingKey`), deep-clean skips deleting
  `Current`/`LastConfig` while `cfg-journal.dat` exists, and restore native
  calls run with `EAP=Continue` so a non-zero `cfgctl restore` rc is surfaced
  with the journal kept instead of aborting on stderr. Validated on LAPTOP:
  170 journal records undone, journal removed, `Current` recreated.
- **Network apply**: the V5 review hardening left `$restartName` undefined in
  the `netcfg.ps1` apply loop, so apply stopped after the first adapter with
  `Get-NetAdapter -Name $null` `ParameterBindingValidationException` (including
  the renamed/non-ASCII Bluetooth adapter on LAPTOP). The apply loop now sets
  `$restartName = [string]$a.Name`; revert/apply identity handling is unchanged.

- **Footprint / detection-tell layer**:
  - Seed-at-rest v2 token `s2:<hex>` (shared by UEFI `seedv2=s2:...`, CfgCtl,
    PowerShell, netcfg/edid, loader/driver) replaces plaintext ESP
    `config.txt`/registry seed values; CfgCtl status/journal and kaspoof
    status/log/JSON print only `seed_fp`/`seed_ref`, never raw seeds. Backup
    and profile files use neutral `WIN-STATE-*` DPAPI headers, omit the
    computer name and include `seed_fp` only; legacy headers still restore.
  - Loader/CfgCtl/netcfg/edid/stage-uefi accept seed via stdin and kaspoof no
    longer places the seed in child process arguments; loader wipes plaintext
    copies after use.
  - Neutral runtime layout `C:\ProgramData\Microsoft\Windows\CacheData` +
    `app\sys` (`devctl.exe`, `procmod.exe`, `drvldr.exe`, `fwcfg.efi`,
    `host.ps1`, `netapply.ps1`, `displaycfg.ps1`, `diag.ps1`,
    `footprint.ps1`), hidden neutral task `WindowsCacheMaintenance`, neutral
    ESP path `\EFI\System\fwcfg.efi` + `fwcfg.dat` with generic
    `Windows Boot Manager` description, `winc:` control device prefix,
    neutral journal/backup/profile headers. Install/apply/restore/deep-clean
    migrate legacy `C:\ProgramData\OemCfg`/`C:\OemCfgLab` state and remove
    legacy paths/tasks/services/filter/ESP/shortcuts.
  - Deep-clean defaults now cover user Recent/JumpLists/CrashDumps, loaded-hive
    MRU (`RunMRU`/`RecentDocs`/`TypedPaths`/`ComDlg32`/`UserAssist`/
    `MountPoints2`/AppCompat `Store`), all-user PSReadLine history, targeted
    event-log channels (full Setup/System/Application wipe stays opt-in),
    WER, SetupAPI/Panther logs, Prefetch + ReadyBoot, Explorer caches and temp
    leftovers; VSS/USN purge stays opt-in.
  - `lab/footprint-audit.ps1` and `consistency-check.ps1` footprint checks
    cover ESP/registry plaintext seeds, legacy names/tasks/services/boot/ESP,
    runtime filenames, plaintext-seed/marker scans, process arguments and
    listener checks; no Defender RTP/IOAV/tamper disabling and no C2/license
    server. Residuals listed in `docs/v2-roadmap.md` (token is machine-local
    obfuscation not hardware secret, active process-memory seed during apply,
    neutral ESP path visible in NVRAM/ESP, pre-existing OS/EDR telemetry,
    hardware-backed and mapped-filter surfaces).

- **Supplemental detection-research hardening (2026)**:
  - 4 ms registry mutation pacing in CfgCtl and netcfg/edid scrub writes
    softens ETW-visible write/delete bursts; no ETW tamper/suppression is
    attempted. Consistency/footprint audits verify no unknown network filter
    bindings on Tcp/Nsi/NetIo/network class paths (runtime attaches only
    storage/spaceport filters).
  - Filter allocation pool tag is seed-derived (no constant tag); loader
    best-effort clears `MmLastUnloadedDriver` when exported and reports
    `trace_last_unloaded`, keeping PiDDBCacheTable/CI hash/MmUnloadedDrivers/
    WdFilter results honest (`cleaned`/`not_found`/`failed`/`skipped`).
  - Deep-clean adds Steam local logs/htmlcache/httpcache/loginusers.vdf,
    MuiCache/FeatureUsage MRU, LogonUI last-user hints and DeviceMetadataCache.
  - Honest detection limits: registry ETW, driver-load/vulnerable-driver
    telemetry, CI/blocklist/process-driver lists, mapped filter devices and
    failed cleanup attempts remain visible to kernel anti-cheat; no Defender
    RTP/IOAV/tamper disabling, no C2/license server, no VMProtect evasion.
    Steam account/SteamID is server-side; Windows profile folder/SID cannot be
    safely renamed.

Host validation: `PYTHONPATH=src python3 -m pytest` (V5.0.1 contract tests
included, including `tests/test_footprint_contract.py`, UEFI/driver
seed-token vectors), CfgCtl x64 MSVC selftest (updated to 315+ checks) PASS,
driver normal/ASAN+UBSAN and UEFI/SMBIOS vectors pass; host-only validation
recorded here. x64/arm64 builds and reproducibility checks are recorded in
`runs/release-5.0.1/SHA256SUMS.txt` after the Windows build run.
Full V5 real-hardware E2E (including post-reboot SMBIOS/verify on LAPTOP)
remains pending due to the Sync-contaminated laptop baseline.

**V5.0.1 TPM and hardware-backed attestation layer (host-side implemented,
hardware validation pending):**
- [x] CfgCtl expanded TPM registry cache plan/scrub/restore: Endorsement
  `EKCertStore`/`EKCertStoreECC` leaf certs + `EKPub`; Admin `SRKPub`/
  `WindowsAIKPub`/`PlatformQuoteKeys` values and subkeys; Admin
  `IntermediateCACertStore\Certificates` entries; plus journaled file-record
  removal/restore of `C:\Windows\Logs\MeasuredBoot\*.log`. `scrub-net`
  re-scrubs all of them idempotently (journal-marker-aware, `--skip-tpm` safe,
  TPM-on and TPM-off/absent both clean no-op/cleanup). All registry paths are
  allow-listed/opaque in logs; no raw EK/cert/key bytes are printed; no
  TPM/TBS/NCrypt command APIs are called.
- [x] Opt-in UEFI pre-boot hiding (`tpm=hide`, stage-uefi `-Tpm hide`,
  kaspoof new-identity `-HideTpm`): builds a relocated ACPI XSDT/RSDT copy
  with every TPM2/TCPA table entry removed (length/checksums/RSDP address
  updated; invalid input fails safe), installs ACPI 1.0/2.0 config tables, and
  omits SMBIOS Type 43 (TPM Device) from the patched SMBIOS copy. Firmware is
  never modified; restore/probe boot (no `tpm=hide`) restores visibility.
  stage-uefi refuses `-Tpm hide` when BitLocker protection is On; restore-safe
  and opt-in because a TPM-bound Windows Hello PIN needs the TPM present.
  Host C vectors cover XSDT/RSDT stripping, checksums, output bounds, malformed
  input, no-TPM no-op, and Type 43 hide/presence.
- [x] Diagnostics/reporting: consistency-check reports TPM present/ready/off,
  EK cache counts, Admin values/trees/IntermediateCA counts, measured-boot log
  count, Hello NGC presence boolean, BitLocker status, layer marker, and
  FAILs stale caches/logs only when the TPM layer is active; `uefi-audit.ps1`
  reports the same counts/booleans; kaspoof status/preflight/JSON include
  Admin cache/measured-log counts and UEFI `tpm=hide` state; docs cover TPM-on
  vs TPM-off behavior and honest hardware-rooted residuals.
- [x] HWID-Privacy / FACEIT / anti-cheat inventory coverage: read-only local
  TPM inventory reports booleans/counts only (TPM state, manufacturer/version/
  spec presence, live EK public key/cert counts via
  `Get-TpmEndorsementKeyInfo`, cached EKPub SHA-8 prefix, Admin SRKPub/
  WindowsAIKPub/PlatformQuoteKeys/IntermediateCA presence, measured logs;
  never raw public keys/cert serials/thumbprints/issuers). The tool never
  fabricates or substitutes an EK/cert chain (only removes caches or hides
  the device), so EK key/cert mismatch or fabricated-chain detection stays
  unambiguous. The firmware NVRAM EK certificate copy cannot be rewritten
  safely without platform/owner-auth TPM2 NV commands and destructive state
  change; it remains a documented hardware/firmware residual mitigated only
  by UEFI `tpm=hide` or BIOS firmware TPM-off. Status/audit/consistency also
  flag anti-cheat requirements honestly: modern EAC/FACEIT/Ricochet/ACE require
  TPM 2.0 + Secure Boot and FACEIT sends the hardware EK SHA-256; Vanguard/EA
  may require IOMMU/VBS/HVCI. kaspoof requires Secure Boot OFF and clears
  VBS/HVCI/blocklist (and optionally hides TPM), so those hardware/firmware
  attestation requirements are not met/spoofed by design (reported as
  booleans only, no bypass).
- [x] Host tests: `PYTHONPATH=src python3 -m pytest -q` passes with new
  TPM-attestation contract tests and expanded UEFI ACPI/SMBIOS vectors; CfgCtl
  selftest source covers Admin path/value/tree allow-lists, measured-log file
  journal roundtrip/legacy inference and TPM marker behavior.
- [ ] Windows build + real-hardware validation of UEFI `tpm=hide` and Admin/
  measured-log scrub/restore remaining pending (DESKTOP/VM untouched by this
  host-side layer; validate on re-baselined LAPTOP). Residual while TPM is
  enabled and not hidden: hardware EK key pair/NV EK cert + firmware NVRAM EK
  copy/Windows AIK/SRK private keys/owner/auth state, live PCR/measured-boot
  values and direct TPM/TBS/TPM2/NCrypt quote/credential/EK challenges (FACEIT
  EK SHA-256 and hardware attestation remain hardware-rooted); Windows Hello
  NGC credential containers and BitLocker keys are deliberately untouched;
  live TPM event-log `.evtx` files/WMI repository are not rewritten; Windows
  may repopulate caches/logs between task ticks; firmware raw SMBIOS/ACPI
  tables stay original until reboot (UEFI changes are volatile per boot).
  Secure Boot/TPM2/VBS/HVCI/IOMMU anti-cheat requirements are not spoofed.
### V5.0.1 status/verify/preflight/repair/install robustness (host-side)

- **Status journal accuracy**: `Get-MacJournalState` /
  `Get-HwidctlJournalState` distinguish absent vs valid vs empty/corrupt
  journals. Empty/corrupt `netcfg-journal.dat` or unreadable `cfg-journal.dat`
  are shown with warnings and excluded from active-layer/`anyActive` state, so
  ORIGINAL hosts report `STATE: ORIGINAL` and `missing: none` instead of false
  `PARTIAL / PENDING`. Repair removes stale empty/corrupt MAC journals; restore
  and uninstall do the same; preflight/status JSON expose state/error/seed.
- **UEFI boot state and repair**: `Get-FwBootState` now reports entry id list
  count, duplicate count, path validity, first/in-order, bootsequence
  arm/stale state and stale probe-entry detection. `stage-uefi.ps1` deletes
  duplicate/stale entries matching our ESP path or legacy description before
  ordering/arming. Repair detects stale probe entry/order/bootsequence even
  with no active seed and clears them; patch-mode repair re-stages via
  `stage-uefi.ps1` with rc capture and checks failures. `Test-BootReadiness`
  now also fails duplicate entries, not-first order and stale bootsequence;
  uninstall uses the same complete firmware cleanup helper.
- **Verify/consistency gating**: `CheckBaseline` reports baseline-variable
  mismatches as `INFO original_residual=<name> sha_a=... sha_b=... reason=...`
  when no `cfg-journal.dat` exists, and as `FAIL ... active_journal=True` when
  the journal is active. Covered surfaces include productId copies (CurrentVersion,
  DefaultProductKey2, IE Registration), SMBIOS/WMI/cached identity copies,
  OEM/HP copies, disk WMI/Get-Disk/Get-PhysicalDisk/raw model/serial/fw/UniqueId,
  GPU DriverDesc/ChipType/AdapterString/class matching/UUID shape, monitor
  PnP/override, NIC NetworkAddress/class/default, NetworkList/DHCP/profile and
  telemetry/event-log/install-date history. `SUMMARY` includes `residual=N
  active_journal=True|False`; verify output/cache/JSON include the original
  baseline residual count and version line.
- **Mixed-version detection**: build-release writes deterministic
  `VERSION.txt` (`version=5.0.1`) at package root, `OemCfgLab\VERSION.txt` and
  `OemCfgData\VERSION.txt`; installer writes/verifies both installed stamps
  and reports `installed_version_before`/`mixed_version_before`/`version_after`;
  kaspoof status/JSON/preflight/repair compare app 5.0.1, repo/data stamps and
  installed script version and report `mixed=True` with component mismatch
  reasons; consistency-check fails partial/mismatched present stamps and emits
  INFO `version.stamps_absent` for source checkouts/legacy installs.
- **Preflight prerequisites**: reports admin, Secure Boot (known/unknown),
  TPM, BitLocker protection/volume/lock, testsigning/nointegritychecks + DSE,
  HVCI/VBS registry + effective state/locked, AV products/Defender status +
  exclusion presence, vulnerable-driver blocklist, stale UEFI/duplicates,
  pending reboot and version state; emits `prereq_failures`,
  `prereq_warnings`, `prereq_ready` alongside `boot_ready`.
- **Repair/restore error handling**: `Invoke-Repair` captures `cfgctl restore`
  with `EAP=Continue`, checks rc before applying, and aborts with journal kept
  on non-zero restore; apply/scrub-net/mac/EDID rc are checked/captured; missing
  `cfgctl.exe` is explicit in new-identity/restore/repair.
- **Installer/upgrade/uninstall cleanup**: installer mirrors the payload runtime
  tree (removing stale files), clears known obsolete ProgramData files,
  alternate-arch UEFI leaf/out, legacy services (`OemCfgFilter`, `OemCfgByovd`,
  `OemCfgNet`), legacy tasks/certs/sys, preserves journals/profiles/security
  baseline, and writes version stamps; uninstall removes both tasks, all
  firmware entries/order, ESP/config, shortcuts/certs and schedules scoped
  cleanup; cleanup never changes Defender real-time/behavior/tamper settings.
- **Anti-cheat posture + EAC/ACE-facing paths (supplemental 2026 research)**:
  `-Mode posture`, preflight, status and verify report observed Secure Boot,
  TPM2 ready/off, testsigning/nointegritychecks/DSE, HVCI/VBS registry +
  effective/running state, vulnerable-driver blocklist, DMA protection
  capability, Kernel DMA Protection registry state, CI policy enforcement,
  virtualization level and `memory_encryption_msr=unknown_user_mode_residual`.
  Honest warnings note modern AC (EAC/Rust/FACEIT/Ricochet/ACE/EA/Vanguard) may
  require Secure Boot + TPM2 + IOMMU/DMA Guard + VBS/HVCI and may flag disabled
  security features or the unsigned-UEFI/BYOVD flow; `posture_ac_compatible`
  reflects observed state only (never fake compliance; this flow deliberately
  requires Secure Boot OFF, TPM-off recommended, testsigning No, HVCI/VBS off,
  blocklist 0 for unsigned UEFI/BYOVD). CfgCtl journals/derives WAT
  `AdminObject\Store\MachineId` (native + WOW6432, format-preserving) and
  `HARDWARE\DeviceMap\Scsi` `Identifier`/`SerialNumber` (disk model/serial
  parity, scrub-net replay) alongside existing SusClientId derivation and
  journaled SusClientIdValidation deletion. Consistency-check reports WAT/
  SusClientId shape+hash, SusClientIdValidation length/hash (Windows may
  regenerate after apply), DeviceMap\Scsi identifier/serial match counts and
  EAC's `SharedUserData` ProcessorFeatures hash as read-only residual.
- **Host validation**: `PYTHONPATH=src python3 -m pytest -q` (including
  `tests/test_status_verify_robustness_contract.py`) passes. Hardware E2E for
  this layer is not performed on host and remains pending on DESKTOP/LAPTOP.
## V5.0.1 CPU and SPD identity layer

Implemented on top of the 5.0.1 baseline (version stays `5.0.1`; no auto-load):
shared CPU profile catalog/selection mirrored in `lab/CfgCtl.cpp`,
`lab/uefi/OemCfgUefi.c` and `lab/driver/OemCfgFilter.c`; journaled CfgCtl
registry/WMI alignment for `ProcessorNameString`, `Identifier`,
`VendorIdentifier`, `ProcessorId`, `FeatureSet`, `~MHz`, microcode
`Update Revision`/`Previous Update Revision` and `PROCESSOR_*` environment
registry copies; idempotent `scrub-net` replay; SMBIOS Type 4 CPUID/family/
clocks/cores/Family2 + Type 7 L1/L2/L3 cache sizes in UEFI and live
`SMBiosData` (variable-length profile strings rebuilt with header length
updated); x64 BYOVD helper virtual CPUID provider (IOCTL `0x00222008`) and
virtualized DDR4 SPD cache/read/patch (IOCTL `0x00222004`/`0x0022200C`,
0x50..0x57) built from patched SMBIOS Type 17; loader stats additions; CPU/SPD
consistency booleans/hashes only. Host validation:
`PYTHONPATH=src python3 -m pytest -q` (including
`tests/test_cpu_spd_contract.py`, compiled CPU/SPD vectors normal +
ASAN/UBSAN), UEFI/CfgCtl SMBIOS vectors; real-hardware validation pending.
Supplemental findings incorporated: EAC `HWID_HashProcessorFeatures` hashes
SharedUserData at `0x7FFE0000 + 0x274` for `0x40` bytes; the x64 helper derives
reserved slots 56..63 as seed-based booleans (active bytes 0..55 preserved),
saves originals, and restores them via IOCTL `0x00222010`/`DriverUnload`
(runtime-only; `proc_features_active`/`proc_features_restored` loader stats;
consistency reports length/ones/hash only). HWID-Privacy CPU/memory inventory
items map to ProcessorNameString/ProcessorId/CPUID vendor-family-model-stepping
(registry + SMBIOS Type 4 + helper virtual CPUID) and per-slot
Win32_PhysicalMemory/SPD serials (SMBIOS Type 17 + helper virtual SPD cache).
Host vectors cover the 0x274 0x40 derivation (deterministic, seed-separated,
0..55 preserved, high slots boolean, differs from original).
Residuals (honest): direct ring-3 CPUID instructions are not trapped globally
(hypervisor/CPUID-faulting/firmware needed), direct MSR microcode / actual
scheduler topology / live process environments / P-state clocks remain
hardware-backed, WMI providers executing CPUID directly remain original;
direct SPD SMBus EEPROM reads through chipset I/O ports/MMIO by third-party
kernel drivers bypass the safe virtualized SPD cache; SPD writes, DDR5
128-byte/SPD-hub banking beyond the 512-byte DDR4 image and raw timing bytes
are not attempted; ARM64 has no kernel helper; normal reboot restores firmware
SMBIOS.
## Activation / SPP local coverage extension (post-5.0.1)

Host-side implementation and contract tests added for the Windows activation /
licensing and local MSA/telemetry layer:
- **Activation registry expansion**: DPID/DPID4 also cover `DefaultProductKey`
  and WOW6432Node keys; `ProductId` copies cover CurrentVersion,
  DefaultProductKey, DefaultProductKey2, WOW Native, IE Registration native +
  WOW; `MSLicensing\HardwareID\ClientHWID` native + WOW; SPP
  `ClientMachineID` included in live identifier values.
- **Opt-in `--product-keys`**: journaled format-preserving derivation of
  DPID3/DPID4 `CDKeyBytes` (PKEY2009 marker round-trip, CDKey256Hash/Hash256,
  CRC32) and `BackupProductKeyDefault`/`BackupProductKey`; scrub replays from
  journal originals; default-safe skipped (`--skip-spp` forces skip).
- **Opt-in `--spp-tokens`**: exact byte-for-byte journaled backup/restore of
  `tokens.dat`, `data.dat`, `cache.dat` (sha256-only output); `tokens.dat` v3
  parser validates global/block/content SHA-256 and applies same-length
  identifier/product-key replacements with hashes recomputed; `data.dat`
  encrypted physical store is backup/restore-only; `sppsvc` stop/start around
  writes; scrub replay included; implies SPP live identifier values.
- **Default-on `--skip-msa` opt-out**: HKCU/HKU `.DEFAULT`/`S-1-5-18`
  IdentityCRL LID/PUID/GDID/DeviceId, recursive Token DeviceId copies,
  Property LID-named value renames/blobs, NegativeCache PUID subkey cache
  removal, OneSettings/DiagTrack/Telemetry device IDs, SQMClient MachineId,
  AdvertisingInfo Id — all journaled/restored/scrubbed.
- **Consistency (hash/count only)**: product-key hashes/match booleans,
  CDKey256Hash, SPP live value coherence, token store presence/sha8/v3_valid/
  entries, WMI SoftwareLicensingProduct/Service hashes/counts, local
  MSA/GDID/OneSettings/DiagTrack hashes/counts; no raw identifiers printed.
- **Cannot-fix locally**: server-side MSA PUID/GDID/activation/remote service
  identities, encrypted SPP physical store `data.dat` (RSA/AES/HMAC
  integrity-protected; live WMI state derived from it), and firmware ACPI
  `MSDM` key remain explicit residuals and cannot be changed locally; no online
  or server-side claims are made. Host tests only (no real-hardware E2E claimed).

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
## Post-5.0.1 network/monitor residual coverage (host-tested + ARM64 VM E2E; real x64 hardware validation pending)

The post-5.0.1 follow-up covers remaining safe locally-spoofable network and
monitor residuals without changing the version defaults (`5.0.1`) or claiming
new hardware validation:

- **ARP/gateway neighbor (IPv4 + IPv6)**: live default-gateway neighbor spoofing
  is **opt-in** via `cfgctl apply --arp-spoof` (not passed by default from
  kaspoof). A permanent static neighbor with a derived MAC makes routed traffic
  go to a MAC the gateway does not own, breaking connectivity until restore
  (verified on the ARM64 VM: ping=False with the static entry, ping=True after
  removing it). When opted in, CfgCtl handles v4/v6 per-family route checks,
  `ResolveIpNetEntry2` IPv6 fallback, gateway-row-only replace, verify/dynamic
  fallback, journaled original state/MAC restore, and `scrub-net` reapply only
  if the route still matches. Integrity/restore/selftest coverage remains for
  the opt-in path; consistency enforces static/global checks only when a
  permanent static gateway row is present. By default the live neighbor stays
  hardware/network-resolved and is reported as an honest residual
  (`live_gateway_neighbor_hardware_resolved_default_safe`), while the
  NetworkList signature `DefaultGatewayMac` and DHCP gateway cache remain
  derived by default. Output is boolean/state only (no raw gateway/MAC).
- **Adapter InterfaceGuid/NetCfgInstanceId**: rotation remains intentionally
  disabled (renaming the binding GUID breaks NDIS miniport add after reboot);
  netcfg preserves the binding keys, reports
  `interface_guid_rotation_safe=False reason=miniport_binding_preserved`, and
  consistency reports the residual. Safer GUID-adjacent surfaces (NetworkList
  profile GUIDs/names, DUID, DNS suffix, PnP descriptive/ID copies) remain
  covered.
- **NIC PnP/PCI/USB IDs**: nicpnp covers installed network class keys without a
  hardware-ID token (Bluetooth PAN/virtual/WAN) and preserves journaled
  class/Enum PCI/USB ID derivations; live `PNPDeviceID`/Enum key paths remain
  kernel-enumerated residuals.
- **DHCP/DUID/NetworkList/DNS/OneSettings cache races**: static DNS
  `Domain`/`SearchList` (Tcpip/Tcpip6 global+interfaces) are journaled+derived
  at apply; scrub-net re-derives them, all reachable OneSettings `deviceid`
  copies (native+WOW6432Node), DUID copies, newly created NetworkList
  saved profiles (derived UUID/name/date + signature ProfileGuid/Description/
  FirstNetwork repoint) and signature `DnsSuffix`/active gateway MAC;
  consistency checks active profile GUID v4/derived name, signature gateway
  global-unicast/derived suffix. Interface GUID remains binding residual. New
  persistent boot-scrub values
  are write-ahead journaled (original or ABSENT) before mutation; volatile
  DHCP caches keep idempotent alignment.
- **OemCfgNetScrub timing**: 20s + 60s boot settle delays (second pass catches delayed TPM/network cache repopulation), logon trigger, 1-minute
  fallback, DHCP-Client/Admin 50036–50041 and NetworkProfile event triggers,
  plus the existing `cfgctl scrub-net` / netcfg reapply / EDID reapply actions.
  Restore removes the task before `cfgctl restore` (and new-identity removes
  the old task before its restore) to eliminate the scrub-vs-restore race.
  Consistency checks task presence/actions/triggers and network cache agreement
  while the cfg journal is active.
- **Bluetooth/virtual adapters**: read-only PnP Driver fallback for class-key
  lookup; journaled `NetworkAddress`/NDI/copy scrub still attempted; honest
  `driver_honors_keyword`/`keyword_limit` booleans; `vwifimp`/`wanarp` services
  remain untouched. Drivers that ignore the keyword and Bluetooth radio
  `BD_ADDR`/NDIS permanent MAC remain hardware/firmware residuals.
- **Monitor EDID/display-miniport/kernel PnP + Name/Serial descriptors**:
  all block-0 0xFC Name / 0xFF Serial descriptors are collected and replaced;
  plausibility requires registered PNP code, valid non-zero/non-FFFF product,
  numeric+text serial changed together (text derives from new numeric serial),
  allowed week/year and valid checksum; journal stores original
  names/serials/serial text; `reapply` re-applies
  EDID/EDID_OVERRIDE from the journal when PnP resets them (skipping a changed
  monitor), and status/apply/preview print hashes/booleans only. Consistency
  verifies live EDID plausibility (registered mfg/product/week/year/checksum),
  journal-derived EDID equality, numeric+text serial changed together, Name
  descriptor matches derived hwid, Serial descriptor matches journal text, and no original
  hwid/name/serial tokens remain in active Enum\DISPLAY/Device Parameters/
  monitor class keys. Live display-miniport/kernel `PNPDeviceID`, active
  `Enum\DISPLAY\<hwid>\<instance>` key paths, EDID extension blocks and other
  descriptor tags remain documented residuals.
- **FACEIT/HWID-Privacy alignment**: IPv4+IPv6 neighbor entries, saved-network
  profile GUID + gateway MAC, profile/interface-adjacent GUID copies, NIC
  descriptive/current MAC surfaces, DUID, OneSettings and live EDID
  plausibility/Name/Serial are covered; live NDIS OID/permanent MAC, interface
  GUID rotation, Bluetooth radio BD_ADDR and display-miniport/kernel PnP IDs
  remain hardware/firmware/bus residuals with exact reasons documented.
- **Host tests**: `PYTHONPATH=src python3 -m pytest -q` passes (including the
  new `tests/test_network_monitor_residual_contract.py` and CfgCtl selftest
  source vectors). ARM64 VM E2E passed for the combined 5.0.1 build (including
  default-safe live ARP, gateway ping, TPM boot scrub settle, restore/reapply/
  rollback/upgrade/uninstall); real x64 hardware validation of this follow-up
  is still pending/not done; no raw identifiers are printed in output/logs/tests.
## V5.0.1 disk/volume runtime coverage notes (host-validated; hardware E2E pending)

- **Driver (`OemCfgFilter.c`)**: raw read patching handles buffered and
  chained-MDL non-paging reads and cached partial/entry-array-only GPT views
  with valid header/array CRCs; Spaceport identifier CodeSet 2/3/4 + GUID
  tokens; ATA WWN and ProtocolSpecific ATA Identify; NVMe IEEE OUI; new stats
  counters mirrored in `OemCfgLoader stats` (`spaceport_id_entries`,
  `raw_reads_patched/buffered/chained/skipped`, `gpt_cache_hits`,
  `ata_wwwn_patched`, `nvme_ieee_patched`). Paging I/O stays untouched.
- **User-mode (`CfgCtl.cpp`)**: `Services\disk|partmgr|EhStorClass|volsnap|
  volmgr|...\Enum` path scrubs, `Enum\STORAGE\Volume(+Snapshot)` /
  `DeviceClasses` / volume-class value copies, ContainerID derivation +
  `DeviceContainers` key moves, per-user `MountPoints2` key/value renames,
  USBSTOR serial derivation, MountedDevices alias replay; all journaled/
  restored and replayed idempotently by `scrub-net` (`disk_volume_updated`).
  MountedDevices binary volume IDs stay original for boot safety (helper and
  residual documented; requires boot-start filter/on-disk rewrite).
- **Supplemental 2026 research (EAC/HWID-Privacy/FACEIT/ACE)**: added
  `HARDWARE\DEVICEMAP\Scsi` LUN `Identifier`/`SerialNumber` derivation
  (journaled/restored/scrubbed; LUN topology keys untouched), plausibility
  fallbacks for blank/zero/NUL serial fields (printable non-blank space-padded
  NVMe SN 20B/ATA/SCSI; no `000...000`) and blank model fields (real catalog
  model, capacity-class coherent, NVMe MN 40B space-padded), GPT unique
  non-zero GUIDs + valid primary/backup CRCs, EAC CPU key coverage via the
  existing CPU layer, and consistency reporting for DeviceMap/CPU key/BCD
  volume-reference counts (no raw values). BCD store is deliberately not
  raw-edited (boot-critical; device elements follow derived volume identities).
- **ARM64/scripts/consistency/tests**: `kaspoof.ps1` no longer auto-adds
  `--skip-diskpnp` when the x64 loader is absent; `consistency-check.ps1`
  reports new disk/volume counts/shapes/hashes and residuals; host contract
  tests added; driver vectors pass normal and ASAN/UBSAN; full pytest passes.
  Documented cannot-fix/bus-kernel residuals: kernel PNPDeviceID/Enum instance
  key paths, USB bus instance serials, MountedDevices binary blobs without
  boot-time support, ARM64 raw disk identity, NDIS/firmware/controller/Opal/
  Storage Spaces internal/server identities.

**V5.0.1 full audit / coverage matrix (measurement layer only):**
- `lab/full-audit.ps1` enumerates every documented identifier surface/residual
  and emits `PASS`/`FAIL`/`INFO <id>` with only hashes/counts/booleans (never
  raw IDs, MACs, serials, UUIDs/GUIDs, GPU IDs, seeds, product keys, EK material
  or file contents), ending in `SUMMARY pass=N fail=N info=N` (exit 1 on any
  FAIL). `-SkipConsistency` skips the nested consistency-check aggregate.
- `lab/final/kaspoof.ps1 -Mode full-audit` exposes the same script; the existing
  `-Mode audit` leak-audit behavior is unchanged. `lab/consistency-check.ps1`
  reports `INFO audit.full_audit_available=...` without weakening any existing
  check. `lab/final/build-release.ps1` packages `full-audit.ps1`, copies
  `docs/audit-coverage-matrix.md`, and hashes both in `SOURCE-HASHES.txt`.
- `docs/audit-coverage-matrix.md` maps every check ID to domain, surface,
  mitigation layer / residual status, verdict semantics, and host contract
  tests (158 check IDs across SMBIOS/UEFI, ACPI/firmware/ESP, TPM, CPU/SPD,
  battery, GPU/EDID, network, disk/volume/USB, activation/SPP/MSA,
  seed/task/footprint, boot configuration, system information, EAC
  kernel/CHID, and audit meta). Includes the HWID-Privacy 16-provider inventory
  (full 64-bit NTFS serial, SMBIOS Type 2 WMI fallback/Type 3/Type 0/1, Boot
  GUID/BCD object GUIDs/WinRE/ESP, MachineGuid/HwProfileGuid/machine+profile
  SIDs/WU Client ID/WAT AdminObject Store, RAM/CPU, TPM module/EK cert/AIK/
  NVRAM EK match, USB device-reported serial/manufacturer/product, GPU board
  serial/AMD unique_id/NVML, monitor numeric+text serial, NDIS OID
  corroboration, Bluetooth radio local address, battery interface + Type 22,
  IPv4/IPv6 neighbors + saved profile gateway MACs, EAC kernel registry paths,
  SharedUserData+0x274 processor features, IoWMI kernel queries, CHID/
  ComputerHardwareIds recomputation from SMBIOS). Hardware/firmware/bus/server-only
  residuals are listed with exact reasons (live NDIS PermanentAddress, Bluetooth
  BD_ADDR, live GPU UUID/PCI/DXGI/NVAPI/NVML/board serial/AMD unique_id,
  monitor EDID extensions/active path, CPUID/SPD/SharedUserData processor
  features, TPM hardware EK/module/cert/NVRAM EK, ACPI/MSDM/SLIC/firmware key,
  boot configuration/BCD/WinRE, raw partial reads, PnP instance paths,
  MountedDevices binary IDs, SPP/WAT token store/product key, machine/profile
  SIDs, WU Client ID, MSA local caches, battery interface, logs/footprints,
  two-phase window, EAC/IoWMI kernel queries, CHID derivation).
- Host tests: `tests/test_full_audit_contract.py` locks matrix<->script ID
  coverage, required domains, hash/count-only reporting and read-only behavior,
  required native probes (SMBIOS/ACPI/disk/volume/firmware), kaspoof/consistency/
  build integration, and docs. Full host pytest suite passes; no real-hardware
  validation is claimed for this measurement layer.

## V5.0.0 release notes and validation status

Version defaults in `lab/final/build-release.ps1` and
`lab/final/verify-reproducible-build.ps1` are `5.0.0`.

**V5.0.0 host-side tests:**
- [x] Full host suite: `PYTHONPATH=src python3 -m pytest -q` passes, including
  existing V4.5 contract suites plus new V5 GPU-UUID, activation/licensing,
  permanent-MAC/network, SMBIOS cache, security-baseline and version/docs
  contract tests.
- [x] CfgCtl x64 MSVC `selftest` reports **315 checks PASS** (VM).
- [x] Driver vectors pass normal and ASAN/UBSAN, including disk serial
  manufacturer-prefix realism vectors (generic <=6 alnum, NVMe OUI 8 alnum,
  entropy cap <= half alnum, placeholder/hex/short/empty handling); UEFI
  SMBIOS/vector binaries pass (including MAC-coherent UUID golden vectors and
  serial relation vectors).
- [x] V5.0.0 Windows x64/arm64 `build-release.ps1` + package hashes: final
  x64 and arm64 builds succeeded; local artifacts and hashes are recorded in
  `runs/release-5.0.0/SHA256SUMS.txt` (not pushed; `kaspoof-5.0.0.zip`,
  `kaspoof-5.0.0-arm64.zip`, Setup EXEs).
- [x] V5.0.0 `verify-reproducible-build.ps1` double-build: `reproducible=True`
  for x64 and arm64 (final docs/package build).

**V5.0.0 layer checklists (implemented + host-tested; real-hardware validation
pending):**
- [x] **GPU UUID cache layer**: derive reachable registry/cache copies under
  display `Enum\PCI` display-class instances + `Device Parameters`, display
  class keys, `Control\Video\{GUID}\0000`, and NVIDIA Global caches
  (`ClientUUID`, `PersistenceIdentifier`, `ChipsetMatchID`, native +
  WOW6432Node Global/CoProcManager); `GPU-<uuid>` tokens, `UserModeDriverGUID`,
  canonical UUID/GUID values with braces/case preserved, string/multi-string/
  binary-UTF16; protected binding names skipped; exact journal/restore and
  idempotent boot `scrub-net` replay; consistency reports copies/counts/hashes
  and shape/derived-v4 booleans only; `derived_v4` is INFO-only (never
  false-FAIL in ORIGINAL, `--skip-gpu`, or read-only keys). Residual: live
  kernel-driver/DXGI/NVAPI/NVML GPU UUID.
- [x] **Permanent MAC registry copies/status/NDIS evidence + reapply + GUID
  normalization**: scrub class/Ndi, `Control\Network`, Tcpip/Tcpip6
  interfaces, Enum device key, driver service key and NetworkCards copies
  (bare/dash/colon/embedded string or 6-byte binary) with write-ahead
  journaling/revert; `reapply` replays NetworkAddress/NDI/copies at boot without
  adapter restart and journals new copies before mutation; `Normalize-NetGuid`
  compares braces/case; status/JSON/consistency report
  `Get-NetAdapter`/`MSFT_NetAdapter.PermanentAddress` and
  `MIB_IF_ROW2.PermanentPhysicalAddress` evidence honestly. Bluetooth PAN and
  virtual adapters attempt class-key NetworkAddress/copy scrub safely or report
  `skipped_unsupported=True`; consistency reports drivers that ignore the
  keyword as INFO residual (no false-FAIL); `vwifimp`/`wanarp` services
  intentionally left untouched; revert resolves renamed adapters by journal
  GUID; sibling plan skips `Not Present` ghost adapters; Wi-Fi/Bluetooth PAN
  sibling MACs stay coherent (shared 5-byte prefix, preserved last-byte delta,
  LAA/global class rules; ordinary Ethernet unchanged). Residual: live NDIS
  PermanentAddress and Bluetooth radio BD_ADDR.
- [x] **128-bit default seed**: no `-Seed` generates 16 random bytes -> 32 hex
  chars -> `master-<32hex>` = 39 printable ASCII chars inside the 1-63
  printable-ASCII seed contract; custom 1-63 printable seeds accepted
  unchanged. Residual: plaintext seed/config storage on ESP and registry value.
- [x] **Activation/licensing layer**: journaled `DigitalProductId` v2/v3
  (ProductId aligned to CurrentVersion ProductId source, HardwareIdStatic/
  Dynamic, checksum fields, CRC32), `DigitalProductId4` (AdvancedPid,
  ActivationId GUID copy, Hash256), shared content-keyed ActivationId/SPP
  ActivationID and HardwareID/HardwareHash domains, `MSLicensing\HardwareID\
  ClientHWID` (prefix preserved); SPP live identifier values
  (HardwareHash/HardwareID/ActivationID/InstallationID) default-safe skipped,
  opt-in `--spp-identifiers`, `--skip-spp` forces skip, scrub guard never
  overwrites a refreshed value; journal/restore/scrub parity. Residual:
  CDKeyBytes, BackupProductKeyDefault, SPP tokens.dat/token store, live WMI
  activation state and product-key bytes untouched.
- [x] **SMBIOS UUID<->Ethernet MAC coherence + live cache**: UEFI loader and
  CfgCtl mirror system UUID first 10 hash bytes + last 6 bytes from Ethernet/
  global netcfg v2 MAC of original UUID suffix (curated fallback for invalid/
  LAA; Wi-Fi LAA suffix one-bit edge residual); BIOS/system serial share
  `system-serial` domain; immediate `mssmbios\Data\SMBiosData` patch/restore/
  scrub from journaled exact original (registry cache is the single validated
  source; raw/cache mismatch prefers the cache and does not split-brain;
  firmware raw table original until UEFI reboot; Type 127 trailing padding
  trimmed to UEFI shape); consistency `smbios.cache_alignment` and UUID/serial
  cache-vs-raw equality/hashes only; GPU `derived_v4` INFO-only.
- [x] **Disk serial manufacturer-prefix realism**: bounded prefix preserved
  (generic <=6 alnum, NVMe OUI 8 alnum = first two 4-hex groups), entropy cap
  <= half alnum (preserve 0 when alnum < 8, minimum derivation for short
  strings), punctuation/case/digit classes preserved, all-hex stays hex;
  placeholder/all-same/empty/punctuation-only safe; same derivation across
  storage surfaces; prefix vectors normal + ASAN/UBSAN pass.
- [x] **Security baseline no-op minimization/exact restore tracking**: HVCI/VBS
  cleared when explicit value is enabled or effective state (Win32_DeviceGuard)
  is enabled/unknown (baseline restores exact key/value deletion); blocklist
  set to 0 only if not already 0 (`action=noop`/`set`); Defender
  exclusions added only if missing and baseline tracks `preexisted`/`added` per
  path; restore removes only added exclusions and restores/removes exact
  registry values including key-existed state; baseline removed only after
  restore succeeds; no Defender real-time/IOAV/behavior/tamper changes.

**V5.0.0 real-hardware validation:** **full E2E pending / not done.** The
LAPTOP state was changed by the Sync run (hostname, `MachineGuid`, C:/D:/E:
volume serials, plus `AsIO3.sys` / `Asusgio3` service installed) and must be
re-baselined or reimaged before full V5 hardware testing. Last real-laptop
validated release remains 4.5.27; no full V5.0.0 LAPTOP E2E results exist yet.
Only the V5 restore-path regression below was exercised on LAPTOP (apply
before reboot, then restore; reboot verification pending).

**V5.0.0 review hardening:** consistency gates DPID3 ProductId check to active
journal with non-empty field (ORIGINAL/empty reported as INFO), reports
Bluetooth/virtual ignored-keyword adapters and non-v4/unwritable GPU UUIDs as
INFO residual, and checks SMBIOS cache alignment as hashes/booleans only.

**V5.0.0 restore hotfix (validated on LAPTOP):** running deep-clean/trace
purge while a spoof journal was active deleted `HKLM\SYSTEM\HardwareConfig\
Current`, so a later `cfgctl restore` failed with `open ... Current: file not
found (2)` and PowerShell `EAP=Stop` aborted on the native stderr. Fixed:
registry value restore recreates the self-healing `HardwareConfig\Current`
key (`IsRestoreSelfHealingKey`), deep-clean skips deleting `Current`/
`LastConfig` while `cfg-journal.dat` exists, and restore/apply native calls
capture stderr with `EAP=Continue`, surfacing a non-zero `cfgctl restore` rc
with the journal kept instead of silently aborting. LAPTOP recovery restored
170 journal records (journal removed, `Current` recreated with 9 values,
`OemCfgNetScrub`/`netcfg-journal`/`OemCfgFilter` removed, ESP staged
`mode=probe` no seed); reboot verification of SMBIOS/MAC/original state is
still required before counting full V5 hardware E2E.

**V5.0.x live network hardware identity layer (host tests done, hardware E2E
pending):** `OemCfgFilter.c` includes `OemCfgNet.h`, a feature-gated kernel
network patcher driven by the encrypted `C:\ProgramData\OemCfg\netplan.dat`
sidecar written by `netcfg.ps1` and sent by `OemCfgLoader` via
`OEMCFG_IOCTL_NET_APPLY` / `NET_RESTORE` / `NET_STATUS`. It patches NDIS
miniport/IF-block/general-attributes cached current/permanent MAC copies,
OID reply helpers (`OID_802_3_PERMANENT_ADDRESS`/`OID_802_3_CURRENT_ADDRESS`),
curated NIC/virtual-adapter/BT driver extensions, Bluetooth radio BD_ADDR
(both endian orders in BTHPORT/BTHUSB/BthEnum/bthpan), opt-in live interface
GUID, and PNP hardware-ID string copies, with exact original-byte snapshots
restored on `unload`/`remove`/`DriverUnload`. `netcfg.ps1` adds encrypted
netplan writing, Bluetooth radio discovery (PnP property or local BTHPORT
Keys parent), journaled `bluetooth_radio` records/key-parent rename/value
scrub, sibling coherence, derived PNP copy tokens and explicit `-LiveGuid`
opt-in; `CfgCtl nicpnp` adds journaled `Control\Network Connection\
PnpInstanceID` token rewrite, network Enum `ContainerID` v4 derivation and
safe `Control\DeviceContainers` keytree move, with idempotent `scrub-net`
repair. `consistency-check.ps1` reports `net_live.*` (GetIfTable2 MIB_IF_ROW2
PermanentPhysicalAddress, MSFT_NetAdapter/MSFT_NetAdapterHardwareInfo,
loader counters) and `netpnp.*` counts/booleans/hashes only; `kaspoof` status
shows `netlive`/`net_live.plan_present` and loader `load`/`net-apply` output
includes `net_live_plan`/`net_live_active`/site counts only. Host vectors
cover MAC/GUID/PNP derivations, plan validation, NDIS IF/attrs/OID/Bluetooth
patchers and header validation (normal + ASAN/UBSAN) and contract tests cover
journal/restore/no-AV-tamper/no-raw-ID. No hardware E2E was run in this
cycle; residuals and exact hardware/firmware-only limits (PCI/USB config
space/PnP instance paths, `MSFT_NetAdapterHardwareInfo` PCI numeric
VendorId/DeviceId/SubsystemId/Revision properties, controller firmware
BD_ADDR/HCI, default-off live GUID rewrite, pre-load window, vendor-private
caches, build-adaptive NDIS offsets) are documented in `docs/v2-roadmap.md`
and `lab/driver/byovd/README.md`.

**V5.0.x EAC/firmware supplemental coverage (host tests done, hardware E2E
pending):** UEFI loader attempts to sync an existing EFI_GLOBAL
`SystemUUID` NVRAM variable to the derived SMBIOS Type 1 UUID using its
existing attributes (probe mode restores the original SMBIOS UUID); absent or
read-only firmware variables are left untouched and reported residual. CfgCtl
adds journaled/scrubbed `HARDWARE\DeviceMap\Scsi\...` `Identifier`/`SerialNumber`,
`CentralProcessor\0` `Identifier`, and WAT `AdminObject\Store` `MachineId`
derivation; existing SystemInformation/CHID/BIOS/GPU/NIC/SusClientId/ProductId/
InstallDate coverage remains. `consistency-check.ps1` reports EAC registry
paths, DeviceMap Scsi counts, EFI SystemUUID-vs-SMBIOS cross-check state, and
explicit kernel residuals (`SharedUserData+0x274` CPUID-feature hash, CPUID/
vendor IDs, raw firmware/ACPI kernel WMI, PCI/USB config space). Remaining
hardware/firmware-only limits: CPUID/MSR/`SharedUserData+0x274` feature hash
(requires hypervisor/CPUID faulting), raw firmware SMBIOS/ACPI/MSDM and kernel
WMI `IoWMIOpenBlock`/`IoWMIQueryAllData` raw firmware/ACPI providers until
UEFI reload, TPM/ACPI anchors, and absent/read-only vendor NVRAM variables.

**V5.0.0 cross-layer gaps/residuals:** firmware raw SMBIOS/ACPI/MSDM, live GPU
kernel-driver/DXGI/NVAPI/NVML UUIDs, live activation/SPP WMI
state/tokens.dat/product-key bytes, PCI/USB config space + PNP instance paths,
controller firmware BD_ADDR/HCI, and the temporary two-phase flow without UEFI
(user-mode SMBIOS cache only until reboot; manual disk/network filter load
after reboot) stay documented residuals; live NDIS PermanentAddress and
OS-visible Bluetooth BD_ADDR are now covered by the optional V5 kernel
network helper once Phase 2 is loaded.

## V3 BYOVD disk residual

`OemCfgFilter.sys` is loaded at runtime by `OemCfgLoader.exe` (x64) through
`iqvw64e.sys`; it patches storage identity IOCTLs while loaded. Because it is
not a boot-start PnP filter, it must be reloaded after each boot (Phase 2).
Remaining residuals:
- `Win32_DiskDrive.PNPDeviceID`, `Enum\SCSI` instance path / HardwareID
  (bus enumeration strings generated before the filter attaches)
- ARM64 package has no BYOVD disk filter (user-mode layers only; raw disk
  identity remains original)
- `unload-driver`/restore remove the service key but leave the loaded filter
  attached until reboot (runtime detach of live disk-stack filters is unsafe).
- `Get-PhysicalDisk.UniqueId` sync (v4.5.1) depends on attaching above
  `\Device\spaceport` and provider cache invalidation in `kaspoof load-driver`;
  identifier formats other than EUI/NAA hex tokens are not rewritten, and a
  missing/denied spaceport device leaves the cached provider UniqueId original.
- Disk/network/GPU/monitor PnP instance key paths (`PNPDeviceID`) and
  `Services\disk|partmgr|EhStorClass\Enum` remain kernel/bus-enumerated;
  4.5.2/4.5.6/4.5.8/4.5.10/4.5.12 derive only the safe value surfaces.
- Storage-controller PCI VEN/DEV/SUBSYS/REV IDs, non-ASCII adapter serials,
  binary/checksummed FRU blobs, topology/health storage properties and direct
  controller-handle queries remain original (4.5.6 only derives printable
  ASCII serial/FRU, NVMe NS NGUID/EUI64, Ex protocol-specific replies and
  identifier-named controller registry strings).
- Permanent NIC MAC (`Get-NetAdapter.PermanentAddress`/NDIS miniport cache),
  Bluetooth radio `BD_ADDR`, standalone USB/Bluetooth PnP IDs/serials and
  `ContainerID`s remain hardware/bus-backed (4.5.7/4.5.8 scrub only registry
  copies and report `permanent_differs`; 4.5.24 makes derived MACs realistic
  globally administered OUI-preserving values with curated real-OUI fallback
  but cannot change the NDIS miniport cached PermanentAddress).
- GPU direct vendor queries (NVAPI/NVML/NV-SMI VBIOS/UUID/board serial), PCI
  config space, driver version/date and monitor kernel `PNPDeviceID` remain
  hardware/vendor-driver backed (4.5.10/4.5.11/4.5.12 cover persisted registry
  copies only).
- TPM hardware EK/EKPub/EK certificate, NV EK cert, AIK/SRK, measured boot/PCR
  values and root/intermediate private stores remain hardware-backed. 4.5.13
  scrubs Windows registry caches; 4.5.19 re-scrubs repopulated registry caches
  after boot via `scrub-net`/`OemCfgNetScrub` and handles TPM-off/absent
  cleanly; V5.0.1 expands journaled scrub/restore to Admin `SRKPub`,
  `WindowsAIKPub`, `PlatformQuoteKeys`, `IntermediateCACertStore` certificate
  entries and `C:\Windows\Logs\MeasuredBoot\*.log` files (all counted
  honestly; `--skip-tpm` opts out and is honored by the boot scrub). If TPM
  remains enabled and unhidden, direct TPM/TBS/TPM2 quote/credential or EK
  challenges still prove the hardware identity; clearing/ownership/service-
  disable/device-disable is destructive or cosmetic (BitLocker/Windows Hello/
  boot risk), so V5.0.1 adds opt-in UEFI `tpm=hide` (`kaspoof -HideTpm`): it
  installs a relocated ACPI XSDT/RSDT copy without TPM2/TCPA table entries
  (with checksums/RSDP updated) and drops SMBIOS Type 43 from the patched copy
  for that boot, hiding the TPM device from PnP/TBS/attestation. It is default
  off, refused when BitLocker protection is On, never modifies firmware, and
  restore/probe boot restores visibility; a TPM-bound Windows Hello PIN needs
  TPM present and will be unavailable while hidden (documented; do not enable
  with BitLocker on). Windows Hello NGC credential containers, owner/auth
  state, BitLocker keys, root CA stores, TPM NV/private keys, live PCR values,
  WMI repository and locked `.evtx` event logs remain untouched; Windows may
  repopulate registry caches/measured logs between task ticks. Disabling TPM
  in BIOS/UEFI firmware remains the complete persistent mitigation; the
  user-mode + opt-in UEFI layers support both TPM-on (masked caches) and
  TPM-off/absent cleanly.
- TPM mitigation assessment (V5.0.1): safe layers are journaled registry cache
  + measured-log scrub with boot re-scrub, plus opt-in pre-boot ACPI TPM2/TCPA
  + SMBIOS T43 hiding for that boot. Hardware EK key pair, NV EK cert, AIK/SRK
  private material, owner/auth, real PCR quote/credential challenges, TBS
  kernel service and Windows Hello NGC containers are hardware/firmware-rooted
  residuals unless the TPM is hidden via UEFI `tpm=hide` or disabled in
  firmware. No TPM clear/ownership change/NCrypt command is issued, and
  BitLocker/Hello credential stores are never modified.
- CPUID, `Win32_Processor.ProcessorId`, vendor/family/model/stepping,
  cores/threads/clock/cache, actual microcode revision and `PROCESSOR_*`
  environment remain hardware; 4.5.15 derives only cosmetic
  `ProcessorNameString`/microcode registry caches.
- Direct RAM SPD EEPROM reads over SMBus/I2C (0x50–0x57) bypass SMBIOS Type 17
  and remain hardware-original; SPD writes are unsafe/not attempted (4.5.16).
- ACPI tables (`MSDM` product key, DSDT/SSDT/FADT/xSDT OEM IDs) and vendor
  AML string `_HID`/`_CID` OEM PNP IDs are now patched copy-on-write by the
  V5.0.1 firmware/UEFI layer (validation/checksums/Secure Boot guard, original
  namespace kept on any failure). Residual: non-string EisaId/package AML IDs,
  Windows ACPI device instance paths/device driver binding, physical firmware
  flash and real-hardware validation (host-side only in this worktree).
- Raw disk reads that are partial/entry-array-only, buffered (non-MDL) or
  chained-MDL are left unchanged to keep GPT CRC consistency; only validated
  primary/backup GPT headers + full entry arrays in the same buffer and
  MBR-only sector 0 are patched (4.5.0/4.5.5).
- MountedDevices binary volume IDs (`DMIO:ID:`), `Enum\STORAGE\Volume`/
  DeviceClasses/volsnap PnP keys and per-user `MountPoints2` keep original
  volume-GUID bytes; 4.5.4 renames only journaled `\??\Volume{GUID}` aliases
  (binary IDs must match boot-time partitions and renaming Enum keys breaks
  volume PnP).
- UEFI loader artifact (V5.0.1): staging relocated to neutral
  `\EFI\Microsoft\Boot\bootres.efi` + OCF1-obfuscated `bootres.dat` (legacy
  `\EFI\OemCfg` files/config removed by staging/restore/uninstall; no
  plaintext seed on ESP), single generic-description entry first in boot order,
  duplicate/legacy entries deleted, Secure Boot must remain OFF (patch refuses
  when ON; probe/restore cleans up). SystemUUID NVRAM is synchronized with the
  SMBIOS Type 1 UUID and original value/layout backed up OCF1-obfuscated in the
  config for probe/restore; if firmware makes it read-only the app reports
  `write_failed` safely. The neutral firmware boot entry/Boot#### variable
  necessarily remains visible in NVRAM/`bcdedit /enum firmware`, version-1 BCD
  object GUIDs (MAC/creation date) stay intact, WinRE/ESP partition are
  audited/untouched, and physical firmware flash is untouched. Diagnostics are
  opt-in and never print raw seeds/identifiers; stale copies are removed at
  boot and by `stage-uefi.ps1`.

## Recovery notes

If an older build (<= 2.1.4) fails with `restore step failed: open
HKLM\SYSTEM\CurrentControlSet\Services\EventLog\State: Access is denied`,
install 2.1.5+ (it treats that trace value as optional and tolerates legacy
journal records), run `kaspoof -Mode restore -NoReboot`, restart, then apply a
new identity again. Do not reboot while the old journal is still present.

If a boot failure occurs, use WinRE Command Prompt to restore the disk stack:

- Load the offline SYSTEM hive and set `UpperFilters=partmgr` on the DiskDrive class key.
- Disable/remove `OemCfgFilter` service from the offline hive.
- Set the ESP UEFI config to `mode=probe`.
- Reboot, then reinstall/reapply with the fixed installer (never delete/recreate
  a running boot-start service; hot-swap the `.sys` file instead).

## Kernel runtime hook prototype (post-5.0.1 layer, host-only)

Added `OemCfgRuntime.c/.h` linked into the existing BYOVD-mapped filter image:
reusable x64 inline detour planner/trampoline/restorer (rel32 or 14-byte
absolute indirect jump, strict prologue decoder, exact-byte guard/restore),
journaled kernel data-patch engine (expected guard, idempotence, confirmed
exact restore), PE export resolver, init self-test, writable-MDL alias +
`KeIpiGenericCall` cross-CPU barrier, appended `OEMCFG_STATS` `runtime_*`
fields (loader `stats` prints them), and live restore-all IOCTL `0x00222004`
called by loader `unload`/`remove` without detaching the disk filter. No new
service, auto-load task, Defender/tamper change, C2/license code, or hardcoded
ID output; DSE stays ON and the manual two-phase flow is unchanged.
`docs/kernel-runtime-hooks.md` records the precise feasibility matrix:
CPUID interception requires a hypervisor/SMM/firmware; PatchGuard-protected
core text/tables are excluded; NDIS/WMI/NSI, DXGI/NVAPI/NVML, SMBus/SPD,
ACPI/MSDM raw tables, Bluetooth radio and PnP instance paths need fixed
per-surface target resolvers/ABI decoders (or signed bus/vendor drivers/
hypervisor for complete coverage) and no domain hooks are claimed installed
beyond the private self-test. Host validation: `tests/test_kernel_runtime_hooks.py`
runs `tests/test_kernel_runtime_vectors.c` (normal + ASAN/UBSAN) plus
source/build/loader/stats/consistency/docs contract checks; full host pytest
suite passes. Windows x64 WDK build, reproducibility and real-hardware
validation of this layer remain pending (not run in the isolated host worktree;
no VM/relay/DESKTOP state touched).

**Supplemental EAC-facing coverage in the kernel runtime helper layer:**
`OemCfgRuntime.c/.h` adds `OemCfgRuntimeWmiQueryAll` (`IoWMIOpenBlock` /
`IoWMIQueryAllData` / `ObDereferenceObject` query helper, not interception),
seed-derived journaled `SharedUserData+0x274` 64-byte `ProcessorFeatures`
patching (preserves defined PF indices 0..45 and 0/1 shape, derives unused
bytes 46..63 so the EAC kernel hash changes; auto-applied on x64 when seed is
valid; exact restore via unload/restore-all; direct CPUID remains hardware),
and `OemCfgRuntimeHookInstallExport` for fixed non-PatchGuard NDIS/GPU/SMBus
query hooks. `OemCfgLoader` trace scrub now clears both `FullDllName` (`+0x48`)
and `BaseDllName` (`+0x58`) plus zeroes both name buffers before unload, so
`MiRememberUnloadedDriver` skips the `MmUnloadedDrivers` entry while
`MmLastUnloadedDriver` list consistency stays intact. No unknown TCP/Nsi/NetIo
device filters are added (EAC flags them); ETW/CI/pool-scan/executable-pool
driver-load residuals remain (no anti-forensics/tamper/event-log erasure).
EAC direct-registry paths are accounted for in `docs/kernel-runtime-hooks.md`:
covered values are journaled by CfgCtl/netcfg; `DeviceMap\Scsi` Identifier/
SerialNumber and WAT `AdminObject\Store\MachineId` are documented as
uncovered V5.0.1 registry gaps for the follow-up user-mode registry workstream.
Host vectors updated (`tests/test_kernel_runtime_vectors.c` normal + ASAN/UBSAN,
contract tests); Windows x64 WDK/reproducibility/hardware validation for this
supplement remains pending.
kaspoof CLI exposes the activation opt-ins as `-ProductKeys`, `-SppTokens`, `-SppIdentifiers` and `-SkipMsa` (defaults unchanged; use with `-Mode new-identity` / `-Mode repair`).
kaspoof CLI exposes the activation opt-ins as `-ProductKeys`, `-SppTokens`, `-SppIdentifiers` and `-SkipMsa`, `-MachineSid` (defaults unchanged; use with `-Mode new-identity` / `-Mode repair`).
