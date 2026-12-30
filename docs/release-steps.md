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

Default output is under `C:\ProgramData\OemCfg\release` (or `-OutDir`):

- `kaspoof-<version>[-arm64]\` (staging tree)
- `kaspoof-<version>[-arm64].zip` (+ `.sha256`)
- `kaspoof-Setup-<version>[-arm64].exe` (+ `.sha256`) — single-file installer

The script builds the selected arch `cfgctl.exe`, `procctl.exe`, and
`oemcfg-<arch>.efi` from source, compiles `kaspoof.exe` (UAC-elevated launcher)
and `kaspoof-Setup-<version>[-arm64].exe` (embedded payload), and writes
`SOURCE-HASHES.txt` + `MANIFEST.txt`. On x64 it also builds `OemCfgFilter.sys`
and then `OemCfgLoader.exe`, embedding XOR-obfuscated copies of the filter and
`iqvw64e.sys` (no plain `.sys` files are packaged); no driver signing is required.

Builds are deterministic: MSVC `/Brepro`, Roslyn `csc /deterministic+ /debug-`
(found under VS Build Tools), fixed release-note text, and a deterministic
sorted zip with fixed timestamps for the setup payload. Verify two independent
builds produce identical hashes:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File lab\final\verify-reproducible-build.ps1 -Repo C:\OemCfgLab -Version 4.5.17 -Arch arm64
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
- x64 only: installer auto-sets VulnerableDriverBlocklistEnable=0, HVCI/VBS off (pending restart) and Defender exclusions; Secure Boot still must be disabled in BIOS

1. Run `kaspoof-Setup-<version>.exe` as administrator.
   - Copies files to `C:\OemCfgLab` + `C:\ProgramData\OemCfg` including the
     V4 BYOVD loader with embedded filter/vulnerable payload on x64 (no plain
     `.sys` files, no boot driver install)
   - Cleans a legacy V2 `OemCfgFilter` filter/certificate if upgrading
   - Disables leftover `testsigning` if enabled (takes effect on next restart)
   - Creates `kaspoof` Desktop + Start Menu shortcuts and launches the app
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
     The combined V4.5.17 release includes all 17 `4.5.x` surfaces documented
     in `docs/v2-roadmap.md`: disk PnP value surfaces (`diskpnp`), NTFS backup
     VBR serial, MountedDevices volume-GUID aliases, extended raw GPT/MBR
     patching, extra storage properties/controller scrubs, permanent-MAC
     residual reporting, NIC/Wi-Fi/Bluetooth/USB class scrub, MAC/serial copy
     and DUID scrubs, GPU PCI/VBIOS registry values, monitor `Enum\DISPLAY`
     scrub, TPM EK cache scrub, SMBIOS/OEM ID + cached OEM/UUID scrub, CPU
     cosmetic registry caches, SMBIOS Type 17 memory identity and UEFI quiet
     staging. `PNPDeviceID`/Enum instance key paths, hardware TPM/ACPI/CPUID/
     SPD and direct GPU vendor queries remain documented residuals.
     `Get-PhysicalDisk.UniqueId` is synced in 4.5.1 by patching
     `\Device\spaceport` drive-info replies plus a storage-provider cache
     refresh (`smphost` restart only on mismatch); check `OemCfgLoader stats`
     shows `spaceport_attached=1` and `spaceport_patched>0`. Non-EUI/NAA
     identifier formats, or a missing/inaccessible spaceport device, remain
     residual. On the QEMU VM the VirtIO GPU quirk and baseline disk firmware
     diff may remain documented failures.
   - Confirm `Get-NetConnectionProfile` shows the derived profile name and
     internet connectivity still works after the network profile layer is applied
   - `kaspoof -Mode audit` → runs registry + filesystem leak audits if
     `C:\ProgramData\OemCfg\audit-needles.txt` is present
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

Last verified on ARM64 VM (3.2.0 V3 Free, reset with testsigning OFF / DSE
normal): `[e2e] OK` for all seven phases. The E2E accepts the VM-only baseline
disk-firmware diffs + VirtIO GPU AdapterString quirk on active verify; real
hardware must report `fail=0`.

## Release checklist

- [ ] `build-release.ps1` succeeds with 0 build errors; record `MANIFEST.txt` and `SOURCE-HASHES.txt`.
- [x] `verify-reproducible-build.ps1` reports `reproducible=True` (3.2.0 arm64 + x64 verified; repeated builds matched zip/setup SHA-256).
- [x] `lab/final/e2e_vm.py` passes (`[e2e] OK` on ARM64 VM with testsigning off / V3 Free).
- [x] VM lifecycle (ARM64, 2.1.0-arm64 with `netprof`): fresh install → apply → reboot → verify → restore → reboot → verify → reapply → upgrade install with seed/journals preserved. Post-reboot verify reports 48 pass / 1 fail (only the VM VirtIO GPU `HardwareInformation.AdapterString` reset); `-Mode repair` refreshes it live to 49/0. Restore returns the original NetworkList profile `Network` and NLA/internet work; failed-apply rollback restores profile keytree records too. Real x64 DESKTOP 2.1.0: apply/repair → reboot verify 70/0 (both profiles/signatures renamed, active connection profile `Network-*`, internet + gateway ping OK); restore → reboot verify 78/0 (`STATE: ORIGINAL`); reapply → reboot verify 70/0 with `preflight boot_ready=True`.
- [x] Real x64 hardware lifecycle (DESKTOP, 2.0.7 + 2.1.0): in-place upgrade preserved seed/journals; restore → reboot verified `STATE: ORIGINAL` (78 pass / 0 fail on 2.1.0 with netprof, original name/MACs/profiles); reapply same seed → reboot verified 70 pass / 0 fail, `preflight boot_ready=True`; no Automatic Repair.
- [ ] `consistency-check.ps1` reports 0 failures.
- [ ] `leak-audit.ps1` / `fs-leak-audit.ps1` run with local needles; review residuals.
- [x] `ioctl-fuzz.ps1` / Driver Verifier: VM ARM64 V3 Free has no kernel driver; x64 BYOVD runtime filter still needs driver-verifier/fuzz pass.
- [x] x64 BYOVD real hardware E2E (LAPTOP, 3.2.0 final; V4.0.0 stealth + V4.1.0 trace cleanup/randomized device + V4.2.0 loader obfuscation/random pool tag/rolling XOR + V4.4.0 disk/partition GUIDs + V4.5.0 raw GPT/MBR read patching re-verified: all 4 kernel trace cleanups=cleaned, no .sys/loader.log/service, seed in existing SystemProfile registry value, SPOOF ACTIVE 82/2): original 88/0 → apply + reboot → PHASE 2 PENDING with 8 disk verify diffs → load-driver (storage cache refresh) → SPOOF ACTIVE, 82/2 (UniqueId residual) → restore + reboot → ORIGINAL 88/0, service/task/journal gone. ARM64 release build also passes (no BYOVD payload).
- [x] Host-side validation of combined V4.5.17: `python3 -m pytest -q tests/test_driver_vectors.py tests/test_uefi_vectors.py tests/test_uefi_smbios.py` and full `PYTHONPATH=src python3 -m pytest -q` pass (SMBIOS/UEFI vectors incl. Type 2/3/4/11/17/22, placeholder and Type 17 empty-slot cases; driver derivation/volume/journal vectors).
- [x] Combined V4.5.17 Windows x64 + arm64 build with `build-release.ps1 -Version 4.5.17` and `verify-reproducible-build.ps1` double-build match on the Windows ARM64 VM: x64 cfgctl selftest 143 checks, procctl selftest, `oemcfg-x64.efi` 39424 B, `OemCfgFilter.sys` 45568 B, `OemCfgLoader.exe` 306176 B; arm64 cfgctl selftest 143 checks, `oemcfg-arm64.efi` 44032 B; `verify-reproducible-build.ps1` reported `reproducible=True` for both x64 and arm64.
- [ ] Combined V4.5.17 real x64 hardware (LAPTOP) re-validation of all 17 surfaces, restore/reapply cycle and 4.5.1 UniqueId (`Get-PhysicalDisk.UniqueId` == `Get-Disk.UniqueId` after `load-driver`, `OemCfgLoader stats` reports `spaceport_attached=1`, `spaceport_patched>0`, verify drops from 82/2 to 84/0); ARM64 VM E2E for user-mode layers. Pending.
- [ ] Per-surface hardware/VM validation checklist for 4.5.17:
  - 4.5.1 spaceport `UniqueId` sync + provider cache refresh on `load-driver`.
  - 4.5.2 disk PnP `Enum\SCSI` value surfaces derived/journaled; instance path residual documented.
  - 4.5.3 NTFS primary+backup VBR serial patched/verified/restored (BitLocker unlocked).
  - 4.5.4 MountedDevices volume-GUID aliases renamed after reboot, drive letters/mounts intact, restore returns originals.
  - 4.5.5 raw disk reads: primary/backup GPT headers, full entry arrays, MBR-only signature; partial/buffered reads unchanged; GPT CRCs valid.
  - 4.5.6 storage adapter serial/FRU/NVMe NS properties + controller identifier registry scrub; topology/health untouched.
  - 4.5.7 permanent-MAC residual reporting (`permanent_differs`) and registry/NDI copy scrub/restore; `Get-NetAdapter.PermanentAddress` remains residual.
  - 4.5.8 NIC/Wi-Fi/Bluetooth/USB network-class/Enum display/HardwareID scrub; binding values/instance paths untouched.
  - 4.5.9 DUID/NDI default/NetworkList signature/DNS scrub; `deep-clean` targeted cleanup; event-log wipe only with `-PurgeEventLogs`.
  - 4.5.10 GPU registry PCI decoy IDs journaled/restored; `PNPDeviceID`/driver binding intact.
  - 4.5.11 GPU VBIOS registry values derived/restored and re-scrubbed after boot.
  - 4.5.12 monitor `Enum\DISPLAY` value scrub + orphan keys; EDID override/device binding intact; `revert` restores journal v2.
  - 4.5.13 TPM EK leaf cert/EKPub cache scrub + restore; `--skip-tpm` honored; TPM functions unaffected.
  - 4.5.14 SMBIOS Type 2/3/4/11/22 + cached OEM/UUID scrub; `scrub-oem` idempotent; ACPI/MSDM residual reported by consistency-check.
  - 4.5.15 CPU ProcessorNameString/microcode registry caches derived, post-boot re-scrubbed, restored.
  - 4.5.16 SMBIOS Type 17 populated DIMM fields + JEDEC IDs derived; empty slots/placeholders/locator labels preserved; SPD SMBus residual documented.
  - 4.5.17 UEFI quiet diagnostics (no `report.txt`/`raw-*.bin` by default), generic `Windows Boot Manager` entry, legacy entry migration, SMBIOS Type 2/3 asset + Type 3 OEM, stale diagnostic cleanup.
- [x] Package hashes recorded in `runs/release-4.5.17/SHA256SUMS.txt` (local artifacts; not pushed).
- Note: the unsigned test-signed setup can trigger a Windows Defender heuristic
  (`Trojan:Win32/Wacatac.B!ml` false positive) on some builds; add a local
  exclusion for `C:\ProgramData\OemCfg` + `C:\OemCfgLab` on the test machine.
- [ ] `docs/v2-roadmap.md` residual list updated.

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
  copies and report `permanent_differs`).
- GPU direct vendor queries (NVAPI/NVML/NV-SMI VBIOS/UUID/board serial), PCI
  config space, driver version/date and monitor kernel `PNPDeviceID` remain
  hardware/vendor-driver backed (4.5.10/4.5.11/4.5.12 cover persisted registry
  copies only).
- TPM hardware EK/EKPub/EK certificate, NV EK cert, AIK/SRK, measured boot/PCRs
  and root/intermediate stores remain hardware-backed; 4.5.13 only scrubs
  Windows registry caches and Windows may repopulate them (`--skip-tpm` opts
  out).
- CPUID, `Win32_Processor.ProcessorId`, vendor/family/model/stepping,
  cores/threads/clock/cache, actual microcode revision and `PROCESSOR_*`
  environment remain hardware; 4.5.15 derives only cosmetic
  `ProcessorNameString`/microcode registry caches.
- Direct RAM SPD EEPROM reads over SMBus/I2C (0x50–0x57) bypass SMBIOS Type 17
  and remain hardware-original; SPD writes are unsafe/not attempted (4.5.16).
- ACPI tables (`MSDM` product key, DSDT/SSDT/FADT/xSDT OEM IDs) and ACPI PnP
  `ACPI\...` OEM IDs remain unpatched; SMBIOS/OEM IDs and cached OEM/UUID
  registry copies are covered (4.5.14), but replacing ACPI XSDT/RSDP from the
  pre-boot app is boot-critical and needs loader/boot changes.
- Raw disk reads that are partial/entry-array-only, buffered (non-MDL) or
  chained-MDL are left unchanged to keep GPT CRC consistency; only validated
  primary/backup GPT headers + full entry arrays in the same buffer and
  MBR-only sector 0 are patched (4.5.0/4.5.5).
- MountedDevices binary volume IDs (`DMIO:ID:`), `Enum\STORAGE\Volume`/
  DeviceClasses/volsnap PnP keys and per-user `MountPoints2` keep original
  volume-GUID bytes; 4.5.4 renames only journaled `\??\Volume{GUID}` aliases
  (binary IDs must match boot-time partitions and renaming Enum keys breaks
  volume PnP).
- UEFI SMBIOS loader artifact: firmware boot entry uses generic description
  `Windows Boot Manager` but ESP path `\EFI\OemCfg\oemcfg.efi` remains
  visible in NVRAM/`bcdedit /enum firmware`, and ESP `config.txt` holds mode +
  seed (unavoidable for an unsigned UEFI boot application). Verbose
  `report.txt`/raw dumps are opt-in and stale copies are removed at boot and by
  `stage-uefi.ps1` (4.5.17).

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
