# kaspoof v2 roadmap

## Phase 1 — Product hardening

- [ ] **Automated boot/lifecycle test**
  - [x] VM apply → reboot → verify (seed `vm-e2e-20261228-1`, 40 pass / 0 fail)
  - [x] Real x64 DESKTOP apply → reboot → verify (53 pass / 0 fail; preflight boot_ready=True)
  - [ ] Scripted clean machine → `kaspoof-Setup.exe` → apply → reboot → verify
  - [ ] Scripted upgrade from previous install → reboot → verify
  - [ ] Scripted `Restore originals` → reboot → verify clean → reapply
  - [ ] Scripted failed-apply rollback and recovery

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
  - [ ] Fix: requires NDIS LWF intercepting `OID_802_3_PERMANENT_ADDRESS`
    (old OemCfgNet lab artifact was negative on the previous approach); deferred

- [ ] **Network profile / interface GUIDs**
  - [ ] `NetworkList\Profiles\*` and `Signatures\*`
  - [ ] Adapter `NetCfgInstanceId` / interface GUIDs
  - [ ] Connection/network profile names
  - [ ] Deferred: changing interface GUIDs/bindings can break connectivity/remote
    access; needs dedicated VM test harness before enabling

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

## Phase 3 — Riskier / higher-effort surfaces (not started)

- [ ] **Disk PNP identity**
  - [ ] `Win32_DiskDrive.PNPDeviceID`
  - [ ] `Enum\SCSI\Disk&Ven_…&Prod_…` / `HardwareID`
  - [ ] `Services\disk|partmgr|EhStorClass\Enum`
  - [ ] Requires port/miniport-level work — accept boot risk first

- [ ] **USB identity**
  - [ ] USB device serials
  - [ ] `USBSTOR` instance IDs
  - [ ] PnP Device Container IDs
  - [ ] Requires a USB filter driver

- [ ] **Monitor EDID hardware fields**
  - [ ] Manufacturer/product/serial/week/year
  - [ ] `DISPLAY\…` PnP instance path
  - [ ] Needs display-miniport / GPU-driver path

- [ ] **Optional trace cleanup**
  - [ ] VSS shadow copies (destructive, opt-in)
  - [ ] USN journal references

## Documented residuals — do not chase unless a target requires them

- [ ] TPM EK / EK certificate / AIK / measured boot
- [ ] CPUID / `Win32_Processor.ProcessorId`
- [ ] GPU PCI ID / `PNPDeviceID` / VBIOS / driver version/date / GPU UUID / board serial
- [ ] Bluetooth radio `BD_ADDR` / firmware-only MACs
- [ ] ACPI tables / `MSDM` / firmware NVRAM copies
- [ ] `DigitalProductId` / Windows activation blobs
- [ ] Server-side identities (MSA PUID/GDID, activation, remote service registrations)
- [ ] Permanent NIC MAC via `Get-NetAdapter PermanentAddress` (hardware-backed)
- [ ] Disk `PNPDeviceID` / Enum\SCSI path (port/miniport-level)
- [ ] USB serials / Container IDs, Bluetooth radio, display-miniport EDID fields
