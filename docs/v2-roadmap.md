# kaspoof v2 roadmap

## Phase 1 — Product hardening (do first)

- [ ] **Automated boot/lifecycle test**
  - [ ] Clean machine → `kaspoof-Setup.exe` → first apply → reboot → `verify`
  - [ ] Existing install → upgrade → reboot → `verify`
  - [ ] `Restore originals` → reboot → confirm clean → reapply
  - [ ] Failed-apply rollback and recovery
  - [ ] Run on VM **and** a real x64 machine

- [ ] **Installer / preflight guards**
  - [ ] Verify `OemCfgFilter` service exists and is `BOOT_START`
  - [ ] Verify signed driver binary is present and valid
  - [ ] Verify DiskDrive `UpperFilters` contains `OemCfgFilter`
  - [ ] Never `sc delete`/recreate a running boot service
  - [ ] Verify UEFI loader boot entry/order before allowing reboot

- [ ] **Make verification visible in the app**
  - [ ] Status shows consistency + leak-audit summary
  - [ ] Separate “consistency 0 fail” from “old identifiers still readable”
  - [ ] `verify` is a first-class app/CLI workflow

- [ ] **Finish uninstall / restore UX**
  - [ ] Restore cleanly reverts all identity surfaces
  - [ ] Add real app uninstall/remove option
  - [ ] Remove runtime, shortcuts, service, certificates, and staging files safely

- [ ] **Document residuals and release steps honestly**

## Phase 2 — High-value, low-risk identifiers (after lifecycle is green)

- [ ] **Permanent NIC MAC leak check/fix**
  - [ ] Probe `Win32_NetworkAdapter.PermanentAddress` / `OID_802_3_PERMANENT_ADDRESS`
  - [ ] Fix only if the original MAC actually leaks, with journaled revert

- [ ] **Network profile / interface GUIDs**
  - [ ] `NetworkList\Profiles\*` and `Signatures\*`
  - [ ] Adapter `NetCfgInstanceId` / interface GUIDs
  - [ ] Connection/network profile names
  - [ ] Journaled, reversible, tested without breaking connectivity

- [ ] **Windows Update / user IDs**
  - [ ] `DPId4`
  - [ ] `SusClientIdValidation`
  - [ ] `WppRecorder_TraceGuid`
  - [ ] Per-user Advertising ID (with safe user-hive handling)

- [ ] **Other OEM vendor copies / cached BIOS values**
  - [ ] `HKLM\HARDWARE\DESCRIPTION\System\BIOS`
  - [ ] Dell / Lenovo / ASUS / other OEM equivalents to the HP cleanup
  - [ ] Delete or journaledly align stale OEM identity copies

## Phase 3 — Riskier / higher-effort surfaces (only after measuring leak impact)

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
