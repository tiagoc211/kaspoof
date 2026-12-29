# kaspoof release steps

## Build

Run `lab/final/build-release.ps1` from a repo checkout on Windows with Visual Studio
Build Tools (C++ tools for the target arch; Roslyn `csc.exe` comes with VS).
WDK is no longer required for V3 Free (the kernel disk filter was removed).
`-Arch x64` is the default; pass `-Arch arm64` for Windows on ARM (ARM64 package
names get a `-arm64` suffix):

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
`SOURCE-HASHES.txt` + `MANIFEST.txt`. The V3 payload has no kernel driver and no
driver-signing scripts.

Builds are deterministic: MSVC `/Brepro`, Roslyn `csc /deterministic+ /debug-`
(found under VS Build Tools), fixed release-note text, and a deterministic
sorted zip with fixed timestamps for the setup payload. Verify two independent
builds produce identical hashes:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File lab\final\verify-reproducible-build.ps1 -Repo C:\OemCfgLab -Version 3.0.0 -Arch arm64
```

Expected final line: `reproducible=True ...`.

## Test on a fresh Windows 11 x64 machine

V3 Free prerequisites:
- UEFI boot, **Secure Boot OFF** (the SMBIOS loader is an unsigned UEFI app)
- **DSE / Driver Signature Enforcement ON** (normal Windows; `testsigning` OFF —
  V3 has no kernel driver and does not need test mode or signtool/Windows SDK)
- BitLocker OFF or suspended
- Administrator rights

1. Run `kaspoof-Setup-<version>.exe` as administrator.
   - Copies files to `C:\OemCfgLab` + `C:\ProgramData\OemCfg` (no driver install)
   - Cleans a legacy V2 `OemCfgFilter` filter/certificate if upgrading
   - Disables leftover `testsigning` if enabled (takes effect on next restart)
   - Creates `kaspoof` Desktop + Start Menu shortcuts and launches the app
2. In **kaspoof**:
   - Status → **Preflight checks**: require `boot_ready=True` (`secure_boot=False`,
     `testsigning` not enabled, UEFI loader entry when SMBIOS patch is staged)
   - New identity → optionally enter a seed → **Apply new identity**
   - **Restart now** (blocked if boot readiness fails)
3. After restart and sign-in:
   - `kaspoof -Mode status` → `unified : YES`
   - `kaspoof -Mode verify` → `SUMMARY pass=N fail=0` (includes `netprof.*`,
     `monitor.*`, and DHCP cache checks). Disk raw serial/model/firmware/UniqueId
     and `PNPDeviceID` remain original by design in V3 Free (no kernel filter);
     on hardware whose baseline disk surfaces already differ (e.g. the QEMU VM)
     the baseline `disk*.fw` diffs remain documented VM-only failures.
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
.conda/bin/python lab/final/e2e_vm.py --setup runs/realhw/relay-stage/kaspoof-Setup-3.0.0-arm64.exe
```

It asserts: fresh install → apply → reboot → verify → restore → reboot
ORIGINAL → failed-apply rollback → reapply → reboot verify → upgrade install
preserving seed/journals → uninstall → reboot clean (runtime/ProgramData/cert/
scheduled task removed).

Last verified on ARM64 VM (3.0.0 V3 Free, reset with testsigning OFF / DSE
normal): `[e2e] OK` for all seven phases. The E2E accepts the VM-only baseline
disk-firmware diffs + VirtIO GPU AdapterString quirk on active verify; real
hardware must report `fail=0`.

## Release checklist

- [ ] `build-release.ps1` succeeds with 0 build errors; record `MANIFEST.txt` and `SOURCE-HASHES.txt`.
- [x] `verify-reproducible-build.ps1` reports `reproducible=True` (3.0.0 arm64 + x64 verified; repeated builds matched zip/setup SHA-256).
- [x] `lab/final/e2e_vm.py` passes (`[e2e] OK` on ARM64 VM with testsigning off / V3 Free).
- [x] VM lifecycle (ARM64, 2.1.0-arm64 with `netprof`): fresh install → apply → reboot → verify → restore → reboot → verify → reapply → upgrade install with seed/journals preserved. Post-reboot verify reports 48 pass / 1 fail (only the VM VirtIO GPU `HardwareInformation.AdapterString` reset); `-Mode repair` refreshes it live to 49/0. Restore returns the original NetworkList profile `Network` and NLA/internet work; failed-apply rollback restores profile keytree records too. Real x64 DESKTOP 2.1.0: apply/repair → reboot verify 70/0 (both profiles/signatures renamed, active connection profile `Network-*`, internet + gateway ping OK); restore → reboot verify 78/0 (`STATE: ORIGINAL`); reapply → reboot verify 70/0 with `preflight boot_ready=True`.
- [x] Real x64 hardware lifecycle (DESKTOP, 2.0.7 + 2.1.0): in-place upgrade preserved seed/journals; restore → reboot verified `STATE: ORIGINAL` (78 pass / 0 fail on 2.1.0 with netprof, original name/MACs/profiles); reapply same seed → reboot verified 70 pass / 0 fail, `preflight boot_ready=True`; no Automatic Repair.
- [ ] `consistency-check.ps1` reports 0 failures.
- [ ] `leak-audit.ps1` / `fs-leak-audit.ps1` run with local needles; review residuals.
- [x] `ioctl-fuzz.ps1` + Driver Verifier not applicable to V3 Free (no kernel driver).
- [ ] Package hashes recorded in release notes.
- Note: the unsigned test-signed setup can trigger a Windows Defender heuristic
  (`Trojan:Win32/Wacatac.B!ml` false positive) on some builds; add a local
  exclusion for `C:\ProgramData\OemCfg` + `C:\OemCfgLab` on the test machine.
- [ ] `docs/v2-roadmap.md` residual list updated.

## V3 Free disk residual

V3 Free does not ship a kernel-mode disk filter. These remain original (visible
to raw/kernel checks):
- `Win32_DiskDrive.SerialNumber`, `FirmwareRevision`, `PNPDeviceID`, raw storage
  IOCTLs (StorageDeviceProperty / SCSI INQUIRY / NVMe Identify / ATA IDENTIFY)
- `Get-Disk` / `Get-PhysicalDisk` serial/model/firmware/UniqueId
- `Enum\SCSI` instance path / HardwareID

The base V2 filter `OemCfgFilter.sys` is no longer built, installed, signed or
required. Legacy files/certs/service entries from a V2 install are cleaned up
during V3 installation/restore/uninstall.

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
