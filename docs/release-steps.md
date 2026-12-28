# kaspoof release steps

## Build

Run `lab/final/build-release.ps1` from a repo checkout on Windows with Visual Studio
Build Tools and WDK 10.0.26100. `-Arch x64` is the default; pass `-Arch arm64` for
Windows on ARM (ARM64 package names get a `-arm64` suffix):

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File lab\final\build-release.ps1
powershell -NoProfile -ExecutionPolicy Bypass -File lab\final\build-release.ps1 -Arch arm64
```

Default output is under `C:\ProgramData\OemCfg\release` (or `-OutDir`):

- `kaspoof-<version>[-arm64]\` (staging tree)
- `kaspoof-<version>[-arm64].zip` (+ `.sha256`)
- `kaspoof-Setup-<version>[-arm64].exe` (+ `.sha256`) — single-file installer

The script builds the selected arch `cfgctl.exe`, `procctl.exe`,
`OemCfgFilter-<arch>.sys`, and `oemcfg-<arch>.efi` from source, compiles
`kaspoof.exe` (UAC-elevated launcher) and `kaspoof-Setup-<version>[-arm64].exe`
(embedded payload), and writes `SOURCE-HASHES.txt` + `MANIFEST.txt`.

## Test on a fresh Windows 11 x64 machine

Prerequisites: Secure Boot OFF in BIOS, testsigning ON (`bcdedit /set testsigning on`
then restart), Memory Integrity/VBS/HVCI OFF, BitLocker OFF or suspended.

1. Run `kaspoof-Setup-<version>.exe` as administrator.
   - Installs to `C:\OemCfgLab` + `C:\ProgramData\OemCfg`
   - Signs `OemCfgFilter.sys` with the local test certificate
   - Registers the boot-start DiskDrive upper filter
   - Creates `kaspoof` Desktop + Start Menu shortcuts and launches the app
2. In **kaspoof**:
   - Status → **Preflight checks**: require `boot_ready=True` (service
     boot-start, signed filter, `UpperFilters`, UEFI loader entry, testsigning,
     Secure Boot off)
   - New identity → optionally enter a seed → **Apply new identity**
   - **Restart now** (blocked if boot readiness fails)
3. After restart and sign-in:
   - `kaspoof -Mode status` → `unified : YES`
   - `kaspoof -Mode verify` → `SUMMARY pass=N fail=0`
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

## Release checklist

- [ ] `build-release.ps1` succeeds with 0 build errors; record `MANIFEST.txt` and `SOURCE-HASHES.txt`.
- [x] VM lifecycle (ARM64, 2.0.7-arm64): fresh install → apply → reboot → verify → restore → reboot → verify → reapply → upgrade install with seed/journals preserved. Note: on the VM the VirtIO GPU driver resets `HardwareInformation.AdapterString` on every boot, so post-boot verify reports 39 pass / 1 fail (that GPU-only check); `-Mode repair` refreshes it live to 40/0. Real x64 DESKTOP reports 53/0.
- [x] Real x64 hardware lifecycle (DESKTOP, 2.0.7): in-place upgrade preserved seed/journals; restore → reboot verified `STATE: ORIGINAL` (61 pass / 0 fail, original name/MACs); reapply same seed → reboot verified 53 pass / 0 fail, `preflight boot_ready=True`; no Automatic Repair.
- [ ] `consistency-check.ps1` reports 0 failures.
- [ ] `leak-audit.ps1` / `fs-leak-audit.ps1` run with local needles; review residuals.
- [ ] `ioctl-fuzz.ps1` + Driver Verifier pass after any driver change.
- [ ] Package hashes recorded in release notes.
- Note: the unsigned test-signed setup can trigger a Windows Defender heuristic
  (`Trojan:Win32/Wacatac.B!ml` false positive) on some builds; add a local
  exclusion for `C:\ProgramData\OemCfg` + `C:\OemCfgLab` on the test machine.
- [ ] `docs/v2-roadmap.md` residual list updated.

## Recovery notes

If a boot failure occurs, use WinRE Command Prompt to restore the disk stack:

- Load the offline SYSTEM hive and set `UpperFilters=partmgr` on the DiskDrive class key.
- Disable/remove `OemCfgFilter` service from the offline hive.
- Set the ESP UEFI config to `mode=probe`.
- Reboot, then reinstall/reapply with the fixed installer (never delete/recreate
  a running boot-start service; hot-swap the `.sys` file instead).
