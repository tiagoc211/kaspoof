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

Builds are deterministic: MSVC `/Brepro`, Roslyn `csc /deterministic+ /debug-`
(found under VS Build Tools), fixed release-note text, and a deterministic
sorted zip with fixed timestamps for the setup payload. Verify two independent
builds produce identical hashes:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File lab\final\verify-reproducible-build.ps1 -Repo C:\OemCfgLab -Version 2.1.5 -Arch arm64
```

Expected final line: `reproducible=True ...`.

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
   - `kaspoof -Mode verify` → `SUMMARY pass=N fail=0` (includes `netprof.*`
     checks: profile key GUIDs, names/descriptions, dates, signature→profile
     references, and active connection profile name matching the registry)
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
.conda/bin/python lab/final/e2e_vm.py --setup runs/realhw/relay-stage/kaspoof-Setup-2.1.5-arm64.exe
```

It asserts: fresh install → apply → reboot → verify → restore → reboot
ORIGINAL → failed-apply rollback → reapply → reboot verify → upgrade install
preserving seed/journals → uninstall → reboot clean (runtime/ProgramData/cert/
scheduled task removed).

Last verified on ARM64 VM: `[e2e] OK` for all seven phases (run against the
2.1.2 product payload; 2.1.5 only adds tooling/docs and reproducible-build flags).

## Release checklist

- [ ] `build-release.ps1` succeeds with 0 build errors; record `MANIFEST.txt` and `SOURCE-HASHES.txt`.
- [x] `verify-reproducible-build.ps1` reports `reproducible=True` (2.1.5 arm64 + x64 verified; repeated builds matched zip/setup SHA-256).
- [x] `lab/final/e2e_vm.py` passes (`[e2e] OK` on ARM64 VM).
- [x] VM lifecycle (ARM64, 2.1.0-arm64 with `netprof`): fresh install → apply → reboot → verify → restore → reboot → verify → reapply → upgrade install with seed/journals preserved. Post-reboot verify reports 48 pass / 1 fail (only the VM VirtIO GPU `HardwareInformation.AdapterString` reset); `-Mode repair` refreshes it live to 49/0. Restore returns the original NetworkList profile `Network` and NLA/internet work; failed-apply rollback restores profile keytree records too. Real x64 DESKTOP 2.1.0: apply/repair → reboot verify 70/0 (both profiles/signatures renamed, active connection profile `Network-*`, internet + gateway ping OK); restore → reboot verify 78/0 (`STATE: ORIGINAL`); reapply → reboot verify 70/0 with `preflight boot_ready=True`.
- [x] Real x64 hardware lifecycle (DESKTOP, 2.0.7 + 2.1.0): in-place upgrade preserved seed/journals; restore → reboot verified `STATE: ORIGINAL` (78 pass / 0 fail on 2.1.0 with netprof, original name/MACs/profiles); reapply same seed → reboot verified 70 pass / 0 fail, `preflight boot_ready=True`; no Automatic Repair.
- [ ] `consistency-check.ps1` reports 0 failures.
- [ ] `leak-audit.ps1` / `fs-leak-audit.ps1` run with local needles; review residuals.
- [ ] `ioctl-fuzz.ps1` + Driver Verifier pass after any driver change.
- [ ] Package hashes recorded in release notes.
- Note: the unsigned test-signed setup can trigger a Windows Defender heuristic
  (`Trojan:Win32/Wacatac.B!ml` false positive) on some builds; add a local
  exclusion for `C:\ProgramData\OemCfg` + `C:\OemCfgLab` on the test machine.
- [ ] `docs/v2-roadmap.md` residual list updated.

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
