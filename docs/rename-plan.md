# Footprint rename plan (H2 / M14 / D-02)

Goal: make the tool footprint look like neutral device-configuration software
instead of carrying the lab name. Public product name can stay "HWID Lab" in
the UI; the machine-visible artifacts should not.

## Done already (2026-12-28)

- Test certificate subject changed from `CN=HWID Lab Test Signing` to
  **`CN=OEM Configuration Filter`**; pfx default renamed to
  `oemcfg-filter.pfx` (password `oemcfg-filter-signing`).
  `HwidLab -Mode preflight` checks the new subject; old cert/pfx removed after
  the refreshed driver loads.

## Proposed neutral names (decide before executing)

| Current | Proposed |
|---|---|
| Service/driver `HwidDisk` / `HwidDisk.sys` | `OemCfgFilter` / `OemCfgFilter.sys` |
| INF `HwidDisk.inf` | `OemCfgFilter.inf` |
| `C:\ProgramData\hwidlab` | `C:\ProgramData\OemCfg` |
| `C:\hwid-lab` (repo on laptop) | `C:\OemCfgLab` |
| ESP `\EFI\hwidlab\` | `\EFI\OemCfg\` |
| Boot entry `HWID Lab UEFI SMBIOS` | `OEM Configuration Table Loader` |
| Journal files `hwidctl-journal.tsv`, `mac-journal.json` | `cfg-journal.dat`, `netcfg-journal.dat` |
| Boot entry `hwidctl.exe` | keep (CLI name) or `cfgctl.exe` |
| `hwidlab-test.pfx` | `oemcfg-filter.pfx` (done) |

## Change inventory (search & replace, then test on VM from scratch)

1. `lab/driver/HwidDisk.c`: seed registry path
   `\Registry\Machine\System\CurrentControlSet\Services\HwidDisk\Parameters`
   → new service name.
2. `lab/driver/install-hwiddisk.ps1` defaults: `$Service`, `$Sys`, `$Built`,
   class-guard message.
3. `lab/driver/sign-hwidecho.ps1` subject/pfx already renamed; update paths if
   ProgramData folder is renamed.
4. `lab/driver/HwidDisk.inf` (if shipped) and `lab/final/build-release.ps1`
   (`driver\` file names).
5. `lab/uefi/stage-smbios.ps1` + `SmbiosUefi.c` report paths / boot entry
   description / ESP directory; `lab/uefi/collect-smbios.ps1`.
6. `lab/HwidCtl.cpp`: `kJournalPath`, static string "HwidDisk"/"hwidlab"
   comments are harmless; journal filename used by HwidLab.
7. `lab/mac-spoof.ps1`: default `-Journal` path.
8. `lab/final/HwidLab.ps1`: `$Repo`, `$Hwidctl`, `$MacSpoof`, `$DiskInstall`,
   `$SvcKey`, `$HwidJournal`, `$MacJournal`, `$SavedSmbios`, `$ProfileDir`,
   `$TestCertSubject`, `stage-smbios` path, `DRV` path in preflight, text
   strings mentioning HWID Lab (optional).
9. `lab/leak-audit.ps1`, `lab/fs-leak-audit.ps1`, `lab/consistency-check.ps1`,
   `lab/uefi-audit.ps1` defaults (paths, Efi dir, subject).
10. Docs and `lab/TestMatrix.csv` references (docs can keep historical notes).
11. `docs/decisions.md` D-02 updated to "done" after migration.

## Migration sequence (laptop; needs one reboot + sign-in)

1. On VM: create a fresh work clone, install everything with the new names from
   scratch, run `new-identity` → reboot → `status`/`preflight`/`consistency` →
   `restore` → reboot. Only proceed if green.
2. On laptop:
   - copy new code to the new repo path (`C:\OemCfgLab`), move ProgramData
     folder (`C:\ProgramData\OemCfg`), update seeds/journal/pfx;
   - build/sign x64 driver with new service/file name;
   - `install-hwiddisk.ps1 -Action uninstall` (old) → reboot is NOT yet done:
     add new filter alongside in one go: copy new sys, create new service,
     replace `HwidDisk` with `OemCfgFilter` in DiskDrive `UpperFilters`
     (order: `partmgr,OemCfgFilter`), keep seed value;
   - stage SMBIOS app with new ESP dir / boot entry description and remove the
     old firmware entry (`bcdedit /delete {old}`), keep bootsequence;
   - reboot → sign in → `preflight` (driver Valid, new cert trusted,
     testsigning Yes, unified seeds) → `consistency` (59/0) → full leak/fs
     audits; delete old certs/pfx/ESP folder/old boot entry.
3. Rollback: keep `HwidDisk.sys` signed by the old cert until the new filter is
   confirmed running; if boot fails, use the old service name in UpperFilters
   from a recovery prompt.

## Not changing (accepted / low value)

- Registry inside HKLM keys we only read (driver's own keys renamed with
  service), `C:\Windows\System32\drivers\<new>.sys` path is unavoidable.
- UI window title/product name "HWID Lab" (only visible when the app is open).
