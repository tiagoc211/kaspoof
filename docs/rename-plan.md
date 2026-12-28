# Footprint rename (H2 / M14 / D-02) — executed 2026-12-28

Goal: make the tool footprint look like neutral device-configuration software
instead of carrying the lab name. Public product name stays "HWID Lab" in docs;
machine-visible artifacts do not carry it. Status: **done** — cert subject
(LAB-68), VM fresh-install cycle (LAB-69), live laptop migration (LAB-70).

## Final names

| Old | New |
|---|---|
| Cert subject `CN=HWID Lab Test Signing` | `CN=OEM Configuration Filter` (LAB-68), pfx `oemcfg-filter.pfx` |
| Service / driver `HwidDisk` / `HwidDisk.sys` | `OemCfgFilter` / `OemCfgFilter.sys` |
| INF `HwidDisk.inf` | `OemCfgFilter.inf` |
| `C:\ProgramData\hwidlab` | `C:\ProgramData\OemCfg` |
| `C:\hwid-lab` (repo copy on the laptop) | `C:\OemCfgLab` (runtime-only tree) |
| ESP `\EFI\hwidlab\` (`smbios.efi`, `smbios-config.txt`, report/raw files) | `\EFI\OemCfg\` (`oemcfg.efi`, `config.txt`, `report.txt`, `raw-*.bin`, `chainload-failed.txt`) |
| Boot entry `HWID Lab UEFI SMBIOS` | `OEM Configuration Table Loader` |
| `hwidctl-journal.tsv` / `mac-journal.json` | `cfg-journal.dat` / `netcfg-journal.dat` |
| `hwidctl.exe` / `mac-spoof.ps1` / `HwidLab.ps1` | `cfgctl.exe` / `netcfg.ps1` / `OemCfg.ps1` |
| Scheduled task `HwidLab-T3Code` (T3 Code autostart, control channel) | `T3Code-Startup` (same action; Principal set by SID after the rename broke the cached `LAPTOP-…\costa` name) |
| Defender exclusion `C:\ProgramData\hwidlab` | `C:\ProgramData\OemCfg` (`C:\UnlockTool` untouched) |
| Seed/profile headers `HWIDLAB-SEED-V1` / `HWIDLAB-PROFILE-V1`, status format `hwidlab-status-v1`, v3 journal magic `# hwidctl journal v3`, MAC journal header `# mac journal v2` | `OEMCFG-SEED-V1` / `OEMCFG-PROFILE-V1`, `oemcfg-status-v1`, `# cfgctl journal v3`, `# netcfg journal v2` — readers still accept the old headers/magics |

## Deliberately retained (documented, not visible as a product name on disk)

- **Hash-domain salts** (`hwidlab/disk/...`, `hwidlab/smbios/v1/`,
  `hwidlab/hwidctl/v1/`, `hwidlab/net/v1/`, `hwidlab/mac-journal/v2/`,
  `hwidlab/journal/v2|v3`, `hwidlab/edid/v1/`): changing them would change
  every derived token for an existing seed (current laptop identity would
  drift from its journal/WMI copies). They remain inside the binaries/journal
  (`strings` on `cfgctl.exe`, `OemCfgFilter.sys`, `oemcfg.efi` shows them).
- Legacy journal magic strings (`# hwidctl journal v1/v2/v3`,
  `# mac journal v2`) in binaries for backward-compatible decoding.
- DPAPI entropy strings `hwidlab/journal/v3`, `hwidlab-edid-v1`,
  `hwidlab-seed-v1`, `hwidlab-profile-v1` (inside DPAPI blobs / binary only).
- `HwidCtl` → `CfgCtl` internal C++ names were renamed; `HWIDCTL_FAIL_AFTER`
  → `CFGCTL_FAIL_AFTER` (test hook).
- UI window title/dialog captions now say "OEM Configuration" (CLI header
  `CfgCtl`).

## Migration executed

1. **VM fresh install (LAB-69)**: `vmctl reset` work clone → build arm64
   `cfgctl.exe` (selftest 50 checks incl. legacy journal decode), arm64
   `OemCfgFilter.sys` + sign, arm64 `oemcfg.efi` → `install-filter.ps1`
   (`UpperFilters=partmgr,OemCfgFilter`), `stage-uefi.ps1` (new entry,
   bootsequence armed) → `OemCfg.ps1 -Mode new-identity -Seed vm-rename-A
   -NoReboot` → reboot → `SPOOF ACTIVE`, filter Running, seed unified,
   consistency 29 pass / 3 env-only fails (VirtIO GPU guard N/A, QEMU disk
   firmware-info path — both pre-existing VM quirks) → `restore` → reboot →
   originals back (name/ProductId/QEMU NVMe, filter service absent).
   `new-identity` and `restore` now arm the one-shot UEFI entry themselves via
   `stage-uefi.ps1`; `Get-FwBootState` parses bcdedit entries in two passes
   (path precedes description) and requires the `\EFI\OemCfg\oemcfg.efi` path.
2. **Laptop (LAB-70, one reboot + sign-in)**: `lab/laptop/migrate-rename.ps1`
   (stage 1) + `finish-rename.ps1` (stage 1b) + one task fix + reboot:
   - `C:\OemCfgLab` extracted from the runtime-only zip; `C:\ProgramData\OemCfg`
     populated (`cfgctl.exe`, journals renamed with content intact, pfx, uefi).
   - Driver signed with the neutral cert, `sc create OemCfgFilter … start= boot
     … Group` as a plain boot driver, seed copied to
     `Services\OemCfgFilter\Parameters\Seed`, `UpperFilters=partmgr,OemCfgFilter`,
     old service deleted (removed at reboot).
   - `stage-uefi.ps1 -Mode patch -Seed master-a224fdb72c0f9719` → new firmware
     entry `OEM Configuration Table Loader` at `\EFI\OemCfg\oemcfg.efi`,
     bootsequence armed; old entry deleted; old ESP dir removed.
   - Defender exclusion, scheduled task, old driver files and old directories
     (`C:\hwid-lab`, `C:\ProgramData\hwidlab`, `HwidDisk.sys`, `HwidEcho.sys`)
     removed after the post-reboot health check.
3. **Post-reboot laptop**: preflight unified (4 layers, then 5 with EDID),
   driver `Valid` signed by `CN=OEM Configuration Filter`, `OemCfgFilter`
   Running, `UpperFilters=partmgr,OemCfgFilter`, old service absent,
   `SPOOF ACTIVE` with the same tokens as before the rename
   (`master-a224fdb72c0f9719`: `DESKTOP-QZKH2G2`, ProductId
   `00330-28866-46561-AA129`, volumes `0288043F/D6DF3651/FA6B902E`, Wi-Fi
   `02-D7-86-80-05-77`, Ethernet `02-69-97-70-C9-1A`, both catalog disks
   unchanged), consistency **59 pass / 0 fail**, repair no drift, ESP
   `Microsoft,Boot,HP,OemCfg` (`oemcfg.efi`, `config.txt`).
   Registry leak audit: **204** hits (was 207) — no new hits from the rename.
   fs leak audit: 60 hits — **WER Kernel_117 LiveKernelEvent reports** (new,
   display-driver reset artifacts, contain originals; deep-clean removes WER)
   + the first laptop zip's `docs/`, `lab/TestMatrix.csv`,
   `lab/laptop/make-leak-needles.py` and comment examples in
   `lab/uefi/OemCfgUefi.c`. Fixed by shipping only the runtime files in
   `C:\OemCfgLab` (no docs / TestMatrix / needle builder / .c sources), then
   deep-clean + re-audit (see LAB-73 / `docs/residuals.md`).

## Notes / rollback

- The renamed driver is the same code path (only service key, binary/file
  names and internal prefix `OemCfgFilter*` / `OEMCFG_*` changed).
- Rollback in an emergency: restore `HwidDisk.sys` + service from a seed/
  staging copy, set `UpperFilters=partmgr,HwidDisk`, point the ESP back to
  `\EFI\hwidlab\smbios.efi` (the old zip is in `runs/`/staging history).
- `C:\OemCfgLab` on the laptop is a **runtime tree only** (`OemCfg.ps1`,
  `edid-override.ps1`, `netcfg.ps1`, audits, stage/install/sign scripts,
  INF, migrate/verify scripts). Sources and docs live in the dev repo only.

## Follow-up found during verification (LAB-70/73): loader must be first in BootOrder

After the migration the new `OEM Configuration Table Loader` entry was created
by `bcdedit /copy {bootmgr}` and armed only with a one-shot `bootsequence`.
On the next-but-one reboot the bootsequence had been consumed and Windows Boot
Manager (first in `displayorder`) started directly: Windows ran with the
**original** SMBIOS for one session (HP alignment consistency 12 fails, e.g.
`hp.sku:HP\CommonInfo`, raw Type-1 hashes original; registry leak audit
204 → 253 because `HardwareConfig\Current`, `mssmbios\Data\SMBiosData` and
`Policies\HP\Consent\SystemFamily` then held the real values; fs audit also
showed WER `Kernel_117` LiveKernelEvent reports from display resets).
Fixes:

- `lab/uefi/stage-uefi.ps1` also sets `displayorder {id} /addfirst` → the app
  runs at *every* boot (patch + chainload), `preflight` reports `first=True`,
  `repair` requires in-order + first + path (otherwise it re-stages and asks
  for a reboot).
- `OemCfg.ps1` deep-clean also removes `HKLM\SYSTEM\HardwareConfig\Current`
  and the `LastConfig` value (rebuilt from live SMBIOS at next boot).
- UEFI app writes `raw-before.bin` / `raw-after.bin` only when the ESP config
  has `raw=1` (default off — `raw-before.bin` is the original firmware table,
  an on-ESP leak); the x64 app was redeployed to the ESP (`oemcfg.efi`
  31232 B, sha256 `0056c00d…`), old raw files removed.
- `preflight` now also counts the EDID layer (`seed_layers=5` when the EDID
  journal exists) and prints `edid_journal=`.
