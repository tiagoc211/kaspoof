# v2 plan — deeper identity, broader coverage, same discipline

v1.0.0 is the five-layer identity workshop (SMBIOS pre-boot, storage filter,
user-mode registry/volume journal, MAC keyword, monitor EDID) with a release
package and installer. v2 keeps the same rules — one master seed, journaled and
reversible, consistency-checked, documented residuals, and **no anti-cheat
evasion / hooks / hiding** (D-09, D-16) — and goes deeper where the remaining
identifiers actually live.

## Workstream 1 — storage identity at the source (highest value)

Today ~105 of the 204 registry leak hits are disk PnP identities
(`Enum\SCSI\Disk&Ven_…`, HardwareIDs, `Services\disk|partmgr|EhStorClass\Enum`,
DeviceClasses, `Win32_DiskDrive.PNPDeviceID`) that the class filter cannot
reach. The R&D spike (LAB-71/74) shows a Storport **virtual miniport** supplies
the identity from the first enumeration.

- **2b — persistent backing store.** Replace the volatile 32 MiB RAM store
  with a persistent backing (file on an existing volume, or a second physical
  disk forwarded at the SRB level). Handle `FLUSH`/FUA, UNMAP, large and
  concurrent I/O; crash-consistency; never forward SMART/ATA pass-through to
  the real disk.
- **Product shape.** Per-disk opt-in identity layer for **data disks** (same
  master seed + catalog rules); `OemCfgFilter` keeps covering the boot disk,
  which a miniport cannot reasonably front without becoming the boot path
  (crashdump, updates, BitLocker, recovery) — out of scope unless explicitly
  requested.
- **Validation gates.** Data-integrity round-trips, chkdsk, full-surface
  read-after-write, concurrent queue depth, Driver Verifier, VM reset loops,
  rollback to the original disk in one step.
- **CLI/GUI.** `OemCfg.ps1` shows the virtual disk as a layer, applies/reverts
  it with the same seed; `restore` removes it.

## Workstream 2 — coverage and hardware matrix

| Item | What | Needs |
|---|---|---|
| D4 | USB stick / SD card / NVMe multi-namespace behaviour (USBSTOR serials, container IDs) | USB stick + SD card |
| F4 / I6 | Second physical machine, different OEM (Dell/Lenovo), Intel RST, NVMe-only, no-TPM, desktop; OEM-specific registry keys | Another PC |
| F5 | Windows 10 / older builds | Win10 VM or PC |
| I2 | Final laptop Restore drill (returns to originals; needs T3 relink) | Owner go-ahead |

## Workstream 3 — deeper domains (research-first, lab-only)

Each is an experiment with a written stop condition; nothing ships without
evidence and reversibility.

- **Monitor EDID**: explore why Windows took only the name descriptor on the
  reference panel; document the boundary of the supported override route.
- **TPM / attestation**: defensive study of what a verifier can learn
  (EK/EKcert/AIK, Quote); no spoofing claims.
- **PCI / GPU**: measure exactly which identity fields are reachable through
  supported interfaces; keep the consistency guard (D-03).
- **ACPI / NVRAM**: read-only mapping of identity-bearing tables/variables
  (MSDM, vendor NVS); no firmware writes.
- **Hypervisor / early boot**: only as a documented systems-engineering study
  on the lab VM — no stealth or evasion features.

## Workstream 4 — product polish

- GUI progress reporting for long actions (apply, deep-clean, audits) and a
  log tab; pt-BR is done in v1.0.0 (G5), add other locales only on request.
- Installer checks: detect Secure Boot / testsigning / BitLocker state up
  front and explain the required actions; optional `restore-release.ps1`.
- Profiles: import/export (still DPAPI-bound), rename, notes.
- `OemCfg.ps1` split into modules only if it keeps single-file deployment
  simple for the release.

## Workstream 5 — release & trust

- CI: pytest, PowerShell parse check, Markdown link check, TestMatrix lint.
- Reproducible `build-release.ps1` run from a clean VM checklist; signed
  `OemCfg-<version>.zip.sha256` recorded in the release notes.
- Signing path if the product ever leaves test-signing: EV certificate flow
  already documented in `docs/signing.md` (no certificate purchase under D-01).
- Changelog per release; keep `docs/residuals.md` and `docs/decisions.md`
  current — they are the product's credibility.

## Non-goals (unchanged)

- Anti-cheat-specific evasion, ban evasion, "undetected" claims.
- Kernel hooking (SSDT/IRP pointer swaps/code patching), DKOM, driver hiding.
- Hypervisor stealth / memory-view trickery, firmware flashing, TPM/PCI
  cryptographic forgery.

## Exit criteria for v2.0.0

1. Data-disk identity layer (Workstream 1) validated on a test machine with a
   scratch data disk: file-system round-trip clean, `Enum\SCSI` + HardwareIDs
   + `Services\disk\Enum` derived, one-step revert verified.
2. At least D4 and F5 closed (USB/SD coverage and a Windows 10 VM run).
3. No regression in the v1.0.0 gates: consistency 59/0 on the reference
   laptop, leak-audit counts at or below 204 / 27, repair no drift, restore
   returns originals.
4. Release built by `lab/final/build-release.ps1`, installer tested on a fresh
   machine, notes and residuals updated.
