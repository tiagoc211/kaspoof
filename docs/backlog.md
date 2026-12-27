# Improvement backlog — hwid-lab

Created 2026-12-27 from the internet research / improvement discussion. This is a
**menu**, not a commitment: tick items as they are done (`[ ]` -> `[x]`), add the
date + commit/evidence to the Notes column, and leave the "why/limits" section
honest.

Status key: `[ ]` todo · `[x]` done · `[~]` in progress · `[!]` blocked/needs
decision (keep the box `[ ]` and prefix the item with `[!]` or note it in Notes).

At the time of writing: HwidDisk v8, HwidCtl v8b, HwidLab final app, SMBIOS
UEFI app chainloaded from the ESP, 48 baseline diff fields vs clean (44 spoofed
identifier paths + 2 IPv4 + 2 OS-update), leak audit 332 -> 218 registry hits,
signing blocked on user certificate.

## A. Realism / plausibility of existing outputs

| ID | Done | Item | Notes |
|---|---|---|---|
| A1 | [ ] | Remove `HLAB-` prefixes from all derived tokens (systemFamily, SKU, memory part, anything else branded) | Quick win, highest visible impact; keep OEM-style lengths/patterns |
| A2 | [ ] | Catalog-based disk models matched to media type (HDD vs SSD/NVMe), capacity and interface | No `Kingston` HDDs, no `Samsung -6BY...` codes; real per-vendor model lists |
| A3 | [ ] | Vendor-shaped disk serials and firmware from the same model family | Length/charset/prefix per vendor (Samsung NVMe, HGST, WD...); fix `ata-fw`/revision where relevant |
| A4 | [ ] | Decide MAC strategy: keep `02:` locally-administered vs real OUI + changed last 3 bytes | Decision only; no code until chosen |
| A5 | [ ] | SMBIOS value realism review (UUID v4 OK, serial grammar, no serial reused across types 1/2/3, no all-0/FF sentinels) | Verify + document |
| A6 | [ ] | Computer-name realism check (`DESKTOP-XXXXXXX`; Crockford already avoids ambiguous chars) | Verify only |
| A7 | [ ] | Document token-format rules in one place (pattern every derived token must follow) | Prevents regressions |

## B. New identifier surfaces / coverage

| ID | Done | Item | Notes |
|---|---|---|---|
| B1 | [ ] | Audit + patch extra SMBIOS types: Type 4 CPU records, Type 11 OEM strings, Type 39 power supply, Type 43 TPM device, batteries | Only where identifiers actually exist |
| B2 | [ ] | Audit UEFI NVRAM variables for vendor copies of UUID/serial (SystemUUID-like), firmware boot entries and the WinRE link; decide whether any can be safely overlaid | In-memory SMBIOS patch leaves NVRAM copies original |
| B3 | [ ] | Audit ACPI tables: `MSDM` (OEM key), SLIC, `_UID` in DSDT/SSDT | Likely read-only residuals; document |
| B4 | [ ] | Monitor EDID override (Microsoft-documented `EDID_OVERRIDE` / monitor-INF path), valid EDID (PNP code, product, serial, week/year, checksum) | Medium effort/risk; checksum + timing/capability blocks must stay valid |
| B5 | [ ] | TPM surface: only metadata (`Win32_Tpm` strings) touchable; EK/EK-cert/AIK are hardware-bound | Document as hard anchor unless TBS-level interception is ever attempted (not recommended) |
| B6 | [ ] | Windows install identities: `SusClientId`, `Dhcpv6DUID`, network profile GUIDs, `BuildGUID`, interface GUIDs (`NetCfgInstanceId`), BCD object GUIDs, machine SID | Decide scope; journaled registry ones first |
| B7 | [ ] | GPT disk/partition GUIDs (currently original) | Rewriting GPT is risky; likely document only |
| B8 | [ ] | USB device serials / Container IDs (needs USB filter driver) | Decide whether ever in scope |
| B9 | [ ] | GPU UUID / NVML / board serial | No validated method; keep consistency guard, document |
| B10 | [ ] | CHID verification: `ComputerHardwareIds` (WDK) before/after seed change; never missing/duplicated | Verification item |
| B11 | [ ] | Bluetooth PAN MAC / Bluetooth radio address (`Ligação de Rede Bluetooth 2` currently untouched; keyword ignored by PAN driver — LAB-37) | Project residual; also in HWIDChecker's BLUETOOTH ADAPTERS section |
| B12 | [ ] | Other Windows/advertising install IDs: Advertising ID, MSA Device PUID (GDID), WU `DPId4`, `SusClientIdValidation`, `WppRecorder_TraceGuid` | From HWIDChecker/Windows-Identifiers list; decide scope |
| B13 | [ ] | CPU identity (CPUID leaf, `Win32_Processor.ProcessorId`, any serial): silicon-bound; only SMBIOS Type 4 records are patchable (B1) | Decide: document residual (no CPUID spoofing without hypervisor) |
| B14 | [ ] | GPU `PNPDeviceID`/PCI ID, `DriverVersion`, `DriverDate`, VBIOS string residuals: evaluate registry-level alignment or document | Currently only name/vendor consistency guard (LAB-43) |

## C. Leak audit & verification tooling

| ID | Done | Item | Notes |
|---|---|---|---|
| C1 | [ ] | Filesystem leak audit: Prefetch, AmCache, ShimCache, UserAssist, RecentDocs, jump lists, WER reports, USN/MFT strings, driver-store copies, event logs, WMI repository | Extends `lab/leak-audit.ps1` beyond registry |
| C2 | [ ] | UEFI/ACPI/SMBIOS audit: raw SMBIOS vs Windows cache, UEFI variables, ACPI tables, current CHIDs | Read-only |
| C3 | [ ] | Cross-check with a third-party read-only inventory (HWIDChecker-style) before/after | Discover fields we have not thought of |
| C4 | [ ] | Automated cross-view consistency harness (raw IOCTL vs WMI vs registry vs Get-Disk/Get-PhysicalDisk per domain) | Would have caught the serial/firmware issues automatically |
| C5 | [ ] | Leak-audit baseline snapshots stored per release | Measurable regressions |
| C6 | [ ] | Add needles for firmware/OEM/catalog values to the audit list | Covers newly spoofed surfaces |
| C7 | [ ] | WMI repository / stale WMI cache and registry-cache audit: check whether old identifiers persist, evaluate rebuild/clean | WMI repository already listed under C1; this is the explicit follow-up/repair item |

## D. Kernel / storage depth

| ID | Done | Item | Notes |
|---|---|---|---|
| D1 | [ ] | FirmwareVersion via Storage WMI (LAB-49): try intercepting `IOCTL_STORAGE_FIRMWARE_GET_INFO` (`STORAGE_HW_FIRMWARE_INFO.Slot[].Revision[16]`) in HwidDisk | Align `Get-Disk`/`Get-PhysicalDisk.FirmwareVersion`; structure-level patch, needs VM + laptop verification |
| D2 | [ ] | NVMe `Enum\SCSI\...\HardwareID` revision copy of original firmware | PnP-owned; likely document only |
| D3 | [ ] | Port/miniport-level disk PNP id | Large/high risk; likely out of scope, keep documented |
| D4 | [ ] | USBSTOR / SD-card / NVMe-multi-namespace coverage tests for HwidDisk + hwidctl | Does behavior hold outside SATA/NVMe single-disk? |
| D5 | [ ] | IOCTL fuzz / malformed-buffer tests for HwidDisk patch handlers | Buffer sizes/offsets, 32-bit callers |

## E. Boot chain, signing & security posture

| ID | Done | Item | Notes |
|---|---|---|---|
| E1 | [! ] | Attestation signing: code-signing cert + Partner Center -> signed `HwidDisk.sys`/`.cat` | BLOCKED on user certificate; `docs/signing.md` ready |
| E2 | [ ] | Secure Boot vs unsigned UEFI SMBIOS app (`smbios.efi`): decide Microsoft UEFI CA signing vs custom db enrollment vs shim/MOK vs kernel-based SMBIOS patch (validate vs PatchGuard/HVCI) | Otherwise document Secure Boot as a limitation — see `docs/signing.md` caveat |
| E3 | [ ] | Post-signing cleanup: remove test cert/pfx, Defender exclusions, `testsigning off`, re-enable Secure Boot/VBS, re-verify spoof active | After E1 |
| E4 | [ ] | VBS/HVCI verification of the filter-only design after signing | |
| E5 | [ ] | Static analysis (SDV, `/analyze`) + optional HLK/WHQL validation of INF | |
| E6 | [ ] | UI/doc warning: BitLocker recovery key risk when toggling Secure Boot/testsigning | |
| E7 | [ ] | Antivirus / SmartScreen false-positive submission and reputation for the signed user-mode binaries (test-signed driver + UEFI app + registry edits are the shape AV/PUA heuristics dislike) | After E1; optional but expected for shipping |

## F. Robustness & operational lifecycle

| ID | Done | Item | Notes |
|---|---|---|---|
| F1 | [ ] | Repair / drift-check mode: re-verify UEFI boot entry, service, seed; re-stage SMBIOS after feature updates/BCD resets | |
| F2 | [ ] | Re-test survival on future Windows feature updates (26H2 passed) | |
| F3 | [ ] | Boot-entry resilience: detect/recover if firmware reorders or clears `{fwbootmgr}` sequence | |
| F4 | [ ] | Multi-machine portability: second real machine / different vendor, Intel RST RAID0, NVMe-only, no TPM, desktop | |
| F5 | [ ] | Windows 10 / older build compatibility (only if that matrix is wanted) | |
| F6 | [ ] | Crash-safe journaling: atomic write + fsync, partial-failure rollback test per layer | |

## G. Product / UX / packaging

| ID | Done | Item | Notes |
|---|---|---|---|
| G1 | [ ] | Seed backup/export (encrypted), import, seed history | |
| G2 | [ ] | Profiles / named identities (`clean`, `new identity`, saved seeds) | |
| G3 | [ ] | Dry-run / preflight: show planned changes and system checks (BitLocker, pending reboot, driver, ESP) before applying | |
| G4 | [ ] | Doctor/status score: per-layer status + consistency summary + coverage vs clean | |
| G5 | [ ] | GUI polish: pt-BR localization, progress/error reporting, confirmation guard for Restore | |
| G6 | [ ] | Single versioned installer/release: signed user-mode exes, checksums, changelog | |
| G7 | [ ] | Documented CLI/JSON mode (exit codes, `status --json`) for scripting | |

## H. Tool security & footprint hygiene

| ID | Done | Item | Notes |
|---|---|---|---|
| H1 | [ ] | Journal secrecy upgrade: current XOR key derives from the seed stored on disk (recoverable originals). Consider DPAPI- or TPM-sealed key for restore data | Trade-off: restore convenience |
| H2 | [ ] | Rename self-identifying footprint: service/driver/INF name, `ProgramData\hwidlab`, `C:\hwid-lab`, registry path, INF strings | Cheap now; must be before E1 attestation submission |
| H3 | [ ] | Ensure logs never persist seeds/originals; wipe logs by default | |
| H4 | [ ] | Decide seed storage location(s) (ESP only / registry only / both) and protect if feasible | |
| H5 | [ ] | Audit whether old values persist in VSS shadow copies / hiberfil / pagefile; document or clean | |

## I. Testing & QA

| ID | Done | Item | Notes |
|---|---|---|---|
| I1 | [ ] | Full new-identity -> Restore -> new-identity cycle on the VM (incl. SMBIOS config + driver uninstall/reinstall) | |
| I2 | [ ] | Final laptop Restore drill (needs T3 relink; reverts name to `LAPTOP-*`) | Do at the very end |
| I3 | [ ] | Driver Verifier soak after every driver change (v8 verified on VM only) | |
| I4 | [ ] | 32-bit/WOW64 + ARM64 caller probes | |
| I5 | [ ] | CI gate: baseline diff vs clean must equal the expected 48 fields | |
| I6 | [ ] | Second real hardware test (different OEM: Dell/Lenovo) for OEM-specific keys | HP-only keys currently exercised |

## J. Documentation / honesty

| ID | Done | Item | Notes |
|---|---|---|---|
| J1 | [ ] | Single residual register: each residual, why, effort to fix, risk (disk PNP, Storage-WMI firmware, NVMe `HardwareID` revision, `SWD\COMPUTER` device ID, TPM, EFI NVRAM, ACPI, USB, GPU, Bluetooth PAN, app MRUs, DigitalProductId, WBCL, protected `Setup\Upgrade\PnP`) | Much of this lives in AGENTS.md; consolidate |
| J2 | [ ] | Threat model & limits: what engineering-best does/does not cover (TPM/attestation anchors, Secure Boot dependency) | |
| J3 | [ ] | Update `docs/signing.md` with the Secure Boot / UEFI-app caveat (E2) | |
| J4 | [ ] | Keep README/final-product test counts current with matrix | |

## K. Blocked on you / out of scope (not actionable by code right now)

- **Blocked on user action:** code-signing certificate + Partner Center
  attestation (E1); physical BIOS decisions for Secure Boot key enrollment and
  Secure Boot on/off (E2); BitLocker policy (E6).
- **Out of scope by agreed boundary:** anti-cheat-specific evasion, game /
  anti-cheat trace cleaning, "undetected" claims. General OS-artifact hygiene
  (C1) stays in scope.
- **User-side admin/account tasks:** Microsoft Partner Center registration,
  certificate purchase/verification (research time/cost item L1 below).

## L. R&D / evaluate (previously parked in K — not impossible, just high-risk or high-effort)

These are deliberately kept as *evaluate/prototype* items: do the research or a
VM-only prototype, then keep or drop with a written reason. None is a
commitment; each has a "stop condition" so we don't sink time.

| ID | Done | Item | Risk / stop condition |
|---|---|---|---|
| L1 | [ ] | Attestation practicalities: check current Partner Center / EV code-signing requirements for an individual, approximate cost, whether Azure Trusted Signing or any MS program covers kernel-mode attestation; write the result into `docs/signing.md` | Research only; no code |
| L2 | [ ] | **Secure-Boot-compatible SMBIOS options** — evaluate (a) kernel-level SMBIOS spoofing via `mssmbios` registry cache (`Services\mssmbios\Data\SMBiosData`) / early boot ordering so a signed driver can replace the UEFI app, (b) UEFI app signing paths: own cert into firmware `db` on this HP, Microsoft UEFI CA submission, shim + MOK chainload, (c) hybrid: kernel SMBIOS patch + UEFI app only where possible | Highest-value R&D item. Stop condition: if mssmbios cache isn't consumed by WMI/`GetSystemFirmwareTable`, or if all signing paths need firmware Setup Mode we don't have → keep documented limitation |
| L3 | [ ] | TPM evaluation: enumerate what is software-visible (`Win32_Tpm`, TPM device registry keys, `Get-TpmEndorsementKeyInfo` via NCrypt/TBS); assess a TPM PDO filter for naive consumers | Stop condition: any cryptographic challenge/attestation can't be answered with a fake EK (private key is in the real TPM); changing TPM responses risks BitLocker/Windows Hello. Likely document-only |
| L4 | [ ] | GPU identification path research: document where NVML/NVAPI/NVCPL/DXGI read UUID / board serial / PDI from (driver IOCTLs), check for any supported registry/query override; evaluate whether non-cryptographic consumers can be addressed cleanly | Stop condition: if everything goes through the vendor kernel driver's private IOCTLs (blocked by HVCI/PatchGuard) → keep consistency guard, document |
| L5 | [ ] | **Storage port/miniport-level filter prototype (VM)**: Storport/ATA/NVMe port or LUN filter to rewrite INQUIRY/IDENTIFY *before* PnP builds the device ID — the only route to disk `PNPDeviceId` / `Enum\SCSI` / HardwareID | High risk (boot stability, BitLocker, Secure Boot signing). Stop condition: prototype in VM with Driver Verifier + revert drill; drop if boot instability or breaks within 2 cycles. Would supersede D3 and probably D2 |
| L6 | [ ] | GPT disk/partition GUID rotation experiment (VM): `diskpart uniqueid disk`, GPT header CRC rewrite, BCD/BitLocker/recovery impact; start with data disks only | Stop condition: any effect on boot/BCD/recovery → data-disk-only or drop. Relates to B7 |
| L7 | [ ] | Hypervisor / DMA / VM-based spoofers: review public designs for coverage ideas only (SMBIOS, GPU, monitor, TPM, EFI, USB lists) | Not adopting: conflicts with native Windows + Secure Boot/VBS/HVCI direction; no hardware. Read-only research |

## Starter set (highest value per effort)

1. **A1** (`HLAB-` removal) + **A2/A3** (disk model/serial/firmware catalogs)
2. **C1/C2/C4** (extended audit + cross-view consistency harness)
3. **B1** extra SMBIOS types + **B10** CHID check
4. **D1** `IOCTL_STORAGE_FIRMWARE_GET_INFO` + **E2/L2** Secure Boot SMBIOS decision (L2 may retire E2 by moving SMBIOS into the signed kernel driver)
5. **H1** journal/seed security + **H2** footprint rename (before any signing submission)
