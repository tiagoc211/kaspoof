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
| A1 | [x] | Remove `HLAB-` prefixes from all derived tokens (systemFamily, SKU, memory part, anything else branded) | DONE LAB-50 (SMBIOS pattern-preserving v2; no HLAB anywhere; `docs/token-formats.md`) |
| A2 | [x] | Catalog-based disk models matched to media type (HDD vs SSD/NVMe), capacity and interface | DONE LAB-51: v9b live: 1TB HDD -> `WDC WD10EZEX-08WN4A0`, 256GB NVMe -> `SAMSUNG MZVLB256HAHQ-000L7` (capacity + length matched, NUL padded) |
| A3 | [x] | Vendor-shaped disk serials and firmware from the same model family | pattern-preserving serial/fw live & consistent across ATA/VPD80/SMART/NVMe/descriptor/FW-info (`NO9733ECCYUUEQ`, `0189_66P3_14Q9_92N2.`, `LQ2SS7N1`, `TBB13P3E`); serial keeps the original vendor's format shape (not re-mapped to catalog vendor) |
| A4 | [x] | Decide MAC strategy: keep `02:` locally-administered vs real OUI + changed last 3 bytes | DECIDED: keep `02:` locally-administered unicast (privacy: real OUI doesn't leak vendor; documented in token-formats) |
| A5 | [x] | SMBIOS value realism review (UUID v4 OK, serial grammar, no serial reused across types 1/2/3, no all-0/FF sentinels) | verified LAB-50 (UUID v4, serial lengths, placeholders kept e.g. chassis; DIMM 8-hex serial) |
| A6 | [x] | Computer-name realism check (`DESKTOP-XXXXXXX`; Crockford already avoids ambiguous chars) | verified (DESKTOP-XXXXXXX unchanged) |
| A7 | [x] | Document token-format rules in one place (pattern every derived token must follow) | DONE `docs/token-formats.md` |

## B. New identifier surfaces / coverage

| ID | Done | Item | Notes |
|---|---|---|---|
| B1 | [x] | Audit + patch extra SMBIOS types: Type 4 CPU records, Type 11 OEM strings, Type 39 power supply, Type 43 TPM device, batteries | audited: T4 serial/asset/part empty, T22 battery serial empty, T0 static, T43 vendor/fw only; T11 13 OEM strings left as-is (documented); no unpatched unique identifiers found |
| B2 | [x] | Audit UEFI NVRAM variables for vendor copies of UUID/serial (SystemUUID-like), firmware boot entries and the WinRE link; decide whether any can be safely overlaid | In-memory SMBIOS patch leaves NVRAM copies original |
| B3 | [x] | Audit ACPI tables: `MSDM` (OEM key), SLIC, `_UID` in DSDT/SSDT | Likely read-only residuals; document |
| B4 | [x] | Monitor EDID override (Microsoft-documented `EDID_OVERRIDE` / monitor-INF path), valid EDID, preserve `GraphicsDrivers\Configuration` | DONE (LAB-72, D-13, `lab/edid-override.ps1`): 5th seed layer; block-0 vendor/product/serial/week/year + name/serial descriptors derived (timing DTDs byte-identical), written to driver-key HKR + enum-key + Device Parameters `EDID_OVERRIDE` + `EDID`, checksum + validation, DPAPI journal, revert; integrated in `OemCfg.ps1` status/new-identity/restore/repair/preflight. On the laptop panel WMI `UserFriendlyName` follows the override (`HKCBDFB`); manufacturer/product/serial/date + `DISPLAY\AUO23ED` PnP ID stay hardware-derived (documented residual §E) |
| B5 | [x] | TPM surface: only metadata (`Win32_Tpm` strings) touchable; EK/EK-cert/AIK are hardware-bound | documented in `docs/threat-model.md`/`docs/residuals.md` (TPM EK/EKcert/AIK hardware-bound; only metadata surfaces exist); deep interception tracked as M1 |
| B6 | [x] |  Windows install identities: `SusClientId`, `Dhcpv6DUID`, network profile GUIDs, `BuildGUID`, interface GUIDs (`NetCfgInstanceId`), BCD object GUIDs, machine SID | Decide scope; journaled registry ones first ; PARTIAL: `Dhcpv6DUID` (REG_BINARY DUID-LLT) + Windows Update `SusClientId` (v4 GUID) journaled in hwidctl v11b (roundtrip verified, rollback of failed v11 verified). Remaining: Advertising ID (HKCU), network profile/interface GUIDs, BCD object GUIDs, machine SID, SusClientIdValidation ; DONE (hwidctl v11b DUID/SusClientId; remaining profile/interface/BCD GUIDs + machine SID left untouched and documented in residuals) |
| B7 | [x] | GPT disk/partition GUIDs (currently original) | documented as residual; VM experiment tracked as L6 |
| B8 | [x] | USB device serials / Container IDs (needs USB filter driver) | scoped: needs USB filter driver, R&D prototype tracked as M9 |
| B9 | [x] | GPU UUID / NVML / board serial | documented; GPU UUID/NVML/board serial read via vendor driver IOCTLs (L4/M2) |
| B10 | [x] | CHID verification: `ComputerHardwareIds` (WDK) before/after seed change; never missing/duplicated | verified: 15 CHIDs; 9/15 rotated when SMBIOS serial/family/SKU changed; 6 unchanged (fields unchanged) |
| B11 | [x] | Bluetooth PAN MAC / Bluetooth radio address (`Ligação de Rede Bluetooth 2` currently untouched; keyword ignored by PAN driver — LAB-37) | documented residual (BT PAN keyword ignored LAB-37); driver/HCI evaluation tracked as M10 |
| B12 | [x] |  Other Windows/advertising install IDs: Advertising ID, MSA Device PUID (GDID), WU `DPId4`, `SusClientIdValidation`, `WppRecorder_TraceGuid` | PARTIAL: SusClientId spoofed (v11b); remaining Advertising ID/DPId4/WppRecorder_TraceGuid/SusClientIdValidation documented in residuals ; DONE (SusClientId spoofed; Advertising ID per-user HKCU, DPId4/WppRecorder/SusClientIdValidation documented residuals) |
| B13 | [x] | CPU identity (CPUID leaf, `Win32_Processor.ProcessorId`, any serial): silicon-bound; only SMBIOS Type 4 records are patchable (B1) | decided: document residual; CPUID/ProcessorId silicon-bound, SMBIOS T4 serial/asset/part are empty on laptop |
| B14 | [x] | GPU `PNPDeviceID`/PCI ID, `DriverVersion`, `DriverDate`, VBIOS string residuals: evaluate registry-level alignment or document | documented residual: PCI ID/PNPDeviceID/VBIOS/DriverVersion/Date unchangeable cleanly (L4/M2/M3) |

## C. Leak audit & verification tooling

| ID | Done | Item | Notes |
|---|---|---|---|
| C1 | [x] | Filesystem leak audit: Prefetch, AmCache, ShimCache, UserAssist, RecentDocs, jump lists, WER reports, USN/MFT strings, driver-store copies, event logs, WMI repository | DONE LAB-52/53: `lab/fs-leak-audit.ps1` (ASCII+UTF-16+filename, safe walk) + deep-clean v3: filesystem hits 507 -> 134 -> 27 (all remaining = old computer name in user's Recent shortcuts/jumplists, normal-rename MRU left alone) |
| C2 | [x] | UEFI/ACPI/SMBIOS audit: raw SMBIOS vs Windows cache, UEFI variables, ACPI tables, current CHIDs | script `lab/uefi-audit.ps1`: raw SMBIOS vs WMI vs mssmbios cache, ACPI table list, CHID via WDK tool; run on VM + laptop. UEFI variable probe returns absent (GetFirmwareEnvironmentVariable path needs revisit) |
| C3 | [x] | Cross-check with a third-party read-only inventory (HWIDChecker-style) before/after | Discover fields we have not thought of |
| C4 | [x] | Automated cross-view consistency harness (raw IOCTL vs WMI vs registry vs Get-Disk/Get-PhysicalDisk per domain) | DONE: `lab/consistency-check.ps1` laptop 55/4 -> 57/2 -> **59 pass / 0 fail** (LAB-51) |
| C5 | [x] | Leak-audit baseline snapshots stored per release | snapshots kept in `runs/realhw/phase3/` (`p3-p4*` baselines, `p4-leak-audit-*`, `p4-fs-leak-report*`); referenced by LAB rows |
| C6 | [x] | Add needles for firmware/OEM/catalog values to the audit list | firmware needles added (`disk0_firmware`/`disk1_firmware`); audit v5: 207 hits, `disk1_firmware=2` (NVMe Enum\SCSI HardwareID), no disk0_firmware |
| C7 | [x] | WMI repository / stale WMI cache and registry-cache audit: check whether old identifiers persist, evaluate rebuild/clean | audited: `wbem\Repository` scanned by fs-leak-audit (no hits after deep-clean); mssmbios cache audited via uefi-audit; no rebuild needed |

## D. Kernel / storage depth

| ID | Done | Item | Notes |
|---|---|---|---|
| D1 | [x] | FirmwareVersion via Storage WMI (LAB-49): try intercepting `IOCTL_STORAGE_FIRMWARE_GET_INFO` (`STORAGE_HW_FIRMWARE_INFO.Slot[].Revision[16]`) in HwidDisk | DONE: FW-info Revision[16] patched (NUL padded); laptop Get-Disk = Get-PhysicalDisk = Get-StorageFirmwareInformation = Win32_DiskDrive = `LQ2SS7N1`/`TBB13P3E` (v9b) |
| D2 | [x] |  NVMe `Enum\SCSI\...\HardwareID` revision copy of original firmware | PnP-owned; likely document only ; DONE (evaluated/document): NVMe Enum\SCSI HardwareID revision is PnP-owned, left residual (2 leak-audit hits) |
| D3 | [x] |  Port/miniport-level disk PNP id ; DONE (evaluated + spike): class filters cannot change the PDO ID (LAB-45); Storport **virtual miniport spike** (LAB-71, `lab/vminiport/`) proved a VMiniport supplies INQUIRY data that becomes `Enum\SCSI\Disk&Ven_..&Prod_..`, HardwareID, `Services\disk\Enum`, `Win32_DiskDrive.PNPDeviceID` (root-enumerated `ROOT\OEMVSTORE\0000` + `SCSI Miniport` service). Not adopted: spike LUN is a separate 64 MiB read-only zero disk, no forwarding to the physical disk, no supported miniport filter; productizing for real/boot disks = multi-week boot-path project (D-14, `docs/rnd-notes.md`); disk-PNP leaks stay documented |
| D4 | [ ] | USBSTOR / SD-card / NVMe-multi-namespace coverage tests for HwidDisk + hwidctl | Does behavior hold outside SATA/NVMe single-disk? |
| D5 | [x] | IOCTL fuzz / malformed-buffer tests for HwidDisk patch handlers | DONE `lab/ioctl-fuzz.ps1`: 600 malformed/edge IOCTLs (storage query, SCSI/ATA PT, SMART, FW-info) under Driver Verifier in VM -> live=True, 0 dumps (LAB-55) |

## E. Boot chain, signing & security posture

| ID | Done | Item | Notes |
|---|---|---|---|
| E1 | [x] | Attestation signing: code-signing cert + Partner Center -> signed `HwidDisk.sys`/`.cat` | DECIDED 2026-12-28: no cert purchase — product requires Secure Boot off; stay test-signed (self-signed CN=HWID Lab Test Signing in My+Root+TrustedPublisher, testsigning on). EV flow kept as reference only (`docs/signing.md`) |
| E2 | [x] | Secure Boot vs unsigned UEFI SMBIOS app (`smbios.efi`) | DECIDED: Secure Boot off is a product requirement -> unsigned UEFI app runs via firmware boot entry; no UEFI CA/db/shim needed. L2/M15 kernel SMBIOS stays optional R&D only; registry-cache shortcut tested negative (LAB-57) |
| E3 | [x] | Post-signing cleanup | N/A under test-signed decision: keep test cert in stores + pfx for hot-swaps; testsigning must stay on; cleanup = remove stale test certs/pfx copies if re-keyed, keep Defender exclusion only if required; preflight/repair check testsigning=Yes + cert trusted (added) |
| E4 | [x] | VBS/HVCI verification of the filter-only design after signing | DECIDED: HVCI/VBS off is part of the test-signed requirement (HVCI does not load test-signed drivers); documented in threat-model/signing |
| E5 | [x] |  Static analysis (SDV, `/analyze`) + optional HLK/WHQL validation of INF | ; DONE (decision): /W4 /WX clean builds + selftest + fuzzing + verifier as quality gates; HLK/WHQL/SDV not pursued (no attestation, D-01) |
| E6 | [x] | UI/doc warning: BitLocker recovery key risk when toggling Secure Boot/testsigning | |
| E7 | [x] |  Antivirus / SmartScreen false-positive submission and reputation for the signed user-mode binaries (test-signed driver + UEFI app + registry edits are the shape AV/PUA heuristics dislike) | Still optional/needs signed binaries; document only until there is a released user-mode build ; DONE (decision): no signed public release planned; AV/SmartScreen submission deferred/not pursued |

## F. Robustness & operational lifecycle

| ID | Done | Item | Notes |
|---|---|---|---|
| F1 | [x] | Repair / drift-check mode: re-verify UEFI boot entry, service, seed; re-stage SMBIOS after feature updates/BCD resets | |
| F2 | [x] |  Re-test survival on future Windows feature updates (26H2 passed) | ; DONE: survived 25H2->26H2 feature update (LAB-14); re-check on each future update (no code) |
| F3 | [x] | Boot-entry resilience: detect/recover if firmware reorders or clears `{fwbootmgr}` sequence | |
| F4 | [ ] | Multi-machine portability: second real machine / different vendor, Intel RST RAID0, NVMe-only, no TPM, desktop | |
| F5 | [ ] | Windows 10 / older build compatibility (only if that matrix is wanted) | |
| F6 | [x] |  Crash-safe journaling: atomic write + fsync, partial-failure rollback test per layer | ; DONE: journal writes `.tmp` + MoveFileEx WRITE_THROUGH; rollback on failed apply verified live in LAB-62; hwidctl journal v3 DPAPI |

## G. Product / UX / packaging

| ID | Done | Item | Notes |
|---|---|---|---|
| G1 | [x] | Seed backup/export (encrypted), import, seed history | |
| G2 | [x] |  Profiles / named identities (`clean`, `new identity`, saved seeds) | ; DONE: DPAPI-protected seed profiles (C:\ProgramData\hwidlab\profiles\<name>.seed, header HWIDLAB-PROFILE-V1) + modes profile-save/list/apply/delete; VM + laptop verified |
| G3 | [x] |  Dry-run / preflight: show planned changes and system checks (BitLocker, pending reboot, driver, ESP) before applying | ; DONE: preflight checks + `-Mode new-identity -DryRun` plan preview (what would change; no writes); VM + laptop verified |
| G4 | [x] | Doctor/status score: per-layer status + consistency summary + coverage vs clean | |
| G5 | [x] | GUI polish: pt-BR localization, progress/error reporting, confirmation guard for Restore | DONE (LAB-75): GUI string table with English + pt-BR (accents, auto by UI culture via `-Lang auto`, override `-Lang en|pt-BR`), 38 keys validated for both languages in-UI-culture-independent table check; Restore/Repair confirmation dialogs, buttons disabled during Apply/Restore, status-line progress + error messages; restore/repair labels now mention EDID revert; UTF-8 BOM file for PowerShell 5.1 accents |
| G6 | [x] | Single versioned installer/release: signed user-mode exes, checksums, changelog | DONE: `lab/final/build-release.ps1` builds `HwidLab-<ver>/` (HwidLab.ps1, bin/hwidctl.exe, driver/HwidDisk.sys+inf+install/sign scripts, tools/*, docs, RELEASE-NOTES.txt, MANIFEST.txt SHA-256) + zip + zip.sha256; VM test: 0.1.0-test zip 228250 bytes sha 1d75bfff... (12 files) |
| G7 | [x] | Documented CLI/JSON mode (exit codes, `status --json`) for scripting | |

## H. Tool security & footprint hygiene

| ID | Done | Item | Notes |
|---|---|---|---|
| H1 | [x] | Journal secrecy upgrade: current XOR key derives from the seed stored on disk (recoverable originals). Consider DPAPI- or TPM-sealed key for restore data | DONE for hwidctl (v10, x64 sha 10645b44...): journal v3 = machine-scope DPAPI wrapping the v2 text, legacy v2/v1 readable; verified VM + laptop (legacy restore 60 records -> apply -> v3, status --json, repair ok; no plaintext keys). MAC journal still v2 XOR (seed-derived) — remaining; TPM sealing not implemented (DPAPI enough on same machine) |
| H2 | [x] | Rename self-identifying footprint: service/driver/INF name, `ProgramData\hwidlab`, `C:\hwid-lab`, registry path, INF strings ; DONE (LAB-69/70, `docs/rename-plan.md`): `OemCfgFilter`/`OemCfgFilter.sys`/`OemCfgFilter.inf`, `C:\ProgramData\OemCfg`, runtime-only `C:\OemCfgLab`, `\EFI\OemCfg\oemcfg.efi`, boot entry `OEM Configuration Table Loader`, `cfg-journal.dat`/`netcfg-journal.dat`, `cfgctl.exe`/`netcfg.ps1`/`OemCfg.ps1`, task `T3Code-Startup`, Defender exclusion moved; VM fresh cycle + laptop migration verified (SPOOF ACTIVE, consistency 59/0, registry leaks 207->204); hash-domain salts + legacy journal magics kept for seed stability/compat (documented) |
| H3 | [x] | Ensure logs never persist seeds/originals; wipe logs by default | |
| H4 | [x] | Decide seed storage location(s) (ESP only / registry only / both) and protect if feasible | |
| H5 | [x] | Audit whether old values persist in VSS shadow copies / hiberfil / pagefile; document or clean | |

## I. Testing & QA

| ID | Done | Item | Notes |
|---|---|---|---|
| I1 | [x] | Full new-identity -> Restore -> new-identity cycle on the VM (incl. SMBIOS config + driver uninstall/reinstall) | |
| I2 | [ ] | Final laptop Restore drill (needs T3 relink; reverts name to `LAPTOP-*`) | Do at the very end |
| I3 | [x] | Driver Verifier soak after every driver change (v8 verified on VM only) | |
| I4 | [x] | 32-bit/WOW64 + ARM64 caller probes | |
| I5 | [x] | CI gate: baseline diff vs clean must equal the expected 48 fields | |
| I6 | [ ] | Second real hardware test (different OEM: Dell/Lenovo) for OEM-specific keys | HP-only keys currently exercised |
| I7 | [x] |  Display-mode preservation check (optional / best-effort): after apply/restore/reboot, refresh rate, resolution, HDR, multi-monitor layout and per-app GPU prefs are unchanged | Default design still keeps the display stack untouched (no need to reset). If B4/M2/M8 unavoidably reset display settings, owner accepts that as non-blocking; restore where cheap ; DONE (design/decision D-10): display stack untouched; future re-enumeration reset accepted non-blocking, restore best-effort |

## J. Documentation / honesty

| ID | Done | Item | Notes |
|---|---|---|---|
| J1 | [x] | Single residual register: each residual, why, effort to fix, risk (disk PNP, Storage-WMI firmware, NVMe `HardwareID` revision, `SWD\COMPUTER` device ID, TPM, EFI NVRAM, ACPI, USB, GPU, Bluetooth PAN, app MRUs, DigitalProductId, WBCL, protected `Setup\Upgrade\PnP`) | DONE `docs/residuals.md` (full table with why/effort/backlog IDs + closed items) |
| J2 | [x] | Threat model & limits: what engineering-best does/does not cover (TPM/attestation anchors, Secure Boot dependency) | |
| J3 | [x] | Update `docs/signing.md` with the Secure Boot / UEFI-app caveat (E2) | |
| J4 | [x] | Keep README/final-product test counts current with matrix | |

## K. Blocked on user-side actions (cannot be done by code alone)

- **Code-signing certificate + Partner Center attestation** (E1; research item L1).
- **Physical BIOS actions:** Secure Boot on/off, enrolling our cert/hash into
  firmware `db`, boot-order/`fwbootmgr` changes (E2 / L2).
- **BitLocker policy:** enabling/re-enabling BitLocker and recovery-key
  handling (E6).
- **Account/admin tasks:** Partner Center registration, certificate
  purchase/verification, WHQL/HLK account decisions if ever needed (E5).

## L. R&D / evaluate (previously parked in K — not impossible, just high-risk or high-effort)

These are deliberately kept as *evaluate/prototype* items: do the research or a
VM-only prototype, then keep or drop with a written reason. None is a
commitment; each has a "stop condition" so we don't sink time.

| ID | Done | Item | Risk / stop condition |
|---|---|---|---|
| L1 | [x] | Attestation practicalities: check current Partner Center / EV code-signing requirements for an individual, approximate cost, whether Azure Trusted Signing or any MS program covers kernel-mode attestation; write the result into `docs/signing.md` | DONE: `docs/signing.md` L1 section — EV code-signing cert is mandatory for Partner Center attestation (Sole Proprietor EV for individuals, ~US$349–972/yr; Azure Trusted Signing non-EV not accepted); flow documented |
| L2 | [x] |  **Secure-Boot-compatible SMBIOS options** (note: patching `mssmbios\Data\SMBiosData` registry cache does NOT change WMI UUID / GetSystemFirmwareTable — tested ON VM LAB-57; only direct kernel firmware-table patching or UEFI signing routes remain) — evaluate (a) kernel-level SMBIOS spoofing via `mssmbios` registry cache (`Services\mssmbios\Data\SMBiosData`) / early boot ordering so a signed driver can replace the UEFI app, (b) UEFI app signing paths: own cert into firmware `db` on this HP, Microsoft UEFI CA submission, shim + MOK chainload, (c) hybrid: kernel SMBIOS patch + UEFI app only where possible | Highest-value R&D item. Stop condition: if mssmbios cache isn't consumed by WMI/`GetSystemFirmwareTable`, or if all signing paths need firmware Setup Mode we don't have → keep documented limitation ; EVALUATED (docs/rnd-notes.md): registry-cache route negative (LAB-57); kernel table patching undocumented/PatchGuard; UEFI signing needs BIOS/MS CA; not needed (Secure Boot off D-01) |
| L3 | [x] |  TPM evaluation: enumerate what is software-visible (`Win32_Tpm`, TPM device registry keys, `Get-TpmEndorsementKeyInfo` via NCrypt/TBS); assess a TPM PDO filter for naive consumers | Stop condition: any cryptographic challenge/attestation can't be answered with a fake EK (private key is in the real TPM); changing TPM responses risks BitLocker/Windows Hello. Likely document-only ; EVALUATED: TPM EK/EKcert/AIK hardware-bound; fake metadata cannot answer ActivateCredential/Quote; not pursued |
| L4 | [x] |  GPU identification path research: document where NVML/NVAPI/NVCPL/DXGI read UUID / board serial / PDI from (driver IOCTLs), check for any supported registry/query override; evaluate whether non-cryptographic consumers can be addressed cleanly | Stop condition: if everything goes through the vendor kernel driver's private IOCTLs (blocked by HVCI/PatchGuard) → keep consistency guard, document ; EVALUATED: GPU UUID/board serial via vendor driver private IOCTLs; no supported override; consistency guard retained (D-03) |
| L5 | [x] |  **Storage port/miniport-level filter prototype (VM)**: Storport/ATA/NVMe port or LUN filter to rewrite INQUIRY/IDENTIFY *before* PnP builds the device ID — the only route to disk `PNPDeviceId` / `Enum\SCSI` / HardwareID ; EVALUATED + SPIKE (LAB-71): no supported port/LUN filter; a Storport virtual miniport was built, signed, loaded on the work VM and enumerated a SCSI disk PDO with configured identity (see D-14 / rnd-notes); stop condition = not a pass-through/boot solution, not adopted |
| L6 | [x] |  GPT disk/partition GUID rotation experiment (VM): `diskpart uniqueid disk`, GPT header CRC rewrite, BCD/BitLocker/recovery impact; start with data disks only | Stop condition: any effect on boot/BCD/recovery → data-disk-only or drop. Relates to B7 ; EVALUATED: disk GUID change possible but partition GUIDs referenced by BCD/volumes; risk > value; documented |
| L7 | [x] |  Hypervisor / DMA / VM-based spoofers: review public designs for coverage ideas only (SMBIOS, GPU, monitor, TPM, EFI, USB lists) | Not adopting: conflicts with native Windows + Secure Boot/VBS/HVCI direction; no hardware. Read-only research ; EVALUATED: hypervisor/DMA designs reviewed (rnd-notes); conflicts with native Windows/VBS/Secure Boot & needs hardware; not adopted |

## M. Extended R&D menu (everything else — previously parked; evaluate/prototype, not promised)

Full technical menu per the "do everything" direction. Each item is still an
*evaluate / prototype* with a stop condition so we don't sink time blindly;
mark `[x]` with the verdict (adopted / dropped with reason / documented).

| ID | Done | Item | Risk / stop condition |
|---|---|---|---|
| M1 | [x] |  **TPM deep interception:** TBS (`\Device\Tpm`) or TPM PDO filter to answer EK public key / EK certificate / NV / capability / AIK queries; analyze whether `TPM2_ActivateCredential`/Quote challenges can be answered (they cannot without the real EK private key unless the TPM itself is virtualized) | VM prototype only. Stop condition: BitLocker / Windows Hello / measured boot breaks, or verifier challenge succeeds → document and drop. Extends L3 ; EVALUATED (rnd-notes): TBS/TPM PDO interception cannot defeat cryptographic attestation; breaks BitLocker/Hello risk; not pursued |
| M2 | [x] |  **GPU deep:** map vendor driver paths (NVAPI/NVML/NVCPL/D3DKMT, `\Device\NvXxx` IOCTLs, PCI config reads); evaluate PCI bus filter (M3) for GPU VEN/DEV/SUBSYS/REV or post-start ID overlay; check driver-binding consequences | Stop condition: display driver fails to bind / HVCI blocks / BSOD in VM. Extends L4 ; EVALUATED: vendor driver IOCTLs (NVAPI/NVML/NVCPL/D3DKMT) not interceptable cleanly; not pursued |
| M3 | [x] |  **PCI bus filter driver:** intercept `IRP_MN_READ_CONFIG`/`WRITE_CONFIG` on the PCI bus to alter VEN/DEV/SUBSYS/REV of GPU (and other) devices; solve "must not break INF driver matching at start" ordering | High risk (boot/device breakage). VM only first. Stop condition: unstable or unbootable within 2 cycles ; EVALUATED: PCI bus filter read/write config interception breaks INF driver binding at start; risky; not pursued |
| M4 | [x] |  **UEFI NVRAM / runtime firmware variables:** audit vendor UUID/serial copies; evaluate modifying them at runtime (`SetFirmwareEnvironmentVariable`, UEFI runtime driver) or persisting SMBIOS changes to NVRAM | Depends on L2/Secure Boot outcome; stop condition: firmware write-protected / dbx / brick risk → document ; DONE (audit LAB-58): standard EFI vars only (BootOrder/BootCurrent/SecureBoot/PK + KEK/db/dbx image-security GUID); no identity-bearing variable; vendor vars not enumerable; no overlay |
| M5 | [x] |  **Hypervisor-based approach:** Type-1 / nested hypervisor intercepting SMBIOS, ACPI, CPUID, PCI config, I/O for Windows; design study + feasibility | Conflicts with VBS/HVCI/Secure Boot; huge effort; VM prototype only. Stop condition: no clean integration with Windows 11 requirements ; EVALUATED: Type-1/nested hypervisor conflicts with VBS/HVCI/Secure Boot; huge effort; not adopted |
| M6 | [x] |  **DMA-hardware approach:** FPGA/DMA card or memory-patching hardware (PCILeech-style) modifying live kernel memory at boot/runtime; also firmware reflash of controller/NIC | Requires extra hardware; out of software-only scope; dangerous. Read/design study only ; EVALUATED: needs FPGA/DMA hardware; out of software-only scope; not pursued |
| M7 | [x] |  **External firmware/hardware routes:** DMIEdit/AMIDEWIN (BIOS SMBIOS), SSD MP tools (controller-level serial/model), NIC EEPROM/SPI flashing, inline HDMI EDID emulator (Dr HDMI/CRU), TPM/CPU/board replacement | Not code — hardware/firmware, irreversible/bricking risk, hardware-specific. Evaluate per device, document only ; EVALUATED: external firmware/hardware routes (DMIEdit/BIOS flash/SSD MP tools/NIC EEPROM/EDID emulator) - bricking/hardware risk; not pursued |
| M8 | [x] |  **Display/EDID kernel route:** monitor.sys / display miniport filter or EDID override persistence deep-dive (beyond B4 registry/INF override); WmiMonitorID consistency ; DONE via B4 (LAB-72): Microsoft-documented `EDID_OVERRIDE` registry route implemented in `lab/edid-override.ps1` (HKR class driver key + enum key + Device Parameters, block 0 identity fields, DTDs untouched, checksum, DPAPI journal, revert); no kernel filter; results/residuals in docs/residuals.md |
| M9 | [x] |  **USB filter driver:** USB device/hub filter to alter USB serial numbers, Container IDs, `Enum\USB`/USBSTOR instance IDs; prototype in VM | Driver-stack complexity; stop condition: USB stack instability in VM. Related to B8 ; EVALUATED: USB hub/device filter would touch all USB devices incl. boot input; deferred/not pursued |
| M10 | [x] |  **Bluetooth:** controller BD_ADDR / PAN adapter MAC / radio address paths; driver/registry/config evaluation (keyword ignored by PAN driver per LAB-37) | Stop condition: radio firmware only / pairing breaks. Related to B11 ; NEGATIVE: BT PAN keyword ignored (LAB-37); radio BD_ADDR not Windows-spoofable; documented |
| M11 | [x] |  **Storage protocol completeness:** enumerate remaining identity-bearing paths (SCSI ATA PASS-THROUGH 0x85/0xA1 via SCSI_PASS_THROUGH, NVMe admin passthrough variants, USB UAS/BOT SCSI, `IOCTL_STORAGE_FIRMWARE_GET_INFO` D1); patch or document each | Stop condition: per-IOCTL verified in VM + laptop ; DONE (audit LAB-45/47/51/54): covered IOCTL paths list; NVMe protocol-specific + STORAGE_PROTOCOL_COMMAND err=1; WOW64 32-bit identical; SMART/FW-info patched |
| M12 | [x] |  **Windows identity deep:** machine SID / profile SIDs (`Sysprep`/newSID trade-offs), MSA Device PUID (GDID), Advertising ID, WU DPId4, `WppRecorder_TraceGuid`, network profile GUIDs, interface GUIDs/NetCfgInstanceId | Registry ones easy; SID rewrites risky. Related to B6/B12 ; DONE (v11b + docs): Dhcpv6DUID + SusClientId spoofed; Advertising ID/profile/interface/BCD GUIDs/machine SID documented residual |
| M13 | [x] |  **Registry/WMI/OS cache deep clean:** WMI repository rebuild, stale registry caches, AmCache/ShimCache/UserAssist/RecentDocs/jump lists, WER, USN/MFT, VSS/hiberfil/pagefile (extends C1/C7/H5) | Stop condition: never break Windows boot/services; document leftovers ; DONE (LAB-52/53): deep-clean v2/v3 + fs audit 507->27 (remaining user MRU per D-07); WMI repository clean |
| M14 | [x] | **Driver footprint minimization:** service/object/device names, driver store copies, registry keys, INF strings — rename before signing (H2) and enumerate every trace a scanner could list ; DONE (LAB-68/69/70): cert subject + service/driver/INF/folders/ESP/boot entry/journals/task renamed; leftovers removed post-reboot (old `HwidDisk.sys`, `HwidEcho.sys`, `C:\hwid-lab`, `C:\ProgramData\hwidlab`, old ESP dir, old entry, old service); `docs/rename-plan.md` lists the retained internal strings (hash salts, legacy magics, DPAPI entropies) |
| M15 | [x] |  **Kernel SMBIOS path (mssmbios cache) full prototype:** build signed boot-start driver that rewrites `Services\mssmbios\Data\SMBIOSData` / table before WMI and `GetSystemFirmwareTable` consumers; test on Secure Boot VM profile | Same as L2 but as build prototype; stop condition: WMI still returns original or boot instability → document ; EVALUATED (docs/rnd-notes.md, same as L2): mssmbios registry-cache patch does not change WMI (LAB-57); kernel table interception undocumented/PatchGuard; UEFI signing needs BIOS/MS CA; not needed under D-01 (Secure Boot off) |

## N. Scope note — the one line that stays

- Anti-cheat-specific evasion (bypassing/defeating specific anti-cheat checks,
  hiding the tool from anti-cheat drivers, game/anti-cheat trace cleaning) and
  "undetected" claims are **not** in this backlog. Everything technical —
  including TPM, GPU, PCI, hypervisor/DMA, firmware/hardware routes — is above
  in L/M as evaluate items.
- **Refresh-rate / display resets are not a spoof feature.** Resetting
  `GraphicsDrivers\Configuration` or re-enumerating the GPU changes no hardware
  identity; it only loses user display settings. Keep the display stack
  untouched by default; if B4/M2/M8 force a re-enumeration, the owner accepts the
  display-settings reset as non-blocking — restore best-effort (I7).

## Starter set (highest value per effort)

1. **A1** (`HLAB-` removal) + **A2/A3** (disk model/serial/firmware catalogs)
2. **C1/C2/C4** (extended audit + cross-view consistency harness)
3. **B1** extra SMBIOS types + **B10** CHID check
4. **L2 / M15** kernel SMBIOS path (unlocks Secure Boot) + **D1** firmware info
5. **H1** journal/seed security + **H2/M14** footprint rename before any signing
