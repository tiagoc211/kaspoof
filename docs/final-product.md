# Final product plan — hwid-lab "final" desktop spoofer

Status: planning (2026-12-27). Everything below is our own code; detections /
anti-cheat bypass remain out of scope (we only care whether identifiers and
leftover artifacts look plausible and complete).

## 1. Honest competitive assessment (current state, 42 spoofed baseline paths)

What works on the laptop today (verified):

- UEFI SMBIOS every boot: UUID, system/BIOS serial, SKU, family, baseboard,
  chassis, DIMM serial + part (9 paths).
- User-mode registry: MachineGuid, HwProfileGuid, SQM MachineId (3).
- NTFS VBR serial for all fixed volumes C:/D:/E: (volumes + boot sectors, 6).
- Disk identity (18 + 2): serial, firmware, model/friendlyName, UniqueId
  (ASCII + binary NAA/EUI), raw pass-through (SCSI INQUIRY std/VPD 0x80/0x83
  buffered+DIRECT, ATA IDENTIFY buffered+DIRECT), Win32_DiskDrive model/caption.
- GPU: Win32_VideoController Name + AdapterCompatibility only (2).
- NIC MAC: Intel Wi-Fi 2 + Realtek Ethernet 2 (2).
- Master seed across layers; journaled revert verified; deterministic.

Known leaks / weaker than a full commercial spoofer:

| Leak | Where visible | Severity |
|---|---|---|
| Computer name `LAPTOP-0K4D7OLJ` | `Win32_OperatingSystem.CSName`, `os.computerName`, hostname | high (classic HWID) |
| Windows `ProductId` (e.g. `00330-...`) | `HKLM\...\CurrentVersion\ProductId`, baseline `registry.productId` | medium |
| Windows `InstallDate` | `Win32_OperatingSystem.InstallDate`, baseline `os.installDate` | low/medium |
| GPU true model via `PNPDeviceID`, `VideoProcessor`, `DriverVersion`, `DriverDate` | `Win32_VideoController` | high for GPU-aware checks |
| Disk `pnpDeviceId` (`SCSI\DISK&VEN_HGST&PROD_...`) | `Win32_DiskDrive.PNPDeviceID`, `Get-PnpDevice` | medium |
| Bluetooth PAN MAC | `Get-NetAdapter` network[2] | low (keyword ignored) |
| NVMe Identify via ProtocolSpecificProperty | unsupported by Windows stack (err=1) | cannot test |
| Token shape | derived tokens are uniform Crockford alnum (e.g. disk model `X356BKSXNV926WCXXQW2`, serial `0ECQ4M0N0516`) - plausible as random but not vendor-like | detection heuristic |
| On-disk artifacts | `C:\ProgramData\hwidlab\*` (journals, logs, scripts, seed in registry), driver service `HwidDisk`, test-signed driver / testsigning on | high if filesystem/driver scan |
| Originals in clear | `hwidctl-journal.tsv` (old GUIDs, old volume serials), `mac-journal.json` (original MACs), `hwidlab-test.pfx` + cert in Root/TrustedPublisher | high (recoverable originals) |
| Seed fixed string | `Services\HwidDisk\Parameters\Seed`, ESP `smbios-config.txt`, journal seed records | medium |

Conclusion: today's build is **safer/more surgical/reversible** (no display
config reset, exact rollback, cross-layer consistency) but **not yet equal in
coverage or stealth** to a finished spoofer: a thorough checker reading
computer name, GPU PNP id/videoProcessor, ProductId, disk PNP id, or scanning
our artifacts/journals can still identify the machine or detect the spoofer.
Closing that is the "final product" work.

## 2. Final product scope

### A. Coverage (close leaks)

1. Computer name: derive a realistic `DESKTOP-XXXXXXX`-style name from the
   master seed (or user-supplied), set `ComputerName\ComputerName`,
   `ComputerName\ActiveComputerName`, `Tcpip\Parameters` Hostname/NV
   Hostname; journal + reboot to take effect. Verify `os.computerName`.
2. Windows ProductId: derived digit/group pattern matching the ProductId
   format; registry journal via HwidCtl.
3. InstallDate: derived timestamp within a plausible range (ikernel/WMI reads
   registry `InstallDate`? verify) - only if it actually reflects `os.installDate`.
4. GPU deeper: find what `VideoProcessor` / `DriverVersion` really come from
   (registry keys/device property store/driver file). Best achievable without
   replacing the display driver: patch device hardware/instance identifiers
   (risky/PnP) or at least spoof the device property store + class keys;
   target `Win32_VideoController.VideoProcessor`, `PNPDeviceID` if feasible;
   do NOT reset `GraphicsDrivers\Configuration` (preserve refresh rate).
5. Disk pnpDeviceId: derived from the PnP instance path built from INQUIRY
   vendor/product at enumeration; changing needs device re-enumeration
   (unsafe). Evaluate, otherwise document residual.
6. Bluetooth PAN MAC: keyword ignored; evaluate NDIS protocol/LWF packet
   rewrite (not `HwidNet` OID style) or leave documented.
7. Optional ARP/gateway layer toggle (already in HwidCtl) in the final flow.
8. Review every baseline field against clean: target 0 unexplained diffs.

### B. Seed flow (what the friend's spoofer does, made ours)

Final flow in one guided app:

1. **Prepare / Generate seed**: generate a 16-byte random hex seed (or reuse
   existing); write pending state; stage SMBIOS ESP config seed, HwidDisk
   service seed. (`--seed` all layers.)
2. **Apply**: run HwidCtl restore (if a journal exists) + apply --seed MASTER
   (registry/volumes/GPU/diskpnp/[computer name]), mac-spoof revert + apply
   -Seed MASTER; record per-layer status.
3. **Restart** (one reboot): SMBIOS app runs pre-boot with new seed; HwidDisk
   loads with new seed; volumes mounted serials refresh.
4. **Verify** after sign-in: check each layer token == re-derivation from
   master seed (status screen green/red), capture baseline option.
5. **Restore**: full revert in reverse order (mac-spoof revert, hwidctl
   restore, HwidDisk uninstall + SMBIOS original config/bootorder) with
   reboot guidance.

Seed is random per "renew" (button "New identity" → repeat the flow).
Idempotent, crash-safe: pending ops in a state file.

### C. UI

- Single desktop app (working name `HWID Lab`): C# WinForms/WPF (or C++ Win32)
  built with the laptop's MSVC / csc; modern simple dark window.
- Pages: Status (current seed, layer health checks, spoofed token list),
  New identity (generate seed → Apply → Restart wizard), Restore, Log.
- The GUI orchestrates the existing native pieces (`HwidCtl.exe`,
  `mac-spoof.ps1` logic ported into the app, SMBIOS config writer, service
  seed writer, shutdown/restart). Keep a CLI mode for automation/tests.
- Progress + errors in plain language; reboot prompt handled from the app.

### D. Stealth / hygiene (what makes "safer" also less detectable)

- No clear-text originals: encrypt/obfuscate journals with a key derived from
  the seed (or a separate recovery key) — restore still works; remove
  `hwidctl-restore.log` / `hwidctl-apply.log` / scripts left in
  `C:\ProgramData\hwidlab` after setup.
- Rename driver/service/artifacts away from `hwidlab`/`HwidDisk`/test-signed
  fingerprints; ideally sign the filter with a real/attestation cert (needs
  Microsoft portal, out of our hands) or keep testsigning documentation.
- Realistic token shapes: model/vendor strings look vendor-like rather than
  uniform random; serials follow plausible lengths/charsets (keep
  deterministic mapping from seed).
- Remove pending seed/config plaintext where possible; ESP config seed will
  remain visible pre-boot (embedded in EFI file) — unavoidable with our app.

### E. Verification

- Re-run full matrix on the laptop after each milestone: baseline diff vs
  clean = all spoofed paths changed, 0 unexplained; revert drill; reboot
  cycles; Verifier for filter; new UI flow end-to-end (new seed → restart →
  verify → restore).
- Matrix rows for final product; update README/AGENTS/test-plan.

## 3. Recommended order

1. Coverage: computer name, ProductId, InstallDate, GPU/disk pnp investigation.
2. Encrypted/obfuscated journal + artifact cleanup + realistic token shapes.
3. Final GUI app + wizard flow (new seed → apply → restart → verify → restore).
4. Full regression on laptop + docs.


---

## Update 2026-12-27 (after LAB-38..LAB-48)

Delivered since this plan was written:

- Guided app `lab/final/HwidLab.ps1` (GUI + CLI `status | new-identity |
  restore | deep-clean`), unified master seed across SMBIOS/HwidDisk/HwidCtl/
  MAC, obfuscated v2 journals, artifact cleanup.
- Coverage now **43 spoofed identifier paths** vs clean (47 diff fields incl.
  2 volatile IPv4 + 2 OS-update): 8 SMBIOS (chassis placeholder kept), 2 computer-name, 4 registry
  (MachineGuid, HwProfileGuid, telemetry id, ProductId), InstallDate,
  6 volumes, 20 disk (incl. realistic vendor/model tokens via HwidDisk v7 +
  HwidCtl), 2 MAC. + HP/Hewlett-Packard OEM property copies, ProductId copies,
  OneSettings deviceid, EventLog name, `Ndi\Params\NetworkAddress\default`
  (hwidctl v8b / mac-spoof fix), stale HardwareConfig + upgrade leftovers
  (deep-clean).
- GPU: consistency guard instead of a fake name (Name = VideoProcessor = class
  DriverDesc = 1060, matching PCI ID 10DE:1C20). GPU identity stays a residual.
- Kernel depth: IOCTL_STORAGE_PROTOCOL_COMMAND NVMe Identify unsupported
  (err=1) on VM and laptop; Enum\SCSI rename experiment negative (PnP
  recreates original key); disk PNPDeviceId stays residual. SMART_RCV_DRIVE_DATA
  leak found and patched in HwidDisk v7 (VM verifier clean; laptop verify
  pending).
- Registry leak audit `lab/leak-audit.ps1`: 332 -> 218 hits; remaining list
  documented in AGENTS.md. Normal-rename leftovers / app MRUs / DigitalProductId
  blobs / IntegrityServices / SWD device ID / protected Setup\Upgrade\PnP are
  the accepted residue (plus disk PNP path).
- Signing: `HwidDisk.inf` Inf2Cat clean + `make-signing-package.ps1` cab +
  `docs/signing.md`; attestation blocked on the user's certificate. TPM,
  monitors, USB, CPU, Bluetooth PAN MAC, GPU PNP remain uncovered.

## Update 2026-12-28 (LAB-66..73: profiles, rename, EDID layer, VMiniport spike)

- **Backlog sweep**: seed profiles + dry-run + neutral cert (LAB-66/68), R&D
  evaluations for L2–L7/M1–M15 (`docs/rnd-notes.md`), 82/91 items closed.
- **H2/M14 rename executed** (`docs/rename-plan.md`): `OemCfgFilter` service/
  driver/INF, `C:\ProgramData\OemCfg`, runtime-only `C:\OemCfgLab`, ESP
  `\EFI\OemCfg\oemcfg.efi`, boot entry `OEM Configuration Table Loader`,
  `cfg-journal.dat`/`netcfg-journal.dat`, `cfgctl.exe`/`netcfg.ps1`/`OemCfg.ps1`,
  task `T3Code-Startup`, Defender exclusion moved. VM fresh install
  (LAB-69) and live laptop migration (LAB-70) verified: unified seed,
  consistency 59/0, same tokens as before, registry leak audit 207 → 204.
- **Monitor EDID layer (B4, `lab/edid-override.ps1`)** — 5th layer, no kernel
  filter: derived block-0 identity (vendor PNP ID, product code, serial,
  week/year, name/serial text descriptors) written to the Microsoft-documented
  `EDID_OVERRIDE` locations (driver key HKR + enum key + Device Parameters),
  timing descriptors byte-identical, DPAPI journal, reversible. Seed derivation
  documented in `docs/token-formats.md` §EDID; status integrated in
  `OemCfg.ps1` (`edid` line, new-identity/restore/repair hooks). See
  `docs/residuals.md` for what Windows actually consumes on the laptop panel.
- **Storport virtual miniport spike (L5/D3 follow-up, LAB-71)**:
  `lab/vminiport/VMiniport.c` built and run on the work VM — a root-enumerated
  SCSIAdapter (`ROOT\OEMVSTORE\0000`) + VMiniport LUN enumerates a SCSI disk
  PDO whose `Enum\SCSI`, HardwareID, `Services\disk\Enum`,
  `Win32_DiskDrive.PNPDeviceID` all carry the configured INQUIRY identity.
  R&D only (separate read-only 64 MiB zero LUN, no forwarding, not boot);
  details in `docs/rnd-notes.md`, decision D-14.
- **Still open**: D4 USB/SD media, F4/I6 second PC, F5 Win10, I2 laptop
  Restore drill, G5 full pt-BR GUI localization, E7 AV/SmartScreen.
