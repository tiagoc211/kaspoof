# Threat model and limits (J2)

Scope: an engineering-grade, reversible Windows HWID spoofer for our own
hardware privacy / testing use. It is not a rootkit and makes no "undetected"
claim. This document says what it protects against, what it does not, and why
some things are out of reach by design.

## Assets

1. **Original hardware / OS identifiers** (SMBIOS serial/UUID/SKU/family,
   baseboard/chassis/DIMM, disk serial/model/firmware/uniqueId, volume serials,
   MACs, ProductId, MachineGuid, HwProfileGuid, telemetry id, install date,
   computer name). Goal: they should not be recoverable from the running system
   by ordinary inspection.
2. **The seed and journals** (needed to derive values and restore originals).
3. **The tool footprint** (driver, files, registry keys, boot entry, logs).

## Adversary models we handle

| Adversary | What they observe | Our position |
|---|---|---|
| Ordinary software reading documented APIs (WMI, registry, Win32, storage IOCTLs, Get-NetAdapter, SMBIOS) | The spoofed values | Covered and kept consistent across views (59-check harness) |
| A tool that compares multiple sources for consistency (WMI vs raw IOCTL vs registry vs SMBIOS; disk model vs capacity; UUID version/length/format; MAC unicast/local bits; EDID checksum) | Mismatches | We actively minimise mismatches: pattern-preserving SMBIOS tokens, catalog disk models matched by capacity/class, CHID rotation, GPU consistency guard, serial/firmware derivation shared by every view |
| A scan of obvious OS caches/artifacts | Old identifiers in WER, Prefetch, setupapi, event logs, temp outputs, Panther logs, SDK logs, thumbcache, WMI repository | Deep-clean v3 reduces scanned filesystem hits to the user's Recent shortcuts (old computer name only); registry leak audit at 207 hits, all listed in `docs/residuals.md` |
| Driver / service enumeration for known spoofer names | `HwidDisk`, `C:\ProgramData\hwidlab`, repo/boot entry names | Known; rename pending (H2) before signing. We do not hide from scanners |
| Casual artifact inspection (test-signing, test certs, Defender exclusions, pfx) | Lab signing state | Goes away after attestation signing + cleanup (E1/E3); Secure Boot caveat below |

## What we explicitly do not do

- No kernel code patching, SSDT/function hooks, DKOM, driver unlinking, handle
  hiding, or anti-forensics beyond our own artifacts. They conflict with
  PatchGuard/HVCI/Secure Boot/signing and are themselves strong detection
  signals; they are also outside the agreed scope (see backlog §N).
- No anti-cheat-specific evasion, game trace cleaning, or "undetected" claims.
- No claims about server-side correlation, account-level signals, or anything
  outside the machine.

## Hard limits (cannot be fixed at our layer)

1. **TPM 2.0 Endorsement Key / EK certificate / AIK.** Root of trust inside the
   chip. A verifier can encrypt a nonce to the EK and ask the TPM to prove
   possession (`TPM2_ActivateCredential` / Quote). A faked EK lacks the private
   key and fails. Clearing the TPM does not rotate the EK on fTPMs.
   Altering TBS/TPM responses would break BitLocker and Windows Hello.
   *Practical ceiling.*
2. **Cross-domain hardware anchors.** SMBIOS is patched in memory at boot; UEFI
   NVRAM vendor copies, ACPI tables (`MSDM`, `_UID`), and the TPM still hold
   the original platform identity. Any checker correlating them with SMBIOS
   can spot rotation. Closing this is not possible from Windows.
3. **Secure Boot vs our UEFI SMBIOS app.** **Product requirement: Secure Boot off**
   (and testsigning on, driver test-signed with a free self-signed cert). Under
   this requirement `smbios.efi` runs because it is chainloaded by a firmware boot
   entry; it is unsigned. With Secure Boot enabled the firmware
   refuses to run it (only `db`-trusted images execute). Re-enabling Secure
   Boot therefore needs one of: Microsoft UEFI CA signing of the app, enrolling
   our cert/hash in firmware `db` (BIOS access, may be locked), shim/MOK, or
   moving SMBIOS spoofing into the signed kernel driver (L2/M15 — research).
   Until then the lab runs Secure Boot off; BitLocker must stay suspended/off
   (toggling causes recovery prompts, E6).
4. **PCI-level GPU identity.** PCI `VEN/DEV/SUBSYS`, VBIOS, DriverVersion are
   not changeable by registry/filter without breaking driver binding (M2/M3
   research). We keep the display name consistent with the real PCI ID instead.
5. **Port/miniport disk device ID.** The disk `PNPDeviceId` comes from the port
   driver at enumeration; only a port-level filter could change it (L5,
   high risk).
6. **Seed and journal confidentiality.** Journals are obfuscated (XOR keystream
   from the seed) not encrypted; the seed sits in the ESP and registry. Anyone
   with admin/file access can decode originals (H1/H4). DPAPI/TPM sealing is
   possible but adds restore-failure modes.
7. **Firmware/hardware-level identity** (monitor EDID in EEPROM, SSD controller
   serial, NIC EEPROM MAC, CPUID) — untouched; external tools/hardware would be
   required (M7), with bricking risk.

## Trust boundaries / prerequisites

- Administrator / SYSTEM rights (driver + registry + VSS-free raw volume writes).
- **Requirements:** Secure Boot off, test signing on (self-signed cert), VBS/HVCI
  off, BitLocker off. Test-signed driver + test cert in stores are accepted
  footprint (no certificate purchase).
- Physical access for BIOS changes and the final Restore drill (T3 relink).
- The user owns the machine and accepts the lab configuration risk (test certs,
  firmware boot entry, test-signed driver).

## Verification hooks

- `lab/consistency-check.ps1` — 59 cross-view checks, expect 0 fails.
- `lab/leak-audit.ps1` — registry needle audit (207 hits, see residuals).
- `lab/fs-leak-audit.ps1` — filesystem artifact audit (27 hits, Recent MRU).
- `lab/uefi-audit.ps1` — raw SMBIOS vs WMI/cache, ACPI list, CHID rotation.
- `lab/TestMatrix.csv` + `docs/backlog.md` — evidence and open items.
- `HwidLab.ps1 -Mode preflight | repair | status -Json | backup-seed | restore-seed` —
  drift check/self-heal, DPAPI seed backup, machine-readable status.
