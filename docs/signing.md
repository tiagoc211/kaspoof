# Driver signing & production-readiness checklist — hwid-lab

Status: **blocked on user-supplied certificate + Microsoft Partner Center account.**
Everything that can be prepared without them is done:

- `lab/driver/HwidDisk.inf` — DiskDrive class upper-filter INF; passes
  `Inf2Cat /os:10_X64` with **Errors: None, Warnings: None** (verified on the VM).
- `lab/driver/make-signing-package.ps1` — copies the x64 `HwidDisk.sys` next to
  the INF, runs Inf2Cat (generates `HwidDisk.cat`) and packs
  `HwidDisk.cab` (makecab LZX) for Partner Center submission.
  Verified on the VM: `signpkg = {HwidDisk.cab, hwiddisk.cat, HwidDisk.inf, HwidDisk.sys}`.
- `lab/driver/install-hwiddisk.ps1` — installs/uninstalls the filter (service,
  `Parameters\Seed`, class `UpperFilters`). This is the supported installer on
  Windows 11; the legacy `DefaultInstall` path is recognised but silently
  refused by Windows 11 for this INF.

## PRODUCT DECISION (2026-12-28): no certificate purchase — stay test-signed

The product requirement is **Secure Boot off**. The owner will not buy an EV
certificate. Best option therefore: **free self-signed test signing**, which is
what the lab already runs.

- Self-signed code-signing cert `CN=HWID Lab Test Signing` (`New-SelfSignedCertificate`,
  3-year validity) in `Cert:\LocalMachine\My`, public part trusted in
  `LocalMachine\Root` and `LocalMachine\TrustedPublisher`;
  `bcdedit /set testsigning on`; `HwidDisk.sys` signed with it
  (`sign-hwidecho.ps1`), pfx kept at `C:\ProgramData\hwidlab\driver\hwidlab-test.pfx`
  for future hot-swaps.
- Why not self-signed with testsigning off: x64 Windows kernel-mode code signing
  does not accept self-signed chains for kernel drivers without test mode (or
  per-boot F7 DSE disable); Microsoft attestation is the only normal-boot route
  and requires a purchased EV cert (see L1 below).
- Consequences (accepted requirement, documented in `docs/threat-model.md`):
  `testsigning` flag on, test cert in stores, driver shows a test signature.
  Secure Boot stays off (also lets the unsigned UEFI SMBIOS app run).
  HVCI/VBS stays off (test-signed drivers are not HVCI-compatible).
- Mitigations kept: neutral-looking footprint (rename H2/M14), no
  anti-cheat-specific hiding, preflight/repair verify `testsigning=Yes` and the
  test cert trust (auto-re-enables `testsigning on` if an update disables it).
- The EV / Partner Center flow below is kept as **reference** in case the
  decision changes; E1/E2 are closed as "not pursued".

## What the user has to provide / do (cannot be automated)

1. **Code-signing certificate + Partner Center**
   - Microsoft Partner Center account (individual or company), verified.
   - An EV (or accepted) code-signing certificate in the name of the account
     holder. Partner Center → Account settings → Certificates, or sign with
     the EV cert on the submission.
   - Register for the **Windows Hardware Dev Center / Attestation signing**
     program (free for individuals; company accounts may need tax/business
     verification).
2. **Submit the attestation package**
   1. On the build VM: `powershell -File make-signing-package.ps1` → `HwidDisk.cab`.
      Bump `DriverVer` in `HwidDisk.inf` for every submission.
   2. Partner Center → *Windows drivers* → *Submit new driver* → driver type
      **Attestation** → upload `HwidDisk.cab`.
   3. Wait for Microsoft's signed package (contains `HwidDisk.sys` signed by
      *Microsoft Windows Hardware Compatibility Publisher* + signed
      `HwidDisk.cat`). Signing usually takes minutes to a few hours.
3. **Deploy the signed package** (give the returned `HwidDisk.sys` + `.cat` to
   `HwidDisk-x64.sys` / `C:\ProgramData\hwidlab\driver\`):
   - hot-swap `HwidDisk.sys` the same way as the test-signed builds
     (rename → copy → reboot), or run `install-hwiddisk.ps1` on a clean machine.
   - The driver's seed comes from `HKLM\SYSTEM\CurrentControlSet\Services\HwidDisk\Parameters\Seed`
     (HwidLab / HwidCtl set it; the default seed is harmless).

## Secure Boot caveat (E2 / J3)

The signed-driver step above covers `HwidDisk.sys`. **Secure Boot also gates our
UEFI SMBIOS application** (`\EFI\hwidlab\smbios.efi`, chainloaded by a
firmware boot entry): it is unsigned, so firmware with Secure Boot enabled will
not execute it. Options (tracked in `docs/backlog.md` L2/M15):
1. move SMBIOS spoofing into the signed kernel driver (`mssmbios` cache path),
2. sign the UEFI app with Microsoft UEFI CA / enroll our cert or hash in `db`
   (requires BIOS setup access, may be locked on consumer firmware),
3. shim + MOK chainload (requires enrolling a MOK once).

Until one of those is implemented, turning Secure Boot back on disables the
SMBIOS spoof (WMI shows the real SMBIOS; `HwidLab -Mode status` would show a
seed mismatch). Test Secure Boot changes on the VM Secure Boot profile first.

## BitLocker warning (E6)

Toggling Secure Boot, test signing, or TPM state with BitLocker enabled can
trigger BitLocker recovery prompts. Keep BitLocker off/suspended during lab
changes; if re-enabling it later, make sure the recovery key is saved first.

## L1 — attestation practicalities (research, 2026-12-28)

- **Requirement:** Microsoft's driver attestation signing requires a Partner Center
  (Hardware Dev Center) account associated with **at least one valid EV code-signing
  certificate**. The submitted CAB may be signed with an Authenticode cert registered
  to the account, but the account itself must hold an EV cert. All certs SHA-256
  (`signtool sign /fd sha256`).
- **Individual path:** "Sole Proprietor EV" code-signing certificates are issued to
  individuals without a registered company (e.g. SSL.com, GlobalSign, Sectigo,
  DigiCert). Validation is personal identity verification; the key is delivered on a
  hardware token / HSM.
- **Indicative 1-year EV pricing** (CA store listings seen Dec 2026): roughly
  US$349 (SSL.com) to ~US$972 (DigiCert); budget ~US$350–800/yr + token.
- **Not a substitute:** Azure Trusted Signing (~US$10/month, non-EV) does not meet the
  EV requirement for kernel-mode attestation.
- **Flow:** buy EV → create Partner Center hardware dashboard account with the EV
  cert → sign `HwidDisk.cab` (from `make-signing-package.ps1`) → submit
  *Submit new hardware* → driver → **Attestation** → upload → receive MS-signed
  package (Windows Hardware Compatibility Publisher) → deploy `HwidDisk.sys` + `.cat`.
- **Caveat:** this signs the kernel driver only. Secure Boot still blocks the unsigned
  UEFI SMBIOS app until E2/L2 is resolved (see below).

## Turning test mode off (do this only **after** the Microsoft-signed driver is in place)

Current lab laptop state: `testsigning=Yes`, Secure Boot off in BIOS, VBS=0,
Defender exclusion for `C:\ProgramData\hwidlab` and `C:\hwid-lab`, lab test
certificate in Root/TrustedPublisher stores, `hwidlab-test.pfx` on disk.
After the production-signed driver is installed and verified:

1. Replace the test-signed `HwidDisk.sys` with the attestation-signed one; reboot;
   verify `Get-Service HwidDisk` = Running and disk tokens still applied.
2. Remove the lab test certificate from `Cert:\LocalMachine\Root` and
   `Cert:\LocalMachine\TrustedPublisher` (thumbprint recorded in the test
   driver's signature; use `Get-ChildItem Cert:\LocalMachine\TrustedPublisher`).
3. Delete `C:\ProgramData\hwidlab\driver\hwidlab-test.pfx` and any
   `*.cer` copies.
4. Remove the Defender path exclusions (`Remove-MpPreference -ExclusionPath ...`).
5. `bcdedit /set testsigning off`; re-enable Secure Boot in BIOS (and VBS if
   wanted: `bcdedit /set hypervisorlaunchtype auto` / Windows Security →
   Device security → Core isolation).
6. Reboot, verify Secure Boot on (`Confirm-SecureBootUEFI`), testsigning off
   (`bcdedit /enum {current}`), driver still loads and spoof is active.

## Anti-detection notes (honest)

- With a Microsoft attestation signature the driver no longer carries the
  "test signed / TESTSIGNING" flag, so the classic "testsigning is on" and
  "lab test certificate installed" tells disappear.
- Remaining operating tells are design-level and documented in
  `AGENTS.md` → *Remaining residuals*: driver/service name `HwidDisk`,
  `C:\ProgramData\hwidlab` files (journals, seed, scripts), the GitHub repo on
  disk (`C:\hwid-lab`), unsigned/owner-takeover quirks. Renaming the service
  and folder is possible (requires touching INF/scripts/`HwidDisk.c` seed key
  path) but does not change the driver's signer name; do it before submitting
  the attestation package if desired.
