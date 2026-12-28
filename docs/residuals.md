# Residual register (J1)

Everything that still differs from a clean, never-spoofed machine (or can reveal
the original identity / the tool), with why it is still there and what closing
it would take. Status as of 2026-12-28 (after LAB-53).

Registry leak audit: **207 hits** (from 332 before LAB-44/46). Filesystem leak
audit: **27 hits** (from 507 before deep-clean v2/v3). Consistency harness:
**59 pass / 0 fail**. Baseline vs clean: **47 fields = 43 spoofed identifier
paths** + 2 volatile IPv4 + 2 OS-update fields.

## A. Original identifiers still readable somewhere

| Residual | Where | Hits | Why / what it would take | Backlog |
|---|---|---|---|---|
| Disk PNP device path | `Enum\SCSI\Disk&Ven_HGST&Prod_HTS721010A9E630`, `Disk&Ven_NVMe&Prod_SAMSUNG_MZVLW256`; `Services\disk|partmgr|EhStorClass\Enum`; `DeviceClasses`; `DeviceContainers`; `Hardware Profiles`; `Win32_DiskDrive.PNPDeviceID` | ~105 reg | Built by the port driver at enumeration, before class filters load. LAB-45 rename experiment breaks the stack / PnP recreates the original key. Needs a port/miniport-level filter (VM prototype, high risk) | D3, L5 |
| NVMe `HardwareID` revision | `Enum\SCSI\Disk&Ven_NVMe...\HardwareID` string[] contains the original firmware string | 2 | PnP-owned device ID part, same class as above | D2 |
| `Setup\Upgrade\PnP` leftovers | `HardwareConfigId` (old UUID) | 2 | ACL protected (TrustedInstaller), deep-clean reports `removed=False` | C7 note |
| `SWD\COMPUTER` device ID | `Enum\SWD\COMPUTER\MFG_HP&FAM_...&SKU_4JW49EA#AB9` etc. | 10 | Software device enumerator ID built from SMBIOS at install time; renaming/deleting risks PnP state | J1 |
| `DigitalProductId` blobs | `CurrentVersion`, `DefaultProductKey2`, `IE\Registration` | 3–4 | Encodes the real product key; cannot be regenerated without a new key | J1 |
| `IntegrityServices` WBCL | `Control\IntegrityServices\WBCL*` binary contains the NVMe EUI | 4 | Boot integrity log; editing could break integrity state | J1 |
| EFI NVRAM / ACPI vendor copies | `UEFI`/`MSDM` ACPI tables; vendor NVRAM variables unverified (UEFI var probe nonfunctional) | n/a | In-memory SMBIOS patch cannot change NVRAM/ACPI; some are hardware-anchored | B2, B3 |
| GPU real identity | PCI ID `10DE:1C20`, `PNPDeviceID`, VBIOS string, DriverVersion/Date — and the name itself (kept consistent with PCI ID) | n/a | PCI config space / vendor driver domain; consistency guard is deliberate (LAB-43) | B14, L4, M2, M3 |
| TPM | EK, EK certificate, AIK, `Win32_Tpm` metadata | n/a | Hardware root of trust; a verifier can send a nonce challenge a fake EK cannot answer | B5, L3, M1 |
| Monitor EDID | `DISPLAY\AUO23ED`, `WmiMonitorID`, EDID serial 0 | n/a | Not touched; Windows EDID override / INF path documented | B4, M8 |
| USB / Bluetooth / CPU / battery | USB serials; BT PAN MAC `18-56-80-F8-11-6D`; CPUID; battery | n/a | Untouched (BT keyword ignored by PAN driver, LAB-37); CPUID silicon-bound | B8, B11, B13, M9, M10 |
| Store/OS metadata | `SWD` device ID; `SusClientIdValidation` (348-byte blob tied to old SusClientId; left as-is); Advertising ID (HKCU, 32 chars); 2 NetworkList profile GUIDs; interface GUIDs; BCD object GUIDs; machine/profile SIDs; GPT disk/partition GUIDs; BuildGUID absent | n/a | `Dhcpv6DUID` + `SusClientId` spoofed journaled (hwidctl v11b). Remaining items: HKCU Advertising ID is per-user (not in SYSTEM/hwidctl context); interface GUIDs/profile GUIDs/BCD GUIDs/SIDs/GPT are risky or structural | B6, B7, B12, L6, M12 |

## B. Normal-rename / user artefacts (not tool-specific)

| Residual | Where | Hits | Note |
|---|---|---|---|
| App MRU / links | HKCU `AppModel\SystemAppData\*\PersistedStorageItemTable` links, `Explorer\Taskband\FavoritesResolve`, CloudStore, TaskCache task triggers, Print URLs/DevModes, Intel Wi-Fi profile folders | ~150 reg | A normally renamed PC keeps the old name in these places too; not a spoofing tell. Optional clean | M13 |
| Recent shortcuts / jump lists | `%APPDATA%\Microsoft\Windows\Recent\*.lnk`, `AutomaticDestinations`, `CustomDestinations` | 27 fs | Personal MRU of the user; left untouched by design. Optional clean would wipe the user's recent-files list | M13 |
| ACPI `_UID` / SSDT names | ACPI tables `SSDT` ×9, `MSDM`, `FACP`, `TPM2`, etc. | n/a | Static firmware tables; not modified. `MSDM` (85 bytes) holds the OEM product key | B3 |
| VSS shadow copies / USN journal | 10 VSS shadow copies exist (pre-spoof file/registry snapshots possible); USN journal active on C: | n/a | Not auto-deleted (destructive); user can remove with `vssadmin delete shadows /all /quiet` if desired. No hiberfil/pagefile/swapfile present | H5 |
| UEFI variables | BootOrder/BootCurrent/SecureBoot(value 0)/PK present; KEK/db/dbx in image-security DB (queried next); vendor NVRAM variables cannot be enumerated without vendor GUIDs; no UUID/serial copy found | n/a | Standard variables only; not modified | B2 |

## C. Tool / configuration footprint

| Residual | Why | Mitigation status | Backlog |
|---|---|---|---|
| Driver/service/display name `HwidDisk`, INF `HwidDisk.inf`, folder `C:\ProgramData\hwidlab`, repo `C:\hwid-lab`, ESP `\EFI\hwidlab`, boot entry `HWID Lab UEFI SMBIOS` (cert subject already neutral `CN=OEM Configuration Filter`) | Tool identity is visible to a filesystem/registry/driver scan | Rename before release (D-02: cert subject re-key too) | H2, M14 |
| Driver is test-signed; `testsigning=Yes`; Secure Boot off in BIOS; VBS=0; Defender exclusion `C:\ProgramData\hwidlab` (+1 unrelated); self-signed test cert `CN=OEM Configuration Filter` (valid to 2029-12-28) in My/Root/TrustedPublisher; `oemcfg-filter.pfx` on disk (old `CN=HWID Lab Test Signing` cert/pfx removed) | **DECIDED product requirement (D-01)**: no cert purchase, Secure Boot off, stay test-signed; HVCI/VBS off. Accepted footprint; rename planned (D-02) | H2/M14; preflight/repair check testsigning + cert trusted | E1–E4 closed as decided |
| UEFI SMBIOS app unsigned (chainloaded via firmware boot entry) | Cannot run under Secure Boot until signed/enrolled or replaced by kernel path | E2 / L2 / M15 |
| Seed plaintext in ESP `smbios-config.txt`, registry `Parameters\Seed` (needed at boot by the SMBIOS app and driver); MAC journal v2 obfuscated with seed-derived XOR | Anyone who can read the seed can decode the MAC journal (hwidctl journal is now DPAPI v3, needs the machine key) | MAC journal DPAPI sealing (same pattern as HwidCtl v10); seed stays plaintext as a boot requirement | H1 (done for hwidctl), H4 |
| Powershell scripts / lab tools on disk (`C:\hwid-lab`) and `leak-audit`/probe leftovers | Lab environment | Deep-clean keeps essentials only; scripts remain for maintenance | H2, M13 |
| Boot entry + `bcdedit` entries, ESP `\EFI\hwidlab` files | Needed for chainload | Documented; renamed with H2 / removed on full restore (I2) | H2 |
| Old lab test output in Temp / SDK-WDK logs / WER / Panther | Contained pre-spoof names | Cleaned by deep-clean v2/v3; no plaintext identifiers left in scanned surfaces (27 hits = Recent MRU only) | C1, M13 |

## D. Closed residuals (for the record)

- Storage WMI `Get-Disk`/`Get-PhysicalDisk`/`Get-StorageFirmwareInformation`
  FirmwareVersion mismatch — closed by HwidDisk v9b `IOCTL_STORAGE_FIRMWARE_GET_INFO`
  patch (LAB-49/LAB-51; consistency 59/0).
- SMART_RCV_DRIVE_DATA IDENTIFY bypass — closed by HwidDisk v7/v8 (LAB-47).
- Serial/firmware derivation inconsistencies across ATA/VPD80/SMART/NVMe —
  closed by pattern-preserving derivation (LAB-47/LAB-51).
- `HLAB-` token prefixes — closed by SMBIOS pattern derivation (LAB-50).
- HP OEM property copies, ProductId copies, OneSettings deviceid, EventLog
  name, NetworkAddress `default` original MAC — closed by hwidctl v8b / mac-spoof
  (LAB-44).
- Stale `HardwareConfig\{old-uuid}`, `NetworkDriverBackup`, `Source OS`,
  DeveloperTools HardwareCache, OneDrive/MsLicensing/TeamViewer caches,
  WER/Panther/MoSetup/SCM logs, SDK/WDK logs, UEFI probe outputs — closed by
  deep-clean (LAB-46/52/53).
