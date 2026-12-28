# R&D notes — evaluation outcomes for L2–L7 and M1–M15

Status 2026-12-28. Each item below was evaluated against the stop conditions
recorded in `docs/backlog.md`; where a prototype was not built the reason and
the evidence are given. Items marked **decision** are closed as evaluated;
none of the unbuilt prototypes is required for the product under the current
requirements (Secure Boot off, test-signed driver — `docs/decisions.md` D-01).

| ID | Evaluation outcome | Evidence / stop condition hit |
|---|---|---|
| L2 / M15 kernel SMBIOS (`mssmbios` cache) | **Negative.** `Services\mssmbios\Data\SMBiosData` is the raw SMBIOS buffer, but patching the Type-1 UUID in the registry cache does not change WMI/`GetSystemFirmwareTable` output. Remaining routes: UEFI app signing / db enrollment / shim-MOK (needs BIOS access or MS UEFI CA) or undocumented kernel firmware-table interception (PatchGuard/HVCI risk). | LAB-57 (cache byte flip → `wmi_uuid_after_cache_patch` unchanged). Stop condition hit → not needed because Secure Boot stays off (D-01) |
| L3 / M1 TPM deep interception | **Evaluated, not pursued.** EK/EKcert/AIK are derived from the TPM's internal endorsement seed; a TBS/PDO filter could feed naive readers fake metadata but cannot answer `TPM2_ActivateCredential`/Quote challenges; altering TPM responses breaks BitLocker/Windows Hello. | Standard docs: EK private key never leaves TPM; `docs/threat-model.md` hard limit #1 |
| L4 / M2 GPU deep | **Evaluated, not pursued.** GPU UUID/board serial are read through vendor kernel driver IOCTLs (NVAPI/NVML); no supported override; PCI config-space spoofing breaks driver binding. Consistency guard retained (D-03). | Cross-referenced in research: no verified persistent method; `docs/threat-model.md` #4 |
| M3 PCI bus filter | **Evaluated, not pursued.** `IRP_MN_READ_CONFIG`/`WRITE_CONFIG` interception is technically possible, but GPU INF binding uses the real VEN/DEV at start; post-start overlay needs timing tricks and risks BSOD/boot failure. | Stop condition (driver binding) hit |
| M4 UEFI NVRAM | **Audited.** Standard EFI variables visible: BootOrder/BootCurrent/SecureBoot(=0)/PK present; KEK/db/dbx queried under image-security GUID; no UUID/serial-bearing variable found. Vendor variables cannot be enumerated without their vendor GUIDs; writing NVRAM is risky and not needed. | LAB-58 (`uefi-audit.ps1` v3) |
| L5 / D3 port/miniport storage filter | **Evaluated, not pursued.** Disk `PNPDeviceId` is produced by the port driver at enumeration before class filters; a port/miniport-level filter (storport/LUN filter or virtual miniport) is a large driver project with boot-risk and no supported LUN-filter model. | LAB-45 rename experiment; stop condition (boot stability/complexity) hit |
| M6 DMA hardware | **Not pursued.** Requires FPGA/DMA hardware; outside software-only scope; no hardware available. | Hardware prerequisite |
| M7 External firmware routes | **Not pursued.** DMIEdit/BIOS reflash, SSD MP tools, NIC EEPROM/flasher, HDMI EDID emulator: hardware-specific, bricking risk; owner declined BIOS flash (AGENTS). | Decision; outside software product |
| L6 GPT disk/partition GUIDs | **Evaluated, not pursued.** Disk GUID can be changed with `diskpart uniqueid disk`, but partition GUIDs are referenced by BCD/mounted volumes/BitLocker; boot-risk outweighs low detection value. Documented residual. | `docs/residuals.md` §A |
| M8 display / EDID kernel route | **Evaluated.** Supported route is Microsoft's EDID override (monitor INF + `EDID_OVERRIDE` registry key) — no kernel filter needed. Not implemented now (B4); display stack left untouched (D-10). | Microsoft "Using an INF File to Override EDIDs" |
| M9 / B8 USB filter driver | **Evaluated, deferred.** A USB hub/device filter could alter USB serial/Container IDs, but affects every USB device (input/boot keyboard) and needs careful PnP handling; not in current product scope. | Scoped as optional R&D |
| M10 / B11 Bluetooth | **Negative.** PAN adapter MAC keyword ignored by the PAN driver (LAB-37); radio BD_ADDR is controller state not exposed as a Windows-spoofable setting. Documented residual. | LAB-37 |
| M11 storage protocol completeness | **Audited.** IOCTL paths covered: StorageDeviceProperty/UniqueId/IdProperty/ProtocolSpecific, SCSI_PASS_THROUGH(_DIRECT) INQUIRY (+VPD 0x80/0x83), ATA_PASS_THROUGH(_DIRECT) IDENTIFY, SMART_RCV_DRIVE_DATA IDENTIFY, IOCTL_STORAGE_FIRMWARE_GET_INFO; NVMe ProtocolSpecific and IOCTL_STORAGE_PROTOCOL_COMMAND return err=1 on this stack; WOW64 32-bit identical. | LAB-45/47/51/54, `lab/disk-probe.ps1`, `lab/wow64-probe.ps1` |
| M12 Windows identity deep | **Done partially.** `Dhcpv6DUID` + `SusClientId` spoofed (hwidctl v11b, LAB-62). Advertising ID (HKCU per-user), NetworkList/interface/BCD GUIDs, machine SID, `SusClientIdValidation` left untouched and documented. | `docs/residuals.md` §A |
| M13 registry/WMI/OS caches | **Done.** Deep-clean v2/v3 cleans WER, Panther update logs, MoSetup, SCM.EVM, setupapi.upgrade, SDK/WDK installer logs, temp lab outputs, UEFI probe outputs, thumbcache; fs audit 507→27 (remaining = user's Recent MRU per D-07). WMI repository scanned clean. | LAB-52/53 |
| M14 / H2 footprint rename | **Partial.** Cert subject neutralised to `CN=OEM Configuration Filter` (+ new pfx name); rename plan for service/driver/folders/ESP entry written in `docs/rename-plan.md`. Live rename kept as a controlled migration (boot-critical filter re-install). | `docs/rename-plan.md`, `docs/decisions.md` D-02 |

## Residual prototype ideas (not needed for product, tracked in backlog notes)

None of the evaluated prototypes above has a positive expected value under the
current requirements without new hardware (second machine, USB/SD media, DMA
card) or firmware access (BIOS key enrollment). The only remaining soft
footprint is the test-signing flag / self-signed test cert
(`docs/signing.md` D-01) and the unrenamed service/driver/folder names
(`docs/rename-plan.md`).
