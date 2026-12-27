# Token format rules (A7)

Every derived value in hwid-lab follows a fixed, documented rule so that
(a) values stay plausible for the field they replace and (b) the same value is
returned through every view (WMI / registry / raw IOCTL / file system).

General rules:

- **Deterministic from the seed + original value** (never random at apply time).
- **Never name the tool** in a value (no `HLAB-`, `HWID-`, `SPOOF-` prefixes).
- **Preserve the OEM grammar** where the original provides it: same length,
  same character classes, same punctuation.
- **Placeholders stay placeholders** (`Chassis Serial Number`, `Default
  string`, `To Be Filled By O.E.M.`, `Not Specified`, `Unknown`, empty, ...).
- **Cross-view equality** is mandatory: if two Windows views report the same
  field, they must show the same derived value (see `lab/consistency-check.ps1`).

## SMBIOS (UEFI app, `lab/uefi/SmbiosUefi.c`)

| Field | Rule | Example (seed `master-a224fdb72c0f9719`) |
|---|---|---|
| System UUID (T1 0x08) | SHA-256(`hwidlab/smbios/v1/system-uuid:<seed>`), RFC 4122 v4 bits, SMBIOS LE layout | `E88C59D5-0628-4B34-9AF4-12F12E024C23` |
| System serial / BIOS serial (T1 0x07) | pattern-preserving from original (digits→digits, A–Z→A–Z, a–z→a–z, punctuation kept) | `5CD8477DFQ` → `6PO7524UWC` |
| System SKU (T1 0x19) | same pattern rule | `4JW49EA#AB9` → `0NG14MX#HX8` |
| System family (T1 0x1A) | pattern rule per token; pure-letter words kept (`HP OMEN`), code tokens (digits/`_`/`-`) derived | `103C_5335KV HP OMEN` → `256X_1662JM HP OMEN` |
| Baseboard serial (T2 0x07) | pattern-preserving | `PHNNA028JBL012` → `QMIQL887LOO491` |
| Chassis serial (T3 0x07) | pattern-preserving; placeholder originals kept | `Chassis Serial Number` (kept) |
| Memory serial (T17 0x18) | pattern-preserving per populated device (`memory-serial:<n>`) | `1C4463ED` → `6Y5472CD` |
| Memory part (T17 0x1A) | pattern-preserving per populated device (`memory-part:<n>`) | `16ATF2G64HZ-2G6E1` → `25PLC2C81AI-7N6B8` |

Windows CHIDs are SHA-1 hashes of SMBIOS fields recomputed every boot, so they
rotate with the SMBIOS seed (LAB-53: 9 of 15 rotated when serial/family/SKU
changed; the other 6 depend only on unchanged fields).

## Disk identity (`lab/driver/HwidDisk.c`, mirrored in `HwidCtl.cpp`)

| Field | Rule |
|---|---|
| Model / product string | real vendor catalog (v2, `kHddModels` / `kSsdModels`) in the same media class (HDD vs SSD inferred from the original model), capacity class matched to the original when detectable, length <= original length; prefer exact length; never equal to original; shorter models NUL-padded in `StorageDeviceProperty`, space-padded in ATA/NVMe/SCSI. Fallback: brand + Crockford code. |
| Serial (descriptor, ATA, VPD 0x80, SMART, NVMe SN) | format-preserving pattern from the trimmed original (`SHA-256("hwidlab/disk-pattern/v1/serial:" + seed + ":" + orig)`), all views identical |
| Firmware revision (descriptor ProductRevision, ATA fw, NVMe FR, `IOCTL_STORAGE_FIRMWARE_GET_INFO` slots) | format-preserving pattern (`.../revision:...`); FW-info field NUL-padded after the pattern |
| UniqueId / NAA / EUI (StorageDeviceUniqueIdProperty, DeviceIdProperty, VPD 0x83) | same-length derived ASCII runs (`uid`/`vpd83-id`) and binary NAA/EUI payloads (top nibble preserved) |
| Volume serial (NTFS VBR 0x48, 64-bit) | derived 64-bit from the seed; all fixed NTFS volumes |

Laptop example: `WDC WD10SPZX-21Z10T0` (1 TB HDD) / `NO9733ECCYUUEQ` /
`LQ2SS7N1`; `Micron_2200V_MTFDHBA512TCK` replaced by a 256 GB model in v9b.

## GPU

Consistency guard only (LAB-43): canonical model name from the resolved INF
`DeviceDesc`, vendor from `Mfg`; nothing is spoofed while the registry already
agrees with the unchangeable PCI ID.

## Network MAC (`lab/mac-spoof.ps1`)

`02` + 5 bytes from `SHA-256("hwidlab/net/v1/<seed>:<orig12>")` — a
locally-administered unicast address (`02:`), same length; `Ndi\Params\
NetworkAddress\default` holds the spoofed MAC (never the original).

## User-mode registry layer (`lab/HwidCtl.cpp`)

| Field | Rule |
|---|---|
| MachineGuid | UUID v4 from `machine-guid` domain |
| HwProfileGuid | `{UUID}` from `hwprofile:<subkey>` domain |
| SQM MachineId / OneSettings deviceid | `{UPPER-UUID}` from `telemetry-machine-id` domain |
| ProductId (+ DefaultProductKey2, IE Registration copies) | derived pattern keeping the `00330-XXXXX-XXXXX-AAxxx` layout |
| InstallDate | original minus 100..599 days (derived) |
| Computer name (ComputerName, ActiveComputerName, Tcpip Hostname/NV Hostname, EventLog LastComputerName) | `DESKTOP-` + 7 Crockford chars |
| HP / Hewlett-Packard OEM properties | aligned to the *current* SMBIOS serial / `{lowercase UUID}` / SKU |
| Disk PnP `FriendlyName` | same catalog model as HwidDisk (mirror in `DiskProductToken`) |
| `Dhcpv6DUID` (REG_BINARY) | same length as original, DUID-LLT header `00 01 00 01` (Ethernet), rest derived from `SHA-256("hwidlab/hwidctl/v1/dhcpv6-duid:" + seed)` + chained hash, last 6 bytes with locally-administered unicast bit (x2) |
| Windows Update `SusClientId` | lowercase v4 UUID without braces from `wu-susclientid` domain (36 chars) |

## Journals and secrets

- `hwidctl-journal.tsv`: **v3** (`# hwidctl journal v3`), the complete v2 text
  (XOR keystream chained from `SHA-256("hwidlab/journal/v2/<seed>")`, base64)
  wrapped in machine-scope DPAPI (`CryptProtectData`, entropy
  `hwidlab/journal/v3`, `CRYPTPROTECT_LOCAL_MACHINE`), base64. Without this
  machine's DPAPI key the file cannot be decoded. Legacy v2/v1 journals are
  still readable (v2 was used up to hwidctl v9c).
- `mac-journal.json`: v2 (`# mac journal v2`), keystream from
  `hwidlab/mac-journal/v2/<seed>`.
- Seed: `master-<16 hex>` stored in ESP `smbios-config.txt`,
  `Services\HwidDisk\Parameters\Seed` and journal records (see H1 for planned
  sealing).
