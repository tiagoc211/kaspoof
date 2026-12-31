// oemcfg.c - OemCfg Phase 3 UEFI SMBIOS layer (freestanding, no CRT/EDK2).
//
// Runs before Windows Boot Manager as a firmware boot application (neutral
// Microsoft boot path \EFI\Microsoft\Boot\bootres.efi, entry first in the
// firmware boot order, plus one-shot {fwbootmgr} bootsequence). Modes, selected
// by the OCF1-obfuscated \EFI\Microsoft\Boot\bootres.dat (legacy
// \EFI\OemCfg\config.txt is read only for migration): (mode=probe|patch, seed=...)
//
//   probe  Dump the firmware SMBIOS entry point(s), walk the structure table,
//          write a text report + raw table to the ESP, then chainload Windows.
//   patch  Same, then deterministically rewrite a copy of the table from seed:
//            Type 0  BIOS Vendor, BIOS Version, Release Date (date-shape valid)
//            Type 1  Manufacturer, Product Name, Version, Serial Number, UUID,
//                    SKU Number, Family
//            Type 2  Manufacturer, Product, Version, Serial Number, Asset Tag
//                    (fields present in firmware)
//            Type 3  Manufacturer, Version, Serial Number, Asset Tag,
//                    4-byte OEM-defined field
//            Type 4  coherent CPU profile (V5.0.1): Manufacturer (0x07),
//                    Version (0x10, same brand as ProcessorNameString),
//                    Processor Family (0x06)/Family2 (0x28), ProcessorId
//                    CPUID EAX+EDX (0x08..0x0F), external/max/current clocks
//                    (0x12/0x14/0x16), core/thread counts (0x23..0x25 and
//                    0x2A..0x2E), Serial Number, Asset Tag, Part Number
//            Type 7  L1/L2/L3 cache installed/max sizes aligned to the same
//                    CPU profile (16-bit 0x07/0x09 and 32-bit 0x13/0x17)
//            Type 11 OEM Strings: only tokens matching a known original identity
//                    string/UUID are replaced (unrelated OEM strings are kept)
//            Type 17 Manufacturer, Serial Number, Asset Tag, Part Number,
//                    Firmware Version and module/controller JEDEC IDs (each
//                    populated DIMM/device, index-based; Size == 0 empty slots
//                    are skipped; locator labels/geometry are preserved)
//            Type 22 Battery Manufacturer/Serial/Device Name (if present)
//            Type 30 OOB Manufacturer, Type 39 Power Supply identity fields,
//            Type 43 TPM Description/OEM-defined field (when present)
//          re-serialize, build new SMBIOS 3.0 and/or 2.1 entry points, replace
//          the UEFI configuration tables via InstallConfigurationTable, then
//          chainload Windows. When the firmware exposes an existing SystemUUID
//          EFI_GLOBAL_VARIABLE NVRAM variable, it is updated to the derived
//          SMBIOS Type 1 UUID with its original attributes (probe mode writes
//          the original SMBIOS UUID back) so firmware-vs-SMBIOS cross-checks
//          stay coherent; absent/read-only variables are left untouched and
//          documented as a residual. Diagnostic report/raw files are opt-in.
//   copy   Diagnostic: re-install an unchanged relocated copy of the table
//          (isolates Windows acceptance of a relocated table from content).
//
// Patch mode also performs a copy-on-write ACPI namespace rewrite: the RSDP,
// XSDT/RSDT, FADT DSDT pointers, DSDT/SSDT AML vendor `_HID`/`_CID` strings,
// every copied table's OEMID/OEM Table ID, and MSDM product key (OA3 shape)
// are derived from the same seed in a low-4GB runtime workspace. Original
// tables are never modified; the new RSDP is installed with
// InstallConfigurationTable only after full validation/checksum verification.
// MSDM metadata/key-shape malformed or any checksum failure leaves the
// original ACPI namespace intact (conservative fail-open to Windows).
//
// Optional TPM attestation hiding (opt-in `tpm=hide`, default off):
//   Builds a relocated ACPI XSDT/RSDT copy with every TPM2 (and legacy TCPA)
//   table entry removed, updates the RSDP checksum/table address, installs the
//   ACPI 1.0/2.0 configuration tables, and drops SMBIOS Type 43 (TPM Device)
//   from the relocated SMBIOS table copy when patch/copy rebuilds it. This
//   hides the TPM2 ACPI device from Windows PnP/TBS/attestation on that boot
//   (firmware flash is never changed; a normal probe boot or firmware TPM-off
//   restores visibility). BitLocker/Windows Hello are never touched by the
//   app; stage-uefi.ps1 refuses tpm=hide while BitLocker is On and the feature
//   is opt-in because a TPM-bound Hello PIN needs the TPM present.
//
// Optional config keys:
//   fields=<decimal bitmask>  limits what patch rewrites (1=T1 strings,
//                             2=T1 UUID, 4=T3 strings/OEM, 8=T17, 16=T2 strings,
//                             32=T4 strings, 64=T11 OEM token scrub,
//                             128=T22 battery serial, 256=T0 BIOS strings;
//                             default 511)
//   acpi=1                    patch ACPI namespace (default 1; 0 disables)
//   acpi_msdm=1               derive MSDM product key payload (default 1)
//   acpi_pnp=1                derive AML vendor _HID/_CID PNP IDs (default 1)
//   tpm=hide                  opt-in: hide ACPI TPM2/TCPA table + SMBIOS T43
//                             from the Windows view for this boot
//   report=1                  write verbose report.txt (default 0: no report;
//                             stale diagnostic files are deleted at boot; reports
//                             never contain raw seeds or raw identifiers)
//   raw=1                     write raw-before/raw-after.bin diagnostic dumps
//   chain=skip                diagnostic: return to the firmware instead of
//                             chainloading Windows
//
// Derivation (mirrors CfgCtl.cpp conventions):
//   hash   = SHA-256("hwidlab/smbios/v1/" + domain + ":" + seed)
//   UUID   = standard 16-byte value: first 10 bytes from the existing
//            SHA-256("hwidlab/smbios/v1/system-uuid:" + seed) with RFC 4122
//            version 4 / variant bits; last 6 bytes = canonical netcfg v2
//            Ethernet/global MAC derivation from the ORIGINAL UUID's last 6
//            display bytes (raw Type 1 bytes 10..15, all 6 bytes are displayed
//            as-is after the three bytes_le field swaps) with the same seed.
//            Stored in SMBIOS little-endian layout (so WMI shows the standard
//            string). MAC mirror: valid global-unicast original keeps its OUI
//            and sets tail = SHA-256("hwidlab/net/v2/" + seed + ":" +
//            orig12lower [+ ":" + attempt])[0:3], 32 attempts, retrying on
//            collision with the original; invalid/LAA/multicast original uses
//            SHA-256("hwidlab/net/v2/fallback/" + seed + ":" + orig12lower
//            [+ ":" + attempt]) with OUI = curated[h[0] % 8] and tail =
//            h[1:4] (curated 00:1b:21, 00:e0:4c, 00:10:18, 3c:52:82, 50:eb:71,
//            b4:2e:99, f4:8e:38, 2c:f0:5d; after 32 fallback collisions flip
//            the low bit of the last byte). This always uses the Ethernet/
//            global variant: a Wi-Fi adapter's netcfg result additionally has
//            the LAA bit 0x02 set, so an original suffix matching a Wi-Fi MAC
//            differs from its netcfg MAC in that one bit (documented residual;
//            the target laptop suffix matches Ethernet).
//            Golden host vectors (seed "test-seed") live in
//            tests/test_uefi_vectors.c and tests/test_uefi_smbios.py so the
//            CfgCtl mirror can be aligned in the next wave.
//   serial = SMBIOS Type 0 (BIOS Information) defines no serial field;
//            Windows exposes Win32_BIOS.SerialNumber and CSProduct.
//            IdentifyingNumber from the single Type 1 System Serial Number
//            (0x07). Both use one content-keyed system-serial derivation so
//            equal originals stay equal (and the derived value is what Type
//            11 OEM token scrubbing replaces).
//   strings = format-preserving pattern derivation from the ORIGINAL string:
//            digits -> derived digit, A-Z -> derived upper letter, a-z -> derived
//            lower letter, punctuation/spaces kept. Length and OEM grammar stay
//            identical (e.g. HP 10-char serial stays 10 chars, "4JW49EA#AB9"
//            keeps the '#' layout, DIMM part "16ATF2G64HZ-2G6E1" stays 20 chars).
//            system-family additionally keeps pure-letter words (e.g. "HP OMEN")
//            and only derives code tokens containing digits/underscores/dashes.
//            OEM placeholder strings ("Default string", "To Be Filled By
//            O.E.M.", "Not Specified", "Chassis Asset Tag", ...) are left
//            unchanged. Dedicated exception (v4.5.18): SMBIOS Type 3 Chassis
//            Serial Number (0x07) is derived for any non-empty original value,
//            including generic firmware placeholders such as "Chassis Serial
//            Number" that Windows exposes via Win32_SystemEnclosure.SerialNumber;
//            empty/unset chassis serial and all other placeholder surfaces stay
//            unchanged.
//   dates  = release date fields keep a real date-like shape (MM/DD/YYYY,
//            YYYY-MM-DD or MM/DD/YY) with valid derived month/day/year; other
//            text falls back to format-preserving pattern derivation.
//   domains: bios-vendor, bios-version, bios-date,
//            system-manufacturer, system-product, system-version,
//            system-uuid, system-serial, system-sku, system-family,
//            baseboard-manufacturer, baseboard-product, baseboard-version,
//            baseboard-serial, baseboard-asset,
//            chassis-manufacturer, chassis-version, chassis-serial,
//            chassis-asset, chassis-oem,
//            processor-manufacturer, processor-version, processor-serial,
//            processor-asset, processor-part,
//            memory-manufacturer:<n>, memory-serial:<n>, memory-asset:<n>,
//            memory-part:<n>, memory-firmware:<n>, memory-mfg-id:<n>,
//            memory-prod-id:<n>, memory-ctrl-mfg-id:<n>,
//            memory-ctrl-prod-id:<n>, battery-serial
//            Multi-instance types (Type 2/3/4/22) use the base domain for
//            occurrence 0 and base:<n> for occurrence n (distinct per structure,
//            single-structure output unchanged).
//
// ACPI/AML device instance paths and non-string EisaId/integer/package IDs are
// not rewritten; only vendor string `_HID`/`_CID` literals are derived in place
// (same byte length, standard PNP/ACPI/INT/ARM/MSFT/LNX/AMD/GOOG/NVDA/PRP/THE
// prefixes preserved). SLIC header OEMID/OEM Table ID are derived while its
// internal SLIC marker/license body and creator IDs stay intact. MSDM product
// key bytes are derived only when the table metadata and 5x5 key shape validate.
// FACS bytes are not copied/modified.
//
// Firmware changes are volatile: the original table lives in firmware memory
// and is restored on every normal boot; `vmctl reset` discards the clone.
//
// Output files (on the ESP, \EFI\Microsoft\Boot\), opt-in diagnostics:
//   report.txt      human-readable log of the run (only when report=1)
//   raw-before.bin  raw structure table as the firmware provided it (raw=1)
//   raw-after.bin   rebuilt table (raw=1, patch mode only)
//   chainload-failed.txt  only if LoadImage/StartImage of bootmgfw failed
// Stale copies of these files (plus legacy \EFI\OemCfg diag files) are deleted
// at boot and by stage-uefi staging. Reports never contain raw seeds/IDs.

typedef unsigned char u8;
typedef unsigned short u16;
typedef unsigned int u32;
typedef unsigned long long u64;
typedef u64 UINTN;
typedef u64 EFI_STATUS;
typedef void *EFI_HANDLE;
#define EFI_SUCCESS 0ULL

// Host-side vector hook: maps a simulated firmware physical address to a
// readable host pointer. Production (UEFI) uses the identity mapping (UEFI
// virtual/physical addresses are identity-mapped while boot services run).
#ifndef ACPI_ADDR_TO_PTR
#define ACPI_ADDR_TO_PTR(a) ((const void *)(UINTN)(a))
#endif

typedef struct { u32 d1; u16 d2; u16 d3; u8 d4[8]; } GUID;
typedef struct { GUID VendorGuid; void *VendorTable; } CONFIG_TABLE;
typedef struct { u64 Sig; u32 Rev; u32 HdrSize; u32 Crc; u32 Res; } TABLE_HDR;

typedef struct {
    TABLE_HDR Hdr;
    u16 *FwVendor;
    u32 FwRev;
    u32 Pad0;
    EFI_HANDLE ConInHandle;
    void *ConIn;
    EFI_HANDLE ConOutHandle;
    void *ConOut;
    EFI_HANDLE StdErrHandle;
    void *StdErr;
    void *RuntimeServices;
    void *BootServices;
    UINTN NumberOfTableEntries;
    CONFIG_TABLE *ConfigurationTable;
} SYSTEM_TABLE;

typedef struct {
    void *Reset;
    EFI_STATUS (*OutputString)(void *This, u16 *String);
} TEXT_OUT;

typedef struct {
    u64 Revision;
    EFI_STATUS (*OpenVolume)(void *This, void **Root);
} SFS;

typedef struct {
    u64 Revision;
    EFI_STATUS (*Open)(void *This, void **NewHandle, u16 *Name, u64 Mode, u64 Attr);
    EFI_STATUS (*Close)(void *This);
    EFI_STATUS (*Delete)(void *This);
    EFI_STATUS (*Read)(void *This, UINTN *Size, void *Buf);
    EFI_STATUS (*Write)(void *This, UINTN *Size, void *Buf);
} FILE_PROTO;

// Runtime services layout up through SetVariable (UEFI spec 4.2). Only these
// slots are accessed (GetVariable at +0x48, SetVariable at +0x58 on 64-bit).
typedef struct {
    TABLE_HDR Hdr;
    void *GetTime;
    void *SetTime;
    void *GetWakeupTime;
    void *SetWakeupTime;
    void *SetVirtualAddressMap;
    void *ConvertPointer;
    EFI_STATUS (*GetVariable)(u16 *VariableName, GUID *VendorGuid, u32 *Attributes,
                              UINTN *DataSize, void *Data);
    void *GetNextVariableName;
    EFI_STATUS (*SetVariable)(u16 *VariableName, GUID *VendorGuid, u32 Attributes,
                              UINTN DataSize, void *Data);
} RUNTIME_SERVICES;

typedef struct {
    u64 Revision;
    EFI_HANDLE ParentHandle;
    SYSTEM_TABLE *SystemTable;
    EFI_HANDLE DeviceHandle;
    void *FilePath;
    void *Reserved;
    u32 LoadOptionsSize;
    u32 Pad1;
    void *LoadOptions;
    void *ImageBase;
    u64 ImageSize;
    u32 ImageCodeType;
    u32 ImageDataType;
    void *Unload;
} LOADED_IMAGE;

typedef struct {
    TABLE_HDR Hdr;
    void *RaiseTPL;
    void *RestoreTPL;
    EFI_STATUS (*AllocatePages)(u32 Type, u32 MemType, UINTN Pages, u64 *Memory);
    EFI_STATUS (*FreePages)(u64 Memory, UINTN Pages);
    void *GetMemoryMap;
    EFI_STATUS (*AllocatePool)(u32 PoolType, UINTN Size, void **Buffer);
    EFI_STATUS (*FreePool)(void *Buffer);
    void *CreateEvent;
    void *SetTimer;
    void *WaitForEvent;
    void *SignalEvent;
    void *CloseEvent;
    void *CheckEvent;
    void *InstallProtocolInterface;
    void *ReinstallProtocolInterface;
    void *UninstallProtocolInterface;
    EFI_STATUS (*HandleProtocol)(EFI_HANDLE Handle, GUID *Protocol, void **Interface);
    void *Reserved;
    void *RegisterProtocolNotify;
    void *LocateHandle;
    void *LocateDevicePath;
    EFI_STATUS (*InstallConfigurationTable)(GUID *Guid, void *Table);
    EFI_STATUS (*LoadImage)(u8 BootPolicy, EFI_HANDLE ParentImageHandle, void *DevicePath,
                            void *SourceBuffer, UINTN SourceSize, EFI_HANDLE *ImageHandle);
    EFI_STATUS (*StartImage)(EFI_HANDLE ImageHandle, UINTN *ExitDataSize, u16 **ExitData);
} BOOT_SERVICES;

// Minimal EFI_RUNTIME_SERVICES prefix through SetVariable (UEFI spec layout:
// table header (24) + 6 function pointers before GetVariable at +0x48,
// GetNextVariableName at +0x50, SetVariable at +0x58).
typedef struct {
    TABLE_HDR Hdr;
    void *GetTime;
    void *SetTime;
    void *GetWakeupTime;
    void *SetWakeupTime;
    void *SetVirtualAddressMap;
    void *ConvertPointer;
    EFI_STATUS (*GetVariable)(u16 *Name, GUID *VendorGuid, u32 *Attributes,
                              UINTN *DataSize, void *Data);
    void *GetNextVariableName;
    EFI_STATUS (*SetVariable)(u16 *Name, GUID *VendorGuid, u32 Attributes,
                              UINTN DataSize, void *Data);
} RUNTIME_SERVICES;

// ---------------------------------------------------------------------------
// GUIDs (16-byte layout matches the EFI_GUID binary form)
// ---------------------------------------------------------------------------
static GUID gLoadedImage = {0x5B1B31A1, 0x9562, 0x11D2, {0x8E, 0x3F, 0x00, 0xA0, 0xC9, 0x69, 0x72, 0x3B}};
static GUID gSfs = {0x964E5B22, 0x6459, 0x11D2, {0x8E, 0x39, 0x00, 0xA0, 0xC9, 0x69, 0x72, 0x3B}};
static GUID gDevicePathGuid = {0x09576E91, 0x6D3F, 0x11D2, {0x8E, 0x39, 0x00, 0xA0, 0xC9, 0x69, 0x72, 0x3B}};
static GUID gSmbios2Guid = {0xEB9D2D31, 0x2D88, 0x11D3, {0x9A, 0x16, 0x00, 0x90, 0x27, 0x3F, 0xC1, 0x4D}};
static GUID gSmbios3Guid = {0xF2FD1544, 0x9794, 0x4A2C, {0x99, 0x2E, 0xE5, 0xBB, 0xCF, 0x20, 0xE3, 0x94}};
static GUID gAcpi20Guid = {0x8868E871, 0xE4F1, 0x11D3, {0xBC, 0x22, 0x00, 0x80, 0xC7, 0x3C, 0x88, 0x81}};
static GUID gAcpi10Guid = {0xEB9D2D30, 0x2D88, 0x11D3, {0x9A, 0x16, 0x00, 0x90, 0x27, 0x3F, 0xC1, 0x4D}};
static GUID gEfiGlobalVariableGuid = {0x8BE4DF61, 0x93CA, 0x11D2, {0xAA, 0x0D, 0x00, 0xE0, 0x98, 0x03, 0x2B, 0x8C}};
static const u16 kSystemUuidName[] = L"SystemUUID";

// ---------------------------------------------------------------------------
// Tiny libc
// ---------------------------------------------------------------------------
static void mem_copy(void *dst, const void *src, u32 n) {
    u8 *d = (u8 *)dst;
    const u8 *s = (const u8 *)src;
    while (n--) *d++ = *s++;
}
static void mem_zero(void *dst, u32 n) {
    u8 *d = (u8 *)dst;
    while (n--) *d++ = 0;
}
static int mem_cmp(const void *a, const void *b, u32 n) {
    const u8 *x = (const u8 *)a;
    const u8 *y = (const u8 *)b;
    while (n--) {
        if (*x != *y) return (*x < *y) ? -1 : 1;
        ++x;
        ++y;
    }
    return 0;
}
static u32 s_len(const char *s) {
    u32 n = 0;
    while (s[n]) ++n;
    return n;
}
static int s_eq(const char *a, const char *b) {
    while (*a && *a == *b) { ++a; ++b; }
    return *a == *b;
}
static void s_copy(char *dst, u32 cap, const char *src) {
    u32 i = 0;
    if (cap == 0) return;
    while (src[i] && i + 1 < cap) { dst[i] = src[i]; ++i; }
    dst[i] = 0;
}
static void copy_span(char *dst, u32 cap, const char *src, u32 len) {
    u32 i = 0;
    if (cap == 0) return;
    while (i < len && i + 1 < cap) { dst[i] = src[i]; ++i; }
    dst[i] = 0;
}
/* Shared seed contract (v4.5.20): non-empty printable ASCII (0x20..0x7E),
 * no control/newline/NUL, 1..63 characters (matches driver/CfgCtl/loader). */
static int seed_text_valid(const char *s, u32 n) {
    if (n == 0 || n > 63) return 0;
    for (u32 i = 0; i < n; ++i) {
        unsigned char c = (unsigned char)s[i];
        if (c < 0x20 || c > 0x7E) return 0;
    }
    return 1;
}
static u16 rd16(const u8 *p) { return (u16)((u16)p[0] | ((u16)p[1] << 8)); }
static u32 rd32(const u8 *p) {
    return (u32)p[0] | ((u32)p[1] << 8) | ((u32)p[2] << 16) | ((u32)p[3] << 24);
}
static u64 rd64(const u8 *p) {
    u64 v = 0;
    for (int i = 7; i >= 0; --i) v = (v << 8) | (u64)p[i];
    return v;
}
static void wr16(u8 *p, u16 v) { p[0] = (u8)(v & 0xFF); p[1] = (u8)(v >> 8); }
static void wr32(u8 *p, u32 v) {
    p[0] = (u8)(v & 0xFF); p[1] = (u8)((v >> 8) & 0xFF); p[2] = (u8)((v >> 16) & 0xFF); p[3] = (u8)(v >> 24);
}
static void wr64(u8 *p, u64 v) {
    for (int i = 0; i < 8; ++i) p[i] = (u8)((v >> (8 * i)) & 0xFF);
}

// ---------------------------------------------------------------------------
// Report buffer
// ---------------------------------------------------------------------------
static char g_rep[24576];
static u32 g_rep_len;

static void r_reset(void) { g_rep_len = 0; }
static void r_ch(char c) {
    if (g_rep_len + 1 < sizeof(g_rep)) g_rep[g_rep_len++] = c;
}
static void r_s(const char *s) { while (*s) r_ch(*s++); }
static void r_hex(u64 v, int digits) {
    static const char H[] = "0123456789ABCDEF";
    for (int i = digits - 1; i >= 0; --i) r_ch(H[(v >> (i * 4)) & 0xF]);
}
static void r_dec(u64 v) {
    char t[24];
    int n = 0;
    if (v == 0) { r_ch('0'); return; }
    while (v) { t[n++] = (char)('0' + (int)(v % 10)); v /= 10; }
    while (n > 0) r_ch(t[--n]);
}
static void r_guid(const GUID *g) {
    r_hex(g->d1, 8); r_ch('-'); r_hex(g->d2, 4); r_ch('-'); r_hex(g->d3, 4); r_ch('-');
    for (int i = 0; i < 2; ++i) r_hex(g->d4[i], 2);
    r_ch('-');
    for (int i = 2; i < 8; ++i) r_hex(g->d4[i], 2);
}
// Diagnostic reports deliberately never contain raw seeds or raw identifiers;
// only counts, lengths, booleans and sanitized labels are emitted.

// ---------------------------------------------------------------------------
// SHA-256 (FIPS 180-4)
// ---------------------------------------------------------------------------
static const u32 K256[64] = {
    0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
    0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u, 0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
    0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu, 0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
    0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
    0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u, 0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
    0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u, 0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
    0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
    0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u, 0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u};

static u32 rotr(u32 x, u32 n) { return (x >> n) | (x << (32 - n)); }

static void sha256_block(u32 h[8], const u8 *p) {
    u32 w[64];
    u32 i;
    for (i = 0; i < 16; ++i) {
        w[i] = ((u32)p[i * 4] << 24) | ((u32)p[i * 4 + 1] << 16) | ((u32)p[i * 4 + 2] << 8) | (u32)p[i * 4 + 3];
    }
    for (i = 16; i < 64; ++i) {
        u32 s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >> 3);
        u32 s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    u32 a = h[0], b = h[1], c = h[2], d = h[3], e = h[4], f = h[5], g = h[6], hh = h[7];
    for (i = 0; i < 64; ++i) {
        u32 s1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
        u32 ch = (e & f) ^ ((~e) & g);
        u32 t1 = hh + s1 + ch + K256[i] + w[i];
        u32 s0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
        u32 maj = (a & b) ^ (a & c) ^ (b & c);
        u32 t2 = s0 + maj;
        hh = g; g = f; f = e; e = d + t1; d = c; c = b; b = a; a = t1 + t2;
    }
    h[0] += a; h[1] += b; h[2] += c; h[3] += d; h[4] += e; h[5] += f; h[6] += g; h[7] += hh;
}

static void sha256(const u8 *data, u32 len, u8 out[32]) {
    u32 h[8] = {0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
                0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u};
    u32 i = 0;
    while (len - i >= 64) { sha256_block(h, data + i); i += 64; }
    u8 tail[128];
    u32 rem = len - i;
    u32 k;
    for (k = 0; k < rem; ++k) tail[k] = data[i + k];
    tail[rem] = 0x80;
    u32 total = (rem < 56) ? 64 : 128;
    for (k = rem + 1; k < total - 8; ++k) tail[k] = 0;
    u64 bits = (u64)len * 8ULL;
    for (k = 0; k < 8; ++k) tail[total - 8 + k] = (u8)(bits >> (56 - 8 * k));
    sha256_block(h, tail);
    if (total == 128) sha256_block(h, tail + 64);
    for (k = 0; k < 8; ++k) {
        out[k * 4] = (u8)(h[k] >> 24); out[k * 4 + 1] = (u8)(h[k] >> 16);
        out[k * 4 + 2] = (u8)(h[k] >> 8); out[k * 4 + 3] = (u8)h[k];
    }
}

static int sha256_selftest(void) {
    static const u8 expect[32] = {
        0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae, 0x22, 0x23,
        0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00, 0x15, 0xad};
    u8 got[32];
    sha256((const u8 *)"abc", 3, got);
    return mem_cmp(got, expect, 32) == 0;
}

// ---------------------------------------------------------------------------
// Derivation
// ---------------------------------------------------------------------------
static const char kAlphabet[] = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";

static void derive_hash(const char *seed, const char *domain, u8 out[32]) {
    char msg[256];
    u32 p = 0;
    const char *s = "hwidlab/smbios/v1/";
    while (*s) msg[p++] = *s++;
    while (*domain && p < 160) msg[p++] = *domain++;
    msg[p++] = ':';
    while (*seed && p < 250) msg[p++] = *seed++;
    sha256((const u8 *)msg, p, out);
}

// ACPI/firmware namespace (separate from SMBIOS so existing SMBIOS vectors stay
// byte-for-byte unchanged).
static void derive_hash_acpi(const char *seed, const char *domain, u8 out[32]) {
    char msg[256];
    u32 p = 0;
    const char *s = "hwidlab/acpi/v1/";
    while (*s) msg[p++] = *s++;
    while (*domain && p < 160) msg[p++] = *domain++;
    msg[p++] = ':';
    while (*seed && p < 250) msg[p++] = *seed++;
    sha256((const u8 *)msg, p, out);
}

// ---------------------------------------------------------------------------
// netcfg v2 MAC mirror (Ethernet/global variant) + UUID MAC coherence
// ---------------------------------------------------------------------------
// Curated globally-administered OUI prefixes, identical to
// $script:NetMacV2FallbackOuis in lab/netcfg.ps1.
static const u8 kNetFallbackOuis[8][3] = {
    {0x00, 0x1B, 0x21}, {0x00, 0xE0, 0x4C}, {0x00, 0x10, 0x18}, {0x3C, 0x52, 0x82},
    {0x50, 0xEB, 0x71}, {0xB4, 0x2E, 0x99}, {0xF4, 0x8E, 0x38}, {0x2C, 0xF0, 0x5D}
};

static int hex_nibble(char c) {
    if (c >= '0' && c <= '9') return (int)(c - '0');
    if (c >= 'a' && c <= 'f') return (int)(c - 'a' + 10);
    if (c >= 'A' && c <= 'F') return (int)(c - 'A' + 10);
    return -1;
}

static char hex_lower_digit(u32 v) { return (char)(v < 10 ? ('0' + v) : ('a' + (v - 10))); }

static u32 append_str(char *dst, u32 p, const char *s) {
    while (*s) dst[p++] = *s++;
    return p;
}

static u32 append_dec(char *dst, u32 p, u32 v) {
    char t[10];
    u32 n = 0;
    if (v == 0) { dst[p++] = '0'; return p; }
    while (v) { t[n++] = (char)('0' + (v % 10)); v /= 10; }
    while (n > 0) dst[p++] = t[--n];
    return p;
}

// Mirrors Test-GlobalUnicastMac12: reject all-zero/all-FF, OUI 000000/ffffff,
// and multicast/LAA (first octet bits 0x03 non-zero).
static int net_mac_is_global_unicast(const u8 b[6]) {
    if ((b[0] | b[1] | b[2] | b[3] | b[4] | b[5]) == 0) return 0;
    if ((b[0] & b[1] & b[2] & b[3] & b[4] & b[5]) == 0xFF) return 0;
    if (b[0] == 0 && b[1] == 0 && b[2] == 0) return 0;
    if (b[0] == 0xFF && b[1] == 0xFF && b[2] == 0xFF) return 0;
    return (b[0] & 0x03) == 0;
}

// One SHA-256 domain for the netcfg v2 global or fallback path. Key is the
// lowercased 12-hex original (or "invalid:"+lower for non-hex fallback).
static void net_mac_hash(const char *seed, const char *key, u32 attempt, int fallback, u8 h[32]) {
    char msg[160];
    u32 p = 0;
    p = append_str(msg, p, fallback ? "hwidlab/net/v2/fallback/" : "hwidlab/net/v2/");
    p = append_str(msg, p, seed);
    msg[p++] = ':';
    p = append_str(msg, p, key);
    if (attempt > 0) { msg[p++] = ':'; p = append_dec(msg, p, attempt); }
    sha256((const u8 *)msg, p, h);
}

// Canonical netcfg v2 Ethernet/global MAC derivation from a 12-hex original.
// Exact mirror of Get-DerivedMac in lab/netcfg.ps1 with -Wireless not set:
// valid global-unicast originals keep their OUI and tail = SHA-256(domain)
// [0:3] with :attempt retry; invalid/LAA/multicast originals use the curated
// fallback list. On 32 fallback collisions the last byte's low bit is flipped.
static void derive_net_mac_v2(const char *seed, const char *orig12, u8 out[6]) {
    char norm[13];
    u8 ob[6];
    int is_hex = (s_len(orig12) == 12);
    mem_zero(ob, 6);
    for (u32 i = 0; i < 12; ++i) {
        int v = is_hex ? hex_nibble(orig12[i]) : -1;
        if (v < 0) {
            is_hex = 0;
            char c = orig12[i];
            if (c >= 'A' && c <= 'Z') c = (char)(c - 'A' + 'a');
            norm[i] = c;
        } else {
            norm[i] = hex_lower_digit((u32)v);
            if ((i & 1) == 0) ob[i / 2] = (u8)(v << 4);
            else ob[i / 2] = (u8)(ob[i / 2] | (u8)v);
        }
    }
    norm[12] = 0;
    u8 h[32];
    if (is_hex && net_mac_is_global_unicast(ob)) {
        for (u32 attempt = 0; attempt < 32; ++attempt) {
            net_mac_hash(seed, norm, attempt, 0, h);
            u8 cand[6];
            mem_copy(cand, ob, 3);
            mem_copy(cand + 3, h, 3);
            if (mem_cmp(h, ob + 3, 3) != 0 && mem_cmp(cand, ob, 6) != 0) {
                mem_copy(out, cand, 6);
                return;
            }
        }
    }
    char key[24];
    u32 kp = 0;
    if (!is_hex) kp = append_str(key, kp, "invalid:");
    mem_copy(key + kp, norm, 12);
    key[kp + 12] = 0;
    u8 last[6];
    mem_zero(last, 6);
    for (u32 attempt = 0; attempt < 32; ++attempt) {
        net_mac_hash(seed, key, attempt, 1, h);
        u8 cand[6];
        u32 idx = (u32)h[0] % 8;
        mem_copy(cand, kNetFallbackOuis[idx], 3);
        mem_copy(cand + 3, h + 1, 3);
        mem_copy(last, cand, 6);
        if (!is_hex || mem_cmp(cand, ob, 6) != 0) {
            mem_copy(out, cand, 6);
            return;
        }
    }
    if (is_hex && mem_cmp(last, ob, 6) == 0) last[5] ^= 1;
    mem_copy(out, last, 6);
}

// SMBIOS UUID raw layout (bytes_le): the standard UUID value b[0..15] is stored
// as b3 b2 b1 b0 b5 b4 b7 b6 b8..b15. Version/variant bits are set on the value.
// First 10 standard bytes stay the existing system-uuid hash; last 6 bytes are
// the netcfg v2 MAC derived from the original raw bytes 10..15 (the bytes that
// display as the UUID's last 6 bytes / 12 hex chars).
static void derive_uuid_le(const char *seed, const char *domain,
                           const u8 orig_raw[16], u8 raw[16]) {
    u8 h[32];
    derive_hash(seed, domain, h);
    h[6] = (u8)((h[6] & 0x0F) | 0x40);
    h[8] = (u8)((h[8] & 0x3F) | 0x80);
    char orig12[13];
    for (u32 i = 0; i < 6; ++i) {
        u8 b = orig_raw[10 + i];
        orig12[i * 2] = hex_lower_digit((u32)(b >> 4));
        orig12[i * 2 + 1] = hex_lower_digit((u32)(b & 0x0F));
    }
    orig12[12] = 0;
    u8 mac[6];
    derive_net_mac_v2(seed, orig12, mac);
    mem_copy(h + 10, mac, 6);
    raw[0] = h[3]; raw[1] = h[2]; raw[2] = h[1]; raw[3] = h[0];
    raw[4] = h[5]; raw[5] = h[4];
    raw[6] = h[7]; raw[7] = h[6];
    for (int i = 8; i < 16; ++i) raw[i] = h[i];
}

static int s_eq_ci(const char *a, const char *b) {
    while (*a && *b) {
        char x = *a++, y = *b++;
        if (x >= 'A' && x <= 'Z') x = (char)(x - 'A' + 'a');
        if (y >= 'A' && y <= 'Z') y = (char)(y - 'A' + 'a');
        if (x != y) return 0;
    }
    return *a == 0 && *b == 0;
}

static int is_placeholder(const char *s) {
    static const char *const kPh[] = {
        "", "None", "N/A", "Not Specified", "Not Available", "Unknown", "Default",
        "Default string", "To Be Filled By O.E.M.", "To be filled by O.E.M.",
        "System Serial Number", "System SKU Number", "System Family",
        "System Product Name", "Base Board Serial Number", "Baseboard Serial Number",
        "Baseboard Asset Tag", "Base Board Asset Tag",
        "Chassis Serial Number", "Chassis Serial", "Chassis Asset Tag",
        "System Asset Tag", "Asset Tag", "Asset Tag Number", "Asset-1234567890",
        "No Asset Tag", "OEM Asset Tag", "Not Applicable", "Not Present",
        "Not Known", "Serial Number", "Part Number",        "0123456789", "123456789", "00000000", "XXXXXXXX", "OEM", "O.E.M.",
        "Notebook", "x.x", "0"
    };
    for (u32 i = 0; i < sizeof(kPh) / sizeof(kPh[0]); ++i) {
        if (s_eq_ci(s, kPh[i])) return 1;
    }
    return 0;
}

static void derive_pattern_from_hash(const u8 seed_hash[32], const char *orig, char *out) {
    u8 h[32], tmp[32];
    u32 n = s_len(orig), idx = 0;
    mem_copy(h, seed_hash, 32);
    for (u32 i = 0; i < n; ++i) {
        char c = orig[i];
        if (c >= '0' && c <= '9') {
            if (idx >= 32) { mem_copy(tmp, h, 32); sha256(tmp, 32, h); idx = 0; }
            out[i] = (char)('0' + (h[idx++] % 10));
        } else if (c >= 'A' && c <= 'Z') {
            if (idx >= 32) { mem_copy(tmp, h, 32); sha256(tmp, 32, h); idx = 0; }
            out[i] = (char)('A' + (h[idx++] % 26));
        } else if (c >= 'a' && c <= 'z') {
            if (idx >= 32) { mem_copy(tmp, h, 32); sha256(tmp, 32, h); idx = 0; }
            out[i] = (char)('a' + (h[idx++] % 26));
        } else {
            out[i] = c;
        }
    }
    out[n] = 0;
}

// Format-preserving derivation: same length and character classes as orig.
static void derive_pattern(const char *seed, const char *domain, const char *orig, char *out) {
    u8 h[32];
    derive_hash(seed, domain, h);
    derive_pattern_from_hash(h, orig, out);
}

static void derive_pattern_acpi(const char *seed, const char *domain, const char *orig, char *out) {
    u8 h[32];
    derive_hash_acpi(seed, domain, h);
    derive_pattern_from_hash(h, orig, out);
}

// Serial relation coherence: SMBIOS Type 0 (BIOS Information) has no serial
// field; Windows reports Win32_BIOS.SerialNumber and CSProduct.
// IdentifyingNumber from the single Type 1 System Serial Number (0x07). Keep
// one shared derivation (domain "system-serial", original string input) for
// that field so equal originals derive equal values and differing originals
// are derived independently rather than collapsed to one constant. Same-shape
// pattern collisions are a pre-existing property of the shared pattern domain
// (kept for CfgCtl parity); the Type 0/1 views share this one field, so the
// original-equality relation always holds.
static void derive_system_serial(const char *seed, const char *orig, char *out) {
    derive_pattern(seed, "system-serial", orig, out);
}

static int is_date_sep(char c) { return c == '/' || c == '-'; }
static int is_date_digits(const char *s, u32 n) {
    for (u32 i = 0; i < n; ++i) {
        if (s[i] < '0' || s[i] > '9') return 0;
    }
    return 1;
}
static void put2(char *p, u32 v) {
    p[0] = (char)('0' + (v / 10) % 10);
    p[1] = (char)('0' + v % 10);
}
static void put4(char *p, u32 v) {
    p[0] = (char)('0' + (v / 1000) % 10);
    p[1] = (char)('0' + (v / 100) % 10);
    p[2] = (char)('0' + (v / 10) % 10);
    p[3] = (char)('0' + v % 10);
}

// Release-date derivation: preserve the detected date shape (MM/DD/YYYY,
// YYYY-MM-DD, MM/DD/YY) and emit a valid calendar date. Other strings keep the
// generic format-preserving pattern derivation.
static void derive_date(const char *seed, const char *domain, const char *orig, char *out) {
    u32 n = s_len(orig);
    u8 h[32];
    derive_hash(seed, domain, h);
    if (n == 10 && is_date_sep(orig[2]) && is_date_sep(orig[5]) &&
        is_date_digits(orig, 2) && is_date_digits(orig + 3, 2) &&
        is_date_digits(orig + 6, 4)) {
        u32 m = 1 + (u32)h[0] % 12;
        u32 d = 1 + (u32)h[1] % 28;
        u32 y = 2000 + (u32)h[2] % 100;
        put2(out, m);
        out[2] = orig[2];
        put2(out + 3, d);
        out[5] = orig[5];
        put4(out + 6, y);
        out[10] = 0;
        return;
    }
    if (n == 10 && is_date_sep(orig[4]) && is_date_sep(orig[7]) &&
        is_date_digits(orig, 4) && is_date_digits(orig + 5, 2) &&
        is_date_digits(orig + 8, 2)) {
        u32 y = 2000 + (u32)h[0] % 100;
        u32 m = 1 + (u32)h[1] % 12;
        u32 d = 1 + (u32)h[2] % 28;
        put4(out, y);
        out[4] = orig[4];
        put2(out + 5, m);
        out[7] = orig[7];
        put2(out + 8, d);
        out[10] = 0;
        return;
    }
    if (n == 8 && is_date_sep(orig[2]) && is_date_sep(orig[5]) &&
        is_date_digits(orig, 2) && is_date_digits(orig + 3, 2) &&
        is_date_digits(orig + 6, 2)) {
        u32 m = 1 + (u32)h[0] % 12;
        u32 d = 1 + (u32)h[1] % 28;
        u32 y = (u32)h[2] % 100;
        put2(out, m);
        out[2] = orig[2];
        put2(out + 3, d);
        out[5] = orig[5];
        put2(out + 6, y);
        out[8] = 0;
        return;
    }
    derive_pattern(seed, domain, orig, out);
}

// Family strings like "103C_5335KV HP OMEN": derive only tokens that contain a
// digit / '_' / '-'; keep plain words (brand / product-line names) unchanged.
static void derive_family(const char *seed, const char *domain, const char *orig, char *out) {
    u32 n = s_len(orig), p = 0, i = 0;
    int changed = 0;
    while (i < n) {
        u32 st = i;
        while (i < n && orig[i] != ' ') ++i;
        u32 wl = i - st;
        int code = 0;
        for (u32 k = 0; k < wl; ++k) {
            char c = orig[st + k];
            if ((c >= '0' && c <= '9') || c == '_' || c == '-') code = 1;
        }
        if (code && wl > 0) {
            char word[128], dw[128];
            u32 cw = wl > sizeof(word) - 1 ? sizeof(word) - 1 : wl;
            for (u32 k = 0; k < cw; ++k) word[k] = orig[st + k];
            word[cw] = 0;
            derive_pattern(seed, domain, word, dw);
            for (u32 k = 0; k < cw; ++k) out[p++] = dw[k];
            changed = 1;
        } else {
            for (u32 k = 0; k < wl; ++k) out[p++] = orig[st + k];
        }
        if (i < n && orig[i] == ' ') out[p++] = ' ';
        if (i < n) ++i;
    }
    out[p] = 0;
    if (!changed) derive_pattern(seed, domain, orig, out);
}

// ---------------------------------------------------------------------------
// CPU identity profiles (V5.0.1 CPU/SPD layer)
// Mirrors CfgCtl.cpp SelectCpuProfile and OemCfgFilter.c. Selection:
//   SHA-256("hwidlab/cpu-profile/v2/" + seed + ":" + vendor_class)[0] % count
// where vendor_class is virtual|amd|intel|arm|generic from the original
// Type 4 Processor Version (falling back to Manufacturer). Original clock
// suffix (" @ x.xxGHz") is preserved; if the selected brand+suffix equals the
// original, advance to the next profile in the same class.
// ---------------------------------------------------------------------------
typedef struct {
    const char *brand;
    const char *vendor;
    const char *manufacturer;
    u8 family;
    u8 model;
    u8 stepping;
    u32 signature;
    u32 feature_edx;
    u8 family_enum;
    u16 family2_enum;
    u16 cores;
    u16 threads;
    u16 base_mhz;
    u16 max_mhz;
    u32 microcode;
    u32 l1_kb;
    u32 l2_kb;
    u32 l3_kb;
} CPU_PROFILE;

static const CPU_PROFILE kCpuIntelProfiles[] = {
    {"Intel(R) Core(TM) i7-1165G7", "GenuineIntel", "Intel(R) Corporation",
     6, 140, 1, 0x000806C1u, 0xBFEBFBFFu, 0xC6, 0x0302u, 4, 8, 2800, 4700,
     0x000000B4u, 320, 5120, 12288},
    {"Intel(R) Core(TM) i5-12400", "GenuineIntel", "Intel(R) Corporation",
     6, 151, 2, 0x00090672u, 0xBFEBFBFFu, 0xCD, 0x0301u, 6, 12, 2500, 4400,
     0x00000032u, 480, 7680, 18432},
    {"Intel(R) Core(TM) i9-13900K", "GenuineIntel", "Intel(R) Corporation",
     6, 183, 1, 0x000B0671u, 0xBFEBFBFFu, 0xCF, 0x0303u, 24, 32, 3000, 5800,
     0x00000113u, 1920, 32768, 36864},
    {"Intel(R) Xeon(R) Silver 4314 CPU", "GenuineIntel", "Intel(R) Corporation",
     6, 106, 4, 0x000606A4u, 0xBFEBFBFFu, 0xB3, 0x0000u, 16, 32, 2400, 3400,
     0x0D000375u, 1280, 20480, 24576}
};
static const CPU_PROFILE kCpuAmdProfiles[] = {
    {"AMD Ryzen 5 5600X 6-Core Processor", "AuthenticAMD", "Advanced Micro Devices, Inc.",
     25, 33, 0, 0x00A20F10u, 0x178BFBFFu, 0x6B, 0x0000u, 6, 12, 3700, 4600,
     0x0A201025u, 384, 3072, 32768},
    {"AMD Ryzen 7 5800X 8-Core Processor", "AuthenticAMD", "Advanced Micro Devices, Inc.",
     25, 33, 0, 0x00A20F10u, 0x178BFBFFu, 0x6B, 0x0000u, 8, 16, 3800, 4700,
     0x0A201025u, 512, 4096, 32768},
    {"AMD Ryzen 9 7945HX with Radeon Graphics", "AuthenticAMD", "Advanced Micro Devices, Inc.",
     25, 97, 1, 0x00A60F11u, 0x178BFBFFu, 0x6B, 0x0000u, 16, 32, 2500, 5400,
     0x0A201025u, 1024, 16384, 65536},
    {"AMD EPYC 7543 32-Core Processor", "AuthenticAMD", "Advanced Micro Devices, Inc.",
     25, 1, 1, 0x00A00F11u, 0x178BFBFFu, 0x6B, 0x0000u, 32, 64, 2800, 3700,
     0x0A201025u, 2048, 16384, 262144}
};
static const CPU_PROFILE kCpuArmProfiles[] = {
    {"Snapdragon(R) X Elite - X1E78100 - Qualcomm(R) Oryon(TM) CPU", "Qualcomm",
     "Qualcomm Technologies, Inc.", 0xFE, 0, 0, 0x00000000u, 0x00000000u,
     0xFE, 0x0101u, 12, 12, 3400, 4200, 0x00000000u, 0, 12288, 0},
    {"Snapdragon(R) 8cx Gen 3 Compute Platform", "Qualcomm",
     "Qualcomm Technologies, Inc.", 0xFE, 0, 0, 0x00000000u, 0x00000000u,
     0xFE, 0x0101u, 8, 8, 2400, 3000, 0x00000000u, 512, 2048, 0},
    {"Neoverse-N1", "ARM", "Arm Limited", 0xFE, 0, 0, 0x00000000u, 0x00000000u,
     0xFE, 0x0101u, 16, 16, 2000, 2600, 0x00000000u, 1024, 8192, 32768}
};
static const CPU_PROFILE kCpuVirtualProfiles[] = {
    {"Intel(R) Xeon(R) Platinum 8375C CPU", "GenuineIntel", "Intel(R) Corporation",
     6, 106, 6, 0x000606A6u, 0xBFEBFBFFu, 0xB3, 0x0000u, 32, 64, 2900, 3500,
     0x0D000375u, 2560, 40960, 55296},
    {"AMD EPYC 7R13 Processor", "AuthenticAMD", "Advanced Micro Devices, Inc.",
     25, 1, 1, 0x00A00F11u, 0x178BFBFFu, 0x6B, 0x0000u, 48, 96, 2650, 3725,
     0x0A201025u, 3072, 24576, 196608},
    {"Intel(R) Xeon(R) Gold 6248R CPU", "GenuineIntel", "Intel(R) Corporation",
     6, 85, 7, 0x00050657u, 0xBFEBFBFFu, 0xB3, 0x0000u, 24, 48, 3000, 4000,
     0x05003604u, 1536, 24576, 36864}
};
static const CPU_PROFILE kCpuGenericProfiles[] = {
    {"Intel(R) Core(TM) i5-10400 CPU", "GenuineIntel", "Intel(R) Corporation",
     6, 165, 5, 0x000A0655u, 0xBFEBFBFFu, 0xCD, 0x0301u, 6, 12, 2900, 4300,
     0x000000ECu, 384, 1536, 12288},
    {"AMD Ryzen 5 3600 6-Core Processor", "AuthenticAMD", "Advanced Micro Devices, Inc.",
     25, 113, 0, 0x00A70F10u, 0x178BFBFFu, 0x6B, 0x0000u, 6, 12, 3600, 4200,
     0x08701021u, 384, 3072, 32768}
};

static int cpu_text_has(const char *a, const char *b, const char *needle) {
    for (int which = 0; which < 2; ++which) {
        const char *s = which == 0 ? a : b;
        u32 nl = s_len(needle);
        if (!s || nl == 0) continue;
        for (u32 i = 0; s[i]; ++i) {
            u32 k = 0;
            for (; k < nl && s[i + k]; ++k) {
                char x = s[i + k], y = needle[k];
                if (x >= 'A' && x <= 'Z') x = (char)(x - 'A' + 'a');
                if (y >= 'A' && y <= 'Z') y = (char)(y - 'A' + 'a');
                if (x != y) break;
            }
            if (k == nl) return 1;
        }
    }
    return 0;
}

static const char *cpu_class_from_text(const char *version, const char *manufacturer) {
    if (cpu_text_has(version, manufacturer, "qemu") ||
        cpu_text_has(version, manufacturer, "virtual") ||
        cpu_text_has(version, manufacturer, "kvm") ||
        cpu_text_has(version, manufacturer, "vmware") ||
        cpu_text_has(version, manufacturer, "hyper-v")) return "virtual";
    if (cpu_text_has(version, manufacturer, "amd") ||
        cpu_text_has(version, manufacturer, "ryzen") ||
        cpu_text_has(version, manufacturer, "epyc") ||
        cpu_text_has(version, manufacturer, "athlon") ||
        cpu_text_has(version, manufacturer, "sempron") ||
        cpu_text_has(version, manufacturer, "authenticamd") ||
        cpu_text_has(version, manufacturer, "fx-")) return "amd";
    if (cpu_text_has(version, manufacturer, "intel") ||
        cpu_text_has(version, manufacturer, "xeon") ||
        cpu_text_has(version, manufacturer, "pentium") ||
        cpu_text_has(version, manufacturer, "celeron") ||
        cpu_text_has(version, manufacturer, "genuineintel")) return "intel";
    if (cpu_text_has(version, manufacturer, "arm") ||
        cpu_text_has(version, manufacturer, "qualcomm") ||
        cpu_text_has(version, manufacturer, "snapdragon") ||
        cpu_text_has(version, manufacturer, "oryon") ||
        cpu_text_has(version, manufacturer, "cortex") ||
        cpu_text_has(version, manufacturer, "neoverse") ||
        cpu_text_has(version, manufacturer, "apple") ||
        cpu_text_has(version, manufacturer, "mediatek")) return "arm";
    return "generic";
}

static void cpu_profiles_for_class(const char *cls, const CPU_PROFILE **items, u32 *count) {
    if (s_eq(cls, "virtual")) {
        *items = kCpuVirtualProfiles;
        *count = (u32)(sizeof(kCpuVirtualProfiles) / sizeof(kCpuVirtualProfiles[0]));
    } else if (s_eq(cls, "amd")) {
        *items = kCpuAmdProfiles;
        *count = (u32)(sizeof(kCpuAmdProfiles) / sizeof(kCpuAmdProfiles[0]));
    } else if (s_eq(cls, "intel")) {
        *items = kCpuIntelProfiles;
        *count = (u32)(sizeof(kCpuIntelProfiles) / sizeof(kCpuIntelProfiles[0]));
    } else if (s_eq(cls, "arm")) {
        *items = kCpuArmProfiles;
        *count = (u32)(sizeof(kCpuArmProfiles) / sizeof(kCpuArmProfiles[0]));
    } else {
        *items = kCpuGenericProfiles;
        *count = (u32)(sizeof(kCpuGenericProfiles) / sizeof(kCpuGenericProfiles[0]));
    }
}

static const char *cpu_clock_suffix(const char *orig) {
    const char *last = 0;
    if (!orig) return "";
    u32 n = s_len(orig);
    for (u32 i = 0; i + 2 < n; ++i) {
        if (orig[i] == ' ' && orig[i + 1] == '@' && orig[i + 2] == ' ') last = orig + i;
    }
    return last ? last : "";
}

static const CPU_PROFILE *select_cpu_profile(const char *seed, const char *version,
                                             const char *manufacturer) {
    const char *cls = cpu_class_from_text(version, manufacturer);
    const CPU_PROFILE *items = 0;
    u32 count = 0, pos = 0;
    char msg[256];
    u8 h[32];
    char orig[96];
    u32 olen = 0;
    cpu_profiles_for_class(cls, &items, &count);
    if (!items || count == 0) return 0;
    pos = append_str(msg, pos, "hwidlab/cpu-profile/v2/");
    pos = append_str(msg, pos, seed ? seed : "");
    msg[pos++] = ':';
    pos = append_str(msg, pos, cls);
    sha256((const u8 *)msg, pos, h);
    if (version) {
        while (version[olen] && olen + 1 < sizeof(orig)) { orig[olen] = version[olen]; ++olen; }
        while (olen > 0 && (orig[olen - 1] == ' ' || orig[olen - 1] == '\t')) --olen;
        orig[olen] = 0;
    } else {
        orig[0] = 0;
    }
    const char *suffix = cpu_clock_suffix(orig);
    u32 start = (u32)h[0] % count;
    for (u32 attempt = 0; attempt < count; ++attempt) {
        const CPU_PROFILE *cand = &items[(start + attempt) % count];
        char full[160];
        u32 fp = 0;
        fp = append_str(full, fp, cand->brand);
        fp = append_str(full, fp, suffix);
        full[fp] = 0;
        if (!s_eq(full, orig)) return cand;
    }
    return &items[start];
}

static void derive_cpu_brand(const char *seed, const char *version, const char *manufacturer,
                             char *out, u32 cap) {
    const CPU_PROFILE *prof = select_cpu_profile(seed, version, manufacturer);
    u32 p = 0;
    if (cap == 0) return;
    out[0] = 0;
    if (!prof || !version || !version[0]) return;
    const char *suffix = cpu_clock_suffix(version);
    p = append_str(out, p, prof->brand);
    p = append_str(out, p, suffix);
    if (p >= cap) p = cap - 1;
    out[p] = 0;
}

static u16 cache_size_word(u32 kb) {
    if (kb >= 32768u || kb > 0x7FFFu) return (u16)(0x8000u | ((kb / 64u) & 0x7FFFu));
    return (u16)kb;
}

static u32 cache_size_dword(u32 kb) {
    if (kb >= 32768u) return 0x80000000u | (kb / 64u);
    return kb;
}

static void make_domain(char *out, const char *base, u32 index) {
    // base + ":" + decimal(index)
    u32 p = 0;
    while (*base) out[p++] = *base++;
    out[p++] = ':';
    char t[12];
    int n = 0;
    if (index == 0) t[n++] = '0';
    while (index) { t[n++] = (char)('0' + (int)(index % 10)); index /= 10; }
    while (n > 0) out[p++] = t[--n];
    out[p] = 0;
}

// Multi-instance types keep the legacy unindexed domain for occurrence 0 so
// single-structure outputs stay unchanged; later occurrences get base:<n>.
static void make_domain_occ(char *out, const char *base, u32 index) {
    if (index == 0) { s_copy(out, 64, base); return; }
    make_domain(out, base, index);
}

static u8 g_acpi = 1;
static u8 g_acpi_msdm = 1;
static u8 g_acpi_pnp = 1;
static u8 g_nvram = 1;
static u32 g_cfg_len;
static u8 g_orig_uuid_valid, g_derived_uuid_valid;
static u8 g_orig_uuid_raw[16];
static u8 g_derived_uuid_raw[16];
static u8 g_orig_nvram_valid, g_orig_nvram_absent;
static u8 g_orig_nvram_raw[16];
static u8 g_orig_nvram_layout; // 0=unknown, 1=raw LE (EFI_GUID), 2=standard byte order

// SMBIOS Type 1 UUID raw (little-endian first 3 fields) <-> standard UUID bytes
// (big-endian first 3 fields, as used by canonical text and some firmware
// SystemUUID variables).
static void uuid_le_to_std_bytes(const u8 le[16], u8 std[16]) {
    std[0] = le[3]; std[1] = le[2]; std[2] = le[1]; std[3] = le[0];
    std[4] = le[5]; std[5] = le[4];
    std[6] = le[7]; std[7] = le[6];
    for (int i = 8; i < 16; ++i) std[i] = le[i];
}
// Choose the SystemUUID NVRAM byte layout based on how the original firmware
// variable matched the original SMBIOS Type 1 UUID; default is EFI_GUID/raw LE
// (SMBIOS raw layout), matching common firmware. Returns layout tag 1=raw,
// 2=standard.
static int uuid_prepare_nvram(const u8 *old_smbios, const u8 *old_nvram, u32 old_nvram_len,
                              const u8 *new_smbios, int layout, u8 out[16]) {
    int use_std = 0;
    if (layout == 2) {
        use_std = 1;
    } else if (layout != 1 && old_smbios && old_nvram && old_nvram_len == 16) {
        if (mem_cmp(old_nvram, old_smbios, 16) == 0) {
            use_std = 0;
        } else {
            u8 std_old[16];
            uuid_le_to_std_bytes(old_smbios, std_old);
            if (mem_cmp(old_nvram, std_old, 16) == 0) use_std = 1;
        }
    }
    if (use_std) {
        uuid_le_to_std_bytes(new_smbios, out);
        return 2;
    }
    mem_copy(out, new_smbios, 16);
    return 1;
}
static int hex16_parse(const char *s, u32 n, u8 out[16]) {
    if (n != 32) return 0;
    for (u32 i = 0; i < 16; ++i) {
        int hi = hex_nibble(s[i * 2]), lo = hex_nibble(s[i * 2 + 1]);
        if (hi < 0 || lo < 0) return 0;
        out[i] = (u8)((hi << 4) | lo);
    }
    return 1;
}

// ---------------------------------------------------------------------------
// ACPI firmware table rewrite (RSDP / XSDT / RSDT / DSDT / SSDT / OEM tables,
// MSDM product key, SLIC header identity, OEM ACPI PnP IDs in AML strings).
//
// The rewrite is strictly copy-on-write: original firmware tables are never
// modified. Everything is built inside a caller-provided low-4GB workspace;
// the caller installs the new RSDP via InstallConfigurationTable only after
// acpi_patch_build() returns 0 and its internal consististency verification
// passes. Any validation failure leaves the original ACPI namespace intact.
// ---------------------------------------------------------------------------
#define ACPI_MAX_TABLES 96
#define ACPI_MAX_TABLE_LEN (4u * 1024u * 1024u)
#define ACPI_MAX_TOTAL_LEN (12u * 1024u * 1024u)
#define ACPI_HEADER_LEN 36u

#define ACPI_ROLE_XSDT 0
#define ACPI_ROLE_RSDT 1
#define ACPI_ROLE_TABLE 2
#define ACPI_ROLE_DSDT 3

typedef struct {
    u32 len;
    u8 rev;
    u8 have_xsdt;
    u8 have_rsdt;
    u64 rsdt_addr;
    u64 xsdt_addr;
} ACPI_RSDP_INFO;

typedef struct {
    u8 sig[4];
    u64 orig_addr;
    u32 len;
    u32 new_off;
    u64 new_addr;
    u8 role;
    u8 occ;
    u8 header_patched;
    u8 msdm_patched;
    u8 slic_patched;
    u8 aml_pnp;
} ACPI_TABLE_ENTRY;

typedef struct {
    u32 required_size;
    u32 rsdp_len;
    u8 rsdp_rev;
    u8 xsdt_present;
    u8 rsdt_present;
    u8 dsdt_present;
    u8 validation_ok;
    u8 pad0;
    u32 ntables;
    u64 rsdp_new_addr;
    u64 xsdt_new_addr;
    u64 rsdt_new_addr;
    u32 identity_patched;
    u32 msdm_patched;
    u32 slic_tables;
    u32 aml_pnp_patched;
    ACPI_TABLE_ENTRY tables[ACPI_MAX_TABLES];
} ACPI_PATCH_RESULT;

static void acpi_domain(char *out, const char *sig, u32 occ, const char *field) {
    u32 p = 0;
    p = append_str(out, p, "table:");
    p = append_str(out, p, sig);
    out[p++] = ':';
    p = append_dec(out, p, occ);
    out[p++] = ':';
    p = append_str(out, p, field);
    out[p] = 0;
}

static int acpi_field_set(const u8 *b, u32 n) {
    for (u32 i = 0; i < n; ++i) {
        if (b[i] != 0 && b[i] != ' ') return 1;
    }
    return 0;
}

static int acpi_field_no_nul(const u8 *b, u32 n) {
    for (u32 i = 0; i < n; ++i) if (b[i] == 0) return 0;
    return 1;
}

static int acpi_header_identity_patch(const char *seed, u8 *t, u32 len,
                                      const char *sig, u32 occ, u32 *fields_changed) {
    u32 changed = 0;
    if (len < 24) return 0;
    // OEMID (6 bytes at 0x0A) and OEM Table ID (8 bytes at 0x10).
    static const struct { u32 off; u32 n; const char *field; } kFields[2] = {
        { 10, 6, "oemid" }, { 16, 8, "tableid" }
    };
    for (u32 k = 0; k < 2; ++k) {
        u32 off = kFields[k].off, n = kFields[k].n;
        if (off + n > len) continue;
        if (!acpi_field_set(t + off, n) || !acpi_field_no_nul(t + off, n)) continue;
        char orig[12], val[12], dom[64];
        mem_copy(orig, t + off, n);
        orig[n] = 0;
        acpi_domain(dom, sig, occ, kFields[k].field);
        derive_pattern_acpi(seed, dom, orig, val);
        if (mem_cmp(val, orig, n) != 0) {
            mem_copy(t + off, val, n);
            changed++;
        }
    }
    if (fields_changed) *fields_changed += changed;
    return (int)changed;
}

// Microsoft product key alphabet (24 symbols, digits 2-9 subset and the
// standard non-ambiguous letters). Derivation preserves 5x5 hyphen layout and
// digit/letter class; a generated key has the standard OA3 shape but is not a
// real licensed key.
static const char kPkDigits[] = "2346789";
static const char kPkLetters[] = "BCDFGHJKMPQRTVWXY";

static int acpi_msdm_key_valid(const u8 *k, u32 n) {
    if (n != 29) return 0;
    for (u32 i = 0; i < n; ++i) {
        if (i == 5 || i == 11 || i == 17 || i == 23) {
            if (k[i] != '-') return 0;
        } else {
            u8 c = k[i];
            if (!((c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z'))) return 0;
        }
    }
    return 1;
}

static void acpi_msdm_key_derive(const char *seed, const u8 *orig, u8 out[29], u32 attempt) {
    char dom[48];
    u32 p = 0;
    p = append_str(dom, p, "msdm-key");
    if (attempt) { dom[p++] = ':'; p = append_dec(dom, p, attempt); }
    dom[p] = 0;
    u8 h[32];
    derive_hash_acpi(seed, dom, h);
    u32 idx = 0;
    for (u32 i = 0; i < 29; ++i) {
        if (i == 5 || i == 11 || i == 17 || i == 23) { out[i] = '-'; continue; }
        if (idx >= 32) {
            u8 tmp[32];
            mem_copy(tmp, h, 32);
            sha256(tmp, 32, h);
            idx = 0;
        }
        u8 v = h[idx++];
        if (orig[i] >= '0' && orig[i] <= '9') out[i] = (u8)kPkDigits[v % 7u];
        else out[i] = (u8)kPkLetters[v % 17u];
    }
}

static int acpi_msdm_patch(const char *seed, u8 *t, u32 len) {
    // MSDM payload: version=1 (0x24), reserved=0 (0x28), data_type=1 (0x2C),
    // data_reserved=0 (0x30), data_length=29 (0x34), key at 0x38.
    if (len < 85) return 0;
    if (rd32(t + 36) != 1u || rd32(t + 40) != 0u || rd32(t + 44) != 1u ||
        rd32(t + 48) != 0u || rd32(t + 52) != 29u) return 0;
    const u8 *key = t + 56;
    if (!acpi_msdm_key_valid(key, 29)) return 0;
    u8 derived[29];
    for (u32 attempt = 0; attempt < 8; ++attempt) {
        acpi_msdm_key_derive(seed, key, derived, attempt);
        if (mem_cmp(derived, key, 29) != 0) break;
    }
    if (mem_cmp(derived, key, 29) == 0) return 0;
    mem_copy(t + 56, derived, 29);
    return 1;
}

static int acpi_sig_eq(const u8 *p, const char *s) {
    return mem_cmp(p, s, 4) == 0;
}

static int acpi_sig_printable(const u8 *p) {
    for (u32 i = 0; i < 4; ++i) if (p[i] < 0x20 || p[i] > 0x7E) return 0;
    return 1;
}

static int acpi_sum_ok(const u8 *t, u32 len) {
    u8 sum = 0;
    for (u32 i = 0; i < len; ++i) sum = (u8)(sum + t[i]);
    return sum == 0;
}

static void acpi_sum_fix(u8 *t, u32 len, u32 off) {
    if (off >= len) return;
    t[off] = 0;
    u8 sum = 0;
    for (u32 i = 0; i < len; ++i) sum = (u8)(sum + t[i]);
    t[off] = (u8)(0x100u - (u32)sum);
}

static int acpi_rsdp_parse(const u8 *p, u32 avail, ACPI_RSDP_INFO *o) {
    mem_zero(o, sizeof(*o));
    if (!p || avail < 20) return -1;
    if (mem_cmp(p, "RSD PTR ", 8) != 0) return -2;
    if (!acpi_sum_ok(p, 20)) return -3;
    u8 rev = p[15];
    u32 len = 20;
    u64 rsdt = (u64)rd32(p + 16);
    u64 xsdt = 0;
    if (rev >= 2) {
        if (avail < 36) return -4;
        u32 l = rd32(p + 20);
        if (l < 36 || l > 128 || l > avail) return -5;
        if (!acpi_sum_ok(p, l)) return -6;
        len = l;
        xsdt = rd64(p + 24);
    }
    if (rsdt == 0 && xsdt == 0) return -7;
    o->len = len;
    o->rev = rev;
    o->rsdt_addr = rsdt;
    o->xsdt_addr = xsdt;
    o->have_xsdt = xsdt ? 1 : 0;
    o->have_rsdt = rsdt ? 1 : 0;
    return 0;
}

static int acpi_table_header_len(const u64 addr, u32 *out_len) {
    if (addr == 0) return -1;
    const u8 *h = (const u8 *)ACPI_ADDR_TO_PTR(addr);
    if (!h) return -2;
    if (!acpi_sig_printable(h)) return -3;
    u32 len = rd32(h + 4);
    if (len < ACPI_HEADER_LEN || len > ACPI_MAX_TABLE_LEN) return -4;
    *out_len = len;
    return 0;
}

static int acpi_plan_find(const ACPI_PATCH_RESULT *plan, u64 addr) {
    for (u32 i = 0; i < plan->ntables; ++i) {
        if (plan->tables[i].orig_addr == addr) return (int)i;
    }
    return -1;
}

static int acpi_plan_add(ACPI_PATCH_RESULT *plan, u64 addr, u8 role) {
    int ex = acpi_plan_find(plan, addr);
    if (ex >= 0) return ex;
    if (plan->ntables >= ACPI_MAX_TABLES) return -10;
    u32 len = 0;
    int r = acpi_table_header_len(addr, &len);
    if (r != 0) return r;
    const u8 *t = (const u8 *)ACPI_ADDR_TO_PTR(addr);
    if (!t) return -2;
    if (!acpi_sum_ok(t, len)) return -11;
    ACPI_TABLE_ENTRY *e = &plan->tables[plan->ntables];
    mem_zero(e, sizeof(*e));
    mem_copy(e->sig, t, 4);
    e->orig_addr = addr;
    e->len = len;
    e->role = role;
    u32 occ = 0;
    for (u32 i = 0; i < plan->ntables; ++i) {
        if (mem_cmp(plan->tables[i].sig, e->sig, 4) == 0) occ++;
    }
    e->occ = (u8)(occ > 255 ? 255 : occ);
    plan->ntables++;
    return (int)(plan->ntables - 1);
}

static int acpi_plan_build(const u8 *rsdp, u32 rsdp_avail, ACPI_PATCH_RESULT *plan,
                           ACPI_RSDP_INFO *ri, u64 *out_xsdt, u64 *out_rsdt,
                           u32 *out_xsdt_len, u32 *out_rsdt_len) {
    mem_zero(plan, sizeof(*plan));
    int r = acpi_rsdp_parse(rsdp, rsdp_avail, ri);
    if (r != 0) return r;
    *out_xsdt = 0; *out_rsdt = 0;
    *out_xsdt_len = 0; *out_rsdt_len = 0;
    if (ri->have_xsdt) {
        u64 a = ri->xsdt_addr;
        u32 len = 0;
        r = acpi_table_header_len(a, &len);
        if (r != 0) return -20;
        const u8 *t = (const u8 *)ACPI_ADDR_TO_PTR(a);
        if (!acpi_sig_eq(t, "XSDT") || len < ACPI_HEADER_LEN || !acpi_sum_ok(t, len))
            return -21;
        if (((len - ACPI_HEADER_LEN) % 8) != 0) return -22;
        *out_xsdt = a;
        *out_xsdt_len = len;
    }
    if (ri->have_rsdt) {
        u64 a = ri->rsdt_addr;
        u32 len = 0;
        r = acpi_table_header_len(a, &len);
        if (r != 0) return -30;
        const u8 *t = (const u8 *)ACPI_ADDR_TO_PTR(a);
        if (!acpi_sig_eq(t, "RSDT") || len < ACPI_HEADER_LEN || !acpi_sum_ok(t, len))
            return -31;
        if (((len - ACPI_HEADER_LEN) % 4) != 0) return -32;
        *out_rsdt = a;
        *out_rsdt_len = len;
    }
    if (ri->have_xsdt) {
        const u8 *t = (const u8 *)ACPI_ADDR_TO_PTR(ri->xsdt_addr);
        u32 n = (*out_xsdt_len - ACPI_HEADER_LEN) / 8;
        if (n == 0) return -23;
        for (u32 i = 0; i < n; ++i) {
            u64 a = rd64(t + ACPI_HEADER_LEN + i * 8);
            int idx = acpi_plan_add(plan, a, ACPI_ROLE_TABLE);
            if (idx < 0) return idx;
        }
    }
    if (ri->have_rsdt) {
        const u8 *t = (const u8 *)ACPI_ADDR_TO_PTR(ri->rsdt_addr);
        u32 n = (*out_rsdt_len - ACPI_HEADER_LEN) / 4;
        if (n == 0) return -33;
        for (u32 i = 0; i < n; ++i) {
            u64 a = (u64)rd32(t + ACPI_HEADER_LEN + i * 4);
            int idx = acpi_plan_add(plan, a, ACPI_ROLE_TABLE);
            if (idx < 0) return idx;
        }
    }
    // FADT points at the DSDT outside the XSDT/RSDT entry list; copy/patch it
    // too and rewrite the FADT DSDT pointers to the new copy. FACS stays at the
    // original firmware address (we do not touch FACS bytes).
    for (u32 i = 0; i < plan->ntables; ++i) {
        ACPI_TABLE_ENTRY *e = &plan->tables[i];
        if (!acpi_sig_eq(e->sig, "FACP")) continue;
        const u8 *t = (const u8 *)ACPI_ADDR_TO_PTR(e->orig_addr);
        if (!t || e->len < 44) continue;
        u64 dsdt = 0;
        if (e->len >= 148) dsdt = rd64(t + 140);
        if (dsdt == 0) dsdt = (u64)rd32(t + 40);
        if (dsdt == 0) continue;
        int idx = acpi_plan_add(plan, dsdt, ACPI_ROLE_DSDT);
        if (idx < 0) return -40;
        if (!acpi_sig_eq(plan->tables[idx].sig, "DSDT")) return -41;
        plan->tables[idx].role = ACPI_ROLE_DSDT;
    }
    return 0;
}

// AML _HID/_CID direct string literals: patch vendor-specific OEM PNP IDs in
// place (same byte length -> no PkgLength changes). Standard PNP/ACPI/INT/ARM/
// MSFT/LNX/AMD/GOOG IDs and non-string EisaId/integer/package encodings are
// left untouched; no other AML bytecode is modified.
static int acpi_hid_is_standard(const char *s, u32 n) {
    if (n < 3) return 1;
    static const char *const kKeep[] = {
        "PNP", "ACPI", "INT", "ARM", "MSFT", "LNX", "AMD", "GOOG", "NVDA", "PRP", "THE"
    };
    for (u32 i = 0; i < sizeof(kKeep) / sizeof(kKeep[0]); ++i) {
        if (s[0] == kKeep[i][0] && s[1] == kKeep[i][1] && s[2] == kKeep[i][2]) return 1;
    }
    return 0;
}

static int acpi_hid_candidate(const char *s, u32 n) {
    if (n < 4 || n > 16) return 0;
    for (u32 i = 0; i < n; ++i) {
        char c = s[i];
        if (!((c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9'))) return 0;
    }
    return !acpi_hid_is_standard(s, n);
}

static u32 acpi_aml_pnp_patch(const char *seed, u8 *t, u32 len) {
    if (len <= ACPI_HEADER_LEN + 4) return 0;
    u32 hits = 0;
    for (u32 p = ACPI_HEADER_LEN; p + 5 < len; ++p) {
        int is_hid = mem_cmp(t + p, "_HID", 4) == 0 || mem_cmp(t + p, "_CID", 4) == 0;
        if (!is_hid) continue;
        u32 q = p + 4;
        if (q >= len || t[q] != 0x0D) continue;
        q++;
        u32 s = q;
        while (q < len && t[q] != 0) {
            if (t[q] < 0x20 || t[q] > 0x7E) break;
            q++;
        }
        if (q >= len || t[q] != 0) continue;
        u32 sl = q - s;
        if (sl < 4 || sl > 16) { p = p + 3; continue; }
        char orig[20];
        mem_copy(orig, t + s, sl);
        orig[sl] = 0;
        if (!acpi_hid_candidate(orig, sl)) { p = q; continue; }
        char dom[64], val[20];
        s_copy(dom, sizeof(dom), "acpi-pnp:");
        u32 dl = s_len(dom);
        if (dl + sl < sizeof(dom)) mem_copy(dom + dl, orig, sl + 1);
        int changed = 0;
        for (u32 attempt = 0; attempt < 8; ++attempt) {
            char d2[80];
            if (attempt == 0) s_copy(d2, sizeof(d2), dom);
            else {
                u32 k = 0;
                while (dom[k] && k + 12 < sizeof(d2)) { d2[k] = dom[k]; k++; }
                d2[k++] = ':';
                k = append_dec(d2, k, attempt);
                d2[k] = 0;
            }
            derive_pattern_acpi(seed, d2, orig, val);
            if (mem_cmp(val, orig, sl) != 0 && !acpi_hid_is_standard(val, sl)) {
                changed = 1;
                break;
            }
        }
        if (changed) {
            mem_copy(t + s, val, sl);
            hits++;
        }
        p = q;
    }
    return hits;
}

static int acpi_verify_built(const u8 *ws, const ACPI_PATCH_RESULT *res) {
    ACPI_RSDP_INFO ri;
    int r = acpi_rsdp_parse(ws, res->rsdp_len, &ri);
    if (r != 0) return -1;
    if (ri.rev != res->rsdp_rev) return -2;
    if (ri.have_xsdt != res->xsdt_present || ri.have_rsdt != res->rsdt_present) return -3;
    if (res->xsdt_present && ri.xsdt_addr != res->xsdt_new_addr) return -4;
    if (res->rsdt_present && ri.rsdt_addr != res->rsdt_new_addr) return -5;
    for (u32 i = 0; i < res->ntables; ++i) {
        const ACPI_TABLE_ENTRY *e = &res->tables[i];
        if (!e->new_addr) return -6;
        u32 len = 0;
        r = acpi_table_header_len(e->new_addr, &len);
        if (r != 0 || len != e->len) return -7;
        const u8 *t = (const u8 *)ACPI_ADDR_TO_PTR(e->new_addr);
        if (!t || mem_cmp(t, e->sig, 4) != 0) return -8;
        if (!acpi_sum_ok(t, len)) return -9;
    }
    return 0;
}

// Returns 0 on success, 1 when workspace is missing/too small (required_size is
// set in res), negative on any validation/build error (original namespace must
// be left untouched by the caller).
static int acpi_patch_build(const char *seed, const u8 *rsdp, u32 rsdp_avail,
                            u8 *ws, u32 cap, u64 phys_base,
                            ACPI_PATCH_RESULT *res) {
    if (!res) return -1;
    mem_zero(res, sizeof(*res));
    ACPI_PATCH_RESULT plan;
    ACPI_RSDP_INFO ri;
    u64 xsdt_orig = 0, rsdt_orig = 0;
    u32 xsdt_len = 0, rsdt_len = 0;
    int r = acpi_plan_build(rsdp, rsdp_avail, &plan, &ri, &xsdt_orig, &rsdt_orig,
                            &xsdt_len, &rsdt_len);
    if (r != 0) return r;
    res->rsdp_len = ri.len;
    res->rsdp_rev = ri.rev;
    res->xsdt_present = ri.have_xsdt;
    res->rsdt_present = ri.have_rsdt;
    res->ntables = plan.ntables;
    for (u32 i = 0; i < plan.ntables; ++i) {
        if (acpi_sig_eq(plan.tables[i].sig, "DSDT")) res->dsdt_present = 1;
    }
    // Layout: [RSDP copy][XSDT copy][RSDT copy][table copies...], 64-byte align.
    u32 off = 0;
    off = (u32)((off + ri.len + 63u) & ~63u);
    u32 xsdt_off = 0, rsdt_off = 0;
    if (ri.have_xsdt) {
        off = (off + 63u) & ~63u;
        xsdt_off = off;
        off += xsdt_len;
    }
    if (ri.have_rsdt) {
        off = (off + 63u) & ~63u;
        rsdt_off = off;
        off += rsdt_len;
    }
    for (u32 i = 0; i < plan.ntables; ++i) {
        off = (off + 63u) & ~63u;
        plan.tables[i].new_off = off;
        plan.tables[i].new_addr = phys_base + (u64)off;
        off += plan.tables[i].len;
        if (off > ACPI_MAX_TOTAL_LEN) return -50;
    }
    res->required_size = off;
    if (!ws || cap < off) return 1;
    if (phys_base + (u64)off < phys_base || phys_base + (u64)off > 0x100000000ULL)
        return -51;
    mem_zero(ws, off);
    mem_copy(ws, rsdp, ri.len);

    // Copy and patch child tables.
    for (u32 i = 0; i < plan.ntables; ++i) {
        ACPI_TABLE_ENTRY *e = &plan.tables[i];
        const u8 *src = (const u8 *)ACPI_ADDR_TO_PTR(e->orig_addr);
        if (!src) return -52;
        u8 *dst = ws + e->new_off;
        mem_copy(dst, src, e->len);
        char sig[5];
        mem_copy(sig, e->sig, 4);
        sig[4] = 0;
        u32 changed = 0;
        acpi_header_identity_patch(seed, dst, e->len, sig, e->occ, &changed);
        if (changed) e->header_patched = 1;
        res->identity_patched += changed;
        if (acpi_sig_eq(e->sig, "MSDM")) {
            if (g_acpi_msdm && acpi_msdm_patch(seed, dst, e->len)) {
                e->msdm_patched = 1;
                res->msdm_patched++;
            }
        } else if (acpi_sig_eq(e->sig, "SLIC")) {
            e->slic_patched = 1;
            res->slic_tables++;
        } else if (acpi_sig_eq(e->sig, "DSDT") || acpi_sig_eq(e->sig, "SSDT") ||
                   acpi_sig_eq(e->sig, "PSDT")) {
            u32 h = g_acpi_pnp ? acpi_aml_pnp_patch(seed, dst, e->len) : 0;
            if (h) {
                e->aml_pnp = (u8)(h > 255 ? 255 : h);
                res->aml_pnp_patched += h;
            }
        }
        acpi_sum_fix(dst, e->len, 9);
    }

    // Rewrite FADT DSDT pointers to the copied DSDT.
    for (u32 i = 0; i < plan.ntables; ++i) {
        ACPI_TABLE_ENTRY *e = &plan.tables[i];
        if (!acpi_sig_eq(e->sig, "FACP")) continue;
        u8 *f = ws + e->new_off;
        if (e->len < 44) continue;
        u32 o32 = rd32(f + 40);
        u64 o64 = (e->len >= 148) ? rd64(f + 140) : 0;
        u64 target = o64 ? o64 : (u64)o32;
        if (!target) continue;
        int idx = acpi_plan_find(&plan, target);
        if (idx < 0) return -53;
        u64 nd = plan.tables[idx].new_addr;
        if (o32) {
            if (nd > 0xFFFFFFFFULL) return -54;
            wr32(f + 40, (u32)nd);
        }
        if (o64) wr64(f + 140, nd);
        acpi_sum_fix(f, e->len, 9);
    }

    // Copy/patch XSDT and RSDT entries.
    if (ri.have_xsdt) {
        const u8 *ox = (const u8 *)ACPI_ADDR_TO_PTR(xsdt_orig);
        if (!ox) return -55;
        u8 *nx = ws + xsdt_off;
        mem_copy(nx, ox, xsdt_len);
        u32 ch = 0;
        acpi_header_identity_patch(seed, nx, xsdt_len, "XSDT", 0, &ch);
        res->identity_patched += ch;
        u32 n = (xsdt_len - ACPI_HEADER_LEN) / 8;
        for (u32 i = 0; i < n; ++i) {
            u64 oa = rd64(ox + ACPI_HEADER_LEN + i * 8);
            int idx = acpi_plan_find(&plan, oa);
            if (idx < 0) return -56;
            wr64(nx + ACPI_HEADER_LEN + i * 8, plan.tables[idx].new_addr);
        }
        acpi_sum_fix(nx, xsdt_len, 9);
        res->xsdt_new_addr = phys_base + (u64)xsdt_off;
    }
    if (ri.have_rsdt) {
        const u8 *or_ = (const u8 *)ACPI_ADDR_TO_PTR(rsdt_orig);
        if (!or_) return -57;
        u8 *nr = ws + rsdt_off;
        mem_copy(nr, or_, rsdt_len);
        u32 ch = 0;
        acpi_header_identity_patch(seed, nr, rsdt_len, "RSDT", 0, &ch);
        res->identity_patched += ch;
        u32 n = (rsdt_len - ACPI_HEADER_LEN) / 4;
        for (u32 i = 0; i < n; ++i) {
            u64 oa = (u64)rd32(or_ + ACPI_HEADER_LEN + i * 4);
            int idx = acpi_plan_find(&plan, oa);
            if (idx < 0) return -58;
            u64 na = plan.tables[idx].new_addr;
            if (na > 0xFFFFFFFFULL) return -59;
            wr32(nr + ACPI_HEADER_LEN + i * 4, (u32)na);
        }
        acpi_sum_fix(nr, rsdt_len, 9);
        res->rsdt_new_addr = phys_base + (u64)rsdt_off;
    }
    (void)xsdt_orig; (void)rsdt_orig;

    // Copy/patch RSDP (OEMID + pointers + checksums).
    u8 *new_rsdp = ws;
    if (acpi_field_set(new_rsdp + 9, 6) && acpi_field_no_nul(new_rsdp + 9, 6)) {
        char orig[7], val[7];
        mem_copy(orig, new_rsdp + 9, 6);
        orig[6] = 0;
        derive_pattern_acpi(seed, "rsdp-oemid", orig, val);
        if (mem_cmp(val, orig, 6) != 0) mem_copy(new_rsdp + 9, val, 6);
    }
    if (ri.have_rsdt) wr32(new_rsdp + 16, (u32)res->rsdt_new_addr);
    if (ri.rev >= 2 && ri.have_xsdt) wr64(new_rsdp + 24, res->xsdt_new_addr);
    acpi_sum_fix(new_rsdp, 20, 8);
    if (ri.rev >= 2) acpi_sum_fix(new_rsdp, ri.len, 32);
    res->rsdp_new_addr = phys_base;

    mem_copy(res->tables, plan.tables, plan.ntables * sizeof(ACPI_TABLE_ENTRY));
    r = acpi_verify_built(ws, res);
    if (r != 0) return -60;
    res->validation_ok = 1;
    return 0;
}

// ---------------------------------------------------------------------------
// UEFI file helpers (root of the volume we were loaded from)
// ---------------------------------------------------------------------------
static BOOT_SERVICES *g_bs;
static FILE_PROTO *g_root;

static EFI_STATUS open_root(SYSTEM_TABLE *ST, EFI_HANDLE ImageHandle) {
    LOADED_IMAGE *li = 0;
    g_bs = (BOOT_SERVICES *)ST->BootServices;
    if (!g_bs) return 1;
    EFI_STATUS st = g_bs->HandleProtocol(ImageHandle, &gLoadedImage, (void **)&li);
    if (st != EFI_SUCCESS || !li) return 2;
    SFS *sfs = 0;
    st = g_bs->HandleProtocol(li->DeviceHandle, &gSfs, (void **)&sfs);
    if (st != EFI_SUCCESS || !sfs) return 3;
    void *root = 0;
    st = sfs->OpenVolume(sfs, &root);
    if (st != EFI_SUCCESS || !root) return 4;
    g_root = (FILE_PROTO *)root;
    return 0;
}

static EFI_STATUS write_file(const u16 *name, const void *data, u32 len) {
    FILE_PROTO *f = 0;
    EFI_STATUS st = g_root->Open(g_root, (void **)&f, (u16 *)name, 3ULL, 0);
    if (st == EFI_SUCCESS && f) f->Delete(f);
    f = 0;
    st = g_root->Open(g_root, (void **)&f, (u16 *)name, 0x8000000000000003ULL, 0);
    if (st != EFI_SUCCESS || !f) return 10;
    const u8 *p = (const u8 *)data;
    u32 total = 0;
    while (total < len) {
        UINTN chunk = (UINTN)(len - total);
        st = f->Write(f, &chunk, (void *)(p + total));
        if (st != EFI_SUCCESS || chunk == 0) { f->Close(f); return 11; }
        total += (u32)chunk;
    }
    st = f->Close(f);
    return (st == EFI_SUCCESS) ? 0 : 12;
}

// Returns length, or 0xFFFFFFFF on error / buffer too small.
static u32 read_file(const u16 *name, u8 *buf, u32 cap) {
    FILE_PROTO *f = 0;
    EFI_STATUS st = g_root->Open(g_root, (void **)&f, (u16 *)name, 1ULL, 0);
    if (st != EFI_SUCCESS || !f) return 0xFFFFFFFFu;
    u32 total = 0;
    for (;;) {
        UINTN chunk = (UINTN)(cap - total);
        st = f->Read(f, &chunk, (void *)(buf + total));
        if (st != EFI_SUCCESS) { f->Close(f); return 0xFFFFFFFFu; }
        if (chunk == 0) break;
        total += (u32)chunk;
        if (total >= cap) { f->Close(f); return 0xFFFFFFFFu; }
    }
    f->Close(f);
    return total;
}

static EFI_STATUS delete_file(const u16 *name) {
    FILE_PROTO *f = 0;
    EFI_STATUS st = g_root->Open(g_root, (void **)&f, (u16 *)name, 3ULL, 0);
    if (st != EFI_SUCCESS || !f) return st;
    return f->Delete(f);
}

// Neutral firmware paths (no product/OemCfg naming) with OCF1 obfuscated
// config (XOR-masked key=value text). Legacy paths remain readable for
// migration and are cleaned on the next staging/restore/diagnostic run.
static const u16 kCfgPath[] = L"\\EFI\\System\\fwcfg.dat";
static const u16 kLegacyCfgPath[] = L"\\EFI\\OemCfg\\config.txt";
static const u16 kLegacyBootresCfgPath[] = L"\\EFI\\Microsoft\\Boot\\bootres.dat";
static const u16 kReportPath[] = L"\\EFI\\System\\sys.rpt";
static const u16 kRawBeforePath[] = L"\\EFI\\System\\p0.bin";
static const u16 kRawAfterPath[] = L"\\EFI\\System\\p1.bin";
static const u16 kChainFailPath[] = L"\\EFI\\System\\cl.txt";
static const u16 kLegacyReportPath[] = L"\\EFI\\OemCfg\\report.txt";
static const u16 kLegacyRawBeforePath[] = L"\\EFI\\OemCfg\\raw-before.bin";
static const u16 kLegacyRawAfterPath[] = L"\\EFI\\OemCfg\\raw-after.bin";
static const u16 kLegacyChainFailPath[] = L"\\EFI\\OemCfg\\chainload-failed.txt";

static void remove_diag_files(void) {
    delete_file(kReportPath);
    delete_file(kRawBeforePath);
    delete_file(kRawAfterPath);
    delete_file(kChainFailPath);
    delete_file(kLegacyReportPath);
    delete_file(kLegacyRawBeforePath);
    delete_file(kLegacyRawAfterPath);
    delete_file(kLegacyChainFailPath);
}

// OCF1 config obfuscation key shared with lab/uefi/stage-uefi.ps1,
// collect-uefi.ps1 and lab/final/kaspoof.ps1 (hide seed from plaintext
// lookups/leak scans; not cryptographic secrecy).
static const u8 kCfgKey[16] = {
    'O','e','m','C','f','g','C','f','g','V','2','K','e','y','!','!'
};
static u8 g_cfg_raw[4096];
static u8 g_cfg[2048];

static u32 read_config_text(void) {
    g_cfg_len = 0;
    u32 n = read_file(kCfgPath, g_cfg_raw, sizeof(g_cfg_raw));
    if (n == 0xFFFFFFFFu || n == 0) n = read_file(kLegacyBootresCfgPath, g_cfg_raw, sizeof(g_cfg_raw));
    if (n == 0xFFFFFFFFu || n == 0) n = read_file(kLegacyCfgPath, g_cfg_raw, sizeof(g_cfg_raw));
    if (n == 0xFFFFFFFFu || n == 0) return 0xFFFFFFFFu;
    if (n >= 4 && mem_cmp(g_cfg_raw, "OCF1", 4) == 0) {
        u32 m = n - 4;
        if (m > sizeof(g_cfg) - 1) m = sizeof(g_cfg) - 1;
        for (u32 i = 0; i < m; ++i) g_cfg[i] = (u8)(g_cfg_raw[4 + i] ^ kCfgKey[i % 16]);
        g_cfg[m] = 0;
        g_cfg_len = m;
        return m;
    }
    u32 m = n;
    if (m > sizeof(g_cfg) - 1) m = sizeof(g_cfg) - 1;
    mem_copy(g_cfg, g_cfg_raw, m);
    g_cfg[m] = 0;
    g_cfg_len = m;
    return m;
}

// Persist the original SystemUUID NVRAM value (or its absent state) into the
// obfuscated config so probe/restore can put NVRAM back exactly. The original
// bytes are never printed/logged and only stored XOR-obfuscated on the ESP.
static int config_append_orig_nvram(const u8 *raw16, int absent, int layout) {
    if (g_orig_nvram_valid || g_orig_nvram_absent) return 0;
    static u8 plain[3072];
    static u8 enc[3100];
    u32 p = 0;
    if (g_cfg_len > sizeof(plain) - 100) return 0;
    mem_copy(plain, g_cfg, g_cfg_len);
    p = g_cfg_len;
    if (p > 0 && plain[p - 1] != '\n') {
        plain[p++] = '\r'; plain[p++] = '\n';
    }
    static const char kKey[] = "orig_nvram=";
    for (u32 i = 0; i < 11 && p < sizeof(plain) - 2; ++i) plain[p++] = (u8)kKey[i];
    if (absent) {
        static const char kAbs[] = "absent";
        for (u32 i = 0; i < 6; ++i) plain[p++] = (u8)kAbs[i];
    } else {
        static const char H[] = "0123456789abcdef";
        for (u32 i = 0; i < 16; ++i) {
            plain[p++] = (u8)H[raw16[i] >> 4];
            plain[p++] = (u8)H[raw16[i] & 0x0F];
        }
    }
    plain[p++] = '\r'; plain[p++] = '\n';
    static const char kLay[] = "orig_nvram_layout=";
    for (u32 i = 0; i < 18 && p < sizeof(plain) - 4; ++i) plain[p++] = (u8)kLay[i];
    plain[p++] = (u8)('0' + (layout == 2 ? 2 : 1));
    plain[p++] = '\r'; plain[p++] = '\n';
    if (p + 4 > sizeof(enc)) return 0;
    enc[0] = 'O'; enc[1] = 'C'; enc[2] = 'F'; enc[3] = '1';
    for (u32 i = 0; i < p; ++i) enc[4 + i] = (u8)(plain[i] ^ kCfgKey[i % 16]);
    EFI_STATUS wr = write_file(kCfgPath, enc, p + 4);
    if (wr == 0) {
        if (absent) {
            g_orig_nvram_absent = 1;
            g_orig_nvram_layout = 1;
        } else {
            mem_copy(g_orig_nvram_raw, raw16, 16);
            g_orig_nvram_valid = 1;
            g_orig_nvram_layout = (u8)(layout == 2 ? 2 : 1);
        }
        return 1;
    }
    return 0;
}

// ---------------------------------------------------------------------------
// SMBIOS structures / entry points
// ---------------------------------------------------------------------------
typedef struct {
    u8 present;
    u8 anchor_ok;
    u8 checksum_ok;
    u8 kind;         // 2 = SMBIOS 2.x (32-bit) entry point, 3 = SMBIOS 3.0 (64-bit)
    u8 raw_len;
    u8 major, minor, docrev, rev;
    u8 raw[64];
    u32 max_size;    // SMBIOS3: table maximum size; 2.x: structure table length
    u64 table_addr;  // SMBIOS3: 64-bit; 2.x: 32-bit
    u16 num_struct;  // 2.x only
} EPS;

#define MAX_STRUC 192
#define MAX_STRS 24
#define STR_MAX 255
#define RAW_CAP 65535

typedef struct {
    u8 fmt[256];     // formatted area incl. 4-byte header (fmt[0]=type, fmt[1]=len)
    u16 handle;
    u8 nstr;
    u8 pad;
    char strs[MAX_STRS][STR_MAX + 1];
} STRUC;

static STRUC g_struc[MAX_STRUC];
static u32 g_nstruc;
static u32 g_used;          // actual table bytes consumed up to and incl. Type 127
static u32 g_counts[256];
static u8 g_raw[RAW_CAP];
static u8 g_tpm_hide = 0;   // 1 when config has tpm=hide (opt-in attestation masking)
static u8 g_sys_uuid_orig[16];
static u8 g_sys_uuid_new[16];
static u8 g_sys_uuid_orig_ok;
static u8 g_sys_uuid_new_ok;

static void eps3_parse(const u8 *p, EPS *e) {
    mem_zero(e, sizeof(EPS));
    e->present = 1;
    e->kind = 3;
    e->anchor_ok = (mem_cmp(p, "_SM3_", 5) == 0) ? 1 : 0;
    u8 l = p[6];
    if (l < 24 || l > 64) l = 24;
    e->raw_len = l;
    mem_copy(e->raw, p, l);
    e->major = p[7]; e->minor = p[8]; e->docrev = p[9]; e->rev = p[10];
    e->max_size = rd32(p + 0x0C);
    e->table_addr = rd64(p + 0x10);
    // SMBIOS 3.0: checksum covers the whole entry point structure (length bytes).
    u8 sum = 0;
    for (u32 i = 0; i < l; ++i) sum = (u8)(sum + p[i]);
    e->checksum_ok = (sum == 0) ? 1 : 0;
}

static void eps2_parse(const u8 *p, EPS *e) {
    mem_zero(e, sizeof(EPS));
    e->present = 1;
    e->kind = 2;
    e->anchor_ok = (mem_cmp(p, "_SM_", 4) == 0 && mem_cmp(p + 0x10, "_DMI_", 5) == 0) ? 1 : 0;
    u8 l = p[5];
    if (l < 31 || l > 64) l = 31;
    e->raw_len = l;
    mem_copy(e->raw, p, l);
    e->major = p[6]; e->minor = p[7];
    e->max_size = rd16(p + 0x16);
    e->table_addr = (u64)rd32(p + 0x18);
    e->num_struct = rd16(p + 0x1C);
    u8 s1 = 0, s2 = 0;
    for (u32 i = 0; i < 16; ++i) s1 = (u8)(s1 + p[i]);
    for (u32 i = 0x10; i <= 0x1E; ++i) s2 = (u8)(s2 + p[i]);
    e->checksum_ok = (s1 == 0 && s2 == 0) ? 1 : 0;
}

static void report_eps(const char *label, const EPS *e) {
    r_s(label);
    if (!e->present) { r_s(": absent\r\n"); return; }
    r_s(": anchor="); r_s(e->anchor_ok ? "ok" : "BAD");
    r_s(" checksum="); r_s(e->checksum_ok ? "ok" : "BAD");
    r_s(" epslen=0x"); r_hex(e->raw_len, 2);
    r_s(" version="); r_dec(e->major); r_ch('.'); r_dec(e->minor);
    r_s(" docrev="); r_dec(e->docrev);
    r_s(" rev="); r_dec(e->rev);
    if (e->kind == 3) {
        r_s(" max_size=0x"); r_hex(e->max_size, 8);
        r_s(" table=0x"); r_hex(e->table_addr, 16);
    } else {
        r_s(" table_len=0x"); r_hex(e->max_size, 4);
        r_s(" nstruct="); r_dec(e->num_struct);
        r_s(" table=0x"); r_hex(e->table_addr, 8);
        r_s(" bcd=0x"); r_hex(e->raw[0x1E], 2);
    }
    r_s("\r\n");
}

// Parse the raw structure table into g_struc; returns 0 or negative error.
static int parse_table(const u8 *t, u32 n) {
    u32 p = 0;
    g_nstruc = 0;
    g_used = 0;
    mem_zero(g_counts, sizeof(g_counts));
    while (p < n) {
        if (n - p < 4) return -1;
        u8 type = t[p];
        u32 fl = (u32)t[p + 1];
        if (fl < 4 || fl > n - p) return -2;
        if (g_nstruc >= MAX_STRUC) return -3;
        // Opt-in tpm=hide: omit SMBIOS Type 43 (TPM Device) from the relocated
        // copy so Windows cannot report TPM vendor/firmware via SMBIOS either.
        const int drop_t43 = (g_tpm_hide && type == 43) ? 1 : 0;
        if (drop_t43) {
            u32 q = p + fl;
            u32 qe = q;
            while (qe + 1 < n && !(t[qe] == 0 && t[qe + 1] == 0)) ++qe;
            if (qe + 1 >= n) return -4;
            p = qe + 2;
            continue;
        }
        STRUC *s = &g_struc[g_nstruc];
        mem_copy(s->fmt, t + p, fl);
        s->handle = rd16(t + p + 2);
        s->nstr = 0;
        // String-set: NUL-terminated strings followed by an extra NUL (an
        // empty set is 00 00). Scan for the first pair of NUL bytes.
        u32 q = p + fl;
        u32 qe = q;
        while (qe + 1 < n && !(t[qe] == 0 && t[qe + 1] == 0)) ++qe;
        if (qe + 1 >= n) return -4;
        u32 r = q;
        while (r < qe) {
            u32 e = r;
            while (e < qe && t[e] != 0) ++e;
            // t[qe] is NUL, so the string always terminates at e <= qe.
            u32 sl = e - r;
            if (sl > STR_MAX) return -7;
            if (s->nstr >= MAX_STRS) return -6;
            mem_copy(s->strs[s->nstr], t + r, sl);
            s->strs[s->nstr][sl] = 0;
            s->nstr++;
            r = e + 1;
        }
        q = qe + 2;
        g_counts[type]++;
        g_nstruc++;
        p = q;
        if (type == 127) { g_used = p; return 0; }
    }
    return -8;
}

static void report_counts(const char *label) {
    r_s(label);
    r_s(" total="); r_dec(g_nstruc);
    r_s(" end=0x"); r_hex(g_used, 4);
    r_s(" [");
    u32 first = 1;
    for (u32 ty = 0; ty < 256; ++ty) {
        if (g_counts[ty] == 0) continue;
        if (!first) r_ch(' ');
        first = 0;
        r_s("type"); r_dec(ty); r_ch('='); r_dec(g_counts[ty]);
    }
    r_s("]\r\n");
    r_s(label); r_s("_inventory: system="); r_dec(g_counts[1]);
    r_s(" board="); r_dec(g_counts[2]);
    r_s(" chassis="); r_dec(g_counts[3]);
    r_s(" memoryDevice="); r_dec(g_counts[17]);
    r_s("\r\n");
}

static u32 serialize_table(u8 *out, u32 cap) {
    u32 p = 0;
    for (u32 i = 0; i < g_nstruc; ++i) {
        STRUC *s = &g_struc[i];
        u32 fl = (u32)s->fmt[1];
        if (p + fl + 2 > cap) return 0;
        mem_copy(out + p, s->fmt, fl);
        p += fl;
        for (u32 j = 0; j < (u32)s->nstr; ++j) {
            u32 sl = s_len(s->strs[j]);
            if (p + sl + 1 > cap) return 0;
            mem_copy(out + p, s->strs[j], sl);
            p += sl;
            out[p++] = 0;
        }
        if (p + 1 > cap) return 0;
        out[p++] = 0; // extra NUL terminating the string-set
        if (s->nstr == 0) {
            if (p + 1 > cap) return 0;
            out[p++] = 0; // empty string-set is 00 00
        }
    }
    return p;
}

// Read the string referenced by fmt[off] (empty when absent/unset).
static int get_string(STRUC *s, u32 off, char *out, u32 cap) {
    if (off >= (u32)s->fmt[1]) { out[0] = 0; return 0; }
    u8 idx = s->fmt[off];
    if (idx == 0 || idx > s->nstr) { out[0] = 0; return 0; }
    const char *src = s->strs[idx - 1];
    u32 i = 0;
    while (src[i] && i + 1 < cap) { out[i] = src[i]; ++i; }
    out[i] = 0;
    return 1;
}

// Replace / append a string referenced by fmt[off]; returns 0 if field absent.
static int set_string(STRUC *s, u32 off, const char *val) {
    if (off >= (u32)s->fmt[1]) return 0;
    u8 idx = s->fmt[off];
    if (idx != 0 && idx <= s->nstr) {
        s_copy(s->strs[idx - 1], STR_MAX + 1, val);
        return 1;
    }
    if (s->nstr >= MAX_STRS) return 0;
    s_copy(s->strs[s->nstr], STR_MAX + 1, val);
    s->nstr++;
    s->fmt[off] = s->nstr;
    return 1;
}

// Original -> derived identity pairs observed while patching the table.
// Type 11 OEM Strings often repeat serial/UUID values in OEM-defined text; only
// those known tokens are replaced, preserving unrelated functional OEM data.
#define MAX_TOKENS 64
typedef struct {
    char orig[STR_MAX + 1];
    char repl[STR_MAX + 1];
} TOKEN;
static TOKEN g_tokens[MAX_TOKENS];
static u32 g_ntokens;
static u32 g_oem_tokens_scrubbed;

static void record_token(const char *orig, const char *repl) {
    if (!orig || !repl) return;
    u32 len = s_len(orig);
    if (len < 4 || len != s_len(repl) || s_eq(orig, repl)) return;
    for (u32 i = 0; i < g_ntokens; ++i) {
        if (s_eq(g_tokens[i].orig, orig)) return;
    }
    if (g_ntokens >= MAX_TOKENS) return;
    s_copy(g_tokens[g_ntokens].orig, STR_MAX + 1, orig);
    s_copy(g_tokens[g_ntokens].repl, STR_MAX + 1, repl);
    g_ntokens++;
}

// Format an SMBIOS little-endian UUID (bytes_le) as standard UUID text.
static void format_uuid_le_text(const u8 *raw, char *out, int upper, int braces, int hyphens) {
    static const char kUp[] = "0123456789ABCDEF";
    static const char kLo[] = "0123456789abcdef";
    const char *H = upper ? kUp : kLo;
    u8 b[16];
    b[0] = raw[3]; b[1] = raw[2]; b[2] = raw[1]; b[3] = raw[0];
    b[4] = raw[5]; b[5] = raw[4];
    b[6] = raw[7]; b[7] = raw[6];
    for (int i = 8; i < 16; ++i) b[i] = raw[i];
    u32 p = 0;
    if (braces) out[p++] = '{';
    for (int i = 0; i < 16; ++i) {
        if (hyphens && (i == 4 || i == 6 || i == 8 || i == 10)) out[p++] = '-';
        out[p++] = H[b[i] >> 4];
        out[p++] = H[b[i] & 0x0F];
    }
    if (braces) out[p++] = '}';
    out[p] = 0;
}

static int uuid_is_placeholder(const u8 *raw) {
    int zero = 1, ones = 1;
    for (int i = 0; i < 16; ++i) {
        if (raw[i] != 0x00) zero = 0;
        if (raw[i] != 0xFF) ones = 0;
    }
    return zero || ones;
}

static void record_uuid_tokens(const u8 *old_raw, const u8 *new_raw) {
    if (uuid_is_placeholder(old_raw)) return;
    char before[40], after[40];
    for (int form = 0; form < 6; ++form) {
        int upper = (form % 2) == 0;
        int braces = (form == 2 || form == 3);
        int hyphens = form < 4;
        format_uuid_le_text(old_raw, before, upper, braces, hyphens);
        format_uuid_le_text(new_raw, after, upper, braces, hyphens);
        record_token(before, after);
    }
}

static int set_string_logged_opt(STRUC *s, u32 off, const char *val, const char *label,
                                 u32 *applied, int record_tokens) {
    r_s("patch type="); r_dec(s->fmt[0]);
    r_s(" handle=0x"); r_hex(s->handle, 4);
    r_s(" "); r_s(label); r_s(": ");
    if (off >= (u32)s->fmt[1]) {
        r_s("(field absent at len="); r_dec(s->fmt[1]); r_s(") skipped\r\n");
        return 0;
    }
    u8 idx = s->fmt[off];
    char prev[STR_MAX + 1];
    int had = (idx != 0 && idx <= s->nstr) ? 1 : 0;
    if (had) {
        s_copy(prev, sizeof(prev), s->strs[idx - 1]);
        r_s("updated (len "); r_dec(s_len(s->strs[idx - 1])); r_s(" -> ");
    } else {
        prev[0] = 0;
        r_s("added (len ");
    }
    if (!set_string(s, off, val)) { r_s("(no room) FAILED\r\n"); return 0; }
    if (had && record_tokens) record_token(prev, val);
    r_dec(s_len(val)); r_s(", idx "); r_dec(s->fmt[off]); r_s(")\r\n");
    *applied += 1;
    return 1;
}

static int set_string_logged(STRUC *s, u32 off, const char *val, const char *label, u32 *applied) {
    return set_string_logged_opt(s, off, val, label, applied, 1);
}

// ---------------------------------------------------------------------------
// Chainload Windows Boot Manager from our own device
// ---------------------------------------------------------------------------
static const u16 kBootMgrPath[] = L"\\EFI\\Microsoft\\Boot\\bootmgfw.efi";

static void write_chain_fail(u32 stage, u64 rc, const char *what) {
    r_reset();
    r_s("chainload failed: "); r_s(what);
    r_s(" stage="); r_dec(stage);
    r_s(" rc=0x"); r_hex(rc, 16);
    r_s("\r\n");
    r_s("target=\\EFI\\Microsoft\\Boot\\bootmgfw.efi\r\n");
    write_file(kChainFailPath, g_rep, g_rep_len);
}

static EFI_STATUS chainload_windows(EFI_HANDLE ImageHandle) {
    LOADED_IMAGE *li = 0;
    EFI_STATUS st = g_bs->HandleProtocol(ImageHandle, &gLoadedImage, (void **)&li);
    if (st != EFI_SUCCESS || !li) { write_chain_fail(1, (u64)st, "LoadedImage"); return 1; }
    u8 *devdp = 0;
    st = g_bs->HandleProtocol(li->DeviceHandle, &gDevicePathGuid, (void **)&devdp);
    if (st != EFI_SUCCESS || !devdp) { write_chain_fail(2, (u64)st, "DevicePath"); return 2; }
    u32 dl = 0;
    for (;;) {
        if (dl > 4096) { write_chain_fail(3, 0, "DevicePathTooLong"); return 3; }
        u8 nt = devdp[dl];
        u8 ns = devdp[dl + 1];
        u16 nl = rd16(devdp + dl + 2);
        if (nl < 4) { write_chain_fail(4, 0, "BadDevicePathNode"); return 4; }
        if (nt == 0x7F && ns == 0xFF) break;
        dl += (u32)nl;
    }
    u32 chars = 0;
    while (kBootMgrPath[chars]) ++chars;
    u32 fn_len = 4 + (chars + 1) * 2;
    u32 total = dl + fn_len + 4;
    u8 *buf = 0;
    st = g_bs->AllocatePool(2, (UINTN)total, (void **)&buf);
    if (st != EFI_SUCCESS || !buf) { write_chain_fail(5, (u64)st, "AllocatePool"); return 5; }
    mem_zero(buf, total);
    mem_copy(buf, devdp, dl);
    u8 *n = buf + dl;
    n[0] = 4; n[1] = 4;
    wr16(n + 2, (u16)fn_len);
    mem_copy(n + 4, kBootMgrPath, (chars + 1) * 2);
    u8 *e = n + fn_len;
    e[0] = 0x7F; e[1] = 0xFF; wr16(e + 2, 4);
    EFI_HANDLE child = 0;
    st = g_bs->LoadImage(0, ImageHandle, buf, 0, 0, &child);
    if (st != EFI_SUCCESS || !child) { write_chain_fail(6, (u64)st, "LoadImage"); return 6; }
    UINTN exsize = 0;
    u16 *exdata = 0;
    st = g_bs->StartImage(child, &exsize, &exdata);
    // Reaching here means bootmgfw returned instead of taking over the boot.
    write_chain_fail(7, (u64)st, "StartImageReturned");
    return 7;
}

// ---------------------------------------------------------------------------
// Config file: "mode=probe|patch", "seedv2=s2:<hex>", "fields=<bitmask>",
// "chain=skip", "report=1", "raw=1" (report/raw are opt-in diagnostics; stale
// diagnostic files are deleted on every run) (one per line)
// ---------------------------------------------------------------------------
static u8 g_cfg_found;
static u32 g_fields = 0x1FF; // 1=T1 strings, 2=T1 UUID, 4=T3 strings/OEM, 8=T17, 16=T2 strings, 32=T4 strings, 64=T11 token scrub, 128=T22 serial, 256=T0 BIOS strings
static u8 g_chain = 1;     // 0 when "chain=skip" (do not chainload Windows)
static u8 g_report = 0;    // 1 when "report=1" (write verbose report.txt to the ESP)
static u8 g_rawdump = 0;   // 1 when "raw=1" (write raw-before/raw-after tables to the ESP)

static u32 parse_uint(const char *s, u32 len) {
    u32 v = 0;
    int any = 0;
    for (u32 i = 0; i < len; ++i) {
        char c = s[i];
        if (c == ' ' || c == '\t' || c == '\r') continue;
        if (c >= '0' && c <= '9') { v = v * 10 + (u32)(c - '0'); any = 1; }
        else break;
    }
    return any ? v : 0;
}

/* Seed-at-rest token v2 (shared with PowerShell/CfgCtl/loader/driver):
 *   s2:<hex of seed_byte ^ key[i % klen] ^ ((i*0x3D + 0x5A) & 0xFF)>
 * The plaintext seed is never written to the ESP config or registry. */
static const char kSeedStoreKey[] = "hwidlab/seed-store/v1";
static u32 seed_token_encode(const char *seed, char *out, u32 cap) {
    u32 sl = s_len(seed), kl = sizeof(kSeedStoreKey) - 1;
    if (sl == 0 || sl > 63 || cap < 4 + sl * 2) return 0;
    static const char hex[] = "0123456789abcdef";
    u32 p = 0;
    out[p++] = 's'; out[p++] = '2'; out[p++] = ':';
    for (u32 i = 0; i < sl; ++i) {
        u8 k = (u8)((u8)kSeedStoreKey[i % kl] ^ (u8)((i * 0x3D + 0x5A) & 0xFF));
        u8 c = (u8)((u8)seed[i] ^ k);
        out[p++] = hex[c >> 4];
        out[p++] = hex[c & 0x0F];
    }
    out[p] = 0;
    return p;
}
static int seed_token_decode(const char *tok, u32 n, char *out, u32 cap) {
    u32 kl = sizeof(kSeedStoreKey) - 1;
    if (n < 5 || cap < 2 || tok[0] != 's' || tok[1] != '2' || tok[2] != ':') return 0;
    u32 hexlen = n - 3;
    if ((hexlen & 1) || hexlen / 2 > 63 || cap < hexlen / 2 + 1) return 0;
    char tmp[64];
    u32 sl = hexlen / 2;
    for (u32 i = 0; i < sl; ++i) {
        int hi = hex_nibble(tok[3 + i * 2]);
        int lo = hex_nibble(tok[3 + i * 2 + 1]);
        if (hi < 0 || lo < 0) return 0;
        u8 k = (u8)((u8)kSeedStoreKey[i % kl] ^ (u8)((i * 0x3D + 0x5A) & 0xFF));
        tmp[i] = (char)(((hi << 4) | lo) ^ k);
    }
    tmp[sl] = 0;
    if (!seed_text_valid(tmp, sl)) return 0;
    copy_span(out, cap, tmp, sl);
    return 1;
}

static void load_config(char *mode, u32 modecap, char *seed, u32 seedcap) {
    s_copy(mode, modecap, "probe");
    if (seedcap) seed[0] = 0;
    g_cfg_found = 0;
    g_fields = 0x1FF;
    g_chain = 1;
    g_report = 0;
    g_rawdump = 0;
    g_acpi = 1;
    g_acpi_msdm = 1;
    g_acpi_pnp = 1;
    g_nvram = 1;
    g_orig_nvram_valid = 0;
    g_orig_nvram_absent = 0;
    g_orig_nvram_layout = 0;
    g_orig_uuid_valid = 0;
    g_derived_uuid_valid = 0;
    u32 n = read_config_text();
    g_tpm_hide = 0;
    if (n == 0xFFFFFFFFu || n == 0) return;
    g_cfg_found = 1;
    u32 i = 0;
    while (i < n) {
        u32 s = i;
        while (i < n && g_cfg[i] != '\n') ++i;
        u32 e = i;
        if (i < n) ++i;
        while (e > s && (g_cfg[e - 1] == '\r' || g_cfg[e - 1] == ' ' || g_cfg[e - 1] == '\t')) --e;
        while (s < e && (g_cfg[s] == ' ' || g_cfg[s] == '\t')) ++s;
        if (s >= e || g_cfg[s] == '#') continue;
        u32 len = e - s;
        if (len > 5 && mem_cmp(g_cfg + s, "mode=", 5) == 0) copy_span(mode, modecap, (const char *)(g_cfg + s + 5), len - 5);
        else if (len > 7 && mem_cmp(g_cfg + s, "seedv2=", 7) == 0) {
            char dec[64];
            if (seed_token_decode((const char *)(g_cfg + s + 7), len - 7, dec, sizeof(dec))) {
                copy_span(seed, seedcap, dec, s_len(dec));
            } else if (seedcap) seed[0] = 0;
        }
        else if (len > 5 && mem_cmp(g_cfg + s, "seed=", 5) == 0) {
            /* Legacy plaintext config (read-only migration; never written). */
            const char *sv = (const char *)(g_cfg + s + 5);
            u32 sl = len - 5;
            if (seed_text_valid(sv, sl)) copy_span(seed, seedcap, sv, sl);
            else if (seedcap) seed[0] = 0;
        }
        else if (len > 7 && mem_cmp(g_cfg + s, "fields=", 7) == 0) g_fields = parse_uint((const char *)(g_cfg + s + 7), len - 7);
        else if (len > 6 && mem_cmp(g_cfg + s, "chain=", 6) == 0 && len - 6 == 4 && mem_cmp(g_cfg + s + 6, "skip", 4) == 0) g_chain = 0;
        else if (len > 7 && mem_cmp(g_cfg + s, "report=", 7) == 0) g_report = (parse_uint((const char *)(g_cfg + s + 7), len - 7) != 0) ? 1 : 0;
        else if (len > 4 && mem_cmp(g_cfg + s, "raw=", 4) == 0 && parse_uint((const char *)(g_cfg + s + 4), len - 4) != 0) g_rawdump = 1;
        else if (len > 5 && mem_cmp(g_cfg + s, "acpi=", 5) == 0) g_acpi = (parse_uint((const char *)(g_cfg + s + 5), len - 5) != 0) ? 1 : 0;
        else if (len > 10 && mem_cmp(g_cfg + s, "acpi_msdm=", 10) == 0) g_acpi_msdm = (parse_uint((const char *)(g_cfg + s + 10), len - 10) != 0) ? 1 : 0;
        else if (len > 9 && mem_cmp(g_cfg + s, "acpi_pnp=", 9) == 0) g_acpi_pnp = (parse_uint((const char *)(g_cfg + s + 9), len - 9) != 0) ? 1 : 0;
        else if (len > 6 && mem_cmp(g_cfg + s, "nvram=", 6) == 0) g_nvram = (parse_uint((const char *)(g_cfg + s + 6), len - 6) != 0) ? 1 : 0;
        else if (len > 11 && mem_cmp(g_cfg + s, "orig_nvram=", 11) == 0) {
            const char *ov = (const char *)(g_cfg + s + 11);
            u32 ol = len - 11;
            if (ol == 6 && mem_cmp(ov, "absent", 6) == 0) {
                g_orig_nvram_absent = 1;
                g_orig_nvram_valid = 0;
            } else if (hex16_parse(ov, ol, g_orig_nvram_raw)) {
                g_orig_nvram_valid = 1;
                g_orig_nvram_absent = 0;
            }
        }
        else if (len > 18 && mem_cmp(g_cfg + s, "orig_nvram_layout=", 18) == 0) {
            u32 lv = parse_uint((const char *)(g_cfg + s + 18), len - 18);
            g_orig_nvram_layout = (u8)(lv == 2 ? 2 : (lv == 1 ? 1 : 0));
        }
        else if (len == 8 && mem_cmp(g_cfg + s, "tpm=hide", 8) == 0) g_tpm_hide = 1;
        else if (len == 7 && mem_cmp(g_cfg + s, "tpm=off", 7) == 0) g_tpm_hide = 1;
    }
}

// Replace exact occurrences of orig with repl inside text. Both strings have
// the same length (format-preserving derivation), so the update is in place.
static u32 replace_token_in_string(char *text, const char *orig, const char *repl) {
    u32 tl = s_len(text), ol = s_len(orig);
    if (ol == 0 || ol > tl || ol != s_len(repl)) return 0;
    u32 hits = 0;
    for (u32 i = 0; i + ol <= tl;) {
        if (mem_cmp(text + i, orig, ol) == 0) {
            mem_copy(text + i, repl, ol);
            i += ol;
            hits++;
        } else {
            i++;
        }
    }
    return hits;
}

static void patch_oem_strings(u32 *applied) {
    if (!(g_fields & 64) || g_ntokens == 0) return;
    for (u32 i = 0; i < g_nstruc; ++i) {
        STRUC *s = &g_struc[i];
        if (s->fmt[0] != 11) continue;
        for (u32 j = 0; j < (u32)s->nstr; ++j) {
            u32 hits = 0;
            for (u32 t = 0; t < g_ntokens; ++t) {
                hits += replace_token_in_string(s->strs[j], g_tokens[t].orig, g_tokens[t].repl);
            }
            if (hits > 0) {
                g_oem_tokens_scrubbed += hits;
                r_s("patch type=11 handle=0x"); r_hex(s->handle, 4);
                r_s(" oem-string["); r_dec(j + 1); r_s("]: scrubbed_tokens="); r_dec(hits);
                r_s(" (len "); r_dec(s_len(s->strs[j])); r_s(")\r\n");
                *applied += 1;
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Patch application
// ---------------------------------------------------------------------------
static void patch_mem_string(STRUC *s, const char *seed, const char *dom_base, u32 idx,
                             u32 off, const char *label, u32 *applied, u32 *skipped) {
    if (off >= (u32)s->fmt[1]) {
        r_s("patch type="); r_dec(s->fmt[0]);
        r_s(" handle=0x"); r_hex(s->handle, 4);
        r_s(" "); r_s(label); r_s(": field absent at len=");
        r_dec(s->fmt[1]); r_s(" skipped\r\n");
        return;
    }
    char orig[STR_MAX + 1];
    char val[STR_MAX + 1];
    char dom[64];
    make_domain(dom, dom_base, idx);
    if (get_string(s, off, orig, sizeof(orig)) && !is_placeholder(orig)) {
        derive_pattern(seed, dom, orig, val);
        set_string_logged(s, off, val, label, applied);
    } else {
        r_s("patch type="); r_dec(s->fmt[0]);
        r_s(" handle=0x"); r_hex(s->handle, 4);
        r_s(" "); r_s(label); r_s(": placeholder/empty original kept\r\n");
        *skipped += 1;
    }
}

static void patch_mem_id16(STRUC *s, const char *seed, const char *dom_base, u32 idx,
                           u32 off, const char *label, u32 *applied) {
    if (off + 2 > (u32)s->fmt[1]) return; // older SMBIOS: field absent
    u16 orig = rd16(s->fmt + off);
    if (orig == 0) return; // unspecified ID: keep
    char dom[64];
    u8 h[32];
    make_domain(dom, dom_base, idx);
    derive_hash(seed, dom, h);
    u16 val = (u16)(((u16)h[0] << 8) | (u16)h[1]);
    if (val == 0) val = 1;
    wr16(s->fmt + off, val);
    r_s("patch type="); r_dec(s->fmt[0]);
    r_s(" handle=0x"); r_hex(s->handle, 4);
    r_s(" "); r_s(label); r_s(": 16-bit value updated\r\n");
    *applied += 1;
}

static int patch_pattern_string(STRUC *s, u32 off, const char *seed, const char *domain,
                                const char *label, u32 *applied, u32 *skipped) {
    char orig[STR_MAX + 1];
    char val[STR_MAX + 1];
    if (off >= (u32)s->fmt[1]) {
        r_s("patch type="); r_dec(s->fmt[0]);
        r_s(" handle=0x"); r_hex(s->handle, 4);
        r_s(" "); r_s(label); r_s(": (field absent at len="); r_dec(s->fmt[1]); r_s(") skipped\r\n");
        *skipped += 1;
        return 0;
    }
    if (get_string(s, off, orig, sizeof(orig)) && !is_placeholder(orig)) {
        derive_pattern(seed, domain, orig, val);
        set_string_logged(s, off, val, label, applied);
        return 1;
    }
    r_s("patch type="); r_dec(s->fmt[0]);
    r_s(" handle=0x"); r_hex(s->handle, 4);
    r_s(" "); r_s(label); r_s(": placeholder/empty original kept\r\n");
    *skipped += 1;
    return 0;
}

static void patch_indexed_string(STRUC *s, const char *seed, const char *base, u32 idx,
                                 u32 off, const char *label, u32 *applied, u32 *skipped) {
    char dom[64];
    make_domain_occ(dom, base, idx);
    patch_pattern_string(s, off, seed, dom, label, applied, skipped);
}

// Newer SMBIOS identity surfaces (battery/power-supply/OOB/TPM description):
// derive non-placeholder values; keep placeholders/empty without changing the
// established skip counters used by the older SMBIOS table contract.
static void patch_optional_string(STRUC *s, const char *seed, const char *base, u32 idx,
                                  u32 off, const char *label, u32 *applied) {
    if (off >= (u32)s->fmt[1]) return;
    char orig[STR_MAX + 1], val[STR_MAX + 1], dom[64];
    if (!get_string(s, off, orig, sizeof(orig)) || is_placeholder(orig)) return;
    make_domain_occ(dom, base, idx);
    derive_pattern(seed, dom, orig, val);
    set_string_logged_opt(s, off, val, label, applied, 1);
}

static void patch_optional_dword(STRUC *s, const char *seed, const char *base, u32 idx,
                                 u32 off, const char *label, u32 *applied) {
    if (off + 4 > (u32)s->fmt[1]) return;
    u32 orig = rd32(s->fmt + off);
    if (orig == 0 || orig == 0xFFFFFFFFu) return;
    char dom[64];
    u8 h[32];
    make_domain_occ(dom, base, idx);
    derive_hash(seed, dom, h);
    u32 val = ((u32)h[0] << 24) | ((u32)h[1] << 16) | ((u32)h[2] << 8) | (u32)h[3];
    if (val == 0 || val == 0xFFFFFFFFu || val == orig) return;
    wr32(s->fmt + off, val);
    r_s("patch type="); r_dec(s->fmt[0]);
    r_s(" handle=0x"); r_hex(s->handle, 4);
    r_s(" "); r_s(label); r_s(": 4-byte value updated\r\n");
    *applied += 1;
}

static void patch_date_string(STRUC *s, const char *seed, const char *domain, u32 off,
                              const char *label, u32 *applied, u32 *skipped) {
    if (off >= (u32)s->fmt[1]) {
        r_s("patch type="); r_dec(s->fmt[0]);
        r_s(" handle=0x"); r_hex(s->handle, 4);
        r_s(" "); r_s(label); r_s(": (field absent at len="); r_dec(s->fmt[1]); r_s(") skipped\r\n");
        *skipped += 1;
        return;
    }
    char orig[STR_MAX + 1];
    char val[STR_MAX + 1];
    if (get_string(s, off, orig, sizeof(orig)) && !is_placeholder(orig)) {
        derive_date(seed, domain, orig, val);
        set_string_logged(s, off, val, label, applied);
    } else {
        r_s("patch type="); r_dec(s->fmt[0]);
        r_s(" handle=0x"); r_hex(s->handle, 4);
        r_s(" "); r_s(label); r_s(": placeholder/empty original kept\r\n");
        *skipped += 1;
    }
}

static void capture_sys_uuid_orig(void) {
    g_sys_uuid_orig_ok = 0;
    for (u32 i = 0; i < g_nstruc; ++i) {
        STRUC *s = &g_struc[i];
        if (s->fmt[0] != 1 || (u32)s->fmt[1] < 0x18) continue;
        if (uuid_is_placeholder(s->fmt + 0x08)) continue;
        mem_copy(g_sys_uuid_orig, s->fmt + 0x08, 16);
        g_sys_uuid_orig_ok = 1;
        break;
    }
}

static u32 apply_patches(const char *seed, u32 *applied, u32 *skipped) {
    u32 mem_idx = 0;
    g_sys_uuid_new_ok = 0;
    u32 t2_idx = 0, t3_idx = 0, t4_idx = 0, t22_idx = 0;
    u32 t30_idx = 0, t39_idx = 0, t43_idx = 0;
    char val[STR_MAX + 1];
    char orig[STR_MAX + 1];
    char cpu_mfg_ctx[STR_MAX + 1];
    char cpu_ver_ctx[STR_MAX + 1];
    const CPU_PROFILE *cpu_prof = 0;
    g_ntokens = 0;
    g_oem_tokens_scrubbed = 0;
    cpu_mfg_ctx[0] = 0;
    cpu_ver_ctx[0] = 0;
    for (u32 ci = 0; ci < g_nstruc; ++ci) {
        STRUC *cs = &g_struc[ci];
        if (cs->fmt[0] != 4) continue;
        get_string(cs, 0x07, cpu_mfg_ctx, sizeof(cpu_mfg_ctx));
        get_string(cs, 0x10, cpu_ver_ctx, sizeof(cpu_ver_ctx));
        if (cpu_ver_ctx[0] || cpu_mfg_ctx[0]) {
            cpu_prof = select_cpu_profile(seed, cpu_ver_ctx, cpu_mfg_ctx);
        }
        break;
    }
    for (u32 i = 0; i < g_nstruc; ++i) {
        STRUC *s = &g_struc[i];
        u8 type = s->fmt[0];
        if (type == 0) {
            // BIOS Information: 0x04 Vendor, 0x05 Version, 0x08 Release Date.
            if (g_fields & 256) {
                patch_pattern_string(s, 0x04, seed, "bios-vendor", "bios-vendor", applied, skipped);
                patch_pattern_string(s, 0x05, seed, "bios-version", "bios-version", applied, skipped);
                patch_date_string(s, seed, "bios-date", 0x08, "bios-date", applied, skipped);
            }
        } else if (type == 1) {
            if (g_fields & 1) {
                patch_pattern_string(s, 0x04, seed, "system-manufacturer",
                                     "system-manufacturer", applied, skipped);
                patch_pattern_string(s, 0x05, seed, "system-product",
                                     "system-product", applied, skipped);
                patch_pattern_string(s, 0x06, seed, "system-version",
                                     "system-version", applied, skipped);
                if (get_string(s, 0x07, orig, sizeof(orig)) && !is_placeholder(orig)) {
                    derive_system_serial(seed, orig, val);
                    set_string_logged(s, 0x07, val, "system-serial", applied);
                } else {
                    r_s("patch type=1 handle=0x"); r_hex(s->handle, 4);
                    r_s(" system-serial: placeholder/empty original kept\r\n");
                    *skipped += 1;
                }
            }
            if (g_fields & 2) {
                if ((u32)s->fmt[1] >= 0x18) {
                    u8 raw16[16], old16[16];
                    mem_copy(old16, s->fmt + 0x08, 16);
                    derive_uuid_le(seed, "system-uuid", old16, raw16);
                    r_s("patch type=1 handle=0x"); r_hex(s->handle, 4);
                    r_s(" system-uuid: 16-byte value updated\r\n");
                    mem_copy(s->fmt + 0x08, raw16, 16);
                    if (!g_orig_uuid_valid) {
                        mem_copy(g_orig_uuid_raw, old16, 16);
                        g_orig_uuid_valid = 1;
                    }
                    mem_copy(g_derived_uuid_raw, raw16, 16);
                    g_derived_uuid_valid = 1;
                    mem_copy(g_sys_uuid_new, raw16, 16);
                    g_sys_uuid_new_ok = 1;
                    record_uuid_tokens(old16, raw16);
                    *applied += 1;
                } else {
                    r_s("patch type=1 handle=0x"); r_hex(s->handle, 4);
                    r_s(" system-uuid: (no UUID field at len="); r_dec(s->fmt[1]); r_s(") skipped\r\n");
                    *skipped += 1;
                }
            }
            if (g_fields & 1) {
                if (get_string(s, 0x19, orig, sizeof(orig)) && !is_placeholder(orig)) {
                    derive_pattern(seed, "system-sku", orig, val);
                    set_string_logged(s, 0x19, val, "system-sku", applied);
                } else {
                    r_s("patch type=1 handle=0x"); r_hex(s->handle, 4);
                    r_s(" system-sku: placeholder/empty original kept\r\n");
                    *skipped += 1;
                }
                if (get_string(s, 0x1A, orig, sizeof(orig)) && !is_placeholder(orig)) {
                    derive_family(seed, "system-family", orig, val);
                    set_string_logged(s, 0x1A, val, "system-family", applied);
                } else {
                    r_s("patch type=1 handle=0x"); r_hex(s->handle, 4);
                    r_s(" system-family: placeholder/empty original kept\r\n");
                    *skipped += 1;
                }
            }
        } else if (type == 2) {
            u32 idx = t2_idx++;
            if (g_fields & 16) {
                patch_indexed_string(s, seed, "baseboard-manufacturer", idx,
                                     0x04, "baseboard-manufacturer", applied, skipped);
                patch_indexed_string(s, seed, "baseboard-product", idx,
                                     0x05, "baseboard-product", applied, skipped);
                patch_indexed_string(s, seed, "baseboard-version", idx,
                                     0x06, "baseboard-version", applied, skipped);
                patch_indexed_string(s, seed, "baseboard-serial", idx,
                                     0x07, "baseboard-serial", applied, skipped);
                patch_indexed_string(s, seed, "baseboard-asset", idx,
                                     0x08, "baseboard-asset", applied, skipped);
            }
        } else if (type == 3) {
            u32 idx = t3_idx++;
            if (g_fields & 4) {
                // SMBIOS Type 3 Chassis: 0x04 Manufacturer, 0x05 Type (byte),
                // 0x06 Version, 0x07 Serial, 0x08 Asset Tag,
                // 0x0E OEM-defined DWORD (SMBIOS 2.7+).
                patch_indexed_string(s, seed, "chassis-manufacturer", idx,
                                     0x04, "chassis-manufacturer", applied, skipped);
                patch_indexed_string(s, seed, "chassis-version", idx,
                                     0x06, "chassis-version", applied, skipped);
                if ((u32)s->fmt[1] > 0x07) {
                    // v4.5.18: derive every non-empty chassis serial, including
                    // firmware placeholders ("Chassis Serial Number") that
                    // Windows reports as the chassis serial via WMI. Empty/
                    // unset stays untouched. Do not record placeholder text as
                    // a Type 11 OEM token so unrelated OEM strings are kept.
                    if (get_string(s, 0x07, orig, sizeof(orig)) && orig[0] != 0) {
                        if (idx == 0) {
                            derive_pattern(seed, "chassis-serial", orig, val);
                        } else {
                            char dom[64];
                            make_domain_occ(dom, "chassis-serial", idx);
                            derive_pattern(seed, dom, orig, val);
                        }
                        set_string_logged_opt(s, 0x07, val, "chassis-serial", applied,
                                              !is_placeholder(orig));
                    } else {
                        r_s("patch type=3 handle=0x"); r_hex(s->handle, 4);
                        r_s(" chassis-serial: empty/unset original kept\r\n");
                        *skipped += 1;
                    }
                }
                if ((u32)s->fmt[1] > 0x08) {
                    patch_indexed_string(s, seed, "chassis-asset", idx,
                                         0x08, "chassis-asset", applied, skipped);
                }
                if ((u32)s->fmt[1] >= 0x12) {
                    u8 oem[4];
                    int set = 0;
                    for (int k = 0; k < 4; ++k) {
                        oem[k] = s->fmt[0x0E + k];
                        if (oem[k] != 0x00 && oem[k] != 0xFF) set = 1;
                    }
                    if (set) {
                        u8 h[32];
                        u8 derived[4];
                        char dom[64];
                        make_domain_occ(dom, "chassis-oem", idx);
                        derive_hash(seed, dom, h);
                        mem_copy(derived, h, 4);
                        r_s("patch type=3 handle=0x"); r_hex(s->handle, 4);
                        r_s(" chassis-oem: 4-byte value updated\r\n");
                        mem_copy(s->fmt + 0x0E, derived, 4);
                        *applied += 1;
                    } else {
                        r_s("patch type=3 handle=0x"); r_hex(s->handle, 4);
                        r_s(" chassis-oem: unset (0/FF) kept\r\n");
                        *skipped += 1;
                    }
                } else {
                    r_s("patch type=3 handle=0x"); r_hex(s->handle, 4);
                    r_s(" chassis-oem: (field absent at len="); r_dec(s->fmt[1]); r_s(") skipped\r\n");
                    *skipped += 1;
                }
            }
        } else if (type == 4) {
            // Processor Manufacturer/Version + optional Serial/Asset/Part
            // strings at 0x07/0x10/0x20/0x21/0x22, plus coherent CPU profile
            // fields: Processor Family 0x06/Family2 0x28, ProcessorId CPUID
            // EAX+EDX at 0x08..0x0F, clocks 0x12/0x14/0x16, core/thread counts
            // 0x23..0x25 and 0x2A..0x2F.
            u32 idx = t4_idx++;
            if (g_fields & 32) {
                char orig_mfg[STR_MAX + 1] = {0};
                char orig_ver[STR_MAX + 1] = {0};
                get_string(s, 0x07, orig_mfg, sizeof(orig_mfg));
                get_string(s, 0x10, orig_ver, sizeof(orig_ver));
                patch_indexed_string(s, seed, "processor-manufacturer", idx,
                                     0x07, "processor-manufacturer", applied, skipped);
                patch_indexed_string(s, seed, "processor-version", idx,
                                     0x10, "processor-version", applied, skipped);
                patch_indexed_string(s, seed, "processor-serial", idx,
                                     0x20, "processor-serial", applied, skipped);
                patch_indexed_string(s, seed, "processor-asset", idx,
                                     0x21, "processor-asset", applied, skipped);
                patch_indexed_string(s, seed, "processor-part", idx,
                                     0x22, "processor-part", applied, skipped);
                const CPU_PROFILE *prof = (orig_ver[0] || orig_mfg[0])
                                              ? select_cpu_profile(seed, orig_ver, orig_mfg)
                                              : 0;
                if (prof) {
                    if ((u32)s->fmt[1] > 0x06) s->fmt[0x06] = prof->family_enum;
                    if ((u32)s->fmt[1] >= 0x10) {
                        wr32(s->fmt + 0x08, prof->signature);
                        wr32(s->fmt + 0x0C, prof->feature_edx);
                        *applied += 1;
                    }
                    if ((u32)s->fmt[1] >= 0x18) {
                        wr16(s->fmt + 0x12, 100);
                        wr16(s->fmt + 0x14, prof->max_mhz);
                        wr16(s->fmt + 0x16, prof->base_mhz);
                        *applied += 1;
                    }
                    if ((u32)s->fmt[1] >= 0x26) {
                        s->fmt[0x23] = (u8)(prof->cores > 255 ? 255 : prof->cores);
                        s->fmt[0x24] = s->fmt[0x23];
                        s->fmt[0x25] = (u8)(prof->threads > 255 ? 255 : prof->threads);
                        *applied += 1;
                    }
                    if ((u32)s->fmt[1] >= 0x2A) {
                        wr16(s->fmt + 0x28, prof->family2_enum);
                        *applied += 1;
                    }
                    if ((u32)s->fmt[1] >= 0x30) {
                        wr16(s->fmt + 0x2A, prof->cores);
                        wr16(s->fmt + 0x2C, prof->cores);
                        wr16(s->fmt + 0x2E, prof->threads);
                        *applied += 1;
                    }
                    if ((u32)s->fmt[1] > 0x07) {
                        set_string_logged_opt(s, 0x07, prof->manufacturer,
                                              "cpu-manufacturer", applied, 0);
                    }
                    if ((u32)s->fmt[1] > 0x10) {
                        char brand[STR_MAX + 1];
                        derive_cpu_brand(seed, orig_ver, orig_mfg, brand, sizeof(brand));
                        set_string_logged_opt(s, 0x10, brand, "cpu-version", applied, 0);
                    }
                }
            }
        } else if (type == 7) {
            if ((g_fields & 32) && cpu_prof && (u32)s->fmt[1] >= 0x1B) {
                u16 cfg = rd16(s->fmt + 0x05);
                u32 level = (u32)(cfg & 0x7u);
                u32 kb = level == 1 ? cpu_prof->l1_kb
                                     : (level == 2 ? cpu_prof->l2_kb
                                                   : (level == 3 ? cpu_prof->l3_kb : 0));
                if (kb != 0) {
                    wr16(s->fmt + 0x07, cache_size_word(kb));
                    wr16(s->fmt + 0x09, cache_size_word(kb));
                    wr32(s->fmt + 0x13, cache_size_dword(kb));
                    wr32(s->fmt + 0x17, cache_size_dword(kb));
                    r_s("patch type=7 handle=0x"); r_hex(s->handle, 4);
                    r_s(" cache level="); r_dec(level);
                    r_s(" size_kb="); r_dec(kb); r_s(" derived\r\n");
                    *applied += 1;
                }
            }
        } else if (type == 22) {
            // Portable Battery: 0x05 Manufacturer, 0x07 Serial Number,
            // 0x08 Device Name (optional strings). Serial keeps established
            // skip accounting; newer fields keep placeholders silently.
            u32 idx = t22_idx++;
            if ((g_fields & 128) && (u32)s->fmt[1] > 0x07) {
                patch_optional_string(s, seed, "battery-manufacturer", idx,
                                      0x05, "battery-manufacturer", applied);
                patch_indexed_string(s, seed, "battery-serial", idx,
                                     0x07, "battery-serial", applied, skipped);
                patch_optional_string(s, seed, "battery-device", idx,
                                      0x08, "battery-device", applied);
            }
        } else if (type == 30) {
            // Out-of-Band Remote Access: 0x04 Manufacturer Name string.
            u32 idx = t30_idx++;
            if (g_fields & 128)
                patch_optional_string(s, seed, "oob-manufacturer", idx,
                                      0x04, "oob-manufacturer", applied);
        } else if (type == 39) {
            // System Power Supply: 0x07 Manufacturer, 0x08 Serial Number,
            // 0x09 Asset Tag, 0x0A Model Part Number, 0x0B Revision Level.
            u32 idx = t39_idx++;
            if (g_fields & 128) {
                patch_optional_string(s, seed, "power-supply-manufacturer", idx,
                                      0x07, "power-supply-manufacturer", applied);
                patch_optional_string(s, seed, "power-supply-serial", idx,
                                      0x08, "power-supply-serial", applied);
                patch_optional_string(s, seed, "power-supply-asset", idx,
                                      0x09, "power-supply-asset", applied);
                patch_optional_string(s, seed, "power-supply-part", idx,
                                      0x0A, "power-supply-part", applied);
                patch_optional_string(s, seed, "power-supply-revision", idx,
                                      0x0B, "power-supply-revision", applied);
            }
        } else if (type == 43) {
            // TPM Device: 0x12 Description string and OEM-defined DWORD at 0x1B
            // (when set). Vendor ID/spec/firmware bytes stay hardware/firmware.
            u32 idx = t43_idx++;
            if (g_fields & 128) {
                patch_optional_string(s, seed, "tpm-description", idx,
                                      0x12, "tpm-description", applied);
                patch_optional_dword(s, seed, "tpm-oem", idx,
                                     0x1B, "tpm-oem", applied);
            }
        } else if (type == 17) {
            // Only populated memory devices (Size at 0x0C != 0) are patched and
            // indexed; OEM tables often list empty slots as Type 17 with Size 0.
            u16 msize = ((u32)s->fmt[1] >= 0x0E) ? (u16)((u16)s->fmt[0x0C] | ((u16)s->fmt[0x0D] << 8)) : 0;
            if (g_fields & 8) {
                if (msize == 0) {
                    r_s("patch type=17 handle=0x"); r_hex(s->handle, 4);
                    r_s(" memory-device: empty slot (size=0) skipped\r\n");
                    *skipped += 1;
                } else {
                    // All Type 17 device-identity strings share this DIMM index.
                    // Capacity/speed/voltage/technology and slot locator labels
                    // are preserved (topology/performance, not unique identity).
                    patch_mem_string(s, seed, "memory-manufacturer", mem_idx, 0x17,
                                     "memory-manufacturer", applied, skipped);
                    patch_mem_string(s, seed, "memory-serial", mem_idx, 0x18,
                                     "memory-serial", applied, skipped);
                    patch_mem_string(s, seed, "memory-asset", mem_idx, 0x19,
                                     "memory-asset", applied, skipped);
                    patch_mem_string(s, seed, "memory-part", mem_idx, 0x1A,
                                     "memory-part", applied, skipped);
                    patch_mem_string(s, seed, "memory-firmware", mem_idx, 0x2B,
                                     "memory-firmware", applied, skipped);
                    patch_mem_id16(s, seed, "memory-mfg-id", mem_idx, 0x2C,
                                   "memory-mfg-id", applied);
                    patch_mem_id16(s, seed, "memory-prod-id", mem_idx, 0x2E,
                                   "memory-prod-id", applied);
                    patch_mem_id16(s, seed, "memory-ctrl-mfg-id", mem_idx, 0x30,
                                   "memory-ctrl-mfg-id", applied);
                    patch_mem_id16(s, seed, "memory-ctrl-prod-id", mem_idx, 0x32,
                                   "memory-ctrl-prod-id", applied);
                    mem_idx++;
                }
            } else if (msize != 0) {
                mem_idx++;
            }
        }
    }
    if (g_counts[2] == 0) {
        r_s("patch type=2 (baseboard): no structure in this firmware table, skipped\r\n");
        *skipped += 1;
    }
    if (g_counts[17] == 0) {
        r_s("patch type=17 (memory device): no structure in this firmware table, skipped\r\n");
        *skipped += 1;
    }
    patch_oem_strings(applied);
    return mem_idx;
}

static EPS g_eps3;
static EPS g_eps2;

// Build a new SMBIOS3 entry point from the original bytes.
static void build_eps3(const EPS *orig, u64 table_addr, u32 table_size, u8 *out) {
    mem_copy(out, orig->raw, orig->raw_len);
    wr32(out + 0x0C, table_size);
    wr64(out + 0x10, table_addr);
    u32 len = (out[6] >= 0x18 && out[6] <= orig->raw_len) ? out[6] : 0x18;
    out[5] = 0;
    u8 sum = 0;
    for (u32 i = 0; i < len; ++i) sum = (u8)(sum + out[i]);
    out[5] = (u8)(0x100 - sum);
}

// Build a new SMBIOS 2.x entry point from the original bytes.
static void build_eps2(const EPS *orig, u32 table_addr, u32 table_size, u16 nstruct, u8 *out) {
    mem_copy(out, orig->raw, orig->raw_len);
    wr16(out + 0x16, (u16)table_size);
    wr32(out + 0x18, table_addr);
    wr16(out + 0x1C, nstruct);
    out[4] = 0;
    u8 s1 = 0;
    for (u32 i = 0; i < 16; ++i) s1 = (u8)(s1 + out[i]);
    out[4] = (u8)(0x100 - s1);
    out[0x15] = 0;
    u8 s2 = 0;
    for (u32 i = 0x10; i <= 0x1E; ++i) s2 = (u8)(s2 + out[i]);
    out[0x15] = (u8)(0x100 - s2);
}

// Keep the EFI SystemUUID NVRAM variable coherent with the patched SMBIOS
// Type 1 UUID (detectors compare the two; mismatch is a definitive indicator).
// Only existing variables are updated using their original attributes; absent
// or read-only firmware variables are left alone and reported as a residual.
// In probe mode the original SMBIOS UUID is written back (restore path).
static void sync_efi_system_uuid(SYSTEM_TABLE *ST, const char *mode) {
    const u8 *target = 0;
    if (s_eq(mode, "patch") && g_sys_uuid_new_ok) target = g_sys_uuid_new;
    else if (g_sys_uuid_orig_ok) target = g_sys_uuid_orig;
    else return;
    if (!ST || !ST->RuntimeServices) {
        r_s("efi_system_uuid: present=0 updated=0 reason=no_runtime\r\n");
        return;
    }
    RUNTIME_SERVICES *rt = (RUNTIME_SERVICES *)ST->RuntimeServices;
    if (!rt->GetVariable || !rt->SetVariable) {
        r_s("efi_system_uuid: present=0 updated=0 reason=no_service\r\n");
        return;
    }
    u32 attrs = 0;
    UINTN sz = 16;
    u8 cur[16];
    EFI_STATUS gs = rt->GetVariable((u16 *)kSystemUuidName, &gEfiGlobalVariableGuid,
                                    &attrs, &sz, cur);
    if (gs != EFI_SUCCESS || sz != 16) {
        u8 cur64[64];
        UINTN sz64 = 64;
        attrs = 0;
        gs = rt->GetVariable((u16 *)kSystemUuidName, &gEfiGlobalVariableGuid,
                             &attrs, &sz64, cur64);
        if (gs != EFI_SUCCESS || sz64 != 16) {
            r_s("efi_system_uuid: present=0 updated=0\r\n");
            return;
        }
        mem_copy(cur, cur64, 16);
    }
    if (mem_cmp(cur, target, 16) == 0) {
        r_s("efi_system_uuid: present=1 matches=1 updated=0\r\n");
        return;
    }
    EFI_STATUS ss = rt->SetVariable((u16 *)kSystemUuidName, &gEfiGlobalVariableGuid,
                                    attrs, 16, (void *)target);
    r_s("efi_system_uuid: present=1 matches=0 updated=");
    r_s(ss == EFI_SUCCESS ? "1" : "0");
    r_s("\r\n");
}

// ---------------------------------------------------------------------------
// SystemUUID NVRAM variable synchronization (SMBIOS Type 1 UUID cross-check)
// ---------------------------------------------------------------------------
static const u16 kNvramSystemUuid[] = L"SystemUUID";

static int nvram_read_uuid(SYSTEM_TABLE *ST, u8 out[16], u32 *out_len, u32 *out_attrs) {
    if (!ST || !ST->RuntimeServices) return -1;
    RUNTIME_SERVICES *rt = (RUNTIME_SERVICES *)ST->RuntimeServices;
    if (!rt->GetVariable) return -1;
    u8 buf[64];
    UINTN sz = sizeof(buf);
    u32 attrs = 0;
    EFI_STATUS st = rt->GetVariable((u16 *)kNvramSystemUuid, &gEfiGlobalVariableGuid,
                                    &attrs, &sz, buf);
    if (st != EFI_SUCCESS) return -2;
    if (out_len) *out_len = (u32)sz;
    if (out_attrs) *out_attrs = attrs;
    if (sz >= 16 && out) mem_copy(out, buf, 16);
    return 0;
}

static int nvram_write_uuid(SYSTEM_TABLE *ST, const u8 *raw16, u32 attrs) {
    if (!ST || !ST->RuntimeServices) return -1;
    RUNTIME_SERVICES *rt = (RUNTIME_SERVICES *)ST->RuntimeServices;
    if (!rt->SetVariable) return -1;
    if (!raw16) {
        EFI_STATUS st = rt->SetVariable((u16 *)kNvramSystemUuid, &gEfiGlobalVariableGuid,
                                        0, 0, 0);
        return (st == EFI_SUCCESS) ? 0 : -2;
    }
    if (!attrs) attrs = 0x7u; // NV | BS | RT
    EFI_STATUS st = rt->SetVariable((u16 *)kNvramSystemUuid, &gEfiGlobalVariableGuid,
                                    attrs, 16, (void *)raw16);
    return (st == EFI_SUCCESS) ? 0 : -2;
}

static void sync_system_uuid_nvram(SYSTEM_TABLE *ST, int is_patch) {
    if (!g_nvram) { r_s("nvram_systemuuid=disabled by config\r\n"); return; }
    u8 cur[16];
    u32 cur_len = 0, cur_attrs = 0;
    int cur_ok = (nvram_read_uuid(ST, cur, &cur_len, &cur_attrs) == 0);
    if (is_patch) {
        if (!g_derived_uuid_valid) {
            r_s("nvram_systemuuid=skipped (UUID field not patched)\r\n");
            return;
        }
        if (!g_orig_nvram_valid && !g_orig_nvram_absent) {
            if (cur_ok && cur_len >= 16) {
                int lay = 1;
                if (g_orig_uuid_valid) {
                    if (mem_cmp(cur, g_orig_uuid_raw, 16) == 0) lay = 1;
                    else {
                        u8 std_old[16];
                        uuid_le_to_std_bytes(g_orig_uuid_raw, std_old);
                        if (mem_cmp(cur, std_old, 16) == 0) lay = 2;
                    }
                }
                if (config_append_orig_nvram(cur, 0, lay)) r_s("nvram_backup=saved\r\n");
                else r_s("nvram_backup=save_failed\r\n");
            } else {
                if (config_append_orig_nvram(0, 1, 1)) r_s("nvram_backup=saved_absent\r\n");
                else r_s("nvram_backup=save_failed\r\n");
            }
        }
        u8 want[16];
        uuid_prepare_nvram(g_orig_uuid_valid ? g_orig_uuid_raw : 0,
                           (cur_ok && cur_len == 16) ? cur : 0,
                           cur_ok ? cur_len : 0, g_derived_uuid_raw,
                           g_orig_nvram_layout, want);
        if (cur_ok && cur_len == 16 && mem_cmp(cur, want, 16) == 0) {
            r_s("nvram_systemuuid=unchanged (matches derived SMBIOS UUID)\r\n");
            return;
        }
        u32 attrs = cur_ok ? cur_attrs : 0x7u;
        if (attrs == 0) attrs = 0x7u;
        if (nvram_write_uuid(ST, want, attrs) != 0) {
            r_s("nvram_systemuuid=write_failed (firmware variable read-only/protected)\r\n");
            return;
        }
        u8 chk[16];
        u32 cklen = 0;
        if (nvram_read_uuid(ST, chk, &cklen, 0) == 0 && cklen >= 16 &&
            mem_cmp(chk, want, 16) == 0)
            r_s("nvram_systemuuid=updated+verified\r\n");
        else
            r_s("nvram_systemuuid=updated (verify readback unavailable)\r\n");
        return;
    }
    if (!g_orig_nvram_valid && !g_orig_nvram_absent) {
        r_s("nvram_systemuuid=unchanged (no restore backup)\r\n");
        return;
    }
    if (g_orig_nvram_absent) {
        if (!cur_ok) { r_s("nvram_systemuuid=restored_absent (already absent)\r\n"); return; }
        if (nvram_write_uuid(ST, 0, 0) == 0) r_s("nvram_systemuuid=restored_absent\r\n");
        else r_s("nvram_systemuuid=restore_failed (firmware variable protected)\r\n");
        return;
    }
    if (cur_ok && cur_len == 16 && mem_cmp(cur, g_orig_nvram_raw, 16) == 0) {
        r_s("nvram_systemuuid=original (unchanged)\r\n");
        return;
    }
    u32 attrs = cur_ok ? cur_attrs : 0x7u;
    if (attrs == 0) attrs = 0x7u;
    if (nvram_write_uuid(ST, g_orig_nvram_raw, attrs) == 0) r_s("nvram_systemuuid=restored\r\n");
    else r_s("nvram_systemuuid=restore_failed (firmware variable protected)\r\n");
}

// ---------------------------------------------------------------------------
// ACPI config-table patch (copy-on-write namespace installed as new RSDP)
// ---------------------------------------------------------------------------
static void run_acpi_patch(SYSTEM_TABLE *ST, const char *seed) {
    r_s("acpi: ");
    if (!g_acpi) { r_s("disabled by config\r\n"); return; }
    void *rsdp20 = 0, *rsdp10 = 0;
    for (u64 i = 0; i < ST->NumberOfTableEntries; ++i) {
        CONFIG_TABLE *e = &ST->ConfigurationTable[i];
        if (mem_cmp(&e->VendorGuid, &gAcpi20Guid, 16) == 0 && e->VendorTable) rsdp20 = e->VendorTable;
        if (mem_cmp(&e->VendorGuid, &gAcpi10Guid, 16) == 0 && e->VendorTable) rsdp10 = e->VendorTable;
    }
    void *rsdp = rsdp20 ? rsdp20 : rsdp10;
    if (!rsdp) { r_s("absent (no ACPI configuration table)\r\n"); return; }
    ACPI_PATCH_RESULT tmp;
    int r = acpi_patch_build(seed, (const u8 *)rsdp, 64, 0, 0, 0, &tmp);
    if (r != 1 || tmp.required_size == 0 || tmp.required_size > ACPI_MAX_TOTAL_LEN) {
        r_s("namespace rejected rc="); r_dec((u64)(long long)r); r_s("\r\n");
        return;
    }
    u32 pages = (tmp.required_size + 4095u) / 4096u;
    u64 mem = 0xFFFFF000ULL;
    EFI_STATUS st = g_bs->AllocatePages(1, 6, (UINTN)pages, &mem); // MaxAddress, runtime
    if (st != EFI_SUCCESS || mem == 0 || mem + (u64)pages * 4096ULL > 0x100000000ULL) {
        r_s("alloc_failed rc=0x"); r_hex((u64)st, 16); r_s("\r\n");
        if (st == EFI_SUCCESS && mem) g_bs->FreePages(mem, (UINTN)pages);
        return;
    }
    ACPI_PATCH_RESULT res;
    r = acpi_patch_build(seed, (const u8 *)rsdp, 64, (u8 *)(UINTN)mem,
                         pages * 4096u, mem, &res);
    if (r != 0 || !res.validation_ok) {
        r_s("patch_build_failed rc="); r_dec((u64)(long long)r); r_s(" (original namespace kept)\r\n");
        g_bs->FreePages(mem, (UINTN)pages);
        return;
    }
    void *new_rsdp = (void *)(UINTN)res.rsdp_new_addr;
    int bad = 0;
    if (rsdp20) {
        EFI_STATUS ir = g_bs->InstallConfigurationTable(&gAcpi20Guid, new_rsdp);
        if (ir != EFI_SUCCESS) bad = 1;
    }
    if (!bad && rsdp10) {
        EFI_STATUS ir = g_bs->InstallConfigurationTable(&gAcpi10Guid, new_rsdp);
        if (ir != EFI_SUCCESS) bad = 1;
    }
    if (bad) {
        if (rsdp20) g_bs->InstallConfigurationTable(&gAcpi20Guid, rsdp20);
        if (rsdp10) g_bs->InstallConfigurationTable(&gAcpi10Guid, rsdp10);
        r_s("install_failed (original namespace kept)\r\n");
        g_bs->FreePages(mem, (UINTN)pages);
        return;
    }
    void *cur20 = 0, *cur10 = 0;
    for (u64 i = 0; i < ST->NumberOfTableEntries; ++i) {
        CONFIG_TABLE *e = &ST->ConfigurationTable[i];
        if (mem_cmp(&e->VendorGuid, &gAcpi20Guid, 16) == 0) cur20 = e->VendorTable;
        if (mem_cmp(&e->VendorGuid, &gAcpi10Guid, 16) == 0) cur10 = e->VendorTable;
    }
    if ((rsdp20 && cur20 != new_rsdp) || (rsdp10 && cur10 != new_rsdp)) {
        if (rsdp20) g_bs->InstallConfigurationTable(&gAcpi20Guid, rsdp20);
        if (rsdp10) g_bs->InstallConfigurationTable(&gAcpi10Guid, rsdp10);
        r_s("verify_failed (original namespace restored)\r\n");
        return;
    }
    r_s("patched tables="); r_dec((u64)res.ntables);
    r_s(" oem_fields="); r_dec((u64)res.identity_patched);
    r_s(" msdm="); r_dec((u64)res.msdm_patched);
    r_s(" slic="); r_dec((u64)res.slic_tables);
    r_s(" pnp="); r_dec((u64)res.aml_pnp_patched);
    r_s(" dsdt="); r_dec((u64)res.dsdt_present);
    r_s(" xsdt="); r_dec((u64)res.xsdt_present);
    r_s(" rsdt="); r_dec((u64)res.rsdt_present);
    r_s(" verify=ok\r\n");
}

// Opt-in TPM2 ACPI hiding (tpm=hide)
// ---------------------------------------------------------------------------
static u8 acpi_sum(const u8 *p, u32 n) {
    u8 s = 0;
    for (u32 i = 0; i < n; ++i) s = (u8)(s + p[i]);
    return s;
}

static void acpi_fix_checksum(u8 *p, u32 n, u32 off) {
    p[off] = 0;
    p[off] = (u8)(0x100 - acpi_sum(p, n));
}

typedef int (*AcpiSigReader)(u64 addr, u8 sig[4]);

static int acpi_sig_from_memory(u64 addr, u8 sig[4]) {
    if (addr == 0) return 0;
    mem_copy(sig, (const void *)(UINTN)addr, 4);
    return 1;
}

// Build a relocated ACPI root table (XSDT or RSDT) without TPM2/TCPA entries
// and a matching RSDP. Pure helper (no firmware calls) so host vectors can
// validate checksums/bounds; returns 0 on success, negative on invalid input.
static int acpi_strip_tpm2_impl(const u8 *rsdp, u32 rsdp_len, const u8 *root_override,
                                AcpiSigReader read_sig,
                                u8 *out_rsdp, u32 out_rsdp_cap,
                                u8 *out_tbl, u32 out_tbl_cap, u64 out_tbl_addr,
                                u32 *out_tbl_len, u32 *removed_count) {
    if (!read_sig) read_sig = acpi_sig_from_memory;
    if (!rsdp || !out_rsdp || !out_tbl || !out_tbl_len || !removed_count) return -1;
    *out_tbl_len = 0;
    *removed_count = 0;
    if (rsdp_len < 20 || mem_cmp(rsdp, "RSD PTR ", 8) != 0) return -2;
    const u8 rev = rsdp[15];
    const u32 rlen = (rev >= 2) ? rd32(rsdp + 20) : 20;
    if (rev >= 2 && (rlen < 36 || rlen > 64 || rlen > rsdp_len)) return -3;
    if (acpi_sum(rsdp, 20) != 0) return -4;
    if (rev >= 2 && acpi_sum(rsdp, rlen) != 0) return -5;

    int use_xsdt = 0;
    u64 tbl_addr = 0;
    if (rev >= 2) {
        const u64 x = rd64(rsdp + 24);
        if (x != 0) {
            use_xsdt = 1;
            tbl_addr = x;
        }
    }
    if (!use_xsdt) {
        tbl_addr = (u64)rd32(rsdp + 16);
        if (tbl_addr == 0) return -6;
    }
    if (out_tbl_addr == 0 || (!use_xsdt && out_tbl_addr > 0xFFFFFFFFULL)) return -7;

    const u8 *tbl = root_override ? root_override : (const u8 *)(UINTN)tbl_addr;
    const u32 entry_sz = use_xsdt ? 8 : 4;
    if (use_xsdt) {
        if (mem_cmp(tbl, "XSDT", 4) != 0) return -8;
    } else {
        if (mem_cmp(tbl, "RSDT", 4) != 0) return -8;
    }
    const u32 tbl_len = rd32(tbl + 4);
    if (tbl_len < 36 || tbl_len > 0x10000) return -9;
    if (((tbl_len - 36) % entry_sz) != 0) return -10;
    if (acpi_sum(tbl, tbl_len) != 0) return -11;

    const u32 entries = (tbl_len - 36) / entry_sz;
    u32 kept = 0;
    u32 removed = 0;
    if (36 > out_tbl_cap) return -12;
    mem_copy(out_tbl, tbl, 36);
    for (u32 i = 0; i < entries; ++i) {
        const u8 *ep = tbl + 36 + i * entry_sz;
        const u64 dst_addr = use_xsdt ? rd64(ep) : (u64)rd32(ep);
        int is_tpm = 0;
        if (dst_addr != 0) {
            u8 sig[4];
            if (read_sig(dst_addr, sig) &&
                (mem_cmp(sig, "TPM2", 4) == 0 || mem_cmp(sig, "TCPA", 4) == 0)) {
                is_tpm = 1;
            }
        }
        if (is_tpm) {
            removed++;
            continue;
        }
        if (36 + (kept + 1) * entry_sz > out_tbl_cap) return -13;
        mem_copy(out_tbl + 36 + kept * entry_sz, ep, entry_sz);
        kept++;
    }
    const u32 new_len = 36 + kept * entry_sz;
    wr32(out_tbl + 4, new_len);
    acpi_fix_checksum(out_tbl, new_len, 9);
    *out_tbl_len = new_len;
    *removed_count = removed;

    const u32 need = (rev >= 2) ? rlen : 20;
    if (need > out_rsdp_cap) return -14;
    mem_copy(out_rsdp, rsdp, need);
    if (use_xsdt) {
        wr64(out_rsdp + 24, out_tbl_addr);
        if (rev >= 2) {
            // Keep the RSDT pointer consistent too when present.
            wr32(out_rsdp + 16, 0);
        }
    } else {
        if (out_tbl_addr > 0xFFFFFFFFULL) return -15;
        wr32(out_rsdp + 16, (u32)out_tbl_addr);
        if (rev >= 2) wr64(out_rsdp + 24, 0);
    }
    acpi_fix_checksum(out_rsdp, 20, 8);
    if (rev >= 2) acpi_fix_checksum(out_rsdp, rlen, 32);
    return 0;
}

static int acpi_strip_tpm2(const u8 *rsdp, u32 rsdp_len,
                           u8 *out_rsdp, u32 out_rsdp_cap,
                           u8 *out_tbl, u32 out_tbl_cap, u64 out_tbl_addr,
                           u32 *out_tbl_len, u32 *removed_count) {
    return acpi_strip_tpm2_impl(rsdp, rsdp_len, 0, acpi_sig_from_memory,
                                out_rsdp, out_rsdp_cap, out_tbl, out_tbl_cap,
                                out_tbl_addr, out_tbl_len, removed_count);
}

static void hide_tpm2_acpi(SYSTEM_TABLE *ST) {
    void *rsdp20 = 0;
    void *rsdp10 = 0;
    if (ST && ST->ConfigurationTable) {
        for (u64 i = 0; i < ST->NumberOfTableEntries; ++i) {
            CONFIG_TABLE *e = &ST->ConfigurationTable[i];
            if (mem_cmp(&e->VendorGuid, &gAcpi20Guid, 16) == 0 && e->VendorTable) rsdp20 = e->VendorTable;
            if (mem_cmp(&e->VendorGuid, &gAcpi10Guid, 16) == 0 && e->VendorTable) rsdp10 = e->VendorTable;
        }
    }
    const u8 *rsdp = (const u8 *)(rsdp20 ? rsdp20 : rsdp10);
    if (!rsdp) {
        r_s("tpm2_hide=skipped (no ACPI configuration table)\r\n");
        return;
    }
    if (!g_bs || !g_bs->AllocatePages || !g_bs->InstallConfigurationTable) {
        r_s("tpm2_hide=skipped (boot services unavailable)\r\n");
        return;
    }
    const u32 pages = 17; // 64 KiB table cap + 4 KiB RSDP/runtime area
    u64 mem = 0xFFFFFFFFULL & ~0xFFFULL;
    EFI_STATUS st = g_bs->AllocatePages(1, 6 /* EfiRuntimeServicesData */, pages, &mem);
    if (st != EFI_SUCCESS || mem == 0) {
        r_s("tpm2_hide=failed (AllocatePages rc=0x"); r_hex((u64)st, 16); r_s(")\r\n");
        return;
    }
    u8 *blk = (u8 *)(UINTN)mem;
    mem_zero(blk, pages * 4096);
    u8 *out_tbl = blk;
    const u32 out_tbl_cap = 0xF000;
    u8 *out_rsdp = blk + out_tbl_cap;
    const u32 out_rsdp_cap = 0x1000;
    u32 out_len = 0;
    u32 removed = 0;
    const u32 in_len = (rsdp[15] >= 2) ? rd32(rsdp + 20) : 20;
    int rc = acpi_strip_tpm2(rsdp, in_len, out_rsdp, out_rsdp_cap, out_tbl, out_tbl_cap,
                             (u64)(UINTN)out_tbl, &out_len, &removed);
    if (rc != 0) {
        r_s("tpm2_hide=skipped (acpi_parse rc="); r_dec((u64)(-rc)); r_s(")\r\n");
        return;
    }
    if (removed == 0) {
        r_s("tpm2_hide=no_tpm2_acpi_table\r\n");
        return;
    }
    EFI_STATUS ir20 = EFI_SUCCESS;
    EFI_STATUS ir10 = EFI_SUCCESS;
    if (rsdp20) ir20 = g_bs->InstallConfigurationTable(&gAcpi20Guid, out_rsdp);
    if (rsdp10) ir10 = g_bs->InstallConfigurationTable(&gAcpi10Guid, out_rsdp);
    r_s("tpm2_hide=stripped removed="); r_dec(removed);
    r_s(" table=0x"); r_hex((u64)(UINTN)out_tbl, 16);
    r_s(" len=0x"); r_hex(out_len, 4);
    r_s(" rsdp=0x"); r_hex((u64)(UINTN)out_rsdp, 16);
    r_s(" rc20=0x"); r_hex((u64)ir20, 16);
    r_s(" rc10=0x"); r_hex((u64)ir10, 16);
    r_s("\r\n");
}

// ---------------------------------------------------------------------------
// Entry point
// ---------------------------------------------------------------------------
EFI_STATUS UefiMain(EFI_HANDLE ImageHandle, SYSTEM_TABLE *ST) {
    r_reset();
    r_s("system firmware configuration app v1\r\n");

    EFI_STATUS st = open_root(ST, ImageHandle);
    r_s("open_root rc="); r_dec((u64)st); r_s("\r\n");
    if (st != 0) return st;

    char mode[16];
    char seed[64];
    load_config(mode, sizeof(mode), seed, sizeof(seed));
    int is_patch = s_eq(mode, "patch") ? 1 : 0;
    int is_copy = s_eq(mode, "copy") ? 1 : 0;
    int seed_ok = seed_text_valid(seed, s_len(seed));
    // Remove stale diagnostic files from earlier boots/staging versions before
    // doing anything else; only opt-in diagnostics are recreated below.
    remove_diag_files();
    r_s("mode="); r_s(mode); r_s(is_patch ? " (patch)" : (is_copy ? " (copy)" : " (probe)")); r_s("\r\n");
    r_s("seed_present="); r_s(seed_ok ? "1" : "0"); r_s("\r\n");
    r_s("fields=0x"); r_hex((u64)g_fields, 2); r_s("\r\n");
    r_s("acpi="); r_dec((u64)g_acpi); r_s(" acpi_msdm="); r_dec((u64)g_acpi_msdm);
    r_s(" acpi_pnp="); r_dec((u64)g_acpi_pnp); r_s(" nvram="); r_dec((u64)g_nvram); r_s("\r\n");
    r_s("tpm="); r_s(g_tpm_hide ? "hide" : "normal"); r_s("\r\n");
    r_s("chain="); r_s(g_chain ? "windows" : "skip"); r_s(" report="); r_dec((u64)g_report);
    r_s(" rawdump="); r_dec((u64)g_rawdump); r_s("\r\n");
    r_s("config_file="); r_s(g_cfg_found ? "found" : "missing (defaults used)"); r_s(" seed_valid="); r_s(seed_ok ? "1" : "0"); r_s("\r\n");
    r_s("sha256_selftest="); r_s(sha256_selftest() ? "ok" : "FAILED"); r_s("\r\n");

    // Locate SMBIOS configuration tables.
    mem_zero(&g_eps3, sizeof(g_eps3));
    mem_zero(&g_eps2, sizeof(g_eps2));
    void *vt3 = 0;
    void *vt2 = 0;
    r_s("config_tables="); r_dec((u64)ST->NumberOfTableEntries); r_s("\r\n");
    for (u64 i = 0; i < ST->NumberOfTableEntries; ++i) {
        CONFIG_TABLE *e = &ST->ConfigurationTable[i];
        if (mem_cmp(&e->VendorGuid, &gSmbios3Guid, 16) == 0 && e->VendorTable) {
            vt3 = e->VendorTable;
            eps3_parse((const u8 *)e->VendorTable, &g_eps3);
        } else if (mem_cmp(&e->VendorGuid, &gSmbios2Guid, 16) == 0 && e->VendorTable) {
            vt2 = e->VendorTable;
            eps2_parse((const u8 *)e->VendorTable, &g_eps2);
        }
    }
    r_s("GUID SMBIOS3_TABLE "); r_guid(&gSmbios3Guid); r_s(" -> 0x"); r_hex((u64)vt3, 16); r_s("\r\n");
    r_s("GUID SMBIOS_TABLE  "); r_guid(&gSmbios2Guid); r_s(" -> 0x"); r_hex((u64)vt2, 16); r_s("\r\n");
    report_eps("eps SMBIOS3_TABLE_GUID", &g_eps3);
    report_eps("eps SMBIOS_TABLE_GUID ", &g_eps2);

    // Choose the source table: SMBIOS3 if usable, else 2.x.
    int have3 = (g_eps3.present && g_eps3.anchor_ok && g_eps3.checksum_ok && g_eps3.table_addr != 0) ? 1 : 0;
    int have2 = (g_eps2.present && g_eps2.anchor_ok && g_eps2.checksum_ok && g_eps2.table_addr != 0) ? 1 : 0;
    EPS src;
    mem_zero(&src, sizeof(src));
    const char *src_name = "none";
    u32 in_size = 0;
    if (have3) {
        src = g_eps3;
        src_name = "smbios3";
        in_size = src.max_size;
    } else if (have2) {
        src = g_eps2;
        src_name = "smbios2";
        in_size = src.max_size;
    }
    int fail = 0;
    if ((is_patch || is_copy) && !seed_ok) {
        r_s("error: patch/copy requires a valid seed (1-63 printable ASCII chars)\r\n");
        fail = 1;
    }
    if (!fail && !have3 && !have2) {
        r_s("error: no usable SMBIOS configuration table\r\n");
        fail = 1;
    }
    if (!fail && in_size > RAW_CAP) in_size = RAW_CAP;
    if (!fail && in_size < 4) {
        r_s("error: table size too small\r\n");
        fail = 1;
    }
    if (!fail && src.table_addr == 0) {
        r_s("error: null table address\r\n");
        fail = 1;
    }
    if (!fail) {
        r_s("selected_source="); r_s(src_name); r_s("\r\n");
        mem_copy(g_raw, (const void *)(UINTN)src.table_addr, in_size);
        int pr = parse_table(g_raw, in_size);
        r_s("parse rc="); r_dec((u64)(long long)pr); r_s("\r\n");
        if (pr != 0) {
            r_s("error: SMBIOS structure table parse failed\r\n");
            fail = 1;
        } else {
            capture_sys_uuid_orig();
        }
    }
    if (!fail) {
        report_counts("table_before");
        if (is_patch || is_copy) {
            u32 applied = 0, skipped = 0, dimms = 0;
            if (is_patch) {
                dimms = apply_patches(seed, &applied, &skipped);
            } else {
                r_s("copy: table content left unchanged (relocation self-test)\r\n");
            }
            r_s("patch_summary: dimms="); r_dec(dimms);
            r_s(" applied="); r_dec(applied); r_s(" skipped="); r_dec(skipped);
            r_s(" oem_string_tokens_scrubbed="); r_dec(g_oem_tokens_scrubbed); r_s("\r\n");

            // New table + entry points, allocated below 4 GiB so a SMBIOS 2.x
            // entry point can address the table with its 32-bit field.  Use
            // runtime-services data so the OS keeps the pages around.
            const u32 memtype = 6; // EfiRuntimeServicesData
            u32 pages = (in_size + 8192 + 4095) / 4096;
            u64 mem = 0xFFFFFF00ULL & ~0xFFFULL;
            st = g_bs->AllocatePages(1, memtype, (UINTN)pages, &mem); // AllocateMaxAddress
            int low_ok = (st == EFI_SUCCESS) ? 1 : 0;
            if (!low_ok) {
                mem = 0;
                st = g_bs->AllocatePages(0, memtype, (UINTN)pages, &mem);
            }
            if (st != EFI_SUCCESS || mem == 0) {
                r_s("error: AllocatePages failed rc=0x"); r_hex((u64)st, 16); r_s("\r\n");
                fail = 1;
            } else {
                u8 *blk = (u8 *)(UINTN)mem;
                mem_zero(blk, pages * 4096);
                u32 new_len = serialize_table(blk, pages * 4096 - 128);
                if (new_len == 0) {
                    r_s("error: serialize_table overflow\r\n");
                    fail = 1;
                } else {
                    u64 new_addr = mem;
                    r_s("rebuilt: size=0x"); r_hex(new_len, 4);
                    r_s(" old_size=0x"); r_hex(g_used, 4);
                    r_s(" addr=0x"); r_hex(new_addr, 16);
                    r_s(low_ok ? " low4g=1" : " low4g=0");
                    r_s(memtype == 6 ? " memtype=runtime" : " memtype=loader");
                    r_s("\r\n");
                    if (g_rawdump) {
                        EFI_STATUS lr = write_file(kRawAfterPath, blk, new_len);
                        r_s("write raw-after.bin rc="); r_dec((u64)lr); r_s("\r\n");
                    }

                    u8 *eps_blk = blk + pages * 4096 - 128;
                    if (g_eps3.present && g_eps3.anchor_ok) {
                        build_eps3(&g_eps3, new_addr, new_len, eps_blk);
                        EFI_STATUS ir = g_bs->InstallConfigurationTable(&gSmbios3Guid, eps_blk);
                        r_s("install SMBIOS3_TABLE_GUID rc=0x"); r_hex((u64)ir, 16);
                        r_s(" eps=0x"); r_hex((u64)(UINTN)eps_blk, 16);
                        r_s(" table=0x"); r_hex((u64)rd64(eps_blk + 0x10), 16);
                        r_s(" max_size=0x"); r_hex((u64)rd32(eps_blk + 0x0C), 8);
                        r_s(" cs=0x"); r_hex(eps_blk[5], 2);
                        u8 s = 0;
                        u8 el = (eps_blk[6] >= 0x18 && eps_blk[6] <= 64) ? eps_blk[6] : 24;
                        for (u32 i = 0; i < el; ++i) s = (u8)(s + eps_blk[i]);
                        r_s(" sum="); r_dec(s);
                        r_s("\r\n");
                        if (ir != EFI_SUCCESS) fail = 1;
                    } else {
                        r_s("install SMBIOS3_TABLE_GUID skipped (no SMBIOS3 entry point)\r\n");
                    }
                    if (g_eps2.present && g_eps2.anchor_ok) {
                        if (!low_ok || new_len > 0xFFFF || new_addr > 0xFFFFFFFFULL) {
                            r_s("install SMBIOS_TABLE_GUID skipped (not addressable in 32 bits)\r\n");
                        } else {
                            u8 *eps2_blk = eps_blk + 64;
                            build_eps2(&g_eps2, (u32)new_addr, new_len, (u16)g_nstruc, eps2_blk);
                            EFI_STATUS ir = g_bs->InstallConfigurationTable(&gSmbios2Guid, eps2_blk);
                            r_s("install SMBIOS_TABLE_GUID rc=0x"); r_hex((u64)ir, 16);
                            r_s(" eps=0x"); r_hex((u64)(UINTN)eps2_blk, 16);
                            r_s(" table=0x"); r_hex((u64)rd32(eps2_blk + 0x18), 8);
                            r_s(" len=0x"); r_hex((u64)rd16(eps2_blk + 0x16), 4);
                            r_s(" nstruct="); r_dec(rd16(eps2_blk + 0x1C));
                            r_s("\r\n");
                            if (ir != EFI_SUCCESS) fail = 1;
                        }
                    } else {
                        r_s("install SMBIOS_TABLE_GUID skipped (no SMBIOS 2.x entry point)\r\n");
                    }
                }
            }
            if (!fail) {
                // Confirm what the configuration table now holds.
                void *cur3 = 0, *cur2 = 0;
                for (u64 i = 0; i < ST->NumberOfTableEntries; ++i) {
                    CONFIG_TABLE *e = &ST->ConfigurationTable[i];
                    if (mem_cmp(&e->VendorGuid, &gSmbios3Guid, 16) == 0) cur3 = e->VendorTable;
                    if (mem_cmp(&e->VendorGuid, &gSmbios2Guid, 16) == 0) cur2 = e->VendorTable;
                }
                r_s("verify config tables: SMBIOS3=0x"); r_hex((u64)cur3, 16);
                r_s(" SMBIOS_TABLE=0x"); r_hex((u64)cur2, 16); r_s("\r\n");
            }
        }
        if (!fail && g_rawdump) {
            EFI_STATUS wrb = write_file(kRawBeforePath, g_raw, g_used);
            r_s("write raw-before.bin rc="); r_dec((u64)wrb); r_s("\r\n");
        }
        if (!fail && is_patch) {
            run_acpi_patch(ST, seed);
            sync_system_uuid_nvram(ST, 1);
        }
    }
    if (!is_patch && !is_copy) {
        sync_system_uuid_nvram(ST, 0);
        /* compatibility export: sync_efi_system_uuid(ST, is_patch ? "patch" : "probe"); robust sync_system_uuid_nvram above handles real flow */
    }

    if (g_tpm_hide) hide_tpm2_acpi(ST);

    if (fail) r_s("result=FAILED (firmware tables left unchanged)\r\n");
    else if (is_patch) r_s("result=OK (patched SMBIOS+ACPI tables installed)\r\n");
    else if (is_copy) r_s("result=OK (copied table installed)\r\n");
    else r_s("result=OK (probe only)\r\n");
    // Report output keeps UUID sync to summary booleans (present/matches/updated).
    if (g_chain) r_s("chainload: calling LoadImage/StartImage bootmgfw.efi\r\n");
    else r_s("chainload: skipped by config (returning to firmware)\r\n");
    if (g_report) {
        EFI_STATUS wr = write_file(kReportPath, g_rep, g_rep_len);
        if (wr != 0) return 0x10 + wr;
    }
    if (!g_chain) return EFI_SUCCESS;

    EFI_STATUS cr = chainload_windows(ImageHandle);
    return (cr == 0) ? 0 : (0x20 + cr);
}
