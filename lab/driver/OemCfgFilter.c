// OemCfgFilter.c - OemCfg Phase 4: DiskDrive class upper filter that spoofs the
// disk identity surfaces returned to user mode:
//
//   * IOCTL_STORAGE_QUERY_PROPERTY(StorageDeviceProperty):
//       SerialNumber -> format-preserving derived serial (same length/classes;
//         bounded manufacturer prefix kept, tail derived via
//         SHA-256("hwidlab/disk-pattern/v1/serial:" + seed + ":" + trimmed))
//       VendorId / ProductId -> derived tokens; ProductRevision -> canonical
//         per-disk 8-char revision token shared with every other storage surface
//   * IOCTL_STORAGE_QUERY_PROPERTY(StorageDeviceUniqueIdProperty /
//     StorageDeviceIdProperty): printable ASCII identifier runs -> same-length
//     derived tokens (changes Get-PhysicalDisk / Get-Disk UniqueId)
//   * Storage Spaces \Device\spaceport IOCTL_SPACEPORT_GET_DRIVE_INFO /
//     GET_DRIVES replies: cached EUI/NAA hex identifier strings, UTF-16 copies
//     and raw identifier bytes -> same uid-id derivation as the properties
//     above, so Get-PhysicalDisk.UniqueId matches Get-Disk.UniqueId.
//   * IOCTL_STORAGE_QUERY_PROPERTY(StorageDeviceProtocolSpecificProperty /
//     StorageAdapterProtocolSpecificProperty) NVMe Identify Controller:
//       SN (bytes 4..23), MN (24..63), FR (64..71) -> derived tokens
//   * IOCTL_SCSI_PASS_THROUGH(_DIRECT) INQUIRY:
//       standard inquiry vendor/product/revision -> derived tokens
//       VPD page 0x80 (unit serial) -> 12-char serial token, space padded
//       VPD page 0x83 (device identification) -> ASCII runs derived
//   * IOCTL_ATA_PASS_THROUGH(_DIRECT) IDENTIFY DEVICE (0xEC) /
//     IDENTIFY PACKET DEVICE (0xA1):
//       serial (words 10..19), firmware (23..26), model (27..46) -> derived
//       (ATA byte order preserved); v4.5.21 also handles SCSI SAT ATA
//       PASS-THROUGH (12)=0xA1 / (16)=0x85 IDENTIFY data-in replies and VPD
//       page 0x89 (ATA Information) embedded IDENTIFY data.
//   * SMART_RCV_DRIVE_DATA (IOCTL_SMART_RCV_DRIVE_DATA 0x7C088) with bCommandReg =
//       ID_CMD (0xEC) / ATAPI_ID_CMD (0xA1): the 512-byte ATA IDENTIFY block at
//       SENDCMDOUTPARAMS.bBuffer (+16) is patched like IDENTIFY above.
//   * IOCTL_STORAGE_PROTOCOL_COMMAND (0x002DD3C0) NVMe admin IDENTIFY
//       (opcode 0x06, CommandSpecific admin): CNS=1 Identify Controller and
//       CNS=0 Identify Namespace reuse the NVMe patch functions above.
//   * IOCTL_STORAGE_FIRMWARE_GET_INFO (0x2D1C00): each STORAGE_HW_FIRMWARE_SLOT_INFO
//       Revision[16] -> canonical per-disk 8-char revision token, NUL padded
//       (Storage WMI FirmwareVersion / Get-StorageFirmwareInformation).
//   * V5.0.1 CPU/SPD helper: shared CPU profile catalog (hwidlab/cpu-profile/v2)
//       + virtual CPUID identity leaf provider (control IOCTL 0x00222008) and
//       safe virtualized DDR4 SPD cache built from patched SMBIOS Type 17
//       (read 0x50..0x57 via IOCTL 0x00222004; patch existing SPD 0x0022200C).
//       Direct ring-3 CPUID and third-party SMBus port/MMIO reads remain
//       documented hardware residuals (no hypervisor/firmware flash).
//   * Spaceport STORAGE_IDENTIFIER table: binary (1), ASCII (2), UTF-8 (3)
//     and UTF-16LE (4) payloads plus canonical GUID tokens; NVMe Identify
//     Controller IEEE OUI, ATA IDENTIFY WWN and ATA ProtocolSpecific
//     Identify; format-preserving serial derivation mirrored in CfgCtl.
//   * Additional IOCTL_STORAGE_QUERY_PROPERTY ids (v4.5.6):
//       StorageAdapterSerialNumberProperty (57): printable ASCII wide serial ->
//         same-length format-preserving derived token
//       StorageFruIdProperty (65): ASCII FRU identifier -> derived token; binary
//         identifiers are left untouched so FRU checksums/formats stay valid
//       StorageAdapter/DeviceProtocolSpecificPropertyEx (67/68): parsed like the
//         non-Ex properties; NVMe Identify Namespace CNS=0 NGUID/EUI64 derived.
//       Topology/health properties (Location, Attributes, ManagementStatus,
//       Endurance) are intentionally preserved (no identifier payload).
//
// Live network runtime identity (v5, OemCfgNet.h): feature-gated NDIS
// miniport/IF-block/OID/WMI/MIB_IF_ROW2 cached MAC patcher + Bluetooth radio
// BD_ADDR (OS-visible cached copies), NIC/virtual/BT driver-extension cached
// copies, opt-in InterfaceGuid and PNP hardware-ID string copies. Loaded via
// the existing manual-map loader control IOCTLs (NET_APPLY/NET_RESTORE/
// NET_STATUS); exact original-byte snapshots are restored on unload/restore.
// No plan => no network patching; vwifimp/wanarp service state is untouched.
//
// String realism (v9): disk models come from real vendor model catalogs matched
// by media class (HDD/SSD) and exact original length (mirrored in CfgCtl's
// DiskProductToken); serials are format-preserving derivations of the trimmed
// original (same length / character classes). Firmware revisions (v4.5.25) are
// per-disk 8-char canonical tokens keyed on the normalized original revision
// (first 4 chars shared by NVMe 8-byte FR, ATA 8-byte firmware, SCSI 4-byte
// INQUIRY revision and 16-byte firmware info; placeholder revisions also mix
// original model/serial), so two disks no longer report one global token.
//
// V5.1 live GPU/monitor layer (host-testable core + runtime hooks):
//   * gpu-live-map.dat (OEMCFG_IOCTL_GPU_MAP) carries original->derived text,
//     binary UUID and PCI pairs from CfgCtl; Loader pushes it after mapping.
//   * PCI/display/monitor/vendor GPU device objects are attached best-effort.
//   * Patches: GPU vendor IOCTL replies (GPU-<uuid>, binary UUID, mapped
//     board-serial/driver-version/date/PCI/display strings), PnP query-ID
//     DeviceID strings, PCI config-space VEN/DEV/SUBSYS/REV reads, monitor
//     EDID block-0 buffers (extension blocks preserved), monitor ID strings
//     and WMI buffers; per-boot caches keep rewrites idempotent.
//   * Diagnostics are appended to OEMCFG_STATS (loader mirrors the tail).
//
// Install as a class upper filter of DiskDrive (HKLM\...\Class\{4D36E967-...}\
// UpperFilters += OemCfgFilter) with the service OemCfgFilter (start= boot); a reboot
// attaches the filter to every disk (see install-filter.ps1).
// seed = HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile\LastProfileUpdate (REG_SZ).

#ifdef OEMCFG_HOST_TEST
#include <stddef.h>
#include <stdint.h>
#include <string.h>
typedef uint8_t UCHAR;
typedef uint8_t BOOLEAN;
typedef uint16_t USHORT;
typedef uint16_t WCHAR;
typedef uint32_t ULONG;
typedef int32_t LONG;
typedef UCHAR *PUCHAR;
static LONG InterlockedIncrement(volatile LONG *p) { return ++*p; }
static LONG InterlockedCompareExchange(volatile LONG *p, LONG exch, LONG comp) {
    LONG old = *p;
    if (old == comp) *p = exch;
    return old;
}
typedef void VOID;
typedef void *PVOID;
#define RtlCopyMemory(dst, src, len) memcpy((dst), (src), (len))
#define RtlZeroMemory(dst, len) memset((dst), 0, (len))
#define UNREFERENCED_PARAMETER(p) ((void)(p))
/* Minimal layout-compatible subset of STORAGE_DEVICE_DESCRIPTOR for host tests. */
typedef struct _STORAGE_DEVICE_DESCRIPTOR {
    ULONG Version;
    ULONG Size;
    UCHAR DeviceType;
    UCHAR DeviceTypeModifier;
    BOOLEAN RemovableMedia;
    BOOLEAN CommandQueueing;
    ULONG VendorIdOffset;
    ULONG ProductIdOffset;
    ULONG ProductRevisionOffset;
    ULONG SerialNumberOffset;
    ULONG BusType;
    ULONG RawPropertiesLength;
    UCHAR RawDeviceProperties[1];
} STORAGE_DEVICE_DESCRIPTOR, *PSTORAGE_DEVICE_DESCRIPTOR;
typedef struct _GUID {
    ULONG Data1;
    USHORT Data2;
    USHORT Data3;
    UCHAR Data4[8];
} GUID;
#else
#include <ntddk.h>
#include <ntddstor.h>
#include <ntddscsi.h>
#include <ntdddisk.h>
#include <intrin.h>
#endif

#include "OemCfgRuntime.h"

#define OEMCFG_SEED_MAX   96
#define OEMCFG_SEED_MAX_LEN 63
#define OEMCFG_TOKEN_LEN  12
#define OEMCFG_HASH_MAX   512
#define OEMCFG_PATCH_MAX  0x10000
#define OEMCFG_REVISION_LEN 8
#define OEMCFG_SCSI_REVISION_LEN 4
#define OEMCFG_PROC_FEATURES_LEN 64u
#define OEMCFG_PROC_FEATURES_KEEP 56u
#define OEMCFG_SPD_LEN 512u
typedef unsigned char u8;
typedef unsigned int u32;
typedef unsigned long long u64;

typedef struct _OEMCFG_CPU_PROFILE {
    const char *brand;
    const char *vendor;
    const char *manufacturer;
    u8 family;
    u8 model;
    u8 stepping;
    u32 signature;
    u32 feature_edx;
    u8 family_enum;
    USHORT family2_enum;
    USHORT cores;
    USHORT threads;
    USHORT base_mhz;
    USHORT max_mhz;
    u32 microcode;
    u32 l1_kb;
    u32 l2_kb;
    u32 l3_kb;
} OEMCFG_CPU_PROFILE;

static int OemCfgFilterApplyProcessorFeatures(void);
static int OemCfgFilterRestoreProcessorFeatures(void);

/* IOCTL_STORAGE_PROTOCOL_COMMAND (ntddstor.h):
 * CTL_CODE(IOCTL_STORAGE_BASE=0x2D, 0x04F0, METHOD_BUFFERED,
 *          FILE_READ_ACCESS | FILE_WRITE_ACCESS) = 0x002DD3C0. */
#define OEMCFG_IOCTL_STORAGE_PROTOCOL_CMD 0x002DD3C0u
/* STORAGE_PROTOCOL_COMMAND fixed header up to Command[] (80 bytes on both
 * x86/x64; CommandLength is 64 for NVMe). */
#define OEMCFG_SPC_BASE_SIZE       80u
#define OEMCFG_SPC_OFF_VERSION     0u
#define OEMCFG_SPC_OFF_LENGTH      4u
#define OEMCFG_SPC_OFF_PROTOCOL    8u
#define OEMCFG_SPC_OFF_RETURN      16u
#define OEMCFG_SPC_OFF_CMDLEN      24u
#define OEMCFG_SPC_OFF_DATA_IN_LEN 36u
#define OEMCFG_SPC_OFF_DATA_IN_OFF 52u
#define OEMCFG_SPC_OFF_CMDSPEC     56u
#define OEMCFG_SPC_OFF_COMMAND     OEMCFG_SPC_BASE_SIZE
#define OEMCFG_SPC_CMD_NVME_ADMIN  1u
/* STORAGE_PROTOCOL_STATUS_PENDING=0, STORAGE_PROTOCOL_STATUS_SUCCESS=1
 * (ntddstor.h: successful pass-through replies set ReturnStatus=1, not 0). */
#define OEMCFG_SPC_STATUS_PENDING  0u
#define OEMCFG_SPC_STATUS_SUCCESS  1u
#define OEMCFG_NVME_OPC_IDENTIFY   0x06u
#define OEMCFG_NVME_IDENTIFY_CNS_CONTROLLER  1u
#define OEMCFG_NVME_IDENTIFY_CNS_NAMESPACE   0u

/* WDK ntddstor.h STORAGE_PROPERTY_ID / STORAGE_PROTOCOL_TYPE values.
 * Confirmed against the Windows SDK ntddstor.h:
 *   StorageAdapterSerialNumberProperty = 57
 *   StorageTopologyTypeProperty / StorageAdapterPhysicalTopologyProperty = 53
 *   StorageFruIdProperty = 65
 *   StorageAdapterProtocolSpecificPropertyEx = 67
 *   StorageDeviceProtocolSpecificPropertyEx = 68
 *   ProtocolTypeScsi = 1, ProtocolTypeAta = 2, ProtocolTypeNvme = 3 */
#define OEMCFG_PROP_DEVICE             0
#define OEMCFG_PROP_DEVICE_ID          2
#define OEMCFG_PROP_UNIQUE_ID          3
#define OEMCFG_PROP_ADAPTER_PROTO      49
#define OEMCFG_PROP_DEVICE_PROTO       50
#define OEMCFG_PROP_TOPOLOGY           53
#define OEMCFG_PROP_ADAPTER_SERIAL     57
#define OEMCFG_PROP_FRU_ID             65
#define OEMCFG_PROP_ADAPTER_PROTO_EX   67
#define OEMCFG_PROP_DEVICE_PROTO_EX    68
#define OEMCFG_PROTOCOL_SCSI           1u
#define OEMCFG_PROTOCOL_ATA            2u
#define OEMCFG_PROTOCOL_NVME           3u

/* Query-property patch kinds (small integers passed directly as completion context). */
#define OEMCFG_PATCH_DEVICE_PROP   1u
#define OEMCFG_PATCH_UNIQUE_ID     2u
#define OEMCFG_PATCH_PROTOCOL_SPEC 3u
#define OEMCFG_PATCH_DEVICE_ID     4u
#define OEMCFG_PATCH_SMART_IDENTIFY 5u
#define OEMCFG_PATCH_FW_INFO       6u
#define OEMCFG_PATCH_ADAPTER_SERIAL 7u
#define OEMCFG_PATCH_DISK_LAYOUT   8u
#define OEMCFG_PATCH_PART_INFO     9u
#define OEMCFG_PATCH_SPACEPORT_INFO  10u
#define OEMCFG_PATCH_SPACEPORT_DRIVES 11u
#define OEMCFG_PATCH_FRU_ID        12u
#define OEMCFG_PATCH_PROTOCOL_CMD  13u
#define OEMCFG_PATCH_LAST_BUFFERED 13u

#ifndef OEMCFG_HOST_TEST
#define OEMCFG_ROLE_DISK        0u
#define OEMCFG_ROLE_SPACEPORT   1u
#define OEMCFG_ROLE_PCI_GPU     2u
#define OEMCFG_ROLE_MONITOR     3u
#define OEMCFG_ROLE_VENDOR_GPU  4u

typedef struct _DEVICE_EXTENSION {
    PDEVICE_OBJECT LowerDeviceObject;
    BOOLEAN IsSpaceport;
    ULONG Role;
    ULONG MapIndex;
} DEVICE_EXTENSION, *PDEVICE_EXTENSION;

static LONG g_AttachedCount = 0;

/* Control device used by the user-mode BYOVD loader to query/stop the filter
 * without a boot-start service or UpperFilters registration. */
static PDEVICE_OBJECT g_ControlDevice = NULL;
static UNICODE_STRING g_ControlSymLink;
static WCHAR g_CtlDevNameBuf[64];
static WCHAR g_CtlLinkNameBuf[64];

/* Lightweight diagnostics counters exposed on the control device.
 * The original field order/size is preserved as a prefix; v4.5.21 appends
 * dynamic-attach and new-IOCTL counters (mirrored in OemCfgLoader.cpp). */
#define OEMCFG_IOCTL_STATS 0x00222000u
/* Restore runtime hooks/data patches without detaching live disk filters. */
#define OEMCFG_IOCTL_RUNTIME_RESTORE 0x00222014u
/* V5.0.1 CPU/SPD virtual helper IOCTLs (METHOD_BUFFERED, FILE_ANY_ACCESS):
 *   CPUID_QUERY: in {leaf,subleaf} out {leaf,subleaf,regs[4]}
 *   SPD_READ:    in {address,offset,length} out {address,offset,length,data[]}
 *   SPD_PATCH:   in/out 512-byte DDR4 SPD image (identity derived + CRC fixed) */
#define OEMCFG_IOCTL_CPUID_QUERY 0x00222008u
#define OEMCFG_IOCTL_SPD_READ    0x00222004u
#define OEMCFG_IOCTL_SPD_PATCH   0x0022200Cu
#define OEMCFG_IOCTL_PROC_FEATURES_RESTORE 0x00222010u
typedef struct _OEMCFG_CPUID_QUERY {
    ULONG leaf;
    ULONG subleaf;
    ULONG regs[4];
} OEMCFG_CPUID_QUERY, *POEMCFG_CPUID_QUERY;
typedef struct _OEMCFG_SPD_READ_REQ {
    ULONG address;
    ULONG offset;
    ULONG length;
    UCHAR data[512];
} OEMCFG_SPD_READ_REQ, *POEMCFG_SPD_READ_REQ;
typedef struct _OEMCFG_STATS {
    ULONG magic;
    ULONG total_dev_control;
    ULONG storage_query;
    ULONG prop_device;
    ULONG prop_unique_id;
    ULONG prop_device_id;
    ULONG prop_protocol;
    ULONG patch_requests;
    ULONG patch_completed;
    ULONG code_count;
    ULONG last_codes[8];
    ULONG attached_count;
    ULONG detached;
    ULONG prop_count;
    ULONG prop_ids[8];
    ULONG prop_qtypes[8];
    ULONG spaceport_attached;
    ULONG spaceport_drive_info;
    ULONG spaceport_drive_list;
    ULONG spaceport_patched;
    ULONG attach_attempts;
    ULONG attach_duplicates;
    ULONG attach_failed;
    ULONG attached_dynamic;
    ULONG attached_pnp;
    ULONG attached_retry;
    ULONG pnp_notify_registered;
    ULONG pnp_notify_events;
    ULONG spaceport_retries;
    ULONG protocol_cmd_requests;
    ULONG protocol_cmd_patched;
    ULONG scsi_ata_patched;
    ULONG vpd89_patched;
    /* Kernel runtime hook/patch prototype counters (OemCfgRuntime.c). */
    ULONG runtime_magic;
    ULONG runtime_version;
    ULONG runtime_arch_supported;
    ULONG runtime_selftest_ok;
    ULONG runtime_selftest_hook_ok;
    ULONG runtime_selftest_patch_ok;
    ULONG runtime_resolver_ok;
    ULONG runtime_hooks_installed;
    ULONG runtime_hooks_removed;
    ULONG runtime_hooks_active;
    ULONG runtime_patches_applied;
    ULONG runtime_patches_restored;
    ULONG runtime_patches_active;
    ULONG runtime_guard_rejects;
    ULONG runtime_restore_all_ok;
    ULONG runtime_last_status;
    ULONG cpuid_hook_active;
    ULONG cpuid_requests;
    ULONG cpuid_patched;
    ULONG spd_cache_slots;
    ULONG spd_reads_served;
    ULONG spd_patched;
    ULONG proc_features_active;
    ULONG proc_features_restored;
    ULONG spaceport_id_entries;
    ULONG raw_reads_patched;
    ULONG raw_reads_buffered;
    ULONG raw_reads_chained;
    ULONG raw_reads_skipped;
    ULONG gpt_cache_hits;
    ULONG ata_wwwn_patched;
    ULONG nvme_ieee_patched;
    ULONG gpu_map_entries;
    ULONG pci_attached;
    ULONG gpu_vendor_attached;
    ULONG monitor_attached;
    ULONG gpu_live_ioctls;
    ULONG gpu_live_patched;
    ULONG monitor_ioctls;
    ULONG monitor_ioctl_patched;
    ULONG gpu_pnp_ids_patched;
    ULONG monitor_pnp_ids_patched;
    ULONG pci_config_reads;
    ULONG pci_config_patched;
    ULONG monitor_edid_patched;
    ULONG gpu_attach_retries;
    /* v5 live network runtime identity layer (appended, ABI prefix stable). */
    ULONG net_live_active;
    ULONG net_plan_entries;
    ULONG net_plan_flags;
    ULONG net_sites;
    ULONG net_mac_sites;
    ULONG net_bt_sites;
    ULONG net_guid_sites;
    ULONG net_pnp_sites;
    ULONG net_restore_writes;
    ULONG net_failed;
    ULONG net_scan_blocks;
} OEMCFG_STATS, *POEMCFG_STATS;
static OEMCFG_STATS g_Stats = { 0x4F454D53u, 0, 0, 0, 0, 0, 0, 0, 0, 0, { 0, 0, 0, 0, 0, 0, 0, 0 }, 0, 0 };
static OEMCFG_CPU_PROFILE g_CpuProfile;
static int g_CpuProfileValid = 0;
static u8 g_SpdCache[8][OEMCFG_SPD_LEN];
static ULONG g_SpdCacheSlots = 0;
static u8 g_OrigProcFeatures[OEMCFG_PROC_FEATURES_LEN];
static ULONG g_ProcFeaturesApplied = 0;

/* CTL_CODE(IOCTL_STORAGE_BASE=0x2D, 0x0700, METHOD_BUFFERED, FILE_ANY_ACCESS) */
#define OEMCFG_IOCTL_FW_GET_INFO   0x002D1C00u
/* Storage Spaces spaceport control device (\\.\spaceport): CTL_CODE(0xE7,
 * 0x101/0x102, METHOD_BUFFERED, FILE_ANY_ACCESS). Get-PhysicalDisk's cached
 * UniqueId is built from IOCTL_SPACEPORT_GET_DRIVE_INFO replies. */
#define OEMCFG_IOCTL_SPACEPORT_GET_DRIVES     0x00E70404u
#define OEMCFG_IOCTL_SPACEPORT_GET_DRIVE_INFO 0x00E70408u

typedef enum _OEMCFG_PATCH_KIND {
    PatchScsiBuffered = 1,
    PatchScsiDirect,
    PatchAtaBuffered,
    PatchAtaDirect
} OEMCFG_PATCH_KIND;

typedef struct _OEMCFG_PATCH_CTX {
    OEMCFG_PATCH_KIND Kind;
    PMDL Mdl;                     /* direct variants: MDL over the user data buffer */
    PVOID SystemAddress;          /* data to patch */
    PVOID *FieldPtr;              /* direct variants: DataBuffer field in SystemBuffer */
    PVOID OriginalFieldValue;
    ULONG Length;
    UCHAR Cdb[16];
    UCHAR CdbLength;
} OEMCFG_PATCH_CTX, *POEMCFG_PATCH_CTX;

DRIVER_INITIALIZE DriverEntry;
DRIVER_ADD_DEVICE OemCfgFilterAddDevice;
#endif

static char g_Seed[OEMCFG_SEED_MAX] = { 0 };

#ifndef OEMCFG_HOST_TEST
#define OEMCFG_STAT_INC(field) InterlockedIncrement((LONG*)&g_Stats.field)
#else
#define OEMCFG_STAT_INC(field) ((void)0)
#endif

/* Seed contract (v4.5.20): a non-empty printable ASCII string (0x20..0x7E,
 * no controls/newlines/NUL) of at most 63 characters. The same contract is
 * enforced by CfgCtl --seed, the UEFI config loader and stage-uefi.ps1.
 * An empty/invalid seed fails closed: no storage identity is derived. */
static int OemCfgFilterSeedValid(void)
{
    ULONG i = 0;
    while (i < OEMCFG_SEED_MAX_LEN && g_Seed[i] != 0) {
        unsigned char c = (unsigned char)g_Seed[i];
        if (c < 0x20 || c > 0x7E) return 0;
        ++i;
    }
    if (i == 0) return 0;
    if (g_Seed[i] != 0) return 0;
    return 1;
}

// ---------------------------------------------------------------------------
// SHA-256 (compact, byte-oriented)
// ---------------------------------------------------------------------------

/* ---------------------------------------------------------------------------
 * Dynamic attachment helpers (v4.5.21, host-testable).
 *
 * Disk discovery is driven by PnP device-interface notifications
 * (GUID_DEVINTERFACE_DISK) plus a bounded initial/fallback name scan, and by a
 * coalesced kernel work item for spaceport retry. These helpers keep the
 * address parsing, attachment dedupe tracker and retry cadence deterministic
 * and testable on the host. ------------------------------------------------------------------------- */
#define OEMCFG_DISK_SCAN_LIMIT          256u
#define OEMCFG_DISK_SAFETY_SCAN_LIMIT   64u
#define OEMCFG_ATTACH_TRACK_MAX         512u

#define OEMCFG_ATTACH_SRC_INITIAL       0u
#define OEMCFG_ATTACH_SRC_PNP           1u
#define OEMCFG_ATTACH_SRC_RETRY         2u

/* \Device\HarddiskN\DRN (both numbers must match, no leading zeros, decimal
 * N within ULONG). Returns 1 and optionally the disk number on success. */
static int OemCfgFilterParseHarddiskName(const unsigned short *name, ULONG *diskNumber)
{
    static const unsigned short kPrefix[] = {
        '\\', 'D', 'e', 'v', 'i', 'c', 'e', '\\',
        'H', 'a', 'r', 'd', 'd', 'i', 's', 'k'
    };
    ULONG i = 0, p;
    ULONG firstStart, firstDigits = 0, firstValue = 0;
    ULONG secondDigits = 0, secondValue = 0;

    if (name == NULL) return 0;
    for (p = 0; p < (ULONG)(sizeof(kPrefix) / sizeof(kPrefix[0])); ++p) {
        if (name[i] != kPrefix[p]) return 0;
        ++i;
    }
    firstStart = i;
    while (name[i] >= '0' && name[i] <= '9') {
        ULONG d = (ULONG)(name[i] - '0');
        if (firstDigits >= 10) return 0;
        if (firstValue > (0xFFFFFFFFu - d) / 10u) return 0;
        firstValue = firstValue * 10u + d;
        ++firstDigits;
        ++i;
        if (i > 64) return 0;
    }
    if (firstDigits == 0) return 0;
    if (firstDigits > 1 && name[firstStart] == '0') return 0;
    if (name[i] != '\\' || name[i + 1] != 'D' || name[i + 2] != 'R') return 0;
    i += 3;
    while (name[i] >= '0' && name[i] <= '9') {
        ULONG d = (ULONG)(name[i] - '0');
        if (secondDigits >= 10) return 0;
        if (secondValue > (0xFFFFFFFFu - d) / 10u) return 0;
        secondValue = secondValue * 10u + d;
        ++secondDigits;
        ++i;
        if (i > 64) return 0;
    }
    if (secondDigits != firstDigits || secondValue != firstValue) return 0;
    if (name[i] != 0) return 0;
    if (diskNumber != NULL) *diskNumber = firstValue;
    return 1;
}

typedef struct _OEMCFG_ATTACH_TRACK_ENTRY {
    PVOID Target;
    PVOID Filter;
    ULONG Source;
    ULONG IsSpaceport;
} OEMCFG_ATTACH_TRACK_ENTRY;

typedef struct _OEMCFG_ATTACH_TRACKER {
    ULONG Count;
    OEMCFG_ATTACH_TRACK_ENTRY Entries[OEMCFG_ATTACH_TRACK_MAX];
} OEMCFG_ATTACH_TRACKER;

static void OemCfgFilterTrackerInit(OEMCFG_ATTACH_TRACKER *t)
{
    if (t != NULL) t->Count = 0;
}

static int OemCfgFilterTrackerFindTarget(const OEMCFG_ATTACH_TRACKER *t, PVOID target)
{
    ULONG i;
    if (t == NULL || target == NULL) return -1;
    for (i = 0; i < t->Count; ++i) {
        if (t->Entries[i].Target == target) return (int)i;
    }
    return -1;
}

static int OemCfgFilterTrackerFindFilter(const OEMCFG_ATTACH_TRACKER *t, PVOID filter)
{
    ULONG i;
    if (t == NULL || filter == NULL) return -1;
    for (i = 0; i < t->Count; ++i) {
        if (t->Entries[i].Filter == filter) return (int)i;
    }
    return -1;
}

/* Adds an attachment only when neither target nor filter is already tracked.
 * Returns 1 when added, 0 on duplicate/invalid/full (caller treats as safe
 * no-op rather than attaching a duplicate filter device). */
static int OemCfgFilterTrackerAdd(OEMCFG_ATTACH_TRACKER *t, PVOID target,
                                  PVOID filter, ULONG source, ULONG isSpaceport)
{
    OEMCFG_ATTACH_TRACK_ENTRY *e;
    if (t == NULL || target == NULL || filter == NULL) return 0;
    if (OemCfgFilterTrackerFindTarget(t, target) >= 0) return 0;
    if (OemCfgFilterTrackerFindFilter(t, filter) >= 0) return 0;
    if (t->Count >= OEMCFG_ATTACH_TRACK_MAX) return 0;
    e = &t->Entries[t->Count++];
    e->Target = target;
    e->Filter = filter;
    e->Source = source;
    e->IsSpaceport = isSpaceport;
    return 1;
}

static int OemCfgFilterTrackerRemoveFilter(OEMCFG_ATTACH_TRACKER *t, PVOID filter)
{
    int idx;
    if (t == NULL || filter == NULL) return 0;
    idx = OemCfgFilterTrackerFindFilter(t, filter);
    if (idx < 0) return 0;
    if ((ULONG)idx + 1 < t->Count) {
        t->Entries[idx] = t->Entries[t->Count - 1];
    }
    t->Count--;
    return 1;
}

/* Retry cadence in ~1-second KTIMER/KDPC ticks: every tick for the first
 * 10s, every 5s up to 60s, then every 30s (bounded rate, coalesced work). */
static int OemCfgFilterRetryDue(ULONG ticks)
{
    if (ticks == 0) return 0;
    if (ticks <= 10) return 1;
    if (ticks <= 60) return (ticks % 5u) == 0;
    return (ticks % 30u) == 0;
}

#ifndef OEMCFG_HOST_TEST
/* Dynamic attachment state (v4.5.21). All attach paths hold g_AttachMutex at
 * PASSIVE_LEVEL; the tracker itself is also protected by a spin lock for the
 * PnP remove completion path. The 1-second retry timer is a per-driver KTIMER
 * + KDPC (works on every WDK architecture) and the DPC only coalesces one
 * DelayedWorkQueue work item when a spaceport retry or notification-less
 * disk scan is actually due. */
static PDRIVER_OBJECT g_DriverObject = NULL;
static PVOID g_PnpNotifyEntry = NULL;
static PIO_WORKITEM g_RetryWorkItem = NULL;
static KSPIN_LOCK g_AttachTrackLock;
static KMUTEX g_AttachMutex;
static OEMCFG_ATTACH_TRACKER g_AttachTracker;
static KSPIN_LOCK g_RetryLock;
static KEVENT g_RetryWorkIdle;
static KTIMER g_RetryTimer;
static KDPC g_RetryDpc;
static LONG g_RetryWorkPending = 0;
static LONG g_ShuttingDown = 0;
static LONG g_TimerTicks = 0;

/* GUID_DEVINTERFACE_DISK {53F56307-B6BF-11D0-94F2-00A0C91EFB8B} (ntdddisk.h)
 * and GUID_DEVICE_INTERFACE_ARRIVAL {CB3A4004-46F0-11D0-B08F-00609713053F}
 * (wdmguid.h; verified against the Windows 11 WDK headers). */
static const GUID g_DiskInterfaceGuid = {
    0x53f56307u, 0xb6bfu, 0x11d0u, { 0x94, 0xf2, 0x00, 0xa0, 0xc9, 0x1e, 0xfb, 0x8b }
};
static const GUID g_DeviceInterfaceArrivalGuid = {
    0xcb3a4004u, 0x46f0u, 0x11d0u, { 0xb0, 0x8f, 0x00, 0x60, 0x97, 0x13, 0x05, 0x3f }
};
#endif

static const u32 kSha256K[64] = {
    0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
    0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u, 0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
    0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu, 0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
    0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
    0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u, 0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
    0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u, 0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
    0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
    0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u, 0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u
};

static u32 rotr32(u32 x, u32 n) { return (x >> n) | (x << (32 - n)); }

static void Sha256Block(u32 h[8], const u8 *p)
{
    u32 w[64];
    int i;

    for (i = 0; i < 16; ++i) {
        w[i] = ((u32)p[i * 4] << 24) | ((u32)p[i * 4 + 1] << 16) | ((u32)p[i * 4 + 2] << 8) | (u32)p[i * 4 + 3];
    }
    for (i = 16; i < 64; ++i) {
        u32 s0 = rotr32(w[i - 15], 7) ^ rotr32(w[i - 15], 18) ^ (w[i - 15] >> 3);
        u32 s1 = rotr32(w[i - 2], 17) ^ rotr32(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    {
        u32 a = h[0], b = h[1], c = h[2], d = h[3], e = h[4], f = h[5], g = h[6], hh = h[7];
        for (i = 0; i < 64; ++i) {
            u32 S1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
            u32 ch = (e & f) ^ (~e & g);
            u32 t1 = hh + S1 + ch + kSha256K[i] + w[i];
            u32 S0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
            u32 maj = (a & b) ^ (a & c) ^ (b & c);
            u32 t2 = S0 + maj;
            hh = g; g = f; f = e; e = d + t1; d = c; c = b; b = a; a = t1 + t2;
        }
        h[0] += a; h[1] += b; h[2] += c; h[3] += d; h[4] += e; h[5] += f; h[6] += g; h[7] += hh;
    }
}

static void Sha256(const u8 *data, u32 len, u8 out[32])
{
    u32 h[8] = {
        0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
        0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u
    };
    u8 tail[128];
    u32 n = len / 64, rem = len % 64, padlen, i;
    u64 bits = (u64)len * 8;

    for (i = 0; i < n; ++i) {
        Sha256Block(h, data + (u64)i * 64);
    }
    RtlZeroMemory(tail, sizeof(tail));
    for (i = 0; i < rem; ++i) tail[i] = data[(u64)n * 64 + i];
    tail[rem] = 0x80;
    padlen = (rem < 56) ? 64 : 128;
    for (i = 0; i < 8; ++i) {
        tail[padlen - 1 - i] = (u8)(bits >> (8 * i));
    }
    Sha256Block(h, tail);
    if (padlen == 128) {
        Sha256Block(h, tail + 64);
    }
    for (i = 0; i < 8; ++i) {
        out[i * 4] = (u8)(h[i] >> 24);
        out[i * 4 + 1] = (u8)(h[i] >> 16);
        out[i * 4 + 2] = (u8)(h[i] >> 8);
        out[i * 4 + 3] = (u8)h[i];
    }
}


static void OemCfgFilterSha1Block(u32 h[5], const u8 p[64])
{
    u32 w[80];
    u32 a, b, c, d, e, f, k, temp;
    int i;
    for (i = 0; i < 16; ++i) {
        w[i] = ((u32)p[i * 4] << 24) | ((u32)p[i * 4 + 1] << 16) |
               ((u32)p[i * 4 + 2] << 8) | (u32)p[i * 4 + 3];
    }
    for (i = 16; i < 80; ++i) {
        u32 x = w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16];
        w[i] = (x << 1) | (x >> 31);
    }
    a = h[0]; b = h[1]; c = h[2]; d = h[3]; e = h[4];
    for (i = 0; i < 80; ++i) {
        if (i < 20) { f = (b & c) | ((~b) & d); k = 0x5A827999u; }
        else if (i < 40) { f = b ^ c ^ d; k = 0x6ED9EBA1u; }
        else if (i < 60) { f = (b & c) | (b & d) | (c & d); k = 0x8F1BBCDCu; }
        else { f = b ^ c ^ d; k = 0xCA62C1D6u; }
        temp = ((a << 5) | (a >> 27)) + f + e + k + w[i];
        e = d; d = c; c = (b << 30) | (b >> 2); b = a; a = temp;
    }
    h[0] += a; h[1] += b; h[2] += c; h[3] += d; h[4] += e;
}

static void OemCfgFilterSha1(const u8 *data, u32 len, u8 out[20])
{
    u32 h[5] = { 0x67452301u, 0xEFCDAB89u, 0x98BADCFEu, 0x10325476u, 0xC3D2E1F0u };
    u8 block[64];
    u32 i = 0;
    while (i + 64 <= len) {
        OemCfgFilterSha1Block(h, data + i);
        i += 64;
    }
    {
        u32 rem = len - i;
        RtlZeroMemory(block, sizeof(block));
        if (rem > 0) RtlCopyMemory(block, data + i, rem);
        block[rem] = 0x80;
        if (rem >= 56) {
            OemCfgFilterSha1Block(h, block);
            RtlZeroMemory(block, sizeof(block));
        }
        {
            u64 bits = (u64)len * 8u;
            for (i = 0; i < 8; ++i) block[63 - i] = (u8)(bits >> (8 * i));
        }
        OemCfgFilterSha1Block(h, block);
    }
    for (i = 0; i < 5; ++i) {
        out[i * 4] = (u8)(h[i] >> 24);
        out[i * 4 + 1] = (u8)(h[i] >> 16);
        out[i * 4 + 2] = (u8)(h[i] >> 8);
        out[i * 4 + 3] = (u8)h[i];
    }
}

// Obfuscated runtime strings (XOR 0x5A) for the mapped filter image.
static const u8 kEncPrefixPattern[] = { 0x32, 0x2D, 0x33, 0x3E, 0x36, 0x3B, 0x38, 0x75, 0x3E, 0x33, 0x29, 0x31, 0x77, 0x2A, 0x3B, 0x2E, 0x2E, 0x3F, 0x28, 0x34, 0x75, 0x2C, 0x6B, 0x75 };
static const u8 kEncPrefixField[] = { 0x32, 0x2D, 0x33, 0x3E, 0x36, 0x3B, 0x38, 0x75, 0x3E, 0x33, 0x29, 0x31, 0x77, 0x3C, 0x33, 0x3F, 0x36, 0x3E, 0x75, 0x2C, 0x6B, 0x75 };
static const u8 kEncPrefixModel[] = { 0x32, 0x2D, 0x33, 0x3E, 0x36, 0x3B, 0x38, 0x75, 0x3E, 0x33, 0x29, 0x31, 0x77, 0x37, 0x35, 0x3E, 0x3F, 0x36, 0x75, 0x2C, 0x68, 0x75 };
static const u8 kEncPrefixBytes[] = { 0x32, 0x2D, 0x33, 0x3E, 0x36, 0x3B, 0x38, 0x75, 0x3E, 0x33, 0x29, 0x31, 0x77, 0x38, 0x23, 0x2E, 0x3F, 0x29, 0x75, 0x2C, 0x6B, 0x75 };
static const u8 kEncCtlPrefix[] = { 0x2D, 0x33, 0x34, 0x39, 0x60 };
static const u8 kEncRegKey[] = { 0x06, 0x5A, 0x08, 0x5A, 0x3F, 0x5A, 0x3D, 0x5A, 0x33, 0x5A, 0x29, 0x5A, 0x2E, 0x5A, 0x28, 0x5A, 0x23, 0x5A, 0x06, 0x5A, 0x17, 0x5A, 0x3B, 0x5A, 0x39, 0x5A, 0x32, 0x5A, 0x33, 0x5A, 0x34, 0x5A, 0x3F, 0x5A, 0x06, 0x5A, 0x09, 0x5A, 0x35, 0x5A, 0x3C, 0x5A, 0x2E, 0x5A, 0x2D, 0x5A, 0x3B, 0x5A, 0x28, 0x5A, 0x3F, 0x5A, 0x06, 0x5A, 0x17, 0x5A, 0x33, 0x5A, 0x39, 0x5A, 0x28, 0x5A, 0x35, 0x5A, 0x29, 0x5A, 0x35, 0x5A, 0x3C, 0x5A, 0x2E, 0x5A, 0x06, 0x5A, 0x0D, 0x5A, 0x33, 0x5A, 0x34, 0x5A, 0x3E, 0x5A, 0x35, 0x5A, 0x2D, 0x5A, 0x29, 0x5A, 0x7A, 0x5A, 0x14, 0x5A, 0x0E, 0x5A, 0x06, 0x5A, 0x19, 0x5A, 0x2F, 0x5A, 0x28, 0x5A, 0x28, 0x5A, 0x3F, 0x5A, 0x34, 0x5A, 0x2E, 0x5A, 0x0C, 0x5A, 0x3F, 0x5A, 0x28, 0x5A, 0x29, 0x5A, 0x33, 0x5A, 0x35, 0x5A, 0x34, 0x5A, 0x06, 0x5A, 0x17, 0x5A, 0x2F, 0x5A, 0x36, 0x5A, 0x2E, 0x5A, 0x33, 0x5A, 0x37, 0x5A, 0x3F, 0x5A, 0x3E, 0x5A, 0x33, 0x5A, 0x3B, 0x5A, 0x06, 0x5A, 0x09, 0x5A, 0x23, 0x5A, 0x29, 0x5A, 0x2E, 0x5A, 0x3F, 0x5A, 0x37, 0x5A, 0x0A, 0x5A, 0x28, 0x5A, 0x35, 0x5A, 0x3C, 0x5A, 0x33, 0x5A, 0x36, 0x5A, 0x3F, 0x5A };
static const u8 kEncSeedValue[] = { 0x16, 0x5A, 0x3B, 0x5A, 0x29, 0x5A, 0x2E, 0x5A, 0x0A, 0x5A, 0x28, 0x5A, 0x35, 0x5A, 0x3C, 0x5A, 0x33, 0x5A, 0x36, 0x5A, 0x3F, 0x5A, 0x0F, 0x5A, 0x2A, 0x5A, 0x3E, 0x5A, 0x3B, 0x5A, 0x2E, 0x5A, 0x3F, 0x5A };
static const u8 kEncDevPrefix[] = { 0x06, 0x5A, 0x1E, 0x5A, 0x3F, 0x5A, 0x2C, 0x5A, 0x33, 0x5A, 0x39, 0x5A, 0x3F, 0x5A, 0x06, 0x5A };
static const u8 kEncDosPrefix[] = { 0x06, 0x5A, 0x1E, 0x5A, 0x35, 0x5A, 0x29, 0x5A, 0x1E, 0x5A, 0x3F, 0x5A, 0x2C, 0x5A, 0x33, 0x5A, 0x39, 0x5A, 0x3F, 0x5A, 0x29, 0x5A, 0x06, 0x5A };

static void OemCfgDecodeAscii(char *dst, size_t cap, const u8 *enc, size_t n)
{
    size_t i;
    if (cap == 0) return;
    for (i = 0; i < n && i + 1 < cap; ++i) dst[i] = (char)(enc[i] ^ 0x5A);
    dst[i] = 0;
}

#ifndef OEMCFG_HOST_TEST
static void OemCfgDecodeWide(WCHAR *dst, ULONG cap, const u8 *enc, size_t nBytes)
{
    ULONG i = 0;
    if (cap == 0) return;
    while ((size_t)i * 2 + 1 < nBytes && i + 1 < cap) {
        UCHAR lo = (UCHAR)(enc[i * 2] ^ 0x5A);
        UCHAR hi = (UCHAR)(enc[i * 2 + 1] ^ 0x5A);
        dst[i] = (WCHAR)(lo | ((WCHAR)hi << 8));
        ++i;
    }
    dst[i] = 0;
}
#endif

// ---------------------------------------------------------------------------
// Seed + derivation helpers
// ---------------------------------------------------------------------------
/* Seed-at-rest token v2 (shared with UEFI/PowerShell/CfgCtl/loader):
 *   s2:<hex of seed_byte ^ key[i % klen] ^ ((i*0x3D + 0x5A) & 0xFF)>
 * Registry holds only this token; legacy plaintext values are accepted on read
 * for migration only and are overwritten by the loader on the next load. */
static const char kOemCfgSeedStoreKey[] = "hwidlab/seed-store/v1";
static int OemCfgFilterHexNibble(char c);
static ULONG OemCfgFilterStrLen(const char *s, ULONG maxLen);
static void OemCfgFilterWipe(void *p, size_t n)
{
    volatile u8 *v = (volatile u8 *)p;
    while (n--) *v++ = 0;
}
static int OemCfgFilterHexNibble(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}
static int OemCfgFilterDecodeSeedToken(const char *tok, ULONG n, char *out, ULONG cap)
{
    ULONG kl = (ULONG)(sizeof(kOemCfgSeedStoreKey) - 1);
    if (tok == NULL || out == NULL || n < 5 || cap < 2) return 0;
    if (tok[0] != 's' || tok[1] != '2' || tok[2] != ':') return 0;
    ULONG hexlen = n - 3;
    ULONG sl = hexlen / 2;
    if ((hexlen & 1u) || sl == 0 || sl > 63 || cap < sl + 1) return 0;
    char tmp[64];
    for (ULONG i = 0; i < sl; ++i) {
        int hi = OemCfgFilterHexNibble(tok[3 + i * 2]);
        int lo = OemCfgFilterHexNibble(tok[3 + i * 2 + 1]);
        if (hi < 0 || lo < 0) { OemCfgFilterWipe(tmp, sizeof(tmp)); return 0; }
        u8 k = (u8)((u8)kOemCfgSeedStoreKey[i % kl] ^ (u8)((i * 0x3Du + 0x5Au) & 0xFFu));
        tmp[i] = (char)((u8)((hi << 4) | lo) ^ k);
    }
    tmp[sl] = 0;
    int ok = 1;
    for (ULONG i = 0; i < sl; ++i) {
        if (tmp[i] < 0x20 || tmp[i] > 0x7E) { ok = 0; break; }
    }
    if (ok) { for (ULONG i = 0; i <= sl; ++i) out[i] = tmp[i]; }
    OemCfgFilterWipe(tmp, sizeof(tmp));
    return ok;
}
#ifdef OEMCFG_HOST_TEST
static ULONG OemCfgFilterEncodeSeedToken(const char *seed, char *out, ULONG cap)
{
    ULONG kl = (ULONG)(sizeof(kOemCfgSeedStoreKey) - 1);
    ULONG sl = OemCfgFilterStrLen(seed, 64);
    static const char hex[] = "0123456789abcdef";
    if (sl == 0 || sl > 63 || cap < 4 + sl * 2) return 0;
    ULONG p = 0;
    out[p++] = 's'; out[p++] = '2'; out[p++] = ':';
    for (ULONG i = 0; i < sl; ++i) {
        u8 k = (u8)((u8)kOemCfgSeedStoreKey[i % kl] ^ (u8)((i * 0x3Du + 0x5Au) & 0xFFu));
        u8 c = (u8)((u8)seed[i] ^ k);
        out[p++] = hex[c >> 4]; out[p++] = hex[c & 0x0F];
    }
    out[p] = 0;
    return p;
}
#endif
#ifndef OEMCFG_HOST_TEST
static void OemCfgFilterReadSeed(VOID)
{
    UNICODE_STRING keyName;
    OBJECT_ATTRIBUTES oa;
    HANDLE hKey = NULL;
    NTSTATUS status;
    WCHAR keyBuf[128];
    WCHAR valBuf[32];
    char candidate[OEMCFG_SEED_MAX];

    /* Fail closed: never fall back to a known default seed. */
    g_Seed[0] = 0;
    OemCfgDecodeWide(keyBuf, (ULONG)(sizeof(keyBuf) / sizeof(keyBuf[0])), kEncRegKey, sizeof(kEncRegKey));
    RtlInitUnicodeString(&keyName, keyBuf);
    InitializeObjectAttributes(&oa, &keyName, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL, NULL);
    status = ZwOpenKey(&hKey, KEY_READ, &oa);
    if (NT_SUCCESS(status)) {
        UCHAR buf[sizeof(KEY_VALUE_PARTIAL_INFORMATION) + 384];
        ULONG len = 0;
        UNICODE_STRING valName;
        OemCfgDecodeWide(valBuf, (ULONG)(sizeof(valBuf) / sizeof(valBuf[0])), kEncSeedValue, sizeof(kEncSeedValue));
        RtlInitUnicodeString(&valName, valBuf);
        status = ZwQueryValueKey(hKey, &valName, KeyValuePartialInformation, buf, sizeof(buf), &len);
        if (NT_SUCCESS(status) && len >= sizeof(KEY_VALUE_PARTIAL_INFORMATION)) {
            KEY_VALUE_PARTIAL_INFORMATION *info = (KEY_VALUE_PARTIAL_INFORMATION *)buf;
            if (info->Type == REG_SZ && info->DataLength >= sizeof(WCHAR) &&
                info->DataLength <= sizeof(buf) - sizeof(KEY_VALUE_PARTIAL_INFORMATION)) {
                WCHAR *ws = (WCHAR *)info->Data;
                ULONG n = info->DataLength / sizeof(WCHAR);
                char raw[160];
                ULONG i = 0;
                int valid = 1;
                while (i < n && ws[i] != 0) {
                    if (i >= sizeof(raw) - 1 || ws[i] < 0x20 || ws[i] > 0x7E) {
                        valid = 0;
                        break;
                    }
                    raw[i] = (char)ws[i];
                    ++i;
                }
                if (valid && i > 0) {
                    raw[i] = 0;
                    if (i > 3 && raw[0] == 's' && raw[1] == '2' && raw[2] == ':') {
                        if (OemCfgFilterDecodeSeedToken(raw, i, candidate, sizeof(candidate)))
                            RtlCopyMemory(g_Seed, candidate, OemCfgFilterStrLen(candidate, OEMCFG_SEED_MAX - 1) + 1);
                    } else if (i <= OEMCFG_SEED_MAX_LEN) {
                        /* Legacy plaintext registry value (migration only; the
                         * loader overwrites it with an s2: token on next load). */
                        RtlCopyMemory(g_Seed, raw, i + 1);
                    }
                    OemCfgFilterWipe(raw, sizeof(raw));
                    OemCfgFilterWipe(candidate, sizeof(candidate));
                }
            }
        }
        ZwClose(hKey);
    }
}

/* Pool tag derived from the active seed (no fixed constant pool-tag tell).
 * ExAllocatePool2 tag remains a 4-byte pool-header value that kernel anti-cheat
 * can still inspect; this only removes the constant-tag footprint. */
static ULONG OemCfgFilterPoolTag(void)
{
    ULONG h = 2166136261u;
    const char *p;
    for (p = g_Seed; *p; ++p) { h ^= (u8)*p; h *= 16777619u; }
    h ^= 0x5A5A3C69u;
    if (h == 0) h = 0x6D2F5A31u;
    return h;
}

static void OemCfgFilterBuildCtlName(WCHAR *out, ULONG cap)
{
    static const WCHAR kHex[] = L"0123456789abcdef";
    char prefix[16];
    u64 h = 1469598103934665603ULL;
    ULONG i;
    const char *p;

    if (cap < 17) { if (cap) out[0] = 0; return; }
    OemCfgDecodeAscii(prefix, sizeof(prefix), kEncCtlPrefix, sizeof(kEncCtlPrefix));
    for (p = prefix; *p; ++p) { h ^= (u8)*p; h *= 1099511628211ULL; }
    for (i = 0; g_Seed[i] != 0; ++i) { h ^= (u8)g_Seed[i]; h *= 1099511628211ULL; }
    for (i = 0; i < 16; ++i) out[i] = kHex[(h >> (60 - i * 4)) & 0xF];
    out[16] = 0;
}

static void OemCfgFilterConcatW(WCHAR *dst, ULONG cap, const WCHAR *a, const WCHAR *b)
{
    ULONG p = 0, i = 0;
    if (cap == 0) return;
    while (a[p] != 0 && p + 1 < cap) { dst[p] = a[p]; ++p; }
    while (b[i] != 0 && p + 1 < cap) { dst[p++] = b[i++]; }
    dst[p] = 0;
}
#endif

static ULONG OemCfgFilterStrLen(const char *s, ULONG maxLen)
{
    ULONG n = 0;
    while (n < maxLen && s[n] != 0) n++;
    return n;
}

/* Shared digest builder. Preimage layout:
 *   prefix + (domain ? domain + ":" : "") + seed + ":" + orig[0..origLen)
 * The prefix and optional domain keep field derivations separated while
 * preserving the exact byte-for-byte preimages used by existing surfaces and
 * the CfgCtl model mirror. */
static void OemCfgFilterBuildDigest(const char *prefix, const char *domain,
                                    const char *seed, const char *orig, ULONG origLen,
                                    u8 digest[32])
{
    u8 buf[OEMCFG_HASH_MAX];
    u32 m = 0, i;
    const char *p;

    for (p = prefix; *p && m < sizeof(buf) - 1; ++p) buf[m++] = (u8)*p;
    if (domain != NULL) {
        for (p = domain; *p && m < sizeof(buf) - 1; ++p) buf[m++] = (u8)*p;
        if (m < sizeof(buf) - 1) buf[m++] = ':';
    }
    for (p = seed; *p && m < sizeof(buf) - 1; ++p) buf[m++] = (u8)*p;
    if (m < sizeof(buf) - 1) buf[m++] = ':';
    for (i = 0; i < origLen && m < sizeof(buf) - 1; ++i) buf[m++] = (u8)orig[i];
    Sha256(buf, m, digest);
}

static const char kCrockford[] = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";

static int OemCfgFilterContainsCI(const char *hay, const char *needle)
{
    size_t i, nlen = 0, hlen = 0;
    while (hay[hlen]) hlen++;
    while (needle[nlen]) nlen++;
    if (nlen == 0 || nlen > hlen) return 0;
    for (i = 0; i + nlen <= hlen; ++i) {
        size_t k;
        for (k = 0; k < nlen; ++k) {
            char a = hay[i + k], b = needle[k];
            if (a >= 'A' && a <= 'Z') a = (char)(a - 'A' + 'a');
            if (b >= 'A' && b <= 'Z') b = (char)(b - 'A' + 'a');
            if (a != b) break;
        }
        if (k == nlen) return 1;
    }
    return 0;
}

/* Format-preserving derivation: same length and character classes as orig.
 * digest = SHA-256("hwidlab/disk-pattern/v1/" + domain + ":" + seed + ":" + orig)
 * digits -> digit, A-Z -> upper, a-z -> lower, anything else kept. */
static void OemCfgFilterDerivePattern(const char *domain, const char *orig, char *out)
{
    char prefix[32];
    OemCfgDecodeAscii(prefix, sizeof(prefix), kEncPrefixPattern, sizeof(kEncPrefixPattern));
    u8 digest[32];
    u8 tmp[32];
    u32 i, idx = 0;

    OemCfgFilterBuildDigest(prefix, domain, g_Seed, orig,
                            OemCfgFilterStrLen(orig, OEMCFG_HASH_MAX), digest);

    for (i = 0; orig[i] != 0; ++i) {
        char c = orig[i];
        if (idx >= 32) {
            RtlCopyMemory(tmp, digest, 32);
            Sha256(tmp, 32, digest);
            idx = 0;
        }
        if (c >= '0' && c <= '9') out[i] = (char)('0' + (digest[idx++] % 10));
        else if (c >= 'A' && c <= 'Z') out[i] = (char)('A' + (digest[idx++] % 26));
        else if (c >= 'a' && c <= 'z') out[i] = (char)('a' + (digest[idx++] % 26));
        else out[i] = c;
    }
    out[i] = 0;
}

/* Fill out[0..n-1] with a deterministic Crockford token derived from salt+orig. */
static void OemCfgFilterFillDerived(const char *salt, const char *orig, ULONG origLen, char *out, ULONG n)
{
    char prefix[32];
    OemCfgDecodeAscii(prefix, sizeof(prefix), kEncPrefixField, sizeof(kEncPrefixField));
    u8 digest[32];
    u8 tmp[32];
    u32 i;

    OemCfgFilterBuildDigest(prefix, salt, g_Seed, orig, origLen, digest);
    for (i = 0; i < n; ++i) {
        if (i > 0 && (i % 32) == 0) {
            RtlCopyMemory(tmp, digest, sizeof(tmp));
            Sha256(tmp, sizeof(tmp), digest);
        }
        out[i] = kCrockford[digest[i % 32] & 31];
    }
}

/* Real vendor disk model catalogs (v2). Choose a model whose length equals the
 * trimmed original model length and whose media class matches the original
 * (HDD vs SSD), selected by hash. Mirrored in CfgCtl.cpp DiskProductToken. */
static const char *const kHddModels[] = {
    "ST1000DM010-2EP102", "ST2000DM008-2FR102", "ST500DM009-2F110A", "ST4000DM004-2CV104",
    "WDC WD10EZEX-08WN4A0", "WDC WD5000AZLX-00K4KA0", "WDC WD20EZBX-00AYRA0", "WDC WD10SPZX-21Z10T0",
    "TOSHIBA HDWD110", "TOSHIBA DT01ACA100", "TOSHIBA DT01ACA200", "TOSHIBA MQ04ABF100",
    "HGST HTS721010A9E630", "HGST HTS541010B7E610", "HGST HTS725050A7E630", "HGST HTS545050B7E660"
};
static const char *const kSsdModels[] = {
    "Samsung SSD 970 EVO Plus 500GB", "Samsung SSD 970 EVO Plus 1TB", "Samsung SSD 970 EVO Plus 250GB",
    "Samsung SSD 970 EVO Plus 2TB",
    "Samsung SSD 980 PRO 500GB", "Samsung SSD 980 PRO 1TB", "Samsung SSD 860 EVO 500GB",
    "Samsung SSD 870 QVO 1TB", "Samsung SSD 980 500GB",
    "SAMSUNG MZVLW256HEHP-000H1", "SAMSUNG MZVLB256HAHQ-000L7", "Micron_2200V_MTFDHBA256TCK",
    "WDC PC SN730 SDBQNTY-256G-1001", "WDC PC SN530 SDBPNPZ-512G-1002", "WDC PC SN520 SDAPNUW-256G-1006",
    "WD Blue SN550 500GB", "WD Blue SN570 1TB",
    "KINGSTON SA2000M8500G", "KINGSTON SNVS/500G", "KINGSTON SNVS/256G", "KINGSTON SNV2S/1000G", "KINGSTON SUV400S37240G",
    "CT500MX500SSD1", "CT1000MX500SSD1", "CT500P1SSD8", "CT1000P3PSSD8", "CT256MX100SSD1",
    "SK hynix PC601 HFS512GD9TNG-L2A0A", "SK hynix BC501 HFM256GDJTNG-8310A", "SK hynix PC711 HFS001TDE9X081N", "SK hynix PC601 HFS256GD9TNG-L2A0A",
    "INTEL SSDPEKNW512G8", "INTEL SSDPEKKW256G7", "INTEL SSDSC2KW512G8",
    "Micron_2200V_MTFDHBA512TCK", "Micron_2450_MTFDKBA512TFK",
    "SanDisk SDSSDH3 500G", "SanDisk SDSSDA240G",
    "TOSHIBA THNSN5256GPUK", "TOSHIBA XG6 KXG60ZNV512G", "TOSHIBA XG5 KXG50ZNV256G"
};
static const char *const kDiskBrands[10] = {
    "Samsung", "WDC", "Seagate", "Toshiba", "Kingston",
    "Crucial", "Intel", "SK hynix", "Micron", "SanDisk"
};

static int OemCfgFilterIsHddModel(const char *orig)
{
    static const char *const kHddMarkers[] = {
        "hgst", "hts", "hua", "travelstar", "wdc wd", "wd10", "wd20", "wd50", "wd80", "wd500",
        "st1000", "st2000", "st500", "st400", "st3000", "st4000", "st8000", "seagate",
        "toshiba hdw", "toshiba dt", "toshiba mq", "barracuda", "hitachi"
    };
    for (size_t i = 0; i < sizeof(kHddMarkers) / sizeof(kHddMarkers[0]); ++i) {
        if (OemCfgFilterContainsCI(orig, kHddMarkers[i])) return 1;
    }
    return 0;
}

/* Coarse capacity class of a disk model string: 128/256/512/1024/2048/4096/8192,
 * or 0 when unknown. Used to keep catalog models consistent with the drive's
 * real capacity (avoid e.g. a 512GB-labelled SSD on a 256GB disk). */
static int OemCfgFilterCapClass(const char *s)
{
    size_t i = 0;
    while (s[i]) {
        if (s[i] >= '0' && s[i] <= '9') {
            unsigned v = 0;
            size_t st = i;
            while (s[i] >= '0' && s[i] <= '9' && i - st < 6) { v = v * 10 + (unsigned)(s[i] - '0'); ++i; }
            if (v >= 120 && v <= 128) return 128;
            if (v >= 240 && v <= 256) return 256;
            if (v >= 480 && v <= 512) return 512;
            if (v == 1000 || v == 1024) return 1024;
            if (v == 2000 || v == 2048) return 2048;
            if (v == 4000 || v == 4096) return 4096;
            if (v == 8000 || v == 8192) return 8192;
            continue;
        }
        ++i;
    }
    if (OemCfgFilterContainsCI(s, "1TB")) return 1024;
    if (OemCfgFilterContainsCI(s, "2TB")) return 2048;
    if (OemCfgFilterContainsCI(s, "4TB")) return 4096;
    if (OemCfgFilterContainsCI(s, "8TB")) return 8192;
    /* HDD family codes that do not spell the capacity as a standalone number */
    if (OemCfgFilterContainsCI(s, "wd10") || OemCfgFilterContainsCI(s, "st1000") || OemCfgFilterContainsCI(s, "hdwd110") ||
        OemCfgFilterContainsCI(s, "dt01aca100") || OemCfgFilterContainsCI(s, "mq04abf100") ||
        OemCfgFilterContainsCI(s, "hts721010") || OemCfgFilterContainsCI(s, "hts541010")) return 1024;
    if (OemCfgFilterContainsCI(s, "wd20") || OemCfgFilterContainsCI(s, "st2000") || OemCfgFilterContainsCI(s, "hdwd120") ||
        OemCfgFilterContainsCI(s, "dt01aca200")) return 2048;
    if (OemCfgFilterContainsCI(s, "wd5000") || OemCfgFilterContainsCI(s, "wd50") || OemCfgFilterContainsCI(s, "st500") ||
        OemCfgFilterContainsCI(s, "hts725050") || OemCfgFilterContainsCI(s, "hts545050")) return 512;
    if (OemCfgFilterContainsCI(s, "st4000") || OemCfgFilterContainsCI(s, "wd40")) return 4096;
    if (OemCfgFilterContainsCI(s, "st8000") || OemCfgFilterContainsCI(s, "wd80")) return 8192;
    return 0;
}

static void OemCfgFilterDeriveModel(const char *orig, ULONG origLen, char *out, ULONG n)
{
    char prefix[32];
    OemCfgDecodeAscii(prefix, sizeof(prefix), kEncPrefixModel, sizeof(kEncPrefixModel));
    u8 cur[32];
    u32 i, pos = 0, idx = 1, outLen;
    const char *p;
    const char *const *catalog;
    size_t catalogCount, k, matches = 0, pick;
    int isHdd;

    /* Fixed-width fields (ATA 40, NVMe 40, SCSI 16) are space padded: derive
     * from the trimmed original so every surface maps to the same model as the
     * NUL-terminated StorageDeviceProperty ProductId, then pad with spaces.
     * Blank/zero/NUL-only model fields select a real catalog model of the same
     * capacity class/length rather than leaving an all-space (implausible) MN. */
    while (origLen > 0 && (orig[origLen - 1] == ' ' || orig[origLen - 1] == 0)) origLen--;
    outLen = (origLen < n) ? origLen : n;
    for (i = 0; i < n; ++i) out[i] = ' ';
    if (outLen == 0) {
        origLen = 0;
        outLen = n;
        if (outLen == 0) return;
    }

    OemCfgFilterBuildDigest(prefix, NULL, g_Seed, orig, origLen, cur);

    isHdd = OemCfgFilterIsHddModel(orig);
    catalog = isHdd ? kHddModels : kSsdModels;
    catalogCount = isHdd ? sizeof(kHddModels) / sizeof(kHddModels[0])
                         : sizeof(kSsdModels) / sizeof(kSsdModels[0]);
    /* Candidates: catalog models in the same media class whose length fits the
     * field (<= trimmed original length) and, when the original reveals its
     * capacity, carry the same capacity class. Entries identical to the
     * original or longer than outLen are skipped. Prefer exact-length matches;
     * otherwise allow shorter models (padded by the caller). */
    {
        int origCap = OemCfgFilterCapClass(orig);
        int pass;
        for (pass = 0; pass < 2 && matches == 0; ++pass) {
            for (k = 0; k < catalogCount; ++k) {
                size_t l = 0;
                while (catalog[k][l]) ++l;
                if (l > outLen || l == 0) continue;
                if (pass == 0 && l != outLen) continue;
                if (origCap != 0 && OemCfgFilterCapClass(catalog[k]) != origCap) continue;
                {
                    size_t q; int same = (l == origLen);
                    for (q = 0; same && q < l; ++q) {
                        char a = catalog[k][q], b = orig[q];
                        if (a >= 'A' && a <= 'Z') a = (char)(a - 'A' + 'a');
                        if (b >= 'A' && b <= 'Z') b = (char)(b - 'A' + 'a');
                        if (a != b) same = 0;
                    }
                    if (same) continue;
                }
                matches++;
            }
        }
    }
    if (matches > 0) {
        int origCap = OemCfgFilterCapClass(orig);
        int pass;
        pick = cur[0] % matches;
        for (pass = 0; pass < 2; ++pass) {
            for (k = 0; k < catalogCount; ++k) {
                size_t l = 0;
                while (catalog[k][l]) ++l;
                if (l > outLen || l == 0) continue;
                if (pass == 0 && l != outLen) continue;
                if (origCap != 0 && OemCfgFilterCapClass(catalog[k]) != origCap) continue;
                {
                    size_t q; int same = (l == origLen);
                    for (q = 0; same && q < l; ++q) {
                        char a = catalog[k][q], b = orig[q];
                        if (a >= 'A' && a <= 'Z') a = (char)(a - 'A' + 'a');
                        if (b >= 'A' && b <= 'Z') b = (char)(b - 'A' + 'a');
                        if (a != b) same = 0;
                    }
                    if (same) continue;
                }
                if (pick == 0) {
                    for (i = 0; i < l; ++i) out[i] = catalog[k][i];
                    return;
                }
                pick--;
            }
        }
    }
    /* Fallback (no catalog model of this exact length): brand + derived code. */
    for (p = kDiskBrands[cur[0] % 10]; *p && pos < outLen; ++p) out[pos++] = *p;
    if (pos < outLen) out[pos++] = ' ';
    while (pos < outLen) {
        if (idx >= 32) {
            u8 tmp[32];
            RtlCopyMemory(tmp, cur, 32);
            Sha256(tmp, 32, cur);
            idx = 0;
        }
        if ((pos % 9) == 8) out[pos++] = '-';
        else out[pos++] = kCrockford[cur[idx++] & 31];
    }
}

/* Replace a fixed-width field with a realistic derived model string.
 * nulPad=1: NUL-terminated string field (StorageDeviceProperty ProductId) -
 *   a shorter catalog model is NUL-padded and the rest of the region zeroed.
 * nulPad=0: fixed space-padded field (SCSI INQUIRY product). */
static void OemCfgFilterPatchModelField(char *s, ULONG len, int nulPad)
{
    char out[64];
    char in[65];
    ULONG off;
    if (len == 0) return;
    for (off = 0; off < len; off += 64) {
        ULONG chunk = len - off, k, mlen;
        if (chunk > 64) chunk = 64;
        /* Fixed-width SCSI fields are not NUL terminated; DeriveModel's
         * catalog lookups treat the original as a C string. */
        RtlCopyMemory(in, s + off, chunk);
        in[chunk] = 0;
        OemCfgFilterDeriveModel(in, chunk, out, chunk);
        if (nulPad) {
            mlen = chunk;
            while (mlen > 0 && out[mlen - 1] == ' ') mlen--;
            for (k = 0; k < mlen; ++k) s[off + k] = out[k];
            s[off + mlen] = 0;
            for (k = mlen + 1; k < chunk; ++k) s[off + k] = 0;
        } else {
            RtlCopyMemory(s + off, out, chunk);
        }
    }
}

/* Fill out[0..n-1] with derived raw bytes from salt+orig (chained SHA-256). */
static void OemCfgFilterFillBytes(const char *salt, const char *orig, ULONG origLen, u8 *out, ULONG n)
{
    char prefix[32];
    OemCfgDecodeAscii(prefix, sizeof(prefix), kEncPrefixBytes, sizeof(kEncPrefixBytes));
    u8 digest[32];
    u32 i, done = 0;

    OemCfgFilterBuildDigest(prefix, salt, g_Seed, orig, origLen, digest);
    while (done < n) {
        for (i = 0; i < 32 && done < n; ++i, ++done) out[done] = digest[i];
        if (done < n) {
            u8 prev[32];
            RtlCopyMemory(prev, digest, 32);
            Sha256(prev, 32, digest);
        }
    }
}

/* Replace a NUL-terminated text field in place with same-length derived token. */
static void OemCfgFilterPatchTextInPlace(char *s, ULONG maxLen, const char *salt)
{
    ULONG len = OemCfgFilterStrLen(s, maxLen);
    char out[128];
    ULONG off;

    if (len == 0) return;
    for (off = 0; off < len; off += 64) {
        ULONG chunk = len - off;
        if (chunk > 64) chunk = 64;
        OemCfgFilterFillDerived(salt, s + off, chunk, out, chunk);
        RtlCopyMemory(s + off, out, chunk);
    }
}

/* Replace a fixed-width field (not necessarily NUL terminated) in place. */
static void OemCfgFilterPatchFixedField(char *s, ULONG len, const char *salt)
{
    char out[64];
    ULONG off;

    if (len == 0) return;
    for (off = 0; off < len; off += 64) {
        ULONG chunk = len - off;
        if (chunk > 64) chunk = 64;
        OemCfgFilterFillDerived(salt, s + off, chunk, out, chunk);
        RtlCopyMemory(s + off, out, chunk);
    }
}

/* Copy a serial field into a NUL-terminated buffer, trimming leading/trailing
 * space and NUL padding exactly the same way for every storage surface. */
static ULONG OemCfgFilterTrimSerialCopy(const char *src, ULONG srcLen, char *dst, ULONG cap)
{
    ULONG start = 0, end = srcLen, i, n;

    if (dst == NULL || cap == 0) return 0;
    dst[0] = 0;
    while (end > 0 && (src[end - 1] == ' ' || src[end - 1] == 0)) end--;
    while (start < end && (src[start] == ' ' || src[start] == 0)) start++;
    n = end - start;
    if (n > cap - 1) n = cap - 1;
    for (i = 0; i < n; ++i) dst[i] = src[start + i];
    dst[n] = 0;
    return n;
}

static int OemCfgFilterSerialIsAlnum(char c)
{
    return (c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z');
}

/* True for a Windows NVMe OUI-style serial: four 4-hex groups separated by
 * underscores, optionally followed by punctuation (e.g. "0025_38B9_81B0_39F8."). */
static int OemCfgFilterSerialIsNvmeOuiStyle(const char *s)
{
    ULONG i;
    for (i = 0; i < 19; ++i) {
        int groupPos = (int)(i % 5);
        if (groupPos == 4) {
            if (s[i] != '_') return 0;
        } else {
            char c = s[i];
            if (!((c >= '0' && c <= '9') || (c >= 'A' && c <= 'F') || (c >= 'a' && c <= 'f'))) return 0;
        }
    }
    for (i = 19; s[i] != 0; ++i) {
        if (OemCfgFilterSerialIsAlnum(s[i])) return 0;
    }
    return 1;
}

static int OemCfgFilterSerialIsPlaceholder(const char *s)
{
    static const char *const kPlaceholders[] = {
        "to be filled", "not applicable", "not specified", "unknown",
        "none", "default", "placeholder", "n/a", "tbd", "o.e.m",
        "serial number", "system serial", "chassis serial", "baseboard serial"
    };
    ULONG i;
    char first = 0;
    int have = 0, same = 1;

    for (i = 0; s[i] != 0; ++i) {
        char c = s[i];
        if (!OemCfgFilterSerialIsAlnum(c)) continue;
        if (!have) { first = c; have = 1; }
        else if (c != first) same = 0;
    }
    if (!have || same) return 1;
    for (i = 0; i < sizeof(kPlaceholders) / sizeof(kPlaceholders[0]); ++i) {
        if (OemCfgFilterContainsCI(s, kPlaceholders[i])) return 1;
    }
    return 0;
}

/* Disk serial format realism: preserve a bounded leading manufacturer prefix
 * and derive the rest with the shared format-preserving pattern mapping.
 * Exact prefix rule (applied to the trimmed serial):
 *   - empty, all-same-alphanumeric or placeholder text -> preserve 0 alnum;
 *   - a Windows NVMe OUI-style 4x4 hex group serial -> preserve the first
 *     two 4-hex groups (8 alnum, e.g. "0025_38B9_");
 *   - any other serial -> preserve up to 6 leading alnum characters
 *     (e.g. "JR1000" from "JR1000BNKPDMVE", "WD-WCC" from "WD-WCC4N...");
 *   - entropy cap: always derive at least half the alphanumeric characters
 *     (and at least 4 for short strings): preserve <= alnumCount/2, and
 *     preserve 0 when alnumCount < 8. Punctuation is always kept in place
 *     by the pattern mapping, as are per-character case/digit classes; when
 *     every alphanumeric is [0-9A-Fa-f] the derived tail stays hex too.
 * The prefix and tail are derived from the full original serial in one
 * SHA-256 preimage ("serial" domain), so every storage surface agrees. */
static ULONG OemCfgFilterSerialPrefixAlnum(const char *orig)
{
    ULONG alnum = 0, i, maxPrefix;

    for (i = 0; orig[i] != 0; ++i) {
        if (OemCfgFilterSerialIsAlnum(orig[i])) alnum++;
    }
    if (alnum == 0 || alnum < 8) return 0;
    if (OemCfgFilterSerialIsPlaceholder(orig)) return 0;
    maxPrefix = OemCfgFilterSerialIsNvmeOuiStyle(orig) ? 8 : 6;
    if (maxPrefix > alnum / 2) maxPrefix = alnum / 2;
    return maxPrefix;
}

static int OemCfgFilterSerialIsHexAlnum(const char *orig)
{
    ULONG i;
    int have = 0;

    for (i = 0; orig[i] != 0; ++i) {
        char c = orig[i];
        if (!OemCfgFilterSerialIsAlnum(c)) continue;
        if (!((c >= '0' && c <= '9') || (c >= 'A' && c <= 'F') || (c >= 'a' && c <= 'f'))) {
            return 0;
        }
        have = 1;
    }
    return have;
}

static char OemCfgFilterSerialNextChar(char c, int hexOnly)
{
    if (c >= '0' && c <= '9') return (c == '9') ? '0' : (char)(c + 1);
    if (c >= 'A' && c <= 'Z') {
        if (hexOnly) return (c >= 'F') ? 'A' : (char)(c + 1);
        return (c == 'Z') ? 'A' : (char)(c + 1);
    }
    if (c >= 'a' && c <= 'z') {
        if (hexOnly) return (c >= 'f') ? 'a' : (char)(c + 1);
        return (c == 'z') ? 'a' : (char)(c + 1);
    }
    return c;
}

static void OemCfgFilterDeriveSerial(const char *orig, char *out)
{
    ULONG preserve, seen = 0, i;
    int hexOnly = OemCfgFilterSerialIsHexAlnum(orig);

    OemCfgFilterDerivePattern("serial", orig, out);
    preserve = OemCfgFilterSerialPrefixAlnum(orig);
    for (i = 0; orig[i] != 0; ++i) {
        if (!OemCfgFilterSerialIsAlnum(orig[i])) continue;
        if (seen < preserve) {
            out[i] = orig[i];
        } else if (hexOnly) {
            /* Keep all-hex serials (e.g. NVMe OUI-style groups) hex-shaped. */
            if (orig[i] >= 'A' && orig[i] <= 'F') out[i] = (char)('A' + ((out[i] - 'A') % 6));
            else if (orig[i] >= 'a' && orig[i] <= 'f') out[i] = (char)('a' + ((out[i] - 'a') % 6));
        }
        seen++;
    }
    /* Format-preserving hashes can coincide with the original with tiny
     * probability; guarantee the derived serial is never the original. */
    if (strcmp(out, orig) == 0 && seen > preserve) {
        ULONG target = preserve;
        seen = 0;
        for (i = 0; orig[i] != 0; ++i) {
            if (!OemCfgFilterSerialIsAlnum(orig[i])) continue;
            if (seen == target) {
                out[i] = OemCfgFilterSerialNextChar(orig[i], hexOnly);
                break;
            }
            seen++;
        }
    }
}

/* Trimmed original serial -> format-preserving derived serial (same length and
 * character classes), written into a fixed-width space-padded ASCII field.
 * Plausibility rules (EAC/HWID checks): every output byte is printable ASCII
 * (no NUL/control), blank or all-zero fields get a deterministic non-blank
 * token, and an all-same/placeholder result is perturbed so no "000...000" or
 * blank serial is ever exposed. */
static void OemCfgFilterWriteSerialField(char *dst, ULONG fieldLen, const char *orig, ULONG origLen)
{
    char trimmed[256];
    char pattern[256];
    ULONG tlen = 0, i;
    int have_alnum = 0;

    if (dst == NULL || fieldLen == 0) return;
    pattern[0] = 0;
    if (orig != NULL) {
        ULONG start = 0, end = origLen;
        while (start < end && (orig[start] == ' ' || orig[start] == 0)) start++;
        while (end > start && (orig[end - 1] == ' ' || orig[end - 1] == 0)) end--;
        for (i = start; i < end && tlen + 1 < sizeof(trimmed); ++i) {
            unsigned char c = (unsigned char)orig[i];
            if (c == 0) break;
            if (c < 0x20 || c > 0x7E) continue;
            trimmed[tlen++] = (char)c;
            if (OemCfgFilterSerialIsAlnum((char)c)) have_alnum = 1;
        }
    }
    trimmed[tlen] = 0;
    if (tlen == 0 || !have_alnum) {
        ULONG tok = fieldLen < 16 ? fieldLen : 16;
        int same = 1;
        if (tok == 0) tok = 1;
        OemCfgFilterFillDerived("serial-fallback", "blank", 5, pattern, tok);
        for (i = 1; i < tok; ++i) if (pattern[i] != pattern[0]) { same = 0; break; }
        if (same || (pattern[0] == '0' && (tok < 2 || pattern[1] == '0'))) {
            pattern[tok - 1] = OemCfgFilterSerialNextChar(pattern[tok - 1], 0);
        }
        for (i = 0; i < fieldLen; ++i) dst[i] = (i < tok) ? pattern[i] : ' ';
        return;
    }
    OemCfgFilterDeriveSerial(trimmed, pattern);
    pattern[tlen] = 0;
    {
        int same = 1, all_zero = 1;
        for (i = 1; i < tlen; ++i) if (pattern[i] != pattern[0]) { same = 0; break; }
        for (i = 0; i < tlen; ++i) {
            if (pattern[i] != '0' && pattern[i] != ' ') { all_zero = 0; break; }
        }
        if ((same || all_zero) && tlen > 0) {
            pattern[tlen - 1] = OemCfgFilterSerialNextChar(pattern[tlen - 1], 0);
        }
    }
    for (i = 0; i < fieldLen; ++i) {
        dst[i] = (i < tlen) ? pattern[i] : ' ';
    }
}

/* Canonical per-disk firmware revision (v4.5.25). Every storage surface of one
 * disk derives the same 8-char Crockford token (NVMe Identify FR, ATA
 * firmware, descriptor ProductRevision, STORAGE_HW_FIRMWARE_INFO Revision and
 * the first 4 chars for SCSI INQUIRY's 4-byte revision field).
 *
 * Rule: the common, cross-surface identity is the normalized original firmware
 * revision prefix (trimmed printable ASCII, case-folded, first 4 chars), since
 * STORAGE_HW_FIRMWARE_INFO and SCSI INQUIRY carry only the revision and do not
 * expose model/serial. SHA-256("hwidlab/disk-field/v1/revision-v2:" + seed +
 * ":" + "rev4=<4 chars>") is expanded to 8 Crockford chars. When the original
 * revision is missing/zero/short/generic (empty, spaces, "1.0", all-same,
 * "NONE", ...), the context falls back to the normalized original revision +
 * model + serial, so placeholder-revision disks still separate by identity and
 * never fall back to a single global token. Cross-surface agreement is exact
 * for usable revisions; placeholder-only surfaces agree as far as their
 * available context allows. */
#define OEMCFG_REV_TEXT_MAX   16
#define OEMCFG_REV_MODEL_MAX  64
#define OEMCFG_REV_SERIAL_MAX 64

typedef struct _OEMCFG_REVISION_CONTEXT {
    char Revision[OEMCFG_REV_TEXT_MAX];
    char Model[OEMCFG_REV_MODEL_MAX];
    char Serial[OEMCFG_REV_SERIAL_MAX];
} OEMCFG_REVISION_CONTEXT;

static void OemCfgFilterRevisionNormalize(char *dst, ULONG cap, const char *src, ULONG srcLen)
{
    ULONG i = 0, n = 0;

    if (dst == NULL || cap == 0) return;
    dst[0] = 0;
    if (src == NULL) return;
    while (i < srcLen && src[i] == ' ') i++;
    while (i < srcLen && src[i] != 0) {
        unsigned char c = (unsigned char)src[i++];
        if (c < 0x20 || c > 0x7E) continue;
        if (n + 1 < cap) dst[n++] = (char)c;
    }
    while (n > 0 && dst[n - 1] == ' ') n--;
    dst[n] = 0;
}

static void OemCfgFilterRevisionContextInit(OEMCFG_REVISION_CONTEXT *ctx,
    const char *rev, ULONG revLen, const char *model, ULONG modelLen,
    const char *serial, ULONG serialLen)
{
    if (ctx == NULL) return;
    OemCfgFilterRevisionNormalize(ctx->Revision, sizeof(ctx->Revision), rev, revLen);
    OemCfgFilterRevisionNormalize(ctx->Model, sizeof(ctx->Model), model, modelLen);
    OemCfgFilterRevisionNormalize(ctx->Serial, sizeof(ctx->Serial), serial, serialLen);
}

static int OemCfgFilterRevisionIsPlaceholder(const char *rev)
{
    char up[OEMCFG_REV_TEXT_MAX];
    ULONG n = 0;
    int has_alpha = 0, same = 1;

    if (rev == NULL) return 1;
    while (rev[n] != 0 && n + 1 < sizeof(up)) {
        char c = rev[n];
        char u = (c >= 'a' && c <= 'z') ? (char)(c - 'a' + 'A') : c;
        up[n] = u;
        if (u >= 'A' && u <= 'Z') has_alpha = 1;
        if (n > 0 && u != up[0]) same = 0;
        ++n;
    }
    up[n] = 0;
    if (n < 4) return 1;
    if (!has_alpha || same) return 1;
    if (strcmp(up, "N/A") == 0 || strcmp(up, "NONE") == 0 ||
        strcmp(up, "NULL") == 0 || strcmp(up, "UNKNOWN") == 0 ||
        strcmp(up, "DEFAULT") == 0 || strcmp(up, "INVALID") == 0) return 1;
    return 0;
}

static ULONG OemCfgFilterRevisionAppend(char *buf, ULONG cap, ULONG pos, const char *s)
{
    while (s != NULL && *s != 0 && pos + 1 < cap) buf[pos++] = *s++;
    return pos;
}

static void OemCfgFilterDeriveCanonicalRevision(const OEMCFG_REVISION_CONTEXT *ctx,
                                                char out[OEMCFG_REVISION_LEN + 1])
{
    char context[OEMCFG_REV_TEXT_MAX + OEMCFG_REV_MODEL_MAX + OEMCFG_REV_SERIAL_MAX + 64];
    const char *rev = (ctx != NULL) ? ctx->Revision : "";
    const char *model = (ctx != NULL) ? ctx->Model : "";
    const char *serial = (ctx != NULL) ? ctx->Serial : "";
    ULONG len = 0, i;

    if (OemCfgFilterRevisionIsPlaceholder(rev)) {
        len = OemCfgFilterRevisionAppend(context, sizeof(context), len, "rev=");
        len = OemCfgFilterRevisionAppend(context, sizeof(context), len, rev);
        len = OemCfgFilterRevisionAppend(context, sizeof(context), len, ";model=");
        len = OemCfgFilterRevisionAppend(context, sizeof(context), len, model);
        len = OemCfgFilterRevisionAppend(context, sizeof(context), len, ";serial=");
        len = OemCfgFilterRevisionAppend(context, sizeof(context), len, serial);
    } else {
        len = OemCfgFilterRevisionAppend(context, sizeof(context), len, "rev4=");
        for (i = 0; i < OEMCFG_SCSI_REVISION_LEN && rev[i] != 0; ++i) {
            char c = rev[i];
            if (c >= 'a' && c <= 'z') c = (char)(c - 'a' + 'A');
            if (len + 1 < sizeof(context)) context[len++] = c;
        }
    }
    OemCfgFilterFillDerived("revision-v2", context, len, out, OEMCFG_REVISION_LEN);
    out[OEMCFG_REVISION_LEN] = 0;
}

static void OemCfgFilterPatchRevisionField(char *s, ULONG fieldLen,
                                           const OEMCFG_REVISION_CONTEXT *ctx)
{
    char rev[OEMCFG_REVISION_LEN + 1];
    ULONG i;

    if (s == NULL || fieldLen == 0) return;
    OemCfgFilterDeriveCanonicalRevision(ctx, rev);
    for (i = 0; i < fieldLen; ++i) {
        s[i] = (i < OEMCFG_REVISION_LEN) ? rev[i] : ' ';
    }
}

/* ------------------------------------------------------------------------- */


/* ==========================================================================
 * Live GPU / monitor identity layer (v5.1, host-testable core).
 *
 * The filter intercepts live GPU/monitor surfaces on top of the registry/
 * journal layers:
 *   - display/GPU PnP device-ID queries and PCI config reads (derived PCI
 *     identity map from CfgCtl);
 *   - vendor display device IOCTL replies (GPU UUID tokens, mapped board
 *     serial / driver version/date / PCI/display strings, binary UUID map);
 *   - monitor EDID read replies (block-0 EDID derivation mirroring
 *     edid-override.ps1) and monitor ID query strings (derived PNP/product).
 * All derivations are deterministic from the same seed and shared domains as
 * the user-mode layer; restores rely on reboot/driver unload and journaled
 * registry originals. No raw identifier is logged.
 * ========================================================================== */
#define OEMCFG_GPU_MAP_MAX        192u
#define OEMCFG_GPU_MAP_STR_MAX    127u
#define OEMCFG_GPU_MAP_BUF_SIZE   128u
#define OEMCFG_GPU_MAP_KIND_TEXT  1u
#define OEMCFG_GPU_MAP_KIND_UUID  2u
#define OEMCFG_GPU_MAP_KIND_PCI   3u
#define OEMCFG_IOCTL_GPU_MAP      0x00222018u

typedef struct _OEMCFG_GPU_MAP_ENTRY {
    ULONG Kind;
    ULONG OrigLen;
    ULONG DerivedLen;
    UCHAR Orig[OEMCFG_GPU_MAP_BUF_SIZE];
    UCHAR Derived[OEMCFG_GPU_MAP_BUF_SIZE];
} OEMCFG_GPU_MAP_ENTRY;

typedef struct _OEMCFG_GPU_MAP {
    ULONG Count;
    ULONG NvidiaChipId;
    OEMCFG_GPU_MAP_ENTRY Entries[OEMCFG_GPU_MAP_MAX];
} OEMCFG_GPU_MAP;

static OEMCFG_GPU_MAP g_GpuMap = { 0 };
static ULONG g_NvidiaChipId = 0;
#define OEMCFG_DERIVED_UUID_CACHE_MAX 128u
#define OEMCFG_DERIVED_EDID_CACHE_MAX 8u
static u8 g_DerivedUuidCache[OEMCFG_DERIVED_UUID_CACHE_MAX][16];
static LONG g_DerivedUuidCount = 0;
static u8 g_DerivedEdidCache[OEMCFG_DERIVED_EDID_CACHE_MAX][128];
static LONG g_DerivedEdidCount = 0;
#define OEMCFG_DERIVED_MONITOR_ID_MAX 64u
static char g_DerivedMonitorIdCache[OEMCFG_DERIVED_MONITOR_ID_MAX][8];
static LONG g_DerivedMonitorIdCount = 0;

static int OemCfgFilterDerivedMonitorIdSeen(const char *id7)
{
    int k;
    LONG count = InterlockedCompareExchange(&g_DerivedMonitorIdCount, 0, 0);
    if (id7 == NULL || count <= 0) return 0;
    if (count > (LONG)OEMCFG_DERIVED_MONITOR_ID_MAX) count = (LONG)OEMCFG_DERIVED_MONITOR_ID_MAX;
    for (k = 0; k < (int)count; ++k) {
        if (strcmp(g_DerivedMonitorIdCache[k], id7) == 0) return 1;
    }
    return 0;
}

static void OemCfgFilterDerivedMonitorIdRemember(const char *id7)
{
    LONG slot = InterlockedIncrement(&g_DerivedMonitorIdCount) - 1;
    if (slot < 0) return;
    if (slot >= (LONG)OEMCFG_DERIVED_MONITOR_ID_MAX) slot %= (LONG)OEMCFG_DERIVED_MONITOR_ID_MAX;
    RtlCopyMemory(g_DerivedMonitorIdCache[slot], id7, 7);
    g_DerivedMonitorIdCache[slot][7] = 0;
}

static int OemCfgFilterParseUuid36(const char *canon, u8 bytes[16])
{
    int i = 0, n = 0, hi = -1;
    if (canon == NULL) return 0;
    while (canon[i] != 0 && n < 16) {
        char c = canon[i++];
        int nib;
        if (c == '-') continue;
        nib = OemCfgFilterHexNibble(c);
        if (nib < 0) return 0;
        if (hi < 0) hi = nib;
        else {
            bytes[n++] = (u8)((hi << 4) | nib);
            hi = -1;
        }
    }
    for (; canon[i] != 0; ++i) if (canon[i] != '-') return 0;
    return n == 16 && hi < 0;
}

static int OemCfgFilterDerivedUuidSeen(const char *canon)
{
    u8 bytes[16];
    int k;
    LONG count = InterlockedCompareExchange(&g_DerivedUuidCount, 0, 0);
    if (canon == NULL || count <= 0) return 0;
    if (!OemCfgFilterParseUuid36(canon, bytes)) return 0;
    if (count > (LONG)OEMCFG_DERIVED_UUID_CACHE_MAX) count = (LONG)OEMCFG_DERIVED_UUID_CACHE_MAX;
    for (k = (int)count - 1; k >= 0; --k) {
        if (memcmp(g_DerivedUuidCache[k], bytes, 16) == 0) return 1;
    }
    return 0;
}

static void OemCfgFilterDerivedUuidRemember(const char *canon)
{
    u8 bytes[16];
    LONG slot;
    if (!OemCfgFilterParseUuid36(canon, bytes)) return;
    slot = InterlockedIncrement(&g_DerivedUuidCount) - 1;
    if (slot < 0) return;
    if (slot >= (LONG)OEMCFG_DERIVED_UUID_CACHE_MAX) {
        slot %= (LONG)OEMCFG_DERIVED_UUID_CACHE_MAX;
    }
    memcpy(g_DerivedUuidCache[slot], bytes, 16);
}

static int OemCfgFilterDerivedEdidSeen(const u8 *block)
{
    int k;
    LONG count = InterlockedCompareExchange(&g_DerivedEdidCount, 0, 0);
    if (block == NULL || count <= 0) return 0;
    if (count > (LONG)OEMCFG_DERIVED_EDID_CACHE_MAX) count = (LONG)OEMCFG_DERIVED_EDID_CACHE_MAX;
    for (k = 0; k < (int)count; ++k) {
        if (memcmp(g_DerivedEdidCache[k], block, 128) == 0) return 1;
    }
    return 0;
}

static void OemCfgFilterDerivedEdidRemember(const u8 *block)
{
    LONG slot = InterlockedIncrement(&g_DerivedEdidCount) - 1;
    if (slot < 0) return;
    if (slot >= (LONG)OEMCFG_DERIVED_EDID_CACHE_MAX) {
        slot %= (LONG)OEMCFG_DERIVED_EDID_CACHE_MAX;
    }
    memcpy(g_DerivedEdidCache[slot], block, 128);
}

static int OemCfgFilterIsHexCh(char c)
{
    return OemCfgFilterHexNibble(c) >= 0;
}

static int OemCfgFilterIsHexWide(WCHAR c)
{
    if (c >= L'0' && c <= L'9') return 1;
    if (c >= L'a' && c <= L'f') return 1;
    if (c >= L'A' && c <= L'F') return 1;
    return 0;
}

static WCHAR OemCfgFilterUpperWide(WCHAR c)
{
    if (c >= L'a' && c <= L'z') return (WCHAR)(c - L'a' + L'A');
    return c;
}

static void OemCfgFilterHashText(const char *text, u8 digest[32])
{
    Sha256((const u8 *)text, (u32)OemCfgFilterStrLen(text, OEMCFG_HASH_MAX), digest);
}

static int OemCfgFilterUuidTextCanonicalAt(const char *text, ULONG len, ULONG pos)
{
    ULONG i;
    if (pos + 36 > len) return 0;
    for (i = 0; i < 36; ++i) {
        char c = text[pos + i];
        if (i == 8 || i == 13 || i == 18 || i == 23) {
            if (c != '-') return 0;
        } else if (!OemCfgFilterIsHexCh(c)) {
            return 0;
        }
    }
    return 1;
}

static ULONG OemCfgFilterAppendStr(char *dst, ULONG cap, ULONG pos, const char *src)
{
    if (dst == NULL || src == NULL) return pos;
    while (*src != 0 && pos + 1 < cap) dst[pos++] = *src++;
    if (cap > 0) dst[pos < cap ? pos : cap - 1] = 0;
    return pos;
}

static ULONG OemCfgFilterAppendUInt(char *dst, ULONG cap, ULONG pos, unsigned int value,
                                    int width, int hex, int upper)
{
    char tmp[24];
    int n = 0;
    static const char kLo[] = "0123456789abcdef";
    static const char kUp[] = "0123456789ABCDEF";
    if (width < 1) width = 1;
    if (width > 16) width = 16;
    do {
        unsigned int d = hex ? (value & 0xFu) : (value % 10u);
        tmp[n++] = (hex ? (upper ? kUp : kLo) : kLo)[d];
        value = hex ? (value >> 4) : (value / 10u);
    } while ((value != 0 || n < width) && n < 16);
    while (pos + 1 < cap && n > 0) dst[pos++] = tmp[--n];
    if (cap > 0) dst[pos < cap ? pos : cap - 1] = 0;
    return pos;
}

static int OemCfgFilterStartsWithCI(const char *text, const char *prefix, ULONG maxLen)
{
    ULONG i;
    if (text == NULL || prefix == NULL) return 0;
    for (i = 0; prefix[i] != 0; ++i) {
        char a, b;
        if (i >= maxLen) return 0;
        a = text[i];
        b = prefix[i];
        if (a >= 'A' && a <= 'Z') a = (char)(a - 'A' + 'a');
        if (b >= 'A' && b <= 'Z') b = (char)(b - 'A' + 'a');
        if (a != b) return 0;
    }
    return 1;
}

/* NVIDIA open-gpu-kernel-modules gpu_uuid.c algorithm (V5 SHA1 UUID).
 * Golden vector (seed-a, chipId 0x0136, PDI derived): 1269e37d-4e29-5320-859b-88e39ac45b43.
 *
 * fixed 16-byte header + "NVIDIA GPU" + 0x02 + chipId LE16 + 0x08 + PDI LE64.
 * PDI mirrors CfgCtl DeriveNvidiaPdi (SHA256 first 8 bytes of
 * hwidlab/nvidia-pdi/v1/<seed>:<original-lower>). */
static void OemCfgFilterDeriveGpuUuidCanonical(const char *uuidText, int upper, char out[37])
{
    char key[40];
    char material[256];
    u8 digest[32];
    u8 sha1[20];
    u8 msg[38];
    static const u8 kHead[16] = {
        0xc8, 0x16, 0xc9, 0xa3, 0x52, 0x24, 0x56, 0xbf,
        0x9d, 0x9a, 0xac, 0x7e, 0xa7, 0x03, 0xfb, 0x5b};
    static const u8 kName[10] = {'N','V','I','D','I','A',' ','G','P','U'};
    ULONG i;
    unsigned int chip = g_NvidiaChipId ? g_NvidiaChipId : 0x0136u;
    int attempt;

    if (uuidText == NULL || OemCfgFilterStrLen(uuidText, 64) != 36) {
        if (out != NULL) out[0] = 0;
        return;
    }
    for (i = 0; i < 36; ++i) {
        char c = uuidText[i];
        if (c >= 'A' && c <= 'Z') c = (char)(c - 'A' + 'a');
        key[i] = c;
    }
    key[36] = 0;
    for (attempt = 0; attempt < 32; ++attempt) {
        ULONG m = 0;
        static const char kHexLo[] = "0123456789abcdef";
        static const char kHexUp[] = "0123456789ABCDEF";
        const char *hx = upper ? kHexUp : kHexLo;
        m = OemCfgFilterAppendStr(material, sizeof(material), m, "hwidlab/nvidia-pdi/v1/");
        m = OemCfgFilterAppendStr(material, sizeof(material), m, g_Seed);
        material[m++] = ':';
        m = OemCfgFilterAppendStr(material, sizeof(material), m, key);
        if (attempt > 0) {
            material[m++] = ':';
            m = OemCfgFilterAppendUInt(material, sizeof(material), m, (unsigned int)attempt, 1, 0, 0);
        }
        material[m] = 0;
        OemCfgFilterHashText(material, digest);
        RtlCopyMemory(msg, kHead, 16);
        RtlCopyMemory(msg + 16, kName, 10);
        msg[26] = 0x02;
        msg[27] = (u8)(chip & 0xFF);
        msg[28] = (u8)((chip >> 8) & 0xFF);
        msg[29] = 0x08;
        for (i = 0; i < 8; ++i) msg[30 + i] = digest[i];
        OemCfgFilterSha1(msg, 38, sha1);
        sha1[6] = (u8)((sha1[6] & 0x0F) | 0x50);
        sha1[8] = (u8)((sha1[8] & 0x3F) | 0x80);
        {
            char raw[33];
            for (i = 0; i < 16; ++i) {
                raw[i * 2] = hx[sha1[i] >> 4];
                raw[i * 2 + 1] = hx[sha1[i] & 0xF];
            }
            raw[32] = 0;
            out[0] = raw[0]; out[1] = raw[1]; out[2] = raw[2]; out[3] = raw[3];
            out[4] = raw[4]; out[5] = raw[5]; out[6] = raw[6]; out[7] = raw[7];
            out[8] = '-';
            out[9] = raw[8]; out[10] = raw[9]; out[11] = raw[10]; out[12] = raw[11];
            out[13] = '-';
            out[14] = raw[12]; out[15] = raw[13]; out[16] = raw[14]; out[17] = raw[15];
            out[18] = '-';
            out[19] = raw[16]; out[20] = raw[17]; out[21] = raw[18]; out[22] = raw[19];
            out[23] = '-';
            out[24] = raw[20]; out[25] = raw[21]; out[26] = raw[22]; out[27] = raw[23];
            out[28] = raw[24]; out[29] = raw[25]; out[30] = raw[26]; out[31] = raw[27];
            out[32] = raw[28]; out[33] = raw[29]; out[34] = raw[30]; out[35] = raw[31];
            out[36] = 0;
        }
        {
            int same = 1;
            for (i = 0; i < 36; ++i) {
                char a = out[i], bch = uuidText[i];
                if (a >= 'A' && a <= 'Z') a = (char)(a - 'A' + 'a');
                if (bch >= 'A' && bch <= 'Z') bch = (char)(bch - 'A' + 'a');
                if (a != bch) { same = 0; break; }
            }
            if (!same) return;
        }
    }
    for (i = 0; i < 36; ++i) out[i] = uuidText[i];
    out[36] = 0;
}

static int OemCfgFilterRewriteGpuUuidTokensAscii(char *buf, ULONG len)
{
    ULONG i = 0;
    int changed = 0;
    if (buf == NULL || !OemCfgFilterSeedValid()) return 0;
    while (i + 40 <= len) {
        int prefix = (buf[i] == 'G' || buf[i] == 'g') &&
                     (buf[i + 1] == 'P' || buf[i + 1] == 'p') &&
                     (buf[i + 2] == 'U' || buf[i + 2] == 'u') && buf[i + 3] == '-';
        int left = (i == 0) || !((buf[i - 1] >= '0' && buf[i - 1] <= '9') ||
                                 (buf[i - 1] >= 'A' && buf[i - 1] <= 'Z') ||
                                 (buf[i - 1] >= 'a' && buf[i - 1] <= 'z'));
        int right = (i + 40 == len) || !((buf[i + 40] >= '0' && buf[i + 40] <= '9') ||
                                         (buf[i + 40] >= 'A' && buf[i + 40] <= 'Z') ||
                                         (buf[i + 40] >= 'a' && buf[i + 40] <= 'z'));
        if (prefix && left && right && OemCfgFilterUuidTextCanonicalAt(buf, len, i + 4)) {
            char orig[40], repl[40];
            int upper = 0, has_up = 0, has_lo = 0;
            ULONG k;
            for (k = 0; k < 36; ++k) {
                char c = buf[i + 4 + k];
                orig[k] = c;
                if (c >= 'A' && c <= 'F') has_up = 1;
                if (c >= 'a' && c <= 'f') has_lo = 1;
            }
            orig[36] = 0;
            upper = has_up && !has_lo;
            if (OemCfgFilterDerivedUuidSeen(orig)) {
                i += 40;
                continue;
            }
            OemCfgFilterDeriveGpuUuidCanonical(orig, upper, repl);
            if (OemCfgFilterStrLen(repl, 64) == 36) {
                OemCfgFilterDerivedUuidRemember(repl);
                for (k = 0; k < 36; ++k) {
                    if (buf[i + 4 + k] != repl[k]) changed = 1;
                    buf[i + 4 + k] = repl[k];
                }
            }
            i += 40;
            continue;
        }
        ++i;
    }
    return changed;
}

static int OemCfgFilterRewriteGpuUuidTokensWide(WCHAR *buf, ULONG chars)
{
    ULONG i = 0;
    int changed = 0;
    if (buf == NULL || !OemCfgFilterSeedValid()) return 0;
    while (i + 40 <= chars) {
        int prefix = (buf[i] == L'G' || buf[i] == L'g') &&
                     (buf[i + 1] == L'P' || buf[i + 1] == L'p') &&
                     (buf[i + 2] == L'U' || buf[i + 2] == L'u') && buf[i + 3] == L'-';
        if (prefix) {
            char orig[40], repl[40];
            int upper = 0, has_up = 0, has_lo = 0, ok = 1;
            ULONG k;
            for (k = 0; k < 36; ++k) {
                WCHAR c = buf[i + 4 + k];
                if (k == 8 || k == 13 || k == 18 || k == 23) {
                    if (c != L'-') { ok = 0; break; }
                } else if (!OemCfgFilterIsHexWide(c)) { ok = 0; break; }
                if (c <= 0x7F) {
                    char a = (char)c;
                    orig[k] = a;
                    if (a >= 'A' && a <= 'F') has_up = 1;
                    if (a >= 'a' && a <= 'f') has_lo = 1;
                } else { ok = 0; break; }
            }
            if (ok) {
                orig[36] = 0;
                upper = has_up && !has_lo;
                if (OemCfgFilterDerivedUuidSeen(orig)) {
                    i += 40;
                    continue;
                }
                OemCfgFilterDeriveGpuUuidCanonical(orig, upper, repl);
                if (OemCfgFilterStrLen(repl, 64) == 36) {
                    OemCfgFilterDerivedUuidRemember(repl);
                    for (k = 0; k < 36; ++k) {
                        if (buf[i + 4 + k] != (WCHAR)repl[k]) changed = 1;
                        buf[i + 4 + k] = (WCHAR)repl[k];
                    }
                }
                i += 40;
                continue;
            }
        }
        ++i;
    }
    return changed;
}

/* Mirror CfgCtl DeriveGpuFormatPreserving with domain gpu-board-serial. */
static int OemCfgFilterGpuTokenAlnum(char c)
{
    return (c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z');
}

static void OemCfgFilterDeriveGpuToken(const char *domain, const char *token, char *out)
{
    ULONG n = OemCfgFilterStrLen(token, 128), i;
    int has_digit = 0, hex_only = 1, changed = 0;
    char material[OEMCFG_HASH_MAX];
    u8 digest[32], tmp[32];
    ULONG m = 0, byteIdx = 0;
    const char *p;

    if (n == 0 || n > 120) { out[0] = 0; return; }
    for (i = 0; i < n; ++i) {
        char c = token[i];
        if (c >= '0' && c <= '9') has_digit = 1;
        else if (!OemCfgFilterIsHexCh(c)) hex_only = 0;
    }
    if (!has_digit) { RtlCopyMemory(out, token, n + 1); return; }
    for (p = "hwidlab/gpu-fw/v2/"; *p && m + 1 < sizeof(material); ++p) material[m++] = *p;
    for (p = domain; *p && m + 1 < sizeof(material); ++p) material[m++] = *p;
    material[m++] = ':';
    for (p = g_Seed; *p && m + 1 < sizeof(material); ++p) material[m++] = *p;
    material[m++] = ':';
    for (i = 0; i < n && m + 1 < sizeof(material); ++i) material[m++] = token[i];
    material[m] = 0;
    OemCfgFilterHashText(material, digest);
    for (i = 0; i < n; ++i) {
        char c = token[i];
        unsigned int b;
        if (byteIdx >= 32) {
            RtlCopyMemory(tmp, digest, 32);
            Sha256(tmp, 32, digest);
            byteIdx = 0;
        }
        b = digest[byteIdx++];
        out[i] = c;
        if (c >= '0' && c <= '9') out[i] = (char)('0' + (b % 10u));
        else if (hex_only && ((c >= 'A' && c <= 'F') || (c >= 'a' && c <= 'f'))) {
            char base = (c >= 'A' && c <= 'F') ? 'A' : 'a';
            out[i] = (char)(base + (b % 6u));
        } else if (c >= 'A' && c <= 'Z') out[i] = (char)('A' + (b % 26u));
        else if (c >= 'a' && c <= 'z') out[i] = (char)('a' + (b % 26u));
    }
    out[n] = 0;
    for (i = 0; i < n; ++i) if (out[i] != token[i]) { changed = 1; break; }
    if (!changed) {
        for (i = 0; i < n; ++i) {
            char c = token[i];
            if (c >= '0' && c <= '9') { out[i] = (char)('0' + ((c - '0' + 1) % 10)); break; }
            if (hex_only && ((c >= 'A' && c <= 'F') || (c >= 'a' && c <= 'f'))) {
                char base = (c >= 'A' && c <= 'F') ? 'A' : 'a';
                out[i] = (char)(base + ((c - base + 1) % 6)); break;
            }
            if (c >= 'A' && c <= 'Z') { out[i] = (char)('A' + ((c - 'A' + 1) % 26)); break; }
            if (c >= 'a' && c <= 'z') { out[i] = (char)('a' + ((c - 'a' + 1) % 26)); break; }
        }
    }
}

/* Format-preserving board serial derivation (same domain as CfgCtl).
 * Golden vectors: seed-a N1234567890 -> V9878606555; ABC-12345 -> ABC-14152. */
void OemCfgFilterDeriveBoardSerial(const char *orig, char *out, ULONG cap)
{
    static const char kDomain[] = "gpu-board-serial";
    ULONG n, i = 0, o = 0;
    int changed = 0;
    if (cap == 0) return;
    out[0] = 0;
    if (orig == NULL || !OemCfgFilterSeedValid()) return;
    n = OemCfgFilterStrLen(orig, 256);
    while (i < n && o + 1 < cap) {
        if (!OemCfgFilterGpuTokenAlnum(orig[i])) {
            out[o++] = orig[i++];
            continue;
        }
        {
            ULONG j = i;
            char tok[128], repl[128];
            ULONG tl, rl;
            while (j < n && OemCfgFilterGpuTokenAlnum(orig[j])) ++j;
            tl = j - i;
            if (tl >= sizeof(tok)) tl = sizeof(tok) - 1;
            RtlCopyMemory(tok, orig + i, tl);
            tok[tl] = 0;
            OemCfgFilterDeriveGpuToken(kDomain, tok, repl);
            rl = OemCfgFilterStrLen(repl, sizeof(repl));
            if (rl != tl || strcmp(tok, repl) != 0) changed = 1;
            if (rl == tl) {
                if (o + tl + 1 > cap) break;
                RtlCopyMemory(out + o, repl, tl);
                o += tl;
                i = j;
            } else {
                if (o + tl + 1 > cap) break;
                RtlCopyMemory(out + o, tok, tl);
                o += tl;
                i = j;
            }
        }
    }
    out[o] = 0;
    if (!changed) {
        /* CfgCtl returns original when nothing changed. */
        if (n + 1 <= cap) RtlCopyMemory(out, orig, n + 1);
    }
}

/* Registered EDID/LGPN PNP manufacturer IDs only (UEFI PNP ID registry). */
static const char *const kEdidVendors[] = {
    "AUO", "BOE", "CMN", "LGD", "SDC", "SHP", "IVO", "DEL", "ACR", "ACI",
    "AUS", "HWP", "HKC", "LEN", "MSI", "SAM", "PHL", "VSC", "BNQ", "AOC"
};

static u32 OemCfgFilterReadBe32(const u8 *p)
{
    return ((u32)p[0] << 24) | ((u32)p[1] << 16) | ((u32)p[2] << 8) | (u32)p[3];
}

static void OemCfgFilterDecodeEdidPnp(const u8 *b, char out[4])
{
    unsigned int v = ((unsigned int)b[8] << 8) | b[9];
    out[0] = (char)(64 + ((v >> 10) & 0x1F));
    out[1] = (char)(64 + ((v >> 5) & 0x1F));
    out[2] = (char)(64 + (v & 0x1F));
    out[3] = 0;
}

static void OemCfgFilterEncodeEdidPnp(const char *mfg, u8 *b)
{
    unsigned int v = (unsigned int)((mfg[0] - 'A' + 1) << 10) |
                     (unsigned int)((mfg[1] - 'A' + 1) << 5) |
                     (unsigned int)(mfg[2] - 'A' + 1);
    b[8] = (u8)((v >> 8) & 0xFF);
    b[9] = (u8)(v & 0xFF);
}

static void OemCfgFilterDeriveEdidVendor(const char *origMfg, char out[4])
{
    char material[192];
    u8 digest[32];
    u32 h;
    unsigned int idx, count = (unsigned int)(sizeof(kEdidVendors) / sizeof(kEdidVendors[0]));
    ULONG m = 0;
    m = OemCfgFilterAppendStr(material, sizeof(material), m, "hwidlab/edid/v1/vendor:");
    m = OemCfgFilterAppendStr(material, sizeof(material), m, g_Seed);
    material[m++] = ':';
    m = OemCfgFilterAppendStr(material, sizeof(material), m, origMfg);
    material[m] = 0;
    OemCfgFilterHashText(material, digest);
    h = OemCfgFilterReadBe32(digest);
    idx = h % count;
    if (strcmp(kEdidVendors[idx], origMfg) == 0) idx = (idx + 1) % count;
    out[0] = kEdidVendors[idx][0];
    out[1] = kEdidVendors[idx][1];
    out[2] = kEdidVendors[idx][2];
    out[3] = 0;
}

static unsigned int OemCfgFilterDeriveEdidProduct(const char *origHex4)
{
    char material[192];
    char norm[8];
    u8 digest[32];
    unsigned int origProd = 0, prod = 0;
    int i;
    ULONG k;
    if (origHex4 == NULL) return 0;
    for (k = 0; k < 4 && origHex4[k]; ++k) {
        int nib = OemCfgFilterHexNibble(origHex4[k]);
        if (nib < 0) return 0;
        origProd = (origProd << 4) | (unsigned int)nib;
        if (origHex4[k] >= 'A' && origHex4[k] <= 'F') norm[k] = (char)(origHex4[k] - 'A' + 'a');
        else norm[k] = origHex4[k];
    }
    if (k != 4) return 0;
    norm[4] = 0;
    for (i = 0; i < 64; ++i) {
        ULONG m = 0;
        m = OemCfgFilterAppendStr(material, sizeof(material), m, "hwidlab/edid/v1/product:");
        m = OemCfgFilterAppendStr(material, sizeof(material), m, g_Seed);
        material[m++] = ':';
        m = OemCfgFilterAppendStr(material, sizeof(material), m, norm);
        material[m++] = ':';
        m = OemCfgFilterAppendUInt(material, sizeof(material), m, (unsigned int)i, 1, 0, 0);
        material[m] = 0;
        OemCfgFilterHashText(material, digest);
        prod = OemCfgFilterReadBe32(digest) & 0xFFFFu;
        if (prod != 0 && prod != 0xFFFFu && prod != origProd) break;
    }
    return prod;
}

static u32 OemCfgFilterDeriveEdidSerial(const char *origHex8)
{
    char material[192];
    char norm[12];
    u8 digest[32];
    u32 orig = 0, val = 0;
    int i;
    ULONG k;
    if (origHex8 == NULL) return 0;
    for (k = 0; k < 8 && origHex8[k]; ++k) {
        int nib = OemCfgFilterHexNibble(origHex8[k]);
        if (nib < 0) return 0;
        orig = (orig << 4) | (u32)nib;
        if (origHex8[k] >= 'A' && origHex8[k] <= 'F') norm[k] = (char)(origHex8[k] - 'A' + 'a');
        else norm[k] = origHex8[k];
    }
    if (k != 8) return 0;
    norm[8] = 0;
    for (i = 0; i < 64; ++i) {
        ULONG m = 0;
        m = OemCfgFilterAppendStr(material, sizeof(material), m, "hwidlab/edid/v1/serial:");
        m = OemCfgFilterAppendStr(material, sizeof(material), m, g_Seed);
        material[m++] = ':';
        m = OemCfgFilterAppendStr(material, sizeof(material), m, norm);
        material[m++] = ':';
        m = OemCfgFilterAppendUInt(material, sizeof(material), m, (unsigned int)i, 1, 0, 0);
        material[m] = 0;
        OemCfgFilterHashText(material, digest);
        val = OemCfgFilterReadBe32(digest);
        if (val != 0 && val != orig) break;
    }
    return val;
}

static void OemCfgFilterBuildEdidTextDescriptor(u8 *d, int tag, const char *text)
{
    int i;
    ULONG n = OemCfgFilterStrLen(text, 13);
    RtlZeroMemory(d, 18);
    d[3] = (u8)tag;
    if (n > 12) n = 12;
    for (i = 0; i < 13; ++i) d[5 + i] = 0x20;
    for (i = 0; i < (int)n; ++i) d[5 + i] = (u8)text[i];
    d[5 + n] = 0x0A;
}

int OemCfgFilterDeriveMonitorEdidBlock(const u8 *orig, u8 *out)
{
    u8 b[128];
    char origMfg[4], mfg[4];
    unsigned int origProd, prod;
    u32 origSerial, serial;
    char origProdHex[8], origSerialHex[12], nameText[16], serialText[16];
    char material[192];
    u8 digest[32];
    int s, i;
    int nameDone = 0, serDone = 0;
    int freeOff[4], freeCount = 0, freeIdx = 0;
    u8 nameDesc[18], serDesc[18];
    static const char kSerialAlphabet[] = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ";

    if (orig == NULL || out == NULL || !OemCfgFilterSeedValid()) return 0;
    if (orig[0] != 0x00 || orig[1] != 0xFF || orig[2] != 0xFF || orig[3] != 0xFF ||
        orig[4] != 0xFF || orig[5] != 0xFF || orig[6] != 0xFF || orig[7] != 0x00) return 0;
    RtlCopyMemory(b, orig, 128);
    OemCfgFilterDecodeEdidPnp(orig, origMfg);
    for (i = 0; i < 3; ++i) if (origMfg[i] < 'A' || origMfg[i] > 'Z') return 0;
    OemCfgFilterDeriveEdidVendor(origMfg, mfg);
    OemCfgFilterEncodeEdidPnp(mfg, b);
    origProd = (unsigned int)orig[10] | ((unsigned int)orig[11] << 8);
    {
        ULONG p = 0;
        origProdHex[0] = 0;
        p = OemCfgFilterAppendUInt(origProdHex, sizeof(origProdHex), p, origProd, 4, 1, 0);
        origProdHex[p] = 0;
    }
    prod = OemCfgFilterDeriveEdidProduct(origProdHex);
    b[10] = (u8)(prod & 0xFF);
    b[11] = (u8)((prod >> 8) & 0xFF);
    origSerial = (u32)orig[12] | ((u32)orig[13] << 8) | ((u32)orig[14] << 16) | ((u32)orig[15] << 24);
    {
        ULONG p = 0;
        origSerialHex[0] = 0;
        p = OemCfgFilterAppendUInt(origSerialHex, sizeof(origSerialHex), p, (unsigned int)origSerial, 8, 1, 0);
        origSerialHex[p] = 0;
    }
    serial = OemCfgFilterDeriveEdidSerial(origSerialHex);
    b[12] = (u8)(serial & 0xFF);
    b[13] = (u8)((serial >> 8) & 0xFF);
    b[14] = (u8)((serial >> 16) & 0xFF);
    b[15] = (u8)((serial >> 24) & 0xFF);
    {
        ULONG m = 0;
        m = OemCfgFilterAppendStr(material, sizeof(material), m, "hwidlab/edid/v1/date:");
        m = OemCfgFilterAppendStr(material, sizeof(material), m, g_Seed);
        material[m] = 0;
        OemCfgFilterHashText(material, digest);
    }
    b[16] = (u8)(1 + (digest[0] % 52));
    b[17] = (u8)((2019 + (digest[1] % 5)) - 1990);
    {
        ULONG p = 0, m = 0;
        p = OemCfgFilterAppendStr(nameText, sizeof(nameText), p, mfg);
        p = OemCfgFilterAppendUInt(nameText, sizeof(nameText), p, prod & 0xFFFFu, 4, 1, 1);
        nameText[p] = 0;
        m = OemCfgFilterAppendStr(material, sizeof(material), m, "hwidlab/edid/v1/serialtext:");
        m = OemCfgFilterAppendStr(material, sizeof(material), m, g_Seed);
        material[m++] = ':';
        m = OemCfgFilterAppendStr(material, sizeof(material), m, origSerialHex);
        material[m] = 0;
        OemCfgFilterHashText(material, digest);
    }
    for (i = 0; i < 10; ++i) serialText[i] = kSerialAlphabet[digest[i] % 36];
    serialText[10] = 0;
    OemCfgFilterBuildEdidTextDescriptor(nameDesc, 0xFC, nameText);
    OemCfgFilterBuildEdidTextDescriptor(serDesc, 0xFF, serialText);
    for (s = 0; s < 4; ++s) {
        int off = 0x36 + 18 * s;
        if (orig[off] != 0 || orig[off + 1] != 0 || orig[off + 2] != 0) continue;
        if (orig[off + 3] == 0xFC) {
            RtlCopyMemory(b + off, nameDesc, 18);
            nameDone = 1;
        } else if (orig[off + 3] == 0xFF) {
            RtlCopyMemory(b + off, serDesc, 18);
            serDone = 1;
        } else if (orig[off + 3] == 0x00 || orig[off + 3] == 0x02 || orig[off + 3] == 0x10) {
            if (freeCount < 4) freeOff[freeCount++] = off;
        }
    }
    if (!nameDone && freeCount > 0) {
        RtlCopyMemory(b + freeOff[0], nameDesc, 18);
        nameDone = 1;
        freeIdx = 1;
    }
    if (!serDone && freeIdx < freeCount) {
        RtlCopyMemory(b + freeOff[freeIdx], serDesc, 18);
        serDone = 1;
    }
    {
        unsigned int sum = 0;
        for (i = 0; i < 127; ++i) sum += b[i];
        b[127] = (u8)((256 - (sum % 256)) % 256);
    }
    RtlCopyMemory(out, b, 128);
    return 1;
}

int OemCfgFilterPatchMonitorEdidBuffer(u8 *buf, ULONG len)
{
    ULONG i;
    int patched = 0;
    if (buf == NULL || len < 128 || !OemCfgFilterSeedValid()) return 0;
    for (i = 0; i + 128 <= len; ++i) {
        u8 der[128];
        unsigned int sum = 0;
        int k;
        if (!(buf[i] == 0 && buf[i + 1] == 0xFF && buf[i + 2] == 0xFF && buf[i + 3] == 0xFF &&
              buf[i + 4] == 0xFF && buf[i + 5] == 0xFF && buf[i + 6] == 0xFF && buf[i + 7] == 0)) {
            continue;
        }
        for (k = 0; k < 128; ++k) sum += buf[i + k];
        if ((sum % 256) != 0) continue;
        if (OemCfgFilterDerivedEdidSeen(buf + i)) {
            i += 127;
            continue;
        }
        if (!OemCfgFilterDeriveMonitorEdidBlock(buf + i, der)) continue;
        OemCfgFilterDerivedEdidRemember(der);
        if (memcmp(buf + i, der, 128) != 0) {
            memcpy(buf + i, der, 128);
            patched++;
        }
        i += 127;
    }
    return patched;
}

static int OemCfgFilterParseMonitorId7(const char *s, char outMfg[4], char outProd[8])
{
    int i;
    if (s == NULL) return 0;
    for (i = 0; i < 3; ++i) {
        char c = s[i];
        if (c >= 'a' && c <= 'z') c = (char)(c - 'a' + 'A');
        if (c < 'A' || c > 'Z') return 0;
        outMfg[i] = c;
    }
    outMfg[3] = 0;
    for (i = 0; i < 4; ++i) {
        char c = s[3 + i];
        if (!OemCfgFilterIsHexCh(c)) return 0;
        if (c >= 'a' && c <= 'f') c = (char)(c - 'a' + 'A');
        outProd[i] = c;
    }
    outProd[4] = 0;
    return 1;
}

static void OemCfgFilterDeriveMonitorId7(const char *orig7, char out8[8])
{
    char omfg[4], oprod[8], mfg[4];
    unsigned int prod;
    if (!OemCfgFilterParseMonitorId7(orig7, omfg, oprod)) { out8[0] = 0; return; }
    OemCfgFilterDeriveEdidVendor(omfg, mfg);
    prod = OemCfgFilterDeriveEdidProduct(oprod);
    {
        ULONG p = 0;
        p = OemCfgFilterAppendStr(out8, 8, p, mfg);
        p = OemCfgFilterAppendUInt(out8, 8, p, prod & 0xFFFFu, 4, 1, 1);
        out8[p < 8 ? p : 7] = 0;
    }
}

int OemCfgFilterRewriteMonitorIdAscii(char *buf, ULONG len)
{
    ULONG i = 0;
    int changed = 0;
    if (buf == NULL || !OemCfgFilterSeedValid()) return 0;
    while (i + 15 <= len) {
        ULONG plen = 0;
        if (OemCfgFilterStartsWithCI(buf + i, "DISPLAY\\", len - i) ||
            OemCfgFilterStartsWithCI(buf + i, "MONITOR\\", len - i)) {
            plen = 8;
        }
        if (plen == 8) {
            char orig7[8], repl7[8];
            ULONG k;
            for (k = 0; k < 7; ++k) orig7[k] = buf[i + plen + k];
            orig7[7] = 0;
            if (OemCfgFilterDerivedMonitorIdSeen(orig7)) {
                i += plen + 7;
                continue;
            }
            OemCfgFilterDeriveMonitorId7(orig7, repl7);
            if (OemCfgFilterStrLen(repl7, 8) == 7) {
                OemCfgFilterDerivedMonitorIdRemember(repl7);
                for (k = 0; k < 7; ++k) {
                    if (buf[i + plen + k] != repl7[k]) changed = 1;
                    buf[i + plen + k] = repl7[k];
                }
            }
            i += plen + 7;
            continue;
        }
        ++i;
    }
    return changed;
}

int OemCfgFilterRewriteMonitorIdWide(WCHAR *buf, ULONG chars)
{
    ULONG i = 0;
    int changed = 0;
    if (buf == NULL || !OemCfgFilterSeedValid()) return 0;
    while (i + 15 <= chars) {
        int disp = 0, mon = 0;
        ULONG k;
        for (k = 0; k < 7; ++k) {
            WCHAR c = OemCfgFilterUpperWide(buf[i + k]);
            if (c != (WCHAR)"DISPLAY"[k]) break;
            if (k == 6) disp = 1;
        }
        if (!disp) {
            for (k = 0; k < 7; ++k) {
                WCHAR c = OemCfgFilterUpperWide(buf[i + k]);
                if (c != (WCHAR)"MONITOR"[k]) break;
                if (k == 6) mon = 1;
            }
        }
        if ((disp || mon) && buf[i + 7] == L'\\') {
            char orig7[8], repl7[8];
            int ok = 1;
            for (k = 0; k < 7; ++k) {
                WCHAR c = buf[i + 8 + k];
                if (c > 0x7F) { ok = 0; break; }
                orig7[k] = (char)c;
            }
            orig7[7] = 0;
            if (ok && !OemCfgFilterDerivedMonitorIdSeen(orig7)) {
                OemCfgFilterDeriveMonitorId7(orig7, repl7);
                if (OemCfgFilterStrLen(repl7, 8) == 7) {
                    OemCfgFilterDerivedMonitorIdRemember(repl7);
                    for (k = 0; k < 7; ++k) {
                        if (buf[i + 8 + k] != (WCHAR)repl7[k]) changed = 1;
                        buf[i + 8 + k] = (WCHAR)repl7[k];
                    }
                }
            }
            i += 16;
            continue;
        }
        ++i;
    }
    return changed;
}

static int OemCfgFilterMapTextReplace(char *buf, ULONG len, const u8 *orig, ULONG origLen,
                                      const u8 *der, ULONG derLen, int *changed)
{
    ULONG i = 0;
    int hits = 0;
    if (buf == NULL || origLen == 0 || derLen != origLen || origLen > len) return 0;
    while (i + origLen <= len) {
        if (memcmp(buf + i, orig, origLen) == 0) {
            memcpy(buf + i, der, origLen);
            *changed = 1;
            hits++;
            i += origLen;
        } else {
            ++i;
        }
    }
    return hits;
}

static int OemCfgFilterMapWideReplace(WCHAR *buf, ULONG chars, const u8 *orig, ULONG origLen,
                                      const u8 *der, ULONG derLen, int *changed)
{
    ULONG i;
    int hits = 0;
    if (buf == NULL || origLen == 0 || derLen != origLen || origLen > chars) return 0;
    for (i = 0; i + origLen <= chars; ++i) {
        ULONG k;
        int match = 1;
        for (k = 0; k < origLen; ++k) if (buf[i + k] != (WCHAR)orig[k]) { match = 0; break; }
        if (match) {
            for (k = 0; k < origLen; ++k) buf[i + k] = (WCHAR)der[k];
            *changed = 1;
            hits++;
            i += origLen - 1;
        }
    }
    return hits;
}

static int OemCfgFilterMapBinaryReplace(u8 *buf, ULONG len, const u8 *orig, const u8 *der)
{
    ULONG i;
    int hits = 0;
    if (buf == NULL || len < 16) return 0;
    for (i = 0; i + 16 <= len; ++i) {
        if (memcmp(buf + i, orig, 16) == 0) {
            memcpy(buf + i, der, 16);
            hits++;
            i += 15;
        }
    }
    return hits;
}

/* Returns number of changed regions/tokens in buf; safe no-op with invalid seed. */
int OemCfgFilterPatchGpuLiveBuffer(u8 *buf, ULONG len)
{
    ULONG i;
    int changed = 0;
    if (buf == NULL || len == 0 || !OemCfgFilterSeedValid()) return 0;
    for (i = 0; i < g_GpuMap.Count; ++i) {
        const OEMCFG_GPU_MAP_ENTRY *e = &g_GpuMap.Entries[i];
        if (e->OrigLen == 0 || e->OrigLen > OEMCFG_GPU_MAP_STR_MAX ||
            e->DerivedLen == 0 || e->DerivedLen > OEMCFG_GPU_MAP_STR_MAX) continue;
        if (e->Kind == OEMCFG_GPU_MAP_KIND_TEXT || e->Kind == OEMCFG_GPU_MAP_KIND_PCI) {
            char *s = (char *)buf;
            int ch = 0;
            OemCfgFilterMapTextReplace(s, len, e->Orig, e->OrigLen, e->Derived, e->DerivedLen, &ch);
            if (ch) changed = 1;
            ch = 0;
            OemCfgFilterMapWideReplace((WCHAR *)buf, len / 2, e->Orig, e->OrigLen,
                                       e->Derived, e->DerivedLen, &ch);
            if (ch) changed = 1;
        } else if (e->Kind == OEMCFG_GPU_MAP_KIND_UUID && e->OrigLen == 16 && e->DerivedLen == 16) {
            if (OemCfgFilterMapBinaryReplace(buf, len, e->Orig, e->Derived) > 0) changed = 1;
        }
    }
    if (OemCfgFilterRewriteGpuUuidTokensAscii((char *)buf, len)) changed = 1;
    if (OemCfgFilterRewriteGpuUuidTokensWide((WCHAR *)buf, len / 2)) changed = 1;
    if (OemCfgFilterRewriteMonitorIdAscii((char *)buf, len)) changed = 1;
    if (OemCfgFilterRewriteMonitorIdWide((WCHAR *)buf, len / 2)) changed = 1;
    if (OemCfgFilterPatchMonitorEdidBuffer(buf, len) > 0) changed = 1;
    return changed;
}

/* Parse a PCI text tuple (VEN_xxxx / DEV_xxxx / optional SUBSYS_xxxxxxxx / REV_xx). */
typedef struct _OEMCFG_PCI_FIELDS {
    int Valid;
    int HasSubsys;
    int HasRev;
    unsigned int Ven;
    unsigned int Dev;
    unsigned int Subsys;   /* 32-bit INFs SUBSYS_<subsysid><subsysven> */
    unsigned int Rev;
} OEMCFG_PCI_FIELDS;

static int OemCfgFilterParsePciFields(const char *text, ULONG len, OEMCFG_PCI_FIELDS *f)
{
    ULONG i;
    int devFound = 0;
    if (f == NULL) return 0;
    RtlZeroMemory(f, sizeof(*f));
    if (text == NULL) return 0;
    for (i = 0; i + 8 <= len; ++i) {
        if (OemCfgFilterStartsWithCI(text + i, "VEN_", len - i)) {
            int k; unsigned int v = 0; int ok = 1;
            for (k = 0; k < 4; ++k) {
                int nib = OemCfgFilterHexNibble(text[i + 4 + k]);
                if (nib < 0) { ok = 0; break; }
                v = (v << 4) | (unsigned int)nib;
            }
            if (ok) { f->Ven = v; f->Valid = 1; break; }
        }
    }
    if (!f->Valid) return 0;
    for (i = i + 1; i + 8 <= len; ++i) {
        if (OemCfgFilterStartsWithCI(text + i, "DEV_", len - i)) {
            int k; unsigned int v = 0; int ok = 1;
            for (k = 0; k < 4; ++k) {
                int nib = OemCfgFilterHexNibble(text[i + 4 + k]);
                if (nib < 0) { ok = 0; break; }
                v = (v << 4) | (unsigned int)nib;
            }
            if (ok) { f->Dev = v; devFound = 1; break; }
        }
    }
    if (!devFound) { f->Valid = 0; return 0; }
    for (i = 0; i + 8 <= len; ++i) {
        if (OemCfgFilterStartsWithCI(text + i, "SUBSYS_", len - i) && i + 15 <= len) {
            int k; unsigned int v = 0; int ok = 1;
            for (k = 0; k < 8; ++k) {
                int nib = OemCfgFilterHexNibble(text[i + 7 + k]);
                if (nib < 0) { ok = 0; break; }
                v = (v << 4) | (unsigned int)nib;
            }
            if (ok) { f->Subsys = v; f->HasSubsys = 1; break; }
        }
    }
    for (i = 0; i + 6 <= len; ++i) {
        if (OemCfgFilterStartsWithCI(text + i, "REV_", len - i) && i + 6 <= len) {
            int k; unsigned int v = 0; int ok = 1;
            for (k = 0; k < 2; ++k) {
                int nib = OemCfgFilterHexNibble(text[i + 4 + k]);
                if (nib < 0) { ok = 0; break; }
                v = (v << 4) | (unsigned int)nib;
            }
            if (ok) { f->Rev = v; f->HasRev = 1; break; }
        }
    }
    return f->Valid;
}

static void OemCfgFilterPatchPciBytes(u8 *buf, ULONG len, ULONG offset,
                                      ULONG fieldOff, const u8 *orig, const u8 *der,
                                      ULONG fieldLen, int *changed)
{
    ULONG k;
    for (k = 0; k < fieldLen; ++k) {
        ULONG pos = fieldOff + k;
        if (pos >= offset && pos < offset + len && pos >= fieldOff && pos < fieldOff + fieldLen) {
            ULONG bi = pos - offset;
            if (buf[bi] != der[k]) { buf[bi] = der[k]; *changed = 1; }
        }
    }
    (void)orig;
}

/* Patch a PCI config read reply for a mapped GPU entry. mapIndex==0xFFFFFFFF
 * auto-matches using bytes 0..3 when the read covers vendor/device. Returns
 * non-zero when any byte changed. */
int OemCfgFilterPatchPciConfigRead(ULONG mapIndex, u8 *buf, ULONG len, ULONG offset)
{
    ULONG i;
    if (buf == NULL || len == 0 || !OemCfgFilterSeedValid()) return 0;
    if (offset >= 256) return 0;
    if (len > 4096) len = 4096;
    if (mapIndex == 0xFFFFFFFFu && (offset != 0 || len < 4)) {
        ULONG only = 0xFFFFFFFFu, count = 0;
        for (i = 0; i < g_GpuMap.Count; ++i) {
            if (g_GpuMap.Entries[i].Kind == OEMCFG_GPU_MAP_KIND_PCI) {
                only = i;
                count++;
            }
        }
        if (count == 1) mapIndex = only;
    }
    for (i = 0; i < g_GpuMap.Count; ++i) {
        const OEMCFG_GPU_MAP_ENTRY *e = &g_GpuMap.Entries[i];
        OEMCFG_PCI_FIELDS of, df;
        int changed = 0;
        if (e->Kind != OEMCFG_GPU_MAP_KIND_PCI) continue;
        if (mapIndex != 0xFFFFFFFFu && i != mapIndex) continue;
        if (!OemCfgFilterParsePciFields((const char *)e->Orig, e->OrigLen, &of) ||
            !OemCfgFilterParsePciFields((const char *)e->Derived, e->DerivedLen, &df)) continue;
        if (mapIndex == 0xFFFFFFFFu) {
            unsigned int v = 0, d = 0;
            if (offset != 0 || len < 4) continue;
            v = (unsigned int)buf[0] | ((unsigned int)buf[1] << 8);
            d = (unsigned int)buf[2] | ((unsigned int)buf[3] << 8);
            if (v != of.Ven || d != of.Dev) continue;
        }
        {
            u8 od[4], dd[4], os[4], ds[4], orev[1], drev[1];
            od[0] = (u8)(of.Ven & 0xFF); od[1] = (u8)((of.Ven >> 8) & 0xFF);
            od[2] = (u8)(of.Dev & 0xFF); od[3] = (u8)((of.Dev >> 8) & 0xFF);
            dd[0] = (u8)(df.Ven & 0xFF); dd[1] = (u8)((df.Ven >> 8) & 0xFF);
            dd[2] = (u8)(df.Dev & 0xFF); dd[3] = (u8)((df.Dev >> 8) & 0xFF);
            OemCfgFilterPatchPciBytes(buf, len, offset, 0, od, dd, 4, &changed);
            orev[0] = (u8)(of.Rev & 0xFF);
            drev[0] = (u8)(df.Rev & 0xFF);
            if (of.HasRev && df.HasRev) {
                OemCfgFilterPatchPciBytes(buf, len, offset, 8, orev, drev, 1, &changed);
            }
            if (of.HasSubsys && df.HasSubsys) {
                os[0] = (u8)((of.Subsys >> 16) & 0xFF);
                os[1] = (u8)((of.Subsys >> 24) & 0xFF);
                os[2] = (u8)(of.Subsys & 0xFF);
                os[3] = (u8)((of.Subsys >> 8) & 0xFF);
                ds[0] = (u8)((df.Subsys >> 16) & 0xFF);
                ds[1] = (u8)((df.Subsys >> 24) & 0xFF);
                ds[2] = (u8)(df.Subsys & 0xFF);
                ds[3] = (u8)((df.Subsys >> 8) & 0xFF);
                OemCfgFilterPatchPciBytes(buf, len, offset, 0x2C, os, ds, 4, &changed);
            }
        }
        if (changed) return 1;
    }
    return 0;
}

static void OemCfgFilterPatchDescriptor(PVOID Buffer, ULONG Length)
{
    PSTORAGE_DEVICE_DESCRIPTOR desc;
    char *s;
    ULONG maxLen, len, w, i;
    char orig[256];
    char token[256];
    OEMCFG_REVISION_CONTEXT revCtx;

    if (Buffer == NULL || Length < sizeof(STORAGE_DEVICE_DESCRIPTOR) || !OemCfgFilterSeedValid()) {
        return;
    }
    desc = (PSTORAGE_DEVICE_DESCRIPTOR)Buffer;

    /* Capture original serial/model/revision before any field is rewritten;
     * the canonical revision is per-disk from this pre-patch context. */
    OemCfgFilterRevisionContextInit(&revCtx, NULL, 0, NULL, 0, NULL, 0);
    if (desc->SerialNumberOffset != 0 && desc->SerialNumberOffset < Length) {
        OemCfgFilterRevisionNormalize(revCtx.Serial, sizeof(revCtx.Serial),
            (char *)Buffer + desc->SerialNumberOffset,
            Length - desc->SerialNumberOffset);
    }
    if (desc->ProductIdOffset != 0 && desc->ProductIdOffset < Length) {
        OemCfgFilterRevisionNormalize(revCtx.Model, sizeof(revCtx.Model),
            (char *)Buffer + desc->ProductIdOffset,
            Length - desc->ProductIdOffset);
    }
    if (desc->ProductRevisionOffset != 0 && desc->ProductRevisionOffset < Length) {
        OemCfgFilterRevisionNormalize(revCtx.Revision, sizeof(revCtx.Revision),
            (char *)Buffer + desc->ProductRevisionOffset,
            Length - desc->ProductRevisionOffset);
    }

    /* Serial number -> format-preserving derived serial (same as ATA/SCSI/SMART). */
    if (desc->SerialNumberOffset != 0 && desc->SerialNumberOffset < Length) {
        maxLen = Length - desc->SerialNumberOffset;
        s = (char *)Buffer + desc->SerialNumberOffset;
        len = 0;
        while (len < maxLen && s[len] != 0) {
            len++;
        }
        if (len > 0 && len < maxLen) {
            ULONG tlen = OemCfgFilterTrimSerialCopy(s, len, orig, sizeof(orig));
            if (tlen > 0) {
                OemCfgFilterDeriveSerial(orig, token);
                w = tlen;
                if (w > len) w = len;
                for (i = 0; i < w; ++i) s[i] = token[i];
                for (i = w; i < len; ++i) s[i] = 0;
                s[len] = 0;
            }
        }
    }
    /* Vendor / product / revision strings -> same-length derived tokens. */
    if (desc->VendorIdOffset != 0 && desc->VendorIdOffset < Length) {
        OemCfgFilterPatchTextInPlace((char *)Buffer + desc->VendorIdOffset, Length - desc->VendorIdOffset, "vendor");
    }
    if (desc->ProductIdOffset != 0 && desc->ProductIdOffset < Length) {
        char *ps = (char *)Buffer + desc->ProductIdOffset;
        ULONG pmax = Length - desc->ProductIdOffset;
        ULONG plen = OemCfgFilterStrLen(ps, pmax);
        OemCfgFilterPatchModelField(ps, plen, 1);
    }
    if (desc->ProductRevisionOffset != 0 && desc->ProductRevisionOffset < Length) {
        char *rp = (char *)Buffer + desc->ProductRevisionOffset;
        ULONG rl = OemCfgFilterStrLen(rp, Length - desc->ProductRevisionOffset);
        if (rl > 0) {
            char rev[OEMCFG_REVISION_LEN + 1];
            ULONG n = (rl < OEMCFG_REVISION_LEN) ? rl : OEMCFG_REVISION_LEN;
            ULONG k;
            OemCfgFilterDeriveCanonicalRevision(&revCtx, rev);
            for (k = 0; k < n; ++k) rp[k] = rev[k];
            for (k = n; k <= rl; ++k) rp[k] = 0;
        }
    }
}

/* Canonical binary storage identifier derivation (v4.5.20): every surface
 * carrying the same logical identifier bytes (StorageDeviceIdProperty /
 * StorageDeviceUniqueIdProperty binary descriptors, SCSI VPD 0x83 binary
 * descriptors, Spaceport raw NAA/EUI field, NVMe Identify Namespace NGUID /
 * EUI64) uses the single "uid-id" domain with the top nibble of byte 0
 * preserved. This keeps derived bytes identical across tools/IOCTL paths. */
static void OemCfgFilterDeriveStorageIdBytes(const u8 *orig, ULONG origLen, u8 *out, ULONG n)
{
    OemCfgFilterFillBytes("uid-id", (const char *)orig, origLen, out, n);
    if (n > 0 && origLen > 0) {
        out[0] = (u8)((orig[0] & 0xF0) | (out[0] & 0x0F));
    }
}

typedef struct _OEMCFG_SKIP_RANGE {
    ULONG Off;
    ULONG Len;
} OEMCFG_SKIP_RANGE;
#define OEMCFG_MAX_SKIP_RANGES 64

static void OemCfgFilterAddSkip(OEMCFG_SKIP_RANGE *ranges, ULONG *count, ULONG off, ULONG len)
{
    if (ranges == NULL || count == NULL || *count >= OEMCFG_MAX_SKIP_RANGES) return;
    ranges[*count].Off = off;
    ranges[*count].Len = len;
    (*count)++;
}

static int OemCfgFilterSkipEnd(const OEMCFG_SKIP_RANGE *ranges, ULONG count, ULONG pos, ULONG *end)
{
    ULONG i;
    for (i = 0; i < count; ++i) {
        if (pos >= ranges[i].Off && pos < ranges[i].Off + ranges[i].Len) {
            *end = ranges[i].Off + ranges[i].Len;
            return 1;
        }
    }
    return 0;
}

static void OemCfgFilterPatchPrintableRuns(u8 *b, ULONG Length,
                                           const OEMCFG_SKIP_RANGE *ranges, ULONG rangeCount);
static void OemCfgFilterPatchUtf16Runs(u8 *b, ULONG Length,
                                       const OEMCFG_SKIP_RANGE *ranges, ULONG rangeCount);

/* Parse a STORAGE_DEVICE_ID_DESCRIPTOR list (Version, Size, NumberOfIdentifiers,
 * then STORAGE_IDENTIFIER entries: CodeSet ULONG, Type ULONG, IdentifierSize
 * USHORT, NextOffset USHORT, Association ULONG, Identifier[idSize]) and derive
 * identifier payloads in place for every code set: binary (1 vendor/binary, 4
 * vendor binary) via the canonical "uid-id" byte rule, ASCII (2) via printable
 * runs, UTF-16 (3) via UTF-16 runs. Payload ranges are recorded so the outer
 * printable pass never double-derives them. */
static void OemCfgFilterPatchIdentifierList(u8 *b, ULONG Length, ULONG off,
                                            OEMCFG_SKIP_RANGE *ranges, ULONG *rangeCount)
{
    ULONG count, cur, k;

    if (b == NULL || !OemCfgFilterSeedValid()) return;
    if (off + 12 > Length) return;
    count = *(ULONG *)(b + off + 8);
    if (count > 64) return;
    cur = off + 12;
    for (k = 0; k < count; ++k) {
        ULONG codeSet, type;
        USHORT idSize, nextOff;
        u8 *payload;

        if (cur + 16 > Length) return;
        codeSet = *(ULONG *)(b + cur);
        type = *(ULONG *)(b + cur + 4);
        idSize = *(USHORT *)(b + cur + 8);
        nextOff = *(USHORT *)(b + cur + 10);
        payload = b + cur + 16;
        if (idSize == 0 || idSize > 512 || cur + 16 + idSize > Length) return;
        if (codeSet == 1 && idSize >= 4) {
            u8 derived[512];
            OemCfgFilterDeriveStorageIdBytes(payload, idSize, derived, idSize);
            RtlCopyMemory(payload, derived, idSize);
        } else if (codeSet == 2 || codeSet == 3) {
            /* SCSI/STORAGE code set 2 = ASCII, 3 = UTF-8: printable runs. */
            OemCfgFilterPatchPrintableRuns(payload, idSize, NULL, 0);
        } else if (codeSet == 4) {
            /* Code set 4 = UTF-16LE identifier payload. */
            OemCfgFilterPatchUtf16Runs(payload, idSize, NULL, 0);
        }
        if (codeSet >= 1 && codeSet <= 4) {
            OemCfgFilterAddSkip(ranges, rangeCount, cur + 16, idSize);
        }
        UNREFERENCED_PARAMETER(type);
        if (nextOff < 16) return;
        cur += nextOff;
    }
}

/* Live network hardware identity layer (NDIS/OID/WMI/Bluetooth/GUID/PNP
 * runtime cache patcher with exact restore snapshots). Host-testable helpers
 * and kernel entry points live in OemCfgNet.h. */
#include "OemCfgNet.h"

#ifdef OEMCFG_HOST_TEST
static char OemCfgFilterUpperHex(u8 v)
{
    static const char kUpper[] = "0123456789ABCDEF";
    return kUpper[v & 15];
}

static char OemCfgFilterLowerHex(u8 v)
{
    static const char kLower[] = "0123456789abcdef";
    return kLower[v & 15];
}
#endif

static int OemCfgFilterHexVal(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static int OemCfgFilterSpaceportPrefixCI(const char *s, const char *prefix)
{
    ULONG i;
    for (i = 0; prefix[i] != 0; ++i) {
        char c = s[i];
        if (c >= 'A' && c <= 'Z') c = (char)(c - 'A' + 'a');
        if (c != prefix[i]) return 0;
    }
    return 1;
}

/* True when the whole string is a UniqueId-style token: eui./naa. plus 16
 * or 32 hex digits (accounting for the storage property's ASCII rendering),
 * or optionally a bare 16/32-hex token. */
static int OemCfgFilterSpaceportIsUidToken(const char *s, ULONG n, int allowBare)
{
    ULONG body = 0, hlen = n, i;

    if (n == 20 || n == 36) {
        if (OemCfgFilterSpaceportPrefixCI(s, "eui.") ||
            OemCfgFilterSpaceportPrefixCI(s, "naa.")) {
            body = 4;
            hlen = n - 4;
        }
    }
    if (body == 0 && !allowBare) return 0;
    if (hlen != 16 && hlen != 32) return 0;
    for (i = body; i < n; ++i) {
        if (OemCfgFilterHexVal(s[i]) < 0) return 0;
    }
    return 1;
}

/* Canonical GUID text token derivation (Storage Spaces / volume-style IDs):
 * parse 8-4-4-4-12 hex with optional braces, derive the 16 identifier bytes
 * with the shared "uid-id" storage derivation and re-encode preserving braces,
 * hyphens and upper/lower case. Malformed strings are not touched. */
static int OemCfgFilterDeriveGuidToken(const char *tok, ULONG n, char *out)
{
    ULONG prefix = 0, coreLen, i, pos = 0, nib = 0;
    u8 raw[16], derived[16];
    int lower = 0;
    static const char kUpper[] = "0123456789ABCDEF";
    static const char kLower[] = "0123456789abcdef";
    const char *hex;

    if (n == 38) {
        if (tok[0] != '{' || tok[37] != '}') return 0;
        prefix = 1;
        coreLen = 36;
    } else if (n == 36) {
        coreLen = 36;
    } else {
        return 0;
    }
    if (tok[prefix + 8] != '-' || tok[prefix + 13] != '-' ||
        tok[prefix + 18] != '-' || tok[prefix + 23] != '-') return 0;
    for (i = 0; i < coreLen; ++i) {
        char c = tok[prefix + i];
        int v;
        if (i == 8 || i == 13 || i == 18 || i == 23) continue;
        v = OemCfgFilterHexVal(c);
        if (v < 0) return 0;
        if (c >= 'a' && c <= 'f') lower = 1;
        if ((nib & 1) == 0) {
            raw[pos] = (u8)(v << 4);
        } else {
            raw[pos] = (u8)(raw[pos] | (u8)v);
            pos++;
        }
        nib++;
    }
    if (pos != 16) return 0;
    OemCfgFilterDeriveStorageIdBytes(raw, 16, derived, 16);
    hex = lower ? kLower : kUpper;
    if (prefix) out[0] = '{';
    pos = 0;
    nib = 0;
    for (i = 0; i < coreLen; ++i) {
        if (i == 8 || i == 13 || i == 18 || i == 23) {
            out[prefix + i] = '-';
            continue;
        }
        out[prefix + i] = hex[(derived[nib / 2] >> ((nib & 1) ? 0 : 4)) & 0x0F];
        nib++;
    }
    if (prefix) out[37] = '}';
    out[n] = 0;
    return 1;
}

/* Canonical printable storage-id token derivation (v4.5.20): decode the
 * eui./naa./bare hex rendering to identifier bytes, apply the same
 * "uid-id" byte derivation (+ top-nibble preservation) as binary surfaces,
 * and re-encode in place keeping prefix, digit count and per-digit case.
 * A token therefore produces the same derived identifier bytes whether it is
 * observed as a printable UniqueId string or as raw binary data. */
static int OemCfgFilterDeriveUidToken(const char *tok, ULONG n, char *out)
{
    ULONG prefix = 0, hexLen, byteLen, i;
    u8 bytes[16];
    u8 derived[16];

    if ((n == 36 || n == 38) && OemCfgFilterDeriveGuidToken(tok, n, out)) return 1;
    if (n == 20 || n == 36) {
        if (OemCfgFilterSpaceportPrefixCI(tok, "eui.") ||
            OemCfgFilterSpaceportPrefixCI(tok, "naa.")) prefix = 4;
    }
    hexLen = n - prefix;
    if (hexLen != 16 && hexLen != 32) return 0;
    if (!OemCfgFilterSpaceportIsUidToken(tok, n, prefix == 0)) return 0;
    byteLen = hexLen / 2;
    for (i = 0; i < byteLen; ++i) {
        int hi = OemCfgFilterHexVal(tok[prefix + i * 2]);
        int lo = OemCfgFilterHexVal(tok[prefix + i * 2 + 1]);
        if (hi < 0 || lo < 0) return 0;
        bytes[i] = (u8)((hi << 4) | lo);
    }
    OemCfgFilterDeriveStorageIdBytes(bytes, byteLen, derived, byteLen);
    {
        static const char kUpper[] = "0123456789ABCDEF";
        static const char kLower[] = "0123456789abcdef";
        int lower = 0;
        const char *hex;
        for (i = 0; i < hexLen; ++i) {
            char c = tok[prefix + i];
            if (c >= 'a' && c <= 'f') { lower = 1; break; }
        }
        hex = lower ? kLower : kUpper;
        for (i = 0; i < prefix; ++i) out[i] = tok[i];
        for (i = 0; i < byteLen; ++i) {
            out[prefix + i * 2] = hex[derived[i] >> 4];
            out[prefix + i * 2 + 1] = hex[derived[i] & 0x0F];
        }
    }
    return 1;
}

/* Derive printable ASCII runs (>= 4 chars). Pure UniqueId tokens use the
 * canonical hex<->bytes derivation; other runs keep the legacy "uid" token
 * transform. Bytes inside structural binary identifier payloads are skipped. */
static void OemCfgFilterPatchPrintableRuns(u8 *b, ULONG Length,
                                           const OEMCFG_SKIP_RANGE *ranges, ULONG rangeCount)
{
    ULONG i = 0;

    while (i < Length) {
        ULONG skipEnd;
        if (OemCfgFilterSkipEnd(ranges, rangeCount, i, &skipEnd)) {
            i = skipEnd;
            continue;
        }
        if (b[i] >= 0x20 && b[i] <= 0x7E) {
            ULONG start = i;
            while (i < Length && b[i] >= 0x20 && b[i] <= 0x7E) i++;
            if (i - start >= 4) {
                ULONG run = i - start;
                char tokenOut[64];
                if (run <= 38 &&
                    OemCfgFilterDeriveUidToken((const char *)b + start, run, tokenOut)) {
                    RtlCopyMemory(b + start, tokenOut, run);
                } else {
                    char out[64];
                    ULONG off;
                    for (off = 0; off < run; off += 64) {
                        ULONG chunk = run - off;
                        if (chunk > 64) chunk = 64;
                        OemCfgFilterFillDerived("uid", (const char *)b + start + off, chunk, out, chunk);
                        RtlCopyMemory(b + start + off, out, chunk);
                    }
                }
            }
        } else {
            i++;
        }
    }
}

/* UTF-16LE printable ASCII runs (>=4 chars) in storage identifier descriptor
 * payloads: derive canonical UID/GUID tokens or format-preserving "uid" runs
 * in place, preserving the UTF-16 encoding and NUL high bytes. */
static void OemCfgFilterPatchUtf16Runs(u8 *b, ULONG Length,
                                       const OEMCFG_SKIP_RANGE *ranges, ULONG rangeCount)
{
    ULONG i = 0;

    if (b == NULL || Length < 8) return;
    while (i + 1 < Length) {
        ULONG skipEnd;
        if (OemCfgFilterSkipEnd(ranges, rangeCount, i, &skipEnd)) {
            i = skipEnd;
            continue;
        }
        if (b[i] >= 0x20 && b[i] <= 0x7E && b[i + 1] == 0) {
            ULONG runStart = i, n = 0, k;
            char tmp[128], out[128];
            while (i + 1 < Length && b[i] >= 0x20 && b[i] <= 0x7E && b[i + 1] == 0 &&
                   !OemCfgFilterSkipEnd(ranges, rangeCount, i, &skipEnd) && n + 1 < sizeof(tmp)) {
                tmp[n++] = (char)b[i];
                i += 2;
            }
            tmp[n] = 0;
            if (n >= 4) {
                if (n <= 38 && OemCfgFilterDeriveUidToken(tmp, n, out)) {
                    for (k = 0; k < n; ++k) {
                        b[runStart + k * 2] = (u8)out[k];
                        b[runStart + k * 2 + 1] = 0;
                    }
                } else {
                    ULONG off;
                    for (off = 0; off < n; off += 64) {
                        ULONG chunk = n - off;
                        if (chunk > 64) chunk = 64;
                        OemCfgFilterFillDerived("uid", tmp + off, chunk, out, chunk);
                        for (k = 0; k < chunk; ++k) {
                            b[runStart + (off + k) * 2] = (u8)out[k];
                            b[runStart + (off + k) * 2 + 1] = 0;
                        }
                    }
                }
            }
            if (i == runStart) i += 2;
        } else {
            i++;
        }
    }
}

/* STORAGE_DEVICE_ID_DESCRIPTOR (DeviceIdProperty): header at +0. */
static void OemCfgFilterPatchDeviceIdDescriptor(PVOID Buffer, ULONG Length)
{
    u8 *b = (u8 *)Buffer;
    OEMCFG_SKIP_RANGE ranges[OEMCFG_MAX_SKIP_RANGES];
    ULONG rangeCount = 0;

    if (b == NULL || !OemCfgFilterSeedValid()) return;
    OemCfgFilterPatchIdentifierList(b, Length, 0, ranges, &rangeCount);
    OemCfgFilterPatchPrintableRuns(b, Length, ranges, rangeCount);
}

/* STORAGE_DEVICE_UNIQUE_IDENTIFIER (UniqueIdProperty) and generic buffers:
 * derive structured binary identifiers, then printable ASCII runs. */
static void OemCfgFilterPatchUniqueId(PVOID Buffer, ULONG Length)
{
    u8 *b = (u8 *)Buffer;
    OEMCFG_SKIP_RANGE ranges[OEMCFG_MAX_SKIP_RANGES];
    ULONG rangeCount = 0;

    if (b == NULL || !OemCfgFilterSeedValid()) return;
    if (Length >= 28 && *(ULONG *)(b + 0) == 1) {
        /* STORAGE_DEVICE_UNIQUE_IDENTIFIER: Version, Size, IdOffset, DeviceOffset */
        ULONG idOff = *(ULONG *)(b + 8);
        if (idOff >= 16 && idOff + 12 <= Length) {
            OemCfgFilterPatchIdentifierList(b, Length, idOff, ranges, &rangeCount);
        }
    }
    OemCfgFilterPatchPrintableRuns(b, Length, ranges, rangeCount);
}

/* ------------------------------------------------------------------------- */
/* Storage Spaces spaceport cached drive identity. Get-PhysicalDisk.UniqueId
 * is built from the cached identifier returned by spaceport.sys
 * (IOCTL_SPACEPORT_GET_DRIVE_INFO = 0xE70408 / GET_DRIVES = 0xE70404), not
 * from a live StorageDeviceIdProperty query. The cached UniqueId is an ASCII
 * rendering of the same binary identifier exposed through VPD 0x83 /
 * StorageDeviceIdProperty (e.g. "eui.<16hex>" or bare "<16hex>").
 *
 * Current Windows drive-info replies carry a STORAGE_DEVICE_ID_DESCRIPTOR-like
 * table at +0xA58: NumberOfIdentifiers (ULONG), Size (ULONG), ListOffset
 * (ULONG); the list is a walk of STORAGE_IDENTIFIER entries (CodeSet, Type,
 * IdentifierSize, NextOffset, Association, Identifier). SATA/RAID drives put
 * the identifier in a binary descriptor (CodeSet=1, Type=3, e.g. 8-byte NAA),
 * so the compact table offset moves with preceding variable-length strings.
 * Parse/validate the table and derive each identifier payload (binary
 * codeset 1, ASCII 2 / UTF-8 3 printable runs, UTF-16LE 4); record those
 * ranges so the outer printable passes never double-derive them.
 * Printable eui./naa./bare tokens (NVMe / UTF-16 copies) are still derived by
 * the printable scans. Older/synthetic records without a valid table fall back
 * to the fixed raw NAA field at +0xCAA. The reply is a METHOD_BUFFERED
 * SystemBuffer copy, so this only edits the caller's output data and cannot
 * corrupt kernel structures. */

#define OEMCFG_SP_COUNT_OFF 0xA58u
#define OEMCFG_SP_SIZE_OFF  0xA5Cu
#define OEMCFG_SP_LIST_OFF  0xA60u

static int OemCfgFilterSpaceportPatchIdentifiers(u8 *buf, ULONG len,
                                                 OEMCFG_SKIP_RANGE *ranges,
                                                 ULONG *rangeCount, ULONG *changed)
{
    ULONG count, size, off, cur, k;

    if (changed != NULL) *changed = 0;
    if (buf == NULL || len < OEMCFG_SP_LIST_OFF + 4) return 0;
    count = *(ULONG *)(buf + OEMCFG_SP_COUNT_OFF);
    size = *(ULONG *)(buf + OEMCFG_SP_SIZE_OFF);
    off = *(ULONG *)(buf + OEMCFG_SP_LIST_OFF);
    if (count == 0 || count > 32) return 0;
    if (size < 16 || size > len) return 0;
    if (off < 16 || off > len || size > len - off) return 0;

    /* Validate the whole identifier walk before mutating any bytes. */
    cur = off;
    for (k = 0; k < count; ++k) {
        ULONG codeSet, idSize, nextOff;
        if (cur > len - 16) return 0;
        codeSet = *(ULONG *)(buf + cur);
        idSize = *(USHORT *)(buf + cur + 8);
        nextOff = *(USHORT *)(buf + cur + 10);
        if (codeSet == 0 || codeSet > 4) return 0;
        if (idSize == 0 || idSize > 512) return 0;
        if (nextOff < 16 || nextOff < 16 + idSize) return 0;
        if (nextOff > len - cur) return 0;
        if (cur + nextOff > off + size) return 0;
        cur += nextOff;
    }
    if (cur != off + size) return 0;

    cur = off;
    for (k = 0; k < count; ++k) {
        ULONG codeSet = *(ULONG *)(buf + cur);
        ULONG idSize = *(USHORT *)(buf + cur + 8);
        ULONG nextOff = *(USHORT *)(buf + cur + 10);
        u8 *payload = buf + cur + 16;
        u8 before[512];
        int entryChanged = 0;
        if (idSize > 512) { cur += nextOff; continue; }
        RtlCopyMemory(before, payload, idSize);
        if (codeSet == 1 && idSize >= 4) {
            u8 derived[512];
            OemCfgFilterDeriveStorageIdBytes(payload, idSize, derived, idSize);
            RtlCopyMemory(payload, derived, idSize);
        } else if ((codeSet == 2 || codeSet == 3) && idSize >= 4) {
            OemCfgFilterPatchPrintableRuns(payload, idSize, NULL, 0);
        } else if (codeSet == 4 && idSize >= 4) {
            OemCfgFilterPatchUtf16Runs(payload, idSize, NULL, 0);
        }
        if (memcmp(before, payload, idSize) != 0) entryChanged = 1;
        if (entryChanged) {
            if (changed != NULL) (*changed)++;
            OEMCFG_STAT_INC(spaceport_id_entries);
        }
        if (ranges != NULL && rangeCount != NULL) {
            OemCfgFilterAddSkip(ranges, rangeCount, cur + 16, idSize);
        }
        cur += nextOff;
    }
    return 1;
}

static ULONG OemCfgFilterSpaceportPatchAscii(u8 *buf, ULONG len, ULONG *tokens,
                                             const OEMCFG_SKIP_RANGE *ranges,
                                             ULONG rangeCount)
{
    ULONG i = 0, changed = 0;

    while (i < len) {
        ULONG skipEnd;
        if (OemCfgFilterSkipEnd(ranges, rangeCount, i, &skipEnd)) {
            i = skipEnd;
            continue;
        }
        if (buf[i] >= 0x20 && buf[i] <= 0x7E) {
            ULONG start = i, n;
            char out[64];
            while (i < len && buf[i] >= 0x20 && buf[i] <= 0x7E &&
                   !OemCfgFilterSkipEnd(ranges, rangeCount, i, &skipEnd)) i++;
            n = i - start;
            if (n >= 16 && n <= 38 &&
                OemCfgFilterDeriveUidToken((const char *)buf + start, n, out)) {
                (*tokens)++;
                if (memcmp(buf + start, out, n) != 0) {
                    RtlCopyMemory(buf + start, out, n);
                    changed++;
                }
            }
        } else {
            i++;
        }
    }
    return changed;
}

static ULONG OemCfgFilterSpaceportPatchUtf16(u8 *buf, ULONG len, ULONG *tokens,
                                             const OEMCFG_SKIP_RANGE *ranges,
                                             ULONG rangeCount)
{
    ULONG i = 0, changed = 0;

    while (i + 1 < len) {
        ULONG skipEnd;
        if (OemCfgFilterSkipEnd(ranges, rangeCount, i, &skipEnd)) {
            i = skipEnd;
            continue;
        }
        if (buf[i] >= 0x20 && buf[i] < 0x7F && buf[i + 1] == 0) {
            ULONG runStart = i, n = 0, k;
            char tmp[128], out[128];
            while (i + 1 < len && buf[i] >= 0x20 && buf[i] < 0x7F && buf[i + 1] == 0 &&
                   !OemCfgFilterSkipEnd(ranges, rangeCount, i, &skipEnd) && n < 127) {
                tmp[n++] = (char)buf[i];
                i += 2;
            }
            if (n >= 16 && n <= 38 && OemCfgFilterDeriveUidToken(tmp, n, out)) {
                (*tokens)++;
                for (k = 0; k < n; ++k) {
                    if (buf[runStart + k * 2] != (u8)out[k]) {
                        buf[runStart + k * 2] = (u8)out[k];
                        changed++;
                    }
                    buf[runStart + k * 2 + 1] = 0;
                }
            }
            if (i == runStart) i += 2;
        } else {
            i++;
        }
    }
    return changed;
}

/* Legacy raw binary NAA/EUI identifier fallback (record +0xCAA):
 * SATA/SAS drives expose the 8-byte identifier here and Windows formats it as
 * uppercase hex for Get-PhysicalDisk.UniqueId. NVMe drives carry a printable
 * eui./naa. token elsewhere in the record (handled above). Derive 8 bytes for
 * NAA type 2/5 and 16 bytes for NAA type 6 with the canonical uid-id rule.
 * Only used when the identifier table at +0xA58 is absent/unparseable. */
static ULONG OemCfgFilterSpaceportPatchRawField(u8 *buf, ULONG len)
{
    const ULONG off = 0xCAA;
    u8 *p;
    u8 hi;
    ULONG n, i;
    int nonzero = 0;
    u8 derived[16];

    if (len < off + 8) return 0;
    p = buf + off;
    hi = (u8)(p[0] >> 4);
    if (hi == 6) n = 16;
    else if (hi == 2 || hi == 5) n = 8;
    else return 0;
    if (len < off + n) return 0;
    for (i = 0; i < n; ++i) {
        if (p[i] != 0) {
            nonzero = 1;
            break;
        }
    }
    if (!nonzero) return 0;
    OemCfgFilterDeriveStorageIdBytes(p, n, derived, n);
    if (memcmp(p, derived, n) == 0) return 0;
    RtlCopyMemory(p, derived, n);
    return 1;
}

static ULONG OemCfgFilterPatchSpaceport(PVOID Buffer, ULONG Length)
{
    u8 *buf = (u8 *)Buffer;
    ULONG tokens = 0, changed = 0, identChanged = 0;
    OEMCFG_SKIP_RANGE ranges[OEMCFG_MAX_SKIP_RANGES];
    ULONG rangeCount = 0;
    int listParsed;

    if (buf == NULL || Length == 0 || !OemCfgFilterSeedValid()) return 0;
    listParsed = OemCfgFilterSpaceportPatchIdentifiers(buf, Length, ranges, &rangeCount,
                                                       &identChanged);
    changed += identChanged;
    changed += OemCfgFilterSpaceportPatchAscii(buf, Length, &tokens, ranges, rangeCount);
    changed += OemCfgFilterSpaceportPatchUtf16(buf, Length, &tokens, ranges, rangeCount);
    if (!listParsed && tokens == 0) {
        changed += OemCfgFilterSpaceportPatchRawField(buf, Length);
    }
    return changed;
}

/* Length of an ASCII field without trailing spaces / NULs. */
static ULONG OemCfgFilterTrimLen(const char *s, ULONG len)
{
    while (len > 0 && (s[len - 1] == ' ' || s[len - 1] == 0)) len--;
    return len;
}

/* NVMe IEEE OUI (Identify Controller bytes 73..75): replace a non-zero vendor
 * OUI with a real-vendor OUI selected deterministically from the seed so the
 * 3-byte IEEE company ID is not the physical controller vendor. */
static void OemCfgFilterDeriveOui(const u8 orig[3], u8 out[3])
{
    static const u8 kOuis[][3] = {
        {0x00, 0x25, 0x38}, {0x5C, 0xD2, 0xE4}, {0x00, 0x14, 0xEE},
        {0x00, 0x1B, 0x44}, {0x50, 0x05, 0x10}, {0x14, 0x58, 0xD0},
        {0x00, 0xA0, 0x75}, {0x3C, 0x52, 0x82}, {0x8C, 0xEC, 0x4B},
        {0xE4, 0xA4, 0x71}
    };
    u8 pick = 0;
    ULONG i;
    OemCfgFilterFillBytes("nvme-ieee", (const char *)orig, 3, &pick, 1);
    i = (ULONG)pick % (ULONG)(sizeof(kOuis) / sizeof(kOuis[0]));
    RtlCopyMemory(out, kOuis[i], 3);
    if (memcmp(orig, out, 3) == 0) {
        i = (i + 1) % (ULONG)(sizeof(kOuis) / sizeof(kOuis[0]));
        RtlCopyMemory(out, kOuis[i], 3);
    }
}

/* NVMe Identify Controller data (4096 bytes): SN 4..23, MN 24..63, FR 64..71,
 * IEEE OUI 73..75. */
static void OemCfgFilterPatchNvmeIdentify(PVOID Data, ULONG Length)
{
    u8 *d = (u8 *)Data;
    char orig[48];
    char out[64];
    ULONG i;
    OEMCFG_REVISION_CONTEXT revCtx;

    if (d == NULL || Length < 72 || !OemCfgFilterSeedValid()) return;

    /* Capture original SN/MN/FR before rewriting for the per-disk revision. */
    OemCfgFilterRevisionContextInit(&revCtx, (char *)d + 64, 8, (char *)d + 24, 40,
                                    (char *)d + 4, 20);

    /* Serial number (20 bytes, ASCII, space padded) -> format-preserving serial. */
    for (i = 0; i < 20 && i < sizeof(orig) - 1; ++i) orig[i] = (char)d[4 + i];
    orig[20] = 0;
    OemCfgFilterWriteSerialField((char *)d + 4, 20, orig, 20);

    /* Model number (40 bytes) -> catalog model. */
    for (i = 0; i < 40 && i < sizeof(orig) - 1; ++i) orig[i] = (char)d[24 + i];
    orig[40] = 0;
    OemCfgFilterDeriveModel(orig, 40, out, 40);
    RtlCopyMemory(d + 24, out, 40);

    /* Firmware revision (8 bytes) -> canonical per-disk 8-char token. */
    OemCfgFilterPatchRevisionField((char *)d + 64, 8, &revCtx);

    /* IEEE OUI (bytes 73..75) when a full Identify Controller block is
     * present and the field is non-zero (truncated synthetic buffers keep
     * their trailing bytes untouched). */
    if (Length >= 4096 && (d[73] | d[74] | d[75]) != 0) {
        u8 origOui[3];
        u8 newOui[3];
        RtlCopyMemory(origOui, d + 73, 3);
        OemCfgFilterDeriveOui(origOui, newOui);
        if (memcmp(origOui, newOui, 3) != 0) OEMCFG_STAT_INC(nvme_ieee_patched);
        RtlCopyMemory(d + 73, newOui, 3);
    }
}

/* STORAGE_ADAPTER_SERIAL_NUMBER (StorageAdapterSerialNumberProperty):
 * Version(0) Size(4) SerialNumber WCHAR[128] at +8. Derive printable ASCII
 * wide serials format-preserving so length and character classes are kept;
 * non-ASCII or empty serials are left intact. */
static void OemCfgFilterPatchAdapterSerial(PVOID Buffer, ULONG Length)
{
    u8 *b = (u8 *)Buffer;
    char orig[129];
    char out[129];
    ULONG chars, n = 0, i;

    if (b == NULL || Length < 10 || !OemCfgFilterSeedValid()) return;
    chars = (Length - 8) / 2;
    if (chars > 128) chars = 128;
    for (i = 0; i < chars; ++i) {
        unsigned short w = (unsigned short)((unsigned short)b[8 + i * 2] |
                                             ((unsigned short)b[8 + i * 2 + 1] << 8));
        if (w == 0) break;
        if (w < 0x20 || w > 0x7E) return;
        orig[n++] = (char)w;
    }
    orig[n] = 0;
    if (n == 0) return;
    OemCfgFilterDerivePattern("adapter-serial", orig, out);
    for (i = 0; i < n; ++i) {
        b[8 + i * 2] = (u8)out[i];
        b[8 + i * 2 + 1] = 0;
    }
}

/* STORAGE_FRU_ID_DESCRIPTOR (StorageFruIdProperty):
 * Version(0) Size(4) IdentifierSize(8) Identifier[IdentifierSize] at +12.
 * Derive only printable ASCII identifiers; binary (checksummed/IPMI-style)
 * FRU blobs are left untouched. */
static void OemCfgFilterPatchFruId(PVOID Buffer, ULONG Length)
{
    u8 *b = (u8 *)Buffer;
    ULONG idSize, len, i;
    char orig[256];
    char out[256];

    if (b == NULL || Length < 12 || !OemCfgFilterSeedValid()) return;
    idSize = (ULONG)b[8] | ((ULONG)b[9] << 8) | ((ULONG)b[10] << 16) | ((ULONG)b[11] << 24);
    if (idSize == 0 || idSize > Length - 12) return;
    len = idSize;
    while (len > 0 && (b[12 + len - 1] == 0 || b[12 + len - 1] == ' ')) len--;
    if (len == 0 || len >= sizeof(orig)) return;
    for (i = 0; i < len; ++i) {
        if (b[12 + i] < 0x20 || b[12 + i] > 0x7E) return;
    }
    for (i = 0; i < len; ++i) orig[i] = (char)b[12 + i];
    orig[len] = 0;
    OemCfgFilterDerivePattern("fru-id", orig, out);
    RtlCopyMemory(b + 12, out, len);
}

/* NVMe Identify Namespace (CNS=0, 4096 bytes): NGUID at 104..119 and EUI64 at
 * 120..127. Zero fields mean "not present" and stay zero. */
static void OemCfgFilterPatchNvmeIdentifyNamespace(PVOID Data, ULONG Length)
{
    u8 *d = (u8 *)Data;
    u8 orig[16];
    u8 out[16];
    ULONG i;
    int nz;

    if (d == NULL || Length < 128 || !OemCfgFilterSeedValid()) return;
    nz = 0;
    for (i = 0; i < 16; ++i) if (d[104 + i] != 0) nz = 1;
    if (nz) {
        RtlCopyMemory(orig, d + 104, 16);
        /* NGUID is a logical namespace identifier: same canonical "uid-id"
         * byte derivation as StorageDeviceIdProperty / VPD83 / spaceport. */
        OemCfgFilterDeriveStorageIdBytes(orig, 16, out, 16);
        RtlCopyMemory(d + 104, out, 16);
    }
    nz = 0;
    for (i = 0; i < 8; ++i) if (d[120 + i] != 0) nz = 1;
    if (nz) {
        RtlCopyMemory(orig, d + 120, 8);
        /* EUI64 identifier bytes use the same canonical bytes domain. */
        OemCfgFilterDeriveStorageIdBytes(orig, 8, out, 8);
        RtlCopyMemory(d + 120, out, 8);
    }
}

/* STORAGE_HW_FIRMWARE_INFO reply (IOCTL_STORAGE_FIRMWARE_GET_INFO):
 * Version(4) Size(4) flags(1) SlotCount(1 @9) ActiveSlot(1) Pending(1)
 * FirmwareShared(1) Reserved(3) ImagePayloadAlignment(4) ImagePayloadMaxSize(4)
 * then Slot[SlotCount] of 32 bytes: Version(4) Size(4) SlotNumber(1) flags(1)
 * Reserved1(6) Revision[16] at +16. */
static void OemCfgFilterPatchFirmwareInfo(PVOID Buffer, ULONG Length)
{
    u8 *b = (u8 *)Buffer;
    ULONG count, i;

    if (b == NULL || Length < 24 || !OemCfgFilterSeedValid()) return;
    count = b[9];
    if (count > 16) count = 16;
    for (i = 0; i < count; ++i) {
        ULONG off = 24 + i * 32;
        if (off + 32 > Length) break;
        {
            char *rev = (char *)b + off + 16;
            char origRev[17];
            OEMCFG_REVISION_CONTEXT revCtx;
            ULONG k;
            RtlCopyMemory(origRev, rev, 16);
            origRev[16] = 0;
            OemCfgFilterRevisionContextInit(&revCtx, origRev, 16, NULL, 0, NULL, 0);
            OemCfgFilterPatchRevisionField(rev, 16, &revCtx);
            for (k = 16; k > 0 && rev[k - 1] == ' '; --k) rev[k - 1] = 0;
        }
    }
}

/* Raw GPT/MBR read patching: all disk offsets are eligible so the backup GPT
 * at the end of the disk is covered too. A GPT header is recognized by
 * signature, revision, header size, valid header CRC, valid MyLBA/sector-size
 * relationship (MyLBA == header byte offset / sectorSize) and AlternateLBA
 * (backup header points back to LBA 1). DiskGUID and header CRC are patched;
 * partition GUIDs are patched when the complete entry array is present in the
 * same buffer (array CRC recomputed), OR when a per-disk cached array layout
 * lets us patch complete entry slices / entry-array-only reads consistently
 * with the cached derived array CRC. A standalone entry array seen before any
 * header has been observed is left untouched (it has no self-describing header
 * or CRC), and a header served before the array CRC is known records a stale
 * marker so a later standalone array read is not made inconsistent with the
 * header already returned. Buffered and chained-MDL reads use the same helper
 * via OemCfgFilterPatchRawDiskReadSegments. The MBR/NT disk signature is
 * patched only on a read starting at absolute offset 0 that looks like a real
 * MBR (0x55AA + plausible partition entries, or a valid GPT header in the same
 * buffer). */
static int OemCfgFilterGuidIsZero(const GUID *g)
{
    const u8 *p = (const u8 *)g;
    int i;
    for (i = 0; i < 16; ++i) if (p[i] != 0) return 0;
    return 1;
}

static void OemCfgFilterDeriveGuid(const char *domain, const GUID *orig, GUID *out)
{
    u8 derived[16];
    int i;

    OemCfgFilterFillBytes(domain, (const char *)orig, 16, derived, 16);
    /* RFC 4122 version 4 / variant bits. */
    derived[7] = (u8)((derived[7] & 0x0F) | 0x40);
    derived[8] = (u8)((derived[8] & 0x3F) | 0x80);
    for (i = 0; i < 16; ++i) ((u8 *)out)[i] = derived[i];
}

static u32 OemCfgFilterCrc32Update(u32 crc, const u8 *p, ULONG len)
{
    ULONG i;
    int b;
    for (i = 0; i < len; ++i) {
        crc ^= p[i];
        for (b = 0; b < 8; ++b) crc = (crc >> 1) ^ (0xEDB88320u & (0u - (crc & 1u)));
    }
    return crc;
}

static u32 OemCfgFilterCrc32(const u8 *p, ULONG len)
{
    return ~OemCfgFilterCrc32Update(0xFFFFFFFFu, p, len);
}

static u32 OemCfgFilterGptHeaderCrc(const u8 *hdr, ULONG hsz)
{
    static const u8 kZero4[4] = { 0, 0, 0, 0 };
    u32 crc = 0xFFFFFFFFu;
    crc = OemCfgFilterCrc32Update(crc, hdr, 16);
    crc = OemCfgFilterCrc32Update(crc, kZero4, 4);
    crc = OemCfgFilterCrc32Update(crc, hdr + 20, hsz - 20);
    return ~crc;
}

static u32 OemCfgFilterRd32(const u8 *p)
{
    return (u32)p[0] | ((u32)p[1] << 8) | ((u32)p[2] << 16) | ((u32)p[3] << 24);
}

static u64 OemCfgFilterRd64(const u8 *p)
{
    return (u64)OemCfgFilterRd32(p) | ((u64)OemCfgFilterRd32(p + 4) << 32);
}

static void OemCfgFilterWr32(u8 *p, u32 v)
{
    p[0] = (u8)v; p[1] = (u8)(v >> 8); p[2] = (u8)(v >> 16); p[3] = (u8)(v >> 24);
}

/* Per-disk GPT read cache (bounded, keyed by filter device object). Holds the
 * entry array layout so partial/entry-array-only reads can be patched with a
 * consistent derived array CRC once a header/full-array observation exists. */
#define OEMCFG_RAW_CACHE_MAX 16
typedef struct _OEMCFG_RAW_CACHE {
    PVOID Key;
    int Used;
    int HaveLayout;
    u64 EntryLba;
    u32 NumEnt;
    u32 EntSize;
    u64 SectorSize;
    u64 TotalBytes;
    u8 OrigDiskGuid[16];
    u32 OrigArrayCrc;
    int HaveDerivedCrc;
    u32 DerivedArrayCrc;
    int HeaderUncachedServed;
} OEMCFG_RAW_CACHE;
static OEMCFG_RAW_CACHE g_RawCache[OEMCFG_RAW_CACHE_MAX];

#ifdef OEMCFG_HOST_TEST
typedef unsigned long OEMCFG_KIRQL;
static OEMCFG_KIRQL OemCfgFilterRawLock(void) { return 0; }
static void OemCfgFilterRawUnlock(OEMCFG_KIRQL irql) { (void)irql; }
#else
typedef KIRQL OEMCFG_KIRQL;
static KSPIN_LOCK g_RawCacheLock;
static KIRQL OemCfgFilterRawLock(void)
{
    KIRQL irql;
    KeAcquireSpinLock(&g_RawCacheLock, &irql);
    return irql;
}
static void OemCfgFilterRawUnlock(KIRQL irql)
{
    KeReleaseSpinLock(&g_RawCacheLock, irql);
}
#endif

static void OemCfgFilterRawCacheReset(void)
{
    RtlZeroMemory(g_RawCache, sizeof(g_RawCache));
}

static OEMCFG_RAW_CACHE *OemCfgFilterRawCacheFind(PVOID key, int create)
{
    ULONG i;
    OEMCFG_RAW_CACHE *freeSlot = NULL;
    for (i = 0; i < OEMCFG_RAW_CACHE_MAX; ++i) {
        if (g_RawCache[i].Used && g_RawCache[i].Key == key) return &g_RawCache[i];
        if (!g_RawCache[i].Used && freeSlot == NULL) freeSlot = &g_RawCache[i];
    }
    if (!create || freeSlot == NULL) return NULL;
    RtlZeroMemory(freeSlot, sizeof(*freeSlot));
    freeSlot->Used = 1;
    freeSlot->Key = key;
    return freeSlot;
}

static int OemCfgFilterRawMbrValid(const u8 *buf, ULONG Length)
{
    int i;
    if (buf == NULL || Length < 512) return 0;
    if (buf[510] != 0x55 || buf[511] != 0xAA) return 0;
    /* Partition table entries start at 0x1BE; each boot indicator must be
     * 0x00 (inactive) or 0x80 (active). This rejects most VBR/boot code and
     * arbitrary file data while accepting empty/standard/protective MBRs. */
    for (i = 0; i < 4; ++i) {
        u8 status = buf[0x1BE + i * 16];
        if (status != 0x00 && status != 0x80) return 0;
    }
    return 1;
}

#define OEMCFG_RAW_MAX_PATCHED_ARRAYS 4
typedef struct _OEMCFG_RAW_ARRAY_MARK {
    u64 Abs;
    ULONG Len;
} OEMCFG_RAW_ARRAY_MARK;

/* Patch partition unique GUIDs inside a GPT entry array view. fullArray=1
 * requires the complete array to lie in the buffer; fullArray=0 patches only
 * complete 16-byte partition-GUID fields that lie in the buffer (type GUID is
 * checked when its 16 bytes are also present). Returns number of entries
 * whose partition GUID was changed. */
static ULONG OemCfgFilterPatchGptEntryRange(u8 *buf, ULONG Length, u64 AbsOffset,
                                            u64 entAbs, u64 totalBytes,
                                            u32 numEnt, u32 entSize, int fullArray)
{
    ULONG changed = 0;
    u32 i;
    u64 endAbs;

    if (buf == NULL || numEnt == 0 || entSize < 128 || numEnt > 1024) return 0;
    if (AbsOffset > (~(u64)0) - (u64)Length) return 0;
    endAbs = AbsOffset + (u64)Length;
    if (fullArray) {
        u64 rel;
        if (entAbs < AbsOffset) return 0;
        rel = entAbs - AbsOffset;
        if (rel > (u64)Length || totalBytes > (u64)Length - rel) return 0;
        for (i = 0; i < numEnt; ++i) {
            u8 *e = buf + (ULONG)rel + (ULONG)i * entSize;
            GUID typeGuid, pOrig, pOut;
            RtlCopyMemory(&typeGuid, e, 16);
            if (OemCfgFilterGuidIsZero(&typeGuid)) continue;
            RtlCopyMemory(&pOrig, e + 16, 16);
            if (OemCfgFilterGuidIsZero(&pOrig)) continue;
            OemCfgFilterDeriveGuid("disk-part", &pOrig, &pOut);
            RtlCopyMemory(e + 16, &pOut, 16);
            changed++;
        }
        return changed;
    }
    for (i = 0; i < numEnt; ++i) {
        u64 entryAbs = entAbs + (u64)i * entSize;
        u64 idAbs = entryAbs + 16;
        u64 typeAbs = entryAbs;
        if (idAbs < AbsOffset || idAbs > endAbs || (endAbs - idAbs) < 16) continue;
        if (typeAbs >= AbsOffset && typeAbs <= endAbs && (endAbs - typeAbs) >= 16) {
            GUID typeGuid;
            RtlCopyMemory(&typeGuid, buf + (ULONG)(typeAbs - AbsOffset), 16);
            if (OemCfgFilterGuidIsZero(&typeGuid)) continue;
        }
        {
            u8 *p = buf + (ULONG)(idAbs - AbsOffset);
            GUID pOrig, pOut;
            RtlCopyMemory(&pOrig, p, 16);
            if (OemCfgFilterGuidIsZero(&pOrig)) continue;
            OemCfgFilterDeriveGuid("disk-part", &pOrig, &pOut);
            RtlCopyMemory(p, &pOut, 16);
            changed++;
        }
    }
    return changed;
}

/* Returns 1 when the bytes at pos are a validated GPT header (patched in
 * place), 0 otherwise. */
static int OemCfgFilterPatchGptHeaderAt(u8 *buf, ULONG Length, u64 AbsOffset, ULONG pos,
                                        OEMCFG_RAW_ARRAY_MARK *marks, ULONG *markCount,
                                        OEMCFG_RAW_CACHE *cache)
{
    u32 rev, hsz, numEnt, entSize, storedArrayCrc;
    u64 myLba, altLba, hdrAbs, sectorSize, entryLba, total = 0;
    u64 entAbs = 0;
    int layoutOk = 0, fullArrayPresent = 0;
    GUID orig, out;
    u8 origDiskGuid[16];

    if (pos + 92 > Length) return 0;
    if (buf[pos] != 'E' || buf[pos + 1] != 'F' || buf[pos + 2] != 'I' ||
        buf[pos + 3] != ' ' || buf[pos + 4] != 'P' || buf[pos + 5] != 'A' ||
        buf[pos + 6] != 'R' || buf[pos + 7] != 'T') return 0;
    rev = OemCfgFilterRd32(buf + pos + 8);
    hsz = OemCfgFilterRd32(buf + pos + 12);
    if (rev != 0x00010000u || hsz < 92u || hsz > 512u) return 0;
    if ((u64)pos + (u64)hsz > (u64)Length) return 0;
    myLba = OemCfgFilterRd64(buf + pos + 24);
    altLba = OemCfgFilterRd64(buf + pos + 32);
    hdrAbs = AbsOffset + (u64)pos;
    if (myLba == 0 || hdrAbs == 0 || (hdrAbs % myLba) != 0) return 0;
    sectorSize = hdrAbs / myLba;
    if (sectorSize != 512 && sectorSize != 1024 &&
        sectorSize != 2048 && sectorSize != 4096) return 0;
    /* Backup headers point back to the primary at LBA 1 (allow 0 for
     * synthetic/uninitialized headers when their CRC field is also zero). */
    if (myLba != 1 && altLba != 1 && altLba != 0) return 0;
    {
        u32 storedCrc = OemCfgFilterRd32(buf + pos + 16);
        if (storedCrc != 0 &&
            storedCrc != OemCfgFilterGptHeaderCrc(buf + pos, hsz)) return 0;
    }

    RtlCopyMemory(origDiskGuid, buf + pos + 56, 16);
    entryLba = OemCfgFilterRd64(buf + pos + 72);
    numEnt = OemCfgFilterRd32(buf + pos + 80);
    entSize = OemCfgFilterRd32(buf + pos + 84);
    storedArrayCrc = OemCfgFilterRd32(buf + pos + 88);
    if (numEnt > 0 && numEnt <= 1024 && entSize >= 128 && entSize <= 512 &&
        (entSize % 8) == 0 && entryLba > 0 && entryLba <= (~(u64)0) / sectorSize) {
        total = (u64)numEnt * (u64)entSize;
        if (total <= 1024u * 1024u) {
            if (myLba == 1) {
                if (entryLba >= 2 && entryLba <= 2048) layoutOk = 1;
            } else {
                u64 sectors = (total + sectorSize - 1) / sectorSize;
                if (entryLba >= 2 && entryLba < myLba && entryLba + sectors <= myLba)
                    layoutOk = 1;
            }
        }
    }
    if (layoutOk) {
        entAbs = entryLba * sectorSize;
        if (entAbs >= AbsOffset) {
            u64 rel = entAbs - AbsOffset;
            if (rel <= (u64)Length && total <= (u64)Length - rel)
                fullArrayPresent = 1;
        }
    }

    if (cache != NULL) {
        if (cache->HaveLayout &&
            (memcmp(cache->OrigDiskGuid, origDiskGuid, 16) != 0 ||
             cache->OrigArrayCrc != storedArrayCrc ||
             cache->NumEnt != numEnt || cache->EntSize != entSize ||
             cache->EntryLba != entryLba || cache->SectorSize != sectorSize)) {
            cache->HaveLayout = 0;
            cache->HaveDerivedCrc = 0;
            cache->HeaderUncachedServed = 0;
        }
        if (layoutOk) {
            if (!cache->HaveLayout) {
                cache->HaveLayout = 1;
                cache->EntryLba = entryLba;
                cache->NumEnt = numEnt;
                cache->EntSize = entSize;
                cache->SectorSize = sectorSize;
                cache->TotalBytes = total;
                cache->OrigArrayCrc = storedArrayCrc;
                RtlCopyMemory(cache->OrigDiskGuid, origDiskGuid, 16);
            }
        }
    }

    RtlCopyMemory(&orig, buf + pos + 56, 16);
    if (!OemCfgFilterGuidIsZero(&orig)) {
        OemCfgFilterDeriveGuid("disk-id", &orig, &out);
        RtlCopyMemory(buf + pos + 56, &out, 16);
    }

    if (layoutOk && fullArrayPresent) {
        u64 rel = entAbs - AbsOffset;
        ULONG entOff = (ULONG)rel;
        ULONG entLen = (ULONG)total;
        int already = 0;
        ULONG k;
        for (k = 0; k < *markCount; ++k) {
            if (marks[k].Abs == entAbs && marks[k].Len == entLen) {
                already = 1;
                break;
            }
        }
        if (!already) {
            OemCfgFilterPatchGptEntryRange(buf, Length, AbsOffset, entAbs, total,
                                           numEnt, entSize, 1);
            if (*markCount < OEMCFG_RAW_MAX_PATCHED_ARRAYS) {
                marks[*markCount].Abs = entAbs;
                marks[*markCount].Len = entLen;
                (*markCount)++;
            }
        }
        {
            u32 derivedCrc = OemCfgFilterCrc32(buf + entOff, entLen);
            OemCfgFilterWr32(buf + pos + 88, derivedCrc);
            if (cache != NULL && cache->HaveLayout) {
                cache->HaveDerivedCrc = 1;
                cache->DerivedArrayCrc = derivedCrc;
                cache->HeaderUncachedServed = 0;
            }
        }
    } else if (layoutOk && cache != NULL && cache->HaveLayout && cache->HaveDerivedCrc) {
        OemCfgFilterWr32(buf + pos + 88, cache->DerivedArrayCrc);
        cache->HeaderUncachedServed = 0;
        if (!fullArrayPresent)
            OemCfgFilterPatchGptEntryRange(buf, Length, AbsOffset, entAbs, total,
                                           numEnt, entSize, 0);
    } else if (layoutOk && cache != NULL) {
        cache->HeaderUncachedServed = 1;
    }

    OemCfgFilterWr32(buf + pos + 16, OemCfgFilterGptHeaderCrc(buf + pos, hsz));
    return 1;
}

static ULONG OemCfgFilterPatchRawDiskReadKeyed(PVOID key, PVOID Buffer, ULONG Length, u64 AbsOffset)
{
    u8 *buf = (u8 *)Buffer;
    ULONG start, pos, changed = 0;
    u64 misalign;
    int hasGpt = 0;
    OEMCFG_RAW_ARRAY_MARK marks[OEMCFG_RAW_MAX_PATCHED_ARRAYS];
    ULONG markCount = 0;
    OEMCFG_RAW_CACHE *cache;

    if (buf == NULL || Length < 92 || !OemCfgFilterSeedValid()) return 0;
    if (AbsOffset > (~(u64)0) - (u64)Length) return 0;
    RtlZeroMemory(marks, sizeof(marks));
    cache = OemCfgFilterRawCacheFind(key, 1);

    /* GPT headers are sector-aligned: step 512-byte absolute boundaries so
     * stray "EFI PART" bytes in file data are not mistaken for headers. */
    misalign = AbsOffset & 511ULL;
    start = (misalign == 0) ? 0u : (ULONG)(512ULL - misalign);
    if (start <= Length && Length - start >= 92) {
        for (pos = start; pos <= Length - 92; ) {
            u8 before[92];
            RtlCopyMemory(before, buf + pos, 92);
            if (OemCfgFilterPatchGptHeaderAt(buf, Length, AbsOffset, pos, marks, &markCount,
                                             cache)) {
                hasGpt = 1;
                if (memcmp(before, buf + pos, 92) != 0) changed++;
            }
            if (Length - pos < 512) break;
            pos += 512;
        }
    }

    /* Cached entry-array-only / partial array read (no header in buffer). */
    if (!hasGpt && cache != NULL && cache->HaveLayout && !cache->HeaderUncachedServed &&
        cache->NumEnt > 0 && cache->EntSize >= 128) {
        u64 entAbs = cache->EntryLba * cache->SectorSize;
        u64 total = cache->TotalBytes;
        u64 endAbs = AbsOffset + (u64)Length;
        if (entAbs <= (~(u64)0) - total) {
            u64 entEnd = entAbs + total;
            if (entEnd > AbsOffset && entAbs < endAbs) {
                int fullPresent = 0;
                if (entAbs >= AbsOffset) {
                    u64 rel = entAbs - AbsOffset;
                    if (rel <= (u64)Length && total <= (u64)Length - rel) fullPresent = 1;
                }
                if (fullPresent) {
                    u64 rel = entAbs - AbsOffset;
                    ULONG c = OemCfgFilterPatchGptEntryRange(buf, Length, AbsOffset, entAbs,
                                                              total, cache->NumEnt,
                                                              cache->EntSize, 1);
                    changed += c;
                    if (c > 0 || !cache->HaveDerivedCrc) {
                        cache->DerivedArrayCrc =
                            OemCfgFilterCrc32(buf + (ULONG)rel, (ULONG)total);
                        cache->HaveDerivedCrc = 1;
                    }
                    if (c > 0) OEMCFG_STAT_INC(gpt_cache_hits);
                } else if (cache->HaveDerivedCrc) {
                    ULONG c = OemCfgFilterPatchGptEntryRange(buf, Length, AbsOffset, entAbs,
                                                              total, cache->NumEnt,
                                                              cache->EntSize, 0);
                    changed += c;
                    if (c > 0) OEMCFG_STAT_INC(gpt_cache_hits);
                }
            }
        }
    }

    if (AbsOffset == 0 && Length >= 512 && buf[510] == 0x55 && buf[511] == 0xAA &&
        (hasGpt || OemCfgFilterRawMbrValid(buf, Length))) {
        u8 sig[4], out[4];
        RtlCopyMemory(sig, buf + 0x1B8, 4);
        OemCfgFilterFillBytes("disk-sig", (const char *)sig, 4, out, 4);
        if (memcmp(sig, out, 4) != 0) {
            RtlCopyMemory(buf + 0x1B8, out, 4);
            changed++;
        }
    }
    return changed;
}

#ifdef OEMCFG_HOST_TEST
static ULONG OemCfgFilterPatchRawDiskRead(PVOID Buffer, ULONG Length, u64 AbsOffset)
{
    OEMCFG_KIRQL irql;
    ULONG changed;
    if (Buffer == NULL || Length < 92 || !OemCfgFilterSeedValid()) return 0;
    if (AbsOffset > (~(u64)0) - (u64)Length) return 0;
    irql = OemCfgFilterRawLock();
    changed = OemCfgFilterPatchRawDiskReadKeyed(NULL, Buffer, Length, AbsOffset);
    OemCfgFilterRawUnlock(irql);
    return changed;
}
#endif

/* Host-testable scatter/chained-MDL read helper: gathers segment bytes into a
 * caller-provided scratch buffer, patches the logical read at AbsOffset and
 * copies only changed bytes back to the original segments. */
typedef struct _OEMCFG_RAW_SEG {
    u8 *Data;
    ULONG Len;
} OEMCFG_RAW_SEG;

static ULONG OemCfgFilterPatchRawDiskReadSegmentsKeyed(PVOID key, const OEMCFG_RAW_SEG *segs,
                                                       ULONG segCount, u64 AbsOffset,
                                                       u8 *scratch, ULONG scratchCap)
{
    ULONG total = 0, i, off = 0, changed;
    OEMCFG_KIRQL irql;
    if (segs == NULL || segCount == 0 || segCount > 64 || scratch == NULL) return 0;
    if (AbsOffset > (~(u64)0) - 0x40000u) return 0;
    for (i = 0; i < segCount; ++i) {
        if (segs[i].Data == NULL || segs[i].Len == 0) return 0;
        if (segs[i].Len > 0x40000u - total) return 0;
        total += segs[i].Len;
    }
    if (total == 0 || total > scratchCap) return 0;
    for (i = 0; i < segCount; ++i) {
        RtlCopyMemory(scratch + off, segs[i].Data, segs[i].Len);
        off += segs[i].Len;
    }
    irql = OemCfgFilterRawLock();
    changed = OemCfgFilterPatchRawDiskReadKeyed(key, scratch, total, AbsOffset);
    OemCfgFilterRawUnlock(irql);
    if (changed > 0) {
        off = 0;
        for (i = 0; i < segCount; ++i) {
            if (memcmp(segs[i].Data, scratch + off, segs[i].Len) != 0)
                RtlCopyMemory(segs[i].Data, scratch + off, segs[i].Len);
            off += segs[i].Len;
        }
    }
    return changed;
}

#ifdef OEMCFG_HOST_TEST
static ULONG OemCfgFilterPatchRawDiskReadSegments(const OEMCFG_RAW_SEG *segs, ULONG segCount,
                                                  u64 AbsOffset, u8 *scratch, ULONG scratchCap)
{
    return OemCfgFilterPatchRawDiskReadSegmentsKeyed(NULL, segs, segCount, AbsOffset,
                                                     scratch, scratchCap);
}
#endif

#ifndef OEMCFG_HOST_TEST
/* Disk layout / partition GUIDs: deterministic per-slot-derived GUIDs and
 * MBR disk signature, so Get-Disk/Get-Partition/MSFT_Disk show no original
 * GPT/MBR identifiers. PartitionType (e.g. basic data) is preserved. */
static void OemCfgFilterPatchPartitionEntry(PARTITION_INFORMATION_EX *pe)
{
    GUID orig;
    GUID out;

    if (pe == NULL || pe->PartitionLength.QuadPart == 0 || !OemCfgFilterSeedValid()) return;
    if (pe->PartitionStyle == PARTITION_STYLE_GPT) {
        if (OemCfgFilterGuidIsZero(&pe->Gpt.PartitionId)) return;
        RtlCopyMemory(&orig, &pe->Gpt.PartitionId, sizeof(orig));
        OemCfgFilterDeriveGuid("disk-part", &orig, &out);
        RtlCopyMemory(&pe->Gpt.PartitionId, &out, sizeof(out));
    } else if (pe->PartitionStyle == PARTITION_STYLE_MBR) {
        if (OemCfgFilterGuidIsZero(&pe->Mbr.PartitionId)) return;
        RtlCopyMemory(&orig, &pe->Mbr.PartitionId, sizeof(orig));
        OemCfgFilterDeriveGuid("disk-part", &orig, &out);
        RtlCopyMemory(&pe->Mbr.PartitionId, &out, sizeof(out));
    }
}

static void OemCfgFilterPatchDiskLayout(PVOID Buffer, ULONG Length)
{
    PDRIVE_LAYOUT_INFORMATION_EX dl;
    ULONG header;
    ULONG off;
    ULONG i;

    if (Buffer == NULL || !OemCfgFilterSeedValid()) return;
    header = FIELD_OFFSET(DRIVE_LAYOUT_INFORMATION_EX, PartitionEntry);
    if (Length < header) return;
    dl = (PDRIVE_LAYOUT_INFORMATION_EX)Buffer;
    if (dl->PartitionStyle == PARTITION_STYLE_GPT) {
        GUID orig;
        GUID out;
        if (OemCfgFilterGuidIsZero(&dl->Gpt.DiskId)) return;
        RtlCopyMemory(&orig, &dl->Gpt.DiskId, sizeof(orig));
        OemCfgFilterDeriveGuid("disk-id", &orig, &out);
        RtlCopyMemory(&dl->Gpt.DiskId, &out, sizeof(out));
    } else if (dl->PartitionStyle == PARTITION_STYLE_MBR) {
        u8 sig[4];
        u8 out[4];
        RtlCopyMemory(sig, &dl->Mbr.Signature, 4);
        OemCfgFilterFillBytes("disk-sig", (const char *)sig, 4, out, 4);
        RtlCopyMemory(&dl->Mbr.Signature, out, 4);
    }
    off = header;
    for (i = 0; i < dl->PartitionCount && off + sizeof(PARTITION_INFORMATION_EX) <= Length; ++i) {
        OemCfgFilterPatchPartitionEntry((PARTITION_INFORMATION_EX *)((u8 *)Buffer + off));
        off += sizeof(PARTITION_INFORMATION_EX);
    }
}

static void OemCfgFilterPatchPartitionInfo(PVOID Buffer, ULONG Length)
{
    if (Buffer == NULL || Length < sizeof(PARTITION_INFORMATION_EX) || !OemCfgFilterSeedValid()) return;
    OemCfgFilterPatchPartitionEntry((PARTITION_INFORMATION_EX *)Buffer);
}

#endif /* OEMCFG_HOST_TEST */

static void OemCfgFilterPatchAtaIdentify(PVOID Data, ULONG Length);

/* STORAGE_PROTOCOL_DATA_DESCRIPTOR reply to StorageDeviceProtocolSpecificProperty /
 * StorageAdapterProtocolSpecificProperty. */
static void OemCfgFilterPatchProtocolSpecific(PVOID Buffer, ULONG Length)
{
    u8 *b = (u8 *)Buffer;
    ULONG proto, dataType, reqValue, dataOff, dataLen, start;

    if (b == NULL || Length < 8 + 40 || !OemCfgFilterSeedValid()) return;
    proto = *(ULONG *)(b + 8 + 0);
    dataType = *(ULONG *)(b + 8 + 4);
    reqValue = *(ULONG *)(b + 8 + 8);
    dataOff = *(ULONG *)(b + 8 + 16);
    dataLen = *(ULONG *)(b + 8 + 20);
    /* WDK ntddstor.h: ProtocolTypeScsi=1, ProtocolTypeAta=2, ProtocolTypeNvme=3.
     * NVMeDataTypeIdentify = 1; CNS namespace=0 / controller=1. ATA
     * Identify Device/Packet (DataType 1) carries the 512-byte ATA IDENTIFY
     * block and is patched through the same ATA path as pass-through; other
     * ATA data types / short buffers remain untouched. */
    if (proto != OEMCFG_PROTOCOL_NVME && proto != OEMCFG_PROTOCOL_ATA) return;
    if (dataType != 1) return;
    if (proto == OEMCFG_PROTOCOL_NVME && reqValue != 0 && reqValue != 1) return;
    if (dataOff < 40 || dataOff > Length - 8) return;
    start = 8 + dataOff;
    if (start >= Length) return;
    if (dataLen > Length - start) dataLen = Length - start;
    if (proto == OEMCFG_PROTOCOL_ATA) {
        if (dataLen >= 512) OemCfgFilterPatchAtaIdentify(b + start, 512);
        return;
    }
    if (reqValue == 1) OemCfgFilterPatchNvmeIdentify(b + start, dataLen);
    else OemCfgFilterPatchNvmeIdentifyNamespace(b + start, dataLen);
}

static BOOLEAN OemCfgFilterIsScsiInquiry(PUCHAR cdb, UCHAR cdbLen)
{
    return (cdb != NULL && cdbLen >= 6 && cdb[0] == 0x12);
}

/* SAT ATA PASS-THROUGH (12)=0xA1 / (16)=0x85 carrying IDENTIFY DEVICE (0xEC)
 * or IDENTIFY PACKET DEVICE (0xA1) with a device-to-host data-in transfer.
 * CDB layouts per SAT: protocol in CDB[1] bits 4:1, T_DIR/BYT_BLOK/T_LENGTH in
 * CDB[2] (T_DIR=bit3, T_LENGTH=bits1:0), command at CDB[9] (12) or CDB[14] (16). */
static BOOLEAN OemCfgFilterIsScsiAtaIdentify(PUCHAR cdb, UCHAR cdbLen)
{
    UCHAR flags;
    UCHAR cmd;
    if (cdb == NULL) return 0;
    if (cdbLen >= 16 && cdb[0] == 0x85) {
        flags = cdb[2];
        cmd = cdb[14];
    } else if (cdbLen >= 12 && cdb[0] == 0xA1) {
        flags = cdb[2];
        cmd = cdb[9];
    } else {
        return 0;
    }
    if ((flags & 0x08) == 0) return 0;           /* T_DIR data-in */
    if ((flags & 0x03) == 0) return 0;           /* T_LENGTH non-zero */
    if (cmd != 0xEC && cmd != 0xA1) return 0;
    return 1;
}

/* Returns 1 when the INQUIRY response was patched. VPD 0x89 (ATA Information)
 * carries the embedded 512-byte ATA IDENTIFY (PACKET) DEVICE block at +60
 * (full page: 4 header bytes + 568 payload bytes); patch it through the same
 * ATA Identify derivation when the command code is 0xEC/0xA1. The SAT-layer
 * vendor/product/revision strings at +8..+35 are translation-layer metadata
 * and are left unchanged. */
static ULONG OemCfgFilterPatchScsiInquiry(PVOID Data, ULONG Length, PUCHAR Cdb, UCHAR CdbLen)
{
    u8 *d = (u8 *)Data;

    if (d == NULL || Length < 36 || Cdb == NULL || CdbLen < 6 || !OemCfgFilterSeedValid()) return 0;
    if (Cdb[0] != 0x12) return 0;

    if ((Cdb[1] & 1) == 0) {
        /* Standard INQUIRY: vendor 8, product 16, revision 4 (space padded).
         * Vendor uses the same "vendor" domain as StorageDeviceProperty
         * VendorId so the same original vendor string derives identically.
         * The 4-byte revision is the first 4 chars of the same per-disk
         * canonical 8-char token (standard INQUIRY has no serial field). */
        char rev[OEMCFG_REVISION_LEN + 1];
        char prod[17];
        char revOrig[5];
        OEMCFG_REVISION_CONTEXT revCtx;
        RtlCopyMemory(prod, d + 16, 16);
        prod[16] = 0;
        RtlCopyMemory(revOrig, d + 32, 4);
        revOrig[4] = 0;
        OemCfgFilterRevisionContextInit(&revCtx, revOrig, 4, prod, 16, NULL, 0);
        OemCfgFilterPatchFixedField((char *)d + 8, 8, "vendor");
        OemCfgFilterPatchModelField((char *)d + 16, 16, 0);
        OemCfgFilterDeriveCanonicalRevision(&revCtx, rev);
        RtlCopyMemory(d + 32, rev, OEMCFG_SCSI_REVISION_LEN);
        return 1;
    }
    if (Length < 4) return 0;
    {
        ULONG pageLen = ((ULONG)d[2] << 8) | d[3];
        UCHAR page = Cdb[2];
        if (pageLen == 0 || pageLen > Length - 4) return 0;
        if (page == 0x80) {
            /* Unit serial number: canonical token, space padded to page length. */
            OemCfgFilterWriteSerialField((char *)d + 4, pageLen, (const char *)d + 4, pageLen);
            return 1;
        } else if (page == 0x83) {
            /* Device identification page: descriptors of
             * { codeSet, (assoc<<4)|type, reserved, len, payload... }.
             * Binary identifiers share the canonical "uid-id" byte derivation
             * with StorageDeviceIdProperty/spaceport; ASCII descriptor payloads
             * use the canonical printable-token/uid derivation. Binary payloads
             * are skipped by the printable pass so they are never double-derived. */
            ULONG off = 0;
            while (off + 4 <= pageLen) {
                UCHAR codeSet = d[4 + off];
                UCHAR len = d[4 + off + 3];
                if (len == 0 || off + 4 + len > pageLen) break;
                if (codeSet == 1 && len >= 4) {
                    u8 derived[256];
                    OemCfgFilterDeriveStorageIdBytes(d + 4 + off + 4, len, derived, len);
                    RtlCopyMemory(d + 4 + off + 4, derived, len);
                } else if (codeSet == 4 && len >= 4) {
                    OemCfgFilterPatchUtf16Runs(d + 4 + off + 4, len, NULL, 0);
                } else {
                    OemCfgFilterPatchPrintableRuns(d + 4 + off + 4, len, NULL, 0);
                }
                off += 4 + len;
            }
            return 1;
        } else if (page == 0x89) {
            /* ATA Information VPD page: page length 0x238 (568), page code at
             * d[1], ATA command code at d[56], IDENTIFY data at d[60..571]. */
            if (pageLen >= 568 && Length >= 572 && d[1] == 0x89 &&
                (d[56] == 0xEC || d[56] == 0xA1)) {
                OemCfgFilterPatchAtaIdentify(d + 60, 512);
                return 1;
            }
        }
    }
    return 0;
}

/* Read an ATA-string field (16-bit words, chars byte-swapped per word) into ASCII. */
static void OemCfgFilterAtaReadField(const u8 *src, ULONG fieldBytes, char *out)
{
    ULONG k;
    for (k = 0; k + 1 < fieldBytes; k += 2) {
        out[k] = (char)src[k + 1];
        out[k + 1] = (char)src[k];
    }
    out[fieldBytes] = 0;
}

/* Write an ASCII string into an ATA-string field (pads with spaces). */
static void OemCfgFilterAtaWriteField(u8 *dst, ULONG fieldBytes, const char *asciiSrc, ULONG srcLen)
{
    ULONG k;
    for (k = 0; k + 1 < fieldBytes; k += 2) {
        u8 hi = (k < srcLen) ? (u8)asciiSrc[k] : (u8)' ';
        u8 lo = (k + 1 < srcLen) ? (u8)asciiSrc[k + 1] : (u8)' ';
        dst[k] = lo;
        dst[k + 1] = hi;
    }
}

static void OemCfgFilterPatchAtaIdentify(PVOID Data, ULONG Length)
{
    u8 *d = (u8 *)Data;
    char orig[80];
    char field[80];
    char origSerial[24];
    char origRev[12];
    char origModel[48];
    char rev[OEMCFG_REVISION_LEN + 1];
    OEMCFG_REVISION_CONTEXT revCtx;

    if (d == NULL || Length < 512 || !OemCfgFilterSeedValid()) return;

    /* Capture original serial/firmware/model (ATA word order) before patching. */
    OemCfgFilterAtaReadField(d + 20, 20, origSerial);
    OemCfgFilterAtaReadField(d + 46, 8, origRev);
    OemCfgFilterAtaReadField(d + 54, 40, origModel);
    OemCfgFilterRevisionContextInit(&revCtx, origRev, 8, origModel, 40,
                                    origSerial, 20);

    /* Serial words 10..19 -> bytes 20..39 (20 bytes): format-preserving,
     * written back in ATA 16-bit word byte order like model/firmware. */
    OemCfgFilterAtaReadField(d + 20, 20, orig);
    OemCfgFilterWriteSerialField(field, 20, orig, 20);
    OemCfgFilterAtaWriteField(d + 20, 20, field, 20);

    /* Firmware words 23..26 -> bytes 46..53 (8 bytes): canonical per-disk
     * 8-char token (all 8 bytes meaningful, no 4-char + garbage). */
    OemCfgFilterDeriveCanonicalRevision(&revCtx, rev);
    OemCfgFilterAtaWriteField(d + 46, 8, rev, OEMCFG_REVISION_LEN);

    /* Model words 27..46 -> bytes 54..93 (40 bytes): catalog model. */
    OemCfgFilterAtaReadField(d + 54, 40, orig);
    OemCfgFilterDeriveModel(orig, 40, field, 40);
    OemCfgFilterAtaWriteField(d + 54, 40, field, 40);

    /* World Wide Name words 108..111 -> bytes 216..223 (8-byte NAA WWN):
     * derive the WWN bytes with the canonical uid-id rule (preserving the
     * NAA type nibble) when non-zero. */
    {
        u8 origWwn[8], newWwn[8];
        int nz = 0, k;
        RtlCopyMemory(origWwn, d + 216, 8);
        for (k = 0; k < 8; ++k) if (origWwn[k] != 0) nz = 1;
        if (nz) {
            OemCfgFilterDeriveStorageIdBytes(origWwn, 8, newWwn, 8);
            if (memcmp(origWwn, newWwn, 8) != 0) OEMCFG_STAT_INC(ata_wwwn_patched);
            RtlCopyMemory(d + 216, newWwn, 8);
        }
    }
}

#define OEMCFG_SCSI_PATCH_INQUIRY 1u
#define OEMCFG_SCSI_PATCH_VPD89   2u
#define OEMCFG_SCSI_PATCH_ATA     4u

/* SAT ATA PASS-THROUGH IDENTIFY DEVICE/PACKET DEVICE data-in reply. */
static int OemCfgFilterPatchScsiAtaPassthrough(PVOID Data, ULONG Length, PUCHAR Cdb, UCHAR CdbLen)
{
    if (Data == NULL || Length < 512 || !OemCfgFilterSeedValid()) return 0;
    if (!OemCfgFilterIsScsiAtaIdentify(Cdb, CdbLen)) return 0;
    OemCfgFilterPatchAtaIdentify(Data, 512);
    return 1;
}

/* Dispatcher for SCSI pass-through reply data (host-testable). Returns a
 * bitmask of OEMCFG_SCSI_PATCH_* for the surfaces actually patched. */
static ULONG OemCfgFilterPatchScsiCommand(PVOID Data, ULONG Length, PUCHAR Cdb, UCHAR CdbLen)
{
    if (Cdb == NULL) return 0;
    if (OemCfgFilterIsScsiInquiry(Cdb, CdbLen)) {
        if (!OemCfgFilterPatchScsiInquiry(Data, Length, Cdb, CdbLen)) return 0;
        if ((Cdb[1] & 1) != 0 && CdbLen >= 3 && Cdb[2] == 0x89) {
            return OEMCFG_SCSI_PATCH_INQUIRY | OEMCFG_SCSI_PATCH_VPD89;
        }
        return OEMCFG_SCSI_PATCH_INQUIRY;
    }
    if (OemCfgFilterIsScsiAtaIdentify(Cdb, CdbLen)) {
        if (OemCfgFilterPatchScsiAtaPassthrough(Data, Length, Cdb, CdbLen)) {
            return OEMCFG_SCSI_PATCH_ATA;
        }
    }
    return 0;
}

/* STORAGE_PROTOCOL_COMMAND reply to IOCTL_STORAGE_PROTOCOL_COMMAND
 * (0x002DD3C0). Only NVMe admin IDENTIFY (opcode 0x06) with data-from-device
 * is handled: CNS=1 Identify Controller reuses PatchNvmeIdentify, CNS=0
 * Identify Namespace reuses PatchNvmeIdentifyNamespace. All offsets/lengths
 * are validated against the actual SystemBuffer bound; malformed requests,
 * non-NVMe protocols, non-admin/NVM commands, error completions and unsupported
 * CNS/opcodes are left byte-for-byte untouched. Returns 1 when patched. */
static ULONG OemCfgFilterPatchProtocolCommand(PVOID Buffer, ULONG Length)
{
    u8 *b = (u8 *)Buffer;
    ULONG declared, proto, retStatus, cmdLen, dataLen, dataOff, specific, cns;

    if (b == NULL || Length < OEMCFG_SPC_OFF_COMMAND + 64u || !OemCfgFilterSeedValid()) return 0;
    if (OemCfgFilterRd32(b + OEMCFG_SPC_OFF_VERSION) != 1u) return 0;
    declared = OemCfgFilterRd32(b + OEMCFG_SPC_OFF_LENGTH);
    if (declared < OEMCFG_SPC_BASE_SIZE || declared > Length) return 0;
    proto = OemCfgFilterRd32(b + OEMCFG_SPC_OFF_PROTOCOL);
    if (proto != OEMCFG_PROTOCOL_NVME) return 0;
    retStatus = OemCfgFilterRd32(b + OEMCFG_SPC_OFF_RETURN);
    if (retStatus != OEMCFG_SPC_STATUS_SUCCESS) return 0;
    cmdLen = OemCfgFilterRd32(b + OEMCFG_SPC_OFF_CMDLEN);
    if (cmdLen < 64u || cmdLen > Length - OEMCFG_SPC_OFF_COMMAND) return 0;
    specific = OemCfgFilterRd32(b + OEMCFG_SPC_OFF_CMDSPEC);
    if (specific != OEMCFG_SPC_CMD_NVME_ADMIN) return 0;
    if (b[OEMCFG_SPC_OFF_COMMAND] != OEMCFG_NVME_OPC_IDENTIFY) return 0;
    dataLen = OemCfgFilterRd32(b + OEMCFG_SPC_OFF_DATA_IN_LEN);
    dataOff = OemCfgFilterRd32(b + OEMCFG_SPC_OFF_DATA_IN_OFF);
    if (dataLen == 0 || dataOff < OEMCFG_SPC_BASE_SIZE || dataOff >= Length) return 0;
    if (dataLen > Length - dataOff) dataLen = Length - dataOff;
    /* NVMe command CDW10 is at command+40; bits 7:0 are CNS. */
    cns = OemCfgFilterRd32(b + OEMCFG_SPC_OFF_COMMAND + 40u) & 0xFFu;
    if (cns == OEMCFG_NVME_IDENTIFY_CNS_CONTROLLER) {
        if (dataLen < 72u) return 0;
        OemCfgFilterPatchNvmeIdentify(b + dataOff, dataLen);
        return 1;
    }
    if (cns == OEMCFG_NVME_IDENTIFY_CNS_NAMESPACE) {
        if (dataLen < 128u) return 0;
        OemCfgFilterPatchNvmeIdentifyNamespace(b + dataOff, dataLen);
        return 1;
    }
    return 0;
}

// ---------------------------------------------------------------------------
// Dispatch
// ---------------------------------------------------------------------------
/* Standard-query property classification (host-testable). Property 53 is
 * StorageAdapterPhysicalTopologyProperty (no identifier payload) and must not
 * be treated as StorageAdapterSerialNumberProperty (57). */
static ULONG OemCfgFilterClassifyStandardProperty(ULONG propertyId)
{
    if (propertyId == OEMCFG_PROP_DEVICE) return OEMCFG_PATCH_DEVICE_PROP;
    if (propertyId == OEMCFG_PROP_UNIQUE_ID) return OEMCFG_PATCH_UNIQUE_ID;
    if (propertyId == OEMCFG_PROP_DEVICE_ID) return OEMCFG_PATCH_DEVICE_ID;
    if (propertyId == OEMCFG_PROP_DEVICE_PROTO ||
        propertyId == OEMCFG_PROP_ADAPTER_PROTO ||
        propertyId == OEMCFG_PROP_ADAPTER_PROTO_EX ||
        propertyId == OEMCFG_PROP_DEVICE_PROTO_EX) return OEMCFG_PATCH_PROTOCOL_SPEC;
    if (propertyId == OEMCFG_PROP_ADAPTER_SERIAL) return OEMCFG_PATCH_ADAPTER_SERIAL;
    if (propertyId == OEMCFG_PROP_FRU_ID) return OEMCFG_PATCH_FRU_ID;
    return 0;
}

// ---------------------------------------------------------------------------
// CPU identity + SPD virtual cache (V5.0.1 CPU/SPD layer, host-testable)
//
// The runtime helper derives a coherent CPU identity profile from the seed
// and the original CPU vendor/brand class. The exact same profile catalog and
// selection rule are mirrored in CfgCtl.cpp (registry/WMI caches and live
// SMBIOS Type 4/7) and OemCfgUefi.c (firmware SMBIOS Type 4/7) so every view
// agrees. CPUID identity leaves are exposed through the control-device
// virtual CPUID query; direct ring-3 CPUID instructions still require a
// hypervisor/CPUID-faulting trap and remain a documented residual.
//
// SPD: builds a safe virtualized DDR4 SPD image per populated DIMM from the
// patched SMBIOS Type 17 identity (manufacturer/serial/part/JEDEC IDs,
// capacity/speed) and serves 0x50..0x57 SMBus-style reads via the control
// device. Existing SPD snapshots can be format-preservingly patched + CRC
// repaired. Direct hardware SMBus port/MMIO reads by third-party kernel
// drivers remain a documented residual.
// ---------------------------------------------------------------------------


static const OEMCFG_CPU_PROFILE kCpuIntelProfiles[] = {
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
static const OEMCFG_CPU_PROFILE kCpuAmdProfiles[] = {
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
static const OEMCFG_CPU_PROFILE kCpuArmProfiles[] = {
    {"Snapdragon(R) X Elite - X1E78100 - Qualcomm(R) Oryon(TM) CPU", "Qualcomm",
     "Qualcomm Technologies, Inc.", 0xFE, 0, 0, 0x00000000u, 0x00000000u,
     0xFE, 0x0101u, 12, 12, 3400, 4200, 0x00000000u, 0, 12288, 0},
    {"Snapdragon(R) 8cx Gen 3 Compute Platform", "Qualcomm",
     "Qualcomm Technologies, Inc.", 0xFE, 0, 0, 0x00000000u, 0x00000000u,
     0xFE, 0x0101u, 8, 8, 2400, 3000, 0x00000000u, 512, 2048, 0},
    {"Neoverse-N1", "ARM", "Arm Limited", 0xFE, 0, 0, 0x00000000u, 0x00000000u,
     0xFE, 0x0101u, 16, 16, 2000, 2600, 0x00000000u, 1024, 8192, 32768}
};
static const OEMCFG_CPU_PROFILE kCpuVirtualProfiles[] = {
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
static const OEMCFG_CPU_PROFILE kCpuGenericProfiles[] = {
    {"Intel(R) Core(TM) i5-10400 CPU", "GenuineIntel", "Intel(R) Corporation",
     6, 165, 5, 0x000A0655u, 0xBFEBFBFFu, 0xCD, 0x0301u, 6, 12, 2900, 4300,
     0x000000ECu, 384, 1536, 12288},
    {"AMD Ryzen 5 3600 6-Core Processor", "AuthenticAMD", "Advanced Micro Devices, Inc.",
     25, 113, 0, 0x00A70F10u, 0x178BFBFFu, 0x6B, 0x0000u, 6, 12, 3600, 4200,
     0x08701021u, 384, 3072, 32768}
};

static int OemCfgFilterCpuTextHas(const char *a, const char *b, const char *needle)
{
    return (a != NULL && OemCfgFilterContainsCI(a, needle)) ||
           (b != NULL && OemCfgFilterContainsCI(b, needle));
}

/* Same class order as CfgCtl.cpp CpuClassForText() and OemCfgUefi.c. */
static const char *OemCfgFilterCpuClassFromText(const char *version, const char *manufacturer)
{
    if (OemCfgFilterCpuTextHas(version, manufacturer, "qemu") ||
        OemCfgFilterCpuTextHas(version, manufacturer, "virtual") ||
        OemCfgFilterCpuTextHas(version, manufacturer, "kvm") ||
        OemCfgFilterCpuTextHas(version, manufacturer, "vmware") ||
        OemCfgFilterCpuTextHas(version, manufacturer, "hyper-v")) return "virtual";
    if (OemCfgFilterCpuTextHas(version, manufacturer, "amd") ||
        OemCfgFilterCpuTextHas(version, manufacturer, "ryzen") ||
        OemCfgFilterCpuTextHas(version, manufacturer, "epyc") ||
        OemCfgFilterCpuTextHas(version, manufacturer, "athlon") ||
        OemCfgFilterCpuTextHas(version, manufacturer, "sempron") ||
        OemCfgFilterCpuTextHas(version, manufacturer, "authenticamd") ||
        OemCfgFilterCpuTextHas(version, manufacturer, "fx-")) return "amd";
    if (OemCfgFilterCpuTextHas(version, manufacturer, "intel") ||
        OemCfgFilterCpuTextHas(version, manufacturer, "xeon") ||
        OemCfgFilterCpuTextHas(version, manufacturer, "pentium") ||
        OemCfgFilterCpuTextHas(version, manufacturer, "celeron") ||
        OemCfgFilterCpuTextHas(version, manufacturer, "genuineintel")) return "intel";
    if (OemCfgFilterCpuTextHas(version, manufacturer, "arm") ||
        OemCfgFilterCpuTextHas(version, manufacturer, "qualcomm") ||
        OemCfgFilterCpuTextHas(version, manufacturer, "snapdragon") ||
        OemCfgFilterCpuTextHas(version, manufacturer, "oryon") ||
        OemCfgFilterCpuTextHas(version, manufacturer, "cortex") ||
        OemCfgFilterCpuTextHas(version, manufacturer, "neoverse") ||
        OemCfgFilterCpuTextHas(version, manufacturer, "apple") ||
        OemCfgFilterCpuTextHas(version, manufacturer, "mediatek")) return "arm";
    return "generic";
}

static void OemCfgFilterCpuProfileSet(const char *cls, const OEMCFG_CPU_PROFILE **items,
                                      ULONG *count)
{
    if (strcmp(cls, "virtual") == 0) {
        *items = kCpuVirtualProfiles;
        *count = (ULONG)(sizeof(kCpuVirtualProfiles) / sizeof(kCpuVirtualProfiles[0]));
    } else if (strcmp(cls, "amd") == 0) {
        *items = kCpuAmdProfiles;
        *count = (ULONG)(sizeof(kCpuAmdProfiles) / sizeof(kCpuAmdProfiles[0]));
    } else if (strcmp(cls, "intel") == 0) {
        *items = kCpuIntelProfiles;
        *count = (ULONG)(sizeof(kCpuIntelProfiles) / sizeof(kCpuIntelProfiles[0]));
    } else if (strcmp(cls, "arm") == 0) {
        *items = kCpuArmProfiles;
        *count = (ULONG)(sizeof(kCpuArmProfiles) / sizeof(kCpuArmProfiles[0]));
    } else {
        *items = kCpuGenericProfiles;
        *count = (ULONG)(sizeof(kCpuGenericProfiles) / sizeof(kCpuGenericProfiles[0]));
    }
}

static const char *OemCfgFilterCpuClockSuffix(const char *orig)
{
    ULONG i, n = 0, last = 0xFFFFFFFFu;
    if (orig == NULL) return "";
    while (orig[n] != 0) n++;
    for (i = 0; i + 2 < n; ++i) {
        if (orig[i] == ' ' && orig[i + 1] == '@' && orig[i + 2] == ' ') last = i;
    }
    return (last == 0xFFFFFFFFu) ? "" : orig + last;
}

/* Deterministic profile selection: SHA-256("hwidlab/cpu-profile/v2/"+seed+":"+class)[0].
 * If the selected brand+suffix equals the original string, advance to the next
 * profile in the same class (same rule in CfgCtl/UEFI). */
static const OEMCFG_CPU_PROFILE *OemCfgFilterSelectCpuProfile(const char *seed,
                                                              const char *version,
                                                              const char *manufacturer)
{
    const char *cls = OemCfgFilterCpuClassFromText(version, manufacturer);
    const OEMCFG_CPU_PROFILE *items = NULL;
    ULONG count = 0, start, attempt;
    char key[256];
    char orig[96];
    ULONG pos = 0, olen = 0;
    u8 digest[32];
    const char *p;

    OemCfgFilterCpuProfileSet(cls, &items, &count);
    if (items == NULL || count == 0) return NULL;
    if (seed == NULL) seed = "";
    for (p = "hwidlab/cpu-profile/v2/"; *p && pos < sizeof(key) - 1; ++p) key[pos++] = *p;
    for (p = seed; *p && pos < sizeof(key) - 1; ++p) key[pos++] = *p;
    if (pos < sizeof(key) - 1) key[pos++] = ':';
    for (p = cls; *p && pos < sizeof(key) - 1; ++p) key[pos++] = *p;
    key[pos] = 0;
    Sha256((const u8 *)key, (ULONG)pos, digest);
    start = (ULONG)digest[0] % count;
    if (version != NULL) {
        while (version[olen] != 0 && olen + 1 < sizeof(orig)) { orig[olen] = version[olen]; ++olen; }
        while (olen > 0 && (orig[olen - 1] == ' ' || orig[olen - 1] == '\t')) --olen;
        orig[olen] = 0;
    } else {
        orig[0] = 0;
    }
    for (attempt = 0; attempt < count; ++attempt) {
        const OEMCFG_CPU_PROFILE *cand = &items[(start + attempt) % count];
        const char *suffix = OemCfgFilterCpuClockSuffix(orig);
        char full[160];
        ULONG fp = 0, k;
        for (k = 0; cand->brand[k] && fp < sizeof(full) - 1; ++k) full[fp++] = cand->brand[k];
        for (k = 0; suffix[k] && fp < sizeof(full) - 1; ++k) full[fp++] = suffix[k];
        full[fp] = 0;
        if (strcmp(full, orig) != 0) return cand;
    }
    return &items[start];
}

static void OemCfgFilterDeriveCpuBrand(const char *seed, const char *version,
                                       const char *manufacturer, char *out, ULONG cap)
{
    const OEMCFG_CPU_PROFILE *prof = OemCfgFilterSelectCpuProfile(seed, version, manufacturer);
    const char *suffix;
    ULONG pos = 0, k;
    if (out == NULL || cap == 0) return;
    out[0] = 0;
    if (prof == NULL) return;
    if (version == NULL || version[0] == 0) return;
    suffix = OemCfgFilterCpuClockSuffix(version);
    for (k = 0; prof->brand[k] && pos + 1 < cap; ++k) out[pos++] = prof->brand[k];
    for (k = 0; suffix[k] && pos + 1 < cap; ++k) out[pos++] = suffix[k];
    out[pos] = 0;
}

static void OemCfgFilterCpuProcessorIdText(const OEMCFG_CPU_PROFILE *prof, char *out, ULONG cap)
{
    static const char hex[] = "0123456789ABCDEF";
    ULONG i;
    if (out == NULL || cap < 17 || prof == NULL) { if (cap) out[0] = 0; return; }
    for (i = 0; i < 8; ++i) out[i] = hex[(prof->feature_edx >> (28 - i * 4)) & 0xF];
    for (i = 0; i < 8; ++i) out[8 + i] = hex[(prof->signature >> (28 - i * 4)) & 0xF];
    out[16] = 0;
}

/* Virtual CPUID leaf provider: identity leaves are derived from the selected
 * profile; non-identity leaves return 0 and leave regs untouched. */
static int OemCfgFilterVirtualCpuid(const OEMCFG_CPU_PROFILE *prof, u32 leaf, u32 subleaf,
                                    u32 regs[4])
{
    u32 a = 0, b = 0, c = 0, d = 0;
    if (prof == NULL || regs == NULL) return 0;
    if (leaf == 0) {
        const char *v = prof->vendor;
        a = 0x16u;
        b = ((u32)(u8)v[0]) | ((u32)(u8)v[1] << 8) | ((u32)(u8)v[2] << 16) | ((u32)(u8)v[3] << 24);
        d = ((u32)(u8)v[4]) | ((u32)(u8)v[5] << 8) | ((u32)(u8)v[6] << 16) | ((u32)(u8)v[7] << 24);
        c = ((u32)(u8)v[8]) | ((u32)(u8)v[9] << 8) | ((u32)(u8)v[10] << 16) | ((u32)(u8)v[11] << 24);
    } else if (leaf == 1) {
        u32 threads = prof->threads ? prof->threads : 1;
        a = prof->signature;
        b = 0x00080000u | ((threads & 0xFFu) << 16) | (1u << 24);
        c = 0x7FFAFBBFu;
        d = prof->feature_edx;
    } else if (leaf == 7) {
        a = 0; b = 0; c = 0; d = 0;
        if (subleaf != 0) return 0;
    } else if (leaf == 0x16u) {
        a = prof->base_mhz;
        b = prof->max_mhz;
        c = 100;
        d = 0;
    } else if (leaf == 0x40000000u) {
        return 0;
    } else if (leaf == 0x80000000u) {
        a = 0x80000008u; b = 0; c = 0; d = 0;
    } else if (leaf == 0x80000001u) {
        a = 0; b = 0; c = 0; d = prof->feature_edx;
    } else if (leaf >= 0x80000002u && leaf <= 0x80000004u) {
        char brand[49];
        ULONG off = (ULONG)(leaf - 0x80000002u) * 16u, k;
        for (k = 0; k < 48; ++k) brand[k] = ' ';
        for (k = 0; prof->brand[k] && k < 48; ++k) brand[k] = prof->brand[k];
        brand[48] = 0;
        a = ((u32)(u8)brand[off + 0]) | ((u32)(u8)brand[off + 1] << 8) |
            ((u32)(u8)brand[off + 2] << 16) | ((u32)(u8)brand[off + 3] << 24);
        b = ((u32)(u8)brand[off + 4]) | ((u32)(u8)brand[off + 5] << 8) |
            ((u32)(u8)brand[off + 6] << 16) | ((u32)(u8)brand[off + 7] << 24);
        c = ((u32)(u8)brand[off + 8]) | ((u32)(u8)brand[off + 9] << 8) |
            ((u32)(u8)brand[off + 10] << 16) | ((u32)(u8)brand[off + 11] << 24);
        d = ((u32)(u8)brand[off + 12]) | ((u32)(u8)brand[off + 13] << 8) |
            ((u32)(u8)brand[off + 14] << 16) | ((u32)(u8)brand[off + 15] << 24);
    } else {
        return 0;
    }
    regs[0] = a; regs[1] = b; regs[2] = c; regs[3] = d;
    return 1;
}

/* ---------------- SharedUserData ProcessorFeatures (EAC HWID) ----------------
 * EAC's HWID_HashProcessorFeatures hashes KUSER_SHARED_DATA at user address
 * 0x7FFE0000 + 0x274 for 0x40 bytes (ProcessorFeatures[64]). The kernel alias
 * is 0xFFFFF78000000000. Preserve the active feature bytes 0..55 exactly and
 * derive the high unused/reserved slots 56..63 as deterministic booleans from
 * seed + original bytes, changing the 0x40-byte hash without changing active
 * x64 PF_* feature semantics. The original 64 bytes are kept in the helper so
 * restore/unload can put them back byte-for-byte (runtime-only, reboot clears).
 */
#define OEMCFG_KUSER_SHARED_DATA_USER_ADDR 0x000000007FFE0000ULL
#define OEMCFG_KUSER_SHARED_DATA_KERNEL_ADDR 0xFFFFF78000000000ULL
#define OEMCFG_KUSER_PROCESSOR_FEATURES_OFFSET 0x274u

static void OemCfgFilterDeriveProcessorFeatures(const char *seed, const u8 *orig,
                                                u8 out[OEMCFG_PROC_FEATURES_LEN])
{
    u8 in[OEMCFG_PROC_FEATURES_LEN];
    u8 h[32];
    ULONG i;
    int same = 1;
    if (orig != NULL) RtlCopyMemory(in, orig, OEMCFG_PROC_FEATURES_LEN);
    else RtlZeroMemory(in, sizeof(in));
    if (out == NULL) return;
    RtlCopyMemory(out, in, OEMCFG_PROC_FEATURES_LEN);
    OemCfgFilterBuildDigest("hwidlab/cpu-features/v1/", NULL, seed ? seed : "",
                            (const char *)in, OEMCFG_PROC_FEATURES_LEN, h);
    for (i = OEMCFG_PROC_FEATURES_KEEP; i < OEMCFG_PROC_FEATURES_LEN; ++i) {
        out[i] = (u8)((h[i - OEMCFG_PROC_FEATURES_KEEP] & 1u) ? 1u : 0u);
    }
    for (i = 0; i < OEMCFG_PROC_FEATURES_LEN; ++i) {
        if (out[i] != in[i]) { same = 0; break; }
    }
    if (same) out[OEMCFG_PROC_FEATURES_LEN - 1] ^= 1u;
}

/* ---------------- SPD virtual cache helpers ---------------- */
#define OEMCFG_SPD_BASE_ADDR 0x50u
#define OEMCFG_SPD_DDR4_TYPE 0x0Cu

typedef struct _OEMCFG_DIMM_INFO {
    USHORT handle;
    USHORT capacity_mb;
    USHORT speed_mts;
    u8 form_factor;
    u8 memory_type;
    USHORT module_mfg_id;
    USHORT module_prod_id;
    USHORT ctrl_mfg_id;
    USHORT ctrl_prod_id;
    char manufacturer[32];
    char serial[32];
    char part[32];
} OEMCFG_DIMM_INFO;

static USHORT OemCfgFilterRd16(const u8 *p)
{
    return (USHORT)((USHORT)p[0] | ((USHORT)p[1] << 8));
}

static void OemCfgFilterWr16(u8 *p, USHORT v) { p[0] = (u8)(v & 0xFF); p[1] = (u8)(v >> 8); }

static USHORT OemCfgFilterSpdCrc16(const u8 *data, ULONG len)
{
    USHORT crc = 0;
    ULONG i;
    int bit;
    if (data == NULL) return 0;
    for (i = 0; i < len; ++i) {
        crc ^= (USHORT)((USHORT)data[i] << 8);
        for (bit = 0; bit < 8; ++bit) {
            if (crc & 0x8000u) crc = (USHORT)((crc << 1) ^ 0x1021u);
            else crc = (USHORT)(crc << 1);
        }
    }
    return crc;
}

static void OemCfgFilterSpdCopyField(char *dst, ULONG width, const char *src)
{
    ULONG i;
    char c;
    for (i = 0; i < width; ++i) dst[i] = ' ';
    if (src == NULL) return;
    for (i = 0; i < width && src[i] != 0; ++i) {
        c = src[i];
        if ((unsigned char)c < 0x20 || (unsigned char)c > 0x7E) c = ' ';
        dst[i] = c;
    }
    while (width > 0 && dst[width - 1] == ' ') --width;
}

static u32 OemCfgFilterSpdSerialFromText(const char *seed, ULONG index, const char *serial, u8 out[32])
{
    char key[256];
    ULONG pos = 0;
    const char *p;
    for (p = "hwidlab/cpu-spd/v1/serial:"; *p && pos < sizeof(key) - 1; ++p) key[pos++] = *p;
    for (p = seed ? seed : ""; *p && pos < sizeof(key) - 1; ++p) key[pos++] = *p;
    if (pos < sizeof(key) - 1) key[pos++] = ':';
    key[pos++] = (char)('0' + (index % 10));
    if (pos < sizeof(key) - 1) key[pos++] = ':';
    for (p = serial ? serial : ""; *p && pos < sizeof(key) - 1; ++p) key[pos++] = *p;
    key[pos] = 0;
    Sha256((const u8 *)key, (ULONG)pos, out);
    return OemCfgFilterRd32(out);
}

static void OemCfgFilterSpdFillTemplate(u8 out[OEMCFG_SPD_LEN])
{
    RtlZeroMemory(out, OEMCFG_SPD_LEN);
    out[0] = 0x23; /* bytes used / total */
    out[1] = 0x11; /* SPD revision 1.1 */
    out[2] = OEMCFG_SPD_DDR4_TYPE;
    out[3] = 0x01; /* UDIMM */
    out[4] = 0x85; /* density/banks */
    out[5] = 0x29; /* addressing */
    out[6] = 0x00;
    out[7] = 0x00;
    out[8] = 0x00;
    out[9] = 0x00;
    out[10] = 0x00;
    out[11] = 0x00;
    out[12] = 0x0A; /* tCKAVGmin */
    out[13] = 0x00;
    out[14] = 0x0C; /* tCKAVGmax */
    out[15] = 0x00;
}

static void OemCfgFilterSpdFinalizeCrc(u8 out[OEMCFG_SPD_LEN])
{
    OemCfgFilterWr16(out + 126, OemCfgFilterSpdCrc16(out, 126));
    OemCfgFilterWr16(out + 254, OemCfgFilterSpdCrc16(out + 128, 126));
}

static void OemCfgFilterSpdFillIdentity(u8 out[OEMCFG_SPD_LEN], const char *seed, ULONG index,
                                        const OEMCFG_DIMM_INFO *dimm)
{
    u8 h[32];
    char key[256];
    ULONG pos = 0, i;
    const char *p;
    USHORT mfg_id = 0, dram_id = 0;
    u32 serial = 0;
    USHORT rev = 0;

    for (p = "hwidlab/cpu-spd/v1/identity:"; *p && pos < sizeof(key) - 1; ++p) key[pos++] = *p;
    for (p = seed ? seed : ""; *p && pos < sizeof(key) - 1; ++p) key[pos++] = *p;
    if (pos < sizeof(key) - 1) key[pos++] = ':';
    key[pos++] = (char)('0' + (index % 10));
    key[pos] = 0;
    Sha256((const u8 *)key, (ULONG)pos, h);

    if (dimm != NULL && dimm->module_mfg_id != 0) mfg_id = dimm->module_mfg_id;
    else mfg_id = (USHORT)(0x8001u | ((USHORT)h[0] << 8) | h[1]);
    if (dimm != NULL && dimm->ctrl_mfg_id != 0) dram_id = dimm->ctrl_mfg_id;
    else dram_id = (USHORT)(0x8001u | ((USHORT)h[2] << 8) | h[3]);
    if (dram_id == mfg_id) dram_id ^= 0x0101u;

    if (dimm != NULL && dimm->serial[0] != 0) {
        serial = OemCfgFilterSpdSerialFromText(seed, index, dimm->serial, h);
    } else {
        serial = OemCfgFilterRd32(h + 4);
    }
    if (serial == 0) serial = 0xA5C30001u ^ (u32)index;
    rev = (USHORT)(h[8] | ((USHORT)h[9] << 8));
    if (rev == 0) rev = 0x0101u;

    OemCfgFilterWr16(out + 320, mfg_id);
    out[322] = (u8)(h[10] % 8); /* manufacturing location */
    out[323] = (u8)(24 + (h[11] % 4)); /* year since 2000 */
    out[324] = (u8)(1 + (h[12] % 52)); /* week */
    OemCfgFilterWr32(out + 325, serial);
    if (dimm != NULL && dimm->part[0] != 0) {
        OemCfgFilterSpdCopyField((char *)out + 329, 20, dimm->part);
    } else {
        char token[24];
        for (i = 0; i < 20; ++i) {
            if (i < 8) token[i] = kCrockford[h[(13 + i) % 32] & 31];
            else token[i] = (char)('0' + (h[(13 + i) % 32] % 10));
        }
        token[20] = 0;
        OemCfgFilterSpdCopyField((char *)out + 329, 20, token);
    }
    OemCfgFilterWr16(out + 349, rev);
    OemCfgFilterWr16(out + 351, dram_id);
    out[353] = (u8)(h[14] & 0x0F);
    out[354] = (u8)(dimm != NULL ? (dimm->capacity_mb & 0xFF) : 0);
    out[355] = (u8)(dimm != NULL ? ((dimm->speed_mts >> 8) & 0xFF) : 0);
    out[356] = (u8)(dimm != NULL ? (dimm->speed_mts & 0xFF) : 0);
}

static void OemCfgFilterSpdBuildVirtual(const char *seed, ULONG index,
                                        const OEMCFG_DIMM_INFO *dimm, u8 out[OEMCFG_SPD_LEN])
{
    OemCfgFilterSpdFillTemplate(out);
    OemCfgFilterSpdFillIdentity(out, seed, index, dimm);
    OemCfgFilterSpdFinalizeCrc(out);
}

static void OemCfgFilterSpdDerivePattern(const char *seed, const char *domain,
                                         const char *orig, char *out)
{
    u8 digest[32], tmp[32];
    ULONG i, idx = 0;
    OemCfgFilterBuildDigest("hwidlab/cpu-spd/v1/", domain, seed ? seed : "", orig,
                            OemCfgFilterStrLen(orig, OEMCFG_HASH_MAX), digest);
    for (i = 0; orig[i] != 0; ++i) {
        char c = orig[i];
        if (idx >= 32) {
            RtlCopyMemory(tmp, digest, 32);
            Sha256(tmp, 32, digest);
            idx = 0;
        }
        if (c >= '0' && c <= '9') out[i] = (char)('0' + (digest[idx++] % 10));
        else if (c >= 'A' && c <= 'Z') out[i] = (char)('A' + (digest[idx++] % 26));
        else if (c >= 'a' && c <= 'z') out[i] = (char)('a' + (digest[idx++] % 26));
        else out[i] = c;
    }
    out[i] = 0;
}

/* Patch an existing SPD snapshot in place: format-preserving identity fields
 * + recomputed CRCs; all non-identity (timing/topology) bytes are preserved. */
static int OemCfgFilterSpdPatchExisting(const char *seed, ULONG index, u8 *spd, ULONG len)
{
    char part[21], derived[21], origser[9];
    u8 h[32];
    char key[256];
    ULONG pos = 0, i;
    const char *p;
    u32 serial;
    USHORT mfg, dram, rev;
    if (spd == NULL || len < OEMCFG_SPD_LEN) return 0;
    for (i = 0; i < 20; ++i) {
        char c = (char)spd[329 + i];
        if (c == 0) c = ' ';
        part[i] = c;
    }
    part[20] = 0;
    while (i > 0 && part[i - 1] == ' ') --i;
    part[i] = 0;
    OemCfgFilterSpdDerivePattern(seed, "part", part, derived);
    for (i = 0; i < 20; ++i) spd[329 + i] = (derived[i] != 0 && (unsigned char)derived[i] >= 0x20) ? (u8)derived[i] : (u8)' ';
    for (i = 0; i < 8; ++i) origser[i] = (char)('0' + ((spd[325 + (i / 2)] >> ((i & 1) * 4)) & 0xF));
    origser[8] = 0;
    serial = OemCfgFilterSpdSerialFromText(seed, index, origser, h);
    if (serial == OemCfgFilterRd32(spd + 325)) serial ^= 0x00000001u;
    OemCfgFilterWr32(spd + 325, serial);
    pos = 0;
    for (p = "hwidlab/cpu-spd/v1/patch:"; *p && pos < sizeof(key) - 1; ++p) key[pos++] = *p;
    for (p = seed ? seed : ""; *p && pos < sizeof(key) - 1; ++p) key[pos++] = *p;
    key[pos++] = ':'; key[pos++] = (char)('0' + (index % 10));
    key[pos] = 0;
    Sha256((const u8 *)key, (ULONG)pos, h);
    mfg = (USHORT)(0x8001u | ((USHORT)h[0] << 8) | h[1]);
    dram = (USHORT)(0x8002u | ((USHORT)h[2] << 8) | h[3]);
    rev = (USHORT)(h[4] | ((USHORT)h[5] << 8));
    if (rev == 0) rev = 0x0101u;
    OemCfgFilterWr16(spd + 320, mfg);
    OemCfgFilterWr16(spd + 351, dram);
    OemCfgFilterWr16(spd + 349, rev);
    spd[353] = (u8)(h[6] & 0x0F);
    OemCfgFilterSpdFinalizeCrc(spd);
    return 1;
}

/* Serve an SMBus-style SPD read from a virtualized 512-byte image. Address
 * must be one of the SPD EEPROM 7-bit addresses 0x50..0x57; read must stay
 * inside the image. Returns 1 and copies outLen bytes on success. */
static int OemCfgFilterSpdSMBusRead(const u8 *image, ULONG imageLen, ULONG addr7,
                                    ULONG offset, u8 *out, ULONG outLen)
{
    if (image == NULL || out == NULL || outLen == 0) return 0;
    if (addr7 < OEMCFG_SPD_BASE_ADDR || addr7 > 0x57u) return 0;
    if (imageLen < OEMCFG_SPD_LEN || offset >= imageLen) return 0;
    if (outLen > imageLen - offset) return 0;
    RtlCopyMemory(out, image + offset, outLen);
    return 1;
}

/* Parse RawSMBIOSData (8-byte header + table) and extract populated Type 17
 * DIMM identity records (used to build the virtual SPD cache from the already
 * patched SMBiosData registry value). Returns populated-slot count. */
static ULONG OemCfgFilterSmbiosStr(const u8 *tab, ULONG tlen, ULONG strStart, u32 idx,
                                   char *out, ULONG cap)
{
    ULONG p = strStart, cur = 1;
    if (out == NULL || cap == 0) return 0;
    out[0] = 0;
    if (idx == 0) return 0;
    while (p < tlen) {
        ULONG st;
        if (tab[p] == 0) return 0;
        st = p;
        while (p < tlen && tab[p] != 0) ++p;
        if (cur == idx) {
            ULONG n = p - st, k;
            if (n > cap - 1) n = cap - 1;
            for (k = 0; k < n; ++k) {
                char c = (char)tab[st + k];
                out[k] = ((unsigned char)c >= 0x20 && (unsigned char)c <= 0x7E) ? c : ' ';
            }
            out[n] = 0;
            return n;
        }
        ++cur;
        if (p < tlen) ++p;
    }
    return 0;
}

static ULONG OemCfgFilterParseSmbiosType17(const u8 *blob, ULONG blobLen,
                                           OEMCFG_DIMM_INFO *out, ULONG maxOut)
{
    ULONG tlen, p = 0, count = 0;
    if (blob == NULL || blobLen < 12 || out == NULL || maxOut == 0) return 0;
    tlen = OemCfgFilterRd32(blob + 4);
    if (tlen < 4 || tlen > blobLen - 8) return 0;
    {
        const u8 *tab = blob + 8;
        while (p + 4 <= tlen) {
            u8 type = tab[p];
            u8 slen = tab[p + 1];
            ULONG q, qe, strStart;
            if (slen < 4 || p + slen > tlen) break;
            q = p + slen;
            qe = q;
            while (qe + 1 < tlen && !(tab[qe] == 0 && tab[qe + 1] == 0)) ++qe;
            if (qe + 1 >= tlen) break;
            strStart = q;
            if (type == 17 && slen >= 0x1B && count < maxOut) {
                const u8 *f = tab + p;
                USHORT size = OemCfgFilterRd16(f + 0x0C);
                u32 extSize = (slen >= 0x20) ? OemCfgFilterRd32(f + 0x1C) : 0;
                USHORT cap = (size != 0xFFFFu) ? (USHORT)(size & 0x7FFFu) : 0;
                if (cap == 0 && extSize != 0) cap = (USHORT)(extSize > 0xFFFFu ? 0xFFFFu : extSize);
                if (cap != 0) {
                    OEMCFG_DIMM_INFO *d = &out[count];
                    RtlZeroMemory(d, sizeof(*d));
                    d->handle = OemCfgFilterRd16(f + 2);
                    d->capacity_mb = cap;
                    d->form_factor = f[0x0E];
                    d->memory_type = f[0x12];
                    d->speed_mts = OemCfgFilterRd16(f + 0x15);
                    OemCfgFilterSmbiosStr(tab, tlen, strStart, f[0x17], d->manufacturer, sizeof(d->manufacturer));
                    OemCfgFilterSmbiosStr(tab, tlen, strStart, f[0x18], d->serial, sizeof(d->serial));
                    OemCfgFilterSmbiosStr(tab, tlen, strStart, f[0x1A], d->part, sizeof(d->part));
                    if (slen >= 0x2E) d->module_mfg_id = OemCfgFilterRd16(f + 0x2C);
                    if (slen >= 0x30) d->module_prod_id = OemCfgFilterRd16(f + 0x2E);
                    if (slen >= 0x32) d->ctrl_mfg_id = OemCfgFilterRd16(f + 0x30);
                    if (slen >= 0x34) d->ctrl_prod_id = OemCfgFilterRd16(f + 0x32);
                    count++;
                }
            }
            p = qe + 2;
            if (type == 127) break;
        }
    }
    return count;
}

#ifndef OEMCFG_HOST_TEST
static POEMCFG_PATCH_CTX OemCfgFilterPrepareBuffered(OEMCFG_PATCH_KIND kind, PVOID data, ULONG len,
                                                   PUCHAR cdb, UCHAR cdbLen)
{
    POEMCFG_PATCH_CTX ctx;

    if (data == NULL || len == 0 || len > OEMCFG_PATCH_MAX) return NULL;
    ctx = (POEMCFG_PATCH_CTX)ExAllocatePool2(POOL_FLAG_NON_PAGED, sizeof(*ctx), OemCfgFilterPoolTag());
    if (ctx == NULL) return NULL;
    RtlZeroMemory(ctx, sizeof(*ctx));
    ctx->Kind = kind;
    ctx->SystemAddress = data;
    ctx->Length = len;
    if (cdb != NULL && cdbLen > 0) {
        ctx->CdbLength = (cdbLen > 16) ? 16 : cdbLen;
        RtlCopyMemory(ctx->Cdb, cdb, ctx->CdbLength);
    }
    return ctx;
}

static POEMCFG_PATCH_CTX OemCfgFilterPrepareDirect(OEMCFG_PATCH_KIND kind, PVOID *fieldPtr, PVOID userBuf,
                                                 ULONG len, PUCHAR cdb, UCHAR cdbLen)
{
    PMDL mdl;
    PVOID sysAddr;
    POEMCFG_PATCH_CTX ctx;

    if (userBuf == NULL || len == 0 || len > OEMCFG_PATCH_MAX) return NULL;
    if ((ULONG_PTR)userBuf >= (ULONG_PTR)MmUserProbeAddress) return NULL;
    mdl = IoAllocateMdl(userBuf, len, FALSE, FALSE, NULL);
    if (mdl == NULL) return NULL;
    __try {
        MmProbeAndLockPages(mdl, UserMode, IoWriteAccess);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        IoFreeMdl(mdl);
        return NULL;
    }
    sysAddr = MmGetSystemAddressForMdlSafe(mdl, LowPagePriority | MdlMappingNoExecute);
    if (sysAddr == NULL) {
        MmUnlockPages(mdl);
        IoFreeMdl(mdl);
        return NULL;
    }
    ctx = (POEMCFG_PATCH_CTX)ExAllocatePool2(POOL_FLAG_NON_PAGED, sizeof(*ctx), OemCfgFilterPoolTag());
    if (ctx == NULL) {
        MmUnlockPages(mdl);
        IoFreeMdl(mdl);
        return NULL;
    }
    RtlZeroMemory(ctx, sizeof(*ctx));
    ctx->Kind = kind;
    ctx->Mdl = mdl;
    ctx->SystemAddress = sysAddr;
    ctx->Length = len;
    UNREFERENCED_PARAMETER(fieldPtr);
    if (cdb != NULL && cdbLen > 0) {
        ctx->CdbLength = (cdbLen > 16) ? 16 : cdbLen;
        RtlCopyMemory(ctx->Cdb, cdb, ctx->CdbLength);
    }
    return ctx;
}

static NTSTATUS OemCfgFilterPatchComplete(PDEVICE_OBJECT DeviceObject, PIRP Irp, PVOID Context)
{
    InterlockedIncrement((LONG*)&g_Stats.patch_completed);
    UNREFERENCED_PARAMETER(DeviceObject);
    UNREFERENCED_PARAMETER(Irp);

    if (Context != NULL) {
        ULONG_PTR c = (ULONG_PTR)Context;
        if (c <= OEMCFG_PATCH_LAST_BUFFERED) {
            PVOID sys = Irp->AssociatedIrp.SystemBuffer;
            ULONG len = (ULONG)Irp->IoStatus.Information;
            if (c == OEMCFG_PATCH_PROTOCOL_CMD) {
                /* METHOD_BUFFERED SystemBuffer is max(input, output) bytes;
                 * use that exact bound rather than a driver-reported count. */
                PIO_STACK_LOCATION sp = IoGetCurrentIrpStackLocation(Irp);
                ULONG cap = sp->Parameters.DeviceIoControl.InputBufferLength;
                if (sp->Parameters.DeviceIoControl.OutputBufferLength > cap) {
                    cap = sp->Parameters.DeviceIoControl.OutputBufferLength;
                }
                if (cap > 0x100000) cap = 0x100000;
                len = cap;
            }
            if (len > 0x100000) len = 0x100000;
            if (sys != NULL && NT_SUCCESS(Irp->IoStatus.Status)) {
                if (c == OEMCFG_PATCH_DEVICE_PROP) {
                    OemCfgFilterPatchDescriptor(sys, len);
                } else if (c == OEMCFG_PATCH_UNIQUE_ID) {
                    OemCfgFilterPatchUniqueId(sys, len);
                } else if (c == OEMCFG_PATCH_PROTOCOL_SPEC) {
                    OemCfgFilterPatchProtocolSpecific(sys, len);
                } else if (c == OEMCFG_PATCH_DEVICE_ID) {
                    /* STORAGE_DEVICE_ID_DESCRIPTOR: identifiers start at +12 */
                    OemCfgFilterPatchDeviceIdDescriptor(sys, len);
                } else if (c == OEMCFG_PATCH_FW_INFO) {
                    OemCfgFilterPatchFirmwareInfo(sys, len);
                } else if (c == OEMCFG_PATCH_SMART_IDENTIFY) {
                    /* SENDCMDOUTPARAMS: cBufferSize (4) + DRIVERSTATUS (12,
                     * bDriverError at +4) + bBuffer[512] at +16. */
                    if (len >= 16 + 512 && ((u8 *)sys)[4] == 0) {
                        OemCfgFilterPatchAtaIdentify((u8 *)sys + 16, 512);
                    }
                } else if (c == OEMCFG_PATCH_DISK_LAYOUT) {
                    OemCfgFilterPatchDiskLayout(sys, len);
                } else if (c == OEMCFG_PATCH_PART_INFO) {
                    OemCfgFilterPatchPartitionInfo(sys, len);
                } else if (c == OEMCFG_PATCH_SPACEPORT_INFO ||
                           c == OEMCFG_PATCH_SPACEPORT_DRIVES) {
                    if (OemCfgFilterPatchSpaceport(sys, len) > 0) {
                        InterlockedIncrement((LONG*)&g_Stats.spaceport_patched);
                    }
                } else if (c == OEMCFG_PATCH_ADAPTER_SERIAL) {
                    OemCfgFilterPatchAdapterSerial(sys, len);
                } else if (c == OEMCFG_PATCH_FRU_ID) {
                    OemCfgFilterPatchFruId(sys, len);
                } else if (c == OEMCFG_PATCH_PROTOCOL_CMD) {
                    if (OemCfgFilterPatchProtocolCommand(sys, len)) {
                        InterlockedIncrement((LONG*)&g_Stats.protocol_cmd_patched);
                    }
                }
            }
        } else {
            POEMCFG_PATCH_CTX ctx = (POEMCFG_PATCH_CTX)Context;
            if (NT_SUCCESS(Irp->IoStatus.Status)) {
                if (ctx->Kind == PatchScsiBuffered || ctx->Kind == PatchScsiDirect) {
                    ULONG mask = OemCfgFilterPatchScsiCommand(ctx->SystemAddress, ctx->Length,
                                                              ctx->Cdb, ctx->CdbLength);
                    if (mask & OEMCFG_SCSI_PATCH_ATA) {
                        InterlockedIncrement((LONG*)&g_Stats.scsi_ata_patched);
                    }
                    if (mask & OEMCFG_SCSI_PATCH_VPD89) {
                        InterlockedIncrement((LONG*)&g_Stats.vpd89_patched);
                    }
                } else if (ctx->Kind == PatchAtaBuffered || ctx->Kind == PatchAtaDirect) {
                    OemCfgFilterPatchAtaIdentify(ctx->SystemAddress, ctx->Length);
                }
            }
            if (ctx->Mdl != NULL) {
                MmUnlockPages(ctx->Mdl);
                IoFreeMdl(ctx->Mdl);
            }
            ExFreePoolWithTag(ctx, OemCfgFilterPoolTag());
        }
    }
    if (Irp->PendingReturned) {
        IoMarkIrpPending(Irp);
    }
    return STATUS_SUCCESS;
}

typedef struct _OEMCFG_PCI_READ_CTX {
    PVOID Buffer;
    ULONG Length;
    ULONG Offset;
    ULONG MapIndex;
} OEMCFG_PCI_READ_CTX, *POEMCFG_PCI_READ_CTX;

static NTSTATUS OemCfgFilterGpuIoctlComplete(PDEVICE_OBJECT DeviceObject, PIRP Irp, PVOID Context)
{
    PIO_STACK_LOCATION sp;
    ULONG outLen;
    UNREFERENCED_PARAMETER(DeviceObject);
    if (Irp->PendingReturned) IoMarkIrpPending(Irp);
    if (!NT_SUCCESS(Irp->IoStatus.Status) || Irp->AssociatedIrp.SystemBuffer == NULL ||
        Irp->MdlAddress != NULL) {
        return STATUS_SUCCESS;
    }
    sp = IoGetCurrentIrpStackLocation(Irp);
    outLen = (ULONG)Irp->IoStatus.Information;
    if (outLen == 0 && sp != NULL) outLen = sp->Parameters.DeviceIoControl.OutputBufferLength;
    if (outLen == 0 && sp != NULL) outLen = sp->Parameters.DeviceIoControl.InputBufferLength;
    if (outLen == 0) return STATUS_SUCCESS;
    if (outLen > 0x10000) outLen = 0x10000;
    if ((ULONG_PTR)Context == 2) {
        if (OemCfgFilterPatchMonitorEdidBuffer((u8 *)Irp->AssociatedIrp.SystemBuffer, outLen) > 0) {
            InterlockedIncrement((LONG *)&g_Stats.monitor_edid_patched);
        }
        if (OemCfgFilterPatchGpuLiveBuffer((u8 *)Irp->AssociatedIrp.SystemBuffer, outLen) > 0) {
            InterlockedIncrement((LONG *)&g_Stats.monitor_ioctl_patched);
        }
    } else if (OemCfgFilterPatchGpuLiveBuffer((u8 *)Irp->AssociatedIrp.SystemBuffer, outLen) > 0) {
        InterlockedIncrement((LONG *)&g_Stats.gpu_live_patched);
    }
    return STATUS_SUCCESS;
}

typedef struct _OEMCFG_WMI_CTX {
    PVOID Buffer;
    ULONG Size;
} OEMCFG_WMI_CTX, *POEMCFG_WMI_CTX;

static NTSTATUS OemCfgFilterWmiComplete(PDEVICE_OBJECT DeviceObject, PIRP Irp, PVOID Context)
{
    POEMCFG_WMI_CTX ctx = (POEMCFG_WMI_CTX)Context;
    UNREFERENCED_PARAMETER(DeviceObject);
    if (Irp->PendingReturned) IoMarkIrpPending(Irp);
    if (ctx != NULL) {
        if (NT_SUCCESS(Irp->IoStatus.Status) && ctx->Buffer != NULL && ctx->Size > 0) {
            if (OemCfgFilterPatchMonitorEdidBuffer((u8 *)ctx->Buffer, ctx->Size) > 0) {
                InterlockedIncrement((LONG *)&g_Stats.monitor_edid_patched);
            }
            if (OemCfgFilterPatchGpuLiveBuffer((u8 *)ctx->Buffer, ctx->Size) > 0) {
                InterlockedIncrement((LONG *)&g_Stats.monitor_ioctl_patched);
            }
        }
        ExFreePoolWithTag(ctx, OemCfgFilterPoolTag());
    }
    return STATUS_SUCCESS;
}

static NTSTATUS OemCfgFilterPnpIdComplete(PDEVICE_OBJECT DeviceObject, PIRP Irp, PVOID Context)
{
    PDEVICE_EXTENSION devExt = (PDEVICE_EXTENSION)Context;
    PIO_STACK_LOCATION sp;
    UNREFERENCED_PARAMETER(DeviceObject);
    if (Irp->PendingReturned) IoMarkIrpPending(Irp);
    if (!NT_SUCCESS(Irp->IoStatus.Status) || devExt == NULL || Irp->IoStatus.Information == 0) {
        return STATUS_SUCCESS;
    }
    sp = IoGetCurrentIrpStackLocation(Irp);
    if (sp == NULL || sp->MinorFunction != IRP_MN_QUERY_ID) return STATUS_SUCCESS;
    if (sp->Parameters.QueryId.IdType != BusQueryDeviceID) return STATUS_SUCCESS;
    {
        WCHAR *ws = (WCHAR *)(ULONG_PTR)Irp->IoStatus.Information;
        ULONG chars = 0;
        while (chars < 512 && ws[chars] != 0) chars++;
        if (chars > 0 && chars < 512) {
            if (OemCfgFilterPatchGpuLiveBuffer((u8 *)ws, (chars + 1) * 2) > 0) {
                if (devExt->Role == OEMCFG_ROLE_MONITOR) {
                    InterlockedIncrement((LONG *)&g_Stats.monitor_pnp_ids_patched);
                } else if (devExt->Role == OEMCFG_ROLE_PCI_GPU) {
                    InterlockedIncrement((LONG *)&g_Stats.gpu_pnp_ids_patched);
                }
            }
        }
    }
    return STATUS_SUCCESS;
}

static NTSTATUS OemCfgFilterPciReadComplete(PDEVICE_OBJECT DeviceObject, PIRP Irp, PVOID Context)
{
    POEMCFG_PCI_READ_CTX ctx = (POEMCFG_PCI_READ_CTX)Context;
    UNREFERENCED_PARAMETER(DeviceObject);
    if (Irp->PendingReturned) IoMarkIrpPending(Irp);
    if (ctx != NULL) {
        if (NT_SUCCESS(Irp->IoStatus.Status) && ctx->Buffer != NULL && ctx->Length > 0) {
            if (OemCfgFilterPatchPciConfigRead(ctx->MapIndex, (u8 *)ctx->Buffer,
                                               ctx->Length, ctx->Offset)) {
                InterlockedIncrement((LONG *)&g_Stats.pci_config_patched);
            }
        }
        ExFreePoolWithTag(ctx, OemCfgFilterPoolTag());
    }
    return STATUS_SUCCESS;
}

static NTSTATUS OemCfgFilterReadComplete(PDEVICE_OBJECT DeviceObject, PIRP Irp, PVOID Context)
{
    if (Irp->PendingReturned) IoMarkIrpPending(Irp);
    if (!NT_SUCCESS(Irp->IoStatus.Status) || Irp->IoStatus.Information == 0) {
        return STATUS_SUCCESS;
    }
    {
        u64 absOff = (u64)(ULONG_PTR)Context;
        ULONG infoLen = (Irp->IoStatus.Information > 0x100000)
                            ? 0x100000u
                            : (ULONG)Irp->IoStatus.Information;
        if (infoLen == 0) return STATUS_SUCCESS;
        if (Irp->MdlAddress != NULL) {
            PMDL cur;
            ULONG total = 0, segCount = 0;
            for (cur = Irp->MdlAddress; cur != NULL; cur = cur->Next) {
                if (segCount >= 64) {
                    OEMCFG_STAT_INC(raw_reads_skipped);
                    return STATUS_SUCCESS;
                }
                if (cur->ByteCount > 0x40000u || total > 0x40000u - cur->ByteCount) {
                    OEMCFG_STAT_INC(raw_reads_skipped);
                    return STATUS_SUCCESS;
                }
                total += cur->ByteCount;
                segCount++;
            }
            if (total == 0 || segCount == 0) return STATUS_SUCCESS;
            {
                ULONG len = (infoLen < total) ? infoLen : total;
                if (len == 0) return STATUS_SUCCESS;
                if (Irp->MdlAddress->Next == NULL) {
                    u8 *buf = (u8 *)MmGetSystemAddressForMdlSafe(Irp->MdlAddress,
                                                                 NormalPagePriority);
                    if (buf != NULL) {
                        KIRQL irql = OemCfgFilterRawLock();
                        ULONG changed = OemCfgFilterPatchRawDiskReadKeyed(
                            DeviceObject, buf, len, absOff);
                        OemCfgFilterRawUnlock(irql);
                        if (changed > 0) OEMCFG_STAT_INC(raw_reads_patched);
                    } else {
                        OEMCFG_STAT_INC(raw_reads_skipped);
                    }
                } else {
                    OEMCFG_RAW_SEG segs[64];
                    ULONG count = 0, remaining = len;
                    u8 *scratch;
                    PMDL m;
                    ULONG changed;
                    for (m = Irp->MdlAddress; m != NULL && remaining > 0 && count < 64;
                         m = m->Next) {
                        ULONG segLen = m->ByteCount;
                        u8 *addr;
                        if (segLen == 0) continue;
                        if (segLen > remaining) segLen = remaining;
                        addr = (u8 *)MmGetSystemAddressForMdlSafe(m, NormalPagePriority);
                        if (addr == NULL) {
                            OEMCFG_STAT_INC(raw_reads_skipped);
                            return STATUS_SUCCESS;
                        }
                        segs[count].Data = addr;
                        segs[count].Len = segLen;
                        count++;
                        remaining -= segLen;
                    }
                    if (count == 0) return STATUS_SUCCESS;
                    scratch = (u8 *)ExAllocatePool2(POOL_FLAG_NON_PAGED, len, 'rawH');
                    if (scratch == NULL) {
                        OEMCFG_STAT_INC(raw_reads_skipped);
                        return STATUS_SUCCESS;
                    }
                    OEMCFG_STAT_INC(raw_reads_chained);
                    changed = OemCfgFilterPatchRawDiskReadSegmentsKeyed(
                        DeviceObject, segs, count, absOff, scratch, len);
                    ExFreePoolWithTag(scratch, 'rawH');
                    if (changed > 0) OEMCFG_STAT_INC(raw_reads_patched);
                }
            }
        } else if (Irp->AssociatedIrp.SystemBuffer != NULL &&
                   (DeviceObject->Flags & DO_BUFFERED_IO) != 0) {
            KIRQL irql = OemCfgFilterRawLock();
            ULONG changed;
            OEMCFG_STAT_INC(raw_reads_buffered);
            changed = OemCfgFilterPatchRawDiskReadKeyed(DeviceObject,
                                                        Irp->AssociatedIrp.SystemBuffer,
                                                        infoLen, absOff);
            OemCfgFilterRawUnlock(irql);
            if (changed > 0) OEMCFG_STAT_INC(raw_reads_patched);
        }
    }
    return STATUS_SUCCESS;
}

static NTSTATUS OemCfgFilterDispatchRead(PDEVICE_OBJECT DeviceObject, PIRP Irp)
{
    PDEVICE_EXTENSION devExt;
    PIO_STACK_LOCATION irpSp;
    LARGE_INTEGER off;
    ULONG len;
    int canPatch;

    if (DeviceObject == g_ControlDevice) {
        Irp->IoStatus.Status = STATUS_SUCCESS;
        Irp->IoStatus.Information = 0;
        IoCompleteRequest(Irp, IO_NO_INCREMENT);
        return STATUS_SUCCESS;
    }
    devExt = (PDEVICE_EXTENSION)DeviceObject->DeviceExtension;
    if (devExt == NULL || devExt->LowerDeviceObject == NULL) {
        Irp->IoStatus.Status = STATUS_INVALID_DEVICE_REQUEST;
        Irp->IoStatus.Information = 0;
        IoCompleteRequest(Irp, IO_NO_INCREMENT);
        return STATUS_INVALID_DEVICE_REQUEST;
    }
    if (devExt->Role != OEMCFG_ROLE_DISK) {
        IoSkipCurrentIrpStackLocation(Irp);
        return IoCallDriver(devExt->LowerDeviceObject, Irp);
    }
    irpSp = IoGetCurrentIrpStackLocation(Irp);
    off = irpSp->Parameters.Read.ByteOffset;
    len = irpSp->Parameters.Read.Length;
    /* Intercept non-paging reads at all disk offsets (backup GPT lives at disk
     * end): direct I/O with single or chained MDLs, and buffered reads when
     * the target stack uses DO_BUFFERED_IO. Paging I/O is left untouched so
     * the file-system cache/page path never sees inconsistent sectors. */
    canPatch = (len > 0 && off.QuadPart >= 0 &&
                (Irp->Flags & (IRP_PAGING_IO | IRP_SYNCHRONOUS_PAGING_IO)) == 0);
    if (canPatch &&
        ((Irp->MdlAddress != NULL && Irp->MdlAddress->ByteCount > 0) ||
         (Irp->MdlAddress == NULL && Irp->AssociatedIrp.SystemBuffer != NULL &&
          (DeviceObject->Flags & DO_BUFFERED_IO) != 0))) {
        IoCopyCurrentIrpStackLocationToNext(Irp);
        IoSetCompletionRoutine(Irp, OemCfgFilterReadComplete,
                               (PVOID)(ULONG_PTR)off.QuadPart, TRUE, TRUE, TRUE);
        return IoCallDriver(devExt->LowerDeviceObject, Irp);
    }
    IoSkipCurrentIrpStackLocation(Irp);
    return IoCallDriver(devExt->LowerDeviceObject, Irp);
}

static NTSTATUS OemCfgFilterDispatchControl(PDEVICE_OBJECT DeviceObject, PIRP Irp)
{
    PDEVICE_EXTENSION devExt;
    PIO_STACK_LOCATION irpSp;
    ULONG code;
    ULONG inLen;
    ULONG outLen;

    if (DeviceObject == g_ControlDevice) {
        irpSp = IoGetCurrentIrpStackLocation(Irp);
        code = irpSp->Parameters.DeviceIoControl.IoControlCode;
        if (code == OEMCFG_IOCTL_STATS) {
            OEMCFG_STATS snap = g_Stats;
            OEMCFG_RUNTIME_STATS rt;
            ULONG need = (ULONG)sizeof(snap);
            ULONG outCap = irpSp->Parameters.DeviceIoControl.OutputBufferLength;
            snap.attached_count = (ULONG)g_AttachedCount;
            OemCfgRuntimeGetStats(&rt);
            snap.runtime_magic = rt.magic;
            snap.runtime_version = rt.version;
            snap.runtime_arch_supported = rt.arch_supported;
            snap.runtime_selftest_ok = rt.selftest_ok;
            snap.runtime_selftest_hook_ok = rt.selftest_hook_ok;
            snap.runtime_selftest_patch_ok = rt.selftest_patch_ok;
            snap.runtime_resolver_ok = rt.resolver_ok;
            snap.runtime_hooks_installed = rt.hooks_installed;
            snap.runtime_hooks_removed = rt.hooks_removed;
            snap.runtime_hooks_active = rt.hooks_active;
            snap.runtime_patches_applied = rt.patches_applied;
            snap.runtime_patches_restored = rt.patches_restored;
            snap.runtime_patches_active = rt.patches_active;
            snap.runtime_guard_rejects = rt.guard_rejects;
            snap.runtime_restore_all_ok = rt.restore_all_ok;
            snap.runtime_last_status = rt.last_status;
            snap.net_live_active = g_NetState.Active;
            snap.net_plan_entries = g_NetState.PlanEntries;
            snap.net_plan_flags = g_NetState.PlanFlags;
            snap.net_sites = g_NetState.SiteCount;
            snap.net_mac_sites = g_NetState.MacSites;
            snap.net_bt_sites = g_NetState.BluetoothSites;
            snap.net_guid_sites = g_NetState.GuidSites;
            snap.net_pnp_sites = g_NetState.PnpSites;
            snap.net_restore_writes = g_NetState.RestoreWrites;
            snap.net_failed = g_NetState.Failed;
            snap.net_scan_blocks = g_NetState.ScanBlocks;
            if (need > outCap) need = outCap;
            if (Irp->AssociatedIrp.SystemBuffer != NULL && need >= sizeof(ULONG)) {
                RtlCopyMemory(Irp->AssociatedIrp.SystemBuffer, &snap, need);
                Irp->IoStatus.Information = need;
            }
            Irp->IoStatus.Status = STATUS_SUCCESS;
            IoCompleteRequest(Irp, IO_NO_INCREMENT);
            return STATUS_SUCCESS;
        }
        if (code == OEMCFG_IOCTL_RUNTIME_RESTORE) {
            OEMCFG_RUNTIME_STATS rt;
            ULONG outCap = irpSp->Parameters.DeviceIoControl.OutputBufferLength;
            int rc = OemCfgRuntimeRestoreAll();
            OemCfgRuntimeGetStats(&rt);
            Irp->IoStatus.Information = 0;
            if (Irp->AssociatedIrp.SystemBuffer != NULL && outCap >= sizeof(ULONG)) {
                *(ULONG *)Irp->AssociatedIrp.SystemBuffer = rt.restore_all_ok;
                Irp->IoStatus.Information = (ULONG)sizeof(ULONG);
            }
            Irp->IoStatus.Status = (rc == OEMCFG_RUNTIME_OK) ? STATUS_SUCCESS : STATUS_UNSUCCESSFUL;
            IoCompleteRequest(Irp, IO_NO_INCREMENT);
            return Irp->IoStatus.Status;
        }
        if (code == OEMCFG_IOCTL_CPUID_QUERY &&
            irpSp->Parameters.DeviceIoControl.InputBufferLength >= sizeof(OEMCFG_CPUID_QUERY) &&
            irpSp->Parameters.DeviceIoControl.OutputBufferLength >= sizeof(OEMCFG_CPUID_QUERY) &&
            Irp->AssociatedIrp.SystemBuffer != NULL) {
            POEMCFG_CPUID_QUERY q = (POEMCFG_CPUID_QUERY)Irp->AssociatedIrp.SystemBuffer;
            u32 r[4] = { 0, 0, 0, 0 };
            InterlockedIncrement((LONG*)&g_Stats.cpuid_requests);
            if (g_CpuProfileValid &&
                OemCfgFilterVirtualCpuid(&g_CpuProfile, q->leaf, q->subleaf, r)) {
                q->regs[0] = r[0]; q->regs[1] = r[1]; q->regs[2] = r[2]; q->regs[3] = r[3];
                InterlockedIncrement((LONG*)&g_Stats.cpuid_patched);
                Irp->IoStatus.Information = sizeof(*q);
                Irp->IoStatus.Status = STATUS_SUCCESS;
            } else {
                Irp->IoStatus.Information = 0;
                Irp->IoStatus.Status = STATUS_NOT_SUPPORTED;
            }
            IoCompleteRequest(Irp, IO_NO_INCREMENT);
            return Irp->IoStatus.Status;
        }
        if (code == OEMCFG_IOCTL_SPD_READ &&
            irpSp->Parameters.DeviceIoControl.InputBufferLength >= 12 &&
            irpSp->Parameters.DeviceIoControl.OutputBufferLength >= 12 &&
            Irp->AssociatedIrp.SystemBuffer != NULL) {
            POEMCFG_SPD_READ_REQ q = (POEMCFG_SPD_READ_REQ)Irp->AssociatedIrp.SystemBuffer;
            ULONG outCap = irpSp->Parameters.DeviceIoControl.OutputBufferLength;
            ULONG addr = q->address, off = q->offset, reqLen = q->length;
            ULONG slot = (addr >= OEMCFG_SPD_BASE_ADDR) ? (addr - OEMCFG_SPD_BASE_ADDR) : 0xFFFFFFFFu;
            int ok = 0;
            if (slot < g_SpdCacheSlots && slot < 8 && reqLen > 0 && reqLen <= 512 &&
                outCap >= 12 + reqLen) {
                ok = OemCfgFilterSpdSMBusRead(g_SpdCache[slot], OEMCFG_SPD_LEN, addr, off,
                                              (u8 *)q->data, reqLen);
            }
            if (ok) {
                InterlockedIncrement((LONG*)&g_Stats.spd_reads_served);
                q->length = reqLen;
                Irp->IoStatus.Information = 12 + reqLen;
                Irp->IoStatus.Status = STATUS_SUCCESS;
            } else {
                Irp->IoStatus.Information = 0;
                Irp->IoStatus.Status = STATUS_INVALID_PARAMETER;
            }
            IoCompleteRequest(Irp, IO_NO_INCREMENT);
            return Irp->IoStatus.Status;
        }
        if (code == OEMCFG_IOCTL_PROC_FEATURES_RESTORE) {
            int ok = OemCfgFilterRestoreProcessorFeatures();
            Irp->IoStatus.Information = 0;
            Irp->IoStatus.Status = ok ? STATUS_SUCCESS : STATUS_UNSUCCESSFUL;
            IoCompleteRequest(Irp, IO_NO_INCREMENT);
            return Irp->IoStatus.Status;
        }
        if (code == OEMCFG_IOCTL_SPD_PATCH &&
            irpSp->Parameters.DeviceIoControl.OutputBufferLength >= OEMCFG_SPD_LEN &&
            irpSp->Parameters.DeviceIoControl.InputBufferLength >= 12 &&
            Irp->AssociatedIrp.SystemBuffer != NULL) {
            u8 *spd = (u8 *)Irp->AssociatedIrp.SystemBuffer;
            if (OemCfgFilterSpdPatchExisting(g_Seed, 0, spd, OEMCFG_SPD_LEN)) {
                InterlockedIncrement((LONG*)&g_Stats.spd_patched);
                Irp->IoStatus.Information = OEMCFG_SPD_LEN;
                Irp->IoStatus.Status = STATUS_SUCCESS;
            } else {
                Irp->IoStatus.Information = 0;
                Irp->IoStatus.Status = STATUS_INVALID_PARAMETER;
            }
            IoCompleteRequest(Irp, IO_NO_INCREMENT);
            return Irp->IoStatus.Status;
        }
        if (code == OEMCFG_IOCTL_GPU_MAP) {
            ULONG mapInLen = irpSp->Parameters.DeviceIoControl.InputBufferLength;
            PVOID sys = Irp->AssociatedIrp.SystemBuffer;
            NTSTATUS mapStatus = STATUS_INVALID_PARAMETER;
            if (sys != NULL && mapInLen >= 2 * sizeof(ULONG) && mapInLen <= sizeof(OEMCFG_GPU_MAP) &&
                OemCfgFilterSeedValid()) {
                const OEMCFG_GPU_MAP *src = (const OEMCFG_GPU_MAP *)sys;
                ULONG n = src->Count, i, kept = 0;
                if (n > OEMCFG_GPU_MAP_MAX) n = OEMCFG_GPU_MAP_MAX;
                if (2 * sizeof(ULONG) + n * sizeof(OEMCFG_GPU_MAP_ENTRY) <= mapInLen) {
                    for (i = 0; i < n; ++i) {
                        const OEMCFG_GPU_MAP_ENTRY *e = &src->Entries[i];
                        if (e->Kind != OEMCFG_GPU_MAP_KIND_TEXT &&
                            e->Kind != OEMCFG_GPU_MAP_KIND_UUID &&
                            e->Kind != OEMCFG_GPU_MAP_KIND_PCI) continue;
                        if (e->OrigLen == 0 || e->OrigLen > OEMCFG_GPU_MAP_STR_MAX ||
                            e->DerivedLen == 0 || e->DerivedLen > OEMCFG_GPU_MAP_STR_MAX) continue;
                        if (e->Kind == OEMCFG_GPU_MAP_KIND_UUID &&
                            (e->OrigLen != 16 || e->DerivedLen != 16)) continue;
                        RtlCopyMemory(&g_GpuMap.Entries[kept], e, sizeof(*e));
                        kept++;
                    }
                    g_GpuMap.Count = kept;
                    g_NvidiaChipId = src->NvidiaChipId ? src->NvidiaChipId : 0x0136u;
                    g_Stats.gpu_map_entries = kept;
                    mapStatus = STATUS_SUCCESS;
                }
            }
            Irp->IoStatus.Status = mapStatus;
            Irp->IoStatus.Information = 0;
            IoCompleteRequest(Irp, IO_NO_INCREMENT);
            return mapStatus;
        }
        if (code == OEMCFG_IOCTL_NET_APPLY) {
            NTSTATUS nst = OemCfgNetHandleApply(Irp->AssociatedIrp.SystemBuffer,
                                                irpSp->Parameters.DeviceIoControl.InputBufferLength);
            Irp->IoStatus.Status = nst;
            Irp->IoStatus.Information = 0;
            IoCompleteRequest(Irp, IO_NO_INCREMENT);
            return STATUS_SUCCESS;
        }
        if (code == OEMCFG_IOCTL_NET_RESTORE) {
            Irp->IoStatus.Status = OemCfgNetHandleRestore();
            Irp->IoStatus.Information = 0;
            IoCompleteRequest(Irp, IO_NO_INCREMENT);
            return STATUS_SUCCESS;
        }
        if (code == OEMCFG_IOCTL_NET_STATUS) {
            ULONG outCap = irpSp->Parameters.DeviceIoControl.OutputBufferLength;
            OEMCFG_NET_STATUS st;
            ULONG copyLen = (ULONG)sizeof(st);
            OemCfgNetFillStatus(&st, copyLen);
            if (copyLen > outCap) copyLen = outCap;
            if (Irp->AssociatedIrp.SystemBuffer != NULL && copyLen > 0) {
                RtlCopyMemory(Irp->AssociatedIrp.SystemBuffer, &st, copyLen);
                Irp->IoStatus.Information = copyLen;
            }
            Irp->IoStatus.Status = STATUS_SUCCESS;
            IoCompleteRequest(Irp, IO_NO_INCREMENT);
            return STATUS_SUCCESS;
        }
        Irp->IoStatus.Status = STATUS_SUCCESS;
        Irp->IoStatus.Information = 0;
        IoCompleteRequest(Irp, IO_NO_INCREMENT);
        return STATUS_SUCCESS;
    }
    devExt = (PDEVICE_EXTENSION)DeviceObject->DeviceExtension;
    if (devExt == NULL || devExt->LowerDeviceObject == NULL) {
        Irp->IoStatus.Status = STATUS_INVALID_DEVICE_REQUEST;
        Irp->IoStatus.Information = 0;
        IoCompleteRequest(Irp, IO_NO_INCREMENT);
        return STATUS_INVALID_DEVICE_REQUEST;
    }
    irpSp = IoGetCurrentIrpStackLocation(Irp);
    code = irpSp->Parameters.DeviceIoControl.IoControlCode;
    if (devExt->Role == OEMCFG_ROLE_VENDOR_GPU || devExt->Role == OEMCFG_ROLE_MONITOR) {
        InterlockedIncrement((LONG *)&g_Stats.total_dev_control);
        if (devExt->Role == OEMCFG_ROLE_MONITOR) {
            InterlockedIncrement((LONG *)&g_Stats.monitor_ioctls);
        } else {
            InterlockedIncrement((LONG *)&g_Stats.gpu_live_ioctls);
        }
        if (Irp->MdlAddress == NULL && Irp->AssociatedIrp.SystemBuffer != NULL &&
            (irpSp->Parameters.DeviceIoControl.OutputBufferLength > 0 ||
             irpSp->Parameters.DeviceIoControl.InputBufferLength > 0)) {
            IoCopyCurrentIrpStackLocationToNext(Irp);
            IoSetCompletionRoutine(Irp, OemCfgFilterGpuIoctlComplete,
                                   (PVOID)(ULONG_PTR)(devExt->Role == OEMCFG_ROLE_MONITOR ? 2u : 1u),
                                   TRUE, TRUE, TRUE);
            return IoCallDriver(devExt->LowerDeviceObject, Irp);
        }
        IoSkipCurrentIrpStackLocation(Irp);
        return IoCallDriver(devExt->LowerDeviceObject, Irp);
    }
    if (devExt->IsSpaceport) {
        PVOID spContext = NULL;
        InterlockedIncrement((LONG*)&g_Stats.total_dev_control);
        if (code == OEMCFG_IOCTL_SPACEPORT_GET_DRIVE_INFO) {
            InterlockedIncrement((LONG*)&g_Stats.spaceport_drive_info);
            spContext = (PVOID)(ULONG_PTR)OEMCFG_PATCH_SPACEPORT_INFO;
        } else if (code == OEMCFG_IOCTL_SPACEPORT_GET_DRIVES) {
            InterlockedIncrement((LONG*)&g_Stats.spaceport_drive_list);
            spContext = (PVOID)(ULONG_PTR)OEMCFG_PATCH_SPACEPORT_DRIVES;
        }
        if (spContext != NULL && Irp->MdlAddress == NULL &&
            Irp->AssociatedIrp.SystemBuffer != NULL) {
            InterlockedIncrement((LONG*)&g_Stats.patch_requests);
            IoCopyCurrentIrpStackLocationToNext(Irp);
            IoSetCompletionRoutine(Irp, OemCfgFilterPatchComplete, spContext, TRUE, TRUE, TRUE);
            return IoCallDriver(devExt->LowerDeviceObject, Irp);
        }
        IoSkipCurrentIrpStackLocation(Irp);
        return IoCallDriver(devExt->LowerDeviceObject, Irp);
    }
    inLen = irpSp->Parameters.DeviceIoControl.InputBufferLength;
    outLen = irpSp->Parameters.DeviceIoControl.OutputBufferLength;
    PVOID sys = Irp->AssociatedIrp.SystemBuffer;
    PVOID completionContext = NULL;
    InterlockedIncrement((LONG*)&g_Stats.total_dev_control);
    {
        ULONG slot = g_Stats.code_count & 7u;
        g_Stats.last_codes[slot] = code;
        InterlockedIncrement((LONG*)&g_Stats.code_count);
    }
    if (code == IOCTL_STORAGE_QUERY_PROPERTY) {
        InterlockedIncrement((LONG*)&g_Stats.storage_query);
        if (sys != NULL && inLen >= sizeof(STORAGE_PROPERTY_QUERY)) {
            PSTORAGE_PROPERTY_QUERY qp = (PSTORAGE_PROPERTY_QUERY)sys;
            ULONG slot = g_Stats.prop_count & 7u;
            g_Stats.prop_ids[slot] = qp->PropertyId;
            g_Stats.prop_qtypes[slot] = qp->QueryType;
            InterlockedIncrement((LONG*)&g_Stats.prop_count);
        }
    } else if (code == OEMCFG_IOCTL_STORAGE_PROTOCOL_CMD) {
        InterlockedIncrement((LONG*)&g_Stats.protocol_cmd_requests);
    }

    if (Irp->MdlAddress == NULL && sys != NULL) {
        if (code == IOCTL_STORAGE_QUERY_PROPERTY && inLen >= sizeof(STORAGE_PROPERTY_QUERY)) {
            PSTORAGE_PROPERTY_QUERY q = (PSTORAGE_PROPERTY_QUERY)sys;
            if (q->QueryType == PropertyStandardQuery) {
                ULONG kind = OemCfgFilterClassifyStandardProperty(q->PropertyId);
                if (kind == OEMCFG_PATCH_DEVICE_PROP) {
                    InterlockedIncrement((LONG*)&g_Stats.prop_device);
                    completionContext = (PVOID)(ULONG_PTR)kind;
                } else if (kind == OEMCFG_PATCH_UNIQUE_ID) {
                    InterlockedIncrement((LONG*)&g_Stats.prop_unique_id);
                    completionContext = (PVOID)(ULONG_PTR)kind;
                } else if (kind == OEMCFG_PATCH_DEVICE_ID) {
                    InterlockedIncrement((LONG*)&g_Stats.prop_device_id);
                    completionContext = (PVOID)(ULONG_PTR)kind;
                } else if (kind == OEMCFG_PATCH_PROTOCOL_SPEC) {
                    InterlockedIncrement((LONG*)&g_Stats.prop_protocol);
                    completionContext = (PVOID)(ULONG_PTR)kind;
                } else if (kind == OEMCFG_PATCH_ADAPTER_SERIAL) {
                    completionContext = (PVOID)(ULONG_PTR)kind;
                } else if (kind == OEMCFG_PATCH_FRU_ID) {
                    completionContext = (PVOID)(ULONG_PTR)kind;
                }
            }
        } else if (code == IOCTL_DISK_GET_DRIVE_LAYOUT_EX) {
            completionContext = (PVOID)(ULONG_PTR)OEMCFG_PATCH_DISK_LAYOUT;
        } else if (code == IOCTL_DISK_GET_PARTITION_INFO_EX) {
            completionContext = (PVOID)(ULONG_PTR)OEMCFG_PATCH_PART_INFO;
        } else if (code == IOCTL_SCSI_PASS_THROUGH && inLen >= sizeof(SCSI_PASS_THROUGH)) {
            PSCSI_PASS_THROUGH s = (PSCSI_PASS_THROUGH)sys;
            if (OemCfgFilterIsScsiInquiry(s->Cdb, s->CdbLength)) {
                if (s->DataTransferLength > 0 && s->DataBufferOffset <= outLen &&
                    s->DataTransferLength <= outLen - s->DataBufferOffset) {
                    completionContext = OemCfgFilterPrepareBuffered(PatchScsiBuffered,
                        (PUCHAR)sys + s->DataBufferOffset, s->DataTransferLength, s->Cdb, s->CdbLength);
                }
            } else if (OemCfgFilterIsScsiAtaIdentify(s->Cdb, s->CdbLength)) {
                if (s->DataIn == SCSI_IOCTL_DATA_IN && s->DataTransferLength >= 512 &&
                    s->DataBufferOffset <= outLen && 512 <= outLen - s->DataBufferOffset) {
                    completionContext = OemCfgFilterPrepareBuffered(PatchScsiBuffered,
                        (PUCHAR)sys + s->DataBufferOffset, 512, s->Cdb, s->CdbLength);
                }
            }
        } else if (code == IOCTL_SCSI_PASS_THROUGH_DIRECT && inLen >= sizeof(SCSI_PASS_THROUGH_DIRECT)) {
            PSCSI_PASS_THROUGH_DIRECT s = (PSCSI_PASS_THROUGH_DIRECT)sys;
            if (OemCfgFilterIsScsiInquiry(s->Cdb, s->CdbLength)) {
                if (s->DataIn != 0) {
                    completionContext = OemCfgFilterPrepareDirect(PatchScsiDirect, &s->DataBuffer, s->DataBuffer,
                        s->DataTransferLength, s->Cdb, s->CdbLength);
                }
            } else if (OemCfgFilterIsScsiAtaIdentify(s->Cdb, s->CdbLength)) {
                if (s->DataIn == SCSI_IOCTL_DATA_IN && s->DataTransferLength >= 512 &&
                    s->DataBuffer != NULL) {
                    completionContext = OemCfgFilterPrepareDirect(PatchScsiDirect, &s->DataBuffer, s->DataBuffer,
                        512, s->Cdb, s->CdbLength);
                }
            }
        } else if (code == IOCTL_ATA_PASS_THROUGH && inLen >= sizeof(ATA_PASS_THROUGH_EX)) {
            PATA_PASS_THROUGH_EX a = (PATA_PASS_THROUGH_EX)sys;
            if ((a->AtaFlags & ATA_FLAGS_DATA_IN) &&
                (a->CurrentTaskFile[6] == 0xEC || a->CurrentTaskFile[6] == 0xA1) &&
                a->DataTransferLength >= 512 && a->DataBufferOffset <= outLen &&
                512 <= outLen - a->DataBufferOffset) {
                completionContext = OemCfgFilterPrepareBuffered(PatchAtaBuffered,
                    (PUCHAR)sys + a->DataBufferOffset, 512, NULL, 0);
            }
        } else if (code == IOCTL_ATA_PASS_THROUGH_DIRECT && inLen >= sizeof(ATA_PASS_THROUGH_DIRECT)) {
            PATA_PASS_THROUGH_DIRECT a = (PATA_PASS_THROUGH_DIRECT)sys;
            if ((a->AtaFlags & ATA_FLAGS_DATA_IN) &&
                (a->CurrentTaskFile[6] == 0xEC || a->CurrentTaskFile[6] == 0xA1) &&
                a->DataTransferLength >= 512) {
                completionContext = OemCfgFilterPrepareDirect(PatchAtaDirect, &a->DataBuffer, a->DataBuffer,
                    512, NULL, 0);
            }
        } else if (code == OEMCFG_IOCTL_STORAGE_PROTOCOL_CMD) {
            completionContext = (PVOID)(ULONG_PTR)OEMCFG_PATCH_PROTOCOL_CMD;
        } else if (code == OEMCFG_IOCTL_FW_GET_INFO && outLen >= 24) {
            completionContext = (PVOID)(ULONG_PTR)OEMCFG_PATCH_FW_INFO;
        } else if (code == (ULONG)SMART_RCV_DRIVE_DATA && inLen >= 32 && outLen >= 16 + 512) {
            /* SENDCMDINPARAMS (packed): irDriveRegs.bCommandReg is at +10.
             * The same SystemBuffer is overwritten with SENDCMDOUTPARAMS. */
            UCHAR cmdReg = ((PUCHAR)sys)[10];
            if (cmdReg == 0xEC || cmdReg == 0xA1) {
                completionContext = (PVOID)(ULONG_PTR)OEMCFG_PATCH_SMART_IDENTIFY;
            }
        }
    }

    if (completionContext != NULL) {
        InterlockedIncrement((LONG*)&g_Stats.patch_requests);
        IoCopyCurrentIrpStackLocationToNext(Irp);
        IoSetCompletionRoutine(Irp, OemCfgFilterPatchComplete, completionContext, TRUE, TRUE, TRUE);
        return IoCallDriver(devExt->LowerDeviceObject, Irp);
    }
    IoSkipCurrentIrpStackLocation(Irp);
    return IoCallDriver(devExt->LowerDeviceObject, Irp);
}

static NTSTATUS OemCfgFilterDispatchPower(PDEVICE_OBJECT DeviceObject, PIRP Irp)
{
    PDEVICE_EXTENSION devExt = (PDEVICE_EXTENSION)DeviceObject->DeviceExtension;
    if (devExt == NULL || devExt->LowerDeviceObject == NULL) {
        Irp->IoStatus.Status = STATUS_SUCCESS;
        Irp->IoStatus.Information = 0;
        IoCompleteRequest(Irp, IO_NO_INCREMENT);
        return STATUS_SUCCESS;
    }
    IoSkipCurrentIrpStackLocation(Irp);
    return PoCallDriver(devExt->LowerDeviceObject, Irp);
}

static NTSTATUS OemCfgFilterPnpRemoveComplete(PDEVICE_OBJECT DeviceObject, PIRP Irp, PVOID Context)
{
    PDEVICE_EXTENSION devExt = (PDEVICE_EXTENSION)Context;
    KIRQL oldIrql = PASSIVE_LEVEL;

    KeAcquireSpinLock(&g_AttachTrackLock, &oldIrql);
    OemCfgFilterTrackerRemoveFilter(&g_AttachTracker, DeviceObject);
    KeReleaseSpinLock(&g_AttachTrackLock, oldIrql);
    InterlockedIncrement((LONG*)&g_Stats.detached);
    IoDetachDevice(devExt->LowerDeviceObject);
    IoDeleteDevice(DeviceObject);
    if (Irp->PendingReturned) {
        IoMarkIrpPending(Irp);
    }
    return STATUS_SUCCESS;
}

static NTSTATUS OemCfgFilterDispatchPnp(PDEVICE_OBJECT DeviceObject, PIRP Irp)
{
    PDEVICE_EXTENSION devExt = (PDEVICE_EXTENSION)DeviceObject->DeviceExtension;
    PIO_STACK_LOCATION irpSp = IoGetCurrentIrpStackLocation(Irp);

    if (devExt == NULL || devExt->LowerDeviceObject == NULL) {
        Irp->IoStatus.Status = STATUS_SUCCESS;
        Irp->IoStatus.Information = 0;
        IoCompleteRequest(Irp, IO_NO_INCREMENT);
        return STATUS_SUCCESS;
    }
    if (irpSp->MinorFunction == IRP_MN_REMOVE_DEVICE) {
        IoCopyCurrentIrpStackLocationToNext(Irp);
        IoSetCompletionRoutine(Irp, OemCfgFilterPnpRemoveComplete, devExt, TRUE, TRUE, TRUE);
        return IoCallDriver(devExt->LowerDeviceObject, Irp);
    }
    if (irpSp->MinorFunction == IRP_MN_QUERY_ID &&
        (devExt->Role == OEMCFG_ROLE_PCI_GPU || devExt->Role == OEMCFG_ROLE_MONITOR)) {
        IoCopyCurrentIrpStackLocationToNext(Irp);
        IoSetCompletionRoutine(Irp, OemCfgFilterPnpIdComplete, devExt, TRUE, TRUE, TRUE);
        return IoCallDriver(devExt->LowerDeviceObject, Irp);
    }
    if (irpSp->MinorFunction == IRP_MN_READ_CONFIG &&
        devExt->Role == OEMCFG_ROLE_PCI_GPU) {
        ULONG len = irpSp->Parameters.ReadWriteConfig.Length;
        PVOID buf = irpSp->Parameters.ReadWriteConfig.Buffer;
        ULONG off = irpSp->Parameters.ReadWriteConfig.Offset;
        ULONG which = irpSp->Parameters.ReadWriteConfig.WhichSpace;
        if (len > 0 && len <= 4096 && buf != NULL && which == 0) {
            POEMCFG_PCI_READ_CTX ctx = (POEMCFG_PCI_READ_CTX)ExAllocatePool2(
                POOL_FLAG_NON_PAGED, sizeof(*ctx), OemCfgFilterPoolTag());
            if (ctx != NULL) {
                ctx->Buffer = buf;
                ctx->Length = len;
                ctx->Offset = off;
                ctx->MapIndex = devExt->MapIndex;
                InterlockedIncrement((LONG *)&g_Stats.pci_config_reads);
                IoCopyCurrentIrpStackLocationToNext(Irp);
                IoSetCompletionRoutine(Irp, OemCfgFilterPciReadComplete, ctx, TRUE, TRUE, TRUE);
                return IoCallDriver(devExt->LowerDeviceObject, Irp);
            }
        }
    }
    IoSkipCurrentIrpStackLocation(Irp);
    return IoCallDriver(devExt->LowerDeviceObject, Irp);
}

static NTSTATUS OemCfgFilterDispatchSystemControl(PDEVICE_OBJECT DeviceObject, PIRP Irp)
{
    PDEVICE_EXTENSION devExt = (PDEVICE_EXTENSION)DeviceObject->DeviceExtension;
    PIO_STACK_LOCATION irpSp = IoGetCurrentIrpStackLocation(Irp);
    if (DeviceObject == g_ControlDevice) {
        Irp->IoStatus.Status = STATUS_SUCCESS;
        Irp->IoStatus.Information = 0;
        IoCompleteRequest(Irp, IO_NO_INCREMENT);
        return STATUS_SUCCESS;
    }
    if (devExt == NULL || devExt->LowerDeviceObject == NULL) {
        Irp->IoStatus.Status = STATUS_INVALID_DEVICE_REQUEST;
        Irp->IoStatus.Information = 0;
        IoCompleteRequest(Irp, IO_NO_INCREMENT);
        return STATUS_INVALID_DEVICE_REQUEST;
    }
    if (devExt->Role == OEMCFG_ROLE_MONITOR || devExt->Role == OEMCFG_ROLE_VENDOR_GPU) {
        InterlockedIncrement((LONG *)&g_Stats.monitor_ioctls);
        if (irpSp->Parameters.WMI.Buffer != NULL && irpSp->Parameters.WMI.BufferSize > 0 &&
            irpSp->Parameters.WMI.BufferSize <= 0x10000) {
            POEMCFG_WMI_CTX ctx = (POEMCFG_WMI_CTX)ExAllocatePool2(POOL_FLAG_NON_PAGED,
                                                                    sizeof(*ctx), OemCfgFilterPoolTag());
            if (ctx != NULL) {
                ctx->Buffer = irpSp->Parameters.WMI.Buffer;
                ctx->Size = irpSp->Parameters.WMI.BufferSize;
                IoCopyCurrentIrpStackLocationToNext(Irp);
                IoSetCompletionRoutine(Irp, OemCfgFilterWmiComplete, ctx, TRUE, TRUE, TRUE);
                return IoCallDriver(devExt->LowerDeviceObject, Irp);
            }
        }
    }
    IoSkipCurrentIrpStackLocation(Irp);
    return IoCallDriver(devExt->LowerDeviceObject, Irp);
}

static NTSTATUS OemCfgFilterPassThrough(PDEVICE_OBJECT DeviceObject, PIRP Irp)
{
    PDEVICE_EXTENSION devExt;
    if (DeviceObject == g_ControlDevice) {
        Irp->IoStatus.Status = STATUS_SUCCESS;
        Irp->IoStatus.Information = 0;
        IoCompleteRequest(Irp, IO_NO_INCREMENT);
        return STATUS_SUCCESS;
    }
    devExt = (PDEVICE_EXTENSION)DeviceObject->DeviceExtension;
    if (devExt == NULL || devExt->LowerDeviceObject == NULL) {
        Irp->IoStatus.Status = STATUS_INVALID_DEVICE_REQUEST;
        Irp->IoStatus.Information = 0;
        IoCompleteRequest(Irp, IO_NO_INCREMENT);
        return STATUS_INVALID_DEVICE_REQUEST;
    }
    IoSkipCurrentIrpStackLocation(Irp);
    return IoCallDriver(devExt->LowerDeviceObject, Irp);
}

static NTSTATUS OemCfgFilterDispatchCreateClose(PDEVICE_OBJECT DeviceObject, PIRP Irp)
{
    PDEVICE_EXTENSION devExt;
    if (DeviceObject == g_ControlDevice) {
        PIO_STACK_LOCATION irpSp = IoGetCurrentIrpStackLocation(Irp);
        if (irpSp->MajorFunction == IRP_MJ_CREATE) {
            Irp->IoStatus.Information = FILE_OPENED;
        }
        Irp->IoStatus.Status = STATUS_SUCCESS;
        IoCompleteRequest(Irp, IO_NO_INCREMENT);
        return STATUS_SUCCESS;
    }
    devExt = (PDEVICE_EXTENSION)DeviceObject->DeviceExtension;
    if (devExt == NULL || devExt->LowerDeviceObject == NULL) {
        Irp->IoStatus.Status = STATUS_SUCCESS;
        Irp->IoStatus.Information = 0;
        IoCompleteRequest(Irp, IO_NO_INCREMENT);
        return STATUS_SUCCESS;
    }
    return OemCfgFilterPassThrough(DeviceObject, Irp);
}

static int OemCfgFilterGuidEqual(const GUID *a, const GUID *b)
{
    const u8 *pa = (const u8 *)a;
    const u8 *pb = (const u8 *)b;
    int i;
    for (i = 0; i < 16; ++i) {
        if (pa[i] != pb[i]) return 0;
    }
    return 1;
}

static NTSTATUS OemCfgFilterAttachToTarget(PDRIVER_OBJECT DriverObject, PDEVICE_OBJECT TargetDevice,
                                           ULONG Role, ULONG Source)
{
    PDEVICE_OBJECT filterDevice = NULL;
    PDEVICE_EXTENSION devExt;
    NTSTATUS status;
    KIRQL oldIrql = PASSIVE_LEVEL;
    int duplicate;
    int full;
    int added;

    if (DriverObject == NULL || TargetDevice == NULL) return STATUS_INVALID_PARAMETER;
    InterlockedIncrement((LONG*)&g_Stats.attach_attempts);
    KeWaitForSingleObject(&g_AttachMutex, Executive, KernelMode, FALSE, NULL);

    /* Dedupe by target device and by our own filter pointer; also covers the
     * case where an interface opens the device object above our filter. */
    KeAcquireSpinLock(&g_AttachTrackLock, &oldIrql);
    duplicate = (OemCfgFilterTrackerFindTarget(&g_AttachTracker, (PVOID)TargetDevice) >= 0 ||
                 OemCfgFilterTrackerFindFilter(&g_AttachTracker, (PVOID)TargetDevice) >= 0);
    full = (g_AttachTracker.Count >= OEMCFG_ATTACH_TRACK_MAX);
    KeReleaseSpinLock(&g_AttachTrackLock, oldIrql);
    if (duplicate) {
        InterlockedIncrement((LONG*)&g_Stats.attach_duplicates);
        KeReleaseMutex(&g_AttachMutex, FALSE);
        return STATUS_SUCCESS;
    }
    if (full) {
        InterlockedIncrement((LONG*)&g_Stats.attach_failed);
        KeReleaseMutex(&g_AttachMutex, FALSE);
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    status = IoCreateDevice(DriverObject, sizeof(DEVICE_EXTENSION), NULL, TargetDevice->DeviceType,
                            FILE_DEVICE_SECURE_OPEN, FALSE, &filterDevice);
    if (!NT_SUCCESS(status)) {
        InterlockedIncrement((LONG*)&g_Stats.attach_failed);
        KeReleaseMutex(&g_AttachMutex, FALSE);
        return status;
    }
    devExt = (PDEVICE_EXTENSION)filterDevice->DeviceExtension;
    RtlZeroMemory(devExt, sizeof(*devExt));
    devExt->Role = Role;
    devExt->IsSpaceport = (Role == OEMCFG_ROLE_SPACEPORT) ? TRUE : FALSE;
    devExt->MapIndex = 0xFFFFFFFFu;

    {
        PDEVICE_OBJECT attached = NULL;
        status = IoAttachDeviceToDeviceStackSafe(filterDevice, TargetDevice, &attached);
        if (!NT_SUCCESS(status) || attached == NULL) {
            IoDeleteDevice(filterDevice);
            InterlockedIncrement((LONG*)&g_Stats.attach_failed);
            KeReleaseMutex(&g_AttachMutex, FALSE);
            return NT_SUCCESS(status) ? STATUS_NO_SUCH_DEVICE : status;
        }
        devExt->LowerDeviceObject = attached;
    }

    if (devExt->LowerDeviceObject->Flags & DO_BUFFERED_IO) filterDevice->Flags |= DO_BUFFERED_IO;
    if (devExt->LowerDeviceObject->Flags & DO_DIRECT_IO) filterDevice->Flags |= DO_DIRECT_IO;
    if (devExt->LowerDeviceObject->Flags & DO_POWER_PAGABLE) filterDevice->Flags |= DO_POWER_PAGABLE;
    if (devExt->LowerDeviceObject->Characteristics & FILE_REMOVABLE_MEDIA) filterDevice->Characteristics |= FILE_REMOVABLE_MEDIA;
    filterDevice->Flags &= ~DO_DEVICE_INITIALIZING;

    KeAcquireSpinLock(&g_AttachTrackLock, &oldIrql);
    added = OemCfgFilterTrackerAdd(&g_AttachTracker, (PVOID)TargetDevice, (PVOID)filterDevice,
                                   Source, Role == OEMCFG_ROLE_SPACEPORT ? 1u : 0u);
    KeReleaseSpinLock(&g_AttachTrackLock, oldIrql);
    if (!added) {
        IoDetachDevice(devExt->LowerDeviceObject);
        IoDeleteDevice(filterDevice);
        InterlockedIncrement((LONG*)&g_Stats.attach_failed);
        KeReleaseMutex(&g_AttachMutex, FALSE);
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    InterlockedIncrement(&g_AttachedCount);
    if (Role == OEMCFG_ROLE_SPACEPORT) InterlockedIncrement((LONG*)&g_Stats.spaceport_attached);
    if (Role == OEMCFG_ROLE_PCI_GPU) InterlockedIncrement((LONG*)&g_Stats.pci_attached);
    if (Role == OEMCFG_ROLE_VENDOR_GPU) InterlockedIncrement((LONG*)&g_Stats.gpu_vendor_attached);
    if (Role == OEMCFG_ROLE_MONITOR) InterlockedIncrement((LONG*)&g_Stats.monitor_attached);
    if (Source == OEMCFG_ATTACH_SRC_PNP) {
        InterlockedIncrement((LONG*)&g_Stats.attached_dynamic);
        InterlockedIncrement((LONG*)&g_Stats.attached_pnp);
    } else if (Source == OEMCFG_ATTACH_SRC_RETRY) {
        InterlockedIncrement((LONG*)&g_Stats.attached_dynamic);
        InterlockedIncrement((LONG*)&g_Stats.attached_retry);
    }
    KeReleaseMutex(&g_AttachMutex, FALSE);
    return STATUS_SUCCESS;
}

NTSTATUS OemCfgFilterAddDevice(PDRIVER_OBJECT DriverObject, PDEVICE_OBJECT PhysicalDeviceObject)
{
    return OemCfgFilterAttachToTarget(DriverObject, PhysicalDeviceObject, OEMCFG_ROLE_DISK, OEMCFG_ATTACH_SRC_INITIAL);
}

/* Build \Device\HarddiskN\DRN without CRT swprintf. */
static VOID OemCfgFilterBuildDiskName(PULONG DiskNumber, PWCHAR Buffer, ULONG BufferChars)
{
    static const WCHAR prefix[] = L"\\Device\\Harddisk";
    ULONG i = 0;
    ULONG n = *DiskNumber;
    WCHAR digits[16];
    ULONG d = 0;

    while (i + 1 < BufferChars && prefix[i] != 0) { Buffer[i] = prefix[i]; ++i; }
    if (n == 0) {
        digits[d++] = L'0';
    } else {
        while (n > 0 && d < 16) { digits[d++] = (WCHAR)(L'0' + (n % 10)); n /= 10; }
    }
    while (d > 0 && i + 1 < BufferChars) { Buffer[i++] = digits[--d]; }
    if (i + 3 < BufferChars) { Buffer[i++] = L'\\'; Buffer[i++] = L'D'; Buffer[i++] = L'R'; }
    n = *DiskNumber;
    d = 0;
    if (n == 0) {
        digits[d++] = L'0';
    } else {
        while (n > 0 && d < 16) { digits[d++] = (WCHAR)(L'0' + (n % 10)); n /= 10; }
    }
    while (d > 0 && i + 1 < BufferChars) { Buffer[i++] = digits[--d]; }
    Buffer[i] = 0;
}

static BOOLEAN OemCfgFilterAttachUnicode(PDRIVER_OBJECT DriverObject, PUNICODE_STRING name,
                                         ULONG Role, ULONG Source)
{
    PFILE_OBJECT fileObject = NULL;
    PDEVICE_OBJECT targetDevice = NULL;
    NTSTATUS status;
    BOOLEAN attached = FALSE;

    if (name == NULL || name->Length == 0 || name->Buffer == NULL) return FALSE;
    status = IoGetDeviceObjectPointer(name, FILE_READ_ATTRIBUTES, &fileObject, &targetDevice);
    if (NT_SUCCESS(status) && targetDevice != NULL) {
        NTSTATUS ast = OemCfgFilterAttachToTarget(DriverObject, targetDevice, Role, Source);
        if (NT_SUCCESS(ast)) attached = TRUE;
        if (fileObject != NULL) {
            ObDereferenceObject(fileObject);
        }
    }
    return attached;
}

static BOOLEAN OemCfgFilterAttachName(PDRIVER_OBJECT DriverObject, const WCHAR *nameText,
                                      ULONG Role, ULONG Source)
{
    UNICODE_STRING name;
    RtlInitUnicodeString(&name, nameText);
    return OemCfgFilterAttachUnicode(DriverObject, &name, Role, Source);
}

/* Bounded disk-name scan used at load (256) and as a fallback when a PnP
 * notification registration is unavailable. Disk numbers above the scan
 * bound are still covered by GUID_DEVINTERFACE_DISK notifications. */
static VOID OemCfgFilterScanDisks(PDRIVER_OBJECT DriverObject, ULONG Limit, ULONG Source)
{
    ULONG n;
    for (n = 0; n < Limit; ++n) {
        WCHAR nameBuf[64];
        ULONG parsed = 0;
        OemCfgFilterBuildDiskName(&n, nameBuf, (ULONG)(sizeof(nameBuf) / sizeof(nameBuf[0])));
        /* Validate the generated name through the same parser used by host
         * vectors so malformed/overflowing names are never opened. */
        if (!OemCfgFilterParseHarddiskName((const unsigned short *)nameBuf, &parsed) ||
            parsed != n) {
            continue;
        }
        OemCfgFilterAttachName(DriverObject, nameBuf, OEMCFG_ROLE_DISK, Source);
    }
}

/* Attach above the Spaceport control device so cached PhysicalDisk identity
 * (Get-PhysicalDisk.UniqueId) returned to the storage provider matches the
 * live disk filter derivation. Missing device is non-fatal; the retry worker
 * keeps probing on a bounded schedule. */
static BOOLEAN OemCfgFilterAttachSpaceport(PDRIVER_OBJECT DriverObject, ULONG Source)
{
    if (OemCfgFilterAttachName(DriverObject, L"\\Device\\spaceport", OEMCFG_ROLE_SPACEPORT, Source)) return TRUE;
    return OemCfgFilterAttachName(DriverObject, L"\\??\\spaceport", OEMCFG_ROLE_SPACEPORT, Source);
}

static void OemCfgFilterBuildIndexName(WCHAR *out, ULONG cap, const WCHAR *prefix,
                                       ULONG value, int hex4)
{
    ULONG p = 0, i;
    static const WCHAR kHex[] = L"0123456789ABCDEF";
    if (cap == 0) return;
    while (prefix[p] != 0 && p + 1 < cap) { out[p] = prefix[p]; ++p; }
    if (hex4) {
        for (i = 0; i < 4 && p + 1 < cap; ++i) {
            out[p++] = kHex[(value >> (12 - i * 4)) & 0xF];
        }
    } else {
        WCHAR digits[16];
        ULONG d = 0;
        if (value == 0) digits[d++] = L'0';
        while (value > 0 && d < 16) { digits[d++] = (WCHAR)(L'0' + (value % 10)); value /= 10; }
        while (d > 0 && p + 1 < cap) out[p++] = digits[--d];
    }
    out[p] = 0;
}

/* Attach to PCI/display/monitor and vendor GPU control device objects so PnP
 * device-ID/read-config queries and vendor/monitor IOCTL/WMI replies can be
 * patched. Names are tried best-effort; missing devices are harmless and
 * reported through the gpu/monitor attach counters. */
static VOID OemCfgFilterAttachGpuMonitor(PDRIVER_OBJECT DriverObject, ULONG Source)
{
    ULONG n;
    static const WCHAR *const kVendorDevices[] = {
        L"\\Device\\NvRm", L"\\Device\\NvRmApi", L"\\Device\\NvDisplay",
        L"\\Device\\NvXDC", L"\\Device\\NvPCIFilter", L"\\Device\\NvMini",
        L"\\Device\\NvKms", L"\\Device\\AMDGPU", L"\\Device\\AmdKmDap",
        L"\\Device\\DxgKrnl"
    };
    WCHAR nameBuf[64];
    for (n = 0; n < 256; ++n) {
        OemCfgFilterBuildIndexName(nameBuf, (ULONG)(sizeof(nameBuf) / sizeof(nameBuf[0])),
                                   L"\\Device\\NTPNP_PCI", n, 1);
        OemCfgFilterAttachName(DriverObject, nameBuf, OEMCFG_ROLE_PCI_GPU, Source);
    }
    for (n = 0; n < 32; ++n) {
        OemCfgFilterBuildIndexName(nameBuf, (ULONG)(sizeof(nameBuf) / sizeof(nameBuf[0])),
                                   L"\\Device\\VideoPdo", n, 0);
        OemCfgFilterAttachName(DriverObject, nameBuf, OEMCFG_ROLE_PCI_GPU, Source);
        OemCfgFilterBuildIndexName(nameBuf, (ULONG)(sizeof(nameBuf) / sizeof(nameBuf[0])),
                                   L"\\Device\\Monitor", n, 0);
        OemCfgFilterAttachName(DriverObject, nameBuf, OEMCFG_ROLE_MONITOR, Source);
        OemCfgFilterBuildIndexName(nameBuf, (ULONG)(sizeof(nameBuf) / sizeof(nameBuf[0])),
                                   L"\\Device\\Display", n, 0);
        OemCfgFilterAttachName(DriverObject, nameBuf, OEMCFG_ROLE_PCI_GPU, Source);
    }
    for (n = 0; n < (ULONG)(sizeof(kVendorDevices) / sizeof(kVendorDevices[0])); ++n) {
        OemCfgFilterAttachName(DriverObject, kVendorDevices[n], OEMCFG_ROLE_VENDOR_GPU, Source);
    }
}

static NTSTATUS OemCfgFilterPnpNotify(PVOID NotificationStructure, PVOID Context)
{
    PDEVICE_INTERFACE_CHANGE_NOTIFICATION n = (PDEVICE_INTERFACE_CHANGE_NOTIFICATION)NotificationStructure;
    UNREFERENCED_PARAMETER(Context);
    if (n == NULL) return STATUS_SUCCESS;
    InterlockedIncrement((LONG*)&g_Stats.pnp_notify_events);
    if (n->Version != 1 ||
        (ULONG)n->Size < (ULONG)sizeof(DEVICE_INTERFACE_CHANGE_NOTIFICATION)) {
        return STATUS_SUCCESS;
    }
    if (!OemCfgFilterGuidEqual(&n->InterfaceClassGuid, &g_DiskInterfaceGuid)) return STATUS_SUCCESS;
    if (OemCfgFilterGuidEqual(&n->Event, &g_DeviceInterfaceArrivalGuid) && g_DriverObject != NULL) {
        /* The interface symbolic link is a \\??\\SCSI#Disk... path, which
         * IoGetDeviceObjectPointer cannot resolve directly as an NT device
         * name. Rescan the bounded HarddiskN device-name set on arrival;
         * existing attached disks are deduped and the new disk is attached. */
        OemCfgFilterScanDisks(g_DriverObject, OEMCFG_DISK_SCAN_LIMIT, OEMCFG_ATTACH_SRC_PNP);
    }
    return STATUS_SUCCESS;
}

static VOID OemCfgFilterRetryWorker(PDEVICE_OBJECT DeviceObject, PVOID Context)
{
    PDRIVER_OBJECT drv = g_DriverObject;
    UNREFERENCED_PARAMETER(DeviceObject);
    UNREFERENCED_PARAMETER(Context);

    if (drv != NULL && InterlockedCompareExchange(&g_ShuttingDown, 0, 0) == 0) {
        if (g_Stats.spaceport_attached == 0) {
            InterlockedIncrement((LONG*)&g_Stats.spaceport_retries);
            OemCfgFilterAttachSpaceport(drv, OEMCFG_ATTACH_SRC_RETRY);
        }
        if (g_PnpNotifyEntry == NULL) {
            /* Notification registration failed: periodic bounded fallback. */
            OemCfgFilterScanDisks(drv, OEMCFG_DISK_SCAN_LIMIT, OEMCFG_ATTACH_SRC_RETRY);
        } else if (g_Stats.spaceport_attached == 0) {
            OemCfgFilterScanDisks(drv, OEMCFG_DISK_SAFETY_SCAN_LIMIT, OEMCFG_ATTACH_SRC_RETRY);
        }
        if (g_Stats.gpu_attach_retries < 20 &&
            (g_Stats.pci_attached == 0 || g_Stats.monitor_attached == 0 ||
             g_Stats.gpu_vendor_attached == 0)) {
            InterlockedIncrement((LONG *)&g_Stats.gpu_attach_retries);
            OemCfgFilterAttachGpuMonitor(drv, OEMCFG_ATTACH_SRC_RETRY);
        }
    }
    InterlockedExchange(&g_RetryWorkPending, 0);
    KeSetEvent(&g_RetryWorkIdle, IO_NO_INCREMENT, FALSE);
}

static VOID OemCfgFilterRetryDpc(PKDPC Dpc, PVOID DeferredContext,
                                 PVOID SystemArgument1, PVOID SystemArgument2)
{
    LONG tick;
    KIRQL oldIrql = PASSIVE_LEVEL;
    UNREFERENCED_PARAMETER(Dpc);
    UNREFERENCED_PARAMETER(DeferredContext);
    UNREFERENCED_PARAMETER(SystemArgument1);
    UNREFERENCED_PARAMETER(SystemArgument2);

    if (InterlockedCompareExchange(&g_ShuttingDown, 0, 0) != 0) return;
    tick = InterlockedIncrement(&g_TimerTicks);
    if (!OemCfgFilterRetryDue((ULONG)tick)) return;
    if (g_Stats.spaceport_attached != 0 && g_PnpNotifyEntry != NULL) return;

    KeAcquireSpinLock(&g_RetryLock, &oldIrql);
    if (g_ShuttingDown == 0 && g_RetryWorkItem != NULL && g_RetryWorkPending == 0) {
        KeClearEvent(&g_RetryWorkIdle);
        InterlockedExchange(&g_RetryWorkPending, 1);
        IoQueueWorkItem(g_RetryWorkItem, OemCfgFilterRetryWorker, DelayedWorkQueue, NULL);
    }
    KeReleaseSpinLock(&g_RetryLock, oldIrql);
}

/* Never reached through the BYOVD loader (it intentionally leaves the filter
 * attached until reboot). Provided for framework/unload cleanup: stop timer,
 * unregister PnP notifications, drain/free the retry work item, delete any
 * filter devices we attached and remove the control device/symlink. */
static VOID OemCfgFilterUnload(PDRIVER_OBJECT DriverObject)
{
    KIRQL oldIrql = PASSIVE_LEVEL;
    PDEVICE_OBJECT filterDevice;
    UNREFERENCED_PARAMETER(DriverObject);

    (void)OemCfgFilterRestoreProcessorFeatures();
    /* Restore every live network cache byte snapshot before teardown (safe
     * when no plan was ever applied: a no-op). */
    (void)OemCfgNetHandleRestore();

    InterlockedExchange(&g_ShuttingDown, 1);
    OemCfgRuntimeShutdown();
    KeAcquireSpinLock(&g_RetryLock, &oldIrql);
    KeReleaseSpinLock(&g_RetryLock, oldIrql);
    KeCancelTimer(&g_RetryTimer);
    KeRemoveQueueDpc(&g_RetryDpc);
    if (g_PnpNotifyEntry != NULL) {
        IoUnregisterPlugPlayNotification(g_PnpNotifyEntry);
        g_PnpNotifyEntry = NULL;
    }
    if (InterlockedCompareExchange(&g_RetryWorkPending, 0, 0) != 0) {
        KeWaitForSingleObject(&g_RetryWorkIdle, Executive, KernelMode, FALSE, NULL);
    }
    if (g_RetryWorkItem != NULL) {
        IoFreeWorkItem(g_RetryWorkItem);
        g_RetryWorkItem = NULL;
    }

    for (;;) {
        PDEVICE_EXTENSION ext;
        filterDevice = NULL;
        KeAcquireSpinLock(&g_AttachTrackLock, &oldIrql);
        if (g_AttachTracker.Count > 0) {
            filterDevice = (PDEVICE_OBJECT)g_AttachTracker.Entries[g_AttachTracker.Count - 1].Filter;
            OemCfgFilterTrackerRemoveFilter(&g_AttachTracker, (PVOID)filterDevice);
        }
        KeReleaseSpinLock(&g_AttachTrackLock, oldIrql);
        if (filterDevice == NULL) break;
        ext = (PDEVICE_EXTENSION)filterDevice->DeviceExtension;
        if (ext != NULL && ext->LowerDeviceObject != NULL) {
            IoDetachDevice(ext->LowerDeviceObject);
        }
        IoDeleteDevice(filterDevice);
        InterlockedIncrement((LONG*)&g_Stats.detached);
    }

    if (g_ControlDevice != NULL) {
        if (g_ControlSymLink.Buffer != NULL) IoDeleteSymbolicLink(&g_ControlSymLink);
        IoDeleteDevice(g_ControlDevice);
        g_ControlDevice = NULL;
    }
}

/* Read the mssmbios RawSMBIOSData value into a paged pool buffer. Returns
 * length (0 on unavailable/invalid). Caller frees with ExFreePoolWithTag. */
static ULONG OemCfgFilterReadSmbiosData(u8 **outBuf)
{
    UNICODE_STRING keyName, valName;
    OBJECT_ATTRIBUTES oa;
    HANDLE hKey = NULL;
    NTSTATUS status;
    u8 *buf = NULL;
    ULONG len = 0;
    *outBuf = NULL;
    RtlInitUnicodeString(&keyName, L"\\Registry\\Machine\\System\\CurrentControlSet\\Services\\mssmbios\\Data");
    InitializeObjectAttributes(&oa, &keyName, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL, NULL);
    status = ZwOpenKey(&hKey, KEY_READ, &oa);
    if (!NT_SUCCESS(status)) return 0;
    RtlInitUnicodeString(&valName, L"SMBiosData");
    status = ZwQueryValueKey(hKey, &valName, KeyValuePartialInformation, NULL, 0, &len);
    if (status != STATUS_BUFFER_TOO_SMALL && status != STATUS_BUFFER_OVERFLOW) {
        ZwClose(hKey);
        return 0;
    }
    if (len == 0 || len > 0x20000u) {
        ZwClose(hKey);
        return 0;
    }
    buf = (u8 *)ExAllocatePool2(POOL_FLAG_PAGED, len, 'kdiS');
    if (buf == NULL) {
        ZwClose(hKey);
        return 0;
    }
    status = ZwQueryValueKey(hKey, &valName, KeyValuePartialInformation, buf, len, &len);
    ZwClose(hKey);
    if (!NT_SUCCESS(status) || len < sizeof(KEY_VALUE_PARTIAL_INFORMATION)) {
        ExFreePoolWithTag(buf, 'kdiS');
        return 0;
    }
    {
        KEY_VALUE_PARTIAL_INFORMATION *info = (KEY_VALUE_PARTIAL_INFORMATION *)buf;
        if (info->Type != REG_BINARY || info->DataLength < 8 ||
            info->DataLength > len - sizeof(KEY_VALUE_PARTIAL_INFORMATION)) {
            ExFreePoolWithTag(buf, 'kdiS');
            return 0;
        }
        RtlMoveMemory(buf, info->Data, info->DataLength);
        *outBuf = buf;
        return info->DataLength;
    }
}

#if !defined(_M_IX86) && !defined(_M_X64)
static void OemCfgFilterCopyText(char *dst, ULONG cap, const char *src)
{
    ULONG i = 0;
    if (dst == NULL || cap == 0) return;
    while (src != NULL && src[i] != 0 && i + 1 < cap) { dst[i] = src[i]; ++i; }
    dst[i] = 0;
}
#endif

static void OemCfgFilterReadCpuVendorBrand(char *vendor, ULONG vcap, char *brand, ULONG bcap)
{
    RtlZeroMemory(vendor, vcap);
    RtlZeroMemory(brand, bcap);
#if defined(_M_IX86) || defined(_M_X64)
    {
        int regs[4];
        ULONG i, cpubrandLen = 0;
        __cpuid(regs, 0);
        vendor[0] = (char)(regs[1] & 0xFF); vendor[1] = (char)((regs[1] >> 8) & 0xFF);
        vendor[2] = (char)((regs[1] >> 16) & 0xFF); vendor[3] = (char)(regs[1] >> 24);
        vendor[4] = (char)(regs[3] & 0xFF); vendor[5] = (char)((regs[3] >> 8) & 0xFF);
        vendor[6] = (char)((regs[3] >> 16) & 0xFF); vendor[7] = (char)(regs[3] >> 24);
        vendor[8] = (char)(regs[2] & 0xFF); vendor[9] = (char)((regs[2] >> 8) & 0xFF);
        vendor[10] = (char)((regs[2] >> 16) & 0xFF); vendor[11] = (char)(regs[2] >> 24);
        vendor[12] = 0;
        __cpuid(regs, 0x80000000);
        if ((u32)regs[0] >= 0x80000004u) {
            int r2[4];
            ULONG off = 0, k;
            for (i = 0; i < 3; ++i) {
                __cpuid(r2, (int)(0x80000002u + i));
                for (k = 0; k < 16 && off + 1 < bcap; ++k) {
                    brand[off++] = (char)((r2[k / 4] >> ((k % 4) * 8)) & 0xFF);
                }
            }
            brand[off] = 0;
            while (cpubrandLen < off && brand[cpubrandLen] != 0) ++cpubrandLen;
            while (cpubrandLen > 0 && brand[cpubrandLen - 1] == ' ') brand[--cpubrandLen] = 0;
        }
    }
#else
    OemCfgFilterCopyText(vendor, vcap, "ARM");
    OemCfgFilterCopyText(brand, bcap, "ARMv8 (64-bit) Processor");
#endif
}

#if defined(_M_X64)
static int OemCfgFilterApplyProcessorFeatures(void)
{
    volatile u8 *p = (volatile u8 *)(OEMCFG_KUSER_SHARED_DATA_KERNEL_ADDR +
                                     OEMCFG_KUSER_PROCESSOR_FEATURES_OFFSET);
    u8 orig[OEMCFG_PROC_FEATURES_LEN];
    u8 derived[OEMCFG_PROC_FEATURES_LEN];
    ULONG i;
    int ok = 0;
    __try {
        for (i = 0; i < OEMCFG_PROC_FEATURES_LEN; ++i) orig[i] = p[i];
        OemCfgFilterDeriveProcessorFeatures(g_Seed, orig, derived);
        for (i = 0; i < OEMCFG_PROC_FEATURES_LEN; ++i) p[i] = derived[i];
        ok = 1;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        ok = 0;
    }
    if (ok) {
        RtlCopyMemory(g_OrigProcFeatures, orig, sizeof(orig));
        g_ProcFeaturesApplied = 1;
        g_Stats.proc_features_active = 1;
    }
    return ok;
}

static int OemCfgFilterRestoreProcessorFeatures(void)
{
    volatile u8 *p;
    ULONG i;
    int ok = 0;
    if (!g_ProcFeaturesApplied) return 0;
    p = (volatile u8 *)(OEMCFG_KUSER_SHARED_DATA_KERNEL_ADDR +
                        OEMCFG_KUSER_PROCESSOR_FEATURES_OFFSET);
    __try {
        for (i = 0; i < OEMCFG_PROC_FEATURES_LEN; ++i) p[i] = g_OrigProcFeatures[i];
        ok = 1;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        ok = 0;
    }
    if (ok) {
        g_ProcFeaturesApplied = 0;
        g_Stats.proc_features_active = 0;
        InterlockedIncrement((LONG*)&g_Stats.proc_features_restored);
    }
    return ok;
}
#else
static int OemCfgFilterApplyProcessorFeatures(void) { return 0; }
static int OemCfgFilterRestoreProcessorFeatures(void) { return 0; }
#endif

/* Initialize the virtual CPU profile (from real CPUID vendor/brand + seed)
 * and the virtualized SPD cache (from the patched SMBIOS Type 17 records).
 * Safe no-op if the seed is missing/invalid. Must run at PASSIVE_LEVEL. */
static void OemCfgFilterInitCpuSpd(void)
{
    char vendor[16];
    char brand[64];
    char pid[17];
    const char *profClass;
    ULONG i;
    u8 *smbios = NULL;
    ULONG smbiosLen;

    if (!OemCfgFilterSeedValid()) return;
    OemCfgFilterReadCpuVendorBrand(vendor, sizeof(vendor), brand, sizeof(brand));
    profClass = OemCfgFilterCpuClassFromText(brand, vendor);
    {
        const OEMCFG_CPU_PROFILE *prof = OemCfgFilterSelectCpuProfile(g_Seed, brand, vendor);
        if (prof != NULL) {
            char derivedBrand[96];
            g_CpuProfile = *prof;
            g_CpuProfileValid = 1;
            OemCfgFilterDeriveCpuBrand(g_Seed, brand, vendor, derivedBrand, sizeof(derivedBrand));
            if (derivedBrand[0] == 0) g_CpuProfileValid = 0;
            OemCfgFilterCpuProcessorIdText(&g_CpuProfile, pid, sizeof(pid));
            if (pid[0] == 0) g_CpuProfileValid = 0;
        }
    }
    if (profClass == NULL) g_CpuProfileValid = 0;
    g_Stats.cpuid_hook_active = g_CpuProfileValid ? 1u : 0u;

    /* Build virtual SPD image(s) from the current (already patched) SMBIOS. */
    g_SpdCacheSlots = 0;
    smbiosLen = OemCfgFilterReadSmbiosData(&smbios);
    if (smbiosLen != 0 && smbios != NULL) {
        OEMCFG_DIMM_INFO dimms[8];
        ULONG dimmCount = OemCfgFilterParseSmbiosType17(smbios, smbiosLen, dimms, 8);
        for (i = 0; i < dimmCount && i < 8; ++i) {
            OemCfgFilterSpdBuildVirtual(g_Seed, i, &dimms[i], g_SpdCache[i]);
            g_SpdCacheSlots++;
        }
        ExFreePoolWithTag(smbios, OemCfgFilterPoolTag());
    }
    if (g_SpdCacheSlots == 0) {
        OemCfgFilterSpdBuildVirtual(g_Seed, 0, NULL, g_SpdCache[0]);
        g_SpdCacheSlots = 1;
    }
    g_Stats.spd_cache_slots = g_SpdCacheSlots;
}

NTSTATUS DriverEntry(PDRIVER_OBJECT DriverObject, PUNICODE_STRING RegistryPath)
{
    ULONG i;
    UNICODE_STRING devName;
    NTSTATUS status;

    UNREFERENCED_PARAMETER(RegistryPath);

    OemCfgFilterReadSeed();
    OemCfgRuntimeInit();
    if (OemCfgFilterSeedValid()) {
        ULONG runtimeSeedLen = 0;
        while (runtimeSeedLen < OEMCFG_SEED_MAX && g_Seed[runtimeSeedLen] != 0) {
            runtimeSeedLen++;
        }
        (void)OemCfgRuntimeApplySharedUserDataFeatures(g_Seed, runtimeSeedLen);
    }
    (void)OemCfgFilterApplyProcessorFeatures; /* SharedUserData patch owned by OemCfgRuntime */
    OemCfgFilterInitCpuSpd();
    {
        /* Keep the shared board-serial derivation linked for host/vector parity
         * (runtime map replacement uses the CfgCtl-derived pairs directly). */
        char probe[4];
        OemCfgFilterDeriveBoardSerial("", probe, sizeof(probe));
    }

    g_DriverObject = DriverObject;
    OemCfgFilterRawCacheReset();
    KeInitializeSpinLock(&g_RawCacheLock);
    OemCfgNetInit();
    OemCfgFilterTrackerInit(&g_AttachTracker);
    KeInitializeSpinLock(&g_AttachTrackLock);
    KeInitializeMutex(&g_AttachMutex, 0);
    KeInitializeSpinLock(&g_RetryLock);
    KeInitializeEvent(&g_RetryWorkIdle, NotificationEvent, TRUE);
    KeInitializeTimerEx(&g_RetryTimer, NotificationTimer);
    KeInitializeDpc(&g_RetryDpc, OemCfgFilterRetryDpc, NULL);

    /* The BYOVD loader never unloads the filter (it stays attached until
     * reboot so cached storage/volume handles never point at deleted filter
     * devices); unload-driver only cleans user-mode state. DriverUnload is
     * provided so a framework/standard unload can unregister notifications,
     * cancel the retry timer, free the work item and delete filter instances. */
    DriverObject->DriverUnload = OemCfgFilterUnload;
    for (i = 0; i <= IRP_MJ_MAXIMUM_FUNCTION; ++i) {
        DriverObject->MajorFunction[i] = OemCfgFilterPassThrough;
    }
    DriverObject->MajorFunction[IRP_MJ_CREATE] = OemCfgFilterDispatchCreateClose;
    DriverObject->MajorFunction[IRP_MJ_CLEANUP] = OemCfgFilterDispatchCreateClose;
    DriverObject->MajorFunction[IRP_MJ_CLOSE] = OemCfgFilterDispatchCreateClose;
    DriverObject->MajorFunction[IRP_MJ_DEVICE_CONTROL] = OemCfgFilterDispatchControl;
    DriverObject->MajorFunction[IRP_MJ_INTERNAL_DEVICE_CONTROL] = OemCfgFilterDispatchControl;
    DriverObject->MajorFunction[IRP_MJ_PNP] = OemCfgFilterDispatchPnp;
    DriverObject->MajorFunction[IRP_MJ_POWER] = OemCfgFilterDispatchPower;
    DriverObject->MajorFunction[IRP_MJ_READ] = OemCfgFilterDispatchRead;
    DriverObject->MajorFunction[IRP_MJ_SYSTEM_CONTROL] = OemCfgFilterDispatchSystemControl;

    {
        WCHAR ctlName[17];
        WCHAR devPrefix[16];
        WCHAR dosPrefix[16];
        OemCfgFilterBuildCtlName(ctlName, (ULONG)(sizeof(ctlName) / sizeof(ctlName[0])));
        OemCfgDecodeWide(devPrefix, (ULONG)(sizeof(devPrefix) / sizeof(devPrefix[0])), kEncDevPrefix, sizeof(kEncDevPrefix));
        OemCfgDecodeWide(dosPrefix, (ULONG)(sizeof(dosPrefix) / sizeof(dosPrefix[0])), kEncDosPrefix, sizeof(kEncDosPrefix));
        OemCfgFilterConcatW(g_CtlDevNameBuf, (ULONG)(sizeof(g_CtlDevNameBuf) / sizeof(g_CtlDevNameBuf[0])), devPrefix, ctlName);
        OemCfgFilterConcatW(g_CtlLinkNameBuf, (ULONG)(sizeof(g_CtlLinkNameBuf) / sizeof(g_CtlLinkNameBuf[0])), dosPrefix, ctlName);
    }
    RtlInitUnicodeString(&devName, g_CtlDevNameBuf);
    status = IoCreateDevice(DriverObject, 0, &devName, FILE_DEVICE_UNKNOWN,
                            FILE_DEVICE_SECURE_OPEN, FALSE, &g_ControlDevice);
    if (NT_SUCCESS(status)) {
        g_ControlDevice->Flags &= ~DO_DEVICE_INITIALIZING;
        RtlInitUnicodeString(&g_ControlSymLink, g_CtlLinkNameBuf);
        status = IoCreateSymbolicLink(&g_ControlSymLink, &devName);
        if (!NT_SUCCESS(status)) {
            IoDeleteDevice(g_ControlDevice);
            g_ControlDevice = NULL;
        }
    }
    if (g_ControlDevice == NULL) {
        return STATUS_UNSUCCESSFUL;
    }

    /* Runtime BYOVD load: scan existing disk names (including >63 up to the
     * bounded initial scan), register for all future GUID_DEVINTERFACE_DISK
     * arrivals (including existing interfaces, which also covers arbitrary
     * disk numbers beyond the scan bound), and attach spaceport if present.
     * Missing spaceport or a failed notification registration enables the
     * coalesced 1s-tick retry worker with a bounded backoff schedule. */
    OemCfgFilterScanDisks(DriverObject, OEMCFG_DISK_SCAN_LIMIT, OEMCFG_ATTACH_SRC_INITIAL);
    status = IoRegisterPlugPlayNotification(
        EventCategoryDeviceInterfaceChange,
        PNPNOTIFY_DEVICE_INTERFACE_INCLUDE_EXISTING_INTERFACES,
        (PVOID)&g_DiskInterfaceGuid,
        DriverObject,
        OemCfgFilterPnpNotify,
        NULL,
        &g_PnpNotifyEntry);
    if (!NT_SUCCESS(status)) g_PnpNotifyEntry = NULL;
    g_Stats.pnp_notify_registered = (g_PnpNotifyEntry != NULL) ? 1u : 0u;
    OemCfgFilterAttachSpaceport(DriverObject, OEMCFG_ATTACH_SRC_INITIAL);
    OemCfgFilterAttachGpuMonitor(DriverObject, OEMCFG_ATTACH_SRC_INITIAL);
    if (g_Stats.spaceport_attached == 0 || g_PnpNotifyEntry == NULL) {
        g_RetryWorkItem = IoAllocateWorkItem(g_ControlDevice);
        if (g_RetryWorkItem != NULL) {
            LARGE_INTEGER due;
            due.QuadPart = -10000000LL; /* relative 1 second, then 1s ticks */
            KeSetTimerEx(&g_RetryTimer, due, 1000, &g_RetryDpc);
        }
    }
    return STATUS_SUCCESS;
}
#endif /* OEMCFG_HOST_TEST */
