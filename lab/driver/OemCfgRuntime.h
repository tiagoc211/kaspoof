// OemCfgRuntime.h - reusable kernel-mode runtime patch/hook component
// (prototype) linked into the manually mapped BYOVD filter image.
//
// Design goals:
//   * DSE stays ON: no service, no boot-start install, no auto-load, no
//     Defender/tamper changes, no network/C2/license code.
//   * Data patches are journaled with expected-byte guards and exact restore.
//   * Inline detours are exact-byte restorable and reject unsafe prologues
//     (control flow, unsupported encodings, out-of-range RIP-relative moves).
//   * Works inside the existing seed-derived control device image; counters
//     are appended to OEMCFG_STATS after the existing V4.5.21 prefix.
#ifndef OEMCFG_RUNTIME_H
#define OEMCFG_RUNTIME_H

/* Fixed-width types independent of CRT/stdint availability in WDK C. */
typedef unsigned char      oemcfg_u8;
typedef unsigned short     oemcfg_u16;
typedef unsigned int       oemcfg_u32;
typedef unsigned long long oemcfg_u64;
typedef int                oemcfg_i32;
typedef long long          oemcfg_i64;

#define OEMCFG_RUNTIME_ABI_VERSION      1u
#define OEMCFG_RUNTIME_STATS_MAGIC      0x52544D48u /* "RTMH" */
#define OEMCFG_RUNTIME_HOOK_MAX         8u
#define OEMCFG_RUNTIME_PATCH_MAX        16u
#define OEMCFG_RUNTIME_FIELD_MAX        64u
#define OEMCFG_RUNTIME_STOLEN_MAX       32u
#define OEMCFG_RUNTIME_TRAMP_MAX        96u
#define OEMCFG_RUNTIME_ABS14_LEN        14u
#define OEMCFG_RUNTIME_PATCH_REL32_LEN  5u
#define OEMCFG_RUNTIME_PATCH_ABS14_LEN  14u

/* Return values (negative errors, 0 OK, 1 already/idempotent). */
#define OEMCFG_RUNTIME_OK               0
#define OEMCFG_RUNTIME_ALREADY          1
#define OEMCFG_RUNTIME_ERR_INVALID     (-1)
#define OEMCFG_RUNTIME_ERR_BOUNDS      (-2)
#define OEMCFG_RUNTIME_ERR_UNSUPPORTED (-3)
#define OEMCFG_RUNTIME_ERR_RANGE       (-4)
#define OEMCFG_RUNTIME_ERR_GUARD       (-5)
#define OEMCFG_RUNTIME_ERR_BUSY        (-6)
#define OEMCFG_RUNTIME_ERR_EMPTY       (-7)
#define OEMCFG_RUNTIME_ERR_FAULT       (-8)
#define OEMCFG_RUNTIME_ERR_SELFTEST    (-9)
#define OEMCFG_RUNTIME_ERR_WMI         (-10)
#define OEMCFG_RUNTIME_ERR_NOTFOUND    (-11)

#define OEMCFG_RUNTIME_PATCH_REQUIRE_EXPECTED 1u

/* SharedUserData (KUSER_SHARED_DATA) ProcessorFeatures: 0x40 BOOLEAN bytes at
 * fixed user offset 0x274 (kernel alias x64 0xFFFFF78000000274). Known PF_*
 * indices 0..45 are semantically significant to IsProcessorFeaturePresent;
 * only the currently-unused trailing 18 bytes (46..63) are derived so the
 * EAC kernel hash changes without changing defined feature answers. */
#define OEMCFG_RUNTIME_PROCESSOR_FEATURE_LEN 64u
#define OEMCFG_RUNTIME_PROCESSOR_FEATURE_KNOWN 46u

#define OEMCFG_RUNTIME_INSN_RIPREL    0x1u
#define OEMCFG_RUNTIME_INSN_CONTROL   0x2u
#define OEMCFG_RUNTIME_INSN_UNSUPPORTED 0x4u
#define OEMCFG_RUNTIME_INSN_RELBANCH  0x8u

#define OEMCFG_RUNTIME_PATCH_KIND_REL32  1u
#define OEMCFG_RUNTIME_PATCH_KIND_ABS14  2u

/* Runtime counters appended to OEMCFG_STATS (order mirrored in
 * OemCfgLoader.cpp; the existing stats prefix is never reordered). */
typedef struct OEMCFG_RUNTIME_STATS {
    oemcfg_u32 magic;
    oemcfg_u32 version;
    oemcfg_u32 arch_supported;
    oemcfg_u32 selftest_ok;
    oemcfg_u32 selftest_hook_ok;
    oemcfg_u32 selftest_patch_ok;
    oemcfg_u32 resolver_ok;
    oemcfg_u32 hooks_installed;
    oemcfg_u32 hooks_removed;
    oemcfg_u32 hooks_active;
    oemcfg_u32 patches_applied;
    oemcfg_u32 patches_restored;
    oemcfg_u32 patches_active;
    oemcfg_u32 guard_rejects;
    oemcfg_u32 restore_all_ok;
    oemcfg_u32 last_status;
} OEMCFG_RUNTIME_STATS;

typedef struct OEMCFG_RUNTIME_INSN {
    oemcfg_u32 length;
    oemcfg_u32 flags;
    oemcfg_u32 disp_offset;
    oemcfg_u32 disp_size;
} OEMCFG_RUNTIME_INSN;

typedef struct OEMCFG_RUNTIME_HOOK_PLAN {
    oemcfg_u32 patch_kind;
    oemcfg_u32 stolen_length;
    oemcfg_u32 patch_length;
    oemcfg_u32 trampoline_length;
    oemcfg_u32 insn_count;
    oemcfg_u32 reserved;
    oemcfg_u8 patch[OEMCFG_RUNTIME_STOLEN_MAX];
    oemcfg_u8 trampoline[OEMCFG_RUNTIME_TRAMP_MAX];
} OEMCFG_RUNTIME_HOOK_PLAN;

typedef struct OEMCFG_RUNTIME_PATCH {
    oemcfg_u64 address;
    oemcfg_u32 length;
    oemcfg_u32 flags;
    oemcfg_u32 state; /* 0 free, 1 active */
    oemcfg_u32 reserved;
    oemcfg_u8 expected[OEMCFG_RUNTIME_FIELD_MAX];
    oemcfg_u8 replacement[OEMCFG_RUNTIME_FIELD_MAX];
    oemcfg_u8 original[OEMCFG_RUNTIME_FIELD_MAX];
} OEMCFG_RUNTIME_PATCH;

/* Pure host-testable planning/decoding/journal helpers (also linked in
 * kernel). */
int OemCfgRuntimeDecodeX64Insn(const oemcfg_u8 *code, oemcfg_u32 max_len,
                               OEMCFG_RUNTIME_INSN *out);
int OemCfgRuntimeBuildHookPlan(const oemcfg_u8 *target_bytes, oemcfg_u32 target_len,
                               oemcfg_u64 target_addr, oemcfg_u64 detour_addr,
                               oemcfg_u64 trampoline_addr,
                               OEMCFG_RUNTIME_HOOK_PLAN *out);
int OemCfgRuntimePatchPrepare(OEMCFG_RUNTIME_PATCH *patch, const oemcfg_u8 *target,
                              const oemcfg_u8 *replacement, const oemcfg_u8 *expected,
                              oemcfg_u32 length, oemcfg_u32 flags);
int OemCfgRuntimePatchRestoreBytes(OEMCFG_RUNTIME_PATCH *patch, oemcfg_u8 *target);
int OemCfgRuntimeValidateProcessorFeatures(const oemcfg_u8 *features, oemcfg_u32 length);
int OemCfgRuntimeDeriveProcessorFeatures(const oemcfg_u8 *orig, const char *seed,
                                         oemcfg_u32 seed_len, oemcfg_u8 *out);

/* Kernel API (compiled into OemCfgFilter.sys). */
void OemCfgRuntimeInit(void);
void OemCfgRuntimeShutdown(void);
void OemCfgRuntimeGetStats(OEMCFG_RUNTIME_STATS *out);
int OemCfgRuntimeRestoreAll(void);
void *OemCfgRuntimeResolveExport(const char *module_leaf, const char *export_name);
int OemCfgRuntimeHookInstall(void *target, void *detour, void **out_trampoline);
int OemCfgRuntimeHookRemove(void *target);
int OemCfgRuntimeDataPatchApply(void *target, const void *replacement,
                                const void *expected, oemcfg_u32 length,
                                oemcfg_u32 flags);
int OemCfgRuntimeDataPatchRestore(void *target);
void *OemCfgRuntimeSharedUserDataFeatures(void);
int OemCfgRuntimeApplySharedUserDataFeatures(const char *seed, oemcfg_u32 seed_len);
int OemCfgRuntimeRestoreSharedUserDataFeatures(void);
int OemCfgRuntimeWmiQueryAll(const void *class_guid, void *out_buffer,
                             oemcfg_u32 in_size, oemcfg_u32 *out_size);
int OemCfgRuntimeHookInstallExport(const char *module_leaf, const char *export_name,
                                   void *detour, void **out_trampoline);

#endif /* OEMCFG_RUNTIME_H */
