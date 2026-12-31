// OemCfgRuntime.c - reusable kernel-mode runtime patch/hook component
// (prototype) for the BYOVD-loaded OemCfgFilter image.
//
// Scope:
//   * Pure x64 instruction-length/relocation planner + inline detour patch
//     builder (rel32 preferred when detour is within +/-2 GiB, otherwise a
//     14-byte absolute indirect jump, no register clobber).
//   * Journaled kernel data-patch engine with expected-byte guard, exact
//     original snapshot and confirmation-guarded restore.
//   * Kernel-side install/remove/restore-all using a writable MDL alias and a
//     KeIpiGenericCall cross-processor barrier; no PatchGuard-protected
//     kernel text is targeted.
//   * Self-test at init (hooks a private test function, calls through both the
//     detour and trampoline, verifies exact restore; applies/guards/restores a
//     private data buffer).
//   * PE export resolver (ZwQuerySystemInformation + ntoskrnl export walk) so
//     follow-up NDIS/WMI/GPU/SMBus/ACPI hooks can resolve targets by module
//     leaf + export name without adding service registrations.
//
// Explicit non-goals / impossible surfaces: CPUID cannot be intercepted from
// a kernel driver (it is an unprivileged user instruction and would require a
// hypervisor/SMM/firmware); PatchGuard-protected core kernel text/tables are
// never patched. See docs/kernel-runtime-hooks.md for the feasibility matrix.

#include "OemCfgRuntime.h"

#ifndef OEMCFG_HOST_TEST
#include <ntddk.h>
#include <ntimage.h>
#include <wmistr.h>
#ifndef WMIGUID_QUERY
#define WMIGUID_QUERY 0x00000001u
#endif
NTKERNELAPI NTSTATUS NTAPI ZwQuerySystemInformation(ULONG SystemInformationClass,
                                                    PVOID SystemInformation,
                                                    ULONG SystemInformationLength,
                                                    PULONG ReturnLength);
#define OEMCFG_RT_RANGE_START 0xFFFF800000000000ULL
#endif

/* ------------------------------------------------------------------------- */
/* Pure helpers (host + kernel)                                              */
/* ------------------------------------------------------------------------- */

static void OemCfgRtZero(void *dst, oemcfg_u32 len)
{
    oemcfg_u8 *p = (oemcfg_u8 *)dst;
    oemcfg_u32 i;
    for (i = 0; i < len; ++i) p[i] = 0;
}

static void OemCfgRtCopy(void *dst, const void *src, oemcfg_u32 len)
{
    oemcfg_u8 *d = (oemcfg_u8 *)dst;
    const oemcfg_u8 *s = (const oemcfg_u8 *)src;
    oemcfg_u32 i;
    for (i = 0; i < len; ++i) d[i] = s[i];
}

static int OemCfgRtEqual(const void *a, const void *b, oemcfg_u32 len)
{
    const oemcfg_u8 *pa = (const oemcfg_u8 *)a;
    const oemcfg_u8 *pb = (const oemcfg_u8 *)b;
    oemcfg_u32 i;
    for (i = 0; i < len; ++i) {
        if (pa[i] != pb[i]) return 0;
    }
    return 1;
}

static oemcfg_u32 OemCfgRtRdU32(const oemcfg_u8 *p)
{
    return ((oemcfg_u32)p[0]) |
           ((oemcfg_u32)p[1] << 8) |
           ((oemcfg_u32)p[2] << 16) |
           ((oemcfg_u32)p[3] << 24);
}

static oemcfg_i32 OemCfgRtRdI32(const oemcfg_u8 *p)
{
    return (oemcfg_i32)OemCfgRtRdU32(p);
}

static void OemCfgRtWrU32(oemcfg_u8 *p, oemcfg_u32 v)
{
    p[0] = (oemcfg_u8)(v & 0xFFu);
    p[1] = (oemcfg_u8)((v >> 8) & 0xFFu);
    p[2] = (oemcfg_u8)((v >> 16) & 0xFFu);
    p[3] = (oemcfg_u8)((v >> 24) & 0xFFu);
}

static void OemCfgRtWrU64(oemcfg_u8 *p, oemcfg_u64 v)
{
    oemcfg_u32 i;
    for (i = 0; i < 8; ++i) p[i] = (oemcfg_u8)((v >> (i * 8)) & 0xFFu);
}

static int OemCfgRtFitsI32(oemcfg_i64 v)
{
    return v >= (-2147483647LL - 1LL) && v <= 2147483647LL;
}

static oemcfg_u32 OemCfgRtInsnFlags;
static oemcfg_u32 OemCfgRtInsnDispOff;
static oemcfg_u32 OemCfgRtInsnDispSize;

/* Parse ModRM/SIB/displacement at *pos. Updates displacement metadata. */
static int OemCfgRtParseModRm(const oemcfg_u8 *code, oemcfg_u32 max_len,
                              oemcfg_u32 *pos, oemcfg_u32 *modrm_out)
{
    oemcfg_u32 modrm, mod, rm, sib, base, disp_size = 0;
    int rip_rel = 0;
    if (*pos >= max_len) return OEMCFG_RUNTIME_ERR_BOUNDS;
    modrm = code[*pos];
    *pos += 1;
    if (modrm_out) *modrm_out = modrm;
    mod = (modrm >> 6) & 3u;
    rm = modrm & 7u;
    if (mod == 3u) return OEMCFG_RUNTIME_OK;
    if (rm == 4u) {
        if (*pos >= max_len) return OEMCFG_RUNTIME_ERR_BOUNDS;
        sib = code[*pos];
        *pos += 1;
        base = sib & 7u;
        if (mod == 0u && base == 5u) disp_size = 4u;
        else if (mod == 1u) disp_size = 1u;
        else if (mod == 2u) disp_size = 4u;
    } else if (mod == 0u && rm == 5u) {
        disp_size = 4u;
        rip_rel = 1;
    } else if (mod == 1u) {
        disp_size = 1u;
    } else if (mod == 2u) {
        disp_size = 4u;
    }
    if (disp_size != 0) {
        if (disp_size > max_len - *pos) return OEMCFG_RUNTIME_ERR_BOUNDS;
        if (rip_rel) {
            OemCfgRtInsnFlags |= OEMCFG_RUNTIME_INSN_RIPREL;
            OemCfgRtInsnDispOff = *pos;
            OemCfgRtInsnDispSize = 4u;
        }
        *pos += disp_size;
    }
    return OEMCFG_RUNTIME_OK;
}

static int OemCfgRtSkipImm(const oemcfg_u8 *code, oemcfg_u32 max_len,
                           oemcfg_u32 *pos, oemcfg_u32 n)
{
    (void)code;
    if (n > max_len - *pos) return OEMCFG_RUNTIME_ERR_BOUNDS;
    *pos += n;
    return OEMCFG_RUNTIME_OK;
}

/* Decode one x64 instruction length and classify prologue-relevant flags.
 * This is intentionally a strict subset: VEX/EVEX and rare/invalid legacy
 * encodings return UNSUPPORTED so the hook planner fails closed instead of
 * splitting instructions. */
int OemCfgRuntimeDecodeX64Insn(const oemcfg_u8 *code, oemcfg_u32 max_len,
                               OEMCFG_RUNTIME_INSN *out)
{
    oemcfg_u32 pos = 0, b, rex = 0, rex_w = 0, opsize16 = 0, addr32 = 0;
    oemcfg_u32 modrm = 0, reg = 0, imm = 0, flags = 0;
    int rc, has_modrm = 0;

    if (out == 0) return OEMCFG_RUNTIME_ERR_INVALID;
    OemCfgRtZero(out, (oemcfg_u32)sizeof(*out));
    if (code == 0) return OEMCFG_RUNTIME_ERR_INVALID;
    if (max_len == 0) return OEMCFG_RUNTIME_ERR_BOUNDS;

    OemCfgRtInsnFlags = 0;
    OemCfgRtInsnDispOff = 0;
    OemCfgRtInsnDispSize = 0;

    for (;;) {
        if (pos >= max_len) return OEMCFG_RUNTIME_ERR_BOUNDS;
        b = code[pos];
        if (b == 0xF0u || b == 0xF2u || b == 0xF3u ||
            b == 0x2Eu || b == 0x36u || b == 0x3Eu || b == 0x26u ||
            b == 0x64u || b == 0x65u) {
            pos += 1u;
            continue;
        }
        if (b == 0x66u) { opsize16 = 1u; pos += 1u; continue; }
        if (b == 0x67u) { addr32 = 1u; pos += 1u; continue; }
        if (b >= 0x40u && b <= 0x4Fu) {
            rex = b;
            rex_w = (b & 0x08u) ? 1u : 0u;
            pos += 1u;
            continue;
        }
        break;
    }
    (void)rex;
    if (pos >= max_len) return OEMCFG_RUNTIME_ERR_BOUNDS;
    if (pos >= 15u) return OEMCFG_RUNTIME_ERR_UNSUPPORTED;
    b = code[pos++];

    if (b == 0xC4u || b == 0xC5u || b == 0x62u) return OEMCFG_RUNTIME_ERR_UNSUPPORTED;

    if (b == 0x0Fu) {
        oemcfg_u32 b2;
        if (pos >= max_len) return OEMCFG_RUNTIME_ERR_BOUNDS;
        b2 = code[pos++];
        if (b2 >= 0x80u && b2 <= 0x8Fu) {
            flags |= OEMCFG_RUNTIME_INSN_CONTROL | OEMCFG_RUNTIME_INSN_RELBANCH;
            imm = 4u;
        } else if (b2 == 0x38u || b2 == 0x3Au) {
            return OEMCFG_RUNTIME_ERR_UNSUPPORTED;
        } else if (b2 == 0x0Fu) {
            has_modrm = 1;
            rc = OemCfgRtParseModRm(code, max_len, &pos, &modrm);
            if (rc != OEMCFG_RUNTIME_OK) return rc;
            imm = 1u;
        } else if ((b2 >= 0x70u && b2 <= 0x73u) || b2 == 0xA4u || b2 == 0xACu ||
                   b2 == 0xBAu || b2 == 0xC2u || b2 == 0xC4u || b2 == 0xC5u ||
                   b2 == 0xC6u) {
            has_modrm = 1;
            rc = OemCfgRtParseModRm(code, max_len, &pos, &modrm);
            if (rc != OEMCFG_RUNTIME_OK) return rc;
            imm = 1u;
        } else if ((b2 <= 0x03u) || b2 == 0x0Du ||
                   (b2 >= 0x10u && b2 <= 0x2Fu) ||
                   (b2 >= 0x40u && b2 <= 0x6Fu) ||
                   (b2 >= 0x74u && b2 <= 0x76u) ||
                   (b2 >= 0x78u && b2 <= 0x79u) ||
                   (b2 >= 0x7Cu && b2 <= 0x7Fu) ||
                   (b2 >= 0x90u && b2 <= 0x9Fu) ||
                   b2 == 0xA3u || b2 == 0xA5u || b2 == 0xABu ||
                   (b2 >= 0xADu && b2 <= 0xAFu) ||
                   (b2 >= 0xB0u && b2 <= 0xB9u) ||
                   (b2 >= 0xBBu && b2 <= 0xC1u) ||
                   b2 == 0xC3u || b2 == 0xC7u ||
                   (b2 >= 0xD0u)) {
            has_modrm = 1;
            rc = OemCfgRtParseModRm(code, max_len, &pos, &modrm);
            if (rc != OEMCFG_RUNTIME_OK) return rc;
            if (b2 == 0x0Bu) flags |= OEMCFG_RUNTIME_INSN_CONTROL;
        } else if (b2 == 0x05u || b2 == 0x06u || b2 == 0x07u ||
                   b2 == 0x08u || b2 == 0x09u || b2 == 0x0Bu ||
                   b2 == 0x0Eu || (b2 >= 0x30u && b2 <= 0x35u) ||
                   b2 == 0x37u || b2 == 0x77u ||
                   b2 == 0xA0u || b2 == 0xA1u || b2 == 0xA2u ||
                   b2 == 0xA8u || b2 == 0xA9u || b2 == 0xAAu ||
                   (b2 >= 0xC8u && b2 <= 0xCFu)) {
            if (b2 == 0x05u || b2 == 0x07u || b2 == 0x0Bu ||
                b2 == 0x34u || b2 == 0x35u) flags |= OEMCFG_RUNTIME_INSN_CONTROL;
        } else {
            return OEMCFG_RUNTIME_ERR_UNSUPPORTED;
        }
    } else if (b <= 0x3Du) {
        oemcfg_u32 idx = b & 7u;
        if (idx > 5u) return OEMCFG_RUNTIME_ERR_UNSUPPORTED;
        if (idx <= 3u) {
            has_modrm = 1;
            rc = OemCfgRtParseModRm(code, max_len, &pos, &modrm);
            if (rc != OEMCFG_RUNTIME_OK) return rc;
        } else if (idx == 4u) {
            imm = 1u;
        } else {
            imm = opsize16 ? 2u : 4u;
        }
    } else if (b >= 0x50u && b <= 0x5Fu) {
        /* push/pop reg */
    } else if (b == 0x60u || b == 0x61u) {
        return OEMCFG_RUNTIME_ERR_UNSUPPORTED;
    } else if (b == 0x63u) {
        has_modrm = 1;
        rc = OemCfgRtParseModRm(code, max_len, &pos, &modrm);
        if (rc != OEMCFG_RUNTIME_OK) return rc;
    } else if (b == 0x68u) {
        imm = opsize16 ? 2u : 4u;
    } else if (b == 0x69u) {
        has_modrm = 1;
        rc = OemCfgRtParseModRm(code, max_len, &pos, &modrm);
        if (rc != OEMCFG_RUNTIME_OK) return rc;
        imm = opsize16 ? 2u : 4u;
    } else if (b == 0x6Au) {
        imm = 1u;
    } else if (b == 0x6Bu) {
        has_modrm = 1;
        rc = OemCfgRtParseModRm(code, max_len, &pos, &modrm);
        if (rc != OEMCFG_RUNTIME_OK) return rc;
        imm = 1u;
    } else if (b >= 0x6Cu && b <= 0x6Fu) {
        /* ins/outs */
    } else if (b >= 0x70u && b <= 0x7Fu) {
        flags |= OEMCFG_RUNTIME_INSN_CONTROL | OEMCFG_RUNTIME_INSN_RELBANCH;
        imm = 1u;
    } else if (b == 0x80u || b == 0x83u) {
        has_modrm = 1;
        rc = OemCfgRtParseModRm(code, max_len, &pos, &modrm);
        if (rc != OEMCFG_RUNTIME_OK) return rc;
        imm = 1u;
    } else if (b == 0x81u) {
        has_modrm = 1;
        rc = OemCfgRtParseModRm(code, max_len, &pos, &modrm);
        if (rc != OEMCFG_RUNTIME_OK) return rc;
        imm = opsize16 ? 2u : 4u;
    } else if (b == 0x82u) {
        return OEMCFG_RUNTIME_ERR_UNSUPPORTED;
    } else if (b >= 0x84u && b <= 0x8Fu) {
        has_modrm = 1;
        rc = OemCfgRtParseModRm(code, max_len, &pos, &modrm);
        if (rc != OEMCFG_RUNTIME_OK) return rc;
    } else if (b >= 0x90u && b <= 0x9Fu) {
        /* nop/xchg/cbw/cwd/pushf/popf/sahf/lahf */
        if (b == 0x9Au) return OEMCFG_RUNTIME_ERR_UNSUPPORTED; /* far call invalid in x64 */
    } else if (b >= 0xA0u && b <= 0xA3u) {
        imm = addr32 ? 4u : 8u;
    } else if (b >= 0xA4u && b <= 0xA7u) {
        /* movs/cmps */
    } else if (b == 0xA8u) {
        imm = 1u;
    } else if (b == 0xA9u) {
        imm = opsize16 ? 2u : 4u;
    } else if (b >= 0xAAu && b <= 0xAFu) {
        /* stos/lods/scas */
    } else if (b >= 0xB0u && b <= 0xB7u) {
        imm = 1u;
    } else if (b >= 0xB8u && b <= 0xBFu) {
        imm = rex_w ? 8u : (opsize16 ? 2u : 4u);
    } else if (b == 0xC0u || b == 0xC1u) {
        has_modrm = 1;
        rc = OemCfgRtParseModRm(code, max_len, &pos, &modrm);
        if (rc != OEMCFG_RUNTIME_OK) return rc;
        imm = 1u;
    } else if (b == 0xC2u) {
        flags |= OEMCFG_RUNTIME_INSN_CONTROL;
        imm = 2u;
    } else if (b == 0xC3u) {
        flags |= OEMCFG_RUNTIME_INSN_CONTROL;
    } else if (b == 0xC6u) {
        has_modrm = 1;
        rc = OemCfgRtParseModRm(code, max_len, &pos, &modrm);
        if (rc != OEMCFG_RUNTIME_OK) return rc;
        imm = 1u;
    } else if (b == 0xC7u) {
        has_modrm = 1;
        rc = OemCfgRtParseModRm(code, max_len, &pos, &modrm);
        if (rc != OEMCFG_RUNTIME_OK) return rc;
        imm = opsize16 ? 2u : 4u;
    } else if (b == 0xC8u) {
        imm = 3u;
    } else if (b == 0xC9u) {
        /* leave */
    } else if (b == 0xCAu || b == 0xCBu || b == 0xCCu || b == 0xCEu || b == 0xCFu) {
        flags |= OEMCFG_RUNTIME_INSN_CONTROL;
    } else if (b == 0xCDu) {
        flags |= OEMCFG_RUNTIME_INSN_CONTROL;
        imm = 1u;
    } else if (b >= 0xD0u && b <= 0xD3u) {
        has_modrm = 1;
        rc = OemCfgRtParseModRm(code, max_len, &pos, &modrm);
        if (rc != OEMCFG_RUNTIME_OK) return rc;
    } else if (b >= 0xD4u && b <= 0xD6u) {
        return OEMCFG_RUNTIME_ERR_UNSUPPORTED;
    } else if (b == 0xD7u) {
        /* xlat */
    } else if (b >= 0xD8u && b <= 0xDFu) {
        has_modrm = 1;
        rc = OemCfgRtParseModRm(code, max_len, &pos, &modrm);
        if (rc != OEMCFG_RUNTIME_OK) return rc;
    } else if (b >= 0xE0u && b <= 0xE3u) {
        flags |= OEMCFG_RUNTIME_INSN_CONTROL | OEMCFG_RUNTIME_INSN_RELBANCH;
        imm = 1u;
    } else if (b >= 0xE4u && b <= 0xE7u) {
        imm = 1u;
    } else if (b == 0xE8u || b == 0xE9u) {
        flags |= OEMCFG_RUNTIME_INSN_CONTROL | OEMCFG_RUNTIME_INSN_RELBANCH;
        imm = 4u;
    } else if (b == 0xEAu) {
        return OEMCFG_RUNTIME_ERR_UNSUPPORTED;
    } else if (b == 0xEBu) {
        flags |= OEMCFG_RUNTIME_INSN_CONTROL | OEMCFG_RUNTIME_INSN_RELBANCH;
        imm = 1u;
    } else if (b >= 0xECu && b <= 0xEFu) {
        /* in/out dx */
    } else if (b == 0xF1u || b == 0xF4u) {
        flags |= OEMCFG_RUNTIME_INSN_CONTROL;
    } else if (b == 0xF5u) {
        /* cmc */
    } else if (b == 0xF6u || b == 0xF7u) {
        has_modrm = 1;
        rc = OemCfgRtParseModRm(code, max_len, &pos, &modrm);
        if (rc != OEMCFG_RUNTIME_OK) return rc;
        reg = (modrm >> 3) & 7u;
        if (reg == 0u || reg == 1u) {
            imm = (b == 0xF6u) ? 1u : (opsize16 ? 2u : 4u);
        }
    } else if (b >= 0xF8u && b <= 0xFDu) {
        /* clc/stc/cli/sti/cld/std */
    } else if (b == 0xFEu) {
        has_modrm = 1;
        rc = OemCfgRtParseModRm(code, max_len, &pos, &modrm);
        if (rc != OEMCFG_RUNTIME_OK) return rc;
    } else if (b == 0xFFu) {
        has_modrm = 1;
        rc = OemCfgRtParseModRm(code, max_len, &pos, &modrm);
        if (rc != OEMCFG_RUNTIME_OK) return rc;
        reg = (modrm >> 3) & 7u;
        if (reg == 2u || reg == 3u || reg == 4u || reg == 5u) {
            flags |= OEMCFG_RUNTIME_INSN_CONTROL;
        }
    } else {
        return OEMCFG_RUNTIME_ERR_UNSUPPORTED;
    }

    if (has_modrm) {
        (void)modrm;
    }
    if (imm != 0) {
        rc = OemCfgRtSkipImm(code, max_len, &pos, imm);
        if (rc != OEMCFG_RUNTIME_OK) return rc;
    }
    if (pos > 15u) return OEMCFG_RUNTIME_ERR_UNSUPPORTED;

    out->length = pos;
    out->flags = OemCfgRtInsnFlags | flags;
    out->disp_offset = OemCfgRtInsnDispOff;
    out->disp_size = OemCfgRtInsnDispSize;
    return OEMCFG_RUNTIME_OK;
}

int OemCfgRuntimeBuildHookPlan(const oemcfg_u8 *target_bytes, oemcfg_u32 target_len,
                               oemcfg_u64 target_addr, oemcfg_u64 detour_addr,
                               oemcfg_u64 trampoline_addr,
                               OEMCFG_RUNTIME_HOOK_PLAN *out)
{
    oemcfg_u32 starts[OEMCFG_RUNTIME_STOLEN_MAX];
    oemcfg_u32 lengths[OEMCFG_RUNTIME_STOLEN_MAX];
    oemcfg_u32 iflags[OEMCFG_RUNTIME_STOLEN_MAX];
    oemcfg_u32 count = 0, pos = 0, min_patch, stolen, patch_kind, i, tpos = 0;
    oemcfg_i64 delta;
    OEMCFG_RUNTIME_INSN insn;

    if (out == 0) return OEMCFG_RUNTIME_ERR_INVALID;
    OemCfgRtZero(out, (oemcfg_u32)sizeof(*out));
    if (target_bytes == 0 || target_addr == 0 || detour_addr == 0 || trampoline_addr == 0) {
        return OEMCFG_RUNTIME_ERR_INVALID;
    }
    if (target_len == 0) return OEMCFG_RUNTIME_ERR_BOUNDS;

    delta = (oemcfg_i64)(detour_addr - (target_addr + OEMCFG_RUNTIME_PATCH_REL32_LEN));
    if (OemCfgRtFitsI32(delta)) {
        patch_kind = OEMCFG_RUNTIME_PATCH_KIND_REL32;
        min_patch = OEMCFG_RUNTIME_PATCH_REL32_LEN;
    } else {
        patch_kind = OEMCFG_RUNTIME_PATCH_KIND_ABS14;
        min_patch = OEMCFG_RUNTIME_PATCH_ABS14_LEN;
    }

    while (pos < min_patch) {
        int rc;
        if (count >= OEMCFG_RUNTIME_STOLEN_MAX) return OEMCFG_RUNTIME_ERR_RANGE;
        if (pos >= target_len) return OEMCFG_RUNTIME_ERR_BOUNDS;
        rc = OemCfgRuntimeDecodeX64Insn(target_bytes + pos, target_len - pos, &insn);
        if (rc != OEMCFG_RUNTIME_OK) return rc;
        if ((insn.flags & OEMCFG_RUNTIME_INSN_CONTROL) != 0 ||
            (insn.flags & OEMCFG_RUNTIME_INSN_UNSUPPORTED) != 0) {
            return OEMCFG_RUNTIME_ERR_UNSUPPORTED;
        }
        if (insn.length == 0 || insn.length > OEMCFG_RUNTIME_STOLEN_MAX) {
            return OEMCFG_RUNTIME_ERR_UNSUPPORTED;
        }
        if (pos + insn.length > OEMCFG_RUNTIME_STOLEN_MAX) {
            return OEMCFG_RUNTIME_ERR_RANGE;
        }
        starts[count] = pos;
        lengths[count] = insn.length;
        iflags[count] = insn.flags;
        count++;
        pos += insn.length;
    }
    stolen = pos;
    if (stolen < min_patch || stolen > OEMCFG_RUNTIME_STOLEN_MAX) {
        return OEMCFG_RUNTIME_ERR_RANGE;
    }

    /* Build trampoline: copy stolen instructions, relocate RIP-relative
     * displacement when present, then append an absolute indirect jump back
     * to target + stolen (no register clobber). */
    for (i = 0; i < count; ++i) {
        oemcfg_u32 slen = lengths[i];
        if (tpos + slen + OEMCFG_RUNTIME_ABS14_LEN > OEMCFG_RUNTIME_TRAMP_MAX) {
            return OEMCFG_RUNTIME_ERR_RANGE;
        }
        OemCfgRtCopy(out->trampoline + tpos, target_bytes + starts[i], slen);
        if ((iflags[i] & OEMCFG_RUNTIME_INSN_RIPREL) != 0) {
            OEMCFG_RUNTIME_INSN tmp;
            oemcfg_u32 disp_off, disp_pos;
            oemcfg_i32 disp;
            oemcfg_i64 abs_target, new_disp;
            int drc = OemCfgRuntimeDecodeX64Insn(target_bytes + starts[i], slen, &tmp);
            if (drc != OEMCFG_RUNTIME_OK || tmp.disp_size != 4u ||
                tmp.disp_offset + 4u > slen) {
                return OEMCFG_RUNTIME_ERR_UNSUPPORTED;
            }
            disp_off = tmp.disp_offset;
            disp_pos = tpos + disp_off;
            disp = OemCfgRtRdI32(target_bytes + starts[i] + disp_off);
            abs_target = (oemcfg_i64)(target_addr + starts[i] + slen) + (oemcfg_i64)disp;
            new_disp = abs_target - (oemcfg_i64)(trampoline_addr + tpos + slen);
            if (!OemCfgRtFitsI32(new_disp)) return OEMCFG_RUNTIME_ERR_RANGE;
            OemCfgRtWrU32(out->trampoline + disp_pos, (oemcfg_u32)(oemcfg_i32)new_disp);
        }
        tpos += slen;
    }
    /* Absolute indirect jump: FF 25 00 00 00 00 <u64 target+stolen> */
    out->trampoline[tpos + 0] = 0xFFu;
    out->trampoline[tpos + 1] = 0x25u;
    OemCfgRtWrU32(out->trampoline + tpos + 2, 0u);
    OemCfgRtWrU64(out->trampoline + tpos + 6, target_addr + (oemcfg_u64)stolen);
    tpos += OEMCFG_RUNTIME_ABS14_LEN;

    out->patch_kind = patch_kind;
    out->stolen_length = stolen;
    out->patch_length = stolen; /* patch fills stolen instruction bytes */
    out->trampoline_length = tpos;
    out->insn_count = count;
    if (patch_kind == OEMCFG_RUNTIME_PATCH_KIND_REL32) {
        oemcfg_i64 rel = (oemcfg_i64)(detour_addr - (target_addr + OEMCFG_RUNTIME_PATCH_REL32_LEN));
        out->patch[0] = 0xE9u;
        OemCfgRtWrU32(out->patch + 1, (oemcfg_u32)(oemcfg_i32)rel);
        for (i = OEMCFG_RUNTIME_PATCH_REL32_LEN; i < stolen; ++i) out->patch[i] = 0x90u;
    } else {
        out->patch[0] = 0xFFu;
        out->patch[1] = 0x25u;
        OemCfgRtWrU32(out->patch + 2, 0u);
        OemCfgRtWrU64(out->patch + 6, detour_addr);
        for (i = OEMCFG_RUNTIME_PATCH_ABS14_LEN; i < stolen; ++i) out->patch[i] = 0x90u;
    }
    return OEMCFG_RUNTIME_OK;
}

int OemCfgRuntimePatchPrepare(OEMCFG_RUNTIME_PATCH *patch, const oemcfg_u8 *target,
                              const oemcfg_u8 *replacement, const oemcfg_u8 *expected,
                              oemcfg_u32 length, oemcfg_u32 flags)
{
    if (patch == 0) return OEMCFG_RUNTIME_ERR_INVALID;
    if (patch->state != 0u) return OEMCFG_RUNTIME_ERR_BUSY;
    if (target == 0 || replacement == 0 || length == 0 ||
        length > OEMCFG_RUNTIME_FIELD_MAX) {
        return OEMCFG_RUNTIME_ERR_INVALID;
    }
    if ((flags & OEMCFG_RUNTIME_PATCH_REQUIRE_EXPECTED) != 0 && expected == 0) {
        return OEMCFG_RUNTIME_ERR_INVALID;
    }
    if ((flags & OEMCFG_RUNTIME_PATCH_REQUIRE_EXPECTED) != 0 &&
        !OemCfgRtEqual(target, expected, length)) {
        return OEMCFG_RUNTIME_ERR_GUARD;
    }
    OemCfgRtZero(patch, (oemcfg_u32)sizeof(*patch));
    OemCfgRtCopy(patch->original, target, length);
    OemCfgRtCopy(patch->replacement, replacement, length);
    if (expected != 0) OemCfgRtCopy(patch->expected, expected, length);
    patch->length = length;
    patch->flags = flags;
    patch->state = 1u;
    return OEMCFG_RUNTIME_OK;
}

int OemCfgRuntimePatchRestoreBytes(OEMCFG_RUNTIME_PATCH *patch, oemcfg_u8 *target)
{
    if (patch == 0 || target == 0) return OEMCFG_RUNTIME_ERR_INVALID;
    if (patch->state != 1u) return OEMCFG_RUNTIME_ERR_EMPTY;
    if (OemCfgRtEqual(target, patch->original, patch->length)) {
        patch->state = 0u;
        return OEMCFG_RUNTIME_ALREADY;
    }
    if (!OemCfgRtEqual(target, patch->replacement, patch->length)) {
        return OEMCFG_RUNTIME_ERR_GUARD;
    }
    OemCfgRtCopy(target, patch->original, patch->length);
    patch->state = 0u;
    return OEMCFG_RUNTIME_OK;
}

static oemcfg_u64 OemCfgRuntimeMix64(oemcfg_u64 z)
{
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
    return z ^ (z >> 31);
}

int OemCfgRuntimeValidateProcessorFeatures(const oemcfg_u8 *features, oemcfg_u32 length)
{
    oemcfg_u32 i;
    if (features == 0 || length != OEMCFG_RUNTIME_PROCESSOR_FEATURE_LEN) {
        return OEMCFG_RUNTIME_ERR_INVALID;
    }
    for (i = 0; i < length; ++i) {
        if (features[i] > 1u) return OEMCFG_RUNTIME_ERR_INVALID;
    }
    return OEMCFG_RUNTIME_OK;
}

/* Deterministically derive a seed-specific SharedUserData ProcessorFeatures
 * image. Defined PF_* indices 0..45 are preserved byte-for-byte (their values
 * are used by IsProcessorFeaturePresent); only the currently unused trailing
 * 18 BOOLEAN bytes are derived 0/1 values, and at least one byte always
 * differs from the original so the EAC hash over 0x40 bytes changes. */
int OemCfgRuntimeDeriveProcessorFeatures(const oemcfg_u8 *orig, const char *seed,
                                         oemcfg_u32 seed_len, oemcfg_u8 *out)
{
    static const char kDomain[] = "hwidlab/runtime/v1/processor-features:";
    oemcfg_u64 state = 0xCBF29CE484222325ULL;
    oemcfg_u32 i;
    int same = 1;
    int rc;

    if (orig == 0 || seed == 0 || out == 0 || seed_len == 0 || seed_len > 63u) {
        return OEMCFG_RUNTIME_ERR_INVALID;
    }
    rc = OemCfgRuntimeValidateProcessorFeatures(orig, OEMCFG_RUNTIME_PROCESSOR_FEATURE_LEN);
    if (rc != OEMCFG_RUNTIME_OK) return rc;

    for (i = 0; i < OEMCFG_RUNTIME_PROCESSOR_FEATURE_KNOWN; ++i) out[i] = orig[i];
    for (i = 0; kDomain[i] != 0; ++i) {
        state ^= (oemcfg_u64)(oemcfg_u8)kDomain[i];
        state *= 0x100000001B3ULL;
    }
    for (i = 0; i < seed_len; ++i) {
        state ^= (oemcfg_u64)(oemcfg_u8)seed[i];
        state *= 0x100000001B3ULL;
    }
    for (i = OEMCFG_RUNTIME_PROCESSOR_FEATURE_KNOWN;
         i < OEMCFG_RUNTIME_PROCESSOR_FEATURE_LEN; ++i) {
        state ^= (oemcfg_u64)orig[i] + (oemcfg_u64)i * 0x9E3779B97F4A7C15ULL;
        state *= 0x100000001B3ULL;
        state ^= state >> 29;
    }
    for (i = OEMCFG_RUNTIME_PROCESSOR_FEATURE_KNOWN;
         i < OEMCFG_RUNTIME_PROCESSOR_FEATURE_LEN; ++i) {
        oemcfg_u64 z;
        state += 0x9E3779B97F4A7C15ULL;
        z = OemCfgRuntimeMix64(state);
        out[i] = (oemcfg_u8)(z & 1ULL);
    }
    for (i = OEMCFG_RUNTIME_PROCESSOR_FEATURE_KNOWN;
         i < OEMCFG_RUNTIME_PROCESSOR_FEATURE_LEN; ++i) {
        if (out[i] != orig[i]) { same = 0; break; }
    }
    if (same) out[OEMCFG_RUNTIME_PROCESSOR_FEATURE_LEN - 1u] ^= 1u;
    return OEMCFG_RUNTIME_OK;
}

/* ------------------------------------------------------------------------- */
/* Kernel-side implementation                                                */
/* ------------------------------------------------------------------------- */
#ifndef OEMCFG_HOST_TEST

typedef struct OEMCFG_RUNTIME_HOOK_SLOT {
    oemcfg_u64 target;
    oemcfg_u64 detour;
    oemcfg_u64 trampoline;
    oemcfg_u32 state;
    oemcfg_u32 patch_length;
    oemcfg_u8 original[OEMCFG_RUNTIME_STOLEN_MAX];
    oemcfg_u8 applied[OEMCFG_RUNTIME_STOLEN_MAX];
    oemcfg_u8 trampoline_bytes[OEMCFG_RUNTIME_TRAMP_MAX];
} OEMCFG_RUNTIME_HOOK_SLOT;

static OEMCFG_RUNTIME_HOOK_SLOT g_RuntimeHooks[OEMCFG_RUNTIME_HOOK_MAX];
static OEMCFG_RUNTIME_PATCH g_RuntimePatches[OEMCFG_RUNTIME_PATCH_MAX];
static OEMCFG_RUNTIME_STATS g_RuntimeStats;

static oemcfg_u8 g_RuntimeSelfTestData[8] = { 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88 };

typedef struct OEMCFG_RUNTIME_IPI_CTX {
    volatile LONG arrived;
    volatile LONG done;
    LONG count;
    oemcfg_u8 *dst;
    const oemcfg_u8 *src;
    oemcfg_u32 len;
} OEMCFG_RUNTIME_IPI_CTX;

static ULONG_PTR OemCfgRuntimeIpiWrite(ULONG_PTR Argument)
{
    OEMCFG_RUNTIME_IPI_CTX *ctx = (OEMCFG_RUNTIME_IPI_CTX *)(ULONG_PTR)Argument;
    LONG seen;
    oemcfg_u32 i;

    InterlockedIncrement(&ctx->arrived);
    for (;;) {
        seen = InterlockedCompareExchange(&ctx->arrived, 0, 0);
        if (seen >= ctx->count) break;
        YieldProcessor();
    }
    for (i = 0; i < ctx->len; ++i) ctx->dst[i] = ctx->src[i];
    KeMemoryBarrier();
    InterlockedIncrement(&ctx->done);
    for (;;) {
        seen = InterlockedCompareExchange(&ctx->done, 0, 0);
        if (seen >= ctx->count) break;
        YieldProcessor();
    }
    return 0;
}

/* Write code bytes via a writable MDL alias while all processors are held in
 * a KeIpiGenericCall barrier. Returns NTSTATUS. */
static NTSTATUS OemCfgRuntimeWriteCode(void *target, const oemcfg_u8 *bytes, oemcfg_u32 len)
{
#if defined(_M_AMD64)
    ULONG_PTR address = (ULONG_PTR)target;
    ULONG_PTR page = address & ~(ULONG_PTR)(PAGE_SIZE - 1);
    ULONG offset = (ULONG)(address - page);
    ULONG span = offset + len;
    PMDL mdl = 0;
    PVOID mapped = 0;
    OEMCFG_RUNTIME_IPI_CTX ctx;
    NTSTATUS status = STATUS_SUCCESS;
    ULONG count;

    if (target == 0 || bytes == 0 || len == 0 || len > OEMCFG_RUNTIME_STOLEN_MAX) {
        return STATUS_INVALID_PARAMETER;
    }
    if ((oemcfg_u64)address < OEMCFG_RT_RANGE_START) return STATUS_INVALID_PARAMETER;
    mdl = IoAllocateMdl((PVOID)page, span, FALSE, FALSE, NULL);
    if (mdl == NULL) return STATUS_INSUFFICIENT_RESOURCES;
    __try {
        MmBuildMdlForNonPagedPool(mdl);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        status = STATUS_INVALID_ADDRESS;
    }
    if (NT_SUCCESS(status)) {
        mapped = MmMapLockedPagesSpecifyCache(mdl, KernelMode, MmNonCached, NULL,
                                              FALSE, NormalPagePriority);
        if (mapped == NULL) status = STATUS_INSUFFICIENT_RESOURCES;
    }
    if (NT_SUCCESS(status)) {
        count = KeQueryActiveProcessorCountEx(ALL_PROCESSOR_GROUPS);
        if (count == 0) count = 1;
        if (count > 0x7FFFFFFFu) count = 0x7FFFFFFFu;
        ctx.arrived = 0;
        ctx.done = 0;
        ctx.count = (LONG)count;
        ctx.dst = (oemcfg_u8 *)mapped + offset;
        ctx.src = bytes;
        ctx.len = len;
        KeIpiGenericCall(OemCfgRuntimeIpiWrite, (ULONG_PTR)&ctx);
        KeMemoryBarrier();
    }
    if (mapped != NULL) MmUnmapLockedPages(mapped, mdl);
    if (mdl != NULL) IoFreeMdl(mdl);
    return status;
#else
    UNREFERENCED_PARAMETER(target);
    UNREFERENCED_PARAMETER(bytes);
    UNREFERENCED_PARAMETER(len);
    return STATUS_NOT_SUPPORTED;
#endif
}

static int OemCfgRuntimeReadBytes(const void *src, oemcfg_u8 *dst, oemcfg_u32 len)
{
    NTSTATUS status = STATUS_SUCCESS;
    __try {
        RtlCopyMemory(dst, src, len);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        status = STATUS_INVALID_ADDRESS;
    }
    return NT_SUCCESS(status) ? OEMCFG_RUNTIME_OK : OEMCFG_RUNTIME_ERR_FAULT;
}

int OemCfgRuntimeHookInstall(void *target, void *detour, void **out_trampoline)
{
#if defined(_M_AMD64)
    oemcfg_u8 target_bytes[OEMCFG_RUNTIME_STOLEN_MAX];
    OEMCFG_RUNTIME_HOOK_PLAN plan;
    OEMCFG_RUNTIME_HOOK_SLOT *slot = NULL;
    oemcfg_u32 i;
    int rc;
    ULONG_PTR addr = (ULONG_PTR)target;
    NTSTATUS status;

    if (out_trampoline != NULL) *out_trampoline = NULL;
    if (target == NULL || detour == NULL) return OEMCFG_RUNTIME_ERR_INVALID;
    if ((oemcfg_u64)addr < OEMCFG_RT_RANGE_START) return OEMCFG_RUNTIME_ERR_INVALID;

    for (i = 0; i < OEMCFG_RUNTIME_HOOK_MAX; ++i) {
        if (g_RuntimeHooks[i].state != 0u &&
            g_RuntimeHooks[i].target == (oemcfg_u64)addr) {
            return OEMCFG_RUNTIME_ERR_BUSY;
        }
        if (slot == NULL && g_RuntimeHooks[i].state == 0u) slot = &g_RuntimeHooks[i];
    }
    if (slot == NULL) return OEMCFG_RUNTIME_ERR_BUSY;

    rc = OemCfgRuntimeReadBytes(target, target_bytes, OEMCFG_RUNTIME_STOLEN_MAX);
    if (rc != OEMCFG_RUNTIME_OK) {
        g_RuntimeStats.last_status = (oemcfg_u32)(oemcfg_i32)rc;
        return rc;
    }
    OemCfgRtZero(slot, (oemcfg_u32)sizeof(*slot));
    rc = OemCfgRuntimeBuildHookPlan(target_bytes, OEMCFG_RUNTIME_STOLEN_MAX,
                                    (oemcfg_u64)addr, (oemcfg_u64)(ULONG_PTR)detour,
                                    (oemcfg_u64)(ULONG_PTR)&slot->trampoline_bytes[0], &plan);
    if (rc != OEMCFG_RUNTIME_OK) {
        g_RuntimeStats.last_status = (oemcfg_u32)(oemcfg_i32)rc;
        return rc;
    }
    if (plan.patch_length > OEMCFG_RUNTIME_STOLEN_MAX ||
        plan.trampoline_length > OEMCFG_RUNTIME_TRAMP_MAX) {
        g_RuntimeStats.last_status = (oemcfg_u32)(oemcfg_i32)OEMCFG_RUNTIME_ERR_RANGE;
        return OEMCFG_RUNTIME_ERR_RANGE;
    }
    OemCfgRtCopy(slot->original, target_bytes, plan.stolen_length);
    OemCfgRtCopy(slot->applied, plan.patch, plan.patch_length);
    OemCfgRtCopy(slot->trampoline_bytes, plan.trampoline, plan.trampoline_length);
    slot->target = (oemcfg_u64)addr;
    slot->detour = (oemcfg_u64)(ULONG_PTR)detour;
    slot->trampoline = (oemcfg_u64)(ULONG_PTR)&slot->trampoline_bytes[0];
    slot->patch_length = plan.patch_length;

    status = OemCfgRuntimeWriteCode(target, plan.patch, plan.patch_length);
    if (!NT_SUCCESS(status)) {
        OemCfgRtZero(slot, (oemcfg_u32)sizeof(*slot));
        g_RuntimeStats.last_status = (oemcfg_u32)(oemcfg_i32)OEMCFG_RUNTIME_ERR_FAULT;
        return OEMCFG_RUNTIME_ERR_FAULT;
    }
    slot->state = 1u;
    g_RuntimeStats.hooks_installed++;
    g_RuntimeStats.hooks_active++;
    g_RuntimeStats.last_status = (oemcfg_u32)OEMCFG_RUNTIME_OK;
    if (out_trampoline != NULL) *out_trampoline = (void *)&slot->trampoline_bytes[0];
    return OEMCFG_RUNTIME_OK;
#else
    UNREFERENCED_PARAMETER(target);
    UNREFERENCED_PARAMETER(detour);
    if (out_trampoline != NULL) *out_trampoline = NULL;
    g_RuntimeStats.last_status = (oemcfg_u32)(oemcfg_i32)OEMCFG_RUNTIME_ERR_UNSUPPORTED;
    return OEMCFG_RUNTIME_ERR_UNSUPPORTED;
#endif
}

int OemCfgRuntimeHookRemove(void *target)
{
#if defined(_M_AMD64)
    oemcfg_u8 current[OEMCFG_RUNTIME_STOLEN_MAX];
    oemcfg_u32 i;
    int rc;
    ULONG_PTR addr = (ULONG_PTR)target;
    NTSTATUS status;
    OEMCFG_RUNTIME_HOOK_SLOT *slot = NULL;

    if (target == NULL || (oemcfg_u64)addr < OEMCFG_RT_RANGE_START) {
        return OEMCFG_RUNTIME_ERR_INVALID;
    }
    for (i = 0; i < OEMCFG_RUNTIME_HOOK_MAX; ++i) {
        if (g_RuntimeHooks[i].state != 0u && g_RuntimeHooks[i].target == (oemcfg_u64)addr) {
            slot = &g_RuntimeHooks[i];
            break;
        }
    }
    if (slot == NULL) return OEMCFG_RUNTIME_ERR_EMPTY;
    rc = OemCfgRuntimeReadBytes(target, current, slot->patch_length);
    if (rc != OEMCFG_RUNTIME_OK) {
        g_RuntimeStats.last_status = (oemcfg_u32)(oemcfg_i32)rc;
        return rc;
    }
    if (!OemCfgRtEqual(current, slot->applied, slot->patch_length)) {
        g_RuntimeStats.guard_rejects++;
        g_RuntimeStats.last_status = (oemcfg_u32)(oemcfg_i32)OEMCFG_RUNTIME_ERR_GUARD;
        return OEMCFG_RUNTIME_ERR_GUARD;
    }
    status = OemCfgRuntimeWriteCode(target, slot->original, slot->patch_length);
    if (!NT_SUCCESS(status)) {
        g_RuntimeStats.last_status = (oemcfg_u32)(oemcfg_i32)OEMCFG_RUNTIME_ERR_FAULT;
        return OEMCFG_RUNTIME_ERR_FAULT;
    }
    slot->state = 0u;
    g_RuntimeStats.hooks_removed++;
    if (g_RuntimeStats.hooks_active > 0u) g_RuntimeStats.hooks_active--;
    g_RuntimeStats.last_status = (oemcfg_u32)OEMCFG_RUNTIME_OK;
    return OEMCFG_RUNTIME_OK;
#else
    UNREFERENCED_PARAMETER(target);
    return OEMCFG_RUNTIME_ERR_UNSUPPORTED;
#endif
}

int OemCfgRuntimeDataPatchApply(void *target, const void *replacement,
                                const void *expected, oemcfg_u32 length,
                                oemcfg_u32 flags)
{
    OEMCFG_RUNTIME_PATCH temp;
    OEMCFG_RUNTIME_PATCH *slot = NULL;
    oemcfg_u32 i;
    int rc;
    ULONG_PTR addr = (ULONG_PTR)target;
    NTSTATUS status;

    if (target == NULL || replacement == NULL || length == 0 ||
        length > OEMCFG_RUNTIME_FIELD_MAX) {
        return OEMCFG_RUNTIME_ERR_INVALID;
    }
    if ((oemcfg_u64)addr < OEMCFG_RT_RANGE_START) return OEMCFG_RUNTIME_ERR_INVALID;

    for (i = 0; i < OEMCFG_RUNTIME_PATCH_MAX; ++i) {
        if (g_RuntimePatches[i].state == 1u &&
            g_RuntimePatches[i].address == (oemcfg_u64)addr) {
            oemcfg_u8 current[OEMCFG_RUNTIME_FIELD_MAX];
            rc = OemCfgRuntimeReadBytes(target, current, g_RuntimePatches[i].length);
            if (rc != OEMCFG_RUNTIME_OK) return rc;
            if (g_RuntimePatches[i].length == length &&
                OemCfgRtEqual(current, g_RuntimePatches[i].replacement, length) &&
                OemCfgRtEqual(replacement, g_RuntimePatches[i].replacement, length)) {
                return OEMCFG_RUNTIME_ALREADY;
            }
            return OEMCFG_RUNTIME_ERR_BUSY;
        }
        if (slot == NULL && g_RuntimePatches[i].state == 0u) slot = &g_RuntimePatches[i];
    }
    if (slot == NULL) return OEMCFG_RUNTIME_ERR_BUSY;

    OemCfgRtZero(&temp, (oemcfg_u32)sizeof(temp));
    status = STATUS_SUCCESS;
    rc = OEMCFG_RUNTIME_ERR_FAULT;
    __try {
        rc = OemCfgRuntimePatchPrepare(&temp, (const oemcfg_u8 *)target,
                                       (const oemcfg_u8 *)replacement,
                                       (const oemcfg_u8 *)expected, length, flags);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        status = STATUS_INVALID_ADDRESS;
    }
    if (!NT_SUCCESS(status)) {
        g_RuntimeStats.last_status = (oemcfg_u32)(oemcfg_i32)OEMCFG_RUNTIME_ERR_FAULT;
        return OEMCFG_RUNTIME_ERR_FAULT;
    }
    if (rc != OEMCFG_RUNTIME_OK) {
        if (rc == OEMCFG_RUNTIME_ERR_GUARD) g_RuntimeStats.guard_rejects++;
        g_RuntimeStats.last_status = (oemcfg_u32)(oemcfg_i32)rc;
        return rc;
    }
    temp.address = (oemcfg_u64)addr;
    status = STATUS_SUCCESS;
    __try {
        RtlCopyMemory(target, replacement, length);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        status = STATUS_INVALID_ADDRESS;
    }
    if (!NT_SUCCESS(status)) {
        g_RuntimeStats.last_status = (oemcfg_u32)(oemcfg_i32)OEMCFG_RUNTIME_ERR_FAULT;
        return OEMCFG_RUNTIME_ERR_FAULT;
    }
    *slot = temp;
    g_RuntimeStats.patches_applied++;
    g_RuntimeStats.patches_active++;
    g_RuntimeStats.last_status = (oemcfg_u32)OEMCFG_RUNTIME_OK;
    return OEMCFG_RUNTIME_OK;
}

int OemCfgRuntimeDataPatchRestore(void *target)
{
    oemcfg_u32 i;
    int rc;
    ULONG_PTR addr = (ULONG_PTR)target;
    OEMCFG_RUNTIME_PATCH *slot = NULL;

    if (target == NULL || (oemcfg_u64)addr < OEMCFG_RT_RANGE_START) {
        return OEMCFG_RUNTIME_ERR_INVALID;
    }
    for (i = 0; i < OEMCFG_RUNTIME_PATCH_MAX; ++i) {
        if (g_RuntimePatches[i].state == 1u && g_RuntimePatches[i].address == (oemcfg_u64)addr) {
            slot = &g_RuntimePatches[i];
            break;
        }
    }
    if (slot == NULL) return OEMCFG_RUNTIME_ERR_EMPTY;
    {
        NTSTATUS status = STATUS_SUCCESS;
        rc = OEMCFG_RUNTIME_ERR_FAULT;
        __try {
            rc = OemCfgRuntimePatchRestoreBytes(slot, (oemcfg_u8 *)target);
        } __except (EXCEPTION_EXECUTE_HANDLER) {
            status = STATUS_INVALID_ADDRESS;
        }
        if (!NT_SUCCESS(status)) {
            g_RuntimeStats.last_status = (oemcfg_u32)(oemcfg_i32)OEMCFG_RUNTIME_ERR_FAULT;
            return OEMCFG_RUNTIME_ERR_FAULT;
        }
    }
    if (rc < 0) {
        if (rc == OEMCFG_RUNTIME_ERR_GUARD) g_RuntimeStats.guard_rejects++;
        g_RuntimeStats.last_status = (oemcfg_u32)(oemcfg_i32)rc;
        return rc;
    }
    if (g_RuntimeStats.patches_active > 0u) g_RuntimeStats.patches_active--;
    g_RuntimeStats.patches_restored++;
    g_RuntimeStats.last_status = (oemcfg_u32)OEMCFG_RUNTIME_OK;
    return rc;
}

void *OemCfgRuntimeSharedUserDataFeatures(void)
{
#if defined(_M_AMD64)
    /* KUSER_SHARED_DATA kernel alias + ProcessorFeatures offset 0x274. */
    return (void *)(ULONG_PTR)0xFFFFF78000000274ULL;
#else
    return NULL;
#endif
}

int OemCfgRuntimeApplySharedUserDataFeatures(const char *seed, oemcfg_u32 seed_len)
{
#if defined(_M_AMD64)
    oemcfg_u8 orig[OEMCFG_RUNTIME_PROCESSOR_FEATURE_LEN];
    oemcfg_u8 repl[OEMCFG_RUNTIME_PROCESSOR_FEATURE_LEN];
    void *addr = OemCfgRuntimeSharedUserDataFeatures();
    int rc;
    if (addr == NULL || seed == NULL || seed_len == 0 || seed_len > 63u) {
        return OEMCFG_RUNTIME_ERR_INVALID;
    }
    rc = OemCfgRuntimeReadBytes(addr, orig, OEMCFG_RUNTIME_PROCESSOR_FEATURE_LEN);
    if (rc != OEMCFG_RUNTIME_OK) {
        g_RuntimeStats.last_status = (oemcfg_u32)(oemcfg_i32)rc;
        return rc;
    }
    rc = OemCfgRuntimeDeriveProcessorFeatures(orig, seed, seed_len, repl);
    if (rc != OEMCFG_RUNTIME_OK) {
        g_RuntimeStats.last_status = (oemcfg_u32)(oemcfg_i32)rc;
        return rc;
    }
    return OemCfgRuntimeDataPatchApply(addr, repl, orig,
                                       OEMCFG_RUNTIME_PROCESSOR_FEATURE_LEN,
                                       OEMCFG_RUNTIME_PATCH_REQUIRE_EXPECTED);
#else
    UNREFERENCED_PARAMETER(seed);
    UNREFERENCED_PARAMETER(seed_len);
    g_RuntimeStats.last_status = (oemcfg_u32)(oemcfg_i32)OEMCFG_RUNTIME_ERR_UNSUPPORTED;
    return OEMCFG_RUNTIME_ERR_UNSUPPORTED;
#endif
}

int OemCfgRuntimeRestoreSharedUserDataFeatures(void)
{
#if defined(_M_AMD64)
    return OemCfgRuntimeDataPatchRestore(OemCfgRuntimeSharedUserDataFeatures());
#else
    return OEMCFG_RUNTIME_ERR_UNSUPPORTED;
#endif
}

/* Kernel WMI query helper (IoWMIOpenBlock + IoWMIQueryAllData). This can read
 * kernel WMI data blocks for diagnostics/fixed transformations; it does NOT
 * intercept another driver's separate IoWMIQueryAllData calls (that would need
 * a PatchGuard-sensitive ntoskrnl hook or a provider device filter, which EAC
 * flags on TCP/Nsi/NetIo). */
int OemCfgRuntimeWmiQueryAll(const void *class_guid, void *out_buffer,
                             oemcfg_u32 in_size, oemcfg_u32 *out_size)
{
#if defined(_M_AMD64) || defined(_M_ARM64)
    PVOID block = NULL;
    NTSTATUS status;
    ULONG size;
    if (class_guid == NULL || out_size == NULL) return OEMCFG_RUNTIME_ERR_INVALID;
    *out_size = 0;
    status = IoWMIOpenBlock((LPCGUID)class_guid, WMIGUID_QUERY, &block);
    if (!NT_SUCCESS(status) || block == NULL) {
        g_RuntimeStats.last_status = (oemcfg_u32)(oemcfg_i32)OEMCFG_RUNTIME_ERR_WMI;
        return OEMCFG_RUNTIME_ERR_WMI;
    }
    size = (ULONG)in_size;
    status = IoWMIQueryAllData(block, &size, out_buffer);
    ObDereferenceObject(block);
    if (NT_SUCCESS(status)) {
        *out_size = (oemcfg_u32)size;
        g_RuntimeStats.last_status = (oemcfg_u32)OEMCFG_RUNTIME_OK;
        return OEMCFG_RUNTIME_OK;
    }
    if (status == STATUS_BUFFER_TOO_SMALL) {
        *out_size = (oemcfg_u32)size;
        g_RuntimeStats.last_status = (oemcfg_u32)(oemcfg_i32)OEMCFG_RUNTIME_ERR_BOUNDS;
        return OEMCFG_RUNTIME_ERR_BOUNDS;
    }
    g_RuntimeStats.last_status = (oemcfg_u32)(oemcfg_i32)OEMCFG_RUNTIME_ERR_WMI;
    return OEMCFG_RUNTIME_ERR_WMI;
#else
    UNREFERENCED_PARAMETER(class_guid);
    UNREFERENCED_PARAMETER(out_buffer);
    UNREFERENCED_PARAMETER(in_size);
    UNREFERENCED_PARAMETER(out_size);
    return OEMCFG_RUNTIME_ERR_UNSUPPORTED;
#endif
}

int OemCfgRuntimeRestoreAll(void)
{
    oemcfg_u32 i;
    int ok = 1;
    int rc;

    for (i = 0; i < OEMCFG_RUNTIME_HOOK_MAX; ++i) {
        if (g_RuntimeHooks[i].state != 0u) {
            rc = OemCfgRuntimeHookRemove((void *)(ULONG_PTR)g_RuntimeHooks[i].target);
            if (rc < 0) ok = 0;
        }
    }
    for (i = OEMCFG_RUNTIME_PATCH_MAX; i > 0u; --i) {
        if (g_RuntimePatches[i - 1u].state == 1u) {
            rc = OemCfgRuntimeDataPatchRestore((void *)(ULONG_PTR)g_RuntimePatches[i - 1u].address);
            if (rc < 0) ok = 0;
        }
    }
    g_RuntimeStats.restore_all_ok = ok ? 1u : 0u;
    g_RuntimeStats.last_status = ok ? (oemcfg_u32)OEMCFG_RUNTIME_OK :
                                     (oemcfg_u32)(oemcfg_i32)OEMCFG_RUNTIME_ERR_GUARD;
    return ok ? OEMCFG_RUNTIME_OK : OEMCFG_RUNTIME_ERR_GUARD;
}

void OemCfgRuntimeGetStats(OEMCFG_RUNTIME_STATS *out)
{
    if (out != NULL) *out = g_RuntimeStats;
}

/* Resolve a kernel module export by module leaf name + export name. Uses the
 * documented SystemModuleInformation class and the PE export directory; only
 * runs at PASSIVE_LEVEL during init/hook setup. */
typedef struct OEMCFG_RT_MODULE_INFO {
    HANDLE Section;
    PVOID MappedBase;
    PVOID ImageBase;
    ULONG ImageSize;
    ULONG Flags;
    USHORT LoadOrderIndex;
    USHORT InitOrderIndex;
    USHORT LoadCount;
    USHORT OffsetToFileName;
    UCHAR FullPathName[256];
} OEMCFG_RT_MODULE_INFO;

typedef struct OEMCFG_RT_MODULE_LIST {
    ULONG NumberOfModules;
    OEMCFG_RT_MODULE_INFO Modules[1];
} OEMCFG_RT_MODULE_LIST;

static int OemCfgRuntimeAsciiIEqual(const char *a, const char *b)
{
    if (a == NULL || b == NULL) return 0;
    while (*a != 0 && *b != 0) {
        char ca = *a;
        char cb = *b;
        if (ca >= 'A' && ca <= 'Z') ca = (char)(ca - 'A' + 'a');
        if (cb >= 'A' && cb <= 'Z') cb = (char)(cb - 'A' + 'a');
        if (ca != cb) return 0;
        ++a;
        ++b;
    }
    return *a == 0 && *b == 0;
}

static int OemCfgRuntimeAsciiEqual(const char *a, const char *b)
{
    if (a == NULL || b == NULL) return 0;
    while (*a != 0 && *b != 0) {
        if (*a != *b) return 0;
        ++a;
        ++b;
    }
    return *a == 0 && *b == 0;
}

static const char *OemCfgRuntimeLeafName(const char *path)
{
    const char *leaf = path;
    const char *p = path;
    if (path == NULL) return NULL;
    while (*p != 0) {
        if (*p == '\\' || *p == '/') leaf = p + 1;
        ++p;
    }
    return leaf;
}

static void *OemCfgRuntimeResolveInModule(ULONG_PTR base, const char *export_name)
{
    void *result = NULL;
    __try {
        IMAGE_DOS_HEADER *dos = (IMAGE_DOS_HEADER *)base;
        if (dos->e_magic == IMAGE_DOS_SIGNATURE) {
            oemcfg_u32 lfanew = (oemcfg_u32)dos->e_lfanew;
            if (lfanew != 0 && lfanew <= 0x100000u) {
                IMAGE_NT_HEADERS64 *nt = (IMAGE_NT_HEADERS64 *)(base + lfanew);
                if (nt->Signature == IMAGE_NT_SIGNATURE &&
                    nt->OptionalHeader.Magic == IMAGE_NT_OPTIONAL_HDR64_MAGIC) {
                    oemcfg_u32 exp_rva = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress;
                    oemcfg_u32 exp_size = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].Size;
                    if (exp_rva != 0 && exp_size >= sizeof(IMAGE_EXPORT_DIRECTORY) &&
                        exp_size <= 0x400000u) {
                        IMAGE_EXPORT_DIRECTORY *ed = (IMAGE_EXPORT_DIRECTORY *)(base + exp_rva);
                        if (ed->NumberOfNames <= 0x10000u && ed->NumberOfFunctions <= 0x10000u) {
                            ULONG *names = (ULONG *)(base + ed->AddressOfNames);
                            USHORT *ords = (USHORT *)(base + ed->AddressOfNameOrdinals);
                            ULONG *funcs = (ULONG *)(base + ed->AddressOfFunctions);
                            oemcfg_u32 n;
                            for (n = 0; n < ed->NumberOfNames && result == NULL; ++n) {
                                ULONG name_rva = names[n];
                                if (name_rva >= exp_rva && name_rva < exp_rva + exp_size) {
                                    const char *name = (const char *)(base + name_rva);
                                    if (OemCfgRuntimeAsciiEqual(name, export_name)) {
                                        if (ords[n] < ed->NumberOfFunctions) {
                                            ULONG fn_rva = funcs[ords[n]];
                                            if (fn_rva != 0 &&
                                                !(fn_rva >= exp_rva && fn_rva < exp_rva + exp_size)) {
                                                result = (void *)(base + fn_rva);
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        result = NULL;
    }
    return result;
}

void *OemCfgRuntimeResolveExport(const char *module_leaf, const char *export_name)
{
    ULONG len = 0, i, out_len = 0;
    NTSTATUS status;
    OEMCFG_RT_MODULE_LIST *mods;
    void *result = NULL;
    const char *want_leaf;

    if (module_leaf == NULL || export_name == NULL) return NULL;
    want_leaf = OemCfgRuntimeLeafName(module_leaf);
    (void)ZwQuerySystemInformation(11u, NULL, 0, &len);
    if (len == 0) return NULL;
    mods = (OEMCFG_RT_MODULE_LIST *)ExAllocatePool2(POOL_FLAG_NON_PAGED, len + 0x1000u, 'rtHO');
    if (mods == NULL) return NULL;
    status = ZwQuerySystemInformation(11u, mods, len + 0x1000u, &out_len);
    if (!NT_SUCCESS(status)) {
        ExFreePoolWithTag(mods, 'rtHO');
        return NULL;
    }
    for (i = 0; i < mods->NumberOfModules && result == NULL; ++i) {
        const char *full = (const char *)mods->Modules[i].FullPathName;
        const char *leaf = OemCfgRuntimeLeafName(full);
        ULONG_PTR base = (ULONG_PTR)mods->Modules[i].ImageBase;
        if (base != 0 && OemCfgRuntimeAsciiIEqual(leaf, want_leaf)) {
            result = OemCfgRuntimeResolveInModule(base, export_name);
        }
    }
    ExFreePoolWithTag(mods, 'rtHO');
    return result;
}

int OemCfgRuntimeHookInstallExport(const char *module_leaf, const char *export_name,
                                   void *detour, void **out_trampoline)
{
    void *target;
    if (module_leaf == NULL || export_name == NULL || detour == NULL) {
        return OEMCFG_RUNTIME_ERR_INVALID;
    }
    target = OemCfgRuntimeResolveExport(module_leaf, export_name);
    if (target == NULL) {
        g_RuntimeStats.last_status = (oemcfg_u32)(oemcfg_i32)OEMCFG_RUNTIME_ERR_NOTFOUND;
        return OEMCFG_RUNTIME_ERR_NOTFOUND;
    }
    return OemCfgRuntimeHookInstall(target, detour, out_trampoline);
}

/* Private self-test bodies (never exported/targeted by other code). */
#if defined(_M_AMD64)
typedef ULONG (*OemCfgRuntimeSelfTestFn)(ULONG);
typedef union OEMCFG_RUNTIME_SELF_TEST_FN {
    OemCfgRuntimeSelfTestFn fn;
    void *ptr;
} OEMCFG_RUNTIME_SELF_TEST_FN;

static __declspec(noinline) ULONG OemCfgRuntimeSelfTestTarget(ULONG x)
{
    volatile ULONG v = x;
    v = v ^ 0x13572468u;
    v = v + 0x01020304u;
    v = v ^ (v >> 3);
    return v;
}

static __declspec(noinline) ULONG OemCfgRuntimeSelfTestDetour(ULONG x)
{
    volatile ULONG v = x;
    v = v ^ 0x5A5A5A5Au;
    v = v + 0x10101010u;
    return v;
}

static oemcfg_u32 OemCfgRuntimeRunHookSelfTest(void)
{
    OEMCFG_RUNTIME_SELF_TEST_FN target_fn;
    OEMCFG_RUNTIME_SELF_TEST_FN detour_fn;
    OEMCFG_RUNTIME_SELF_TEST_FN tramp_fn;
    void *trampoline = NULL;
    ULONG orig_val, detour_val, hooked_val, trampoline_val, restored_val;
    int rc;

    target_fn.fn = OemCfgRuntimeSelfTestTarget;
    detour_fn.fn = OemCfgRuntimeSelfTestDetour;
    orig_val = target_fn.fn(7);
    detour_val = detour_fn.fn(7);
    rc = OemCfgRuntimeHookInstall(target_fn.ptr, detour_fn.ptr, &trampoline);
    if (rc != OEMCFG_RUNTIME_OK || trampoline == NULL) return 0;
    hooked_val = target_fn.fn(7);
    tramp_fn.ptr = trampoline;
    trampoline_val = tramp_fn.fn(7);
    rc = OemCfgRuntimeHookRemove(target_fn.ptr);
    restored_val = target_fn.fn(7);
    if (rc != OEMCFG_RUNTIME_OK) return 0;
    if (hooked_val != detour_val) return 0;
    if (trampoline_val != orig_val) return 0;
    if (restored_val != orig_val) return 0;
    return 1;
}
#endif

static oemcfg_u32 OemCfgRuntimeRunPatchSelfTest(void)
{
    static const oemcfg_u8 kReplacement[8] = {
        0xA1, 0xB2, 0xC3, 0xD4, 0xE5, 0xF6, 0x07, 0x18
    };
    oemcfg_u8 original[8];
    oemcfg_u8 expected[8];
    int rc;
    oemcfg_u32 i;

    for (i = 0; i < 8; ++i) {
        original[i] = g_RuntimeSelfTestData[i];
        expected[i] = g_RuntimeSelfTestData[i];
    }
    rc = OemCfgRuntimeDataPatchApply(g_RuntimeSelfTestData, kReplacement, expected, 8u,
                                     OEMCFG_RUNTIME_PATCH_REQUIRE_EXPECTED);
    if (rc != OEMCFG_RUNTIME_OK) return 0;
    if (!OemCfgRtEqual(g_RuntimeSelfTestData, kReplacement, 8u)) return 0;
    rc = OemCfgRuntimeDataPatchApply(g_RuntimeSelfTestData, kReplacement, expected, 8u,
                                     OEMCFG_RUNTIME_PATCH_REQUIRE_EXPECTED);
    if (rc != OEMCFG_RUNTIME_ALREADY) return 0;
    rc = OemCfgRuntimeDataPatchRestore(g_RuntimeSelfTestData);
    if (rc != OEMCFG_RUNTIME_OK) return 0;
    if (!OemCfgRtEqual(g_RuntimeSelfTestData, original, 8u)) return 0;
    expected[0] ^= 0xFFu; /* wrong guard must reject without mutating */
    rc = OemCfgRuntimeDataPatchApply(g_RuntimeSelfTestData, kReplacement, expected, 8u,
                                     OEMCFG_RUNTIME_PATCH_REQUIRE_EXPECTED);
    if (rc != OEMCFG_RUNTIME_ERR_GUARD) return 0;
    if (!OemCfgRtEqual(g_RuntimeSelfTestData, original, 8u)) return 0;
    return 1;
}

void OemCfgRuntimeInit(void)
{
    void *resolved;
    OemCfgRtZero(&g_RuntimeStats, (oemcfg_u32)sizeof(g_RuntimeStats));
    OemCfgRtZero(g_RuntimeHooks, (oemcfg_u32)sizeof(g_RuntimeHooks));
    OemCfgRtZero(g_RuntimePatches, (oemcfg_u32)sizeof(g_RuntimePatches));
    g_RuntimeStats.magic = OEMCFG_RUNTIME_STATS_MAGIC;
    g_RuntimeStats.version = OEMCFG_RUNTIME_ABI_VERSION;
    g_RuntimeStats.last_status = (oemcfg_u32)OEMCFG_RUNTIME_OK;
    g_RuntimeStats.selftest_patch_ok = OemCfgRuntimeRunPatchSelfTest();
    resolved = OemCfgRuntimeResolveExport("ntoskrnl.exe", "KeGetCurrentIrql");
    g_RuntimeStats.resolver_ok = (resolved != NULL) ? 1u : 0u;
#if defined(_M_AMD64)
    g_RuntimeStats.arch_supported = 1u;
    g_RuntimeStats.selftest_hook_ok = OemCfgRuntimeRunHookSelfTest();
    g_RuntimeStats.selftest_ok = (g_RuntimeStats.selftest_hook_ok != 0u &&
                                  g_RuntimeStats.selftest_patch_ok != 0u) ? 1u : 0u;
    /* Selftest transactions are not user hooks/patches. */
    g_RuntimeStats.hooks_installed = 0u;
    g_RuntimeStats.hooks_removed = 0u;
    g_RuntimeStats.hooks_active = 0u;
    g_RuntimeStats.patches_applied = 0u;
    g_RuntimeStats.patches_restored = 0u;
    g_RuntimeStats.patches_active = 0u;
    g_RuntimeStats.guard_rejects = 0u;
    if (g_RuntimeStats.selftest_ok == 0u) {
        g_RuntimeStats.last_status = (oemcfg_u32)(oemcfg_i32)OEMCFG_RUNTIME_ERR_SELFTEST;
    }
#else
    g_RuntimeStats.arch_supported = 0u;
    g_RuntimeStats.selftest_ok = 0u;
    g_RuntimeStats.selftest_hook_ok = 0u;
    g_RuntimeStats.last_status = (oemcfg_u32)(oemcfg_i32)OEMCFG_RUNTIME_ERR_UNSUPPORTED;
#endif
}

void OemCfgRuntimeShutdown(void)
{
    (void)OemCfgRuntimeRestoreAll();
}

#endif /* !OEMCFG_HOST_TEST */
