/* Host-side decoder / hook-plan / data-patch journal vectors for
 * lab/driver/OemCfgRuntime.c. Compiled with OEMCFG_HOST_TEST. */
#define OEMCFG_HOST_TEST 1
#include "../lab/driver/OemCfgRuntime.c"

#include <stdio.h>
#include <string.h>

static int failures;

#define CHECK(cond, name) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL: %s\n", (name)); \
        failures++; \
    } \
} while (0)

static oemcfg_u32 rd32(const oemcfg_u8 *p)
{
    return (oemcfg_u32)p[0] | ((oemcfg_u32)p[1] << 8) |
           ((oemcfg_u32)p[2] << 16) | ((oemcfg_u32)p[3] << 24);
}

static oemcfg_u64 rd64(const oemcfg_u8 *p)
{
    oemcfg_u64 v = 0;
    int i;
    for (i = 7; i >= 0; --i) v = (v << 8) | (oemcfg_u64)p[i];
    return v;
}

static void test_x64_decoder(void)
{
    OEMCFG_RUNTIME_INSN in;
    static const oemcfg_u8 kEndbr[] = { 0xF3, 0x0F, 0x1E, 0xFA };
    static const oemcfg_u8 kStore[] = { 0x48, 0x89, 0x5C, 0x24, 0x08 };
    static const oemcfg_u8 kSub[] = { 0x48, 0x83, 0xEC, 0x28 };
    static const oemcfg_u8 kMovImm64[] = { 0x48, 0xB8, 1,2,3,4,5,6,7,8 };
    static const oemcfg_u8 kLeaRip[] = { 0x48, 0x8D, 0x05, 0x10, 0, 0, 0 };
    static const oemcfg_u8 kMovRip[] = { 0x8B, 0x05, 0xFC, 0xFF, 0xFF, 0xFF };
    static const oemcfg_u8 kJmpRel[] = { 0xE9, 0x00, 0x00, 0x00, 0x00 };
    static const oemcfg_u8 kCallRel[] = { 0xE8, 0x11, 0x22, 0x33, 0x44 };
    static const oemcfg_u8 kJmpRip[] = { 0xFF, 0x25, 0x00, 0x00, 0x00, 0x00 };
    static const oemcfg_u8 kNop3[] = { 0x0F, 0x1F, 0x00 };
    static const oemcfg_u8 kVex[] = { 0xC5, 0xF8, 0x77 };
    static const oemcfg_u8 kTrunc[] = { 0x48, 0x89, 0x5C };

    CHECK(OemCfgRuntimeDecodeX64Insn(kEndbr, sizeof(kEndbr), &in) == 0 &&
          in.length == 4 && in.flags == 0, "decode endbr64");
    CHECK(OemCfgRuntimeDecodeX64Insn(kStore, sizeof(kStore), &in) == 0 &&
          in.length == 5, "decode mov [rsp+8],rbx");
    CHECK(OemCfgRuntimeDecodeX64Insn(kSub, sizeof(kSub), &in) == 0 &&
          in.length == 4, "decode sub rsp,imm8");
    CHECK(OemCfgRuntimeDecodeX64Insn(kMovImm64, sizeof(kMovImm64), &in) == 0 &&
          in.length == 10, "decode mov rax,imm64");
    CHECK(OemCfgRuntimeDecodeX64Insn(kLeaRip, sizeof(kLeaRip), &in) == 0 &&
          in.length == 7 && (in.flags & OEMCFG_RUNTIME_INSN_RIPREL) != 0 &&
          in.disp_offset == 3 && in.disp_size == 4, "decode lea rip-relative");
    CHECK(OemCfgRuntimeDecodeX64Insn(kMovRip, sizeof(kMovRip), &in) == 0 &&
          in.length == 6 && (in.flags & OEMCFG_RUNTIME_INSN_RIPREL) != 0 &&
          in.disp_offset == 2, "decode mov rip-relative");
    CHECK(OemCfgRuntimeDecodeX64Insn(kJmpRel, sizeof(kJmpRel), &in) == 0 &&
          in.length == 5 && (in.flags & OEMCFG_RUNTIME_INSN_CONTROL) != 0 &&
          (in.flags & OEMCFG_RUNTIME_INSN_RELBANCH) != 0, "decode jmp rel32");
    CHECK(OemCfgRuntimeDecodeX64Insn(kCallRel, sizeof(kCallRel), &in) == 0 &&
          in.length == 5 && (in.flags & OEMCFG_RUNTIME_INSN_CONTROL) != 0,
          "decode call rel32");
    CHECK(OemCfgRuntimeDecodeX64Insn(kJmpRip, sizeof(kJmpRip), &in) == 0 &&
          in.length == 6 && (in.flags & OEMCFG_RUNTIME_INSN_RIPREL) != 0 &&
          (in.flags & OEMCFG_RUNTIME_INSN_CONTROL) != 0, "decode jmp rip-relative");
    CHECK(OemCfgRuntimeDecodeX64Insn(kNop3, sizeof(kNop3), &in) == 0 &&
          in.length == 3, "decode multi-byte nop");
    CHECK(OemCfgRuntimeDecodeX64Insn(kVex, sizeof(kVex), &in) ==
          OEMCFG_RUNTIME_ERR_UNSUPPORTED, "VEX rejected");
    CHECK(OemCfgRuntimeDecodeX64Insn(kTrunc, sizeof(kTrunc), &in) ==
          OEMCFG_RUNTIME_ERR_BOUNDS, "truncated instruction rejected");
    CHECK(OemCfgRuntimeDecodeX64Insn(kStore, 0, &in) ==
          OEMCFG_RUNTIME_ERR_BOUNDS, "zero max_len rejected");
}

static const oemcfg_u8 kPrologue[] = {
    0x48, 0x89, 0x5C, 0x24, 0x08,             /* mov [rsp+8], rbx (5) */
    0x57,                                     /* push rdi (1) */
    0x48, 0x83, 0xEC, 0x28,                   /* sub rsp, 28h (4) */
    0x48, 0x8D, 0x05, 0x10, 0x00, 0x00, 0x00, /* lea rax,[rip+0x10] (7) */
    0x31, 0xC0,                               /* xor eax,eax (2) */
    0xC3                                      /* ret (1) */
};

static void test_hook_plan_rel32(void)
{
    OEMCFG_RUNTIME_HOOK_PLAN plan;
    oemcfg_u64 target = 0x100000000ULL;
    oemcfg_u64 detour = 0x100001000ULL;
    oemcfg_u64 tramp = 0x100020000ULL;
    oemcfg_i64 expected_rel = (oemcfg_i64)(detour - (target + 5));

    CHECK(OemCfgRuntimeBuildHookPlan(kPrologue, sizeof(kPrologue), target, detour,
                                     tramp, &plan) == 0, "rel32 plan built");
    CHECK(plan.patch_kind == OEMCFG_RUNTIME_PATCH_KIND_REL32, "rel32 selected");
    CHECK(plan.stolen_length == 5 && plan.patch_length == 5 &&
          plan.trampoline_length == 5 + 14 && plan.insn_count == 1,
          "rel32 geometry");
    CHECK(plan.patch[0] == 0xE9 && (oemcfg_i64)(oemcfg_i32)rd32(plan.patch + 1) ==
          expected_rel, "rel32 jump encoding");
    CHECK(memcmp(plan.trampoline, kPrologue, 5) == 0, "rel32 trampoline stolen bytes");
    CHECK(plan.trampoline[5] == 0xFF && plan.trampoline[6] == 0x25 &&
          rd32(plan.trampoline + 7) == 0 &&
          rd64(plan.trampoline + 11) == target + 5, "trampoline absolute return");
}

static void test_hook_plan_abs14_and_relocation(void)
{
    OEMCFG_RUNTIME_HOOK_PLAN plan;
    oemcfg_u64 target = 0x100000000ULL;
    oemcfg_u64 detour = 0x300000000ULL;
    oemcfg_u64 tramp = 0x100020000ULL;

    CHECK(OemCfgRuntimeBuildHookPlan(kPrologue, sizeof(kPrologue), target, detour,
                                     tramp, &plan) == 0, "abs14 plan built");
    CHECK(plan.patch_kind == OEMCFG_RUNTIME_PATCH_KIND_ABS14, "abs14 selected");
    CHECK(plan.stolen_length == 17 && plan.patch_length == 17 &&
          plan.insn_count == 4 && plan.trampoline_length == 17 + 14,
          "abs14 geometry");
    CHECK(plan.patch[0] == 0xFF && plan.patch[1] == 0x25 &&
          rd32(plan.patch + 2) == 0 && rd64(plan.patch + 6) == detour,
          "abs14 jump encoding");
    CHECK(memcmp(plan.trampoline, kPrologue, 10) == 0, "trampoline prefix copy");
    /* lea at target+10 is len 7, disp at +3; target absolute = target+10+7+0x10. */
    {
        oemcfg_u64 abs_target = target + 10 + 7 + 0x10;
        oemcfg_i64 new_disp = (oemcfg_i64)abs_target - (oemcfg_i64)(tramp + 10 + 7);
        CHECK((oemcfg_i64)(oemcfg_i32)rd32(plan.trampoline + 10 + 3) == new_disp,
              "trampoline rip-relative relocation");
    }
    CHECK(plan.trampoline[17] == 0xFF && plan.trampoline[18] == 0x25 &&
          rd64(plan.trampoline + 17 + 6) == target + 17,
          "trampoline absolute return after 17");

    /* NOP padding when stolen instruction bytes exceed the 14-byte jump. */
    {
        static const oemcfg_u8 kPad[] = {
            0x48, 0xB8, 0x11,0x22,0x33,0x44,0x55,0x66,0x77,0x88, /* mov rax,imm64 (10) */
            0x48, 0x89, 0x5C, 0x24, 0x08,                       /* mov [rsp+8],rbx (5) */
            0xC3
        };
        CHECK(OemCfgRuntimeBuildHookPlan(kPad, sizeof(kPad), target, detour,
                                         tramp, &plan) == 0, "abs14 padded plan");
        CHECK(plan.stolen_length == 15 && plan.patch_length == 15,
              "abs14 padded geometry");
        CHECK(plan.patch[14] == 0x90, "abs14 nop padding");
    }

    /* RIP-relative relocation out of 32-bit range must fail closed. */
    {
        static const oemcfg_u8 kRipFirst[] = {
            0x48, 0x8D, 0x05, 0x10, 0x00, 0x00, 0x00,
            0x48, 0x89, 0x5C, 0x24, 0x08
        };
        CHECK(OemCfgRuntimeBuildHookPlan(kRipFirst, sizeof(kRipFirst), target,
                                         target + 0x1000ULL, 0x300000000ULL,
                                         &plan) == OEMCFG_RUNTIME_ERR_RANGE,
              "rip-relative out of range rejected");
    }
}

static void test_hook_plan_rejects(void)
{
    OEMCFG_RUNTIME_HOOK_PLAN plan;
    static const oemcfg_u8 kRetOnly[] = { 0xC3, 0xC3, 0xC3, 0xC3, 0xC3 };
    static const oemcfg_u8 kCallStart[] = { 0xE8, 0, 0, 0, 0, 0x90, 0x90, 0x90 };
    static const oemcfg_u8 kJmpRipStart[] = { 0xFF, 0x25, 0, 0, 0, 0, 0x90, 0x90 };
    static const oemcfg_u8 kShort[] = { 0x48, 0x83 };
    oemcfg_u64 t = 0x100000000ULL;

    CHECK(OemCfgRuntimeBuildHookPlan(kRetOnly, sizeof(kRetOnly), t, t + 0x100, t + 0x200,
                                     &plan) == OEMCFG_RUNTIME_ERR_UNSUPPORTED,
          "ret-only target rejected");
    CHECK(OemCfgRuntimeBuildHookPlan(kCallStart, sizeof(kCallStart), t, t + 0x100, t + 0x200,
                                     &plan) == OEMCFG_RUNTIME_ERR_UNSUPPORTED,
          "control-flow target rejected");
    CHECK(OemCfgRuntimeBuildHookPlan(kJmpRipStart, sizeof(kJmpRipStart), t, t + 0x100, t + 0x200,
                                     &plan) == OEMCFG_RUNTIME_ERR_UNSUPPORTED,
          "rip-jmp control target rejected");
    CHECK(OemCfgRuntimeBuildHookPlan(kShort, sizeof(kShort), t, t + 0x100, t + 0x200,
                                     &plan) == OEMCFG_RUNTIME_ERR_BOUNDS,
          "truncated target rejected");
    CHECK(OemCfgRuntimeBuildHookPlan(kPrologue, sizeof(kPrologue), t, t, t,
                                     NULL) == OEMCFG_RUNTIME_ERR_INVALID,
          "null plan rejected");
}

static void test_data_patch_journal(void)
{
    OEMCFG_RUNTIME_PATCH patch;
    oemcfg_u8 target[8] = { 1, 2, 3, 4, 5, 6, 7, 8 };
    oemcfg_u8 original[8] = { 1, 2, 3, 4, 5, 6, 7, 8 };
    oemcfg_u8 repl[8] = { 9, 8, 7, 6, 5, 4, 3, 2 };
    oemcfg_u8 wrong[8] = { 0, 2, 3, 4, 5, 6, 7, 8 };

    memset(&patch, 0, sizeof(patch));
    CHECK(OemCfgRuntimePatchPrepare(&patch, target, repl, original, 8,
                                    OEMCFG_RUNTIME_PATCH_REQUIRE_EXPECTED) == 0 &&
          patch.state == 1 && patch.length == 8 &&
          memcmp(patch.original, original, 8) == 0 &&
          memcmp(patch.replacement, repl, 8) == 0, "patch prepare ok");
    memcpy(target, repl, 8);
    CHECK(OemCfgRuntimePatchRestoreBytes(&patch, target) == 0 &&
          patch.state == 0 && memcmp(target, original, 8) == 0,
          "patch restore exact");
    CHECK(OemCfgRuntimePatchRestoreBytes(&patch, target) ==
          OEMCFG_RUNTIME_ERR_EMPTY, "patch restore empty slot");

    memset(&patch, 0, sizeof(patch));
    CHECK(OemCfgRuntimePatchPrepare(&patch, target, repl, wrong, 8,
                                    OEMCFG_RUNTIME_PATCH_REQUIRE_EXPECTED) ==
          OEMCFG_RUNTIME_ERR_GUARD && patch.state == 0 &&
          memcmp(target, original, 8) == 0, "expected guard rejects");

    memset(&patch, 0, sizeof(patch));
    CHECK(OemCfgRuntimePatchPrepare(&patch, target, repl, original, 0,
                                    OEMCFG_RUNTIME_PATCH_REQUIRE_EXPECTED) ==
          OEMCFG_RUNTIME_ERR_INVALID, "zero length rejected");
    CHECK(OemCfgRuntimePatchPrepare(&patch, target, repl, original, 65,
                                    OEMCFG_RUNTIME_PATCH_REQUIRE_EXPECTED) ==
          OEMCFG_RUNTIME_ERR_INVALID, "over-length rejected");
    CHECK(OemCfgRuntimePatchPrepare(&patch, target, repl, NULL, 8,
                                    OEMCFG_RUNTIME_PATCH_REQUIRE_EXPECTED) ==
          OEMCFG_RUNTIME_ERR_INVALID, "missing expected rejected with guard flag");

    memset(&patch, 0, sizeof(patch));
    CHECK(OemCfgRuntimePatchPrepare(&patch, target, repl, original, 8,
                                    OEMCFG_RUNTIME_PATCH_REQUIRE_EXPECTED) == 0,
          "patch prepare for conflict test");
    memcpy(target, repl, 8);
    target[3] ^= 0xFF; /* external/OS update while patch is active */
    CHECK(OemCfgRuntimePatchRestoreBytes(&patch, target) ==
          OEMCFG_RUNTIME_ERR_GUARD && patch.state == 1,
          "restore refuses to clobber external change");
    memcpy(target, original, 8);
    CHECK(OemCfgRuntimePatchRestoreBytes(&patch, target) ==
          OEMCFG_RUNTIME_ALREADY && patch.state == 0 &&
          memcmp(target, original, 8) == 0, "restore detects already-original");
}

static void test_processor_features(void)
{
    oemcfg_u8 base[64], derived[64], derived2[64], other[64], bad[64];
    oemcfg_u32 i;

    for (i = 0; i < 64; ++i) base[i] = (i < 46u) ? (oemcfg_u8)((i * 7u + 3u) & 1u) : 0u;
    CHECK(OemCfgRuntimeValidateProcessorFeatures(base, 64) == 0, "features validate");
    CHECK(OemCfgRuntimeValidateProcessorFeatures(base, 63) ==
          OEMCFG_RUNTIME_ERR_INVALID, "features length rejected");
    memcpy(bad, base, 64);
    bad[10] = 2u;
    CHECK(OemCfgRuntimeValidateProcessorFeatures(bad, 64) ==
          OEMCFG_RUNTIME_ERR_INVALID, "features non-boolean rejected");

    CHECK(OemCfgRuntimeDeriveProcessorFeatures(base, "test-seed", 9, derived) == 0,
          "features derive");
    for (i = 0; i < 46; ++i) {
        CHECK(derived[i] == base[i], "known processor feature preserved");
    }
    for (i = 46; i < 64; ++i) {
        CHECK(derived[i] <= 1u, "derived processor feature boolean");
    }
    CHECK(memcmp(derived, base, 64) != 0, "derived features differ from original");
    CHECK(OemCfgRuntimeDeriveProcessorFeatures(base, "test-seed", 9, derived2) == 0 &&
          memcmp(derived, derived2, 64) == 0, "features deterministic");
    CHECK(OemCfgRuntimeDeriveProcessorFeatures(base, "other-seed", 10, other) == 0 &&
          memcmp(derived, other, 64) != 0, "features seed separated");

    memset(base, 0, 64);
    for (i = 0; i < 46; ++i) base[i] = (oemcfg_u8)(i & 1u);
    CHECK(OemCfgRuntimeDeriveProcessorFeatures(base, "s", 1, derived) == 0 &&
          memcmp(derived, base, 64) != 0, "all-zero tail still changes");
    CHECK(OemCfgRuntimeDeriveProcessorFeatures(NULL, "s", 1, derived) ==
          OEMCFG_RUNTIME_ERR_INVALID, "null orig rejected");
    CHECK(OemCfgRuntimeDeriveProcessorFeatures(base, NULL, 1, derived) ==
          OEMCFG_RUNTIME_ERR_INVALID, "null seed rejected");
    CHECK(OemCfgRuntimeDeriveProcessorFeatures(base, "s", 0, derived) ==
          OEMCFG_RUNTIME_ERR_INVALID, "empty seed rejected");
    CHECK(OemCfgRuntimeDeriveProcessorFeatures(base, "s", 64, derived) ==
          OEMCFG_RUNTIME_ERR_INVALID, "overlong seed rejected");
    CHECK(OemCfgRuntimeDeriveProcessorFeatures(base, "s", 1, NULL) ==
          OEMCFG_RUNTIME_ERR_INVALID, "null out rejected");
}

int main(void)
{
    test_x64_decoder();
    test_hook_plan_rel32();
    test_hook_plan_abs14_and_relocation();
    test_hook_plan_rejects();
    test_data_patch_journal();
    test_processor_features();
    if (failures != 0) {
        fprintf(stderr, "%d kernel runtime vector(s) failed\n", failures);
        return 1;
    }
    printf("kernel runtime vectors ok\n");
    return 0;
}
