/* Host-side CPU/SPD identity vectors for lab/driver/OemCfgFilter.c.
 * Compiled by tests/test_cpu_spd_contract.py with OEMCFG_HOST_TEST. */
#define OEMCFG_HOST_TEST 1
#include "../lab/driver/OemCfgFilter.c"

#include <stdio.h>
#include <string.h>

static int failures;

#define CHECK(cond, name) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL: %s\n", (name)); \
        failures++; \
    } \
} while (0)

static void test_cpu_profile_vectors(void)
{
    const OEMCFG_CPU_PROFILE *p;
    char brand[128];
    char pid[20];
    u32 regs[4];

    strcpy(g_Seed, "test-seed");
    p = OemCfgFilterSelectCpuProfile(g_Seed,
        "11th Gen Intel(R) Core(TM) i7-1165G7 @ 2.80GHz", "GenuineIntel");
    CHECK(p != NULL, "intel profile selected");
    if (p) {
        CHECK(strcmp(p->brand, "Intel(R) Core(TM) i9-13900K") == 0, "intel profile golden brand");
        CHECK(strcmp(p->vendor, "GenuineIntel") == 0, "intel profile vendor");
        CHECK(strcmp(p->manufacturer, "Intel(R) Corporation") == 0, "intel profile mfg");
        CHECK(p->family == 6 && p->model == 183 && p->stepping == 1, "intel profile fms");
        CHECK(p->signature == 0x000B0671u, "intel profile signature");
        CHECK(p->feature_edx == 0xBFEBFBFFu, "intel profile feature edx");
        CHECK(p->family_enum == 0xCF && p->family2_enum == 0x0303u, "intel profile family enums");
        CHECK(p->cores == 24 && p->threads == 32, "intel profile cores");
        CHECK(p->base_mhz == 3000 && p->max_mhz == 5800, "intel profile clocks");
        CHECK(p->l1_kb == 1920 && p->l2_kb == 32768 && p->l3_kb == 36864, "intel profile caches");
        OemCfgFilterCpuProcessorIdText(p, pid, sizeof(pid));
        CHECK(strcmp(pid, "BFEBFBFF000B0671") == 0, "intel processor id text");
    }
    OemCfgFilterDeriveCpuBrand(g_Seed,
        "11th Gen Intel(R) Core(TM) i7-1165G7 @ 2.80GHz", "GenuineIntel", brand, sizeof(brand));
    CHECK(strcmp(brand, "Intel(R) Core(TM) i9-13900K @ 2.80GHz") == 0,
          "intel brand preserves clock suffix");
    OemCfgFilterDeriveCpuBrand("other-seed",
        "11th Gen Intel(R) Core(TM) i7-1165G7 @ 2.80GHz", "GenuineIntel", brand, sizeof(brand));
    CHECK(strcmp(brand, "Intel(R) Core(TM) i5-12400 @ 2.80GHz") == 0,
          "intel brand seed separated");
    OemCfgFilterDeriveCpuBrand("", "", "GenuineIntel", brand, sizeof(brand));
    CHECK(brand[0] == 0, "empty original brand yields empty");

    strcpy(g_Seed, "test-seed");
    p = OemCfgFilterSelectCpuProfile(g_Seed,
        "AMD Ryzen 7 5800H with Radeon Graphics", "AuthenticAMD");
    CHECK(p && strcmp(p->brand, "AMD Ryzen 7 5800X 8-Core Processor") == 0 &&
              strcmp(p->vendor, "AuthenticAMD") == 0 &&
              strcmp(p->manufacturer, "Advanced Micro Devices, Inc.") == 0,
          "amd profile golden");
    CHECK(p && p->signature == 0x00A20F10u && p->feature_edx == 0x178BFBFFu &&
              p->family_enum == 0x6B && p->cores == 8 && p->threads == 16,
          "amd profile fields");

    p = OemCfgFilterSelectCpuProfile(g_Seed, "QEMU Virtual CPU version 2.5+", "GenuineIntel");
    CHECK(p && strcmp(p->brand, "Intel(R) Xeon(R) Gold 6248R CPU") == 0 &&
              p->signature == 0x00050657u && p->cores == 24 && p->threads == 48,
          "virtual profile golden");

    p = OemCfgFilterSelectCpuProfile(g_Seed, "ARMv8 (64-bit) Processor", "ARM");
    CHECK(p && strcmp(p->brand, "Snapdragon(R) X Elite - X1E78100 - Qualcomm(R) Oryon(TM) CPU") == 0 &&
              p->family == 0xFE && p->family2_enum == 0x0101u && p->cores == 12,
          "arm profile golden");

    p = OemCfgFilterSelectCpuProfile(g_Seed, "Generic x86_64 Processor", "");
    CHECK(p && strcmp(p->brand, "Intel(R) Core(TM) i5-10400 CPU") == 0 &&
              p->signature == 0x000A0655u,
          "generic profile golden");

    /* Deliberate profile collision avoidance: when the selected profile equals
     * the original, advance within the same class. */
    strcpy(g_Seed, "test-seed");
    p = OemCfgFilterSelectCpuProfile(g_Seed,
        "AMD Ryzen 7 5800X 8-Core Processor", "AuthenticAMD");
    CHECK(p && strcmp(p->brand, "AMD Ryzen 9 7945HX with Radeon Graphics") == 0,
          "profile collision advances deterministically");

    /* Virtual CPUID identity leaves. */
    strcpy(g_Seed, "test-seed");
    p = OemCfgFilterSelectCpuProfile(g_Seed,
        "11th Gen Intel(R) Core(TM) i7-1165G7 @ 2.80GHz", "GenuineIntel");
    CHECK(p != NULL, "profile for cpuid");
    if (p) {
        u8 vend[13];
        memset(regs, 0, sizeof(regs));
        CHECK(OemCfgFilterVirtualCpuid(p, 0, 0, regs) == 1, "cpuid leaf0 handled");
        memcpy(vend, &regs[1], 4); memcpy(vend + 4, &regs[3], 4); memcpy(vend + 8, &regs[2], 4);
        vend[12] = 0;
        CHECK(strcmp((const char *)vend, "GenuineIntel") == 0, "cpuid leaf0 vendor");
        CHECK(OemCfgFilterVirtualCpuid(p, 1, 0, regs) == 1 &&
                  regs[0] == 0x000B0671u && regs[3] == 0xBFEBFBFFu,
              "cpuid leaf1 signature/features");
        CHECK(OemCfgFilterVirtualCpuid(p, 0x16u, 0, regs) == 1 &&
                  regs[0] == 3000 && regs[1] == 5800,
              "cpuid leaf16 clocks");
        {
            char b[49]; u32 i;
            memset(b, 0, sizeof(b));
            for (i = 0; i < 3; ++i) {
                CHECK(OemCfgFilterVirtualCpuid(p, 0x80000002u + i, 0, regs) == 1,
                      "cpuid brand leaf");
                memcpy(b + i * 16, regs, 16);
            }
            b[48] = 0;
            CHECK(strncmp(b, "Intel(R) Core(TM) i9-13900K", 27) == 0, "cpuid brand string");
        }
        regs[0] = 0x11111111u; regs[1] = 0x22222222u;
        regs[2] = 0x33333333u; regs[3] = 0x44444444u;
        CHECK(OemCfgFilterVirtualCpuid(p, 0x12345678u, 0, regs) == 0 &&
                  regs[0] == 0x11111111u && regs[1] == 0x22222222u &&
                  regs[2] == 0x33333333u && regs[3] == 0x44444444u,
              "cpuid non-identity leaf untouched");
    }
}

static void append_smbios_struct(u8 *out, ULONG *pos, const u8 *fmt, ULONG fmtlen,
                                 const char *const *strs, ULONG nstr)
{
    ULONG i, j;
    memcpy(out + *pos, fmt, fmtlen);
    *pos += fmtlen;
    for (i = 0; i < nstr; ++i) {
        ULONG l = (ULONG)strlen(strs[i]);
        memcpy(out + *pos, strs[i], l);
        *pos += l;
        out[(*pos)++] = 0;
    }
    out[(*pos)++] = 0;
    if (nstr == 0) out[(*pos)++] = 0;
    (void)j;
}

static void test_spd_vectors(void)
{
    u8 spd1[OEMCFG_SPD_LEN], spd2[OEMCFG_SPD_LEN], spdOther[OEMCFG_SPD_LEN];
    u8 patched[OEMCFG_SPD_LEN];
    u8 before[OEMCFG_SPD_LEN];
    u8 out[32];
    OEMCFG_DIMM_INFO d1, d2;
    u8 raw[1024];
    ULONG pos, len;
    u8 f17[0x34];
    static const char *const s17[] = { "Samsung", "S1234567", "ASSET-1", "M471A1K43CB1-CTD" };
    static const char *const s17e[] = { "Empty", "EMPTY-SER", "EMPTY-ASSET", "EMPTY-PART" };
    u8 endfmt[4];
    ULONG parsed;

    memset(&d1, 0, sizeof(d1));
    strcpy(d1.manufacturer, "Samsung");
    strcpy(d1.serial, "S1234567");
    strcpy(d1.part, "M471A1K43CB1-CTD");
    d1.module_mfg_id = 0x802C; d1.ctrl_mfg_id = 0x0098;
    d1.capacity_mb = 8192; d1.speed_mts = 3200;
    d2 = d1;
    strcpy(d2.serial, "S7654321");
    strcpy(d2.part, "M471A1K43DB1-CTD");

    OemCfgFilterSpdBuildVirtual("test-seed", 0, &d1, spd1);
    OemCfgFilterSpdBuildVirtual("test-seed", 0, &d1, spd2);
    CHECK(memcmp(spd1, spd2, sizeof(spd1)) == 0, "spd deterministic same seed");
    OemCfgFilterSpdBuildVirtual("other-seed", 0, &d1, spdOther);
    CHECK(memcmp(spd1, spdOther, sizeof(spd1)) != 0, "spd seed separated");
    OemCfgFilterSpdBuildVirtual("test-seed", 1, &d2, spd2);
    CHECK(memcmp(spd1, spd2, sizeof(spd1)) != 0, "spd dimm index/serial separated");
    CHECK(OemCfgFilterRd16(spd1 + 320) == 0x802C, "spd module mfg id matches type17");
    CHECK(OemCfgFilterRd16(spd1 + 351) == 0x0098, "spd dram mfg id matches type17");
    CHECK(spd1[2] == OEMCFG_SPD_DDR4_TYPE, "spd ddr4 memory type");
    CHECK(memcmp(spd1 + 329, "M471A1K43CB1-CTD    ", 20) == 0, "spd part number field");
    CHECK(OemCfgFilterRd16(spd1 + 126) == OemCfgFilterSpdCrc16(spd1, 126),
          "spd base crc valid");
    CHECK(OemCfgFilterRd16(spd1 + 254) == OemCfgFilterSpdCrc16(spd1 + 128, 126),
          "spd module crc valid");
    CHECK(OemCfgFilterSpdSMBusRead(spd1, OEMCFG_SPD_LEN, 0x50, 320, out, 4) == 1 &&
              out[0] == spd1[320] && out[3] == spd1[323],
          "spd smbus read 0x50");
    CHECK(OemCfgFilterSpdSMBusRead(spd1, OEMCFG_SPD_LEN, 0x57, 508, out, 4) == 1 &&
              out[3] == spd1[511],
          "spd smbus read 0x57 tail");
    CHECK(OemCfgFilterSpdSMBusRead(spd1, OEMCFG_SPD_LEN, 0x4F, 0, out, 4) == 0,
          "spd smbus address 0x4f rejected");
    CHECK(OemCfgFilterSpdSMBusRead(spd1, OEMCFG_SPD_LEN, 0x58, 0, out, 4) == 0,
          "spd smbus address 0x58 rejected");
    CHECK(OemCfgFilterSpdSMBusRead(spd1, OEMCFG_SPD_LEN, 0x50, 510, out, 4) == 0,
          "spd smbus overflow rejected");
    CHECK(OemCfgFilterSpdSMBusRead(spd1, OEMCFG_SPD_LEN, 0x50, 512, out, 1) == 0,
          "spd smbus offset rejected");
    CHECK(OemCfgFilterSpdSMBusRead(NULL, OEMCFG_SPD_LEN, 0x50, 0, out, 1) == 0,
          "spd smbus null image rejected");
    CHECK(OemCfgFilterSpdSMBusRead(spd1, 256, 0x50, 0, out, 1) == 0,
          "spd smbus short image rejected");
    CHECK(OemCfgFilterSpdSMBusRead(spd1, OEMCFG_SPD_LEN, 0x50, 0, out, 0) == 0,
          "spd smbus zero length rejected");

    /* Patch-existing: preserves base timing bytes, changes identity + CRC. */
    memcpy(before, spd1, sizeof(before));
    memcpy(patched, spd1, sizeof(patched));
    CHECK(OemCfgFilterSpdPatchExisting("other-seed", 0, patched, sizeof(patched)) == 1,
          "spd patch existing ok");
    CHECK(memcmp(patched, before, 320) == 0, "spd patch preserves timing bytes");
    CHECK(memcmp(patched + 325, before + 325, 4) != 0, "spd patch derives serial");
    CHECK(memcmp(patched + 329, before + 329, 20) != 0, "spd patch derives part");
    CHECK(OemCfgFilterRd16(patched + 126) == OemCfgFilterSpdCrc16(patched, 126) &&
              OemCfgFilterRd16(patched + 254) == OemCfgFilterSpdCrc16(patched + 128, 126),
          "spd patch crcs valid");
    CHECK(OemCfgFilterSpdPatchExisting("other-seed", 0, patched, 256) == 0,
          "spd patch short rejected");
    CHECK(OemCfgFilterSpdPatchExisting("other-seed", 0, NULL, 512) == 0,
          "spd patch null rejected");

    /* Parse RawSMBIOSData Type 17 records and build SPD from them. */
    memset(raw, 0, sizeof(raw));
    raw[1] = 3; raw[2] = 2;
    pos = 8;
    memset(f17, 0, sizeof(f17));
    f17[0] = 17; f17[1] = 0x34; f17[2] = 0x01; f17[3] = 0x10;
    f17[0x0C] = 0x00; f17[0x0D] = 0x20; /* 8192 MB */
    f17[0x15] = 0x80; f17[0x16] = 0x0C; /* 3200 MT/s */
    f17[0x17] = 1; f17[0x18] = 2; f17[0x19] = 3; f17[0x1A] = 4;
    f17[0x2C] = 0x2C; f17[0x2D] = 0x80;
    f17[0x2E] = 0x34; f17[0x2F] = 0x12;
    f17[0x30] = 0x98; f17[0x31] = 0x00;
    f17[0x32] = 0x04; f17[0x33] = 0x03;
    append_smbios_struct(raw, &pos, f17, sizeof(f17), s17, 4);
    f17[2] = 0x02; f17[3] = 0x10; f17[0x0C] = 0; f17[0x0D] = 0;
    append_smbios_struct(raw, &pos, f17, sizeof(f17), s17e, 4);
    memset(endfmt, 0, sizeof(endfmt));
    endfmt[0] = 127; endfmt[1] = 4; endfmt[2] = 0xFF; endfmt[3] = 0xFF;
    append_smbios_struct(raw, &pos, endfmt, sizeof(endfmt), NULL, 0);
    len = pos - 8;
    raw[4] = (u8)(len & 0xFF); raw[5] = (u8)((len >> 8) & 0xFF);
    raw[6] = (u8)((len >> 16) & 0xFF); raw[7] = (u8)((len >> 24) & 0xFF);
    {
        OEMCFG_DIMM_INFO dimms[4];
        parsed = OemCfgFilterParseSmbiosType17(raw, (ULONG)sizeof(raw), dimms, 4);
        CHECK(parsed == 1, "type17 parse populated only");
        if (parsed == 1) {
            CHECK(strcmp(dimms[0].serial, "S1234567") == 0, "type17 serial parsed");
            CHECK(strcmp(dimms[0].part, "M471A1K43CB1-CTD") == 0, "type17 part parsed");
            CHECK(strcmp(dimms[0].manufacturer, "Samsung") == 0, "type17 mfg parsed");
            CHECK(dimms[0].capacity_mb == 8192 && dimms[0].speed_mts == 3200,
                  "type17 capacity/speed parsed");
            CHECK(dimms[0].module_mfg_id == 0x802C && dimms[0].ctrl_mfg_id == 0x0098,
                  "type17 jedec ids parsed");
            OemCfgFilterSpdBuildVirtual("test-seed", 0, &dimms[0], spd2);
            CHECK(OemCfgFilterRd16(spd2 + 320) == 0x802C, "parsed dimm spd id");
        }
        CHECK(OemCfgFilterParseSmbiosType17(raw, 8, dimms, 4) == 0, "type17 short blob no-op");
        CHECK(OemCfgFilterParseSmbiosType17(NULL, 100, dimms, 4) == 0, "type17 null no-op");
    }
}


static void test_processor_features_vectors(void)
{
    u8 orig[OEMCFG_PROC_FEATURES_LEN];
    u8 a[OEMCFG_PROC_FEATURES_LEN], b[OEMCFG_PROC_FEATURES_LEN];
    u8 c[OEMCFG_PROC_FEATURES_LEN];
    u8 zero[OEMCFG_PROC_FEATURES_LEN];
    ULONG i;

    for (i = 0; i < OEMCFG_PROC_FEATURES_LEN; ++i) orig[i] = (u8)((i % 5) == 0 ? 1 : 0);
    OemCfgFilterDeriveProcessorFeatures("test-seed", orig, a);
    OemCfgFilterDeriveProcessorFeatures("test-seed", orig, b);
    CHECK(memcmp(a, b, sizeof(a)) == 0, "processor features deterministic");
    OemCfgFilterDeriveProcessorFeatures("other-seed", orig, c);
    CHECK(memcmp(a, c, sizeof(a)) != 0, "processor features seed separated");
    CHECK(memcmp(a, orig, sizeof(a)) != 0, "processor features differ from original");
    CHECK(memcmp(a, orig, OEMCFG_PROC_FEATURES_KEEP) == 0,
          "processor features active bytes preserved");
    for (i = OEMCFG_PROC_FEATURES_KEEP; i < OEMCFG_PROC_FEATURES_LEN; ++i) {
        CHECK(a[i] == 0 || a[i] == 1, "processor features high slot boolean");
    }
    memset(zero, 0, sizeof(zero));
    OemCfgFilterDeriveProcessorFeatures("test-seed", zero, a);
    CHECK(memcmp(a, zero, OEMCFG_PROC_FEATURES_KEEP) == 0 &&
              memcmp(a, zero, sizeof(a)) != 0,
          "processor features zero original still derived");
    OemCfgFilterDeriveProcessorFeatures("test-seed", NULL, a);
    CHECK(a[0] == 0, "processor features null original safe");
}

int main(void)
{
    test_cpu_profile_vectors();
    test_spd_vectors();
    test_processor_features_vectors();
    if (failures != 0) {
        fprintf(stderr, "%d cpu/spd vector check(s) failed\n", failures);
        return 1;
    }
    printf("cpu/spd vectors: all checks passed\n");
    return 0;
}
