/* Host-side vectors for lab/uefi/OemCfgUefi.c.
 * Compiled by tests/test_uefi_vectors.py with -fshort-wchar. */
#include "../lab/uefi/OemCfgUefi.c"

#include <stdio.h>
#include <string.h>

static int failures;
#define CHECK(cond, name) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL: %s\n", (name)); \
        failures++; \
    } \
} while (0)

static u8 g_t_raw[4096];
static u32 g_t_raw_len;

static void raw_reset(void) { g_t_raw_len = 0; mem_zero(g_t_raw, sizeof(g_t_raw)); }

static void add_struct(u8 type, u16 handle, const u8 *fmt, u32 flen,
                       const char *const *strs, u32 nstr) {
    u8 *p = g_t_raw + g_t_raw_len;
    if (flen) mem_copy(p, fmt, flen);
    p[0] = type;
    p[1] = (u8)flen;
    wr16(p + 2, handle);
    g_t_raw_len += flen;
    for (u32 i = 0; i < nstr; ++i) {
        u32 l = s_len(strs[i]);
        mem_copy(g_t_raw + g_t_raw_len, strs[i], l);
        g_t_raw_len += l;
        g_t_raw[g_t_raw_len++] = 0;
    }
    g_t_raw[g_t_raw_len++] = 0;
    if (nstr == 0) g_t_raw[g_t_raw_len++] = 0;
}

static STRUC *find_type(u8 type, u32 nth) {
    for (u32 i = 0; i < g_nstruc; ++i) {
        if (g_struc[i].fmt[0] == type) {
            if (nth == 0) return &g_struc[i];
            nth--;
        }
    }
    return 0;
}

static void build_identity_table(void) {
    raw_reset();
    /* Type 1: serial, UUID, SKU, family. */
    u8 t1[0x1B];
    mem_zero(t1, sizeof(t1));
    t1[4] = 1; t1[5] = 2; t1[6] = 3; t1[7] = 4; t1[0x19] = 5; t1[0x1A] = 6;
    static const u8 old_uuid[16] = {
        0x33, 0x22, 0x11, 0x00, 0x55, 0x44, 0x77, 0x66,
        0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF
    };
    mem_copy(t1 + 8, old_uuid, 16);
    static const char *const s1[] = {
        "HP", "OMEN Test", "1.0", "SYS12345", "SKU-123", "103C_5335KV HP OMEN"
    };
    add_struct(1, 0x100, t1, sizeof(t1), s1, 6);

    /* Type 2: serial + asset tag. */
    u8 t2[0x0B];
    mem_zero(t2, sizeof(t2));
    t2[4] = 1; t2[5] = 2; t2[6] = 3; t2[7] = 4; t2[8] = 5;
    static const char *const s2[] = { "HP", "BoardProd", "A.1", "BOARD123", "BASSET99" };
    add_struct(2, 0x200, t2, sizeof(t2), s2, 5);

    /* Type 3 Chassis: 0x05 type byte, 0x06 version, 0x07 serial, 0x08 asset tag, OEM-defined at 0x0E. */
    u8 t3[0x15];
    mem_zero(t3, sizeof(t3));
    t3[4] = 1; t3[5] = 10; t3[6] = 2; t3[7] = 3; t3[8] = 4;
    t3[0x0E] = 0x11; t3[0x0F] = 0x22; t3[0x10] = 0x33; t3[0x11] = 0x44;
    static const char *const s3[] = { "HP", "ChassisVer", "CHASS123", "CASSET77" };
    add_struct(3, 0x300, t3, sizeof(t3), s3, 4);

    /* Type 4: optional processor serial/asset/part at 0x20/0x21/0x22. */
    u8 t4[0x23];
    mem_zero(t4, sizeof(t4));
    t4[4] = 4; t4[7] = 5; t4[0x10] = 6; t4[0x20] = 1; t4[0x21] = 2; t4[0x22] = 3;
    static const char *const s4[] = {
        "P12345", "PASSET", "PPART", "CPU Socket", "GenuineIntel", "Test CPU"
    };
    add_struct(4, 0x400, t4, sizeof(t4), s4, 6);

    /* Type 11: OEM strings containing original identities plus functional data. */
    u8 t11[5];
    mem_zero(t11, sizeof(t11));
    t11[4] = 7;
    static const char *const s11[] = {
        "OEM-FUNCTIONAL", "SYS12345", "prefix SYS12345 suffix", "BOARD123",
        "CHASS123", "00112233-4455-6677-8899-AABBCCDDEEFF", "P12345"
    };
    add_struct(11, 0xB00, t11, sizeof(t11), s11, 7);

    /* Type 17: populated DIMM (Size at 0x0C), manufacturer 0x17, serial 0x18,
       asset 0x19, part 0x1A, firmware 0x2B. */
    u8 t17[0x2C];
    mem_zero(t17, sizeof(t17));
    t17[0x0C] = 0x00; t17[0x0D] = 0x20; /* 8192 MB */
    t17[0x17] = 3; t17[0x18] = 1; t17[0x19] = 4; t17[0x1A] = 2; t17[0x2B] = 5;
    static const char *const s17[] = {
        "MEM12345", "PART-12345", "MEMORY-MFG", "MEM-ASSET", "FW-1.2"
    };
    add_struct(17, 0x1100, t17, sizeof(t17), s17, 5);

    /* Type 22: battery serial at 0x07. */
    u8 t22[0x1A];
    mem_zero(t22, sizeof(t22));
    t22[4] = 2; t22[5] = 3; t22[6] = 4; t22[7] = 1; t22[8] = 5;
    static const char *const s22[] = { "BAT123", "Front", "OEM", "2024-01-01", "Battery" };
    add_struct(22, 0x1600, t22, sizeof(t22), s22, 5);

    /* End-of-table marker. */
    u8 end[4];
    mem_zero(end, sizeof(end));
    add_struct(127, 0xFEFF, end, sizeof(end), 0, 0);
}

static void build_placeholder_table(void) {
    raw_reset();
    u8 t1[0x1B];
    mem_zero(t1, sizeof(t1));
    t1[4] = 1; t1[5] = 2; t1[6] = 3; t1[7] = 4; t1[0x19] = 5; t1[0x1A] = 6;
    static const char *const s1[] = {
        "HP", "Model", "1.0", "System Serial Number", "System SKU Number", "System Family"
    };
    add_struct(1, 0x100, t1, sizeof(t1), s1, 6);

    u8 t2[0x0B];
    mem_zero(t2, sizeof(t2));
    t2[4] = 1; t2[5] = 2; t2[6] = 3; t2[7] = 4; t2[8] = 5;
    static const char *const s2[] = {
        "HP", "Board", "A.1", "Default string", "To Be Filled By O.E.M."
    };
    add_struct(2, 0x200, t2, sizeof(t2), s2, 5);

    u8 t3[0x15];
    mem_zero(t3, sizeof(t3));
    t3[4] = 1; t3[5] = 10; t3[6] = 2; t3[7] = 3; t3[8] = 4;
    static const char *const s3[] = {
        "HP", "Ver", "Chassis Serial Number", "Asset Tag"
    };
    add_struct(3, 0x300, t3, sizeof(t3), s3, 4);

    u8 end[4];
    mem_zero(end, sizeof(end));
    add_struct(127, 0xFEFF, end, sizeof(end), 0, 0);
}

/* Single Type 3 table with configurable strings/OEM field.
 * oem_mode: 0 = unset (00), 1 = unset (FF), 2 = set (0x44332211). */
static void build_type3_table(const char *serial, const char *asset, int oem_mode) {
    raw_reset();
    u8 t3[0x15];
    mem_zero(t3, sizeof(t3));
    t3[4] = 1; t3[5] = 10; t3[6] = 2;
    const char *strs[5];
    u32 nstr = 0;
    strs[nstr++] = "HP";
    strs[nstr++] = "ChassisVer";
    if (serial && serial[0] != 0) {
        t3[7] = (u8)(nstr + 1);
        strs[nstr++] = serial;
    }
    if (asset && asset[0] != 0) {
        t3[8] = (u8)(nstr + 1);
        strs[nstr++] = asset;
    }
    if (oem_mode == 1) {
        t3[0x0E] = 0xFF; t3[0x0F] = 0xFF; t3[0x10] = 0xFF; t3[0x11] = 0xFF;
    } else if (oem_mode == 2) {
        t3[0x0E] = 0x11; t3[0x0F] = 0x22; t3[0x10] = 0x33; t3[0x11] = 0x44;
    }
    add_struct(3, 0x300, t3, sizeof(t3), strs, nstr);
    u8 end[4];
    mem_zero(end, sizeof(end));
    add_struct(127, 0xFEFF, end, sizeof(end), 0, 0);
}

static void test_identity_patches(void) {
    build_identity_table();
    int pr = parse_table(g_t_raw, g_t_raw_len);
    CHECK(pr == 0, "parse identity table");
    if (pr != 0) return;
    u32 applied = 0, skipped = 0;
    g_fields = 0xFF;
    u32 dimms = apply_patches("test-seed", &applied, &skipped);
    CHECK(dimms == 1, "one populated DIMM");

    char val[64];
    STRUC *t1 = find_type(1, 0);
    CHECK(t1 != 0, "type1 present");
    if (t1) {
        CHECK(get_string(t1, 0x07, val, sizeof(val)) && strcmp(val, "JCB41848") == 0,
              "type1 serial derived");
        CHECK(get_string(t1, 0x19, val, sizeof(val)) && strcmp(val, "CPA-269") == 0,
              "type1 sku derived");
        CHECK(get_string(t1, 0x1A, val, sizeof(val)) &&
                  strcmp(val, "285T_5068PI HP OMEN") == 0,
              "type1 family derived (brand words kept)");
        char uuid[40];
        format_uuid_le_text(t1->fmt + 8, uuid, 1, 0, 1);
        CHECK(strcmp(uuid, "AAAB674C-5F50-4900-92D3-20DEC781653D") == 0,
              "type1 uuid derived");
    }

    STRUC *t2 = find_type(2, 0);
    CHECK(t2 != 0, "type2 present");
    if (t2) {
        CHECK(get_string(t2, 0x07, val, sizeof(val)) && strcmp(val, "XUGCY729") == 0,
              "type2 serial derived");
        CHECK(get_string(t2, 0x08, val, sizeof(val)) && strcmp(val, "SQMCPX09") == 0,
              "type2 asset derived");
    }

    STRUC *t3 = find_type(3, 0);
    CHECK(t3 != 0, "type3 present");
    if (t3) {
        CHECK(get_string(t3, 0x07, val, sizeof(val)) && strcmp(val, "HOKLP690") == 0,
              "type3 serial at 0x07 derived");
        CHECK(get_string(t3, 0x08, val, sizeof(val)) && strcmp(val, "BFZJYX01") == 0,
              "type3 asset at 0x08 derived");
        CHECK(rd32(t3->fmt + 0x0E) != 0x44332211u, "type3 OEM field derived");
    }

    STRUC *t4 = find_type(4, 0);
    CHECK(t4 != 0, "type4 present");
    if (t4) {
        CHECK(get_string(t4, 0x20, val, sizeof(val)) && strcmp(val, "T77462") == 0,
              "type4 serial derived");
        CHECK(get_string(t4, 0x21, val, sizeof(val)) && strcmp(val, "VCDMVL") == 0,
              "type4 asset derived");
        CHECK(get_string(t4, 0x22, val, sizeof(val)) && strcmp(val, "HUXTF") == 0,
              "type4 part derived");
    }

    STRUC *t17 = find_type(17, 0);
    CHECK(t17 != 0, "type17 present");
    if (t17) {
        CHECK(get_string(t17, 0x18, val, sizeof(val)) && strcmp(val, "BKU37268") == 0,
              "type17 serial derived");
        CHECK(get_string(t17, 0x1A, val, sizeof(val)) && strcmp(val, "XOUG-70034") == 0,
              "type17 part derived");
    }

    STRUC *t22 = find_type(22, 0);
    CHECK(t22 != 0, "type22 present");
    if (t22) {
        CHECK(get_string(t22, 0x07, val, sizeof(val)) && strcmp(val, "CPX030") == 0,
              "type22 battery serial derived");
    }

    STRUC *t11 = find_type(11, 0);
    CHECK(t11 != 0, "type11 present");
    if (t11) {
        static const char *const exp[] = {
            "OEM-FUNCTIONAL", "JCB41848", "prefix JCB41848 suffix",
            "XUGCY729", "HOKLP690", "AAAB674C-5F50-4900-92D3-20DEC781653D", "T77462"
        };
        for (u32 i = 0; i < 7 && i < (u32)t11->nstr; ++i) {
            CHECK(strcmp(t11->strs[i], exp[i]) == 0, "type11 token scrubbed");
        }
        CHECK(t11->nstr == 7, "type11 string count preserved");
    }
    CHECK(g_oem_tokens_scrubbed >= 6, "type11 token counter");
    CHECK(skipped == 0, "no placeholders skipped in identity table");

    static const char *const forbidden[] = {
        "SYS12345", "BOARD123", "CHASS123", "BASSET99", "CASSET77",
        "P12345", "MEM12345", "PART-12345", "BAT123", "00112233-4455-6677-8899-AABBCCDDEEFF"
    };
    for (u32 i = 0; i < sizeof(forbidden) / sizeof(forbidden[0]); ++i) {
        int found = 0;
        for (u32 k = 0; k < g_nstruc && !found; ++k) {
            for (u32 j = 0; j < (u32)g_struc[k].nstr; ++j) {
                if (strstr(g_struc[k].strs[j], forbidden[i])) found = 1;
            }
        }
        CHECK(!found, "original identity token absent after patch");
    }
}

static void test_placeholders_kept(void) {
    build_placeholder_table();
    int pr = parse_table(g_t_raw, g_t_raw_len);
    CHECK(pr == 0, "parse placeholder table");
    if (pr != 0) return;
    u32 applied = 0, skipped = 0;
    g_fields = 0xFF;
    apply_patches("test-seed", &applied, &skipped);
    CHECK(applied == 2, "UUID and chassis serial patched in placeholder table");
    CHECK(skipped > 0, "placeholder skips counted");
    char val[64] = { 0 };
    STRUC *t3 = find_type(3, 0);
    CHECK(t3 != 0, "placeholder type3 present");
    if (t3) {
        CHECK(get_string(t3, 0x07, val, sizeof(val)) &&
                  strcmp(val, "Hoklpuv Uxtwsk Pycull") == 0 &&
                  strcmp(val, "Chassis Serial Number") != 0,
              "chassis serial placeholder now derived");
        CHECK(strlen(val) == strlen("Chassis Serial Number"),
              "chassis serial placeholder length preserved");
        CHECK(get_string(t3, 0x08, val, sizeof(val)) && strcmp(val, "Asset Tag") == 0,
              "chassis asset placeholder kept");
    }
    STRUC *t2 = find_type(2, 0);
    if (t2) {
        CHECK(get_string(t2, 0x07, val, sizeof(val)) && strcmp(val, "Default string") == 0,
              "baseboard serial placeholder kept");
        CHECK(get_string(t2, 0x08, val, sizeof(val)) && strcmp(val, "To Be Filled By O.E.M.") == 0,
              "baseboard asset placeholder kept");
    }
    STRUC *t1 = find_type(1, 0);
    if (t1) {
        CHECK(get_string(t1, 0x07, val, sizeof(val)) && strcmp(val, "System Serial Number") == 0,
              "system serial placeholder kept");
    }
}

static void test_chassis_serial_policy(void) {
    static const char *const kPlaceholders[] = {
        "Chassis Serial Number", "Chassis Serial", "Default string"
    };
    char val[64] = { 0 }, exp[64] = { 0 };
    for (u32 i = 0; i < sizeof(kPlaceholders) / sizeof(kPlaceholders[0]); ++i) {
        build_type3_table(kPlaceholders[i], "Asset Tag", 0);
        CHECK(parse_table(g_t_raw, g_t_raw_len) == 0, "parse chassis placeholder table");
        u32 applied = 0, skipped = 0;
        g_fields = 4;
        apply_patches("test-seed", &applied, &skipped);
        STRUC *t3 = find_type(3, 0);
        derive_pattern("test-seed", "chassis-serial", kPlaceholders[i], exp);
        CHECK(t3 != 0 && get_string(t3, 0x07, val, sizeof(val)) &&
                  strcmp(val, exp) == 0 && strcmp(val, kPlaceholders[i]) != 0,
              "chassis serial placeholder derived by policy");
        CHECK(strlen(val) == strlen(kPlaceholders[i]),
              "chassis serial placeholder length preserved");
        CHECK(strcmp(exp, kPlaceholders[i]) != 0, "chassis derivation changes placeholder");
        CHECK(t3 != 0 && get_string(t3, 0x08, val, sizeof(val)) &&
                  strcmp(val, "Asset Tag") == 0,
              "unrelated chassis asset placeholder kept");
        CHECK(t3 != 0 && get_string(t3, 0x06, val, sizeof(val)) &&
                  strcmp(val, "ChassisVer") == 0,
              "chassis version string kept");
    }

    /* Repeated same-seed derivation is stable; another seed changes it. */
    char first[64] = { 0 }, repeated[64] = { 0 }, other[64] = { 0 }, expected_other[64] = { 0 };
    build_type3_table("Chassis Serial Number", "Asset Tag", 0);
    CHECK(parse_table(g_t_raw, g_t_raw_len) == 0, "parse chassis repeated table");
    u32 applied = 0, skipped = 0;
    g_fields = 4;
    apply_patches("test-seed", &applied, &skipped);
    STRUC *t3 = find_type(3, 0);
    CHECK(t3 != 0 && get_string(t3, 0x07, first, sizeof(first)),
          "chassis serial first derived");
    CHECK(parse_table(g_t_raw, g_t_raw_len) == 0, "reparse chassis repeated table");
    applied = 0; skipped = 0;
    g_fields = 4;
    apply_patches("test-seed", &applied, &skipped);
    t3 = find_type(3, 0);
    CHECK(t3 != 0 && get_string(t3, 0x07, repeated, sizeof(repeated)) &&
              strcmp(first, repeated) == 0,
          "chassis serial placeholder repeated seed deterministic");
    CHECK(parse_table(g_t_raw, g_t_raw_len) == 0, "reparse chassis other-seed table");
    applied = 0; skipped = 0;
    g_fields = 4;
    apply_patches("other-seed", &applied, &skipped);
    t3 = find_type(3, 0);
    derive_pattern("other-seed", "chassis-serial", "Chassis Serial Number", expected_other);
    CHECK(t3 != 0 && get_string(t3, 0x07, other, sizeof(other)) &&
              strcmp(other, expected_other) == 0 && strcmp(first, other) != 0,
          "chassis serial placeholder seed separated");
}

static void test_chassis_type3_offsets_oem(void) {
    char val[64];
    u8 h[32], exp_oem[4];

    /* OEM set: derived at 0x0E; type byte/version/serial/asset offsets exact. */
    build_type3_table("CHASS123", "CASSET77", 2);
    CHECK(parse_table(g_t_raw, g_t_raw_len) == 0, "parse type3 oem-set table");
    u32 applied = 0, skipped = 0;
    g_fields = 4;
    apply_patches("test-seed", &applied, &skipped);
    STRUC *t3 = find_type(3, 0);
    CHECK(t3 != 0, "type3 oem-set present");
    if (t3) {
        CHECK(t3->fmt[5] == 10, "type3 chassis type byte at 0x05 kept");
        CHECK(get_string(t3, 0x06, val, sizeof(val)) && strcmp(val, "ChassisVer") == 0,
              "type3 version at 0x06 kept");
        CHECK(get_string(t3, 0x07, val, sizeof(val)) && strcmp(val, "HOKLP690") == 0,
              "type3 serial at 0x07 derived");
        CHECK(get_string(t3, 0x08, val, sizeof(val)) && strcmp(val, "BFZJYX01") == 0,
              "type3 asset at 0x08 derived");
        derive_hash("test-seed", "chassis-oem", h);
        mem_copy(exp_oem, h, 4);
        CHECK(mem_cmp(t3->fmt + 0x0E, exp_oem, 4) == 0,
              "type3 OEM at 0x0E derived");
    }

    /* OEM unset (00): kept and skipped. */
    build_type3_table("CHASS123", "CASSET77", 0);
    CHECK(parse_table(g_t_raw, g_t_raw_len) == 0, "parse type3 oem-zero table");
    applied = 0; skipped = 0;
    g_fields = 4;
    apply_patches("test-seed", &applied, &skipped);
    t3 = find_type(3, 0);
    CHECK(t3 != 0 && rd32(t3->fmt + 0x0E) == 0, "type3 OEM zero unset kept");
    CHECK(t3 != 0 && get_string(t3, 0x07, val, sizeof(val)) &&
              strcmp(val, "HOKLP690") == 0,
          "type3 serial derived with OEM zero");

    /* OEM unset (FF): kept and skipped. */
    build_type3_table("CHASS123", "CASSET77", 1);
    CHECK(parse_table(g_t_raw, g_t_raw_len) == 0, "parse type3 oem-ff table");
    applied = 0; skipped = 0;
    g_fields = 4;
    apply_patches("test-seed", &applied, &skipped);
    t3 = find_type(3, 0);
    CHECK(t3 != 0 && rd32(t3->fmt + 0x0E) == 0xFFFFFFFFu, "type3 OEM FF unset kept");
    CHECK(t3 != 0 && get_string(t3, 0x08, val, sizeof(val)) &&
              strcmp(val, "BFZJYX01") == 0,
          "type3 asset derived with OEM FF");

    /* Empty/unset serial index 0 is kept; asset still derived. */
    build_type3_table("", "CASSET77", 2);
    CHECK(parse_table(g_t_raw, g_t_raw_len) == 0, "parse type3 empty-serial table");
    applied = 0; skipped = 0;
    g_fields = 4;
    apply_patches("test-seed", &applied, &skipped);
    t3 = find_type(3, 0);
    CHECK(t3 != 0 && t3->fmt[7] == 0, "type3 empty serial index kept");
    CHECK(t3 != 0 && get_string(t3, 0x08, val, sizeof(val)) &&
              strcmp(val, "BFZJYX01") == 0,
          "type3 asset derived when serial empty");
    CHECK(skipped >= 1, "type3 empty serial counted skipped");
}

static void test_flags_and_determinism(void) {
    build_identity_table();
    CHECK(parse_table(g_t_raw, g_t_raw_len) == 0, "reparse for flags");
    u32 applied = 0, skipped = 0;
    g_fields = 1; /* only Type 1 strings */
    apply_patches("test-seed", &applied, &skipped);
    STRUC *t3 = find_type(3, 0);
    char val[64];
    CHECK(t3 && get_string(t3, 0x07, val, sizeof(val)) && strcmp(val, "CHASS123") == 0,
          "masked-off type3 left original");
    /* Same seed produces same first derived value; different seed changes it. */
    char a[64], b[64];
    derive_pattern("seed-a", "system-serial", "SYS12345", a);
    derive_pattern("seed-a", "system-serial", "SYS12345", b);
    CHECK(strcmp(a, b) == 0, "deterministic derivation");
    derive_pattern("seed-b", "system-serial", "SYS12345", b);
    CHECK(strcmp(a, b) != 0, "seed separated derivation");
    CHECK(strlen(a) == strlen("SYS12345"), "length preserved");
}


static void test_placeholder_parity_and_seed_contract(void) {
    static const char *const extras[] = {
        "System Asset Tag", "Asset-1234567890", "OEM Asset Tag",
        "Not Applicable", "Not Present", "Not Known"
    };
    for (u32 i = 0; i < sizeof(extras) / sizeof(extras[0]); ++i) {
        CHECK(is_placeholder(extras[i]), "uefi placeholder parity extra");
        char lower[64];
        u32 n = s_len(extras[i]);
        for (u32 k = 0; k <= n; ++k) {
            char c = extras[i][k];
            if (c >= 'A' && c <= 'Z') c = (char)(c - 'A' + 'a');
            lower[k] = c;
        }
        CHECK(is_placeholder(lower), "uefi placeholder parity case-insensitive");
    }
    CHECK(!is_placeholder("UNIQUE-ASSET-42"), "uefi placeholder parity real asset");

    CHECK(seed_text_valid("phase3-lab07-vm", 15), "uefi seed 15 valid");
    CHECK(seed_text_valid("phase3-lab07-vm-1234567", 23), "uefi seed 23 valid");
    {
        char s63[64];
        mem_zero(s63, sizeof(s63));
        for (u32 i = 0; i < 63; ++i) s63[i] = 'a';
        CHECK(seed_text_valid(s63, 63), "uefi seed 63 valid");
        s63[63] = 'a';
        CHECK(!seed_text_valid(s63, 64), "uefi seed 64 rejected");
    }
    CHECK(!seed_text_valid("", 0), "uefi empty seed rejected");
    CHECK(!seed_text_valid("bad\nseed", 8), "uefi newline seed rejected");
    {
        char tab[4] = { 'a', '\t', 'b', 0 };
        CHECK(!seed_text_valid(tab, 3), "uefi control seed rejected");
        char hi[3] = { 'a', (char)0xC3, 0 };
        CHECK(!seed_text_valid(hi, 2), "uefi non-ascii seed rejected");
    }
}

int main(void) {
    test_identity_patches();
    test_placeholders_kept();
    test_chassis_serial_policy();
    test_chassis_type3_offsets_oem();
    test_flags_and_determinism();
    test_placeholder_parity_and_seed_contract();
    if (failures != 0) {
        fprintf(stderr, "%d failure(s)\n", failures);
        return 1;
    }
    printf("uefi vectors: OK\n");
    return 0;
}
