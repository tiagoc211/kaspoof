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

static int has_day_shape(const char *s) {
    if (s_len(s) != 10) return 0;
    if ((s[2] != '/' && s[2] != '-') || (s[5] != '/' && s[5] != '-')) return 0;
    for (u32 i = 0; i < 10; ++i) {
        if (i == 2 || i == 5) continue;
        if (s[i] < '0' || s[i] > '9') return 0;
    }
    int mo = (s[0] - '0') * 10 + (s[1] - '0');
    int da = (s[3] - '0') * 10 + (s[4] - '0');
    return mo >= 1 && mo <= 12 && da >= 1 && da <= 28;
}

static void build_identity_table(void) {
    raw_reset();
    /* Type 0 BIOS: vendor 0x04, version 0x05, release date 0x08. */
    u8 t0[0x12];
    mem_zero(t0, sizeof(t0));
    t0[4] = 1; t0[5] = 2; t0[8] = 3;
    static const char *const s0[] = { "AMI", "1.23.4", "03/26/2021" };
    add_struct(0, 0x000, t0, sizeof(t0), s0, 3);

    /* Type 1: manufacturer 0x04, product 0x05, version 0x06, serial 0x07,
       UUID 0x08, SKU 0x19, family 0x1A. */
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

    /* Type 2: manufacturer/product/version/serial/asset. */
    u8 t2[0x0B];
    mem_zero(t2, sizeof(t2));
    t2[4] = 1; t2[5] = 2; t2[6] = 3; t2[7] = 4; t2[8] = 5;
    static const char *const s2[] = { "HP", "BoardProd", "A.1", "BOARD123", "BASSET99" };
    add_struct(2, 0x200, t2, sizeof(t2), s2, 5);

    /* Type 3 Chassis: manufacturer 0x04, type byte 0x05, version 0x06,
       serial 0x07, asset tag 0x08, OEM-defined at 0x0E. */
    u8 t3[0x15];
    mem_zero(t3, sizeof(t3));
    t3[4] = 1; t3[5] = 10; t3[6] = 2; t3[7] = 3; t3[8] = 4;
    t3[0x0E] = 0x11; t3[0x0F] = 0x22; t3[0x10] = 0x33; t3[0x11] = 0x44;
    static const char *const s3[] = { "HP", "ChassisVer", "CHASS123", "CASSET77" };
    add_struct(3, 0x300, t3, sizeof(t3), s3, 4);

    /* Type 4: manufacturer 0x07, version 0x10, optional serial/asset/part at
       0x20/0x21/0x22. Processor Family enum (0x06) and CPUID (0x08..0x0F)
       stay hardware-backed. */
    u8 t4[0x23];
    mem_zero(t4, sizeof(t4));
    t4[4] = 4; t4[6] = 0xB3; t4[7] = 5; t4[0x08] = 0xAA; t4[0x0F] = 0x55;
    t4[0x10] = 6; t4[0x20] = 1; t4[0x21] = 2; t4[0x22] = 3;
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
    u8 t0[0x12];
    mem_zero(t0, sizeof(t0));
    t0[4] = 1; t0[5] = 2; t0[8] = 3;
    static const char *const s0[] = { "Default string", "Unknown", "Not Specified" };
    add_struct(0, 0x000, t0, sizeof(t0), s0, 3);

    u8 t1[0x1B];
    mem_zero(t1, sizeof(t1));
    t1[4] = 1; t1[5] = 2; t1[6] = 3; t1[7] = 4; t1[0x19] = 5; t1[0x1A] = 6;
    static const char *const s1[] = {
        "Default string", "System Product Name", "x.x",
        "System Serial Number", "System SKU Number", "System Family"
    };
    add_struct(1, 0x100, t1, sizeof(t1), s1, 6);

    u8 t2[0x0B];
    mem_zero(t2, sizeof(t2));
    t2[4] = 1; t2[5] = 2; t2[6] = 3; t2[7] = 4; t2[8] = 5;
    static const char *const s2[] = {
        "Default string", "To Be Filled By O.E.M.", "Unknown",
        "Default string", "To Be Filled By O.E.M."
    };
    add_struct(2, 0x200, t2, sizeof(t2), s2, 5);

    u8 t3[0x15];
    mem_zero(t3, sizeof(t3));
    t3[4] = 1; t3[5] = 10; t3[6] = 2; t3[7] = 3; t3[8] = 4;
    static const char *const s3[] = {
        "Default string", "Not Specified", "Chassis Serial Number", "Asset Tag"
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

static void build_multi_table(void) {
    raw_reset();
    static const char *const sb[] = { "HP", "BoardProd", "A.1", "BOARD123", "BASSET99" };
    u8 tb[0x0B];
    mem_zero(tb, sizeof(tb));
    tb[4] = 1; tb[5] = 2; tb[6] = 3; tb[7] = 4; tb[8] = 5;
    add_struct(2, 0x201, tb, sizeof(tb), sb, 5);
    add_struct(2, 0x202, tb, sizeof(tb), sb, 5);

    static const char *const sc[] = { "HP", "ChassisVer", "CHASS123", "CASSET77" };
    u8 tc[0x15];
    mem_zero(tc, sizeof(tc));
    tc[4] = 1; tc[5] = 10; tc[6] = 2; tc[7] = 3; tc[8] = 4;
    tc[0x0E] = 0x11; tc[0x0F] = 0x22; tc[0x10] = 0x33; tc[0x11] = 0x44;
    add_struct(3, 0x301, tc, sizeof(tc), sc, 4);
    add_struct(3, 0x302, tc, sizeof(tc), sc, 4);

    static const char *const sp[] = {
        "P12345", "PASSET", "PPART", "CPU Socket", "GenuineIntel", "Test CPU"
    };
    u8 tp[0x23];
    mem_zero(tp, sizeof(tp));
    tp[4] = 4; tp[6] = 0xB3; tp[7] = 5; tp[0x10] = 6;
    tp[0x20] = 1; tp[0x21] = 2; tp[0x22] = 3;
    add_struct(4, 0x401, tp, sizeof(tp), sp, 6);
    add_struct(4, 0x402, tp, sizeof(tp), sp, 6);

    static const char *const sbat[] = { "BAT123", "Front", "OEM", "2024-01-01", "Battery" };
    u8 tb22[0x1A];
    mem_zero(tb22, sizeof(tb22));
    tb22[4] = 2; tb22[5] = 3; tb22[6] = 4; tb22[7] = 1; tb22[8] = 5;
    add_struct(22, 0x1601, tb22, sizeof(tb22), sbat, 5);
    add_struct(22, 0x1602, tb22, sizeof(tb22), sbat, 5);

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
    g_fields = 0x1FF;
    u32 dimms = apply_patches("test-seed", &applied, &skipped);
    CHECK(dimms == 1, "one populated DIMM");

    char val[64];
    STRUC *t0 = find_type(0, 0);
    CHECK(t0 != 0, "type0 present");
    if (t0) {
        CHECK(get_string(t0, 0x04, val, sizeof(val)) && strcmp(val, "MBG") == 0,
              "type0 bios vendor derived");
        CHECK(get_string(t0, 0x05, val, sizeof(val)) && strcmp(val, "8.28.5") == 0,
              "type0 bios version derived");
        CHECK(get_string(t0, 0x08, val, sizeof(val)) && strcmp(val, "07/25/2010") == 0 &&
                  has_day_shape(val) && val[2] == '/' && val[5] == '/',
              "type0 release date derived with date shape");
    }

    STRUC *t1 = find_type(1, 0);
    CHECK(t1 != 0, "type1 present");
    if (t1) {
        CHECK(get_string(t1, 0x04, val, sizeof(val)) && strcmp(val, "MW") == 0,
              "type1 manufacturer derived");
        CHECK(get_string(t1, 0x05, val, sizeof(val)) && strcmp(val, "FLCZ Brqr") == 0,
              "type1 product derived");
        CHECK(get_string(t1, 0x06, val, sizeof(val)) && strcmp(val, "2.4") == 0,
              "type1 version derived");
        CHECK(get_string(t1, 0x07, val, sizeof(val)) && strcmp(val, "JCB41848") == 0,
              "type1 serial derived");
        CHECK(get_string(t1, 0x19, val, sizeof(val)) && strcmp(val, "CPA-269") == 0,
              "type1 sku derived");
        CHECK(get_string(t1, 0x1A, val, sizeof(val)) &&
                  strcmp(val, "285T_5068PI HP OMEN") == 0,
              "type1 family derived (brand words kept)");
        char uuid[40];
        format_uuid_le_text(t1->fmt + 8, uuid, 1, 0, 1);
        CHECK(strcmp(uuid, "AAAB674C-5F50-4900-92D3-001018BE66B6") == 0,
              "type1 uuid derived (first 10 bytes hash, last 6 netcfg MAC)");
    }

    STRUC *t2 = find_type(2, 0);
    CHECK(t2 != 0, "type2 present");
    if (t2) {
        CHECK(get_string(t2, 0x04, val, sizeof(val)) && strcmp(val, "TS") == 0,
              "type2 manufacturer derived");
        CHECK(get_string(t2, 0x05, val, sizeof(val)) && strcmp(val, "LgykmSuac") == 0,
              "type2 product derived");
        CHECK(get_string(t2, 0x06, val, sizeof(val)) && strcmp(val, "G.5") == 0,
              "type2 version derived");
        CHECK(get_string(t2, 0x07, val, sizeof(val)) && strcmp(val, "XUGCY729") == 0,
              "type2 serial derived");
        CHECK(get_string(t2, 0x08, val, sizeof(val)) && strcmp(val, "SQMCPX09") == 0,
              "type2 asset derived");
    }

    STRUC *t3 = find_type(3, 0);
    CHECK(t3 != 0, "type3 present");
    if (t3) {
        CHECK(get_string(t3, 0x04, val, sizeof(val)) && strcmp(val, "GT") == 0,
              "type3 manufacturer derived");
        CHECK(get_string(t3, 0x06, val, sizeof(val)) && strcmp(val, "FxwsarxVst") == 0,
              "type3 version derived");
        CHECK(get_string(t3, 0x07, val, sizeof(val)) && strcmp(val, "HOKLP690") == 0,
              "type3 serial at 0x07 derived");
        CHECK(get_string(t3, 0x08, val, sizeof(val)) && strcmp(val, "BFZJYX01") == 0,
              "type3 asset at 0x08 derived");
        CHECK(rd32(t3->fmt + 0x0E) != 0x44332211u, "type3 OEM field derived");
    }

    STRUC *t4 = find_type(4, 0);
    CHECK(t4 != 0, "type4 present");
    if (t4) {
        CHECK(get_string(t4, 0x04, val, sizeof(val)) && strcmp(val, "CPU Socket") == 0,
              "type4 socket designation kept");
        CHECK(t4->fmt[0x06] == 0xCF, "type4 processor family enum derived");
        CHECK(rd32(t4->fmt + 0x08) == 0x000B0671u &&
                  rd32(t4->fmt + 0x0C) == 0xBFEBFBFFu,
              "type4 CPUID bytes derived");
        CHECK(get_string(t4, 0x07, val, sizeof(val)) &&
                  strcmp(val, "Intel(R) Corporation") == 0,
              "type4 manufacturer derived");
        CHECK(get_string(t4, 0x10, val, sizeof(val)) &&
                  strcmp(val, "Intel(R) Core(TM) i9-13900K") == 0,
              "type4 version derived");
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
            "XUGCY729", "HOKLP690", "AAAB674C-5F50-4900-92D3-001018BE66B6", "T77462"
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
        "P12345", "MEM12345", "PART-12345", "BAT123", "00112233-4455-6677-8899-AABBCCDDEEFF",
        "OMEN Test", "GenuineIntel", "Test CPU", "BoardProd", "ChassisVer", "1.23.4"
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
    g_fields = 0x1FF;
    apply_patches("test-seed", &applied, &skipped);
    CHECK(applied == 2, "UUID and chassis serial patched in placeholder table");
    CHECK(skipped > 0, "placeholder skips counted");
    char val[64] = { 0 };
    STRUC *t0 = find_type(0, 0);
    CHECK(t0 != 0, "placeholder type0 present");
    if (t0) {
        CHECK(get_string(t0, 0x04, val, sizeof(val)) && strcmp(val, "Default string") == 0,
              "type0 vendor placeholder kept");
        CHECK(get_string(t0, 0x05, val, sizeof(val)) && strcmp(val, "Unknown") == 0,
              "type0 version placeholder kept");
        CHECK(get_string(t0, 0x08, val, sizeof(val)) && strcmp(val, "Not Specified") == 0,
              "type0 date placeholder kept");
    }
    STRUC *t3 = find_type(3, 0);
    CHECK(t3 != 0, "placeholder type3 present");
    if (t3) {
        CHECK(get_string(t3, 0x04, val, sizeof(val)) && strcmp(val, "Default string") == 0,
              "type3 manufacturer placeholder kept");
        CHECK(get_string(t3, 0x06, val, sizeof(val)) && strcmp(val, "Not Specified") == 0,
              "type3 version placeholder kept");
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
        CHECK(get_string(t2, 0x04, val, sizeof(val)) && strcmp(val, "Default string") == 0,
              "baseboard manufacturer placeholder kept");
        CHECK(get_string(t2, 0x05, val, sizeof(val)) &&
                  strcmp(val, "To Be Filled By O.E.M.") == 0,
              "baseboard product placeholder kept");
        CHECK(get_string(t2, 0x06, val, sizeof(val)) && strcmp(val, "Unknown") == 0,
              "baseboard version placeholder kept");
        CHECK(get_string(t2, 0x07, val, sizeof(val)) && strcmp(val, "Default string") == 0,
              "baseboard serial placeholder kept");
        CHECK(get_string(t2, 0x08, val, sizeof(val)) &&
                  strcmp(val, "To Be Filled By O.E.M.") == 0,
              "baseboard asset placeholder kept");
    }
    STRUC *t1 = find_type(1, 0);
    if (t1) {
        CHECK(get_string(t1, 0x04, val, sizeof(val)) && strcmp(val, "Default string") == 0,
              "system manufacturer placeholder kept");
        CHECK(get_string(t1, 0x05, val, sizeof(val)) &&
                  strcmp(val, "System Product Name") == 0,
              "system product placeholder kept");
        CHECK(get_string(t1, 0x06, val, sizeof(val)) && strcmp(val, "x.x") == 0,
              "system version placeholder kept");
        CHECK(get_string(t1, 0x07, val, sizeof(val)) && strcmp(val, "System Serial Number") == 0,
              "system serial placeholder kept");
    }
}

static void test_empty_new_fields_kept(void) {
    raw_reset();
    u8 t0[0x12]; mem_zero(t0, sizeof(t0));
    static const char *const s0[] = { "unused" };
    add_struct(0, 0x001, t0, sizeof(t0), s0, 1);
    u8 t1[0x1B]; mem_zero(t1, sizeof(t1));
    static const char *const s1[] = { "unused" };
    add_struct(1, 0x101, t1, sizeof(t1), s1, 1);
    u8 t2[0x0B]; mem_zero(t2, sizeof(t2));
    static const char *const s2[] = { "unused" };
    add_struct(2, 0x201, t2, sizeof(t2), s2, 1);
    u8 t3[0x15]; mem_zero(t3, sizeof(t3)); t3[5] = 10;
    static const char *const s3[] = { "unused" };
    add_struct(3, 0x301, t3, sizeof(t3), s3, 1);
    u8 t4[0x23]; mem_zero(t4, sizeof(t4));
    static const char *const s4[] = { "unused" };
    add_struct(4, 0x401, t4, sizeof(t4), s4, 1);
    u8 t22[0x1A]; mem_zero(t22, sizeof(t22));
    static const char *const s22[] = { "unused" };
    add_struct(22, 0x1601, t22, sizeof(t22), s22, 1);
    u8 end[4]; mem_zero(end, sizeof(end));
    add_struct(127, 0xFEFF, end, sizeof(end), 0, 0);

    CHECK(parse_table(g_t_raw, g_t_raw_len) == 0, "parse empty-new-fields table");
    u32 applied = 0, skipped = 0;
    g_fields = 0x1FD; /* all fields except Type 1 UUID (always derived) */
    apply_patches("test-seed", &applied, &skipped);
    CHECK(applied == 0, "empty/unset fields not patched");
    CHECK(skipped > 0, "empty/unset fields counted skipped");
    for (u32 i = 0; i < g_nstruc; ++i) {
        u8 type = g_struc[i].fmt[0];
        if (type == 0 || type == 1 || type == 2) {
            CHECK(g_struc[i].fmt[4] == 0 && g_struc[i].fmt[5] == 0 && g_struc[i].fmt[6] == 0,
                  "empty Type 0/1/2 string indices untouched");
        }
        if (type == 4) CHECK(g_struc[i].fmt[7] == 0 && g_struc[i].fmt[0x10] == 0,
                             "empty Type 4 mfg/version indices untouched");
        if (type == 22) CHECK(g_struc[i].fmt[7] == 0, "empty Type 22 serial index untouched");
    }
    CHECK(g_struc[0].fmt[8] == 0, "empty Type 0 date index untouched");
}

static void test_date_derivation_shapes(void) {
    char a[64], b[64], c[64], other[64];
    derive_date("test-seed", "bios-date", "03/26/2021", a);
    CHECK(strcmp(a, "07/25/2010") == 0 && has_day_shape(a), "date MM/DD/YYYY derived");
    derive_date("test-seed", "bios-date", "03/26/2021", b);
    CHECK(strcmp(a, b) == 0, "date deterministic");
    derive_date("other-seed", "bios-date", "03/26/2021", c);
    CHECK(strcmp(a, c) != 0 && has_day_shape(c), "date seed separated");
    derive_date("test-seed", "bios-date", "2021-03-26", b);
    CHECK(strcmp(b, "2066-09-27") == 0 && b[4] == '-' && b[7] == '-',
          "date YYYY-MM-DD derived with shape");
    derive_date("test-seed", "bios-date", "03/26/21", c);
    CHECK(strcmp(c, "07/25/10") == 0, "date MM/DD/YY derived");
    CHECK(strlen(c) == 8 && c[2] == '/' && c[5] == '/', "date MM/DD/YY length preserved");
    derive_date("test-seed", "bios-date", "Rev 1.0", other);
    char expect[64];
    derive_pattern("test-seed", "bios-date", "Rev 1.0", expect);
    CHECK(strcmp(other, expect) == 0 && strlen(other) == strlen("Rev 1.0"),
          "non-date falls back to format-preserving pattern");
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
                  strcmp(val, "FxwsarxVst") == 0,
              "chassis version now derived");
        CHECK(t3 != 0 && get_string(t3, 0x04, val, sizeof(val)) &&
                  strcmp(val, "GT") == 0,
              "chassis manufacturer now derived");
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
        CHECK(get_string(t3, 0x04, val, sizeof(val)) && strcmp(val, "GT") == 0,
              "type3 manufacturer at 0x04 derived");
        CHECK(get_string(t3, 0x06, val, sizeof(val)) && strcmp(val, "FxwsarxVst") == 0,
              "type3 version at 0x06 derived");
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

static void test_multistructure_indexing(void) {
    char val[64], exp[64];
    build_multi_table();
    CHECK(parse_table(g_t_raw, g_t_raw_len) == 0, "parse multi table");
    u32 applied = 0, skipped = 0;
    g_fields = 0x1FF;
    apply_patches("test-seed", &applied, &skipped);

    STRUC *b0 = find_type(2, 0);
    STRUC *b1 = find_type(2, 1);
    CHECK(b0 && b1, "two Type 2 structures present");
    if (b0 && b1) {
        CHECK(get_string(b0, 0x04, val, sizeof(val)) && strcmp(val, "TS") == 0,
              "type2[0] manufacturer legacy domain");
        CHECK(get_string(b1, 0x04, val, sizeof(val)) && strcmp(val, "MO") == 0,
              "type2[1] manufacturer indexed domain");
        CHECK(get_string(b1, 0x05, val, sizeof(val)) &&
                  strcmp(val, "LgykmSuac") != 0,
              "type2[1] distinct from occurrence 0");
        derive_pattern("test-seed", "baseboard-serial:1", "BOARD123", exp);
        CHECK(get_string(b1, 0x07, val, sizeof(val)) && strcmp(val, exp) == 0,
              "type2[1] serial indexed derivation");
        derive_pattern("test-seed", "baseboard-asset:1", "BASSET99", exp);
        CHECK(get_string(b1, 0x08, val, sizeof(val)) && strcmp(val, exp) == 0,
              "type2[1] asset indexed derivation");
    }

    STRUC *c0 = find_type(3, 0);
    STRUC *c1 = find_type(3, 1);
    CHECK(c0 && c1, "two Type 3 structures present");
    if (c0 && c1) {
        CHECK(get_string(c0, 0x04, val, sizeof(val)) && strcmp(val, "GT") == 0,
              "type3[0] manufacturer legacy domain");
        CHECK(get_string(c1, 0x04, val, sizeof(val)) && strcmp(val, "DU") == 0,
              "type3[1] manufacturer indexed domain");
        derive_pattern("test-seed", "chassis-serial:1", "CHASS123", exp);
        CHECK(get_string(c1, 0x07, val, sizeof(val)) && strcmp(val, exp) == 0,
              "type3[1] serial indexed derivation");
        derive_pattern("test-seed", "chassis-version:1", "ChassisVer", exp);
        CHECK(get_string(c1, 0x06, val, sizeof(val)) && strcmp(val, exp) == 0,
              "type3[1] version indexed derivation");
        u8 h0[32], h1[32];
        derive_hash("test-seed", "chassis-oem", h0);
        derive_hash("test-seed", "chassis-oem:1", h1);
        CHECK(mem_cmp(c0->fmt + 0x0E, h0, 4) == 0 &&
                  mem_cmp(c1->fmt + 0x0E, h1, 4) == 0 &&
                  mem_cmp(h0, h1, 4) != 0,
              "type3 OEM indexed derivation");
    }

    STRUC *p0 = find_type(4, 0);
    STRUC *p1 = find_type(4, 1);
    CHECK(p0 && p1, "two Type 4 structures present");
    if (p0 && p1) {
        CHECK(get_string(p0, 0x07, val, sizeof(val)) &&
                  strcmp(val, "Intel(R) Corporation") == 0,
              "type4[0] manufacturer coherent profile");
        CHECK(get_string(p1, 0x07, val, sizeof(val)) &&
                  strcmp(val, "Intel(R) Corporation") == 0,
              "type4[1] manufacturer coherent profile");
        derive_pattern("test-seed", "processor-serial:1", "P12345", exp);
        CHECK(get_string(p1, 0x20, val, sizeof(val)) && strcmp(val, exp) == 0,
              "type4[1] serial indexed derivation");
        CHECK(get_string(p1, 0x10, val, sizeof(val)) &&
                  strcmp(val, "Intel(R) Core(TM) i9-13900K") == 0,
              "type4[1] version coherent profile");
    }

    STRUC *bat0 = find_type(22, 0);
    STRUC *bat1 = find_type(22, 1);
    CHECK(bat0 && bat1, "two Type 22 structures present");
    if (bat0 && bat1) {
        CHECK(get_string(bat0, 0x07, val, sizeof(val)) && strcmp(val, "CPX030") == 0,
              "type22[0] battery serial legacy domain");
        CHECK(get_string(bat1, 0x07, val, sizeof(val)) && strcmp(val, "NCJ146") == 0,
              "type22[1] battery serial indexed domain");
    }

    /* Deterministic same-seed and seed separation across indexed structures. */
    char first_b1[64] = { 0 }, same_b1[64] = { 0 }, other_b1[64] = { 0 };
    if (b1) get_string(b1, 0x07, first_b1, sizeof(first_b1));
    CHECK(parse_table(g_t_raw, g_t_raw_len) == 0, "reparse multi table");
    applied = 0; skipped = 0; g_fields = 0x1FF;
    apply_patches("test-seed", &applied, &skipped);
    b1 = find_type(2, 1);
    CHECK(b1 && get_string(b1, 0x07, same_b1, sizeof(same_b1)) &&
              strcmp(first_b1, same_b1) == 0,
          "multi-structure deterministic");
    CHECK(parse_table(g_t_raw, g_t_raw_len) == 0, "reparse multi table other seed");
    applied = 0; skipped = 0; g_fields = 0x1FF;
    apply_patches("other-seed", &applied, &skipped);
    b1 = find_type(2, 1);
    CHECK(b1 && get_string(b1, 0x07, other_b1, sizeof(other_b1)) &&
              strcmp(first_b1, other_b1) != 0,
          "multi-structure seed separated");
}

static void test_flags_and_determinism(void) {
    build_identity_table();
    CHECK(parse_table(g_t_raw, g_t_raw_len) == 0, "reparse for flags");
    u32 applied = 0, skipped = 0;
    g_fields = 1; /* only Type 1 strings */
    apply_patches("test-seed", &applied, &skipped);
    STRUC *t3 = find_type(3, 0);
    STRUC *t0 = find_type(0, 0);
    char val[64];
    CHECK(t3 && get_string(t3, 0x07, val, sizeof(val)) && strcmp(val, "CHASS123") == 0,
          "masked-off type3 left original");
    CHECK(t0 && get_string(t0, 0x04, val, sizeof(val)) && strcmp(val, "AMI") == 0,
          "masked-off type0 left original");
    STRUC *t1 = find_type(1, 0);
    CHECK(t1 && get_string(t1, 0x04, val, sizeof(val)) && strcmp(val, "MW") == 0,
          "type1 new fields patched under bit 1");
    /* Same seed produces same first derived value; different seed changes it. */
    char a[64], b[64];
    derive_pattern("seed-a", "system-serial", "SYS12345", a);
    derive_pattern("seed-a", "system-serial", "SYS12345", b);
    CHECK(strcmp(a, b) == 0, "deterministic derivation");
    derive_pattern("seed-b", "system-serial", "SYS12345", b);
    CHECK(strcmp(a, b) != 0, "seed separated derivation");
    CHECK(strlen(a) == strlen("SYS12345"), "length preserved");

    /* Type 0 bit 256 gates BIOS fields. */
    build_identity_table();
    CHECK(parse_table(g_t_raw, g_t_raw_len) == 0, "parse for type0 bit test");
    applied = 0; skipped = 0;
    g_fields = 0x100; /* only Type 0 */
    apply_patches("test-seed", &applied, &skipped);
    t0 = find_type(0, 0);
    t3 = find_type(3, 0);
    CHECK(t0 && get_string(t0, 0x04, val, sizeof(val)) && strcmp(val, "MBG") == 0,
          "type0 patched under bit 256");
    CHECK(t3 && get_string(t3, 0x07, val, sizeof(val)) && strcmp(val, "CHASS123") == 0,
          "type3 untouched under bit 256");
}

static int test_hex_nibble(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static void uuid_text_to_le_raw(const char *txt, u8 raw[16]) {
    u8 b[16];
    u32 p = 0;
    for (const char *s = txt; *s; ++s) {
        if (*s == '-') continue;
        int hi = test_hex_nibble(*s);
        int lo = test_hex_nibble(*++s);
        if (hi < 0 || lo < 0 || p >= 16) return;
        b[p++] = (u8)((hi << 4) | lo);
    }
    raw[0] = b[3]; raw[1] = b[2]; raw[2] = b[1]; raw[3] = b[0];
    raw[4] = b[5]; raw[5] = b[4];
    raw[6] = b[7]; raw[7] = b[6];
    for (u32 i = 8; i < 16; ++i) raw[i] = b[i];
}

static void bytes_to_hex_lower(const u8 *in, u32 n, char *out) {
    static const char H[] = "0123456789abcdef";
    for (u32 i = 0; i < n; ++i) {
        out[i * 2] = H[in[i] >> 4];
        out[i * 2 + 1] = H[in[i] & 0x0F];
    }
    out[n * 2] = 0;
}

static void test_uuid_mac_coherence(void) {
    /* Golden netcfg v2 ethernet/global vectors (seed "test-seed"). */
    static const struct { const char *orig; const char *want; } mac_vecs[] = {
        { "001b21aabbcc", "001b2164a8de" }, /* global unicast: OUI 00:1b:21 kept */
        { "020000000099", "00e04c4ab516" }, /* LAA original: curated fallback */
        { "01005e000001", "2cf05dcc5be8" }, /* multicast original: fallback */
        { "000000000000", "3c528221da63" }, /* all-zero invalid: fallback */
        { "ffffffffffff", "00e04c10ff96" }, /* all-FF invalid: fallback */
        { "000000aabbcc", "00101806888c" }, /* OUI 000000 invalid: fallback */
        { "b42e99aabbcc", "b42e99fce311" }, /* global unicast: OUI b4:2e:99 kept */
        { "e4e74934997a", "e4e74987fccd" }, /* target-laptop-shaped global suffix */
    };
    char got[13];
    for (u32 i = 0; i < sizeof(mac_vecs) / sizeof(mac_vecs[0]); ++i) {
        u8 m[6];
        derive_net_mac_v2("test-seed", mac_vecs[i].orig, m);
        bytes_to_hex_lower(m, 6, got);
        CHECK(strcmp(got, mac_vecs[i].want) == 0, "netcfg v2 MAC golden vector");
    }
    u8 m2[6];
    derive_net_mac_v2("other-seed", "001b21aabbcc", m2);
    bytes_to_hex_lower(m2, 6, got);
    CHECK(strcmp(got, "001b2164a8de") != 0, "MAC derivation seed separated");

    /* UUID golden vector whose original last 6 bytes match MAC 001b21aabbcc. */
    u8 orig_raw[16], out_raw[16];
    uuid_text_to_le_raw("11111111-2222-4333-8444-001b21aabbcc", orig_raw);
    derive_uuid_le("test-seed", "system-uuid", orig_raw, out_raw);
    char txt[48];
    format_uuid_le_text(out_raw, txt, 1, 0, 1);
    CHECK(strcmp(txt, "AAAB674C-5F50-4900-92D3-001B2164A8DE") == 0,
          "UUID golden vector with MAC-shaped suffix");
    static const u8 want_mac[6] = { 0x00, 0x1b, 0x21, 0x64, 0xa8, 0xde };
    CHECK(mem_cmp(out_raw + 10, want_mac, 6) == 0,
          "UUID raw bytes 10..15 equal derived MAC (display suffix layout)");
    /* First 10 standard UUID bytes still come from the existing hash domain. */
    u8 h[32], sb[16];
    derive_hash("test-seed", "system-uuid", h);
    h[6] = (u8)((h[6] & 0x0F) | 0x40);
    h[8] = (u8)((h[8] & 0x3F) | 0x80);
    sb[0] = out_raw[3]; sb[1] = out_raw[2]; sb[2] = out_raw[1]; sb[3] = out_raw[0];
    sb[4] = out_raw[5]; sb[5] = out_raw[4];
    sb[6] = out_raw[7]; sb[7] = out_raw[6];
    for (u32 i = 8; i < 16; ++i) sb[i] = out_raw[i];
    CHECK(mem_cmp(sb, h, 10) == 0, "UUID first 10 bytes from system-uuid hash");
    CHECK((sb[6] & 0xF0) == 0x40 && (sb[8] & 0xC0) == 0x80,
          "UUID version/variant bits preserved");
    CHECK(mem_cmp(sb + 10, want_mac, 6) == 0 && mem_cmp(sb, h, 10) == 0,
          "UUID standard value layouts coherent");

    /* Another original suffix changes only the MAC tail, not the hash prefix. */
    u8 orig2_raw[16], out2_raw[16], sb2[16];
    uuid_text_to_le_raw("11111111-2222-4333-8444-aabbccddeeff", orig2_raw);
    derive_uuid_le("test-seed", "system-uuid", orig2_raw, out2_raw);
    sb2[0] = out2_raw[3]; sb2[1] = out2_raw[2]; sb2[2] = out2_raw[1]; sb2[3] = out2_raw[0];
    sb2[4] = out2_raw[5]; sb2[5] = out2_raw[4];
    sb2[6] = out2_raw[7]; sb2[7] = out2_raw[6];
    for (u32 i = 8; i < 16; ++i) sb2[i] = out2_raw[i];
    CHECK(mem_cmp(sb2, sb, 10) == 0, "UUID prefix seed/domain stable across suffix");
    CHECK(mem_cmp(sb2 + 10, sb + 10, 6) != 0, "UUID suffix follows original MAC");
    format_uuid_le_text(out2_raw, txt, 1, 0, 1);
    CHECK(strcmp(txt, "AAAB674C-5F50-4900-92D3-001018BE66B6") == 0,
          "UUID fallback golden vector for LAA original suffix");

    /* Target-laptop-shaped suffix: global OUI preserved, tail derived. */
    u8 orig3_raw[16], out3_raw[16];
    uuid_text_to_le_raw("38444335-3734-4437-4651-e4e74934997a", orig3_raw);
    derive_uuid_le("test-seed", "system-uuid", orig3_raw, out3_raw);
    format_uuid_le_text(out3_raw, txt, 1, 0, 1);
    CHECK(strcmp(txt, "AAAB674C-5F50-4900-92D3-E4E74987FCCD") == 0,
          "UUID global-OUI suffix golden vector");
    CHECK(strncmp(txt + 24, "E4E749", 6) == 0, "UUID keeps global original OUI");
}

static void build_serial_table(const char *serial) {
    raw_reset();
    u8 t0[0x12];
    mem_zero(t0, sizeof(t0));
    t0[4] = 1; t0[5] = 2; t0[8] = 3;
    static const char *const s0[] = { "AMI", "1.0", "01/02/2020" };
    add_struct(0, 0x000, t0, sizeof(t0), s0, 3);
    u8 t1[0x1B];
    mem_zero(t1, sizeof(t1));
    t1[4] = 1; t1[5] = 2; t1[6] = 3; t1[7] = 4;
    static const char *const s1[] = { "HP", "Prod", "1.0" };
    const char *const strs[4] = { s1[0], s1[1], s1[2], serial };
    add_struct(1, 0x100, t1, sizeof(t1), strs, 4);
    u8 end[4];
    mem_zero(end, sizeof(end));
    add_struct(127, 0xFEFF, end, sizeof(end), 0, 0);
}

static void test_serial_relation_coherence(void) {
    /* SMBIOS Type 0 has no serial field; Win32_BIOS.SerialNumber and
       CSProduct.IdentifyingNumber both surface Type 1 0x07. Equal originals
       must derive identically through the shared system-serial domain. */
    char a[STR_MAX + 1], b[STR_MAX + 1], c[STR_MAX + 1], exp[STR_MAX + 1];
    derive_system_serial("test-seed", "SYS12345", a);
    derive_system_serial("test-seed", "SYS12345", b);
    CHECK(strcmp(a, "JCB41848") == 0, "shared system-serial golden vector");
    CHECK(strcmp(a, b) == 0, "equal originals derive equal values");
    derive_pattern("test-seed", "system-serial", "SYS12345", exp);
    CHECK(strcmp(a, exp) == 0, "shared domain/content key parity");

    build_serial_table("SYS12345");
    CHECK(parse_table(g_t_raw, g_t_raw_len) == 0, "parse serial relation table A");
    u32 applied = 0, skipped = 0;
    g_fields = 0x1FF;
    apply_patches("test-seed", &applied, &skipped);
    STRUC *t0 = find_type(0, 0);
    STRUC *t1 = find_type(1, 0);
    CHECK(t0 != 0 && t1 != 0, "serial relation structures present");
    if (t0) {
        CHECK(t0->fmt[1] == 0x12 && t0->nstr == 3,
              "Type 0 has no serial field/string added");
    }
    if (t1) {
        char got[STR_MAX + 1];
        CHECK(get_string(t1, 0x07, got, sizeof(got)) && strcmp(got, a) == 0,
              "Type 1 0x07 derives shared serial value");
    }

    /* A different original serial derives a different value (distinct shape). */
    derive_system_serial("test-seed", "BIOS-SER-42", c);
    CHECK(strcmp(c, a) != 0, "differing originals derive different values");
    build_serial_table("BIOS-SER-42");
    CHECK(parse_table(g_t_raw, g_t_raw_len) == 0, "parse serial relation table B");
    applied = 0; skipped = 0; g_fields = 0x1FF;
    apply_patches("test-seed", &applied, &skipped);
    t1 = find_type(1, 0);
    if (t1) {
        char got[STR_MAX + 1];
        CHECK(get_string(t1, 0x07, got, sizeof(got)) && strcmp(got, c) == 0 &&
                  strcmp(got, a) != 0,
              "serial relation remains different for differing originals");
    }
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
    {
        /* Seed-at-rest v2 token: obfuscated (never contains plaintext), roundtrips,
           rejects malformed/legacy-plaintext/wrong-prefix/oversized tokens. */
        char tok[160], dec[64];
        u32 n = seed_token_encode("test-seed", tok, sizeof(tok));
        CHECK(n > 3 && strncmp(tok, "s2:", 3) == 0, "seed token prefix");
        CHECK(strcmp(tok, "s2:4685ce010f99cf4f55") == 0, "seed token golden vector");
        CHECK(strstr(tok, "test-seed") == NULL, "seed token has no plaintext");
        CHECK(seed_token_decode(tok, n, dec, sizeof(dec)) && strcmp(dec, "test-seed") == 0,
              "seed token roundtrip");
        CHECK(seed_token_encode("master-0123456789abcdef0123456789abcdef", tok, sizeof(tok)) > 0 &&
                  seed_token_decode(tok, s_len(tok), dec, sizeof(dec)) &&
                  strcmp(dec, "master-0123456789abcdef0123456789abcdef") == 0,
              "seed token max realistic roundtrip");
        char s63[64];
        for (u32 i = 0; i < 63; ++i) s63[i] = (char)('A' + (i % 26));
        s63[63] = 0;
        CHECK(seed_token_encode(s63, tok, sizeof(tok)) == 3 + 63 * 2 &&
                  seed_token_decode(tok, s_len(tok), dec, sizeof(dec)) && strcmp(dec, s63) == 0,
              "seed token 63 char roundtrip");
        CHECK(!seed_token_decode("test-seed", 9, dec, sizeof(dec)), "seed token rejects plaintext");
        CHECK(!seed_token_decode("s2:zz", 5, dec, sizeof(dec)), "seed token rejects bad hex");
        CHECK(!seed_token_decode("s2:0", 4, dec, sizeof(dec)), "seed token rejects odd hex");
        CHECK(!seed_token_decode("s2:", 3, dec, sizeof(dec)), "seed token rejects empty");
        CHECK(!seed_token_encode("", tok, sizeof(tok)), "seed token encode rejects empty");
        CHECK(seed_token_encode("test-seed", tok, 8) == 0, "seed token encode capacity guard");
        /* A token that decodes to a control/non-ASCII seed is rejected. */
        char badc[8];
        badc[0] = 's'; badc[1] = '2'; badc[2] = ':'; badc[3] = 'b'; badc[4] = '2'; badc[5] = 0;
        CHECK(!seed_token_decode(badc, 5, dec, sizeof(dec)), "seed token validates decoded text");
    }
}

static void acpi_make_root(u8 *tbl, u32 total, int xsdt, const u64 *addrs, u32 n) {
    static const u8 zeros[64] = { 0 };
    mem_copy(tbl, zeros, 36);
    mem_copy(tbl, xsdt ? "XSDT" : "RSDT", 4);
    wr32(tbl + 4, total);
    tbl[8] = 1;
    for (u32 i = 0; i < n; ++i) {
        if (xsdt) wr64(tbl + 36 + i * 8, addrs[i]);
        else wr32(tbl + 36 + i * 4, (u32)addrs[i]);
    }
    acpi_fix_checksum(tbl, total, 9);
}

static int test_acpi_sig(u64 addr, u8 sig[4]) {
    if (addr == 0x20000100ULL) mem_copy(sig, "FACP", 4);
    else if (addr == 0x20000200ULL) mem_copy(sig, "TCPA", 4);
    else if (addr == 0x20000300ULL) mem_copy(sig, "TPM2", 4);
    else return 0;
    return 1;
}

static void test_tpm2_acpi_hide(void) {
    static u8 facp[16];
    static u8 tpm2[16];
    static u8 dsdt[16];
    static u8 tcpa[16];
    mem_copy(facp, "FACP", 4);
    mem_copy(tpm2, "TPM2", 4);
    mem_copy(dsdt, "DSDT", 4);
    mem_copy(tcpa, "TCPA", 4);

    u64 addrs[3];
    addrs[0] = (u64)(UINTN)facp;
    addrs[1] = (u64)(UINTN)tpm2;
    addrs[2] = (u64)(UINTN)dsdt;
    u8 tbl[36 + 3 * 8];
    acpi_make_root(tbl, (u32)sizeof(tbl), 1, addrs, 3);
    u8 rsdp[36];
    mem_zero(rsdp, sizeof(rsdp));
    mem_copy(rsdp, "RSD PTR ", 8);
    rsdp[15] = 2;
    wr32(rsdp + 20, (u32)sizeof(rsdp));
    wr64(rsdp + 24, (u64)(UINTN)tbl);
    acpi_fix_checksum(rsdp, 20, 8);
    acpi_fix_checksum(rsdp, 36, 32);

    u8 out_tbl[256];
    u8 out_rsdp[64];
    u32 out_len = 0, removed = 0;
    int rc = acpi_strip_tpm2(rsdp, (u32)sizeof(rsdp), out_rsdp, (u32)sizeof(out_rsdp),
                             out_tbl, (u32)sizeof(out_tbl), (u64)(UINTN)out_tbl,
                             &out_len, &removed);
    CHECK(rc == 0, "acpi strip xsdt rc");
    CHECK(removed == 1, "acpi strip xsdt removed tpm2");
    CHECK(out_len == 36 + 2 * 8, "acpi strip xsdt length");
    CHECK(mem_cmp(out_tbl, "XSDT", 4) == 0, "acpi strip xsdt signature");
    CHECK(acpi_sum(out_tbl, out_len) == 0, "acpi strip xsdt checksum");
    CHECK(rd64(out_tbl + 36) == (u64)(UINTN)facp &&
              rd64(out_tbl + 44) == (u64)(UINTN)dsdt,
          "acpi strip xsdt entries kept");
    CHECK(acpi_sum(out_rsdp, 20) == 0 && acpi_sum(out_rsdp, 36) == 0,
          "acpi strip rsdp checksums");
    CHECK(rd64(out_rsdp + 24) == (u64)(UINTN)out_tbl, "acpi strip rsdp xsdt ptr");
    CHECK(rd32(out_rsdp + 20) == 36, "acpi strip rsdp length");

    // RSDT (ACPI 1.0) path and TCPA removal. Host stack addresses are >4 GiB,
    // so call the impl helper with an in-memory root override and a signature
    // resolver for the synthetic 32-bit table addresses.
    u64 raddrs[3];
    raddrs[0] = 0x20000100ULL;
    raddrs[1] = 0x20000200ULL;
    raddrs[2] = 0x20000300ULL;
    u8 rtbl[36 + 3 * 4];
    acpi_make_root(rtbl, (u32)sizeof(rtbl), 0, raddrs, 3);
    u8 rrsdp[20];
    mem_zero(rrsdp, sizeof(rrsdp));
    mem_copy(rrsdp, "RSD PTR ", 8);
    rrsdp[15] = 1;
    wr32(rrsdp + 16, 0x20000000U);
    acpi_fix_checksum(rrsdp, 20, 8);
    rc = acpi_strip_tpm2_impl(rrsdp, (u32)sizeof(rrsdp), rtbl, test_acpi_sig,
                              out_rsdp, (u32)sizeof(out_rsdp),
                              out_tbl, (u32)sizeof(out_tbl), 0x20000800ULL,
                              &out_len, &removed);
    CHECK(rc == 0 && removed == 2 && out_len == 36 + 4,
          "acpi strip rsdt removes tcpa+tpm2");
    CHECK(mem_cmp(out_tbl, "RSDT", 4) == 0 && acpi_sum(out_tbl, out_len) == 0,
          "acpi strip rsdt checksum");
    CHECK(rd32(out_rsdp + 16) == 0x20000800U, "acpi strip rsdp rsdt ptr");

    // Invalid input/checksum/capacity fail closed.
    u8 bad_rsdp[20];
    mem_copy(bad_rsdp, rrsdp, 20);
    bad_rsdp[8] ^= 0x55;
    out_len = 0; removed = 0;
    CHECK(acpi_strip_tpm2(bad_rsdp, 20, out_rsdp, (u32)sizeof(out_rsdp),
                          out_tbl, (u32)sizeof(out_tbl), (u64)(UINTN)out_tbl,
                          &out_len, &removed) < 0, "acpi strip bad rsdp checksum");
    CHECK(acpi_strip_tpm2_impl(rrsdp, 20, rtbl, test_acpi_sig,
                               out_rsdp, (u32)sizeof(out_rsdp),
                               out_tbl, 38, 0x20000800ULL,
                               &out_len, &removed) < 0, "acpi strip small output cap");
    u8 big_rsdp[16];
    CHECK(acpi_strip_tpm2(big_rsdp, 16, out_rsdp, (u32)sizeof(out_rsdp),
                          out_tbl, (u32)sizeof(out_tbl), (u64)(UINTN)out_tbl,
                          &out_len, &removed) < 0, "acpi strip short rsdp");

    // No TPM entries -> empty removed count and no crash.
    u64 noaddrs[1];
    noaddrs[0] = (u64)(UINTN)facp;
    u8 ntbl[36 + 8];
    acpi_make_root(ntbl, (u32)sizeof(ntbl), 1, noaddrs, 1);
    u8 nrsdp[36];
    mem_zero(nrsdp, sizeof(nrsdp));
    mem_copy(nrsdp, "RSD PTR ", 8);
    nrsdp[15] = 2;
    wr32(nrsdp + 20, 36);
    wr64(nrsdp + 24, (u64)(UINTN)ntbl);
    acpi_fix_checksum(nrsdp, 20, 8);
    acpi_fix_checksum(nrsdp, 36, 32);
    rc = acpi_strip_tpm2(nrsdp, 36, out_rsdp, 64, out_tbl, 256,
                         (u64)(UINTN)out_tbl, &out_len, &removed);
    CHECK(rc == 0 && removed == 0 && out_len == 36 + 8, "acpi strip no tpm kept");
}

static void test_tpm_smbios_type43_hide(void) {
    raw_reset();
    u8 t1[0x1B];
    mem_zero(t1, sizeof(t1));
    t1[4] = 1; t1[5] = 2; t1[6] = 3; t1[7] = 4;
    static const char *const s1[] = { "HP", "Product", "1.0", "SERIAL1" };
    add_struct(1, 0x100, t1, sizeof(t1), s1, 4);
    u8 t43[0x16];
    mem_zero(t43, sizeof(t43));
    t43[4] = 'I'; t43[5] = 'F'; t43[6] = 'X'; t43[7] = 0;
    static const char *const s43[] = { "TPM description" };
    add_struct(43, 0x200, t43, sizeof(t43), s43, 1);
    u8 end[4];
    mem_zero(end, sizeof(end));
    add_struct(127, 0xFEFF, end, sizeof(end), 0, 0);

    g_tpm_hide = 1;
    CHECK(parse_table(g_t_raw, g_t_raw_len) == 0, "t43 hide parse");
    CHECK(find_type(43, 0) == 0, "t43 hidden when tpm=hide");
    CHECK(find_type(1, 0) != 0, "t41 kept when tpm=hide");
    g_tpm_hide = 0;
    CHECK(parse_table(g_t_raw, g_t_raw_len) == 0, "t43 normal parse");
    CHECK(find_type(43, 0) != 0, "t43 present when normal");
}

static void test_cpu_profile_and_cache_fields(void) {
    u8 t4[0x34];
    u8 t7[0x1B];
    u8 end[4];
    static const char *const s4[] = {
        "CPU Socket", "GenuineIntel", "Intel(R) Core(TM) i7-1165G7 @ 2.80GHz",
        "P12345", "PASSET", "PPART"
    };
    static const char *const s7[] = { "L3 Cache" };

    /* Type 4: full modern structure with strings at 0x07/0x10/0x20..0x22. */
    mem_zero(t4, sizeof(t4));
    t4[0] = 4; t4[1] = 0x34; t4[2] = 0x00; t4[3] = 0x05;
    t4[0x04] = 1; t4[0x05] = 3; t4[0x06] = 0xC6; t4[0x07] = 2;
    t4[0x08] = 0xEA; t4[0x09] = 0x06; t4[0x0A] = 0x09; t4[0x0B] = 0x00;
    t4[0x0C] = 0xFF; t4[0x0D] = 0xFB; t4[0x0E] = 0xEB; t4[0x0F] = 0xBF;
    t4[0x10] = 3; t4[0x12] = 100; t4[0x14] = 0x70; t4[0x15] = 0x17;
    t4[0x16] = 0xF0; t4[0x17] = 0x0A; t4[0x23] = 4; t4[0x24] = 4; t4[0x25] = 8;
    t4[0x28] = 0x02; t4[0x29] = 0x03; t4[0x2A] = 4; t4[0x2C] = 4; t4[0x2E] = 8;
    t4[0x20] = 4; t4[0x21] = 5; t4[0x22] = 6;
    raw_reset();
    add_struct(4, 0x0500, t4, sizeof(t4), s4, 6);

    /* Type 7: L3 unified cache (level bits 0..2 = 3), placeholder size 0. */
    mem_zero(t7, sizeof(t7));
    t7[0] = 7; t7[1] = 0x1B; t7[2] = 0x01; t7[3] = 0x06;
    wr16(t7 + 0x05, 0x01A3); /* enabled, level 3 */
    t7[0x04] = 1;
    add_struct(7, 0x0700, t7, sizeof(t7), s7, 1);

    mem_zero(end, sizeof(end));
    end[0] = 127; end[1] = 4; wr16(end + 2, 0xFFFF);
    add_struct(127, 0xFFFF, end, sizeof(end), 0, 0);

    CHECK(parse_table(g_t_raw, g_t_raw_len) == 0, "parse cpu/cache table");
    u32 applied = 0, skipped = 0;
    g_fields = 0x1FF;
    apply_patches("test-seed", &applied, &skipped);

    STRUC *t = find_type(4, 0);
    CHECK(t != NULL, "cpu type4 present");
    if (t) {
        char val[STR_MAX + 1];
        CHECK(t->fmt[0x06] == 0xCF, "cpu family enum derived");
        CHECK(rd32(t->fmt + 0x08) == 0x000B0671u, "cpu cpuID signature derived");
        CHECK(rd32(t->fmt + 0x0C) == 0xBFEBFBFFu, "cpu cpuID feature flags derived");
        CHECK(rd16(t->fmt + 0x12) == 100 && rd16(t->fmt + 0x14) == 5800 &&
                  rd16(t->fmt + 0x16) == 3000, "cpu clocks derived");
        CHECK(t->fmt[0x23] == 24 && t->fmt[0x24] == 24 && t->fmt[0x25] == 32,
              "cpu core/thread counts derived");
        CHECK(rd16(t->fmt + 0x28) == 0x0303u, "cpu family2 derived");
        CHECK(rd16(t->fmt + 0x2A) == 24 && rd16(t->fmt + 0x2C) == 24 &&
                  rd16(t->fmt + 0x2E) == 32, "cpu core/thread count2 derived");
        CHECK(get_string(t, 0x07, val, sizeof(val)) &&
                  strcmp(val, "Intel(R) Corporation") == 0, "cpu manufacturer aligned");
        CHECK(get_string(t, 0x10, val, sizeof(val)) &&
                  strcmp(val, "Intel(R) Core(TM) i9-13900K @ 2.80GHz") == 0,
              "cpu version aligned with preserved suffix");
        CHECK(get_string(t, 0x20, val, sizeof(val)) && strcmp(val, "T77462") == 0,
              "cpu serial still derived");
    }
    STRUC *c = find_type(7, 0);
    CHECK(c != NULL, "cache type7 present");
    if (c) {
        CHECK(rd16(c->fmt + 0x05) == 0x01A3, "cache config preserved");
        CHECK(rd16(c->fmt + 0x07) == 0x8240u && rd16(c->fmt + 0x09) == 0x8240u,
              "cache 16-bit sizes derived from profile L3");
        CHECK(rd32(c->fmt + 0x13) == 0x80000240u && rd32(c->fmt + 0x17) == 0x80000240u,
              "cache 32-bit sizes derived from profile L3");
    }

    /* Seed separation selects another Intel profile (i5-12400). */
    CHECK(parse_table(g_t_raw, g_t_raw_len) == 0, "reparse cpu table other seed");
    applied = 0; skipped = 0; g_fields = 0x1FF;
    apply_patches("other-seed", &applied, &skipped);
    t = find_type(4, 0);
    if (t) {
        char val[STR_MAX + 1];
        CHECK(rd32(t->fmt + 0x08) == 0x00090672u &&
                  get_string(t, 0x10, val, sizeof(val)) &&
                  strcmp(val, "Intel(R) Core(TM) i5-12400 @ 2.80GHz") == 0,
              "cpu profile seed separated");
    }

    /* fields bit 32 disabled leaves Type 4/7 CPU fields hardware-original. */
    CHECK(parse_table(g_t_raw, g_t_raw_len) == 0, "reparse cpu table gated");
    applied = 0; skipped = 0; g_fields = 0x1FF & ~32u;
    apply_patches("test-seed", &applied, &skipped);
    t = find_type(4, 0);
    if (t) {
        CHECK(t->fmt[0x06] == 0xC6 && rd32(t->fmt + 0x08) == 0x000906EAu,
              "cpu profile bit32 gate");
    }
}

static u8 g_fake_efi_uuid[16];
static int g_fake_efi_present;
static int g_fake_efi_set_calls;
static EFI_STATUS fake_get_var(u16 *name, GUID *guid, u32 *attrs, UINTN *size, void *data) {
    (void)name; (void)guid;
    if (!g_fake_efi_present) return 0x800000000000000EULL;
    if (*size < 16) { *size = 16; return 0x8000000000000005ULL; }
    mem_copy(data, g_fake_efi_uuid, 16);
    *size = 16;
    if (attrs) *attrs = 7;
    return 0;
}
static EFI_STATUS fake_set_var(u16 *name, GUID *guid, u32 attrs, UINTN size, void *data) {
    (void)name; (void)guid;
    if (attrs != 7 || size != 16) return 1;
    mem_copy(g_fake_efi_uuid, data, 16);
    g_fake_efi_set_calls++;
    return 0;
}

static void test_efi_system_uuid_sync(void) {
    SYSTEM_TABLE st;
    RUNTIME_SERVICES rt;
    u8 orig[16], derived[16];
    mem_zero(&st, sizeof(st));
    mem_zero(&rt, sizeof(rt));
    st.RuntimeServices = &rt;
    rt.GetVariable = fake_get_var;
    rt.SetVariable = fake_set_var;
    for (int i = 0; i < 16; ++i) { orig[i] = (u8)(0x10 + i); derived[i] = (u8)(0x80 + i); }
    g_sys_uuid_orig_ok = 1; g_sys_uuid_new_ok = 1;
    mem_copy(g_sys_uuid_orig, orig, 16);
    mem_copy(g_sys_uuid_new, derived, 16);
    g_fake_efi_present = 1;
    g_fake_efi_set_calls = 0;
    mem_copy(g_fake_efi_uuid, orig, 16);

    sync_efi_system_uuid(&st, "patch");
    CHECK(mem_cmp(g_fake_efi_uuid, derived, 16) == 0 && g_fake_efi_set_calls == 1,
          "efi SystemUUID patch sync");
    sync_efi_system_uuid(&st, "patch");
    CHECK(g_fake_efi_set_calls == 1, "efi SystemUUID already matched no-op");
    sync_efi_system_uuid(&st, "probe");
    CHECK(mem_cmp(g_fake_efi_uuid, orig, 16) == 0 && g_fake_efi_set_calls == 2,
          "efi SystemUUID probe restore");
    g_fake_efi_present = 0;
    sync_efi_system_uuid(&st, "patch");
    CHECK(g_fake_efi_set_calls == 2, "efi SystemUUID absent skipped");

    /* capture_sys_uuid_orig reads the first valid Type 1 UUID. */
    mem_zero(&g_struc[0], sizeof(g_struc[0]));
    mem_zero(g_sys_uuid_orig, 16);
    g_sys_uuid_orig_ok = 0;
    g_nstruc = 1;
    g_struc[0].fmt[0] = 1;
    g_struc[0].fmt[1] = 0x18;
    mem_copy(g_struc[0].fmt + 0x08, orig, 16);
    capture_sys_uuid_orig();
    CHECK(g_sys_uuid_orig_ok && mem_cmp(g_sys_uuid_orig, orig, 16) == 0,
          "efi SystemUUID captures SMBIOS Type 1 UUID");
    g_nstruc = 0;
}

int main(void) {
    test_efi_system_uuid_sync();
    test_identity_patches();
    test_placeholders_kept();
    test_empty_new_fields_kept();
    test_date_derivation_shapes();
    test_chassis_serial_policy();
    test_chassis_type3_offsets_oem();
    test_multistructure_indexing();
    test_flags_and_determinism();
    test_uuid_mac_coherence();
    test_serial_relation_coherence();
    test_placeholder_parity_and_seed_contract();
    test_tpm2_acpi_hide();
    test_tpm_smbios_type43_hide();
    test_cpu_profile_and_cache_fields();
    if (failures != 0) {
        fprintf(stderr, "%d failure(s)\n", failures);
        return 1;
    }
    printf("uefi vectors: OK\n");
    return 0;
}
