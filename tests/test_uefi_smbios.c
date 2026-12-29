/* Host-side vectors for lab/uefi/OemCfgUefi.c Type 17 memory patching.
 * Compiled by tests/test_uefi_smbios.py with -fshort-wchar. */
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

static u32 add_struc(u8 *raw, u32 p, const u8 *fmt, const char *const *strs, u32 nstr)
{
    u32 len = fmt[1];
    mem_copy(raw + p, fmt, len);
    p += len;
    for (u32 i = 0; i < nstr; ++i) {
        u32 sl = (u32)strlen(strs[i]);
        mem_copy(raw + p, strs[i], sl);
        p += sl;
        raw[p++] = 0;
    }
    raw[p++] = 0;
    if (nstr == 0) raw[p++] = 0;
    return p;
}

static STRUC *find_struc(u16 handle)
{
    for (u32 i = 0; i < g_nstruc; ++i) {
        if (g_struc[i].handle == handle) return &g_struc[i];
    }
    return 0;
}

static void expect_changed_pattern(STRUC *s, const char *seed, const char *dom,
                                   u32 idx, u32 off, const char *orig, const char *name)
{
    char got[STR_MAX + 1];
    char expected[STR_MAX + 1];
    char domain[64];
    CHECK(get_string(s, off, got, sizeof(got)) == 1, name);
    make_domain(domain, dom, idx);
    derive_pattern(seed, domain, orig, expected);
    CHECK(strcmp(got, expected) == 0, name);
    CHECK(strcmp(got, orig) != 0, name);
    CHECK(strlen(got) == strlen(orig), name);
}

static u32 build_table(u8 *raw)
{
    u8 fmt[64];
    u32 p = 0;

    static const char *const kFull[] = {
        "DIMM 0", "BANK 0", "Samsung", "S1234567", "ASSET-001",
        "M471A1K43CB1-CTD", "1.2.3"
    };
    mem_zero(fmt, sizeof(fmt));
    fmt[0] = 17; fmt[1] = 0x34; wr16(fmt + 2, 0x1001);
    wr16(fmt + 0x0C, 8192);
    fmt[0x10] = 1; fmt[0x11] = 2;
    fmt[0x17] = 3; fmt[0x18] = 4; fmt[0x19] = 5; fmt[0x1A] = 6; fmt[0x2B] = 7;
    wr16(fmt + 0x2C, 0x802C);
    wr16(fmt + 0x2E, 0x1234);
    wr16(fmt + 0x30, 0x0102);
    wr16(fmt + 0x32, 0x0304);
    p = add_struc(raw, p, fmt, kFull, 7);

    static const char *const kEmpty[] = {
        "DIMM 1", "BANK 1", "EmptyVendor", "EMPTY-SERIAL", "EMPTY-ASSET",
        "EMPTY-PART", "9.9.9"
    };
    mem_zero(fmt, sizeof(fmt));
    fmt[0] = 17; fmt[1] = 0x34; wr16(fmt + 2, 0x1002);
    wr16(fmt + 0x0C, 0);
    fmt[0x10] = 1; fmt[0x11] = 2;
    fmt[0x17] = 3; fmt[0x18] = 4; fmt[0x19] = 5; fmt[0x1A] = 6; fmt[0x2B] = 7;
    wr16(fmt + 0x2C, 0x1111);
    wr16(fmt + 0x2E, 0x2222);
    wr16(fmt + 0x30, 0x3333);
    wr16(fmt + 0x32, 0x4444);
    p = add_struc(raw, p, fmt, kEmpty, 7);

    static const char *const kPlaceholder[] = {
        "DIMM 2", "BANK 2", "Not Specified", "Not Specified",
        "Not Specified", "Part Number"
    };
    mem_zero(fmt, sizeof(fmt));
    fmt[0] = 17; fmt[1] = 0x1B; wr16(fmt + 2, 0x1003);
    wr16(fmt + 0x0C, 2048);
    fmt[0x10] = 1; fmt[0x11] = 2;
    fmt[0x17] = 3; fmt[0x18] = 4; fmt[0x19] = 5; fmt[0x1A] = 6;
    p = add_struc(raw, p, fmt, kPlaceholder, 6);

    static const char *const kShort[] = {
        "DIMM 3", "BANK 3", "Kingston", "SHORT123", "SHORTASSET", "SHORTPART"
    };
    mem_zero(fmt, sizeof(fmt));
    fmt[0] = 17; fmt[1] = 0x1B; wr16(fmt + 2, 0x1004);
    wr16(fmt + 0x0C, 4096);
    fmt[0x10] = 1; fmt[0x11] = 2;
    fmt[0x17] = 3; fmt[0x18] = 4; fmt[0x19] = 5; fmt[0x1A] = 6;
    p = add_struc(raw, p, fmt, kShort, 6);

    mem_zero(fmt, sizeof(fmt));
    fmt[0] = 127; fmt[1] = 4; wr16(fmt + 2, 0xFFFF);
    p = add_struc(raw, p, fmt, 0, 0);
    return p;
}

int main(void)
{
    u8 raw[2048];
    u8 out[2048];
    u32 raw_len = build_table(raw);
    u32 applied = 0, skipped = 0;

    CHECK(parse_table(raw, raw_len) == 0, "parse synthetic table");
    CHECK(g_nstruc == 5, "structure count");
    CHECK(apply_patches("test-seed", &applied, &skipped) == 3, "populated dimm count");
    CHECK(applied == 13, "applied count");
    /* 1 empty slot + 4 placeholders + 1 missing Type 2 baseboard. */
    CHECK(skipped == 6, "skipped count");

    STRUC *full = find_struc(0x1001);
    CHECK(full != 0, "full structure present");
    if (full) {
        char got[STR_MAX + 1];
        CHECK(get_string(full, 0x10, got, sizeof(got)) && strcmp(got, "DIMM 0") == 0,
              "device locator preserved");
        CHECK(get_string(full, 0x11, got, sizeof(got)) && strcmp(got, "BANK 0") == 0,
              "bank locator preserved");
        expect_changed_pattern(full, "test-seed", "memory-manufacturer", 0, 0x17,
                               "Samsung", "manufacturer derived");
        expect_changed_pattern(full, "test-seed", "memory-serial", 0, 0x18,
                               "S1234567", "serial derived");
        expect_changed_pattern(full, "test-seed", "memory-asset", 0, 0x19,
                               "ASSET-001", "asset derived");
        expect_changed_pattern(full, "test-seed", "memory-part", 0, 0x1A,
                               "M471A1K43CB1-CTD", "part derived");
        expect_changed_pattern(full, "test-seed", "memory-firmware", 0, 0x2B,
                               "1.2.3", "firmware derived");
        CHECK(rd16(full->fmt + 0x2C) != 0x802C, "module mfg id derived");
        CHECK(rd16(full->fmt + 0x2E) != 0x1234, "module prod id derived");
        CHECK(rd16(full->fmt + 0x30) != 0x0102, "ctrl mfg id derived");
        CHECK(rd16(full->fmt + 0x32) != 0x0304, "ctrl prod id derived");
        CHECK(rd16(full->fmt + 0x2C) != 0 && rd16(full->fmt + 0x2E) != 0 &&
              rd16(full->fmt + 0x30) != 0 && rd16(full->fmt + 0x32) != 0,
              "derived ids non-zero");
    }

    STRUC *empty = find_struc(0x1002);
    CHECK(empty != 0, "empty structure present");
    if (empty) {
        char got[STR_MAX + 1];
        CHECK(get_string(empty, 0x18, got, sizeof(got)) &&
              strcmp(got, "EMPTY-SERIAL") == 0, "empty slot untouched");
        CHECK(rd16(empty->fmt + 0x2C) == 0x1111, "empty slot ids untouched");
    }

    STRUC *placeholder = find_struc(0x1003);
    CHECK(placeholder != 0, "placeholder structure present");
    if (placeholder) {
        char got[STR_MAX + 1];
        CHECK(get_string(placeholder, 0x17, got, sizeof(got)) &&
              strcmp(got, "Not Specified") == 0, "placeholder manufacturer kept");
        CHECK(get_string(placeholder, 0x1A, got, sizeof(got)) &&
              strcmp(got, "Part Number") == 0, "placeholder part kept");
    }

    STRUC *shrt = find_struc(0x1004);
    CHECK(shrt != 0, "short structure present");
    if (shrt) {
        CHECK(shrt->fmt[1] == 0x1B, "short length preserved");
        expect_changed_pattern(shrt, "test-seed", "memory-serial", 2, 0x18,
                               "SHORT123", "short serial derived");
        expect_changed_pattern(shrt, "test-seed", "memory-part", 2, 0x1A,
                               "SHORTPART", "short part derived");
    }

    char serial_a[STR_MAX + 1] = { 0 };
    if (full) get_string(full, 0x18, serial_a, sizeof(serial_a));

    u32 applied_b = 0, skipped_b = 0;
    CHECK(parse_table(raw, raw_len) == 0, "reparse synthetic table");
    CHECK(apply_patches("test-seed", &applied_b, &skipped_b) == 3, "same seed dimm count");
    STRUC *full_b = find_struc(0x1001);
    char serial_b[STR_MAX + 1] = { 0 };
    CHECK(full_b != 0, "reparsed full structure present");
    if (full_b) {
        get_string(full_b, 0x18, serial_b, sizeof(serial_b));
        CHECK(strcmp(serial_a, serial_b) == 0, "same seed deterministic");
    }

    CHECK(parse_table(raw, raw_len) == 0, "reparse for other seed");
    CHECK(apply_patches("other-seed", &applied_b, &skipped_b) == 3, "other seed dimm count");
    STRUC *full_c = find_struc(0x1001);
    if (full_c) {
        char serial_c[STR_MAX + 1] = { 0 };
        get_string(full_c, 0x18, serial_c, sizeof(serial_c));
        CHECK(strcmp(serial_c, serial_a) != 0, "serial changes with seed");
        u32 out_len = serialize_table(out, sizeof(out));
        CHECK(out_len > 0, "serialize patched table");
    }

    if (failures != 0) {
        fprintf(stderr, "%d UEFI SMBIOS vector check(s) failed\n", failures);
        return 1;
    }
    printf("uefi smbios vectors: all checks passed\n");
    return 0;
}
