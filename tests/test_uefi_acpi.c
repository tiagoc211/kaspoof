/* Host-side vectors for the ACPI/MSDM/SLIC/OEM PNP rewrite in
 * lab/uefi/OemCfgUefi.c. Compiled with -fshort-wchar.
 *
 * Never prints raw identifiers, keys or seeds. All fixture values are
 * synthetic/placeholder data used only to exercise validation and derivation.
 */
#include <stdio.h>
#include <string.h>
#include <stdint.h>

typedef struct {
    unsigned long long base;
    unsigned long long end;
    const unsigned char *ptr;
} TRegion;
static TRegion g_regions[64];
static int g_nregions;

static void t_map_add(unsigned long long base, const void *ptr, unsigned long len) {
    if (g_nregions >= 64) return;
    g_regions[g_nregions].base = base;
    g_regions[g_nregions].end = base + len;
    g_regions[g_nregions].ptr = (const unsigned char *)ptr;
    g_nregions++;
}

static const void *t_map_read(unsigned long long addr) {
    for (int i = 0; i < g_nregions; ++i) {
        if (addr >= g_regions[i].base && addr < g_regions[i].end) {
            return g_regions[i].ptr + (addr - g_regions[i].base);
        }
    }
    return 0;
}

#define ACPI_ADDR_TO_PTR(a) t_map_read((unsigned long long)(a))
#include "../lab/uefi/OemCfgUefi.c"

static int failures;
#define CHECK(cond, name) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL: %s\n", (name)); \
        failures++; \
    } \
} while (0)

#define ORIG_RSDP_ADDR 0x10000000ULL
#define ORIG_RSDT_ADDR 0x10000400ULL
#define ORIG_XSDT_ADDR 0x10000800ULL
#define ORIG_FACP_ADDR 0x10001000ULL
#define ORIG_DSDT_ADDR 0x10002000ULL
#define ORIG_SSDT_ADDR 0x10003000ULL
#define ORIG_MSDM_ADDR 0x10004000ULL
#define ORIG_SLIC_ADDR 0x10005000ULL
#define ORIG_OEMX_ADDR 0x10005800ULL
#define ORIG_FACS_ADDR 0x10006000ULL
#define WORK_BASE 0x20000000ULL

static u32 g_dsdt_eisa_off;
static u8 g_rsdp[64];
static u8 g_rsdt[36 + 5 * 4];
static u8 g_xsdt[36 + 5 * 8];
static u8 g_facp[0x120];
static u8 g_dsdt[0x120];
static u8 g_ssdt[0x90];
static u8 g_msdm[85];
static u8 g_slic[0x40];
static u8 g_oemx[0x40];
static u8 g_facs[0x40];

static const char kOrigOemId[] = "HPQOEM";
static const char kOrigTableId[] = "OMEN-TBL";
static const char kOrigMsdmKey[] = "AAAAA-BBBBB-CCCCC-DDDDD-EEEEE";

static void t_put16(u8 *p, unsigned v) { p[0] = (u8)v; p[1] = (u8)(v >> 8); }
static void t_put32(u8 *p, uint32_t v) {
    p[0] = (u8)v; p[1] = (u8)(v >> 8); p[2] = (u8)(v >> 16); p[3] = (u8)(v >> 24);
}
static void t_put64(u8 *p, uint64_t v) {
    for (int i = 0; i < 8; ++i) p[i] = (u8)(v >> (8 * i));
}
static void t_fix_sum(u8 *p, u32 len, u32 off) {
    p[off] = 0;
    u8 s = 0;
    for (u32 i = 0; i < len; ++i) s = (u8)(s + p[i]);
    p[off] = (u8)(0x100u - (u32)s);
}

static void t_header(u8 *t, u32 len, const char sig[4], const char *oemid,
                     const char *tableid, u8 rev) {
    memset(t, 0, len);
    memcpy(t, sig, 4);
    t_put32(t + 4, len);
    t[8] = rev;
    /* checksum fixed by callers after fields/body are populated */
    memset(t + 10, ' ', 6);
    memcpy(t + 10, oemid, strlen(oemid) < 6 ? strlen(oemid) : 6);
    memset(t + 16, ' ', 8);
    memcpy(t + 16, tableid, strlen(tableid) < 8 ? strlen(tableid) : 8);
    t_put32(t + 24, 0x00001234);
    memcpy(t + 28, "INTL", 4);
    t_put32(t + 32, 0x20250101);
}

/* Append a _HID/_CID string literal to an AML body, preserving AML NUL string
 * syntax (0x0D + ASCII + 0x00). */
static u32 t_aml_add(u8 *buf, u32 p, const char *name, const char *val) {
    memcpy(buf + p, name, 4); p += 4;
    buf[p++] = 0x0D;
    u32 n = (u32)strlen(val);
    memcpy(buf + p, val, n); p += n;
    buf[p++] = 0;
    return p;
}

static int t_aml_contains(const u8 *buf, u32 len, const char *needle) {
    u32 nl = (u32)strlen(needle);
    for (u32 i = 36; i + nl + 1 < len; ++i) {
        if ((memcmp(buf + i, "_HID", 4) == 0 || memcmp(buf + i, "_CID", 4) == 0) &&
            buf[i + 4] == 0x0D && memcmp(buf + i + 5, needle, nl) == 0 &&
            buf[i + 5 + nl] == 0) {
            return 1;
        }
    }
    return 0;
}

static void t_get_aml_strings(const u8 *buf, u32 len, char out[8][20], int *count) {
    int n = 0;
    for (u32 i = 36; i + 6 < len && n < 8; ++i) {
        if ((memcmp(buf + i, "_HID", 4) == 0 || memcmp(buf + i, "_CID", 4) == 0) &&
            buf[i + 4] == 0x0D) {
            u32 q = i + 5;
            u32 s = q;
            while (q < len && buf[q] != 0) q++;
            u32 sl = q - s;
            if (sl > 0 && sl < 20) {
                memcpy(out[n], buf + s, sl);
                out[n][sl] = 0;
                n++;
            }
            i = q;
        }
    }
    *count = n;
}

static void build_original(void) {
    g_nregions = 0;
    memset(g_rsdp, 0, sizeof(g_rsdp));
    memset(g_rsdt, 0, sizeof(g_rsdt));
    memset(g_xsdt, 0, sizeof(g_xsdt));
    memset(g_facp, 0, sizeof(g_facp));
    memset(g_dsdt, 0, sizeof(g_dsdt));
    memset(g_ssdt, 0, sizeof(g_ssdt));
    memset(g_msdm, 0, sizeof(g_msdm));
    memset(g_slic, 0, sizeof(g_slic));
    memset(g_oemx, 0, sizeof(g_oemx));
    memset(g_facs, 0, sizeof(g_facs));

    t_header(g_facp, sizeof(g_facp), "FACP", kOrigOemId, "FACP-TBL", 5);
    t_put32(g_facp + 36, (uint32_t)ORIG_FACS_ADDR);
    t_put32(g_facp + 40, (uint32_t)ORIG_DSDT_ADDR);
    t_put64(g_facp + 132, ORIG_FACS_ADDR);
    t_put64(g_facp + 140, ORIG_DSDT_ADDR);
    t_fix_sum(g_facp, sizeof(g_facp), 9);

    t_header(g_dsdt, sizeof(g_dsdt), "DSDT", kOrigOemId, "DSDT-TBL", 2);
    u32 p = 36;
    p = t_aml_add(g_dsdt, p, "_HID", "PNP0303");
    p = t_aml_add(g_dsdt, p, "_HID", "HPQ6001");
    p = t_aml_add(g_dsdt, p, "_CID", "HPQ6001");
    p = t_aml_add(g_dsdt, p, "_HID", "SYNA2393");
    /* non-string EisaId form: _HID + DWordPrefix; must stay untouched */
    memcpy(g_dsdt + p, "_HID", 4); p += 4;
    g_dsdt_eisa_off = p;
    g_dsdt[p++] = 0x0C; g_dsdt[p++] = 0x0F; g_dsdt[p++] = 0x0C; g_dsdt[p++] = 0x0F; g_dsdt[p++] = 0x41; g_dsdt[p++] = 0xD0;
    t_fix_sum(g_dsdt, sizeof(g_dsdt), 9);

    t_header(g_ssdt, sizeof(g_ssdt), "SSDT", kOrigOemId, "SSDT-TBL", 2);
    p = 36;
    p = t_aml_add(g_ssdt, p, "_HID", "HPQ6001");
    t_fix_sum(g_ssdt, sizeof(g_ssdt), 9);

    t_header(g_msdm, sizeof(g_msdm), "MSDM", kOrigOemId, "MSDM-TBL", 3);
    memcpy(g_msdm + 28, "MSFT", 4);
    t_put32(g_msdm + 36, 1);      /* version */
    t_put32(g_msdm + 40, 0);      /* reserved */
    t_put32(g_msdm + 44, 1);      /* data type */
    t_put32(g_msdm + 48, 0);      /* data reserved */
    t_put32(g_msdm + 52, 29);     /* key length */
    memcpy(g_msdm + 56, kOrigMsdmKey, 29);
    t_fix_sum(g_msdm, sizeof(g_msdm), 9);

    t_header(g_slic, sizeof(g_slic), "SLIC", kOrigOemId, "SLIC-TBL", 2);
    memcpy(g_slic + 28, "MSFT", 4);
    memcpy(g_slic + 36, "SLIC", 4);
    memcpy(g_slic + 40, "WINDOWS-MARKER-BODY", 19);
    t_fix_sum(g_slic, sizeof(g_slic), 9);

    t_header(g_oemx, sizeof(g_oemx), "OEMX", kOrigOemId, "OEMX-TBL", 1);
    t_fix_sum(g_oemx, sizeof(g_oemx), 9);

    memcpy(g_facs, "FACS", 4);
    t_put32(g_facs + 4, sizeof(g_facs));

    const u64 addrs[5] = {
        ORIG_FACP_ADDR, ORIG_SSDT_ADDR, ORIG_MSDM_ADDR, ORIG_SLIC_ADDR, ORIG_OEMX_ADDR
    };
    t_header(g_xsdt, sizeof(g_xsdt), "XSDT", kOrigOemId, "XSDT-TBL", 1);
    for (u32 i = 0; i < 5; ++i) t_put64(g_xsdt + 36 + i * 8, addrs[i]);
    t_fix_sum(g_xsdt, sizeof(g_xsdt), 9);

    t_header(g_rsdt, sizeof(g_rsdt), "RSDT", kOrigOemId, "RSDT-TBL", 1);
    for (u32 i = 0; i < 5; ++i) t_put32(g_rsdt + 36 + i * 4, (uint32_t)addrs[i]);
    t_fix_sum(g_rsdt, sizeof(g_rsdt), 9);

    memset(g_rsdp, 0, sizeof(g_rsdp));
    memcpy(g_rsdp, "RSD PTR ", 8);
    memcpy(g_rsdp + 9, kOrigOemId, 6);
    g_rsdp[15] = 2;
    t_put32(g_rsdp + 16, (uint32_t)ORIG_RSDT_ADDR);
    t_put32(g_rsdp + 20, 36);
    t_put64(g_rsdp + 24, ORIG_XSDT_ADDR);
    t_fix_sum(g_rsdp, 20, 8);
    t_fix_sum(g_rsdp, 36, 32);

    t_map_add(ORIG_RSDP_ADDR, g_rsdp, sizeof(g_rsdp));
    t_map_add(ORIG_RSDT_ADDR, g_rsdt, sizeof(g_rsdt));
    t_map_add(ORIG_XSDT_ADDR, g_xsdt, sizeof(g_xsdt));
    t_map_add(ORIG_FACP_ADDR, g_facp, sizeof(g_facp));
    t_map_add(ORIG_DSDT_ADDR, g_dsdt, sizeof(g_dsdt));
    t_map_add(ORIG_SSDT_ADDR, g_ssdt, sizeof(g_ssdt));
    t_map_add(ORIG_MSDM_ADDR, g_msdm, sizeof(g_msdm));
    t_map_add(ORIG_SLIC_ADDR, g_slic, sizeof(g_slic));
    t_map_add(ORIG_OEMX_ADDR, g_oemx, sizeof(g_oemx));
    t_map_add(ORIG_FACS_ADDR, g_facs, sizeof(g_facs));
}

static ACPI_TABLE_ENTRY *find_res_table(ACPI_PATCH_RESULT *res, const char *sig, u32 nth) {
    for (u32 i = 0; i < res->ntables; ++i) {
        if (memcmp(res->tables[i].sig, sig, 4) == 0) {
            if (nth == 0) return &res->tables[i];
            nth--;
        }
    }
    return 0;
}

static void test_full_rewrite(void) {
    build_original();
    u8 orig_rsdp[64], orig_rsdt[sizeof(g_rsdt)], orig_xsdt[sizeof(g_xsdt)];
    u8 orig_facp[sizeof(g_facp)], orig_dsdt[sizeof(g_dsdt)], orig_ssdt[sizeof(g_ssdt)];
    u8 orig_msdm[sizeof(g_msdm)], orig_slic[sizeof(g_slic)], orig_oemx[sizeof(g_oemx)];
    u8 orig_facs[sizeof(g_facs)];
    memcpy(orig_rsdp, g_rsdp, sizeof(g_rsdp));
    memcpy(orig_rsdt, g_rsdt, sizeof(g_rsdt));
    memcpy(orig_xsdt, g_xsdt, sizeof(g_xsdt));
    memcpy(orig_facp, g_facp, sizeof(g_facp));
    memcpy(orig_dsdt, g_dsdt, sizeof(g_dsdt));
    memcpy(orig_ssdt, g_ssdt, sizeof(g_ssdt));
    memcpy(orig_msdm, g_msdm, sizeof(g_msdm));
    memcpy(orig_slic, g_slic, sizeof(g_slic));
    memcpy(orig_oemx, g_oemx, sizeof(g_oemx));
    memcpy(orig_facs, g_facs, sizeof(g_facs));

    static u8 ws[16384];
    memset(ws, 0, sizeof(ws));
    t_map_add(WORK_BASE, ws, sizeof(ws));
    ACPI_PATCH_RESULT res;
    int r = acpi_patch_build("test-seed", g_rsdp, 64, 0, 0, WORK_BASE, &res);
    CHECK(r == 1, "plan-only reports required size");
    CHECK(res.required_size > 0 && res.required_size < sizeof(ws), "required size sane");
    u32 need = res.required_size;
    r = acpi_patch_build("test-seed", g_rsdp, 64, ws, need - 1, WORK_BASE, &res);
    CHECK(r == 1 && res.required_size == need, "short workspace reports required size");
    r = acpi_patch_build("test-seed", g_rsdp, 64, ws, sizeof(ws), WORK_BASE, &res);
    CHECK(r == 0, "full rewrite succeeds");
    CHECK(res.validation_ok == 1, "internal consistency verify passes");
    CHECK(res.ntables == 6, "tables include FADT/DSDT/SSDT/MSDM/SLIC/OEM");
    CHECK(res.xsdt_present == 1 && res.rsdt_present == 1, "both XSDT and RSDT present");
    CHECK(res.dsdt_present == 1, "DSDT copied via FADT pointer");
    CHECK(res.msdm_patched == 1, "MSDM key rewritten");
    CHECK(res.slic_tables == 1, "SLIC table processed");
    CHECK(res.aml_pnp_patched >= 4, "OEM AML PNP IDs rewritten");

    /* Original firmware tables must remain byte-for-byte unchanged. */
    CHECK(memcmp(g_rsdp, orig_rsdp, sizeof(g_rsdp)) == 0, "original RSDP untouched");
    CHECK(memcmp(g_rsdt, orig_rsdt, sizeof(g_rsdt)) == 0, "original RSDT untouched");
    CHECK(memcmp(g_xsdt, orig_xsdt, sizeof(g_xsdt)) == 0, "original XSDT untouched");
    CHECK(memcmp(g_facp, orig_facp, sizeof(g_facp)) == 0, "original FADT untouched");
    CHECK(memcmp(g_dsdt, orig_dsdt, sizeof(g_dsdt)) == 0, "original DSDT untouched");
    CHECK(memcmp(g_ssdt, orig_ssdt, sizeof(g_ssdt)) == 0, "original SSDT untouched");
    CHECK(memcmp(g_msdm, orig_msdm, sizeof(g_msdm)) == 0, "original MSDM untouched");
    CHECK(memcmp(g_slic, orig_slic, sizeof(g_slic)) == 0, "original SLIC untouched");
    CHECK(memcmp(g_oemx, orig_oemx, sizeof(g_oemx)) == 0, "original OEM table untouched");
    CHECK(memcmp(g_facs, orig_facs, sizeof(g_facs)) == 0, "FACS untouched");

    /* New RSDP. */
    const u8 *nrsdp = (const u8 *)t_map_read(res.rsdp_new_addr);
    CHECK(nrsdp != 0, "new RSDP mapped");
    if (nrsdp) {
        CHECK(memcmp(nrsdp, "RSD PTR ", 8) == 0, "new RSDP signature");
        CHECK(acpi_sum_ok(nrsdp, 20) && acpi_sum_ok(nrsdp, 36), "new RSDP checksums valid");
        CHECK(nrsdp[15] == 2, "new RSDP revision preserved");
        CHECK(rd32(nrsdp + 20) == 36, "new RSDP length preserved");
        CHECK(rd32(nrsdp + 16) == (u32)res.rsdt_new_addr, "RSDP points at new RSDT");
        CHECK(rd64(nrsdp + 24) == res.xsdt_new_addr, "RSDP points at new XSDT");
        CHECK(memcmp(nrsdp + 9, kOrigOemId, 6) != 0, "RSDP OEMID derived");
    }

    /* New XSDT/RSDT identities + entry rewrite. */
    const u8 *nxsdt = (const u8 *)t_map_read(res.xsdt_new_addr);
    CHECK(nxsdt != 0 && acpi_sum_ok(nxsdt, sizeof(g_xsdt)), "new XSDT checksum valid");
    if (nxsdt) {
        CHECK(memcmp(nxsdt, "XSDT", 4) == 0, "new XSDT signature");
        CHECK(memcmp(nxsdt + 10, kOrigOemId, 6) != 0, "XSDT OEMID derived");
        CHECK(memcmp(nxsdt + 16, "XSDT-TBL", 8) != 0, "XSDT OEM table id derived");
        CHECK(rd32(nxsdt + 32) == 0x20250101u, "XSDT creator revision preserved");
        for (u32 i = 0; i < 5; ++i) {
            u64 addr = rd64(nxsdt + 36 + i * 8);
            CHECK(addr >= WORK_BASE && addr < WORK_BASE + sizeof(ws), "XSDT entry in new workspace");
        }
    }
    const u8 *nrsdt = (const u8 *)t_map_read(res.rsdt_new_addr);
    CHECK(nrsdt != 0 && acpi_sum_ok(nrsdt, sizeof(g_rsdt)), "new RSDT checksum valid");
    if (nrsdt) {
        CHECK(memcmp(nrsdt, "RSDT", 4) == 0, "new RSDT signature");
        CHECK(memcmp(nrsdt + 10, kOrigOemId, 6) != 0, "RSDT OEMID derived");
        for (u32 i = 0; i < 5; ++i) {
            u32 addr = rd32(nrsdt + 36 + i * 4);
            CHECK(addr >= (u32)WORK_BASE && (u64)addr < WORK_BASE + sizeof(ws),
                  "RSDT entry 32-bit address in new workspace");
            CHECK((u64)addr == rd64(nxsdt + 36 + i * 8), "RSDT/XSDT entries coherent");
        }
    }

    /* Per-table checks. */
    ACPI_TABLE_ENTRY *facp = find_res_table(&res, "FACP", 0);
    ACPI_TABLE_ENTRY *dsdt = find_res_table(&res, "DSDT", 0);
    ACPI_TABLE_ENTRY *ssdt = find_res_table(&res, "SSDT", 0);
    ACPI_TABLE_ENTRY *msdm = find_res_table(&res, "MSDM", 0);
    ACPI_TABLE_ENTRY *slic = find_res_table(&res, "SLIC", 0);
    ACPI_TABLE_ENTRY *oemx = find_res_table(&res, "OEMX", 0);
    CHECK(facp && dsdt && ssdt && msdm && slic && oemx, "all table entries found");
    if (!(facp && dsdt && ssdt && msdm && slic && oemx)) return;
    CHECK(facp->new_addr != ORIG_FACP_ADDR && dsdt->new_addr != ORIG_DSDT_ADDR,
          "tables relocated");

    const u8 *nfacp = (const u8 *)t_map_read(facp->new_addr);
    CHECK(nfacp && acpi_sum_ok(nfacp, sizeof(g_facp)), "FADT checksum valid");
    if (nfacp) {
        CHECK(memcmp(nfacp + 10, kOrigOemId, 6) != 0, "FADT OEMID derived");
        CHECK(memcmp(nfacp + 16, "FACP-TBL", 8) != 0, "FADT table id derived");
        CHECK(memcmp(nfacp + 28, "INTL", 4) == 0, "FADT creator id preserved");
        CHECK(rd32(nfacp + 36) == (u32)ORIG_FACS_ADDR, "FADT FACS pointer unchanged");
        CHECK(rd64(nfacp + 132) == ORIG_FACS_ADDR, "FADT X_FACS pointer unchanged");
        CHECK(rd32(nfacp + 40) == (u32)dsdt->new_addr, "FADT DSDT pointer -> copy");
        CHECK(rd64(nfacp + 140) == dsdt->new_addr, "FADT X_DSDT pointer -> copy");
    }

    const u8 *ndsdt = (const u8 *)t_map_read(dsdt->new_addr);
    CHECK(ndsdt && acpi_sum_ok(ndsdt, sizeof(g_dsdt)), "DSDT checksum valid");
    if (ndsdt) {
        CHECK(memcmp(ndsdt + 10, kOrigOemId, 6) != 0, "DSDT OEMID derived");
        CHECK(memcmp(ndsdt + 16, "DSDT-TBL", 8) != 0, "DSDT table id derived");
        char vals[8][20]; int n = 0;
        t_get_aml_strings(ndsdt, sizeof(g_dsdt), vals, &n);
        CHECK(n >= 4, "DSDT AML strings parsed");
        CHECK(n >= 1 && strcmp(vals[0], "PNP0303") == 0, "standard PNP ID untouched");
        CHECK(n >= 4 && strcmp(vals[1], "HPQ6001") != 0, "OEM HPQ HID derived");
        CHECK(n >= 4 && strcmp(vals[1], vals[2]) == 0, "equal _HID/_CID originals coherent");
        CHECK(n >= 4 && strcmp(vals[3], "SYNA2393") != 0, "second OEM HID derived");
        CHECK(n >= 4 && strcmp(vals[1], vals[3]) != 0, "distinct OEM HIDs stay distinct");
        for (int i = 1; i < n; ++i) {
            size_t l = strlen(vals[i]);
            int ok = (l == 7 || l == 8);
            for (size_t k = 0; k < l; ++k) {
                if (!((vals[i][k] >= 'A' && vals[i][k] <= 'Z') ||
                      (vals[i][k] >= '0' && vals[i][k] <= '9'))) ok = 0;
            }
            CHECK(ok, "derived HID shape uppercase alnum, length preserved");
        }
        CHECK(memcmp(ndsdt + g_dsdt_eisa_off, "\x0C\x0F\x0C\x0F\x41\xD0", 6) == 0,
              "non-string EisaId AML untouched");
        CHECK(!t_aml_contains(ndsdt, sizeof(g_dsdt), "HPQ6001") &&
              !t_aml_contains(ndsdt, sizeof(g_dsdt), "SYNA2393"),
              "original OEM HIDs absent from DSDT");
    }
    const u8 *nssdt = (const u8 *)t_map_read(ssdt->new_addr);
    CHECK(nssdt && acpi_sum_ok(nssdt, sizeof(g_ssdt)), "SSDT checksum valid");
    if (nssdt && ndsdt) {
        char dsdthid[20] = {0}, ssdthid[20] = {0};
        char vals[8][20]; int n = 0;
        t_get_aml_strings(ndsdt, sizeof(g_dsdt), vals, &n);
        if (n >= 2) memcpy(dsdthid, vals[1], 20);
        t_get_aml_strings(nssdt, sizeof(g_ssdt), vals, &n);
        if (n >= 1) memcpy(ssdthid, vals[0], 20);
        CHECK(dsdthid[0] && ssdthid[0] && strcmp(dsdthid, ssdthid) == 0,
              "same original HID derives same value across DSDT/SSDT");
    }

    const u8 *nmsdm = (const u8 *)t_map_read(msdm->new_addr);
    CHECK(nmsdm && acpi_sum_ok(nmsdm, sizeof(g_msdm)), "MSDM checksum valid");
    if (nmsdm) {
        CHECK(memcmp(nmsdm, "MSDM", 4) == 0, "MSDM signature preserved");
        CHECK(memcmp(nmsdm + 10, kOrigOemId, 6) != 0, "MSDM OEMID derived");
        CHECK(memcmp(nmsdm + 16, "MSDM-TBL", 8) != 0, "MSDM table id derived");
        CHECK(memcmp(nmsdm + 28, "MSFT", 4) == 0, "MSDM creator preserved");
        CHECK(rd32(nmsdm + 36) == 1 && rd32(nmsdm + 44) == 1 && rd32(nmsdm + 52) == 29,
              "MSDM payload metadata preserved");
        CHECK(memcmp(nmsdm + 56, kOrigMsdmKey, 29) != 0, "MSDM product key derived");
        CHECK(acpi_msdm_key_valid(nmsdm + 56, 29), "derived product key shape valid");
        for (int i = 0; i < 29; ++i) {
            int hy = (i == 5 || i == 11 || i == 17 || i == 23);
            CHECK(hy ? (nmsdm[56 + i] == '-') : (nmsdm[56 + i] != '-'),
                  "MSDM hyphen layout preserved");
        }
        CHECK(memcmp(nmsdm + 56, kOrigMsdmKey, 29) != 0, "original key absent");
    }
    const u8 *nslic = (const u8 *)t_map_read(slic->new_addr);
    CHECK(nslic && acpi_sum_ok(nslic, sizeof(g_slic)), "SLIC checksum valid");
    if (nslic) {
        CHECK(memcmp(nslic, "SLIC", 4) == 0, "SLIC signature preserved");
        CHECK(memcmp(nslic + 10, kOrigOemId, 6) != 0, "SLIC OEMID derived");
        CHECK(memcmp(nslic + 16, "SLIC-TBL", 8) != 0, "SLIC table id derived");
        CHECK(memcmp(nslic + 28, "MSFT", 4) == 0, "SLIC creator preserved");
        CHECK(memcmp(nslic + 36, "SLICWINDOWS-MARKER-BODY", 23) == 0,
              "SLIC marker/body preserved");
    }
    const u8 *noemx = (const u8 *)t_map_read(oemx->new_addr);
    CHECK(noemx && acpi_sum_ok(noemx, sizeof(g_oemx)), "vendor OEM table checksum valid");
    if (noemx) {
        CHECK(memcmp(noemx + 10, kOrigOemId, 6) != 0 &&
              memcmp(noemx + 16, "OEMX-TBL", 8) != 0, "vendor table IDs derived");
    }

    /* Same seed on a fresh workspace (same simulated addresses) is identical. */
    static u8 ws2[16384];
    memset(ws2, 0, sizeof(ws2));
    t_map_add(WORK_BASE, ws2, sizeof(ws2));
    ACPI_PATCH_RESULT res2;
    int r2 = acpi_patch_build("test-seed", g_rsdp, 64, ws2, sizeof(ws2),
                              WORK_BASE, &res2);
    CHECK(r2 == 0 && res2.required_size == need, "second same-seed build succeeds");
    CHECK(memcmp(ws, ws2, need) == 0, "same seed deterministic byte-for-byte");

    /* Different seed changes derived identities. */
    static u8 ws3[16384];
    memset(ws3, 0, sizeof(ws3));
    t_map_add(WORK_BASE, ws3, sizeof(ws3));
    ACPI_PATCH_RESULT res3;
    int r3 = acpi_patch_build("other-seed", g_rsdp, 64, ws3, sizeof(ws3),
                              WORK_BASE, &res3);
    CHECK(r3 == 0 && res3.required_size == need, "other-seed build succeeds");
    CHECK(memcmp(ws + 9, ws3 + 9, 6) != 0, "RSDP OEMID seed separated");
    CHECK(memcmp(ws, ws3, need) != 0, "table bytes seed separated");
    t_map_add(WORK_BASE, ws, sizeof(ws));
}

static void test_validation_failures(void) {
    build_original();
    static u8 ws[4096];
    t_map_add(WORK_BASE, ws, sizeof(ws));
    ACPI_PATCH_RESULT res;
    u8 bad[64];
    memcpy(bad, g_rsdp, 64);
    bad[8] ^= 0x55;
    CHECK(acpi_patch_build("test-seed", bad, 64, ws, sizeof(ws), WORK_BASE, &res) < 0,
          "bad RSDP checksum rejected");
    memcpy(bad, g_rsdp, 64);
    bad[0] = 'X';
    CHECK(acpi_patch_build("test-seed", bad, 64, ws, sizeof(ws), WORK_BASE, &res) < 0,
          "bad RSDP signature rejected");
    memcpy(bad, g_rsdp, 64);
    t_put32(bad + 16, 0);
    t_put64(bad + 24, 0);
    t_fix_sum(bad, 20, 8);
    t_fix_sum(bad, 36, 32);
    CHECK(acpi_patch_build("test-seed", bad, 64, ws, sizeof(ws), WORK_BASE, &res) < 0,
          "missing XSDT/RSDT pointer rejected");

    /* Corrupt one child table checksum and confirm failure leaves workspace untouched. */
    build_original();
    t_map_add(WORK_BASE, ws, sizeof(ws));
    g_msdm[9] ^= 0x01;
    memset(ws, 0xA5, sizeof(ws));
    CHECK(acpi_patch_build("test-seed", g_rsdp, 64, ws, sizeof(ws), WORK_BASE, &res) < 0,
          "bad child table checksum rejected");
    int untouched = 1;
    for (u32 i = 0; i < sizeof(ws); ++i) if (ws[i] != 0xA5) untouched = 0;
    CHECK(untouched, "failed build does not write workspace");

    /* Bad MSDM metadata: build succeeds with MSDM key skipped, header+checksum still valid. */
    build_original();
    t_map_add(WORK_BASE, ws, sizeof(ws));
    t_put32(g_msdm + 36, 2);
    t_fix_sum(g_msdm, sizeof(g_msdm), 9);
    memset(ws, 0, sizeof(ws));
    int r = acpi_patch_build("test-seed", g_rsdp, 64, ws, sizeof(ws), WORK_BASE, &res);
    CHECK(r == 0, "malformed MSDM metadata does not fail namespace");
    CHECK(res.msdm_patched == 0, "malformed MSDM key not swept");
    ACPI_TABLE_ENTRY *msdm = find_res_table(&res, "MSDM", 0);
    const u8 *nmsdm = msdm ? (const u8 *)t_map_read(msdm->new_addr) : 0;
    CHECK(nmsdm != 0 && acpi_msdm_key_valid(nmsdm + 56, 29) &&
          memcmp(nmsdm + 56, kOrigMsdmKey, 29) == 0, "malformed MSDM key left original");
    CHECK(nmsdm != 0 && acpi_sum_ok(nmsdm, sizeof(g_msdm)), "malformed MSDM checksum still valid");

    /* Bad key shape leaves key original but table otherwise valid. */
    build_original();
    t_map_add(WORK_BASE, ws, sizeof(ws));
    memcpy(g_msdm + 56, "short-key-not-29-chars-xxxx", 27);
    t_fix_sum(g_msdm, sizeof(g_msdm), 9);
    memset(ws, 0, sizeof(ws));
    r = acpi_patch_build("test-seed", g_rsdp, 64, ws, sizeof(ws), WORK_BASE, &res);
    CHECK(r == 0 && res.msdm_patched == 0, "malformed MSDM key shape skipped");

    /* Missing DSDT address in FADT pointer should be rejected safely. */
    build_original();
    t_map_add(WORK_BASE, ws, sizeof(ws));
    t_put64(g_facp + 140, 0x15550000ULL);
    t_fix_sum(g_facp, sizeof(g_facp), 9);
    memset(ws, 0, sizeof(ws));
    CHECK(acpi_patch_build("test-seed", g_rsdp, 64, ws, sizeof(ws), WORK_BASE, &res) < 0,
          "unmapped FADT DSDT pointer rejected");
}

static void test_feature_flags(void) {
    build_original();
    static u8 ws[16384];
    t_map_add(WORK_BASE, ws, sizeof(ws));
    ACPI_PATCH_RESULT res;
    g_acpi_msdm = 0;
    g_acpi_pnp = 0;
    int r = acpi_patch_build("test-seed", g_rsdp, 64, ws, sizeof(ws), WORK_BASE, &res);
    g_acpi_msdm = 1;
    g_acpi_pnp = 1;
    CHECK(r == 0 && res.msdm_patched == 0 && res.aml_pnp_patched == 0,
          "acpi_msdm/acpi_pnp gates honored");
    ACPI_TABLE_ENTRY *msdm = find_res_table(&res, "MSDM", 0);
    const u8 *nmsdm = msdm ? (const u8 *)t_map_read(msdm->new_addr) : 0;
    CHECK(nmsdm && memcmp(nmsdm + 56, kOrigMsdmKey, 29) == 0, "gated MSDM key unchanged");
    CHECK(res.identity_patched > 0, "ACPI OEM identity still patched when gates off");
}


static u32 t_add_struc(u8 *raw, u32 p, const u8 *fmt, const char *const *strs, u32 nstr) {
    u32 len = fmt[1];
    memcpy(raw + p, fmt, len);
    p += len;
    for (u32 i = 0; i < nstr; ++i) {
        u32 sl = (u32)strlen(strs[i]);
        memcpy(raw + p, strs[i], sl);
        p += sl;
        raw[p++] = 0;
    }
    raw[p++] = 0;
    if (nstr == 0) raw[p++] = 0;
    return p;
}

static STRUC *t_find_type(u8 type) {
    for (u32 i = 0; i < g_nstruc; ++i) if (g_struc[i].fmt[0] == type) return &g_struc[i];
    return 0;
}

static void test_extra_smbios_identity_types(void) {
    u8 raw[2048];
    memset(raw, 0, sizeof(raw));
    u32 p = 0;
    u8 fmt[64];

    memset(fmt, 0, sizeof(fmt));
    fmt[0] = 22; fmt[1] = 0x1A; t_put16(fmt + 2, 0x2201);
    fmt[4] = 1; fmt[5] = 2; fmt[6] = 3; fmt[7] = 4; fmt[8] = 5;
    static const char *const s22[] = { "Front", "ACME", "01/02/2024", "BAT-SER-42", "BatteryPack" };
    p = t_add_struc(raw, p, fmt, s22, 5);

    memset(fmt, 0, sizeof(fmt));
    fmt[0] = 30; fmt[1] = 0x06; t_put16(fmt + 2, 0x3001);
    fmt[4] = 1; fmt[5] = 1;
    static const char *const s30[] = { "ACME OOB" };
    p = t_add_struc(raw, p, fmt, s30, 1);

    memset(fmt, 0, sizeof(fmt));
    fmt[0] = 39; fmt[1] = 0x0C; t_put16(fmt + 2, 0x3901);
    fmt[5] = 1; fmt[6] = 2; fmt[7] = 3; fmt[8] = 4; fmt[9] = 5; fmt[10] = 6; fmt[11] = 7;
    static const char *const s39[] = { "Bay 0", "Power 1", "ACME PSU", "PSU-SER-77", "PSU-ASSET", "PSU-PART", "REV-A" };
    p = t_add_struc(raw, p, fmt, s39, 7);

    memset(fmt, 0, sizeof(fmt));
    fmt[0] = 43; fmt[1] = 0x1F; t_put16(fmt + 2, 0x4301);
    memcpy(fmt + 4, "IFX ", 4);
    fmt[8] = 2; fmt[9] = 0;
    fmt[0x12] = 1;
    fmt[0x1B] = 0x11; fmt[0x1C] = 0x22; fmt[0x1D] = 0x33; fmt[0x1E] = 0x44;
    static const char *const s43[] = { "TPM 2.0" };
    p = t_add_struc(raw, p, fmt, s43, 1);

    memset(fmt, 0, sizeof(fmt));
    fmt[0] = 127; fmt[1] = 4; t_put16(fmt + 2, 0xFFFF);
    p = t_add_struc(raw, p, fmt, 0, 0);

    CHECK(parse_table(raw, p) == 0, "parse extra identity table");
    u32 applied = 0, skipped = 0;
    g_fields = 0x1FF;
    apply_patches("test-seed", &applied, &skipped);
    char v[STR_MAX + 1];
    STRUC *s = t_find_type(22);
    CHECK(s != 0, "type22 present");
    if (s) {
        CHECK(get_string(s, 0x05, v, sizeof(v)) && strcmp(v, "ACME") != 0, "battery mfg derived");
        CHECK(get_string(s, 0x07, v, sizeof(v)) && strcmp(v, "BAT-SER-42") != 0, "battery serial derived");
        CHECK(get_string(s, 0x08, v, sizeof(v)) && strcmp(v, "BatteryPack") != 0, "battery device derived");
        CHECK(get_string(s, 0x06, v, sizeof(v)) && strcmp(v, "01/02/2024") == 0, "battery date kept");
        CHECK(get_string(s, 0x04, v, sizeof(v)) && strcmp(v, "Front") == 0, "battery location kept");
    }
    s = t_find_type(30);
    CHECK(s != 0, "type30 present");
    if (s) CHECK(get_string(s, 0x04, v, sizeof(v)) && strcmp(v, "ACME OOB") != 0, "oob mfg derived");
    s = t_find_type(39);
    CHECK(s != 0, "type39 present");
    if (s) {
        CHECK(get_string(s, 0x07, v, sizeof(v)) && strcmp(v, "ACME PSU") != 0, "psu mfg derived");
        CHECK(get_string(s, 0x08, v, sizeof(v)) && strcmp(v, "PSU-SER-77") != 0, "psu serial derived");
        CHECK(get_string(s, 0x09, v, sizeof(v)) && strcmp(v, "PSU-ASSET") != 0, "psu asset derived");
        CHECK(get_string(s, 0x0A, v, sizeof(v)) && strcmp(v, "PSU-PART") != 0, "psu part derived");
        CHECK(get_string(s, 0x0B, v, sizeof(v)) && strcmp(v, "REV-A") != 0, "psu revision derived");
        CHECK(get_string(s, 0x05, v, sizeof(v)) && strcmp(v, "Bay 0") == 0, "psu location kept");
        CHECK(get_string(s, 0x06, v, sizeof(v)) && strcmp(v, "Power 1") == 0, "psu device name kept");
    }
    s = t_find_type(43);
    CHECK(s != 0, "type43 present");
    if (s) {
        CHECK(get_string(s, 0x12, v, sizeof(v)) && strcmp(v, "TPM 2.0") != 0, "tpm description derived");
        CHECK(memcmp(s->fmt + 4, "IFX ", 4) == 0, "tpm vendor id preserved");
        CHECK(rd32(s->fmt + 0x1B) != 0x44332211u, "tpm oem field derived");
    }
}


static void test_uuid_nvram_layout(void) {
    u8 old_le[16], new_le[16], old_std[16], new_std[16], out[16];
    for (int i = 0; i < 16; ++i) { old_le[i] = (u8)(0x10 + i); new_le[i] = (u8)(0x80 + i); }
    uuid_le_to_std_bytes(old_le, old_std);
    uuid_le_to_std_bytes(new_le, new_std);
    CHECK(uuid_prepare_nvram(old_le, old_le, 16, new_le, 0, out) == 1 &&
          memcmp(out, new_le, 16) == 0, "NVRAM raw layout detected and mirrored");
    CHECK(uuid_prepare_nvram(old_le, old_std, 16, new_le, 0, out) == 2 &&
          memcmp(out, new_std, 16) == 0, "NVRAM standard layout detected and mirrored");
    CHECK(uuid_prepare_nvram(old_le, old_le, 16, new_le, 2, out) == 2 &&
          memcmp(out, new_std, 16) == 0, "stored layout override honored");
    CHECK(uuid_prepare_nvram(0, 0, 0, new_le, 0, out) == 1 &&
          memcmp(out, new_le, 16) == 0, "missing NVRAM defaults to EFI raw layout");
    u8 parsed[16];
    CHECK(hex16_parse("00112233445566778899aabbccddeeff", 32, parsed) &&
          parsed[0] == 0x00 && parsed[15] == 0xFF, "NVRAM config hex parse valid");
    CHECK(!hex16_parse("00112233445566778899aabbccddee", 30, parsed), "NVRAM config hex length rejected");
    CHECK(!hex16_parse("00112233445566778899aabbccddeefg", 32, parsed), "NVRAM config hex char rejected");
}

int main(void) {
    test_uuid_nvram_layout();
    test_extra_smbios_identity_types();
    test_full_rewrite();
    test_validation_failures();
    test_feature_flags();
    if (failures != 0) {
        fprintf(stderr, "%d ACPI vector check(s) failed\n", failures);
        return 1;
    }
    printf("uefi acpi vectors: all checks passed\n");
    return 0;
}
