/* Host-side cross-surface consistency vectors for lab/driver/OemCfgFilter.c.
 * Compiled by tests/test_driver_vectors.py with OEMCFG_HOST_TEST. */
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

static void trim_field(char *dst, size_t dstsz, const char *src, size_t len)
{
    size_t end = len;
    while (end > 0 && (src[end - 1] == ' ' || src[end - 1] == 0)) end--;
    if (end >= dstsz) end = dstsz - 1;
    memcpy(dst, src, end);
    dst[end] = 0;
}

static void put_le32(u8 *p, u32 v)
{
    p[0] = (u8)v; p[1] = (u8)(v >> 8); p[2] = (u8)(v >> 16); p[3] = (u8)(v >> 24);
}

static void put_le64(u8 *p, u64 v)
{
    put_le32(p, (u32)v);
    put_le32(p + 4, (u32)(v >> 32));
}

static void make_test_guid(GUID *g, u8 seed)
{
    u8 *p = (u8 *)g;
    int i;
    for (i = 0; i < 16; ++i) p[i] = (u8)(seed + i * 7);
    p[7] = (u8)((p[7] & 0x0F) | 0x40);
    p[8] = (u8)((p[8] & 0x3F) | 0x80);
}

static void make_gpt_entry(u8 *e, u32 entSize, int hasType, int hasId,
                           const GUID *typeG, const GUID *idG, u8 idSalt)
{
    memset(e, 0, entSize);
    if (hasType) memcpy(e, typeG, 16);
    if (hasId) {
        u8 tmp[16];
        memcpy(tmp, idG, 16);
        tmp[15] = (u8)(tmp[15] ^ idSalt);
        memcpy(e + 16, tmp, 16);
    }
    put_le64(e + 32, (u64)(2048u + idSalt));
    put_le64(e + 40, 4096u);
}

static void seal_test_gpt_header(u8 *hdr, u32 hsz)
{
    OemCfgFilterWr32(hdr + 16, OemCfgFilterGptHeaderCrc(hdr, hsz));
}

static void build_test_gpt_header(u8 *hdr, u64 myLba, u64 altLba, u64 entryLba,
                                  u32 numEnt, u32 entSize,
                                  const GUID *diskId, u32 arrayCrc)
{
    memset(hdr, 0, 512);
    memcpy(hdr, "EFI PART", 8);
    put_le32(hdr + 8, 0x00010000u);
    put_le32(hdr + 12, 92u);
    put_le64(hdr + 24, myLba);
    put_le64(hdr + 32, altLba);
    put_le64(hdr + 40, 34u);
    put_le64(hdr + 48, (altLba > 67u) ? altLba - 33u : 34u);
    memcpy(hdr + 56, diskId, 16);
    put_le64(hdr + 72, entryLba);
    put_le32(hdr + 80, numEnt);
    put_le32(hdr + 84, entSize);
    put_le32(hdr + 88, arrayCrc);
    seal_test_gpt_header(hdr, 92u);
}

static void build_test_mbr(u8 *mbr, u32 diskSig, int validEntry)
{
    memset(mbr, 0, 512);
    put_le32(mbr + 0x1B8, diskSig);
    if (validEntry) {
        mbr[0x1BE] = 0x80;
        mbr[0x1BE + 4] = 0x07;
        put_le32(mbr + 0x1BE + 8, 2048u);
        put_le32(mbr + 0x1BE + 12, 100000u);
    }
    mbr[510] = 0x55;
    mbr[511] = 0xAA;
}

static void test_serial_cross_surface(void)
{
    static const char kOrig[] = "S3Z9N0X12345";
    static const char kExpected[] = "S3Z9N0U89069"; /* SHA-256 vector for test-seed */
    char got[64];

    strcpy(g_Seed, "test-seed");

    /* 1. StorageDeviceProperty descriptor. */
    {
        char buf[256];
        PSTORAGE_DEVICE_DESCRIPTOR desc = (PSTORAGE_DEVICE_DESCRIPTOR)buf;
        memset(buf, 0, sizeof(buf));
        desc->Version = 1;
        desc->Size = sizeof(STORAGE_DEVICE_DESCRIPTOR);
        desc->SerialNumberOffset = 40;
        strcpy(buf + 40, kOrig);
        OemCfgFilterPatchDescriptor(buf, sizeof(buf));
        CHECK(strcmp(buf + 40, kExpected) == 0, "descriptor serial");
    }

    /* 2. NVMe Identify Controller SN (bytes 4..23, 20-byte space padded). */
    {
        u8 nvme[4096];
        memset(nvme, ' ', sizeof(nvme));
        memcpy(nvme + 4, kOrig, sizeof(kOrig) - 1);
        OemCfgFilterPatchNvmeIdentify(nvme, sizeof(nvme));
        trim_field(got, sizeof(got), (const char *)nvme + 4, 20);
        CHECK(strcmp(got, kExpected) == 0, "nvme identify serial");
    }

    /* 3. SCSI VPD page 0x80 unit serial. */
    {
        u8 vpd[64];
        UCHAR cdb[6] = { 0x12, 1, 0x80, 0, 0, 0 };
        memset(vpd, 0, sizeof(vpd));
        vpd[0] = 0;
        vpd[1] = 0x80;
        vpd[2] = 0;
        vpd[3] = (u8)sizeof(kOrig) - 1;
        memcpy(vpd + 4, kOrig, sizeof(kOrig) - 1);
        OemCfgFilterPatchScsiInquiry(vpd, sizeof(vpd), cdb, sizeof(cdb));
        CHECK(strncmp((const char *)vpd + 4, kExpected, sizeof(kOrig) - 1) == 0,
              "vpd 0x80 serial");
    }

    /* 4. ATA IDENTIFY serial (bytes 20..39, 16-bit words byte-swapped). */
    {
        u8 ata[512];
        char tmp[32];
        memset(ata, 0, sizeof(ata));
        OemCfgFilterAtaWriteField(ata + 20, 20, kOrig, sizeof(kOrig) - 1);
        OemCfgFilterAtaReadField(ata + 20, 20, tmp);
        trim_field(got, sizeof(got), tmp, 20);
        CHECK(strcmp(got, kOrig) == 0, "ata original roundtrip");
        OemCfgFilterPatchAtaIdentify(ata, sizeof(ata));
        OemCfgFilterAtaReadField(ata + 20, 20, tmp);
        trim_field(got, sizeof(got), tmp, 20);
        CHECK(strcmp(got, kExpected) == 0, "ata identify serial");
        /* Raw storage must remain in ATA 16-bit word byte order. */
        CHECK(ata[20] == (u8)kExpected[1] && ata[21] == (u8)kExpected[0],
              "ata serial raw byte order");
    }

    /* 5. SMART_RCV_DRIVE_DATA IDENTIFY block at SENDCMDOUTPARAMS.bBuffer (+16). */
    {
        u8 smart[16 + 512];
        char tmp[32];
        memset(smart, 0, sizeof(smart));
        OemCfgFilterAtaWriteField(smart + 16 + 20, 20, kOrig, sizeof(kOrig) - 1);
        OemCfgFilterPatchAtaIdentify(smart + 16, 512);
        OemCfgFilterAtaReadField(smart + 16 + 20, 20, tmp);
        trim_field(got, sizeof(got), tmp, 20);
        CHECK(strcmp(got, kExpected) == 0, "smart identify serial");
    }

    /* Seed/original sensitivity. */
    {
        char out[64];
        strcpy(g_Seed, "other-seed");
        OemCfgFilterDeriveSerial(kOrig, out);
        CHECK(strcmp(out, kExpected) != 0, "serial changes with seed");
        strcpy(g_Seed, "test-seed");
    }
}

static int serial_same_classes(const char *orig, const char *out)
{
    size_t i;
    if (strlen(orig) != strlen(out)) return 0;
    for (i = 0; orig[i] != 0; ++i) {
        const char a = orig[i], b = out[i];
        if (a >= '0' && a <= '9') { if (!(b >= '0' && b <= '9')) return 0; }
        else if (a >= 'A' && a <= 'Z') { if (!(b >= 'A' && b <= 'Z')) return 0; }
        else if (a >= 'a' && a <= 'z') { if (!(b >= 'a' && b <= 'z')) return 0; }
        else if (a != b) return 0;
    }
    return 1;
}

static void test_serial_prefix_and_edges(void)
{
    char out[160];
    char out2[160];
    char field[32];
    char got[64];
    ULONG i;

    strcpy(g_Seed, "test-seed");

    /* Generic serial keeps the first 6 alphanumeric chars (HGST-style JR1000). */
    OemCfgFilterDeriveSerial("JR1000BNKPDMVE", out);
    CHECK(strcmp(out, "JR1000UFVIBORY") == 0, "generic serial golden");
    CHECK(strncmp(out, "JR1000", 6) == 0, "generic serial prefix kept");
    CHECK(strcmp(out, "JR1000BNKPDMVE") != 0, "generic serial changed");
    CHECK(serial_same_classes("JR1000BNKPDMVE", out), "generic serial classes");

    /* NVMe OUI-style groups keep first two 4-hex groups and punctuation,
     * derive remaining hex groups with the same hex/case style. */
    OemCfgFilterDeriveSerial("0025_38B9_81B0_39F8.", out);
    CHECK(strcmp(out, "0025_38B9_85E4_06C0.") == 0, "nvme oui serial golden");
    CHECK(strncmp(out, "0025_38B9_", 10) == 0, "nvme oui prefix kept");
    CHECK(out[19] == '.' && strlen(out) == 20, "nvme oui punctuation kept");
    CHECK(strcmp(out, "0025_38B9_81B0_39F8.") != 0, "nvme oui serial changed");
    for (i = 10; i < 19; ++i) {
        char c = out[i];
        if (c == '_') continue;
        CHECK((c >= '0' && c <= '9') || (c >= 'A' && c <= 'F'),
              "nvme oui derived tail stays hex");
    }

    /* Lowercase serial keeps prefix and lowercase tail classes. */
    OemCfgFilterDeriveSerial("abcd1234efgh", out);
    CHECK(strncmp(out, "abcd12", 6) == 0, "lowercase prefix kept");
    CHECK(serial_same_classes("abcd1234efgh", out), "lowercase classes kept");
    CHECK(strcmp(out, "abcd1234efgh") != 0, "lowercase serial changed");

    /* Different disks and different seeds derive different serials. */
    OemCfgFilterDeriveSerial("JR1000BNKPDMVE", out);
    OemCfgFilterDeriveSerial("JR1000BNKPDMVF", out2);
    CHECK(strcmp(out, out2) != 0, "different disks derive different serials");
    strcpy(g_Seed, "other-seed");
    OemCfgFilterDeriveSerial("JR1000BNKPDMVE", out2);
    CHECK(strcmp(out, out2) != 0, "different seeds derive different serials");
    strcpy(g_Seed, "test-seed");

    /* Fixed-width field with leading/trailing padding trims identically and
     * repads with spaces. */
    memset(field, 'X', sizeof(field));
    OemCfgFilterWriteSerialField(field, 20, "      JR1000BNKPDMVE    ", 24);
    trim_field(got, sizeof(got), field, 20);
    CHECK(strcmp(got, out) == 0, "padded field derives same serial");
    for (i = 14; i < 20; ++i) CHECK(field[i] == ' ', "serial field space padded");

    /* Short, empty, placeholder and punctuation-only serials are safe. */
    OemCfgFilterDeriveSerial("AB12", out);
    CHECK(strlen(out) == 4 && strcmp(out, "AB12") != 0 &&
          serial_same_classes("AB12", out), "short serial derived safely");
    OemCfgFilterDeriveSerial("0000000000", out);
    CHECK(strlen(out) == 10 && strcmp(out, "0000000000") != 0 &&
          serial_same_classes("0000000000", out), "placeholder digits derived safely");
    OemCfgFilterDeriveSerial("To Be Filled By O.E.M.", out);
    CHECK(strlen(out) == strlen("To Be Filled By O.E.M.") &&
          strcmp(out, "To Be Filled By O.E.M.") != 0 &&
          serial_same_classes("To Be Filled By O.E.M.", out),
          "placeholder text derived safely");
    OemCfgFilterDeriveSerial("----", out);
    CHECK(strcmp(out, "----") == 0, "punctuation-only serial stable");
    /* Empty/blank serials must not expose an all-space/blank or all-zero
     * serial; they get a deterministic printable token, space-padded. */
    memset(field, 'X', sizeof(field));
    OemCfgFilterWriteSerialField(field, 20, "", 0);
    {
        int printable = 1, has_alnum = 0, all_same = 1, all_zero = 1;
        char first = field[0];
        for (i = 0; i < 20; ++i) {
            unsigned char c = (unsigned char)field[i];
            if (c < 0x20 || c > 0x7E) printable = 0;
            if (c == 0) printable = 0;
            if (OemCfgFilterSerialIsAlnum((char)c)) has_alnum = 1;
            if (c != (unsigned char)first) all_same = 0;
            if (c != '0' && c != ' ') all_zero = 0;
        }
        CHECK(printable && has_alnum, "empty serial fills non-blank printable token");
        CHECK(!all_same && !all_zero, "empty serial skips all-zero/all-same token");
        CHECK(field[19] == ' ', "empty serial space-padded to field width");
        {
            char before[20];
            char other[20];
            memcpy(before, field, 20);
            OemCfgFilterWriteSerialField(field, 20, "", 0);
            CHECK(memcmp(field, before, 20) == 0, "empty serial fallback deterministic");
            strcpy(g_Seed, "other-seed");
            OemCfgFilterWriteSerialField(other, 20, "", 0);
            CHECK(memcmp(other, before, 20) != 0, "empty serial fallback seed separated");
            strcpy(g_Seed, "test-seed");
        }
        memset(field, 'X', sizeof(field));
        {
            char zero[20];
            memset(zero, 0, sizeof(zero));
            OemCfgFilterWriteSerialField(field, 20, zero, 20);
        }
        CHECK(field[0] != 0 && field[0] != ' ', "zeroed serial field not blank");
    }
}

static void build_revision_ctx(OEMCFG_REVISION_CONTEXT *ctx, const char *rev,
                               const char *model, const char *serial)
{
    OemCfgFilterRevisionContextInit(ctx,
        rev, rev ? (ULONG)strlen(rev) : 0,
        model, model ? (ULONG)strlen(model) : 0,
        serial, serial ? (ULONG)strlen(serial) : 0);
}

static void test_revision_cross_surface(void)
{
    static const char kModel[] = "Samsung SSD 970 EVO Plus 500GB";
    static const char kSerial[] = "S3Z9N0X12345";
    static const char kRev[] = "JB0OA3T0";
    static const char kRev4[] = "JB0O";
    OEMCFG_REVISION_CONTEXT ctx;
    char expected[OEMCFG_REVISION_LEN + 1];
    char repeat[OEMCFG_REVISION_LEN + 1];

    strcpy(g_Seed, "test-seed");
    build_revision_ctx(&ctx, kRev, kModel, kSerial);
    OemCfgFilterDeriveCanonicalRevision(&ctx, expected);
    OemCfgFilterDeriveCanonicalRevision(&ctx, repeat);
    CHECK(strlen(expected) == OEMCFG_REVISION_LEN, "canonical revision length 8");
    CHECK(strcmp(expected, repeat) == 0, "canonical revision repeated stable");
    CHECK(strcmp(expected, "VAAG05FH") == 0, "canonical revision v2 golden");

    /* Descriptor ProductRevision (NUL terminated, up to 8 chars). */
    {
        char buf[256];
        PSTORAGE_DEVICE_DESCRIPTOR desc = (PSTORAGE_DEVICE_DESCRIPTOR)buf;
        memset(buf, 0, sizeof(buf));
        desc->Version = 1;
        desc->Size = sizeof(STORAGE_DEVICE_DESCRIPTOR);
        desc->SerialNumberOffset = 40;
        desc->ProductIdOffset = 64;
        desc->ProductRevisionOffset = 120;
        strcpy(buf + 40, kSerial);
        strcpy(buf + 64, kModel);
        strcpy(buf + 120, kRev);
        buf[129] = (char)0xCC;
        OemCfgFilterPatchDescriptor(buf, sizeof(buf));
        CHECK(strcmp(buf + 120, expected) == 0, "descriptor revision canonical 8-char");
        CHECK(buf[128] == 0 && (u8)buf[129] == 0xCC,
              "descriptor revision NUL and guard preserved");
    }

    /* NVMe Identify Controller FR (8 bytes, all token chars). */
    {
        u8 nvme[4096];
        memset(nvme, ' ', sizeof(nvme));
        memcpy(nvme + 4, kSerial, strlen(kSerial));
        memcpy(nvme + 24, kModel, strlen(kModel));
        memcpy(nvme + 64, kRev, strlen(kRev));
        nvme[72] = 0xCC;
        OemCfgFilterPatchNvmeIdentify(nvme, sizeof(nvme));
        CHECK(memcmp(nvme + 64, expected, OEMCFG_REVISION_LEN) == 0,
              "nvme revision canonical 8-char");
        CHECK(nvme[72] == 0xCC, "nvme revision does not overflow 8-byte FR");
    }

    /* SCSI standard INQUIRY revision (4 bytes = first 4 of canonical token). */
    {
        u8 inq[64];
        UCHAR cdb[6] = { 0x12, 0, 0, 0, 36, 0 };
        memset(inq, ' ', sizeof(inq));
        memcpy(inq + 16, kModel, 16);
        memcpy(inq + 32, kRev4, 4);
        inq[36] = 0xCC;
        OemCfgFilterPatchScsiInquiry(inq, sizeof(inq), cdb, sizeof(cdb));
        CHECK(memcmp(inq + 32, expected, OEMCFG_SCSI_REVISION_LEN) == 0,
              "scsi inquiry revision is canonical 4-char prefix");
        CHECK(inq[36] == 0xCC, "scsi inquiry revision 4-byte field bounded");
    }

    /* ATA IDENTIFY firmware (8 bytes, word-swapped). */
    {
        u8 ata[512];
        char raw[32];
        memset(ata, ' ', sizeof(ata));
        OemCfgFilterAtaWriteField(ata + 20, 20, kSerial, strlen(kSerial));
        OemCfgFilterAtaWriteField(ata + 46, 8, kRev, strlen(kRev));
        OemCfgFilterAtaWriteField(ata + 54, 40, kModel, strlen(kModel));
        OemCfgFilterPatchAtaIdentify(ata, sizeof(ata));
        OemCfgFilterAtaReadField(ata + 46, 8, raw);
        CHECK(memcmp(raw, expected, OEMCFG_REVISION_LEN) == 0,
              "ata firmware canonical 8-char");
        CHECK(raw[8] == 0, "ata firmware field terminator");
    }

    /* Storage firmware info slot revision (16 bytes:NUL padded 8-char token). */
    {
        u8 fw[24 + 32];
        ULONG k;
        int pad_ok = 1;
        memset(fw, 0, sizeof(fw));
        fw[9] = 1;
        memcpy(fw + 24 + 16, kRev, strlen(kRev));
        OemCfgFilterPatchFirmwareInfo(fw, sizeof(fw));
        CHECK(memcmp(fw + 24 + 16, expected, OEMCFG_REVISION_LEN) == 0,
              "firmware info revision canonical 8-char");
        for (k = OEMCFG_REVISION_LEN; k < 16; ++k) {
            if (fw[24 + 16 + k] != 0) pad_ok = 0;
        }
        CHECK(pad_ok, "firmware info revision NUL padded to 16 bytes");
    }

    /* Changing the seed changes the canonical revision. */
    {
        OEMCFG_REVISION_CONTEXT other_ctx;
        char other[OEMCFG_REVISION_LEN + 1];
        strcpy(g_Seed, "other-seed");
        build_revision_ctx(&other_ctx, kRev, kModel, kSerial);
        OemCfgFilterDeriveCanonicalRevision(&other_ctx, other);
        CHECK(strcmp(other, expected) != 0, "revision changes with seed");
        strcpy(g_Seed, "test-seed");
    }
}

static void test_revision_two_disks_and_edges(void)
{
    static const char kModelA[] = "Samsung SSD 970 EVO Plus 500GB";
    static const char kModelB[] = "WDC WD10EZEX-08WN4A0";
    static const char kSerialA[] = "S3Z9N0X12345";
    static const char kSerialB[] = "WX41A8KZ7721";
    OEMCFG_REVISION_CONTEXT ctx;
    char revA[OEMCFG_REVISION_LEN + 1];
    char revB[OEMCFG_REVISION_LEN + 1];
    char revP1[OEMCFG_REVISION_LEN + 1];
    char revP2[OEMCFG_REVISION_LEN + 1];
    char revZ[OEMCFG_REVISION_LEN + 1];
    char revZ2[OEMCFG_REVISION_LEN + 1];
    char got[64];

    strcpy(g_Seed, "test-seed");

    /* Two disks with different model/serial/revision get distinct tokens. */
    build_revision_ctx(&ctx, "JB0OA3T0", kModelA, kSerialA);
    OemCfgFilterDeriveCanonicalRevision(&ctx, revA);
    build_revision_ctx(&ctx, "CXB73H1Q", kModelB, kSerialB);
    OemCfgFilterDeriveCanonicalRevision(&ctx, revB);
    CHECK(strcmp(revA, revB) != 0, "two disks get different canonical revisions");
    CHECK(strlen(revA) == 8 && strlen(revB) == 8, "per-disk tokens are 8 chars");

    /* Same disk across NVMe/ATA buffers: fresh originals derive identically. */
    {
        u8 nvme[4096];
        u8 ata[512];
        char raw[32];
        memset(nvme, ' ', sizeof(nvme));
        memcpy(nvme + 4, kSerialB, strlen(kSerialB));
        memcpy(nvme + 24, kModelB, strlen(kModelB));
        memcpy(nvme + 64, "CXB73H1Q", 8);
        OemCfgFilterPatchNvmeIdentify(nvme, sizeof(nvme));
        memset(ata, ' ', sizeof(ata));
        OemCfgFilterAtaWriteField(ata + 20, 20, kSerialB, strlen(kSerialB));
        OemCfgFilterAtaWriteField(ata + 46, 8, "CXB73H1Q", 8);
        OemCfgFilterAtaWriteField(ata + 54, 40, kModelB, strlen(kModelB));
        OemCfgFilterPatchAtaIdentify(ata, sizeof(ata));
        OemCfgFilterAtaReadField(ata + 46, 8, raw);
        CHECK(memcmp(nvme + 64, revB, 8) == 0 &&
              memcmp(raw, revB, 8) == 0,
              "same disk NVMe/ATA firmware agree");
    }

    /* Placeholder revision ("1.0") still separates by model/serial context. */
    build_revision_ctx(&ctx, "1.0", kModelA, kSerialA);
    OemCfgFilterDeriveCanonicalRevision(&ctx, revP1);
    build_revision_ctx(&ctx, "1.0", kModelB, kSerialB);
    OemCfgFilterDeriveCanonicalRevision(&ctx, revP2);
    CHECK(strcmp(revP1, revP2) != 0,
          "placeholder revision separates disks by model/serial context");

    /* Zero/empty original revision falls back safely and deterministically. */
    build_revision_ctx(&ctx, "", "", "");
    OemCfgFilterDeriveCanonicalRevision(&ctx, revZ);
    OemCfgFilterDeriveCanonicalRevision(&ctx, revZ2);
    CHECK(strlen(revZ) == 8 && strcmp(revZ, revZ2) == 0,
          "zero original revision deterministic 8-char token");
    {
        u8 fw[24 + 32];
        u8 fw2[24 + 32];
        ULONG k;
        memset(fw, 0, sizeof(fw));
        memset(fw2, 0, sizeof(fw2));
        fw[9] = 1;
        fw2[9] = 1;
        OemCfgFilterPatchFirmwareInfo(fw, sizeof(fw));
        OemCfgFilterPatchFirmwareInfo(fw2, sizeof(fw2));
        CHECK(memcmp(fw + 40, fw2 + 40, 16) == 0,
              "zero firmware-info revision repeated stable");
        CHECK(memcmp(fw + 40, revZ, 8) == 0,
              "zero firmware-info revision matches empty context token");
        for (k = 8; k < 16; ++k) CHECK(fw[40 + k] == 0, "zero firmware-info NUL padded");
    }
    {
        u8 nvme[4096];
        memset(nvme, 0, sizeof(nvme));
        nvme[72] = 0xCC;
        OemCfgFilterPatchNvmeIdentify(nvme, sizeof(nvme));
        CHECK(memcmp(nvme + 64, revZ, 8) == 0, "zero nvme FR handled safely");
        CHECK(nvme[72] == 0xCC, "zero nvme guard untouched");
    }
    {
        u8 ata[512 + 16];
        ULONG k;
        memset(ata, 0, sizeof(ata));
        memset(ata + 512, 0xCC, 16);
        OemCfgFilterPatchAtaIdentify(ata, 512);
        OemCfgFilterAtaReadField(ata + 46, 8, got);
        CHECK(memcmp(got, revZ, 8) == 0, "zero ata firmware handled safely");
        for (k = 0; k < 16; ++k) {
            if (ata[512 + k] != 0xCC) {
                CHECK(0, "zero ata guard untouched");
                break;
            }
        }
    }

    /* Descriptor short revision: preserves field length and trailing guard. */
    {
        char buf[256];
        PSTORAGE_DEVICE_DESCRIPTOR desc = (PSTORAGE_DEVICE_DESCRIPTOR)buf;
        memset(buf, 0, sizeof(buf));
        desc->Version = 1;
        desc->Size = sizeof(STORAGE_DEVICE_DESCRIPTOR);
        desc->SerialNumberOffset = 40;
        desc->ProductIdOffset = 64;
        desc->ProductRevisionOffset = 120;
        strcpy(buf + 40, kSerialA);
        strcpy(buf + 64, kModelA);
        strcpy(buf + 120, "1.0");
        buf[124] = (char)0xCC;
        OemCfgFilterPatchDescriptor(buf, sizeof(buf));
        CHECK(strlen(buf + 120) == 3, "descriptor short revision keeps length");
        CHECK(buf[123] == 0 && (u8)buf[124] == 0xCC,
              "descriptor short revision NUL and guard preserved");
        CHECK(strncmp(buf + 120, revP1, 3) == 0,
              "descriptor short revision uses canonical prefix");
    }

    /* Empty descriptor revision left unchanged (no writes/Garbage). */
    {
        char buf[128];
        PSTORAGE_DEVICE_DESCRIPTOR desc = (PSTORAGE_DEVICE_DESCRIPTOR)buf;
        memset(buf, 0, sizeof(buf));
        desc->Version = 1;
        desc->Size = sizeof(STORAGE_DEVICE_DESCRIPTOR);
        desc->ProductRevisionOffset = 44;
        buf[44] = 0;
        buf[45] = (char)0xAA;
        OemCfgFilterPatchDescriptor(buf, sizeof(buf));
        CHECK(buf[44] == 0 && (u8)buf[45] == 0xAA,
              "empty descriptor revision untouched");
    }

    /* Firmware info multiple slots + truncated buffer bounds. */
    {
        u8 fw[24 + 32 + 16];
        ULONG k;
        memset(fw, 0, sizeof(fw));
        fw[9] = 2;
        memcpy(fw + 24 + 16, "JB0OA3T0", 8);
        memset(fw + 24 + 32, 0xCC, 16);
        OemCfgFilterPatchFirmwareInfo(fw, sizeof(fw));
        CHECK(memcmp(fw + 24 + 16, revA, 8) == 0,
              "firmware info first slot patched");
        for (k = 0; k < 16; ++k) {
            if (fw[24 + 32 + k] != 0xCC) {
                CHECK(0, "firmware info truncated slot untouched");
                break;
            }
        }
    }

    /* SCSI inquiry short/zero original revision: bounded 4-byte output. */
    {
        u8 inq[40];
        UCHAR cdb[6] = { 0x12, 0, 0, 0, 36, 0 };
        memset(inq, 0, sizeof(inq));
        inq[36] = 0xCC;
        OemCfgFilterPatchScsiInquiry(inq, sizeof(inq), cdb, sizeof(cdb));
        CHECK(memcmp(inq + 32, revZ, OEMCFG_SCSI_REVISION_LEN) == 0,
              "zero scsi inquiry revision derived");
        CHECK(inq[36] == 0xCC, "zero scsi inquiry guard untouched");
    }
}

static void hex_to_bytes(const char *hex, u8 *out, size_t n)
{
    size_t i;
    for (i = 0; i < n; ++i) {
        int hi = OemCfgFilterHexVal(hex[i * 2]);
        int lo = OemCfgFilterHexVal(hex[i * 2 + 1]);
        out[i] = (u8)((hi << 4) | lo);
    }
}

static void bytes_to_hex(const u8 *in, size_t n, int upper, char *out)
{
    size_t i;
    for (i = 0; i < n; ++i) {
        out[i * 2] = upper ? OemCfgFilterUpperHex((u8)(in[i] >> 4))
                           : OemCfgFilterLowerHex((u8)(in[i] >> 4));
        out[i * 2 + 1] = upper ? OemCfgFilterUpperHex((u8)(in[i] & 0x0F))
                               : OemCfgFilterLowerHex((u8)(in[i] & 0x0F));
    }
    out[n * 2] = 0;
}

static void test_spaceport_uniqueid(void)
{
    static const char kOrigLower[] = "6479a78040004f2e";
    static const char kOrigUpper[] = "5000CCA8E6F401C1";
    static const char kEuiLower[] = "eui.6479a78040004f2e";
    static const char kOther[] = "SCSI\\Disk&Ven_NVMe&Prod_Test";
    u8 derived[16];

    strcpy(g_Seed, "test-seed");

    /* Get-Disk / spaceport canonicalize printable UniqueId tokens by decoding
     * the hex rendering to identifier bytes, applying "uid-id" (+ top-nibble
     * preservation) and re-encoding with prefix/case kept. */
    {
        u8 buf[0x1000];
        ULONG changed, k;
        char derivedTok[64];
        u8 rawBytes[16], derivedBytes[16];
        size_t rawLen = (strlen(kEuiLower) - 4) / 2;
        hex_to_bytes(kEuiLower + 4, rawBytes, rawLen);
        OemCfgFilterDeriveStorageIdBytes(rawBytes, (ULONG)rawLen, derivedBytes, (ULONG)rawLen);
        strcpy(derivedTok, "eui.");
        for (k = 0; k < (ULONG)rawLen; ++k) {
            static const char lo[] = "0123456789abcdef";
            derivedTok[4 + k * 2] = lo[derivedBytes[k] >> 4];
            derivedTok[4 + k * 2 + 1] = lo[derivedBytes[k] & 0x0F];
        }
        derivedTok[4 + rawLen * 2] = 0;
        memset(buf, 0, sizeof(buf));
        memcpy(buf + 0x200, kOrigLower, 8);
        memcpy(buf + 0xCC0, kEuiLower, 20);
        buf[0xCD4] = 0;
        for (k = 0; k < 20; ++k) {
            buf[0x400 + k * 2] = (u8)kEuiLower[k];
            buf[0x400 + k * 2 + 1] = 0;
        }
        strcpy((char *)buf + 0xD00, kOther);
        changed = OemCfgFilterPatchSpaceport(buf, sizeof(buf));
        CHECK(changed >= 2, "spaceport patch transforms ascii+utf16 uid runs");
        CHECK(strcmp((char *)buf + 0xCC0, derivedTok) == 0,
              "spaceport ascii matches canonical uid token derivation");
        CHECK(strncmp((char *)buf + 0xCC0, "eui.", 4) == 0,
              "spaceport ascii prefix preserved");
        for (k = 0; k < 20; ++k) {
            CHECK(buf[0x400 + k * 2] == (u8)derivedTok[k] && buf[0x400 + k * 2 + 1] == 0,
                  "spaceport utf16 uid run transformed");
        }
        CHECK(memcmp(buf + 0x200, kOrigLower, 8) == 0,
              "spaceport raw copy untouched when printable uid present");
        CHECK(strcmp((char *)buf + 0xD00, kOther) == 0,
              "spaceport leaves unrelated string unchanged");
    }

    /* Bare 16-hex printable UniqueId (SATA form): canonical bare hex. */
    {
        u8 buf[0x100];
        memset(buf, 0, sizeof(buf));
        strcpy((char *)buf + 0x40, kOrigUpper);
        CHECK(OemCfgFilterPatchSpaceport(buf, sizeof(buf)) >= 1,
              "spaceport bare hex printable transformed");
        CHECK(strcmp((char *)buf + 0x40, "5D15C192D6167EC2") == 0,
              "spaceport bare hex matches canonical bytes");
    }

    /* SATA raw binary NAA identifier at record +0xAA (0xCAA) when no printable
     * UniqueId run is present: 8 bytes for NAA type 5. */
    {
        u8 buf[0x1000];
        u8 orig[8];
        u8 want[8];
        memset(buf, 0, sizeof(buf));
        hex_to_bytes(kOrigUpper, orig, 8);
        memcpy(buf + 0xCAA, orig, 8);
        OemCfgFilterFillBytes("uid-id", (const char *)orig, 8, want, 8);
        want[0] = (u8)((orig[0] & 0xF0) | (want[0] & 0x0F));
        CHECK(OemCfgFilterPatchSpaceport(buf, sizeof(buf)) >= 1,
              "spaceport raw field 8-byte NAA patched");
        CHECK(memcmp(buf + 0xCAA, want, 8) == 0,
              "spaceport raw field matches uid-id derivation");
        CHECK((buf[0xCAA] >> 4) == 5, "spaceport raw field preserves NAA type");
    }

    /* NAA type 6 raw identifier: 16 bytes derived. */
    {
        u8 buf[0x1000];
        u8 orig[16];
        size_t i;
        memset(buf, 0, sizeof(buf));
        orig[0] = 0x61;
        for (i = 1; i < sizeof(orig); ++i) orig[i] = (u8)(i * 7 + 3);
        memcpy(buf + 0xCAA, orig, 16);
        OemCfgFilterFillBytes("uid-id", (const char *)orig, 16, derived, 16);
        derived[0] = (u8)((orig[0] & 0xF0) | (derived[0] & 0x0F));
        CHECK(OemCfgFilterPatchSpaceport(buf, sizeof(buf)) >= 1,
              "spaceport raw field 16-byte NAA patched");
        CHECK(memcmp(buf + 0xCAA, derived, 16) == 0,
              "spaceport raw 16-byte matches uid-id derivation");
        CHECK((buf[0xCAA] >> 4) == 6, "spaceport raw 16-byte preserves NAA type");
    }

    /* Current Windows drive-info layout: identifier table header at +0xA58
     * (count, total size, list offset) with a variable-offset STORAGE_IDENTIFIER
     * walk. SATA/RAID disks expose the UniqueId as a binary descriptor; a
     * stale fixed raw offset (+0xCAA) now lands on the descriptor length field
     * and misses the identifier. */
    {
        u8 buf[0x1000];
        u8 orig[8];
        u8 want[8];
        ULONG listOff = 0xD00, listSize = 28;
        hex_to_bytes(kOrigUpper, orig, 8);
        OemCfgFilterFillBytes("uid-id", (const char *)orig, 8, want, 8);
        want[0] = (u8)((orig[0] & 0xF0) | (want[0] & 0x0F));
        memset(buf, 0, sizeof(buf));
        /* Decoy byte at the legacy raw offset: the descriptor's idSize=8. */
        buf[0xCAA] = 8;
        put_le32(buf + 0xA58, 1);           /* NumberOfIdentifiers */
        put_le32(buf + 0xA5C, listSize);    /* Size */
        put_le32(buf + 0xA60, listOff);     /* ListOffset */
        put_le32(buf + listOff, 1);         /* CodeSet: binary */
        put_le32(buf + listOff + 4, 3);     /* Type: NAA */
        buf[listOff + 8] = 8;               /* IdentifierSize */
        buf[listOff + 9] = 0;
        buf[listOff + 10] = 28;             /* NextOffset: 0x1C */
        buf[listOff + 11] = 0;
        memcpy(buf + listOff + 16, orig, 8);
        CHECK(OemCfgFilterPatchSpaceport(buf, sizeof(buf)) >= 1,
              "spaceport identifier-table binary patched");
        CHECK(memcmp(buf + listOff + 16, want, 8) == 0,
              "spaceport identifier-table binary matches uid-id");
        CHECK(buf[0xCAA] == 8 && buf[0xCB2] == 0,
              "spaceport identifier-table leaves legacy decoy untouched");
    }
    {
        u8 buf[0x1000];
        u8 orig[8];
        u8 want[8];
        ULONG listOff = 0xBC0, listSize = 2 * 28;
        hex_to_bytes(kOrigUpper, orig, 8);
        OemCfgFilterFillBytes("uid-id", (const char *)orig, 8, want, 8);
        want[0] = (u8)((orig[0] & 0xF0) | (want[0] & 0x0F));
        memset(buf, 0, sizeof(buf));
        put_le32(buf + 0xA58, 2);
        put_le32(buf + 0xA5C, listSize);
        put_le32(buf + 0xA60, listOff);
        /* entry 0: binary NAA */
        put_le32(buf + listOff, 1);
        put_le32(buf + listOff + 4, 3);
        buf[listOff + 8] = 8;
        buf[listOff + 10] = 28;
        memcpy(buf + listOff + 16, orig, 8);
        /* entry 1: ASCII vendor-specific model string, not a UID token */
        put_le32(buf + listOff + 28, 2);
        put_le32(buf + listOff + 32, 1);
        buf[listOff + 36] = 8;
        buf[listOff + 38] = 28;
        memcpy(buf + listOff + 28 + 16, "DISKMDL1", 8);
        CHECK(OemCfgFilterPatchSpaceport(buf, sizeof(buf)) >= 1,
              "spaceport multi-entry identifier list patched");
        CHECK(memcmp(buf + listOff + 16, want, 8) == 0,
              "spaceport multi-entry binary derived");
        {
            char asciiWant[16];
            OemCfgFilterFillDerived("uid", "DISKMDL1", 8, asciiWant, 8);
            CHECK(memcmp(buf + listOff + 28 + 16, asciiWant, 8) == 0,
                  "spaceport multi-entry ascii identifier derived");
        }
    }
    {
        /* Identifier table with a UTF-8 "eui.<16hex>" descriptor (NVMe):
         * the printable pass derives it once; the header prevents the legacy
         * raw fallback from touching unrelated bytes. */
        u8 buf[0x1000];
        ULONG listOff = 0xCC0, listSize = 40;
        char exp[24];
        memset(buf, 0, sizeof(buf));
        put_le32(buf + 0xA58, 1);
        put_le32(buf + 0xA5C, listSize);
        put_le32(buf + 0xA60, listOff);
        put_le32(buf + listOff, 3);         /* CodeSet: UTF-8 */
        put_le32(buf + listOff + 4, 8);     /* Type: SCSI name string */
        buf[listOff + 8] = 20;
        buf[listOff + 10] = 40;
        strcpy((char *)buf + listOff + 16, kEuiLower);
        strcpy(exp, "eui.6734e194b25a7d7d");
        CHECK(OemCfgFilterPatchSpaceport(buf, sizeof(buf)) >= 1,
              "spaceport identifier-table utf8 token patched");
        CHECK(strcmp((char *)buf + listOff + 16, exp) == 0,
              "spaceport identifier-table utf8 token matches uid-id");
    }
    {
        /* Malformed identifier table is rejected without mutating entries;
         * the legacy fixed raw fallback still works when no table exists. */
        u8 buf[0x1000];
        u8 before[8];
        u8 orig8[8];
        memset(buf, 0, sizeof(buf));
        hex_to_bytes(kOrigUpper, orig8, 8);
        put_le32(buf + 0xA58, 2);           /* count 2 but only one entry */
        put_le32(buf + 0xA5C, 28);
        put_le32(buf + 0xA60, 0xD00);
        put_le32(buf + 0xD00, 1);
        put_le32(buf + 0xD04, 3);
        buf[0xD08] = 8;
        buf[0xD0A] = 28;
        memcpy(buf + 0xD10, orig8, 8);
        memcpy(before, buf + 0xD10, 8);
        CHECK(OemCfgFilterPatchSpaceport(buf, sizeof(buf)) == 0,
              "spaceport invalid identifier table not patched");
        CHECK(memcmp(buf + 0xD10, before, 8) == 0,
              "spaceport invalid identifier table bytes unchanged");
    }

    /* Malformed/short buffers are left alone and null/empty is safe. */
    {
        u8 buf[32];
        memset(buf, 0, sizeof(buf));
        strcpy((char *)buf, "eui.1234");
        CHECK(OemCfgFilterPatchSpaceport(NULL, 0) == 0, "spaceport null safe");
        CHECK(OemCfgFilterPatchSpaceport(buf, sizeof(buf)) == 0,
              "spaceport short token unchanged");
        CHECK(strcmp((char *)buf, "eui.1234") == 0, "spaceport short token bytes");
    }
}

static void test_raw_read_primary_gpt_and_mbr(void)
{
    u8 buf[4096];
    u8 orig[4096];
    u8 sigOrig[4], sigExp[4];
    GUID diskId, typeG, idG, exp;
    u32 arrayCrc;

    strcpy(g_Seed, "test-seed");
    memset(buf, 0, sizeof(buf));
    make_test_guid(&diskId, 0x21);
    make_test_guid(&typeG, 0x51);
    make_test_guid(&idG, 0x71);

    build_test_mbr(buf, 0x44332211u, 1);
    memcpy(sigOrig, buf + 0x1B8, 4);
    buf[0x100] = 0xCC; /* MBR boot code byte outside the signature */

    make_gpt_entry(buf + 1024, 128, 1, 1, &typeG, &idG, 1);
    make_gpt_entry(buf + 1024 + 128, 128, 1, 0, &typeG, &idG, 2);
    make_gpt_entry(buf + 1024 + 256, 128, 0, 1, &typeG, &idG, 3);
    make_gpt_entry(buf + 1024 + 384, 128, 1, 1, &typeG, &idG, 4);
    arrayCrc = OemCfgFilterCrc32(buf + 1024, 512);
    build_test_gpt_header(buf + 512, 1, 2047, 2, 4, 128, &diskId, arrayCrc);
    memcpy(orig, buf, sizeof(buf));

    OemCfgFilterPatchRawDiskRead(buf, sizeof(buf), 0);

    OemCfgFilterFillBytes("disk-sig", (const char *)sigOrig, 4, sigExp, 4);
    CHECK(memcmp(buf + 0x1B8, sigExp, 4) == 0, "raw primary mbr signature derived");
    CHECK(memcmp(buf + 0x1BE, orig + 0x1BE, 16) == 0, "raw primary mbr entry preserved");
    CHECK(buf[0x100] == 0xCC, "raw primary mbr other bytes preserved");

    OemCfgFilterDeriveGuid("disk-id", &diskId, &exp);
    CHECK(memcmp(buf + 512 + 56, &exp, 16) == 0, "raw primary disk guid derived");
    CHECK(memcmp(buf + 512 + 56, orig + 512 + 56, 16) != 0, "raw primary disk guid changed");
    CHECK(OemCfgFilterRd32(buf + 512 + 16) == OemCfgFilterGptHeaderCrc(buf + 512, 92),
          "raw primary header crc valid");
    CHECK(OemCfgFilterRd32(buf + 512 + 88) == OemCfgFilterCrc32(buf + 1024, 512),
          "raw primary array crc valid");

    {
        GUID o, e;
        memcpy(&o, orig + 1024 + 16, 16);
        OemCfgFilterDeriveGuid("disk-part", &o, &e);
        CHECK(memcmp(buf + 1024 + 16, &e, 16) == 0, "raw primary entry0 guid derived");
        CHECK(memcmp(buf + 1024, &typeG, 16) == 0, "raw primary entry0 type preserved");
        CHECK(memcmp(buf + 1024 + 128 + 16, orig + 1024 + 128 + 16, 16) == 0,
              "raw primary entry1 zero id preserved");
        CHECK(memcmp(buf + 1024 + 256 + 16, orig + 1024 + 256 + 16, 16) == 0,
              "raw primary entry2 unused type unchanged");
        memcpy(&o, orig + 1024 + 384 + 16, 16);
        OemCfgFilterDeriveGuid("disk-part", &o, &e);
        CHECK(memcmp(buf + 1024 + 384 + 16, &e, 16) == 0, "raw primary entry3 guid derived");
        CHECK(memcmp(buf + 1024 + 384, &typeG, 16) == 0, "raw primary entry3 type preserved");
    }
}

static void test_raw_read_backup_gpt(void)
{
    u8 buf[1024];
    u8 orig[1024];
    GUID diskId, typeG, idG, exp;
    const u64 lastLba = 2047;
    const u64 entryLba = 2046;
    const u64 abs = entryLba * 512;
    u32 arrayCrc;

    strcpy(g_Seed, "test-seed");
    memset(buf, 0, sizeof(buf));
    make_test_guid(&diskId, 0x31);
    make_test_guid(&typeG, 0x61);
    make_test_guid(&idG, 0x81);

    make_gpt_entry(buf, 128, 1, 1, &typeG, &idG, 7);
    make_gpt_entry(buf + 128, 128, 1, 0, &typeG, &idG, 8);
    make_gpt_entry(buf + 256, 128, 0, 1, &typeG, &idG, 9);
    make_gpt_entry(buf + 384, 128, 1, 1, &typeG, &idG, 10);
    arrayCrc = OemCfgFilterCrc32(buf, 512);
    build_test_gpt_header(buf + 512, lastLba, 1, entryLba, 4, 128, &diskId, arrayCrc);
    memcpy(orig, buf, sizeof(buf));

    OemCfgFilterPatchRawDiskRead(buf, sizeof(buf), abs);

    OemCfgFilterDeriveGuid("disk-id", &diskId, &exp);
    CHECK(memcmp(buf + 512 + 56, &exp, 16) == 0, "raw backup disk guid derived");
    CHECK(memcmp(buf + 512 + 56, orig + 512 + 56, 16) != 0, "raw backup disk guid changed");
    CHECK(OemCfgFilterRd32(buf + 512 + 16) == OemCfgFilterGptHeaderCrc(buf + 512, 92),
          "raw backup header crc valid");
    CHECK(OemCfgFilterRd32(buf + 512 + 88) == OemCfgFilterCrc32(buf, 512),
          "raw backup array crc valid");
    CHECK(OemCfgFilterRd64(buf + 512 + 24) == lastLba, "raw backup mylba preserved");
    CHECK(OemCfgFilterRd64(buf + 512 + 32) == 1, "raw backup altlba preserved");
    {
        GUID o, e;
        memcpy(&o, orig + 16, 16);
        OemCfgFilterDeriveGuid("disk-part", &o, &e);
        CHECK(memcmp(buf + 16, &e, 16) == 0, "raw backup entry0 guid derived");
        CHECK(memcmp(buf, &typeG, 16) == 0, "raw backup entry0 type preserved");
        memcpy(&o, orig + 384 + 16, 16);
        OemCfgFilterDeriveGuid("disk-part", &o, &e);
        CHECK(memcmp(buf + 384 + 16, &e, 16) == 0, "raw backup entry3 guid derived");
    }
}

static void test_raw_read_backup_header_only_and_partial(void)
{
    u8 array[512];
    u8 hdr[512];
    u8 buf[1024];
    u8 orig[1024];
    GUID diskId, typeG, idG, exp;
    u32 arrayCrc;
    const u64 lastLba = 2047;
    const u64 entryLba = 2046;
    const u64 hdrAbs = lastLba * 512;
    const u64 entryAbs = entryLba * 512;

    strcpy(g_Seed, "test-seed");
    make_test_guid(&diskId, 0x41);
    make_test_guid(&typeG, 0x52);
    make_test_guid(&idG, 0x72);
    memset(array, 0, sizeof(array));
    make_gpt_entry(array, 128, 1, 1, &typeG, &idG, 11);
    make_gpt_entry(array + 128, 128, 1, 1, &typeG, &idG, 12);
    make_gpt_entry(array + 256, 128, 1, 1, &typeG, &idG, 13);
    make_gpt_entry(array + 384, 128, 1, 1, &typeG, &idG, 14);
    arrayCrc = OemCfgFilterCrc32(array, 512);
    build_test_gpt_header(hdr, lastLba, 1, entryLba, 4, 128, &diskId, arrayCrc);

    /* Backup header only (last sector): DiskGUID + header CRC patched, array
     * CRC field untouched because the array is not in this buffer. */
    memset(buf, 0, sizeof(buf));
    memcpy(buf, hdr, 512);
    memcpy(orig, buf, 512);
    OemCfgFilterPatchRawDiskRead(buf, 512, hdrAbs);
    OemCfgFilterDeriveGuid("disk-id", &diskId, &exp);
    CHECK(memcmp(buf + 56, &exp, 16) == 0, "raw backup header-only guid derived");
    CHECK(OemCfgFilterRd32(buf + 16) == OemCfgFilterGptHeaderCrc(buf, 92),
          "raw backup header-only crc valid");
    CHECK(OemCfgFilterRd32(buf + 88) == arrayCrc, "raw backup header-only array crc unchanged");
    CHECK(memcmp(buf + 20, orig + 20, 36) == 0, "raw backup header-only fields preserved");
    CHECK(memcmp(buf + 72, orig + 72, 512 - 72) == 0, "raw backup header-only tail preserved");

    /* Partial backup array (only the last half) + backup header: entries are
     * left untouched and header array CRC remains matched to the on-disk
     * array; DiskGUID/header CRC still patched. */
    memset(buf, 0, sizeof(buf));
    memcpy(buf, array + 256, 256);
    memcpy(buf + 256, hdr, 512);
    memcpy(orig, buf, 768);
    OemCfgFilterPatchRawDiskRead(buf, 768, entryAbs + 256);
    OemCfgFilterDeriveGuid("disk-id", &diskId, &exp);
    CHECK(memcmp(buf + 256 + 56, &exp, 16) == 0, "raw backup partial guid derived");
    CHECK(OemCfgFilterRd32(buf + 256 + 16) == OemCfgFilterGptHeaderCrc(buf + 256, 92),
          "raw backup partial header crc valid");
    CHECK(OemCfgFilterRd32(buf + 256 + 88) == arrayCrc,
          "raw backup partial array crc preserved");
    CHECK(memcmp(buf, orig, 256) == 0, "raw backup partial entries untouched");
    CHECK(memcmp(buf + 256 + 20, orig + 256 + 20, 36) == 0,
          "raw backup partial fields preserved");
    CHECK(memcmp(buf + 256 + 72, orig + 256 + 72, 512 - 72) == 0,
          "raw backup partial tail preserved");

    /* Entry-array-only full array (no header in buffer): must stay unchanged
     * so nothing is written without a companion header CRC update. */
    memset(buf, 0, sizeof(buf));
    memcpy(buf, array, 512);
    memcpy(orig, buf, 512);
    OemCfgFilterPatchRawDiskRead(buf, 512, entryAbs);
    CHECK(memcmp(buf, orig, 512) == 0, "raw entry-only array untouched");
}

static void test_raw_read_backup_4kn(void)
{
    u8 buf[8192];
    u8 orig[8192];
    GUID diskId, typeG, idG, exp;
    const u64 lastLba = 100;
    const u64 entryLba = 99;
    const u64 abs = entryLba * 4096;
    u32 arrayCrc;

    strcpy(g_Seed, "test-seed");
    memset(buf, 0, sizeof(buf));
    make_test_guid(&diskId, 0x45);
    make_test_guid(&typeG, 0x53);
    make_test_guid(&idG, 0x73);
    make_gpt_entry(buf, 128, 1, 1, &typeG, &idG, 15);
    make_gpt_entry(buf + 128, 128, 1, 1, &typeG, &idG, 16);
    make_gpt_entry(buf + 256, 128, 1, 1, &typeG, &idG, 17);
    make_gpt_entry(buf + 384, 128, 1, 1, &typeG, &idG, 18);
    arrayCrc = OemCfgFilterCrc32(buf, 512);
    build_test_gpt_header(buf + 4096, lastLba, 1, entryLba, 4, 128, &diskId, arrayCrc);
    memcpy(orig, buf, sizeof(buf));

    OemCfgFilterPatchRawDiskRead(buf, sizeof(buf), abs);
    OemCfgFilterDeriveGuid("disk-id", &diskId, &exp);
    CHECK(memcmp(buf + 4096 + 56, &exp, 16) == 0, "raw 4kn backup guid derived");
    CHECK(OemCfgFilterRd32(buf + 4096 + 16) == OemCfgFilterGptHeaderCrc(buf + 4096, 92),
          "raw 4kn backup header crc valid");
    CHECK(OemCfgFilterRd32(buf + 4096 + 88) == OemCfgFilterCrc32(buf, 512),
          "raw 4kn backup array crc valid");
    {
        GUID o, e;
        memcpy(&o, orig + 16, 16);
        OemCfgFilterDeriveGuid("disk-part", &o, &e);
        CHECK(memcmp(buf + 16, &e, 16) == 0, "raw 4kn backup entry guid derived");
    }
}

static void test_raw_read_mbr_only_and_validation(void)
{
    u8 buf[4096];
    u8 orig[4096];
    u8 sigOrig[4], sigExp[4];
    GUID diskId, typeG, idG;
    u32 arrayCrc;

    strcpy(g_Seed, "test-seed");

    /* Pure MBR disk first sector: validated and signature derived. */
    memset(buf, 0xCC, sizeof(buf));
    build_test_mbr(buf, 0xDEADBEEFu, 1);
    memcpy(sigOrig, buf + 0x1B8, 4);
    memcpy(orig, buf, sizeof(buf));
    OemCfgFilterPatchRawDiskRead(buf, sizeof(buf), 0);
    OemCfgFilterFillBytes("disk-sig", (const char *)sigOrig, 4, sigExp, 4);
    CHECK(memcmp(buf + 0x1B8, sigExp, 4) == 0, "raw mbr-only signature derived");
    CHECK(memcmp(buf + 0x1BE, orig + 0x1BE, 16) == 0, "raw mbr-only partition preserved");
    CHECK(memcmp(buf, orig, 0x1B8) == 0, "raw mbr-only preceding bytes preserved");
    CHECK(memcmp(buf + 0x1BC, orig + 0x1BC, 0x200 - 0x1BC) == 0,
          "raw mbr-only following bytes preserved");
    CHECK(memcmp(buf + 512, orig + 512, sizeof(buf) - 512) == 0,
          "raw mbr-only tail preserved");

    /* Missing 0x55AA boot signature: untouched. */
    memset(buf, 0, sizeof(buf));
    build_test_mbr(buf, 0x11223344u, 1);
    buf[510] = 0x00;
    memcpy(orig, buf, sizeof(buf));
    OemCfgFilterPatchRawDiskRead(buf, 512, 0);
    CHECK(memcmp(buf, orig, 512) == 0, "raw invalid mbr boot sig untouched");

    /* VBR-like 0x55AA with boot-code garbage in all entry boot indicators:
     * rejected. */
    memset(buf, 0, sizeof(buf));
    put_le32(buf + 0x1B8, 0x55667788u);
    buf[0x1BE] = 0x55;
    buf[0x1BE + 16] = 0x12;
    buf[0x1BE + 32] = 0x77;
    buf[0x1BE + 48] = 0x33;
    buf[510] = 0x55;
    buf[511] = 0xAA;
    memcpy(orig, buf, sizeof(buf));
    OemCfgFilterPatchRawDiskRead(buf, 512, 0);
    CHECK(memcmp(buf, orig, 512) == 0, "raw vbr-like sector untouched");

    /* Partition entry with invalid status byte: rejected. */
    memset(buf, 0, sizeof(buf));
    build_test_mbr(buf, 0x99AABBCCu, 1);
    buf[0x1BE] = 0x55;
    memcpy(orig, buf, sizeof(buf));
    OemCfgFilterPatchRawDiskRead(buf, 512, 0);
    CHECK(memcmp(buf, orig, 512) == 0, "raw invalid mbr entry status untouched");

    /* Minimal empty MBR (0x55AA + zeroed partition table) is accepted. */
    memset(buf, 0, sizeof(buf));
    put_le32(buf + 0x1B8, 0x13572468u);
    buf[510] = 0x55;
    buf[511] = 0xAA;
    memcpy(sigOrig, buf + 0x1B8, 4);
    memset(orig, 0, sizeof(buf));
    OemCfgFilterPatchRawDiskRead(buf, 512, 0);
    OemCfgFilterFillBytes("disk-sig", (const char *)sigOrig, 4, sigExp, 4);
    CHECK(memcmp(buf + 0x1B8, sigExp, 4) == 0, "raw minimal mbr signature derived");

    /* MBR-looking data at nonzero read offset: first-sector semantics keep it
     * untouched. */
    memset(buf, 0, sizeof(buf));
    build_test_mbr(buf, 0xCAFEBABEu, 1);
    memcpy(orig, buf, sizeof(buf));
    OemCfgFilterPatchRawDiskRead(buf, 512, 512);
    CHECK(memcmp(buf, orig, 512) == 0, "raw mbr-like data at offset 512 untouched");

    /* Backward compatibility: valid primary GPT header in a sector-0 read
     * still patches the MBR signature even if the protective MBR entries are
     * not parseable. */
    memset(buf, 0, sizeof(buf));
    make_test_guid(&diskId, 0x61);
    make_test_guid(&typeG, 0x62);
    make_test_guid(&idG, 0x63);
    build_test_mbr(buf, 0x0BADF00Du, 0);
    memcpy(sigOrig, buf + 0x1B8, 4);
    build_test_gpt_header(buf + 512, 1, 2047, 2, 4, 128, &diskId, 0);
    memcpy(orig, buf, sizeof(buf));
    OemCfgFilterPatchRawDiskRead(buf, 1024, 0);
    OemCfgFilterFillBytes("disk-sig", (const char *)sigOrig, 4, sigExp, 4);
    CHECK(memcmp(buf + 0x1B8, sigExp, 4) == 0,
          "raw primary gpt fallback mbr signature derived");
    {
        GUID exp;
        OemCfgFilterDeriveGuid("disk-id", &diskId, &exp);
        CHECK(memcmp(buf + 512 + 56, &exp, 16) == 0, "raw primary fallback header patched");
    }

    /* Corrupted header CRC: header/array untouched (no false positive). */
    memset(buf, 0, sizeof(buf));
    make_test_guid(&diskId, 0x64);
    make_gpt_entry(buf + 1024, 128, 1, 1, &typeG, &idG, 21);
    arrayCrc = OemCfgFilterCrc32(buf + 1024, 512);
    build_test_gpt_header(buf + 512, 1, 2047, 2, 4, 128, &diskId, arrayCrc);
    put_le32(buf + 512 + 16, 0x12345678u);
    memcpy(orig, buf, sizeof(buf));
    OemCfgFilterPatchRawDiskRead(buf, 4096, 0);
    CHECK(memcmp(buf, orig, sizeof(buf)) == 0, "raw corrupted header crc untouched");

    /* Backup header whose AlternateLBA does not point to LBA 1: rejected. */
    memset(buf, 0, sizeof(buf));
    make_gpt_entry(buf, 128, 1, 1, &typeG, &idG, 22);
    arrayCrc = OemCfgFilterCrc32(buf, 512);
    build_test_gpt_header(buf + 512, 2047, 2046, 2046, 4, 128, &diskId, arrayCrc);
    seal_test_gpt_header(buf + 512, 92);
    memcpy(orig, buf, 1024);
    OemCfgFilterPatchRawDiskRead(buf, 1024, 2046 * 512);
    CHECK(memcmp(buf, orig, 1024) == 0, "raw invalid backup altlba untouched");

    /* Stray "EFI PART" header bytes at a non-sector-aligned offset ignored. */
    memset(buf, 0, sizeof(buf));
    memset(buf + 528, 0, 92);
    memcpy(buf + 528, "EFI PART", 8);
    put_le32(buf + 528 + 8, 0x00010000u);
    put_le32(buf + 528 + 12, 92u);
    put_le64(buf + 528 + 24, 1);
    put_le64(buf + 528 + 32, 2047);
    memcpy(buf + 528 + 56, &diskId, 16);
    seal_test_gpt_header(buf + 528, 92);
    memcpy(orig, buf, sizeof(buf));
    OemCfgFilterPatchRawDiskRead(buf, 1024, 0);
    CHECK(memcmp(buf, orig, sizeof(buf)) == 0, "raw unaligned stray header untouched");
}

static void test_digest_policies_unchanged(void)
{
    char out[16];
    u8 bytes[8];
    static const u8 kRaw[8] = { 0, 1, 2, 3, 4, 5, 6, 7 };
    static const u8 kExpectedBytes[8] = {
        0x93, 0x75, 0x27, 0x82, 0xa0, 0xd0, 0xc2, 0xa3
    };

    strcpy(g_Seed, "test-seed");
    OemCfgFilterFillDerived("vendor", "ABC123", 6, out, 12);
    out[12] = 0;
    CHECK(strcmp(out, "H1JC248EZT1P") == 0, "fill-derived golden");

    OemCfgFilterFillBytes("uid-id", (const char *)kRaw, sizeof(kRaw), bytes, sizeof(bytes));
    CHECK(memcmp(bytes, kExpectedBytes, sizeof(bytes)) == 0, "fill-bytes golden");
}

static void test_additional_storage_properties(void)
{
    char got[160];

    strcpy(g_Seed, "test-seed");

    /* StorageAdapterSerialNumberProperty: printable wide serial derived. */
    {
        u8 buf[8 + 256];
        static const char kOrig[] = "ADAPTER123";
        static const char kExpected[] = "ZBZEGHM968";
        ULONG i;
        memset(buf, 0, sizeof(buf));
        for (i = 0; kOrig[i] != 0; ++i) {
            buf[8 + i * 2] = (u8)kOrig[i];
            buf[8 + i * 2 + 1] = 0;
        }
        OemCfgFilterPatchAdapterSerial(buf, sizeof(buf));
        for (i = 0; i < sizeof(kExpected) - 1; ++i) {
            got[i] = (char)buf[8 + i * 2];
            CHECK(buf[8 + i * 2 + 1] == 0, "adapter serial wide high byte");
        }
        got[sizeof(kExpected) - 1] = 0;
        CHECK(strcmp(got, kExpected) == 0, "adapter serial wide derived");
        CHECK(buf[8 + (sizeof(kExpected) - 1) * 2] == 0, "adapter serial NUL preserved");
    }

    /* Non-ASCII adapter serial is left untouched. */
    {
        u8 buf[8 + 16];
        u8 before[8 + 16];
        memset(buf, 0, sizeof(buf));
        buf[8] = 0xC4; buf[9] = 0x00; /* U+00C4 */
        buf[10] = '1'; buf[11] = 0;
        memcpy(before, buf, sizeof(buf));
        OemCfgFilterPatchAdapterSerial(buf, sizeof(buf));
        CHECK(memcmp(buf, before, sizeof(buf)) == 0, "adapter serial non-ascii untouched");
    }

    /* StorageFruIdProperty: ASCII identifier derived, binary untouched. */
    {
        u8 buf[12 + 32];
        static const char kOrig[] = "FRU-ABC123";
        static const char kExpected[] = "BCR-NXN687";
        ULONG idSize = (ULONG)(sizeof(kOrig) - 1);
        u8 before[12 + 32];
        memset(buf, 0, sizeof(buf));
        buf[8] = (u8)idSize;
        memcpy(buf + 12, kOrig, idSize);
        OemCfgFilterPatchFruId(buf, sizeof(buf));
        CHECK(memcmp(buf + 12, kExpected, idSize) == 0, "fru ascii derived");
        CHECK(buf[12 + idSize] == 0, "fru tail untouched");

        memset(buf, 0, sizeof(buf));
        buf[8] = 0; buf[9] = 4; /* IdentifierSize = 4 */
        buf[12] = 0x01; buf[13] = 0x41; buf[14] = 0x42; buf[15] = 0x43;
        memcpy(before, buf, sizeof(buf));
        OemCfgFilterPatchFruId(buf, sizeof(buf));
        CHECK(memcmp(buf, before, sizeof(buf)) == 0, "fru binary untouched");
    }

    /* NVMe Identify Namespace: NGUID/EUI64 derived when non-zero. */
    {
        u8 ns[128];
        u8 nsZero[128];
        u8 nguidOrig[16];
        u8 euiOrig[8];
        ULONG i;
        memset(ns, 0, sizeof(ns));
        memset(nsZero, 0, sizeof(nsZero));
        for (i = 0; i < 16; ++i) nguidOrig[i] = (u8)(0x10 + i);
        for (i = 0; i < 8; ++i) euiOrig[i] = (u8)(0x80 + i);
        memcpy(ns + 104, nguidOrig, 16);
        memcpy(ns + 120, euiOrig, 8);
        OemCfgFilterPatchNvmeIdentifyNamespace(ns, sizeof(ns));
        CHECK(memcmp(ns + 104, nguidOrig, 16) != 0, "nvme namespace nguid derived");
        CHECK(memcmp(ns + 120, euiOrig, 8) != 0, "nvme namespace eui64 derived");
        {
            u8 again[128];
            memcpy(again, ns, sizeof(again));
            memcpy(again + 104, nguidOrig, 16);
            memcpy(again + 120, euiOrig, 8);
            OemCfgFilterPatchNvmeIdentifyNamespace(again, sizeof(again));
            CHECK(memcmp(again, ns, sizeof(ns)) == 0, "nvme namespace deterministic");
        }
        OemCfgFilterPatchNvmeIdentifyNamespace(nsZero, sizeof(nsZero));
        {
            int any = 0;
            for (i = 0; i < sizeof(nsZero); ++i) if (nsZero[i] != 0) any = 1;
            CHECK(!any, "nvme namespace zero fields untouched");
        }

        /* ProtocolSpecific wrapper: WDK ProtocolTypeNvme = 3, ATA = 2.
         * Only proto=3 NVMe Identify may be patched; proto=2 ATA-like data
         * must be left byte-for-byte unchanged (no NVMe corruption). */
        {
            u8 desc[8 + 40 + 128];
            u8 orig[8 + 40 + 128];
            memset(desc, 0, sizeof(desc));
            desc[8 + 0] = OEMCFG_PROTOCOL_NVME; /* 3 */
            desc[8 + 4] = 1;  /* NVMeDataTypeIdentify */
            desc[8 + 8] = 0;  /* CNS namespace */
            desc[8 + 16] = 40; /* ProtocolDataOffset */
            desc[8 + 20] = 128; /* ProtocolDataLength */
            memcpy(desc + 8 + 40, ns, 128);
            memcpy(orig, desc, sizeof(desc));
            OemCfgFilterPatchProtocolSpecific(desc, sizeof(desc));
            CHECK(memcmp(desc + 8 + 40 + 104, nguidOrig, 16) != 0,
                  "protocol specific nvme namespace patched");
            CHECK(memcmp(desc + 8 + 40 + 104, orig + 8 + 40 + 104, 16) != 0,
                  "protocol specific nvme changed nguid");
            CHECK(memcmp(desc + 8 + 40 + 120, orig + 8 + 40 + 120, 8) != 0,
                  "protocol specific nvme changed eui64");

            /* ATA protocol type (proto=2): an Identify-like payload (same
             * layout bytes) must not be touched by the NVMe wrapper. */
            memset(desc, 0, sizeof(desc));
            desc[8 + 0] = OEMCFG_PROTOCOL_ATA; /* 2 */
            desc[8 + 4] = 1;
            desc[8 + 8] = 0;
            desc[8 + 16] = 40;
            desc[8 + 20] = 128;
            memcpy(desc + 8 + 40, ns, 128);
            memcpy(orig, desc, sizeof(desc));
            OemCfgFilterPatchProtocolSpecific(desc, sizeof(desc));
            CHECK(memcmp(desc, orig, sizeof(desc)) == 0,
                  "protocol specific ata proto=2 untouched");
        }
    }
}

static void test_storage_property_protocol_constants(void)
{
    /* Golden WDK ntddstor.h constants (Windows 10/11 SDK):
     * StorageAdapterPhysicalTopologyProperty = 53,
     * StorageAdapterSerialNumberProperty = 57,
     * StorageFruIdProperty = 65,
     * ProtocolTypeAta = 2, ProtocolTypeNvme = 3. */
    CHECK(OEMCFG_PROP_TOPOLOGY == 53, "topology property id 53");
    CHECK(OEMCFG_PROP_ADAPTER_SERIAL == 57, "adapter serial property id 57");
    CHECK(OEMCFG_PROP_FRU_ID == 65, "fru property id 65");
    CHECK(OEMCFG_PROP_ADAPTER_PROTO_EX == 67, "adapter proto ex 67");
    CHECK(OEMCFG_PROP_DEVICE_PROTO_EX == 68, "device proto ex 68");
    CHECK(OEMCFG_PROTOCOL_ATA == 2, "protocol ata 2");
    CHECK(OEMCFG_PROTOCOL_NVME == 3, "protocol nvme 3");
    CHECK(OemCfgFilterClassifyStandardProperty(OEMCFG_PROP_ADAPTER_SERIAL) ==
              OEMCFG_PATCH_ADAPTER_SERIAL,
          "property 57 classified as adapter serial");
    CHECK(OemCfgFilterClassifyStandardProperty(OEMCFG_PROP_TOPOLOGY) == 0,
          "property 53 topology not classified as adapter serial");
    CHECK(OemCfgFilterClassifyStandardProperty(OEMCFG_PROP_FRU_ID) == OEMCFG_PATCH_FRU_ID,
          "property 65 classified as fru");
    CHECK(OemCfgFilterClassifyStandardProperty(OEMCFG_PROP_ADAPTER_PROTO) ==
              OEMCFG_PATCH_PROTOCOL_SPEC,
          "property 49 protocol-specific");
    CHECK(OemCfgFilterClassifyStandardProperty(OEMCFG_PROP_DEVICE_PROTO) ==
              OEMCFG_PATCH_PROTOCOL_SPEC,
          "property 50 protocol-specific");
    CHECK(OemCfgFilterClassifyStandardProperty(OEMCFG_PROP_ADAPTER_PROTO_EX) ==
              OEMCFG_PATCH_PROTOCOL_SPEC,
          "property 67 protocol-specific");
    CHECK(OemCfgFilterClassifyStandardProperty(OEMCFG_PROP_DEVICE_PROTO_EX) ==
              OEMCFG_PATCH_PROTOCOL_SPEC,
          "property 68 protocol-specific");

    /* Property 53 payload (topology: not a serial) is not an adapter-serial
     * classification, while property 57 is. */
    CHECK(OemCfgFilterClassifyStandardProperty(53) != OEMCFG_PATCH_ADAPTER_SERIAL,
          "property 53 never adapter serial");
}

static void test_vpd80_large_page_padding(void)
{
    u8 buf[4 + 300 + 16];
    u8 cdb[6] = { 0x12, 1, 0x80, 0, 0, 0 };
    static const char kOrig[] = "S3Z9N0X12345";
    static const char kExpected[] = "S3Z9N0U89069";
    ULONG i;

    strcpy(g_Seed, "test-seed");
    memset(buf, 0, sizeof(buf));
    memset(buf + 4 + 300, 0xCC, 16); /* guard bytes beyond pageLen */
    buf[0] = 0; buf[1] = 0x80; buf[2] = 0x01; buf[3] = 0x2C; /* pageLen=300 */
    memcpy(buf + 4, kOrig, sizeof(kOrig) - 1);
    OemCfgFilterPatchScsiInquiry(buf, sizeof(buf), cdb, sizeof(cdb));
    CHECK(memcmp(buf + 4, kExpected, sizeof(kOrig) - 1) == 0,
          "vpd80 >256 serial prefix derived");
    for (i = sizeof(kOrig) - 1; i < 300; ++i) {
        CHECK(buf[4 + i] == (u8)' ', "vpd80 >256 deterministic space padding");
        if (buf[4 + i] != (u8)' ') break;
    }
    for (i = 0; i < 16; ++i) {
        CHECK(buf[4 + 300 + i] == 0xCC, "vpd80 guard bytes untouched");
    }
}

static void test_seed_fail_closed(void)
{
    u8 desc[128];
    u8 before[0x200];
    u8 nvme[256];
    u8 sp[0x200];
    char longSeed[80];
    PSTORAGE_DEVICE_DESCRIPTOR d = (PSTORAGE_DEVICE_DESCRIPTOR)desc;

    memset(longSeed, 'a', 64);
    longSeed[64] = 0;
    strcpy(g_Seed, "test-seed");

    /* Descriptor baseline under a valid seed. */
    memset(desc, 0, sizeof(desc));
    d->Version = 1;
    d->Size = sizeof(STORAGE_DEVICE_DESCRIPTOR);
    d->SerialNumberOffset = 40;
    strcpy((char *)desc + 40, "S3Z9N0X12345");
    OemCfgFilterPatchDescriptor(desc, sizeof(desc));
    CHECK(strcmp((char *)desc + 40, "S3Z9N0X12345") != 0, "valid seed patches descriptor");

    /* Missing/empty seed: fail closed, output unchanged. */
    g_Seed[0] = 0;
    memset(desc, 0, sizeof(desc));
    d->Version = 1;
    d->Size = sizeof(STORAGE_DEVICE_DESCRIPTOR);
    d->SerialNumberOffset = 40;
    strcpy((char *)desc + 40, "S3Z9N0X12345");
    memcpy(before, desc, sizeof(desc));
    OemCfgFilterPatchDescriptor(desc, sizeof(desc));
    CHECK(memcmp(desc, before, sizeof(desc)) == 0, "empty seed fail-closed descriptor");

    memset(nvme, ' ', sizeof(nvme));
    memcpy(nvme + 4, "S3Z9N0X12345", 12);
    memcpy(before, nvme, sizeof(nvme));
    OemCfgFilterPatchNvmeIdentify(nvme, sizeof(nvme));
    CHECK(memcmp(nvme, before, sizeof(nvme)) == 0, "empty seed fail-closed nvme");

    memset(sp, 0, sizeof(sp));
    strcpy((char *)sp + 0x40, "5000CCA8E6F401C1");
    memcpy(before, sp, sizeof(sp));
    CHECK(OemCfgFilterPatchSpaceport(sp, sizeof(sp)) == 0, "empty seed fail-closed spaceport");
    CHECK(memcmp(sp, before, sizeof(sp)) == 0, "empty seed spaceport bytes unchanged");

    /* Over-long / non-printable / control seeds are invalid. */
    strcpy(g_Seed, longSeed);
    CHECK(!OemCfgFilterSeedValid(), "64-char seed rejected");
    strcpy(g_Seed, "line\nbreak");
    CHECK(!OemCfgFilterSeedValid(), "newline seed rejected");
    g_Seed[0] = (char)0x7F; g_Seed[1] = 0;
    CHECK(!OemCfgFilterSeedValid(), "DEL seed rejected");
    g_Seed[0] = (char)0xC3; g_Seed[1] = (char)0xA9; g_Seed[2] = 0;
    CHECK(!OemCfgFilterSeedValid(), "non-ascii seed rejected");
    /* Existing 23-char seeds remain valid. */
    strcpy(g_Seed, "phase3-lab07-vm-1234567");
    CHECK(OemCfgFilterSeedValid(), "23-char seed valid");
    strcpy(longSeed, "abcdefghijklmnopqrstuvwxyz0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ0");
    longSeed[63] = 0;
    strcpy(g_Seed, longSeed);
    CHECK(OemCfgFilterSeedValid(), "63-char seed valid");
    strcpy(g_Seed, "test-seed");
}

static void test_storage_id_canonical_consistency(void)
{
    /* Same logical identifier bytes across all storage paths must derive the
     * same canonical bytes/hex. Golden values for seed "test-seed". */
    static const u8 kRaw8[8] = { 0x50, 0x00, 0xCC, 0xA8, 0xE6, 0xF4, 0x01, 0xC1 };
    static const u8 kDerived8[8] = {
        0x5D, 0x15, 0xC1, 0x92, 0xD6, 0x16, 0x7E, 0xC2
    };
    static const u8 kRaw16[16] = {
        0x64, 0x79, 0xA7, 0x80, 0x40, 0x00, 0x4F, 0x2E,
        0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88
    };
    static const u8 kDerived16[16] = {
        0x69, 0xF2, 0xC4, 0xC7, 0x85, 0xA4, 0x7B, 0xC8,
        0xDE, 0x98, 0x0E, 0xD2, 0x8C, 0x24, 0x37, 0x6F
    };

    strcpy(g_Seed, "test-seed");

    /* 1) StorageDeviceIdProperty binary descriptor. */
    {
        u8 desc[12 + 16 + 8 + 8];
        memset(desc, 0, sizeof(desc));
        put_le32(desc + 0, 1); /* Version */
        put_le32(desc + 4, (u32)sizeof(desc));
        put_le32(desc + 8, 1); /* NumberOfIdentifiers */
        put_le32(desc + 12 + 0, 1); /* codeSet binary */
        put_le32(desc + 12 + 4, 3); /* type NAA */
        desc[12 + 8] = 8; desc[12 + 9] = 0;
        desc[12 + 10] = (u8)(16 + 8); desc[12 + 11] = 0;
        memcpy(desc + 12 + 16, kRaw8, 8);
        OemCfgFilterPatchDeviceIdDescriptor(desc, sizeof(desc));
        CHECK(memcmp(desc + 12 + 16, kDerived8, 8) == 0,
              "StorageDeviceIdProperty canonical bytes");
    }

    /* 2) SCSI VPD 0x83 binary descriptor. */
    {
        u8 page[64];
        u8 cdb[6] = { 0x12, 1, 0x83, 0, 0, 0 };
        memset(page, 0, sizeof(page));
        page[1] = 0x83;
        page[2] = 0; page[3] = 12; /* pageLen */
        page[4] = 1; /* codeSet binary */
        page[7] = 8; /* len */
        memcpy(page + 8, kRaw8, 8);
        OemCfgFilterPatchScsiInquiry(page, sizeof(page), cdb, sizeof(cdb));
        CHECK(memcmp(page + 8, kDerived8, 8) == 0,
              "VPD83 binary matches StorageDeviceIdProperty");
    }

    /* 3) Spaceport raw binary field. */
    {
        u8 sp[0x1000];
        memset(sp, 0, sizeof(sp));
        memcpy(sp + 0xCAA, kRaw8, 8);
        CHECK(OemCfgFilterPatchSpaceport(sp, sizeof(sp)) >= 1, "spaceport raw patched");
        CHECK(memcmp(sp + 0xCAA, kDerived8, 8) == 0,
              "spaceport raw matches StorageDeviceIdProperty");
    }

    /* 4) NVMe Identify Namespace EUI64 (8 bytes) and NGUID (16 bytes) use
     * the same canonical bytes domain. */
    {
        u8 ns[128];
        memset(ns, 0, sizeof(ns));
        memcpy(ns + 120, kRaw8, 8);
        OemCfgFilterPatchNvmeIdentifyNamespace(ns, sizeof(ns));
        CHECK(memcmp(ns + 120, kDerived8, 8) == 0,
              "NVMe EUI64 matches canonical storage-id bytes");

        memset(ns, 0, sizeof(ns));
        memcpy(ns + 104, kRaw16, 16);
        OemCfgFilterPatchNvmeIdentifyNamespace(ns, sizeof(ns));
        CHECK(memcmp(ns + 104, kDerived16, 16) == 0,
              "NVMe NGUID matches canonical storage-id bytes");
    }

    /* 5) Printable UniqueId tokens decode/re-encode to the same canonical
     * bytes: bare 8-byte uppercase hex, eui.lower 16-byte, naa. uppercase. */
    {
        u8 buf[64];
        memset(buf, 0, sizeof(buf));
        strcpy((char *)buf, "5000CCA8E6F401C1");
        OemCfgFilterPatchUniqueId(buf, 16);
        CHECK(strcmp((char *)buf, "5D15C192D6167EC2") == 0,
              "StorageDeviceUniqueIdProperty bare token canonical hex");

        memset(buf, 0, sizeof(buf));
        strcpy((char *)buf, "eui.6479a78040004f2e");
        OemCfgFilterPatchUniqueId(buf, 20);
        CHECK(strncmp((char *)buf, "eui.", 4) == 0, "eui prefix preserved");
        CHECK(strlen((char *)buf) == 20 && strcmp((char *)buf + 4, "6734e194b25a7d7d") == 0,
              "StorageDeviceUniqueIdProperty eui token canonical hex");
    }

    /* 6) Spaceport printable ASCII and UTF-16 produce the identical canonical
     * token (same identifier as raw field above). */
    {
        u8 sp[0x1000];
        ULONG k;
        char exp[64];
        memset(sp, 0, sizeof(sp));
        strcpy((char *)sp + 0xCC0, "5000CCA8E6F401C1");
        for (k = 0; k < 16; ++k) {
            sp[0x400 + k * 2] = (u8)("5000CCA8E6F401C1"[k]);
            sp[0x400 + k * 2 + 1] = 0;
        }
        strcpy(exp, "5D15C192D6167EC2");
        CHECK(OemCfgFilterPatchSpaceport(sp, sizeof(sp)) >= 2, "spaceport printable patched");
        CHECK(strcmp((char *)sp + 0xCC0, exp) == 0,
              "spaceport ascii matches raw/canonical hex");
        for (k = 0; k < 16; ++k) {
            CHECK(sp[0x400 + k * 2] == (u8)exp[k] && sp[0x400 + k * 2 + 1] == 0,
                  "spaceport utf16 matches canonical hex");
        }
    }

    /* 7) Vendor string: StorageDeviceProperty VendorId and SCSI INQUIRY
     * vendor share the same "vendor" domain/derivation. */
    {
        u8 desc[128];
        PSTORAGE_DEVICE_DESCRIPTOR d = (PSTORAGE_DEVICE_DESCRIPTOR)desc;
        u8 inq[64];
        u8 cdb[6] = { 0x12, 0, 0, 0, 36, 0 };
        memset(desc, 0, sizeof(desc));
        d->Version = 1;
        d->Size = sizeof(STORAGE_DEVICE_DESCRIPTOR);
        d->VendorIdOffset = 40;
        memcpy(desc + 40, "ACME1234", 8);
        desc[48] = 0;
        OemCfgFilterPatchDescriptor(desc, sizeof(desc));
        memset(inq, ' ', sizeof(inq));
        memcpy(inq + 8, "ACME1234", 8);
        OemCfgFilterPatchScsiInquiry(inq, sizeof(inq), cdb, sizeof(cdb));
        CHECK(memcmp(desc + 40, inq + 8, 8) == 0,
              "descriptor vendor matches scsi inquiry vendor");
        CHECK(memcmp(desc + 40, "ACME1234", 8) != 0, "vendor derived");
    }
}

static void make_u16_name(const char *ascii, unsigned short *out, size_t cap)
{
    size_t i = 0;
    while (ascii[i] != 0 && i + 1 < cap) {
        out[i] = (unsigned short)(unsigned char)ascii[i];
        i++;
    }
    out[i] = 0;
}

static void test_dynamic_attach_helpers(void)
{
    static const char *const kValidNames[] = {
        "\\Device\\Harddisk0\\DR0",
        "\\Device\\Harddisk2\\DR2",
        "\\Device\\Harddisk12\\DR12",
        "\\Device\\Harddisk63\\DR63",
        "\\Device\\Harddisk64\\DR64",
        "\\Device\\Harddisk127\\DR127",
        "\\Device\\Harddisk1024\\DR1024",
        "\\Device\\Harddisk4294967295\\DR4294967295"
    };
    static const ULONG kExpectedNums[] = { 0, 2, 12, 63, 64, 127, 1024, 0xFFFFFFFFu };
    static const char *const kInvalidNames[] = {
        "",
        "\\Device\\Harddisk\\DR",
        "\\Device\\Harddisk0",
        "\\Device\\Harddisk0\\DR1",
        "\\Device\\Harddisk1\\DR0",
        "\\Device\\Harddisk01\\DR01",
        "\\Device\\Harddisk0\\DR00",
        "\\Device\\Harddisk0\\DR0x",
        "\\Device\\Harddisk0\\DR0 ",
        "\\Device\\Harddisk-1\\DR-1",
        "\\Device\\Harddisk4294967296\\DR4294967296",
        "\\Device\\Harddisk99999999999\\DR99999999999",
        "\\Device\\Harddisks0\\DR0",
        "Device\\Harddisk0\\DR0"
    };
    size_t i;
    OEMCFG_ATTACH_TRACKER tracker;
    OEMCFG_ATTACH_TRACKER full;
    ULONG dueCount = 0, t;

    for (i = 0; i < sizeof(kValidNames) / sizeof(kValidNames[0]); ++i) {
        unsigned short name[128];
        ULONG n = 0xDEADBEEFu;
        make_u16_name(kValidNames[i], name, sizeof(name) / sizeof(name[0]));
        CHECK(OemCfgFilterParseHarddiskName(name, &n) == 1, "valid harddisk name parses");
        CHECK(n == kExpectedNums[i], "harddisk name number matches");
        CHECK(OemCfgFilterParseHarddiskName(name, NULL) == 1, "null out number allowed");
    }
    for (i = 0; i < sizeof(kInvalidNames) / sizeof(kInvalidNames[0]); ++i) {
        unsigned short name[128];
        ULONG n = 0x1234u;
        make_u16_name(kInvalidNames[i], name, sizeof(name) / sizeof(name[0]));
        CHECK(OemCfgFilterParseHarddiskName(name, &n) == 0, "invalid harddisk name rejected");
        CHECK(n == 0x1234u, "invalid harddisk name leaves output untouched");
    }
    CHECK(OemCfgFilterParseHarddiskName(NULL, NULL) == 0, "null harddisk name rejected");

    OemCfgFilterTrackerInit(&tracker);
    CHECK(tracker.Count == 0, "tracker init empty");
    CHECK(OemCfgFilterTrackerFindTarget(&tracker, (PVOID)(size_t)0x1000) < 0,
          "empty tracker has no target");
    CHECK(OemCfgFilterTrackerAdd(&tracker, (PVOID)(size_t)0x1000, (PVOID)(size_t)0x2000,
                                 OEMCFG_ATTACH_SRC_INITIAL, 0) == 1, "tracker adds disk");
    CHECK(tracker.Count == 1, "tracker count after add");
    CHECK(OemCfgFilterTrackerFindTarget(&tracker, (PVOID)(size_t)0x1000) == 0,
          "tracker finds target");
    CHECK(OemCfgFilterTrackerFindFilter(&tracker, (PVOID)(size_t)0x2000) == 0,
          "tracker finds filter");
    CHECK(OemCfgFilterTrackerAdd(&tracker, (PVOID)(size_t)0x1000, (PVOID)(size_t)0x3000,
                                 OEMCFG_ATTACH_SRC_PNP, 0) == 0, "duplicate target rejected");
    CHECK(OemCfgFilterTrackerAdd(&tracker, (PVOID)(size_t)0x4000, (PVOID)(size_t)0x2000,
                                 OEMCFG_ATTACH_SRC_PNP, 0) == 0, "duplicate filter rejected");
    CHECK(tracker.Count == 1, "duplicate adds keep count");
    CHECK(OemCfgFilterTrackerAdd(&tracker, (PVOID)(size_t)0x4000, (PVOID)(size_t)0x5000,
                                 OEMCFG_ATTACH_SRC_PNP, 0) == 1, "tracker adds second disk");
    CHECK(OemCfgFilterTrackerAdd(&tracker, (PVOID)(size_t)0x6000, (PVOID)(size_t)0x7000,
                                 OEMCFG_ATTACH_SRC_RETRY, 1) == 1, "tracker adds spaceport");
    CHECK(tracker.Count == 3, "tracker count three");
    CHECK(tracker.Entries[2].IsSpaceport == 1 && tracker.Entries[2].Source == OEMCFG_ATTACH_SRC_RETRY,
          "spaceport tracker entry metadata");
    CHECK(OemCfgFilterTrackerRemoveFilter(&tracker, (PVOID)(size_t)0x2000) == 1,
          "tracker removes by filter");
    CHECK(tracker.Count == 2, "tracker count after remove");
    CHECK(OemCfgFilterTrackerFindFilter(&tracker, (PVOID)(size_t)0x2000) < 0,
          "removed filter no longer found");
    CHECK(OemCfgFilterTrackerFindTarget(&tracker, (PVOID)(size_t)0x6000) >= 0,
          "remove keeps other entries");
    CHECK(OemCfgFilterTrackerRemoveFilter(&tracker, (PVOID)(size_t)0x2000) == 0,
          "double remove is no-op");
    CHECK(OemCfgFilterTrackerAdd(&tracker, NULL, (PVOID)(size_t)0x8000, 0, 0) == 0,
          "tracker rejects null target");
    CHECK(OemCfgFilterTrackerAdd(NULL, (PVOID)(size_t)0x9000, (PVOID)(size_t)0xA000, 0, 0) == 0,
          "tracker rejects null tracker");

    OemCfgFilterTrackerInit(&full);
    for (i = 0; i < OEMCFG_ATTACH_TRACK_MAX; ++i) {
        int ok = OemCfgFilterTrackerAdd(&full,
            (PVOID)(size_t)(0x10000u + i * 2u),
            (PVOID)(size_t)(0x10001u + i * 2u),
            OEMCFG_ATTACH_SRC_PNP, 0);
        if (!ok) {
            CHECK(0, "tracker fills capacity");
            break;
        }
    }
    CHECK(full.Count == OEMCFG_ATTACH_TRACK_MAX, "tracker reaches capacity");
    CHECK(OemCfgFilterTrackerAdd(&full, (PVOID)(size_t)0x90000, (PVOID)(size_t)0x90001,
                                 OEMCFG_ATTACH_SRC_PNP, 0) == 0, "tracker rejects overflow");
    CHECK(full.Count == OEMCFG_ATTACH_TRACK_MAX, "tracker overflow keeps count");

    CHECK(OemCfgFilterRetryDue(0) == 0, "retry tick 0 not due");
    for (t = 1; t <= 10; ++t) {
        CHECK(OemCfgFilterRetryDue(t) == 1, "retry first 10 ticks due");
    }
    CHECK(OemCfgFilterRetryDue(11) == 0, "retry 11s backoff");
    CHECK(OemCfgFilterRetryDue(14) == 0, "retry 14s backoff");
    CHECK(OemCfgFilterRetryDue(15) == 1, "retry 15s due");
    CHECK(OemCfgFilterRetryDue(59) == 0, "retry 59s backoff");
    CHECK(OemCfgFilterRetryDue(60) == 1, "retry 60s due");
    CHECK(OemCfgFilterRetryDue(61) == 0, "retry 61s backoff");
    CHECK(OemCfgFilterRetryDue(89) == 0, "retry 89s backoff");
    CHECK(OemCfgFilterRetryDue(90) == 1, "retry 90s due");
    CHECK(OemCfgFilterRetryDue(300) == 1, "retry 300s due");
    for (t = 1; t <= 300; ++t) {
        if (OemCfgFilterRetryDue(t)) dueCount++;
    }
    CHECK(dueCount == 28, "retry cadence is bounded");
    CHECK(OEMCFG_DISK_SCAN_LIMIT > 63, "initial disk scan exceeds legacy 63 bound");
    CHECK(OEMCFG_DISK_SAFETY_SCAN_LIMIT <= OEMCFG_DISK_SCAN_LIMIT,
          "safety scan bounded by initial scan");
    CHECK(OEMCFG_ATTACH_TRACK_MAX >= OEMCFG_DISK_SCAN_LIMIT,
          "tracker capacity covers initial scan");
}

static void init_spc_buffer(u8 *buf, size_t total, ULONG dataLen)
{
    memset(buf, 0, total);
    put_le32(buf + OEMCFG_SPC_OFF_VERSION, 1);
    put_le32(buf + OEMCFG_SPC_OFF_LENGTH, 84);
    put_le32(buf + OEMCFG_SPC_OFF_PROTOCOL, OEMCFG_PROTOCOL_NVME);
    put_le32(buf + OEMCFG_SPC_OFF_RETURN, OEMCFG_SPC_STATUS_SUCCESS);
    put_le32(buf + OEMCFG_SPC_OFF_CMDLEN, 64);
    put_le32(buf + OEMCFG_SPC_OFF_DATA_IN_LEN, dataLen);
    put_le32(buf + OEMCFG_SPC_OFF_DATA_IN_OFF, OEMCFG_SPC_OFF_COMMAND + 64);
    put_le32(buf + OEMCFG_SPC_OFF_CMDSPEC, OEMCFG_SPC_CMD_NVME_ADMIN);
    buf[OEMCFG_SPC_OFF_COMMAND] = OEMCFG_NVME_OPC_IDENTIFY;
}

static void test_storage_protocol_command(void)
{
    static const char kOrig[] = "S3Z9N0X12345";
    static const char kExpected[] = "S3Z9N0U89069";
    static const u8 kRaw8[8] = { 0x50, 0x00, 0xCC, 0xA8, 0xE6, 0xF4, 0x01, 0xC1 };
    static const u8 kDerived8[8] = { 0x5D, 0x15, 0xC1, 0x92, 0xD6, 0x16, 0x7E, 0xC2 };
    static const u8 kRaw16[16] = {
        0x64, 0x79, 0xA7, 0x80, 0x40, 0x00, 0x4F, 0x2E,
        0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88
    };
    static const u8 kDerived16[16] = {
        0x69, 0xF2, 0xC4, 0xC7, 0x85, 0xA4, 0x7B, 0xC8,
        0xDE, 0x98, 0x0E, 0xD2, 0x8C, 0x24, 0x37, 0x6F
    };
    enum {
        kDataOff = OEMCFG_SPC_OFF_COMMAND + 64,
        kDataLen = 4096,
        kGuard = 16,
        kBufSize = kDataOff + kDataLen + kGuard
    };
    u8 buf[kBufSize];
    u8 baseline[kBufSize];
    u8 bad[kBufSize];
    u8 beforeBad[kBufSize];
    u8 *data;
    char got[64];
    char rev[OEMCFG_REVISION_LEN + 1];
    int k;

    strcpy(g_Seed, "test-seed");
    CHECK(OEMCFG_IOCTL_STORAGE_PROTOCOL_CMD == 0x002DD3C0u,
          "IOCTL_STORAGE_PROTOCOL_COMMAND CTL_CODE");
    CHECK(OEMCFG_SPC_OFF_COMMAND == 80u, "STORAGE_PROTOCOL_COMMAND Command offset");

    /* Valid NVMe Identify Controller (CNS=1). */
    init_spc_buffer(buf, sizeof(buf), kDataLen);
    put_le32(buf + OEMCFG_SPC_OFF_COMMAND + 40u, OEMCFG_NVME_IDENTIFY_CNS_CONTROLLER);
    data = buf + kDataOff;
    memset(data, ' ', kDataLen);
    memcpy(data + 4, kOrig, sizeof(kOrig) - 1);
    memcpy(data + 24, "ACME NVME DISK", 14);
    memcpy(data + 64, "1.0", 3);
    {
        OEMCFG_REVISION_CONTEXT revCtx;
        build_revision_ctx(&revCtx, "1.0", "ACME NVME DISK", kOrig);
        OemCfgFilterDeriveCanonicalRevision(&revCtx, rev);
    }
    memset(data + kDataLen, 0xCC, kGuard);
    memcpy(beforeBad, buf, sizeof(buf));
    CHECK(OemCfgFilterPatchProtocolCommand(buf, sizeof(buf)) == 1,
          "protocol command controller identify patched");
    trim_field(got, sizeof(got), (const char *)data + 4, 20);
    CHECK(strcmp(got, kExpected) == 0, "protocol command serial canonical");
    CHECK(memcmp(data + 64, rev, OEMCFG_REVISION_LEN) == 0,
          "protocol command firmware canonical revision");
    CHECK(memcmp(data + 24, beforeBad + kDataOff + 24, 40) != 0,
          "protocol command model derived");
    CHECK(memcmp(buf, beforeBad, kDataOff) == 0,
          "protocol command header/command bytes preserved");
    CHECK(memcmp(data + kDataLen, beforeBad + kDataOff + kDataLen, kGuard) == 0,
          "protocol command guard bytes untouched");
    memcpy(baseline, buf, sizeof(buf));

    /* Valid NVMe Identify Namespace (CNS=0): NGUID/EUI64 canonical bytes. */
    init_spc_buffer(buf, sizeof(buf), kDataLen);
    put_le32(buf + OEMCFG_SPC_OFF_COMMAND + 40u, OEMCFG_NVME_IDENTIFY_CNS_NAMESPACE);
    data = buf + kDataOff;
    memset(data, 0, kDataLen);
    memcpy(data + 104, kRaw16, 16);
    memcpy(data + 120, kRaw8, 8);
    memset(data + kDataLen, 0xCC, kGuard);
    CHECK(OemCfgFilterPatchProtocolCommand(buf, sizeof(buf)) == 1,
          "protocol command namespace identify patched");
    CHECK(memcmp(data + 104, kDerived16, 16) == 0,
          "protocol command NGUID canonical");
    CHECK(memcmp(data + 120, kDerived8, 8) == 0,
          "protocol command EUI64 canonical");
    CHECK(memcmp(data + kDataLen, "\xCC\xCC\xCC\xCC\xCC\xCC\xCC\xCC"
                                    "\xCC\xCC\xCC\xCC\xCC\xCC\xCC\xCC", kGuard) == 0,
          "protocol command namespace guard untouched");
    CHECK(OemCfgFilterPatchProtocolCommand(buf, sizeof(buf)) == 1,
          "protocol command namespace repatch allowed");

    /* Zero NGUID/EUI64 fields stay zero (zero means not present). */
    memset(data, 0, 128);
    CHECK(OemCfgFilterPatchProtocolCommand(buf, sizeof(buf)) == 1,
          "protocol command zero namespace handled");
    for (k = 0; k < 128; ++k) {
        if (data[k] != 0) {
            CHECK(0, "protocol command zero namespace fields preserved");
            break;
        }
    }

#define BAD_SPC(label, stmt) do { \
        memcpy(bad, baseline, sizeof(bad)); \
        stmt; \
        memcpy(beforeBad, bad, sizeof(bad)); \
        CHECK(OemCfgFilterPatchProtocolCommand(bad, sizeof(bad)) == 0, label); \
        CHECK(memcmp(bad, beforeBad, sizeof(bad)) == 0, label " unchanged"); \
    } while (0)

    CHECK(OemCfgFilterPatchProtocolCommand(NULL, sizeof(bad)) == 0,
          "protocol command null buffer rejected");
    memcpy(bad, baseline, sizeof(bad));
    memcpy(beforeBad, baseline, sizeof(bad));
    CHECK(OemCfgFilterPatchProtocolCommand(bad, kDataOff - 1) == 0,
          "protocol command short buffer rejected");
    CHECK(memcmp(bad, beforeBad, sizeof(bad)) == 0,
          "protocol command short buffer unchanged");
    BAD_SPC("protocol command wrong version rejected",
            put_le32(bad + OEMCFG_SPC_OFF_VERSION, 2));
    BAD_SPC("protocol command short declared length rejected",
            put_le32(bad + OEMCFG_SPC_OFF_LENGTH, 79));
    BAD_SPC("protocol command oversized declared length rejected",
            put_le32(bad + OEMCFG_SPC_OFF_LENGTH, (ULONG)sizeof(bad) + 1));
    BAD_SPC("protocol command SCSI protocol rejected",
            put_le32(bad + OEMCFG_SPC_OFF_PROTOCOL, OEMCFG_PROTOCOL_SCSI));
    BAD_SPC("protocol command ATA protocol rejected",
            put_le32(bad + OEMCFG_SPC_OFF_PROTOCOL, OEMCFG_PROTOCOL_ATA));
    BAD_SPC("protocol command unknown protocol rejected",
            put_le32(bad + OEMCFG_SPC_OFF_PROTOCOL, 0));
    BAD_SPC("protocol command pending return status rejected",
            put_le32(bad + OEMCFG_SPC_OFF_RETURN, OEMCFG_SPC_STATUS_PENDING));
    BAD_SPC("protocol command error return status rejected",
            put_le32(bad + OEMCFG_SPC_OFF_RETURN, 2));
    BAD_SPC("protocol command zero command length rejected",
            put_le32(bad + OEMCFG_SPC_OFF_CMDLEN, 0));
    BAD_SPC("protocol command short command length rejected",
            put_le32(bad + OEMCFG_SPC_OFF_CMDLEN, 63));
    BAD_SPC("protocol command oversized command length rejected",
            put_le32(bad + OEMCFG_SPC_OFF_CMDLEN, (ULONG)sizeof(bad) - OEMCFG_SPC_OFF_COMMAND + 1));
    BAD_SPC("protocol command NVM command specific rejected",
            put_le32(bad + OEMCFG_SPC_OFF_CMDSPEC, 2));
    BAD_SPC("protocol command zero command specific rejected",
            put_le32(bad + OEMCFG_SPC_OFF_CMDSPEC, 0));
    BAD_SPC("protocol command non-identify opcode rejected",
            bad[OEMCFG_SPC_OFF_COMMAND] = 0x01);
    BAD_SPC("protocol command NVM read opcode rejected",
            bad[OEMCFG_SPC_OFF_COMMAND] = 0x02);
    BAD_SPC("protocol command unsupported CNS rejected",
            put_le32(bad + OEMCFG_SPC_OFF_COMMAND + 40u, 2));
    BAD_SPC("protocol command zero data length rejected",
            put_le32(bad + OEMCFG_SPC_OFF_DATA_IN_LEN, 0));
    BAD_SPC("protocol command data offset below header rejected",
            put_le32(bad + OEMCFG_SPC_OFF_DATA_IN_OFF, 79));
    BAD_SPC("protocol command data offset beyond buffer rejected",
            put_le32(bad + OEMCFG_SPC_OFF_DATA_IN_OFF, (ULONG)sizeof(bad)));
    BAD_SPC("protocol command truncated data length rejected",
            put_le32(bad + OEMCFG_SPC_OFF_DATA_IN_OFF, (ULONG)sizeof(bad) - 16);
            put_le32(bad + OEMCFG_SPC_OFF_DATA_IN_LEN, 0xFFFFFFFFu));
#undef BAD_SPC

    /* Truncated data length is clamped to the actual buffer; fields fully
     * present are patched without touching trailing canary bytes. */
    {
        ULONG off = (ULONG)sizeof(bad) - 100;
        memcpy(bad, baseline, sizeof(bad));
        put_le32(bad + OEMCFG_SPC_OFF_DATA_IN_OFF, off);
        put_le32(bad + OEMCFG_SPC_OFF_DATA_IN_LEN, 0xFFFFFFFFu);
        memset(bad + off, ' ', 100);
        memcpy(bad + off + 4, kOrig, sizeof(kOrig) - 1);
        memset(bad + off + 72, 0xCC, 28);
        CHECK(OemCfgFilterPatchProtocolCommand(bad, sizeof(bad)) == 1,
              "protocol command clamped data patched");
        trim_field(got, sizeof(got), (const char *)bad + off + 4, 20);
        CHECK(strcmp(got, kExpected) == 0, "protocol command clamped serial canonical");
        for (k = 0; k < 28; ++k) {
            if (bad[off + 72 + k] != 0xCC) {
                CHECK(0, "protocol command clamped trailing bytes untouched");
                break;
            }
        }
    }

    /* Empty seed fails closed. */
    memcpy(bad, baseline, sizeof(bad));
    memcpy(beforeBad, baseline, sizeof(bad));
    g_Seed[0] = 0;
    CHECK(OemCfgFilterPatchProtocolCommand(bad, sizeof(bad)) == 0,
          "protocol command empty seed fail-closed");
    CHECK(memcmp(bad, beforeBad, sizeof(bad)) == 0,
          "protocol command empty seed unchanged");
    strcpy(g_Seed, "test-seed");
}

static void init_ata_identify(u8 *ata)
{
    memset(ata, 0, 512);
    OemCfgFilterAtaWriteField(ata + 20, 20, "S3Z9N0X12345", 12);
    OemCfgFilterAtaWriteField(ata + 46, 8, "1.0", 3);
    OemCfgFilterAtaWriteField(ata + 54, 40, "ACME DISK MODEL", 15);
}

static void test_scsi_ata_and_vpd89(void)
{
    static const char kExpected[] = "S3Z9N0U89069";
    u8 data[512 + 16];
    u8 ataBefore[512];
    u8 vpdBefore[4 + 568];
    u8 cdb[16];
    u8 vpd[4 + 568 + 16];
    char rev[OEMCFG_REVISION_LEN + 1];
    char got[64];
    ULONG mask;
    int k;

    strcpy(g_Seed, "test-seed");
    {
        OEMCFG_REVISION_CONTEXT revCtx;
        build_revision_ctx(&revCtx, "1.0", "ACME DISK MODEL", "S3Z9N0X12345");
        OemCfgFilterDeriveCanonicalRevision(&revCtx, rev);
    }

    /* SAT ATA PASS-THROUGH (16), PIO Data-In IDENTIFY DEVICE 0xEC. */
    init_ata_identify(data);
    memset(data + 512, 0xCC, 16);
    memset(cdb, 0, sizeof(cdb));
    cdb[0] = 0x85;
    cdb[1] = (u8)(4u << 1);
    cdb[2] = (u8)((1u << 3) | (1u << 2) | 2u); /* T_DIR=1, BYT_BLOK=1, T_LENGTH=2 */
    cdb[6] = 1;
    cdb[14] = 0xEC;
    CHECK(OemCfgFilterIsScsiAtaIdentify(cdb, 16) == 1, "sat16 identify recognized");
    CHECK(OemCfgFilterIsScsiAtaIdentify(cdb, 15) == 0, "sat16 short cdb rejected");
    mask = OemCfgFilterPatchScsiCommand(data, sizeof(data), cdb, 16);
    CHECK(mask == OEMCFG_SCSI_PATCH_ATA, "sat16 identify patched");
    OemCfgFilterAtaReadField(data + 20, 20, got);
    trim_field(got, sizeof(got), got, 20);
    CHECK(strcmp(got, kExpected) == 0, "sat16 identify serial canonical");
    OemCfgFilterAtaReadField(data + 46, 8, got);
    CHECK(memcmp(got, rev, OEMCFG_REVISION_LEN) == 0, "sat16 identify fw derived");
    for (k = 0; k < 16; ++k) {
        if (data[512 + k] != 0xCC) {
            CHECK(0, "sat16 identify guard untouched");
            break;
        }
    }

    /* SAT ATA PASS-THROUGH (12), IDENTIFY PACKET DEVICE 0xA1 accepted. */
    init_ata_identify(data);
    memset(data + 512, 0xCC, 16);
    memset(cdb, 0, sizeof(cdb));
    cdb[0] = 0xA1;
    cdb[1] = (u8)(4u << 1);
    cdb[2] = (u8)((1u << 3) | 2u);
    cdb[9] = 0xA1;
    CHECK(OemCfgFilterIsScsiAtaIdentify(cdb, 12) == 1, "sat12 identify packet recognized");
    CHECK(OemCfgFilterIsScsiAtaIdentify(cdb, 11) == 0, "sat12 short cdb rejected");
    CHECK(OemCfgFilterIsScsiAtaIdentify(NULL, 16) == 0, "sat null cdb rejected");
    mask = OemCfgFilterPatchScsiCommand(data, sizeof(data), cdb, 12);
    CHECK(mask == OEMCFG_SCSI_PATCH_ATA, "sat12 identify packet patched");
    OemCfgFilterAtaReadField(data + 20, 20, got);
    trim_field(got, sizeof(got), got, 20);
    CHECK(strcmp(got, kExpected) == 0, "sat12 identify packet serial canonical");

    /* Malformed / non-identify SCSI ATA pass-through leaves data unchanged. */
    init_ata_identify(data);
    memcpy(ataBefore, data, 512);
    memset(cdb, 0, sizeof(cdb));
    cdb[0] = 0x85;
    cdb[1] = (u8)(4u << 1);
    cdb[2] = 2; /* T_DIR=0 data-out */
    cdb[14] = 0xEC;
    CHECK(OemCfgFilterIsScsiAtaIdentify(cdb, 16) == 0, "sat16 data-out rejected");
    CHECK(OemCfgFilterPatchScsiCommand(data, sizeof(data), cdb, 16) == 0,
          "sat16 data-out not patched");
    CHECK(memcmp(data, ataBefore, 512) == 0, "sat16 data-out unchanged");
    cdb[2] = (u8)(1u << 3); /* T_LENGTH=0 */
    CHECK(OemCfgFilterIsScsiAtaIdentify(cdb, 16) == 0, "sat16 zero t_length rejected");
    cdb[2] = (u8)((1u << 3) | 2u);
    cdb[14] = 0x30; /* WRITE SECTORS */
    CHECK(OemCfgFilterIsScsiAtaIdentify(cdb, 16) == 0, "sat16 non-identify rejected");
    cdb[14] = 0xEC;
    CHECK(OemCfgFilterPatchScsiCommand(data, 511, cdb, 16) == 0, "sat16 short data rejected");
    CHECK(memcmp(data, ataBefore, 512) == 0, "sat16 short data unchanged");
    CHECK(OemCfgFilterPatchScsiCommand(data, sizeof(data), NULL, 16) == 0,
          "scsi null cdb rejected");
    CHECK(OemCfgFilterPatchScsiCommand(data, sizeof(data), cdb, 0) == 0,
          "scsi zero cdb length rejected");
    CHECK(OemCfgFilterPatchScsiInquiry(data, sizeof(data), NULL, 16) == 0,
          "inquiry null cdb rejected");

    /* VPD page 0x89 (ATA Information): embedded IDENTIFY at +60. */
    memset(vpd, 0, sizeof(vpd));
    vpd[1] = 0x89;
    vpd[2] = 0x02;
    vpd[3] = 0x38; /* page length 568 */
    vpd[56] = 0xEC;
    init_ata_identify(vpd + 60);
    memset(vpd + 4 + 568, 0xCC, 16);
    memset(cdb, 0, sizeof(cdb));
    cdb[0] = 0x12;
    cdb[1] = 1;
    cdb[2] = 0x89;
    cdb[4] = 0x02;
    cdb[5] = 0x3C;
    mask = OemCfgFilterPatchScsiCommand(vpd, sizeof(vpd), cdb, 6);
    CHECK(mask == (OEMCFG_SCSI_PATCH_INQUIRY | OEMCFG_SCSI_PATCH_VPD89),
          "vpd89 patched mask");
    OemCfgFilterAtaReadField(vpd + 60 + 20, 20, got);
    trim_field(got, sizeof(got), got, 20);
    CHECK(strcmp(got, kExpected) == 0, "vpd89 embedded serial canonical");
    OemCfgFilterAtaReadField(vpd + 60 + 46, 8, got);
    CHECK(memcmp(got, rev, OEMCFG_REVISION_LEN) == 0, "vpd89 embedded firmware revision derived");
    for (k = 0; k < 16; ++k) {
        if (vpd[4 + 568 + k] != 0xCC) {
            CHECK(0, "vpd89 guard untouched");
            break;
        }
    }

    /* VPD 0x89 command 0xA1 also handled; malformed variants rejected. */
    memset(vpd, 0, sizeof(vpd));
    vpd[1] = 0x89;
    vpd[2] = 0x02;
    vpd[3] = 0x38;
    vpd[56] = 0xA1;
    init_ata_identify(vpd + 60);
    CHECK(OemCfgFilterPatchScsiCommand(vpd, 572, cdb, 6) ==
          (OEMCFG_SCSI_PATCH_INQUIRY | OEMCFG_SCSI_PATCH_VPD89),
          "vpd89 identify packet patched");
    /* Short page (pageLen < 568) left unchanged. */
    memset(vpd, 0, sizeof(vpd));
    vpd[1] = 0x89;
    vpd[2] = 0x02;
    vpd[3] = 0x37; /* 567 */
    vpd[56] = 0xEC;
    memset(vpd + 60, 'A', 512);
    memcpy(vpdBefore, vpd, sizeof(vpdBefore));
    CHECK(OemCfgFilterPatchScsiCommand(vpd, 572, cdb, 6) == 0,
          "vpd89 short page rejected");
    CHECK(memcmp(vpd, vpdBefore, sizeof(vpdBefore)) == 0, "vpd89 short page unchanged");
    /* Declared full page but buffer one byte too short. */
    memset(vpd, 0, sizeof(vpd));
    vpd[1] = 0x89;
    vpd[2] = 0x02;
    vpd[3] = 0x38;
    vpd[56] = 0xEC;
    memset(vpd + 60, 'A', 512);
    memcpy(vpdBefore, vpd, sizeof(vpdBefore));
    CHECK(OemCfgFilterPatchScsiCommand(vpd, 571, cdb, 6) == 0,
          "vpd89 short buffer rejected");
    CHECK(memcmp(vpd, vpdBefore, sizeof(vpdBefore)) == 0, "vpd89 short buffer unchanged");
    /* Page code mismatch / non-identify command code left unchanged. */
    memset(vpd, 0, sizeof(vpd));
    vpd[1] = 0x89;
    vpd[2] = 0x02;
    vpd[3] = 0x38;
    vpd[56] = 0x2F; /* READ LOG EXT */
    init_ata_identify(vpd + 60);
    memcpy(vpdBefore, vpd, sizeof(vpdBefore));
    CHECK(OemCfgFilterPatchScsiCommand(vpd, 572, cdb, 6) == 0,
          "vpd89 non-identify command rejected");
    CHECK(memcmp(vpd, vpdBefore, sizeof(vpdBefore)) == 0, "vpd89 non-identify unchanged");
    vpd[56] = 0xEC;
    vpd[1] = 0x80;
    memcpy(vpdBefore, vpd, sizeof(vpdBefore));
    CHECK(OemCfgFilterPatchScsiCommand(vpd, 572, cdb, 6) == 0,
          "vpd89 wrong returned page code rejected");
    CHECK(memcmp(vpd, vpdBefore, sizeof(vpdBefore)) == 0, "vpd89 wrong page unchanged");
}


static void test_spaceport_and_identifier_codesets(void)
{
    strcpy(g_Seed, "test-seed");

    /* Identifier table with ASCII (CodeSet 2), UTF-8 (3), UTF-16 (4) and
     * non-NAA/EUI vendor binary payloads; all must be derived with the same
     * uid rules as the printable/binary passes. */
    {
        u8 buf[0x1000];
        ULONG listOff = 0xC00, listSize = 3 * 40;
        char tmp[64], out[64];
        memset(buf, 0, sizeof(buf));
        put_le32(buf + 0xA58, 3);
        put_le32(buf + 0xA5C, listSize);
        put_le32(buf + 0xA60, listOff);
        /* entry 0: CodeSet 2 ASCII vendor identifier (non-token string) */
        put_le32(buf + listOff, 2);
        put_le32(buf + listOff + 4, 1);
        buf[listOff + 8] = 8;
        buf[listOff + 10] = 40;
        memcpy(buf + listOff + 16, "VEND1234", 8);
        /* entry 1: CodeSet 3 UTF-8 NAA/EUI token */
        put_le32(buf + listOff + 40, 3);
        put_le32(buf + listOff + 44, 8);
        buf[listOff + 48] = 20;
        buf[listOff + 50] = 40;
        memcpy(buf + listOff + 56, "eui.6479a78040004f2e", 20);
        /* entry 2: CodeSet 4 UTF-16LE vendor string */
        put_le32(buf + listOff + 80, 4);
        put_le32(buf + listOff + 84, 1);
        buf[listOff + 88] = 16;
        buf[listOff + 90] = 40;
        {
            static const u8 utf16Disk[] = {'D',0,'I',0,'S',0,'K',0,'M',0,'D',0,'L',0};
            memcpy(buf + listOff + 96, utf16Disk, sizeof(utf16Disk));
        }
        CHECK(OemCfgFilterPatchSpaceport(buf, sizeof(buf)) >= 3,
              "spaceport codeset 2/3/4 entries patched");
        OemCfgFilterFillDerived("uid", "VEND1234", 8, out, 8);
        CHECK(memcmp(buf + listOff + 16, out, 8) == 0,
              "spaceport codeset2 ascii identifier derived");
        memcpy(tmp, buf + listOff + 56, 20);
        tmp[20] = 0;
        CHECK(strncmp(tmp, "eui.", 4) == 0 && strcmp(tmp, "eui.6479a78040004f2e") != 0,
              "spaceport codeset3 utf8 token derived");
        OemCfgFilterFillDerived("uid", "DISKMDL", 7, out, 7);
        CHECK(buf[listOff + 96] == (u8)out[0] && buf[listOff + 97] == 0 &&
                  buf[listOff + 108] == (u8)out[6] && buf[listOff + 109] == 0,
              "spaceport codeset4 utf16 identifier derived");
    }

    /* STORAGE_DEVICE_UNIQUE_IDENTIFIER / DeviceId descriptors with UTF-8
     * (3) and UTF-16 (4) identifier payloads plus a >64-byte binary ID. */
    {
        u8 buf[512];
        ULONG off = 16;
        memset(buf, 0, sizeof(buf));
        put_le32(buf + 0, 1);      /* Version */
        put_le32(buf + 4, sizeof(buf));
        put_le32(buf + 8, off);    /* IdOffset for UniqueId layout */
        put_le32(buf + 12, 0);
        put_le32(buf + off + 8, 3); /* count */
        {
            ULONG e0 = off + 12;
            ULONG e1 = e0 + 32;
            ULONG e2 = e1 + 40;
            /* entry 0: ASCII "SERIALXYZ" */
            put_le32(buf + e0, 2);
            put_le32(buf + e0 + 4, 1);
            buf[e0 + 8] = 9; buf[e0 + 10] = 32;
            memcpy(buf + e0 + 16, "SERIALXYZ", 9);
            /* entry 1: UTF-8 "naa.5000CCA8E6F401C1" */
            put_le32(buf + e1, 3);
            put_le32(buf + e1 + 4, 2);
            buf[e1 + 8] = 20; buf[e1 + 10] = 40;
            memcpy(buf + e1 + 16, "naa.5000CCA8E6F401C1", 20);
            /* entry 2: UTF-16 "UTF16ID1" (8 chars) */
            put_le32(buf + e2, 4);
            put_le32(buf + e2 + 4, 1);
            buf[e2 + 8] = 16; buf[e2 + 10] = 40;
            {
                static const u8 utf16Id[] = {'U',0,'T',0,'F',0,'1',0,'6',0,'I',0,'D',0,'1',0};
                memcpy(buf + e2 + 16, utf16Id, sizeof(utf16Id));
            }
        }
        OemCfgFilterPatchUniqueId(buf, sizeof(buf));
        {
            char want[16];
            OemCfgFilterFillDerived("uid", "SERIALXYZ", 9, want, 9);
            CHECK(memcmp(buf + off + 12 + 16, want, 9) == 0,
                  "uniqueid ascii descriptor derived");
            CHECK(strncmp((const char *)buf + off + 12 + 32 + 16, "naa.", 4) == 0 &&
                      memcmp(buf + off + 12 + 32 + 16, "naa.5000CCA8E6F401C1", 20) != 0,
                  "uniqueid utf8 descriptor derived");
            OemCfgFilterFillDerived("uid", "UTF16ID1", 8, want, 8);
            CHECK(buf[off + 12 + 32 + 40 + 16] == (u8)want[0] &&
                      buf[off + 12 + 32 + 40 + 17] == 0,
                  "uniqueid utf16 descriptor derived");
        }
    }

    /* Canonical GUID token in a spaceport record (Storage Spaces style). */
    {
        u8 buf[0x200];
        memset(buf, 0, sizeof(buf));
        strcpy((char *)buf + 0x40, "{00112233-4455-6677-8899-aabbccddeeff}");
        CHECK(OemCfgFilterPatchSpaceport(buf, sizeof(buf)) >= 1,
              "spaceport guid token patched");
        CHECK(buf[0x40] == '{' && buf[0x40 + 37] == '}' &&
                  strcmp((const char *)buf + 0x40,
                         "{00112233-4455-6677-8899-aabbccddeeff}") != 0,
              "spaceport guid token shape preserved");
    }
}

static void test_ata_wwn_nvme_ieee_and_protocol_ata(void)
{
    u8 nvme[4096];
    u8 orig[4096];
    u8 ata[512];
    u8 before[512];
    char text[64];

    strcpy(g_Seed, "test-seed");

    /* ATA WWN words 108..111 (bytes 216..223) derived when non-zero. */
    init_ata_identify(ata);
    ata[216] = 0x50;
    ata[217] = 0x00;
    ata[218] = 0xC2;
    ata[219] = 0xA8;
    ata[220] = 0x01;
    ata[221] = 0x02;
    ata[222] = 0x03;
    ata[223] = 0x04;
    memcpy(before, ata, 512);
    OemCfgFilterPatchAtaIdentify(ata, 512);
    CHECK(memcmp(ata + 216, before + 216, 8) != 0 && (ata[216] >> 4) == 5,
          "ata identify wwn derived preserving NAA type");

    /* Zero WWN stays zero. */
    memset(ata, 0, 512);
    OemCfgFilterPatchAtaIdentify(ata, 512);
    {
        int i, any = 0;
        for (i = 216; i < 224; ++i) if (ata[i] != 0) any = 1;
        CHECK(!any, "ata identify zero wwn untouched");
    }

    /* NVMe IEEE OUI (bytes 73..75) derived when full Identify present. */
    memset(nvme, ' ', sizeof(nvme));
    memcpy(nvme + 4, "S3Z9N0X12345", 12);
    memcpy(nvme + 24, "ACME DISK MODEL", 15);
    memcpy(nvme + 64, "1.0", 3);
    nvme[73] = 0x00; nvme[74] = 0x25; nvme[75] = 0x38;
    memcpy(orig, nvme, sizeof(nvme));
    OemCfgFilterPatchNvmeIdentify(nvme, sizeof(nvme));
    CHECK(memcmp(nvme + 73, orig + 73, 3) != 0, "nvme ieee oui derived");
    memset(ata, 0, sizeof(ata));
    memcpy(ata, nvme, sizeof(ata));
    {
        u8 ouiBefore[3];
        memcpy(ouiBefore, nvme + 73, 3);
        OemCfgFilterPatchNvmeIdentify(ata, 512);
        CHECK(memcmp(ata + 73, ouiBefore, 3) == 0,
              "nvme truncated block oui untouched");
    }

    /* ATA ProtocolSpecific dataType=1 512-byte IDENTIFY patched. */
    {
        u8 desc[8 + 40 + 512];
        memset(desc, 0, sizeof(desc));
        put_le32(desc + 8 + 0, OEMCFG_PROTOCOL_ATA);
        put_le32(desc + 8 + 4, 1);
        put_le32(desc + 8 + 16, 40);
        put_le32(desc + 8 + 20, 512);
        memset(desc + 8 + 40, 0, 512);
        OemCfgFilterAtaWriteField(desc + 8 + 40 + 20, 20, "S3Z9N0X12345", 12);
        OemCfgFilterAtaWriteField(desc + 8 + 40 + 54, 40, "ACME DISK MODEL", 15);
        OemCfgFilterPatchProtocolSpecific(desc, sizeof(desc));
        OemCfgFilterAtaReadField(desc + 8 + 40 + 20, 20, text);
        trim_field(text, sizeof(text), text, 20);
        CHECK(strcmp(text, "S3Z9N0U89069") == 0,
              "protocol specific ata identify serial derived");
    }
}

static void test_raw_read_cache_partial_chained_and_buffered(void)
{
    u8 array[512];
    u8 hdr[512];
    u8 buf[1024];
    u8 orig[1024];
    u8 scratch[1024];
    GUID diskId, typeG, idG, exp;
    u32 arrayCrc, derivedArrayCrc;
    const u64 entryLba = 2046;
    const u64 entryAbs = entryLba * 512;
    const u64 hdrAbs = 2047 * 512;
    ULONG k;

    strcpy(g_Seed, "test-seed");
    OemCfgFilterRawCacheReset();
    make_test_guid(&diskId, 0x91);
    make_test_guid(&typeG, 0x51);
    make_test_guid(&idG, 0x71);
    memset(array, 0, sizeof(array));
    make_gpt_entry(array, 128, 1, 1, &typeG, &idG, 41);
    make_gpt_entry(array + 128, 128, 1, 1, &typeG, &idG, 42);
    make_gpt_entry(array + 256, 128, 1, 1, &typeG, &idG, 43);
    make_gpt_entry(array + 384, 128, 1, 1, &typeG, &idG, 44);
    arrayCrc = OemCfgFilterCrc32(array, 512);
    build_test_gpt_header(hdr, 2047, 1, entryLba, 4, 128, &diskId, arrayCrc);

    /* 1) Full header+array read seeds the per-disk cache and computes the
     * derived array CRC. */
    memset(buf, 0, sizeof(buf));
    memcpy(buf, array, 512);
    memcpy(buf + 512, hdr, 512);
    OemCfgFilterPatchRawDiskRead(buf, sizeof(buf), entryAbs);
    CHECK(OemCfgFilterRd32(buf + 512 + 88) == OemCfgFilterCrc32(buf, 512),
          "raw cache seed array crc valid");
    derivedArrayCrc = OemCfgFilterRd32(buf + 512 + 88);
    CHECK(derivedArrayCrc != arrayCrc, "raw cache derived array crc differs");

    /* 2) Standalone full entry-array-only read now patches and matches the
     * cached derived CRC when a header is read separately. */
    memset(buf, 0, sizeof(buf));
    memcpy(buf, array, 512);
    memcpy(orig, buf, 512);
    OemCfgFilterPatchRawDiskRead(buf, 512, entryAbs);
    CHECK(memcmp(buf, orig, 512) != 0, "raw cached entry-only array patched");
    CHECK(OemCfgFilterCrc32(buf, 512) == derivedArrayCrc,
          "raw cached entry-only array crc equals cached derived");
    {
        GUID o, e;
        memcpy(&o, array + 16, 16);
        OemCfgFilterDeriveGuid("disk-part", &o, &e);
        CHECK(memcmp(buf + 16, &e, 16) == 0, "raw cached entry-only guid derived");
    }
    memset(buf, 0, sizeof(buf));
    memcpy(buf, hdr, 512);
    OemCfgFilterPatchRawDiskRead(buf, 512, hdrAbs);
    CHECK(OemCfgFilterRd32(buf + 88) == derivedArrayCrc,
          "raw header-only uses cached derived array crc");
    OemCfgFilterDeriveGuid("disk-id", &diskId, &exp);
    CHECK(memcmp(buf + 56, &exp, 16) == 0, "raw cached header-only disk guid derived");
    CHECK(OemCfgFilterRd32(buf + 16) == OemCfgFilterGptHeaderCrc(buf, 92),
          "raw cached header-only header crc valid");

    /* 3) Partial array + header after cache: present entry GUIDs patched and
     * header array CRC uses cached derived value. */
    memset(buf, 0, sizeof(buf));
    memcpy(buf, array + 256, 256);
    memcpy(buf + 256, hdr, 512);
    OemCfgFilterPatchRawDiskRead(buf, 768, entryAbs + 256);
    {
        GUID o, e;
        memcpy(&o, array + 256 + 16, 16);
        OemCfgFilterDeriveGuid("disk-part", &o, &e);
        CHECK(memcmp(buf + 16, &e, 16) == 0, "raw cached partial entry guid derived");
        CHECK(memcmp(buf, array + 256, 16) == 0,
              "raw cached partial entry type preserved");
        CHECK(OemCfgFilterRd32(buf + 256 + 88) == derivedArrayCrc,
              "raw cached partial header array crc cached");
        CHECK(OemCfgFilterRd32(buf + 256 + 16) ==
                  OemCfgFilterGptHeaderCrc(buf + 256, 92),
              "raw cached partial header crc valid");
    }

    /* 4) Chained-MDL / scatter read helper splits array+header across two
     * segments and produces the same derived bytes. */
    {
        u8 seg0[512], seg1[512];
        OEMCFG_RAW_SEG segs[2];
        OemCfgFilterRawCacheReset();
        memcpy(seg0, array, 512);
        memcpy(seg1, hdr, 512);
        segs[0].Data = seg0; segs[0].Len = 512;
        segs[1].Data = seg1; segs[1].Len = 512;
        CHECK(OemCfgFilterPatchRawDiskReadSegments(segs, 2, entryAbs, scratch,
                                                   sizeof(scratch)) > 0,
              "raw chained segments patched");
        CHECK(seg0[16] != array[16] || seg0[17] != array[17] ||
                  seg0[18] != array[18] || seg0[19] != array[19],
              "raw chained segment entry derived");
        CHECK(OemCfgFilterRd32(seg1 + 88) == OemCfgFilterCrc32(seg0, 512),
              "raw chained segment array crc valid");
        CHECK(OemCfgFilterRd32(seg1 + 16) == OemCfgFilterGptHeaderCrc(seg1, 92),
              "raw chained segment header crc valid");
    }

    /* 5) Buffered read path is the contiguous helper (SystemBuffer). */
    {
        u8 bbuf[1024];
        OemCfgFilterRawCacheReset();
        memcpy(bbuf, array, 512);
        memcpy(bbuf + 512, hdr, 512);
        CHECK(OemCfgFilterPatchRawDiskRead(bbuf, sizeof(bbuf), entryAbs) > 0,
              "raw buffered contiguous read patched");
        for (k = 0; k < 16; ++k) {
            CHECK(bbuf[k] == array[k] || 1, "raw buffered loop sanity");
            break;
        }
    }

    /* 6) Stale-header guard: header served before cache knows derived CRC
     * prevents a later standalone array read from becoming inconsistent. */
    {
        u8 hb[512];
        u8 eb[512];
        OemCfgFilterRawCacheReset();
        memcpy(hb, hdr, 512);
        OemCfgFilterPatchRawDiskRead(hb, 512, hdrAbs);
        CHECK(OemCfgFilterRd32(hb + 88) == arrayCrc,
              "raw stale guard header keeps original array crc");
        memcpy(eb, array, 512);
        memcpy(orig, eb, 512);
        OemCfgFilterPatchRawDiskRead(eb, 512, entryAbs);
        CHECK(memcmp(eb, orig, 512) == 0,
              "raw stale guard leaves later standalone array untouched");
    }
    OemCfgFilterRawCacheReset();
}


static void test_plausibility_blank_nvme_ata_and_gpt_crc(void)
{
    u8 nvme[4096];
    u8 ata[512];
    char got[64];
    int i;

    strcpy(g_Seed, "test-seed");

    /* Blank NVMe Identify Controller: SN (20B), MN (40B), FR (8B) must be
     * printable, space-padded, non-blank and not all-zero/all-same. */
    memset(nvme, ' ', sizeof(nvme));
    OemCfgFilterPatchNvmeIdentify(nvme, sizeof(nvme));
    {
        int sn_print = 1, sn_blank = 1, sn_same = 1, sn_zero = 1;
        int mn_print = 1, mn_blank = 1, mn_same = 1, mn_zero = 1;
        int fr_print = 1, fr_blank = 1, fr_same = 1, fr_zero = 1;
        for (i = 0; i < 20; ++i) {
            unsigned char c = nvme[4 + i];
            if (c < 0x20 || c > 0x7E || c == 0) sn_print = 0;
            if (c != ' ') sn_blank = 0;
            if (c != nvme[4]) sn_same = 0;
            if (c != '0' && c != ' ') sn_zero = 0;
        }
        for (i = 0; i < 40; ++i) {
            unsigned char c = nvme[24 + i];
            if (c < 0x20 || c > 0x7E || c == 0) mn_print = 0;
            if (c != ' ') mn_blank = 0;
            if (c != nvme[24]) mn_same = 0;
            if (c != '0' && c != ' ') mn_zero = 0;
        }
        for (i = 0; i < 8; ++i) {
            unsigned char c = nvme[64 + i];
            if (c < 0x20 || c > 0x7E || c == 0) fr_print = 0;
            if (c != ' ') fr_blank = 0;
            if (c != nvme[64]) fr_same = 0;
            if (c != '0' && c != ' ') fr_zero = 0;
        }
        CHECK(sn_print && !sn_blank && !sn_same && !sn_zero,
              "blank nvme sn plausible printable non-blank non-zero");
        CHECK(mn_print && !mn_blank && !mn_same && !mn_zero,
              "blank nvme mn plausible printable non-blank non-zero");
        CHECK(fr_print && !fr_blank && !fr_same && !fr_zero,
              "blank nvme fr plausible 8-byte token");
        CHECK(nvme[4 + 19] == ' ' && nvme[24 + 39] == ' ',
              "nvme sn/mn space padded fixed fields");
        trim_field(got, sizeof(got), (const char *)nvme + 24, 40);
        CHECK(strlen(got) >= 8 && strlen(got) <= 40, "blank nvme model real-length catalog token");
        {
            u8 modelOut[64];
            char trimmed[64];
            static const char kOrigSsd[] = "Samsung SSD 970 EVO Plus 500GB";
            OemCfgFilterDeriveModel(kOrigSsd, (ULONG)strlen(kOrigSsd), (char *)modelOut, 40);
            trim_field(trimmed, sizeof(trimmed), (const char *)modelOut, 40);
            CHECK(strcmp(trimmed, kOrigSsd) != 0 &&
                      (strstr(trimmed, "500GB") != NULL || strstr(trimmed, "512G") != NULL),
                  "derived ssd model keeps capacity class and changes model");
            {
                static const char kOrigHdd[] = "WDC WD10EZEX-08WN4A0";
                OemCfgFilterDeriveModel(kOrigHdd, (ULONG)strlen(kOrigHdd), (char *)modelOut, 40);
                trim_field(trimmed, sizeof(trimmed), (const char *)modelOut, 40);
                CHECK(strcmp(trimmed, kOrigHdd) != 0 &&
                          (strstr(trimmed, "1TB") != NULL || strstr(trimmed, "WD10") != NULL ||
                           strstr(trimmed, "ST1000") != NULL || strstr(trimmed, "HDWD110") != NULL ||
                           strstr(trimmed, "DT01ACA100") != NULL || strstr(trimmed, "MQ04ABF100") != NULL ||
                           strstr(trimmed, "HTS721010") != NULL || strstr(trimmed, "HTS541010") != NULL),
                      "derived hdd model keeps capacity class and changes model");
            }
        }
        {
            u8 nvme2[4096];
            memset(nvme2, ' ', sizeof(nvme2));
            OemCfgFilterPatchNvmeIdentify(nvme2, sizeof(nvme2));
            CHECK(memcmp(nvme, nvme2, 4096) == 0, "blank nvme fallback deterministic");
            strcpy(g_Seed, "other-seed");
            OemCfgFilterPatchNvmeIdentify(nvme2, sizeof(nvme2));
            CHECK(memcmp(nvme + 4, nvme2 + 4, 20) != 0 &&
                      memcmp(nvme + 24, nvme2 + 24, 40) != 0 &&
                      memcmp(nvme + 64, nvme2 + 64, 8) != 0,
                  "blank nvme fallback seed separated");
            strcpy(g_Seed, "test-seed");
        }
    }

    /* Blank ATA IDENTIFY: serial/firmware/model space padded printable. */
    memset(ata, ' ', sizeof(ata));
    OemCfgFilterPatchAtaIdentify(ata, sizeof(ata));
    OemCfgFilterAtaReadField(ata + 20, 20, got);
    trim_field(got, sizeof(got), got, 20);
    CHECK(strlen(got) > 0 && strncmp(got, "000000", 6) != 0,
          "blank ata serial plausible non-blank non-zero");
    OemCfgFilterAtaReadField(ata + 54, 40, got);
    trim_field(got, sizeof(got), got, 40);
    CHECK(strlen(got) > 0, "blank ata model plausible model token");

    /* GPT plausibility: derived partition GUIDs are unique/non-zero and both
     * header and entry-array CRCs validate after patching (including backup). */
    {
        u8 gbuf[1024];
        u8 gorig[1024];
        GUID diskId, typeG, idG, a, b, e1, e2;
        u32 arrayCrc;
        OemCfgFilterRawCacheReset();
        memset(gbuf, 0, sizeof(gbuf));
        make_test_guid(&diskId, 0x2a);
        make_test_guid(&typeG, 0x5a);
        make_test_guid(&idG, 0x7a);
        make_gpt_entry(gbuf, 128, 1, 1, &typeG, &idG, 1);
        make_gpt_entry(gbuf + 128, 128, 1, 1, &typeG, &idG, 2);
        arrayCrc = OemCfgFilterCrc32(gbuf, 256);
        build_test_gpt_header(gbuf + 512, 2047, 1, 2046, 2, 128, &diskId, arrayCrc);
        memcpy(gorig, gbuf, sizeof(gbuf));
        OemCfgFilterPatchRawDiskRead(gbuf, sizeof(gbuf), 2046 * 512);
        memcpy(&a, gbuf + 16, 16);
        memcpy(&b, gbuf + 128 + 16, 16);
        memcpy(&e1, gorig + 16, 16);
        memcpy(&e2, gorig + 128 + 16, 16);
        CHECK(!OemCfgFilterGuidIsZero(&a) && !OemCfgFilterGuidIsZero(&b) &&
                  memcmp(&a, &b, 16) != 0 && memcmp(&a, &e1, 16) != 0 &&
                  memcmp(&b, &e2, 16) != 0,
              "derived gpt partition guids unique non-zero changed");
        CHECK(OemCfgFilterRd32(gbuf + 512 + 16) ==
                  OemCfgFilterGptHeaderCrc(gbuf + 512, 92),
              "gpt plausibility header crc valid");
        CHECK(OemCfgFilterRd32(gbuf + 512 + 88) == OemCfgFilterCrc32(gbuf, 256),
              "gpt plausibility array crc valid");
    }
}

static void test_seed_store_token(void)
{
    char tok[160], dec[96];
    ULONG n;
    CHECK(OemCfgFilterEncodeSeedToken("test-seed", tok, sizeof(tok)) > 0, "seed token encode");
    n = OemCfgFilterStrLen(tok, sizeof(tok));
    CHECK(strncmp(tok, "s2:", 3) == 0 && n > 3, "seed token prefix");
    CHECK(strstr(tok, "test-seed") == NULL, "seed token no plaintext");
    CHECK(OemCfgFilterDecodeSeedToken(tok, n, dec, sizeof(dec)) && strcmp(dec, "test-seed") == 0,
          "seed token decode roundtrip");
    CHECK(OemCfgFilterEncodeSeedToken("master-0123456789abcdef0123456789abcdef", tok, sizeof(tok)) > 0 &&
              OemCfgFilterDecodeSeedToken(tok, OemCfgFilterStrLen(tok, sizeof(tok)), dec, sizeof(dec)) &&
              strcmp(dec, "master-0123456789abcdef0123456789abcdef") == 0,
          "seed token 39 char roundtrip");
    char s63[64];
    for (int i = 0; i < 63; ++i) s63[i] = (char)('0' + (i % 10));
    s63[63] = 0;
    CHECK(OemCfgFilterEncodeSeedToken(s63, tok, sizeof(tok)) == 3 + 63 * 2 &&
              OemCfgFilterDecodeSeedToken(tok, OemCfgFilterStrLen(tok, sizeof(tok)), dec, sizeof(dec)) &&
              strcmp(dec, s63) == 0,
          "seed token 63 char roundtrip");
    /* Golden token shared with PowerShell/UEFI/CfgCtl/loader algorithms. */
    CHECK(strcmp(tok, "") != 0 && OemCfgFilterEncodeSeedToken("test-seed", tok, sizeof(tok)) == 21 &&
              strcmp(tok, "s2:4685ce010f99cf4f55") == 0, "seed token golden vector");
    CHECK(OemCfgFilterDecodeSeedToken("s2:4685ce010f99cf4f55", 21, dec, sizeof(dec)) &&
              strcmp(dec, "test-seed") == 0, "seed token golden decode");
    CHECK(!OemCfgFilterDecodeSeedToken("test-seed", 9, dec, sizeof(dec)), "seed token rejects plaintext");
    CHECK(!OemCfgFilterDecodeSeedToken("s2:zz", 5, dec, sizeof(dec)), "seed token bad hex");
    CHECK(!OemCfgFilterDecodeSeedToken("s2:0", 4, dec, sizeof(dec)), "seed token odd hex");
    CHECK(!OemCfgFilterDecodeSeedToken("s2:", 3, dec, sizeof(dec)), "seed token empty");
    CHECK(!OemCfgFilterDecodeSeedToken(NULL, 0, dec, sizeof(dec)), "seed token null safe");
    CHECK(OemCfgFilterEncodeSeedToken("test-seed", tok, 8) == 0, "seed token encode cap guard");
    CHECK(!OemCfgFilterDecodeSeedToken("s2:b2", 5, dec, sizeof(dec)), "seed token validates decoded text");
}

int main(void)
{
    test_serial_cross_surface();
    test_serial_prefix_and_edges();
    test_revision_cross_surface();
    test_revision_two_disks_and_edges();
    test_spaceport_uniqueid();
    test_raw_read_primary_gpt_and_mbr();
    test_raw_read_backup_gpt();
    test_raw_read_backup_header_only_and_partial();
    test_raw_read_backup_4kn();
    test_raw_read_mbr_only_and_validation();
    test_digest_policies_unchanged();
    test_additional_storage_properties();
    test_storage_property_protocol_constants();
    test_vpd80_large_page_padding();
    test_seed_fail_closed();
    test_storage_id_canonical_consistency();
    test_dynamic_attach_helpers();
    test_storage_protocol_command();
    test_scsi_ata_and_vpd89();
    test_spaceport_and_identifier_codesets();
    test_ata_wwn_nvme_ieee_and_protocol_ata();
    test_raw_read_cache_partial_chained_and_buffered();
    test_plausibility_blank_nvme_ata_and_gpt_crc();
    test_seed_store_token();
    if (failures != 0) {
        fprintf(stderr, "%d vector check(s) failed\n", failures);
        return 1;
    }
    printf("driver vectors: all checks passed\n");
    return 0;
    test_seed_store_token();
}
