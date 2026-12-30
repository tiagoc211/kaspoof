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
    static const char kExpected[] = "H7Q3X2U89069"; /* SHA-256 vector for test-seed */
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
        OemCfgFilterDerivePattern("serial", kOrig, out);
        CHECK(strcmp(out, kExpected) != 0, "serial changes with seed");
        strcpy(g_Seed, "test-seed");
    }
}

static void test_revision_cross_surface(void)
{
    char expected[OEMCFG_REVISION_LEN + 1];
    char got[64];

    strcpy(g_Seed, "test-seed");
    OemCfgFilterDeriveCanonicalRevision(expected);

    /* Descriptor ProductRevision. */
    {
        char buf[256];
        PSTORAGE_DEVICE_DESCRIPTOR desc = (PSTORAGE_DEVICE_DESCRIPTOR)buf;
        memset(buf, 0, sizeof(buf));
        desc->Version = 1;
        desc->Size = sizeof(STORAGE_DEVICE_DESCRIPTOR);
        desc->ProductRevisionOffset = 44;
        strcpy(buf + 44, "10.0.12");
        OemCfgFilterPatchDescriptor(buf, sizeof(buf));
        CHECK(strcmp(buf + 44, expected) == 0, "descriptor revision canonical");
    }

    /* NVMe Identify Controller FR (8 bytes, space padded). */
    {
        u8 nvme[4096];
        memset(nvme, ' ', sizeof(nvme));
        memcpy(nvme + 64, "1.0", 3);
        OemCfgFilterPatchNvmeIdentify(nvme, sizeof(nvme));
        memcpy(got, nvme + 64, OEMCFG_REVISION_LEN);
        got[OEMCFG_REVISION_LEN] = 0;
        CHECK(strcmp(got, expected) == 0, "nvme revision canonical");
        CHECK(nvme[64 + OEMCFG_REVISION_LEN] == ' ', "nvme revision space padded");
    }

    /* SCSI standard INQUIRY revision (4 bytes). */
    {
        u8 inq[64];
        UCHAR cdb[6] = { 0x12, 0, 0, 0, 36, 0 };
        memset(inq, ' ', sizeof(inq));
        OemCfgFilterPatchScsiInquiry(inq, sizeof(inq), cdb, sizeof(cdb));
        memcpy(got, inq + 32, OEMCFG_REVISION_LEN);
        got[OEMCFG_REVISION_LEN] = 0;
        CHECK(strcmp(got, expected) == 0, "scsi inquiry revision canonical");
    }

    /* ATA IDENTIFY firmware (8 bytes, word-swapped). */
    {
        u8 ata[512];
        char raw[32];
        memset(ata, ' ', sizeof(ata));
        OemCfgFilterAtaWriteField(ata + 46, 8, "1.0", 3);
        OemCfgFilterPatchAtaIdentify(ata, sizeof(ata));
        OemCfgFilterAtaReadField(ata + 46, 8, raw);
        trim_field(got, sizeof(got), raw, 8);
        CHECK(strcmp(got, expected) == 0, "ata firmware canonical");
    }

    /* Storage firmware info slot revision (16 bytes). */
    {
        u8 fw[24 + 32];
        memset(fw, 0, sizeof(fw));
        fw[9] = 1;
        memcpy(fw + 24 + 16, "1.0", 3);
        OemCfgFilterPatchFirmwareInfo(fw, sizeof(fw));
        CHECK(strcmp((const char *)fw + 24 + 16, expected) == 0,
              "firmware info revision canonical");
    }

    /* Changing the seed changes the canonical revision. */
    {
        char other[OEMCFG_REVISION_LEN + 1];
        strcpy(g_Seed, "other-seed");
        OemCfgFilterDeriveCanonicalRevision(other);
        CHECK(strcmp(other, expected) != 0, "revision changes with seed");
        strcpy(g_Seed, "test-seed");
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
    char expUid[64];
    u8 derived[16];

    strcpy(g_Seed, "test-seed");

    /* Get-Disk applies the printable "uid" transform to the whole UniqueId
     * run (including eui./naa. prefix); spaceport's printable UniqueId must
     * produce the identical token. */
    {
        u8 buf[0x1000];
        ULONG changed, k;
        OemCfgFilterFillDerived("uid", kEuiLower, 20, expUid, 20);
        expUid[20] = 0;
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
        CHECK(strcmp((char *)buf + 0xCC0, expUid) == 0,
              "spaceport ascii matches StorageDeviceUniqueIdProperty uid derivation");
        CHECK(buf[0xCC0] != 'e', "spaceport ascii prefix transformed with run");
        for (k = 0; k < 20; ++k) {
            CHECK(buf[0x400 + k * 2] == (u8)expUid[k] && buf[0x400 + k * 2 + 1] == 0,
                  "spaceport utf16 uid run transformed");
        }
        CHECK(memcmp(buf + 0x200, kOrigLower, 8) == 0,
              "spaceport raw copy untouched when printable uid present");
        CHECK(strcmp((char *)buf + 0xD00, kOther) == 0,
              "spaceport leaves unrelated string unchanged");
    }

    /* Bare 16-hex printable UniqueId (SATA form): whole run transformed. */
    {
        u8 buf[0x100];
        memset(buf, 0, sizeof(buf));
        strcpy((char *)buf + 0x40, kOrigUpper);
        OemCfgFilterFillDerived("uid", kOrigUpper, 16, expUid, 16);
        expUid[16] = 0;
        CHECK(OemCfgFilterPatchSpaceport(buf, sizeof(buf)) >= 1,
              "spaceport bare hex printable transformed");
        CHECK(strcmp((char *)buf + 0x40, expUid) == 0,
              "spaceport bare hex matches uid derivation");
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

        /* ProtocolSpecific wrapper chooses CNS=0 (namespace) vs CNS=1. */
        {
            u8 desc[8 + 40 + 128];
            memset(desc, 0, sizeof(desc));
            desc[8 + 0] = 2;  /* ProtocolTypeNvme */
            desc[8 + 4] = 1;  /* NVMeDataTypeIdentify */
            desc[8 + 8] = 0;  /* CNS namespace */
            desc[8 + 16] = 40; /* ProtocolDataOffset */
            desc[8 + 20] = 128; /* ProtocolDataLength */
            memcpy(desc + 8 + 40, ns, 128);
            OemCfgFilterPatchProtocolSpecific(desc, sizeof(desc));
            CHECK(memcmp(desc + 8 + 40 + 104, nguidOrig, 16) != 0,
                  "protocol specific nvme namespace patched");
        }
    }
}

int main(void)
{
    test_serial_cross_surface();
    test_revision_cross_surface();
    test_spaceport_uniqueid();
    test_raw_read_primary_gpt_and_mbr();
    test_raw_read_backup_gpt();
    test_raw_read_backup_header_only_and_partial();
    test_raw_read_backup_4kn();
    test_raw_read_mbr_only_and_validation();
    test_digest_policies_unchanged();
    test_additional_storage_properties();
    if (failures != 0) {
        fprintf(stderr, "%d vector check(s) failed\n", failures);
        return 1;
    }
    printf("driver vectors: all checks passed\n");
    return 0;
}
