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

int main(void)
{
    test_serial_cross_surface();
    test_revision_cross_surface();
    test_digest_policies_unchanged();
    if (failures != 0) {
        fprintf(stderr, "%d vector check(s) failed\n", failures);
        return 1;
    }
    printf("driver vectors: all checks passed\n");
    return 0;
}
