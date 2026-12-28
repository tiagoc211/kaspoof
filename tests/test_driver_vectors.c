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
    test_digest_policies_unchanged();
    if (failures != 0) {
        fprintf(stderr, "%d vector check(s) failed\n", failures);
        return 1;
    }
    printf("driver vectors: all checks passed\n");
    return 0;
}
