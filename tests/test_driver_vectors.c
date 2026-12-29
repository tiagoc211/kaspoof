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
    test_digest_policies_unchanged();
    test_additional_storage_properties();
    if (failures != 0) {
        fprintf(stderr, "%d vector check(s) failed\n", failures);
        return 1;
    }
    printf("driver vectors: all checks passed\n");
    return 0;
}
