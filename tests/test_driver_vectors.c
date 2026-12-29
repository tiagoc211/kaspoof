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
    static const char kOther[] = "SCSI\\Disk&Ven_NVMe&Prod_Test";
    u8 orig[8], derived[8];
    char expLower[17];

    strcpy(g_Seed, "test-seed");

    /* Reference bytes exactly as StorageDeviceIdProperty / Get-Disk derives. */
    {
        u8 idbuf[64];
        memset(idbuf, 0, sizeof(idbuf));
        *(ULONG *)(idbuf + 0) = 1;
        *(ULONG *)(idbuf + 4) = sizeof(idbuf);
        *(ULONG *)(idbuf + 8) = 1;
        *(ULONG *)(idbuf + 12) = 1;   /* binary code set */
        *(ULONG *)(idbuf + 16) = 3;   /* NAA */
        *(USHORT *)(idbuf + 20) = 8;
        *(USHORT *)(idbuf + 22) = 24;
        hex_to_bytes(kOrigLower, orig, 8);
        memcpy(idbuf + 28, orig, 8);
        OemCfgFilterPatchIdentifierList(idbuf, sizeof(idbuf), 0);
        memcpy(derived, idbuf + 28, 8);
        CHECK(derived[0] == (u8)((orig[0] & 0xF0) | (derived[0] & 0x0F)),
              "identifier list preserves top nibble");
    }
    bytes_to_hex(derived, 8, 0, expLower);

    /* Spaceport GET_DRIVE_INFO: ASCII eui.<hex>, raw binary copy, UTF-16 copy. */
    {
        u8 buf[0x1000];
        ULONG changed, k;
        memset(buf, 0, sizeof(buf));
        memcpy(buf + 0x100, orig, 8);
        memcpy(buf + 0xCC0, "eui.", 4);
        memcpy(buf + 0xCC4, kOrigLower, 16);
        buf[0xCD4] = 0;
        for (k = 0; k < 4; ++k) {
            buf[0x400 + k * 2] = (u8)"eui."[k];
            buf[0x400 + k * 2 + 1] = 0;
        }
        for (k = 0; k < 16; ++k) {
            buf[0x400 + (4 + k) * 2] = (u8)kOrigLower[k];
            buf[0x400 + (4 + k) * 2 + 1] = 0;
        }
        strcpy((char *)buf + 0xD00, kOther);
        changed = OemCfgFilterPatchSpaceport(buf, sizeof(buf));
        CHECK(changed >= 3, "spaceport patch replaces string+utf16+raw");
        CHECK(memcmp(buf + 0xCC0, "eui.", 4) == 0, "spaceport preserves eui prefix");
        CHECK(strcmp((char *)buf + 0xCC4, expLower) == 0,
              "spaceport eui matches StorageDeviceIdProperty derivation");
        CHECK(memcmp(buf + 0x100, derived, 8) == 0,
              "spaceport raw binary copy derived");
        for (k = 0; k < 16; ++k) {
            CHECK(buf[0x400 + (4 + k) * 2] == (u8)expLower[k] &&
                  buf[0x400 + (4 + k) * 2 + 1] == 0,
                  "spaceport utf16 eui derived");
        }
        CHECK(strcmp((char *)buf + 0xD00, kOther) == 0,
              "spaceport leaves unrelated string unchanged");
    }

    /* Bare uppercase NAA identifier (SATA HDD UniqueId form). */
    {
        u8 buf[0x200];
        u8 naaDerived[8];
        char expNaaUpper[17];
        hex_to_bytes(kOrigUpper, orig, 8);
        OemCfgFilterFillBytes("uid-id", (const char *)orig, 8, naaDerived, 8);
        naaDerived[0] = (u8)((orig[0] & 0xF0) | (naaDerived[0] & 0x0F));
        bytes_to_hex(naaDerived, 8, 1, expNaaUpper);
        memset(buf, 0, sizeof(buf));
        strcpy((char *)buf + 0x80, kOrigUpper);
        CHECK(OemCfgFilterPatchSpaceport(buf, sizeof(buf)) >= 1,
              "spaceport patch bare hex");
        CHECK(strcmp((char *)buf + 0x80, expNaaUpper) == 0,
              "spaceport bare hex matches uppercase derivation");
        CHECK(expNaaUpper[0] == kOrigUpper[0], "naa top nibble preserved");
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
    test_spaceport_uniqueid();
    test_digest_policies_unchanged();
    if (failures != 0) {
        fprintf(stderr, "%d vector check(s) failed\n", failures);
        return 1;
    }
    printf("driver vectors: all checks passed\n");
    return 0;
}
