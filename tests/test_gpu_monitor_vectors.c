/* Host-side vectors for the live GPU/monitor kernel layer (v5.1).
 * Compiled by tests/test_gpu_live_monitor_contract.py with OEMCFG_HOST_TEST. */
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

static const u8 kEdidOrig[128] = { 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x06, 0xAF, 0xED, 0x23, 0x00, 0x00, 0x00, 0x00, 0x00, 0x1C, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x3A, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x1D, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xC9 };
static const u8 kEdidExpected[128] = { 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x4D, 0x10, 0xAA, 0x7F, 0x5E, 0x38, 0x1E, 0xDE, 0x1B, 0x21, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x3A, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x1D, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xFC, 0x00, 0x53, 0x48, 0x50, 0x37, 0x46, 0x41, 0x41, 0x0A, 0x20, 0x20, 0x20, 0x20, 0x20, 0x00, 0x00, 0x00, 0xFF, 0x00, 0x30, 0x42, 0x42, 0x5A, 0x30, 0x39, 0x59, 0x32, 0x43, 0x42, 0x0A, 0x20, 0x20, 0x00, 0xF8 };

static void test_gpu_uuid_derivation(void)
{
    char out[40];
    strcpy(g_Seed, "seed-a");
    OemCfgFilterDeriveGpuUuidCanonical("4f91f58f-f3ea-d414-d4ce-faf587c5c4d4", 0, out);
    CHECK(strcmp(out, "1269e37d-4e29-5320-859b-88e39ac45b43") == 0, "gpu uuid canonical golden");
    CHECK(out[14] == '5' && (out[19] == '8' || out[19] == '9' || out[19] == 'a' || out[19] == 'b'),
          "gpu uuid canonical v5 shape");
    CHECK(strlen(out) == 36, "gpu uuid canonical length");
    {
        char other[40];
        strcpy(g_Seed, "seed-b");
        OemCfgFilterDeriveGpuUuidCanonical("4f91f58f-f3ea-d414-d4ce-faf587c5c4d4", 0, other);
        CHECK(strcmp(out, other) != 0, "gpu uuid seed separated");
        strcpy(g_Seed, "seed-a");
    }
    {
        char buf[256];
        strcpy(buf, "prefix GPU-4f91f58f-f3ea-d414-d4ce-faf587c5c4d4 suffix");
        CHECK(OemCfgFilterRewriteGpuUuidTokensAscii(buf, (ULONG)strlen(buf)) != 0,
              "gpu uuid token ascii rewrite");
        CHECK(strstr(buf, "GPU-1269e37d-4e29-5320-859b-88e39ac45b43") != NULL,
              "gpu uuid token ascii golden");
        CHECK(strstr(buf, "prefix ") == buf && strstr(buf, " suffix") != NULL,
              "gpu uuid token boundaries preserved");
    }
    {
        WCHAR wbuf[64];
        const char *src = "GPU-4f91f58f-f3ea-d414-d4ce-faf587c5c4d4";
        ULONG i, n = (ULONG)strlen(src);
        for (i = 0; i <= n; ++i) wbuf[i] = (WCHAR)(unsigned char)src[i];
        CHECK(OemCfgFilterRewriteGpuUuidTokensWide(wbuf, n) != 0, "gpu uuid token wide rewrite");
        CHECK(wbuf[0] == 'G' && wbuf[4] == '1' && wbuf[40] == 0, "gpu uuid wide golden prefix");
    }
    {
        char bad[64] = "GPU-not-a-uuid";
        CHECK(OemCfgFilterRewriteGpuUuidTokensAscii(bad, (ULONG)strlen(bad)) == 0 &&
              strcmp(bad, "GPU-not-a-uuid") == 0, "gpu uuid malformed no-op");
    }
}

static void test_gpu_board_serial(void)
{
    char out[128];
    strcpy(g_Seed, "seed-a");
    OemCfgFilterDeriveBoardSerial("N1234567890", out, sizeof(out));
    CHECK(strcmp(out, "V9878606555") == 0, "gpu board serial golden");
    OemCfgFilterDeriveBoardSerial("N1234567890", out, sizeof(out));
    CHECK(strcmp(out, "V9878606555") == 0, "gpu board serial deterministic");
    OemCfgFilterDeriveBoardSerial("ABC-12345", out, sizeof(out));
    CHECK(strcmp(out, "ABC-14152") == 0 && strlen(out) == 9 && out[3] == '-',
          "gpu board serial format preserved");
    strcpy(g_Seed, "seed-b");
    OemCfgFilterDeriveBoardSerial("N1234567890", out, sizeof(out));
    CHECK(strcmp(out, "V9878606555") != 0, "gpu board serial seed separated");
    strcpy(g_Seed, "seed-a");
    OemCfgFilterDeriveBoardSerial("", out, sizeof(out));
    CHECK(out[0] == 0, "gpu board serial empty no-op");
}

static void test_monitor_edid_and_ids(void)
{
    u8 der[128];
    char out[16];
    strcpy(g_Seed, "seed-a");
    CHECK(OemCfgFilterDeriveMonitorEdidBlock(kEdidOrig, der) == 1, "monitor edid derive accepted");
    CHECK(memcmp(der, kEdidExpected, 128) == 0, "monitor edid block golden");
    CHECK(der[127] == kEdidExpected[127], "monitor edid checksum golden");
    {
        unsigned int sum = 0;
        int i;
        for (i = 0; i < 128; ++i) sum += der[i];
        CHECK((sum % 256) == 0, "monitor edid checksum valid");
    }
    {
        u8 not_edid[128];
        memset(not_edid, 0xAA, sizeof(not_edid));
        CHECK(OemCfgFilterDeriveMonitorEdidBlock(not_edid, der) == 0,
              "monitor edid invalid header rejected");
    }
    {
        u8 ext[256];
        memcpy(ext, kEdidOrig, 128);
        memset(ext + 128, 0x5A, 128);
        CHECK(OemCfgFilterPatchMonitorEdidBuffer(ext, sizeof(ext)) == 1,
              "monitor edid buffer patch");
        CHECK(memcmp(ext, kEdidExpected, 128) == 0, "monitor edid buffer block0");
        CHECK(ext[128] == 0x5A && ext[255] == 0x5A, "monitor edid extension untouched");
        CHECK(OemCfgFilterPatchMonitorEdidBuffer(ext, sizeof(ext)) == 0,
              "monitor edid buffer idempotent");
    }
    {
        /* Numeric and 0xFF text serials change together (existing descriptor). */
        u8 osrc[128], oder[128];
        memcpy(osrc, kEdidOrig, 128);
        osrc[12] = 0x78; osrc[13] = 0x56; osrc[14] = 0x34; osrc[15] = 0x12;
        OemCfgFilterBuildEdidTextDescriptor(osrc + 0x5A, 0xFF, "ABC12345");
        osrc[127] = 0;
        {
            unsigned int sm = 0;
            int z;
            for (z = 0; z < 127; ++z) sm += osrc[z];
            osrc[127] = (u8)((256 - (sm % 256)) % 256);
        }
        CHECK(OemCfgFilterDeriveMonitorEdidBlock(osrc, oder) == 1, "monitor serialpair derive");
        CHECK(memcmp(oder + 12, osrc + 12, 4) != 0, "monitor serialpair numeric changed");
        CHECK(memcmp(oder + 0x5A, osrc + 0x5A, 18) != 0, "monitor serialpair text changed");
        {
            unsigned int sm = 0;
            int z;
            for (z = 0; z < 128; ++z) sm += oder[z];
            CHECK((sm % 256) == 0, "monitor serialpair checksum");
        }
    }
    strcpy(out, "DISPLAY\\AUO23ED");
    CHECK(OemCfgFilterRewriteMonitorIdAscii(out, (ULONG)strlen(out)) != 0, "monitor id ascii patch");
    CHECK(strcmp(out, "DISPLAY\\SHP7FAA") == 0, "monitor id ascii golden");
    strcpy(out, "MONITOR\\AUO23ED");
    CHECK(OemCfgFilterRewriteMonitorIdAscii(out, (ULONG)strlen(out)) != 0, "monitor id monitor prefix");
    CHECK(strcmp(out, "MONITOR\\SHP7FAA") == 0, "monitor id monitor golden");
    {
        WCHAR wbuf[32];
        const char *src = "DISPLAY\\AUO23ED";
        ULONG i, n = (ULONG)strlen(src);
        for (i = 0; i <= n; ++i) wbuf[i] = (WCHAR)(unsigned char)src[i];
        CHECK(OemCfgFilterRewriteMonitorIdWide(wbuf, n) != 0, "monitor id wide patch");
        CHECK(wbuf[8] == (WCHAR)'S' && wbuf[14] == (WCHAR)'A', "monitor id wide golden");
    }
    strcpy(out, "DISPLAY\\notid");
    CHECK(OemCfgFilterRewriteMonitorIdAscii(out, (ULONG)strlen(out)) == 0 &&
          strcmp(out, "DISPLAY\\notid") == 0, "monitor id malformed no-op");
}

static void test_gpu_map_and_live_buffer(void)
{
    char buf[512];
    WCHAR wbuf[128];
    u8 bin[40];
    const u8 origUuid[16] = {0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15};
    const u8 derUuid[16] = {16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31};
    ULONG i, n;
    strcpy(g_Seed, "seed-a");
    memset(&g_GpuMap, 0, sizeof(g_GpuMap));
    g_GpuMap.Count = 3;
    g_GpuMap.Entries[0].Kind = OEMCFG_GPU_MAP_KIND_TEXT;
    strcpy((char *)g_GpuMap.Entries[0].Orig, "N1234567890");
    strcpy((char *)g_GpuMap.Entries[0].Derived, "V9878606555");
    g_GpuMap.Entries[0].OrigLen = 11;
    g_GpuMap.Entries[0].DerivedLen = 11;
    g_GpuMap.Entries[1].Kind = OEMCFG_GPU_MAP_KIND_UUID;
    memcpy(g_GpuMap.Entries[1].Orig, origUuid, 16);
    memcpy(g_GpuMap.Entries[1].Derived, derUuid, 16);
    g_GpuMap.Entries[1].OrigLen = 16;
    g_GpuMap.Entries[1].DerivedLen = 16;
    g_GpuMap.Entries[2].Kind = OEMCFG_GPU_MAP_KIND_PCI;
    strcpy((char *)g_GpuMap.Entries[2].Orig, "PCI\\VEN_10DE&DEV_1C03&SUBSYS_000010DE&REV_A1");
    strcpy((char *)g_GpuMap.Entries[2].Derived, "PCI\\VEN_10DE&DEV_1F08&SUBSYS_1F0810DE&REV_A1");
    g_GpuMap.Entries[2].OrigLen = (ULONG)strlen((char *)g_GpuMap.Entries[2].Orig);
    g_GpuMap.Entries[2].DerivedLen = (ULONG)strlen((char *)g_GpuMap.Entries[2].Derived);

    strcpy(buf, "serial N1234567890 GPU-4f91f58f-f3ea-d414-d4ce-faf587c5c4d4 DISPLAY\\AUO23ED");
    CHECK(OemCfgFilterPatchGpuLiveBuffer((u8 *)buf, (ULONG)strlen(buf)) != 0,
          "gpu live buffer text patch");
    CHECK(strstr(buf, "serial V9878606555") == buf, "gpu live buffer serial map");
    CHECK(strstr(buf, "GPU-1269e37d-4e29-5320-859b-88e39ac45b43") != NULL,
          "gpu live buffer uuid token");
    CHECK(strstr(buf, "DISPLAY\\SHP7FAA") != NULL, "gpu live buffer monitor id");
    CHECK(OemCfgFilterPatchGpuLiveBuffer((u8 *)buf, (ULONG)strlen(buf)) == 0,
          "gpu live buffer idempotent");

    memset(bin, 0xCC, sizeof(bin));
    memcpy(bin + 4, origUuid, 16);
    CHECK(OemCfgFilterPatchGpuLiveBuffer(bin, sizeof(bin)) != 0, "gpu live buffer binary uuid");
    CHECK(memcmp(bin + 4, derUuid, 16) == 0 && bin[0] == 0xCC && bin[20] == 0xCC,
          "gpu live buffer binary uuid map bounds");

    strcpy(buf, "prefix PCI\\VEN_10DE&DEV_1C03&SUBSYS_000010DE&REV_A1 suffix");
    CHECK(OemCfgFilterPatchGpuLiveBuffer((u8 *)buf, (ULONG)strlen(buf)) != 0,
          "gpu live buffer pci text map");
    CHECK(strstr(buf, "PCI\\VEN_10DE&DEV_1F08&SUBSYS_1F0810DE&REV_A1") != NULL,
          "gpu live buffer pci text golden");

    {
        const char *src = "serial N1234567890";
        n = (ULONG)strlen(src);
        memset(wbuf, 0, sizeof(wbuf));
        for (i = 0; i <= n; ++i) wbuf[i] = (WCHAR)(unsigned char)src[i];
        CHECK(OemCfgFilterPatchGpuLiveBuffer((u8 *)wbuf, (n + 1) * 2) != 0,
              "gpu live buffer wide map patch");
        CHECK(wbuf[7] == (WCHAR)'V' && wbuf[17] == (WCHAR)'5', "gpu live buffer wide golden");
    }
}

static void test_pci_config_patch(void)
{
    u8 cfg[256];
    u8 part[4];
    int i;
    strcpy(g_Seed, "seed-a");
    memset(&g_GpuMap, 0, sizeof(g_GpuMap));
    g_GpuMap.Count = 1;
    g_GpuMap.Entries[0].Kind = OEMCFG_GPU_MAP_KIND_PCI;
    strcpy((char *)g_GpuMap.Entries[0].Orig, "PCI\\VEN_10DE&DEV_1C03&SUBSYS_000010DE&REV_A1");
    strcpy((char *)g_GpuMap.Entries[0].Derived, "PCI\\VEN_10DE&DEV_1F08&SUBSYS_1F0810DE&REV_A1");
    g_GpuMap.Entries[0].OrigLen = (ULONG)strlen((char *)g_GpuMap.Entries[0].Orig);
    g_GpuMap.Entries[0].DerivedLen = (ULONG)strlen((char *)g_GpuMap.Entries[0].Derived);
    memset(cfg, 0, sizeof(cfg));
    cfg[0] = 0xDE; cfg[1] = 0x10; cfg[2] = 0x03; cfg[3] = 0x1C;
    cfg[8] = 0xA1;
    cfg[0x2C] = 0x00; cfg[0x2D] = 0x00; cfg[0x2E] = 0xDE; cfg[0x2F] = 0x10;
    cfg[0x34] = 0x77;
    CHECK(OemCfgFilterPatchPciConfigRead(0xFFFFFFFFu, cfg, sizeof(cfg), 0) != 0,
          "pci config auto match patched");
    CHECK(cfg[2] == 0x08 && cfg[3] == 0x1F, "pci config device id patched");
    CHECK(cfg[0] == 0xDE && cfg[1] == 0x10, "pci config vendor preserved");
    CHECK(cfg[8] == 0xA1, "pci config revision preserved when same");
    CHECK(cfg[0x2C] == 0x08 && cfg[0x2D] == 0x1F && cfg[0x2E] == 0xDE && cfg[0x2F] == 0x10,
          "pci config subsys patched");
    CHECK(cfg[0x34] == 0x77, "pci config unrelated bytes unchanged");
    CHECK(OemCfgFilterPatchPciConfigRead(0xFFFFFFFFu, cfg, sizeof(cfg), 0) == 0,
          "pci config idempotent");
    part[0] = 0x00; part[1] = 0x00; part[2] = 0xDE; part[3] = 0x10;
    CHECK(OemCfgFilterPatchPciConfigRead(0, part, 4, 0x2C) != 0, "pci config partial offset patched");
    CHECK(part[0] == 0x08 && part[1] == 0x1F && part[2] == 0xDE && part[3] == 0x10,
          "pci config partial bytes golden");
    {
        u8 wrong[8] = {0x34, 0x12, 0x78, 0x56, 0, 0, 0, 0};
        CHECK(OemCfgFilterPatchPciConfigRead(0xFFFFFFFFu, wrong, 8, 0) == 0,
              "pci config other device unchanged");
    }
    {
        u8 far[4] = {0, 0, 0, 0};
        CHECK(OemCfgFilterPatchPciConfigRead(0, far, 4, 0x100) == 0, "pci config high offset noop");
    }
    for (i = 0; i < 4; ++i) {
        CHECK(cfg[16 + i] == 0, "pci config untouched config body");
    }
    memset(&g_GpuMap, 0, sizeof(g_GpuMap));
}

int main(void)
{
    test_gpu_uuid_derivation();
    test_gpu_board_serial();
    test_monitor_edid_and_ids();
    test_gpu_map_and_live_buffer();
    test_pci_config_patch();
    if (failures) {
        fprintf(stderr, "%d live gpu/monitor vector(s) failed\n", failures);
        return 1;
    }
    printf("live gpu/monitor vectors: all checks passed\n");
    return 0;
}
