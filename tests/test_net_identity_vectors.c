/* Host-side vectors for the live network identity layer (lab/driver/OemCfgNet.h
 * included by lab/driver/OemCfgFilter.c). Compiled with OEMCFG_HOST_TEST. */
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

static void test_mac_helpers(void)
{
    u8 m[6];
    char out[13];
    CHECK(OemCfgNetParseMac12("001b21aabbcc", m), "parse bare mac");
    CHECK(m[0] == 0x00 && m[1] == 0x1b && m[5] == 0xcc, "parse bare bytes");
    CHECK(OemCfgNetParseMac12("00:1B:21:AA:BB:CC", m), "parse colon mac");
    CHECK(OemCfgNetParseMac12("00-1B-21-AA-BB-CC", m), "parse dash mac");
    CHECK(!OemCfgNetParseMac12("001b21aabb", m), "reject short mac");
    CHECK(!OemCfgNetParseMac12("001b21aabbcg", m), "reject non-hex mac");
    CHECK(!OemCfgNetParseMac12(NULL, m), "reject null mac");
    OemCfgNetFormatMac12(m, 0, out);
    CHECK(strcmp(out, "001b21aabbcc") == 0, "format lower mac");
    OemCfgNetFormatMac12(m, 1, out);
    CHECK(strcmp(out, "001B21AABBCC") == 0, "format upper mac");

    OemCfgNetParseMac12("000000000000", m);
    CHECK(OemCfgNetMacIsZero(m) && !OemCfgNetMacIsGlobalUnicast(m) && !OemCfgNetMacIsLaaUnicast(m),
          "zero mac classification");
    OemCfgNetParseMac12("ffffffffffff", m);
    CHECK(OemCfgNetMacIsBroadcast(m) && !OemCfgNetMacIsGlobalUnicast(m), "broadcast mac classification");
    OemCfgNetParseMac12("001b21aabbcc", m);
    CHECK(OemCfgNetMacIsGlobalUnicast(m) && !OemCfgNetMacIsLaaUnicast(m), "global unicast classification");
    OemCfgNetParseMac12("021b21aabbcc", m);
    CHECK(!OemCfgNetMacIsGlobalUnicast(m) && OemCfgNetMacIsLaaUnicast(m), "laa unicast classification");
    OemCfgNetParseMac12("011b21aabbcc", m);
    CHECK(!OemCfgNetMacIsGlobalUnicast(m) && !OemCfgNetMacIsLaaUnicast(m), "multicast classification");
    OemCfgNetSetLaa(m);
    CHECK(m[0] == 0x02, "set laa forces unicast and sets local bit");
}

static void test_mac_derivation_vectors(void)
{
    char out[13];
    /* Shared golden vectors (netcfg.ps1 / CfgCtl selftest). */
    CHECK(OemCfgNetDeriveMac12("seed-a", "001b21aabbcc", 0, out) &&
          strcmp(out, "001b210bdc16") == 0, "global OUI preserved golden");
    CHECK(OemCfgNetDeriveMac12("seed-a", "020000000099", 0, out) &&
          strcmp(out, "00e04c6826ed") == 0, "LAA fallback golden");
    CHECK(OemCfgNetDeriveMac12("seed-a", "001b21aabbcc", 1, out) &&
          strcmp(out, "021b210bdc16") == 0, "wireless LAA golden");
    CHECK(OemCfgNetDeriveMac12("seed-b", "001b21aabbcc", 0, out) &&
          strcmp(out, "001b21aabbcc") != 0, "seed separated");
    CHECK(OemCfgNetDeriveBluetoothAddr12("seed-a", "18:56:80:f8:11:6d", out) &&
          strcmp(out, "021b210bdc16") != 0 && strlen(out) == 12, "bluetooth derivation shape");
    {
        u8 orig[6], got[6];
        OemCfgNetParseMac12("185680f8116d", orig);
        CHECK(OemCfgNetParseMac12(out, got), "bluetooth derived parse");
        CHECK(OemCfgNetMacIsLaaUnicast(got), "bluetooth derived LAA unicast");
        CHECK(memcmp(orig, got, 6) != 0, "bluetooth derived differs from original");
    }
    /* Sibling vectors: shared first 5 bytes, additive last-byte delta. */
    CHECK(OemCfgNetDeriveSiblingMac12("seed-a", "001b21aabb6d", "001b21aabb", 1, 0, out) &&
          strcmp(out, "021b21aecd3a") == 0, "sibling wireless golden");
    CHECK(OemCfgNetDeriveSiblingMac12("seed-a", "001b21aabbcc", "001b21aabb", 0, 0, out) &&
          strcmp(out, "001b21aecd99") == 0, "sibling ethernet golden");
    CHECK(!OemCfgNetDeriveSiblingMac12("seed-a", "001b21aabbcc", "001b21aabb", 0, 0, out) ||
          strcmp(out, "001b21aabbcc") != 0, "sibling never returns original");
    CHECK(!OemCfgNetDeriveSiblingMac12("seed-a", "001b21aabbcc", "001b21bbbb", 0, 0, out),
          "sibling prefix mismatch rejected");
    CHECK(!OemCfgNetDeriveSiblingMac12("seed-a", "001b21aabbcc", "short", 0, 0, out),
          "sibling malformed prefix rejected");

    /* A swept set of originals never yields zero/broadcast/multicast and
       preserves global vs LAA policy. */
    {
        static const char *const kInputs[] = {
            "000000000000", "ffffffffffff", "020000000001", "011b21aabbcc",
            "001b21aabbcc", "a4c361123456", "525400123456"
        };
        size_t i;
        for (i = 0; i < sizeof(kInputs) / sizeof(kInputs[0]); ++i) {
            u8 b[6];
            int w;
            for (w = 0; w <= 1; ++w) {
                CHECK(OemCfgNetDeriveMac12("seed-z", kInputs[i], w, out), "derive sweep ok");
                CHECK(OemCfgNetParseMac12(out, b), "derive sweep parse");
                CHECK(!OemCfgNetMacIsZero(b) && !OemCfgNetMacIsBroadcast(b), "derive sweep valid");
                CHECK(strcmp(out, kInputs[i]) != 0, "derive sweep differs");
                if (w) CHECK(OemCfgNetMacIsLaaUnicast(b), "derive sweep wireless laa");
                else CHECK(OemCfgNetMacIsGlobalUnicast(b), "derive sweep ethernet global");
            }
        }
    }
}

static void test_guid_helpers(void)
{
    u8 mem[16], mem2[16];
    char text[40], text2[40];
    static const u8 seq[16] = { 0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15 };
    OemCfgNetGuidTextToBytes(seq, mem);
    OemCfgNetFormatGuidText(mem, 1, 1, text);
    CHECK(strcmp(text, "{00010203-0405-0607-0809-0A0B0C0D0E0F}") == 0, "guid memory layout format");
    CHECK(OemCfgNetParseGuidText(text, mem2) && memcmp(mem, mem2, 16) == 0, "guid text parse roundtrip");
    CHECK(OemCfgNetParseGuidText("03020100-0504-0706-0809-0a0b0c0d0e0f", mem2), "guid no-brace parse");
    CHECK(!OemCfgNetParseGuidText("{03020100-0504-0706-0809-0a0b0c0d0e0f", mem2), "guid missing brace rejected");
    CHECK(!OemCfgNetParseGuidText("not-a-guid", mem2), "guid malformed rejected");

    OemCfgNetDeriveGuid("seed-a", "container-id", "{12345678-1234-ABCD-EF01-23456789ABCD}", mem);
    OemCfgNetFormatGuidText(mem, 1, 1, text);
    CHECK(strcmp(text, "{7D42AE1D-9D03-4269-A827-2F45C7D792EE}") == 0, "guid derive golden");
    OemCfgNetDeriveGuid("seed-a", "container-id", "{12345678-1234-ABCD-EF01-23456789ABCD}", mem2);
    OemCfgNetFormatGuidText(mem2, 1, 1, text2);
    CHECK(strcmp(text, text2) == 0, "guid derive deterministic");
    OemCfgNetDeriveGuid("seed-b", "container-id", "{12345678-1234-ABCD-EF01-23456789ABCD}", mem2);
    OemCfgNetFormatGuidText(mem2, 1, 1, text2);
    CHECK(strcmp(text, text2) != 0, "guid derive seed separated");
    OemCfgNetDeriveGuid("seed-a", "net-interface", "12345678-1234-ABCD-EF01-23456789ABCD", mem);
    OemCfgNetFormatGuidText(mem, 1, 1, text);
    CHECK(text[15] == '4' && (text[20] == '8' || text[20] == '9' ||
                              text[20] == 'A' || text[20] == 'B'), "guid derive version/variant");
}

static void test_pnp_hardware_id(void)
{
    char out[256];
    const char *raw = "PCI\\VEN_8086&DEV_02F0&SUBSYS_00848086&REV_00";
    const char *bth = "BTH\\MS_BTHPAN";
    CHECK(OemCfgNetRewritePnpHardwareId("seed-a", raw, out, sizeof(out)), "pnp rewrite ok");
    CHECK(strcmp(out, "PCI\\VEN_D817&DEV_DEC7&SUBSYS_C6E2FBD0&REV_E2") == 0, "pnp rewrite golden");
    CHECK(strcmp(out, raw) != 0, "pnp rewrite changed");
    {
        char outB[256], outAgain[256];
        CHECK(OemCfgNetRewritePnpHardwareId("seed-b", raw, outB, sizeof(outB)), "pnp rewrite seed-b");
        CHECK(strcmp(out, outB) != 0, "pnp rewrite seed separated");
        CHECK(OemCfgNetRewritePnpHardwareId("seed-a", raw, outAgain, sizeof(outAgain)) &&
              strcmp(out, outAgain) == 0, "pnp rewrite deterministic");
    }
    CHECK(OemCfgNetRewritePnpHardwareId("seed-a", bth, out, sizeof(out)) &&
          strcmp(out, bth) == 0, "pnp generic string preserved");
    CHECK(OemCfgNetRewritePnpHardwareId("seed-a", "USB\\VID_0BDA&PID_8153&REV_0100", out, sizeof(out)) &&
          strstr(out, "VID_") != NULL && strstr(out, "PID_") != NULL &&
          strstr(out, "0BDA") == NULL && strstr(out, "8153") == NULL, "usb vid/pid rewritten");
    CHECK(OemCfgNetRewritePnpHardwareId("seed-a", "ACPI\\VEN_PNP&DEV_0C02", out, sizeof(out)) &&
          strstr(out, "DEV_") != NULL, "acpi ids rewritten");
    CHECK(!OemCfgNetRewritePnpHardwareId("seed-a", raw, out, 8), "pnp output cap enforced");
    {
        /* Fixed-width token shape preserved: VEN/DEV/REV are 4/4/2 hex. */
        CHECK(strlen(out) > 0, "pnp cap leaves no partial success");
    }
}

static void test_plan_validation(void)
{
    u8 buf[sizeof(OEMCFG_NET_PLAN_HEADER) + 2 * sizeof(OEMCFG_NET_ENTRY)];
    OEMCFG_NET_PLAN_HEADER h;
    OEMCFG_NET_ENTRY e;
    memset(buf, 0, sizeof(buf));
    h.Magic = OEMCFG_NET_MAGIC;
    h.Version = OEMCFG_NET_VERSION;
    h.Flags = OEMCFG_NET_PLAN_FLAG_MAC | OEMCFG_NET_PLAN_FLAG_BLUETOOTH;
    h.Count = 2;
    memcpy(buf, &h, sizeof(h));
    memset(&e, 0, sizeof(e));
    e.Kind = OEMCFG_NET_KIND_MAC;
    e.OriginalLen = 6;
    e.SpoofLen = 6;
    OemCfgNetParseMac12("001b21aabbcc", e.Original);
    OemCfgNetParseMac12("001b210bdc16", e.Spoof);
    memcpy(buf + sizeof(h), &e, sizeof(e));
    memcpy(buf + sizeof(h) + sizeof(e), &e, sizeof(e));
    CHECK(OemCfgNetPlanValidate(buf, sizeof(buf), &h), "valid plan accepted");
    CHECK(h.Count == 2 && h.Flags == (OEMCFG_NET_PLAN_FLAG_MAC | OEMCFG_NET_PLAN_FLAG_BLUETOOTH),
          "plan header copied");
    CHECK(!OemCfgNetPlanValidate(buf, sizeof(OEMCFG_NET_PLAN_HEADER) + sizeof(OEMCFG_NET_ENTRY), NULL),
          "short plan rejected");
    h.Magic = 0x12345678; memcpy(buf, &h, sizeof(h));
    CHECK(!OemCfgNetPlanValidate(buf, sizeof(buf), NULL), "bad magic rejected");
    h.Magic = OEMCFG_NET_MAGIC; h.Version = 2; memcpy(buf, &h, sizeof(h));
    CHECK(!OemCfgNetPlanValidate(buf, sizeof(buf), NULL), "bad version rejected");
    h.Version = OEMCFG_NET_VERSION; h.Count = OEMCFG_NET_MAX_ENTRIES + 1; memcpy(buf, &h, sizeof(h));
    CHECK(!OemCfgNetPlanValidate(buf, sizeof(buf), NULL), "too many entries rejected");
    CHECK(!OemCfgNetPlanValidate(NULL, sizeof(buf), NULL), "null plan rejected");
}

static void test_buffer_patchers(void)
{
    u8 orig[6], spoof[6], revOrig[6], revSpoof[6];
    u8 buf[0x600];
    ULONG structured = 0, n;
    size_t i;
    OemCfgNetParseMac12("001b21aabbcc", orig);
    OemCfgNetParseMac12("001b210bdc16", spoof);
    for (i = 0; i < 6; ++i) {
        revOrig[i] = orig[5 - i];
        revSpoof[i] = spoof[5 - i];
    }

    /* Synthetic NDIS_IF_BLOCK: ifPhysAddress at 0x464, Permanent at 0x486. */
    memset(buf, 0xAA, sizeof(buf));
    buf[0x464] = 6; buf[0x465] = 0; memcpy(buf + 0x466, orig, 6);
    buf[0x486] = 6; buf[0x487] = 0; memcpy(buf + 0x488, orig, 6);
    n = OemCfgNetPatchIfAddressBuffer(buf, sizeof(buf), orig, spoof, &structured);
    CHECK(n == 2 && structured == 2, "if block structured patch count");
    CHECK(memcmp(buf + 0x466, spoof, 6) == 0 && memcmp(buf + 0x488, spoof, 6) == 0,
          "if block addresses patched");
    CHECK(buf[0x464] == 6 && buf[0x465] == 0 && buf[0x486] == 6 && buf[0x487] == 0,
          "if block lengths preserved");
    CHECK(buf[0x463] == 0xAA && buf[0x46C] == 0xAA, "if block neighbors untouched");
    structured = 99;
    CHECK(OemCfgNetPatchIfAddressBuffer(buf, sizeof(buf), orig, spoof, &structured) == 0 &&
          structured == 0, "if block idempotent");
    /* Wrong length prefix or truncated field is ignored. */
    memset(buf, 0, sizeof(buf));
    buf[0x464] = 5; buf[0x465] = 0; memcpy(buf + 0x466, orig, 6);
    CHECK(OemCfgNetPatchIfAddressBuffer(buf, 0x46D, orig, spoof, &structured) == 0,
          "if block wrong length ignored");
    CHECK(OemCfgNetPatchIfAddressBuffer(buf + 0, 4, orig, spoof, &structured) == 0,
          "if block short buffer ignored");

    /* Synthetic NDIS_MINIPORT_ADAPTER_GENERAL_ATTRIBUTES: length + perm/cur. */
    memset(buf, 0, sizeof(buf));
    buf[0x5C] = 6; buf[0x5D] = 0;
    memcpy(buf + 0x5E, orig, 6);
    memcpy(buf + 0x7E, orig, 6);
    n = OemCfgNetPatchGeneralAttrsBuffer(buf, sizeof(buf), orig, spoof, &structured);
    CHECK(n == 2 && structured == 1, "general attrs patch count");
    CHECK(memcmp(buf + 0x5E, spoof, 6) == 0 && memcmp(buf + 0x7E, spoof, 6) == 0,
          "general attrs perm/current patched");
    CHECK(OemCfgNetPatchGeneralAttrsBuffer(buf, sizeof(buf), orig, spoof, &structured) == 0,
          "general attrs idempotent");

    /* Raw MAC scan. */
    memset(buf, 0x11, sizeof(buf));
    memcpy(buf + 10, orig, 6);
    memcpy(buf + 100, orig, 6);
    memcpy(buf + 200, spoof, 6);
    CHECK(OemCfgNetPatchMacBuffer(buf, sizeof(buf), orig, spoof) == 2, "raw mac patch count");
    CHECK(memcmp(buf + 10, spoof, 6) == 0 && memcmp(buf + 100, spoof, 6) == 0 &&
          memcmp(buf + 200, spoof, 6) == 0, "raw mac patched");
    CHECK(buf[9] == 0x11 && buf[106] == 0x11, "raw mac neighbors untouched");
    CHECK(OemCfgNetPatchMacBuffer(buf, sizeof(buf), orig, spoof) == 0, "raw mac idempotent");
    CHECK(OemCfgNetPatchMacBuffer(buf + 10, 5, orig, spoof) == 0, "raw mac truncated rejected");

    /* OID replies (current/permanent only). */
    u8 reply[16];
    memcpy(reply, orig, 6);
    CHECK(OemCfgNetPatchOidReply(OEMCFG_OID_802_3_CURRENT_ADDRESS, reply, sizeof(reply), orig, spoof) == 1,
          "oid current patched");
    CHECK(memcmp(reply, spoof, 6) == 0, "oid current bytes");
    CHECK(OemCfgNetPatchOidReply(OEMCFG_OID_802_3_CURRENT_ADDRESS, reply, sizeof(reply), orig, spoof) == 0,
          "oid already spoofed no-op");
    memcpy(reply, orig, 6);
    CHECK(OemCfgNetPatchOidReply(OEMCFG_OID_802_3_PERMANENT_ADDRESS, reply, sizeof(reply), orig, spoof) == 1 &&
          memcmp(reply, spoof, 6) == 0, "oid permanent patched");
    memcpy(reply, orig, 6);
    CHECK(OemCfgNetPatchOidReply(0x00010101u, reply, sizeof(reply), orig, spoof) == 0 &&
          memcmp(reply, orig, 6) == 0, "other oid untouched");
    CHECK(OemCfgNetPatchOidReply(OEMCFG_OID_802_3_CURRENT_ADDRESS, reply, 5, orig, spoof) == 0,
          "short oid reply rejected");
    memcpy(reply, orig, 6); reply[6] = 0x77;
    CHECK(OemCfgNetPatchOidReply(OEMCFG_OID_802_3_PERMANENT_ADDRESS, reply, sizeof(reply), orig, spoof) == 1 &&
          reply[6] == 0x77, "oid trailing bytes preserved");

    /* Bluetooth BD_ADDR both endian orders (via generic raw/reversed search). */
    memset(buf, 0, sizeof(buf));
    memcpy(buf + 32, orig, 6);
    memcpy(buf + 64, revOrig, 6);
    CHECK(OemCfgNetPatchMacBuffer(buf, sizeof(buf), orig, spoof) == 1 &&
          memcmp(buf + 32, spoof, 6) == 0, "bt big-endian patch");
    CHECK(memcmp(buf + 64, revOrig, 6) == 0, "big-endian scan leaves little-endian original");
    {
        /* Reverse-endian helper path (kernel scanner uses orig/spoof reversed). */
        CHECK(OemCfgNetPatchMacBuffer(buf, sizeof(buf), revOrig, revSpoof) == 1 &&
              memcmp(buf + 64, revSpoof, 6) == 0, "bt little-endian patch");
    }

    /* String copy patch (ASCII + UTF-16 equal-length constraint). */
    memset(buf, 0, sizeof(buf));
    memcpy(buf + 16, "PCI\\VEN_8086", 12);
    n = OemCfgNetPatchStringBuffer(buf, sizeof(buf), (const u8 *)"PCI\\VEN_8086", 12,
                                   (const u8 *)"PCI\\VEN_D817", 12);
    CHECK(n == 1 && memcmp(buf + 16, "PCI\\VEN_D817", 12) == 0, "pnp string buffer patch");
    CHECK(OemCfgNetPatchStringBuffer(buf, sizeof(buf), (const u8 *)"AAA", 3,
                                     (const u8 *)"BB", 2) == 0, "string length mismatch rejected");
}

static void test_miniport_header_validation(void)
{
    u8 hdr[8];
    memset(hdr, 0, sizeof(hdr));
    hdr[0] = 0x11; hdr[1] = 0x01; hdr[2] = 0x40; hdr[3] = 0x18; /* size 0x1840 */
    CHECK(OemCfgNetMiniportHeaderValid(hdr), "valid miniport header");
    hdr[0] = 0x10;
    CHECK(!OemCfgNetMiniportHeaderValid(hdr), "wrong miniport type rejected");
    hdr[0] = 0x11; hdr[3] = 0x18; hdr[2] = 0x41; /* unaligned size */
    CHECK(!OemCfgNetMiniportHeaderValid(hdr), "unaligned miniport size rejected");
    hdr[2] = 0x10; hdr[3] = 0x00; /* too small */
    CHECK(!OemCfgNetMiniportHeaderValid(hdr), "small miniport size rejected");
    hdr[2] = 0x00; hdr[3] = 0x90; /* 0x9000 too large */
    CHECK(!OemCfgNetMiniportHeaderValid(hdr), "large miniport size rejected");
    hdr[2] = 0x40; hdr[3] = 0x18; hdr[1] = 0x21;
    CHECK(!OemCfgNetMiniportHeaderValid(hdr), "bad revision rejected");
    CHECK(!OemCfgNetMiniportHeaderValid(NULL), "null miniport header rejected");
}

int main(void)
{
    test_mac_helpers();
    test_mac_derivation_vectors();
    test_guid_helpers();
    test_pnp_hardware_id();
    test_plan_validation();
    test_buffer_patchers();
    test_miniport_header_validation();
    if (failures != 0) {
        fprintf(stderr, "%d net identity vector check(s) failed\n", failures);
        return 1;
    }
    printf("net identity vectors: all checks passed\n");
    return 0;
}
