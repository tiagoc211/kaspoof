/* OemCfgNet.h - live network hardware identity layer (host-testable core +
 * manually-mapped kernel runtime patcher).
 *
 * Included by OemCfgFilter.c after the seed/SHA-256 helpers. The pure helpers
 * (MAC/GUID/PNP derivations, plan validation, buffer patchers, miniport/IF
 * block validators) compile under OEMCFG_HOST_TEST and are covered by
 * tests/test_net_identity_vectors.c. The kernel section reads the plan from
 * the loader over OEMCFG_IOCTL_NET_APPLY, patches NDIS/miniport/IF-block and
 * adapter/BT driver memory with exact write-ahead original snapshots, and
 * restores every recorded byte on OEMCFG_IOCTL_NET_RESTORE / DriverUnload.
 *
 * No plan => no memory patching at all (feature-gated by the loader's
 * encrypted netplan file). Raw identifiers are never logged.
 */
#ifndef OEMCFG_NET_H
#define OEMCFG_NET_H

/* ------------------------------------------------------------------------- */
/* Shared plan ABI (mirrored in lab/driver/byovd/OemCfgLoader.cpp)           */
/* ------------------------------------------------------------------------- */
#define OEMCFG_NET_MAGIC          0x4E455450u /* 'NETP' */
#define OEMCFG_NET_VERSION        1u
#define OEMCFG_NET_MAX_ENTRIES    32u
#define OEMCFG_NET_MAX_SITES      4096u
#define OEMCFG_NET_STR_MAX        96u

#define OEMCFG_NET_PLAN_FLAG_MAC        0x0001u
#define OEMCFG_NET_PLAN_FLAG_BLUETOOTH  0x0002u
#define OEMCFG_NET_PLAN_FLAG_GUID       0x0004u
#define OEMCFG_NET_PLAN_FLAG_PNP        0x0008u
#define OEMCFG_NET_PLAN_FLAG_DRY_RUN    0x0010u

#define OEMCFG_NET_KIND_MAC             1u
#define OEMCFG_NET_KIND_BLUETOOTH_RADIO 2u
#define OEMCFG_NET_KIND_GUID            3u
#define OEMCFG_NET_KIND_PNP             4u

#define OEMCFG_NET_ENTRY_FLAG_WIRELESS  0x0001u
#define OEMCFG_NET_ENTRY_FLAG_BLUETOOTH 0x0002u
#define OEMCFG_NET_ENTRY_FLAG_VIRTUAL   0x0004u
#define OEMCFG_NET_ENTRY_FLAG_SIBLING   0x0008u
#define OEMCFG_NET_ENTRY_FLAG_RADIO     0x0010u

#define OEMCFG_IOCTL_NET_APPLY    0x0022201Cu
#define OEMCFG_IOCTL_NET_RESTORE  0x00222020u
#define OEMCFG_IOCTL_NET_STATUS   0x00222024u
#define OEMCFG_NET_STATUS_MAGIC   0x4E535447u /* 'NSTG' */

/* NDIS OIDs used by IOCTL_NDIS_QUERY_GLOBAL_STATS / OID request paths. */
#define OEMCFG_OID_802_3_CURRENT_ADDRESS   0x01010102u
#define OEMCFG_OID_802_3_PERMANENT_ADDRESS 0x01010104u

typedef struct _OEMCFG_NET_PLAN_HEADER {
    ULONG Magic;
    ULONG Version;
    ULONG Flags;
    ULONG Count;
} OEMCFG_NET_PLAN_HEADER, *POEMCFG_NET_PLAN_HEADER;

typedef struct _OEMCFG_NET_ENTRY {
    ULONG Kind;
    ULONG Flags;
    UCHAR Original[OEMCFG_NET_STR_MAX];
    UCHAR Spoof[OEMCFG_NET_STR_MAX];
    UCHAR Guid[16];
    UCHAR OriginalLen;
    UCHAR SpoofLen;
    UCHAR Reserved[6];
} OEMCFG_NET_ENTRY, *POEMCFG_NET_ENTRY;

typedef struct _OEMCFG_NET_STATUS {
    ULONG Magic;
    ULONG Active;
    ULONG PlanEntries;
    ULONG PlanFlags;
    ULONG Sites;
    ULONG MacSites;
    ULONG BluetoothSites;
    ULONG GuidSites;
    ULONG PnpSites;
    ULONG RestoreWrites;
    ULONG Failed;
    ULONG ScanBlocks;
} OEMCFG_NET_STATUS, *POEMCFG_NET_STATUS;

/* ------------------------------------------------------------------------- */
/* Pure helpers (host-testable)                                              */
/* ------------------------------------------------------------------------- */

#ifdef OEMCFG_HOST_TEST
static int OemCfgNetHexNibble(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static int OemCfgNetParseMac12(const char *s, u8 out[6])
{
    ULONG i = 0, n = 0;
    u8 tmp[6];
    if (s == NULL || out == NULL) return 0;
    for (i = 0; i < 6; ++i) tmp[i] = 0;
    i = 0;
    while (s[i] != 0) {
        char c = s[i];
        if (c == ':' || c == '-') { ++i; continue; }
        if (n >= 6) return 0;
        {
            int hi, lo;
            if (s[i + 1] == 0) return 0;
            hi = OemCfgNetHexNibble(s[i]);
            lo = OemCfgNetHexNibble(s[i + 1]);
            if (hi < 0 || lo < 0) return 0;
            tmp[n++] = (u8)((hi << 4) | lo);
            i += 2;
        }
    }
    if (n != 6) return 0;
    memcpy(out, tmp, 6);
    return 1;
}

static void OemCfgNetFormatMac12(const u8 mac[6], int upper, char out[13])
{
    static const char kLower[] = "0123456789abcdef";
    static const char kUpper[] = "0123456789ABCDEF";
    const char *d = upper ? kUpper : kLower;
    ULONG i;
    if (out == NULL) return;
    for (i = 0; i < 6; ++i) {
        out[i * 2] = d[(mac[i] >> 4) & 15];
        out[i * 2 + 1] = d[mac[i] & 15];
    }
    out[12] = 0;
}

static int OemCfgNetMacIsZero(const u8 mac[6])
{
    ULONG i;
    for (i = 0; i < 6; ++i) if (mac[i] != 0) return 0;
    return 1;
}

static int OemCfgNetMacIsBroadcast(const u8 mac[6])
{
    ULONG i;
    for (i = 0; i < 6; ++i) if (mac[i] != 0xFF) return 0;
    return 1;
}

/* Valid globally administered unicast: unicast bit 0 = 0, LAA bit 1 = 0. */
static int OemCfgNetMacIsGlobalUnicast(const u8 mac[6])
{
    if (OemCfgNetMacIsZero(mac) || OemCfgNetMacIsBroadcast(mac)) return 0;
    if (mac[0] == 0 && mac[1] == 0 && mac[2] == 0) return 0;
    if (mac[0] == 0xFF && mac[1] == 0xFF && mac[2] == 0xFF) return 0;
    return (mac[0] & 0x03) == 0;
}

static int OemCfgNetMacIsLaaUnicast(const u8 mac[6])
{
    if (OemCfgNetMacIsZero(mac) || OemCfgNetMacIsBroadcast(mac)) return 0;
    return (mac[0] & 0x03) == 0x02;
}

static void OemCfgNetSetLaa(u8 mac[6])
{
    mac[0] = (u8)(((mac[0] | 0x02) & 0xFE));
}

static int OemCfgNetMacEqual(const u8 *a, const u8 *b, ULONG n)
{
    ULONG i;
    for (i = 0; i < n; ++i) if (a[i] != b[i]) return 0;
    return 1;
}

static const u8 kOemCfgNetFallbackOuis[8][3] = {
    { 0x00, 0x1B, 0x21 }, /* Intel */
    { 0x00, 0xE0, 0x4C }, /* Realtek */
    { 0x00, 0x10, 0x18 }, /* Broadcom */
    { 0x3C, 0x52, 0x82 }, /* Intel */
    { 0x50, 0xEB, 0x71 }, /* Intel */
    { 0xB4, 0x2E, 0x99 }, /* GIGA-BYTE */
    { 0xF4, 0x8E, 0x38 }, /* Dell */
    { 0x2C, 0xF0, 0x5D }  /* Micro-Star */
};

/* Lightweight string preimage SHA-256 helper. Preimages here are short ASCII
 * (seed <= 63 + notation + orig), well within OEMCFG_HASH_MAX. */
static void OemCfgNetShaText(const char *text, u8 out[32])
{
    Sha256((const u8 *)text, (u32)OemCfgFilterStrLen(text, OEMCFG_HASH_MAX), out);
}

/* netcfg v2 derivation, byte-for-byte shared with Get-DerivedMac / CfgCtl:
 *   valid global original: keep OUI, derive tail from
 *     SHA-256("hwidlab/net/v2/" + seed + ":" + orig_lower) with :attempt retry
 *   invalid/LAA/multicast/zero: curated real OUI fallback keyed by
 *     SHA-256("hwidlab/net/v2/fallback/" + seed + ":" + key)
 * Wireless/BT adapters set the LAA bit on the first octet. */
static int OemCfgNetDeriveMac12(const char *seed, const char *orig12, int wireless, char out13[13])
{
    u8 orig[6], cand[6];
    char norm[13];
    char pre[OEMCFG_HASH_MAX];
    u8 h[32];
    ULONG attempt;
    int isHex;

    if (out13 == NULL) return 0;
    out13[0] = 0;
    if (seed == NULL || orig12 == NULL) return 0;
    isHex = OemCfgNetParseMac12(orig12, orig);
    if (isHex) {
        OemCfgNetFormatMac12(orig, 0, norm);
        if (OemCfgNetMacIsGlobalUnicast(orig)) {
            for (attempt = 0; attempt < 32; ++attempt) {
                ULONG pos = 0;
                const char *p;
                for (p = "hwidlab/net/v2/"; *p && pos + 1 < sizeof(pre); ++p) pre[pos++] = *p;
                for (p = seed; *p && pos + 1 < sizeof(pre); ++p) pre[pos++] = *p;
                if (pos + 1 < sizeof(pre)) pre[pos++] = ':';
                for (p = norm; *p && pos + 1 < sizeof(pre); ++p) pre[pos++] = *p;
                if (attempt > 0 && pos + 8 < sizeof(pre)) {
                    ULONG n = attempt, d = 0;
                    char tmp[8];
                    while (n > 0 && d < sizeof(tmp)) { tmp[d++] = (char)('0' + (n % 10)); n /= 10; }
                    pre[pos++] = ':';
                    while (d > 0) pre[pos++] = tmp[--d];
                }
                pre[pos] = 0;
                OemCfgNetShaText(pre, h);
                cand[0] = orig[0]; cand[1] = orig[1]; cand[2] = orig[2];
                cand[3] = h[0]; cand[4] = h[1]; cand[5] = h[2];
                if (wireless) OemCfgNetSetLaa(cand);
                if (!OemCfgNetMacEqual(cand, orig, 6) &&
                    !OemCfgNetMacEqual(cand + 3, orig + 3, 3)) {
                    OemCfgNetFormatMac12(cand, 0, out13);
                    return 1;
                }
            }
        }
        {
            char key[32];
            ULONG pos;
            const char *p;
            pos = 0;
            for (p = norm; *p && pos + 1 < sizeof(key); ++p) key[pos++] = *p;
            key[pos] = 0;
            for (attempt = 0; attempt < 32; ++attempt) {
                pos = 0;
                for (p = "hwidlab/net/v2/fallback/"; *p && pos + 1 < sizeof(pre); ++p) pre[pos++] = *p;
                for (p = seed; *p && pos + 1 < sizeof(pre); ++p) pre[pos++] = *p;
                if (pos + 1 < sizeof(pre)) pre[pos++] = ':';
                for (p = key; *p && pos + 1 < sizeof(pre); ++p) pre[pos++] = *p;
                if (attempt > 0 && pos + 8 < sizeof(pre)) {
                    char tmp[8];
                    ULONG n = attempt, d = 0;
                    while (n > 0 && d < sizeof(tmp)) { tmp[d++] = (char)('0' + (n % 10)); n /= 10; }
                    pre[pos++] = ':';
                    while (d > 0) pre[pos++] = tmp[--d];
                }
                pre[pos] = 0;
                OemCfgNetShaText(pre, h);
                {
                    const u8 *oui = kOemCfgNetFallbackOuis[h[0] & 7u];
                    cand[0] = oui[0]; cand[1] = oui[1]; cand[2] = oui[2];
                    cand[3] = h[1]; cand[4] = h[2]; cand[5] = h[3];
                }
                if (wireless) OemCfgNetSetLaa(cand);
                if (!OemCfgNetMacEqual(cand, orig, 6)) {
                    OemCfgNetFormatMac12(cand, 0, out13);
                    return 1;
                }
            }
        }
        memcpy(cand, orig, 6);
        if (wireless) OemCfgNetSetLaa(cand);
        cand[5] ^= 1;
        OemCfgNetFormatMac12(cand, 0, out13);
        return 1;
    }
    /* Non-hex fallback path (matches netcfg invalid: key). */
    for (attempt = 0; attempt < 32; ++attempt) {
        ULONG pos = 0;
        const char *p;
        for (p = "hwidlab/net/v2/fallback/"; *p && pos + 1 < sizeof(pre); ++p) pre[pos++] = *p;
        for (p = seed; *p && pos + 1 < sizeof(pre); ++p) pre[pos++] = *p;
        if (pos + 1 < sizeof(pre)) pre[pos++] = ':';
        for (p = "invalid:"; *p && pos + 1 < sizeof(pre); ++p) pre[pos++] = *p;
        for (p = orig12; *p && pos + 1 < sizeof(pre); ++p) pre[pos++] = *p;
        if (attempt > 0 && pos + 8 < sizeof(pre)) {
            char tmp[8];
            ULONG n = attempt, d = 0;
            while (n > 0 && d < sizeof(tmp)) { tmp[d++] = (char)('0' + (n % 10)); n /= 10; }
            pre[pos++] = ':';
            while (d > 0) pre[pos++] = tmp[--d];
        }
        pre[pos] = 0;
        OemCfgNetShaText(pre, h);
        {
            const u8 *oui = kOemCfgNetFallbackOuis[h[0] & 7u];
            cand[0] = oui[0]; cand[1] = oui[1]; cand[2] = oui[2];
            cand[3] = h[1]; cand[4] = h[2]; cand[5] = h[3];
        }
        if (wireless) OemCfgNetSetLaa(cand);
        OemCfgNetFormatMac12(cand, 0, out13);
        return 1;
    }
    return 0;
}

/* Sibling-prefix MAC derivation (Wi-Fi + Bluetooth PAN/radio sharing first
 * 5 bytes): shared prefix derived once, additive last-byte delta preserved.
 * Mirrors netcfg.ps1 Get-SiblingMacCandidate / CfgCtl sibling planning. */
static int OemCfgNetDeriveSiblingMac12(const char *seed, const char *orig12,
                                       const char *prefix10, int wireless,
                                       ULONG attempt, char out13[13])
{
    u8 orig[6], cand[6];
    u8 prefix5[6];
    char norm[13], pre[OEMCFG_HASH_MAX], num[8];
    u8 h[32];
    ULONG i, pos, d, n;
    int valid;

    if (out13 == NULL || seed == NULL || orig12 == NULL || prefix10 == NULL) return 0;
    out13[0] = 0;
    if (!OemCfgNetParseMac12(orig12, orig)) return 0;
    if (OemCfgFilterStrLen(prefix10, 16) != 10) return 0;
    prefix5[5] = 0;
    for (i = 0; i < 5; ++i) {
        int hi = OemCfgNetHexNibble(prefix10[i * 2]);
        int lo = OemCfgNetHexNibble(prefix10[i * 2 + 1]);
        if (hi < 0 || lo < 0) return 0;
        prefix5[i] = (u8)((hi << 4) | lo);
    }
    OemCfgNetFormatMac12(orig, 0, norm);
    if (!OemCfgNetMacEqual(orig, prefix5, 5)) {
        /* prefix10 may be uppercase/different case only; compare normalized */
        char origPrefix[11];
        memcpy(origPrefix, norm, 10);
        origPrefix[10] = 0;
        for (i = 0; i < 10; ++i) {
            char a = origPrefix[i];
            char b = prefix10[i];
            if (b >= 'A' && b <= 'F') b = (char)(b - 'A' + 'a');
            if (a != b) return 0;
        }
    }
    valid = OemCfgNetMacIsGlobalUnicast(prefix5);
    pos = 0;
    {
        const char *p;
        for (p = "hwidlab/net/v2/sibling/"; *p && pos + 1 < sizeof(pre); ++p) pre[pos++] = *p;
        for (p = seed; *p && pos + 1 < sizeof(pre); ++p) pre[pos++] = *p;
        if (pos + 1 < sizeof(pre)) pre[pos++] = ':';
        for (i = 0; i < 10 && pos + 1 < sizeof(pre); ++i) {
            char c = prefix10[i];
            if (c >= 'A' && c <= 'F') c = (char)(c - 'A' + 'a');
            pre[pos++] = c;
        }
        if (attempt > 0 && pos + 8 < sizeof(pre)) {
            n = attempt; d = 0;
            while (n > 0 && d < sizeof(num)) { num[d++] = (char)('0' + (n % 10)); n /= 10; }
            pre[pos++] = ':';
            while (d > 0) pre[pos++] = num[--d];
        }
    }
    pre[pos] = 0;
    OemCfgNetShaText(pre, h);
    if (valid) {
        cand[0] = prefix5[0]; cand[1] = prefix5[1]; cand[2] = prefix5[2];
        cand[3] = h[0]; cand[4] = h[1];
        cand[5] = (u8)((orig[5] + h[2]) & 0xFF);
    } else {
        const u8 *oui = kOemCfgNetFallbackOuis[h[0] & 7u];
        cand[0] = oui[0]; cand[1] = oui[1]; cand[2] = oui[2];
        cand[3] = h[1]; cand[4] = h[2];
        cand[5] = (u8)((orig[5] + h[3]) & 0xFF);
    }
    if (wireless) OemCfgNetSetLaa(cand);
    OemCfgNetFormatMac12(cand, 0, out13);
    return 1;
}

/* Bluetooth radio BD_ADDR derivation (LAA unicast, same hwidlab/net/v2/
 * fallback domain so standalone radios remain coherent). */
static int OemCfgNetDeriveBluetoothAddr12(const char *seed, const char *orig12, char out13[13])
{
    return OemCfgNetDeriveMac12(seed, orig12, 1, out13);
}

/* Canonical GUID text -> Windows GUID memory layout (Data1/2/3 LE, Data4 raw). */
static void OemCfgNetGuidTextToBytes(const u8 canonical[16], u8 mem[16])
{
    mem[0] = canonical[3]; mem[1] = canonical[2]; mem[2] = canonical[1]; mem[3] = canonical[0];
    mem[4] = canonical[5]; mem[5] = canonical[4];
    mem[6] = canonical[7]; mem[7] = canonical[6];
    memcpy(mem + 8, canonical + 8, 8);
}

static void OemCfgNetGuidBytesToText(const u8 mem[16], u8 canonical[16])
{
    canonical[0] = mem[3]; canonical[1] = mem[2]; canonical[2] = mem[1]; canonical[3] = mem[0];
    canonical[4] = mem[5]; canonical[5] = mem[4];
    canonical[6] = mem[7]; canonical[7] = mem[6];
    memcpy(canonical + 8, mem + 8, 8);
}

static int OemCfgNetParseGuidText(const char *s, u8 mem[16])
{
    u8 canonical[16];
    ULONG i, bi = 0, slen;
    int nib = 0, hi = 0, braces = 0;
    if (s == NULL || mem == NULL) return 0;
    slen = OemCfgFilterStrLen(s, 64);
    if (slen == 38 && s[0] == '{' && s[37] == '}') braces = 1;
    else if (slen != 36) return 0;
    if (braces) { ++s; slen = 36; }
    for (i = 0; i < slen; ++i) {
        char c = s[i];
        int v;
        if (i == 8 || i == 13 || i == 18 || i == 23) {
            if (c != '-') return 0;
            continue;
        }
        v = OemCfgNetHexNibble(c);
        if (v < 0) return 0;
        if ((nib & 1) == 0) hi = v;
        else {
            if (bi >= 16) return 0;
            canonical[bi++] = (u8)((hi << 4) | v);
        }
        ++nib;
    }
    if (bi != 16) return 0;
    OemCfgNetGuidTextToBytes(canonical, mem);
    return 1;
}

static void OemCfgNetFormatGuidText(const u8 mem[16], int braces, int upper, char out[40])
{
    static const char kLower[] = "0123456789abcdef";
    static const char kUpper[] = "0123456789ABCDEF";
    const char *d = upper ? kUpper : kLower;
    u8 can[16];
    ULONG i, pos = 0;
    if (out == NULL) return;
    OemCfgNetGuidBytesToText(mem, can);
    if (braces) out[pos++] = '{';
    for (i = 0; i < 16; ++i) {
        if (i == 4 || i == 6 || i == 8 || i == 10) out[pos++] = '-';
        out[pos++] = d[(can[i] >> 4) & 15];
        out[pos++] = d[can[i] & 15];
    }
    if (braces) out[pos++] = '}';
    out[pos] = 0;
}

/* Deterministic version-4 GUID derivation for interface/container GUID caches.
 * Preimage: "hwidlab/net-guid/v1/" + domain + ":" + seed + ":" + origCanonLower
 * (orig may be empty for seed-only nodes). */
static void OemCfgNetDeriveGuid(const char *seed, const char *domain,
                                const char *origCanon, u8 memOut[16])
{
    char pre[OEMCFG_HASH_MAX];
    char canonLower[40];
    u8 h[32];
    ULONG pos = 0, i, j = 0;
    const char *p;

    for (p = "hwidlab/net-guid/v1/"; *p && pos + 1 < sizeof(pre); ++p) pre[pos++] = *p;
    for (p = (domain ? domain : ""); *p && pos + 1 < sizeof(pre); ++p) pre[pos++] = *p;
    if (pos + 1 < sizeof(pre)) pre[pos++] = ':';
    for (i = 0; i + 1 < sizeof(canonLower) && origCanon != NULL && origCanon[i] != 0; ++i) {
        char c = origCanon[i];
        if (c == '{' || c == '}' || c == ' ') continue;
        if (c >= 'A' && c <= 'F') c = (char)(c - 'A' + 'a');
        canonLower[j++] = c;
    }
    canonLower[j] = 0;
    for (p = canonLower; *p && pos + 1 < sizeof(pre); ++p) pre[pos++] = *p;
    if (pos + 1 < sizeof(pre)) pre[pos++] = ':';
    for (p = seed; *p && pos + 1 < sizeof(pre); ++p) pre[pos++] = *p;
    pre[pos] = 0;
    OemCfgNetShaText(pre, h);
    /* Standard version/variant bits in canonical byte positions 6/8, then
     * convert to Windows GUID memory layout. */
    h[6] = (u8)((h[6] & 0x0F) | 0x40);
    h[8] = (u8)((h[8] & 0x3F) | 0x80);
    OemCfgNetGuidTextToBytes(h, memOut);
}

/* PNP hardware-id token rewrite mirroring CfgCtl DerivePnpHardwareId:
 * VEN_/VID_/DEV_/PID_/SUBSYS_/REV_ hex tokens at token boundaries are derived
 * from SHA-256("hwidlab/nicpnp/<kind>:<origLower>:<seed>") with retry. */
static int OemCfgNetPrefixAtFold(const char *s, ULONG pos, ULONG len, const char *prefix)
{
    ULONG i;
    for (i = 0; prefix[i] != 0; ++i) {
        char a, b = prefix[i];
        if (pos + i >= len) return 0;
        a = s[pos + i];
        if (a >= 'A' && a <= 'Z') a = (char)(a - 'A' + 'a');
        if (b >= 'A' && b <= 'Z') b = (char)(b - 'A' + 'a');
        if (a != b) return 0;
    }
    return 1;
}

static int OemCfgNetPrefixIsUpper(const char *s, ULONG pos, ULONG len)
{
    ULONG i;
    for (i = 0; i < len && pos + i < len; ++i) {
        char c = s[pos + i];
        if (c >= 'A' && c <= 'Z') return 1;
        if (c >= 'a' && c <= 'z') return 0;
    }
    return 1;
}

static int OemCfgNetIsHexChar(char c)
{
    return OemCfgNetHexNibble(c) >= 0;
}

static void OemCfgNetDeriveNicToken(const char *seed, const char *kind,
                                    const char *origLower, ULONG hexLen, int upper,
                                    char *out)
{
    static const char kLower[] = "0123456789abcdef";
    static const char kUpper[] = "0123456789ABCDEF";
    const char *d = upper ? kUpper : kLower;
    u8 h[32];
    char pre[512];
    ULONG attempt, i;

    for (attempt = 0; attempt < 32; ++attempt) {
        ULONG pos = 0;
        const char *p;
        int allZero = 1, allF = 1;
        for (p = "hwidlab/nicpnp/"; *p && pos + 1 < sizeof(pre); ++p) pre[pos++] = *p;
        for (p = kind; *p && pos + 1 < sizeof(pre); ++p) pre[pos++] = *p;
        if (pos + 1 < sizeof(pre)) pre[pos++] = ':';
        for (p = origLower; *p && pos + 1 < sizeof(pre); ++p) pre[pos++] = *p;
        if (pos + 1 < sizeof(pre)) pre[pos++] = ':';
        for (p = seed; *p && pos + 1 < sizeof(pre); ++p) pre[pos++] = *p;
        if (attempt > 0 && pos + 8 < sizeof(pre)) {
            char tmp[8];
            ULONG n = attempt, d = 0;
            while (n > 0 && d < sizeof(tmp)) { tmp[d++] = (char)('0' + (n % 10)); n /= 10; }
            pre[pos++] = ':';
            while (d > 0) pre[pos++] = tmp[--d];
        }
        pre[pos] = 0;
        OemCfgNetShaText(pre, h);
        for (i = 0; i < hexLen / 2; ++i) {
            unsigned byte = h[i];
            if (((byte >> 4) & 15) != 0 || (byte & 15) != 0) allZero = 0;
            if (((byte >> 4) & 15) != 15 || (byte & 15) != 15) allF = 0;
        }
        if (!allZero && !allF) {
            int same = 1;
            for (i = 0; i < hexLen / 2; ++i) {
                if (d[(h[i] >> 4) & 15] != origLower[i * 2] ||
                    d[h[i] & 15] != origLower[i * 2 + 1]) {
                    same = 0;
                    break;
                }
            }
            if (!same) {
                for (i = 0; i < hexLen / 2; ++i) {
                    out[i * 2] = d[(h[i] >> 4) & 15];
                    out[i * 2 + 1] = d[h[i] & 15];
                }
                out[hexLen] = 0;
                return;
            }
        }
    }
    for (i = 0; i < hexLen / 2; ++i) {
        unsigned byte = h[i];
        out[i * 2] = d[(byte >> 4) & 15];
        out[i * 2 + 1] = d[byte & 15];
    }
    out[hexLen] = 0;
}

static int OemCfgNetRewritePnpHardwareId(const char *seed, const char *orig,
                                         char *out, ULONG cap)
{
    static const struct { const char *prefix; const char *kind; ULONG hexLen; } kFixed[] = {
        { "VEN_", "ven", 4 }, { "VID_", "vid", 4 },
        { "DEV_", "dev", 4 }, { "PID_", "pid", 4 },
        { "SUBSYS_", "subsys", 8 }
    };
    ULONG len, i = 0, pos = 0;
    if (seed == NULL || orig == NULL || out == NULL || cap == 0) return 0;
    len = OemCfgFilterStrLen(orig, 4096);
    while (i < len) {
        int boundary = (i == 0 || orig[i - 1] == '\\' || orig[i - 1] == '&' || orig[i - 1] == '/');
        int matched = 0;
        if (boundary) {
            ULONG k;
            for (k = 0; k < sizeof(kFixed) / sizeof(kFixed[0]); ++k) {
                ULONG plen = OemCfgFilterStrLen(kFixed[k].prefix, 16);
                ULONG hstart, j;
                int ok = 1;
                char origLower[16], tok[16];
                if (!OemCfgNetPrefixAtFold(orig, i, len, kFixed[k].prefix)) continue;
                hstart = i + plen;
                if (hstart + kFixed[k].hexLen > len) continue;
                for (j = 0; j < kFixed[k].hexLen; ++j) {
                    if (!OemCfgNetIsHexChar(orig[hstart + j])) { ok = 0; break; }
                    {
                        char c = orig[hstart + j];
                        if (c >= 'A' && c <= 'F') c = (char)(c - 'A' + 'a');
                        origLower[j] = c;
                    }
                }
                if (!ok) continue;
                if (hstart + kFixed[k].hexLen < len && OemCfgNetIsHexChar(orig[hstart + kFixed[k].hexLen])) continue;
                origLower[kFixed[k].hexLen] = 0;
                OemCfgNetDeriveNicToken(seed, kFixed[k].kind, origLower, kFixed[k].hexLen,
                                        OemCfgNetPrefixIsUpper(orig, i, plen), tok);
                if (pos + plen + kFixed[k].hexLen + 1 >= cap) return 0;
                memcpy(out + pos, orig + i, plen);
                pos += plen;
                memcpy(out + pos, tok, kFixed[k].hexLen);
                pos += kFixed[k].hexLen;
                i = hstart + kFixed[k].hexLen;
                matched = 1;
                break;
            }
            if (!matched && OemCfgNetPrefixAtFold(orig, i, len, "REV_")) {
                ULONG hstart = i + 4, run = 0, j;
                char origLower[16], tok[16];
                while (hstart + run < len && OemCfgNetIsHexChar(orig[hstart + run]) && run < 8) ++run;
                if (run >= 2 && (run % 2) == 0 &&
                    (hstart + run == len || !OemCfgNetIsHexChar(orig[hstart + run]))) {
                    for (j = 0; j < run; ++j) {
                        char c = orig[hstart + j];
                        if (c >= 'A' && c <= 'F') c = (char)(c - 'A' + 'a');
                        origLower[j] = c;
                    }
                    origLower[run] = 0;
                    OemCfgNetDeriveNicToken(seed, "rev", origLower, run,
                                            OemCfgNetPrefixIsUpper(orig, i, 4), tok);
                    if (pos + 4 + run + 1 >= cap) return 0;
                    memcpy(out + pos, orig + i, 4);
                    pos += 4;
                    memcpy(out + pos, tok, run);
                    pos += run;
                    i = hstart + run;
                    matched = 1;
                }
            }
        }
        if (!matched) {
            if (pos + 2 >= cap) return 0;
            out[pos++] = orig[i++];
        }
    }
    out[pos] = 0;
    return 1;
}

#endif /* OEMCFG_HOST_TEST */

/* ------------------------------------------------------------------------- */
/* Plan encoding validation + kernel-shared validators                       */
/* ------------------------------------------------------------------------- */
static int OemCfgNetPlanValidate(const u8 *buf, ULONG len, OEMCFG_NET_PLAN_HEADER *hdrOut)
{
    const OEMCFG_NET_PLAN_HEADER *h;
    if (buf == NULL || len < sizeof(OEMCFG_NET_PLAN_HEADER)) return 0;
    h = (const OEMCFG_NET_PLAN_HEADER *)buf;
    if (h->Magic != OEMCFG_NET_MAGIC || h->Version != OEMCFG_NET_VERSION) return 0;
    if (h->Count > OEMCFG_NET_MAX_ENTRIES) return 0;
    if (len < (ULONG)sizeof(OEMCFG_NET_PLAN_HEADER) +
                  h->Count * (ULONG)sizeof(OEMCFG_NET_ENTRY)) return 0;
    if (hdrOut != NULL) *hdrOut = *h;
    return 1;
}

/* NDIS_MINIPORT_BLOCK header validation (NDIS_OBJECT_HEADER: Type=0x11). */
static int OemCfgNetMiniportHeaderValid(const u8 hdr[8])
{
    USHORT size;
    if (hdr == NULL) return 0;
    if (hdr[0] != 0x11) return 0;
    size = (USHORT)(hdr[2] | ((USHORT)hdr[3] << 8));
    if (size < 0x200 || size > 0x8000 || (size & 7) != 0) return 0;
    if (hdr[1] > 0x20) return 0;
    return 1;
}

#ifdef OEMCFG_HOST_TEST
/* ------------------------------------------------------------------------- */
/* Synthetic buffer patchers (host-testable)                                 */
/* ------------------------------------------------------------------------- */
/* Find/patch exact byte runs in a memory window. */
static ULONG OemCfgNetPatchBytesInBuffer(u8 *buf, ULONG len, const u8 *orig,
                                         const u8 *spoof, ULONG n, ULONG start,
                                         ULONG maxPatches)
{
    ULONG off, count = 0;
    if (buf == NULL || orig == NULL || spoof == NULL || n == 0 || len < n) return 0;
    for (off = start; off + n <= len; ++off) {
        if (maxPatches != 0 && count >= maxPatches) break;
        if (memcmp(buf + off, orig, n) == 0) {
            memcpy(buf + off, spoof, n);
            count++;
            off += n - 1;
        }
    }
    return count;
}

/* NDIS_IF_BLOCK / IF_PHYSICAL_ADDRESS_LH pattern: USHORT Length==6 followed by
 * the 6-byte address. Patches every matching address field and records how
 * many structured fields were seen. */
static ULONG OemCfgNetPatchIfAddressBuffer(u8 *buf, ULONG len, const u8 orig[6],
                                           const u8 spoof[6], ULONG *structured)
{
    ULONG off, count = 0;
    if (structured != NULL) *structured = 0;
    if (buf == NULL || orig == NULL || spoof == NULL || len < 8) return 0;
    for (off = 0; off + 8 <= len; ++off) {
        if (buf[off] == 6 && buf[off + 1] == 0 && memcmp(buf + off + 2, orig, 6) == 0) {
            memcpy(buf + off + 2, spoof, 6);
            count++;
            if (structured != NULL) (*structured)++;
            off += 7;
        }
    }
    return count;
}

/* NDIS_MINIPORT_ADAPTER_GENERAL_ATTRIBUTES synthetic layout: MacAddressLength
 * (USHORT=6), PermanentMacAddress[32], CurrentMacAddress[32] (host helper
 * scans occurrences regardless of the pointer wrapper). */
static ULONG OemCfgNetPatchGeneralAttrsBuffer(u8 *buf, ULONG len, const u8 orig[6],
                                              const u8 spoof[6], ULONG *structured)
{
    ULONG off, count = 0;
    if (structured != NULL) *structured = 0;
    if (buf == NULL || orig == NULL || spoof == NULL || len < 8) return 0;
    for (off = 0; off + 8 <= len; ++off) {
        /* MacAddressLength immediately precedes permanent/current 6 bytes at
         * +0x5e/+0x7e in the WDK structure; also catch plain 6-byte copies. */
        if (buf[off] == 6 && buf[off + 1] == 0 && memcmp(buf + off + 2, orig, 6) == 0) {
            memcpy(buf + off + 2, spoof, 6);
            count++;
            if (structured != NULL) (*structured)++;
            off += 7;
        }
    }
    count += OemCfgNetPatchBytesInBuffer(buf, len, orig, spoof, 6, 0, 0);
    return count;
}

static ULONG OemCfgNetPatchMacBuffer(u8 *buf, ULONG len, const u8 orig[6],
                                     const u8 spoof[6])
{
    return OemCfgNetPatchBytesInBuffer(buf, len, orig, spoof, 6, 0, 0);
}

/* NDIS OID reply helper (IOCTL_NDIS_QUERY_GLOBAL_STATS / OID responses). */
static int OemCfgNetPatchOidReply(ULONG oid, u8 *buf, ULONG len,
                                  const u8 orig[6], const u8 spoof[6])
{
    if (buf == NULL || orig == NULL || spoof == NULL || len < 6) return 0;
    if (oid != OEMCFG_OID_802_3_CURRENT_ADDRESS &&
        oid != OEMCFG_OID_802_3_PERMANENT_ADDRESS) return 0;
    if (memcmp(buf, orig, 6) != 0) return 0;
    memcpy(buf, spoof, 6);
    return 1;
}

/* Rewrite a NUL-terminated ASCII/UTF-16 string in a buffer (PNP ID copies). */
static ULONG OemCfgNetPatchStringBuffer(u8 *buf, ULONG len, const u8 *orig,
                                        ULONG origLen, const u8 *spoof, ULONG spoofLen)
{
    ULONG off, count = 0;
    if (buf == NULL || orig == NULL || spoof == NULL || origLen == 0 ||
        spoofLen != origLen || len < origLen) return 0;
    for (off = 0; off + origLen <= len; ++off) {
        if (memcmp(buf + off, orig, origLen) == 0) {
            memcpy(buf + off, spoof, spoofLen);
            count++;
            off += origLen - 1;
        }
    }
    return count;
}
#endif /* OEMCFG_HOST_TEST */

/* ------------------------------------------------------------------------- */
/* Kernel runtime layer (not compiled in host vector builds)                 */
/* ------------------------------------------------------------------------- */
#ifndef OEMCFG_HOST_TEST

#include <ntimage.h>

NTKERNELAPI NTSTATUS ObReferenceObjectByName(
    PUNICODE_STRING ObjectName,
    ULONG Attributes,
    PVOID PassedAccessState,
    ULONG DesiredAccess,
    POBJECT_TYPE ObjectType,
    KPROCESSOR_MODE AccessMode,
    PVOID ParseContext,
    PVOID *Object);
extern POBJECT_TYPE *IoDriverObjectType;

#define OEMCFG_NET_BLOCK_MAX        64u
#define OEMCFG_NET_POINTER_MAX      512u
#define OEMCFG_NET_PTR_PROBE        0x600u
#define OEMCFG_NET_EXT_SCAN         0x4000u
#define OEMCFG_NET_DRIVER_MAX       24u
#define OEMCFG_NET_SECTION_MAX      16u

typedef struct _OEMCFG_NET_SITE {
    PVOID Address;
    UCHAR Original[OEMCFG_NET_STR_MAX];
    UCHAR Patched[OEMCFG_NET_STR_MAX];
    UCHAR Len;
    UCHAR Kind;
    UCHAR Active;
    UCHAR Reserved;
} OEMCFG_NET_SITE;

typedef struct _OEMCFG_NET_STATE {
    ULONG PlanEntries;
    ULONG PlanFlags;
    ULONG Active;
    ULONG ScanBlocks;
    ULONG MacSites;
    ULONG BluetoothSites;
    ULONG GuidSites;
    ULONG PnpSites;
    ULONG RestoreWrites;
    ULONG Failed;
    OEMCFG_NET_ENTRY Entries[OEMCFG_NET_MAX_ENTRIES];
    OEMCFG_NET_SITE Sites[OEMCFG_NET_MAX_SITES];
    ULONG SiteCount;
} OEMCFG_NET_STATE;

static OEMCFG_NET_STATE g_NetState;
static KMUTEX g_NetMutex;
static int g_NetInitDone = 0;

static void OemCfgNetInit(void)
{
    if (g_NetInitDone) return;
    RtlZeroMemory(&g_NetState, sizeof(g_NetState));
    KeInitializeMutex(&g_NetMutex, 0);
    g_NetInitDone = 1;
}

static int OemCfgNetIsKernelPtr(ULONG_PTR p)
{
#if defined(_AMD64_) || defined(_ARM64_)
    return p >= 0xFFFF800000000000ULL;
#else
    return p >= 0x80000000u;
#endif
}

static int OemCfgNetSafeRead(PVOID dst, const VOID *src, ULONG len)
{
    if (dst == NULL || src == NULL || len == 0) return 0;
    if (!OemCfgNetIsKernelPtr((ULONG_PTR)src)) return 0;
    if (!MmIsAddressValid((PVOID)src)) return 0;
    if (!MmIsAddressValid((PVOID)((PUCHAR)src + len - 1))) return 0;
    __try {
        RtlCopyMemory(dst, src, len);
        return 1;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return 0;
    }
}

static int OemCfgNetSafeWrite(PVOID dst, const VOID *src, ULONG len)
{
    if (dst == NULL || src == NULL || len == 0) return 0;
    if (!OemCfgNetIsKernelPtr((ULONG_PTR)dst)) return 0;
    if (!MmIsAddressValid(dst)) return 0;
    if (!MmIsAddressValid((PVOID)((PUCHAR)dst + len - 1))) return 0;
    __try {
        RtlCopyMemory(dst, src, len);
        return 1;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return 0;
    }
}

static int OemCfgNetSiteAdd(PVOID address, const u8 *orig, const u8 *spoof,
                            ULONG len, ULONG kind)
{
    ULONG i;
    if (address == NULL || orig == NULL || spoof == NULL || len == 0 ||
        len > OEMCFG_NET_STR_MAX) return 0;
    for (i = 0; i < g_NetState.SiteCount; ++i) {
        if (g_NetState.Sites[i].Address == address) return 0;
    }
    if (g_NetState.SiteCount >= OEMCFG_NET_MAX_SITES) {
        InterlockedIncrement((LONG *)&g_NetState.Failed);
        return 0;
    }
    {
        OEMCFG_NET_SITE *s = &g_NetState.Sites[g_NetState.SiteCount++];
        RtlZeroMemory(s, sizeof(*s));
        s->Address = address;
        RtlCopyMemory(s->Original, orig, len);
        RtlCopyMemory(s->Patched, spoof, len);
        s->Len = (UCHAR)len;
        s->Kind = (UCHAR)kind;
        s->Active = 1;
    }
    return 1;
}

/* Patch one exact occurrence if it currently holds the original bytes. If it
 * already holds the spoof bytes, leave it alone. Never records a spoofed value
 * as an original. Writes are snapshot-first for exact restore. */
static int OemCfgNetPatchOne(PVOID address, const u8 *orig, const u8 *spoof,
                             ULONG len, ULONG kind)
{
    u8 cur[OEMCFG_NET_STR_MAX];
    if (len == 0 || len > OEMCFG_NET_STR_MAX) return 0;
    if (!OemCfgNetSafeRead(cur, address, len)) return 0;
    if (memcmp(cur, orig, len) == 0) {
        if (!OemCfgNetSiteAdd(address, orig, spoof, len, kind)) return 0;
        if (!OemCfgNetSafeWrite(address, spoof, len)) {
            g_NetState.SiteCount--;
            g_NetState.Failed++;
            return 0;
        }
        if (kind == OEMCFG_NET_KIND_BLUETOOTH_RADIO) g_NetState.BluetoothSites++;
        else if (kind == OEMCFG_NET_KIND_GUID) g_NetState.GuidSites++;
        else if (kind == OEMCFG_NET_KIND_PNP) g_NetState.PnpSites++;
        else g_NetState.MacSites++;
        return 1;
    }
    return 0;
}

static int OemCfgNetGetDriverObject(const WCHAR *name, PDRIVER_OBJECT *out)
{
    UNICODE_STRING us;
    PVOID obj = NULL;
    NTSTATUS status;
    if (name == NULL || out == NULL) return 0;
    *out = NULL;
    RtlInitUnicodeString(&us, name);
    if (IoDriverObjectType == NULL) return 0;
    status = ObReferenceObjectByName(&us, OBJ_CASE_INSENSITIVE, NULL, 0,
                                     *IoDriverObjectType, KernelMode, NULL, &obj);
    if (!NT_SUCCESS(status) || obj == NULL) return 0;
    *out = (PDRIVER_OBJECT)obj;
    return 1;
}

static ULONG OemCfgNetPeWritableSections(PVOID base, ULONG imageSize,
                                         ULONG *rvaOut, ULONG *sizeOut, ULONG max)
{
    IMAGE_DOS_HEADER dos;
    IMAGE_NT_HEADERS64 nt;
    IMAGE_SECTION_HEADER sec;
    ULONG count = 0, i;
    if (base == NULL || imageSize < 0x1000 || max == 0) return 0;
    if (!OemCfgNetSafeRead(&dos, base, sizeof(dos)) || dos.e_magic != IMAGE_DOS_SIGNATURE) return 0;
    if ((ULONG)dos.e_lfanew + sizeof(nt) > imageSize) return 0;
    if (!OemCfgNetSafeRead(&nt, (PUCHAR)base + (ULONG)dos.e_lfanew, sizeof(nt))) return 0;
    if (nt.Signature != IMAGE_NT_SIGNATURE || nt.OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC) return 0;
    for (i = 0; i < nt.FileHeader.NumberOfSections && count < max; ++i) {
        if (!OemCfgNetSafeRead(&sec, (PUCHAR)base + (ULONG)dos.e_lfanew +
                               sizeof(ULONG) + sizeof(IMAGE_FILE_HEADER) +
                               nt.FileHeader.SizeOfOptionalHeader + i * sizeof(sec),
                               sizeof(sec))) break;
        if (!(sec.Characteristics & IMAGE_SCN_MEM_WRITE)) continue;
        if (sec.VirtualAddress >= imageSize) continue;
        {
            ULONG vsz = sec.Misc.VirtualSize ? sec.Misc.VirtualSize : sec.SizeOfRawData;
            if (vsz == 0) continue;
            if (vsz > imageSize - sec.VirtualAddress) vsz = imageSize - sec.VirtualAddress;
            rvaOut[count] = sec.VirtualAddress;
            sizeOut[count] = vsz;
            count++;
        }
    }
    return count;
}

static int OemCfgNetBlockSeen(ULONG_PTR blocks[], ULONG count, ULONG_PTR p)
{
    ULONG i;
    for (i = 0; i < count; ++i) if (blocks[i] == p) return 1;
    return 0;
}

static int OemCfgNetPtrSeen(ULONG_PTR ptrs[], ULONG count, ULONG_PTR p)
{
    return OemCfgNetBlockSeen(ptrs, count, p);
}

/* Scan kernel buffers for exact original bytes and patch in place. */
static ULONG OemCfgNetScanRegionPatch(PVOID region, ULONG length, const OEMCFG_NET_ENTRY *e,
                                      ULONG kind, ULONG *structuredHits)
{
    PUCHAR buf;
    ULONG patched = 0, structured = 0, off;
    if (region == NULL || length < 6) return 0;
    if (length > OEMCFG_NET_EXT_SCAN) length = OEMCFG_NET_EXT_SCAN;
    buf = (PUCHAR)ExAllocatePool2(POOL_FLAG_NON_PAGED, length, 'NtpB');
    if (buf == NULL) {
        g_NetState.Failed++;
        return 0;
    }
    if (!OemCfgNetSafeRead(buf, region, length)) {
        ExFreePoolWithTag(buf, 'NtpB');
        return 0;
    }
    if (kind == OEMCFG_NET_KIND_GUID) {
        ULONG n = (e->OriginalLen >= 16) ? 16u : (ULONG)e->OriginalLen;
        ULONG want = (e->SpoofLen >= 16) ? 16u : (ULONG)e->SpoofLen;
        if (n == 16 && want == 16) {
            for (off = 0; off + 16 <= length; ++off) {
                if (memcmp(buf + off, e->Original, 16) == 0) {
                    if (OemCfgNetPatchOne((PUCHAR)region + off, e->Original, e->Spoof, 16,
                                          OEMCFG_NET_KIND_GUID)) patched++;
                    off += 15;
                }
            }
        }
    } else if (kind == OEMCFG_NET_KIND_PNP) {
        ULONG n = e->OriginalLen;
        if (n > 0 && n == e->SpoofLen && n <= OEMCFG_NET_STR_MAX) {
            /* Try raw bytes as provided (loader expands ASCII to UTF-16 when
             * requested via entries) and a 2-byte-per-char UTF-16LE copy. */
            for (off = 0; off + n <= length; ++off) {
                if (memcmp(buf + off, e->Original, n) == 0) {
                    if (OemCfgNetPatchOne((PUCHAR)region + off, e->Original, e->Spoof, n,
                                          OEMCFG_NET_KIND_PNP)) patched++;
                    off += n - 1;
                }
            }
            if (n <= 40) {
                UCHAR wOrig[2 * 40], wSpoof[2 * 40];
                ULONG i;
                for (i = 0; i < n; ++i) {
                    wOrig[i * 2] = e->Original[i]; wOrig[i * 2 + 1] = 0;
                    wSpoof[i * 2] = e->Spoof[i]; wSpoof[i * 2 + 1] = 0;
                }
                for (off = 0; off + n * 2 <= length; ++off) {
                    if (memcmp(buf + off, wOrig, n * 2) == 0) {
                        if (OemCfgNetPatchOne((PUCHAR)region + off, wOrig, wSpoof, n * 2,
                                              OEMCFG_NET_KIND_PNP)) patched++;
                        off += n * 2 - 1;
                    }
                }
            }
        }
    } else {
        /* MAC / Bluetooth address (plus reversed-endian for BD_ADDR). */
        for (off = 0; off + 6 <= length; ++off) {
            if (off + 8 <= length && buf[off] == 6 && buf[off + 1] == 0 &&
                memcmp(buf + off + 2, e->Original, 6) == 0) {
                if (OemCfgNetPatchOne((PUCHAR)region + off + 2, e->Original, e->Spoof, 6,
                                      kind)) patched++;
                if (structuredHits != NULL) structured++;
                off += 7;
                continue;
            }
            if (memcmp(buf + off, e->Original, 6) == 0) {
                if (OemCfgNetPatchOne((PUCHAR)region + off, e->Original, e->Spoof, 6,
                                      kind)) patched++;
                off += 5;
                continue;
            }
            if (kind == OEMCFG_NET_KIND_BLUETOOTH_RADIO) {
                UCHAR ro[6], rs[6];
                ULONG j;
                for (j = 0; j < 6; ++j) {
                    ro[j] = e->Original[5 - j];
                    rs[j] = e->Spoof[5 - j];
                }
                if (memcmp(buf + off, ro, 6) == 0) {
                    if (OemCfgNetPatchOne((PUCHAR)region + off, ro, rs, 6, kind)) patched++;
                    off += 5;
                }
            }
        }
    }
    if (structuredHits != NULL) *structuredHits += structured;
    ExFreePoolWithTag(buf, 'NtpB');
    return patched;
}

static void OemCfgNetScanMiniportBlocks(const OEMCFG_NET_ENTRY *e, ULONG kind)
{
    PDRIVER_OBJECT ndis = NULL;
    ULONG_PTR blocks[OEMCFG_NET_BLOCK_MAX];
    ULONG_PTR probed[OEMCFG_NET_POINTER_MAX];
    ULONG blockCount = 0, probeCount = 0, si, slot;
    ULONG secRva[OEMCFG_NET_SECTION_MAX], secSize[OEMCFG_NET_SECTION_MAX], secCount;
    PUCHAR base;
    ULONG blockSizeBuf = 0x8000;
    PUCHAR blockBuf = NULL;

    if (!OemCfgNetGetDriverObject(L"\\Driver\\NDIS", &ndis) || ndis == NULL) return;
    base = (PUCHAR)ndis->DriverStart;
    if (base == NULL || ndis->DriverSize < 0x1000) {
        ObDereferenceObject(ndis);
        return;
    }
    secCount = OemCfgNetPeWritableSections(base, ndis->DriverSize, secRva, secSize,
                                           OEMCFG_NET_SECTION_MAX);
    blockBuf = (PUCHAR)ExAllocatePool2(POOL_FLAG_NON_PAGED, blockSizeBuf, 'NtpK');
    if (blockBuf == NULL) {
        g_NetState.Failed++;
        ObDereferenceObject(ndis);
        return;
    }

    /* 1) Find NDIS_MINIPORT_BLOCK candidates referenced from ndis.sys writable
     * sections. Validate the public NDIS_OBJECT_HEADER (Type=0x11). */
    for (si = 0; si < secCount && blockCount < OEMCFG_NET_BLOCK_MAX; ++si) {
        ULONG slots = secSize[si] / sizeof(ULONG_PTR);
        if (slots > 16384) slots = 16384;
        for (slot = 0; slot < slots && blockCount < OEMCFG_NET_BLOCK_MAX; ++slot) {
            ULONG_PTR cand = ((ULONG_PTR *)(base + secRva[si]))[slot];
            u8 hdr[8];
            if (!OemCfgNetIsKernelPtr(cand)) continue;
            if (OemCfgNetBlockSeen(blocks, blockCount, cand)) continue;
            if (!OemCfgNetSafeRead(hdr, (PVOID)cand, sizeof(hdr))) continue;
            if (!OemCfgNetMiniportHeaderValid(hdr)) continue;
            blocks[blockCount++] = cand;
        }
    }
    g_NetState.ScanBlocks += blockCount;

    /* 2) BFS through block pointers (NextGlobalMiniport/NextMiniport) and patch
     * each block plus pointer targets (GeneralAttributes, IF_BLOCK copies). */
    for (si = 0; si < blockCount; ++si) {
        u8 hdr[8];
        USHORT bsize;
        ULONG j;
        if (!OemCfgNetSafeRead(hdr, (PVOID)blocks[si], sizeof(hdr))) continue;
        bsize = (USHORT)(hdr[2] | ((USHORT)hdr[3] << 8));
        if (bsize < 0x200 || bsize > blockSizeBuf) bsize = 0x1000;
        if (!OemCfgNetSafeRead(blockBuf, (PVOID)blocks[si], bsize)) continue;
        (void)OemCfgNetScanRegionPatch((PVOID)blocks[si], bsize, e, kind, NULL);

        for (j = 0; j + sizeof(ULONG_PTR) <= bsize; j += sizeof(ULONG_PTR)) {
            ULONG_PTR ptr;
            u8 targetHdr[8];
            RtlCopyMemory(&ptr, blockBuf + j, sizeof(ptr));
            if (!OemCfgNetIsKernelPtr(ptr) || ptr == blocks[si]) continue;
            if (OemCfgNetBlockSeen(blocks, blockCount, ptr)) continue;
            if (blockCount < OEMCFG_NET_BLOCK_MAX &&
                OemCfgNetSafeRead(targetHdr, (PVOID)ptr, sizeof(targetHdr)) &&
                OemCfgNetMiniportHeaderValid(targetHdr)) {
                blocks[blockCount++] = ptr;
                g_NetState.ScanBlocks++;
                continue;
            }
            if (probeCount < OEMCFG_NET_POINTER_MAX && !OemCfgNetPtrSeen(probed, probeCount, ptr)) {
                probed[probeCount++] = ptr;
                (void)OemCfgNetScanRegionPatch((PVOID)ptr, OEMCFG_NET_PTR_PROBE, e, kind, NULL);
            }
        }
    }

    /* 3) Probe remaining ndis.sys writable-section pointers for IF_BLOCK
     * copies (PermanentPhysAddress / ifPhysAddress at the documented offsets
     * are caught by the structured 06 00 + MAC pattern). Also follow one
     * bounded pointer level from each candidate (filter blocks point at
     * NDIS_IF_BLOCK / miniport objects). */
    probeCount = 0;
    {
        ULONG_PTR secondary[128];
        ULONG secondaryCount = 0;
        for (si = 0; si < secCount; ++si) {
            ULONG slots = secSize[si] / sizeof(ULONG_PTR);
            if (slots > 8192) slots = 8192;
            for (slot = 0; slot < slots && probeCount < OEMCFG_NET_POINTER_MAX; ++slot) {
                ULONG_PTR cand = ((ULONG_PTR *)(base + secRva[si]))[slot];
                ULONG rel;
                if (!OemCfgNetIsKernelPtr(cand)) continue;
                if (OemCfgNetBlockSeen(blocks, blockCount, cand)) continue;
                if (OemCfgNetPtrSeen(probed, probeCount, cand)) continue;
                probed[probeCount++] = cand;
                (void)OemCfgNetScanRegionPatch((PVOID)cand, OEMCFG_NET_PTR_PROBE, e, kind, NULL);
                if (secondaryCount >= 128) continue;
                if (!OemCfgNetSafeRead(blockBuf, (PVOID)cand, 0x200)) continue;
                for (rel = 0; rel + sizeof(ULONG_PTR) <= 0x200 && secondaryCount < 128;
                     rel += sizeof(ULONG_PTR)) {
                    ULONG_PTR p2;
                    RtlCopyMemory(&p2, blockBuf + rel, sizeof(p2));
                    if (!OemCfgNetIsKernelPtr(p2) || p2 == cand) continue;
                    if (OemCfgNetBlockSeen(blocks, blockCount, p2)) continue;
                    if (OemCfgNetBlockSeen(probed, probeCount, p2)) continue;
                    if (OemCfgNetBlockSeen(secondary, secondaryCount, p2)) continue;
                    secondary[secondaryCount++] = p2;
                    (void)OemCfgNetScanRegionPatch((PVOID)p2, 0x400, e, kind, NULL);
                }
            }
        }
    }

    ExFreePoolWithTag(blockBuf, 'NtpK');
    ObDereferenceObject(ndis);
}

static void OemCfgNetScanDriverExtensions(const WCHAR *driverName,
                                          const OEMCFG_NET_ENTRY *e, ULONG kind)
{
    PDRIVER_OBJECT drv = NULL;
    PDEVICE_OBJECT dev;
    ULONG devCount = 0;
    if (!OemCfgNetGetDriverObject(driverName, &drv) || drv == NULL) return;
    dev = drv->DeviceObject;
    while (dev != NULL && devCount < 24) {
        if (dev->DeviceExtension != NULL &&
            OemCfgNetIsKernelPtr((ULONG_PTR)dev->DeviceExtension)) {
            (void)OemCfgNetScanRegionPatch(dev->DeviceExtension, OEMCFG_NET_EXT_SCAN, e, kind, NULL);
        }
        dev = dev->NextDevice;
        devCount++;
    }
    ObDereferenceObject(drv);
}

static void OemCfgNetApplyEntry(const OEMCFG_NET_ENTRY *e)
{
    static const WCHAR *const kNicDrivers[] = {
        L"\\Driver\\e1iexpress", L"\\Driver\\e1dexpress", L"\\Driver\\e1rexpress",
        L"\\Driver\\igc", L"\\Driver\\rt640x64", L"\\Driver\\rt68cx21",
        L"\\Driver\\rtwlane", L"\\Driver\\rtwlane_13", L"\\Driver\\Netwtw08",
        L"\\Driver\\Netwtw10", L"\\Driver\\Netwtw12", L"\\Driver\\b57nd60a",
        L"\\Driver\\bcmasp", L"\\Driver\\mlx4eth63", L"\\Driver\\vmxnet3ndis6",
        L"\\Driver\\netvsc", L"\\Driver\\vwifimp", L"\\Driver\\vwifibus",
        /* vwifimp/wanarp shared services are never stopped or reconfigured;
         * their cached driver-extension addresses are patched in memory only
         * (no service state/journal mutation, connectivity stays up). */
        L"\\Driver\\wanarp", L"\\Driver\\bthpan", L"\\Driver\\BthPan", L"\\Driver\\usb8023"
    };
    static const WCHAR *const kBtDrivers[] = {
        L"\\Driver\\BTHPORT", L"\\Driver\\BTHUSB", L"\\Driver\\BthEnum",
        L"\\Driver\\bthpan", L"\\Driver\\BthPan", L"\\Driver\\bthmodem"
    };
    ULONG i;
    if (e->Kind == OEMCFG_NET_KIND_MAC) {
        if (e->OriginalLen < 6 || e->SpoofLen < 6) return;
        OemCfgNetScanMiniportBlocks(e, OEMCFG_NET_KIND_MAC);
        for (i = 0; i < sizeof(kNicDrivers) / sizeof(kNicDrivers[0]); ++i) {
            OemCfgNetScanDriverExtensions(kNicDrivers[i], e, OEMCFG_NET_KIND_MAC);
        }
    } else if (e->Kind == OEMCFG_NET_KIND_BLUETOOTH_RADIO) {
        if (e->OriginalLen < 6 || e->SpoofLen < 6) return;
        for (i = 0; i < sizeof(kBtDrivers) / sizeof(kBtDrivers[0]); ++i) {
            OemCfgNetScanDriverExtensions(kBtDrivers[i], e, OEMCFG_NET_KIND_BLUETOOTH_RADIO);
        }
        OemCfgNetScanMiniportBlocks(e, OEMCFG_NET_KIND_BLUETOOTH_RADIO);
    } else if (e->Kind == OEMCFG_NET_KIND_GUID) {
        if ((g_NetState.PlanFlags & OEMCFG_NET_PLAN_FLAG_GUID) == 0) return;
        if (e->OriginalLen < 16 || e->SpoofLen < 16) return;
        OemCfgNetScanMiniportBlocks(e, OEMCFG_NET_KIND_GUID);
        for (i = 0; i < sizeof(kNicDrivers) / sizeof(kNicDrivers[0]); ++i) {
            OemCfgNetScanDriverExtensions(kNicDrivers[i], e, OEMCFG_NET_KIND_GUID);
        }
    } else if (e->Kind == OEMCFG_NET_KIND_PNP) {
        if (e->OriginalLen == 0 || e->OriginalLen > 96 || e->OriginalLen != e->SpoofLen) return;
        OemCfgNetScanMiniportBlocks(e, OEMCFG_NET_KIND_PNP);
        for (i = 0; i < sizeof(kNicDrivers) / sizeof(kNicDrivers[0]); ++i) {
            OemCfgNetScanDriverExtensions(kNicDrivers[i], e, OEMCFG_NET_KIND_PNP);
        }
        for (i = 0; i < sizeof(kBtDrivers) / sizeof(kBtDrivers[0]); ++i) {
            OemCfgNetScanDriverExtensions(kBtDrivers[i], e, OEMCFG_NET_KIND_PNP);
        }
    }
}

static void OemCfgNetRestoreAllLocked(void)
{
    ULONG i;
    u8 cur[OEMCFG_NET_STR_MAX];
    for (i = g_NetState.SiteCount; i > 0; --i) {
        OEMCFG_NET_SITE *s = &g_NetState.Sites[i - 1];
        if (!s->Active) continue;
        if (OemCfgNetSafeRead(cur, s->Address, s->Len)) {
            if (memcmp(cur, s->Patched, s->Len) == 0) {
                if (OemCfgNetSafeWrite(s->Address, s->Original, s->Len)) {
                    g_NetState.RestoreWrites++;
                } else {
                    g_NetState.Failed++;
                }
            } else if (memcmp(cur, s->Original, s->Len) != 0) {
                /* Memory was rewritten by the OS after our patch; do not
                 * clobber a fresh value or reused allocation. */
                g_NetState.Failed++;
            }
        } else {
            g_NetState.Failed++;
        }
        s->Active = 0;
    }
    g_NetState.SiteCount = 0;
    g_NetState.Active = 0;
}

static NTSTATUS OemCfgNetHandleApply(PVOID input, ULONG inputLen)
{
    OEMCFG_NET_PLAN_HEADER hdr;
    ULONG i;
    NTSTATUS status = STATUS_SUCCESS;
    if (!OemCfgFilterSeedValid()) return STATUS_INVALID_PARAMETER;
    if (KeGetCurrentIrql() != PASSIVE_LEVEL) return STATUS_INVALID_DEVICE_STATE;
    if (!OemCfgNetPlanValidate((const u8 *)input, inputLen, &hdr)) return STATUS_INVALID_PARAMETER;
    OemCfgNetInit();
    KeWaitForSingleObject(&g_NetMutex, Executive, KernelMode, FALSE, NULL);
    if (g_NetState.SiteCount > 0 || g_NetState.Active) {
        OemCfgNetRestoreAllLocked();
    }
    RtlZeroMemory(g_NetState.Entries, sizeof(g_NetState.Entries));
    g_NetState.PlanEntries = hdr.Count;
    g_NetState.PlanFlags = hdr.Flags;
    g_NetState.Active = (hdr.Flags & OEMCFG_NET_PLAN_FLAG_DRY_RUN) ? 0u : 1u;
    {
        const OEMCFG_NET_ENTRY *entries =
            (const OEMCFG_NET_ENTRY *)((const u8 *)input + sizeof(OEMCFG_NET_PLAN_HEADER));
        for (i = 0; i < hdr.Count && i < OEMCFG_NET_MAX_ENTRIES; ++i) {
            g_NetState.Entries[i] = entries[i];
        }
    }
    if (g_NetState.Active) {
        for (i = 0; i < hdr.Count && i < OEMCFG_NET_MAX_ENTRIES; ++i) {
            OemCfgNetApplyEntry(&g_NetState.Entries[i]);
        }
        /* Report active only when at least one live site was actually patched
         * (plan accepted with no matching NDIS/driver memory is reported as
         * inactive with sites=0 instead of claiming success). */
        if (g_NetState.SiteCount == 0) g_NetState.Active = 0;
    }
    KeReleaseMutex(&g_NetMutex, FALSE);
    return status;
}

static NTSTATUS OemCfgNetHandleRestore(void)
{
    if (KeGetCurrentIrql() != PASSIVE_LEVEL) return STATUS_INVALID_DEVICE_STATE;
    OemCfgNetInit();
    KeWaitForSingleObject(&g_NetMutex, Executive, KernelMode, FALSE, NULL);
    OemCfgNetRestoreAllLocked();
    RtlZeroMemory(g_NetState.Entries, sizeof(g_NetState.Entries));
    g_NetState.PlanEntries = 0;
    g_NetState.PlanFlags = 0;
    KeReleaseMutex(&g_NetMutex, FALSE);
    return STATUS_SUCCESS;
}

static void OemCfgNetFillStatus(OEMCFG_NET_STATUS *out, ULONG outLen)
{
    OEMCFG_NET_STATUS st;
    if (out == NULL || outLen == 0) return;
    RtlZeroMemory(&st, sizeof(st));
    if (!g_NetInitDone) {
        st.Magic = OEMCFG_NET_STATUS_MAGIC;
    } else {
        KeWaitForSingleObject(&g_NetMutex, Executive, KernelMode, FALSE, NULL);
        st.Magic = OEMCFG_NET_STATUS_MAGIC;
        st.Active = g_NetState.Active;
        st.PlanEntries = g_NetState.PlanEntries;
        st.PlanFlags = g_NetState.PlanFlags;
        st.Sites = g_NetState.SiteCount;
        st.MacSites = g_NetState.MacSites;
        st.BluetoothSites = g_NetState.BluetoothSites;
        st.GuidSites = g_NetState.GuidSites;
        st.PnpSites = g_NetState.PnpSites;
        st.RestoreWrites = g_NetState.RestoreWrites;
        st.Failed = g_NetState.Failed;
        st.ScanBlocks = g_NetState.ScanBlocks;
        KeReleaseMutex(&g_NetMutex, FALSE);
    }
    if (outLen > (ULONG)sizeof(st)) outLen = (ULONG)sizeof(st);
    RtlCopyMemory(out, &st, outLen);
}
#endif /* !OEMCFG_HOST_TEST */

#endif /* OEMCFG_NET_H */
