from __future__ import annotations

import hashlib
import struct
import zlib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def _read(rel: str) -> str:
    return (ROOT / rel).read_text(encoding="utf-8")


def _sha(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def _derive_uuid(seed: str, domain: str) -> bytes:
    return _sha(("hwidlab/" + domain + ":" + seed).encode())[:16]


def _format_uuid(raw: bytes, braces: bool, upper: bool, set_v4: bool = True) -> str:
    b = bytearray(raw)
    if set_v4:
        b[6] = (b[6] & 0x0F) | 0x40
        b[8] = (b[8] & 0x3F) | 0x80
    digits = "0123456789ABCDEF" if upper else "0123456789abcdef"
    out = "{" if braces else ""
    for i, x in enumerate(b):
        if i in (4, 6, 8, 10):
            out += "-"
        out += digits[x >> 4] + digits[x & 0xF]
    return out + ("}" if braces else "")


def _derive_guid(seed: str, domain: str, orig: str) -> str:
    braces = len(orig) == 38 and orig[0] == "{" and orig[-1] == "}"
    core = orig[1:-1] if braces else orig
    assert len(core) == 36
    upper = not any("a" <= c <= "f" for c in core)
    for attempt in range(16):
        dom = domain + ":" + core.lower() + (f":{attempt}" if attempt else "")
        text = _format_uuid(_derive_uuid(seed, dom), braces, upper)
        if text != orig:
            return text
    raise AssertionError("no distinct guid")


def _derive_fixed_token(seed: str, domain: str, orig: str) -> str:
    all_hex = all(c in "0123456789abcdefABCDEF" for c in orig)
    for attempt in range(16):
        material = f"hwidlab/activation/v1/{domain}:{seed}:{orig}" + (f":{attempt}" if attempt else "")
        h = _sha(material.encode())
        pos = 0
        out = []
        for c in orig:
            if c.isdigit() and c.isascii():
                if pos >= len(h):
                    h = _sha(h)
                    pos = 0
                out.append("0123456789"[h[pos] % 10])
                pos += 1
            elif "A" <= c <= "Z":
                if pos >= len(h):
                    h = _sha(h)
                    pos = 0
                alpha = "ABCDEF" if all_hex else "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
                out.append(alpha[h[pos] % len(alpha)])
                pos += 1
            elif "a" <= c <= "z":
                if pos >= len(h):
                    h = _sha(h)
                    pos = 0
                alpha = "abcdef" if all_hex else "abcdefghijklmnopqrstuvwxyz"
                out.append(alpha[h[pos] % len(alpha)])
                pos += 1
            else:
                out.append(c)
        text = "".join(out)
        if text != orig:
            return text
    raise AssertionError("no distinct token")


def _derive_u32(seed: str, domain: str, value: int) -> int:
    if value == 0:
        return 0
    h = _sha(f"hwidlab/activation/v1/{domain}:{seed}:{value}".encode())
    out = int.from_bytes(h[:4], "little")
    if out == value:
        out ^= 0x5A5A5A5A
    return out or 1


def _derive_binary(seed: str, domain: str, orig: bytes, prefix_keep: int = 0) -> bytes:
    for attempt in range(16):
        material = (
            f"hwidlab/activation/v1/{domain}:{seed}:{orig.hex()}"
            + (f":{attempt}" if attempt else "")
        ).encode()
        out = bytearray()
        block = 0
        while len(out) < len(orig):
            out.extend(_sha(material + b":" + str(block).encode()))
            block += 1
        out = bytearray(out[: len(orig)])
        if 0 < prefix_keep < len(out):
            out[:prefix_keep] = orig[:prefix_keep]
        if bytes(out) != orig:
            return bytes(out)
    raise AssertionError("no distinct binary")


def _derived_product_id(seed: str, orig: str) -> str:
    h = _sha(f"hwidlab/hwidctl/v1/product-id:{seed}:{orig}".encode())
    return "00330-%05u-%05u-AA%03u" % (
        ((h[0] << 8) | h[1]) % 100000,
        ((h[2] << 8) | h[3]) % 100000,
        h[4] % 1000,
    )


def _spp_domain(name: str) -> str:
    low = name.lower()
    if low == "activationid":
        return "windows-activation-id"
    if low in ("hardwareid", "hardwarehash"):
        return "activation-hardware-id"
    if low == "installationid":
        return "activation-installation-id"
    return "spp-" + low


def _derive_spp_value(seed: str, name: str, orig_type: str, orig: bytes) -> bytes:
    dom = _spp_domain(name)
    if orig_type == "binary":
        return _derive_binary(seed, dom, orig)
    if orig_type in ("sz", "expand_sz"):
        text = orig.decode("utf-16le").split("\0")[0]
        try:
            repl = _derive_guid(seed, dom, text)
        except AssertionError:
            repl = _derive_fixed_token(seed, dom, text)
        return (repl + "\0").encode("utf-16le")
    raise AssertionError(orig_type)


def _spp_write_allowed(
    cur_type: str,
    cur_data: bytes,
    orig_type: str,
    orig_data: bytes,
    want_type: str,
    want_data: bytes,
) -> bool:
    if cur_type == want_type and cur_data == want_data:
        return False
    return cur_type == orig_type and cur_data == orig_data


def _dpid3(seed: str, orig: bytes, source: str = "") -> bytes:
    b = bytearray(orig)
    pid = orig[8:32].split(b"\0")[0].decode("ascii")
    if pid:
        newpid = _derived_product_id(seed, source or pid)
        b[8:32] = newpid.encode().ljust(24, b"\0")[:24]
    for off in (104, 132):
        token = orig[off : off + 8].split(b"\0")[0].decode("ascii")
        if token:
            new_token = _derive_fixed_token(seed, "activation-hardware-id", token).encode()[:8]
            b[off : off + 8] = new_token.ljust(8, b"\0")
    for off, dom in (
        (116, "dpid3-bios-checksum-static"),
        (120, "dpid3-volume-serial-static"),
        (124, "dpid3-total-ram-static"),
        (128, "dpid3-video-bios-checksum-static"),
        (144, "dpid3-bios-checksum-dynamic"),
        (148, "dpid3-volume-serial-dynamic"),
        (152, "dpid3-total-ram-dynamic"),
        (156, "dpid3-video-bios-checksum-dynamic"),
    ):
        struct.pack_into("<I", b, off, _derive_u32(seed, dom, struct.unpack_from("<I", orig, off)[0]))
    struct.pack_into("<I", b, 160, (zlib.crc32(bytes(b[:160])) & 0xFFFFFFFF) ^ 0xFFFFFFFF)
    return bytes(b)


def _dpid4(seed: str, orig: bytes) -> bytes:
    b = bytearray(orig)
    raw = orig[136:264]
    end = 0
    while end + 1 < len(raw):
        if raw[end] == 0 and raw[end + 1] == 0:
            break
        end += 2
    act = raw[:end].decode("utf-16le")
    new_act = _derive_guid(seed, "windows-activation-id", act)
    encoded = new_act.encode("utf-16le") + b"\0\0"
    b[136:264] = encoded.ljust(128, b"\0")
    adv_raw = orig[8:136]
    adv_end = 0
    while adv_end + 1 < len(adv_raw):
        if adv_raw[adv_end] == 0 and adv_raw[adv_end + 1] == 0:
            break
        adv_end += 2
    adv = adv_raw[:adv_end].decode("utf-16le")
    if adv:
        new_adv = _derive_fixed_token(seed, "dpid4-advanced-pid", adv)
        assert len(new_adv) == len(adv)
        for i, ch in enumerate(new_adv):
            b[8 + i * 2] = ord(ch)
            b[8 + i * 2 + 1] = 0
    b[856:888] = b"\0" * 32
    b[856:888] = _sha(bytes(b[:1272]))
    return bytes(b)


def _fallback_binary(orig: bytes, prefix_keep: int = 0) -> bytes:
    out = bytearray(orig)
    flip = prefix_keep if 0 < prefix_keep < len(out) else 0
    out[flip] ^= 0x5A
    return bytes(out)


def _synthetic_dpid3() -> bytes:
    b = bytearray(164)
    struct.pack_into("<I", b, 0, 164)
    struct.pack_into("<H", b, 4, 3)
    b[8:32] = b"00330-12345-67890-AA111".ljust(24, b"\0")
    b[36:52] = b"Professional".ljust(16, b"\0")
    b[52:68] = bytes(range(15)) + b"\0"
    struct.pack_into("<I", b, 72, 0x55667788)
    struct.pack_into("<I", b, 76, 0x12345678)
    struct.pack_into("<I", b, 80, 3)
    b[92:100] = b"12345678"
    struct.pack_into("<I", b, 100, 0xAABBCCDD)
    b[104:112] = b"AB12CD34"
    struct.pack_into("<I", b, 112, 1)
    struct.pack_into("<I", b, 116, 0x11223344)
    struct.pack_into("<I", b, 120, 0x55667788)
    struct.pack_into("<I", b, 124, 0x80000000)
    struct.pack_into("<I", b, 128, 0x99AABBCC)
    b[132:140] = b"EF56GH78"
    struct.pack_into("<I", b, 140, 2)
    struct.pack_into("<I", b, 144, 0x10203040)
    struct.pack_into("<I", b, 148, 0x50607080)
    struct.pack_into("<I", b, 152, 0x80000000)
    struct.pack_into("<I", b, 156, 0xA1B2C3D4)
    struct.pack_into("<I", b, 160, (zlib.crc32(bytes(b[:160])) & 0xFFFFFFFF) ^ 0xFFFFFFFF)
    return bytes(b)


def _synthetic_dpid4() -> bytes:
    b = bytearray(1272)
    struct.pack_into("<I", b, 0, 1272)
    struct.pack_into("<H", b, 4, 4)
    adv = "00330-12345-67890-AA111".encode("utf-16le")
    b[8 : 8 + len(adv)] = adv
    act = "{DF96023B-DCD9-4BE2-AFA0-C6C871159EBE}".encode("utf-16le")
    b[136 : 136 + len(act)] = act
    b[808:824] = bytes(range(15)) + b"\0"
    b[824:856] = _sha(bytes(b[808:824]))
    b[856:888] = b"\0" * 32
    b[856:888] = _sha(bytes(b[:1272]))
    return bytes(b)


def test_activation_cfgctl_selftest_golden_vectors() -> None:
    cfg = _read("lab/CfgCtl.cpp")
    for token in (
        "Crc32Ieee",
        "DeriveFixedAsciiToken",
        "DeriveActivationGuidText",
        "DerivedActivationBinary",
        "DerivedActivationBinaryFallback",
        "ApplyActivationPrefixKeep",
        "BuildDerivedDpid2",
        "BuildDerivedDpid3",
        "BuildDerivedDpid4",
        "BuildDerivedClientHwid",
        "IsSppIdentifierValueName",
        "BuildDerivedSppIdentifierValue",
        "SppActivationDomain",
        "IsSppLiveIdentifierWriteAllowed",
        "SppLiveIdentifiersOptIn",
        "AddActivationLicensingPlan",
        "ScrubActivationLicensing",
        "kActivationCurrentVersionKey",
        "kActivationDefaultProductKey2Key",
        "kActivationWowCurrentVersionKey",
        "kActivationWowDefaultProductKey2Key",
        "kActivationSppKey",
        "kActivationMsLicensingHardwareKey",
        "kActivationGuidDomain",
        "kActivationHardwareIdDomain",
        "AddActivationLicensingPlan(plan, seedUtf8, activationProductIdSource,",
        "ScrubActivationLicensing(seedUtf8, journalRecs)",
        "activation_updated=",
        "--spp-identifiers",
        "--skip-spp",
    ):
        assert token in cfg, token

    # Python reference vectors must equal the golden constants in the C++ selftest.
    tok = _derive_fixed_token("test-seed", "activation-hardware-id", "AB12CD34")
    assert tok == "AA83BB31"
    assert _derive_fixed_token("test-seed", "activation-hardware-id", "12345678") == "31787129"
    assert _derive_fixed_token("test-seed", "activation-hardware-id", "a1b2c3d4e5f6") == "d1c0d5e4e0e4"
    guid = _derive_guid("test-seed", "windows-activation-id", "{DF96023B-DCD9-4BE2-AFA0-C6C871159EBE}")
    assert guid == "{4E6FA111-69DA-4264-8538-8BBD5B9F688F}"
    assert _derive_guid("other-seed", "windows-activation-id", "{DF96023B-DCD9-4BE2-AFA0-C6C871159EBE}") == "{D7648B40-B31C-451B-B646-989AB23E6E7C}"
    assert _derive_u32("test-seed", "dpid3-bios-checksum-static", 0x11223344) == 0x8E8BABF8

    d3 = _synthetic_dpid3()
    r3 = _dpid3("test-seed", d3)
    assert r3[8:32].split(b"\0")[0] == b"00330-07145-32580-AA055"
    assert r3[104:112].split(b"\0")[0] == b"AA83BB31"
    assert r3[132:140].split(b"\0")[0] == b"AQ89UC85"
    assert struct.unpack_from("<I", r3, 116)[0] == 0x8E8BABF8
    assert struct.unpack_from("<I", r3, 156)[0] == 0x0A37F968
    assert struct.unpack_from("<I", r3, 160)[0] == 0xDCFF58B0
    assert struct.unpack_from("<I", r3, 160)[0] == ((zlib.crc32(r3[:160]) & 0xFFFFFFFF) ^ 0xFFFFFFFF)
    assert r3[112:116] == d3[112:116] and r3[140:144] == d3[140:144]
    assert r3[52:68] == d3[52:68]
    assert _dpid3("other-seed", d3)[104:112].split(b"\0")[0] == b"BE00BB17"

    # DPID3 ProductId aligns to the shared CurrentVersion ProductId source even
    # when the cached blob ProductId drifted before apply (upgraded images).
    d3_drift = bytearray(d3)
    d3_drift[8:32] = b"00330-99999-88888-AA777".ljust(24, b"\0")
    assert _dpid3("test-seed", bytes(d3_drift), source="00330-12345-67890-AA111") == r3
    assert _dpid3("test-seed", bytes(d3_drift))[8:32].split(b"\0")[0] == b"00330-17916-39647-AA069"

    d4 = _synthetic_dpid4()
    r4 = _dpid4("test-seed", d4)
    act_chars = []
    for i in range(136, 264, 2):
        ch = r4[i] | (r4[i + 1] << 8)
        if ch == 0:
            break
        act_chars.append(chr(ch))
    assert "".join(act_chars) == "{4E6FA111-69DA-4264-8538-8BBD5B9F688F}"
    adv_chars = []
    for i in range(8, 136, 2):
        ch = r4[i] | (r4[i + 1] << 8)
        if ch == 0:
            break
        adv_chars.append(chr(ch))
    assert "".join(adv_chars) == "41027-75106-33720-EE658"
    zeroed = bytearray(r4)
    zeroed[856:888] = b"\0" * 32
    assert r4[856:888] == _sha(bytes(zeroed))
    assert r4[808:824] == d4[808:824]
    assert r4[824:856] == d4[824:856]
    r4_other = _dpid4("other-seed", d4)
    other_adv = []
    for i in range(8, 136, 2):
        ch = r4_other[i] | (r4_other[i + 1] << 8)
        if ch == 0:
            break
        other_adv.append(chr(ch))
    assert "".join(other_adv) == "50116-67610-58211-XB593"

    # Shared content-keyed domains: same original identifier on DPID4 and SPP
    # ActivationID / DPID3 and SPP HardwareID derives to the same spoofed value.
    spp_act = _derive_spp_value(
        "test-seed", "ActivationID", "sz", "{DF96023B-DCD9-4BE2-AFA0-C6C871159EBE}\0".encode("utf-16le")
    ).decode("utf-16le").split("\0")[0]
    assert spp_act == "".join(act_chars)
    spp_hwid = _derive_spp_value("test-seed", "HardwareID", "sz", "AB12CD34\0".encode("utf-16le")).decode("utf-16le").split("\0")[0]
    assert spp_hwid == "AA83BB31" == r3[104:112].split(b"\0")[0].decode()
    spp_bin = bytes(range(16))
    assert _derive_spp_value("test-seed", "HardwareHash", "binary", spp_bin) == _derive_spp_value(
        "test-seed", "HardwareID", "binary", spp_bin
    )
    assert _derive_spp_value("test-seed", "HardwareHash", "binary", spp_bin).hex() == "cac9c90f5b8ad0d7d96677f1186e889e"

    ch = bytes([1, 0, 0, 0]) + bytes(range(16))
    rch = _derive_binary("test-seed", "mslicensing-client-hwid", ch, prefix_keep=4)
    assert rch.hex() == "010000008a7143491e0888813ec5af6f87813c7f"
    assert rch[:4] == ch[:4]
    assert _derive_binary("other-seed", "mslicensing-client-hwid", ch, prefix_keep=4).hex() == "010000002e58d9e89f9108756b3679e9e3fb0f9e"

    spp = bytes(range(16))
    rspp = _derive_binary("test-seed", "activation-hardware-id", spp)
    assert rspp.hex() == "cac9c90f5b8ad0d7d96677f1186e889e"
    assert _derive_binary("other-seed", "activation-hardware-id", spp).hex() == "33574c846b74a8ca433fd88b74ec486a"

    # Fallback preserves ClientHWID prefixKeep bytes.
    fb = _fallback_binary(ch, 4)
    assert fb.hex() == "010000005a0102030405060708090a0b0c0d0e0f"
    assert fb[:4] == ch[:4] and fb[4] != ch[4]
    assert _fallback_binary(ch, 0) != ch

    # SPP live identifier guard: original/refreshed/derived/idempotent semantics.
    assert _spp_write_allowed("binary", spp, "binary", spp, "binary", rspp)
    assert not _spp_write_allowed("binary", rspp, "binary", spp, "binary", rspp)
    assert not _spp_write_allowed("binary", b"\xee" * 16, "binary", spp, "binary", rspp)
    assert not _spp_write_allowed("sz", spp, "binary", spp, "binary", rspp)
    assert not _spp_write_allowed("binary", spp, "binary", spp, "binary", spp)

    # The golden strings/hex values asserted above are present in the C++ selftest.
    for literal in (
        '"AA83BB31"',
        '"31787129"',
        '"d1c0d5e4e0e4"',
        '"BE00BB17"',
        '"{4E6FA111-69DA-4264-8538-8BBD5B9F688F}"',
        '"{D7648B40-B31C-451B-B646-989AB23E6E7C}"',
        '"00330-07145-32580-AA055"',
        '"AQ89UC85"',
        '"41027-75106-33720-EE658"',
        '"50116-67610-58211-XB593"',
        "0x8e8babf8u",
        "0x0a37f968u",
        "0xdcff58b0u",
        '"010000008a7143491e0888813ec5af6f87813c7f"',
        '"010000002e58d9e89f9108756b3679e9e3fb0f9e"',
        '"cac9c90f5b8ad0d7d96677f1186e889e"',
        '"33574c846b74a8ca433fd88b74ec486a"',
        '"010000005a0102030405060708090a0b0c0d0e0f"',
    ):
        assert literal in cfg, literal

    labels = (
        "activation crc32 vector",
        "activation fixed token golden",
        "activation fixed token deterministic seed separated",
        "activation fixed token digits",
        "activation fixed token hex lower",
        "activation guid braces upper golden",
        "activation guid lower plain golden",
        "activation guid seed separated",
        "activation guid malformed skipped",
        "activation u32 golden zero and seed separated",
        "activation dpid3 valid",
        "activation dpid3 pid/hardware id golden",
        "activation dpid3 hash fields golden",
        "activation dpid3 crc valid and key/type preserved",
        "activation dpid3 deterministic and seed separated",
        "activation dpid3 productid aligned to shared source",
        "activation dpid2 productid golden",
        "activation dpid2 malformed skipped",
        "activation dpid4 valid",
        "activation dpid4 activationid golden",
        "activation dpid4 advancedpid golden",
        "activation dpid4 hash valid and key preserved",
        "activation dpid4 deterministic and seed separated",
        "activation dpid4 malformed skipped",
        "activation mslicensing clienthwid golden prefix",
        "activation mslicensing clienthwid deterministic seed separated",
        "activation binary fallback preserves prefix",
        "activation spp identifier value names",
        "activation spp binary golden",
        "activation spp binary deterministic seed separated",
        "activation spp guid text derived",
        "activation spp empty binary skipped",
        "activation hardwareid coherence dpid3/spp",
        "activation hardwareid coherence binary shared domain",
        "activation spp write guard original/derived/refreshed",
        "activation spp live identifiers default-safe opt-in",
        "activation journal restore parity",
    )
    for label in labels:
        assert label in cfg, label


def test_activation_safety_contract_and_consistency_checks() -> None:
    cfg = _read("lab/CfgCtl.cpp")
    # Installed product key / SPP token store / BackupProductKeyDefault are left
    # untouched on purpose; CDKeyBytes in DPID4 is not rewritten.
    name_fn = cfg[cfg.index("bool IsSppIdentifierValueName("):]
    name_fn = name_fn[: name_fn.index("}\n", name_fn.index("return")) + 2]
    assert "backupproductkeydefault" not in name_fn.lower()
    dpid4_ctx = cfg[cfg.index("// DigitalProductId4 v4"):]
    dpid4_fn = dpid4_ctx[: dpid4_ctx.index("\n}\n")]
    assert "808" not in dpid4_fn
    assert "824" not in dpid4_fn
    assert "CDKeyBytes" in dpid4_fn  # documented untouched field
    # Original bytes are journaled as ordinary reg records with write-ahead
    # apply then scrub replay from journal originals.
    assert "change.old.data = e.data;" in cfg
    assert "AddRegBinaryPlan(plan, key, valueName, want);" in cfg
    assert "BuildDerivedDpid3(seedUtf8, rec.data, want, productIdSource)" in cfg
    assert "BuildDerivedDpid3(seedUtf8, v.data, want, productIdSource)" in cfg
    assert "BuildDerivedDpid4(seedUtf8, rec.data, want)" in cfg
    assert "BuildDerivedClientHwid(seedUtf8, rec.data, want)" in cfg
    # Default-safe SPP licensing policy: explicit opt-in + skip opt-out, SPP
    # values only planned inside the opt-in branch, and scrub guard applied.
    assert "bool skipSpp = false;" in cfg
    assert "bool sppIdentifiers = false;" in cfg
    assert "if (includeSppIdentifiers) {" in cfg
    assert "SppLiveIdentifiersOptIn(options.sppIdentifiers, options.skipSpp)" in cfg
    assert "IsSppLiveIdentifierWriteAllowed(cur.type, cur.data, origType, origData, wantType," in cfg
    assert "if (!IsSppLiveIdentifierWriteAllowed(" in cfg
    assert "return; // already derived or freshly refreshed by SPP: never clobber" in cfg
    # Shared content-keyed domains across DPID4/SPP activation and DPID3/SPP
    # hardware identifiers.
    assert "return kActivationGuidDomain;" in cfg
    assert "return kActivationHardwareIdDomain;" in cfg
    assert "kActivationGuidDomain, oldAct, newAct)" in cfg
    assert "DeriveFixedAsciiToken(seed, \"dpid4-advanced-pid\", oldAdv)" in cfg
    assert "DeriveFixedAsciiToken(seed, f.domain, oldTok)" in cfg
    # ClientHWID fallback preserves prefixKeep bytes (direct helper selftest).
    assert "DerivedActivationBinaryFallback(ch, 4)" in cfg
    assert "const size_t flip = (prefixKeep > 0 && prefixKeep < out.size()) ? prefixKeep : 0;" in cfg

    cons = _read("lab/consistency-check.ps1")
    for token in (
        "public static uint Crc32",
        "public static string Utf16Z",
        "public static bool Sha256DataMatches",
        "public static bool Sha256SelfZeroMatches",
        "public static bool IsCanonicalUuidText",
        "public static bool IsDerivedV4UuidText",
        "dpid3.crc32_valid",
        "dpid3.productId==reg",
        "dpid4.activationId_shape",
        "dpid4.advancedPid_shape",
        "dpid4.hash256_valid",
        "INFO dpid3.version=",
        "INFO dpid4.activationId_sha8=",
        "dpid4.advancedPid_present=",
        "advancedPid_shape=",
        "advancedPid_sha8=",
        "advancedPid_matches_productId=",
        "INFO spp.live_activationId_sha8=",
        "residual=live_spp_token_store_not_modified",
        "INFO mslicensing.clientHWID_present=",
        "INFO spp.backup_product_key_present=True",
        "residual=product_key_untouched",
    ):
        assert token in cons, token
    # Consistency output stays hash/boolean only (never raw activation ids).
    assert "INFO dpid4.activationId=" not in cons
    assert "INFO dpid4.advancedPid=" not in cons
    assert "INFO mslicensing.clientHWID=" not in cons
    assert "advancedPid_sha8=' + (Sha8 $adv)" in cons
