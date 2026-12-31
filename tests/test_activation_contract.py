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


def _dpid3(seed: str, orig: bytes) -> bytes:
    b = bytearray(orig)
    pid = orig[8:32].split(b"\0")[0].decode("ascii")
    newpid = _derived_product_id(seed, pid)
    b[8:32] = newpid.encode().ljust(24, b"\0")[:24]
    for off, dom in ((104, "dpid3-hardware-id-static"), (132, "dpid3-hardware-id-dynamic")):
        token = orig[off : off + 8].split(b"\0")[0].decode("ascii")
        if token:
            new_token = _derive_fixed_token(seed, dom, token).encode()[:8]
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
    b[856:888] = b"\0" * 32
    b[856:888] = _sha(bytes(b[:1272]))
    return bytes(b)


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
        "BuildDerivedDpid2",
        "BuildDerivedDpid3",
        "BuildDerivedDpid4",
        "BuildDerivedClientHwid",
        "IsSppIdentifierValueName",
        "BuildDerivedSppIdentifierValue",
        "AddActivationLicensingPlan",
        "ScrubActivationLicensing",
        "kActivationCurrentVersionKey",
        "kActivationDefaultProductKey2Key",
        "kActivationWowCurrentVersionKey",
        "kActivationWowDefaultProductKey2Key",
        "kActivationSppKey",
        "kActivationMsLicensingHardwareKey",
        "AddActivationLicensingPlan(plan, seedUtf8);",
        "ScrubActivationLicensing(seedUtf8, journalRecs)",
        "activation_updated=",
    ):
        assert token in cfg, token

    # Python reference vectors must equal the golden constants in the C++ selftest.
    tok = _derive_fixed_token("test-seed", "dpid3-hardware-id-static", "AB12CD34")
    assert tok == "FF51DF85"
    assert _derive_fixed_token("test-seed", "dpid3-volume-serial-static", "12345678") == "49254610"
    assert _derive_fixed_token("test-seed", "spp-hardwareid", "a1b2c3d4e5f6") == "c6a3d0e9e7e7"
    guid = _derive_guid("test-seed", "windows-activation-id", "{DF96023B-DCD9-4BE2-AFA0-C6C871159EBE}")
    assert guid == "{4E6FA111-69DA-4264-8538-8BBD5B9F688F}"
    assert _derive_guid("other-seed", "windows-activation-id", "{DF96023B-DCD9-4BE2-AFA0-C6C871159EBE}") == "{D7648B40-B31C-451B-B646-989AB23E6E7C}"
    assert _derive_u32("test-seed", "dpid3-bios-checksum-static", 0x11223344) == 0x8E8BABF8

    d3 = _synthetic_dpid3()
    r3 = _dpid3("test-seed", d3)
    assert r3[8:32].split(b"\0")[0] == b"00330-07145-32580-AA055"
    assert r3[104:112].split(b"\0")[0] == b"FF51DF85"
    assert r3[132:140].split(b"\0")[0] == b"KK07KM44"
    assert struct.unpack_from("<I", r3, 116)[0] == 0x8E8BABF8
    assert struct.unpack_from("<I", r3, 156)[0] == 0x0A37F968
    assert struct.unpack_from("<I", r3, 160)[0] == 0x8ECF09F8
    assert struct.unpack_from("<I", r3, 160)[0] == ((zlib.crc32(r3[:160]) & 0xFFFFFFFF) ^ 0xFFFFFFFF)
    assert r3[112:116] == d3[112:116] and r3[140:144] == d3[140:144]
    assert r3[52:68] == d3[52:68]

    d4 = _synthetic_dpid4()
    r4 = _dpid4("test-seed", d4)
    act_chars = []
    for i in range(136, 264, 2):
        ch = r4[i] | (r4[i + 1] << 8)
        if ch == 0:
            break
        act_chars.append(chr(ch))
    assert "".join(act_chars) == "{4E6FA111-69DA-4264-8538-8BBD5B9F688F}"
    zeroed = bytearray(r4)
    zeroed[856:888] = b"\0" * 32
    assert r4[856:888] == _sha(bytes(zeroed))
    assert r4[808:824] == d4[808:824]
    assert r4[824:856] == d4[824:856]

    ch = bytes([1, 0, 0, 0]) + bytes(range(16))
    rch = _derive_binary("test-seed", "mslicensing-client-hwid", ch, prefix_keep=4)
    assert rch.hex() == "010000008a7143491e0888813ec5af6f87813c7f"
    assert rch[:4] == ch[:4]
    assert _derive_binary("other-seed", "mslicensing-client-hwid", ch, prefix_keep=4).hex() == "010000002e58d9e89f9108756b3679e9e3fb0f9e"

    spp = bytes(range(16))
    rspp = _derive_binary("test-seed", "spp-hardwarehash", spp)
    assert rspp.hex() == "be237fb88b03eab2903421fb601bb490"
    assert _derive_binary("other-seed", "spp-hardwarehash", spp).hex() == "057549a0fba75e6b9a17fdfe07a59e90"

    # The golden strings/hex values asserted above are present in the C++ selftest.
    for literal in (
        '"FF51DF85"',
        '"49254610"',
        '"c6a3d0e9e7e7"',
        '"{4E6FA111-69DA-4264-8538-8BBD5B9F688F}"',
        '"{D7648B40-B31C-451B-B646-989AB23E6E7C}"',
        '"00330-07145-32580-AA055"',
        '"KK07KM44"',
        "0x8e8babf8u",
        "0x0a37f968u",
        "0x8ecf09f8u",
        '"010000008a7143491e0888813ec5af6f87813c7f"',
        '"010000002e58d9e89f9108756b3679e9e3fb0f9e"',
        '"be237fb88b03eab2903421fb601bb490"',
        '"057549a0fba75e6b9a17fdfe07a59e90"',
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
        "activation dpid2 productid golden",
        "activation dpid2 malformed skipped",
        "activation dpid4 valid",
        "activation dpid4 activationid golden",
        "activation dpid4 hash valid and key preserved",
        "activation dpid4 deterministic and seed separated",
        "activation dpid4 malformed skipped",
        "activation mslicensing clienthwid golden prefix",
        "activation mslicensing clienthwid deterministic seed separated",
        "activation spp identifier value names",
        "activation spp binary golden",
        "activation spp binary deterministic seed separated",
        "activation spp guid text derived",
        "activation spp empty binary skipped",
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
    assert "BuildDerivedDpid3(seedUtf8, rec.data, want)" in cfg
    assert "BuildDerivedDpid4(seedUtf8, rec.data, want)" in cfg
    assert "BuildDerivedClientHwid(seedUtf8, rec.data, want)" in cfg

    cons = _read("lab/consistency-check.ps1")
    for token in (
        "public static uint Crc32",
        "public static string Utf16Z",
        "public static bool Sha256DataMatches",
        "public static bool Sha256SelfZeroMatches",
        "dpid3.crc32_valid",
        "dpid3.productId==reg",
        "dpid4.activationId_shape",
        "dpid4.hash256_valid",
        "INFO dpid3.version=",
        "INFO dpid4.activationId_sha8=",
        "INFO spp.live_activationId_sha8=",
        "residual=live_spp_token_store_not_modified",
        "INFO mslicensing.clientHWID_present=",
        "INFO spp.backup_product_key_present=True",
        "residual=product_key_untouched",
    ):
        assert token in cons, token
    # Consistency output stays hash/boolean only (never raw activation ids).
    assert "INFO dpid4.activationId=" not in cons
    assert "INFO mslicensing.clientHWID=" not in cons
