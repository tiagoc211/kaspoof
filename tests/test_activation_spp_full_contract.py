from __future__ import annotations

import hashlib
import struct
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

ALPHABET = "BCDFGHJKMPQRTVWXY2346789"
TOKEN_STORE_VERSION = 3
TOKEN_STORE_HEADER = 0x24
TOKEN_STORE_BLOCK = 0x4020
TOKEN_STORE_ENTRY = 0x9E
TOKEN_STORE_ENTRIES = 103
TOKEN_STORE_BLOCK_HASH = 0x4000
TOKEN_STORE_HEADER_BYTES = b"\x55" * 0x20
TOKEN_STORE_FOOTER_BYTES = b"\xAA" * 0x20


def _read(rel: str) -> str:
    return (ROOT / rel).read_text(encoding="utf-8")


def _sha(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def _normalize_key(text: str) -> str:
    compact = "".join(c.upper() for c in text if c not in "- ")
    assert len(compact) == 25
    n_count = compact.count("N")
    assert n_count <= 1
    if "N" in compact:
        assert compact.index("N") != 24
    for c in compact:
        assert c == "N" or c in ALPHABET
    return compact


def _format_key(compact: str, lower: bool = False) -> str:
    out = "-".join(compact[i : i + 5] for i in range(0, 25, 5))
    return out.lower() if lower else out


def _encode_cdkey(text: str) -> bytes:
    compact = _normalize_key(text)
    n_pos = compact.find("N")
    if n_pos >= 0:
        digits = [n_pos] + [ALPHABET.index(c) for c in compact if c != "N"]
    else:
        digits = [ALPHABET.index(c) for c in compact]
    assert len(digits) == 25
    b = bytearray(15)
    for d in digits:
        carry = d
        for j in range(15):
            cur = b[j] * 24 + carry
            b[j] = cur & 0xFF
            carry = cur >> 8
        assert carry == 0
    if n_pos >= 0:
        b[14] |= 0x08
    return bytes(b) + b"\x00"


def _decode_cdkey(cd: bytes) -> str:
    assert len(cd) >= 16 and cd[15] == 0
    b = bytearray(cd[:15])
    win8 = bool(b[14] & 0x08)
    if win8:
        b[14] &= 0xF7
    digits = ["B"] * 25
    top = 0
    for i in range(24, -1, -1):
        cur = 0
        for j in range(14, -1, -1):
            cur = (cur << 8) | b[j]
            b[j] = cur // 24
            cur %= 24
        top = cur
        digits[i] = ALPHABET[cur]
    s = "".join(digits)
    if not win8:
        return s
    assert 0 <= top <= 23
    return s[1 : 1 + top] + "N" + s[1 + top :]


def _derive_product_key(seed: str, orig_text: str) -> str:
    compact = _normalize_key(orig_text)
    for attempt in range(16):
        material = f"hwidlab/activation/v1/windows-product-key:{seed}:{compact}"
        if attempt:
            material += f":{attempt}"
        h = _sha(material.encode())
        pos = 0
        out = list(compact)
        for i, c in enumerate(compact):
            if c == "N":
                continue
            if pos >= len(h):
                h = _sha(h)
                pos = 0
            idx = h[pos] % 24
            pos += 1
            nc = ALPHABET[idx]
            if nc == c:
                nc = ALPHABET[(idx + 1) % 24]
            out[i] = nc
        result = "".join(out)
        if result != compact:
            return result
    raise AssertionError("no distinct product key")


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


def _derive_uuid(seed: str, domain: str) -> bytes:
    return _sha(("hwidlab/" + domain + ":" + seed).encode())[:16]


def _format_uuid(raw: bytes, braces: bool, upper: bool) -> str:
    b = bytearray(raw)
    b[6] = (b[6] & 0x0F) | 0x40
    b[8] = (b[8] & 0x3F) | 0x80
    digits = "0123456789ABCDEF" if upper else "0123456789abcdef"
    out = "{" if braces else ""
    for i, x in enumerate(b):
        if i in (4, 6, 8, 10):
            out += "-"
        out += digits[x >> 4] + digits[x & 0xF]
    return out + ("}" if braces else "")


def _derive_telemetry(seed: str, orig: str) -> str:
    if len(orig) == 38 and orig[0] == "{" and orig[-1] == "}":
        core = orig[1:-1].lower()
        return _format_uuid(_derive_uuid(seed, "telemetry-device-id:" + core), True, True)
    if len(orig) == 36:
        return _format_uuid(_derive_uuid(seed, "telemetry-device-id:" + orig.lower()), False, False)
    return _derive_fixed_token(seed, "telemetry-device-id", orig)


def _build_token_store_v3(xml: bytes) -> bytes:
    blob = bytearray(TOKEN_STORE_HEADER + TOKEN_STORE_BLOCK)
    struct.pack_into("<I", blob, 0, TOKEN_STORE_VERSION)
    block = TOKEN_STORE_HEADER
    struct.pack_into("<I", blob, block, block)
    struct.pack_into("<I", blob, block + 4, 0)
    content = block + TOKEN_STORE_BLOCK
    blob.extend(b"\x00" * (0x44 + len(xml) + 0x20))
    meta = block + 8
    struct.pack_into("<I", blob, meta, meta)
    struct.pack_into("<I", blob, meta + 4, 1)
    struct.pack_into("<I", blob, meta + 8, content)
    struct.pack_into("<I", blob, meta + 12, len(xml))
    struct.pack_into("<I", blob, meta + 16, len(xml))
    blob[content : content + 0x20] = TOKEN_STORE_HEADER_BYTES
    struct.pack_into("<I", blob, content + 0x20, len(xml))
    blob[content + 0x24 : content + 0x44] = _sha(xml)
    blob[content + 0x44 : content + 0x44 + len(xml)] = xml
    foot = content + 0x44 + len(xml)
    blob[foot : foot + 0x20] = TOKEN_STORE_FOOTER_BYTES
    block_hash = _sha(bytes(blob[block : block + TOKEN_STORE_BLOCK_HASH]))
    blob[block + TOKEN_STORE_BLOCK_HASH : block + TOKEN_STORE_BLOCK_HASH + 32] = block_hash
    global_hash = _sha(bytes(blob[0:4]) + bytes(blob[TOKEN_STORE_HEADER:]))
    blob[4:0x24] = global_hash
    return bytes(blob)


def _parse_token_store_v3(blob: bytes):
    if len(blob) < TOKEN_STORE_HEADER + TOKEN_STORE_BLOCK:
        raise AssertionError("short token store")
    if struct.unpack_from("<I", blob, 0)[0] != TOKEN_STORE_VERSION:
        raise AssertionError("version")
    global_hash = _sha(blob[0:4] + blob[TOKEN_STORE_HEADER:])
    assert blob[4:0x24] == global_hash
    entries = []
    block = TOKEN_STORE_HEADER
    seen = set()
    while True:
        assert block + TOKEN_STORE_BLOCK <= len(blob)
        assert block not in seen
        seen.add(block)
        assert blob[block + TOKEN_STORE_BLOCK_HASH : block + TOKEN_STORE_BLOCK_HASH + 32] == _sha(
            blob[block : block + TOKEN_STORE_BLOCK_HASH]
        )
        for i in range(TOKEN_STORE_ENTRIES):
            meta = block + 8 + i * TOKEN_STORE_ENTRY
            if struct.unpack_from("<I", blob, meta + 4)[0] != 1:
                continue
            co, cl = struct.unpack_from("<II", blob, meta + 8)
            assert blob[co : co + 0x20] == TOKEN_STORE_HEADER_BYTES
            assert struct.unpack_from("<I", blob, co + 0x20)[0] == cl
            data_off = co + 0x44
            assert blob[co + 0x24 : co + 0x44] == _sha(blob[data_off : data_off + cl])
            assert blob[data_off + cl : data_off + cl + 0x20] == TOKEN_STORE_FOOTER_BYTES
            entries.append((block, co, data_off, cl))
        next_block = struct.unpack_from("<I", blob, block + 4)[0]
        if next_block == 0:
            return entries
        block = next_block


def _rewrite_token_store_v3(blob: bytes, replacements: list[tuple[bytes, bytes]]):
    entries = _parse_token_store_v3(blob)
    out = bytearray(blob)
    changed = 0
    for _, content, data_off, length in entries:
        data = bytearray(out[data_off : data_off + length])
        local = 0
        for orig, repl in replacements:
            assert len(orig) == len(repl)
            pos = 0
            while pos + len(orig) <= len(data):
                if data[pos : pos + len(orig)] == orig:
                    data[pos : pos + len(orig)] = repl
                    local += 1
                    pos += len(orig)
                else:
                    pos += 1
        if not local:
            continue
        changed += local
        out[data_off : data_off + length] = data
        out[content + 0x24 : content + 0x44] = _sha(bytes(data))
    if changed == 0:
        return bytes(out), 0
    blocks = sorted({block for block, *_ in entries})
    for block in blocks:
        out[block + TOKEN_STORE_BLOCK_HASH : block + TOKEN_STORE_BLOCK_HASH + 32] = _sha(
            bytes(out[block : block + TOKEN_STORE_BLOCK_HASH])
        )
    out[4:0x24] = _sha(bytes(out[0:4]) + bytes(out[TOKEN_STORE_HEADER:]))
    return bytes(out), changed


def test_product_key_reference_vectors() -> None:
    assert _encode_cdkey("VK7JG-NPHTM-C97JM-9MPGT-3V66T").hex() == "ec0c00000000a8d27b6e89814f6d0900"
    assert _decode_cdkey(_encode_cdkey("VK7JG-NPHTM-C97JM-9MPGT-3V66T")) == "VK7JGNPHTMC97JM9MPGT3V66T"
    assert _encode_cdkey("NJCF7-PW8QT-3324D-688JX-2YV66").hex() == "340f100000006ceac229387e92100800"
    assert _decode_cdkey(bytes.fromhex("340f100000006ceac229387e92100800")) == "NJCF7PW8QT3324D688JX2YV66"
    assert _decode_cdkey(bytes.fromhex("a861d6f5c4d95e7c0f788dbdfb020000")) == "BCDFGHJKMPQRTVWXY2346789B"
    assert _format_key(_derive_product_key("test-seed", "VK7JG-NPHTM-C97JM-9MPGT-3V66T")) == (
        "RJK6V-NXV8P-PMJ79-2DQV2-WQ7P6"
    )
    assert _format_key(_derive_product_key("other-seed", "VK7JG-NPHTM-C97JM-9MPGT-3V66T")) == (
        "J6HCV-N92DP-PGHMK-TCQYF-PWQ9K"
    )
    assert _format_key(_derive_product_key("test-seed", "BCDFG-HJKMP-QRTVW-XY234-6789B")) == (
        "7MMVH-QYHKB-TKVPX-YCPJM-383PT"
    )
    # CDKeyBytes encode/decode is an exact inverse for both PKEY2009 and legacy keys.
    for key in (
        "VK7JG-NPHTM-C97JM-9MPGT-3V66T",
        "NJCF7-PW8QT-3324D-688JX-2YV66",
        "BCDFG-HJKMP-QRTVW-XY234-6789B",
    ):
        assert _decode_cdkey(_encode_cdkey(key)) == key.replace("-", "")


def test_token_store_v3_reference_vectors() -> None:
    xml = b"<HardwareID>AB12CD34</HardwareID>"
    blob = _build_token_store_v3(xml)
    entries = _parse_token_store_v3(blob)
    assert len(entries) == 1
    rewritten, count = _rewrite_token_store_v3(
        blob, [(b"AB12CD34", b"AA83BB31"), (b"AB12CD34".decode().encode("utf-16le"), b"AA83BB31".decode().encode("utf-16le"))]
    )
    assert count == 1
    assert b"<HardwareID>AA83BB31</HardwareID>" in rewritten
    assert _parse_token_store_v3(rewritten)
    # Already-rewritten store is a no-op; malformed store is rejected.
    again, count2 = _rewrite_token_store_v3(
        rewritten, [(b"AB12CD34", b"AA83BB31")]
    )
    assert count2 == 0 and again == rewritten
    bad = bytearray(blob)
    bad[0] ^= 1
    try:
        _parse_token_store_v3(bytes(bad))
        raise AssertionError("malformed token store accepted")
    except AssertionError as exc:
        assert str(exc) != "malformed token store accepted"


def _derive_u32(seed: str, domain: str, value: int) -> int:
    if value == 0:
        return 0
    h = _sha(f"hwidlab/activation/v1/{domain}:{seed}:{value}".encode())
    out = int.from_bytes(h[:4], "little")
    if out == value:
        out ^= 0x5A5A5A5A
    return out or 1


def _derive_sid21(seed: str, sid: str) -> str:
    prefix = "S-1-5-21-"
    assert sid.startswith(prefix)
    parts = sid[len(prefix):].split("-")
    a, b, c = int(parts[0]), int(parts[1]), int(parts[2])
    na = _derive_u32(seed, "machine-sid-1", a)
    nb = _derive_u32(seed, "machine-sid-2", b)
    nc = _derive_u32(seed, "machine-sid-3", c)
    return f"S-1-5-21-{na}-{nb}-{nc}" + ("-" + "-".join(parts[3:]) if len(parts) > 3 else "")


def _derive_wat(seed: str, orig: str) -> str:
    if len(orig) == 38 and orig[0] == "{" and orig[-1] == "}":
        core = orig[1:-1].lower()
        return _format_uuid(_derive_uuid(seed, "wat-admin-machine-id:" + core), True, True)
    return _derive_fixed_token(seed, "wat-admin-machine-id", orig)


def test_sid_wat_windows_update_reference_vectors() -> None:
    assert _derive_sid21("test-seed", "S-1-5-21-111111111-222222222-333333333-1001") == (
        "S-1-5-21-4287480064-1541173385-3131267367-1001"
    )
    assert _derive_sid21("other-seed", "S-1-5-21-111111111-222222222-333333333-1001") == (
        "S-1-5-21-2945084882-1154519904-3667948595-1001"
    )
    assert _derive_wat("test-seed", "0123456789ABCDEF0123456789ABCDEF") == "2547176857CCBBFC7346701604EBEEEC"
    assert _derive_wat("test-seed", "{DF96023B-DCD9-4BE2-AFA0-C6C871159EBE}") == (
        "{6E8F8347-39DB-4786-81DA-3E7FFCCA9827}"
    )


def test_msa_telemetry_reference_vectors() -> None:
    assert _derive_fixed_token("test-seed", "msa-gdid", "0018A1B2C3D4E5F6") == "2032A2E8E4A8B8E4"
    assert _derive_fixed_token("other-seed", "msa-gdid", "0018A1B2C3D4E5F6") == "1909B4A7A0C4D0B8"
    assert _derive_telemetry("test-seed", "00112233445566778899AABBCCDDEEFF") == "48072428981818183210BBBBDCEBBFCA"
    assert _derive_telemetry("test-seed", "{DF96023B-DCD9-4BE2-AFA0-C6C871159EBE}") == (
        "{49B61CF1-2E07-4035-A102-63B838C82019}"
    )


def test_cfgctl_full_activation_surface_contract() -> None:
    cfg = _read("lab/CfgCtl.cpp")
    for token in (
        "--product-keys",
        "--spp-tokens",
        "--skip-msa",
        "ProductKeyLayerOptIn",
        "SppTokenRewriteOptIn",
        "DecodeCdKeyBytes",
        "EncodeCdKeyBytes",
        "DeriveProductKeyCompact",
        "BuildDerivedProductKeyText",
        "BuildDerivedDpid3ProductKey",
        "BuildDerivedDpid4ProductKey",
        "kActivationProductKeyDomain",
        "kActivationDefaultProductKeyKey",
        "kActivationWowDefaultProductKeyKey",
        "kActivationWowIeRegistrationKey",
        "kActivationMsLicensingWowHardwareKey",
        "ClientMachineID",
        "kSppTokenStoreV3Path",
        "kSppPhysicalStoreV3Path",
        "kSppCacheStoreV3Path",
        "ParseTokenStoreV3",
        "RewriteTokenStoreV3",
        "ReplaceSameLengthBytes",
        "AppendTokenTextReplacement",
        "SppServiceState",
        "SetSppServiceRunning",
        "RecKind::File",
        "backup record kept",
        "file write verification failed",
        "# activation-product-keys active",
        "# spp-tokens active",
        "AddActivationExtendedPlan",
        "AddSppTokenStorePlan",
        "CollectSppTokenReplacements",
        "PlanMsaIdentityRoot",
        "PlanMsaTokenSubtree",
        "PlanTelemetrySubtree",
        "AddRegTextSameTypePlan",
        "AddRegKeyRemovePlan",
        "IdentityCRL",
        "ExtendedProperties",
        "DeviceId",
        "Property",
        "NegativeCache",
        "OneSettings",
        "DiagTrack",
        "Telemetry",
        "kMsaGdidDomain",
        "kTelemetryDeviceIdDomain",
        "DeriveMsaIdentityText",
        "DeriveTelemetryDeviceIdText",
        "ScrubActivationProductKeys",
        "ScrubActivationExtendedCaches",
        "ScrubSppTokenStore",
        "ScrubActivationLicensing(seedUtf8, journalRecs)",
        "activation_ext_updated=",
        "activation_tokens_updated=",
        "SPP metadata rewritten" if False else "metadata rewritten",
        "data.dat/cache store untouched",
        "encrypted/integrity-protected",
        "kActivationWatStoreKey",
        "DeriveWatMachineIdText",
        "kWindowsUpdateKey",
        "kWindowsUpdateWowKey",
        "SusClientIdValidation",
        "AccountDomainSid",
        "PingID",
        "kMachineSidSecurityKey",
        "kMachineSidSamKeyA",
        "kMachineSidSamKeyB",
        "kProfileListKey",
        "DeriveSid21Text",
        "DeriveSidBinary",
        "DeriveSamVLast12",
        "AddMachineSidPlan",
        "ScrubMachineSidLayer",
        "--machine-sid",
        "# machine-sid active",
        "activation machine sid derive golden",
        "activation machine sid binary golden",
        "activation machine sid sam v golden",
        "activation wat machineid derive golden",
    ):
        assert token in cfg, token
    # New ProductId copies include IE Registration WOW + DefaultProductKey keys.
    assert "kActivationWowIeRegistrationKey" in cfg
    assert "kActivationDefaultProductKeyKey" in cfg
    # Token store files are backed up before mutation; file restore verifies bytes.
    assert 'rec.b = change.mutate ? (change.existed ? L"PRESENT" : L"ABSENT") : L"BACKUP"' in cfg
    assert "WriteFileBytesFlushed(f.path, f.newData)" in cfg
    # No raw identifiers in apply logs: token rewrite prints only counts/hashes.
    assert "original hidden" in cfg or "journaled original" in cfg
    assert "IsActivationSensitiveLogKey" in cfg
    kas = _read("lab/final/kaspoof.ps1")
    for token in ("--spp-identifiers", "--product-keys", "--spp-tokens", "--skip-msa", "--machine-sid", "[switch]$ProductKeys", "[switch]$SppTokens", "[switch]$MachineSid"):
        assert token in kas, token
    # Selftest labels for new vectors.
    for label in (
        "activation product key encode golden",
        "activation product key decode golden",
        "activation product key encode N prefix golden",
        "activation product key derive deterministic seed separated",
        "activation product key text golden",
        "activation product key no-N golden",
        "activation product key dpid3 bytes crc golden",
        "activation product key dpid4 bytes golden",
        "activation product key dpid4 hashes valid",
        "activation token store v3 parse",
        "activation token store v3 rewrite golden",
        "activation token store v3 rewrite hashes valid",
        "activation msa gdid derive golden",
        "activation telemetry device id derive golden",
        "activation extended opt-in policy",
        "activation journal markers",
        "activation file journal roundtrip",
    ):
        assert label in cfg, label


def test_consistency_check_activation_full_contract() -> None:
    cons = _read("lab/consistency-check.ps1")
    for token in (
        "public static string DecodeCdKey",
        "public static bool TokenStoreV3Valid",
        "public static int TokenStoreV3Entries",
        "INFO dpid3.productKey_sha8=",
        "INFO dpid4.productKey_sha8=",
        "INFO dpid4.activationId_sha8=",
        "INFO spp.live_coherence",
        "clientMachineId_present=",
        "hardwareId_matches_dpid3=",
        "productKey_matches_dpid3=",
        "matches_dpid4_productKey=",
        "INFO spp.wmi.state",
        "INFO spp.wmi.service",
        "INFO spp.store.",
        "v3_valid=",
        "v3_entries=",
        "INFO msa.gdid.",
        "token_deviceid_copies=",
        "token_deviceid_matches_lid=",
        "INFO msa.negativecache_keys=",
        "INFO telemetry.onesettings",
        "INFO telemetry.diagtrack",
        "residual=live_spp_token_store_not_modified",
        "residual=product_key_untouched",
        "INFO wat.machineid_present=",
        "INFO winupdate.",
        "SusClientIdValidation_present=",
        "INFO sid.machine_present=",
        "INFO sid.profilelist",
        "INFO bcd.objects=",
        "INFO dhcpv6.duid_present=",
        "residual=boot_critical_bcd_object_guids_not_rewritten",
    ):
        assert token in cons, token
    for forbidden in (
        "INFO dpid4.activationId=",
        "INFO dpid4.advancedPid=",
        "INFO mslicensing.clientHWID=",
        "INFO msa.gdid.hkcu lid=",
        "Write-Output $lid",
        "Write-Output $cmid",
    ):
        assert forbidden not in cons, forbidden


def test_docs_cover_full_activation_and_server_side_limits() -> None:
    roadmap = _read("docs/v2-roadmap.md")
    release = _read("docs/release-steps.md")
    readme = _read("lab/driver/byovd/README.md")
    for name, text in (("roadmap", roadmap), ("release", release), ("readme", readme)):
        low = text.lower()
        for token in (
            "--product-keys",
            "--spp-tokens",
            "--skip-msa",
            "tokens.dat",
            "data.dat",
            "cache.dat",
            "clientmachineid",
            "msa",
            "puid",
            "gdid",
            "onesettings",
            "telemetry",
            "server-side",
            "wat",
            "bcd",
            "--machine-sid",
            "profilelist",
            "susclientid",
            "cannot be changed locally" if name != "readme" else "locally impossible",
        ):
            assert token in low, (name, token)
