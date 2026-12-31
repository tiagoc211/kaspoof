from __future__ import annotations

import hashlib
import re
import struct
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
FALLBACK_OUIS = (
    "001b21", "00e04c", "001018", "3c5282",
    "50eb71", "b42e99", "f48e38", "2cf05d",
)
PLACEHOLDERS = {
    "", "none", "n/a", "not specified", "not available", "unknown", "default",
    "default string", "to be filled by o.e.m.", "system serial number",
    "system sku number", "system family", "system product name",
    "base board serial number", "baseboard serial number",
    "baseboard asset tag", "base board asset tag",
    "chassis serial number", "chassis serial", "chassis asset tag",
    "system asset tag", "asset tag", "asset tag number", "asset-1234567890",
    "no asset tag", "oem asset tag", "not applicable", "not present",
    "not known", "serial number", "part number", "0123456789", "123456789",
    "00000000", "xxxxxxxx", "oem", "o.e.m.", "notebook", "x.x", "0",
}


def _read(rel: str) -> str:
    return (ROOT / rel).read_text(encoding="utf-8")


def _sha(text: str) -> bytes:
    return hashlib.sha256(text.encode("ascii")).digest()


def _is_placeholder(s: str) -> bool:
    return s.lower() in PLACEHOLDERS


def _pattern(seed: str, domain: str, orig: str) -> str:
    cur = bytearray(_sha(f"hwidlab/smbios/v1/{domain}:{seed}"))
    idx = 0
    out = []
    for c in orig:
        if c.isdigit() or c.isupper() or c.islower():
            if idx >= len(cur):
                cur = bytearray(hashlib.sha256(bytes(cur)).digest())
                idx = 0
            b = cur[idx]
            idx += 1
            if c.isdigit():
                out.append(chr(ord("0") + b % 10))
            elif c.isupper():
                out.append(chr(ord("A") + b % 26))
            else:
                out.append(chr(ord("a") + b % 26))
        else:
            out.append(c)
    return "".join(out)


def _family(seed: str, domain: str, orig: str) -> str:
    changed = False
    out = []
    for word in re.split(r"( )", orig):
        if word == " " or not word:
            out.append(word)
            continue
        if any(c.isdigit() or c in "_-" for c in word):
            out.append(_pattern(seed, domain, word))
            changed = True
        else:
            out.append(word)
    return "".join(out) if changed else _pattern(seed, domain, orig)


def _date(seed: str, domain: str, orig: str) -> str:
    h = _sha(f"hwidlab/smbios/v1/{domain}:{seed}")

    def sep(c: str) -> bool:
        return c in "/-"

    def digits(pos: int, n: int) -> bool:
        return all(orig[pos + i].isdigit() for i in range(n))

    if len(orig) == 10 and sep(orig[2]) and sep(orig[5]) and digits(0, 2) and digits(3, 2) and digits(6, 4):
        return f"{1 + h[0] % 12:02d}{orig[2]}{1 + h[1] % 28:02d}{orig[5]}{2000 + h[2] % 100:04d}"
    if len(orig) == 10 and sep(orig[4]) and sep(orig[7]) and digits(0, 4) and digits(5, 2) and digits(8, 2):
        return f"{2000 + h[0] % 100:04d}{orig[4]}{1 + h[1] % 12:02d}{orig[7]}{1 + h[2] % 28:02d}"
    if len(orig) == 8 and sep(orig[2]) and sep(orig[5]) and digits(0, 2) and digits(3, 2) and digits(6, 2):
        return f"{1 + h[0] % 12:02d}{orig[2]}{1 + h[1] % 28:02d}{orig[5]}{h[2] % 100:02d}"
    return _pattern(seed, domain, orig)


def _global_unicast_hex12(s: str) -> bool:
    if not re.fullmatch(r"[0-9a-f]{12}", s):
        return False
    if s in ("000000000000", "ffffffffffff") or s[:6] in ("000000", "ffffff"):
        return False
    return (int(s[:2], 16) & 0x03) == 0


def _net_mac_v2(seed: str, orig12: str) -> str:
    if _global_unicast_hex12(orig12):
        for attempt in range(32):
            domain = f"hwidlab/net/v2/{seed}:{orig12}" + (f":{attempt}" if attempt else "")
            tail = _sha(domain)[:3].hex()
            cand = orig12[:6] + tail
            if tail != orig12[6:] and cand != orig12:
                return cand
    key = orig12 if re.fullmatch(r"[0-9a-f]{12}", orig12) else "invalid:" + orig12.lower()
    last = ""
    for attempt in range(32):
        domain = f"hwidlab/net/v2/fallback/{seed}:{key}" + (f":{attempt}" if attempt else "")
        h = _sha(domain)
        last = FALLBACK_OUIS[h[0] % 8] + h[1:4].hex()
        if last != orig12:
            return last
    return last[:10] + f"{int(last[10:12], 16) ^ 1:02x}"


def _uuid_std_le(b: bytes) -> bytes:
    return bytes([b[3], b[2], b[1], b[0], b[5], b[4], b[7], b[6]]) + b[8:]


def _uuid_le_std(b: bytes) -> bytes:
    return _uuid_std_le(b)


def _derive_uuid_std(seed: str, orig_std: bytes) -> bytes:
    h = bytearray(_sha(f"hwidlab/smbios/v1/system-uuid:{seed}"))
    h[6] = (h[6] & 0x0F) | 0x40
    h[8] = (h[8] & 0x3F) | 0x80
    h[10:16] = bytes.fromhex(_net_mac_v2(seed, orig_std[10:16].hex()))
    return bytes(h[:16])


def _uuid_text(std: bytes, upper: bool = True, braces: bool = False) -> str:
    hx = std.hex().upper() if upper else std.hex()
    text = f"{hx[:8]}-{hx[8:12]}-{hx[12:16]}-{hx[16:20]}-{hx[20:]}"
    return "{" + text + "}" if braces else text


class Struct:
    def __init__(self, type_: int, handle: int, fmt: bytearray, strings: list[str]) -> None:
        self.type = type_
        self.handle = handle
        self.fmt = fmt
        self.strings = strings


def _build_raw(seed: str, structs: list[Struct]) -> bytearray:
    table = bytearray()
    for st in structs:
        table += st.fmt
        if st.strings:
            for s in st.strings:
                table += s.encode("ascii") + b"\0"
            table += b"\0"
        else:
            table += b"\0\0"
    hdr = bytearray(8)
    hdr[1], hdr[2] = 3, 2
    hdr[4:8] = struct.pack("<I", len(table))
    return hdr + table


CPU_PROFILES = {
    "intel": [
        ("Intel(R) Core(TM) i7-1165G7", "GenuineIntel", "Intel(R) Corporation", 6, 140, 1, 0x000806C1, 0xBFEBFBFF, 0xC6, 0x0302, 4, 8, 2800, 4700, 0x000000B4, 320, 5120, 12288),
        ("Intel(R) Core(TM) i5-12400", "GenuineIntel", "Intel(R) Corporation", 6, 151, 2, 0x00090672, 0xBFEBFBFF, 0xCD, 0x0301, 6, 12, 2500, 4400, 0x00000032, 480, 7680, 18432),
        ("Intel(R) Core(TM) i9-13900K", "GenuineIntel", "Intel(R) Corporation", 6, 183, 1, 0x000B0671, 0xBFEBFBFF, 0xCF, 0x0303, 24, 32, 3000, 5800, 0x00000113, 1920, 32768, 36864),
        ("Intel(R) Xeon(R) Silver 4314 CPU", "GenuineIntel", "Intel(R) Corporation", 6, 106, 4, 0x000606A4, 0xBFEBFBFF, 0xB3, 0x0000, 16, 32, 2400, 3400, 0x0D000375, 1280, 20480, 24576),
    ],
    "amd": [
        ("AMD Ryzen 5 5600X 6-Core Processor", "AuthenticAMD", "Advanced Micro Devices, Inc.", 25, 33, 0, 0x00A20F10, 0x178BFBFF, 0x6B, 0x0000, 6, 12, 3700, 4600, 0x0A201025, 384, 3072, 32768),
        ("AMD Ryzen 7 5800X 8-Core Processor", "AuthenticAMD", "Advanced Micro Devices, Inc.", 25, 33, 0, 0x00A20F10, 0x178BFBFF, 0x6B, 0x0000, 8, 16, 3800, 4700, 0x0A201025, 512, 4096, 32768),
        ("AMD Ryzen 9 7945HX with Radeon Graphics", "AuthenticAMD", "Advanced Micro Devices, Inc.", 25, 97, 1, 0x00A60F11, 0x178BFBFF, 0x6B, 0x0000, 16, 32, 2500, 5400, 0x0A201025, 1024, 16384, 65536),
        ("AMD EPYC 7543 32-Core Processor", "AuthenticAMD", "Advanced Micro Devices, Inc.", 25, 1, 1, 0x00A00F11, 0x178BFBFF, 0x6B, 0x0000, 32, 64, 2800, 3700, 0x0A201025, 2048, 16384, 262144),
    ],
    "arm": [
        ("Snapdragon(R) X Elite - X1E78100 - Qualcomm(R) Oryon(TM) CPU", "Qualcomm", "Qualcomm Technologies, Inc.", 0xFE, 0, 0, 0, 0, 0xFE, 0x0101, 12, 12, 3400, 4200, 0, 0, 12288, 0),
        ("Snapdragon(R) 8cx Gen 3 Compute Platform", "Qualcomm", "Qualcomm Technologies, Inc.", 0xFE, 0, 0, 0, 0, 0xFE, 0x0101, 8, 8, 2400, 3000, 0, 512, 2048, 0),
        ("Neoverse-N1", "ARM", "Arm Limited", 0xFE, 0, 0, 0, 0, 0xFE, 0x0101, 16, 16, 2000, 2600, 0, 1024, 8192, 32768),
    ],
    "virtual": [
        ("Intel(R) Xeon(R) Platinum 8375C CPU", "GenuineIntel", "Intel(R) Corporation", 6, 106, 6, 0x000606A6, 0xBFEBFBFF, 0xB3, 0x0000, 32, 64, 2900, 3500, 0x0D000375, 2560, 40960, 55296),
        ("AMD EPYC 7R13 Processor", "AuthenticAMD", "Advanced Micro Devices, Inc.", 25, 1, 1, 0x00A00F11, 0x178BFBFF, 0x6B, 0x0000, 48, 96, 2650, 3725, 0x0A201025, 3072, 24576, 196608),
        ("Intel(R) Xeon(R) Gold 6248R CPU", "GenuineIntel", "Intel(R) Corporation", 6, 85, 7, 0x00050657, 0xBFEBFBFF, 0xB3, 0x0000, 24, 48, 3000, 4000, 0x05003604, 1536, 24576, 36864),
    ],
    "generic": [
        ("Intel(R) Core(TM) i5-10400 CPU", "GenuineIntel", "Intel(R) Corporation", 6, 165, 5, 0x000A0655, 0xBFEBFBFF, 0xCD, 0x0301, 6, 12, 2900, 4300, 0x000000EC, 384, 1536, 12288),
        ("AMD Ryzen 5 3600 6-Core Processor", "AuthenticAMD", "Advanced Micro Devices, Inc.", 25, 113, 0, 0x00A70F10, 0x178BFBFF, 0x6B, 0x0000, 6, 12, 3600, 4200, 0x08701021, 384, 3072, 32768),
    ],
}


def _cpu_class(version: str, mfg: str) -> str:
    t = (version + " " + mfg).lower()
    if any(x in t for x in ("qemu", "virtual", "kvm", "vmware", "hyper-v")):
        return "virtual"
    if any(x in t for x in ("amd", "ryzen", "epyc", "athlon", "sempron", "authenticamd", "fx-")):
        return "amd"
    if any(x in t for x in ("intel", "xeon", "pentium", "celeron", "genuineintel")):
        return "intel"
    if any(x in t for x in ("arm", "qualcomm", "snapdragon", "oryon", "cortex", "neoverse", "apple", "mediatek")):
        return "arm"
    return "generic"


def _cpu_profile(seed: str, version: str, mfg: str):
    cls = _cpu_class(version, mfg)
    items = CPU_PROFILES[cls]
    h = _sha(f"hwidlab/cpu-profile/v2/{seed}:{cls}")
    start = h[0] % len(items)
    orig = version.rstrip(" \t\0")
    suffix = orig[orig.rfind(" @ "):] if (" @ " in orig and orig.rfind(" @ ") + 3 < len(orig)) else ""
    for attempt in range(len(items)):
        cand = items[(start + attempt) % len(items)]
        if cand[0] + suffix != orig:
            return cand
    return items[start]


def _derive_table(seed: str, raw: bytes) -> tuple[bool, bytes, int]:
    """Independent reference for CfgCtl BuildDerivedSmbiosTable (same rules)."""
    out = bytearray(raw)
    if len(raw) < 8:
        return False, bytes(raw), 0
    tlen = struct.unpack_from("<I", raw, 4)[0]
    if tlen < 4 or 8 + tlen > len(raw):
        return False, bytes(raw), 0
    table = raw[8:8 + tlen]
    p = 0
    structs = []
    orig_strings = []
    saw_end = False
    while p < len(table):
        if p + 4 > len(table):
            return False, bytes(raw), 0
        ty, slen = table[p], table[p + 1]
        if slen < 4 or p + slen > len(table):
            return False, bytes(raw), 0
        if len(structs) >= 192:
            return False, bytes(raw), 0
        q = p + slen
        qe = q
        while qe + 1 < len(table) and not (table[qe] == 0 and table[qe + 1] == 0):
            qe += 1
        if qe + 1 >= len(table):
            return False, bytes(raw), 0
        spans = []
        r = q
        while r < qe:
            e = r
            while e < qe and table[e] != 0:
                e += 1
            if e - r > 255 or len(spans) >= 24:
                return False, bytes(raw), 0
            spans.append((r, e - r))
            r = e + 1
        structs.append((ty, p, slen, spans))
        orig_strings.append([raw[8 + so:8 + so + sl].decode("latin1") for so, sl in spans])
        p = qe + 2
        if ty == 127:
            saw_end = True
            break
    if not saw_end:
        return False, bytes(raw), 0

    def get_str(s: tuple, off: int) -> str | None:
        _, foff, flen, spans = s
        if off >= flen:
            return None
        idx = out[8 + foff + off]
        if idx == 0 or idx > len(spans):
            return None
        so, sl = spans[idx - 1]
        return out[8 + so:8 + so + sl].decode("ascii")

    def set_str(s: tuple, off: int, val: str) -> bool:
        _, foff, flen, spans = s
        if off >= flen:
            return False
        idx = out[8 + foff + off]
        if idx == 0 or idx > len(spans):
            return False
        so, sl = spans[idx - 1]
        if len(val) != sl:
            return False
        out[8 + so:8 + so + sl] = val.encode("ascii")
        return True

    def get_orig_str(si: int, off: int) -> str:
        _, foff, flen, spans = structs[si]
        if off >= flen:
            return ""
        idx = raw[8 + foff + off]
        if idx == 0 or idx > len(orig_strings[si]):
            return ""
        return orig_strings[si][idx - 1]

    overrides: list[tuple[int, int, str]] = []
    tokens: list[tuple[str, str]] = []

    def record(orig: str, repl: str) -> None:
        if len(orig) < 4 or len(orig) != len(repl) or orig == repl:
            return
        if any(t[0] == orig for t in tokens):
            return
        if len(tokens) < 64:
            tokens.append((orig, repl))

    def patch_str(s: tuple, off: int, domain: str) -> None:
        orig = get_str(s, off)
        if orig is None or _is_placeholder(orig):
            return
        val = _pattern(seed, domain, orig)
        if len(val) == len(orig) and set_str(s, off, val):
            record(orig, val)

    def patch_family(s: tuple, off: int, domain: str) -> None:
        orig = get_str(s, off)
        if orig is None or _is_placeholder(orig):
            return
        val = _family(seed, domain, orig)
        if len(val) == len(orig) and set_str(s, off, val):
            record(orig, val)

    def patch_date(s: tuple, off: int, domain: str) -> None:
        orig = get_str(s, off)
        if orig is None or _is_placeholder(orig):
            return
        val = _date(seed, domain, orig)
        if len(val) == len(orig) and set_str(s, off, val):
            record(orig, val)

    def occ(base: str, idx: int) -> str:
        return base if idx == 0 else f"{base}:{idx}"

    t2 = t3 = t4 = t22 = mem = 0
    cpu_prof = None
    for si0, s0 in enumerate(structs):
        if s0[0] == 4:
            om = get_orig_str(si0, 0x07)
            ov = get_orig_str(si0, 0x10)
            if om or ov:
                cpu_prof = _cpu_profile(seed, ov, om)
            break
    for si, s in enumerate(structs):
        ty, foff, flen, spans = s
        if ty == 0:
            patch_str(s, 4, "bios-vendor")
            patch_str(s, 5, "bios-version")
            patch_date(s, 8, "bios-date")
        elif ty == 1:
            patch_str(s, 4, "system-manufacturer")
            patch_str(s, 5, "system-product")
            patch_str(s, 6, "system-version")
            patch_str(s, 7, "system-serial")
            if flen >= 0x18:
                old_raw = bytes(out[8 + foff + 8:8 + foff + 24])
                old_std = _uuid_le_std(old_raw)
                new_std = _derive_uuid_std(seed, old_std)
                out[8 + foff + 8:8 + foff + 24] = _uuid_std_le(new_std)
                if old_raw not in (b"\x00" * 16, b"\xff" * 16):
                    for form in range(6):
                        upper = form % 2 == 0
                        braces = form in (2, 3)
                        hyphens = form < 4
                        before = _uuid_text(old_std, upper, braces) if hyphens else old_std.hex().upper().lower() if not upper else old_std.hex().upper()
                        after = _uuid_text(new_std, upper, braces) if hyphens else new_std.hex().upper().lower() if not upper else new_std.hex().upper()
                        record(before, after)
            patch_str(s, 0x19, "system-sku")
            patch_family(s, 0x1A, "system-family")
        elif ty == 2:
            idx = t2
            t2 += 1
            for off, dom in ((4, "baseboard-manufacturer"), (5, "baseboard-product"),
                             (6, "baseboard-version"), (7, "baseboard-serial"),
                             (8, "baseboard-asset")):
                patch_str(s, off, occ(dom, idx))
        elif ty == 3:
            idx = t3
            t3 += 1
            patch_str(s, 4, occ("chassis-manufacturer", idx))
            patch_str(s, 6, occ("chassis-version", idx))
            if flen > 7:
                orig = get_str(s, 7)
                if orig:
                    val = _pattern(seed, occ("chassis-serial", idx), orig)
                    if len(val) == len(orig) and set_str(s, 7, val) and not _is_placeholder(orig):
                        record(orig, val)
            if flen > 8:
                patch_str(s, 8, occ("chassis-asset", idx))
            if flen >= 0x12:
                b = out[8 + foff + 0x0E:8 + foff + 0x12]
                if any(x not in (0, 0xFF) for x in b):
                    out[8 + foff + 0x0E:8 + foff + 0x12] = _sha(f"hwidlab/smbios/v1/{occ('chassis-oem', idx)}:{seed}")[:4]
        elif ty == 4:
            idx = t4
            t4 += 1
            om = get_orig_str(si, 0x07)
            ov = get_orig_str(si, 0x10)
            for off, dom in ((7, "processor-manufacturer"), (0x10, "processor-version"),
                             (0x20, "processor-serial"), (0x21, "processor-asset"),
                             (0x22, "processor-part")):
                patch_str(s, off, occ(dom, idx))
            prof = _cpu_profile(seed, ov, om) if (om or ov) else None
            if prof is not None:
                (brand, vendor, mfgname, fam, model, step, sig, fedx, fenum, fenum2,
                 cores, threads, base_mhz, max_mhz, ucode, l1, l2, l3) = prof
                if flen > 0x06:
                    out[8 + foff + 0x06] = fenum
                if flen >= 0x10:
                    struct.pack_into("<I", out, 8 + foff + 0x08, sig)
                    struct.pack_into("<I", out, 8 + foff + 0x0C, fedx)
                if flen >= 0x18:
                    struct.pack_into("<H", out, 8 + foff + 0x12, 100)
                    struct.pack_into("<H", out, 8 + foff + 0x14, max_mhz)
                    struct.pack_into("<H", out, 8 + foff + 0x16, base_mhz)
                if flen >= 0x26:
                    out[8 + foff + 0x23] = min(cores, 255)
                    out[8 + foff + 0x24] = min(cores, 255)
                    out[8 + foff + 0x25] = min(threads, 255)
                if flen >= 0x2A:
                    struct.pack_into("<H", out, 8 + foff + 0x28, fenum2)
                if flen >= 0x30:
                    struct.pack_into("<H", out, 8 + foff + 0x2A, cores)
                    struct.pack_into("<H", out, 8 + foff + 0x2C, cores)
                    struct.pack_into("<H", out, 8 + foff + 0x2E, threads)
                if flen > 0x07:
                    overrides.append((si, 0x07, mfgname))
                if flen > 0x10:
                    o = ov.rstrip(" \t\0")
                    suffix = o[o.rfind(" @ "):] if (" @ " in o and o.rfind(" @ ") + 3 < len(o)) else ""
                    overrides.append((si, 0x10, brand + suffix))
        elif ty == 7:
            if cpu_prof is not None and flen >= 0x1B:
                cfg = struct.unpack_from("<H", out, 8 + foff + 0x05)[0]
                level = cfg & 0x7
                kb = cpu_prof[15] if level == 1 else (cpu_prof[16] if level == 2 else (cpu_prof[17] if level == 3 else 0))
                if kb:
                    word = (0x8000 | ((kb // 64) & 0x7FFF)) if (kb >= 32768 or kb > 0x7FFF) else kb
                    struct.pack_into("<H", out, 8 + foff + 0x07, word)
                    struct.pack_into("<H", out, 8 + foff + 0x09, word)
                    dword = (0x80000000 | (kb // 64)) if kb >= 32768 else kb
                    struct.pack_into("<I", out, 8 + foff + 0x13, dword)
                    struct.pack_into("<I", out, 8 + foff + 0x17, dword)
        elif ty == 22:
            idx = t22
            t22 += 1
            if flen > 7:
                patch_str(s, 7, occ("battery-serial", idx))
        elif ty == 17:
            size = struct.unpack_from("<H", out, 8 + foff + 0x0C)[0] if flen >= 0x0E else 0
            if size:
                for off, dom in ((0x17, "memory-manufacturer"), (0x18, "memory-serial"),
                                 (0x19, "memory-asset"), (0x1A, "memory-part"),
                                 (0x2B, "memory-firmware")):
                    patch_str(s, off, f"{dom}:{mem}")
                for off, dom in ((0x2C, "memory-mfg-id"), (0x2E, "memory-prod-id"),
                                 (0x30, "memory-ctrl-mfg-id"), (0x32, "memory-ctrl-prod-id")):
                    if off + 2 <= flen:
                        val = struct.unpack_from("<H", out, 8 + foff + off)[0]
                        if val != 0:
                            h = _sha(f"hwidlab/smbios/v1/{dom}:{mem}:{seed}")
                            new = ((h[0] << 8) | h[1]) or 1
                            struct.pack_into("<H", out, 8 + foff + off, new)
                mem += 1
    for s in structs:
        ty, foff, flen, spans = s
        if ty != 11:
            continue
        for so, sl in spans:
            base = 8 + so
            changed = False
            for orig, repl in tokens:
                i = 0
                while i + len(orig) <= sl:
                    if out[base + i:base + i + len(orig)].decode("ascii") == orig:
                        out[base + i:base + i + len(orig)] = repl.encode("ascii")
                        i += len(orig)
                        changed = True
                    else:
                        i += 1
            if changed:
                pass
    if overrides:
        rebuilt = bytearray(out[:8])
        table = bytearray()
        for si, (ty, foff, flen, spans) in enumerate(structs):
            fmt = bytearray(out[8 + foff:8 + foff + flen])
            strs = [out[8 + so:8 + so + sl].decode("latin1") for so, sl in spans]
            for osi, off, val in overrides:
                if osi != si:
                    continue
                oi = fmt[off] if off < len(fmt) else 0
                shared = any(ref != off and ref < len(fmt) and fmt[ref] == oi and oi != 0
                             for ref in (0x04, 0x07, 0x10, 0x20, 0x21, 0x22, 0x32))
                if 1 <= oi <= len(strs) and not shared:
                    strs[oi - 1] = val
                elif len(strs) < 24:
                    strs.append(val)
                    fmt[off] = len(strs)
                elif 1 <= oi <= len(strs):
                    strs[oi - 1] = val
            table += fmt
            for st in strs:
                table += st.encode("latin1") + b"\0"
            table += b"\0"
        struct.pack_into("<I", rebuilt, 4, len(table))
        rebuilt += table
        out = rebuilt
    return True, bytes(out), len(tokens)


def _synthetic_structs() -> list[Struct]:
    orig_uuid = bytes.fromhex("11111111222243338444001b21aabbcc")
    s0 = bytearray(0x12)
    s0[0], s0[1] = 0, 0x12
    s0[4], s0[5], s0[8] = 1, 2, 3
    s1 = bytearray(0x1B)
    s1[0], s1[1] = 1, 0x1B
    s1[4], s1[5], s1[6], s1[7], s1[0x19], s1[0x1A] = 1, 2, 3, 4, 5, 6
    s1[8:24] = _uuid_std_le(orig_uuid)
    s2 = bytearray(0x09)
    s2[0], s2[1] = 2, 0x09
    s2[4:9] = bytes([1, 2, 3, 4, 5])
    s3 = bytearray(0x12)
    s3[0], s3[1] = 3, 0x12
    s3[4], s3[6], s3[7], s3[8] = 1, 2, 3, 4
    s3[0x0E:0x12] = bytes([0x11, 0x22, 0x33, 0x44])
    s4 = bytearray(0x23)
    s4[0], s4[1] = 4, 0x23
    s4[7], s4[0x10], s4[0x20], s4[0x21], s4[0x22] = 1, 2, 3, 4, 5
    s17 = bytearray(0x34)
    s17[0], s17[1] = 17, 0x34
    struct.pack_into("<H", s17, 0x0C, 8192)
    s17[0x17], s17[0x18], s17[0x19], s17[0x1A], s17[0x2B] = 1, 2, 3, 4, 5
    s17[0x2C:0x34] = bytes([0x11, 0x31, 0x12, 0x32, 0x13, 0x33, 0x14, 0x34])
    s17e = bytearray(s17)
    s17e[2], s17e[3] = 18, 0
    struct.pack_into("<H", s17e, 0x0C, 0)
    s22 = bytearray(0x08)
    s22[0], s22[1], s22[7] = 22, 0x08, 1
    s11 = bytearray(4)
    s11[0], s11[1] = 11, 4
    s127 = bytearray(4)
    s127[0], s127[1] = 127, 4
    return [
        Struct(0, 0, s0, ["AMI", "1.23.4", "03/26/2021"]),
        Struct(1, 1, s1, ["HP", "OMEN Test", "1.0", "SYS12345", "SKU123", "103C_5335KV HP OMEN"]),
        Struct(2, 2, s2, ["HP", "BoardProd", "A.1", "BOARD123", "BASSET99"]),
        Struct(3, 3, s3, ["HP", "ChassisVer", "CHASS123", "CASSET77"]),
        Struct(4, 4, s4, ["GenuineIntel", "Test CPU", "PROCSER123", "PASSET123", "PART12345"]),
        Struct(17, 17, s17, ["Samsung", "DIMMSER123", "DASSET123", "PARTDIMM123", "FW123"]),
        Struct(17, 18, s17e, ["EmptySlot", "EMPTYSER", "DASSET999", "PART999", "FW999"]),
        Struct(22, 22, s22, ["BATT123"]),
        Struct(11, 11, s11, ["SYS12345", "OEM-KEEP", "11111111-2222-4333-8444-001B21AABBCC"]),
        Struct(127, 127, s127, []),
    ]


def test_smbios_table_rewrite_reference_and_cfgctl_contract() -> None:
    seed = "test-seed"
    raw = bytes(_build_raw(seed, _synthetic_structs()))
    ok, derived, tokens = _derive_table(seed, raw)
    assert ok and len(derived) >= len(raw) and derived != raw
    assert derived[:4] == raw[:4] and struct.unpack_from("<I", derived, 4)[0] == len(derived) - 8
    # CPU identity profile overlay (Type 4 canonical strings + fixed fields).
    assert b"Intel(R) Corporation" in derived
    assert b"Intel(R) Core(TM) i9-13900K" in derived
    assert b"Test CPU" not in derived and b"GenuineIntel" not in derived
    t4_off = derived.index(b"\x04\x23")
    assert struct.unpack_from("<I", derived, t4_off + 0x08)[0] == 0x000B0671
    assert struct.unpack_from("<I", derived, t4_off + 0x0C)[0] == 0xBFEBFBFF
    assert derived[t4_off + 0x06] == 0xCF
    # Golden MAC-coherent Type1 UUID and shared serial relation.
    assert "AAAB674C-5F50-4900-92D3-001B2164A8DE".encode() in derived
    assert b"JCB41848" in derived  # system-serial and Type 11 scrub
    assert b"OEM-KEEP" in derived
    assert b"11111111-2222-4333-8444-001B21AABBCC" not in derived
    assert b"CHASS123" not in derived and b"HOKLP690" in derived
    assert b"EMPTYSER" in derived  # Type17 size==0 slot unchanged
    assert tokens >= 6
    # Malformed / no-terminator tables no-op with unchanged bytes.
    for bad in (
        b"\x01\x02\x03",
        raw[:4] + b"\xff\xff\x0f\x00" + raw[8:],
        raw[:8] + raw[8:12] + b"A\x00",
        raw[:8] + raw[8:10] + b"\x00\x00",
    ):
        ok_bad, out_bad, _ = _derive_table(seed, bad)
        assert not ok_bad and out_bad == bad

    cfg = _read("lab/CfgCtl.cpp")
    for token in (
        "bool ParseSmbiosRawBlob(",
        "bool BuildDerivedSmbiosTable(",
        "bool ChooseSmbiosCacheSource(",
        "ReadSmbiosPlanSource",
        "SmbiosCacheScrubAction DecideSmbiosCacheScrub(",
        "void AddSmbiosLiveCachePlan(",
        "AddRegBinaryPlan(plan, kMssmbiosDataKey, kMssmbiosDataValue, derived);",
        "if (cachePresent && cacheBinary && !cache.empty()) {",
        "reason = haveRaw ? \"cache_source\" : \"cache_source_no_raw\";",
        "case SmbiosCacheScrubAction::AlreadyDerived:",
        "case SmbiosCacheScrubAction::SkipUnrelated:",
        "smbios_cache_already_derived=",
        "smbios_cache_skipped=",
        "smbios cache: live SMBiosData rewritten (",
        "firmware raw table still original until UEFI reboot",
        "memory-manufacturer\", ",
    ):
        assert token in cfg, token
    assert "memory-manufacturer:0" in cfg  # selftest domain check
    # Registry-layer only (skipped by --skip-registry).
    reg_block = cfg[cfg.index("if (!options.skipRegistry) {"):cfg.index("if (!options.skipGpu) {")]
    assert "AddSmbiosLiveCachePlan(plan, seedUtf8, smbSrc.blob);" in reg_block


def test_consistency_smbios_cache_hash_boolean_reporting_and_gpu_state() -> None:
    cons = _read("lab/consistency-check.ps1")
    section = cons[cons.index("# ---------- ACPI / MSDM and mssmbios cache audit"):cons.index(
        "# ---------- OEM (HP) copies vs SMBIOS"
    )]
    for token in (
        "SmbiosBlobHeaderValid",
        "SmbiosType1FromBlob",
        "cache_sha8=",
        "raw_sha8=",
        "cache_header_valid=",
        "raw_header_valid=",
        "cache_matches_raw=",
        "smbios.cache_alignment=",
        "cache_uuid_matches_raw=",
        "cache_serial_matches_raw=",
        "raw_uuid_sha8=",
        "cache_uuid_sha8=",
        "raw_serial_sha8=",
        "cache_serial_sha8=",
        "smbios.cache.headerValid",
        "matches_raw=",
        "matches_cache=",
    ):
        assert token in section, token
    # No raw identifier or blob values printed (only Sha8/Sha8Bytes/booleans).
    assert re.search(r"Write-Output[^\n]*\$rawSm\b", section) is None
    assert re.search(r"Write-Output[^\n]*\$msCache\b", section) is None
    assert re.search(r"Write-Output[^\n]*\$rawT1\[\d\]\s*\)", section) is None
    # GPU derived_v4 false-FAIL fix in ORIGINAL state.
    assert "$gpuSpoofActive = Test-Path -LiteralPath 'C:\\ProgramData\\Microsoft\\Windows\\CacheData\\state1.dat'" in cons
    assert "derived_v4_enforced=" in cons
    assert "INFO gpu.uuidCopiesDerivedV4=" in cons
    assert "non_v4_or_unwritable_gpu_uuid_cache_not_enforced" in cons
    gpu_block = cons[cons.index("if ($gpuUuidCopies.Count -gt 0) {"):cons.index(
        "$nvCachePresent = [int]$script:nvCachePresent"
    )]
    assert "Check 'gpu.uuidCopiesDerivedV4'" not in gpu_block
    assert "non_v4_or_unwritable_gpu_uuid_cache_not_enforced" in gpu_block
