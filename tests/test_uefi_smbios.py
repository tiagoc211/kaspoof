from __future__ import annotations

import hashlib
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
FALLBACK_OUIS = (
    "001b21", "00e04c", "001018", "3c5282",
    "50eb71", "b42e99", "f48e38", "2cf05d",
)


def _is_global_unicast(mac12: str) -> bool:
    if mac12 in ("000000000000", "ffffffffffff"):
        return False
    if mac12[:6] in ("000000", "ffffff"):
        return False
    return (int(mac12[:2], 16) & 0x03) == 0


def _derive_net_mac_v2(seed: str, orig12: str) -> str:
    """Independent Python reference for lab/netcfg.ps1 Get-DerivedMac (Ethernet)."""
    norm = orig12.lower()
    is_hex = len(norm) == 12 and all(c in "0123456789abcdef" for c in norm)
    if is_hex and _is_global_unicast(norm):
        oui, orig_tail = norm[:6], norm[6:]
        for attempt in range(32):
            domain = f"hwidlab/net/v2/{seed}:{norm}"
            if attempt:
                domain += f":{attempt}"
            h = hashlib.sha256(domain.encode("ascii")).digest()
            tail = h[:3].hex()
            cand = oui + tail
            if tail != orig_tail and cand != norm:
                return cand
    key = norm if is_hex else "invalid:" + norm
    last = ""
    for attempt in range(32):
        domain = f"hwidlab/net/v2/fallback/{seed}:{key}"
        if attempt:
            domain += f":{attempt}"
        h = hashlib.sha256(domain.encode("ascii")).digest()
        out = FALLBACK_OUIS[h[0] % len(FALLBACK_OUIS)] + h[1:4].hex()
        last = out
        if not is_hex or out != norm:
            return out
    if last == norm and len(last) == 12:
        last = last[:10] + f"{int(last[10:12], 16) ^ 1:02x}"
    return last


def _derive_uuid_mac_coherent(seed: str, orig_uuid: str) -> str:
    """Standard UUID text: first 10 hash bytes + last 6 bytes netcfg v2 MAC."""
    b = bytes.fromhex(orig_uuid.replace("-", ""))
    mac = _derive_net_mac_v2(seed, b[10:16].hex())
    h = bytearray(hashlib.sha256(f"hwidlab/smbios/v1/system-uuid:{seed}".encode()).digest())
    h[6] = (h[6] & 0x0F) | 0x40
    h[8] = (h[8] & 0x3F) | 0x80
    h[10:16] = bytes.fromhex(mac)
    x = h[:16].hex().upper()
    return f"{x[:8]}-{x[8:12]}-{x[12:16]}-{x[16:20]}-{x[20:]}"


def _derive_smbios_pattern(seed: str, domain: str, orig: str) -> str:
    cur = bytearray(hashlib.sha256(f"hwidlab/smbios/v1/{domain}:{seed}".encode()).digest())
    idx = 0
    out: list[str] = []
    for c in orig:
        if c.isdigit() or c.isupper() or c.islower():
            if idx >= len(cur):
                cur = bytearray(hashlib.sha256(bytes(cur)).digest())
                idx = 0
            v = cur[idx]
            idx += 1
            if c.isdigit():
                out.append(chr(ord("0") + v % 10))
            elif c.isupper():
                out.append(chr(ord("A") + v % 26))
            else:
                out.append(chr(ord("a") + v % 26))
        else:
            out.append(c)
    return "".join(out)


def test_uefi_uuid_mac_and_serial_golden_vectors() -> None:
    seed = "test-seed"
    # netcfg v2 Ethernet/global golden vectors (shared mirror contract).
    for orig, want in {
        "001b21aabbcc": "001b2164a8de",
        "020000000099": "00e04c4ab516",
        "01005e000001": "2cf05dcc5be8",
        "000000000000": "3c528221da63",
        "ffffffffffff": "00e04c10ff96",
        "000000aabbcc": "00101806888c",
        "b42e99aabbcc": "b42e99fce311",
        "e4e74934997a": "e4e74987fccd",
    }.items():
        assert _derive_net_mac_v2(seed, orig) == want
        assert _derive_net_mac_v2("other-seed", orig) != want

    # UUID whose original last 6 bytes equal the known MAC 00:1b:21:aa:bb:cc.
    assert (
        _derive_uuid_mac_coherent(seed, "11111111-2222-4333-8444-001b21aabbcc")
        == "AAAB674C-5F50-4900-92D3-001B2164A8DE"
    )
    # LAA original suffix -> curated fallback; target-laptop-shaped global suffix.
    assert (
        _derive_uuid_mac_coherent(seed, "11111111-2222-4333-8444-aabbccddeeff")
        == "AAAB674C-5F50-4900-92D3-001018BE66B6"
    )
    assert (
        _derive_uuid_mac_coherent(seed, "38444335-3734-4437-4651-e4e74934997a")
        == "AAAB674C-5F50-4900-92D3-E4E74987FCCD"
    )

    # Serial relation: shared content-keyed system-serial domain.
    assert _derive_smbios_pattern(seed, "system-serial", "SYS12345") == "JCB41848"
    assert _derive_smbios_pattern(seed, "system-serial", "SYS12345") == _derive_smbios_pattern(
        seed, "system-serial", "SYS12345"
    )
    assert _derive_smbios_pattern(seed, "system-serial", "BIOS-SER-42") != "JCB41848"

    src = (ROOT / "lab/uefi/OemCfgUefi.c").read_text(encoding="utf-8")
    for token in (
        "kNetFallbackOuis",
        '"hwidlab/net/v2/"',
        '"hwidlab/net/v2/fallback/"',
        "static void derive_net_mac_v2(",
        "static void derive_uuid_le(",
        "static void derive_system_serial(",
        "derive_uuid_le(seed, \"system-uuid\", old16, raw16)",
        "derive_system_serial(seed, orig, val)",
        "Type 0 (BIOS Information) has no serial",
    ):
        assert token in src, token
    # Golden C vectors stay aligned with the Python reference above.
    csrc = (ROOT / "tests/test_uefi_vectors.c").read_text(encoding="utf-8")
    for token in (
        "AAAB674C-5F50-4900-92D3-001B2164A8DE",
        "AAAB674C-5F50-4900-92D3-001018BE66B6",
        "AAAB674C-5F50-4900-92D3-E4E74987FCCD",
        "001b2164a8de",
        "JCB41848",
    ):
        assert token in csrc, token


def test_uefi_smbios_type17_vectors(tmp_path: Path) -> None:
    cc = shutil.which("cc") or shutil.which("clang") or shutil.which("gcc")
    if cc is None:
        pytest.skip("no C compiler available")
    src = Path(__file__).with_name("test_uefi_smbios.c")
    exe = tmp_path / "test_uefi_smbios"
    build = subprocess.run(
        [
            cc,
            "-std=c11",
            "-fshort-wchar",
            "-O2",
            "-Wall",
            "-Wextra",
            "-Wno-unused-function",
            "-Wno-unused-const-variable",
            str(src),
            "-o",
            str(exe),
        ],
        capture_output=True,
        text=True,
    )
    assert build.returncode == 0, build.stdout + build.stderr
    run = subprocess.run([str(exe)], capture_output=True, text=True)
    assert run.returncode == 0, run.stdout + run.stderr


def test_cfgctl_smbios_uuid_mirror_golden_vectors() -> None:
    """CfgCtl mirrors the UEFI MAC-coherent UUID + serial relation vectors."""
    cfg = (ROOT / "lab/CfgCtl.cpp").read_text(encoding="utf-8")
    for token in (
        "Uuid16 SmbiosUuidLeToStd(",
        "void SmbiosUuidStdToLe(",
        "Uuid16 DeriveSmbiosUuid(const std::string& seed, const std::string& domain,",
        "const Uuid16& origStd)",
        "DeriveMacFromOriginal(seed, origMac)",
        "origStd[10], origStd[11], origStd[12],",
        "std::string FormatSmbiosUuidCompact(",
        "const Uuid16 macUuid1 = DeriveSmbiosUuid(\"test-seed\", \"system-uuid\", origUuid1);",
        "AAAB674C-5F50-4900-92D3-001B2164A8DE",
        "AAAB674C-5F50-4900-92D3-001018BE66B6",
        "AAAB674C-5F50-4900-92D3-E4E74987FCCD",
        "smbios uuid MAC-coherent golden vector 1",
        "smbios uuid MAC-coherent golden vector LAA fallback",
        "smbios uuid MAC-coherent golden vector target-shaped suffix",
        "smbios table rewrite type1 uuid MAC-coherent vector",
        "smbios table rewrite type1 serial relation",
        "JCB41848",
    ):
        assert token in cfg, token
    # Cached UUID registry copies use the original UUID's last 6 bytes.
    assert "DeriveSmbiosUuid(seedUtf8, \"system-uuid\", id.uuidStd)" in cfg
    assert "id.uuidStd = SmbiosUuidLeToStd(u);" in cfg
    assert "id.hasUuidStd = true;" in cfg
