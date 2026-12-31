from __future__ import annotations

import hashlib
import shutil
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def _read(rel: str) -> str:
    return (ROOT / rel).read_text(encoding="utf-8")


def _sha(text: str) -> bytes:
    return hashlib.sha256(text.encode("ascii")).digest()


def _gpu_token(seed: str, domain: str, token: str) -> str:
    has_digit = any(c.isdigit() for c in token)
    hex_only = all(c in "0123456789abcdefABCDEF" for c in token)
    if not has_digit:
        return token
    h = _sha(f"hwidlab/gpu-fw/v2/{domain}:{seed}:{token}")
    out = list(token)
    bi = 0
    for i, c in enumerate(token):
        if bi >= len(h):
            h = _sha(h.hex())
            bi = 0
        b = h[bi]
        bi += 1
        if c.isdigit():
            out[i] = str(b % 10)
        elif hex_only and c in "abcdefABCDEF":
            base = "A" if c.isupper() else "a"
            out[i] = chr(ord(base) + (b % 6))
        elif c.isupper():
            out[i] = chr(ord("A") + (b % 26))
        elif c.islower():
            out[i] = chr(ord("a") + (b % 26))
    res = "".join(out)
    if res == token:
        for i, c in enumerate(token):
            if c.isdigit():
                out[i] = str((int(c) + 1) % 10)
                break
            if hex_only and c in "abcdefABCDEF":
                base = "A" if c.isupper() else "a"
                out[i] = chr(ord(base) + ((ord(c) - ord(base) + 1) % 6))
                break
            if c.isupper():
                out[i] = chr(ord("A") + ((ord(c) - ord("A") + 1) % 26))
                break
            if c.islower():
                out[i] = chr(ord("a") + ((ord(c) - ord("a") + 1) % 26))
                break
        res = "".join(out)
    return res


def _format_preserving(seed: str, domain: str, orig: str) -> str:
    if not orig:
        return orig
    out = []
    i = 0
    changed = False
    while i < len(orig):
        if not orig[i].isalnum():
            out.append(orig[i])
            i += 1
            continue
        j = i
        while j < len(orig) and orig[j].isalnum():
            j += 1
        tok = orig[i:j]
        repl = _gpu_token(seed, domain, tok)
        if repl != tok:
            changed = True
        out.append(repl)
        i = j
    return "".join(out) if changed else orig


def _derive_nvidia_uuid(seed: str, orig_uuid: str, chip_id: int = 0x0136) -> str:
    import struct

    key = orig_uuid.lower()
    pdi = hashlib.sha256(f"hwidlab/nvidia-pdi/v1/{seed}:{key}".encode()).digest()[:8]
    msg = (
        bytes.fromhex("c816c9a3522456bf9d9aac7ea703fb5b")
        + b"NVIDIA GPU"
        + bytes([0x02])
        + struct.pack("<H", chip_id)
        + bytes([0x08])
        + pdi
    )
    d = bytearray(hashlib.sha1(msg).digest()[:16])
    d[6] = (d[6] & 0x0F) | 0x50
    d[8] = (d[8] & 0x3F) | 0x80
    h = d.hex()
    return f"{h[:8]}-{h[8:12]}-{h[12:16]}-{h[16:20]}-{h[20:]}"


def _derive_amd_unique_id(seed: str, orig: str) -> str:
    return _format_preserving(seed, "gpu-amd-unique-id", orig)


def _derive_board_serial(seed: str, orig: str) -> str:
    return _format_preserving(seed, "gpu-board-serial", orig)


def _derive_driver_version(seed: str, orig: str) -> str:
    groups = []
    i = 0
    ok = True
    while i < len(orig):
        if not orig[i].isdigit():
            ok = False
            break
        a = i
        while i < len(orig) and orig[i].isdigit():
            i += 1
        if i - a > 5 or len(groups) >= 8:
            ok = False
            break
        groups.append((a, i - a))
        if i < len(orig):
            if orig[i] not in ".,":
                ok = False
                break
            i += 1
            if i == len(orig):
                ok = False
                break
    if not ok or len(groups) < 2:
        return _format_preserving(seed, "gpu-driver-version", orig)
    for attempt in range(64):
        inp = f"hwidlab/gpu-live/v1/driver-version:{seed}:{orig}" + (f":{attempt}" if attempt else "")
        h = _sha(inp)
        out = list(orig)
        bi = 0
        for gi, (pos, ln) in enumerate(groups):
            for k in range(ln):
                b = h[bi] if bi < len(h) else 0x5A
                bi += 1
                if gi == 0 and k == 0 and ln >= 2:
                    d = 2 + (b % 2)
                else:
                    d = b % 10
                out[pos + k] = str(d)
        res = "".join(out)
        if res != orig:
            return res
    return _format_preserving(seed, "gpu-driver-version", orig)


def _derive_driver_date(seed: str, orig: str) -> str:
    import re

    m = re.search(r"(?<!\d)(\d{1,4})([/.-])(\d{1,2})\2(\d{2,4})(?!\d)", orig)
    if not m:
        return _format_preserving(seed, "gpu-driver-date", orig)
    parts = [m.group(1), m.group(3), m.group(4)]
    lens = [len(p) for p in parts]
    if lens[0] == 4 and lens[1] <= 2 and lens[2] <= 2:
        yi, mi, di = 0, 1, 2
    elif lens[2] in (2, 3, 4) and lens[0] <= 2 and lens[1] <= 2:
        yi, mi, di = 2, 0, 1
    else:
        return _format_preserving(seed, "gpu-driver-date", orig)
    if lens[yi] == 3:
        return _format_preserving(seed, "gpu-driver-date", orig)
    for attempt in range(64):
        inp = f"hwidlab/gpu-live/v1/driver-date:{seed}:{orig}" + (f":{attempt}" if attempt else "")
        h = _sha(inp)
        y = (2019 + h[0] % 6) if lens[yi] == 4 else (19 + h[0] % 6)
        mo = 1 + h[1] % 12
        d = 1 + h[2] % 28
        vals = [None, None, None]
        vals[yi], vals[mi], vals[di] = y, mo, d
        out = (
            orig[: m.start()]
            + f"{vals[0]:0{lens[0]}d}{m.group(2)}{vals[1]:0{lens[1]}d}{m.group(2)}{vals[2]:0{lens[2]}d}"
            + orig[m.end() :]
        )
        if out != orig:
            return out
    return _format_preserving(seed, "gpu-driver-date", orig)


def _derive_edid(orig: bytes, seed: str) -> bytes:
    vendors = ["AUO", "BOE", "CMN", "LGD", "SDC", "SHP", "IVO", "DEL", "ACR", "ACI",
               "AUS", "HWP", "HKC", "LEN", "MSI", "SAM", "PHL", "VSC", "BNQ", "AOC"]
    alphabet = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"

    def pnp_dec(b: bytes) -> str:
        v = (b[8] << 8) | b[9]
        return "".join(chr(64 + ((v >> sh) & 0x1F)) for sh in (10, 5, 0))

    def pnp_enc(s: str) -> tuple[int, int]:
        v = ((ord(s[0]) - 64) << 10) | ((ord(s[1]) - 64) << 5) | (ord(s[2]) - 64)
        return (v >> 8) & 0xFF, v & 0xFF

    def text_desc(tag: int, text: str) -> bytes:
        d = bytearray(18)
        d[3] = tag
        for i in range(13):
            d[5 + i] = 0x20
        t = text[:12]
        for i, c in enumerate(t):
            d[5 + i] = ord(c)
        d[5 + len(t)] = 0x0A
        return bytes(d)

    b = bytearray(orig[:128])
    omfg = pnp_dec(orig)
    oprod = orig[10] | (orig[11] << 8)
    oser = orig[12] | (orig[13] << 8) | (orig[14] << 16) | (orig[15] << 24)
    vi = int.from_bytes(_sha(f"hwidlab/edid/v1/vendor:{seed}:{omfg}")[:4], "big") % len(vendors)
    if vendors[vi] == omfg:
        vi = (vi + 1) % len(vendors)
    mfg = vendors[vi]
    b[8], b[9] = pnp_enc(mfg)
    prod = 0
    for i in range(64):
        prod = int.from_bytes(_sha(f"hwidlab/edid/v1/product:{seed}:{oprod:04x}:{i}")[:4], "big") & 0xFFFF
        if prod not in (0, 0xFFFF, oprod):
            break
    b[10] = prod & 0xFF
    b[11] = (prod >> 8) & 0xFF
    ser = 0
    for i in range(64):
        ser = int.from_bytes(_sha(f"hwidlab/edid/v1/serial:{seed}:{oser:08x}:{i}")[:4], "big")
        if ser not in (0, oser):
            break
    for i in range(4):
        b[12 + i] = (ser >> (8 * i)) & 0xFF
    hd = _sha(f"hwidlab/edid/v1/date:{seed}")
    b[16] = 1 + hd[0] % 52
    b[17] = (2019 + hd[1] % 5) - 1990
    name_text = f"{mfg}{prod:04X}"
    hs = _sha(f"hwidlab/edid/v1/serialtext:{seed}:{oser:08x}")
    ser_text = "".join(alphabet[hs[i] % len(alphabet)] for i in range(10))
    name_desc = text_desc(0xFC, name_text)
    ser_desc = text_desc(0xFF, ser_text)
    slots = []
    for s in range(4):
        off = 0x36 + 18 * s
        data = orig[off] == 0 and orig[off + 1] == 0 and orig[off + 2] == 0
        slots.append((off, data, orig[off + 3] if data else -1))
    name_done = False
    ser_done = False
    free = []
    for off, data, tag in slots:
        if not data:
            continue
        if tag == 0xFC:
            b[off : off + 18] = name_desc
            name_done = True
            continue
        if tag == 0xFF:
            b[off : off + 18] = ser_desc
            ser_done = True
            continue
        if tag in (0x00, 0x02, 0x10):
            free.append(off)
    if not name_done and free:
        off = free.pop(0)
        b[off : off + 18] = name_desc
        name_done = True
    if not ser_done and free:
        off = free.pop(0)
        b[off : off + 18] = ser_desc
        ser_done = True
    b[127] = (256 - (sum(b[:127]) % 256)) % 256
    return bytes(b)


def _test_edid_orig() -> bytes:
    orig = bytearray(128)
    orig[0:8] = bytes([0, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0])
    v = ((ord("A") - 64) << 10) | ((ord("U") - 64) << 5) | (ord("O") - 64)
    orig[8], orig[9] = (v >> 8) & 0xFF, v & 0xFF
    orig[10] = 0xED
    orig[11] = 0x23
    orig[12:16] = bytes(4)
    orig[16] = 0
    orig[17] = 28
    orig[0x36] = 0x02
    orig[0x36 + 1] = 0x3A
    orig[0x48] = 0x01
    orig[0x48 + 1] = 0x1D
    orig[0x5A : 0x5A + 18] = bytes(18)
    orig[0x6C : 0x6C + 18] = bytes(18)
    orig[0x6C + 3] = 0x02
    orig[127] = (256 - (sum(orig[:127]) % 256)) % 256
    return bytes(orig)


def test_gpu_live_vectors_match_implementations() -> None:
    assert _derive_board_serial("seed-a", "N1234567890") == "V9878606555"
    assert _derive_board_serial("seed-a", "ABC-12345") == "ABC-14152"
    assert _derive_driver_version("seed-a", "32.0.15.8180") == "21.9.28.1747"
    assert _derive_driver_version("seed-b", "32.0.15.8180") == "30.5.83.7547"
    assert _derive_driver_date("seed-a", "6-21-2024") == "3-05-2019"
    assert _derive_driver_date("seed-a", "06/21/2024") == "05/11/2020"
    assert _derive_driver_date("seed-a", "2024-06-21") == "2019-01-23"
    assert _derive_nvidia_uuid("seed-a", "4f91f58f-f3ea-d414-d4ce-faf587c5c4d4") == \
        "1269e37d-4e29-5320-859b-88e39ac45b43"
    assert _derive_nvidia_uuid("seed-a", "4f91f58f-f3ea-d414-d4ce-faf587c5c4d4", 0x0137) == \
        "e9277d8f-5e70-517d-b169-1aa1bb19d5d5"
    assert _derive_nvidia_uuid("seed-a", "4f91f58f-f3ea-d414-d4ce-faf587c5c4d4") != \
        _derive_nvidia_uuid("seed-a", "4f91f58f-f3ea-d414-d4ce-faf587c5c4d4", 0x0134)
    assert _derive_amd_unique_id("seed-a", "a1b2c3d4e5f60718") == "d4c0c8c3b3f01958"
    assert _derive_amd_unique_id("seed-a", "a1b2c3d4e5f60718") != "a1b2c3d4e5f60718"

    orig = _test_edid_orig()
    der = _derive_edid(orig, "seed-a")
    assert der[8:10] == bytes([0x56, 0x6F]) or der[8:10] != orig[8:10]
    assert (sum(der) % 256) == 0
    assert der[126] == orig[126]

    cfg = _read("lab/CfgCtl.cpp")
    drv = _read("lab/driver/OemCfgFilter.c")
    vec = _read("tests/test_gpu_monitor_vectors.c")
    for token in (
        "V9878606555",
        "ABC-14152",
        "21.9.28.1747",
        "30.5.83.7547",
        "3-05-2019",
        "05/11/2020",
        "2019-01-23",
    ):
        assert token in cfg, token
        if token in ("V9878606555", "ABC-14152"):
            assert token in drv and token in vec, token
    assert "gpu-board-serial" in cfg and "gpu-board-serial" in drv
    assert "hwidlab/gpu-live/v1/driver-version:" in cfg
    assert "hwidlab/gpu-live/v1/driver-date:" in cfg
    assert "hwidlab/nvidia-pdi/v1/" in cfg and "hwidlab/nvidia-pdi/v1/" in drv
    assert "1269e37d-4e29-5320-859b-88e39ac45b43" in cfg and "1269e37d-4e29-5320-859b-88e39ac45b43" in drv
    assert "gpu-amd-unique-id" in cfg
    assert "hwidlab/edid/v1/vendor:" in drv
    assert "hwidlab/edid/v1/product:" in drv
    assert "hwidlab/edid/v1/serial:" in drv
    assert "hwidlab/edid/v1/serialtext:" in drv
    # Golden EDID vector is shared between the C test and Python reference.
    assert der.hex() in vec.replace("0x", "").replace(",", "").replace(" ", "").lower()


def test_cfgctl_gpu_live_metadata_and_map_contract() -> None:
    cfg = _read("lab/CfgCtl.cpp")
    for token in (
        "IsGpuBoardSerialValueName",
        "IsGpuDriverVersionValueName",
        "IsGpuMetadataValueName",
        "DeriveGpuBoardSerial",
        "DeriveGpuDriverVersion",
        "DeriveGpuDriverDate",
        "DeriveGpuDriverDateFileTime",
        "BuildDerivedGpuMetadataData",
        "AddGpuMetadataValuesInKey",
        "ScrubGpuMetadataRegistry",
        "gpu_metadata_updated=",
        "kGpuLiveMapPath",
        "WriteGpuLiveMap",
        "RemoveGpuLiveMap",
        "CollectGpuLiveMapPairs",
        "GpuLiveMapKeyRelevant",
        "IsGpuLiveMaskedValueName",
        "OemCfg\a",
    ):
        if token == "OemCfg\a":
            continue
        assert token in cfg, token
    # All GPU planning stays inside the skipGpu block and metadata scrub runs
    # from the journaled originals during boot scrub.
    block = cfg[cfg.index("if (!options.skipGpu) {"): cfg.index("if (!options.skipRegistry && !options.skipStorageCtrl)")]
    for token in (
        "AddGpuMetadataValuesInKey(plan, instKey, seedUtf8);",
        "AddGpuMetadataValuesInKey(plan, clsKey, seedUtf8);",
        "AddGpuMetadataValuesInKey(plan, vidKey",
        "AddGpuMetadataValuesInKey(plan, nvKey, seedUtf8);",
        "CollectGpuLiveMapPairs(plan);",
    ):
        assert token in block, token
    assert "WriteGpuLiveMap(seed, plan.gpuLivePairs, plan.gpuNvidiaChipId)" in cfg
    assert "putU32(static_cast<uint32_t>(p.orig.size()));" in cfg
    assert "putU32(static_cast<uint32_t>(p.derived.size()));" in cfg
    assert "RemoveGpuLiveMap();" in cfg
    assert "gpu_live_map: entries=" in cfg
    assert "gpu_live_map_removed=true" in cfg
    assert "ScrubGpuMetadataRegistry(seedUtf8, journalRecs)" in cfg
    assert '<seed-derived>' in cfg
    # selftest labels
    for label in (
        "gpu board serial golden deterministic",
        "gpu board serial format preserved",
        "gpu driver version golden deterministic",
        "gpu driver date golden deterministic",
        "gpu metadata value names policy",
        "gpu metadata serial plan/scrub parity",
        "gpu metadata driver version plan parity",
        "gpu metadata driver date plan parity",
        "gpu metadata binary utf16 preserved",
        "gpu live map collects uuid binary and pci pairs",
        "gpu live map journal restore parity",
        "gpu live map key scope and log masking",
        "gpu uuid nvidia v5 pdi chip consistent",
        "gpu amd unique_id golden shape",
        "gpu board serial placeholder policy",
        "gpu board serial placeholder skipped",
    ):
        assert label in cfg, label


def test_driver_loader_gpu_monitor_live_hooks_contract() -> None:
    drv = _read("lab/driver/OemCfgFilter.c")
    loader = _read("lab/driver/byovd/OemCfgLoader.cpp")
    for token in (
        "OEMCFG_IOCTL_GPU_MAP",
        "OEMCFG_GPU_MAP_KIND_TEXT",
        "OEMCFG_GPU_MAP_KIND_UUID",
        "OEMCFG_GPU_MAP_KIND_PCI",
        "OemCfgFilterDeriveGpuUuidCanonical",
        "OemCfgFilterRewriteGpuUuidTokensAscii",
        "OemCfgFilterRewriteGpuUuidTokensWide",
        "OemCfgFilterDeriveBoardSerial",
        "OemCfgFilterDeriveMonitorEdidBlock",
        "OemCfgFilterPatchMonitorEdidBuffer",
        "OemCfgFilterRewriteMonitorIdAscii",
        "OemCfgFilterRewriteMonitorIdWide",
        "OemCfgFilterPatchGpuLiveBuffer",
        "OemCfgFilterPatchPciConfigRead",
        "OemCfgFilterAttachGpuMonitor",
        "OEMCFG_ROLE_PCI_GPU",
        "OEMCFG_ROLE_MONITOR",
        "OEMCFG_ROLE_VENDOR_GPU",
        "OemCfgFilterPnpIdComplete",
        "OemCfgFilterPciReadComplete",
        "OemCfgFilterGpuIoctlComplete",
        "OemCfgFilterWmiComplete",
        "IRP_MN_QUERY_ID",
        "IRP_MN_READ_CONFIG",
        "IRP_MJ_SYSTEM_CONTROL",
        "BusQueryDeviceID",
        "Parameters.ReadWriteConfig",
        "NTPNP_PCI",
        "VideoPdo",
        "Monitor",
        "NvRm",
        "DxgKrnl",
        "gpu_pnp_ids_patched",
        "monitor_pnp_ids_patched",
        "pci_config_patched",
        "monitor_edid_patched",
        "g_NvidiaChipId",
        "OemCfgFilterSha1",
        "NVIDIA GPU",
        "hwidlab/nvidia-pdi/v1/",
        "NvidiaChipId",
        "kEdidVendors",
    ):
        assert token in drv, token
    for token in (
        "ConfigureGpuLiveMap",
        "OEMCFG_IOCTL_GPU_MAP",
        "OEMCFG_GPU_MAP_ENTRY",
        "kEncGpuMapPath",
        "gpu live map",
        "gpu_map_entries",
        "pci_attached",
        "gpu_vendor_attached",
        "monitor_attached",
        "gpu_live_ioctls",
        "gpu_live_patched",
        "monitor_ioctls",
        "monitor_ioctl_patched",
        "gpu_pnp_ids_patched",
        "monitor_pnp_ids_patched",
        "pci_config_reads",
        "pci_config_patched",
        "monitor_edid_patched",
        "gpu_attach_retries",
    ):
        assert token in loader, token


def test_monitor_edid_and_consistency_live_contract() -> None:
    edid = _read("lab/edid-override.ps1")
    for token in (
        "Convert-MonitorBinaryToken",
        "binary-cache-scrub=True",
        "live-edid-block0=True",
        "monitor-pnp-id-filter=True",
        "EDID_OVERRIDE",
        "Test-EdidAllBlockChecksums",
        "blocks_checksum_valid=",
        "serialpair",
        "registered_pnp=",
        "'BNQ', 'AOC'",
    ):
        assert token in edid, token
    cons = _read("lab/consistency-check.ps1")
    for token in (
        "gpu.driver_version reg_sha8=",
        "gpu.driverVersion.wmi==reg",
        "gpu.driver_date reg_sha8=",
        "gpu.driverDate.wmi==reg",
        "gpu.board_serial_values=",
        "gpu.board_serial_sha8=",
        "gpu.live_filter present=",
        "gpu.liveMap.presentWhenActive",
        "gpu.liveFilter.attached",
        "gpu.live_nvml",
        "gpu.live.uuidCanonical",
        "monitor[",
        "wmi.mfgMatchesEdid",
        "wmi.productMatchesEdid",
        "wmi.serialMatchesEdid",
        "wmi.nameMatchesEdid",
        "pnp_keypath",
        "active_keypath_residual=boot_devnode_enumerated_before_runtime_filter",
        "live_filter_edid_patch_expected=True",
        "monitor_pnp_id_patch_expected=True",
        "gpu.nvidia.chipIdKnown",
        "gpu.nvidiaUuid.version5",
        "gpu.nvidiaUuid.variant",
        "gpu.nvidia_plausibility",
        "gpu.amd.uniqueIdShapeValid",
        "gpu.amd_unique_id",
        "gpu.board_serial_values=",
        "placeholders_not_invented=True",
        "eac.gpu.class0000DriverDescMatchesWmi",
        "eac.cpu.nameCacheMatchesWmi",
        "faceit.reported_surfaces",
        "faceit.nvidia_gpu_uuid",
        "faceit.monitor_edid",
        "faceit.nvidiaGpuUuidStructured",
        'monitor[" + $monIndex + "].edid.allBlockChecksums',
        'monitor[" + $monIndex + "].edid.productCodeValid',
        'monitor[" + $monIndex + "].edid.pnpRegistered',
        "serial_pair numeric_present=",
        "changed_together_rule=True",
    ):
        assert token in cons, token
    # New consistency output must not echo raw identifiers: only hashes,
    # counts, booleans and coverage names.
    for line in cons.splitlines():
        if "Write-Output" not in line:
            continue
        if any(k in line for k in ("gpu.driver_", "gpu.board_serial", "gpu.live", "wmi mfg_match", "gpu.pnp_pci")):
            for raw in ("$regDrvVer", "$wmiDrvVer", "$regDrvDate", "$wmiDrvDate", "$gpuPnp", "$gpu.Name"):
                assert ("+ " + raw) not in line, (raw, line)
    kas = _read("lab/final/kaspoof.ps1")
    assert "$GpuLiveMap = 'C:\\ProgramData\\Microsoft\\Windows\\CacheData\\gpu-live-map.dat'" in kas
    assert "gpu-live" in kas
    assert "name_sha8=" in kas and "compat_sha8=" in kas and "driver_sha8=" in kas
    assert "pnp_sha8=" in kas
    build = _read("lab/final/build-release.ps1")
    assert "V5.1 live GPU/monitor layer:" in build
    for doc in ("docs/v2-roadmap.md", "docs/release-steps.md", "lab/driver/byovd/README.md"):
        text = _read(doc)
        low = text.lower()
        assert "v5.1" in low, doc
        assert "gpu-live-map.dat" in text, doc
        assert "residual" in low, doc
    readme = _read("lab/driver/byovd/README.md").lower()
    for token in ("nvapi", "nvml", "dxgi", "pci config", "edid", "monitor", "gpu_map_entries"):
        assert token in readme, token


def _compile_and_run(tmp_path: Path, sanitize: bool) -> None:
    cc = shutil.which("cc") or shutil.which("clang") or shutil.which("gcc")
    if cc is None:
        import pytest

        pytest.skip("no C compiler available")
    src = ROOT / "tests" / "test_gpu_monitor_vectors.c"
    exe = tmp_path / ("gpu_monitor_vectors_san" if sanitize else "gpu_monitor_vectors")
    args = [cc, "-std=c11", "-Wall", "-Wextra", "-Wno-unused-function", str(src), "-o", str(exe)]
    if sanitize:
        args[1:1] = ["-O1", "-g", "-fsanitize=address,undefined", "-fno-omit-frame-pointer"]
    else:
        args[1:1] = ["-O2"]
    build = subprocess.run(args, capture_output=True, text=True)
    if sanitize and build.returncode != 0:
        import pytest

        pytest.skip("address/undefined sanitizers unavailable")
    assert build.returncode == 0, build.stdout + build.stderr
    run = subprocess.run([str(exe)], capture_output=True, text=True)
    assert run.returncode == 0, run.stdout + run.stderr


def test_gpu_monitor_vectors_normal(tmp_path: Path) -> None:
    _compile_and_run(tmp_path, sanitize=False)


def test_gpu_monitor_vectors_sanitized(tmp_path: Path) -> None:
    _compile_and_run(tmp_path, sanitize=True)
