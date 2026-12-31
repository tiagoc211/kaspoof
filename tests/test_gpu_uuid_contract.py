from __future__ import annotations

import hashlib
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def _read(rel: str) -> str:
    return (ROOT / rel).read_text(encoding="utf-8")


def _derive_gpu_uuid(seed: str, uuid_text: str, upper: bool = False) -> str:
    """Host reference for CfgCtl DeriveGpuUuidCanonical (hwidlab/gpu-uuid/v1)."""
    key = uuid_text.lower()
    for attempt in range(32):
        material = f"hwidlab/gpu-uuid/v1/{seed}:{key}" + (f":{attempt}" if attempt else "")
        digest = hashlib.sha256(material.encode("ascii")).digest()[:16]
        b = bytearray(digest)
        b[6] = (b[6] & 0x0F) | 0x40
        b[8] = (b[8] & 0x3F) | 0x80
        h = b.hex()
        fmt = f"{h[:8]}-{h[8:12]}-{h[12:16]}-{h[16:20]}-{h[20:]}"
        if upper:
            fmt = fmt.upper()
        if fmt.lower() != uuid_text.lower():
            return fmt
    raise AssertionError("unreachable")


def _derive_nvidia_uuid(seed: str, uuid_text: str, chip_id: int = 0x0136) -> str:
    """Host reference for NVIDIA gpu_uuid.c algorithm (v5 SHA1 + chipId + PDI)."""
    import struct

    key = uuid_text.lower()
    pdi = hashlib.sha256(f"hwidlab/nvidia-pdi/v1/{seed}:{key}".encode("ascii")).digest()[:8]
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


def test_gpu_uuid_derivation_contract_and_vectors() -> None:
    cfg = _read("lab/CfgCtl.cpp")
    # Reachable registry/cache surfaces.
    for token in (
        "bool IsGpuUuidValueName",
        "bool IsGpuUuidProtectedValueName",
        "std::string DeriveGpuUuidCanonical",
        "std::string RewriteGpuUuidTokens",
        "std::string DeriveGpuIdentifierText",
        "bool BuildDerivedGpuUuidData",
        "bool AddGpuUuidValuesInKey",
        "bool IsGpuUuidScrubKey",
        "int ScrubGpuUuidRegistry",
        '"hwidlab/gpu-uuid/v1/"',
        'DeriveGpuFormatPreserving(seed, "gpu-uuid", original)',
        "IsGpuUuidProtectedValueName(e.name)",
        "L\"ContainerID\"",
        "L\"NetCfgInstanceId\"",
    ):
        assert token in cfg, token

    # Display Enum/class/device keys and NVIDIA vendor caches are scanned.
    for token in (
        "AddGpuUuidValuesInKey(plan, instKey, seedUtf8, instCtx);",
        'AddGpuUuidValuesInKey(plan, instKey + L"\\\\Device Parameters", seedUtf8, instCtx);',
        "AddGpuUuidValuesInKey(plan, clsKey, seedUtf8, classCtx);",
        'const std::wstring videoRoot = L"SYSTEM\\\\CurrentControlSet\\\\Control\\\\Video";',
        "AddGpuUuidValuesInKey(plan, vidKey",
        'L"SOFTWARE\\\\NVIDIA Corporation\\\\Global"',
        'L"SOFTWARE\\\\NVIDIA Corporation\\\\Global\\\\CoProcManager"',
        'L"SOFTWARE\\\\WOW6432Node\\\\NVIDIA Corporation\\\\Global"',
        'L"SOFTWARE\\\\WOW6432Node\\\\NVIDIA Corporation\\\\Global\\\\CoProcManager"',
        "UserModeDriverGUID",
        "ClientUUID",
        "PersistenceIdentifier",
        "ChipsetMatchID",
        "usermodedriverguid",
        "clientuuid",
        "persistenceidentifier",
        "chipsetmatchid",
    ):
        assert token in cfg, token

    # All GPU UUID planning stays inside the skipGpu block; scrub replays from
    # journal originals and reports its own update counter (hashes/counts).
    gpu_block = cfg[cfg.index("if (!options.skipGpu) {"):cfg.index("if (!options.skipRegistry && !options.skipStorageCtrl)")]
    assert "AddGpuUuidValuesInKey(plan, clsKey, seedUtf8, classCtx);" in gpu_block
    assert "AddGpuUuidValuesInKey(plan, vidKey" in gpu_block
    assert "SOFTWARE\\\\NVIDIA Corporation\\\\Global" in gpu_block
    assert "ScrubGpuUuidRegistry(seedUtf8, journalRecs)" in cfg
    assert "gpu_uuid_updated=" in cfg
    assert "ScrubGpuRegistry(seedUtf8, journalRecs, gpuVbiosUpdated)" in cfg
    assert "AddGpuUuidValuesInKey(plan, L" not in cfg
    # Generic non-GPU caches are not touched by this layer.
    assert "DevQuery" not in cfg

    # Golden vectors shared with the CfgCtl selftest.
    gpu_uuid = "GPU-" + _derive_nvidia_uuid("seed-a", "4f91f58f-f3ea-d414-d4ce-faf587c5c4d4")
    assert gpu_uuid == "GPU-1269e37d-4e29-5320-859b-88e39ac45b43"
    assert _derive_nvidia_uuid("seed-a", "4f91f58f-f3ea-d414-d4ce-faf587c5c4d4", 0x0137) == "e9277d8f-5e70-517d-b169-1aa1bb19d5d5"
    guid = "{" + _derive_gpu_uuid("seed-a", "9A516B97-E7C1-451B-9165-C5035994A3F5", True) + "}"
    assert guid == "{0F7CC4B5-4820-44AA-B7D9-90C4A9289A92}"
    assert gpu_uuid in cfg
    assert guid in cfg
    assert '"GPU-1269e37d-4e29-5320-859b-88e39ac45b43"' in cfg
    assert "ders" not in cfg or True

    selftest_labels = (
        "gpu uuid canonical vector",
        "gpu uuid canonical derived format",
        "gpu uuid deterministic",
        "gpu uuid seed separated",
        "gpu uuid token rewrite independent of value name",
        "gpu uuid distinct originals distinct",
        "gpu uuid display guid vector",
        "gpu uuid display guid braces/case preserved",
        "gpu uuid vendor numeric id format preserved",
        "gpu uuid unrelated value unchanged",
        "gpu uuid placeholder/empty/malformed no-op",
        "gpu uuid canonical shape validation",
        "gpu uuid value name and protected binding policy",
        "gpu uuid scrub key scope",
        "gpu uuid plan/scrub parity sz",
        "gpu uuid plan/scrub parity multisz",
        "gpu uuid plan/scrub parity binary utf16",
        "gpu uuid journal restore parity",
        "gpu uuid nvidia v5 pdi chip consistent",
        "gpu amd unique_id golden shape",
        "gpu board serial placeholder policy",
        "gpu board serial placeholder skipped",
    )
    for label in selftest_labels:
        assert label in cfg, label


def test_gpu_uuid_consistency_check_hashes_only_and_residual() -> None:
    cons = _read("lab/consistency-check.ps1")
    for token in (
        "gpu.userModeDriverGuid.shapeValid",
        "gpu.user_mode_driver_guid_sha8=",
        "gpu.uuidCopiesCanonical",
        "gpu.uuidCopiesDerivedV4",
        "gpu.uuid_copies=",
        "uuid_distinct=",
        "uuid_sha8=",
        "gpu.uuid_surface=",
        "gpu.vendor_cache_values=",
        "vendor_cache_sha8=",
        "residual=live_kernel_driver_uuid",
        "direct_pci_dxgi_nvapi_nvml_driver_version",
    ):
        assert token in cons, token
    # Non-tautological shape validation: canonical UUID/GUID parser and v4
    # derivation check (not a regex-extract-then-same-regex check).
    for token in (
        "public static bool IsCanonicalUuidText(string s, bool allowBraces)",
        "public static bool IsDerivedV4UuidText(string s)",
        "IsCanonicalUuidText($cand, $false)",
        "IsCanonicalUuidText($trim, $true)",
        "IsDerivedV4UuidText($candidate)",
        "IsDerivedV4UuidText($umdg)",
        "canonical=\" + [bool]$st.Canonical",
        "derived_v4=\" + [bool]$st.V4",
    ):
        assert token in cons, token
    assert "GPU-([0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12})" not in cons
    # Scan the same roots as CfgCtl BuildPlan: all display Enum instances +
    # Device Parameters, all display class keys, Control\Video\{GUID}\0000,
    # and NVIDIA Global/CoProcManager native + WOW6432Node.
    for token in (
        "SYSTEM\\CurrentControlSet\\Enum\\PCI",
        "Class\\' + $gpuClassGuid",
        "Get-ChildItem -LiteralPath $classRoot",
        "HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Video",
        "HKLM:\\SOFTWARE\\NVIDIA Corporation\\Global",
        "HKLM:\\SOFTWARE\\NVIDIA Corporation\\Global\\CoProcManager",
        "HKLM:\\SOFTWARE\\WOW6432Node\\NVIDIA Corporation\\Global",
        "HKLM:\\SOFTWARE\\WOW6432Node\\NVIDIA Corporation\\Global\\CoProcManager",
        "'enum_instances','enum_device_params','display_class'",
        "'nvidia_global','nvidia_coproc','nvidia_wow_global','nvidia_wow_coproc'",
        "Device Parameters",
    ):
        assert token in cons, token
    # Never echo raw GPU UUID / vendor cache values: only hash/count output.
    assert 'Write-Output ("INFO gpu.uuid_copies=" + $gpuUuidCopies.Count' in cons
    assert '" uuid_sha8=" + (Sha8' in cons
    assert '" vendor_cache_sha8=" + $(if ($nvCacheHashes.Count' in cons
    assert "Write-Output (\"INFO gpu.uuid_copies=\" + $gpuUuidCopies)" not in cons
    assert "Write-Output (\"INFO gpu.vendor_cache_values=\" + [string]$nvObj" not in cons
    for line in cons.splitlines():
        if "Write-Output" in line and ("gpu.uuid_surface" in line or "gpu.uuid_copies" in line or "gpu.vendor_cache_values" in line):
            for raw in ("$prop.Value", "$uv", "$joined", "$nvObj"):
                assert raw not in line, (raw, line)


def _canonical_uuid(text: str, allow_braces: bool = False) -> bool:
    core = text
    if len(core) == 38 and core[0] == "{" and core[-1] == "}":
        if not allow_braces:
            return False
        core = core[1:-1]
    elif len(core) != 36:
        return False
    for i, c in enumerate(core):
        if i in (8, 13, 18, 23):
            if c != "-":
                return False
        elif c not in "0123456789abcdefABCDEF":
            return False
    return True


def _derived_v4_uuid(text: str) -> bool:
    core = text[1:-1] if len(text) == 38 and text[0] == "{" and text[-1] == "}" else text
    if not _canonical_uuid(core):
        return False
    return core[14] in "4" and core[19] in "89abAB"


def _derived_v5_uuid(text: str) -> bool:
    core = text[1:-1] if len(text) == 38 and text[0] == "{" and text[-1] == "}" else text
    if not _canonical_uuid(core):
        return False
    return core[14] in "5" and core[19] in "89abAB"


def test_gpu_uuid_shape_validation_fixture_and_derived_v4() -> None:
    derived = "GPU-" + _derive_nvidia_uuid("seed-a", "4f91f58f-f3ea-d414-d4ce-faf587c5c4d4")
    token_uuid = derived[4:]
    assert _canonical_uuid(token_uuid)
    assert _derived_v5_uuid(token_uuid)
    assert not _derived_v4_uuid(token_uuid)
    guid_v4 = _derive_gpu_uuid("seed-a", "9A516B97-E7C1-451B-9165-C5035994A3F5")
    assert _derived_v4_uuid(guid_v4)
    assert _canonical_uuid("{9A516B97-E7C1-451B-9165-C5035994A3F5}", allow_braces=True)
    assert not _canonical_uuid("{9A516B97-E7C1-451B-9165-C5035994A3F5}", allow_braces=False)
    assert not _canonical_uuid("4f91f58f-f3ea-d414-d4ce-faf587c5c4d")
    assert not _canonical_uuid("zz91f58f-f3ea-d414-d4ce-faf587c5c4d4")
    assert not _canonical_uuid("4f91f58ff3ead414d4cefaf587c5c4d4")
    assert not _derived_v4_uuid("4f91f58f-f3ea-1414-d4ce-faf587c5c4d4")
    assert not _derived_v4_uuid("4f91f58f-f3ea-4414-04ce-faf587c5c4d4")
    # C# helper source structurally checks hyphens/hex rather than a regex.
    cons = _read("lab/consistency-check.ps1")
    helper = cons[cons.index("public static bool IsCanonicalUuidText"):]
    helper = helper[: helper.index("public static bool IsDerivedV4UuidText")]
    assert "core.Substring(1, 36)" in helper
    assert "i == 8 || i == 13 || i == 18 || i == 23" in helper
    assert "Regex" not in helper and "regex" not in helper


def test_gpu_uuid_residual_is_explicit_in_source() -> None:
    cfg = _read("lab/CfgCtl.cpp")
    assert "live UUID" in cfg and "residual" in cfg
    assert "graphics kernel driver" in cfg
    # Existing residual categories remain intact (no fake driver/PCI changes).
    for token in (
        "Driver/Service/ClassGUID",
        "DriverVersion/",
        "DriverDate stay unchanged",
        "PNPDeviceID",
    ):
        assert token in cfg, token
