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
        "AddGpuUuidValuesInKey(plan, instKey, seedUtf8);",
        'AddGpuUuidValuesInKey(plan, instKey + L"\\\\Device Parameters", seedUtf8);',
        "AddGpuUuidValuesInKey(plan, clsKey, seedUtf8);",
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
    assert "AddGpuUuidValuesInKey(plan, clsKey, seedUtf8);" in gpu_block
    assert "AddGpuUuidValuesInKey(plan, vidKey" in gpu_block
    assert "SOFTWARE\\\\NVIDIA Corporation\\\\Global" in gpu_block
    assert "ScrubGpuUuidRegistry(seedUtf8, journalRecs)" in cfg
    assert "gpu_uuid_updated=" in cfg
    assert "ScrubGpuRegistry(seedUtf8, journalRecs, gpuVbiosUpdated)" in cfg
    assert "AddGpuUuidValuesInKey(plan, L" not in cfg
    # Generic non-GPU caches are not touched by this layer.
    assert "DevQuery" not in cfg

    # Golden vectors shared with the CfgCtl selftest.
    gpu_uuid = "GPU-" + _derive_gpu_uuid("seed-a", "4f91f58f-f3ea-d414-d4ce-faf587c5c4d4")
    assert gpu_uuid == "GPU-d0776788-2d8c-48b8-98f0-b05f08a82728"
    guid = "{" + _derive_gpu_uuid("seed-a", "9A516B97-E7C1-451B-9165-C5035994A3F5", True) + "}"
    assert guid == "{0F7CC4B5-4820-44AA-B7D9-90C4A9289A92}"
    assert gpu_uuid in cfg
    assert guid in cfg
    assert '"GPU-d0776788-2d8c-48b8-98f0-b05f08a82728"' in cfg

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
        "gpu uuid value name and protected binding policy",
        "gpu uuid scrub key scope",
        "gpu uuid plan/scrub parity sz",
        "gpu uuid plan/scrub parity multisz",
        "gpu uuid plan/scrub parity binary utf16",
        "gpu uuid journal restore parity",
    )
    for label in selftest_labels:
        assert label in cfg, label


def test_gpu_uuid_consistency_check_hashes_only_and_residual() -> None:
    cons = _read("lab/consistency-check.ps1")
    for token in (
        "gpu.userModeDriverGuid.shapeValid",
        "gpu.user_mode_driver_guid_sha8=",
        "gpu.uuidCopiesCanonical",
        "gpu.uuid_copies=",
        "uuid_distinct=",
        "uuid_sha8=",
        "gpu.vendor_cache_values=",
        "vendor_cache_sha8=",
        "residual=live_kernel_driver_uuid",
        "direct_pci_dxgi_nvapi_nvml_driver_version",
    ):
        assert token in cons, token
    # Never echo raw GPU UUID / vendor cache values: only hash/count output.
    assert 'Write-Output ("INFO gpu.uuid_copies=" + $gpuUuidCopies.Count' in cons
    assert '" uuid_sha8=" + (Sha8' in cons
    assert '" vendor_cache_sha8=" + $(if ($nvCacheHashes.Count' in cons
    assert "Write-Output (\"INFO gpu.uuid_copies=\" + $gpuUuidCopies)" not in cons
    assert "Write-Output (\"INFO gpu.vendor_cache_values=\" + [string]$nvObj" not in cons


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
