from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def _read(rel: str) -> str:
    return (ROOT / rel).read_text(encoding="utf-8")


def test_gpu_catalog_vectors_and_policy() -> None:
    cfg = _read("lab/CfgCtl.cpp")
    block = cfg[cfg.index("const GpuCatalogEntry kGpuCatalog[] = {"):]
    block = block[: block.index("};") + 2]
    entries = re.findall(
        r'\{"([^"]+)",\s*"([^"]+)",\s*"([^"]+)",\s*"([0-9A-F]+)",\s*"([0-9A-F]+)",\s*"([0-9A-F]+)",\s*"([0-9A-F]+)"\}',
        block,
    )
    assert len(entries) >= 12
    vendors: dict[str, set[str]] = {}
    identities: set[tuple[str, str, str, str]] = set()
    vendor_ven = {"NVIDIA": "10DE", "AMD": "1002", "Intel": "8086"}
    for vendor, kind, model, ven, dev, subsys, rev in entries:
        assert vendor in vendor_ven
        assert kind in ("discrete", "integrated")
        assert model.strip() == model and model
        assert len(ven) == 4 and ven != "0000" and ven != "FFFF"
        assert len(dev) == 4 and dev != "0000" and dev != "FFFF"
        assert len(subsys) == 8 and subsys[:4] != "0000" and subsys[4:] != "0000"
        assert len(rev) == 2
        assert ven == vendor_ven[vendor]
        identity = (ven, dev, subsys, rev)
        assert identity not in identities
        identities.add(identity)
        vendors.setdefault(vendor, set()).add(kind)
    assert {"NVIDIA", "AMD", "Intel"} <= set(vendors)
    assert "discrete" in vendors["NVIDIA"]
    assert {"discrete", "integrated"} <= vendors["AMD"]
    assert {"discrete", "integrated"} <= vendors["Intel"]

    # Deterministic catalog policy helpers and safe unknown/placeholder handling.
    for token in (
        "struct GpuCatalogEntry",
        "KnownGpuVendorForVen",
        "KnownGpuVendorForText",
        "ClassifyGpuType",
        "AsciiEqualsFold",
        "GpuOrigDisplayName",
        "IsGpuPlaceholderText",
        "GpuPciIdFromCatalog",
        "GpuPciIdentityInCatalog",
        "GpuPciIdentityDiffersEffective",
        "const GpuCatalogEntry* SelectGpuCatalogEntry",
        "hwidlab/gpu-pci/v2/select:",
        "GpuDisplaySelection SelectGpuDisplay",
        "bool BuildDerivedPciMulti",
        "EncodeStringLikeBytes",
        "AddGpuClassPlan",
        "gpuByVenDev",
        "AddGpuClassPlan(plan, clsKey, seedUtf8, gpuByVenDev, canonicalGpu)",
    ):
        assert token in cfg, token
    # Known vendor VENs are authoritative/preserved; malformed input no-ops.
    assert 'if (ven == "10DE") return "NVIDIA";' in cfg
    assert 'if (ven == "1002") return "AMD";' in cfg
    assert 'if (ven == "8086") return "Intel";' in cfg
    assert "if (!orig.valid) return GpuPciId();" in cfg
    assert "if (!orig.valid) return nullptr;" in cfg
    assert "if (orig.valid) {\n                    sel = SelectGpuDisplay" in cfg

    selftest_labels = (
        "gpu catalog entries",
        "gpu catalog format valid",
        "gpu catalog vendor/type coverage",
        "gpu catalog selection known",
        "gpu catalog identity member",
        "gpu catalog preserves known vendor ven",
        "gpu catalog identity differs from original",
        "gpu catalog derived format valid",
        "gpu catalog deterministic same seed",
        "gpu catalog seed separated",
        "gpu catalog display matches identity and differs original",
        "gpu catalog placeholder unknown safe",
        "gpu catalog placeholder format valid",
        "gpu catalog unknown empty desc fallback",
        "gpu catalog malformed empty no-op",
        "gpu pci class id matches enum identity",
        "gpu pci multi consistent class-only kept",
        "gpu pci journal restore parity",
        "gpu string-like binary utf16 preserved",
        "gpu vbios plan/scrub parity biosstring",
        "gpu vbios plan/scrub parity multisz",
        "gpu vbios plan/scrub parity date",
        "gpu vbios no-digit unchanged preserved",
    )
    for label in selftest_labels:
        assert label in cfg, label


def test_gpu_vbios_plan_scrub_and_monitor_audit_contract() -> None:
    cfg = _read("lab/CfgCtl.cpp")
    assert cfg.count("bool BuildDerivedVbiosData(") == 1
    assert "bool AddRegGpuVbiosPlan" in cfg
    assert "int ScrubGpuRegistry" in cfg
    assert "int ScrubGpuVbiosRegistry" in cfg
    assert "ScrubGpuRegistry(seedUtf8, journalRecs, gpuVbiosUpdated)" in cfg
    assert "gpu_registry_updated=" in cfg and "gpu_vbios_updated=" in cfg
    assert "BuildDerivedPciMulti(origVal, sel, want)" in cfg
    assert "EncodeStringLikeBytes(origVal" in cfg
    # Direct hardware/vendor paths and active PnP key path remain untouched
    # (no registry values/functions for driver version/date or vendor APIs).
    assert 'L"DriverVersion"' not in cfg and 'L"DriverDate"' not in cfg
    for vendor_api in ("NVAPI", "NVML", "nvapi", "nvml"):
        assert vendor_api not in cfg
    # Monitor EDID scrub replaces every 0xFC/0xFF descriptor.
    edid = _read("lab/edid-override.ps1")
    assert "if ($s.Tag -eq 0xFC) {" in edid
    assert "if ($s.Tag -eq 0xFF) {" in edid
    assert "$s.Tag -eq 0xFC -and -not $nameDone" not in edid
    assert "$s.Tag -eq 0xFF -and -not $serDone" not in edid
    # Consistency checker reports GPU/monitor values as hashes/counts only.
    cons = _read("lab/consistency-check.ps1")
    assert "function Sha8Bytes" in cons
    assert "INFO gpu.pci=" not in cons
    for token in (
        "gpu.pnp_pci_sha8=",
        "reg_pci_sha8=",
        "name_sha8=",
        "gpu.classMatchingIdMatchesHwid",
        "monitor[",
        "edid_sha8:",
        "hwid_sha8:",
        "monitor.count=",
        "kernel-enumerated-keypath",
        "direct_pci_dxgi_nvapi_nvml_driver_version",
        # v4.5.29: derived_v4 only enforced while the spoof journal is active;
        # ORIGINAL state reports INFO (hardware GPU UUIDs may be v1/other).
        "$gpuSpoofActive = Test-Path -LiteralPath 'C:\\ProgramData\\Microsoft\\Windows\\CacheData\\state1.dat'",
        "INFO gpu.uuidCopiesDerivedV4=",
        "non_v4_or_unwritable_gpu_uuid_cache_not_enforced",
        "derived_v4_enforced=",
        "'active' } else { 'original' }",
    ):
        assert token in cons, token
    # Active state still fails on non-v4 derived GPU UUIDs; original state does not.
    gpu_block = cons[cons.index("$gpuSpoofActive = Test-Path"):cons.index("$derivedDiff =")]
    assert "Check 'gpu.uuidCopiesDerivedV4'" not in gpu_block
    assert "non_v4_or_unwritable_gpu_uuid_cache_not_enforced" in gpu_block


