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
    # Catalog selection is used before the defensive legacy hash fallback.
    derive_pos = cfg.index("GpuPciId DeriveGpuPciIdentity(")
    select_call = cfg.index("SelectGpuCatalogEntry(seed, orig, origMfg, origDesc)", derive_pos)
    fallback = cfg.index("Defensive fallback only when the catalog cannot yield", derive_pos)
    assert select_call < fallback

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
    assert "DriverVersion" in cfg and "DriverDate" in cfg  # documented comment only
    for vendor_api in ("NVAPI", "NVML", "nvapi", "nvml"):
        assert vendor_api not in cfg
    # Monitor EDID scrub replaces every 0xFC/0xFF descriptor.
    edid = _read("lab/edid-override.ps1")
    assert "if ($s.Tag -eq 0xFC) {" in edid
    assert "if ($s.Tag -eq 0xFF) {" in edid
    assert "$s.Tag -eq 0xFC -and -not $nameDone" not in edid
    assert "$s.Tag -eq 0xFF -and -not $serDone" not in edid
    assert "v4.5.27 audit" in edid
    assert "active PnP key path/kernel PNPDeviceID" in edid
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
        "$gpuSpoofActive = Test-Path -LiteralPath 'C:\\ProgramData\\OemCfg\\cfg-journal.dat'",
        "if ($gpuSpoofActive) {",
        "INFO gpu.uuidCopiesDerivedV4=INFO original_state=1",
        "note=original_hardware_gpu_uuid_not_required_v4",
        "derived_v4_enforced=",
        "'active' } else { 'original' }",
    ):
        assert token in cons, token
    # Active state still fails on non-v4 derived GPU UUIDs; original state does not.
    gpu_block = cons[cons.index("$gpuSpoofActive = Test-Path"):cons.index("$derivedDiff =")]
    assert "Check 'gpu.uuidCopiesDerivedV4' $gpuUuidV4 $true" in gpu_block
    assert gpu_block.index("if ($gpuSpoofActive)") < gpu_block.index(
        "Check 'gpu.uuidCopiesDerivedV4' $gpuUuidV4 $true"
    )


def test_v4527_version_docs_release_notes_and_residuals() -> None:
    build = _read("lab/final/build-release.ps1")
    verify = _read("lab/final/verify-reproducible-build.ps1")
    roadmap = _read("docs/v2-roadmap.md")
    release = _read("docs/release-steps.md")
    readme = _read("lab/driver/byovd/README.md")
    assert "[string]$Version = '4.5.27'" in build
    assert "[string]$Version = '4.5.27'" in verify
    assert "V4.5.27:" in build
    assert "4.5.1–4.5.27" in roadmap
    assert "4.5.27 — GPU catalog realism/consistency" in roadmap
    assert "V4.5.27 host-side tests" in release
    assert "V4.5.27 Windows x64/arm64 build + LAPTOP validation:" in release
    assert "spaceport identifier-table" in release
    assert "113/0" in release and "109/0" in release
    assert "V4.5.27" in readme and "curated catalog of real GPU PCI IDs" in readme
    for text in (readme, roadmap, release):
        lowered = text.lower()
        assert "residual" in lowered
        for token in ("nvapi", "nvml"):
            assert token in lowered
    lowered_readme = re.sub(r"\s+", " ", readme.lower())
    for token in (
        "dxgi",
        "driver version/date",
        "active pnp key path",
        "kernel `pnpdeviceid`",
        "hypervisor",
        "extension blocks",
    ):
        assert token in lowered_readme, token
    # Manual two-phase and no automatic Phase 2 mode remain unchanged.
    assert "V4.5.27" in build and "After restart run manual Load disk driver (Phase 2)" in build
    assert "V4.5.23: removed automatic Phase 2 auto-load task" in build
    # LAPTOP validation fixes folded into 4.5.27: spaceport identifier table
    # header parsing (fixes SATA/RAID Get-PhysicalDisk.UniqueId independent of
    # the stale fixed raw offset) and legacy fallback retained.
    drv = _read("lab/driver/OemCfgFilter.c")
    assert "#define OEMCFG_SP_COUNT_OFF 0xA58u" in drv
    assert "#define OEMCFG_SP_SIZE_OFF  0xA5Cu" in drv
    assert "#define OEMCFG_SP_LIST_OFF  0xA60u" in drv
    assert "OemCfgFilterSpaceportPatchIdentifiers" in drv
    assert "OemCfgFilterSpaceportPatchRawField" in drv
    assert "legacy `+0xCAA` raw fallback" in readme or "legacy fixed `+0xCAA` raw" in readme
    assert "spaceport identifier-table" in readme.lower() or "identifier table" in readme.lower()
