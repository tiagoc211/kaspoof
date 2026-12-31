from __future__ import annotations

from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def _read(rel: str) -> str:
    return (ROOT / rel).read_text(encoding="utf-8")


def test_v4525_version_defaults_and_docs() -> None:
    build = _read("lab/final/build-release.ps1")
    verify = _read("lab/final/verify-reproducible-build.ps1")
    assert "[string]$Version = '4.5.25'" in build
    assert "[string]$Version = '4.5.25'" in verify
    assert "V4.5.25:" in build
    roadmap = _read("docs/v2-roadmap.md")
    release = _read("docs/release-steps.md")
    readme = _read("lab/driver/byovd/README.md")
    assert "4.5.1–4.5.25" in roadmap
    assert "4.5.25 — per-disk realistic storage firmware revision" in roadmap
    assert "V4.5.25 host-side tests" in release
    assert "V4.5.25 Windows x64/arm64 build + LAPTOP validation" in release
    assert "V4.5.25" in readme and "per-disk" in readme
    assert "revision-v2" in readme and "revision-v2" in roadmap


def test_v4525_per_disk_revision_source_contract() -> None:
    src = _read("lab/driver/OemCfgFilter.c")
    assert '#define OEMCFG_REVISION_LEN 8' in src
    assert '#define OEMCFG_SCSI_REVISION_LEN 4' in src
    assert 'OemCfgFilterFillDerived("revision-v2"' in src
    assert "OEMCFG_REVISION_CONTEXT" in src
    assert "OemCfgFilterRevisionContextInit(&revCtx" in src
    tests = _read("tests/test_driver_vectors.c")
    assert "test_revision_two_disks_and_edges" in tests
    assert "VAAG05FH" in tests
    cfg = _read("lab/CfgCtl.cpp")
    assert "DerivedDiskRevision(const std::string& seed" in cfg
    assert "revision-v2" in cfg
