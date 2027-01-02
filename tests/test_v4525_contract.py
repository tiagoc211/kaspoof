from __future__ import annotations

from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def _read(rel: str) -> str:
    return (ROOT / rel).read_text(encoding="utf-8")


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
