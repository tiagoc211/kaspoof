from __future__ import annotations

from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def _read(rel: str) -> str:
    return (ROOT / rel).read_text(encoding="utf-8")


def test_installer_cleans_legacy_autoload_task() -> None:
    inst = _read("lab/final/install-release.ps1")
    assert "legacy_phase2_autoload_removed=" in inst
    assert "OemCfgPhase2Load" in inst
