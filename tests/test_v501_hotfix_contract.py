from __future__ import annotations

from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def _read(rel: str) -> str:
    return (ROOT / rel).read_text(encoding="utf-8")


def test_v501_defaults_and_release_notes() -> None:
    build = _read("lab/final/build-release.ps1")
    verify = _read("lab/final/verify-reproducible-build.ps1")
    assert "[string]$Version = '5.0.1'" in build
    assert "[string]$Version = '5.0.1'" in verify
    notes = build[build.index("V5.0.1:") : build.index("V5.0.0:")]
    low = notes.lower()
    for token in ("restore", "hardwareconfig\\current", "deep-clean", "restartname", "adapter"):
        assert token in low, token


def test_v501_netcfg_apply_defines_restartname() -> None:
    net = _read("lab/netcfg.ps1")
    apply_block = net[net.index("if ($Action -eq 'apply')") : net.index("if ($Action -eq 'reapply')")]
    assert "$restartName = [string]$a.Name" in apply_block
    assert "Restart-Adapter $restartName" in apply_block
    assert "Get-NetAdapter -Name $restartName" in apply_block
    revert_block = net[net.index("if ($Action -eq 'revert')") :]
    assert revert_block.count("$restartName = [string]$a.Name") >= 1
    # The undefined-variable regression came from the restore/GUID hardening:
    # every apply-loop reference must be preceded by that assignment.
    assert apply_block.index("$restartName = [string]$a.Name") < apply_block.index("Restart-Adapter $restartName")


def test_v501_docs_record_hotfix() -> None:
    for rel in ("docs/release-steps.md", "docs/v2-roadmap.md"):
        text = _read(rel)
        assert "V5.0.1" in text, rel
        low = text.lower()
        assert "restartname" in low, rel
        assert "5.0.1" in low, rel
