from __future__ import annotations

from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def _read(rel: str) -> str:
    return (ROOT / rel).read_text(encoding="utf-8")


def test_autoload_removed_and_manual_two_phase_preserved() -> None:
    kas = _read("lab/final/kaspoof.ps1")
    # No automatic Phase 2 task, mode, scheduler XML, log writer or status fields.
    for removed in (
        "auto-load-driver",
        "phase2-task",
        "Ensure-Phase2LoadTask",
        "Remove-Phase2LoadTask",
        "Invoke-AutoLoadPhase2",
        "Write-Phase2AutoloadLog",
        "Format-Phase2AutoloadLog",
        "Get-Phase2TaskInfo",
        "Get-Phase2ActiveSeed",
        "phase2_autoload",
        "autoload_task=",
        "action_auto",
        "BootTrigger><Enabled>true</Enabled><Delay>PT15S",
        "LogonTrigger><Enabled>true</Enabled><Delay>PT10S",
    ):
        assert removed not in kas, removed
    # Manual Phase 2 remains: load-driver idempotent + storage cache refresh.
    assert "function Invoke-LoadDiskDriver" in kas
    assert "Invoke-DiskLoader @('load', $seedText)" in kas
    assert "driver_loaded=True driver_already_loaded=True seed_match=" in kas
    assert "Invoke-RefreshStorageCache" in kas
    assert "STATE: PHASE 2 PENDING" in kas
    assert "STATE: SPOOF ACTIVE" in kas
    assert "plan_7=after restart: run manual OemCfgLoader load (BYOVD runtime disk filter, Phase 2)" in kas
    # Legacy 4.5.22 auto-load task cleanup exists on upgrade/apply/restore.
    assert "function Remove-LegacyPhase2Task" in kas
    assert "'OemCfgPhase2Load'" in kas
    assert kas.count("Remove-LegacyPhase2Task") >= 3


def test_installer_consistency_and_build_remove_autoload() -> None:
    inst = _read("lab/final/install-release.ps1")
    assert "-Mode phase2-task" not in inst
    assert "legacy_phase2_autoload_removed=" in inst
    assert "OemCfgPhase2Load" in inst
    assert "after restart: run manual Load disk driver (Phase 2):" in inst
    cons = _read("lab/consistency-check.ps1")
    assert "phase2.autoload_task_present" not in cons
    assert "OemCfgPhase2Load" not in cons
    build = _read("lab/final/build-release.ps1")
    verify = _read("lab/final/verify-reproducible-build.ps1")
    assert "[string]$Version = '4.5.26'" in build
    assert "[string]$Version = '4.5.26'" in verify
    assert "V4.5.23:" in build
    assert "TWO-PHASE (x64 BYOVD; phase 2 manual once per boot):" in build
    assert "After restart run manual Load disk driver (Phase 2)" in build
    assert "after restart OemCfgPhase2Load auto-loads" not in build.lower()


def test_docs_restore_manual_two_phase() -> None:
    roadmap = _read("docs/v2-roadmap.md")
    release = _read("docs/release-steps.md")
    readme = _read("lab/driver/byovd/README.md")
    assert "4.5.1–4.5.26" in roadmap
    assert "4.5.23 — restore manual two-phase" in roadmap
    assert "4.5.23 host-side tests" in release
    assert "V4.5.23" in readme and "manual two-phase" in readme
    assert "removed" in readme.lower()
    assert "4.5.23 — restore manual two-phase" in roadmap
    assert "V4.5.23 host-side tests" in release
