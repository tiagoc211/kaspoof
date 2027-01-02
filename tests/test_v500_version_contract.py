from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def _read(rel: str) -> str:
    return (ROOT / rel).read_text(encoding="utf-8")


def test_v500_version_defaults() -> None:
    build = _read("lab/final/build-release.ps1")
    verify = _read("lab/final/verify-reproducible-build.ps1")
    assert "[string]$Version = '5.0.1'" in build
    assert "[string]$Version = '5.0.1'" in verify
    assert "[string]$Version = '4.5.27'" not in build
    assert "[string]$Version = '4.5.27'" not in verify


def test_v500_restore_survives_deepclean_hardwareconfig_and_native_stderr() -> None:
    cpp = _read("lab/CfgCtl.cpp")
    ps = _read("lab/final/kaspoof.ps1")
    # Restore recreates Windows' self-healing HardwareConfig\Current key if the
    # trace purge removed it after apply (the restore failure reported in V5).
    assert "IsRestoreSelfHealingKey" in cpp
    assert 'L"SYSTEM\\\\HardwareConfig\\\\Current"' in cpp
    assert "bool createMissing = false" in cpp
    assert "RegSetValueData(rec.a, rec.b, static_cast<DWORD>(typeValue), rec.data," in cpp
    assert "recreate);" in cpp
    # Deep-clean must not delete Current while a spoof journal still needs it.
    guard = ps[ps.index("function Clear-DeepTraces") :]
    assert "if (Test-Path -LiteralPath $HwidJournal) {" in guard
    assert "hardwareconfig_profile_cleared=skipped_active_journal" in guard
    # Restore wraps native tools so benign stderr cannot abort under EAP=Stop,
    # and reports a non-zero cfgctl restore exit instead of silently continuing.
    assert "function Invoke-NativeCapture" in ps
    assert "$ErrorActionPreference = 'Continue'" in ps
    assert "Invoke-NativeCapture { & $Hwidctl restore }" in ps
    assert "cfgctl restore incomplete (journal kept" in ps
    # Both existing-spoof restore (new identity) and full restore use it.
    assert ps.count("Invoke-NativeCapture { & $Hwidctl restore }") == 2
