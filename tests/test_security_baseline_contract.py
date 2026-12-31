from __future__ import annotations

from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def _read(rel: str) -> str:
    return (ROOT / rel).read_text(encoding="utf-8")


def _block(text: str, start_marker: str, end_marker: str) -> str:
    start = text.index(start_marker)
    end = text.index(end_marker, start)
    return text[start:end]


def test_install_security_baseline_noop_and_restore_contract() -> None:
    src = _read("lab/final/install-release.ps1")
    save = _block(src, "function Save-InstallSecurityBaseline", "# 0a) x64 BYOVD prerequisites")
    # Baseline is saved before mutations, never overwrites originals, and merges
    # missing paths/values on repeated install/update without flipping preexisted.
    assert "security_baseline_preexisting=True (kept)" in save
    assert "security_baseline_unreadable=True (not overwritten)" in save
    assert "preexisted = [bool]$pre" in save
    assert "added = $false" in save
    assert "Test-InstallPathExcluded" in save
    assert "Get-InstallRegOriginal" in save
    x64 = _block(src, "if ($arch -eq 'x64')", "# 0) stop an existing runtime filter")
    assert x64.index("Save-InstallSecurityBaseline") < x64.index("Set-ItemProperty")
    assert x64.index("Save-InstallSecurityBaseline") < x64.index("Add-MpPreference")
    assert "security_env_skipped=baseline_unavailable" in x64
    # Blocklist: only write when not already 0, always baseline-recorded, report was/action.
    assert "action=noop" in x64 and "action=set" in x64
    assert "vulnerable_driver_blocklist=0 was=" in x64
    assert "Test-InstallRegNonZero $blState.value" in x64
    # HVCI/VBS: clear enabled values and handle unknown effective state safely.
    assert "Get-HvciVbsEffectiveState" in x64
    hvci = _block(x64, "$hvciKey =", "} catch { Say ('hvci_vbs_set_failed=")
    assert "$en.existed -and (Test-InstallRegNonZero $en.value)" in hvci
    assert "$lo.existed -and (Test-InstallRegNonZero $lo.value)" in hvci
    assert "$vbs.existed -and (Test-InstallRegNonZero $vbs.value)" in hvci
    assert "hvci_vbs=disabled_pending_restart" in hvci
    assert "hvci_vbs=already_off" in hvci
    # Defender: no unconditional combined Add-MpPreference; track added count.
    assert "Add-MpPreference -ExclusionPath $Repo, $Pd" not in x64
    def_sec = _block(x64, "$curExcl = @(Get-InstallDefenderExclusions)", "} catch { Say ('defender_exclusions=False")
    assert "if (Test-InstallPathExcluded $curExcl $p) { continue }" in def_sec
    assert "Add-MpPreference -ExclusionPath $p -ErrorAction Stop" in def_sec
    assert "Set-InstallBaselineExclusionAdded $p $true" in def_sec
    assert "added=' + $added" in def_sec
    assert "DisableRealtimeMonitoring" not in src
    assert "Set-MpPreference" not in src


def test_install_and_kaspoof_never_touch_realtime_or_tamper_protection() -> None:
    for rel in ("lab/final/install-release.ps1", "lab/final/kaspoof.ps1"):
        src = _read(rel)
        for forbidden in (
            "DisableRealtimeMonitoring",
            "DisableIOAVProtection",
            "DisableBehaviorMonitoring",
            "Set-MpPreference",
            "TamperProtection",
        ):
            assert forbidden not in src


def test_kaspoof_security_noop_save_restore_contract() -> None:
    src = _read("lab/final/kaspoof.ps1")
    save = _block(src, "function Save-SecurityBaseline", "function Restore-ByovdEnvironment")
    assert "if (Test-Path -LiteralPath $SecurityBaseline)" in save
    assert "security baseline already present (kept)" in save
    assert "security baseline unreadable (not overwritten)" in save
    assert "preexisted = [bool]$pre" in save
    assert "added = $false" in save
    assert "Test-SecurityPathExcluded" in save
    assert "Get-RegOriginalState" in save

    restore = _block(src, "function Restore-ByovdEnvironment", "function Set-ByovdEnvironment")
    assert "security baseline absent; registry/exclusions left unchanged" in restore
    assert "Remove-ItemProperty -LiteralPath $path -Name $name -ErrorAction Stop" in restore
    assert "if (-not [bool]$v.key_existed)" in restore
    assert "Remove-MpPreference -ExclusionPath ([string]$e.path) -ErrorAction Stop" in restore
    assert "if ([bool]$e.preexisted) { $excKept++; continue }" in restore
    assert "if (-not $wasAdded) { $excKept++; continue }" in restore
    assert "if ($valFailed -eq 0 -and $excFailed -eq 0)" in restore
    assert restore.index("if ($valFailed -eq 0 -and $excFailed -eq 0)") < restore.index(
        "Remove-Item -LiteralPath $SecurityBaseline -Force"
    )
    assert "values_restored=" in restore and "exclusions_removed=" in restore
    assert "baseline_removed=" in restore

    setenv = _block(src, "function Set-ByovdEnvironment", "function Invoke-DiskLoader")
    assert setenv.index("Save-SecurityBaseline $Log") < setenv.index("Set-ItemProperty")
    assert setenv.index("Save-SecurityBaseline $Log") < setenv.index("Add-MpPreference")
    assert "security baseline unavailable; security changes skipped" in setenv
    # Blocklist conditional no-op with was/action.
    assert "VulnerableDriverBlocklistEnable=0 was=" in setenv
    assert "action=noop" in setenv and "action=set" in setenv
    assert "Test-SecurityRegNonZero $blState.value" in setenv
    # HVCI/VBS clear enabled values and handle unknown effective state safely.
    assert "Get-HvciVbsEffectiveState" in setenv
    hvci = _block(setenv, "$hvciKey =", "} catch { $Log.Add('[env] HVCI/VBS set failed:")
    assert "$en.existed -and (Test-SecurityRegNonZero $en.value)" in hvci
    assert "$lo.existed -and (Test-SecurityRegNonZero $lo.value)" in hvci
    assert "$vbs.existed -and (Test-SecurityRegNonZero $vbs.value)" in hvci
    assert "hvci_vbs=disabled_pending_restart" in hvci
    assert "hvci_vbs=already_off" in hvci
    # Defender: only add missing paths, baseline tracks added, report count.
    assert "Add-MpPreference -ExclusionPath $Repo, 'C:\\ProgramData\\OemCfg'" not in setenv
    def_sec = _block(setenv, "$curExcl = @(Get-SecurityDefenderExclusions)", "} catch { $Log.Add('[env] Defender exclusions=False:")
    assert "if (Test-SecurityPathExcluded $curExcl $p) { continue }" in def_sec
    assert "Add-MpPreference -ExclusionPath $p -ErrorAction Stop" in def_sec
    assert "Set-SecurityBaselineExclusionAdded $p $true" in def_sec
    assert "added=' + $added" in def_sec


def test_restore_and_uninstall_keep_baseline_until_fully_restored() -> None:
    src = _read("lab/final/kaspoof.ps1")
    restore = _block(src, "function Restore-ByovdEnvironment", "function Set-ByovdEnvironment")
    assert "if ($valFailed -eq 0 -and $excFailed -eq 0)" in restore
    uninstall = _block(src, "function Invoke-Uninstall", "function Remove-LegacyDiskFilter")
    assert "Restore-ByovdEnvironment $log" not in uninstall  # called via Invoke-RestoreOriginals
    assert "Invoke-RestoreOriginals -NoRebootFlag" in uninstall
    assert "if (Test-Path -LiteralPath $SecurityBaseline)" in uninstall
    assert "cleanup_scheduled=False (restore incomplete; baseline kept for retry)" in uninstall


def test_status_and_preflight_report_security_baseline_presence() -> None:
    src = _read("lab/final/kaspoof.ps1")
    preflight = _block(src, "function Invoke-Preflight", "function Invoke-Repair")
    assert "security_baseline_present=" in preflight
    status_json = _block(src, "function Get-StatusJson", "function Invoke-Verify")
    assert "baseline_present = (Test-Path -LiteralPath $SecurityBaseline)" in status_json
    assert "blocklist_enable =" in status_json
    assert "hvci_registry_enable =" in status_json
