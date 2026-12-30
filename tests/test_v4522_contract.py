from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def _read(rel: str) -> str:
    return (ROOT / rel).read_text(encoding="utf-8")


def _block(text: str, start_marker: str, end_marker: str) -> str:
    start = text.index(start_marker)
    end = text.index(end_marker, start)
    return text[start:end]


def test_phase2_task_registration_and_removal_contract() -> None:
    src = _read("lab/final/kaspoof.ps1")
    assert "$Phase2TaskName = 'OemCfgPhase2Load'" in src
    assert "$Phase2Log = 'C:\\ProgramData\\OemCfg\\phase2-autoload.log'" in src
    assert "function Ensure-Phase2LoadTask" in src
    assert "function Remove-Phase2LoadTask" in src
    ensure = _block(src, "function Ensure-Phase2LoadTask", "function Remove-Phase2LoadTask")
    # Only active staged identity + x64 loader; ARM64/no-loader clears task.
    assert "Test-Arm64Host" in ensure
    assert "Test-Path -LiteralPath $DiskLoader" in ensure
    assert "Get-Phase2ActiveSeed" in ensure
    assert "if (-not $active.ok)" in ensure
    assert "Remove-Phase2LoadTask; return $false" in ensure
    # Boot (SYSTEM, delayed) + logon fallback, bounded execution, no hang.
    assert "<BootTrigger><Enabled>true</Enabled><Delay>PT15S</Delay></BootTrigger>" in ensure
    assert "<LogonTrigger><Enabled>true</Enabled><Delay>PT10S</Delay></LogonTrigger>" in ensure
    assert "<UserId>S-1-5-18</UserId>" in ensure
    assert "<RunLevel>HighestAvailable</RunLevel>" in ensure
    assert "<MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>" in ensure
    assert "<StartWhenAvailable>true</StartWhenAvailable>" in ensure
    assert "<ExecutionTimeLimit>PT5M</ExecutionTimeLimit>" in ensure
    assert "-Mode auto-load-driver" in ensure
    assert "Join-Path $Repo 'lab\\final\\kaspoof.ps1'" in ensure
    assert "schtasks.exe /Create /TN $name /XML $tmp /F" in ensure
    remove = _block(src, "function Remove-Phase2LoadTask", "function Invoke-LoadDiskDriver")
    assert "Unregister-ScheduledTask -TaskName $name -Confirm:$false" in remove
    assert "schtasks.exe /Delete /TN $name /F" in remove
    assert "return (-not [bool](Get-ScheduledTask -TaskName $name" in remove


def test_phase2_apply_rollback_restore_and_repair_wiring() -> None:
    src = _read("lab/final/kaspoof.ps1")
    apply = _block(src, "function Invoke-NewIdentity", "function Invoke-Uninstall")
    # Old task cleared before staging; new task registered only after success.
    assert "Remove-Phase2LoadTask" in apply
    assert "[phase2-autoload] old task cleared=" in apply
    assert "Ensure-Phase2LoadTask" in apply
    assert "[phase2-autoload] task registered=" in apply
    apply_pos = apply.index("Ensure-Phase2LoadTask")
    cfg_pos = apply.index("& $Hwidctl @applyArgs")
    layer_pos = apply.index("edid apply failed")
    assert cfg_pos < apply_pos
    restore = _block(src, "function Invoke-RestoreOriginals", "function Clear-Artifacts")
    assert "Remove-Phase2LoadTask" in restore
    assert "[phase2-autoload] task removed=" in restore
    # Failure/rollback paths go through Invoke-RestoreOriginals.
    assert apply.count("Invoke-RestoreOriginals") >= 3
    uninstall = _block(src, "function Invoke-Uninstall", "function Remove-LegacyDiskFilter")
    assert "Invoke-RestoreOriginals" in uninstall
    repair = _block(src, "function Invoke-Repair", "function Protect-SeedText")
    assert "Ensure-Phase2LoadTask" in repair
    assert "[phase2-autoload] task registered=" in repair
    assert "'C:\\ProgramData\\OemCfg\\phase2-autoload.log'" in src
    assert layer_pos > 0


def test_phase2_autoload_mode_and_seed_validation_contract() -> None:
    src = _read("lab/final/kaspoof.ps1")
    assert "'auto-load-driver'" in src
    assert "'phase2-task'" in src
    assert "function Invoke-AutoLoadPhase2" in src
    assert "function Invoke-Phase2TaskSync" in src
    assert "function Get-Phase2ActiveSeed" in src
    active = _block(src, "function Get-Phase2ActiveSeed", "function Get-Phase2TaskInfo")
    # Requires cfgctl journal seed and matching SMBIOS ESP patch seed.
    assert "Get-HwidctlSeed" in active
    assert "Test-Path -LiteralPath $HwidJournal" not in active
    assert "Get-SmbiosConfig" in active
    assert "[string]$smb.mode -ne 'patch'" in active
    assert "smbios_not_patch" in active
    assert "$ctlSeed -ne $smbSeed" in active
    assert "seed_mismatch" in active
    assert "Test-ValidSeed $ctlSeed" in active
    assert "Test-ValidSeed $smbSeed" in active
    for reason in ("no_active_seed", "invalid_seed", "smbios_unavailable", "smbios_not_patch", "smbios_no_seed", "seed_mismatch"):
        assert "'" + reason + "'" in active
    auto = _block(src, "function Invoke-AutoLoadPhase2", "function Invoke-Phase2TaskSync")
    # Safe no-op cases and bounded retries; always exits cleanly via CLI.
    for reason in ("not_admin", "arm64", "loader_missing", "smbios_unavailable"):
        assert "'" + reason + "'" in auto
    assert "Phase2MaxAttempts" in src
    assert "$Phase2MaxAttempts = 3" in src
    assert "$Phase2RetrySeconds = 10" in src
    assert "while ($attempt -lt $max)" in auto
    assert "Start-Sleep -Seconds $delay" in auto
    assert "Invoke-LoadDiskDriver -seedText ([string]$active.seed)" in auto
    assert "physicaldisk_uniqueid=(mismatch|unknown)" in auto
    assert "storage_provider_not_ready" in auto
    # Reuse manual load-driver path + cache refresh; sanitized log only.
    assert "Invoke-RefreshStorageCache" in src
    fmt = _block(src, "function Format-Phase2AutoloadLog", "function Test-Arm64Host")
    assert "storage_cache_error=" in fmt
    for token in (
        "action=autoload",
        "result=",
        "attempt=",
        "max_attempts=",
        "seed_present=",
        "seed_valid=",
        "seed_match=",
        "loader_present=",
        "driver_loaded=",
        "already_loaded=",
        "rc=",
        "storage_cache_refreshed=",
        "smphost_restarted=",
        "uniqueid_synced=",
        "uniqueid_mismatch=",
    ):
        assert token in fmt
    # No raw seed or loader output is interpolated into the log line.
    assert "$active.seed" not in fmt
    assert "$r.out" not in fmt
    assert "$seedText" not in fmt
    write_log = _block(src, "function Write-Phase2AutoloadLog", "function Format-Phase2AutoloadLog")
    assert "Add-Content -LiteralPath $Phase2Log" in write_log
    # CLI auto mode always exits 0 (even on internal failure fallback).
    cli = src[src.index("if ($Mode -eq 'auto-load-driver')"):]
    cli = cli[:cli.index("if ($Mode -eq 'phase2-task')")]
    assert "exit 0" in cli
    assert "Invoke-AutoLoadPhase2" in cli
    assert "result=failed" in cli and "reason=exception" in cli


def test_manual_load_driver_idempotent_contract() -> None:
    src = _read("lab/final/kaspoof.ps1")
    load = _block(src, "function Invoke-LoadDiskDriver", "function Invoke-UnloadDiskDriver")
    assert "Get-DiskDriverInfo" in load
    assert "if ($di.loaded)" in load
    assert "disk driver already loaded with a different seed (restart required to reload)" in load
    assert "driver_loaded=True driver_already_loaded=True seed_match=" in load
    assert "Invoke-RefreshStorageCache" in load
    assert "Invoke-DiskLoader @('load', $seedText)" in load
    # Race with early autoload completion is resolved by re-checking loaded.
    assert "$di2 = Get-DiskDriverInfo" in load
    assert "if ($di2.loaded -and (-not $di2.seed -or ([string]$di2.seed -eq $seedText)))" in load


def test_status_preflight_json_and_consistency_task_fields() -> None:
    src = _read("lab/final/kaspoof.ps1")
    assert "function Get-Phase2TaskInfo" in src
    assert "Get-ScheduledTask -TaskName $Phase2TaskName" in src
    assert "MSFT_TaskBootTrigger" in src
    assert "MSFT_TaskLogonTrigger" in src
    status = _block(src, "function Get-StatusReport", "function Invoke-Logged")
    assert "$L.Add('phase2   : autoload_task=' + $p2.present" in status
    assert "boot_trigger=" in status and "logon_trigger=" in status
    assert "last_result=" in status and "log=" in status
    # STATE semantics unchanged: pending before loader, active after success.
    assert "STATE: PHASE 2 PENDING" in status
    assert "STATE: SPOOF ACTIVE" in status
    assert "$unified = $seedConsistent -and ($coreMissing.Count -eq 0)" in status
    assert "if ($diskExpected -and -not $diskInfo.loaded) { $missing += 'disk_phase2' }" in status
    pre = _block(src, "function Invoke-Preflight", "function Invoke-Repair")
    assert "'phase2_autoload_task='" in pre
    assert "phase2_autoload_enabled=" in pre
    assert "phase2_autoload_boot_trigger=" in pre
    assert "phase2_autoload_logon_trigger=" in pre
    assert "phase2_autoload_last_result=" in pre
    js = _block(src, "function Get-StatusJson", "function Invoke-Verify")
    assert "phase2_autoload = @{" in js
    for field in ("task_present", "task_enabled", "task_state", "boot_trigger", "logon_trigger", "action_auto", "last_result", "log_present"):
        assert field + " =" in js
    # Sanitized: no seed value in the phase2_autoload JSON object.
    p2_json = js[js.index("phase2_autoload = @{"):]
    p2_json = p2_json[:p2_json.index("}") + 1]
    assert "seed" not in p2_json.lower()
    consistency = _read("lab/consistency-check.ps1")
    assert "Get-ScheduledTask -TaskName 'OemCfgPhase2Load'" in consistency
    assert "INFO phase2.autoload_task_present=" in consistency
    assert "enabled=" in consistency and "boot_trigger=" in consistency


def test_install_release_and_phase2_task_sync_contract() -> None:
    src = _read("lab/final/install-release.ps1")
    assert "-Mode phase2-task" in src
    assert "phase2_autoload:" in src
    assert "OemCfgPhase2Load" in src
    assert "auto-loads at boot/logon" in src


def test_release_version_and_notes_4522() -> None:
    build = _read("lab/final/build-release.ps1")
    verify = _read("lab/final/verify-reproducible-build.ps1")
    assert "[string]$Version = '4.5.22'" in build
    assert "[string]$Version = '4.5.22'" in verify
    assert "V4.5.22:" in build
    assert "OemCfgPhase2Load" in build
    assert "phase2-autoload.log" in build
    roadmap = _read("docs/v2-roadmap.md")
    release = _read("docs/release-steps.md")
    assert "4.5.22" in roadmap and "4.5.22" in release
    for text in (roadmap, release):
        lowered = text.lower()
        assert "oemcfgphase2load" in lowered or "phase2 load" in lowered
        assert "validated" in lowered
        assert "restore" in lowered
        assert "edge" in lowered or "edr" in lowered or "early user-mode" in lowered
    assert "Validated on LAPTOP" in roadmap
    assert "phase2-autoload.log" in release
    assert "storage provider" in release.lower()
    assert "V4.5.22 host-side tests" in release
    assert "LastTaskResult=0" in release and "LastTaskResult=0" in roadmap
