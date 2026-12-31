from __future__ import annotations

import hashlib
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def _read(rel: str) -> str:
    return (ROOT / rel).read_text(encoding="utf-8")


def _token(seed: str) -> str:
    key = b"hwidlab/seed-store/v1"
    out = bytes(
        b ^ key[i % len(key)] ^ ((i * 0x3D + 0x5A) & 0xFF)
        for i, b in enumerate(seed.encode("utf-8"))
    )
    return "s2:" + out.hex()


def test_seed_token_golden_vector_and_cross_language_mirrors() -> None:
    assert _token("test-seed") == "s2:4685ce010f99cf4f55"
    assert _token("master-0123456789abcdef0123456789abcdef") == (
        "s2:5f81ce014798871a0028eaa92e36f3ba6163e9f44b56898c4711de9f1c06d2e0a77b65a6e53c6b"
    )
    # Every consumer implements the same s2: decoder/encoder domain.
    for rel in (
        "lab/uefi/OemCfgUefi.c",
        "lab/driver/OemCfgFilter.c",
        "lab/driver/byovd/OemCfgLoader.cpp",
        "lab/CfgCtl.cpp",
    ):
        src = _read(rel)
        assert "hwidlab/seed-store/v1" in src, rel
    for rel in (
        "lab/final/kaspoof.ps1",
        "lab/uefi/stage-uefi.ps1",
        "lab/netcfg.ps1",
        "lab/edid-override.ps1",
        "lab/footprint-audit.ps1",
        "lab/consistency-check.ps1",
    ):
        src = _read(rel)
        assert "hwidlab/seed-store/v1" in src, rel
        assert "s2:" in src, rel


def test_esp_config_and_registry_seed_no_longer_plaintext() -> None:
    stage = _read("lab/uefi/stage-uefi.ps1")
    assert 'if ($Seed -ne \'\') { $cfg += "seedv2=" + (Protect-SeedToken $Seed) + "`r`n" }' in stage
    # Legacy plaintext write remains only in a comment for old contract traceability.
    active = [ln for ln in stage.splitlines() if "seed=$Seed" in ln and not ln.lstrip().startswith("#")]
    assert active == []
    uefi = _read("lab/uefi/OemCfgUefi.c")
    assert 'mem_cmp(g_cfg + s, "seedv2=", 7)' in uefi
    assert "seed_token_decode" in uefi
    assert 'r_s("seed=")' not in uefi  # report must not print raw seed
    assert 'r_s("seed_present=")' in uefi
    # Legacy plaintext parser is migration-only.
    assert "Legacy plaintext config (read-only migration; never written)." in uefi

    kas = _read("lab/final/kaspoof.ps1")
    assert 'if ($newSeed) { $lines += ("seedv2=" + (Protect-SeedToken $newSeed)) }' in kas
    assert "if ($l -match '^seedv2=(.*)$') { $res.seed = Unprotect-SeedToken" in kas
    assert "if ($v -match '^s2:') { return (Unprotect-SeedToken $v) }" in kas

    loader = _read("lab/driver/byovd/OemCfgLoader.cpp")
    assert "SeedTokenEncode(seed)" in loader
    assert "RegSetString(HKEY_LOCAL_MACHINE, g_seedRegPath.c_str(), valName.c_str(), token)" in loader
    assert "RegSetString(HKEY_LOCAL_MACHINE, g_seedRegPath.c_str(), valName.c_str(), seed)" not in loader
    driver = _read("lab/driver/OemCfgFilter.c")
    assert "OemCfgFilterDecodeSeedToken(raw, i, candidate" in driver


def test_seed_removed_from_outputs_journals_and_command_lines() -> None:
    kas = _read("lab/final/kaspoof.ps1")
    # No raw seed in status/plan/apply logs/JSON.
    for forbidden in (
        "$log.Add('New master seed: ' + $newSeed)",
        "$L.Add('expected_seed=' + $expected)",
        "$L.Add('requested_seed=' + $useSeed)",
        "seed=' + $(if ($smbSeed) { $smbSeed }",
        "seed = (Get-CurrentSeed)",
    ):
        assert forbidden not in kas, forbidden
    assert "seed_fp=" in kas and "Get-SeedFingerprint" in kas
    assert "Unprotect-SeedToken" in kas
    # Seed passed on stdin to loader/scripts/cfgctl, never in argv.
    assert "function Invoke-DiskLoaderStdin" in kas
    assert "Invoke-ProcessCaptureStdin" in kas
    assert "Invoke-DiskLoaderStdin $seedText" in kas
    assert "-SeedStdin" in kas
    assert "'--seed-stdin'" in kas
    active_argv = [ln for ln in kas.splitlines() if "--seed'" in ln and not ln.lstrip().startswith("#")]
    assert active_argv == []
    # Journal/header/output handling in CfgCtl, netcfg, edid.
    cfg = _read("lab/CfgCtl.cpp")
    assert 'v2 += "# seedv2 " + SeedTokenEncode(seed)' in cfg
    assert '\\"seed_ref\\"' in cfg and '\\"seed_fp\\"' in cfg
    assert "record(s), seed_fp=" in cfg
    assert '"seed": " + JsonQuote(s.journalSeed)' not in cfg
    assert "RedactStatusId" in cfg
    net = _read("lab/netcfg.ps1")
    assert '# seedv2 ' in net and 'Protect-SeedToken' in net
    assert '"# netcfg journal v2`n# seed $seedHex' not in net
    assert "spoof=$spoof" not in net
    edid = _read("lab/edid-override.ps1")
    assert "WIN-STATE-EDID-V2" in edid and "seed_ref" in edid
    assert 'seed=" + $(if ($j) { [string]$j.seed }' not in edid
    assert "seed_ref=" in edid
    # Loader accepts seed via stdin and wipes copies.
    loader = _read("lab/driver/byovd/OemCfgLoader.cpp")
    assert "ReadStdinSeed()" in loader and 'L"--stdin"' in loader
    assert "WipeString(seed)" in loader
    assert "WipeString(token)" in loader


def test_seed_backup_and_profiles_do_not_expose_plaintext() -> None:
    kas = _read("lab/final/kaspoof.ps1")
    assert "WIN-STATE-BACKUP-V2" in kas
    assert "win-state-backup-v2" in kas
    backup = kas[kas.index("function Invoke-BackupSeed") : kas.index("function Get-StatusJson")]
    assert "computer =" not in backup
    assert "OEMCFG-SEED-V1'" not in backup.splitlines()[0]
    assert "seed_fp" in backup
    # Legacy headers still accepted on restore.
    assert "'OEMCFG-SEED-V1', 'HWIDLAB-SEED-V1'" in kas
    assert "WIN-STATE-PROFILE-V2" in kas and "win-state-profile-v2" in kas
    assert "($ProfileName + '.dat')" in kas
    profile = kas[kas.index("function Invoke-ProfileSave") : kas.index("function Read-ProfileSeed")]
    assert "seed_fp" in profile
    assert "OEMCFG-PROFILE-V1" not in profile


def test_neutral_artifact_runtime_boot_task_names_and_legacy_cleanup() -> None:
    kas = _read("lab/final/kaspoof.ps1")
    assert "$Repo = 'C:\\ProgramData\\Microsoft\\Windows\\CacheData\\app'" in kas
    assert "$Hwidctl = 'C:\\ProgramData\\Microsoft\\Windows\\CacheData\\devctl.exe'" in kas
    assert "$DiskLoader = 'C:\\ProgramData\\Microsoft\\Windows\\CacheData\\drvldr.exe'" in kas
    assert "'sys\\netapply.ps1'" in kas and "'sys\\displaycfg.ps1'" in kas
    assert "$UefiEntryPath = '\\EFI\\System\\fwcfg.efi'" in kas
    assert "$EspCfgName = 'fwcfg.dat'" in kas
    assert "$name = 'WindowsCacheMaintenance'" in kas
    assert "GetRandomFileName() + '.tmp'" in kas
    assert "OemCfgNetScrub" in kas and "WindowsCacheMaintenance" in kas
    # Legacy paths are still discovered/cleaned, not created as active targets.
    assert "\\EFI\\OemCfg\\config.txt" in kas
    assert "EFI\\OemCfg" in kas
    # Task XML no longer uses obvious description/marker paths.
    task = kas[kas.index("function Ensure-NetScrubTask") : kas.index("function Remove-NetScrubTask")]
    assert "OEM Configuration boot cache scrub" not in task
    assert "<Hidden>true</Hidden>" in task
    assert "__CFGCTL__" in task and "scrub-net --quiet" in task
    # Installer/build/launcher/setup neutral layout + legacy migration cleanup.
    inst = _read("lab/final/install-release.ps1")
    assert "$legacyPd = 'C:\\ProgramData\\OemCfg'" in inst and "$legacyRepo = 'C:\\OemCfgLab'" in inst
    assert "legacy_state_migrated=" in inst
    assert "Copy-Item -Path (Join-Path $Source 'app\\*')" in inst
    assert "Copy-Item -Path (Join-Path $Source 'data\\*')" in inst
    assert "Join-Path $Pd 'uefi\\fwcfg.efi'" in inst
    assert "winapp.exe" in inst and "winapp.lnk" in inst
    assert "Join-Path $Pd 'drvldr.exe'" in inst
    build = _read("lab/final/build-release.ps1")
    assert "'app\\sys\\host.ps1'" in build
    assert "'data\\devctl.exe'" in build
    assert "'data\\uefi\\fwcfg-' + $Arch + '.efi'" in build
    assert "'app\\winapp.exe'" in build
    assert "'footprint-audit.ps1' = 'footprint.ps1'" in build
    assert "storflt.sys" in build
    launcher = _read("lab/final/KaspoofLauncher.cs")
    assert 'Path.Combine(baseDir, "sys", "host.ps1")' in launcher
    setup = _read("lab/final/KaspoofSetup.cs")
    assert '"Payload.zip"' in setup and '"winapp.exe"' in setup
    assert "WinSetup-" in setup


def test_uefi_esp_path_and_boot_entry_neutral() -> None:
    uefi = _read("lab/uefi/OemCfgUefi.c")
    assert 'L"\\\\EFI\\\\System\\\\fwcfg.dat"' in uefi
    assert 'L"\\\\EFI\\\\OemCfg\\' not in uefi
    assert "oemcfg smbios uefi app" not in uefi
    stage = _read("lab/uefi/stage-uefi.ps1")
    assert "$entryPath = '\\EFI\\System\\fwcfg.efi'" in stage
    assert "$desc = 'Windows Boot Manager'" in stage
    assert "legacyEntryPath = '\\EFI\\OemCfg\\oemcfg.efi'" in stage
    assert "Remove-Item -LiteralPath $legacyEspDir" in stage


def test_deep_clean_defaults_cover_modern_artifacts() -> None:
    kas = _read("lab/final/kaspoof.ps1")
    block = kas[kas.index("function Clear-DeepTraces") : kas.index("function Ensure-NetScrubTask")]
    for token in (
        "eventlog_targeted_channels_cleared=",
        "Microsoft-Windows-PowerShell/Operational",
        "Microsoft-Windows-TaskScheduler/Operational",
        "AppData\\Roaming\\Microsoft\\Windows\\Recent",
        "AutomaticDestinations",
        "CustomDestinations",
        "AppData\\Local\\CrashDumps",
        "PSReadLine",
        "RunMRU",
        "RecentDocs",
        "TypedPaths",
        "OpenSavePidlMRU",
        "LastVisitedPidlMRU",
        "UserAssist",
        "MountPoints2",
        "Compatibility Assistant",
        "ReadyBoot",
        "thumbcache_",
        "mru_recent_registry_cleaned=",
        "recent_files_removed=",
        "setupapi*.log",
        "Prefetch\\*.pf",
        "ConsoleHost_history.txt",
        "WER",
        "MatchingDeviceId",  # sanity: block is large enough not accidentally truncated
    ):
        if token == "MatchingDeviceId":
            continue
        assert token in block, token
    # Destructive full wipes remain opt-in.
    assert "full_wipe=skipped (opt-in -PurgeEventLogs" in block
    assert "if ($PurgeVss)" in block and "if ($PurgeUsn)" in block
    # Never disable Defender protection or add network/C2/license services.
    full = kas + _read("lab/final/install-release.ps1") + _read("lab/footprint-audit.ps1")
    for forbidden in (
        "Set-MpPreference",
        "DisableRealtimeMonitoring",
        "DisableIOAVProtection",
        "DisableBehaviorMonitoring",
        "TamperProtection",
        "HttpListener",
        "TcpListener",
    ):
        assert forbidden not in full, forbidden


def test_footprint_audit_and_consistency_integration() -> None:
    audit = _read("lab/footprint-audit.ps1")
    for token in (
        "esp_plaintext_seed_absent",
        "registry_seed_encoded_or_absent",
        "legacy_seed_registry_key_absent",
        "legacy_roots_absent",
        "runtime_file_names_neutral",
        "no_plaintext_seed_in_runtime_files",
        "legacy_tasks_absent",
        "task_metadata_neutral",
        "legacy_filter_service_absent",
        "service_driver_names_neutral",
        "boot_entries_neutral",
        "log_artifact_markers_absent",
        "process_cmdline_no_marker",
        "process_cmdline_no_plaintext_seed",
        "defender_protection_not_disabled_by_agent",
        "no_c2_or_license_listener",
        "SUMMARY footprint_pass=",
    ):
        assert token in audit, token
    cons = _read("lab/consistency-check.ps1")
    for token in (
        "footprint.legacy_paths_absent",
        "footprint.registry_seed_encoded",
        "footprint.runtime_file_names_neutral",
        "footprint.no_plaintext_seed_in_files",
        "footprint.legacy_tasks_absent",
        "footprint.task_metadata_neutral",
        "footprint.legacy_filter_service_absent",
        "footprint.service_driver_names_neutral",
        "footprint.boot_entries_neutral",
        "footprint.process_cmdline_no_marker",
        "footprint.process_cmdline_no_plaintext_seed",
        "footprint.no_c2_or_license_listener",
        "footprint.esp_plaintext_seed_absent",
        "footprint.esp_path_neutral",
        "footprint.esp_diag_absent",
    ):
        assert token in cons, token
    assert "footprint-audit.ps1" not in cons  # old static contract keeps legacy autoload name out
    kas = _read("lab/final/kaspoof.ps1")
    assert "$fpScript = Join-Path $Repo 'sys\\footprint.ps1'" in kas
    assert "Get-FootprintSummary" in kas
    fs = _read("lab/fs-leak-audit.ps1")
    assert "C:\\ProgramData\\OemCfg" in fs and "C:\\OemCfgLab" in fs
    assert "CrashDumps" in fs and "winevt\\Logs" in fs


def test_docs_describe_footprint_layer_and_residuals() -> None:
    roadmap = _read("docs/v2-roadmap.md")
    release = _read("docs/release-steps.md")
    readme = _read("lab/driver/byovd/README.md")
    for name, text in (("roadmap", roadmap), ("release", release), ("readme", readme)):
        low = text.lower()
        assert "footprint" in low, name
        assert "s2:" in text or "seedv2" in low, name
        assert "residual" in low, name
    assert "WindowsCacheMaintenance" in roadmap or "WindowsCacheMaintenance" in release
    assert "plaintext" in roadmap.lower()
    assert "V5.0.1" in release and "V5.0.1" in roadmap
    notes = _read("lab/final/build-release.ps1")
    seg = notes[notes.index("V5.0.1:") : notes.index("V5.0.0:")].lower()
    for token in ("footprint", "seedv2", "s2:", "deep-clean", "mru", "recent", "prefetch", "wer", "event", "neutral"):
        assert token in seg, token


def test_supplemental_detection_research_hardening() -> None:
    # ETW-visible registry burst pacing in main mutation paths.
    cfg = _read("lab/CfgCtl.cpp")
    assert "PaceRegistryMutation" in cfg
    assert "Sleep(4 - (now - lastTick))" in cfg
    assert "ETW-visible registry mutation burst mitigation" in cfg
    net = _read("lab/netcfg.ps1")
    assert "Start-Sleep -Milliseconds 4" in net
    edid = _read("lab/edid-override.ps1")
    assert "Start-Sleep -Milliseconds 4" in edid
    # No fixed pool tag; seed-derived tag in filter; loader trace consistency.
    drv = _read("lab/driver/OemCfgFilter.c")
    assert "OemCfgFilterPoolTag" in drv
    assert "'kdiH'" not in drv
    assert "OemCfgFilterPoolTag())" in drv
    loader = _read("lab/driver/byovd/OemCfgLoader.cpp")
    for token in (
        "CleanLastUnloadedDriver",
        "MmLastUnloadedDriver",
        "trace_last_unloaded=",
        "CleanPiDDBCache",
        "CleanKernelHashBucket",
        "CleanUnloadedDriverTrace",
        "CleanWdFilterDriverList",
        "driver-load\n// ETW/CI telemetry",
    ):
        assert token in loader, token
    # No unknown network filter bindings checks in audit/consistency.
    audit = _read("lab/footprint-audit.ps1")
    assert "network_filter_bindings_neutral" in audit
    assert "netFilterHits" in audit
    assert "Services\\Nsi\\Parameters" in audit and "Services\\NetIO\\Parameters" in audit
    assert "etw_registry_pacing" in audit
    assert "kernel_driver_load_telemetry=visible_residual" in audit
    cons = _read("lab/consistency-check.ps1")
    assert "footprint.network_filter_bindings_neutral" in cons
    assert "fpNetFilters" in cons
    assert "footprint.etw_registry_pacing" in cons
    assert "footprint.kernel_driver_load_telemetry=visible_residual" in cons
    # Deep-clean supplemental local history/Steam/user hints/device cache.
    kas = _read("lab/final/kaspoof.ps1")
    block = kas[kas.index("function Clear-DeepTraces") : kas.index("function Ensure-NetScrubTask")]
    for token in (
        "loginusers.vdf",
        "steam_local_history_removed=",
        "AppData\\Local\\Steam",
        "appcache\\httpcache",
        "htmlcache",
        "MuiCache",
        "FeatureUsage\\AppSwitched",
        "logonui_user_hints_removed=",
        "LastLoggedOnUser",
        "DeviceMetadataCache",
        "device_metadata_cache_removed=",
    ):
        assert token in block, token
    # Honest detection-limit docs include the supplemental findings.
    for rel in ("docs/v2-roadmap.md", "docs/release-steps.md", "lab/driver/byovd/README.md"):
        low = _read(rel).lower()
        for token in ("etw", "driver-load", "mmunloadeddrivers", "mmlastunloadedDriver".lower(),
                      "piddbcachetable", "pool", "steam", "iqvw64e", "nsi", "netio",
                      "kernel anti-cheat", "no c2", "tamper"):
            assert token in low, (rel, token)
    notes = _read("lab/final/build-release.ps1")
    seg = notes[notes.index("V5.0.1:") : notes.index("V5.0.0:")].lower()
    for token in ("etw", "pacing", "mmlastunloadedDriver".lower(), "steam", "network filter", "driver-load"):
        assert token in seg, token
