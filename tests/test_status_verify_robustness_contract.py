from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def _read(rel: str) -> str:
    return (ROOT / rel).read_text(encoding="utf-8")


def _block(text: str, start: str, end: str) -> str:
    i = text.index(start)
    j = text.index(end, i)
    return text[i:j]


def test_status_ignores_empty_or_corrupt_mac_and_cfg_journals() -> None:
    kas = _read("lab/final/kaspoof.ps1")
    assert "function Get-MacJournalState" in kas
    state = _block(kas, "function Get-MacJournalState", "function Get-MacJournalEntries")
    for token in (
        "valid = $false",
        "empty = $false",
        "corrupt = $false",
        "empty file",
        "seed header missing or invalid",
        "seed header invalid",
        "body missing",
        "body empty",
        "no entries",
        "entry seed missing",
        "entry seed invalid",
        "unreadable or malformed",
        "Test-ValidSeed",
    ):
        assert token in state, token
    # Empty/corrupt journals must not count as active layers.
    status = _block(kas, "function Get-StatusReport", "function Invoke-Logged")
    assert "$macJournalActive = ($macState.exists -and $macState.valid)" in status
    any_line = [ln for ln in status.splitlines() if "$anyActive =" in ln][0]
    assert "Test-Path -LiteralPath $MacJournal" not in any_line
    assert "$macJournalActive" in any_line
    assert "empty(ignored)" in status and "corrupt(ignored)" in status
    assert "mac_journal=" in status and "ignored=True (not an active layer)" in status
    assert "cfgctl_journal=unreadable ignored=True" in status
    # JSON includes explicit state/error fields instead of only Test-Path bools.
    js = _block(kas, "function Get-StatusJson", "function Invoke-Verify")
    for token in (
        "journal_exists = $macSt.exists",
        "journal_state = $macStateName",
        "journal_error = $macSt.error",
        "journal_exists = $ctlSt.exists",
        "journal_state = $ctlStateName",
        "journal_error = $ctlSt.error",
        "stale_probe_entry = $staleProbe",
        "mixed = $verSt.mixed",
    ):
        assert token in js, token
    # Repair, restore and uninstall remove stale corrupt MAC journals.
    repair = _block(kas, "function Invoke-Repair", "function Protect-SeedText")
    assert "stale ' + $staleKind + ' journal ignored" in repair
    assert "Remove-Item -LiteralPath $MacJournal -Force" in repair
    restore = _block(kas, "function Invoke-RestoreOriginals", "function Clear-Artifacts")
    assert "stale ' + $(if ($macRestoreState.empty) { 'empty' } else { 'corrupt' }) + ' journal removed=" in restore
    jwt = _block(kas, "function Get-HwidctlJournalState", "function Get-HwidctlSeed")
    assert "journal parsed without seed" in jwt
    assert "journal status unavailable" in jwt
    assert "cfgctl.exe missing" in jwt


def test_stale_uefi_probe_entry_and_boot_order_reporting_repair() -> None:
    kas = _read("lab/final/kaspoof.ps1")
    fw = _block(kas, "function Get-FwBootState", "function Test-StaleUefiProbeEntry")
    for token in (
        "entryIds = @()",
        "duplicates = 0",
        "bootSeq = ''",
        "bootSeqIsOurs = $false",
        "staleBootSeq = $false",
        "$r.entryIds = @($oursAll",
        "$r.duplicates = [Math]::Max(0, $r.entryIds.Count - 1)",
        "$r.bootSeqIsOurs = ($r.entryIds -contains $bootSeq)",
        "$r.staleBootSeq = $true",
        "($r.duplicates -eq 0)",
        "(?:bootsequence|only)",
    ):
        assert token in fw, token
    assert "function Test-StaleUefiProbeEntry" in kas
    assert "function Clear-FwBootEntries" in kas
    probe = _block(kas, "function Test-StaleUefiProbeEntry", "function Clear-FwBootEntries")
    assert "if ($patchActive) { return $false }" in probe
    assert "bootSeqIsOurs" in probe
    clear = _block(kas, "function Clear-FwBootEntries", "function Get-CurrentSeed")
    assert "foreach ($id in $ids)" in clear
    assert "displayorder '{bootmgr}' /addfirst" in clear
    assert "deletevalue '{fwbootmgr}' bootsequence" in clear
    # Status and preflight expose stale probe/duplicates/bootsequence.
    status = _block(kas, "function Get-StatusReport", "function Invoke-Logged")
    for token in (
        "stale_probe_entry=",
        "stale_bootsequence=",
        "duplicates=",
        "stale_probe_entry=True (restore/uninstall or run repair to clean)",
        "uefi_duplicate_entries=",
    ):
        assert token in status, token
    pre = _block(kas, "function Invoke-Preflight", "function Invoke-Repair")
    for token in ("stale_probe_entry=", "stale_bootsequence=", "duplicates=", "uefi_duplicate_entries", "stale_uefi_probe_entry"):
        assert token in pre, token
    repair = _block(kas, "function Invoke-Repair", "function Protect-SeedText")
    assert "stale probe/firmware entry/order cleaned" in repair
    assert "Clear-FwBootEntries $fw" in repair
    assert "stage-uefi failed during repair rc=" in repair
    br = _block(kas, "function Test-BootReadiness", "function Start-Restart")
    for token in ("uefi_entry_not_first", "uefi_entry_duplicate", "uefi_stale_bootsequence"):
        assert token in br, token
    stage = _read("lab/uefi/stage-uefi.ps1")
    assert "stale_entries_removed=" in stage
    assert "$staleEntries = @($entries" in stage
    assert "bcdedit.exe /delete $se.id" in stage
    # Uninstall uses the complete firmware cleanup helper.
    uninstall = _block(kas, "function Invoke-Uninstall", "function Remove-LegacyDiskFilter")
    assert "Clear-FwBootEntries $fw" in uninstall
    assert "$cl.removed" in uninstall


def test_consistency_active_aware_gating_and_original_residuals() -> None:
    cons = _read("lab/consistency-check.ps1")
    assert "$script:baselineResiduals = 0" in cons
    assert "$script:spoofActive = Test-Path -LiteralPath 'C:\\ProgramData\\Microsoft\\Windows\\CacheData\\state1.dat'" in cons
    cb = _block(cons, "function CheckBaseline", "# ---------- SMBIOS vs WMI ----------")
    assert "elseif ($script:spoofActive)" in cb
    assert "$script:fail++" in cb
    assert "$script:baselineResiduals++" in cb
    assert "INFO original_residual=" in cb
    assert "active_journal=False" in cb
    assert "active_journal=True" in cb
    assert "Sha8 $x" in cb and "Sha8 $y" in cb  # hashes only, no raw values
    # Baseline-variable checks use CheckBaseline; active journal still fails.
    for token in (
        "CheckBaseline 'productId.os==reg'",
        "CheckBaseline 'productId.defaultProductKey2==reg'",
        "CheckBaseline 'productId.ieRegistration==reg'",
        "CheckBaseline (\"disk\" + $w.Index + \".model.wmi==getdisk\")",
        "CheckBaseline (\"disk\" + $w.Index + \".model.wmi==getphysicaldisk\")",
        "CheckBaseline (\"disk\" + $w.Index + \".serial.wmi==getdisk\")",
        "CheckBaseline (\"disk\" + $w.Index + \".fw.wmi==getdisk\")",
        "CheckBaseline (\"disk\" + $w.Index + \".uniqueId.getdisk==getphysicaldisk\")",
        "CheckBaseline (\"disk\" + $w.Index + \".raw",
        "CheckBaseline 'gpu.name==class.DriverDesc'",
        "CheckBaseline 'gpu.name==class.AdapterString'",
        "CheckBaseline 'gpu.videoProcessor==class.ChipType'",
        "CheckBaseline 'gpu.classMatchingIdMatchesHwid'",
        "CheckBaseline 'gpu.uuidCopiesCanonical'",
        "CheckBaseline 'smbios.serial==bios.serial'",
        "CheckBaseline 'biosreg.BIOSVersion==bios.smbiosBIOSVersion'",
        "CheckBaseline 'sysinfo.SystemProductName==cs.model'",
        "CheckBaseline 'hardwareconfig.SystemUUID==csp.uuid'",
        "CheckBaseline (\"hp.serial:\"",
        "CheckBaseline (\"netprof.profile[\"",
        "CheckBaseline (\"nic.\" + $na.Name + \".mac==NetworkAddress\")",
        "CheckBaseline 'telemetry.sqm==onesettings'",
        "CheckBaseline 'eventlog.lastComputerName==cn'",
    ):
        assert token in cons, token
    assert "Check 'version.runtimeConsistent'" in cons
    assert "SUMMARY pass=" in cons and "residual=" in cons and "active_journal=" in cons
    kas = _read("lab/final/kaspoof.ps1")
    ver = _block(kas, "function Invoke-Verify", "function Invoke-Audit")
    assert "INFO original_residual=" in ver
    assert "original_baseline = $origResidual" in ver
    assert "residual=' + $origResidual" in ver
    assert "INFO version\\." in ver


def test_mixed_version_detection_and_version_stamps() -> None:
    kas = _read("lab/final/kaspoof.ps1")
    assert "$AppVersion = '5.0.1'" in kas
    for token in (
        "function Read-VersionStamp",
        "function Get-InstalledScriptVersion",
        "function Get-VersionState",
        "$RepoVersionFile = Join-Path $Repo 'VERSION.txt'",
        "$DataVersionFile = 'C:\\ProgramData\\Microsoft\\Windows\\CacheData\\VERSION.txt'",
        "partial_stamps",
        "component_mismatch",
        "repo_data_mismatch",
        "script_version_mismatch",
        "legacy_install_missing_stamps",
        "legacy_script_no_version",
        "mixed_version=' + [bool]$verState.mixed",
        "version_mixed=' + [bool]$verPre.mixed",
        "[version] mixed=True",
    ):
        assert token in kas, token
    build = _read("lab/final/build-release.ps1")
    assert "foreach ($vrel in @('VERSION.txt', 'app\\VERSION.txt', 'data\\VERSION.txt'))" in build
    assert '$versionText = "version=" + $Version + "`r`n"' in build
    inst = _read("lab/final/install-release.ps1")
    assert "$ReleaseVersion = '5.0.1'" in inst
    for token in (
        "function Read-ReleaseVersionFile",
        "payload_version=",
        "installed_version_before repo=",
        "mixed_version_before=",
        "legacy_install=",
        "version_after=",
        "mixed_version_after=False",
        "mixed version detected after install",
        "Join-Path $Repo 'VERSION.txt'",
        "Join-Path $Pd 'VERSION.txt'",
    ):
        assert token in inst, token
    cons = _read("lab/consistency-check.ps1")
    assert "function Read-VersionStamp" in cons
    assert "INFO version.repo=" in cons
    assert "version.runtimeConsistent" in cons
    assert "version.stamps_absent=True" in cons


def test_preflight_prerequisite_checks() -> None:
    kas = _read("lab/final/kaspoof.ps1")
    pre_helpers = _block(kas, "function Get-TestsigningState", "function Invoke-Preflight")
    for token in (
        "function Get-TestsigningState",
        "testsigning = 'not_set'",
        "nointegritychecks = 'not_set'",
        "dse_enabled",
        "function Get-BitLockerPrereqState",
        "Get-BitLockerVolume -MountPoint 'C:'",
        "volume_status",
        "lock_status",
        "bitlocker_locked" if False else "reason = 'locked'",
        "reason = 'enabled'",
        "function Get-AvPrereqState",
        "Get-MpComputerStatus",
        "AntiVirusProduct",
        "exclusions_ok",
    ):
        assert token in pre_helpers, token
    pre = _block(kas, "function Invoke-Preflight", "function Invoke-Repair")
    for token in (
        "admin=",
        "secure_boot=",
        "secure_boot_unknown",
        "secure_boot_enabled",
        "testsigning=",
        "nointegritychecks=",
        "dse_enabled=",
        "testsigning_or_integrity_off",
        "bitlocker_c=",
        "volume_status=",
        "lock_status=",
        "bitlocker_ok=",
        "hvci_registry_enable=",
        "hvci_locked=",
        "vbs_registry_enable=",
        "effective_known=",
        "hvci_running=",
        "vbs_running=",
        "hvci_vbs_ok=",
        "hvci_vbs_enabled",
        "blocklist_enable=",
        "blocklist_disabled=",
        "vulnerable_driver_blocklist_enabled",
        "vulnerable_driver_blocklist_unset",
        "av_products=",
        "defender_realtime=",
        "av_exclusions_ok=",
        "defender_exclusions_missing",
        "tpm_present=",
        "tpm_off=",
        "pending_reboot=",
        "prereq_failures=",
        "prereq_warnings=",
        "prereq_ready=",
        "boot_ready=",
    ):
        assert token in pre, token


def test_repair_cfgctl_restore_error_handling_and_all_call_sites() -> None:
    kas = _read("lab/final/kaspoof.ps1")
    repair = _block(kas, "function Invoke-Repair", "function Protect-SeedText")
    assert "$restoreArgs = @('restore')" in repair
    assert "Invoke-NativeCapture { & $Hwidctl @restoreArgs }" in repair
    assert "$rr.rc -ne 0" in repair
    assert "cfgctl restore failed during repair (journal kept, rc=" in repair
    assert "cfgctl apply failed during repair (rc=" in repair
    assert "cfgctl.exe missing; cannot restore/repair journal" in repair
    assert "Invoke-ProcessCaptureStdin $Hwidctl ($repairApply -join ' ') $expected" in repair
    assert "$ra.rc -ne 0" in repair
    # Existing exact restore capture sites remain covered and unchanged.
    assert kas.count("Invoke-NativeCapture { & $Hwidctl restore }") == 2
    newid = _block(kas, "function Invoke-NewIdentity", "function Invoke-Uninstall")
    assert "existing spoof restore failed before new identity (journal kept, rc=" in newid
    assert "cfgctl.exe missing" in newid
    restore = _block(kas, "function Invoke-RestoreOriginals", "function Clear-Artifacts")
    assert "cfgctl restore incomplete (journal kept, rc=" in restore
    assert "cfgctl.exe missing" in restore
    # No bare unchecked cfgctl restore/apply call remains.
    assert "& $Hwidctl restore *>" not in kas
    assert "& $Hwidctl @repairApply *>" not in kas


def test_installer_upgrade_and_uninstall_cleanup() -> None:
    inst = _read("lab/final/install-release.ps1")
    copy = _block(inst, "# 1) copy the runtime tree", "# 2) clean up legacy V2")
    for token in (
        "$payloadRepoSet = @{}",
        "$staleRepoRemoved = 0",
        "$payloadRepoSet.ContainsKey($rel.ToLowerInvariant())",
        "$stalePd = @(",
        "'driver\\OemCfgFilter.sys'",
        "'phase2-autoload.log'",
        "'loader.log'",
        "alternate-architecture UEFI leaf",
        "if ($rel -ieq 'VERSION.txt') { continue }",
        "mixed version detected after install",
    ):
        assert token in copy, token
    # Journals/profiles/security baseline/current uefi payload are preserved.
    for keep in ("cfg-journal.dat", "netcfg-journal.dat", "edid-journal.dat", "security-baseline.json", "profiles"):
        assert keep not in inst[inst.index("$stalePd = @("):inst.index("$stalePdRemoved = 0")], keep
    legacy = _block(inst, "# 2) clean up legacy V2", "# 2b) v4.5.23")
    assert "foreach ($svcName in @('OemCfgFilter', 'OemCfgByovd', 'OemCfgNet'))" in legacy
    assert "sc.exe delete $svcName" in legacy
    phase2 = _block(inst, "# 2b) v4.5.23", "# 3) normal-app shortcut")
    assert "OemCfgPhase2Load" in phase2
    assert "legacy_phase2_autoload_removed=" in phase2
    for forbidden in ("DisableRealtimeMonitoring", "DisableIOAVProtection", "DisableBehaviorMonitoring", "Set-MpPreference", "TamperProtection"):
        assert forbidden not in inst
    kas = _read("lab/final/kaspoof.ps1")
    uninstall = _block(kas, "function Invoke-Uninstall", "function Remove-LegacyDiskFilter")
    for token in (
        "Remove-NetScrubTask",
        "Remove-LegacyPhase2Task",
        "scheduled_tasks_removed net_scrub=",
        "Clear-FwBootEntries $fw",
        "entries_removed=",
        "'OemCfgLab.lnk', 'OemCfg.lnk'",
        "certs_removed=",
        "security_baseline_present=True; cleanup_scheduled=False (restore incomplete; baseline kept for retry)",
        "cleanup_scope=repo+programdata+legacy_driver",
        "cleanup_scheduled=True",
        "uninstall_staged=True",
    ):
        assert token in uninstall, token
    # Uninstall does not restore security baseline directly; restore helper does.
    assert "Restore-ByovdEnvironment $log" not in uninstall


def test_version_defaults_are_consistent_across_components_and_docs() -> None:
    build = _read("lab/final/build-release.ps1")
    verify = _read("lab/final/verify-reproducible-build.ps1")
    kas = _read("lab/final/kaspoof.ps1")
    inst = _read("lab/final/install-release.ps1")
    cons = _read("lab/consistency-check.ps1")
    assert "[string]$Version = '5.0.1'" in build
    assert "[string]$Version = '5.0.1'" in verify
    assert "$AppVersion = '5.0.1'" in kas
    assert "$ReleaseVersion = '5.0.1'" in inst
    assert "$expectedApp = '5.0.1'" in cons
    roadmap = _read("docs/v2-roadmap.md")
    release = _read("docs/release-steps.md")
    for text in (roadmap, release):
        low = text.lower()
        for token in (
            "empty/corrupt",
            "stale probe",
            "original_residual",
            "active_journal",
            "version.txt",
            "mixed-version",
            "preflight",
            "cfgctl restore",
            "cleanup",
            "host-tested" if text is release else "host-side",
            "not performed" if text is release else "no hardware",
        ):
            assert token in low, (text is release, token)
    # No fabricated hardware validation claim for this layer.
    assert not re.search(r"V5\.0\.1 status/verify.*validated on (LAPTOP|DESKTOP)", release, re.I)


def test_anticheat_posture_reporting_and_honest_warnings() -> None:
    kas = _read("lab/final/kaspoof.ps1")
    assert "'posture'" in kas
    assert "function Get-SecurityPostureState" in kas
    assert "function Format-PostureReport" in kas
    posture = _block(kas, "function Get-SecurityPostureState", "function Test-MacLayerExpected")
    for token in (
        "Confirm-SecureBootUEFI",
        "Get-TpmStateInfo",
        "Get-TestsigningState",
        "VulnerableDriverBlocklistEnable",
        "HypervisorEnforcedCodeIntegrity",
        "EnableVirtualizationBasedSecurity",
        "Win32_DeviceGuard",
        "AvailableSecurityProperties",
        "kernel_dma_protection",
        "KernelDmaProtection",
        "CodeIntegrityPolicyEnforcementStatus",
        "UsermodeCodeIntegrityPolicyEnforcementStatus",
        "VirtualizationBasedSecurityStatus",
        "memory_encryption_msr = 'unknown_user_mode_residual'",
        "secure_boot_off_required_by_unsigned_uefi_loader",
        "tpm2_not_ready_or_disabled",
        "testsigning_or_nointegritychecks_enabled",
        "hvci_not_running",
        "vbs_not_running",
        "vulnerable_driver_blocklist_disabled_for_byovd",
        "byovd_vulnerable_driver_loader_staged_detectable",
        "disabled_security_features_or_byovd_are_detectable_statistical_anomaly_risk",
        "ac_compatible",
    ):
        assert token in posture, token
    fmt = _block(kas, "function Format-PostureReport", "function Test-MacLayerExpected")
    for token in (
        "posture_secure_boot=",
        "posture_tpm2_ready=",
        "posture_testsigning=",
        "posture_hvci_registry=",
        "posture_blocklist=",
        "posture_dma_protection_capability=",
        "posture_kernel_dma_protection=",
        "posture_ci_policy_enforcement=",
        "posture_virtualization_level=",
        "posture_memory_encryption_msr=",
        "posture_ac_compatible=",
        "posture_warnings=",
        "modern_ac_eac_rust_faceit_ricochet_ace_ea_vanguard",
        "no_fake_compliance",
    ):
        assert token in fmt, token
    # Preflight/status/JSON expose posture, and the CLI mode prints it.
    pre = _block(kas, "function Invoke-Preflight", "function Invoke-Repair")
    assert "Format-PostureReport $posture" in pre
    assert "if ($Mode -eq 'posture')" in kas
    status = _block(kas, "function Get-StatusReport", "function Invoke-Logged")
    assert "posture  : ac_compatible=" in status
    js = _block(kas, "function Get-StatusJson", "function Invoke-Verify")
    assert "posture = @{" in js and "ac_compatible = $postSt.ac_compatible" in js
    assert "memory_encryption_msr = $postSt.memory_encryption_msr" in js


def test_eac_ace_registry_paths_coverage_and_consistency() -> None:
    cfg = _read("lab/CfgCtl.cpp")
    for token in (
        "kActivationWatStoreKey",
        "L\"SOFTWARE\\\\Microsoft\\\\Windows NT\\\\CurrentVersion\\\\Windows Activation Technologies\\\\AdminObject\\\\Store\"",
        "kActivationWatStoreWowKey",
        "\"wat-machine-id\"",
        "kDeviceMapScsiKey",
        "L\"HARDWARE\\\\DeviceMap\\\\Scsi\"",
        "std::string DerivedDiskSerial",
        "void AddDeviceMapScsiPlan",
        "int ScrubDeviceMapScsiFromJournal",
        "AddDeviceMapScsiPlan(plan, seedUtf8, diskMap, volumeMap);",
        "devicemap_scsi_updated=",
        "SusClientIdValidation",
        "wat machine id derived format preserving",
        "devicemap scsi disk serial derived prefix",
        "devicemap scsi serial nvme/hex/short vectors",
        "devicemap scsi identifier shares disk model token",
    ):
        assert token in cfg, token
    wu_block = cfg[cfg.index("for (const wchar_t* wu :"):cfg.index("// Per-user Advertising ID")]
    assert "SusClientId" in wu_block and "SusClientIdValidation" in wu_block
    assert "SusClientId" in wu_block and "kActivationWatStoreKey" in cfg and "wat-machine-id" in cfg
    scrub = _block(cfg, "int ScrubActivationLicensing", "bool IsHexWchar")
    assert "watLower" in scrub and "watWowLower" in scrub and "wat-machine-id" in scrub
    dm = _block(cfg, "int ScrubDeviceMapScsiFromJournal", "int CmdScrubNet") if "int ScrubDeviceMapScsiFromJournal" in cfg and "int CmdScrubNet" in cfg else cfg
    # Function is defined after ScrubActivationLicensing; ensure wiring in scrub-net.
    net = _block(cfg, "int CmdScrubNet", "// ---------------------------------------------------------------------------\n// status")
    assert "ScrubDeviceMapScsiFromJournal(seedUtf8, journalRecs)" in net
    assert "devicemap_scsi_updated=" in net

    cons = _read("lab/consistency-check.ps1")
    for token in (
        "public static byte[] KuserProcessorFeatures",
        "0x7FFE0274L",
        "eac.wu.",
        "SusClientId",
        "SusClientIdValidation",
        "eac.wat.",
        "Windows Activation Technologies\\AdminObject\\Store",
        "eac.devicemap_scsi",
        "HARDWARE\\DeviceMap\\Scsi",
        "identifiersMatchDiskModels",
        "serialsMatchDiskSerials",
        "eac.sharedUserData.processor_features_present",
        "read_only_kernel_shared_page_not_spoofable",
        "INFO posture.secure_boot=",
        "INFO posture.ac_compatible=",
        "memory_encryption_msr=unknown_user_mode_residual",
        "kernel_dma_protection=",
        "ci_policy_enforcement=",
        "virtualization_level=",
        "modern_ac_may_require_secure_boot_tpm2_iommu_dma_guard_vbs_hvci",
        "no_fake_compliance",
        "Wu or Wu" if False else "eac.wu.",
    ):
        assert token in cons, token
    # Consistency reports hashes/lengths/booleans only for these paths.
    eac = _block(cons, "# ---------- EAC/ACE-facing registry paths", "# ---------- security / anti-cheat posture")
    for token in ("sha8=", "guid_shape=", "printable_shape=", "identifier_model_matches=", "serial_matches="):
        assert token in eac, token
    assert "Write-Output ('INFO eac.wu." in eac
    assert "INFO eac.wat." in eac
    # Posture reporting in docs/notes.
    build = _read("lab/final/build-release.ps1")
    for token in ("anti-cheat posture", "WAT", "DeviceMap\\Scsi", "SharedUserData"):
        assert token in build, token
    for rel in ("docs/v2-roadmap.md", "docs/release-steps.md"):
        low = _read(rel).lower()
        for token in (
            "-mode posture",
            "ac_compatible",
            "wat",
            "devicemap\\scsi",
            "shareduserdata",
            "memory_encryption_msr",
            "no fake compliance" if rel.endswith("roadmap.md") else "no_fake_compliance" if False else "never fake compliance",
        ):
            if token == "never fake compliance":
                assert ("fake compliance" in low), (rel, token)
            else:
                assert token in low, (rel, token)
