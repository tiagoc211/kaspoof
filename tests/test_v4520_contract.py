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


def test_uefi_cfgctl_placeholder_lists_identical() -> None:
    uefi = _read("lab/uefi/OemCfgUefi.c")
    cfg = _read("lab/CfgCtl.cpp")
    ublock = _block(uefi, "static int is_placeholder", "// Format-preserving derivation")
    cblock = _block(cfg, "bool IsSmbiosPlaceholder", "for (const char* p : kPh)")
    ulist = re.findall(r'"([^"]*)"', ublock)
    clist = re.findall(r'"([^"]*)"', cblock)
    assert ulist == clist
    for divergent in (
        "System Asset Tag",
        "Asset-1234567890",
        "OEM Asset Tag",
        "Not Applicable",
        "Not Present",
        "Not Known",
    ):
        assert divergent in ulist
    # v4.5.18 chassis serial policy: any non-empty Type 3 serial derives.
    assert "if (get_string(s, 0x07, orig, sizeof(orig)) && orig[0] != 0)" in uefi
    assert 'derive_pattern(seed, "chassis-serial", orig, val)' in uefi
    assert 'DeriveSmbiosChassisSerial(const std::string& seed, const std::string& orig)' in cfg
    assert 'if (orig.empty()) return std::string();' in cfg


def test_driver_storage_ids_and_fail_closed_seed() -> None:
    src = _read("lab/driver/OemCfgFilter.c")
    assert "kEncDefaultSeed" not in src
    assert "oemcfg-default" not in src
    assert re.search(r"#define\s+OEMCFG_PROP_TOPOLOGY\s+53\b", src)
    assert re.search(r"#define\s+OEMCFG_PROP_ADAPTER_SERIAL\s+57\b", src)
    assert re.search(r"#define\s+OEMCFG_PROTOCOL_ATA\s+2u", src)
    assert re.search(r"#define\s+OEMCFG_PROTOCOL_NVME\s+3u", src)
    assert "proto != OEMCFG_PROTOCOL_NVME" in src
    assert "OemCfgFilterClassifyStandardProperty(ULONG propertyId)" in src
    assert "if (propertyId == OEMCFG_PROP_ADAPTER_SERIAL)" in src
    assert "OemCfgFilterClassifyStandardProperty(q->PropertyId)" in src
    # Canonical storage identifier paths: no divergent per-surface domains.
    assert "OemCfgFilterDeriveStorageIdBytes" in src
    assert "OemCfgFilterDeriveUidToken" in src
    for old_domain in ('FillBytes("vpd83-id"', 'FillBytes("nvme-nguid"', 'FillBytes("nvme-eui64"', '"scsi-vendor"'):
        assert old_domain not in src
    assert 'OemCfgFilterFillBytes("uid-id"' in src
    assert 'OemCfgFilterPatchFixedField((char *)d + 8, 8, "vendor")' in src
    # Seed validation contract and fail-closed guards.
    assert "#define OEMCFG_SEED_MAX_LEN 63" in src
    assert "OemCfgFilterSeedValid" in src
    assert "if (c < 0x20 || c > 0x7E) return 0;" in src
    assert "!OemCfgFilterSeedValid()" in src
    assert src.count("!OemCfgFilterSeedValid()") >= 8
    # VPD 0x80 writes exactly pageLen bytes (>= 256 tested by host vectors).
    assert "OemCfgFilterWriteSerialField((char *)d + 4, pageLen" in src


def test_uefi_seed_contract_no_default() -> None:
    src = _read("lab/uefi/OemCfgUefi.c")
    assert 's_copy(seed, seedcap, "default")' not in src
    assert "static int seed_text_valid" in src
    assert "n > 63" in src
    assert "c < 0x20 || c > 0x7E" in src
    assert "seed_text_valid(sv, sl)" in src
    assert "if ((is_patch || is_copy) && !seed_ok)" in src
    assert "char seed[64];" in src


def test_cfgctl_seed_placeholder_and_volume_identity() -> None:
    src = _read("lab/CfgCtl.cpp")
    assert "bool IsValidSeedText(const std::wstring& seed)" in src
    assert "if (seed.empty() || seed.size() > 63) return false;" in src
    assert "if (c < 0x20 || c > 0x7E) return false;" in src
    assert "invalid seed: must be 1-63 printable ASCII characters" in src
    assert "if (options.seedGiven && !IsValidSeedText(options.seed))" in src
    assert "!IsValidSeedText(seed)" in src  # scrub-net fail closed
    for label in ("smbios placeholder parity extra", "seed validation valid 15/23/63",
                  "seed validation rejects empty/long/control/non-ascii",
                  "journal volume identity validation"):
        assert label in src
    # Volume GUID identity recorded in journal and enforced before restore writes.
    assert "GetVolumeNameForVolumeMountPointW" in src
    assert "QueryVolumeGuid" in src
    assert "VolumeGuidMatches" in src
    assert "std::wstring d;" in src
    assert "rec.d = volume.volumeGuid" in src
    assert "backupRec.d = volume.volumeGuid" in src
    assert "volume identity mismatch for" in src
    assert src.count("rec.d.empty() && !VolumeGuidMatches") == 2
    assert "f.size() != 5 && f.size() != 6" in src
    assert "volume identity changed before apply" in src
    assert "vc.volumeGuid = QueryVolumeGuid(drive)" in src


def test_loader_seed_contract_no_default() -> None:
    src = _read("lab/driver/byovd/OemCfgLoader.cpp")
    assert "kEncDefaultSeed" not in src
    assert "oemcfg-default" not in src
    assert "static bool IsValidSeedW(const std::wstring& seed)" in src
    assert "seed.size() > 63" in src
    assert "c < 0x20 || c > 0x7E" in src
    assert "load requires a seed" in src
    assert "invalid seed: must be 1-63 printable ASCII characters" in src
    assert "IsValidSeedW(seed)" in src


def test_seed_validation_in_scripts() -> None:
    stage = _read("lab/uefi/stage-uefi.ps1")
    assert "Shared seed contract" in stage
    assert "if ($Mode -eq 'patch' -and -not $Seed)" in stage
    assert "if ($Seed -ne '') { $cfg += \"seedv2=\" + (Protect-SeedToken $Seed) + \"`r`n\" }" in stage
    assert "if ($Seed -ne '')" in stage
    kas = _read("lab/final/kaspoof.ps1")
    assert "function Test-ValidSeed" in kas
    assert "if (-not (Test-ValidSeed $newSeed))" in kas
    assert "if (-not (Test-ValidSeed $seedText))" in kas
    assert "seed backup has an invalid seed" in kas


def test_edid_write_ahead_journal_contract() -> None:
    src = _read("lab/edid-override.ps1")
    assert "function Save-EdidJournal" in src
    assert "Move-Item -LiteralPath $tmp -Destination $Journal -Force" in src
    apply = _block(src, "if ($Action -eq 'apply')", "if ($Action -eq 'revert')")
    assert "Get-OverrideState $m" in apply  # metadata computed before mutation
    assert "override_without_journal_recovered=True" in apply
    assert "Save-EdidJournal $obj" in apply
    save_pos = apply.index("Save-EdidJournal $obj")
    first_mutation = apply.index("Set-ItemProperty -LiteralPath $ok -Name '0'")
    assert save_pos < first_mutation
    assert apply.index("Get-MonitorKeyScrubPlan") < save_pos
    assert "deletedKeys = @($orphans.entries)" in apply
    assert apply.index("Get-OrphanMonitorKeys $present") < save_pos
    assert "Keep only keys actually removed in the journal" in apply
    assert "$obj['pnp'] = $pnpObj" in apply
    assert "Write-ahead journals may list orphan keys whose deletion" in src
    assert "if ($null -ne $still)" in src


def test_netcfg_write_ahead_journal_contract() -> None:
    src = _read("lab/netcfg.ps1")
    assert "function Get-MacRegistryScrubPlan" in src
    assert "function Invoke-MacRegistryScrubApply" in src
    assert "$tmp = $Journal + '.tmp'" in src
    assert "Move-Item -LiteralPath $tmp -Destination $Journal -Force" in src
    apply = _block(src, "if ($Action -eq 'apply')", "if ($Action -eq 'revert')")
    assert "Get-MacRegistryScrubPlan" in apply
    assert "permanent_fallback" in apply
    plan_pos = apply.index("Get-MacRegistryScrubPlan")
    save_pos = apply.index("Save-Journal $entries")
    ensure_pos = apply.index("Ensure-ParamKey $ck.Path $spoof")
    netaddr_pos = apply.index("Name 'NetworkAddress'")
    apply_pos = apply.index("Invoke-MacRegistryScrubApply")
    assert plan_pos < save_pos < ensure_pos
    assert save_pos < netaddr_pos < apply_pos
    assert "scrubs          = @($scrubPlan.Scrubs)" in apply
    revert = src[src.index("if ($Action -eq 'revert')"):]
    assert "Journal absent" in revert
    assert "PermanentAddress" in revert
    assert "journal_present=" in revert


def test_kaspoof_apply_status_restore_hardening() -> None:
    src = _read("lab/final/kaspoof.ps1")
    # stage-uefi rc checked, config verified, rollback on failure.
    assert "if ($stageRc -ne 0)" in src
    assert "stage-uefi did not produce ESP config mode=patch" in src
    assert "smbios stage failed (staged layers rolled back" in src
    # cfgctl/mac/edid effect checks.
    assert "journal missing after apply" in src
    assert "registry_set=False" in src
    assert "override_written=True" in src
    # strict unified/state and explicit missing layers.
    assert "function Test-MacLayerExpected" in src
    assert "function Test-EdidLayerExpected" in src
    assert "$coreMissing = @()" in src
    assert "$unified = $seedConsistent -and ($coreMissing.Count -eq 0)" in src
    assert "$L.Add('missing  : '" in src
    assert "STATE: PARTIAL / PENDING SEED (missing=" in src
    assert "STATE: ORIGINAL (no layer spoofer active)" in src
    assert "STATE: PHASE 2 PENDING" in src
    pfl = _block(src, "function Invoke-Preflight", "function Invoke-Repair")
    assert "preMissing" in pfl
    assert "missing=" in pfl
    # restore: probe without seed + security baseline restore.
    restore = _block(src, "function Invoke-RestoreOriginals", "function Clear-Artifacts")
    assert "-Mode 'probe' -NoReport" in restore
    assert "-Seed $seed" not in restore
    assert "Set-SmbiosConfig -newMode 'probe' -newSeed ''" in restore
    assert "Restore-ByovdEnvironment $log" in restore
    # security baseline: save once, restore originals, remove added exclusions.
    assert "$SecurityBaseline = 'C:\\ProgramData\\Microsoft\\Windows\\CacheData\\env.json'" in src
    assert "function Save-SecurityBaseline" in src
    assert "if (Test-Path -LiteralPath $SecurityBaseline)" in src
    assert "preexisted = [bool]$pre" in src
    assert "function Restore-ByovdEnvironment" in src
    assert "Remove-MpPreference -ExclusionPath" in src
    assert "if ([bool]$e.preexisted) { $excKept++; continue }" in src
    assert "security baseline absent; registry/exclusions left unchanged" in src
    assert "values_restored=" in src and "exclusions_removed=" in src


def test_install_release_security_baseline() -> None:
    src = _read("lab/final/install-release.ps1")
    assert "security-baseline.json" in src
    assert "function Save-InstallSecurityBaseline" in src
    assert "security_baseline_preexisting=True (kept)" in src
    assert "preexisted = [bool]$pre" in src
    assert "Get-InstallRegOriginal" in src


def test_locale_and_dynamic_esp_mount_contract() -> None:
    stage = _read("lab/uefi/stage-uefi.ps1")
    assert "mountvol S:" not in stage
    assert "mountvol.exe ($l + ':') /s" in stage
    assert "function ConvertTo-BcdFields" in stage
    assert "function Get-BcdGuidValues" in stage
    assert "function Get-FwMgrState" in stage
    assert r"\\EFI\\[^\s]+\.efi" in stage
    kas = _read("lab/final/kaspoof.ps1")
    assert "mountvol.exe S:" not in kas
    assert "function Mount-Esp" in kas
    assert "function Dismount-Esp" in kas
    assert "mountvol.exe ($l + ':') /s" in kas
    assert "function Get-FwBootState" in kas
    assert "function ConvertTo-BcdFields" in kas
    assert "function Get-BcdGuidValues" in kas
    # VSS shadow count locale fallback accepts GUID brace pattern.
    assert "Shadow Copy ID:" in kas
    assert "9a-fA-F" in kas
    assert "-notmatch 'Volume'" in kas


def test_release_version_and_notes_4520() -> None:
    build = _read("lab/final/build-release.ps1")
    verify = _read("lab/final/verify-reproducible-build.ps1")
    assert "[string]$Version = '5.0.1'" in build
    assert "[string]$Version = '5.0.1'" in verify
    assert "V4.5.20:" in build
    roadmap = _read("docs/v2-roadmap.md")
    release = _read("docs/release-steps.md")
    assert "4.5.20" in roadmap and "4.5.20" in release
    assert "volume GUID" in roadmap or "volume GUID" in release.lower()
    assert "seed contract" in roadmap.lower()
    readme = _read("lab/driver/byovd/README.md")
    assert "V4.5.20" in readme
    assert "ProtocolTypeNvme=3" in readme
