from __future__ import annotations

from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def _read(rel: str) -> str:
    return (ROOT / rel).read_text(encoding="utf-8")


def test_cfgctl_tpm_attestation_cache_and_file_journal_contract() -> None:
    cpp = _read("lab/CfgCtl.cpp")
    for token in (
        "kTpmAdminKey",
        "kTpmAdminCacheValueNames",
        "kTpmAdminCacheTreeNames",
        "SRKPub",
        "WindowsAIKPub",
        "PlatformQuoteKeys",
        "IntermediateCACertStore",
        "kTpmMeasuredBootLogDir",
        "C:\\\\Windows\\\\Logs\\\\MeasuredBoot",
        "RecKind::File",
        "struct FileChange",
        "AddTpmMeasuredBootLogPlan",
        "ScrubTpmMeasuredBootLogs",
        "IsTpmAdminCacheValueName",
        "IsTpmAdminCacheTreeName",
        "IsTpmSensitiveFilePath",
        "admin_caches_scrubbed=",
        "measured_logs_scrubbed=",
        "tpm_admin_values_removed=",
        "tpm_admin_trees_removed=",
        "tpm_measured_logs_removed=",
        "tpm measured log file journaled",
        "tpm measured log file journal roundtrip",
        "tpm legacy file journal inference active",
        "tpm admin cache values listed",
        "tpm admin cache trees listed",
        "tpm measured log path allowlist",
    ):
        assert token in cpp, token
    # TPM operations remain cache/file-only: no TPM/TBS/NCrypt/Hello/BitLocker mutation APIs.
    for forbidden in (
        "Tbsi_",
        "Tpm2_",
        "NCrypt",
        "Clear-Tpm",
        "Disable-Tpm",
        "TpmClear",
    ):
        assert forbidden not in cpp, forbidden
    # File journal records are opaque-DPAPI journaled and restore the original bytes.
    assert 'if (rec.kind == RecKind::File)' in cpp
    assert 'if (f[0] == "file")' in cpp
    assert 'WriteFileBytesFlushed(rec.a, rec.data)' in cpp


def test_uefi_tpm_hide_acpi_and_smbios_type43_contract() -> None:
    src = _read("lab/uefi/OemCfgUefi.c")
    for token in (
        "gAcpi20Guid",
        "gAcpi10Guid",
        "acpi_strip_tpm2",
        "acpi_strip_tpm2_impl",
        "hide_tpm2_acpi",
        "tpm=hide",
        "g_tpm_hide",
        "TPM2",
        "TCPA",
        "drop_t43",
        "type == 43",
        "tpm2_hide=stripped removed=",
        "tpm2_hide=no_tpm2_acpi_table",
        "tpm2_hide=skipped",
        "acpi_fix_checksum",
    ):
        assert token in src, token
    # Patch copy only; firmware is never written, and probe/restore boots omit tpm=hide.
    assert "InstallConfigurationTable(&gAcpi20Guid" in src
    assert "InstallConfigurationTable(&gAcpi10Guid" in src
    assert "g_tpm_hide = 1;" in src


def test_tpm_hide_staging_and_kaspoof_opt_in_wiring() -> None:
    stage = _read("lab/uefi/stage-uefi.ps1")
    for token in (
        "[ValidateSet('', 'hide')][string]$Tpm = ''",
        "tpm=hide",
        "Get-BitLockerVolume",
        "refusing -Tpm hide: BitLocker protection is On",
        "tpm_hide_bitlocker_probe=unavailable",
    ):
        assert token in stage, token
    kas = _read("lab/final/kaspoof.ps1")
    for token in (
        "[switch]$HideTpm",
        "HideTpm:$HideTpm",
        "if ($HideTpm)",
        "refusing -HideTpm: BitLocker protection is On",
        "-Tpm', 'hide",
        "tpm=hide",
        "Get-SmbiosConfig",
        "if ($l -match '^tpm=(.*)$')",
        "$newTpm",
        "uefi_hide=",
        "admin_cache_entries=",
        "measured_logs=",
    ):
        assert token in kas, token
    # Restore/probe staging does not pass -Tpm hide and clears config tpm line.
    restore = kas[kas.index("function Invoke-RestoreOriginals") :]
    assert "-File $stageUefi -Mode 'probe' -NoReport" in restore
    assert "Set-SmbiosConfig -newMode 'probe' -newSeed ''" in restore


def test_tpm_diagnostics_expanded_and_docs_record_residuals() -> None:
    cons = _read("lab/consistency-check.ps1")
    for token in (
        "tpm.admin_cache_entries=",
        "tpm.admin_values_cleared",
        "tpm.admin_trees_cleared",
        "tpm.intermediate_ca_cache_cleared",
        "tpm.measured_logs_cleared",
        "measured_logs=",
        "hello_ngc_present=",
        "bitlocker_c=",
        "Get-TpmEndorsementKeyInfo",
        "tpm.live_inventory=",
        "nv_ek_copy=hardware_firmware_residual",
        "srkpub_present=",
        "windowsaikpub_present=",
        "platformquotekeys_present=",
        "attest.requirements=secure_boot=",
        "acpi_tpm2=",
        "acpi_dmar=",
        "acpi_ivrs=",
        "EAC/FACEIT/Ricochet/ACE",
        "Vanguard/EA",
        "IOMMU/VBS/HVCI",
        "tpm2_present=",
        "dmar_present=",
        "ivrs_present=",
    ):
        assert token in cons, token
    audit = _read("lab/uefi-audit.ps1")
    for token in (
        "admin_values:",
        "admin_trees:",
        "intermediate_ca:",
        "measured_logs:",
        "hello_ngc_present:",
        "acpi.flags=",
        "Get-TpmEndorsementKeyInfo",
        "ek_live_probe:",
        "nv_ek_copy:hardware_firmware_residual",
        "attest=secure_boot:",
        "EAC/FACEIT/Ricochet/ACE",
    ):
        assert token in audit, token
    kas = _read("lab/final/kaspoof.ps1")
    for token in (
        "Get-AttestationSummary",
        "attest   : secure_boot=",
        "attest_secure_boot=",
        "unverified_firmware",
        "EAC/FACEIT/Ricochet/ACE",
        "Vanguard/EA",
        "IOMMU/VBS/HVCI",
        "hardware/attestation requirements are not spoofed",
    ):
        assert token in kas, token
    for rel in ("docs/release-steps.md", "docs/v2-roadmap.md", "lab/driver/byovd/README.md"):
        text = _read(rel)
        low = text.lower()
        assert "tpm=hide" in low or "-hidetpm" in low, rel
        assert "s-rkpub" not in low and "srkpub" in low, rel
        assert "intermediatecacertstore" in low, rel
        assert "measuredboot" in low, rel
        assert "s-rkpub" not in low and "windowsaikpub" in low, rel
        assert "platformquotekeys" in low, rel
        assert "residual" in low, rel
        assert "bitlocker" in low, rel
        assert "windows hello" in low, rel
        assert "uefi" in low, rel
        assert "hwid-privacy" in low, rel
        assert "faceit" in low, rel
        assert "ricochet" in low and "eac" in low, rel
        assert "vanguard" in low and "iommu" in low, rel
        assert "nvram" in low, rel
        assert "fabricated" in low, rel
        assert "sha-256" in low or "sha-8" in low, rel
        assert "secure boot" in low, rel
