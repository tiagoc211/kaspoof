from __future__ import annotations

from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def _read(rel: str) -> str:
    return (ROOT / rel).read_text(encoding="utf-8")


def test_uefi_acpi_implementation_contract() -> None:
    src = _read("lab/uefi/OemCfgUefi.c")
    for token in (
        "hwidlab/acpi/v1/",
        "acpi_patch_build(",
        "acpi_verify_built(",
        "acpi_rsdp_parse(",
        "acpi_plan_build(",
        "acpi_msdm_patch(",
        "acpi_msdm_key_valid(",
        "acpi_aml_pnp_patch(",
        "acpi_header_identity_patch(",
        "acpi_msdm_key_derive(",
        "kPkLetters",
        "kPkDigits",
        "ACPI_MAX_TABLES",
        "ACPI_MAX_TOTAL_LEN",
        "gAcpi20Guid",
        "gAcpi10Guid",
        "InstallConfigurationTable(&gAcpi20Guid, new_rsdp)",
        "InstallConfigurationTable(&gAcpi10Guid, new_rsdp)",
        "InstallConfigurationTable(&gAcpi20Guid, rsdp20)",
        "original namespace",
        "g_acpi = 1;",
        "g_acpi_msdm = 1;",
        "g_acpi_pnp = 1;",
        "_HID",
        "_CID",
        "0x0D",
        "FACP",
        "MSDM",
        "SLIC",
        "XSDT",
        "RSDT",
        "DSDT",
        "acpi_verify_built(ws, res)",
        "res.validation_ok",
        "OCF1",
        "bootres.dat",
        "kCfgKey",
        "OCF1",
        "acpi: ",
        "run_acpi_patch(ST, seed)",
        "result=OK (patched SMBIOS+ACPI tables installed)",
        "sync_system_uuid_nvram(ST, 1)",
        "sync_system_uuid_nvram(ST, 0)",
        "RUNTIME_SERVICES",
        "gEfiGlobalVariableGuid",
        "GetVariable",
        "SetVariable",
        "uuid_prepare_nvram",
        "uuid_le_to_std_bytes",
        "hex16_parse",
        "config_append_orig_nvram",
        "orig_nvram=",
        "orig_nvram_layout=",
        "nvram_systemuuid=",
        "nvram_backup=",
        "nvram=",
        "orig_nvram_absent",
    ):
        assert token in src, token
    # New SMBIOS identity gaps covered.
    for token in (
        "battery-manufacturer",
        "battery-device",
        "oob-manufacturer",
        "power-supply-manufacturer",
        "power-supply-serial",
        "power-supply-asset",
        "power-supply-part",
        "power-supply-revision",
        "tpm-description",
        "tpm-oem",
        "patch_optional_dword(",
    ):
        assert token in src, token
    # No plaintext seed or raw identifier logging in report output.
    assert 'r_s("seed="); r_s(seed)' not in src
    assert 'r_s("seed_present=")' in src
    assert "r_uuid_le" not in src
    assert "value updated" in src
    assert "updated (len " in src
    # Old residual statement removed from current source comments.
    assert "ACPI tables (MSDM, DSDT/SSDT, FADT OEM IDs) are NOT modified here" not in src
    assert "A network boot" not in src


def test_stage_uefi_neutral_footprint_and_secure_boot_contract() -> None:
    stage = _read("lab/uefi/stage-uefi.ps1")
    for token in (
        "OCF1",
        "seed_present=",
        "fwcfg.dat",
        "seedv2=",
        "orig_nvram=",
        "orig_nvram_layout=",
    ):
        assert token in stage, token
    # Never print the raw config/seed or boot-entry GUIDs.
    assert 'Write-Output ("config: " + $cfg' not in stage
    assert "& bcdedit.exe /enum $id" not in stage
    assert "Write-Output (\"entry: \" + $id" not in stage
    assert "\n$fwMgr2\n" not in stage
    # Existing safety/idempotence contracts remain.
    assert "if ($Seed -ne '') { $cfg += \"seedv2=\" + (Protect-SeedToken $Seed) + \"`r`n\" }" in stage
    assert "if ($Mode -eq 'patch' -and -not $Seed)" in stage
    assert "mountvol.exe ($l + ':') /s" in stage
    assert "mountvol S:" not in stage
    assert "function Get-FwMgrState" in stage
    assert "function ConvertTo-BcdFields" in stage


def test_kaspoof_config_decoder_and_restore_contract() -> None:
    kas = _read("lab/final/kaspoof.ps1")
    for token in (
        "OCF1",
        "seed_present=",
        "orig_nvram=",
        "orig_nvram_layout=",
    ):
        assert token in kas, token
    # Status/plan never print raw seeds.
    for line in kas.splitlines():
        if "Write-Output" in line or "$L.Add(" in line:
            assert "seed=' + $(if (" not in line, line
            assert "seed=' + $useSeed" not in line
    assert "$L.Add('smbios   : mode=' + $smbMode + ' seed_present=' + [bool]$smbSeed)" in kas
    assert "$L.Add('plan_4=SMBIOS ESP config -> mode=patch seedv2=token" in kas


def test_collect_audit_consistency_contract() -> None:
    collect = _read("lab/uefi/collect-uefi.ps1")
    for token in (
        "EFI\\Microsoft\\Boot",
        "bootres.dat",
        "OCF1",
        "seed_present=",
    ):
        assert token in collect, token
    assert "Get-Content -Raw $cfg" not in collect
    assert "--- config.txt ---" not in collect
    audit = _read("lab/uefi-audit.ps1")
    for token in (
    ):
        assert token in audit, token
    cons = _read("lab/consistency-check.ps1")
    for token in ("public static string AcpiAudit()", "GetSystemFirmwareTable(0x41435049, id, b, sz)",
                  "oemids_sha8=", "msdm_key_shape=", "checks_bad=", "oemid_set="):
        assert token in cons, token
    section = cons[
        cons.index("# ---------- ACPI / MSDM and mssmbios cache audit"):
        cons.index("# ---------- OEM (HP) copies vs SMBIOS")
    ]
    for token in (
    ):
        assert token in section, token
    for token in ("tpm.ek_cache_vs_live", "cache_matches_live=", "firmware_tpm_ek_nv_copy_vs_registry_cache"):
        assert token in cons, token


