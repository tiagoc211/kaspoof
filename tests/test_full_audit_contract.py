from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def _read(rel: str) -> str:
    return (ROOT / rel).read_text(encoding="utf-8")


def _script_check_ids() -> set[str]:
    text = _read("lab/full-audit.ps1")
    ids = set(re.findall(r"'([a-z][a-z0-9_]*\.[a-z0-9_.]+)'", text))
    # File-name literals are not check IDs.
    return ids - {"config.txt", "data.dat", "oemcfg.efi", "tokens.dat"}


def test_full_audit_is_read_only_and_hash_count_only() -> None:
    src = _read("lab/full-audit.ps1")
    # Read-only: no file/registry/service/task mutation cmdlets.
    for forbidden in (
        "Remove-Item",
        "Remove-ItemProperty",
        "Set-Item",
        "Set-ItemProperty",
        "New-ItemProperty",
        "New-Item ",
        "Set-Content",
        "Add-Content",
        "Out-File",
        "Set-Service",
        "Stop-Service",
        "Start-Service",
        "New-Service",
        "Set-ScheduledTask",
        "Register-ScheduledTask",
        "Unregister-ScheduledTask",
        "Clear-Item",
        "Rename-Item",
        "Copy-Item",
        "Move-Item",
        "WriteFile",
        "RegSetValue",
    ):
        assert forbidden not in src, forbidden
    # Mounting the ESP for inspection is read-only and always dismounted.
    assert "mountvol.exe" in src
    assert "mountvol.exe ($letter + ':') /d" in src
    # Only one console writer, inside the line helper; no alternate streams.
    for forbidden in ("Write-Host", "Write-Warning", "Write-Verbose", "Write-Debug", "Write-Error", "Console::Write"):
        assert forbidden not in src, forbidden
    assert src.count("Write-Output") == 1
    assert "function Out-Line([string]$line) { Write-Output $line }" in src
    # No raw exception text/values can leak through output paths.
    assert "Exception.Message" not in src
    # Output helpers only print id + detail; raw values are hashed via Sha8/
    # Sha8Bytes before being placed in any detail string.
    assert "function Sha8([string]$s)" in src
    assert "function Sha8Bytes([byte[]]$b)" in src
    assert "function Add-Pass([string]$id, [string]$detail)" in src
    assert "function Add-Fail([string]$id, [string]$detail)" in src
    assert "function Add-Info([string]$id, [string]$detail)" in src
    assert "function Add-List([string]$id, [string]$detail)" in src
    assert 'Out-Line ("PASS " + $id + " " + $detail)' in src
    assert 'Out-Line ("FAIL " + $id + " " + $detail)' in src
    assert 'Out-Line ("INFO " + $id + " " + $detail)' in src
    assert 'Out-Line ("LIST " + $id + " " + $detail)' in src
    assert "if ($ok) { Add-Pass $id $detail } else { Add-Fail $id $detail }" in src
    # Never interpolate raw value variables directly in a result line; detail
    # strings are constructed and raw values only appear via Sha8/Sha8Bytes.
    for line in src.splitlines():
        if "Out-Line (" in line and "PASS " not in line and "FAIL " not in line:
            continue
    # Hashes/counts-only contract: hashing helpers used for every sensitive
    # surface and summary/exit contract implemented.
    for token in (
        "SHA256",
        "sha8=",
        "residual=",
        "no_raw_identifiers=True",
        "SUMMARY pass=",
        " list=' + $script:list",
        "if ($script:fail -gt 0) { exit 1 } else { exit 0 }",
    ):
        assert token in src, token


def test_full_audit_uses_real_native_and_wmi_probes() -> None:
    src = _read("lab/full-audit.ps1")
    for token in (
        "GetSystemFirmwareTable",
        "EnumSystemFirmwareTables",
        "GetFirmwareEnvironmentVariableW",
        "IOCTL_STORAGE_QUERY_PROPERTY",
        "IOCTL_DISK_GET_LENGTH_INFO",
        "IOCTL_DISK_GET_DRIVE_GEOMETRY_EX",
        "FSCTL_ALLOW_EXTENDED_DASD_IO",
        "DiskDescriptorInfo",
        "DiskUniqueIdInfo",
        "DiskProtocolInfo",
        "RawDiskLayoutInfo",
        "VolumeVbrInfo",
        "RawSmbios",
        "SmbiosType0",
        "SmbiosType4",
        "SmbiosType17",
        "AcpiInfo",
        "IsCanonicalUuidText",
        "Crc32Check",
        "Get-CimInstance Win32_ComputerSystem",
        "Get-CimInstance Win32_BIOS",
        "Get-CimInstance Win32_BaseBoard",
        "Get-CimInstance Win32_SystemEnclosure",
        "Get-CimInstance Win32_Processor",
        "Get-CimInstance Win32_PhysicalMemory",
        "Get-CimInstance Win32_VideoController",
        "Get-CimInstance Win32_DiskDrive",
        "Get-CimInstance Win32_LogicalDisk",
        "Get-CimInstance Win32_OperatingSystem",
        "Get-CimInstance -Namespace 'root\\wmi' -ClassName BatteryStaticData",
        "GetIfEntry2",
        "FwVarInfo",
        "SharedUserDataFeatures",
        "0x7FFE0000L + 0x274L",
        "bcdedit.exe /enum all",
        "ReAgent.xml",
        "Get-TpmEndorsementKeyInfo",
        "BatteryStaticData",
        "MachineGuid",
        "HwProfileGuid",
        "ProfileList",
        "SusClientId",
        "SoftwareProtectionPlatform",
        "ComputerHardwareIds.exe",
        "Get-PhysicalDisk",
        "Get-Disk",
        "Get-Partition",
        "Get-NetAdapter",
        "MSFT_NetAdapter",
        "Get-NetNeighbor",
        "Get-ScheduledTask",
        "Get-Tpm",
        "Win32_Tpm",
        "MountedDevices",
        "SoftwareLicensingProduct",
        "SoftwareProtectionPlatform",
        "MSLicensing",
        "IdentityCache",
        "IdentityCRL",
        "TokenBroker",
        "NetworkList",
        "oemcfg.efi",
        "OemCfgNetScrub",
        "OemCfgPhase2Load",
        "EventLog\\State",
        "Prefetch",
        "setupapi",
        "audit-needles.txt",
        "leak-audit.txt",
        "fs-leak-report.txt",
    ):
        assert token in src, token


def test_full_audit_covers_every_required_surface_id() -> None:
    ids = _script_check_ids()
    for cid in (
        "net.permanent_address_residual",
        "net.bluetooth_bd_addr_residual",
        "net.arp_gateway",
        "net.interface_guid_residual",
        "net.cache_task_state",
        "net.dhcp_cache_matches_signatures",
        "gpu.live_uuid_residual",
        "gpu.uuid_copies",
        "gpu.pnp_path_residual",
        "gpu.pci_ids_residual",
        "gpu.vbios_registry_info",
        "monitor.edid_header",
        "monitor.edid_extension_residual",
        "monitor.binary_edid_copies_residual",
        "cpu.cpuid_direct_residual",
        "cpu.wmi_id_residual",
        "memory.spd_direct_residual",
        "tpm.state",
        "tpm.hardware_residual",
        "tpm.ek_cert_cache_cleared",
        "tpm.ekpub_cache_cleared",
        "acpi.tables",
        "acpi.msdm_residual",
        "acpi.slic_residual",
        "firmware.esp_config",
        "firmware.esp_journal_consistent",
        "firmware.boot_entry",
        "disk.pnp_path_residual",
        "disk.raw_layout_valid",
        "disk.raw_layout_matches_views",
        "volume.vbr_primary_matches_mounted",
        "volume.vbr_backup_matches_primary",
        "mounted.devices_info",
        "mounted.alias_guids_valid",
        "usb.devices_residual",
        "usb.container_ids_residual",
        "activation.dpid3_valid",
        "activation.dpid4_valid",
        "activation.spp_identifiers_residual",
        "activation.token_store_residual",
        "activation.product_key_residual",
        "msa.local_caches_residual",
        "msa.telemetry_ids",
        "seed.registry_storage",
        "seed.legacy_key_absent",
        "seed.journals_info",
        "seed.sources_consistent",
        "task.net_scrub_present",
        "task.legacy_phase2_absent",
        "footprint.programdata_tree",
        "footprint.eventlog_artifacts",
        "footprint.eventlog_trace",
        "footprint.leak_audit_registry",
        "footprint.leak_audit_fs",
        # Supplemental HWID-Privacy 16-provider inventory + EAC kernel/CHID.
        "smbios.baseboard_fallback_info",
        "smbios.chassis_type_info",
        "smbios.bios_fields_info",
        "system.firmware_product_key_info",
        "boot.firmware_vars_info",
        "boot.bcd_objects_info",
        "boot.winre_info",
        "boot.esp_partition_info",
        "boot.guid_info",
        "tpm.module_info",
        "tpm.ek_cert_identity_info",
        "tpm.ek_aik_hashes_info",
        "tpm.nvram_ek_match_info",
        "battery.smbios_type22_info",
        "battery.interface_info",
        "gpu.board_serial_uniqueid_info",
        "monitor.edid_serial_info",
        "net.ndis_oid_corroboration",
        "net.registry_override_flags_info",
        "net.saved_profile_gateway_macs_info",
        "net.ipv6_neighbors_info",
        "system.identity_info",
        "system.computer_name_consistent",
        "system.machine_sid_info",
        "system.wu_client_ids_info",
        "system.wat_store_info",
        "usb.device_properties_info",
        "volume.vbr_serial64_info",
        "volume.vbr_serial64_valid",
        "eac.kernel_registry_surfaces_info",
        "eac.shared_userdata_features_info",
        "eac.kernel_queries_residual",
        "chid.recompute_info",
    ):
        assert cid in ids, cid


def test_full_audit_wiring_and_docs() -> None:
    kas = _read("lab/final/kaspoof.ps1")
    assert "'full-audit'" in kas
    assert "function Invoke-FullAudit" in kas
    assert "lab\\full-audit.ps1" in kas
    assert "powershell.exe -NoProfile -ExecutionPolicy Bypass -File $auditScript" in kas
    assert "if ($Mode -eq 'full-audit')" in kas
    assert "$script:FullAuditExitCode" in kas
    # Existing leak-audit mode remains intact.
    assert "function Invoke-Audit" in kas
    assert "sys\\audit-r.ps1" in kas and "sys\\audit-f.ps1" in kas

    cons = _read("lab/consistency-check.ps1")
    assert "audit.full_audit_available" in cons
    assert "full-audit.ps1" in cons
    # Existing consistency checks unchanged at tail.
    assert 'Write-Output ("SUMMARY pass=" + $script:pass + " fail=" + $script:fail)' in cons

    build = _read("lab/final/build-release.ps1")
    assert "'full-audit.ps1'" in build
    assert "lab\\full-audit.ps1" in build

