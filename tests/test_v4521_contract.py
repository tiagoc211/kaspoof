from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def _read(rel: str) -> str:
    return (ROOT / rel).read_text(encoding="utf-8")


def _stats_fields(text: str) -> list[str]:
    match = re.search(r"typedef struct _OEMCFG_STATS \{(.*?)\}\s*OEMCFG_STATS", text, re.S)
    assert match, "OEMCFG_STATS struct not found"
    body = match.group(1)
    fields: list[str] = []
    for m in re.finditer(r"\b(?:ULONG|uint32_t)\s+(\w+)(?:\[\s*\d+\s*\])?\s*;", body):
        fields.append(m.group(1))
    return fields


def test_driver_dynamic_attach_architecture_v2() -> None:
    src = _read("lab/driver/OemCfgFilter.c")
    # PnP disk interface notification with existing interfaces + cleanup.
    assert "IoRegisterPlugPlayNotification" in src
    assert "IoUnregisterPlugPlayNotification" in src
    assert "EventCategoryDeviceInterfaceChange" in src
    assert "PNPNOTIFY_DEVICE_INTERFACE_INCLUDE_EXISTING_INTERFACES" in src
    assert "0x53f56307u" in src  # GUID_DEVINTERFACE_DISK value
    assert "0xcb3a4004u" in src and "0x46f0u" in src and "0x00609713053f" not in src
    assert "0xb0, 0x8f, 0x00, 0x60, 0x97, 0x13, 0x05, 0x3f" in src
    # Bounded initial scan above legacy 63 and fallback safety scan.
    assert re.search(r"#define\s+OEMCFG_DISK_SCAN_LIMIT\s+256u", src)
    assert re.search(r"#define\s+OEMCFG_DISK_SAFETY_SCAN_LIMIT\s+64u", src)
    assert "OemCfgFilterScanDisks(DriverObject, OEMCFG_DISK_SCAN_LIMIT" in src
    assert "OemCfgFilterScanDisks" in src
    # Dedupe tracker / name parser helpers and host-test vectors.
    assert "OemCfgFilterParseHarddiskName" in src
    assert "OemCfgFilterTrackerInit" in src
    assert "OemCfgFilterTrackerFindTarget" in src
    assert "OemCfgFilterTrackerFindFilter" in src
    assert "OemCfgFilterTrackerAdd" in src
    assert "OemCfgFilterTrackerRemoveFilter" in src
    assert "OemCfgFilterRetryDue" in src
    assert "OemCfgFilterRetryWorker" in src
    assert "OemCfgFilterRetryDpc" in src
    assert "OemCfgFilterPnpNotify" in src
    assert "OemCfgFilterScanDisks(g_DriverObject, OEMCFG_DISK_SCAN_LIMIT, OEMCFG_ATTACH_SRC_PNP)" in src
    assert "KeSetTimerEx" in src and "KeCancelTimer" in src
    assert "IoAllocateWorkItem" in src and "IoQueueWorkItem" in src and "IoFreeWorkItem" in src
    assert "OemCfgFilterUnload" in src
    assert "DriverObject->DriverUnload = OemCfgFilterUnload" in src
    assert "g_AttachTracker.Count >= OEMCFG_ATTACH_TRACK_MAX" in src
    # Spaceport initial attach + late retry.
    assert 'L"\\\\Device\\\\spaceport"' in src
    assert 'L"\\\\??\\\\spaceport"' in src
    assert "spaceport_retries" in src
    # Stats extension preserves prefix semantics.
    assert "protocol_cmd_requests" in src and "protocol_cmd_patched" in src
    assert "scsi_ata_patched" in src and "vpd89_patched" in src


def test_driver_protocol_command_and_passthrough_coverage() -> None:
    src = _read("lab/driver/OemCfgFilter.c")
    # Verified CTL_CODE value and struct offsets (Command at +80).
    assert re.search(r"#define\s+OEMCFG_IOCTL_STORAGE_PROTOCOL_CMD\s+0x002DD3C0u", src)
    assert re.search(r"#define\s+OEMCFG_SPC_BASE_SIZE\s+80u", src)
    assert "OemCfgFilterPatchProtocolCommand" in src
    assert "OEMCFG_SPC_STATUS_SUCCESS" in src
    assert "if (retStatus != OEMCFG_SPC_STATUS_SUCCESS) return 0;" in src
    assert "OemCfgFilterPatchNvmeIdentify(b + dataOff" in src
    assert "OemCfgFilterPatchNvmeIdentifyNamespace(b + dataOff" in src
    assert "OEMCFG_NVME_OPC_IDENTIFY" in src
    assert "OEMCFG_SPC_CMD_NVME_ADMIN" in src
    assert "OEMCFG_SPC_OFF_RETURN" in src
    assert "OEMCFG_SPC_OFF_DATA_IN_LEN" in src
    assert "OEMCFG_SPC_OFF_DATA_IN_OFF" in src
    assert "OEMCFG_PATCH_PROTOCOL_CMD" in src
    assert "code == OEMCFG_IOCTL_STORAGE_PROTOCOL_CMD" in src
    # SAT ATA PASS-THROUGH 0x85/0xA1 IDENTIFY and VPD 0x89.
    assert "OemCfgFilterIsScsiAtaIdentify" in src
    assert "OemCfgFilterPatchScsiAtaPassthrough" in src
    assert "OemCfgFilterPatchScsiCommand" in src
    assert "cdbLen >= 16 && cdb[0] == 0x85" in src
    assert "cdbLen >= 12 && cdb[0] == 0xA1" in src
    assert "cdb[14]" in src and "cdb[9]" in src
    assert "OemCfgFilterPatchAtaIdentify(d + 60, 512)" in src
    assert "page == 0x89" in src
    assert "d[56] == 0xEC || d[56] == 0xA1" in src
    # Existing paths remain present (no regression removal).
    assert "OemCfgFilterPatchProtocolSpecific" in src
    assert "OemCfgFilterPatchSpaceport" in src
    assert "OemCfgFilterPatchRawDiskRead" in src
    assert "OemCfgFilterPatchDiskLayout" in src
    assert "OemCfgFilterPatchPartitionInfo" in src
    assert 'OemCfgFilterWriteSerialField((char *)d + 4, pageLen' in src


def test_host_vectors_cover_new_parsers() -> None:
    vec = _read("tests/test_driver_vectors.c")
    for token in (
        "test_dynamic_attach_helpers",
        "test_storage_protocol_command",
        "test_scsi_ata_and_vpd89",
        "OemCfgFilterParseHarddiskName",
        "OemCfgFilterTrackerAdd",
        "OemCfgFilterRetryDue",
        "OemCfgFilterPatchProtocolCommand",
        "OemCfgFilterPatchScsiCommand",
        "OemCfgFilterIsScsiAtaIdentify",
        "OEMCFG_SCSI_PATCH_VPD89",
        "protocol command wrong version rejected",
        "protocol command pending return status rejected",
        "protocol command error return status rejected",
        "protocol command zero namespace fields preserved",
        "sat16 data-out rejected",
        "vpd89 short page rejected",
    ):
        assert token in vec, token


def test_stats_structs_match_between_driver_and_loader() -> None:
    driver = _read("lab/driver/OemCfgFilter.c")
    loader = _read("lab/driver/byovd/OemCfgLoader.cpp")
    dfields = _stats_fields(driver)
    lfields = _stats_fields(loader)
    assert dfields == lfields
    # Existing fields/order preserved as prefix.
    assert dfields[:20] == [
        "magic",
        "total_dev_control",
        "storage_query",
        "prop_device",
        "prop_unique_id",
        "prop_device_id",
        "prop_protocol",
        "patch_requests",
        "patch_completed",
        "code_count",
        "last_codes",
        "attached_count",
        "detached",
        "prop_count",
        "prop_ids",
        "prop_qtypes",
        "spaceport_attached",
        "spaceport_drive_info",
        "spaceport_drive_list",
        "spaceport_patched",
    ]
    for field in (
        "spaceport_attached",
        "spaceport_drive_info",
        "spaceport_drive_list",
        "spaceport_patched",
        "attach_attempts",
        "attach_duplicates",
        "attach_failed",
        "attached_dynamic",
        "attached_pnp",
        "attached_retry",
        "pnp_notify_registered",
        "pnp_notify_events",
        "spaceport_retries",
        "protocol_cmd_requests",
        "protocol_cmd_patched",
        "scsi_ata_patched",
        "vpd89_patched",
    ):
        assert field in dfields
    # Loader prints new counters and preserves existing stats tokens.
    stats_start = loader.index('if (cmd == L"stats")')
    stats_block = loader[stats_start : loader.index('if (cmd == L"unload"', stats_start)]
    for token in (
        "spaceport_attached=%u spaceport_info=%u spaceport_list=%u spaceport_patched=%u",
        "attached_dynamic=%u",
        "attached_pnp=%u",
        "attached_retry=%u",
        "attach_attempts=%u",
        "attach_duplicates=%u",
        "attach_failed=%u",
        "pnp_notify_registered=%u",
        "pnp_notify_events=%u",
        "spaceport_retries=%u",
        "protocol_cmd_requests=%u",
        "protocol_cmd_patched=%u",
        "scsi_ata_patched=%u",
        "vpd89_patched=%u",
    ):
        assert token in stats_block, token


def test_v4521_version_docs_and_release_notes() -> None:
    build = _read("lab/final/build-release.ps1")
    verify = _read("lab/final/verify-reproducible-build.ps1")
    assert "[string]$Version = '4.5.24'" in build
    assert "[string]$Version = '4.5.24'" in verify
    assert "V4.5.21:" in build
    roadmap = _read("docs/v2-roadmap.md")
    release = _read("docs/release-steps.md")
    readme = _read("lab/driver/byovd/README.md")
    for text in (roadmap, release, readme):
        lowered = text.lower()
        assert "4.5.21" in lowered
    assert "storage filter architecture v2" in roadmap.lower()
    assert "GUID_DEVINTERFACE_DISK" in roadmap
    assert "IOCTL_STORAGE_PROTOCOL_COMMAND" in roadmap
    assert "VPD" in roadmap and "0x89" in roadmap
    assert "V4.5.21 host-side tests" in release
    assert "V4.5.21 Windows" in release and "validated" in release.lower()
    assert "CB3A4004-46F0-11D0-B08F-00609713053F" in roadmap
    assert "STORAGE_PROTOCOL_STATUS_SUCCESS" in readme
    assert "storage filter architecture v2" in readme.lower()
    assert "GUID_DEVINTERFACE_DISK" in readme
    assert "IOCTL_STORAGE_PROTOCOL_COMMAND" in readme
    assert "0x002DD3C0" in readme
    assert "vpd89_patched" in readme
    # Two-phase / unsigned BYOVD architecture unchanged.
    assert "two-phase" in readme.lower()
    assert "signing" in roadmap.lower() or "unsigned" in readme.lower()
