from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def _read(rel: str) -> str:
    return (ROOT / rel).read_text(encoding="utf-8")


def test_driver_disk_volume_full_runtime_sources() -> None:
    src = _read("lab/driver/OemCfgFilter.c")
    # Buffered + chained-MDL raw read support and cached GPT partial/array views.
    for token in (
        "OemCfgFilterPatchRawDiskReadKeyed",
        "OemCfgFilterPatchRawDiskReadSegments",
        "OemCfgFilterPatchRawDiskReadSegmentsKeyed",
        "OemCfgFilterPatchGptEntryRange",
        "OemCfgFilterRawCacheReset",
        "OemCfgFilterRawCacheFind",
        "OEMCFG_RAW_CACHE_MAX",
        "HeaderUncachedServed",
        "HaveDerivedCrc",
        "DerivedArrayCrc",
        "raw_reads_buffered",
        "raw_reads_chained",
        "raw_reads_skipped",
        "raw_reads_patched",
        "gpt_cache_hits",
        "DO_BUFFERED_IO",
        "IRP_PAGING_IO | IRP_SYNCHRONOUS_PAGING_IO",
        "Irp->MdlAddress->Next",
        "MmGetSystemAddressForMdlSafe",
        "ExAllocatePool2(POOL_FLAG_NON_PAGED, len, 'rawH')",
    ):
        assert token in src, token
    # Spaceport code sets/guid tokens, ATA WWN, ATA ProtocolSpecific, NVMe OUI.
    for token in (
        "OemCfgFilterPatchUtf16Runs",
        "OemCfgFilterDeriveGuidToken",
        "spaceport_id_entries",
        "codeSet == 2 || codeSet == 3",
        "codeSet == 4",
        "ata_wwwn_patched",
        "nvme_ieee_patched",
        "OemCfgFilterDeriveOui",
        "Length >= 4096",
        "proto != OEMCFG_PROTOCOL_NVME && proto != OEMCFG_PROTOCOL_ATA",
        "if (dataLen >= 512) OemCfgFilterPatchAtaIdentify(b + start, 512);",
        "World Wide Name",
    ):
        assert token in src, token
    # GPT CRC correctness remains enforced in the cached/partial paths.
    assert "OemCfgFilterWr32(buf + pos + 16, OemCfgFilterGptHeaderCrc(buf + pos, hsz));" in src
    assert "OemCfgFilterCrc32(buf + (ULONG)rel, (ULONG)total)" in src


def test_driver_vectors_cover_new_disk_volume_surfaces() -> None:
    vec = _read("tests/test_driver_vectors.c")
    for token in (
        "test_spaceport_and_identifier_codesets",
        "test_ata_wwn_nvme_ieee_and_protocol_ata",
        "test_raw_read_cache_partial_chained_and_buffered",
        "spaceport codeset2 ascii identifier derived",
        "spaceport codeset3 utf8 token derived",
        "spaceport codeset4 utf16 identifier derived",
        "spaceport guid token patched",
        "ata identify wwn derived preserving NAA type",
        "protocol specific ata identify serial derived",
        "nvme ieee oui derived",
        "raw cached entry-only array patched",
        "raw cached partial entry guid derived",
        "raw chained segments patched",
        "raw buffered contiguous read patched",
        "raw stale guard leaves later standalone array untouched",
    ):
        assert token in vec, token


def test_loader_stats_mirror_new_driver_counters() -> None:
    driver = _read("lab/driver/OemCfgFilter.c")
    loader = _read("lab/driver/byovd/OemCfgLoader.cpp")

    def fields(text: str) -> list[str]:
        match = re.search(r"typedef struct _OEMCFG_STATS \{(.*?)\}\s*OEMCFG_STATS", text, re.S)
        assert match
        return re.findall(r"\b(?:ULONG|uint32_t)\s+(\w+)(?:\[\s*\d+\s*\])?\s*;", match.group(1))

    assert fields(driver) == fields(loader)
    for f in (
        "spaceport_id_entries",
        "raw_reads_patched",
        "raw_reads_buffered",
        "raw_reads_chained",
        "raw_reads_skipped",
        "gpt_cache_hits",
        "ata_wwwn_patched",
        "nvme_ieee_patched",
    ):
        assert f in fields(driver)
        assert f + "=%u" in loader


def test_cfgctl_disk_volume_layers_sources_and_selftest() -> None:
    cpp = _read("lab/CfgCtl.cpp")
    for token in (
        "DerivedStorageSerial",
        "DerivedDiskSignatureBytes",
        "DeriveMountedVolumeBlob",
        "RewriteVolumeGuidsInText",
        "RewriteUsbStoragePath",
        "RewriteStorageIdentityString",
        "RewriteRegValueDataForDiskVolume",
        "ScrubStringValuesInKeyTree",
        "AddStorageServiceEnumPlan",
        "AddStoragePnpKeyScrubPlan",
        "AddContainerIdPlan",
        "AddMountPoints2Plan",
        "ScrubDiskVolumeRegistry",
        "disk_volume_updated",
        "kMountPoints2Suffix",
        "kDeviceContainersKey",
        "kDeviceClassesKey",
        "kDiskInterfaceClassGuid",
        "kVolumeInterfaceClassGuid",
        "kVolumeClassGuid",
        "L\"disk\", L\"partmgr\", L\"EhStorClass\", L\"volsnap\", L\"volmgr\", L\"volmgrx\"",
        "L\"USBSTOR\", L\"UASPStor\"",
        "HKU\\\\",
        "ContainerID",
        "DeviceContainers",
        "MountPoints2",
        "Enum\\\\STORAGE",
        "House",
    ):
        if token == "House":
            continue
        assert token in cpp, token
    # Boot safety: MountedDevices binary blobs are not rewritten in BuildPlan;
    # the alias plan only moves names / keeps data, and helper is pure mapping.
    assert "MountedDevices binary volume IDs are intentionally" in cpp or "intentionally does not" in cpp
    assert "DeriveMountedVolumeBlob" in cpp
    # Selftest vectors for new helpers (no raw identifiers emitted).
    for token in (
        "storage serial pattern mirrors driver golden vector",
        "mounted gpt binary volume id derived coherently",
        "mounted mbr binary volume id derives signature and keeps offset",
        "volume guid rewrite uses mounted alias map",
        "usb storage path model/revision/serial derived",
        "service enum scsi path identity rewritten",
        "registry log path sanitized",
    ):
        assert token in cpp, token
    # AddMountedVolumeAliasPlan feeds the volume-GUID map used by all volume surfaces.
    assert "AddMountedVolumeAliasPlan(plan, seedUtf8, &volumeMap)" in cpp
    assert "diskMap[LowerAscii(dev)] = idn;" in cpp
    assert "RegLogSubkey" in cpp


def test_scripts_consistency_and_arm64_behavior() -> None:
    kas = _read("lab/final/kaspoof.ps1")
    # User-mode disk/volume layers must run on both x64 and ARM64 (no auto skip).
    assert "$applyArgs += '--skip-diskpnp'" not in kas
    assert "$repairApply += '--skip-diskpnp'" not in kas
    assert "plan_3=cfgctl apply --seed-stdin (secret supplied on stdin) (user-mode disk/volume registry layers run on x64 and ARM64)" in kas
    cons = _read("lab/consistency-check.ps1")
    for token in (
        "mounted.alias_names_canonical",
        "mounted.devices volume_alias_names=",
        "binary_ids_boot_safe_preserved=True",
        "storageVolume.friendly_guid_shape",
        "services.disk_volume_enum",
        "mountpoints2.loaded_hives=",
        "containers.containerid_guid_shape",
        "deviceClasses.disk_interface_keys=",
        "pnp_instance_path_residual=True",
        "Enum\\SCSI",
    ):
        assert token in cons, token
    # No raw identifier dumps: consistency reports counts/shapes/hashes only.
    assert "INFO mounted.devices" in cons
    assert "value_copies_scrubbed=True" in cons
    assert "INFO storageVolume.friendly_names=" in cons
    assert "sha8=" in cons[cons.index("services.disk_volume_enum") - 200 : cons.index("services.disk_volume_enum")]


def test_device_map_plausibility_and_supplemental_eac_surfaces() -> None:
    cpp = _read("lab/CfgCtl.cpp")
    for token in (
        "kDeviceMapScsiKey",
        "DeriveDeviceMapValue",
        "AddDeviceMapScsiPlan",
        "ScrubDeviceMapScsiNode",
        "SerialNumber",
        "IsGenericDeviceMapIdentifier",
        "deviceMapSurface",
        "devicemap scsi serial derived with shared serial rule",
        "devicemap generic identifier preserved",
        "devicemap model identifier derived",
        "devicemap blank serial fallback plausible",
    ):
        assert token in cpp, token
    drv = _read("lab/driver/OemCfgFilter.c")
    for token in (
        "serial-fallback",
        "Plausibility rules (EAC/HWID checks)",
        "Blank/zero/NUL-only model",
        "no NUL/control",
        "space-padded",
    ):
        assert token in drv, token
    vec = _read("tests/test_driver_vectors.c")
    for token in (
        "test_plausibility_blank_nvme_ata_and_gpt_crc",
        "blank nvme sn plausible printable non-blank non-zero",
        "blank nvme mn plausible printable non-blank non-zero",
        "blank nvme fr plausible 8-byte token",
        "derived ssd model keeps capacity class and changes model",
        "derived gpt partition guids unique non-zero changed",
        "gpt plausibility header crc valid",
        "gpt plausibility array crc valid",
    ):
        assert token in vec, token
    cons = _read("lab/consistency-check.ps1")
    for token in (
        "devicemap.scsi_values_plausible",
        "INFO devicemap.scsi luns=",
        "cpu.eac_registry_key",
        "INFO bcd.store_accessible=",
        "residual=bcd_store_boot_critical",
    ):
        assert token in cons, token
    for rel in ("docs/v2-roadmap.md", "docs/release-steps.md", "lab/driver/byovd/README.md"):
        low = _read(rel).lower()
        for token in ("devicemap", "eac", "bcd", "plausib", "capacity"):
            assert token in low, (rel, token)


def test_disk_volume_docs_and_release_notes() -> None:
    build = _read("lab/final/build-release.ps1")
    roadmap = _read("docs/v2-roadmap.md")
    release = _read("docs/release-steps.md")
    readme = _read("lab/driver/byovd/README.md")
    assert "V5.0.1 disk/volume full coverage" in build
    assert "Disk/volume full coverage" not in build
    assert "V5.0.1 disk/volume runtime coverage" in roadmap
    assert "V5.0.1 disk/volume runtime coverage notes" in release
    for text in (roadmap, release, readme):
        low = text.lower()
        for token in (
            "chained-mdl",
            "buffered",
            "partial",
            "entry-array-only",
            "spaceport",
            "mountpoints2",
            "devicecontainers",
            "containerid",
            "mounteddevices",
            "boot safety",
            "arm64",
            "residual",
        ):
            assert token in low, (token, text[:40])
    assert "V5.0.1" in build and "V5.0.0" in build
    # Version defaults remain V5.0.1.
    assert "[string]$Version = '5.0.1'" in build
    verify = _read("lab/final/verify-reproducible-build.ps1")
    assert "[string]$Version = '5.0.1'" in verify
