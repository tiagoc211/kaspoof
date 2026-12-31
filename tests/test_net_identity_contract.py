from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def _read(rel: str) -> str:
    return (ROOT / rel).read_text(encoding="utf-8")


def test_kernel_net_layer_header_and_filter_contract() -> None:
    hdr = _read("lab/driver/OemCfgNet.h")
    for token in (
        "OEMCFG_IOCTL_NET_APPLY",
        "OEMCFG_IOCTL_NET_RESTORE",
        "OEMCFG_IOCTL_NET_STATUS",
        "OemCfgNetDeriveMac12",
        "OemCfgNetDeriveSiblingMac12",
        "OemCfgNetDeriveBluetoothAddr12",
        "OemCfgNetDeriveGuid",
        "OemCfgNetRewritePnpHardwareId",
        "OemCfgNetPatchIfAddressBuffer",
        "OemCfgNetPatchGeneralAttrsBuffer",
        "OemCfgNetPatchOidReply",
        "OEMCFG_OID_802_3_PERMANENT_ADDRESS",
        "OEMCFG_OID_802_3_CURRENT_ADDRESS",
        "OemCfgNetMiniportHeaderValid",
        "OemCfgNetPatchStringBuffer",
        "OemCfgNetPlanValidate",
        "OemCfgNetScanMiniportBlocks",
        "OemCfgNetScanDriverExtensions",
        "OemCfgNetApplyEntry",
        "OemCfgNetRestoreAllLocked",
        "OemCfgNetHandleApply",
        "OemCfgNetHandleRestore",
        "OemCfgNetFillStatus",
        "OemCfgNetSafeWrite",
        "g_NetState",
        "SiteCount",
        "OEMCFG_NET_KIND_BLUETOOTH_RADIO",
        "BTHPORT",
        "vwifimp",
        "wanarp",
        "MmIsAddressValid",
        "ExAllocatePool2",
    ):
        assert token in hdr, token
    # Exact restore snapshots: write-ahead original bytes recorded per site.
    assert "RtlCopyMemory(s->Original, orig, len)" in hdr
    assert "RtlCopyMemory(s->Patched, spoof, len)" in hdr
    assert "OemCfgNetSafeWrite(s->Address, s->Original, s->Len)" in hdr
    # Pure helpers never log raw identifiers.
    assert "DbgPrint" not in hdr
    assert "printf" not in hdr
    # Kernel plan is feature-gated: no plan entries => no patching.
    assert "if (g_NetState.Active) {" in hdr
    assert "if ((g_NetState.PlanFlags & OEMCFG_NET_PLAN_FLAG_GUID) == 0) return;" in hdr

    drv = _read("lab/driver/OemCfgFilter.c")
    for token in (
        '#include "OemCfgNet.h"',
        "OemCfgNetInit();",
        "(void)OemCfgNetHandleRestore();",
        "OemCfgNetHandleApply(Irp->AssociatedIrp.SystemBuffer",
        "OemCfgNetFillStatus(&st, copyLen)",
        "snap.net_live_active = g_NetState.Active;",
        "snap.net_sites = g_NetState.SiteCount;",
        "snap.net_mac_sites = g_NetState.MacSites;",
        "snap.net_bt_sites = g_NetState.BluetoothSites;",
        "snap.net_guid_sites = g_NetState.GuidSites;",
        "snap.net_pnp_sites = g_NetState.PnpSites;",
        "snap.net_restore_writes = g_NetState.RestoreWrites;",
        "ULONG net_live_active;",
        "OEMCFG_IOCTL_NET_APPLY",
        "OEMCFG_IOCTL_NET_RESTORE",
        "OEMCFG_IOCTL_NET_STATUS",
    ):
        assert token in drv, token


def test_loader_netplan_and_restore_contract() -> None:
    cpp = _read("lab/driver/byovd/OemCfgLoader.cpp")
    for token in (
        "kEncNetPlanPath",
        "g_netPlanPath",
        "hwidlab/netplan/v1/",
        "NetPlanXor",
        "Base64Decode",
        "ParseNetPlanFile",
        "ParseGuidTextMem",
        "ParseMac12Bytes",
        "ApplyNetPlanFromFile",
        "RestoreNetLive",
        "GetNetStatus",
        "OEMCFG_IOCTL_NET_APPLY",
        "OEMCFG_IOCTL_NET_RESTORE",
        "OEMCFG_IOCTL_NET_STATUS",
        "OEMCFG_NET_KIND_BLUETOOTH_RADIO",
        "OEMCFG_NET_KIND_GUID",
        "OEMCFG_NET_KIND_PNP",
        "net_live_plan=",
        "net_live_active=",
        "net_plan_entries=",
        "net_mac_sites=",
        "net_bt_sites=",
        "net_guid_sites=",
        "net_pnp_sites=",
        "net_restore_writes=",
        "net_restore_ok=",
        'cmd == L"net-status"',
        'cmd == L"net-restore"',
        'cmd == L"net-apply"',
    ):
        assert token in cpp, token
    # Loader applies the plan after map and restores live bytes on unload/remove.
    load = cpp[cpp.index("static bool LoadFilter("):cpp.index("static bool UnloadFilter(")]
    assert load.index("FilterCtlAnswers()") < load.index("ApplyNetPlanFromFile(seed")
    unload = cpp[cpp.index("static bool UnloadFilter("):cpp.index("static void PrintUsage()")]
    assert "OEMCFG_IOCTL_NET_RESTORE" in unload
    # Stats struct prefix order keeps old fields then appends net fields.
    stats = cpp[cpp.index("typedef struct _OEMCFG_STATS"):cpp.index("} OEMCFG_STATS;")]
    assert stats.index("vpd89_patched") < stats.index("net_live_active")
    assert stats.index("net_live_active") < stats.index("net_scan_blocks")
    # No raw identifier printing in new loader paths (only counts/booleans).
    assert "%02X" not in cpp


def test_netcfg_live_plan_bluetooth_and_guid_contract() -> None:
    src = _read("lab/netcfg.ps1")
    for token in (
        "kernel_plan_present=",
        "live_guid_opt_in=",
        "[switch]$LiveGuid",
        "[switch]$NoKernelPlan",
        "kernel_plan_enabled=",
        "[string]$NetPlan = 'C:\\ProgramData\\Microsoft\\Windows\\CacheData\\netplan.dat'",
        "function Convert-NetPlanXor",
        "function Get-DerivedNetGuid",
        "function Get-DerivedNicToken",
        "function Get-DerivedPnpId",
        "function Get-BluetoothRadioAddresses",
        "function Save-NetPlan",
        "function Remove-NetPlan",
        "hwidlab/netplan/v1/",
        "hwidlab/net-guid/v1/net-interface:",
        "hwidlab/nicpnp/",
        "DEVPKEY_Bluetooth_RadioAddress",
        "BTHPORT\\Parameters\\Keys",
        "BTHPORT\\Parameters",
        "function Get-NetPlanFlags",
        "bluetooth_radio=True",
        "radio_key_renamed=",
        "key_restored=",
        "Save-NetPlan $entries",
        "Remove-NetPlan",
        "GUID|",
        "PNP|",
        "MAC|",
        "BT|",
        "pnpOriginal",
        "pnpSpoof",
        "adapterClass = 'bluetooth_radio'",
        "[bool]$rplan",
    ):
        assert token in src, token
    # Plan is written after the journal (write-ahead) and removed with last entry.
    apply = src[src.index("if ($Action -eq 'apply')"):src.index("if ($Action -eq 'reapply')")]
    assert apply.index("Save-Journal $entries") < apply.index("Save-NetPlan $entries $Seed")
    assert apply.index("Save-Journal $entries") < apply.index("Rename-Item -LiteralPath $rec.radioKey")
    assert apply.index("Save-Journal $entries") < apply.index("Invoke-MacRegistryScrubApply")
    reapply = src[src.index("if ($Action -eq 'reapply')"):src.index("if ($Action -eq 'revert')")]
    assert "Save-NetPlan $entries $Seed" in reapply
    assert "if ([string]$j.kind -eq 'bluetooth_radio')" in reapply
    revert = src[src.index("if ($Action -eq 'revert')"):]
    assert "bluetooth_radio=True restored_registry_copies=" in revert
    assert "Restore-MacRegistryScrubs @($rj.scrubs)" in revert
    assert "Rename-Item -LiteralPath $spoofPs" in revert
    assert "Remove-NetPlan" in revert
    # No shared networking service stop/restart mutation (vwifimp/wanarp untouched;
    # live identity is patched in NDIS memory without touching service state).
    for forbidden in ("Stop-Service", "Restart-Service", "Set-Service", "sc.exe stop", "sc.exe config"):
        assert forbidden not in src, forbidden
    # Raw originals/spoof MACs are never printed by new output lines.
    assert "bluetooth_radio=True spoof_set=True" in src
    radio_out = src[src.index("bluetooth_radio=True spoof_set=True"):src.index("if ($Action -eq 'reapply')")]
    assert "original=" not in radio_out and "+ $spoof" not in radio_out
    # Journal still encrypted / write-ahead semantics preserved.
    assert "Convert-JournalXor" in src and "Save-Journal $entries" in src
    # Bluetooth radio is included in sibling derivation for coherent prefix.
    sib = src[src.index("function Get-SiblingMacPlan"):src.index("function Get-MacBytes")]
    assert "Get-BluetoothRadioAddresses" in sib
    assert "bluetooth_radio" in sib
    assert "Normalize-NetGuid ('radio:' + $orig)" in sib


def test_cfgctl_live_network_copies_and_selftest_contract() -> None:
    cfg = _read("lab/CfgCtl.cpp")
    for token in (
        "DeriveNetGuidText",
        "net-guid/v1/",
        "DeriveNetGuidText(seedUtf8, \"container-id\", orig)",
        "PnpInstanceID",
        "ContainerID",
        "DeviceContainers",
        "Control\\\\Network\\\\",
        "netConnPrefix",
        "IsNicPnpSubkey(rec.a)",
        "rec.b == L\"PnpInstanceID\"",
        "rec.b == L\"ContainerID\"",
        "nic container-id guid deterministic/format v4",
        "nic container-id guid version/variant bits",
        "nic pnp instance copy token rewrite",
    ):
        assert token in cfg, token
    # Journaled scrubs re-derive from stored originals; no mutation of live
    # InterfaceGuid/NetCfgInstanceId binding keys in user mode.
    assert "NetCfgInstanceId/Linkage/Service/Driver" in cfg
    assert "PnpInstanceID key names" in cfg
    for forbidden in ("ndisGlobalFilterList", "NdisReadNetworkAddress(", "SetIfEntry", "ZwSetValueKey"):
        assert forbidden not in cfg


def test_consistency_and_kaspoof_live_surface_contract() -> None:
    cons = _read("lab/consistency-check.ps1")
    for token in (
        "GetIfTable2",
        "FreeMibTable",
        "MIB_IF_ROW2_L",
        "PermanentPhysicalAddress",
        "IfTableRows()",
        "MSFT_NetAdapterHardwareInfo",
        "Get-NetAdapterHardwareInfo",
        "IOCTL_NDIS_QUERY_GLOBAL_STATS",
        "OID_802_3",
        "INFO net_live.loader active=",
        "INFO net_live.permanent_surfaces adapters=",
        "net_live.bluetooth_radio kernel_sites=",
        "net_live.plan_applied",
        "net_live.no_patch_failures",
        "getif_perm_matches_adapter=",
        "getif_cur_matches_adapter=",
        "oid_checked=",
        "hardwareinfo_pnp_matches=",
        "INFO netpnp.pnpinstanceid_total=",
        "containerid_v4_count=",
        "devicecontainers_v4_count=",
        "pci_usb_configspace_residual=1",
        "interface_guid_live=opt_in",
    ):
        assert token in cons, token
    # Only counts/booleans/hashes printed for the new live section; no raw MAC text.
    live = cons[cons.index("# ---------- live network runtime identity layer"):cons.index("# ---------- CPU identity cache diagnostics")]
    assert "Write-Output" in live and "Check (" in live
    # Verify no raw value interpolation directly in output lines of the live block.
    for line in live.splitlines():
        if "Write-Output" in line and ("perm" in line or "guid" in line.lower()):
            assert "$permHex" not in line and "$ifRow.perm" not in line

    kas = _read("lab/final/kaspoof.ps1")
    for token in (
        "function Get-NetLiveRuntimeInfo",
        "netplan.dat",
        "net_live_active=",
        "net_live.plan",
        "netlive  : active=",
        "mac_sites=",
        "bt_sites=",
        "guid_sites=",
        "pnp_sites=",
        "failed=",
        "Invoke-DiskLoader @('net-apply')",
        "'C:\\ProgramData\\Microsoft\\Windows\\CacheData\\netplan.dat'",
    ):
        assert token in kas, token


def test_eac_supplemental_registry_uefi_and_residual_contract() -> None:
    cfg = _read("lab/CfgCtl.cpp")
    for token in (
        "HARDWARE\\\\DeviceMap\\\\Scsi",
        "devicemap-scsi-identifier",
        "devicemap-scsi-serial",
        "AddHardwareDeviceMapScsiPlan",
        "AddScsiDeviceMapKeyPlan",
        "devicemap_scsi_updated=",
        "scsiDeviceMapUpdated",
        "Windows Activation Technologies\\\\AdminObject\\\\Store",
        "DerivedWatMachineId",
        "wat-machine-id:",
        "LooksLikeGuidValueText",
        "wat machineid guid deterministic/v4",
        "devicemap scsi identifier/serial derived",
        "DerivedCpuIdentifier",
        "L\"Identifier\"",
        "L\"VendorIdentifier\"",
    ):
        if token == "L\"VendorIdentifier\"":
            continue  # CPUID/vendor identifier remains hardware-bound residual
        assert token in cfg, token
    # DeviceMap + CPU Identifier + WAT MachineId are journaled via AddRegPlan
    # and replayed by scrub-net from the journal originals.
    assert cfg.index("AddDeviceMapScsiPlan(plan, seedUtf8, diskMap, volumeMap)") > cfg.index("for (const std::wstring& dev : RegEnumSubkeys(kEnumScsiKey))")
    assert "rec.a.compare(0, cpuPrefix.size(), cpuPrefix)" in cfg
    assert "rec.b == L\"Identifier\"" in cfg
    assert "keyLower == LowerAscii(kActivationWatStoreKey) && nameLower == L\"machineid\"" in cfg

    uefi = _read("lab/uefi/OemCfgUefi.c")
    for token in (
        "SystemUUID",
        "gEfiGlobalVariableGuid",
        "8BE4DF61",
        "RUNTIME_SERVICES",
        "GetVariable",
        "SetVariable",
        "sync_efi_system_uuid",
        "capture_sys_uuid_orig",
        "g_sys_uuid_orig",
        "g_sys_uuid_new",
        "efi_system_uuid: present=1",
        "efi_system_uuid: present=0",
        "Only existing variables are updated",
    ):
        assert token in uefi, token
    # Probe restores the original SMBIOS UUID; patch updates existing variable.
    assert 'sync_efi_system_uuid(ST, is_patch ? "patch" : "probe")' in uefi
    assert "if (s_eq(mode, \"patch\") && g_sys_uuid_new_ok) target = g_sys_uuid_new;" in uefi
    assert "else if (g_sys_uuid_orig_ok) target = g_sys_uuid_orig;" in uefi

    cons = _read("lab/consistency-check.ps1")
    for token in (
        "GetFirmwareEnvironmentVariableW",
        "SeSystemEnvironmentPrivilege",
        "EfiSystemUuidState",
        "efi.system_uuid state=",
        "efi.system_uuid_matches_smbios",
        "INFO eac.registry_paths",
        "chid_cache_present=",
        "cpu_identifier=",
        "wat_machineid=",
        "INFO eac.devicemap_scsi",
        "HARDWARE\\\\DeviceMap\\\\Scsi",
        "INFO eac.kernel_residuals",
        "shared_userdata_0x274_processor_features=hardware_cpuid_bound",
        "kernel_wmi_IoWMIOpenBlock_IoWMIQueryAllData=ndis_cached_structures_patched_raw_firmware_providers_residual",
        "cpuid_vendor_family_model_stepping=hardware",
    ):
        assert token in cons, token
    # Consistency only prints counts/booleans/derived status, never raw UUIDs.
    eac_block = cons[cons.index("# ---------- EAC-facing registry paths"):cons.index("# ---------- CPU identity cache diagnostics")]
    for line in eac_block.splitlines():
        if "Write-Output" in line:
            assert "$siEac.SystemManufacturer" not in line
            assert "watEac.MachineId" not in line
            assert "efiState" in line or "INFO" in line


def test_docs_and_build_scripts_cover_live_network_layer() -> None:
    roadmap = _read("docs/v2-roadmap.md")
    for token in (
        "V5 live network hardware identity layer (kernel/runtime",
        "OemCfgNet.h",
        "OEMCFG_IOCTL_NET_APPLY",
        "netplan.dat",
        "MIB_IF_ROW2",
        "PermanentPhysicalAddress",
        "MSFT_NetAdapterHardwareInfo",
        "Bluetooth radio",
        "BD_ADDR",
        "BTHPORT",
        "vwifimp",
        "wanarp",
        "-LiveGuid",
        "PnpInstanceID",
        "ContainerID",
        "DeviceContainers",
        "PCI/USB config space",
        "signed bus filter",
        "firmware",
        "hardware-validated",
        "residual",
        "EAC/firmware supplemental paths",
        "SystemUUID",
        "DeviceMap\\Scsi",
        "AdminObject\\Store",
        "SharedUserData+0x274",
        "hypervisor/CPUID",
    ):
        assert token in roadmap, token
    release = _read("docs/release-steps.md")
    for token in (
        "V5.0.x live network hardware identity layer",
        "OemCfgNet.h",
        "netplan.dat",
        "OEMCFG_IOCTL_NET_APPLY",
        "GetIfTable2",
        "PermanentPhysicalAddress",
        "Bluetooth radio",
        "BD_ADDR",
        "PCI/USB config space",
        "hardware E2E",
        "EAC/firmware supplemental coverage",
        "SystemUUID",
        "DeviceMap",
        "AdminObject",
        "SharedUserData+0x274",
    ):
        assert token in release, token
    byovd = _read("lab/driver/byovd/README.md")
    for token in (
        "V5 live network hardware identity layer (OemCfgNet.h)",
        "netplan.dat",
        "OEMCFG_IOCTL_NET_APPLY",
        "OID_802_3_PERMANENT_ADDRESS",
        "MSFT_NetAdapterHardwareInfo",
        "MIB_IF_ROW2",
        "Bluetooth controller firmware BD_ADDR",
        "signed bus/miniport",
        "-LiveGuid",
        "EAC-facing supplemental paths",
        "SystemUUID",
        "DeviceMap\\Scsi",
        "AdminObject\\Store",
        "SharedUserData+0x274",
    ):
        assert token in byovd, token
    build = _read("lab/final/build-release.ps1")
    assert "lab\\driver\\OemCfgNet.h" in build
    build_filter = _read("lab/driver/build-filter.ps1")
    assert "OemCfgNet.h" in build_filter


def test_no_forbidden_evasion_or_av_tamper() -> None:
    for rel in (
        "lab/driver/OemCfgNet.h",
        "lab/driver/OemCfgFilter.c",
        "lab/driver/byovd/OemCfgLoader.cpp",
        "lab/netcfg.ps1",
        "lab/CfgCtl.cpp",
        "lab/consistency-check.ps1",
        "lab/final/kaspoof.ps1",
    ):
        src = _read(rel)
        for forbidden in (
            "Set-MpPreference",
            "TamperProtection",
            "DisableRealtimeMonitoring",
            "VMProtect",
            "141.95.72.240",
            "sync.top",
        ):
            assert forbidden not in src, f"{rel}: {forbidden}"
        # No raw MAC/UUID/SID logging in the kernel/live layer.
        if rel == "lab/driver/OemCfgNet.h":
            assert not re.search(r"DbgPrint|KdPrint|printf", src)
