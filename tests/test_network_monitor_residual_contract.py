from __future__ import annotations

import hashlib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def _read(rel: str) -> str:
    return (ROOT / rel).read_text(encoding="utf-8")


def _block(text: str, start: str, end: str) -> str:
    i = text.index(start)
    j = text.index(end, i)
    return text[i:j]


def _sha(text: str) -> bytes:
    return hashlib.sha256(text.encode("ascii")).digest()


def _derive_dns_suffix(seed: str, orig: str) -> str:
    """Host reference for CfgCtl DeriveDnsSuffix."""
    h = _sha(f"hwidlab/net-dns-suffix:{seed}:{orig.lower()}")
    return f"home-{h[0]:02x}{h[1]:02x}{h[2]:02x}.lan"


def _scrub_dns_list(seed: str, value: str) -> str:
    out = []
    for token in value.replace(";", ",").split(","):
        if token == "":
            continue
        stripped = token.strip()
        if stripped:
            out.append(_derive_dns_suffix(seed, stripped))
    return out


def test_arp_gateway_default_safe_apply_restore_and_scrub_contract() -> None:
    kas = _read("lab/final/kaspoof.ps1")
    assert "--skip-arp" not in kas
    # Live gateway-neighbor spoofing is opt-in because a static fake gateway MAC
    # breaks real routed connectivity; kaspoof does not enable it by default.
    assert "--arp-spoof" not in kas
    assert "$applyArgs = @('apply', '--seed-stdin')" in kas
    assert "$repairApply = @('apply', '--seed-stdin')" in kas
    assert "plan_3=cfgctl apply --seed-stdin (secret supplied on stdin)" in kas
    assert "safe default ARP + network cache scrub" in kas

    cfg = _read("lab/CfgCtl.cpp")
    assert "arpSkipReason" in cfg
    assert "no_default_route" in cfg
    assert "net_query_failed" in cfg
    assert "live_gateway_spoof_opt_in" in cfg
    assert "bool arpSpoof = false;" in cfg
    assert "options.arpSpoof && !options.skipArp" in cfg
    assert "--arp-spoof" in cfg
    assert "arp: skipped (safe fallback: " in cfg
    assert "no IPv4 default route found (ARP layer cannot be planned)" not in cfg
    assert "FlushIpNetTable2" not in cfg
    # Safe replace/delete only the gateway neighbor row; no whole-table flush.
    assert "DeleteGatewayNeighborEntry" in cfg
    assert "CreateIpNetEntry2" in cfg
    assert "TriggerGatewayArp" in cfg
    assert "static_gateway_entry=set permanent=True" in cfg
    # Original neighbor state is journaled and restored (or dynamic via ARP).
    assert "rec.data = EncodeArpOriginal(plan.arp.oldFound, plan.arp.oldState, plan.arp.oldMac)" in cfg
    assert "DecodeArpOriginal(rec.data, oldFound, oldState, oldMac)" in cfg
    assert "RestoreStaticGatewayNeighbor" in cfg
    assert "RemoveStaticGatewayNeighbor" in cfg
    # IPv6 neighbor/ARP uses the same safe replace/verify/rollback journal path.
    assert "GatewayFamilyFromText" in cfg
    assert "ValidateGatewayAddress" in cfg
    assert "FindDefaultRoute(uint16_t family = AF_INET)" in cfg
    assert "QueryNeighbor(uint32_t ifIndex, const std::wstring& ip, uint16_t family = AF_INET)" in cfg
    assert "ResolveIpNetEntry2" in cfg
    assert "TriggerGatewayNeighbor" in cfg
    assert "ArpChange arp6;" in cfg
    assert "if (plan.arp6.enabled)" in cfg
    assert "static_cast<uint16_t>(AF_INET6)" in cfg
    assert "arp6_reapplied=" in cfg
    # Scrub-net re-applies each volatile static entry only when its route matches.
    scrub = _block(cfg, "int CmdScrubNet(bool quiet)", "// ---------------------------------------------------------------------------\n// status (read-only)")
    assert "RecKind::Arp" in scrub
    assert "GatewayFamilyFromText(rec.b)" in scrub
    assert "FindDefaultRoute(family)" in scrub
    assert "route.ifIndex != static_cast<uint32_t>(recIf)" in scrub
    assert "route.gateway != rec.b" in scrub
    assert "arpReapplied" in scrub and "arp6Reapplied" in scrub and "arpSkipped" in scrub
    assert "arp_reapplied=" in cfg and "arp6_reapplied=" in cfg and "arp_already_ok=" in cfg and "arp_skipped=" in cfg
    # ARP output never prints raw gateway/MAC identifiers.
    arp_out = cfg[cfg.index("for (const ArpChange* arpChange"):cfg.index("if (failed) {")]
    assert "FormatMac(" not in arp_out
    assert "arpChange->gateway" not in arp_out or "static_gateway_entry=set" in arp_out
    for label in (
        "arp journal original state roundtrip",
        "arp journal original absent/legacy safe",
        "journal reg record lookup ignores arp/keytree",
        "arp family inference ipv4/ipv6",
        "arp gateway validation family aware",
    ):
        assert label in cfg, label
    cons = _read("lab/consistency-check.ps1")
    assert "live_gateway_neighbor_hardware_resolved_default_safe" in cons
    assert "foreach ($fam in @('IPv4', 'IPv6'))" in cons
    assert "'arp6.gateway_neighbor_static'" in cons or "($tag + '.gateway_neighbor_static')" in cons
    assert "Get-NetRoute -AddressFamily $fam" in cons
    assert "Get-NetNeighbor -AddressFamily $fam" in cons


def test_dhcp_duid_networklist_dns_onesettings_race_contract() -> None:
    cfg = _read("lab/CfgCtl.cpp")
    for token in (
        "AddStaticDnsSuffixPlan",
        "AddDnsSuffixSettingPlan",
        "ScrubDnsSuffixList",
        "AddOneSettingsPlan",
        "IsOneSettingsDeviceIdName",
        "kOneSettingsRoot",
        "kOneSettingsWowRoot",
        "CollectRegSubkeysRecursive",
        "writePersistent",
        "JournalEnsureRegRecord",
        "FlushJournalIfDirty",
        "JournalHasRegRecord",
        "onesettings_updated=",
        "netprofiles_scrubbed=",
        "JournalHasKeyTreePath",
        "writePersistent(sigPath, L\"ProfileGuid\"",
        "dns_updated=",
        "duid_updated=",
        "sig_suffix_updated=",
    ):
        assert token in cfg, token
    # Write-ahead order: journal record flushed before persistent derived write.
    wp = _block(cfg, "auto writePersistent =", "// Re-apply the journaled static gateway neighbor")
    assert wp.index("JournalEnsureRegRecord") < wp.index("FlushJournalIfDirty") < wp.index("RegSetValueData")
    assert "new value is\n    // journaled (original or ABSENT) and flushed before the first mutation" in cfg
    # DNS list/OneSettings scrub covers new signatures/keys after apply.
    sig = _block(cfg, "// NetworkList signatures: repair original values", "// Re-apply volatile HARDWARE")
    assert "!IsDerivedDnsSuffix(cur)" in sig
    assert "writePersistent(sigPath, L\"DnsSuffix\"" in sig
    assert "writePersistent(sigPath, L\"DefaultGatewayMac\"" in sig
    for label in (
        "net dns suffix list scrub idempotent",
        "one settings deviceid name match",
    ):
        assert label in cfg, label
    # Host vector: every token in a mixed static search list derives, while
    # separators are preserved by the C++ helper.
    seed = "seed-a"
    got = _scrub_dns_list(seed, "corp.example, lab.local;home")
    assert len(got) == 3
    assert all(t.startswith("home-") and t.endswith(".lan") for t in got)
    assert got[0] == _derive_dns_suffix(seed, "corp.example")
    assert got == _scrub_dns_list(seed, "corp.example, lab.local;home")
    assert got != _scrub_dns_list("seed-b", "corp.example, lab.local;home")

    cons = _read("lab/consistency-check.ps1")
    for token in (
        "function Test-DerivedDnsSuffix",
        "network.staticDns",
        "netprof.staticDns.allDerivedOrSignature",
        "network.duid",
        "network.duid.typeValid",
        "network.duid.copiesEqual",
        "network.onesettings",
        "network.onesettings.deviceId==telemetry",
        "Test-DerivedDnsSuffix",
        "telemetry.sqm==onesettings",
        "netprof.profile[\" + $profiles.Count + \"].guidVersion4",
        "netprof.profile[\" + $profiles.Count + \"].derivedName",
        "netprof.sig[\" + $sigIndex + \"].gatewayGlobalUnicast",
        "netprof.sig[\" + $sigIndex + \"].dnsSuffixDerived",
    ):
        assert token in cons, token


def test_net_scrub_task_boot_timing_and_restore_ordering() -> None:
    kas = _read("lab/final/kaspoof.ps1")
    task = _block(kas, "function Ensure-NetScrubTask", "function Remove-NetScrubTask")
    assert "<BootTrigger><Enabled>true</Enabled><Delay>PT20S</Delay></BootTrigger>" in task
    assert "<BootTrigger><Enabled>true</Enabled><Delay>PT60S</Delay></BootTrigger>" in task
    assert "EventID=50036" in task and "EventID=50041" in task
    assert "EventID=10001" in task
    assert "<Interval>PT1M</Interval>" in task
    assert "scrub-net --quiet" in task
    assert "netcfg\\netcfg.ps1" in task or "-Action reapply -NoRestart" in task
    assert "sys\\displaycfg.ps1" in task and "-Action reapply" in task
    # Keep the removed auto-load Phase 2 task tokens absent.
    for banned in (
        "BootTrigger><Enabled>true</Enabled><Delay>PT15S",
        "LogonTrigger><Enabled>true</Enabled><Delay>PT10S",
        "Ensure-Phase2LoadTask",
    ):
        assert banned not in kas, banned
    # Task removed before cfgctl restore in both restore paths (no scrub race).
    restore = _block(kas, "function Invoke-RestoreOriginals", "function Clear-Artifacts")
    assert restore.index("Remove-NetScrubTask") < restore.index("& $Hwidctl restore")
    newid = _block(kas, "function Invoke-NewIdentity", "function Invoke-Uninstall")
    assert newid.index("Remove-NetScrubTask") < newid.index("& $Hwidctl restore")

    cons = _read("lab/consistency-check.ps1")
    for token in (
        "OemCfgNetScrub",
        "net.task_present",
        "net.task.present_when_active",
        "net.task.has_all_reapply_actions",
        "has_netcfg_reapply",
        "has_edid_reapply",
    ):
        assert token in cons, token


def test_adapter_guid_safety_nicpnp_and_bluetooth_virtual_keyword_limit_contract() -> None:
    net = _read("lab/netcfg.ps1")
    assert "interface_guid_rotation_safe=False reason=miniport_binding_preserved" in net
    assert "NetCfgInstanceId/InterfaceGuid kept" in net
    # PNP fallback resolves class key read-only; never writes GUID/binding keys.
    assert "PNPDeviceID" in net
    assert "{4D36E972-E325-11CE-BFC1-08002BE10318}" in net
    assert "keyword_limit=" in net
    assert "$keywordLimit = ($keywordIgnored -and (@('bluetooth_pan', 'virtual_wifi_direct', 'virtual_wan', 'virtual') -contains $adapterClass))" in net
    assert "spoof_sha8=" in net
    assert "spoof=$spoof" not in net
    for forbidden in ("Stop-Service", "Restart-Service", "Set-Service"):
        assert forbidden not in net
    # No mutation of InterfaceGuid/NetCfgInstanceId keys in netcfg/CfgCtl.
    assert "Name 'NetCfgInstanceId'" not in net
    assert "Name 'InterfaceGuid'" not in net
    cfg = _read("lab/CfgCtl.cpp")
    assert 'L"NetCfgInstanceId"' in cfg  # protected-name skip lists only
    assert 'RegSetValueData(key, L"NetCfgInstanceId"' not in cfg
    assert 'Name = L"NetCfgInstanceId"' not in cfg
    # nicpnp also covers installed class keys without hardware-ID tokens.
    assert "installed network class keys without a hardware-ID token" in cfg
    assert "Bluetooth PAN / virtual / WAN miniports" in cfg
    # Consistency reports GUID rotation as unsafe residual and keyword limits.
    cons = _read("lab/consistency-check.ps1")
    assert "interface_guid_rotation_safe=False" in cons
    assert "miniport_binding_preserved" in cons
    assert "driver_ignored_keyword=1" in cons
    # Kaspoof preserves keyword-limit residual logging and adapter detection.
    kas = _read("lab/final/kaspoof.ps1")
    assert "driver_honors_keyword=False" in kas
    assert "Bluetooth" in kas and "VWIFIMP" in kas


def test_monitor_edid_descriptors_reapply_and_live_surface_contract() -> None:
    edid = _read("lab/edid-override.ps1")
    for token in (
        "function Get-EdidTextDescriptors",
        "function Get-ShaBytes",
        "function Get-MonitorReplacementPairs",
        "origNames = @(Get-EdidTextDescriptors $origBlock 0xFC)",
        "origSerials = @(Get-EdidTextDescriptors $origBlock 0xFF)",
        "serialText = $der.serialText",
        "mfg_registered=",
        "product_valid=",
        "week_valid=",
        "year_valid=",
        "serial_nonzero=",
        "serialtext:$seed`:$($ser.ToString('x8'))",
        "serialDescOrig",
        "serialDescMissing",
        "edid_updated=",
        "override_updated=",
        "skipped_changed=",
        "name_desc_matches_hwid=",
        "serial_desc_count=",
        "if ($s.Tag -eq 0xFC) {",
        "if ($s.Tag -eq 0xFF) {",
        "v4.5.27 audit",
        "active PnP key path/kernel PNPDeviceID",
    ):
        assert token in edid, token
    # Reapply re-writes EDID/override only when current block matches journal
    # original/derived (never overwrites a replaced monitor), and never removes
    # the journal.
    reapply = _block(edid, "if ($Action -eq 'reapply')", "if ($Action -eq 'preview')")
    assert "Set-ItemProperty -LiteralPath $m.DpKey -Name EDID -Value $derFull -Type Binary" in reapply
    assert "Set-ItemProperty -LiteralPath $ok -Name '0' -Value $block -Type Binary" in reapply
    assert "skippedChanged++" in reapply
    assert "Save-EdidJournal" not in reapply  # no journal rewrite in reapply
    # Raw identifier values are no longer echoed in status/apply/preview lines.
    assert 'edid_sha8=' in edid
    assert 'mfg=' not in edid[edid.index("if ($Action -eq 'status')") :]
    # Consistency checks journal-derived EDID, Name/Serial descriptors, and
    # absence of original tokens in active Enum/DISPLAY/class keys.
    cons = _read("lab/consistency-check.ps1")
    for token in (
        "Read-EdidJournalForCheck",
        "Get-EdidDescriptors",
        "monitor[\" + $monIndex + \"].edid.matchesJournalDerived",
        "monitor[\" + $monIndex + \"].edid.mfgRegistered",
        "monitor[\" + $monIndex + \"].edid.productValid",
        "monitor[\" + $monIndex + \"].edid.weekValid",
        "monitor[\" + $monIndex + \"].edid.yearValid",
        "monitor[\" + $monIndex + \"].edid.serialChangedNumeric",
        "monitor[\" + $monIndex + \"].edid.serialChangedText",
        "monitor[\" + $monIndex + \"].nameDescriptorMatchesHwid",
        "monitor[\" + $monIndex + \"].serialDescriptorMatchesJournal",
        "monitor[\" + $monIndex + \"].pnp.noOriginalTokens",
        "journal_derived_matched=",
        "name_desc_ok=",
        "serial_desc_ok=",
        "display-miniport-live-edid",
    ):
        assert token in cons, token
    # Existing long-standing monitor/GPU residual documentation remains.
    assert "active PnP key path/kernel PNPDeviceID" in edid


def test_docs_record_network_monitor_layer_and_residuals() -> None:
    roadmap = _read("docs/v2-roadmap.md")
    release = _read("docs/release-steps.md")
    readme = _read("lab/driver/byovd/README.md")
    for name, text in (("roadmap", roadmap), ("release", release), ("readme", readme)):
        low = text.lower()
        assert "post-5.0.1" in low or "network/monitor" in low, name
        for token in (
            "arp",
            "ipv6",
            "gateway",
            "interfaceguid",
            "netcfginstanceid",
            "duid",
            "onesettings",
            "oemcfgnetscrub",
            "bluetooth",
            "edid",
            "name/serial",
            "residual",
        ):
            assert token in low, (name, token)
    # Docs keep version and hardware-validation honesty.
    assert "5.0.1" in roadmap
    assert "host" in release.lower()
    assert "pending" in roadmap.lower() or "not done" in roadmap.lower()
