from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

MAC_RX = re.compile(
    r"(?i)(?<![0-9a-f])(?:[0-9a-f]{2}([:-])(?:[0-9a-f]{2}\1){4}[0-9a-f]{2}(?!\1[0-9a-f]{2})|(?<![0-9a-f-])[0-9a-f]{12}(?![0-9a-f-]))(?![0-9a-f])"
)


def _read(rel: str) -> str:
    return (ROOT / rel).read_text(encoding="utf-8")


def _format_like(original: str, spoof: str, style: str) -> str:
    out = spoof.lower()
    if not re.search(r"[a-f]", original):
        out = out.upper()
    if style in ("dash", "colon"):
        sep = "-" if style == "dash" else ":"
        out = sep.join(out[i : i + 2] for i in range(0, 12, 2))
    return out


def _rewrite_mac_text(value: str, orig12: str, spoof12: str) -> str | None:
    """Host reference for netcfg.ps1 Rewrite-MacTextValue."""
    orig = orig12.lower()
    changed = False
    out: list[str] = []
    pos = 0
    for m in MAC_RX.finditer(value):
        tok = m.group(0)
        if tok.replace("-", "").replace(":", "").lower() != orig:
            continue
        style = "colon" if ":" in tok else ("dash" if "-" in tok else "bare")
        out.append(value[pos : m.start()])
        out.append(_format_like(tok, spoof12, style))
        pos = m.end()
        changed = True
    if not changed:
        return None
    out.append(value[pos:])
    return "".join(out)


def test_permanent_mac_text_rewrite_reference_vectors() -> None:
    orig = "001b21aabbcc"
    spoof = "001b210bdc16"
    assert _rewrite_mac_text("001B21AABBCC", orig, spoof) == "001B210BDC16"
    assert _rewrite_mac_text("00-1B-21-AA-BB-CC", orig, spoof) == "00-1B-21-0B-DC-16"
    assert _rewrite_mac_text("00:1b:21:aa:bb:cc", orig, spoof) == "00:1b:21:0b:dc:16"
    # Embedded copies (e.g. PermanentAddress=..., cache strings) preserve style/case and surroundings.
    assert (
        _rewrite_mac_text("PermanentAddress=00-1B-21-AA-BB-CC;", orig, spoof)
        == "PermanentAddress=00-1B-21-0B-DC-16;"
    )
    assert (
        _rewrite_mac_text("mac: 00:1b:21:aa:bb:cc / other", orig, spoof)
        == "mac: 00:1b:21:0b:dc:16 / other"
    )
    assert _rewrite_mac_text("id=001b21aabbcc,id2=001b21aabbcc", orig, spoof) == (
        "id=001b210bdc16,id2=001b210bdc16"
    )
    # GUID trailing 12 hex chars, longer hex runs, and seven-pair dash runs are not tokens.
    assert _rewrite_mac_text("{00112233-4455-6677-8899-00aabbccdd00}", orig, spoof) is None
    assert _rewrite_mac_text("AA001B21AABBCC", orig, spoof) is None
    assert _rewrite_mac_text("00-1B-21-AA-BB-CC-DD", orig, spoof) is None
    assert _rewrite_mac_text("PermanentAddress=00-1B-21-AA-BB-CD", orig, spoof) is None
    # Idempotence: already-spoofed text no longer matches the original token.
    once = _rewrite_mac_text("cache=00:1B:21:AA:BB:CC", orig, spoof)
    assert once == "cache=00:1B:21:0B:DC:16"
    assert _rewrite_mac_text(once, orig, spoof) is None


def test_netcfg_permanent_mac_coverage_and_reapply_contract() -> None:
    src = _read("lab/netcfg.ps1")
    # Honest NDIS evidence and no fake registry PermanentAddress keyword write.
    assert "Get-NetAdapter/MSFT_NetAdapter.PermanentAddress" in src
    assert "MIB_IF_ROW2.PermanentPhysicalAddress" in src
    assert "NdisMSetMiniportAttributes" in src
    assert "NdisReadNetworkAddress" in src
    assert "LAB-29" in src
    assert "do NOT write a bogus registry PermanentAddress keyword" in src
    assert "Name 'PermanentAddress'" not in src
    assert "Name \"PermanentAddress\"" not in src
    # Registry copy scrub is broader and still journaled/restored.
    assert "function Rewrite-MacTextValue" in src
    assert "[0-9a-f]{2}([:-])" in src
    assert "(?!\\1[0-9a-f]{2})" in src
    assert "$ck.Props.Service" in src
    assert "CurrentControlSet\\Services\\' + $svc" in src
    assert "Get-MacRegistryScrubPlan" in src
    assert "Save-Journal $entries" in src
    assert "Restore-MacRegistryScrubs @($j.scrubs)" in src
    assert "function Test-RegValueSame" in src
    # Reapply mode: write-ahead for new copies, no adapter restart, idempotent values.
    assert "'reapply'" in src
    assert "if ($Action -eq 'reapply')" in src
    reapply = src[src.index("if ($Action -eq 'reapply')"):src.index("if ($Action -eq 'revert')")]
    assert "new_scrubs=" in reapply
    assert "journalChanged" in reapply
    assert reapply.index("Save-Journal $entries") < reapply.index("Ensure-ParamKey $ck.Path $spoof")
    assert reapply.index("Save-Journal $entries") < reapply.index("Invoke-MacRegistryScrubApply")
    assert "Restart-Adapter" not in reapply
    # Explicit boolean residual reporting (no raw IDs).
    for token in (
        "function Get-PermanentMac12",
        "permanent_present=",
        "permanent_matches_spoof=",
        "permanent_residual=",
    ):
        assert token in src, token
    # Reapply is wired into the boot scrub task without changing the manual two-phase design.
    kas = _read("lab/final/kaspoof.ps1")
    assert "netcfg.ps1'" in kas
    assert "-Action reapply -NoRestart" in kas
    assert "__NETCFG_SCRIPT__" in kas
    assert "Remove-NetScrubTask" in kas
    assert "function Get-NetPermanentResidualInfo" in kas
    assert "matches_spoof=" in kas


def test_cfgctl_permanent_mac_diagnostics_selftest_contract() -> None:
    cfg = _read("lab/CfgCtl.cpp")
    for token in (
        "Mac6 DeriveAdapterMac(",
        "struct PermanentMacPair",
        "struct PermanentMacSummary",
        "PermanentMacSummary SummarizePermanentMacs(",
        "bool QueryPermanentMacSummary(",
        "PermanentPhysicalAddress",
        "GetIfTable2",
        '\\"permanentMac\\": {',
        '\\"ndis_ifblock_cached\\"',
        '\\"writable\\": false',
        'source=ndis_ifblock_cached writable=false',
        "summarizes NDIS cached permanent MAC surfaces",
        "permanent mac summary residual",
    ):
        assert token in cfg, token
    # Pure C++ selftest vectors cover global/wireless derivation and all
    # current/permanent/spoof classifications.
    for label in (
        "nic adapter mac global vector",
        "nic adapter mac wireless laa vector",
        "permanent mac summary absent permanent",
        "permanent mac summary original state",
        "permanent mac summary residual",
        "permanent mac summary permanent equals current",
        "permanent mac summary wireless laa residual",
        "permanent mac summary empty",
    ):
        assert label in cfg, label
    # No unsafe kernel NDIS patching / fake registry PermanentAddress write introduced.
    for line in cfg.splitlines():
        if "NdisMSetMiniportAttributes(" in line:
            assert line.strip().startswith("//")
    for forbidden in ("ndisGlobalFilterList", "NdisReadNetworkAddress(", "SetIfEntry", "ZwSetValueKey"):
        assert forbidden not in cfg


def test_consistency_and_kaspoof_permanent_mac_surface_contract() -> None:
    cons = _read("lab/consistency-check.ps1")
    for token in (
        "MSFT_NetAdapter",
        "nic.permanent_differs=1",
        "permanent_matches_spoof=",
        "permanent_matches_cim=",
        "INFO nic.permanent_surfaces",
        "source=ndis_miniport_cache writable=false",
    ):
        assert token in cons, token
    kas = _read("lab/final/kaspoof.ps1")
    for token in (
        "permanent_present = $permInfo.present",
        "permanent_matches_spoof = $permInfo.matches_spoof",
        "permanent_writable = $false",
        "permanent_mac_writable = $false",
        "writable=False (hardware/NDIS cached PermanentAddress",
    ):
        assert token in kas, token


def test_review_fixes_guid_cim_permanent_residual_and_reapply_metadata() -> None:
    cons = _read("lab/consistency-check.ps1")
    assert "function Normalize-NetGuid" in cons
    assert ".Trim([char[]]'{}').ToUpperInvariant()" in cons
    # Both network sections match InterfaceGuid vs NetCfgInstanceId with
    # normalized braces instead of raw string comparison.
    net_start = cons.index("# ---------- network ----------")
    net_end = cons.index("# ---------- NIC PnP registry derivation")
    net = cons[net_start:net_end]
    assert "Normalize-NetGuid ([string]$na.InterfaceGuid)" in net
    assert "Normalize-NetGuid ([string]$_.NetCfgInstanceId)" in net
    assert "$_.NetCfgInstanceId -eq $na.InterfaceGuid" not in net
    perm = cons[cons.index("# ---------- NIC permanent address leak info"):]
    assert "Normalize-NetGuid ([string]$pp.NetCfgInstanceId)" in perm
    assert "Normalize-NetGuid ([string]$cna.InterfaceGuid)" in perm
    assert "Normalize-NetGuid ([string]$na.InterfaceGuid)" in perm
    # Per-adapter CIM match flag (no cumulative $permCimChecked leak).
    assert "$permMatchesCim = $false" in perm
    assert "$permMatchesCim = $true" in perm
    assert '" permanent_matches_cim=" + $permMatchesCim' in perm
    assert "$permCimChecked -gt 0 -and $cimPerm -eq $perm" not in perm

    netcfg = _read("lab/netcfg.ps1")
    assert "function Normalize-NetGuid" in netcfg
    assert "function Get-JournalEntryForGuid" in netcfg
    assert "Normalize-NetGuid ([string]$p.NetCfgInstanceId)" in netcfg
    # Reapply must not flip createdParamKey when the param key existed before
    # apply, and must preserve origDefault/hadDefault for revert.
    reapply = netcfg[netcfg.index("if ($Action -eq 'reapply')"):netcfg.index("if ($Action -eq 'revert')")]
    assert "$paramKeyWasOriginal" in reapply
    assert "$paramMissing -and -not [bool]$j.createdParamKey -and -not $paramKeyWasOriginal" in reapply
    assert "preserve origDefault/hadDefault" in reapply
    assert "$j.origDefault =" not in reapply
    assert "Add-Member -NotePropertyName origDefault" not in reapply
    assert "if ($paramMissing -and -not [bool]$j.createdParamKey) {" not in reapply
    assert "New-ItemProperty -LiteralPath $ck.Path -Name 'NetworkAddress'" in reapply
    apply = netcfg[netcfg.index("if ($Action -eq 'apply')"):netcfg.index("if ($Action -eq 'reapply')")]
    assert "if (-not $keyNow -and -not $paramKeyExisted) { $createdParam = $true }" in apply
    assert "if ($madeParam -and -not $paramKeyExisted) { $createdParam = $true }" in apply
    revert = netcfg[netcfg.index("if ($Action -eq 'revert')"):]
    assert "$hadOriginalDefault = (($j.PSObject.Properties.Name -contains 'hadDefault') -and $j.hadDefault -eq $true)" in revert
    # Status permanent_residual is computed from permanent vs journal spoof or
    # current MAC, independent of whether a journal entry exists.
    status = netcfg[netcfg.index("if ($Action -eq 'status')"):netcfg.index("if ($Action -eq 'apply')")]
    assert "$permTarget = if ($j -and $j.spoof)" in status
    assert "$permResidual = [bool]($permPresent -and ($perm -ne $permTarget))" in status
    assert "$permLocals = [bool]($j -and $permPresent" not in status
    assert "[bool]($j -and $permPresent -and -not $permMatchesSpoof)" not in status

    kas = _read("lab/final/kaspoof.ps1")
    assert "function Normalize-NetGuid" in kas
    perm_info = kas[kas.index("function Get-NetPermanentResidualInfo"):kas.index("function Test-BluetoothPanAdapter")]
    assert "Normalize-NetGuid ([string]$e.guid)" in perm_info
    assert "Normalize-NetGuid ([string]$na.InterfaceGuid)" in perm_info
    assert ".ToLowerInvariant())] = ([string]$e.spoof)" not in perm_info


def test_bluetooth_virtual_adapter_and_service_state_contract() -> None:
    netcfg = _read("lab/netcfg.ps1")
    for token in (
        "function Test-BluetoothAdapter",
        "function Test-WifiDirectVirtualAdapter",
        "function Test-WanVirtualAdapter",
        "function Test-VirtualAdapter",
        "bluetooth=$bluetooth",
        "virtual=$virtual",
        "adapter_class=$adapterClass",
        "skipped_unsupported=True",
        "driver_honors_keyword=",
        "vwifimp/wanarp service state",
        "stopping/restarting vwifimp/wanarp is NOT needed",
        "Bluetooth PAN miniports",
    ):
        assert token in netcfg, token
    # Registry-keyword path must not stop/restart shared networking services.
    assert "Stop-Service" not in netcfg
    assert "Restart-Service" not in netcfg
    assert "Set-Service" not in netcfg
    # Virtual adapter without a class key is reported/skipped, not fatal.
    assert "if ($virtual) {" in netcfg
    # Bluetooth/virtual adapters still go through the journaled scrub path.
    assert "Get-NicScrubRoots $a $ck" in netcfg

    kas = _read("lab/final/kaspoof.ps1")
    disc = kas[kas.index("function Test-BluetoothPanAdapter"):kas.index("function Get-SpoofAdapterNames")]
    assert "Test-BluetoothPanAdapter" in disc
    assert "Test-VirtualNetAdapter" in disc
    assert "vwifimp/wanarp services are left untouched" in disc
    assert "Name -notmatch 'Bluetooth'" not in disc
    assert "InterfaceDescription -notmatch 'Bluetooth'" not in disc
    assert "$_.Status -ne 'Not Present'" in disc
    assert "$macBad = @($r -split" in kas
    assert "$_ -notmatch 'skipped_unsupported=True'" in kas
    assert "residual: an adapter driver ignored NetworkAddress" in kas

    cons = _read("lab/consistency-check.ps1")
    for token in (
        "function Test-BluetoothNetAdapter",
        "function Test-LaaMacClassNetAdapter",
        "$wifi = Test-LaaMacClassNetAdapter $na",
        "$laaClass = Test-LaaMacClassNetAdapter $na",
        "bluetooth=",
    ):
        assert token in cons, token
