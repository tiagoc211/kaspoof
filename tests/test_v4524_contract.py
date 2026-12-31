from __future__ import annotations

import hashlib
import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]

# Curated fallback OUIs shared by lab/netcfg.ps1, lab/final/kaspoof.ps1 and
# lab/CfgCtl.cpp. All are real, globally administered unicast prefixes:
# Intel, Realtek, Broadcom, Intel, Intel, GIGA-BYTE, Dell, Micro-Star.
FALLBACK_OUIS = [
    "001b21",
    "00e04c",
    "001018",
    "3c5282",
    "50eb71",
    "b42e99",
    "f48e38",
    "2cf05d",
]


def _read(rel: str) -> str:
    return (ROOT / rel).read_text(encoding="utf-8")


def _sha(text: str) -> bytes:
    return hashlib.sha256(text.encode("ascii")).digest()


def _valid_global_unicast(orig: str) -> bool:
    if not re.fullmatch(r"[0-9a-f]{12}", orig):
        return False
    if orig in ("000000000000", "ffffffffffff"):
        return False
    b = bytes.fromhex(orig)
    if (b[0] & 0x03) != 0:
        return False
    oui = orig[:6]
    if oui in ("000000", "ffffff"):
        return False
    return True


def _set_laa(mac: str) -> str:
    b0 = (int(mac[:2], 16) | 0x02) & 0xFE
    return f"{b0:02x}" + mac[2:]


def _derive_mac(seed: str, orig: str, wireless: bool = False) -> str:
    """Host reference for netcfg.ps1 Get-DerivedMac / CfgCtl DeriveMacFromOriginal."""
    norm = orig.lower()
    is_hex = bool(re.fullmatch(r"[0-9a-f]{12}", norm))
    out = ""
    if is_hex and _valid_global_unicast(norm):
        oui, orig_tail = norm[:6], norm[6:]
        for attempt in range(32):
            domain = f"hwidlab/net/v2/{seed}:{norm}" + (f":{attempt}" if attempt else "")
            tail = _sha(domain)[:3].hex()
            cand = oui + tail
            if wireless:
                cand = _set_laa(cand)
            if tail != orig_tail and cand != norm:
                out = cand
                break
    if not out:
        key = norm if is_hex else "invalid:" + norm
        last = ""
        for attempt in range(32):
            domain = f"hwidlab/net/v2/fallback/{seed}:{key}" + (f":{attempt}" if attempt else "")
            h = _sha(domain)
            last = FALLBACK_OUIS[h[0] % len(FALLBACK_OUIS)] + h[1:4].hex()
            if wireless:
                last = _set_laa(last)
            if not is_hex or last != norm:
                out = last
                break
        if not out:
            out = last
    if wireless:
        out = _set_laa(out)
    return out


def _derive_fallback_key(seed: str, key: str) -> str:
    for attempt in range(32):
        domain = f"hwidlab/net/v2/fallback/{seed}:{key}" + (f":{attempt}" if attempt else "")
        h = _sha(domain)
        return FALLBACK_OUIS[h[0] % len(FALLBACK_OUIS)] + h[1:4].hex()
    raise AssertionError("unreachable")


def _dash(mac: str) -> str:
    return "-".join(mac[i : i + 2] for i in range(0, 12, 2)).upper()


def _netcfg_ouis(src: str) -> list[str]:
    m = re.search(r"\$script:NetMacV2FallbackOuis\s*=\s*@\(([^)]*)\)", src)
    assert m, "netcfg fallback OUI list not found"
    return re.findall(r"'([0-9a-f]{6})'", m.group(1))


def _cfgctl_ouis(src: str) -> list[str]:
    m = re.search(r"kNetMacV2FallbackOuis\[\]\[3\]\s*=\s*\{(.*?)\};", src, re.S)
    assert m, "CfgCtl fallback OUI table not found"
    triples = re.findall(
        r"\{\s*0x([0-9A-Fa-f]{2}),\s*0x([0-9A-Fa-f]{2}),\s*0x([0-9A-Fa-f]{2})\s*\}",
        m.group(1),
    )
    return ["".join(t).lower() for t in triples]


def _kaspoof_ouis(src: str) -> list[str]:
    m = re.search(r"function Get-DerivedNetMac.*?\$ouis\s*=\s*@\(([^)]*)\)", src, re.S)
    assert m, "kaspoof Get-DerivedNetMac OUI list not found"
    return re.findall(r"'([0-9a-f]{6})'", m.group(1))


VECTORS = [
    # (seed, orig_lower, expected_lower, preserves_oui)
    ("seed-a", "001b21aabbcc", "001b210bdc16", True),
    ("phase4-net-laptop", "3c5282123456", "3c52827d9f4d", True),
    ("seed-b", "001b21aabbcc", "001b21e3cf43", True),
    ("seed-a", "020000000099", "00e04c6826ed", False),  # LAA fallback
    ("seed-a", "01005e000001", "3c52822447c6", False),  # multicast fallback
    ("seed-a", "000000000000", "001b21efb3a0", False),  # all-zero fallback
    ("seed-a", "ffffffffffff", "50eb714f24fb", False),  # broadcast fallback
    ("seed-a", "feb21435bf64", "001b21e3167c", False),  # LAA gateway fallback
]


def test_shared_fallback_oui_lists_and_golden_vectors() -> None:
    netcfg = _read("lab/netcfg.ps1")
    cfg = _read("lab/CfgCtl.cpp")
    kas = _read("lab/final/kaspoof.ps1")
    assert _netcfg_ouis(netcfg) == FALLBACK_OUIS
    assert _cfgctl_ouis(cfg) == FALLBACK_OUIS
    assert _kaspoof_ouis(kas) == FALLBACK_OUIS

    # Every fallback prefix must itself be a real global-unicast OUI.
    for oui in FALLBACK_OUIS:
        b0 = int(oui[:2], 16)
        assert (b0 & 0x03) == 0, oui
        assert oui not in ("000000", "ffffff")
        assert oui[:2] != "02"

    for seed, orig, expected, preserves in VECTORS:
        got = _derive_mac(seed, orig)
        assert got == expected, (seed, orig)
        assert got != orig
        assert re.fullmatch(r"[0-9a-f]{12}", got)
        b = bytes.fromhex(got)
        assert (b[0] & 0x03) == 0, got  # unicast + globally administered
        assert got not in ("000000000000", "ffffffffffff")
        assert got[:6] in FALLBACK_OUIS or got[:6] == orig[:6]
        assert got[:6] != "020000" and got[:6] != "02"
        if preserves:
            assert got[:6] == orig[:6]
            assert got[6:] != orig[6:]
        else:
            assert got[:6] in FALLBACK_OUIS
        assert got == _derive_mac(seed, orig)  # deterministic/idempotent
        assert got != _derive_mac(seed + "-other", orig)  # seed separated
        # Wireless adapters (Native 802.11 / NdisPhysicalMedium 9) use the same
        # derivation with the LAA bit set (unicast stays 0 in the low bits).
        got_wifi = _derive_mac(seed, orig, wireless=True)
        assert got_wifi == _set_laa(got)
        assert got_wifi != orig
        bw = bytes.fromhex(got_wifi)
        assert (bw[0] & 0x03) == 0x02, got_wifi  # unicast + locally administered
        assert got_wifi[2:] == got[2:]
        assert got_wifi != got
        # Golden vectors are shared with netcfg comments and CfgCtl selftest.
        dash = _dash(got)
        assert dash in cfg, dash
        if seed == "seed-a" and orig == "001b21aabbcc":
            assert dash in netcfg
            assert _dash(got_wifi) in netcfg
            assert _dash(got_wifi) in _read("lab/final/kaspoof.ps1")
        if seed == "seed-a" and orig == "020000000099":
            assert dash in netcfg
    assert _derive_mac("seed-a", "001b21aabbcc", wireless=True) == "021b210bdc16"
    assert _derive_mac("seed-a", "020000000099", wireless=True) == "02e04c6826ed"

    # Gateway seed-only (active ARP/NetworkList/DHCP cache) and DUID link MAC.
    gw_a = _derive_fallback_key("seed-a", "gateway")
    gw_b = _derive_fallback_key("seed-b", "gateway")
    assert gw_a == "001b2131d073" and gw_b == "001b21555813"
    assert gw_a != gw_b
    assert _dash(gw_a) in netcfg and _dash(gw_a) in cfg
    duid_ll = _derive_fallback_key("seed-a", "dhcpv6-duid")
    assert duid_ll == "2cf05dd84508"
    assert _dash(duid_ll) in cfg
    for mac in (gw_a, gw_b, duid_ll):
        assert (bytes.fromhex(mac)[0] & 0x03) == 0
        assert mac[:6] in FALLBACK_OUIS


def test_netcfg_realistic_derivation_journal_and_restore_contract() -> None:
    src = _read("lab/netcfg.ps1")
    assert "hwidlab/net/v2/" in src
    assert "hwidlab/net/v2/fallback/" in src
    assert "hwidlab/net/v1/" not in src
    assert "return ('02' + $tok)" not in src
    assert "function Get-DerivedMac" in src
    assert "function Test-GlobalUnicastMac12" in src
    assert "0x03) -eq 0" in src
    assert "000000000000" in src and "ffffffffffff" in src
    assert "000000" in src and "ffffff" in src
    assert "for ($attempt = 0; $attempt -lt 32; $attempt++)" in src
    # Ethernet stays globally administered; wireless adapters get an LAA MAC.
    assert "current_is_global_unicast=" in src
    assert "current_is_locally_administered=" not in src
    assert "mac_is_global_unicast=" in src
    assert "current_is_laa_unicast=" in src and "mac_is_laa_unicast=" in src
    assert "function Test-LocallyAdministeredUnicastMac12" in src
    assert "function Set-MacLaa" in src
    assert "function Test-WirelessAdapter" in src
    assert "NdisPhysicalMedium" in src and "802\\.11" in src
    assert "Get-DerivedMac $Seed $orig -Wireless:$wireless" in src
    assert "wireless        = [bool]$wireless" in src
    assert "mac_class_ok=" in src
    # Journal/restore/reapply/idempotence: re-derive from journaled original.
    assert "$orig = [string]$j.original" in src
    assert "Get-DerivedMac $Seed $orig" in src
    assert "Get-MacRegistryScrubPlan $scrubRoots $orig $spoof $priorScrubs" in src
    assert "Save-Journal $entries" in src
    assert "permanent_fallback" in src
    assert "if ($perm.Length -eq 12 -and $perm -ne $cur)" in src
    assert "Restore-MacRegistryScrubs @($j.scrubs)" in src
    # kaspoof helper kept in lockstep; no old 02/v1 derivation remains.
    kas = _read("lab/final/kaspoof.ps1")
    assert "hwidlab/net/v1/" not in kas
    assert "hwidlab/net/v2/" in kas and "hwidlab/net/v2/fallback/" in kas
    assert "function Get-DerivedNetMac" in kas
    assert "Get-DerivedNetMac([string]$seed, [string]$orig12, [switch]$Wireless)" in kas
    # Consistency checker enforces the adapter-class bits (LAA for wireless,
    # global for Ethernet) in addition to mac==NetworkAddress.
    cons = _read("lab/consistency-check.ps1")
    assert "function Get-MacBits" in cons and "function Test-WirelessNetAdapter" in cons
    assert "nic.\" + $na.Name + \".mac_is_laa_unicast\"" in cons
    assert "nic.\" + $na.Name + \".mac_is_global_unicast\"" in cons
    assert "nic.\" + $na.Name + \".networkaddress_is_laa_unicast\"" in cons
    assert "nic.\" + $na.Name + \".networkaddress_is_global_unicast\"" in cons


def test_cfgctl_network_cache_and_duid_consistency() -> None:
    src = _read("lab/CfgCtl.cpp")
    assert "hwidlab/net/v2/" in src
    assert "hwidlab/net/v2/fallback/" in src
    assert "hwidlab/net/v1/" not in src
    assert '"arp-mac"' not in src
    assert '"net-gateway:"' not in src
    assert "hwidlab/hwidctl/v1/dhcpv6-duid:" not in src
    assert "bool IsGlobalUnicastMac(const Mac6& mac)" in src
    assert "Mac6 DeriveFallbackMac(" in src
    assert "Mac6 DeriveMacFromOriginal(" in src
    assert "Mac6 DeriveMac(const std::string& seed)" in src
    assert "Mac6 DeriveGatewayMac(const std::string& seed, const Mac6& orig)" in src
    # No bit-clearing/'02' LAA spoof remains in network MAC/DUID paths.
    assert "| 0x02" not in src
    assert "((mac[0] & 0xFC) | 0x02)" not in src
    gw_body = src[src.index("Mac6 DeriveGatewayMac") : src.index("bool SendArpGatewayMac")]
    assert "return DeriveMacFromOriginal(seed, orig);" in gw_body
    duid_body = src[src.index("Bytes DeriveDhcpv6Duid") : src.index("std::wstring RandomSeed")]
    assert 'DeriveFallbackMac(seedUtf8, "dhcpv6-duid", nullptr)' in duid_body
    assert "nd.end() - 6" in duid_body
    # Active ARP/NetworkList signature and DHCP gateway cache share DeriveMac.
    assert "const Mac6 arpSpoofMac = DeriveMac(seedUtf8);" in src
    assert "const Mac6 spoofGw = DeriveMac(seedUtf8);" in src
    assert "Mac6 replacement = arpSpoofMac;" in src
    assert "replacement = DeriveGatewayMac(seedUtf8, orig);" in src
    assert "std::copy(spoofGw.begin(), spoofGw.end(), data.end() - 6);" in src
    assert "repl = spoofGw;" in src
    # Selftest covers all shared contract categories.
    for label in (
        "mac derived globally administered unicast",
        "mac preserves real OUI",
        "mac OUI preservation vector",
        "mac derive deterministic and seed separated",
        "mac LAA fallback vector",
        "mac all-zero fallback vector",
        "mac broadcast fallback vector",
        "mac multicast fallback vector",
        "mac seed-only gateway fallback vector",
        "net gateway mac LAA fallback derived globally administered",
        "net gateway mac preserves OUI and matches adapter derivation",
        "dhcpv6 duid link-layer globally administered unicast",
    ):
        assert label in src, label


def test_v4524_version_and_docs() -> None:
    build = _read("lab/final/build-release.ps1")
    verify = _read("lab/final/verify-reproducible-build.ps1")
    assert "[string]$Version = '4.5.27'" in build
    assert "[string]$Version = '4.5.27'" in verify
    assert "V4.5.24:" in build
    note = build[build.index("V4.5.24:") : build.index("V4.5.24:") + 900]
    for token in ("OUI", "fallback", "global-unicast", "netcfg", "CfgCtl", "DUID", "PermanentAddress"):
        assert token in note, token
    roadmap = _read("docs/v2-roadmap.md")
    release = _read("docs/release-steps.md")
    readme = _read("lab/driver/byovd/README.md")
    assert "4.5.1–4.5.27" in roadmap
    assert "4.5.24 — realistic global-unicast MAC derivation" in roadmap
    assert "curated" in roadmap.lower() and "permanentaddress" in roadmap.lower()
    assert "V4.5.24 host-side tests" in release
    assert "V4.5.24 Windows x64/arm64 build + LAPTOP validation:" in release
    assert "Wi-Fi 2 wireless=True mac_class=laa_unicast" in release
    assert "V4.5.24" in readme and "OUI" in readme and "fallback" in readme
    assert "PermanentAddress" in readme
    # Manual two-phase
    for removed in ("auto-load-driver", "phase2-task"):
        assert removed not in _read("lab/final/kaspoof.ps1")
    assert "STATE: PHASE 2 PENDING" in _read("lab/final/kaspoof.ps1")
