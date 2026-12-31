from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def _read(rel: str) -> str:
    return (ROOT / rel).read_text(encoding="utf-8")


def test_v500_version_defaults_and_release_notes() -> None:
    build = _read("lab/final/build-release.ps1")
    verify = _read("lab/final/verify-reproducible-build.ps1")
    assert "[string]$Version = '5.0.0'" in build
    assert "[string]$Version = '5.0.0'" in verify
    assert "[string]$Version = '4.5.27'" not in build
    assert "[string]$Version = '4.5.27'" not in verify
    assert "V5.0.0:" in build
    notes = build[build.index("V5.0.0:") : build.index("REQUIREMENTS:")]
    lowered = notes.lower()
    for token in (
        "gpu uuid",
        "enum",
        "device parameters",
        "control\\video",
        "nvidia",
        "clientuuid",
        "persistenceidentifier",
        "chipsetmatchid",
        "journal",
        "restore",
        "scrub",
        "derived_v4",
        "kernel-driver",
        "dxgi",
        "nvapi",
        "nvml",
        "residual",
        "permanentaddress",
        "ndis",
        "reapply",
        "skipped_unsupported",
        "bluetooth",
        "sibling",
        "vwifimp/wanarp",
        "left untouched",
        "128-bit",
        "16 bytes",
        "master-",
        "1-63",
        "printable",
        "plaintext",
        "esp",
        "digitalproductid",
        "productid",
        "advancedpid",
        "activationid",
        "hardwareid",
        "--spp-identifiers",
        "--skip-spp",
        "scrub guard",
        "mslicensing",
        "clienthwid",
        "cdkeybytes",
        "backupproductkeydefault",
        "tokens.dat",
        "wmi",
        "product-key",
        "smbios",
        "uuid",
        "ethernet",
        "mac",
        "cfgctl",
        "uefi",
        "system-serial",
        "mssmbios",
        "smbiosdata",
        "raw/cache mismatch",
        "until uefi reboot",
        "manufacturer prefix",
        "nvme oui",
        "entropy",
        "placeholder",
        "hex",
        "hvci",
        "vbs",
        "blocklist",
        "exclusion",
        "preexisted",
        "defender",
        "two-phase",
        "sync",
        "pending",
    ):
        assert token in lowered, token


def test_v500_docs_cover_layers_and_honest_validation_state() -> None:
    roadmap = _read("docs/v2-roadmap.md")
    release = _read("docs/release-steps.md")
    readme = _read("lab/driver/byovd/README.md")
    for name, text in (("roadmap", roadmap), ("release", release), ("readme", readme)):
        assert "V5.0.0" in text, name
        lowered = text.lower()
        assert "residual" in lowered, name
        assert "pending" in lowered or "not done" in lowered, name
        for token in (
            "vwifimp",
            "wanarp",
            "bluetooth",
            "--spp-identifiers",
            "--skip-spp",
            "mslicensing",
            "smbiosdata",
            "mssmbios",
            "dxgi",
            "nvapi",
            "nvml",
            "nvme oui",
        ):
            assert token in lowered, (name, token)
    # Release steps records host-side validation and the Sync-caused hardware
    # re-baseline/reimage requirement rather than claiming V5 hardware results.
    rel = release[release.index("V5.0.0") :]
    rel_low = rel.lower()
    for token in (
        "host-side",
        "pytest",
        "314",
        "asan",
        "uefi",
        "laptop",
        "sync",
        "hostname",
        "machineguid",
        "volume serial",
        "asio3",
        "asusgio3",
        "re-baseline",
        "reimage",
        "build",
        "reproducib",
        "pending",
    ):
        assert token in rel_low, token
    # The historical V4.5 range and release checklist remain intact.
    assert "4.5.1–4.5.27" in roadmap
    assert "V4.5.27 Windows x64/arm64 build + LAPTOP validation:" in release
    # Docs must not fabricate a V5 hardware PASS result.
    assert not re.search(r"V5\.0\.0 Windows x64/arm64 build \+ LAPTOP validation:", release)
