from __future__ import annotations

from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
LAB = ROOT / "lab"


def _read(rel: str) -> str:
    return (ROOT / rel).read_text(encoding="utf-8")


def test_cfgctl_tpm_journal_marker_and_rescrub_contract() -> None:
    text = _read("lab/CfgCtl.cpp")
    # Journal marker preserves --skip-tpm / --skip-registry across scrub-net.
    assert "# tpm-layer active" in text
    assert "# tpm-layer skipped" in text
    assert "JournalTpmLayerActive" in text
    assert "TpmJournalMarker" in text
    assert "WriteJournal(seed, recs, TpmJournalMarker(options))" in text
    # Boot scrub re-scrubs TPM EK caches only through marker/legacy inference.
    scrub_start = text.index("int CmdScrubNet(bool quiet) {")
    scrub_end = text.index("// status (read-only)", scrub_start)
    scrub_body = text[scrub_start:scrub_end]
    assert "JournalTpmLayerActive(journal)" in scrub_body
    assert "ScrubTpmCaches()" in scrub_body
    assert "tpm_cert_cache_removed=" in scrub_body
    assert "tpm_identity_values_removed=" in scrub_body
    # TPM layer remains registry-cache only: no TPM/TBS/NCrypt command APIs.
    assert "Tbsi_" not in text
    assert "Tpm2_" not in text
    assert "NCrypt" not in text
    assert "Clear-Tpm" not in text
    assert "Disable-Tpm" not in text
    # Selftest coverage for markers, --skip-tpm, journaling and legacy inference.
    for label in (
        "tpm ekpub value name",
        "tpm non-cache keys not scrubbed",
        "tpm keytree removal journaled",
        "tpm ekpub removal journaled",
        "tpm marker default active",
        "tpm marker --skip-tpm",
        "tpm journal marker active roundtrip",
        "tpm journal marker skipped roundtrip",
        "tpm legacy journal inference active",
        "tpm legacy journal inference inactive",
    ):
        assert label in text


def test_tpm_diagnostics_and_tpm_off_reporting_contract() -> None:
    consistency = _read("lab/consistency-check.ps1")
    for token in (
        "tpm.present=",
        "tpm.ready=",
        "tpm.off=",
        "tpm.ek_cert_cache_entries=",
        "ekpub_present=",
        "tpm.layer_active=",
        "tpm.ek_cert_cache_cleared",
        "tpm.ekpub_cache_cleared",
        "tpm.off_state=1",
    ):
        assert token in consistency
    kaspoof = _read("lab/final/kaspoof.ps1")
    assert "scrub-net --quiet" in kaspoof
    assert "ek_cert_cache_entries=" in kaspoof
    assert "TPM EK registry caches" in kaspoof
    assert "tpm_present=" in kaspoof
    uefi_audit = _read("lab/uefi-audit.ps1")
    assert "tpm=present:" in uefi_audit
    assert "ekpub_present:" in uefi_audit


