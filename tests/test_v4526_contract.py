from __future__ import annotations

from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def _read(rel: str) -> str:
    return (ROOT / rel).read_text(encoding="utf-8")


def test_uefi_smbios_remaining_fields_and_indexing_contract() -> None:
    src = _read("lab/uefi/OemCfgUefi.c")
    # Type 0/1/2/3/4 new field offsets and per-field domains.
    for token in (
        "static void derive_date(",
        "static void make_domain_occ(",
        'derive_date(seed, domain, orig, val)',
        '"bios-vendor"',
        '"bios-version"',
        '"bios-date"',
        '"system-manufacturer"',
        '"system-product"',
        '"system-version"',
        '"baseboard-manufacturer"',
        '"baseboard-product"',
        '"baseboard-version"',
        '"chassis-manufacturer"',
        '"chassis-version"',
        '"processor-manufacturer"',
        '"processor-version"',
        "patch_pattern_string(s, 0x04, seed, \"bios-vendor\"",
        "patch_pattern_string(s, 0x05, seed, \"bios-version\"",
        "patch_date_string(s, seed, \"bios-date\", 0x08",
        "patch_pattern_string(s, 0x04, seed, \"system-manufacturer\"",
        "patch_pattern_string(s, 0x05, seed, \"system-product\"",
        "patch_pattern_string(s, 0x06, seed, \"system-version\"",
        "patch_date_string(s, seed, \"bios-date\", 0x08",
        "0x04, \"baseboard-manufacturer\"",
        "0x05, \"baseboard-product\"",
        "0x06, \"baseboard-version\"",
        "0x04, \"chassis-manufacturer\"",
        "0x06, \"chassis-version\"",
        "0x07, \"processor-manufacturer\"",
        "0x10, \"processor-version\"",
        "if (g_fields & 256)",
        "g_fields = 0x1FF;",
        "static u32 g_fields = 0x1FF;",
        "if (index == 0) { s_copy(out, 64, base); return; }",
        "Processor Family",
        "Processor ID CPUID (0x08..0x0F) and hardware topology",
        "u32 idx = t2_idx++;",
        "u32 idx = t3_idx++;",
        "u32 idx = t4_idx++;",
        "u32 idx = t22_idx++;",
    ):
        assert token in src, token
    # Type 3 v4.5.18 chassis serial policy preserved with indexed domain.
    assert "if (get_string(s, 0x07, orig, sizeof(orig)) && orig[0] != 0)" in src
    assert 'make_domain_occ(dom, "chassis-serial", idx)' in src
    assert "!is_placeholder(orig)" in src
    # Multi-instance old fields remain indexed while occurrence 0 keeps legacy names.
    for dom in ("baseboard-serial", "baseboard-asset", "chassis-asset",
                "chassis-oem", "processor-serial", "processor-asset",
                "processor-part", "battery-serial"):
        assert f'"{dom}"' in src
    # Type 0 date shapes and validation.
    assert "is_date_digits(orig, 2) && is_date_digits(orig + 3, 2)" in src
    assert "is_date_digits(orig, 4) && is_date_digits(orig + 5, 2)" in src
    assert "2000 + (u32)h[2] % 100" in src
    assert "1 + (u32)h[0] % 12" in src


def test_cfgctl_mirrors_smbios_fields_caches_and_selftest_vectors() -> None:
    src = _read("lab/CfgCtl.cpp")
    for token in (
        "std::string SmbiosOccurrenceDomain(",
        "std::string DeriveSmbiosDate(",
        "std::string DeriveSmbiosField(",
        "std::string DeriveSmbiosDateField(",
        "std::string DeriveSmbiosChassisSerialAt(",
        "processorManufacturer",
        "processorVersion",
        "hasType4",
        "type == 4 && !id.hasType4",
        "type == 0 && !id.hasType0",
        "type == 1 && !id.hasType1",
        "type == 2 && !id.hasType2",
        "type == 3 && !id.hasType3",
        'deriveField(id.biosVendor, "bios-vendor", false)',
        'deriveField(id.biosVersion, "bios-version", false)',
        'DeriveSmbiosDateField(seedUtf8, id.biosDate, 0)',
        'deriveField(id.manufacturer, "system-manufacturer", false)',
        'deriveField(id.product, "system-product", false)',
        'deriveField(id.version, "system-version", false)',
        'deriveField(id.boardManufacturer, "baseboard-manufacturer", false)',
        'deriveField(id.boardProduct, "baseboard-product", false)',
        'deriveField(id.boardVersion, "baseboard-version", false)',
        'deriveField(id.chassisManufacturer, "chassis-manufacturer", false)',
        'deriveField(id.chassisVersion, "chassis-version", false)',
        'DeriveSmbiosChassisSerialAt(seedUtf8, id.chassisSerial, 0)',
        "if (!allowPlaceholderOrig && IsSmbiosPlaceholder(orig)) return;",
        "planCopy(si, L\"BIOSVendor\"",
        "planCopy(si, L\"BIOSVersion\"",
        "planCopy(si, L\"BIOSReleaseDate\"",
        "planCopy(si, L\"SystemManufacturer\"",
        "planCopy(si, L\"SystemProductName\"",
        "planCopy(si, L\"SystemVersion\"",
        "planCopy(si, L\"BaseBoardManufacturer\"",
        "planCopy(si, L\"BaseBoardProduct\"",
        "planCopy(si, L\"BaseBoardVersion\"",
        "planCopy(si, L\"ChassisManufacturer\"",
        "planCopy(si, L\"ChassisVersion\"",
        "planCopy(hc, L\"BIOSReleaseDate\"",
        "planCopy(hb, L\"BIOSReleaseDate\"",
        "syncVal(key, L\"BIOSReleaseDate\", id.biosDate)",
        "syncVal(key, L\"ChassisManufacturer\", id.chassisManufacturer)",
        "syncVal(key, L\"ChassisVersion\", id.chassisVersion)",
        'check(DeriveSmbiosPattern("test-seed", "bios-vendor", "AMI") == "MBG",',
        'check(DeriveSmbiosPattern("test-seed", "bios-version", "1.23.4") == "8.28.5",',
        '"smbios system manufacturer/product/version vectors"',
        '"smbios baseboard manufacturer/product/version vectors"',
        '"smbios chassis manufacturer/version vectors"',
        '"smbios processor manufacturer/version vectors"',
        '"smbios bios date MM/DD/YYYY shape vector"',
        '"smbios bios date ISO/two-digit shapes"',
        '"smbios bios date non-date fallback"',
        '"smbios bios date field placeholder/empty skipped"',
        '"smbios new field placeholder/empty skipped"',
        '"smbios baseboard multi-structure indexed domains"',
        '"smbios processor multi-structure indexed domains"',
        '"smbios chassis serial indexed policy"',
        '"smbios indexed field domain suffix vectors"',
    ):
        assert token in src, token
    # Empty/placeholder field cache policy and non-matching cache values preserved.
    assert "if (orig.empty() || derived.empty() || orig == derived) return;" in src
    assert "if (WideToUtf8(RegStringFromBytes(v.data)) != orig) return;" in src
    assert "if (orig.empty() || IsSmbiosPlaceholder(orig)) return std::string();" in src
    # v4.5.29 immediate SMBIOS cache patch + journal/scrub/selftest contract.
    for token in (
        "const wchar_t* const kMssmbiosDataKey =",
        "const wchar_t* const kMssmbiosDataValue = L\"SMBiosData\";",
        "bool ParseSmbiosRawBlob(",
        "bool BuildDerivedSmbiosTable(",
        "bool ChooseSmbiosCacheSource(",
        "enum class SmbiosCacheScrubAction",
        "SmbiosCacheScrubAction DecideSmbiosCacheScrub(",
        "void AddSmbiosLiveCachePlan(",
        "AddSmbiosOemCachePlan(plan, seedUtf8, smbSrc.identity);",
        "AddSmbiosLiveCachePlan(plan, seedUtf8, smbSrc.blob);",
        "ReadSmbiosPlanSource",
        "AddRegBinaryPlan(plan, kMssmbiosDataKey, kMssmbiosDataValue, derived);",
        "BuildDerivedSmbiosTable(seedUtf8, source, derived, &info)",
        "cache_source",
        "smbios cache: skipped (",
        "smbios cache: live SMBiosData rewritten (",
        "firmware raw table still original until UEFI reboot",
        "SmbiosCacheScrubAction::AlreadyDerived",
        "SmbiosCacheScrubAction::SkipUnrelated",
        "smbios_cache_already_derived=",
        "smbios_cache_skipped=",
        "smbios table rewrite length and header preserved",
        "smbios table rewrite type0 fields",
        "smbios table rewrite type1 serial relation",
        "smbios table rewrite type1 uuid MAC-coherent vector",
        "smbios table rewrite type2 domains",
        "smbios table rewrite type3 chassis serial and oem",
        "smbios table rewrite type4 domains",
        "smbios table rewrite type17 populated indexed domains",
        "smbios table rewrite type17 empty slot preserved",
        "smbios table rewrite type22 battery serial",
        "smbios table rewrite type11 token scrub",
        "smbios cache restore original exact",
        "smbios cache journal original roundtrip",
        "smbios cache scrub rewrite and idempotent",
        "smbios cache scrub unrelated refresh preserved",
        "smbios cache raw/cache mismatch prefers cache",
        "smbios cache source raw aligned",
        "smbios cache source cache fallback",
        "smbios table malformed short no-op",
        "smbios table unsupported length no-op",
        "smbios table malformed string set no-op",
        "smbios table malformed missing end no-op",
        "smbios table unsupported structure no-op",
    ):
        assert token in src, token


def test_reporting_docs_and_version_4526() -> None:
    build = _read("lab/final/build-release.ps1")
    verify = _read("lab/final/verify-reproducible-build.ps1")
    assert "[string]$Version = '5.0.1'" in build
    assert "[string]$Version = '5.0.1'" in verify
    assert "V4.5.26:" in build
    assert "5.0.1" in verify
    roadmap = _read("docs/v2-roadmap.md")
    release = _read("docs/release-steps.md")
    readme = _read("lab/driver/byovd/README.md")
    assert "4.5.1–4.5.27" in roadmap
    assert "4.5.26 — SMBIOS remaining field coverage" in roadmap
    assert "V4.5.26 host-side tests" in release
    assert "V4.5.26 Windows x64/arm64 build + reproducibility + LAPTOP validation:" in release
    assert "36 PASS checks" in release
    assert "V4.5.26" in readme and "SMBIOS remaining field coverage" in readme
    # New reporting fields in audit/consistency (hashes/counts only).
    audit = _read("lab/uefi-audit.ps1")
    for token in ("T2{mfg=", "T2{", "T3{mfg=", "family=\" + b[p + 6]", "cpuid=", "raw.type1 serial="):
        assert token in audit, token
    assert "product=\" + $sm[4]" not in audit
    cons = _read("lab/consistency-check.ps1")
    for token in (
        "biosreg.BIOSVersion==bios.smbiosBIOSVersion",
        "biosreg.SystemVersion==csp.version",
        "biosreg.BaseBoardManufacturer==baseboard.manufacturer",
        "biosreg.BaseBoardProduct==baseboard.product",
        "biosreg.BaseBoardVersion==baseboard.version",
        "biosreg.ChassisManufacturer==chassis.manufacturer",
        "biosreg.ChassisVersion==chassis.version",
        "sysinfo.ChassisManufacturer==chassis.manufacturer",
        "hardwareconfig.BIOSVersion==bios.smbiosBIOSVersion",
        "hardwareconfig.BaseBoardVersion==baseboard.version",
        "hardwareconfig.ChassisVersion==chassis.version",
        "SmbiosBlobHeaderValid",
        "SmbiosType1FromBlob",
        "smbios.cache_present=",
        "smbios.cache_alignment=",
        "cache_uuid_matches_raw=",
        "cache_serial_matches_raw=",
        "cache_header_valid=",
        "smbios.cache.headerValid",
        "matches_raw=",
        "matches_cache=",
        "biosreg.SystemUUID==csp.uuid",
        "sysinfo.SystemUUID==csp.uuid",
        "hardwareconfig.SystemUUID==csp.uuid",
    ):
        assert token in cons, token
    # Architecture unchanged: no auto-load reintroduction, manual two-phase kept.
    kas = _read("lab/final/kaspoof.ps1")
    assert "auto-load-driver" not in kas and "Ensure-Phase2LoadTask" not in kas
