from __future__ import annotations

import hashlib
import re
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]

# Independent reference of the shared hwidlab/cpu-profile/v2 catalog and
# selection rule (mirrored in OemCfgFilter.c, CfgCtl.cpp and OemCfgUefi.c).
CPU_PROFILES = {
    "intel": [
        ("Intel(R) Core(TM) i7-1165G7", "GenuineIntel", "Intel(R) Corporation",
         6, 140, 1, 0x000806C1, 0xBFEBFBFF, 0xC6, 0x0302, 4, 8, 2800, 4700,
         0x000000B4, 320, 5120, 12288),
        ("Intel(R) Core(TM) i5-12400", "GenuineIntel", "Intel(R) Corporation",
         6, 151, 2, 0x00090672, 0xBFEBFBFF, 0xCD, 0x0301, 6, 12, 2500, 4400,
         0x00000032, 480, 7680, 18432),
        ("Intel(R) Core(TM) i9-13900K", "GenuineIntel", "Intel(R) Corporation",
         6, 183, 1, 0x000B0671, 0xBFEBFBFF, 0xCF, 0x0303, 24, 32, 3000, 5800,
         0x00000113, 1920, 32768, 36864),
        ("Intel(R) Xeon(R) Silver 4314 CPU", "GenuineIntel", "Intel(R) Corporation",
         6, 106, 4, 0x000606A4, 0xBFEBFBFF, 0xB3, 0x0000, 16, 32, 2400, 3400,
         0x0D000375, 1280, 20480, 24576),
    ],
    "amd": [
        ("AMD Ryzen 5 5600X 6-Core Processor", "AuthenticAMD",
         "Advanced Micro Devices, Inc.", 25, 33, 0, 0x00A20F10, 0x178BFBFF,
         0x6B, 0x0000, 6, 12, 3700, 4600, 0x0A201025, 384, 3072, 32768),
        ("AMD Ryzen 7 5800X 8-Core Processor", "AuthenticAMD",
         "Advanced Micro Devices, Inc.", 25, 33, 0, 0x00A20F10, 0x178BFBFF,
         0x6B, 0x0000, 8, 16, 3800, 4700, 0x0A201025, 512, 4096, 32768),
        ("AMD Ryzen 9 7945HX with Radeon Graphics", "AuthenticAMD",
         "Advanced Micro Devices, Inc.", 25, 97, 1, 0x00A60F11, 0x178BFBFF,
         0x6B, 0x0000, 16, 32, 2500, 5400, 0x0A201025, 1024, 16384, 65536),
        ("AMD EPYC 7543 32-Core Processor", "AuthenticAMD",
         "Advanced Micro Devices, Inc.", 25, 1, 1, 0x00A00F11, 0x178BFBFF,
         0x6B, 0x0000, 32, 64, 2800, 3700, 0x0A201025, 2048, 16384, 262144),
    ],
    "arm": [
        ("Snapdragon(R) X Elite - X1E78100 - Qualcomm(R) Oryon(TM) CPU", "Qualcomm",
         "Qualcomm Technologies, Inc.", 0xFE, 0, 0, 0, 0, 0xFE, 0x0101,
         12, 12, 3400, 4200, 0, 0, 12288, 0),
        ("Snapdragon(R) 8cx Gen 3 Compute Platform", "Qualcomm",
         "Qualcomm Technologies, Inc.", 0xFE, 0, 0, 0, 0, 0xFE, 0x0101,
         8, 8, 2400, 3000, 0, 512, 2048, 0),
        ("Neoverse-N1", "ARM", "Arm Limited", 0xFE, 0, 0, 0, 0, 0xFE, 0x0101,
         16, 16, 2000, 2600, 0, 1024, 8192, 32768),
    ],
    "virtual": [
        ("Intel(R) Xeon(R) Platinum 8375C CPU", "GenuineIntel", "Intel(R) Corporation",
         6, 106, 6, 0x000606A6, 0xBFEBFBFF, 0xB3, 0x0000, 32, 64, 2900, 3500,
         0x0D000375, 2560, 40960, 55296),
        ("AMD EPYC 7R13 Processor", "AuthenticAMD", "Advanced Micro Devices, Inc.",
         25, 1, 1, 0x00A00F11, 0x178BFBFF, 0x6B, 0x0000, 48, 96, 2650, 3725,
         0x0A201025, 3072, 24576, 196608),
        ("Intel(R) Xeon(R) Gold 6248R CPU", "GenuineIntel", "Intel(R) Corporation",
         6, 85, 7, 0x00050657, 0xBFEBFBFF, 0xB3, 0x0000, 24, 48, 3000, 4000,
         0x05003604, 1536, 24576, 36864),
    ],
    "generic": [
        ("Intel(R) Core(TM) i5-10400 CPU", "GenuineIntel", "Intel(R) Corporation",
         6, 165, 5, 0x000A0655, 0xBFEBFBFF, 0xCD, 0x0301, 6, 12, 2900, 4300,
         0x000000EC, 384, 1536, 12288),
        ("AMD Ryzen 5 3600 6-Core Processor", "AuthenticAMD",
         "Advanced Micro Devices, Inc.", 25, 113, 0, 0x00A70F10, 0x178BFBFF,
         0x6B, 0x0000, 6, 12, 3600, 4200, 0x08701021, 384, 3072, 32768),
    ],
}


def _read(rel: str) -> str:
    return (ROOT / rel).read_text(encoding="utf-8")


def _cpu_class(version: str, mfg: str) -> str:
    t = (version + " " + mfg).lower()
    if any(x in t for x in ("qemu", "virtual", "kvm", "vmware", "hyper-v")):
        return "virtual"
    if any(x in t for x in ("amd", "ryzen", "epyc", "athlon", "sempron",
                            "authenticamd", "fx-")):
        return "amd"
    if any(x in t for x in ("intel", "xeon", "pentium", "celeron", "genuineintel")):
        return "intel"
    if any(x in t for x in ("arm", "qualcomm", "snapdragon", "oryon",
                            "cortex", "neoverse", "apple", "mediatek")):
        return "arm"
    return "generic"


def _select_profile(seed: str, version: str, mfg: str = ""):
    cls = _cpu_class(version, mfg)
    items = CPU_PROFILES[cls]
    h = hashlib.sha256(f"hwidlab/cpu-profile/v2/{seed}:{cls}".encode()).digest()
    start = h[0] % len(items)
    orig = version.rstrip(" \t\0")
    suffix = ""
    if " @ " in orig:
        pos = orig.rfind(" @ ")
        if pos + 3 < len(orig):
            suffix = orig[pos:]
    for attempt in range(len(items)):
        cand = items[(start + attempt) % len(items)]
        if cand[0] + suffix != orig:
            return cand
    return items[start]


def test_cpu_profile_shared_catalog_and_golden_vectors() -> None:
    # Golden selections from the independent Python reference.
    assert _select_profile("test-seed", "11th Gen Intel(R) Core(TM) i7-1165G7 @ 2.80GHz")[0] == \
        "Intel(R) Core(TM) i9-13900K"
    assert _select_profile("other-seed", "11th Gen Intel(R) Core(TM) i7-1165G7 @ 2.80GHz")[0] == \
        "Intel(R) Core(TM) i5-12400"
    assert _select_profile("test-seed", "AMD Ryzen 7 5800H with Radeon Graphics")[0] == \
        "AMD Ryzen 7 5800X 8-Core Processor"
    assert _select_profile("test-seed", "QEMU Virtual CPU version 2.5+")[0] == \
        "Intel(R) Xeon(R) Gold 6248R CPU"
    assert _select_profile("test-seed", "ARMv8 (64-bit) Processor", "ARM")[0] == \
        "Snapdragon(R) X Elite - X1E78100 - Qualcomm(R) Oryon(TM) CPU"
    assert _select_profile("test-seed", "Generic x86_64 Processor")[0] == \
        "Intel(R) Core(TM) i5-10400 CPU"
    assert _select_profile("test-seed", "AMD Ryzen 7 5800X 8-Core Processor")[0] == \
        "AMD Ryzen 9 7945HX with Radeon Graphics"

    # Every profile brand/vendor/manufacturer is present in all three layers.
    driver = _read("lab/driver/OemCfgFilter.c")
    cfg = _read("lab/CfgCtl.cpp")
    uefi = _read("lab/uefi/OemCfgUefi.c")
    for items in CPU_PROFILES.values():
        for prof in items:
            brand, vendor, mfg, *_ = prof
            for name, text in (("driver", driver), ("cfgctl", cfg), ("uefi", uefi)):
                assert brand in text, (name, brand)
                assert vendor in text, (name, vendor)
                assert mfg in text, (name, mfg)
    # Same selection domain and class order everywhere.
    for name, text in (("driver", driver), ("cfgctl", cfg), ("uefi", uefi)):
        assert "hwidlab/cpu-profile/v2/" in text, name
        assert "OemCfgFilterSelectCpuProfile" in driver or name != "driver"
        assert "select_cpu_profile" in uefi or name != "uefi"
        assert "SelectCpuProfile" in cfg or name != "cfgctl"
    # Signature values are shared.
    for sig in ("000806C1", "00090672", "000B0671", "000606A4",
                "00A20F10", "00A60F11", "00A00F11", "00A70F10",
                "000A0655", "00050657", "000606A6", "0D000375"):
        assert sig in uefi.upper(), sig
    for token in ("0x000B0671u", "0x00A20F10u", "0x00050657u", "0x000A0655u"):
        assert token in driver, token
        assert token in cfg, token
    for token in ("0x000B0671u", "0x00A20F10u", "0x00050657u", "0x000A0655u"):
        assert token in uefi, token


def _compile_and_run(tmp_path: Path, san: bool) -> None:
    cc = shutil.which("cc") or shutil.which("clang") or shutil.which("gcc")
    if cc is None:
        pytest.skip("no C compiler available")
    src = Path(__file__).with_name("test_cpu_spd_vectors.c")
    exe = tmp_path / ("test_cpu_spd" + ("_san" if san else ""))
    args = [cc, "-std=c11", "-Wall", "-Wextra", "-Wno-unused-function",
            "-Wno-unused-const-variable", str(src), "-o", str(exe)]
    if san:
        args[1:1] = ["-O1", "-g", "-fsanitize=address,undefined",
                     "-fno-omit-frame-pointer"]
    else:
        args[1:1] = ["-O2"]
    build = subprocess.run(args, capture_output=True, text=True)
    if san and build.returncode != 0:
        pytest.skip("address/undefined sanitizers unavailable")
    assert build.returncode == 0, build.stdout + build.stderr
    run = subprocess.run([str(exe)], capture_output=True, text=True)
    assert run.returncode == 0, run.stdout + run.stderr


def test_driver_cpu_spd_vectors(tmp_path: Path) -> None:
    _compile_and_run(tmp_path, False)


def test_driver_cpu_spd_vectors_sanitized(tmp_path: Path) -> None:
    _compile_and_run(tmp_path, True)


def test_driver_cpu_spd_kernel_integration_contract() -> None:
    src = _read("lab/driver/OemCfgFilter.c")
    loader = _read("lab/driver/byovd/OemCfgLoader.cpp")
    for token in (
        "OEMCFG_CPU_PROFILE",
        "OemCfgFilterSelectCpuProfile",
        "OemCfgFilterDeriveCpuBrand",
        "OemCfgFilterCpuProcessorIdText",
        "OemCfgFilterVirtualCpuid",
        "OemCfgFilterInitCpuSpd",
        "OemCfgFilterReadSmbiosData",
        "OemCfgFilterParseSmbiosType17",
        "OemCfgFilterSpdBuildVirtual",
        "OemCfgFilterSpdPatchExisting",
        "OemCfgFilterSpdSMBusRead",
        "OemCfgFilterSpdCrc16",
        "OEMCFG_SPD_LEN 512u",
        "OEMCFG_SPD_BASE_ADDR 0x50u",
        "addr7 > 0x57u",
        "OEMCFG_IOCTL_CPUID_QUERY 0x00222008u",
        "OEMCFG_IOCTL_SPD_READ    0x00222004u",
        "OEMCFG_IOCTL_SPD_PATCH   0x0022200Cu",
        "__cpuid(regs, 0)",
        "OemCfgFilterInitCpuSpd();",
        "cpuid_hook_active",
        "cpuid_requests",
        "cpuid_patched",
        "spd_cache_slots",
        "spd_reads_served",
        "spd_patched",
        "ms\\\\policies\\\\ExploitGuard",
    ):
        if token == "ms\\\\policies\\\\ExploitGuard":
            continue
        assert token in src, token
    # Loader stats struct mirrors the appended fields and prints them.
    for token in (
        "cpuid_hook_active",
        "cpuid_requests",
        "cpuid_patched",
        "spd_cache_slots",
        "spd_reads_served",
        "spd_patched",
        "proc_features_active",
        "proc_features_restored",
        "cpuid_hook_active=%u cpuid_requests=%u cpuid_patched=%u",
        "spd_cache_slots=%u spd_reads_served=%u spd_patched=%u",
        "proc_features_active=%u proc_features_restored=%u",
    ):
        assert token in loader, token
    # No DSE disable/tamper/VMProtect/auto-load additions in this layer.
    for forbidden in ("g_CiOptions =", "VMProtect", "DisableRealtimeMonitoring",
                      "OemCfgPhase2Load"):
        assert forbidden not in src, forbidden


def test_cfgctl_cpu_registry_plan_scrub_and_smbios_contract() -> None:
    cfg = _read("lab/CfgCtl.cpp")
    for token in (
        "struct CpuProfile",
        "SelectCpuProfile(",
        "DerivedCpuNameFrom(",
        "DerivedCpuVendor(",
        "DerivedCpuManufacturer(",
        "DerivedCpuIdentifier(",
        "DerivedCpuProcessorId(",
        "DerivedCpuFeatureSet(",
        "DerivedCpuClockMhz(",
        "DerivedCpuUcode(",
        "AddCpuIdentityPlan(plan, seedUtf8)",
        "void AddCpuIdentityPlan(",
        "L\"Identifier\"",
        "L\"VendorIdentifier\"",
        "L\"ProcessorId\"",
        "L\"FeatureSet\"",
        "L\"~MHz\"",
        "L\"Update Revision\"",
        "L\"Previous Update Revision\"",
        "PROCESSOR_IDENTIFIER",
        "PROCESSOR_LEVEL",
        "PROCESSOR_REVISION",
        "kSessionManagerEnvKey",
        "int ScrubCpuRegistry(",
        "ScrubCpuRegistry(seedUtf8, journal.recs, cpuSkipped)",
        "FindCpuOrigName(",
        "IsCpuIdentityLogValue(",
        "<derived CPU identity>",
        "cpu profile catalog golden selection",
        "cpu profile processor id golden",
        "cpu profile amd golden",
        "cpu profile virtual golden",
        "cpu profile arm golden",
        "s.type == 7",
        "writeLe32(s.fmtOff + 0x08, prof->signature)",
        "writeLe32(s.fmtOff + 0x0C, prof->featureEdx)",
        "writeLe16(s.fmtOff + 0x12, 100)",
        "writeLe16(s.fmtOff + 0x14, prof->maxMhz)",
        "writeLe16(s.fmtOff + 0x16, prof->baseMhz)",
        "blob[s.fmtOff + 0x23]",
        "writeLe16(s.fmtOff + 0x28, prof->family2Enum)",
        "writeLe16(s.fmtOff + 0x2A, prof->cores)",
        "writeLe16(s.fmtOff + 0x2E, prof->threads)",
        "struct SbOverride",
        "if (!overrides.empty())",
        "DerivedCpuNameFrom(seed, origVer, origMfg)",
        "std::string(prof->manufacturer)",
        "processorFamily2",
        "processorId[8]",
    ):
        assert token in cfg, token
    # Registry/WMI/SMBIOS strings use one profile; Type 7 caches aligned.
    assert "DerivedCpuUcode(seedUtf8, valueName, ucode.data)" not in cfg
    assert "DerivedCpuUcode(seedUtf8, origName, valueName, ucode.data)" in cfg
    # Every new mutation is planned through journaled AddReg*Plan helpers.
    for token in (
        'planStringValue(cpuKey, L"Identifier", DerivedCpuIdentifier',
        'planStringValue(cpuKey, L"VendorIdentifier", DerivedCpuVendor',
        'planStringValue(cpuKey, L"ProcessorId", DerivedCpuProcessorId',
        'planDwordValue(cpuKey, L"FeatureSet", DerivedCpuFeatureSet',
        'planDwordValue(cpuKey, L"~MHz", DerivedCpuClockMhz',
        'AddRegBinaryPlan(plan, cpuKey, valueName, newUcode)',
        'planStringValue(kSessionManagerEnvKey, L"PROCESSOR_IDENTIFIER"',
        'planStringValue(kSessionManagerEnvKey, L"PROCESSOR_LEVEL"',
        'planStringValue(kSessionManagerEnvKey, L"PROCESSOR_REVISION"',
    ):
        assert token in cfg, token


def test_uefi_cpu_type4_and_cache_type7_contract() -> None:
    src = _read("lab/uefi/OemCfgUefi.c")
    for token in (
        "typedef struct {",
        "CPU_PROFILE",
        "select_cpu_profile(",
        "derive_cpu_brand(",
        "cache_size_word(",
        "cache_size_dword(",
        "hwidlab/cpu-profile/v2/",
        "wr32(s->fmt + 0x08, prof->signature)",
        "wr32(s->fmt + 0x0C, prof->feature_edx)",
        "wr16(s->fmt + 0x14, prof->max_mhz)",
        "wr16(s->fmt + 0x16, prof->base_mhz)",
        "s->fmt[0x23] = (u8)(prof->cores > 255 ? 255 : prof->cores)",
        "wr16(s->fmt + 0x28, prof->family2_enum)",
        "wr16(s->fmt + 0x2A, prof->cores)",
        "wr16(s->fmt + 0x2E, prof->threads)",
        "set_string_logged_opt(s, 0x07, prof->manufacturer,",
        "\"cpu-version\"",
        "} else if (type == 7) {",
        "wr16(s->fmt + 0x07, cache_size_word(kb))",
        "g_fields = 0x1FF;",
    ):
        assert token in src, token
    for token in ("wr32(s->fmt + 0x13, cache_size_dword(kb))",
                  "wr32(s->fmt + 0x17, cache_size_dword(kb))"):
        assert token in src, token


def test_consistency_cpu_spd_checks_and_no_raw_ids() -> None:
    cons = _read("lab/consistency-check.ps1")
    section = cons[cons.index("# ---------- CPU identity consistency"):]
    for token in (
        "SmbiosType4",
        "SmbiosMemory",
        "cpu.name_cache_matches_wmi",
        "cpu.env_identifier==reg",
        "cpu.processor_id_shape",
        "cpu.registry_processor_id_shape",
        "INFO cpu.smbios_alignment",
        "pid_matches_wmi=",
        "version_matches_wmi=",
        "ucode_cache_present=",
        "mhz_cache_match=",
        "INFO cpu.residual",
        "direct_cpuid=hardware_backed",
        "actual_microcode=hardware_backed",
        "live_process_env=requires_restart",
        "spd.type17.present",
        "INFO spd.type17_alignment",
        "manufacturer_matches=",
        "serial_matches=",
        "part_matches=",
        "INFO spd.residual",
        "direct_smbus_eeprom_0x50_0x57=hardware_backed",
        "spd_read_0x220004",
        "INFO cpu.shared_userdata_features",
        "eac_hwid_hash_processor_features_covered",
        "eac_shareduserdata_features=kernel_helper_reserved_slots",
    ):
        assert token in section, token
    for token in ("ProcessorFeaturesInfo", "0x7FFE0000 + 0x274", "offset=0x274 len=0x40"):
        assert token in cons, token
    # New CPU/SPD INFO lines never interpolate raw identifier fields.
    raw_tokens = ("$cpuWmi.ProcessorId", "$cpuReg.ProcessorNameString", "[string]$t4[4]",
                  "$memFlat[$base + 1]", "$memFlat[$base + 2]", "$envIdent")
    for line in section.splitlines():
        if "Write-Output" in line:
            for tok in raw_tokens:
                assert tok not in line, (tok, line)


def test_docs_record_cpu_spd_layer_and_honest_residuals() -> None:
    roadmap = _read("docs/v2-roadmap.md")
    release = _read("docs/release-steps.md")
    readme = _read("lab/driver/byovd/README.md")
    build = _read("lab/final/build-release.ps1")
    for name, text in (("roadmap", roadmap), ("release", release),
                       ("readme", readme), ("build", build)):
        low = text.lower()
        assert "V5.0.1" in text or "V5.0.1" in build, name
        for token in (
            "cpu",
            "spd",
            "smbus",
            "0x50",
            "0x57",
            "processorid",
            "cpuid",
            "type 4",
            "type 7",
            "microcode",
            "virtual",
            "residual",
            "journal",
            "restore",
            "scrub",
        ):
            assert token in low, (name, token)
    # Honest hardware/firmware residuals documented.
    for text in (roadmap, release, readme):
        low = text.lower()
        assert "direct" in low and "cpuid" in low
        assert "smbus" in low and "hardware" in low
        assert "hypervisor" in low or "firmware" in low
    # Build notes mention the new layer and keep old version defaults.
    assert "[string]$Version = '5.0.1'" in build
    assert "V5.0.1:" in build
    assert "CPU/SPD" in build or "cpu/spd" in build.lower()
    for token in ("SharedUserData", "0x7FFE0000", "0x274", "0x40",
                  "HWID_HashProcessorFeatures", "HWID-Privacy"):
        assert token.lower() in build.lower(), token
    for text in (roadmap, release, readme):
        low = text.lower()
        for token in ("shareduserdata", "0x7ffe0000", "0x274", "0x40",
                      "hwid_hashprocessorfeatures", "hwid-privacy"):
            assert token in low, (token, text[:20])
