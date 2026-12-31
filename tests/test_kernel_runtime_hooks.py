from __future__ import annotations

import re
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]


def _read(rel: str) -> str:
    return (ROOT / rel).read_text(encoding="utf-8")


def _compile_and_run(tmp_path: Path, san: bool) -> None:
    cc = shutil.which("cc") or shutil.which("clang") or shutil.which("gcc")
    if cc is None:
        pytest.skip("no C compiler available")
    src = Path(__file__).with_name("test_kernel_runtime_vectors.c")
    exe = tmp_path / ("kernel_runtime_san" if san else "kernel_runtime")
    cmd = [cc, "-std=c11", "-Wall", "-Wextra", "-Wno-unused-function"]
    if san:
        cmd += ["-O1", "-g", "-fsanitize=address,undefined", "-fno-omit-frame-pointer"]
    else:
        cmd += ["-O2"]
    cmd += [str(src), "-o", str(exe)]
    build = subprocess.run(cmd, capture_output=True, text=True)
    if san and build.returncode != 0:
        pytest.skip("address/undefined sanitizers unavailable")
    assert build.returncode == 0, build.stdout + build.stderr
    run = subprocess.run([str(exe)], capture_output=True, text=True)
    assert run.returncode == 0, run.stdout + run.stderr


def test_kernel_runtime_vectors(tmp_path: Path) -> None:
    _compile_and_run(tmp_path, san=False)


def test_kernel_runtime_vectors_sanitized(tmp_path: Path) -> None:
    _compile_and_run(tmp_path, san=True)


def test_runtime_component_contract() -> None:
    hdr = _read("lab/driver/OemCfgRuntime.h")
    src = _read("lab/driver/OemCfgRuntime.c")
    for token in (
        "OEMCFG_RUNTIME_STATS_MAGIC",
        "OEMCFG_RUNTIME_HOOK_MAX",
        "OEMCFG_RUNTIME_PATCH_MAX",
        "OEMCFG_RUNTIME_PATCH_REQUIRE_EXPECTED",
        "OEMCFG_RUNTIME_HOOK_PLAN",
        "OEMCFG_RUNTIME_PATCH",
        "OemCfgRuntimeDecodeX64Insn",
        "OemCfgRuntimeBuildHookPlan",
        "OemCfgRuntimePatchPrepare",
        "OemCfgRuntimePatchRestoreBytes",
        "OemCfgRuntimeHookInstall",
        "OemCfgRuntimeResolveExport",
        "OemCfgRuntimeDataPatchApply",
        "OemCfgRuntimeRestoreAll",
        "OemCfgRuntimeDeriveProcessorFeatures",
        "OemCfgRuntimeValidateProcessorFeatures",
        "OemCfgRuntimeSharedUserDataFeatures",
        "OemCfgRuntimeApplySharedUserDataFeatures",
        "OemCfgRuntimeRestoreSharedUserDataFeatures",
        "OemCfgRuntimeWmiQueryAll",
        "OemCfgRuntimeHookInstallExport",
        "OEMCFG_RUNTIME_PROCESSOR_FEATURE_LEN",
        "OEMCFG_RUNTIME_PROCESSOR_FEATURE_KNOWN",
    ):
        assert token in hdr, token
    for token in (
        "OemCfgRuntimeDecodeX64Insn",
        "OemCfgRuntimeBuildHookPlan",
        "OemCfgRuntimePatchPrepare",
        "OemCfgRuntimePatchRestoreBytes",
        "OemCfgRuntimeWriteCode",
        "IoAllocateMdl",
        "MmBuildMdlForNonPagedPool",
        "MmMapLockedPagesSpecifyCache",
        "KeIpiGenericCall",
        "OemCfgRuntimeResolveExport",
        "ZwQuerySystemInformation",
        "OemCfgRuntimeRunHookSelfTest",
        "OemCfgRuntimeRunPatchSelfTest",
        "OemCfgRuntimeHookRemove",
        "OemCfgRuntimeDataPatchRestore",
        "OemCfgRuntimeRestoreAll",
        "OemCfgRuntimeInit",
        "OemCfgRuntimeDeriveProcessorFeatures",
        "OemCfgRuntimeApplySharedUserDataFeatures",
        "OemCfgRuntimeSharedUserDataFeatures",
        "0xFFFFF78000000274ULL",
        "OemCfgRuntimeWmiQueryAll",
        "IoWMIOpenBlock",
        "IoWMIQueryAllData",
        "ObDereferenceObject",
        "OemCfgRuntimeHookInstallExport",
        "OemCfgRuntimeRestoreSharedUserDataFeatures",
    ):
        assert token in src, token
    # No C2/license/Defender-tamper code in the new component.
    low = src.lower()
    for forbidden in ("set-mppreference", "winhttp", "ws2_32", "mpsettingstamper", "vulnerabledriverblocklist"):
        assert forbidden not in low, forbidden


def test_runtime_integrated_into_filter_loader_build() -> None:
    flt = _read("lab/driver/OemCfgFilter.c")
    loader = _read("lab/driver/byovd/OemCfgLoader.cpp")
    build_filter = _read("lab/driver/build-filter.ps1")
    build_rel = _read("lab/final/build-release.ps1")

    assert '#include "OemCfgRuntime.h"' in flt
    assert "OemCfgRuntimeInit();" in flt
    assert "OemCfgRuntimeApplySharedUserDataFeatures(g_Seed, runtimeSeedLen)" in flt
    assert "OemCfgRuntimeShutdown();" in flt
    assert "OemCfgRuntimeRestoreAll()" in flt
    assert "OemCfgRuntimeGetStats(&rt)" in flt
    assert "OEMCFG_IOCTL_RUNTIME_RESTORE" in flt and "0x00222014u" in flt
    assert "runtime_magic" in flt and "runtime_last_status" in flt

    assert "OEMCFG_IOCTL_RUNTIME_RESTORE" in loader and "0x00222014u" in loader
    assert "RestoreRuntimeHooks" in loader
    assert "runtime_magic" in loader and "runtime_last_status" in loader
    assert "runtime_selftest_hook=%u" in loader and "runtime_resolver_ok=%u" in loader
    # Unloaded-driver trace scrub clears both KLDR names and zeroes buffers.
    assert "driverSection + 0x48" in loader and "driverSection + 0x58" in loader
    assert "FullDllName" in loader and "BaseDllName" in loader
    assert "MiRememberUnloadedDriver" in loader
    assert "zeros((size_t)us.Length, 0)" in loader
    assert "MmLastUnloadedDriver" in loader
    assert "runtime_restore_all_ok=%u" in loader

    # Stats structs stay identical (prefix preserved + same appended fields).
    def fields(text: str) -> list[str]:
        m = re.search(r"typedef struct _OEMCFG_STATS \{(.*?)\}\s*OEMCFG_STATS", text, re.S)
        assert m
        return re.findall(r"\b(?:ULONG|uint32_t)\s+(\w+)(?:\[\s*\d+\s*\])?\s*;", m.group(1))

    df = fields(flt)
    lf = fields(loader)
    assert df == lf
    assert df[:20] == [
        "magic", "total_dev_control", "storage_query", "prop_device",
        "prop_unique_id", "prop_device_id", "prop_protocol", "patch_requests",
        "patch_completed", "code_count", "last_codes", "attached_count",
        "detached", "prop_count", "prop_ids", "prop_qtypes",
        "spaceport_attached", "spaceport_drive_info", "spaceport_drive_list",
        "spaceport_patched",
    ]
    runtime_fields = [f for f in df if f.startswith("runtime_")]
    assert runtime_fields == [
        "runtime_magic", "runtime_version", "runtime_arch_supported",
        "runtime_selftest_ok", "runtime_selftest_hook_ok",
        "runtime_selftest_patch_ok", "runtime_resolver_ok", "runtime_hooks_installed",
        "runtime_hooks_removed", "runtime_hooks_active",
        "runtime_patches_applied", "runtime_patches_restored",
        "runtime_patches_active", "runtime_guard_rejects",
        "runtime_restore_all_ok", "runtime_last_status",
    ]

    assert "RuntimeSrc" in build_filter and "OemCfgRuntime.c" in build_filter
    assert "OemCfgRuntime.obj" in build_filter and "$runtimeObj" in build_filter
    assert "OemCfgRuntime.c" in build_rel and "OemCfgRuntime.h" in build_rel
    assert "-RuntimeSrc" in build_rel
    assert "lab\\driver\\OemCfgRuntime.c" in build_rel
    # No auto-load task/mode added by this layer.
    assert "OemCfgPhase2Load" not in flt
    assert "auto-load-driver" not in flt


def test_runtime_consistency_and_docs() -> None:
    cons = _read("lab/consistency-check.ps1")
    assert "runtime_hook.loaded=" in cons
    assert "runtime_selftest_hook" in cons
    assert "runtime.selftest_ok" in cons
    assert "runtime_patches_active" in cons

    doc = _read("docs/kernel-runtime-hooks.md")
    low = doc.lower()
    for token in (
        "feasibility matrix", "cpuid", "hypervisor", "smm", "firmware",
        "ndis", "wmi", "nsi", "dxgi", "d3dkmt", "nvapi", "nvml", "nv-smi",
        "smbus", "spd", "acpi", "msdm", "slic", "patchguard", "dse",
        "manual", "no auto-load", "defender", "tamper", "c2", "license",
        "restore-safe", "guard", "pending", "hardware-backed", "signed",
        "eac", "iowmiopenblock", "iowmiqueryalldata", "shareduserdata",
        "0x274", "processorfeatures", "devicemap", "scsi port 0", "wat",
        "adminobject", "machineid", "etw", "mmunloadeddrivers",
        "mmlastunloadeddriver", "pool tag", "list consistency", "tcp/nsi/netio",
        "ioctl_runtime_restore", "no auto-load",
    ):
        assert token in low, token
    assert "cpuid" in low and "impossible without hypervisor" in low
    assert "0xfffff78000000274" in low
    assert "not covered by current v5.0.1" in low or "not yet covered" in low

    for rel in (
        "lab/driver/byovd/README.md",
        "docs/release-steps.md",
        "docs/v2-roadmap.md",
    ):
        text = _read(rel)
        low = text.lower()
        assert "oemcfgruntime" in low or "kernel runtime" in low, rel
        assert "docs/kernel-runtime-hooks.md" in text, rel
        assert "pending" in low or "host-only" in low or "host" in low, rel
        for token in ("eac", "shareduserdata", "iowmi", "mmunloadeddrivers"):
            assert token in low, (rel, token)
    build_rel = _read("lab/final/build-release.ps1")
    assert "kernel runtime hook prototype" in build_rel.lower()
    assert "feasibility matrix" in build_rel.lower()
    low_build = build_rel.lower()
    for token in ("iowmi", "shareduserdata", "processorfeatures", "fulldllname",
                  "basedllname", "mmunloadeddrivers", "mmlastunloadeddriver",
                  "tcp/nsi/netio", "devicemap"):
        assert token in low_build, token
    vec = _read("tests/test_kernel_runtime_vectors.c")
    for token in ("test_processor_features", "OemCfgRuntimeDeriveProcessorFeatures",
                  "known processor feature preserved", "features seed separated"):
        assert token in vec, token
