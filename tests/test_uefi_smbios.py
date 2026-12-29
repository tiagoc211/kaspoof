from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest


def test_uefi_smbios_type17_vectors(tmp_path: Path) -> None:
    cc = shutil.which("cc") or shutil.which("clang") or shutil.which("gcc")
    if cc is None:
        pytest.skip("no C compiler available")
    src = Path(__file__).with_name("test_uefi_smbios.c")
    exe = tmp_path / "test_uefi_smbios"
    build = subprocess.run(
        [
            cc,
            "-std=c11",
            "-fshort-wchar",
            "-O2",
            "-Wall",
            "-Wextra",
            "-Wno-unused-function",
            "-Wno-unused-const-variable",
            str(src),
            "-o",
            str(exe),
        ],
        capture_output=True,
        text=True,
    )
    assert build.returncode == 0, build.stdout + build.stderr
    run = subprocess.run([str(exe)], capture_output=True, text=True)
    assert run.returncode == 0, run.stdout + run.stderr
