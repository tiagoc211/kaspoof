from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]


def _cc() -> str | None:
    return shutil.which("cc") or shutil.which("clang") or shutil.which("gcc")


def _compile_and_run(tmp_path: Path, sanitize: bool) -> subprocess.CompletedProcess[str]:
    cc = _cc()
    if cc is None:
        pytest.skip("no C compiler available")
    src = Path(__file__).with_name("test_net_identity_vectors.c")
    exe = tmp_path / ("test_net_identity_vectors_san" if sanitize else "test_net_identity_vectors")
    args = [cc, "-std=c11", "-Wall", "-Wextra", "-Wno-unused-function", str(src), "-o", str(exe)]
    if sanitize:
        args[3:3] = ["-O1", "-g", "-fsanitize=address,undefined", "-fno-omit-frame-pointer"]
    else:
        args[3:3] = ["-O2"]
    build = subprocess.run(args, capture_output=True, text=True)
    if sanitize and build.returncode != 0:
        pytest.skip("address/undefined sanitizers unavailable")
    assert build.returncode == 0, build.stdout + build.stderr
    return subprocess.run([str(exe)], capture_output=True, text=True)


def test_net_identity_vectors(tmp_path: Path) -> None:
    run = _compile_and_run(tmp_path, sanitize=False)
    assert run.returncode == 0, run.stdout + run.stderr


def test_net_identity_vectors_sanitized(tmp_path: Path) -> None:
    run = _compile_and_run(tmp_path, sanitize=True)
    assert run.returncode == 0, run.stdout + run.stderr
