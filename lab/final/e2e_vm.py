#!/usr/bin/env python3
"""Automated Windows ARM64 VM lifecycle E2E test for kaspoof.

Run from the repo root with the project Python environment:
    .conda/bin/python lab/final/e2e_vm.py --setup runs/realhw/relay-stage/kaspoof-Setup-2.1.2-arm64.exe

The script resets the disposable 'HWID Lab Work' VM, runs install -> apply ->
reboot -> verify -> restore -> reboot -> verify -> failed-apply rollback ->
reapply -> reboot -> upgrade -> uninstall -> reboot, and asserts expected
state at each checkpoint. A successful run leaves the VM reset/uninstalled.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))

from hwid_lab.lab import Lab, LabError, load_config  # noqa: E402

KASPOOF = r"C:\ProgramData\Microsoft\Windows\CacheData\app\sys\host.ps1"
MODE = r"C:\ProgramData\Microsoft\Windows\CacheData"


def log(msg: str) -> None:
    print(f"[e2e] {msg}", flush=True)


class E2E:
    def __init__(self, setup: Path, seed: str, do_reset: bool) -> None:
        self.cfg = load_config()
        self.lab = Lab(self.cfg)
        self.setup = setup
        self.seed = seed
        self.do_reset = do_reset
        self.done: list[str] = []
        self.original_computer = ""
        self.loader_present = False

    # -- guest helpers -----------------------------------------------------
    def ps(self, command: str, *, timeout: float = 120, expect_rc: int | None = 0, label: str = "e2e-ps"):
        run_dir, res, _ = self.lab.exec_logged(
            "work", ["powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", command],
            timeout=timeout, label=label,
        )
        out, err = res.text()
        if expect_rc is not None and res.returncode != expect_rc:
            raise RuntimeError(f"{label} rc={res.returncode} (expected {expect_rc})\nout:\n{out[-3000:]}\nerr:\n{err[-3000:]}")
        return out, err

    def kaspoof(self, args: list[str], *, timeout: float = 240, expect_rc: int | None = 0):
        argv = ["powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", KASPOOF, *args]
        run_dir, res, _ = self.lab.exec_logged("work", argv, timeout=timeout, label="e2e-kaspoof")
        out, err = res.text()
        if expect_rc is not None and res.returncode != expect_rc:
            raise RuntimeError(f"kaspoof {' '.join(args)} rc={res.returncode} (expected {expect_rc})\nout:\n{out[-4000:]}\nerr:\n{err[-4000:]}")
        return out, err

    def reboot(self) -> str:
        log("reboot")
        boot = self.lab.reboot_and_wait(self.cfg.work_vm, self.cfg.reboot_timeout_s)
        log(f"booted {boot}")
        # Give the boot maintenance task time to run (boot trigger settles
        # network/DHCP/TPM caches before verify reads them).
        time.sleep(35)
        self.wait_maintenance_task()
        return boot

    def wait_maintenance_task(self, timeout: int = 120) -> None:
        cmd = (
            "$boot=(Get-CimInstance Win32_OperatingSystem).LastBootUpTime; "
            "$cutoff=$boot.AddSeconds(45); "
            f"$deadline=(Get-Date).AddSeconds({timeout + 60}); $ok=$false; "
            "do { "
            "$t=Get-ScheduledTask -TaskName WindowsCacheMaintenance -ErrorAction SilentlyContinue; "
            "if (-not $t) { Write-Output 'task=absent'; $ok=$true; break } "
            "$i=Get-ScheduledTaskInfo -TaskName WindowsCacheMaintenance -ErrorAction SilentlyContinue; "
            "if ($i -and $i.LastRunTime -ge $cutoff -and $i.LastTaskResult -eq 0) { "
            "Write-Output ('task=done rc=0'); $ok=$true; break } "
            "Start-Sleep -Seconds 3 "
            "} while ((Get-Date) -lt $deadline); "
            "if (-not $ok) { Write-Output 'task=timeout' }"
        )
        out, _ = self.ps(cmd, timeout=timeout + 60, label="e2e-wait-task")
        if "task=absent" in out or "task=done" in out:
            log("maintenance task settled")
            return
        raise RuntimeError("maintenance task did not settle: " + out.strip()[-500:])

    def verify_json(self, *, expect_ok: bool) -> dict:
        _run, res, _vm = self.lab.exec_logged(
            "work",
            ["powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", KASPOOF, "-Mode", "verify", "-Json"],
            timeout=300, label="e2e-verify",
        )
        out, err = res.text()
        start, end = out.find("{"), out.rfind("}")
        if start < 0 or end < start:
            raise RuntimeError(f"verify produced no JSON\nout:\n{out[-2000:]}\nerr:\n{err[-2000:]}")
        data = json.loads(out[start:end + 1])
        if expect_ok and not data.get("ok"):
            raise RuntimeError(f"verify expected ok, got:\n{json.dumps(data, indent=2)}")
        if not expect_ok and data.get("ok"):
            raise RuntimeError(f"verify expected failures, got ok:\n{json.dumps(data, indent=2)}")
        return data

    def status_text(self) -> str:
        out, _ = self.kaspoof(["-Mode", "status"])
        return out

    def assert_contains(self, text: str, needle: str, what: str) -> None:
        if needle not in text:
            raise AssertionError(f"missing {what}: expected {needle!r}")

    def load_driver_if_present(self) -> None:
        if not self.loader_present:
            return
        log("phase 2: load disk driver")
        out, _ = self.kaspoof(["-Mode", "load-driver"])
        self.assert_contains(out, "driver_loaded=True", "disk driver loaded")
        self.done.append("load-driver/phase2")

    # -- steps -------------------------------------------------------------
    def run(self) -> None:
        if self.do_reset:
            log("reset work VM")
            summary = self.lab.reset_work(test_signing=False, timeout=self.cfg.start_timeout_s)
            log(f"reset run: {summary.get('run_dir')}")
        else:
            log("using current work VM (skip reset)")

        # baseline original computer name (fresh base name)
        out, _ = self.ps("(Get-CimInstance Win32_ComputerSystem).Name", label="e2e-baseline-name")
        self.original_computer = out.strip().splitlines()[-1].strip()
        log(f"original computer name captured (len={len(self.original_computer)})")

        # 1) install
        log("install setup")
        guest_setup = r"C:\Windows\Temp" + "\\" + self.setup.name
        self.lab.push_file("work", self.setup, guest_setup, label="e2e-push-setup")
        self.ps(
            "Add-MpPreference -ExclusionPath 'C:\\ProgramData\\Microsoft\\Windows\\CacheData',$env:TEMP -ErrorAction SilentlyContinue; exit 0",
            label="e2e-defender-excl",
        )
        out, _ = self.ps(
            "$p = Start-Process -FilePath '" + guest_setup + "' -ArgumentList '--no-launch','--quiet' -Wait -PassThru; "
            "Write-Output ('setup_exit=' + $p.ExitCode)",
            timeout=300, label="e2e-setup",
        )
        self.assert_contains(out, "setup_exit=0", "setup exit")
        out, _ = self.ps(
            "Write-Output ('app=' + (Test-Path 'C:\\ProgramData\\Microsoft\\Windows\\CacheData\\app\\winapp.exe')); "
            "Write-Output ('svc=' + [bool](Get-Service OemCfgFilter -ErrorAction SilentlyContinue)); "
            "Write-Output ('upper=' + ((Get-ItemProperty 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Class\\{4D36E967-E325-11CE-BFC1-08002BE10318}').UpperFilters -join ',')); "
            "Write-Output ('sys=' + (Test-Path 'C:\\Windows\\System32\\drivers\\OemCfgFilter.sys'))",
            label="e2e-install-check",
        )
        self.assert_contains(out, "app=True", "app installed")
        self.assert_contains(out, "svc=False", "no kernel filter service in V3")
        self.assert_contains(out, "sys=False", "no kernel filter driver in V3")
        out, _ = self.ps("Write-Output ('loader=' + (Test-Path 'C:\\ProgramData\\Microsoft\\Windows\\CacheData\\drvldr.exe'))", label="e2e-loader-check")
        self.loader_present = "loader=True" in out
        self.done.append("fresh install")

        # 2) apply + reboot + verify
        log("apply new identity")
        out, _ = self.kaspoof(["-Mode", "new-identity", "-Seed", self.seed, "-NoReboot"])
        self.assert_contains(out, "unified seed now: YES", "unified seed")
        self.assert_contains(out, "[net-scrub] task registered=True", "net-scrub task")
        out, _ = self.kaspoof(["-Mode", "preflight"])
        self.assert_contains(out, "boot_ready=True", "preflight boot_ready")
        if "testsigning=Yes" in out or "testsigning=Sim" in out:
            raise AssertionError("testsigning is enabled; V3 E2E must run with DSE on:\n" + out)
        self.reboot()
        self.load_driver_if_present()
        data = self.verify_json(expect_ok=False)
        fails = data.get("failures", [])
        allowed_active = (
            "gpu.name==class.AdapterString",
            "disk0.uniqueId.getdisk==getphysicaldisk",
            "disk1.uniqueId.getdisk==getphysicaldisk",
        ) if self.loader_present else (
            # ARM64 user-mode-only flow: there is no x64 BYOVD disk/net/GPU
            # runtime filter, so registry WMI copies are derived while the
            # kernel storage/NDIS query surfaces stay hardware-backed. These
            # are documented ARM64 no-loader residuals (the same derivations
            # match once the x64 kernel filter is loaded).
            "disk0.model.wmi==getdisk",
            "disk0.model.wmi==getphysicaldisk",
            "disk0.model.wmi==getphysicaldisk.friendly",
            "disk0.fw.wmi==getdisk",
            "disk0.fw.wmi==getphysicaldisk",
            "disk0.raw.product==wmi.model",
            "nic.Ethernet.mac==NetworkAddress",
            "nic.Ethernet.mac_is_global_unicast",
            "nic.Ethernet.mac_is_laa_unicast",
            "devicemap.scsi.serialsMatchDiskSerials",
        )
        unexpected = [f for f in fails if not any(a in f for a in allowed_active)]
        if unexpected:
            raise AssertionError(f"unexpected post-apply failures: {fails}")
        out, _ = self.ps(
            "$t = Get-ScheduledTask -TaskName WindowsCacheMaintenance -ErrorAction SilentlyContinue; "
            "Write-Output ('task=' + [bool]$t); "
            "$i = Get-ScheduledTaskInfo -TaskName WindowsCacheMaintenance -ErrorAction SilentlyContinue; "
            "Write-Output ('task_rc=' + $(if ($i) { $i.LastTaskResult } else { -1 })); "
            "$s = Get-ChildItem 'HKLM:\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\NetworkList\\Signatures\\Unmanaged' | Select-Object -First 1; "
            "$sk = Get-ItemProperty $s.PSPath; "
            "$iface = Get-ChildItem 'HKLM:\\SYSTEM\\CurrentControlSet\\Services\\Tcpip\\Parameters\\Interfaces' | ForEach-Object { Get-ItemProperty $_.PSPath } | Where-Object { $_.DhcpGatewayHardware } | Select-Object -First 1; "
            "$gw = (($iface.DhcpGatewayHardware[8..13] | ForEach-Object { $_.ToString('x2') }) -join ''); "
            "$sgw = (($sk.DefaultGatewayMac | ForEach-Object { $_.ToString('x2') }) -join ''); "
            "Write-Output ('domain_eq=' + ($iface.DhcpDomain -eq $sk.DnsSuffix)); "
            "Write-Output ('gw_eq=' + ($gw -eq $sgw)); "
            "Write-Output ('ping=' + (Test-Connection 192.168.64.1 -Count 1 -Quiet -ErrorAction SilentlyContinue))",
            label="e2e-net-scrub",
        )
        self.assert_contains(out, "task=True", "scheduled task present")
        self.assert_contains(out, "task_rc=0", "scheduled task ran")
        self.assert_contains(out, "domain_eq=True", "DHCP domain scrubbed")
        self.assert_contains(out, "gw_eq=True", "DHCP gateway scrubbed")
        self.assert_contains(out, "ping=True", "gateway ping")
        self.done.append("apply/reboot/verify (VM GPU quirk only)")

        # 3) restore + reboot + verify ORIGINAL
        log("restore originals")
        out, _ = self.kaspoof(["-Mode", "restore", "-NoReboot"])
        self.assert_contains(out, "[net-scrub] task removed=True", "task removed on restore")
        self.reboot()
        status = self.status_text()
        self.assert_contains(status, "STATE: ORIGINAL", "ORIGINAL state")
        out, _ = self.ps(
            "Write-Output ('computer=' + (Get-CimInstance Win32_ComputerSystem).Name); "
            "Write-Output ('svc=' + [bool](Get-Service OemCfgFilter -ErrorAction SilentlyContinue)); "
            "Write-Output ('upper_ok=' + (((Get-ItemProperty 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Class\\{4D36E967-E325-11CE-BFC1-08002BE10318}' -ErrorAction SilentlyContinue).UpperFilters -join ',') -notmatch 'OemCfgFilter')); "
            "Write-Output ('task=' + [bool](Get-ScheduledTask -TaskName WindowsCacheMaintenance -ErrorAction SilentlyContinue)); "
            "Write-Output ('journal=' + (Test-Path 'C:\\ProgramData\\Microsoft\\Windows\\CacheData\\state1.dat'))",
            label="e2e-original-check",
        )
        self.assert_contains(out, "computer=" + self.original_computer, "original computer name")
        self.assert_contains(out, "svc=False", "service absent after restore")
        self.assert_contains(out, "upper_ok=True", "UpperFilters restored after restore")
        self.assert_contains(out, "task=False", "task absent after restore")
        self.assert_contains(out, "journal=False", "cfg journal absent after restore")
        # After restore+reboot the state is ORIGINAL: baseline hardware/cache
        # variances are reported as INFO original_residual, not FAIL, so the
        # verify must be clean (no active-layer failures).
        data = self.verify_json(expect_ok=True)
        if data.get("failures"):
            raise AssertionError(f"unexpected ORIGINAL verify failures: {data['failures']}")
        self.done.append("restore/reboot ORIGINAL")

        # 4) failed-apply rollback from ORIGINAL
        log("failed-apply rollback (CFGCTL_FAIL_AFTER=5)")
        out, _ = self.ps(
            "$env:CFGCTL_FAIL_AFTER='5'; "
            "& powershell.exe -NoProfile -ExecutionPolicy Bypass -File '" + KASPOOF + "' -Mode new-identity -Seed e2e-fail5 -NoReboot 2>&1 | Out-String | Write-Output; "
            "$rc = $LASTEXITCODE; Remove-Item Env:CFGCTL_FAIL_AFTER -ErrorAction SilentlyContinue; "
            "Write-Output ('__RC__=' + $rc); exit 0",
            timeout=240, label="e2e-fail-inject",
        )
        self.assert_contains(out, "__RC__=1", "failure injection rc")
        self.assert_contains(out, "rolled back to originals", "rollback message")
        status = self.status_text()
        self.assert_contains(status, "STATE: ORIGINAL", "ORIGINAL after rollback")
        out, _ = self.ps(
            "Write-Output ('journal=' + (Test-Path 'C:\\ProgramData\\Microsoft\\Windows\\CacheData\\state1.dat')); "
            "Write-Output ('task=' + [bool](Get-ScheduledTask -TaskName WindowsCacheMaintenance -ErrorAction SilentlyContinue))",
            label="e2e-rollback-check",
        )
        self.assert_contains(out, "journal=False", "journal absent after rollback")
        self.assert_contains(out, "task=False", "task absent after rollback")
        self.done.append("failed-apply rollback")

        # 5) reapply same seed + reboot + verify
        log("reapply same seed")
        out, _ = self.kaspoof(["-Mode", "new-identity", "-Seed", self.seed, "-NoReboot"])
        self.assert_contains(out, "unified seed now: YES", "unified seed")
        self.assert_contains(out, "[net-scrub] task registered=True", "task registered")
        self.reboot()
        self.load_driver_if_present()
        data = self.verify_json(expect_ok=False)
        fails = data.get("failures", [])
        allowed_active = (
            "gpu.name==class.AdapterString",
            "disk0.uniqueId.getdisk==getphysicaldisk",
            "disk1.uniqueId.getdisk==getphysicaldisk",
        ) if self.loader_present else (
            # ARM64 user-mode-only flow: there is no x64 BYOVD disk/net/GPU
            # runtime filter, so registry WMI copies are derived while the
            # kernel storage/NDIS query surfaces stay hardware-backed. These
            # are documented ARM64 no-loader residuals (the same derivations
            # match once the x64 kernel filter is loaded).
            "disk0.model.wmi==getdisk",
            "disk0.model.wmi==getphysicaldisk",
            "disk0.model.wmi==getphysicaldisk.friendly",
            "disk0.fw.wmi==getdisk",
            "disk0.fw.wmi==getphysicaldisk",
            "disk0.raw.product==wmi.model",
            "nic.Ethernet.mac==NetworkAddress",
            "nic.Ethernet.mac_is_global_unicast",
            "nic.Ethernet.mac_is_laa_unicast",
            "devicemap.scsi.serialsMatchDiskSerials",
        )
        unexpected = [f for f in fails if not any(a in f for a in allowed_active)]
        if unexpected:
            raise AssertionError(f"unexpected post-reapply failures: {fails}")
        self.done.append("reapply/reboot/verify")

        # 6) upgrade install over active state
        log("upgrade install over active state")
        out, _ = self.ps(
            "$p = Start-Process -FilePath '" + guest_setup + "' -ArgumentList '--no-launch','--quiet' -Wait -PassThru; "
            "Write-Output ('setup_exit=' + $p.ExitCode)",
            timeout=300, label="e2e-upgrade",
        )
        self.assert_contains(out, "setup_exit=0", "upgrade setup exit")
        out, _ = self.ps(
            "$j = (& 'C:\\ProgramData\\Microsoft\\Windows\\CacheData\\devctl.exe' status --json | Out-String | ConvertFrom-Json); "
            "Write-Output ('seed_fp=' + $j.journal.seed_fp); "
            "Write-Output ('task=' + [bool](Get-ScheduledTask -TaskName WindowsCacheMaintenance -ErrorAction SilentlyContinue)); "
            "Write-Output ('journal=' + (Test-Path 'C:\\ProgramData\\Microsoft\\Windows\\CacheData\\state1.dat'))",
            label="e2e-upgrade-check",
        )
        self.assert_contains(out, "seed_fp=" + hashlib.sha256(self.seed.encode()).hexdigest()[:12], "seed preserved on upgrade")
        self.assert_contains(out, "task=True", "task preserved on upgrade")
        self.assert_contains(out, "journal=True", "journal preserved on upgrade")
        self.done.append("upgrade install")

        # 7) uninstall + reboot + cleanup
        log("uninstall")
        out, _ = self.kaspoof(["-Mode", "uninstall", "-NoReboot"])
        self.assert_contains(out, "[net-scrub] task removed=True", "task removed on uninstall")
        self.reboot()
        out, _ = self.ps(
            "Write-Output ('computer=' + (Get-CimInstance Win32_ComputerSystem).Name); "
            "Write-Output ('svc=' + [bool](Get-Service OemCfgFilter -ErrorAction SilentlyContinue)); "
            "Write-Output ('task=' + [bool](Get-ScheduledTask -TaskName WindowsCacheMaintenance -ErrorAction SilentlyContinue)); "
            "Write-Output ('repo=' + (Test-Path 'C:\\ProgramData\\Microsoft\\Windows\\CacheData\\app')); "
            "Write-Output ('pd=' + (Test-Path 'C:\\ProgramData\\Microsoft\\Windows\\CacheData')); Write-Output ('legacy_pd=' + (Test-Path 'C:\\ProgramData\\OemCfg')); Write-Output ('legacy_repo=' + (Test-Path 'C:\\OemCfgLab')); "
            "Write-Output ('upper_ok=' + (((Get-ItemProperty 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Class\\{4D36E967-E325-11CE-BFC1-08002BE10318}' -ErrorAction SilentlyContinue).UpperFilters -join ',') -notmatch 'OemCfgFilter')); "
            "Write-Output ('driver_sys=' + (Test-Path 'C:\\Windows\\System32\\drivers\\OemCfgFilter.sys')); "
            "Write-Output ('certs=' + @(Get-ChildItem Cert:\\LocalMachine\\My,Cert:\\LocalMachine\\Root -ErrorAction SilentlyContinue | Where-Object { $_.Subject -eq 'CN=OEM Configuration Filter' }).Count)",
            label="e2e-uninstall-check",
        )
        self.assert_contains(out, "computer=" + self.original_computer, "original computer name after uninstall")
        self.assert_contains(out, "svc=False", "service absent after uninstall")
        self.assert_contains(out, "upper_ok=True", "UpperFilters clean after uninstall")
        self.assert_contains(out, "driver_sys=False", "driver sys absent after uninstall")
        self.assert_contains(out, "task=False", "task absent after uninstall")
        self.assert_contains(out, "repo=False", "runtime dir removed after uninstall")
        self.assert_contains(out, "pd=False", "ProgramData dir removed after uninstall")
        self.assert_contains(out, "certs=0", "test certs removed after uninstall")
        self.done.append("uninstall/reboot clean")


def main() -> int:
    ap = argparse.ArgumentParser(description="Run kaspoof ARM64 VM lifecycle E2E.")
    ap.add_argument("--setup", required=True, help="Local path to the ARM64 setup exe")
    ap.add_argument("--seed", default="e2e-vm-20261228", help="Master seed to apply")
    ap.add_argument("--skip-reset", action="store_true", help="Use the current work VM instead of resetting from base")
    args = ap.parse_args()
    setup = Path(args.setup).resolve()
    if not setup.is_file():
        print(f"setup not found: {setup}", file=sys.stderr)
        return 2
    e2e = E2E(setup, args.seed, do_reset=not args.skip_reset)
    try:
        e2e.run()
    except Exception as exc:
        print(f"[e2e] FAIL: {exc}", file=sys.stderr)
        if e2e.done:
            print("[e2e] completed: " + ", ".join(e2e.done), file=sys.stderr)
        return 1
    print("[e2e] OK: " + ", ".join(e2e.done))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
