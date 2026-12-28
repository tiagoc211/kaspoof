"""Quick test for the SensorGhost sensor emulation layer."""

import json
import pytest
from pathlib import Path

from src.hwid_lab.lab import Lab, LabConfig, SensorError, SensorProfile, SensorGhost
from src.hwid_lab.utm import CmdResult


def test_sensor_profile_fingerprint():
    """Test that the profile generates a consistent fingerprint."""
    profile = SensorProfile(
        nvme_model="Samsung_980_Pro",
        mac_address="00:11:22:33:44:55",
        cpu_threads=8,
        serial="ABC123456789",
    )
    
    assert "Samsung_980_Pro" in profile.fingerprint
    assert "00:11:22" in profile.fingerprint
    assert "8t" in profile.fingerprint


def test_sensor_ghost_active():
    """Test that the ghost can toggle active states."""
    profile = SensorProfile(cpu_threads=8)
    ghost = SensorGhost(profile=profile)
    
    assert ghost.is_active() is True
    ghost.deactivate()
    assert ghost.is_active() is False
    ghost.activate()
    assert ghost.is_active() is True


def test_sensor_ghost_with_utm(tmp_path):
    """Test SensorGhost integrated with a Lab instance."""
    cfg = LabConfig(
        repo_root=tmp_path / "hwid-lab",
        utmctl=Path("/Applications/UTM.app/Contents/MacOS/utmctl"),
        source_vm="source",
        base_vm="base",
        work_vm="work",
        min_free_gib=10,
        start_timeout_s=300,
        exec_timeout_s=120,
        guest_root=r"C:\ProgramData\OemCfg",
        disable_secure_boot=True,
        enable_test_signing=True,
        reboot_timeout_s=300,
        prune_keep=20,
    )
    
    lab = Lab(cfg)
    
    # Configure the sensor ghost
    result = lab.set_canonical_profile("work")
    
    assert result["vm"] == "work"
    assert "Samsung_980_Pro" in result["profile"]
    assert lab.sensor_ghost.is_active()


def test_sensor_ghost_profile_attributes():
    """Test that all the profile attributes are accessible."""
    profile = SensorProfile(
        nvme_model="Crucial_P5",
        mac_address="AA:BB:CC:DD:EE:FF",
        serial="CRUCIAL12345",
        dmi_system_id="Dell_XPS_15",
        chipset="Intel_Chipset_H770",
    )
    
    assert profile.nvme_model == "Crucial_P5"
    assert profile.mac_address == "AA:BB:CC:DD:EE:FF"
    assert profile.serial == "CRUCIAL12345"
    
    # The fingerprint should combine these
    assert "Crucial_P5" in profile.fingerprint


def test_sensor_profile_defaults():
    """Test that the profile has sensible defaults."""
    profile = SensorProfile()
    
    assert profile.cpu_threads == 8
    assert profile.disk_count == 3
    assert profile.bios_version == "1.0.2"


class FakeUtm:
    """Minimal stand-in for Utm.exec/push_bytes used by SensorGhost tests."""

    def __init__(self, script_values: dict[str, str] | None = None):
        self.script_values = script_values or {}
        self.exec_calls: list[tuple[str, list[str], float]] = []
        self.pushed: dict[str, bytes] = {}
        self.fail_push = False

    def exec(self, name, argv, *, timeout=120):
        self.exec_calls.append((name, list(argv), timeout))
        script = list(argv)[-1]
        value = self.script_values.get(script, "")
        return CmdResult(
            argv=["utmctl", "exec", name, "--cmd", *argv],
            returncode=0,
            stdout=value,
            stderr="",
            duration_s=0.0,
        )

    def push_bytes(self, name, guest_path, data, *, timeout=120):
        if self.fail_push:
            return CmdResult(
                argv=["utmctl", "file", "push", name, guest_path],
                returncode=1,
                stdout="",
                stderr="push failed",
                duration_s=0.0,
            )
        self.pushed[guest_path] = data
        return CmdResult(
            argv=["utmctl", "file", "push", name, guest_path],
            returncode=0,
            stdout="",
            stderr="",
            duration_s=0.0,
        )


def fake_values_for(profile: SensorProfile) -> dict[str, str]:
    ghost = SensorGhost(profile=profile)
    return {ghost._sensor_scripts[name]: ghost.profile_value(name) for name in ghost.sensor_names}


def make_lab(tmp_path: Path) -> Lab:
    return Lab(
        LabConfig(
            repo_root=tmp_path / "hwid-lab",
            utmctl=Path("/Applications/UTM.app/Contents/MacOS/utmctl"),
            source_vm="source",
            base_vm="base",
            work_vm="work",
            min_free_gib=10,
            start_timeout_s=300,
            exec_timeout_s=120,
            guest_root=r"C:\ProgramData\OemCfg",
            disable_secure_boot=True,
            enable_test_signing=True,
            reboot_timeout_s=300,
            prune_keep=20,
        )
    )


def test_sensor_profile_roundtrip():
    profile = SensorProfile(nvme_model="Crucial_P5", serial="CRUCIAL12345", disk_count=2)
    assert SensorProfile.from_dict(profile.to_dict()) == profile


def test_sensor_ghost_read_and_cache():
    profile = SensorProfile()
    fake = FakeUtm(fake_values_for(profile))
    ghost = SensorGhost(profile=profile, utm=fake, vm_name="work")

    # Active: canonical profile value, no guest query.
    assert ghost.read_sensor("Serial_Number") == profile.serial
    assert fake.exec_calls == []

    # Inactive: real guest query; second read is served from the 2s cache.
    ghost.deactivate()
    assert ghost.read_sensor("Serial_Number") == profile.serial
    assert ghost.read_sensor("Serial_Number") == profile.serial
    assert len(fake.exec_calls) == 1

    # Explicit direct query bypasses the cache.
    assert ghost.guest_value("Serial_Number", use_cache=False) == profile.serial
    assert len(fake.exec_calls) == 2
    with pytest.raises(SensorError):
        ghost.profile_value("No_Such_Sensor")


def test_sensor_ghost_verify_guest_reports_mismatches():
    profile = SensorProfile()
    values = fake_values_for(profile)
    fake = FakeUtm(values)
    ghost = SensorGhost(profile=profile, utm=fake, vm_name="work")

    ok = ghost.verify_guest()
    assert ok["ok"] is True
    assert ok["matched"] == ok["total"] == len(ghost.sensor_names)
    assert ok["mismatches"] == {}

    mac_script = ghost._sensor_scripts["MAC_Address"]
    values[mac_script] = "AA:BB:CC:DD:EE:FF"
    bad = ghost.verify_guest()
    assert bad["ok"] is False
    assert set(bad["mismatches"]) == {"MAC_Address"}
    assert bad["mismatches"]["MAC_Address"]["actual"] == "AA:BB:CC:DD:EE:FF"


def test_sensor_ghost_write_manifest():
    profile = SensorProfile(mac_address="02:00:00:00:00:01")
    fake = FakeUtm(fake_values_for(profile))
    ghost = SensorGhost(profile=profile, utm=fake, vm_name="work")

    result = ghost.write_manifest()
    prefix = r"C:\ProgramData\OemCfg\Hardware\Sensors\Virtual"
    assert result["sensor_dir"] == prefix
    assert result["sensors_written"] == len(ghost.sensor_names)
    assert len(fake.pushed) == len(ghost.sensor_names) + 1
    assert fake.pushed[prefix + r"\MAC_Address.txt"].decode().strip() == "02:00:00:00:00:01"
    manifest = json.loads(fake.pushed[prefix + r"\profile.json"])
    assert manifest["fingerprint"] == profile.fingerprint
    assert manifest["profile"]["mac_address"] == "02:00:00:00:00:01"
    assert "not an os sensor emulation layer" in manifest["note"].lower()

    fake.fail_push = True
    with pytest.raises(SensorError):
        ghost.write_manifest()


def test_lab_apply_and_verify_with_explicit_profile(tmp_path):
    lab = make_lab(tmp_path)
    profile = SensorProfile(serial="CUSTOM123", nvme_model="Custom_SSD")
    fake = FakeUtm(fake_values_for(profile))
    lab.utm = fake

    set_result = lab.set_canonical_profile("work", profile)
    assert set_result["profile"] == profile.fingerprint
    assert lab.sensor_ghost.profile.serial == "CUSTOM123"

    applied = lab.apply_sensor_ghost("work")
    assert applied["mode"] == "manifest"
    assert applied["profile_fingerprint"] == profile.fingerprint
    assert applied["sensors_written"] == len(SensorGhost(profile=profile).sensor_names)
    assert applied["files_written"] == applied["sensors_written"] + 1

    verified = lab.verify_sensor_ghost("work")
    assert verified["ok"] is True


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
