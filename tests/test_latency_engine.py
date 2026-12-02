"""Tests for DPC / ISR Latency & Platform Timer Investigator Engine."""
from subprocess import CompletedProcess
from unittest.mock import MagicMock, patch

import modules.system_health.latency_engine as latency_engine
from modules.system_health.latency_engine import (
    MsiDeviceEntry,
    audit_msi_mode,
    diagnose_latency_health,
    get_qpc_clock_info,
    get_system_interrupt_stats,
    get_timer_resolution,
    reset_bcd_timer_flags,
    sample_kernel_latency,
    set_pci_msi_mode,
)


def test_get_timer_resolution():
    res = get_timer_resolution()
    assert res.min_resolution_ms > 0
    assert res.max_resolution_ms > 0
    assert res.current_resolution_ms > 0
    assert isinstance(res.is_high_resolution, bool)
    assert res.verdict != ""


def test_get_qpc_clock_info():
    clock = get_qpc_clock_info()
    assert clock.frequency_hz > 0
    assert clock.frequency_mhz > 0
    assert clock.clock_source != ""
    assert isinstance(clock.is_hpet, bool)


def test_get_system_interrupt_stats():
    stats = get_system_interrupt_stats()
    assert stats.core_count >= 1
    assert stats.distribution_note != ""


def test_sample_kernel_latency_short():
    # 0.1s sample to keep tests fast
    result = sample_kernel_latency(duration_seconds=0.1)
    assert result.samples_count > 0
    assert result.max_latency_us >= 0.0
    assert result.status in ("clean", "warning", "critical")
    assert result.verdict != ""


def test_diagnose_latency_health():
    report = diagnose_latency_health()
    assert report.timer is not None
    assert report.clock is not None
    assert report.interrupts is not None
    assert "Timer:" in report.summary


def test_msi_device_entry_instance_path_default_and_audit():
    entry = MsiDeviceEntry(device_name="GPU", device_class="Display", msi_supported=True)
    assert entry.instance_path == ""

    entries = audit_msi_mode()
    for dev in entries:
        assert dev.instance_path.upper().startswith("PCI\\")
        assert len(dev.instance_path.split("\\")) == 3


def test_set_pci_msi_mode_rejects_invalid_paths():
    for bad in ("", "   ", r"USB\VID_046D&PID_C52B\5&1234", r"PCI\VEN_1002\..\evil", r"ACPI\PNP0C0C\0"):
        ok, msg = set_pci_msi_mode(bad, True)
        assert ok is False
        assert "Invalid PCI device instance path" in msg


def test_set_pci_msi_mode_writes_dword_enable_and_disable():
    fake_winreg = MagicMock()
    fake_winreg.HKEY_LOCAL_MACHINE = 0x80000002
    fake_winreg.KEY_SET_VALUE = 0x0002
    fake_winreg.REG_DWORD = 4
    fake_key = MagicMock()
    fake_winreg.CreateKeyEx.return_value = fake_key

    inst = r"PCI\VEN_1002&DEV_744C&SUBSYS_00000000&REV_C8\6&123456&0&00000008"
    expected_reg_path = (
        rf"SYSTEM\CurrentControlSet\Enum\{inst}"
        r"\Device Parameters\Interrupt Management\MessageSignaledInterruptProperties"
    )

    with patch.object(latency_engine, "winreg", fake_winreg):
        ok_on, msg_on = set_pci_msi_mode(inst, True)
        assert ok_on is True
        assert "enabled" in msg_on
        assert "Reboot required" in msg_on
        fake_winreg.CreateKeyEx.assert_called_with(
            fake_winreg.HKEY_LOCAL_MACHINE,
            expected_reg_path,
            0,
            fake_winreg.KEY_SET_VALUE,
        )
        fake_winreg.SetValueEx.assert_called_with(fake_key, "MSISupported", 0, fake_winreg.REG_DWORD, 1)
        fake_winreg.CloseKey.assert_called_with(fake_key)

        fake_winreg.reset_mock()
        fake_winreg.CreateKeyEx.return_value = fake_key

        ok_off, msg_off = set_pci_msi_mode(inst, False)
        assert ok_off is True
        assert "disabled" in msg_off
        fake_winreg.SetValueEx.assert_called_with(fake_key, "MSISupported", 0, fake_winreg.REG_DWORD, 0)
        fake_winreg.CloseKey.assert_called_with(fake_key)


def test_set_pci_msi_mode_handles_permission_error():
    fake_winreg = MagicMock()
    fake_winreg.HKEY_LOCAL_MACHINE = 0x80000002
    fake_winreg.KEY_SET_VALUE = 0x0002
    fake_winreg.CreateKeyEx.side_effect = PermissionError("Access is denied")

    with patch.object(latency_engine, "winreg", fake_winreg):
        ok, msg = set_pci_msi_mode(r"PCI\VEN_1002&DEV_744C\4&1234", True)
        assert ok is False
        assert "Administrator privileges required" in msg


def test_reset_bcd_timer_flags_deletes_both_flags():
    def fake_run(cmd, **kwargs):
        assert kwargs.get("creationflags") == 0x08000000
        assert kwargs.get("timeout") == 15
        return CompletedProcess(cmd, 0, stdout="The operation completed successfully.\n", stderr="")

    with patch.object(latency_engine.subprocess, "run", side_effect=fake_run) as mock_run:
        ok, msg = reset_bcd_timer_flags()
        assert ok is True
        assert "useplatformclock" in msg
        assert "disabledynamictick" in msg
        assert "Reboot required" in msg
        assert mock_run.call_count == 2


def test_reset_bcd_timer_flags_tolerates_not_found():
    def fake_run(cmd, **kwargs):
        return CompletedProcess(
            cmd,
            1,
            stdout="",
            stderr="An error occurred while attempting to delete the specified data element.\nElement not found.\n",
        )

    with patch.object(latency_engine.subprocess, "run", side_effect=fake_run):
        ok, msg = reset_bcd_timer_flags()
        assert ok is True
        assert "already at Windows defaults" in msg


def test_reset_bcd_timer_flags_reports_access_denied():
    def fake_run(cmd, **kwargs):
        return CompletedProcess(
            cmd,
            1,
            stdout="",
            stderr="The boot configuration data store could not be opened.\nAccess is denied.\n",
        )

    with patch.object(latency_engine.subprocess, "run", side_effect=fake_run):
        ok, msg = reset_bcd_timer_flags()
        assert ok is False
        assert msg == "Administrator privileges required to modify BCD."

