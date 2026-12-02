"""Unit tests for System Health Wave 4 — Power & Thermal Diagnostics."""
from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import patch

import pytest

from modules.system_health.power_thermal_engine import (
    CREATE_NO_WINDOW,
    PowerRequestEntry,
    PowerSettingEntry,
    PowerThermalSnapshot,
    _parse_single_setting_output,
    count_thermal_throttling_14d,
    disarm_wake_device,
    generate_energy_report,
    parse_active_scheme,
    parse_last_wake,
    parse_power_requests,
    parse_wake_armed,
    parse_wake_timers,
)
from modules.system_health.power_thermal_tab import PowerThermalTab


# ── parse_active_scheme ───────────────────────────────────────────────


def test_parse_active_scheme_standard() -> None:
    sample = "Power Scheme GUID: 381b4222-f694-41f0-9685-ff5bb260df2e  (Balanced)\r\n"
    guid, name = parse_active_scheme(sample)
    assert guid == "381b4222-f694-41f0-9685-ff5bb260df2e"
    assert name == "Balanced"


def test_parse_active_scheme_high_performance_and_empty() -> None:
    sample = "Power Scheme GUID: 8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c  (High performance)"
    guid, name = parse_active_scheme(sample)
    assert guid == "8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c"
    assert name == "High performance"

    assert parse_active_scheme("") == ("", "")
    assert parse_active_scheme("Unexpected output") == ("", "")


# ── parse_power_requests ──────────────────────────────────────────────


def test_parse_power_requests_all_sections_and_ignores_none() -> None:
    sample = """
DISPLAY:
[PROCESS] \\Device\\HarddiskVolume3\\Program Files\\VideoLAN\\VLC\\vlc.exe
Playing video

SYSTEM:
[DRIVER] Realtek High Definition Audio (HDAUDIO\\FUNC_01)
An audio stream is currently in use.
[SERVICE] \\Device\\HarddiskVolume3\\Windows\\System32\\svchost.exe (wuauserv)
Windows Update

AWAYMODE:
None.

EXECUTION:
[PROCESS] \\Device\\HarddiskVolume3\\App\\backup.exe

PERFBOOST:
[DRIVER] Legacy Kernel Caller
Power Manager
"""
    entries = parse_power_requests(sample)
    assert len(entries) == 5

    assert entries[0] == PowerRequestEntry(
        category="DISPLAY",
        requester=r"[PROCESS] \Device\HarddiskVolume3\Program Files\VideoLAN\VLC\vlc.exe",
        reason="Playing video",
    )
    assert entries[1] == PowerRequestEntry(
        category="SYSTEM",
        requester=r"[DRIVER] Realtek High Definition Audio (HDAUDIO\FUNC_01)",
        reason="An audio stream is currently in use.",
    )
    assert entries[2] == PowerRequestEntry(
        category="SYSTEM",
        requester=r"[SERVICE] \Device\HarddiskVolume3\Windows\System32\svchost.exe (wuauserv)",
        reason="Windows Update",
    )
    assert entries[3] == PowerRequestEntry(
        category="EXECUTION",
        requester=r"[PROCESS] \Device\HarddiskVolume3\App\backup.exe",
        reason="",
    )
    assert entries[4] == PowerRequestEntry(
        category="PERFBOOST",
        requester="[DRIVER] Legacy Kernel Caller",
        reason="Power Manager",
    )


def test_parse_power_requests_all_none_or_privilege_error() -> None:
    all_none = """
DISPLAY:
None.

SYSTEM:
None.

AWAYMODE:
None.

EXECUTION:
None.

PERFBOOST:
None.
"""
    assert parse_power_requests(all_none) == []
    assert parse_power_requests(
        "This command requires administrator privileges and must be executed from an elevated command prompt."
    ) == []


# ── parse_wake_armed ──────────────────────────────────────────────────


def test_parse_wake_armed_devices_and_none() -> None:
    sample = """
Realtek PCIe 5GbE Family Controller
HID-compliant mouse (005)
HID Keyboard Device (004)

"""
    assert parse_wake_armed(sample) == [
        "Realtek PCIe 5GbE Family Controller",
        "HID-compliant mouse (005)",
        "HID Keyboard Device (004)",
    ]
    assert parse_wake_armed("NONE\r\n") == []
    assert parse_wake_armed("   \n  none \n") == []
    assert parse_wake_armed("") == []


# ── parse_wake_timers ─────────────────────────────────────────────────


def test_parse_wake_timers_active_and_empty() -> None:
    sample = """
Timer set by [PROCESS] \\Device\\HarddiskVolume3\\Windows\\System32\\svchost.exe expires at 03:00:00 on 12/03/2026.
  Reason: Windows will execute 'NT TASK\\Microsoft\\Windows\\UpdateOrchestrator\\Universal Orchestrator Start' scheduled task.

Timer set by [SERVICE] \\Device\\HarddiskVolume3\\Windows\\System32\\svchost.exe (W32Time) expires at 04:15:00 on 12/03/2026.
"""
    timers = parse_wake_timers(sample)
    assert len(timers) == 2
    assert "svchost.exe" in timers[0]
    assert "Reason: Windows will execute" in timers[0]
    assert "W32Time" in timers[1]

    assert parse_wake_timers("There are no active wake timers in the system.\r\n") == []
    assert parse_wake_timers("") == []


# ── parse_last_wake & setting parser ──────────────────────────────────


def test_parse_last_wake_zero_and_device() -> None:
    assert "0" in parse_last_wake("Wake History Count - 0\r\n")

    device_wake = """
Wake History Count - 1
Wake History [0]
  Wake Source Count - 1
  Wake Source [0]
    Type: Device
    Instance Path: PCI\\VEN_10EC&DEV_8126
    Friendly Name: Realtek PCIe 5GbE Family Controller
    Description: Realtek PCIe 5GbE Family Controller
"""
    summary = parse_last_wake(device_wake)
    assert "Realtek PCIe 5GbE Family Controller" in summary
    assert "Device" in summary


def test_parse_single_setting_output_enum_and_percent() -> None:
    boost_output = """
Power Scheme GUID: 381b4222-f694-41f0-9685-ff5bb260df2e  (Balanced)
  Subgroup GUID: 54533251-82be-4824-96c1-47b60b740d00  (Processor power management)
    Power Setting GUID: be337238-0d82-4146-a960-4f3749d470c7  (Processor performance boost mode)
      Possible Setting Index: 000
      Possible Setting Friendly Name: Disabled
      Possible Setting Index: 002
      Possible Setting Friendly Name: Aggressive
    Current AC Power Setting Index: 0x00000002
    Current DC Power Setting Index: 0x00000000
"""
    entry = _parse_single_setting_output(boost_output, "Processor", "Boost Mode")
    assert entry == PowerSettingEntry(
        subgroup="Processor",
        setting="Processor performance boost mode",
        ac_value="Aggressive",
        dc_value="Disabled",
    )

    pct_output = """
    Power Setting GUID: bc5038f7-23e0-4960-96da-33abaf5935ec  (Maximum processor state)
      Possible Settings units: %
    Current AC Power Setting Index: 0x00000064
    Current DC Power Setting Index: 0x00000050
"""
    pct_entry = _parse_single_setting_output(pct_output, "Processor", "Max CPU")
    assert pct_entry == PowerSettingEntry(
        subgroup="Processor",
        setting="Maximum processor state",
        ac_value="100%",
        dc_value="80%",
    )


# ── disarm_wake_device & generate_energy_report & throttling ────────────


def test_disarm_wake_device_mocked() -> None:
    fake_ok = SimpleNamespace(returncode=0, stdout="", stderr="")
    with patch("modules.system_health.power_thermal_engine.subprocess.run", return_value=fake_ok) as mock_run:
        ok, msg = disarm_wake_device("HID-compliant mouse (005)")
        assert ok is True
        assert "HID-compliant mouse (005)" in msg
        args, kwargs = mock_run.call_args
        assert "/devicedisablewake" in args[0]
        assert "HID-compliant mouse (005)" in args[0]
        assert kwargs.get("creationflags") == CREATE_NO_WINDOW

    fake_fail = SimpleNamespace(returncode=1, stdout="", stderr="Access is denied.")
    with patch("modules.system_health.power_thermal_engine.subprocess.run", return_value=fake_fail):
        ok, msg = disarm_wake_device("HID-compliant mouse (005)")
        assert ok is False
        assert "Administrator" in msg

    ok_empty, _ = disarm_wake_device("   ")
    assert ok_empty is False


def test_generate_energy_report_mocked() -> None:
    fake_ok = SimpleNamespace(returncode=0, stdout="Energy report saved", stderr="")
    with patch("modules.system_health.power_thermal_engine.subprocess.run", return_value=fake_ok) as mock_run:
        ok, out_path = generate_energy_report(r"C:\Temp\energy.html")
        assert ok is True
        assert out_path == r"C:\Temp\energy.html"
        args, kwargs = mock_run.call_args
        assert "/energy" in args[0]
        assert "/duration" in args[0]
        assert "5" in args[0]
        assert kwargs.get("timeout") == 30
        assert kwargs.get("creationflags") == CREATE_NO_WINDOW


def test_count_thermal_throttling_14d_mocked() -> None:
    xml_out = "<Event><System><EventID>37</EventID></System></Event><Event><System><EventID>37</EventID></System></Event>"
    fake_ok = SimpleNamespace(returncode=0, stdout=xml_out, stderr="")
    with patch("modules.system_health.power_thermal_engine.subprocess.run", return_value=fake_ok):
        assert count_thermal_throttling_14d() == 2


# ── PowerThermalTab UI tests ──────────────────────────────────────────


def test_power_thermal_tab_instantiation_and_population(qapp) -> None:
    tab = PowerThermalTab()
    try:
        assert tab._disarm_btn.isEnabled() is False
        assert tab._status_lbl.objectName() == "muted"
        assert tab._summary_lbl.objectName() == "subheading"

        snap = PowerThermalSnapshot(
            active_plan_name="Balanced",
            active_plan_guid="381b4222-f694-41f0-9685-ff5bb260df2e",
            last_wake="Realtek PCIe 5GbE Family Controller — Device",
            wake_timers=["Timer set by [PROCESS] svchost.exe expires at 03:00:00"],
            wake_armed_devices=[
                "Realtek PCIe 5GbE Family Controller",
                "HID-compliant mouse (005)",
            ],
            power_requests=[
                PowerRequestEntry(
                    category="DISPLAY",
                    requester="[PROCESS] vlc.exe",
                    reason="Playing video",
                )
            ],
            key_settings=[
                PowerSettingEntry("Processor", "Minimum processor state", "0%", "5%"),
                PowerSettingEntry("Processor", "Maximum processor state", "100%", "100%"),
                PowerSettingEntry("PCI Express", "Link State Power Management", "Off", "Maximum power savings"),
            ],
            throttling_events_14d=3,
            notes=[],
        )

        tab._apply_snapshot(snap)

        assert "Balanced" in tab._summary_lbl.text()
        assert "Realtek PCIe 5GbE Family Controller" in tab._summary_lbl.text()
        assert "3" in tab._summary_lbl.text()

        assert tab._settings_table.rowCount() == 3
        assert tab._settings_table.item(0, 1).text() == "Minimum processor state"
        assert tab._settings_table.item(2, 2).text() == "Off"

        assert tab._requests_table.rowCount() == 1
        assert tab._requests_table.item(0, 0).text() == "DISPLAY"
        assert tab._requests_table.item(0, 1).text() == "[PROCESS] vlc.exe"

        # 2 wake-armed devices + 1 wake timer = 3 rows
        assert tab._wake_table.rowCount() == 3
        assert tab._wake_table.item(0, 0).text() == "Wake-Armed Device"
        assert tab._wake_table.item(2, 0).text() == "Wake Timer"

        # Selecting a Wake-Armed Device enables the disarm button
        tab._wake_table.selectRow(0)
        assert tab._disarm_btn.isEnabled() is True
        assert tab._selected_wake_device() == "Realtek PCIe 5GbE Family Controller"

        # Selecting a Wake Timer disables the disarm button
        tab._wake_table.selectRow(2)
        assert tab._disarm_btn.isEnabled() is False
        assert tab._selected_wake_device() is None

        tab.cancel()
    finally:
        tab.close()
        tab.deleteLater()
