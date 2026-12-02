"""Unit tests for System Health Wave 3 — Crash & Stability Forensics."""
from __future__ import annotations

import os
from unittest.mock import patch

import pytest

from modules.system_health.crash_forensics import (
    BUGCHECK_NAMES,
    AppCrashEntry,
    BugCheckEntry,
    CrashForensicsSnapshot,
    DumpFileEntry,
    clear_dump_files,
    collect_crash_forensics,
    decode_bugcheck,
    parse_app_crashes_xml,
    parse_bugcheck_xml,
    query_app_crashes,
    query_bugchecks,
    scan_dump_files,
)
from modules.system_health.crash_stability_tab import CrashStabilityTab


# ── decode_bugcheck ───────────────────────────────────────────────────

@pytest.mark.parametrize(
    "raw_code,expected",
    [
        ("0x00000116", "VIDEO_TDR_FAILURE"),
        ("0x116", "VIDEO_TDR_FAILURE"),
        ("0x133", "DPC_WATCHDOG_VIOLATION"),
        ("0x124", "WHEA_UNCORRECTABLE_ERROR"),
        ("0xD1", "DRIVER_IRQL_NOT_LESS_OR_EQUAL"),
        ("0x000000d1", "DRIVER_IRQL_NOT_LESS_OR_EQUAL"),
        ("0xEF", "CRITICAL_PROCESS_DIED"),
        ("0x1A", "MEMORY_MANAGEMENT"),
        ("0x101", "CLOCK_WATCHDOG_TIMEOUT"),
        ("0x3B", "SYSTEM_SERVICE_EXCEPTION"),
        ("0x50", "PAGE_FAULT_IN_NONPAGED_AREA"),
        ("0x7E", "SYSTEM_THREAD_EXCEPTION_NOT_HANDLED"),
        ("0x9F", "DRIVER_POWER_STATE_FAILURE"),
        ("0x141", "VIDEO_ENGINE_TIMEOUT_DETECTED"),
        ("0x119", "VIDEO_SCHEDULER_INTERNAL_ERROR"),
        ("0x10E", "VIDEO_MEMORY_MANAGEMENT_INTERNAL"),
        ("0xA", "IRQL_NOT_LESS_OR_EQUAL"),
        ("0x0000000a", "IRQL_NOT_LESS_OR_EQUAL"),
        ("0x1E", "KMODE_EXCEPTION_NOT_HANDLED"),
        ("0x139", "KERNEL_SECURITY_CHECK_FAILURE"),
        ("0x00000133 (0x0000000000000001, 0x0000000000001e00, 0x0, 0x0)", "DPC_WATCHDOG_VIOLATION"),
    ],
)
def test_decode_bugcheck_known_codes(raw_code: str, expected: str) -> None:
    assert decode_bugcheck(raw_code) == expected


def test_decode_bugcheck_unknown_and_empty() -> None:
    assert "Unknown" in decode_bugcheck("0x0000DEAD")
    assert "0xDEAD" in decode_bugcheck("0x0000DEAD")
    assert decode_bugcheck("") == "Unknown Stop Code"
    assert len(BUGCHECK_NAMES) >= 18


# ── scan_dump_files ───────────────────────────────────────────────────

def test_scan_dump_files_finds_and_sorts_all_locations(tmp_path) -> None:
    minidump_dir = tmp_path / "Minidump"
    minidump_dir.mkdir()
    lkr_watchdog = tmp_path / "LiveKernelReports" / "WATCHDOG"
    lkr_watchdog.mkdir(parents=True)

    f_mini = minidump_dir / "112826-12345-01.dmp"
    f_mini.write_bytes(b"A" * (1024 * 512))  # 0.5 MB
    (minidump_dir / "ignore.txt").write_text("not a dump", encoding="utf-8")

    f_mem = tmp_path / "MEMORY.DMP"
    f_mem.write_bytes(b"B" * (1024 * 1024 * 2))  # 2.0 MB

    f_lkr = lkr_watchdog / "WATCHDOG-20261201-1010.dmp"
    f_lkr.write_bytes(b"C" * (1024 * 1024))  # 1.0 MB

    # Set distinct mtimes: f_lkr newest, then f_mem, then f_mini oldest
    os.utime(f_mini, (1_700_000_100, 1_700_000_100))
    os.utime(f_mem, (1_700_000_200, 1_700_000_200))
    os.utime(f_lkr, (1_700_000_300, 1_700_000_300))

    dumps = scan_dump_files(system_root_path=str(tmp_path))
    assert [d.name for d in dumps] == [
        "WATCHDOG-20261201-1010.dmp",
        "MEMORY.DMP",
        "112826-12345-01.dmp",
    ]
    assert dumps[0].subsystem.startswith("LiveKernelReports")
    assert dumps[0].size_mb == pytest.approx(1.0, abs=0.02)
    assert dumps[1].subsystem == "Kernel Memory"
    assert dumps[1].size_mb == pytest.approx(2.0, abs=0.02)
    assert dumps[2].subsystem == "Minidump"
    assert dumps[2].size_mb == pytest.approx(0.5, abs=0.02)


def test_scan_dump_files_missing_root_returns_empty(tmp_path) -> None:
    missing = tmp_path / "does_not_exist"
    assert scan_dump_files(system_root_path=str(missing)) == []


def test_scan_dump_files_caps_at_100_newest(tmp_path) -> None:
    minidump_dir = tmp_path / "Minidump"
    minidump_dir.mkdir()
    for i in range(115):
        p = minidump_dir / f"dump_{i:03d}.dmp"
        p.write_bytes(b"x" * 16)
        os.utime(p, (1_700_000_000 + i, 1_700_000_000 + i))

    dumps = scan_dump_files(system_root_path=str(tmp_path))
    assert len(dumps) == 100
    assert dumps[0].name == "dump_114.dmp"
    assert dumps[-1].name == "dump_015.dmp"


# ── clear_dump_files ──────────────────────────────────────────────────

def test_clear_dump_files_deletes_only_dmp_and_refuses_others(tmp_path) -> None:
    dmp1 = tmp_path / "crash1.dmp"
    dmp2 = tmp_path / "CRASH2.DMP"
    txt = tmp_path / "keep_me.txt"
    exe = tmp_path / "important.exe"
    subdir = tmp_path / "fake.dmp"

    dmp1.write_bytes(b"1" * (1024 * 1024))
    dmp2.write_bytes(b"2" * (1024 * 512))
    txt.write_text("safe", encoding="utf-8")
    exe.write_bytes(b"MZ")
    subdir.mkdir()

    deleted, freed_mb, errors = clear_dump_files(
        [str(dmp1), str(dmp2), str(txt), str(exe), str(subdir)]
    )

    assert deleted == 2
    assert freed_mb == pytest.approx(1.5, abs=0.02)
    assert not dmp1.exists()
    assert not dmp2.exists()
    assert txt.exists()
    assert exe.exists()
    assert subdir.exists()
    assert len(errors) == 3
    assert any("non-.dmp" in e for e in errors)


# ── XML parsing (BugCheck 1001 & Application Error/Hang 1000/1002) ───

_SAMPLE_BUGCHECK_XML = """
<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'>
  <System>
    <Provider Name='Microsoft-Windows-WER-SystemErrorReporting'/>
    <EventID>1001</EventID>
    <TimeCreated SystemTime='2026-11-30T18:45:12.1234567Z'/>
  </System>
  <EventData>
    <Data Name='param1'>0x00000116 (0xffffaa01, 0xffffbb02, 0x0, 0xd)</Data>
    <Data Name='param2'>C:\\Windows\\Minidump\\113026-9999-01.dmp</Data>
    <Data Name='param3'>11111111-2222-3333-4444-555555555555</Data>
  </EventData>
</Event>
<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'>
  <System>
    <Provider Name='Microsoft-Windows-WER-SystemErrorReporting'/>
    <EventID>1001</EventID>
    <TimeCreated SystemTime='2026-11-25T09:10:00.0000000Z'/>
  </System>
  <EventData>
    <Data>0x000000d1 (0x0, 0x2, 0x0, 0xffff1234)</Data>
    <Data>C:\\Windows\\MEMORY.DMP</Data>
  </EventData>
</Event>
"""


def test_parse_bugcheck_xml_extracts_entries() -> None:
    entries = parse_bugcheck_xml(_SAMPLE_BUGCHECK_XML)
    assert len(entries) == 2

    first = entries[0]
    assert first.timestamp == "2026-11-30 18:45:12"
    assert first.code_hex == "0x116"
    assert first.stop_name == "VIDEO_TDR_FAILURE"
    assert first.parameters == "(0xffffaa01, 0xffffbb02, 0x0, 0xd)"
    assert first.dump_file == r"C:\Windows\Minidump\113026-9999-01.dmp"

    second = entries[1]
    assert second.timestamp == "2026-11-25 09:10:00"
    assert second.code_hex == "0xD1"
    assert second.stop_name == "DRIVER_IRQL_NOT_LESS_OR_EQUAL"
    assert second.dump_file == r"C:\Windows\MEMORY.DMP"


def test_query_bugchecks_uses_wevtutil_output() -> None:
    with patch(
        "modules.system_health.crash_forensics._run_wevtutil",
        return_value=(0, _SAMPLE_BUGCHECK_XML, ""),
    ) as mock_run:
        entries = query_bugchecks(days=90)
    assert len(entries) == 2
    mock_run.assert_called_once()
    args = mock_run.call_args[0][0]
    assert args[0] == "qe" and args[1] == "System"
    assert "EventID=1001" in args[2]


_SAMPLE_APP_CRASH_XML = """
<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'>
  <System>
    <Provider Name='Application Error'/>
    <EventID>1000</EventID>
    <TimeCreated SystemTime='2026-12-01T20:00:00.000Z'/>
  </System>
  <EventData>
    <Data Name='AppName'>C:\\Games\\CyberGame.exe</Data>
  </EventData>
</Event>
<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'>
  <System>
    <Provider Name='Application Error'/>
    <EventID>1000</EventID>
    <TimeCreated SystemTime='2026-12-02T08:15:30.000Z'/>
  </System>
  <EventData>
    <Data>cybergame.exe</Data>
  </EventData>
</Event>
<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'>
  <System>
    <Provider Name='Application Hang'/>
    <EventID>1002</EventID>
    <TimeCreated SystemTime='2026-12-02T11:30:00.000Z'/>
  </System>
  <EventData>
    <Data Name='AppName'>CyberGame.exe</Data>
  </EventData>
</Event>
<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'>
  <System>
    <Provider Name='Application Hang'/>
    <EventID>1002</EventID>
    <TimeCreated SystemTime='2026-12-01T12:00:00.000Z'/>
  </System>
  <EventData>
    <Data>explorer.exe</Data>
  </EventData>
</Event>
"""


def test_parse_app_crashes_xml_groups_case_insensitively() -> None:
    entries = parse_app_crashes_xml(_SAMPLE_APP_CRASH_XML)
    assert len(entries) == 2

    top = entries[0]
    assert top.app_name.lower() == "cybergame.exe"
    assert top.crashes == 2
    assert top.hangs == 1
    assert top.latest == "2026-12-02 11:30:00"

    second = entries[1]
    assert second.app_name == "explorer.exe"
    assert second.crashes == 0
    assert second.hangs == 1
    assert second.latest == "2026-12-01 12:00:00"


def test_query_app_crashes_uses_wevtutil_output() -> None:
    with patch(
        "modules.system_health.crash_forensics._run_wevtutil",
        return_value=(0, _SAMPLE_APP_CRASH_XML, ""),
    ) as mock_run:
        entries = query_app_crashes(days=14)
    assert len(entries) == 2
    mock_run.assert_called_once()
    args = mock_run.call_args[0][0]
    assert args[0] == "qe" and args[1] == "Application"
    assert "EventID=1000" in args[2] and "EventID=1002" in args[2]


def test_collect_crash_forensics_respects_cancel() -> None:
    snap = collect_crash_forensics(is_cancelled=lambda: True)
    assert snap.bugchecks == []
    assert snap.dumps == []
    assert snap.app_crashes == []
    assert "Cancelled" in snap.notes


# ── CrashStabilityTab UI ──────────────────────────────────────────────

def test_crash_stability_tab_instantiation_and_populate(qapp) -> None:
    tab = CrashStabilityTab()
    try:
        assert tab._status_lbl.objectName() == "muted"
        assert tab._summary_lbl.objectName() == "subheading"
        assert tab._bugcheck_table.columnCount() == 4
        assert tab._dumps_table.columnCount() == 5
        assert tab._apps_table.columnCount() == 4

        snap = CrashForensicsSnapshot(
            bugchecks=[
                BugCheckEntry(
                    timestamp="2026-11-30 18:45:12",
                    code_hex="0x116",
                    stop_name="VIDEO_TDR_FAILURE",
                    parameters="(0x1, 0x2, 0x3, 0x4)",
                    dump_file=r"C:\Windows\Minidump\113026-01.dmp",
                )
            ],
            dumps=[
                DumpFileEntry(
                    name="113026-01.dmp",
                    subsystem="Minidump",
                    size_mb=1.25,
                    modified="2026-11-30 18:45:12",
                    full_path=r"C:\Windows\Minidump\113026-01.dmp",
                )
            ],
            app_crashes=[
                AppCrashEntry(
                    app_name="game.exe",
                    crashes=3,
                    hangs=1,
                    latest="2026-12-01 20:00:00",
                )
            ],
            total_dump_mb=1.25,
            notes=[],
        )
        tab._apply_snapshot(snap)

        assert tab._bugcheck_table.rowCount() == 1
        assert tab._bugcheck_table.item(0, 1).text() == "0x116"
        assert tab._bugcheck_table.item(0, 2).text() == "VIDEO_TDR_FAILURE"

        assert tab._dumps_table.rowCount() == 1
        assert tab._dumps_table.item(0, 0).text() == "Minidump"
        assert tab._dumps_table.item(0, 2).text() == "1.25"

        assert tab._apps_table.rowCount() == 1
        assert tab._apps_table.item(0, 0).text() == "game.exe"
        assert tab._apps_table.item(0, 1).text() == "3"
        assert tab._apps_table.item(0, 2).text() == "1"

        assert tab._clean_dumps_btn.isEnabled()
        tab.cancel()
    finally:
        tab.close()
        tab.deleteLater()
