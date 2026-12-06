from modules.dashboard import overview_health as oh

GB = 1024 ** 3


def test_disk_thresholds():
    assert oh.judge_disk("C:", 50 * GB, 100 * GB) is None
    assert oh.judge_disk("C:", 10 * GB, 100 * GB).severity == oh.WARNING
    assert oh.judge_disk("C:", 2 * GB, 100 * GB).severity == oh.CRITICAL
    assert oh.judge_disk("C:", 0, 0) is None


def test_memory_and_commit():
    assert oh.judge_memory(50, 1, 2) is None
    assert oh.judge_memory(90, 1, 2).severity == oh.WARNING
    assert oh.judge_memory(97, 1, 2).severity == oh.CRITICAL
    assert oh.judge_commit(50, 1, 2) is None
    assert oh.judge_commit(90, 1, 2) is not None


def test_uptime_only_flags_long_runs():
    assert oh.judge_uptime(86400) is None
    assert "20 days" in oh.judge_uptime(20 * 86400).title


def test_a_refused_read_is_unknown_never_fine():
    assert oh.judge_shutdowns(None).severity == oh.UNKNOWN
    assert oh.judge_reboot(None).severity == oh.UNKNOWN
    assert oh.judge_shutdowns(0) is None
    assert oh.judge_reboot([]) is None


def test_shutdown_severity_scales():
    assert oh.judge_shutdowns(1).severity == oh.WARNING
    assert oh.judge_shutdowns(5).severity == oh.CRITICAL


def test_drivers_not_scanned_is_silent_but_problems_are_reported():
    assert oh.judge_drivers(None) is None
    assert oh.judge_drivers(0) is None
    assert "3 driver" in oh.judge_drivers(3).title


def test_sorted_worst_first_and_unknown_last():
    fs = [oh.Finding(oh.UNKNOWN, "u"), oh.Finding(oh.INFO, "i"),
          oh.Finding(oh.CRITICAL, "c"), oh.Finding(oh.WARNING, "w")]
    assert [f.title for f in oh.sort_findings(fs)] == ["c", "w", "i", "u"]


def test_collect_uses_injected_readers():
    found = oh.collect_findings(driver_problems=2,
                                shutdown_counter=lambda: 4,
                                reboot_reader=lambda: ["Windows Update"],
                                patch_reader=lambda: (None, "test"))
    titles = " | ".join(f.title for f in found)
    assert "restart is pending" in titles and "unexpected shutdown" in titles
    assert "driver" in titles


def _patch(status):
    from modules.updates import patch_status as ps
    return oh.judge_patch(status, now=ps.datetime(2026, 10, 28, tzinfo=ps.timezone.utc))


def test_patch_compliance_reports_age_and_failures():
    from modules.updates import patch_status as ps
    when = ps.datetime(2026, 10, 20, tzinfo=ps.timezone.utc)
    status = ps.PatchStatus(
        last_security=ps.HistoryEntry(when, "2026-10 Security Update (KB5129195) (26200.9457)", 2),
        unresolved_failures=[ps.HistoryEntry(when, "Driver update", 4, 0x80240034)],
        entries_read=10)
    found = _patch(status)
    titles = " | ".join(f.title for f in found)
    details = " ".join(f.detail for f in found)
    assert "8 day(s) old" in titles and "KB5129195" in details
    assert "1 Windows Update failure(s) unresolved" in titles
    assert "0x80240034" in details


def test_a_stale_security_update_is_a_warning():
    from modules.updates import patch_status as ps
    when = ps.datetime(2026, 8, 1, tzinfo=ps.timezone.utc)
    status = ps.PatchStatus(last_security=ps.HistoryEntry(when, "2026-07 Update (KB1) (26100.1)", 2))
    found = _patch(status)
    assert found[0].severity == oh.WARNING and "88 days" in found[0].title


def test_no_security_update_and_a_refused_read_are_never_fine():
    from modules.updates import patch_status as ps
    empty = _patch(ps.PatchStatus(entries_read=5))
    assert empty[0].severity == oh.WARNING and "No OS security update" in empty[0].title
    assert _patch(None)[0].severity == oh.UNKNOWN


def test_collect_findings_passes_the_reader_through_and_survives_a_failure():
    from modules.updates import patch_status as ps
    when = ps.datetime(2026, 10, 20, tzinfo=ps.timezone.utc)
    found = oh.collect_findings(shutdown_counter=lambda: 0, reboot_reader=lambda: [],
                                thermal_reader=lambda: [],
                                patch_reader=lambda: (ps.PatchStatus(
                                    last_security=ps.HistoryEntry(when, "x KB1 (26100.1)", 2)), "") )
    assert any("OS security update" in f.title for f in found)
    broken = oh.collect_findings(shutdown_counter=lambda: 0, reboot_reader=lambda: [],
                                 thermal_reader=lambda: [],
                                 patch_reader=lambda: (_ for _ in ()).throw(OSError("denied")))
    assert any(f.severity == oh.UNKNOWN and "patch compliance" in f.title for f in broken)


def test_history_is_capped():
    h = oh.History(3)
    for v in range(10):
        h.add(v)
    assert h.values() == [7.0, 8.0, 9.0]


def test_summary_text_lists_findings():
    text = oh.summary_text("PC", "Win 11", "cpu", "1h", [oh.Finding(oh.WARNING, "x", "y")], ["RAM: 1"])
    assert "[warning] x - y" in text and "RAM: 1" in text
    assert "Nothing needs attention" in oh.summary_text("a", "b", "c", "d", [], [])


def test_real_reboot_and_shutdown_readers_do_not_raise():
    r = oh.pending_reboot_reasons()
    assert r is None or isinstance(r, list)
    c = oh.unexpected_shutdown_count()
    assert c is None or c >= 0


def test_quick_tools_are_well_formed_and_launch_errors_are_reported(monkeypatch):
    assert len(oh.QUICK_TOOLS) >= 6
    for label, argv, tip in oh.QUICK_TOOLS:
        assert label and argv and tip
    monkeypatch.setattr(oh.os, "startfile", lambda *_: (_ for _ in ()).throw(OSError("nope")), raising=False)
    assert "nope" in oh.launch_tool(["x.msc"])
    calls = []
    monkeypatch.setattr(oh.subprocess, "Popen", lambda argv, **k: calls.append(argv))
    assert oh.launch_tool(["taskmgr.exe"]) is None and calls == [["taskmgr.exe"]]


def test_handle_leak_finding_names_the_process_and_ignores_system():
    rows = [("chrome.exe", 10, 900), ("leaky.exe", 11, 45_000), ("System", 4, 90_000)]
    found = oh.judge_handles(rows)
    assert len(found) == 1 and "leaky.exe" in found[0].title and "45,000" in found[0].title
    assert oh.judge_handles([("a.exe", 9, 100)]) == []


def test_no_pagefile_is_reported_and_a_pagefile_is_not():
    assert oh.judge_pagefile(0) is not None
    assert oh.judge_pagefile(4 * 1024 ** 3) is None


def test_network_summary_and_identity_read_this_machine():
    rows = oh.network_summary()
    assert rows is None or all(len(r) == 3 for r in rows)
    lines = oh.identity_lines()
    assert lines[0].startswith("User:") and lines[1].startswith("Elevated:")


def test_recent_chip_exists_and_fresh_processes_pass_it():
    from modules.dashboard import process_view as pv
    assert "recent" in [k for k, _, _ in pv.FILTERS]
    from core.procengine.snapshot import SnapshotSource
    import os
    src = SnapshotSource(); src.read()
    me = src.read().by_pid[os.getpid()]
    assert isinstance(pv.passes("recent", me), bool)


def test_overview_cpu_tile_shows_package_power_when_the_hardware_has_it(qapp):
    from modules.dashboard.dashboard_module import _DashboardWidget
    w = _DashboardWidget()
    first = w._power_text()                     # primes the meter
    import time; time.sleep(1.1)
    text = w._power_text()
    assert text == "" or text.strip().endswith(" W")
    w.stop_timer()


def test_self_usage_reports_this_process_and_cpu_is_a_delta_not_always_zero():
    import time
    first = oh.self_usage()
    assert "MB" in first and "threads" in first and "handles" in first
    end = time.time() + 0.4
    while time.time() < end:                    # burn a little CPU so the delta is non-zero
        sum(range(20000))
    second = oh.self_usage()
    cpu = float(second.split("% CPU")[0].split(",")[-1])
    assert cpu > 0.0, second


def test_self_usage_of_a_vanished_process_says_so_instead_of_crashing():
    import psutil

    class Gone:
        def oneshot(self):
            raise psutil.NoSuchProcess(1)
    assert "could not be read" in oh.self_usage(Gone())


def test_the_energy_meter_is_found_off_the_ui_thread(qapp, monkeypatch):
    """Finding the meter cost ~0.44 s inside the first paint; it now runs on
    a thread, and the tile shows no watts until it has answered."""
    import threading
    from modules.dashboard import dashboard_module as dm

    started = []

    class _NoRun:
        def __init__(self, target, args, **kw):
            started.append((target, args))

        def start(self):
            assert threading.current_thread() is threading.main_thread()

    monkeypatch.setattr(dm.threading, "Thread", _NoRun)
    w = dm._DashboardWidget()
    assert w._power_text() == ""               # thread asked, nothing yet
    assert w._power_text() == ""               # still pending: no second thread
    assert len(started) == 1

    class _Meter:
        closed = False

        def read(self):
            return type("R", (), {"package_w": 76.4, "cores_total_w": 0.0})()

        def close(self):
            _Meter.closed = True

    started[0][1][0]["meter"] = _Meter()       # the thread answers
    assert w._power_text() == "  •  76 W"
    w.stop_timer()
    assert _Meter.closed


def test_no_energy_meter_means_no_watts(qapp, monkeypatch):
    from modules.dashboard import dashboard_module as dm

    def boom():
        raise OSError("no meter")
    monkeypatch.setattr("modules.dashboard.energy.EnergyMeter", boom)
    box = {}
    dm._find_energy_meter(box)
    assert box == {"meter": False}


def test_read_handle_counts_uses_ntquery_and_skips_zero_handles(monkeypatch):
    from types import SimpleNamespace
    from modules.dashboard import overview_health as oh

    fake_procs = [
        SimpleNamespace(name="System", pid=4, handles=3200),
        SimpleNamespace(name="Idle", pid=0, handles=0),
        SimpleNamespace(name="", pid=1234, handles=45),
    ]
    monkeypatch.setattr("core.procengine.ntquery.system_processes", lambda: fake_procs)
    rows = oh.read_handle_counts()
    assert rows == [("System", 4, 3200), ("?", 1234, 45)]


def test_read_handle_counts_falls_back_to_psutil_when_ntquery_fails(monkeypatch):
    from types import SimpleNamespace
    from modules.dashboard import overview_health as oh

    def boom():
        raise OSError("ntdll unavailable")

    monkeypatch.setattr("core.procengine.ntquery.system_processes", boom)
    monkeypatch.setattr(
        "psutil.process_iter",
        lambda _attrs: [SimpleNamespace(info={"name": "app.exe", "pid": 42, "num_handles": 99})],
    )
    assert oh.read_handle_counts() == [("app.exe", 42, 99)]


def test_swap_memory_is_read_off_the_ui_thread(qapp, monkeypatch):
    from types import SimpleNamespace
    from modules.dashboard import dashboard_module as dm

    started = []

    class _NoRun:
        def __init__(self, target, args, **kw):
            started.append((target, args))

        def start(self):
            pass

    monkeypatch.setattr(dm.threading, "Thread", _NoRun)
    monkeypatch.setattr(
        dm.psutil, "virtual_memory",
        lambda: SimpleNamespace(percent=40.0, used=8 * 1024**3, total=20 * 1024**3, available=12 * 1024**3),
    )
    w = dm._DashboardWidget()
    w._refresh_memory()
    assert len(started) == 1
    w._refresh_memory()                        # still busy: no second thread
    assert len(started) == 1
    started[0][1][0]["pct"] = 12.0
    started[0][1][0]["busy"] = False
    w._refresh_memory()
    w.stop_timer()
