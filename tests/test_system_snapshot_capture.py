"""Capture and report paths of core.system_snapshot (Qt-free).

The rule under test: a section that could not be read is NAMED as unread and
left out of the comparison -- never captured as an empty list, which made the
next comparison report every driver (unelevated pnputil) as removed.
"""
from __future__ import annotations

import subprocess
import sys
import types

import pytest

from core import system_snapshot as ss


def _proc(stdout: str = "", rc: int = 0, stderr: str = ""):
    return subprocess.CompletedProcess(args=[], returncode=rc, stdout=stdout, stderr=stderr)


@pytest.fixture
def run(monkeypatch):
    """Route subprocess.run by executable name to canned results."""
    answers = {}

    def fake_run(args, **_kw):
        exe = args[0]
        a = answers[exe]
        if isinstance(a, BaseException):
            raise a
        return a

    monkeypatch.setattr(ss.subprocess, "run", fake_run)
    return answers


SC_OUT = """
SERVICE_NAME: wuauserv
DISPLAY_NAME: Windows Update
        TYPE               : 20  WIN32_SHARE_PROCESS
        STATE              : 4  RUNNING
SERVICE_NAME: BITS
DISPLAY_NAME: Background Intelligent Transfer Service
        STATE              : 1  STOPPED
"""


def test_services_parse_every_record_including_the_last(run):
    run["sc.exe"] = _proc(SC_OUT)
    out = ss.capture_services()
    assert out["wuauserv"] == {"name": "wuauserv", "display": "Windows Update", "state": "RUNNING"}
    assert out["bits"]["name"] == "BITS"
    assert out["bits"]["state"] == "STOPPED"


@pytest.mark.parametrize("proc", [_proc("", rc=5, stderr="Access is denied."), _proc("")])
def test_services_refused_or_empty_raise(run, proc):
    run["sc.exe"] = proc
    with pytest.raises(ss.SnapshotReadError):
        ss.capture_services()


def test_services_that_cannot_start_raise(run):
    run["sc.exe"] = FileNotFoundError("sc.exe")
    with pytest.raises(ss.SnapshotReadError, match="could not run"):
        ss.capture_services()


def test_tasks_parse_csv_and_lowercase_names(run):
    run["schtasks.exe"] = _proc(
        '"\\Microsoft\\Windows\\Defrag\\ScheduledDefrag","N/A","Ready"\n'
        '"\\GoogleUpdate","12/7/2026 1:00:00 AM","Disabled"\n'
        "short,row\n"
    )
    out = ss.capture_scheduled_tasks()
    assert out == {
        "\\microsoft\\windows\\defrag\\scheduleddefrag": "Ready",
        "\\googleupdate": "Disabled",
    }


@pytest.mark.parametrize("proc", [_proc("", rc=1, stderr="ERROR: Access is denied."), _proc("")])
def test_tasks_refused_or_empty_raise(run, proc):
    run["schtasks.exe"] = proc
    with pytest.raises(ss.SnapshotReadError):
        ss.capture_scheduled_tasks()


def test_drivers_read_english_and_romanian_records(run):
    run["pnputil.exe"] = _proc(
        "Microsoft PnP Utility\n\n"
        "Published Name:     oem12.inf\nOriginal Name: amdgpio2.inf\n\n"
        "Nume publicat:      OEM3.inf\n"
        "Published Name:     oem12.inf\n"
    )
    assert ss.capture_drivers() == ["oem12.inf", "oem3.inf"]


def test_unelevated_pnputil_help_text_is_a_refusal_not_no_drivers(run):
    # Measured: unelevated pnputil /enum-drivers prints its usage and exits 0.
    run["pnputil.exe"] = _proc("Microsoft PnP Utility\n\nUsage:\n  pnputil [/add-driver ...]\n")
    with pytest.raises(ss.SnapshotReadError, match="administrator"):
        ss.capture_drivers()


def test_pnputil_failure_raises(run):
    run["pnputil.exe"] = _proc("", rc=2, stderr="boom")
    with pytest.raises(ss.SnapshotReadError, match="exited 2"):
        ss.capture_drivers()


# --- autostarts: a fake winreg --------------------------------------------

def _fake_winreg(keys):
    """keys: subkey path (hive-prefixed) -> list of (name, value) or an exception."""
    w = types.ModuleType("winreg")
    w.HKEY_LOCAL_MACHINE, w.HKEY_CURRENT_USER, w.KEY_READ = "HKLM", "HKCU", 1

    class _Key:
        def __init__(self, values):
            self.values = values

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    def OpenKey(hkey, subkey, _res, _access):
        v = keys.get(f"{hkey}\\{subkey}", FileNotFoundError(2, "absent"))
        if isinstance(v, BaseException):
            raise v
        return _Key(v)

    def EnumValue(k, i):
        if i >= len(k.values):
            raise OSError(259, "No more data")
        name, val = k.values[i]
        return name, val, 1

    w.OpenKey, w.EnumValue = OpenKey, EnumValue
    return w


RUN = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run"


def test_autostarts_read_present_keys_and_skip_absent_ones(monkeypatch):
    monkeypatch.setitem(sys.modules, "winreg", _fake_winreg({
        f"HKLM\\{RUN}": [("SecurityHealth", r"%windir%\system32\SecurityHealthSystray.exe")],
        f"HKCU\\{RUN}": [("Discord", "Update.exe --processStart Discord.exe")],
    }))
    out = ss.capture_autostarts()
    assert len(out) == 2
    entry = out[f"hkcu\\{RUN}\\discord".lower()]
    assert entry["hive"] == "HKCU" and entry["name"] == "Discord"
    assert entry["command"].startswith("Update.exe")


def test_a_refused_autostart_key_raises(monkeypatch):
    monkeypatch.setitem(sys.modules, "winreg", _fake_winreg({
        f"HKLM\\{RUN}": PermissionError(5, "Access is denied"),
    }))
    with pytest.raises(ss.SnapshotReadError, match="could not be read"):
        ss.capture_autostarts()


# --- take_snapshot / compare / report --------------------------------------

def test_take_snapshot_names_unread_sections_and_keeps_the_rest(monkeypatch):
    monkeypatch.setattr(ss, "_CAPTURES", {
        "services": lambda: {"a": {"name": "a", "display": "A", "state": "RUNNING"}},
        "autostarts": lambda: {},
        "tasks": lambda: (_ for _ in ()).throw(RuntimeError("weird")),
        "drivers": lambda: (_ for _ in ()).throw(ss.SnapshotReadError("needs admin")),
    })
    snap = ss.take_snapshot("")
    assert snap.label.startswith("Snapshot_")
    assert snap.services and snap.autostarts == {}
    assert snap.unread == {"tasks": "RuntimeError: weird", "drivers": "needs admin"}


def _snap(label, **kw):
    return ss.SystemSnapshot(label=label, timestamp="t", os_build="b", computer_name="pc", **kw)


def test_an_unread_section_is_not_compared_and_the_report_says_so():
    a = _snap("A", drivers=["oem1.inf", "oem2.inf"], tasks={"\\t": "Ready"})
    b = _snap("B", tasks={"\\t": "Ready"}, unread={"drivers": "needs admin"})
    diff = ss.compare_snapshots(a, b)
    assert diff.drivers_removed == []          # NOT "both drivers removed"
    assert diff.has_changes is False
    assert diff.not_compared == {"drivers": "not read in B (needs admin)"}
    md = ss.format_diff_markdown(diff)
    assert "NOT compared" in md and "needs admin" in md
    assert "No changes in the sections that were compared." in md
    assert "Zero changes" not in md


def test_unread_in_both_names_both_sides():
    a = _snap("A", unread={"tasks": "x"})
    b = _snap("B", unread={"tasks": "y"})
    assert ss.compare_snapshots(a, b).not_compared["tasks"] == "not read in A (x); not read in B (y)"


def test_no_changes_at_all_says_zero():
    md = ss.format_diff_markdown(ss.compare_snapshots(_snap("A"), _snap("B")))
    assert "Zero changes" in md


def test_a_changed_autostart_command_is_reported():
    key = "hkcu\\run\\updater"
    a = _snap("A", autostarts={key: {"hive": "HKCU", "path": "run", "name": "updater", "command": "old.exe"}})
    b = _snap("B", autostarts={key: {"hive": "HKCU", "path": "run", "name": "updater", "command": "evil.exe"}})
    diff = ss.compare_snapshots(a, b)
    assert diff.autostarts_modified[0]["new_cmd"] == "evil.exe"
    md = ss.format_diff_markdown(diff)
    assert "Changed Commands (1)" in md
    assert "`old.exe` ➔ `evil.exe`" in md
    assert "No autostart changes." not in md


def test_report_lists_every_kind_of_change():
    a = _snap("A", services={"s": {"name": "s", "display": "S", "state": "RUNNING"}},
              autostarts={"k": {"hive": "HKLM", "path": "run", "name": "gone", "command": "g"}},
              tasks={"\\old": "Ready"}, drivers=["oem1.inf"])
    b = _snap("B", tasks={"\\new": "Ready"}, drivers=["oem2.inf"])
    md = ss.format_diff_markdown(ss.compare_snapshots(a, b))
    for text in ("Removed Services (1)", "Removed Autostart Entries (1)",
                 "Added Tasks (1)", "Removed Tasks (1)",
                 "Added Driver Packages (1)", "Removed Driver Packages (1)"):
        assert text in md


def test_tasks_and_services_are_not_compared_across_elevation():
    # Measured: 281 tasks elevated, 204 unelevated; restricted services such as
    # ZTHELPER appear only elevated -- neither should report false removals.
    a = _snap(
        "A",
        services={
            "wuauserv": {"name": "wuauserv", "display": "Windows Update", "state": "RUNNING"},
            "zthelper": {"name": "ZTHELPER", "display": "ZTHELPER", "state": "RUNNING"},
        },
        tasks={"\\t1": "Ready", "\\t2": "Ready"},
        elevated=True,
        drivers=["oem1.inf"],
    )
    b = _snap(
        "B",
        services={
            "wuauserv": {"name": "wuauserv", "display": "Windows Update", "state": "RUNNING"},
        },
        tasks={"\\t1": "Ready"},
        elevated=False,
        drivers=["oem1.inf", "oem2.inf"],
    )
    diff = ss.compare_snapshots(a, b)
    assert diff.tasks_removed == []
    assert diff.services_removed == []
    assert "snapshot B was taken without administrator rights" in diff.not_compared["tasks"]
    assert "snapshot B was taken without administrator rights" in diff.not_compared["services"]
    assert diff.drivers_added == ["oem2.inf"]       # other sections still compared


def test_same_or_unknown_elevation_compares_tasks_and_services():
    for ea, eb in ((True, True), (False, False), (None, True)):
        a = _snap(
            "A",
            services={
                "s1": {"name": "s1", "display": "S1", "state": "RUNNING"},
                "s2": {"name": "s2", "display": "S2", "state": "RUNNING"},
            },
            tasks={"\\t1": "Ready", "\\t2": "Ready"},
            elevated=ea,
        )
        b = _snap(
            "B",
            services={"s1": {"name": "s1", "display": "S1", "state": "RUNNING"}},
            tasks={"\\t1": "Ready"},
            elevated=eb,
        )
        diff = ss.compare_snapshots(a, b)
        assert diff.tasks_removed == ["\\t2"]
        assert [s["name"] for s in diff.services_removed] == ["s2"]


def test_take_snapshot_records_elevation(monkeypatch):
    monkeypatch.setattr(ss, "_CAPTURES", {})
    monkeypatch.setattr(ss, "_is_elevated", lambda: True)
    assert ss.take_snapshot("x").elevated is True
