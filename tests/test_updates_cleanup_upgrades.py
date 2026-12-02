"""Tests for senior-sysadmin upgrades to Updates and Cleanup panes."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path

from modules.updates import (
    patch_status,
    update_ownership,
    update_pause,
    update_policy,
    wu_details_dialog,
)
from modules.updates.overview import UpdatesOverview
from modules.updates.windows_updater import WindowsUpdate
from modules.cleanup.cleanup_scanner import scan_cache, storage_footprint
from modules.cleanup.cleanup_scanner._common import ScanItem, ScanResult


def test_update_pause_uses_real_windows_ux_settings_key():
    assert update_pause.UX_KEY == r"SOFTWARE\Microsoft\WindowsUpdate\UX\Settings"
    assert update_pause.UX_KEY == update_policy.SCOPES["ux_settings"]


def test_update_policy_reads_ux_active_hours_and_feature_pause_provenance():
    policy = update_policy.read_policy(
        reader=lambda: (
            {
                "wu_policy": {"PauseFeatureUpdatesEndTime": "2026-12-20T00:00:00Z"},
                "ux_settings": {"ActiveHoursStart": 8, "ActiveHoursEnd": 2},
            },
            [],
        )
    )
    assert policy.active_hours == "08:00 – 02:00"
    pause_row = next(r for r in policy.rows if r.label == "Updates paused until")
    assert pause_row.source == "Local policy (GPO)"


def test_update_ownership_ignores_wsus_when_usewuserver_is_zero():
    owner = update_ownership.read_ownership(
        reader=lambda: {
            "scopes": {
                "wu_policy": {"WUServer": "http://stale-wsus:8530"},
                "wu_au": {"UseWUServer": 0},
            },
            "enrollments": [],
            "unreadable": [],
        }
    )
    assert owner.managed_by == "No local WSUS/MDM policy found"
    assert owner.wsus_url is None
    wsus_row = next(r for r in owner.rows if r.label == "WSUS server")
    assert "(disabled)" in wsus_row.value


def test_wu_details_dialog_renders_human_readable_reboot_behaviour():
    from modules.updates.windows_updater import reboot_text
    u = WindowsUpdate("KB5000001", "Security Update", "Security Updates", 10.0, "2026-11-12", reboot=1)
    html = wu_details_dialog.render(u)
    expected = reboot_text(u)
    assert f"<b>Restart behaviour:</b> {expected}" in html
    assert "<b>Restart behaviour:</b> 1<" not in html


def test_overview_patch_level_tile_and_real_os_build():
    from PyQt6.QtWidgets import QApplication
    QApplication.instance() or QApplication([])
    build = patch_status.read_os_build()
    assert build, "Expected real Windows build string from CurrentVersion"

    overview = UpdatesOverview()
    recent = patch_status.HistoryEntry(
        when=datetime.now(timezone.utc) - timedelta(days=5),
        title="2026-11 Security Update (KB5129999) (26300.10075)",
        result_code=2,
    )
    st = patch_status.analyse([recent])
    overview.set_patch_status(build, st)
    tile = overview.tiles_by_key["patch"]
    assert tile.value.text() == (build.split(" · ")[0] if " · " in build else build)
    assert tile.severity == "ok"

    stale = patch_status.HistoryEntry(
        when=datetime.now(timezone.utc) - timedelta(days=60),
        title="2026-09 Security Update (KB5120000) (26300.9000)",
        result_code=2,
    )
    overview.set_patch_status(build, patch_status.analyse([stale]))
    assert overview.tiles_by_key["patch"].severity == "warning"


def test_scan_cache_generation_prevents_stale_inflight_write():
    scan_cache.invalidate()
    calls = 0

    def slow_scanner(min_age_days=0):
        nonlocal calls
        calls += 1
        if calls == 1:
            # Simulate a delete invalidating the cache while this scan is running.
            scan_cache.invalidate()
        r = ScanResult()
        r.items = [ScanItem(path=f"C:\\fake\\item_{calls}", size=100, is_dir=False)]
        r.total_size = 100
        return r

    first = scan_cache.cached_scan(slow_scanner)
    assert first.items[0].path.endswith("item_1")
    # Because invalidate() happened mid-flight, the stale result must NOT be cached.
    second = scan_cache.cached_scan(slow_scanner)
    assert calls == 2
    assert second.items[0].path.endswith("item_2")


def test_storage_footprint_parser_and_real_machine_queries(tmp_path):
    off = storage_footprint.parse_compact_os_output(
        "The system is not in the Compact state because Windows has determined...", 102
    )
    assert off.compact is False
    on = storage_footprint.parse_compact_os_output(
        "The system is in the Compact state.", 0
    )
    assert on.compact is True
    err = storage_footprint.parse_compact_os_output("", 5)
    assert err.compact is None and err.reason

    # Synthetic missing hiberfil.sys
    missing = storage_footprint.query_hiberfil(str(tmp_path))
    assert missing.exists is False and missing.size_bytes == 0

    # Real machine queries must not raise and must return structured status
    real_hiber = storage_footprint.query_hiberfil()
    assert real_hiber.exists in (True, False, None)
    real_compact = storage_footprint.query_compact_os()
    assert real_compact.compact in (True, False, None)


def test_browser_scanner_dir_size_walks_nested_and_propagates_root_permission_error(tmp_path, monkeypatch):
    from modules.cleanup.browser_scanner import BrowserScanner2

    nested = tmp_path / "Code Cache" / "js" / "index-dir"
    nested.mkdir(parents=True)
    (nested / "payload.bin").write_bytes(b"a" * 4096)

    scanner = BrowserScanner2()
    size = scanner._dir_size(tmp_path / "Code Cache")
    assert size >= 4096

    def deny(_p):
        raise PermissionError("Access is denied")

    monkeypatch.setattr("os.scandir", deny)
    entry = scanner._scan_cache_path(tmp_path / "Code Cache", "Code Cache")
    assert entry.locked is True
    assert entry.size_bytes == 0


def test_wu_repair_renames_caches_and_restarts_only_previously_running_services(tmp_path):
    from modules.updates import wu_repair

    sd = tmp_path / "SoftwareDistribution"
    cat = tmp_path / "System32" / "catroot2"
    sd.mkdir(parents=True)
    cat.mkdir(parents=True)
    (sd / "dummy.dat").write_bytes(b"123")

    calls = []

    def fake_sc(args):
        calls.append(tuple(args))
        cmd, svc = args[0], args[1]
        if cmd == "stop":
            if svc == "wuauserv":
                return 0, "STOP_PENDING"
            return 1, "FAILED 1062: The service has not been started."
        if cmd == "query":
            return 0, "STATE : 1 STOPPED"
        if cmd == "start":
            return 0, "START_PENDING"
        return 0, ""

    res = wu_repair.reset_wu_cache(sysroot=str(tmp_path), sc_runner=fake_sc, wait_secs=2.0)
    assert res.ok is True
    assert len(res.renamed) == 2
    assert not sd.exists() and not cat.exists()
    assert all(Path(dst).exists() for _src, dst in res.renamed)
    assert ("start", "wuauserv") in calls
    assert ("start", "bits") not in calls


def test_update_policy_writers_set_and_clear_values():
    class FakeReg:
        HKEY_LOCAL_MACHINE = object()
        KEY_SET_VALUE = 2
        KEY_WOW64_64KEY = 0x100
        REG_DWORD = 4
        REG_SZ = 1

        def __init__(self):
            self.vals = {}

        def CreateKeyEx(self, root, path, reserved, access):
            return "k"

        def SetValueEx(self, key, name, reserved, kind, val):
            self.vals[name] = val

        def DeleteValue(self, key, name):
            if name not in self.vals:
                raise FileNotFoundError(name)
            del self.vals[name]

        def CloseKey(self, key):
            pass

    reg = FakeReg()
    ok, _ = update_policy.set_exclude_wu_drivers(True, reg=reg)
    assert ok and reg.vals["ExcludeWUDriversInQualityUpdate"] == 1
    ok, _ = update_policy.set_exclude_wu_drivers(False, reg=reg)
    assert ok and "ExcludeWUDriversInQualityUpdate" not in reg.vals

    bad_ok, bad_msg = update_policy.set_target_release("bad version!", reg=reg)
    assert not bad_ok and "Invalid" in bad_msg

    ok, _ = update_policy.set_target_release("26h2", reg=reg)
    assert ok and reg.vals["TargetReleaseVersion"] == 1
    assert reg.vals["TargetReleaseVersionInfo"] == "26H2"
    ok, _ = update_policy.set_target_release("", reg=reg)
    assert ok and "TargetReleaseVersionInfo" not in reg.vals


def test_vhdx_compact_discovery_script_and_mocked_compaction(tmp_path):
    from modules.cleanup.cleanup_scanner import vhdx_compact

    wsl_dir = tmp_path / "wsl" / "{guid-1}"
    wsl_dir.mkdir(parents=True)
    disk = wsl_dir / "ext4.vhdx"
    disk.write_bytes(b"\x00" * 8192)

    found = vhdx_compact.discover_vhdx_images(str(tmp_path))
    assert len(found) == 1 and found[0].kind == "WSL2" and found[0].size_bytes == 8192

    script = vhdx_compact.build_diskpart_script(str(disk))
    assert "attach vdisk readonly" in script and "compact vdisk" in script and "detach vdisk" in script

    ran = []

    def fake_run(cmd, timeout):
        ran.append(cmd)
        if cmd[0] == "diskpart.exe":
            # Simulate compaction reclaiming half the file
            disk.write_bytes(b"\x00" * 4096)
        return 0, "DiskPart successfully compacted the virtual disk file."

    res = vhdx_compact.compact_vhdx(str(disk), shutdown_wsl=True, runner=fake_run)
    assert res.ok is True and res.freed_bytes == 4096
    assert any(c[0] == "wsl.exe" for c in ran)
    assert any(c[0] == "diskpart.exe" for c in ran)


def test_driver_panel_selective_checkboxes(qapp):
    import datetime
    from PyQt6.QtCore import Qt
    from modules.cleanup.cleanup_scanner.driver_store import DriverPackage, SupersededReport
    from modules.cleanup.tabs._driver_panel import _DriverStorePanel

    p0 = DriverPackage("oem0.inf", "a.inf", "AMD", "{g}", (1, 0), datetime.date(2025, 1, 1), version_text="1.0")
    p1 = DriverPackage("oem1.inf", "b.inf", "Intel", "{g}", (2, 0), datetime.date(2025, 2, 1), version_text="2.0")
    rep = SupersededReport(available=True, packages=[p0, p1], total_bytes=3000,
                           sizes={"oem0.inf": 1000, "oem1.inf": 2000}, reason="2 superseded.")

    panel = _DriverStorePanel()
    panel._on_report(rep)
    assert panel._table.rowCount() == 2
    assert len(panel._selected_packages()) == 2

    panel._table.item(0, 0).setCheckState(Qt.CheckState.Unchecked)
    assert [p.published for p in panel._selected_packages()] == ["oem1.inf"]
    assert "1" in panel._remove_btn.text()

