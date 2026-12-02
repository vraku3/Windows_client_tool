"""Tests for senior-sysadmin upgrades to Game Mode."""
from __future__ import annotations

from types import SimpleNamespace

from modules.game_mode.engine import advice, health_audit, session


def test_parse_dx_global_settings_and_graphics_findings():
    parsed = advice.parse_dx_global_settings("AutoHDREnable=0;SwapEffectUpgradeEnable=1;VRROptimizeEnable=1;")
    assert parsed == {
        "AutoHDREnable": "0",
        "SwapEffectUpgradeEnable": "1",
        "VRROptimizeEnable": "1",
    }

    f = advice.Facts(dx_global=parsed, mpo_overlay_test_mode=5, hags=-1)
    found = advice.findings(f)
    titles = [x.title for x in found]
    assert any("Optimizations for windowed games" in t for t in titles)
    assert any("Variable refresh rate" in t for t in titles)
    assert any("Multi-Plane Overlay (MPO) is disabled" in t for t in titles)
    assert any("Windows default (HwSchMode not set)" in t for t in titles)


def test_overlay_conflict_and_timer_resolution_findings():
    f = advice.Facts(
        active_overlays=["Steam Overlay", "Discord Overlay", "AMD Adrenalin"],
        timer_cur_ms=1.0, timer_max_ms=0.5, timer_min_ms=15.625,
    )
    found = advice.findings(f)
    overlay = next(x for x in found if "concurrent game overlays" in x.title)
    assert overlay.level == advice.WARN
    assert "Steam Overlay" in overlay.title and "AMD Adrenalin" in overlay.title
    timer = next(x for x in found if "kernel timer resolution" in x.title)
    assert "1.00 ms" in timer.title and "0.50 ms" in timer.detail


def test_real_native_timer_resolution_query():
    cur, finest, coarsest = advice._query_timer_resolution()
    assert cur is not None and finest is not None and coarsest is not None
    assert 0.1 <= finest <= cur <= coarsest <= 20.0


def test_health_audit_reports_unreadable_process_state_instead_of_ignoring():
    fake_sys = SimpleNamespace(
        alive=lambda pid, ct: True,
        get_affinity=lambda pid: None,
    )
    entry = {"kind": "affinity", "label": "Wow.exe", "pid": 1234, "create_time": 1.0, "before": 0xFF, "done": True}
    issues = health_audit.verify_restored(fake_sys, [entry])
    assert any("unreadable after restore" in i for i in issues)


def test_pause_enforcement_zero_actually_resumes(qapp):
    from modules.game_mode.game_mode_module import GameModeModule

    mod = GameModeModule()
    mod._pause_enforcement(30)
    assert mod._pause.paused() is True
    mod._pause_enforcement(0)
    assert mod._pause.paused() is False


def test_session_tab_resume_enforcement_button_not_overwritten(qapp):
    from modules.game_mode.game_mode_module import GameModeModule
    from modules.game_mode.session_tab import SessionTab

    mod = GameModeModule()
    tab = SessionTab(mod)
    assert tab._resume_enforce_btn is not tab._resume_btn
    assert "enforcement" in tab._resume_enforce_btn.text().lower()
    assert "resume last" in tab._resume_btn.text().lower()
    tab.deleteLater()


def test_discrete_gpu_skips_bare_filename_without_full_path():
    logged = []

    class FakeSys:
        def processes(self):
            return []

        def reg_set(self, *a, **k):
            raise AssertionError("Should not write bare exe name to UserGpuPreferences")

    journal = SimpleNamespace(add=lambda e: None)
    applier = session._On(FakeSys(), journal, lambda lvl, msg: logged.append((lvl, msg)))
    applier.discrete_gpu("Wow.exe", True)
    assert any("skipped until full executable path" in m for _l, m in logged)


def test_cpu_topology_real_machine_and_synthetic_affinity_masks():
    from modules.game_mode.engine import cpu_topology, session_control

    topo = cpu_topology.query_topology()
    assert topo.l3_domains, "Expected at least one L3 domain from GetLogicalProcessorInformationEx"
    assert all(d.mask > 0 and d.threads > 0 for d in topo.l3_domains)

    # Synthetic asymmetric dual-CCD X3D (e.g. 96 MiB on high mask, 32 MiB on low mask)
    asym = cpu_topology.CpuTopology(
        l3_domains=[
            cpu_topology.L3Domain(32 * 1024 * 1024, 0, 0x00FF, 8),
            cpu_topology.L3Domain(96 * 1024 * 1024, 0, 0xFF00, 8),
        ]
    )
    assert asym.has_asymmetric_l3 is True
    assert session_control.affinity_mask("ccd0", 16, topology=asym) == 0xFF00
    assert session_control.affinity_mask("ccd1", 16, topology=asym) == 0x00FF

    # Synthetic Intel hybrid CPU (P-cores + E-cores)
    hybrid = cpu_topology.CpuTopology(pcore_mask=0x00FF, ecore_mask=0xFF00)
    assert hybrid.is_hybrid is True
    assert session_control.affinity_mask("pcores", 16, topology=hybrid) == 0x00FF
    assert session_control.affinity_mask("ecores", 16, topology=hybrid) == 0xFF00


def test_advice_surfaces_topology_and_shader_caches():
    f = advice.Facts(
        l3_summary="Asymmetric L3 CCDs: 96 MiB (16t, 0xFFFF) + 32 MiB (16t, 0xFFFF0000)",
        shader_caches=[("DirectX D3DSCache", 5 * 1024 * 1024), ("AMD DxCache", 8 * 1024 * 1024)],
    )
    found = advice.findings(f)
    titles = [x.title for x in found]
    assert any("Hardware CPU topology" in t and "96 MiB" in t for t in titles)
    assert any("GPU shader caches: 13.0 MB" in t for t in titles)


def test_preflight_previews_timer_network_mmcss_and_dvr():
    from modules.game_mode.engine import preflight as pf

    fake_sys = SimpleNamespace(
        is_admin=lambda: True,
        service=lambda _n: None,
        plans=lambda: {},
        active_plan=lambda: None,
        reg_get=lambda *a, **k: (False, None, None),
        animations=lambda: False,
        tasks=lambda: [],
        processes=lambda: [],
        details=lambda _pid: (None, None, None),
        fullscreen_pids=lambda: set(),
    )
    choices = session.Choices(
        plan=False, gamebar=False, vcache=False, maintenance=False, visuals=False,
        tasks=False, lower=False, explorer=False,
        high_resolution_timer=True, low_latency_network=True, max_mmcss=True,
        suppress_game_dvr=True, trim_background_memory=True,
    )
    items = pf.preflight(fake_sys, choices, own_pid=1, session_id=1)
    names = {i.name for i in items}
    assert "High-resolution timer" in names
    assert "Low-latency network" in names
    assert "MMCSS & GPU scheduling" in names
    assert "Game DVR suppression" in names
    assert "Background RAM trim" in names


def test_ccd1_isolation_pins_battle_net_adrenalin_and_webview2():
    from modules.game_mode.engine.system import Proc

    pinned = {}
    recorded = []

    class FakeSys:
        def processes(self):
            return [
                Proc(10, 0, "Wow.exe", 1, 100, 1.0),
                Proc(20, 0, "Battle.net.exe", 1, 100, 1.0),
                Proc(30, 0, "AMDRSServ.exe", 1, 100, 1.0),
                Proc(40, 0, "msedgewebview2.exe", 1, 100, 1.0),
            ]

        def get_affinity(self, pid):
            return 0xFFFFFFFF

        def set_affinity(self, pid, mask):
            pinned[pid] = mask
            return None

    class FakeJournal:
        def record(self, entry):
            recorded.append(entry)
            return entry

        def mark_done(self, entry):
            entry["done"] = True

    applier = session._On(FakeSys(), FakeJournal(), lambda _l, _m: None)
    applier.isolate_background_affinity([], set(), "ccd0", 32, bound_game="Wow.exe")
    assert 10 not in pinned, "Wow.exe must never be pinned to CCD1"
    assert pinned[20] == 0xFFFF0000
    assert pinned[30] == 0xFFFF0000
    assert pinned[40] == 0xFFFF0000


def test_lower_io_priority_demotes_battle_net_and_webview2_but_not_adrenalin():
    from modules.game_mode.engine.system import Proc

    demoted = {}

    class FakeSys:
        def processes(self):
            return [
                Proc(20, 0, "Battle.net.exe", 1, 100, 1.0),
                Proc(30, 0, "AMDRSServ.exe", 1, 100, 1.0),
                Proc(40, 0, "msedgewebview2.exe", 1, 100, 1.0),
            ]

        def alive(self, pid, ct):
            return True

        def io_priority(self, pid):
            return 2

        def set_io_priority(self, pid, val):
            demoted[pid] = val
            return None

    class FakeJournal:
        def record(self, entry):
            return entry

        def mark_done(self, entry):
            entry["done"] = True

    applier = session._On(FakeSys(), FakeJournal(), lambda _l, _m: None)
    applier.lower_io_priority([], set())
    assert demoted[20] == 0
    assert demoted[40] == 0
    assert 30 not in demoted, "AMDRSServ.exe disk I/O should stay normal for Instant Replay"


def test_power_latency_guard_and_restore_roundtrip():
    values = {
        ("SCHEME", "SUB_PCIEXPRESS", "ASPM"): 1,
        ("SCHEME", "2a737441-1930-4402-8d77-b2bebba308a3", "48e6b7a6-50f5-4782-a5d4-53bb8f07e226"): 1,
        ("SCHEME", "SUB_DISK", "DISKIDLE"): 1200,
    }
    recorded = []

    class FakeSys:
        def active_plan(self):
            return "SCHEME"

        def get_power_ac(self, scheme, sub, setting):
            return values.get((scheme, sub, setting))

        def set_power_ac(self, scheme, sub, setting, val):
            values[(scheme, sub, setting)] = val
            return None

    class FakeJournal:
        def record(self, entry):
            recorded.append(entry)
            return entry

        def mark_done(self, entry):
            entry["done"] = True

    sys_ = FakeSys()
    applier = session._On(sys_, FakeJournal(), lambda _l, _m: None)
    applier.power_latency_guard(elevated=True)
    assert len(recorded) == 3
    assert all(v == 0 for v in values.values())

    for e in recorded:
        assert session._valid_entry(sys_, e)
        assert session._restore_power_setting(sys_, e, lambda _l, _m: None, {}) is True
    assert values[("SCHEME", "SUB_PCIEXPRESS", "ASPM")] == 1
    assert values[("SCHEME", "SUB_DISK", "DISKIDLE")] == 1200


def test_lower_memory_priority_demotes_helpers_and_restores():
    from modules.game_mode.engine.system import Proc

    mem_prios = {10: 5, 20: 5, 40: 5}
    recorded = []

    class FakeSys:
        def processes(self):
            return [
                Proc(10, 0, "Wow.exe", 1, 100, 1.0),
                Proc(20, 0, "Battle.net.exe", 1, 100, 1.0),
                Proc(40, 0, "msedgewebview2.exe", 1, 100, 1.0),
            ]

        def alive(self, pid, ct):
            return True

        def memory_priority(self, pid):
            return mem_prios.get(pid)

        def set_memory_priority(self, pid, val):
            mem_prios[pid] = val
            return None

    class FakeJournal:
        def record(self, entry):
            recorded.append(entry)
            return entry

        def mark_done(self, entry):
            entry["done"] = True

    sys_ = FakeSys()
    applier = session._On(sys_, FakeJournal(), lambda _l, _m: None)
    applier.lower_memory_priority([], set(), bound_game="Wow.exe")
    assert mem_prios[10] == 5, "Wow.exe memory priority must stay Normal"
    assert mem_prios[20] == 1 and mem_prios[40] == 1

    for e in recorded:
        assert session._valid_entry(sys_, e)
        assert session._restore_memory_priority(sys_, e, lambda _l, _m: None, {}) is True
    assert mem_prios[20] == 5 and mem_prios[40] == 5


def test_nic_power_saving_finding_and_real_reader():
    # Real machine reader must not raise and returns list of strings
    real = advice._read_nic_power_saving()
    assert isinstance(real, list)

    f = advice.Facts(nic_power_saving=["Realtek PCIe 5GbE: Green Ethernet, Power Saving Mode"])
    found = advice.findings(f)
    nic = next(x for x in found if "NIC power-saving enabled" in x.title)
    assert nic.level == advice.WARN
    assert "Green Ethernet" in nic.title


def test_enforce_tunes_late_launched_wow():
    from modules.game_mode.engine.system import Proc

    boosted = {}
    pinned = {}

    class FakeSys:
        def cpu_name(self):
            return "AMD Ryzen 9 9950X3D 16-Core Processor"

        def processes(self):
            return [Proc(777, 0, "Wow.exe", 1, 100, 1.0)]

        def details(self, pid):
            return (r"C:\Games\Wow.exe", "", False)

        def alive(self, pid, ct):
            return True

        def priority(self, pid):
            return 32

        def set_priority(self, pid, val):
            boosted[pid] = val
            return None

        def io_priority(self, pid):
            return 2

        def set_io_priority(self, pid, val):
            return None

        def get_affinity(self, pid):
            return 0xFFFFFFFF

        def set_affinity(self, pid, mask):
            pinned[pid] = mask
            return None

        def power_throttling(self, pid):
            return True

        def set_power_throttling(self, pid, enabled):
            return None

    class FakeJournal:
        def __init__(self):
            self.data = {
                "game_tuning": {
                    "bound_game": "Wow.exe",
                    "affinity_mode": "ccd0",
                    "priority_boost": "high",
                    "game_io_priority": "high",
                    "disable_power_throttling": True,
                }
            }
            self.actions = []

        def record(self, entry):
            self.actions.append(entry)
            return entry

        def mark_done(self, entry):
            entry["done"] = True

        def save(self):
            pass

    j = FakeJournal()
    count = session._enforce_late_game_tuning(FakeSys(), j, lambda _l, _m: None)
    assert count == 1
    assert 777 in boosted
    assert 777 in pinned





