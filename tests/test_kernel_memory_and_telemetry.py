"""Tests for single-syscall ntquery handle enumeration (with psutil fallback)
in system_health.kernel_memory and game_mode.telemetry.
"""
from __future__ import annotations

from types import SimpleNamespace

from modules.game_mode import telemetry
from modules.system_health import kernel_memory as km


def test_top_handle_consumers_uses_ntquery(monkeypatch):
    fake_procs = [
        SimpleNamespace(pid=10, name="small.exe", handles=50, working_set=10 * 1024 * 1024),
        SimpleNamespace(pid=20, name="big.exe", handles=5000, working_set=256 * 1024 * 1024),
        SimpleNamespace(pid=30, name="", handles=300, working_set=0),
    ]
    monkeypatch.setattr("core.procengine.ntquery.system_processes", lambda: fake_procs)

    top = km.top_handle_consumers(limit=2)
    assert len(top) == 2
    assert top[0] == km.HandleConsumer(pid=20, name="big.exe", handles=5000, working_set_mb=256.0)
    assert top[1] == km.HandleConsumer(pid=30, name="Unknown", handles=300, working_set_mb=0.0)
    assert km.top_handle_consumers(limit=0) == []


def test_top_handle_consumers_falls_back_to_psutil(monkeypatch):
    def boom():
        raise OSError("ntdll unavailable")

    monkeypatch.setattr("core.procengine.ntquery.system_processes", boom)
    fake_proc = SimpleNamespace(
        info={
            "pid": 77,
            "name": "fallback.exe",
            "num_handles": 420,
            "memory_info": SimpleNamespace(rss=64 * 1024 * 1024),
        }
    )
    monkeypatch.setattr("psutil.process_iter", lambda _attrs: [fake_proc])

    top = km.top_handle_consumers(limit=5)
    assert top == [km.HandleConsumer(pid=77, name="fallback.exe", handles=420, working_set_mb=64.0)]


def test_telemetry_snapshot_uses_ntquery_when_system_is_none(monkeypatch):
    fake_procs = [
        SimpleNamespace(pid=4, name="System", handles=1200),
        SimpleNamespace(pid=100, name="app.exe", handles=300),
    ]
    monkeypatch.setattr("core.procengine.ntquery.system_processes", lambda: fake_procs)
    monkeypatch.setattr(telemetry, "get_gpu_percent", lambda: 0.0)
    monkeypatch.setattr(telemetry, "get_disk_latency_ms", lambda: 0.0)
    monkeypatch.setattr(telemetry, "get_network_latency_ms", lambda: 0.0)

    snap = telemetry.collect_system_telemetry(system=None)
    assert snap["handles"] == 1500
    assert snap["processes"] == 2


def test_telemetry_snapshot_falls_back_to_psutil(monkeypatch):
    def boom():
        raise OSError("ntdll unavailable")

    monkeypatch.setattr("core.procengine.ntquery.system_processes", boom)
    monkeypatch.setattr(
        "psutil.process_iter",
        lambda _attrs: [
            SimpleNamespace(info={"num_handles": 100}),
            SimpleNamespace(info={"num_handles": 250}),
        ],
    )
    monkeypatch.setattr(telemetry, "get_gpu_percent", lambda: 0.0)
    monkeypatch.setattr(telemetry, "get_disk_latency_ms", lambda: 0.0)
    monkeypatch.setattr(telemetry, "get_network_latency_ms", lambda: 0.0)

    snap = telemetry.collect_system_telemetry(system=None)
    assert snap["handles"] == 350
    assert snap["processes"] == 2
