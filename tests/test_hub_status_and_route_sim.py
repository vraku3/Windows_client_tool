"""Offscreen Qt & AST unit tests for HubStatusBar and RouteSimulatorDialog."""
from __future__ import annotations

import ast
import os
import sys
import time
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

import pytest

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from PyQt6.QtCore import QThreadPool
from PyQt6.QtWidgets import QApplication

from modules.network_diagnostics import hub_status_bar, route_pro, route_sim_dialog
from modules.network_diagnostics.hub_status_bar import HubStatusBar, format_summary_line
from modules.network_diagnostics.route_sim_dialog import RouteSimulatorDialog


@pytest.fixture(scope="module")
def qapp():
    app = QApplication.instance() or QApplication([])
    return app


def _wait_pool(app: QApplication, timeout_s: float = 3.0) -> None:
    """Wait for global QThreadPool jobs and drain queued Qt signals."""
    deadline = time.monotonic() + timeout_s
    pool = QThreadPool.globalInstance()
    while not pool.waitForDone(25) and time.monotonic() < deadline:
        app.processEvents()
    for _ in range(5):
        app.processEvents()


SAMPLE_ROUTE_PRINT = """\
===========================================================================
Interface List
 12...aa bb cc dd ee ff ......Intel(R) Ethernet Controller
===========================================================================

IPv4 Route Table
===========================================================================
Active Routes:
Network Destination        Netmask          Gateway       Interface  Metric
          0.0.0.0          0.0.0.0      192.168.1.1     192.168.1.42     25
        127.0.0.0        255.0.0.0         On-link         127.0.0.1    331
      192.168.1.0    255.255.255.0         On-link      192.168.1.42    281
     192.168.1.42  255.255.255.255         On-link      192.168.1.42    281
===========================================================================
Persistent Routes:
  Network Address          Netmask  Gateway Address  Metric
         10.8.0.0    255.255.255.0      192.168.1.1      10
===========================================================================
"""


# ---------------------------------------------------------------------------
# Codebase guardrails (AST checks)
# ---------------------------------------------------------------------------

@pytest.mark.parametrize(
    "filename",
    ["hub_status_bar.py", "route_sim_dialog.py"],
)
def test_zero_inline_set_style_sheet_and_no_top_level_pythoncom(filename: str):
    path = SRC / "modules" / "network_diagnostics" / filename
    source = path.read_text(encoding="utf-8")
    tree = ast.parse(source)

    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            assert node.func.attr != "setStyleSheet", (
                f"Inline setStyleSheet() is forbidden in {filename}"
            )
    assert "setStyleSheet(" not in source

    # No top-level pythoncom import
    for stmt in tree.body:
        if isinstance(stmt, ast.Import):
            for alias in stmt.names:
                assert alias.name != "pythoncom", f"Top-level pythoncom import in {filename}"
        elif isinstance(stmt, ast.ImportFrom):
            assert (stmt.module or "") != "pythoncom", f"Top-level pythoncom import in {filename}"


# ---------------------------------------------------------------------------
# HubStatusBar tests
# ---------------------------------------------------------------------------

def test_hub_status_bar_apply_summary_normal(qapp):
    bar = HubStatusBar()
    assert bar.objectName() == "secCategoryBar"

    bar.apply_summary({
        "adapter_name": "Ethernet",
        "link_speed_mbps": 1000.0,
        "lan_ipv4": "192.168.1.42",
        "default_gateway": "192.168.1.1",
        "dns_servers": ["1.1.1.1", "8.8.8.8", "9.9.9.9"],
        "proxy_enabled": False,
    })

    assert "Ethernet" in bar.adapter_label.text()
    assert "1 Gbps" in bar.adapter_label.text()
    assert bar.adapter_label.objectName() == "statusSuccess"

    assert "192.168.1.42" in bar.ip_gw_label.text()
    assert "192.168.1.1" in bar.ip_gw_label.text()

    # Only first 2 DNS servers displayed
    assert bar.dns_label.text() == "DNS: 1.1.1.1, 8.8.8.8"
    assert "9.9.9.9" not in bar.dns_label.text()

    assert bar.proxy_label.text() == "Direct"
    assert bar.proxy_label.objectName() == "statusSuccess"


def test_hub_status_bar_warns_on_100mbps_and_proxy_on(qapp):
    bar = HubStatusBar()
    bar.apply_summary({
        "adapter_name": "Ethernet",
        "link_speed_mbps": 100.0,
        "lan_ipv4": "10.0.0.5",
        "default_gateway": "10.0.0.1",
        "dns_servers": ["10.0.0.1"],
        "proxy_enabled": True,
    })

    assert "100 Mbps" in bar.adapter_label.text()
    assert bar.adapter_label.objectName() == "statusWarning"

    assert bar.proxy_label.text() == "Proxy: ON"
    assert bar.proxy_label.objectName() == "statusWarning"


def test_hub_status_bar_empty_summary_fallback(qapp):
    bar = HubStatusBar()
    bar.apply_summary({})
    assert bar.adapter_label.text() == "Adapter: —"
    assert bar.adapter_label.objectName() == "muted"
    assert bar.ip_gw_label.text() == "IP: —  GW: —"
    assert bar.dns_label.text() == "DNS: —"
    assert bar.proxy_label.text() == "Direct"


def test_hub_status_bar_copy_summary_sets_clipboard(qapp):
    bar = HubStatusBar()
    data = {
        "adapter_name": "Wi-Fi",
        "link_speed_mbps": 866.7,
        "lan_ipv4": "192.168.50.10",
        "default_gateway": "192.168.50.1",
        "dns_servers": ["1.1.1.1", "1.0.0.1", "8.8.8.8"],
        "proxy_enabled": False,
    }
    bar.apply_summary(data)
    copied = bar.copy_summary()
    expected = format_summary_line(data)
    assert copied == expected
    assert "\n" not in copied
    assert QApplication.clipboard().text() == expected
    assert "Wi-Fi (866.7 Mbps)" in copied
    assert "192.168.50.10" in copied
    assert "1.1.1.1, 1.0.0.1" in copied
    assert "Direct" in copied


def test_hub_status_bar_refresh_and_cancel_all(qapp):
    bar = HubStatusBar()
    fake_summary = {
        "adapter_name": "Ethernet 2",
        "link_speed_mbps": 2500.0,
        "lan_ipv4": "192.168.10.22",
        "default_gateway": "192.168.10.1",
        "dns_servers": ["9.9.9.9"],
        "proxy_enabled": False,
    }
    with mock.patch.object(route_pro, "get_global_network_summary", return_value=fake_summary):
        bar.refresh()
        _wait_pool(qapp)

    assert "Ethernet 2" in bar.adapter_label.text()
    assert "2.5 Gbps" in bar.adapter_label.text()
    assert bar.refresh_btn.isEnabled()

    # Verify cancel_all() calls w.cancel() on tracked workers
    fake_worker = mock.MagicMock()
    bar._workers.append(fake_worker)
    bar.cancel_all()
    fake_worker.cancel.assert_called_once()
    assert bar._workers == []


def test_hub_status_bar_opens_route_simulator(qapp):
    bar = HubStatusBar()
    with mock.patch.object(RouteSimulatorDialog, "exec", return_value=0) as mock_exec:
        dlg = bar.open_route_simulator()
        assert isinstance(dlg, RouteSimulatorDialog)
        assert dlg.parent() is bar
        mock_exec.assert_called_once()
        dlg.cancel_all()


# ---------------------------------------------------------------------------
# RouteSimulatorDialog tests
# ---------------------------------------------------------------------------

def test_route_simulator_dialog_simulate_winning_route(qapp):
    dlg = RouteSimulatorDialog()
    assert dlg.add_btn.objectName() == "secPrimaryBtn"
    assert dlg.delete_btn.objectName() == "compactBtn"

    fake_proc = SimpleNamespace(stdout=SAMPLE_ROUTE_PRINT, stderr="", returncode=0)

    # 1. Local subnet IP -> wins /24 On-link route over 0.0.0.0/0
    dlg.target_input.setText("192.168.1.50")
    with mock.patch.object(route_sim_dialog.subprocess, "run", return_value=fake_proc):
        dlg.simulate()
        _wait_pool(qapp)

    assert dlg.res_dest_label.text() == "192.168.1.0/24 (255.255.255.0)"
    assert dlg.res_gateway_label.text() == "On-link"
    assert dlg.res_iface_label.text() == "192.168.1.42"
    assert dlg.res_metric_label.text() == "281"
    assert dlg.sim_status_label.objectName() == "statusSuccess"

    # 2. Internet IP -> wins default route 0.0.0.0/0 via 192.168.1.1
    dlg.target_input.setText("1.1.1.1")
    with mock.patch.object(route_sim_dialog.subprocess, "run", return_value=fake_proc):
        dlg.simulate()
        _wait_pool(qapp)

    assert dlg.res_dest_label.text() == "0.0.0.0/0 (0.0.0.0)"
    assert dlg.res_gateway_label.text() == "192.168.1.1"
    assert dlg.res_iface_label.text() == "192.168.1.42"
    assert dlg.res_metric_label.text() == "25"
    assert dlg.sim_status_label.objectName() == "statusSuccess"
    dlg.cancel_all()


def test_route_simulator_dialog_invalid_ip_validation(qapp):
    dlg = RouteSimulatorDialog()
    dlg.target_input.setText("not-an-ip")
    with mock.patch.object(route_sim_dialog.subprocess, "run") as mock_run:
        dlg.simulate()
        mock_run.assert_not_called()
    assert dlg.sim_status_label.objectName() == "statusError"
    assert dlg.res_dest_label.text() == "—"
    dlg.cancel_all()


def test_route_simulator_dialog_add_and_delete_static_route(qapp):
    dlg = RouteSimulatorDialog()
    dlg.dest_input.setText("10.8.0.0")
    dlg.mask_input.setText("255.255.255.0")
    dlg.gateway_input.setText("192.168.1.1")
    dlg.metric_spin.setValue(15)
    dlg.persistent_cb.setChecked(True)

    with mock.patch.object(route_pro, "add_static_route", return_value=(True, "OK!")) as mock_add:
        dlg.add_route()
        _wait_pool(qapp)
        mock_add.assert_called_once_with(
            "10.8.0.0",
            "255.255.255.0",
            "192.168.1.1",
            metric=15,
            persistent=True,
        )

    assert dlg.route_status_label.objectName() == "statusSuccess"
    assert "Add Route succeeded" in dlg.route_status_label.text()

    with mock.patch.object(
        route_pro,
        "delete_static_route",
        return_value=(False, "The requested operation requires elevation."),
    ) as mock_del:
        dlg.delete_route()
        _wait_pool(qapp)
        mock_del.assert_called_once_with("10.8.0.0", "255.255.255.0")

    assert dlg.route_status_label.objectName() == "statusError"
    assert "Delete Route failed" in dlg.route_status_label.text()

    fake_worker = mock.MagicMock()
    dlg._workers.append(fake_worker)
    dlg.cancel_all()
    fake_worker.cancel.assert_called_once()
    assert dlg._workers == []
