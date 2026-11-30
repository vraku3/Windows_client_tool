"""Unit tests for Gaming & Latency Lab engine and UI module."""
from __future__ import annotations

import ast
import io
import os
import socket
import struct
import sys
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

import pytest

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from modules.network_diagnostics import gaming_latency as gl


# ---------------------------------------------------------------------------
# Codebase guardrails
# ---------------------------------------------------------------------------

def test_engine_has_zero_pyqt6_imports_and_no_add_type():
    engine_path = SRC / "modules" / "network_diagnostics" / "gaming_latency.py"
    source = engine_path.read_text(encoding="utf-8")
    tree = ast.parse(source)
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                assert not alias.name.startswith("PyQt6"), f"PyQt6 imported in engine: {alias.name}"
                assert alias.name != "pythoncom", "pythoncom must not be imported"
        elif isinstance(node, ast.ImportFrom):
            mod = node.module or ""
            assert not mod.startswith("PyQt6"), f"PyQt6 imported in engine: {mod}"
            assert mod != "pythoncom", "pythoncom must not be imported"
    assert "Add-Type" not in source


def test_ui_module_has_zero_inline_set_style_sheet():
    ui_path = SRC / "modules" / "network_diagnostics" / "gaming_network_module.py"
    source = ui_path.read_text(encoding="utf-8")
    tree = ast.parse(source)
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            assert node.func.attr != "setStyleSheet", "Inline setStyleSheet() is forbidden"
    assert "setStyleSheet(" not in source


# ---------------------------------------------------------------------------
# Targets & grading
# ---------------------------------------------------------------------------

def test_gaming_targets_cover_required_hosts():
    hosts = {host for _name, _region, host in gl.GAMING_TARGETS}
    expected = {
        "1.1.1.1",
        "8.8.8.8",
        "9.9.9.9",
        "155.133.248.34",
        "104.160.141.3",
        "dynamodb.eu-central-1.amazonaws.com",
        "dynamodb.eu-west-2.amazonaws.com",
        "westeurope.azure.com",
    }
    assert expected.issubset(hosts)


@pytest.mark.parametrize(
    "delta,expected",
    [
        (0.0, "A+"),
        (4.9, "A+"),
        (5.0, "A"),
        (14.9, "A"),
        (15.0, "B"),
        (29.9, "B"),
        (30.0, "C"),
        (59.9, "C"),
        (60.0, "D"),
        (119.9, "D"),
        (120.0, "F"),
        (350.0, "F"),
    ],
)
def test_grade_bufferbloat_thresholds(delta, expected):
    assert gl.grade_bufferbloat(delta) == expected


def test_grade_ping_thresholds():
    assert gl.grade_ping(15.0, 1.5, 0.0) == "A+"
    assert gl.grade_ping(30.0, 3.0, 0.0) == "A"
    assert gl.grade_ping(55.0, 5.0, 0.0) == "B"
    assert gl.grade_ping(80.0, 6.0, 0.0) == "C"
    assert gl.grade_ping(110.0, 5.0, 0.0) == "D"
    assert gl.grade_ping(180.0, 5.0, 0.0) == "F"
    assert gl.grade_ping(None, None, 100.0) == "F"


# ---------------------------------------------------------------------------
# Parsers
# ---------------------------------------------------------------------------

def test_parse_ping_rtts_english_and_localized():
    sample = (
        "Pinging 1.1.1.1 with 32 bytes of data:\n"
        "Reply from 1.1.1.1: bytes=32 time=14ms TTL=57\n"
        "Reply from 1.1.1.1: bytes=32 time<1ms TTL=57\n"
        "Antwort von 1.1.1.1: Bytes=32 Zeit=22ms TTL=57\n"
        "Ping statistics for 1.1.1.1:\n"
        "    Minimum = 1ms, Maximum = 22ms, Average = 12ms\n"
    )
    assert gl.parse_ping_rtts(sample) == [14.0, 0.5, 22.0]


def test_parse_tracert_hops():
    sample = (
        "Tracing route to 1.1.1.1 over a maximum of 20 hops:\n\n"
        "  1    <1 ms    <1 ms    <1 ms  192.168.1.1\n"
        "  2     *        *        *     Request timed out.\n"
        "  3     *       12 ms    11 ms  10.20.30.40\n"
        "  4    14 ms    15 ms    14 ms  1.1.1.1\n\n"
        "Trace complete.\n"
    )
    assert gl.parse_tracert_hops(sample) == [
        (1, "192.168.1.1"),
        (2, "*"),
        (3, "10.20.30.40"),
        (4, "1.1.1.1"),
    ]


# ---------------------------------------------------------------------------
# STUN RFC 5389 packet building & parsing
# ---------------------------------------------------------------------------

def _make_stun_xor_response(tx_id: bytes, ip: str, port: int) -> bytes:
    xport = port ^ (gl._STUN_MAGIC_COOKIE >> 16)
    ip_int = int.from_bytes(socket.inet_aton(ip), "big")
    xip = ip_int ^ gl._STUN_MAGIC_COOKIE
    attr_val = struct.pack("!BBHI", 0, 0x01, xport, xip)
    attr = struct.pack("!HH", gl._STUN_ATTR_XOR_MAPPED_ADDRESS, len(attr_val)) + attr_val
    hdr = struct.pack("!HHI12s", gl._STUN_BINDING_SUCCESS, len(attr), gl._STUN_MAGIC_COOKIE, tx_id)
    return hdr + attr


def test_stun_build_and_parse_xor_mapped_ipv4():
    pkt, tx_id = gl.build_stun_binding_request()
    assert len(pkt) == 20
    assert len(tx_id) == 12
    resp = _make_stun_xor_response(tx_id, "203.0.113.42", 54321)
    assert gl.parse_stun_binding_response(resp, expected_tx_id=tx_id) == ("203.0.113.42", 54321)
    # Wrong transaction ID must be rejected
    assert gl.parse_stun_binding_response(resp, expected_tx_id=b"\x00" * 12) is None


def test_stun_parse_mapped_address_fallback():
    tx_id = b"\x11" * 12
    attr_val = struct.pack("!BBH4s", 0, 0x01, 40000, socket.inet_aton("198.51.100.7"))
    attr = struct.pack("!HH", gl._STUN_ATTR_MAPPED_ADDRESS, len(attr_val)) + attr_val
    hdr = struct.pack("!HHI12s", gl._STUN_BINDING_SUCCESS, len(attr), gl._STUN_MAGIC_COOKIE, tx_id)
    assert gl.parse_stun_binding_response(hdr + attr, expected_tx_id=tx_id) == ("198.51.100.7", 40000)


# ---------------------------------------------------------------------------
# Engine functions (mocked network / OS)
# ---------------------------------------------------------------------------

def test_discover_path_mtu_binary_search():
    with mock.patch.object(gl, "_df_ping_succeeds", side_effect=lambda _h, sz: sz <= 1464):
        res = gl.discover_path_mtu("1.1.1.1")
    assert res.max_payload == 1464
    assert res.optimal_mtu == 1492
    assert "PPPoE" in res.note

    with mock.patch.object(gl, "_df_ping_succeeds", return_value=True):
        res_1500 = gl.discover_path_mtu("1.1.1.1")
    assert res_1500.optimal_mtu == 1500

    with mock.patch.object(gl, "_df_ping_succeeds", return_value=False):
        res_fail = gl.discover_path_mtu("1.1.1.1")
    assert res_fail.optimal_mtu is None


def test_run_ping_matrix_preserves_order_and_computes_stats():
    rtts = {"1.1.1.1": [10.0, 12.0, 14.0, 12.0], "8.8.8.8": [20.0, None, 24.0, 22.0]}
    iters = {k: iter(v) for k, v in rtts.items()}

    def fake_ping(host, timeout_ms=1000):
        return next(iters[host], None)

    targets = [("CF", "Global", "1.1.1.1"), ("Google", "Global", "8.8.8.8")]
    with mock.patch.object(gl, "ping_once", side_effect=fake_ping):
        rows = gl.run_ping_matrix(targets=targets, count=4)

    assert [r.host for r in rows] == ["1.1.1.1", "8.8.8.8"]
    assert rows[0].avg_ms == 12.0
    assert rows[0].loss_pct == 0.0
    assert rows[0].grade == "A+"
    assert rows[1].loss_pct == 25.0


def test_run_bufferbloat_test_mocked():
    ping_seq = iter([10.0, 10.0, 10.0, 10.0, 10.0, 22.0, 24.0, 20.0, 22.0, 22.0, 22.0, 22.0])

    class _FakeResp:
        def __init__(self):
            self._chunks = 10

        def read(self, n):
            if self._chunks <= 0:
                return b""
            self._chunks -= 1
            return b"x" * 65536

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

    with mock.patch.object(gl, "ping_once", side_effect=lambda *a, **kw: next(ping_seq, 22.0)):
        with mock.patch.object(gl.urllib.request, "urlopen", return_value=_FakeResp()):
            res = gl.run_bufferbloat_test("1.1.1.1", download_urls=["https://example.invalid/test"])

    assert res.idle_ms == 10.0
    assert res.loaded_ms is not None and res.loaded_ms >= 20.0
    assert res.delta_ms is not None and res.delta_ms >= 10.0
    assert res.grade in ("A", "B")
    assert res.download_mbps is not None and res.download_mbps > 0


def test_detect_nat_cgnat_and_double_nat():
    with mock.patch.object(gl, "_get_local_ipv4", return_value="192.168.1.50"), \
         mock.patch.object(gl, "stun_binding_probe", return_value=("100.64.12.34", 49152)), \
         mock.patch.object(gl, "_fetch_text", side_effect=["203.0.113.9", ""]), \
         mock.patch.object(gl, "_probe_early_hops_for_nat", return_value=(True, False)):
        rep = gl.detect_nat_and_public_ip()
    assert rep.cgnat_suspected is True
    assert "CGNAT" in rep.nat_summary


def test_run_gaming_preflight_flags_100mbps_and_p2p():
    adapter = {
        "Name": "Ethernet",
        "InterfaceDescription": "Intel I225-V",
        "LinkSpeed": "100 Mbps",
        "PhysicalMediaType": "802.3",
    }
    with mock.patch.object(gl, "_query_active_adapter_and_gateway", return_value=(adapter, "192.168.1.1")), \
         mock.patch.object(gl, "ping_once", return_value=1.2), \
         mock.patch.object(gl, "_read_delivery_optimization_mode", return_value=3), \
         mock.patch.object(gl, "_query_service_state", return_value="RUNNING"):
        items = gl.run_gaming_preflight()

    by_check = {i.check: i for i in items}
    assert by_check["Connection Type"].status == "OK"
    assert by_check["Ethernet Link Speed"].status == "Warning"
    assert by_check["Gateway Latency"].status == "OK"
    assert by_check["Delivery Optimization P2P"].status == "Warning"
    assert by_check["Xbox Live / Teredo Services"].status == "OK"


def test_run_mtr_snapshot_mocked():
    fake_tracert = SimpleNamespace(
        stdout="  1   1 ms  1 ms  1 ms  192.168.1.1\n  2   *  *  *  Request timed out.\n  3  12 ms 13 ms 12 ms 1.1.1.1\n",
        returncode=0,
    )
    with mock.patch.object(gl, "_run_cmd", return_value=fake_tracert), \
         mock.patch.object(gl, "ping_once", return_value=12.5):
        hops = gl.run_mtr_snapshot("1.1.1.1", rounds=2)

    assert len(hops) == 3
    assert hops[0].ip == "192.168.1.1" and hops[0].avg_ms == 12.5
    assert hops[1].ip == "*" and hops[1].loss_pct == 100.0
    assert hops[2].ip == "1.1.1.1" and hops[2].sent == 2


# ---------------------------------------------------------------------------
# Offscreen UI lifecycle tests
# ---------------------------------------------------------------------------

def test_gaming_network_module_offscreen_lifecycle():
    os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
    from PyQt6.QtWidgets import QApplication, QTabWidget
    from modules.network_diagnostics.gaming_network_module import GamingNetworkModule

    app = QApplication.instance() or QApplication([])
    mod = GamingNetworkModule()

    # Lifecycle safety before create_widget()
    mod.on_start(SimpleNamespace())
    assert mod.get_refresh_interval() is None
    mod.refresh_data()  # must not raise before widget exists
    mod.on_stop()       # must not raise before widget exists

    widget = mod.create_widget()
    assert widget is not None
    # Second call returns the same widget
    assert mod.create_widget() is widget

    tabs = widget.findChild(QTabWidget)
    assert tabs is not None
    tab_titles = [tabs.tabText(i) for i in range(tabs.count())]
    assert tab_titles == [
        "Ping Matrix & Pre-Flight",
        "Bufferbloat & MTU",
        "Live MTR",
        "NAT & Public IP",
    ]

    mod.on_activate()
    mod.on_deactivate()
    mod.on_stop()
    app.processEvents()
