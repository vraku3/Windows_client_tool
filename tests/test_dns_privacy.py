"""Unit tests for DNS & Privacy Pro engine and UI module."""
from __future__ import annotations

import io
import json
import os
import socket
import subprocess
import sys
import urllib.error
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from modules.network_diagnostics import dns_privacy  # noqa: E402


# ---------------------------------------------------------------------------
# Codebase policy guards
# ---------------------------------------------------------------------------

def test_engine_has_zero_pyqt_imports():
    src = (SRC / "modules" / "network_diagnostics" / "dns_privacy.py").read_text(encoding="utf-8")
    assert "PyQt6" not in src
    assert "PySide" not in src
    assert "Add-Type" not in src
    assert "import pythoncom" not in src


def test_ui_module_has_zero_inline_stylesheets():
    src = (SRC / "modules" / "network_diagnostics" / "dns_privacy_module.py").read_text(encoding="utf-8")
    assert "setStyleSheet" not in src
    assert "import pythoncom" not in src


# ---------------------------------------------------------------------------
# 1. Presets
# ---------------------------------------------------------------------------

def test_dns_presets_catalog():
    ids = {p.id for p in dns_privacy.DNS_PRESETS}
    expected = {
        "cloudflare",
        "cloudflare_malware",
        "quad9",
        "google",
        "adguard",
        "controld",
        "opendns",
        "dhcp",
    }
    assert expected.issubset(ids)

    cf = dns_privacy.get_preset_by_id("cloudflare")
    assert cf is not None
    assert cf.primary == "1.1.1.1"
    assert cf.secondary == "1.0.0.1"
    assert cf.doh_template.startswith("https://")

    assert dns_privacy.get_preset_by_id("nonexistent") is None


# ---------------------------------------------------------------------------
# 2. Active adapters
# ---------------------------------------------------------------------------

_SAMPLE_NETSH_CONFIG = """
Configuration for interface "Ethernet"
    DHCP enabled:                         Yes
    IP Address:                           192.168.1.50
    Subnet Prefix:                        192.168.1.0/24 (mask 255.255.255.0)
    Default Gateway:                      192.168.1.1
    Statically Configured DNS Servers:    1.1.1.1
                                          1.0.0.1
    Register with which suffix:           Primary only

Configuration for interface "Wi-Fi"
    DHCP enabled:                         Yes
    IP Address:                           10.0.0.12
    DNS servers configured through DHCP:  10.0.0.1
    Register with which suffix:           Primary only

Configuration for interface "Loopback Pseudo-Interface 1"
    DHCP enabled:                         No
    IP Address:                           127.0.0.1
    Statically Configured DNS Servers:    None

Configuration for interface "Disconnected Adapter"
    DHCP enabled:                         Yes
    Statically Configured DNS Servers:    None
"""


def test_list_active_adapters_parses_and_filters():
    fake_proc = subprocess.CompletedProcess(
        args=["netsh.exe"], returncode=0, stdout=_SAMPLE_NETSH_CONFIG, stderr=""
    )
    with patch("modules.network_diagnostics.dns_privacy.subprocess.run", return_value=fake_proc):
        adapters = dns_privacy.list_active_adapters()

    assert len(adapters) == 2
    eth, wifi = adapters[0], adapters[1]
    assert eth["name"] == "Ethernet"
    assert eth["ip"] == "192.168.1.50"
    assert eth["dns_servers"] == ["1.1.1.1", "1.0.0.1"]
    assert eth["dhcp_dns"] is False

    assert wifi["name"] == "Wi-Fi"
    assert wifi["ip"] == "10.0.0.12"
    assert wifi["dns_servers"] == ["10.0.0.1"]
    assert wifi["dhcp_dns"] is True


# ---------------------------------------------------------------------------
# 3. Apply DNS preset & flush DNS
# ---------------------------------------------------------------------------

def test_apply_dns_preset_static_with_doh():
    calls = []

    def fake_run(cmd, **kwargs):
        calls.append(cmd)
        return subprocess.CompletedProcess(cmd, 0, stdout="Ok.\n", stderr="")

    cf = dns_privacy.get_preset_by_id("cloudflare")
    assert cf is not None
    with patch("modules.network_diagnostics.dns_privacy.subprocess.run", side_effect=fake_run):
        ok, msg = dns_privacy.apply_dns_preset("Ethernet", cf, enable_doh=True)

    assert ok is True
    assert "Cloudflare" in msg
    assert "DoH enabled" in msg
    assert any("set" in c and "address=1.1.1.1" in c for c in calls)
    assert any("add" in c and "address=1.0.0.1" in c for c in calls)
    assert sum(1 for c in calls if "encryption" in c) == 2


def test_apply_dns_preset_dhcp():
    fake_proc = subprocess.CompletedProcess([], 0, stdout="Ok.\n", stderr="")
    dhcp = dns_privacy.get_preset_by_id("dhcp")
    assert dhcp is not None
    with patch("modules.network_diagnostics.dns_privacy.subprocess.run", return_value=fake_proc) as m:
        ok, msg = dns_privacy.apply_dns_preset("Wi-Fi", dhcp)

    assert ok is True
    assert "DHCP" in msg
    args = m.call_args[0][0]
    assert "source=dhcp" in args


def test_apply_dns_preset_elevation_error():
    fake_proc = subprocess.CompletedProcess(
        [], 1, stdout="The requested operation requires elevation (Run as administrator).", stderr=""
    )
    cf = dns_privacy.get_preset_by_id("cloudflare")
    assert cf is not None
    with patch("modules.network_diagnostics.dns_privacy.subprocess.run", return_value=fake_proc):
        ok, msg = dns_privacy.apply_dns_preset("Ethernet", cf)

    assert ok is False
    assert "Administrator" in msg


def test_flush_dns():
    fake_proc = subprocess.CompletedProcess(
        [], 0, stdout="Successfully flushed the DNS Resolver Cache.", stderr=""
    )
    with patch("modules.network_diagnostics.dns_privacy.subprocess.run", return_value=fake_proc):
        ok, msg = dns_privacy.flush_dns()
    assert ok is True
    assert "flushed" in msg.lower()


# ---------------------------------------------------------------------------
# 4. DoH list & live URL test
# ---------------------------------------------------------------------------

_SAMPLE_DOH_OUTPUT = """
DNS-over-HTTPS template configuration:
----------------------------------------------------------------------
Encryption settings for 1.1.1.1
----------------------------------------------------------------------
DNS-over-HTTPS template     : https://cloudflare-dns.com/dns-query
Auto-upgrade                : yes
UDP-fallback                : no

Encryption settings for 9.9.9.9
----------------------------------------------------------------------
DNS-over-HTTPS template     : https://dns.quad9.net/dns-query
Auto-upgrade                : yes
UDP-fallback                : no
"""


def test_list_doh_servers():
    fake_proc = subprocess.CompletedProcess([], 0, stdout=_SAMPLE_DOH_OUTPUT, stderr="")
    with patch("modules.network_diagnostics.dns_privacy.subprocess.run", return_value=fake_proc):
        ok, entries, summary = dns_privacy.list_doh_servers()

    assert ok is True
    assert len(entries) == 2
    assert entries[0]["server"] == "1.1.1.1"
    assert entries[0]["doh_template"] == "https://cloudflare-dns.com/dns-query"
    assert entries[0]["auto_upgrade"] == "yes"
    assert "2 DoH" in summary


def test_test_doh_url_success_and_validation():
    ok, rtt, msg = dns_privacy.test_doh_url("http://insecure.example/dns-query")
    assert ok is False
    assert rtt is None
    assert "https://" in msg

    payload = json.dumps({
        "Status": 0,
        "Answer": [{"name": "example.com.", "type": 1, "TTL": 300, "data": "93.184.216.34"}],
    }).encode("utf-8")

    mock_resp = MagicMock()
    mock_resp.__enter__.return_value = io.BytesIO(payload)
    mock_resp.__exit__.return_value = False

    with patch("modules.network_diagnostics.dns_privacy.urllib.request.urlopen", return_value=mock_resp):
        ok, rtt, detail = dns_privacy.test_doh_url("https://cloudflare-dns.com/dns-query", "example.com")

    assert ok is True
    assert rtt is not None and rtt >= 0.0
    assert "93.184.216.34" in detail


# ---------------------------------------------------------------------------
# 5. DNS record lookup & 6. Propagation
# ---------------------------------------------------------------------------

_SAMPLE_NSLOOKUP_A = """Server:  one.one.one.one
Address:  1.1.1.1

Non-authoritative answer:
Name:    example.com
Addresses:  93.184.216.34
          93.184.216.35
"""


def test_dns_record_lookup():
    fake_proc = subprocess.CompletedProcess([], 0, stdout=_SAMPLE_NSLOOKUP_A, stderr="")
    with patch("modules.network_diagnostics.dns_privacy.subprocess.run", return_value=fake_proc):
        ok, out, elapsed = dns_privacy.dns_record_lookup("example.com", "A", "1.1.1.1")

    assert ok is True
    assert "93.184.216.34" in out
    assert elapsed >= 0.0

    ok_bad, msg_bad, _ = dns_privacy.dns_record_lookup("example.com", "INVALID")
    assert ok_bad is False
    assert "Unsupported" in msg_bad


def test_check_dns_propagation_returns_all_6_resolvers():
    with patch(
        "modules.network_diagnostics.dns_privacy.dns_record_lookup",
        return_value=(True, _SAMPLE_NSLOOKUP_A, 12.5),
    ):
        rows = dns_privacy.check_dns_propagation("example.com", "A")

    assert len(rows) == 6
    assert [r["resolver"] for r in rows] == [
        "System", "Cloudflare", "Google", "Quad9", "AdGuard", "OpenDNS"
    ]
    for r in rows:
        assert r["ok"] is True
        assert "93.184.216.34" in r["answers"]
        assert r["rtt_ms"] == 12.5


# ---------------------------------------------------------------------------
# 7. Sinkhole & hijack audit
# ---------------------------------------------------------------------------

def test_check_sinkhole_and_hijack_clean_with_sinkhole():
    def fake_getaddrinfo(host, port, *args, **kwargs):
        if host == "doubleclick.net":
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("0.0.0.0", 0))]
        if host == "ads.google.com":
            raise socket.gaierror("NXDOMAIN")
        if host == "example.com":
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 0))]
        if host.endswith(".invalid"):
            raise socket.gaierror("NXDOMAIN")
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("142.250.1.1", 0))]

    with patch("modules.network_diagnostics.dns_privacy.socket.getaddrinfo", side_effect=fake_getaddrinfo), \
         patch("modules.network_diagnostics.dns_privacy._doh_query_ips", return_value=(True, ["93.184.216.34"], "")):
        res = dns_privacy.check_sinkhole_and_hijack()

    assert res["sinkhole_active"] is True
    assert res["blocked_count"] == 2
    assert res["hijack_suspected"] is False
    assert res["nxdomain_hijacked"] is False


def test_check_sinkhole_and_hijack_detects_hijack():
    def fake_getaddrinfo(host, port, *args, **kwargs):
        if host == "example.com":
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("203.0.113.99", 0))]
        if host.endswith(".invalid"):
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("203.0.113.88", 0))]
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("142.250.1.1", 0))]

    with patch("modules.network_diagnostics.dns_privacy.socket.getaddrinfo", side_effect=fake_getaddrinfo), \
         patch("modules.network_diagnostics.dns_privacy._doh_query_ips", return_value=(True, ["93.184.216.34"], "")):
        res = dns_privacy.check_sinkhole_and_hijack()

    assert res["hijack_suspected"] is True
    assert res["nxdomain_hijacked"] is True
    assert "WARNING" in res["summary"]


# ---------------------------------------------------------------------------
# 8. RDAP lookup
# ---------------------------------------------------------------------------

def test_rdap_lookup_ip():
    rdap_payload = json.dumps({
        "name": "APNIC-LABS",
        "handle": "1.1.1.0 - 1.1.1.255",
        "country": "AU",
        "status": ["active"],
        "startAddress": "1.1.1.0",
        "endAddress": "1.1.1.255",
        "entities": [
            {
                "roles": ["registrant"],
                "vcardArray": ["vcard", [["fn", {}, "text", "Cloudflare, Inc."]]],
            }
        ],
        "events": [{"eventAction": "registration", "eventDate": "2011-08-11T00:00:00Z"}],
    }).encode("utf-8")

    mock_resp = MagicMock()
    mock_resp.__enter__.return_value = io.BytesIO(rdap_payload)
    mock_resp.__exit__.return_value = False

    with patch("modules.network_diagnostics.dns_privacy.urllib.request.urlopen", return_value=mock_resp) as m:
        ok, info, err = dns_privacy.rdap_lookup("1.1.1.1")

    assert ok is True
    assert err == ""
    assert info["kind"] == "ip"
    assert info["name"] == "APNIC-LABS"
    assert info["org"] == "Cloudflare, Inc."
    assert info["country"] == "AU"
    assert "active" in info["status"]
    req = m.call_args[0][0]
    assert req.full_url == "https://rdap.org/ip/1.1.1.1"


def test_rdap_lookup_http_error():
    err = urllib.error.HTTPError("https://rdap.org/domain/nope.test", 404, "Not Found", {}, None)
    with patch("modules.network_diagnostics.dns_privacy.urllib.request.urlopen", side_effect=err):
        ok, info, msg = dns_privacy.rdap_lookup("nope.test")
    assert ok is False
    assert info == {}
    assert "404" in msg


# ---------------------------------------------------------------------------
# 9. LLMNR registry policy
# ---------------------------------------------------------------------------

def test_llmnr_get_and_set_mocked():
    fake_winreg = MagicMock()
    fake_winreg.HKEY_LOCAL_MACHINE = 0x80000002
    fake_winreg.KEY_READ = 1
    fake_winreg.KEY_SET_VALUE = 2
    fake_winreg.REG_DWORD = 4

    # Case 1: EnableMulticast == 0 -> False (disabled)
    fake_key = MagicMock()
    fake_winreg.OpenKey.return_value.__enter__.return_value = fake_key
    fake_winreg.QueryValueEx.return_value = (0, 4)
    with patch.dict(sys.modules, {"winreg": fake_winreg}):
        assert dns_privacy.get_llmnr_status() is False

    # Case 2: Key not found -> True (Windows default enabled)
    fake_winreg.OpenKey.side_effect = FileNotFoundError()
    with patch.dict(sys.modules, {"winreg": fake_winreg}):
        assert dns_privacy.get_llmnr_status() is True

    # Case 3: set_llmnr_enabled(False) writes DWORD 0
    fake_winreg.OpenKey.side_effect = None
    fake_write_key = MagicMock()
    fake_winreg.CreateKeyEx.return_value.__enter__.return_value = fake_write_key
    with patch.dict(sys.modules, {"winreg": fake_winreg}):
        ok, msg = dns_privacy.set_llmnr_enabled(False)
    assert ok is True
    assert "EnableMulticast=0" in msg
    fake_winreg.SetValueEx.assert_called_with(
        fake_write_key, "EnableMulticast", 0, 4, 0
    )

    # Case 4: PermissionError
    fake_winreg.CreateKeyEx.side_effect = PermissionError("denied")
    with patch.dict(sys.modules, {"winreg": fake_winreg}):
        ok, msg = dns_privacy.set_llmnr_enabled(False)
    assert ok is False
    assert "Administrator" in msg


# ---------------------------------------------------------------------------
# 10. Export & restore DNS backup
# ---------------------------------------------------------------------------

def test_export_and_restore_dns_backup():
    sample_adapters = [
        {"name": "Ethernet", "ip": "192.168.1.50", "dns_servers": ["1.1.1.1", "1.0.0.1"], "dhcp_dns": False},
        {"name": "Wi-Fi", "ip": "10.0.0.12", "dns_servers": ["10.0.0.1"], "dhcp_dns": True},
    ]
    with patch("modules.network_diagnostics.dns_privacy.list_active_adapters", return_value=sample_adapters):
        backup_json = dns_privacy.export_dns_backup()

    parsed = json.loads(backup_json)
    assert parsed["version"] == 1
    assert len(parsed["adapters"]) == 2

    calls = []

    def fake_run(cmd, **kwargs):
        calls.append(cmd)
        return subprocess.CompletedProcess(cmd, 0, stdout="Ok.\n", stderr="")

    with patch("modules.network_diagnostics.dns_privacy.subprocess.run", side_effect=fake_run):
        ok, msg = dns_privacy.restore_dns_backup(backup_json)

    assert ok is True
    assert "2 adapter" in msg
    assert any("name=Ethernet" in c and "address=1.1.1.1" in c for c in calls)
    assert any("name=Ethernet" in c and "address=1.0.0.1" in c for c in calls)
    assert any("name=Wi-Fi" in c and "source=dhcp" in c for c in calls)

    bad_ok, bad_msg = dns_privacy.restore_dns_backup("{not-json")
    assert bad_ok is False
    assert "Invalid JSON" in bad_msg


# ---------------------------------------------------------------------------
# 11. Offscreen UI module lifecycle tests
# ---------------------------------------------------------------------------

def test_dns_privacy_module_offscreen_lifecycle():
    os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
    from PyQt6.QtWidgets import QApplication
    from modules.network_diagnostics.dns_privacy_module import DnsPrivacyModule

    app = QApplication.instance() or QApplication([])

    mod = DnsPrivacyModule()
    fake_app = MagicMock()
    mod.on_start(fake_app)
    assert mod.app is fake_app

    # refresh_data() BEFORE create_widget() must be a safe no-op
    mod.refresh_data()

    widget = mod.create_widget()
    assert widget is not None
    assert mod._tabs is not None
    assert mod._tabs.count() == 3
    assert mod._tabs.tabText(0) == "DNS & DoH Switcher"
    assert mod._tabs.tabText(1) == "Record Inspector & Propagation"
    assert mod._tabs.tabText(2) == "Privacy, Hijack & RDAP"

    mod.on_deactivate()
    mod.on_stop()
    widget.deleteLater()
    app.processEvents()
