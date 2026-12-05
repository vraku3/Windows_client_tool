"""Unit tests for RDP Pro & SSH / WinRS / Reachability Probe engines and UI tabs."""
from __future__ import annotations

import socket
import subprocess
import sys
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

SRC_DIR = Path(__file__).resolve().parents[1] / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from modules.remote_tools import rdp_manager as rm
from modules.remote_tools import ssh_manager as sm


# ---------------------------------------------------------------------------
# Static / Architecture Guards
# ---------------------------------------------------------------------------


def test_no_inline_stylesheets_or_pythoncom():
    base = SRC_DIR / "modules" / "remote_tools"
    for fname in ("rdp_pro_tab.py", "ssh_shell_tab.py"):
        text = (base / fname).read_text(encoding="utf-8")
        assert "setStyleSheet(" not in text, f"Inline setStyleSheet found in {fname}"
    for fname in ("rdp_manager.py", "ssh_manager.py", "rdp_pro_tab.py", "ssh_shell_tab.py"):
        text = (base / fname).read_text(encoding="utf-8")
        assert "import pythoncom" not in text, f"pythoncom import found in {fname}"
    for engine in ("rdp_manager.py", "ssh_manager.py"):
        text = (base / engine).read_text(encoding="utf-8")
        assert "PyQt6" not in text, f"Engine {engine} must remain Qt-free"


# ---------------------------------------------------------------------------
# RDP Manager Tests
# ---------------------------------------------------------------------------


def test_rdp_profiles_round_trip(tmp_path):
    store = tmp_path / "rdp_profiles.json"
    assert rm.load_profiles(store) == []

    profiles = [
        rm.RdpProfile(
            name="Gaming Rig",
            host="192.168.1.50",
            port=3390,
            username="player",
            tag="Gaming",
            fullscreen=False,
            multimon=True,
            width=2560,
            height=1440,
            admin_session=True,
            public_mode=True,
            clipboard=True,
            audio_mode=1,
            redirect_drives=True,
            redirect_printers=False,
            redirect_smartcards=True,
            lan_gaming_preset=True,
        ),
        rm.RdpProfile(name="NAS Box", host="nas.local"),
    ]
    rm.save_profiles(profiles, store)
    loaded = rm.load_profiles(store)
    assert loaded == profiles


def test_rdp_profiles_corrupt_json_returns_empty(tmp_path):
    store = tmp_path / "bad.json"
    store.write_text("{not valid json", encoding="utf-8")
    assert rm.load_profiles(store) == []


def test_build_and_parse_rdp_file_lan_gaming():
    prof = rm.RdpProfile(
        name="LAN Rig",
        host="10.0.0.25",
        port=3391,
        username=r".\Admin",
        fullscreen=True,
        multimon=True,
        width=2560,
        height=1440,
        admin_session=True,
        clipboard=True,
        audio_mode=0,
        redirect_drives=True,
        redirect_printers=True,
        redirect_smartcards=False,
        lan_gaming_preset=True,
    )
    text = rm.build_rdp_file(prof)
    assert "full address:s:10.0.0.25:3391" in text
    assert "use multimon:i:1" in text
    assert "networkautodetect:i:0" in text
    assert "connection type:i:6" in text
    assert "compression:i:0" in text
    assert "session bpp:i:32" in text
    assert "allow font smoothing:i:1" in text
    assert "drivestoredirect:s:*" in text

    parsed = rm.parse_rdp_file(text, default_name="LAN Rig")
    assert parsed.name == "LAN Rig"
    assert parsed.host == "10.0.0.25"
    assert parsed.port == 3391
    assert parsed.username == r".\Admin"
    assert parsed.fullscreen is True
    assert parsed.multimon is True
    assert parsed.width == 2560
    assert parsed.height == 1440
    assert parsed.admin_session is True
    assert parsed.clipboard is True
    assert parsed.audio_mode == 0
    assert parsed.redirect_drives is True
    assert parsed.redirect_printers is True
    assert parsed.redirect_smartcards is False
    assert parsed.lan_gaming_preset is True


def test_probe_tcp_port_open_and_closed():
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    port = srv.getsockname()[1]
    try:
        ok, rtt, detail = rm.probe_tcp_port("127.0.0.1", port, timeout=1.0)
        assert ok is True
        assert rtt is not None and rtt >= 0.0
        assert "Open" in detail
    finally:
        srv.close()

    ok_empty, rtt_empty, _ = rm.probe_tcp_port("", 3389)
    assert ok_empty is False and rtt_empty is None


def test_launch_rdp_builds_flags():
    prof = rm.RdpProfile(
        name="Test", host="192.168.1.9", admin_session=True, public_mode=True
    )
    with patch("modules.remote_tools.rdp_manager.subprocess.Popen") as popen_mock:
        ok, msg = rm.launch_rdp(prof)
        assert ok is True
        assert "192.168.1.9" in msg
        argv = popen_mock.call_args[0][0]
        assert argv[0] == "mstsc"
        assert argv[1].endswith(".rdp")
        assert "/admin" in argv
        assert "/public" in argv
        Path(argv[1]).unlink(missing_ok=True)


def test_cmdkey_credentials_list_save_delete():
    sample = (
        "Currently stored credentials:\n\n"
        "    Target: LegacyGeneric:target=TERMSRV/192.168.1.50\n"
        "    Type: Generic\n"
        "    Target: Domain:target=TERMSRV/desktop-lab\n"
    )
    fake_ok = subprocess.CompletedProcess(["cmdkey"], 0, stdout=sample, stderr="")
    with patch("modules.remote_tools.rdp_manager.run", return_value=fake_ok) as run_mock:
        creds = rm.list_rdp_credentials()
        assert creds == ["TERMSRV/192.168.1.50", "TERMSRV/desktop-lab"]

        ok, msg = rm.save_rdp_credential("192.168.1.50", "alex", "secret")
        assert ok is True
        assert "TERMSRV/192.168.1.50" in msg
        assert "/generic:TERMSRV/192.168.1.50" in run_mock.call_args[0][0]

        ok_del, msg_del = rm.delete_rdp_credential("TERMSRV/192.168.1.50")
        assert ok_del is True
        assert "/delete:TERMSRV/192.168.1.50" in run_mock.call_args[0][0]


# ---------------------------------------------------------------------------
# SSH Manager Tests
# ---------------------------------------------------------------------------


def test_ssh_keys_list_and_read(tmp_path):
    priv = tmp_path / "id_ed25519"
    pub = tmp_path / "id_ed25519.pub"
    priv.write_text("-----BEGIN OPENSSH PRIVATE KEY-----\nfake\n", encoding="utf-8")
    pub.write_text("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFakeKey user@workstation\n", encoding="utf-8")

    fake_fp = subprocess.CompletedProcess(
        ["ssh-keygen"], 0, stdout="256 SHA256:abcdef12345 user@workstation (ED25519)\n", stderr=""
    )
    with patch("modules.remote_tools.ssh_manager.run", return_value=fake_fp):
        keys = sm.list_ssh_keys(tmp_path)

    assert len(keys) == 1
    assert keys[0].name == "id_ed25519"
    assert keys[0].key_type == "ssh-ed25519"
    assert keys[0].fingerprint == "SHA256:abcdef12345"
    assert keys[0].comment == "user@workstation"
    assert keys[0].has_public is True
    assert sm.read_public_key(pub).startswith("ssh-ed25519 ")


def test_generate_ed25519_key_validation_and_invocation(tmp_path):
    ok_bad, _ = sm.generate_ed25519_key("../evil", ssh_dir=tmp_path)
    assert ok_bad is False

    fake_ok = subprocess.CompletedProcess(["ssh-keygen"], 0, stdout="", stderr="")
    with patch("modules.remote_tools.ssh_manager.run", return_value=fake_ok) as run_mock:
        ok, dest = sm.generate_ed25519_key("lab_key", comment="me@pc", passphrase="", ssh_dir=tmp_path)
        assert ok is True
        assert dest.endswith("lab_key")
        argv = run_mock.call_args[0][0]
        assert argv[:3] == ["ssh-keygen", "-t", "ed25519"]
        assert "-C" in argv and "me@pc" in argv


def test_ssh_config_parse_upsert_delete(tmp_path):
    cfg = tmp_path / "config"
    cfg.write_text(
        "# Global comment\n"
        "Host homelab\n"
        "    HostName 192.168.1.40\n"
        "    User admin\n"
        "    Port 2222\n"
        "    IdentityFile ~/.ssh/id_ed25519\n\n"
        "Host nas\n"
        "    HostName 192.168.1.10\n",
        encoding="utf-8",
    )
    entries = sm.parse_ssh_config(cfg)
    assert len(entries) == 2
    assert entries[0] == sm.SshConfigEntry(
        host="homelab", hostname="192.168.1.40", user="admin", port=2222, identity_file="~/.ssh/id_ed25519"
    )
    assert entries[1].host == "nas" and entries[1].port == 22

    # Update existing block
    sm.upsert_ssh_config_entry(
        sm.SshConfigEntry(host="homelab", hostname="192.168.1.41", user="root", port=22),
        cfg,
    )
    # Add new block
    sm.upsert_ssh_config_entry(
        sm.SshConfigEntry(host="pi", hostname="192.168.1.99", user="pi", port=22),
        cfg,
    )
    entries2 = sm.parse_ssh_config(cfg)
    assert [e.host for e in entries2] == ["homelab", "nas", "pi"]
    assert entries2[0].hostname == "192.168.1.41"
    assert "# Global comment" in cfg.read_text(encoding="utf-8")

    assert sm.delete_ssh_config_entry("nas", cfg) is True
    assert sm.delete_ssh_config_entry("missing", cfg) is False
    entries3 = sm.parse_ssh_config(cfg)
    assert [e.host for e in entries3] == ["homelab", "pi"]


def test_authorized_keys_add_read_remove(tmp_path):
    ak = tmp_path / "authorized_keys"
    ak.write_text("# comment line\n", encoding="utf-8")

    ok_bad, _ = sm.add_authorized_key("not-a-key", path=ak)
    assert ok_bad is False

    k1 = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOne user1@pc"
    k2 = "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABTwo user2@pc"
    assert sm.add_authorized_key(k1, path=ak)[0] is True
    assert sm.add_authorized_key(k1, path=ak)[0] is False  # duplicate rejected
    assert sm.add_authorized_key(k2, path=ak)[0] is True

    keys, path_str = sm.read_authorized_keys(path=ak)
    assert keys == [k1, k2]
    assert path_str == str(ak)

    assert sm.remove_authorized_key(0, path=ak)[0] is True
    keys_after, _ = sm.read_authorized_keys(path=ak)
    assert keys_after == [k2]
    assert "# comment line" in ak.read_text(encoding="utf-8")


def test_open_ssh_terminal_wt_and_cmd_fallback():
    with patch("modules.remote_tools.ssh_manager.shutil.which", return_value=r"C:\wt.exe"), \
         patch("modules.remote_tools.ssh_manager.subprocess.Popen") as popen_mock:
        ok, _ = sm.open_ssh_terminal("10.0.0.5", user="dev", port=2222)
        assert ok is True
        argv = popen_mock.call_args[0][0]
        assert argv[:3] == [r"C:\wt.exe", "new-tab", "--"]
        assert "dev@10.0.0.5" in argv
        assert "-p" in argv and "2222" in argv

    with patch("modules.remote_tools.ssh_manager.shutil.which", return_value=None), \
         patch("modules.remote_tools.ssh_manager.subprocess.Popen") as popen_mock:
        ok, _ = sm.open_ssh_terminal("10.0.0.5")
        assert ok is True
        argv = popen_mock.call_args[0][0]
        assert argv[0].lower().endswith("cmd.exe") and argv[1] == "/k"


def test_scp_transfer_and_winrs():
    fake_ok = subprocess.CompletedProcess(["scp"], 0, stdout="ok", stderr="")
    with patch("modules.remote_tools.ssh_manager.run", return_value=fake_ok) as run_mock:
        ok, _ = sm.scp_transfer("upload", r"C:\a.txt", "user@host:/tmp/a.txt", port=2222)
        assert ok is True
        argv = run_mock.call_args[0][0]
        assert argv[0] == "scp"
        assert "-P" in argv and "2222" in argv
        assert argv[-2:] == [r"C:\a.txt", "user@host:/tmp/a.txt"]

        ok_dl, _ = sm.scp_transfer("download", r"C:\dest", "user@host:/tmp/a.txt")
        assert ok_dl is True
        assert run_mock.call_args[0][0][-2:] == ["user@host:/tmp/a.txt", r"C:\dest"]

        ok_bad, _ = sm.scp_transfer("sideways", "a", "b")
        assert ok_bad is False

        rc, out = sm.run_winrs_command("10.0.0.8", "hostname", port=5986, use_https=True)
        assert rc == 0 and out == "ok"
        assert run_mock.call_args[0][0] == ["winrs", "-r:https://10.0.0.8:5986", "hostname"]

    assert len(sm.WINRS_PRESETS) == 6
    assert [name for name, _ in sm.WINRS_PRESETS] == [
        "System Info", "Uptime", "Disk Space", "Running Services", "IP Config", "Restart PC"
    ]


def test_probe_host_protocols_order_and_count():
    fake_ping = subprocess.CompletedProcess(
        ["ping"], 0, stdout="Reply from 127.0.0.1: bytes=32 time=2ms TTL=128\n", stderr=""
    )
    fake_sock = MagicMock()
    fake_sock.__enter__.return_value = fake_sock
    with patch("modules.remote_tools.ssh_manager.run", return_value=fake_ping), \
         patch("modules.remote_tools.ssh_manager.socket.create_connection", return_value=fake_sock):
        results = sm.probe_host_protocols("127.0.0.1", timeout=0.5)

    assert len(results) == 8
    assert results[0].protocol == "ICMP Ping"
    assert results[0].port is None
    assert results[0].reachable is True
    assert results[0].rtt_ms == 2.0
    assert [p.port for p in results[1:]] == [3389, 22, 445, 5985, 5986, 80, 443]
    assert all(p.reachable for p in results[1:])


# ---------------------------------------------------------------------------
# Offscreen UI Tab Smoke Tests
# ---------------------------------------------------------------------------


@pytest.fixture(scope="module")
def qapp():
    from PyQt6.QtWidgets import QApplication

    app = QApplication.instance() or QApplication([])
    yield app


def test_rdp_pro_tab_ui_and_handoff(qapp, tmp_path):
    from modules.remote_tools.rdp_pro_tab import RdpProTab

    store = tmp_path / "profiles.json"
    with patch("modules.remote_tools.rdp_manager.list_rdp_credentials", return_value=[]):
        tab = RdpProTab(profiles_path=store)
        tab.set_host("192.168.1.77", 3390)
        assert tab._host_edit.text() == "192.168.1.77"
        assert tab._port_spin.value() == 3390

        tab._save_current_profile()
        assert tab._profile_list.count() == 1
        assert len(rm.load_profiles(store)) == 1

        tab._delete_profile()
        assert tab._profile_list.count() == 0

        tab.cancel_all()
        tab.deleteLater()


def test_ssh_shell_tab_ui_and_handoff(qapp, tmp_path):
    from modules.remote_tools.ssh_shell_tab import SshShellTab

    ssh_dir = tmp_path / ".ssh"
    ssh_dir.mkdir()
    cfg = ssh_dir / "config"

    tab = SshShellTab(ssh_dir=ssh_dir, config_path=cfg)
    assert tab._subtabs.count() == 4

    tab.set_host("192.168.1.88")
    assert tab._ssh_host.text() == "192.168.1.88"
    assert tab._probe_host.text() == "192.168.1.88"
    assert tab._winrs_host.text() == "192.168.1.88"

    tab._winrs_https.setChecked(True)
    assert tab._winrs_port.value() == 5986
    tab._winrs_https.setChecked(False)
    assert tab._winrs_port.value() == 5985

    tab._winrs_preset.setCurrentIndex(1)
    assert tab._winrs_cmd.text() == sm.WINRS_PRESETS[0][1]

    tab.cancel_all()
    tab.deleteLater()
