"""core.run resolves bare Windows tool names to System32, never the app's folder."""
import os

from core import run as run_mod


def test_bare_tool_name_resolves_to_system32(tmp_path, monkeypatch):
    (tmp_path / "netsh.exe").write_text("")
    monkeypatch.setattr("core.system_paths.system_file", lambda name: str(tmp_path / name))
    assert run_mod.trusted_program("netsh") == str(tmp_path / "netsh.exe")
    assert run_mod.trusted_program("netsh.exe") == str(tmp_path / "netsh.exe")


def test_paths_and_unknown_tools_are_left_alone(tmp_path, monkeypatch):
    monkeypatch.setattr("core.system_paths.system_file", lambda name: str(tmp_path / name))
    explicit = os.path.join(str(tmp_path), "tool.exe")
    assert run_mod.trusted_program(explicit) == explicit
    assert run_mod.trusted_program("git") == "git"   # not in System32: PATH lookup as before


def test_an_unreadable_system32_keeps_the_name(monkeypatch):
    def refuse(name):
        raise OSError("the System32 folder could not be read")
    monkeypatch.setattr("core.system_paths.system_file", refuse)
    assert run_mod.trusted_program("ipconfig") == "ipconfig"
