"""core.api_keys: the VirusTotal key lives in Credential Manager. The vault
here is conftest's in-memory fake -- no test touches the real one."""
import pytest

from core import api_keys


class _Config:
    def __init__(self, **values):
        self.values = dict(values)
        self.saved = 0

    def get(self, key, default=None):
        return self.values.get(key, default)

    def set(self, key, value):
        self.values[key] = value

    def save(self):
        self.saved += 1
        return True


def test_no_key_anywhere_is_empty(_no_real_credential_vault):
    assert api_keys.vt_api_key(_Config()) == ""
    assert not api_keys.has_vt_api_key(_Config())


def test_a_key_in_config_json_moves_to_the_vault(_no_real_credential_vault):
    cfg = _Config(**{"virustotal.api_key": "abc123"})
    assert api_keys.vt_api_key(cfg) == "abc123"
    assert _no_real_credential_vault.data[api_keys.VT_TARGET] == "abc123"
    assert cfg.values["virustotal.api_key"] == ""        # plain text gone
    assert cfg.saved == 1
    assert api_keys.vt_api_key(cfg) == "abc123"            # now from the vault


def test_a_refusing_vault_keeps_the_config_key(_no_real_credential_vault, monkeypatch):
    def refuse(*a):
        raise OSError("Credential Manager disabled by policy")
    monkeypatch.setattr(_no_real_credential_vault, "write", refuse)
    cfg = _Config(**{"virustotal.api_key": "abc123"})
    assert api_keys.vt_api_key(cfg) == "abc123"
    assert cfg.values["virustotal.api_key"] == "abc123"   # not lost


def test_set_and_forget(_no_real_credential_vault):
    cfg = _Config(**{"virustotal.api_key": "old"})
    assert api_keys.set_vt_api_key(cfg, " new ")
    assert api_keys.vt_api_key(cfg) == "new"
    assert cfg.values["virustotal.api_key"] == ""
    assert api_keys.set_vt_api_key(cfg, "")
    assert api_keys.vt_api_key(cfg) == ""


def test_a_refused_set_reports_failure(_no_real_credential_vault, monkeypatch):
    monkeypatch.setattr(_no_real_credential_vault, "write",
                        lambda *a: (_ for _ in ()).throw(OSError("no")))
    cfg = _Config(**{"virustotal.api_key": "keep"})
    assert not api_keys.set_vt_api_key(cfg, "new")
    assert cfg.values["virustotal.api_key"] == "keep"


@pytest.mark.skipif(__import__("sys").platform != "win32", reason="pywin32 vault")
def test_the_real_vault_says_absent_for_a_name_never_written():
    # Read-only: asks for a target nobody writes, never stores anything.
    assert api_keys._WinCredVault().read("WinClientTool/test-never-written") is None
