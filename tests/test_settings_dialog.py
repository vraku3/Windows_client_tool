"""Settings (Ctrl+,): it shows what config.json holds, OK writes every field
back and saves once, Cancel writes nothing, and the VirusTotal key goes to
Credential Manager (the conftest's in-memory vault) -- never into config.json.
A key the vault refuses keeps the dialog open and the config unsaved."""
from types import SimpleNamespace as NS

import pytest
from PyQt6.QtWidgets import QMessageBox

from core import api_keys


class _Config:
    def __init__(self, **values):
        self.values = dict(values)
        self.saves = 0

    def get(self, key, default=None):
        return self.values.get(key, default)

    def set(self, key, value):
        self.values[key] = value

    def save(self):
        self.saves += 1


def _app(**config):
    applied, levels = [], []
    return NS(
        config=_Config(**config),
        theme=NS(THEMES=("dark", "light"), apply_theme=applied.append),
        logger=NS(set_level=levels.append),
        module_registry=NS(modules=[NS(name="Cleanup"), NS(name="About")]),
        applied=applied, levels=levels,
    )


@pytest.fixture
def make_dialog(qapp):
    made = []

    def _make(app):
        from ui.settings_dialog import SettingsDialog
        dlg = SettingsDialog(app)
        made.append(dlg)
        return dlg

    yield _make
    for dlg in made:
        dlg.deleteLater()


def test_it_shows_what_the_config_holds(make_dialog):
    app = _app(**{"app.theme": "light", "app.log_level": "WARNING",
                  "app.start_minimized": True, "app.check_admin_on_start": False,
                  "app.minimize_to_tray": True, "app.check_updates": False})
    dlg = make_dialog(app)
    assert dlg._theme_combo.currentData() == "light"
    assert dlg._log_level_combo.currentText() == "WARNING"
    assert dlg._start_minimized.isChecked()
    assert not dlg._admin_check.isChecked()
    assert dlg._tray_check.isChecked()
    assert not dlg._updates_check.isChecked()
    assert [dlg._module_list.item(i).text() for i in range(dlg._module_list.count())] \
        == ["Cleanup", "About"]


def test_defaults_when_the_config_is_empty(make_dialog):
    dlg = make_dialog(_app())
    assert dlg._theme_combo.currentData() == "dark"
    assert dlg._log_level_combo.currentText() == "INFO"
    assert dlg._admin_check.isChecked()
    assert dlg._updates_check.isChecked()
    assert dlg._vt_key.placeholderText() == "Not set"
    assert not dlg._vt_remove_chk.isEnabled()


def test_ok_writes_every_field_applies_theme_and_level_and_saves_once(make_dialog):
    app = _app()
    dlg = make_dialog(app)
    dlg._theme_combo.setCurrentIndex(dlg._theme_combo.findData("light"))
    dlg._log_level_combo.setCurrentText("DEBUG")
    dlg._start_minimized.setChecked(True)
    dlg._admin_check.setChecked(False)
    dlg._tray_check.setChecked(True)
    dlg._updates_check.setChecked(False)
    dlg._save_and_close()
    v = app.config.values
    assert v["app.theme"] == "light" and v["app.log_level"] == "DEBUG"
    assert v["app.start_minimized"] is True and v["app.check_admin_on_start"] is False
    assert v["app.minimize_to_tray"] is True and v["app.check_updates"] is False
    assert app.applied == ["light"] and app.levels == ["DEBUG"]
    assert app.config.saves == 1
    assert dlg.result() == dlg.DialogCode.Accepted


def test_cancel_writes_nothing(make_dialog):
    app = _app()
    dlg = make_dialog(app)
    dlg._tray_check.setChecked(True)
    dlg.reject()
    assert app.config.values == {} and app.config.saves == 0


def test_a_typed_key_goes_to_the_vault_not_the_config(make_dialog, _no_real_credential_vault):
    app = _app()
    dlg = make_dialog(app)
    dlg._vt_key.setText("  abc123  ")
    dlg._save_and_close()
    assert _no_real_credential_vault.data[api_keys.VT_TARGET] == "abc123"
    assert app.config.values.get(api_keys.VT_CONFIG_KEY, "") == ""
    assert dlg.result() == dlg.DialogCode.Accepted


def test_a_blank_field_leaves_a_saved_key_alone(make_dialog, _no_real_credential_vault):
    _no_real_credential_vault.data[api_keys.VT_TARGET] = "kept"
    dlg = make_dialog(_app())
    assert dlg._vt_key.placeholderText().startswith("Saved")
    assert dlg._vt_key.text() == ""             # the stored key is never shown
    dlg._save_and_close()
    assert _no_real_credential_vault.data[api_keys.VT_TARGET] == "kept"


def test_remove_forgets_the_key(make_dialog, _no_real_credential_vault):
    _no_real_credential_vault.data[api_keys.VT_TARGET] = "old"
    dlg = make_dialog(_app())
    assert dlg._vt_remove_chk.isEnabled()
    dlg._vt_remove_chk.setChecked(True)
    dlg._vt_key.setText("ignored when Remove is ticked")
    dlg._save_and_close()
    assert api_keys.VT_TARGET not in _no_real_credential_vault.data


def test_a_refused_key_keeps_the_dialog_open_and_saves_nothing(
        make_dialog, _no_real_credential_vault, monkeypatch):
    def refuse(target, secret):
        raise OSError("blocked by policy")
    monkeypatch.setattr(_no_real_credential_vault, "write", refuse)
    warned = []
    monkeypatch.setattr(QMessageBox, "warning", lambda *a, **k: warned.append(a[1]))
    app = _app()
    dlg = make_dialog(app)
    dlg._vt_key.setText("abc")
    dlg._save_and_close()
    assert warned == ["API Key Not Saved"]
    assert app.config.saves == 0
    assert dlg.result() != dlg.DialogCode.Accepted
