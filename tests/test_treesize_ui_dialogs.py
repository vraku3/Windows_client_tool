"""Headless UI tests for TreeSize dialogs (confirm, options, device sign-in,
remote target, search, duplicates). Never touches Windows Credential Manager
or the network.
"""
from __future__ import annotations

from types import SimpleNamespace

from PyQt6.QtCore import QCoreApplication
from PyQt6.QtWidgets import QDialog, QDialogButtonBox

from modules.treesize.store.node_store import NodeStore
from modules.treesize.targets import device_flow
from modules.treesize.ui.confirm_dialog import TypedConfirmDialog
from modules.treesize.ui.device_signin_dialog import DeviceSignInDialog
from modules.treesize.ui.options_dialog import (
    DEFAULTS,
    OptionsDialog,
    load_settings,
    save_settings,
)
from modules.treesize.ui.remote_dialog import RemoteTargetDialog
from modules.treesize.ui.search_dialog import DuplicatesDialog, SearchDialog


class _FakeCredStore:
    def __init__(self, initial=None):
        self.data = dict(initial or {})

    def get(self, key):
        return self.data.get(key)

    def set(self, key, value):
        self.data[key] = value

    def delete(self, key):
        self.data.pop(key, None)


# --- TypedConfirmDialog ------------------------------------------------------


def test_typed_confirm_dialog_phrase_and_dry_run(qapp):
    dlg = TypedConfirmDialog("Erase", "2 files", phrase="ERASE", caveat="Cannot undo")
    ok_btn = dlg.buttons.button(QDialogButtonBox.StandardButton.Ok)
    assert dlg.caveat_label.isVisibleTo(dlg) is True
    assert not ok_btn.isEnabled()

    dlg.entry.setText("  erase  ")
    assert dlg.is_satisfied() is True
    assert ok_btn.isEnabled()

    dlg.entry.setText("wrong")
    assert not ok_btn.isEnabled()

    dlg.dry_run.setChecked(True)
    assert dlg.is_satisfied() is True
    assert ok_btn.isEnabled()
    assert not dlg.entry.isEnabled()


# --- OptionsDialog + load/save_settings --------------------------------------


def test_options_dialog_values_and_restore_defaults(qapp):
    dlg = OptionsDialog({
        "theme": "light",
        "decimals": 2,
        "charge_all_hardlinks": True,
        "exclude_hidden": True,
        "exclude_patterns": ["node_modules", "*.tmp"],
        "collect_owners": True,
        "confirm_permanent_delete": False,
        "treemap_depth": 9,
        "top_files_limit": 250,
    })
    dlg.exclude_patterns.setText("node_modules, *.tmp, , ")
    vals = dlg.values()
    assert vals["theme"] == "light"
    assert vals["decimals"] == 2
    assert vals["charge_all_hardlinks"] is True
    assert vals["exclude_patterns"] == ["node_modules", "*.tmp"]
    assert vals["treemap_depth"] == 9
    assert vals["top_files_limit"] == 250
    assert vals["confirm_permanent_delete"] is False

    dlg.restore_defaults()
    assert dlg.values() == DEFAULTS


def test_options_load_and_save_settings_with_errors():
    store = {}

    class _Cfg:
        def get(self, key, default=None):
            if key.endswith("decimals"):
                raise RuntimeError("corrupt")
            return store.get(key, default)

        def set(self, key, value):
            if key.endswith("theme"):
                raise RuntimeError("readonly")
            store[key] = value

    save_settings(None, {"theme": "dark"})
    assert load_settings(None) == DEFAULTS

    cfg = _Cfg()
    save_settings(cfg, {"theme": "light", "decimals": 3})
    assert store["treesize.decimals"] == 3
    loaded = load_settings(cfg)
    assert loaded["decimals"] == DEFAULTS["decimals"]


# --- DeviceSignInDialog ------------------------------------------------------


def test_device_signin_dialog_sharepoint_vs_gdrive_and_empty_client(qapp):
    sp = DeviceSignInDialog("sharepoint")
    assert sp.tenant_edit.isHidden() is False
    assert sp.secret_edit.isHidden() is True
    sp.start()
    assert "client ID is required" in sp.status.text()

    gd = DeviceSignInDialog("gdrive")
    assert gd.tenant_edit.isHidden() is True
    assert gd.secret_edit.isHidden() is False
    assert gd.provider().name == device_flow.google().name


def test_device_signin_dialog_flow_success_and_failure(qapp):
    fake_code = SimpleNamespace(user_code="ABCD-1234", instructions="Open browser")
    fake_token = SimpleNamespace(access_token="tok-1", refresh_token="ref-1")

    def ok_flow(_provider, _cid, on_code, **_kw):
        on_code(fake_code)
        return fake_token

    dlg = DeviceSignInDialog("sharepoint", flow=ok_flow)
    dlg.client_id_edit.setText("client-123")
    dlg.tenant_edit.setText("common")
    dlg.start()
    assert dlg._worker is not None
    dlg._worker.wait(3000)
    QCoreApplication.processEvents()
    assert dlg.token is fake_token
    assert dlg.copy_button.isEnabled()
    dlg._copy_code()
    assert "Copied ABCD-1234" in dlg.status.text()
    dlg.reject()

    def fail_flow(*_a, **_kw):
        raise device_flow.DeviceFlowError("expired")

    dlg2 = DeviceSignInDialog("gdrive", flow=fail_flow)
    dlg2.client_id_edit.setText("cid")
    dlg2.start()
    dlg2._worker.wait(3000)
    QCoreApplication.processEvents()
    assert "expired" in dlg2.status.text()
    assert dlg2.sign_in_button.isEnabled()


# --- RemoteTargetDialog ------------------------------------------------------


def test_remote_target_dialog_backend_switch_and_fake_credentials(qapp, monkeypatch):
    creds = _FakeCredStore()
    dlg = RemoteTargetDialog(credential_store=creds)
    assert dlg.backend.count() >= 1
    assert dlg.select_backend("does-not-exist") is False
    assert dlg.required_fields() is not None

    # Switch through backends to exercise form relabelling & prefix retuning
    for bid in ("s3", "ssh", "gdrive", "sharepoint"):
        if dlg.select_backend(bid):
            assert dlg.current_class().id == bid
            assert dlg.label_for("host") is not None

    # Mocked DeviceSignInDialog inside RemoteTargetDialog.sign_in()
    if dlg.select_backend("gdrive"):
        class _FakeSignIn:
            def __init__(self, _bid, parent=None):
                self.client_id = "cid-9"
                self.tenant = ""
                self.token = SimpleNamespace(access_token="acc-9", refresh_token="ref-9")

            def exec(self):
                return QDialog.DialogCode.Accepted

        monkeypatch.setattr(
            "modules.treesize.ui.device_signin_dialog.DeviceSignInDialog",
            _FakeSignIn,
        )
        dlg.sign_in()
        assert dlg.password.text() == "acc-9"
        assert "renew itself" in dlg.sign_in_status.text()


# --- SearchDialog & DuplicatesDialog -----------------------------------------


def _make_store():
    from modules.treesize.store.node_store import DIR
    from modules.treesize.store.rollup import rollup

    store = NodeStore()
    root = store.add(parent=-1, name="C:\\test", size=0, alloc=0, attrs=DIR)
    store.add(parent=root, name="alpha.iso", size=5 * 1024 * 1024, alloc=5 * 1024 * 1024)
    store.add(parent=root, name="beta.txt", size=1024, alloc=4096)
    store.build_child_lists()
    rollup(store)
    return store, root


def test_search_and_duplicates_dialogs(qapp):
    from PyQt6.QtWidgets import QWidget

    host = QWidget()
    empty_shell = SimpleNamespace(_store=None, _root=0, row_actions=None)
    sd_empty = SearchDialog(empty_shell, parent=host)
    sd_empty.run()
    assert "Scan something first" in sd_empty.status.text()

    store, root = _make_store()
    shell = SimpleNamespace(_store=store, _root=root, row_actions=None)
    sd = SearchDialog(shell, parent=host)
    sd.pattern.setText("*.iso")
    sd.min_size.setValue(1)
    q = sd.build_query()
    assert q.pattern == "*.iso"
    assert q.min_size == 1024 * 1024

    sd.run()
    assert sd.results.topLevelItemCount() == 1
    assert "1 match" in sd.status.text()

    activated = []
    sd.node_activated.connect(activated.append)
    sd._activated(sd.results.topLevelItem(0), 0)
    assert len(activated) == 1

    dd = DuplicatesDialog(empty_shell, parent=host)
    dd._cancel()
    assert dd._cancelled is True
