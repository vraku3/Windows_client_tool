"""Headless UI tests for RestoreManagerDialog (src/ui/restore_manager.py)."""
from __future__ import annotations

import json
from types import SimpleNamespace

from PyQt6.QtCore import QCoreApplication, QThreadPool
from PyQt6.QtWidgets import QInputDialog, QMessageBox

from core.backup_service import BackupService
from ui.restore_manager import RestoreManagerDialog


def _make_app(tmp_path):
    backup = BackupService(str(tmp_path / "backup.db"))
    return SimpleNamespace(backup=backup), backup


def _seed_step(backup: BackupService, rp_id: str, reverted_at=None) -> str:
    step_id = "step-1"
    backup._conn.execute(
        """INSERT INTO tweak_steps
           (id, restore_point_id, tweak_id, step_type, target, before_value, after_value, applied_at, reverted_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
        (step_id, rp_id, "tweak-test", "registry", r"HKCU\Software\Test\Val",
         json.dumps(0), json.dumps(1), "2026-12-06T12:00:00", reverted_at),
    )
    backup._conn.commit()
    return step_id


def test_restore_manager_loads_snapshots_and_steps(qapp, tmp_path):
    app, backup = _make_app(tmp_path)
    try:
        rp_manual = backup.create_restore_point("Manual checkpoint", "Manual")
        rp_tweaks = backup.create_restore_point("Gaming tweaks", "Tweaks")
        _seed_step(backup, rp_tweaks)

        dlg = RestoreManagerDialog(app)
        assert dlg._table.rowCount() == 2
        assert not dlg._restore_btn.isEnabled()
        assert not dlg._delete_btn.isEnabled()

        # Select tweaks snapshot (has 1 step)
        for row in range(dlg._table.rowCount()):
            if dlg._table.item(row, 1).text() == "Gaming tweaks":
                dlg._table.setCurrentCell(row, 0)
                break
        assert dlg._restore_btn.isEnabled()
        assert dlg._delete_btn.isEnabled()
        assert dlg._detail.rowCount() == 1
        assert "0 → 1" in dlg._detail.item(0, 2).text()

        # Selecting the active step enables "Revert This Step Only"
        dlg._detail.setCurrentCell(0, 0)
        assert dlg._revert_step_btn.isEnabled()

        # Select manual snapshot (no steps -> placeholder row)
        for row in range(dlg._table.rowCount()):
            if dlg._table.item(row, 1).text() == "Manual checkpoint":
                dlg._table.setCurrentCell(row, 0)
                break
        assert dlg._detail.rowCount() == 1
        assert "No individual steps" in dlg._detail.item(0, 0).text()
        assert rp_manual
    finally:
        backup.close()


def test_restore_manager_create_and_delete(qapp, tmp_path, monkeypatch):
    app, backup = _make_app(tmp_path)
    try:
        dlg = RestoreManagerDialog(app)
        assert dlg._table.rowCount() == 0

        monkeypatch.setattr(QInputDialog, "getText", lambda *_a, **_kw: ("Before test", True))
        dlg._create_manual()
        assert dlg._table.rowCount() == 1
        assert "Before test" in dlg._status_lbl.text()

        dlg._table.setCurrentCell(0, 0)
        monkeypatch.setattr(
            QMessageBox, "question",
            lambda *_a, **_kw: QMessageBox.StandardButton.Yes,
        )
        dlg._delete_selected()
        assert dlg._table.rowCount() == 0
        assert "deleted" in dlg._status_lbl.text()
    finally:
        backup.close()


def test_restore_manager_restore_and_revert_step_workers(qapp, tmp_path, monkeypatch):
    app, backup = _make_app(tmp_path)
    try:
        rp_id = backup.create_restore_point("Session A", "Tweaks")
        _seed_step(backup, rp_id)
        dlg = RestoreManagerDialog(app)
        dlg._table.setCurrentCell(0, 0)

        monkeypatch.setattr(
            QMessageBox, "question",
            lambda *_a, **_kw: QMessageBox.StandardButton.Yes,
        )
        monkeypatch.setattr(backup, "revert_step", lambda _sid: True)
        dlg._detail.setCurrentCell(0, 0)
        dlg._revert_selected_step()
        QThreadPool.globalInstance().waitForDone(3000)
        QCoreApplication.processEvents()
        assert "reverted" in dlg._status_lbl.text().lower()

        dlg._table.setCurrentCell(0, 0)
        fake_res = SimpleNamespace(success=True, partial=False, failed_steps=[], errors=[])
        monkeypatch.setattr(backup, "restore_point", lambda _rid: fake_res)
        dlg._restore_selected()
        QThreadPool.globalInstance().waitForDone(3000)
        QCoreApplication.processEvents()
        assert "successful" in dlg._status_lbl.text().lower()
    finally:
        backup.close()
