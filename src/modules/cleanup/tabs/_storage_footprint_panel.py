"""_StorageFootprintPanel — Hibernation (hiberfil.sys) & CompactOS panel."""
from __future__ import annotations

import logging
from PyQt6.QtCore import QThreadPool
from PyQt6.QtWidgets import (
    QComboBox, QHBoxLayout, QLabel, QMessageBox, QPushButton, QVBoxLayout, QWidget,
)

from core.admin_utils import is_admin
from core.long_op_pool import get_long_op_pool
from core.widget_life import widget_is_valid
from core.worker import Worker, retire
from modules.cleanup import cleanup_scanner as cs
from modules.cleanup.cleanup_scanner import storage_footprint as sf
from modules.cleanup.cleanup_scanner import vhdx_compact as vc

logger = logging.getLogger(__name__)


class _StorageFootprintPanel(QWidget):
    """Inspect and toggle Windows-managed system storage features.

    Lives under Large Items → 'Removed by Windows tools': shows exact
    hiberfil.sys size and CompactOS state with guarded powercfg/compact actions.
    """

    def __init__(self, parent=None, pool: QThreadPool = None):
        super().__init__(parent)
        self._pool = pool or get_long_op_pool()
        self._worker = None
        self._hiber = None
        self._compact = None
        self._vhdx_entries = []

        lay = QVBoxLayout(self)
        lay.setContentsMargins(0, 4, 0, 4)
        lay.setSpacing(6)

        hdr = QLabel("Windows storage features (Hibernation, CompactOS & WSL2 VHDX)")
        hdr.setObjectName("subheading")
        lay.addWidget(hdr)

        self._status_lbl = QLabel("Click Check storage features to inspect hiberfil.sys, CompactOS, and WSL2 VHDX disks.")
        self._status_lbl.setObjectName("muted")
        self._status_lbl.setWordWrap(True)
        lay.addWidget(self._status_lbl)

        row = QHBoxLayout()
        row.setSpacing(8)
        self._check_btn = QPushButton("Check storage features")
        self._check_btn.setToolTip(
            "Reads the hibernation file, CompactOS state and WSL2/Docker VHDX disks. "
            "Changes nothing.")
        self._check_btn.clicked.connect(self._refresh)
        self._hiber_btn = QPushButton("Disable Hibernation")
        self._hiber_btn.setEnabled(False)
        self._hiber_btn.setToolTip(
            "Runs powercfg /h off (or on) to reclaim or restore hiberfil.sys. "
            "Disabling hibernation also disables Fast Startup."
        )
        self._hiber_btn.clicked.connect(self._toggle_hiberfil)

        self._compact_btn = QPushButton("Enable CompactOS")
        self._compact_btn.setEnabled(False)
        self._compact_btn.setToolTip(
            "Runs compact /compactos:always (or never) to compress OS binaries "
            "and typically reclaim 2–4 GB on SSDs."
        )
        self._compact_btn.clicked.connect(self._toggle_compact)

        row.addWidget(self._check_btn)
        row.addWidget(self._hiber_btn)
        row.addWidget(self._compact_btn)
        row.addStretch()
        lay.addLayout(row)

        vhdx_row = QHBoxLayout()
        vhdx_row.setSpacing(8)
        self._vhdx_combo = QComboBox()
        self._vhdx_combo.setMinimumWidth(340)
        self._vhdx_combo.addItem("No WSL2 / Docker VHDX scanned yet", "")
        self._vhdx_combo.setToolTip(
            "WSL2 and Docker virtual disks found by Check storage features. "
            "Pick one to compact.")
        self._vhdx_combo.setEnabled(False)
        self._vhdx_btn = QPushButton("Compact VHDX…")
        self._vhdx_btn.setEnabled(False)
        self._vhdx_btn.setToolTip(
            "Shuts down WSL (`wsl --shutdown`) and compacts the selected VHDX "
            "read-only via diskpart to reclaim unused zeroed space without deleting data."
        )
        self._vhdx_btn.clicked.connect(self._compact_selected_vhdx)
        vhdx_row.addWidget(self._vhdx_combo, 1)
        vhdx_row.addWidget(self._vhdx_btn)
        vhdx_row.addStretch()
        lay.addLayout(vhdx_row)

    def _set_busy(self, busy: bool) -> None:
        self._check_btn.setEnabled(not busy)
        if busy:
            self._hiber_btn.setEnabled(False)
            self._compact_btn.setEnabled(False)
            self._vhdx_btn.setEnabled(False)

    def _refresh(self) -> None:
        self._set_busy(True)
        self._status_lbl.setText("Inspecting hiberfil.sys, CompactOS, and WSL2 VHDX disks…")

        def _run(_worker):
            return sf.query_hiberfil(), sf.query_compact_os(), vc.discover_vhdx_images()

        def _done(result):
            if not widget_is_valid(self) or self._worker is not worker_ref:
                return
            self._worker = None
            hiber, compact, vhdx_list = result
            self._hiber = hiber
            self._compact = compact
            self._vhdx_entries = vhdx_list
            self._render()

        def _err(msg: str):
            if not widget_is_valid(self) or self._worker is not worker_ref:
                return
            self._worker = None
            self._check_btn.setEnabled(True)
            self._status_lbl.setText(f"Could not inspect storage features: {msg}")

        worker_ref = Worker(_run)
        self._worker = worker_ref
        worker_ref.signals.result.connect(_done)
        worker_ref.signals.error.connect(_err)
        self._pool.start(worker_ref)

    def _render(self) -> None:
        self._check_btn.setEnabled(True)
        elevated = is_admin()
        parts = []
        if self._hiber is not None:
            if self._hiber.exists is True:
                parts.append(f"Hibernation: Active (hiberfil.sys = {cs.format_size(self._hiber.size_bytes)})")
                self._hiber_btn.setText("Disable Hibernation")
                self._hiber_btn.setEnabled(elevated)
            elif self._hiber.exists is False:
                parts.append("Hibernation: Off (no hiberfil.sys)")
                self._hiber_btn.setText("Enable Hibernation")
                self._hiber_btn.setEnabled(elevated)
            else:
                parts.append(f"Hibernation: Unreadable ({self._hiber.reason})")
                self._hiber_btn.setEnabled(False)

        if self._compact is not None:
            if self._compact.compact is True:
                parts.append("CompactOS: Active (OS binaries compressed)")
                self._compact_btn.setText("Disable CompactOS")
                self._compact_btn.setEnabled(elevated)
            elif self._compact.compact is False:
                parts.append("CompactOS: Off (standard uncompressed OS binaries)")
                self._compact_btn.setText("Enable CompactOS")
                self._compact_btn.setEnabled(elevated)
            else:
                parts.append(f"CompactOS: {self._compact.summary} ({self._compact.reason})")
                self._compact_btn.setEnabled(False)

        self._vhdx_combo.clear()
        if self._vhdx_entries:
            total_vhdx = sum(e.size_bytes for e in self._vhdx_entries)
            parts.append(f"VHDX: {len(self._vhdx_entries)} image(s) ({cs.format_size(total_vhdx)})")
            for entry in self._vhdx_entries:
                label = f"[{entry.kind}] {cs.format_size(entry.size_bytes)} — {entry.path}"
                self._vhdx_combo.addItem(label, entry.path)
            self._vhdx_combo.setEnabled(True)
            self._vhdx_btn.setEnabled(elevated)
        else:
            self._vhdx_combo.addItem("No WSL2 / Docker VHDX images found", "")
            self._vhdx_combo.setEnabled(False)
            self._vhdx_btn.setEnabled(False)

        self._status_lbl.setText("  ·  ".join(parts))

    def _compact_selected_vhdx(self) -> None:
        path = self._vhdx_combo.currentData()
        if not path:
            return
        reply = QMessageBox.question(
            self, "Compact VHDX",
            f"This will run `wsl --shutdown` (stopping any running WSL distros) "
            f"and compact:\n\n{path}\n\nusing read-only diskpart compaction. "
            f"No files inside the virtual disk are deleted. Continue?",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        )
        if reply != QMessageBox.StandardButton.Yes:
            return

        def _do():
            res = vc.compact_vhdx(path, shutdown_wsl=True)
            if res.ok:
                return True, f"Compacted VHDX — reclaimed {cs.format_size(res.freed_bytes)}."
            return False, res.message

        self._run_action("Compacting VHDX (this may take a few minutes)…", _do)

    def _toggle_hiberfil(self) -> None:
        if self._hiber is None or self._hiber.exists is None:
            return
        enable = not self._hiber.exists
        action = "Enable" if enable else "Disable"
        extra = (
            f"This runs `powercfg /h off` and removes hiberfil.sys "
            f"({cs.format_size(self._hiber.size_bytes)}). Fast Startup and "
            f"Hibernate will be disabled until re-enabled."
            if not enable else
            "This runs `powercfg /h on` and recreates hiberfil.sys on the system drive."
        )
        reply = QMessageBox.question(
            self, f"{action} Hibernation", extra + "\n\nContinue?",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        )
        if reply != QMessageBox.StandardButton.Yes:
            return
        self._run_action(f"{action} hibernation…", lambda: sf.set_hiberfil(enable))

    def _toggle_compact(self) -> None:
        if self._compact is None or self._compact.compact is None:
            return
        enable = not self._compact.compact
        action = "Enable" if enable else "Disable"
        extra = (
            "This runs `compact /compactos:always` to compress Windows system binaries "
            "(typically reclaims 2–4 GB; takes several minutes)."
            if enable else
            "This runs `compact /compactos:never` to decompress Windows system binaries "
            "(uses 2–4 GB more disk space; takes several minutes)."
        )
        reply = QMessageBox.question(
            self, f"{action} CompactOS", extra + "\n\nContinue?",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        )
        if reply != QMessageBox.StandardButton.Yes:
            return
        self._run_action(f"{action} CompactOS…", lambda: sf.set_compact_os(enable))

    def _run_action(self, status_text: str, fn) -> None:
        self._set_busy(True)
        self._status_lbl.setText(status_text)

        def _run(_worker):
            return fn()

        def _done(result):
            if not widget_is_valid(self) or self._worker is not worker_ref:
                return
            self._worker = None
            ok, msg = result
            if not ok:
                QMessageBox.warning(self, "Windows storage features", msg)
            self._refresh()

        def _err(msg: str):
            if not widget_is_valid(self) or self._worker is not worker_ref:
                return
            self._worker = None
            self._check_btn.setEnabled(True)
            QMessageBox.warning(self, "Windows storage features", msg)

        worker_ref = Worker(_run)
        self._worker = worker_ref
        worker_ref.signals.result.connect(_done)
        worker_ref.signals.error.connect(_err)
        self._pool.start(worker_ref)

    def _cancel_all(self) -> None:
        if self._worker is not None:
            retire([self._worker])
            self._worker = None
