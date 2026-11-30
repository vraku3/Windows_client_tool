"""Active Remote Sessions, 3rd-Party Remote Apps / VPN-Mesh Detector, and
Remote Authentication History tab for Remote Tools.

Follows WinClientTool QSS objectName roles strictly (zero inline setStyleSheet).
"""
from __future__ import annotations

import logging
from typing import Any, Dict, List, Optional, Tuple

from PyQt6.QtCore import Qt, QThreadPool
from PyQt6.QtGui import QColor
from PyQt6.QtWidgets import (
    QComboBox,
    QFrame,
    QHBoxLayout,
    QHeaderView,
    QInputDialog,
    QLabel,
    QMessageBox,
    QProgressBar,
    QPushButton,
    QTableWidget,
    QTableWidgetItem,
    QTabWidget,
    QVBoxLayout,
    QWidget,
)

from core.semantic_colors import chrome, semantic
from core.table_ui import center_header, centered_item, set_role
from core.widget_life import widget_is_valid
from core.worker import Worker
from modules.remote_tools import sessions_audit as sa

logger = logging.getLogger(__name__)


class SessionsAuditTab(QWidget):
    """UI tab showing active remote sessions, 3rd-party remote apps / VPNs, and auth history."""

    def __init__(self, parent: Optional[QWidget] = None) -> None:
        super().__init__(parent)
        self.loaded: bool = False
        self._workers: List[Worker] = []
        self._sessions: List[sa.ActiveSession] = []
        self._apps: List[sa.ThirdPartyRemoteApp] = []
        self._vpns: List[sa.VpnMeshInterface] = []
        self._auth_entries: List[sa.AuthLogEntry] = []

        self._build_ui()

    # ------------------------------------------------------------------
    # UI Construction (zero inline setStyleSheet calls)
    # ------------------------------------------------------------------

    def _build_ui(self) -> None:
        root = QVBoxLayout(self)
        root.setContentsMargins(4, 6, 4, 4)
        root.setSpacing(8)

        # 1. Top toolbar
        bar = QFrame(self)
        bar.setObjectName("secCategoryBar")
        bar.setFrameShape(QFrame.Shape.NoFrame)
        bar_lay = QHBoxLayout(bar)
        bar_lay.setContentsMargins(10, 6, 10, 6)
        bar_lay.setSpacing(8)

        self._refresh_btn = QPushButton("Refresh Audit", bar)
        self._refresh_btn.setObjectName("secPrimaryBtn")
        self._refresh_btn.clicked.connect(self.load)
        bar_lay.addWidget(self._refresh_btn)

        self._status_lbl = QLabel("Click Refresh Audit to inspect sessions, remote apps, and login history.", bar)
        set_role(self._status_lbl, "muted")
        self._status_lbl.setWordWrap(True)
        bar_lay.addWidget(self._status_lbl, 1)

        root.addWidget(bar)

        self._progress = QProgressBar(self)
        self._progress.setFixedHeight(3)
        self._progress.setRange(0, 0)
        self._progress.hide()
        root.addWidget(self._progress)

        # 2. KPI tiles row
        kpi_row = QHBoxLayout()
        kpi_row.setSpacing(10)

        def _make_kpi(caption: str) -> Tuple[QFrame, QLabel]:
            tile = QFrame(self)
            tile.setObjectName("secKpiTile")
            tile.setFrameShape(QFrame.Shape.NoFrame)
            v = QVBoxLayout(tile)
            v.setContentsMargins(14, 10, 14, 10)
            v.setSpacing(4)
            cap = QLabel(caption, tile)
            cap.setObjectName("secKpiLabel")
            val = QLabel("—", tile)
            val.setObjectName("secKpiValue")
            val.setWordWrap(True)
            v.addWidget(cap)
            v.addWidget(val)
            return tile, val

        t_sess, self._kpi_sessions = _make_kpi("Active Sessions")
        t_apps, self._kpi_apps = _make_kpi("3rd-Party Remote Apps")
        t_vpn, self._kpi_vpn = _make_kpi("VPN / Mesh IPs")
        kpi_row.addWidget(t_sess, 1)
        kpi_row.addWidget(t_apps, 1)
        kpi_row.addWidget(t_vpn, 1)
        root.addLayout(kpi_row)

        # 3. Sub-tabs for the three audit views
        self._subtabs = QTabWidget(self)
        self._subtabs.addTab(self._build_sessions_page(), "Active Sessions")
        self._subtabs.addTab(self._build_apps_vpn_page(), "3rd-Party Apps & VPN/Mesh")
        self._subtabs.addTab(self._build_history_page(), "Remote Login History (7d)")
        root.addWidget(self._subtabs, 1)

    def _configure_table(self, table: QTableWidget, headers: List[str], widths: List[int]) -> None:
        table.setColumnCount(len(headers))
        table.setHorizontalHeaderLabels(headers)
        table.verticalHeader().setVisible(False)
        table.setShowGrid(False)
        table.setAlternatingRowColors(True)
        table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        table.setSelectionMode(QTableWidget.SelectionMode.SingleSelection)
        center_header(table)
        hh = table.horizontalHeader()
        for col, width in enumerate(widths):
            mode = (
                QHeaderView.ResizeMode.Stretch
                if col == len(widths) - 1
                else QHeaderView.ResizeMode.Interactive
            )
            hh.setSectionResizeMode(col, mode)
            if col < len(widths) - 1:
                table.setColumnWidth(col, width)

    def _build_sessions_page(self) -> QWidget:
        page = QWidget(self)
        lay = QVBoxLayout(page)
        lay.setContentsMargins(4, 8, 4, 4)
        lay.setSpacing(8)

        card = QFrame(page)
        card.setObjectName("secPanelCard")
        card.setFrameShape(QFrame.Shape.NoFrame)
        card_lay = QVBoxLayout(card)
        card_lay.setContentsMargins(10, 8, 10, 8)
        card_lay.setSpacing(8)

        action_row = QHBoxLayout()
        action_row.setSpacing(8)
        title = QLabel("Active RDP, SSH, SMB & WinRM Sessions", card)
        title.setObjectName("secCardTitle")
        action_row.addWidget(title, 1)

        self._btn_disconnect = QPushButton("Disconnect", card)
        self._btn_disconnect.setObjectName("compactBtn")
        self._btn_disconnect.setEnabled(False)
        self._btn_disconnect.setToolTip("Disconnect the selected RDP session (keeps apps running).")
        self._btn_disconnect.clicked.connect(self._on_disconnect_clicked)

        self._btn_logoff = QPushButton("Logoff", card)
        self._btn_logoff.setObjectName("compactBtn")
        self._btn_logoff.setEnabled(False)
        self._btn_logoff.setToolTip("Force logoff the selected RDP session.")
        self._btn_logoff.clicked.connect(self._on_logoff_clicked)

        self._btn_msg = QPushButton("Send Message", card)
        self._btn_msg.setObjectName("compactBtn")
        self._btn_msg.setEnabled(False)
        self._btn_msg.setToolTip("Send a popup message to the selected RDP session via msg.exe.")
        self._btn_msg.clicked.connect(self._on_send_msg_clicked)

        action_row.addWidget(self._btn_disconnect)
        action_row.addWidget(self._btn_logoff)
        action_row.addWidget(self._btn_msg)
        card_lay.addLayout(action_row)

        self._sessions_table = QTableWidget(0, 6, card)
        self._configure_table(
            self._sessions_table,
            ["Type", "Session ID", "Username", "State", "Remote IP", "Detail"],
            [80, 110, 150, 110, 140, 260],
        )
        self._sessions_table.itemSelectionChanged.connect(self._update_session_buttons)
        card_lay.addWidget(self._sessions_table, 1)

        self._sessions_note = QLabel("", card)
        set_role(self._sessions_note, "muted")
        self._sessions_note.setWordWrap(True)
        self._sessions_note.hide()
        card_lay.addWidget(self._sessions_note)

        lay.addWidget(card, 1)
        return page

    def _build_apps_vpn_page(self) -> QWidget:
        page = QWidget(self)
        lay = QVBoxLayout(page)
        lay.setContentsMargins(4, 8, 4, 4)
        lay.setSpacing(8)

        # VPN / Mesh banner strip
        vpn_strip = QFrame(page)
        vpn_strip.setObjectName("secInfoStrip")
        vpn_strip.setFrameShape(QFrame.Shape.NoFrame)
        vpn_lay = QHBoxLayout(vpn_strip)
        vpn_lay.setContentsMargins(12, 8, 12, 8)
        vpn_lay.setSpacing(8)
        vpn_title = QLabel("VPN / Mesh Overlays:", vpn_strip)
        vpn_title.setObjectName("secCardTitle")
        self._vpn_banner_lbl = QLabel("Not scanned yet.", vpn_strip)
        set_role(self._vpn_banner_lbl, "muted")
        self._vpn_banner_lbl.setWordWrap(True)
        vpn_lay.addWidget(vpn_title)
        vpn_lay.addWidget(self._vpn_banner_lbl, 1)
        lay.addWidget(vpn_strip)

        # 3rd-party remote apps card
        card = QFrame(page)
        card.setObjectName("secPanelCard")
        card.setFrameShape(QFrame.Shape.NoFrame)
        card_lay = QVBoxLayout(card)
        card_lay.setContentsMargins(10, 8, 10, 8)
        card_lay.setSpacing(8)

        hdr = QHBoxLayout()
        hdr.setSpacing(8)
        title = QLabel("Detected 3rd-Party Remote Control, Game Streaming & VNC Apps", card)
        title.setObjectName("secCardTitle")
        hdr.addWidget(title, 1)

        self._btn_stop_app = QPushButton("Stop App", card)
        self._btn_stop_app.setObjectName("compactBtn")
        self._btn_stop_app.setEnabled(False)
        self._btn_stop_app.setToolTip("Stop the selected app's service and terminate its processes.")
        self._btn_stop_app.clicked.connect(lambda: self._on_stop_app_clicked(disable_service=False))

        self._btn_disable_svc = QPushButton("Stop & Disable Service", card)
        self._btn_disable_svc.setObjectName("compactBtn")
        self._btn_disable_svc.setEnabled(False)
        self._btn_disable_svc.setToolTip("Stop the selected app and set its Windows service start type to Disabled.")
        self._btn_disable_svc.clicked.connect(lambda: self._on_stop_app_clicked(disable_service=True))

        hdr.addWidget(self._btn_stop_app)
        hdr.addWidget(self._btn_disable_svc)
        card_lay.addLayout(hdr)

        self._apps_table = QTableWidget(0, 6, card)
        self._configure_table(
            self._apps_table,
            ["Application", "Category", "Status", "Service", "PIDs", "Listening Ports"],
            [180, 130, 100, 160, 130, 160],
        )
        self._apps_table.itemSelectionChanged.connect(self._update_app_buttons)
        card_lay.addWidget(self._apps_table, 1)

        lay.addWidget(card, 1)
        return page

    def _build_history_page(self) -> QWidget:
        page = QWidget(self)
        lay = QVBoxLayout(page)
        lay.setContentsMargins(4, 8, 4, 4)
        lay.setSpacing(8)

        card = QFrame(page)
        card.setObjectName("secPanelCard")
        card.setFrameShape(QFrame.Shape.NoFrame)
        card_lay = QVBoxLayout(card)
        card_lay.setContentsMargins(10, 8, 10, 8)
        card_lay.setSpacing(8)

        hdr = QHBoxLayout()
        hdr.setSpacing(8)
        title = QLabel("Remote Authentication Events (Last 7 Days)", card)
        title.setObjectName("secCardTitle")
        hdr.addWidget(title, 1)

        filter_lbl = QLabel("Outcome:", card)
        set_role(filter_lbl, "muted")
        self._outcome_filter = QComboBox(card)
        self._outcome_filter.addItems(["All", "Failed", "Success"])
        self._outcome_filter.currentTextChanged.connect(self._populate_history_table)
        hdr.addWidget(filter_lbl)
        hdr.addWidget(self._outcome_filter)
        card_lay.addLayout(hdr)

        self._history_table = QTableWidget(0, 7, card)
        self._configure_table(
            self._history_table,
            ["Timestamp", "Source", "Event ID", "Outcome", "User", "Remote IP", "Details"],
            [155, 85, 75, 85, 160, 130, 260],
        )
        card_lay.addWidget(self._history_table, 1)

        self._history_note = QLabel("", card)
        set_role(self._history_note, "muted")
        self._history_note.setWordWrap(True)
        self._history_note.hide()
        card_lay.addWidget(self._history_note)

        lay.addWidget(card, 1)
        return page

    # ------------------------------------------------------------------
    # Public Lifecycle API
    # ------------------------------------------------------------------

    def load(self) -> None:
        """Run a full background audit of sessions, 3rd-party apps, VPNs, and auth logs."""
        self.loaded = True
        self._refresh_btn.setEnabled(False)
        self._progress.show()
        self._status_lbl.setText("Scanning active sessions, 3rd-party remote apps, VPNs, and auth logs…")
        set_role(self._status_lbl, "statusInfo")

        def _work(worker: Worker) -> Dict[str, Any]:
            if worker.is_cancelled:
                return {}
            sessions, sess_errors = sa.list_active_sessions()
            if worker.is_cancelled:
                return {}
            apps = sa.detect_third_party_remote()
            if worker.is_cancelled:
                return {}
            vpns = sa.detect_vpn_mesh()
            if worker.is_cancelled:
                return {}
            auth_entries, auth_errors = sa.read_remote_auth_history(days=7, max_events=100)
            return {
                "sessions": sessions,
                "sess_errors": sess_errors,
                "apps": apps,
                "vpns": vpns,
                "auth_entries": auth_entries,
                "auth_errors": auth_errors,
            }

        w = Worker(_work)
        w.signals.result.connect(self._on_audit_result)
        w.signals.error.connect(self._on_audit_error)
        w.signals.finished.connect(self._on_audit_finished)
        self._workers.append(w)
        QThreadPool.globalInstance().start(w)

    def cancel_all(self) -> None:
        """Cancel all running background workers safely."""
        for w in self._workers:
            w.cancel()
        self._workers.clear()

    # ------------------------------------------------------------------
    # Worker Callbacks
    # ------------------------------------------------------------------

    def _on_audit_finished(self) -> None:
        if not widget_is_valid(self):
            return
        self._refresh_btn.setEnabled(True)
        self._progress.hide()

    def _on_audit_error(self, err: str) -> None:
        if not widget_is_valid(self):
            return
        self._status_lbl.setText(f"Audit failed: {err}")
        set_role(self._status_lbl, "statusError")

    def _on_audit_result(self, data: Dict[str, Any]) -> None:
        if not widget_is_valid(self) or not data:
            return

        self._sessions = data.get("sessions", [])
        sess_errors = data.get("sess_errors", [])
        self._apps = data.get("apps", [])
        self._vpns = data.get("vpns", [])
        self._auth_entries = data.get("auth_entries", [])
        auth_errors = data.get("auth_errors", [])

        # Update KPI tiles
        self._kpi_sessions.setText(str(len(self._sessions)))
        set_role(self._kpi_sessions, "statusWarning" if self._sessions else "statusSuccess")

        running_apps = sum(1 for a in self._apps if a.running)
        self._kpi_apps.setText(f"{running_apps} running / {len(self._apps)} detected")
        set_role(self._kpi_apps, "statusWarning" if running_apps else "statusSuccess")

        vpn_ips = [ip for v in self._vpns for ip in v.ips]
        if vpn_ips:
            self._kpi_vpn.setText(", ".join(vpn_ips[:3]) + ("…" if len(vpn_ips) > 3 else ""))
            set_role(self._kpi_vpn, "statusInfo")
        elif self._vpns:
            self._kpi_vpn.setText(f"{len(self._vpns)} installed (no IP)")
            set_role(self._kpi_vpn, "muted")
        else:
            self._kpi_vpn.setText("None detected")
            set_role(self._kpi_vpn, "muted")

        # Populate sub-tables
        self._populate_sessions_table(sess_errors)
        self._populate_vpn_banner()
        self._populate_apps_table()
        self._populate_history_table(auth_errors=auth_errors)

        # Status summary
        failed_cnt = sum(1 for e in self._auth_entries if e.outcome == "Failed")
        self._status_lbl.setText(
            f"Audit complete: {len(self._sessions)} active session(s), "
            f"{len(self._apps)} 3rd-party app(s), {len(self._auth_entries)} auth event(s) "
            f"({failed_cnt} failed)."
        )
        set_role(self._status_lbl, "statusWarning" if failed_cnt > 0 else "statusSuccess")

    # ------------------------------------------------------------------
    # Table Population
    # ------------------------------------------------------------------

    def _populate_sessions_table(self, errors: List[str]) -> None:
        self._sessions_table.setRowCount(len(self._sessions))
        for r, s in enumerate(self._sessions):
            self._sessions_table.setItem(r, 0, centered_item(s.session_type))
            self._sessions_table.setItem(r, 1, centered_item(s.session_id))
            self._sessions_table.setItem(r, 2, centered_item(s.username or "-"))

            st_item = centered_item(s.state)
            if s.state.lower() in ("active", "established"):
                st_item.setForeground(QColor(semantic("warning")))
            else:
                st_item.setForeground(QColor(chrome("text_muted")))
            self._sessions_table.setItem(r, 3, st_item)

            self._sessions_table.setItem(r, 4, centered_item(s.remote_ip or "-"))
            detail_item = QTableWidgetItem(s.detail)
            detail_item.setToolTip(s.detail)
            self._sessions_table.setItem(r, 5, detail_item)

        if errors:
            self._sessions_note.setText("Notes: " + " | ".join(errors))
            set_role(self._sessions_note, "statusWarning")
            self._sessions_note.show()
        elif not self._sessions:
            self._sessions_note.setText("No active remote sessions detected.")
            set_role(self._sessions_note, "muted")
            self._sessions_note.show()
        else:
            self._sessions_note.hide()

        self._update_session_buttons()

    def _populate_vpn_banner(self) -> None:
        if not self._vpns:
            self._vpn_banner_lbl.setText("No VPN or mesh overlay interfaces (Tailscale, ZeroTier, WireGuard, NordVPN Meshnet, Hamachi) detected.")
            set_role(self._vpn_banner_lbl, "muted")
            return
        parts = []
        for v in self._vpns:
            ip_str = ", ".join(v.ips) if v.ips else "no IP"
            parts.append(f"{v.product} [{v.interface_name}: {v.status}, {ip_str}]")
        self._vpn_banner_lbl.setText("   •   ".join(parts))
        set_role(self._vpn_banner_lbl, "statusInfo")

    def _populate_apps_table(self) -> None:
        self._apps_table.setRowCount(len(self._apps))
        for r, app in enumerate(self._apps):
            self._apps_table.setItem(r, 0, QTableWidgetItem(app.name))
            self._apps_table.setItem(r, 1, centered_item(app.category))

            st_item = centered_item("Running" if app.running else "Stopped")
            st_item.setForeground(QColor(semantic("warning" if app.running else "success")))
            self._apps_table.setItem(r, 2, st_item)

            svc_txt = f"{app.service_name} ({app.service_status})" if app.service_name else "None"
            self._apps_table.setItem(r, 3, centered_item(svc_txt))
            pids_txt = ", ".join(str(p) for p in app.pids) if app.pids else "-"
            self._apps_table.setItem(r, 4, centered_item(pids_txt))
            ports_txt = ", ".join(str(p) for p in app.ports) if app.ports else "-"
            self._apps_table.setItem(r, 5, centered_item(ports_txt))

        self._update_app_buttons()

    def _populate_history_table(self, _filter_text: Optional[str] = None, auth_errors: Optional[List[str]] = None) -> None:
        selected = self._outcome_filter.currentText()
        filtered = [
            e for e in self._auth_entries
            if selected == "All" or e.outcome == selected
        ]
        self._history_table.setRowCount(len(filtered))
        for r, e in enumerate(filtered):
            self._history_table.setItem(r, 0, centered_item(e.timestamp))
            self._history_table.setItem(r, 1, centered_item(e.source))
            self._history_table.setItem(r, 2, centered_item(str(e.event_id)))

            out_item = centered_item(e.outcome)
            if e.outcome == "Failed":
                out_item.setForeground(QColor(semantic("error")))
            elif e.outcome == "Success":
                out_item.setForeground(QColor(semantic("success")))
            else:
                out_item.setForeground(QColor(semantic("info")))
            self._history_table.setItem(r, 3, out_item)

            self._history_table.setItem(r, 4, centered_item(e.user))
            self._history_table.setItem(r, 5, centered_item(e.remote_ip))
            msg_item = QTableWidgetItem(e.message)
            msg_item.setToolTip(e.message)
            self._history_table.setItem(r, 6, msg_item)

        if auth_errors is not None:
            if auth_errors:
                self._history_note.setText("Log notes: " + " | ".join(auth_errors))
                set_role(self._history_note, "statusWarning")
                self._history_note.show()
            elif not self._auth_entries:
                self._history_note.setText("No remote login events found in the last 7 days.")
                set_role(self._history_note, "muted")
                self._history_note.show()
            else:
                self._history_note.hide()

    # ------------------------------------------------------------------
    # Row Selection & Actions
    # ------------------------------------------------------------------

    def _selected_session(self) -> Optional[sa.ActiveSession]:
        rows = self._sessions_table.selectionModel().selectedRows() if self._sessions_table.selectionModel() else []
        if not rows:
            return None
        idx = rows[0].row()
        return self._sessions[idx] if 0 <= idx < len(self._sessions) else None

    def _update_session_buttons(self) -> None:
        sess = self._selected_session()
        is_rdp_sid = sess is not None and sess.session_type == "RDP" and sess.session_id.isdigit()
        self._btn_disconnect.setEnabled(is_rdp_sid)
        self._btn_logoff.setEnabled(is_rdp_sid)
        self._btn_msg.setEnabled(is_rdp_sid)

    def _run_session_action(self, label: str, fn) -> None:
        self._status_lbl.setText(f"{label}…")
        set_role(self._status_lbl, "statusInfo")

        w = Worker(lambda _w: fn())
        w.signals.result.connect(self._on_action_result)
        w.signals.error.connect(self._on_audit_error)
        self._workers.append(w)
        QThreadPool.globalInstance().start(w)

    def _on_action_result(self, res: Tuple[bool, str]) -> None:
        if not widget_is_valid(self):
            return
        ok, msg = res
        self._status_lbl.setText(msg)
        set_role(self._status_lbl, "statusSuccess" if ok else "statusError")
        if ok:
            self.load()

    def _on_disconnect_clicked(self) -> None:
        sess = self._selected_session()
        if not sess:
            return
        ans = QMessageBox.question(
            self,
            "Disconnect RDP Session",
            f"Disconnect session {sess.session_id} ({sess.username})?",
        )
        if ans == QMessageBox.StandardButton.Yes:
            self._run_session_action(
                f"Disconnecting session {sess.session_id}",
                lambda sid=sess.session_id: sa.disconnect_session(sid),
            )

    def _on_logoff_clicked(self) -> None:
        sess = self._selected_session()
        if not sess:
            return
        ans = QMessageBox.warning(
            self,
            "Logoff RDP Session",
            f"Force logoff session {sess.session_id} ({sess.username})?\nUnsaved work in that session will be lost.",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
        )
        if ans == QMessageBox.StandardButton.Yes:
            self._run_session_action(
                f"Logging off session {sess.session_id}",
                lambda sid=sess.session_id: sa.logoff_session(sid),
            )

    def _on_send_msg_clicked(self) -> None:
        sess = self._selected_session()
        if not sess:
            return
        text, ok = QInputDialog.getText(
            self,
            "Send Session Message",
            f"Message to send to session {sess.session_id} ({sess.username}):",
        )
        if ok and text.strip():
            self._run_session_action(
                f"Sending message to session {sess.session_id}",
                lambda sid=sess.session_id, body=text.strip(): sa.send_session_message(sid, body),
            )

    def _selected_app(self) -> Optional[sa.ThirdPartyRemoteApp]:
        rows = self._apps_table.selectionModel().selectedRows() if self._apps_table.selectionModel() else []
        if not rows:
            return None
        idx = rows[0].row()
        return self._apps[idx] if 0 <= idx < len(self._apps) else None

    def _update_app_buttons(self) -> None:
        app = self._selected_app()
        self._btn_stop_app.setEnabled(app is not None and app.running)
        self._btn_disable_svc.setEnabled(app is not None and bool(app.service_name))

    def _on_stop_app_clicked(self, disable_service: bool = False) -> None:
        app = self._selected_app()
        if not app:
            return
        verb = "Stop and disable service for" if disable_service else "Stop"
        ans = QMessageBox.question(
            self,
            "Stop 3rd-Party Remote App",
            f"{verb} {app.name}?",
        )
        if ans == QMessageBox.StandardButton.Yes:
            self._run_session_action(
                f"{verb} {app.name}",
                lambda target=app, dis=disable_service: sa.stop_remote_app(target, disable_service=dis),
            )
