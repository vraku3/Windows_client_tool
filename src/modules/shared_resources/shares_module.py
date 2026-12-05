import winreg
from PyQt6 import sip
from PyQt6.QtCore import QThreadPool
from typing import Callable, List, Dict, Optional

from PyQt6.QtWidgets import (
    QCheckBox, QComboBox, QDialog, QDialogButtonBox, QFileDialog, QFormLayout,
    QFrame, QHBoxLayout, QHeaderView, QInputDialog, QLabel, QLineEdit,
    QMessageBox, QPlainTextEdit, QProgressBar, QPushButton, QScrollArea,
    QSpinBox, QStackedWidget, QTableWidget, QTabWidget, QVBoxLayout, QWidget,
)
from PyQt6.QtGui import QColor
from ui.help.network_ui import explain_tabs, item_help, control_help
from core.semantic_colors import semantic
from core.base_module import BaseModule
from core.module_groups import ModuleGroup
from core.worker import Worker, retire
from core.table_ui import center_header, centered_item, fit_last, set_role
from core.widget_life import widget_is_valid
from ui.table_style import apply_table_style
from ui.empty_state import EmptyState
from ui.help.network_overview import add_glance, feature_card, unreadable
import logging
logger = logging.getLogger(__name__)


def _smb_data(need: str):
    """The shared SMB read, or an exception carrying WHY a section is missing.

    Raising is what makes the tab say "could not read: ..." instead of
    showing an empty table that reads as "no shares".
    """
    from modules.shared_resources import share_audit as sa
    data = sa.collect_cached(max_age=3.0)
    if data.fatal:
        raise RuntimeError(data.fatal)
    if getattr(data, need) is None:
        raise RuntimeError("Could not read %s: %s" % (need.replace("_", " "),
                                                      data.errors.get(need, "no answer")))
    return data


def get_shares() -> List[Dict]:
    from modules.shared_resources import share_audit as sa
    return sa.rows_shares(_smb_data("shares"))


def get_sessions() -> List[Dict]:
    data = _smb_data("sessions")
    return [{"Client": s.get("Client", ""), "User": s.get("User", ""),
             "Opens": str(s.get("Opens", 0)), "Connected (sec)": str(s.get("Seconds", 0)),
             "Idle (sec)": str(s.get("Idle", 0)), "Dialect": s.get("Dialect", "")}
            for s in data.sessions]


def get_open_files() -> List[Dict]:
    data = _smb_data("open_files")
    return [{"Client": f.get("Client", ""), "User": f.get("User", ""), "Path": f.get("Path", "")}
            for f in data.open_files]


def get_exposure() -> List[Dict]:
    """Findings first (most severe first); the settings behind them last."""
    from modules.shared_resources import share_audit as sa
    data = sa.collect_cached(max_age=3.0)
    rows = [{"Severity": 'UNKNOWN' if f.key.startswith('unreadable') else f.severity.upper(),
             "Finding": f.title, "Detail": f.detail}
            for f in sa.audit(data)]
    if not data.fatal and not rows:
        rows.append({"Severity": "OK", "Finding": "No SMB exposure findings", "Detail": ""})
    srv, cli = data.server, data.client
    if srv:
        rows.append({"Severity": "SETTING", "Finding": "SMB server",
                     "Detail": "SMB1 %s, SMB2 %s, signing required %s, encryption required %s, "
                               "unencrypted access rejected %s" % tuple(
                         "on" if srv.get(k) else "off" for k in
                         ("Smb1", "Smb2", "RequireSigning", "Encrypt", "RejectUnencrypted"))})
    if cli:
        rows.append({"Severity": "SETTING", "Finding": "SMB client",
                     "Detail": "signing required %s, insecure guest logons %s" % (
                         "yes" if cli.get("RequireSigning") else "no",
                         "allowed" if cli.get("InsecureGuest") else "blocked")})
    return rows


def get_mapped_drives() -> List[Dict]:
    drives = []
    # Try winreg HKCU\Network
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, "Network") as k:
            i = 0
            while True:
                try:
                    drive = winreg.EnumKey(k, i)
                    with winreg.OpenKey(k, drive) as dk:
                        try:
                            remote, _ = winreg.QueryValueEx(dk, "RemotePath")
                        except OSError:
                            remote = ""
                        try:
                            conn_type, _ = winreg.QueryValueEx(dk, "ConnectionType")
                            type_str = "Persistent" if conn_type == 1 else "Session"
                        except OSError:
                            type_str = ""
                    drives.append({
                        "Drive": f"{drive}:",
                        "Remote Path": remote,
                        "Status": "Connected",
                        "Type": type_str,
                    })
                    i += 1
                except OSError:
                    # OSError here is how winreg says the enumeration is
                    # finished. Control flow, not a failure.
                    logger.debug("get_mapped_drives: registry enumeration finished", exc_info=True)
                    break
    except OSError:
        logger.debug("Ignored OSError", exc_info=True)
    # Also try win32wnet if available
    try:
        import win32wnet
        import win32netcon
        resource = win32wnet.WNetOpenEnum(win32netcon.RESOURCE_CONNECTED,
                                          win32netcon.RESOURCETYPE_DISK, 0, None)
        while True:
            result = win32wnet.WNetEnumResource(resource, 64)
            if not result:
                break
            for r in result:
                name = r.lpLocalName or ""
                remote = r.lpRemoteName or ""
                if name and not any(d["Drive"] == name for d in drives):
                    drives.append({
                        "Drive": name,
                        "Remote Path": remote,
                        "Status": "Connected",
                        "Type": "Network",
                    })
        win32wnet.WNetCloseEnum(resource)
    except Exception:
        logger.warning("Ignored Exception", exc_info=True)
    return drives


def _make_table(columns) -> QTableWidget:
    t = QTableWidget(0, len(columns))
    t.setHorizontalHeaderLabels(columns)
    for c in range(len(columns)):
        t.horizontalHeader().setSectionResizeMode(c, QHeaderView.ResizeMode.Interactive)
        t.setColumnWidth(c, 260 if c == 0 or c == len(columns) - 1 else 130)
    center_header(t)
    t.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
    t.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
    apply_table_style(t, numeric_columns=[i for i, c in enumerate(columns)
                                         if c in ('Users', 'Opens', 'Connected (sec)', 'Idle (sec)')])
    return t


def _fill_table(table: QTableWidget, rows: List[Dict], columns: List[str]):
    table.setRowCount(len(rows))
    for r, row in enumerate(rows):
        for c, col in enumerate(columns):
            val_str = str(row.get(col, ""))
            item = centered_item(val_str)
            if col == "Severity":
                sev = val_str.lower()
                if sev in ("high", "error"):
                    item.setForeground(QColor(semantic("error")))
                elif sev in ("medium", "warning"):
                    item.setForeground(QColor(semantic("warning")))
                elif sev in ("low", "ok"):
                    item.setForeground(QColor(semantic("success")))
                elif sev == "info":
                    item.setForeground(QColor(semantic("info")))
            elif col == "Encrypted":
                if val_str.lower() in ("yes", "true", "on"):
                    item.setText("🔒 " + val_str)
                    item.setForeground(QColor(semantic("success")))
                elif val_str.lower() in ("no", "false", "off"):
                    item.setText("⚠️ " + val_str)
                    item.setForeground(QColor(semantic("warning")))
            elif col == "Status":
                if val_str.lower() in ("connected", "ok", "active"):
                    item.setText("🟢 " + val_str)
                    item.setForeground(QColor(semantic("success")))
                elif val_str.lower() in ("disconnected", "error", "unavailable"):
                    item.setText("⛔ " + val_str)
                    item.setForeground(QColor(semantic("error")))
            table.setItem(r, c, item_help(item, table, c))

class _RefreshTab(QWidget):
    def __init__(self, loader_fn, columns, thread_pool, parent=None):
        super().__init__(parent)
        self._loader = loader_fn
        self._columns = columns
        self._thread_pool = thread_pool
        self._worker: Optional[Worker] = None
        self._scanning = False
        self._loaded = False
        self._workers = []
        self._all_rows: List[Dict] = []
        layout = QVBoxLayout(self)
        self._glance = add_glance(layout, self._summary_specs())
        toolbar = QHBoxLayout()
        self._refresh_btn = QPushButton("Refresh")
        self._search = QLineEdit()
        self._search.setObjectName("share_search")
        self._search.setPlaceholderText("Filter rows...")
        self._search.setMaximumWidth(200)
        control_help(self._search, "share_search")
        self._search.textChanged.connect(self._apply_filter)
        self._status = QLabel("Click Refresh to load.")
        self._progress = QProgressBar()
        self._progress.setRange(0, 0)
        self._progress.setFixedHeight(4)
        self._progress.hide()
        toolbar.addWidget(self._refresh_btn)
        toolbar.addWidget(self._search)
        toolbar.addStretch()
        toolbar.addWidget(self._status)
        layout.addLayout(toolbar)
        layout.addWidget(self._progress)
        self._table = _make_table(columns)
        self._content = QStackedWidget()
        self._content.addWidget(self._table)
        self._empty = EmptyState('folder', 'No resources to show',
                                 'Refresh reads this section from Windows without changing it.', 'Refresh')
        self._empty.action_triggered.connect(self.refresh)
        self._content.addWidget(self._empty)
        self._cards = QScrollArea()
        self._cards.setWidgetResizable(True)
        self._cards.setToolTip('Resource cards. Every field comes from the current Windows read.')
        self._content.addWidget(self._cards)
        self._content.setCurrentWidget(self._empty)
        layout.addWidget(self._content, 1)
        self._refresh_btn.clicked.connect(self._load)

    def _summary_specs(self):
        if 'Severity' in self._columns:
            extras = [('attention', 'Need attention'), ('unknown', 'Could not read')]
        elif 'Encrypted' in self._columns:
            extras = [('encrypted', 'Encrypted shares'), ('users', 'Share connections')]
        elif 'Client' in self._columns:
            extras = [('clients', 'Clients'), ('users', 'Users')]
        else:
            extras = [('persistent', 'Persistent mappings'), ('network', 'Network mappings')]
        caption = ('Findings and settings' if 'Severity' in self._columns else 'Shares' if 'Name' in self._columns
                   else 'Sessions' if 'Opens' in self._columns else 'Open files' if 'Client' in self._columns else 'Mapped drives')
        return [('items', caption, 'info', 'Number of rows returned by the current section read.')] + [
            (key, label, 'warning' if key in ('attention', 'unknown') else 'info',
             label + ' reported by this read. An unavailable section is unknown, never zero.') for key, label in extras]

    def refresh(self) -> None:
        """Trigger a background refresh. Idempotent."""
        if self._scanning:
            return
        self._load()

    def _load(self):
        if self._scanning:
            return
        self._scanning = True
        self._refresh_btn.setEnabled(False)
        self._status.setText("Loading...")
        unreadable(self._glance, 'Reading this section from Windows')
        self._empty.set_variant('loading')
        self._empty.action_button.setEnabled(False)
        self._content.setCurrentWidget(self._empty)
        self._progress.show()
        loader = self._loader
        worker = Worker(lambda _w: loader())
        self._worker = worker
        def on_result(rows):
            if not sip.isdeleted(self) and self._worker is worker:
                self._show_rows(rows)
        def on_error(err):
            if not sip.isdeleted(self) and self._worker is worker:
                self._show_error(str(err))
        worker.signals.result.connect(on_result)
        worker.signals.error.connect(on_error)
        worker.signals.cancelled.connect(lambda: self.cancel_all() if not sip.isdeleted(self) and self._worker is worker else None)
        worker.signals.finished.connect(lambda: self._workers.remove(worker) if worker in self._workers else None)
        self._workers.append(worker)
        self._thread_pool.start(worker)

    def _finish_read(self):
        self._scanning = False
        self._refresh_btn.setEnabled(True)
        self._progress.hide()
        self._empty.action_button.setEnabled(True)

    def _apply_filter(self):
        query = self._search.text().strip().lower() if hasattr(self, "_search") else ""
        rows = getattr(self, "_all_rows", [])
        filtered = [
            r for r in rows
            if not query or any(query in str(v).lower() for v in r.values())
        ]
        _fill_table(self._table, filtered, self._columns)
        self._status.setText(f'{len(filtered)} / {len(self._all_rows)} item(s).' if query else f'{len(self._all_rows)} item(s).')
        self._content.setCurrentWidget(self._table if filtered else self._empty)

    def _show_rows(self, rows):
        self._finish_read()
        self._loaded = True
        self._all_rows = rows
        self._apply_filter()
        values = {'items': len(rows), 'clients': len({r.get('Client') for r in rows if r.get('Client')}),
                  'users': len({r.get('User') for r in rows if r.get('User')}),
                  'attention': sum(r.get('Severity', '').lower() in ('high', 'medium', 'error', 'warning') for r in rows),
                  'unknown': sum(r.get('Severity', '').lower() == 'unknown' for r in rows),
                  'encrypted': sum(str(r.get('Encrypted', '')).lower() in ('yes', 'true', 'on') for r in rows),
                  'persistent': sum(r.get('Type') == 'Persistent' for r in rows),
                  'network': sum(r.get('Type') == 'Network' for r in rows)}
        if 'Users' in self._columns:
            counts = [str(r.get('Users', '')) for r in rows]
            values['users'] = sum(int(v) for v in counts) if all(v.isdigit() for v in counts) else None
        for key, tile in self._glance.items():
            tile.set(values[key], 'Current section', reason='Windows did not report a numeric user count')
        self._empty.set_variant('empty')
        self._content.setCurrentWidget(self._table if rows else self._empty)
        if 0 < len(rows) <= 6:
            self._show_cards(rows)

    def _show_cards(self, rows):
        page = QWidget()
        layout = QVBoxLayout(page)
        for row in rows:
            exposure = 'Severity' in self._columns
            title = str(row.get('Finding' if exposure else self._columns[0], 'Resource'))
            detail = (str(row.get('Detail', '')) if exposure else
                      '\n'.join(f'{column}: {row.get(column, "")}' for column in self._columns[1:]))
            severity = str(row.get('Severity', '')).lower()
            role = 'statusError' if severity in ('high', 'error') else 'statusWarning' if severity in ('unknown', 'medium', 'warning') else 'statusInfo'
            layout.addWidget(feature_card(title, detail, status=str(row.get('Severity', '')), role=role))
        layout.addStretch()
        old = self._cards.takeWidget()
        if old is not None:
            old.deleteLater()
        self._cards.setWidget(page)
        self._content.setCurrentWidget(self._cards)

    def _show_error(self, err):
        self._finish_read()
        self._status.setText(f'Could not read: {err}')
        unreadable(self._glance, str(err))
        self._empty.set_variant('error', reason=str(err))
        self._content.setCurrentWidget(self._empty)
        logger.warning('Shared resources read failed: %s', err)

    def cancel_all(self) -> None:
        was_scanning = self._scanning
        self._worker = None
        retire(self._workers)
        self._finish_read()
        if was_scanning or self._empty.variant == 'loading':
            self._loaded = False
            self._empty.set_variant('empty', reason='Read cancelled. Refresh to read this section again.')
            unreadable(self._glance, 'Read cancelled')


class _CreateShareDialog(QDialog):
    """Dialog to collect parameters for smb_actions.create_local_share."""

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setWindowTitle("Create Local SMB Share")
        self.setMinimumWidth(440)

        layout = QVBoxLayout(self)
        form = QFormLayout()

        self._name = QLineEdit()
        self._name.setPlaceholderText("e.g. Media")
        form.addRow("Share Name:", self._name)

        path_row = QHBoxLayout()
        self._path = QLineEdit()
        self._path.setPlaceholderText(r"e.g. D:\Media")
        browse_btn = QPushButton("Browse…")
        browse_btn.setObjectName("compactBtn")
        browse_btn.clicked.connect(self._browse_folder)
        path_row.addWidget(self._path, 1)
        path_row.addWidget(browse_btn)
        form.addRow("Local Folder:", path_row)

        self._read_users = QLineEdit()
        self._read_users.setPlaceholderText("Comma-separated, e.g. Guests, Alice (optional)")
        form.addRow("Read Users:", self._read_users)

        self._full_users = QLineEdit()
        self._full_users.setPlaceholderText("Comma-separated, e.g. Administrators (optional)")
        form.addRow("Full Control Users:", self._full_users)

        self._remark = QLineEdit()
        self._remark.setPlaceholderText("Optional share description")
        form.addRow("Remark:", self._remark)

        layout.addLayout(form)

        buttons = QDialogButtonBox(
            QDialogButtonBox.StandardButton.Ok | QDialogButtonBox.StandardButton.Cancel
        )
        buttons.accepted.connect(self.accept)
        buttons.rejected.connect(self.reject)
        layout.addWidget(buttons)

    def _browse_folder(self) -> None:
        folder = QFileDialog.getExistingDirectory(self, "Select Folder to Share")
        if folder:
            self._path.setText(folder)

    def values(self):
        read_list = [u.strip() for u in self._read_users.text().split(",") if u.strip()]
        full_list = [u.strip() for u in self._full_users.text().split(",") if u.strip()]
        return (
            self._name.text().strip(),
            self._path.text().strip(),
            read_list,
            full_list,
            self._remark.text().strip(),
        )


class _MapDriveDialog(QDialog):
    """Dialog to collect parameters for smb_actions.map_network_drive."""

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setWindowTitle("Map Network Drive")
        self.setMinimumWidth(440)

        layout = QVBoxLayout(self)
        form = QFormLayout()

        self._letter = QComboBox()
        for code in range(ord("Z"), ord("C"), -1):
            self._letter.addItem(f"{chr(code)}:")
        form.addRow("Drive Letter:", self._letter)

        self._unc = QLineEdit()
        self._unc.setPlaceholderText(r"\\server\share")
        form.addRow("UNC Path:", self._unc)

        self._username = QLineEdit()
        self._username.setPlaceholderText(r"Optional (e.g. server\user)")
        form.addRow("Username:", self._username)

        self._password = QLineEdit()
        self._password.setEchoMode(QLineEdit.EchoMode.Password)
        self._password.setPlaceholderText("Optional")
        form.addRow("Password:", self._password)

        self._persistent = QCheckBox("Reconnect at sign-in (persistent)")
        self._persistent.setChecked(True)
        form.addRow("", self._persistent)

        layout.addLayout(form)

        buttons = QDialogButtonBox(
            QDialogButtonBox.StandardButton.Ok | QDialogButtonBox.StandardButton.Cancel
        )
        buttons.accepted.connect(self.accept)
        buttons.rejected.connect(self.reject)
        layout.addWidget(buttons)

    def values(self):
        return (
            self._letter.currentText(),
            self._unc.text().strip(),
            self._username.text().strip(),
            self._password.text(),
            self._persistent.isChecked(),
        )


class _BenchmarkShareDialog(QDialog):
    """Dialog to pick a UNC/mapped folder and size for throughput benchmarking."""

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setWindowTitle("Benchmark Share Throughput")
        self.setMinimumWidth(440)

        layout = QVBoxLayout(self)
        form = QFormLayout()

        path_row = QHBoxLayout()
        self._target = QLineEdit()
        self._target.setPlaceholderText(r"\\server\share or Z:\folder")
        browse_btn = QPushButton("Browse…")
        browse_btn.setObjectName("compactBtn")
        browse_btn.clicked.connect(self._browse_folder)
        path_row.addWidget(self._target, 1)
        path_row.addWidget(browse_btn)
        form.addRow("Target Folder:", path_row)

        self._size_mb = QSpinBox()
        self._size_mb.setRange(1, 1024)
        self._size_mb.setValue(16)
        self._size_mb.setSuffix(" MB")
        form.addRow("Test File Size:", self._size_mb)

        layout.addLayout(form)

        note = QLabel("Writes and reads back a temporary file of random bytes, then removes it.")
        note.setWordWrap(True)
        set_role(note, "muted")
        layout.addWidget(note)

        buttons = QDialogButtonBox(
            QDialogButtonBox.StandardButton.Ok | QDialogButtonBox.StandardButton.Cancel
        )
        buttons.accepted.connect(self.accept)
        buttons.rejected.connect(self.reject)
        layout.addWidget(buttons)

    def _browse_folder(self) -> None:
        folder = QFileDialog.getExistingDirectory(self, "Select Mapped Drive or UNC Folder")
        if folder:
            self._target.setText(folder)

    def values(self):
        return self._target.text().strip(), int(self._size_mb.value())


class _SmbProActionsTab(QWidget):
    """SMB Pro Actions panel integrating modules.shared_resources.smb_actions."""

    def __init__(self, parent=None):
        super().__init__(parent)
        self._workers: List[Worker] = []
        self._loaded = False
        self._action_buttons: List[QPushButton] = []

        root = QVBoxLayout(self)

        # Status strip
        info_strip = QFrame()
        info_strip.setObjectName("secInfoStrip")
        strip_layout = QVBoxLayout(info_strip)
        self._status_label = QLabel("Ready. Choose an SMB action below.")
        set_role(self._status_label, "statusInfo")
        self._status_label.setWordWrap(True)
        self._progress = QProgressBar()
        self._progress.setRange(0, 0)
        self._progress.setFixedHeight(4)
        self._progress.hide()
        strip_layout.addWidget(self._status_label)
        strip_layout.addWidget(self._progress)
        root.addWidget(info_strip)

        # Scrollable cards area
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        body = QWidget()
        body_layout = QVBoxLayout(body)

        # 1. Local Shares & Hardening
        shares_card = QFrame()
        shares_card.setObjectName("secPanelCard")
        shares_layout = QVBoxLayout(shares_card)
        shares_title = QLabel("Local Shares & SMB Hardening")
        shares_title.setObjectName("secCardTitle")
        shares_layout.addWidget(shares_title)

        shares_bar = QFrame()
        shares_bar.setObjectName("secCategoryBar")
        shares_bar_layout = QHBoxLayout(shares_bar)
        self._create_share_btn = QPushButton("Create Share…")
        self._create_share_btn.setObjectName("secPrimaryBtn")
        self._create_share_btn.clicked.connect(self._on_create_share)
        self._delete_share_btn = QPushButton("Delete Share…")
        self._delete_share_btn.setObjectName("compactBtn")
        self._delete_share_btn.clicked.connect(self._on_delete_share)
        self._harden_smb_btn = QPushButton("Harden SMB")
        self._harden_smb_btn.setObjectName("compactBtn")
        self._harden_smb_btn.clicked.connect(self._on_harden_smb)
        shares_bar_layout.addWidget(self._create_share_btn)
        shares_bar_layout.addWidget(self._delete_share_btn)
        shares_bar_layout.addWidget(self._harden_smb_btn)
        shares_bar_layout.addStretch()
        shares_layout.addWidget(shares_bar)
        body_layout.addWidget(shares_card)

        # 2. Mapped Network Drives
        drives_card = QFrame()
        drives_card.setObjectName("secPanelCard")
        drives_layout = QVBoxLayout(drives_card)
        drives_title = QLabel("Mapped Network Drives")
        drives_title.setObjectName("secCardTitle")
        drives_layout.addWidget(drives_title)

        drives_bar = QFrame()
        drives_bar.setObjectName("secCategoryBar")
        drives_bar_layout = QHBoxLayout(drives_bar)
        self._map_drive_btn = QPushButton("Map Drive…")
        self._map_drive_btn.setObjectName("secPrimaryBtn")
        self._map_drive_btn.clicked.connect(self._on_map_drive)
        self._disconnect_drive_btn = QPushButton("Disconnect Drive…")
        self._disconnect_drive_btn.setObjectName("compactBtn")
        self._disconnect_drive_btn.clicked.connect(self._on_disconnect_drive)
        drives_bar_layout.addWidget(self._map_drive_btn)
        drives_bar_layout.addWidget(self._disconnect_drive_btn)
        drives_bar_layout.addStretch()
        drives_layout.addWidget(drives_bar)
        body_layout.addWidget(drives_card)

        # 3. Network Discovery & SMB Multichannel
        tuning_card = QFrame()
        tuning_card.setObjectName("secPanelCard")
        tuning_layout = QVBoxLayout(tuning_card)
        tuning_title = QLabel("Network Discovery & SMB Multichannel")
        tuning_title.setObjectName("secCardTitle")
        tuning_layout.addWidget(tuning_title)

        self._mc_status_label = QLabel("SMB Multichannel / Compression: Not checked yet.")
        self._mc_status_label.setObjectName("mono")
        self._mc_status_label.setWordWrap(True)
        tuning_layout.addWidget(self._mc_status_label)

        tuning_bar = QFrame()
        tuning_bar.setObjectName("secCategoryBar")
        tuning_bar_layout = QHBoxLayout(tuning_bar)
        self._disc_on_btn = QPushButton("Network Discovery On")
        self._disc_on_btn.setObjectName("compactBtn")
        self._disc_on_btn.clicked.connect(lambda: self._on_toggle_discovery(True))
        self._disc_off_btn = QPushButton("Network Discovery Off")
        self._disc_off_btn.setObjectName("compactBtn")
        self._disc_off_btn.clicked.connect(lambda: self._on_toggle_discovery(False))
        self._mc_check_btn = QPushButton("Check Multichannel")
        self._mc_check_btn.setObjectName("compactBtn")
        self._mc_check_btn.clicked.connect(self._on_check_multichannel)
        self._mc_on_btn = QPushButton("SMB Multichannel On")
        self._mc_on_btn.setObjectName("compactBtn")
        self._mc_on_btn.clicked.connect(lambda: self._on_set_multichannel(True))
        self._mc_off_btn = QPushButton("SMB Multichannel Off")
        self._mc_off_btn.setObjectName("compactBtn")
        self._mc_off_btn.clicked.connect(lambda: self._on_set_multichannel(False))
        for btn in (
            self._disc_on_btn,
            self._disc_off_btn,
            self._mc_check_btn,
            self._mc_on_btn,
            self._mc_off_btn,
        ):
            tuning_bar_layout.addWidget(btn)
        tuning_bar_layout.addStretch()
        tuning_layout.addWidget(tuning_bar)
        body_layout.addWidget(tuning_card)

        # 4. Share Throughput Benchmark
        bench_card = QFrame()
        bench_card.setObjectName("secPanelCard")
        bench_layout = QVBoxLayout(bench_card)
        bench_title = QLabel("Share Throughput Benchmark")
        bench_title.setObjectName("secCardTitle")
        bench_layout.addWidget(bench_title)

        bench_bar = QFrame()
        bench_bar.setObjectName("secCategoryBar")
        bench_bar_layout = QHBoxLayout(bench_bar)
        self._bench_btn = QPushButton("Benchmark Share…")
        self._bench_btn.setObjectName("secPrimaryBtn")
        self._bench_btn.clicked.connect(self._on_benchmark_share)
        self._create_share_btn.setToolTip('Share a folder on the network. A dialog asks for the name, folder and who may read or change it. Administrator rights are required.')
        self._delete_share_btn.setToolTip('Stop sharing a folder, by share name. Asks first; the files on disk are not deleted.')
        self._harden_smb_btn.setToolTip('Turn off SMBv1, require signing and encryption, and refuse guest access. Asks first; old devices that only speak SMBv1 or guest access lose access.')
        self._map_drive_btn.setToolTip('Connect a drive letter to a network share. A dialog asks for the letter, the \\\\server\\share path and optional credentials.')
        self._disconnect_drive_btn.setToolTip('Disconnect a mapped drive letter. Files on the share are not touched.')
        self._disc_on_btn.setToolTip('Set the four Network Discovery services to Automatic and start them, so this PC sees and is seen in the Network folder.')
        self._disc_off_btn.setToolTip('Stop and disable the four Network Discovery services. Asks first.')
        self._mc_check_btn.setToolTip('Read the SMB Multichannel and compression settings. Changes nothing.')
        self._mc_on_btn.setToolTip("Turn SMB Multichannel on for this PC's SMB server and client (several network paths per connection). Administrator rights are required.")
        self._mc_off_btn.setToolTip("Turn SMB Multichannel off for this PC's SMB server and client. Administrator rights are required.")
        self._bench_btn.setToolTip('Write a temporary test file of random data to a folder you choose, read it back and report MB/s. The file is removed afterwards.')
        self._bench_result_label = QLabel("Write: — MB/s   |   Read: — MB/s")
        self._bench_result_label.setObjectName("mono")
        bench_bar_layout.addWidget(self._bench_btn)
        bench_bar_layout.addWidget(self._bench_result_label, 1)
        bench_layout.addWidget(bench_bar)
        body_layout.addWidget(bench_card)

        # 5. Output log
        log_card = QFrame()
        log_card.setObjectName("secPanelCard")
        log_layout = QVBoxLayout(log_card)
        log_title = QLabel("Action Output")
        log_title.setObjectName("secCardTitle")
        self._output = QPlainTextEdit()
        self._output.setObjectName("mono")
        self._output.setReadOnly(True)
        self._output.setMinimumHeight(110)
        log_layout.addWidget(log_title)
        log_layout.addWidget(self._output)
        body_layout.addWidget(log_card, 1)

        scroll.setWidget(body)
        root.addWidget(scroll, 1)

        self._action_buttons = [
            self._create_share_btn,
            self._delete_share_btn,
            self._harden_smb_btn,
            self._map_drive_btn,
            self._disconnect_drive_btn,
            self._disc_on_btn,
            self._disc_off_btn,
            self._mc_check_btn,
            self._mc_on_btn,
            self._mc_off_btn,
            self._bench_btn,
        ]

    def _load(self) -> None:
        if not self._loaded:
            self._loaded = True
            self._on_check_multichannel()

    def refresh(self) -> None:
        self._on_check_multichannel()

    def _set_busy(self, busy: bool) -> None:
        for btn in self._action_buttons:
            if widget_is_valid(btn):
                btn.setEnabled(not busy)
        if widget_is_valid(self._progress):
            if busy:
                self._progress.show()
            else:
                self._progress.hide()

    def _set_status(self, text: str, role: str = "statusInfo") -> None:
        if widget_is_valid(self._status_label):
            self._status_label.setText(text)
            set_role(self._status_label, role)

    def _append_log(self, heading: str, body: str = "") -> None:
        if not widget_is_valid(self._output):
            return
        self._output.appendPlainText(heading)
        if body:
            for line in body.splitlines():
                self._output.appendPlainText(f"  {line}")

    def _invalidate_audit_cache(self) -> None:
        try:
            from modules.shared_resources import share_audit as sa
            sa._cache["data"] = None
        except Exception:
            logger.debug("Could not invalidate share_audit cache", exc_info=True)

    def _start_worker(
        self,
        busy_label: str,
        fn: Callable,
        on_result: Callable,
    ) -> None:
        self._set_busy(True)
        self._set_status(busy_label, "statusInfo")

        def run(worker):
            if worker.is_cancelled:
                return None
            return fn()

        w = Worker(run)

        def handle_result(res):
            if not widget_is_valid(self) or w.is_cancelled:
                return
            self._set_busy(False)
            on_result(res)

        def handle_error(err):
            if not widget_is_valid(self) or w.is_cancelled:
                return
            self._set_busy(False)
            msg = str(err)
            self._set_status(f"Error: {msg}", "statusError")
            self._append_log(f"[ERROR] {busy_label}: {msg}")

        def handle_finished():
            if w in self._workers:
                self._workers.remove(w)
            if widget_is_valid(self) and not self._workers:
                self._set_busy(False)

        w.signals.result.connect(handle_result)
        w.signals.error.connect(handle_error)
        w.signals.finished.connect(handle_finished)
        self._workers.append(w)
        QThreadPool.globalInstance().start(w)

    def _handle_action_result(self, res, invalidate_cache: bool = False) -> None:
        if res is None:
            return
        if res.ok:
            if invalidate_cache:
                self._invalidate_audit_cache()
            self._set_status(res.message, "statusSuccess")
            self._append_log(f"[OK] {res.message}", res.details)
        else:
            self._set_status(res.message, "statusError")
            self._append_log(f"[FAILED] {res.message}", res.details)

    def _on_create_share(self) -> None:
        from modules.shared_resources import smb_actions
        dlg = _CreateShareDialog(self)
        if dlg.exec() != QDialog.DialogCode.Accepted:
            return
        name, path, read_users, full_users, remark = dlg.values()
        self._start_worker(
            f"Creating local share '{name}'…",
            lambda: smb_actions.create_local_share(
                name=name,
                path=path,
                read_users=read_users,
                full_users=full_users,
                remark=remark,
            ),
            lambda res: self._handle_action_result(res, invalidate_cache=True),
        )

    def _on_delete_share(self) -> None:
        from modules.shared_resources import smb_actions
        name, ok = QInputDialog.getText(
            self, "Delete Local SMB Share", "Share name to delete:"
        )
        if not ok or not name.strip():
            return
        share_name = name.strip()
        confirm = QMessageBox.question(
            self,
            "Confirm Delete Share",
            f"Stop sharing '{share_name}'? Files on disk will not be deleted.",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        )
        if confirm != QMessageBox.StandardButton.Yes:
            return
        self._start_worker(
            f"Deleting share '{share_name}'…",
            lambda: smb_actions.delete_local_share(share_name),
            lambda res: self._handle_action_result(res, invalidate_cache=True),
        )

    def _on_harden_smb(self) -> None:
        from modules.shared_resources import smb_actions
        confirm = QMessageBox.question(
            self,
            "Confirm SMB Hardening",
            "Apply recommended SMB security hardening?\n\n"
            "• Disable SMBv1 protocol\n"
            "• Require SMB signing\n"
            "• Enforce SMB encryption & reject unencrypted access\n"
            "• Disable insecure guest authentication\n\n"
            "Administrator privileges are required.",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        )
        if confirm != QMessageBox.StandardButton.Yes:
            return
        self._start_worker(
            "Hardening SMB server and client settings…",
            smb_actions.harden_smb_server,
            lambda res: self._handle_action_result(res, invalidate_cache=True),
        )

    def _on_map_drive(self) -> None:
        from modules.shared_resources import smb_actions
        dlg = _MapDriveDialog(self)
        if dlg.exec() != QDialog.DialogCode.Accepted:
            return
        letter, unc, user, password, persistent = dlg.values()
        self._start_worker(
            f"Mapping {letter} to {unc}…",
            lambda: smb_actions.map_network_drive(
                letter=letter,
                unc_path=unc,
                username=user,
                password=password,
                persistent=persistent,
            ),
            lambda res: self._handle_action_result(res, invalidate_cache=False),
        )

    def _on_disconnect_drive(self) -> None:
        from modules.shared_resources import smb_actions
        letter, ok = QInputDialog.getText(
            self, "Disconnect Network Drive", "Drive letter to disconnect (e.g. Z:):"
        )
        if not ok or not letter.strip():
            return
        drive = letter.strip()
        self._start_worker(
            f"Disconnecting network drive {drive}…",
            lambda: smb_actions.disconnect_network_drive(drive, force=True),
            lambda res: self._handle_action_result(res, invalidate_cache=False),
        )

    def _on_toggle_discovery(self, enable: bool) -> None:
        from modules.shared_resources import smb_actions
        verb = "Enabling" if enable else "Disabling"
        if not enable and QMessageBox.question(
                self, "Turn off Network Discovery",
                "Stop and DISABLE the four Network Discovery services (FDResPub, fdPHost, "
                "SSDPSRV, upnphost)?\n\nThis PC stops appearing in other PCs' Network folder "
                "and stops finding theirs. Network Discovery On sets them back to Automatic "
                "and starts them. Administrator rights are required.",
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                QMessageBox.StandardButton.No) != QMessageBox.StandardButton.Yes:
            return
        self._start_worker(
            f"{verb} Windows Network Discovery services…",
            lambda: smb_actions.toggle_network_discovery_services(enable),
            lambda res: self._handle_action_result(res, invalidate_cache=False),
        )

    def _on_check_multichannel(self) -> None:
        from modules.shared_resources import smb_actions

        def on_info(info):
            if not info:
                return
            if not info.get("ok"):
                err = info.get("error", "Unknown error")
                if widget_is_valid(self._mc_status_label):
                    self._mc_status_label.setText(f"SMB Multichannel / Compression: Unreadable ({err})")
                self._set_status(f"Could not query SMB Multichannel: {err}", "statusWarning")
                self._append_log(f"[WARN] SMB Multichannel check failed: {err}")
                return
            srv = "On" if info.get("server_multichannel") else "Off"
            cli = "On" if info.get("client_multichannel") else "Off"
            comp_val = info.get("compression_enabled")
            comp = "On" if comp_val is True else "Off" if comp_val is False else "Unknown"
            summary = f"Server Multichannel: {srv}   |   Client Multichannel: {cli}   |   Compression: {comp}"
            if widget_is_valid(self._mc_status_label):
                self._mc_status_label.setText(summary)
            self._set_status("Checked SMB Multichannel & Compression status.", "statusSuccess")
            self._append_log(f"[INFO] {summary}")

        self._start_worker(
            "Checking SMB Multichannel & Compression status…",
            smb_actions.get_smb_multichannel_and_compression,
            on_info,
        )

    def _on_set_multichannel(self, enable: bool) -> None:
        from modules.shared_resources import smb_actions
        verb = "Enabling" if enable else "Disabling"

        def on_done(res):
            self._handle_action_result(res, invalidate_cache=False)
            if res and res.ok:
                self._on_check_multichannel()

        self._start_worker(
            f"{verb} SMB Multichannel…",
            lambda: smb_actions.set_smb_multichannel(enable),
            on_done,
        )

    def _on_benchmark_share(self) -> None:
        from modules.shared_resources import smb_actions
        dlg = _BenchmarkShareDialog(self)
        if dlg.exec() != QDialog.DialogCode.Accepted:
            return
        target_dir, size_mb = dlg.values()

        def on_bench(result):
            if not result:
                return
            ok, metrics, msg = result
            if ok:
                w_mbps = metrics.get("write_mbps", 0.0)
                r_mbps = metrics.get("read_mbps", 0.0)
                sz = metrics.get("size_mb", size_mb)
                if widget_is_valid(self._bench_result_label):
                    self._bench_result_label.setText(
                        f"Write: {w_mbps:.2f} MB/s   |   Read: {r_mbps:.2f} MB/s   ({sz} MB)"
                    )
                self._set_status(f"Benchmark complete: {msg}", "statusSuccess")
                self._append_log(f"[BENCH] {target_dir} -> {msg}")
            else:
                self._set_status(msg, "statusError")
                self._append_log(f"[BENCH FAILED] {msg}")

        self._start_worker(
            f"Benchmarking {target_dir} ({size_mb} MB)…",
            lambda: smb_actions.benchmark_share_throughput(target_dir, size_mb=size_mb),
            on_bench,
        )

    def cancel_all(self) -> None:
        for w in list(self._workers):
            w.cancel()
        self._workers.clear()
        if widget_is_valid(self._progress):
            self._progress.hide()
        self._set_busy(False)


class SharesModule(BaseModule):
    name = "Shared Resources"
    icon = "📂"
    description = "Network shares, sessions, and mapped drives"
    requires_admin = False
    group = ModuleGroup.TOOLS

    def create_widget(self) -> QWidget:
        tabs = QTabWidget()
        tp = self.thread_pool
        tabs.addTab(
            _RefreshTab(get_exposure, ["Severity", "Finding", "Detail"], tp), "Exposure")
        tabs.addTab(
            _RefreshTab(get_shares, ["Name", "Kind", "Path", "Access", "Encrypted", "Users", "Comment"], tp),
            "Network Shares"
        )
        tabs.addTab(
            _RefreshTab(get_sessions, ["Client", "User", "Opens", "Connected (sec)", "Idle (sec)", "Dialect"], tp),
            "Connected Sessions"
        )
        tabs.addTab(_RefreshTab(get_open_files, ["Client", "User", "Path"], tp), "Open Files")
        tabs.addTab(
            _RefreshTab(get_mapped_drives, ["Drive", "Remote Path", "Status", "Type"], tp),
            "Mapped Drives"
        )
        self._pro_actions_tab = _SmbProActionsTab()
        tabs.addTab(self._pro_actions_tab, "SMB Pro Actions")
        self._shares_tabs = tabs
        tabs.currentChanged.connect(lambda _: self.on_activate())
        return explain_tabs(tabs, "shares")
    def on_start(self, app=None):
        self.app = app
    def on_stop(self) -> None:
        self.on_deactivate()
    def on_activate(self):
        if hasattr(self, "_shares_tabs"):
            tab = self._shares_tabs.currentWidget()
            if hasattr(tab, "_load") and not tab._loaded:
                tab._load()
    def on_deactivate(self) -> None:
        self.cancel_all_workers()
        if hasattr(self, "_shares_tabs"):
            for index in range(self._shares_tabs.count()):
                widget = self._shares_tabs.widget(index)
                if hasattr(widget, "cancel_all"):
                    widget.cancel_all()

    def refresh_data(self) -> None:
        if hasattr(self, "_shares_tabs"):
            tab = self._shares_tabs.currentWidget()
            if hasattr(tab, "refresh"):
                tab.refresh()

    def get_refresh_interval(self) -> Optional[int]:
        """Auto-refresh every 30 seconds."""
        return 30_000
