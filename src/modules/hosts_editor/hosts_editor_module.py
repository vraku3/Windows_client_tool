r"""Hosts File Editor — manage the hosts file the Windows DNS client reads.

Saves are lossless (comments and headers survive, and the file is written
back in the encoding it was read in), backed up first, verified by reading
the file back, and rolled back if the read-back disagrees. An absent hosts
file is "no overrides", and Save creates it. Which file is edited follows
Tcpip's DataBasePath, not a hard-coded System32 path. Unelevated, the tab
opens read-only: the file is world-readable and the DNS cross-check needs no
elevation. The models live in `hosts_analysis.py`, `hosts_file.py` and
`hosts_dns_check.py`, none of which import Qt.
"""
import logging
import os
import urllib.error
import urllib.request
from typing import Dict, List, Optional

from PyQt6.QtCore import Qt, QThreadPool
from PyQt6.QtGui import QColor
from PyQt6.QtWidgets import (
    QAbstractItemView, QCheckBox, QComboBox, QDialog, QFileDialog, QFrame,
    QHBoxLayout, QHeaderView, QLabel, QLineEdit, QListWidget, QListWidgetItem,
    QMessageBox, QPlainTextEdit, QPushButton, QStackedWidget, QTableWidget,
    QVBoxLayout, QWidget,
)

from core.admin_utils import is_admin
from ui.module_intro import module_intro
from ui.help.network_text import INTRO
from ui.help.network_ui import control_help, explain, item_help

from core.base_module import BaseModule
from core.confirm import confirm_destructive
from core.module_groups import ModuleGroup
from core.semantic_colors import semantic
from core.table_ui import center_header, centered_item, fit_table, set_role
from core.widget_life import widget_is_valid
from core.windows_utils import system32
from core.worker import Worker
from ui.empty_state import EmptyState
from ui.table_style import apply_table_style
from ui.help.network_overview import add_glance, unreadable
from modules.hosts_editor import hosts_analysis as ha
from modules.hosts_editor import hosts_blocklists as hb
from modules.hosts_editor import hosts_dns_check as dc
from modules.hosts_editor import hosts_file as hf

logger = logging.getLogger(__name__)

#: The default location. The file actually edited is `hf.hosts_location().path`,
#: which follows Tcpip\Parameters\DataBasePath.
HOSTS_PATH = os.path.join(system32(), "drivers", "etc", "hosts")


def backup_dir() -> str:
    return os.path.join(os.environ.get("APPDATA", os.path.expanduser("~")),
                        "WindowsTweaker", "hosts_backups")


_alive = widget_is_valid


# Pre-built telemetry blocklist
TELEMETRY_BLOCKLIST = [
    ("0.0.0.0", "vortex.data.microsoft.com", "Microsoft telemetry"),
    ("0.0.0.0", "settings-win.data.microsoft.com", "Microsoft settings sync"),
    ("0.0.0.0", "watson.telemetry.microsoft.com", "Microsoft Watson"),
    ("0.0.0.0", "telemetry.microsoft.com", "Microsoft telemetry"),
    ("0.0.0.0", "cdn-settings-win.data.microsoft.com", "Microsoft CDN"),
    ("0.0.0.0", "purchase-prod.adobe.com", "Adobe telemetry"),
    ("0.0.0.0", "ims-na1.adobelogin.com", "Adobe login"),
    ("0.0.0.0", "analytics.datoclick.com", "General analytics"),
    ("0.0.0.0", "stats.g.doubleclick.net", "Google Analytics"),
    ("0.0.0.0", "www.google-analytics.com", "Google Analytics"),
    ("0.0.0.0", "collector.google.com", "Google telemetry"),
    ("0.0.0.0", "display.ads.linkedin.com", "LinkedIn ads"),
    ("0.0.0.0", "pixel.facebook.com", "Facebook pixel"),
]

_SEV_RANK = {ha.SEV_HIGH: 0, ha.SEV_MEDIUM: 1, ha.SEV_LOW: 2, ha.SEV_INFO: 3}

#: Buttons that change the file or the table; disabled while read-only.
_EDIT_ACTIONS = (
    "Save", "Restore...", "Add Entry", "Delete Selected", "Import Blocklist",
    "Blocklists…", "0.0.0.0 ↔ 127.0.0.1",
)


class HostsEditorModule(BaseModule):
    name = "Hosts Editor"
    icon = "🌐"
    description = "Edit the Windows hosts file to block telemetry and manage DNS"
    group = ModuleGroup.TOOLS
    requires_admin = True
    read_only_unelevated = True

    def __init__(self):
        super().__init__()
        self._widget: QWidget = None
        self._orig_lines: List[ha.HostLine] = []
        self._modified = False
        self._loaded = False
        self._filling = False
        self._current_findings: list = []
        self._location = hf.HostsLocation(HOSTS_PATH, None, False)
        self._read = hf.HostsText("", False)
        self._dns_checks: List[dc.DnsCheck] = []
        self._buttons: Dict[str, QPushButton] = {}

    # -- seam so tests can pretend to be elevated --------------------------
    def _is_admin(self) -> bool:
        return is_admin()

    @property
    def hosts_path(self) -> str:
        return self._location.path

    def create_widget(self) -> QWidget:
        self._widget = QWidget()
        layout = QVBoxLayout(self._widget)
        layout.addWidget(module_intro(INTRO["hosts"]))
        layout.setContentsMargins(8, 8, 8, 8)
        self._glance = add_glance(layout, [
            ('entries', 'Entries', 'info', 'Override entries in the editor, including disabled entries and unsaved edits.'),
            ('active', 'Active', 'info', 'Enabled override entries in the editor. Save applies edits to Windows.'),
            ('blocked', 'Blocked names', 'warning', 'Unique enabled names mapped to 0.0.0.0, loopback or the IPv6 sink; localhost is excluded.'),
        ])
        layout.addLayout(self._build_toolbar())
        layout.addWidget(self._build_pro_toolbar())

        self._banner = QLabel("")
        self._banner.setWordWrap(True)
        set_role(self._banner, "statusWarning")
        self._banner.hide()
        layout.addWidget(self._banner)

        self._table = QTableWidget()
        self._table.setColumnCount(4)
        self._table.setHorizontalHeaderLabels(["Enabled", "IP Address", "Hostname(s)", "Comment"])
        for c in range(4):
            self._table.horizontalHeader().setSectionResizeMode(c, QHeaderView.ResizeMode.Interactive)
        self._table.setColumnWidth(0, 80)
        self._table.setColumnWidth(1, 140)
        self._table.setColumnWidth(2, 260)
        self._table.setColumnWidth(3, 260)
        center_header(self._table)
        self._table.setAlternatingRowColors(True)
        apply_table_style(self._table)
        self._table.itemChanged.connect(self._on_item_changed)
        self._content = QStackedWidget()
        self._content.addWidget(self._table)
        self._empty = EmptyState('network', 'No overrides',
                                 'Windows will resolve names normally. Add an entry to prepare a local override.', 'Add Entry')
        self._empty.action_triggered.connect(self._add_entry)
        self._content.addWidget(self._empty)
        layout.addWidget(self._content, 1)

        self._findings = QListWidget()
        self._findings.setMaximumHeight(150)
        self._findings.itemSelectionChanged.connect(self._select_finding_rows)
        layout.addWidget(self._findings)

        self._status = QLabel("")
        self._status.setWordWrap(True)
        set_role(self._status, "muted")
        layout.addWidget(self._status)
        return explain(self._widget, "hosts", intro=False)

    def _build_toolbar(self) -> QHBoxLayout:
        toolbar = QHBoxLayout()
        for text, tip, slot in (
            ("Save", "Back up, write, then read the file back to verify", self._save),
            ("Backup", "Copy the current hosts file to the backup folder", self._backup),
            ("Restore...", "Restore the hosts file from a backup", self._restore),
            ("Reload", "Discard edits and re-read the file", self._reload),
            ("Add Entry", "", self._add_entry),
            ("Delete Selected", "", self._delete_selected),
            ("Import Blocklist", "Import telemetry blocklist", self._import_blocklist),
            ("Check against DNS", "Ask the Windows DNS client what each override would resolve to "
                                  "WITHOUT the hosts file (Resolve-DnsName -NoHostsFile)", self._check_dns),
        ):
            b = QPushButton(text)
            if tip:
                b.setToolTip(tip)
            b.clicked.connect(slot)
            toolbar.addWidget(b)
            self._buttons[text] = b
        self._search_edit = QLineEdit()
        self._search_edit.setObjectName("hosts_search")
        self._search_edit.setPlaceholderText("Filter overrides...")
        self._search_edit.setMaximumWidth(200)
        self._search_edit.textChanged.connect(self._apply_table_filter)
        control_help(self._search_edit, "hosts_search")
        toolbar.addWidget(self._search_edit)
        toolbar.addStretch()
        return toolbar

    def _build_pro_toolbar(self) -> QFrame:
        bar = QFrame()
        bar.setObjectName("secCategoryBar")
        row = QHBoxLayout(bar)
        row.setContentsMargins(8, 4, 8, 4)
        row.setSpacing(6)

        title = QLabel("Pro Tools")
        title.setObjectName("secCardTitle")
        row.addWidget(title)

        for text, tip, slot in (
            ("Blocklists…",
             "Download and merge curated ad/tracker/malware blocklists (StevenBlack, OISD, HaGeZi, AdAway)",
             self._open_blocklists_dialog),
            ("Profiles…",
             "Save, preview unified diff, and switch between named hosts file profiles",
             self._open_profiles_dialog),
            ("Audit & Hijack Check",
             "Check current hosts entries for high-value domain hijacks, conflicts, duplicates, and invalid lines",
             self._open_audit_dialog),
            ("0.0.0.0 ↔ 127.0.0.1",
             "Normalize non-localhost block entries between 0.0.0.0 and 127.0.0.1",
             self._toggle_loopback_target),
        ):
            btn = QPushButton(text)
            btn.setObjectName("compactBtn")
            btn.setToolTip(tip)
            btn.clicked.connect(slot)
            row.addWidget(btn)
            self._buttons[text] = btn

        row.addStretch()
        return bar

    def _apply_table_filter(self) -> None:
        if self._table is None:
            return
        query = self._search_edit.text().strip().lower()
        for r in range(self._table.rowCount()):
            ip = self._cell(r, 1).lower()
            hosts = self._cell(r, 2).lower()
            comment = self._cell(r, 3).lower()
            match = not query or (query in ip or query in hosts or query in comment)
            self._table.setRowHidden(r, not match)

    def on_start(self, app) -> None:
        self.app = app

    def on_activate(self) -> None:
        # BaseModule.refresh_data falls back to on_activate, so the host's
        # auto-refresh timer reaches here — possibly before this tab has ever
        # been opened and its widget built.
        if self._widget is None:
            return
        if not self._loaded:
            self._loaded = True
            self._load()

    def _cancel_workers(self) -> None:
        for w in list(self._workers):
            if hasattr(w, "cancel"):
                w.cancel()
        self._workers.clear()
        self.cancel_all_workers()

    def on_deactivate(self) -> None:
        self._cancel_workers()

    def on_stop(self) -> None:
        self._cancel_workers()

    def get_status_info(self) -> str:
        rows = self._rows() if self._widget is not None else []
        enabled = sum(1 for r in rows if r["enabled"])
        return f"Hosts Editor — {enabled}/{len(rows)} entries active"

    # ── loading ─────────────────────────────────────────────────────────────

    def _load(self) -> None:
        self._location = hf.hosts_location()
        self._read = hf.read_hosts_text(self.hosts_path)
        self._dns_checks = []
        self._filling = True
        self._table.setRowCount(0)
        self._orig_lines = [] if self._read.error else ha.parse_hosts(self._read.text)
        for ln in ha.entries(self._orig_lines):
            self._add_row(ln.enabled, ln.ip, " ".join(ln.hosts), ln.comment, ln.index)
        self._filling = False
        self._modified = False
        self._apply_read_only()
        self._status.setText(self._describe_file())
        self._update_findings()

    def _update_glance(self) -> None:
        if self._read.error:
            unreadable(self._glance, self._read.error)
            self._empty.set_variant('error', reason=self._read.error)
            self._empty.action_button.setEnabled(False)
            self._content.setCurrentWidget(self._empty)
            return
        rows = self._rows()
        active = [r for r in rows if r['enabled']]
        blocked = {h.lower() for r in active if r['ip'] in ('0.0.0.0', '127.0.0.1', '::', '::1')
                   for h in r['hosts'] if h.lower() != 'localhost'}
        for key, value in [('entries', len(rows)), ('active', len(active)), ('blocked', len(blocked))]:
            self._glance[key].set(value, 'Unsaved edits' if self._modified else 'Current hosts file')
        self._empty.set_variant('empty')
        self._empty.action_button.setEnabled(not self._read_only_reason())
        self._empty.action_button.setToolTip(self._read_only_reason() or 'Prepare a new override; Save writes it to the hosts file.')
        self._content.setCurrentWidget(self._table if self._table.rowCount() else self._empty)

    def _describe_file(self) -> str:
        if self._read.error:
            return self._read.error
        if not self._read.exists:
            return ("No hosts file at %s. Windows treats that as no overrides; Save creates it."
                    % self.hosts_path)
        n = len(ha.entries(self._orig_lines))
        return ("%s: %d entries; %d other line(s) (comments) are preserved on save. Encoding %s."
                % (self.hosts_path, n, len(self._orig_lines) - n, self._read.describe()))

    def _read_only_reason(self) -> str:
        if self._read.error:
            return self._read.error
        if self._read.read_only_reason:
            return self._read.read_only_reason
        if not self._is_admin():
            return ("Read-only: not running as administrator. The hosts file can be viewed, "
                    "backed up and checked against DNS; saving needs elevation.")
        return ""

    def _apply_read_only(self) -> None:
        reason = self._read_only_reason()
        for name in _EDIT_ACTIONS:
            self._buttons[name].setEnabled(not reason)
        self._table.setEditTriggers(
            QAbstractItemView.EditTrigger.NoEditTriggers if reason
            else QAbstractItemView.EditTrigger.DoubleClicked | QAbstractItemView.EditTrigger.EditKeyPressed
            | QAbstractItemView.EditTrigger.AnyKeyPressed)
        for i in range(self._table.rowCount()):
            cb = self._table.cellWidget(i, 0)
            if cb is not None:
                cb.setEnabled(not reason)
        self._banner.setText(reason)
        self._banner.setVisible(bool(reason))

    def _reload(self) -> None:
        if self._modified and not confirm_destructive(
                self._widget, "Discard changes", "Discard unsaved edits and re-read the hosts file?",
                irreversible=False):
            return
        self._load()

    # ── table <-> model ─────────────────────────────────────────────────────

    def _add_row(self, enabled: bool, ip: str, hosts: str, comment: str, origin: int) -> None:
        row = self._table.rowCount()
        self._table.insertRow(row)
        cb = QCheckBox()
        control_help(cb, "cb")
        cb.setChecked(enabled)
        cb.stateChanged.connect(self._on_edited)
        self._table.setCellWidget(row, 0, cb)
        ip_item = centered_item(ip)
        ip_item.setData(Qt.ItemDataRole.UserRole, origin)
        self._table.setItem(row, 1, item_help(ip_item, self._table, 1))
        self._table.setItem(row, 2, item_help(centered_item(hosts), self._table, 2))
        self._table.setItem(row, 3, item_help(centered_item(comment), self._table, 3))

    def _cell(self, row: int, col: int) -> str:
        item = self._table.item(row, col)
        return item.text().strip() if item else ""

    def _rows(self) -> List[Dict]:
        rows = []
        for i in range(self._table.rowCount()):
            cb = self._table.cellWidget(i, 0)
            ip_item = self._table.item(i, 1)
            origin = ip_item.data(Qt.ItemDataRole.UserRole) if ip_item else None
            hosts = self._cell(i, 2).split()
            if not hosts:
                continue
            rows.append({"origin": -1 if origin is None else int(origin),
                         "enabled": cb.isChecked() if cb else True,
                         "ip": self._cell(i, 1), "hosts": hosts, "comment": self._cell(i, 3), "row": i})
        return rows

    def _row_lines(self) -> List[ha.HostLine]:
        """Current table as HostLines whose `index` is the TABLE row."""
        return [ha.HostLine("", True, r["enabled"], r["ip"], r["hosts"], r["comment"], r["row"])
                for r in self._rows()]

    def _on_item_changed(self, _item) -> None:
        self._on_edited()

    def _on_edited(self, *_a) -> None:
        if self._filling:
            return
        self._modified = True
        self._update_findings()

    def _update_findings(self) -> None:
        self._update_glance()
        lines = self._row_lines()
        loc = self._location
        self._current_findings = (
            hf.location_findings(loc.relocated, loc.configured, loc.path, loc.error)
            + ha.analyse(lines) + dc.dns_findings(self._dns_checks, lines))
        self._current_findings.sort(key=lambda f: _SEV_RANK[f.severity])
        self._findings.clear()
        for f in self._current_findings:
            if f.severity == ha.SEV_HIGH:
                prefix = "⛔"
                color = QColor(semantic("error"))
            elif f.severity == ha.SEV_MEDIUM:
                prefix = "⚠️"
                color = QColor(semantic("warning"))
            elif f.severity == ha.SEV_LOW:
                prefix = "ℹ️"
                color = QColor(semantic("info"))
            else:
                prefix = "ℹ️"
                color = QColor(semantic("info"))

            item = QListWidgetItem(f"{prefix} [{f.severity.upper()}] {f.title}")
            item.setForeground(color)
            item.setToolTip(f.detail)
            item.setData(Qt.ItemDataRole.UserRole, f)
            self._findings.addItem(item)
        if not self._current_findings:
            clean_item = QListWidgetItem("✅ No problems found.")
            clean_item.setForeground(QColor(semantic("success")))
            self._findings.addItem(clean_item)

    def _select_finding_rows(self) -> None:
        items = self._findings.selectedItems()
        f = items[0].data(Qt.ItemDataRole.UserRole) if items else None
        self._table.clearSelection()
        if f is None:
            return
        for r in f.lines:
            if 0 <= r < self._table.rowCount():
                self._table.selectRow(r)
                self._table.item(r, 1).setForeground(self._colour(f.severity))
        self._status.setText("%s — %s" % (f.title, f.detail.replace("\n", "; ")))

    @staticmethod
    def _colour(sev: str):
        from PyQt6.QtGui import QColor
        return QColor(semantic("error" if sev == ha.SEV_HIGH else "warning"))

    # ── DNS cross-check ─────────────────────────────────────────────────────

    def _check_dns(self) -> None:
        lines = self._row_lines()
        if not dc.checkable(lines):
            self._status.setText(dc.summary([]))
            return
        btn = self._buttons["Check against DNS"]
        btn.setEnabled(False)
        self._status.setText("Asking DNS about %d override(s)..." % len(dc.checkable(lines)))
        w = Worker(lambda worker: dc.check_entries(lines, is_cancelled=lambda: worker.is_cancelled))
        w.signals.result.connect(self._on_dns_checked)
        w.signals.error.connect(self._on_dns_error)
        w.signals.finished.connect(lambda: btn.setEnabled(True) if _alive(btn) else None)
        self._workers.append(w)
        self.app.thread_pool.start(w)

    def _on_dns_checked(self, checks: List[dc.DnsCheck]) -> None:
        if not _alive(self._table):
            return
        self._dns_checks = list(checks)
        self._update_findings()
        self._status.setText(dc.summary(checks) + " Select a finding for the per-name detail.")

    def _on_dns_error(self, err) -> None:
        logger.warning("Hosts DNS check failed: %s", err)
        if _alive(self._status):
            self._status.setText("DNS check failed: %s" % (err,))

    # ── actions ─────────────────────────────────────────────────────────────

    def _save(self) -> None:
        if self._read_only_reason():
            QMessageBox.warning(self._widget, "Read-only", self._read_only_reason())
            return
        rows = self._rows()
        blocking = [f for f in self._current_findings if f.key in ("bad_ip", "bad_host")]
        if blocking:
            QMessageBox.warning(self._widget, "Cannot save",
                                "Fix these first:\n" + "\n".join(f.title for f in blocking))
            return
        warn = [f.title for f in self._current_findings if f.severity in (ha.SEV_HIGH, ha.SEV_MEDIUM)]
        what = ("A backup is taken first." if self._read.exists
                else "There is no hosts file yet; this creates one.")
        if not confirm_destructive(
                self._widget, "Save hosts file",
                "Write %d entries to %s? %s" % (len(rows), self.hosts_path, what),
                detail=("Warnings:\n" + "\n".join(warn[:10])) if warn else "",
                irreversible=False):
            return
        out = hf.save_hosts(self.hosts_path, ha.serialize(self._orig_lines, rows), self._read, backup_dir())
        if not self._report_failure("Save failed", out):
            self._load()
            self._status.setText(self._saved_text(out, "Saved and verified."))

    @staticmethod
    def _saved_text(out: hf.SaveOutcome, head: str) -> str:
        if out.created:
            return head + " The hosts file did not exist and was created."
        return head + " Backup: %s" % out.backup

    def _report_failure(self, title: str, out: hf.SaveOutcome) -> bool:
        """Show a failed SaveOutcome. Returns True when it failed."""
        if out.ok:
            return False
        if out.rollback_error:
            undo = "Undoing it ALSO failed (%s)%s" % (
                out.rollback_error, "; copy it back by hand:\n%s" % out.backup if out.backup else ".")
        elif out.backup or out.created:
            undo = "The file was put back as it was."
        else:
            undo = ""
        QMessageBox.critical(self._widget, title, "The hosts file was not changed: %s\n%s" % (out.error, undo))
        return True

    def _backup(self) -> None:
        if not os.path.exists(self.hosts_path):
            self._status.setText("Nothing to back up: there is no hosts file at %s." % self.hosts_path)
            return
        try:
            bak = hf.backup_file(self.hosts_path, backup_dir())
        except OSError as exc:
            logger.warning("Hosts backup failed: %s", exc)
            QMessageBox.warning(self._widget, "Backup Failed", str(exc))
            return
        self._status.setText("Backed up to %s" % bak)

    def _restore(self) -> None:
        start = backup_dir() if os.path.isdir(backup_dir()) else ""
        path, _ = QFileDialog.getOpenFileName(self._widget, "Restore hosts file from...", start,
                                              "Hosts backups (hosts_*.txt);;All files (*)")
        if not path:
            return
        if not confirm_destructive(
                self._widget, "Restore hosts file",
                "Replace %s with:\n%s\n\nThe current file (if any) is backed up first."
                % (self.hosts_path, path), irreversible=False):
            return
        out, _data = hf.restore_from(path, self.hosts_path, backup_dir())
        if not self._report_failure("Restore failed", out):
            self._load()
            self._status.setText(self._saved_text(out, "Restored byte-for-byte from %s and verified." % path))

    def _add_entry(self) -> None:
        self._filling = True
        self._add_row(True, "0.0.0.0", "example.com", "", -1)
        self._filling = False
        self._on_edited()

    def _delete_selected(self) -> None:
        rows = sorted({i.row() for i in self._table.selectedItems()}, reverse=True)
        if not rows:
            return
        if not confirm_destructive(self._widget, "Delete entries",
                                   "Remove %d entr%s from the list? Nothing is written until you Save."
                                   % (len(rows), "y" if len(rows) == 1 else "ies"),
                                   irreversible=False):
            return
        self._filling = True
        for r in rows:
            self._table.removeRow(r)
        self._filling = False
        self._on_edited()

    def _import_blocklist(self) -> None:
        if not confirm_destructive(
                self._widget, "Import Blocklist",
                "Add the telemetry blocklist entries that are not already present?",
                irreversible=False):
            return
        have = {h.lower() for r in self._rows() for h in r["hosts"]}
        added = 0
        self._filling = True
        for ip, hostname, comment in TELEMETRY_BLOCKLIST:
            if hostname.lower() in have:
                continue
            self._add_row(True, ip, hostname, comment, -1)
            added += 1
        self._filling = False
        self._on_edited()
        self._status.setText("Added %d entries (%d already present). Save to apply."
                             % (added, len(TELEMETRY_BLOCKLIST) - added))

    # ── Pro Tools (hosts_blocklists integration) ────────────────────────────

    def _current_hosts_text(self) -> str:
        """Serialize the current editor state (comments + table edits) as hosts text."""
        if self._read.error:
            return ""
        return ha.serialize(self._orig_lines, self._rows())

    def _apply_hosts_text(self, text: str, status_msg: str = "") -> None:
        """Replace in-editor hosts lines (unsaved) from raw hosts text."""
        self._dns_checks = []
        self._filling = True
        self._table.setUpdatesEnabled(False)
        try:
            self._table.setRowCount(0)
            self._orig_lines = ha.parse_hosts(text)
            for ln in ha.entries(self._orig_lines):
                self._add_row(ln.enabled, ln.ip, " ".join(ln.hosts), ln.comment, ln.index)
        finally:
            self._table.setUpdatesEnabled(True)
            self._filling = False
        self._modified = True
        self._apply_read_only()
        self._apply_table_filter()
        self._update_findings()
        if status_msg and widget_is_valid(self._status):
            self._status.setText(status_msg)

    def _open_blocklists_dialog(self) -> None:
        if self._read_only_reason():
            QMessageBox.warning(self._widget, "Read-only", self._read_only_reason())
            return
        dlg = _BlocklistsDialog(self, self._widget)
        dlg.exec()

    def _open_profiles_dialog(self) -> None:
        dlg = _ProfilesDialog(self, self._widget)
        dlg.exec()

    def _open_audit_dialog(self) -> None:
        text = self._current_hosts_text()
        hijacks = hb.detect_hosts_hijacks(text)
        report = hb.detect_duplicates_and_conflicts(text)
        dlg = _AuditDialog(hijacks, report, self._widget)
        dlg.exec()

    def _toggle_loopback_target(self) -> None:
        if self._read_only_reason():
            QMessageBox.warning(self._widget, "Read-only", self._read_only_reason())
            return
        text = self._current_hosts_text()
        rows = self._rows()
        n_loopback = sum(
            1 for r in rows
            if r["enabled"] and r["ip"] == "127.0.0.1"
            and any(h.lower().rstrip(".") != "localhost" for h in r["hosts"])
        )
        n_zero = sum(
            1 for r in rows
            if r["enabled"] and r["ip"] == "0.0.0.0"
            and any(h.lower().rstrip(".") != "localhost" for h in r["hosts"])
        )
        if n_loopback == 0 and n_zero == 0:
            self._status.setText("No non-localhost 0.0.0.0 or 127.0.0.1 entries to convert.")
            return
        target_ip = "0.0.0.0" if n_loopback >= n_zero else "127.0.0.1"
        converted = hb.convert_loopback_target(text, to_ip=target_ip)
        if converted == text:
            self._status.setText("No entries changed.")
            return
        self._apply_hosts_text(
            converted,
            f"Normalized block entries to {target_ip} (localhost preserved). Save to apply.",
        )


def _fetch_blocklist_urls(urls: List[str], is_cancelled=None) -> str:
    """Download one or more blocklist URLs and return concatenated text."""
    chunks: List[str] = []
    for url in urls:
        if is_cancelled and is_cancelled():
            return ""
        req = urllib.request.Request(
            url,
            headers={"User-Agent": "WinClientTool/1.0 (+https://localhost)"},
        )
        with urllib.request.urlopen(req, timeout=20) as resp:
            raw = resp.read()
        chunks.append(raw.decode("utf-8", errors="replace"))
    return "\n".join(chunks)


class _BlocklistsDialog(QDialog):
    """Curated blocklist downloader & section manager."""

    def __init__(self, module: HostsEditorModule, parent: Optional[QWidget] = None):
        super().__init__(parent)
        self._module = module
        self._active_worker: Optional[Worker] = None
        self.setWindowTitle("Hosts Blocklist Manager")
        self.setMinimumWidth(560)
        self._build_ui()

    def _build_ui(self) -> None:
        root = QVBoxLayout(self)
        root.setSpacing(10)

        card = QFrame()
        card.setObjectName("secPanelCard")
        card_lay = QVBoxLayout(card)
        card_lay.setSpacing(6)

        hdr = QLabel("Curated Blocklist Sources")
        hdr.setObjectName("secCardTitle")
        card_lay.addWidget(hdr)

        self._source_checks: List[tuple[hb.BlocklistSource, QCheckBox]] = []
        for idx, src in enumerate(hb.BLOCKLIST_SOURCES):
            cb = QCheckBox(f"{src.name} — {src.description}")
            cb.setToolTip(src.url)
            cb.setChecked(idx == 0)
            card_lay.addWidget(cb)
            self._source_checks.append((src, cb))

        root.addWidget(card)

        opts = QFrame()
        opts.setObjectName("secPanelCard")
        opts_lay = QVBoxLayout(opts)
        opts_lay.setSpacing(6)

        row_ip = QHBoxLayout()
        row_ip.addWidget(QLabel("Target IP:"))
        self._target_combo = QComboBox()
        self._target_combo.addItems(["0.0.0.0", "127.0.0.1"])
        row_ip.addWidget(self._target_combo)
        self._ipv6_cb = QCheckBox("Include IPv6 sink entries (:: / ::1)")
        row_ip.addWidget(self._ipv6_cb)
        row_ip.addStretch()
        opts_lay.addLayout(row_ip)

        opts_lay.addWidget(QLabel("Whitelist domains (one per line, excluded from blocklist):"))
        self._whitelist_edit = QPlainTextEdit()
        self._whitelist_edit.setObjectName("mono")
        self._whitelist_edit.setPlaceholderText("example.com\nanalytics.trusted.org")
        self._whitelist_edit.setMaximumHeight(84)
        opts_lay.addWidget(self._whitelist_edit)

        root.addWidget(opts)

        self._status = QLabel("Select one or more sources, then click Download & Merge.")
        self._status.setWordWrap(True)
        set_role(self._status, "muted")
        root.addWidget(self._status)

        btns = QHBoxLayout()
        self._download_btn = QPushButton("Download & Merge")
        self._download_btn.setObjectName("secPrimaryBtn")
        self._download_btn.clicked.connect(self._start_download)
        btns.addWidget(self._download_btn)

        self._remove_btn = QPushButton("Remove Blocklist Section")
        self._remove_btn.clicked.connect(self._remove_section)
        btns.addWidget(self._remove_btn)

        btns.addStretch()
        close_btn = QPushButton("Close")
        close_btn.clicked.connect(self.reject)
        btns.addWidget(close_btn)
        root.addLayout(btns)

    def _selected_sources(self) -> List[hb.BlocklistSource]:
        return [src for src, cb in self._source_checks if cb.isChecked()]

    def _whitelist_domains(self) -> List[str]:
        return [ln.strip() for ln in self._whitelist_edit.toPlainText().splitlines() if ln.strip()]

    def _start_download(self) -> None:
        sources = self._selected_sources()
        if not sources:
            QMessageBox.information(self, "No sources selected", "Select at least one blocklist source.")
            return
        urls = [s.url for s in sources]
        names = ", ".join(s.name for s in sources)
        target_ip = self._target_combo.currentText()
        include_ipv6 = self._ipv6_cb.isChecked()
        whitelist = self._whitelist_domains()

        self._download_btn.setEnabled(False)
        self._remove_btn.setEnabled(False)
        set_role(self._status, "statusInfo")
        self._status.setText(f"Downloading {len(urls)} blocklist(s): {names}...")

        def _work(worker: Worker):
            raw = _fetch_blocklist_urls(urls, is_cancelled=lambda: worker.is_cancelled)
            if worker.is_cancelled:
                return None
            domains = hb.parse_blocklist_domains(raw, whitelist=whitelist)
            block = hb.format_optimized_hosts_block(
                domains,
                target_ip=target_ip,
                include_ipv6=include_ipv6,
            )
            return len(domains), block, names

        w = Worker(_work)
        self._active_worker = w
        self._module._workers.append(w)
        w.signals.result.connect(lambda res, worker=w: self._on_download_done(res, worker))
        w.signals.error.connect(lambda err, worker=w: self._on_download_error(err, worker))
        w.signals.finished.connect(lambda worker=w: self._on_download_finished(worker))
        QThreadPool.globalInstance().start(w)

    def _on_download_done(self, result, worker: Worker) -> None:
        if worker is not self._active_worker or not widget_is_valid(self):
            return
        if result is None:
            return
        count, block_section, names = result
        if not widget_is_valid(self._module._table):
            return
        merged = hb.merge_blocklist_into_hosts(self._module._current_hosts_text(), block_section)
        self._module._apply_hosts_text(
            merged,
            f"Merged {count:,} blocked domain(s) from {names}. Save to apply.",
        )
        set_role(self._status, "statusSuccess")
        self._status.setText(f"Merged {count:,} unique domain(s) into editor. Click Save in Hosts Editor to apply.")

    def _on_download_error(self, err, worker: Worker) -> None:
        if worker is not self._active_worker or not widget_is_valid(self):
            return
        logger.warning("Blocklist download failed: %s", err)
        set_role(self._status, "statusError")
        self._status.setText(f"Download failed: {err}")

    def _on_download_finished(self, worker: Worker) -> None:
        if worker in self._module._workers:
            self._module._workers.remove(worker)
        if worker is self._active_worker:
            self._active_worker = None
        if widget_is_valid(self._download_btn):
            self._download_btn.setEnabled(True)
        if widget_is_valid(self._remove_btn):
            self._remove_btn.setEnabled(True)

    def _remove_section(self) -> None:
        current = self._module._current_hosts_text()
        cleaned = hb.remove_blocklist_section(current)
        if cleaned == current:
            set_role(self._status, "muted")
            self._status.setText(f"No managed '# BEGIN {hb.DEFAULT_SECTION_TAG}' section found.")
            return
        self._module._apply_hosts_text(
            cleaned,
            f"Removed managed blocklist section ({hb.DEFAULT_SECTION_TAG}). Save to apply.",
        )
        set_role(self._status, "statusSuccess")
        self._status.setText("Removed managed blocklist section from editor. Save to apply.")

    def reject(self) -> None:
        if self._active_worker is not None:
            self._active_worker.cancel()
        super().reject()


class _ProfilesDialog(QDialog):
    """Named hosts file profile manager with unified diff preview."""

    def __init__(self, module: HostsEditorModule, parent: Optional[QWidget] = None):
        super().__init__(parent)
        self._module = module
        self.setWindowTitle("Hosts Profiles")
        self.setMinimumSize(680, 480)
        self._build_ui()
        self._refresh_profiles()

    def _build_ui(self) -> None:
        root = QVBoxLayout(self)
        root.setSpacing(10)

        save_card = QFrame()
        save_card.setObjectName("secPanelCard")
        save_row = QHBoxLayout(save_card)
        save_row.addWidget(QLabel("Save current as:"))
        self._name_edit = QLineEdit()
        self._name_edit.setPlaceholderText("Profile name (e.g. gaming, clean, work)")
        save_row.addWidget(self._name_edit, 1)
        self._save_btn = QPushButton("Save Profile")
        self._save_btn.setObjectName("secPrimaryBtn")
        self._save_btn.clicked.connect(self._save_profile)
        save_row.addWidget(self._save_btn)
        root.addWidget(save_card)

        body = QHBoxLayout()
        left = QVBoxLayout()
        lbl_list = QLabel("Saved Profiles")
        lbl_list.setObjectName("secCardTitle")
        left.addWidget(lbl_list)
        self._list = QListWidget()
        self._list.setMaximumWidth(210)
        self._list.currentItemChanged.connect(self._on_profile_selected)
        left.addWidget(self._list, 1)
        body.addLayout(left)

        right = QVBoxLayout()
        lbl_diff = QLabel("Unified Diff Preview (Current → Selected Profile)")
        lbl_diff.setObjectName("secCardTitle")
        right.addWidget(lbl_diff)
        self._diff_view = QPlainTextEdit()
        self._diff_view.setObjectName("mono")
        self._diff_view.setReadOnly(True)
        self._diff_view.setPlaceholderText("Select a saved profile to preview changes.")
        right.addWidget(self._diff_view, 1)
        body.addLayout(right, 1)
        root.addLayout(body, 1)

        self._status = QLabel("")
        self._status.setWordWrap(True)
        set_role(self._status, "muted")
        root.addWidget(self._status)

        btns = QHBoxLayout()
        self._load_btn = QPushButton("Load Profile into Editor")
        self._load_btn.setObjectName("secPrimaryBtn")
        self._load_btn.setEnabled(False)
        self._load_btn.clicked.connect(self._load_selected_profile)
        btns.addWidget(self._load_btn)
        btns.addStretch()
        close_btn = QPushButton("Close")
        close_btn.clicked.connect(self.reject)
        btns.addWidget(close_btn)
        root.addLayout(btns)

    def _refresh_profiles(self, select_name: str = "") -> None:
        self._list.clear()
        profiles = hb.list_hosts_profiles()
        for name in profiles:
            self._list.addItem(name)
        if select_name:
            matches = self._list.findItems(select_name, Qt.MatchFlag.MatchExactly)
            if matches:
                self._list.setCurrentItem(matches[0])
        elif profiles:
            self._list.setCurrentRow(0)
        else:
            self._diff_view.setPlainText("")
            self._load_btn.setEnabled(False)
            self._status.setText("No saved profiles yet. Enter a name above and click Save Profile.")

    def _save_profile(self) -> None:
        name = self._name_edit.text().strip()
        if not name:
            QMessageBox.warning(self, "Profile Name Required", "Enter a profile name first.")
            return
        try:
            path = hb.save_hosts_profile(name, self._module._current_hosts_text())
        except (ValueError, OSError) as exc:
            QMessageBox.warning(self, "Could Not Save Profile", str(exc))
            return
        self._name_edit.clear()
        set_role(self._status, "statusSuccess")
        self._status.setText(f"Saved profile '{name}' to {path}")
        self._refresh_profiles(select_name=name)

    def _on_profile_selected(self, current: Optional[QListWidgetItem], _prev) -> None:
        if current is None:
            self._diff_view.setPlainText("")
            self._load_btn.setEnabled(False)
            return
        name = current.text()
        try:
            profile_text = hb.load_hosts_profile(name)
        except (ValueError, OSError) as exc:
            self._diff_view.setPlainText(f"Could not read profile '{name}': {exc}")
            self._load_btn.setEnabled(False)
            return
        diff = hb.diff_hosts_text(self._module._current_hosts_text(), profile_text)
        self._diff_view.setPlainText(diff or "(No differences from current hosts editor)")
        read_only = bool(self._module._read_only_reason())
        self._load_btn.setEnabled(not read_only)
        if read_only:
            self._load_btn.setToolTip(self._module._read_only_reason())

    def _load_selected_profile(self) -> None:
        item = self._list.currentItem()
        if item is None:
            return
        if self._module._read_only_reason():
            QMessageBox.warning(self, "Read-only", self._module._read_only_reason())
            return
        name = item.text()
        try:
            profile_text = hb.load_hosts_profile(name)
        except (ValueError, OSError) as exc:
            QMessageBox.warning(self, "Could Not Load Profile", str(exc))
            return
        self._module._apply_hosts_text(
            profile_text,
            f"Loaded hosts profile '{name}' into editor. Save to apply.",
        )
        self.accept()


class _AuditDialog(QDialog):
    """Displays hijack detection + duplicate/conflict/invalid-line audit report."""

    def __init__(self, hijacks: List[dict], report: dict, parent: Optional[QWidget] = None):
        super().__init__(parent)
        self.setWindowTitle("Hosts Audit & Hijack Check")
        self.setMinimumSize(640, 440)

        root = QVBoxLayout(self)
        root.setSpacing(10)

        dups = report.get("duplicates", [])
        conflicts = report.get("conflicts", [])
        invalid = report.get("invalid_lines", [])

        summary = QLabel(
            f"Hijack alerts: {len(hijacks)}  |  Conflicts: {len(conflicts)}  |  "
            f"Duplicates: {len(dups)}  |  Invalid lines: {len(invalid)}"
        )
        if hijacks or conflicts or invalid:
            set_role(summary, "statusError" if hijacks else "statusWarning")
        else:
            set_role(summary, "statusSuccess")
        root.addWidget(summary)

        view = QPlainTextEdit()
        view.setObjectName("mono")
        view.setReadOnly(True)
        view.setPlainText(self._format_report(hijacks, dups, conflicts, invalid))
        root.addWidget(view, 1)

        btns = QHBoxLayout()
        btns.addStretch()
        close_btn = QPushButton("Close")
        close_btn.setObjectName("secPrimaryBtn")
        close_btn.clicked.connect(self.accept)
        btns.addWidget(close_btn)
        root.addLayout(btns)

    @staticmethod
    def _format_report(
        hijacks: List[dict],
        dups: List[dict],
        conflicts: List[dict],
        invalid: List[dict],
    ) -> str:
        lines: List[str] = []

        lines.append("=== HIGH-VALUE DOMAIN HIJACK CHECK ===")
        if hijacks:
            for item in hijacks:
                lines.append(
                    f"  [!] Line {item['line']}: {item['domain']} -> {item['ip']} "
                    f"(matched {item['matched_root']})"
                )
                lines.append(f"      {item['reason']}")
        else:
            lines.append("  OK — No suspicious non-loopback redirections for high-value domains.")

        lines.append("")
        lines.append("=== CONFLICTING MAPPINGS (SAME DOMAIN, DIFFERENT IPs) ===")
        if conflicts:
            for item in conflicts:
                ips = ", ".join(item["ips"])
                lns = ", ".join(str(n) for n in item["lines"])
                lines.append(f"  [!] {item['domain']}: IPs [{ips}] on lines {lns}")
        else:
            lines.append("  OK — No conflicting mappings detected.")

        lines.append("")
        lines.append("=== DUPLICATE ENTRIES ===")
        if dups:
            for item in dups:
                lns = ", ".join(str(n) for n in item["lines"])
                lines.append(f"  [-] {item['domain']} -> {item['ip']} (lines {lns})")
        else:
            lines.append("  OK — No duplicate entries detected.")

        lines.append("")
        lines.append("=== INVALID / MALFORMED LINES ===")
        if invalid:
            for item in invalid:
                lines.append(f"  [!] Line {item['line']}: {item['reason']}  |  {item['raw']}")
        else:
            lines.append("  OK — No invalid lines detected.")

        return "\n".join(lines)


