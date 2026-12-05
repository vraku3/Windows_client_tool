"""Smart Display Filter Bar with live validation, rich autocomplete popup, presets, and quick chips."""
from __future__ import annotations

import json
import os
from pathlib import Path
import re
from typing import Optional

from PyQt6.QtCore import QEvent, QPoint, Qt, QTimer, pyqtSignal
from PyQt6.QtWidgets import (
    QFrame,
    QHBoxLayout,
    QHeaderView,
    QInputDialog,
    QLabel,
    QLineEdit,
    QMenu,
    QPushButton,
    QTableWidget,
    QTableWidgetItem,
    QToolButton,
    QVBoxLayout,
    QWidget,
)

from modules.packet_analyzer.filters.catalog import COMMON_TRACE_PRESETS
from modules.packet_analyzer.filters.engine import CompletionItem, validate_filter
from modules.packet_analyzer.store.packet_store import PacketStore
import logging

logger = logging.getLogger(__name__)


_QUICK_CHIPS: tuple[tuple[str, str, str], ...] = (
    ("All", "", "Show all packets (clear display filter)"),
    ("Errors & Warnings", "problems", "Show all packets with detected errors or warnings"),
    ("Errors Only", "errors", "Show only critical network errors (resets, DNS failures, HTTP 5xx, TLS alerts, drops)"),
    ("Slow", "slow", "Show slow DNS/HTTP/SMB responses and large timing pauses"),
    ("DNS", "dns", "Show DNS domain lookups and responses"),
    ("HTTP", "http", "Show unencrypted HTTP web requests and responses"),
    ("TLS / HTTPS", "tls", "Show encrypted HTTPS / TLS handshakes, SNI, and alerts"),
    ("TCP Loss", "tcp.retrans", "Show TCP retransmissions and fast retransmissions"),
    ("SMB / NAS", "smb2", "Show Windows / NAS SMB file sharing traffic"),
    ("DHCP / ARP", "dhcp || arp", "Show local IP assignment and MAC lookups"),
    ("Marked ★", "frame.marked == 1", "Show only packets you bookmarked with Ctrl+M"),
    ("No LAN Noise", "!arp && !mdns && !ssdp && !broadcast && !multicast", "Hide local broadcast/multicast background chatter"),
)


class _AutocompletePopup(QFrame):
    """Floating 3-column completion popup showing Field/Shortcut, Type, and Description."""

    item_chosen = pyqtSignal(object)  # CompletionItem

    def __init__(self, parent=None) -> None:
        super().__init__(parent, Qt.WindowType.ToolTip | Qt.WindowType.FramelessWindowHint)
        self.setFocusPolicy(Qt.FocusPolicy.NoFocus)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(2, 2, 2, 2)
        layout.setSpacing(0)

        self._table = QTableWidget(0, 3, self)
        self._table.setHorizontalHeaderLabels(["Filter / Shortcut", "Type", "Description & Example"])
        hdr = self._table.horizontalHeader()
        if hdr is not None:
            hdr.setSectionResizeMode(0, QHeaderView.ResizeMode.ResizeToContents)
            hdr.setSectionResizeMode(1, QHeaderView.ResizeMode.ResizeToContents)
            hdr.setSectionResizeMode(2, QHeaderView.ResizeMode.Stretch)
        for col, tip in enumerate((
            "Filter field or human-friendly shortcut name",
            "Expected value type or category",
            "Plain-English description and usage example",
        )):
            hi = self._table.horizontalHeaderItem(col)
            if hi is not None:
                hi.setToolTip(tip)
        v_hdr = self._table.verticalHeader()
        if v_hdr is not None:
            v_hdr.setVisible(False)
            v_hdr.setDefaultSectionSize(24)
        self._table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self._table.setSelectionMode(QTableWidget.SelectionMode.SingleSelection)
        self._table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self._table.setFocusPolicy(Qt.FocusPolicy.NoFocus)
        self._table.setAccessibleName("Filter Autocomplete Suggestions")
        self._table.setToolTip("Double-click or press Tab/Enter to insert the selected filter")
        self._table.cellClicked.connect(self._on_row_clicked)
        layout.addWidget(self._table)
        self._items: tuple[CompletionItem, ...] = ()

    def populate(self, items: tuple[CompletionItem, ...]) -> None:
        self._items = items
        self._table.setRowCount(len(items))
        for r, item in enumerate(items):
            desc = item.description
            if item.canonical_hint:
                desc = f"{desc}  ({item.canonical_hint})"
            elif item.example:
                desc = f"{desc}  — e.g. {item.example}"
            c0 = QTableWidgetItem(item.label)
            c1 = QTableWidgetItem(item.kind)
            c2 = QTableWidgetItem(desc)
            c0.setToolTip(item.description)
            c2.setToolTip(desc)
            self._table.setItem(r, 0, c0)
            self._table.setItem(r, 1, c1)
            self._table.setItem(r, 2, c2)
        if items:
            self._table.selectRow(0)

    def move_selection(self, delta: int) -> None:
        count = len(self._items)
        if count == 0:
            return
        cur = self._table.currentRow()
        nxt = (cur + delta) % count
        self._table.selectRow(nxt)

    def current_item(self) -> Optional[CompletionItem]:
        r = self._table.currentRow()
        if 0 <= r < len(self._items):
            return self._items[r]
        return None

    def _on_row_clicked(self, row: int, _col: int) -> None:
        if 0 <= row < len(self._items):
            self.item_chosen.emit(self._items[row])


class SmartFilterBar(QWidget):
    """Display filter bar with live validation, autocomplete popup, presets, and quick chips."""

    filter_applied = pyqtSignal(str)

    def __init__(self, store: PacketStore, parent=None) -> None:
        super().__init__(parent)
        self._store = store
        self._history: list[str] = []
        self._saved_filters: dict[str, str] = self._load_saved_filters()
        self._popup = _AutocompletePopup(self)
        self._popup.item_chosen.connect(self._insert_completion)
        self._validate_timer = QTimer(self)
        self._validate_timer.setSingleShot(True)
        self._validate_timer.setInterval(140)
        self._validate_timer.timeout.connect(self._run_validation)

        root = QVBoxLayout(self)
        root.setContentsMargins(0, 0, 0, 0)
        root.setSpacing(6)

        # Row 1: Filter input + Apply + Clear + Presets + Match Pill
        top = QHBoxLayout()
        top.setSpacing(6)

        lbl = QLabel("Display Filter:")
        lbl.setObjectName("secSectionTitle")
        top.addWidget(lbl)

        self._input = QLineEdit()
        self._input.setObjectName("paFilterInput")
        self._input.setProperty("filterState", "empty")
        self._input.setPlaceholderText(
            'Type a simple shortcut (errors, dns.failed, slow, proc == "chrome.exe") or Wireshark filter (tcp.flags.reset == 1)...'
        )
        self._input.setToolTip(
            "Enter a display filter (supports both simple shortcuts and full Wireshark syntax). "
            "Start typing for autocomplete with descriptions, press Enter to apply."
        )
        self._input.setAccessibleName("Display Filter Input")
        self._input.setAccessibleDescription(
            "Type a Wireshark display filter or beginner shortcut to filter packets. Autocomplete lists descriptions and examples."
        )
        self._input.textChanged.connect(self._on_text_changed)
        self._input.returnPressed.connect(self._on_apply_clicked)
        self._input.installEventFilter(self)
        top.addWidget(self._input, 1)

        self._apply_btn = QPushButton("Apply")
        self._apply_btn.setObjectName("secPrimaryBtn")
        self._apply_btn.setToolTip("Apply the current display filter to the packet list (Enter)")
        self._apply_btn.clicked.connect(self._on_apply_clicked)
        top.addWidget(self._apply_btn)

        self._clear_btn = QPushButton("Clear")
        self._clear_btn.setObjectName("compactBtn")
        self._clear_btn.setToolTip("Clear the display filter and show all packets (Esc)")
        self._clear_btn.clicked.connect(self.clear_filter)
        top.addWidget(self._clear_btn)

        self._invert_btn = QPushButton("Invert !")
        self._invert_btn.setObjectName("compactBtn")
        self._invert_btn.setToolTip("Invert the current display filter (!(expr)) to see everything excluded by it")
        self._invert_btn.clicked.connect(self._invert_filter)
        top.addWidget(self._invert_btn)

        self._presets_btn = QToolButton()
        self._presets_btn.setText("Common Filters ▾")
        self._presets_btn.setPopupMode(QToolButton.ToolButtonPopupMode.InstantPopup)
        self._presets_btn.setToolTip("Choose from 18 built-in troubleshooting filters with plain-English descriptions")
        menu = QMenu(self._presets_btn)
        for preset in COMMON_TRACE_PRESETS:
            act = menu.addAction(f"[{preset.category}] {preset.name}  —  {preset.description}")
            act.setToolTip(f"Filter: {preset.expression} ({preset.description})")
            act.triggered.connect(lambda _checked=False, expr=preset.expression: self.set_and_apply(expr))
        self._presets_btn.setMenu(menu)
        top.addWidget(self._presets_btn)

        self._history_btn = QToolButton()
        self._history_btn.setText("History ▾")
        self._history_btn.setPopupMode(QToolButton.ToolButtonPopupMode.InstantPopup)
        self._history_btn.setToolTip("Recall one of your last 15 applied display filters")
        self._history_menu = QMenu(self._history_btn)
        self._history_btn.setMenu(self._history_menu)
        self._rebuild_history_menu()
        top.addWidget(self._history_btn)

        self._save_flt_btn = QPushButton("Save ★")
        self._save_flt_btn.setObjectName("compactBtn")
        self._save_flt_btn.setToolTip("Save the current display filter as a named bookmark for future sessions")
        self._save_flt_btn.clicked.connect(self._on_save_filter)
        top.addWidget(self._save_flt_btn)

        self._saved_btn = QToolButton()
        self._saved_btn.setText("Saved ★ ▾")
        self._saved_btn.setPopupMode(QToolButton.ToolButtonPopupMode.InstantPopup)
        self._saved_btn.setToolTip("Apply or delete your saved custom display filter bookmarks")
        self._saved_menu = QMenu(self._saved_btn)
        self._saved_btn.setMenu(self._saved_menu)
        self._rebuild_saved_menu()
        top.addWidget(self._saved_btn)

        self._match_pill = QLabel("0 / 0 packets")
        self._match_pill.setObjectName("paMatchPill")
        self._match_pill.setToolTip("Number of packets matching the current display filter out of total captured packets")
        top.addWidget(self._match_pill)

        root.addLayout(top)

        # Row 2: Validation feedback / Canonical translation hint + Quick Filter Chips
        chips_row = QHBoxLayout()
        chips_row.setSpacing(5)
        self._chip_buttons: list[QPushButton] = []
        for label, expr, tip in _QUICK_CHIPS:
            btn = QPushButton(label)
            btn.setObjectName("filterChip")
            btn.setToolTip(f"{tip}" + (f"\nFilter: {expr}" if expr else ""))
            btn.clicked.connect(lambda _c=False, e=expr: self.set_and_apply(e))
            self._chip_buttons.append(btn)
            chips_row.addWidget(btn)
        chips_row.addStretch(1)
        root.addLayout(chips_row)

        self._hint_label = QLabel("")
        self._hint_label.setObjectName("secSectionMeta")
        self._hint_label.setVisible(False)
        root.addWidget(self._hint_label)

    def focus_input(self) -> None:
        self._input.setFocus()
        self._input.selectAll()

    def current_text(self) -> str:
        return self._input.text().strip()

    def set_match_counts(self, shown: int, total: int) -> None:
        if total == 0:
            self._match_pill.setText("0 packets")
        elif shown == total:
            self._match_pill.setText(f"{total:,} packets")
        else:
            pct = (shown / total) * 100.0
            self._match_pill.setText(f"{shown:,} / {total:,} ({pct:.1f}%)")

    def _record_history(self, expr: str) -> None:
        expr = expr.strip()
        if not expr:
            return
        if expr in self._history:
            self._history.remove(expr)
        self._history.insert(0, expr)
        self._history = self._history[:15]
        self._rebuild_history_menu()

    def _rebuild_history_menu(self) -> None:
        self._history_menu.clear()
        if not self._history:
            empty = self._history_menu.addAction("(No recent filters yet)")
            empty.setEnabled(False)
            empty.setToolTip("Apply any display filter to populate history")
            return
        for expr in self._history:
            act = self._history_menu.addAction(expr)
            act.setToolTip(f"Re-apply filter: {expr}")
            act.triggered.connect(lambda _c=False, e=expr: self.set_and_apply(e))

    @staticmethod
    def _saved_filters_path() -> Path:
        base = Path(os.environ.get("APPDATA", os.path.expanduser("~"))) / "WindowsTweaker"
        base.mkdir(parents=True, exist_ok=True)
        return base / "packet_filters.json"

    def _load_saved_filters(self) -> dict[str, str]:
        try:
            p = self._saved_filters_path()
            if p.is_file():
                data = json.loads(p.read_text(encoding="utf-8"))
                if isinstance(data, dict):
                    return {str(k): str(v) for k, v in data.items()}
        except Exception:
            logger.warning("_load_saved_filters: _saved_filters_path() failed", exc_info=True)
        return {}

    def _persist_saved_filters(self) -> None:
        try:
            self._saved_filters_path().write_text(
                json.dumps(self._saved_filters, indent=2), encoding="utf-8"
            )
        except Exception:
            logger.warning("_persist_saved_filters: write_text() failed", exc_info=True)

    def _on_save_filter(self) -> None:
        expr = self._input.text().strip()
        if not expr:
            return
        name, ok = QInputDialog.getText(
            self, "Save Filter Bookmark", f"Name for filter '{expr}':"
        )
        if ok and name.strip():
            self._saved_filters[name.strip()] = expr
            self._persist_saved_filters()
            self._rebuild_saved_menu()

    def _delete_saved_filter(self, name: str) -> None:
        if name in self._saved_filters:
            del self._saved_filters[name]
            self._persist_saved_filters()
            self._rebuild_saved_menu()

    def _rebuild_saved_menu(self) -> None:
        self._saved_menu.clear()
        if not self._saved_filters:
            empty = self._saved_menu.addAction("(No saved filters — click Save ★)")
            empty.setEnabled(False)
            empty.setToolTip("Type any filter and click Save ★ to bookmark it permanently")
            return
        for name, expr in sorted(self._saved_filters.items()):
            act = self._saved_menu.addAction(f"{name}  —  {expr}")
            act.setToolTip(f"Apply saved filter '{name}': {expr}")
            act.triggered.connect(lambda _c=False, e=expr: self.set_and_apply(e))
        self._saved_menu.addSeparator()
        del_menu = self._saved_menu.addMenu("Delete Saved Filter")
        for name in sorted(self._saved_filters.keys()):
            dact = del_menu.addAction(f"Delete '{name}'")
            dact.setToolTip(f"Remove saved filter '{name}'")
            dact.triggered.connect(lambda _c=False, n=name: self._delete_saved_filter(n))

    def set_and_apply(self, expr: str) -> None:
        self._popup.hide()
        self._input.setText(expr)
        self._run_validation(show_popup=False)
        self._record_history(expr)
        self.filter_applied.emit(expr.strip())

    def clear_filter(self) -> None:
        self.set_and_apply("")

    def _invert_filter(self) -> None:
        cur = self._input.text().strip()
        if not cur:
            return
        if cur.startswith("!(") and cur.endswith(")"):
            self.set_and_apply(cur[2:-1])
        else:
            self.set_and_apply(f"!({cur})")

    def hide_popup(self) -> None:
        self._popup.hide()

    def _on_text_changed(self, _text: str) -> None:
        self._validate_timer.start()

    def _set_filter_state(self, state: str) -> None:
        if self._input.property("filterState") != state:
            self._input.setProperty("filterState", state)
            style = self._input.style()
            if style is not None:
                style.unpolish(self._input)
                style.polish(self._input)

    def _run_validation(self, show_popup: bool = True) -> None:
        text = self._input.text()
        res = validate_filter(text, self._input.cursorPosition(), store=self._store)
        if not text.strip():
            self._set_filter_state("empty")
            self._hint_label.setVisible(False)
            self._popup.hide()
            return

        if res.valid:
            self._set_filter_state("valid")
            preview_txt = ""
            if len(self._store) > 0 and len(self._store) <= 50_000:
                try:
                    from modules.packet_analyzer.filters.engine import compile_filter
                    n_match = len(compile_filter(text.strip()).match_indices(self._store))
                    preview_txt = f"Preview: would match {n_match:,} / {len(self._store):,} packets"
                except Exception:
                    logger.debug("_run_validation: falling back after an error", exc_info=True)
                    preview_txt = ""
            hint_parts = [p for p in (res.canonical_hint, preview_txt) if p]
            if hint_parts:
                self._hint_label.setText("   |   ".join(hint_parts))
                self._hint_label.setVisible(True)
            else:
                self._hint_label.setVisible(False)
        else:
            self._set_filter_state("invalid")
            self._hint_label.setText(f"Filter syntax error: {res.error_message}")
            self._hint_label.setVisible(True)

        if show_popup and self._input.hasFocus() and res.suggestions:
            self._popup.populate(res.suggestions)
            pos = self._input.mapToGlobal(QPoint(0, self._input.height() + 2))
            self._popup.setGeometry(pos.x(), pos.y(), max(580, self._input.width()), 220)
            self._popup.show()
        else:
            self._popup.hide()

    def _insert_completion(self, item: CompletionItem) -> None:
        text = self._input.text()
        cursor = self._input.cursorPosition()
        before = text[:cursor]
        after = text[cursor:]

        if item.kind in ("Operator", "Value"):
            new_before = before + item.insert_text
        else:
            # Replace trailing partial word
            new_before = re.sub(r"[A-Za-z0-9_.\-]*$", "", before) + item.insert_text

        self._input.setText(new_before + after)
        self._input.setCursorPosition(len(new_before))
        self._popup.hide()
        self._run_validation(show_popup=False)

    def _on_apply_clicked(self) -> None:
        self._popup.hide()
        text = self._input.text().strip()
        res = validate_filter(text, len(text), store=self._store)
        if res.valid:
            self._record_history(text)
            self.filter_applied.emit(text)

    def eventFilter(self, obj, event) -> bool:
        if obj is self._input and event.type() == QEvent.Type.KeyPress:
            key = event.key()
            if self._popup.isVisible():
                if key == Qt.Key.Key_Down:
                    self._popup.move_selection(1)
                    return True
                if key == Qt.Key.Key_Up:
                    self._popup.move_selection(-1)
                    return True
                if key in (Qt.Key.Key_Tab, Qt.Key.Key_Return, Qt.Key.Key_Enter):
                    item = self._popup.current_item()
                    if item is not None and key == Qt.Key.Key_Tab:
                        self._insert_completion(item)
                        return True
                    self._popup.hide()
                if key == Qt.Key.Key_Escape:
                    self._popup.hide()
                    return True
            elif key == Qt.Key.Key_Escape:
                self.clear_filter()
                return True
        elif obj is self._input and event.type() == QEvent.Type.FocusOut:
            self._popup.hide()
        return super().eventFilter(obj, event)
