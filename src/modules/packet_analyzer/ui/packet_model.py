"""Virtualized QAbstractTableModel backed by columnar PacketStore + visible_indices."""
from __future__ import annotations

from array import array
from datetime import datetime
from typing import Any, Optional

from PyQt6.QtCore import QAbstractTableModel, QModelIndex, Qt

from modules.packet_analyzer.store.packet_store import PacketStore
from modules.packet_analyzer.ui.palette import PacketPalette

COLUMNS: tuple[tuple[str, str], ...] = (
    ("No.", "Sequential packet frame number (starts at 1; star indicates marked packet)"),
    ("Time", "Packet timestamp in the currently selected display format (Relative, Delta, Time of Day, or Epoch)"),
    ("Source", "Source IPv4/IPv6 or MAC address (with passive DNS name when known)"),
    ("Destination", "Destination IPv4/IPv6 or MAC address (with passive DNS name when known)"),
    ("Protocol", "Highest-level decoded protocol for this packet"),
    ("Length", "Original packet size on the wire in bytes"),
    ("Process", "Windows executable owning this packet's socket (populated on live/attributed traces)"),
    ("Info", "Concise Wireshark-style summary of what this packet is doing"),
)

TIME_MODE_RELATIVE = "relative"
TIME_MODE_DELTA_DISPLAYED = "delta_displayed"
TIME_MODE_DELTA_CAPTURED = "delta_captured"
TIME_MODE_TIME_OF_DAY = "time_of_day"
TIME_MODE_EPOCH = "epoch"


class PacketTableModel(QAbstractTableModel):
    """High-performance virtualized table model supporting 100,000+ packets."""

    def __init__(self, store: PacketStore, palette: PacketPalette, parent=None) -> None:
        super().__init__(parent)
        self._store = store
        self._palette = palette
        self._visible: array = array("I")
        self._time_mode: str = TIME_MODE_RELATIVE
        self._resolve_names: bool = True

    def rowCount(self, parent: QModelIndex = QModelIndex()) -> int:
        if parent.isValid():
            return 0
        return len(self._visible)

    def columnCount(self, parent: QModelIndex = QModelIndex()) -> int:
        if parent.isValid():
            return 0
        return len(COLUMNS)

    def visible_indices(self) -> array:
        return self._visible

    def store_index_for_row(self, row: int) -> int:
        if 0 <= row < len(self._visible):
            return int(self._visible[row])
        return -1

    def row_for_store_index(self, store_idx: int) -> int:
        # Linear scan fast enough for jump-to-frame; binary search if sorted
        for r, idx in enumerate(self._visible):
            if idx == store_idx:
                return r
        return -1

    def set_visible_indices(self, indices: array) -> None:
        self.beginResetModel()
        self._visible = indices
        self.endResetModel()

    def reset_to_all(self) -> None:
        self.beginResetModel()
        self._visible = array("I", range(len(self._store)))
        self.endResetModel()

    def append_visible_range(self, start_idx: int, end_idx: int) -> None:
        if end_idx <= start_idx:
            return
        row_start = len(self._visible)
        row_end = row_start + (end_idx - start_idx) - 1
        self.beginInsertRows(QModelIndex(), row_start, row_end)
        self._visible.extend(range(start_idx, end_idx))
        self.endInsertRows()

    def append_visible_indices(self, indices: list[int]) -> None:
        if not indices:
            return
        row_start = len(self._visible)
        row_end = row_start + len(indices) - 1
        self.beginInsertRows(QModelIndex(), row_start, row_end)
        self._visible.extend(indices)
        self.endInsertRows()

    def set_time_mode(self, mode: str) -> None:
        self._time_mode = mode
        if len(self._visible) > 0:
            self.dataChanged.emit(
                self.index(0, 1),
                self.index(len(self._visible) - 1, 1),
                [Qt.ItemDataRole.DisplayRole],
            )

    def set_resolve_names(self, enabled: bool) -> None:
        self._resolve_names = enabled
        if len(self._visible) > 0:
            self.dataChanged.emit(
                self.index(0, 2),
                self.index(len(self._visible) - 1, 3),
                [Qt.ItemDataRole.DisplayRole],
            )

    def refresh_colors(self) -> None:
        if len(self._visible) > 0:
            self.dataChanged.emit(
                self.index(0, 0),
                self.index(len(self._visible) - 1, len(COLUMNS) - 1),
                [Qt.ItemDataRole.BackgroundRole, Qt.ItemDataRole.ForegroundRole],
            )

    def notify_row_changed(self, row: int) -> None:
        if 0 <= row < len(self._visible):
            self.dataChanged.emit(
                self.index(row, 0),
                self.index(row, len(COLUMNS) - 1),
            )

    def sort(self, column: int, order: Qt.SortOrder = Qt.SortOrder.AscendingOrder) -> None:
        if len(self._visible) <= 1:
            return
        reverse = order == Qt.SortOrder.DescendingOrder
        s = self._store
        if column == 0:
            key_fn = lambda i: i
        elif column == 1:
            key_fn = lambda i: s.timestamps[i]
        elif column == 2:
            key_fn = lambda i: s.srcs[i]
        elif column == 3:
            key_fn = lambda i: s.dsts[i]
        elif column == 4:
            key_fn = lambda i: s.protocols[i]
        elif column == 5:
            key_fn = lambda i: s.lengths[i]
        elif column == 6:
            key_fn = lambda i: s.process_names[i].lower()
        else:
            key_fn = lambda i: s.infos[i].lower()
        self.layoutAboutToBeChanged.emit()
        self._visible = array("I", sorted(self._visible, key=key_fn, reverse=reverse))
        self.layoutChanged.emit()

    def headerData(
        self,
        section: int,
        orientation: Qt.Orientation,
        role: int = Qt.ItemDataRole.DisplayRole,
    ) -> Any:
        if orientation == Qt.Orientation.Horizontal and 0 <= section < len(COLUMNS):
            title, tip = COLUMNS[section]
            if role == Qt.ItemDataRole.DisplayRole:
                return title
            if role == Qt.ItemDataRole.ToolTipRole:
                return tip
            if role == Qt.ItemDataRole.TextAlignmentRole:
                if section in (0, 1, 5):
                    return int(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
                if section == 4:
                    return int(Qt.AlignmentFlag.AlignCenter)
                return int(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter)
        return None

    def _format_time(self, row: int, idx: int) -> str:
        ts = self._store.timestamps[idx]
        ref_idx = self._store.time_ref_idx
        if ref_idx is not None:
            if idx == ref_idx:
                return "*REF*"
            ref_ts = self._store.timestamps[ref_idx]
            return f"{ts - ref_ts:+.6f}"
        if self._time_mode == TIME_MODE_RELATIVE:
            return f"{ts - self._store.first_timestamp:.6f}"
        if self._time_mode == TIME_MODE_DELTA_CAPTURED:
            return f"+{self._store.delta_times[idx]:.6f}"
        if self._time_mode == TIME_MODE_DELTA_DISPLAYED:
            if row == 0:
                return "+0.000000"
            prev_idx = int(self._visible[row - 1])
            dt = max(0.0, ts - self._store.timestamps[prev_idx])
            return f"+{dt:.6f}"
        if self._time_mode == TIME_MODE_TIME_OF_DAY:
            try:
                return datetime.fromtimestamp(ts).strftime("%H:%M:%S.%f")
            except (OSError, ValueError):
                return f"{ts:.6f}"
        return f"{ts:.6f}"

    def _format_endpoint(self, addr: str) -> str:
        if not self._resolve_names or not addr:
            return addr
        name = self._store.resolver.resolve_ip(addr)
        if name:
            return f"{addr} ({name})"
        return addr

    def data(self, index: QModelIndex, role: int = Qt.ItemDataRole.DisplayRole) -> Any:
        if not index.isValid():
            return None
        row = index.row()
        col = index.column()
        if row < 0 or row >= len(self._visible):
            return None
        idx = int(self._visible[row])

        if role == Qt.ItemDataRole.DisplayRole:
            if col == 0:
                mark = "★ " if idx in self._store.marked else ""
                ign = "⊘ " if idx in self._store.ignored else ""
                note = " ✎" if idx in self._store.comments else ""
                return f"{ign}{mark}{idx + 1}{note}"
            if col == 1:
                return self._format_time(row, idx)
            if col == 2:
                return self._format_endpoint(self._store.srcs[idx])
            if col == 3:
                return self._format_endpoint(self._store.dsts[idx])
            if col == 4:
                return self._store.protocols[idx]
            if col == 5:
                return str(self._store.lengths[idx])
            if col == 6:
                pname = self._store.process_names[idx]
                pid = self._store.process_pids[idx]
                if pname and pid >= 0:
                    return f"{pname} ({pid})"
                return pname
            if col == 7:
                drop = self._store.drop_reasons.get(idx, "")
                info = self._store.infos[idx]
                return f"[DROP: {drop}] {info}" if drop else info

        elif role == Qt.ItemDataRole.BackgroundRole:
            rule_idx = self._store.color_rule_ids[idx]
            brushes = self._palette.brushes_for_rule(rule_idx)
            if brushes is not None:
                return brushes[0]

        elif role == Qt.ItemDataRole.ForegroundRole:
            if idx in self._store.ignored:
                from PyQt6.QtGui import QBrush
                return QBrush(self._palette.chrome("text_muted"))
            rule_idx = self._store.color_rule_ids[idx]
            brushes = self._palette.brushes_for_rule(rule_idx)
            if brushes is not None:
                return brushes[1]

        elif role == Qt.ItemDataRole.FontRole:
            if idx in self._store.ignored:
                from PyQt6.QtGui import QFont
                f = QFont()
                f.setStrikeOut(True)
                return f

        elif role == Qt.ItemDataRole.TextAlignmentRole:
            if col in (0, 1, 5):
                return int(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
            if col == 4:
                return int(Qt.AlignmentFlag.AlignCenter)
            return int(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter)

        elif role == Qt.ItemDataRole.ToolTipRole:
            if col == 7:
                c = self._store.comments.get(idx, "")
                base = self._store.infos[idx]
                return f"{base}\nComment: {c}" if c else base
            if col == 6 and self._store.process_names[idx]:
                return f"Process: {self._store.process_names[idx]} (PID {self._store.process_pids[idx]})"

        return None
