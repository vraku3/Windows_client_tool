"""Protocol Layer & Field Tree Widget with byte-offset sync and Apply-as-Filter menu."""
from __future__ import annotations

from PyQt6.QtCore import Qt, pyqtSignal
from PyQt6.QtWidgets import QApplication, QMenu, QTreeWidget, QTreeWidgetItem

from modules.packet_analyzer.store.models import ProtocolField, ProtocolLayer

_ROLE_OFFSET = Qt.ItemDataRole.UserRole + 1
_ROLE_LENGTH = Qt.ItemDataRole.UserRole + 2
_ROLE_FIELD_NAME = Qt.ItemDataRole.UserRole + 3
_ROLE_RAW_VALUE = Qt.ItemDataRole.UserRole + 4


class ProtocolTreeWidget(QTreeWidget):
    """Expandable protocol dissection tree (Frame -> Ethernet -> IP -> TCP/UDP -> L7)."""

    byte_range_selected = pyqtSignal(int, int)
    apply_filter_requested = pyqtSignal(str)
    append_filter_requested = pyqtSignal(str, str)  # (combinator "&&"|"||", expr)
    tshark_enrich_requested = pyqtSignal()

    def __init__(self, parent=None) -> None:
        super().__init__(parent)
        self.setColumnCount(3)
        self.setHeaderLabels(["Protocol / Field", "Value", "Plain-English Meaning"])
        hdr = self.headerItem()
        if hdr is not None:
            hdr.setToolTip(0, "Decoded protocol layer or individual header field")
            hdr.setToolTip(1, "Decoded value of this field in the selected packet")
            hdr.setToolTip(2, "Plain-English explanation of what this field means")
        self.setColumnWidth(0, 220)
        self.setColumnWidth(1, 210)
        self.setAlternatingRowColors(True)
        self.setUniformRowHeights(True)
        self.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self.customContextMenuRequested.connect(self._on_context_menu)
        self.currentItemChanged.connect(self._on_item_changed)

        self.setAccessibleName("Protocol Dissection Tree")
        self.setAccessibleDescription(
            "Shows every decoded protocol layer and field of the selected packet with plain-English explanations."
        )
        self.setToolTip(
            "Click any layer or field to highlight its bytes in the Hex view; right-click to Apply as Filter."
        )

    def set_layers(self, layers: tuple[ProtocolLayer, ...]) -> None:
        self.clear()
        for layer in layers:
            top = QTreeWidgetItem([layer.display_name, layer.summary, ""])
            top.setData(0, _ROLE_OFFSET, layer.byte_offset)
            top.setData(0, _ROLE_LENGTH, layer.byte_length)
            top.setData(0, _ROLE_FIELD_NAME, layer.name)
            top.setData(0, _ROLE_RAW_VALUE, None)
            top.setToolTip(0, f"Layer: {layer.display_name} ({layer.byte_length} bytes at offset {layer.byte_offset})")
            for f in layer.fields:
                top.addChild(self._build_field_item(f))
            self.addTopLevelItem(top)
            # Expand L4/L7 layers by default for instant clarity
            if layer.name not in ("frame", "eth"):
                top.setExpanded(True)

    def _build_field_item(self, field: ProtocolField) -> QTreeWidgetItem:
        item = QTreeWidgetItem([field.display_name, field.value, field.description])
        item.setData(0, _ROLE_OFFSET, field.byte_offset)
        item.setData(0, _ROLE_LENGTH, field.byte_length)
        item.setData(0, _ROLE_FIELD_NAME, field.name)
        item.setData(0, _ROLE_RAW_VALUE, field.raw_value)
        item.setToolTip(0, f"Filter field: {field.name}")
        item.setToolTip(1, f"{field.name} = {field.value}")
        item.setToolTip(2, field.description)
        for ch in field.children:
            item.addChild(self._build_field_item(ch))
        return item

    def select_byte_offset(self, byte_offset: int) -> None:
        """Reverse-highlight the deepest field covering `byte_offset`."""
        best_item = None
        best_len = 10**9

        def _walk(item: QTreeWidgetItem) -> None:
            nonlocal best_item, best_len
            off = item.data(0, _ROLE_OFFSET)
            ln = item.data(0, _ROLE_LENGTH)
            if isinstance(off, int) and isinstance(ln, int) and ln > 0:
                if off <= byte_offset < off + ln and ln <= best_len:
                    best_item = item
                    best_len = ln
            for i in range(item.childCount()):
                _walk(item.child(i))

        for i in range(self.topLevelItemCount()):
            _walk(self.topLevelItem(i))

        if best_item is not None:
            p = best_item.parent()
            while p is not None:
                p.setExpanded(True)
                p = p.parent()
            self.setCurrentItem(best_item)

    def _on_item_changed(self, current: QTreeWidgetItem | None, _prev) -> None:
        if current is None:
            return
        off = current.data(0, _ROLE_OFFSET)
        ln = current.data(0, _ROLE_LENGTH)
        if isinstance(off, int) and isinstance(ln, int):
            self.byte_range_selected.emit(off, ln)

    def _on_context_menu(self, pos) -> None:
        item = self.itemAt(pos)
        if item is None:
            return
        fname = item.data(0, _ROLE_FIELD_NAME)
        raw_val = item.data(0, _ROLE_RAW_VALUE)
        if not fname:
            return

        menu = QMenu(self)
        if raw_val is not None and raw_val != "":
            if isinstance(raw_val, bool):
                expr = f"{fname} == {1 if raw_val else 0}"
            elif isinstance(raw_val, (int, float)):
                expr = f"{fname} == {raw_val}"
            else:
                expr = f'{fname} == "{raw_val}"'
        else:
            expr = str(fname)

        act_eq = menu.addAction(f"Apply as Filter: {expr}")
        act_eq.setToolTip("Filter the packet list to show only packets matching this field value")
        act_ne = menu.addAction(f"Filter Out: !({expr})")
        act_ne.setToolTip("Hide all packets matching this field value")
        act_and = menu.addAction(f"...and Selected (&& {expr})")
        act_and.setToolTip("Combine this field with the current display filter using AND (&&)")
        act_or = menu.addAction(f"...or Selected (|| {expr})")
        act_or.setToolTip("Combine this field with the current display filter using OR (||)")
        menu.addSeparator()
        act_copy_val = menu.addAction("Copy Value")
        act_copy_val.setToolTip("Copy this field's decoded value to the clipboard")
        act_copy_expr = menu.addAction("Copy Filter Expression")
        act_copy_expr.setToolTip("Copy this field's Wireshark filter expression to the clipboard")
        act_tshark = menu.addAction("Deep Dissect with Wireshark (tshark)")
        act_tshark.setToolTip("Enrich this packet's tree with tshark's 3,000+ protocol dissectors if Wireshark is installed")

        chosen = menu.exec(self.viewport().mapToGlobal(pos))
        if chosen == act_eq:
            self.apply_filter_requested.emit(expr)
        elif chosen == act_ne:
            self.apply_filter_requested.emit(f"!({expr})")
        elif chosen == act_and:
            self.append_filter_requested.emit("&&", expr)
        elif chosen == act_or:
            self.append_filter_requested.emit("||", expr)
        elif chosen == act_copy_val:
            cb = QApplication.clipboard()
            if cb is not None:
                cb.setText(item.text(1))
        elif chosen == act_copy_expr:
            cb = QApplication.clipboard()
            if cb is not None:
                cb.setText(expr)
        elif chosen == act_tshark:
            self.tshark_enrich_requested.emit()
