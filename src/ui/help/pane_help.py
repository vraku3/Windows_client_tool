"""Explain a built pane from explicit maps: controls by label, fields by attribute.

Only tooltips and an introduction are added; existing help is never replaced
and nothing about a control's behaviour changes. Unknown controls are left
alone on purpose, so the tooltip audit still reports them.
"""
from PyQt6.QtWidgets import (QAbstractButton, QAbstractSpinBox, QComboBox, QLineEdit,
                             QMenu, QTableWidget, QTabWidget, QToolBar, QTreeWidget, QWidget)

from ui.module_intro import add_module_intro

GENERIC = {
    "qt_tableview_cornerbutton": "Select all rows in this table. Only the selection changes.",
    "ScrollLeftButton": "Scroll the tab strip to reveal more tabs.",
    "ScrollRightButton": "Scroll the tab strip to reveal more tabs.",
}


def label_key(text):
    """A control's label without mnemonics, ellipses or a leading icon."""
    text = (text or "").replace("&&", "\0").replace("&", "").replace("\0", "&")
    text = text.replace("...", "").replace("…", "").strip()
    start = next((i for i, ch in enumerate(text) if ch.isalnum() or ch in "(.-"), len(text))
    return text[start:].strip()


def _set(widget, tip):
    if tip and not widget.toolTip():
        widget.setToolTip(tip)


def apply(root, intro=None, controls=None, headers=None, fields=None, tabs=None):
    """Decorate `root` and its existing children. Returns `root`."""
    controls = {label_key(k): v for k, v in (controls or {}).items()}
    tabs = {label_key(k): v for k, v in (tabs or {}).items()}
    headers, fields = headers or {}, fields or {}
    if intro and root.layout() is not None:
        add_module_intro(root, intro)
    widgets = [root, *root.findChildren(QWidget)]
    by_id = {}
    for owner in widgets:
        for name, tip in fields.items():
            widget = getattr(owner, name, None)
            if isinstance(widget, QWidget):
                by_id[id(widget)] = tip
    for widget in widgets:
        tip = by_id.get(id(widget)) or GENERIC.get(widget.objectName())
        if not tip and isinstance(widget, QAbstractButton):
            parent = widget.parentWidget()
            if isinstance(parent, QLineEdit):
                tip = "Clear the text in this box."
            else:
                tip = controls.get(label_key(widget.text()))
        elif not tip and isinstance(widget, QComboBox):
            tip = controls.get(label_key(widget.currentText()))
        elif not tip and isinstance(widget, QLineEdit):
            parent = widget.parentWidget()
            if not isinstance(parent, (QComboBox, QAbstractSpinBox)):
                tip = controls.get(label_key(widget.placeholderText()))
        _set(widget, tip)
        if isinstance(widget, QTabWidget):
            for i in range(widget.count()):
                text = tabs.get(label_key(widget.tabText(i))) or controls.get(label_key(widget.tabText(i)))
                if text and not widget.tabToolTip(i):
                    widget.setTabToolTip(i, text)
                page = widget.widget(i)
                # add_module_intro unwraps a QScrollArea page itself; checking
                # page.layout() here skipped every scrolling tab (Keys && Config).
                if text and page is not None:
                    add_module_intro(page, text, hosting_page=True)
        if isinstance(widget, QTableWidget):
            for col in range(widget.columnCount()):
                item = widget.horizontalHeaderItem(col)
                if item is not None and not item.toolTip() and headers.get(item.text()):
                    item.setToolTip(headers[item.text()])
        elif isinstance(widget, QTreeWidget):
            item = widget.headerItem()
            for col in range(widget.columnCount()):
                if not item.toolTip(col) and headers.get(item.text(col)):
                    item.setToolTip(col, headers[item.text(col)])
        if isinstance(widget, (QMenu, QToolBar)):
            for action in widget.actions():
                if action.isSeparator():
                    continue
                text = controls.get(label_key(action.text()))
                if text:
                    if not action.statusTip():
                        action.setStatusTip(text)
                    if label_key(action.toolTip()) in ("", label_key(action.text())):
                        action.setToolTip(text)
    return root
