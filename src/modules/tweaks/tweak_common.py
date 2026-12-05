"""Shared helpers, status tables and signals for the Tweaks pane."""
import logging
import os
from typing import Dict, List

from PyQt6.QtCore import pyqtSignal, QObject
from PyQt6.QtWidgets import (
    QLineEdit, QToolButton, QWidget,
)


from modules.tweaks.tweak_engine import (
    APPLIED, NOT_APPLIED, NOT_APPLICABLE, PARTIAL, UNKNOWN,
)
from modules.tweaks.tweak_categories import CATEGORY_FILES

logger = logging.getLogger(__name__)



def _escape(text: str) -> str:
    """Reasons quote registry data verbatim, and REG_SZ values can contain
    `<` — which would silently eat the rest of a rich-text QLabel."""
    return (text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;"))


def _repolish(widget: QWidget) -> None:
    """Re-evaluate QSS rules after a dynamic property changes."""
    style = widget.style()
    if style is not None:
        style.unpolish(widget)
        style.polish(widget)
    widget.update()


def _set_prop(widget: QWidget, name: str, value) -> None:
    """Set a Qt dynamic property and repolish only if the value changed."""
    if widget.property(name) != value:
        widget.setProperty(name, value)
        _repolish(widget)


def _enable_clear_button(line_edit: QLineEdit,
                         tooltip: str = "Clear the search filter text.") -> None:
    """Enable the built-in clear button and attach a tooltip to its internal
    QToolButton so tooltip audits report zero gaps."""
    line_edit.setClearButtonEnabled(True)
    for btn in line_edit.findChildren(QToolButton):
        if not btn.toolTip():
            btn.setToolTip(tooltip)


def _status_pill_severity(status: str) -> str:
    if status == APPLIED:
        return "green"
    if status == PARTIAL:
        return "amber"
    if status == UNKNOWN:
        return "blue"
    return ""


def _risk_pill_severity(risk: str) -> str:
    if risk == "high":
        return "red"
    if risk == "medium":
        return "amber"
    return "green"


def _format_steps_text(steps: List[Dict]) -> str:
    """Format tweak steps with step-type icons for monospace display."""
    lines = []
    for i, step in enumerate(steps):
        step_type = step.get("type", "unknown")
        if step_type == "registry":
            lines.append(
                f"🔑 [{i+1}] Registry: {step.get('key', '')}\\{step.get('value', '')} "
                f"= {step.get('data', '')} ({step.get('kind', 'DWORD')})"
            )
        elif step_type == "registry_delete":
            lines.append(
                f"🔑 [{i+1}] Registry Delete: {step.get('key', '')}\\{step.get('value', '')}"
            )
        elif step_type == "service":
            lines.append(
                f"⚙ [{i+1}] Service: {step.get('name', '')} → start_type={step.get('start_type', '')}"
            )
        elif step_type == "scheduled_task":
            lines.append(
                f"⏰ [{i+1}] Scheduled Task: {step.get('task_name', '')} → Disable"
            )
        elif step_type == "appx":
            lines.append(
                f"📦 [{i+1}] AppX Remove: {step.get('package', '')}"
            )
        elif step_type == "command":
            lines.append(
                f"💻 [{i+1}] Command: {step.get('cmd', '')}"
            )
        elif step_type == "script":
            lines.append(
                f"💻 [{i+1}] Script: {step.get('command', step.get('cmd', ''))}"
            )
        else:
            lines.append(f"• [{i+1}] {step_type}")
    return "\n".join(lines)


_DEFS_DIR = os.path.join(os.path.dirname(__file__), "definitions")
_CATEGORY_FILES = CATEGORY_FILES

#: How each verdict reads in the Status column, and which semantic colour it
#: takes. "Not Applicable" is deliberately grey rather than red — it is not a
#: failure; the target may be absent or Windows may refuse the write.
_STATUS_DISPLAY = {
    APPLIED:        ("✅ Applied",     "success"),
    NOT_APPLIED:    ("— Not Applied", None),
    PARTIAL:        ("◐ Partial",     "warning"),
    NOT_APPLICABLE: ("⊘ N/A",         None),
    UNKNOWN:        ("? Unknown",     "info"),
}

_STATUS_ROLES = {
    APPLIED:        "statusSuccess",
    PARTIAL:        "statusWarning",
    UNKNOWN:        "statusInfo",
}

#: Status filter dropdown -> status code. "All", "Applicable",
#: "Blocked for Safety", and "Blocked / N/A" are handled separately.
_FILTER_TO_STATUS = {
    "Applied":        APPLIED,
    "Not Applied":    NOT_APPLIED,
    "Partial":        PARTIAL,
    "Not Applicable": NOT_APPLICABLE,
    "Unknown":        UNKNOWN,
}


# ---------------------------------------------------------------------------
# Signals helper (must be QObject for pyqtSignal)
# ---------------------------------------------------------------------------

class _Signals(QObject):
    status_detected = pyqtSignal(str, str, str)  # tweak_id, status, reason
    apps_detected   = pyqtSignal(set, set, list)  # winget_ids, appx, desktop


# ---------------------------------------------------------------------------
# Clickable KPI Tile
# ---------------------------------------------------------------------------
