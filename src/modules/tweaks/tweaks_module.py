# src/modules/tweaks/tweaks_module.py
import logging
import os
from typing import Dict, List, Optional

from PyQt6.QtCore import Qt, pyqtSignal, QObject
from PyQt6.QtWidgets import (
    QApplication, QCheckBox, QComboBox, QDialog, QFileDialog, QFrame,
    QGroupBox, QHBoxLayout, QLabel, QLineEdit, QListWidget, QListWidgetItem,
    QMenu, QMessageBox, QProgressBar, QPushButton, QScrollArea, QSplitter,
    QTabWidget, QTextEdit, QToolButton, QVBoxLayout, QWidget,
)

from ui.app_facts import bind_list
from core.app_facts import AppKey, AppFactsIndex

from core.base_module import BaseModule
from core.module_groups import ModuleGroup
from core.widget_life import widget_is_valid
from core.worker import Worker
from modules.tweaks.tweak_engine import (
    APPLIED, NOT_APPLIED, NOT_APPLICABLE, PARTIAL, UNKNOWN, TweakEngine,
)
from modules.tweaks.os_context import get_os_context
from modules.tweaks.app_catalog import AppCatalog, PROTECTED_APPS_DEFAULT
from modules.tweaks.preset_manager import PresetManager
from modules.tweaks.tweak_categories import CATEGORY_FILES
from modules.gpresult.tweak_conflicts import policy_managed_tweak_keys
from core.semantic_colors import chrome, semantic
from core.table_ui import set_role
from ui.error_banner import ErrorBanner
from ui.module_intro import module_intro
from modules.tweaks.tweaks_help import (
    APPS_INTRO, CONTROL_HELP, INTRO, PRESET_HELP, RISK_HELP, SELECTION_HELP,
    STATUS_HELP, row_help,
)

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

class _ClickableKpiTile(QFrame):
    """Compact KPI tile that filters tweaks by status when clicked."""

    clicked = pyqtSignal(str)

    def __init__(self, label: str, filter_value: str, accent: str,
                 tooltip: str, parent: Optional[QWidget] = None):
        super().__init__(parent)
        self._filter_value = filter_value
        self.setObjectName("secKpiTile")
        self.setProperty("clickable", "true")
        self.setProperty("accent", accent)
        self.setProperty("active", "false")
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self.setToolTip(tooltip)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(12, 8, 12, 8)
        layout.setSpacing(2)

        self._caption = QLabel(label)
        self._caption.setObjectName("secKpiLabel")
        layout.addWidget(self._caption)

        self._value = QLabel("0")
        self._value.setObjectName("secKpiValue")
        layout.addWidget(self._value)

    def set_value(self, count: int) -> None:
        self._value.setText(str(count))

    def set_active(self, active: bool) -> None:
        _set_prop(self, "active", "true" if active else "false")

    def mousePressEvent(self, event) -> None:
        if event.button() == Qt.MouseButton.LeftButton:
            self.clicked.emit(self._filter_value)
        super().mousePressEvent(event)


# ---------------------------------------------------------------------------
# Review Selected Dialog
# ---------------------------------------------------------------------------

class _ReviewSelectedDialog(QDialog):
    """Modal summary of all tweaks and app changes currently selected."""

    def __init__(self, tweaks_by_category: Dict[str, List[Dict]],
                 app_changes: Dict[str, List[str]],
                 parent: Optional[QWidget] = None):
        super().__init__(parent)
        self.setWindowTitle("Review Selected Changes")
        self.resize(560, 440)
        self.apply_confirmed = False

        layout = QVBoxLayout(self)
        layout.setContentsMargins(14, 14, 14, 14)
        layout.setSpacing(10)

        total_tweaks = sum(len(v) for v in tweaks_by_category.values())
        total_apps = (len(app_changes.get("remove", []))
                      + len(app_changes.get("remove_winget", []))
                      + len(app_changes.get("install", [])))

        header = QLabel(
            f"Selected: {total_tweaks} tweak(s), {total_apps} app change(s)"
        )
        header.setObjectName("secHeroTitle")
        layout.addWidget(header)

        viewer = QTextEdit()
        viewer.setObjectName("mono")
        viewer.setReadOnly(True)

        lines: List[str] = []
        if total_tweaks == 0 and total_apps == 0:
            lines.append("Nothing is currently selected.")
        else:
            for category, tweaks in tweaks_by_category.items():
                if not tweaks:
                    continue
                lines.append(f"=== {category} ({len(tweaks)}) ===")
                for t in tweaks:
                    risk = t.get("risk", "low").upper()
                    lines.append(f"  • [{risk}] {t.get('name', t.get('id', ''))}")
                lines.append("")
            if app_changes.get("remove"):
                lines.append(f"=== Remove AppX Packages ({len(app_changes['remove'])}) ===")
                for pkg in app_changes["remove"]:
                    lines.append(f"  • {pkg}")
                lines.append("")
            if app_changes.get("remove_winget"):
                lines.append(f"=== Uninstall Desktop Programs ({len(app_changes['remove_winget'])}) ===")
                for app_id in app_changes["remove_winget"]:
                    lines.append(f"  • {app_id}")
                lines.append("")
            if app_changes.get("install"):
                lines.append(f"=== Install via winget ({len(app_changes['install'])}) ===")
                for wid in app_changes["install"]:
                    lines.append(f"  • {wid}")
                lines.append("")

        viewer.setPlainText("\n".join(lines).strip())
        layout.addWidget(viewer, stretch=1)

        btn_row = QHBoxLayout()
        btn_row.addStretch()

        close_btn = QPushButton("Close")
        close_btn.setObjectName("compactBtn")
        close_btn.setToolTip("Close this summary without applying any changes.")
        close_btn.clicked.connect(self.reject)
        btn_row.addWidget(close_btn)

        apply_btn = QPushButton("Apply Selected")
        apply_btn.setObjectName("secPrimaryBtn")
        apply_btn.setEnabled(total_tweaks > 0 or total_apps > 0)
        apply_btn.setToolTip("Proceed to apply the listed tweaks and app changes.")
        apply_btn.clicked.connect(self._on_apply)
        btn_row.addWidget(apply_btn)

        layout.addLayout(btn_row)

    def _on_apply(self) -> None:
        self.apply_confirmed = True
        self.accept()


# ---------------------------------------------------------------------------
# DetailsPanel — shows tweak info when a row is clicked
# ---------------------------------------------------------------------------

class _DetailsPanel(QFrame):
    """Side panel showing full details of a selected tweak."""

    apply_requested = pyqtSignal(dict)
    disable_requested = pyqtSignal(dict)

    def __init__(self, parent: Optional[QWidget] = None):
        super().__init__(parent)
        self.setObjectName("secPanelCard")
        self.setFrameShape(QFrame.Shape.StyledPanel)
        self.setMinimumWidth(300)
        self.setMaximumWidth(480)

        outer = QVBoxLayout(self)
        outer.setContentsMargins(10, 10, 10, 10)
        outer.setSpacing(8)

        scroll = QScrollArea()
        scroll.setObjectName("tweaksDetailScroll")
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.Shape.NoFrame)

        body = QWidget()
        body.setObjectName("tweaksDetailBody")
        layout = QVBoxLayout(body)
        layout.setContentsMargins(2, 2, 4, 2)
        layout.setSpacing(8)

        layout.addWidget(module_intro(
            "Review the selected tweak and its exact steps before applying. "
            "Apply needs administrator rights; undo is limited to recorded reversible steps."
        ))

        self._title = QLabel("Select a tweak")
        self._title.setWordWrap(True)
        set_role(self._title, "heading")
        layout.addWidget(self._title)

        # Badges row: Risk pill, Status pill, Category tag
        pill_row = QHBoxLayout()
        pill_row.setContentsMargins(0, 0, 0, 0)
        pill_row.setSpacing(6)

        self._risk = QLabel("")
        self._risk.setObjectName("secStatusPill")
        self._risk.setVisible(False)
        pill_row.addWidget(self._risk)

        self._status_pill = QLabel("")
        self._status_pill.setObjectName("secStatusPill")
        self._status_pill.setVisible(False)
        pill_row.addWidget(self._status_pill)

        self._category_tag = QLabel("")
        self._category_tag.setObjectName("secReadOnlyTag")
        self._category_tag.setVisible(False)
        pill_row.addWidget(self._category_tag)

        pill_row.addStretch()
        layout.addLayout(pill_row)

        self._status = QLabel()
        self._status.setWordWrap(True)
        layout.addWidget(self._status)

        self._desc = QLabel("Click a tweak to see its details.")
        self._desc.setWordWrap(True)
        self._desc.setObjectName("controlDescription")
        layout.addWidget(self._desc)

        # Safety callout banner
        self._safety_box = QFrame()
        self._safety_box.setObjectName("secNoticeBanner")
        safety_layout = QVBoxLayout(self._safety_box)
        safety_layout.setContentsMargins(8, 6, 8, 6)
        self._safety_label = QLabel()
        self._safety_label.setWordWrap(True)
        safety_layout.addWidget(self._safety_label)
        self._safety_box.hide()
        layout.addWidget(self._safety_box)

        # GPO callout strip
        self._policy_box = QFrame()
        self._policy_box.setObjectName("secInfoStrip")
        policy_layout = QVBoxLayout(self._policy_box)
        policy_layout.setContentsMargins(8, 6, 8, 6)
        self._policy_warning = QLabel()
        self._policy_warning.setWordWrap(True)
        policy_layout.addWidget(self._policy_warning)
        self._policy_box.hide()
        layout.addWidget(self._policy_box)

        # Steps header + Copy button
        steps_hdr = QHBoxLayout()
        steps_hdr.setContentsMargins(0, 2, 0, 0)
        steps_title = QLabel("Steps")
        steps_title.setObjectName("secSectionTitle")
        steps_hdr.addWidget(steps_title)
        steps_hdr.addStretch()
        self._copy_steps_btn = QPushButton("Copy Steps")
        self._copy_steps_btn.setObjectName("compactBtn")
        self._copy_steps_btn.setEnabled(False)
        self._copy_steps_btn.setToolTip(
            "Copy the displayed tweak steps to the clipboard; changes no Windows settings."
        )
        self._copy_steps_btn.clicked.connect(self._on_copy_steps)
        steps_hdr.addWidget(self._copy_steps_btn)
        layout.addLayout(steps_hdr)

        self._steps = QTextEdit()
        self._steps.setObjectName("mono")
        self._steps.setReadOnly(True)
        self._steps.setMinimumHeight(120)
        self._steps.setMaximumHeight(220)
        layout.addWidget(self._steps)

        self._presets = QLabel()
        self._presets.setWordWrap(True)
        set_role(self._presets, "muted")
        layout.addWidget(self._presets)

        layout.addStretch()
        scroll.setWidget(body)
        outer.addWidget(scroll, stretch=1)

        # Pinned bottom action buttons
        divider = QFrame()
        divider.setObjectName("secCardDivider")
        outer.addWidget(divider)

        action_row = QHBoxLayout()
        action_row.setContentsMargins(0, 0, 0, 0)
        action_row.setSpacing(6)

        self._apply_btn = QPushButton("Apply This Tweak")
        self._apply_btn.setObjectName("secPrimaryBtn")
        self._apply_btn.setEnabled(False)
        self._apply_btn.setToolTip(
            "Apply the displayed tweak; high-risk tweaks ask first, low and medium risk "
            "run immediately. Requires administrator rights; undo depends on its recorded steps."
        )
        action_row.addWidget(self._apply_btn, stretch=1)

        self._disable_btn = QPushButton("Disable / Undo")
        self._disable_btn.setObjectName("compactBtn")
        self._disable_btn.setEnabled(False)
        self._disable_btn.setToolTip(
            "Revert the latest recorded apply for the displayed tweak when it is Applied or Partial."
        )
        action_row.addWidget(self._disable_btn)

        outer.addLayout(action_row)

        self._tweak = None
        self._status_cache: Dict[str, tuple] = {}
        self._safety_reasons: Dict[str, str] = {}
        self._policy_managed: Dict[str, List[str]] = {}
        self._apply_btn.clicked.connect(self._on_apply_clicked)
        self._disable_btn.clicked.connect(self._on_disable_clicked)

    def set_policy_managed_map(self, policy_managed: Dict[str, List[str]]) -> None:
        """Tweak id -> Group-Policy-managed registry keys among its steps.

        From `tweak_conflicts.policy_managed_tweak_keys()` — see that
        docstring for the measured real-machine count (288 of 814 registry
        steps land in a `\\Policies\\` branch here). Set once, at widget
        build time; re-rendered on the next `set_tweak()`.
        """
        self._policy_managed = policy_managed
        if self._tweak is not None:
            self.set_tweak(self._tweak)

    def set_safety_reasons(self, reasons: Dict[str, str]) -> None:
        self._safety_reasons = reasons
        if self._tweak is not None:
            self._render_status(self._tweak["id"])

    def update_status(self, tweak_id: str, status: str, reason: str) -> None:
        """Remember every verdict, and repaint if it is the one on screen.

        Detection runs on a worker and lands row by row, so the panel is
        usually opened before the answer for that row arrives.
        """
        self._status_cache[tweak_id] = (status, reason)
        if self._tweak is not None and self._tweak.get("id") == tweak_id:
            self._render_status(tweak_id)

    def _render_status(self, tweak_id: str) -> None:
        status, reason = self._status_cache.get(tweak_id, (UNKNOWN, ""))
        safety_reason = self._safety_reasons.get(tweak_id, "")
        text, colour = _STATUS_DISPLAY.get(status, (status, None))
        label = text.split(" ", 1)[-1]
        muted_col = chrome("text_muted")
        shade = semantic(colour) if colour else muted_col

        self._status_pill.setText(text)
        _set_prop(self._status_pill, "severity", _status_pill_severity(status))
        self._status_pill.setToolTip(
            STATUS_HELP.get(status, STATUS_HELP[UNKNOWN])
            + ("\n" + reason if reason else "")
        )
        self._status_pill.setVisible(True)

        detail = f"<br><span style='color:{muted_col}'>{_escape(reason)}</span>" if reason else ""
        if safety_reason:
            detail += "<br><b>Blocked for safety</b><br>" + _escape(safety_reason)
            self._safety_label.setText(
                f"<b>🔒 Blocked for safety</b><br>{_escape(safety_reason)}"
            )
            self._safety_box.show()
        else:
            self._safety_box.hide()

        self._status.setToolTip(
            STATUS_HELP.get(status, STATUS_HELP[UNKNOWN])
            + ("\n" + reason if reason else "")
        )
        self._status.setText(
            f"<span style='color:{shade}'><b>STATUS: {label.upper()}</b></span>{detail}"
        )

        applicable = status != NOT_APPLICABLE and not safety_reason
        self._apply_btn.setEnabled(applicable)
        if self._tweak:
            self._apply_btn.setToolTip(
                "Apply this tweak; high risk asks first, low/medium runs immediately.\n\n"
                + row_help(self._tweak, status, reason)
            )
        if safety_reason:
            self._apply_btn.setToolTip(safety_reason)
        self._apply_btn.setText(
            "Blocked For Safety" if safety_reason else
            "Apply This Tweak" if applicable else "Not Applicable On This PC"
        )

        can_disable = status in (APPLIED, PARTIAL)
        self._disable_btn.setEnabled(can_disable)
        if self._tweak:
            self._disable_btn.setToolTip(
                "Disable reverts the latest recorded apply for this tweak without confirmation.\n\n"
                + row_help(self._tweak, status, reason)
            )

    def set_tweak(self, tweak: Optional[Dict]) -> None:
        self._tweak = tweak
        if tweak is None:
            self._title.setText("Select a tweak")
            self._risk.setText("")
            self._risk.setVisible(False)
            self._status_pill.setText("")
            self._status_pill.setVisible(False)
            self._category_tag.setText("")
            self._category_tag.setVisible(False)
            self._status.setText("")
            self._desc.setText("Click a tweak to see its details.")
            self._steps.setText("")
            self._copy_steps_btn.setEnabled(False)
            self._presets.setText("")
            self._policy_box.hide()
            self._safety_box.hide()
            self._apply_btn.setEnabled(False)
            self._disable_btn.setEnabled(False)
            return

        self._title.setText(tweak["name"])

        risk = tweak.get("risk", "low")
        self._risk.setText(f"RISK: {risk.upper()}")
        _set_prop(self._risk, "severity", _risk_pill_severity(risk))
        self._risk.setToolTip(RISK_HELP.get(risk, "Risk not specified."))
        self._risk.setVisible(True)

        category = tweak.get("category", "")
        if category:
            self._category_tag.setText(category)
            self._category_tag.setVisible(True)
        else:
            self._category_tag.setVisible(False)

        self._desc.setText(tweak.get("description", "No description."))

        managed_keys = self._policy_managed.get(tweak.get("id", ""))
        if managed_keys:
            info_color = semantic("info")
            muted_col = chrome("text_muted")
            key_list = "<br>".join(_escape(k) for k in managed_keys)
            self._policy_warning.setText(
                f"<span style='color:{info_color}'>&#9888; Writes into a Group "
                f"Policy managed branch:</span><br>{key_list}<br>"
                f"<span style='color:{muted_col}'>If this machine later gets a local "
                "or domain GPO for this path, it can take this tweak back "
                "without warning — see the Group Policy pane's Policy Audit "
                "tab for whether one exists today.</span>"
            )
            self._policy_box.show()
        else:
            self._policy_box.hide()

        steps_text = _format_steps_text(tweak.get("steps", []))
        self._steps.setPlainText(steps_text or "No steps defined.")
        self._copy_steps_btn.setEnabled(bool(steps_text))

        meta = [f"ID: {tweak.get('id', '')}",
                f"Category: {tweak.get('category', '')}"]
        applies = tweak.get("applies_to")
        if applies:
            meta.append("Applies to: " + ", ".join(
                f"{k}={v}" for k, v in applies.items()))
        self._presets.setText("\n".join(meta))

        self._render_status(tweak.get("id", ""))

    def _on_copy_steps(self) -> None:
        text = self._steps.toPlainText()
        if text:
            cb = QApplication.clipboard()
            if cb is not None:
                cb.setText(text)

    def _on_apply_clicked(self) -> None:
        if self._tweak is not None:
            self.apply_requested.emit(self._tweak)

    def _on_disable_clicked(self) -> None:
        if self._tweak is not None:
            self.disable_requested.emit(self._tweak)


# ---------------------------------------------------------------------------
# TweakRow — one row in a tweak tab
# ---------------------------------------------------------------------------

class TweakRow(QFrame):
    def __init__(self, tweak: Dict, parent: Optional[QWidget] = None,
                 policy_keys: Optional[List[str]] = None):
        super().__init__(parent)
        self.setObjectName("tweakRow")
        self.setFrameShape(QFrame.Shape.NoFrame)
        self.setProperty("selected", "false")
        self.setProperty("rowState", "default")
        self.setProperty("checked", "false")
        self.tweak = tweak
        self._safety_reason = ""
        self._compact = False
        self.setCursor(Qt.CursorShape.PointingHandCursor)

        layout = QHBoxLayout(self)
        layout.setContentsMargins(10, 6, 10, 6)
        layout.setSpacing(8)
        self._main_layout = layout

        self.checkbox = QCheckBox()
        self.checkbox.setAttribute(Qt.WidgetAttribute.WA_LayoutUsesWidgetRect, True)
        self.checkbox.stateChanged.connect(self._on_checked_changed)
        layout.addWidget(self.checkbox)

        # Two-line text stack: bold title + muted single-line subtitle
        text_col = QVBoxLayout()
        text_col.setContentsMargins(0, 0, 0, 0)
        text_col.setSpacing(2)

        name_label = QLabel(tweak["name"])
        name_label.setObjectName("tweakRowTitle")
        name_label.setProperty("muted", "false")
        name_label.setAttribute(Qt.WidgetAttribute.WA_LayoutUsesWidgetRect, True)
        text_col.addWidget(name_label)

        raw_desc = (tweak.get("description", "") or "").strip().replace("\n", " ")
        short_desc = raw_desc if len(raw_desc) <= 130 else raw_desc[:127].rstrip() + "…"
        self._subtitle_label = QLabel(short_desc)
        self._subtitle_label.setObjectName("tweakRowSubtitle")
        self._subtitle_label.setAttribute(Qt.WidgetAttribute.WA_LayoutUsesWidgetRect, True)
        if not short_desc:
            self._subtitle_label.setVisible(False)
        text_col.addWidget(self._subtitle_label)

        layout.addLayout(text_col, stretch=1)

        self.policy_keys = policy_keys
        self._safety_badge = QLabel("🔒 Safety")
        self._safety_badge.setObjectName("secStatusPill")
        self._safety_badge.setProperty("severity", "red")
        self._safety_badge.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self._safety_badge.setAttribute(Qt.WidgetAttribute.WA_LayoutUsesWidgetRect, True)
        self._safety_badge.setVisible(False)
        layout.addWidget(self._safety_badge)

        if policy_keys:
            gpo_badge = QLabel("GPO")
            gpo_badge.setObjectName("secStatusPill")
            gpo_badge.setProperty("severity", "blue")
            gpo_badge.setToolTip(
                "This tweak writes into a Group Policy managed registry "
                "branch — a future GPO can revert it without warning. See "
                "the details panel or the Group Policy pane's Policy Audit.")
            gpo_badge.setAlignment(Qt.AlignmentFlag.AlignCenter)
            gpo_badge.setAttribute(Qt.WidgetAttribute.WA_LayoutUsesWidgetRect, True)
            layout.addWidget(gpo_badge)

        risk = tweak.get("risk", "low")
        risk_label = QLabel(risk.upper())
        risk_label.setObjectName("secStatusPill")
        risk_label.setProperty("severity", _risk_pill_severity(risk))
        risk_label.setToolTip(RISK_HELP.get(risk, "Risk not specified."))
        risk_label.setMinimumWidth(58)
        risk_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        risk_label.setAttribute(Qt.WidgetAttribute.WA_LayoutUsesWidgetRect, True)
        layout.addWidget(risk_label)

        self.status = UNKNOWN
        self.status_reason = ""
        self._name_label = name_label

        self.status_label = QLabel("? Unknown")
        self.status_label.setObjectName("secStatusPill")
        self.status_label.setProperty("severity", "blue")
        self.status_label.setMinimumWidth(104)
        self.status_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.status_label.setAttribute(Qt.WidgetAttribute.WA_LayoutUsesWidgetRect, True)
        layout.addWidget(self.status_label)

        self.apply_btn = QPushButton("Apply")
        self.apply_btn.setObjectName("compactBtn")
        self.apply_btn.setMinimumWidth(68)
        self.apply_btn.setAttribute(Qt.WidgetAttribute.WA_LayoutUsesWidgetRect, True)
        layout.addWidget(self.apply_btn)

        self.disable_btn = QPushButton("Disable")
        self.disable_btn.setObjectName("compactBtn")
        self.disable_btn.setMinimumWidth(68)
        self.disable_btn.setToolTip("Revert this tweak back to how it was before it was applied")
        self.disable_btn.setAttribute(Qt.WidgetAttribute.WA_LayoutUsesWidgetRect, True)
        self.disable_btn.setVisible(False)  # only shown once status is detected as "applied"
        layout.addWidget(self.disable_btn)

        self._update_help()

    def _on_checked_changed(self) -> None:
        _set_prop(self, "checked", "true" if self.checkbox.isChecked() else "false")

    def set_selected(self, selected: bool) -> None:
        _set_prop(self, "selected", "true" if selected else "false")

    def set_compact(self, compact: bool) -> None:
        self._compact = compact
        has_desc = bool(self._subtitle_label.text())
        self._subtitle_label.setVisible(not compact and has_desc)
        if compact:
            self._main_layout.setContentsMargins(8, 3, 8, 3)
        else:
            self._main_layout.setContentsMargins(10, 6, 10, 6)

    def _update_row_state(self) -> None:
        if self._safety_reason:
            state = "blocked"
        elif self.status == APPLIED:
            state = "applied"
        elif self.status == PARTIAL:
            state = "partial"
        elif self.status == NOT_APPLICABLE:
            state = "na"
        else:
            state = "default"
        _set_prop(self, "rowState", state)

    def _update_help(self) -> None:
        tooltip = row_help(self.tweak, self.status, self.status_reason)
        if self._safety_reason:
            tooltip += "\n\nBlocked for safety: " + self._safety_reason
        if self.policy_keys:
            tooltip += "\n\nWrites into a Group Policy managed branch:\n" + "\n".join(self.policy_keys) + "\nA future local or domain Group Policy can overwrite these settings."
        self.setToolTip(tooltip)
        self._name_label.setToolTip(tooltip)
        self._subtitle_label.setToolTip(tooltip)
        self.checkbox.setToolTip("Select this tweak for Apply Selected; checking alone changes nothing.\n\n" + tooltip)
        self.apply_btn.setToolTip("Apply this tweak now; high risk asks first, low/medium runs immediately.\n\n" + tooltip)
        if self._safety_reason:
            self.apply_btn.setToolTip("Blocked for safety: " + self._safety_reason)
            self._safety_badge.setToolTip("Blocked for safety: " + self._safety_reason)
        self.disable_btn.setToolTip("Disable reverts the latest recorded apply for this tweak without confirmation.\n\n" + tooltip)
        self.status_label.setToolTip(STATUS_HELP.get(self.status, STATUS_HELP[UNKNOWN]) + ("\nReason: " + self.status_reason if self.status_reason else ""))

    def set_status(self, status: str, reason: str = "") -> None:
        """Show the verdict, and put the *why* one hover away.

        The reason is the whole point of the rewrite: "Not Applied" alone is
        indistinguishable from "we couldn't read the key", so every row now
        carries the sentence that produced its label.
        """
        self.status = status
        self.status_reason = reason

        text, _ = _STATUS_DISPLAY.get(status, (status, None))
        self.status_label.setText(text)
        _set_prop(self.status_label, "severity", _status_pill_severity(status))

        # A tweak with nothing to do here must not sit in a bulk selection and
        # then report a failure the user has to go and interpret.
        applicable = status != NOT_APPLICABLE and not self._safety_reason
        self.checkbox.setEnabled(applicable)
        self.apply_btn.setEnabled(applicable)
        if not applicable:
            self.checkbox.setChecked(False)
            self.apply_btn.setToolTip(f"Not applicable on this PC — {reason}")
            _set_prop(self._name_label, "muted", "true")
        else:
            _set_prop(self._name_label, "muted", "false")

        self.disable_btn.setVisible(status in (APPLIED, PARTIAL))
        self._update_row_state()
        self._update_help()

    @property
    def is_checked(self) -> bool:
        return self.checkbox.isChecked()

    def set_checked(self, checked: bool) -> None:
        self.checkbox.setChecked(checked and self.checkbox.isEnabled())

    def set_safety_reason(self, reason: str) -> None:
        self._safety_reason = reason
        self.apply_btn.setText("Blocked" if reason else "Apply")
        self._safety_badge.setVisible(bool(reason))
        self.set_status(self.status, self.status_reason)

    def _registry_paths(self) -> List[str]:
        paths = []
        for step in self.tweak.get("steps", []):
            if step.get("type") in ("registry", "registry_delete"):
                key = step.get("key", "")
                val = step.get("value", "")
                paths.append(f"{key}\\{val}" if val else key)
        return paths

    def contextMenuEvent(self, event) -> None:
        menu = QMenu(self)

        act_apply = menu.addAction("Apply")
        act_apply.setEnabled(self.apply_btn.isEnabled())
        act_apply.setToolTip("Apply this tweak now.")
        act_apply.triggered.connect(self.apply_btn.click)

        act_disable = menu.addAction("Disable / Undo")
        act_disable.setEnabled(self.status in (APPLIED, PARTIAL))
        act_disable.setToolTip("Revert the latest recorded apply for this tweak.")
        act_disable.triggered.connect(self.disable_btn.click)

        menu.addSeparator()

        tweak_id = self.tweak.get("id", "")
        act_copy_id = menu.addAction("Copy Tweak ID")
        act_copy_id.setEnabled(bool(tweak_id))
        act_copy_id.setToolTip("Copy this tweak's unique identifier to the clipboard.")
        act_copy_id.triggered.connect(
            lambda: QApplication.clipboard().setText(tweak_id)
            if QApplication.clipboard() else None
        )

        reg_paths = self._registry_paths()
        act_copy_reg = menu.addAction("Copy Registry Path(s)")
        act_copy_reg.setEnabled(bool(reg_paths))
        act_copy_reg.setToolTip("Copy all registry key/value paths referenced by this tweak.")
        act_copy_reg.triggered.connect(
            lambda: QApplication.clipboard().setText("\n".join(reg_paths))
            if QApplication.clipboard() else None
        )

        menu.exec(event.globalPos())
        event.accept()   # handled: do not also open the parent's menu


# ---------------------------------------------------------------------------
# TweakTab — one category tab (Privacy, Performance, etc.)
# ---------------------------------------------------------------------------

class TweakTab(QWidget):
    # Signal emitted when row selection should show details
    row_selected = pyqtSignal(dict)
    # Signal emitted whenever row checkmarks change
    selection_changed = pyqtSignal()

    def __init__(self, tweaks: List[Dict], parent: Optional[QWidget] = None,
                 policy_managed: Optional[Dict[str, List[str]]] = None,
                 safety_reasons: Optional[Dict[str, str]] = None):
        super().__init__(parent)
        self._tweaks = tweaks
        policy_managed = policy_managed or {}
        safety_reasons = safety_reasons or {}
        self._rows: Dict[str, TweakRow] = {}
        self._selected_tweak_id: Optional[str] = None
        self._filter_text = ""
        self._filter_risk = "all"
        self._filter_status = "all"

        layout = QVBoxLayout(self)
        layout.setContentsMargins(4, 4, 4, 4)
        layout.setSpacing(6)

        category = tweaks[0].get("category", "Windows") if tweaks else "Windows"
        layout.addWidget(module_intro(
            f"Review {category} tweaks and their detected settings on this PC. "
            "Apply changes Windows with administrator rights; selecting rows alone changes nothing. "
            "Disable restores recorded settings where supported; commands and app removals need separate recovery."))

        # Control bar
        bar = QHBoxLayout()
        bar.setContentsMargins(2, 2, 2, 2)
        bar.setSpacing(6)

        self._select_all_btn = QPushButton("Select All")
        self._select_all_btn.setObjectName("compactBtn")
        # A fixed width crops the label when the label is wider: these were
        # picked by eye and "Select Applied" (111px) had been given 100.
        # A minimum keeps the tidy alignment without ever cutting the text.
        self._select_all_btn.setMinimumWidth(
            max(80, self._select_all_btn.sizeHint().width()))
        self._select_all_btn.clicked.connect(self.select_all)
        bar.addWidget(self._select_all_btn)

        self._deselect_all_btn = QPushButton("Deselect All")
        self._deselect_all_btn.setObjectName("compactBtn")
        self._deselect_all_btn.setMinimumWidth(
            max(90, self._deselect_all_btn.sizeHint().width()))
        self._deselect_all_btn.clicked.connect(self.deselect_all)
        bar.addWidget(self._deselect_all_btn)

        self._select_applied_btn = QPushButton("Select Applied")
        self._select_applied_btn.setObjectName("compactBtn")
        self._select_applied_btn.setMinimumWidth(
            max(100, self._select_applied_btn.sizeHint().width()))
        self._select_applied_btn.clicked.connect(
            lambda: self._select_by_status_filtered("applied"))
        bar.addWidget(self._select_applied_btn)

        self._select_not_btn = QPushButton("Select Not Applied")
        self._select_not_btn.setObjectName("compactBtn")
        self._select_not_btn.setMinimumWidth(
            max(110, self._select_not_btn.sizeHint().width()))
        self._select_not_btn.clicked.connect(
            lambda: self._select_by_status_filtered("not_applied"))
        bar.addWidget(self._select_not_btn)

        bar.addStretch()

        self._count_label = QLabel("0 selected")
        self._count_label.setObjectName("secSectionMeta")
        bar.addWidget(self._count_label)

        for button in (self._select_all_btn, self._deselect_all_btn,
                       self._select_applied_btn, self._select_not_btn):
            button.setToolTip(SELECTION_HELP[button.text()])
        self._count_label.setToolTip("Number of checked rows in this category, including filtered-out rows; checking does not mean applied.")
        layout.addLayout(bar)

        # Scroll area with rows
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(scroll.Shape.NoFrame)

        container = QWidget()
        self._container_layout = QVBoxLayout(container)
        self._container_layout.setSpacing(4)
        self._container_layout.setContentsMargins(2, 2, 4, 2)

        for tweak in tweaks:
            row = TweakRow(tweak, policy_keys=policy_managed.get(tweak["id"]))
            row.set_safety_reason(safety_reasons.get(tweak["id"], ""))
            self._rows[tweak["id"]] = row
            self._container_layout.addWidget(row)

        self._container_layout.addStretch()
        scroll.setWidget(container)
        layout.addWidget(scroll, stretch=1)

        # Wire selection count update
        for row in self._rows.values():
            row.checkbox.stateChanged.connect(self._on_selection_changed)

    def set_compact(self, compact: bool) -> None:
        self._container_layout.setSpacing(2 if compact else 4)
        for row in self._rows.values():
            row.set_compact(compact)

    def set_selected_tweak(self, tweak_id: Optional[str]) -> None:
        self._selected_tweak_id = tweak_id
        for tid, row in self._rows.items():
            row.set_selected(tid == tweak_id)

    def set_row_apply_handler(self, handler) -> None:
        for row in self._rows.values():
            row.apply_btn.clicked.connect(lambda _, r=row: handler(r))

    def set_row_disable_handler(self, handler) -> None:
        for row in self._rows.values():
            row.disable_btn.clicked.connect(lambda _, r=row: handler(r))

    def _on_selection_changed(self) -> None:
        count = sum(1 for r in self._rows.values() if r.is_checked)
        self._count_label.setText(f"{count} selected")
        self.selection_changed.emit()

    def set_status(self, tweak_id: str, status: str, reason: str = "") -> None:
        if tweak_id in self._rows:
            self._rows[tweak_id].set_status(status, reason)

    def status_counts(self) -> Dict[str, int]:
        counts: Dict[str, int] = {}
        for row in self._rows.values():
            counts[row.status] = counts.get(row.status, 0) + 1
        return counts

    def safety_blocked_count(self) -> int:
        return sum(1 for row in self._rows.values() if row._safety_reason)

    def selected_tweaks(self) -> List[Dict]:
        return [t for t in self._tweaks
                if self._rows[t["id"]].is_checked]

    def apply_preset(self, tweak_ids: List[str]) -> None:
        for tweak_id, row in self._rows.items():
            row.set_checked(tweak_id in tweak_ids)

    def current_state(self) -> List[str]:
        return [t["id"] for t in self._tweaks
                if self._rows[t["id"]].is_checked]

    def select_all(self) -> None:
        for row in self._rows.values():
            row.set_checked(True)

    def deselect_all(self) -> None:
        for row in self._rows.values():
            row.set_checked(False)

    def select_by_status(self, status: str) -> None:
        """status: a status code, or 'all'.

        Matches on the row's stored status code, not on its label text — the
        old substring test selected every "Not Applied" row when asked for
        "Applied", because one string contains the other.
        """
        for row in self._rows.values():
            if not row.checkbox.isEnabled():
                continue
            if status == "all" or row.status == status:
                row.set_checked(True)
        self._on_selection_changed()

    def _select_by_status_filtered(self, status: str) -> None:
        """Select exactly the rows with this status, clearing the rest."""
        for row in self._rows.values():
            row.set_checked(row.checkbox.isEnabled() and row.status == status)
        self._on_selection_changed()

    def mousePressEvent(self, event) -> None:
        # Find which row was clicked
        child = self.childAt(event.pos())
        if child:
            for tid, row in self._rows.items():
                if row is child or row.isAncestorOf(child):
                    self.set_selected_tweak(tid)
                    self.row_selected.emit(row.tweak)
                    break
        super().mousePressEvent(event)


# ---------------------------------------------------------------------------
# AppManagerTab
# ---------------------------------------------------------------------------

class AppManagerTab(QWidget):
    """Remove installed packages, install catalogued ones.

    Everything below the queues was already implemented and unreachable:
    `AppCatalog.install_app`, `.remove_appx` and `.remove_app_winget`
    all existed, and nothing in the UI ever called them. The Apply
    Changes button was connected to nothing, the installed list's
    itemChanged was connected to nothing, and the module's own Apply
    Selected never looked at this tab -- so checking anything here and
    pressing Apply answered "Check at least one tweak to apply."
    """

    #: Someone pressed Apply Changes. The module does the work: this tab
    #: knows what is queued, not how to install anything.
    apply_requested = pyqtSignal()
    selection_changed = pyqtSignal()

    def __init__(self, catalog: AppCatalog, config,
                 parent: Optional[QWidget] = None):
        super().__init__(parent)
        self._catalog = catalog
        self._config = config
        self._protected = set(
            config.get("tweaks.protected_apps", list(PROTECTED_APPS_DEFAULT))
            if config is not None else list(PROTECTED_APPS_DEFAULT)
        )
        self._remove_queue: set = set()
        #: Win32/desktop apps, queued by winget id. Kept apart from
        #: `_remove_queue` because they are removed by a different command --
        #: `winget uninstall`, not `Remove-AppxPackage`.
        self._remove_winget_queue: set = set()
        self._install_queue: set = set()
        #: True while a list is being rebuilt. setCheckState() fires
        #: itemChanged for every row, so without this a refresh of the
        #: installed list would queue every package on the machine for
        #: removal.
        self._populating = False
        self._applying = False

        layout = QVBoxLayout(self)
        layout.setContentsMargins(6, 6, 6, 6)
        layout.setSpacing(6)
        layout.addWidget(module_intro(APPS_INTRO))

        # Filter bar card
        filter_frame = QFrame()
        filter_frame.setObjectName("secFilterBar")
        filter_bar = QHBoxLayout(filter_frame)
        filter_bar.setContentsMargins(10, 6, 10, 6)
        filter_bar.setSpacing(8)

        filter_bar.addWidget(QLabel("Search:"))
        self._search_input = QLineEdit()
        self._search_input.setPlaceholderText("Search installed AppX, desktop programs, and catalog...")
        self._search_input.setToolTip(
            "Filter installed AppX packages, desktop programs, and the install catalog simultaneously; "
            "hidden items keep their queued checkmarks."
        )
        _enable_clear_button(self._search_input, "Clear the app search filter.")
        self._search_input.textChanged.connect(self._apply_app_filters)
        filter_bar.addWidget(self._search_input, stretch=1)

        filter_bar.addWidget(QLabel("Category:"))
        self._cat_combo = QComboBox()
        self._cat_combo.setToolTip("Filter the available installation catalog by category; queued installs and removals remain queued. This changes no installed apps.")
        self._cat_combo.addItem("All")
        if catalog is not None:
            self._cat_combo.addItems(catalog.categories())
        self._cat_combo.currentTextChanged.connect(self._refresh_catalog_list)
        filter_bar.addWidget(self._cat_combo)

        self._hide_protected_chip = QPushButton("Hide Protected 🔒")
        self._hide_protected_chip.setObjectName("filterChip")
        self._hide_protected_chip.setCheckable(True)
        self._hide_protected_chip.setToolTip(
            "Hide protected system apps that cannot be queued for removal; this changes no installed apps."
        )
        self._hide_protected_chip.toggled.connect(self._apply_app_filters)
        filter_bar.addWidget(self._hide_protected_chip)

        layout.addWidget(filter_frame)

        splitter = QSplitter(Qt.Orientation.Vertical)

        # Installed section
        self._installed_group = QGroupBox("AppX (0) — Installed Packages (check to remove)")
        ig_layout = QVBoxLayout(self._installed_group)
        self._installed_list = QListWidget()
        self._installed_list.itemChanged.connect(
            self._on_installed_item_changed)
        ig_layout.addWidget(self._installed_list)
        splitter.addWidget(self._installed_group)

        # Desktop apps section. AppX packages are only half of what is
        # installed on a Windows machine, and usually the less interesting
        # half: TreeSize's AppX package is just its shell context menu, while
        # TreeSize itself is an ordinary program with a registry uninstall
        # entry, which this tab had no way to touch.
        self._desktop_group = QGroupBox(
            "Desktop (0) — Installed Programs via Win32/winget (check to remove)")
        dg_layout = QVBoxLayout(self._desktop_group)
        self._desktop_list = QListWidget()
        self._desktop_list.itemChanged.connect(self._on_desktop_item_changed)
        dg_layout.addWidget(self._desktop_list)
        splitter.addWidget(self._desktop_group)

        # Catalog section
        self._catalog_group = QGroupBox("Catalog (0) — Available to Install (via winget)")
        cg_layout = QVBoxLayout(self._catalog_group)
        self._catalog_list = QListWidget()
        self._catalog_list.itemChanged.connect(self._on_catalog_item_changed)
        cg_layout.addWidget(self._catalog_list)
        splitter.addWidget(self._catalog_group)

        layout.addWidget(splitter, stretch=1)

        # Apply bar card
        apply_frame = QFrame()
        apply_frame.setObjectName("secCategoryBar")
        apply_bar = QHBoxLayout(apply_frame)
        apply_bar.setContentsMargins(10, 6, 10, 6)
        apply_bar.setSpacing(8)

        self._apply_label = QLabel("No changes queued")
        apply_bar.addWidget(self._apply_label)
        apply_bar.addStretch()

        self._clear_queue_btn = QPushButton("Clear Queue")
        self._clear_queue_btn.setObjectName("compactBtn")
        self._clear_queue_btn.setEnabled(False)
        self._clear_queue_btn.setToolTip(
            "Uncheck all queued app installs and removals; this changes no installed apps."
        )
        self._clear_queue_btn.clicked.connect(self.clear_queues)
        apply_bar.addWidget(self._clear_queue_btn)

        self._apply_btn = QPushButton("Apply Changes")
        self._apply_btn.setObjectName("secPrimaryBtn")
        self._apply_btn.setEnabled(False)
        self._apply_btn.clicked.connect(self.apply_requested)
        apply_bar.addWidget(self._apply_btn)
        layout.addWidget(apply_frame)

        self._apply_btn.setToolTip("Confirm and apply queued app installs and removals together with checked tweaks across all categories. Installers may need administrator rights; removed apps need separate reinstallation and their data is not restored by Revert.")
        self._apply_label.setToolTip("Counts queued removals and installs, not completed changes. Press Apply Changes to confirm and run them.")
        self._installed_list.setToolTip("Installed packaged apps reported by Windows; check to queue removal, then Apply Changes asks for confirmation. Locked entries are protected. Revert cannot restore removed apps and their data.")
        self._desktop_list.setToolTip("Installed programs reported by winget; check to queue an uninstall, then Apply Changes asks for confirmation. The program's uninstaller may ask for administrator rights; reinstall separately to recover.")
        self._catalog_list.setToolTip("Bundled installation catalog; check to queue an install through winget. Apply Changes asks for confirmation; installers can require administrator rights. Already-detected apps cannot be selected.")
        if catalog is not None:
            self._refresh_catalog_list()

    def _apply_app_filters(self) -> None:
        query = self._search_input.text().strip().lower()
        hide_protected = self._hide_protected_chip.isChecked()

        def _filter_list(lw: QListWidget, check_protected: bool) -> int:
            visible = 0
            for i in range(lw.count()):
                item = lw.item(i)
                text_match = not query or query in item.text().lower() or query in str(item.data(Qt.ItemDataRole.UserRole) or "").lower()
                is_prot = check_protected and not (item.flags() & Qt.ItemFlag.ItemIsEnabled)
                show = text_match and (not hide_protected or not is_prot)
                item.setHidden(not show)
                if show:
                    visible += 1
            return visible

        appx_vis = _filter_list(self._installed_list, True)
        desk_vis = _filter_list(self._desktop_list, True)
        cat_vis = _filter_list(self._catalog_list, False)

        appx_tot = self._installed_list.count()
        desk_tot = self._desktop_list.count()
        cat_tot = self._catalog_list.count()

        appx_cnt = f"{appx_vis}/{appx_tot}" if appx_vis != appx_tot else str(appx_tot)
        desk_cnt = f"{desk_vis}/{desk_tot}" if desk_vis != desk_tot else str(desk_tot)
        cat_cnt = f"{cat_vis}/{cat_tot}" if cat_vis != cat_tot else str(cat_tot)

        self._installed_group.setTitle(f"AppX ({appx_cnt}) — Installed Packages (check to remove)")
        self._desktop_group.setTitle(f"Desktop ({desk_cnt}) — Installed Programs via Win32/winget (check to remove)")
        self._catalog_group.setTitle(f"Catalog ({cat_cnt}) — Available to Install (via winget)")

    def populate_installed(self, installed_appx: set) -> None:
        self._populating = True
        AppFactsIndex.invalidate()
        self._installed_list.clear()
        for pkg in sorted(installed_appx):
            item = QListWidgetItem(pkg)
            item.setFlags(item.flags() | Qt.ItemFlag.ItemIsUserCheckable)
            if pkg in self._protected:
                item.setCheckState(Qt.CheckState.Unchecked)
                item.setFlags(item.flags() & ~Qt.ItemFlag.ItemIsEnabled)
                item.setText(f"{pkg}  🔒")
            else:
                item.setCheckState(Qt.CheckState.Unchecked)
            item.setData(Qt.ItemDataRole.UserRole, pkg)
            item.setToolTip(f"{pkg}: installed Windows app package. Checking queues removal after confirmation; locked entries are protected. Revert cannot restore the app or its data.")
            self._installed_list.addItem(item)
            bind_list(self._installed_list, item, AppKey(name=pkg, package_name=pkg))
        self._populating = False
        # A package that has since been removed must not linger in the queue.
        self._remove_queue &= set(installed_appx)
        self._apply_app_filters()
        self._update_apply_label()

    def populate_installed_desktop(self, apps: list) -> None:
        """Fill the desktop-app list from `winget list` rows.

        Same guard as the AppX list: setCheckState fires itemChanged for every
        row, so without `_populating` a refresh queues every program on the
        machine for removal.
        """
        self._populating = True
        AppFactsIndex.invalidate()
        self._desktop_list.clear()
        for app in sorted(apps, key=lambda a: a.name.lower()):
            item = QListWidgetItem(app.display)
            item.setFlags(item.flags() | Qt.ItemFlag.ItemIsUserCheckable)
            item.setCheckState(
                Qt.CheckState.Checked
                if app.app_id in self._remove_winget_queue
                else Qt.CheckState.Unchecked)
            if app.name in self._protected or app.app_id in self._protected:
                item.setFlags(item.flags() & ~Qt.ItemFlag.ItemIsEnabled)
                item.setText(f"{app.display}  🔒")
            # The row shows a human name; what winget needs is the id.
            item.setData(Qt.ItemDataRole.UserRole, app.app_id)
            item.setToolTip(f"{app.display}\nwinget identifier: {app.app_id}. Check to queue uninstall after confirmation; reinstall separately to recover the app. Revert does not restore its data.")
            self._desktop_list.addItem(item)
            bind_list(self._desktop_list, item, AppKey(name=app.name, winget_id=app.app_id))
        self._populating = False
        self._remove_winget_queue &= {app.app_id for app in apps}
        #: Names of what is installed, for the catalog list: plenty of apps
        #: are installed under a registry id winget invented
        #: (`ARP\Machine\X86\Google Chrome`) rather than under the id the
        #: catalog knows them by, and an id-only check offers to install a
        #: browser that is already on the machine.
        self._desktop_names = {app.name.lower() for app in apps}
        self._apply_app_filters()
        self._update_apply_label()

    def _on_desktop_item_changed(self, item: QListWidgetItem) -> None:
        if self._populating:
            return
        app_id = item.data(Qt.ItemDataRole.UserRole)
        if app_id is None:
            return
        if item.checkState() == Qt.CheckState.Checked:
            if app_id in self._protected:
                logger.warning("refusing to queue protected app %s", app_id)
                return
            self._remove_winget_queue.add(app_id)
        else:
            self._remove_winget_queue.discard(app_id)
        self._update_apply_label()

    def populate_installed_winget(self, installed_ids: set) -> None:
        self._installed_winget = installed_ids
        self._refresh_catalog_list()

    def _refresh_catalog_list(self) -> None:
        self._populating = True
        cat = self._cat_combo.currentText()
        entries = self._catalog.filter_by_category(cat)
        installed = getattr(self, "_installed_winget", set())
        self._catalog_list.clear()
        for entry in entries:
            item = QListWidgetItem(
                f"{entry['name']}  ({entry['publisher']})")
            item.setFlags(item.flags() | Qt.ItemFlag.ItemIsUserCheckable)
            # Exact name match only. Prefixes would mark Notepad++
            # installed because Notepad is.
            already = (entry["winget_id"] in installed
                       or entry["name"].lower() in
                       getattr(self, "_desktop_names", set()))
            item.setCheckState(
                Qt.CheckState.Checked if entry["winget_id"] in self._install_queue
                else Qt.CheckState.Unchecked
            )
            if already:
                item.setFlags(item.flags() & ~Qt.ItemFlag.ItemIsEnabled)
                item.setText(item.text() + "  ✅ Installed")
            item.setData(Qt.ItemDataRole.UserRole, entry["winget_id"])
            item.setToolTip(entry.get("description", "") + "\nwinget identifier: " + entry["winget_id"] + ". Check to queue installation; Apply Changes asks first. An installed badge means detected by identifier or exact name, not verified program health.")
            self._catalog_list.addItem(item)
        self._populating = False
        self._apply_app_filters()
        self._update_apply_label()

    def _on_installed_item_changed(self, item: QListWidgetItem) -> None:
        """A checked package is queued for removal.

        Protected packages are refused here as well as being disabled in
        the list: the flag stops a person clicking them, and this stops
        anything else putting one in the queue.
        """
        if self._populating:
            return
        pkg = item.data(Qt.ItemDataRole.UserRole)
        if pkg is None:
            return
        if item.checkState() == Qt.CheckState.Checked:
            if pkg in self._protected:
                logger.warning("refusing to queue protected package %s",
                               pkg)
                return
            self._remove_queue.add(pkg)
        else:
            self._remove_queue.discard(pkg)
        self._update_apply_label()

    def queued_changes(self) -> Dict[str, List[str]]:
        """What this tab would do, in a stable order."""
        return {"remove": sorted(self._remove_queue),
                "remove_winget": sorted(self._remove_winget_queue),
                "install": sorted(self._install_queue)}

    def has_queued_changes(self) -> bool:
        return bool(self._remove_queue or self._remove_winget_queue
                    or self._install_queue)

    def clear_queues(self) -> None:
        self._remove_queue.clear()
        self._remove_winget_queue.clear()
        self._install_queue.clear()
        self._populating = True
        for lw in (self._installed_list, self._desktop_list, self._catalog_list):
            for i in range(lw.count()):
                item = lw.item(i)
                if item.checkState() == Qt.CheckState.Checked:
                    item.setCheckState(Qt.CheckState.Unchecked)
        self._populating = False
        self._update_apply_label()

    def set_applying(self, applying: bool) -> None:
        """Grey out Apply Changes while a run is in flight.

        Without this the tab's own button stayed live during an apply and a
        second click started a second winget, which fails because the first
        is still holding the installer -- and that failure was reported as
        the result.
        """
        self._applying = applying
        if applying:
            self._apply_btn.setEnabled(False)
            self._clear_queue_btn.setEnabled(False)
        else:
            self._update_apply_label()

    def _on_catalog_item_changed(self, item: QListWidgetItem) -> None:
        if self._populating:
            return
        wid = item.data(Qt.ItemDataRole.UserRole)
        if item.checkState() == Qt.CheckState.Checked:
            self._install_queue.add(wid)
        else:
            self._install_queue.discard(wid)
        self._update_apply_label()

    def _update_apply_label(self) -> None:
        if getattr(self, "_applying", False):
            return
        n_remove = len(self._remove_queue) + len(self._remove_winget_queue)
        n_install = len(self._install_queue)
        if n_remove + n_install == 0:
            self._apply_label.setText("No changes queued")
            self._apply_btn.setEnabled(False)
            self._clear_queue_btn.setEnabled(False)
        else:
            self._apply_label.setText(
                f"Remove {n_remove}, Install {n_install}")
            self._apply_btn.setEnabled(True)
            self._clear_queue_btn.setEnabled(True)
        self.selection_changed.emit()


# ---------------------------------------------------------------------------
# TweaksModule
# ---------------------------------------------------------------------------

class TweaksModule(BaseModule):
    name         = "Tweaks"
    icon         = "🧹"
    description  = "Debloater, privacy, performance, telemetry and UI tweaks."
    requires_admin = True
    group        = ModuleGroup.OPTIMIZE

    def __init__(self):
        super().__init__()
        self._widget: Optional[QWidget] = None
        self._tab_widgets: Dict[str, TweakTab] = {}
        self._app_tab: Optional[AppManagerTab] = None
        self._applying = False
        self._engine: Optional[TweakEngine] = None
        self._preset_mgr: Optional[PresetManager] = None
        self._catalog: Optional[AppCatalog] = None
        self._progress: Optional[QProgressBar] = None
        self._log_output: Optional[QTextEdit] = None
        self._log_container: Optional[QWidget] = None
        self._log_toggle_btn: Optional[QPushButton] = None
        self._tabs: Optional[QTabWidget] = None
        self._signals = _Signals()
        self._details_panel: Optional[_DetailsPanel] = None
        self._kpi_tiles: Dict[str, _ClickableKpiTile] = {}
        self._selection_pill: Optional[QLabel] = None
        self._match_count_label: Optional[QLabel] = None
        self._filter_chips: Dict[str, QPushButton] = {}
        self._syncing_filters = False

    # ------------------------------------------------------------------
    # BaseModule lifecycle
    # ------------------------------------------------------------------

    def on_start(self, app) -> None:
        self.app = app
        self._engine = TweakEngine(backup_service=app.backup)
        self._preset_mgr = PresetManager()
        self._catalog = AppCatalog()

    def on_stop(self) -> None:
        self.cancel_all_workers()

    def on_activate(self) -> None:
        # Re-check every time the tab is opened, not just the first time — the
        # underlying registry/service/appx state can change from outside this
        # screen (a manual revert, another tool, a previous session), and a
        # stale "Applied"/"Not Applied" label is actively misleading.
        self._detect_statuses()
        self._detect_apps()

    def on_deactivate(self) -> None:
        self.cancel_all_workers()

    def get_status_info(self) -> str:
        return "Tweaks & Debloater"

    # ------------------------------------------------------------------
    # Widget
    # ------------------------------------------------------------------

    def create_widget(self) -> QWidget:
        self._widget = QWidget()
        layout = QVBoxLayout(self._widget)
        layout.setContentsMargins(8, 8, 8, 8)
        layout.setSpacing(6)

        layout.addWidget(module_intro(INTRO))

        self._error_banner = ErrorBanner()
        self._error_banner.hide()
        for button in self._error_banner.findChildren(QPushButton):
            button.setToolTip("Dismiss this error message; it does not retry the operation or undo any changes.")
        layout.addWidget(self._error_banner)

        # Hero header + Clickable KPI strip
        layout.addWidget(self._build_hero_header())
        layout.addWidget(self._build_kpi_strip())

        # Preset bar + Search & filter bar
        layout.addWidget(self._build_preset_toolbar())
        layout.addWidget(self._build_search_bar())

        # Main: tabs with details panel side-by-side
        main_splitter = QSplitter(Qt.Orientation.Horizontal)

        all_tweaks: List[Dict] = []
        category_tweaks: Dict[str, List[Dict]] = {}
        for category, filename in _CATEGORY_FILES.items():
            path = os.path.join(_DEFS_DIR, filename)
            tweaks = TweakEngine.load_definitions(path)
            category_tweaks[category] = tweaks
            all_tweaks.extend(tweaks)

        # Which of these tweaks write into a Group-Policy-managed registry
        # branch (`\Policies\...`) -- a fact about the DEFINITION, computed
        # once here rather than per-row. See policy_managed_tweak_keys()'s
        # docstring for the measured real-machine count.
        try:
            policy_managed = policy_managed_tweak_keys(tweaks=all_tweaks)
        except Exception:
            logger.warning("Could not compute policy-managed tweak keys", exc_info=True)
            policy_managed = {}

        self._tabs = QTabWidget()
        for category, tweaks in category_tweaks.items():
            safety_reasons = {t["id"]: self._engine.safety_reason(t) for t in tweaks}
            tab = TweakTab(tweaks, policy_managed=policy_managed,
                           safety_reasons=safety_reasons)
            tab._category_name = category
            self._tab_widgets[category] = tab
            index = self._tabs.addTab(tab, category)
            self._tabs.setTabToolTip(index, f"{category}: review settings, select tweaks and apply with administrator rights. Disable restores recorded reversible steps; selection alone changes nothing.")
            tab.row_selected.connect(self._on_row_selected)
            tab.selection_changed.connect(self._update_selection_summary)
            tab.set_row_apply_handler(self._on_row_apply)
            tab.set_row_disable_handler(self._on_row_disable)

        config = self.app.config if self.app else None
        self._app_tab = AppManagerTab(self._catalog, config)
        # Its own Apply Changes button and the bottom bar's Apply Selected do
        # the same thing, so whichever one is pressed, what is checked happens.
        self._app_tab.apply_requested.connect(self._on_apply)
        self._app_tab.selection_changed.connect(self._update_selection_summary)
        index = self._tabs.addTab(self._app_tab, "Apps")
        self._tabs.setTabToolTip(index, APPS_INTRO)

        main_splitter.addWidget(self._tabs)

        self._details_panel = _DetailsPanel()
        self._details_panel.set_policy_managed_map(policy_managed)
        self._details_panel.set_safety_reasons(
            {t["id"]: self._engine.safety_reason(t) for t in all_tweaks})
        self._details_panel.apply_requested.connect(self._on_apply_single_tweak)
        self._details_panel.disable_requested.connect(self._on_disable_single_tweak)
        main_splitter.addWidget(self._details_panel)
        main_splitter.setSizes([720, 340])

        layout.addWidget(main_splitter, stretch=1)

        layout.addWidget(self._build_bottom_bar())
        self._signals.status_detected.connect(self._on_status_detected)
        self._signals.apps_detected.connect(self._on_apps_detected)
        for attribute, tooltip in CONTROL_HELP.items():
            getattr(self, attribute).setToolTip(tooltip)
        self._explain_tab_buttons()
        self._update_kpi_counts()
        self._update_selection_summary()
        self._filter_tweaks()
        return self._widget

    def _explain_tab_buttons(self) -> None:
        # Qt creates these scroll arrows inside the tab bar.
        for button in self._tabs.tabBar().findChildren(QToolButton):
            forward = button.objectName() == "ScrollRightButton"
            button.setToolTip("Show more category tabs to the " + ("right" if forward else "left") + "; this changes no Windows settings.")

    def _build_hero_header(self) -> QWidget:
        hero = QFrame()
        hero.setObjectName("secHeroHeader")
        layout = QHBoxLayout(hero)
        layout.setContentsMargins(14, 10, 14, 10)
        layout.setSpacing(10)

        title = QLabel("Tweaks & Debloater")
        title.setObjectName("secHeroTitle")
        layout.addWidget(title)

        # What "not applicable" is being judged against — without this the
        # verdict is unfalsifiable from the user's side.
        self._os_label = QLabel(get_os_context().friendly_name)
        self._os_label.setObjectName("secPosturePill")
        self._os_label.setProperty("severity", "info")
        self._os_label.setToolTip(
            "Tweaks are checked against this Windows build, edition and "
            "architecture."
        )
        layout.addWidget(self._os_label)

        self._selection_pill = QLabel("0 selected")
        self._selection_pill.setObjectName("secPosturePill")
        self._selection_pill.setToolTip(
            "Total tweaks and app changes currently selected across all tabs; "
            "selecting does not apply changes."
        )
        layout.addWidget(self._selection_pill)

        layout.addStretch()

        self._details_toggle_btn = QPushButton("Toggle Details")
        self._details_toggle_btn.setObjectName("compactBtn")
        self._details_toggle_btn.setCheckable(True)
        self._details_toggle_btn.setChecked(True)
        self._details_toggle_btn.setToolTip(
            "Show or hide the right-hand tweak details inspector panel."
        )
        self._details_toggle_btn.toggled.connect(self._on_toggle_details)
        layout.addWidget(self._details_toggle_btn)

        self._compact_toggle_btn = QPushButton("Compact View")
        self._compact_toggle_btn.setObjectName("compactBtn")
        self._compact_toggle_btn.setCheckable(True)
        self._compact_toggle_btn.setChecked(False)
        self._compact_toggle_btn.setToolTip(
            "Switch between comfortable two-line tweak rows and compact single-line rows."
        )
        self._compact_toggle_btn.toggled.connect(self._on_toggle_compact)
        layout.addWidget(self._compact_toggle_btn)

        redetect_btn = QPushButton("Re-detect")
        redetect_btn.setObjectName("compactBtn")
        redetect_btn.setToolTip(
            "Re-scan current Windows settings and installed apps to refresh all status badges."
        )
        redetect_btn.clicked.connect(self._on_redetect)
        layout.addWidget(redetect_btn)

        return hero

    def _build_kpi_strip(self) -> QWidget:
        strip = QWidget()
        layout = QHBoxLayout(strip)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(8)

        specs = [
            ("Applied", "Applied", "green",
             "Tweaks currently detected as Applied on this PC. Click to filter by Applied; click again to show All."),
            ("Not Applied", "Not Applied", "blue",
             "Tweaks currently detected as Not Applied. Click to filter by Not Applied; click again to show All."),
            ("Partial", "Partial", "amber",
             "Tweaks where only some steps are currently in place. Click to filter by Partial; click again to show All."),
            ("Blocked / N/A", "Blocked / N/A", "red",
             "Tweaks blocked for safety or not applicable on this PC. Click to filter by Blocked / N/A; click again to show All."),
        ]
        self._kpi_tiles = {}
        for label, filter_val, accent, tip in specs:
            tile = _ClickableKpiTile(label, filter_val, accent, tip)
            tile.clicked.connect(self._on_kpi_clicked)
            self._kpi_tiles[filter_val] = tile
            layout.addWidget(tile, stretch=1)

        return strip

    def _on_kpi_clicked(self, filter_value: str) -> None:
        if self._status_filter.currentText() == filter_value:
            self._status_filter.setCurrentText("All")
        else:
            self._status_filter.setCurrentText(filter_value)

    def _on_toggle_details(self, visible: bool) -> None:
        if self._details_panel is not None:
            self._details_panel.setVisible(visible)

    def _on_toggle_compact(self, compact: bool) -> None:
        for tab in self._tab_widgets.values():
            tab.set_compact(compact)

    def _on_redetect(self) -> None:
        self._detect_statuses()
        self._detect_apps()

    def _build_search_bar(self) -> QWidget:
        bar = QFrame()
        bar.setObjectName("secFilterBar")
        outer = QVBoxLayout(bar)
        outer.setContentsMargins(10, 6, 10, 6)
        outer.setSpacing(6)

        row1 = QHBoxLayout()
        row1.setContentsMargins(0, 0, 0, 0)
        row1.setSpacing(8)

        row1.addWidget(QLabel("Search:"))
        self._search_input = QLineEdit()
        self._search_input.setPlaceholderText("Filter tweaks by name, description, or status reason...")
        _enable_clear_button(self._search_input, "Clear the tweak search text.")
        self._search_input.textChanged.connect(self._on_search_changed)
        row1.addWidget(self._search_input, stretch=1)

        # Risk filter
        row1.addWidget(QLabel("Risk:"))
        self._risk_filter = QComboBox()
        self._risk_filter.addItems(["All", "Low", "Medium", "High"])
        self._risk_filter.currentTextChanged.connect(self._on_filter_changed)
        row1.addWidget(self._risk_filter)

        # Status filter
        row1.addWidget(QLabel("Status:"))
        self._status_filter = QComboBox()
        self._status_filter.addItems([
            "All", "Applicable", "Applied", "Not Applied", "Partial",
            "Not Applicable", "Unknown",
            "Blocked for Safety", "Blocked / N/A",
        ])
        self._status_filter.setToolTip(
            "Applicable — compatible tweaks that are not blocked for safety\n"
            "Blocked for Safety — protected services or recovered changes\n"
            "Blocked / N/A — safety-blocked or not-applicable tweaks\n"
            "Partial — some of the tweak's steps are in place\n"
            "Not Applicable — the target service, task, app or Windows version "
            "isn't on this PC, or Windows denies write access to its registry key")
        self._status_filter.currentTextChanged.connect(self._on_filter_changed)
        row1.addWidget(self._status_filter)

        self._match_count_label = QLabel("Showing 0 of 0")
        self._match_count_label.setObjectName("secSectionMeta")
        self._match_count_label.setToolTip(
            "Number of tweaks matching the current search and filter criteria across all categories."
        )
        row1.addWidget(self._match_count_label)

        reset_btn = QPushButton("Reset Filters")
        reset_btn.setObjectName("compactBtn")
        reset_btn.setToolTip(
            "Clear the search text and reset Risk and Status filters back to All."
        )
        reset_btn.clicked.connect(self._on_reset_filters)
        row1.addWidget(reset_btn)

        outer.addLayout(row1)

        # Quick-toggle filter chip strip
        chip_row = QHBoxLayout()
        chip_row.setContentsMargins(0, 0, 0, 0)
        chip_row.setSpacing(6)

        quick_label = QLabel("Quick filters:")
        quick_label.setObjectName("secSectionMeta")
        chip_row.addWidget(quick_label)

        chip_specs = [
            ("applied", "Applied",
             "Quickly toggle the Status filter to show only Applied tweaks."),
            ("not_applied", "Not Applied",
             "Quickly toggle the Status filter to show only Not Applied tweaks."),
            ("low_risk", "Low Risk",
             "Quickly toggle the Risk filter to show only Low risk tweaks."),
            ("hide_na", "Hide N/A",
             "Quickly toggle the Status filter to show only Applicable tweaks (hiding N/A and safety-blocked)."),
        ]
        self._filter_chips = {}
        for key, text, tip in chip_specs:
            chip = QPushButton(text)
            chip.setObjectName("filterChip")
            chip.setCheckable(True)
            chip.setToolTip(tip)
            chip.clicked.connect(lambda checked, k=key: self._on_chip_clicked(k, checked))
            self._filter_chips[key] = chip
            chip_row.addWidget(chip)

        chip_row.addStretch()
        outer.addLayout(chip_row)

        return bar

    def _on_chip_clicked(self, key: str, checked: bool) -> None:
        if self._syncing_filters:
            return
        self._syncing_filters = True
        try:
            if key == "applied":
                self._status_filter.setCurrentText("Applied" if checked else "All")
            elif key == "not_applied":
                self._status_filter.setCurrentText("Not Applied" if checked else "All")
            elif key == "hide_na":
                self._status_filter.setCurrentText("Applicable" if checked else "All")
            elif key == "low_risk":
                self._risk_filter.setCurrentText("Low" if checked else "All")
        finally:
            self._syncing_filters = False
        self._filter_tweaks()

    def _on_reset_filters(self) -> None:
        self._syncing_filters = True
        try:
            self._search_input.clear()
            self._risk_filter.setCurrentText("All")
            self._status_filter.setCurrentText("All")
        finally:
            self._syncing_filters = False
        self._filter_tweaks()

    def _sync_filter_indicators(self, risk_filter: str, status_filter: str) -> None:
        if self._filter_chips:
            self._syncing_filters = True
            try:
                self._filter_chips["applied"].setChecked(status_filter == "Applied")
                self._filter_chips["not_applied"].setChecked(status_filter == "Not Applied")
                self._filter_chips["hide_na"].setChecked(status_filter == "Applicable")
                self._filter_chips["low_risk"].setChecked(risk_filter == "low")
            finally:
                self._syncing_filters = False
        if self._kpi_tiles:
            for key, tile in self._kpi_tiles.items():
                tile.set_active(status_filter == key)

    def _build_preset_toolbar(self) -> QWidget:
        bar = QFrame()
        bar.setObjectName("secCategoryBar")
        layout = QHBoxLayout(bar)
        layout.setContentsMargins(10, 6, 10, 6)
        layout.setSpacing(6)

        layout.addWidget(QLabel("Preset:"))
        self._preset_combo = QComboBox()
        self._preset_combo.setMinimumWidth(180)
        self._refresh_preset_combo()
        layout.addWidget(self._preset_combo)

        load_btn = QPushButton("Load")
        load_btn.setObjectName("compactBtn")
        load_btn.setToolTip(PRESET_HELP["load_btn"])
        load_btn.clicked.connect(self._on_load_preset)
        layout.addWidget(load_btn)

        save_btn = QPushButton("Save As…")
        save_btn.setObjectName("compactBtn")
        save_btn.setToolTip(PRESET_HELP["save_btn"])
        save_btn.clicked.connect(self._on_save_preset)
        layout.addWidget(save_btn)

        export_btn = QPushButton("Export…")
        export_btn.setObjectName("compactBtn")
        export_btn.setToolTip(PRESET_HELP["export_btn"])
        export_btn.clicked.connect(self._on_export_preset)
        layout.addWidget(export_btn)

        import_btn = QPushButton("Import…")
        import_btn.setObjectName("compactBtn")
        import_btn.setToolTip(PRESET_HELP["import_btn"])
        import_btn.clicked.connect(self._on_import_preset)
        layout.addWidget(import_btn)

        self._perf_tuner_nudge_lbl = QLabel(
            "Looking for what used to be Performance Tuner? Try the Performance preset above.")
        set_role(self._perf_tuner_nudge_lbl, "muted")
        layout.addWidget(self._perf_tuner_nudge_lbl)
        self._preset_combo.currentTextChanged.connect(self._update_perf_tuner_nudge)
        self._update_perf_tuner_nudge(self._preset_combo.currentText())

        layout.addStretch()

        self._select_all_global_btn = QPushButton("Select All in Tab")
        self._select_all_global_btn.setObjectName("compactBtn")
        self._select_all_global_btn.clicked.connect(self._on_select_all_tab)
        layout.addWidget(self._select_all_global_btn)

        self._deselect_all_global_btn = QPushButton("Deselect All in Tab")
        self._deselect_all_global_btn.setObjectName("compactBtn")
        self._deselect_all_global_btn.clicked.connect(self._on_deselect_all_tab)
        layout.addWidget(self._deselect_all_global_btn)

        return bar

    def _update_perf_tuner_nudge(self, current_preset_name: str) -> None:
        self._perf_tuner_nudge_lbl.setVisible(current_preset_name != "Performance")

    def _build_bottom_bar(self) -> QWidget:
        wrapper = QWidget()
        outer = QVBoxLayout(wrapper)
        outer.setContentsMargins(0, 0, 0, 0)
        outer.setSpacing(6)

        # Collapsible activity log drawer
        self._log_container = QFrame()
        self._log_container.setObjectName("secPanelCard")
        log_layout = QVBoxLayout(self._log_container)
        log_layout.setContentsMargins(10, 6, 10, 6)
        log_layout.setSpacing(4)

        log_hdr = QHBoxLayout()
        log_hdr.setContentsMargins(0, 0, 0, 0)
        log_hdr.setSpacing(6)
        log_title = QLabel("Activity Log")
        log_title.setObjectName("secSectionTitle")
        log_hdr.addWidget(log_title)
        log_hdr.addStretch()

        copy_log_btn = QPushButton("Copy Log")
        copy_log_btn.setObjectName("compactBtn")
        copy_log_btn.setToolTip("Copy the activity log output to the clipboard.")
        copy_log_btn.clicked.connect(self._on_copy_log)
        log_hdr.addWidget(copy_log_btn)

        clear_log_btn = QPushButton("Clear Log")
        clear_log_btn.setObjectName("compactBtn")
        clear_log_btn.setToolTip("Clear the activity log text; this does not undo any applied tweaks.")
        clear_log_btn.clicked.connect(self._on_clear_log)
        log_hdr.addWidget(clear_log_btn)
        log_layout.addLayout(log_hdr)

        self._log_output = QTextEdit()
        self._log_output.setObjectName("tweaksLogOutput")
        self._log_output.setReadOnly(True)
        self._log_output.setMaximumHeight(110)
        self._log_output.setVisible(False)
        log_layout.addWidget(self._log_output)

        self._log_container.setVisible(False)
        outer.addWidget(self._log_container)

        # Action dock bar
        bar = QFrame()
        bar.setObjectName("secPendingBar")
        layout = QHBoxLayout(bar)
        layout.setContentsMargins(10, 6, 10, 6)
        layout.setSpacing(8)

        self._apply_btn = QPushButton("Apply Selected")
        self._apply_btn.setObjectName("secPrimaryBtn")
        self._apply_btn.clicked.connect(self._on_apply)
        layout.addWidget(self._apply_btn)

        self._review_btn = QPushButton("Review Selected…")
        self._review_btn.setObjectName("compactBtn")
        self._review_btn.setToolTip(
            "Open a summary dialog listing all selected tweaks and queued app changes before applying."
        )
        self._review_btn.clicked.connect(self._on_review_selected)
        layout.addWidget(self._review_btn)

        undo_btn = QPushButton("↩ Undo Applied Tweaks…")
        undo_btn.setObjectName("compactBtn")
        undo_btn.setToolTip(
            "Every apply here is recorded automatically. Open this to revert a "
            "previous session — this is NOT the same as the 'System Restore' "
            "module in the sidebar (that one is Windows' own OS restore points)."
        )
        undo_btn.setToolTip(undo_btn.toolTip() + "\nOnly recorded reversible steps can be restored; commands and removed app data cannot be recovered this way. Administrator rights are needed to restore system settings.")
        undo_btn.clicked.connect(self._open_restore_manager)
        layout.addWidget(undo_btn)

        self._progress = QProgressBar()
        self._progress.setToolTip("Progress through queued tweaks and app operations; a completed item may still have errors shown in the output.")
        self._progress.setVisible(False)
        self._progress.setMaximumWidth(220)
        layout.addWidget(self._progress)

        layout.addStretch()

        self._log_toggle_btn = QPushButton("Activity Log ▲")
        self._log_toggle_btn.setObjectName("compactBtn")
        self._log_toggle_btn.setCheckable(True)
        self._log_toggle_btn.setChecked(False)
        self._log_toggle_btn.setToolTip(
            "Show or hide the activity log showing apply and revert results."
        )
        self._log_toggle_btn.toggled.connect(self._set_log_expanded)
        layout.addWidget(self._log_toggle_btn)

        outer.addWidget(bar)
        return wrapper

    def _set_log_expanded(self, expanded: bool) -> None:
        if self._log_container is not None:
            self._log_container.setVisible(expanded)
        if self._log_output is not None:
            self._log_output.setVisible(expanded)
        if self._log_toggle_btn is not None:
            self._log_toggle_btn.blockSignals(True)
            self._log_toggle_btn.setChecked(expanded)
            self._log_toggle_btn.setText("Activity Log ▼" if expanded else "Activity Log ▲")
            self._log_toggle_btn.blockSignals(False)

    def _on_copy_log(self) -> None:
        if self._log_output is not None:
            cb = QApplication.clipboard()
            if cb is not None:
                cb.setText(self._log_output.toPlainText())

    def _on_clear_log(self) -> None:
        if self._log_output is not None:
            self._log_output.clear()

    def _on_review_selected(self) -> None:
        by_cat = {cat: tab.selected_tweaks() for cat, tab in self._tab_widgets.items()}
        app_changes = (self._app_tab.queued_changes() if self._app_tab
                       else {"remove": [], "remove_winget": [], "install": []})
        dlg = _ReviewSelectedDialog(by_cat, app_changes, self._widget)
        if dlg.exec() == QDialog.DialogCode.Accepted and dlg.apply_confirmed:
            self._on_apply()

    def _update_selection_summary(self) -> None:
        if self._selection_pill is None:
            return
        n_tweaks = sum(len(tab.selected_tweaks()) for tab in self._tab_widgets.values())
        n_apps = 0
        if self._app_tab is not None:
            ch = self._app_tab.queued_changes()
            n_apps = len(ch["remove"]) + len(ch["remove_winget"]) + len(ch["install"])
        parts = []
        if n_tweaks:
            parts.append(f"{n_tweaks} tweak{'s' if n_tweaks != 1 else ''}")
        if n_apps:
            parts.append(f"{n_apps} app{'s' if n_apps != 1 else ''}")
        if parts:
            self._selection_pill.setText(", ".join(parts) + " selected")
            _set_prop(self._selection_pill, "severity", "success")
        else:
            self._selection_pill.setText("0 selected")
            _set_prop(self._selection_pill, "severity", "")

    def _update_kpi_counts(self) -> None:
        if not self._kpi_tiles:
            return
        applied = not_applied = partial = blocked_or_na = 0
        for tab in self._tab_widgets.values():
            for row in tab._rows.values():
                if row._safety_reason or row.status == NOT_APPLICABLE:
                    blocked_or_na += 1
                elif row.status == APPLIED:
                    applied += 1
                elif row.status == NOT_APPLIED:
                    not_applied += 1
                elif row.status == PARTIAL:
                    partial += 1
        self._kpi_tiles["Applied"].set_value(applied)
        self._kpi_tiles["Not Applied"].set_value(not_applied)
        self._kpi_tiles["Partial"].set_value(partial)
        self._kpi_tiles["Blocked / N/A"].set_value(blocked_or_na)

    # ------------------------------------------------------------------
    # Filtering
    # ------------------------------------------------------------------

    def _on_search_changed(self, text: str) -> None:
        self._filter_tweaks()

    def _on_filter_changed(self) -> None:
        if not self._syncing_filters:
            self._filter_tweaks()

    def _filter_tweaks(self) -> None:
        search_text = self._search_input.text().lower()
        risk_filter = self._risk_filter.currentText().lower()
        status_filter = self._status_filter.currentText()

        shown = 0
        total = 0
        for tab in self._tab_widgets.values():
            for tweak in tab._tweaks:
                row = tab._rows.get(tweak["id"])
                if row is None:
                    continue
                total += 1

                # Text match — the status reason is searchable too, so
                # "not installed" pulls up everything N/A for that reason.
                name_match = not search_text or (
                    search_text in tweak["name"].lower() or
                    search_text in tweak.get("description", "").lower() or
                    search_text in row.status_reason.lower() or
                    search_text in row._safety_reason.lower()
                )

                # Risk match
                risk_match = risk_filter == "all" or tweak.get("risk", "low") == risk_filter

                # Status match
                if status_filter == "All":
                    status_match = True
                elif status_filter == "Applicable":
                    status_match = row.status != NOT_APPLICABLE and not row._safety_reason
                elif status_filter == "Blocked for Safety":
                    status_match = bool(row._safety_reason)
                elif status_filter == "Blocked / N/A":
                    status_match = bool(row._safety_reason) or row.status == NOT_APPLICABLE
                else:
                    status_match = row.status == _FILTER_TO_STATUS.get(status_filter)

                visible = name_match and risk_match and status_match
                row.setVisible(visible)
                if visible:
                    shown += 1

        if self._match_count_label is not None:
            self._match_count_label.setText(f"Showing {shown} of {total}")
        self._sync_filter_indicators(risk_filter, status_filter)

    # ------------------------------------------------------------------
    # Row interaction
    # ------------------------------------------------------------------

    def _on_row_selected(self, tweak: Dict) -> None:
        tid = tweak.get("id")
        for tab in self._tab_widgets.values():
            if tid not in tab._rows:
                tab.set_selected_tweak(None)
        if self._details_panel is not None:
            self._details_panel.set_tweak(tweak)

    def _on_row_apply(self, row: TweakRow) -> None:
        self._on_apply_single_tweak(row.tweak)

    def _on_apply_single_tweak(self, tweak: Dict) -> None:
        if not self.app:
            return

        refusal = self._engine.safety_reason(tweak)
        if refusal:
            QMessageBox.warning(self._widget, "Tweak blocked for safety", refusal)
            return

        risk = tweak.get("risk", "low")
        if risk == "high":
            reply = QMessageBox.question(
                self._widget, "Confirm High-Risk Tweak",
                f"You're about to apply a HIGH RISK tweak:\n\n{tweak['name']}\n\n"
                "Are you sure you want to continue?",
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            )
            if reply != QMessageBox.StandardButton.Yes:
                return

        rp_id = self.app.backup.create_restore_point(
            f"Single tweak: {tweak['name']}", "Tweaks")

        errors = []
        logger.info("Applying single tweak: %s", tweak.get("name", ""))
        self._set_log_expanded(True)

        def _worker_fn(worker):
            self._engine.apply_tweak(
                tweak, rp_id,
                on_error=lambda e: errors.append(e))
            return errors

        w = Worker(_worker_fn)
        w.signals.result.connect(self._on_single_apply_result)
        w.signals.error.connect(
            lambda e: self._log_output.append(f"Error: {e}")
            if widget_is_valid(self._log_output) else None
        )
        self._workers.append(w)
        self.app.thread_pool.start(w)

    def _on_single_apply_result(self, errors: list) -> None:
        if not widget_is_valid(self._widget):
            return
        if widget_is_valid(self._log_output):
            if errors:
                for e in errors:
                    self._log_output.append(f"⚠ {e}")
            else:
                self._log_output.append("✅ Tweak applied successfully.")
        logger.info("Single tweak applied: %d error(s)", len(errors))
        self._detect_statuses()

    def _on_row_disable(self, row: TweakRow) -> None:
        self._on_disable_single_tweak(row.tweak)

    def _on_disable_single_tweak(self, tweak: Dict) -> None:
        """Revert one applied tweak back to its pre-apply state, without touching
        anything else — the per-row 'Disable' button. Uses BackupService.revert_tweak(),
        which targets just this tweak's most recent applied steps, unlike
        restore_point()/the Restore Manager dialog which undo a whole session.

        No confirmation dialog, by design (2026-08-16): this only ever restores a
        previously-recorded before-value — the same trust level as "Apply" already
        gets for low/medium risk tweaks, which also don't confirm."""
        if not self.app:
            return

        logger.info("Disabling single tweak: %s", tweak.get("name", ""))
        self._set_log_expanded(True)

        def _worker_fn(worker):
            return self.app.backup.revert_tweak(tweak["id"])

        w = Worker(_worker_fn)
        w.signals.result.connect(self._on_single_disable_result)
        w.signals.error.connect(
            lambda e: self._log_output.append(f"Error: {e}")
            if widget_is_valid(self._log_output) else None
        )
        self._workers.append(w)
        self.app.thread_pool.start(w)

    def _on_single_disable_result(self, result) -> None:
        if not widget_is_valid(self._widget):
            return
        if widget_is_valid(self._log_output):
            if result.success:
                self._log_output.append("✅ Tweak disabled (reverted).")
            elif result.partial:
                self._log_output.append(
                    f"⚠ Partially reverted — {len(result.failed_steps)} step(s) failed.")
                for e in result.errors:
                    self._log_output.append(f"⚠ {e}")
            else:
                self._log_output.append("❌ Could not disable this tweak.")
                for e in result.errors:
                    self._log_output.append(f"⚠ {e}")
        logger.info("Single tweak disable: success=%s partial=%s failed=%d",
                   result.success, result.partial, len(result.failed_steps))
        self._detect_statuses()

    # ------------------------------------------------------------------
    # Preset actions
    # ------------------------------------------------------------------

    def _refresh_preset_combo(self) -> None:
        if not self._preset_mgr:
            return
        self._preset_combo.clear()
        for p in self._preset_mgr.list_presets():
            self._preset_combo.addItem(p["name"])

    def _on_load_preset(self) -> None:
        name = self._preset_combo.currentText()
        if not name or not self._preset_mgr:
            return
        try:
            preset = self._preset_mgr.load_preset(name)
        except KeyError as e:
            self._error_banner.set_error(f"Preset: {e}")
            return
        tweaks = preset.get("tweaks", {})
        for category, tab in self._tab_widgets.items():
            key = category.lower().replace(" ", "_")
            ids = tweaks.get(key, [])
            if not ids:
                ids = tweaks.get(category, [])
            # Expand wildcard ["*"] — means "all tweak IDs in this category"
            if ids == ["*"]:
                ids = [t["id"] for t in tab._tweaks]
            tab.apply_preset(ids)

    def _on_save_preset(self) -> None:
        from PyQt6.QtWidgets import QInputDialog
        name, ok = QInputDialog.getText(
            self._widget, "Save Preset", "Preset name:")
        if not ok or not name.strip():
            return
        data = {
            "name": name.strip(), "version": 1,
            "tweaks": {cat: tab.current_state()
                       for cat, tab in self._tab_widgets.items()},
            "apps": {"remove": [], "install": [], "protected": []}
        }
        self._preset_mgr.save_preset(name.strip(), data)
        self._refresh_preset_combo()
        # _refresh_preset_combo() clears+repopulates the combo, which resets
        # currentIndex to 0 (the first builtin) — reselect the preset we just saved
        # so the UI doesn't silently jump to showing an unrelated preset.
        self._preset_combo.setCurrentText(name.strip())

    def _on_export_preset(self) -> None:
        name = self._preset_combo.currentText()
        if not name:
            return
        path, _ = QFileDialog.getSaveFileName(
            self._widget, "Export Preset", f"{name}.json",
            "JSON (*.json);;ZIP (*.zip)")
        if path:
            self._preset_mgr.export_preset(name, path)

    def _on_import_preset(self) -> None:
        path, _ = QFileDialog.getOpenFileName(
            self._widget, "Import Preset", "",
            "Preset files (*.json *.zip)")
        if path:
            try:
                name = self._preset_mgr.import_preset(path)
                self._refresh_preset_combo()
                QMessageBox.information(
                    self._widget, "Import", f"Preset '{name}' imported.")
            except Exception as e:
                self._error_banner.set_error(f"Import failed: {e}")

    def _open_restore_manager(self) -> None:
        """Open the app's own change-history/undo dialog (Tools ▸ Restore Manager
        uses the same dialog). Kept as a local import to match main_window.py's
        lazy-import pattern for this dialog."""
        from ui.restore_manager import RestoreManagerDialog
        RestoreManagerDialog(self.app, self._widget).exec()

    def _on_select_all_tab(self) -> None:
        idx = self._tabs.currentIndex()
        tab_widgets = list(self._tab_widgets.values())
        if 0 <= idx < len(tab_widgets):
            tab_widgets[idx].select_all()

    def _on_deselect_all_tab(self) -> None:
        idx = self._tabs.currentIndex()
        tab_widgets = list(self._tab_widgets.values())
        if 0 <= idx < len(tab_widgets):
            tab_widgets[idx].deselect_all()

    # ------------------------------------------------------------------
    # Apply
    # ------------------------------------------------------------------

    def _warn_nothing_selected(self) -> None:
        QMessageBox.information(
            self._widget, "Nothing selected",
            "Check at least one tweak, or an app to install or "
            "remove in the Apps tab.")

    def _confirm_app_changes(self, changes: Dict[str, list]) -> bool:
        """Removing somebody's applications is not a one-click thing.

        Installs are listed too, because winget will go and fetch
        them; the question is the same one either way -- is this
        actually what you meant to check.
        """
        lines = []
        if changes["remove"]:
            lines.append("Remove (Windows Store packages):")
            lines += [f"    {pkg}" for pkg in changes["remove"]]
        if changes.get("remove_winget"):
            lines.append("Uninstall (installed programs):")
            lines += [f"    {app}" for app in changes["remove_winget"]]
        if changes["install"]:
            lines.append("Install:")
            lines += [f"    {wid}" for wid in changes["install"]]
        answer = QMessageBox.question(
            self._widget, "Apply app changes?",
            "\n".join(lines),
            QMessageBox.StandardButton.Yes
            | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No)
        return answer == QMessageBox.StandardButton.Yes

    def _confirm_high_risk_tweaks(self, tweaks: List[Dict]) -> bool:
        """Give bulk apply the same high-risk guard as a single row."""
        high_risk = [t for t in tweaks if t.get("risk") == "high"]
        if not high_risk:
            return True
        names = [f"  • {t.get('name', t.get('id', 'Unnamed tweak'))}"
                 for t in high_risk[:12]]
        if len(high_risk) > 12:
            names.append(f"  • ...and {len(high_risk) - 12} more")
        reply = QMessageBox.question(
            self._widget, "Confirm High-Risk Tweaks",
            f"{len(high_risk)} selected tweak(s) are marked HIGH RISK:\n\n"
            + "\n".join(names)
            + "\n\nThese changes can reduce security or stability. Apply them?",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No)
        return reply == QMessageBox.StandardButton.Yes

    def _on_apply(self) -> None:
        """Apply everything that is checked -- tweaks AND apps.

        The Apps tab is a tab of `self._tabs` but was never in
        `self._tab_widgets`, which is the only thing this used to
        look at. So anything checked there was invisible here, and
        the answer to pressing Apply Selected with two apps ticked
        was "Check at least one tweak to apply."
        """
        if self._applying:
            # Reported as "could not install Mozilla.Firefox" while Firefox
            # was installing perfectly well: a second Apply started a second
            # winget, winget will not run twice at once, and the second one's
            # refusal was reported as the outcome. The bottom bar's button was
            # disabled during a run and the Apps tab's own button was not, so
            # that was the way back in.
            logger.info("Tweaks: apply already running; ignoring the request")
            return

        tweaks_to_apply = []
        for tab in self._tab_widgets.values():
            tweaks_to_apply.extend(tab.selected_tweaks())

        app_changes = (self._app_tab.queued_changes() if self._app_tab
                       else {"remove": [], "remove_winget": [],
                             "install": []})
        has_apps = bool(app_changes["remove"] or app_changes["remove_winget"]
                        or app_changes["install"])

        if not tweaks_to_apply and not has_apps:
            self._warn_nothing_selected()
            return

        blocked = [(t, self._engine.safety_reason(t)) for t in tweaks_to_apply]
        blocked = [(t, reason) for t, reason in blocked if reason]
        if blocked:
            QMessageBox.warning(self._widget, "Tweaks blocked for safety",
                                "\n\n".join(f"{t['name']}: {reason}" for t, reason in blocked))
            return

        if has_apps and not self._confirm_app_changes(app_changes):
            return

        if not self._confirm_high_risk_tweaks(tweaks_to_apply):
            return

        if not self.app:
            return

        rp_id = self.app.backup.create_restore_point(
            "Tweaks session", "Tweaks")

        self._applying = True
        self._apply_btn.setEnabled(False)
        if self._app_tab is not None:
            self._app_tab.set_applying(True)
        total = (len(tweaks_to_apply) + len(app_changes["remove"])
                 + len(app_changes["remove_winget"])
                 + len(app_changes["install"]))
        self._progress.setMaximum(total)
        self._progress.setValue(0)
        self._progress.setVisible(True)
        self._log_output.clear()
        self._set_log_expanded(True)
        errors = []

        logger.info("Tweaks: applying %d tweak(s), %d package removal(s), "
                    "%d app uninstall(s), %d install(s)",
                    len(tweaks_to_apply), len(app_changes["remove"]),
                    len(app_changes["remove_winget"]),
                    len(app_changes["install"]))

        def _worker_fn(worker):
            done = 0
            for tweak in tweaks_to_apply:
                if worker.is_cancelled:
                    return errors
                logger.info("Applying tweak: %s",
                            tweak.get("name", tweak.get("id", "")))
                self._engine.apply_tweak(
                    tweak, rp_id,
                    on_error=lambda e: errors.append(e))
                done += 1
                worker.signals.progress.emit(done)

            # Apps. The catalog has done this work all along; what
            # was missing was anything calling it.
            for pkg in app_changes["remove"]:
                if worker.is_cancelled:
                    return errors
                logger.info("Removing package: %s", pkg)
                if not self._catalog.remove_appx(
                        pkg, on_output=lambda line: logger.info(
                            "  %s", line)):
                    errors.append(f"Could not remove {pkg}")
                done += 1
                worker.signals.progress.emit(done)

            # Desktop apps. A different command entirely: an ordinary
            # program is not removable by Remove-AppxPackage.
            for app_id in app_changes["remove_winget"]:
                if worker.is_cancelled:
                    return errors
                logger.info("Uninstalling app: %s", app_id)
                if not self._catalog.remove_app_winget(
                        app_id, on_output=lambda line: logger.info(
                            "  %s", line),
                        is_cancelled=lambda: worker.is_cancelled):
                    errors.append(f"Could not remove {app_id}")
                done += 1
                worker.signals.progress.emit(done)

            for winget_id in app_changes["install"]:
                if worker.is_cancelled:
                    return errors
                logger.info("Installing: %s", winget_id)
                if not self._catalog.install_app(
                        winget_id, on_output=lambda line: logger.info(
                            "  %s", line),
                        is_cancelled=lambda: worker.is_cancelled):
                    errors.append(f"Could not install {winget_id}")
                done += 1
                worker.signals.progress.emit(done)
            return errors

        w = Worker(_worker_fn)
        w.signals.progress.connect(
            lambda v: self._progress.setValue(v)
            if widget_is_valid(self._progress) else None
        )
        w.signals.result.connect(self._on_apply_result)
        w.signals.error.connect(
            lambda e: self._log_output.append(f"Error: {e}")
            if widget_is_valid(self._log_output) else None
        )
        self._workers.append(w)
        self.app.thread_pool.start(w)

    def _on_apply_result(self, errors: list) -> None:
        self._applying = False
        if not widget_is_valid(self._widget):
            return
        if widget_is_valid(self._apply_btn):
            self._apply_btn.setEnabled(True)
        if widget_is_valid(self._app_tab):
            self._app_tab.set_applying(False)
        if widget_is_valid(self._progress):
            self._progress.setVisible(False)
        if widget_is_valid(self._log_output):
            for e in errors:
                self._log_output.append(f"⚠ {e}")
            if not errors:
                self._log_output.append("✅ Everything applied successfully.")
        logger.info("Tweaks apply complete: %d error(s)", len(errors))
        if widget_is_valid(self._app_tab):
            self._app_tab.clear_queues()
        self._update_selection_summary()
        self._detect_statuses()

    # ------------------------------------------------------------------
    # Status detection
    # ------------------------------------------------------------------

    def _detect_statuses(self) -> None:
        if not self._engine:
            return
        all_tweaks = []
        for tab in self._tab_widgets.values():
            all_tweaks.extend(tab._tweaks)

        def _worker_fn(worker):
            def _emit(tweak, result):
                self._signals.status_detected.emit(
                    tweak["id"], result.status, result.reason)

            self._engine.detect_many(
                all_tweaks, _emit, is_cancelled=lambda: worker.is_cancelled)
            return None

        w = Worker(_worker_fn)
        self._workers.append(w)
        if self.app:
            self.app.thread_pool.start(w)

    def _on_status_detected(self, tweak_id: str, status: str, reason: str) -> None:
        if not widget_is_valid(self._widget):
            return
        for tab in self._tab_widgets.values():
            tab.set_status(tweak_id, status, reason)
        if widget_is_valid(self._details_panel):
            self._details_panel.update_status(tweak_id, status, reason)
        self._filter_tweaks()  # Re-apply status filter if needed
        self._update_tab_labels()
        self._update_kpi_counts()

    def _update_tab_labels(self) -> None:
        """Put "Network (3/45)" on the tab, counting only what is applicable —
        a category of forty tweaks where thirty do not apply to this build
        should not read as 3/40."""
        if not widget_is_valid(self._tabs):
            return
        for index in range(self._tabs.count()):
            tab = self._tabs.widget(index)
            category = getattr(tab, "_category_name", None)
            if category is None:
                continue
            counts = tab.status_counts()
            total = sum(counts.values())
            na = counts.get(NOT_APPLICABLE, 0)
            applied = counts.get(APPLIED, 0)
            live = total - na
            self._tabs.setTabText(index, f"{category} ({applied}/{live})")
            self._tabs.setTabToolTip(
                index,
                f"{applied} applied, {counts.get(PARTIAL, 0)} partial, "
                f"{counts.get(NOT_APPLIED, 0)} not applied, "
                f"{na} not applicable, {counts.get(UNKNOWN, 0)} unknown")

    # ------------------------------------------------------------------
    # App detection
    # ------------------------------------------------------------------

    def _detect_apps(self) -> None:
        if not self._catalog or not self._app_tab:
            return

        def _worker_fn(worker):
            # One `winget list` answers both questions -- which catalog
            # entries are installed, and which desktop apps can be removed.
            output = self._catalog._winget_list_output()
            installed_ids = (self._catalog._parse_winget_list(output)
                             if output else set())
            desktop = (self._catalog.desktop_apps_from(output)
                       if output else [])
            installed_appx = self._catalog.detect_installed_appx()
            return installed_ids, installed_appx, desktop

        def _on_result(result):
            installed_ids, installed_appx, desktop = result
            self._signals.apps_detected.emit(installed_ids, installed_appx,
                                             desktop)

        w = Worker(_worker_fn)
        w.signals.result.connect(_on_result)
        self._workers.append(w)
        if self.app:
            self.app.thread_pool.start(w)

    def _on_apps_detected(self, installed_ids: set, installed_appx: set,
                          desktop: list) -> None:
        if widget_is_valid(self._app_tab):
            self._app_tab.populate_installed(installed_appx)
            self._app_tab.populate_installed_desktop(desktop)
            self._app_tab.populate_installed_winget(installed_ids)
