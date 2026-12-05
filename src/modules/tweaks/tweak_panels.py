"""Tweaks pane: KPI tiles, the review dialog and the details panel."""
import logging
from typing import Dict, List, Optional

from PyQt6.QtCore import Qt, pyqtSignal
from PyQt6.QtWidgets import (
    QApplication, QDialog, QFrame, QHBoxLayout, QLabel, QPushButton,
    QScrollArea, QTextEdit, QVBoxLayout, QWidget,
)


from modules.tweaks.tweak_engine import (
    APPLIED, NOT_APPLICABLE, PARTIAL, UNKNOWN,
)
from core.semantic_colors import chrome, semantic
from core.table_ui import set_role
from ui.module_intro import module_intro
from modules.tweaks.tweaks_help import (
    RISK_HELP, STATUS_HELP, row_help,
)

logger = logging.getLogger(__name__)


from modules.tweaks.tweak_common import (
    _escape, _set_prop, _status_pill_severity, _risk_pill_severity, _format_steps_text, _STATUS_DISPLAY,
)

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
