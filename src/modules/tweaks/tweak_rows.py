"""Tweaks pane: one tweak row and one category tab."""
import logging
from typing import Dict, List, Optional

from PyQt6.QtCore import Qt, pyqtSignal
from PyQt6.QtWidgets import (
    QApplication, QCheckBox, QFrame, QHBoxLayout, QLabel, QMenu,
    QPushButton, QScrollArea, QVBoxLayout, QWidget,
)


from modules.tweaks.tweak_engine import (
    APPLIED, NOT_APPLICABLE, PARTIAL, UNKNOWN,
)
from ui.module_intro import module_intro
from modules.tweaks.tweaks_help import (
    RISK_HELP, SELECTION_HELP, STATUS_HELP, row_help,
)

logger = logging.getLogger(__name__)


from modules.tweaks.tweak_common import (
    _set_prop, _status_pill_severity, _risk_pill_severity, _STATUS_DISPLAY,
)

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
