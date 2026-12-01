"""Findings & Diagnostics Tab: KPI tiles + plain-English Expert Findings cards."""
from __future__ import annotations

from PyQt6.QtCore import Qt, pyqtSignal
from PyQt6.QtWidgets import (
    QComboBox,
    QFrame,
    QHBoxLayout,
    QLabel,
    QPushButton,
    QScrollArea,
    QVBoxLayout,
    QWidget,
)

from modules.packet_analyzer.store.models import ExpertFinding


class _KpiTile(QFrame):
    def __init__(self, label: str, accent: str, tooltip: str, parent=None) -> None:
        super().__init__(parent)
        self.setObjectName("secKpiTile")
        self.setProperty("accent", accent)
        self.setToolTip(tooltip)
        lay = QVBoxLayout(self)
        lay.setContentsMargins(12, 8, 12, 8)
        lay.setSpacing(2)
        self._lbl = QLabel(label)
        self._lbl.setObjectName("secKpiLabel")
        self._val = QLabel("0")
        self._val.setObjectName("secKpiValue")
        lay.addWidget(self._lbl)
        lay.addWidget(self._val)

    def set_value(self, text: str) -> None:
        self._val.setText(text)


class FindingsTab(QWidget):
    """Displays categorized Expert Findings with plain-English explanations & 1-click isolate."""

    isolate_filter_requested = pyqtSignal(str)
    jump_to_frame_requested = pyqtSignal(int)
    copy_for_llm_requested = pyqtSignal(object)  # ExpertFinding

    def __init__(self, parent=None) -> None:
        super().__init__(parent)
        self._findings: list[ExpertFinding] = []

        root = QVBoxLayout(self)
        root.setContentsMargins(8, 8, 8, 8)
        root.setSpacing(10)

        # KPI Row
        kpi_row = QHBoxLayout()
        kpi_row.setSpacing(8)
        self._kpi_errors = _KpiTile("Critical Errors", "red", "Count of critical error findings detected in this trace")
        self._kpi_warnings = _KpiTile("Warnings", "amber", "Count of performance/reliability warning findings")
        self._kpi_notes = _KpiTile("Notes / Info", "blue", "Count of informational and security notes")
        self._kpi_packets = _KpiTile("Packets Analyzed", "green", "Total packets scanned by the automated diagnostics engine")
        for tile in (self._kpi_errors, self._kpi_warnings, self._kpi_notes, self._kpi_packets):
            kpi_row.addWidget(tile, 1)
        root.addLayout(kpi_row)

        # Filter bar
        bar = QHBoxLayout()
        bar.setSpacing(8)
        bar.addWidget(QLabel("Severity:"))
        self._sev_combo = QComboBox()
        self._sev_combo.addItem("All Severities", "all")
        self._sev_combo.addItem("Errors Only", "error")
        self._sev_combo.addItem("Warnings Only", "warning")
        self._sev_combo.addItem("Notes Only", "note")
        self._sev_combo.setToolTip("Filter findings by severity level")
        self._sev_combo.setAccessibleName("Findings Severity Filter")
        self._sev_combo.currentIndexChanged.connect(self._render_cards)
        bar.addWidget(self._sev_combo)
        bar.addStretch(1)
        root.addLayout(bar)

        # Scrollable cards area
        self._scroll = QScrollArea()
        self._scroll.setWidgetResizable(True)
        self._scroll.setFrameShape(QFrame.Shape.NoFrame)
        self._scroll.setAccessibleName("Expert Findings List")

        self._body = QWidget()
        self._cards_layout = QVBoxLayout(self._body)
        self._cards_layout.setContentsMargins(0, 0, 4, 0)
        self._cards_layout.setSpacing(8)
        self._cards_layout.addStretch(1)
        self._scroll.setWidget(self._body)
        root.addWidget(self._scroll, 1)

        self._render_cards()

    def set_findings(self, findings: list[ExpertFinding], total_packets: int) -> None:
        self._findings = findings
        errs = sum(1 for f in findings if f.severity == "error")
        warns = sum(1 for f in findings if f.severity == "warning")
        notes = sum(1 for f in findings if f.severity in ("note", "chat"))
        self._kpi_errors.set_value(str(errs))
        self._kpi_warnings.set_value(str(warns))
        self._kpi_notes.set_value(str(notes))
        self._kpi_packets.set_value(f"{total_packets:,}")
        self._render_cards()

    def _render_cards(self) -> None:
        while self._cards_layout.count() > 0:
            item = self._cards_layout.takeAt(0)
            w = item.widget() if item is not None else None
            if w is not None:
                w.deleteLater()

        sev_filter = str(self._sev_combo.currentData())
        shown = [f for f in self._findings if sev_filter == "all" or f.severity == sev_filter]

        if not shown:
            empty = QLabel(
                "No findings to display yet. Capture live traffic, open a PCAP/PCAPNG file, "
                "or click 'Load Example' to see automated plain-English diagnostics."
            )
            empty.setObjectName("secSectionMeta")
            empty.setWordWrap(True)
            empty.setAlignment(Qt.AlignmentFlag.AlignCenter)
            self._cards_layout.addWidget(empty)
            self._cards_layout.addStretch(1)
            return

        for f in shown:
            card = QFrame()
            card.setObjectName("paFindingCard")
            card.setProperty("severity", f.severity)
            clay = QVBoxLayout(card)
            clay.setContentsMargins(12, 10, 12, 10)
            clay.setSpacing(6)

            hdr = QHBoxLayout()
            badge = f"[{f.severity.upper()} | {f.category}]"
            title_lbl = QLabel(f"{badge}  {f.title}")
            title_lbl.setObjectName("secCardTitle")
            title_lbl.setWordWrap(True)
            hdr.addWidget(title_lbl, 1)

            if f.packet_numbers:
                first_fn = f.packet_numbers[0]
                jump_btn = QPushButton(f"Jump to #{first_fn}")
                jump_btn.setObjectName("compactBtn")
                jump_btn.setToolTip(f"Switch to Packets tab and select Frame #{first_fn}")
                jump_btn.clicked.connect(lambda _c=False, fn=first_fn: self.jump_to_frame_requested.emit(fn))
                hdr.addWidget(jump_btn)

            llm_btn = QPushButton("Copy for LLM")
            llm_btn.setObjectName("compactBtn")
            llm_btn.setToolTip("Copy this finding and its sample affected packets as Markdown ready to paste into an LLM")
            llm_btn.clicked.connect(lambda _c=False, finding=f: self.copy_for_llm_requested.emit(finding))
            hdr.addWidget(llm_btn)

            iso_btn = QPushButton("Filter Packets")
            iso_btn.setObjectName("secPrimaryBtn")
            iso_btn.setToolTip(f"Switch to Packets tab and apply filter: {f.filter_expr}")
            iso_btn.clicked.connect(lambda _c=False, expr=f.filter_expr: self.isolate_filter_requested.emit(expr))
            hdr.addWidget(iso_btn)
            clay.addLayout(hdr)

            frames_preview = ", ".join(f"#{n}" for n in f.packet_numbers[:12])
            if len(f.packet_numbers) > 12:
                frames_preview += f" (+{len(f.packet_numbers) - 12} more)"

            what_lbl = QLabel(f"What happened: {f.what_happened}")
            what_lbl.setWordWrap(True)
            why_lbl = QLabel(f"Why it matters: {f.why_it_matters}")
            why_lbl.setObjectName("controlDescription")
            why_lbl.setWordWrap(True)
            fix_lbl = QLabel(f"How to fix: {f.how_to_fix}")
            fix_lbl.setWordWrap(True)
            meta_lbl = QLabel(f"Affected frames: {frames_preview}   |   Filter: {f.filter_expr}")
            meta_lbl.setObjectName("controlReason")
            meta_lbl.setWordWrap(True)

            clay.addWidget(what_lbl)
            clay.addWidget(why_lbl)
            clay.addWidget(fix_lbl)
            clay.addWidget(meta_lbl)
            self._cards_layout.addWidget(card)

        self._cards_layout.addStretch(1)
