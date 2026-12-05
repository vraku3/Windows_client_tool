"""Log Viewer: selection, copy/export, component/thread/source filters and find.

A mixin of LogViewerWidget: it holds methods only and relies on the
widget's attributes; it is never used alone."""
from modules.log_viewer.help_widgets import (
    describe_control,
)
import logging
import os

from PyQt6.QtCore import QDateTime
from PyQt6.QtWidgets import (
    QAbstractItemView, QFileDialog, QHeaderView,
)


from modules.log_viewer.log_model import (  # noqa: I001
    COLUMNS, split_terms,
    COMPONENT, LogModel, MESSAGE, PACKAGE, SEVERITY, SOURCE, THREAD,
    TIME,
)

logger = logging.getLogger(__name__)
from modules.log_viewer._lv_common import LEVELS, PACKAGE_MAX_WIDTH, _size


class _FiltersMixin:
    def visible_entries(self) -> list:
        """What the filter left, in view order -- folding deliberately ignored.

        A folded continuation is hidden for reading, not excluded by the
        user, so an export that dropped it would lose a tenth of a real CBS
        archive without saying so. Every other filter still applies.
        """
        return self.model.rows_for_export()

    def _selected_entries(self) -> list:
        """The records under the selection, falling back to the current row.

        Shared by both copy actions so they can never disagree about what
        "the selection" is.
        """
        rows = sorted({index.row()
                       for index in self.table.selectionModel().selectedRows()}
                      or {self.table.currentIndex().row()})
        return [self.model.entry(row) for row in rows
                if self.model.entry(row) is not None]

    def copy_selection(self) -> None:
        """Copy selected rows to clipboard without provenance header."""
        entries = self._selected_entries()
        if not entries:
            return
        from .log_export import as_text
        from PyQt6.QtWidgets import QApplication

        QApplication.clipboard().setText(as_text(entries, header=False))
        self.status.setText(f"{len(entries):,} row(s) copied.")

    def copy_selection_as_markdown(self) -> None:
        """The selected rows as a table that pastes into a ticket."""
        from .log_export import as_markdown
        from PyQt6.QtWidgets import QApplication

        entries = self._selected_entries()
        if not entries:
            return
        QApplication.clipboard().setText(as_markdown(entries))
        self.status.setText(f"{len(entries):,} row(s) copied as Markdown.")

    def export_to(self, path: str) -> None:
        """Export the filtered view to a file (CSV or text).

        Writes to a temporary file beside the target, then atomically replaces
        the destination. This ensures the destination is never truncated or
        left in a partial state if the write fails.
        """
        import tempfile
        from .log_export import as_csv, as_html, as_markdown, as_text

        entries = self.visible_entries()
        lowered = path.lower()
        if lowered.endswith(".csv"):
            text = as_csv(entries)
        elif lowered.endswith((".html", ".htm")):
            text = as_html(entries)
        elif lowered.endswith(".md"):
            text = as_markdown(entries)
        else:
            text = as_text(entries)

        # Create a temporary file in the same directory as the target to ensure
        # os.replace() stays on the same volume (atomic on Windows).
        target_dir = os.path.dirname(path)
        if not target_dir:
            target_dir = "."

        temp_fd = None
        temp_path = None
        try:
            # Create temp file in the same directory as the target
            temp_fd, temp_path = tempfile.mkstemp(
                dir=target_dir,
                prefix=".export_",
                suffix=os.path.splitext(path)[1])

            # Write to the temp file
            with os.fdopen(temp_fd, "w", encoding="utf-8", newline="") as handle:
                handle.write(text)

            # Atomically replace the target with the temp file
            os.replace(temp_path, path)
        except OSError as exc:
            logger.warning("Could not export to %s", path, exc_info=True)
            self.status.setText(f"Could not write the export: {exc}")
            # Clean up the temp file if it was created
            if temp_path is not None:
                try:
                    os.unlink(temp_path)
                except OSError:
                    # Best-effort cleanup; the original export failure above
                    # is already reported, and this is not another one.
                    logger.debug("Could not remove temp export file %s",
                                temp_path, exc_info=True)
            return

        self.status.setText(f"{len(entries):,} row(s) written to "
                            f"{os.path.basename(path)}")

    def choose_export(self) -> None:
        """Open a file dialog to choose where to export the filtered view."""
        path, _filter = QFileDialog.getSaveFileName(
            self, "Export the filtered view", "",
            "Text (*.txt);;CSV (*.csv);;HTML (*.html);;Markdown (*.md)")
        if path:
            self.export_to(path)

    # ---- filtering and find ---------------------------------------------

    def component_values(self) -> list:
        """Every component the menu offers, in menu order."""
        return [action.text() for action in self._component_actions]

    def selected_components(self) -> set:
        return {action.text() for action in self._component_actions
                if action.isChecked()}

    def set_components(self, chosen) -> None:
        """Tick exactly `chosen` and apply it."""
        self._populating_components = True
        try:
            for action in self._component_actions:
                action.setChecked(action.text() in chosen)
        finally:
            self._populating_components = False
        self._on_components_changed()

    def _on_components_changed(self) -> None:
        if self._populating_components:
            return
        chosen = self.selected_components()
        if not chosen:
            label = "Component: All"
        elif len(chosen) <= 2:
            label = "Component: " + ", ".join(sorted(chosen))
        else:
            # A button that grows with the selection shoves every control to
            # its right along the toolbar.
            label = f"Component: {len(chosen)} components"
        self.component_button.setText(label)
        self._apply_filters()

    def _cap_package_width(self) -> None:
        """Let Package size to its content, then stop it taking the table.

        Sized to contents it measures the widest package in the WHOLE model,
        not the widest on screen, so one 62-character name gave a column that
        was empty on every visible row and half as wide as the message.
        """
        header = self.table.horizontalHeader()
        if self.table.isColumnHidden(PACKAGE):
            return
        header.setSectionResizeMode(PACKAGE,
                                    QHeaderView.ResizeMode.Interactive)
        header.resizeSection(
            PACKAGE, min(header.sectionSize(PACKAGE), PACKAGE_MAX_WIDTH))

    def _refresh_components(self) -> None:
        """Rebuild the menu for the components now loaded.

        A tick only survives if its component is still present. Keeping one
        that belongs to a log which is no longer open is the stale-filter
        shape that has bitten this pane twice -- the control would read
        "CSI" while the model filtered on a component the new log has never
        heard of, and the table would be empty with nothing to explain it.
        """
        kept = self.selected_components()
        self._populating_components = True
        try:
            self.component_menu.clear()
            self._component_actions = []
            for name in self.model.components():
                action = describe_control(self.component_menu.addAction(name))
                action.setCheckable(True)
                action.setChecked(name in kept)
                action.toggled.connect(
                    lambda _c=False: self._on_components_changed())
                self._component_actions.append(action)
            if self._component_actions:
                self.component_menu.addSeparator()
                describe_control(self.component_menu.addAction(
                    "Show all", lambda: self.set_components(set())))
        finally:
            self._populating_components = False
        self._on_components_changed()

    def _refresh_threads(self) -> None:
        current = self.thread.currentText()
        self.thread.blockSignals(True)
        self.thread.clear()
        self.thread.addItem("All")
        for thread, count in self.model.threads():
            self.thread.addItem(f"{thread}  ({count:,})")
        index = self.thread.findText(current)
        self.thread.setCurrentIndex(max(0, index))
        self.thread.blockSignals(False)

    def _refresh_sources(self) -> None:
        """Rebuild the Source combo for the logs now open.

        Blocked while rebuilding, like the Component and Thread combos -- and
        for the same reason `reload` documents: falling back to "All" without
        telling the model leaves it filtering on a file that is no longer
        open, while the combo claims otherwise.
        """
        current = self.source.currentText()
        self.source.blockSignals(True)
        self.source.clear()
        self.source.addItem("All")
        for name in self.model.logs():
            self.source.addItem(name)
        index = self.source.findText(current)
        self.source.setCurrentIndex(max(0, index))
        self.source.blockSignals(False)
        several = len(self._paths) > 1
        self.source_label.setVisible(several)
        self.source.setVisible(several)

    def _reset_range(self) -> None:
        """Open the boxes on the whole log, and stop filtering by time."""
        span = self.model.time_span()
        for box, value in ((self.time_from, span[0] if span else None),
                           (self.time_to, span[1] if span else None)):
            box.blockSignals(True)
            if value is not None:
                box.setDateTime(QDateTime(value))
            box.blockSignals(False)
        self._range_active = False
        self.model.set_filter(time_from=False, time_to=False)
        self._update_status()

    def _apply_filters(self) -> None:
        checked = {level for level, box in self._level_boxes.items()
                   if box.isChecked()}
        # All boxes ticked means no filtering at all, rather than a set that
        # happens to list every level -- Debug records would vanish otherwise.
        levels = set() if checked == set(LEVELS) else checked
        thread = self.thread.currentText()
        thread = "" if thread == "All" else thread.split(" ")[0]
        # The boxes always hold a value -- the log's whole span, or
        # whatever anchor_range/a manual edit set -- but that must reach
        # the model only once the user has actually asked for a range.
        # Otherwise every OTHER control (Filter, a severity box, Component,
        # Thread, Regex) re-sends time_from/time_to on every call, undoing
        # "Clear range", and while following, the upper bound is frozen at
        # the moment the log was opened so newer lines never appear.
        time_from: object = False
        time_to: object = False
        if self._range_active:
            # A backwards range would hide every row, and an empty table
            # reads as "no such records" -- a lie about the log rather than
            # a complaint about the range. Say so and filter nothing.
            start = self.time_from.dateTime().toPyDateTime()
            end = self.time_to.dateTime().toPyDateTime()
            if start > end:
                self.model.set_filter(time_from=False, time_to=False)
                self.status.setText("That time range ends before it starts.")
                return
            time_from, time_to = start, end
        self.model.set_filter(
            levels=levels,
            needle=self.filter_box.text(),
            exclude=self.exclude_box.text(),
            component=self.selected_components(),
            thread=thread,
            log="" if self.source.currentText() == "All"
                else self.source.currentText(),
            time_from=time_from,
            time_to=time_to,
            regex=self.regex_box.isChecked())
        if self.model.filter_pattern_is_invalid():
            self.status.setText("That pattern is not finished yet.")
            self._refresh_match_colours()
            return
        if self.model.exclude_pattern_is_invalid():
            # Nothing is hidden until the pattern is finished, which is the
            # opposite of what an unfinished INCLUDE pattern does -- so say
            # which box is unfinished rather than just "that pattern".
            self.status.setText("That Hide pattern is not finished yet.")
            return
        self._refresh_match_colours()
        self._refresh_density()
        self._schedule_summary()
        self._update_status()

    def find_next(self) -> None:
        self._find(forwards=True)

    def find_previous(self) -> None:
        self._find(forwards=False)

    def find_next_issue(self) -> None:
        self._find_issue(forwards=True)

    def find_previous_issue(self) -> None:
        self._find_issue(forwards=False)

    def _find_issue(self, forwards: bool) -> None:
        """Jump to the next/previous Error or Warning row.

        Deliberately ignores the Find box entirely -- this is "take me to
        the next problem", not "take me to the next problem that also
        matches what I typed". Mirrors `_find`'s row-tracking and status
        wording so the two navigation actions read as one family.
        """
        start = self.table.currentIndex().row()
        if start < 0:
            start = 0 if forwards else self.model.rowCount()
        row = self.model.find_issue(start_row=start, forwards=forwards)
        self._sync_fold_box()
        if row < 0:
            extra = ""
            if self._set is not None and self._set.has_earlier():
                extra = (f" {_size(self._set.earlier_bytes())} earlier in "
                         "the file is not loaded — press Search earlier.")
            self.status.setText("No Error or Warning row in what is "
                                f"loaded.{extra}")
            return
        index = self.model.index(row, MESSAGE)
        self.table.setCurrentIndex(index)
        self.table.scrollTo(index, QAbstractItemView.ScrollHint.PositionAtCenter)

    def _find(self, forwards: bool) -> None:
        needle = self.find_box.text().strip()
        if not needle:
            return
        start = self.table.currentIndex().row()
        if start < 0:
            start = 0 if forwards else self.model.rowCount()
        row = self.model.find(needle, start_row=start, forwards=forwards)
        # `find` unfolds to reach a match it would otherwise have missed, so
        # the checkbox has to be told what happened to it.
        self._sync_fold_box()
        if row < 0:
            # Only about what is LOADED. If more of the file is behind the
            # window, say so rather than letting "No match" be read as a
            # statement about the file.
            extra = ""
            if self._set is not None and self._set.has_earlier():
                extra = (f" {_size(self._set.earlier_bytes())} earlier in "
                         "the file is not loaded — press Search earlier.")
            self.status.setText(f"No match for {needle!r} in what is "
                                f"loaded.{extra}")
            return
        index = self.model.index(row, MESSAGE)
        self.table.setCurrentIndex(index)
        self.table.scrollTo(index, QAbstractItemView.ScrollHint.PositionAtCenter)

    # ---- following ------------------------------------------------------
