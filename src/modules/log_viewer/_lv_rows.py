"""Log Viewer: summary, density, status line, row selection, go-to-time and row menus.

A mixin of LogViewerWidget: it holds methods only and relies on the
widget's attributes; it is never used alone."""
from modules.log_viewer.help_widgets import (
    describe_control, explain_widget,
)
import logging
import os
from datetime import timedelta

from PyQt6.QtCore import (Qt, QDateTime)
from PyQt6.QtWidgets import (
    QAbstractItemView, QDateTimeEdit, QDialog, QDialogButtonBox, QLabel,
    QMenu, QVBoxLayout,
)


from modules.log_viewer.cmtrace_parser import UNKNOWN_TIME
from modules.log_viewer.log_model import (  # noqa: I001
    COLUMNS, split_terms,
    COMPONENT, LogModel, MESSAGE, PACKAGE, SEVERITY, SOURCE, THREAD,
    TIME,
)
from modules.log_viewer.density import buckets

logger = logging.getLogger(__name__)
from modules.log_viewer._lv_common import _size


class _RowsMixin:
    def _on_summary_gap(self, item) -> None:
        """Go to the first record after the silence."""
        entry = item.data(Qt.ItemDataRole.UserRole)
        if entry is None:
            return
        row = self.model.row_for_record(entry)
        if row < 0:
            return
        index = self.model.index(row, MESSAGE)
        self.table.setCurrentIndex(index)
        self.table.scrollTo(index,
                            QAbstractItemView.ScrollHint.PositionAtCenter)

    def _on_summary_message(self, item) -> None:
        self.filter_box.setText(item.text().split("   ", 1)[1])

    def _refresh_density(self) -> None:
        """Re-bucket over what the filter left.

        Cheap enough to run inline -- one pass, no regex -- unlike the
        Summary panel's counts, which is why this is not behind the debounce.
        A log with no timestamps anywhere gets no strip rather than an empty
        box: there is nothing to place on a timeline.
        """
        made = buckets(self.visible_entries())
        self.density.set_buckets(made)
        self.density.setVisible(bool(made))

    def _refresh_match_colours(self) -> None:
        """Tell the Message delegate what to pick out inside each line.

        Both boxes, because they answer different questions and both are
        worth seeing: Filter decides which rows survive, Find decides which
        row you are taken to. Neither is visible inside a 2,751px CBS message
        without this.

        A repaint, not a reset: which rows are VISIBLE has not changed, and a
        reset would clear the selection -- the trap `append` documents.
        """
        # Split the same way the filter does, or a multi-term filter would
        # match rows and highlight nothing in them: "package install" is
        # never present as typed. In regex mode the box IS one pattern,
        # spaces and all, so it goes through whole.
        if self.regex_box.isChecked():
            needles = [self.filter_box.text(), self.find_box.text()]
        else:
            needles = (split_terms(self.filter_box.text())
                       + split_terms(self.find_box.text()))
        self.message_delegate.set_needles(
            needles, regex=self.regex_box.isChecked())
        self.table.viewport().update()

    def _refresh_range_bounds(self) -> None:
        """Re-open the From/To boxes on the span that is loaded NOW.

        Deliberately not `_reset_range`, which also CLEARS the range: a range
        the user set is theirs and survives a load. When none is set the
        boxes are only a starting point, and one describing a slice three
        minutes wide after paging back through 300 MB is worse than useless
        -- nudging a box is how the range is turned on, so the first nudge
        would filter out everything that had just been loaded.

        The signals are blocked for the same reason `_reset_range` blocks
        them: `setDateTime` is indistinguishable from a user edit, and a user
        edit is what sets `_range_active`.
        """
        if self._range_active:
            return
        span = self.model.time_span()
        if not span:
            return
        for box, value in ((self.time_from, span[0]), (self.time_to, span[1])):
            box.blockSignals(True)
            box.setDateTime(QDateTime(value))
            box.blockSignals(False)

    def _sync_paging_buttons(self) -> None:
        earlier = self._set is not None and self._set.has_earlier()
        self.load_earlier_button.setEnabled(earlier)
        # "Newest" is only meaningful once the window has actually moved off
        # the end of the file.
        self.newest_button.setEnabled(bool(self.model.unloaded_newer))

    def _update_status(self) -> None:
        if not self._paths:
            self.status.setText("No log open.")
            return
        if len(self._paths) > 1:
            opened = f"{len(self._paths)} logs merged"
        else:
            shown = self._extracted.get(self._path, self._path)
            opened = os.path.basename(shown)
        parts = [opened,
                 f"{self.model.rowCount():,} shown of {self.model.total:,}"]
        if self.context_box.isChecked() and not self.model.rowCount():
            # Distinct from the ordinary "no rows match": the user asked for
            # errors and there are none, which is an answer worth having.
            parts.append("no errors in what is loaded")
        elif self.model.total and not self.model.rowCount():
            # An empty table reads as "this log has no such records", which
            # is a different statement from "your filter removed everything"
            # -- and the first one sends someone away believing the log is
            # clean. Only said when records ARE loaded: nothing loaded is a
            # third thing again, and not the filter's fault.
            parts.append("no rows match the current filter")
        if self.model.dropped:
            # Saying so matters: silently showing the last 200k lines of a
            # 900k-line log is how someone concludes the log is clean.
            parts.append(f"{self.model.dropped:,} older records dropped")
        folded = self.model.folded_count()
        if folded:
            # Same reason. These records are one click away rather than gone,
            # but the count still has to be visible.
            parts.append(f"{folded:,} continuation lines folded")
        if self._cancelled_at:
            taken, offered = self._cancelled_at
            parts.append(f"load cancelled — {taken:,} of {offered:,} "
                         "records taken in")
        if self.model.unloaded_newer:
            # The window slid backwards and the newest records went to make
            # room. They are one "Newest" click away rather than gone, but
            # showing a slice out of the middle of a file without saying so
            # is how someone concludes the log is clean.
            parts.append(f"{self.model.unloaded_newer:,} newer records "
                         "unloaded")
        earlier = self._earlier_bytes()
        if earlier:
            parts.append(f"{_size(earlier)} earlier in the file not loaded")
        self.status.setText("  |  ".join(parts))

    def _earlier_bytes(self) -> int:
        """How much of the file sits before the loaded window."""
        if self._set is None or not self._set.has_earlier():
            return 0
        return self._set.earlier_bytes()

    def _expand_row(self, row: int) -> None:
        """Let the selected row wrap, and let the previous one collapse.

        Both rows are resized explicitly: Qt only re-asks for a size hint
        when told to, and resizing the whole table would measure every row.
        """
        previous = self.message_delegate.expanded_row
        self.message_delegate.expanded_row = row
        for changed in {previous, row}:
            if 0 <= changed < self.model.rowCount():
                self.table.resizeRowToContents(changed)

    def _on_row_selected(self, current, _previous) -> None:
        """Show the whole selected record, and spell out its error codes.

        This used to overwrite the status line, which is where the file name
        and the record counts live -- so clicking a row threw away the one
        piece of text saying how much of the log was on screen.
        """
        self._expand_row(current.row() if current.isValid() else -1)
        entry = self.model.entry(current.row()) if current.isValid() else None
        if entry is None:
            self.detail.clear()
            return
        from .error_codes import explain

        stamp = self.model.data(self.model.index(current.row(), TIME)) or "—"
        head = [f"{stamp}   {entry.level}"]
        if entry.source:
            head.append(entry.source)
        thread = entry.raw.get("thread", "")
        if thread:
            head.append(f"thread {thread}")
        if entry.raw.get("continuation"):
            head.append("(continuation of the record above)")

        parts = ["   |   ".join(head), "", entry.message]
        found = explain(entry.message)
        if found:
            parts.append("")
            parts.extend(f"{code} — {meaning}" for code, meaning in found)
        self.detail.setPlainText("\n".join(parts))

    # ---- context menu and actions -------------------------------------------

    def anchor_range(self, row: int, minutes: int) -> None:
        """Set the time range to ±minutes around the timestamp of the given row."""
        entry = self.model.entry(row)
        if entry is None or entry.timestamp == UNKNOWN_TIME:
            return
        span = timedelta(minutes=minutes)
        self.time_from.blockSignals(True)
        self.time_to.blockSignals(True)
        self.time_from.setDateTime(QDateTime(entry.timestamp - span))
        self.time_to.setDateTime(QDateTime(entry.timestamp + span))
        self.time_from.blockSignals(False)
        self.time_to.blockSignals(False)
        self._range_active = True
        self._apply_filters()

    def choose_go_to(self) -> None:
        """Ask for a moment, then jump to it.

        Its own input rather than the From box: editing that box fires
        `dateTimeChanged`, which is what turns the range filter ON, so
        typing a time there would hide rows before the jump ever happened.
        """
        span = self.model.time_span()
        if not span:
            return
        dialog = QDialog(self)
        dialog.setWindowTitle("Go to time")
        layout = QVBoxLayout(dialog)
        layout.addWidget(QLabel("Scroll to the first record at or after:",
                                dialog))
        picker = QDateTimeEdit(dialog)
        picker.setDisplayFormat("yyyy-MM-dd HH:mm:ss")
        picker.setDateTime(QDateTime(span[0]))
        layout.addWidget(picker)
        buttons = QDialogButtonBox(
            QDialogButtonBox.StandardButton.Ok
            | QDialogButtonBox.StandardButton.Cancel, dialog)
        buttons.accepted.connect(dialog.accept)
        buttons.rejected.connect(dialog.reject)
        layout.addWidget(buttons)
        if dialog.exec():
            self.go_to_time(picker.dateTime().toPyDateTime())

    def go_to_time(self, when=None) -> None:
        """Scroll to the first row at or after `when`.

        Deliberately does NOT set `_range_active`: a jump is not a filter,
        and switching the range on here would hide the surrounding rows that
        are the entire reason for jumping rather than filtering.
        """
        if when is None:
            when = self.time_from.dateTime().toPyDateTime()
        row = self.model.row_at_or_after(when)
        if row < 0:
            return
        index = self.model.index(row, MESSAGE)
        self.table.setCurrentIndex(index)
        self.table.scrollTo(index,
                            QAbstractItemView.ScrollHint.PositionAtCenter)

    def _on_range_edited(self, _new_value) -> None:
        """A genuine user edit of either box -- see the comment on the
        connect() calls. This is what turns the range on."""
        self._range_active = True
        self._apply_filters()

    def build_row_menu(self, row: int) -> QMenu:
        """Build the context menu for a row."""
        menu = QMenu(self)
        for minutes in self.RANGE_MINUTES:
            describe_control(menu.addAction(
                f"Show ±{minutes} minute{'s' if minutes > 1 else ''} "
                f"around this row",
                lambda _c=False, m=minutes: self.anchor_range(row, m)))
        menu.addSeparator()
        describe_control(menu.addAction("Look up the error codes on this row",
                       lambda _c=False: self.open_error_lookup(row)))
        describe_control(menu.addAction("Peek at the lines around this row",
                       self.peek_around_current))
        describe_control(menu.addAction("Bookmark this row  (Ctrl+D)", self.toggle_bookmark))
        describe_control(menu.addAction("Pin this row  (Ctrl+P)", self.toggle_pin))
        describe_control(menu.addAction("Copy selected rows", self.copy_selection))
        describe_control(menu.addAction("Copy selected rows as Markdown",
                       self.copy_selection_as_markdown))
        return menu

    def _on_context_menu(self, point) -> None:
        """Handle right-click on the table."""
        index = self.table.indexAt(point)
        if index.isValid():
            explain_widget(self.build_row_menu(index.row()))
            self.build_row_menu(index.row()).exec(
                self.table.viewport().mapToGlobal(point))

    def open_error_lookup(self, row: int = -1) -> None:
        from .error_lookup_dialog import ErrorLookupDialog

        if self._lookup is None:
            self._lookup = ErrorLookupDialog(self)
        entry = self.model.entry(row) if row >= 0 else None
        self._lookup.show_for(entry.message if entry is not None else "")

    def edit_highlight_rules(self) -> None:
        from .highlight import save_rules
        from .highlight_dialog import HighlightDialog

        dialog = HighlightDialog(self._rules, self)
        if dialog.exec():
            self._rules = dialog.rules()
            self.model.set_highlight_rules(self._rules)
            if self._config is not None:
                save_rules(self._config, self._rules)

    def edit_match_colours(self) -> None:
        from .match_colour_dialog import MatchColourDialog
        from .match_colours import save_colours

        dialog = MatchColourDialog(self._match_colours, self)
        if dialog.exec():
            self.set_match_colours(dialog.chosen())
            if self._config is not None:
                save_colours(self._config, self._match_colours)

    def set_match_colours(self, colours) -> None:
        """Repaint in `colours`. The table is told to redraw because the
        colour lives in the delegate, not in the model -- nothing the model
        holds changed, so it emits nothing and the view would keep the old
        paint until something else moved."""
        from .match_colours import _clean

        self._match_colours = _clean(colours)
        self.message_delegate.set_colours(self._match_colours)
        self.table.viewport().update()

    def _on_fold_toggled(self, folded: bool) -> None:
        self.model.set_folding(folded)
        self._update_status()

    def _sync_fold_box(self) -> None:
        """Keep the checkbox honest: `find` unfolds to reach a match, and a
        box that still read "folded" would be lying about the view."""
        if self.fold.isChecked() != self.model.is_folding():
            self.fold.blockSignals(True)
            self.fold.setChecked(self.model.is_folding())
            self.fold.blockSignals(False)
