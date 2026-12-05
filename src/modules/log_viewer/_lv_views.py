"""Log Viewer: context peek, saved views, evidence bundles, compare, columns, presets, pins and bookmarks.

A mixin of LogViewerWidget: it holds methods only and relies on the
widget's attributes; it is never used alone."""
from modules.log_viewer.help_widgets import (
    describe_control, explain_widget,
)
import logging
import os

from PyQt6.QtCore import Qt
from PyQt6.QtGui import QFont
from PyQt6.QtWidgets import (
    QDialog, QDialogButtonBox, QFileDialog, QMenu, QListWidgetItem,
    QVBoxLayout,
)


from modules.log_viewer import cmtrace_parser
from modules.log_viewer.cmtrace_parser import UNKNOWN_TIME
from modules.log_viewer.log_model import (  # noqa: I001
    COLUMNS, split_terms,
    COMPONENT, LogModel, MESSAGE, PACKAGE, SEVERITY, SOURCE, THREAD,
    TIME,
)
from modules.log_viewer.compare import compare
from modules.log_viewer.filescan import scan_file
from modules.log_viewer.views import View, load_view, save_view
from modules.log_viewer.presets import (BUILT_IN, Preset,
                                        save_presets)

logger = logging.getLogger(__name__)
from modules.log_viewer._lv_common import _size


class _ViewsMixin:
    CONTEXT_LINES = 3

    def _on_context_toggled(self, on: bool) -> None:
        self.model.set_error_context(self.CONTEXT_LINES if on else None)
        self._update_status()

    def peek_around_current(self) -> None:
        """Reveal the rows around the current one, without clearing the
        filter. Pressing it again closes the peek."""
        if self.model.is_peeking():
            self.model.peek(None, 0)
            self._update_status()
            return
        entry = self.model.entry(self.table.currentIndex().row())
        if entry is None:
            return
        self.model.peek(entry, self.CONTEXT_LINES)
        self._update_status()

    # ---- saving a whole investigation -------------------------------------

    def current_view(self) -> View:
        """Everything needed to put this pane back as it is now."""
        return View(
            sources=list(self._paths),
            needle=self.filter_box.text(),
            exclude=self.exclude_box.text(),
            regex=self.regex_box.isChecked(),
            levels=[level for level, box in self._level_boxes.items()
                    if box.isChecked()],
            components=sorted(self.selected_components()),
            thread=self.thread.currentText(),
            log=self.source.currentText(),
            time_from=self.time_from.dateTime().toString(
                "yyyy-MM-dd HH:mm:ss") if self._range_active else "",
            time_to=self.time_to.dateTime().toString(
                "yyyy-MM-dd HH:mm:ss") if self._range_active else "",
            fold=self.fold.isChecked(),
            hidden_columns=sorted(self._hidden_columns),
        )

    def apply_view(self, view: View) -> None:
        """Reopen the logs and restore every axis.

        Missing sources are NAMED. Opening the rest quietly would present a
        partial investigation as a whole one.
        """
        gone = view.missing()
        present = [path for path in view.sources if path not in gone]
        if present:
            self.open_paths(present)
        self._hidden_columns = {name for name in view.hidden_columns
                                if name not in self.ALWAYS_SHOWN}
        self._apply_column_choice()
        self.filter_box.setText(view.needle)
        self.exclude_box.setText(view.exclude)
        self.regex_box.setChecked(view.regex)
        self.fold.setChecked(view.fold)
        wanted = set(view.levels)
        for level, box in self._level_boxes.items():
            box.setChecked(level in wanted if wanted else True)
        self.set_components(set(view.components))
        if gone:
            names = ", ".join(os.path.basename(path) for path in gone)
            self.status.setText(f"These logs are no longer there: {names}")

    def save_view_to(self, path: str) -> str:
        problem = save_view(path, self.current_view())
        if problem:
            self.status.setText(f"Could not save the view: {problem}")
        else:
            self.status.setText(f"View saved to {os.path.basename(path)}.")
        return problem

    def load_view_from(self, path: str) -> str:
        view, problem = load_view(path)
        if problem:
            self.status.setText(f"Could not open that view: {problem}")
            return problem
        self.apply_view(view)
        return ""

    def choose_save_view(self) -> None:
        path, _filter = QFileDialog.getSaveFileName(
            self, "Save this view", "", "Saved views (*.json)")
        if path:
            self.save_view_to(path)

    def choose_load_view(self) -> None:
        path, _filter = QFileDialog.getOpenFileName(
            self, "Open a saved view", "", "Saved views (*.json)")
        if path:
            self.load_view_from(path)

    def _provenance(self) -> list:
        """What each open log is, and how much of it was actually read."""
        sources = []
        for index, path in enumerate(self._paths):
            shown = self._extracted.get(path, path)
            try:
                size = os.path.getsize(path)
            except OSError:
                size = 0
            loaded = size
            if self._set is not None and index < len(self._set._readers):
                reader = self._set._readers[index]
                # window_start() is how much sits BEFORE what was read, so
                # anything non-zero means the file was opened at its tail.
                loaded = max(size - reader.window_start(), 0)
            name = os.path.basename(shown)
            stamps = [e.timestamp for e in self.model._entries
                      if e.raw.get("log", name) == name
                      and e.timestamp != UNKNOWN_TIME]
            sources.append({
                "name": name, "path": shown, "size": size, "loaded": loaded,
                "first": min(stamps) if stamps else None,
                "last": max(stamps) if stamps else None,
            })
        return sources

    def _filters_in_force(self) -> dict:
        """Only the axes actually narrowing the view, named as the UI names
        them."""
        active = {}
        if self.filter_box.text():
            active["Filter"] = self.filter_box.text()
        if self.exclude_box.text():
            active["Hide"] = self.exclude_box.text()
        off = [level for level, box in self._level_boxes.items()
               if not box.isChecked()]
        if off:
            active["Severity"] = "hiding " + ", ".join(sorted(off))
        chosen = self.selected_components()
        if chosen:
            active["Component"] = ", ".join(sorted(chosen))
        if self.thread.currentText() not in ("", "All"):
            active["Thread"] = self.thread.currentText()
        if self.source.currentText() not in ("", "All"):
            active["Source"] = self.source.currentText()
        if self._range_active:
            active["Time range"] = (
                f"{self.time_from.dateTime().toString('yyyy-MM-dd HH:mm:ss')}"
                f" .. "
                f"{self.time_to.dateTime().toString('yyyy-MM-dd HH:mm:ss')}")
        if self.context_box.isChecked():
            active["Showing"] = "errors and their surrounding lines"
        return active

    def evidence_bundle(self) -> str:
        """The visible rows with everything needed to judge what they are."""
        from .log_export import as_evidence

        return as_evidence(self.visible_entries(), self._provenance(),
                           self._filters_in_force(),
                           self.model.rowCount(), self.model.total)

    def write_evidence_to(self, path: str) -> str:
        try:
            with open(path, "w", encoding="utf-8", newline="") as handle:
                handle.write(self.evidence_bundle())
        except OSError as problem:
            self.status.setText(f"Could not write the bundle: {problem}")
            return str(problem)
        self.status.setText(f"Evidence written to {os.path.basename(path)}.")
        return ""

    def choose_evidence(self) -> None:
        path, _filter = QFileDialog.getSaveFileName(
            self, "Save an evidence bundle", "", "Text (*.txt)")
        if path:
            self.write_evidence_to(path)

    def compare_with(self, path: str) -> str:
        """This log's steps against another file's, in the log's own words.

        Aligned on what happened rather than on when: two machines never
        share a clock. Reads the other file with its own reader so its
        encoding is sniffed independently.
        """
        from .log_reader import LogReader

        try:
            text = LogReader(path).read_new()
        except OSError as problem:
            return f"Could not read {os.path.basename(path)}: {problem}"
        other = cmtrace_parser.parse(text)
        if not other:
            return f"{os.path.basename(path)} held no records to compare."
        return compare(self.visible_entries(), other).as_text()

    def choose_compare(self) -> None:
        path, _filter = QFileDialog.getOpenFileName(
            self, "Compare against another log", "", self.FILE_FILTER)
        if not path:
            return
        from PyQt6.QtWidgets import QPlainTextEdit

        dialog = QDialog(self)
        dialog.setWindowTitle(f"This log vs {os.path.basename(path)}")
        dialog.resize(760, 460)
        layout = QVBoxLayout(dialog)
        report = QPlainTextEdit(dialog)
        report.setReadOnly(True)
        report.setFont(QFont("Consolas", 9))
        report.setPlainText(self.compare_with(path))
        layout.addWidget(report)
        buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Close,
                                   dialog)
        buttons.rejected.connect(dialog.reject)
        buttons.accepted.connect(dialog.accept)
        layout.addWidget(buttons)
        explain_widget(dialog)
        dialog.exec()

    def search_unloaded(self) -> list:
        """Scan the part of the file the window never covered.

        "No match" over a 32 MB window on a 380 MB archive is a statement
        about memory, not about the log -- and it is believed. This searches
        the rest, and reports where the hits are so they can be reached.
        """
        needle = self.find_box.text().strip()
        if not needle or self._set is None or not self._paths:
            return []
        window_start = self._set.earlier_bytes()
        if not window_start:
            self.status.setText(
                "The whole file is loaded — there is nothing else to search.")
            return []

        self.status.setText(f"Searching the {_size(window_start)} before the "
                            "loaded window…")
        hits = scan_file(self._paths[0], needle,
                         regex=self.regex_box.isChecked(),
                         end=window_start)
        if not hits:
            self.status.setText(
                f"{needle!r} is not in the {_size(window_start)} earlier in "
                "the file either.")
            return []
        first = hits[0]
        self.status.setText(
            f"{len(hits):,} match(es) earlier in the file, not loaded. "
            f"First at byte {first.offset:,}: {first.line[:80]}")
        return hits

    # ---- columns ---------------------------------------------------------

    #: Without it the table is metadata about lines you cannot read.
    ALWAYS_SHOWN = ("Message",)

    def set_column_hidden(self, name: str, hidden: bool) -> None:
        if name in self.ALWAYS_SHOWN or name not in COLUMNS:
            return
        if hidden:
            self._hidden_columns.add(name)
        else:
            self._hidden_columns.discard(name)
        self._apply_column_choice()

    def _apply_column_choice(self) -> None:
        """Set every column's visibility from the whole truth, in one place.

        A column is hidden if the reader turned it off OR if it would be a
        column of blanks -- Source with one log open, Package in a log that
        names none. Computing it here rather than only ever ADDING hiding is
        what lets a column be turned back ON: an add-only pass could hide but
        never reveal.

        The auto rules are cached by `reload`, because `has_packages()` scans
        the records and this runs on every menu toggle.
        """
        for index, name in enumerate(COLUMNS):
            hidden = (name in self._hidden_columns
                      or name in self._auto_hidden)
            self.table.setColumnHidden(index, hidden)

    def build_column_menu(self) -> QMenu:
        menu = QMenu(self)
        for name in COLUMNS:
            if name in self.ALWAYS_SHOWN:
                continue
            action = describe_control(menu.addAction(name))
            action.setCheckable(True)
            action.setChecked(name not in self._hidden_columns)
            action.toggled.connect(
                lambda shown, n=name: self.set_column_hidden(n, not shown))
        return menu

    def _on_header_menu(self, point) -> None:
        header = self.table.horizontalHeader()
        explain_widget(self.build_column_menu())
        self.build_column_menu().exec(header.mapToGlobal(point))

    # ---- presets ---------------------------------------------------------

    def _build_preset_menu(self) -> None:
        self.preset_menu.clear()
        for preset in list(BUILT_IN) + list(self._presets):
            describe_control(self.preset_menu.addAction(
                preset.name,
                lambda _c=False, p=preset: self.apply_preset(p)))
        self.preset_menu.addSeparator()
        describe_control(self.preset_menu.addAction("Save current view as…",
                                   self.choose_preset_name))
        self.preset_menu.addSeparator()
        describe_control(self.preset_menu.addAction("Save investigation to a file…",
                                   self.choose_save_view))
        describe_control(self.preset_menu.addAction("Open an investigation…",
                                   self.choose_load_view))
        describe_control(self.preset_menu.addAction("Save an evidence bundle…",
                                   self.choose_evidence))
        describe_control(self.preset_menu.addAction("Compare against another log…",
                                   self.choose_compare))

    def apply_preset(self, preset) -> None:
        """Set every axis the preset names, and CLEAR the ones it does not.

        A preset is a whole view, not a patch: leaving yesterday's exclude in
        place would give a result neither the preset nor the user asked for,
        and it would be attributed to the preset.
        """
        self.filter_box.setText(preset.needle)
        self.exclude_box.setText(preset.exclude)
        self.regex_box.setChecked(preset.regex)
        wanted = set(preset.levels)
        for level, box in self._level_boxes.items():
            box.setChecked(level in wanted if wanted else True)
        self._apply_filters()

    def current_preset(self, name: str):
        return Preset(name=name,
                      needle=self.filter_box.text(),
                      exclude=self.exclude_box.text(),
                      levels=tuple(level for level, box
                                   in self._level_boxes.items()
                                   if box.isChecked())
                      if not all(b.isChecked()
                                 for b in self._level_boxes.values())
                      else (),
                      regex=self.regex_box.isChecked())

    def save_current_preset(self, name: str) -> None:
        if not name.strip():
            return
        preset = self.current_preset(name.strip())
        self._presets = [p for p in self._presets if p.name != preset.name]
        self._presets.append(preset)
        save_presets(self._config, self._presets)
        self._build_preset_menu()
        self.status.setText(f"Saved the current view as {preset.name!r}.")

    def choose_preset_name(self) -> None:
        from PyQt6.QtWidgets import QInputDialog

        name, chosen = QInputDialog.getText(self, "Save view",
                                            "Name for this view:")
        if chosen:
            self.save_current_preset(name)

    def toggle_pin(self) -> None:
        """Keep the current row on screen, or stop keeping it.

        Held as RECORDS, like bookmarks: rows shift on every filter change
        and entry indices shift on every "load earlier".
        """
        entry = self.model.entry(self.table.currentIndex().row())
        if entry is None:
            return
        if any(held is entry for held in self._pinned):
            self._pinned = [held for held in self._pinned if held is not entry]
        else:
            self._pinned.append(entry)
        self._refresh_pinned()

    def _refresh_pinned(self) -> None:
        """Rebuild the strip, in the order the records appear in the log."""
        order = {id(entry): index
                 for index, entry in enumerate(self.model._entries)}
        self._pinned.sort(key=lambda entry: order.get(id(entry), 0))
        self.pinned_model.clear()
        self.pinned_model.append(list(self._pinned))
        self.pinned_table.setVisible(bool(self._pinned))
        for column in range(self.pinned_model.columnCount()):
            self.pinned_table.setColumnHidden(
                column, self.table.isColumnHidden(column))
            self.pinned_table.setColumnWidth(
                column, self.table.columnWidth(column))

    def toggle_bookmark(self) -> None:
        """Mark or unmark the current row.

        An investigation is a loop of "that line and this line", and the only
        way back to a row was to remember what it said.
        """
        entry = self.model.entry(self.table.currentIndex().row())
        if entry is None:
            return
        self.model.toggle_bookmark(entry)
        self._refresh_summary()

    def _add_record(self, listing, label: str, entry) -> None:
        """A summary row that remembers WHICH RECORD it is about.

        The record, never its position: these lists are built over
        `visible_entries()`, which ignores folding, so an index from it is
        not a row number and clicking one would land anywhere.
        """
        item = QListWidgetItem(f"{label}: {entry.message[:110]}")
        item.setData(Qt.ItemDataRole.UserRole, entry)
        listing.addItem(item)
