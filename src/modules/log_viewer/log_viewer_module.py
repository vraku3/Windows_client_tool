"""CMTrace-style log viewer.

Opens any log file, colours it by severity, follows it as it grows, and lets
you filter and search it. Unlike the CBS and DISM viewers, which point at
fixed system paths, this one reads whatever you hand it -- which is why it is
its own module rather than another tab in the Diagnose hub.

Reading and parsing run on the UI thread deliberately. `LogReader` caps a
first read at a few megabytes and every later read is only what was appended,
so the work per tick is small and bounded; a worker thread would buy nothing
and cost the marshalling.
"""

from modules.log_viewer.help_widgets import (
    describe_control, explain_widget,
)
import logging
import os
from typing import Optional

from PyQt6.QtCore import (Qt, pyqtSignal)
from PyQt6.QtGui import QKeySequence, QShortcut
from PyQt6.QtWidgets import (
    QAbstractItemView, QFileDialog, QVBoxLayout, QWidget,
)

from core.base_module import BaseModule
from core.module_groups import ModuleGroup
from core.search_provider import SearchProvider

from modules.log_viewer.log_model import (  # noqa: I001
    COLUMNS, split_terms,
    COMPONENT, LogModel, MESSAGE, PACKAGE, SEVERITY, SOURCE, THREAD,
    TIME,
)
from modules.log_viewer.history import (RECENT_CAP, load_history,
                                        load_recent, remember,
                                        save_history, save_recent)
from modules.log_viewer.layout import load_layout, save_layout
from modules.log_viewer.known_logs import largest_cbs_archive
from modules.log_viewer.log_reader import DEFAULT_MAX_BYTES
from modules.log_viewer.clustering import normalise
from modules.log_viewer.archives import (extract_cab, extract_zip,
                                         is_cab, is_zip)
from modules.log_viewer.folder_dialog import FolderPickDialog
from modules.log_viewer.log_set import (LOG_SUFFIXES, LogSet,
                                        preselected)
from modules.log_viewer.presets import load_presets
from modules.log_viewer.sessions import sessions
from modules.log_viewer.log_stats import (first_error, gaps,
                                          last_success_before,
                                          top_codes,
                                          top_components,
                                          top_messages)
from modules.log_viewer.log_search_provider import LogSearchProvider

logger = logging.getLogger(__name__)
from modules.log_viewer._lv_common import (  # noqa: F401  (re-exported)
    FOLLOW_MS, LEVELS, PACKAGE_MAX_WIDTH, _size, _open_ended,
)
from modules.log_viewer._lv_build import _BuildMixin
from modules.log_viewer._lv_views import _ViewsMixin
from modules.log_viewer._lv_rows import _RowsMixin
from modules.log_viewer._lv_filters import _FiltersMixin


# The widget is split over four mixin files (point 3, split huge files);
# signals, __init__, loading and lifecycle stay here.
class LogViewerWidget(_BuildMixin, _ViewsMixin, _RowsMixin, _FiltersMixin, QWidget):
    #: How many records are added to the model before the window is given a
    #: chance to repaint. Measured: the 84.5 MB archive parses in 1.44s and
    #: the 90-log Windows\Logs tree in 1.45s, both past the second where a
    #: frozen window stops looking busy and starts looking broken.
    #:
    #: Chunked on the UI thread rather than moved to a worker: making open()
    #: asynchronous would break the contract that it completes before it
    #: returns, which roughly two hundred existing tests rely on, and would
    #: add widget-lifetime hazards for a 1.4-second win.
    CHUNK = 5000

    #: Emitted 0..100 while a big log is being taken in.
    progress_reported = pyqtSignal(int)

    #: Offered on a row. Five minutes is the default because a servicing
    #: operation's related lines land within seconds of each other; the
    #: wider ones are for correlating across a reboot.
    RANGE_MINUTES = (1, 5, 15, 60)

    #: Windows 11 rolls CBS into .cab files, so they belong in the dialog
    #: beside the plain logs rather than behind "All files".
    FILE_FILTER = ("Logs and bundles (*.log *.lo_ *.txt *.cab *.zip);;"
                   "Cabinets (*.cab);;Bundles (*.zip);;All files (*)")

    def __init__(self, parent=None, max_bytes: Optional[int] = None) -> None:
        super().__init__(parent)
        self.model = LogModel(self)
        self.provider = LogSearchProvider()
        self._set: Optional[LogSet] = None
        #: Every log currently open. One entry is the ordinary case; a folder
        #: puts several in and the pane becomes a merged timeline.
        self._paths: list = []
        #: How much one read covers, forwards on Open and backwards on "load
        #: earlier". Only the tests pass this; they would otherwise have to
        #: write 32 MB files. `tools/log_viewer_real_check.py` pages the real
        #: archive at the real size, because a seam like this hides the bugs
        #: that live on the other side of it.
        self._max_bytes = max_bytes or DEFAULT_MAX_BYTES
        #: One load at a time. A step costs ~1.2s at the real size and the
        #: scroll bar keeps emitting throughout, so without this the auto
        #: path chains loads and walks the window back several steps from one
        #: flick of the wheel.
        self._loading_earlier = False
        #: Set by cancel_load() while a big log is being taken in.
        self._cancelled = False
        #: (records taken in, records offered) when a load was cancelled, so
        #: the status line can say so. Kept here rather than written straight
        #: to the label because `_poll` calls `_update_status()` immediately
        #: after a load and would overwrite the message.
        self._cancelled_at = None
        #: Logs and folders opened recently, most recent first.
        self._recent: list = []
        #: The folder to re-scan while following, or "" -- a repair run
        #: creates new logs and Follow only tracks the ones already open.
        self._watched_folder = ""
        #: Temporary extractions, mapped back to the cab they came from, so
        #: the status line can name the file the user actually chose.
        self._extracted: dict = {}
        self._path = ""
        # Dropping a file or a folder on the pane opens it. The folder path
        # is already a first-class input, so this costs almost nothing.
        self.setAcceptDrops(True)
        self._last_found = -1
        self._lookup = None
        self._rules = []
        #: Overrides for the two colours painted inside a message. Empty
        #: means "follow the theme"; see match_colours.
        self._match_colours = {}
        self._config = None
        # Whether the user has actually asked for a time range. The boxes
        # always HOLD a value (the log's whole span, or whatever
        # anchor_range/a manual edit set), but _apply_filters must not send
        # it to the model unless this is True -- otherwise "Clear range"
        # is undone by the next touch of any other control, and while
        # following, the upper bound is frozen at the moment the log was
        # opened, so new lines (later than that bound) silently stop
        # appearing.
        self._range_active = False
        #: Columns the reader has turned off, by NAME. Thread is dead weight
        #: on CBS and essential on DISM's 329 threads.
        self._hidden_columns: set = set()
        #: Columns hidden because they would be blank, recomputed per load.
        self._auto_hidden: set = set()

        layout = QVBoxLayout(self)
        layout.setContentsMargins(6, 6, 6, 6)
        layout.setSpacing(6)

        # Construction in the order the pane reads, top to bottom.
        # This was one 480-line __init__; nothing about it could be
        # read or tested in pieces, in a module whose parser and
        # reader are deliberately separable and separately tested.
        self._build_toolbar(layout)
        self._build_find_row(layout)
        self._build_range_row(layout)
        self._build_markers(layout)
        self._build_table(layout)
        self._build_status(layout)
        self._wire_signals(layout)
        explain_widget(self)


    def _build_open_menu(self) -> None:
        """The logs present on this machine, plus Browse.

        Rebuilt rather than cached: a ConfigMgr client can be installed, and
        CBS rolls into new archives, between one opening of the menu and the
        next.
        """
        from .known_logs import known_logs, newest_cbs_archive

        self.open_menu.clear()
        for log in known_logs():
            describe_control(self.open_menu.addAction(
                log.label, lambda _c=False, p=log.path: self.open(p)))
        archive = newest_cbs_archive()
        if archive:
            self.open_menu.addSeparator()
            describe_control(self.open_menu.addAction(
                "CBS — newest rolled archive",
                lambda _c=False, p=archive: self.open(p)))
        largest = largest_cbs_archive()
        if largest and largest != archive:
            # The newest archive is routinely the smallest -- 15 MB here
            # against the 363 MB one two days older that holds the actual
            # servicing history.
            describe_control(self.open_menu.addAction(
                "CBS — largest archive on disk",
                lambda _c=False, p=largest: self.open(p)))
        recent = [path for path in getattr(self, "_recent", [])
                  if os.path.exists(path)]
        if recent:
            # A log can be rolled away between sessions; offering a path that
            # is gone is offering an error message.
            self.open_menu.addSeparator()
            for path in recent:
                # A folder path can end in a separator, and basename() of
                # "C:\\Logs\\CBS\\" is the empty string.
                label = os.path.basename(path.rstrip(os.sep + "/")) or path
                if os.path.isdir(path):
                    label = f"{label}  (folder)"
                describe_control(self.open_menu.addAction(
                    label, lambda _c=False, p=path: self.open_recent(p)))
        self.open_menu.addSeparator()
        describe_control(self.open_menu.addAction("Browse…", self.choose_file))
        describe_control(self.open_menu.addAction("Open every log in a folder…",
                                 self.choose_folder))
        describe_control(self.open_menu.addAction("Open a folder and its subfolders…",
                                 self.choose_folder_tree))

    def choose_file(self) -> None:
        path, _filter = QFileDialog.getOpenFileName(
            self, "Open log", "",
            self.FILE_FILTER)
        if path:
            self.open(path)

    def open(self, path: str) -> None:
        self.open_paths([path])

    def open_paths(self, paths, remember_as: str = None) -> None:
        """Open one log, or several read as a single timeline.

        `remember_as` is what goes in the recent list: a folder is remembered
        as the folder, not as the dozen files it happened to contain.
        """
        opened = []
        for path in paths:
            if is_zip(path):
                members, problem = extract_zip(path)
                if problem:
                    self.status.setText(f"Could not open that bundle: "
                                        f"{problem}")
                    continue
                for member in members:
                    self._extracted[member] = path
                opened.extend(members)
                continue
            if not is_cab(path):
                opened.append(path)
                continue
            extracted, problem = extract_cab(path)
            if problem:
                self.status.setText(f"Could not open that cabinet: {problem}")
                continue
            # Remembered under the CAB's name: that is the file the user
            # chose and the one that will still be there tomorrow. The
            # extraction is a temporary copy.
            self._extracted[extracted] = path
            opened.append(extracted)
        if paths and not opened:
            return
        self._release_extractions(keep=opened)
        self._paths = opened
        entry = remember_as or (paths[0] if paths else "")
        # Only a FOLDER is watched for newcomers. Opening one file is not a
        # request to open its neighbours.
        self._watched_folder = remember_as if (
            remember_as and os.path.isdir(remember_as)) else ""
        if entry:
            self._recent = remember(self._recent, entry, cap=RECENT_CAP)
            save_recent(self._config, self._recent)
            self._build_open_menu()
        self._path = self._paths[0] if self._paths else ""
        self._refresh_empty_recent()
        self._content_stack.setCurrentWidget(self.splitter if self._paths else self._empty)
        if self._paths:
            max_name = max((os.path.basename(p) for p in self._paths), key=len, default="")
            if max_name:
                needed = self.table.fontMetrics().horizontalAdvance(max_name) + 24
                self.table.setColumnWidth(SOURCE, max(150, needed))
        self.reload()

    def open_folder(self, folder: str) -> None:
        """Every log sitting directly in `folder`, as one timeline."""
        found = LogSet.logs_in_folder(folder)
        if not found:
            self._release_extractions()
            self.model.clear()
            self.detail.clear()
            self._set = None
            self._paths = []
            self._path = ""
            self.status.setText(
                f"No logs (*.log, *.lo_) directly in {folder}")
            self._content_stack.setCurrentWidget(self._empty)
            self._empty.set_variant("empty", reason=self.status.text())
            return
        self.open_paths(found, remember_as=folder)

    def open_recent(self, path: str) -> None:
        """Reopen something from the recent list, file or folder."""
        if os.path.isdir(path):
            self.open_folder(path)
        else:
            self.open(path)

    def dragEnterEvent(self, event) -> None:
        # Chained only on the path we do NOT handle: QWidget's default
        # implementation calls event.ignore(), which would undo the
        # acceptProposedAction above it and break the drop entirely.
        if event.mimeData().hasUrls():
            event.acceptProposedAction()
        else:
            super().dragEnterEvent(event)

    def dragMoveEvent(self, event) -> None:
        if event.mimeData().hasUrls():
            event.acceptProposedAction()
        else:
            super().dragMoveEvent(event)

    def dropEvent(self, event) -> None:
        """Open whatever was dropped: a log, several logs, or a folder.

        A drop that contains nothing openable leaves the current log alone
        and says so. Replacing it with an empty pane would lose the thing
        the person was reading in order to report a mistake.
        """
        # normpath because QUrl hands back forward slashes on Windows. The
        # recent list deduplicates by string, so without this one file would
        # sit in it twice under two spellings.
        paths = [os.path.normpath(url.toLocalFile())
                 for url in event.mimeData().urls() if url.isLocalFile()]
        if not paths:
            return
        event.acceptProposedAction()

        if len(paths) == 1 and os.path.isdir(paths[0]):
            self.open_folder(paths[0])
            return

        logs = [path for path in paths
                if os.path.isfile(path)
                and path.lower().endswith(LOG_SUFFIXES)]
        if not logs:
            self.status.setText(
                "Dropped no log files (*.log, *.lo_ are what this opens).")
            return
        self.open_paths(logs)
        event.acceptProposedAction()

    def choose_folder_tree(self) -> None:
        """Walk a whole tree, then show what was found before opening any of
        it.

        Separate from the flat open on purpose. `C:/Windows/Logs` holds 90
        logs across twelve subfolders, one of them 84.5 MB; opening all of
        that because someone pointed at the parent is the accident this
        exists to prevent.
        """
        folder = QFileDialog.getExistingDirectory(
            self, "Open logs from a folder and its subfolders")
        if not folder:
            return
        found, capped = LogSet.logs_under(folder)
        if not found:
            self.status.setText(
                f"No logs (*.log, *.lo_) anywhere under {folder}")
            return
        dialog = FolderPickDialog(folder, found, preselected(found), capped,
                                  self)
        if dialog.exec():
            chosen = dialog.chosen()
            if chosen:
                self.open_paths(chosen, remember_as=folder)

    def choose_folder(self) -> None:
        folder = QFileDialog.getExistingDirectory(self, "Open every log in a folder")
        if folder:
            self.open_folder(folder)

    def reload(self) -> None:
        """Start again from the beginning of the current file(s)."""
        if not self._paths:
            return
        self.model.clear()
        self.detail.clear()
        # Pinned rows belong to the log they came from; carrying them into a
        # different file would show records that are not in it.
        self._pinned = []
        self._refresh_pinned()
        self._set = LogSet(self._paths,
                           max_bytes=self._max_bytes,
                           include_rolled=self.rolled.isChecked(),
                           cap=self.model._entries.maxlen)
        self._poll(scroll=True)
        self._refresh_components()
        self._refresh_threads()
        self._refresh_sources()
        self._reset_range()
        self._sync_paging_buttons()
        # Columns that would be blank: Source with one log open, Package in
        # a log that names none. Cached because has_packages() scans records
        # and _apply_column_choice runs on every menu toggle.
        self._auto_hidden = set()
        if len(self._paths) < 2:
            self._auto_hidden.add("Source")
        if not self.model.has_packages():
            self._auto_hidden.add("Package")
        self._apply_column_choice()
        self._cap_package_width()
        # The refreshes above blockSignals() around rebuilding the Component
        # and Thread combos, so falling back to index 0 ("All") when the
        # previous log's selection is not in the new one never told the
        # model -- it kept filtering on a component/thread that belonged to
        # the log that is no longer open. One unblocked call here is what
        # guarantees the widgets and the model agree. Safe to combine with
        # _reset_range just above: _range_active is False at this point, so
        # this does not re-introduce the frozen-range bug that flag exists
        # to prevent.
        self._apply_filters()

    def _poll(self, scroll: bool = None) -> None:
        if self._set is None:
            return
        self._pick_up_new_logs()
        try:
            entries = self._set.read_new()
        except Exception as exc:                    # noqa: BLE001
            logger.warning("Could not read %s", self._path, exc_info=True)
            self.status.setText(f"Could not read the log: {exc}")
            return
        if entries:
            self._append_in_chunks(entries)
            self.provider.set_entries(self.model._entries,
                                      os.path.basename(self._path))
        if scroll or (scroll is None and self.follow.isChecked()):
            self.table.scrollToBottom()
        self._update_status()

    def cancel_load(self) -> None:
        """Stop taking in the rest of the current log."""
        self._cancelled = True

    def _append_in_chunks(self, entries) -> None:
        """Add records a slice at a time, letting the window breathe.

        Below one chunk this is exactly the old behaviour -- one append, no
        progress, no event pumping -- so the common case pays nothing.

        `processEvents` between slices is what makes Cancel possible without
        a worker: the click is delivered during the load rather than after
        it.
        """
        from PyQt6.QtWidgets import QApplication

        entries = list(entries)
        if len(entries) <= self.CHUNK:
            self.model.append(entries)
            return

        self._cancelled = False
        self._cancelled_at = None
        total = len(entries)
        for start in range(0, total, self.CHUNK):
            if self._cancelled:
                # Recorded rather than written straight to the status line:
                # `_poll` calls `_update_status()` immediately after this
                # and would overwrite the message, so the user would cancel
                # and be told nothing had happened.
                self._cancelled_at = (self.model.total, total)
                return
            self.model.append(entries[start:start + self.CHUNK])
            done = min(start + self.CHUNK, total)
            self.progress_reported.emit(int(100 * done / total))
            self.status.setText(
                f"Reading {os.path.basename(self._path)}… "
                f"{100 * done // total}%")
            QApplication.processEvents()

    def _pick_up_new_logs(self) -> None:
        """Add any log that has appeared in the watched folder.

        Only while following: this costs a directory listing per tick, and
        someone who is not following is not waiting for anything to arrive.
        A folder that has been removed is not an error -- it is a folder that
        has been removed.
        """
        if not self._watched_folder or not self.follow.isChecked():
            return
        if self._set is None:
            return
        try:
            present = LogSet.logs_in_folder(self._watched_folder)
        except OSError:
            return
        for path in present:
            if path not in self._set.paths:
                logger.info("A new log appeared while following: %s", path)
                self._set.add_source(path)
                self._paths = list(self._set.paths)

    # ---- walking backwards ----------------------------------------------

    def load_earlier(self) -> None:
        """Step every truncated source back once and rebuild the timeline.

        With one log this is the sliding window of chunk 3. With several it
        cannot be a prepend: one source's earlier chunk is older than that
        source's own loaded part but not necessarily older than what is
        already loaded from another, so the set is re-merged and replaces the
        model's contents whole. `keep_oldest` makes the cap drop from the
        newest end either way, which is the same window sliding backwards.

        Both the button and the scroll bar come through here, so the lock
        lives here too.
        """
        if self._loading_earlier or self._set is None:
            return
        if not self._set.has_earlier():
            return

        self._loading_earlier = True
        try:
            try:
                merged = self._set.read_earlier()
            except Exception as exc:                # noqa: BLE001
                logger.warning("Could not read earlier of %s", self._path,
                               exc_info=True)
                self.status.setText(f"Could not read the log: {exc}")
                return
            if not merged:
                self._sync_paging_buttons()
                return

            # Following means "stay at the end", and the end is what the cap
            # has just dropped. Appending live lines onto a slice they are
            # not contiguous with fabricates a timeline, which is worse than
            # not following at all.
            if self.follow.isChecked():
                self.follow.setChecked(False)

            anchor = self._top_entry_index()
            before = self.model.total
            self.model.replace(merged, keep_oldest=True)
            self.provider.set_entries(self.model._entries,
                                      os.path.basename(self._path))
            self._restore_viewport(anchor, max(self.model.total - before, 0))
            self._refresh_components()
            self._refresh_threads()
            self._refresh_sources()
            self._refresh_range_bounds()
        finally:
            self._loading_earlier = False
        self._sync_paging_buttons()
        self._update_status()

    def go_to_newest(self) -> None:
        """Back to the end of the file, where new lines land."""
        self.reload()

    def _on_scrolled(self, value: int) -> None:
        """Reaching the top asks for what comes before it."""
        if value > self.table.verticalScrollBar().minimum():
            return
        self.load_earlier()

    def _top_entry_index(self) -> Optional[int]:
        """Which record the view is currently showing at its top.

        Kept as an ENTRY index rather than a row: a prepend shifts every row
        number by the size of the chunk, and this is the thing that has to
        survive that.
        """
        row = self.table.rowAt(0)
        if row < 0:
            row = self.table.verticalScrollBar().value()
        return self.model.entry_index(row)

    def _restore_viewport(self, anchor: Optional[int], prepended: int) -> None:
        """Put the record the user was reading back under their eyes.

        Not a nicety: without it the view stays at row 0 after the prepend,
        which immediately re-fires the auto-load and walks the window back
        through the whole file from one flick of the wheel.

        Eviction happens at the far end and shifts nothing, so the anchor's
        new entry index is exactly its old one plus the chunk size.
        """
        if anchor is None:
            return
        row = self.model.row_for_entry(anchor + prepended)
        if row < 0:
            return
        self.table.scrollTo(self.model.index(row, MESSAGE),
                            QAbstractItemView.ScrollHint.PositionAtTop)

    def apply_layout(self, layout) -> None:
        """Restore how the pane was arranged, if anything was stored.

        Each key is applied only if it is present, so a partial or
        partially-rejected layout leaves the defaults alone rather than
        resetting them to something arbitrary.
        """
        if not layout:
            return
        if "fold" in layout:
            self.fold.setChecked(layout["fold"])
        if "regex" in layout:
            self.regex_box.setChecked(layout["regex"])
        if "splitter" in layout:
            self.splitter.setSizes(layout["splitter"])
        if "hidden_columns" in layout:
            self._hidden_columns = {name for name in layout["hidden_columns"]
                                    if name in COLUMNS
                                    and name not in self.ALWAYS_SHOWN}
            self._apply_column_choice()

    def current_layout(self) -> dict:
        return {
            "fold": self.fold.isChecked(),
            "regex": self.regex_box.isChecked(),
            "splitter": list(self.splitter.sizes()),
            "hidden_columns": sorted(self._hidden_columns),
        }

    def save_layout_now(self) -> None:
        save_layout(self._config, self.current_layout())

    def _build_shortcuts(self) -> None:
        """Keyboard access to the things done constantly.

        Every binding carries a modifier or is a function key, deliberately.
        A `QShortcut` takes precedence over the widget that has focus, so a
        bare `/` or `n` would be stolen from the Find, Filter, Hide and
        thread boxes the moment someone typed one -- the shortcut would fire
        and the character would never arrive.
        """
        self._shortcuts = []
        for sequence, slot in (
                ("Ctrl+F", lambda: self._focus(self.find_box)),
                ("Ctrl+L", lambda: self._focus(self.filter_box)),
                ("Ctrl+H", lambda: self._focus(self.exclude_box)),
                ("Ctrl+D", self.toggle_bookmark),
                ("Ctrl+P", self.toggle_pin),
                ("F3", self.find_next),
                ("Shift+F3", self.find_previous),
                ("F4", self.find_next_issue),
                ("Shift+F4", self.find_previous_issue),
        ):
            shortcut = QShortcut(QKeySequence(sequence), self)
            shortcut.setContext(
                Qt.ShortcutContext.WidgetWithChildrenShortcut)
            shortcut.activated.connect(slot)
            self._shortcuts.append(shortcut)

    @staticmethod
    def _focus(box) -> None:
        box.setFocus()
        box.selectAll()

    def _remember_filter(self) -> None:
        """Put the committed pattern at the front of the history."""
        self._filter_history = remember(self._filter_history,
                                        self.filter_box.text())
        self._history_model.setStringList(self._filter_history)
        save_history(self._config, self._filter_history)

    # ---- the summary panel ----------------------------------------------

    def _on_summary_toggled(self, shown: bool) -> None:
        self.summary_panel.setVisible(shown)
        if shown:
            self._refresh_summary()

    def _schedule_summary(self) -> None:
        """Recount once the filtering goes quiet.

        Only while the panel is open: `top_codes` costs 297 ms over the real
        archive's 138,683 records, and a panel nobody is looking at must not
        charge that to every keystroke.
        """
        if self.summary_button.isChecked():
            self._summary_timer.start()

    def _refresh_summary(self) -> None:
        """Recount over what the filter left.

        `visible_entries()` rather than everything loaded, so the panel
        answers "what is in what I am looking at" and moves with the filter.
        It ignores folding, which is a reading convenience and no business of
        a count.
        """
        if not self.summary_button.isChecked():
            return
        entries = self.visible_entries()
        self.summary_codes.clear()
        for code, count in top_codes(entries):
            self.summary_codes.addItem(f"0x{code:08x}   {count:,}")
        self.summary_components.clear()
        for name, count in top_components(entries):
            self.summary_components.addItem(f"{name}   {count:,}")
        self.summary_messages.clear()
        # Normalised: verbatim, a real CBS log's most repeated line occurs
        # 589 times of 138,683 because every line names a different package.
        # Grouped, the top 200 forms cover 95% of the records.
        for message, count in top_messages(entries, key=normalise):
            self.summary_messages.addItem(f"{count:,}   {message[:120]}")
        self.summary_failure.clear()
        failed = first_error(entries)
        if failed is None:
            self.summary_failure.addItem("No errors in what is shown")
        else:
            self._add_record(self.summary_failure, "first error",
                             entries[failed])
            worked = last_success_before(entries, failed)
            if worked is None:
                self.summary_failure.addItem(
                    "last success: nothing before it")
            else:
                self._add_record(self.summary_failure, "last success",
                                 entries[worked])
        self.summary_bookmarks.clear()
        marked = self.model.bookmarks()
        if not marked:
            self.summary_bookmarks.addItem("Nothing bookmarked (Ctrl+D)")
        for entry in marked:
            self._add_record(self.summary_bookmarks, "★", entry)
        self.summary_sessions.clear()
        found = sessions(entries)
        if not found:
            self.summary_sessions.addItem("No servicing sessions here")
        for session in found:
            self._add_record(self.summary_sessions, session.label(),
                             entries[session.start])
        self.summary_gaps.clear()
        for index, seconds in gaps(entries):
            # The RECORD is kept, not the index: gaps are counted over
            # `visible_entries()`, which ignores folding, so those positions
            # are not row numbers and clicking one would land anywhere.
            self._add_record(self.summary_gaps, f"{seconds:,.0f}s",
                             entries[index])

    def _on_summary_code(self, item) -> None:
        self.filter_box.setText(item.text().split(" ")[0])

    def _on_summary_component(self, item) -> None:
        self.set_components({item.text().rsplit("   ", 1)[0]})

    #: How many lines either side an error or a peeked row shows.
    def _on_follow_toggled(self, following: bool) -> None:
        if following and self._path:
            self._timer.start()
        else:
            self._timer.stop()

    def _release_extractions(self, keep=()) -> None:
        from .archives import release_extraction
        for path in list(self._extracted):
            if path not in keep:
                release_extraction(path, keep=keep)
                self._extracted.pop(path, None)

    def pause(self) -> None:
        self._timer.stop()
        # Saved here rather than on every drag: the splitter emits while it
        # is being moved, and writing the config file on each pixel would be
        # a lot of disk for a preference.
        self.save_layout_now()

    def stop(self) -> None:
        self.pause()
        self._release_extractions()

    def closeEvent(self, event) -> None:
        self.stop()
        super().closeEvent(event)


class LogViewerModule(BaseModule):
    name = "Log Viewer"
    icon = "📄"
    description = "CMTrace-style viewer for ConfigMgr and plain text logs"
    requires_admin = False
    group = ModuleGroup.DIAGNOSE

    def on_start(self, app) -> None:
        super().on_start(app)
        from .archives import cleanup_stale_extractions
        cleanup_stale_extractions()

    def __init__(self) -> None:
        super().__init__()
        self._widget: Optional[LogViewerWidget] = None
        self._provider = LogSearchProvider()

    def create_widget(self) -> QWidget:
        self._widget = LogViewerWidget()
        self._provider = self._widget.provider
        config = getattr(self.app, "config", None) if self.app else None
        if config is not None:
            from .highlight import load_rules
            from .match_colours import load_colours

            self._widget._config = config
            self._widget._rules = load_rules(config)
            self._widget.model.set_highlight_rules(self._widget._rules)
            self._widget.set_match_colours(load_colours(config))
            # The filter history is only worth saving if it is read back.
            self._widget._filter_history = load_history(config)
            self._widget._history_model.setStringList(
                self._widget._filter_history)
            self._widget._recent = load_recent(config)
            self._widget._refresh_empty_recent()
            self._widget._build_open_menu()
            self._widget.apply_layout(load_layout(config))
            self._widget._presets = load_presets(config)
            self._widget._build_preset_menu()
        explain_widget(self._widget, introduction=True)
        return self._widget

    def get_search_provider(self) -> Optional[SearchProvider]:
        return self._provider

    def on_deactivate(self) -> None:
        # Following holds a timer and re-reads a file nobody is looking at.
        if self._widget is not None:
            self._widget.pause()

    def on_stop(self) -> None:
        if self._widget is not None:
            self._widget.stop()
        super().on_stop()

    def get_status_info(self) -> str:
        if self._widget is None or not self._widget._path:
            return "No log open"
        return (f"{os.path.basename(self._widget._path)} — "
                f"{self._widget.model.total:,} records")
