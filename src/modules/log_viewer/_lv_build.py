"""Builds the Log Viewer's toolbar, find/range rows, markers, table, empty state and status bar.

A mixin of LogViewerWidget: it holds methods only and relies on the
widget's attributes; it is never used alone."""
from modules.log_viewer.help_widgets import (
    describe_control,
)
import logging
import os

from PyQt6.QtCore import (Qt, QTimer, QStringListModel)
from PyQt6.QtGui import QFont
from PyQt6.QtWidgets import (
    QAbstractItemView, QCheckBox, QComboBox, QDateTimeEdit, QHBoxLayout,
    QHeaderView, QLabel, QLineEdit,
    QMenu, QPlainTextEdit, QPushButton, QCompleter, QListWidget, QListWidgetItem,
    QSplitter, QTableView, QToolButton, QStackedWidget, QVBoxLayout,
    QWidget,
)

from ui.empty_state import EmptyState
from ui.table_style import apply_table_style

from modules.log_viewer.log_model import (  # noqa: I001
    COLUMNS, split_terms,
    COMPONENT, LogModel, MESSAGE, PACKAGE, SEVERITY, SOURCE, THREAD,
    TIME,
)
from modules.log_viewer.density_strip import DensityStrip

logger = logging.getLogger(__name__)
from modules.log_viewer._lv_common import FOLLOW_MS, LEVELS, _open_ended


class _BuildMixin:
    def _build_toolbar(self, layout) -> None:
        """The open/reload/follow row, and the source and severity filters."""
        top = QHBoxLayout()
        # A split button: pressing it browses, the arrow lists the logs this
        # machine actually has. Same idea as TreeSize's scan target -- offer
        # somewhere to go rather than making someone type a path.
        self.open_button = QToolButton(self)
        describe_control(self.open_button, 'open_button')
        self.open_button.setText("Open log…")
        self.open_button.setPopupMode(
            QToolButton.ToolButtonPopupMode.MenuButtonPopup)
        self.open_button.clicked.connect(self.choose_file)
        self.open_menu = QMenu(self.open_button)
        self.open_button.setMenu(self.open_menu)
        self._build_open_menu()
        top.addWidget(self.open_button)

        self.follow = QCheckBox("Follow", self)
        describe_control(self.follow, 'follow')
        self.follow.setToolTip("Re-read the file as it grows and stay at the "
                               "bottom, the way CMTrace does.")
        self.follow.toggled.connect(self._on_follow_toggled)
        top.addWidget(self.follow)

        # CSI writes operation lists that run to 1,260 continuation lines
        # under one record, and 9,185 of the big CBS archive's 90,714 rows
        # are continuations. Folded by default, because a log you have to
        # scroll past is a log you stop reading -- and the parent's
        # "(+N lines)" suffix and the status bar both say what is hidden.
        self.fold = QCheckBox("Fold continuations", self)
        describe_control(self.fold, 'fold')
        self.fold.setChecked(True)
        self.fold.setToolTip("Tuck wrapped continuation lines under the "
                             "record they belong to.")
        self.fold.toggled.connect(self._on_fold_toggled)
        top.addWidget(self.fold)

        # A log too big to hold is opened at its tail, and until these two
        # existed everything before that point was simply unreachable: the
        # real CBS archive is 380 MB and the window is 32 MB of it.
        self.load_earlier_button = QPushButton("Load earlier", self)
        describe_control(self.load_earlier_button, 'load_earlier_button')
        self.load_earlier_button.setToolTip(
            "Read the previous chunk of this file and put it above what is "
            "shown. Scrolling to the top does the same thing.")
        self.load_earlier_button.setEnabled(False)
        self.load_earlier_button.clicked.connect(self.load_earlier)
        top.addWidget(self.load_earlier_button)

        self.newest_button = QPushButton("Newest", self)
        describe_control(self.newest_button, 'newest_button')
        self.newest_button.setToolTip(
            "Go back to the end of the file, where new lines land.")
        self.newest_button.setEnabled(False)
        self.newest_button.clicked.connect(self.go_to_newest)
        top.addWidget(self.newest_button)

        # `grep -C` for errors: the single most common thing anyone does to
        # a log by hand.
        self.context_box = QCheckBox("Errors + context", self)
        describe_control(self.context_box, 'context_box')
        self.context_box.setToolTip(
            "Show only the errors and the lines either side of them.")
        self.context_box.toggled.connect(self._on_context_toggled)
        top.addWidget(self.context_box)

        self.rolled = QCheckBox("Include rolled (.lo_)", self)
        describe_control(self.rolled, 'rolled')
        self.rolled.setToolTip("ConfigMgr rolls foo.log to foo.lo_ . Read the "
                               "pair as one timeline.")
        self.rolled.toggled.connect(lambda _c: self.reload())
        top.addWidget(self.rolled)

        top.addSpacing(12)
        self._level_boxes = {}
        for level in LEVELS:
            box = QCheckBox(level, self)
            describe_control(box, 'box')
            box.setChecked(True)
            box.toggled.connect(lambda _c: self._apply_filters())
            self._level_boxes[level] = box
            top.addWidget(box)

        top.addSpacing(12)
        # A checkable menu rather than a combo: CSI does the servicing work
        # and CBS narrates it, so reading a failure means seeing both, and a
        # combo can only ever say one.
        self.component_button = QToolButton(self)
        describe_control(self.component_button, 'component_button')
        self.component_button.setText("Component: All")
        self.component_button.setPopupMode(
            QToolButton.ToolButtonPopupMode.InstantPopup)
        self.component_menu = QMenu(self.component_button)
        self.component_button.setMenu(self.component_menu)
        self._component_actions: list = []
        self._populating_components = False
        top.addWidget(self.component_button)

        # Only useful once several logs are open; hidden until then, like the
        # column it filters on.
        self.source_label = QLabel("Source:", self)
        top.addWidget(self.source_label)
        self.source = QComboBox(self)
        describe_control(self.source, 'source')
        self.source.setMinimumWidth(150)
        self.source.addItem("All")
        self.source.currentIndexChanged.connect(lambda _i: self._apply_filters())
        top.addWidget(self.source)
        self.source_label.setVisible(False)
        self.source.setVisible(False)

        top.addStretch(1)
        layout.addLayout(top)

    def _build_find_row(self, layout) -> None:
        """Find, Filter and Exclude.

        Find JUMPS to the next match and leaves everything on screen;
        Filter HIDES everything that does not match. Two jobs, two
        boxes — a single shared box only re-applied when toggled."""
        find_row = QHBoxLayout()
        find_row.addWidget(QLabel("Find:", self))
        self.find_box = QLineEdit(self)
        describe_control(self.find_box, 'find_box')
        self.find_box.setPlaceholderText("text to look for")
        self.find_box.returnPressed.connect(self.find_next)
        # Find does not filter, so it does not go through
        # _apply_filters -- but what it is looking for is still
        # coloured in place as it is typed.
        self.find_box.textChanged.connect(
            lambda _t: self._refresh_match_colours())
        find_row.addWidget(self.find_box, 1)
        self.previous_button = QPushButton("Previous", self)
        describe_control(self.previous_button, 'previous_button')
        self.previous_button.clicked.connect(self.find_previous)
        find_row.addWidget(self.previous_button)
        self.scan_button = QPushButton("Search earlier", self)
        describe_control(self.scan_button, 'scan_button')
        self.scan_button.setToolTip(
            "Search the part of the file that has not been loaded.")
        self.scan_button.clicked.connect(self.search_unloaded)
        find_row.addWidget(self.scan_button)

        self.next_button = QPushButton("Next", self)
        describe_control(self.next_button, 'next_button')
        self.next_button.clicked.connect(self.find_next)
        find_row.addWidget(self.next_button)

        # Independent of the Find box: jumps to the next/previous Error or
        # Warning row regardless of what (or whether) anything is typed
        # above, the same way CMTrace's own error navigation works.
        find_row.addSpacing(8)
        self.prev_issue_button = QPushButton("◀ Issue", self)
        describe_control(self.prev_issue_button, 'prev_issue_button')
        self.prev_issue_button.setToolTip(
            "Jump to the previous Error or Warning row (Shift+F4)")
        self.prev_issue_button.clicked.connect(self.find_previous_issue)
        find_row.addWidget(self.prev_issue_button)
        self.next_issue_button = QPushButton("Issue ▶", self)
        describe_control(self.next_issue_button, 'next_issue_button')
        self.next_issue_button.setToolTip(
            "Jump to the next Error or Warning row (F4)")
        self.next_issue_button.clicked.connect(self.find_next_issue)
        find_row.addWidget(self.next_issue_button)

        # Find JUMPS to the next match and leaves everything on screen.
        # Filter HIDES everything that does not match. Two different jobs, so
        # two boxes -- the previous "Show only matches" checkbox shared Find's
        # text and only re-applied when it was toggled, so editing the text
        # afterwards silently did nothing.
        find_row.addSpacing(16)
        find_row.addWidget(QLabel("Filter:", self))
        self.filter_box = QLineEdit(self)
        describe_control(self.filter_box, 'filter_box')
        self.filter_box.setPlaceholderText(
            "show only lines containing… (case insensitive)")
        self.filter_box.setClearButtonEnabled(True)
        self.filter_box.textChanged.connect(lambda _t: self._apply_filters())
        # The filter applies live, so every keystroke would otherwise be
        # remembered -- H, HR, HRE, HRES. Enter is the commit gesture.
        self.filter_box.returnPressed.connect(self._remember_filter)
        self._filter_history: list = []
        self._history_model = QStringListModel(self)
        completer = QCompleter(self._history_model, self)
        completer.setCaseSensitivity(Qt.CaseSensitivity.CaseInsensitive)
        # A log pattern is rarely recalled from its first character.
        completer.setFilterMode(Qt.MatchFlag.MatchContains)
        self.filter_box.setCompleter(completer)
        find_row.addWidget(self.filter_box, 1)

        # The inverse box. A real CBS.log is mostly `Appl: detectParent` and
        # `Plan: Package`; no positive filter drops that boilerplate without
        # dropping the rest with it.
        find_row.addWidget(QLabel("Hide:", self))
        self.exclude_box = QLineEdit(self)
        describe_control(self.exclude_box, 'exclude_box')
        self.exclude_box.setPlaceholderText("hide lines containing…")
        self.exclude_box.setClearButtonEnabled(True)
        self.exclude_box.textChanged.connect(lambda _t: self._apply_filters())
        find_row.addWidget(self.exclude_box, 1)
        layout.addLayout(find_row)

    def _build_range_row(self, layout) -> None:
        """Thread, component, time range and the regex switch."""
        range_row = QHBoxLayout()
        range_row.addWidget(QLabel("Thread:", self))
        # Editable with a completer, not a plain dropdown: DISM carries 329
        # distinct thread ids, and an alphabetical list of 329 numbers is not
        # a control anyone can use. Ordered by how common each one is.
        self.thread = QComboBox(self)
        describe_control(self.thread, 'thread')
        self.thread.setEditable(True)
        self.thread.setInsertPolicy(QComboBox.InsertPolicy.NoInsert)
        self.thread.setMinimumWidth(140)
        self.thread.addItem("All")
        self.thread.currentIndexChanged.connect(lambda _i: self._apply_filters())
        range_row.addWidget(self.thread)

        range_row.addSpacing(12)
        range_row.addWidget(QLabel("From:", self))
        self.time_from = QDateTimeEdit(self)
        self.time_from.setDisplayFormat("yyyy-MM-dd HH:mm:ss")
        _open_ended(self.time_from)
        # Only a genuine user edit reaches this slot: both programmatic
        # writers (_reset_range, anchor_range) already blockSignals() around
        # setDateTime(). A real edit is what turns the range on.
        self.time_from.dateTimeChanged.connect(self._on_range_edited)
        range_row.addWidget(self.time_from)
        range_row.addWidget(QLabel("To:", self))
        self.time_to = QDateTimeEdit(self)
        self.time_to.setDisplayFormat("yyyy-MM-dd HH:mm:ss")
        _open_ended(self.time_to)
        self.time_to.dateTimeChanged.connect(self._on_range_edited)
        range_row.addWidget(self.time_to)
        # Jumping is not filtering. The range boxes HIDE everything outside
        # the range; this only moves you to a moment, which is what you want
        # when correlating a log against an event log or someone's account of
        # what happened. It reuses the From box because that is already
        # prefilled with the loaded span.
        self.goto_button = QPushButton("Go to", self)
        describe_control(self.goto_button, 'goto_button')
        self.goto_button.setToolTip(
            "Scroll to a moment in time without hiding anything.")
        self.goto_button.clicked.connect(self.choose_go_to)
        range_row.addWidget(self.goto_button)

        self.clear_range_button = QPushButton("Clear range", self)
        describe_control(self.clear_range_button, 'clear_range_button')
        self.clear_range_button.clicked.connect(self._reset_range)
        range_row.addWidget(self.clear_range_button)

        self.export_button = QPushButton("Export…", self)
        describe_control(self.export_button, 'export_button')
        self.export_button.clicked.connect(self.choose_export)
        range_row.addWidget(self.export_button)

        self.error_lookup_button = QPushButton("Error lookup…", self)
        describe_control(self.error_lookup_button, 'error_lookup_button')
        self.error_lookup_button.clicked.connect(
            lambda _c=False: self.open_error_lookup())
        range_row.addWidget(self.error_lookup_button)

        # The knowledge of what to grep for is the expensive part; it should
        # not live in one person's head. Every shipped preset was run against
        # the real log it targets before it was added.
        self.preset_button = QToolButton(self)
        describe_control(self.preset_button, 'preset_button')
        self.preset_button.setText("Presets")
        self.preset_button.setPopupMode(
            QToolButton.ToolButtonPopupMode.InstantPopup)
        self.preset_menu = QMenu(self.preset_button)
        self.preset_button.setMenu(self.preset_menu)
        self._presets: list = []
        self._build_preset_menu()
        range_row.addWidget(self.preset_button)

        self.summary_button = QPushButton("Summary", self)
        describe_control(self.summary_button, 'summary_button')
        self.summary_button.setCheckable(True)
        self.summary_button.setToolTip(
            "What is failing most often in what is currently shown.")
        self.summary_button.toggled.connect(self._on_summary_toggled)
        range_row.addWidget(self.summary_button)

        self.highlight_button = QPushButton("Highlight rules…", self)
        describe_control(self.highlight_button, 'highlight_button')
        self.highlight_button.clicked.connect(self.edit_highlight_rules)
        range_row.addWidget(self.highlight_button)

        self.colour_button = QPushButton("Message colours…", self)
        describe_control(self.colour_button, 'colour_button')
        self.colour_button.setToolTip(
            "Choose the colours the Filter and Find matches and the failing "
            "error codes are painted in.")
        self.colour_button.clicked.connect(self.edit_match_colours)
        range_row.addWidget(self.colour_button)

        range_row.addSpacing(12)
        self.regex_box = QCheckBox("Regex", self)
        describe_control(self.regex_box, 'regex_box')
        self.regex_box.setToolTip("Treat Find and Filter as regular "
                                  "expressions.")
        self.regex_box.toggled.connect(lambda _c: self._apply_filters())
        range_row.addWidget(self.regex_box)
        range_row.addStretch(1)
        layout.addLayout(range_row)

    def _build_markers(self, layout) -> None:
        """The pinned-rows table and the density strip.

        The pinned table has its OWN model rather than a proxy over the
        main one: a pinned row has to survive a filter that would hide
        it, and a proxy cannot show a row the source has excluded."""
        # Rows kept in view while you scroll. Its OWN model rather than a
        # proxy over the main one: a pinned row has to survive a filter that
        # would hide it, and a proxy cannot show a row the source model has
        # already excluded.
        self.pinned_model = LogModel(self)
        self.pinned_table = QTableView(self)
        self.pinned_table.setModel(self.pinned_model)
        self.pinned_table.setSelectionBehavior(
            QAbstractItemView.SelectionBehavior.SelectRows)
        self.pinned_table.setEditTriggers(
            QAbstractItemView.EditTrigger.NoEditTriggers)
        self.pinned_table.verticalHeader().setVisible(False)
        self.pinned_table.horizontalHeader().setVisible(False)
        self.pinned_table.verticalHeader().setDefaultSectionSize(20)
        self.pinned_table.setShowGrid(False)
        self.pinned_table.setFont(QFont("Consolas", 9))
        self.pinned_table.setWordWrap(False)
        self.pinned_table.setMaximumHeight(84)
        self.pinned_table.setVisible(False)
        self._pinned: list = []
        layout.addWidget(self.pinned_table)

        # Above the table: where the records and the failures fall across the
        # loaded span. On a 1.5-million-record archive this is the difference
        # between reading a log and hunting through one.
        self.density = DensityStrip(self)
        self.density.moment_picked.connect(self.go_to_time)
        self.density.setVisible(False)
        layout.addWidget(self.density)

    def _build_table(self, layout) -> None:
        """The log table and the detail panel, in their splitter."""
        self.table = QTableView(self)
        self.table.setModel(self.model)
        self.table.setSelectionBehavior(
            QAbstractItemView.SelectionBehavior.SelectRows)
        self.table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.table.setAlternatingRowColors(False)
        self.table.verticalHeader().setVisible(False)
        self.table.verticalHeader().setDefaultSectionSize(20)
        self.table.setShowGrid(False)
        self.table.setFont(QFont("Consolas", 9))
        self.table.setWordWrap(False)
        apply_table_style(self.table, numeric_columns=(THREAD,), date_columns=(TIME,), row_height=24)
        # Message takes whatever is left; without this every column sits at
        # its default width and the text is crammed into the left third of
        # the window with two thirds empty beside it.
        header = self.table.horizontalHeader()
        # SOURCE sizes to content like the rest: left at Qt's default
        # width it rendered "CbsPersist_20…", and CBS archives differ
        # only in the timestamp at the END of the name, so every one of
        # them elided to the same characters.
        header.setStretchLastSection(False)
        for column in (TIME, SOURCE, SEVERITY, COMPONENT, PACKAGE, THREAD, MESSAGE):
            header.setSectionResizeMode(column, QHeaderView.ResizeMode.Interactive)
        self.table.setColumnWidth(TIME, 130)
        self.table.setColumnWidth(SOURCE, 150)
        self.table.setColumnWidth(SEVERITY, 80)
        self.table.setColumnWidth(COMPONENT, 120)
        self.table.setColumnWidth(PACKAGE, 120)
        self.table.setColumnWidth(THREAD, 70)
        self.table.setColumnWidth(MESSAGE, 380)

        from .log_delegate import LogMessageDelegate

        # Kept as an attribute: it is told what the Filter and Find boxes
        # hold, so it can pick those out inside the message.
        self.message_delegate = LogMessageDelegate(self)
        self.table.setItemDelegateForColumn(MESSAGE, self.message_delegate)

        # Message is a Stretch section, so the table has no horizontal scroll
        # bar to reach a clipped line with -- measured on a real CBS archive,
        # 3,998 of 4,000 sampled rows were elided and the tooltip was the
        # only way to read one. Scrolling would not have helped either: those
        # rows are up to 2,751px wide. CMTrace uses a detail pane; so does
        # this. Collapsible and visible by default, so dragging it shut is
        # the setting rather than something to store.
        self.detail = QPlainTextEdit(self)
        self.detail.setReadOnly(True)
        self.detail.setFont(QFont("Consolas", 9))
        self.detail.setLineWrapMode(QPlainTextEdit.LineWrapMode.WidgetWidth)
        self.detail.setPlaceholderText(
            "Select a row to read the whole line here.")

        self.splitter = QSplitter(Qt.Orientation.Vertical, self)
        self.splitter.addWidget(self.table)
        self.splitter.addWidget(self.detail)
        self.splitter.setChildrenCollapsible(True)
        self.splitter.setStretchFactor(0, 1)
        self.splitter.setStretchFactor(1, 0)
        self.splitter.setSizes([600, 160])
        self._build_empty_state(layout)

    def _build_empty_state(self, layout) -> None:
        self._content_stack = QStackedWidget(self)
        self._content_stack.addWidget(self.splitter)
        self._empty = EmptyState('log', "Open a log to start investigating",
                                 "Open a log, reopen a recent file, or drop a file or folder here. CMTrace, plain text, CAB and ZIP bundles are supported.",
                                 "Open log...")
        self._empty.action_triggered.connect(self.choose_file)
        self._empty.hint_label.setMinimumWidth(420)
        self._empty.hint_label.setMinimumHeight(self._empty.hint_label.fontMetrics().height() * 5)
        self._empty_recent = QListWidget(self._empty)
        self._empty_recent.setMaximumHeight(120)
        self._empty_recent.setMaximumWidth(620)
        self._empty_recent.setToolTip("Recent files and folders. Double-click or press Enter to reopen the selected path.")
        self._empty_recent.itemActivated.connect(lambda item: self.open_recent(item.data(Qt.ItemDataRole.UserRole)))
        self._empty.layout().addWidget(self._empty_recent, alignment=Qt.AlignmentFlag.AlignCenter)
        self._content_stack.addWidget(self._empty)
        self._content_stack.setCurrentWidget(self._empty)
        layout.addWidget(self._content_stack, 1)
        self._refresh_empty_recent()

    def _refresh_empty_recent(self) -> None:
        self._empty_recent.clear()
        for path in self._recent[:5]:
            item = QListWidgetItem(os.path.basename(path) or path)
            item.setData(Qt.ItemDataRole.UserRole, path)
            item.setToolTip(f"Reopen {path}")
            self._empty_recent.addItem(item)
        self._empty_recent.setVisible(bool(self._recent))

    def _build_status(self, layout) -> None:
        """The failure-summary panel and the status line."""
        # Counts of what is failing, over whatever the filter has left.
        # Hidden until asked for: top_codes costs 297 ms over the real
        # archive's 138,683 records, which is not a per-keystroke expense.
        self.summary_panel = QWidget(self)
        summary_row = QHBoxLayout(self.summary_panel)
        summary_row.setContentsMargins(0, 0, 0, 0)
        self.summary_codes = QListWidget(self.summary_panel)
        self.summary_components = QListWidget(self.summary_panel)
        self.summary_messages = QListWidget(self.summary_panel)
        self.summary_gaps = QListWidget(self.summary_panel)
        self.summary_failure = QListWidget(self.summary_panel)
        self.summary_sessions = QListWidget(self.summary_panel)
        self.summary_bookmarks = QListWidget(self.summary_panel)
        for title, listing in (("Bookmarks", self.summary_bookmarks),
                               ("The failure", self.summary_failure),
                               ("Servicing sessions", self.summary_sessions),
                               ("Failing codes", self.summary_codes),
                               ("Components", self.summary_components),
                               ("Silences", self.summary_gaps),
                               ("Repeated lines", self.summary_messages)):
            column = QVBoxLayout()
            column.setContentsMargins(0, 0, 0, 0)
            column.addWidget(QLabel(title, self.summary_panel))
            listing.setMaximumHeight(160)
            # The table's font: it tightens the rows enough to see most of
            # the ten, and being monospace it lines the counts up into a
            # column you can compare down.
            listing.setFont(QFont("Consolas", 9))
            listing.setUniformItemSizes(True)
            listing.setToolTip("Click a row to filter by it.")
            column.addWidget(listing)
            summary_row.addLayout(column)
        self.summary_codes.itemClicked.connect(self._on_summary_code)
        self.summary_components.itemClicked.connect(
            self._on_summary_component)
        self.summary_messages.itemClicked.connect(self._on_summary_message)
        self.summary_gaps.itemClicked.connect(self._on_summary_gap)
        self.summary_failure.itemClicked.connect(self._on_summary_gap)
        self.summary_sessions.itemClicked.connect(self._on_summary_gap)
        self.summary_bookmarks.itemClicked.connect(self._on_summary_gap)
        self.summary_panel.setVisible(False)
        layout.addWidget(self.summary_panel)

        # Restarted on every change and fired once it goes quiet, so typing
        # a filter costs one recount rather than one per character.
        self._summary_timer = QTimer(self)
        self._summary_timer.setSingleShot(True)
        self._summary_timer.setInterval(400)
        self._summary_timer.timeout.connect(self._refresh_summary)

        self.status = QLabel("No log open.", self)
        self.status.setTextInteractionFlags(
            Qt.TextInteractionFlag.TextSelectableByMouse)
        layout.addWidget(self.status)

    def _wire_signals(self, layout) -> None:
        """Connections that need the widgets above to exist.

        Scroll, context menus, shortcuts and the follow timer. Kept
        last because every one of them names a widget built earlier."""
        # Reaching the top is a request for what comes before it. Connected
        # after the table exists, and guarded by _loading_earlier, since
        # prepending rows moves the bar and would otherwise re-enter here.
        header = self.table.horizontalHeader()
        header.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        header.customContextMenuRequested.connect(self._on_header_menu)

        self.table.verticalScrollBar().valueChanged.connect(self._on_scrolled)

        self._build_shortcuts()

        self.table.selectionModel().currentRowChanged.connect(
            self._on_row_selected)

        self.table.setContextMenuPolicy(
            Qt.ContextMenuPolicy.CustomContextMenu)
        self.table.customContextMenuRequested.connect(self._on_context_menu)

        from PyQt6.QtGui import QKeySequence, QShortcut

        QShortcut(QKeySequence.StandardKey.Copy, self.table,
                  activated=self.copy_selection)

        self._timer = QTimer(self)
        self._timer.setInterval(FOLLOW_MS)
        self._timer.timeout.connect(self._poll)


    # ---- opening --------------------------------------------------------
