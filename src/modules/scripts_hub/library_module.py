"""Script Library -- the Qt side of `library` and `support_bundle`.

Left: the scripts by category (built-in, then the user's own). Right: what
the selected script does, its badges, Run/Stop, and its output streaming
live. "Collect support bundle" runs every export into one zip on the
Desktop. Every run is on a Worker; output lines cross to the UI thread
through the Worker's own `log_line` signal.
"""
from __future__ import annotations

import logging
import os
import subprocess
from typing import Dict, List, Optional

from PyQt6.QtCore import Qt, QThreadPool
from PyQt6.QtGui import QColor, QTextCharFormat, QTextCursor
from PyQt6.QtWidgets import (QApplication, QFileDialog, QHBoxLayout, QInputDialog, QLabel, QLineEdit,
                             QMenu, QMessageBox, QPlainTextEdit, QProgressBar, QPushButton, QSplitter,
                             QTreeWidget, QTreeWidgetItem, QVBoxLayout, QWidget)

from core.base_module import BaseModule
from core.module_groups import ModuleGroup
from core.table_ui import set_role
from core.widget_life import widget_is_valid
from core.worker import Worker
from ui.error_banner import ErrorBanner

from . import console_style, library, modules_catalog, output_style, support_bundle

logger = logging.getLogger(__name__)

_SCRIPT_ROLE = Qt.ItemDataRole.UserRole
_FOLDER_ROLE = Qt.ItemDataRole.UserRole + 1
_ACTION_ROLE = Qt.ItemDataRole.UserRole + 2
_FOLDER_KEY = "modules.scripts.folder"
_MAX_OUTPUT_LINES = 20_000


def badges(script: library.Script, elevated: bool) -> str:
    """The one-line facts shown under a script's title."""
    parts = ["Read-only" if script.read_only else "Your own script -- can change anything"]
    if script.admin:
        parts.append("needs administrator for the full answer" + ("" if elevated
                                                                    else " (not elevated now)"))
    parts.append("PowerShell" if script.kind == library.POWERSHELL else "Command Prompt")
    if script.requires:
        parts.append(f"needs {script.requires} -- says NOT AVAILABLE where it is missing")
    return "  ·  ".join(parts)


#: The console look in force (scheme, font, size) -- PowerShell blue by default.
#: Plain text, table headers and list keys use the scheme's text colour; only
#: verdicts, errors, warnings and NOT AVAILABLE are coloured, errors and
#: warnings on the scheme's span background (black in PowerShell's scheme).
_console = console_style.ConsoleStyle()
_SPAN_ROLE = {output_style.OK: ("ok", ""), output_style.WARN: ("warn", "warn_back"),
              output_style.BAD: ("error", "error_back"), output_style.INFO: ("info", ""),
              output_style.NA: ("muted", "")}


def _format(kind: str) -> QTextCharFormat:
    fmt = QTextCharFormat()
    role = _SPAN_ROLE.get(kind)
    if role is None:
        return fmt
    fore, back = role
    fmt.setForeground(QColor(_console.color(fore)))
    if back and _console.color(back):
        fmt.setBackground(QColor(_console.color(back)))
    fmt.setFontItalic(kind == output_style.NA)
    return fmt


#: Top level of the tree: (label, which scripts).
_BRANCHES = (("Windows client", lambda s: not s.server and s.category != library.USER_CATEGORY),
             ("Windows Server", lambda s: s.server),
             (library.USER_CATEGORY, lambda s: s.category == library.USER_CATEGORY))


class ScriptLibraryModule(BaseModule):
    name = "Script Library"
    icon = "📜"
    description = "Read-only admin checks with live output, your own scripts, and a support bundle"
    group = ModuleGroup.TOOLS
    requires_admin = False

    def __init__(self):
        super().__init__()
        self._widget: Optional[QWidget] = None
        self._loaded = False
        self._scripts: List[library.Script] = []
        self._current: Optional[library.Script] = None
        self._run_worker: Optional[Worker] = None
        self._bundle_worker: Optional[Worker] = None
        self._elevated = support_bundle.is_admin()
        #: requirement key -> installed (absent = not known yet), and whether
        #: this is Windows Server -- filled by a background detection.
        self._mod_status: Dict[str, bool] = {}
        self._is_server = False

    def on_start(self, app) -> None:
        self.app = app
        library.set_user_scripts_dir(self._config_get(_FOLDER_KEY, ""))
        global _console
        saved = self._config_get(console_style.CONFIG_KEY, None)
        _console = console_style.from_config(saved)
        # Nobody chose a scheme yet: in the light theme start from the white
        # PowerShell ISE console instead of a blue slab over half the pane.
        # A scheme the person picked is kept whatever the theme.
        theme = getattr(getattr(app, "theme", None), "current_theme", "")
        if saved is None and theme == "light":
            _console = console_style.ConsoleStyle(preset="PowerShell ISE")

    def _config_get(self, key: str, default):
        config = getattr(getattr(self, "app", None), "config", None)
        if config is None:
            return default
        value = config.get(key, default)
        return default if value is None else value

    def _config_set(self, key: str, value) -> None:
        config = getattr(getattr(self, "app", None), "config", None)
        if config is not None:
            config.set(key, value)

    def get_refresh_interval(self):
        return None

    # ---- layout -------------------------------------------------------------------------------
    def create_widget(self) -> QWidget:
        w = QWidget()
        lay = QVBoxLayout(w)
        lay.setContentsMargins(8, 8, 8, 8)
        from ui.module_intro import module_intro
        lay.addWidget(module_intro("Browse built-in admin checks and your own scripts. Read the description and View script before running: scripts can change this PC. Stop ends a run but does not undo changes. Support bundles collect diagnostics for you to review and share."))
        lay.addLayout(self._build_toolbar(w))
        lay.addLayout(self._build_folder_row(w))
        self._banner = ErrorBanner("", w)
        self._banner.hide()
        lay.addWidget(self._banner)
        self._bundle_progress = QProgressBar(w)
        self._bundle_progress.hide()
        lay.addWidget(self._bundle_progress)
        split = QSplitter(Qt.Orientation.Horizontal, w)
        self._tree = QTreeWidget(w)
        self._tree.setHeaderHidden(True)
        self._tree.headerItem().setToolTip(0, "Scripts grouped by purpose; select to read the description, double-click to run or manage folder.")
        self._tree.setMinimumWidth(360)
        self._tree.currentItemChanged.connect(lambda *_: self._select())
        self._tree.itemDoubleClicked.connect(self._on_item_double_clicked)
        self._tree.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self._tree.customContextMenuRequested.connect(self._tree_context_menu)
        split.addWidget(self._tree)
        split.addWidget(self._build_detail(w))
        split.setStretchFactor(0, 1)
        split.setStretchFactor(1, 3)
        lay.addWidget(split, 1)
        self._widget = w
        from ui.help.scripts_ui import explain_scripts
        explain_scripts(w, library=True)
        return w

    def _build_folder_row(self, parent: QWidget) -> QHBoxLayout:
        row = QHBoxLayout()
        self._folder_label = QLabel("", parent)
        self._folder_label.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        set_role(self._folder_label, "statusInfo")
        row.addWidget(self._folder_label, 1)
        for label, fn, tip in (
            ("📁 Choose folder…", self._change_folder, "Choose where your custom .ps1/.cmd/.bat scripts are located"),
            ("📂 Open folder", self._open_user_folder, "Open the scripts folder in File Explorer"),
            ("Reset to default", self._reset_folder, "Reset back to default scripts folder (%APPDATA%\\WindowsTweaker\\scripts)")
        ):
            b = QPushButton(label, parent)
            b.setToolTip(tip)
            b.clicked.connect(fn)
            row.addWidget(b)
        self._show_folder()
        return row

    def _show_folder(self) -> None:
        folder = library.user_scripts_dir()
        custom = folder != library.default_user_scripts_dir()
        self._folder_label.setText(f"Scripts folder: {folder}" + ("" if custom else "  (default)")
                                   + "  --  your .ps1/.cmd/.bat files, copies of built-ins you "
                                     "edit, and servers.txt for the fleet checks")

    def _change_folder(self) -> None:
        folder = QFileDialog.getExistingDirectory(self._widget, "Choose the scripts folder",
                                                  library.user_scripts_dir())
        if not folder:
            return
        library.set_user_scripts_dir(folder)
        self._config_set(_FOLDER_KEY, folder)
        self._show_folder()
        self._reload()
        self._show_folder_info()

    def _reset_folder(self) -> None:
        library.set_user_scripts_dir(None)
        self._config_set(_FOLDER_KEY, "")
        self._show_folder()
        self._reload()
        self._show_folder_info()

    def _build_toolbar(self, parent: QWidget) -> QHBoxLayout:
        bar = QHBoxLayout()
        self._search = QLineEdit(parent)
        self._search.setPlaceholderText("Search scripts…")
        self._search.setClearButtonEnabled(True)
        self._search.textChanged.connect(lambda _t: self._fill_tree())
        bar.addWidget(self._search, 1)
        for label, fn in (("Collect support bundle…", self._collect_bundle),
                          ("New script…", self._new_script),
                          ("Required modules…", self._show_modules),
                          ("Open my scripts folder", self._open_user_folder),
                          ("Reload", self._reload)):
            b = QPushButton(label, parent)
            b.clicked.connect(fn)
            bar.addWidget(b)
        return bar

    def _build_detail(self, parent: QWidget) -> QWidget:
        box = QWidget(parent)
        lay = QVBoxLayout(box)
        lay.setContentsMargins(6, 0, 0, 0)
        self._title = QLabel("Select a script", box)
        set_role(self._title, "sectionTitle")
        self._badges = QLabel("", box)
        set_role(self._badges, "statusInfo")
        self._desc = QLabel("", box)
        self._desc.setWordWrap(True)
        self._desc.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)

        # Folder management actions (shown when My scripts folder is selected)
        self._folder_row_widget = QWidget(box)
        folder_act_lay = QHBoxLayout(self._folder_row_widget)
        folder_act_lay.setContentsMargins(0, 0, 0, 0)

        self._detail_choose_btn = QPushButton("📁 Choose scripts folder…", self._folder_row_widget)
        self._detail_choose_btn.setToolTip("Select a directory on your PC containing your .ps1, .cmd, or .bat scripts")
        self._detail_choose_btn.clicked.connect(self._change_folder)
        set_role(self._detail_choose_btn, "accentButton")
        folder_act_lay.addWidget(self._detail_choose_btn)

        self._detail_open_btn = QPushButton("📂 Open in File Explorer", self._folder_row_widget)
        self._detail_open_btn.setToolTip("Open the current scripts folder in Windows File Explorer")
        self._detail_open_btn.clicked.connect(self._open_user_folder)
        folder_act_lay.addWidget(self._detail_open_btn)

        self._detail_new_btn = QPushButton("➕ New script…", self._folder_row_widget)
        self._detail_new_btn.setToolTip("Create a new PowerShell script template in this folder")
        self._detail_new_btn.clicked.connect(self._new_script)
        folder_act_lay.addWidget(self._detail_new_btn)

        self._detail_reset_btn = QPushButton("🔄 Reset to default", self._folder_row_widget)
        self._detail_reset_btn.setToolTip("Reset scripts directory back to %APPDATA%\\WindowsTweaker\\scripts")
        self._detail_reset_btn.clicked.connect(self._reset_folder)
        folder_act_lay.addWidget(self._detail_reset_btn)

        folder_act_lay.addStretch(1)
        self._folder_row_widget.hide()

        # Script execution actions (shown when a script is selected)
        self._script_btn_widget = QWidget(box)
        script_btn_lay = QHBoxLayout(self._script_btn_widget)
        script_btn_lay.setContentsMargins(0, 0, 0, 0)
        self._btn: Dict[str, QPushButton] = {}
        for key, label, fn in (("run", "Run", self._run), ("stop", "Stop", self._stop),
                               ("view", "View script", self._view_script),
                               ("copy", "Copy output", self._copy_output),
                               ("save", "Save output…", self._save_output),
                               ("console", "Console colors…", self._console_dialog)):
            b = QPushButton(label, self._script_btn_widget)
            b.clicked.connect(fn)
            b.setEnabled(False)
            self._btn[key] = b
            script_btn_lay.addWidget(b)
        self._btn["console"].setEnabled(True)    # always available, unlike the run buttons
        self._edit = QPushButton("Edit", self._script_btn_widget)
        self._edit.setToolTip("Open the script in an editor. A built-in is copied to your scripts "
                              "folder first -- the copy is yours to change, the original stays.")
        menu = QMenu(self._edit)
        for label, _exe in library.editors():
            menu.addAction(f"Edit in {label}", lambda checked=False, lb=label: self._edit_current(lb))
        self._edit.setMenu(menu)
        self._edit.setEnabled(False)
        script_btn_lay.insertWidget(3, self._edit)

        self._schedule_btn = QPushButton("⏰ Schedule…", self._script_btn_widget)
        self._schedule_btn.setToolTip("Create a Windows Scheduled Task to run this script automatically.")
        self._schedule_btn.clicked.connect(self._schedule_current)
        self._schedule_btn.setEnabled(False)
        script_btn_lay.insertWidget(4, self._schedule_btn)

        script_btn_lay.addStretch(1)

        self._status = QLabel("", box)
        set_role(self._status, "statusInfo")
        self._output = QPlainTextEdit(box)
        self._output.setReadOnly(True)
        self._output.setLineWrapMode(QPlainTextEdit.LineWrapMode.NoWrap)
        self._output.setMaximumBlockCount(_MAX_OUTPUT_LINES)
        set_role(self._output, "iseConsole")
        self._history: list = []
        self._apply_console(_console)
        self._output.setPlaceholderText("Output appears here as the script runs.")
        need_row = QHBoxLayout()
        self._need = QLabel("", box)
        self._need.setWordWrap(True)
        self._install_req = QPushButton("Install required module…", box)
        self._install_req.clicked.connect(self._install_current_requirement)
        self._install_req.hide()
        need_row.addWidget(self._need, 1)
        need_row.addWidget(self._install_req)
        for widget in (self._title, self._badges, self._desc):
            lay.addWidget(widget)
        lay.addLayout(need_row)
        lay.addWidget(self._folder_row_widget)
        lay.addWidget(self._script_btn_widget)
        lay.addWidget(self._status)
        lay.addWidget(self._output, 1)
        return box

    # ---- lifecycle ----------------------------------------------------------------------------
    def on_activate(self) -> None:
        if not self._loaded:
            self._loaded = True
            self._reload()

    def on_deactivate(self) -> None:
        pass        # a running script keeps running while another tab is looked at

    def on_stop(self) -> None:
        for w in (self._run_worker, self._bundle_worker):
            if w is not None:
                w.cancel()
        self.cancel_all_workers()

    # ---- list ---------------------------------------------------------------------------------
    def _reload(self) -> None:
        if self._widget is None:
            return
        self._scripts = library.all_scripts()
        self._fill_tree()
        self._detect_modules()

    def _detect_modules(self) -> None:
        """Ask once per reload which server modules this PC has (~1 s)."""
        w = Worker(lambda _w: modules_catalog.detect())
        w.signals.result.connect(self._modules_detected)
        self._workers.append(w)
        QThreadPool.globalInstance().start(w)

    def _modules_detected(self, payload) -> None:
        status, server = payload
        self._mod_status, self._is_server = status, server
        if widget_is_valid(self._need) and self._current is not None:
            self._show_requirement(self._current)

    def _fill_tree(self) -> None:
        if not widget_is_valid(self._tree):
            return
        needle = self._search.text().strip().lower()
        self._tree.clear()
        shown = [s for s in self._scripts
                 if not needle or needle in f"{s.title}\n{s.description}\n{s.category}".lower()]
        for label, belongs in _BRANCHES:
            mine = [s for s in shown if belongs(s)]
            branch = QTreeWidgetItem([f"{label} ({len(mine)})"])
            if label == library.USER_CATEGORY:
                branch.setData(0, _FOLDER_ROLE, True)
                branch.setToolTip(0, "Your own .ps1, .cmd, and .bat scripts — click to view folder settings, right-click for options.")
                for s in mine:
                    branch.addChild(self._leaf(s))
                if not mine and not needle:
                    hint = QTreeWidgetItem(["📁 (put .ps1 / .cmd files in your scripts folder)"])
                    hint.setData(0, _FOLDER_ROLE, True)
                    hint.setToolTip(0, "Click to manage scripts folder, double-click to choose folder.")
                    branch.addChild(hint)

                    choose_item = QTreeWidgetItem(["  📂 Choose scripts folder…"])
                    choose_item.setData(0, _ACTION_ROLE, "choose_folder")
                    choose_item.setToolTip(0, "Select an existing folder with your .ps1/.cmd scripts.")
                    branch.addChild(choose_item)

                    open_item = QTreeWidgetItem(["  🔍 Open folder in File Explorer"])
                    open_item.setData(0, _ACTION_ROLE, "open_folder")
                    open_item.setToolTip(0, "Open the current scripts folder in Windows Explorer.")
                    branch.addChild(open_item)
                elif not needle:
                    choose_item = QTreeWidgetItem(["  📂 Choose scripts folder…"])
                    choose_item.setData(0, _ACTION_ROLE, "choose_folder")
                    choose_item.setToolTip(0, "Change the active scripts folder.")
                    branch.addChild(choose_item)
            else:
                for cat in library.CATEGORIES:
                    in_cat = [s for s in mine if s.category == cat]
                    if not in_cat:
                        continue
                    group = QTreeWidgetItem([f"{cat} ({len(in_cat)})"])
                    for s in sorted(in_cat, key=lambda x: x.title.lower()):
                        group.addChild(self._leaf(s))
                    branch.addChild(group)
                    group.setExpanded(bool(needle))
            if branch.childCount():
                self._tree.addTopLevelItem(branch)
                branch.setExpanded(True)

    @staticmethod
    def _leaf(s: library.Script) -> QTreeWidgetItem:
        item = QTreeWidgetItem([s.title])
        item.setData(0, _SCRIPT_ROLE, s)
        item.setToolTip(0, s.description)
        return item

    def _on_item_double_clicked(self, item: QTreeWidgetItem, column: int = 0) -> None:
        if item is None:
            return
        action = item.data(0, _ACTION_ROLE)
        if action == "choose_folder":
            self._change_folder()
            return
        elif action == "open_folder":
            self._open_user_folder()
            return
        if item.data(0, _FOLDER_ROLE):
            self._change_folder()
            return
        script = item.data(0, _SCRIPT_ROLE)
        if script is not None:
            self._run()

    def _select(self) -> None:
        item = self._tree.currentItem()
        if item is None:
            return
        action = item.data(0, _ACTION_ROLE)
        if action in ("choose_folder", "open_folder") or item.data(0, _FOLDER_ROLE):
            self._show_folder_info()
            return
        script = item.data(0, _SCRIPT_ROLE)
        if script is None:
            return
        self._show_script_info(script)

    def _show_script_info(self, script: library.Script) -> None:
        self._current = script
        self._folder_row_widget.hide()
        self._script_btn_widget.show()
        self._title.setText(script.title)
        self._badges.setText(badges(script, self._elevated))
        self._desc.setText(script.description + (f"\n\nFile: {script.path}" if script.path else ""))
        self._show_requirement(script)
        self._update_buttons()

    def _show_folder_info(self) -> None:
        self._current = None
        folder = library.user_scripts_dir()
        is_default = folder == library.default_user_scripts_dir()
        self._title.setText("My Scripts Folder")
        self._badges.setText(f"Location: {folder}  ·  {'Default folder' if is_default else 'Custom folder'}")
        self._desc.setText("Choose any folder on this PC where you keep your custom scripts (.ps1, .cmd, .bat).\n\n"
                           "• Any script placed in this folder will automatically appear under 'My scripts' on the left.\n"
                           "• You can run them with live output, stop running scripts, and save or copy results.\n"
                           "• Built-in checks edited via 'Edit' are also copied here so your changes are preserved.\n"
                           "• Click 'Choose scripts folder…' below to select your folder, or 'Open in Explorer' to add files.")
        self._need.clear()
        self._install_req.hide()
        self._status.setText(f"Active scripts folder: {folder}")
        self._script_btn_widget.hide()
        self._folder_row_widget.show()
        self._detail_reset_btn.setEnabled(not is_default)

        try:
            if os.path.exists(folder):
                files = [f for f in os.listdir(folder) if f.lower().endswith((".ps1", ".cmd", ".bat", ".txt"))]
                if files:
                    lines = [f"Directory: {folder}", f"Found {len(files)} script / config file(s):", ""]
                    for f in sorted(files, key=str.lower):
                        try:
                            sz = os.path.getsize(os.path.join(folder, f))
                            lines.append(f"  {f:<35} ({sz:,} bytes)")
                        except OSError as err:
                            logger.debug("Error reading file stat: %s", err)
                            lines.append(f"  {f:<35} (error reading file)")
                    lines.append("")
                    lines.append("Click on any script in the tree on the left to inspect and run it.")
                    self._output.setPlainText("\n".join(lines))
                else:
                    self._output.setPlainText(
                        f"Directory: {folder}\n\n"
                        "(Folder is currently empty)\n\n"
                        "To add and run scripts:\n"
                        "1. Click 'Choose scripts folder…' to select an existing folder containing your .ps1 or .cmd files.\n"
                        "2. Or click 'Open in Explorer' to open this folder and paste your scripts here.\n"
                        "3. Or click 'New script…' to create a new PowerShell script template here."
                    )
            else:
                self._output.setPlainText(
                    f"Folder does not exist yet: {folder}\n"
                    "Click 'Choose scripts folder…' or 'Open in Explorer' to create it."
                )
        except Exception as e:
            logger.debug("Error listing user scripts folder %s: %s", folder, e)
            self._output.setPlainText(f"Could not read folder {folder}: {e}")

    def _tree_context_menu(self, pos) -> None:
        item = self._tree.itemAt(pos)
        if item is None:
            return
        menu = QMenu(self._tree)
        action = item.data(0, _ACTION_ROLE)
        is_folder = item.data(0, _FOLDER_ROLE)
        if action or is_folder:
            menu.addAction("📁 Choose scripts folder…", self._change_folder)
            menu.addAction("📂 Open folder in Explorer", self._open_user_folder)
            menu.addAction("➕ New script…", self._new_script)
            if library.user_scripts_dir() != library.default_user_scripts_dir():
                menu.addAction("🔄 Reset to default folder", self._reset_folder)
            menu.addSeparator()
            menu.addAction("🔃 Reload scripts", self._reload)
            menu.exec(self._tree.viewport().mapToGlobal(pos))
            return

        script = item.data(0, _SCRIPT_ROLE)
        if script is not None:
            menu.addAction("▶ Run", self._run)
            menu.addAction("👁 View script", self._view_script)
            menu.addAction("⏰ Schedule in Windows Task Scheduler…", self._schedule_current)
            if script.category == library.USER_CATEGORY:
                menu.addAction("📂 Open containing folder", lambda: os.startfile(os.path.dirname(script.path) if script.path else library.user_scripts_dir()))
                menu.addSeparator()
                menu.addAction("📁 Change scripts folder…", self._change_folder)
            else:
                menu.addAction("✏ Edit (copy to My Scripts)", lambda: self._edit_current(library.editors()[0][0]))
            menu.addSeparator()
            menu.addAction("🔃 Reload scripts", self._reload)
            menu.exec(self._tree.viewport().mapToGlobal(pos))

    def _show_requirement(self, script: library.Script) -> None:
        """Which module this script needs and whether this PC has it."""
        req = modules_catalog.requirement_for(script)
        if req is None:
            self._need.clear()
            self._install_req.hide()
            return
        have = self._mod_status.get(req.key)
        if have:
            self._need.setText(f"Uses {req.label} -- installed on this PC.")
            set_role(self._need, "statusSuccess")
            self._install_req.hide()
            return
        state = "not installed on this PC" if have is False else "checking whether it is installed…"
        self._need.setText(f"Needs {req.label} -- {state}. Without it the script prints NOT AVAILABLE.")
        set_role(self._need, "statusWarning" if have is False else "statusInfo")
        installable = modules_catalog.install_command(req, self._is_server) is not None
        self._install_req.setVisible(have is False and installable)

    def _install_current_requirement(self) -> None:
        from .modules_dialog import start_install
        req = modules_catalog.requirement_for(self._current) if self._current else None
        if req is None:
            return
        message = start_install(self._widget, req, self._is_server)
        if message:
            self._status.setText(message + " Press Reload when it finishes.")

    def _show_modules(self) -> None:
        from .modules_dialog import ModulesDialog
        ModulesDialog(self._mod_status, self._is_server, self._scripts,
                      lambda msg: widget_is_valid(self._status) and self._status.setText(msg),
                      self._widget).exec()
        self._detect_modules()

    def _update_buttons(self) -> None:
        running = self._run_worker is not None
        self._btn["run"].setEnabled(self._current is not None and not running)
        self._btn["stop"].setEnabled(running)
        self._btn["view"].setEnabled(self._current is not None)
        self._edit.setEnabled(self._current is not None)
        if hasattr(self, "_schedule_btn"):
            self._schedule_btn.setEnabled(self._current is not None and not running)
        has_output = bool(self._output.toPlainText())
        self._btn["copy"].setEnabled(has_output)
        self._btn["save"].setEnabled(has_output)

    # ---- running ------------------------------------------------------------------------------
    def _confirm_user_script(self, script: library.Script) -> bool:
        box = QMessageBox(self._widget)
        box.setIcon(QMessageBox.Icon.Warning)
        box.setWindowTitle("Run your own script")
        box.setText(f"Run {script.title}?")
        box.setInformativeText("This is your own script, not one of the app's read-only checks. "
                               "It runs with this app's rights"
                               + (" -- as ADMINISTRATOR" if self._elevated else "")
                               + " and can change anything. Its full text is under Show Details.")
        box.setDetailedText(script.body or "(the file could not be read)")
        box.setStandardButtons(QMessageBox.StandardButton.Ok | QMessageBox.StandardButton.Cancel)
        box.setDefaultButton(QMessageBox.StandardButton.Cancel)
        return box.exec() == QMessageBox.StandardButton.Ok

    def _run(self) -> None:
        script = self._current
        if script is None or self._run_worker is not None:
            return
        if not script.read_only and not self._confirm_user_script(script):
            return
        self._clear_output()
        self._append(library.prompt_line(script), plain=True)
        self._status.setText(f"Running {script.title}…")
        w = Worker(lambda worker: library.run(script, worker.signals.log_line.emit,
                                              lambda: worker.is_cancelled))
        w.signals.log_line.connect(self._append)
        w.signals.result.connect(self._finished)
        w.signals.error.connect(self._failed)
        w.signals.cancelled.connect(lambda: self._finished(None))
        self._run_worker = w
        self._workers.append(w)
        self._update_buttons()
        QThreadPool.globalInstance().start(w)

    def _clear_output(self) -> None:
        self._history = []
        self._output.clear()

    def _apply_console(self, style: console_style.ConsoleStyle) -> None:
        """Colours on the widget (the person's scheme, theme-independent),
        font and size through the properties the app QSS selects on; then
        redraw what is already in the pane with the new span colours."""
        global _console
        _console = style
        self._output.setStyleSheet(console_style.widget_qss(style))
        self._output.setProperty("consoleFont", style.font)
        self._output.setProperty("consoleSize", str(style.size))
        self._output.style().unpolish(self._output)
        self._output.style().polish(self._output)
        history, self._history = self._history, []
        self._output.clear()
        for line, plain in history:
            self._append(line, plain)

    def _console_dialog(self) -> None:
        from .console_dialog import ConsoleDialog
        dlg = ConsoleDialog(_console, self._apply_console, self._widget)
        if dlg.exec():
            self._apply_console(dlg.style)
            self._config_set(console_style.CONFIG_KEY, dlg.style.to_config())

    def _append(self, line: str, plain: bool = False) -> None:
        """Append one line, coloured. A `----` rule restyles the line above it as
        a table header -- the header is only known once its rule arrives."""
        if not widget_is_valid(self._output):
            return
        self._history.append((line, plain))
        cursor = self._output.textCursor()
        cursor.movePosition(QTextCursor.MoveOperation.End)
        if output_style.is_rule(line) and not self._output.document().isEmpty():
            header = QTextCursor(self._output.document().lastBlock())
            header.select(QTextCursor.SelectionType.BlockUnderCursor)
            header.mergeCharFormat(_format(output_style.HEADER))
        if not self._output.document().isEmpty():
            cursor.insertBlock()
        for text, kind in ([(line, output_style.PLAIN)] if plain else output_style.spans(line)):
            cursor.insertText(text, _format(kind))
        self._output.setTextCursor(cursor)
        self._output.ensureCursorVisible()

    def _finished(self, result: Optional[library.RunResult]) -> None:
        self._run_worker = None
        if not widget_is_valid(self._status):
            return
        if self._current is not None:              # ISE ends a run with a fresh prompt
            self._append("", plain=True)
            self._append(f"PS {library.working_dir(self._current)}> ", plain=True)
        if result is None:
            self._status.setText("Stopped.")
        elif result.cancelled:
            self._status.setText(f"Stopped after {result.seconds:.1f} s.")
        elif result.timed_out:
            self._status.setText(f"Stopped: no end after {self._current.timeout:.0f} s.")
        else:
            verdict = "Finished" if result.returncode == 0 else f"Finished with exit code {result.returncode}"
            self._status.setText(f"{verdict} in {result.seconds:.1f} s · {len(result.lines)} lines.")
        self._update_buttons()

    def _failed(self, err) -> None:
        self._run_worker = None
        message = str(err[1]) if isinstance(err, tuple) and len(err) > 1 else str(err)
        logger.error("script failed to start: %s", message)
        if widget_is_valid(self._status):
            self._status.setText(f"Could not run the script: {message}")
            self._update_buttons()

    def _stop(self) -> None:
        if self._run_worker is not None:
            self._run_worker.cancel()
            self._status.setText("Stopping…")

    def _view_script(self) -> None:
        if self._current is None:
            return
        self._clear_output()
        for line in self._current.body.splitlines():
            self._append(line, plain=True)
        self._status.setText("Showing the script itself (not output). Run it to see its output.")
        self._update_buttons()

    def _copy_output(self) -> None:
        QApplication.clipboard().setText(self._output.toPlainText())

    def _save_output(self) -> None:
        name = (self._current.id if self._current else "output").replace(":", "_")
        path, _ = QFileDialog.getSaveFileName(self._widget, "Save output", f"{name}.txt",
                                              "Text files (*.txt)")
        if not path:
            return
        try:
            with open(path, "w", encoding="utf-8") as f:
                f.write(self._output.toPlainText())
        except OSError as e:
            self._banner.set_error(f"Could not save the output: {e}")
            self._banner.show()

    def _edit_current(self, editor: Optional[str]) -> None:
        """Open the selected script for editing. A user script opens as it is; a
        built-in lives inside the app, so a copy goes to the scripts folder first."""
        script = self._current
        if script is None:
            return
        if script.path:
            path, note = script.path, ""
        else:
            try:
                path, created = library.export_for_editing(script)
            except OSError as e:
                self._banner.set_error(f"Could not copy the script to edit it: {e}")
                self._banner.show()
                return
            note = ("Copied to your scripts folder -- edit the copy; the built-in stays as it is."
                    if created else "You already have a copy of this script -- opening it.")
        self._open_in_editor(path, editor, note)
        self._reload()
        self._select_path(path)

    def _schedule_current(self) -> None:
        if self._current is None:
            return
        try:
            from modules.scripts_hub.schedule_dialog import ScheduleScriptDialog
            dlg = ScheduleScriptDialog(self._current, self._widget)
            dlg.exec()
        except Exception as e:
            logger.exception("Could not open schedule dialog: %s", e)
            self._status.setText(f"Schedule error: {e}")

    def _open_in_editor(self, path: str, editor: Optional[str], note: str) -> None:
        argv = library.editor_command(path, editor)
        try:
            subprocess.Popen(argv, creationflags=library.CREATE_NO_WINDOW)
        except OSError as e:
            self._banner.set_error(f"Could not open an editor ({argv[0]}): {e}")
            self._banner.show()
            return
        used = editor or next((label for label, exe in library.editors() if exe in argv), argv[0])
        self._status.setText(f"{note} Opened {os.path.basename(path)} in {used}. "
                             "Changes apply the next time you run it.".strip())

    def _select_path(self, path: str) -> None:
        from PyQt6.QtWidgets import QTreeWidgetItemIterator
        it = QTreeWidgetItemIterator(self._tree)
        while it.value():
            node = it.value()
            script = node.data(0, _SCRIPT_ROLE)
            if script is not None and script.path and os.path.normcase(script.path) == os.path.normcase(path):
                self._tree.setCurrentItem(node)
                return
            it += 1

    def _new_script(self) -> None:
        title, ok = QInputDialog.getText(self._widget, "New script", "Name of the new script:")
        if not ok or not title.strip():
            return
        try:
            path = library.new_script(title.strip())
        except OSError as e:
            self._banner.set_error(f"Could not create the script: {e}")
            self._banner.show()
            return
        self._open_in_editor(path, None, "Created from a template.")
        self._reload()
        self._select_path(path)

    def _open_user_folder(self) -> None:
        folder = library.user_scripts_dir()
        try:
            os.makedirs(folder, exist_ok=True)
            os.startfile(folder)
        except OSError as e:
            self._banner.set_error(f"Could not open {folder}: {e}")
            self._banner.show()

    # ---- support bundle -----------------------------------------------------------------------
    def _collect_bundle(self) -> None:
        if self._bundle_worker is not None:
            return
        dest = support_bundle.default_folder()
        answer = QMessageBox.question(
            self._widget, "Collect support bundle",
            f"Collect a support bundle into a zip in\n{dest}?\n\n"
            "It contains system information, network configuration, drivers, services, "
            "installed programs, 7 days of System and Application event logs"
            + (" and the Security log" if self._elevated else "")
            + ", Group Policy results and the Script Library's checks. It includes machine "
              "and user names, IP addresses and recently visited domain names -- share it "
              "only with someone you trust. No passwords, Wi-Fi keys or documents."
            + ("" if self._elevated else "\n\nNot running as administrator: the Security log "
                                         "and power requests will be skipped (the manifest says so)."),
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No)
        if answer != QMessageBox.StandardButton.Yes:
            return
        self._bundle_progress.setRange(0, len(support_bundle.steps()) + 1)
        self._bundle_progress.setValue(0)
        self._bundle_progress.show()

        def work(worker):
            def progress(i, n, name):
                worker.signals.progress.emit(i)
                worker.signals.log_line.emit(name)
            return support_bundle.collect(dest, progress, lambda: worker.is_cancelled)

        w = Worker(work)
        w.signals.progress.connect(lambda i: widget_is_valid(self._bundle_progress)
                                   and self._bundle_progress.setValue(i))
        w.signals.log_line.connect(lambda name: widget_is_valid(self._status)
                                   and self._status.setText(f"Support bundle: {name}…"))
        w.signals.result.connect(self._bundle_done)
        w.signals.error.connect(self._bundle_failed)
        w.signals.cancelled.connect(lambda: self._bundle_failed("cancelled"))
        self._bundle_worker = w
        self._workers.append(w)
        QThreadPool.globalInstance().start(w)

    def _bundle_done(self, bundle: support_bundle.Bundle) -> None:
        self._bundle_worker = None
        if not widget_is_valid(self._bundle_progress):
            return
        self._bundle_progress.hide()
        counts = ", ".join(f"{n} {status.lower()}" for status, n in bundle.counts.items())
        self._status.setText(f"Support bundle saved: {bundle.path} ({counts}).")
        self._clear_output()
        for line in bundle.manifest.splitlines():
            self._append(line)
        self._update_buttons()
        try:
            subprocess.Popen(["explorer.exe", "/select,", bundle.path])
        except OSError as e:
            logger.warning("could not show the bundle in Explorer: %s", e)

    def _bundle_failed(self, err) -> None:
        self._bundle_worker = None
        if not widget_is_valid(self._bundle_progress):
            return
        self._bundle_progress.hide()
        message = str(err[1]) if isinstance(err, tuple) and len(err) > 1 else str(err)
        self._banner.set_error(f"The support bundle could not be completed: {message}")
        self._banner.show()
