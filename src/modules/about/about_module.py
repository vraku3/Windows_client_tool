
from modules.about.help_widgets import (
    explain_widget,
)
import os
import platform
import sys

from PyQt6 import QtCore
from PyQt6.QtCore import Qt
from PyQt6.QtWidgets import (
    QApplication, QDialog, QDialogButtonBox, QFrame, QHBoxLayout, QLabel,
    QMessageBox, QPushButton, QTextBrowser, QVBoxLayout, QWidget,
)

from core.base_module import BaseModule
from core.table_ui import set_role
from core.module_groups import ModuleGroup
from _version import __version__ as _APP_VERSION
from core.offload import run_off_ui

_GITHUB_URL = "https://github.com/vraku3/Windows_client_tool"


def _kv_row(key: str, value: str) -> QWidget:
    row = QWidget()
    layout = QHBoxLayout(row)
    layout.setContentsMargins(0, 2, 0, 2)
    k = QLabel(key)
    set_role(k, "muted")
    k.setMinimumWidth(160)
    v = QLabel(value)
    v.setWordWrap(True)
    v.setToolTip(value)
    v.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
    layout.addWidget(k)
    layout.addWidget(v, 1)
    return row


class AboutModule(BaseModule):
    name = "About"
    icon = "\u2139\ufe0f"
    description = "App version, environment info, and shortcuts"
    requires_admin = False
    group = ModuleGroup.TOOLS

    def create_widget(self) -> QWidget:
        outer = QFrame()
        outer.setObjectName("glanceTile")
        layout = QVBoxLayout(outer)
        layout.setContentsMargins(28, 24, 28, 24)
        layout.setSpacing(4)

        title = QLabel("WinClientTool")
        set_role(title, "heading")
        layout.addWidget(title)

        sub = QLabel(f"Version {_APP_VERSION}")
        set_role(sub, "muted")
        layout.addWidget(sub)

        upd_row = QHBoxLayout()
        self._update_btn = QPushButton("Check for updates")
        self._update_btn.setToolTip(
            "Ask GitHub Releases whether a newer version exists. Reads the "
            "version number only; nothing is downloaded or installed.")
        self._update_btn.clicked.connect(self._check_updates)
        upd_row.addWidget(self._update_btn)
        self._update_lbl = QLabel("")
        self._update_lbl.setOpenExternalLinks(True)
        self._update_lbl.setWordWrap(True)
        upd_row.addWidget(self._update_lbl, 1)
        self._install_btn = QPushButton("Download and install")
        self._install_btn.setToolTip(
            "Download the new portable exe from the GitHub release, check it against "
            "the published SHA-256, then restart into it. The current exe is kept "
            "beside it as .previous.exe, and put back if the new one does not start.")
        self._install_btn.clicked.connect(self._install_update)
        self._install_btn.setVisible(False)
        upd_row.addWidget(self._install_btn)
        self._notes_btn = QPushButton("What's new")
        self._notes_btn.setToolTip(
            "Read the release notes GitHub publishes for that version: the "
            "changes since the release before it.")
        self._notes_btn.clicked.connect(self._show_release_notes)
        self._notes_btn.setVisible(False)
        upd_row.addWidget(self._notes_btn)
        layout.addLayout(upd_row)
        self._pending_update = None
        self._release_notes = ("", "")     # (version, markdown)

        sep = QFrame()
        sep.setFrameShape(QFrame.Shape.HLine)

        layout.addWidget(sep)
        layout.addSpacing(12)

        env_label = QLabel("Environment")
        set_role(env_label, "heading")
        layout.addWidget(env_label)
        data_dir = getattr(getattr(self, "app", None), "app_data_dir", "")
        layout.addWidget(_kv_row("Build date", "Not recorded in this build"))
        layout.addWidget(_kv_row("Run mode", "Packaged application" if getattr(sys, "frozen", False) else "From source"))
        layout.addWidget(_kv_row("Data folder", data_dir or "Unavailable before app start"))
        layout.addWidget(_kv_row("Log folder", os.path.join(data_dir, "logs") if data_dir else "Unavailable before app start"))
        layout.addWidget(_kv_row("Python", sys.version.split()[0]))
        layout.addWidget(_kv_row("PyQt6", QtCore.PYQT_VERSION_STR))
        layout.addWidget(_kv_row("Qt runtime", QtCore.qVersion()))
        layout.addWidget(_kv_row("Platform", platform.version()))
        layout.addWidget(_kv_row("Architecture", platform.machine()))

        layout.addSpacing(16)
        sep2 = QFrame()
        sep2.setFrameShape(QFrame.Shape.HLine)

        layout.addWidget(sep2)
        layout.addSpacing(12)

        kb_label = QLabel("Keyboard Shortcuts")
        set_role(kb_label, "heading")
        layout.addWidget(kb_label)
        shortcuts = [
            ("Ctrl+P", "Command Palette — navigate to any module"),
            ("Ctrl+,", "Settings"),
            ("Ctrl+F", "Search within current module"),
            ("F5", "Refresh current module"),
            ("Escape", "Clear search / dismiss dialog"),
        ]
        for keys, desc in shortcuts:
            row = QWidget()
            rlay = QHBoxLayout(row)
            rlay.setContentsMargins(0, 1, 0, 1)
            badge = QLabel(keys)
            set_role(badge, "mono")
            badge.setAlignment(Qt.AlignmentFlag.AlignCenter)
            rlay.addWidget(badge)
            rlay.addSpacing(12)
            rlay.addWidget(QLabel(desc))
            rlay.addStretch()
            layout.addWidget(row)

        layout.addSpacing(16)
        sep3 = QFrame()
        sep3.setFrameShape(QFrame.Shape.HLine)

        layout.addWidget(sep3)
        layout.addSpacing(8)

        github = QLabel(f'Source: <a href="{_GITHUB_URL}">{_GITHUB_URL}</a>')
        github.setOpenExternalLinks(True)
        github.setObjectName("link")
        layout.addWidget(github)

        layout.addStretch()

        wrapper = QWidget()
        wl = QVBoxLayout(wrapper)
        wl.setContentsMargins(0, 0, 0, 0)
        wl.addWidget(outer, 1)

        explain_widget(wrapper, introduction=True)
        return wrapper

    def _repo(self) -> str:
        from core.update_checker import DEFAULT_UPDATE_REPO
        config = getattr(getattr(self, "app", None), "config", None)
        if config is None:
            return DEFAULT_UPDATE_REPO
        return (config.get("app.update_repo", "") or "").strip() or DEFAULT_UPDATE_REPO

    def _check_updates(self) -> None:
        """Ask GitHub now, whatever the startup setting says."""
        from core.update_checker import UpdateChecker
        repo = self._repo()
        self._install_btn.setVisible(False)
        self._notes_btn.setVisible(False)
        self._pending_update = None
        self._update_btn.setEnabled(False)
        self._update_lbl.setText("Checking…")
        set_role(self._update_lbl, "muted")
        run_off_ui(lambda: UpdateChecker(repo, _APP_VERSION).check(),
                   self._show_update_result, self._show_update_error,
                   guard=self._update_lbl)

    def _show_update_result(self, result) -> None:
        self._update_btn.setEnabled(True)
        if result.error:
            self._show_update_error(result.error)
            return
        notes = (result.release_notes or "").strip()
        self._release_notes = (result.latest_version, notes)
        if notes:
            self._notes_btn.setText(f"What's new in {result.latest_version}")
            self._notes_btn.setVisible(True)
        if result.update_available:
            url = result.release_url or _GITHUB_URL + "/releases/latest"
            self._update_lbl.setText(
                f'Version {result.latest_version} is available '
                f'(you have {result.current_version}). '
                f'<a href="{url}">Open the release page</a>')
            set_role(self._update_lbl, "statusWarning")
            self._offer_install(result)
        else:
            self._update_lbl.setText(
                f"You have the latest version ({result.current_version}).")
            set_role(self._update_lbl, "statusSuccess")

    def _show_release_notes(self) -> None:
        version, notes = self._release_notes
        if not notes:
            return
        dlg = QDialog(self._notes_btn)
        dlg.setWindowTitle(f"What's new in {version}")
        dlg.resize(640, 480)
        lay = QVBoxLayout(dlg)
        view = QTextBrowser()
        view.setOpenExternalLinks(True)
        view.setMarkdown(notes)            # Qt rich text: no scripts, no remote images
        lay.addWidget(view)
        buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Close)
        buttons.rejected.connect(dlg.reject)
        lay.addWidget(buttons)
        self._notes_dialog = dlg           # tests read it; exec() would block them
        dlg.open()

    def _show_update_error(self, message: str) -> None:
        # A failed check is not "up to date": say it could not be checked.
        self._update_btn.setEnabled(True)
        self._update_lbl.setText(f"Could not check for updates: {message}")
        set_role(self._update_lbl, "statusError")

    def _offer_install(self, result) -> None:
        """Show the install button only where it can work, else say why not."""
        from core import self_update
        ok, why = self_update.can_self_update()
        if ok and self_update.SHA_ASSET not in (result.assets or {}):
            ok, why = False, ("This release publishes no checksum, so it cannot be "
                              "verified here; use the release page.")
        if not ok:
            self._update_lbl.setText(self._update_lbl.text() + f"<br>{why}")
            return
        self._pending_update = result
        self._install_btn.setText(f"Download and install {result.latest_version}")
        self._install_btn.setEnabled(True)
        self._install_btn.setVisible(True)

    def _install_update(self) -> None:
        from core import self_update
        from core.worker import Worker, track
        result = self._pending_update
        if result is None:
            return
        size = (result.assets.get(self_update.EXE_ASSET) or ("", 0))[1]
        answer = QMessageBox.question(
            self._install_btn, "Install update",
            f"Download version {result.latest_version} ({size / 1048576:.0f} MB), verify it, "
            "and restart into it?\n\nThe app closes when the download is verified; "
            "unsaved work in other tabs is lost. The current version is kept as "
            ".previous.exe and put back if the new one does not start.",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No)
        if answer != QMessageBox.StandardButton.Yes:
            return
        exe = self_update.running_exe()
        repo = self._repo()
        self._install_btn.setEnabled(False)
        self._update_btn.setEnabled(False)
        self._update_lbl.setText("Downloading… 0%")
        set_role(self._update_lbl, "muted")
        worker = Worker(lambda w: self_update.download_verified(
            result, repo, os.path.dirname(exe),
            progress=w.signals.progress.emit, is_cancelled=lambda: w.is_cancelled))
        lbl = self._update_lbl
        from core.widget_life import widget_is_valid

        def _progress(pct):
            if widget_is_valid(lbl):
                lbl.setText(f"Downloading… {pct}%")

        def _done(path):
            if widget_is_valid(lbl):
                self._download_verified(path, result.latest_version)

        def _failed(message):
            if widget_is_valid(lbl):
                self._install_btn.setEnabled(True)
                self._update_btn.setEnabled(True)
                lbl.setText(f"Update not installed: {message}")
                set_role(lbl, "statusError")

        worker.signals.progress.connect(_progress)
        worker.signals.result.connect(_done)
        worker.signals.error.connect(_failed)
        self._workers.append(worker)
        track(worker)
        self.app.thread_pool.start(worker)

    def _download_verified(self, path: str, version: str) -> None:
        from core import self_update
        try:
            log = self_update.launch_swap(path, version, self.app.app_data_dir)
        except (OSError, self_update.UpdateRefused) as e:
            self._install_btn.setEnabled(True)
            self._update_btn.setEnabled(True)
            self._update_lbl.setText(f"Downloaded and verified, but the restart could not start: {e}")
            set_role(self._update_lbl, "statusError")
            return
        self._update_lbl.setText(f"Verified. Restarting into {version}… (log: {log})")
        set_role(self._update_lbl, "statusSuccess")
        QtCore.QTimer.singleShot(800, QApplication.quit)

    def on_start(self, app): self.app = app
    def on_stop(self): self.cancel_all_workers()   # a download in flight stops and removes its file
    def on_activate(self): pass
    def on_deactivate(self): pass
