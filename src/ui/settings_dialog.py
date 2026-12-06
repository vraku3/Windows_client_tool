import logging

from PyQt6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QDialog,
    QDialogButtonBox,
    QFormLayout,
    QGroupBox,
    QLabel,
    QLineEdit,
    QListWidget,
    QMessageBox,
    QVBoxLayout,
    QWidget,
)

logger = logging.getLogger(__name__)


class SettingsDialog(QDialog):
    """Global and per-module settings dialog."""

    def __init__(self, app_instance, parent: QWidget = None):
        super().__init__(parent)
        self._app = app_instance
        self.setWindowTitle("Settings")
        self.setMinimumSize(500, 400)

        layout = QVBoxLayout(self)

        # General settings
        general_group = QGroupBox("General")
        general_layout = QFormLayout(general_group)

        self._theme_combo = QComboBox()
        from core.phosphor import LABELS
        for name in self._app.theme.THEMES:
            self._theme_combo.addItem(LABELS.get(name, name), name)
        current = self._theme_combo.findData(self._app.config.get("app.theme", "dark"))
        self._theme_combo.setCurrentIndex(max(0, current))
        general_layout.addRow("Theme:", self._theme_combo)

        self._log_level_combo = QComboBox()
        self._log_level_combo.addItems(["DEBUG", "INFO", "WARNING", "ERROR"])
        self._log_level_combo.setCurrentText(
            self._app.config.get("app.log_level", "INFO")
        )
        general_layout.addRow("Log Level:", self._log_level_combo)

        self._start_minimized = QCheckBox()
        self._start_minimized.setChecked(
            self._app.config.get("app.start_minimized", False)
        )
        general_layout.addRow("Start Minimized:", self._start_minimized)

        self._admin_check = QCheckBox()
        self._admin_check.setChecked(
            self._app.config.get("app.check_admin_on_start", True)
        )
        general_layout.addRow("Check Admin on Start:", self._admin_check)

        self._tray_check = QCheckBox()
        self._tray_check.setChecked(
            self._app.config.get("app.minimize_to_tray", False)
        )
        general_layout.addRow("Minimize to Tray on Close:", self._tray_check)

        self._updates_check = QCheckBox()
        self._updates_check.setChecked(
            bool(self._app.config.get("app.check_updates", True))
        )
        self._updates_check.setToolTip(
            "Ask GitHub once, a few seconds after start, whether a newer "
            "release exists. Only the version number is read; nothing is "
            "downloaded or installed. About > Check for updates works either way.")
        general_layout.addRow("Check for Updates at Startup:", self._updates_check)

        layout.addWidget(general_group)

        # API keys: kept in Windows Credential Manager (core.api_keys), never
        # in config.json. The field never shows the stored key: blank means
        # "leave it as it is", and Remove forgets it.
        keys_group = QGroupBox("API Keys")
        keys_layout = QFormLayout(keys_group)
        from core.api_keys import has_vt_api_key
        self._vt_had_key = has_vt_api_key(self._app.config)
        self._vt_key = QLineEdit()
        self._vt_key.setEchoMode(QLineEdit.EchoMode.Password)
        self._vt_key.setPlaceholderText(
            "Saved (type to replace)" if self._vt_had_key else "Not set")
        self._vt_key.setToolTip(
            "VirusTotal API key used by Check reputation (Process Explorer, "
            "Dashboard > Processes, File Forensics). Stored in Windows "
            "Credential Manager, not in config.json. Get one free at "
            "virustotal.com > API key.")
        keys_layout.addRow("VirusTotal API Key:", self._vt_key)
        self._vt_remove_chk = QCheckBox("Remove the saved key")
        self._vt_remove_chk.setToolTip(
            "Delete the VirusTotal key from Credential Manager on OK.")
        self._vt_remove_chk.setEnabled(self._vt_had_key)
        keys_layout.addRow("", self._vt_remove_chk)
        layout.addWidget(keys_group)

        # Module manager
        modules_group = QGroupBox("Modules")
        modules_layout = QVBoxLayout(modules_group)
        self._module_list = QListWidget()
        for mod in self._app.module_registry.modules:
            self._module_list.addItem(mod.name)
        modules_layout.addWidget(QLabel("Registered modules:"))
        modules_layout.addWidget(self._module_list)
        layout.addWidget(modules_group)

        # Buttons
        buttons = QDialogButtonBox(
            QDialogButtonBox.StandardButton.Ok | QDialogButtonBox.StandardButton.Cancel
        )
        buttons.accepted.connect(self._save_and_close)
        buttons.rejected.connect(self.reject)
        layout.addWidget(buttons)

    def _save_and_close(self):
        self._app.config.set("app.theme", self._theme_combo.currentData())
        self._app.config.set("app.log_level", self._log_level_combo.currentText())
        self._app.config.set("app.start_minimized", self._start_minimized.isChecked())
        self._app.config.set(
            "app.check_admin_on_start", self._admin_check.isChecked()
        )
        self._app.config.set("app.minimize_to_tray", self._tray_check.isChecked())
        self._app.config.set("app.check_updates", self._updates_check.isChecked())
        self._app.theme.apply_theme(self._theme_combo.currentData())
        self._app.logger.set_level(self._log_level_combo.currentText())
        if not self._save_api_keys():
            return
        self._app.config.save()
        self.accept()

    def _save_api_keys(self) -> bool:
        """Store or forget the VirusTotal key. False keeps the dialog open."""
        from core.api_keys import set_vt_api_key
        typed = self._vt_key.text().strip()
        if self._vt_remove_chk.isChecked():
            target = ""
        elif typed:
            target = typed
        else:
            return True                    # unchanged
        if set_vt_api_key(self._app.config, target):
            return True
        QMessageBox.warning(
            self, "API Key Not Saved",
            "Windows Credential Manager did not accept the VirusTotal key "
            "(it may be disabled by policy). Nothing was changed.")
        return False
