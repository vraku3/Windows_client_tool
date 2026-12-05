"""Tweaks > Apps tab: installed AppX, desktop programs and the catalog."""
import logging
from typing import Dict, List, Optional

from PyQt6.QtCore import Qt, pyqtSignal
from PyQt6.QtWidgets import (
    QComboBox, QFrame, QGroupBox, QHBoxLayout, QLabel, QLineEdit,
    QListWidget, QListWidgetItem, QPushButton, QSplitter, QVBoxLayout, QWidget,
)

from ui.app_facts import bind_list
from core.app_facts import AppKey, AppFactsIndex

from modules.tweaks.app_catalog import AppCatalog, PROTECTED_APPS_DEFAULT
from ui.module_intro import module_intro
from modules.tweaks.tweaks_help import (
    APPS_INTRO,
)

logger = logging.getLogger(__name__)


from modules.tweaks.tweak_common import (
    _enable_clear_button,
)

class AppManagerTab(QWidget):
    """Remove installed packages, install catalogued ones.

    Everything below the queues was already implemented and unreachable:
    `AppCatalog.install_app`, `.remove_appx` and `.remove_app_winget`
    all existed, and nothing in the UI ever called them. The Apply
    Changes button was connected to nothing, the installed list's
    itemChanged was connected to nothing, and the module's own Apply
    Selected never looked at this tab -- so checking anything here and
    pressing Apply answered "Check at least one tweak to apply."
    """

    #: Someone pressed Apply Changes. The module does the work: this tab
    #: knows what is queued, not how to install anything.
    apply_requested = pyqtSignal()
    selection_changed = pyqtSignal()

    def __init__(self, catalog: AppCatalog, config,
                 parent: Optional[QWidget] = None):
        super().__init__(parent)
        self._catalog = catalog
        self._config = config
        self._protected = set(
            config.get("tweaks.protected_apps", list(PROTECTED_APPS_DEFAULT))
            if config is not None else list(PROTECTED_APPS_DEFAULT)
        )
        self._remove_queue: set = set()
        #: Win32/desktop apps, queued by winget id. Kept apart from
        #: `_remove_queue` because they are removed by a different command --
        #: `winget uninstall`, not `Remove-AppxPackage`.
        self._remove_winget_queue: set = set()
        self._install_queue: set = set()
        #: True while a list is being rebuilt. setCheckState() fires
        #: itemChanged for every row, so without this a refresh of the
        #: installed list would queue every package on the machine for
        #: removal.
        self._populating = False
        self._applying = False

        layout = QVBoxLayout(self)
        layout.setContentsMargins(6, 6, 6, 6)
        layout.setSpacing(6)
        layout.addWidget(module_intro(APPS_INTRO))

        # Filter bar card
        filter_frame = QFrame()
        filter_frame.setObjectName("secFilterBar")
        filter_bar = QHBoxLayout(filter_frame)
        filter_bar.setContentsMargins(10, 6, 10, 6)
        filter_bar.setSpacing(8)

        filter_bar.addWidget(QLabel("Search:"))
        self._search_input = QLineEdit()
        self._search_input.setPlaceholderText("Search installed AppX, desktop programs, and catalog...")
        self._search_input.setToolTip(
            "Filter installed AppX packages, desktop programs, and the install catalog simultaneously; "
            "hidden items keep their queued checkmarks."
        )
        _enable_clear_button(self._search_input, "Clear the app search filter.")
        self._search_input.textChanged.connect(self._apply_app_filters)
        filter_bar.addWidget(self._search_input, stretch=1)

        filter_bar.addWidget(QLabel("Category:"))
        self._cat_combo = QComboBox()
        self._cat_combo.setToolTip("Filter the available installation catalog by category; queued installs and removals remain queued. This changes no installed apps.")
        self._cat_combo.addItem("All")
        if catalog is not None:
            self._cat_combo.addItems(catalog.categories())
        self._cat_combo.currentTextChanged.connect(self._refresh_catalog_list)
        filter_bar.addWidget(self._cat_combo)

        self._hide_protected_chip = QPushButton("Hide Protected 🔒")
        self._hide_protected_chip.setObjectName("filterChip")
        self._hide_protected_chip.setCheckable(True)
        self._hide_protected_chip.setToolTip(
            "Hide protected system apps that cannot be queued for removal; this changes no installed apps."
        )
        self._hide_protected_chip.toggled.connect(self._apply_app_filters)
        filter_bar.addWidget(self._hide_protected_chip)

        layout.addWidget(filter_frame)

        splitter = QSplitter(Qt.Orientation.Vertical)

        # Installed section
        self._installed_group = QGroupBox("AppX (0) — Installed Packages (check to remove)")
        ig_layout = QVBoxLayout(self._installed_group)
        self._installed_list = QListWidget()
        self._installed_list.itemChanged.connect(
            self._on_installed_item_changed)
        ig_layout.addWidget(self._installed_list)
        splitter.addWidget(self._installed_group)

        # Desktop apps section. AppX packages are only half of what is
        # installed on a Windows machine, and usually the less interesting
        # half: TreeSize's AppX package is just its shell context menu, while
        # TreeSize itself is an ordinary program with a registry uninstall
        # entry, which this tab had no way to touch.
        self._desktop_group = QGroupBox(
            "Desktop (0) — Installed Programs via Win32/winget (check to remove)")
        dg_layout = QVBoxLayout(self._desktop_group)
        self._desktop_list = QListWidget()
        self._desktop_list.itemChanged.connect(self._on_desktop_item_changed)
        dg_layout.addWidget(self._desktop_list)
        splitter.addWidget(self._desktop_group)

        # Catalog section
        self._catalog_group = QGroupBox("Catalog (0) — Available to Install (via winget)")
        cg_layout = QVBoxLayout(self._catalog_group)
        self._catalog_list = QListWidget()
        self._catalog_list.itemChanged.connect(self._on_catalog_item_changed)
        cg_layout.addWidget(self._catalog_list)
        splitter.addWidget(self._catalog_group)

        layout.addWidget(splitter, stretch=1)

        # Apply bar card
        apply_frame = QFrame()
        apply_frame.setObjectName("secCategoryBar")
        apply_bar = QHBoxLayout(apply_frame)
        apply_bar.setContentsMargins(10, 6, 10, 6)
        apply_bar.setSpacing(8)

        self._apply_label = QLabel("No changes queued")
        apply_bar.addWidget(self._apply_label)
        apply_bar.addStretch()

        self._clear_queue_btn = QPushButton("Clear Queue")
        self._clear_queue_btn.setObjectName("compactBtn")
        self._clear_queue_btn.setEnabled(False)
        self._clear_queue_btn.setToolTip(
            "Uncheck all queued app installs and removals; this changes no installed apps."
        )
        self._clear_queue_btn.clicked.connect(self.clear_queues)
        apply_bar.addWidget(self._clear_queue_btn)

        self._apply_btn = QPushButton("Apply Changes")
        self._apply_btn.setObjectName("secPrimaryBtn")
        self._apply_btn.setEnabled(False)
        self._apply_btn.clicked.connect(self.apply_requested)
        apply_bar.addWidget(self._apply_btn)
        layout.addWidget(apply_frame)

        self._apply_btn.setToolTip("Confirm and apply queued app installs and removals together with checked tweaks across all categories. Installers may need administrator rights; removed apps need separate reinstallation and their data is not restored by Revert.")
        self._apply_label.setToolTip("Counts queued removals and installs, not completed changes. Press Apply Changes to confirm and run them.")
        self._installed_list.setToolTip("Installed packaged apps reported by Windows; check to queue removal, then Apply Changes asks for confirmation. Locked entries are protected. Revert cannot restore removed apps and their data.")
        self._desktop_list.setToolTip("Installed programs reported by winget; check to queue an uninstall, then Apply Changes asks for confirmation. The program's uninstaller may ask for administrator rights; reinstall separately to recover.")
        self._catalog_list.setToolTip("Bundled installation catalog; check to queue an install through winget. Apply Changes asks for confirmation; installers can require administrator rights. Already-detected apps cannot be selected.")
        if catalog is not None:
            self._refresh_catalog_list()

    def _apply_app_filters(self) -> None:
        query = self._search_input.text().strip().lower()
        hide_protected = self._hide_protected_chip.isChecked()

        def _filter_list(lw: QListWidget, check_protected: bool) -> int:
            visible = 0
            for i in range(lw.count()):
                item = lw.item(i)
                text_match = not query or query in item.text().lower() or query in str(item.data(Qt.ItemDataRole.UserRole) or "").lower()
                is_prot = check_protected and not (item.flags() & Qt.ItemFlag.ItemIsEnabled)
                show = text_match and (not hide_protected or not is_prot)
                item.setHidden(not show)
                if show:
                    visible += 1
            return visible

        appx_vis = _filter_list(self._installed_list, True)
        desk_vis = _filter_list(self._desktop_list, True)
        cat_vis = _filter_list(self._catalog_list, False)

        appx_tot = self._installed_list.count()
        desk_tot = self._desktop_list.count()
        cat_tot = self._catalog_list.count()

        appx_cnt = f"{appx_vis}/{appx_tot}" if appx_vis != appx_tot else str(appx_tot)
        desk_cnt = f"{desk_vis}/{desk_tot}" if desk_vis != desk_tot else str(desk_tot)
        cat_cnt = f"{cat_vis}/{cat_tot}" if cat_vis != cat_tot else str(cat_tot)

        self._installed_group.setTitle(f"AppX ({appx_cnt}) — Installed Packages (check to remove)")
        self._desktop_group.setTitle(f"Desktop ({desk_cnt}) — Installed Programs via Win32/winget (check to remove)")
        self._catalog_group.setTitle(f"Catalog ({cat_cnt}) — Available to Install (via winget)")

    def populate_installed(self, installed_appx: set) -> None:
        self._populating = True
        AppFactsIndex.invalidate()
        self._installed_list.clear()
        for pkg in sorted(installed_appx):
            item = QListWidgetItem(pkg)
            item.setFlags(item.flags() | Qt.ItemFlag.ItemIsUserCheckable)
            if pkg in self._protected:
                item.setCheckState(Qt.CheckState.Unchecked)
                item.setFlags(item.flags() & ~Qt.ItemFlag.ItemIsEnabled)
                item.setText(f"{pkg}  🔒")
            else:
                item.setCheckState(Qt.CheckState.Unchecked)
            item.setData(Qt.ItemDataRole.UserRole, pkg)
            item.setToolTip(f"{pkg}: installed Windows app package. Checking queues removal after confirmation; locked entries are protected. Revert cannot restore the app or its data.")
            self._installed_list.addItem(item)
            bind_list(self._installed_list, item, AppKey(name=pkg, package_name=pkg))
        self._populating = False
        # A package that has since been removed must not linger in the queue.
        self._remove_queue &= set(installed_appx)
        self._apply_app_filters()
        self._update_apply_label()

    def populate_installed_desktop(self, apps: list) -> None:
        """Fill the desktop-app list from `winget list` rows.

        Same guard as the AppX list: setCheckState fires itemChanged for every
        row, so without `_populating` a refresh queues every program on the
        machine for removal.
        """
        self._populating = True
        AppFactsIndex.invalidate()
        self._desktop_list.clear()
        for app in sorted(apps, key=lambda a: a.name.lower()):
            item = QListWidgetItem(app.display)
            item.setFlags(item.flags() | Qt.ItemFlag.ItemIsUserCheckable)
            item.setCheckState(
                Qt.CheckState.Checked
                if app.app_id in self._remove_winget_queue
                else Qt.CheckState.Unchecked)
            if app.name in self._protected or app.app_id in self._protected:
                item.setFlags(item.flags() & ~Qt.ItemFlag.ItemIsEnabled)
                item.setText(f"{app.display}  🔒")
            # The row shows a human name; what winget needs is the id.
            item.setData(Qt.ItemDataRole.UserRole, app.app_id)
            item.setToolTip(f"{app.display}\nwinget identifier: {app.app_id}. Check to queue uninstall after confirmation; reinstall separately to recover the app. Revert does not restore its data.")
            self._desktop_list.addItem(item)
            bind_list(self._desktop_list, item, AppKey(name=app.name, winget_id=app.app_id))
        self._populating = False
        self._remove_winget_queue &= {app.app_id for app in apps}
        #: Names of what is installed, for the catalog list: plenty of apps
        #: are installed under a registry id winget invented
        #: (`ARP\Machine\X86\Google Chrome`) rather than under the id the
        #: catalog knows them by, and an id-only check offers to install a
        #: browser that is already on the machine.
        self._desktop_names = {app.name.lower() for app in apps}
        self._apply_app_filters()
        self._update_apply_label()

    def _on_desktop_item_changed(self, item: QListWidgetItem) -> None:
        if self._populating:
            return
        app_id = item.data(Qt.ItemDataRole.UserRole)
        if app_id is None:
            return
        if item.checkState() == Qt.CheckState.Checked:
            if app_id in self._protected:
                logger.warning("refusing to queue protected app %s", app_id)
                return
            self._remove_winget_queue.add(app_id)
        else:
            self._remove_winget_queue.discard(app_id)
        self._update_apply_label()

    def populate_installed_winget(self, installed_ids: set) -> None:
        self._installed_winget = installed_ids
        self._refresh_catalog_list()

    def _refresh_catalog_list(self) -> None:
        self._populating = True
        cat = self._cat_combo.currentText()
        entries = self._catalog.filter_by_category(cat)
        installed = getattr(self, "_installed_winget", set())
        self._catalog_list.clear()
        for entry in entries:
            item = QListWidgetItem(
                f"{entry['name']}  ({entry['publisher']})")
            item.setFlags(item.flags() | Qt.ItemFlag.ItemIsUserCheckable)
            # Exact name match only. Prefixes would mark Notepad++
            # installed because Notepad is.
            already = (entry["winget_id"] in installed
                       or entry["name"].lower() in
                       getattr(self, "_desktop_names", set()))
            item.setCheckState(
                Qt.CheckState.Checked if entry["winget_id"] in self._install_queue
                else Qt.CheckState.Unchecked
            )
            if already:
                item.setFlags(item.flags() & ~Qt.ItemFlag.ItemIsEnabled)
                item.setText(item.text() + "  ✅ Installed")
            item.setData(Qt.ItemDataRole.UserRole, entry["winget_id"])
            item.setToolTip(entry.get("description", "") + "\nwinget identifier: " + entry["winget_id"] + ". Check to queue installation; Apply Changes asks first. An installed badge means detected by identifier or exact name, not verified program health.")
            self._catalog_list.addItem(item)
        self._populating = False
        self._apply_app_filters()
        self._update_apply_label()

    def _on_installed_item_changed(self, item: QListWidgetItem) -> None:
        """A checked package is queued for removal.

        Protected packages are refused here as well as being disabled in
        the list: the flag stops a person clicking them, and this stops
        anything else putting one in the queue.
        """
        if self._populating:
            return
        pkg = item.data(Qt.ItemDataRole.UserRole)
        if pkg is None:
            return
        if item.checkState() == Qt.CheckState.Checked:
            if pkg in self._protected:
                logger.warning("refusing to queue protected package %s",
                               pkg)
                return
            self._remove_queue.add(pkg)
        else:
            self._remove_queue.discard(pkg)
        self._update_apply_label()

    def queued_changes(self) -> Dict[str, List[str]]:
        """What this tab would do, in a stable order."""
        return {"remove": sorted(self._remove_queue),
                "remove_winget": sorted(self._remove_winget_queue),
                "install": sorted(self._install_queue)}

    def has_queued_changes(self) -> bool:
        return bool(self._remove_queue or self._remove_winget_queue
                    or self._install_queue)

    def clear_queues(self) -> None:
        self._remove_queue.clear()
        self._remove_winget_queue.clear()
        self._install_queue.clear()
        self._populating = True
        for lw in (self._installed_list, self._desktop_list, self._catalog_list):
            for i in range(lw.count()):
                item = lw.item(i)
                if item.checkState() == Qt.CheckState.Checked:
                    item.setCheckState(Qt.CheckState.Unchecked)
        self._populating = False
        self._update_apply_label()

    def set_applying(self, applying: bool) -> None:
        """Grey out Apply Changes while a run is in flight.

        Without this the tab's own button stayed live during an apply and a
        second click started a second winget, which fails because the first
        is still holding the installer -- and that failure was reported as
        the result.
        """
        self._applying = applying
        if applying:
            self._apply_btn.setEnabled(False)
            self._clear_queue_btn.setEnabled(False)
        else:
            self._update_apply_label()

    def _on_catalog_item_changed(self, item: QListWidgetItem) -> None:
        if self._populating:
            return
        wid = item.data(Qt.ItemDataRole.UserRole)
        if item.checkState() == Qt.CheckState.Checked:
            self._install_queue.add(wid)
        else:
            self._install_queue.discard(wid)
        self._update_apply_label()

    def _update_apply_label(self) -> None:
        if getattr(self, "_applying", False):
            return
        n_remove = len(self._remove_queue) + len(self._remove_winget_queue)
        n_install = len(self._install_queue)
        if n_remove + n_install == 0:
            self._apply_label.setText("No changes queued")
            self._apply_btn.setEnabled(False)
            self._clear_queue_btn.setEnabled(False)
        else:
            self._apply_label.setText(
                f"Remove {n_remove}, Install {n_install}")
            self._apply_btn.setEnabled(True)
            self._clear_queue_btn.setEnabled(True)
        self.selection_changed.emit()


# ---------------------------------------------------------------------------
# TweaksModule
# ---------------------------------------------------------------------------
