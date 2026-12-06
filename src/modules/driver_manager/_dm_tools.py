"""Exports, baselines, Windows tools, rollback and restore points.

Part of DriverModule, split out of driver_module.py. Every name that
module defines or imports is reached as ``_dm.<name>`` at call time, so a
test that monkeypatches ``driver_module.<name>`` still reaches this code.
"""
from __future__ import annotations



class _ToolsMixin:
    def _do_export(self) -> None:
        if self._widget is None:
            return
        path, _ = _dm.QFileDialog.getSaveFileName(
            self._widget, "Export CSV", "drivers.csv", "CSV (*.csv)"
        )
        if not path:
            return
        # Task 36: device_name is not unique -- filter by the same
        # device_id-based key _on_context_menu resolves rows with, or
        # exporting a visible row also exports every OTHER driver sharing
        # its visible name, not just the rows actually shown.
        visible_ids = set()
        for r in range(self._table.rowCount()):
            if self._table.isRowHidden(r):
                continue
            item0 = self._table.item(r, 0)
            group = item0.data(_dm.Qt.ItemDataRole.UserRole + 1)
            if isinstance(group, _dm.DriverGroup):
                # A grouped row stands for every device in it: the CSV lists
                # them all, not just the one that represents the row.
                visible_ids.update(_dm._dedup_key(m) for m in group.members)
            else:
                visible_ids.add(_dm._row_dedup_key(item0))
        history_by_id = _dm.update_history.get_all()
        with open(path, "w", newline="", encoding="utf-8") as f:
            writer = _dm.csv.writer(f)
            writer.writerow(_dm.COLUMNS)
            for d in self._drivers_ref[0]:
                if _dm._dedup_key(d) not in visible_ids:
                    continue
                prov = _dm.classify_provider(d.publisher)
                writer.writerow([
                    d.device_name, d.driver_class, d.version, d.date,
                    d.publisher, prov, d.signed, d.flags,
                    _dm._update_status_text(d, history_by_id),
                ])
        if self._status_lbl:
            self._status_lbl.setText(f"Exported to {_dm.os.path.basename(path)}")

    def _export_inventory(self) -> None:
        # Distinct from _do_export: this exports the FULL current driver
        # list (self._drivers_ref[0], unfiltered), with the full field set
        # including the Task 1/2/3 additions.
        if self._widget is None:
            return
        path, selected_filter = _dm.QFileDialog.getSaveFileName(
            self._widget, "Export Driver Inventory", "driver_inventory.csv",
            "CSV (*.csv);;HTML (*.html)")
        if not path:
            return
        drivers = self._drivers_ref[0]
        if path.lower().endswith(".html") or "HTML" in selected_filter:
            self._write_inventory_html(path, drivers)
        else:
            self._write_inventory_csv(path, drivers)
        if self._status_lbl:
            self._status_lbl.setText(f"Exported inventory to {_dm.os.path.basename(path)}")

    def _write_inventory_csv(self, path: str, drivers: _dm.List[_dm.DriverInfo]) -> None:
        with open(path, "w", newline="", encoding="utf-8") as f:
            writer = _dm.csv.writer(f)
            writer.writerow(_dm._INVENTORY_COLUMNS)
            for d in drivers:
                writer.writerow(_dm._inventory_row(d))

    def _write_inventory_html(self, path: str, drivers: _dm.List[_dm.DriverInfo]) -> None:
        rows_html = []
        for d in drivers:
            cells = "".join(f"<td>{_dm._html_escape(str(v))}</td>" for v in _dm._inventory_row(d))
            rows_html.append(f"<tr>{cells}</tr>")
        header_html = "".join(f"<th>{_dm._html_escape(c)}</th>" for c in _dm._INVENTORY_COLUMNS)
        html = (
            "<html><head><meta charset='utf-8'><title>Driver Inventory</title></head>"
            "<body><table border='1' cellspacing='0' cellpadding='4'>"
            f"<tr>{header_html}</tr>{''.join(rows_html)}</table></body></html>"
        )
        with open(path, "w", encoding="utf-8") as f:
            f.write(html)

    def _save_baseline_action(self) -> None:
        name = _dm._ask_baseline_name(self._widget)
        if not name:
            return
        from modules.driver_manager import driver_baselines as db
        if db.baseline_exists(name):
            if _dm.QMessageBox.question(
                    self._widget, "Save Baseline",
                    f"A baseline named '{name}' already exists. "
                    f"Overwrite it?",
                    _dm.QMessageBox.StandardButton.Yes | _dm.QMessageBox.StandardButton.No,
                    _dm.QMessageBox.StandardButton.No) != _dm.QMessageBox.StandardButton.Yes:
                return
        try:
            db.save_baseline(name, self._drivers_ref[0])
        except OSError as exc:
            # The baseline name is free-typed user text -- a very long or
            # otherwise problematic name can make save_baseline's own
            # os.makedirs()/open() raise (e.g. a path exceeding MAX_PATH).
            # Uncaught, that would abort the whole process via qFatal()
            # rather than being caught by main.py's exception handler --
            # this is a PyQt6 slot, not a plain function call.
            _dm.logger.warning("Could not save baseline %r: %s", name, exc)
            self._error_banner.set_error(f"Could not save baseline '{name}': {exc}")
            return
        if self._status_lbl:
            self._status_lbl.setText(f"Saved baseline '{name}'.")

    def _diff_against_baseline_action(self) -> None:
        from modules.driver_manager import driver_baselines as db
        metas = db.list_baselines()
        name = _dm._choose_baseline(self._widget, metas)
        if not name:
            return
        baseline = db.load_baseline(name)
        if baseline is None:
            # Task 5: load_baseline() returns None (rather than raising) when
            # the named baseline can't be read -- a real race against
            # list_baselines(), which just enumerated the sidecar file
            # successfully moments before. Never pass None into
            # diff_against_baseline(); show the user why nothing happened.
            self._error_banner.set_error(
                f"Could not load baseline '{name}' -- it may have been "
                f"deleted or corrupted.")
            return
        diff = db.diff_against_baseline(baseline, self._drivers_ref[0])
        lines = [f"Added ({len(diff.added)}):"] + [f"  + {d.device_name}" for d in diff.added]
        lines += [f"Removed ({len(diff.removed)}):"] + [f"  - {d.device_name}" for d in diff.removed]
        lines += [f"Changed ({len(diff.changed)}):"] + [
            f"  ~ {old.device_name}: {old.version} -> {new.version}"
            for old, new in diff.changed]
        _dm.QMessageBox.information(self._widget, f"Diff against '{name}'", "\n".join(lines))

    def _export_one_driver(self, published: str) -> None:
        folder = _dm.QFileDialog.getExistingDirectory(self._widget, "Export Driver")
        if not folder:
            return
        result = _dm.subprocess.run(
            ["pnputil", "/export-driver", published, folder],
            capture_output=True, text=True, timeout=30,
            creationflags=_dm.subprocess.CREATE_NO_WINDOW)
        if result.returncode == 0:
            msg = f"Exported {published}"
        else:
            msg = f"Could not export {published}: {result.stdout + result.stderr}"
        _dm.logger.info(msg)
        self._status_lbl.setText(msg)

    def _copy_hardware_id(self, hardware_id: str) -> None:
        if hardware_id:
            _dm.QApplication.clipboard().setText(hardware_id)

    def _open_windows_update_settings(self) -> None:
        _dm.os.startfile("ms-settings:windowsupdate")

    def _open_devmgr(self) -> None:
        _dm.subprocess.Popen(["mmc", "devmgmt.msc"])

    def _open_driver_store(self) -> None:
        from modules.driver_manager.driver_store_dialog import DriverStoreDialog
        dlg = DriverStoreDialog(self._widget)
        dlg.exec()

    def _check_rollback_and_open_devmgr(self, driver: _dm.Optional[_dm.DriverInfo]) -> None:
        """The "Roll back to previous version..." context menu action.
        This app never performs the rollback itself (see
        rollback_availability.py's module docstring) -- but it CAN now
        tell you, before you go looking, whether Windows still has an
        older package cached to roll back TO. Runs on a Worker: enumerating
        the whole driver store is a real pnputil subprocess call, the same
        one Cleanup's Superseded Drivers panel already pays for.

        No is_admin() gate here, deliberately -- measured live on this
        machine (2026-09-28, confirmed unelevated via `net session` ->
        Access Denied), `pnputil /enum-drivers` returned REAL package
        records rather than its usual-elsewhere-in-this-app help-banner
        refusal. Whether that is a genuinely lower bar for this one
        read-only pnputil verb or specific to this machine/Windows build,
        checked_rollback_availability()'s own None-vs-refused handling
        already reports the refusal honestly either way -- gating on
        is_admin() up front would have blocked a check that can, in fact,
        succeed unelevated."""
        if driver is None or not _dm.published_name_for(driver.inf_name):
            self._open_devmgr()
            return
        if self._status_lbl:
            self._status_lbl.setText(
                f"Checking the driver store for a previous version of "
                f"{driver.device_name}...")

        def do_check(worker):
            from modules.driver_manager.rollback_availability import (
                check_rollback_availability,
            )
            return check_rollback_availability(driver)

        worker = _dm.Worker(do_check)

        def on_result(result) -> None:
            if not _dm.widget_is_valid(self._widget):
                return
            if self._status_lbl:
                self._status_lbl.setText("Click Refresh to load drivers.")
            if not result.checked:
                _dm.QMessageBox.information(
                    self._widget, "Roll Back Driver",
                    f"{result.reason}\n\nOpening Device Manager.")
                self._open_devmgr()
                return
            if not result.available:
                _dm.QMessageBox.information(self._widget, "Roll Back Driver", result.reason)
                return
            confirm = _dm.QMessageBox.question(
                self._widget, "Roll Back Driver",
                f"{result.reason}\n\nOpen Device Manager to roll back?",
                _dm.QMessageBox.StandardButton.Yes | _dm.QMessageBox.StandardButton.No,
                _dm.QMessageBox.StandardButton.Yes)
            if confirm == _dm.QMessageBox.StandardButton.Yes:
                self._open_devmgr()

        def on_error(err_str: str) -> None:
            if not _dm.widget_is_valid(self._widget):
                return
            if self._status_lbl:
                self._status_lbl.setText("Click Refresh to load drivers.")
            self._error_banner.set_error(
                f"Could not check the driver store: {err_str}")

        worker.signals.result.connect(on_result)
        worker.signals.error.connect(on_error)
        self._workers.append(worker)
        if self.app and getattr(self.app, "thread_pool", None) is not None:
            self.app.thread_pool.start(worker)
        else:
            _dm.QThreadPool.globalInstance().start(worker)

    def _show_restore_points(self) -> None:
        # list_restore_points() runs a PowerShell subprocess with a 30s
        # timeout -- doing that synchronously in a toolbar click handler
        # froze the whole window for however long it took (final-review
        # finding I4). A plain Worker, not COMWorker: this is a subprocess
        # call, no WMI/COM involved (core/worker.py's own guidance).
        if self._restore_points_btn:
            self._restore_points_btn.setEnabled(False)
            self._restore_points_btn.setText("Loading…")

        worker = _dm.Worker(lambda _w: _dm.list_restore_points())

        def on_result(points) -> None:
            if not _dm.widget_is_valid(self._widget):
                return
            self._reset_restore_points_btn()
            self._present_restore_points(points)

        def on_error(err_str: str) -> None:
            if not _dm.widget_is_valid(self._widget):
                return
            self._reset_restore_points_btn()
            _dm.QMessageBox.information(
                self._widget, "System Restore Points",
                f"Could not read System Restore points: {err_str}")

        def on_cancelled() -> None:
            # Worker.run() emits `cancelled` -- never `result` or `error`
            # -- when the cancel flag is set by the time the function
            # returns. on_deactivate() calls cancel_all_workers()
            # unconditionally on module switch, and list_restore_points()
            # can legitimately still be running (up to its own 30s
            # subprocess timeout) when that happens. Without this handler
            # the button stayed stuck on "Loading…"/disabled forever --
            # the same class of bug _backup_drivers's
            # `signals.cancelled.connect(self._on_backup_cancelled)`
            # exists to prevent. No message box here, just recovery: a
            # cancelled load isn't an error worth interrupting the user
            # for, and the widget may already be on its way out anyway.
            if not _dm.widget_is_valid(self._widget):
                return
            self._reset_restore_points_btn()

        worker.signals.result.connect(on_result)
        worker.signals.error.connect(on_error)
        worker.signals.cancelled.connect(on_cancelled)
        self._workers.append(worker)

        if self.app and getattr(self.app, "thread_pool", None) is not None:
            self.app.thread_pool.start(worker)
        else:
            _dm.QThreadPool.globalInstance().start(worker)

    def _reset_restore_points_btn(self) -> None:
        if self._restore_points_btn:
            self._restore_points_btn.setEnabled(True)
            self._restore_points_btn.setText("System Restore Points")

    def _present_restore_points(self, points: _dm.Optional[list]) -> None:
        """Same branching logic `_show_restore_points` ran inline before
        it moved to a background Worker -- unchanged, just called from the
        async result handler."""
        if points is None:
            _dm.QMessageBox.information(
                self._widget, "System Restore Points",
                "Could not read System Restore points -- this may need "
                "administrator rights, or System Restore may be off.")
            return
        if not points:
            _dm.QMessageBox.information(
                self._widget, "System Restore Points",
                "No restore points found.")
            return
        # Newest first -- CreationTime is a WMI datetime string
        # ("20260201000000.000000-000"), which sorts correctly as plain
        # text since it's already zero-padded, fixed-width, and
        # year-first, without needing to parse it into a real datetime.
        ordered = sorted(points, key=lambda p: p.get("CreationTime", ""), reverse=True)
        # A machine with default scheduled checkpoints can have dozens of
        # restore points -- cap the DISPLAY only (the sort above still
        # covers every point) so the QMessageBox doesn't grow unreadably
        # tall.
        shown = ordered[:_dm._RESTORE_POINTS_DISPLAY_LIMIT]
        lines = [
            f"{p.get('CreationTime', 'Unknown time')}: {p.get('Description', '')}"
            for p in shown
        ]
        remaining = len(ordered) - len(shown)
        if remaining > 0:
            lines.append(f"...and {remaining} more.")
        _dm.QMessageBox.information(self._widget, "System Restore Points", "\n".join(lines))


# At the END, not the top: driver_module imports this file, so importing
# this file FIRST would otherwise reach a half-initialised driver_module that
# has no mixin class yet (ImportError). `_dm` is only used at call time.
import modules.driver_manager.driver_module as _dm  # noqa: E402
