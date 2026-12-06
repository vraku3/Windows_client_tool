"""Vendor / Windows Update driver checks, installs and undo.

Part of DriverModule, split out of driver_module.py. Every name that
module defines or imports is reached as ``_dm.<name>`` at call time, so a
test that monkeypatches ``driver_module.<name>`` still reaches this code.
"""
from __future__ import annotations



class _UpdatesMixin:
    def _ask_install_mode(self, driver: _dm.DriverInfo, update) -> _dm.Optional[str]:
        """"light", "full", or None (cancelled) -- a separate method
        (rather than an inlined QMessageBox call) so tests can
        monkeypatch DriverModule._ask_install_mode directly, the same
        way other tests here monkeypatch QMessageBox class methods for
        the plain yes/no/information dialogs."""
        box = _dm.QMessageBox(self._widget)
        box.setWindowTitle("Check for Vendor Update")
        box.setText(f"{update.vendor} has version {update.latest_version} "
                   f"available for {driver.device_name} (currently "
                   f"{update.current_version}).")
        box.setInformativeText(
            "LIGHT installs just the INF/SYS driver files (smaller attack "
            "surface, no bundled software). FULL runs the vendor's own "
            "installer (everything they ship, including control panel apps).\n\n"
            f"Download from {update.download_url}")
        light_btn = box.addButton("Install LIGHT", _dm.QMessageBox.ButtonRole.AcceptRole)
        full_btn = box.addButton("Install FULL", _dm.QMessageBox.ButtonRole.AcceptRole)
        box.addButton(_dm.QMessageBox.StandardButton.Cancel)
        box.setDefaultButton(_dm.QMessageBox.StandardButton.Cancel)
        box.exec()
        clicked = box.clickedButton()
        if clicked is light_btn:
            return "light"
        if clicked is full_btn:
            return "full"
        return None

    def _ask_bulk_install_mode(self, found: list, checked_count: int) -> _dm.Optional[str]:
        """"light", "full", or None (skip) -- the bulk-sweep equivalent of
        _ask_install_mode, ONE choice for the whole batch. Separate method
        for the same reason: directly monkeypatchable in tests instead of
        faking the whole QMessageBox construction."""
        names = "\n".join(f"- {d.device_name}: {u.latest_version}" for d, _, u in found)
        box = _dm.QMessageBox(self._widget)
        box.setWindowTitle("Check All for Updates")
        box.setText(f"{len(found)} of {checked_count} checked device(s) "
                   f"have an update available.")
        box.setInformativeText(names)
        light_btn = box.addButton("Install All (LIGHT)", _dm.QMessageBox.ButtonRole.AcceptRole)
        full_btn = box.addButton("Install All (FULL)", _dm.QMessageBox.ButtonRole.AcceptRole)
        box.addButton("Skip Installing", _dm.QMessageBox.ButtonRole.RejectRole)
        box.exec()
        clicked = box.clickedButton()
        if clicked is light_btn:
            return "light"
        if clicked is full_btn:
            return "full"
        return None

    def _check_for_vendor_update(self, driver: _dm.DriverInfo) -> None:
        if _dm.is_held_driver(driver):
            _dm.QMessageBox.information(self._widget, "Check for Vendor Update", _dm.HELD_REASON)
            return
        reason = _dm.no_provider_reason(driver)
        if reason == _dm.NoProviderReason.UNRECOGNIZED_VENDOR:
            _dm.QMessageBox.information(
                self._widget, "Check for Vendor Update",
                f"Could not identify {driver.device_name}'s vendor from "
                f"its hardware ID -- no update check is possible.")
            return
        if reason == _dm.NoProviderReason.NO_ADAPTER_FOR_VENDOR:
            _dm.QMessageBox.information(
                self._widget, "Check for Vendor Update",
                f"{driver.device_name}'s vendor is recognized, but no "
                f"update source is configured for it yet.")
            return
        provider = _dm.provider_for(driver)
        # provider.check_for_update() is a real, uncached-per-call network
        # round trip (NvidiaProvider: a pfid lookup plus a driver-lookup
        # call, up to ~15s each, worse on a cold 7-day pfid cache) -- it
        # must not run on the UI thread, the same reason _do_refresh and
        # _show_restore_points already background their own I/O.
        if self._status_lbl:
            self._status_lbl.setText(
                f"Checking {provider.vendor_name} for an update...")

        def do_check(worker):
            return provider.check_for_update(driver)

        worker = _dm.Worker(do_check)

        def on_check_result(update) -> None:
            if not _dm.widget_is_valid(self._widget):
                return
            if self._status_lbl:
                self._status_lbl.setText("Click Refresh to load drivers.")
            _dm.update_history.record_check(
                driver.device_id, driver.device_name, provider.vendor_name,
                _dm.update_history.OUTCOME_UPDATE_FOUND if update is not None
                else _dm.update_history.OUTCOME_NO_UPDATE,
                seen_vendor_version=update.latest_version if update is not None else None)
            self._refresh_status_cell_for_device(driver.device_id, driver)
            if update is None:
                _dm.QMessageBox.information(
                    self._widget, "Check for Vendor Update",
                    f"No update available for {driver.device_name} "
                    f"(currently {driver.version}).")
                return
            if update.manual_download_only:
                # e.g. Realtek: the real file is real, but its download
                # step is captcha-gated -- never attempt it, never offer
                # the LIGHT/FULL choice for a download guaranteed to fail.
                url = _dm._html_escape(update.download_url)
                self._show_info_with_link(
                    "Check for Vendor Update",
                    f"{_dm._html_escape(update.vendor)} shows version "
                    f"{_dm._html_escape(update.latest_version)} for "
                    f"{_dm._html_escape(driver.device_name)} (currently "
                    f"{_dm._html_escape(update.current_version)}), but "
                    f"automated download isn't available for this vendor."
                    f"<br><br>Visit <a href=\"{url}\">{url}</a> to download it yourself.")
                return
            if not _dm.is_admin():
                _dm.QMessageBox.information(
                    self._widget, "Check for Vendor Update",
                    f"A newer driver ({update.latest_version}) is available "
                    f"for {driver.device_name}, but installing it needs "
                    f"administrator rights. Restart this app as "
                    f"administrator to install it.")
                return
            mode = self._ask_install_mode(driver, update)
            if mode is None:
                return
            self._run_vendor_update(driver, provider, update, mode)

        def on_check_error(err_str: str) -> None:
            if not _dm.widget_is_valid(self._widget):
                return
            if self._status_lbl:
                self._status_lbl.setText("Click Refresh to load drivers.")
            _dm.update_history.record_check(
                driver.device_id, driver.device_name, provider.vendor_name,
                _dm.update_history.OUTCOME_CHECK_FAILED, error=err_str)
            self._refresh_status_cell_for_device(driver.device_id, driver)
            self._error_banner.set_error(f"Could not check for an update: {err_str}")

        worker.signals.result.connect(on_check_result)
        worker.signals.error.connect(on_check_error)
        self._workers.append(worker)
        if self.app and getattr(self.app, "thread_pool", None) is not None:
            self.app.thread_pool.start(worker)
        else:
            _dm.QThreadPool.globalInstance().start(worker)

    def _run_vendor_update(self, driver: _dm.DriverInfo, provider, update, mode: str = "light") -> None:
        if self._status_lbl:
            self._status_lbl.setText(f"Downloading {update.vendor} driver...")

        def do_update(worker):
            download_result = _dm.vendor_pipeline.download_and_verify(
                update, allowed_domains=provider.allowed_download_domains,
                extra_headers=getattr(provider, "download_headers", None))
            if download_result.path is None:
                return ("download_failed", download_result.reason)
            from modules.driver_manager.vendor_updates.rollback import snapshot_before_install
            token = snapshot_before_install(driver)
            try:
                if mode == "full":
                    install_result = _dm.vendor_pipeline.install_full(
                        download_result.path, driver, provider)
                else:
                    install_result = _dm.vendor_pipeline.install_light(download_result.path, driver)
            finally:
                # The downloaded installer (NVIDIA packages run 600-900MB)
                # is this caller's to clean up once done with it -- a
                # verified download that download_and_verify itself has no
                # further use for (Finding I3). A cleanup failure must
                # never mask the real install result.
                try:
                    _dm.os.remove(download_result.path)
                except OSError as exc:
                    _dm.logger.warning("driver_module: could not delete downloaded "
                                  "installer %s: %s", download_result.path, exc)
            # Re-read Windows' own version now, still on this worker
            # thread -- _reread_driver_version shells out and must never
            # run from a result/error callback (those are UI-thread).
            fresh_version = self._reread_driver_version(driver) if install_result.ok else None
            return ("installed", install_result, token, fresh_version)

        worker = _dm.Worker(do_update)

        def on_result(result) -> None:
            if not _dm.widget_is_valid(self._widget):
                return
            if self._status_lbl:
                self._status_lbl.setText("Click Refresh to load drivers.")
            if result[0] == "download_failed":
                self._error_banner.set_error(f"Could not use this update: {result[1]}")
                return
            _, install_result, token, fresh_version = result
            if not install_result.ok:
                if install_result.handed_off_to_ui:
                    _dm.QMessageBox.information(self._widget, "Check for Vendor Update",
                                           install_result.reason)
                else:
                    self._error_banner.set_error(f"Install failed: {install_result.reason}")
                return
            if token and driver.device_id:
                self._applied_update_tokens[driver.device_id] = token
                self._refresh_undo_all_button_state()
            _dm.update_history.record_applied(
                driver.device_id, driver.device_name, update.vendor,
                update.latest_version, fresh_version, mode)
            self._refresh_status_cell_for_device(driver.device_id, driver)
            confirmed, verdict = _dm._install_verdict(driver.version, fresh_version)
            if confirmed:
                _dm.QMessageBox.information(self._widget, "Check for Vendor Update",
                                        f"{driver.device_name}: {verdict} "
                                        f"(offered {update.latest_version}).")
            else:
                _dm.QMessageBox.warning(self._widget, "Check for Vendor Update",
                                    f"{driver.device_name}: {verdict}.")

        def on_error(err_str: str) -> None:
            if not _dm.widget_is_valid(self._widget):
                return
            if self._status_lbl:
                self._status_lbl.setText("Click Refresh to load drivers.")
            self._error_banner.set_error(f"Update failed unexpectedly: {err_str}")

        worker.signals.result.connect(on_result)
        worker.signals.error.connect(on_error)
        self._workers.append(worker)
        if self.app and getattr(self.app, "thread_pool", None) is not None:
            self.app.thread_pool.start(worker)
        else:
            _dm.QThreadPool.globalInstance().start(worker)

    def _check_windows_update_for_device(self, driver: _dm.DriverInfo) -> None:
        """Windows Update's own driver channel -- vendor-agnostic, a real
        COM search+match (see windows_update_driver_check.py), not a
        scrape. Runs alongside "Check for Vendor Update...", never
        instead of it: a device can have both a vendor-specific check
        AND something newer/different sitting in Windows Update's own
        queue, and this app has no way to know which is more current."""
        if _dm.is_held_driver(driver):
            _dm.QMessageBox.information(self._widget, "Check Windows Update", _dm.HELD_REASON)
            return
        if self._status_lbl:
            self._status_lbl.setText("Checking Windows Update for a driver...")

        def do_check(worker):
            from modules.driver_manager.vendor_updates.windows_update_driver_check import (
                find_windows_update_driver,
            )
            return find_windows_update_driver(driver)

        worker = _dm.COMWorker(do_check)

        def on_result(match) -> None:
            if not _dm.widget_is_valid(self._widget):
                return
            if self._status_lbl:
                self._status_lbl.setText("Click Refresh to load drivers.")
            if match is None:
                _dm.QMessageBox.information(
                    self._widget, "Check Windows Update",
                    f"No driver for {driver.device_name} was found in "
                    f"Windows Update's own queue.")
                return
            if not _dm.is_admin():
                _dm.QMessageBox.information(
                    self._widget, "Check Windows Update",
                    f"Windows Update has a driver for {driver.device_name} "
                    f"({match.title}, from {match.manufacturer}), but "
                    f"installing it needs administrator rights. Restart "
                    f"this app as administrator to install it.")
                return
            confirm = _dm.QMessageBox.question(
                self._widget, "Check Windows Update",
                f"Windows Update has a driver for {driver.device_name}:\n\n"
                f"{match.title}\nManufacturer: {match.manufacturer}\n"
                f"Class: {match.driver_class}\n\nInstall it now?",
                _dm.QMessageBox.StandardButton.Yes | _dm.QMessageBox.StandardButton.No,
                _dm.QMessageBox.StandardButton.No)
            if confirm != _dm.QMessageBox.StandardButton.Yes:
                return
            self._install_windows_update_driver(driver, match)

        def on_error(err_str: str) -> None:
            if not _dm.widget_is_valid(self._widget):
                return
            if self._status_lbl:
                self._status_lbl.setText("Click Refresh to load drivers.")
            self._error_banner.set_error(f"Could not check Windows Update: {err_str}")

        worker.signals.result.connect(on_result)
        worker.signals.error.connect(on_error)
        self._workers.append(worker)
        if self.app and getattr(self.app, "thread_pool", None) is not None:
            self.app.thread_pool.start(worker)
        else:
            _dm.QThreadPool.globalInstance().start(worker)

    def _install_windows_update_driver(self, driver: _dm.DriverInfo, match) -> None:
        """Reuses modules.updates.windows_updater.install_updates_iter
        verbatim for the actual download+install -- that function
        already handles EULA acceptance, per-item download/install, and
        WU HRESULT decoding correctly; duplicating any of that here
        would be the same bug class this codebase's own gotchas list
        warns about (re-deriving safety/correctness logic instead of
        reusing the already-proven version)."""
        if self._status_lbl:
            self._status_lbl.setText(
                f"Installing Windows Update driver for {driver.device_name}...")

        def do_install(worker):
            from modules.updates.windows_updater import WindowsUpdate, install_updates_iter
            wu = WindowsUpdate(kb="N/A", title=match.title, classification=match.driver_class,
                               size_mb=0.0, release_date="", identity=match.identity)
            results = install_updates_iter([wu], is_cancelled=lambda: worker.is_cancelled)
            fresh_version = None
            if results and results[0].success:
                fresh_version = self._reread_driver_version(driver)
            return (results, fresh_version)

        worker = _dm.COMWorker(do_install)

        def on_result(payload) -> None:
            if not _dm.widget_is_valid(self._widget):
                return
            if self._status_lbl:
                self._status_lbl.setText("Click Refresh to load drivers.")
            results, fresh_version = payload
            if not results or not results[0].success:
                reason = results[0].message if results else "no result returned"
                self._error_banner.set_error(f"Install failed: {reason}")
                return
            _dm.update_history.record_applied(
                driver.device_id, driver.device_name,
                f"Windows Update ({match.manufacturer})",
                match.title, fresh_version, "windows_update")
            self._refresh_status_cell_for_device(driver.device_id, driver)
            confirmed, verdict = _dm._install_verdict(driver.version, fresh_version)
            if confirmed:
                _dm.QMessageBox.information(
                    self._widget, "Check Windows Update",
                    f"{driver.device_name} updated via Windows Update: {verdict}.")
            else:
                _dm.QMessageBox.warning(self._widget, "Check Windows Update",
                                    f"{driver.device_name}: {verdict}.")

        def on_error(err_str: str) -> None:
            if not _dm.widget_is_valid(self._widget):
                return
            if self._status_lbl:
                self._status_lbl.setText("Click Refresh to load drivers.")
            self._error_banner.set_error(f"Install failed unexpectedly: {err_str}")

        worker.signals.result.connect(on_result)
        worker.signals.error.connect(on_error)
        self._workers.append(worker)
        if self.app and getattr(self.app, "thread_pool", None) is not None:
            self.app.thread_pool.start(worker)
        else:
            _dm.QThreadPool.globalInstance().start(worker)

    def _check_all_for_updates(self) -> None:
        """Sweeps every device with a recognized vendor AND a registered
        provider -- devices with neither get no meaningful check, the
        same "-" the Update Status column already shows them. A device
        with NO vendor-specific provider (or one whose provider found
        nothing) still gets checked against Windows Update's own driver
        channel -- see _run_bulk_sweep -- so "checkable" here is nearly
        every device with a hardware_id, not just the vendor-matched
        ones. Sequential vendor checks, not parallel: one vendor's slow
        response must not block another's result, but hammering every
        vendor's site at once from one click is worse citizenship than a
        slightly longer sweep. The Windows Update pass is a single
        shared search regardless of how many devices fall into it."""
        drivers = list(self._drivers_ref[0])
        held = [d for d in drivers if _dm.is_held_driver(d)]
        if held:
            _dm.logger.info("Check All: %d AMD display device(s) held, not checked: %s",
                        len(held), ", ".join(d.device_name for d in held))
        self._sweep_held = len(held)
        self._sweep_wu_error = ""
        checkable = [d for d in drivers if not _dm.is_held_driver(d)
                     and (_dm.provider_for(d) is not None or d.hardware_id)]
        if not checkable:
            _dm.QMessageBox.information(
                self._widget, "Check All for Updates",
                "No devices with a hardware ID to check were found."
                + (f"\n\n{len(held)} AMD display device(s) held. {_dm.HELD_REASON}" if held else ""))
            return
        if self._status_lbl:
            self._status_lbl.setText(f"Checking {len(checkable)} device(s) for updates...")
        if self._progress:
            self._progress.setRange(0, len(checkable))
            self._progress.setValue(0)
            self._progress.show()

        # COMWorker, not Worker -- the Windows Update pass this sweep
        # now includes needs CoInitialize on this thread.
        worker = _dm.COMWorker(lambda w: self._run_bulk_sweep(w, checkable))

        def on_progress(n: int) -> None:
            if self._progress:
                self._progress.setValue(n)

        def on_sweep_error(err_str: str) -> None:
            if self._progress:
                self._progress.hide()
            if not _dm.widget_is_valid(self._widget):
                return
            if self._status_lbl:
                self._status_lbl.setText("Click Refresh to load drivers.")
            self._error_banner.set_error(f"Bulk check failed unexpectedly: {err_str}")

        worker.signals.progress.connect(on_progress)
        worker.signals.result.connect(
            lambda payload: self._on_sweep_finished(payload[0], payload[1], checkable))
        worker.signals.error.connect(on_sweep_error)
        self._workers.append(worker)
        if self.app and getattr(self.app, "thread_pool", None) is not None:
            self.app.thread_pool.start(worker)
        else:
            _dm.QThreadPool.globalInstance().start(worker)

    def _run_bulk_sweep(self, worker, checkable: list) -> tuple:
        """The "Check All for Updates" worker body -- a real, named
        method (not a nested closure) both to keep _check_all_for_updates
        itself under this codebase's function-length budget and because
        it is independently testable this way. Returns
        (vendor_found, wu_found): vendor_found is (driver, provider,
        update) tuples from each device's own vendor-specific provider;
        wu_found is a device_id-keyed dict of WindowsUpdateDriverMatch
        for whatever's left over, checked via ONE shared Windows Update
        search (see windows_update_driver_check.find_windows_update_drivers_for_many),
        never one search per device.

        "Left over" means no vendor provider at all, the provider found
        nothing, OR -- real case, Realtek -- the provider found a real
        update it can't auto-install (UpdateInfo.manual_download_only,
        e.g. a vendor site gated behind a CAPTCHA). Windows Update is
        still worth trying for those: it might have an installable
        alternative even though the vendor's own site doesn't."""
        from modules.driver_manager.vendor_updates.windows_update_driver_check import (
            find_windows_update_drivers_for_many,
        )
        vendor_found = []
        vendor_matched_ids = set()
        for i, d in enumerate(checkable):
            if worker.is_cancelled:
                break
            provider = _dm.provider_for(d)
            if provider is not None:
                try:
                    update = provider.check_for_update(d)
                except Exception as exc:  # noqa: BLE001 -- one bad vendor
                    # response must not abort every other device's check;
                    # matches tools/driver_vendor_update_check.py's own
                    # per-device try/except around this exact call.
                    _dm.logger.warning("driver_module: bulk check failed for "
                                   "%s: %s", d.device_name, exc)
                    _dm.update_history.record_check(
                        d.device_id, d.device_name, provider.vendor_name,
                        _dm.update_history.OUTCOME_CHECK_FAILED, error=str(exc))
                    worker.signals.progress.emit(i + 1)
                    continue
                _dm.update_history.record_check(
                    d.device_id, d.device_name, provider.vendor_name,
                    _dm.update_history.OUTCOME_UPDATE_FOUND if update is not None
                    else _dm.update_history.OUTCOME_NO_UPDATE,
                    seen_vendor_version=update.latest_version if update is not None else None)
                if update is not None:
                    vendor_found.append((d, provider, update))
                    if not update.manual_download_only:
                        vendor_matched_ids.add(d.device_id)
            worker.signals.progress.emit(i + 1)

        wu_found = {}
        if not worker.is_cancelled:
            remaining = [d for d in checkable if d.device_id not in vendor_matched_ids]
            try:
                wu_found = find_windows_update_drivers_for_many(remaining)
            except Exception as exc:  # noqa: BLE001 -- same "one bad
                # source must not blank the whole sweep" rule as above.
                _dm.logger.warning("driver_module: bulk Windows Update driver "
                               "check failed: %s", exc)
                self._sweep_wu_error = str(exc)   # read by _on_sweep_finished
        return vendor_found, wu_found

    def _on_sweep_finished(self, found: list, wu_found: dict, checkable: list) -> None:
        """The "Check All for Updates" sweep's result handler -- a real,
        named method rather than a closure nested inside
        _check_all_for_updates, so the latter stays under this
        codebase's two-screen function-length budget
        (tests/test_function_lengths.py) and this handler is directly
        testable on its own. wu_found (device_id -> WindowsUpdateDriverMatch)
        is handled separately, via _handle_wu_found_after_sweep, for the
        same length-budget reason -- it has its own install path
        entirely (Windows Update's, not LIGHT/FULL)."""
        if self._progress:
            self._progress.hide()
        if not _dm.widget_is_valid(self._widget):
            return
        self._refresh_status_cells_for_devices(checkable)
        if self._status_lbl:
            self._status_lbl.setText("Click Refresh to load drivers.")
        notes = ""
        if getattr(self, "_sweep_wu_error", ""):
            notes += (f"\n\nWindows Update could NOT be checked: {self._sweep_wu_error}. "
                      "Devices without a vendor source were not checked at all.")
        if getattr(self, "_sweep_held", 0):
            notes += (f"\n\n{self._sweep_held} AMD display device(s) held -- not checked, "
                      f"not installed. {_dm.HELD_REASON}")
        if not found and not wu_found:
            _dm.QMessageBox.information(
                self._widget, "Check All for Updates",
                f"Checked {len(checkable)} device(s). No updates found." + notes)
            return
        if notes:
            _dm.logger.info("Check All notes: %s", notes.strip())
        # e.g. Realtek: found for real, but never auto-installable (see
        # UpdateInfo.manual_download_only) -- these never enter the
        # LIGHT/FULL batch choice, only an informational note with a
        # REAL clickable link (see _show_info_with_link --
        # QMessageBox.information's plain text can't be clicked or even
        # selected, which is worthless for a "go get it yourself" URL).
        auto_installable = [(d, p, u) for d, p, u in found if not u.manual_download_only]
        manual_only = [(d, p, u) for d, p, u in found if u.manual_download_only]
        manual_note_html = ""
        if manual_only:
            manual_lines = "<br>".join(
                f"- {_dm._html_escape(d.device_name)}: {_dm._html_escape(u.latest_version)} "
                f"(<a href=\"{_dm._html_escape(u.download_url)}\">{_dm._html_escape(u.download_url)}</a>)"
                for d, _, u in manual_only)
            manual_note_html = (f"{len(manual_only)} update(s) need manual download "
                                f"(no automated download available for that vendor):"
                                f"<br>{manual_lines}<br><br>")
        if auto_installable and _dm.is_admin():
            mode = self._ask_bulk_install_mode(auto_installable, len(checkable))
            if mode is not None:
                self._bulk_install(auto_installable, mode)
        elif auto_installable:
            names = "<br>".join(f"- {_dm._html_escape(d.device_name)}: {_dm._html_escape(u.latest_version)}"
                                for d, _, u in auto_installable)
            self._show_info_with_link(
                "Check All for Updates",
                f"{manual_note_html}{len(auto_installable)} update(s) found, but "
                f"installing needs administrator rights:<br><br>{names}<br><br>"
                f"Restart this app as administrator to install them.")
            manual_note_html = ""  # already shown above -- don't show it twice below
        if manual_note_html:
            self._show_info_with_link("Check All for Updates", manual_note_html.strip())
        self._handle_wu_found_after_sweep(wu_found, checkable)

    def _handle_wu_found_after_sweep(self, wu_found: dict, checkable: list) -> None:
        """wu_found's own confirm+install path -- entirely separate from
        LIGHT/FULL, since a Windows-Update-sourced driver installs via
        install_updates_iter, not vendor_pipeline. Devices here already
        had no vendor-specific update (see _run_bulk_sweep), so this is
        pure ADDED coverage, never a duplicate offer for something the
        vendor path already found."""
        if not wu_found:
            return
        if not _dm.is_admin():
            self._show_info_with_link(
                "Check All for Updates",
                f"Windows Update also has {len(wu_found)} driver(s) queued for "
                f"device(s) with no vendor-specific update, but installing "
                f"needs administrator rights. Restart this app as "
                f"administrator to install them.")
            return
        id_to_driver = {d.device_id: d for d in checkable}
        # Plain text, not HTML -- this goes through QMessageBox.question,
        # unlike _show_info_with_link's rich-text messages elsewhere here.
        names = "\n".join(
            f"- {id_to_driver[device_id].device_name}: {match.title}"
            for device_id, match in wu_found.items() if device_id in id_to_driver)
        confirm = _dm.QMessageBox.question(
            self._widget, "Check All for Updates",
            f"Windows Update also has {len(wu_found)} driver(s) queued for "
            f"device(s) with no vendor-specific update:\n\n{names}\n\n"
            f"Install them now?",
            _dm.QMessageBox.StandardButton.Yes | _dm.QMessageBox.StandardButton.No,
            _dm.QMessageBox.StandardButton.No)
        if confirm != _dm.QMessageBox.StandardButton.Yes:
            return
        self._bulk_install_via_windows_update(wu_found, id_to_driver)

    def _bulk_install_via_windows_update(self, wu_found: dict, id_to_driver: dict) -> None:
        """Installs every wu_found match in ONE install_updates_iter call
        -- that function already batches multiple updates natively (its
        own per-item downloader/installer loop), so there is no need for
        this app to wrap it in a device-by-device loop of its own the
        way the vendor LIGHT/FULL bulk path needs (each of THOSE is a
        separate HTTP download + restore point; these are all one
        Windows Update transaction)."""
        if self._status_lbl:
            self._status_lbl.setText(f"Installing {len(wu_found)} Windows Update driver(s)...")

        def do_install(worker):
            from modules.updates.windows_updater import WindowsUpdate, install_updates_iter
            device_ids = list(wu_found.keys())
            updates = [
                WindowsUpdate(kb="N/A", title=wu_found[did].title,
                              classification=wu_found[did].driver_class,
                              size_mb=0.0, release_date="", identity=wu_found[did].identity)
                for did in device_ids
            ]
            results = install_updates_iter(updates, is_cancelled=lambda: worker.is_cancelled)
            # Fresh versions read here, still on this worker thread --
            # _reread_driver_version shells out and must never run from
            # a result/error callback (those are UI-thread).
            fresh_versions = {}
            for device_id, result in zip(device_ids, results):
                driver = id_to_driver.get(device_id)
                if driver is not None and result.success:
                    fresh_versions[device_id] = self._reread_driver_version(driver)
            return device_ids, results, fresh_versions

        worker = _dm.COMWorker(do_install)

        def on_result(payload) -> None:
            if not _dm.widget_is_valid(self._widget):
                return
            if self._status_lbl:
                self._status_lbl.setText("Click Refresh to load drivers.")
            device_ids, results, fresh_versions = payload
            succeeded_devices = []
            failed_lines = []
            unconfirmed_lines = []
            for device_id, result in zip(device_ids, results):
                driver = id_to_driver.get(device_id)
                if driver is None:
                    continue
                if not result.success:
                    failed_lines.append(f"- {driver.device_name}: {result.message}")
                    continue
                _dm.update_history.record_applied(
                    device_id, driver.device_name,
                    f"Windows Update ({wu_found[device_id].manufacturer})",
                    wu_found[device_id].title, fresh_versions.get(device_id), "windows_update")
                succeeded_devices.append(driver)
                confirmed, verdict = _dm._install_verdict(driver.version, fresh_versions.get(device_id))
                if not confirmed:
                    unconfirmed_lines.append(f"- {driver.device_name}: {verdict}")
            self._refresh_status_cells_for_devices(succeeded_devices)
            summary = (f"Installed {len(succeeded_devices)} of {len(results)} update(s) via "
                       f"Windows Update, {len(succeeded_devices) - len(unconfirmed_lines)} "
                       f"confirmed by the version Windows now reports.")
            if unconfirmed_lines:
                summary += "\n\nNot confirmed:\n" + "\n".join(unconfirmed_lines)
            if failed_lines:
                summary += "\n\nNot installed:\n" + "\n".join(failed_lines)
            _dm.QMessageBox.information(self._widget, "Check All for Updates", summary)

        def on_error(err_str: str) -> None:
            if not _dm.widget_is_valid(self._widget):
                return
            if self._status_lbl:
                self._status_lbl.setText("Click Refresh to load drivers.")
            self._error_banner.set_error(f"Windows Update install failed unexpectedly: {err_str}")

        worker.signals.result.connect(on_result)
        worker.signals.error.connect(on_error)
        self._workers.append(worker)
        if self.app and getattr(self.app, "thread_pool", None) is not None:
            self.app.thread_pool.start(worker)
        else:
            _dm.QThreadPool.globalInstance().start(worker)

    def _bulk_install(self, found: list, mode: str) -> None:
        """found: (driver, provider, update) tuples, already confirmed
        admin and with ONE mode chosen for the whole batch. Sequential
        installs, one restore point per device (same as the single-device
        path). FULL installs run with allow_interactive_fallback=False --
        an inconclusive silent result is reported as skipped rather than
        popping up the vendor's installer window mid-batch; that device
        can be retried individually (which does allow the interactive
        fallback) from the context menu."""
        if self._status_lbl:
            self._status_lbl.setText(f"Installing {len(found)} update(s)...")
        if self._progress:
            self._progress.setRange(0, len(found))
            self._progress.setValue(0)
            self._progress.show()

        def do_bulk(worker):
            from modules.driver_manager.vendor_updates.rollback import snapshot_before_install
            results = []
            for i, (driver, provider, update) in enumerate(found):
                if worker.is_cancelled:
                    break
                download_result = _dm.vendor_pipeline.download_and_verify(
                    update, allowed_domains=provider.allowed_download_domains,
                    extra_headers=getattr(provider, "download_headers", None))
                if download_result.path is None:
                    results.append((driver, provider, update, None, None, None,
                                   download_result.reason))
                    worker.signals.progress.emit(i + 1)
                    continue
                token = snapshot_before_install(driver)
                try:
                    if mode == "full":
                        install_result = _dm.vendor_pipeline.install_full(
                            download_result.path, driver, provider,
                            allow_interactive_fallback=False)
                    else:
                        install_result = _dm.vendor_pipeline.install_light(
                            download_result.path, driver)
                finally:
                    try:
                        _dm.os.remove(download_result.path)
                    except OSError as exc:
                        _dm.logger.warning("driver_module: could not delete "
                                       "downloaded installer %s: %s",
                                       download_result.path, exc)
                fresh_version = self._reread_driver_version(driver) if install_result.ok else None
                results.append((driver, provider, update, install_result, token,
                               fresh_version, None))
                worker.signals.progress.emit(i + 1)
            return results

        worker = _dm.Worker(do_bulk)

        def on_progress(n: int) -> None:
            if self._progress:
                self._progress.setValue(n)

        def on_bulk_done(results) -> None:
            if self._progress:
                self._progress.hide()
            if not _dm.widget_is_valid(self._widget):
                return
            if self._status_lbl:
                self._status_lbl.setText("Click Refresh to load drivers.")
            succeeded = 0
            failed_lines = []
            unconfirmed_lines = []
            updated_devices = []
            for driver, provider, update, install_result, token, fresh_version, dl_reason in results:
                if install_result is None:
                    failed_lines.append(f"- {driver.device_name}: download failed -- {dl_reason}")
                    continue
                if not install_result.ok:
                    failed_lines.append(f"- {driver.device_name}: {install_result.reason}")
                    continue
                succeeded += 1
                confirmed, verdict = _dm._install_verdict(driver.version, fresh_version)
                if not confirmed:
                    unconfirmed_lines.append(f"- {driver.device_name}: {verdict}")
                if token and driver.device_id:
                    self._applied_update_tokens[driver.device_id] = token
                _dm.update_history.record_applied(
                    driver.device_id, driver.device_name, update.vendor,
                    update.latest_version, fresh_version, mode)
                updated_devices.append(driver)
            # One sorting-disabled batch, not one setItem() (and one
            # re-sort of the whole table) per device -- see
            # _refresh_status_cells_for_devices.
            self._refresh_status_cells_for_devices(updated_devices)
            if self._applied_update_tokens:
                self._refresh_undo_all_button_state()
            summary = (f"Installed {succeeded} of {len(results)} update(s), "
                       f"{succeeded - len(unconfirmed_lines)} confirmed by the "
                       f"version Windows now reports.")
            if unconfirmed_lines:
                summary += "\n\nNot confirmed:\n" + "\n".join(unconfirmed_lines)
            if failed_lines:
                summary += "\n\nNot installed:\n" + "\n".join(failed_lines)
            _dm.QMessageBox.information(self._widget, "Check All for Updates", summary)

        def on_bulk_error(err_str: str) -> None:
            if self._progress:
                self._progress.hide()
            if not _dm.widget_is_valid(self._widget):
                return
            if self._status_lbl:
                self._status_lbl.setText("Click Refresh to load drivers.")
            self._error_banner.set_error(f"Bulk install failed unexpectedly: {err_str}")

        worker.signals.progress.connect(on_progress)
        worker.signals.result.connect(on_bulk_done)
        worker.signals.error.connect(on_bulk_error)
        self._workers.append(worker)
        if self.app and getattr(self.app, "thread_pool", None) is not None:
            self.app.thread_pool.start(worker)
        else:
            _dm.QThreadPool.globalInstance().start(worker)

    def _can_undo_update(self, driver: _dm.DriverInfo) -> bool:
        return bool(driver.device_id) and driver.device_id in self._applied_update_tokens

    def _undo_this_update(self, driver: _dm.DriverInfo) -> None:
        token = self._applied_update_tokens.get(driver.device_id) if driver.device_id else None
        if not token:
            return
        confirm = _dm.QMessageBox.question(
            self._widget, "Undo This Update",
            f"Roll {driver.device_name} back to its previous driver "
            f"package ({token})?",
            _dm.QMessageBox.StandardButton.Yes | _dm.QMessageBox.StandardButton.No,
            _dm.QMessageBox.StandardButton.No)
        if confirm != _dm.QMessageBox.StandardButton.Yes:
            return
        if self._status_lbl:
            self._status_lbl.setText(f"Rolling back {driver.device_name}...")

        def do_undo(worker):
            result = _dm.rollback_one(token)
            now_inf = self._reread_driver_inf(driver) if result.ok else None
            return result, now_inf

        worker = _dm.Worker(do_undo)

        def on_result(payload) -> None:
            if not _dm.widget_is_valid(self._widget):
                return
            if self._status_lbl:
                self._status_lbl.setText("Click Refresh to load drivers.")
            result, now_inf = payload
            confirmed, verdict = _dm._rollback_verdict(token, now_inf) if result.ok else (False, "")
            if result.ok and not confirmed:
                # Keep the token: nothing was undone, and the row's undo
                # action must not vanish as if it had been.
                _dm.QMessageBox.warning(self._widget, "Undo This Update",
                                    f"{driver.device_name}: {verdict}.")
            elif result.ok:
                # Guarded, not a bare del: a concurrent "Undo All Updates
                # This Session" can finish first and clear the whole dict
                # (or, less exotically, this same row's undo can be
                # triggered twice before the first result lands -- nothing
                # in this module disables the action while a rollback is
                # in flight, only the enable check at menu-open time).
                # Either way the device_id can legitimately already be
                # gone by the time this result arrives; `del` on a missing
                # key raises KeyError, which is exactly the "raise instead
                # of handling cleanly" class of bug this plan has hit five
                # times already -- a rollback that genuinely succeeded must
                # not surface as an unhandled exception in a Qt slot.
                if driver.device_id in self._applied_update_tokens:
                    del self._applied_update_tokens[driver.device_id]
                _dm.QMessageBox.information(self._widget, "Undo This Update",
                                       f"{driver.device_name}: {verdict}.")
            else:
                self._error_banner.set_error(f"Could not roll back: {result.reason}")
            self._refresh_undo_all_button_state()

        def on_error(err_str: str) -> None:
            if not _dm.widget_is_valid(self._widget):
                return
            if self._status_lbl:
                self._status_lbl.setText("Click Refresh to load drivers.")
            self._error_banner.set_error(f"Rollback failed unexpectedly: {err_str}")

        worker.signals.result.connect(on_result)
        worker.signals.error.connect(on_error)
        self._workers.append(worker)
        if self.app and getattr(self.app, "thread_pool", None) is not None:
            self.app.thread_pool.start(worker)
        else:
            _dm.QThreadPool.globalInstance().start(worker)

    def _undo_all_updates_this_session(self) -> None:
        if not self._applied_update_tokens:
            return
        confirm = _dm.QMessageBox.question(
            self._widget, "Undo All Updates This Session",
            f"Roll back all {len(self._applied_update_tokens)} update(s) "
            f"applied this session?",
            _dm.QMessageBox.StandardButton.Yes | _dm.QMessageBox.StandardButton.No,
            _dm.QMessageBox.StandardButton.No)
        if confirm != _dm.QMessageBox.StandardButton.Yes:
            return
        # Keep the device_id <-> token pairing around so a partial failure
        # (Finding I2) can put back only the tokens whose rollback did NOT
        # succeed -- an unconditional .clear() silently discarded
        # still-retryable tokens with no way back through this UI.
        device_ids_and_tokens = list(self._applied_update_tokens.items())
        tokens = [t for _, t in device_ids_and_tokens]
        if self._status_lbl:
            self._status_lbl.setText(f"Rolling back {len(tokens)} update(s)...")

        by_id = {d.device_id: d for d in self._drivers_ref[0] if d.device_id}

        def do_undo_all(worker):
            results = _dm.bulk_rollback_all(tokens)
            verdicts = []
            for (device_id, token), result in zip(device_ids_and_tokens, results):
                if not result.ok:
                    verdicts.append((False, result.reason))
                    continue
                d = by_id.get(device_id)
                now_inf = self._reread_driver_inf(d) if d is not None else None
                verdicts.append(_dm._rollback_verdict(token, now_inf))
            return verdicts

        worker = _dm.Worker(do_undo_all)

        def on_result(verdicts) -> None:
            if not _dm.widget_is_valid(self._widget):
                return
            if self._status_lbl:
                self._status_lbl.setText("Click Refresh to load drivers.")
            succeeded = sum(1 for ok, _ in verdicts if ok)
            failures = [why for ok, why in verdicts if not ok]
            results = verdicts
            # Only drop the device_ids whose rollback was confirmed by the
            # driver the device uses now -- any other stays, retryable.
            for (device_id, _token), (ok, _why) in zip(device_ids_and_tokens, verdicts):
                if ok:
                    self._applied_update_tokens.pop(device_id, None)
            message = f"{succeeded} of {len(results)} rolled back successfully."
            if failures:
                message += "\n\nFailures:\n" + "\n".join(f"- {f}" for f in failures)
                message += "\n\nFailed rollbacks remain available to retry."
            _dm.QMessageBox.information(self._widget, "Undo All Updates This Session", message)
            self._refresh_undo_all_button_state()

        def on_error(err_str: str) -> None:
            if not _dm.widget_is_valid(self._widget):
                return
            if self._status_lbl:
                self._status_lbl.setText("Click Refresh to load drivers.")
            self._error_banner.set_error(f"Rollback failed unexpectedly: {err_str}")

        worker.signals.result.connect(on_result)
        worker.signals.error.connect(on_error)
        self._workers.append(worker)
        if self.app and getattr(self.app, "thread_pool", None) is not None:
            self.app.thread_pool.start(worker)
        else:
            _dm.QThreadPool.globalInstance().start(worker)

    def _refresh_undo_all_button_state(self) -> None:
        if self._undo_all_updates_btn:
            self._undo_all_updates_btn.setEnabled(bool(self._applied_update_tokens))


# At the END, not the top: driver_module imports this file, so importing
# this file FIRST would otherwise reach a half-initialised driver_module that
# has no mixin class yet (ImportError). `_dm` is only used at call time.
import modules.driver_manager.driver_module as _dm  # noqa: E402
