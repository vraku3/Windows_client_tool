"""Shared PyInstaller Analysis() inputs for all three .spec files
(WinClientTool.spec, WinClientTool-console.spec, WinClientTool-portable.spec).

Kept as plain data here instead of copy-pasted into each spec so the three
builds' datas/hiddenimports lists can't silently drift out of sync — the
folder/console/portable builds are meant to differ only in EXE/COLLECT
packaging options, not in what gets analyzed and bundled.

Each .spec file adds itself to sys.path (spec files aren't run as part of a
package) before importing this module — see any of the three for the pattern.
"""
import os


def exclude_ambient_icu(analysis) -> None:
    """Use Windows' ICU for Qt instead of an unrelated DLL found on PATH.

    PyInstaller can collect ``icuuc.dll`` from an ambient tool installation
    (for example Poppler) while Qt's Windows build expects the OS copy.
    That unrelated DLL shadows System32 and makes QtWidgets fail with
    WinError 127 before the application can display its own error handling.
    """
    excluded = {"icuuc.dll", "icudt78.dll"}
    analysis.binaries = type(analysis.binaries)(
        entry for entry in analysis.binaries
        if os.path.basename(entry[0]).lower() not in excluded
    )


def normalize_pywin32_binaries(analysis) -> None:
    """Move pywin32 system DLLs (pythoncom, pywintypes) to the application root.

    PyInstaller's contrib hooks place pythoncomXX.dll and pywintypesXX.dll into
    the 'pywin32_system32' subfolder. In frozen mode, pywintypes checks sys.path
    (where sys._MEIPASS is the primary entry).

    IMPORTANT: Move rather than duplicate. Keeping a copy in BOTH root and
    'pywin32_system32' causes Windows to load two distinct instances of
    pywintypesXX.dll when a win32*.pyd extension loads one path and
    `import pywintypes` loads the other. That splits `PyWinExc_ApiError` into
    two unrelated exception classes, so `win32service.error is not pywintypes.error`
    and `except pywintypes.error:` silently fails to catch win32service errors
    (e.g. OpenService 1060 in Game Mode).
    """
    new_binaries = []
    seen = set()
    for dest, src, typ in analysis.binaries:
        dest_clean = dest.replace('/', '\\')
        if dest_clean.lower().startswith('pywin32_system32\\'):
            target = os.path.basename(dest_clean)
        else:
            target = dest
        key = target.replace('/', '\\').lower()
        if key not in seen:
            seen.add(key)
            new_binaries.append((target, src, typ))
    analysis.binaries = type(analysis.binaries)(new_binaries)


def get_main_script(project_root: str) -> str:
    return os.path.join(project_root, "src", "main.py")


def get_datas(project_root: str) -> list:
    return [
        (os.path.join(project_root, "config"), "config"),
        (os.path.join(project_root, "src", "ui", "styles"), "ui/styles"),
        (os.path.join(project_root, "src", "modules", "tweaks", "definitions"), "modules/tweaks/definitions"),
        # The Security Dashboard's baselines. JSON beside the catalog, loaded
        # by profile.py relative to its own __file__ -- so without this entry
        # the frozen build RUNS, the Baselines menu opens, and it says "No
        # baselines are installed". Same trap as the hidden imports below:
        # nothing looks broken, the feature is just quietly missing.
        (os.path.join(project_root, "src", "modules", "security_dashboard",
                      "catalog", "baselines"),
         "modules/security_dashboard/catalog/baselines"),
        # The cleanup scanner catalog: 461 of the ~540 scanners are DATA, not
        # code, and catalog.load_catalog() globs them from
        # `Path(__file__).parent / "definitions"`. Missing from this list
        # until 2026-09-03, so every frozen build since the catalog
        # conversion shipped with NONE of them -- the exe ran, the Cleanup
        # tabs opened, and they quietly offered only the ~80 hand-written
        # scanners. Third instance of the exact trap the two comments above
        # describe; tests/test_frozen_datas.py now walks the source for
        # __file__-relative data directories so there is not a fourth.
        (os.path.join(project_root, "src", "modules", "cleanup",
                      "cleanup_scanner", "definitions"),
         "modules/cleanup/cleanup_scanner/definitions"),
        (os.path.join(project_root, "src", "modules", "cleanup", "cleanup_scanner",
                      "definitions", "knowledge", "*.json"),
         "modules/cleanup/cleanup_scanner/definitions/knowledge"),
        # LibreHardwareMonitor (library only), loaded by
        # thermal_control/engine/lhm_bridge.py from _get_resource_dir()/vendor/lhm.
        # Without it the frozen Thermal Control silently falls back to GPU-only.
        (os.path.join(project_root, "vendor", "lhm"), "vendor/lhm"),
        # Bundled PawnIO driver installer so Thermal Control works out-of-the-box on any PC.
        (os.path.join(project_root, "vendor", "pawnio"), "vendor/pawnio"),
    ]


def read_version(project_root: str) -> str:
    """The application version, from the one file that holds it."""
    import re
    source = os.path.join(project_root, "src", "_version.py")
    with open(source, encoding="utf-8") as handle:
        match = re.search(r"__version__\s*=\s*[\"']([^\"']+)[\"']", handle.read())
    if not match:
        raise RuntimeError(f"no __version__ in {source}")
    return match.group(1)


def render_version_info(project_root: str) -> str:
    """version_info.txt.in with the real version filled in.

    Windows shows FileVersion/ProductVersion in the exe's Properties dialog
    and installers read them. Hand-maintaining that alongside
    src/_version.py meant three numbers agreeing by luck: the first release
    where one is bumped and the other forgotten ships an exe whose
    Properties disagree with its own About box.
    """
    version = read_version(project_root)
    template = os.path.join(project_root, "version_info.txt.in")
    with open(template, encoding="utf-8") as handle:
        text = handle.read()
    # Windows version resources are four-part; _version.py is three.
    return text.format(version=version,
                       version_tuple=", ".join(version.split(".") + ["0"]))


def write_version_info(project_root: str) -> str:
    """Render the resource next to the spec and return its path."""
    out = os.path.join(project_root, "version_info.txt")
    with open(out, "w", encoding="utf-8") as handle:
        handle.write(render_version_info(project_root))
    return out


HIDDEN_IMPORTS = [
    "modules.nav_pane.nav_pane_module",
    "modules.nav_pane.form",
    "modules.nav_pane.widgets",
    "modules.nav_pane.engine.model",
    "modules.nav_pane.engine.registry",
    "modules.nav_pane.engine.journal",
    "modules.nav_pane.engine.onedrive",
    "modules.nav_pane.engine.junction",
    "modules.nav_pane.engine.inspection",
    "modules.nav_pane.engine.transactions",
    "modules.nav_pane.engine.operations",
    "modules.nav_pane.engine.shell",
    "core.app_facts", "ui.app_facts", "modules.app_buster.engine.autodesk_info",
    "modules.quick_fix.browser_links",
    "modules.quick_fix.browser_links_card",
    "win32crypt",
    "core.system_paths",
    "core.limited_task",                    # imported inside winget_updater's retry
    "modules.updates.maintenance_notify",   # imported inside unattended_runner
    "modules.updates.task_health",
    "core.game_folders",
    "modules.cleanup.cleanup_scanner.knowledge",
    "modules.cleanup.cleanup_scanner.scan_snapshot",
    "modules.cleanup.cleanup_scanner.recommend",
    "modules.cleanup.cleanup_reports",
    "modules.cleanup.components.item_rows",
    "modules.cleanup.components.safety_delegate",
    "modules.cleanup.components.detail_pane",
    "modules.cleanup.components.charts",
    "modules.cleanup.components.kpi_tiles",
    "modules.cleanup.components.recommendations_panel",
    "modules.game_mode.engine.optimise",
    "modules.game_mode.engine.space",
    "modules.game_mode.engine.app_usage",
    "modules.game_mode.optimise_tab",
    "modules.cleanup.cleanup_scanner.discover",
    "modules.cleanup.tabs._discover_tab",
    "modules.cleanup.tabs._duplicates_tab",
    "modules.cleanup.tabs._duplicates_model",
    "modules.cleanup.duplicates",
    "modules.cleanup.duplicates.models",
    "modules.cleanup.duplicates.enumerate",
    "modules.cleanup.duplicates.finder",
    "modules.cleanup.duplicates.hash_cache",
    "modules.cleanup.duplicates.actions",
    "modules.cleanup.duplicates.reports",
    "modules.cleanup.tabs._history_tab",
    "modules.cleanup.components.drive_summary_bar",
    "modules.cleanup.cleanup_scanner.deleter",
    "modules.cleanup.cleanup_scanner.lock_owners",
    "PyQt6", "PyQt6.QtCore", "PyQt6.QtWidgets", "PyQt6.QtGui",
    "pywin32", "pywin32_bootstrap",
    "win32api", "win32con", "win32gui", "win32process", "win32service", "win32evtlog",
    "win32com", "win32com.client",
    # pywin32 imports this lazily to convert COM dates (a scheduled task's
    # LastRunTime); without it the frozen Startup tab listed no tasks.
    "win32timezone",
    # TreeSize. All of these are imported lazily, inside functions, and
    # win32com.shell is loaded dynamically by pywin32 -- PyInstaller finds
    # none of them by static analysis. Without them the frozen build still
    # RUNS, which is the trap: IFileOperation silently drops to the ctypes
    # fallback (no per-item errors), the remote targets report themselves
    # unavailable, owners come back blank, and the Excel and PDF exports
    # vanish from the menu. Nothing looks broken; things are just quietly
    # missing.
    "win32com.server", "win32com.server.util", "win32com.server.policy",
    "win32com.shell", "win32com.shell.shell", "win32com.shell.shellcon",
    "pythoncom", "pywintypes", "win32security",
    # The Dashboard's GPU panel. Imported inside GpuSampler._open(), so
    # static analysis never sees it, and the failure is the quiet kind
    # this list exists for: the panel opens, logs "win32pdh is
    # unavailable", and shows a GPU that is doing nothing at all.
    "win32pdh",
    # Process Explorer's System Information window, imported inside the
    # toolbar handler so the pane does not drag the performance and GPU
    # engines in at startup. Frozen without it, the button raises.
    "ui.system_information",
    # The menu bar's force-shutdown/restart/Safe-Mode buttons, imported
    # inside MainWindow._setup_menus() — every startup, not a lazy handler,
    # but still a function-scoped import this project's PyInstaller analysis
    # does not follow. Frozen without it, the app fails at MainWindow
    # construction, not quietly: this one is worth catching in review, not
    # discovering after a build.
    "ui.power_actions",
    # Composite children. A CompositeModule imports its children inside
    # __init__ so a host module's import does not drag four panes' worth of
    # Qt in at startup. main.py therefore names only the hosts, and these are
    # reachable only through those function-level imports. Listed explicitly
    # for the same reason as the TreeSize block above: if PyInstaller misses
    # one, the frozen build still runs and the tab is simply not there.
    "modules.store_apps.store_apps_module",
    "modules.app_buster.app_buster_module",
    "modules.app_buster.app_list",
    "modules.app_buster.dialogs",
    "modules.app_buster.search_provider",
    "modules.app_buster.engine.model",
    "modules.app_buster.engine.windows_apps",
    "modules.app_buster.engine.desktop_apps",
    "modules.app_buster.engine.orphans",
    "modules.app_buster.engine.recommend",
    "modules.app_buster.engine.views",
    "modules.app_buster.engine.extras",
    "modules.app_buster.engine.scan",
    "modules.app_buster.engine.actions",
    # System Management's three children -- previously imported directly at
    # main.py's top level (so PyInstaller's static analysis found them for
    # free), now reachable only through SystemManagementModule.__init__'s
    # function-scoped imports, same trap as every other entry in this block.
    "modules.scheduled_tasks.tasks_module",
    "modules.services_manager.services_module",
    "modules.windows_features.features_module",
    # Debloat module's lazily-imported tabs and helpers, hidden from static
    # analysis by function-scoped imports like the children listed above.
    "modules.debloat.run_all_tab",
    "modules.debloat.debloat_presets",
    "modules.debloat.debloat_history",
    "modules.boot_analyzer.boot_analyzer_module",
    "modules.power_boot.power_module",
    "modules.wifi_analyzer.wifi_module",
    "modules.hosts_editor.hosts_editor_module",
    "modules.network_extras.net_extras_module",
    # Network Diagnostics' two newest children -- previously imported
    # directly at main.py's top level, now reachable only through
    # NetworkDiagnosticsModule.__init__'s function-scoped imports, same trap
    # as System Management's three entries above (Management + Network
    # consolidation, part 2).
    "modules.shared_resources.shares_module",
    "modules.remote_tools.remote_module",
    "modules.event_viewer.event_viewer_module",
    "modules.timeline.timeline_module",
    "modules.cbs_log.cbs_module",
    "modules.dism_log.dism_module",
    "modules.windows_update.wu_module",
    "modules.reliability.reliability_module",
    "modules.crash_dumps.crash_dump_module",
    # Group Policy. The pane imports these four inside its button handlers,
    # so a pane that is only ever read does not drag two dialogs and the
    # snapshot machinery in with it. Same trap once more: without them the
    # frozen build opens the pane and reports policy perfectly well, and
    # Snapshot, Compare and Refresh Policy raise ImportError the moment
    # someone clicks them.
    "modules.gpresult.rsop_snapshot",
    "modules.gpresult.snapshot_dialog",
    "modules.gpresult.gpupdate",
    "modules.gpresult.gpupdate_dialog",
    # Log Viewer. The module imports these two dialogs inside button handlers,
    # so a log that is only being read does not drag the error lookup and
    # highlight editor in. Without them the frozen build opens the log and
    # filters it perfectly well, and Error Lookup and Highlight Rules raise
    # ImportError the moment someone clicks them.
    "modules.log_viewer.error_lookup_dialog",
    "modules.log_viewer.highlight_dialog",
    # Both reached only from the "Message colours..." button handler, so
    # the frozen build runs fine until someone clicks it.
    "modules.log_viewer.match_colour_dialog",
    "modules.log_viewer.match_colours",
    # Driver Manager. Both imported lazily inside DriverModule method
    # bodies -- driver_detail_dialog from the double-click/Details...
    # handler, driver_baselines from the Snapshots menu's Save/Diff
    # actions -- so PyInstaller's static analysis misses them the same
    # way it misses GPResult's and Log Viewer's dialogs above. Frozen
    # without them, Driver Manager opens and reads drivers perfectly
    # well, and Details/Save Baseline/Diff Against raise ImportError the
    # moment someone clicks them.
    "modules.driver_manager.driver_detail_dialog",
    "modules.driver_manager.driver_baselines",
    # Imported inside the double-click handler for a grouped row.
    "modules.driver_manager.driver_instances_dialog",
    # Imported inside DashboardModule.__init__, so PyInstaller's static
    # analysis can miss them and the tabs would be silently absent.
    "modules.dashboard.details_module",
    "modules.dashboard.processes_module",
    "modules.dashboard.performance_module",
    "modules.dashboard.performance_tab",
    "ui.perf_graph",
    "core.shell_launch",          # imported lazily by Duplicates' Open (unelevated launch)
    "core.procengine.cpuinfo",
    "core.procengine.meminfo",
    "modules.dashboard.processes_tab",
    "core.procengine.grouping",
    "modules.dashboard.details_tab",
    "modules.dashboard.details_model",
    "modules.dashboard.process_menu",
    "core.procengine.ntquery",
    "core.procengine.rates",
    "core.procengine.details",
    "core.procengine.snapshot",
    "core.procengine.columns",
    "core.procengine.actions",
    "core.procengine.signatures",
    "core.procengine.users",
    "modules.dashboard.users_tab",
    "modules.dashboard.users_module",
    "core.procengine.usage",
    "modules.dashboard.app_history_tab",
    "modules.dashboard.app_history_module",
    "modules.dashboard.startup_module",
    "modules.dashboard.startup_tab",
    "modules.dashboard.services_module",
    "modules.dashboard.services_tab",
    "modules.services_manager.service_view",
    "modules.dashboard.sessions",
    "modules.dashboard.process_view",
    "modules.dashboard.overview_health",
    "modules.dashboard.overview_widgets",
    "modules.dashboard.tab_base",
    "modules.dashboard.connections",
    "modules.dashboard.connections_tab",
    "modules.dashboard.sysinfo",
    "modules.dashboard.sysinfo_tab",
    "modules.dashboard.installed_apps",
    "modules.dashboard.installed_apps_tab",
    "modules.dashboard.folder_sizes",
    "modules.dashboard.disk_space_tab",
    "modules.dashboard.topology",
    "modules.dashboard.power",
    "modules.dashboard.power_tab",
    "modules.dashboard.recycle_watch",
    "modules.dashboard.benchmarks",
    "modules.dashboard.benchmarks_tab",
    "modules.dashboard.flight_recorder",
    "modules.dashboard.flight_sources",
    "modules.game_mode.game_mode_module",
    "modules.game_mode.engine.advice",
    "modules.game_mode.engine.catalog",
    "modules.game_mode.engine.journal",
    "modules.game_mode.engine.session",
    "modules.game_mode.engine.shell_launch",
    "modules.game_mode.engine.system",
    "modules.game_mode.engine.session_history",
    "modules.game_mode.engine.preflight",
    "modules.game_mode.history_tab",
    "modules.game_mode.wave_metrics_tab",
    "modules.game_mode.telemetry",
    "core.resource_tracker",
    "core.operation_lock",
    "modules.updates.operation_guard",
    "modules.updates.scan_timestamps",
    "modules.updates.activity_ledger",
    "modules.updates.activity_widget",
    "modules.updates.exclusions_ui",
    "modules.updates.run_checkpoint",
    "modules.updates.reboot_reconcile",
    "modules.updates.reboot_preflight",
    "modules.updates.history_model",
    "modules.updates.history_dialog",
    "modules.updates.wu_details_dialog",
    "modules.updates.update_policy",
    "modules.updates.update_ownership",
    "modules.updates.scan_history",
    "modules.updates.wu_categories",
    "modules.thermal_control.thermal_module",
    "modules.thermal_control.thermal_service",
    "modules.thermal_control.curve_editor",
    "modules.thermal_control.fan_groups_bar",
    "modules.thermal_control.engine.model",
    "modules.thermal_control.engine.gpu_kmt",
    "modules.thermal_control.engine.nvml",
    "modules.thermal_control.engine.lhm_bridge",
    "core.memory_standby",
    "core.wmi_cache",
    "modules.hardware_inventory.pcie_nvme_auditor",
    "modules.security_hub.security_hub_module",
    "modules.hardware_hub.hardware_hub_module",
    "modules.utilities_hub.utilities_hub_module",
    "modules.thermal_control.engine.curves",
    "modules.thermal_control.engine.controller",
    "modules.thermal_control.engine.view",
    "modules.thermal_control.engine.adlx",
    "pythonnet",
    "clr_loader",
    "clr",
    "modules.dashboard.flight_tab",
    "modules.dashboard.pdh_util",
    "modules.dashboard.net_trace",
    "modules.network_diagnostics.network_health_module",
    "modules.network_diagnostics.gaming_latency",
    "modules.network_diagnostics.gaming_network_module",
    "modules.network_diagnostics.dns_privacy",
    "modules.network_diagnostics.dns_privacy_module",
    "modules.network_diagnostics.nic_stack",
    "modules.network_diagnostics.nic_stack_module",
    "modules.network_diagnostics.lan_utilities",
    "modules.network_diagnostics.lan_utilities_module",
    "modules.network_diagnostics.socket_forensics",
    "modules.network_diagnostics.socket_forensics_module",
    "modules.network_diagnostics.route_pro",
    "modules.network_diagnostics.hub_status_bar",
    "modules.network_diagnostics.route_sim_dialog",
    "modules.hosts_editor.hosts_blocklists",
    "modules.shared_resources.smb_actions",
    "modules.wifi_analyzer.wifi_pro_tools",
    "modules.network_diagnostics.route_table",
    "modules.network_diagnostics.network_health",
    "modules.network_diagnostics.dns_client",
    "modules.network_diagnostics.network_fixes",
    "modules.network_diagnostics.ping_stats",
    "modules.network_diagnostics.socket_analytics",
    "modules.env_vars.effective_env",
    "modules.env_vars.path_analysis",
    "modules.env_vars.env_ops",
    "modules.local_users.accounts",
    "modules.certificate_viewer.cert_findings",
    "modules.registry_explorer.registry_scan",
    "modules.firewall_rules.firewall_audit",
    "modules.shared_resources.share_audit",
    "modules.remote_tools.remote_audit",
    "modules.remote_tools.remote_actions",
    "modules.remote_tools.sessions_audit",
    "modules.remote_tools.sessions_tab",
    "modules.remote_tools.rdp_manager",
    "modules.remote_tools.rdp_pro_tab",
    "modules.remote_tools.ssh_manager",
    "modules.remote_tools.ssh_shell_tab",
    "modules.remote_tools.lan_discovery",
    "modules.remote_tools.lan_discovery_tab",
    "modules.remote_tools.wol_manager",
    "modules.remote_tools.wol_pro_tab",
    "modules.hosts_editor.hosts_analysis",
    "modules.hosts_editor.hosts_file",
    "modules.hosts_editor.hosts_dns_check",
    "modules.startup_manager.persistence",
    "modules.startup_manager.trust",
    "modules.startup_manager.unified_tab",
    "modules.boot_analyzer.boot_history",
    "modules.boot_analyzer.boot_history_view",
    "modules.scheduled_tasks.task_view",
    "modules.scheduled_tasks.task_actions",
    "modules.services_manager.service_audit",
    "modules.system_health.health_checks",
    "core.servicing_summary",
    "core.diag_knowledge",
    "modules.event_viewer.event_query",
    "modules.event_viewer.event_detail",
    "modules.event_viewer.event_analysis",
    "modules.crash_dumps.dump_parser",
    "modules.reliability.reliability_analysis",
    "modules.windows_update.wu_analysis",
    "modules.hardware_inventory.device_reader",
    "modules.hardware_inventory.asset_parse",
    "modules.hardware_inventory.asset_reader",
    "modules.hardware_inventory.hardware_tabs",
    "modules.disk_health.disk_reader",
    "modules.disk_health.smart_reader",
    "modules.restore_manager.restore_analysis",
    "modules.software_inventory.software_reader",
    "modules.software_inventory.software_analysis",
    "modules.system_report.report_sections",
    "core.stability",
    "core.diagnostic_bridge",
    "modules.updates.patch_status",
    "modules.system_health.findings",
    "modules.system_health.report_generator",
    "core.wu_error_codes",
    "modules.disk_health.physical_disks",
    "ui.table_items",
    "ui.dialog_enhancer",
    "core.audio_switch",
    "ui.audio_outputs_dialog",
    "etw", "etw.etw", "etw.common", "etw.evntrace", "etw.evntcons", "etw.evntprov",
    "etw.tdh", "etw.wmistr", "etw.in6addr",
    "modules.dashboard.energy",
    "modules.dashboard.energy_tab",
    "modules.dashboard.timeline_tab",
    "core.timeline",
    "modules.dashboard.thermal",
    "modules.dashboard.thermal_tab",
    "modules.process_explorer.process_explorer_module",
    # The Security view imports both engines inside its read, on a thread.
    "modules.process_explorer.lower_pane.security_view",
    "core.procengine.tokeninfo",
    "core.procengine.mitigations",
    # PerfMon is a Dashboard tab (imported inside DashboardModule.__init__),
    # so PyInstaller's static analysis would otherwise drop it.
    "modules.perfmon.perfmon_module",
    "modules.perfmon.perfmon_collector",
    "modules.perfmon.perfmon_charts",
    "modules.perfmon.perfmon_alerts",
    "modules.perfmon.perfmon_search_provider",
    # The Security Dashboard's elevated helper. main.py imports it inside
    # main(), so that the ordinary GUI start does not pay for it, which means
    # PyInstaller cannot see it. The trap here is worse than a missing tab:
    # the frozen build launches its own exe with --apply-security-batch to get
    # a single UAC prompt, and without this the ELEVATED child is the process
    # that dies with ImportError — after the user has granted the prompt, in a
    # window they cannot read, having written no result file. The pane would
    # correctly report the outcome as unknown, forever.
    "modules.security_dashboard.elevated_helper",
    # Audit & Logging (2026-10-15): the category module and the two Qt-free
    # engines it reads through. `load_catalog()` imports the catalog modules
    # inside a function, so name them here rather than trusting the analyser.
    "modules.security_dashboard.catalog.audit_logging",
    "modules.security_dashboard.log_readiness",
    "modules.security_dashboard.audit_policy",
    # Attack Surface Reduction per-rule model (2026-10-15), imported at the
    # top of catalog/defender.py.
    "modules.security_dashboard.asr_rules",
    # Imported inside a function in all five of its consumers — Hardware
    # Info, Reliability, Security Dashboard, Services and System Report —
    # every one of them behind a `try:` that degrades silently. Same trap as
    # the TreeSize block above: miss it and the build still runs, with five
    # panes quietly empty and the Security Dashboard scoring a TPM it could
    # not read as absent.
    "wmi",
    # ScriptsModule (a CompositeModule) imports FileForensicsModule lazily
    # inside __init__, per the composite-hosting convention -- the frozen
    # build runs fine until someone opens the Scripts tab.
    "modules.file_forensics.file_forensics_module",
    "modules.stress_test",
    "modules.stress_test.engine",
    "modules.stress_test.engine.cpu_load",
    "modules.stress_test.engine.ram_test",
    "modules.stress_test.engine.safety",
    "modules.stress_test.engine.sensors",
    "modules.stress_test.engine.session",
    "modules.stress_test.engine.report",
    "modules.stress_test.stress_module",
    "modules.stress_test.stress_tab",
    "modules.stress_test.stress_charts",
    # Script Library (2026-10-16): imported inside ScriptsModule.__init__.
    "modules.scripts_hub.library_module",
    "modules.scripts_hub.library",
    "modules.scripts_hub.support_bundle",
    "modules.scripts_hub.output_style",
    "modules.scripts_hub.console_style",
    "modules.scripts_hub.console_dialog",
    # Imported inside the pane's button handlers.
    "modules.scripts_hub.modules_catalog",
    "modules.scripts_hub.modules_dialog",
    # The catalogs are imported inside library.built_in().
    "modules.scripts_hub.catalog",
    "modules.scripts_hub.catalog._base",
    "modules.scripts_hub.catalog.deep_system_perf",
    "modules.scripts_hub.catalog.deep_security_persistence",
    "modules.scripts_hub.catalog.deep_hardware_firmware",
    "modules.scripts_hub.catalog.deep_ad_identity",
    "modules.scripts_hub.catalog.deep_storage_vss",
    "modules.scripts_hub.catalog.deep_network_dns",
    "modules.scripts_hub.catalog.deep_servicing_cbs",
    "modules.scripts_hub.catalog.deep_crash_postmortem",
    "modules.scripts_hub.catalog.deep_printing",
    "modules.scripts_hub.catalog.deep_server_infra",
    "modules.scripts_hub.catalog.deep_client_profile_boot_gdi",
    "modules.scripts_hub.catalog.deep_client_gaming_power",
    "modules.scripts_hub.catalog.deep_client_media_gpu",
    "modules.scripts_hub.catalog.deep_client_cpu_kernel",
    "modules.scripts_hub.catalog.deep_client_hw_storage",
    # Incident Triage (2026-10-15), imported at the top of security_module.
    "modules.security_dashboard.triage_tab",
    "modules.security_dashboard.incident_triage",
    # Packet Analyzer (2026-12-01), Wireshark-class capture & diagnostics module.
    "modules.packet_analyzer",
    "modules.packet_analyzer.packet_analyzer_module",
    "modules.packet_analyzer.store",
    "modules.packet_analyzer.store.models",
    "modules.packet_analyzer.store.color_rules",
    "modules.packet_analyzer.store.resolvers",
    "modules.packet_analyzer.store.packet_store",
    "modules.packet_analyzer.capture",
    "modules.packet_analyzer.capture.base",
    "modules.packet_analyzer.capture.pcap_io",
    "modules.packet_analyzer.capture.process_mapper",
    "modules.packet_analyzer.capture.interfaces",
    "modules.packet_analyzer.capture.backends",
    "modules.packet_analyzer.dissect",
    "modules.packet_analyzer.dissect.l2_l3",
    "modules.packet_analyzer.dissect.l4",
    "modules.packet_analyzer.dissect.l7",
    "modules.packet_analyzer.dissect.tshark_bridge",
    "modules.packet_analyzer.dissect.plain_english",
    "modules.packet_analyzer.dissect.registry",
    "modules.packet_analyzer.filters",
    "modules.packet_analyzer.filters.catalog",
    "modules.packet_analyzer.filters.engine",
    "modules.packet_analyzer.analysis",
    "modules.packet_analyzer.analysis.expert",
    "modules.packet_analyzer.analysis.streams",
    "modules.packet_analyzer.analysis.stats",
    "modules.packet_analyzer.examples",
    "modules.packet_analyzer.examples.generator",
    "modules.packet_analyzer.export",
    "modules.packet_analyzer.export.exporters",
    "modules.packet_analyzer.ui",
    "modules.packet_analyzer.ui.palette",
    "modules.packet_analyzer.ui.packet_model",
    "modules.packet_analyzer.ui.hex_view",
    "modules.packet_analyzer.ui.protocol_tree",
    "modules.packet_analyzer.ui.summary_banner",
    "modules.packet_analyzer.ui.filter_bar",
    "modules.packet_analyzer.ui.toolbar",
    "modules.packet_analyzer.ui.packet_list_view",
    "modules.packet_analyzer.ui.findings_tab",
    "modules.packet_analyzer.ui.streams_tab",
    "modules.packet_analyzer.ui.stats_tab",
    "modules.packet_analyzer.ui.examples_tab",
    "modules.packet_analyzer.ui.shell",
    "modules.shared_volume",
    "modules.shared_volume.audio_engine",
    "modules.shared_volume.hotkey_service",
    "modules.shared_volume.osd_overlay",
    "modules.shared_volume.shared_volume_module",
    "core.curated_themes",
    "ui.theme_studio_dialog",
    "httpx", "paramiko",
    "openpyxl", "reportlab",
    "PIL", "PIL._imaging",
    "requests", "urllib3", "charset_normalizer", "idna",
]
