"""PacketAnalyzerModule — Wireshark-class packet capture and diagnostics plugin."""
from __future__ import annotations

from datetime import datetime
import logging
from typing import Optional

from PyQt6.QtWidgets import QWidget

from core.base_module import BaseModule
from core.module_groups import ModuleGroup
from core.search_provider import FilterField, SearchProvider, SearchQuery, SearchResult
from core.widget_life import widget_is_valid
from modules.packet_analyzer.filters.catalog import COMMON_TRACE_PRESETS, SHORTCUT_MACROS
from modules.packet_analyzer.ui.shell import PacketAnalyzerShell

logger = logging.getLogger(__name__)


class PacketSearchProvider(SearchProvider):
    """Exposes built-in packet filters & loaded findings to WinClientTool's global search."""

    module_name = "Packet Analyzer"

    def __init__(self) -> None:
        self._shell: Optional[PacketAnalyzerShell] = None

    def attach(self, shell: PacketAnalyzerShell) -> None:
        self._shell = shell

    def get_filterable_fields(self) -> list[FilterField]:
        return [
            FilterField(name="category", label="Category", values=["Packet Filter", "Packet Shortcut"]),
        ]

    def search(self, query: SearchQuery) -> list[SearchResult]:
        q = (query.text or "").strip().lower()
        if not q:
            return []
        now = datetime.now()
        results: list[SearchResult] = []
        for preset in COMMON_TRACE_PRESETS:
            if q in preset.name.lower() or q in preset.description.lower() or q in preset.expression.lower():
                results.append(
                    SearchResult(
                        timestamp=now,
                        source="Packet Analyzer",
                        type="Packet Filter",
                        summary=f"{preset.name}: {preset.description}",
                        detail=preset.expression,
                        relevance=1.0,
                    )
                )
        for sc in SHORTCUT_MACROS:
            if q in sc.name.lower() or q in sc.description.lower():
                results.append(
                    SearchResult(
                        timestamp=now,
                        source="Packet Analyzer",
                        type="Packet Shortcut",
                        summary=f"{sc.name}: {sc.description}",
                        detail=sc.canonical,
                        relevance=0.9,
                    )
                )
        return results[:15]


class PacketAnalyzerModule(BaseModule):
    """Standalone Wireshark-class Packet Analyzer under ModuleGroup.TOOLS."""

    name = "Packet Analyzer"
    icon = "📡"
    description = "Live packet capture, PCAP/PCAPNG inspection, simpler filters with autocomplete, color coding, and plain-English findings"
    group = ModuleGroup.TOOLS
    requires_admin = False

    def __init__(self) -> None:
        super().__init__()
        self._app = None
        self._shell: Optional[PacketAnalyzerShell] = None
        self._loaded = False
        self._search_provider = PacketSearchProvider()

    def get_search_provider(self) -> SearchProvider:
        return self._search_provider

    def on_start(self, app) -> None:
        self._app = app
        theme_mgr = getattr(app, "theme", None)
        if theme_mgr is not None and hasattr(theme_mgr, "theme_changed"):
            theme_mgr.theme_changed.connect(self._on_theme_changed)

    def create_widget(self) -> QWidget:
        theme = "dark"
        if self._app is not None and getattr(self._app, "config", None) is not None:
            theme = self._app.config.get("app.theme", "dark") or "dark"
        self._shell = PacketAnalyzerShell(theme=theme)
        if self._app is not None and getattr(self._app, "thread_pool", None) is not None:
            self._shell.set_thread_pool(self._app.thread_pool)
        self._search_provider.attach(self._shell)
        # Qt's own table corner and tab-scroll buttons get their generic tips.
        from ui.help import pane_help
        pane_help.apply(self._shell)
        return self._shell

    def on_activate(self) -> None:
        if self._shell is None or not widget_is_valid(self._shell):
            return
        if not self._loaded:
            self._loaded = True
            self._shell.probe_environment()

    def on_deactivate(self) -> None:
        if self._shell is not None and widget_is_valid(self._shell):
            self._shell.filter_bar.hide_popup()
            self._shell.stop_live_capture()

    def on_stop(self) -> None:
        if self._shell is not None and widget_is_valid(self._shell):
            self._shell.shutdown()
        self.cancel_all_workers()

    def open_capture_file(self, path: str) -> None:
        """Open a .pcap/.pcapng file programmatically (e.g. from --open-pcap CLI flag)."""
        if self._shell is not None and widget_is_valid(self._shell):
            self._shell.open_capture_file(path)

    def _on_theme_changed(self, new_theme: str) -> None:
        if self._shell is not None and widget_is_valid(self._shell):
            self._shell.set_theme(new_theme)
