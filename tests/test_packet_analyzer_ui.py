"""UI & lifecycle tests for PacketAnalyzerModule."""
from __future__ import annotations

from modules.packet_analyzer.packet_analyzer_module import PacketAnalyzerModule


class _FakeConfig:
    def get(self, key, default=None):
        return default


class _FakeApp:
    config = _FakeConfig()
    thread_pool = None
    theme = None


def test_module_survives_teardown_without_widget(qapp):
    mod = PacketAnalyzerModule()
    mod.on_start(_FakeApp())
    mod.on_deactivate()
    mod.refresh_data()
    mod.on_stop()


def test_shell_loads_sample_filters_switches_theme_and_navigates(qapp):
    mod = PacketAnalyzerModule()
    mod.on_start(_FakeApp())
    shell = mod.create_widget()
    mod.on_activate()

    shell.load_sample_trace("all_in_one")
    total = len(shell.store)
    assert total > 50
    assert shell.packet_model.rowCount() == total

    # Apply a friendly shortcut filter
    shell.filter_bar.set_and_apply("errors")
    assert 0 < shell.packet_model.rowCount() < total

    # Clear filter
    shell.filter_bar.clear_filter()
    assert shell.packet_model.rowCount() == total

    # Theme switch works cleanly
    shell.set_theme("light")
    shell.set_theme("dark")

    # Search provider answers
    from core.search_provider import SearchQuery
    sp = mod.get_search_provider()
    assert len(sp.search(SearchQuery(text="dns"))) > 0

    mod.on_deactivate()
    mod.on_stop()
