"""Tests for System Health Audit Report Generator."""
from __future__ import annotations

from types import SimpleNamespace
from modules.system_health.report_generator import (
    render_health_report_html,
    render_health_report_markdown,
    write_health_report,
)


def test_render_health_report_html():
    findings = [
        SimpleNamespace(id="err1", severity="error", title="Corrupt Servicing",
                        detail="WinSxS pending XML locked", evidence="file exists at WinSxS", jump="System Health"),
        SimpleNamespace(id="warn1", severity="warning", title="Orphaned Task",
                        detail="Target exe missing", evidence="C:\\bin\\old.exe not found", jump="Scheduled Tasks"),
        SimpleNamespace(id="info1", severity="info", title="Hosts file clean",
                        detail="No hijacking entries", evidence="", jump=""),
    ]
    html = render_health_report_html(findings, {"hostname": "TEST-HOST"})
    assert "System Health Audit Report" in html
    assert "TEST-HOST" in html
    assert "Corrupt Servicing" in html
    assert "Orphaned Task" in html
    assert "Hosts file clean" in html
    assert "Remediate in: System Health" in html
    assert "Remediate in: Scheduled Tasks" in html


def test_render_health_report_html_empty():
    html = render_health_report_html([])
    assert "All System Health Checks Passed" in html


def test_render_health_report_markdown():
    findings = [
        SimpleNamespace(id="warn1", severity="warning", title="Driver Blocklist Outdated",
                        detail="Blocklist not refreshed", evidence="Reg value is 0", jump="Security Dashboard"),
    ]
    md = render_health_report_markdown(findings, {"hostname": "PROD-PC"})
    assert "# System Health Audit Report: PROD-PC" in md
    assert "**[WARNING] Driver Blocklist Outdated**" in md
    assert "Remediation target: Security Dashboard" in md


def test_write_health_report(tmp_path):
    path = write_health_report(str(tmp_path), "<html>Health Test</html>")
    assert path is not None
    assert "health-audit-" in path
    from pathlib import Path
    assert Path(path).read_text(encoding="utf-8") == "<html>Health Test</html>"


def test_render_health_report_html_with_trend_and_dismissed():
    findings = [
        SimpleNamespace(id="warn1", severity="warning", title="Orphaned Task",
                        detail="Target exe missing", evidence="", jump=""),
    ]
    html = render_health_report_html(
        findings,
        {"hostname": "TREND-PC"},
        score=90,
        trend=[15, 72, 90],
        dismissed_count=3,
    )
    assert "Score Trend: 15 → 72 → 90" in html
    assert "(3 dismissed)" in html


def test_render_health_report_html_omits_short_trend_and_zero_dismissed():
    html = render_health_report_html([], {"hostname": "CLEAN-PC"}, score=100, trend=[100], dismissed_count=0)
    assert "Score Trend:" not in html
    assert "dismissed" not in html


def test_render_health_report_markdown_with_trend_and_dismissed():
    findings = [
        SimpleNamespace(id="err1", severity="error", title="Corrupt Store",
                        detail="CBS error", evidence="", jump=""),
    ]
    md = render_health_report_markdown(
        findings,
        {"hostname": "TREND-PC"},
        score=85,
        trend=[15, 72, 90],
        dismissed_count=2,
    )
    assert "Score Trend: 15 → 72 → 90" in md
    assert "(2 dismissed)" in md


def test_render_health_report_markdown_omits_short_trend_and_zero_dismissed():
    md = render_health_report_markdown([], {"hostname": "CLEAN-PC"}, score=100, trend=[100], dismissed_count=0)
    assert "Score Trend:" not in md
    assert "dismissed" not in md
