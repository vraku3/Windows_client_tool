"""System Health's own history log -- mirrors updates/history_writer.py's
shape (a capped JSON array), a separate file since this module's entries
don't fit Update Center's own {ts, freed, updates, wg} shape.
"""
import json
import os

from modules.system_health.history import (
    append_run,
    get_score_trend,
    load_history,
    MAX_ENTRIES,
    save_findings_snapshot,
)


def test_load_history_on_a_fresh_install_returns_empty_list(tmp_path):
    assert load_history(str(tmp_path)) == []


def test_append_run_then_load_round_trips(tmp_path):
    append_run(str(tmp_path), action="scan_health", command="dism /Online /Cleanup-Image /ScanHealth",
              returncode=0, findings_count=0)

    history = load_history(str(tmp_path))

    assert len(history) == 1
    assert history[0]["action"] == "scan_health"
    assert history[0]["returncode"] == 0
    assert "ts" in history[0]


def test_history_is_capped_at_max_entries(tmp_path):
    for i in range(MAX_ENTRIES + 10):
        append_run(str(tmp_path), action="findings_refresh", command="", returncode=0, findings_count=i)

    history = load_history(str(tmp_path))

    assert len(history) == MAX_ENTRIES
    # Oldest entries are dropped, newest kept.
    assert history[-1]["findings_count"] == MAX_ENTRIES + 9


def test_load_history_on_corrupt_json_returns_empty_list_not_a_crash(tmp_path):
    health_dir = os.path.join(str(tmp_path), "system_health")
    os.makedirs(health_dir)
    with open(os.path.join(health_dir, "history.json"), "w") as f:
        f.write("{not valid json")

    assert load_history(str(tmp_path)) == []


def test_get_score_trend_missing_empty_and_corrupt(tmp_path):
    missing = tmp_path / "missing_findings.json"
    assert get_score_trend(str(missing)) == []

    empty = tmp_path / "empty_findings.json"
    empty.write_text("[]", encoding="utf-8")
    assert get_score_trend(str(empty)) == []

    corrupt = tmp_path / "corrupt_findings.json"
    corrupt.write_text("{corrupt", encoding="utf-8")
    assert get_score_trend(str(corrupt)) == []


def test_get_score_trend_returns_chronological_scores(tmp_path):
    path = str(tmp_path / "findings_history.json")
    save_findings_snapshot([{"id": f"e{i}", "severity": "error"} for i in range(6)], path=path)  # 10
    save_findings_snapshot([{"id": "w1", "severity": "warning"}, {"id": "w2", "severity": "warning"}], path=path)  # 90
    save_findings_snapshot([], path=path)  # 100

    assert get_score_trend(path) == [10, 90, 100]


def test_get_score_trend_respects_limit(tmp_path):
    path = str(tmp_path / "findings_history.json")
    # Scores: 100, 95, 90, 85, 80, 75, 70
    for warn_count in range(7):
        findings = [{"id": f"w{i}", "severity": "warning"} for i in range(warn_count)]
        save_findings_snapshot(findings, path=path)

    assert get_score_trend(path, limit=3) == [80, 75, 70]
    assert get_score_trend(path, limit=5) == [90, 85, 80, 75, 70]
    assert get_score_trend(path, limit=0) == []
