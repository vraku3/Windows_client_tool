"""core.startup_timing: phases, per-module times, the saved history."""
from __future__ import annotations

import json

import pytest

from core import startup_timing as st


@pytest.fixture(autouse=True)
def clean(monkeypatch):
    st.reset()
    monkeypatch.setattr(st, "process_started_at", lambda: None)
    yield
    monkeypatch.undo()
    st.reset()


def _clock(monkeypatch, times):
    it = iter(times)
    monkeypatch.setattr(st.time, "time", lambda: next(it))


def test_phases_are_the_gaps_between_marks(monkeypatch):
    _clock(monkeypatch, [100.0, 101.5, 102.0])
    st.reset()                     # t0 = 100
    st.mark("imports")             # 101.5
    st.mark("window")              # 102.0
    data = st.summary()
    assert data["phases"] == [["imports", 1.5], ["window", 0.5]]
    assert data["total_s"] == 2.0


def test_time_before_python_code_is_its_own_phase(monkeypatch):
    _clock(monkeypatch, [100.0, 101.0])
    st.reset()
    st.mark("imports")
    data = st.summary(process_start=97.0)
    assert data["phases"][0] == ["before Python code", 3.0]
    assert data["total_s"] == 4.0


def test_slowest_modules_are_ranked(monkeypatch):
    ticks = iter([0.0, 0.2, 0.0, 1.0, 0.0, 0.5])
    monkeypatch.setattr(st.time, "perf_counter", lambda: next(ticks))
    for name in ("A", "B", "C"):
        with st.timed("import", name):
            pass
    assert [n for n, _s in st.slowest("import", 2)] == ["B", "C"]


def test_an_exception_inside_timed_is_still_timed():
    with pytest.raises(RuntimeError):
        with st.timed("on_start", "Broken"):
            raise RuntimeError("x")
    assert "Broken" in dict(st.slowest("on_start"))


def test_finish_logs_once_and_keeps_the_newest_runs(tmp_path, caplog, monkeypatch):
    monkeypatch.setattr(st, "KEEP", 3)
    path = tmp_path / st.FILE_NAME
    path.write_text(json.dumps([{"total_s": i} for i in range(5)]), encoding="utf-8")
    st.mark("imports")
    with caplog.at_level("INFO", logger="startup"):
        first = st.finish(str(tmp_path))
        assert st.finish(str(tmp_path)) is None          # second call: nothing
    assert caplog.text.count("Startup ") == 1
    runs = json.loads(path.read_text(encoding="utf-8"))
    assert len(runs) == 3 and runs[-1]["total_s"] == first["total_s"]
    assert [r["total_s"] for r in runs[:2]] == [3, 4]


def test_a_corrupt_history_is_replaced_not_fatal(tmp_path):
    path = tmp_path / st.FILE_NAME
    path.write_text("{not json", encoding="utf-8")
    st.mark("imports")
    st.finish(str(tmp_path))
    assert len(json.loads(path.read_text(encoding="utf-8"))) == 1


def test_format_line_names_phases_and_slowest():
    line = st.format_line({
        "total_s": 3.2, "phases": [["imports", 1.0], ["window", 2.2]],
        "slowest_import": [["CleanupModule", 0.9]], "slowest_on_start": [],
    })
    assert line == "Startup 3.20s (imports 1.00s, window 2.20s); slowest imports: CleanupModule 0.90s"
