"""core.crash_log: a native crash leaves a trace that the next start reports once."""
import os
import subprocess
import sys
import textwrap
from pathlib import Path

import pytest

from core import crash_log

SRC = Path(__file__).resolve().parents[1] / "src"


class _FakeFaulthandler:
    """pytest runs its own faulthandler; the unit tests must not replace it."""
    def __init__(self):
        self.enabled_with = None

    def enable(self, file, all_threads):
        self.enabled_with = file

    def disable(self):
        self.enabled_with = None


@pytest.fixture
def fake_fh(monkeypatch):
    fake = _FakeFaulthandler()
    monkeypatch.setattr(crash_log, "faulthandler", fake)
    monkeypatch.setattr(crash_log, "_stream", None)
    yield fake
    crash_log.mark_clean_exit()


def test_a_clean_run_leaves_nothing(tmp_path, fake_fh):
    assert crash_log.enable(str(tmp_path)) is None
    assert fake_fh.enabled_with is not None
    assert (tmp_path / crash_log.LOG_NAME).exists()
    crash_log.mark_clean_exit()
    assert not (tmp_path / crash_log.LOG_NAME).exists()
    assert fake_fh.enabled_with is None


def test_a_trace_left_behind_is_archived_and_reported_once(tmp_path, fake_fh):
    (tmp_path / crash_log.LOG_NAME).write_text(
        "WinClientTool pid 1 started\nWindows fatal exception: access violation\n\n"
        "Current thread 0x0001 (most recent call first):\n  File \"x.py\", line 3 in f\n",
        encoding="utf-8")
    archived = crash_log.enable(str(tmp_path))
    assert archived and Path(archived).parent.name == crash_log.CRASH_DIR
    assert "access violation" in crash_log.read_excerpt(archived)
    crash_log.mark_clean_exit()
    assert crash_log.enable(str(tmp_path)) is None   # reported once, not every start


def test_an_empty_leftover_is_not_a_crash_report(tmp_path, fake_fh):
    (tmp_path / crash_log.LOG_NAME).write_text("WinClientTool pid 1 started\n", encoding="utf-8")
    assert crash_log.enable(str(tmp_path)) is None
    assert not (tmp_path / crash_log.CRASH_DIR).exists()


def test_only_the_newest_traces_are_kept(tmp_path):
    folder = tmp_path / crash_log.CRASH_DIR
    folder.mkdir()
    for i in range(crash_log.KEEP + 4):
        (folder / f"crash-20260101-0000{i:02d}.log").write_text("x", encoding="utf-8")
    crash_log._prune(str(folder))
    names = sorted(p.name for p in folder.iterdir())
    assert len(names) == crash_log.KEEP
    assert names[-1] == f"crash-20260101-0000{crash_log.KEEP + 3:02d}.log"


def test_a_real_native_crash_is_caught(tmp_path):
    """A child process really dies in native code; the next enable() finds its stack."""
    child = textwrap.dedent(f"""
        import sys, ctypes, faulthandler
        sys.path.insert(0, {str(SRC)!r})
        if sys.platform == "win32":   # no "python has stopped working" box
            ctypes.windll.kernel32.SetErrorMode(0x0001 | 0x0002 | 0x8000)
        from core import crash_log
        crash_log.enable({str(tmp_path)!r})
        def doomed_function():
            faulthandler._read_null()
        doomed_function()
    """)
    proc = subprocess.run([sys.executable, "-c", child], capture_output=True, timeout=60)
    assert proc.returncode != 0, proc.stderr
    from core import crash_log as fresh
    original = fresh.faulthandler
    try:
        fresh.faulthandler = _FakeFaulthandler()
        archived = fresh.enable(str(tmp_path))
    finally:
        fresh.mark_clean_exit()
        fresh.faulthandler = original
    assert archived, os.listdir(tmp_path)
    assert "doomed_function" in crash_log.read_excerpt(archived)
