"""core.atomic_io: a reader sees the old file or the new one, never a torn one."""
import ast
import json
import os
from pathlib import Path

import pytest

from core import atomic_io
from core.atomic_io import atomic_write_json, atomic_write_text

SRC = Path(__file__).resolve().parents[1] / "src"


def test_writes_and_replaces(tmp_path):
    target = tmp_path / "sub" / "state.json"
    atomic_write_json(target, {"a": 1}, indent=2)
    assert json.loads(target.read_text(encoding="utf-8")) == {"a": 1}
    atomic_write_json(target, [1, 2])
    assert json.loads(target.read_text(encoding="utf-8")) == [1, 2]
    assert [p.name for p in target.parent.iterdir()] == ["state.json"]


def test_unserialisable_data_leaves_the_old_file_untouched(tmp_path):
    target = tmp_path / "state.json"
    target.write_text('{"old": true}', encoding="utf-8")
    with pytest.raises(TypeError):
        atomic_write_json(target, {"bad": object()})
    assert target.read_text(encoding="utf-8") == '{"old": true}'
    assert [p.name for p in tmp_path.iterdir()] == ["state.json"]


def test_a_refused_rename_is_retried(tmp_path, monkeypatch):
    target = tmp_path / "state.json"
    real = os.replace
    calls = []

    def flaky(src, dst):
        calls.append(dst)
        if len(calls) < 3:
            raise PermissionError(32, "in use by a scanner")
        return real(src, dst)

    monkeypatch.setattr(atomic_io.os, "replace", flaky)
    monkeypatch.setattr(atomic_io.time, "sleep", lambda s: None)
    atomic_write_text(target, "new")
    assert target.read_text(encoding="utf-8") == "new"
    assert len(calls) == 3


def test_a_rename_that_never_succeeds_raises_and_keeps_the_old_file(tmp_path, monkeypatch):
    target = tmp_path / "state.json"
    target.write_text("old", encoding="utf-8")

    def refuse(src, dst):
        raise PermissionError(32, "locked")

    monkeypatch.setattr(atomic_io.os, "replace", refuse)
    monkeypatch.setattr(atomic_io.time, "sleep", lambda s: None)
    with pytest.raises(PermissionError):
        atomic_write_text(target, "new")
    assert target.read_text(encoding="utf-8") == "old"
    assert [p.name for p in tmp_path.iterdir()] == ["state.json"]


# Files that write a file the PERSON chose to export, or that use another
# deliberate mode, and are not app state read back at the next start.
_EXPORTS = {
    "modules/treesize/actions/exporters.py",
    "modules/security_dashboard/elevated_helper.py",
    "modules/log_viewer/archives.py",          # "x": exclusive lease file
    "ui/snapshot_dialog.py",
    "ui/log_table_widget.py",
}


def _torn_writes(source: str):
    """`with open(<not a temp path>, "w") as h:` whose body json.dump()s into h."""
    tree = ast.parse(source)
    for node in ast.walk(tree):
        if not isinstance(node, ast.With):
            continue
        for item in node.items:
            call = item.context_expr
            if not (isinstance(call, ast.Call) and getattr(call.func, "id", "") == "open"
                    and isinstance(item.optional_vars, ast.Name)):
                continue
            mode = call.args[1] if len(call.args) > 1 else next(
                (k.value for k in call.keywords if k.arg == "mode"), None)
            if not (isinstance(mode, ast.Constant) and mode.value == "w"):
                continue
            target = ast.unparse(call.args[0]).lower() if call.args else ""
            if "tmp" in target or "temp" in target:
                continue   # the temp half of a hand-rolled atomic write
            handle = item.optional_vars.id
            for inner in ast.walk(node):
                if (isinstance(inner, ast.Call) and ast.unparse(inner.func) == "json.dump"
                        and len(inner.args) > 1 and getattr(inner.args[1], "id", "") == handle):
                    yield node.lineno


def test_no_app_state_is_written_by_truncating_it_first():
    offenders = []
    for path in SRC.rglob("*.py"):
        rel = path.relative_to(SRC).as_posix()
        if rel in _EXPORTS:
            continue
        offenders += [f"{rel}:{n}" for n in _torn_writes(path.read_text(encoding="utf-8"))]
    assert offenders == [], (
        "use core.atomic_io.atomic_write_json for state read back later: " + ", ".join(offenders))
