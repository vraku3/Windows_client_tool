"""No table is filled while it is sorting.

With sorting on, setting a row's first cell re-sorts the table, the row
moves, and the rest of its cells land on ANOTHER row. Measured 2026-09-24 in
Driver Manager: 238 of 338 rows showed another device's version/publisher.
Every fill of a table that has ``setSortingEnabled(True)`` must turn sorting
off first, in the same function or in every caller that fills through it.

Static, so it needs no display and no data: it reads every file under src/.
Allowed without a sorting toggle:
  * a single write (one ``setItem``/``addTopLevelItem``, not in a loop) --
    one cell of a row already found cannot be split from its siblings;
  * ``setRowCount(0)`` -- clearing is not filling;
  * a helper whose every caller in the same file turns sorting off.
"""
from __future__ import annotations

import ast
import pathlib

SRC = pathlib.Path(__file__).resolve().parent.parent / "src"
_FILL = {"setItem", "addTopLevelItem", "addTopLevelItems", "insertRow", "setRowCount"}


def _receiver(call: ast.Call) -> str:
    return ast.unparse(call.func.value)


def _calls(node):
    for n in ast.walk(node):
        if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute):
            yield n


def _is_clear(call: ast.Call) -> bool:
    return (call.func.attr == "setRowCount" and call.args
            and isinstance(call.args[0], ast.Constant) and call.args[0].value == 0)


def _is_off(call: ast.Call) -> bool:
    """`setSortingEnabled(False)` -- or `(sorting)`, restoring a saved state."""
    return (call.func.attr == "setSortingEnabled" and bool(call.args)
            and not (isinstance(call.args[0], ast.Constant) and call.args[0].value is True))


def _aliases(func) -> dict:
    """`table = self._table` or `self._table = table`: both names, one table."""
    out = {}
    for a in ast.walk(func):
        if isinstance(a, ast.Assign) and len(a.targets) == 1:
            t, v = a.targets[0], a.value
            if isinstance(t, ast.Name) and isinstance(v, ast.Attribute):
                out[t.id] = ast.unparse(v)
            elif isinstance(t, ast.Attribute) and isinstance(v, ast.Name):
                out[v.id] = ast.unparse(t)
    return out


def _sorting_in(node) -> set:
    found = set()
    funcs = [f for f in ast.walk(node) if isinstance(f, (ast.FunctionDef, ast.AsyncFunctionDef))]
    for f in funcs or [node]:
        alias = _aliases(f) if f is not node else {}
        for c in _calls(f):
            if (c.func.attr == "setSortingEnabled" and c.args
                    and isinstance(c.args[0], ast.Constant) and c.args[0].value is True):
                r = _receiver(c)
                found.update({r, alias.get(r, r)})
    return found


def _violations(path: pathlib.Path) -> list[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"))
    if not _sorting_in(tree):
        return []
    # A `self.x` table belongs to its class; any other name to its function.
    # Two classes in one file may both call their table `self._table`.
    owner = {}
    for cls in ast.walk(tree):
        if isinstance(cls, ast.ClassDef):
            for f in ast.walk(cls):
                if isinstance(f, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    owner.setdefault(f, cls)
    funcs = [f for f in ast.walk(tree) if isinstance(f, (ast.FunctionDef, ast.AsyncFunctionDef))]

    def sorting_for(func, recv: str) -> bool:
        scope = owner.get(func, tree) if recv.startswith("self.") or recv == "self" else func
        return recv in _sorting_in(scope)

    def turns_off(func) -> set:
        alias = _aliases(func)
        return {alias.get(_receiver(c), _receiver(c)) for c in _calls(func) if _is_off(c)}

    def callers(name: str):
        out = []
        for f in funcs:
            for c in ast.walk(f):
                if isinstance(c, ast.Call):
                    fn = c.func
                    called = fn.attr if isinstance(fn, ast.Attribute) else getattr(fn, "id", None)
                    if called == name:
                        out.append(f)
                        break
        return out

    found = []
    for f in funcs:
        # `table = self._table` and then `table.setItem(...)` is the same table.
        alias = _aliases(f)

        def name(c):
            r = _receiver(c)
            return alias.get(r, r)

        in_loop = {id(c) for loop in ast.walk(f)
                   if isinstance(loop, (ast.For, ast.While, ast.comprehension))
                   for c in ast.walk(loop)}
        writes: dict[str, int] = {}
        for c in _calls(f):
            if c.func.attr in _FILL and not _is_clear(c):
                # One call inside a loop writes many cells.
                writes[name(c)] = writes.get(name(c), 0) + (2 if id(c) in in_loop else 1)
        off = {name(c) for c in _calls(f) if _is_off(c)}
        for recv, count in writes.items():
            if recv in off or count < 2 or not sorting_for(f, recv):
                continue
            outer = callers(f.name)
            if outer and all(recv in turns_off(o) for o in outer):
                continue
            found.append(f"{path.relative_to(SRC.parent)}:{f.lineno} {f.name}() fills "
                         f"{recv} while it may be sorting")
    return found


def test_no_table_is_filled_while_sorting():
    problems = []
    for path in sorted(SRC.rglob("*.py")):
        problems += _violations(path)
    assert problems == [], "\n".join(problems)
