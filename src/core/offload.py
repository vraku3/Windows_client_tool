"""Run one blocking call off the UI thread and hand its answer back.

For button handlers that used to call `subprocess.run(...)` directly: pnputil
removing a driver package, `reg export` of a large hive, schtasks. Each of
them froze the whole window until it returned (timeouts of 30-60 s), and a
frozen window is what makes someone kill the process mid-change.

    run_off_ui(lambda: subprocess.run(cmd, ...), on_done, on_error,
               guard=self._widget)

- `fn` takes no arguments and runs on a pool thread. It must not touch Qt.
- `on_result(value)` / `on_error(message)` run on the UI thread, and are
  skipped when `guard` (a QWidget) has been deleted in the meantime.
- The worker is held by `core.worker.track` until its own `finished` has
  been delivered, so dropping the returned reference is safe. These are
  one-shot commands with nothing to cancel half-way, so no owner list.
"""
from __future__ import annotations

from typing import Any, Callable, Optional

from PyQt6.QtCore import QThreadPool

from core.widget_life import widget_is_valid
from core.worker import Worker, track


def run_off_ui(fn: Callable[[], Any],
               on_result: Callable[[Any], None],
               on_error: Optional[Callable[[str], None]] = None,
               *, guard: Any = None,
               pool: Optional[QThreadPool] = None) -> Worker:
    worker = Worker(lambda _w: fn())

    def _alive() -> bool:
        return guard is None or widget_is_valid(guard)

    def _ok(value: Any) -> None:
        if _alive():
            on_result(value)

    def _err(message: str) -> None:
        if _alive() and on_error is not None:
            on_error(message)

    worker.signals.result.connect(_ok)
    worker.signals.error.connect(_err)
    track(worker)
    (pool or QThreadPool.globalInstance()).start(worker)
    return worker
