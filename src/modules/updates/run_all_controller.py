"""App-scoped controller for Updates 'Run All' background execution.

Decouples the maintenance pipeline worker, wake lock, log buffer, and live
status snapshots from ``_RunAllTab`` so Run All keeps running smoothly when
the user clicks into another Updates tab or switches to another sidebar module.
"""
from __future__ import annotations

import logging
import threading
import time
import uuid
from collections import deque
from dataclasses import dataclass
from typing import Callable, Optional

from PyQt6.QtCore import QObject, QThreadPool, QTimer, pyqtSignal

from core.worker import COMWorker, retire
from modules.updates import run_checkpoint
from modules.updates.operation_guard import maintenance_worker
from modules.updates.wake_lock import execution_state_awake

logger = logging.getLogger(__name__)

STALL_AFTER_S = 180
MAX_LOG_LINES = 5000


@dataclass(frozen=True)
class RunAllSnapshot:
    """Immutable snapshot of the current or most recent Run All session."""

    run_id: str = ""
    state: str = "idle"  # idle | running | cancelling | completed | cancelled | failed
    stages: tuple[str, ...] = ()
    stage_states: tuple[tuple[str, str], ...] = ()
    current_stage: str = ""
    current_stage_label: str = ""
    stage_index: int = 0
    total_stages: int = 0
    phase: str = ""
    detail: str = ""
    elapsed_s: float = 0.0
    idle_s: float = 0.0
    stalled: bool = False
    failures_count: int = 0
    reboot_required: bool = False
    report_path: str = ""
    summary: str = ""
    error: str = ""
    paused: bool = False

    @property
    def is_active(self) -> bool:
        return self.state in ("running", "cancelling", "paused")

    def stage_state(self, stage: str) -> str:
        for k, v in self.stage_states:
            if k == stage:
                return v
        return "pending"


def _get_pool(app) -> QThreadPool:
    """Prefer the dedicated long-operation pool so global scans aren't starved."""
    gi = QThreadPool.globalInstance()
    if not isinstance(gi, QThreadPool):
        return gi  # preserve synchronous test fakes monkeypatching QThreadPool.globalInstance
    try:
        from core.long_op_pool import get_long_op_pool
        return get_long_op_pool()
    except Exception:
        logger.warning("_get_pool: falling back after an error", exc_info=True)
        pool = getattr(app, "thread_pool", None)
        if pool is not None:
            return pool
        return gi


def _classify_stage_state(stage: str, stage_data: dict, problems: list[str]) -> str:
    if not isinstance(stage_data, dict):
        return "done"
    if stage_data.get("error"):
        return "failed"
    if stage_data.get("skipped"):
        return "skipped"
    if stage_data.get("reboot_required"):
        return "reboot_required"
    if stage == "wu" and stage_data.get("pending_restart"):
        return "reboot_required"
    if problems:
        results = stage_data.get("results") or []
        ok_any = any(
            isinstance(r, dict) and r.get("state") in ("OK", "INSTALLED", "CONFIRMED", "UPDATED")
            for r in results
        )
        return "partial" if ok_any else "failed"
    return "done"


class RunAllController(QObject):
    """Owns the background Run All worker, log buffer, and EventBus broadcasts."""

    snapshot_changed = pyqtSignal(object)  # RunAllSnapshot
    log_appended = pyqtSignal(str)
    run_finished = pyqtSignal(dict, bool)  # (raw_data, cancelled)
    run_failed = pyqtSignal(str)

    def __init__(self, app=None, parent=None) -> None:
        super().__init__(parent)
        self.app = app
        self._workers: list = []
        self._active_worker: Optional[COMWorker] = None
        self._state_lock = threading.RLock()
        self._pause_event = threading.Event()
        self._pause_event.set()  # set = running, cleared = paused
        self._skip_stage_event = threading.Event()
        self._snapshot = RunAllSnapshot()
        self._stage_states: dict[str, str] = {}
        self._log_lines: deque[str] = deque(maxlen=MAX_LOG_LINES)
        self._last_data: dict = {}
        self._started_at: float = 0.0
        self._last_activity: float = 0.0
        self._subscribed_bus = None

        self._watch = QTimer(self)
        self._watch.setInterval(1000)
        self._watch.timeout.connect(self._on_tick)

        if app is not None:
            self.set_app(app)

    @property
    def snapshot(self) -> RunAllSnapshot:
        return self._snapshot

    @property
    def is_active(self) -> bool:
        return self._snapshot.is_active

    @property
    def log_lines(self) -> list[str]:
        return list(self._log_lines)

    @property
    def last_data(self) -> dict:
        return self._last_data

    def set_app(self, app) -> None:
        self.app = app
        bus = getattr(app, "event_bus", None)
        if bus is not None and bus is not self._subscribed_bus:
            self._unsubscribe_bus()
            try:
                from core.events import RUN_ALL_DISMISSED, RUN_ALL_STOP_REQUESTED
                bus.subscribe(RUN_ALL_STOP_REQUESTED, self._on_bus_stop_requested)
                bus.subscribe(RUN_ALL_DISMISSED, self._on_bus_dismissed)
                self._subscribed_bus = bus
            except Exception:
                logger.warning("Could not subscribe RunAllController to event_bus", exc_info=True)

    def _unsubscribe_bus(self) -> None:
        bus = self._subscribed_bus
        if bus is None:
            return
        self._subscribed_bus = None
        try:
            from core.events import RUN_ALL_DISMISSED, RUN_ALL_STOP_REQUESTED
            bus.unsubscribe(RUN_ALL_STOP_REQUESTED, self._on_bus_stop_requested)
            bus.unsubscribe(RUN_ALL_DISMISSED, self._on_bus_dismissed)
        except Exception:
            logger.debug("Ignoring unsubscribe error on teardown", exc_info=True)

    def _on_bus_stop_requested(self, _data=None) -> None:
        self.request_stop()

    def _on_bus_dismissed(self, _data=None) -> None:
        if not self.is_active and self._snapshot.state != "idle":
            self._update_snapshot(RunAllSnapshot())

    def _publish_state(self, snap: RunAllSnapshot) -> None:
        self.snapshot_changed.emit(snap)
        bus = getattr(self.app, "event_bus", None)
        if bus is not None:
            try:
                from core.events import RUN_ALL_STATE_CHANGED
                bus.publish(RUN_ALL_STATE_CHANGED, snap)
            except Exception:
                logger.warning("Failed to publish RUN_ALL_STATE_CHANGED", exc_info=True)

    def _publish_log(self, line: str) -> None:
        self.log_appended.emit(line)
        bus = getattr(self.app, "event_bus", None)
        if bus is not None:
            try:
                from core.events import RUN_ALL_LOG_LINE
                bus.publish(RUN_ALL_LOG_LINE, (self._snapshot.run_id, line))
            except Exception:
                logger.debug("Failed to publish RUN_ALL_LOG_LINE", exc_info=True)

    def _update_snapshot(self, snap: RunAllSnapshot) -> None:
        self._snapshot = snap
        self._publish_state(snap)

    def _rebuild_snapshot(self, **overrides) -> None:
        now = time.monotonic()
        elapsed = (now - self._started_at) if self._started_at > 0 else self._snapshot.elapsed_s
        idle = (now - self._last_activity) if self._last_activity > 0 else 0.0
        stalled = self._snapshot.is_active and idle >= STALL_AFTER_S
        base = dict(
            run_id=self._snapshot.run_id,
            state=self._snapshot.state,
            stages=self._snapshot.stages,
            stage_states=tuple(self._stage_states.items()),
            current_stage=self._snapshot.current_stage,
            current_stage_label=self._snapshot.current_stage_label,
            stage_index=self._snapshot.stage_index,
            total_stages=self._snapshot.total_stages,
            phase=self._snapshot.phase,
            detail=self._snapshot.detail,
            elapsed_s=elapsed,
            idle_s=idle,
            stalled=stalled,
            failures_count=self._snapshot.failures_count,
            reboot_required=self._snapshot.reboot_required,
            report_path=self._snapshot.report_path,
            summary=self._snapshot.summary,
            error=self._snapshot.error,
            paused=self._snapshot.paused,
        )
        base.update(overrides)
        self._update_snapshot(RunAllSnapshot(**base))

    def start(self, stages: list[str], *, dry_run: bool = False) -> bool:
        """Start a Run All maintenance sequence on the background long-op pool."""
        with self._state_lock:
            if self.app is None or self.is_active or not stages:
                return False

            from modules.updates.stage_runners import STAGE_LABELS

            run_id = uuid.uuid4().hex[:10]
            stages_tuple = tuple(stages)
            self._stage_states = {s: "pending" for s in stages_tuple}
            self._log_lines = deque(maxlen=MAX_LOG_LINES)
            self._pause_event.set()
            self._skip_stage_event.clear()
            self._started_at = time.monotonic()
            self._last_activity = self._started_at

        first_stage = stages_tuple[0]
        self._update_snapshot(RunAllSnapshot(
            run_id=run_id,
            state="running",
            stages=stages_tuple,
            stage_states=tuple(self._stage_states.items()),
            current_stage=first_stage,
            current_stage_label=STAGE_LABELS.get(first_stage, first_stage),
            stage_index=1,
            total_stages=len(stages_tuple),
            phase="Previewing" if dry_run else "Starting",
            detail=STAGE_LABELS.get(first_stage, first_stage),
            elapsed_s=0.0,
            idle_s=0.0,
            stalled=False,
        ))
        self._watch.start()

        app = self.app
        folder = getattr(app, "app_data_dir", None)
        data: dict = {}
        lines: list[str] = []

        @maintenance_worker("Updates install")
        def _run(worker):
            from modules.updates.stage_runners import (
                STAGE_LABELS as _LABELS,
                STAGE_RUNNERS,
                finalize_run,
                stage_failures,
                write_session_log,
            )

            def log(line: str) -> None:
                lines.append(line)
                worker.signals.log_line.emit(line)

            outcome_status = "failed"
            with execution_state_awake():
                if not dry_run:
                    run_checkpoint.begin(folder, list(stages_tuple), "run_all")
                try:
                    for idx, stage in enumerate(stages_tuple, start=1):
                        while not self._pause_event.is_set() and not worker.is_cancelled:
                            time.sleep(0.2)
                        if worker.is_cancelled:
                            log("Cancelled.")
                            break
                        self._skip_stage_event.clear()
                        label = _LABELS.get(stage, stage)
                        log(f"__STAGE_START__:{stage}:{idx}")
                        log(f"--- stage: {label} ---")
                        if dry_run:
                            log(f"[Dry Run] Would execute stage: {label}")
                            data[stage] = {"skipped": True, "dry_run": True}
                            log(f"__STAGE_DONE__:{stage}:skipped")
                            continue

                        run_checkpoint.stage_start(folder, stage)
                        fn = STAGE_RUNNERS[stage]
                        try:
                            data[stage] = fn(
                                app,
                                log,
                                lambda: worker.is_cancelled or self._skip_stage_event.is_set(),
                            )
                            if self._skip_stage_event.is_set() and not worker.is_cancelled:
                                log(f"Stage {label} skipped by user.")
                                data[stage]["skipped"] = True
                                log(f"__STAGE_DONE__:{stage}:skipped")
                            else:
                                problems = stage_failures(stage, data[stage])
                                stage_st = _classify_stage_state(stage, data[stage], problems)
                                if not problems:
                                    run_checkpoint.stage_complete(folder, stage)
                                log(f"__STAGE_DONE__:{stage}:{stage_st}")
                        except Exception as e:
                            logger.exception("Stage %s failed", stage)
                            log(f"Stage {stage} failed: {e}")
                            data[stage] = {"error": str(e)}
                            log(f"__STAGE_DONE__:{stage}:failed")

                        if any(
                            isinstance(r, dict) and r.get("state") == "STILL RUNNING"
                            for r in (data[stage].get("results") or [])
                        ):
                            log("Remaining stages stopped: installer completion unknown.")
                            break

                    if not worker.is_cancelled and not dry_run:
                        finalize_run(data)
                    if not dry_run:
                        try:
                            data["session_log"] = write_session_log(folder, data, lines)
                        except OSError:
                            logger.warning("Could not write maintenance session log", exc_info=True)
                    outcome_status = "cancelled" if worker.is_cancelled else "completed"
                finally:
                    if not dry_run:
                        try:
                            run_checkpoint.finish(folder, outcome_status)
                        except Exception:
                            logger.warning("Could not finalize run checkpoint", exc_info=True)
            return dict(data)

        w = COMWorker(_run)
        self._active_worker = w
        w.signals.log_line.connect(lambda line, _w=w: self._on_worker_log(_w, line))
        w.signals.result.connect(lambda result, _w=w: self._on_worker_done(_w, result, cancelled=False))
        w.signals.error.connect(lambda err, _w=w: self._on_worker_error(_w, err))
        w.signals.cancelled.connect(lambda _w=w: self._on_worker_done(_w, dict(data), cancelled=True))
        w.signals.finished.connect(lambda _w=w: self._on_worker_finished(_w))
        self._workers.append(w)
        _get_pool(app).start(w)
        return True

    def request_pause(self) -> None:
        """Pause before the next stage begins."""
        if not self.is_active or self._snapshot.state == "cancelling":
            return
        self._pause_event.clear()
        self._rebuild_snapshot(state="paused", paused=True, phase="Paused (after current stage)")

    def request_resume(self) -> None:
        """Resume a paused Run All sequence."""
        if self._snapshot.state != "paused":
            return
        self._pause_event.set()
        self._rebuild_snapshot(state="running", paused=False, phase="Resuming")

    def request_skip_stage(self) -> None:
        """Skip the currently executing stage and proceed to the next queued stage."""
        if not self.is_active or self._snapshot.state == "cancelling":
            return
        self._skip_stage_event.set()
        self._rebuild_snapshot(phase="Skipping current stage")

    def request_stop(self) -> None:
        """Ask the active worker to stop cleanly before the next package/stage."""
        if not self.is_active:
            return
        self._pause_event.set()
        if self._active_worker is not None:
            self._active_worker.cancel()
        for w in list(self._workers):
            w.cancel()
        self._rebuild_snapshot(state="cancelling", paused=False, phase="Stopping after current item")

    def set_report_path(self, path: Optional[str]) -> None:
        if path:
            self._rebuild_snapshot(report_path=str(path))

    def _on_worker_finished(self, worker) -> None:
        try:
            self._workers.remove(worker)
        except ValueError:
            logger.debug("_on_worker_finished: ValueError ignored", exc_info=True)
        if self._active_worker is worker:
            self._active_worker = None

    def _on_worker_log(self, worker, line: str) -> None:
        if worker is not self._active_worker:
            return
        self._last_activity = time.monotonic()

        if line.startswith("__STAGE_START__:"):
            parts = line.split(":", 2)
            if len(parts) == 3:
                stage, idx_s = parts[1], parts[2]
                from modules.updates.stage_runners import STAGE_LABELS
                self._stage_states[stage] = "running"
                label = STAGE_LABELS.get(stage, stage)
                self._rebuild_snapshot(
                    current_stage=stage,
                    current_stage_label=label,
                    stage_index=int(idx_s),
                    detail=label,
                )
            return

        if line.startswith("__STAGE_DONE__:"):
            parts = line.split(":", 2)
            if len(parts) == 3:
                stage, st = parts[1], parts[2]
                self._stage_states[stage] = st
                self._rebuild_snapshot()
            return

        if line.startswith("Phase: "):
            phase = line[len("Phase: "):].strip().capitalize()
            self._rebuild_snapshot(phase=phase)
            self._publish_log(line)
            return

        self._log_lines.append(line)
        self._publish_log(line)

    def _on_worker_done(self, worker, data: dict, cancelled: bool = False) -> None:
        if worker is not self._active_worker:
            return
        self._watch.stop()
        self._active_worker = None

        from modules.updates.stage_runners import normalize_stage_data
        self._last_data = normalize_stage_data(data)

        if cancelled:
            for s, st in list(self._stage_states.items()):
                if st in ("pending", "running"):
                    self._stage_states[s] = "cancelled"

        failures = self._last_data.get("failures") or []
        reboot_req = bool(
            self._last_data.get("machine_restart_pending")
            or self._last_data.get("wu_pending_restart")
            or any(st == "reboot_required" for st in self._stage_states.values())
        )
        held = len(self._last_data.get("wu_held") or [])
        held_note = f" {held} AMD display driver update(s) held on purpose." if held else ""
        if cancelled:
            summary = "Stopped -- the stages already run are reported." + held_note
            final_state = "cancelled"
        elif failures:
            summary = f"Run incomplete: {len(failures)} problem(s)." + held_note
            final_state = "completed"
        else:
            summary = "Run complete." + held_note
            final_state = "completed"

        self._rebuild_snapshot(
            state=final_state,
            failures_count=len(failures),
            reboot_required=reboot_req,
            summary=summary,
            stalled=False,
        )
        self.run_finished.emit(data, cancelled)

    def _on_worker_error(self, worker, err: str) -> None:
        if worker is not self._active_worker:
            return
        self._watch.stop()
        self._active_worker = None
        for s, st in list(self._stage_states.items()):
            if st == "running":
                self._stage_states[s] = "failed"
        self._rebuild_snapshot(
            state="failed",
            error=str(err),
            summary=f"Error: {err}",
            stalled=False,
        )
        self._notify_background_error(str(err))
        self.run_failed.emit(str(err))

    def _notify_background_error(self, err: str) -> None:
        bus = getattr(self.app, "event_bus", None)
        if bus is None:
            return
        try:
            from core.events import NOTIFY_BALLOON, BalloonNotifyData
            bus.publish(
                NOTIFY_BALLOON,
                BalloonNotifyData(
                    title="Maintenance run failed",
                    message=f"Updates Run All stopped with an error: {err}",
                    icon_type="error",
                ),
            )
        except Exception:
            logger.warning("Could not publish Run All error notification", exc_info=True)

    def _on_tick(self) -> None:
        if not self.is_active:
            self._watch.stop()
            return
        self._rebuild_snapshot()

    def shutdown(self) -> None:
        """Safe teardown on app exit — uses retire() to prevent signal UAF."""
        self._watch.stop()
        self._unsubscribe_bus()
        self._active_worker = None
        retire(self._workers)
