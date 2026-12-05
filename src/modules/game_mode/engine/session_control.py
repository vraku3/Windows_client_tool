"""Decisions around an active Game Mode session (Qt-free, no Windows calls)."""
from __future__ import annotations

import time
from dataclasses import dataclass
from datetime import datetime
from typing import Iterable, Optional
import logging

logger = logging.getLogger(__name__)

ABOVE_NORMAL = 0x8000
HIGH = 0x80


@dataclass
class PauseState:
    until: Optional[float] = None

    def paused(self, now: Optional[float] = None) -> bool:
        now = time.time() if now is None else now
        return self.until is not None and now < self.until

    def remaining(self, now: Optional[float] = None) -> int:
        now = time.time() if now is None else now
        return max(0, int((self.until or 0) - now))


def should_auto_off(*, started: Optional[float], now: Optional[float],
                    minutes: int, game_alive: Optional[bool] = None,
                    last_alive: Optional[float] = None,
                    grace_s: int = 300) -> tuple[bool, str]:
    """(off?, reason) for the enforced session.

    Two independent limits: the user's total-length limit, and (when a game is
    bound) a grace period after the game last ran. Both are opt-in.
    """
    now = time.time() if now is None else now
    if started is None:
        return False, ""
    if minutes and now - started >= max(1, int(minutes)) * 60:
        return True, f"session limit of {int(minutes)} minute(s) reached"
    if game_alive is False and last_alive is not None and now - last_alive >= max(0, grace_s):
        return True, "the bound game has exited"
    return False, ""


def schedule_for(now: Optional[datetime], schedules: Iterable[dict]) -> Optional[dict]:
    """The active weekly window at `now`, or None. Monday = 0."""
    now = now or datetime.now()
    weekday = now.weekday()
    clock = now.strftime("%H:%M")
    for schedule in schedules or []:
        if weekday in schedule.get("days", []) and schedule.get("start", "99:99") <= clock < schedule.get("end", ""):
            return schedule
    return None


def priority_value(mode: str) -> Optional[int]:
    return {"above": ABOVE_NORMAL, "high": HIGH}.get((mode or "").lower())


def affinity_mask(mode: str, total_threads: int, topology=None) -> Optional[int]:
    """Hardware-accurate affinity mask for CCD0/CCD1/P-cores/E-cores.

    Uses native `GetLogicalProcessorInformationEx` L3 CCD / EfficiencyClass
    masks when available (falling back to low/high half split for synthetic
    `total_threads` values or single-domain CPUs).
    """
    mode = (mode or "").lower()
    if mode not in ("ccd0", "ccd1", "pcores", "ecores") or not total_threads or total_threads < 2:
        return None
    if topology is None:
        try:
            from . import cpu_topology
            topo = cpu_topology.query_topology()
            # Only trust live topology if its group-0 thread count matches total_threads
            # (preserves synthetic unit tests that pass total_threads=16 on a 32-thread host).
            topo_threads = sum(d.threads for d in topo.l3_domains if d.group == 0)
            if topo_threads == int(total_threads):
                topology = topo
        except Exception:
            logger.warning("affinity_mask: falling back after an error", exc_info=True)
            topology = None

    if topology is not None:
        if mode == "ccd0" and topology.vcache_mask:
            return topology.vcache_mask
        if mode == "ccd1" and topology.non_vcache_mask:
            return topology.non_vcache_mask
        if mode == "pcores" and topology.pcore_mask:
            return topology.pcore_mask
        if mode == "ecores" and topology.ecore_mask:
            return topology.ecore_mask

    if mode in ("pcores", "ecores"):
        return None
    half = max(1, int(total_threads) // 2)
    low = (1 << half) - 1
    return low if mode == "ccd0" else low << half
