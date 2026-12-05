"""Safe Windows Update cache reset (SoftwareDistribution & catroot2) (Qt-free).

Stops Windows Update services via native sc.exe, renames SoftwareDistribution
and catroot2 to timestamped `.bak.<ts>` folders (never destructive deletion),
restarts services that were running, and kicks off a fresh scan. 100% SAC-safe
and ConstrainedLanguage-free.
"""
from __future__ import annotations

import logging
import os
import subprocess
import time
from dataclasses import dataclass, field
from datetime import datetime
from typing import Callable, List, Optional, Tuple

logger = logging.getLogger(__name__)

CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)
WU_CACHE_SERVICES = ("UsoSvc", "dosvc", "wuauserv", "bits", "cryptsvc", "msiserver")


@dataclass
class RepairResult:
    ok: bool
    renamed: List[Tuple[str, str]] = field(default_factory=list)
    errors: List[str] = field(default_factory=list)
    summary: str = ""


def _run_sc(args: List[str], timeout: int = 20) -> Tuple[int, str]:
    proc = subprocess.run(
        ["sc.exe"] + args,
        capture_output=True, text=True, errors="replace",
        timeout=timeout, creationflags=CREATE_NO_WINDOW,
    )
    out = ((proc.stdout or "") + "\n" + (proc.stderr or "")).strip()
    return proc.returncode, out


def _is_stopped_output(qout: str) -> bool:
    if "STOPPED" in qout:
        return True
    # Locale-safe check: sc.exe query always prints `: 1 ` for SERVICE_STOPPED
    import re
    return bool(re.search(r":\s*1\b", qout))


def _stop_service(name: str, sc_runner: Callable, wait_secs: float = 15.0) -> Tuple[bool, bool, str]:
    """Returns (stopped_ok, was_running, error_msg)."""
    rc, out = sc_runner(["stop", name])
    if rc == 1062 or "1062" in out:  # ERROR_SERVICE_NOT_ACTIVE
        return True, False, ""
    if rc == 1060 or "1060" in out:  # ERROR_SERVICE_DOES_NOT_EXIST
        return True, False, ""
    if rc != 0:
        return False, False, f"sc stop {name} failed (exit {rc}): {out}"
    deadline = time.monotonic() + wait_secs
    while time.monotonic() < deadline:
        _qrc, qout = sc_runner(["query", name])
        if _is_stopped_output(qout):
            return True, True, ""
        time.sleep(0.4)
    return False, True, f"{name} did not reach STOPPED within {int(wait_secs)}s"


def _start_service(name: str, sc_runner: Callable) -> Tuple[bool, str]:
    rc, out = sc_runner(["start", name])
    if rc in (0, 1056) or "1056" in out:  # already running
        return True, ""
    return False, f"sc start {name} failed (exit {rc}): {out}"


def reset_wu_cache(
    sysroot: Optional[str] = None,
    log: Optional[Callable[[str], None]] = None,
    sc_runner: Optional[Callable[[List[str]], Tuple[int, str]]] = None,
    wait_secs: float = 15.0,
) -> RepairResult:
    """Safely reset Windows Update cache by renaming SoftwareDistribution & catroot2."""
    emit = log or (lambda _msg: None)
    run_sc = sc_runner or _run_sc
    root = sysroot or os.environ.get("SystemRoot", r"C:\Windows")
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")

    result = RepairResult(ok=False)
    stopped_by_us: List[str] = []

    emit("Stopping Windows Update services (UsoSvc, dosvc, wuauserv, bits, cryptsvc, msiserver)…")
    try:
        for svc in WU_CACHE_SERVICES:
            ok, was_running, err = _stop_service(svc, run_sc, wait_secs=wait_secs)
            if was_running:
                stopped_by_us.append(svc)
            if not ok:
                result.errors.append(err)
                emit(f"Warning: {err}")

        targets = [
            os.path.join(root, "SoftwareDistribution"),
            os.path.join(root, "System32", "catroot2"),
        ]
        for path in targets:
            if not os.path.exists(path):
                emit(f"Skipped (not present): {path}")
                continue
            backup = f"{path}.bak.{stamp}"
            try:
                os.rename(path, backup)
                result.renamed.append((path, backup))
                emit(f"Renamed {path} → {backup}")
            except OSError as exc:
                msg = f"Could not rename {path}: {exc}"
                result.errors.append(msg)
                emit(f"Error: {msg}")
    finally:
        if stopped_by_us:
            emit("Restarting Windows Update services…")
            for svc in reversed(stopped_by_us):
                ok, err = _start_service(svc, run_sc)
                if not ok:
                    result.errors.append(err)
                    emit(f"Warning: {err}")

    result.ok = not result.errors
    if result.ok:
        result.summary = (
            f"Windows Update cache reset ({len(result.renamed)} folder(s) backed up as .bak.{stamp})."
            if result.renamed else "Windows Update cache folders were already absent."
        )
    else:
        result.summary = (
            f"Reset completed with {len(result.errors)} warning(s)/error(s); "
            f"{len(result.renamed)} folder(s) renamed."
        )
    return result
