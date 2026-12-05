"""WinSxS Component Store & Servicing Packages Health Analyzer.

Analyzes CBS (Component Based Servicing) packages, superseded updates, and pending transactions.
Pure Python (Qt-free), SAC-safe and fast.
"""
from __future__ import annotations

import logging
import re
import subprocess
import winreg
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

logger = logging.getLogger(__name__)

CBS_PACKAGES_KEY = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\Packages"

# CBS Package States (hex values from Windows CBS CurrentState)
STATE_ABSENT = 0
STATE_UNINSTALL_PENDING = 5
STATE_RESOLVING = 16       # 0x10
STATE_RESOLVED = 32        # 0x20
STATE_STAGED = 64          # 0x40
STATE_SUPERSEDED = 80      # 0x50
STATE_INSTALLED = 112      # 0x70
STATE_INSTALL_PENDING = 96   # 0x60
STATE_PERMANENT = 128      # 0x80 -- installed, and marked permanent (cannot be removed)


@dataclass
class WinSxSHealthSnapshot:
    total_packages: int = 0
    installed_count: int = 0
    superseded_count: int = 0
    staged_count: int = 0
    pending_count: int = 0
    reclaimable_estimated: bool = False
    reclaimable_desc: str = ""
    component_cleanup_recommended: bool = False
    details: str = ""
    unreadable: bool = False
    error: str = ""


@dataclass
class ComponentStoreAnalysis:
    actual_size: str = ""
    reclaimable_size: str = ""
    cleanup_recommended: Optional[bool] = None
    raw_output: str = ""
    error: str = ""
    reported_size: str = ""
    reclaimable_packages: Optional[int] = None
    last_cleanup_date: str = ""


def parse_analyze_component_store(output: str) -> ComponentStoreAnalysis:
    """Parse output of `DISM /Online /Cleanup-Image /AnalyzeComponentStore`."""
    raw = output or ""
    if not raw.strip():
        return ComponentStoreAnalysis(
            raw_output=raw,
            error="Empty output from DISM AnalyzeComponentStore.",
        )

    actual_size = ""
    reclaimable_size = ""
    backups_size = ""
    reported_size = ""
    last_cleanup_date = ""
    reclaimable_packages: Optional[int] = None
    cleanup_recommended: Optional[bool] = None
    error_lines: List[str] = []

    for line in raw.splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        low_line = stripped.lower()
        if low_line.startswith("error:") or "elevated permissions are required" in low_line:
            error_lines.append(stripped)
            continue

        if ":" not in stripped:
            continue
        k, v = stripped.split(":", 1)
        k_low = k.strip().lower()
        v_clean = v.strip()

        if k_low == "actual size of component store":
            actual_size = v_clean
        elif k_low == "windows explorer reported size of component store":
            reported_size = v_clean
        elif k_low == "reclaimable size":
            reclaimable_size = v_clean
        elif k_low == "backups and disabled features":
            backups_size = v_clean
        elif k_low == "date of last cleanup":
            last_cleanup_date = v_clean
        elif k_low == "number of reclaimable packages":
            m = re.search(r"\d+", v_clean)
            if m:
                reclaimable_packages = int(m.group(0))
        elif k_low == "component store cleanup recommended":
            val_low = v_clean.lower()
            if val_low in ("yes", "true"):
                cleanup_recommended = True
            elif val_low in ("no", "false"):
                cleanup_recommended = False

    if not reclaimable_size and backups_size:
        reclaimable_size = backups_size

    error = " ".join(error_lines)
    if not error and not actual_size and cleanup_recommended is None:
        error = "Could not parse DISM AnalyzeComponentStore metrics from output."

    return ComponentStoreAnalysis(
        actual_size=actual_size,
        reclaimable_size=reclaimable_size,
        cleanup_recommended=cleanup_recommended,
        raw_output=raw,
        error=error,
        reported_size=reported_size,
        reclaimable_packages=reclaimable_packages,
        last_cleanup_date=last_cleanup_date,
    )


def analyze_cbs_packages() -> WinSxSHealthSnapshot:
    """Analyze package states in the CBS registry hive."""
    installed = 0
    superseded = 0
    staged = 0
    pending = 0
    total = 0

    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, CBS_PACKAGES_KEY, 0, winreg.KEY_READ) as k:
            num_keys, _, _ = winreg.QueryInfoKey(k)
            total = num_keys
            for i in range(num_keys):
                try:
                    sub_name = winreg.EnumKey(k, i)
                    with winreg.OpenKey(k, sub_name, 0, winreg.KEY_READ) as sub:
                        state, _ = winreg.QueryValueEx(sub, "CurrentState")
                        state = int(state)
                        if state in (STATE_INSTALLED, STATE_PERMANENT):
                            installed += 1
                        elif state == STATE_SUPERSEDED:
                            superseded += 1
                        elif state in (STATE_STAGED, STATE_RESOLVED):
                            staged += 1
                        elif state in (STATE_INSTALL_PENDING, STATE_UNINSTALL_PENDING, STATE_RESOLVING):
                            pending += 1
                except OSError as e:
                    logger.debug("Failed reading CBS package %d: %s", i, e)
    except Exception as exc:
        logger.debug("Could not read CBS Packages key: %s", exc)
        reason = f"CBS registry hive unreadable: {exc}"
        return WinSxSHealthSnapshot(
            reclaimable_desc=reason,
            details=reason,
            unreadable=True,
            error=str(exc),
        )

    recommend_cleanup = superseded >= 15 or staged >= 30

    desc = []
    if superseded > 0:
        desc.append(f"{superseded} superseded packages retained in component store.")
    if staged > 0:
        desc.append(f"{staged} staged/resolved packages.")
    if pending > 0:
        desc.append(f"{pending} servicing transactions pending across reboots.")

    summary_text = " • ".join(desc) if desc else "WinSxS component store is clean."

    return WinSxSHealthSnapshot(
        total_packages=total,
        installed_count=installed,
        superseded_count=superseded,
        staged_count=staged,
        pending_count=pending,
        reclaimable_estimated=recommend_cleanup,
        reclaimable_desc=summary_text,
        component_cleanup_recommended=recommend_cleanup,
        details=f"CBS Packages: {total} total, {installed} installed, {superseded} superseded, {staged} staged, {pending} pending.",
    )


def run_dism_analyze_component_store() -> Tuple[bool, str, Dict[str, str]]:
    """Execute dism /Online /Cleanup-Image /AnalyzeComponentStore and parse key metrics."""
    cmd = ["dism.exe", "/Online", "/Cleanup-Image", "/AnalyzeComponentStore"]
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            errors="replace",
            timeout=120,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        out = proc.stdout or ""
        metrics: Dict[str, str] = {}
        for line in out.splitlines():
            if ":" in line:
                k, v = line.split(":", 1)
                metrics[k.strip().lower()] = v.strip()

        if proc.returncode == 0:
            return True, "DISM Component Store analysis completed successfully.", metrics
        else:
            err = (proc.stderr or out).strip()
            return False, f"DISM refused ({proc.returncode}): {err}", metrics
    except Exception as e:
        return False, f"Failed to run DISM: {e}", {}
