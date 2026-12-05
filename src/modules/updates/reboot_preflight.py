"""Evidence shown before a maintenance run starts (Qt-free).

Combines two facts the operator should see before anything is installed:
whether Windows already wants a restart, and whether a previous run was cut
off. A missing answer is reported as unreadable, never as "no".
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import List, Optional

from modules.updates.run_checkpoint import item_summary, unfinished
import logging

logger = logging.getLogger(__name__)


@dataclass
class RebootPreflight:
    reasons: Optional[List[str]]
    unreadable: bool = False
    unfinished_run: Optional[dict] = None
    on_battery: Optional[bool] = None
    battery_pct: Optional[int] = None
    msi_busy: bool = False
    metered_network: Optional[bool] = None

    @property
    def should_ask(self) -> bool:
        return bool(self.reasons) or self.unfinished_run is not None

    def environment_warnings(self) -> List[str]:
        """Fast, non-blocking standalone client environment warnings."""
        out: List[str] = []
        if self.on_battery is True:
            pct = f" ({self.battery_pct}%)" if self.battery_pct is not None else ""
            out.append(f"Running on battery{pct} — plug in AC power before major Windows updates.")
        if self.metered_network is True:
            out.append("Metered network detected — large updates may use cellular/hotspot quota.")
        if self.msi_busy:
            out.append("Another Windows Installer (MSI) setup is currently in progress.")
        return out

    def evidence_lines(self) -> List[str]:
        lines: List[str] = []
        if self.reasons:
            lines.append("Windows already wants a restart because of: "
                         + ", ".join(self.reasons) + ".")
            lines.append("Installing now may mix pre-restart and post-restart state; "
                         "the second half of an update can fail until Windows restarts.")
        elif self.unreadable:
            lines.append("Could not read the pending-restart state; continuing without that evidence.")
        run = self.unfinished_run
        if run:
            lines.append("A previous maintenance run did not finish"
                         + (f" ({run.get('context')} from {run.get('started')})" if run.get("context") else "")
                         + ".")
            recorded = item_summary(run)
            if recorded:
                lines.append("Last recorded transitions:")
                lines.extend(f"  {row}" for row in recorded[-10:])
        return lines


def read_power_status() -> tuple[Optional[bool], Optional[int]]:
    """Fast COM-free AC/battery check via kernel32.GetSystemPowerStatus."""
    import ctypes
    import sys
    if sys.platform != "win32":
        return None, None
    try:
        class _SYSTEM_POWER_STATUS(ctypes.Structure):
            _fields_ = [
                ("ACLineStatus", ctypes.c_byte),
                ("BatteryFlag", ctypes.c_byte),
                ("BatteryLifePercent", ctypes.c_byte),
                ("SystemStatusFlag", ctypes.c_byte),
                ("BatteryLifeTime", ctypes.c_ulong),
                ("BatteryFullLifeTime", ctypes.c_ulong),
            ]
        status = _SYSTEM_POWER_STATUS()
        if not ctypes.windll.kernel32.GetSystemPowerStatus(ctypes.byref(status)):
            return None, None
        ac = status.ACLineStatus & 0xFF
        pct = status.BatteryLifePercent & 0xFF
        on_battery = (ac == 0) if ac in (0, 1) else None
        battery_pct = pct if pct <= 100 else None
        return on_battery, battery_pct
    except Exception:
        logger.warning("read_power_status: falling back after an error", exc_info=True)
        return None, None


def is_msi_installer_busy() -> bool:
    """Fast COM-free check for Global\\_MSIExecute mutex."""
    import ctypes
    import sys
    if sys.platform != "win32":
        return False
    try:
        SYNCHRONIZE = 0x00100000
        handle = ctypes.windll.kernel32.OpenMutexW(SYNCHRONIZE, False, r"Global\_MSIExecute")
        if handle:
            ctypes.windll.kernel32.CloseHandle(handle)
            return True
        return False
    except Exception:
        logger.warning("is_msi_installer_busy: falling back after an error", exc_info=True)
        return False


def is_metered_network() -> Optional[bool]:
    """Fast COM-free check for Windows metered connection policy (DefaultMediaCost)."""
    import sys
    if sys.platform != "win32":
        return None
    try:
        import winreg
        key_path = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\NetworkList\DefaultMediaCost"
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, key_path, 0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY) as k:
            for name in ("WiFi", "Ethernet", "3G", "4G"):
                try:
                    val, _ = winreg.QueryValueEx(k, name)
                    if int(val) == 2:  # Fixed/Metered
                        return True
                except FileNotFoundError:
                    logger.debug("is_metered_network: FileNotFoundError ignored", exc_info=True)
                    continue
        return False
    except Exception:
        logger.warning("is_metered_network: falling back after an error", exc_info=True)
        return None


def assess(app_data_dir, reboot_reader=None, *, include_env: bool = False) -> RebootPreflight:
    """Read the restart evidence (and optional fast power/MSI/metered checks)."""
    reader = reboot_reader or _read_reboot
    reasons, unreadable = reader()
    on_battery, battery_pct, msi_busy, metered = (None, None, False, None)
    if include_env:
        on_battery, battery_pct = read_power_status()
        msi_busy = is_msi_installer_busy()
        metered = is_metered_network()
    return RebootPreflight(
        reasons=reasons,
        unreadable=unreadable,
        unfinished_run=unfinished(app_data_dir) if app_data_dir else None,
        on_battery=on_battery,
        battery_pct=battery_pct,
        msi_busy=msi_busy,
        metered_network=metered,
    )


def _read_reboot():
    try:
        from core.pending_reboot import check
        state = check()
    except Exception:                    # the preflight must never block a run by crashing
        import logging
        logging.getLogger(__name__).warning("Pending-restart evidence unreadable", exc_info=True)
        return None, True
    if state.unreadable and not state.reasons:
        return None, True
    return list(state.reasons), False
