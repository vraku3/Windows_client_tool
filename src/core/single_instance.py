"""One copy of the app per Windows session.

Two copies write the same state files (config.json, histories, the Game Mode
journal) and each believes its own picture is the whole one; on 2026-12-06 the
owner's PC had two elevated copies running side by side without noticing.

A named mutex in the session's `Local\\` namespace marks the running copy.
It is visible across elevation: an unelevated start sees an elevated copy's
mutex (CreateMutexW answers ERROR_ALREADY_EXISTS, or ERROR_ACCESS_DENIED when
the elevated copy's object refuses it -- both mean "already running").

A second start brings the running window to the front and exits. Where that
is not possible (the copy is hidden in the tray, or runs elevated and UIPI
refuses a lower-integrity caller) it says so in a message box instead of
leaving the person wondering why nothing opened.

A restart that hands over to a new copy -- Restart as administrator, the
in-app updater -- starts the new copy before the old one has exited, so the
new copy is told `--wait-for-pid <old pid>` and waits for it to go first.

Headless runs (--unattended, --game-mode, the elevated security helper) never
take the mutex: the scheduled task must run while the GUI is open.
"""
from __future__ import annotations

import ctypes
import logging
import sys
import time
from typing import Callable, Optional

logger = logging.getLogger(__name__)

MUTEX_NAME = "Local\\WinClientTool.SingleInstance"
#: Every top-level window of ours carries this in its title (MainWindow).
WINDOW_TITLE_PART = "Windows 11 Tweaker & Optimizer"
WAIT_FOR_PID_S = 20.0

_ERROR_ALREADY_EXISTS = 183
_ERROR_ACCESS_DENIED = 5
_SYNCHRONIZE = 0x00100000
_SW_RESTORE = 9

#: The handle is kept for the life of the process; Windows releases it at exit.
_held: Optional[int] = None


def _create_mutex(name: str) -> tuple[Optional[int], int]:
    """(handle or None, last error). A seam for tests."""
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.CreateMutexW.restype = ctypes.c_void_p
    handle = kernel32.CreateMutexW(None, False, name)
    return handle, ctypes.get_last_error()


def _close(handle) -> None:
    ctypes.windll.kernel32.CloseHandle(ctypes.c_void_p(handle))


def wait_for_exit(pid: int, timeout_s: float = WAIT_FOR_PID_S) -> bool:
    """Wait for `pid` to end. True when it has (or never existed)."""
    if not pid or sys.platform != "win32":
        return True
    kernel32 = ctypes.windll.kernel32
    kernel32.OpenProcess.restype = ctypes.c_void_p
    handle = kernel32.OpenProcess(_SYNCHRONIZE, False, int(pid))
    if not handle:
        return True                       # already gone, or never ours to wait on
    try:
        return kernel32.WaitForSingleObject(ctypes.c_void_p(handle),
                                            int(timeout_s * 1000)) == 0
    finally:
        _close(handle)


def acquire(wait_for_pid: int = 0, *, timeout_s: float = WAIT_FOR_PID_S,
            create: Callable = None, sleep: Callable = time.sleep) -> bool:
    """Take the session's mutex. False means another copy holds it.

    With `wait_for_pid` (a restart handing over), the old copy is given
    `timeout_s` to exit and release it first.
    """
    global _held
    if sys.platform != "win32" and create is None:
        return True
    create = create or _create_mutex
    if wait_for_pid:
        wait_for_exit(wait_for_pid, timeout_s)
    deadline = time.monotonic() + (timeout_s if wait_for_pid else 0)
    while True:
        handle, err = create(MUTEX_NAME)
        if handle and err != _ERROR_ALREADY_EXISTS:
            _held = handle
            return True
        if handle:
            _close(handle)
        if err not in (_ERROR_ALREADY_EXISTS, _ERROR_ACCESS_DENIED):
            # Could not even ask. Running a second copy is the lesser harm
            # than refusing to start at all.
            logger.warning("single-instance mutex unavailable (error %s); starting anyway", err)
            return True
        if time.monotonic() >= deadline:
            return False
        sleep(0.25)


def _find_window() -> Optional[int]:
    user32 = ctypes.windll.user32
    found: list[int] = []
    proc = ctypes.WINFUNCTYPE(ctypes.c_bool, ctypes.c_void_p, ctypes.c_void_p)

    def _visit(hwnd, _lparam):
        length = user32.GetWindowTextLengthW(hwnd)
        if length:
            buf = ctypes.create_unicode_buffer(length + 1)
            user32.GetWindowTextW(hwnd, buf, length + 1)
            if WINDOW_TITLE_PART in buf.value:
                found.append(hwnd)
                return False
        return True

    user32.EnumWindows(proc(_visit), 0)
    return found[0] if found else None


def bring_existing_to_front() -> bool:
    """Show the running copy's window. False when it could not be reached."""
    try:
        hwnd = _find_window()
        if not hwnd:
            return False
        user32 = ctypes.windll.user32
        if user32.IsIconic(hwnd):
            user32.ShowWindow(hwnd, _SW_RESTORE)
        return bool(user32.SetForegroundWindow(hwnd))
    except (AttributeError, OSError):
        logger.warning("could not bring the running copy forward", exc_info=True)
        return False


ALREADY_RUNNING = (
    "Windows Client Tool is already running in this Windows session "
    "(it may be minimized to the tray, or running as administrator).\n\n"
    "Use the open window. To run it as administrator, close it first or use "
    "its \"Restart as administrator\" button.")


def tell_already_running() -> None:
    try:
        ctypes.windll.user32.MessageBoxW(None, ALREADY_RUNNING, "Windows Client Tool", 0x40)
    except (AttributeError, OSError):
        logger.warning("could not show the already-running message", exc_info=True)
