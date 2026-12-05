"""Background Win32 global hotkey listener for Shared Volume (Volum Comun).

Registers thread-level VK_VOLUME_UP (0xAF), VK_VOLUME_DOWN (0xAE), and optionally
VK_VOLUME_MUTE (0xAD) via user32.RegisterHotKey on a lightweight daemon thread
using GetMessageW (0% CPU while idle). Zero PyQt6 dependencies.
"""
from __future__ import annotations

import ctypes
from ctypes import Structure, byref, c_int, c_long, c_uint, c_ulong, c_void_p
import logging
import threading
from typing import Callable, Iterable, Optional

from modules.shared_volume.audio_engine import step_all_outputs, toggle_mute_all

logger = logging.getLogger(__name__)

WM_HOTKEY = 0x0312
WM_QUIT = 0x0012
VK_VOLUME_MUTE = 0xAD
VK_VOLUME_DOWN = 0xAE
VK_VOLUME_UP = 0xAF

_HOTKEY_UP = 1
_HOTKEY_DOWN = 2
_HOTKEY_MUTE = 3

ERROR_HOTKEY_ALREADY_REGISTERED = 1409


class _POINT(Structure):
    _fields_ = [("x", c_long), ("y", c_long)]


class _MSG(Structure):
    _fields_ = [
        ("hwnd", c_void_p),
        ("message", c_uint),
        ("wParam", ctypes.c_size_t),
        ("lParam", ctypes.c_ssize_t),
        ("time", c_ulong),
        ("pt", _POINT),
    ]


_user32 = ctypes.windll.user32
_kernel32 = ctypes.windll.kernel32

_user32.RegisterHotKey.argtypes = [c_void_p, c_int, c_uint, c_uint]
_user32.RegisterHotKey.restype = c_int
_user32.UnregisterHotKey.argtypes = [c_void_p, c_int]
_user32.UnregisterHotKey.restype = c_int
_user32.GetMessageW.argtypes = [ctypes.POINTER(_MSG), c_void_p, c_uint, c_uint]
_user32.GetMessageW.restype = c_int
_user32.PostThreadMessageW.argtypes = [c_ulong, c_uint, ctypes.c_size_t, ctypes.c_ssize_t]
_user32.PostThreadMessageW.restype = c_int
_kernel32.GetCurrentThreadId.argtypes = []
_kernel32.GetCurrentThreadId.restype = c_ulong
_kernel32.GetLastError.argtypes = []
_kernel32.GetLastError.restype = c_ulong


def is_standalone_volum_comun_running() -> bool:
    """Return True if the standalone VolumComun.exe process is currently running."""
    try:
        import psutil
        for proc in psutil.process_iter(["name"]):
            name = (proc.info.get("name") or "").lower()
            if name == "volumcomun.exe":
                return True
    except Exception:
        logger.warning("is_standalone_volum_comun_running: import() failed", exc_info=True)
    return False


def stop_standalone_volum_comun() -> bool:
    """Terminate any running standalone VolumComun.exe so WinClientTool can claim the volume hotkeys."""
    stopped = False
    try:
        import psutil
        for proc in psutil.process_iter(["name"]):
            name = (proc.info.get("name") or "").lower()
            if name == "volumcomun.exe":
                try:
                    proc.terminate()
                    proc.wait(timeout=3)
                    stopped = True
                except Exception:
                    try:
                        proc.kill()
                        stopped = True
                    except Exception:
                        logger.warning("stop_standalone_volum_comun: kill() failed", exc_info=True)
    except Exception:
        logger.warning("stop_standalone_volum_comun: import() failed", exc_info=True)
    return stopped


class SharedVolumeService:
    """Manages global media volume hotkeys in a dedicated Win32 message-loop thread."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._thread: Optional[threading.Thread] = None
        self._win_tid: int = 0
        self._running = False
        self._step_pct: int = 2
        self._sync_mute: bool = False
        self._excluded_ids: set[str] = set()
        self._multipliers: dict[str, float] = {}
        self._max_caps: dict[str, int] = {}
        self._on_adjusted: Optional[Callable[[str, int, int], None]] = None
        self._on_error: Optional[Callable[[str], None]] = None

    @property
    def is_running(self) -> bool:
        with self._lock:
            return self._running

    def update_settings(
        self,
        step_pct: int,
        sync_mute: bool,
        excluded_ids: Iterable[str],
        multipliers: Optional[dict[str, float]] = None,
        max_caps: Optional[dict[str, int]] = None,
    ) -> None:
        need_restart = False
        with self._lock:
            self._step_pct = max(1, min(20, int(step_pct)))
            self._excluded_ids = set(excluded_ids)
            if multipliers is not None:
                self._multipliers = dict(multipliers)
            if max_caps is not None:
                self._max_caps = dict(max_caps)
            if self._running and sync_mute != self._sync_mute:
                self._sync_mute = bool(sync_mute)
                need_restart = True
            else:
                self._sync_mute = bool(sync_mute)
        if need_restart:
            self.stop()
            self.start(
                step_pct=self._step_pct,
                sync_mute=self._sync_mute,
                excluded_ids=self._excluded_ids,
                multipliers=self._multipliers,
                max_caps=self._max_caps,
                on_adjusted=self._on_adjusted,
                on_error=self._on_error,
            )

    def start(
        self,
        step_pct: int = 2,
        sync_mute: bool = False,
        excluded_ids: Optional[Iterable[str]] = None,
        multipliers: Optional[dict[str, float]] = None,
        max_caps: Optional[dict[str, int]] = None,
        on_adjusted: Optional[Callable[[str, int, int], None]] = None,
        on_error: Optional[Callable[[str], None]] = None,
    ) -> tuple[bool, str]:
        with self._lock:
            if self._running:
                return True, "Already active."
            self._step_pct = max(1, min(20, int(step_pct)))
            self._sync_mute = bool(sync_mute)
            self._excluded_ids = set(excluded_ids or ())
            self._multipliers = dict(multipliers or {})
            self._max_caps = dict(max_caps or {})
            self._on_adjusted = on_adjusted
            self._on_error = on_error

        ready = threading.Event()
        result: dict[str, object] = {"ok": False, "msg": ""}

        def _loop() -> None:
            tid = int(_kernel32.GetCurrentThreadId())
            with self._lock:
                self._win_tid = tid

            if not _user32.RegisterHotKey(None, _HOTKEY_UP, 0, VK_VOLUME_UP):
                err = int(_kernel32.GetLastError())
                result["ok"] = False
                if err == ERROR_HOTKEY_ALREADY_REGISTERED:
                    result["msg"] = (
                        "Volume hotkeys are already claimed by another app (such as standalone VolumComun.exe). "
                        "Close or pause it first, then click Enable."
                    )
                else:
                    result["msg"] = f"Windows could not register Volume Up hotkey (Win32 error {err})."
                ready.set()
                return

            if not _user32.RegisterHotKey(None, _HOTKEY_DOWN, 0, VK_VOLUME_DOWN):
                err = int(_kernel32.GetLastError())
                _user32.UnregisterHotKey(None, _HOTKEY_UP)
                result["ok"] = False
                result["msg"] = f"Windows could not register Volume Down hotkey (Win32 error {err})."
                ready.set()
                return

            mute_registered = False
            if self._sync_mute:
                mute_registered = bool(_user32.RegisterHotKey(None, _HOTKEY_MUTE, 0, VK_VOLUME_MUTE))

            with self._lock:
                self._running = True
            result["ok"] = True
            result["msg"] = "Shared Volume active."
            ready.set()

            msg = _MSG()
            try:
                while True:
                    ret = _user32.GetMessageW(byref(msg), None, 0, 0)
                    if ret <= 0:
                        break
                    if msg.message == WM_HOTKEY:
                        self._handle_hotkey(int(msg.wParam))
            finally:
                _user32.UnregisterHotKey(None, _HOTKEY_UP)
                _user32.UnregisterHotKey(None, _HOTKEY_DOWN)
                if mute_registered:
                    _user32.UnregisterHotKey(None, _HOTKEY_MUTE)
                with self._lock:
                    self._running = False
                    self._win_tid = 0

        t = threading.Thread(target=_loop, name="SharedVolumeHotkeys", daemon=True)
        self._thread = t
        t.start()
        ready.wait(timeout=3.0)
        return bool(result["ok"]), str(result["msg"])

    def _handle_hotkey(self, hotkey_id: int) -> None:
        with self._lock:
            step = self._step_pct / 100.0
            excluded = set(self._excluded_ids)
            mults = dict(self._multipliers)
            caps = dict(self._max_caps)
            on_adj = self._on_adjusted
            on_err = self._on_error

        try:
            if hotkey_id == _HOTKEY_UP:
                adj, fail = step_all_outputs(+step, excluded, multipliers=mults, max_caps=caps)
                if on_adj:
                    on_adj("up", adj, fail)
            elif hotkey_id == _HOTKEY_DOWN:
                adj, fail = step_all_outputs(-step, excluded, multipliers=mults, max_caps=caps)
                if on_adj:
                    on_adj("down", adj, fail)
            elif hotkey_id == _HOTKEY_MUTE:
                muted, adj, fail = toggle_mute_all(excluded)
                if on_adj:
                    on_adj("mute" if muted else "unmute", adj, fail)
        except Exception as exc:
            logger.warning("Shared Volume hotkey handler error: %s", exc)
            if on_err:
                on_err(str(exc))

    def stop(self) -> None:
        with self._lock:
            tid = self._win_tid
            t = self._thread
        if tid:
            _user32.PostThreadMessageW(tid, WM_QUIT, 0, 0)
        if t is not None and t.is_alive() and t is not threading.current_thread():
            t.join(timeout=2.0)
        with self._lock:
            self._running = False
            self._thread = None
            self._win_tid = 0
