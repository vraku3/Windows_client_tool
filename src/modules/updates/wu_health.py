"""Read and repair Windows Update service health via native Win32 SCM (Qt-free).

Uses native Microsoft-signed advapi32.dll (OpenSCManagerW / OpenServiceW /
QueryServiceStatus / QueryServiceConfigW) rather than unsigned pywin32 DLLs
so service health stays readable under Windows 11 Smart App Control (SAC).

Measured on Windows 11 26H2: wuauserv, bits, msiserver, and TrustedInstaller
are DEMAND_START (Manual) services and are normally Stopped when idle; only
Disabled services, unreadable services, or Automatic services that are Stopped
indicate an actual fault.
"""
from __future__ import annotations

import ctypes
import subprocess
from ctypes import wintypes
from typing import Callable, List, Optional, Tuple

SERVICES = (
    ("wuauserv", "Windows Update"),
    ("bits", "Background Intelligent Transfer"),
    ("cryptsvc", "Cryptographic Services"),
    ("msiserver", "Windows Installer"),
    ("dosvc", "Delivery Optimization"),
    ("TrustedInstaller", "Windows Modules Installer"),
)

STATE_NAMES = {
    1: "Stopped", 2: "Start pending", 3: "Stop pending", 4: "Running",
    5: "Continue pending", 6: "Pause pending", 7: "Paused",
}
START_NAMES = {0: "Boot", 1: "System", 2: "Automatic", 3: "Manual", 4: "Disabled"}

_SC_MANAGER_CONNECT = 0x0001
_SERVICE_QUERY_CONFIG = 0x0001
_SERVICE_QUERY_STATUS = 0x0004
_ERROR_INSUFFICIENT_BUFFER = 122


class _SERVICE_STATUS(ctypes.Structure):
    _fields_ = [
        ("dwServiceType", wintypes.DWORD),
        ("dwCurrentState", wintypes.DWORD),
        ("dwControlsAccepted", wintypes.DWORD),
        ("dwWin32ExitCode", wintypes.DWORD),
        ("dwServiceSpecificExitCode", wintypes.DWORD),
        ("dwCheckPoint", wintypes.DWORD),
        ("dwWaitHint", wintypes.DWORD),
    ]


class _QUERY_SERVICE_CONFIGW(ctypes.Structure):
    _fields_ = [
        ("dwServiceType", wintypes.DWORD),
        ("dwStartType", wintypes.DWORD),
        ("dwErrorControl", wintypes.DWORD),
        ("lpBinaryPathName", wintypes.LPWSTR),
        ("lpLoadOrderGroup", wintypes.LPWSTR),
        ("dwTagId", wintypes.DWORD),
        ("lpDependencies", wintypes.LPWSTR),
        ("lpServiceStartName", wintypes.LPWSTR),
        ("lpDisplayName", wintypes.LPWSTR),
    ]


def _advapi32():
    adv = ctypes.WinDLL("advapi32", use_last_error=True)
    adv.OpenSCManagerW.argtypes = [wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.DWORD]
    adv.OpenSCManagerW.restype = wintypes.HANDLE
    adv.OpenServiceW.argtypes = [wintypes.HANDLE, wintypes.LPCWSTR, wintypes.DWORD]
    adv.OpenServiceW.restype = wintypes.HANDLE
    adv.QueryServiceStatus.argtypes = [wintypes.HANDLE, ctypes.POINTER(_SERVICE_STATUS)]
    adv.QueryServiceStatus.restype = wintypes.BOOL
    adv.QueryServiceConfigW.argtypes = [
        wintypes.HANDLE, ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD),
    ]
    adv.QueryServiceConfigW.restype = wintypes.BOOL
    adv.CloseServiceHandle.argtypes = [wintypes.HANDLE]
    adv.CloseServiceHandle.restype = wintypes.BOOL
    return adv


def _native_query_status(name: str) -> tuple:
    advapi32 = _advapi32()
    scm = advapi32.OpenSCManagerW(None, None, _SC_MANAGER_CONNECT)
    if not scm:
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        svc = advapi32.OpenServiceW(scm, name, _SERVICE_QUERY_STATUS)
        if not svc:
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            st = _SERVICE_STATUS()
            if not advapi32.QueryServiceStatus(svc, ctypes.byref(st)):
                raise ctypes.WinError(ctypes.get_last_error())
            return (st.dwServiceType, st.dwCurrentState, st.dwControlsAccepted,
                    st.dwWin32ExitCode, st.dwServiceSpecificExitCode,
                    st.dwCheckPoint, st.dwWaitHint)
        finally:
            advapi32.CloseServiceHandle(svc)
    finally:
        advapi32.CloseServiceHandle(scm)


def _native_query_config(name: str) -> tuple:
    advapi32 = _advapi32()
    scm = advapi32.OpenSCManagerW(None, None, _SC_MANAGER_CONNECT)
    if not scm:
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        svc = advapi32.OpenServiceW(scm, name, _SERVICE_QUERY_CONFIG)
        if not svc:
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            needed = wintypes.DWORD(0)
            advapi32.QueryServiceConfigW(svc, None, 0, ctypes.byref(needed))
            err = ctypes.get_last_error()
            if err != _ERROR_INSUFFICIENT_BUFFER or not needed.value:
                raise ctypes.WinError(err)
            buf = ctypes.create_string_buffer(needed.value)
            if not advapi32.QueryServiceConfigW(svc, buf, needed.value, ctypes.byref(needed)):
                raise ctypes.WinError(ctypes.get_last_error())
            cfg = ctypes.cast(buf, ctypes.POINTER(_QUERY_SERVICE_CONFIGW)).contents
            return (cfg.dwServiceType, cfg.dwStartType, cfg.dwErrorControl,
                    cfg.lpBinaryPathName or "", cfg.lpLoadOrderGroup or "",
                    cfg.dwTagId, (), cfg.lpServiceStartName or "",
                    cfg.lpDisplayName or "")
        finally:
            advapi32.CloseServiceHandle(svc)
    finally:
        advapi32.CloseServiceHandle(scm)


def read_service(
    name: str,
    label: str,
    query_status: Optional[Callable] = None,
    query_config: Optional[Callable] = None,
) -> dict:
    """One service's state/start type, or an explicit unreadable reason."""
    query_status = query_status or _native_query_status
    query_config = query_config or _native_query_config
    try:
        status = query_status(name)
        state_code = int(status[1])
        state = STATE_NAMES.get(state_code, f"State {state_code}")
    except Exception as exc:
        return {"service": name, "label": label, "state": "Unreadable",
                "start_type": "", "error": str(exc)}
    try:
        config = query_config(name)
        start_code = int(config[1])
        start_type = START_NAMES.get(start_code, f"Start type {start_code}")
    except Exception as exc:
        start_type = f"Unreadable ({exc})"
    return {"service": name, "label": label, "state": state,
            "start_type": start_type, "error": ""}


def read_all(
    query_status: Optional[Callable] = None,
    query_config: Optional[Callable] = None,
) -> List[dict]:
    return [read_service(name, label, query_status, query_config)
            for name, label in SERVICES]


def problems(rows: List[dict]) -> List[dict]:
    """Services with a real fault: unreadable, Disabled, or Automatic-but-Stopped.

    Manual (Demand-Start) services such as msiserver and TrustedInstaller are
    normally Stopped when idle on Windows 10/11 and are not faults.
    """
    out = []
    for row in rows:
        if row.get("error"):
            out.append(row)
            continue
        start = row.get("start_type", "")
        state = row.get("state", "")
        if start == "Disabled":
            out.append(row)
        elif state != "Running" and start in ("Automatic", "Boot", "System", ""):
            out.append(row)
    return out


def summary(rows: List[dict]) -> str:
    bad = problems(rows)
    if not bad:
        return "All Windows Update services are healthy."
    return "; ".join(f"{row['label']}: {row['state']}"
                     + (f" ({row['start_type']})" if row.get("start_type") == "Disabled" else "")
                     + (f" ({row['error']})" if row.get("error") else "")
                     for row in bad)


def start_service(name: str, timeout: int = 30) -> Tuple[bool, str]:
    """Start a Windows Update service via native sc.exe (SAC-safe)."""
    try:
        proc = subprocess.run(
            ["sc.exe", "start", name],
            capture_output=True, text=True, timeout=timeout,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
    except Exception as exc:
        return False, f"Could not start {name}: {exc}"
    out = (proc.stdout or proc.stderr or "").strip()
    if proc.returncode == 0 or "1056" in out:  # 1056 = already running
        return True, f"{name} started."
    return False, f"sc start {name} failed (exit {proc.returncode}): {out}"
