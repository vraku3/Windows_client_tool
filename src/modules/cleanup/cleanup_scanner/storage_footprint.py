"""Windows system-managed storage footprint: Hibernation & CompactOS (Qt-free).

Measured 2026-12-02 on Windows 11 26H2 (build 26300.10075):
- C:\\hiberfil.sys occupies 33,079,083,008 bytes (~30.8 GiB) and is readable
  unelevated via os.stat().
- `compact.exe /compactos:query` exits 102 with "The system is not in the
  Compact state..." when uncompressed, or 0 when in the Compact state — both
  readable unelevated.

Neither file/feature should ever be deleted directly; Windows owns them via
`powercfg.exe /h` and `compact.exe /compactos`.
"""
from __future__ import annotations

import logging
import os
import subprocess
from dataclasses import dataclass
from typing import Optional, Tuple

logger = logging.getLogger(__name__)

CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)


@dataclass
class HiberfilStatus:
    exists: Optional[bool]
    size_bytes: int = 0
    enabled_reg: Optional[bool] = None
    reason: str = ""


@dataclass
class CompactOsStatus:
    compact: Optional[bool]
    summary: str = ""
    reason: str = ""


def _system_drive_root() -> str:
    return os.environ.get("SystemDrive", "C:") + os.sep


def query_hiberfil(drive_root: Optional[str] = None) -> HiberfilStatus:
    """Measure hiberfil.sys on the system drive without guessing on refusal."""
    root = drive_root or _system_drive_root()
    path = os.path.join(root, "hiberfil.sys")
    enabled_reg: Optional[bool] = None
    try:
        import winreg
        with winreg.OpenKey(
            winreg.HKEY_LOCAL_MACHINE,
            r"SYSTEM\CurrentControlSet\Control\Power",
            0,
            winreg.KEY_READ | winreg.KEY_WOW64_64KEY,
        ) as key:
            val, _ = winreg.QueryValueEx(key, "HibernateEnabled")
            enabled_reg = bool(int(val))
    except OSError:
        enabled_reg = None

    try:
        st = os.stat(path)
        return HiberfilStatus(
            exists=True, size_bytes=int(st.st_size), enabled_reg=enabled_reg,
        )
    except FileNotFoundError:
        return HiberfilStatus(
            exists=False, size_bytes=0, enabled_reg=enabled_reg,
        )
    except PermissionError as exc:
        return HiberfilStatus(
            exists=None, size_bytes=0, enabled_reg=enabled_reg,
            reason=f"Access denied reading {path}: {exc}",
        )
    except OSError as exc:
        return HiberfilStatus(
            exists=None, size_bytes=0, enabled_reg=enabled_reg,
            reason=f"Could not inspect {path}: {exc}",
        )


def parse_compact_os_output(stdout: str, returncode: int) -> CompactOsStatus:
    """Parse `compact.exe /compactos:query` output."""
    text = " ".join(line.strip() for line in (stdout or "").splitlines() if line.strip())
    low = text.lower()
    if "not in the compact state" in low:
        return CompactOsStatus(compact=False, summary="Not compacted (standard)")
    if "in the compact state" in low:
        return CompactOsStatus(compact=True, summary="Compacted (CompactOS active)")
    if returncode == 0 and text:
        return CompactOsStatus(compact=None, summary=text, reason="Unrecognized compact.exe output")
    return CompactOsStatus(
        compact=None, summary="Unreadable",
        reason=text or f"compact.exe exited with code {returncode}",
    )


def query_compact_os(timeout: int = 15) -> CompactOsStatus:
    """Query Windows CompactOS state via native compact.exe."""
    try:
        proc = subprocess.run(
            ["compact.exe", "/compactos:query"],
            capture_output=True, text=True, errors="replace",
            timeout=timeout, creationflags=CREATE_NO_WINDOW,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return CompactOsStatus(compact=None, summary="Unreadable", reason=str(exc))
    return parse_compact_os_output(proc.stdout or proc.stderr or "", proc.returncode)


def set_hiberfil(enabled: bool, timeout: int = 30) -> Tuple[bool, str]:
    """Enable or disable hibernation (and remove/recreate hiberfil.sys)."""
    arg = "on" if enabled else "off"
    try:
        proc = subprocess.run(
            ["powercfg.exe", "/h", arg],
            capture_output=True, text=True, errors="replace",
            timeout=timeout, creationflags=CREATE_NO_WINDOW,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return False, f"powercfg /h {arg} failed: {exc}"
    out = ((proc.stdout or "") + "\n" + (proc.stderr or "")).strip()
    if proc.returncode == 0:
        return True, (
            "Hibernation enabled (hiberfil.sys active)."
            if enabled else "Hibernation disabled and hiberfil.sys removed."
        )
    return False, out or f"powercfg /h {arg} exited with code {proc.returncode}"


def set_compact_os(enabled: bool, timeout: int = 1800) -> Tuple[bool, str]:
    """Enable (/compactos:always) or disable (/compactos:never) CompactOS."""
    arg = "/compactos:always" if enabled else "/compactos:never"
    try:
        proc = subprocess.run(
            ["compact.exe", arg],
            capture_output=True, text=True, errors="replace",
            timeout=timeout, creationflags=CREATE_NO_WINDOW,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return False, f"compact {arg} failed: {exc}"
    out = ((proc.stdout or "") + "\n" + (proc.stderr or "")).strip()
    if proc.returncode == 0:
        return True, (
            "CompactOS enabled (OS binaries compressed)."
            if enabled else "CompactOS disabled (OS binaries uncompressed)."
        )
    return False, out or f"compact {arg} exited with code {proc.returncode}"
