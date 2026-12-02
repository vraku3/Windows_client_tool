"""Guarded WSL2 & Docker VHDX compaction via native diskpart.exe (Qt-free).

Measured 2026-12-02 on this machine:
- C:\\Users\\...\\AppData\\Local\\wsl\\{guid}\\ext4.vhdx = 21,718,106,112 bytes (~20.2 GiB).
- Both wsl.exe and diskpart.exe are in-box Microsoft-signed binaries in System32.

Uses `diskpart.exe` (`attach vdisk readonly` + `compact vdisk` + `detach vdisk`),
which works on both Windows 10/11 Home and Pro without requiring Hyper-V PowerShell
modules and never deletes user data inside the virtual disk.
"""
from __future__ import annotations

import glob
import logging
import os
import subprocess
import tempfile
from dataclasses import dataclass
from typing import Callable, List, Optional, Tuple

logger = logging.getLogger(__name__)

CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)


@dataclass(frozen=True)
class VhdxEntry:
    path: str
    size_bytes: int
    kind: str  # "WSL2" | "WSL2 (Store)" | "Docker WSL2"


@dataclass
class CompactResult:
    ok: bool
    before_bytes: int = 0
    after_bytes: int = 0
    freed_bytes: int = 0
    message: str = ""


def discover_vhdx_images(local_appdata: Optional[str] = None) -> List[VhdxEntry]:
    """Find WSL2 and Docker VHDX files under %LOCALAPPDATA% without full-disk walks."""
    local = local_appdata if local_appdata is not None else os.environ.get("LOCALAPPDATA", "")
    if not local or not os.path.isdir(local):
        return []
    patterns = (
        (os.path.join(local, "wsl", "*", "*.vhdx"), "WSL2"),
        (os.path.join(local, "Packages", "*", "LocalState", "*.vhdx"), "WSL2 (Store)"),
        (os.path.join(local, "Docker", "wsl", "*", "*.vhdx"), "Docker WSL2"),
    )
    seen = set()
    entries: List[VhdxEntry] = []
    for pattern, kind in patterns:
        for path in glob.glob(pattern):
            norm = os.path.normcase(os.path.abspath(path))
            if norm in seen:
                continue
            seen.add(norm)
            try:
                if os.path.islink(path):
                    continue
                size = os.path.getsize(path)
                entries.append(VhdxEntry(path=path, size_bytes=size, kind=kind))
            except OSError as exc:
                logger.debug("Skipping unreadable VHDX %s: %s", path, exc)
    entries.sort(key=lambda e: e.size_bytes, reverse=True)
    return entries


def build_diskpart_script(path: str) -> str:
    """Return a read-only diskpart compaction script for `path`."""
    safe_path = os.path.abspath(path).replace('"', "")
    return (
        f'select vdisk file="{safe_path}"\n'
        "attach vdisk readonly\n"
        "compact vdisk\n"
        "detach vdisk\n"
    )


def _default_run(cmd: List[str], timeout: int = 1800) -> Tuple[int, str]:
    proc = subprocess.run(
        cmd, capture_output=True, text=True, errors="replace",
        timeout=timeout, creationflags=CREATE_NO_WINDOW,
    )
    out = ((proc.stdout or "") + "\n" + (proc.stderr or "")).strip()
    return proc.returncode, out


def compact_vhdx(
    path: str,
    shutdown_wsl: bool = True,
    runner: Optional[Callable[[List[str], int], Tuple[int, str]]] = None,
) -> CompactResult:
    """Compact a VHDX file in-place using diskpart.exe (requires elevation)."""
    run = runner or _default_run
    if not path or not os.path.isfile(path):
        return CompactResult(ok=False, message=f"VHDX file not found: {path}")
    if not path.lower().endswith(".vhdx"):
        return CompactResult(ok=False, message=f"Refused: {path} is not a .vhdx file.")

    try:
        before = os.path.getsize(path)
    except OSError as exc:
        return CompactResult(ok=False, message=f"Cannot measure {path}: {exc}")

    if shutdown_wsl:
        try:
            run(["wsl.exe", "--shutdown"], 30)
        except Exception as exc:
            logger.debug("wsl --shutdown returned non-fatal error: %s", exc)

    script_text = build_diskpart_script(path)
    script_path = ""
    try:
        fd, script_path = tempfile.mkstemp(prefix="wct_compact_", suffix=".txt")
        with os.fdopen(fd, "w", encoding="ascii", errors="strict") as handle:
            handle.write(script_text)
        rc, out = run(["diskpart.exe", "/s", script_path], 1800)
    except (OSError, subprocess.SubprocessError, UnicodeEncodeError) as exc:
        return CompactResult(ok=False, before_bytes=before, message=f"Compaction failed: {exc}")
    finally:
        if script_path and os.path.exists(script_path):
            try:
                os.remove(script_path)
            except OSError as exc:
                logger.debug("Could not remove temp diskpart script %s: %s", script_path, exc)

    try:
        after = os.path.getsize(path)
    except OSError:
        after = before
    freed = max(0, before - after)
    if rc == 0:
        return CompactResult(
            ok=True, before_bytes=before, after_bytes=after, freed_bytes=freed,
            message=f"Compacted VHDX successfully (freed {freed:,} bytes).",
        )
    return CompactResult(
        ok=False, before_bytes=before, after_bytes=after, freed_bytes=freed,
        message=out or f"diskpart exited with code {rc}",
    )
