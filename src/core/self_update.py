"""Download a newer portable exe, prove it is the published one, swap it in.

Qt-free; About drives it. Three steps, each of which can refuse:

1. `can_self_update()` -- only the portable onefile build replaces itself.
   From source there is no exe to replace (`git pull`); the onedir build is a
   folder of hundreds of files and is rebuilt, not patched.
2. `download_verified(result, repo, ...)` -- the exe goes to
   `<exe folder>\\<name>.download` (same volume, so the later rename is
   atomic), and is accepted only if its SHA-256 equals the `.sha256` file the
   release workflow publishes beside it, and its size equals what GitHub
   lists. No checksum published (v1.0.0 has none) -> refused, never "trust it
   anyway". Only `https://github.com/<repo>/releases/download/` URLs are
   fetched.
3. `launch_swap(...)` -- the running exe is locked, so a PowerShell helper
   waits for this process to exit, keeps the old exe as
   `<stem>.previous.exe`, moves the new one in and starts it. Smart App
   Control has refused fresh unsigned builds on this PC, sometimes only on the
   first launch, so the helper checks the new process is still alive after
   10 s, retries once, and otherwise PUTS THE OLD EXE BACK and starts that.
   Everything it does goes to `%APPDATA%\\WindowsTweaker\\self_update.log`.

The checksum proves the file is the one attached to the release, i.e. it came
through GitHub intact; it is not a signature (the exe is unsigned).
"""
from __future__ import annotations

import hashlib
import os
import re
import subprocess
import sys
import tempfile
import urllib.request
from typing import Callable, Optional, Tuple

EXE_ASSET = "WinClientTool-Portable.exe"
SHA_ASSET = EXE_ASSET + ".sha256"
_CHUNK = 1 << 20
_TIMEOUT = 30
_UA = "WinClientTool-SelfUpdate/1.0"


class UpdateRefused(Exception):
    """A step that must not continue; the message is shown as-is."""


def running_exe() -> Optional[str]:
    """The portable exe this process was started from, or None."""
    if not (getattr(sys, "frozen", False) and hasattr(sys, "_MEIPASS")):
        return None
    exe = os.path.abspath(sys.executable)
    # A onefile build unpacks into a temp _MEI folder; the onedir build runs
    # from beside its _internal folder, which is what sys._MEIPASS is then.
    if os.path.dirname(exe) == os.path.abspath(sys._MEIPASS):
        return None
    if os.path.isdir(os.path.join(os.path.dirname(exe), "_internal")):
        return None
    return exe


def can_self_update() -> Tuple[bool, str]:
    exe = running_exe()
    if exe is None:
        if getattr(sys, "frozen", False):
            return False, "This is the folder (onedir) build; rebuild it to update."
        return False, "Running from source; update with git pull."
    folder = os.path.dirname(exe)
    if not os.access(folder, os.W_OK):
        return False, f"The folder {folder} cannot be written to."
    return True, ""


def _check_url(url: str, repo: str) -> str:
    prefix = f"https://github.com/{repo}/releases/download/"
    if not url.lower().startswith(prefix.lower()):
        raise UpdateRefused(f"Refusing a download from outside the release: {url}")
    return url


def _open(url: str):
    req = urllib.request.Request(url, headers={"User-Agent": _UA})
    return urllib.request.urlopen(req, timeout=_TIMEOUT)


def parse_sha256(text: str, name: str = EXE_ASSET) -> str:
    """`<64 hex>  <name>` (sha256sum / the release workflow) or a bare hash."""
    for line in text.splitlines():
        match = re.match(r"^\s*([0-9a-fA-F]{64})\b\s*\*?(.*)$", line)
        if match and (not match.group(2).strip() or match.group(2).strip() == name):
            return match.group(1).lower()
    raise UpdateRefused("The published checksum file could not be read.")


def download_verified(result, repo: str, dest_dir: str,
                      progress: Callable[[int], None] = lambda pct: None,
                      is_cancelled: Callable[[], bool] = lambda: False) -> str:
    """Download and verify; return the path of the verified file."""
    assets = getattr(result, "assets", {}) or {}
    if EXE_ASSET not in assets:
        raise UpdateRefused(f"Release {result.latest_version} has no {EXE_ASSET}.")
    if SHA_ASSET not in assets:
        raise UpdateRefused(
            f"Release {result.latest_version} publishes no checksum ({SHA_ASSET}), so the "
            "download could not be verified. Download it from the release page instead.")
    exe_url, exe_size = assets[EXE_ASSET]
    sha_url, _ = assets[SHA_ASSET]
    with _open(_check_url(sha_url, repo)) as resp:
        expected = parse_sha256(resp.read(4096).decode("ascii", "replace"))

    target = os.path.join(dest_dir, EXE_ASSET + ".download")
    digest = hashlib.sha256()
    done = 0
    try:
        with _open(_check_url(exe_url, repo)) as resp, open(target, "wb") as out:
            total = exe_size or int(resp.headers.get("Content-Length") or 0)
            while True:
                if is_cancelled():
                    raise UpdateRefused("Download cancelled.")
                chunk = resp.read(_CHUNK)
                if not chunk:
                    break
                out.write(chunk)
                digest.update(chunk)
                done += len(chunk)
                if total:
                    progress(min(99, done * 100 // total))
            out.flush()
            os.fsync(out.fileno())
        if exe_size and done != exe_size:
            raise UpdateRefused(f"Download incomplete: {done:,} of {exe_size:,} bytes.")
        actual = digest.hexdigest()
        if actual != expected:
            raise UpdateRefused(
                f"The download does not match the published checksum "
                f"(expected {expected[:12]}…, got {actual[:12]}…). Nothing was changed.")
    except BaseException:
        if os.path.exists(target):
            os.remove(target)
        raise
    progress(100)
    return target


_HELPER = r"""
$ErrorActionPreference = 'Stop'
$log = '{log}'
function Log($m) {{ "$(Get-Date -Format s)  $m" | Out-File -Append -Encoding utf8 $log }}
$exe = '{exe}'; $new = '{new}'; $old = '{old}'
try {{
    Log "update to {version}: waiting for pid {pid} to exit"
    Wait-Process -Id {pid} -Timeout 120 -ErrorAction SilentlyContinue
    $moved = $false
    for ($i = 0; $i -lt 30 -and -not $moved; $i++) {{
        try {{ Move-Item -LiteralPath $exe -Destination $old -Force; $moved = $true }}
        catch {{ Start-Sleep -Milliseconds 500 }}
    }}
    if (-not $moved) {{ throw "the old exe is still locked; nothing was changed" }}
    Move-Item -LiteralPath $new -Destination $exe -Force
    Log "swapped; previous kept as $old"
    foreach ($try in 1, 2) {{
        $p = Start-Process -FilePath $exe -PassThru
        Start-Sleep -Seconds 10
        if (-not $p.HasExited) {{ Log "new version running (pid $($p.Id), attempt $try)"; exit 0 }}
        Log "new version exited with $($p.ExitCode) on attempt $try (Smart App Control? see CodeIntegrity 3077)"
    }}
    Log "rolling back to the previous exe"
    Move-Item -LiteralPath $exe -Destination $new -Force
    Move-Item -LiteralPath $old -Destination $exe -Force
    Start-Process -FilePath $exe
    Log "rolled back; the refused download is kept as $new"
}} catch {{
    Log "FAILED: $_"
    if ((-not (Test-Path -LiteralPath $exe)) -and (Test-Path -LiteralPath $old)) {{
        Move-Item -LiteralPath $old -Destination $exe -Force; Log "previous exe restored"
    }}
    if (Test-Path -LiteralPath $exe) {{ Start-Process -FilePath $exe }}
}}
"""


def _ps_quote(path: str) -> str:
    return path.replace("'", "''")


def helper_script(exe: str, new: str, pid: int, version: str, log: str) -> str:
    stem, ext = os.path.splitext(exe)
    return _HELPER.format(exe=_ps_quote(exe), new=_ps_quote(new),
                          old=_ps_quote(stem + ".previous" + ext), pid=int(pid),
                          version=re.sub(r"[^0-9A-Za-z.\-]", "", version),
                          log=_ps_quote(log))


def launch_swap(new_path: str, version: str, log_dir: str) -> str:
    """Start the detached helper; the caller must then quit the app.
    Returns the helper log path."""
    exe = running_exe()
    if exe is None:
        raise UpdateRefused("Not running as the portable exe.")
    log = os.path.join(log_dir, "self_update.log")
    fd, script = tempfile.mkstemp(prefix="wct-update-", suffix=".ps1")
    with os.fdopen(fd, "w", encoding="utf-8-sig") as f:
        f.write(helper_script(exe, new_path, os.getpid(), version, log))
    flags = 0x00000008 | 0x00000200 | 0x08000000  # DETACHED | NEW_GROUP | NO_WINDOW
    subprocess.Popen(
        [os.path.join(os.environ.get("SystemRoot") or os.environ.get("windir", ""),
                      "System32", "WindowsPowerShell", "v1.0", "powershell.exe"),
         "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", script],
        creationflags=flags, close_fds=True)
    return log
