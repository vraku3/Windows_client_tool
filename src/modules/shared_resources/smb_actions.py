"""Qt-free SMB & Shared Resources pro actions engine.

Strictly standalone Windows 10/11 client / workgroup scope.
All commands are ConstrainedLanguage-safe (net.exe, sc.exe, winreg, and
approved SMB PowerShell cmdlets).
"""
from __future__ import annotations

import ctypes
import json
import logging
import os
import re
import subprocess
import time
import uuid
import winreg
from dataclasses import dataclass
from typing import Dict, List, Optional, Tuple

from core.system_paths import powershell_exe

logger = logging.getLogger(__name__)

_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)
_ONE_MIB = 1024 * 1024

NETWORK_DISCOVERY_SERVICES: Tuple[str, ...] = (
    "FDResPub",
    "fdPHost",
    "SSDPSRV",
    "upnphost",
)

_PROTECTED_ADMIN_SHARES = frozenset({"IPC$", "ADMIN$", "PRINT$", "FAX$"})
_LANMAN_WORKSTATION_PARAMS_KEY = r"SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters"
_DRIVE_LETTER_RE = re.compile(r"^[A-Za-z]:?$")

# sc.exe exit codes that indicate the target service is already in the desired state
_SC_ALREADY_RUNNING = 1056
_SC_NOT_ACTIVE = 1062


@dataclass
class SmbActionResult:
    ok: bool
    message: str
    details: str = ""


def _system32_exe(filename: str) -> str:
    """Resolve a trusted System32 executable via GetSystemDirectoryW."""
    try:
        buf = ctypes.create_unicode_buffer(260)
        length = ctypes.windll.kernel32.GetSystemDirectoryW(buf, len(buf))
        if 0 < length < len(buf):
            candidate = os.path.join(buf.value, filename)
            if os.path.isfile(candidate):
                return candidate
    except (AttributeError, OSError):
        logger.debug("_system32_exe: (AttributeError, OSError) ignored", exc_info=True)
    return filename


def _has_control_chars(value: str) -> bool:
    return any(ch in value for ch in ("\r", "\n", "\0"))


def _combine_output(stdout: str, stderr: str) -> str:
    parts = [p.strip() for p in (stdout, stderr) if p and p.strip()]
    return "\n".join(parts)


def _redact_text(text: str, secrets: Optional[List[str]]) -> str:
    if not text or not secrets:
        return text
    result = text
    for secret in secrets:
        if secret:
            result = result.replace(secret, "***")
    return result


def _run_cmd(
    argv: List[str],
    timeout: int = 30,
    redact: Optional[List[str]] = None,
) -> Tuple[int, str, str]:
    """Execute a subprocess command without a console window."""
    try:
        proc = subprocess.run(
            argv,
            capture_output=True,
            text=True,
            timeout=timeout,
            creationflags=_NO_WINDOW,
        )
        stdout = _redact_text(proc.stdout or "", redact)
        stderr = _redact_text(proc.stderr or "", redact)
        return proc.returncode, stdout, stderr
    except subprocess.TimeoutExpired:
        return -1, "", f"Command timed out after {timeout}s."
    except OSError as exc:
        return -1, "", _redact_text(str(exc), redact)


def _run_powershell(script: str, timeout: int = 30) -> Tuple[int, str, str]:
    """Run a ConstrainedLanguage-safe PowerShell command."""
    try:
        ps_exe = powershell_exe()
    except OSError as exc:
        return -1, "", f"Could not locate Windows PowerShell: {exc}"

    rc, stdout, stderr = _run_cmd(
        [ps_exe, "-NoProfile", "-NonInteractive", "-Command", script],
        timeout=timeout,
    )
    if rc != 0 and any(
        marker in stderr
        for marker in ("PSSecurityException", "ConstrainedLanguage", "UnauthorizedAccess")
    ):
        stderr = (
            "PowerShell security/ConstrainedLanguage policy blocked this operation. "
            + stderr.strip()
        )
    return rc, stdout, stderr


def _normalize_drive_letter(letter: str) -> Optional[str]:
    cleaned = (letter or "").strip()
    if not _DRIVE_LETTER_RE.match(cleaned):
        return None
    return cleaned[0].upper() + ":"


def _is_valid_unc_path(unc_path: str) -> bool:
    if not unc_path or _has_control_chars(unc_path):
        return False
    if not unc_path.startswith("\\\\"):
        return False
    parts = [p for p in unc_path[2:].split("\\") if p]
    return len(parts) >= 2


# ---------------------------------------------------------------------------
# 1. Local Share Management
# ---------------------------------------------------------------------------

def create_local_share(
    name: str,
    path: str,
    read_users: Optional[List[str]] = None,
    full_users: Optional[List[str]] = None,
    remark: str = "",
) -> SmbActionResult:
    """Create a local SMB share via `net share`."""
    share_name = (name or "").strip()
    share_path = (path or "").strip()

    if not share_name or _has_control_chars(share_name) or any(
        c in share_name for c in ("=", "\\", "/", '"')
    ):
        return SmbActionResult(False, "Invalid share name.", f"Provided: {name!r}")

    if not share_path or _has_control_chars(share_path):
        return SmbActionResult(False, "Invalid share folder path.", f"Provided: {path!r}")

    argv: List[str] = [_system32_exe("net.exe"), "share", f"{share_name}={share_path}"]

    for user in read_users or []:
        u = (user or "").strip()
        if not u:
            continue
        if _has_control_chars(u) or "," in u:
            return SmbActionResult(False, f"Invalid read user account: {u!r}")
        argv.append(f"/GRANT:{u},READ")

    for user in full_users or []:
        u = (user or "").strip()
        if not u:
            continue
        if _has_control_chars(u) or "," in u:
            return SmbActionResult(False, f"Invalid full-control user account: {u!r}")
        argv.append(f"/GRANT:{u},FULL")

    clean_remark = (remark or "").strip()
    if clean_remark:
        if _has_control_chars(clean_remark):
            return SmbActionResult(False, "Invalid share remark.")
        argv.append(f"/REMARK:{clean_remark}")

    rc, stdout, stderr = _run_cmd(argv)
    details = _combine_output(stdout, stderr)
    if rc == 0:
        return SmbActionResult(True, f"Created share '{share_name}' -> {share_path}.", details)
    return SmbActionResult(False, f"Failed to create share '{share_name}'.", details)


def delete_local_share(name: str, allow_admin: bool = False) -> SmbActionResult:
    """Delete a local SMB share via `net share <name> /delete /y`.

    Refuses to delete special administrative shares (such as IPC$, ADMIN$, C$)
    unless `allow_admin=True` is explicitly passed.
    """
    share_name = (name or "").strip()
    if not share_name or _has_control_chars(share_name):
        return SmbActionResult(False, "Invalid share name.")

    if not allow_admin and (
        share_name.upper() in _PROTECTED_ADMIN_SHARES or share_name.endswith("$")
    ):
        return SmbActionResult(
            False,
            f"Refusing to delete special administrative share '{share_name}'.",
            "Administrative/hidden shares ending in '$' are protected by default.",
        )

    argv = [_system32_exe("net.exe"), "share", share_name, "/delete", "/y"]
    rc, stdout, stderr = _run_cmd(argv)
    details = _combine_output(stdout, stderr)
    if rc == 0:
        return SmbActionResult(True, f"Deleted share '{share_name}'.", details)
    return SmbActionResult(False, f"Failed to delete share '{share_name}'.", details)


# ---------------------------------------------------------------------------
# 2. SMB Server & Workstation Hardening
# ---------------------------------------------------------------------------

def harden_smb_server() -> SmbActionResult:
    """Harden local SMB configuration:
    - Disable SMBv1 protocol
    - Require SMB signing (RequireSecuritySignature)
    - Require SMB encryption (EncryptData + RejectUnencryptedAccess)
    - Disable AllowInsecureGuestAuth in LanmanWorkstation via winreg
    """
    detail_lines: List[str] = []
    errors: List[str] = []

    ps_script = (
        "$ErrorActionPreference = 'Stop'; "
        "Set-SmbServerConfiguration "
        "-EnableSMB1Protocol $false "
        "-RequireSecuritySignature $true "
        "-EncryptData $true "
        "-RejectUnencryptedAccess $true "
        "-Force"
    )
    rc, stdout, stderr = _run_powershell(ps_script)
    if rc == 0:
        detail_lines.append(
            "SMB server: SMBv1 disabled, signing required, encryption enforced."
        )
    else:
        err = _combine_output(stdout, stderr) or f"exit code {rc}"
        errors.append(f"Set-SmbServerConfiguration failed: {err}")

    try:
        with winreg.CreateKeyEx(
            winreg.HKEY_LOCAL_MACHINE,
            _LANMAN_WORKSTATION_PARAMS_KEY,
            0,
            winreg.KEY_SET_VALUE,
        ) as key:
            winreg.SetValueEx(key, "AllowInsecureGuestAuth", 0, winreg.REG_DWORD, 0)
        detail_lines.append(
            "LanmanWorkstation: AllowInsecureGuestAuth set to 0."
        )
    except OSError as exc:
        errors.append(f"Registry update (AllowInsecureGuestAuth) failed: {exc}")

    all_details = "\n".join(detail_lines + errors)
    if not errors:
        return SmbActionResult(
            True,
            "SMB server and client guest policy hardened successfully.",
            all_details,
        )
    return SmbActionResult(
        False,
        "SMB hardening encountered one or more errors (Administrator privileges required).",
        all_details,
    )


# ---------------------------------------------------------------------------
# 3. Network Drive Mapping
# ---------------------------------------------------------------------------

def map_network_drive(
    letter: str,
    unc_path: str,
    username: str = "",
    password: str = "",
    persistent: bool = True,
) -> SmbActionResult:
    """Map a network drive via `net use`."""
    drive = _normalize_drive_letter(letter)
    if not drive:
        return SmbActionResult(False, f"Invalid drive letter: {letter!r}")

    target = (unc_path or "").strip()
    if not _is_valid_unc_path(target):
        return SmbActionResult(
            False,
            f"Invalid UNC path: {unc_path!r}. Expected format \\\\server\\share.",
        )

    clean_user = (username or "").strip()
    if _has_control_chars(clean_user) or _has_control_chars(password or ""):
        return SmbActionResult(False, "Invalid characters in credentials.")

    argv: List[str] = [_system32_exe("net.exe"), "use", drive, target]
    if password:
        argv.append(password)
    if clean_user:
        argv.append(f"/user:{clean_user}")
    argv.append("/persistent:yes" if persistent else "/persistent:no")

    rc, stdout, stderr = _run_cmd(argv, redact=[password] if password else None)
    details = _combine_output(stdout, stderr)
    if rc == 0:
        return SmbActionResult(True, f"Mapped {drive} to {target}.", details)
    return SmbActionResult(False, f"Failed to map {drive} to {target}.", details)


def disconnect_network_drive(letter: str, force: bool = False) -> SmbActionResult:
    """Disconnect a mapped network drive via `net use <letter>: /delete`."""
    drive = _normalize_drive_letter(letter)
    if not drive:
        return SmbActionResult(False, f"Invalid drive letter: {letter!r}")

    argv: List[str] = [_system32_exe("net.exe"), "use", drive, "/delete"]
    if force:
        argv.append("/y")

    rc, stdout, stderr = _run_cmd(argv)
    details = _combine_output(stdout, stderr)
    if rc == 0:
        return SmbActionResult(True, f"Disconnected network drive {drive}.", details)
    return SmbActionResult(False, f"Failed to disconnect network drive {drive}.", details)


# ---------------------------------------------------------------------------
# 4. Active Open File & Session Control
# ---------------------------------------------------------------------------

def close_open_smb_file(file_id: str) -> SmbActionResult:
    """Force-close an open SMB file handle by numeric FileId."""
    fid = str(file_id).strip() if file_id is not None else ""
    if not fid or not fid.isdigit():
        return SmbActionResult(False, f"Invalid SMB FileId: {file_id!r}")

    ps_script = f"$ErrorActionPreference = 'Stop'; Close-SmbOpenFile -FileId {fid} -Force"
    rc, stdout, stderr = _run_powershell(ps_script)
    details = _combine_output(stdout, stderr)
    if rc == 0:
        return SmbActionResult(True, f"Closed SMB open file {fid}.", details)
    return SmbActionResult(False, f"Failed to close SMB open file {fid}.", details)


def close_smb_session(session_id: str) -> SmbActionResult:
    """Force-close an active SMB session by numeric SessionId."""
    sid = str(session_id).strip() if session_id is not None else ""
    if not sid or not sid.isdigit():
        return SmbActionResult(False, f"Invalid SMB SessionId: {session_id!r}")

    ps_script = f"$ErrorActionPreference = 'Stop'; Close-SmbSession -SessionId {sid} -Force"
    rc, stdout, stderr = _run_powershell(ps_script)
    details = _combine_output(stdout, stderr)
    if rc == 0:
        return SmbActionResult(True, f"Closed SMB session {sid}.", details)
    return SmbActionResult(False, f"Failed to close SMB session {sid}.", details)


# ---------------------------------------------------------------------------
# 5. Network Discovery Services
# ---------------------------------------------------------------------------

def toggle_network_discovery_services(enable: bool) -> SmbActionResult:
    """Enable or disable the 4 Windows Network Discovery services via `sc.exe`."""
    sc = _system32_exe("sc.exe")
    lines: List[str] = []
    failures: List[str] = []

    for svc in NETWORK_DISCOVERY_SERVICES:
        if enable:
            rc_cfg, out_cfg, err_cfg = _run_cmd([sc, "config", svc, "start=", "auto"])
            if rc_cfg != 0:
                msg = _combine_output(out_cfg, err_cfg) or f"exit code {rc_cfg}"
                failures.append(f"{svc} config failed: {msg}")
                continue
            rc_start, out_start, err_start = _run_cmd([sc, "start", svc])
            if rc_start in (0, _SC_ALREADY_RUNNING):
                note = "already running" if rc_start == _SC_ALREADY_RUNNING else "started"
                lines.append(f"{svc}: auto + {note}")
            else:
                msg = _combine_output(out_start, err_start) or f"exit code {rc_start}"
                failures.append(f"{svc} start failed: {msg}")
        else:
            rc_stop, out_stop, err_stop = _run_cmd([sc, "stop", svc])
            if rc_stop not in (0, _SC_NOT_ACTIVE):
                msg = _combine_output(out_stop, err_stop) or f"exit code {rc_stop}"
                failures.append(f"{svc} stop failed: {msg}")
                continue
            rc_cfg, out_cfg, err_cfg = _run_cmd([sc, "config", svc, "start=", "disabled"])
            if rc_cfg == 0:
                note = "already stopped" if rc_stop == _SC_NOT_ACTIVE else "stopped"
                lines.append(f"{svc}: {note} + disabled")
            else:
                msg = _combine_output(out_cfg, err_cfg) or f"exit code {rc_cfg}"
                failures.append(f"{svc} config failed: {msg}")

    details = "\n".join(lines + failures)
    action = "Enabled" if enable else "Disabled"
    if not failures:
        return SmbActionResult(True, f"{action} network discovery services.", details)
    return SmbActionResult(
        False,
        f"Failed to fully {action.lower()} network discovery services ({len(failures)} error(s)).",
        details,
    )


# ---------------------------------------------------------------------------
# 6. SMB Multichannel & Compression
# ---------------------------------------------------------------------------

def get_smb_multichannel_and_compression() -> Dict[str, object]:
    """Query SMB Multichannel (server & client) and server compression state."""
    ps_script = (
        "$ErrorActionPreference = 'Stop'; "
        "$srv = Get-SmbServerConfiguration; "
        "$cli = Get-SmbClientConfiguration; "
        "$dc = if ($null -ne $srv.PSObject.Properties['DisableCompression']) { "
        "[bool]$srv.DisableCompression } else { $null }; "
        "[pscustomobject]@{ "
        "server_multichannel = [bool]$srv.EnableMultiChannel; "
        "client_multichannel = [bool]$cli.EnableMultiChannel; "
        "disable_compression = $dc "
        "} | ConvertTo-Json -Compress"
    )
    rc, stdout, stderr = _run_powershell(ps_script)
    if rc != 0 or not stdout.strip():
        return {
            "ok": False,
            "server_multichannel": None,
            "client_multichannel": None,
            "disable_compression": None,
            "compression_enabled": None,
            "error": _combine_output(stdout, stderr) or "Failed to query SMB configuration.",
        }

    try:
        data = json.loads(stdout.strip())
    except (ValueError, TypeError) as exc:
        return {
            "ok": False,
            "server_multichannel": None,
            "client_multichannel": None,
            "disable_compression": None,
            "compression_enabled": None,
            "error": f"Invalid JSON from PowerShell: {exc}",
        }

    disable_comp = data.get("disable_compression")
    comp_enabled = (not disable_comp) if isinstance(disable_comp, bool) else None
    return {
        "ok": True,
        "server_multichannel": bool(data.get("server_multichannel")),
        "client_multichannel": bool(data.get("client_multichannel")),
        "disable_compression": disable_comp if isinstance(disable_comp, bool) else None,
        "compression_enabled": comp_enabled,
        "error": "",
    }


def set_smb_multichannel(enable: bool) -> SmbActionResult:
    """Enable or disable SMB Multichannel on both SMB server and client."""
    val = "$true" if enable else "$false"
    ps_script = (
        "$ErrorActionPreference = 'Stop'; "
        f"Set-SmbServerConfiguration -EnableMultiChannel {val} -Force; "
        f"Set-SmbClientConfiguration -EnableMultiChannel {val} -Force"
    )
    rc, stdout, stderr = _run_powershell(ps_script)
    details = _combine_output(stdout, stderr)
    state = "Enabled" if enable else "Disabled"
    if rc == 0:
        return SmbActionResult(True, f"{state} SMB Multichannel.", details)
    return SmbActionResult(False, f"Failed to {state.lower()} SMB Multichannel.", details)


# ---------------------------------------------------------------------------
# 7. Share Throughput Benchmark
# ---------------------------------------------------------------------------

def benchmark_share_throughput(
    target_dir: str,
    size_mb: int = 16,
) -> Tuple[bool, Dict[str, object], str]:
    """Benchmark sequential write and read throughput against `target_dir`.

    Writes a temporary `size_mb` MiB file of incompressible random bytes,
    flushes and fsyncs, reads it back, and always removes the temp file in
    `finally`. Returns `(ok, metrics, message)` where `metrics` contains
    `{write_mbps, read_mbps, size_mb, path}`.
    """
    if not target_dir or not os.path.isdir(target_dir):
        return False, {}, f"Target directory does not exist: {target_dir!r}"

    if isinstance(size_mb, bool) or not isinstance(size_mb, int) or size_mb < 1 or size_mb > 1024:
        return False, {}, f"Invalid benchmark size_mb: {size_mb!r} (expected 1..1024)."

    chunk = os.urandom(_ONE_MIB)
    temp_name = f".winclienttool_smb_bench_{uuid.uuid4().hex[:12]}.tmp"
    temp_path = os.path.join(target_dir, temp_name)

    try:
        t0 = time.perf_counter()
        with open(temp_path, "wb") as fh:
            for _ in range(size_mb):
                fh.write(chunk)
            fh.flush()
            os.fsync(fh.fileno())
        write_sec = max(time.perf_counter() - t0, 1e-6)

        t1 = time.perf_counter()
        total_read = 0
        with open(temp_path, "rb") as fh:
            while True:
                buf = fh.read(_ONE_MIB)
                if not buf:
                    break
                total_read += len(buf)
        read_sec = max(time.perf_counter() - t1, 1e-6)

        expected_bytes = size_mb * _ONE_MIB
        if total_read != expected_bytes:
            return (
                False,
                {},
                f"Benchmark read verification mismatch: expected {expected_bytes} bytes, read {total_read}.",
            )

        write_mbps = round(size_mb / write_sec, 2)
        read_mbps = round(size_mb / read_sec, 2)
        metrics: Dict[str, object] = {
            "write_mbps": write_mbps,
            "read_mbps": read_mbps,
            "size_mb": size_mb,
            "path": target_dir,
        }
        msg = f"Write {write_mbps:.2f} MB/s, Read {read_mbps:.2f} MB/s ({size_mb} MB)"
        return True, metrics, msg
    except OSError as exc:
        return False, {}, f"Benchmark failed: {exc}"
    finally:
        try:
            if os.path.exists(temp_path):
                os.remove(temp_path)
        except OSError as exc:
            logger.warning("Failed to clean up SMB benchmark temp file %s: %s", temp_path, exc)
