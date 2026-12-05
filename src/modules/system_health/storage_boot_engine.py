"""Storage Integrity (TRIM, Dirty Bit, Chkdsk) & Boot Health (Fast Startup, WinRE, Secure Boot) Engine.

Pure Python (Qt-free), robust and SAC-safe.
"""
from __future__ import annotations

import json
import logging
import os
import re
import subprocess
import time
import winreg
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Tuple

from core.system_paths import powershell_exe
from core.windows_utils import ps_quote, system32

logger = logging.getLogger(__name__)

REAGENT_XML_PATH = os.path.join(system32(), "Recovery", "ReAgent.xml")

_EFI_GPT_GUID = "{c12a7328-f81f-11d2-ba4b-00a0c93ec93b}"
_RECOVERY_GPT_GUID = "{de94bba4-06d1-4d40-a16a-bfd50179d6ac}"


@dataclass
class VolumeIntegrity:
    drive_letter: str       # e.g. "C:"
    file_system: str        # e.g. "NTFS"
    total_bytes: int = 0
    free_bytes: int = 0
    is_dirty: Optional[bool] = None
    chkdsk_queued: bool = False
    status_text: str = "Clean"
    dirty_status: str = ""

    def __post_init__(self) -> None:
        if not self.dirty_status:
            self.dirty_status = self.status_text


@dataclass
class SystemPartitionInfo:
    role: str                          # e.g. "EFI System Partition", "Recovery Partition"
    disk_number: Optional[int] = None
    partition_number: Optional[int] = None
    size_bytes: int = 0
    free_bytes: Optional[int] = None
    file_system: str = ""
    gpt_type: str = ""
    drive_letter: str = ""
    label: str = ""


@dataclass
class BootHealthSnapshot:
    fast_startup_enabled: bool = False
    kernel_uptime_hours: float = 0.0
    kernel_uptime_days: float = 0.0
    winre_enabled: bool = False
    winre_location: str = ""
    winre_bcd_id: str = ""
    secure_boot_enabled: bool = False
    boot_execute: List[str] = None
    trim_ntfs_enabled: Optional[bool] = None
    trim_refs_enabled: Optional[bool] = None
    volumes: List[VolumeIntegrity] = None
    overall_health: str = "Healthy"
    recommendations: List[str] = None


def get_fast_startup_info() -> Dict[str, Any]:
    """Read unified Fast Startup state (HiberbootEnabled + HibernateEnabled / hiberfil.sys)
    and calculate kernel uptime."""
    hiberboot_enabled = False
    try:
        with winreg.OpenKey(
            winreg.HKEY_LOCAL_MACHINE,
            r"SYSTEM\CurrentControlSet\Control\Session Manager\Power",
            0,
            winreg.KEY_READ,
        ) as k:
            val, _ = winreg.QueryValueEx(k, "HiberbootEnabled")
            hiberboot_enabled = bool(val)
    except Exception as e:
        logger.debug("Could not read HiberbootEnabled: %s", e)

    hibernate_enabled: Optional[bool] = None
    try:
        with winreg.OpenKey(
            winreg.HKEY_LOCAL_MACHINE,
            r"SYSTEM\CurrentControlSet\Control\Power",
            0,
            winreg.KEY_READ,
        ) as k:
            for val_name in ("HibernateEnabled", "HibernateEnabledDefault"):
                try:
                    val, _ = winreg.QueryValueEx(k, val_name)
                    hibernate_enabled = bool(val)
                    break
                except OSError:
                    logger.debug("get_fast_startup_info: OSError ignored", exc_info=True)
                    continue
    except Exception as e:
        logger.debug("Could not read HibernateEnabled: %s", e)

    sys_drive = (os.environ.get("SystemDrive") or "C:").rstrip("\\")
    hiberfil_path = os.path.join(sys_drive + "\\", "hiberfil.sys")
    try:
        hiberfil_exists = os.path.exists(hiberfil_path)
    except OSError:
        hiberfil_exists = False

    # Fast Startup requires hibernation to actually be enabled; if HibernateEnabled is 0,
    # Windows performs a normal cold shutdown even when HiberbootEnabled is 1.
    if hibernate_enabled is False:
        enabled = False
    elif hibernate_enabled is True:
        enabled = hiberboot_enabled
    else:
        enabled = hiberboot_enabled and hiberfil_exists

    uptime_hours = 0.0
    uptime_days = 0.0
    try:
        import psutil
        boot_time = psutil.boot_time()
        uptime_seconds = max(0.0, time.time() - boot_time)
        uptime_hours = uptime_seconds / 3600.0
        uptime_days = uptime_seconds / 86400.0
    except Exception as e:
        logger.debug("Could not calculate uptime: %s", e)

    return {
        "enabled": enabled,
        "hiberboot_enabled": hiberboot_enabled,
        "hibernate_enabled": hibernate_enabled,
        "hiberfil_exists": hiberfil_exists,
        "uptime_hours": uptime_hours,
        "uptime_days": uptime_days,
        "needs_cold_reboot": enabled and uptime_days >= 7.0,
    }


def get_winre_info(xml_path: str = REAGENT_XML_PATH) -> Dict[str, Any]:
    """Parse Windows Recovery Environment state from ReAgent.xml."""
    info = {
        "enabled": False,
        "location": "",
        "bcd_id": "",
        "auto_repair": True,
        "exists": False,
    }
    if not os.path.isfile(xml_path):
        return info

    info["exists"] = True
    try:
        tree = ET.parse(xml_path)
        root = tree.getroot()

        install_state = root.find("InstallState")
        if install_state is not None:
            info["enabled"] = install_state.get("state", "0") == "1"

        bcd = root.find("WinreBCD")
        if bcd is not None:
            info["bcd_id"] = bcd.get("id", "")

        loc = root.find("WinreLocation")
        if loc is not None:
            info["location"] = loc.get("path", "")

        repair = root.find("IsAutoRepairOn")
        if repair is not None:
            info["auto_repair"] = repair.get("state", "1") == "1"

    except Exception as e:
        logger.debug("Failed to parse ReAgent.xml: %s", e)

    return info


def get_secure_boot_info() -> Dict[str, Any]:
    """Read Secure Boot UEFI state from registry."""
    sb_enabled = False
    try:
        with winreg.OpenKey(
            winreg.HKEY_LOCAL_MACHINE,
            r"SYSTEM\CurrentControlSet\Control\SecureBoot\State",
            0,
            winreg.KEY_READ,
        ) as k:
            val, _ = winreg.QueryValueEx(k, "UEFISecureBootEnabled")
            sb_enabled = bool(val)
    except Exception as e:
        logger.debug("Could not read SecureBoot state: %s", e)

    return {"enabled": sb_enabled}


def get_trim_status() -> Dict[str, Any]:
    """Query TRIM delete notification status via fsutil.

    Returns None for values when fsutil fails or is refused (never falsely True).
    """
    ntfs_trim: Optional[bool] = None
    refs_trim: Optional[bool] = None
    try:
        proc = subprocess.run(
            ["fsutil.exe", "behavior", "query", "DisableDeleteNotify"],
            capture_output=True,
            text=True,
            errors="replace",
            timeout=8,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        if proc.returncode == 0 and proc.stdout:
            for line in proc.stdout.splitlines():
                low = line.lower()
                if "ntfs" in low and "disabledeletenotify" in low:
                    if "= 0" in low or "=0" in low:
                        ntfs_trim = True
                    elif "= 1" in low or "=1" in low:
                        ntfs_trim = False
                elif "refs" in low and "disabledeletenotify" in low:
                    if "= 0" in low or "=0" in low:
                        refs_trim = True
                    elif "= 1" in low or "=1" in low:
                        refs_trim = False
                elif "disabledeletenotify" in low:
                    if "= 0" in low or "=0" in low:
                        ntfs_trim = True
                    elif "= 1" in low or "=1" in low:
                        ntfs_trim = False
    except Exception as e:
        logger.debug("Error checking TRIM status: %s", e)

    if ntfs_trim is None and refs_trim is None:
        trim_healthy: Optional[bool] = None
    elif ntfs_trim is False or refs_trim is False:
        trim_healthy = False
    else:
        trim_healthy = True

    return {
        "ntfs_trim": ntfs_trim,
        "refs_trim": refs_trim,
        "trim_healthy": trim_healthy,
    }


def get_queued_chkdsk_drives() -> List[str]:
    """Read BootExecute to find drives scheduled for autochk."""
    queued = []
    try:
        with winreg.OpenKey(
            winreg.HKEY_LOCAL_MACHINE,
            r"SYSTEM\CurrentControlSet\Control\Session Manager",
            0,
            winreg.KEY_READ,
        ) as k:
            val, _ = winreg.QueryValueEx(k, "BootExecute")
            entries = val if isinstance(val, list) else [val]
            for e in entries:
                if isinstance(e, str) and ("autochk /p" in e or "\\??\\" in e):
                    m = re.search(r"\\([A-Za-z]:)", e)
                    if m:
                        queued.append(m.group(1).upper())
                    else:
                        queued.append("All")
    except Exception as e:
        logger.debug("Could not read BootExecute: %s", e)
    return queued


def query_volumes_integrity() -> List[VolumeIntegrity]:
    """Inspect all fixed local drives for file system integrity, size, and dirty bit."""
    import psutil

    queued_chkdsk = get_queued_chkdsk_drives()
    results: List[VolumeIntegrity] = []

    try:
        partitions = psutil.disk_partitions(all=False)
    except Exception:
        logger.warning("query_volumes_integrity: falling back after an error", exc_info=True)
        partitions = []

    for part in partitions:
        drive = part.mountpoint.rstrip("\\")
        if not drive or len(drive) < 2 or drive[1] != ":":
            continue

        fs = part.fstype or "NTFS"
        total = 0
        free = 0
        try:
            usage = psutil.disk_usage(part.mountpoint)
            total = usage.total
            free = usage.free
        except Exception as e:
            logger.debug("Failed getting disk_usage for %s: %s", part.mountpoint, e)

        # Query dirty bit via fsutil
        is_dirty: Optional[bool] = None
        dirty_status = "Unknown (Admin required)"
        try:
            p = subprocess.run(
                ["fsutil.exe", "dirty", "query", drive],
                capture_output=True,
                text=True,
                errors="replace",
                timeout=5,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
            out = (p.stdout or "").lower()
            if p.returncode == 0:
                if "not dirty" in out:
                    is_dirty = False
                    dirty_status = "Clean"
                elif "is dirty" in out:
                    is_dirty = True
                    dirty_status = "Dirty (Corruption Detected)"
        except Exception as e:
            logger.debug("fsutil dirty query failed for %s: %s", drive, e)

        chkdsk_pending = drive in queued_chkdsk or "All" in queued_chkdsk
        if is_dirty is True:
            status = "Dirty (Corruption Detected)"
        elif chkdsk_pending:
            status = "Chkdsk Queued on Boot"
        elif is_dirty is None:
            status = dirty_status
        else:
            status = "Clean"

        results.append(VolumeIntegrity(
            drive_letter=drive,
            file_system=fs,
            total_bytes=total,
            free_bytes=free,
            is_dirty=is_dirty,
            chkdsk_queued=chkdsk_pending,
            status_text=status,
            dirty_status=dirty_status,
        ))

    return results


def query_system_partitions() -> List[SystemPartitionInfo]:
    """Query EFI System Partition and Windows Recovery Partition info.

    Uses ConstrainedLanguage-safe Get-CimInstance (MSFT_Partition + Win32_Volume),
    handling refusals or missing namespaces cleanly without crashing.
    """
    ps_script = (
        "$ErrorActionPreference = 'SilentlyContinue'; "
        "$parts = @(Get-CimInstance -Namespace root\\Microsoft\\Windows\\Storage -ClassName MSFT_Partition | "
        "Where-Object { $_.GptType -in @('{c12a7328-f81f-11d2-ba4b-00a0c93ec93b}','{de94bba4-06d1-4d40-a16a-bfd50179d6ac}') } | "
        "Select-Object DiskNumber, PartitionNumber, Size, GptType, DriveLetter); "
        "$vols = @(Get-CimInstance -ClassName Win32_Volume | "
        "Where-Object { $_.SystemVolume -eq $true -or (-not $_.DriveLetter -and $_.Capacity -gt 0 -and $_.Capacity -lt 10GB) } | "
        "Select-Object Label, FileSystem, Capacity, FreeSpace, SystemVolume, DriveLetter); "
        "@{ partitions = $parts; volumes = $vols } | ConvertTo-Json -Depth 3 -Compress"
    )
    try:
        proc = subprocess.run(
            ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", ps_script],
            capture_output=True,
            text=True,
            errors="replace",
            timeout=12,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        if proc.returncode != 0 or not (proc.stdout or "").strip():
            logger.debug("query_system_partitions refused/empty (rc=%s): %s", proc.returncode, proc.stderr)
            return []
        payload = json.loads(proc.stdout)
    except Exception as exc:
        logger.debug("query_system_partitions failed: %s", exc)
        return []

    if not isinstance(payload, dict):
        return []

    raw_parts = payload.get("partitions") or []
    raw_vols = payload.get("volumes") or []
    if isinstance(raw_parts, dict):
        raw_parts = [raw_parts]
    if isinstance(raw_vols, dict):
        raw_vols = [raw_vols]

    results: List[SystemPartitionInfo] = []
    used_vol_indices = set()

    def _match_volume(role: str, size_bytes: int) -> Optional[Dict[str, Any]]:
        for idx, vol in enumerate(raw_vols):
            if idx in used_vol_indices or not isinstance(vol, dict):
                continue
            if role == "EFI System Partition" and vol.get("SystemVolume") is True:
                used_vol_indices.add(idx)
                return vol
        # Fall back to closest capacity match within 5%
        for idx, vol in enumerate(raw_vols):
            if idx in used_vol_indices or not isinstance(vol, dict):
                continue
            cap = vol.get("Capacity") or 0
            if size_bytes > 0 and cap > 0 and abs(cap - size_bytes) / max(cap, size_bytes) < 0.05:
                used_vol_indices.add(idx)
                return vol
        return None

    for part in raw_parts:
        if not isinstance(part, dict):
            continue
        gpt = str(part.get("GptType") or "").lower()
        if gpt == _EFI_GPT_GUID:
            role = "EFI System Partition"
        elif gpt == _RECOVERY_GPT_GUID:
            role = "Recovery Partition"
        else:
            continue
        size_b = int(part.get("Size") or 0)
        vol = _match_volume(role, size_b)
        drive_letter = str(part.get("DriveLetter") or "").strip()
        if drive_letter and len(drive_letter) == 1:
            drive_letter = f"{drive_letter}:"
        results.append(SystemPartitionInfo(
            role=role,
            disk_number=part.get("DiskNumber"),
            partition_number=part.get("PartitionNumber"),
            size_bytes=size_b,
            free_bytes=int(vol["FreeSpace"]) if vol and vol.get("FreeSpace") is not None else None,
            file_system=str(vol.get("FileSystem") or "") if vol else "",
            gpt_type=gpt,
            drive_letter=drive_letter,
            label=str(vol.get("Label") or "") if vol else "",
        ))

    # Fallback: if MSFT_Partition was unavailable/empty, infer from Win32_Volume
    if not results:
        for vol in raw_vols:
            if not isinstance(vol, dict):
                continue
            cap = int(vol.get("Capacity") or 0)
            if cap <= 0:
                continue
            fs = str(vol.get("FileSystem") or "")
            label = str(vol.get("Label") or "")
            is_sys = vol.get("SystemVolume") is True
            if is_sys:
                role = "EFI System Partition"
            elif "recovery" in label.lower() or (not vol.get("DriveLetter") and fs.upper() == "NTFS" and 200 * 1024 * 1024 <= cap <= 5 * 1024 * 1024 * 1024):
                role = "Recovery Partition"
            else:
                continue
            results.append(SystemPartitionInfo(
                role=role,
                size_bytes=cap,
                free_bytes=int(vol["FreeSpace"]) if vol.get("FreeSpace") is not None else None,
                file_system=fs,
                drive_letter=str(vol.get("DriveLetter") or ""),
                label=label,
            ))

    return results


def get_boot_storage_health() -> BootHealthSnapshot:
    """Aggregate complete Storage Integrity & Boot Health status."""
    fs_info = get_fast_startup_info()
    winre = get_winre_info()
    sb = get_secure_boot_info()
    trim = get_trim_status()
    volumes = query_volumes_integrity()

    recs: List[str] = []
    overall = "Healthy"

    # Evaluate recommendations
    if any(v.is_dirty is True for v in volumes):
        overall = "Critical"
        recs.append("One or more volumes have the NTFS dirty bit set. Run chkdsk /f to fix filesystem corruption.")

    if trim.get("ntfs_trim") is False:
        if overall != "Critical":
            overall = "Warning"
        recs.append("NTFS TRIM is disabled. SSD performance and lifespan are degraded. Re-enable TRIM via fsutil.")

    if not winre.get("enabled", False):
        if overall != "Critical":
            overall = "Warning"
        recs.append("Windows Recovery Environment (WinRE) is disabled. Automated boot recovery and Reset PC will not function.")

    if fs_info.get("needs_cold_reboot"):
        if overall == "Healthy":
            overall = "Notice"
        recs.append(f"Kernel uptime is {fs_info['uptime_days']:.1f} days due to Fast Startup. A full restart is recommended to flush kernel memory.")

    return BootHealthSnapshot(
        fast_startup_enabled=fs_info["enabled"],
        kernel_uptime_hours=fs_info["uptime_hours"],
        kernel_uptime_days=fs_info["uptime_days"],
        winre_enabled=winre["enabled"],
        winre_location=winre.get("location", ""),
        winre_bcd_id=winre.get("bcd_id", ""),
        secure_boot_enabled=sb["enabled"],
        trim_ntfs_enabled=trim["ntfs_trim"],
        trim_refs_enabled=trim["refs_trim"],
        volumes=volumes,
        overall_health=overall,
        recommendations=recs,
    )


def set_fast_startup(enabled: bool) -> Tuple[bool, str]:
    """Enable or disable Windows Fast Startup (HiberbootEnabled DWORD)."""
    key_path = r"SYSTEM\CurrentControlSet\Control\Session Manager\Power"
    val = 1 if enabled else 0
    try:
        with winreg.OpenKey(
            winreg.HKEY_LOCAL_MACHINE,
            key_path,
            0,
            winreg.KEY_SET_VALUE,
        ) as key:
            winreg.SetValueEx(key, "HiberbootEnabled", 0, winreg.REG_DWORD, val)
        state_word = "enabled" if enabled else "disabled"
        return True, f"Fast Startup {state_word}."
    except PermissionError:
        return False, "Administrator privileges required to modify Fast Startup."
    except OSError as exc:
        if getattr(exc, "winerror", None) == 5:
            return False, "Administrator privileges required to modify Fast Startup."
        logger.debug("set_fast_startup failed: %s", exc)
        return False, f"Failed to update Fast Startup: {exc}"
    except Exception as exc:
        logger.debug("set_fast_startup failed: %s", exc)
        return False, f"Failed to update Fast Startup: {exc}"


def enable_ssd_trim() -> Tuple[bool, str]:
    """Enable SSD TRIM delete notifications via fsutil (DisableDeleteNotify = 0)."""
    try:
        proc = subprocess.run(
            ["fsutil.exe", "behavior", "set", "DisableDeleteNotify", "0"],
            capture_output=True,
            text=True,
            errors="replace",
            timeout=15,
            creationflags=0x08000000,
        )
        output = ((proc.stdout or "") + "\n" + (proc.stderr or "")).strip()
        if proc.returncode == 0:
            return True, output or "SSD TRIM enabled (DisableDeleteNotify = 0)."
        return False, output or f"fsutil exited with code {proc.returncode}."
    except subprocess.TimeoutExpired:
        return False, "Timed out while running fsutil to enable SSD TRIM."
    except Exception as exc:
        logger.debug("enable_ssd_trim failed: %s", exc)
        return False, f"Failed to enable SSD TRIM: {exc}"


def create_restore_point(
    description: str = "WinClientTool System Health Snapshot",
) -> Tuple[bool, str]:
    """Create a Windows System Restore checkpoint using ConstrainedLanguage-safe PowerShell."""
    safe_desc = ps_quote((description or "WinClientTool System Health Snapshot").strip())
    cmd_str = (
        f"Checkpoint-Computer -Description '{safe_desc}' "
        f"-RestorePointType 'MODIFY_SETTINGS'"
    )
    try:
        ps_bin = powershell_exe()
        proc = subprocess.run(
            [ps_bin, "-NoProfile", "-NonInteractive", "-Command", cmd_str],
            capture_output=True,
            text=True,
            errors="replace",
            timeout=60,
            creationflags=0x08000000,
        )
        if proc.returncode == 0:
            return True, "System Restore point created."
        raw_err = (proc.stderr or proc.stdout or "").strip()
        # Extract first meaningful non-empty error lines for clean UI presentation
        clean_lines = [
            ln.strip()
            for ln in raw_err.splitlines()
            if ln.strip() and not ln.strip().startswith(("At line:", "+", "CategoryInfo", "FullyQualifiedErrorId"))
        ]
        clean_msg = " ".join(clean_lines[:2]).strip() or raw_err or f"Checkpoint-Computer exited with code {proc.returncode}."
        return False, clean_msg
    except subprocess.TimeoutExpired:
        return False, "Timed out while creating System Restore point."
    except Exception as exc:
        logger.debug("create_restore_point failed: %s", exc)
        return False, f"Failed to create System Restore point: {exc}"
