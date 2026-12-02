"""Read-only System Health findings. No Qt, no writes -- every function
here is safe to call unelevated and safe to call from --unattended
--stages health.
"""
from core.system_paths import powershell_exe
from datetime import datetime
import glob
import json
import logging
import os
import re
import subprocess
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Tuple

from core.windows_utils import system_root

logger = logging.getLogger(__name__)


@dataclass
class Finding:
    id: str
    title: str
    detail: str
    severity: str  # "info" | "warning" | "error" | "danger" | "critical"
    evidence: str = ""   # the raw facts the finding rests on, shown and copied with it
    jump: str = ""       # name of the module/tab that can act on it ("" = none)
    fix_cmd: str = ""    # optional remediation command for actionable findings

    def copy_text(self) -> str:
        parts = [f"[{self.severity}] {self.title}", self.detail]
        if self.fix_cmd:
            parts.append("Fix command: " + self.fix_cmd)
        if self.evidence:
            parts.append("Evidence:\n" + self.evidence)
        return "\n".join(p for p in parts if p)


def check_pending_servicing() -> Optional[Finding]:
    """WinSxS\\pending.xml existing means a servicing transaction is
    mid-flight (usually resolved by the next reboot). Detecting it is
    exactly what it sounds like -- a file-existence check -- but it
    answers a real question ("why won't DISM let me run ResetBase right
    now") that this module's own ResetBase gate (2.3) needs to ask too."""
    path = os.path.join(system_root(), "WinSxS", "pending.xml")
    if not os.path.exists(path):
        return None
    return Finding(
        id="pending_servicing",
        title="A servicing transaction is pending",
        detail=(
            f"{path} exists, meaning Windows has an in-progress "
            "component update. This usually clears on the next reboot. "
            "DISM component-store operations may refuse to run until it does."
        ),
        severity="warning",
    )


def check_orphaned_scheduled_tasks() -> List[Finding]:
    """A scheduled task whose Action names a program path that no longer
    exists on disk. Uses schtasks /query /xml (per-task), which -- like
    every other schtasks call in this codebase -- can be read
    unelevated; a refused read is reported as a Finding of its own
    rather than silently producing zero results (a refusal is never
    reported as "nothing found" -- CLAUDE.md's own recurring rule)."""
    findings: List[Finding] = []
    try:
        result = subprocess.run(
            ["schtasks", "/query", "/fo", "csv", "/nh"],
            capture_output=True, text=True, timeout=30,
            creationflags=0x08000000)
    except (OSError, subprocess.TimeoutExpired) as e:
        return [Finding(
            id="orphaned_tasks_refused",
            title="Could not enumerate scheduled tasks",
            detail=str(e), severity="warning")]
    if result.returncode != 0:
        return [Finding(
            id="orphaned_tasks_refused",
            title="Could not enumerate scheduled tasks",
            detail=(result.stderr or result.stdout or "schtasks refused").strip(),
            severity="warning")]

    import csv
    import io
    task_names = []
    for row in csv.reader(io.StringIO(result.stdout)):
        if row and row[0].strip():
            task_names.append(row[0])
    # schtasks lists a task once per trigger, so one with several triggers
    # (USO_UxBroker) came back -- and was reported -- more than once.
    task_names = list(dict.fromkeys(task_names))

    for name in task_names:
        from_file = _task_xml_from_file(name)
        if from_file is not None:
            program = _extract_command_path(from_file)
            if program and not _program_exists(program):
                findings.append(_orphan_finding(name, program))
            continue
        try:
            xml_result = subprocess.run(
                ["schtasks", "/query", "/tn", name, "/xml"],
                capture_output=True, text=True, timeout=15,
                creationflags=0x08000000)
        except (OSError, subprocess.TimeoutExpired) as e:
            findings.append(Finding(
                id=f"orphaned_task_check_refused:{name}",
                title=f"Could not check scheduled task {name!r}",
                detail=str(e), severity="warning"))
            continue
        if xml_result.returncode != 0:
            findings.append(Finding(
                id=f"orphaned_task_check_refused:{name}",
                title=f"Could not check scheduled task {name!r}",
                detail=(xml_result.stderr or xml_result.stdout
                        or "schtasks refused").strip(),
                severity="warning"))
            continue
        program = _extract_command_path(xml_result.stdout)
        if program and not _program_exists(program):
            findings.append(_orphan_finding(name, program))
    return findings


def _orphan_finding(name: str, program: str) -> Finding:
    # Plain quotes, not repr(): repr doubled every backslash in the path.
    return Finding(
        id=f"orphaned_task:{name}",
        title="Scheduled task points at a missing program",
        detail=f"Task '{name}' runs '{program}', which does not exist.",
        severity="info",
    )


def _task_xml_from_file(name: str) -> Optional[str]:
    """The task's definition read straight from the System32 Tasks folder, or None.

    `schtasks /query /xml` writes through the console's legacy codepage, so a
    character it cannot represent came back as `?` ("Aplica?ii" for "Aplicatii"
    with a comma-below t) -- and the mangled path does not exist, so a task that
    points at a real program was reported as pointing at a missing one. The
    files Windows keeps are UTF-16 and lose nothing. Unreadable (they are
    admin-only) is simply None, and the caller falls back to schtasks."""
    root = os.path.join(system_root(), "System32", "Tasks")
    parts = [part for part in name.split("\\") if part]
    if not parts:
        return None
    try:
        with open(os.path.join(root, *parts), "rb") as handle:
            raw = handle.read()
    except OSError as exc:
        logger.debug("Task file %s not readable (%s); using schtasks", name, exc)
        return None
    for encoding in ("utf-16", "utf-8-sig"):
        try:
            return raw.decode(encoding)
        except UnicodeError:
            logger.debug("Task file %s is not %s", name, encoding)
    return None


def _extract_command_path(task_xml: str) -> Optional[str]:
    import re
    match = re.search(r"<Command>(.*?)</Command>", task_xml, re.IGNORECASE)
    if not match:
        return None
    return os.path.expandvars(match.group(1).strip().strip('"'))


def _program_exists(path: str) -> bool:
    if os.path.isabs(path) and os.path.exists(path):
        return True
    # A bare exe name (e.g. "notepad.exe") resolves via PATH -- shutil.which
    # is the correct check for that shape, os.path.exists alone would
    # always say "missing" for anything not given as a full path.
    import shutil
    return shutil.which(path) is not None


_NT_PREFIX = "\\??\\"
_EXE_OR_SYS = re.compile(r"^(.*?\.(exe|sys))(?=\s|$)", re.IGNORECASE)
_START_TYPE_NAMES = {0: "Boot", 1: "System", 2: "Automatic", 3: "Manual", 4: "Disabled"}


def check_orphaned_services() -> List[Finding]:
    """A service or driver whose ImagePath names a program that no longer
    exists on disk -- the other half of `check_orphaned_scheduled_tasks`,
    deferred out of the original System Health design because
    `HKLM\\SYSTEM\\CurrentControlSet\\Services` is a much larger, more
    security-sensitive registry area. Reading it is no more dangerous than
    reading anything else here; only writing to it would be.

    Pure registry, like `service_audit.read_startup_flags` -- one open of
    the Services key, then one per-service subkey. A single unreadable
    service is skipped, not fatal; the whole key failing to open is
    reported as a refusal, never as "nothing found".

    A relative ImagePath (nearly every driver: `System32\\drivers\\ACPI.sys`)
    resolves against %SystemRoot%, not the working directory -- getting that
    wrong turned 736 perfectly healthy drivers on this real machine into 201
    false "missing" results before this was fixed. Confirmed against the
    real machine: 2 genuine orphans out of 831 services, both explicable
    (HWiNFO64's kernel driver extracts to %TEMP% and is expected to vanish
    between runs; a leftover WinSetupMon.sys boot-start driver entry).
    """
    import winreg
    try:
        root = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SYSTEM\CurrentControlSet\Services",
                              0, winreg.KEY_READ)
    except OSError as exc:
        return [Finding(
            id="orphaned_services_refused",
            title="Could not enumerate services",
            detail=str(exc), severity="warning")]
    findings: List[Finding] = []
    with root:
        index = 0
        while True:
            try:
                name = winreg.EnumKey(root, index)
            except OSError as exc:
                logger.debug("service enumeration ended at index %d: %s", index, exc)
                break
            index += 1
            try:
                with winreg.OpenKey(root, name, 0, winreg.KEY_READ) as key:
                    try:
                        image_path = winreg.QueryValueEx(key, "ImagePath")[0]
                    except FileNotFoundError:
                        logger.debug("service %s has no ImagePath (a pseudo-service, e.g. a driver group)", name)
                        continue
                    try:
                        start = winreg.QueryValueEx(key, "Start")[0]
                    except FileNotFoundError:
                        start = None
            except OSError as exc:
                logger.debug("service key %s unreadable: %s", name, exc)
                continue
            program = _service_program_path(image_path)
            if program and not _service_program_exists(program):
                findings.append(_orphan_service_finding(name, image_path, program, start))
    return findings


def _service_program_path(image_path: str) -> Optional[str]:
    """The .exe/.sys an ImagePath value names, or None for the rare value
    that names neither (a pseudo-service with no real backing file)."""
    text = os.path.expandvars((image_path or "").strip())
    if text.lower().startswith(r"\systemroot"):
        text = system_root() + text[len(r"\systemroot"):]
    if text.startswith(_NT_PREFIX):
        text = text[len(_NT_PREFIX):]
    if text.startswith('"'):
        end = text.find('"', 1)
        program = text[1:end] if end > 0 else text[1:]
    else:
        match = _EXE_OR_SYS.match(text)
        program = match.group(1) if match else text
    if not program.lower().endswith((".exe", ".sys")):
        return None
    return program


def _service_program_exists(program: str) -> bool:
    if not os.path.isabs(program):
        program = os.path.join(system_root(), program)
    return os.path.exists(program)


def _orphan_service_finding(name: str, image_path: str, program: str, start: Optional[int]) -> Finding:
    start_name = _START_TYPE_NAMES.get(start, "unknown")
    boot_critical = start in (0, 1)
    return Finding(
        id=f"orphaned_service:{name}",
        title=f"Service '{name}' points at a missing file",
        detail=(
            f"ImagePath '{image_path}' resolves to '{program}', which does not exist. "
            f"Start type: {start_name}."
            + (" A boot/system-start driver missing its file can surface as a boot "
               "warning even though nothing currently depends on it."
               if boot_critical else
               " Usually a leftover registry entry from an uninstalled program or "
               "driver -- harmless unless something still tries to start it.")
        ),
        severity="warning" if boot_critical else "info",
        jump="Services",
    )


def _orphan_startup_finding(
    name: str,
    source: str,
    scope: str,
    command: str,
    exe: str,
    enabled: Optional[bool],
) -> Finding:
    state_str = "enabled" if enabled is True else ("disabled" if enabled is False else "unknown")
    is_active = enabled is not False
    return Finding(
        id=f"orphaned_startup:{source}:{scope}:{name}",
        title=f"Startup item '{name}' points at a missing file",
        detail=(
            f"Startup item '{name}' ({source}, {scope}) runs '{exe}', which does not exist on disk. "
            + ("Because this startup item is active, Windows attempts to launch it at logon, "
               "causing delayed shell startup or silent launch errors."
               if is_active else
               "The item is currently disabled in StartupApproved, but the entry remains in the "
               "registry/startup folder as dead configuration.")
        ),
        severity="warning" if is_active else "info",
        evidence=(
            f"Name: {name}\n"
            f"Source: {source} ({scope})\n"
            f"Configured command: {command}\n"
            f"Resolved executable: {exe}\n"
            f"Status: {state_str}"
        ),
        jump="Startup & Boot",
    )


def check_orphaned_startup_entries(
    run_items: Optional[List] = None,
    folders: Optional[List[Tuple[str, str]]] = None,
) -> List[Finding]:
    """Audit Run keys and Startup folders for entries pointing to missing files.

    When software is uninstalled, shortcuts and registry Run values often remain
    behind. Active orphaned entries cause Windows to attempt launching non-existent
    binaries at user logon, leading to shell delays or popup errors.
    """
    findings: List[Finding] = []
    try:
        from modules.startup_manager.persistence import (
            Inventory, read_run_keys, startup_folders, lnk_target, resolve_command,
        )
    except Exception as exc:
        logger.debug("Could not import persistence engine: %s", exc)
        return findings

    try:
        if run_items is None:
            inv = Inventory()
            read_run_keys(inv)
            items = inv.items
        else:
            items = run_items

        for item in items:
            exe, _ = resolve_command(item.command)
            if exe and not os.path.isfile(exe):
                findings.append(_orphan_startup_finding(
                    name=item.name, source=item.source, scope=item.scope,
                    command=item.command, exe=exe, enabled=item.enabled,
                ))

        target_folders = startup_folders() if folders is None else folders
        for folder_scope, folder_path in target_folders:
            if not os.path.isdir(folder_path):
                continue
            try:
                folder_files = os.listdir(folder_path)
            except OSError as exc:
                logger.debug("Startup folder %s unreadable: %s", folder_path, exc)
                continue
            for f in folder_files:
                if f.lower() == "desktop.ini":
                    continue
                full_path = os.path.join(folder_path, f)
                target_cmd = lnk_target(full_path) if f.lower().endswith(".lnk") else full_path
                exe, _ = resolve_command(target_cmd or full_path)
                if exe and not os.path.isfile(exe):
                    findings.append(_orphan_startup_finding(
                        name=f, source="Startup folder", scope=folder_scope,
                        command=target_cmd or full_path, exe=exe, enabled=True,
                    ))
    except Exception as exc:
        logger.debug("Error auditing startup entries: %s", exc, exc_info=True)

    return findings


def check_hardware_errors(days: int = 30) -> List[Finding]:
    """Microsoft-Windows-WHEA-Logger events -- Windows' own standard channel
    for corrected and uncorrected hardware errors (failing RAM, CPU, PCIe
    links), the same source `mcelog`/`rasdaemon` read on Linux. Reported as
    a summary (count, level, most recent message) rather than the raw WHEA
    payload: parsing a memory address or error-source ID out of that binary
    payload without a real one to test against would be guessing at its
    shape, and this machine currently logs zero WHEA events to verify
    against -- confirmed clean, not merely untested.
    """
    script = (
        "$ErrorActionPreference='Stop';"
        f"$f=@{{LogName='System';ProviderName='Microsoft-Windows-WHEA-Logger';"
        f"StartTime=(Get-Date).AddDays(-{int(days)})}};"
        "try{$e=Get-WinEvent -FilterHashtable $f -MaxEvents 500}"
        "catch{if($_.FullyQualifiedErrorId -like '*NoMatchingEventsFound*'){'[]';exit 0}else{throw}};"
        "@($e|%{[pscustomobject]@{Level=$_.LevelDisplayName;"
        "Time=$_.TimeCreated.ToString('yyyy-MM-dd HH:mm:ss');"
        "Message=(($_.Message -split \"`n\")[0])}})|ConvertTo-Json -Compress")
    try:
        result = subprocess.run(
            [powershell_exe(), "-NoProfile", "-NonInteractive", "-Command", script],
            capture_output=True, text=True, timeout=30,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    except (OSError, subprocess.SubprocessError) as e:
        return [Finding(id="hardware_errors_refused", title="Could not read hardware error events",
                        detail=str(e), severity="warning")]
    if result.returncode != 0:
        return [Finding(id="hardware_errors_refused", title="Could not read hardware error events",
                        detail=(result.stderr or result.stdout or "refused").strip()[:200],
                        severity="warning")]
    import json
    try:
        data = json.loads(result.stdout.strip() or "[]")
    except ValueError:
        return [Finding(id="hardware_errors_refused", title="Could not read hardware error events",
                        detail="Response was not JSON.", severity="warning")]
    if isinstance(data, dict):
        data = [data]
    if not data:
        return []
    fatal = [r for r in data if (r.get("Level") or "").lower() in ("error", "critical")]
    latest = max(data, key=lambda r: r.get("Time") or "")
    return [Finding(
        id="hardware_errors",
        title=f"{len(data)} hardware error event(s) in the last {days} days",
        detail=("Windows' own WHEA hardware-error log (corrected and uncorrected CPU/RAM/PCIe "
                f"errors). Most recent ({latest.get('Level', '?')}, {latest.get('Time', '?')}): "
                f"{(latest.get('Message') or '').strip()}"),
        severity="warning" if fatal else "info",
    )]


def check_upgrade_headroom() -> Finding:
    """Free space on the system drive against a practical minimum for a
    feature update -- NOT an official Microsoft figure (Microsoft
    publishes a 64 GB *install* minimum for Windows 11 itself, not a
    per-upgrade free-space number), stated as an approximation in the
    UI text itself so nobody mistakes this for an authoritative number."""
    import shutil as _shutil
    system_drive = os.environ.get("SystemDrive", "C:") + "\\"
    total, used, free = _shutil.disk_usage(system_drive)
    free_gb = free / (1024 ** 3)
    threshold_gb = 20  # a commonly-cited practical minimum, not an official one
    if free_gb < threshold_gb:
        return Finding(
            id="upgrade_headroom",
            title=f"Only {free_gb:.1f} GB free on {system_drive}",
            detail=(
                f"Feature updates commonly need roughly {threshold_gb} GB "
                "of free space to install (a practical rule of thumb, not "
                "an official Microsoft minimum) -- you're below that."
            ),
            severity="warning",
        )
    return Finding(
        id="upgrade_headroom",
        title=f"{free_gb:.1f} GB free on {system_drive}",
        detail=f"Above the ~{threshold_gb} GB practical minimum for a feature update.",
        severity="info",
    )


def check_crash_control() -> List[Finding]:
    """Audit Windows BSOD / crash dump configuration in CrashControl.

    A machine where CrashDumpEnabled is 0 produces no crash dumps on BSOD,
    preventing root-cause analysis. If AutoReboot is 0, the system hangs
    indefinitely on the bugcheck screen until manually power-cycled.
    """
    import winreg
    try:
        with winreg.OpenKey(
            winreg.HKEY_LOCAL_MACHINE,
            r"SYSTEM\CurrentControlSet\Control\CrashControl",
            0,
            winreg.KEY_READ,
        ) as k:
            try:
                dump_type = winreg.QueryValueEx(k, "CrashDumpEnabled")[0]
            except FileNotFoundError:
                dump_type = None
            try:
                auto_reboot = winreg.QueryValueEx(k, "AutoReboot")[0]
            except FileNotFoundError:
                auto_reboot = None
            try:
                log_event = winreg.QueryValueEx(k, "LogEvent")[0]
            except FileNotFoundError:
                log_event = None
    except OSError as exc:
        logger.debug("CrashControl unreadable: %s", exc)
        return [Finding(
            id="crash_control_refused",
            title="Could not read CrashControl configuration",
            detail=str(exc),
            severity="info",
            jump="Diagnose",
        )]

    findings: List[Finding] = []
    dump_names = {
        0: "None (Disabled)",
        1: "Complete memory dump",
        2: "Kernel memory dump",
        3: "Small memory dump (Minidump)",
        7: "Automatic memory dump",
    }

    if dump_type == 0:
        findings.append(Finding(
            id="crash_dumps_disabled",
            title="Crash dumps are disabled",
            detail="Windows is configured not to write a memory dump when a Blue Screen (BSOD) occurs. Without memory dumps, diagnosing system crashes or hardware faults is impossible.",
            severity="warning",
            evidence="CrashDumpEnabled=0 in HKLM\\SYSTEM\\CurrentControlSet\\Control\\CrashControl",
            jump="Diagnose",
        ))
    elif dump_type is not None:
        findings.append(Finding(
            id="crash_dump_config",
            title=f"Crash dumps configured ({dump_names.get(dump_type, f'Type {dump_type}')})",
            detail=f"Windows will save a {dump_names.get(dump_type, 'dump')} on system failure.",
            severity="info",
            evidence=f"CrashDumpEnabled={dump_type}, AutoReboot={auto_reboot}, LogEvent={log_event}",
            jump="Diagnose",
        ))

    if auto_reboot == 0:
        findings.append(Finding(
            id="auto_reboot_disabled",
            title="Automatic reboot on system failure is disabled",
            detail="When a BSOD occurs, the system will remain frozen on the bluescreen indefinitely instead of restarting automatically.",
            severity="warning",
            evidence="AutoReboot=0 in HKLM\\SYSTEM\\CurrentControlSet\\Control\\CrashControl",
            jump="Diagnose",
        ))

    return findings


def check_print_queue() -> List[Finding]:
    """Check for stuck print job files in %SystemRoot%\\System32\\spool\\PRINTERS.

    Orphaned spool files (.SHD/.SPL) left by aborted print jobs or stalled printers
    cause spoolsv.exe high CPU, spooler crashes, or block all subsequent print jobs.
    """
    spool_dir = os.path.join(system_root(), "System32", "spool", "PRINTERS")
    if not os.path.exists(spool_dir):
        return []
    try:
        entries = os.listdir(spool_dir)
        spool_files = [f for f in entries if f.lower().endswith((".shd", ".spl"))]
    except OSError as exc:
        logger.warning("spool\\PRINTERS unreadable: %s", exc)
        return [Finding(
            id="print_queue_refused",
            title="Could not inspect print spooler queue",
            detail="Access to the print spooler folder was denied or failed. Run as Administrator to inspect stuck print jobs.",
            severity="info",
            evidence=str(exc),
            jump="Quick Fix",
        )]

    if not spool_files:
        return []

    return [Finding(
        id="stuck_print_jobs",
        title=f"{len(spool_files)} stuck print spool file(s) in queue",
        detail=(
            f"Found {len(spool_files)} orphaned .SHD/.SPL file(s) in {spool_dir}. "
            "Stuck spool files can stall the Print Spooler or block printing until cleared."
        ),
        severity="warning",
        evidence=", ".join(spool_files[:10]) + (f" (+{len(spool_files)-10} more)" if len(spool_files) > 10 else ""),
        jump="Quick Fix",
        fix_cmd=r"net stop spooler & del /Q /F %SystemRoot%\System32\spool\PRINTERS\* & net start spooler",
    )]


def check_driver_blocklist() -> Finding:
    """Check Microsoft Vulnerable Driver Blocklist (WDAC / HVCI driver blocklist).

    When enabled, Windows blocks known vulnerable third-party drivers with known
    security flaws from loading, mitigating Bring Your Own Vulnerable Driver (BYOVD)
    privilege escalation attacks.
    """
    import winreg
    try:
        with winreg.OpenKey(
            winreg.HKEY_LOCAL_MACHINE,
            r"SYSTEM\CurrentControlSet\Control\CI\Config",
            0,
            winreg.KEY_READ,
        ) as k:
            val, _ = winreg.QueryValueEx(k, "VulnerableDriverBlocklistEnable")
            enabled = bool(val)
    except FileNotFoundError:
        enabled = False
    except OSError as exc:
        logger.debug("VulnerableDriverBlocklist unreadable: %s", exc)
        return Finding(
            id="driver_blocklist_unknown",
            title="Could not check Vulnerable Driver Blocklist",
            detail=str(exc),
            severity="info",
            jump="Security Dashboard",
        )

    if not enabled:
        return Finding(
            id="vulnerable_driver_blocklist_disabled",
            title="Microsoft Vulnerable Driver Blocklist is disabled",
            detail="The kernel does not enforce Microsoft's list of blocked drivers with known security vulnerabilities, leaving the system exposed to Bring Your Own Vulnerable Driver (BYOVD) attacks.",
            severity="warning",
            evidence="VulnerableDriverBlocklistEnable=0 or missing under HKLM\\SYSTEM\\CurrentControlSet\\Control\\CI\\Config",
            jump="Security Dashboard",
        )
    return Finding(
        id="vulnerable_driver_blocklist_enabled",
        title="Microsoft Vulnerable Driver Blocklist is active",
        detail="The kernel blocks drivers with known security vulnerabilities from loading.",
        severity="info",
        evidence="VulnerableDriverBlocklistEnable=1 under HKLM\\SYSTEM\\CurrentControlSet\\Control\\CI\\Config",
        jump="Security Dashboard",
    )


def check_vss_services() -> List[Finding]:
    """Check if Volume Shadow Copy (VSS) or Software Shadow Copy Provider (swprv) are disabled.

    Both services must not be disabled for restore points, shadow copies, and servicing rollbacks.
    """
    import winreg
    findings = []
    for svc_name, display_name in (
        ("VSS", "Volume Shadow Copy service"),
        ("swprv", "Microsoft Software Shadow Copy Provider"),
    ):
        try:
            with winreg.OpenKey(
                winreg.HKEY_LOCAL_MACHINE,
                rf"SYSTEM\CurrentControlSet\Services\{svc_name}",
                0,
                winreg.KEY_READ,
            ) as k:
                val, _ = winreg.QueryValueEx(k, "Start")
                if val == 4:  # Disabled
                    findings.append(Finding(
                        id=f"{svc_name.lower()}_service_disabled",
                        title=f"{display_name} is disabled",
                        detail=f"The {display_name} ({svc_name}) is configured as Disabled. System Restore point creation and servicing rollback will fail.",
                        severity="warning",
                        evidence=f"Start=4 under HKLM\\SYSTEM\\CurrentControlSet\\Services\\{svc_name}",
                        jump="Services",
                    ))
        except FileNotFoundError:
            logger.debug("VSS service %s key not found", svc_name)
        except OSError as exc:
            logger.debug("Could not read %s service key: %s", svc_name, exc)
    return findings


def check_fast_startup_uptime() -> Optional[Finding]:
    """Audit kernel uptime against Fast Startup hybrid shutdown state.

    Fast Startup retains kernel memory across shutdowns. If the machine
    has not undergone a full reboot in over 14 days, pending file renames, servicing transactions,
    and driver memory can cause latency or instability.
    """
    import winreg
    import ctypes

    try:
        # Check whether hibernation is enabled first. Fast Startup relies on
        # hiberfil.sys to write kernel state. If hibernation is disabled,
        # Fast Startup cannot function even if HiberbootEnabled is 1.
        system_drive = os.environ.get("SystemDrive", "C:")
        hiberfil = os.path.join(system_drive + "\\", "hiberfil.sys")
        hibernation_enabled = os.path.exists(hiberfil)
        if not hibernation_enabled:
            try:
                with winreg.OpenKey(
                    winreg.HKEY_LOCAL_MACHINE,
                    r"SYSTEM\CurrentControlSet\Control\Power",
                    0,
                    winreg.KEY_READ,
                ) as kp:
                    h_val, _ = winreg.QueryValueEx(kp, "HibernateEnabled")
                    hibernation_enabled = bool(h_val)
            except (FileNotFoundError, OSError) as exc:
                logger.debug("HibernateEnabled key/value not found: %s", exc)
        if not hibernation_enabled:
            return None

        fast_startup_enabled = True
        try:
            with winreg.OpenKey(
                winreg.HKEY_LOCAL_MACHINE,
                r"SYSTEM\CurrentControlSet\Control\Session Manager\Power",
                0,
                winreg.KEY_READ,
            ) as k:
                val, _ = winreg.QueryValueEx(k, "HiberbootEnabled")
                fast_startup_enabled = bool(val)
        except FileNotFoundError:
            logger.debug("HiberbootEnabled registry value not found, defaulting to True")

        if not fast_startup_enabled:
            return None

        # Uptime in milliseconds
        tick_ms = ctypes.windll.kernel32.GetTickCount64()
        days = tick_ms / (1000 * 60 * 60 * 24)
        if days >= 14.0:
            return Finding(
                id="fast_startup_prolonged_uptime",
                title=f"System has not had a full restart in {int(days)} days (Fast Startup active)",
                detail=(
                    "Windows Fast Startup saves the kernel session to disk during shutdown rather "
                    "than terminating it. A full restart is recommended to flush locked resources, "
                    "reset kernel pools, and apply pending driver/servicing updates."
                ),
                severity="info" if days < 30.0 else "warning",
                evidence=f"Kernel uptime: {days:.1f} days, HiberbootEnabled=1",
                jump="System Health",
            )
    except Exception as exc:
        logger.debug("Could not evaluate uptime or fast startup: %s", exc)
    return None


def check_scheduled_chkdsk() -> Optional[Finding]:
    """Check if a boot-time autochk (chkdsk) is queued in BootExecute."""
    import winreg
    try:
        with winreg.OpenKey(
            winreg.HKEY_LOCAL_MACHINE,
            r"SYSTEM\CurrentControlSet\Control\Session Manager",
            0,
            winreg.KEY_READ,
        ) as k:
            val, _ = winreg.QueryValueEx(k, "BootExecute")
            entries = val if isinstance(val, list) else [val]
            for entry in entries:
                if entry and isinstance(entry, str) and ("autochk /p" in entry or "\\??\\" in entry):
                    return Finding(
                        id="scheduled_chkdsk_pending",
                        title="File system check (chkdsk) is queued for next reboot",
                        detail=f"Windows will perform an autochk disk scan on next boot: '{entry.strip()}'.",
                        severity="warning",
                        evidence=f"BootExecute={val}",
                        jump="Disk Health",
                    )
    except FileNotFoundError:
        logger.debug("BootExecute registry value not found")
    except OSError as exc:
        logger.debug("Could not read BootExecute: %s", exc)
    return None


def check_wer_queue(max_reports: int = 50, max_mb: float = 500.0) -> Optional[Finding]:
    """Check for crash report and minidump buildup in Windows Error Reporting queue."""
    from core.windows_utils import program_data
    queue_path = os.path.join(program_data(), "Microsoft", "Windows", "WER", "ReportQueue")
    if not os.path.isdir(queue_path):
        return None
    try:
        entries = os.listdir(queue_path)
    except OSError as exc:
        logger.debug("WER ReportQueue unreadable: %s", exc)
        return None
    if not entries:
        return None
    total_bytes = 0
    try:
        for root, _dirs, files in os.walk(queue_path):
            for f in files:
                try:
                    total_bytes += os.path.getsize(os.path.join(root, f))
                except OSError as exc:
                    logger.debug("WER file size read failed for %s: %s", f, exc)
                    continue
    except OSError as exc:
        logger.debug("WER tree walk failed: %s", exc)
    size_mb = total_bytes / (1024 * 1024)
    count = len(entries)
    if count >= max_reports or size_mb >= max_mb:
        return Finding(
            id="wer_queue_buildup",
            title=f"Windows Error Reporting queue holds {count} crash report(s) ({size_mb:.1f} MB)",
            detail=(
                "Crash packages and minidumps are accumulating in the WER ReportQueue without "
                "being cleared. This indicates recurring application crashes or disabled telemetry "
                "upload services."
            ),
            severity="warning",
            evidence=f"{count} report folders in {queue_path}, total size {size_mb:.1f} MB",
            jump="Quick Fix",
        )
    return Finding(
        id="wer_queue_buildup",
        title=f"{count} crash report(s) in Windows Error Reporting queue ({size_mb:.1f} MB)",
        detail="Pending crash reports awaiting upload or cleanup.",
        severity="info",
        evidence=f"{count} report folders in {queue_path}",
        jump="Quick Fix",
    )


def check_safeboot_active() -> Optional[Finding]:
    """Check if Windows is currently operating in Safe Mode."""
    import winreg
    try:
        with winreg.OpenKey(
            winreg.HKEY_LOCAL_MACHINE,
            r"SYSTEM\CurrentControlSet\Control\SafeBoot\Option",
            0,
            winreg.KEY_READ,
        ) as k:
            val, _ = winreg.QueryValueEx(k, "OptionValue")
            mode_map = {1: "Minimal", 2: "Network", 3: "Directory Services Repair"}
            mode_name = mode_map.get(val, f"Mode {val}")
            return Finding(
                id="safeboot_active",
                title=f"Windows is running in Safe Mode ({mode_name})",
                detail=(
                    "The system was booted into Safe Mode. Many drivers, services, and hardware "
                    "acceleration features are disabled until a normal reboot."
                ),
                severity="warning",
                evidence=f"OptionValue={val} under HKLM\\SYSTEM\\CurrentControlSet\\Control\\SafeBoot\\Option",
                jump="Startup & Boot",
            )
    except (FileNotFoundError, OSError):
        return None


def check_vss_writers() -> List[Finding]:
    """Check live status of VSS writers via vssadmin list writers.

    A failed or waiting VSS writer causes System Restore point creation and
    Windows servicing backup/restore transactions to fail.
    """
    import subprocess
    cmd = ["vssadmin", "list", "writers"]
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=15,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
    except (OSError, subprocess.SubprocessError) as exc:
        logger.warning("vssadmin list writers could not be run: %s", exc)
        return [Finding(
            id="vss_writers_refused",
            title="Could not query VSS writers",
            detail="Failed to execute vssadmin to inspect Volume Shadow Copy writers.",
            severity="info",
            evidence=str(exc),
            jump="Quick Fix",
        )]

    if proc.returncode != 0:
        reason = (proc.stderr or proc.stdout or f"exit {proc.returncode}").strip()[:200]
        logger.warning("vssadmin list writers refused (exit %d): %s", proc.returncode, reason)
        return [Finding(
            id="vss_writers_refused",
            title="Could not query VSS writers",
            detail="vssadmin could not list Volume Shadow Copy writers (typically requires Administrator privileges).",
            severity="info",
            evidence=reason,
            jump="Quick Fix",
        )]

    findings = []
    current_writer = None
    current_state = None
    current_error = None

    for line in proc.stdout.splitlines():
        s = line.strip()
        if s.startswith("Writer name:"):
            if current_writer and (current_state != "[1] Stable" or current_error != "No error"):
                safe_id = re.sub(r"[^a-zA-Z0-9_]", "_", current_writer).lower()[:32]
                findings.append(Finding(
                    id=f"vss_writer_failed_{safe_id}",
                    title=f"VSS Writer '{current_writer}' in error state",
                    detail=f"VSS writer '{current_writer}' reported state '{current_state}' with error '{current_error}'. Backups and restore points will fail until restarted.",
                    severity="error" if current_error != "No error" else "warning",
                    evidence=f"vssadmin: State={current_state}, Last error={current_error}",
                    jump="Quick Fix",
                ))
            current_writer = s.split(":", 1)[1].strip().strip("'\"")
            current_state = None
            current_error = None
        elif s.startswith("State:"):
            current_state = s.split(":", 1)[1].strip()
        elif s.startswith("Last error:"):
            current_error = s.split(":", 1)[1].strip()

    if current_writer and (current_state != "[1] Stable" or current_error != "No error"):
        safe_id = re.sub(r"[^a-zA-Z0-9_]", "_", current_writer).lower()[:32]
        findings.append(Finding(
            id=f"vss_writer_failed_{safe_id}",
            title=f"VSS Writer '{current_writer}' in error state",
            detail=f"VSS writer '{current_writer}' reported state '{current_state}' with error '{current_error}'. Backups and restore points will fail until restarted.",
            severity="error" if current_error != "No error" else "warning",
            evidence=f"vssadmin: State={current_state}, Last error={current_error}",
            jump="Quick Fix",
        ))

    return findings


def check_trim_status() -> Optional[Finding]:
    """Check whether TRIM is enabled on the system via fsutil.

    When DisableDeleteNotify is 1, TRIM operations are blocked, causing SSD
    performance and lifespan degradation.
    """
    import subprocess
    try:
        proc = subprocess.run(
            ["fsutil", "behavior", "query", "DisableDeleteNotify"],
            capture_output=True,
            text=True,
            timeout=10,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
    except (OSError, subprocess.SubprocessError) as exc:
        logger.debug("fsutil DisableDeleteNotify failed: %s", exc)
        return None

    if proc.returncode != 0:
        logger.debug("fsutil DisableDeleteNotify refused: %s", proc.stderr.strip()[:100])
        return None

    disabled_fs = []
    for line in proc.stdout.splitlines():
        if "DisableDeleteNotify = 1" in line:
            fs_name = "NTFS" if "NTFS" in line else ("ReFS" if "ReFS" in line else "Storage")
            disabled_fs.append(fs_name)

    if disabled_fs:
        return Finding(
            id="ssd_trim_disabled",
            title=f"SSD TRIM is disabled ({', '.join(disabled_fs)})",
            detail=f"TRIM (Delete Notification) is currently disabled for {', '.join(disabled_fs)}. SSD drive wear leveling and write performance are degraded.",
            severity="warning",
            evidence=f"fsutil: DisableDeleteNotify=1 for {', '.join(disabled_fs)}",
            jump="Tweaks",
            fix_cmd="fsutil behavior set DisableDeleteNotify 0",
        )
    return None


def check_nvme_wear() -> List[Finding]:
    """Check physical SSD and NVMe drives for critical wear (>=90%) or uncorrected errors."""
    try:
        from modules.disk_health import physical_disks as pd
        scan = pd.list_physical_disks()
        if not scan.available or not scan.disks:
            return []
        out: List[Finding] = []
        for disk in scan.disks:
            name = disk.friendly_name or f"Disk {disk.device_id}"
            if disk.wear_pct is not None and disk.wear_pct >= 90:
                out.append(Finding(
                    id=f"nvme_wear_{disk.device_id}",
                    title=f"Critical SSD wear ({disk.wear_pct}%) on {name}",
                    detail=(
                        f"{name} has reached {disk.wear_pct}% of its rated flash endurance. "
                        "Drive replacement is recommended soon to prevent unexpected data loss."
                    ),
                    severity="warning",
                    evidence=f"PhysicalDisk {disk.device_id}: Wear={disk.wear_pct}% Serial={disk.serial}",
                    jump="Disk Health",
                ))
            if disk.read_errors_uncorrected is not None and disk.read_errors_uncorrected > 0:
                out.append(Finding(
                    id=f"nvme_read_errors_{disk.device_id}",
                    title=f"Uncorrected read errors on {name}",
                    detail=f"{name} reported {disk.read_errors_uncorrected} uncorrected read errors at the storage controller level.",
                    severity="warning",
                    evidence=f"PhysicalDisk {disk.device_id}: ReadErrorsUncorrected={disk.read_errors_uncorrected}",
                    jump="Disk Health",
                ))
        return out
    except Exception as exc:
        logger.debug("check_nvme_wear error: %s", exc)
        return []


def parse_reagent_xml(xml_content: str) -> dict:
    """Extract WinRE state facts from ReAgent.xml."""
    import xml.etree.ElementTree as ET
    facts = {}
    try:
        root = ET.fromstring(xml_content)
        elem = root.find("InstallState")
        if elem is not None:
            facts["install_state"] = elem.attrib.get("state", "").strip()
        loc = root.find("WinreLocation")
        if loc is not None:
            facts["winre_location"] = loc.attrib.get("path", "").strip()
        bcd = root.find("WinreBCD")
        if bcd is not None:
            facts["winre_bcd"] = bcd.attrib.get("id", "").strip()
    except Exception as exc:
        logger.debug("Failed to parse ReAgent.xml: %s", exc)
    return facts


def check_winre_status(reagent_path: Optional[str] = None) -> Optional[Finding]:
    """Check whether Windows Recovery Environment (WinRE) is enabled.

    Reads C:\\Windows\\System32\\Recovery\\ReAgent.xml directly without needing elevation.
    When InstallState is 0 or WinRE is unconfigured, automatic startup repair, recovery
    environment boots on BSOD, and servicing recovery updates cannot run.
    """
    path = reagent_path or os.path.join(system_root(), "System32", "Recovery", "ReAgent.xml")
    if not os.path.exists(path):
        return Finding(
            id="winre_missing",
            title="Windows Recovery Environment (WinRE) is not configured",
            detail="ReAgent.xml was not found in System32\\Recovery. Recovery features are absent or unconfigured.",
            severity="warning",
            evidence=f"File not found: {path}",
            jump="Quick Fix",
        )
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            content = fh.read()
    except OSError as exc:
        logger.debug("Could not read %s: %s", path, exc)
        return Finding(
            id="winre_unreadable",
            title="Could not check Windows Recovery Environment (WinRE)",
            detail=f"ReAgent.xml could not be opened: {exc}",
            severity="info",
            evidence=str(exc),
            jump="Quick Fix",
        )

    facts = parse_reagent_xml(content)
    state = facts.get("install_state", "")
    if state == "0":
        loc = facts.get("winre_location") or "unknown"
        return Finding(
            id="winre_disabled",
            title="Windows Recovery Environment (WinRE) is disabled",
            detail=(
                "The Windows Recovery Environment is currently disabled. Automatic startup repair, "
                "diagnostic recovery, and recovery partition updates will fail until it is enabled. "
                "Enable it with 'reagentc /enable' in Quick Fix."
            ),
            severity="warning",
            evidence=f"ReAgent.xml: InstallState={state} (Disabled), Location={loc}",
            jump="Quick Fix",
            fix_cmd="reagentc /enable",
        )
    return None


def check_pagefile_config() -> Optional[Finding]:
    """Audit whether a Windows paging file (virtual memory) is configured.

    If paging is disabled, Windows cannot write crash dumps on BSOD, and
    exhaustion of physical RAM triggers immediate process termination.
    Pure registry read from HKLM\\SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Memory Management.
    """
    import winreg
    try:
        with winreg.OpenKey(
            winreg.HKEY_LOCAL_MACHINE,
            r"SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management",
            0,
            winreg.KEY_READ,
        ) as key:
            try:
                paging_files, _ = winreg.QueryValueEx(key, "PagingFiles")
            except FileNotFoundError:
                paging_files = None
            try:
                existing, _ = winreg.QueryValueEx(key, "ExistingPageFiles")
            except FileNotFoundError:
                existing = None
    except OSError as exc:
        logger.debug("could not read Memory Management registry: %s", exc)
        return None

    configured = []
    if isinstance(paging_files, list):
        configured = [p for p in paging_files if p and p.strip()]
    elif isinstance(paging_files, str) and paging_files.strip():
        configured = [paging_files.strip()]

    existing_files = []
    if isinstance(existing, list):
        existing_files = [p for p in existing if p and p.strip()]
    elif isinstance(existing, str) and existing.strip():
        existing_files = [existing.strip()]

    if not configured and not existing_files:
        return Finding(
            id="pagefile_disabled",
            title="Paging file (virtual memory) is disabled",
            detail=(
                "No paging file is configured or active on the system. Running without a "
                "paging file prevents Windows from writing memory crash dumps (BSOD dumps) "
                "and causes applications to crash immediately if physical RAM is exhausted."
            ),
            severity="warning",
            evidence="Memory Management: PagingFiles is empty or absent",
            jump="Tweaks",
        )
    return None


def check_crash_dump_files(
    min_warning_mb: float = 200.0,
    memory_dmp_path: Optional[str] = None,
    minidump_dir: Optional[str] = None,
) -> List[Finding]:
    """Check for previous crash dumps (MEMORY.DMP or Minidumps) on disk.

    A kernel memory dump can take several gigabytes of SSD space and indicates
    an unaddressed BSOD/system failure. Minidumps indicate previous bugchecks.
    """
    findings: List[Finding] = []

    # 1. MEMORY.DMP
    mem_path = memory_dmp_path or os.path.join(system_root(), "MEMORY.DMP")
    try:
        if os.path.isfile(mem_path):
            size = os.path.getsize(mem_path)
            mtime = os.path.getmtime(mem_path)
            mtime_str = datetime.fromtimestamp(mtime).strftime("%Y-%m-%d %H:%M")
            if size >= 1024 * 1024 * 1024:
                size_str = f"{size / (1024 ** 3):.2f} GB"
            else:
                size_str = f"{size / (1024 ** 2):.1f} MB"

            size_mb = size / (1024 * 1024)
            is_warn = size_mb >= min_warning_mb
            findings.append(Finding(
                id="memory_dump_file_present",
                title=f"Kernel crash dump file present ({size_str} in MEMORY.DMP)",
                detail=(
                    f"A previous system crash (BSOD) saved a memory dump to '{mem_path}' "
                    f"({size_str}) on {mtime_str}. Large crash dumps consume substantial system drive space. "
                    "Analyze in Crash Dumps or clean up once resolved."
                ),
                severity="warning" if is_warn else "info",
                evidence=f"Path: {mem_path}\nSize: {size:,} bytes ({size_str})\nDate: {mtime_str}",
                jump="Diagnose",
            ))
    except OSError as exc:
        logger.debug("MEMORY.DMP check failed: %s", exc)

    # 2. Minidump directory
    mini_dir = minidump_dir or os.path.join(system_root(), "Minidump")
    try:
        if os.path.isdir(mini_dir):
            entries = [f for f in os.listdir(mini_dir) if f.lower().endswith(".dmp")]
            if entries:
                total_bytes = 0
                newest_mtime = 0.0
                for fname in entries:
                    fpath = os.path.join(mini_dir, fname)
                    try:
                        fstat = os.stat(fpath)
                        total_bytes += fstat.st_size
                        if fstat.st_mtime > newest_mtime:
                            newest_mtime = fstat.st_mtime
                    except OSError as exc:
                        logger.debug("Minidump file stat failed for %s: %s", fname, exc)
                        continue

                total_mb = total_bytes / (1024 * 1024)
                if total_bytes >= 1024 * 1024 * 1024:
                    total_str = f"{total_bytes / (1024 ** 3):.2f} GB"
                else:
                    total_str = f"{total_mb:.1f} MB"

                newest_str = (
                    datetime.fromtimestamp(newest_mtime).strftime("%Y-%m-%d %H:%M")
                    if newest_mtime else "unknown"
                )
                is_warn = len(entries) >= 3 or total_mb >= 50.0
                findings.append(Finding(
                    id="minidump_files_present",
                    title=f"{len(entries)} kernel minidump file(s) present ({total_str})",
                    detail=(
                        f"{len(entries)} crash minidump(s) from previous Blue Screen (BSOD) bugchecks "
                        f"were found in '{mini_dir}'. Analyze them in Crash Dumps to identify faulting drivers."
                    ),
                    severity="warning" if is_warn else "info",
                    evidence=(
                        f"Directory: {mini_dir}\nFiles: {len(entries)}\n"
                        f"Total size: {total_bytes:,} bytes ({total_str})\nMost recent: {newest_str}"
                    ),
                    jump="Diagnose",
                ))
    except OSError as exc:
        logger.debug("Minidump dir check failed: %s", exc)

    return findings


_CRITICAL_HOST_PATTERN = re.compile(
    r"(^|\.)(microsoft|windowsupdate|msftconnecttest|live|office|bing)\.com$", re.IGNORECASE
)


def check_hosts_file(hosts_path: Optional[str] = None) -> Optional[Finding]:
    """Check the Windows hosts file for domain overrides or redirections.

    Detects if system domains (Microsoft, Windows Update) or other destinations
    are intercepted in %SystemRoot%\\System32\\drivers\\etc\\hosts.
    """
    path = hosts_path or os.path.join(system_root(), "System32", "drivers", "etc", "hosts")
    if not os.path.isfile(path):
        return None
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            raw_lines = f.readlines()
    except OSError as exc:
        logger.debug("hosts file unreadable: %s", exc)
        return None

    mappings: List[Tuple[str, str]] = []
    intercepted_critical: List[str] = []

    for raw in raw_lines:
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        parts = line.split()
        if len(parts) >= 2:
            ip = parts[0]
            for host in parts[1:]:
                host_clean = host.strip().lower()
                if not host_clean or host_clean in ("localhost", "localhost.localdomain", "broadcasthost"):
                    continue
                mappings.append((ip, host_clean))
                if _CRITICAL_HOST_PATTERN.search(host_clean):
                    intercepted_critical.append(f"{ip} -> {host_clean}")

    if intercepted_critical:
        sample = "\n".join(intercepted_critical[:8])
        return Finding(
            id="hosts_file_critical_redirect",
            title=f"Hosts file redirects {len(intercepted_critical)} Microsoft/Windows Update domain(s)",
            detail=(
                "The Windows hosts file contains active redirections for critical Microsoft or "
                "Windows Update domains. This can block Windows updates, activation, or telemetry, "
                "or indicate a malicious DNS hijack."
            ),
            severity="warning",
            evidence=f"File: {path}\nActive redirects:\n{sample}",
            jump="Network Diagnostics",
        )

    if mappings:
        count = len(mappings)
        sample = "\n".join(f"{ip} -> {h}" for ip, h in mappings[:8])
        if count > 8:
            sample += f"\n... and {count - 8} more"
        return Finding(
            id="hosts_file_custom_entries",
            title=f"Hosts file contains {count} custom domain mapping(s)",
            detail=(
                f"The Windows hosts file has {count} active host-to-IP overrides. "
                "Ensure these mappings are expected (e.g., local dev or ad-blocking) and not unwanted redirects."
            ),
            severity="info",
            evidence=f"File: {path}\nEntries:\n{sample}",
            jump="Network Diagnostics",
        )

    return None


def evaluate_measured_boot_json(data: Dict[str, Any], filepath: str = "") -> List[Finding]:
    """Evaluate Measured Boot JSON record for TPM presence, version, and attestation health."""
    out: List[Finding] = []
    health = data.get("HealthStatus", "")
    required = {item.get("Field"): item.get("Value") for item in data.get("Required", []) if isinstance(item, dict)}
    expected = {item.get("Field"): item.get("Value") for item in data.get("Expected", []) if isinstance(item, dict)}

    # Check TPM Presence
    if required.get("TpmPresent") is False:
        out.append(Finding(
            id="measured_boot_no_tpm",
            title="No TPM detected during Measured Boot",
            detail="Windows Measured Boot log reports that no TPM chip was detected. Windows Hello, BitLocker, and Device Guard operate with reduced security.",
            severity="warning",
            evidence=f"File: {filepath}\nHealthStatus: {health}\nTpmPresent: False",
            jump="Security Dashboard",
        ))
        return out

    # Check TPM 2.0 Minimum Version
    if required.get("TpmMeetsMinimumVersion") is False:
        out.append(Finding(
            id="measured_boot_tpm_outdated",
            title="TPM does not meet minimum version requirements",
            detail="The TPM does not meet the TPM 2.0 specification required for Windows 11 Measured Boot and device health attestation.",
            severity="warning",
            evidence=f"File: {filepath}\nHealthStatus: {health}\nTpmMeetsMinimumVersion: False",
            jump="Security Dashboard",
        ))

    # Check Responsiveness
    if required.get("TpmIsResponsive") is False:
        out.append(Finding(
            id="measured_boot_tpm_unresponsive",
            title="TPM was unresponsive during boot",
            detail="The TPM chip failed to respond to commands during Windows boot initialization.",
            severity="warning",
            evidence=f"File: {filepath}\nTpmIsResponsive: False",
            jump="Security Dashboard",
        ))

    # Check HealthStatus / Attestation
    if health and health.lower() != "attestable":
        failed_checks = []
        for fld, val in {**required, **expected}.items():
            if val is False:
                failed_checks.append(f"{fld}=False")
        detail_reasons = (", ".join(failed_checks)) if failed_checks else health
        out.append(Finding(
            id="measured_boot_attestation_failed",
            title=f"TPM attestation health check failed: {health}",
            detail=(
                f"Windows Measured Boot reports that the TPM cannot be attested ({detail_reasons}). "
                "Windows Hello, BitLocker TPM protection, and local device security features may be affected."
            ),
            severity="warning",
            evidence=f"File: {filepath}\nHealthStatus: {health}\nFailed checks: {', '.join(failed_checks) or 'None'}",
            jump="Security Dashboard",
        ))

    return out


def check_measured_boot(log_dir: Optional[str] = None) -> List[Finding]:
    """Inspect the latest Windows Measured Boot log for TPM attestation health.

    Measured Boot (%SystemRoot%\\Logs\\MeasuredBoot\\*.json) logs hardware
    TPM presence, responsiveness, version, PCR integrity, and EK/AIK attestation
    certificates. Unlike WMI Win32_Tpm, these logs are readable unelevated.
    """
    base_dir = log_dir or os.path.join(system_root(), "Logs", "MeasuredBoot")
    if not os.path.isdir(base_dir):
        return []
    try:
        files = sorted(glob.glob(os.path.join(base_dir, "*.json")), key=os.path.getmtime, reverse=True)
    except OSError as exc:
        logger.debug("MeasuredBoot directory unreadable: %s", exc)
        return []
    if not files:
        return []

    latest_file = files[0]
    try:
        with open(latest_file, "r", encoding="utf-16-le", errors="replace") as f:
            data = json.load(f)
    except (OSError, ValueError) as exc:
        logger.debug("MeasuredBoot JSON file unreadable: %s", exc)
        return []

    return evaluate_measured_boot_json(data, latest_file)


def all_findings() -> List[Finding]:
    findings = []
    pending = check_pending_servicing()
    if pending:
        findings.append(pending)
    safeboot = check_safeboot_active()
    if safeboot:
        findings.append(safeboot)
    winre_finding = check_winre_status()
    if winre_finding:
        findings.append(winre_finding)
    pagefile_finding = check_pagefile_config()
    if pagefile_finding:
        findings.append(pagefile_finding)
    findings.extend(check_measured_boot())
    findings.extend(check_orphaned_scheduled_tasks())
    findings.extend(check_orphaned_services())
    findings.extend(check_orphaned_startup_entries())
    findings.extend(check_hardware_errors())
    findings.extend(check_crash_control())
    findings.extend(check_crash_dump_files())
    hosts_finding = check_hosts_file()
    if hosts_finding:
        findings.append(hosts_finding)
    findings.extend(check_print_queue())
    findings.extend(check_vss_services())
    findings.extend(check_vss_writers())
    trim_finding = check_trim_status()
    if trim_finding:
        findings.append(trim_finding)
    findings.extend(check_nvme_wear())
    uptime_finding = check_fast_startup_uptime()
    if uptime_finding:
        findings.append(uptime_finding)
    chkdsk_finding = check_scheduled_chkdsk()
    if chkdsk_finding:
        findings.append(chkdsk_finding)
    wer_finding = check_wer_queue()
    if wer_finding:
        findings.append(wer_finding)
    findings.append(check_driver_blocklist())
    findings.append(check_upgrade_headroom())
    return findings


_SEVERITY_ORDER = {
    "error": 0,
    "danger": 0,
    "critical": 0,
    "warning": 1,
    "info": 2,
}

# Overlapping check IDs between health_checks.py and findings.py:
# if the canonical finding from findings.py is already present, skip the duplicate.
_OVERLAPPING_HEALTH_IDS = {
    "crash:dumps_disabled": "crash_dumps_disabled",
    "crash:hardware_whea": "hardware_errors",
}


def full_findings(is_cancelled=lambda: False) -> List[Finding]:
    """The quick set plus every live-machine check (slower: PowerShell, w32tm,
    the System log). Used by the System Health pane; the unattended stage keeps
    `all_findings()`."""
    from modules.system_health import health_checks
    findings = all_findings()
    existing_ids = {f.id for f in findings}
    for f in health_checks.run_all(is_cancelled=is_cancelled):
        canonical = _OVERLAPPING_HEALTH_IDS.get(f.id)
        if canonical and canonical in existing_ids:
            continue
        if f.id in existing_ids:
            continue
        existing_ids.add(f.id)
        findings.append(f)
    findings.sort(key=lambda f: _SEVERITY_ORDER.get(f.severity, 3))
    return findings
