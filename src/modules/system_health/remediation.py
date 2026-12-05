"""One-click remediation engine for System Health findings.

Qt-free and safe to import unelevated. Every remediation action is explicit,
reversible where possible, and compatible with Windows 11 Smart App Control
and PowerShell ConstrainedLanguage mode (no Add-Type, no top-level pywin32).
"""
from __future__ import annotations

import ctypes
import logging
import os
import re
import shutil
import subprocess
import winreg
from dataclasses import dataclass
from typing import Callable, List, Optional, Sequence, Tuple

from core.system_paths import powershell_exe, cmd_exe
from core.windows_utils import system_root

logger = logging.getLogger(__name__)

_CREATE_NO_WINDOW = 0x08000000
_SVC_PAREN_RE = re.compile(r"\(([A-Za-z0-9_.\-$]+)\)")
_MISSING_PATH_RE = re.compile(r"Folder does not exist:\s*(.+)$", re.IGNORECASE)


@dataclass(frozen=True)
class RemediationPlan:
    finding_id: str
    label: str
    description: str
    command_preview: str
    safety: str = "safe"        # "safe" (eligible for Fix All Safe) | "caution" (per-finding only)
    requires_admin: bool = True
    action_type: str = "cmds"   # "cmds" | "clean_path" | "disable_missing_fw" | "disable_fw_by_name" | "wu_reset" | "wer_clear" | "clear_dumps" | "shell_cmd"
    commands: Tuple[Tuple[str, ...], ...] = ()
    payload: Tuple[str, ...] = ()
    requires_reboot: bool = False


@dataclass
class RemediationResult:
    success: bool
    summary: str
    output: str = ""
    returncode: int = 0
    requires_reboot: bool = False


def _extract_service_names(evidence: str) -> List[str]:
    """Extract Windows service names from evidence lines like 'Display Name (SvcName): ...'."""
    names: List[str] = []
    for line in (evidence or "").splitlines():
        m = _SVC_PAREN_RE.search(line)
        if m:
            svc = m.group(1).strip()
            if svc and svc not in names:
                names.append(svc)
    return names


def _extract_missing_paths(evidence: str) -> List[str]:
    """Extract missing directory paths from path:missing evidence lines."""
    paths: List[str] = []
    for line in (evidence or "").splitlines():
        m = _MISSING_PATH_RE.search(line.strip())
        if m:
            p = m.group(1).strip()
            if p and p not in paths:
                paths.append(p)
    return paths


def _extract_evidence_lines(evidence: str) -> List[str]:
    """Extract unique, non-empty stripped lines from finding evidence."""
    items: List[str] = []
    for line in (evidence or "").splitlines():
        s = line.strip()
        if s and s not in items:
            items.append(s)
    return items


def _extract_missing_file_tasks(evidence: str) -> List[str]:
    """Extract scheduled task paths from evidence lines containing 0x80070002."""
    tasks: List[str] = []
    for line in (evidence or "").splitlines():
        if "0x80070002" not in line.lower():
            continue
        idx = line.find(":")
        if idx <= 0:
            continue
        task = line[:idx].strip()
        if task and task not in tasks:
            tasks.append(task)
    return tasks


def plan_remediation(finding) -> Optional[RemediationPlan]:
    """Return a safe, concrete RemediationPlan for a Finding, or None if manual-only."""
    if finding is None:
        return None
    fid = str(getattr(finding, "id", "") or "")
    evidence = str(getattr(finding, "evidence", "") or "")
    fix_cmd = str(getattr(finding, "fix_cmd", "") or "").strip()

    # 1. Windows Time service stopped / out of sync
    if fid == "time_sync":
        return RemediationPlan(
            finding_id=fid,
            label="Start & Resync Windows Time",
            description="Sets Windows Time (w32time) to Automatic, starts the service, and forces a clock resync.",
            command_preview="sc config w32time start= auto\nsc start w32time\nw32tm /resync /force",
            safety="safe",
            action_type="cmds",
            commands=(
                ("sc.exe", "config", "w32time", "start=", "auto"),
                ("sc.exe", "start", "w32time"),
                ("w32tm.exe", "/resync", "/force"),
            ),
        )

    # 2. WUDFRd driver load timeout (Start=3 Manual -> Start=2 Automatic)
    if fid.startswith("driver_load_failed_") and ("wudfrd" in fid.lower() or "wudfrd" in fix_cmd.lower() or "wudfrd" in evidence.lower()):
        return RemediationPlan(
            finding_id=fid,
            label="Set WudfRd to Automatic & Start",
            description="Switches User-Mode Driver Framework Reflector (WudfRd) from Manual to Automatic so USB/HID/Hello devices do not time out at boot.",
            command_preview="sc config WudfRd start= auto\nsc start WudfRd",
            safety="safe",
            action_type="cmds",
            commands=(
                ("sc.exe", "config", "WudfRd", "start=", "auto"),
                ("sc.exe", "start", "WudfRd"),
            ),
        )

    # 3. Orphaned scheduled task pointing at missing binary
    if fid.startswith("orphaned_task:"):
        task_name = fid[len("orphaned_task:"):].strip()
        if task_name:
            is_windows_task = task_name.lower().startswith("\\microsoft\\windows\\")
            return RemediationPlan(
                finding_id=fid,
                label=f"Disable Orphaned Task ({task_name})",
                description=(
                    f"Disables the orphaned scheduled task '{task_name}' so Task Scheduler stops logging 0x80070002 errors. "
                    "Reversible at any time in Scheduled Tasks."
                ),
                command_preview=f'schtasks /Change /TN "{task_name}" /DISABLE',
                safety="caution" if is_windows_task else "safe",
                action_type="cmds",
                commands=(("schtasks.exe", "/Change", "/TN", task_name, "/DISABLE"),),
            )

    # 4. Missing folders in PATH environment variable
    if fid == "path:missing":
        missing = _extract_missing_paths(evidence)
        preview_list = "\n".join(f"  - {p}" for p in missing) if missing else "  (all non-existent PATH entries)"
        return RemediationPlan(
            finding_id=fid,
            label="Clean Missing PATH Directories",
            description="Removes non-existent folder entries from User and System PATH in the registry and notifies Windows.",
            command_preview=f"Remove missing directories from PATH:\n{preview_list}",
            safety="safe",
            requires_admin=True,
            action_type="clean_path",
            payload=tuple(missing),
        )

    # 5. Orphaned firewall rules pointing at missing executables
    if fid == "firewall:prog_missing":
        return RemediationPlan(
            finding_id=fid,
            label="Disable Orphaned Firewall Rules",
            description="Disables enabled Windows Firewall rules whose target executable no longer exists on disk. Reversible in Firewall Rules.",
            command_preview="Disable-NetFirewallRule for enabled rules with missing Program paths",
            safety="safe",
            action_type="disable_missing_fw",
        )

    # 6. Disabled Windows Firewall profile
    if fid == "firewall:profile_off":
        return RemediationPlan(
            finding_id=fid,
            label="Enable Windows Firewall Profiles",
            description="Re-enables Windows Defender Firewall for Domain, Private, and Public profiles.",
            command_preview="netsh advfirewall set allprofiles state on",
            safety="safe",
            action_type="cmds",
            commands=(("netsh.exe", "advfirewall", "set", "allprofiles", "state", "on"),),
        )

    # 7. Stopped automatic services that crashed
    if fid == "failed_services":
        svcs = _extract_service_names(evidence)
        if svcs:
            cmds = tuple(("sc.exe", "start", svc) for svc in svcs)
            preview = "\n".join(f"sc start {svc}" for svc in svcs)
            return RemediationPlan(
                finding_id=fid,
                label=f"Start Stopped Service(s) ({', '.join(svcs[:3])})",
                description="Attempts to start automatic service(s) that previously crashed and are currently stopped.",
                command_preview=preview,
                safety="safe",
                action_type="cmds",
                commands=cmds,
            )

    # 8. WMI Repository inconsistency
    if fid == "wmi_repository":
        return RemediationPlan(
            finding_id=fid,
            label="Salvage WMI Repository",
            description="Runs winmgmt /salvagerepository to repair WMI consistency without rebuilding from scratch.",
            command_preview="winmgmt /salvagerepository",
            safety="safe",
            action_type="cmds",
            commands=(("winmgmt.exe", "/salvagerepository"),),
        )

    # 9. Driver Verifier left enabled
    if fid.startswith("driver_verifier"):
        return RemediationPlan(
            finding_id=fid,
            label="Reset Driver Verifier",
            description="Clears all active Driver Verifier settings (takes effect on next reboot).",
            command_preview="verifier /reset",
            safety="safe",
            action_type="cmds",
            commands=(("verifier.exe", "/reset"),),
            requires_reboot=True,
        )

    # 10. WinRE disabled
    if fid == "winre_disabled":
        return RemediationPlan(
            finding_id=fid,
            label="Enable Windows Recovery (WinRE)",
            description="Re-enables the Windows Recovery Environment using reagentc /enable.",
            command_preview="reagentc /enable",
            safety="safe",
            action_type="cmds",
            commands=(("reagentc.exe", "/enable"),),
        )

    # 11. SSD TRIM disabled
    if fid == "ssd_trim_disabled":
        return RemediationPlan(
            finding_id=fid,
            label="Enable SSD TRIM",
            description="Re-enables NTFS TRIM/DeleteNotify for SSD longevity and write performance.",
            command_preview="fsutil behavior set DisableDeleteNotify 0",
            safety="safe",
            action_type="cmds",
            commands=(("fsutil.exe", "behavior", "set", "DisableDeleteNotify", "0"),),
        )

    # 12. Stuck print jobs / Print Spooler
    if fid == "stuck_print_jobs":
        return RemediationPlan(
            finding_id=fid,
            label="Restart Print Spooler",
            description="Restarts the Print Spooler service to clear stalled print queue state.",
            command_preview="net stop spooler\nnet start spooler",
            safety="safe",
            action_type="cmds",
            commands=(
                ("net.exe", "stop", "spooler"),
                ("net.exe", "start", "spooler"),
            ),
        )

    # 13. Windows Error Reporting queue buildup
    if fid == "wer_queue_buildup":
        return RemediationPlan(
            finding_id=fid,
            label="Clear WER Crash Queue",
            description="Removes accumulated crash report folders from %ProgramData%\\Microsoft\\Windows\\WER\\ReportQueue and ReportArchive.",
            command_preview="Clear %ProgramData%\\Microsoft\\Windows\\WER\\ReportQueue & ReportArchive",
            safety="safe",
            action_type="wer_clear",
        )

    # 14. Failed Windows Update installation -> reset SoftwareDistribution\Download cache
    if fid.startswith("wu_failed") and fid != "wu_failed_store_apps":
        return RemediationPlan(
            finding_id=fid,
            label="Reset Windows Update Download Cache",
            description="Stops wuauserv and BITS, clears cached downloads in SoftwareDistribution\\Download, and restarts both services.",
            command_preview="net stop wuauserv & net stop bits\nClear C:\\Windows\\SoftwareDistribution\\Download\nnet start bits & net start wuauserv",
            safety="caution",
            action_type="wu_reset",
        )

    # 15. Failed VSS Writer -> restart VSS service
    if fid.startswith("vss_writer_failed_"):
        return RemediationPlan(
            finding_id=fid,
            label="Restart Volume Shadow Copy Service",
            description="Restarts the VSS service to reset failed shadow copy writers.",
            command_preview="net stop vss\nnet start vss",
            safety="caution",
            action_type="cmds",
            commands=(
                ("net.exe", "stop", "vss"),
                ("net.exe", "start", "vss"),
            ),
        )

    # 16. Wide-open Public inbound allow firewall rules
    if fid == "firewall:open_public":
        rule_names = _extract_evidence_lines(evidence)
        if rule_names:
            preview = "\n".join(f'Disable-NetFirewallRule -DisplayName "{n}"' for n in rule_names)
            return RemediationPlan(
                finding_id=fid,
                label=f"Disable Open Public Firewall Rule(s) ({len(rule_names)})",
                description=(
                    "Disables the wide-open Public inbound allow firewall rule(s) listed in evidence. "
                    "Review rule names before confirming; reversible in Windows Firewall."
                ),
                command_preview=preview,
                safety="caution",
                action_type="disable_fw_by_name",
                payload=tuple(rule_names),
            )

    # 17. Microsoft Vulnerable Driver Blocklist disabled
    if fid == "vulnerable_driver_blocklist_disabled":
        return RemediationPlan(
            finding_id=fid,
            label="Enable Vulnerable Driver Blocklist",
            description="Enables Microsoft's Vulnerable Driver Blocklist to block known vulnerable kernel drivers (takes effect on next reboot).",
            command_preview=r"reg add HKLM\SYSTEM\CurrentControlSet\Control\CI\Config /v VulnerableDriverBlocklistEnable /t REG_DWORD /d 1 /f",
            safety="safe",
            action_type="cmds",
            commands=((
                "reg.exe", "add",
                r"HKLM\SYSTEM\CurrentControlSet\Control\CI\Config",
                "/v", "VulnerableDriverBlocklistEnable",
                "/t", "REG_DWORD", "/d", "1", "/f",
            ),),
            requires_reboot=True,
        )

    # 18. Crash dumps disabled -> enable Small Memory Dump (Minidump)
    if fid == "crash_dumps_disabled":
        return RemediationPlan(
            finding_id=fid,
            label="Enable Small Memory Dump (Minidump)",
            description="Configures Windows to write a Small Memory Dump (CrashDumpEnabled=3) on BSOD (takes effect on next reboot).",
            command_preview=r"reg add HKLM\SYSTEM\CurrentControlSet\Control\CrashControl /v CrashDumpEnabled /t REG_DWORD /d 3 /f",
            safety="safe",
            action_type="cmds",
            commands=((
                "reg.exe", "add",
                r"HKLM\SYSTEM\CurrentControlSet\Control\CrashControl",
                "/v", "CrashDumpEnabled",
                "/t", "REG_DWORD", "/d", "3", "/f",
            ),),
            requires_reboot=True,
        )

    # 19. Automatic reboot on BSOD disabled
    if fid == "auto_reboot_disabled":
        return RemediationPlan(
            finding_id=fid,
            label="Enable Automatic Reboot on BSOD",
            description="Enables automatic system restart after a bugcheck (AutoReboot=1) so the PC does not stay frozen on a BSOD.",
            command_preview=r"reg add HKLM\SYSTEM\CurrentControlSet\Control\CrashControl /v AutoReboot /t REG_DWORD /d 1 /f",
            safety="safe",
            action_type="cmds",
            commands=((
                "reg.exe", "add",
                r"HKLM\SYSTEM\CurrentControlSet\Control\CrashControl",
                "/v", "AutoReboot",
                "/t", "REG_DWORD", "/d", "1", "/f",
            ),),
        )

    # 20. Fast Startup prolonged uptime -> disable Hiberboot
    if fid == "fast_startup_prolonged_uptime":
        return RemediationPlan(
            finding_id=fid,
            label="Disable Windows Fast Startup",
            description="Sets HiberbootEnabled=0 so future shutdowns perform a clean kernel shutdown instead of hibernating the kernel session.",
            command_preview=r'reg add "HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Power" /v HiberbootEnabled /t REG_DWORD /d 0 /f',
            safety="caution",
            action_type="cmds",
            commands=((
                "reg.exe", "add",
                r"HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Power",
                "/v", "HiberbootEnabled",
                "/t", "REG_DWORD", "/d", "0", "/f",
            ),),
        )

    # 21. Third-party scheduled tasks failing with 0x80070002 (File not found)
    if fid == "scheduled_tasks:failed_third_party":
        missing_tasks = _extract_missing_file_tasks(evidence)
        if missing_tasks:
            cmds = tuple(("schtasks.exe", "/Change", "/TN", t, "/DISABLE") for t in missing_tasks)
            preview = "\n".join(f'schtasks /Change /TN "{t}" /DISABLE' for t in missing_tasks)
            return RemediationPlan(
                finding_id=fid,
                label=f"Disable Missing-File Task(s) ({len(missing_tasks)})",
                description=(
                    "Disables third-party scheduled task(s) failing with 0x80070002 (File not found). "
                    "Reversible at any time in Scheduled Tasks."
                ),
                command_preview=preview,
                safety="safe",
                action_type="cmds",
                commands=cmds,
            )

    # 22. Accumulated crash dump files (Minidump / MEMORY.DMP)
    if fid in ("minidump_files_present", "memory_dump_file_present"):
        return RemediationPlan(
            finding_id=fid,
            label="Clean Old Crash Dump Files",
            description="Deletes accumulated crash dump files from %SystemRoot%\\Minidump and %SystemRoot%\\MEMORY.DMP to reclaim disk space.",
            command_preview="Delete %SystemRoot%\\Minidump\\*.dmp and %SystemRoot%\\MEMORY.DMP",
            safety="safe",
            action_type="clear_dumps",
        )

    # 23. Fallback: any finding carrying an explicit fix_cmd
    if fix_cmd:
        return RemediationPlan(
            finding_id=fid,
            label="Run Recommended Fix Command",
            description="Executes the recommended local administrator remediation command for this finding.",
            command_preview=fix_cmd,
            safety="caution",
            action_type="shell_cmd",
            payload=(fix_cmd,),
        )

    return None


def get_safe_remediations(findings: Sequence) -> List[Tuple[object, RemediationPlan]]:
    """Return deduplicated (finding, plan) pairs eligible for 'Fix All Safe'."""
    out: List[Tuple[object, RemediationPlan]] = []
    seen_keys = set()
    for f in findings:
        plan = plan_remediation(f)
        if plan is None or plan.safety != "safe":
            continue
        # Deduplicate identical remediation actions (e.g. multiple WudfRd device findings -> one WudfRd fix)
        dedup_key = (plan.action_type, plan.commands, plan.payload)
        if dedup_key in seen_keys:
            continue
        seen_keys.add(dedup_key)
        out.append((f, plan))
    return out


# ---- Executors -------------------------------------------------------------------

def _emit(on_line: Optional[Callable[[str], None]], line: str, buf: List[str]) -> None:
    buf.append(line)
    if on_line is not None:
        try:
            on_line(line)
        except Exception:
            logger.warning("_emit: on_line() failed", exc_info=True)


def _run_argv_commands(
    commands: Sequence[Sequence[str]],
    on_line: Optional[Callable[[str], None]] = None,
    is_cancelled: Optional[Callable[[], bool]] = None,
    timeout: int = 60,
) -> RemediationResult:
    buf: List[str] = []
    last_rc = 0
    for argv in commands:
        if is_cancelled and is_cancelled():
            return RemediationResult(False, "Cancelled", "\n".join(buf), returncode=1)
        cmd_str = " ".join(argv)
        _emit(on_line, f"> {cmd_str}", buf)
        try:
            proc = subprocess.run(
                list(argv),
                capture_output=True,
                text=True,
                timeout=timeout,
                creationflags=_CREATE_NO_WINDOW,
            )
            combined = ((proc.stdout or "") + "\n" + (proc.stderr or "")).strip()
            if combined:
                for ln in combined.splitlines():
                    _emit(on_line, ln, buf)
            last_rc = proc.returncode
            # Special case: `sc start` returns 1056 if service is already running -> treat as OK
            if argv[0].lower().startswith("sc") and len(argv) >= 2 and argv[1].lower() == "start" and last_rc == 1056:
                _emit(on_line, "Service is already running (OK).", buf)
                last_rc = 0
            # `net stop` returns 2 if service is not started -> OK when stopping before restart
            if argv[0].lower().startswith("net") and len(argv) >= 2 and argv[1].lower() == "stop" and last_rc == 2:
                _emit(on_line, "Service was not running (continuing).", buf)
                last_rc = 0
            if last_rc != 0:
                return RemediationResult(
                    False,
                    f"Command exited with code {last_rc}: {cmd_str}",
                    "\n".join(buf),
                    returncode=last_rc,
                )
        except (OSError, subprocess.TimeoutExpired) as exc:
            _emit(on_line, f"Error: {exc}", buf)
            return RemediationResult(False, str(exc), "\n".join(buf), returncode=1)
    return RemediationResult(True, "Remediation completed successfully.", "\n".join(buf), returncode=0)


def _broadcast_env_change() -> None:
    try:
        HWND_BROADCAST = 0xFFFF
        WM_SETTINGCHANGE = 0x001A
        SMTO_ABORTIFHUNG = 0x0002
        result = ctypes.c_ulong(0)
        ctypes.windll.user32.SendMessageTimeoutW(
            HWND_BROADCAST,
            WM_SETTINGCHANGE,
            0,
            "Environment",
            SMTO_ABORTIFHUNG,
            3000,
            ctypes.byref(result),
        )
    except Exception:
        logger.warning("_broadcast_env_change: assign() failed", exc_info=True)


def _clean_path_hive(
    hive: int,
    subkey: str,
    label: str,
    target_lower: set,
    on_line: Optional[Callable[[str], None]],
    buf: List[str],
) -> int:
    removed = 0
    try:
        with winreg.OpenKey(hive, subkey, 0, winreg.KEY_READ | winreg.KEY_SET_VALUE) as key:
            val, reg_type = winreg.QueryValueEx(key, "Path")
            if not isinstance(val, str):
                return 0
            entries = val.split(";")
            kept: List[str] = []
            for raw in entries:
                stripped = raw.strip()
                if not stripped:
                    continue
                expanded = os.path.expandvars(stripped).strip().strip('"')
                norm_raw = stripped.strip('"').rstrip("\\").lower()
                norm_exp = expanded.rstrip("\\").lower()
                should_check = (not target_lower) or (norm_raw in target_lower) or (norm_exp in target_lower)
                if should_check and expanded and not os.path.isdir(expanded):
                    _emit(on_line, f"[{label}] Removed missing PATH entry: {stripped}", buf)
                    removed += 1
                else:
                    kept.append(raw)
            if removed > 0:
                winreg.SetValueEx(key, "Path", 0, reg_type, ";".join(kept))
    except FileNotFoundError:
        logger.debug("_clean_path_hive: FileNotFoundError ignored", exc_info=True)
    except PermissionError as exc:
        _emit(on_line, f"[{label}] Skipped (permission denied): {exc}", buf)
    except OSError as exc:
        _emit(on_line, f"[{label}] Error reading/writing PATH: {exc}", buf)
    return removed


def _clean_missing_path_entries(
    targets: Sequence[str],
    on_line: Optional[Callable[[str], None]] = None,
) -> RemediationResult:
    buf: List[str] = []
    target_lower = {t.strip().strip('"').rstrip("\\").lower() for t in targets if t.strip()}
    removed_user = _clean_path_hive(
        winreg.HKEY_CURRENT_USER,
        r"Environment",
        "User PATH",
        target_lower,
        on_line,
        buf,
    )
    removed_sys = _clean_path_hive(
        winreg.HKEY_LOCAL_MACHINE,
        r"SYSTEM\CurrentControlSet\Control\Session Manager\Environment",
        "System PATH",
        target_lower,
        on_line,
        buf,
    )
    total = removed_user + removed_sys
    if total > 0:
        _broadcast_env_change()
        return RemediationResult(
            True,
            f"Removed {total} missing PATH director{'y' if total == 1 else 'ies'}.",
            "\n".join(buf),
            returncode=0,
        )
    _emit(on_line, "No missing PATH entries needed removal (already clean or access denied).", buf)
    return RemediationResult(True, "No missing PATH entries found to remove.", "\n".join(buf), returncode=0)


def _disable_orphaned_firewall_rules(
    on_line: Optional[Callable[[str], None]] = None,
) -> RemediationResult:
    buf: List[str] = []
    # ConstrainedLanguage-safe PowerShell: uses only built-in NetSecurity cmdlets & Test-Path
    script = (
        "$ErrorActionPreference = 'SilentlyContinue'; "
        "$disabled = 0; "
        "$rules = Get-NetFirewallRule -Enabled True; "
        "foreach ($r in $rules) { "
        "  $af = Get-NetFirewallApplicationFilter -AssociatedNetFirewallRule $r; "
        "  $p = $af.Program; "
        "  if ($p -and $p -ne 'Any' -and $p -ne 'System') { "
        "    $exp = [System.Environment]::ExpandEnvironmentVariables($p); "
        "    if ($exp -notlike '*\\*' -and $exp -notlike '*:*') { continue }; "
        "    if (-not (Test-Path -LiteralPath $exp)) { "
        "      Disable-NetFirewallRule -Name $r.Name; "
        "      Write-Output ('Disabled: ' + $r.DisplayName + ' (' + $exp + ')'); "
        "      $disabled++; "
        "    } "
        "  } "
        "}; "
        "Write-Output ('TOTAL_DISABLED=' + $disabled)"
    )
    _emit(on_line, "Scanning enabled Windows Firewall rules for missing executables...", buf)
    try:
        proc = subprocess.run(
            [powershell_exe(), "-NoProfile", "-NonInteractive", "-Command", script],
            capture_output=True,
            text=True,
            timeout=90,
            creationflags=_CREATE_NO_WINDOW,
        )
        out = ((proc.stdout or "") + "\n" + (proc.stderr or "")).strip()
        disabled_count = 0
        for ln in out.splitlines():
            if ln.startswith("TOTAL_DISABLED="):
                try:
                    disabled_count = int(ln.split("=", 1)[1].strip())
                except ValueError:
                    logger.debug("_disable_orphaned_firewall_rules: ValueError ignored", exc_info=True)
            else:
                _emit(on_line, ln, buf)
        if proc.returncode != 0 and disabled_count == 0:
            return RemediationResult(
                False,
                f"Firewall rule cleanup failed (exit {proc.returncode}).",
                "\n".join(buf),
                returncode=proc.returncode,
            )
        return RemediationResult(
            True,
            f"Disabled {disabled_count} orphaned firewall rule(s).",
            "\n".join(buf),
            returncode=0,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        _emit(on_line, f"Error: {exc}", buf)
        return RemediationResult(False, str(exc), "\n".join(buf), returncode=1)


def _disable_firewall_rules_by_name(
    rule_names: Sequence[str],
    on_line: Optional[Callable[[str], None]] = None,
    is_cancelled: Optional[Callable[[], bool]] = None,
) -> RemediationResult:
    buf: List[str] = []
    clean_names = [n.strip() for n in rule_names if n and n.strip()]
    if not clean_names:
        return RemediationResult(False, "No firewall rule names specified.", "", returncode=1)
    if is_cancelled and is_cancelled():
        return RemediationResult(False, "Cancelled", "", returncode=1)

    escaped = ["'" + name.replace("'", "''") + "'" for name in clean_names]
    names_literal = ", ".join(escaped)
    # ConstrainedLanguage-safe PowerShell: uses only built-in NetSecurity cmdlet
    script = (
        "$ErrorActionPreference = 'Continue'; "
        f"$targets = @({names_literal}); "
        "$disabled = 0; $failed = 0; "
        "foreach ($n in $targets) { "
        "  try { "
        "    Disable-NetFirewallRule -DisplayName $n -ErrorAction Stop; "
        "    Write-Output ('Disabled: ' + $n); "
        "    $disabled++; "
        "  } catch { "
        "    Write-Output ('Failed: ' + $n + ' - ' + $_); "
        "    $failed++; "
        "  } "
        "}; "
        "Write-Output ('TOTAL_DISABLED=' + $disabled); "
        "Write-Output ('TOTAL_FAILED=' + $failed)"
    )
    _emit(on_line, f"Disabling {len(clean_names)} Windows Firewall rule(s)...", buf)
    try:
        proc = subprocess.run(
            [powershell_exe(), "-NoProfile", "-NonInteractive", "-Command", script],
            capture_output=True,
            text=True,
            timeout=90,
            creationflags=_CREATE_NO_WINDOW,
        )
        out = ((proc.stdout or "") + "\n" + (proc.stderr or "")).strip()
        disabled_count = 0
        failed_count = 0
        for ln in out.splitlines():
            if ln.startswith("TOTAL_DISABLED="):
                try:
                    disabled_count = int(ln.split("=", 1)[1].strip())
                except ValueError:
                    logger.debug("_disable_firewall_rules_by_name: ValueError ignored", exc_info=True)
            elif ln.startswith("TOTAL_FAILED="):
                try:
                    failed_count = int(ln.split("=", 1)[1].strip())
                except ValueError:
                    logger.debug("_disable_firewall_rules_by_name: ValueError ignored", exc_info=True)
            else:
                _emit(on_line, ln, buf)
        if proc.returncode != 0 and disabled_count == 0:
            return RemediationResult(
                False,
                f"Failed to disable firewall rule(s) (exit {proc.returncode}).",
                "\n".join(buf),
                returncode=proc.returncode,
            )
        if failed_count > 0:
            return RemediationResult(
                False,
                f"Disabled {disabled_count} firewall rule(s), {failed_count} failed.",
                "\n".join(buf),
                returncode=1,
            )
        return RemediationResult(
            True,
            f"Disabled {disabled_count} firewall rule(s).",
            "\n".join(buf),
            returncode=0,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        _emit(on_line, f"Error: {exc}", buf)
        return RemediationResult(False, str(exc), "\n".join(buf), returncode=1)


def _reset_wu_cache(
    on_line: Optional[Callable[[str], None]] = None,
    is_cancelled: Optional[Callable[[], bool]] = None,
) -> RemediationResult:
    buf: List[str] = []
    for svc in ("wuauserv", "bits"):
        _run_argv_commands([("net.exe", "stop", svc)], on_line, is_cancelled, timeout=30)
    dl_dir = os.path.join(system_root(), "SoftwareDistribution", "Download")
    removed = 0
    if os.path.isdir(dl_dir):
        _emit(on_line, f"Clearing {dl_dir} ...", buf)
        for entry in os.listdir(dl_dir):
            full = os.path.join(dl_dir, entry)
            try:
                if os.path.isdir(full) and not os.path.islink(full):
                    shutil.rmtree(full, ignore_errors=True)
                else:
                    os.remove(full)
                removed += 1
            except OSError as exc:
                _emit(on_line, f"Skipped {entry}: {exc}", buf)
    for svc in ("bits", "wuauserv"):
        _run_argv_commands([("net.exe", "start", svc)], on_line, is_cancelled, timeout=30)
    return RemediationResult(
        True,
        f"Windows Update download cache reset ({removed} item(s) cleared).",
        "\n".join(buf),
        returncode=0,
    )


def _clear_wer_queue(on_line: Optional[Callable[[str], None]] = None) -> RemediationResult:
    buf: List[str] = []
    prog_data = os.environ.get("ProgramData", r"C:\ProgramData")
    wer_root = os.path.join(prog_data, "Microsoft", "Windows", "WER")
    removed = 0
    for sub in ("ReportQueue", "ReportArchive"):
        folder = os.path.join(wer_root, sub)
        if not os.path.isdir(folder):
            continue
        for entry in os.listdir(folder):
            full = os.path.join(folder, entry)
            try:
                if os.path.isdir(full) and not os.path.islink(full):
                    shutil.rmtree(full, ignore_errors=True)
                else:
                    os.remove(full)
                removed += 1
            except OSError as exc:
                _emit(on_line, f"Skipped {entry}: {exc}", buf)
    _emit(on_line, f"Cleared {removed} WER report item(s).", buf)
    return RemediationResult(True, f"Cleared {removed} WER report item(s).", "\n".join(buf), returncode=0)


def _clear_crash_dumps(on_line: Optional[Callable[[str], None]] = None) -> RemediationResult:
    buf: List[str] = []
    win_dir = system_root()
    minidump_dir = os.path.join(win_dir, "Minidump")
    memory_dmp = os.path.join(win_dir, "MEMORY.DMP")

    targets: List[str] = []
    if os.path.isdir(minidump_dir):
        try:
            for entry in sorted(os.listdir(minidump_dir)):
                if entry.lower().endswith(".dmp"):
                    full = os.path.join(minidump_dir, entry)
                    if os.path.isfile(full) and not os.path.islink(full):
                        targets.append(full)
        except OSError as exc:
            _emit(on_line, f"Could not list {minidump_dir}: {exc}", buf)

    if os.path.isfile(memory_dmp) and not os.path.islink(memory_dmp):
        targets.append(memory_dmp)

    removed = 0
    failed = 0
    freed_bytes = 0
    for path in targets:
        try:
            size = os.path.getsize(path)
        except OSError:
            size = 0
        try:
            os.remove(path)
            removed += 1
            freed_bytes += size
            _emit(on_line, f"Deleted {path} ({size / (1024 * 1024):.2f} MB)", buf)
        except OSError as exc:
            failed += 1
            _emit(on_line, f"Skipped {path}: {exc}", buf)

    freed_mb = freed_bytes / (1024 * 1024)
    if removed == 0 and failed > 0:
        summary = f"Failed to delete {failed} crash dump file(s) (in use or access denied)."
        _emit(on_line, summary, buf)
        return RemediationResult(False, summary, "\n".join(buf), returncode=1)

    summary = f"Deleted {removed} crash dump file(s) ({freed_mb:.1f} MB freed)."
    if failed > 0:
        summary += f" ({failed} skipped)"
    _emit(on_line, summary, buf)
    return RemediationResult(True, summary, "\n".join(buf), returncode=0)


def execute_remediation(
    plan: RemediationPlan,
    on_line: Optional[Callable[[str], None]] = None,
    is_cancelled: Optional[Callable[[], bool]] = None,
) -> RemediationResult:
    """Execute a RemediationPlan and return a structured RemediationResult."""
    if plan.action_type == "cmds":
        res = _run_argv_commands(plan.commands, on_line=on_line, is_cancelled=is_cancelled)
        res.requires_reboot = plan.requires_reboot
        return res
    if plan.action_type == "clean_path":
        return _clean_missing_path_entries(plan.payload, on_line=on_line)
    if plan.action_type == "disable_missing_fw":
        return _disable_orphaned_firewall_rules(on_line=on_line)
    if plan.action_type == "disable_fw_by_name":
        return _disable_firewall_rules_by_name(plan.payload, on_line=on_line, is_cancelled=is_cancelled)
    if plan.action_type == "wu_reset":
        return _reset_wu_cache(on_line=on_line, is_cancelled=is_cancelled)
    if plan.action_type == "wer_clear":
        return _clear_wer_queue(on_line=on_line)
    if plan.action_type == "clear_dumps":
        return _clear_crash_dumps(on_line=on_line)
    if plan.action_type == "shell_cmd" and plan.payload:
        cmd_line = plan.payload[0]
        res = _run_argv_commands([(cmd_exe(), "/c", cmd_line)], on_line=on_line, is_cancelled=is_cancelled)
        res.requires_reboot = plan.requires_reboot
        return res
    return RemediationResult(False, f"Unknown remediation action type: {plan.action_type}", returncode=1)
