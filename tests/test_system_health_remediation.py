"""Unit tests for System Health one-click remediation engine and UI wiring."""
from unittest.mock import MagicMock, patch

import pytest

from modules.system_health.findings import Finding
from modules.system_health.remediation import (
    execute_remediation,
    get_safe_remediations,
    plan_remediation,
)


def test_plan_remediation_covers_vraku_findings():
    # 1. Windows Time
    p = plan_remediation(Finding(id="time_sync", title="Windows Time not answering", detail="", severity="warning"))
    assert p is not None and p.safety == "safe"
    assert ("sc.exe", "config", "w32time", "start=", "auto") in p.commands

    # 2. WudfRd driver load failure
    p = plan_remediation(Finding(
        id="driver_load_failed_wudfrd_vid_1395",
        title="Driver WUDFRd failed",
        detail="",
        severity="warning",
        evidence="WudfRd service Start=3",
    ))
    assert p is not None and p.safety == "safe"
    assert ("sc.exe", "config", "WudfRd", "start=", "auto") in p.commands

    # 3. Third-party orphaned scheduled task -> safe
    p_3p = plan_remediation(Finding(
        id=r"orphaned_task:\AsrAPPShop",
        title="Scheduled task points at a missing program",
        detail="",
        severity="info",
    ))
    assert p_3p is not None and p_3p.safety == "safe"
    assert p_3p.commands == (("schtasks.exe", "/Change", "/TN", r"\AsrAPPShop", "/DISABLE"),)

    # 4. Windows internal orphaned scheduled task -> caution (not in Fix All Safe)
    p_win = plan_remediation(Finding(
        id=r"orphaned_task:\Microsoft\Windows\UpdateOrchestrator\USO_UxBroker",
        title="Scheduled task points at a missing program",
        detail="",
        severity="info",
    ))
    assert p_win is not None and p_win.safety == "caution"

    # 5. Missing PATH folder
    p_path = plan_remediation(Finding(
        id="path:missing",
        title="1 missing directory(ies) in PATH",
        detail="",
        severity="info",
        evidence=r"Folder does not exist: C:\Users\iorda\AppData\Local\agy\bin",
    ))
    assert p_path is not None and p_path.safety == "safe"
    assert p_path.action_type == "clean_path"
    assert p_path.payload == (r"C:\Users\iorda\AppData\Local\agy\bin",)

    # 6. Orphaned firewall rules
    p_fw = plan_remediation(Finding(
        id="firewall:prog_missing",
        title="5 enabled rule(s) point at a program that no longer exists",
        detail="",
        severity="info",
    ))
    assert p_fw is not None and p_fw.safety == "safe"
    assert p_fw.action_type == "disable_missing_fw"

    # 7. Crashed automatic service
    p_svc = plan_remediation(Finding(
        id="failed_services",
        title="1 automatic service(s) crashed and are stopped",
        detail="",
        severity="warning",
        evidence="Downloaded Maps Manager (MapsBroker): 16 crash event(s) in 30 days",
    ))
    assert p_svc is not None and p_svc.safety == "safe"
    assert p_svc.commands == (("sc.exe", "start", "MapsBroker"),)

    # 8. Windows Update failure -> caution cache reset
    p_wu = plan_remediation(Finding(
        id="wu_failed_driver",
        title="Windows Update failed installing SteelSeries",
        detail="",
        severity="warning",
    ))
    assert p_wu is not None and p_wu.safety == "caution"
    assert p_wu.action_type == "wu_reset"

    # 9. Manual-only hardware/BIOS findings return None
    assert plan_remediation(Finding(
        id="boot_security:secure_boot_off",
        title="Secure Boot is disabled",
        detail="",
        severity="warning",
    )) is None


def test_get_safe_remediations_deduplicates_wudfrd_and_filters_caution():
    findings = [
        Finding(id="driver_load_failed_wudfrd_dev1", title="WudfRd 1", detail="", severity="warning", evidence="WudfRd service Start=3"),
        Finding(id="driver_load_failed_wudfrd_dev2", title="WudfRd 2", detail="", severity="warning", evidence="WudfRd service Start=3"),
        Finding(id=r"orphaned_task:\AsrAPPShop", title="Orphan 3P", detail="", severity="info"),
        Finding(id=r"orphaned_task:\Microsoft\Windows\UpdateOrchestrator\USO_UxBroker", title="Orphan Win", detail="", severity="info"),
        Finding(id="time_sync", title="Time", detail="", severity="warning"),
    ]
    safe_pairs = get_safe_remediations(findings)
    labels = [p.label for _f, p in safe_pairs]
    assert len(safe_pairs) == 3
    assert any("WudfRd" in lbl for lbl in labels)
    assert any("AsrAPPShop" in lbl for lbl in labels)
    assert any("Windows Time" in lbl for lbl in labels)
    assert not any("USO_UxBroker" in lbl for lbl in labels)


def test_execute_remediation_handles_sc_already_running_1056():
    plan = plan_remediation(Finding(id="time_sync", title="Time", detail="", severity="warning"))
    assert plan is not None

    fake_procs = [
        MagicMock(returncode=0, stdout="[SC] ChangeServiceConfig SUCCESS", stderr=""),
        MagicMock(returncode=1056, stdout="An instance of the service is already running.", stderr=""),
        MagicMock(returncode=0, stdout="The command completed successfully.", stderr=""),
    ]
    with patch("modules.system_health.remediation.subprocess.run", side_effect=fake_procs):
        res = execute_remediation(plan)
    assert res.success is True
    assert res.returncode == 0
    assert "already running" in res.output.lower()


def test_findings_ui_enables_fix_buttons_and_shows_autofix_badge(qapp):
    from modules.system_health.system_health_module import SystemHealthModule
    mod = SystemHealthModule()
    mod.on_start(MagicMock(app_data_dir=None))
    widget = mod.create_widget()
    try:
        mod._findings_data = [
            Finding(id="time_sync", title="Windows Time stopped", detail="Start w32time", severity="warning"),
            Finding(id="boot_security:secure_boot_off", title="Secure Boot disabled", detail="Enable in BIOS", severity="warning"),
        ]
        mod._apply_findings_filter()
        assert mod._findings_list.count() == 2
        assert "[🔧 Auto-Fix]" in mod._findings_list.item(0).text()
        assert "[🔧" not in mod._findings_list.item(1).text()

        # First item selected -> Fix Selected enabled
        mod._findings_list.setCurrentRow(0)
        assert mod._fix_finding_btn.isEnabled() is True
        assert "One-Click Remediation" in mod._finding_detail.toPlainText()

        # Second item selected -> Fix Selected disabled
        mod._findings_list.setCurrentRow(1)
        assert mod._fix_finding_btn.isEnabled() is False
    finally:
        widget.close()
        widget.deleteLater()


def test_plan_remediation_covers_six_new_remediations():
    # 1. firewall:open_public -> caution, disable_fw_by_name with parsed rule names
    p_fw_open = plan_remediation(Finding(
        id="firewall:open_public",
        title="2 wide-open Public inbound allow rule(s)",
        detail="",
        severity="warning",
        evidence="My App Inbound\nAnother's Rule\nMy App Inbound\n",
    ))
    assert p_fw_open is not None
    assert p_fw_open.safety == "caution"
    assert p_fw_open.action_type == "disable_fw_by_name"
    assert p_fw_open.payload == ("My App Inbound", "Another's Rule")
    assert "Disable-NetFirewallRule" in p_fw_open.command_preview

    # Empty evidence -> None
    assert plan_remediation(Finding(
        id="firewall:open_public",
        title="Open public rule",
        detail="",
        severity="warning",
        evidence="",
    )) is None

    # 2. vulnerable_driver_blocklist_disabled -> safe, requires_reboot=True
    p_vdb = plan_remediation(Finding(
        id="vulnerable_driver_blocklist_disabled",
        title="Vulnerable Driver Blocklist disabled",
        detail="",
        severity="warning",
    ))
    assert p_vdb is not None
    assert p_vdb.safety == "safe"
    assert p_vdb.requires_reboot is True
    assert p_vdb.commands == ((
        "reg.exe", "add",
        r"HKLM\SYSTEM\CurrentControlSet\Control\CI\Config",
        "/v", "VulnerableDriverBlocklistEnable",
        "/t", "REG_DWORD", "/d", "1", "/f",
    ),)

    # 3. crash_dumps_disabled -> safe, requires_reboot=True
    p_dump = plan_remediation(Finding(
        id="crash_dumps_disabled",
        title="Crash dumps disabled",
        detail="",
        severity="warning",
    ))
    assert p_dump is not None
    assert p_dump.safety == "safe"
    assert p_dump.requires_reboot is True
    assert p_dump.commands == ((
        "reg.exe", "add",
        r"HKLM\SYSTEM\CurrentControlSet\Control\CrashControl",
        "/v", "CrashDumpEnabled",
        "/t", "REG_DWORD", "/d", "3", "/f",
    ),)

    # 4. auto_reboot_disabled -> safe
    p_ar = plan_remediation(Finding(
        id="auto_reboot_disabled",
        title="Auto reboot disabled",
        detail="",
        severity="warning",
    ))
    assert p_ar is not None
    assert p_ar.safety == "safe"
    assert p_ar.requires_reboot is False
    assert p_ar.commands == ((
        "reg.exe", "add",
        r"HKLM\SYSTEM\CurrentControlSet\Control\CrashControl",
        "/v", "AutoReboot",
        "/t", "REG_DWORD", "/d", "1", "/f",
    ),)

    # 5. fast_startup_prolonged_uptime -> caution
    p_fs = plan_remediation(Finding(
        id="fast_startup_prolonged_uptime",
        title="Fast Startup active for 21 days",
        detail="",
        severity="info",
    ))
    assert p_fs is not None
    assert p_fs.safety == "caution"
    assert p_fs.commands == ((
        "reg.exe", "add",
        r"HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Power",
        "/v", "HiberbootEnabled",
        "/t", "REG_DWORD", "/d", "0", "/f",
    ),)

    # 6. scheduled_tasks:failed_third_party -> safe for 0x80070002 lines only
    p_tasks = plan_remediation(Finding(
        id="scheduled_tasks:failed_third_party",
        title="3 third-party scheduled task(s) failed",
        detail="",
        severity="warning",
        evidence=(
            r"\AsrAPPShop: 0x80070002 (The system cannot find the file specified)" + "\n"
            r"\Vendor\Updater: 0x1 (Incorrect function)" + "\n"
            r"\OldApp\Sync: 0x80070002"
        ),
    ))
    assert p_tasks is not None
    assert p_tasks.safety == "safe"
    assert p_tasks.commands == (
        ("schtasks.exe", "/Change", "/TN", r"\AsrAPPShop", "/DISABLE"),
        ("schtasks.exe", "/Change", "/TN", r"\OldApp\Sync", "/DISABLE"),
    )

    # Without 0x80070002 -> None
    assert plan_remediation(Finding(
        id="scheduled_tasks:failed_third_party",
        title="1 third-party scheduled task failed",
        detail="",
        severity="warning",
        evidence=r"\Vendor\Updater: 0x1 (Incorrect function)",
    )) is None


def test_execute_disable_fw_by_name_mocked():
    plan = plan_remediation(Finding(
        id="firewall:open_public",
        title="Open public rules",
        detail="",
        severity="warning",
        evidence="Public Rule 1\nBob's App Rule",
    ))
    assert plan is not None

    fake_ok = MagicMock(
        returncode=0,
        stdout="Disabled: Public Rule 1\nDisabled: Bob's App Rule\nTOTAL_DISABLED=2\nTOTAL_FAILED=0\n",
        stderr="",
    )
    with patch("modules.system_health.remediation.subprocess.run", return_value=fake_ok) as mock_run:
        res = execute_remediation(plan)

    assert res.success is True
    assert res.returncode == 0
    assert "Disabled 2 firewall rule(s)" in res.summary
    assert mock_run.call_count == 1
    call_args, call_kwargs = mock_run.call_args
    argv = call_args[0]
    script = argv[-1]
    assert call_kwargs["creationflags"] == 0x08000000
    assert "Disable-NetFirewallRule -DisplayName" in script
    assert "Bob''s App Rule" in script
    assert "Add-Type" not in script

    # Failure when a rule fails to disable
    fake_partial = MagicMock(
        returncode=0,
        stdout="Disabled: Public Rule 1\nFailed: Bob's App Rule - not found\nTOTAL_DISABLED=1\nTOTAL_FAILED=1\n",
        stderr="",
    )
    with patch("modules.system_health.remediation.subprocess.run", return_value=fake_partial):
        res_fail = execute_remediation(plan)
    assert res_fail.success is False
    assert "1 failed" in res_fail.summary


def test_dismissed_findings_persistence(tmp_path):
    from modules.system_health.history import (
        clear_dismissed,
        dismiss_finding,
        load_dismissed,
        restore_finding,
    )

    app_dir = str(tmp_path)

    # None app_data_dir or fresh directory -> empty set
    assert load_dismissed(None) == set()
    assert load_dismissed(app_dir) == set()
    clear_dismissed(None)  # no-op, should not raise

    # Dismiss findings and verify persistence on disk
    updated = dismiss_finding(app_dir, "time_sync")
    assert updated == {"time_sync"}
    updated = dismiss_finding(app_dir, "fast_startup_prolonged_uptime")
    assert updated == {"time_sync", "fast_startup_prolonged_uptime"}
    assert load_dismissed(app_dir) == {"time_sync", "fast_startup_prolonged_uptime"}

    # Restore one finding
    after_restore = restore_finding(app_dir, "time_sync")
    assert after_restore == {"fast_startup_prolonged_uptime"}
    assert load_dismissed(app_dir) == {"fast_startup_prolonged_uptime"}

    # Clear all
    clear_dismissed(app_dir)
    assert load_dismissed(app_dir) == set()

    # Corrupt JSON -> returns empty set safely
    dismissed_file = tmp_path / "system_health" / "dismissed_findings.json"
    dismissed_file.write_text("{corrupt json", encoding="utf-8")
    assert load_dismissed(app_dir) == set()


def test_plan_remediation_crash_dumps_and_dedup():
    f_mini = Finding(
        id="minidump_files_present",
        title="3 minidump file(s) present",
        detail="",
        severity="info",
    )
    f_mem = Finding(
        id="memory_dump_file_present",
        title="MEMORY.DMP present (1.2 GB)",
        detail="",
        severity="info",
    )
    for finding in (f_mini, f_mem):
        plan = plan_remediation(finding)
        assert plan is not None
        assert plan.label == "Clean Old Crash Dump Files"
        assert plan.safety == "safe"
        assert plan.action_type == "clear_dumps"
        assert "Minidump" in plan.description and "MEMORY.DMP" in plan.description
        assert "Minidump\\*.dmp" in plan.command_preview

    # Both findings deduplicate into a single Fix All Safe action
    safe_pairs = get_safe_remediations([f_mini, f_mem])
    assert len(safe_pairs) == 1
    assert safe_pairs[0][1].action_type == "clear_dumps"


def test_execute_clear_crash_dumps_mocked(tmp_path):
    minidump_dir = tmp_path / "Minidump"
    minidump_dir.mkdir()
    dmp1 = minidump_dir / "010126-12345-01.dmp"
    dmp2 = minidump_dir / "010226-12346-01.DMP"
    keep = minidump_dir / "readme.txt"
    mem_dmp = tmp_path / "MEMORY.DMP"

    one_mb = b"\x00" * (1024 * 1024)
    dmp1.write_bytes(one_mb)
    dmp2.write_bytes(one_mb)
    keep.write_text("keep me", encoding="utf-8")
    mem_dmp.write_bytes(one_mb * 2)

    plan = plan_remediation(Finding(
        id="minidump_files_present",
        title="Minidumps present",
        detail="",
        severity="info",
    ))
    assert plan is not None

    lines = []
    with patch("modules.system_health.remediation.system_root", return_value=str(tmp_path)):
        res = execute_remediation(plan, on_line=lines.append)

    assert res.success is True
    assert res.returncode == 0
    assert "Deleted 3 crash dump file(s)" in res.summary
    assert "4.0 MB freed" in res.summary
    assert not dmp1.exists()
    assert not dmp2.exists()
    assert not mem_dmp.exists()
    assert keep.exists()

    # Locked / access-denied dump file -> returns failure when nothing could be deleted
    dmp_locked = minidump_dir / "locked.dmp"
    dmp_locked.write_bytes(b"\x00" * 1024)
    with patch("modules.system_health.remediation.system_root", return_value=str(tmp_path)), \
         patch("modules.system_health.remediation.os.remove", side_effect=PermissionError("locked")):
        res_err = execute_remediation(plan)
    assert res_err.success is False
    assert res_err.returncode == 1
    assert "Failed to delete 1 crash dump file(s)" in res_err.summary


def test_evaluate_local_accounts_standalone_downgrades_password_history():
    from types import SimpleNamespace
    from modules.system_health.health_checks import evaluate_local_accounts

    raw = [
        SimpleNamespace(
            severity="warning",
            account="Local Security Policy",
            message="Password history is not enforced (0 remembered) and the minimum password age is 0 days",
        ),
        SimpleNamespace(
            severity="warning",
            account="Guest",
            message="The Guest account is enabled.",
        ),
    ]
    standalone = evaluate_local_accounts(raw, domain_joined=False)
    assert standalone[0].severity == "info"
    assert standalone[1].severity == "warning"

    domain = evaluate_local_accounts(raw, domain_joined=True)
    assert domain[0].severity == "warning"
    assert domain[1].severity == "warning"
