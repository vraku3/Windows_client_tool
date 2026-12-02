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
