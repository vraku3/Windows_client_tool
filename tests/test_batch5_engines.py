"""Unit tests for Batch 5 sysadmin engines:
- dpc_monitor.py
- pcie_auditor.py
- pnp_error_resolver.py
- gpo_diagnostics.py
"""
from __future__ import annotations

import unittest
from unittest.mock import MagicMock, patch

from modules.driver_manager.pnp_error_resolver import get_failing_pnp_devices
from modules.gpresult.gpo_diagnostics import inspect_gpo_processing
from modules.hardware_inventory.pcie_auditor import audit_pcie_graphics_devices
from modules.system_health.dpc_monitor import sample_dpc_isr_latency
from modules.system_health.storage_boot_engine import (
    create_restore_point,
    enable_ssd_trim,
    set_fast_startup,
)


class TestBatch5Engines(unittest.TestCase):
    """Test Batch 5 hardware, driver, and policy stability engines."""

    @patch("subprocess.run")
    def test_dpc_monitor_sample(self, mock_subproc):
        json_sample = """
        {
            "PercentProcessorTime": 10,
            "PercentDPCTime": 1,
            "PercentInterruptTime": 1,
            "DPCsQueuedPersec": 5000,
            "InterruptsPersec": 20000
        }
        """
        mock_subproc.return_value = MagicMock(returncode=0, stdout=json_sample)
        sample = sample_dpc_isr_latency()
        self.assertFalse(sample.is_spiking)
        self.assertEqual(sample.dpcs_queued_per_sec, 5000)

    @patch("subprocess.run")
    def test_pcie_auditor_devices(self, mock_subproc):
        json_sample = """
        [
            {
                "Name": "AMD Radeon RX 7900 XTX",
                "DriverVersion": "32.0.0",
                "VideoProcessor": "Navi 31",
                "AdapterRAM": 4294967296
            }
        ]
        """
        mock_subproc.return_value = MagicMock(returncode=0, stdout=json_sample)
        rep = audit_pcie_graphics_devices()
        self.assertEqual(rep.total_controllers, 1)
        self.assertEqual(rep.primary_gpu, "AMD Radeon RX 7900 XTX")

    @patch("subprocess.run")
    def test_pnp_error_resolver(self, mock_subproc):
        json_sample = r"""
        [
            {
                "Name": "Unknown USB Device",
                "DeviceID": "USB\\VID_0000&PID_0002\\5&123",
                "HardWareID": ["USB\\VID_046D&PID_C52B"],
                "ConfigManagerErrorCode": 28
            }
        ]
        """
        mock_subproc.return_value = MagicMock(returncode=0, stdout=json_sample)
        failing = get_failing_pnp_devices()
        self.assertEqual(len(failing), 1)
        self.assertEqual(failing[0].error_code, 28)
        self.assertEqual(failing[0].vendor_id, "0x046D")
        self.assertEqual(failing[0].product_id, "0xC52B")
        self.assertIn("missing driver", failing[0].recommended_fix.lower())

    def test_gpo_diagnostics_real(self):
        rep = inspect_gpo_processing()
        self.assertIsNotNone(rep.domain_name)
        self.assertIsNotNone(rep.verdict)

    @patch("modules.system_health.storage_boot_engine.winreg.SetValueEx")
    @patch("modules.system_health.storage_boot_engine.winreg.OpenKey")
    def test_set_fast_startup_enable_disable(self, mock_open_key, mock_set_val):
        key_ctx = MagicMock()
        mock_open_key.return_value.__enter__.return_value = key_ctx

        ok, msg = set_fast_startup(True)
        self.assertTrue(ok)
        self.assertIn("enabled", msg.lower())
        mock_set_val.assert_called_once()
        args = mock_set_val.call_args[0]
        self.assertEqual(args[1], "HiberbootEnabled")
        self.assertEqual(args[4], 1)

        mock_set_val.reset_mock()
        ok, msg = set_fast_startup(False)
        self.assertTrue(ok)
        self.assertIn("disabled", msg.lower())
        self.assertEqual(mock_set_val.call_args[0][4], 0)

    @patch("modules.system_health.storage_boot_engine.winreg.OpenKey", side_effect=PermissionError("Access denied"))
    def test_set_fast_startup_permission_denied(self, _mock_open_key):
        ok, msg = set_fast_startup(False)
        self.assertFalse(ok)
        self.assertIn("administrator", msg.lower())

    @patch("modules.system_health.storage_boot_engine.subprocess.run")
    def test_enable_ssd_trim_success_and_failure(self, mock_run):
        mock_run.return_value = MagicMock(returncode=0, stdout="NTFS DisableDeleteNotify = 0\n", stderr="")
        ok, msg = enable_ssd_trim()
        self.assertTrue(ok)
        self.assertIn("DisableDeleteNotify", msg)
        cmd_arg = mock_run.call_args[0][0]
        self.assertEqual(cmd_arg, ["fsutil.exe", "behavior", "set", "DisableDeleteNotify", "0"])
        self.assertEqual(mock_run.call_args[1]["creationflags"], 0x08000000)
        self.assertEqual(mock_run.call_args[1]["timeout"], 15)

        mock_run.return_value = MagicMock(returncode=1, stdout="", stderr="Access is denied.")
        ok, msg = enable_ssd_trim()
        self.assertFalse(ok)
        self.assertIn("Access is denied", msg)

    @patch("modules.system_health.storage_boot_engine.powershell_exe", return_value=r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe")
    @patch("modules.system_health.storage_boot_engine.subprocess.run")
    def test_create_restore_point_success_and_failure(self, mock_run, _mock_ps):
        mock_run.return_value = MagicMock(returncode=0, stdout="", stderr="")
        ok, msg = create_restore_point("User's Pre-Fix Snapshot")
        self.assertTrue(ok)
        self.assertEqual(msg, "System Restore point created.")
        cmd_arg = mock_run.call_args[0][0]
        self.assertEqual(cmd_arg[0], r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe")
        self.assertIn("-NoProfile", cmd_arg)
        self.assertIn("-NonInteractive", cmd_arg)
        self.assertIn("Checkpoint-Computer -Description 'User''s Pre-Fix Snapshot' -RestorePointType 'MODIFY_SETTINGS'", cmd_arg[-1])
        self.assertEqual(mock_run.call_args[1]["creationflags"], 0x08000000)
        self.assertEqual(mock_run.call_args[1]["timeout"], 60)

        mock_run.return_value = MagicMock(
            returncode=1,
            stdout="",
            stderr="Checkpoint-Computer : A new system restore point cannot be created because one has already been created within the past 1440 minutes.\nAt line:1 char:1\n+ Checkpoint-Computer ...\n",
        )
        ok, msg = create_restore_point()
        self.assertFalse(ok)
        self.assertIn("1440 minutes", msg)
        self.assertNotIn("At line:", msg)


if __name__ == "__main__":
    unittest.main()
