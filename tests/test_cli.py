import os
import subprocess
import sys
import unittest
from unittest.mock import MagicMock, patch

from quindecagon import cli


class TestCLI(unittest.TestCase):
    def test_get_script_path_existing(self):
        path = cli.get_script_path("docker_run.sh")
        self.assertTrue(os.path.exists(path))
        self.assertTrue(path.endswith(os.path.join("scripts", "docker_run.sh")))

    def test_get_script_path_missing_exits(self):
        with self.assertRaises(SystemExit) as ctx:
            cli.get_script_path("nonexistent_script.sh")
        self.assertEqual(ctx.exception.code, 1)

    @patch("quindecagon.cli.subprocess.run")
    def test_run_script_invokes_bash_list(self, mock_run):
        mock_result = MagicMock()
        mock_result.returncode = 0
        mock_run.return_value = mock_result

        rc = cli.run_script("docker_run.sh", ["/tmp/pipe"])

        self.assertEqual(rc, 0)
        args, kwargs = mock_run.call_args
        self.assertEqual(args[0][0], "bash")
        self.assertTrue(args[0][1].endswith("docker_run.sh"))
        self.assertEqual(args[0][2], "/tmp/pipe")
        self.assertNotIn("shell", kwargs)

        mock_run.side_effect = subprocess.CalledProcessError(2, ["bash"])
        self.assertEqual(cli.run_script("docker_run.sh", ["/tmp/pipe"]), 2)

    @patch("quindecagon.cli.run_script", return_value=0)
    def test_cli_entry_audit_forwards_env(self, mock_run_script):
        with patch.object(
            sys,
            "argv",
            ["quindecagon", "audit", "/tmp/pipe", "-e", "/tmp/.env"],
        ):
            with self.assertRaises(SystemExit) as ctx:
                cli.cli_entry()
        self.assertEqual(ctx.exception.code, 0)
        mock_run_script.assert_called_once_with(
            "docker_run.sh", ["/tmp/pipe", "--env-file", "/tmp/.env"]
        )

    @patch("quindecagon.cli.run_script", return_value=0)
    def test_cli_entry_report_forwards_args(self, mock_run_script):
        with patch.object(sys, "argv", ["quindecagon", "report", "reports/run1"]):
            with self.assertRaises(SystemExit) as ctx:
                cli.cli_entry()
        self.assertEqual(ctx.exception.code, 0)
        mock_run_script.assert_called_once_with("generate_local.sh", ["reports/run1"])

    @patch("quindecagon.cli.run_script", return_value=0)
    def test_cli_entry_audit_forwards_skip_flags(self, mock_run_script):
        with patch.object(
            sys,
            "argv",
            ["quindecagon", "audit", "--skip-snyk", "--skip-trivy", "/tmp/pipe"],
        ):
            with self.assertRaises(SystemExit) as ctx:
                cli.cli_entry()
        self.assertEqual(ctx.exception.code, 0)
        mock_run_script.assert_called_once_with(
            "docker_run.sh", ["--skip-snyk", "--skip-trivy", "/tmp/pipe"]
        )

    @patch("quindecagon.cli.run_script", return_value=0)
    def test_cli_entry_audit_rejects_unknown_flag(self, mock_run_script):
        with patch.object(
            sys, "argv", ["quindecagon", "audit", "--bogus", "/tmp/pipe"]
        ):
            with self.assertRaises(SystemExit) as ctx:
                cli.cli_entry()
        self.assertEqual(ctx.exception.code, 2)
        mock_run_script.assert_not_called()


if __name__ == "__main__":
    unittest.main()
