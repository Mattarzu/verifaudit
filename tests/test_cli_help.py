from pathlib import Path
import subprocess
import sys
import unittest


class CLIHelpTests(unittest.TestCase):
    def help_text(self, *command: str) -> str:
        result = subprocess.run(
            [sys.executable, "-m", "verifaudit", *command, "--help"],
            cwd=Path(__file__).resolve().parents[1],
            capture_output=True,
            text=True,
            check=True,
        )
        self.assertEqual(result.stderr, "")
        return " ".join(result.stdout.split())

    def test_top_level_lists_three_command_contracts(self):
        help_text = self.help_text()
        for summary in (
            "Validate the task layout without executing candidates.",
            "Emit candidate results as JSON lines or write aggregate reports.",
            "Emit a JSON verdict and findings for one task.",
        ):
            with self.subTest(summary=summary):
                self.assertIn(summary, help_text)

    def test_check_help_distinguishes_format_validation(self):
        self.assertIn("Exit 0 means the layout is valid", self.help_text("check"))

    def test_run_help_describes_output_and_repeat_default(self):
        help_text = self.help_text("run")
        self.assertIn("not that the verifier was healthy", help_text)
        self.assertIn("outside the input tree", help_text)
        self.assertIn("default: 3", help_text)

    def test_audit_help_distinguishes_process_exit_from_verdict(self):
        help_text = self.help_text("audit")
        self.assertIn("read its status for the audit result", help_text)
        self.assertIn("default: 3", help_text)
