import contextlib
import io
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import review


FIXTURE = Path(__file__).resolve().parent / "fixtures" / "opencode.json"
INVALID_ARGUMENTS = b"# Harness token review: INVALID\n\ninvalid_arguments\n"
FILE_UNAVAILABLE = b"# Harness token review: INVALID\n\nfile_unavailable\n"


def invoke(argv):
    stdout = io.StringIO()
    stderr = io.StringIO()
    with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
        try:
            code = review.main(argv)
        except SystemExit as exc:
            code = exc.code
    return code, stdout.getvalue().encode("utf-8"), stderr.getvalue().encode("utf-8")


class CLIBordes(unittest.TestCase):
    def test_help_is_success_with_usage_on_stdout(self):
        with patch.object(sys, "argv", ["review.py"]):
            code, stdout, stderr = invoke(["--help"])
        self.assertEqual((code, stderr), (0, b""))
        self.assertTrue(stdout.startswith(b"usage: review.py [-h] manifest\n"))
        self.assertIn(b"--help", stdout)

    def test_invalid_argument_shapes(self):
        for argv in ([], [str(FIXTURE), "sobrante"], [str(FIXTURE), "--formato", "md"]):
            with self.subTest(argv=argv):
                self.assertEqual(invoke(argv), (2, INVALID_ARGUMENTS, b""))

    def test_unavailable_file(self):
        with TemporaryDirectory() as directory:
            path = Path(directory) / "no-existe.json"
            self.assertEqual(invoke([str(path)]), (2, FILE_UNAVAILABLE, b""))

    def test_directory_is_unavailable(self):
        with TemporaryDirectory() as directory:
            self.assertEqual(invoke([directory]), (2, FILE_UNAVAILABLE, b""))
