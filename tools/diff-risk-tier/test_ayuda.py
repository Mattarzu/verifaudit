from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


HERE = Path(__file__).resolve().parent
HELP = b'{"status":"HELP"}\n'
USAGE = b'{"counts":null,"paths":[],"reason":"usage","status":"INVALID","tier":null}\n'
UNREADABLE = b'{"counts":null,"paths":[],"reason":"unreadable_file","status":"INVALID","tier":null}\n'


class AyudaTest(unittest.TestCase):
    def setUp(self):
        self.cwd = Path(self.enterContext(tempfile.TemporaryDirectory()))

    def invoke(self, *args):
        proc = subprocess.run(
            [sys.executable, str(HERE / "tier.py"), *map(str, args)],
            cwd=self.cwd, capture_output=True, timeout=5, check=False,
        )
        return proc.returncode, proc.stdout, proc.stderr

    def test_aliases_solos(self):
        for flag in ("--help", "-h"):
            with self.subTest(flag=flag):
                self.assertEqual(self.invoke(flag), (0, HELP, b""))

    def test_no_se_aceptan_mayusculas_ni_valores_adjuntos(self):
        for flag in ("--HELP", "--help=1"):
            with self.subTest(flag=flag):
                self.assertEqual(self.invoke(flag), (2, USAGE, b""))

    def test_ayuda_combinada_y_uso_conservan_diagnostico(self):
        fixture = HERE / "fixtures" / "mixed.txt"
        self.assertEqual(self.invoke(), (2, USAGE, b""))
        for flag in ("--help", "-h"):
            with self.subTest(flag=flag):
                self.assertEqual(self.invoke(flag, fixture), (2, USAGE, b""))
                self.assertEqual(self.invoke(fixture, flag), (2, USAGE, b""))
                self.assertEqual(self.invoke(flag, "--formato", "md"), (2, UNREADABLE, b""))
                self.assertEqual(self.invoke("--formato", "json", flag), (2, UNREADABLE, b""))

    def test_fixture_valido_no_cambia(self):
        fixture = self.cwd / "paths.txt"
        fixture.write_bytes(b"docs/a.md\n")
        expected = (
            b'{"counts":{"high":0,"low":1,"medium":0},"paths":[{"path":"docs/a.md",'
            b'"rule":"documentation_fixture_or_test","tier":"low"}],"status":"SUGGESTED","tier":"low"}\n'
        )
        self.assertEqual(self.invoke(fixture), (0, expected, b""))
        self.assertEqual(self.invoke("--formato", "json", fixture), (0, expected, b""))
