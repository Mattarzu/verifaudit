import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

HERE = Path(__file__).resolve().parent
MIXED = HERE / "fixtures" / "mixed.txt"
MD = ("--formato", "md")
JSON = ("--formato", "json")


class FormatoMarkdownTest(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))

    def fixture(self, name, data):
        path = self.root / name
        path.write_bytes(data)
        return path

    def run_cli(self, *args):
        r = subprocess.run(
            [sys.executable, str(HERE / "tier.py"), *map(str, args)],
            cwd=self.root, capture_output=True, timeout=5, check=False,
        )
        return r.returncode, r.stdout, r.stderr

    def test_json_equivalent_to_base(self):
        usage = "b748bbef1e25607e0a7e43e02d54bfabed041b6aeb2b029f10bca6941b85caa9"
        unreadable = "34b21c52cda97bd326e75d759eb09bb51938cfa8e0ceb212beb272aa326a2609"
        for rc, args, digest in (
            (1, (MIXED,), "837fa18b86520ef5f1862581bfdbd201cbd9e635b74f48660015fb76bdc2f895"),
            (0, (self.fixture("low", b"docs/a.md\n"),), "eaa5e24773de7391e5c7ff151a7aafd0722598848ea8cd9e5cc55a57c4354d0a"),
            (3, (self.fixture("empty", b""),), "9549c73ff9cb1e1b4be21e8f3c748ef9292c2973f1cbcf9f3a83699607f538ec"),
            (2, (self.fixture("badpath", b"../outside\n"),), "5e3faacb557c7c19670ace4ec5023c0441ebae60adc97dcbb04fcc26581ce4cd"),
            (2, (self.fixture("badutf8", b"\xff"),), "ac40f096fc6ff6f79286d5e9a36ce0a0a84634d0c37824e474f0f38f2171da64"),
            (0, ("--help",), hashlib.sha256(b'{"status":"HELP"}\n').hexdigest()),
            (2, (self.root / "missing",), unreadable),
            (2, (), usage),
            (2, (MIXED, MIXED), usage),
        ):
            with self.subTest(args=args):
                r = self.run_cli(*args)
                self.assertEqual((r[0], r[2]), (rc, b""))
                self.assertEqual(hashlib.sha256(r[1]).hexdigest(), digest)
                if args == ("--help",):
                    continue
                self.assertEqual(r, self.run_cli(*JSON, *args))
                if rc == 2:
                    self.assertEqual(r, self.run_cli(*MD, *args))

    def test_table_matches_json_in_both_positions(self):
        r = self.run_cli(*MD, MIXED)
        self.assertEqual(r, self.run_cli(MIXED, *MD))
        code, out, err = r
        self.assertEqual((code, err), (1, b""))
        data = json.loads(self.run_cli(MIXED)[1])
        md = out.decode()
        self.assertEqual(md.splitlines()[0], "# Nivel de revisión sugerido por rutas (datos sintéticos)")
        self.assertIn(f"Estado: {data['status']}\nNivel global: {data['tier']}", md)
        for tier, count in data["counts"].items():
            self.assertIn(f"- {tier}: {count}\n", md)
        self.assertEqual(md.splitlines()[-4:], [
            f"| {chr(96)}{row['path']}{chr(96)} | {row['tier']} | {row['rule']} |"
            for row in data["paths"]
        ])

    def test_escapes_and_empty(self):
        f = self.fixture("label", b"docs/a|\x60<x>.md\n")
        rc, out, err = self.run_cli(*MD, f)
        self.assertEqual((rc, err), (0, b""))
        label = r"docs/a\u{007C}\u{0060}\u{003C}x\u{003E}.md"
        self.assertIn(f"| {chr(96)}{label}{chr(96)} | low | documentation_fixture_or_test |", out.decode())
        rc, out, err = self.run_cli(*MD, self.fixture("empty", b""))
        self.assertEqual((rc, err), (3, b""))
        self.assertEqual(out.decode().splitlines()[0], "# Nivel de revisión sugerido por rutas (datos sintéticos)")
        self.assertIn("Estado: EMPTY\nNivel global: null", out.decode())
        self.assertIn("Sin rutas", out.decode())
        self.assertNotIn("| ruta |", out.decode())

    def test_invalid_options(self):
        for args in (("--formato",), ("--formato", "csv", MIXED), ("--unknown", MIXED),
                     (*MD, MIXED, *JSON)):
            with self.subTest(args=args):
                self.assertEqual(self.run_cli(*args), self.run_cli())
