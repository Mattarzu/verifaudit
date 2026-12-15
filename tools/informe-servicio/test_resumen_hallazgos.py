"""CLI contracts for the opt-in finding summary."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

HERE = Path(__file__).resolve().parent
FIXTURES = HERE / "fixtures"
FLAG = "--con-resumen-hallazgos"

# SHA-256 of stdout from the unchanged main on the frozen fixtures.
BASE_OUTPUTS = {
    "report.json": "6c21dbcdaa1c57ea410c5673cf828601f275572867d57c72c099c25768accc1b",
    "report-v1.json": "b36a09da6070b9640dccae867bae8ec925a9aa7fb68159caf7c305deed9da478",
    "verifaudit-nativo-nube.json": "8192880734e8219faf47fab324d616ab3a86ef70d9ba62a9710cf1c9b81285a5",
}


def cli(path, *flags):
    return subprocess.run(
        [sys.executable, str(HERE / "generar.py"), str(path), *flags],
        capture_output=True, timeout=5, check=False,
    )


def with_findings(findings, *flags):
    doc = json.loads((FIXTURES / "report.json").read_bytes())
    for row in doc["tasks"]:
        row["findings"] = []
    doc["tasks"][0]["findings"] = [
        {"category": category, "cause": cause, "name": f"f{i}"}
        for i, (category, cause) in enumerate(findings)
    ]
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / "entrada.json"
        path.write_text(json.dumps(doc), encoding="utf-8")
        return cli(path, *flags)


def section(output):
    return output.decode().split("## Resumen de hallazgos\n\n", 1)[1].split("\n\n## Limitaciones", 1)[0]


class FindingsSummaryTest(unittest.TestCase):
    def test_default_stdout_golden_hashes(self):
        for name, digest in BASE_OUTPUTS.items():
            with self.subTest(name=name):
                result = cli(FIXTURES / name)
                self.assertEqual((result.returncode, result.stderr), (0, b""))
                self.assertEqual(hashlib.sha256(result.stdout).hexdigest(), digest)
                self.assertNotIn(b"Resumen de hallazgos", result.stdout)

    def test_order_counts_escaping_and_location(self):
        findings = [
            ("Z", "razonB"), ("Z", "razonA"), ("A|*", "razonA"),
            ("B", "<alternativa>"),
        ]
        result = with_findings(findings, FLAG)
        self.assertEqual((result.returncode, result.stderr), (0, b""))
        text = result.stdout.decode()
        order = [text.index(h) for h in ("## Resultados por tarea", "## Qué no se pudo evaluar",
                                         "## Resumen de hallazgos", "## Limitaciones")]
        self.assertEqual(order, sorted(order))
        self.assertEqual(section(result.stdout), (
            "| Categoría | Cantidad |\n| --- | ---: |\n| Z | 2 |\n| A&#124;&#42; | 1 |\n| B | 1 |\n\n"
            "| Causa | Cantidad |\n| --- | ---: |\n| razonA | 2 |\n| &#60;alternativa&#62; | 1 |\n| razonB | 1 |"
        ))

    def test_empty_summary_is_one_line(self):
        result = with_findings([], FLAG)
        self.assertEqual((result.returncode, result.stderr), (0, b""))
        self.assertEqual(section(result.stdout), "Sin hallazgos informados")

    def test_repeated_invocation_is_byte_identical(self):
        first = cli(FIXTURES / "report.json", FLAG)
        second = cli(FIXTURES / "report.json", FLAG)
        self.assertEqual((first.returncode, second.returncode), (0, 0))
        self.assertEqual(first.stdout, second.stdout)

    def test_unknown_option_still_rejected(self):
        result = cli(FIXTURES / "report.json", "--opcion-no-reconocida")
        self.assertEqual((result.returncode, result.stdout), (2, b""))
        self.assertIn(b"--opcion-no-reconocida", result.stderr)
