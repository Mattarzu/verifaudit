"""Compare the two trusted synthetic suites with each frozen implementation."""
from pathlib import Path
import os
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parent
CANDIDATES = (
    "referencia", "mutantes/discards-one",
    "alternativas/integer-ceiling", "alternativas/partition-last",
)
EXPECTED = {
    "before": (0, 0, 1, 1),
    "after": (0, 1, 0, 0),
}


def main():
    failed = False
    dependency_paths = [str(Path(p).resolve()) for p in os.environ.get("PYTHONPATH", "").split(os.pathsep) if p]
    for task, codes in EXPECTED.items():
        suite = ROOT / task / "carton-counting"
        for candidate, expected in zip(CANDIDATES, codes):
            # Separate working directories/procs prevent module-cache bleed.
            with tempfile.TemporaryDirectory() as temp:
                cwd = Path(temp)
                (cwd / "pack.py").write_bytes((suite / candidate / "pack.py").read_bytes())
                (cwd / "test_pack.py").write_bytes((suite / "tests/test_pack.py").read_bytes())
                env = os.environ | {
                    "PYTHONPATH": os.pathsep.join(dependency_paths),
                    "PYTEST_DISABLE_PLUGIN_AUTOLOAD": "1",
                    "PYTHONDONTWRITEBYTECODE": "1",
                }
                run = subprocess.run(
                    [sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", "test_pack.py"],
                    cwd=cwd, env=env, capture_output=True, text=True, check=False,
                )
            print(f"{task:23} {candidate:31} rc={run.returncode} expected={expected}")
            if run.returncode != expected:
                print(run.stdout, run.stderr)
                failed = True
            if expected == 1:
                # Verify the intended assertion failed, not merely any pytest failure.
                marker = (
                    "test_uses_one_divmod" if task == "before" else
                    "test_single_unit_after_a_full_carton_needs_a_second_carton"
                )
                if marker not in run.stdout or "AssertionError" not in run.stdout:
                    print(run.stdout, run.stderr)
                    failed = True
    return int(failed)


if __name__ == "__main__":
    raise SystemExit(main())
