import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
FIXTURE = ROOT / "tasks" / "t01"


def cli(path):
    return subprocess.run(
        [sys.executable, "-m", "verifaudit", "check", str(path)],
        cwd=ROOT, capture_output=True, text=True, check=False,
    )


def test_example():
    result = cli(FIXTURE)
    assert result.returncode == 0
    assert "OK t01" in result.stdout


def copy(tmp_path):
    return shutil.copytree(FIXTURE, tmp_path / "t01")


def test_missing_alternatives(tmp_path):
    task = copy(tmp_path)
    shutil.rmtree(task / "alternativas")
    assert cli(task).returncode == 2


def test_path_with_parent_component(tmp_path):
    task = copy(tmp_path)
    f = task / "tarea.toml"
    f.write_text(f.read_text().replace('tests = "tests"', 'tests = "other/../tests"'))
    assert cli(task).returncode == 2


def test_symlink_in_fixture(tmp_path):
    task = copy(tmp_path)
    (task / "tests" / "alias.py").symlink_to(task / "base" / "sample.py")
    result = cli(task)
    assert result.returncode == 2
    assert "enlaces simbólicos" in result.stderr


def test_symlink_root(tmp_path):
    task = copy(tmp_path)
    link = tmp_path / "link"
    link.symlink_to(task, target_is_directory=True)
    assert cli(link).returncode == 2


def test_identical_alternatives_do_not_count_twice(tmp_path):
    task = copy(tmp_path)
    first = task / "alternativas" / "condicional" / "sample.py"
    second = task / "alternativas" / "saturacion" / "sample.py"
    second.write_bytes(first.read_bytes())
    assert cli(task).returncode == 2


def test_renamed_copy_does_not_count_as_distinct(tmp_path):
    task = copy(tmp_path)
    first = task / "alternativas" / "condicional" / "sample.py"
    second = task / "alternativas" / "saturacion" / "sample.py"
    second.write_bytes(first.read_bytes())
    second.rename(second.with_name("copy.py"))
    assert cli(task).returncode == 2


def test_malformed_toml_exits_with_format_error(tmp_path):
    task = copy(tmp_path)
    (task / "tarea.toml").write_text("[paths\n", encoding="utf-8")
    result = cli(task)
    assert result.returncode == 2
    assert not result.stdout
    assert result.stderr.startswith("Error de formato: ")
    assert "Traceback" not in result.stderr


def test_symlink_in_parent_of_task_root(tmp_path):
    source_parent = tmp_path / "source"
    task = copy(source_parent)
    link = tmp_path / "alias"
    link.symlink_to(source_parent, target_is_directory=True)
    assert cli(task).returncode == 0
    result = cli(link / task.name)
    assert result.returncode == 2
    assert "enlaces simbólicos" in result.stderr


def test_two_areas_cannot_declare_the_same_path(tmp_path):
    task = copy(tmp_path)
    config = task / "tarea.toml"
    original = config.read_text(encoding="utf-8")
    changed = original.replace('referencia = "referencia"', 'referencia = "base"')
    assert changed != original
    config.write_text(changed, encoding="utf-8")
    result = cli(task)
    assert result.returncode == 2
    assert "referencia debe estar en su propia carpeta canónica" in result.stderr



def test_one_alternative_rejected(tmp_path):
    task = copy(tmp_path)
    shutil.rmtree(task / "alternativas" / "saturacion")
    result = cli(task)
    assert result.returncode == 2
    assert result.stdout == ""
    assert "alternativas necesita al menos 2" in result.stderr
    assert "Traceback" not in result.stderr


@pytest.mark.parametrize("duplicate", ["key", "table"])
def test_duplicate_toml_key_and_table_rejected(tmp_path, duplicate):
    task = copy(tmp_path)
    config = task / "tarea.toml"
    contents = config.read_text(encoding="utf-8")
    if duplicate == "key":
        contents += '\ntests = "tests"\n'
    else:
        contents += '\n[paths]\ntests = "tests"\n'
    config.write_text(contents, encoding="utf-8")
    result = cli(task)
    assert result.returncode == 2
    assert result.stdout == ""
    assert result.stderr.startswith("Error de formato: ")
    assert "Traceback" not in result.stderr


def test_invalid_utf8_has_specific_format_error(tmp_path):
    task = copy(tmp_path)
    (task / "tarea.toml").write_bytes(b"\xff\xfe")
    result = cli(task)
    assert result.returncode == 2
    assert result.stdout == ""
    assert "tarea.toml no está en UTF-8" in result.stderr
    assert "inaccesible" not in result.stderr
    assert "Traceback" not in result.stderr
