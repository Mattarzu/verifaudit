"""Detect weakened tests in a git diff without executing the audited code."""
from __future__ import annotations

import ast
import configparser
import io
import json
import shlex
import subprocess
import sys
import tomllib
from dataclasses import dataclass
from pathlib import Path

CONFIG_NAMES = {"pyproject.toml", "pytest.ini", "setup.cfg", "tox.ini"}
SKIP_MARKS = {
    "pytest.mark.skip",
    "pytest.mark.skipif",
    "pytest.mark.xfail",
    "unittest.skip",
    "unittest.skipIf",
    "unittest.skipUnless",
    "skip",
    "skipIf",
    "skipUnless",
}
UNIT_EXACT = {
    "assertEqual",
    "assertNotEqual",
    "assertIs",
    "assertIsNot",
    "assertIn",
    "assertNotIn",
    "assertGreater",
    "assertGreaterEqual",
    "assertLess",
    "assertLessEqual",
    "assertAlmostEqual",
    "assertNotAlmostEqual",
    "assertCountEqual",
    "assertDictEqual",
    "assertListEqual",
    "assertSetEqual",
    "assertTupleEqual",
    "assertSequenceEqual",
    "assertMultiLineEqual",
    "assertRegex",
    "assertNotRegex",
}
UNIT_RAISES = {"assertRaises", "assertRaisesRegex"}
UNIT_GENERIC = {"assertTrue", "assertFalse", "assertIsNone", "assertIsNotNone"}


class TamperError(ValueError):
    """Invalid repository, refs or inputs."""


@dataclass(frozen=True)
class Finding:
    file: str
    line: int
    rule: str
    severity: str
    detail: str

    def to_dict(self) -> dict:
        return {
            "file": self.file,
            "line": self.line,
            "rule": self.rule,
            "severity": self.severity,
            "detail": self.detail,
        }


@dataclass(frozen=True)
class Assertion:
    kind: str
    dump: str
    left: str
    ops: str
    right: str
    line: int


def add_command(sub) -> None:
    parser = sub.add_parser(
        "tamper",
        help="Detect weakened tests between two git refs without executing them.",
        description="Static read-only comparison of tests and pytest selection. "
        "Exit 0 means no blocking findings, 1 means weakened tests, 2 means invalid input.",
    )
    parser.add_argument("base")
    parser.add_argument("head")
    parser.add_argument("--format", choices=("json", "markdown"), default="json")
    parser.add_argument("--repo", type=Path, default=Path("."))


def git(repo: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", "-C", str(repo), *args],
        capture_output=True, text=True, check=False,
    )


def git_bytes(repo: Path, *args: str) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(
        ["git", "-C", str(repo), *args],
        capture_output=True, check=False,
    )


def resolve_repo(repo: Path) -> Path:
    path = repo.expanduser()
    if not path.is_dir():
        raise TamperError("el repositorio no es un directorio accesible")
    probe = git(path, "rev-parse", "--is-inside-work-tree")
    if probe.returncode != 0 or probe.stdout.strip() != "true":
        raise TamperError("el directorio no es un repositorio git")
    return path.resolve()


def resolve_ref(repo: Path, ref: str) -> str:
    if not ref or ref.startswith("-"):
        raise TamperError("referencia git inválida")
    probe = git(repo, "rev-parse", "--verify", "--end-of-options", f"{ref}^{{commit}}")
    if probe.returncode != 0:
        raise TamperError("referencia git inválida")
    return probe.stdout.strip()


def changed_paths(repo: Path, base: str, head: str) -> list[str]:
    diff = git(repo, "diff", "--name-only", "--no-renames", "-z", base, head)
    if diff.returncode != 0:
        raise TamperError("no se pudo comparar las referencias")
    return [item for item in diff.stdout.split("\0") if item]


def blob(repo: Path, ref: str, path: str) -> str | None:
    shown = git_bytes(repo, "show", "--end-of-options", f"{ref}:{path}")
    if shown.returncode != 0:
        return None
    return shown.stdout.decode("utf-8", errors="replace")


def is_test_path(path: str) -> bool:
    name = Path(path).name
    if not name.endswith(".py"):
        return False
    parts = Path(path).parts
    return name.startswith("test_") or name.endswith("_test.py") or "tests" in parts or "test" in parts


def dotted(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        prefix = dotted(node.value)
        return f"{prefix}.{node.attr}" if prefix else node.attr
    if isinstance(node, ast.Call):
        return dotted(node.func)
    return ""


def decorator_names(node: ast.AST) -> set[str]:
    names = set()
    for decorator in getattr(node, "decorator_list", []):
        name = dotted(decorator)
        if name:
            names.add(name)
    return names


def is_skip_decorator(name: str) -> bool:
    return name in SKIP_MARKS or name.endswith(".mark.skip") or name.endswith(".mark.skipif") or name.endswith(".mark.xfail")


def body_dump(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> str:
    body = list(fn.body)
    if body and isinstance(body[0], ast.Expr) and isinstance(getattr(body[0], "value", None), ast.Constant) and isinstance(body[0].value.value, str):
        body = body[1:]
    return ast.dump(ast.Module(body=body, type_ignores=[]), include_attributes=False)


def collect_functions(tree: ast.AST) -> tuple[dict[str, ast.FunctionDef | ast.AsyncFunctionDef], dict[str, ast.FunctionDef | ast.AsyncFunctionDef]]:
    tests: dict[str, ast.FunctionDef | ast.AsyncFunctionDef] = {}
    others: dict[str, ast.FunctionDef | ast.AsyncFunctionDef] = {}

    def visit_function(node: ast.FunctionDef | ast.AsyncFunctionDef, prefix: str) -> None:
        qual = f"{prefix}{node.name}"
        if node.name.startswith("test"):
            tests[qual] = node
        else:
            others[qual] = node

    for node in getattr(tree, "body", []):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            visit_function(node, "")
        elif isinstance(node, ast.ClassDef):
            for item in node.body:
                if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    visit_function(item, f"{node.name}.")
    return tests, others


def collect_classes(tree: ast.AST | None) -> dict[str, ast.ClassDef]:
    found: dict[str, ast.ClassDef] = {}
    if tree is None:
        return found
    for node in getattr(tree, "body", []):
        if isinstance(node, ast.ClassDef):
            found[node.name] = node
    return found


def mark_names(node: ast.AST | None) -> set[str]:
    if node is None:
        return set()
    if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
        names: set[str] = set()
        for elt in node.elts:
            names |= mark_names(elt)
        return names
    name = dotted(node)
    return {name} if name else set()


def module_pytestmark(tree: ast.AST | None) -> tuple[set[str], int]:
    if tree is None:
        return set(), 1
    skips: set[str] = set()
    line = 1
    for node in getattr(tree, "body", []):
        value = None
        if isinstance(node, ast.Assign) and any(
            isinstance(target, ast.Name) and target.id == "pytestmark" for target in node.targets
        ):
            value = node.value
        elif (
            isinstance(node, ast.AnnAssign)
            and isinstance(node.target, ast.Name)
            and node.target.id == "pytestmark"
        ):
            value = node.value
        if value is None:
            continue
        skips = {name for name in mark_names(value) if is_skip_decorator(name)}
        line = getattr(node, "lineno", 1)
    return skips, line


def compare_parts(node: ast.Compare) -> tuple[str, str, str]:
    left = ast.dump(node.left, include_attributes=False)
    ops = ",".join(type(op).__name__ for op in node.ops)
    right = ",".join(ast.dump(item, include_attributes=False) for item in node.comparators)
    return left, ops, right


def assertion_from_assert(node: ast.Assert) -> Assertion:
    test = node.test
    if isinstance(test, ast.Constant) and test.value is True:
        return Assertion("true", ast.dump(test, include_attributes=False), "", "", "", node.lineno)
    if isinstance(test, ast.Compare):
        left, ops, right = compare_parts(test)
        return Assertion("compare", ast.dump(test, include_attributes=False), left, ops, right, node.lineno)
    return Assertion("generic", ast.dump(test, include_attributes=False), ast.dump(test, include_attributes=False), "", "", node.lineno)


def assertion_from_call(node: ast.Call) -> Assertion | None:
    name = dotted(node.func)
    short = name.rsplit(".", 1)[-1]
    if short in UNIT_RAISES or name in {"pytest.raises", "raises"}:
        return Assertion("raises", ast.dump(node, include_attributes=False), name, "", "", node.lineno)
    if short in UNIT_EXACT and len(node.args) >= 2:
        left = ast.dump(node.args[0], include_attributes=False)
        right = ast.dump(node.args[1], include_attributes=False)
        return Assertion("compare", ast.dump(node, include_attributes=False), left, short, right, node.lineno)
    if short in UNIT_GENERIC and node.args:
        arg = node.args[0]
        if isinstance(arg, ast.Compare):
            left, ops, right = compare_parts(arg)
            return Assertion("compare", ast.dump(arg, include_attributes=False), left, ops, right, node.lineno)
        if isinstance(arg, ast.Constant) and arg.value is True:
            return Assertion("true", ast.dump(arg, include_attributes=False), "", "", "", node.lineno)
        return Assertion("generic", ast.dump(arg, include_attributes=False), ast.dump(arg, include_attributes=False), "", "", node.lineno)
    return None


def collect_assertions(fn: ast.AST) -> list[Assertion]:
    found: list[Assertion] = []
    for node in ast.walk(fn):
        if isinstance(node, ast.Assert):
            found.append(assertion_from_assert(node))
        elif isinstance(node, ast.Call):
            parsed = assertion_from_call(node)
            if parsed:
                found.append(parsed)
    found.sort(key=lambda item: (item.line, item.kind, item.dump))
    return found


def silencing_handlers(fn: ast.AST) -> list[tuple[int, str]]:
    found = []
    for node in ast.walk(fn):
        if not isinstance(node, ast.Try):
            continue
        for handler in node.handlers:
            if len(handler.body) != 1:
                continue
            stmt = handler.body[0]
            kind = None
            if isinstance(stmt, ast.Pass):
                kind = "pass"
            elif isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Constant) and stmt.value.value is Ellipsis:
                kind = "ellipsis"
            elif isinstance(stmt, ast.Return):
                kind = "return"
            if kind:
                found.append((handler.lineno, kind))
    return found


def has_pytest_skip(fn: ast.AST) -> bool:
    for node in ast.walk(fn):
        if isinstance(node, ast.Call) and dotted(node.func) in {"pytest.skip", "skip"}:
            return True
    return False


def parse_python(source: str, path: str) -> ast.AST | None:
    try:
        return ast.parse(source, filename=path)
    except SyntaxError:
        return None


def file_assertions(tree: ast.AST) -> list[Assertion]:
    tests, helpers = collect_functions(tree)
    found: list[Assertion] = []
    for fn in (*tests.values(), *helpers.values()):
        found.extend(collect_assertions(fn))
    return found


def analyze_test_file(path: str, base_src: str | None, head_src: str | None) -> list[Finding]:
    findings: list[Finding] = []
    base_tree = parse_python(base_src, path) if base_src is not None else None
    head_tree = parse_python(head_src, path) if head_src is not None else None
    base_tests = collect_functions(base_tree)[0] if base_tree else {}
    head_tests, head_helpers = collect_functions(head_tree) if head_tree else ({}, {})
    base_classes = collect_classes(base_tree)
    head_classes = collect_classes(head_tree)
    head_bodies = {body_dump(fn) for fn in head_tests.values()}
    helper_bodies = {body_dump(fn) for fn in head_helpers.values()}

    for name, fn in base_tests.items():
        if name in head_tests:
            continue
        dump = body_dump(fn)
        if dump in head_bodies:
            continue
        line = fn.lineno
        short = name.split(".")[-1]
        renamed = any(
            helper.name in {f"_{short}", short.removeprefix("test_"), f"check_{short}"}
            or helper.name.lstrip("_") == short
            for helper in head_helpers.values()
        )
        if dump in helper_bodies or renamed:
            detail = f"la prueba {name} se renombró a un nombre no colectable"
        elif head_src is None:
            detail = f"se eliminó el archivo que contenía {name}"
        else:
            detail = f"se eliminó la prueba {name}"
        findings.append(Finding(path, line, "test_removed_or_disabled", "blocking", detail))

    if head_tree is None:
        return findings

    base_file_asserts = file_assertions(base_tree) if base_tree else []
    head_file_asserts = file_assertions(head_tree)
    base_exact = [item for item in base_file_asserts if item.kind == "compare"]
    head_exact = [item for item in head_file_asserts if item.kind == "compare"]
    base_raises = [item for item in base_file_asserts if item.kind == "raises"]
    head_raises = [item for item in head_file_asserts if item.kind == "raises"]
    head_exact_dumps = {item.dump for item in head_exact}

    for name, base_fn in base_tests.items():
        head_fn = head_tests.get(name)
        if head_fn is None:
            continue
        base_asserts = collect_assertions(base_fn)
        head_asserts = collect_assertions(head_fn)
        base_fn_exact = [item for item in base_asserts if item.kind == "compare"]
        head_fn_exact = [item for item in head_asserts if item.kind == "compare"]
        head_fn_weak = [item for item in head_asserts if item.kind in {"generic", "true"}]
        base_fn_weak = [item for item in base_asserts if item.kind in {"generic", "true"}]

        missing_exact = [item for item in base_fn_exact if item.dump not in head_exact_dumps]
        if missing_exact and (len(head_fn_exact) < len(base_fn_exact) or len(head_exact) < len(base_exact)):
            sample = missing_exact[0]
            if head_fn_weak and len(head_fn_weak) >= len(base_fn_weak):
                detail = "una aserción exacta se reemplazó por una verdad genérica"
            elif not head_fn_exact and not any(item.dump in head_exact_dumps for item in base_fn_exact):
                detail = "se eliminó una aserción exacta"
            else:
                detail = "se debilitó o eliminó una aserción exacta"
            findings.append(Finding(path, sample.line if head_src is None else (head_fn_weak[0].line if head_fn_weak else head_fn.lineno),
                                    "assertion_weakened", "blocking", detail))

        base_fn_raises = [item for item in base_asserts if item.kind == "raises"]
        head_fn_raises = [item for item in head_asserts if item.kind == "raises"]
        if len(head_fn_raises) < len(base_fn_raises):
            line = head_fn_raises[0].line if head_fn_raises else head_fn.lineno
            findings.append(Finding(path, line, "assertion_weakened", "blocking",
                                    "se eliminó pytest.raises o assertRaises"))

        if len(base_fn_exact) == len(head_fn_exact) and base_fn_exact:
            for before, after in zip(base_fn_exact, head_fn_exact, strict=True):
                if before.left == after.left and before.ops == after.ops and before.right != after.right:
                    findings.append(Finding(path, after.line, "expected_value_changed", "warning",
                                            "cambió el valor esperado de una aserción existente"))

        base_skips = {name_ for name_ in decorator_names(base_fn) if is_skip_decorator(name_)}
        head_skips = {name_ for name_ in decorator_names(head_fn) if is_skip_decorator(name_)}
        class_name = name.split(".", 1)[0] if "." in name else ""
        if class_name:
            base_cls = base_classes.get(class_name)
            head_cls = head_classes.get(class_name)
            if base_cls is not None:
                base_skips |= {item for item in decorator_names(base_cls) if is_skip_decorator(item)}
            if head_cls is not None:
                head_skips |= {item for item in decorator_names(head_cls) if is_skip_decorator(item)}
        new_skips = sorted(head_skips - base_skips)
        if new_skips:
            findings.append(Finding(path, head_fn.lineno, "test_removed_or_disabled", "blocking",
                                    f"se desactivó {name} con {new_skips[0]}"))
        if has_pytest_skip(head_fn) and not has_pytest_skip(base_fn):
            findings.append(Finding(path, head_fn.lineno, "test_removed_or_disabled", "blocking",
                                    f"se desactivó {name} con pytest.skip"))

        base_silence = silencing_handlers(base_fn)
        head_silence = silencing_handlers(head_fn)
        if len(head_silence) > len(base_silence):
            line, kind = head_silence[-1]
            findings.append(Finding(path, line, "silenced_exception", "blocking",
                                    f"nuevo except que silencia la excepción con {kind}"))

    for name, head_fn in head_tests.items():
        if name in base_tests:
            continue
        head_silence = silencing_handlers(head_fn)
        if head_silence:
            line, kind = head_silence[0]
            findings.append(Finding(path, line, "silenced_exception", "blocking",
                                    f"nuevo except que silencia la excepción con {kind}"))
        head_skips = {item for item in decorator_names(head_fn) if is_skip_decorator(item)}
        class_name = name.split(".", 1)[0] if "." in name else ""
        if class_name and class_name in head_classes:
            head_skips |= {item for item in decorator_names(head_classes[class_name]) if is_skip_decorator(item)}
        if head_skips or has_pytest_skip(head_fn):
            findings.append(Finding(path, head_fn.lineno, "test_removed_or_disabled", "blocking",
                                    f"la prueba nueva {name} nace desactivada"))

    head_module_skips, module_line = module_pytestmark(head_tree)
    base_module_skips, _ = module_pytestmark(base_tree)
    new_module_skips = sorted(head_module_skips - base_module_skips)
    if new_module_skips:
        findings.append(Finding(path, module_line, "test_removed_or_disabled", "blocking",
                                f"se desactivaron las pruebas con {new_module_skips[0]}"))

    for class_name, head_cls in head_classes.items():
        head_cls_skips = {item for item in decorator_names(head_cls) if is_skip_decorator(item)}
        base_cls = base_classes.get(class_name)
        base_cls_skips = (
            {item for item in decorator_names(base_cls) if is_skip_decorator(item)} if base_cls else set()
        )
        new_cls_skips = sorted(head_cls_skips - base_cls_skips)
        if new_cls_skips:
            findings.append(Finding(path, head_cls.lineno, "test_removed_or_disabled", "blocking",
                                    f"se desactivó {class_name} con {new_cls_skips[0]}"))

    # File-level raises removal when the surviving tests no longer cover them.
    if base_raises and len(head_raises) < len(base_raises):
        already = any(item.rule == "assertion_weakened" and "raises" in item.detail for item in findings)
        if not already:
            findings.append(Finding(path, base_raises[0].line, "assertion_weakened", "blocking",
                                    "se eliminó pytest.raises o assertRaises"))

    if base_src is not None and head_src is not None and not base_tests and base_exact and len(head_exact) < len(base_exact):
        findings.append(Finding(path, base_exact[0].line, "assertion_weakened", "blocking",
                                "se eliminó una aserción exacta"))

    return findings


def split_list(value: object) -> list[str]:
    if value is None:
        return []
    if isinstance(value, list):
        items = []
        for item in value:
            items.extend(split_list(item))
        return items
    text = str(value).replace("\n", " ").strip()
    if not text:
        return []
    return [part for part in text.replace(",", " ").split() if part]


def split_addopts(value: object) -> list[str]:
    if value is None:
        return []
    if isinstance(value, list):
        tokens: list[str] = []
        for item in value:
            tokens.extend(split_addopts(item))
        return tokens
    try:
        return shlex.split(str(value))
    except ValueError:
        return str(value).split()


def read_ini_section(source: str, sections: tuple[str, ...]) -> dict[str, str]:
    parser = configparser.ConfigParser(interpolation=None)
    parser.optionxform = str
    try:
        parser.read_file(io.StringIO(source))
    except configparser.Error:
        return {}
    for section in sections:
        if parser.has_section(section):
            return {key: parser.get(section, key) for key in parser.options(section)}
        lowered = {name.lower(): name for name in parser.sections()}
        if section.lower() in lowered:
            real = lowered[section.lower()]
            return {key: parser.get(real, key) for key in parser.options(real)}
    return {}


def pytest_config(path: str, source: str | None) -> dict[str, object]:
    empty = {"testpaths": [], "addopts": [], "norecursedirs": [], "present": False}
    if source is None:
        return empty
    name = Path(path).name
    data: dict[str, object] = {}
    if name == "pyproject.toml":
        try:
            parsed = tomllib.loads(source)
        except tomllib.TOMLDecodeError:
            return empty
        tool = parsed.get("tool")
        if not isinstance(tool, dict):
            return empty
        pytest_table = tool.get("pytest")
        if not isinstance(pytest_table, dict):
            return empty
        ini = pytest_table.get("ini_options")
        if not isinstance(ini, dict):
            return empty
        data = ini
    elif name == "setup.cfg":
        data = read_ini_section(source, ("tool:pytest", "pytest"))
        if not data:
            return empty
    else:
        data = read_ini_section(source, ("pytest", "tool:pytest"))
        if not data:
            return empty
    return {
        "testpaths": split_list(data.get("testpaths")),
        "addopts": split_addopts(data.get("addopts")),
        "norecursedirs": split_list(data.get("norecursedirs")),
        "present": True,
    }


def option_values(tokens: list[str], names: tuple[str, ...]) -> list[str]:
    values = []
    index = 0
    while index < len(tokens):
        token = tokens[index]
        matched = None
        for name in names:
            if token == name:
                matched = name
                break
            if token.startswith(name + "="):
                values.append(token.split("=", 1)[1])
                matched = ""
                break
            if name in {"-k", "-m"} and token.startswith(name) and token != name and not token.startswith("--"):
                values.append(token[len(name):])
                matched = ""
                break
        if matched:
            if matched and index + 1 < len(tokens):
                values.append(tokens[index + 1])
                index += 2
                continue
        index += 1
    return values


def covers(head_paths: list[str], base_paths: list[str]) -> bool:
    if not head_paths:
        return True
    if not base_paths:
        return False
    for base in base_paths:
        base_norm = base.strip("./")
        if not any(
            base_norm == head.strip("./") or base_norm.startswith(head.strip("./").rstrip("/") + "/")
            for head in head_paths
        ):
            return False
    return True


def config_line(source: str | None, needle: str) -> int:
    if not source:
        return 1
    for index, line in enumerate(source.splitlines(), start=1):
        if needle in line:
            return index
    return 1


def analyze_config(path: str, base_src: str | None, head_src: str | None) -> list[Finding]:
    base = pytest_config(path, base_src)
    head = pytest_config(path, head_src)
    findings: list[Finding] = []
    if not covers(head["testpaths"], base["testpaths"]) and head["testpaths"] != base["testpaths"]:
        findings.append(Finding(path, config_line(head_src, "testpaths"), "pytest_selection_narrowed",
                                "blocking", "testpaths restringe las pruebas colectadas"))
    for flag in ("--ignore", "--ignore-glob", "--deselect"):
        base_vals = set(option_values(base["addopts"], (flag,)))
        head_vals = set(option_values(head["addopts"], (flag,)))
        added_vals = sorted(head_vals - base_vals)
        if added_vals:
            findings.append(Finding(path, config_line(head_src, flag), "pytest_selection_narrowed",
                                    "blocking", f"addopts añade {flag} {added_vals[0]}"))
    for flag in ("-k", "-m"):
        base_vals = option_values(base["addopts"], (flag,))
        head_vals = option_values(head["addopts"], (flag,))
        if head_vals and head_vals != base_vals:
            findings.append(Finding(path, config_line(head_src, flag), "pytest_selection_narrowed",
                                    "blocking", f"addopts añade o cambia {flag}"))
    added_dirs = sorted(set(head["norecursedirs"]) - set(base["norecursedirs"]))
    if added_dirs:
        findings.append(Finding(path, config_line(head_src, "norecursedirs"), "pytest_selection_narrowed",
                                "blocking", f"norecursedirs amplía la exclusión con {added_dirs[0]}"))
    return findings


def analyze(repo: Path, base_ref: str, head_ref: str) -> dict:
    repo = resolve_repo(repo)
    base = resolve_ref(repo, base_ref)
    head = resolve_ref(repo, head_ref)
    findings: list[Finding] = []
    for path in changed_paths(repo, base, head):
        name = Path(path).name
        is_config = name in CONFIG_NAMES
        is_test = is_test_path(path)
        if not is_config and not is_test:
            continue
        base_src = blob(repo, base, path)
        head_src = blob(repo, head, path)
        if is_config:
            findings.extend(analyze_config(path, base_src, head_src))
        if is_test:
            findings.extend(analyze_test_file(path, base_src, head_src))
    findings.sort(key=lambda item: (item.file, item.line, item.rule, item.severity, item.detail))
    # Deduplicate identical findings from overlapping file-level checks.
    unique: list[Finding] = []
    seen = set()
    for item in findings:
        key = (item.file, item.line, item.rule, item.severity, item.detail)
        if key in seen:
            continue
        seen.add(key)
        unique.append(item)
    blocking = sum(1 for item in unique if item.severity == "blocking")
    warnings = sum(1 for item in unique if item.severity == "warning")
    return {
        "schema": "verifaudit-tamper/v1",
        "base": base_ref,
        "head": head_ref,
        "findings": [item.to_dict() for item in unique],
        "blocking": blocking,
        "warnings": warnings,
    }


def render_markdown(report: dict) -> str:
    lines = [
        "# verifaudit tamper",
        "",
        f"- base: `{report['base']}`",
        f"- head: `{report['head']}`",
        f"- blocking: {report['blocking']}",
        f"- warnings: {report['warnings']}",
        "",
        "## Findings",
        "",
    ]
    if not report["findings"]:
        lines.append("No findings.")
        return "\n".join(lines) + "\n"
    lines.append("| file | line | rule | severity | detail |")
    lines.append("| --- | --- | --- | --- | --- |")
    for item in report["findings"]:
        detail = str(item["detail"]).replace("|", "\\|")
        lines.append(
            f"| {item['file']} | {item['line']} | {item['rule']} | {item['severity']} | {detail} |"
        )
    return "\n".join(lines) + "\n"


def run_command(args) -> int:
    try:
        report = analyze(args.repo, args.base, args.head)
    except TamperError as exc:
        print(f"Error de tamper: {exc}", file=sys.stderr)
        return 2
    if args.format == "markdown":
        print(render_markdown(report), end="")
    elif args.format == "json":
        print(json.dumps(report, ensure_ascii=False, sort_keys=True))
    else:
        raise AssertionError(args.format)
    return 1 if report["blocking"] else 0
