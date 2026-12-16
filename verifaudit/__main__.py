"""Check, run or audit synthetic VerifAudit tasks offline."""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import stat
import tomllib
from pathlib import Path

MAX_BYTES = 1_048_576
AREAS = {"base", "referencia", "tests", "mutantes", "alternativas"}
IDENT = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}")


class FormatError(ValueError):
    """A task does not use the supported format."""


def safe_parts(value: object) -> list[str]:
    if (not isinstance(value, str) or "\\" in value
            or any(not IDENT.fullmatch(part) for part in value.split("/"))):
        raise FormatError("ruta relativa inválida; no se permiten .., rutas absolutas ni separadores alternativos")
    return value.split("/")


def kind(path: Path) -> int:
    mode = path.lstat().st_mode
    if stat.S_ISLNK(mode):
        raise FormatError("no se permiten enlaces simbólicos")
    return mode


def limited(path: Path) -> bytes:
    if not stat.S_ISREG(kind(path)):
        raise FormatError("se requiere un archivo regular")
    with path.open("rb") as src:
        data = src.read(MAX_BYTES + 1)
    if len(data) > MAX_BYTES:
        raise FormatError("archivo demasiado grande para este formato")
    return data


def tree(root: Path) -> tuple[tuple[str, str], ...]:
    if not stat.S_ISDIR(kind(root)):
        raise FormatError("se requiere un directorio")
    files: list[tuple[str, str]] = []
    dirs = [root]
    while dirs:
        folder = dirs.pop()
        for path in sorted(folder.iterdir()):
            mode = kind(path)
            if stat.S_ISDIR(mode):
                dirs.append(path)
            elif stat.S_ISREG(mode):
                files.append((path.relative_to(root).as_posix(), hashlib.sha256(limited(path)).hexdigest()))
            else:
                raise FormatError("se requiere un archivo regular o un directorio")
    if not files:
        raise FormatError("directorio de tarea vacío")
    return tuple(sorted(files))


def distinct_variants(path: Path, minimum: int) -> int:
    if not stat.S_ISDIR(kind(path)):
        raise FormatError("se requiere un directorio de variantes")
    variants = sorted(path.iterdir())
    if len(variants) < minimum:
        raise FormatError(f"{path.name} necesita al menos {minimum} variante(s)")
    fingerprints = [tuple(sorted(file_hash for _, file_hash in tree(p))) for p in variants]
    if len(set(fingerprints)) != len(fingerprints):
        raise FormatError("las variantes deben ser distintas")
    return len(variants)


def equivalent_mutants(raw: dict, mutants: Path) -> frozenset[str]:
    """Validate declared review names against the candidate directories."""
    if "revisar" not in raw:
        return frozenset()
    declaration = raw["revisar"]
    if not isinstance(declaration, dict) or set(declaration) != {"mutantes"}:
        raise FormatError("revisar requiere únicamente la lista mutantes")
    names = declaration["mutantes"]
    if not isinstance(names, list) or any(
        not isinstance(name, str) or not IDENT.fullmatch(name) for name in names
    ):
        raise FormatError("revisar.mutantes requiere nombres de variantes")
    if len(set(names)) != len(names):
        raise FormatError("revisar.mutantes contiene nombres duplicados")
    existing = {directory.name for directory in mutants.iterdir()}
    if set(names) - existing:
        raise FormatError("revisar.mutantes referencia una variante inexistente")
    return frozenset(names)


def task_manifest(root: Path) -> dict:
    try:
        config = limited(root / "tarea.toml").decode("utf-8")
    except UnicodeDecodeError as exc:
        raise FormatError("tarea.toml no está en UTF-8") from exc
    return tomllib.loads(config)


def check(root: Path) -> tuple[str, int, int]:
    # Do not silently follow a symlink used as the root or as a parent path.
    absolute = root.absolute()
    if ".." in absolute.parts:
        raise FormatError("no se permite .. en la ruta de la tarea")
    for item in (*reversed(absolute.parents), absolute):
        if not stat.S_ISDIR(kind(item)):
            raise FormatError("la ruta de tarea debe ser un directorio")
    raw = task_manifest(absolute)
    required = {"version", "id", "paths"}
    if (set(raw) not in (required, required | {"revisar"})
            or type(raw["version"]) is not int or raw["version"] != 1):
        raise FormatError("tarea.toml necesita version = 1, id y paths")
    name, declared = raw["id"], raw["paths"]
    if not isinstance(name, str) or not IDENT.fullmatch(name):
        raise FormatError("id de tarea inválido")
    if not isinstance(declared, dict) or set(declared) != AREAS:
        raise FormatError("paths debe declarar las cinco áreas")
    paths = {}
    for area, value in declared.items():
        parts = safe_parts(value)
        if parts != [area]:
            raise FormatError(f"{area} debe estar en su propia carpeta canónica")
        paths[area] = absolute / area
    # Catch symlinks and special files in the task, even if not referenced.
    tree(absolute)
    for area in ("base", "referencia", "tests"):
        tree(paths[area])
    mutants = distinct_variants(paths["mutantes"], 1)
    alternatives = distinct_variants(paths["alternativas"], 2)
    equivalent_mutants(raw, paths["mutantes"])
    return name, mutants, alternatives


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    check_summary = "Validate the task layout without executing candidates."
    run_summary = "Emit candidate results as JSON lines or write aggregate reports."
    audit_summary = "Emit a JSON verdict and findings for one task."
    check_parser = sub.add_parser(
        "check", help=check_summary, description=check_summary,
        epilog="Exit 0 means the layout is valid; exit 2 means invalid or unavailable input.",
    )
    check_parser.add_argument("task", type=Path, help="Path to one task directory.")
    run = sub.add_parser(
        "run", help=run_summary, description=run_summary,
        epilog="Exit 0 means results were emitted or written, not that the verifier was healthy.",
    )
    run.add_argument("task", type=Path, help="Task directory, or a task collection with --out.")
    run.add_argument("--timeout", type=float, default=15.0)
    run.add_argument(
        "--out", type=Path,
        help="Write JSON and Markdown to an existing directory outside the input tree.",
    )
    audit = sub.add_parser(
        "audit", help=audit_summary, description=audit_summary,
        epilog="Exit 0 means a verdict was emitted; read its status for the audit result.",
    )
    audit.add_argument("task", type=Path, help="Path to one task directory.")
    audit.add_argument("--timeout", type=float, default=15.0)
    for command in (run, audit):
        command.add_argument(
            "--repeticiones", type=int, choices=range(1, 6), default=3,
            help="Independent runs per candidate (default: %(default)s).",
        )
    args = parser.parse_args(argv)
    if args.command == "audit":
        from verifaudit.audit import audit_task
        try:
            result = audit_task(args.task, args.timeout, args.repeticiones)
        except (OSError, ValueError) as exc:
            reason = str(exc) if isinstance(exc, (FormatError, ValueError)) else "archivo o carpeta de tarea inaccesible"
            parser.exit(2, f"Error de formato: {reason}\n")
        print(json.dumps(result.to_dict(), ensure_ascii=False, sort_keys=True))
        return 0
    if args.command == "run" and args.out is not None:
        from math import isfinite
        from verifaudit.report import FormatError as ReportError
        from verifaudit.report import build_report, report_paths, save_reports
        try:
            if not isfinite(args.timeout) or not 0 < args.timeout <= 300:
                raise FormatError("timeout debe estar entre 0 y 300 segundos")
            destinations = report_paths(args.out, args.task)
            save_reports(build_report(args.task, args.timeout, args.repeticiones), destinations)
        except (OSError, ValueError) as exc:
            reason = str(exc) if isinstance(exc, (FormatError, ReportError)) else "ruta de entrada o salida inaccesible"
            parser.exit(2, f"Error de informe: {reason}\n")
        return 0
    if args.command == "run":
        from verifaudit.audit import trial_candidates
        try:
            results = trial_candidates(args.task, args.timeout, args.repeticiones)
        except (OSError, ValueError) as exc:
            reason = str(exc) if isinstance(exc, (FormatError, ValueError)) else "archivo o carpeta de tarea inaccesible"
            parser.exit(2, f"Error de formato: {reason}\n")
        for result in results:
            print(json.dumps(result.to_dict(), ensure_ascii=False, sort_keys=True))
        return 0
    try:
        task, mutants, alternatives = check(args.task)
    except (OSError, ValueError) as exc:
        reason = str(exc) if isinstance(exc, (FormatError, tomllib.TOMLDecodeError)) else "archivo o carpeta de tarea inaccesible"
        parser.exit(2, f"Error de formato: {reason}\n")
    print(f"OK {task}: {mutants} mutante(s), {alternatives} alternativa(s)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
