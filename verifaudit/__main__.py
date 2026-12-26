"""Check the layout of a synthetic VerifAudit task without executing it."""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import stat
import sys
import tomllib
from pathlib import Path

from verifaudit.audit import MAX_REPETITIONS
from verifaudit.tamper import add_command as add_tamper_command
from verifaudit.tamper import run_command as run_tamper

EXIT_NO_EVALUABLE = 3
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


def _execution_exit(tasks: list[dict]) -> int:
    """Keep report delivery separate from availability of the underlying evidence."""
    if not tasks:
        print("VerifAudit: no_evaluable (colección vacía)", file=sys.stderr)
        return EXIT_NO_EVALUABLE

    # A failing reference takes precedence over missing evidence in the verdict.
    incomplete = sum(
        task["status"] == "no_evaluable"
        or any(item["cause"] in {"no_evaluable", "entorno"} for item in task["findings"])
        for task in tasks
    )
    if incomplete:
        print(f"VerifAudit: no_evaluable (tareas con evidencia incompleta: {incomplete}/{len(tasks)})",
              file=sys.stderr)
        return EXIT_NO_EVALUABLE
    return 0


def main(argv: list[str] | None = None) -> int:
    # Keep the existing parser (including its help and error bytes) unchanged.
    actual = sys.argv[1:] if argv is None else argv
    if actual and actual[0] == "receipt-bundle":
        from verifaudit.receipt_bundle import main as bundle_main
        return bundle_main(actual[1:])
    if actual and actual[0] == "session-verify":
        from verifaudit.session_verify import main as session_verify_main
        return session_verify_main(actual[1:])
    if actual and actual[0] in {"manifest", "verify"}:
        from verifaudit.manifest import main as manifest_main
        return manifest_main(actual)
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("check").add_argument("task", type=Path)
    run = sub.add_parser("run")
    run.add_argument("task", type=Path)
    run.add_argument("--timeout", type=float, default=15.0)
    run.add_argument("--out", type=Path, help="genera informes JSON y Markdown")
    audit = sub.add_parser("audit")
    audit.add_argument("task", type=Path)
    audit.add_argument("--timeout", type=float, default=15.0)
    audit.add_argument("--format", choices=("json", "html"), default="json")
    audit.add_argument("--tamper-report", type=Path, help="adjunta evidencia JSON de tamper sin verificar los refs")
    verify = sub.add_parser("verify-receipt")
    verify.add_argument("task", type=Path)
    verify.add_argument("report", type=Path)
    receipt_verify = sub.add_parser("receipt-verify")
    receipt_verify.add_argument("receipts", nargs="+", type=Path)
    receipt_verify.add_argument("--format", choices=("json", "md", "html"), default="json")
    receipt_diff = sub.add_parser("receipt-diff")
    receipt_diff.add_argument("baseline", nargs="?", type=Path)
    receipt_diff.add_argument("current", nargs="?", type=Path)
    receipt_diff.add_argument("--before", type=Path)
    receipt_diff.add_argument("--after", type=Path)
    receipt_diff.add_argument("--format", choices=("json", "md", "html"), default="json")
    receipt_diff.add_argument("--fail-on-regression", action="store_true")
    for command in (run, audit):
        command.add_argument("--repeticiones", type=int, choices=range(1, MAX_REPETITIONS + 1), default=3)
    from verifaudit.performance.cli import add_command, run as run_performance
    add_command(sub)
    add_tamper_command(sub)
    args = parser.parse_args(argv)
    if args.command == "tamper":
        return run_tamper(args)
    if args.command == "perf":
        return run_performance(args)
    if args.command == "audit":
        from verifaudit.audit import audit_task
        from verifaudit.audit_html import render_audit_html
        from verifaudit.receipt import attach_receipt
        from verifaudit.receipt_tamper import load_tamper_report
        try:
            tamper = load_tamper_report(args.tamper_report) if args.tamper_report is not None else None
            result = audit_task(args.task, args.timeout, args.repeticiones)
            payload = attach_receipt(result.to_dict(), args.task)
            if tamper is not None:
                payload["tamper"] = tamper
        except (OSError, ValueError) as exc:
            reason = str(exc) if isinstance(exc, (FormatError, ValueError)) else "archivo o carpeta de tarea inaccesible"
            parser.exit(2, f"Error de formato: {reason}\n")
        if args.format == "html":
            print(render_audit_html(payload))
        elif args.format == "json":
            print(json.dumps(payload, ensure_ascii=False, sort_keys=True))
        else:
            raise AssertionError(args.format)
        return _execution_exit([payload])
    if args.command == "verify-receipt":
        from verifaudit.receipt import verify_receipt
        try:
            matched = verify_receipt(args.task, args.report)
        except (OSError, ValueError) as exc:
            reason = str(exc) if isinstance(exc, (FormatError, ValueError)) else "archivo o carpeta inaccesible"
            parser.exit(2, f"Error de formato: {reason}\n")
        if matched:
            print("OK comprobante coincide")
            return 0
        parser.exit(1, "El comprobante no coincide con el árbol actual de la tarea\n")
    if args.command == "receipt-verify":
        from verifaudit.receipt_verify import render_verify, verify_receipts
        try:
            result = verify_receipts(args.receipts, include_evidence=args.format == "html")
            rendered = render_verify(result, args.format)
        except (OSError, ValueError) as exc:
            reason = str(exc) if isinstance(exc, (FormatError, ValueError)) else "archivo o carpeta inaccesible"
            parser.exit(2, f"Error de formato: {reason}\n")
        print(rendered, end="")
        return 0 if result["ok"] else 1
    if args.command == "receipt-diff":
        from verifaudit.receipt_diff import compare_receipts, render_diff
        positional = args.baseline is not None or args.current is not None
        flagged = args.before is not None or args.after is not None
        if positional and flagged:
            parser.exit(2, "Error de formato: use posiciones o --before/--after, no ambos\n")
        if flagged:
            if args.before is None or args.after is None:
                parser.exit(2, "Error de formato: --before y --after son obligatorios juntos\n")
            before, after = args.before, args.after
        else:
            if args.baseline is None or args.current is None:
                parser.exit(2, "Error de formato: se requieren baseline y current\n")
            before, after = args.baseline, args.current
        try:
            result = compare_receipts(before, after)
            rendered = render_diff(result, args.format)
        except (OSError, ValueError) as exc:
            reason = str(exc) if isinstance(exc, (FormatError, ValueError)) else "archivo o carpeta inaccesible"
            parser.exit(2, f"Error de formato: {reason}\n")
        print(rendered, end="")
        if args.fail_on_regression and result["regression"]:
            return 1
        return 0
    if args.command == "run" and args.out is not None:
        from verifaudit.report import FormatError as ReportError
        from verifaudit.report import build_report, report_paths, save_reports
        from verifaudit.runner import validate_timeout
        try:
            validate_timeout(args.timeout)
            destinations = report_paths(args.out, args.task)
            report = build_report(args.task, args.timeout, args.repeticiones)
            save_reports(report, destinations)
        except (OSError, ValueError) as exc:
            reason = str(exc) if isinstance(exc, (FormatError, ReportError)) else "ruta de entrada o salida inaccesible"
            parser.exit(2, f"Error de informe: {reason}\n")
        return _execution_exit(report["tasks"])
    if args.command == "run":
        from verifaudit.audit import classify, trial_candidates
        try:
            results = trial_candidates(args.task, args.timeout, args.repeticiones)
        except (OSError, ValueError) as exc:
            reason = str(exc) if isinstance(exc, (FormatError, ValueError)) else "archivo o carpeta de tarea inaccesible"
            parser.exit(2, f"Error de formato: {reason}\n")
        for result in results:
            print(json.dumps(result.to_dict(), ensure_ascii=False, sort_keys=True))
        return _execution_exit([classify(results).to_dict()])
    try:
        task, mutants, alternatives = check(args.task)
    except (OSError, ValueError) as exc:
        reason = str(exc) if isinstance(exc, (FormatError, tomllib.TOMLDecodeError)) else "archivo o carpeta de tarea inaccesible"
        parser.exit(2, f"Error de formato: {reason}\n")
    print(f"OK {task}: {mutants} mutante(s), {alternatives} alternativa(s)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
