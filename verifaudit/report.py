"""Versioned, deterministic aggregate reports for synthetic task collections."""
from __future__ import annotations

import json
import os
import re
import stat
import tempfile
from pathlib import Path

from verifaudit.__main__ import FormatError, kind
from verifaudit.audit import AuditResult, Finding, audit_task

STATES = ("sana", "hallazgos", "no_evaluable", "tarea_invalida")


def build_report(root: Path, timeout: float = 15.0, repetitions: int = 3) -> dict:
    # Distinguish a single task from a collection by its manifest entry.
    root = root.absolute()
    if ".." in root.parts or any(
        not stat.S_ISDIR(kind(path)) for path in (*reversed(root.parents), root)
    ):
        raise FormatError("la entrada debe ser un directorio sin enlaces simbólicos")
    if os.path.lexists(root / "tarea.toml"):
        inputs = [(root.name, root)]
    else:
        inputs = [
            (path.name, path) for path in sorted(root.iterdir())
            if path.is_symlink() or path.is_dir()
        ]
    rows = []
    counts = dict.fromkeys(STATES, 0)
    for label, task in inputs:
        try:
            result = audit_task(task, timeout, repetitions)
        except ValueError:
            result = AuditResult("tarea_invalida", (Finding(
                "formato_invalido", "tarea", "", "formato de tarea inválido",
            ),))
        except OSError:
            result = AuditResult("no_evaluable", (Finding(
                "no_evaluable", "tarea", "", "archivo o carpeta de tarea inaccesible",
            ),))
        rows.append({"task": label, **result.to_dict()})
        counts[result.status] += 1
    evaluable = counts["sana"] + counts["hallazgos"]
    return {
        "schema_version": 1 if repetitions == 1 else 2,
        "summary": {
            "total": len(rows),
            "counts": counts,
            "evaluable": evaluable,
            "score": counts["sana"] * 100 // evaluable if evaluable else None,
        },
        "tasks": rows,
    }


def _plain(value: str) -> str:
    """Display labels literally even if they include Markdown or HTML."""
    escaped = json.dumps(value, ensure_ascii=False)[1:-1]
    return re.sub(r"([\\`*_{}\[\]<>()#!|])", r"\\\1", escaped)


def render_markdown(report: dict) -> str:
    summary = report["summary"]
    score = summary["score"]
    lines = [
        "# Informe de VerifAudit",
        "",
        "Nota: **N/A**" if score is None else f"Nota: **{score}/100**",
        "",
        f"Cobertura: **{summary['evaluable']}/{summary['total']}** tareas evaluables.",
        "",
        "Nota = porcentaje entero (redondeado hacia abajo) de verificadores sanos "
        "entre las tareas evaluables. Las inválidas y no evaluables quedan fuera.",
        "",
        "## Resumen",
        "",
        *(f"- {_plain(key)}: {summary['counts'][key]}" for key in STATES),
        "",
        "## Tareas",
    ]
    if not report["tasks"]:
        lines.extend(("", "No se encontraron tareas."))
    for task in report["tasks"]:
        lines.extend(("", f"### {_plain(task['task'])}", "", f"Estado: {_plain(task['status'])}"))
        for candidate in task.get("candidates", ()):
            label = "/".join((candidate["category"], candidate["name"]))
            statuses = " → ".join(candidate["trials"])
            lines.append(f"- Corridas de {_plain(label)}: {_plain(statuses)} ({_plain(candidate['status'])}).")
        for found in task["findings"]:
            label = "/".join(piece for piece in (found["category"], found["name"]) if piece)
            lines.append(f"- {_plain(found['cause'])} ({_plain(label)}): {_plain(found['detail'])}")
    return "\n".join(lines) + "\n"


def report_paths(out: Path, root: Path) -> tuple[Path, Path]:
    """Validate explicit destinations before evaluating any tasks."""
    if out.suffix != ".json":
        raise FormatError("--out requiere una ruta con extensión .json")
    home = out.parent.resolve(strict=True)
    destinations = (home / out.name, home / out.with_suffix(".md").name)
    if any(path.is_relative_to(root.resolve(strict=True)) for path in destinations):
        raise FormatError("los informes deben guardarse fuera del directorio analizado")
    for path in destinations:
        if os.path.lexists(path) and not stat.S_ISREG(path.lstat().st_mode):
            raise FormatError("los informes requieren archivos regulares de salida")
    return destinations


def save_reports(report: dict, destinations: tuple[Path, Path]) -> None:
    """Stage both outputs before replacing either explicit report path."""
    values = (json.dumps(report, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
              render_markdown(report))
    staged = []
    try:
        for value in values:
            with tempfile.NamedTemporaryFile(dir=destinations[0].parent, delete=False) as tmp:
                staged.append(Path(tmp.name))
                tmp.write(value.encode("utf-8"))
        for path, dest in zip(staged, destinations, strict=True):
            path.replace(dest)
    finally:
        for path in staged:
            path.unlink(missing_ok=True)
