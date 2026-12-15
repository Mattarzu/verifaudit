"""Render a frozen VerifAudit report-diff result without verifying its evidence."""

import argparse
from collections import Counter
import json
import os
from pathlib import Path
import stat
import sys

SCHEMA = "verifaudit-report-diff-result/v1"
CODES = {"NO_REGRESSION": 0, "REGRESSION": 1, "INVALID": 2, "INCONCLUSIVE": 3}
MAX_BYTES = 1024 * 1024
MAX_ROWS = 4096
MAX_TASKS = 200
EVALUABLE = {"sana", "hallazgos"}
NOT_EVALUABLE = {"no_evaluable", "tarea_invalida"}
RISK_CATEGORY = {"verificador_debil": "mutantes", "verificador_injusto": "alternativas"}
REGRESSIONS = {"state_deteriorated": (), "new_risk": ("cause", "category", "name")}
GAPS = {"missing_task": ("arm",), "lost_coverage": ("baseline", "head"),
        "not_comparable_task": ("baseline", "head")}
EMPTY_INCONCLUSIVE = {"missing_anchor", "incompatible_report_version", "incompatible_profile"}
# Fixed diagnostics emitted by report_diff/__main__.py at the pinned producer revision.
INVALID_REASONS = {
    "descriptor_version", "duplicate_candidate", "duplicate_key", "duplicate_required_task",
    "duplicate_task", "inconsistent_trials", "input_not_regular", "input_too_large",
    "input_unavailable", "invalid_candidate", "invalid_candidates", "invalid_config",
    "invalid_digest", "invalid_finding", "invalid_findings", "invalid_json",
    "invalid_report_version", "invalid_required_tasks", "invalid_risk_identity",
    "invalid_source_sha", "invalid_task", "invalid_tasks", "report_hash_mismatch",
    "summary_mismatch", "task_state_mismatch", "unexpected_fields",
}


class InvalidResult(ValueError):
    pass


class InputLimit(InvalidResult):
    pass


def require(condition):
    if not condition:
        raise InvalidResult


def unique_object(pairs):
    value = {}
    for key, part in pairs:
        require(key not in value)
        value[key] = part
    return value


def reject_number(_):
    # This wire format does not contain numbers, including NaN and infinities.
    raise InvalidResult


def read_result(path):
    parts = Path(path).absolute().parts
    require(len(parts) > 1 and ".." not in parts and hasattr(os, "O_NOFOLLOW"))
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    parent = os.open(parts[0], flags)
    try:
        for name in parts[1:-1]:
            child = os.open(name, flags, dir_fd=parent)
            os.close(parent)
            parent = child
        fd = os.open(parts[-1], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
        with os.fdopen(fd, "rb") as handle:
            meta = os.fstat(handle.fileno())
            require(stat.S_ISREG(meta.st_mode))
            if meta.st_size > MAX_BYTES:
                raise InputLimit
            data = handle.read(MAX_BYTES + 1)
            if len(data) > MAX_BYTES:
                raise InputLimit
            return data
    finally:
        os.close(parent)


def literal_label(value):
    return (isinstance(value, str) and 0 < len(value) <= 255 and value.isprintable()
            and value not in {".", ".."} and "/" not in value and "\\" not in value)


def in_set(value, options):
    return isinstance(value, str) and value in options


def exact_fields(obj, fields):
    require(isinstance(obj, dict) and obj.keys() == set(fields))


def validate_row(row, shapes):
    require(isinstance(row, dict) and in_set(row.get("code"), shapes))
    code = row["code"]
    exact_fields(row, ("task", "code", *shapes[code]))
    require(literal_label(row["task"]))
    if code == "new_risk":
        require(in_set(row["cause"], RISK_CATEGORY) and row["category"] == RISK_CATEGORY[row["cause"]]
                and literal_label(row["name"]))
    elif code == "missing_task":
        require(in_set(row["arm"], {"baseline", "head", "both"}))
    elif code == "lost_coverage":
        require(in_set(row["baseline"], EVALUABLE) and in_set(row["head"], NOT_EVALUABLE))
    elif code == "not_comparable_task":
        require(in_set(row["baseline"], NOT_EVALUABLE) and in_set(row["head"], EVALUABLE | NOT_EVALUABLE))


def validate(data):
    exact_fields(data, ("schema", "verdict", "reason", "regressions", "coverage_gaps"))
    verdict, reason = data["verdict"], data["reason"]
    require(data["schema"] == SCHEMA and in_set(verdict, CODES) and isinstance(reason, str))
    regressions, gaps = data["regressions"], data["coverage_gaps"]
    require(isinstance(regressions, list) and isinstance(gaps, list))
    if len(regressions) + len(gaps) > MAX_ROWS:
        raise InputLimit
    tasks = set()
    for rows, shapes in ((regressions, REGRESSIONS), (gaps, GAPS)):
        seen = set()
        for row in rows:
            validate_row(row, shapes)
            key = tuple(sorted(row.items()))
            require(key not in seen)
            seen.add(key)
            tasks.add(row["task"])
        if len(tasks) > MAX_TASKS:
            raise InputLimit
    if verdict == "NO_REGRESSION":
        require(reason == "comparable_scope" and not regressions and not gaps)
    elif verdict == "REGRESSION":
        require(reason == "task_regressed" and bool(regressions))
    elif verdict == "INVALID":
        require(reason in INVALID_REASONS and not regressions and not gaps)
    else:
        require(not regressions and ((reason == "incomplete_coverage" and bool(gaps))
                                     or (reason in EMPTY_INCONCLUSIVE and not gaps)))
    return data


def row_key(row):
    return (row["task"], row["code"], tuple(sorted(row.items())))


def render_task_counts(data):
    regressions = Counter(row["task"] for row in data["regressions"])
    gaps = Counter(row["task"] for row in data["coverage_gaps"])
    tasks = sorted(regressions.keys() | gaps.keys())
    lines = ["## Conteo por tarea", ""]
    if not tasks:
        return lines + ["Sin tareas con regresiones ni brechas"]
    lines += ["| Tarea | Regresiones | Brechas de cobertura |", "| --- | ---: | ---: |"]
    for task in tasks:
        # Encode punctuation and whitespace as text, not table or link syntax.
        label = "".join(c if c.isalnum() else f"&#{ord(c)};" for c in task)
        lines.append(f"| {label} | {regressions[task]} | {gaps[task]} |")
    return lines


def render(data, *, con_conteo_por_tarea=False):
    verdict = data["verdict"]
    lines = [
        "# Ficha de revisión de diff", "",
        "Resultado declarado: esta ficha no verifica informes, pins ni ejecución.", "",
        f"**Veredicto:** {verdict}", f"**Motivo:** {data['reason']}", "",
    ]
    if verdict == "NO_REGRESSION":
        lines += ["Sin regresión observada en el alcance. Esto no equivale a aprobación.", ""]
    for field, title in (("regressions", "Regresiones"), ("coverage_gaps", "Brechas de cobertura")):
        rows = data[field]
        lines += [f"## {title}", "", f"Total: {len(rows)}.", ""]
        for row in sorted(rows, key=row_key):
            # Indented code block: no links or HTML even if a label contains Markdown.
            lines.append("    " + json.dumps(row, ensure_ascii=True, sort_keys=True))
        if rows:
            lines.append("")
    if con_conteo_por_tarea:
        lines += render_task_counts(data)
    return "\n".join(lines).rstrip("\n") + "\n"


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("result", metavar="RESULTADO.json")
    parser.add_argument("--con-conteo-por-tarea", action="store_true",
                        help="agrega una tabla de regresiones y brechas por tarea")
    args = parser.parse_args(argv)
    try:
        data = json.loads(read_result(args.result).decode("utf-8"), object_pairs_hook=unique_object,
                          parse_int=reject_number, parse_float=reject_number, parse_constant=reject_number)
        report = validate(data)
    except InputLimit:
        print("input_limit", file=sys.stderr)
        return 2
    except (OSError, ValueError, RecursionError):
        print("invalid_result", file=sys.stderr)
        return 2
    # Write UTF-8 and LF independently of the invoking locale.
    sys.stdout.buffer.write(render(report, con_conteo_por_tarea=args.con_conteo_por_tarea).encode("utf-8"))
    return CODES[report["verdict"]]


if __name__ == "__main__":
    raise SystemExit(main())
