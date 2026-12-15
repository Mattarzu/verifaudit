"""Render existing VerifAudit JSON as a deterministic sample report."""
import argparse
from collections import Counter
import hashlib
import json
import os
import stat
import sys

LIMIT = 1024 * 1024
STATES = ("sana", "hallazgos", "no_evaluable", "tarea_invalida")
ERROR = "Error: informe de entrada inválido."


def check(ok):
    if not ok:
        raise ValueError(ERROR)


def read_input(path):
    check(stat.S_ISREG(os.lstat(path).st_mode))
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as source:
        info = os.fstat(source.fileno())
        check(stat.S_ISREG(info.st_mode) and info.st_size <= LIMIT)
        data = source.read(LIMIT + 1)
    check(len(data) <= LIMIT)
    return data


def pairs(items):
    result = {}
    for key, value in items:
        check(key not in result)
        result[key] = value
    return result


def reject(_):
    raise ValueError(ERROR)


def equal_count(value, expected):
    return type(value) is int and value == expected


def validate(data):
    report = json.loads(data.decode("utf-8"), object_pairs_hook=pairs, parse_constant=reject)
    check(isinstance(report, dict))
    version = report.get("schema_version")
    check(type(version) is int and version in (1, 2))
    rows, summary = report.get("tasks"), report.get("summary")
    check(isinstance(rows, list) and isinstance(summary, dict))
    counts = Counter(dict.fromkeys(STATES, 0))
    names = set()
    for row in rows:
        check(isinstance(row, dict))
        name, status, found = row.get("task"), row.get("status"), row.get("findings")
        check(isinstance(name, str) and name and name not in names)
        check(status in STATES and isinstance(found, list))
        names.add(name)
        counts[status] += 1
        for finding in found:
            check(isinstance(finding, dict))
            check(all(isinstance(finding.get(k), str) for k in ("category", "cause", "name")))
    expected = summary.get("counts")
    check(isinstance(expected, dict) and set(expected) == set(STATES))
    check(all(equal_count(expected[s], counts[s]) for s in STATES))
    evaluable = counts["sana"] + counts["hallazgos"]
    check(equal_count(summary.get("total"), len(rows)))
    check(equal_count(summary.get("evaluable"), evaluable) and "score" in summary)
    score = summary["score"]
    check(equal_count(score, counts["sana"] * 100 // evaluable) if evaluable else score is None)
    return rows, counts, evaluable, score


def literal(value):
    value.encode("utf-8")
    return "".join(
        "[U+%04X]" % ord(c) if not c.isprintable()
        else "&#%d;" % ord(c) if not c.isalnum() and c != " " else c
        for c in value
    )


def findings_text(findings):
    return "; ".join(" / ".join(literal(f[k]) or "(sin dato)" for k in
                                ("category", "cause", "name")) for f in findings
                     ) or "Sin hallazgos informados"


def findings_summary(rows):
    categories, causes = Counter(), Counter()
    for row in rows:
        for finding in row["findings"]:
            categories[finding["category"]] += 1
            causes[finding["cause"]] += 1

    lines = ["", "## Resumen de hallazgos", ""]
    if not categories:
        return lines + ["Sin hallazgos informados"]
    for label, counts in (("Categoría", categories), ("Causa", causes)):
        if label == "Causa":
            lines.append("")
        lines.extend([f"| {label} | Cantidad |", "| --- | ---: |"])
        for name, count in sorted(counts.items(), key=lambda pair: (-pair[1], pair[0])):
            lines.append(f"| {literal(name) or '(sin dato)'} | {count} |")
    return lines


def render(data, *, con_resumen_hallazgos=False):
    rows, counts, evaluable, score = validate(data)
    score_label = "N/A" if score is None else f"{score}/100"
    lines = ["# Informe de servicio VerifAudit", "", "**Muestra**", "", "## Resumen", "",
             f"- Tareas totales: {len(rows)}", f"- Evaluables: {evaluable}",
             f'- Sanas: {counts["sana"]}', f'- Con hallazgos: {counts["hallazgos"]}',
             f'- No evaluables: {counts["no_evaluable"]}',
             f'- Inválidas: {counts["tarea_invalida"]}', f"- Score: **{score_label}**", "",
             "## Resultados por tarea", "",
             "| Tarea | Estado | Hallazgos (categoría / causa / nombre) |", "| --- | --- | --- |"]
    lines.extend(f'| {literal(r["task"])} | {r["status"]} | {findings_text(r["findings"])} |'
                 for r in rows)
    if counts["no_evaluable"]:
        lines += ["", "## Qué no se pudo evaluar", ""]
        lines.extend(f'- {literal(r["task"])}: {findings_text(r["findings"])}'
                     for r in rows if r["status"] == "no_evaluable")
    if con_resumen_hallazgos:
        lines.extend(findings_summary(rows))
    lines += ["", "## Limitaciones", "", "- Describe solo los casos suministrados.",
              "- No mide el desempeño sobre tareas no vistas.", "- No es una certificación.",
              "- Un resultado no evaluable nunca cuenta como aprobado.", "",
              f"SHA-256 del JSON de entrada: {hashlib.sha256(data).hexdigest()}"]
    return "\n".join(lines) + "\n"


def main(argv=None):
    parser = argparse.ArgumentParser(description="Genera una muestra Markdown de VerifAudit.")
    parser.add_argument("informe_json")
    parser.add_argument("--con-resumen-hallazgos", action="store_true",
                        help="agrega conteos por categoría y por causa")
    args = parser.parse_args(argv)
    try:
        output = render(
            read_input(args.informe_json), con_resumen_hallazgos=args.con_resumen_hallazgos,
        ).encode("utf-8")
    except (OSError, ValueError, RecursionError):
        print(ERROR, file=sys.stderr)
        return 2
    sys.stdout.buffer.write(output)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
