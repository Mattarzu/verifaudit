"""Render the existing pinned comparison as a local pull-request review brief."""
from __future__ import annotations

import argparse
import hashlib
from html import escape
import json
import sys
from collections import defaultdict

from verifaudit.report_diff.__main__ import (
    CODES, Invalid, compare, descriptor, outcome, parse, read_regular,
)

VERDICTS = {
    "REGRESSION": ("Nuevas señales de riesgo", "Revisá los casos marcados antes de mergear.", "stop"),
    "INCONCLUSIVE": ("Falta evidencia", "No tomes esto como verde. Recuperá la evidencia y repetí la comparación.", "wait"),
    "INVALID": ("No se pudo validar el informe", "Corregí los archivos o pedí los pins originales; no los regeneres para hacer pasar el chequeo.", "wait"),
    "NO_REGRESSION": ("Sin regresión observada", "Solo en el alcance comparado. Pueden persistir hallazgos anteriores. No equivale a aprobación.", "clear"),
}
GAPS = {
    "missing_task": "Falta una tarea exigida",
    "lost_coverage": "El cambio dejó una tarea sin evidencia evaluable",
    "not_comparable_task": "No hay evidencia comparable",
}
REPAIR = {
    "verificador_debil": ("Aceptó un resultado incorrecto", "Agregá una aserción sobre el comportamiento, no sobre la implementación."),
    "verificador_injusto": ("Rechazó una solución válida", "Afirmá el resultado observable; no exijas una implementación específica."),
}
ARMS = {"baseline": "Base", "head": "Cambio", "both": "Ambos"}
STATE = {"sana": "Sana", "hallazgos": "Con hallazgos", "tarea_invalida": "Inválida", "no_evaluable": "No evaluable"}
REASONS = {
    "task_regressed": "Hay al menos una regresión comparable.",
    "incomplete_coverage": "No se pudo comparar todo el alcance exigido.",
    "missing_anchor": "Falta un descriptor confiable.",
    "incompatible_report_version": "La comparación exige informes del esquema 2.",
    "incompatible_profile": "No coinciden corpus, rúbrica o configuración.",
    "report_hash_mismatch": "El contenido no coincide con el SHA-256 fijado.",
    "comparable_scope": "El alcance exigido resultó comparable.",
}


def build(base, head, pin):
    try:
        raw = read_regular(pin) if pin is not None else None
        result = compare(read_regular(base), read_regular(head), raw)
    except Invalid as err:
        return outcome("INVALID", str(err)), None
    except OSError:
        return outcome("INVALID", "input_unavailable"), None
    if raw is None or result["reason"] in {"incompatible_report_version", "incompatible_profile"}:
        return result, None
    tasks, b, h = descriptor(parse(raw))
    return result, {"descriptor_sha256": hashlib.sha256(raw).hexdigest(),
                    "baseline": b.source_sha, "head": h.source_sha,
                    "required_count": len(tasks),
                    "compared_count": len(tasks) - len(result["coverage_gaps"])}


def signals(result):
    rows = defaultdict(list)
    for r in result["regressions"]:
        if r["code"] == "state_deteriorated":
            # It is a contextual state transition, not a second broken test.
            rows[r["task"]].append(("Estado", "Pasó de sana a con hallazgos", "", ""))
        else:
            label, action = REPAIR[r["cause"]]
            rows[r["task"]].append(("Regresión", label, r["name"], action))
    for g in result["coverage_gaps"]:
        detail = (ARMS[g["arm"]] if "arm" in g else
                  STATE[g["baseline"]] + " → " + STATE[g["head"]])
        rows[g["task"]].append(("Cobertura", GAPS[g["code"]], detail,
                                "Recuperá evidencia comparable antes de decidir."))
    return sorted(rows.items())


def markdown(result, scope):
    headline, action, _ = VERDICTS[result["verdict"]]
    # JSON-escape and indent identifiers rather than allowing Markdown/HTML.
    literal = lambda value: json.dumps(value, ensure_ascii=True)
    reason = REASONS.get(result["reason"], "Revisá el diagnóstico del comparador.")
    lines = ["# Mesa de PR · VerifAudit", "", f"**{headline}.** {action}", "",
             f"Diagnóstico: {reason} (`{result['reason']}`).",
             "", "No certifica quién generó los informes ni autoriza un merge.", ""]
    if scope:
        lines += [f"Alcance comparado: {scope['compared_count']} de {scope['required_count']} tareas exigidas.", "",
                  "    base: " + scope["baseline"], "    cambio: " + scope["head"],
                  "    descriptor SHA-256: " + scope["descriptor_sha256"], ""]
    for task, items in signals(result):
        lines += ["### Tarea", "", "    " + literal(task), ""]
        for kind, label, detail, next_step in items:
            lines.append(f"- **{kind}:** {label}. {next_step}".rstrip())
            if detail:
                lines += ["", "      " + literal(detail), ""]
        lines.append("")
    return "\n".join(lines).rstrip() + "\n"


CSS = """
:root{--paper:#eeeae0;--ink:#172825;--pine:#183b34;--red:#8c2a21;--amber:#674814;--line:#a1a99c}
*{box-sizing:border-box}body{margin:0;background:var(--paper);color:var(--ink);font:16px/1.55 system-ui,sans-serif}
header{background:var(--pine);color:#fff5dc;border-bottom:4px solid #d9a35d}
.wrap{max-width:1060px;margin:auto;padding:0 clamp(16px,5vw,72px)}header p{padding:14px 0;margin:0}
.kicker,dt,code{font:700 13px/1.5 ui-monospace,monospace}main{padding-block:28px!important}
h1,h2{font-family:Georgia,serif;font-weight:normal;line-height:1.04;margin:4px 0 12px}
h1{font-size:clamp(42px,7vw,83px);letter-spacing:-.045em}h2{font-size:clamp(28px,4vw,43px)}
.decision{border-bottom:3px double var(--pine);padding-bottom:20px}.stop{color:var(--red)}.wait{color:var(--amber)}.clear{color:var(--pine)}
.badge{border:1px solid currentColor;padding:2px 7px}
.fields{display:grid;grid-template-columns:1fr 1fr;gap:12px;margin:20px 0}
dd{margin:0}dd,li,code,h2{overflow-wrap:anywhere}
.case{display:grid;grid-template-columns:minmax(160px,25%) 1fr;gap:14px;padding:19px 0;border-top:1px solid var(--line)}
.case ul{margin:0;padding-left:22px}.case li+li{margin-top:8px}
.case li p{margin:2px 0}.hint{color:#465752}footer{border-top:1px solid var(--line);padding:15px 0}
@media(max-width:600px){.case,.fields{grid-template-columns:1fr}}@media print{body{background:white}header{color:black;background:white}}
"""


def html(result, scope):
    headline, action, tone = VERDICTS[result["verdict"]]
    reason = REASONS.get(result["reason"], "Revisá el diagnóstico del comparador.")
    rows = []
    for task, items in signals(result):
        body = "".join(
            f"<li><strong>{kind}:</strong> {label}" +
            (f" <code>{escape(detail)}</code>" if detail else "") +
            (f"<p>{next_step}</p>" if next_step else "") + "</li>"
            for kind, label, detail, next_step in items)
        rows.append(f'<section class="case"><div><span class="kicker">TAREA</span>'
                    f'<h2>{escape(task)}</h2></div><ul>{body}</ul></section>')
    provenance = ""
    if scope:
        fields = (("Tareas comparadas", "compared_count"), ("Tareas exigidas", "required_count"), ("Commit base declarado", "baseline"),
                  ("Commit del cambio declarado", "head"), ("SHA-256 del descriptor", "descriptor_sha256"))
        provenance = '<dl class="fields">' + "".join(
            f"<div><dt>{label}</dt><dd><code>{escape(str(scope[key]))}</code></dd></div>"
            for label, key in fields) + "</dl>"
    return f"""<!doctype html>
<html lang="es"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'">
<title>Mesa de PR · VerifAudit</title><style>{CSS}</style>
<header><div class="wrap"><p class="kicker">VERIFAUDIT / MESA DE PR</p></div></header>
<main class="wrap"><section class="decision">
<p class="kicker"><span class="badge {tone}">{result['verdict']}</span></p><h1>{headline}</h1>
<p>{action}</p><p class="hint">{reason} <code>{escape(result['reason'])}</code></p>
</section>{''.join(rows)}{provenance}
<footer class="hint">Comparación local de informes. El descriptor fija los bytes de los informes; no prueba ejecución, identidad ni autoriza un merge.</footer>
</main></html>
"""


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("base")
    p.add_argument("head")
    p.add_argument("--descriptor", help="pin obtenido del revisor responsable")
    p.add_argument("--formato", choices=("json", "md", "html"), default="md")
    args = p.parse_args(argv)
    result, scope = build(args.base, args.head, args.descriptor)
    if args.formato == "json":
        text = json.dumps(result, ensure_ascii=True, sort_keys=True, separators=(",", ":")) + "\n"
    elif args.formato == "html":
        text = html(result, scope)
    else:
        text = markdown(result, scope)
    sys.stdout.buffer.write(text.encode("utf-8"))
    return CODES[result["verdict"]]


if __name__ == "__main__":
    raise SystemExit(main())
