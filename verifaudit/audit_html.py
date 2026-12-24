"""Self-contained HTML rendering of an audit payload. Stdlib only."""
from __future__ import annotations

import html
from typing import Any

_STYLE = """
:root{--bg:#101316;--panel:#171b1f;--line:#343b40;--ink:#f3f5ed;--muted:#aab2b7;--lime:#c4f765;--coral:#ff927c;--ice:#a0bbf8;--amber:#ffcd80;--mono:"SFMono-Regular",Consolas,"Liberation Mono",monospace;--sans:Inter,"Helvetica Neue",Arial,sans-serif}
*{box-sizing:border-box}
body,h1,h2,p,dl,dd,table{margin:0}
body{background:var(--bg);color:var(--ink);font:16px/1.48 var(--sans);font-variant-numeric:tabular-nums}
main,header>div,footer{width:min(960px,93%);margin:auto}
header{border-bottom:1px solid var(--line)}
header>div{padding:15px 0}
.brand{font-size:21px;letter-spacing:-1px;font-weight:700}
.micro{font:500 11.5px/1.35 var(--mono);text-transform:uppercase;letter-spacing:.07em;color:var(--muted)}
h1{font-size:clamp(1.8rem,3vw,2.4rem);letter-spacing:-.04em;margin:28px 0 8px}
h2{font-size:1.2rem;letter-spacing:-.03em;margin:28px 0 12px}
p{max-width:68ch;color:var(--muted)}
.panel{border:1px solid var(--line);background:var(--panel);border-radius:12px;padding:18px 20px;margin:16px 0}
.verdict{font-size:1.4rem;font-weight:650}
[data-tone=good]{color:var(--lime)}
[data-tone=bad]{color:var(--coral)}
[data-tone=wait]{color:var(--amber)}
dl{display:grid;grid-template-columns:minmax(8rem,14rem) 1fr;gap:8px 16px}
dt{color:var(--muted)}
dd{font-family:var(--mono);overflow-wrap:anywhere}
table{width:100%;border-collapse:collapse;font-size:14px}
th,td{border-bottom:1px solid var(--line);text-align:left;padding:8px 6px;vertical-align:top}
th{color:var(--muted);font-weight:600}
.caption{font-size:14px;color:var(--muted);margin-top:8px}
footer{padding:28px 0 40px;color:var(--muted);font-size:14px}
""".strip()

_TONES = {
    "sana": "good",
    "hallazgos": "bad",
    "tarea_invalida": "bad",
    "no_evaluable": "wait",
}


def _text(value: Any) -> str:
    return html.escape("" if value is None else str(value), quote=True)


def _tone(status: str) -> str:
    return _TONES.get(status, "wait")


def _candidates(payload: dict) -> list[dict]:
    rows = payload.get("candidates") or ()
    return [row for row in rows if isinstance(row, dict)]


def _by_category(rows: list[dict], category: str) -> list[dict]:
    return [row for row in rows if row.get("category") == category]


def _count(rows: list[dict], status: str) -> int:
    return sum(1 for row in rows if row.get("status") == status)


def _table(headers: tuple[str, ...], body: list[tuple[str, ...]]) -> str:
    head = "".join(f"<th scope='col'>{_text(item)}</th>" for item in headers)
    if not body:
        cells = "".join("<td>—</td>" for _ in headers)
        return f"<table><thead><tr>{head}</tr></thead><tbody><tr>{cells}</tr></tbody></table>"
    lines = []
    for row in body:
        lines.append("<tr>" + "".join(f"<td>{_text(cell)}</td>" for cell in row) + "</tr>")
    return f"<table><thead><tr>{head}</tr></thead><tbody>{''.join(lines)}</tbody></table>"


def _tamper_section(report: dict) -> str:
    rows = sorted(report["findings"], key=lambda row: (
        row["file"], row["line"], row["rule"], row["severity"], row["detail"],
    ))
    details = _table(
        ("Severidad", "Archivo", "Línea", "Regla", "Resumen"),
        [(row["severity"], row["file"], str(row["line"]), row["rule"], row["detail"])
         for row in rows],
    ) if rows else "<p>Sin hallazgos de debilitamiento</p>"
    return (
        '<section class="panel" aria-labelledby="tamper">\n'
        '<h2 id="tamper">Debilitamiento de tests (tamper)</h2>\n'
        '<p class="caption">Evidencia externa aportada, no autenticada ni incluida '
        'en el digest de la tarea. No modifica el veredicto de auditoría.</p>\n'
        f'<dl><dt>Base</dt><dd>{_text(report["base"])}</dd>'
        f'<dt>Head</dt><dd>{_text(report["head"])}</dd>'
        f'<dt>blocking</dt><dd>{_text(report["blocking"])}</dd>'
        f'<dt>warnings</dt><dd>{_text(report["warnings"])}</dd></dl>\n'
        f'{details}\n</section>\n'
    )


def render_audit_html(payload: dict) -> str:
    """Render a static, escaped HTML document from an audit receipt payload."""
    status = str(payload.get("status", ""))
    digest = str(payload.get("task_sha256", ""))
    schema = str(payload.get("receipt_schema", ""))
    rows = _candidates(payload)
    reference = _by_category(rows, "referencia")
    mutants = _by_category(rows, "mutantes")
    alternatives = _by_category(rows, "alternativas")
    findings = payload.get("findings") or ()
    finding_rows = []
    for item in findings:
        if not isinstance(item, dict):
            continue
        finding_rows.append((
            str(item.get("cause", "")),
            str(item.get("category", "")),
            str(item.get("name", "")),
            str(item.get("detail", "")),
        ))
    candidate_rows = []
    for item in rows:
        trials = item.get("trials") or ()
        trial_text = " → ".join(str(step) for step in trials) if trials else str(item.get("status", ""))
        candidate_rows.append((
            str(item.get("category", "")),
            str(item.get("name", "")),
            str(item.get("status", "")),
            trial_text,
            str(item.get("reason", "")),
        ))
    killed = _count(mutants, "fail")
    surviving = _count(mutants, "pass")
    alt_pass = _count(alternatives, "pass")
    alt_fail = _count(alternatives, "fail")
    reference_status = reference[0].get("status", "ausente") if reference else "sin detalle"
    return f"""<!doctype html>
<html lang="es-AR">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="dark">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<title>VerifAudit · Auditoría</title>
<style>
{_STYLE}
</style>
</head>
<body>
<header><div class="brand">VerifAudit <span class="micro">auditoría offline</span></div></header>
<main>
<h1>Informe de auditoría</h1>
<p>Documento autocontenido. El comprobante SHA-256 identifica el árbol de la tarea; no sustituye la revisión del veredicto.</p>
<section class="panel" aria-labelledby="veredicto">
<h2 id="veredicto">Veredicto global</h2>
<p class="verdict" data-tone="{_text(_tone(status))}">{_text(status)}</p>
<dl>
<dt>task_sha256</dt><dd>{_text(digest)}</dd>
<dt>receipt_schema</dt><dd>{_text(schema)}</dd>
</dl>
</section>
<section class="panel" aria-labelledby="referencia">
<h2 id="referencia">Resumen de referencia</h2>
<p>Estado de la solución de referencia: <strong>{_text(reference_status)}</strong>.</p>
</section>
<section class="panel" aria-labelledby="mutantes">
<h2 id="mutantes">Mutantes</h2>
<p>Muertos: <strong>{killed}</strong>. Sobrevivientes: <strong>{surviving}</strong>.</p>
<p class="caption">Un mutante muerto falla el verificador; uno sobreviviente indica un verificador débil.</p>
</section>
<section class="panel" aria-labelledby="alternativas">
<h2 id="alternativas">Alternativas correctas</h2>
<p>Pasadas: <strong>{alt_pass}</strong>. Fallidas: <strong>{alt_fail}</strong>.</p>
<p class="caption">Una alternativa correcta rechazada indica un verificador injusto.</p>
</section>
<section class="panel" aria-labelledby="candidatos">
<h2 id="candidatos">Candidatos</h2>
{_table(("Categoría", "Nombre", "Estado", "Corridas", "Motivo"), candidate_rows)}
</section>
<section class="panel" aria-labelledby="hallazgos">
<h2 id="hallazgos">Hallazgos detallados</h2>
{_table(("Causa", "Categoría", "Nombre", "Detalle"), finding_rows)}
</section>
{_tamper_section(payload["tamper"]) if "tamper" in payload else ""}</main>
<footer>VerifAudit · informe HTML local, sin red ni dependencias externas.</footer>
</body>
</html>
"""
