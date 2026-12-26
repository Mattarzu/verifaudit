"""Offline presentation of receipt verification. No paths are opened here."""
from __future__ import annotations

from collections import Counter
from html import escape
from pathlib import Path
from unicodedata import category

_STYLE = """
:root{--ink:#eff5f6;--muted:#afbfca;--line:#364550;--card:#17232d;--good:#8ce3ca;--warn:#ffd184;--bad:#ff9a8d}
*{box-sizing:border-box}
body{margin:0;background:#101a23;color:var(--ink);font:1rem/1.5 system-ui,sans-serif;overflow-wrap:anywhere}
main,header{width:min(960px,92%);margin:auto}
header,.top{display:flex;justify-content:space-between;align-items:center;gap:.75rem;flex-wrap:wrap}
header{padding:1rem 0;border-bottom:1px solid var(--line);color:var(--muted)}
header b{color:var(--good);font-size:1.15rem;letter-spacing:-.03em}
h1,h2,p,dl,dd,ul{margin:0}
h1{margin:1.8rem 0 .35rem;line-height:1.15;letter-spacing:-.04em;font-size:clamp(1.65rem,4vw,2.45rem)}
h2{font-size:1.15rem;min-width:0}
p{max-width:80ch;color:var(--muted)}
.stats,.checks{display:grid;gap:1rem;grid-template-columns:repeat(3,minmax(0,1fr))}
.stats{margin:1.35rem 0 1.7rem}
.stats>div{padding:.75rem 1rem;border-left:2px solid currentColor;background:var(--card)}
.stats dd{font-size:1.85rem;font-weight:650;line-height:1.25;font-variant-numeric:tabular-nums}
dt,.idx{color:var(--muted);font-size:.875rem}
.idx{margin-right:.7rem;font-variant-numeric:tabular-nums}
article,aside{padding:clamp(.9rem,3vw,1.4rem);border:1px solid var(--line);margin:1rem 0;border-radius:.7rem}
article{background:var(--card)}
.checks{margin:1rem 0 .5rem;border-top:1px solid var(--line);padding-top:1rem}
.good{color:var(--good)}.warn{color:var(--warn)}.bad{color:var(--bad)}
ul{padding-left:1.3rem;margin-top:.5rem}
details{margin-top:.8rem}
summary{cursor:pointer;padding:.5rem 0;min-height:44px;color:var(--muted);width:fit-content}
summary:focus-visible{outline:3px solid var(--good);outline-offset:3px}
.hashes dd{margin-bottom:.45rem}
code{font: .9rem/1.45 ui-monospace,monospace}
aside{margin-bottom:2.5rem}
aside h2{margin-bottom:.4rem}
aside p+p{margin-top:.5rem}
@media(max-width:660px){.checks{grid-template-columns:1fr;gap:.6rem}.stats{gap:.4rem}.stats>div{padding:.55rem}.stats dt{font-size:.8rem}}
@media(max-width:380px){.stats{grid-template-columns:1fr}.stats>div{display:flex;justify-content:space-between;align-items:center}.stats dd{font-size:1.2rem}}
@media print{
:root{--ink:#111;--muted:#333;--card:white;--good:#154b3a;--bad:#781509;--warn:#664600;--line:#999}
body{background:white}article{break-inside:avoid}summary{display:none}
details::details-content{display:block;content-visibility:visible}
}
""".strip()

_ERRORS = {
    "status_mismatch": "El veredicto contradice los hallazgos.",
    "candidates_mismatch": "La clasificación de los candidatos contradice el informe.",
    "trials_mismatch": "Hay corridas que contradicen el estado del candidato o la cantidad de repeticiones.",
}


def _text(value: str) -> str:
    # Render control characters literally, including bidirectional overrides.
    return escape("".join(
        f"\\u{ord(char):04x}" if category(char) in {"Cc", "Cf", "Cs"} else char
        for char in value
    ))


def _field(title: str, value: str, tone: str = "") -> str:
    return f'<div><dt>{title}</dt><dd class="{tone}">{_text(value)}</dd></div>'


def _receipt(row: dict, index: int) -> str:
    declared, computed = row["receipt_sha256_declared"], row["receipt_sha256"]
    if declared is None:
        digest = _field("Huella del comprobante", "Sin declarar", "warn")
    elif declared != computed:
        digest = _field("Huella del comprobante", "No coincide", "bad")
    else:
        digest = _field("Huella del comprobante", "Coincide", "good")

    evidence = row.get("evidence")
    if evidence is None:
        trials = _field("Corridas", "Sin datos de cobertura", "warn")
    elif not evidence["candidates"]:
        trials = _field("Corridas", "Sin candidatos", "warn")
    else:
        covered, total = evidence["with_trials"], evidence["candidates"]
        trials = _field("Corridas", f"{covered} de {total} candidatos con detalle",
                        "warn" if covered < total else "")

    external = row["tamper"]
    if external is None:
        tamper = _field("Debilitamiento de tests", "Sin informe adjunto", "warn")
    else:
        blocked, warnings = external["blocking"], external["warnings"]
        tamper = _field("Debilitamiento de tests", f"Bloqueos {blocked} · Avisos {warnings}",
                        "bad" if blocked else "warn" if warnings else "")
    notes = [_ERRORS.get(code, "Error de integridad.") for code in row["integrity_errors"]]
    if declared is not None and declared != computed:
        notes.append("Compará el comprobante con el original antes de usarlo.")
    if external and external["blocking"]:
        notes.append("Revisá los cambios en los tests antes de aceptar el resultado.")
    if row["audit_status"] != "sana":
        notes.append("Revisá la auditoría antes de usar el verificador.")
    issues = "".join(f"<li>{note}</li>" for note in notes)
    causes = Counter(item["cause"] for item in row["findings"])
    findings = " · ".join(f"{_text(cause)} ({count})" for cause, count in sorted(causes.items()))
    status = ("Sin bloqueos", "good") if row["clean"] else ("Bloqueado", "bad")
    name = _text(Path(row["label"]).name)
    return f"""<article aria-labelledby="receipt-{index}">
<div class="top">
<h2 id="receipt-{index}"><span class="idx">{index:02}</span><bdi>{name}</bdi></h2>
<strong class="{status[1]}">{status[0]}</strong>
</div>
<p>Auditoría declarada · <strong>{_text(row["audit_status"])}</strong></p>
<dl class="checks">{digest}{trials}{tamper}</dl>
{f'<ul>{issues}</ul>' if issues else ''}
{f'<p>Hallazgos · {findings}</p>' if findings else ''}
<details>
<summary>Ver huellas SHA-256 del comprobante {index}</summary>
<dl class="hashes">
<dt>Calculada sobre el JSON canónico</dt><dd><code>{_text(computed)}</code></dd>
<dt>Declarada en el comprobante</dt><dd><code>{_text(declared or "Ausente")}</code></dd>
<dt>Árbol de la tarea · sin contrastar</dt><dd><code>{_text(row["task_sha256"])}</code></dd>
</dl>
</details>
</article>"""


def render_html(result: dict) -> str:
    rows = result["receipts"]
    failed = sum(not item["clean"] for item in rows)
    missing = sum(item["receipt_sha256_declared"] is None for item in rows)
    cards = "\n".join(_receipt(row, index) for index, row in enumerate(rows, 1))
    return f"""<!doctype html>
<html lang="es-AR">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<title>VerifAudit · Verificación de comprobantes</title>
<style>{_STYLE}</style>
</head>
<body>
<header><b>VerifAudit</b><span>Informe local · sin red</span></header>
<main>
<h1>Verificación de comprobantes</h1>
<p>La verificación controla la coherencia de cada JSON. Una auditoría puede tener hallazgos aunque el comprobante esté en orden.</p>
<dl class="stats">
{_field("Comprobantes", str(len(rows)))}
{_field("Bloqueados", str(failed), "bad" if failed else "good")}
{_field("Sin huella declarada", str(missing), "warn" if missing else "")}
</dl>
{cards}
<aside aria-labelledby="scope">
<h2 id="scope">Alcance de la verificación</h2>
<p>La coincidencia de las huellas indica que el JSON concuerda con el valor declarado. El origen del archivo y las referencias externas siguen sin autenticar.</p>
<p>Si falta el detalle de corridas, pedí el comprobante de una auditoría con varias repeticiones. Si falta el informe de debilitamiento, revisá los cambios en los tests por separado.</p>
<p>Para contrastar el árbol local, ejecutá <code>python -m verifaudit verify-receipt TAREA INFORME.json</code>.</p>
</aside>
</main>
</body>
</html>
"""
