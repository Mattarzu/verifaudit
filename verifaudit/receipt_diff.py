"""Compare two verified audit receipts and report deterministic regressions."""
from __future__ import annotations

import html
import json
from pathlib import Path

from verifaudit.__main__ import FormatError
from verifaudit.receipt_io import public_label
from verifaudit.receipt_verify import inspect_receipt, load_receipt

DIFF_SCHEMA = "verifaudit-receipt-diff/v1"
_UNSTABLE = {"no_evaluable", "inestable"}
_SEVERITY = {"warning": 0, "blocking": 1}


def _candidate_rank(category: str, status: str) -> int:
    """Higher rank is worse. Mutants should fail; other candidates should pass."""
    if status in _UNSTABLE:
        return 2
    if category == "mutantes":
        return 0 if status == "fail" else 1
    return 0 if status == "pass" else 1

_STYLE = """
:root{--bg:#101316;--panel:#171b1f;--line:#343b40;--ink:#f3f5ed;--muted:#aab2b7;--lime:#c4f765;--coral:#ff927c;--mono:"SFMono-Regular",Consolas,"Liberation Mono",monospace;--sans:Inter,"Helvetica Neue",Arial,sans-serif}
*{box-sizing:border-box}
body,h1,h2,p,table{margin:0}
body{background:var(--bg);color:var(--ink);font:16px/1.48 var(--sans)}
main,header>div,footer{width:min(960px,93%);margin:auto}
header{border-bottom:1px solid var(--line)}
header>div{padding:15px 0}
h1{font-size:clamp(1.8rem,3vw,2.4rem);margin:28px 0 8px}
h2{font-size:1.2rem;margin:28px 0 12px}
.panel{border:1px solid var(--line);background:var(--panel);border-radius:12px;padding:18px 20px;margin:16px 0}
table{width:100%;border-collapse:collapse;font-size:14px}
th,td{border-bottom:1px solid var(--line);text-align:left;padding:8px 6px;vertical-align:top}
footer{padding:28px 0 40px;color:var(--muted);font-size:14px}
""".strip()


def _require_clean_load(path: Path) -> dict:
    inspected = inspect_receipt(path)
    if inspected["status"] in {"digest_mismatch", "integrity_failure"}:
        raise FormatError("receipt: comprobante con digest o integridad inválidos")
    return load_receipt(path)


def _candidate_map(receipt: dict) -> dict[tuple[str, str], dict]:
    return {(row["category"], row["name"]): row for row in receipt.get("candidates", [])}


def _finding_map(receipt: dict) -> dict[tuple[str, str, str], dict]:
    return {(row["cause"], row["category"], row["name"]): row for row in receipt["findings"]}


def _tamper_map(receipt: dict) -> dict[tuple[str, int, str], dict]:
    if "tamper" not in receipt:
        return {}
    return {(row["file"], row["line"], row["rule"]): row for row in receipt["tamper"]["findings"]}


def _row(code: str, ident: str, detail: str) -> dict:
    return {"code": code, "id": ident, "detail": detail}


def compare_payloads(before: dict, after: dict, *, before_label: str, after_label: str) -> dict:
    regressions: list[dict] = []
    improvements: list[dict] = []

    if before["task_sha256"] != after["task_sha256"]:
        regressions.append(_row(
            "artifact_changed", "task_sha256",
            f"{before['task_sha256']} -> {after['task_sha256']}",
        ))
    if before["status"] != after["status"]:
        worse = {
            ("sana", "hallazgos"), ("sana", "no_evaluable"), ("sana", "tarea_invalida"),
            ("hallazgos", "no_evaluable"), ("hallazgos", "tarea_invalida"),
            ("no_evaluable", "tarea_invalida"),
        }
        item = _row("status_changed", "status", f"{before['status']} -> {after['status']}")
        if (before["status"], after["status"]) in worse:
            regressions.append(item)
        else:
            improvements.append(item)

    before_candidates = _candidate_map(before)
    after_candidates = _candidate_map(after)
    for key in sorted(set(before_candidates) | set(after_candidates)):
        ident = f"{key[0]}/{key[1]}"
        left, right = before_candidates.get(key), after_candidates.get(key)
        if left is not None and right is None:
            regressions.append(_row("candidate_missing", ident, "ausente en el comprobante actual"))
            continue
        if left is None or right is None:
            continue
        before_rank = _candidate_rank(key[0], left["status"])
        after_rank = _candidate_rank(key[0], right["status"])
        if after_rank > before_rank:
            regressions.append(_row("candidate_regressed", ident, f"{left['status']} -> {right['status']}"))
        elif after_rank < before_rank:
            improvements.append(_row("candidate_improved", ident, f"{left['status']} -> {right['status']}"))

    before_findings = _finding_map(before)
    after_findings = _finding_map(after)
    for key in sorted(set(after_findings) - set(before_findings)):
        regressions.append(_row("finding_added", "/".join(key), after_findings[key]["detail"]))
    for key in sorted(set(before_findings) - set(after_findings)):
        improvements.append(_row("finding_removed", "/".join(key), before_findings[key]["detail"]))

    if "tamper" in before and "tamper" not in after:
        regressions.append(_row("tamper_verification_dropped", "tamper", "evidencia de tamper ausente"))
    elif "tamper" not in before and "tamper" in after:
        improvements.append(_row("tamper_verification_added", "tamper", "evidencia de tamper adjuntada"))

    before_tamper = _tamper_map(before)
    after_tamper = _tamper_map(after)
    for key in sorted(set(after_tamper) - set(before_tamper), key=lambda item: (item[0], item[1], item[2])):
        row = after_tamper[key]
        regressions.append(_row(
            "tamper_finding_added", f"{key[0]}:{key[1]}:{key[2]}", row["severity"],
        ))
    for key in sorted(set(before_tamper) - set(after_tamper), key=lambda item: (item[0], item[1], item[2])):
        row = before_tamper[key]
        improvements.append(_row(
            "tamper_finding_removed", f"{key[0]}:{key[1]}:{key[2]}", row["severity"],
        ))
    for key in sorted(set(before_tamper) & set(after_tamper), key=lambda item: (item[0], item[1], item[2])):
        left, right = before_tamper[key]["severity"], after_tamper[key]["severity"]
        ident = f"{key[0]}:{key[1]}:{key[2]}"
        if _SEVERITY[right] > _SEVERITY[left]:
            regressions.append(_row("tamper_severity_escalated", ident, f"{left} -> {right}"))
        elif _SEVERITY[right] < _SEVERITY[left]:
            improvements.append(_row("tamper_severity_reduced", ident, f"{left} -> {right}"))

    def sort_key(row: dict) -> tuple[str, str, str]:
        return (row["code"], row.get("id", ""), row.get("detail", ""))

    regressions.sort(key=sort_key)
    improvements.sort(key=sort_key)
    return {
        "schema": DIFF_SCHEMA,
        "before": before_label,
        "after": after_label,
        "regression": bool(regressions),
        "regressions": regressions,
        "improvements": improvements,
        "before_task_sha256": before["task_sha256"],
        "after_task_sha256": after["task_sha256"],
        "before_status": before["status"],
        "after_status": after["status"],
    }


def compare_receipts(before: Path, after: Path) -> dict:
    left = _require_clean_load(before)
    right = _require_clean_load(after)
    return compare_payloads(
        left, right, before_label=public_label(before), after_label=public_label(after),
    )


def _md_cell(value: object) -> str:
    text = "" if value is None else str(value)
    return text.replace("\r\n", " ").replace("\n", " ").replace("\r", " ").replace("|", "\\|")


def render_diff_markdown(result: dict) -> str:
    lines = [
        "# verifaudit receipt-diff",
        "",
        f"- schema: `{result['schema']}`",
        f"- before: `{_md_cell(result['before'])}`",
        f"- after: `{_md_cell(result['after'])}`",
        f"- regression: {str(result['regression']).lower()}",
        f"- before_status: {_md_cell(result['before_status'])}",
        f"- after_status: {_md_cell(result['after_status'])}",
        "",
        "## Regressions",
        "",
    ]
    if result["regressions"]:
        lines += ["| code | id | detail |", "| --- | --- | --- |"]
        for row in result["regressions"]:
            lines.append(
                f"| {_md_cell(row['code'])} | {_md_cell(row['id'])} | {_md_cell(row['detail'])} |"
            )
    else:
        lines.append("None.")
    lines += ["", "## Improvements", ""]
    if result["improvements"]:
        lines += ["| code | id | detail |", "| --- | --- | --- |"]
        for row in result["improvements"]:
            lines.append(
                f"| {_md_cell(row['code'])} | {_md_cell(row['id'])} | {_md_cell(row['detail'])} |"
            )
    else:
        lines.append("None.")
    return "\n".join(lines) + "\n"


def _html_text(value: object) -> str:
    text = html.escape("" if value is None else str(value), quote=True)
    lowered = text.lower()
    for token, replacement in (
        ("javascript:", "javascript&#58;"),
        ("https://", "https&#58;//"),
        ("http://", "http&#58;//"),
    ):
        start = 0
        pieces = []
        cursor = 0
        haystack = lowered
        while True:
            index = haystack.find(token, start)
            if index < 0:
                pieces.append(text[cursor:])
                break
            pieces.append(text[cursor:index])
            pieces.append(replacement)
            cursor = index + len(token)
            start = cursor
        text = "".join(pieces)
        lowered = text.lower()
    return text


def _html_table(headers: tuple[str, ...], rows: list[dict]) -> str:
    head = "".join(f"<th scope='col'>{_html_text(item)}</th>" for item in headers)
    if not rows:
        cells = "".join("<td>—</td>" for _ in headers)
        return f"<table><thead><tr>{head}</tr></thead><tbody><tr>{cells}</tr></tbody></table>"
    body = []
    for row in rows:
        body.append("<tr>" + "".join(
            f"<td>{_html_text(row[key])}</td>" for key in ("code", "id", "detail")
        ) + "</tr>")
    return f"<table><thead><tr>{head}</tr></thead><tbody>{''.join(body)}</tbody></table>"


def render_diff_html(result: dict) -> str:
    verdict = "regression" if result["regression"] else "no_regression"
    return f"""<!doctype html>
<html lang="es-AR">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="dark">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<title>VerifAudit · receipt-diff</title>
<style>
{_STYLE}
</style>
</head>
<body>
<header><div>VerifAudit · receipt-diff offline</div></header>
<main>
<h1>Comparación de comprobantes</h1>
<section class="panel">
<p>Veredicto: {_html_text(verdict)}</p>
<p>before: {_html_text(result['before'])} · after: {_html_text(result['after'])}</p>
<p>status: {_html_text(result['before_status'])} → {_html_text(result['after_status'])}</p>
<p>task_sha256: {_html_text(result['before_task_sha256'])} → {_html_text(result['after_task_sha256'])}</p>
</section>
<section class="panel">
<h2>Regresiones</h2>
{_html_table(("code", "id", "detail"), result["regressions"])}
</section>
<section class="panel">
<h2>Mejoras</h2>
{_html_table(("code", "id", "detail"), result["improvements"])}
</section>
</main>
<footer>VerifAudit · informe HTML local, sin red ni dependencias externas.</footer>
</body>
</html>
"""


def render_diff(result: dict, fmt: str) -> str:
    if fmt == "json":
        return json.dumps(result, ensure_ascii=False, sort_keys=True) + "\n"
    if fmt == "md":
        return render_diff_markdown(result)
    if fmt == "html":
        return render_diff_html(result)
    raise FormatError("receipt: formato no soportado")
