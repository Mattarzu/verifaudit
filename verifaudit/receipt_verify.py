"""Verify audit receipt JSON files without reading the original task tree."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
from types import SimpleNamespace

from verifaudit.__main__ import FormatError
from verifaudit.audit import MAX_REPETITIONS, classify
from verifaudit.receipt import RECEIPT_SCHEMA
from verifaudit.receipt_io import is_digest, load_json, public_label
from verifaudit.receipt_tamper import validate_tamper_payload

VERIFY_SCHEMA = "verifaudit-receipt-verify/v1"
_REQUIRED = {"status", "findings", "receipt_schema", "task_sha256"}
_OPTIONAL = {"candidates", "tamper", "receipt_sha256"}
_STATUSES = {"sana", "hallazgos", "no_evaluable", "tarea_invalida"}
_FINDING_FIELDS = {"cause", "category", "name", "detail"}
_CANDIDATE_REQUIRED = {"category", "name", "status", "reason"}
_CANDIDATE_OPTIONAL = {"trials", "declared_equivalent"}
_CAUSES = {
    "verificador_debil", "verificador_injusto", "referencia_falla",
    "entorno", "no_evaluable", "revisar", "formato_invalido",
}
_CATEGORIES = {"referencia", "mutantes", "alternativas", "tarea"}
_CANDIDATE_STATUS = {"pass", "fail", "no_evaluable", "inestable"}
_TRIAL = {"pass", "fail", "no_evaluable"}


def canonical_receipt_digest(payload: dict) -> str:
    """SHA-256 of canonical receipt JSON, excluding receipt_sha256 itself."""
    body = {key: value for key, value in payload.items() if key != "receipt_sha256"}
    encoded = json.dumps(body, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(encoded.encode("utf-8")).hexdigest()


def _string(value: object, *, nonempty: bool = True) -> bool:
    if not isinstance(value, str) or (nonempty and not value):
        return False
    try:
        value.encode("utf-8")
    except UnicodeError:
        return False
    return True


def _finding(row: object) -> dict:
    if not isinstance(row, dict) or set(row) != _FINDING_FIELDS:
        raise FormatError("receipt: campos de hallazgo inválidos")
    if (not isinstance(row["cause"], str) or row["cause"] not in _CAUSES
            or not isinstance(row["category"], str) or row["category"] not in _CATEGORIES
            or not _string(row["name"], nonempty=False)
            or not _string(row["detail"], nonempty=False)):
        raise FormatError("receipt: tipo o valor de hallazgo inválido")
    return {key: row[key] for key in ("cause", "category", "name", "detail")}


def _candidate(row: object) -> dict:
    if not isinstance(row, dict) or not _CANDIDATE_REQUIRED <= set(row):
        raise FormatError("receipt: campos de candidato inválidos")
    if set(row) - _CANDIDATE_REQUIRED - _CANDIDATE_OPTIONAL:
        raise FormatError("receipt: campos de candidato inválidos")
    if (not isinstance(row["category"], str) or row["category"] not in _CATEGORIES - {"tarea"}
            or not _string(row["name"])
            or not isinstance(row["status"], str) or row["status"] not in _CANDIDATE_STATUS
            or not _string(row["reason"], nonempty=False)):
        raise FormatError("receipt: tipo o valor de candidato inválido")
    candidate = {
        "category": row["category"],
        "name": row["name"],
        "status": row["status"],
        "reason": row["reason"],
    }
    if "trials" in row:
        trials = row["trials"]
        if (not isinstance(trials, list) or not trials
                or any(not isinstance(item, str) or item not in _TRIAL for item in trials)):
            raise FormatError("receipt: trials de candidato inválidos")
        candidate["trials"] = list(trials)
    if "declared_equivalent" in row:
        if row["declared_equivalent"] is not True or row["category"] != "mutantes":
            raise FormatError("receipt: declared_equivalent inválido")
        candidate["declared_equivalent"] = True
    return candidate


def load_receipt(path: Path) -> dict:
    data = load_json(path)
    if not isinstance(data, dict):
        raise FormatError("receipt: el comprobante debe ser un objeto JSON")
    keys = set(data)
    if not _REQUIRED <= keys or keys - _REQUIRED - _OPTIONAL:
        raise FormatError("receipt: esquema o campos del comprobante inválidos")
    if data["receipt_schema"] != RECEIPT_SCHEMA:
        raise FormatError("receipt: esquema de comprobante no soportado")
    if not isinstance(data["status"], str) or data["status"] not in _STATUSES:
        raise FormatError("receipt: status inválido")
    if not is_digest(data["task_sha256"]):
        raise FormatError("receipt: task_sha256 ausente o inválido")
    if "receipt_sha256" in data and not is_digest(data["receipt_sha256"]):
        raise FormatError("receipt: receipt_sha256 inválido")
    findings = data["findings"]
    if not isinstance(findings, list):
        raise FormatError("receipt: findings debe ser una lista")
    receipt = {
        "status": data["status"],
        "findings": [_finding(row) for row in findings],
        "receipt_schema": data["receipt_schema"],
        "task_sha256": data["task_sha256"],
    }
    if "candidates" in data:
        rows = data["candidates"]
        if not isinstance(rows, list):
            raise FormatError("receipt: candidates debe ser una lista")
        receipt["candidates"] = [_candidate(row) for row in rows]
    if "tamper" in data:
        receipt["tamper"] = validate_tamper_payload(data["tamper"])
    if "receipt_sha256" in data:
        receipt["receipt_sha256"] = data["receipt_sha256"]
    return receipt


def _classified_status(findings: list[dict]) -> str:
    causes = {row["cause"] for row in findings}
    if "referencia_falla" in causes or "formato_invalido" in causes:
        return "tarea_invalida"
    if causes & {"no_evaluable", "entorno"}:
        return "no_evaluable"
    if causes - {"revisar"}:
        return "hallazgos"
    return "sana"


def _contradictory_trials(row: dict) -> bool:
    """Match trial_candidates without promoting uncertain results to passes."""
    if "trials" not in row or row["status"] == "no_evaluable":
        # Older receipts omit trials. A changed equivalence declaration can
        # make a candidate unevaluable even when all trial outcomes agree.
        return False
    actual = set(row["trials"])
    if row["status"] == "inestable":
        return actual != {"pass", "fail"}
    return actual != {row["status"]}


def _integrity_errors(receipt: dict) -> list[str]:
    errors = []
    expected = _classified_status(receipt["findings"])
    if receipt["status"] != expected:
        errors.append("status_mismatch")
    if "candidates" in receipt:
        # A missing candidate in a repetition gets a no_evaluable slot. The
        # runner never shortens a vector. Legacy rows may omit it entirely.
        counts = {len(row["trials"]) for row in receipt["candidates"] if "trials" in row}
        if (len(counts) > 1 or any(count > MAX_REPETITIONS for count in counts)
                or any(_contradictory_trials(row) for row in receipt["candidates"])):
            errors.append("trials_mismatch")
        objects = [
            SimpleNamespace(
                category=row["category"],
                name=row["name"],
                status=row["status"],
                reason=row["reason"],
                declared_equivalent=row.get("declared_equivalent", False),
            )
            for row in receipt["candidates"]
        ]
        classified = classify(objects)
        observed = [
            {"cause": item.cause, "category": item.category, "name": item.name, "detail": item.detail}
            for item in classified.findings
        ]
        declared = sorted(receipt["findings"], key=lambda row: (row["cause"], row["category"], row["name"], row["detail"]))
        recomputed = sorted(observed, key=lambda row: (row["cause"], row["category"], row["name"], row["detail"]))
        if classified.status != receipt["status"] or declared != recomputed:
            errors.append("candidates_mismatch")
    return errors


def _inspect_receipt(path: Path, *, include_evidence: bool = False) -> tuple[dict, dict]:
    receipt = load_receipt(path)
    recomputed = canonical_receipt_digest(receipt)
    declared = receipt.get("receipt_sha256")
    errors = _integrity_errors(receipt)
    status = "valid"
    if declared is not None and declared != recomputed:
        status = "digest_mismatch"
    elif errors:
        status = "integrity_failure"
    elif "tamper" in receipt and receipt["tamper"]["blocking"]:
        status = "blocking_tamper"
    clean = status == "valid"
    row = {
        "label": public_label(path),
        "status": status,
        "clean": clean,
        "receipt_schema": receipt["receipt_schema"],
        "audit_status": receipt["status"],
        "task_sha256": receipt["task_sha256"],
        "receipt_sha256": recomputed,
        "receipt_sha256_declared": declared,
        "integrity_errors": errors,
        "findings": receipt["findings"],
        "tamper": None if "tamper" not in receipt else {
            "blocking": receipt["tamper"]["blocking"],
            "warnings": receipt["tamper"]["warnings"],
            "findings": receipt["tamper"]["findings"],
        },
    }
    if include_evidence:
        candidates = receipt.get("candidates", [])
        row["evidence"] = {
            "candidates": len(candidates),
            "with_trials": sum("trials" in item for item in candidates),
        }
    return receipt, row


def inspect_receipt(path: Path, *, include_evidence: bool = False) -> dict:
    _, row = _inspect_receipt(path, include_evidence=include_evidence)
    return row


def load_consistent_receipt(path: Path) -> dict:
    """Return the exact payload checked, retaining blocking tamper findings for comparison."""
    receipt, row = _inspect_receipt(path)
    if row["status"] in {"digest_mismatch", "integrity_failure"}:
        raise FormatError("receipt: comprobante con digest o integridad inválidos")
    return receipt


def verify_receipts(paths: list[Path], *, include_evidence: bool = False) -> dict:
    if not paths:
        raise FormatError("receipt: se requiere al menos un comprobante")
    rows = [inspect_receipt(path, include_evidence=include_evidence) for path in paths]
    return {
        "schema": VERIFY_SCHEMA,
        "ok": all(row["clean"] for row in rows),
        "receipts": rows,
    }


def _md_cell(value: object) -> str:
    text = "" if value is None else str(value)
    return text.replace("\r\n", " ").replace("\n", " ").replace("\r", " ").replace("|", "\\|")


def render_verify_markdown(result: dict) -> str:
    lines = [
        "# verifaudit receipt-verify",
        "",
        f"- schema: `{result['schema']}`",
        f"- ok: {str(result['ok']).lower()}",
        "",
        "| label | status | clean | audit_status | task_sha256 | receipt_sha256 |",
        "| --- | --- | --- | --- | --- | --- |",
    ]
    for row in result["receipts"]:
        lines.append(
            "| " + " | ".join(_md_cell(row[key]) for key in (
                "label", "status", "clean", "audit_status", "task_sha256", "receipt_sha256",
            )) + " |"
        )
    finding_rows = []
    tamper_rows = []
    for row in result["receipts"]:
        for finding in row["findings"]:
            finding_rows.append((row["label"], finding["cause"], finding["category"],
                                 finding["name"], finding["detail"]))
        if row["tamper"] is not None:
            for finding in row["tamper"]["findings"]:
                tamper_rows.append((
                    row["label"], finding["file"], finding["line"], finding["rule"],
                    finding["severity"], finding["detail"],
                ))
    lines += ["", "## Hallazgos", ""]
    if finding_rows:
        lines += ["| label | cause | category | name | detail |",
                  "| --- | --- | --- | --- | --- |"]
        for item in finding_rows:
            lines.append("| " + " | ".join(_md_cell(value) for value in item) + " |")
    else:
        lines.append("None.")
    lines += ["", "## Tamper", ""]
    if tamper_rows:
        lines += ["| label | file | line | rule | severity | detail |",
                  "| --- | --- | --- | --- | --- | --- |"]
        for item in tamper_rows:
            lines.append("| " + " | ".join(_md_cell(value) for value in item) + " |")
    else:
        lines.append("None.")
    return "\n".join(lines) + "\n"


def render_verify(result: dict, fmt: str) -> str:
    if fmt == "json":
        return json.dumps(result, ensure_ascii=False, sort_keys=True) + "\n"
    if fmt == "md":
        return render_verify_markdown(result)
    if fmt == "html":
        from verifaudit.receipt_verify_html import render_html
        return render_html(result)
    raise FormatError("receipt: formato no soportado")
