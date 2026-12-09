"""Two-sided verifier classification.

A good reference must pass; every mutant must fail, and every declared correct
alternative must pass. Unavailable, incomplete, or ambiguous evidence is
never treated as a healthy verifier.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Iterable, Protocol


class Candidate(Protocol):
    category: str
    name: str
    status: str
    reason: str


@dataclass(frozen=True)
class Finding:
    cause: str
    category: str
    name: str
    detail: str


@dataclass(frozen=True)
class AuditResult:
    status: str
    findings: tuple[Finding, ...]

    def to_dict(self) -> dict:
        return asdict(self)


def classify(results: Iterable[Candidate]) -> AuditResult:
    """Classify candidate outcomes without erasing unknowns or using scores."""
    candidates = list(results)
    expected = {"referencia", "mutantes", "alternativas"}
    known = {"pass", "fail", "no_evaluable"}
    findings: list[Finding] = []
    seen: set[tuple[str, str]] = set()
    counts = {category: 0 for category in expected}
    for candidate in candidates:
        category, name, status = candidate.category, candidate.name, candidate.status
        # Treat absent, duplicate and malformed candidate identities as
        # unevaluable, not as evidence of a passing verifier.
        if category not in expected or not isinstance(name, str) or not name:
            findings.append(Finding("no_evaluable", str(category), str(name), "identidad inválida"))
            continue
        if (category, name) in seen:
            findings.append(Finding("no_evaluable", category, name, "identidad duplicada"))
            continue
        seen.add((category, name))
        counts[category] += 1
        reason = str(candidate.reason or "")
        if status not in known:
            findings.append(Finding("no_evaluable", category, name, "estado inválido"))
        elif status == "no_evaluable":
            findings.append(Finding("no_evaluable", category, name, reason))
        elif category == "referencia" and status == "fail":
            findings.append(Finding("referencia_falla", category, name, reason))
        elif category == "mutantes" and status == "pass":
            findings.append(Finding("verificador_debil", category, name, reason))
        elif category == "alternativas" and status == "fail":
            findings.append(Finding("verificador_injusto", category, name, reason))
    for category, required in (("referencia", 1), ("mutantes", 1), ("alternativas", 2)):
        if counts[category] < required or (category == "referencia" and counts[category] != 1):
            findings.append(Finding("no_evaluable", category, "", "conjunto de candidatos incompleto o ambiguo"))
    findings.sort(key=lambda item: (item.cause, item.category, item.name, item.detail))
    causes = {finding.cause for finding in findings}
    if "referencia_falla" in causes:
        state = "tarea_invalida"
    elif "no_evaluable" in causes:
        state = "no_evaluable"
    elif findings:
        state = "hallazgos"
    else:
        state = "sana"
    return AuditResult(state, tuple(findings))


def audit_task(task: Path, timeout: float = 15.0) -> AuditResult:
    """Run one task through the isolated runner and classify its results."""
    from verifaudit.runner import run_task

    return classify(run_task(task, timeout=timeout))
