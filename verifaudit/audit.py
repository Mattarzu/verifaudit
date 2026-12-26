"""Two-sided verifier classification.

A good reference must pass; every mutant must fail, and every declared correct
alternative must pass. Unavailable, incomplete, or ambiguous evidence is
never treated as a healthy verifier.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Iterable, Protocol

MAX_REPETITIONS = 5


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
class RepeatedCandidate:
    category: str
    name: str
    status: str
    reason: str
    trials: tuple[str, ...]
    declared_equivalent: bool = False

    def to_dict(self) -> dict:
        data = asdict(self)
        if not self.declared_equivalent:
            del data["declared_equivalent"]
        return data


@dataclass(frozen=True)
class AuditResult:
    status: str
    findings: tuple[Finding, ...]
    candidates: tuple[RepeatedCandidate, ...] = ()

    def to_dict(self) -> dict:
        data = asdict(self)
        if not self.candidates:
            del data["candidates"]
        else:
            data["candidates"] = tuple(candidate.to_dict() for candidate in self.candidates)
        return data


def classify(results: Iterable[Candidate]) -> AuditResult:
    """Classify candidate outcomes without erasing unknowns or using scores."""
    candidates = list(results)
    expected = {"referencia", "mutantes", "alternativas"}
    known = {"pass", "fail", "no_evaluable", "inestable"}
    findings: list[Finding] = []
    seen: set[tuple[str, str]] = set()
    counts = {category: 0 for category in expected}
    negatives: set[tuple[str, str]] = set()
    for candidate in candidates:
        category, name, status = candidate.category, candidate.name, candidate.status
        # Treat absent, duplicate and malformed candidate identities as
        # unevaluable, not as evidence of a passing verifier.
        if category not in expected or not isinstance(name, str) or not name:
            findings.append(Finding("no_evaluable", str(category), str(name), "identidad inválida"))
            continue
        if (category, name) in seen:
            negatives.discard((category, name))
            findings.append(Finding("no_evaluable", category, name, "identidad duplicada"))
            continue
        seen.add((category, name))
        counts[category] += 1
        reason = str(candidate.reason or "")
        equivalent = getattr(candidate, "declared_equivalent", False)
        if category == "mutantes" and not equivalent and status in {"pass", "fail"}:
            negatives.add((category, name))
        if status not in known:
            findings.append(Finding("no_evaluable", category, name, "estado inválido"))
        elif status == "inestable":
            findings.append(Finding("entorno", category, name, reason))
        elif status == "no_evaluable":
            findings.append(Finding("no_evaluable", category, name, reason))
        elif category == "referencia" and status == "fail":
            findings.append(Finding("referencia_falla", category, name, reason))
        elif category == "mutantes" and equivalent:
            detail = "declarado equivalente pero falló" if status == "fail" else "declarado equivalente; requiere revisión"
            findings.append(Finding("revisar", category, name, detail))
        elif category == "mutantes" and status == "pass":
            findings.append(Finding("verificador_debil", category, name, reason))
        elif category == "alternativas" and status == "fail":
            findings.append(Finding("verificador_injusto", category, name, reason))
    for category, required in (("referencia", 1), ("mutantes", 1), ("alternativas", 2)):
        if counts[category] < required or (category == "referencia" and counts[category] != 1):
            findings.append(Finding("no_evaluable", category, "", "conjunto de candidatos incompleto o ambiguo"))
    if counts["mutantes"] and not negatives:
        findings.append(Finding("no_evaluable", "mutantes", "", "sin controles negativos evaluables"))
    findings.sort(key=lambda item: (item.cause, item.category, item.name, item.detail))
    causes = {finding.cause for finding in findings}
    if "referencia_falla" in causes:
        state = "tarea_invalida"
    elif causes & {"no_evaluable", "entorno"}:
        state = "no_evaluable"
    elif causes - {"revisar"}:
        state = "hallazgos"
    else:
        state = "sana"
    return AuditResult(state, tuple(findings))


def trial_candidates(task: Path, timeout: float = 15.0, repetitions: int = 3):
    """Repeat the isolated runner; each run_task call creates fresh workdirs."""
    from verifaudit.runner import run_task

    if type(repetitions) is not int or not 1 <= repetitions <= MAX_REPETITIONS:
        raise ValueError(f"repeticiones debe estar entre 1 y {MAX_REPETITIONS}")
    if repetitions == 1:
        return run_task(task, timeout=timeout)

    runs = [run_task(task, timeout=timeout) for _ in range(repetitions)]
    indexed = []
    order = {}
    for run in runs:
        rows = {}
        for candidate in run:
            key = candidate.category, candidate.name
            order[key] = None
            # Duplicate identity in a trial means there is no usable evidence.
            rows[key] = candidate if key not in rows else None
        indexed.append(rows)
    out = []
    for category, name in order:
        rows = [run.get((category, name)) for run in indexed]
        statuses = tuple(
            row.status if row is not None and row.status in {"pass", "fail", "no_evaluable"}
            else "no_evaluable"
            for row in rows
        )
        if "no_evaluable" in statuses:
            reason = next(
                (row.reason for row in rows if row is not None and row.status == "no_evaluable"),
                "evidencia incompleta en una repetición",
            )
            status = "no_evaluable"
        elif len(set(statuses)) > 1:
            status, reason = "inestable", "estados distintos entre repeticiones"
        else:
            status, reason = statuses[0], rows[0].reason
        declarations = {getattr(row, "declared_equivalent", False) for row in rows if row is not None}
        if len(declarations) > 1 and status != "no_evaluable":
            status, reason = "no_evaluable", "declaración cambió entre repeticiones"
        out.append(RepeatedCandidate(category, name, status, reason, statuses, declarations == {True}))
    return out


def audit_task(task: Path, timeout: float = 15.0, repetitions: int = 3) -> AuditResult:
    """Run the same isolated candidate set and classify the evidence."""
    candidates = trial_candidates(task, timeout, repetitions)
    result = classify(candidates)
    return AuditResult(
        result.status, result.findings, tuple(candidates) if repetitions > 1 else (),
    )
