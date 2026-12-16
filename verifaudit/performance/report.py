"""Reproducible SQL experiments for the VerifAudit classification engine."""
from __future__ import annotations

import json
from importlib.resources import files
from typing import NamedTuple

from verifaudit.audit import classify
from verifaudit.perfcheck import compare as replay, run_demo
from verifaudit.report_diff.__main__ import Invalid, compare, outcome, read_regular
from verifaudit.store_day import evaluate

from . import SCENARIOS, SELECTIONS
from .reload import evaluate as reload_order


class Observation(NamedTuple):
    category: str
    name: str
    status: str
    reason: str


def check_pr(pr=None, descriptor=None):
    """An optional, independent gate. Do not infer a PR result from the demo."""
    if pr is None:
        if descriptor is not None:
            return outcome("INVALID", "missing_reports")
        return None
    if len(pr) != 2:
        return outcome("INVALID", "missing_reports")
    try:
        return compare(read_regular(pr[0]), read_regular(pr[1]),
                       read_regular(descriptor) if descriptor is not None else None)
    except Invalid as exc:
        return outcome("INVALID", str(exc))
    except OSError:
        return outcome("INVALID", "input_unavailable")


def _observation(kind, name, wrong, actions):
    if not actions:
        return Observation(kind, name, "no_evaluable", "sin acciones")
    return Observation(kind, name, "fail" if wrong else "pass",
                       f"{wrong} diferencias en {actions} acciones")


def _experiment(name, limit):
    # All four implementations are built in. Do not import user-supplied code.
    good, bad, alt = (run_demo(name, v, limit)
                      for v in ("optimized", "faulty", "alternative"))
    return _classify_runs(name, good, bad, alt)


def _classify_runs(name, good, bad, alt):
    runs = (good, bad, alt)
    n = good["actions"]
    if any(r["actions"] != n for r in runs):
        raise ValueError("inconsistent action counts")
    results = [_observation("referencia", "baseline",
                            max(r["baseline_mismatches"] for r in runs), n)]
    for r, kind in zip(runs, ("alternativas", "mutantes", "alternativas")):
        results.append(_observation(kind, r["variant"], r["mismatches"], n))
    return {"name": name, "optimized": good, "faulty": bad,
            "alternative": alt,
            "observations": [dict(row._asdict()) for row in results],
            "audit": classify(results).to_dict()}


def _sql_verdict(row, selection):
    """Local statement budget and control coverage for a single scenario."""
    run = row[selection]
    if row["audit"]["status"] == "tarea_invalida":
        return "INVALID"
    # A deterministic statement budget avoids platform-dependent time limits.
    if run["mismatches"] or any(run["candidate"][k] > run["baseline"][k]
                               for k in ("reads", "writes")):
        return "REGRESSION"
    if not run["actions"] or row["audit"]["status"] != "sana":
        return "INCONCLUSIVE"
    return "NO_REGRESSION"


def assess(events, *, prepare, baseline, candidate, alternative, faulty, oracle,
           scenario="custom", include_examples=False):
    """Evaluate a trusted SQLite change against an independent oracle and controls.

    Use bounded immutable events and independent, deterministic callbacks. This
    library entry point runs in the caller, without importing arbitrary files.
    """
    data = tuple(events)
    operations = (("optimized", candidate), ("faulty", faulty), ("alternative", alternative))
    if len({id(callback) for callback in (baseline, candidate, faulty, alternative)}) != 4:
        raise ValueError("expected four distinct implementations")
    runs = [replay(data, prepare=prepare, baseline=baseline, candidate=operation,
                   oracle=oracle, scenario=scenario, variant=label,
                   include_examples=include_examples) for label, operation in operations]
    row = _classify_runs(scenario, *runs)
    return {"schema": "verifaudit-performance-case/v1", "case": row,
            "verdict": _sql_verdict(row, "optimized")}


def decision(cases, selection, store, order, pr):
    """Missing evidence or a surviving mutant cannot turn a result green."""
    states = [_sql_verdict(row, selection) for row in cases]
    if pr is not None:
        states.append(pr["verdict"])
    if "INVALID" in states or order["audit"]["status"] == "tarea_invalida":
        return "INVALID"
    if ("REGRESSION" in states or store["false_accepts_after"]
            or store["false_rejects_after"]):
        return "REGRESSION"
    if (not cases or not store["cases"] or not store["false_accepts_before"]
            or not order["cases"] or order["audit"]["status"] != "sana"
            or any(state != "NO_REGRESSION" for state in states)):
        return "INCONCLUSIVE"
    return "NO_REGRESSION"


def build(scenario="all", selection="optimized", limit=10, pr=None, descriptor=None):
    if scenario not in ("all", *SCENARIOS) or selection not in SELECTIONS:
        raise ValueError("unknown scenario or selection")
    if type(limit) is not int or not 1 <= limit <= 20:
        raise ValueError("limit must be 1..20")
    comparison = check_pr(pr, descriptor)
    rows = [_experiment(name, limit) for name in
            (SCENARIOS if scenario == "all" else (scenario,))]
    store = evaluate()
    order = reload_order()
    return {"schema": "verifaudit-performance/v1", "limit": limit,
            "selection": selection, "scenarios": rows, "store_day": store,
            "order_reload": order, "pr": comparison,
            "verdict": decision(rows, selection, store, order, comparison)}


def serialize(payload):
    return json.dumps(payload, allow_nan=False, ensure_ascii=True, sort_keys=True,
                      separators=(",", ":"))


def html_report(payload):
    template = files(__package__).joinpath("performance.html").read_text(encoding="utf-8")
    if template.count("__VA_PAYLOAD__") != 1:
        raise ValueError("invalid template")
    safe = serialize(payload).replace("<", r"\u003c").replace(">", r"\u003e").replace("&", r"\u0026")
    return template.replace("__VA_PAYLOAD__", safe)


def markdown(payload):
    lines = ["# VerifAudit · Diagnóstico de rendimiento", "",
             f"**{payload['verdict']}** · Variante `{payload['selection']}` · Top {payload['limit']}",
             "", "Datos sintéticos en SQLite. Las latencias incluyen la operación y su transacción. "
             "Las lecturas son sentencias SELECT, sin equivalencia directa con el costo de hosting.",
             "", "| Caso | SELECT base → cambio | Filas devueltas | Escrituras | p50 / p95 (ms) del cambio "
             "| Diferencias | Control negativo | Verificador |",
             "|---|---:|---:|---:|---:|---:|---:|---|"]
    for row in payload["scenarios"]:
        run = row[payload["selection"]]
        a, b = run["baseline"], run["candidate"]
        lines.append(f"| {row['name']} | {a['reads']} → {b['reads']} "
                     f"| {a['rows_returned']} → {b['rows_returned']} "
                     f"| {a['writes']} → {b['writes']} | {b['p50_ms']:.4f} / {b['p95_ms']:.4f} "
                     f"| {run['mismatches']}/{run['actions']} | {row['faulty']['mismatches']} errores "
                     f"| {row['audit']['status']} |")
    for row in payload["scenarios"]:
        bad = row["faulty"]["first_failure"]
        lines += ["", "## " + row["name"]]
        for p in row[payload["selection"]]["patterns"]:
            lines.append(f"- {p['side']} · `{p['label']}` · {p['count']} lecturas, máximo "
                         f"{p['max_per_action']} por acción.")
        lines.append("")
        if bad:
            lines += [f"Primer fallo del control en la acción {bad['action']}.", "",
                      f"- Esperado `{serialize(bad['expected'])}`",
                      f"- Obtenido `{serialize(bad['actual'])}`"]
        else:
            lines.append("El control negativo pasó sin detección. Revisar la cobertura.")
    store = payload["store_day"]
    lines += ["", "## Corte de caja", "",
              f"De {store['false_accepts_before']} falsos positivos a {store['false_accepts_after']}. "
              f"Rechazos de ejemplos válidos tras el cambio: {store['false_rejects_after']}.",
              "", "## Pedido después de reabrir SQLite", ""]
    order = payload["order_reload"]
    lines.append(f"Pedido {order['order']}. Registros esperados al reabrir la base "
                 f"{order['expected']}. Verificador {order['audit']['status']}.")
    lines.extend(f"- {row['name']} · {row['before']} → {row['after']}"
                 for row in order["cases"])
    lines += ["", "## Evidencia de PR", ""]
    if payload["pr"] is not None:
        p = payload["pr"]
        lines.append(f"{p['verdict']} · {p['reason']} · {len(p['regressions'])} regresiones "
                     f"y {len(p['coverage_gaps'])} brechas.")
    else:
        lines.append("Sin comparación de informes de PR.")
    lines += ["", "Los controles integrados no acreditan el aislamiento del ejecutor ni aprueban un PR."]
    return "\n".join(lines)
