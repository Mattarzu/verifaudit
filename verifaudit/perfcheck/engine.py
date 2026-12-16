"""Contadores por operación y comparación de dos implementaciones SQLite."""

from __future__ import annotations

import re
import sqlite3
from collections import Counter
from contextlib import closing
from time import perf_counter_ns
from typing import Any, Callable, Iterable, Mapping, Sequence, TypeVar

Event = TypeVar("Event")
Rows = Iterable[Sequence[Any]]
Parameters = Sequence[Any] | Mapping[str, Any]
_NAME = re.compile(r"[A-Za-z][A-Za-z0-9_.-]{0,63}")


def _validate_name(value: str) -> None:
    if not isinstance(value, str) or not _NAME.fullmatch(value):
        raise ValueError("Se necesita una etiqueta pública de 1 a 64 caracteres.")


def _verb(sql: str) -> str:
    # Contrato reducido a sentencias simples. Evita clasificar WITH o PRAGMA
    # como lecturas por error. No se inspeccionan los valores de los parámetros.
    words = sql.split(None, 1)
    return words[0].upper() if words else ""


class ActionDB:
    """Interfaz de una acción. Agrupa SELECT por etiquetas públicas y estables."""

    def __init__(self, connection: sqlite3.Connection):
        self._connection = connection
        self._labels: Counter[str] = Counter()
        self._rows_returned: Counter[str] = Counter()
        self._writes = 0

    def read(self, label: str, sql: str, params: Parameters = ()) -> list[tuple]:
        """Ejecuta un SELECT y devuelve todas sus filas."""
        _validate_name(label)
        if _verb(sql) != "SELECT":
            raise ValueError("read requiere una sentencia SELECT simple.")
        rows = self._connection.execute(sql, params).fetchall()
        self._labels[label] += 1
        self._rows_returned[label] += len(rows)
        return rows

    def write(self, sql: str, params: Parameters = ()) -> int:
        """Ejecuta una sentencia DML y devuelve la cantidad de filas afectadas."""
        if _verb(sql) not in {"INSERT", "REPLACE", "UPDATE", "DELETE"}:
            raise ValueError("write requiere INSERT, REPLACE, UPDATE o DELETE.")
        cursor = self._connection.execute(sql, params)
        self._writes += 1
        return cursor.rowcount


def _percentile(sorted_ns: list[int], percent: int) -> float | None:
    """Rango más próximo, con índice ordinal ceil(p/100 * n)."""
    if not sorted_ns:
        return None
    rank = (len(sorted_ns) * percent + 99) // 100
    return sorted_ns[rank - 1] / 1_000_000


class _Metrics:
    def __init__(self):
        self.writes = 0
        self.times: list[int] = []
        self.counts: Counter[str] = Counter()
        self.rows_returned: Counter[str] = Counter()
        self.peaks: Counter[str] = Counter()

    def record(self, action: ActionDB, duration_ns: int) -> None:
        self.writes += action._writes
        self.times.append(duration_ns)
        self.counts.update(action._labels)
        self.rows_returned.update(action._rows_returned)
        self.peaks |= action._labels

    def totals(self) -> dict:
        times = sorted(self.times)
        return {
            "reads": sum(self.counts.values()),
            "rows_returned": sum(self.rows_returned.values()),
            "writes": self.writes,
            "p50_ms": _percentile(times, 50),
            "p95_ms": _percentile(times, 95),
        }

    def patterns(self, side: str) -> list[dict]:
        return [
            {"side": side, "label": label, "count": count,
             "rows_returned": self.rows_returned[label],
             "max_per_action": self.peaks[label]}
            for label, count in self.counts.most_common()
        ]


def _run(connection, operation, event, metrics):
    db = ActionDB(connection)
    start = perf_counter_ns()
    with connection:
        result = [list(row) for row in operation(db, event)]
    duration = perf_counter_ns() - start
    metrics.record(db, duration)
    return result, sum(db._labels.values()), duration / 1_000_000


def compare(
    events: Iterable[Event], *,
    prepare: Callable[[sqlite3.Connection], None],
    baseline: Callable[[ActionDB, Event], Rows],
    candidate: Callable[[ActionDB, Event], Rows],
    oracle: Callable[[tuple[Event, ...]], Rows],
    scenario: str = "custom",
    variant: str = "candidate",
    include_examples: bool = False,
) -> dict:
    """Reproduce eventos inmutables en dos bases independientes en memoria.

    prepare configura cada base por separado. Cada acción recibe una instancia
    temporal de ActionDB y un evento. oracle recibe un prefijo de eventos y
    calcula las filas esperadas en orden. Los ejemplos se ocultan por defecto.
    Ver INSTRUMENTACION.md para el contrato y el alcance de las métricas.
    """
    _validate_name(scenario)
    _validate_name(variant)
    if not isinstance(include_examples, bool):
        raise TypeError("include_examples debe ser booleano.")
    data = tuple(events)
    stats = [_Metrics(), _Metrics()]
    failures = [0, 0]
    first_failure = None
    series = []
    with closing(sqlite3.connect(":memory:")) as a, closing(sqlite3.connect(":memory:")) as b:
        for connection in (a, b):
            with connection:
                prepare(connection)
        sides = [(a, baseline, stats[0]), (b, candidate, stats[1])]
        for i, event in enumerate(data, 1):
            expected = [list(row) for row in oracle(data[:i])]
            # Alternar el orden reduce el sesgo fijo de ejecutar siempre A antes de B.
            results = {}
            for side in ((0, 1) if i % 2 else (1, 0)):
                connection, operation, metrics = sides[side]
                results[side] = _run(connection, operation, event, metrics)
                failures[side] += int(results[side][0] != expected)
            before, base_reads, base_ms = results[0]
            after, candidate_reads, candidate_ms = results[1]
            if after != expected and first_failure is None:
                first_failure = {
                    "action": i,
                    "expected": expected if include_examples else ["[omitido]"],
                    "actual": after if include_examples else ["[omitido]"],
                }
            series.append({
                "action": i, "base_reads": base_reads, "candidate_reads": candidate_reads,
                "base_ms": base_ms, "candidate_ms": candidate_ms,
                "ok": before == expected and after == expected,
            })
    return {
        "scenario": scenario, "variant": variant, "actions": len(data),
        "baseline": stats[0].totals(), "candidate": stats[1].totals(),
        "mismatches": failures[1], "baseline_mismatches": failures[0],
        "first_failure": first_failure, "series": series,
        "patterns": stats[0].patterns("baseline") + stats[1].patterns("candidate"),
    }
