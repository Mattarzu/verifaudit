"""Bounded, connection-local SQLite profiling for trusted application code.

The caller owns the connection and its transaction. The profiler owns the
trace callback for one block. Use a dedicated connection with no other tracer.
"""
from __future__ import annotations

import re
import sqlite3
from collections import Counter
from contextlib import contextmanager
from copy import deepcopy
from threading import Lock
from time import perf_counter_ns
from typing import Iterator

_MAX_CHARS = 65_536
_MAX_TOKENS = 512
_MAX_PATTERNS = 128
_ACTIVE: set[int] = set()
_LOCK = Lock()

# SQLite expands bound parameters in trace events. Strip literals *before*
# grouping. Never derive the public fingerprint from SQL text or a data hash.
_TOKEN = re.compile(
    r"""(?P<skip>\s+|--[^\n]*|/\*.*?(?:\*/|\Z)|;|\ufeff)
      | (?P<value>[xX]?'(?:''|[^'])*'|0[xX][a-fA-F0-9_]+
            |(?:[0-9][0-9_]*(?:\.[0-9_]*)?|\.[0-9][0-9_]*)(?:[eE][+-]?[0-9_]+)?
            |\?[0-9]*|[:@$][\w$]+)
      | (?P<quoted>"(?:""|[^"])*"|\[[^\]]*\]|`(?:``|[^`])*`)
      | (?P<word>[^\W\d][\w$]*)
      | (?P<symbol>==|!=|<>|>=|<=|<<|>>|\|\||.)
    """,
    re.VERBOSE | re.DOTALL,
)
_READ = {"SELECT", "VALUES"}
_WRITE = {"INSERT", "REPLACE", "UPDATE", "DELETE"}
_TRANSACTION = {"BEGIN", "COMMIT", "END", "ROLLBACK", "SAVEPOINT", "RELEASE"}
_UNARY = {"(", ",", "=", "==", "!=", "<>", ">", "<", ">=", "<=", "+", "-", "*",
          "/", "%", "SELECT", "IS", "THEN", "ELSE", "LIMIT", "OFFSET", "BETWEEN",
          "AND", "OR", "BY", "WHEN", "RETURNING"}


def _shape(sql: str) -> tuple[str, ...]:
    """Lexical shape used only during the block. Bound work on large data."""
    if len(sql) > _MAX_CHARS:
        return ()
    tokens: list[str] = []
    for match in _TOKEN.finditer(sql):
        tag = match.lastgroup
        if tag == "skip":
            continue
        if len(tokens) >= _MAX_TOKENS:
            return ()
        if tag == "value":
            token = "?"
        else:
            token = match.group()
            if tag == "word":
                token = token.upper() if token.isascii() else token
                if token in {"NULL", "TRUE", "FALSE"}:
                    token = "?"
        if (token == "?" and len(tokens) >= 2 and tokens[-1] in {"+", "-"}
                and tokens[-2] in _UNARY):
            tokens.pop()
        tokens.append(token)
    return tuple(tokens)


def _kind(shape: tuple[str, ...]) -> str:
    """Find the outer verb, ignoring CTE bodies and quoted text."""
    verb = shape[0]
    if verb == "WITH":
        depth = 0
        for item in shape[1:]:
            if item == "(":
                depth += 1
            elif item == ")":
                depth -= 1
            elif depth == 0 and (item in _READ or item in _WRITE):
                verb = item
                break
    if verb in _READ:
        return "read"
    if verb in _WRITE:
        return "write"
    if verb in _TRANSACTION:
        return "transaction"
    return "other"


class Profile:
    """Only aggregates and local ordinals survive the end of a profile."""

    def __init__(self) -> None:
        self._result: dict | None = None

    def summary(self) -> dict:
        """Return an independent JSON-compatible result after leaving the block."""
        if self._result is None:
            raise RuntimeError("El perfil todavía está en curso.")
        return deepcopy(self._result)


class _Window:
    def __init__(self) -> None:
        self.counts: Counter[str] = Counter()
        self.groups: dict[tuple[str, ...], dict] = {}
        self.omitted = 0
        self.closed = False

    def trace(self, sql: str) -> None:
        # sqlite3 silently ignores callback exceptions. Explicitly mark an
        # event as unclassified instead of reporting a complete measurement.
        try:
            shape = _shape(sql)
            kind = _kind(shape) if shape else "other"
        except Exception:
            shape, kind = (), "other"
        self.counts[kind] += 1
        if not shape or (shape not in self.groups and len(self.groups) >= _MAX_PATTERNS):
            self.omitted += 1
            return
        if shape not in self.groups:
            self.groups[shape] = {"fingerprint": f"Q{len(self.groups) + 1:02d}",
                                  "kind": kind, "count": 0}
        self.groups[shape]["count"] += 1

    def _recommendations(self, status: str) -> list[str]:
        if status == "failed":
            return ["La operación lanzó una excepción. Corregí la causa y repetí el perfil completo."]
        if self.closed:
            return ["La conexión se cerró antes de terminar el perfil. Repetí la operación y "
                    "cerrá la conexión después de salir del bloque."]
        if status == "partial":
            return [f"Perfil incompleto. Quedaron {self.omitted} eventos sin agrupar. "
                    "Repetí con una operación acotada y mantené la conexión abierta hasta salir."]
        if status == "empty":
            return ["Sin eventos observados. Verificá la conexión y consumí los resultados dentro del bloque."]

        notes = []
        ranked = sorted(self.groups.items(), key=lambda pair: -pair[1]["count"])
        repeated = [row for _, row in ranked if row["kind"] == "read" and row["count"] >= 3][:3]
        if repeated:
            if len(repeated) == 1:
                lead = repeated[0]["fingerprint"] + " concentra"
            else:
                labels = [f"{r['fingerprint']} ({r['count']})" for r in repeated]
                lead = ", ".join(labels[:-1]) + " y " + labels[-1] + " concentran"
            count = sum(r["count"] for r in repeated)
            notes.append(f"{lead} {count} de {self.counts['read']} lecturas. "
                         "Duplicá el volumen de entrada y comprobá si se hacen consultas por fila. "
                         "Si ocurre, probá una lectura en lote y verificá orden, duplicados y ausencias.")
        for shape, row in ranked:
            if (shape[0] == "SELECT" and "FROM" in shape
                    and not {"WHERE", "LIMIT", "GROUP", "HAVING", "COUNT", "MAX", "MIN",
                             "SUM", "TOTAL", "AVG", "EXISTS"}.intersection(shape)):
                notes.append(f"{row['fingerprint']} no declara filtro ni límite. Medí cuántas filas "
                             "se descartan en la aplicación antes de probar un filtro o paginación.")
                break
        for _, row in ranked:
            if row["kind"] == "write" and row["count"] >= 3:
                notes.append(f"{row['fingerprint']} registró {row['count']} escrituras. "
                             "Compará el procesamiento por lotes solo si se conservan el orden, "
                             "los reintentos y la recuperación ante fallos.")
                break
        return notes

    def finish(self, duration_ms: float, failed: bool) -> dict:
        total = sum(self.counts.values())
        if failed:
            status = "failed"
        elif self.closed or self.omitted:
            status = "partial"
        else:
            status = "ok" if total else "empty"
        result = {
            "schema": "verifaudit-sqlite-profile/v1", "status": status,
            "statements": total, "reads": self.counts["read"], "writes": self.counts["write"],
            "transactions": self.counts["transaction"], "other": self.counts["other"],
            "duration_ms": duration_ms, "omitted": self.omitted,
            "patterns": list(self.groups.values()),
            "recommendations": self._recommendations(status),
        }
        self.groups.clear()
        return result


@contextmanager
def profile(connection: sqlite3.Connection) -> Iterator[Profile]:
    """Observe trace events on a dedicated connection, without issuing SQL.

    Enter and exit on the same thread. The sqlite3 API has no trace getter.
    Installing this tracer replaces any previous callback and exit removes it.
    Application exceptions are re-raised and the result is marked failed.
    """
    if not isinstance(connection, sqlite3.Connection):
        raise TypeError("Se requiere una conexión sqlite3 dedicada.")
    window, report = _Window(), Profile()
    key = id(connection)
    with _LOCK:
        if key in _ACTIVE:
            raise RuntimeError("Esta conexión ya tiene un perfil en curso.")
        _ACTIVE.add(key)
    try:
        connection.set_trace_callback(window.trace)
        failed = True
        start = perf_counter_ns()
        try:
            yield report
            failed = False
        finally:
            elapsed = (perf_counter_ns() - start) / 1_000_000
            try:
                connection.set_trace_callback(None)
            except sqlite3.ProgrammingError:
                # The application may already have closed its connection.
                # Do not mask its exception with a cleanup error.
                window.closed = True
            report._result = window.finish(elapsed, failed)
    finally:
        with _LOCK:
            _ACTIVE.remove(key)
