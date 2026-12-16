"""Check that an order remains visible after closing and reopening SQLite."""
from __future__ import annotations

import sqlite3
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory

from verifaudit.audit import RepeatedCandidate, classify


_ORDER = "P-001"
_EXPECTED = 1


def _connect(path: Path) -> sqlite3.Connection:
    # Control BEGIN ourselves. Pin 3.11 transaction semantics on newer Python
    # versions where the default value of autocommit may change.
    if hasattr(sqlite3, "LEGACY_TRANSACTION_CONTROL"):
        return sqlite3.connect(path, isolation_level=None,
                               autocommit=sqlite3.LEGACY_TRANSACTION_CONTROL)
    return sqlite3.connect(path, isolation_level=None)


def _count(db: sqlite3.Connection) -> int:
    return db.execute("SELECT count(*) FROM orders WHERE id = ?", (_ORDER,)).fetchone()[0]


def _insert(db: sqlite3.Connection) -> int:
    if not db.in_transaction:
        raise RuntimeError("missing order transaction")
    db.execute("INSERT INTO orders(id) VALUES (?)", (_ORDER,))
    return _count(db)


def _baseline(db: sqlite3.Connection) -> int:
    # Releasing the outermost savepoint commits the transaction.
    db.execute("SAVEPOINT place_order")
    before = _insert(db)
    db.execute("RELEASE place_order")
    return before


def _explicit(db: sqlite3.Connection) -> int:
    db.execute("BEGIN")
    before = _insert(db)
    db.commit()
    return before


def _context(db: sqlite3.Connection) -> int:
    with db:
        db.execute("BEGIN")
        return _insert(db)


def _faulty(db: sqlite3.Connection) -> int:
    db.execute("BEGIN")
    return _insert(db)  # Deliberately close with a pending transaction.


def evaluate() -> dict:
    """Run each built-in implementation in a fresh database with one order."""
    cases = []
    results = []
    with TemporaryDirectory(prefix="verifaudit-order-") as directory:
        for kind, name, place in (
            ("referencia", "baseline", _baseline),
            ("alternativas", "explicit", _explicit),
            ("alternativas", "context", _context),
            ("mutantes", "faulty", _faulty),
        ):
            path = Path(directory) / f"{name}.sqlite"
            # Schema creation is outside the transaction under test.
            with closing(_connect(path)) as writer:
                writer.execute("CREATE TABLE orders (id TEXT PRIMARY KEY)")
                before = place(writer)
            with closing(_connect(path)) as reader:
                after = _count(reader)
            cases.append({"name": name, "before": before, "after": after})
            status = "pass" if before == after == _EXPECTED else "fail"
            reason = f"antes {before}, tras reabrir {after}, esperado {_EXPECTED}"
            results.append(RepeatedCandidate(kind, name, status, reason, (status,)))
    return {"order": _ORDER, "expected": _EXPECTED, "cases": cases,
            "audit": classify(results).to_dict()}
