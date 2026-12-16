"""Ejemplo local de integración. Ejecutar con python -m verifaudit.performance.deposits."""
import json

from verifaudit.perfcheck import ActionDB
from verifaudit.performance.report import assess

DEPOSITOS = ("A", "B")
eventos = (("A", 10), ("B", 4), ("A", -10), ("B", 3))


def preparar(conn):
    conn.execute("CREATE TABLE saldo (id TEXT PRIMARY KEY, unidades INTEGER)")
    conn.executemany("INSERT INTO saldo VALUES (?, 0)", [(d,) for d in DEPOSITOS])


def mover(db: ActionDB, evento):
    deposito, delta = evento
    db.write("UPDATE saldo SET unidades = unidades + ? WHERE id = ?", (delta, deposito))


def antes(db: ActionDB, evento):
    mover(db, evento)
    return [db.read("deposito.detalle", "SELECT id, unidades FROM saldo WHERE id = ?",
                    (d,))[0] for d in DEPOSITOS]


def despues(db: ActionDB, evento):
    mover(db, evento)
    return db.read("deposito.todos", "SELECT id, unidades FROM saldo ORDER BY id")


def referencia(historial):
    return [(d, sum(delta for destino, delta in historial if destino == d))
            for d in DEPOSITOS]


def alternativa(db: ActionDB, evento):
    mover(db, evento)
    rows = db.read("deposito.inverso", "SELECT id, unidades FROM saldo ORDER BY id DESC")
    return list(reversed(rows))


def sin_vacios(db: ActionDB, evento):
    mover(db, evento)
    return db.read("deposito.positivos",
                   "SELECT id, unidades FROM saldo WHERE unidades > 0 ORDER BY id")


def evaluate(**changes):
    params = dict(events=eventos, prepare=preparar, baseline=antes, candidate=despues,
                  faulty=sin_vacios, alternative=alternativa, oracle=referencia,
                  scenario="depositos")
    params.update(changes)
    return assess(**params)


if __name__ == "__main__":
    print(json.dumps(evaluate(), indent=2, allow_nan=False))
