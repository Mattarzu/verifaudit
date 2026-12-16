"""Dos experimentos reproducibles con datos sintéticos, sin dependencias externas."""

from heapq import nsmallest

from .engine import compare


def _ranking(limit: int, variant: str) -> dict:
    # Serie «repetición» de ensayo_ranking.py. También hay empates entre personas.
    events = [(i, (i * 7) % 20 + 1, ((i * 11 + i // 5) % 31) * 10)
              for i in range(100)]
    events[0] = (0, 1, 500)
    events[20] = (20, 1, 490)

    def prepare(db):
        db.executescript("""
            CREATE TABLE persona (id INTEGER PRIMARY KEY, nombre TEXT NOT NULL);
            CREATE TABLE juego (id INTEGER PRIMARY KEY, jugador INTEGER, puntos INTEGER);
        """)
        db.executemany("INSERT INTO persona VALUES (?,?)",
                       [(i, f"J{i:02d}") for i in range(1, 21)])

    def oracle(history):
        best = {}
        for _, player, points in history:
            best[player] = max(best.get(player, -1), points)
        order = sorted(best, key=lambda p: (-best[p], p))
        return [(p, f"J{p:02d}", best[p]) for p in order[:limit]]

    def baseline(db, event):
        db.write("INSERT INTO juego VALUES (?,?,?)", event)
        ranks = db.read("ranking.top", """
            SELECT jugador, MAX(puntos) AS mejor FROM juego
            GROUP BY jugador ORDER BY mejor DESC, jugador ASC LIMIT ?
        """, (limit,))
        return [(p, db.read("ranking.nombre", "SELECT nombre FROM persona WHERE id=?",
                           (p,))[0][0], points) for p, points in ranks]

    def candidate(db, event):
        db.write("INSERT INTO juego VALUES (?,?,?)", event)
        if variant == "alternative":
            # La primera aparición de cada jugador ya es su mejor partida.
            games = db.read("ranking.partidas", """
                SELECT j.jugador, p.nombre, j.puntos FROM juego j
                JOIN persona p ON p.id=j.jugador
                ORDER BY j.puntos DESC, j.jugador, j.id
            """)
            seen = set()
            result = []
            for row in games:
                if row[0] not in seen:
                    seen.add(row[0])
                    result.append(row)
                    if len(result) == limit:
                        break
            return result
        if variant == "faulty":
            # Pierde la unicidad del jugador aunque conserve orden y longitud.
            return db.read("ranking.sin_agrupar", """
                SELECT j.jugador, p.nombre, j.puntos FROM juego j
                JOIN persona p ON p.id=j.jugador
                ORDER BY j.puntos DESC, j.jugador ASC LIMIT ?
            """, (limit,))
        return db.read("ranking.conjunto", """
            SELECT r.jugador, p.nombre, r.mejor
            FROM (SELECT jugador, MAX(puntos) AS mejor FROM juego
                  GROUP BY jugador ORDER BY mejor DESC, jugador ASC LIMIT ?) AS r
            JOIN persona p ON p.id=r.jugador
            ORDER BY r.mejor DESC, r.jugador ASC
        """, (limit,))

    return compare(events, scenario="ranking", variant=variant,
                   prepare=prepare, baseline=baseline, candidate=candidate,
                   oracle=oracle, include_examples=True)


def _catalog(limit: int, variant: str) -> dict:
    # Cada evento reemplaza precio y stock. Los precios son centavos enteros.
    events = [(f"SKU{i+1:02d}", 1000 + (i % 7) * 100, i % 5 + 1) for i in range(20)]
    events.extend([("SKU01", 799, 0), ("SKU01", 799, 1)])
    events.extend((f"SKU{(i * 7) % 20 + 1:02d}", 900 + (i % 9) * 100, i % 6)
                  for i in range(1, 79))
    return _replay_catalog(events, limit, variant)


def _replay_catalog(events, limit: int, variant: str) -> dict:
    """Aplica precios y existencias absolutos, incluidos reenvíos inmediatos."""

    def prepare(db):
        db.execute("""
            CREATE TABLE producto (sku TEXT PRIMARY KEY, precio INTEGER NOT NULL
                CHECK (precio >= 0), stock INTEGER NOT NULL CHECK (stock >= 0))
        """)

    def oracle(history):
        latest = {sku: (price, stock) for sku, price, stock in history}
        available = [(sku, price, stock) for sku, (price, stock) in latest.items() if stock > 0]
        return sorted(available, key=lambda r: (r[1], r[0]))[:limit]

    def update(db, event):
        db.write("""
            INSERT INTO producto VALUES (?,?,?)
            ON CONFLICT(sku) DO UPDATE SET precio=excluded.precio, stock=excluded.stock
        """, event)

    def baseline(db, event):
        update(db, event)
        skus = db.read("catalogo.disponibles", """
            SELECT sku FROM producto WHERE stock > 0 ORDER BY precio, sku LIMIT ?
        """, (limit,))
        return [(sku, *db.read("catalogo.detalle",
                               "SELECT precio, stock FROM producto WHERE sku=?", (sku,))[0])
                for (sku,) in skus]

    def candidate(db, event):
        update(db, event)
        if variant == "alternative":
            products = db.read("catalogo.productos", "SELECT sku, precio, stock FROM producto")
            available = (p for p in products if p[2] > 0)
            return nsmallest(limit, available, key=lambda p: (p[1], p[0]))
        if variant == "faulty":
            return db.read("catalogo.sin_filtro", """
                SELECT sku, precio, stock FROM producto ORDER BY precio, sku LIMIT ?
            """, (limit,))
        return db.read("catalogo.conjunto", """
            SELECT sku, precio, stock FROM producto WHERE stock > 0 ORDER BY precio, sku LIMIT ?
        """, (limit,))

    return compare(events, scenario="catalog", variant=variant,
                   prepare=prepare, baseline=baseline, candidate=candidate,
                   oracle=oracle, include_examples=True)


def run_demo(scenario: str = "ranking", variant: str = "optimized", limit: int = 10) -> dict:
    """Mide 100 eventos con una solución SQL, una híbrida o un control negativo."""
    if scenario not in ("ranking", "catalog"):
        raise ValueError("scenario debe ser ranking o catalog.")
    if variant not in ("optimized", "alternative", "faulty"):
        raise ValueError("variant debe ser optimized, alternative o faulty.")
    if type(limit) is not int or not 1 <= limit <= 2**63 - 1:
        raise ValueError("limit debe ser un entero positivo de 64 bits con signo.")
    return (_ranking if scenario == "ranking" else _catalog)(limit, variant)
