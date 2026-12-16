# Medir una acción de SQLite y verificar su resultado

Usá Python 3.11 o posterior con la biblioteca estándar. Los ejemplos se ejecutan desde la carpeta que contiene `verifaudit/`. Cada ejecución crea dos bases en memoria, reproduce la misma secuencia en ambas y contrasta cada resultado con una regla independiente de Python.

## Probar los controles

```python
from verifaudit.perfcheck import run_demo

for escenario in ("ranking", "catalog"):
    correcto = run_demo(escenario, "optimized", limit=10)
    alternativo = run_demo(escenario, "alternative", limit=10)
    control = run_demo(escenario, "faulty", limit=10)
    assert correcto["baseline_mismatches"] == correcto["mismatches"] == 0
    assert alternativo["baseline_mismatches"] == alternativo["mismatches"] == 0
    assert control["first_failure"]["action"] == 21
    print(escenario, correcto["baseline"], correcto["candidate"])
    print(control["first_failure"])
```

| Caso sintético | Regla del oráculo | Primer error del control con límite 10 | Eventos con error |
|---|---|---|---|
| Ranking | Un máximo por jugador, puntos descendentes y desempate por ID ascendente | En la partida 21, J01 ocupa los dos primeros puestos con 500 y 490 puntos | 80 de 100 |
| Catálogo | Último precio en centavos y stock por SKU, solo stock positivo, precio ascendente y desempate por SKU | En la actualización 21, SKU01 aparece a 799 centavos con stock cero. En la 22 vuelve a estar disponible | 68 de 100 |

La variante `optimized` resuelve la selección final en SQL. La variante `alternative` usa otra estrategia. Para el ranking obtiene de SQLite todas las partidas ordenadas por puntaje y conserva en Python la primera de cada jugador hasta llenar los puestos. Para el catálogo lee todos los productos, descarta los agotados en Python y elige los más baratos con `heapq.nsmallest`. Cada variante obtiene sus filas desde su propia base. El oráculo reconstruye el resultado aparte desde el historial de eventos.

Con límite 10, las 100 acciones de cada ensayo hacen 100 escrituras por lado. Los SELECT y sus filas devueltas permiten distinguir dos implementaciones correctas con distinta cantidad de datos transferidos a Python.

| Implementación | SELECT por ensayo | Filas devueltas en ranking | Filas devueltas en catálogo |
|---|---:|---:|---:|
| Base | 1.055 | 1.910 | 1.910 |
| Optimizada | 100 | 955 | 955 |
| Alternativa | 100 | 5.050 | 1.810 |
| Control defectuoso | 100 | 955 | 955 |

En el ranking, la alternativa materializa todas las partidas acumuladas en cada paso, desde una hasta cien. De ahí salen las 5.050 filas aunque Python muestre como máximo diez por acción. El control defectuoso y la optimizada tienen los mismos contadores. Hay que contrastar los resultados con la referencia para descubrir la diferencia. El ranking con límite 1 tampoco puede revelar un jugador duplicado. Al cambiar el límite, volvé a comprobar que el control detecte el defecto previsto.

### Reintentos en el catálogo

La prueba `test_catalog_immediate_retries_replace_absolute_price_and_stock` usa otra serie de ocho acciones. Crea dos productos y reenvía de inmediato cada una de tres actualizaciones del primero. Primero cambia precio y stock, luego lo agota y finalmente repone una unidad. Cada valor es absoluto. Repetirlo mantiene la misma disponibilidad y el mismo precio, aunque se contabiliza otra escritura. Las dos candidatas correctas pasan los ocho pasos. El control defectuoso muestra el producto agotado en las acciones 5 y 6.

El ensayo comprueba el resultado visible ante reintentos consecutivos. Quedan fuera la entrega fuera de orden, la concurrencia, los movimientos incrementales y los efectos externos. La serie principal de 100 eventos se mantiene separada.

## Conectar un caso propio

Este ejemplo reproduce los movimientos de dos depósitos. La implementación inicial pide un saldo por depósito. La candidata recupera los dos en una sola consulta. La regla de referencia calcula sumas en Python. Copiá el bloque en un archivo junto a `verifaudit/` y ejecutalo con Python.

```python
from verifaudit.perfcheck import ActionDB, compare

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


informe = compare(eventos, prepare=preparar, baseline=antes, candidate=despues,
                  oracle=referencia, scenario="depositos", variant="conjunto")
assert informe["actions"] == 4
assert informe["baseline_mismatches"] == informe["mismatches"] == 0
assert informe["baseline"]["reads"] == 8
assert informe["candidate"]["reads"] == 4
assert informe["baseline"]["rows_returned"] == informe["candidate"]["rows_returned"] == 8
print(informe["patterns"])
```

Para probar un fallo, agregá `WHERE unidades > 0` delante de `ORDER BY` en la consulta de `despues`. Con esa variante faltará el depósito B en la acción 1 y el A desde la acción 3. La operación que incluye depósitos vacíos es la especificación de este ejemplo.

## Contrato y alcance

- `compare(events, *, prepare, baseline, candidate, oracle, scenario="custom", variant="candidate", include_examples=False)` consume una secuencia finita de eventos inmutables. Usá una muestra acotada. Entregar cada prefijo al oráculo requiere trabajo cuadrático en la cantidad de eventos.
- `prepare(conn)` configura cada conexión SQLite una vez y puede sembrar datos ficticios. Esta fase queda fuera de las métricas. Mantené idéntica la preparación de ambos lados.
- `baseline(db, event)` y `candidate(db, event)` reciben un `ActionDB` temporal por acción. Cada una retorna un iterable de filas, por ejemplo tuplas de cadenas y enteros. El motor materializa las filas y confirma las escrituras de la acción. Alterna qué implementación se mide primero. Si SQLite o una función lanza una excepción, el ensayo se interrumpe y la excepción llega al llamador.
- `oracle(history)` recibe una tupla de eventos hasta el actual incluido. Calculá el resultado esperado sin consultar ninguna de las dos bases. Se comparan valores, orden y repeticiones mediante igualdad de listas de Python. Si importan los tipos exactos o una tolerancia numérica, normalizá explícitamente cada fila antes de devolverla.
- `db.read(label, sql, params=())` acepta un SELECT simple y devuelve una lista de tuplas. `db.write(sql, params=())` acepta INSERT, UPDATE, DELETE o REPLACE y devuelve la cantidad de filas afectadas. Usá parámetros enlazados y sentencias de confianza. El primer término debe ser el verbo, sin comentarios iniciales, CTE ni PRAGMA. Esta comprobación de formato no aísla código de terceros.
- Solo se cuentan las sentencias solicitadas a través de `ActionDB`. Quedan fuera las órdenes de transacción, las consultas internas de triggers, los accesos por otras conexiones y las lecturas físicas de disco. Un UPDATE que modifica diez filas cuenta como una escritura.
- `rows_returned` suma las filas que `fetchall()` devuelve en los SELECT instrumentados antes de aplicar filtros en Python. Aparece en `baseline`, `candidate` y cada elemento de `patterns`. Cuenta las filas repetidas. Una consulta vacía suma una lectura y cero filas, mientras que `SELECT count(*)` sin agrupación devuelve una fila aunque el valor sea cero. El contador no mide bytes ni el trabajo interno de SQLite para obtener esos resultados.
- `patterns` agrupa los SELECT por lado y etiqueta elegida por quien instrumenta. Usá una etiqueta fija por consulta lógica, incluso si cambian sus parámetros. `count` suma llamadas y `max_per_action` identifica el pico en una acción. Un pico elevado sugiere revisar la repetición. El instrumento no deduce equivalencia entre dos textos SQL distintos.
- `series` numera acciones desde 1. `ok` exige que ambas implementaciones coincidan con la referencia. `mismatches` cuenta acciones erróneas de la candidata y `baseline_mismatches` las de la base. Si la base falla, revisá la referencia y los datos antes de interpretar la comparación. `first_failure` apunta únicamente al primer error de la candidata o vale `null` si no se observó ninguno.
- `p50_ms` y `p95_ms` se calculan por rango más próximo, posición ordinal `ceil(n × p / 100)`, a partir de `perf_counter_ns()`. Incluyen el código de la acción, la instrumentación, la materialización de las filas y la confirmación de la transacción. Excluyen el oráculo y la comparación. Sin eventos, ambos percentiles son `null` y los contadores de operaciones son cero. Una ejecución en memoria no permite estimar latencia de producción, ahorro monetario ni consumo energético.
- Si una serie está vacía, la base falla o el control negativo nunca falla, marcá la prueba como inconclusa. Antes de extraer conclusiones de rendimiento, repetí el ensayo con datos y volúmenes representativos.

## Privacidad de la salida

El informe contiene etiquetas públicas, métricas y estados. No registra SQL ni parámetros. Las etiquetas, `scenario` y `variant` deben empezar por una letra ASCII y contener hasta 64 caracteres entre letras ASCII, números, puntos, guiones y guiones bajos. Elegí identificadores públicos y constantes. No incluyas en ellos nombres, correos, identificadores personales ni secretos.

Con `include_examples=False`, el valor predeterminado de `compare`, los campos `expected` y `actual` del primer error contienen cada uno `["[omitido]"]`. Los textos de las filas no se incluyen en la salida serializada. Usá `include_examples=True` solo cuando las filas sean publicables y compatibles con JSON. Las dos demos lo activan porque usan exclusivamente datos sintéticos. Esta protección cubre el informe generado. El código de tus funciones, sus registros y los mensajes de excepciones siguen bajo tu control.

## Ejecutar las pruebas del motor

```bash
python3 -B -m unittest discover -s tests -p 'test_perf*.py' -v
```
