# Medir una operación de una aplicación con SQLite

Usá `profile` para observar el código que la aplicación ya ejecuta con una conexión de Python `sqlite3`. El perfilador registra cuántas veces aparece cada forma de consulta durante una operación. Funciona con Python 3.11 o posterior, sin paquetes externos.

Elegí una conexión exclusiva para esta prueba, sin trazador previo. Ejecutá la preparación de datos fuera del bloque y consumí los resultados adentro. Si la función devuelve un generador, recorré el generador antes de salir. Cerrá la conexión al terminar.

## Ejemplo que podés ejecutar

Desde la raíz que contiene `verifaudit/`, ejecutá el bloque en Python. Los tres artículos son ficticios y la base vive en memoria.

```python
import sqlite3
from contextlib import closing

from verifaudit.performance.profiler import profile


def por_articulo(db):
    ids = db.execute("SELECT id FROM articulos ORDER BY id").fetchall()
    return [db.execute("SELECT nombre FROM articulos WHERE id=?", fila).fetchone()
            for fila in ids]


def en_lote(db):
    return db.execute("SELECT nombre FROM articulos ORDER BY id").fetchall()


with closing(sqlite3.connect(":memory:")) as db:
    db.execute("CREATE TABLE articulos (id INTEGER PRIMARY KEY, nombre TEXT)")
    db.executemany("INSERT INTO articulos VALUES (?, ?)", [(2, "B"), (1, "A"), (3, "A")])
    db.commit()

    with profile(db) as original:
        antes = por_articulo(db)
    with profile(db) as cambio:
        despues = en_lote(db)

    assert antes == despues == [("A",), ("B",), ("A",)]
    a, b = original.summary(), cambio.summary()
    assert a["status"] == b["status"] == "ok"
    assert (a["reads"], b["reads"]) == (4, 1)
    print(a["patterns"])
    print(a["recommendations"])
```

La consulta inicial obtiene tres identificadores. Luego se hacen tres lecturas para conocer los nombres. La forma Q02 concentra tres de cuatro lecturas. La variante en lote trae los tres nombres en una lectura, en el mismo orden y manteniendo los duplicados.

Para probar otra aplicación, pasale al bloque la misma conexión que usa la operación. Si el servicio abre otras conexiones, el perfil de una sola no cubre sus consultas. Conservá la misma muestra inicial al comparar dos implementaciones. Para escrituras, usá copias de prueba independientes que empiecen en el mismo estado.

## Cómo interpretar el resultado

`summary()` entrega una copia independiente después de salir del bloque. El esquema es `verifaudit-sqlite-profile/v1`.

| Campo | Qué mide |
|---|---|
| `status` | `ok` si se observaron eventos y se pudieron agrupar. `empty` si no se recibió ninguno. `partial` si faltan agrupaciones o la conexión se cerró antes de tiempo. `failed` si una excepción salió de la operación. |
| `statements` | Eventos informados por SQLite en esta conexión. Es la suma de `reads`, `writes`, `transactions` y `other`. |
| `reads` | Sentencias exteriores SELECT o VALUES, incluidas las identificadas tras WITH. |
| `writes` | INSERT, REPLACE, UPDATE o DELETE. Una escritura que afecta cien filas cuenta como una sentencia. |
| `transactions` | Órdenes de control como BEGIN, COMMIT, END, ROLLBACK, SAVEPOINT y RELEASE. Un BEGIN y un COMMIT suman dos eventos. |
| `other` | Otros comandos, incluidos PRAGMA, DDL y eventos que no se pudieron clasificar. Un valor de cero en `writes` por sí solo no acredita que la operación sea de solo lectura. |
| `duration_ms` | Tiempo de pared del bloque, en milisegundos, medido con reloj monotónico. Incluye Python, SQLite, la materialización que haga la aplicación y la propia instrumentación. |
| `patterns` | Formas en orden de primera aparición. Cada entrada tiene `fingerprint` local, `kind` y `count`. Las clases son `read`, `write`, `transaction` y `other`. |
| `omitted` | Eventos sin forma publicada. La suma de los recuentos de `patterns` más este valor coincide con `statements`. |
| `recommendations` | Sugerencias en español relacionadas con la evidencia. Una lista vacía deja abierta la posibilidad de otros problemas. |

El estado indica la cobertura de la observación. Para evaluar si la salida es correcta, contrastala con una regla independiente y mantené controles válidos y defectuosos como en [los ensayos de rendimiento](PERFORMANCE.md). Si el bloque lanza una excepción, se vuelve a propagar. Se puede leer el perfil fallido fuera del bloque después de capturar esa excepción.

### Qué revisar primero

- A partir de tres ejecuciones con la misma forma de lectura, la sugerencia agrupa hasta las tres formas más frecuentes. Duplicá la cantidad de elementos en la misma operación. Si las consultas crecen con cada elemento, probá una lectura en lote. Compará también claves faltantes, empates, duplicados y resultados vacíos. Una repetición puede ser legítima.
- Una lectura de tabla sin filtro, límite o agregación reconocible merece revisar el volumen transferido. Los filtros de una vista, un JOIN o una subconsulta pueden cambiar la interpretación. El perfilador no calcula las filas escaneadas, el tamaño en bytes ni los índices utilizados.
- Si hay al menos tres escrituras de una forma, la sugerencia identifica la más frecuente para evaluar lotes. Conservá los límites transaccionales y las reglas de reintento de la aplicación.
- Para evaluar latencia, repetí las mediciones sin trazador en condiciones comparables. Las implementaciones con más eventos también pagan más costo de instrumentación. Para contar filas devueltas explícitamente con `ActionDB`, consultá [la guía de instrumentación](INSTRUMENTACION.md).

## Alcance, límites y privacidad

El perfilador instala `Connection.set_trace_callback` y lo quita al salir. La API de Python no ofrece una forma de recuperar el callback anterior. Usá una conexión dedicada, en el mismo hilo, sin tráfico concurrente ni otro trazador. Se rechaza un segundo perfil simultáneo sobre la misma conexión. El propio perfilador no envía sentencias, no abre transacciones, no confirma ni revierte cambios y no ejecuta planes de consulta. El código de la aplicación sigue teniendo sus permisos habituales.

Los eventos corresponden a la traza de SQLite. Puede haber sentencias implícitas, repeticiones por disparadores y fallos de preparación sin evento. Las consultas de otras conexiones quedan fuera. Si la aplicación intercepta una excepción, retira el callback o deja trabajo asincrónico pendiente, la observación puede ser incompleta sin aviso.

SQLite puede entregar al callback sentencias con parámetros expandidos. El agrupamiento es local y léxico. Descarta comentarios y espacios, normaliza mayúsculas ASCII y sustituye literales habituales de texto, números, binarios y nulos. Distingue identificadores, operadores y longitudes de listas. Las comillas dobles se interpretan como delimitadores de identificadores. Las firmas de estructura se mantienen en memoria solo durante el perfil. Dos formas parecidas pueden agruparse aunque hagan trabajos distintos, y dos formas equivalentes pueden separarse.

Las huellas Q01, Q02 y siguientes son ordinales de esa ejecución. Q02 en dos mediciones diferentes puede referirse a operaciones distintas. El informe no guarda sentencias, nombres del esquema, parámetros, resultados, textos de excepciones ni hashes de esos valores. Los volúmenes y tiempos también pueden ser sensibles. Revisalos antes de compartirlos. Los registros y errores que emita la aplicación siguen a cargo de quien la opera.

El análisis admite hasta 65.536 caracteres y 512 componentes léxicos por evento, con 128 formas distintas por bloque. Una sentencia que excede los límites por evento suma un `other` y un `omitted`. Al agotarse las formas, se siguen contando por clase las sentencias nuevas y se incrementa `omitted` por cada forma no registrada. Las formas ya registradas siguen acumulando su recuento. Estas cotas limitan el análisis posterior a la recepción del evento. Para cualquier perfil parcial, reducí la operación de prueba y repetí la medición antes de sacar conclusiones.

## Pruebas de este módulo

```sh
python3 -B -m unittest discover -s tests -p 'test_profiler.py' -v
```
