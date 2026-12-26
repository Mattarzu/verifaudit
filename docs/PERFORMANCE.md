# VerifAudit · una mejora de SQL que conserva el resultado

El ensayo responde dos preguntas. ¿Qué operación repite trabajo? ¿La consulta nueva sigue cumpliendo la regla del negocio? El comando usa la biblioteca estándar de Python 3.11 o posterior con SQLite. Funciona sin red. Necesita una carpeta temporal escribible para la comprobación de persistencia.

## Aplicación propia

Para medir una operación existente, seguí [la guía del perfilador de SQLite](PROFILER.md). El ejemplo reproduce la repetición de lecturas y comprueba que la carga en lote conserva el resultado. La cantidad de consultas y la latencia se miden por separado.

## Recorrido de dos minutos

Desde la raíz de VerifAudit, elegí un nombre de salida nuevo.

~~~sh
python3 -B -m verifaudit perf --format html > diagnostico.html
~~~

1. Abrí el HTML. En **Ranking**, la primera consulta devuelve los puestos. Por cada puesto se vuelve a pedir un nombre. La etiqueta `ranking.nombre` acumula 955 de los 1.055 SELECT.
2. Pulsá **Ver el error en la acción 21**. La versión defectuosa cuesta una lectura por acción, igual que la optimizada. Sin embargo, J01 ocupa dos puestos. La regla exige un único máximo por persona.
3. Seleccioná **Catálogo**. Cuando el stock de SKU01 llega a cero, el control lo conserva en el listado. En la acción 22 vuelve a estar disponible. El gráfico permite recorrer la serie y cambiar entre lecturas y tiempo.
4. Mirá **El límite de las 04:00**. El movimiento de las 03:59 corresponde al día comercial anterior. Comparar con cualquiera de dos fechas posibles dejaba pasar diez errores. La regla independiente conserva cinco respuestas válidas y rechaza esos diez errores.
5. En **El pedido que desaparece**, las cuatro versiones ven P-001 desde la conexión que escribe. Solo el control sin confirmación pierde el pedido al cerrar y volver a abrir SQLite. Cada versión usa una base temporal distinta.

La exploración conserva el veredicto de la ejecución original. **Exportar JSON** descarga sus resultados íntegros. Para evaluar formalmente el control defectuoso, ejecutá el segundo comando de la tabla siguiente.

## Resultados y códigos de salida

| Comando desde la raíz | Salida esperada | Motivo |
|---|---|---|
| `python3 -m verifaudit perf --format md` | 0 · NO_REGRESSION | La optimización respeta los presupuestos y la referencia en los casos observados. |
| `python3 -m verifaudit perf --variant faulty` | 1 · REGRESSION | La versión elegida altera resultados. |
| `python3 -m verifaudit perf --limit 0` | 2 · INVALID | La entrada queda fuera del intervalo 1–20. Puede haber solo un mensaje de error. |
| `python3 -m verifaudit perf --scenario ranking --limit 1` | 3 · INCONCLUSIVE | Un primer puesto nunca permite observar un jugador duplicado. |

Con límite 10 hay 100 acciones por escenario, sin diferencias de la candidata optimizada. En ambos, los SELECT pasan de 1.055 a 100, las filas devueltas de 1.910 a 955 y las escrituras siguen en 100. El control del ranking difiere 80 veces y el del catálogo 68. Esos recuentos son específicos de estas muestras.

La comparación exige que las lecturas y escrituras totales instrumentadas de la candidata no superen las de la base. Las filas devueltas y las latencias p50/p95 son informativas. La alternativa del ranking trae 5.050 filas con las mismas 100 consultas. Las lecturas físicas, los planes de consulta, el tráfico de red y el costo monetario quedan fuera del ensayo. Volvé a medir con datos representativos antes de estimar impacto.

El clasificador de VerifAudit evalúa una referencia, dos soluciones válidas y un control que debería fallar. Un error de referencia invalida el caso. Un control que sobrevive o una alternativa válida rechazada impide dar por buena la prueba. Los controles integrados se ejecutan como código propio de confianza. El estado del ejecutor aislado se comprueba por separado.

## Incorporar la Mesa de PR

~~~sh
python3 -B -m verifaudit perf --format html \
  --pr fixtures/report_diff/baseline.json fixtures/report_diff/head.json \
  --descriptor fixtures/report_diff/descriptor.json > ejemplo-pr.html
~~~

Este ejemplo devuelve 1 deliberadamente. Con los mismos informes y sin descriptor devuelve 3. Con dos copias lógicas del informe base, usando la misma ruta dos veces y `descriptor-same.json`, devuelve 0. Una ancla incompatible invalida la comparación. Se aplica el orden de prioridad INVALID, REGRESSION, INCONCLUSIVE, NO_REGRESSION. Un resultado local favorable nunca aprueba por sí solo una solicitud de cambios. Los archivos de PR deben ser informes v2 y un descriptor de confianza. Se conservan las comprobaciones de [Mesa de PR](MESA-DE-PR.md).

## Incorporar otra operación propia

~~~sh
python3 -B -m verifaudit.performance.deposits
~~~

El [ejemplo de depósitos](../verifaudit/performance/deposits.py) mide cuatro eventos. La candidata baja de ocho a cuatro SELECT. El control que oculta depósitos vacíos falla en tres eventos. Para adaptarlo usá `from verifaudit.performance.report import assess` con los argumentos del ejemplo. La respuesta incluye `verdict`, `case.audit`, resultados por implementación y el primer fallo. Los ejemplos de filas quedan ocultos por defecto. Para medir solo dos implementaciones, consultá [instrumentación y reintentos](INSTRUMENTACION.md).

Trabajá con eventos acotados, inmutables y anonimizados, funciones de confianza e implementaciones independientes. La API detecta referencias al mismo objeto de función. La independencia semántica de dos funciones diferentes requiere revisión humana. El comando no conecta con aplicaciones ni acepta módulos externos para su ejecución. Los datos del HTML incluido son sintéticos.

## Verificación reproducible

~~~sh
python3 -B -m pytest -q -rs
python3 -B -m verifaudit check fixtures/performance/store-day
python3 -B -m verifaudit audit fixtures/performance/store-day
~~~

El primer comando requiere pytest 9.2.0. El último usa el aislamiento Linux del proyecto y se interpreta por el campo `status`, incluso si el proceso sale con 0. Véase [cierre de caja](STORE-DAY.md). El chequeo de formato y el ensayo de 15 observaciones se pueden ejecutar sin Bubblewrap. Si el entorno no admite aislamiento, la auditoría de candidatos queda pendiente con `no_evaluable` y código de salida 3.

Las pruebas opcionales de interfaz se encuentran en `tests/check_ui.cjs` y `tests/check_layout.cjs`. Cada una detalla sus dependencias de desarrollo y la forma de ejecución. No se necesitan paquetes de Node para generar o abrir el informe.
