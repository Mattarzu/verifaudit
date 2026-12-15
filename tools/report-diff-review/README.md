# Ficha de revisión de diff

Convierte en Markdown un resultado congelado del comparador de VerifAudit
(verifaudit-report-diff-result/v1). Sólo representa el veredicto declarado:
no lee los informes originales, no autentica pins, no recalcula el diff ni
comprueba que algo se haya ejecutado. «Sin regresión observada en el alcance»
no significa «aprobado».

Desde la raíz del repo, con Python 3.11+ y sin dependencias para el renderer:

    python tools/report-diff-review/render.py tools/report-diff-review/fixtures/mixto.json
    python -m unittest discover -s tools/report-diff-review -p 'test_*.py' -v

El ejemplo devuelve 1 y muestra tres regresiones y una brecha de cobertura.
Contrato: 0 NO_REGRESSION, 1 REGRESSION, 2 INVALID declarado, 3 INCONCLUSIVE.
Un archivo local inválido o por encima de los límites devuelve 2 con stdout
vacío y un diagnóstico fijo en stderr (invalid_result o input_limit); eso
no equivale a un resultado upstream INVALID. Límites: 1 MiB, 200 tareas,
4096 filas. No se siguen enlaces. La herramienta sólo abre el archivo local
indicado; no busca evidencia adicional ni usa red o procesos externos.

Para contrastar el formato con el productor, generar un resultado local:

    python -m verifaudit.report_diff fixtures/report_diff/baseline.json fixtures/report_diff/head.json \
      --descriptor fixtures/report_diff/descriptor.json > /ruta/temporal/resultado.json
    python tools/report-diff-review/render.py /ruta/temporal/resultado.json

El productor y el renderer devuelven 1 en este caso; es el veredicto de la
fixture, no un error de ejecución. Revisar independientemente las regresiones y
las brechas aunque el veredicto global ya indique una regresión.

Usá `--con-conteo-por-tarea` para agregar el conteo de regresiones y brechas de cobertura por tarea.
