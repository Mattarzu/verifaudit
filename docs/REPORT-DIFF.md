# Comparar dos informes de VerifAudit sin volver a auditar

Este comando consume informes JSON v2 de VerifAudit que ya existen. No lee el corpus, no ejecuta el runner ni invoca red o procesos. No cambia el comando de auditoría ni vuelve a correr mutantes.

Desde la raíz del repositorio, en Linux:

    python -m verifaudit.report_diff \
      fixtures/report_diff/baseline.json fixtures/report_diff/head.json \
      --descriptor fixtures/report_diff/descriptor.json

El ejemplo sintético devuelve 1: A empeoró y B perdió cobertura. El JSON conserva ambas señales por separado. El mismo baseline a ambos lados con descriptor-same.json devuelve 0. Sin descriptor, entradas válidas no quedan en verde.

## Qué se fija

verifaudit-report-diff/v1 especifica required_tasks y dos brazos, baseline y head. Cada brazo lleva:

| Campo | Contrato |
|---|---|
| source_sha | SHA Git de 40 caracteres hexadecimales en minúscula |
| report_sha256 | SHA-256 de los bytes exactos del archivo JSON |
| corpus_sha256 | Digest del corpus congelado, generado y revisado fuera de este comando |
| config.rubric_sha256 | Digest de la rúbrica; misma convención en ambos brazos |
| config.repetitions / config.timeout_ms | Repeticiones del reporte v2 (2–5) y timeout positivo en milisegundos |

Los dos perfiles (corpus, rúbrica y configuración) deben coincidir. El descriptor es un pin que aporta el revisor, no prueba que un runner haya ejecutado nada ni que los actores o el entorno fueran confiables. No se vuelve a calcular el digest del corpus, no se conecta a Git ni se certifica el SHA declarado. Revisá el descriptor por un canal independiente de los informes.

## Cómo se decide

| Código | Veredicto | Interpretación |
|---:|---|---|
| 2 | INVALID | Formato, duplicado, pin de informe o recuento inválido; entrada inaccesible/no regular o >256 KiB |
| 1 | REGRESSION | Pin válido; una tarea comparable pasó de sana a hallazgos o apareció un riesgo nuevo |
| 3 | INCONCLUSIVE | Falta anclaje, no coinciden las versiones/perfiles o falta cobertura, sin una regresión comparable demostrada |
| 0 | NO_REGRESSION | No se observó deterioro en las tareas exigidas comparables; no certifica salud ni ausencia de hallazgos |

El riesgo se compara por identidad (cause, category, name) y se limita a verificador_debil y verificador_injusto. Una mejora en otra tarea no compensa una regresión. Se distingue un score nulo (sin tareas evaluables) de un score cero. Las filas ajenas a las tareas exigidas no afectan la decisión, pero se validan y cuentan al comprobar la coherencia de cada informe.

Se rechazan enlaces, archivos no regulares, JSON ambiguo y más de 200 tareas por informe. El JSON de salida ordena las observaciones por tarea y código y no incluye detalles de hallazgos, mensajes de candidatos, rutas ni bytes de evidencia.
