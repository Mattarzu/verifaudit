# Informe de muestra de VerifAudit

Desde la raíz, con Python 3.11+ en Linux:

    python3 tools/informe-servicio/generar.py tools/informe-servicio/fixtures/report.json
    python3 -m unittest discover -s tools/informe-servicio -p 'test_*.py' -v

Convierte un informe v1 o v2 existente (JSON UTF-8, archivo regular de hasta 1 MiB) a Markdown. No ejecuta VerifAudit ni los casos, no lee archivos referenciados en el JSON y no usa la red. Es una muestra, no una certificación. Si no hubo evaluables, muestra N/A y conserva la cobertura faltante. El SHA-256 identifica los bytes recibidos; no autentica el informe. Códigos: 0 con Markdown en stdout, 2 sin stdout si la entrada es inválida.

Los dos fixtures report reproducen los golden del repositorio. El tercero es un agregado de tres casos públicos de HumanEval generado sin sandbox disponible: documenta la falta de cobertura, no un resultado aprobado.

Usá `--con-resumen-hallazgos` para agregar conteos por categoría y causa de los hallazgos informados, sin cambiar el informe por defecto.
