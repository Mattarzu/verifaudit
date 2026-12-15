# Verificar evidencia sintética sin ejecutar scanners

El bundle reúne dos artefactos congelados para un mismo sujeto, no reemplaza un audit
de VerifAudit ni demuestra ejecución. El revisor debe obtener la política y el hash
del manifiesto de una fuente independiente del bundle. El hash mostrado por
`assemble` sirve para comparar, no para autoaprobar ni acreditar quién lo generó.

Desde la raíz, en Linux y sin red, probar el fixture sintético:

```sh
fixture=fixtures/evidence_bundle
work=$(mktemp -d)
python -m verifaudit.evidence_bundle assemble --source "$fixture/control" \
  --out "$work/bundle" --policy "$fixture/policy.json"
python -m verifaudit.evidence_bundle verify --bundle "$work/bundle" \
  --policy "$fixture/policy.json" --expect-manifest "$(cat "$fixture/expected-manifest.sha256")"
```

La primera orden devuelve `ASSEMBLED`, no `PASS`. La segunda devuelve JSON
canónico: 0 `PASS` (sin hallazgos **en el fixture y alcance declarado**), 1 `FAIL`
(hallazgos y brechas separados), 2 `INVALID` (no evaluable), 3 `INCONCLUSIVE`
(evidencia insuficiente). Omitir el pin no da un pase.

- Fuente: directorio con sólo `artifacts/agentscan.json` y `artifacts/redwatch.json`.
  Destino: directorio nuevo, publicado por renombre Linux *no replace*. No se modifica
  un destino existente. Se usa staging privado; un sistema sin renombre seguro falla.
- `verifaudit-evidence/v1`: SHA-256 de bytes crudos, tamaños reales, sujeto,
  revisión y esquema por artefacto, y digest de la política.
- `agentscan-frozen/v1`: prueba declarada de evaluación, cobertura,
  AST de reglas por digest, IDs de reglas ejecutadas y códigos/severidad.
  La sola carga de un TOML no deja una evaluación verde.
- `redwatch-coverage-frozen/v1`: ventana declarada y tres familias
  (`execution`, `file`, `network`). Preserva los hallazgos aunque la cobertura sea
  parcial. La cobertura no se infiere del reloj real.
- La política local `verifaudit-evidence-policy/v1` fija revisiones, sujeto,
  ventana, digest e IDs de reglas. Datos del fixture, no telemetría.
- Usar sólo artefactos sintéticos saneados, sin información de hosts. La lectura
  no sigue enlaces dentro del árbol elegido ni vuelve a abrir bytes ya verificados.

## Vista Markdown opcional

Tanto `assemble` como `verify` aceptan `--formato md`. Por ejemplo, después de ensamblar el control:

```sh
python -m verifaudit.evidence_bundle verify --bundle /tmp/fixture-bundle \
  --policy fixtures/evidence_bundle/policy.json \
  --expect-manifest "$(cat fixtures/evidence_bundle/expected-manifest.sha256)" \
  --formato md
```

Esta vista muestra el estado, resumen o huella del manifiesto, y separa hallazgos de brechas. `ASSEMBLED` solo confirma que se armó el bundle, no que se verificó. `--formato json` y la opción omitida producen el mismo JSON; `INVALID` conserva su salida JSON aunque se pida Markdown. Los códigos de salida no cambian.
