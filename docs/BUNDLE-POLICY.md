# Evaluar un bundle de evidencia contra una política declarativa

`python -m verifaudit.bundle_policy` comprueba, sin red y sin escribir, un
bundle local (JSON o directorio con `bundle.json`) contra un pack de política
JSON o TOML. No modifica el CLI histórico `python -m verifaudit`.

```sh
python -m verifaudit.bundle_policy fixtures/bundle_policy/compliant \
  --policy fixtures/bundle_policy/policy.json \
  --as-of 2026-12-25T00:00:00Z \
  --format json
```

`--as-of` es obligatorio y fija la frescura; no se consulta el reloj.
`--format json` (por defecto) y `--format markdown` son deterministas.

Comprueba artefactos y campos obligatorios, versiones de esquema permitidas,
antigüedad máxima, presencia y formato SHA-256, y coincidencia del digest.
Cada regla tiene severidad `error` o `warn`. Solo se leen archivos regulares:
se rechazan enlaces simbólicos, FIFO, `..` y tamaños fuera de límite
(política 64 KiB, bundle o artefacto 1 MiB).

Salida: `0` política satisfecha (los `warn` no fallan), `1` hay violaciones
`error`, `2` entrada, argumentos, symlink o tamaño inválidos. Los informes no
incluyen secretos, tokens ni rutas absolutas del host.

La biblioteca importable es `verifaudit.bundle_policy`:
`evaluate_bundle(bundle, policy, as_of)` y `render_report(result, format)`.
