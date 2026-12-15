# Revisión offline de contadores de un harness

```sh
python tools/harness-token-review/review.py tools/harness-token-review/fixtures/opencode.json
```

El manifiesto `harness-token-review-input/v1` admite únicamente proyecciones
de contadores fabricadas, con `source`, `source_profile` opcional,
`coverage` y hasta 500 registros en 256 KiB de JSON UTF-8 cerrado.
Cada registro usa `id` sintético y `ordinal` ordenable. Los IDs contienen
solo minúsculas ASCII, dígitos, guion o guion bajo. No se lee un export
crudo ni se admiten texto, campos extra, rutas, archivos enlazados ni
identificadores de sesiones. Los contadores son enteros no negativos
de hasta 2⁶³−1 o `null`; `UNKNOWN` no equivale a cero.

- **OpenCode:** `source=opencode`, perfil `opencode-message-usage/v1`.
  `usage` contiene `input/output/reasoning/cache.read/cache.write`.
  Un mensaje puede agrupar varias llamadas. Solo se normaliza el input
  si se declara y aporta evidencia de cache disjunta y completa:
  `fresh-disjoint-complete` suma lectura y escritura al input fresco;
  `inclusive-disjoint-complete` conserva el input declarado e invalida
  la conciliación si las partes de caché lo superan.
- **Codex:** `source=codex`, perfil `codex-rollout-counts/v1`.
  `usage` contiene `last_token_usage` y `total_token_usage`, cada uno
  con `input_tokens`, `output_tokens`, `cached_input_tokens`,
  `reasoning_output_tokens` y `total_tokens`, o `null` si no se registró.
  Los últimos usos se imprimen por observación. Solo se muestra el
  acumulado de la última observación inequívoca, sin sumas ni deltas.
- **Partición medida:** si y solo si ya hay una medición del request
  serializado, el registro puede llevar `usage_call_id` y `attribution`
  ligados por el mismo `call_id`. El perfil permitido
  `synthetic-request-partition/v1` declara una partición medida con
  método fijado por el extractor, no un tokenizer en esta herramienta.
  `system` y `tools` son instrucciones y definiciones; `history`
  incorpora contexto reenviado, incluidas respuestas previas de tools;
  `input_new` es contenido nuevo y `output` no suma razonamiento otra vez.
  Se puede conciliar la suma con `input_total`, sin repartir residual.
  El prefijo fijo solo suma system y tools medidos, una vez por llamada.
  Una sesión parcial conserva el subtotal observado, no un total imputado.

Salida Markdown determinista, ordenada por ordinal e ID. Devuelve 0
(OK), 1 (FAIL: evidencia contradictoria), 2 (INVALID: entrada no admitida,
sin tabla) o 3 (UNKNOWN: cobertura o evidencia insuficiente).
INVALID > FAIL > UNKNOWN > OK. Informa tokens, no dinero, ahorro,
causalidad ni comparación entre harnesses.
