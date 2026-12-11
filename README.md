# VerifAudit

VerifAudit is an offline, Python 3.11+ tool for reviewing pytest verifiers.
The intended audit uses known-wrong variants that must fail and independently
written correct alternatives that must pass. This draft implements **format
validation only**. It does not run candidates or score verifiers.

```sh
python -m verifaudit check tasks/t01
```

Exit 0 means the task format is valid, not that its solutions or verifier passed.
Exit 2 means invalid or unavailable input. No network, Docker, model calls or
Python dependencies are needed for this command. The development tests use
pytest: `python -m pip install pytest==9.2.0` and `python -m pytest -q`.
GitHub Actions runs the test suite on Python 3.11 and 3.15 without
configured secrets, deployments or self-hosted runners.

## Task layout

```text
tarea.toml       # version = 1, id, and a [paths] table
base/            # initial work tree
referencia/      # one expected solution
tests/           # pytest files
mutantes/        # one directory per known-wrong candidate
alternativas/    # at least two distinct correct-candidate directories
```

Declare each area at its canonical path, for example `tests = "tests"`.
Directories must be nonempty, and symlinks, special files and paths with parent
traversal are rejected. Copying the same files twice does not provide a second
alternative. The format check does not prove that alternatives are correct or
independent. Use trusted synthetic tasks and do not modify them during a check.

## Related work and next steps

[Aethens](https://github.com/beastrog/aethens) already audits false accepts
and false rejects. Its standard workflow uses Docker and it also documents
a local mode. VerifAudit requires correct alternatives in the task format.
The planned Linux runner uses bwrap without Docker and returns `no_evaluable`
if the environment cannot isolate the run. Planned reports distinguish
`verificador_debil`, `verificador_injusto`, `revisar` and
`no_evaluable`. Missing collection, skips, setup failures and timeouts are
not evidence that a candidate passed or that a mutant was killed.

## Running candidates (Linux)

`python -m verifaudit run tasks/t01` emits one JSON line per candidate, with
category, name, status and reason. `--timeout 15` controls the per-candidate
limit in seconds (maximum 300). The runner copies each candidate to a distinct
temporary work directory and invokes `/usr/bin/bwrap` with all namespaces
unshared, an empty environment and a read-only test mount. If the sandbox is
missing or cannot start, every result is `no_evaluable`. Collection or setup
errors, skipped and absent tests, and timeouts are never classified as pass or
as a killed mutant.

This is a local tool for benign synthetic tasks. The tests and their candidates
are not trusted-security certificates, nor an independent attestation against a
deliberately hostile process. Never run production secrets or untrusted code
without an independently reviewed execution environment.

### Audit both sides

`python -m verifaudit audit tasks/t01` runs the isolated candidates and emits
one JSON object with `status` and ordered `findings`. A surviving mutant is
`verificador_debil`, a rejected correct alternative is
`verificador_injusto`, and a failing reference makes the task invalid as
`referencia_falla`. A missing, ambiguous or unevaluable candidate prevents a
healthy verdict. If bubblewrap is unavailable, no task is reported healthy.
The output does not assign a numeric score. Fixtures in
`fixtures/audit_cases/` exercise healthy, weak and biased verifiers.

### Generate an aggregate report

```sh
python -m verifaudit run tasks/ --out informe.json
```

This writes `informe.json` (schema version 1) and `informe.md` to an existing
output directory outside the input tree. Reusing the same output name
replaces both report files. Report mode takes a single task or the immediate
task directories in a collection. Without `--out`, the existing single-task
command still prints one JSON line per candidate.

The score is the percentage of healthy verifiers among fully evaluable
tasks, rounded down to a whole number. A valid task with findings counts
against the score; invalid or incompletely evaluated tasks are excluded
and remain visible in the findings and coverage. An empty denominator is
`null` in JSON and **N/A** in Markdown (not zero). The report describes the
supplied synthetic cases, not the verifier's performance on unseen tasks.
The same inputs and evaluation results yield byte-identical reports.

### Repeticiones y entorno

`audit` y `run` repiten 3 veces por candidato por defecto; cada corrida
usa un directorio temporal nuevo del runner aislado. `--repeticiones 1`
conserva el formato anterior; el rango es de 1 a 5. Los informes agregados
con repeticiones usan esquema 2 y muestran estados por candidato tanto en
JSON como en Markdown. Si difieren entre pass y fail, el candidato es
inestable (causa `entorno`) y la tarea queda no evaluable salvo que algún
resultado estable ya pruebe que la referencia falla. Una corrida no
evaluable impide usar ese candidato como evidencia sana. No hay garantías
de ausencia de flakiness aunque las muestras coincidan.

### Mutantes equivalentes declarados

El manifiesto puede añadir una tabla opcional `[revisar]` con
`mutantes = ["nombre_de_variante"]`. Debe referenciar directorios realmente
presentes en `mutantes/`, sin nombres duplicados. Los resultados evaluables
de esas variantes se etiquetan `revisar`: si sobreviven no debilitan la nota,
y si fallan muestran una inconsistencia que exige revisión. La declaración
no prueba equivalencia y no convierte evidencia inestable o faltante en
un resultado sano. Los demás mutantes se califican igual que antes.
