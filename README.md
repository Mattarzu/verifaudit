# VerifAudit

VerifAudit is an offline Python 3.11+ tool for auditing pytest verifiers on
trusted synthetic tasks. Known-wrong candidates should fail; independently
written correct alternatives should pass. A passing reference alone does not
establish verifier quality.

~~~sh
python -m verifaudit check tasks/t01
python -m verifaudit run tasks/t01
python -m verifaudit audit tasks/t01
python -m verifaudit run tasks/ --out /path/to/existing/output/report.json
~~~

- `check` validates the task layout without running candidate code. Exit 0
  means format valid; exit 2 means invalid or unavailable input.
- `audit` emits one JSON verdict with findings. Exit 0 means the verdict was
  emitted; read `status` to see what the audit found.
- `run` emits one JSON line per candidate. With `--out`, it writes aggregate
  JSON and Markdown reports instead. Exit 0 means results were emitted or
  written, not that the verifier was healthy. Use an existing output directory
  outside the input tree and unused names to preserve older reports.

Format validation has no third-party dependencies. Candidate execution uses a
local Linux sandbox, not a model, Docker or a remote runner. See requirements
below. Development: install `pytest==9.2.0` in the test environment; run
`python -m pytest -q`. GitHub Actions is configured for Python 3.11 and 3.15.

## Review a test change before merging

Did the new test catch the reported bug without rejecting a correct alternative?
For a fast offline walkthrough, use the included before/after reports:

~~~sh
python -m verifaudit.review_packet fixtures/report_diff/baseline.json fixtures/report_diff/head.json --descriptor fixtures/report_diff/descriptor.json --formato html > mesa.html
~~~

The example exits **1** by design. Open the generated HTML to inspect the new
risk and the loss of coverage separately. No browser data is uploaded; the
comparison consumes reports rather than executing candidate code. Use
`--formato md` for review notes or `--formato json` for automation.
No regression in the pinned scope is not merge approval.

- [Mesa de PR: workflow, exit codes and provenance limits](docs/MESA-DE-PR.md)
- [A green PR that misses the packing bug: replay the paired case](fixtures/pr-review/carton-counting/README.md)
- [Offline evidence viewer for aggregate reports](examples/mesa-de-evidencia.html)
- [Example repository instructions for Codex review](docs/Codex-review-example/AGENTS.md)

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
VerifAudit ships a Linux Bubblewrap runner and reports `no_evaluable` when
there is insufficient evidence. It distinguishes weak or unfair verifiers
from invalid tasks and declared equivalents requiring review.

## Running candidates (Linux)

`python -m verifaudit run tasks/t01` emits one JSON line per candidate, with
category, name, status and reason. `--timeout 15` controls the per-candidate
limit in seconds (maximum 300). The runner copies each candidate to a distinct
temporary work directory and invokes `/usr/bin/bwrap` with all namespaces
unshared, an empty environment and a read-only test mount. If the sandbox is
missing or cannot start, every result is `no_evaluable`. Collection or setup
errors, skipped and absent tests, and timeouts are never classified as pass or
as a killed mutant.

Candidate execution needs working `/usr/bin/bwrap` and pytest available to the
sandbox's system Python. A passing pure unit suite with sandbox tests skipped
does not validate isolation.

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

This writes `informe.json` (schema version 2, with three repetitions per
candidate by default) and `informe.md` to an existing output directory
outside the input tree. Add `--repeticiones 1` for legacy schema version 1.
Reusing the same output name replaces both report files. Report mode takes
a single task or the immediate task directories in a collection. Without
`--out`, the single-task command prints one JSON line per candidate.

The score is the percentage of healthy verifiers among fully evaluable
tasks, rounded down to a whole number. A valid task with findings counts
against the score; invalid or incompletely evaluated tasks are excluded
and remain visible in the findings and coverage. Starting with the RQ-0089
revision, a task cannot enter that denominator without at least one stable,
non-equivalent negative control. An accepted negative control counts as
evaluable and indicates a weak verifier. A declared equivalent still appears
in the findings but does not satisfy the requirement, whether it passes or
fails. Re-run older reports with the same revision before comparing scores. An empty denominator is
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
