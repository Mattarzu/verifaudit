# VerifAudit

VerifAudit is an offline Python 3.11+ tool for auditing pytest verifiers on
trusted synthetic tasks. Known-wrong candidates should fail; independently
written correct alternatives should pass. A passing reference alone does not
establish verifier quality.

~~~sh
python -m verifaudit check tasks/t01
python -m verifaudit run tasks/t01
python -m verifaudit audit tasks/t01
python -m verifaudit audit tasks/t01 --format html > audit.html
python -m verifaudit verify-receipt tasks/t01 report.json
python -m verifaudit receipt-verify report.json --format json
python -m verifaudit receipt-verify report.json --format html > evidence.html
python -m verifaudit receipt-diff baseline.json current.json --format md
python -m verifaudit receipt-bundle fixtures/receipt_bundle/clean --format html
python -m verifaudit session-verify fixtures/session_verify/claude-code-verified.jsonl --format json
python -m verifaudit manifest fixtures/manifest_sample --fecha 2026-12-25 --seed demo
python -m verifaudit verify /path/to/bundle --format json
python -m verifaudit run tasks/ --out /path/to/existing/output/report.json
python -m verifaudit tamper BASE HEAD --repo .
~~~

- `check` validates the task layout without running candidate code. Exit 0
  means format valid; exit 2 means invalid or unavailable input.
- `run` prints one JSON line per candidate. `audit` prints a JSON verdict and
  findings, plus `task_sha256` and `receipt_schema`. `--format json` is the
  default. `--format html` writes a self-contained offline report.
- `run`, `run --out` and `audit` return **3** for `no_evaluable`. They still emit
  the evidence and write a short diagnostic to stderr. This includes a missing
  sandbox, timeouts, unstable trials and missing negative controls. Incomplete
  evidence still triggers 3 when a failed reference takes precedence in the
  verdict (`tarea_invalida`). One incomplete task is enough for a batch to exit
  3, as is an empty collection. A command or I/O error exits 2.
  Exit 0 means the command completed without missing evidence. Inspect the
  verdict separately for findings or invalid tasks. Expected mutant failures
  do not change the exit code. Receipt verification has its own exit codes.
- `audit --tamper-report REPORT.json` optionally attaches a previously generated
  `verifaudit-tamper/v1` report. For example:
  `python -m verifaudit audit tasks/t01 --format html --tamper-report tamper.json`.
  The report must be a regular UTF-8 JSON file of at most 1 MiB; symbolic links,
  parent traversal, duplicate or unknown fields, invalid types, severities and
  contradictory counts are rejected. Invalid input exits 2 with stderr only,
  before auditing the task. With `--format json` the evidence is a new `tamper`
  field; without the option both output formats are unchanged. Tamper evidence
  is supplied by the caller; it does not authenticate refs, alter the audit
  verdict or contribute to `task_sha256`. `verify-receipt` verifies the task
  tree, not the attached evidence. Generate the report separately using
  `verifaudit tamper BASE HEAD --repo . --format json`.
- `verify-receipt` recomputes the task digest offline. Exit 0 means the
  `report.json` matches the current tree; exit 1 means the tree or digest
  changed; exit 2 means invalid input.
- `receipt-verify RECEIPT [RECEIPT ...] [--format json|md|html]` checks one or more saved audit
  receipts without reading the task tree. Each path must be a regular UTF-8
  JSON file of at most 1 MiB; symbolic links, FIFOs, parent traversal,
  duplicate keys, unknown fields and invalid types are rejected. The command
  recomputes `receipt_sha256` as the SHA-256 of canonical JSON
  (`sort_keys=True`, UTF-8, separators `,` and `:`) excluding that field.
  If the receipt declares `receipt_sha256`, it must match. Embedded `tamper`
  metadata is revalidated with the same rules as `--tamper-report`. Status
  and findings must agree with the candidate evidence when `candidates` is
  present. All supplied trial lists in a receipt must have the same length
  (1 to 5). Older rows may omit the list. A stable pass or failure must agree
  with every trial. An unstable result requires both outcomes and no missing
  evidence. A conservative `no_evaluable` remains possible when equivalence
  declarations change. Contradictions cause `trials_mismatch` and exit 1.
  `--format html` shows the declared audit status, receipt integrity, trial
  coverage, missing evidence and blocking test changes. It omits free-form
  details and directory names. An undeclared digest cannot be matched. This
  check does not authenticate the author or inspect the task tree. Use
  `verify-receipt TASK REPORT.json` to compare that tree.
  `--format json` is the default; `--format md` prints a table.
  Output is deterministic and omits wall-clock timestamps and absolute host
  paths. Exit 0 means every receipt is valid and clean; exit 1 means a
  digest or integrity mismatch, or blocking tamper findings; exit 2 means
  unreadable, invalid, symlink or oversized input. Schema:
  `verifaudit-receipt-verify/v1`.
- `receipt-diff BASELINE CURRENT` (or `--before` / `--after`) compares two
  verified receipts. Each input is read once and the comparison uses the
  exact payload that passed verification. It reports newly failing or missing
  candidates, new findings, new or escalated tamper findings, dropped tamper
  evidence, and a changed `task_sha256`. `--format json|md|html` is
  deterministic; HTML is self-contained, offline, and escaped, with no
  scripts or external URLs. Markdown escapes `|` and newlines. Without
  `--fail-on-regression` a completed comparison exits 0 even if regressions
  exist. With `--fail-on-regression`, exit 1 means at least one regression
  and exit 0 means none. Exit 2 means invalid, symlink or oversized input.
  Schema: `verifaudit-receipt-diff/v1`.
- `receipt-bundle DIRECTORY [--format json|md|html]` audits immediate `*.json`
  entries (case-sensitive, no recursion) in UTF-8 filename order, reusing
  `receipt-verify`'s strict reader and verifier. Limits: 128 receipts, 4096
  directory entries, 1 MiB per receipt. The directory and its ancestors must
  not be symlinks; symlink or nonregular JSON entries are invalid. JSON reports
  `verifaudit-receipt-bundle/v1`, `ok`, counts and per-receipt relative names,
  verification status, hashes, declared-digest presence, and blocking count.
  Categories are `valid_clean`, `failed_integrity`, `blocking_tamper` and
  `invalid_input`. Legacy receipts without a declared digest remain valid under
  the existing verifier (not authenticated); digest mismatches and integrity
  inconsistencies take precedence over tamper classification. No receipt
  contents, host paths or wall-clock timestamps are exported; receipt filenames
  should be non-sensitive. Markdown escapes table/control characters; HTML is
  standalone and contains no script or external resources. Exit 0 means a
  nonempty all-clean batch, 1 integrity/tamper failure, 2 invalid input (including
  empty batch, invalid member, unreadable directory or exceeded limits). Invalid
  members appear in the report; invalid directory/limit errors use stderr only.
  Input error takes precedence over integrity failures. This does not authenticate
  producers or provide an atomic snapshot against concurrent writers; use a
  stable directory. No writes, network, or task execution. The new command has
  its own `--help` to preserve legacy CLI help/error bytes.
- `session-verify PATH [--format json|md|html] [--harness auto|claude-code|codex] [--out FILE]`
  audits Claude Code or Codex JSONL session logs offline, without network or a
  model. `PATH` may be one `.jsonl` file or a directory of `.jsonl` files walked
  in relative-path order. Symbolic links, missing paths, `..` traversal and
  unrecoverable malformed JSONL exit 2. The command extracts test runs, file
  edits and assistant claims such as "all tests pass" or "done", then labels
  each claim `verified`, `stale`, `unbacked` or `contradicted`. Test files that
  were skipped, deleted or had assertions removed are reported with the same
  weakening rules as `tamper`. JSON uses schema `verifaudit-session-verify/v1`.
  Markdown escapes table breaks; HTML is offline, escaped, and contains no
  scripts. Exit 0 means every claim is verified and there are no tamper
  findings; exit 1 means a stale, unbacked or contradicted claim, or tamper;
  exit 2 means invalid input.
- `manifest DIRECTORY [--out FILE] [--fecha DATE] [--seed TOKEN]` writes a
  deterministic SHA-256 manifest of every regular file under `DIRECTORY`.
  Paths are relative POSIX names sorted as UTF-8. The JSON is canonical
  (`sort_keys`, compact separators, trailing newline) and never samples the
  clock: `fecha` (`YYYY-MM-DD` or `YYYY-MM-DDTHH:MM:SSZ`) and `seed` appear
  only when supplied. Symbolic links, `..`, special files and oversized trees
  are rejected. `--out` may point inside the directory. It excludes that
  path from hashing and never replaces a file. Only an identical, single-link
  regular file is accepted on repeat runs. New files require Linux
  `O_TMPFILE` and `/proc/self/fd`. The 1 MiB limit includes the final newline
  and also applies to stdout. Schema: `verifaudit-manifest/v1`. Exit 0 on
  success; exit 2 on invalid input. See [MANIFEST.md](docs/MANIFEST.md).
- `verify DIRECTORY [--manifest FILE] [--format json|md|html]` checks the
  directory against a manifest offline. The default manifest is
  `DIRECTORY/manifest.json`. The walk does not follow symbolic links outside
  or inside the bundle root. Exit 0 means every listed file matches; exit 1
  means an altered, missing or unexpected file; exit 2 means invalid input
  (unreadable path, symlink, `..`, malformed manifest or invalid hash).
  `--format json` is the default. Markdown escapes table breaks; HTML is
  self-contained, escaped, and contains no scripts or external URLs. Schema:
  `verifaudit-verify/v1`. Findings are ordered by kind and path and omit host
  absolute paths.
- `run --out` writes JSON and Markdown reports outside the input tree. Use an
  existing output directory and unused output names to preserve older reports.
- `tamper BASE HEAD` compares two git refs and reports weakened tests without
  executing the audited code. `--format json` is the default; `--format markdown`
  prints a table. `--repo` defaults to `.`. Exit 0 means no blocking findings
  (warnings are allowed), exit 1 means at least one blocking finding, and exit 2
  means invalid arguments or refs. Blocking rules cover exact assertions replaced
  by generic truth or removed, deleted or disabled tests, pytest selection that
  collects fewer tests, and new `except` handlers that swallow errors. A changed
  expected value is reported only as a warning.

Format validation has no third-party dependencies. Candidate execution uses a
local Linux sandbox, not a model, Docker or a remote runner. See requirements
below. Development: install `pytest==9.2.0` in the test environment; run
`python -m pytest -q`. GitHub Actions is configured for Python 3.11 and 3.15.


### Git cross-check for session receipts

```sh
python -m verifaudit session-verify session.jsonl --git-repo project --format json
python -m verifaudit session-verify session.jsonl --git-repo project --format md
python -m verifaudit session-verify session.jsonl --git-repo project --format html
```

This optional mode reads a **stable, ordinary SHA-1 Git repository root** and
cross-checks HEAD, index entries and current raw file contents (read-only Git
plumbing equivalent to a conservative status/diff). Staged, unstaged and
nonignored untracked paths appear as sorted relative paths in
`git_crosscheck.dirty`, with separate index/worktree classifications.
All changes (including configuration or documentation) conservatively
invalidate previously `verified` claims to `stale`: Git alone cannot prove
the date of the edits, nor that HEAD or a clean checkout matches the files
that a session's logged test run actually used. No tests are run in the
examined repository; no PASS is an independently reproduced test receipt.

For test paths, the existing static tamper analyzer and session heuristics
compare HEAD to changed index/worktree versions, including newly added and
deleted tests. Findings in `git_crosscheck.tamper_findings` are metadata
only (path, version, line, rule, severity). The summary tamper count includes
Git findings, while `tamper_events` remains the original JSONL evidence.
Git source contents are not included in the cross-check. JSON, Markdown and
HTML reports are deterministic and Git markup is escaped. Relative filenames
may be visible, so audit only directories whose names may be disclosed.

Git is invoked with a sanitized environment, optional index locks disabled,
no hooks, no fsmonitor, no filter execution, no external diff/textconv, no
lazy fetching or allowed network transports. The implementation fails closed
on nonregular files, root/ancestor/internal symlinks, external `.git` files,
linked/common Git directories, alternate object stores, partial or unsupported
repository features, unmerged indexes, gitlinks, unsafe config includes/filters,
invalid UTF-8 test contents and bounds exceeded. Limits: 32,768 paths, 100,000
Git metadata entries, 16 MiB per regular file, 1 MiB per analyzed test blob,
256 MiB aggregate read and 8 MiB command output; Git command timeout 10 s,
inspection budget 60 s. Raw hashes may mark clean-filter/line-ending changes
dirty; no normalization is used. Concurrent mutation is not an atomic
snapshot; HEAD/index/untracked set are checked again, and file identity is
checked during reads. Supply quiescent repositories. Ignored untracked files
and commits before HEAD are not examined.

Exit 0 means a clean inspected tree and all existing session checks pass;
exit 1 means dirtiness, tamper, or a session problem; exit 2 means invalid or
unsupported input (stderr only). With `--out`, Git mode only writes a **new**
file outside the examined repository. No-flag output and help remain unchanged;
run `session-verify --git-repo . --help` for the extended options.

## Diagnose an SQLite change

Run `python -m verifaudit perf --format html > diagnostic.html` and open the
local report. Inspect repeated SELECT statements, returned rows, writes,
latency and the first incorrect result. The default scenarios are synthetic.
Try `--variant faulty` to reproduce a regression. An undetected negative
control prevents a passing verdict. Add `--pr BASE HEAD --descriptor FILE`
to include an independent comparison of frozen PR reports.

See [Performance experiments and exit codes](docs/PERFORMANCE.md) and
[custom SQLite instrumentation](docs/INSTRUMENTACION.md).
Use the [connection profiler](docs/PROFILER.md) on a dedicated Python SQLite
connection to count repeated statements in an existing application and compare
two versions of the same operation. Its summary omits SQL text and row values.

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
The JSON receipt hashes `tarea.toml`, `base/`, `referencia/`, `tests/`,
`mutantes/` and `alternativas/` with a canonical SHA-256 over sorted POSIX
paths and exact file bytes. Save that JSON and later run
`python -m verifaudit verify-receipt tasks/t01 report.json` to confirm the
task tree is unchanged. `python -m verifaudit audit tasks/t01 --format html`
renders the same verdict, digest, reference summary, mutant and alternative
counts, and findings as a local HTML document.

### Generate an aggregate report

```sh
python -m verifaudit run tasks/ --out informe.json
```

This writes `informe.json` (schema 2 by default) and `informe.md` to an existing
output directory outside the input tree. Reusing the same output name
replaces both report files. Report mode takes a single task or the immediate
task directories in a collection. Without `--out`, the existing single-task
command still prints one JSON line per candidate.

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
