# A return one minute before opening

A fictional store starts each business day at 04:00:00 local time. A return
at 03:59 on December 15, 2026 belongs to December 14. A register that copies
the calendar date would assign it to December 15. A test that copies the
register's assumption would approve the same mistake.

The contract accepts valid store-local timestamps in `YYYY-MM-DDTHH:MM:SS`
format for which a previous date exists. It returns a Gregorian date in
`YYYY-MM-DD` format. The store has already resolved the local clock time.
The example excludes timezone conversion, offsets, malformed input and
ambiguities around daylight saving time.

## Replay 15 synthetic observations

From the repository root, run the standard-library demo on Python 3.11+.

~~~sh
python -B -m verifaudit.store_day
~~~

The same report is available as a dictionary via
`from verifaudit.store_day import evaluate` and `evaluate()`. The replay has
no file input, network dependency or candidate execution. Each row includes
a local timestamp, a manually specified expected date, a synthetic observed
date and the two decisions. Independent control labels let the demo count
both kinds of mistakes even if the answer key is changed.

The weak check accepts today's date or yesterday's. It never asks *which*
of those dates applies to this return. The stricter check compares the
observed date with the written example for that exact timestamp.

| Return time | Expected | Observed | Weak | Strict |
| --- | --- | --- | --- | --- |
| 2026-12-15 03:59:00 | Dec 14 | Dec 15 | Accept | Reject |
| 2026-12-15 04:00:00 | Dec 15 | Dec 14 | Accept | Reject |
| 2026-12-15 04:00:01 | Dec 15 | Dec 15 | Accept | Accept |
| 2024-03-01 03:59:00 | Feb 29 | Mar 1 | Accept | Reject |

All five valid controls pass both checks. The weak check accepts all ten
chosen errors. The stricter check accepts none of those errors and rejects
none of the valid controls. These are counts of handpicked observations.
They cannot estimate error rates in production or certify the sandbox.

## Audit six programs in isolation

The [store-day task](../fixtures/performance/store-day/) uses the same 15
handwritten timestamp/date pairs as its pytest assertions. A repository
test compares the tables without loading any candidate. The reference
implements the 04:00 rule. Two alternatives shift the clock by four hours
or use the calendar ordinal. Three deliberately faulty programs reproduce
the error types used in the replay.

| Mutant | Fault | Example that exposes it | Replay errors |
| --- | --- | --- | ---: |
| `civil-day` | Always uses the calendar date | 03:59 on December 15 | 4 |
| `inclusive-end` | Counts exactly 04:00 as yesterday | 04:00 on December 15 | 3 |
| `month-clamp` | Stops at day 1 when subtracting a day | Before opening on March 1 of a leap year | 3 |

The last column assigns a single source to each synthetic error. A mutant
can fail more than one assertion, and different mutants can fail the same
assertion. The audit counts programs and has its own verdict. Only the
stricter verifier is installed in the task.

~~~sh
python -B -m verifaudit check fixtures/performance/store-day
python -B -m verifaudit audit fixtures/performance/store-day
~~~

The first command validates layout only. The second uses the
[standard Linux sandbox](../README.md#running-candidates-linux).
With working Bubblewrap and sandbox pytest, the expected status is
`sana` when the reference and both alternatives pass and all three mutants
fail. Read the JSON status even when the command exits successfully.
If isolation is unavailable, expect `no_evaluable` and exit code 3. Keep candidate code
inside the runner. The replay cannot replace that evidence.
