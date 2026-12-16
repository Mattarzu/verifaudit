# A green packing PR can still be wrong

This fictional PR counts shipping cartons for non-negative integer units and a
positive integer capacity. Thirteen units at twelve per carton need two
cartons. Invalid inputs are not part of this fixture's contract.

Both task trees use the ID `carton-counting` and the same candidate bytes.
`before` tests 0, 24 and 26 units, and insists the function call `divmod`.
It misses the remainder-of-one bug and rejects two correct implementations for
not using that helper. `after` removes the helper assertion and tests one
leftover unit, one unit in total and integers beyond float precision.

| Check | Reference | Wrong: discards one | Correct: integer ceiling | Correct: partition last |
| --- | --- | --- | --- | --- |
| Before | Pass | Pass (false accept) | Fail (false reject) | Fail (false reject) |
| After | Pass | Fail | Pass | Pass |

## Replay

From the repository root, with Python and pytest available:

~~~sh
(cd fixtures/pr-review/carton-counting && sha256sum -c SHA256SUMS)
python -B fixtures/pr-review/carton-counting/verify_pure.py
~~~

The pure script tests the eight outcomes in independent subprocesses, including
whether failures come from the intended assertions. It is for these trusted
synthetic files only, not a test of isolation.

For native reports, use the standard Bubblewrap environment documented in the
repository README. Run from the repository root:

~~~sh
out="$(mktemp -d)"
python -B -m verifaudit run fixtures/pr-review/carton-counting/before --out "$out/before.json"
python -B -m verifaudit run fixtures/pr-review/carton-counting/after --out "$out/after.json"
~~~

With a working sandbox, both reports should name the same task. The before
report should show `hallazgos`: one `verificador_debil` and two
`verificador_injusto` findings. The after report should be `sana`. If
Bubblewrap or sandbox pytest cannot start, the result is `no_evaluable`, not
a failure of the task or proof of a healthy verifier. The aggregate score is
null when there are no evaluable tasks.

This is a hand-authored demo of both failure modes, not a blind benchmark or
evidence about typical PRs. The alternatives are intentionally different, not
independently sourced.
