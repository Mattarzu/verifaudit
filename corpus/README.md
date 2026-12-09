# Synthetic verifier corpus

Ten standalone, original tasks with no external data. Each task has one reference,
two differently implemented correct alternatives and one deliberately incorrect
candidate. `esperado.json` lists expected verdicts and exact finding identities;
it does not contain audit scores or runtime details. The initial example
`tasks/t01` is not part of this corpus.

| Task | Contract | What the verifier shows |
| --- | --- | --- |
| `t02_discount_boundary` | Nonnegative integer quantities get a 10% discount from 5 inclusive, otherwise 0%. | Weak: it tests 4 and 6 but misses 5. |
| `t03_caption_limit` | Return the prefix of a string at a nonnegative length limit. | Weak: no positive, truncating case distinguishes a prefix from a suffix. |
| `t04_tag_order` | Return each distinct input tag exactly once, in any order. | Unfair: it rejects sorted output despite correct membership. |
| `t05_slot_overlap` | Return the shared duration of two half-open integer intervals with ordered endpoints. | Healthy on these candidates: touching, disjoint and empty intervals contribute zero. |
| `t06_stock_counts` | Count nonnegative integer stock readings, excluding missing values (`None`) but counting measured zeroes. | Healthy on these candidates: the omitted-zero variant fails. |
| `t07_batching` | Split a list into ordered groups of positive size, retaining any incomplete final group. | Healthy on these candidates: the variant that drops the remainder fails. |
| `t08_minute_rounding` | Round nonnegative minutes up to the nearest quarter hour. | Weak: all tested durations are already multiples of fifteen. |
| `t09_group_totals` | Sum the values for each key; output mapping order is immaterial. | Unfair: it imposes insertion order on a correct mapping. |
| `t10_limit_value` | Clamp an integer to the closed interval between ordered endpoints. | Healthy on these candidates: the missing lower clamp fails. |
| `t11_first_active` | Return the first enabled label in input order, or `None`. | Healthy on these candidates: a last-match implementation fails. |

The ten baseline tasks are supplemented by an eleventh,
`t12_labels_review`, that covers an equivalent loop declared for review and
a separate wrong variant that drops the last label. It stays healthy with a
non-penalizing `revisar` finding.

From the repository root:

```sh
python -m pytest -q tests/test_corpus.py
python -m verifaudit audit tasks/t02_discount_boundary
```

An audit requires Bubblewrap and pytest in the sandbox's system Python.
A healthy verdict means the verifier handled the variants in that task; it is
not proof of correctness for arbitrary candidates.
