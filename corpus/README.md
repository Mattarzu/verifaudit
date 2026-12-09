# Synthetic verifier corpus

Six standalone, original tasks with no external data. Each task has one reference,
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

From the repository root:

```sh
python -m pytest -q tests/test_corpus.py
python -m verifaudit audit tasks/t02_discount_boundary
```

An audit requires Bubblewrap and pytest in the sandbox's system Python.
A healthy verdict means the verifier handled the variants in that task; it is
not proof of correctness for arbitrary candidates.
