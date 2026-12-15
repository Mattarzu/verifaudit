"""Offline report for closed synthetic projections of harness token counters."""

from __future__ import annotations

import argparse
import json
import os
import re
import stat
from collections import defaultdict
from pathlib import Path

SCHEMA = "harness-token-review-input/v1"
PROFILES = {"opencode": "opencode-message-usage/v1", "codex": "codex-rollout-counts/v1"}
PARTITION = "synthetic-request-partition/v1"
CACHE = {None, "inclusive-disjoint-complete", "fresh-disjoint-complete"}
LIMIT = 256 * 1024
MAX_RECORDS = 500
MAX_COUNTER = 2**63 - 1
ID = re.compile(r"[a-z0-9][a-z0-9_-]{0,63}")
CATEGORIES = ("system", "tools", "history", "input_new")
CODEX = (
    "input_tokens",
    "output_tokens",
    "cached_input_tokens",
    "reasoning_output_tokens",
    "total_tokens",
)
EXIT = {"OK": 0, "FAIL": 1, "INVALID": 2, "UNKNOWN": 3}


class Invalid(ValueError):
    """A fixed, non-data diagnostic."""


class Parser(argparse.ArgumentParser):
    def error(self, message):
        raise Invalid("invalid_arguments")


def closed(obj, required, optional=()):
    keys = set(required)
    if not isinstance(obj, dict) or not keys <= obj.keys() <= keys | set(optional):
        raise Invalid("invalid_shape")
    return obj


def ident(value):
    if not isinstance(value, str) or not ID.fullmatch(value):
        raise Invalid("invalid_id")


def count(value):
    if value is not None and (type(value) is not int or not 0 <= value <= MAX_COUNTER):
        raise Invalid("invalid_counter")


def unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise Invalid("duplicate_key")
        result[key] = value
    return result


def no_constant(_value):
    raise Invalid("invalid_json")


def read_manifest(path: Path):
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
        with os.fdopen(fd, "rb") as stream:
            info = os.fstat(stream.fileno())
            if not stat.S_ISREG(info.st_mode):
                raise Invalid("not_regular")
            if info.st_size > LIMIT:
                raise Invalid("size_limit")
            raw = stream.read(LIMIT + 1)
    except (AttributeError, OSError):
        raise Invalid("file_unavailable") from None
    if len(raw) > LIMIT:
        raise Invalid("size_limit")
    try:
        return json.loads(
            raw.decode("utf-8"), object_pairs_hook=unique, parse_constant=no_constant
        )
    except Invalid:
        raise
    except (ValueError, RecursionError):
        raise Invalid("invalid_json") from None


def parse_usage(source, usage):
    if source == "opencode":
        closed(usage, ("input", "output", "reasoning", "cache"), ("cache_semantics",))
        closed(usage["cache"], ("read", "write"))
        for value in (
            usage["input"],
            usage["output"],
            usage["reasoning"],
            *usage["cache"].values(),
        ):
            count(value)
        semantics = usage.get("cache_semantics")
        if semantics is not None and (
            not isinstance(semantics, str) or semantics not in CACHE
        ):
            raise Invalid("invalid_cache_semantics")
    else:
        closed(usage, ("last_token_usage", "total_token_usage"))
        for counters in usage.values():
            if counters is not None:
                for value in closed(counters, CODEX).values():
                    count(value)


def parse(doc):
    closed(doc, ("schema", "source", "coverage", "records"), ("source_profile",))
    source, profile = doc["source"], doc.get("source_profile")
    if doc["schema"] != SCHEMA or not isinstance(source, str) or source not in PROFILES:
        raise Invalid("invalid_schema")
    if profile is not None and profile != PROFILES[source]:
        raise Invalid("invalid_source_profile")
    if doc["coverage"] not in ("complete", "partial") or not isinstance(
        doc["records"], list
    ):
        raise Invalid("invalid_manifest")
    if len(doc["records"]) > MAX_RECORDS:
        raise Invalid("record_limit")

    for row in doc["records"]:
        closed(row, ("id", "ordinal", "usage"), ("usage_call_id", "attribution"))
        ident(row["id"])
        count(row["ordinal"])
        if row["ordinal"] is None:
            raise Invalid("invalid_ordinal")
        if row.get("usage_call_id") is not None:
            ident(row["usage_call_id"])
        parse_usage(source, row["usage"])
        attribution = row.get("attribution")
        if attribution is not None:
            closed(
                attribution,
                (
                    "call_id",
                    "measurement_profile",
                    "input_total",
                    *CATEGORIES,
                    "output",
                ),
            )
            ident(attribution["call_id"])
            if attribution["measurement_profile"] not in (None, PARTITION):
                raise Invalid("invalid_measurement_profile")
            for key in ("input_total", *CATEGORIES, "output"):
                count(attribution[key])
    return doc


def native_counts(source, profile, usage):
    if source == "codex":
        obs = usage["last_token_usage"]
        return (
            obs.get("input_tokens")
            if obs is not None and profile is not None
            else None,
            obs.get("output_tokens")
            if obs is not None and profile is not None
            else None,
            False,
        )
    given = usage["input"]
    reads, writes = usage["cache"]["read"], usage["cache"]["write"]
    semantics = usage.get("cache_semantics")
    if profile is None or semantics is None or None in (given, reads, writes):
        return None, usage["output"], False
    if semantics == "fresh-disjoint-complete":
        return given + reads + writes, usage["output"], False
    return given, usage["output"], reads + writes > given


def inspect_row(source, profile, row):
    native_input, native_output, native_conflict = native_counts(
        source, profile, row["usage"]
    )
    if native_conflict:
        return "FAIL", "native_cache_conflict", None, None
    a = row.get("attribution")
    if a is None or a["measurement_profile"] is None:
        return "UNKNOWN", "attribution_unavailable", None, native_input
    if row.get("usage_call_id") is None:
        return "UNKNOWN", "call_identity_unavailable", None, native_input
    if row["usage_call_id"] != a["call_id"]:
        return "FAIL", "call_binding_mismatch", None, native_input
    buckets = [a[key] for key in CATEGORIES]
    if (
        None not in buckets
        and a["input_total"] is not None
        and sum(buckets) != a["input_total"]
    ):
        return "FAIL", "input_partition_mismatch", a, native_input
    if any(
        measured is not None and native is not None and measured != native
        for measured, native in (
            (a["input_total"], native_input),
            (a["output"], native_output),
        )
    ):
        return "FAIL", "native_attribution_mismatch", a, native_input
    if None in (*buckets, a["input_total"], a["output"], native_input, native_output):
        return "UNKNOWN", "incomplete_measurement", a, native_input
    return "OK", "reconciled", a, native_input


def number(value):
    return "UNKNOWN" if value is None else str(value)


def native_line(source, row, normalized):
    usage = row["usage"]
    if source == "opencode":
        return (
            f"- {row['id']}: input nativo {number(usage['input'])}, input total {number(normalized)}, "
            f"output {number(usage['output'])}, razonamiento {number(usage['reasoning'])}, "
            f"caché lectura {number(usage['cache']['read'])}, escritura {number(usage['cache']['write'])}."
        )
    return f"- {row['id']}, último uso: {counter_line(usage['last_token_usage'])}."


def counter_line(counters):
    if counters is None:
        return "UNKNOWN"
    return ", ".join(f"{key}={number(counters[key])}" for key in CODEX)


def build(doc):
    source, profile = doc["source"], doc.get("source_profile")
    # Sort by the supplied logical order, not by the physical array order.
    groups = defaultdict(list)
    for row in sorted(doc["records"], key=lambda r: (r["ordinal"], r["id"])):
        groups[row["id"]].append(row)
    by_call = defaultdict(list)
    rendered = []
    for rows in groups.values():
        first = rows[0]
        signature = {key: val for key, val in first.items() if key != "ordinal"}
        if any(
            {key: val for key, val in row.items() if key != "ordinal"} != signature
            for row in rows[1:]
        ):
            rendered.append((first, "FAIL", "evidence_id_conflict", None, None))
            continue
        status, reason, a, normalized = inspect_row(source, profile, first)
        if a is not None:
            by_call[a["call_id"]].append(a)
        rendered.append((first, status, reason, a, normalized))

    conflicting_calls = {
        key for key, rows in by_call.items() if any(row != rows[0] for row in rows[1:])
    }
    unit = "assistant_message" if source == "opencode" else "observation"
    table = [
        "| Evidencia | Unidad | Cobertura | System | Tools | Historial | Input nuevo | Output | Diagnóstico |",
        "| --- | --- | --- | ---: | ---: | ---: | ---: | ---: | --- |",
    ]
    native = []
    observed = {}
    statuses = set()
    for row, status, reason, a, normalized in rendered:
        if a is not None and a["call_id"] in conflicting_calls:
            status, reason, a = "FAIL", "call_attribution_conflict", None
        statuses.add(status)
        measured = [
            number(a.get(key) if a else None) for key in (*CATEGORIES, "output")
        ]
        coverage = "complete" if status == "OK" else "partial"
        table.append(
            f"| {row['id']} | {unit} | {coverage} | "
            + " | ".join(measured)
            + f" | {reason} |"
        )
        if reason != "evidence_id_conflict":
            native.append(native_line(source, row, normalized))
        if (
            status != "FAIL"
            and a
            and a["system"] is not None
            and a["tools"] is not None
        ):
            observed[a["call_id"]] = a["system"] + a["tools"]

    if source == "codex":
        last_ordinal = max((row[0]["ordinal"] for row in rendered), default=None)
        # Tied or contradictory latest observations cannot establish a final snapshot.
        last = [row for row in rendered if row[0]["ordinal"] == last_ordinal]
        totals = None
        if len(last) == 1 and last[0][2] != "evidence_id_conflict":
            totals = last[0][0]["usage"]["total_token_usage"]
        native.append(f"- Acumulado final observado: {counter_line(totals)}.")

    full = bool(rendered) and doc["coverage"] == "complete" and statuses == {"OK"}
    overall = "FAIL" if "FAIL" in statuses else ("OK" if full else "UNKNOWN")
    subtotal = sum(observed.values()) if observed else None
    lines = [
        f"# Harness token review: {overall}",
        "",
        f"Cobertura declarada: {doc['coverage']}.",
        "",
        *table,
        "",
    ]
    lines.extend(
        [
            "## Contadores nativos",
            "",
            *native,
            "",
            f"Prefijo fijo observado: {number(subtotal)} tokens.",
            f"Llamadas con prefijo medido: {len(observed)}.",
            f"Prefijo fijo de la sesión: {number(subtotal if full else None)} tokens.",
        ]
    )
    return overall, "\n".join(lines) + "\n"


def main(argv=None):
    parser = Parser(description=__doc__, allow_abbrev=False)
    parser.add_argument("manifest", type=Path)
    try:
        args = parser.parse_args(argv)
        status, report = build(parse(read_manifest(args.manifest)))
    except Invalid as exc:
        status, report = "INVALID", f"# Harness token review: INVALID\n\n{exc}\n"
    print(report, end="")
    return EXIT[status]


if __name__ == "__main__":
    raise SystemExit(main())
