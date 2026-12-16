"""Compare two frozen reports without importing the audit or runner."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import stat
from dataclasses import dataclass
from pathlib import Path

LIMIT = 256 * 1024
MAX_TASKS = 200
STATES = ("sana", "hallazgos", "no_evaluable", "tarea_invalida")
EVALUABLE = {"sana", "hallazgos"}
RISK = {"verificador_debil", "verificador_injusto"}
CAUSES = RISK | {"referencia_falla", "entorno", "no_evaluable", "revisar", "formato_invalido"}
CATEGORY = {"referencia", "mutantes", "alternativas"}
TRIAL = {"pass", "fail", "no_evaluable"}
CODES = {"INVALID": 2, "REGRESSION": 1, "INCONCLUSIVE": 3, "NO_REGRESSION": 0}


class Invalid(ValueError):
    """A fixed diagnostic code, never an input value."""


def require(condition, reason):
    if not condition:
        raise Invalid(reason)


def object_fields(value, required, optional=()):
    require(isinstance(value, dict) and set(required) <= value.keys()
            and value.keys() <= set(required) | set(optional), "unexpected_fields")


def integer(value, minimum, maximum):
    return type(value) is int and minimum <= value <= maximum


def matches(value, pattern):
    return isinstance(value, str) and re.fullmatch(pattern, value) is not None


def label(value):
    # Labels are identifiers, not paths or free-form evidence.
    return (isinstance(value, str) and 0 < len(value) <= 255 and value.isprintable()
            and value not in {".", ".."} and not any(c in value for c in "/\\"))


def read_regular(path):
    # Descend with directory descriptors so ancestor links cannot be followed.
    # O_NONBLOCK ensures that accidentally selecting a FIFO doesn't hang.
    parts = Path(path).absolute().parts
    require(len(parts) > 1 and ".." not in parts, "input_not_regular")
    directory = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    parent = os.open(parts[0], directory)
    try:
        for part in parts[1:-1]:
            child = os.open(part, directory, dir_fd=parent)
            os.close(parent)
            parent = child
        fd = os.open(parts[-1], os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW,
                     dir_fd=parent)
        with os.fdopen(fd, "rb") as source:
            meta = os.fstat(source.fileno())
            require(stat.S_ISREG(meta.st_mode) and meta.st_nlink == 1, "input_not_regular")
            require(meta.st_size <= LIMIT, "input_too_large")
            raw = source.read(LIMIT + 1)
            require(len(raw) <= LIMIT, "input_too_large")
            return raw
    finally:
        os.close(parent)


def unique_keys(pairs):
    obj = {}
    for key, value in pairs:
        require(key not in obj, "duplicate_key")
        obj[key] = value
    return obj


def nonstandard(_):
    raise Invalid("invalid_json")


def parse(raw):
    try:
        return json.loads(raw.decode("utf-8"), object_pairs_hook=unique_keys,
                          parse_constant=nonstandard)
    except Invalid:
        raise
    except (ValueError, RecursionError) as err:
        raise Invalid("invalid_json") from err


@dataclass(frozen=True)
class Arm:
    source_sha: str
    report_sha256: str
    corpus_sha256: str
    rubric_sha256: str
    repetitions: int
    timeout_ms: int

    def profile(self):
        return (self.corpus_sha256, self.rubric_sha256, self.repetitions, self.timeout_ms)


def descriptor(data):
    object_fields(data, ("schema", "required_tasks", "baseline", "head"))
    require(data["schema"] == "verifaudit-report-diff/v1", "descriptor_version")
    tasks = data["required_tasks"]
    require(isinstance(tasks, list) and 0 < len(tasks) <= MAX_TASKS
            and all(label(task) for task in tasks), "invalid_required_tasks")
    require(len(set(tasks)) == len(tasks), "duplicate_required_task")
    arms = []
    for key in ("baseline", "head"):
        arm = data[key]
        object_fields(arm, ("source_sha", "report_sha256", "corpus_sha256", "config"))
        config = arm["config"]
        object_fields(config, ("rubric_sha256", "repetitions", "timeout_ms"))
        require(matches(arm["source_sha"], r"[a-f0-9]{40}"), "invalid_source_sha")
        require(all(matches(value, r"[a-f0-9]{64}") for value in
                    (arm["report_sha256"], arm["corpus_sha256"], config["rubric_sha256"])),
                "invalid_digest")
        require(integer(config["repetitions"], 2, 5) and
                integer(config["timeout_ms"], 1, 2_147_483_647), "invalid_config")
        arms.append(Arm(arm["source_sha"], arm["report_sha256"], arm["corpus_sha256"],
                        config["rubric_sha256"], config["repetitions"], config["timeout_ms"]))
    return sorted(tasks), arms[0], arms[1]


@dataclass(frozen=True)
class Task:
    state: str
    risk: frozenset[tuple[str, str, str]]


def validate_candidates(candidates, repetitions):
    require(isinstance(candidates, list), "invalid_candidates")
    seen = set()
    for candidate in candidates:
        object_fields(candidate, ("category", "name", "status", "reason", "trials"),
                      ("declared_equivalent",))
        category, name, status, trials = (candidate[key] for key in
                                           ("category", "name", "status", "trials"))
        require(isinstance(category, str) and category in CATEGORY and label(name)
                and isinstance(status, str) and status in TRIAL | {"inestable"}
                and isinstance(candidate["reason"], str)
                and isinstance(trials, list) and 2 <= len(trials) <= 5
                and all(isinstance(trial, str) and trial in TRIAL for trial in trials)
                and ("declared_equivalent" not in candidate or
                     (category == "mutantes" and candidate["declared_equivalent"] is True)),
                "invalid_candidate")
        # Declaration changes can legitimately downgrade even uniform trials.
        observed = ({"no_evaluable"} if "no_evaluable" in trials
                    else (set(trials) if len(set(trials)) == 1 else {"inestable"}))
        require(status in observed | {"no_evaluable"} and
                (repetitions is None or len(trials) == repetitions), "inconsistent_trials")
        require((category, name) not in seen, "duplicate_candidate")
        seen.add((category, name))


def read_finding(finding):
    object_fields(finding, ("cause", "category", "name", "detail"))
    cause, category, name, detail = (finding[key] for key in
                                     ("cause", "category", "name", "detail"))
    require(isinstance(cause, str) and cause in CAUSES
            and isinstance(category, str) and category in CATEGORY | {"tarea"}
            and (name == "" or label(name)) and isinstance(detail, str), "invalid_finding")
    if cause in RISK:
        expected = "mutantes" if cause == "verificador_debil" else "alternativas"
        require(category == expected and label(name), "invalid_risk_identity")
    return cause, category, name


def classified_state(causes):
    if causes & {"referencia_falla", "formato_invalido"}:
        return "tarea_invalida"
    if causes & {"no_evaluable", "entorno"}:
        return "no_evaluable"
    if causes - {"revisar"}:
        return "hallazgos"
    return "sana"


def validate_observed_risk(candidates, findings):
    # A decisive reported candidate must agree with its declared risk.
    # Older v2 aggregate rows without candidates retain their original contract.
    # Unknown candidates cannot support an evaluable task; equivalent controls
    # need human review, not a false weak-verifier finding.
    for candidate in candidates:
        category, name, status = (candidate[key] for key in ("category", "name", "status"))
        require(status in {"pass", "fail"} and (category != "referencia" or status == "pass"),
                "inconsistent_trials")
        if candidate.get("declared_equivalent", False):
            continue
        if category == "mutantes":
            require((("verificador_debil", category, name) in findings) == (status == "pass"),
                    "inconsistent_trials")
        elif category == "alternativas":
            require((("verificador_injusto", category, name) in findings) == (status == "fail"),
                    "inconsistent_trials")


def report(raw, arm=None):
    if arm is not None:
        require(hashlib.sha256(raw).hexdigest() == arm.report_sha256, "report_hash_mismatch")
    data = parse(raw)
    require(isinstance(data, dict) and integer(data.get("schema_version"), 1, 2_147_483_647),
            "invalid_report_version")
    if data["schema_version"] != 2:
        return None  # An unknown version might intentionally have another shape.
    object_fields(data, ("schema_version", "tasks", "summary"))
    rows = data["tasks"]
    require(isinstance(rows, list) and len(rows) <= MAX_TASKS, "invalid_tasks")
    counts = dict.fromkeys(STATES, 0)
    tasks = {}
    for row in rows:
        object_fields(row, ("task", "status", "findings"), ("candidates",))
        task, status = row["task"], row["status"]
        require(label(task) and isinstance(status, str) and status in STATES, "invalid_task")
        require(task not in tasks, "duplicate_task")
        require(isinstance(row["findings"], list), "invalid_findings")
        findings = {read_finding(value) for value in row["findings"]}
        require(status == classified_state({value[0] for value in findings}), "task_state_mismatch")
        if "candidates" in row:
            validate_candidates(row["candidates"], None if arm is None else arm.repetitions)
            if status in EVALUABLE:
                validate_observed_risk(row["candidates"], findings)
        tasks[task] = Task(status, frozenset(value for value in findings if value[0] in RISK))
        counts[status] += 1
    evaluable = counts["sana"] + counts["hallazgos"]
    summary = data["summary"]
    object_fields(summary, ("total", "counts", "evaluable", "score"))
    object_fields(summary["counts"], STATES)
    expected_score = 100 * counts["sana"] // evaluable if evaluable else None
    require(integer(summary["total"], len(rows), len(rows))
            and integer(summary["evaluable"], evaluable, evaluable)
            and all(integer(summary["counts"][state], count, count)
                    for state, count in counts.items())
            and (summary["score"] is None if expected_score is None else
                 integer(summary["score"], expected_score, expected_score)),
            "summary_mismatch")
    return tasks


def outcome(verdict, reason, regressions=(), gaps=()):
    return {"schema": "verifaudit-report-diff-result/v1", "verdict": verdict,
            "reason": reason, "regressions": list(regressions), "coverage_gaps": list(gaps)}


def compare(baseline_raw, head_raw, descriptor_raw=None):
    if descriptor_raw is None:
        # Still detect invalid report structure rather than masking it with no anchor.
        report(baseline_raw)
        report(head_raw)
        return outcome("INCONCLUSIVE", "missing_anchor")
    required, baseline_arm, head_arm = descriptor(parse(descriptor_raw))
    baseline, head = report(baseline_raw, baseline_arm), report(head_raw, head_arm)
    if baseline is None or head is None:
        return outcome("INCONCLUSIVE", "incompatible_report_version")
    if baseline_arm.profile() != head_arm.profile():
        return outcome("INCONCLUSIVE", "incompatible_profile")

    regressions, gaps = [], []
    for key in required:
        before, after = baseline.get(key), head.get(key)
        if before is None or after is None:
            missing = ("both" if before is None and after is None
                       else "baseline" if before is None else "head")
            gaps.append({"task": key, "code": "missing_task", "arm": missing})
            continue
        if before.state not in EVALUABLE or after.state not in EVALUABLE:
            gaps.append({"task": key, "code": "lost_coverage" if before.state in EVALUABLE
                         else "not_comparable_task", "baseline": before.state, "head": after.state})
            continue
        if before.state == "sana" and after.state == "hallazgos":
            regressions.append({"task": key, "code": "state_deteriorated"})
        for cause, category, name in sorted(after.risk - before.risk):
            regressions.append({"task": key, "code": "new_risk",
                                "cause": cause, "category": category, "name": name})
    regressions.sort(key=lambda row: (row["task"], row["code"], row.get("cause", ""),
                                     row.get("category", ""), row.get("name", "")))
    verdict, reason = (("REGRESSION", "task_regressed") if regressions else
                       ("INCONCLUSIVE", "incomplete_coverage") if gaps else
                       ("NO_REGRESSION", "comparable_scope"))
    return outcome(verdict, reason, regressions, gaps)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("baseline")
    parser.add_argument("head")
    parser.add_argument("--descriptor")
    args = parser.parse_args(argv)
    try:
        result = compare(read_regular(args.baseline), read_regular(args.head),
                         read_regular(args.descriptor) if args.descriptor is not None else None)
    except Invalid as err:
        result = outcome("INVALID", str(err))
    except OSError:
        result = outcome("INVALID", "input_unavailable")
    print(json.dumps(result, ensure_ascii=True, sort_keys=True, separators=(",", ":")))
    return CODES[result["verdict"]]


if __name__ == "__main__":
    raise SystemExit(main())
