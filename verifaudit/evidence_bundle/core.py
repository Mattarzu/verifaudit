"""Strict, offline contract for synthetic evidence; no scanner execution."""
import hashlib
import json
import re

MAX_META = 16 * 1024
MAX_ARTIFACT = 64 * 1024
AGENT = "agentscan-frozen/v1"
RUNTIME = "redwatch-coverage-frozen/v1"
MANIFEST = "verifaudit-evidence/v1"
PATHS = {"artifacts/agentscan.json": AGENT, "artifacts/redwatch.json": RUNTIME}
FAMILIES = {"execution": "unexpected_execution", "file": "sensitive_file_signal",
            "network": "connection_policy_signal"}
CAUSES = {"no_sources", "ambiguous_source", "source_unavailable", "source_degraded",
          "freshness_unknown", "source_stale", "clock_uncertain", "source_restarted",
          "events_lost", "loss_count_unknown", "partial_observation", "ambiguous_origin"}
TOKEN = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,79}", re.ASCII)


class Invalid(ValueError):
    """Input does not match the frozen evidence contract."""


def need(ok, code="invalid_schema"):
    if not ok:
        raise Invalid(code)


def json_bytes(value):
    return (json.dumps(value, ensure_ascii=True, sort_keys=True, separators=(",", ":"),
                       allow_nan=False) + "\n").encode("utf-8")


def sha(data):
    return hashlib.sha256(data).hexdigest()


def decode(data, limit):
    need(len(data) <= limit, "size_limit")

    def fields(items):
        obj = {}
        for key, value in items:
            need(key not in obj, "duplicate_key")
            obj[key] = value
        return obj

    def no_constants(_value):
        raise Invalid("invalid_json")

    def no_floats(_value):
        raise Invalid("invalid_json")

    try:
        return json.loads(data.decode("utf-8"), object_pairs_hook=fields,
                          parse_constant=no_constants, parse_float=no_floats)
    except Invalid:
        raise
    except (ValueError, RecursionError) as exc:
        raise Invalid("invalid_json") from exc


def obj(value, *fields):
    need(isinstance(value, dict) and value.keys() == set(fields))
    return value


def enum(value, *choices):
    need(isinstance(value, str) and value in choices)
    return value


def token(value):
    need(isinstance(value, str) and TOKEN.fullmatch(value) is not None)
    return value


def digest(value, size=64):
    need(isinstance(value, str) and len(value) == size and
         re.fullmatch(r"[0-9a-f]+", value) is not None)
    return value


def integer(value, maximum=(1 << 63) - 1):
    need(type(value) is int and 0 <= value <= maximum)
    return value


def unique_tokens(value):
    need(isinstance(value, list))
    values = set()
    for item in value:
        item = token(item)
        need(item not in values, "duplicate_entry")
        values.add(item)
    return values


def validate_subject(value):
    obj(value, "change_id", "git_head", "scope_id")
    token(value["change_id"])
    digest(value["git_head"], 40)
    token(value["scope_id"])


def window(value):
    obj(value, "start_ms", "end_ms")
    need(integer(value["start_ms"]) < integer(value["end_ms"]))


def policy(data):
    value = obj(decode(data, MAX_META), "schema", "subject", "agentscan_revision",
                "redwatch_revision", "ruleset_sha256", "rule_ids", "window")
    enum(value["schema"], "verifaudit-evidence-policy/v1")
    validate_subject(value["subject"])
    for name in ("agentscan_revision", "redwatch_revision"):
        digest(value[name], 40)
    digest(value["ruleset_sha256"])
    need(bool(unique_tokens(value["rule_ids"])))
    window(value["window"])
    return value


def agent(data):
    value = obj(decode(data, MAX_ARTIFACT), "schema", "revision", "subject", "coverage",
                "scan_state", "ruleset_schema", "ruleset_sha256", "executed_rule_ids",
                "findings")
    enum(value["schema"], AGENT)
    digest(value["revision"], 40)
    validate_subject(value["subject"])
    enum(value["coverage"], "complete", "partial", "unknown")
    enum(value["scan_state"], "complete", "loaded_only", "UNKNOWN")
    enum(value["ruleset_schema"], "ruleset/v1")
    if value["ruleset_sha256"] is not None:
        digest(value["ruleset_sha256"])
    if value["executed_rule_ids"] is not None:
        unique_tokens(value["executed_rule_ids"])
    if value["findings"] is not None:
        need(isinstance(value["findings"], list))
        seen = set()
        for item in value["findings"]:
            obj(item, "code", "severity")
            ident = (token(item["code"]), enum(item["severity"], "info", "low", "medium", "high"))
            need(ident not in seen, "duplicate_entry")
            seen.add(ident)
    return value


def runtime(data):
    value = obj(decode(data, MAX_ARTIFACT), "schema", "revision", "subject", "window",
                "families")
    enum(value["schema"], RUNTIME)
    digest(value["revision"], 40)
    validate_subject(value["subject"])
    if value["window"] is not None:
        window(value["window"])
    need(isinstance(value["families"], list))
    seen = set()
    for row in value["families"]:
        obj(row, "family", "coverage", "outcome", "causes", "findings")
        family = enum(row["family"], *FAMILIES)
        need(family not in seen, "duplicate_entry")
        seen.add(family)
        grade = enum(row["coverage"], "complete", "partial", "unknown")
        outcome = enum(row["outcome"], "findings_present", "no_findings_observed",
                       "not_evaluable")
        reasons = unique_tokens(row["causes"])
        signals = unique_tokens(row["findings"])
        need(reasons <= CAUSES and signals <= {FAMILIES[family]})
        need(bool(signals) == (outcome == "findings_present"))
        if outcome == "no_findings_observed":
            need(grade == "complete" and not reasons)
    need(seen == FAMILIES.keys())
    return value


def read_artifacts(files, pinned):
    need(files.keys() == PATHS.keys(), "invalid_layout")
    left = agent(files["artifacts/agentscan.json"])
    right = runtime(files["artifacts/redwatch.json"])
    for data, field in [(left, "agentscan_revision"), (right, "redwatch_revision")]:
        need(data["subject"] == pinned["subject"], "subject_mismatch")
        need(data["revision"] == pinned[field], "revision_mismatch")
    return left, right


def manifest(files, left, right, policy_bytes):
    pinned = policy(policy_bytes)
    values = (left, right)
    rows = [{"path": path, "schema": value["schema"], "revision": value["revision"],
             "bytes": len(files[path]), "sha256": sha(files[path])}
            for path, value in zip(PATHS, values, strict=True)]
    raw = json_bytes({"schema": MANIFEST, "mode": "synthetic", "subject": pinned["subject"],
                      "policy_sha256": sha(policy_bytes), "artifacts": rows})
    need(len(raw) <= MAX_META, "size_limit")
    return raw


def review(raw_manifest, files, policy_bytes, anchor):
    pinned = policy(policy_bytes)
    data = obj(decode(raw_manifest, MAX_META), "schema", "mode", "subject",
               "policy_sha256", "artifacts")
    enum(data["schema"], MANIFEST)
    enum(data["mode"], "synthetic")
    validate_subject(data["subject"])
    need(data["subject"] == pinned["subject"], "subject_mismatch")
    need(digest(data["policy_sha256"]) == sha(policy_bytes), "policy_mismatch")
    need(isinstance(data["artifacts"], list) and len(data["artifacts"]) == len(PATHS))
    need(files.keys() == PATHS.keys(), "invalid_layout")
    for row, (path, schema) in zip(data["artifacts"], PATHS.items(), strict=True):
        obj(row, "path", "schema", "revision", "bytes", "sha256")
        enum(row["path"], path)
        enum(row["schema"], schema)
        digest(row["revision"], 40)
        need(integer(row["bytes"], MAX_ARTIFACT) == len(files[path]) and
             digest(row["sha256"]) == sha(files[path]), "artifact_mismatch")
    if anchor is not None:
        need(digest(anchor) == sha(raw_manifest), "anchor_mismatch")
    # Interpret precisely the bytes validated above, never reopen an artifact.
    left, right = read_artifacts(files, pinned)
    need(raw_manifest == manifest(files, left, right, policy_bytes), "manifest_mismatch")

    gaps = []
    if anchor is None:
        gaps.append("missing_manifest_anchor")
    if (left["coverage"] != "complete" or left["scan_state"] != "complete"
            or left["ruleset_sha256"] != pinned["ruleset_sha256"]
            or left["executed_rule_ids"] is None
            or set(left["executed_rule_ids"]) != set(pinned["rule_ids"])
            or left["findings"] is None):
        gaps.append("agentscan_evidence_incomplete")
    if right["window"] != pinned["window"]:
        gaps.append("redwatch_window_unverified")

    findings = [{"source": "agentscan", "code": finding["code"], "severity": finding["severity"]}
                for finding in (left["findings"] or [])]
    for row in right["families"]:
        for code in row["findings"]:
            findings.append({"source": "redwatch", "code": code})
        if row["coverage"] != "complete" or row["outcome"] == "not_evaluable" or row["causes"]:
            gaps.append("redwatch_" + row["family"] + "_incomplete")

    findings.sort(key=lambda hit: (hit["source"], hit["code"], hit.get("severity", "")))
    status = "FAIL" if findings else "INCONCLUSIVE" if gaps else "PASS"
    summary = {
        "PASS": "Sin hallazgos en el fixture y alcance declarado",
        "FAIL": "Hay hallazgos en la evidencia sintética declarada",
        "INCONCLUSIVE": "Evidencia insuficiente para concluir",
    }
    return {"status": status, "summary": summary[status], "manifest_sha256": sha(raw_manifest),
            "findings": findings, "gaps": sorted(gaps)}
