"""Offline, read-only declarative policy evaluation for evidence bundles.

This module never opens sockets, never writes input files, and never samples
the wall clock when an explicit ``as_of`` timestamp is supplied.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import stat
import sys
import tomllib
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path

EVAL_SCHEMA = "verifaudit-bundle-policy-eval/v1"
POLICY_SCHEMA = "verifaudit-bundle-policy/v1"
MAX_POLICY_BYTES = 65_536
MAX_BUNDLE_BYTES = 1_048_576
MAX_ARTIFACT_BYTES = 1_048_576
MAX_ARTIFACTS = 128
MAX_DIRECTORY_ENTRIES = 4096
MAX_JSON_DEPTH = 32
FORMATS = ("json", "markdown")
SEVERITIES = ("error", "warn")
CHECK_CODES = (
    "missing_artifact",
    "missing_field",
    "schema_not_allowed",
    "stale_evidence",
    "future_evidence",
    "missing_timestamp",
    "missing_digest",
    "invalid_digest",
    "digest_mismatch",
    "extra_artifact",
)
DEFAULT_SEVERITY = {code: "error" for code in CHECK_CODES}
DEFAULT_SEVERITY["extra_artifact"] = "warn"
_DIGEST = re.compile(r"[0-9a-f]{64}")
_SAFE_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,79}")
_SAFE_FIELD = re.compile(r"[A-Za-z0-9_][A-Za-z0-9._-]{0,79}")
_SAFE_SCHEMA = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:/-]{0,79}")
_POLICY_KEYS = {
    "schema", "id", "allowed_bundle_schemas", "required_fields", "timestamp_field",
    "max_age_seconds", "require_sha256", "sha256_fields", "required_artifacts", "severity",
}
_ARTIFACT_RULE_KEYS = {"name", "allowed_schemas", "required_fields"}
_SECRET_MARKERS = (
    "token", "secret", "password", "passwd", "api_key", "apikey", "authorization",
    "credential", "private_key", "access_key",
)


class PolicyInputError(ValueError):
    """Bundle, policy, or arguments cannot be evaluated."""


def _fail(reason: str) -> None:
    raise PolicyInputError(reason)


def _public_name(value: object, *, field: bool = False) -> str:
    pattern = _SAFE_FIELD if field else _SAFE_NAME
    if isinstance(value, str) and pattern.fullmatch(value) is not None:
        lowered = value.lower()
        if any(marker in lowered for marker in _SECRET_MARKERS):
            return "redacted"
        return value
    return "redacted"


def _identity(info: os.stat_result) -> tuple[int, ...]:
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns, info.st_nlink


@contextmanager
def _directory(path: Path):
    absolute = path.absolute()
    if ".." in absolute.parts or not all(hasattr(os, flag) for flag in ("O_DIRECTORY", "O_NOFOLLOW")):
        _fail("ruta de directorio inválida")
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    fd = None
    try:
        fd = os.open(absolute.anchor, flags)
        for part in absolute.parts[1:]:
            child = os.open(part, flags, dir_fd=fd)
            os.close(fd)
            fd = child
        yield fd
    except PolicyInputError:
        raise
    except OSError as exc:
        raise PolicyInputError("directorio inaccesible o enlace simbólico") from exc
    finally:
        if fd is not None:
            os.close(fd)


def _read_regular_at(directory_fd: int, name: str, maximum: int) -> bytes:
    if not name or name in {".", ".."} or "/" in name or "\\" in name:
        _fail("nombre de archivo inválido")
    try:
        observed = os.stat(name, dir_fd=directory_fd, follow_symlinks=False)
    except OSError as exc:
        raise PolicyInputError("archivo inaccesible o enlace simbólico") from exc
    if stat.S_ISLNK(observed.st_mode) or not stat.S_ISREG(observed.st_mode) or observed.st_nlink != 1:
        _fail("se requiere un archivo regular")
    if observed.st_size > maximum:
        _fail("archivo demasiado grande")
    try:
        leaf = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory_fd)
    except OSError as exc:
        raise PolicyInputError("archivo inaccesible o enlace simbólico") from exc
    try:
        info = os.fstat(leaf)
        if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
                or (info.st_dev, info.st_ino) != (observed.st_dev, observed.st_ino)):
            _fail("archivo reemplazado o no regular")
        if info.st_size > maximum:
            _fail("archivo demasiado grande")
        chunks = bytearray()
        while len(chunks) <= maximum:
            block = os.read(leaf, min(65536, maximum + 1 - len(chunks)))
            if not block:
                break
            chunks.extend(block)
        end = os.fstat(leaf)
        if len(chunks) > maximum:
            _fail("archivo demasiado grande")
        if (_identity(info) != _identity(end) or len(chunks) != info.st_size):
            _fail("archivo modificado durante la lectura")
        return bytes(chunks)
    finally:
        os.close(leaf)


def read_regular(path: Path, maximum: int) -> bytes:
    absolute = path.absolute()
    if ".." in absolute.parts:
        _fail("no se permite .. en la ruta")
    if not all(hasattr(os, flag) for flag in ("O_DIRECTORY", "O_NOFOLLOW", "O_NONBLOCK")):
        _fail("plataforma sin lectura segura de archivos")
    if len(absolute.parts) < 2:
        _fail("se requiere un archivo regular")
    with _directory(absolute.parent) as fd:
        return _read_regular_at(fd, absolute.name, maximum)


def _unique(pairs: list[tuple[str, object]]) -> dict:
    obj = {}
    for key, value in pairs:
        if key in obj:
            _fail("clave JSON duplicada")
        obj[key] = value
    return obj


def _reject_constant(_value: str) -> None:
    _fail("constante JSON inválida")


def _depth(value: object, level: int = 1) -> None:
    if level > MAX_JSON_DEPTH:
        _fail("JSON demasiado profundo")
    if isinstance(value, dict):
        for item in value.values():
            _depth(item, level + 1)
    elif isinstance(value, list):
        for item in value:
            _depth(item, level + 1)


def parse_json(raw: bytes) -> object:
    try:
        text = raw.decode("utf-8")
    except UnicodeError as exc:
        raise PolicyInputError("JSON no está en UTF-8") from exc
    try:
        value = json.loads(text, object_pairs_hook=_unique, parse_constant=_reject_constant)
    except PolicyInputError:
        raise
    except (json.JSONDecodeError, RecursionError, ValueError) as exc:
        raise PolicyInputError("JSON inválido") from exc
    _depth(value)
    return value


def parse_toml(raw: bytes) -> object:
    try:
        text = raw.decode("utf-8")
    except UnicodeError as exc:
        raise PolicyInputError("TOML no está en UTF-8") from exc
    try:
        value = tomllib.loads(text)
    except tomllib.TOMLDecodeError as exc:
        raise PolicyInputError("TOML inválido") from exc
    _depth(value)
    return value


def canonical_sha256(value: object) -> str:
    encoded = json.dumps(value, ensure_ascii=True, sort_keys=True, separators=(",", ":"),
                         allow_nan=False)
    return hashlib.sha256(encoded.encode("utf-8")).hexdigest()


def file_sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def parse_timestamp(value: object) -> datetime:
    if not isinstance(value, str) or not value:
        _fail("marca temporal inválida")
    text = value[:-1] + "+00:00" if value.endswith("Z") else value
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError as exc:
        raise PolicyInputError("marca temporal inválida") from exc
    if parsed.tzinfo is None:
        _fail("marca temporal sin zona horaria")
    return parsed.astimezone(timezone.utc)


def _string_list(value: object, *, field_names: bool = False) -> list[str]:
    if not isinstance(value, list) or not value:
        _fail("lista de política inválida")
    items = []
    seen = set()
    for item in value:
        if not isinstance(item, str) or not item or item in seen:
            _fail("lista de política inválida")
        if field_names and _SAFE_FIELD.fullmatch(item) is None:
            _fail("nombre de campo inválido")
        seen.add(item)
        items.append(item)
    return items


def load_policy(path: Path) -> dict:
    suffix = path.suffix.lower()
    if suffix not in {".json", ".toml"}:
        _fail("la política debe ser JSON o TOML")
    raw = read_regular(path, MAX_POLICY_BYTES)
    parsed = parse_json(raw) if suffix == ".json" else parse_toml(raw)
    if not isinstance(parsed, dict) or set(parsed) - _POLICY_KEYS or not _POLICY_KEYS - {"severity"} <= set(parsed):
        _fail("esquema de política inválido")
    if parsed.get("schema") != POLICY_SCHEMA:
        _fail("esquema de política inválido")
    policy_id = parsed.get("id")
    if not isinstance(policy_id, str) or _SAFE_NAME.fullmatch(policy_id) is None:
        _fail("id de política inválido")
    allowed = _string_list(parsed["allowed_bundle_schemas"])
    required_fields = _string_list(parsed["required_fields"], field_names=True)
    timestamp_field = parsed["timestamp_field"]
    if not isinstance(timestamp_field, str) or _SAFE_FIELD.fullmatch(timestamp_field) is None:
        _fail("campo temporal de política inválido")
    max_age = parsed["max_age_seconds"]
    if type(max_age) is not int or max_age < 0:
        _fail("max_age_seconds inválido")
    require_sha256 = parsed["require_sha256"]
    if type(require_sha256) is not bool:
        _fail("require_sha256 inválido")
    sha256_fields = _string_list(parsed["sha256_fields"], field_names=True)
    artifacts = parsed["required_artifacts"]
    if not isinstance(artifacts, list) or not artifacts or len(artifacts) > MAX_ARTIFACTS:
        _fail("required_artifacts inválido")
    rules = []
    names = set()
    for item in artifacts:
        if not isinstance(item, dict) or set(item) != _ARTIFACT_RULE_KEYS:
            _fail("regla de artefacto inválida")
        name = item["name"]
        if not isinstance(name, str) or _SAFE_NAME.fullmatch(name) is None or name in names:
            _fail("nombre de artefacto inválido")
        names.add(name)
        rules.append({
            "name": name,
            "allowed_schemas": _string_list(item["allowed_schemas"]),
            "required_fields": _string_list(item["required_fields"], field_names=True),
        })
    severity = dict(DEFAULT_SEVERITY)
    declared = parsed.get("severity", {})
    if declared is None:
        declared = {}
    if not isinstance(declared, dict):
        _fail("severity de política inválida")
    for code, level in declared.items():
        if code not in CHECK_CODES or level not in SEVERITIES:
            _fail("severity de política inválida")
        severity[code] = level
    return {
        "schema": POLICY_SCHEMA,
        "id": policy_id,
        "allowed_bundle_schemas": allowed,
        "required_fields": required_fields,
        "timestamp_field": timestamp_field,
        "max_age_seconds": max_age,
        "require_sha256": require_sha256,
        "sha256_fields": sha256_fields,
        "required_artifacts": rules,
        "severity": severity,
    }


def _safe_relative(path_value: object) -> str:
    if not isinstance(path_value, str) or not path_value or path_value.startswith("/") or "\\" in path_value:
        _fail("ruta de artefacto inválida")
    parts = path_value.split("/")
    if any(part in {"", ".", ".."} or _SAFE_NAME.fullmatch(part) is None for part in parts):
        _fail("ruta de artefacto inválida")
    return path_value


def _read_relative(root: Path, relative: str, maximum: int) -> bytes:
    current = root
    parts = relative.split("/")
    for part in parts[:-1]:
        current = current / part
        try:
            info = current.lstat()
        except OSError as exc:
            raise PolicyInputError("directorio de artefacto inaccesible") from exc
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
            _fail("directorio de artefacto inválido o enlace simbólico")
    return read_regular(root / relative, maximum)


def _list_directory(path: Path) -> None:
    with _directory(path) as fd:
        count = 0
        with os.scandir(fd) as entries:
            for entry in entries:
                count += 1
                if count > MAX_DIRECTORY_ENTRIES:
                    _fail("demasiadas entradas en directorio")
                if entry.is_symlink():
                    _fail("no se permiten enlaces simbólicos")


def load_bundle(path: Path) -> tuple[dict, Path, dict[str, bytes]]:
    absolute = path.absolute()
    if ".." in absolute.parts:
        _fail("no se permite .. en la ruta")
    try:
        info = absolute.lstat()
    except OSError as exc:
        raise PolicyInputError("bundle inaccesible") from exc
    if stat.S_ISLNK(info.st_mode):
        _fail("no se permiten enlaces simbólicos")
    files: dict[str, bytes] = {}
    if stat.S_ISDIR(info.st_mode):
        _list_directory(absolute)
        raw = read_regular(absolute / "bundle.json", MAX_BUNDLE_BYTES)
        root = absolute
    elif stat.S_ISREG(info.st_mode):
        raw = read_regular(absolute, MAX_BUNDLE_BYTES)
        root = absolute.parent
    else:
        _fail("se requiere un archivo regular o un directorio")
    parsed = parse_json(raw)
    if not isinstance(parsed, dict):
        _fail("el bundle debe ser un objeto JSON")
    artifacts = parsed.get("artifacts")
    if artifacts is None:
        artifacts = []
    if not isinstance(artifacts, list) or len(artifacts) > MAX_ARTIFACTS:
        _fail("lista de artefactos inválida")
    for item in artifacts:
        if not isinstance(item, dict):
            _fail("artefacto inválido")
        if "path" in item:
            relative = _safe_relative(item["path"])
            files[relative] = _read_relative(root, relative, MAX_ARTIFACT_BYTES)
    return parsed, root, files


def _finding(code: str, severity: str, artifact: str | None, field: str | None, message: str) -> dict:
    return {
        "artifact": None if artifact is None else _public_name(artifact),
        "code": code,
        "field": None if field is None else _public_name(field, field=True),
        "message": message,
        "severity": severity,
    }


def _lookup_payload(artifact: dict, files: dict[str, bytes]) -> tuple[dict | None, bytes | None]:
    if "path" in artifact:
        relative = artifact["path"]
        raw = files.get(relative)
        if raw is None:
            return None, None
        parsed = parse_json(raw)
        if not isinstance(parsed, dict):
            _fail("el artefacto debe ser un objeto JSON")
        return parsed, raw
    payload = artifact.get("payload")
    if payload is None:
        return None, None
    if not isinstance(payload, dict):
        _fail("el artefacto debe ser un objeto JSON")
    return payload, None


def evaluate_loaded(bundle: dict, files: dict[str, bytes], policy: dict, as_of: datetime) -> dict:
    findings: list[dict] = []
    severity = policy["severity"]

    def add(code: str, artifact: str | None, field: str | None, message: str) -> None:
        findings.append(_finding(code, severity[code], artifact, field, message))

    for field in policy["required_fields"]:
        if field not in bundle:
            add("missing_field", None, field, "falta un campo obligatorio del bundle")

    bundle_schema = bundle.get("schema")
    if not isinstance(bundle_schema, str) or bundle_schema not in policy["allowed_bundle_schemas"]:
        add("schema_not_allowed", None, "schema", "versión de esquema del bundle no permitida")

    timestamp_field = policy["timestamp_field"]
    collected = bundle.get(timestamp_field)
    if collected is None:
        add("missing_timestamp", None, timestamp_field, "falta la marca temporal del bundle")
    else:
        try:
            collected_at = parse_timestamp(collected)
        except PolicyInputError:
            add("missing_timestamp", None, timestamp_field, "marca temporal del bundle inválida")
        else:
            age = (as_of - collected_at).total_seconds()
            if collected_at > as_of:
                add("future_evidence", None, timestamp_field, "la evidencia es posterior a --as-of")
            elif age > policy["max_age_seconds"]:
                add("stale_evidence", None, timestamp_field, "la evidencia supera la antigüedad máxima")

    artifacts = bundle.get("artifacts")
    indexed: dict[str, dict] = {}
    if isinstance(artifacts, list):
        for item in artifacts:
            if isinstance(item, dict) and isinstance(item.get("name"), str):
                name = item["name"]
                if name in indexed:
                    _fail("nombres de artefacto duplicados")
                indexed[name] = item

    required_names = {rule["name"] for rule in policy["required_artifacts"]}
    for rule in policy["required_artifacts"]:
        name = rule["name"]
        artifact = indexed.get(name)
        if artifact is None:
            add("missing_artifact", name, None, "falta un artefacto obligatorio")
            continue
        schema = artifact.get("schema")
        if not isinstance(schema, str) or schema not in rule["allowed_schemas"]:
            add("schema_not_allowed", name, "schema", "versión de esquema del artefacto no permitida")
        payload, raw = _lookup_payload(artifact, files)
        source = payload if payload is not None else artifact
        for field in rule["required_fields"]:
            if field not in source:
                add("missing_field", name, field, "falta un campo obligatorio del artefacto")
        if policy["require_sha256"]:
            declared = None
            digest_field = None
            for field in policy["sha256_fields"]:
                if field in artifact:
                    declared = artifact[field]
                    digest_field = field
                    break
            if digest_field is None:
                add("missing_digest", name, policy["sha256_fields"][0], "falta el digest SHA-256")
            elif not isinstance(declared, str) or _DIGEST.fullmatch(declared) is None:
                add("invalid_digest", name, digest_field, "el digest SHA-256 no tiene el formato esperado")
            else:
                if raw is not None:
                    actual = file_sha256(raw)
                elif payload is not None:
                    actual = canonical_sha256(payload)
                else:
                    actual = None
                if actual is None or actual != declared:
                    add("digest_mismatch", name, digest_field, "el digest SHA-256 no coincide")

    for name in sorted(indexed):
        if name not in required_names:
            add("extra_artifact", name, None, "artefacto no requerido por la política")

    findings.sort(key=lambda row: (
        0 if row["severity"] == "error" else 1,
        row["code"],
        row["artifact"] or "",
        row["field"] or "",
    ))
    errors = sum(row["severity"] == "error" for row in findings)
    warnings = sum(row["severity"] == "warn" for row in findings)
    return {
        "as_of": as_of.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "bundle_schema": bundle_schema if isinstance(bundle_schema, str) and _SAFE_SCHEMA.fullmatch(bundle_schema) else None,
        "findings": findings,
        "ok": errors == 0,
        "policy_id": policy["id"],
        "schema": EVAL_SCHEMA,
        "summary": {"checks": len(CHECK_CODES), "errors": errors, "warnings": warnings},
    }


def evaluate_bundle(bundle_path: Path | str, policy_path: Path | str, as_of: str) -> dict:
    as_of_dt = parse_timestamp(as_of)
    policy = load_policy(Path(policy_path))
    bundle, _, files = load_bundle(Path(bundle_path))
    return evaluate_loaded(bundle, files, policy, as_of_dt)


def _visible(value: object) -> str:
    text = "—" if value is None else str(value)
    return "".join(char if char.isprintable() else f"\\u{ord(char):04x}" for char in text)


def _md_cell(value: object) -> str:
    text = _visible(value)
    return "".join("\\" + char if char in r"\`*_{}[]()#+-.!|<>~&:" else char for char in text)


def render_report(result: dict, fmt: str) -> str:
    if fmt == "json":
        return json.dumps(result, ensure_ascii=True, sort_keys=True) + "\n"
    if fmt != "markdown":
        _fail("formato no soportado")
    summary = result["summary"]
    lines = [
        "# verifaudit bundle-policy",
        "",
        f"- schema: `{EVAL_SCHEMA}`",
        f"- ok: {str(result['ok']).lower()}",
        f"- policy_id: `{_md_cell(result['policy_id'])}`",
        f"- as_of: `{_md_cell(result['as_of'])}`",
        f"- errors: {summary['errors']}",
        f"- warnings: {summary['warnings']}",
        "",
        "## Hallazgos",
        "",
    ]
    if result["findings"]:
        lines += ["| severity | code | artifact | field | message |",
                  "| --- | --- | --- | --- | --- |"]
        for row in result["findings"]:
            lines.append("| " + " | ".join(_md_cell(row[key]) for key in (
                "severity", "code", "artifact", "field", "message",
            )) + " |")
    else:
        lines.append("Sin hallazgos")
    return "\n".join(lines) + "\n"


class _Parser(argparse.ArgumentParser):
    def error(self, _message: str) -> None:
        self.exit(2, "Error de formato: argumentos inválidos\n")


def main(argv: list[str] | None = None) -> int:
    parser = _Parser(
        prog="python -m verifaudit.bundle_policy",
        description=__doc__,
        allow_abbrev=False,
    )
    parser.add_argument("bundle", type=Path)
    parser.add_argument("--policy", type=Path, required=True)
    parser.add_argument("--as-of", required=True)
    parser.add_argument("--format", choices=FORMATS, default="json")
    args = parser.parse_args(argv)
    try:
        result = evaluate_bundle(args.bundle, args.policy, args.as_of)
        rendered = render_report(result, args.format)
    except PolicyInputError as exc:
        parser.exit(2, f"Error de formato: {exc}\n")
    except OSError:
        parser.exit(2, "Error de formato: entrada inaccesible\n")
    sys.stdout.write(rendered)
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
