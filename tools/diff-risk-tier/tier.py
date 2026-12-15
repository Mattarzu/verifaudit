"""Suggest review tiers from declared paths without reading repository files."""
import json
import os
from pathlib import PurePosixPath
import re
import stat
import sys

MAX_BYTES = 256 * 1024
MAX_PATHS = 5000
TIERS = ("low", "medium", "high")
LOCKFILES = {
    "cargo.lock", "package-lock.json", "npm-shrinkwrap.json", "pnpm-lock.yaml",
    "yarn.lock", "poetry.lock", "pipfile.lock", "uv.lock", "bun.lock", "bun.lockb",
    "composer.lock", "gemfile.lock", "go.sum",
}
SENSITIVE = {
    "auth", "authn", "authz", "authentication", "authorization", "login", "secret",
    "secrets", "credential", "credentials", "billing", "payment", "payments",
    "deploy", "deploys", "deployment", "deployments", "migration", "migrations",
}
SOURCE = {".py", ".ts", ".rs", ".js", ".mjs"}
SOURCE_DIRS = {"src", "lib", "crates"}
LOW_DIRS = {"docs", "fixtures", "tests"}


class Invalid(ValueError):
    pass


def read_file(path):
    if not hasattr(os, "O_NOFOLLOW") or not hasattr(os, "O_NONBLOCK"):
        raise Invalid("unsupported_platform")
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode):
                raise Invalid("not_regular")
            if info.st_size > MAX_BYTES:
                raise Invalid("byte_limit")
            with os.fdopen(fd, "rb", closefd=False) as stream:
                raw = stream.read(MAX_BYTES + 1)
            if len(raw) > MAX_BYTES:
                raise Invalid("byte_limit")
            return raw
        finally:
            os.close(fd)
    except OSError:
        raise Invalid("unreadable_file") from None


def paths(raw):
    try:
        value = raw.decode("utf-8")
    except UnicodeError:
        raise Invalid("invalid_utf8") from None
    if not value:
        return []
    lines = value.split("\n")
    terminated = lines[-1] == ""
    if terminated:
        lines.pop()
    if len(lines) > MAX_PATHS:
        raise Invalid("path_limit")
    result = set()
    for index, line in enumerate(lines):
        path = line.removesuffix("\r") if terminated or index < len(lines) - 1 else line
        if (
            not path.strip() or path[0] in ('"', "\ufeff") or "\\" in path
            or re.match(r"^[A-Za-z]:", path)
            or any(ord(c) < 32 or ord(c) == 127 for c in path)
            or any(part in ("", ".", "..") for part in path.split("/"))
        ):
            raise Invalid("invalid_path")
        result.add(path)
    return sorted(result)


def classify(path):
    low = path.casefold()
    parts = low.split("/")
    name = parts[-1]
    if low.startswith(".github/workflows/"):
        return "high", "workflow"
    if name in LOCKFILES:
        return "high", "dependency_lock"
    if name == "dockerfile" or name.startswith("dockerfile.") or name.endswith(".dockerfile"):
        return "high", "container_build"
    tokens = set(re.findall(r"[a-z0-9]+", low))
    labels = tokens & SENSITIVE
    if labels:
        return "high", "sensitive_" + min(labels)
    suffix = PurePosixPath(name).suffix
    if suffix in SOURCE or SOURCE_DIRS.intersection(parts[:-1]):
        return "medium", "source"
    if suffix == ".md" or LOW_DIRS.intersection(parts[:-1]):
        return "low", "documentation_fixture_or_test"
    # An unknown path is not positive evidence of low impact.
    return "medium", "unclassified"


def report(items):
    counts = dict.fromkeys(TIERS, 0)
    rows = []
    for path in items:
        tier, rule = classify(path)
        counts[tier] += 1
        rows.append({"path": path, "tier": tier, "rule": rule})
    tier = next((t for t in reversed(TIERS) if counts[t]), None)
    rc = 3 if tier is None else 0 if tier == "low" else 1
    return rc, {"status": "EMPTY" if tier is None else "SUGGESTED", "tier": tier,
                "counts": counts, "paths": rows}


def cli_args(args):
    formato = None
    operands = []
    i = 0
    while i < len(args):
        arg = args[i]
        if arg == "--formato":
            if formato is not None or i + 1 == len(args) or args[i + 1] not in ("json", "md"):
                raise Invalid("usage")
            formato = args[i + 1]
            i += 2
        else:
            if arg.startswith("--") and arg != "--help":
                raise Invalid("usage")
            operands.append(arg)
            i += 1
    if len(operands) != 1:
        raise Invalid("usage")
    return operands[0], formato or "json"


def markdown_path(path):
    # Use visible Unicode escapes inside the code span, not Markdown/HTML escapes.
    label = "".join(
        c if c.isprintable() and c not in "|`<>&" and not (c.isspace() and i in (0, len(path) - 1))
        else f"\\u{{{ord(c):04X}}}"
        for i, c in enumerate(path)
    )
    return f"`{label}`"


def markdown(result):
    tier = "null" if result["tier"] is None else result["tier"]
    lines = [
        "# Nivel de revisión sugerido por rutas (datos sintéticos)", "",
        f"Estado: {result['status']}", f"Nivel global: {tier}", "",
        *(f"- {name}: {result['counts'][name]}" for name in TIERS), "",
    ]
    if result["paths"]:
        lines.extend(("| ruta | nivel | regla |", "| --- | --- | --- |"))
        lines.extend(
            f"| {markdown_path(row['path'])} | {row['tier']} | {row['rule']} |"
            for row in result["paths"]
        )
    else:
        lines.append("Sin rutas")
    return "\n".join(lines)


def main(argv=None):
    args = sys.argv[1:] if argv is None else argv
    if len(args) == 1 and args[0] in ("--help", "-h"):
        print('{"status":"HELP"}')
        return 0
    formato = "json"
    try:
        path, formato = cli_args(args)
        rc, result = report(paths(read_file(path)))
    except Invalid as exc:
        rc, result = 2, {"status": "INVALID", "reason": str(exc), "tier": None,
                         "counts": None, "paths": []}
    if formato == "md" and rc != 2:
        print(markdown(result))
    else:
        print(json.dumps(result, sort_keys=True, separators=(",", ":"), ensure_ascii=True))
    return rc


if __name__ == "__main__":
    sys.exit(main())
