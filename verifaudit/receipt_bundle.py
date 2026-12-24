"""Consolidate saved audit receipts without running candidates or writing files."""
from __future__ import annotations

import argparse
import html
import json
import os
import stat
from contextlib import contextmanager
from pathlib import Path

from verifaudit.__main__ import FormatError, MAX_BYTES
from verifaudit.receipt_verify import inspect_receipt

SCHEMA = "verifaudit-receipt-bundle/v1"
MAX_RECEIPTS = 128
MAX_DIRECTORY_ENTRIES = 4096
STATUSES = ("valid_clean", "failed_integrity", "blocking_tamper", "invalid_input")
VERIFY_STATUS = {"valid": "valid_clean", "digest_mismatch": "failed_integrity",
                 "integrity_failure": "failed_integrity", "blocking_tamper": "blocking_tamper"}


@contextmanager
def _directory(path: Path):
    absolute = path.absolute()
    if ".." in absolute.parts or not all(hasattr(os, flag) for flag in ("O_DIRECTORY", "O_NOFOLLOW")):
        raise FormatError("bundle: ruta de directorio inválida")
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    fd = None
    try:
        fd = os.open(absolute.anchor, flags)
        for part in absolute.parts[1:]:
            child = os.open(part, flags, dir_fd=fd)
            os.close(fd)
            fd = child
        yield fd
    except OSError as exc:
        raise FormatError("bundle: directorio inaccesible o enlace simbólico") from exc
    finally:
        if fd is not None:
            os.close(fd)


def _identity(info: os.stat_result) -> tuple[int, ...]:
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns


def _names(fd: int) -> list[str]:
    names = []
    with os.scandir(fd) as entries:
        for count, entry in enumerate(entries, 1):
            if count > MAX_DIRECTORY_ENTRIES:
                raise FormatError("bundle: demasiadas entradas en directorio")
            if entry.name.endswith(".json"):
                try:
                    entry.name.encode("utf-8")
                except UnicodeError as exc:
                    raise FormatError("bundle: nombre no UTF-8") from exc
                names.append(entry.name)
                if len(names) > MAX_RECEIPTS:
                    raise FormatError("bundle: demasiados recibos")
    return sorted(names, key=lambda name: name.encode("utf-8"))


def _invalid(name: str) -> dict:
    return {"file": name, "status": "invalid_input", "verification_status": None,
            "audit_status": None, "task_sha256": None, "receipt_sha256": None,
            "digest_declared": None, "integrity_errors": [], "blocking_findings": None}


def _row(directory: Path, fd: int, name: str) -> dict:
    try:
        before = os.stat(name, dir_fd=fd, follow_symlinks=False)
        if not stat.S_ISREG(before.st_mode) or before.st_size > MAX_BYTES:
            return _invalid(name)
        # The existing verifier uses the strict descriptor-based receipt reader.
        # Check the directory and the entry around that read, without copying or
        # rewriting the receipt. No atomic snapshot of concurrent writers is claimed.
        with _directory(directory) as current:
            if _identity(os.fstat(current)) != _identity(os.fstat(fd)):
                raise FormatError("bundle: directorio reemplazado")
        verified = inspect_receipt(directory.absolute() / name)
        after = os.stat(name, dir_fd=fd, follow_symlinks=False)
        if _identity(before) != _identity(after):
            return _invalid(name)
        with _directory(directory) as current:
            if _identity(os.fstat(current)) != _identity(os.fstat(fd)):
                raise FormatError("bundle: directorio reemplazado")
    except (FormatError, OSError, UnicodeError):
        return _invalid(name)
    return {"file": name, "status": VERIFY_STATUS[verified["status"]],
            "verification_status": verified["status"], "audit_status": verified["audit_status"],
            "task_sha256": verified["task_sha256"], "receipt_sha256": verified["receipt_sha256"],
            "digest_declared": verified["receipt_sha256_declared"] is not None,
            "integrity_errors": verified["integrity_errors"],
            "blocking_findings": (0 if verified["tamper"] is None else verified["tamper"]["blocking"])}


def inspect_bundle(directory: Path) -> dict:
    """Read immediate *.json entries in deterministic UTF-8 filename order."""
    with _directory(directory) as fd:
        before = _identity(os.fstat(fd))
        names = _names(fd)
        rows = [_row(directory, fd, name) for name in names]
        with _directory(directory) as current:
            if _identity(os.fstat(current)) != before or _identity(os.fstat(fd)) != before:
                raise FormatError("bundle: directorio modificado durante la lectura")
    summary = {status: sum(row["status"] == status for row in rows) for status in STATUSES}
    summary["total"] = len(rows)
    ok = bool(rows) and summary["valid_clean"] == len(rows)
    return {"schema": SCHEMA, "ok": ok, "summary": summary, "receipts": rows}


def exit_code(result: dict) -> int:
    summary = result["summary"]
    if not summary["total"] or summary["invalid_input"]:
        return 2
    return 0 if result["ok"] else 1


def _visible(value: object) -> str:
    # Show control characters as text, not terminal/line formatting controls.
    text = "—" if value is None else str(value)
    return "".join(char if char.isprintable() else f"\\u{ord(char):04x}" for char in text)


def _md_cell(value: object) -> str:
    # Treat filename as plain text; disable raw HTML, links and table breaks.
    text = _visible(value)
    return "".join("\\" + char if char in r"\`*_{}[]()#+-.!|<>~&:" else char for char in text)


_COLUMNS = ("file", "status", "verification_status", "audit_status", "receipt_sha256",
            "digest_declared", "blocking_findings")


def render_bundle(result: dict, fmt: str) -> str:
    if fmt == "json":
        return json.dumps(result, ensure_ascii=True, sort_keys=True) + "\n"
    summary = result["summary"]
    if fmt == "md":
        lines = ["# verifaudit receipt-bundle", "", f"Schema: `{SCHEMA}`", "",
                 *[f"- {key}: {summary[key]}" for key in ("total", *STATUSES)], "",
                 "| " + " | ".join(_COLUMNS) + " |", "| " + " | ".join(["---"] * len(_COLUMNS)) + " |"]
        lines.extend("| " + " | ".join(_md_cell(row[key]) for key in _COLUMNS) + " |"
                     for row in result["receipts"])
        return "\n".join(lines) + "\n"
    if fmt == "html":
        parts = ['<!doctype html>', '<html lang="en"><meta charset="utf-8">',
                 '<title>VerifAudit receipt bundle</title>',
                 '<style>body{font:16px system-ui,sans-serif;margin:2rem;color:#182535}'
                 'table{border-collapse:collapse;width:100%;overflow-wrap:anywhere}'
                 'td,th{border:1px solid #cbd5e1;padding:.5rem;text-align:left}</style>',
                 '<h1>VerifAudit receipt bundle</h1>', '<dl>']
        parts.extend(f'<dt>{key}</dt><dd>{summary[key]}</dd>' for key in ("total", *STATUSES))
        parts += ['</dl>', '<table><thead><tr>', *[f'<th scope="col">{key}</th>' for key in _COLUMNS],
                  '</tr></thead><tbody>']
        for row in result["receipts"]:
            parts.append('<tr>' + ''.join('<td>' + html.escape(_visible(row[key]), quote=True).replace(":", "&#58;") + '</td>'
                                         for key in _COLUMNS) + '</tr>')
        parts += ['</tbody></table>', '</html>']
        return '\n'.join(parts) + '\n'
    raise FormatError("bundle: formato no soportado")


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(prog="python -m verifaudit receipt-bundle",
                                     description=__doc__, allow_abbrev=False)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--format", choices=("json", "md", "html"), default="json")
    args = parser.parse_args(argv)
    try:
        result = inspect_bundle(args.directory)
        rendered = render_bundle(result, args.format)
    except (FormatError, OSError, UnicodeError) as exc:
        parser.exit(2, f"Error de formato: {exc if isinstance(exc, FormatError) else 'directorio inaccesible'}\n")
    print(rendered, end="")
    return exit_code(result)
