"""Deterministic SHA-256 receipt for a synthetic task tree.

The digest covers ``tarea.toml`` and every regular file under ``base/``,
``referencia/``, ``tests/``, ``mutantes/`` and ``alternativas/``. Relative
POSIX paths are sorted as UTF-8. Each file contributes path length, path
bytes, content length and the exact file bytes. Symlinks, parent traversal
and special files are rejected with the same rules as ``check``.
"""
from __future__ import annotations

import hashlib
import json
import re
import stat
from pathlib import Path

from verifaudit.__main__ import AREAS, FormatError, check, kind, limited

RECEIPT_SCHEMA = "verifaudit-audit-receipt/v1"
_DIGEST = re.compile(r"[0-9a-f]{64}")


def _walk_files(root: Path, folder: Path) -> list[tuple[str, bytes]]:
    files: list[tuple[str, bytes]] = []
    dirs = [folder]
    while dirs:
        current = dirs.pop()
        for path in sorted(current.iterdir()):
            mode = kind(path)
            if stat.S_ISDIR(mode):
                dirs.append(path)
            elif stat.S_ISREG(mode):
                relative = path.relative_to(root).as_posix()
                files.append((relative, limited(path)))
            else:
                raise FormatError("se requiere un archivo regular o un directorio")
    return files


def task_sha256(root: Path) -> str:
    """Return the canonical SHA-256 digest of a validated task tree."""
    check(root)
    absolute = root.absolute()
    entries = [("tarea.toml", limited(absolute / "tarea.toml"))]
    for area in sorted(AREAS):
        entries.extend(_walk_files(absolute, absolute / area))
    hasher = hashlib.sha256()
    for relative, data in sorted(entries, key=lambda item: item[0].encode("utf-8")):
        path_bytes = relative.encode("utf-8")
        hasher.update(len(path_bytes).to_bytes(4, "big"))
        hasher.update(path_bytes)
        hasher.update(len(data).to_bytes(8, "big"))
        hasher.update(data)
    return hasher.hexdigest()


def attach_receipt(payload: dict, task: Path) -> dict:
    """Copy an audit payload and add the receipt fields without dropping keys."""
    receipt = dict(payload)
    receipt["receipt_schema"] = RECEIPT_SCHEMA
    receipt["task_sha256"] = task_sha256(task)
    return receipt


def _read_report(path: Path) -> dict:
    absolute = path.absolute()
    if ".." in absolute.parts:
        raise FormatError("no se permite .. en la ruta del informe")
    for item in (*reversed(absolute.parents), absolute):
        kind(item)
    if not stat.S_ISREG(kind(absolute)):
        raise FormatError("el informe debe ser un archivo regular")
    raw = limited(absolute)
    try:
        data = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise FormatError("informe JSON inválido") from exc
    if not isinstance(data, dict):
        raise FormatError("informe JSON inválido")
    return data


def verify_receipt(task: Path, report: Path) -> bool:
    """Return True when the report digest matches the current task tree."""
    current = task_sha256(task)
    data = _read_report(report)
    schema = data.get("receipt_schema")
    digest = data.get("task_sha256")
    if schema != RECEIPT_SCHEMA:
        raise FormatError("el informe no declara el esquema de comprobante esperado")
    if not isinstance(digest, str) or _DIGEST.fullmatch(digest) is None:
        raise FormatError("task_sha256 ausente o inválido")
    return digest == current
