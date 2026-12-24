"""Load and validate explicitly supplied, offline tamper evidence."""
from __future__ import annotations

import json
import os
import stat
from pathlib import Path

from verifaudit.__main__ import FormatError, MAX_BYTES

SCHEMA = "verifaudit-tamper/v1"
_FIELDS = {"schema", "base", "head", "findings", "blocking", "warnings"}
_ROW_FIELDS = {"file", "line", "rule", "severity", "detail"}
_SORT_FIELDS = ("file", "line", "rule", "severity", "detail")


def _read_regular(path: Path) -> bytes:
    absolute = path.absolute()
    if ".." in absolute.parts:
        raise FormatError("tamper: no se permite .. en la ruta del informe")
    if not all(hasattr(os, flag) for flag in ("O_DIRECTORY", "O_NOFOLLOW", "O_NONBLOCK")):
        raise FormatError("tamper: plataforma sin lectura segura de archivos")
    # Open each directory without following links; never reopen the checked path.
    directory_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    fd = None
    try:
        fd = os.open(absolute.anchor, directory_flags)
        for part in absolute.parts[1:-1]:
            child = os.open(part, directory_flags, dir_fd=fd)
            os.close(fd)
            fd = child
        if len(absolute.parts) < 2:
            raise FormatError("tamper: se requiere un archivo regular")
        # Reject nonregular entries before opening and compare the descriptor
        # with the observed file so a concurrent replacement is not accepted.
        observed = os.stat(absolute.name, dir_fd=fd, follow_symlinks=False)
        if not stat.S_ISREG(observed.st_mode):
            raise FormatError("tamper: se requiere un archivo regular")
        leaf = os.open(absolute.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd)
        try:
            info = os.fstat(leaf)
            if (not stat.S_ISREG(info.st_mode)
                    or (info.st_dev, info.st_ino) != (observed.st_dev, observed.st_ino)):
                raise FormatError("tamper: archivo reemplazado o no regular")
            if info.st_size > MAX_BYTES:
                raise FormatError("tamper: informe demasiado grande")
            chunks = bytearray()
            while len(chunks) <= MAX_BYTES:
                block = os.read(leaf, min(65536, MAX_BYTES + 1 - len(chunks)))
                if not block:
                    break
                chunks.extend(block)
            if len(chunks) > MAX_BYTES:
                raise FormatError("tamper: informe demasiado grande")
            return bytes(chunks)
        finally:
            os.close(leaf)
    except OSError as exc:
        raise FormatError("tamper: informe inaccesible o enlace simbólico") from exc
    finally:
        if fd is not None:
            os.close(fd)


def _unique(pairs: list[tuple[str, object]]) -> dict:
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise FormatError("tamper: clave JSON duplicada")
        obj[key] = value
    return obj


def _reject_constant(_value: str) -> None:
    raise FormatError("tamper: constante JSON inválida")


def _string(value: object, *, nonempty: bool = True) -> bool:
    if not isinstance(value, str) or (nonempty and not value):
        return False
    try:
        value.encode("utf-8")
    except UnicodeError:
        return False
    return True


def validate_tamper_payload(data: object) -> dict:
    """Reject unknown fields, invalid types, and inconsistent totals; sort rows."""
    if not isinstance(data, dict) or set(data) != _FIELDS or data["schema"] != SCHEMA:
        raise FormatError("tamper: esquema o campos del informe inválidos")
    if not _string(data["base"]) or not _string(data["head"]):
        raise FormatError("tamper: referencias inválidas")
    rows = data["findings"]
    if not isinstance(rows, list):
        raise FormatError("tamper: findings debe ser una lista")
    for row in rows:
        if not isinstance(row, dict) or set(row) != _ROW_FIELDS:
            raise FormatError("tamper: campos de hallazgo inválidos")
        if (not _string(row["file"]) or not _string(row["rule"])
                or not _string(row["detail"], nonempty=False)
                or type(row["line"]) is not int or row["line"] < 0
                or not isinstance(row["severity"], str)
                or row["severity"] not in ("blocking", "warning")):
            raise FormatError("tamper: tipo o valor de hallazgo inválido")
    for key, severity in (("blocking", "blocking"), ("warnings", "warning")):
        if type(data[key]) is not int or data[key] != sum(r["severity"] == severity for r in rows):
            raise FormatError("tamper: conteos no coinciden con hallazgos")
    return {**data, "findings": sorted(rows, key=lambda row: tuple(row[key] for key in _SORT_FIELDS))}


def load_tamper_report(path: Path) -> dict:
    """Reject unknown fields, invalid types, and inconsistent totals; sort rows."""
    try:
        data = json.loads(_read_regular(path).decode("utf-8"),
                          object_pairs_hook=_unique, parse_constant=_reject_constant)
    except (UnicodeError, json.JSONDecodeError, RecursionError) as exc:
        raise FormatError("tamper: informe JSON inválido") from exc
    except ValueError as exc:
        if isinstance(exc, FormatError):
            raise
        raise FormatError("tamper: informe JSON inválido") from exc
    return validate_tamper_payload(data)
