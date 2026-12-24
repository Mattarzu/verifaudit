"""Strict offline reader for receipt JSON files."""
from __future__ import annotations

import json
import os
import re
import stat
from pathlib import Path

from verifaudit.__main__ import FormatError, MAX_BYTES

_DIGEST = re.compile(r"[0-9a-f]{64}")


def public_label(path: Path) -> str:
    """Return a deterministic label that never resolves to an absolute host path."""
    if path.is_absolute():
        return path.name
    return path.as_posix()


def is_digest(value: object) -> bool:
    return isinstance(value, str) and _DIGEST.fullmatch(value) is not None


def read_regular(path: Path) -> bytes:
    absolute = path.absolute()
    if ".." in absolute.parts:
        raise FormatError("receipt: no se permite .. en la ruta del informe")
    if not all(hasattr(os, flag) for flag in ("O_DIRECTORY", "O_NOFOLLOW", "O_NONBLOCK")):
        raise FormatError("receipt: plataforma sin lectura segura de archivos")
    directory_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    fd = None
    try:
        fd = os.open(absolute.anchor, directory_flags)
        for part in absolute.parts[1:-1]:
            child = os.open(part, directory_flags, dir_fd=fd)
            os.close(fd)
            fd = child
        if len(absolute.parts) < 2:
            raise FormatError("receipt: se requiere un archivo regular")
        observed = os.stat(absolute.name, dir_fd=fd, follow_symlinks=False)
        if not stat.S_ISREG(observed.st_mode):
            raise FormatError("receipt: se requiere un archivo regular")
        leaf = os.open(absolute.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd)
        try:
            info = os.fstat(leaf)
            if (not stat.S_ISREG(info.st_mode)
                    or (info.st_dev, info.st_ino) != (observed.st_dev, observed.st_ino)):
                raise FormatError("receipt: archivo reemplazado o no regular")
            if info.st_size > MAX_BYTES:
                raise FormatError("receipt: informe demasiado grande")
            chunks = bytearray()
            while len(chunks) <= MAX_BYTES:
                block = os.read(leaf, min(65536, MAX_BYTES + 1 - len(chunks)))
                if not block:
                    break
                chunks.extend(block)
            if len(chunks) > MAX_BYTES:
                raise FormatError("receipt: informe demasiado grande")
            return bytes(chunks)
        finally:
            os.close(leaf)
    except OSError as exc:
        raise FormatError("receipt: informe inaccesible o enlace simbólico") from exc
    finally:
        if fd is not None:
            os.close(fd)


def _unique(pairs: list[tuple[str, object]]) -> dict:
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise FormatError("receipt: clave JSON duplicada")
        obj[key] = value
    return obj


def _reject_constant(_value: str) -> None:
    raise FormatError("receipt: constante JSON inválida")


def parse_json(raw: bytes) -> object:
    try:
        return json.loads(raw.decode("utf-8"), object_pairs_hook=_unique,
                          parse_constant=_reject_constant)
    except FormatError:
        raise
    except (UnicodeError, json.JSONDecodeError, RecursionError, ValueError) as exc:
        raise FormatError("receipt: informe JSON inválido") from exc


def load_json(path: Path) -> object:
    return parse_json(read_regular(path))
