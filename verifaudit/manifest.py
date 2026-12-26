"""Deterministic SHA-256 manifests and offline bundle verification.

Walk a report or evidence directory without following symbolic links, emit a
canonical manifest, and later check the same tree for altered, missing or
unexpected files. Optional ``fecha`` and ``seed`` are recorded only when the
caller pins them; wall-clock time is never sampled.
"""
from __future__ import annotations

import argparse
import hashlib
import html
import json
import os
import re
import stat
from contextlib import contextmanager
from datetime import date, datetime
from pathlib import Path

from verifaudit.__main__ import FormatError

MANIFEST_SCHEMA = "verifaudit-manifest/v1"
VERIFY_SCHEMA = "verifaudit-verify/v1"
MANIFEST_VERSION = 1
ALGORITHM = "sha256"
DEFAULT_MANIFEST_NAME = "manifest.json"
MAX_FILE_BYTES = 8 * 1_048_576
MAX_TOTAL_BYTES = 64 * 1_048_576
MAX_FILES = 4096
MAX_DIRECTORY_ENTRIES = 8192
MAX_MANIFEST_BYTES = 1_048_576
FINDING_KINDS = ("altered", "missing", "unexpected")

_DIGEST = re.compile(r"[0-9a-f]{64}")
_SEED = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,127}")
_FECHA_DAY = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}")
_FECHA_INSTANT = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z")
_DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
_FILE_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK

_STYLE = """
:root{--bg:#101316;--panel:#171b1f;--line:#343b40;--ink:#f3f5ed;--muted:#aab2b7;--lime:#c4f765;--coral:#ff927c;--mono:"SFMono-Regular",Consolas,"Liberation Mono",monospace;--sans:Inter,"Helvetica Neue",Arial,sans-serif}
*{box-sizing:border-box}
body,h1,h2,p,table{margin:0}
body{background:var(--bg);color:var(--ink);font:16px/1.48 var(--sans)}
main,header>div,footer{width:min(960px,93%);margin:auto}
header{border-bottom:1px solid var(--line)}
header>div{padding:15px 0}
h1{font-size:clamp(1.8rem,3vw,2.4rem);margin:28px 0 8px}
h2{font-size:1.2rem;margin:28px 0 12px}
.panel{border:1px solid var(--line);background:var(--panel);border-radius:12px;padding:18px 20px;margin:16px 0}
table{width:100%;border-collapse:collapse;font-size:14px}
th,td{border-bottom:1px solid var(--line);text-align:left;padding:8px 6px;vertical-align:top}
footer{padding:28px 0 40px;color:var(--muted);font-size:14px}
""".strip()


def canonical_bytes(value: object) -> bytes:
    """Return canonical UTF-8 JSON with sorted keys and a trailing newline."""
    return (json.dumps(value, ensure_ascii=True, sort_keys=True, separators=(",", ":"),
                       allow_nan=False) + "\n").encode("utf-8")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _require_safe_os() -> None:
    if not all(hasattr(os, flag) for flag in ("O_DIRECTORY", "O_NOFOLLOW", "O_NONBLOCK")):
        raise FormatError("manifest: plataforma sin lectura segura de archivos")


def _absolute_nofollow(path: Path) -> Path:
    absolute = path.absolute()
    if ".." in absolute.parts:
        raise FormatError("manifest: no se permite .. en la ruta")
    # Linux treats // and / as the same root. pathlib preserves the double
    # slash, which otherwise breaks the lexical check for an in-tree manifest.
    if absolute.anchor == "//":
        return Path("/", *absolute.parts[1:])
    return absolute


@contextmanager
def _open_directory(path: Path):
    _require_safe_os()
    absolute = _absolute_nofollow(path)
    fd = None
    try:
        fd = os.open(absolute.anchor, _DIR_FLAGS)
        for part in absolute.parts[1:]:
            child = os.open(part, _DIR_FLAGS, dir_fd=fd)
            os.close(fd)
            fd = child
        yield absolute, fd
    except FormatError:
        raise
    except OSError as exc:
        raise FormatError("manifest: directorio inaccesible o enlace simbólico") from exc
    finally:
        if fd is not None:
            os.close(fd)


def _utf8_name(name: str) -> str:
    if name in {"", ".", ".."} or "/" in name or "\\" in name or "\x00" in name:
        raise FormatError("manifest: nombre de entrada inválido")
    try:
        name.encode("utf-8")
    except UnicodeError as exc:
        raise FormatError("manifest: nombre no UTF-8") from exc
    return name


def safe_relative_path(value: object) -> str:
    """Reject absolute paths, parent traversal and non-POSIX separators."""
    if not isinstance(value, str) or not value or value.startswith("/") or "\\" in value:
        raise FormatError("manifest: ruta relativa inválida")
    if "\x00" in value:
        raise FormatError("manifest: ruta relativa inválida")
    parts = value.split("/")
    if any(part in {"", ".", ".."} for part in parts):
        raise FormatError("manifest: no se permite .. ni componentes vacíos")
    for part in parts:
        _utf8_name(part)
    return value


def _read_regular(dir_fd: int, name: str, observed: os.stat_result) -> bytes:
    if observed.st_size > MAX_FILE_BYTES:
        raise FormatError("manifest: archivo demasiado grande")
    try:
        leaf = os.open(name, _FILE_FLAGS, dir_fd=dir_fd)
    except OSError as exc:
        raise FormatError("manifest: archivo inaccesible o enlace simbólico") from exc
    try:
        info = os.fstat(leaf)
        if (not stat.S_ISREG(info.st_mode)
                or (info.st_dev, info.st_ino) != (observed.st_dev, observed.st_ino)):
            raise FormatError("manifest: archivo reemplazado o no regular")
        chunks = bytearray()
        while len(chunks) <= MAX_FILE_BYTES:
            block = os.read(leaf, min(65536, MAX_FILE_BYTES + 1 - len(chunks)))
            if not block:
                break
            chunks.extend(block)
        end = os.fstat(leaf)
        if len(chunks) > MAX_FILE_BYTES:
            raise FormatError("manifest: archivo demasiado grande")
        if (len(chunks) != info.st_size or info.st_size != end.st_size
                or info.st_mtime_ns != end.st_mtime_ns or info.st_ctime_ns != end.st_ctime_ns):
            raise FormatError("manifest: archivo modificado durante la lectura")
        return bytes(chunks)
    finally:
        os.close(leaf)


def _walk(fd: int, prefix: str, skip: str | None, files: list[tuple[str, bytes]],
          counters: dict[str, int]) -> None:
    names: list[str] = []
    with os.scandir(fd) as entries:
        for entry in entries:
            counters["entries"] += 1
            if counters["entries"] > MAX_DIRECTORY_ENTRIES:
                raise FormatError("manifest: demasiadas entradas en el árbol")
            names.append(_utf8_name(entry.name))
    for name in sorted(names, key=lambda item: item.encode("utf-8")):
        relative = f"{prefix}/{name}" if prefix else name
        try:
            observed = os.stat(name, dir_fd=fd, follow_symlinks=False)
        except OSError as exc:
            raise FormatError("manifest: entrada inaccesible") from exc
        if stat.S_ISLNK(observed.st_mode):
            raise FormatError("manifest: no se permiten enlaces simbólicos")
        if stat.S_ISDIR(observed.st_mode):
            try:
                child = os.open(name, _DIR_FLAGS, dir_fd=fd)
            except OSError as exc:
                raise FormatError("manifest: directorio inaccesible o enlace simbólico") from exc
            try:
                _walk(child, relative, skip, files, counters)
            finally:
                os.close(child)
            continue
        if not stat.S_ISREG(observed.st_mode):
            raise FormatError("manifest: se requiere un archivo regular o un directorio")
        if skip is not None and relative == skip:
            counters["skipped"] = 1
            continue
        data = _read_regular(fd, name, observed)
        counters["bytes"] += len(data)
        if counters["bytes"] > MAX_TOTAL_BYTES:
            raise FormatError("manifest: el árbol supera el tamaño máximo")
        files.append((relative, data))
        if len(files) > MAX_FILES:
            raise FormatError("manifest: demasiados archivos")


def collect_files(root: Path, skip: str | None = None) -> list[tuple[str, bytes]]:
    """Return regular files as sorted (relative POSIX path, bytes) pairs."""
    files: list[tuple[str, bytes]] = []
    counters = {"entries": 0, "bytes": 0, "skipped": 0}
    with _open_directory(root) as (_absolute, fd):
        before = os.fstat(fd)
        _walk(fd, "", skip, files, counters)
        # A new in-tree manifest will itself count as an entry during verify.
        if skip is not None and not counters["skipped"] and counters["entries"] == MAX_DIRECTORY_ENTRIES:
            raise FormatError("manifest: demasiadas entradas en el árbol")
        after = os.fstat(fd)
        if (before.st_dev, before.st_ino, before.st_mtime_ns, before.st_ctime_ns) != (
                after.st_dev, after.st_ino, after.st_mtime_ns, after.st_ctime_ns):
            raise FormatError("manifest: directorio modificado durante la lectura")
    files.sort(key=lambda item: item[0].encode("utf-8"))
    return files


def _relative_inside(root: Path, target: Path) -> str | None:
    root_abs = _absolute_nofollow(root)
    target_abs = _absolute_nofollow(target)
    try:
        relative = target_abs.relative_to(root_abs)
    except ValueError:
        return None
    if not relative.parts or ".." in relative.parts:
        return None
    return relative.as_posix()


def parse_fecha(value: str | None) -> str | None:
    if value is None:
        return None
    if _FECHA_DAY.fullmatch(value):
        try:
            date.fromisoformat(value)
        except ValueError as exc:
            raise FormatError("manifest: fecha inválida") from exc
        return value
    if _FECHA_INSTANT.fullmatch(value):
        try:
            datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ")
        except ValueError as exc:
            raise FormatError("manifest: fecha inválida") from exc
        return value
    raise FormatError("manifest: fecha debe ser YYYY-MM-DD o YYYY-MM-DDTHH:MM:SSZ")


def parse_seed(value: str | None) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str) or _SEED.fullmatch(value) is None:
        raise FormatError("manifest: seed inválido")
    return value


def build_manifest(root: Path, *, fecha: str | None = None, seed: str | None = None,
                   skip: str | None = None) -> dict:
    """Build a deterministic manifest for regular files under ``root``."""
    pinned_fecha = parse_fecha(fecha)
    pinned_seed = parse_seed(seed)
    rows = []
    for relative, data in collect_files(root, skip=skip):
        rows.append({
            "bytes": len(data),
            "path": relative,
            "sha256": sha256_hex(data),
        })
    payload = {
        "algorithm": ALGORITHM,
        "files": rows,
        "schema": MANIFEST_SCHEMA,
        "version": MANIFEST_VERSION,
    }
    if pinned_fecha is not None:
        payload["fecha"] = pinned_fecha
    if pinned_seed is not None:
        payload["seed"] = pinned_seed
    return payload


def _unique(pairs: list[tuple[str, object]]) -> dict:
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise FormatError("manifest: clave JSON duplicada")
        obj[key] = value
    return obj


def _reject_constant(_value: str) -> None:
    raise FormatError("manifest: constante JSON inválida")


def parse_json(raw: bytes) -> object:
    try:
        return json.loads(raw.decode("utf-8"), object_pairs_hook=_unique,
                          parse_constant=_reject_constant)
    except FormatError:
        raise
    except (UnicodeError, json.JSONDecodeError, RecursionError, ValueError) as exc:
        raise FormatError("manifest: JSON inválido") from exc


def _read_manifest_bytes(path: Path) -> bytes:
    _require_safe_os()
    absolute = _absolute_nofollow(path)
    fd = None
    try:
        fd = os.open(absolute.anchor, _DIR_FLAGS)
        for part in absolute.parts[1:-1]:
            child = os.open(part, _DIR_FLAGS, dir_fd=fd)
            os.close(fd)
            fd = child
        if len(absolute.parts) < 2:
            raise FormatError("manifest: se requiere un archivo regular")
        observed = os.stat(absolute.name, dir_fd=fd, follow_symlinks=False)
        if stat.S_ISLNK(observed.st_mode) or not stat.S_ISREG(observed.st_mode):
            raise FormatError("manifest: se requiere un archivo regular")
        if observed.st_size > MAX_MANIFEST_BYTES:
            raise FormatError("manifest: manifiesto demasiado grande")
        return _read_regular(fd, absolute.name, observed)
    except FormatError:
        raise
    except OSError as exc:
        raise FormatError("manifest: manifiesto inaccesible o enlace simbólico") from exc
    finally:
        if fd is not None:
            os.close(fd)


def load_manifest(path: Path) -> tuple[dict, bytes]:
    raw = _read_manifest_bytes(path)
    data = parse_json(raw)
    if not isinstance(data, dict):
        raise FormatError("manifest: el manifiesto debe ser un objeto JSON")
    allowed = {"algorithm", "fecha", "files", "schema", "seed", "version"}
    required = {"algorithm", "files", "schema", "version"}
    if set(data) - allowed or not required <= set(data):
        raise FormatError("manifest: campos de manifiesto inválidos")
    if data["schema"] != MANIFEST_SCHEMA:
        raise FormatError("manifest: esquema de manifiesto no soportado")
    if data["algorithm"] != ALGORITHM:
        raise FormatError("manifest: algoritmo no soportado")
    if type(data["version"]) is not int or data["version"] != MANIFEST_VERSION:
        raise FormatError("manifest: versión de manifiesto no soportada")
    if "fecha" in data:
        parse_fecha(data["fecha"] if isinstance(data["fecha"], str) else "")
    if "seed" in data:
        parse_seed(data["seed"] if isinstance(data["seed"], str) else "")
    files = data["files"]
    if not isinstance(files, list) or len(files) > MAX_FILES:
        raise FormatError("manifest: lista de archivos inválida")
    seen: set[str] = set()
    rows = []
    previous = None
    for row in files:
        if not isinstance(row, dict) or set(row) != {"bytes", "path", "sha256"}:
            raise FormatError("manifest: entrada de archivo inválida")
        relative = safe_relative_path(row["path"])
        if relative in seen:
            raise FormatError("manifest: ruta duplicada en el manifiesto")
        seen.add(relative)
        if previous is not None and relative.encode("utf-8") < previous:
            raise FormatError("manifest: archivos fuera de orden")
        previous = relative.encode("utf-8")
        size = row["bytes"]
        digest = row["sha256"]
        if type(size) is not int or size < 0 or size > MAX_FILE_BYTES:
            raise FormatError("manifest: tamaño de archivo inválido")
        if not isinstance(digest, str) or _DIGEST.fullmatch(digest) is None:
            raise FormatError("manifest: hash inválido")
        rows.append({"bytes": size, "path": relative, "sha256": digest})
    payload = {
        "algorithm": ALGORITHM,
        "files": rows,
        "schema": MANIFEST_SCHEMA,
        "version": MANIFEST_VERSION,
    }
    if "fecha" in data:
        payload["fecha"] = data["fecha"]
    if "seed" in data:
        payload["seed"] = data["seed"]
    return payload, raw


def _write_regular(path: Path, data: bytes) -> None:
    """Publish complete bytes without ever opening an existing file for writing."""
    absolute = _absolute_nofollow(path)
    parent = absolute.parent
    if not absolute.name or absolute.name in {".", ".."}:
        raise FormatError("manifest: destino de salida inválido")
    with _open_directory(parent) as (_parent, fd):
        try:
            observed = os.stat(absolute.name, dir_fd=fd, follow_symlinks=False)
        except FileNotFoundError:
            observed = None
        except OSError as exc:
            raise FormatError("manifest: destino inaccesible") from exc
        if observed is not None:
            if not stat.S_ISREG(observed.st_mode) or observed.st_nlink != 1:
                raise FormatError("manifest: se requiere un archivo regular sin enlaces adicionales")
            if observed.st_size == len(data) and _read_regular(fd, absolute.name, observed) == data:
                return
            raise FormatError("manifest: el destino ya existe con otro contenido")

        # Linux O_TMPFILE keeps partial writes out of the evidence tree. Linking
        # the open inode is atomic and fails if a competing writer took the name.
        if not hasattr(os, "O_TMPFILE"):
            raise FormatError("manifest: plataforma sin publicación segura")
        try:
            created = os.open(".", os.O_WRONLY | os.O_TMPFILE, 0o600, dir_fd=fd)
            try:
                remaining = memoryview(data)
                while remaining:
                    count = os.write(created, remaining)
                    if count <= 0:
                        raise FormatError("manifest: escritura incompleta")
                    remaining = remaining[count:]
                os.fsync(created)
                os.link(f"/proc/self/fd/{created}", absolute.name,
                        dst_dir_fd=fd, follow_symlinks=True)
            finally:
                os.close(created)
        except OSError as exc:
            raise FormatError("manifest: no se pudo publicar el manifiesto de forma segura") from exc


def write_manifest(root: Path, destination: Path | None, *, fecha: str | None = None,
                   seed: str | None = None) -> tuple[dict, bytes]:
    skip = _relative_inside(root, destination) if destination is not None else None
    if skip is not None:
        safe_relative_path(skip)
    payload = build_manifest(root, fecha=fecha, seed=seed, skip=skip)
    raw = canonical_bytes(payload)
    if len(raw) > MAX_MANIFEST_BYTES:
        raise FormatError("manifest: manifiesto demasiado grande")
    if destination is not None:
        _write_regular(destination, raw)
    return payload, raw


def _finding(kind: str, path: str, detail: str) -> dict:
    return {"detail": detail, "kind": kind, "path": path}


def verify_bundle(root: Path, manifest_path: Path | None = None) -> dict:
    """Compare on-disk files with a manifest and return a deterministic report."""
    chosen = manifest_path if manifest_path is not None else root / DEFAULT_MANIFEST_NAME
    payload, raw = load_manifest(chosen)
    skip = _relative_inside(root, chosen)
    if skip is not None and any(row["path"] == skip for row in payload["files"]):
        raise FormatError("manifest: el manifiesto no debe listarse a sí mismo")
    on_disk = {relative: data for relative, data in collect_files(root, skip=skip)}
    expected = {row["path"]: row for row in payload["files"]}
    findings: list[dict] = []
    matched = 0
    for path, row in expected.items():
        data = on_disk.get(path)
        if data is None:
            findings.append(_finding("missing", path, "archivo listado ausente en disco"))
            continue
        digest = sha256_hex(data)
        if len(data) != row["bytes"] or digest != row["sha256"]:
            findings.append(_finding(
                "altered", path,
                f"esperado {row['sha256']} ({row['bytes']} bytes); "
                f"observado {digest} ({len(data)} bytes)",
            ))
            continue
        matched += 1
    for path in on_disk:
        if path not in expected:
            findings.append(_finding("unexpected", path, "archivo presente y no listado"))
    findings.sort(key=lambda item: (item["kind"], item["path"].encode("utf-8")))
    counts = {
        "altered": sum(item["kind"] == "altered" for item in findings),
        "files": len(expected),
        "matched": matched,
        "missing": sum(item["kind"] == "missing" for item in findings),
        "unexpected": sum(item["kind"] == "unexpected" for item in findings),
    }
    ok = not findings
    return {
        "counts": counts,
        "fecha": payload.get("fecha"),
        "findings": findings,
        "manifest_schema": payload["schema"],
        "manifest_sha256": sha256_hex(raw),
        "ok": ok,
        "schema": VERIFY_SCHEMA,
        "seed": payload.get("seed"),
        "status": "valid" if ok else "tampered",
        "version": payload["version"],
    }


def exit_code(result: dict) -> int:
    return 0 if result["ok"] else 1


def _visible(value: object) -> str:
    text = "—" if value is None else str(value)
    return "".join(char if char.isprintable() else f"\\u{ord(char):04x}" for char in text)


def _md_cell(value: object) -> str:
    text = _visible(value)
    return "".join("\\" + char if char in r"\`*_{}[]()#+-.!|<>~&:" else char for char in text)


def _html_text(value: object) -> str:
    text = html.escape(_visible(value), quote=True)
    lowered = text.lower()
    for token, replacement in (
        ("javascript:", "javascript&#58;"),
        ("https://", "https&#58;//"),
        ("http://", "http&#58;//"),
    ):
        start = 0
        pieces = []
        cursor = 0
        haystack = lowered
        while True:
            index = haystack.find(token, start)
            if index < 0:
                pieces.append(text[cursor:])
                break
            pieces.append(text[cursor:index])
            pieces.append(replacement)
            cursor = index + len(token)
            start = cursor
        text = "".join(pieces)
        lowered = text.lower()
    return text


def render_verify_markdown(result: dict) -> str:
    counts = result["counts"]
    lines = [
        "# verifaudit verify",
        "",
        f"- schema: `{result['schema']}`",
        f"- status: {_md_cell(result['status'])}",
        f"- ok: {str(result['ok']).lower()}",
        f"- manifest_schema: `{result['manifest_schema']}`",
        f"- manifest_sha256: `{result['manifest_sha256']}`",
        f"- fecha: {_md_cell(result['fecha'])}",
        f"- seed: {_md_cell(result['seed'])}",
        "",
        "## Conteos",
        "",
        *[f"- {key}: {counts[key]}" for key in
          ("files", "matched", "altered", "missing", "unexpected")],
        "",
        "## Hallazgos",
        "",
    ]
    if result["findings"]:
        lines += ["| kind | path | detail |", "| --- | --- | --- |"]
        for row in result["findings"]:
            lines.append(
                f"| {_md_cell(row['kind'])} | {_md_cell(row['path'])} | {_md_cell(row['detail'])} |"
            )
    else:
        lines.append("Sin hallazgos.")
    return "\n".join(lines) + "\n"


def render_verify_html(result: dict) -> str:
    counts = result["counts"]
    rows = result["findings"]
    if rows:
        body = "".join(
            "<tr>"
            f"<td>{_html_text(row['kind'])}</td>"
            f"<td>{_html_text(row['path'])}</td>"
            f"<td>{_html_text(row['detail'])}</td>"
            "</tr>"
            for row in rows
        )
    else:
        body = "<tr><td>—</td><td>—</td><td>—</td></tr>"
    count_items = "".join(
        f"<p>{_html_text(key)}: {_html_text(counts[key])}</p>"
        for key in ("files", "matched", "altered", "missing", "unexpected")
    )
    return f"""<!doctype html>
<html lang="es-AR">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="dark">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<title>VerifAudit · verify</title>
<style>
{_STYLE}
</style>
</head>
<body>
<header><div>VerifAudit · verify offline</div></header>
<main>
<h1>Verificación de manifiesto</h1>
<section class="panel">
<p>Estado: {_html_text(result['status'])}</p>
<p>schema: {_html_text(result['schema'])}</p>
<p>manifest_sha256: {_html_text(result['manifest_sha256'])}</p>
<p>fecha: {_html_text(result['fecha'])} · seed: {_html_text(result['seed'])}</p>
</section>
<section class="panel">
<h2>Conteos</h2>
{count_items}
</section>
<section class="panel">
<h2>Hallazgos</h2>
<table><thead><tr><th scope="col">kind</th><th scope="col">path</th><th scope="col">detail</th></tr></thead><tbody>{body}</tbody></table>
</section>
</main>
<footer>VerifAudit · informe HTML local, sin red ni dependencias externas.</footer>
</body>
</html>
"""


def render_verify(result: dict, fmt: str) -> str:
    if fmt == "json":
        return json.dumps(result, ensure_ascii=True, sort_keys=True) + "\n"
    if fmt == "md":
        return render_verify_markdown(result)
    if fmt == "html":
        return render_verify_html(result)
    raise FormatError("manifest: formato no soportado")


def main(argv: list[str]) -> int:
    if not argv or argv[0] not in {"manifest", "verify"}:
        raise FormatError("manifest: comando inválido")
    command = argv[0]
    if command == "manifest":
        parser = argparse.ArgumentParser(
            prog="python -m verifaudit manifest",
            description="Genera un manifiesto SHA-256 determinista de un directorio de evidencia.",
            allow_abbrev=False,
        )
        parser.add_argument("directory", type=Path)
        parser.add_argument("--out", type=Path, help="crea el manifiesto sin sobrescribir archivos")
        parser.add_argument("--fecha", help="fecha fijada YYYY-MM-DD o YYYY-MM-DDTHH:MM:SSZ")
        parser.add_argument("--seed", help="semilla fijada; no se genera al azar")
        args = parser.parse_args(argv[1:])
        try:
            _payload, raw = write_manifest(args.directory, args.out, fecha=args.fecha, seed=args.seed)
        except (FormatError, OSError, UnicodeError) as exc:
            reason = str(exc) if isinstance(exc, FormatError) else "directorio o destino inaccesible"
            parser.exit(2, f"Error de formato: {reason}\n")
        print(raw.decode("utf-8"), end="")
        return 0
    parser = argparse.ArgumentParser(
        prog="python -m verifaudit verify",
        description="Verifica un directorio contra un manifiesto SHA-256, sin red.",
        allow_abbrev=False,
    )
    parser.add_argument("directory", type=Path)
    parser.add_argument("--manifest", type=Path, help="manifiesto; por defecto DIRECTORY/manifest.json")
    parser.add_argument("--format", choices=("json", "md", "html"), default="json")
    args = parser.parse_args(argv[1:])
    try:
        result = verify_bundle(args.directory, args.manifest)
        rendered = render_verify(result, args.format)
    except (FormatError, OSError, UnicodeError) as exc:
        reason = str(exc) if isinstance(exc, FormatError) else "directorio o manifiesto inaccesible"
        parser.exit(2, f"Error de formato: {reason}\n")
    print(rendered, end="")
    return exit_code(result)
