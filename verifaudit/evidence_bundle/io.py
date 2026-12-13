"""Read a fixed layout and publish new bundles without replacing a destination."""
from contextlib import contextmanager
import ctypes
import os
from pathlib import Path
import secrets
import stat

from .core import (MAX_ARTIFACT, MAX_META, Invalid, manifest, need, policy,
                   read_artifacts, review)

_DIR = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
_FILE = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK


@contextmanager
def dir_fd(path, parent=None):
    fd = os.open(path, _DIR, dir_fd=parent)
    try:
        yield fd
    finally:
        os.close(fd)


def read_regular(path, maximum, parent=None):
    fd = os.open(path, _FILE, dir_fd=parent)
    with os.fdopen(fd, "rb") as stream:
        start = os.fstat(stream.fileno())
        need(stat.S_ISREG(start.st_mode) and start.st_nlink == 1, "not_regular_file")
        need(start.st_size <= maximum, "size_limit")
        data = stream.read(maximum + 1)
        end = os.fstat(stream.fileno())
        need(len(data) <= maximum, "size_limit")
        need(len(data) == start.st_size == end.st_size and
             start.st_mtime_ns == end.st_mtime_ns and start.st_ctime_ns == end.st_ctime_ns,
             "unstable_file")
        return data


def exact_layout(fd, expected, code):
    seen = set()
    with os.scandir(fd) as entries:
        for entry in entries:
            need(entry.name in expected, code)
            seen.add(entry.name)
    need(seen == expected, code)


def read_layout(path, assembled):
    with dir_fd(path) as root:
        names = {"artifacts", "manifest.json"} if assembled else {"artifacts"}
        exact_layout(root, names, "invalid_layout")
        header = read_regular("manifest.json", MAX_META, root) if assembled else None
        with dir_fd("artifacts", root) as sub:
            names = {"agentscan.json", "redwatch.json"}
            exact_layout(sub, names, "invalid_layout")
            records = {"artifacts/" + name: read_regular(name, MAX_ARTIFACT, sub)
                       for name in sorted(names)}
            exact_layout(sub, names, "unstable_layout")
        layout = {"artifacts", "manifest.json"} if assembled else {"artifacts"}
        exact_layout(root, layout, "unstable_layout")
        return header, records


def write_regular(fd, name, data):
    created = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                      0o600, dir_fd=fd)
    with os.fdopen(created, "wb") as stream:
        stream.write(data)


def rename_new(fd, source, destination):
    # Linux RENAME_NOREPLACE; fail closed if the kernel/filesystem does not support it.
    rename = getattr(ctypes.CDLL(None, use_errno=True), "renameat2", None)
    need(rename is not None, "safe_rename_unavailable")
    rename.argtypes = (ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p,
                       ctypes.c_uint)
    rename.restype = ctypes.c_int
    need(rename(fd, os.fsencode(source), fd, os.fsencode(destination), 1) == 0,
         "destination_not_published")


def assemble(source, destination, policy_bytes):
    _, records = read_layout(source, False)
    pinned = policy(policy_bytes)
    left, right = read_artifacts(records, pinned)
    header = manifest(records, left, right, policy_bytes)
    path = Path(destination)
    need(bool(path.name) and path.name not in {".", ".."}, "invalid_destination")
    with dir_fd(path.parent) as parent:
        staging = ".evidence-" + secrets.token_hex(16)
        os.mkdir(staging, 0o700, dir_fd=parent)
        published = False
        try:
            with dir_fd(staging, parent) as stage:
                os.mkdir("artifacts", 0o700, dir_fd=stage)
                with dir_fd("artifacts", stage) as artifacts:
                    for filename, data in records.items():
                        write_regular(artifacts, filename.split("/")[1], data)
                write_regular(stage, "manifest.json", header)
            rename_new(parent, staging, path.name)
            published = True
        finally:
            if not published:
                cleanup_stage(parent, staging)
    return header


def cleanup_stage(parent, staging):
    # Only remove our own, fixed staging entries; never recursively follow paths.
    with dir_fd(staging, parent) as stage:
        try:
            with dir_fd("artifacts", stage) as artifacts:
                for name in ("agentscan.json", "redwatch.json"):
                    try:
                        os.unlink(name, dir_fd=artifacts)
                    except FileNotFoundError:
                        pass
            os.rmdir("artifacts", dir_fd=stage)
        except FileNotFoundError:
            pass
        try:
            os.unlink("manifest.json", dir_fd=stage)
        except FileNotFoundError:
            pass
    os.rmdir(staging, dir_fd=parent)


def verify(bundle, policy_bytes, anchor):
    header, records = read_layout(bundle, True)
    return review(header, records, policy_bytes, anchor)
