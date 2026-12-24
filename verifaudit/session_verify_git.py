"""Read-only, bounded Git evidence for session verification; never run repo code."""
from __future__ import annotations

import hashlib
import os
import re
import selectors
import stat
import subprocess
import time
from pathlib import Path

from verifaudit.__main__ import FormatError
from verifaudit.tamper import analyze_test_file
from verifaudit.session_verify import _open_dir, _scan_tamper, is_session_test_path, _ASSERT_LINE

MAX_GIT_OUTPUT = 8 * 1_048_576
MAX_FILE = 16 * 1_048_576
MAX_TEST = 1_048_576
MAX_TOTAL = 256 * 1_048_576
MAX_PATHS = 32768
MAX_META = 100000
OID = re.compile(rb"[0-9a-f]{40}")
MODES = {b"100644", b"100755"}
ERROR = "session-verify: repositorio git inválido, no soportado o fuera de límites"
NOTE = ("El árbol actual no prueba cuándo ocurrió una edición ni qué bytes se probaron. "
        "Todo cambio no ignorado invalida conservadoramente los claims verified; "
        "un árbol limpio no demuestra que coincida con el de la corrida registrada.")


def require(condition):
    if not condition:
        raise FormatError(ERROR)


def relative_path(raw):
    # Git's NUL-delimited output is not line-oriented or shell-quoted.
    try:
        path = raw.decode("utf-8")
    except UnicodeError:
        raise FormatError(ERROR) from None
    require(bool(path) and not path.startswith("/") and all(
        part not in {"", ".", "..", ".git"} for part in path.split("/")))
    return path


def identity(info):
    return (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns,
            stat.S_IFMT(info.st_mode))


class Reader:
    def __init__(self, fd):
        self.fd = fd
        self.deadline = time.monotonic() + 60
        self.total = 0
        require(Path("/usr/bin/git").is_file())
        self.env = {
            "PATH": "/usr/bin:/bin", "HOME": "/nonexistent", "LC_ALL": "C",
            "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_SYSTEM": "/dev/null",
            "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_ATTR_NOSYSTEM": "1",
            "GIT_OPTIONAL_LOCKS": "0", "GIT_TERMINAL_PROMPT": "0",
            "GIT_NO_LAZY_FETCH": "1", "GIT_NO_REPLACE_OBJECTS": "1",
            "GIT_ALLOW_PROTOCOL": "", "GIT_PAGER": "cat", "GIT_EDITOR": "false",
        }

    def git(self, *args, config_only=False, cap=MAX_GIT_OUTPUT):
        deadline = min(self.deadline, time.monotonic() + 10)
        require(deadline > time.monotonic())
        prefix = ["/usr/bin/git", "-c", "core.fsmonitor=false",
                  "-c", "core.hooksPath=/dev/null", "-c", "core.attributesFile=/dev/null",
                  "-c", "core.excludesFile=/dev/null", "-c", "diff.external="]
        if not config_only:
            prefix += ["--git-dir=.git", "--work-tree=."]
        # The config probe is not launched in the audited repository. Explicitly
        # disable includes before letting any command discover repository config.
        proc = subprocess.Popen(prefix + list(args), cwd="/" if config_only else f"/proc/self/fd/{self.fd}",
                                env=self.env, pass_fds=(self.fd,), stdin=subprocess.DEVNULL,
                                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        output = bytearray()
        try:
            with selectors.DefaultSelector() as sel:
                sel.register(proc.stdout, selectors.EVENT_READ)
                while True:
                    left = deadline - time.monotonic()
                    require(left > 0 and bool(sel.select(left)))
                    data = os.read(proc.stdout.fileno(), min(65536, cap + 1 - len(output)))
                    if not data:
                        break
                    output.extend(data)
                    require(len(output) <= cap)
            require(proc.wait(timeout=max(0.001, deadline - time.monotonic())) == 0)
            return bytes(output)
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise FormatError(ERROR) from exc
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()
            proc.stdout.close()

    def validate_metadata(self):
        flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
        meta = os.open(".git", flags, dir_fd=self.fd)
        count = 0
        try:
            stack = [("", os.dup(meta))]
            while stack:
                path, folder = stack.pop()
                try:
                    with os.scandir(folder) as entries:
                        for entry in entries:
                            count += 1
                            require(count <= MAX_META and time.monotonic() < self.deadline)
                            rel = path + entry.name
                            # Gitfiles, alternate object stores, linked/common directories,
                            # sparse/partial clone mechanisms are not accepted.
                            require(rel not in {"commondir", "gitdir", "objects/info/alternates",
                                                "objects/info/http-alternates"}
                                    and not rel.endswith(".promisor"))
                            info = entry.stat(follow_symlinks=False)
                            require(stat.S_ISDIR(info.st_mode) or stat.S_ISREG(info.st_mode))
                            if stat.S_ISDIR(info.st_mode):
                                child = os.open(entry.name, flags, dir_fd=folder)
                                stack.append((rel + "/", child))
                finally:
                    os.close(folder)
        finally:
            for _, folder in stack:
                os.close(folder)
            os.close(meta)

        raw = self.git("config", "--file", f"/proc/self/fd/{self.fd}/.git/config",
                       "--no-includes", "--null", "--list", config_only=True, cap=262144)
        for record in raw.split(b"\0"):
            if not record:
                continue
            key, sep, value = record.partition(b"\n")
            name = key.lower()
            require(not name.startswith((b"include.", b"includeif.", b"extensions.", b"filter."))
                    and name not in {b"core.worktree", b"core.attributesfile", b"core.excludesfile"}
                    and not name.endswith(b".promisor"))
            if name == b"core.repositoryformatversion":
                require(sep and value == b"0")
            if name == b"core.bare":
                require(sep and value.lower() in {b"false", b"no", b"off", b"0"})

    def worktree(self, path, capture=False):
        """Hash the raw regular file without filters or following links."""
        parts = path.split("/")
        fd = os.dup(self.fd)
        try:
            for part in parts[:-1]:
                try:
                    child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
                except FileNotFoundError:
                    return None, None, None
                os.close(fd)
                fd = child
            try:
                before = os.stat(parts[-1], dir_fd=fd, follow_symlinks=False)
            except FileNotFoundError:
                return None, None, None
            require(stat.S_ISREG(before.st_mode) and before.st_size <= MAX_FILE)
            leaf = os.open(parts[-1], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd)
            with os.fdopen(leaf, "rb") as stream:
                observed = os.fstat(stream.fileno())
                require(identity(before) == identity(observed))
                require(not capture or observed.st_size <= MAX_TEST)
                digest = hashlib.sha1(b"blob " + str(observed.st_size).encode() + b"\0")
                count = 0
                chunks = bytearray()
                while True:
                    part = stream.read(65536)
                    if not part:
                        break
                    count += len(part)
                    self.total += len(part)
                    require(count <= MAX_FILE and self.total <= MAX_TOTAL
                            and time.monotonic() < self.deadline)
                    digest.update(part)
                    if capture:
                        chunks.extend(part)
                require(count == observed.st_size and identity(observed) == identity(os.fstat(stream.fileno())))
                mode = b"100755" if observed.st_mode & stat.S_IXUSR else b"100644"
                return digest.hexdigest().encode(), mode, bytes(chunks) if capture else None
        finally:
            os.close(fd)

    def blob(self, oid):
        if oid is None:
            return None
        require(OID.fullmatch(oid))
        raw = self.git("cat-file", "blob", oid.decode(), cap=MAX_TEST)
        self.total += len(raw)
        require(self.total <= MAX_TOTAL)
        require(hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest().encode() == oid)
        return raw.decode("utf-8")

    def tree(self, head):
        result = {}
        for record in self.git("ls-tree", "-rz", "--full-tree", head).split(b"\0"):
            if record:
                header, raw_path = record.split(b"\t", 1)
                mode, kind, oid = header.split(b" ")
                path = relative_path(raw_path)
                require(mode in MODES and kind == b"blob" and OID.fullmatch(oid) and path not in result)
                result[path] = (oid, mode)
                require(len(result) <= MAX_PATHS)
        return result

    def index(self):
        result = {}
        for record in self.git("ls-files", "--stage", "--full-name", "-z").split(b"\0"):
            if record:
                header, raw_path = record.split(b"\t", 1)
                mode, oid, stage = header.split(b" ")
                path = relative_path(raw_path)
                require(mode in MODES and OID.fullmatch(oid) and stage == b"0" and path not in result)
                result[path] = (oid, mode)
                require(len(result) <= MAX_PATHS)
        return result

    def untracked(self):
        rows = [relative_path(raw) for raw in self.git("ls-files", "--others", "--exclude-standard",
                                                       "--full-name", "-z").split(b"\0") if raw]
        require(len(rows) <= MAX_PATHS and len(rows) == len(set(rows)))
        return set(rows)


def status(before, after):
    if before == after:
        return "clean"
    if before is None:
        return "added"
    if after is None:
        return "deleted"
    return "modified"


def tamper(path, version, before, after):
    """Reuse VerifAudit's static test analyzer; don't expose raw source text."""
    if not is_session_test_path(path):
        return []
    action = "delete" if after is None else "edit"
    findings = _scan_tamper(path, action, "", before, after)
    # The session log heuristic intentionally uses truthiness for partial edits;
    # Git supplies full contents, so empty files also deserve AST analysis.
    if path.endswith(".py") and before is not None and after is not None and (not before or not after):
        findings.extend(item.to_dict() for item in analyze_test_file(path, before, after))
    if before and after == "" and any(_ASSERT_LINE.search(line) for line in before.splitlines()):
        findings.append({"line": 1, "rule": "assertion_weakened", "severity": "blocking"})
    rows = {(item["line"], item["rule"], item["severity"]) for item in findings}
    return [{"path": path, "version": version, "line": line, "rule": rule, "severity": severity}
            for line, rule, severity in sorted(rows)]


def inspect_repo(repo):
    try:
        with _open_dir(repo) as fd:
            reader = Reader(fd)
            reader.validate_metadata()
            head = reader.git("rev-parse", "--verify", "HEAD^{commit}").strip()
            require(OID.fullmatch(head))
            head = head.decode()
            tree, index, others = reader.tree(head), reader.index(), reader.untracked()
            require(not (others & set(index)) and len(set(tree) | set(index) | others) <= MAX_PATHS)
            dirty = []
            findings = []
            for path in sorted(set(tree) | set(index) | others):
                base, staged = tree.get(path), index.get(path)
                oid, mode, _ = reader.worktree(path)
                current = (oid, mode) if oid is not None else None
                index_status, worktree_status = status(base, staged), status(staged, current)
                if index_status == worktree_status == "clean":
                    continue
                dirty.append({"path": path, "index": index_status, "worktree": worktree_status})
                if not is_session_test_path(path):
                    continue
                old = reader.blob(base[0] if base else None)
                if index_status != "clean":
                    mid = reader.blob(staged[0] if staged else None)
                    findings.extend(tamper(path, "index", old, mid))
                if worktree_status != "clean" and current != base:
                    check_oid, check_mode, raw = reader.worktree(path, capture=True)
                    require((check_oid, check_mode) == current if current is not None else check_oid is None)
                    new = raw.decode("utf-8") if raw is not None else None
                    findings.extend(tamper(path, "worktree", old, new))
            # Reject an observed index/HEAD/name-set change rather than quietly
            # returning evidence from different Git revisions.
            require(reader.git("rev-parse", "--verify", "HEAD^{commit}").strip().decode() == head
                    and reader.index() == index and reader.untracked() == others)
            return {"head": head, "dirty": dirty, "tamper_findings": findings, "note": NOTE}
    except (OSError, ValueError, RuntimeError, RecursionError) as exc:
        raise FormatError(ERROR) from exc


def crosscheck(result, repo):
    evidence = inspect_repo(repo)
    result["git_crosscheck"] = evidence
    if evidence["dirty"]:
        for row in result["claims"]:
            if row["status"] == "verified":
                row["status"] = "stale"
                row["git_reason"] = "dirty_tree_timing_unverified"
                result["summary"]["verified"] -= 1
                result["summary"]["stale"] += 1
    result["summary"]["tamper_findings"] += len(evidence["tamper_findings"])
    result["ok"] = result["ok"] and not evidence["dirty"] and not evidence["tamper_findings"]
    return result
