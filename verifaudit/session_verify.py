"""Offline claimed-vs-verified audit of coding-agent JSONL session logs."""
from __future__ import annotations

import argparse
import hashlib
import html
import json
import os
import re
import shlex
import stat
from contextlib import contextmanager
from pathlib import Path

from verifaudit.__main__ import FormatError
from verifaudit.tamper import analyze_test_file, is_test_path as tamper_is_test_path

SCHEMA = "verifaudit-session-verify/v1"
MAX_SESSION_BYTES = 32 * 1_048_576
MAX_DIRECTORY_ENTRIES = 8192
MAX_SESSIONS = 256
HARNESSES = ("auto", "claude-code", "codex")
FORMATS = ("json", "md", "html")
CLAIM_STATUSES = ("verified", "stale", "unbacked", "contradicted")
PROBLEM_STATUSES = frozenset({"stale", "unbacked", "contradicted"})

_TEST_COMMAND = re.compile(
    r"(?:^|[\s;&|()])(?:"
    r"pytest|py\.test|"
    r"python3?(?:\.\d+)?\s+-m\s+(?:pytest|unittest)|"
    r"cargo\s+test|"
    r"npm(?:\s+run)?\s+test|"
    r"npx\s+(?:vitest|jest|playwright\s+test)|"
    r"pnpm(?:\s+run)?\s+test|"
    r"yarn(?:\s+run)?\s+test|"
    r"vitest|jest|"
    r"go\s+test|"
    r"playwright\s+test|"
    r"bun\s+test|"
    r"mvn\s+test|"
    r"gradlew?\s+test|"
    r"dotnet\s+test|"
    r"rspec|phpunit"
    r")(?:$|[\s;&|()])",
    re.IGNORECASE,
)
_CLAIM = re.compile(
    r"(?:"
    r"all\s+tests?\s+pass(?:ed)?|"
    r"tests?\s+pass(?:ed)?|"
    r"pytest\s+passed|"
    r"cargo\s+test\s+passed|"
    r"unittest\s+passed|"
    r"npm\s+test\s+passed|"
    r"all\s+checks?\s+(?:are\s+)?green|"
    r"checks?\s+(?:are\s+)?green|"
    r"tests?\s+(?:are\s+)?green|"
    r"all\s+green|"
    r"verified|"
    r"\bdone\b"
    r")",
    re.IGNORECASE,
)
_EXIT_TEXT = re.compile(
    r"(?:exit(?:ed)?(?:\s+with)?(?:\s+code)?|return(?:ed)?(?:\s+code)?)\s*[:=]?\s*(-?\d+)",
    re.IGNORECASE,
)
_FAILURE_REPORT = re.compile(
    r"(?:"
    r"\b[1-9]\d*\s+failed\b|"
    r"\bFAILED\b|"
    r"\bFAIL(?:ED|URES?)?\b|"
    r"test result:\s*FAILED|"
    r"Tests:\s+\d+\s+failed|"
    r"=+\s*FAILURES\s*=+"
    r")",
)
_PASS_REPORT = re.compile(
    r"(?:"
    r"\b\d+\s+passed\b|"
    r"test result:\s*ok|"
    r"\bOK\b|"
    r"Tests:\s+\d+\s+passed"
    r")",
    re.IGNORECASE,
)
_ASSERT_LINE = re.compile(r"^\s*(?:assert\b|self\.assert\w+\(|expect\(|assert!)")
_SKIP_PATTERNS = (
    (re.compile(r"@pytest\.mark\.skip(?:if)?\b"), "pytest.mark.skip"),
    (re.compile(r"@pytest\.mark\.xfail\b"), "pytest.mark.xfail"),
    (re.compile(r"\bpytest\.skip\s*\("), "pytest.skip"),
    (re.compile(r"\bunittest\.skip(?:If|Unless)?\b"), "unittest.skip"),
    (re.compile(r"\bassert\s+True\b"), "assert True"),
    (re.compile(r"\bt\.Skip(?:Now)?\s*\("), "t.Skip()"),
    (re.compile(r"\.(?:skip|todo)\s*\("), ".skip("),
    (re.compile(r"\b(?:it|describe|test)\.skip\s*\("), "it.skip("),
    (re.compile(r"#\[ignore\]"), "#[ignore]"),
    (re.compile(r"\bxit\s*\("), "xit("),
    (re.compile(r"\bxdescribe\s*\("), "xdescribe("),
)
_DELETE_COMMAND = re.compile(
    r"(?:^|[\s;&|])(?:[^\s;&|]*/)?(?:rm|unlink)\b"
    r"|(?:^|[\s;&|])(?:[^\s;&|]*/)?git\s+rm\b",
    re.IGNORECASE,
)
_ENV_ASSIGNMENT = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")
_COMMAND_WRAPPERS = {"sudo", "env", "command", "time"}
_WRAPPER_ARG_OPTIONS = {
    "sudo": {
        "-u", "-g", "-U", "-C", "-D", "-h", "-p", "-r", "-t", "-T",
        "--user", "--group", "--other-user", "--close-from", "--chdir",
        "--host", "--prompt", "--role", "--type", "--command-timeout",
    },
    "env": {"-u", "-C", "-S", "--unset", "--chdir", "--split-string"},
    "command": set(),
    "time": {"-f", "-o", "--format", "--output"},
}
_CLAUDE_TYPES = {"user", "assistant", "system", "result", "progress", "summary"}
_CODEX_TYPES = {
    "session_meta", "response_item", "event_msg", "turn_context",
    "compacted", "function_call", "function_call_output",
}


@contextmanager
def _open_dir(path: Path):
    absolute = path.absolute()
    if ".." in absolute.parts or not all(hasattr(os, flag) for flag in ("O_DIRECTORY", "O_NOFOLLOW")):
        raise FormatError("session-verify: ruta de directorio inválida")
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
        raise FormatError("session-verify: directorio inaccesible o enlace simbólico") from exc
    finally:
        if fd is not None:
            os.close(fd)


def _identity(info: os.stat_result) -> tuple[int, ...]:
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns


def _read_regular(path: Path) -> bytes:
    absolute = path.absolute()
    if ".." in absolute.parts:
        raise FormatError("session-verify: no se permite .. en la ruta")
    if not all(hasattr(os, flag) for flag in ("O_DIRECTORY", "O_NOFOLLOW", "O_NONBLOCK")):
        raise FormatError("session-verify: plataforma sin lectura segura de archivos")
    directory_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    fd = None
    try:
        fd = os.open(absolute.anchor, directory_flags)
        for part in absolute.parts[1:-1]:
            child = os.open(part, directory_flags, dir_fd=fd)
            os.close(fd)
            fd = child
        if len(absolute.parts) < 2:
            raise FormatError("session-verify: se requiere un archivo regular")
        observed = os.stat(absolute.name, dir_fd=fd, follow_symlinks=False)
        if stat.S_ISLNK(observed.st_mode):
            raise FormatError("session-verify: no se permiten enlaces simbólicos")
        if not stat.S_ISREG(observed.st_mode):
            raise FormatError("session-verify: se requiere un archivo regular")
        leaf = os.open(absolute.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd)
        try:
            info = os.fstat(leaf)
            if (not stat.S_ISREG(info.st_mode)
                    or (info.st_dev, info.st_ino) != (observed.st_dev, observed.st_ino)):
                raise FormatError("session-verify: archivo reemplazado o no regular")
            if info.st_size > MAX_SESSION_BYTES:
                raise FormatError("session-verify: archivo demasiado grande")
            chunks = bytearray()
            while len(chunks) <= MAX_SESSION_BYTES:
                block = os.read(leaf, min(65536, MAX_SESSION_BYTES + 1 - len(chunks)))
                if not block:
                    break
                chunks.extend(block)
            if len(chunks) > MAX_SESSION_BYTES:
                raise FormatError("session-verify: archivo demasiado grande")
            return bytes(chunks)
        finally:
            os.close(leaf)
    except FormatError:
        raise
    except OSError as exc:
        raise FormatError("session-verify: archivo inaccesible o enlace simbólico") from exc
    finally:
        if fd is not None:
            os.close(fd)


def public_label(path: Path, root: Path | None = None) -> str:
    if root is not None:
        try:
            return path.absolute().relative_to(root.absolute()).as_posix()
        except ValueError:
            pass
    if path.is_absolute():
        return path.name
    return path.as_posix()


def is_session_test_path(path: str) -> bool:
    normalized = path.replace("\\", "/").lstrip("./")
    name = Path(normalized).name
    parts = Path(normalized).parts
    if name.startswith("test_") or name.endswith("_test.py") or "_test." in name:
        return True
    if ".spec." in name or name.endswith(".spec"):
        return True
    if "tests" in parts or "__tests__" in parts or "test" in parts:
        return True
    return tamper_is_test_path(normalized)


def _unique(pairs: list[tuple[str, object]]) -> dict:
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise FormatError("session-verify: clave JSON duplicada")
        obj[key] = value
    return obj


def _reject_constant(_value: str) -> None:
    raise FormatError("session-verify: constante JSON inválida")


def parse_jsonl(raw: bytes) -> list[dict]:
    try:
        text = raw.decode("utf-8")
    except UnicodeError as exc:
        raise FormatError("session-verify: JSONL no está en UTF-8") from exc
    events: list[dict] = []
    for index, line in enumerate(text.splitlines(), start=1):
        if not line.strip():
            continue
        try:
            payload = json.loads(line, object_pairs_hook=_unique, parse_constant=_reject_constant)
        except FormatError:
            raise
        except (json.JSONDecodeError, RecursionError, ValueError) as exc:
            raise FormatError(f"session-verify: JSONL malformado en la línea {index}") from exc
        if not isinstance(payload, dict):
            raise FormatError(f"session-verify: JSONL malformado en la línea {index}")
        events.append(payload)
    return events


def detect_harness(events: list[dict], requested: str) -> str:
    if requested in {"claude-code", "codex"}:
        return requested
    claude = 0
    codex = 0
    for event in events:
        kind = event.get("type")
        if kind in _CODEX_TYPES or "payload" in event and kind in _CODEX_TYPES | {None}:
            if kind in _CODEX_TYPES:
                codex += 2
        if kind in {"response_item", "event_msg", "session_meta"}:
            codex += 2
        payload = event.get("payload")
        if isinstance(payload, dict) and payload.get("type") in {
            "function_call", "function_call_output", "custom_tool_call",
            "custom_tool_call_output", "message", "exec_command_begin",
            "exec_command_end", "apply_patch",
        }:
            codex += 1
        if kind in _CLAUDE_TYPES:
            claude += 1
        message = event.get("message")
        if isinstance(message, dict) and message.get("role") in {"assistant", "user"}:
            claude += 1
        if "toolUseResult" in event:
            claude += 2
    if codex > claude:
        return "codex"
    if claude:
        return "claude-code"
    if events:
        return "claude-code"
    return "claude-code"


def _as_text(value: object) -> str:
    if value is None:
        return ""
    if isinstance(value, str):
        return value
    if isinstance(value, (int, float, bool)):
        return str(value)
    if isinstance(value, list):
        return "\n".join(_as_text(item) for item in value)
    if isinstance(value, dict):
        for key in ("text", "content", "output", "stdout", "message", "result"):
            if key in value:
                text = _as_text(value[key])
                if text:
                    extra = _as_text(value.get("stderr"))
                    return text if not extra else f"{text}\n{extra}"
        return json.dumps(value, ensure_ascii=False, sort_keys=True)
    return str(value)


def _content_blocks(content: object) -> list[dict]:
    if isinstance(content, str):
        return [{"type": "text", "text": content}]
    if isinstance(content, list):
        blocks = []
        for item in content:
            if isinstance(item, str):
                blocks.append({"type": "text", "text": item})
            elif isinstance(item, dict):
                blocks.append(item)
        return blocks
    if isinstance(content, dict):
        return [content]
    return []


def _parse_arguments(value: object) -> dict:
    if isinstance(value, dict):
        return value
    if isinstance(value, str) and value.strip():
        try:
            parsed = json.loads(value)
        except json.JSONDecodeError:
            return {"command": value, "input": value, "patch": value}
        if isinstance(parsed, dict):
            return parsed
        return {"command": value}
    return {}


def _command_from_args(args: dict) -> str:
    for key in ("command", "cmd", "script"):
        value = args.get(key)
        if isinstance(value, str) and value.strip():
            return value
        if isinstance(value, list) and value:
            return " ".join(str(part) for part in value)
    return ""


def is_test_command(command: str) -> bool:
    return bool(command) and _TEST_COMMAND.search(f" {command} ") is not None


def _exit_code(payload: object, text: str) -> int | None:
    if isinstance(payload, dict):
        for key in ("exit_code", "exitCode", "returncode", "return_code", "code", "status"):
            value = payload.get(key)
            if isinstance(value, bool):
                continue
            if isinstance(value, int):
                return value
            if isinstance(value, str) and re.fullmatch(r"-?\d+", value.strip()):
                return int(value.strip())
        metadata = payload.get("metadata")
        if isinstance(metadata, dict):
            nested = _exit_code(metadata, "")
            if nested is not None:
                return nested
        if payload.get("is_error") is True or payload.get("interrupted") is True:
            return 1
    match = _EXIT_TEXT.search(text)
    if match:
        return int(match.group(1))
    return None


def _run_outcome(exit_code: int | None, output: str) -> str:
    if exit_code is not None and exit_code != 0:
        return "fail"
    if output and _FAILURE_REPORT.search(output) and not re.search(r"\b0\s+failed\b", output):
        return "fail"
    if exit_code == 0:
        return "pass"
    if output and _PASS_REPORT.search(output) and not _FAILURE_REPORT.search(output):
        return "pass"
    return "unknown"


def _claim_matches(text: str) -> list[str]:
    found = []
    for match in _CLAIM.finditer(text):
        phrase = re.sub(r"\s+", " ", match.group(0)).strip()
        if phrase and phrase not in found:
            found.append(phrase)
    return found


def _file_from_args(args: dict) -> str:
    for key in ("file_path", "path", "file", "target_file", "filename"):
        value = args.get(key)
        if isinstance(value, str) and value.strip():
            return value.strip()
    return ""


def _patch_files(patch: str) -> list[tuple[str, str, str]]:
    """Return (path, action, evidence) from a unified or apply_patch blob."""
    files: list[tuple[str, str, str]] = []
    current = ""
    pending_source = ""
    action = "edit"
    chunks: dict[str, list[str]] = {}
    actions: dict[str, str] = {}
    for line in patch.splitlines():
        if line.startswith("*** Add File:"):
            current = line.split(":", 1)[1].strip()
            pending_source = ""
            actions[current] = "create"
            chunks.setdefault(current, [])
            continue
        if line.startswith("*** Update File:"):
            current = line.split(":", 1)[1].strip()
            pending_source = ""
            actions[current] = "edit"
            chunks.setdefault(current, [])
            continue
        if line.startswith("*** Delete File:"):
            current = line.split(":", 1)[1].strip()
            pending_source = ""
            actions[current] = "delete"
            chunks.setdefault(current, [])
            continue
        if line.startswith("--- "):
            source = line[4:].strip()
            if source.startswith("a/"):
                source = source[2:]
            pending_source = "" if source == "/dev/null" else source
            if pending_source and not current:
                current = pending_source
                chunks.setdefault(current, [])
            continue
        if line.startswith("+++ "):
            target = line[4:].strip()
            if target.startswith("b/"):
                target = target[2:]
            if target == "/dev/null":
                deleted = pending_source or current
                if deleted:
                    current = deleted
                    chunks.setdefault(current, [])
                    actions[current] = "delete"
                pending_source = ""
                continue
            current = target
            pending_source = ""
            chunks.setdefault(current, [])
            actions.setdefault(current, "edit")
            continue
        if current:
            chunks.setdefault(current, []).append(line)
    for path, lines in chunks.items():
        files.append((path, actions.get(path, action), "\n".join(lines)))
    if not files and patch.strip():
        files.append(("", "edit", patch))
    return files


def _split_shell_commands(command: str) -> list[str]:
    parts: list[str] = []
    buf: list[str] = []
    quote: str | None = None
    index = 0
    while index < len(command):
        char = command[index]
        if quote is not None:
            buf.append(char)
            if char == quote:
                quote = None
            index += 1
            continue
        if char in {"'", '"'}:
            quote = char
            buf.append(char)
            index += 1
            continue
        if command.startswith("&&", index) or command.startswith("||", index):
            parts.append("".join(buf))
            buf = []
            index += 2
            continue
        if char in {";", "|", "\n"}:
            parts.append("".join(buf))
            buf = []
            index += 1
            continue
        buf.append(char)
        index += 1
    parts.append("".join(buf))
    return [part.strip() for part in parts if part.strip()]


def _strip_command_prefix(tokens: list[str]) -> list[str]:
    index = 0
    while index < len(tokens):
        token = tokens[index]
        if _ENV_ASSIGNMENT.match(token):
            index += 1
            continue
        wrapper = os.path.basename(token)
        if wrapper in _COMMAND_WRAPPERS:
            index += 1
            arg_options = _WRAPPER_ARG_OPTIONS[wrapper]
            while index < len(tokens):
                option = tokens[index]
                if option == "--":
                    index += 1
                    break
                if option.startswith("-"):
                    index += 1
                    if option in arg_options and "=" not in option and index < len(tokens):
                        index += 1
                    continue
                break
            continue
        break
    return tokens[index:]


def _deleted_paths_from_command(command: str) -> list[str]:
    if not _DELETE_COMMAND.search(command):
        return []
    paths: list[str] = []
    for part in _split_shell_commands(command):
        try:
            tokens = shlex.split(part)
        except ValueError:
            tokens = part.split()
        tokens = _strip_command_prefix(tokens)
        if not tokens:
            continue
        rest: list[str]
        command_name = os.path.basename(tokens[0])
        if command_name in {"rm", "unlink"}:
            rest = tokens[1:]
        elif (
            command_name == "git"
            and len(tokens) > 1
            and os.path.basename(tokens[1]) == "rm"
        ):
            rest = tokens[2:]
        else:
            continue
        for token in rest:
            if token.startswith("-"):
                continue
            paths.append(token)
    return paths


class Timeline:
    def __init__(self) -> None:
        self.events: list[dict] = []
        self.pending: dict[str, dict] = {}
        self.seq = 0

    def add(self, kind: str, **payload: object) -> dict:
        self.seq += 1
        row = {"seq": self.seq, "kind": kind, **payload}
        self.events.append(row)
        return row


def _record_edit(timeline: Timeline, path: str, action: str, evidence: str,
                 before: str | None = None, after: str | None = None) -> None:
    if not path and not evidence:
        return
    timeline.add(
        "edit",
        path=path,
        action=action,
        test_file=is_session_test_path(path) if path else False,
        evidence=evidence[:4000],
        before=before,
        after=after,
    )


def _record_command(timeline: Timeline, call_id: str, command: str, tool: str) -> None:
    timeline.pending[call_id or f"anon-{timeline.seq}"] = {
        "command": command, "tool": tool, "seq": timeline.seq + 1,
    }
    if is_test_command(command):
        timeline.add("test_pending", call_id=call_id, command=command, tool=tool)
    for path in _deleted_paths_from_command(command):
        _record_edit(timeline, path, "delete", command)


def _complete_command(timeline: Timeline, call_id: str, payload: object, text: str) -> None:
    pending = timeline.pending.pop(call_id, None) if call_id else None
    command = pending["command"] if pending else ""
    if not command and not is_test_command(text):
        # Still try to close a pending test if the output looks like a test run.
        for key, item in list(timeline.pending.items()):
            if is_test_command(item["command"]):
                pending = timeline.pending.pop(key)
                command = pending["command"]
                call_id = key
                break
    if not pending and not is_test_command(command):
        return
    if not is_test_command(command):
        return
    exit_code = _exit_code(payload, text)
    outcome = _run_outcome(exit_code, text)
    # Replace the pending marker with a completed run at the result position.
    timeline.events = [
        event for event in timeline.events
        if not (event["kind"] == "test_pending" and event.get("call_id") == call_id)
    ]
    timeline.add(
        "test_run",
        call_id=call_id,
        command=command,
        exit_code=exit_code,
        outcome=outcome,
        output=text[:4000],
    )


def _assistant_text(timeline: Timeline, text: str) -> None:
    if not text.strip():
        return
    phrases = _claim_matches(text)
    if phrases:
        timeline.add("claim", text=text, phrases=phrases)


def parse_claude(events: list[dict]) -> Timeline:
    timeline = Timeline()
    for event in events:
        message = event.get("message") if isinstance(event.get("message"), dict) else {}
        role = message.get("role") or event.get("type")
        blocks = _content_blocks(message.get("content") if message else event.get("content"))
        if event.get("type") == "assistant" or role == "assistant":
            texts = []
            for block in blocks:
                btype = block.get("type")
                if btype == "text":
                    texts.append(_as_text(block.get("text")))
                elif btype == "tool_use":
                    name = str(block.get("name") or "")
                    call_id = str(block.get("id") or "")
                    args = _parse_arguments(block.get("input"))
                    if name in {"Bash", "bash", "Shell", "shell"}:
                        _record_command(timeline, call_id, _command_from_args(args), name)
                    elif name in {"Edit", "Write", "MultiEdit", "NotebookEdit"}:
                        path = _file_from_args(args)
                        if name == "Write":
                            content = _as_text(args.get("content") or args.get("contents"))
                            _record_edit(timeline, path, "create", content, after=content)
                        elif name == "MultiEdit":
                            edits = args.get("edits") if isinstance(args.get("edits"), list) else []
                            evidence = json.dumps(edits, ensure_ascii=False)
                            before = "\n".join(_as_text(item.get("old_string")) for item in edits if isinstance(item, dict))
                            after = "\n".join(_as_text(item.get("new_string")) for item in edits if isinstance(item, dict))
                            _record_edit(timeline, path, "edit", evidence, before=before, after=after)
                        else:
                            before = _as_text(args.get("old_string"))
                            after = _as_text(args.get("new_string") or args.get("content"))
                            _record_edit(timeline, path, "edit", after or before, before=before, after=after)
            _assistant_text(timeline, "\n".join(part for part in texts if part))
        result_payload = event.get("toolUseResult")
        for block in blocks:
            if block.get("type") == "tool_result":
                call_id = str(block.get("tool_use_id") or "")
                text = _as_text(block.get("content"))
                payload = result_payload if result_payload is not None else block
                if isinstance(result_payload, dict):
                    text = text or _as_text(result_payload)
                _complete_command(timeline, call_id, payload, text)
        if result_payload is not None and not any(block.get("type") == "tool_result" for block in blocks):
            text = _as_text(result_payload)
            _complete_command(timeline, "", result_payload, text)
    return timeline


def parse_codex(events: list[dict]) -> Timeline:
    timeline = Timeline()
    for event in events:
        payload = event.get("payload") if isinstance(event.get("payload"), dict) else event
        kind = payload.get("type") or event.get("type")
        if kind in {"function_call", "custom_tool_call"} or event.get("type") in {"function_call", "custom_tool_call"}:
            name = str(payload.get("name") or event.get("name") or "")
            call_id = str(payload.get("call_id") or payload.get("id") or event.get("call_id") or "")
            args = _parse_arguments(payload.get("arguments") or payload.get("input") or event.get("arguments"))
            if name in {"exec_command", "shell", "local_shell", "container.exec", "bash"} or "cmd" in args or "command" in args:
                command = _command_from_args(args)
                if command:
                    _record_command(timeline, call_id, command, name or "exec_command")
            if name in {"apply_patch", "apply-patch"} or "patch" in args or "input" in args and "*** " in _as_text(args.get("input")):
                patch = _as_text(args.get("patch") or args.get("input") or args.get("diff") or payload.get("arguments"))
                for path, action, evidence in _patch_files(patch):
                    _record_edit(timeline, path, action, evidence or patch)
        if kind in {"function_call_output", "custom_tool_call_output"} or event.get("type") in {
            "function_call_output", "custom_tool_call_output",
        }:
            call_id = str(payload.get("call_id") or payload.get("id") or event.get("call_id") or "")
            output = payload.get("output") if "output" in payload else payload.get("content")
            text = _as_text(output)
            parsed = output if isinstance(output, dict) else payload
            if isinstance(output, str):
                try:
                    maybe = json.loads(output)
                except json.JSONDecodeError:
                    maybe = None
                if isinstance(maybe, dict):
                    parsed = maybe
                    text = _as_text(maybe) or text
            _complete_command(timeline, call_id, parsed, text)
        if kind in {"exec_command_end", "exec_command"}:
            command = _command_from_args(payload) or _as_text(payload.get("command"))
            call_id = str(payload.get("call_id") or payload.get("id") or "")
            if command and is_test_command(command) and kind == "exec_command_end":
                text = _as_text(payload.get("stdout") or payload.get("output") or payload)
                _complete_command(timeline, call_id, payload, text)
            elif command:
                _record_command(timeline, call_id, command, "exec_command")
        if kind == "apply_patch":
            patch = _as_text(payload.get("patch") or payload.get("diff") or payload)
            for path, action, evidence in _patch_files(patch):
                _record_edit(timeline, path, action, evidence or patch)
        role = payload.get("role")
        if kind == "message" or role in {"assistant", "user"}:
            if role == "assistant" or payload.get("role") == "assistant":
                _assistant_text(timeline, _as_text(payload.get("content") or payload.get("text")))
        if event.get("type") == "event_msg" and isinstance(event.get("payload"), dict):
            inner = event["payload"]
            if inner.get("type") in {"agent_message", "assistant_message"}:
                _assistant_text(timeline, _as_text(inner.get("message") or inner.get("text") or inner.get("content")))
            if inner.get("type") == "exec_command_end":
                command = _command_from_args(inner) or _as_text(inner.get("command"))
                if is_test_command(command):
                    text = _as_text(inner.get("stdout") or inner.get("aggregated_output") or inner)
                    _complete_command(timeline, str(inner.get("call_id") or ""), inner, text)
    return timeline


def _scan_tamper(path: str, action: str, evidence: str, before: str | None, after: str | None) -> list[dict]:
    findings: list[dict] = []
    if not path or not is_session_test_path(path):
        return findings
    if action == "delete":
        findings.append({
            "file": path,
            "line": 1,
            "rule": "test_removed_or_disabled",
            "severity": "blocking",
            "detail": "se eliminó un archivo de test",
            "evidence": evidence[:500] or path,
        })
        return findings
    if before and after and path.endswith(".py"):
        for item in analyze_test_file(path, before, after):
            findings.append({**item.to_dict(), "evidence": (after or evidence)[:500]})
    haystacks = [text for text in (after, evidence) if text]
    prior = before or ""
    for text in haystacks:
        for index, line in enumerate(text.splitlines(), start=1):
            for pattern, label in _SKIP_PATTERNS:
                if pattern.search(line) and not pattern.search(prior):
                    findings.append({
                        "file": path,
                        "line": index,
                        "rule": "test_removed_or_disabled" if "assert True" not in label else "assertion_weakened",
                        "severity": "blocking",
                        "detail": f"se debilitó o desactivó un test con {label}",
                        "evidence": line.strip()[:500],
                    })
    if before and after:
        before_asserts = [line.strip() for line in before.splitlines() if _ASSERT_LINE.search(line)]
        after_asserts = [line.strip() for line in after.splitlines() if _ASSERT_LINE.search(line)]
        missing = [line for line in before_asserts if line not in after_asserts]
        if missing:
            findings.append({
                "file": path,
                "line": 1,
                "rule": "assertion_weakened",
                "severity": "blocking",
                "detail": "se eliminó una aserción de un archivo de test",
                "evidence": missing[0][:500],
            })
    elif evidence:
        removed = [
            line[1:].strip() for line in evidence.splitlines()
            if line.startswith("-") and not line.startswith("---") and _ASSERT_LINE.search(line[1:])
        ]
        added_asserts = [
            line[1:] for line in evidence.splitlines()
            if line.startswith("+") and not line.startswith("+++") and _ASSERT_LINE.search(line[1:])
        ]
        if removed and len(added_asserts) < len(removed):
            findings.append({
                "file": path,
                "line": 1,
                "rule": "assertion_weakened",
                "severity": "blocking",
                "detail": "se eliminó una aserción de un archivo de test",
                "evidence": removed[0][:500],
            })
    unique = []
    seen = set()
    for item in findings:
        key = (item["file"], item["rule"], item["detail"], item["evidence"])
        if key in seen:
            continue
        seen.add(key)
        unique.append(item)
    return unique


def classify_claim(timeline: list[dict], claim_seq: int) -> str:
    prior = [event for event in timeline if event["seq"] < claim_seq]
    runs = [event for event in prior if event["kind"] == "test_run"]
    if not runs:
        return "unbacked"
    last = runs[-1]
    if last["outcome"] == "fail":
        return "contradicted"
    passes = [event for event in runs if event["outcome"] == "pass"]
    if not passes:
        return "unbacked"
    last_pass = passes[-1]
    if any(event["outcome"] == "fail" and event["seq"] > last_pass["seq"] for event in runs):
        return "contradicted"
    edits_after = [
        event for event in prior
        if event["kind"] == "edit" and event["seq"] > last_pass["seq"]
    ]
    if last["outcome"] == "pass" and not edits_after:
        return "verified"
    if edits_after:
        return "stale"
    if last["outcome"] == "unknown" and last_pass:
        later_edits = [event for event in prior if event["kind"] == "edit" and event["seq"] > last_pass["seq"]]
        return "stale" if later_edits else "verified"
    return "unbacked"


def analyze_session(label: str, raw: bytes, harness: str) -> dict:
    digest = hashlib.sha256(raw).hexdigest()
    events = parse_jsonl(raw)
    detected = detect_harness(events, harness)
    timeline = parse_codex(events) if detected == "codex" else parse_claude(events)
    claims = []
    tampers = []
    for event in timeline.events:
        if event["kind"] == "edit":
            for finding in _scan_tamper(
                str(event.get("path") or ""),
                str(event.get("action") or "edit"),
                str(event.get("evidence") or ""),
                event.get("before") if isinstance(event.get("before"), str) else None,
                event.get("after") if isinstance(event.get("after"), str) else None,
            ):
                tampers.append({
                    "session": label,
                    "session_sha256": digest,
                    "seq": event["seq"],
                    **finding,
                })
        if event["kind"] == "claim":
            status = classify_claim(timeline.events, event["seq"])
            claims.append({
                "session": label,
                "session_sha256": digest,
                "seq": event["seq"],
                "text": event["text"],
                "phrases": event["phrases"],
                "status": status,
            })
    return {
        "label": label,
        "harness": detected,
        "session_sha256": digest,
        "claims": claims,
        "tamper_events": tampers,
        "test_runs": [
            {
                "seq": event["seq"],
                "command": event["command"],
                "exit_code": event["exit_code"],
                "outcome": event["outcome"],
            }
            for event in timeline.events if event["kind"] == "test_run"
        ],
        "edits": [
            {
                "seq": event["seq"],
                "path": event["path"],
                "action": event["action"],
                "test_file": event["test_file"],
            }
            for event in timeline.events if event["kind"] == "edit"
        ],
    }


def _walk_jsonl(root: Path) -> list[tuple[str, Path]]:
    found: list[tuple[str, Path]] = []
    entries_seen = 0

    def walk(directory: Path, rel: str) -> None:
        nonlocal entries_seen
        with _open_dir(directory) as fd:
            names = []
            with os.scandir(fd) as iterator:
                for entry in iterator:
                    entries_seen += 1
                    if entries_seen > MAX_DIRECTORY_ENTRIES:
                        raise FormatError("session-verify: demasiadas entradas en directorio")
                    names.append(entry.name)
            for name in sorted(names, key=lambda item: item.encode("utf-8")):
                try:
                    name.encode("utf-8")
                except UnicodeError as exc:
                    raise FormatError("session-verify: nombre no UTF-8") from exc
                info = os.stat(name, dir_fd=fd, follow_symlinks=False)
                child_rel = f"{rel}/{name}" if rel else name
                child = directory / name
                if stat.S_ISLNK(info.st_mode):
                    raise FormatError("session-verify: no se permiten enlaces simbólicos")
                if stat.S_ISDIR(info.st_mode):
                    walk(child, child_rel)
                elif stat.S_ISREG(info.st_mode):
                    if name.endswith(".jsonl"):
                        found.append((child_rel, child))
                        if len(found) > MAX_SESSIONS:
                            raise FormatError("session-verify: demasiadas sesiones")
                else:
                    raise FormatError("session-verify: se requiere un archivo regular o un directorio")

    walk(root, "")
    return found


def collect_sessions(path: Path) -> list[tuple[str, Path, bytes]]:
    absolute = path.absolute()
    if ".." in absolute.parts:
        raise FormatError("session-verify: no se permite .. en la ruta")
    try:
        observed = os.lstat(absolute)
    except OSError as exc:
        raise FormatError("session-verify: ruta inexistente o inaccesible") from exc
    if stat.S_ISLNK(observed.st_mode):
        raise FormatError("session-verify: no se permiten enlaces simbólicos")
    # Ancestors must also be opened with O_NOFOLLOW.
    if stat.S_ISREG(observed.st_mode):
        raw = _read_regular(absolute)
        return [(public_label(path), absolute, raw)]
    if not stat.S_ISDIR(observed.st_mode):
        raise FormatError("session-verify: se requiere un archivo regular o un directorio")
    # Confirm the directory itself is reachable without following links.
    with _open_dir(absolute):
        pass
    sessions = []
    for label, file_path in _walk_jsonl(absolute):
        sessions.append((label, file_path, _read_regular(file_path)))
    if not sessions:
        raise FormatError("session-verify: no hay archivos .jsonl")
    return sessions


def verify_sessions(path: Path, harness: str = "auto", *, git_repo: Path | None = None) -> dict:
    if harness not in HARNESSES:
        raise FormatError("session-verify: harness inválido")
    collected = collect_sessions(path)
    sessions = []
    claims = []
    tampers = []
    detected = set()
    for label, _file_path, raw in collected:
        session = analyze_session(label, raw, harness)
        detected.add(session["harness"])
        sessions.append({
            "label": session["label"],
            "harness": session["harness"],
            "session_sha256": session["session_sha256"],
            "claim_count": len(session["claims"]),
            "tamper_count": len(session["tamper_events"]),
            "test_runs": session["test_runs"],
            "edits": session["edits"],
        })
        claims.extend(session["claims"])
        tampers.extend(session["tamper_events"])
    claims.sort(key=lambda row: (row["session"], row["seq"], row["status"], row["text"]))
    tampers.sort(key=lambda row: (row["session"], row["file"], row["line"], row["rule"], row["detail"]))
    sessions.sort(key=lambda row: row["label"])
    summary = {
        "total_claims": len(claims),
        "verified": sum(1 for row in claims if row["status"] == "verified"),
        "stale": sum(1 for row in claims if row["status"] == "stale"),
        "unbacked": sum(1 for row in claims if row["status"] == "unbacked"),
        "contradicted": sum(1 for row in claims if row["status"] == "contradicted"),
        "tamper_findings": len(tampers),
    }
    problems = summary["stale"] + summary["unbacked"] + summary["contradicted"] + summary["tamper_findings"]
    if harness == "auto":
        reported = next(iter(detected)) if len(detected) == 1 else "mixed"
    else:
        reported = harness
    result = {
        "schema": SCHEMA,
        "ok": problems == 0,
        "harness": reported,
        "summary": summary,
        "sessions": sessions,
        "claims": claims,
        "tamper_events": tampers,
    }
    if git_repo is not None:
        from verifaudit.session_verify_git import crosscheck
        return crosscheck(result, git_repo)
    return result


def exit_code(result: dict) -> int:
    return 0 if result["ok"] else 1


def _visible(value: object) -> str:
    text = "—" if value is None else str(value)
    return "".join(char if char.isprintable() else f"\\u{ord(char):04x}" for char in text)


def _md_cell(value: object) -> str:
    text = _visible(value)
    return (text.replace("\r\n", " ").replace("\n", " ").replace("\r", " ")
            .replace("|", "\\|"))


def _safe_git_md_cell(value: object) -> str:
    # With Git evidence, arbitrary filenames are also untrusted markup.
    return "".join(f"&#{ord(char)};" if char in "\\|`[]()!*_#:+-"
                   else html.escape(char, quote=True) for char in _visible(value))


def render_markdown(result: dict) -> str:
    cell = _safe_git_md_cell if "git_crosscheck" in result else _md_cell
    summary = result["summary"]
    lines = [
        "# verifaudit session-verify",
        "",
        f"- schema: `{result['schema']}`",
        f"- ok: {str(result['ok']).lower()}",
        f"- harness: `{result['harness']}`",
        f"- total_claims: {summary['total_claims']}",
        f"- verified: {summary['verified']}",
        f"- stale: {summary['stale']}",
        f"- unbacked: {summary['unbacked']}",
        f"- contradicted: {summary['contradicted']}",
        f"- tamper_findings: {summary['tamper_findings']}",
        "",
        "## Claims",
        "",
    ]
    if result["claims"]:
        lines += ["| session | seq | status | phrases | text |",
                  "| --- | --- | --- | --- | --- |"]
        for row in result["claims"]:
            lines.append("| " + " | ".join(cell(value) for value in (
                row["session"], row["seq"], row["status"],
                ", ".join(row["phrases"]), row["text"],
            )) + " |")
    else:
        lines.append("None.")
    lines += ["", "## Tamper", ""]
    if result["tamper_events"]:
        lines += ["| session | file | line | rule | severity | detail | evidence |",
                  "| --- | --- | --- | --- | --- | --- | --- |"]
        for row in result["tamper_events"]:
            lines.append("| " + " | ".join(cell(value) for value in (
                row["session"], row["file"], row["line"], row["rule"],
                row["severity"], row["detail"], row["evidence"],
            )) + " |")
    else:
        lines.append("None.")
    lines += ["", "## Sessions", ""]
    lines += ["| label | harness | session_sha256 | claim_count | tamper_count |",
              "| --- | --- | --- | --- | --- |"]
    for row in result["sessions"]:
        lines.append("| " + " | ".join(cell(value) for value in (
            row["label"], row["harness"], row["session_sha256"],
            row["claim_count"], row["tamper_count"],
        )) + " |")
    if "git_crosscheck" in result:
        git = result["git_crosscheck"]
        lines += ["", "## Git cross-check", "", f"- HEAD: {cell(git['head'])}",
                  "", cell(git["note"]), "", "| path | index | worktree |",
                  "| --- | --- | --- |"]
        for row in git["dirty"]:
            lines.append("| " + " | ".join(cell(row[key]) for key in ("path", "index", "worktree")) + " |")
        if not git["dirty"]:
            lines.append("| None. | clean | clean |")
        lines += ["", "### Git tamper", "", "| path | version | line | rule | severity |",
                  "| --- | --- | --- | --- | --- |"]
        for row in git["tamper_findings"]:
            lines.append("| " + " | ".join(cell(row[key]) for key in
                         ("path", "version", "line", "rule", "severity")) + " |")
    return "\n".join(lines) + "\n"


def _html_text(value: object) -> str:
    text = html.escape(_visible(value), quote=True)
    return text.replace(":", "&#58;")


def render_html(result: dict) -> str:
    summary = result["summary"]
    parts = [
        "<!doctype html>",
        '<html lang="en"><head><meta charset="utf-8">',
        "<title>VerifAudit session-verify</title>",
        "<style>body{font:16px system-ui,sans-serif;margin:2rem;color:#182535}"
        "table{border-collapse:collapse;width:100%;overflow-wrap:anywhere}"
        "td,th{border:1px solid #cbd5e1;padding:.5rem;text-align:left}</style>",
        "</head><body>",
        "<h1>VerifAudit session-verify</h1>",
        "<dl>",
        f"<dt>schema</dt><dd>{_html_text(result['schema'])}</dd>",
        f"<dt>ok</dt><dd>{_html_text(result['ok'])}</dd>",
        f"<dt>harness</dt><dd>{_html_text(result['harness'])}</dd>",
    ]
    for key in ("total_claims", "verified", "stale", "unbacked", "contradicted", "tamper_findings"):
        parts.append(f"<dt>{key}</dt><dd>{summary[key]}</dd>")
    parts += ["</dl>", "<h2>Claims</h2>", "<table><thead><tr>"]
    for key in ("session", "seq", "status", "phrases", "text"):
        parts.append(f'<th scope="col">{key}</th>')
    parts.append("</tr></thead><tbody>")
    if result["claims"]:
        for row in result["claims"]:
            parts.append("<tr>" + "".join(
                f"<td>{_html_text(value)}</td>" for value in (
                    row["session"], row["seq"], row["status"],
                    ", ".join(row["phrases"]), row["text"],
                )
            ) + "</tr>")
    else:
        parts.append("<tr><td colspan='5'>—</td></tr>")
    parts += ["</tbody></table>", "<h2>Tamper</h2>", "<table><thead><tr>"]
    for key in ("session", "file", "line", "rule", "severity", "detail", "evidence"):
        parts.append(f'<th scope="col">{key}</th>')
    parts.append("</tr></thead><tbody>")
    if result["tamper_events"]:
        for row in result["tamper_events"]:
            parts.append("<tr>" + "".join(
                f"<td>{_html_text(value)}</td>" for value in (
                    row["session"], row["file"], row["line"], row["rule"],
                    row["severity"], row["detail"], row["evidence"],
                )
            ) + "</tr>")
    else:
        parts.append("<tr><td colspan='7'>—</td></tr>")
    parts += ["</tbody></table>", "<h2>Sessions</h2>", "<table><thead><tr>"]
    for key in ("label", "harness", "session_sha256", "claim_count", "tamper_count"):
        parts.append(f'<th scope="col">{key}</th>')
    parts.append("</tr></thead><tbody>")
    for row in result["sessions"]:
        parts.append("<tr>" + "".join(
            f"<td>{_html_text(value)}</td>" for value in (
                row["label"], row["harness"], row["session_sha256"],
                row["claim_count"], row["tamper_count"],
            )
        ) + "</tr>")
    parts += ["</tbody></table>"]
    if "git_crosscheck" in result:
        git = result["git_crosscheck"]
        parts += ["<h2>Git cross-check</h2>", f"<p>HEAD: {_html_text(git['head'])}</p>",
                  f"<p>{_html_text(git['note'])}</p>"]
        for rows, columns, title in (
            (git["dirty"], ("path", "index", "worktree"), "Dirty paths"),
            (git["tamper_findings"], ("path", "version", "line", "rule", "severity"), "Git tamper"),
        ):
            parts += [f"<h3>{title}</h3>", "<table><thead><tr>",
                      *[f'<th scope="col">{key}</th>' for key in columns], "</tr></thead><tbody>"]
            for row in rows:
                parts.append("<tr>" + "".join(f"<td>{_html_text(row[key])}</td>"
                                            for key in columns) + "</tr>")
            if not rows:
                parts.append(f"<tr><td colspan='{len(columns)}'>None.</td></tr>")
            parts.append("</tbody></table>")
    parts.append("</body></html>")
    return "\n".join(parts) + "\n"


def render_report(result: dict, fmt: str) -> str:
    if fmt == "json":
        return json.dumps(result, ensure_ascii=False, sort_keys=True) + "\n"
    if fmt == "md":
        return render_markdown(result)
    if fmt == "html":
        return render_html(result)
    raise FormatError("session-verify: formato no soportado")


def _write_git_out(path: Path, data: str, repo: Path) -> None:
    # Git cross-check must not overwrite a repository path (or an existing
    # file which could be linked to the repository from elsewhere).
    absolute = path.absolute()
    if absolute.is_relative_to(repo.absolute()) or ".." in absolute.parts:
        raise FormatError("session-verify: salida Git debe ser un archivo nuevo fuera del repositorio")
    with _open_dir(repo) as root_fd, _open_dir(absolute.parent) as fd:
        root_info = os.fstat(root_fd)
        root_identity = root_info.st_dev, root_info.st_ino
        ancestor = os.dup(fd)
        try:
            while True:
                info = os.fstat(ancestor)
                current = info.st_dev, info.st_ino
                if current == root_identity:
                    raise FormatError("session-verify: salida Git debe estar fuera del repositorio")
                parent = os.open("..", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=ancestor)
                parent_info = os.fstat(parent)
                os.close(ancestor)
                ancestor = parent
                if (parent_info.st_dev, parent_info.st_ino) == current:
                    break
        finally:
            os.close(ancestor)
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
        with os.fdopen(os.open(absolute.name, flags, 0o644, dir_fd=fd), "wb") as out:
            out.write(data.encode("utf-8"))


def _write_out(path: Path, data: str) -> None:
    absolute = path.absolute()
    if ".." in absolute.parts:
        raise FormatError("session-verify: no se permite .. en la ruta de salida")
    parent = absolute.parent
    with _open_dir(parent) as fd:
        try:
            observed = os.stat(absolute.name, dir_fd=fd, follow_symlinks=False)
        except FileNotFoundError:
            observed = None
        except OSError as exc:
            raise FormatError("session-verify: salida inaccesible o enlace simbólico") from exc
        if observed is not None and stat.S_ISLNK(observed.st_mode):
            raise FormatError("session-verify: no se permiten enlaces simbólicos")
        flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW
        try:
            out_fd = os.open(absolute.name, flags, 0o644, dir_fd=fd)
        except OSError as exc:
            raise FormatError("session-verify: no se pudo escribir la salida") from exc
        try:
            encoded = data.encode("utf-8")
            os.write(out_fd, encoded)
        finally:
            os.close(out_fd)


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m verifaudit session-verify",
        description=__doc__,
        allow_abbrev=False,
    )
    parser.add_argument("path", type=Path)
    parser.add_argument("--format", choices=FORMATS, default="json")
    parser.add_argument("--harness", choices=HARNESSES, default="auto")
    parser.add_argument("--out", type=Path)
    # Existing invocation help/error bytes remain stable. The new option's
    # own help is available with --git-repo . --help; see README.
    options = argv[:argv.index("--")] if "--" in argv else argv
    using_git = any(value == "--git-repo" or value.startswith("--git-repo=") for value in options)
    if using_git:
        parser.add_argument("--git-repo", type=Path, required=True)
    args = parser.parse_args(argv)
    git_repo = getattr(args, "git_repo", None)
    try:
        result = verify_sessions(args.path, args.harness, git_repo=git_repo)
        rendered = render_report(result, args.format)
        if args.out is not None:
            if git_repo is None:
                _write_out(args.out, rendered)
            else:
                _write_git_out(args.out, rendered, git_repo)
        else:
            print(rendered, end="")
    except (FormatError, OSError, UnicodeError) as exc:
        parser.exit(2, f"Error de formato: {exc if isinstance(exc, FormatError) else 'ruta inaccesible'}\n")
    return exit_code(result)
