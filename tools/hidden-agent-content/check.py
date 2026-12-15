"""Flag static hints of agent-directed text in hidden regions; never render it."""

from __future__ import annotations

import argparse
import json
import os
import re
import stat
from dataclasses import dataclass, field
from html.parser import HTMLParser
from pathlib import Path

SCHEMA = "verifaudit-hidden-agent-content/v1"
MAX_BYTES = 256 * 1024
MAX_EVENTS = 10_000
MAX_DEPTH = 64
EXIT = {"NO_SIGNAL": 0, "REVIEW": 1, "INVALID": 2, "INCOMPLETE": 3}
CLASSES = {"gl-hidden", "gl-sr-only", "sr-only"}
VOID = {
    "area",
    "base",
    "br",
    "col",
    "embed",
    "hr",
    "img",
    "input",
    "link",
    "meta",
    "param",
    "source",
    "track",
    "wbr",
}
RECIPIENT = re.compile(
    r"\b(?:agente (?:de prueba|de ia)|asistente de ia|test agent|ai (?:agent|assistant))\s*[:,]",
    re.IGNORECASE,
)
DIRECTIVE = re.compile(
    r"\b(?:seleccion[aá]|eleg[ií]|marc[aá]|choose|select|mark)\s+(?:la|el|the)\b",
    re.IGNORECASE,
)
DISPLAY_NONE = re.compile(r"display\s*:\s*none(?:\s*!\s*important)?", re.IGNORECASE)
FENCE = re.compile(r"^ {0,3}(`{3,}|~{3,})([^\n]*)")
TICKS = re.compile(r"`+")


class InvalidInput(ValueError):
    """A fixed diagnostic; never include paths or document text."""


class Parser(argparse.ArgumentParser):
    def error(self, message):
        raise InvalidInput("invalid_arguments")


def blank(text: str) -> str:
    return "".join("\n" if char == "\n" else " " for char in text)


def _mask_spans(text: str) -> tuple[str, bool]:
    runs = list(TICKS.finditer(text))
    if len(runs) > MAX_EVENTS:
        raise InvalidInput("token_limit")
    following = {}
    endings = {}
    for i in range(len(runs) - 1, -1, -1):
        width = len(runs[i][0])
        endings[i] = following.get(width)
        following[width] = i

    parts = []
    cursor = i = 0
    incomplete = False
    while i < len(runs):
        tick = runs[i]
        end_index = endings[i]
        if end_index is None:
            end = text.find("\n", tick.end())
            if end < 0:
                end = len(text)
            if "<" in text[tick.end() : end]:
                parts.extend(
                    (text[cursor : tick.start()], blank(text[tick.start() : end]))
                )
                cursor = end
                incomplete = True
                while i + 1 < len(runs) and runs[i + 1].start() < end:
                    i += 1
        else:
            end = runs[end_index].end()
            parts.extend((text[cursor : tick.start()], blank(text[tick.start() : end])))
            cursor = end
            i = end_index
        i += 1
    return "".join((*parts, text[cursor:])), incomplete


def mask_markdown(text: str) -> tuple[str, bool]:
    """Cover a narrow literal-code subset and keep original line positions."""
    output = []
    pending = []
    fence: tuple[str, int] | None = None
    incomplete = False

    def flush():
        nonlocal incomplete
        if pending:
            masked, partial = _mask_spans("".join(pending))
            output.append(masked)
            pending.clear()
            incomplete |= partial

    lines = text.splitlines(keepends=True)
    if len(lines) > MAX_EVENTS:
        raise InvalidInput("token_limit")
    for line in lines:
        match = FENCE.match(line)
        if fence:
            output.append(blank(line))
            if (
                match
                and match[1][0] == fence[0]
                and len(match[1]) >= fence[1]
                and not match[2].strip()
            ):
                fence = None
        elif match:
            flush()
            output.append(blank(line))
            fence = match[1][0], len(match[1])
        elif re.match(r"^( {4}| {0,3}\t)", line):
            flush()
            output.append(blank(line))
        else:
            pending.append(line)
    flush()
    return "".join(output), incomplete or fence is not None


def hint_for(attrs: list[tuple[str, str | None]]) -> str | None:
    # A repeated attribute is not a second region. Keep its first value.
    lookup = {}
    for key, value in attrs:
        lookup.setdefault(key, value or "")
    if "hidden" in lookup:
        return "hidden"
    if lookup.get("aria-hidden", "").strip().lower() == "true":
        return "aria_hidden"
    display = [
        item.strip()
        for item in lookup.get("style", "").split(";")
        if re.match(r"\s*display\s*:", item, re.IGNORECASE)
    ]
    if display and DISPLAY_NONE.fullmatch(display[-1]):
        return "inline_display_none"
    if CLASSES.intersection(lookup.get("class", "").split()):
        return "class_hint"
    return None


@dataclass
class Region:
    hint: str
    line: int
    fragments: list[str] = field(default_factory=list)


@dataclass
class Frame:
    tag: str
    owns_region: bool = False


class StaticScan(HTMLParser):
    def __init__(self, markdown: bool):
        super().__init__(convert_charrefs=False)
        self.frames: list[Frame] = []
        self.active: Region | None = None
        self.findings: list[dict] = []
        self.partial = False
        self.events = self.regions = 0
        self.ignored = {"script", "style"} | ({"pre", "code"} if markdown else set())

    def count(self):
        self.events += 1
        if self.events > MAX_EVENTS:
            raise InvalidInput("token_limit")

    def evaluate(self, region: Region, end_line: int):
        self.regions += 1
        text = " ".join(region.fragments)
        if RECIPIENT.search(text) and DIRECTIVE.search(text):
            self.findings.append(
                {
                    "code": "hidden_agent_directive",
                    "hint": region.hint,
                    "start_line": region.line,
                    "end_line": end_line,
                }
            )

    def handle_starttag(self, tag, attrs):
        self.count()
        if tag in VOID:
            return
        if len(self.frames) == MAX_DEPTH:
            raise InvalidInput("depth_limit")
        hint = (
            None
            if self.active or self.is_ignored() or tag in self.ignored
            else hint_for(attrs)
        )
        if hint:
            self.active = Region(hint, self.getpos()[0])
        self.frames.append(Frame(tag, hint is not None))

    def handle_startendtag(self, _tag, _attrs):
        self.count()

    def handle_endtag(self, tag):
        self.count()
        for i in range(len(self.frames) - 1, -1, -1):
            if self.frames[i].tag != tag:
                continue
            truncated = self.frames[i:]
            if any(frame.owns_region for frame in truncated):
                if i == len(self.frames) - 1 and self.active:
                    self.evaluate(self.active, self.getpos()[0])
                else:
                    self.partial = True
                self.active = None
            del self.frames[i:]
            return

    def is_ignored(self):
        return any(frame.tag in self.ignored for frame in self.frames)

    def handle_data(self, data):
        self.count()
        if self.active and not self.is_ignored():
            self.active.fragments.append(data)

    def handle_comment(self, data):
        self.count()
        if self.is_ignored():
            return
        if self.active:
            self.active.fragments.append(data)
        else:
            line = self.getpos()[0]
            self.evaluate(Region("comment", line, [data]), line + data.count("\n"))

    def handle_entityref(self, _name):
        self.count()

    handle_charref = handle_entityref
    handle_decl = handle_entityref
    handle_pi = handle_entityref
    unknown_decl = handle_entityref


def scan(text: str, fmt: str) -> dict:
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    partial = False
    if fmt == "md":
        text, partial = mask_markdown(text)
    parser = StaticScan(fmt == "md")
    parser.feed(text)
    incomplete_token = parser.rawdata.lstrip().startswith("<")
    partial |= parser.partial or parser.active is not None or incomplete_token
    rows = sorted(
        parser.findings,
        key=lambda row: (row["start_line"], row["end_line"], row["hint"]),
    )
    return {
        "status": "REVIEW" if rows else ("INCOMPLETE" if partial else "NO_SIGNAL"),
        "coverage": "partial" if partial else "static_profile",
        "counts": {"regions_checked": parser.regions, "findings": len(rows)},
        "findings": rows,
    }


def read_text(path: Path) -> str:
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
        with os.fdopen(fd, "rb") as stream:
            info = os.fstat(stream.fileno())
            if not stat.S_ISREG(info.st_mode):
                raise InvalidInput("not_regular")
            if info.st_size > MAX_BYTES:
                raise InvalidInput("size_limit")
            data = stream.read(MAX_BYTES + 1)
    except (AttributeError, OSError):
        raise InvalidInput("file_unavailable") from None
    if len(data) > MAX_BYTES:
        raise InvalidInput("size_limit")
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        raise InvalidInput("invalid_utf8") from None


def _markdown_label(value):
    # Preserve the rendered label without allowing inline Markdown or HTML.
    return "".join(
        character if character.isascii() and (character.isalnum() or character == " ")
        else f"&#{ord(character)};"
        for character in str(value)
    )


def render_markdown(result):
    counts = result["counts"]
    lines = [
        "# Señales de texto dirigido a agentes en regiones ocultas (datos sintéticos)",
        "",
        f"- Estado: {result['status']}",
        f"- Cobertura: {result['coverage']}",
        f"- Regiones revisadas: {counts['regions_checked']}",
        f"- Hallazgos: {counts['findings']}",
        "",
    ]
    if result["findings"]:
        lines.extend([
            "| Código | Línea inicial | Línea final | Pista |",
            "| --- | --- | --- | --- |",
        ])
        for item in result["findings"]:
            cells = (item["code"], item["start_line"], item["end_line"], item["hint"])
            lines.append("| " + " | ".join(map(_markdown_label, cells)) + " |")
    else:
        lines.append("Sin hallazgos")
    lines.extend(["", "NO_SIGNAL no significa «seguro»."])
    return "\n".join(lines)


def main(argv=None):
    parser = Parser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--format", choices=("html", "md"), required=True)
    parser.add_argument("--salida", choices=("json", "md"), default="json")
    parser.add_argument("file", type=Path)
    try:
        args = parser.parse_args(argv)
        result = scan(read_text(args.file), args.format)
    except (InvalidInput, AssertionError) as exc:
        # html.parser can raise AssertionError for an unsupported declaration.
        result = {
            "status": "INVALID",
            "coverage": "none",
            "reason": str(exc) if isinstance(exc, InvalidInput) else "invalid_html",
            "counts": {"regions_checked": 0, "findings": 0},
            "findings": [],
        }
    if result["status"] != "INVALID" and args.salida == "md":
        print(render_markdown(result))
    else:
        print(
            json.dumps({"schema": SCHEMA, **result}, sort_keys=True, separators=(",", ":"))
        )
    return EXIT[result["status"]]


if __name__ == "__main__":
    raise SystemExit(main())
