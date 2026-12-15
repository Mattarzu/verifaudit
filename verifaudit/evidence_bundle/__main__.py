"""Command line for constructing and checking synthetic bundles."""
import argparse
import sys

from .core import MAX_META, Invalid, json_bytes, sha
from .io import assemble, read_regular, verify


class Parser(argparse.ArgumentParser):
    def error(self, _message):
        raise Invalid("invalid_arguments")


def _markdown_label(value):
    # Render the text without allowing inline Markdown or HTML.
    return "".join(
        character if character.isascii() and (character.isalnum() or character == " ")
        else f"&#{ord(character)};"
        for character in str(value)
    )


def _markdown(report):
    lines = ["# Bundle de evidencia", "", f"Estado: {_markdown_label(report['status'])}"]
    if "manifest_sha256" in report:
        lines += ["", f"SHA-256 del manifiesto: {_markdown_label(report['manifest_sha256'])}"]
    if "summary" in report:
        lines += ["", f"Resumen: {_markdown_label(report['summary'])}"]

    lines += ["", "## Hallazgos", ""]
    findings = report.get("findings", [])
    if findings:
        lines += ["| Fuente | Código | Severidad |", "| --- | --- | --- |"]
        for row in findings:
            cells = [_markdown_label(row[field]) for field in ("source", "code")]
            cells.append(_markdown_label(row["severity"]) if "severity" in row else "—")
            lines.append("| " + " | ".join(cells) + " |")
    else:
        lines.append("Sin hallazgos")

    lines += ["", "## Brechas", ""]
    gaps = report.get("gaps", [])
    if gaps:
        lines += ["| Brecha |", "| --- |"]
        lines.extend(f"| {_markdown_label(gap)} |" for gap in gaps)
    else:
        lines.append("Sin brechas")
    return "\n".join(lines) + "\n"


def main(argv=None):
    parser = Parser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    build = commands.add_parser("assemble")
    build.add_argument("--source", required=True)
    build.add_argument("--out", required=True)
    build.add_argument("--policy", required=True)
    check = commands.add_parser("verify")
    check.add_argument("--bundle", required=True)
    check.add_argument("--policy", required=True)
    check.add_argument("--expect-manifest")
    for subcommand in (build, check):
        subcommand.add_argument("--formato", choices=("json", "md"), default="json",
                                help=argparse.SUPPRESS)
    formato = "json"
    try:
        args = parser.parse_args(argv)
        formato = args.formato
        policy = read_regular(args.policy, MAX_META)
        if args.command == "assemble":
            header = assemble(args.source, args.out, policy)
            # ASSEMBLED is not a PASS; this command does not evaluate the bundle.
            report = {"status": "ASSEMBLED", "manifest_sha256": sha(header)}
        else:
            report = verify(args.bundle, policy, args.expect_manifest)
    except Invalid as exc:
        report = {"status": "INVALID", "reason": str(exc)}
    except OSError:
        report = {"status": "INVALID", "reason": "io_error"}
    if formato == "md" and report["status"] != "INVALID":
        sys.stdout.write(_markdown(report))
    else:
        sys.stdout.write(json_bytes(report).decode("utf-8"))
    return {"ASSEMBLED": 0, "PASS": 0, "FAIL": 1, "INVALID": 2, "INCONCLUSIVE": 3}[report["status"]]


if __name__ == "__main__":
    sys.exit(main())
