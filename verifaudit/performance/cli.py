"""Optional VerifAudit command. Keep report generation separate from the runner."""
from . import SCENARIOS, SELECTIONS


def add_command(sub):
    parser = sub.add_parser("perf", help="Replay offline SQL diagnostics and verify the outputs.",
                            description="Synthetic SQLite scenarios. Exit 0 addresses only the tested scope, "
                            "1 regression, 2 invalid, 3 insufficient evidence.")
    parser.add_argument("--scenario", choices=("all", *SCENARIOS), default="all")
    parser.add_argument("--variant", choices=SELECTIONS, default="optimized",
                        help="Evaluate the optimization or deliberately test the broken control.")
    parser.add_argument("--limit", type=int, default=10, metavar="1..20")
    parser.add_argument("--format", choices=("json", "html", "md"), default="json")
    parser.add_argument("--pr", nargs=2, metavar=("BASE", "HEAD"),
                        help="Also compare two frozen VerifAudit v2 reports.")
    parser.add_argument("--descriptor", help="Pinned PR comparison descriptor.")


def run(args):
    import sys
    import sqlite3
    from verifaudit.report_diff.__main__ import CODES
    from .report import build, html_report, markdown, serialize
    try:
        doc = build(args.scenario, args.variant, args.limit, args.pr, args.descriptor)
        output = {"json": serialize, "html": html_report, "md": markdown}[args.format](doc)
    except (ValueError, OSError, sqlite3.Error):
        print("Invalid performance input or unavailable local resources.", file=sys.stderr)
        return 2
    print(output)
    return CODES[doc["verdict"]]
