"""Command line for constructing and checking synthetic bundles."""
import argparse
import sys

from .core import MAX_META, Invalid, json_bytes, sha
from .io import assemble, read_regular, verify


class Parser(argparse.ArgumentParser):
    def error(self, _message):
        raise Invalid("invalid_arguments")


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
    try:
        args = parser.parse_args(argv)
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
    sys.stdout.write(json_bytes(report).decode("utf-8"))
    return {"ASSEMBLED": 0, "PASS": 0, "FAIL": 1, "INVALID": 2, "INCONCLUSIVE": 3}[report["status"]]


if __name__ == "__main__":
    sys.exit(main())
