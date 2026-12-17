"""Command-line entry point."""

from __future__ import annotations

import argparse
import json
import sqlite3
import sys
from collections.abc import Sequence
from pathlib import Path

from g4l3br34k import __version__
from g4l3br34k.eval import ReportError, replay_report


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="g4l3br34k",
        description="G4L3BR34K: a blue-team harness for AI agents.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    commands = parser.add_subparsers(dest="command")
    report = commands.add_parser(
        "eval-report",
        help="Compare saved synthetic replay observations offline.",
        description=(
            "Compare synthetic replay observations offline. Require at least three paired seeds "
            "and zero spend. See docs/REPLAY_REPORT.md for the JSON format."
        ),
    )
    report.add_argument("records", type=Path, help="Local synthetic replay JSON file.")
    mcp = commands.add_parser("mcp", help="Serve read-only replay tools over local stdio.")
    mcp.add_argument("--replay-db", required=True, type=Path, help="Existing replay database.")
    mcp.add_argument("--case-file", required=True, type=Path, help="New case file to create.")
    mcp.add_argument("--case-id", required=True, help="Identifier for the new investigation.")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command == "eval-report":
        try:
            report = replay_report(args.records)
        except ReportError as exc:
            parser.error(f"invalid replay records: {exc}")
        except OSError:
            parser.error("cannot read replay records")
        print(json.dumps(report, sort_keys=True, indent=2))
        return 0
    if args.command == "mcp":
        from g4l3br34k.core.casefile import CaseFile
        from g4l3br34k.mcp import ReplayServer
        from g4l3br34k.replay import ReplayStore

        try:
            with ReplayStore(args.replay_db, read_only=True) as store:
                case = CaseFile.create(args.case_file, args.case_id)
                server = ReplayServer(case_file=case, store=store)
                server.serve(sys.stdin.buffer, sys.stdout.buffer)
        except (OSError, ValueError, sqlite3.Error):
            print(
                "Cannot serve replay. Check the database, new case file and case ID.",
                file=sys.stderr,
            )
            return 1
        return 0
    parser.print_help()
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
