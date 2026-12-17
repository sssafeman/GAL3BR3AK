"""Command-line entry point."""

from __future__ import annotations

import argparse
import sqlite3
import sys
from collections.abc import Sequence
from pathlib import Path

from g4l3br34k import __version__


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="g4l3br34k",
        description="G4L3BR34K: a blue-team harness for AI agents.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    commands = parser.add_subparsers(dest="command")
    mcp = commands.add_parser("mcp", help="Serve read-only replay tools over local stdio.")
    mcp.add_argument("--replay-db", required=True, type=Path, help="Existing replay database.")
    mcp.add_argument("--case-file", required=True, type=Path, help="New case file to create.")
    mcp.add_argument("--case-id", required=True, help="Identifier for the new investigation.")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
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
