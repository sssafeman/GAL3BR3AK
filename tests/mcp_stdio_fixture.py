"""Test-only stdio entry point for the local MCP server.

The fixture builds synthetic telemetry in memory, creates a case file at the
path in G4L3BR34K_TEST_CASE, builds the trusted wiring, registers the replay
tools, and serves the registry over stdin and stdout.

Environment variables:
    G4L3BR34K_TEST_CASE: required path for the case file.
    G4L3BR34K_TEST_MODE: normal (default), halted or closed-store.
"""

from __future__ import annotations

import os
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from g4l3br34k.core.casefile import CaseFile
from g4l3br34k.core.policy import AutonomyController, Scope
from g4l3br34k.core.tools import ToolRegistry
from g4l3br34k.mcp import run_stdio
from g4l3br34k.replay import ReplayStore
from g4l3br34k.tools import register_replay_tools

MARKER = "INJECT-MARKER-77"
BASE = datetime(2026, 1, 1, tzinfo=UTC)

_HOST = "WS-12"
_CHANNEL = "Security"
_SOURCE = f"{MARKER}-source"


def _event(record_id: int, minutes: int, event_id: int) -> dict[str, Any]:
    """Build one synthetic event that carries the marker in raw log text."""
    return {
        "timestamp": (BASE + timedelta(minutes=minutes)).isoformat(),
        "host": _HOST,
        "channel": _CHANNEL,
        "provider": f"{MARKER}-provider",
        "event_id": event_id,
        "record_id": record_id,
        "source": _SOURCE,
        "fields": {"note": f"{MARKER}-field"},
    }


def _events() -> list[dict[str, Any]]:
    """Return the synthetic events used by every fixture mode."""
    return [
        _event(1, 0, 4624),
        _event(2, 30, 4625),
        _event(3, 60, 4624),
        _event(4, 90, 4625),
        _event(5, 119, 4624),
    ]


def _case_path() -> Path:
    """Read the required case-file path from the environment."""
    value = os.environ.get("G4L3BR34K_TEST_CASE")
    if value is None or not value:
        raise RuntimeError("G4L3BR34K_TEST_CASE is required")
    return Path(value)


def _mode() -> str:
    """Read the fixture mode from the environment."""
    value = os.environ.get("G4L3BR34K_TEST_MODE", "normal")
    if value not in ("normal", "halted", "closed-store"):
        raise RuntimeError("G4L3BR34K_TEST_MODE is invalid")
    return value


def _install_trace(store: ReplayStore, trace_path: Path) -> None:
    """Record every SQL statement that the fixture store runs."""
    statements: list[str] = []

    def record(statement: str) -> None:
        statements.append(statement)
        trace_path.write_text("\n".join(statements) + "\n", encoding="utf-8")

    store._db.set_trace_callback(record)


def main() -> None:
    """Run the fixture server until the client closes stdin."""
    case_path = _case_path()
    mode = _mode()
    trace_path = Path(str(case_path) + ".sql")
    trace_path.write_text("", encoding="utf-8")

    store = ReplayStore()
    try:
        store.ingest(_events())
        case_file = CaseFile.create(case_path, "case-mcp")
        controller = AutonomyController()
        if mode == "halted":
            controller.halt("incident")
        registry = ToolRegistry(
            case_file=case_file,
            controller=controller,
            scope=Scope.of("ws-12"),
        )
        register_replay_tools(registry, store)
        if mode == "closed-store":
            store.close()
        else:
            _install_trace(store, trace_path)
        run_stdio(registry)
    finally:
        store.close()


if __name__ == "__main__":
    main()
