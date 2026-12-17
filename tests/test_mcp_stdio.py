"""Run the local MCP server as a subprocess over real standard streams."""

from __future__ import annotations

import json
import sqlite3
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from g4l3br34k import __version__
from g4l3br34k.core.casefile import CaseFile
from g4l3br34k.replay import ReplayStore, make_event_ref

WINDOW = {
    "host": "WS-12",
    "channel": "Security",
    "start": "2026-01-01T00:00:00Z",
    "end": "2026-01-01T01:00:00Z",
}
MARKER = "synthetic-private-field"
DATABASE = "synthetic-private-field ? #.sqlite3"
INITIALIZE = {
    "jsonrpc": "2.0",
    "id": 0,
    "method": "initialize",
    "params": {
        "protocolVersion": "2025-11-25",
        "clientInfo": {"name": "fixture", "version": "1"},
        "capabilities": {},
    },
}
INITIALIZED = {"jsonrpc": "2.0", "method": "notifications/initialized"}


def _run(directory: Path, messages: list[dict[str, Any]]) -> subprocess.CompletedProcess:
    return subprocess.run(
        [
            sys.executable,
            "-m",
            "g4l3br34k",
            "mcp",
            "--replay-db",
            "synthetic-private-field ? #.sqlite3",
            "--case-file",
            "case.jsonl",
            "--case-id",
            "offline",
        ],
        cwd=directory,
        input=b"".join(json.dumps(message).encode() + b"\n" for message in messages),
        capture_output=True,
        timeout=10,
        check=False,
    )


def test_stdio_replay_round_trip_and_audit(tmp_path: Path) -> None:
    database = tmp_path / DATABASE
    case = tmp_path / "case.jsonl"
    with ReplayStore(database) as store:
        store.ingest(
            [
                {
                    "host": WINDOW["host"],
                    "channel": WINDOW["channel"],
                    "timestamp": WINDOW["start"],
                    "event_id": 42,
                    "record_id": 1,
                    "provider": "synthetic",
                    "source": "test",
                    "fields": {"note": MARKER},
                }
            ]
        )
    before = database.read_bytes()
    result = _run(
        tmp_path,
        [
            INITIALIZE,
            INITIALIZED,
            {"jsonrpc": "2.0", "id": "list", "method": "tools/list"},
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {"name": "replay_query", "arguments": {**WINDOW, "event_ids": [42]}},
            },
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {"name": "replay_coverage", "arguments": WINDOW},
            },
        ],
    )

    assert result.returncode == 0, result.stderr
    assert result.stderr == b""
    assert result.stdout.endswith(b"\n")
    replies = [json.loads(line) for line in result.stdout.splitlines()]
    assert all(reply["jsonrpc"] == "2.0" for reply in replies)
    assert [reply["id"] for reply in replies] == [0, "list", 2, 3]
    init, listing, query, coverage = [reply["result"] for reply in replies]
    assert init == {
        "protocolVersion": "2025-11-25",
        "serverInfo": {"name": "g4l3br34k", "version": __version__},
        "capabilities": {"tools": {}},
    }
    assert [tool["name"] for tool in listing["tools"]] == ["replay_coverage", "replay_query"]
    for response in (query, coverage):
        assert response["isError"] is False
        assert response["content"][0]["type"] == "text"
        assert json.loads(response["content"][0]["text"]) == response["structuredContent"]
    assert coverage["structuredContent"] == {
        "status": "covered",
        "events_in_window": 1,
        "gap_count": 0,
    }
    ref = make_event_ref("test", "ws-12", "Security", 1)
    assert query["structuredContent"] == {
        "events": [{"event_ref": ref, "timestamp": "2026-01-01T00:00:00+00:00", "event_id": 42}],
        "coverage": coverage["structuredContent"],
        "truncated": False,
    }
    assert database.read_bytes() == before
    assert MARKER.encode() not in result.stdout + case.read_bytes()
    audit = CaseFile.open(case)
    assert audit.case_id == "offline"
    assert audit.verify() == 5
    opened, first, query_record, second, coverage_record = audit.entries()
    assert opened.kind == "case_opened"
    for call, record in ((first, query_record), (second, coverage_record)):
        assert call.kind == "tool_call"
        assert call.data["risk"] == "read"
        assert call.data["decision"] == "allow"
        assert call.data["approved_by"] is None
        assert record.kind == "tool_result"
        assert record.data["call"] == call.hash
    assert query_record.data["record"]["event_refs"] == (ref,)


def test_missing_database_creates_neither_file(tmp_path: Path) -> None:
    database = tmp_path / DATABASE
    case = tmp_path / "case.jsonl"
    result = _run(tmp_path, [INITIALIZE])
    assert result.returncode != 0
    assert result.stdout == b""
    assert result.stderr and b"Traceback" not in result.stderr
    assert not database.exists()
    assert not case.exists()


def test_uninitialised_database_stays_empty(tmp_path: Path) -> None:
    database = tmp_path / DATABASE
    database.touch()
    case = tmp_path / "case.jsonl"
    result = _run(tmp_path, [INITIALIZE])
    assert result.returncode != 0
    assert result.stdout == b""
    assert result.stderr and MARKER.encode() not in result.stderr
    assert database.read_bytes() == b""
    assert not case.exists()


def test_new_case_does_not_replace_an_existing_file(tmp_path: Path) -> None:
    database = tmp_path / DATABASE
    with ReplayStore(database):
        pass
    case = tmp_path / "case.jsonl"
    case.write_bytes(MARKER.encode())
    result = _run(tmp_path, [INITIALIZE])
    assert result.returncode != 0
    assert result.stdout == b""
    assert result.stderr and MARKER.encode() not in result.stderr
    assert case.read_bytes() == MARKER.encode()


def test_replay_open_mode_disallows_writes(tmp_path: Path) -> None:
    database = tmp_path / "readonly.sqlite3"
    with ReplayStore(database):
        pass
    before = database.read_bytes()
    with ReplayStore(database, read_only=True) as store:
        assert store.hosts() == []
        with pytest.raises(sqlite3.OperationalError, match="readonly"):
            store.ingest(
                [
                    {
                        "timestamp": WINDOW["start"],
                        "host": WINDOW["host"],
                        "channel": WINDOW["channel"],
                        "event_id": 1,
                        "record_id": 2,
                        "provider": "synthetic",
                        "source": "test",
                        "fields": {},
                    }
                ]
            )
    assert database.read_bytes() == before
