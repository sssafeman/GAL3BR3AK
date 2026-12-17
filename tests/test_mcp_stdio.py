"""Run the local MCP server as a subprocess over real standard streams."""

from __future__ import annotations

import json
import select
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
    assert [tool["name"] for tool in listing["tools"]] == [
        "alert_verdict",
        "replay_coverage",
        "replay_query",
    ]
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
    r1 = query["structuredContent"]["r1"]
    assert r1["outcome"] == "found"
    assert type(r1["evidence_id"]) is int
    assert query["structuredContent"] == {
        "events": [{"event_ref": ref, "timestamp": "2026-01-01T00:00:00+00:00", "event_id": 42}],
        "coverage": coverage["structuredContent"],
        "truncated": False,
        "r1": r1,
    }
    assert database.read_bytes() == before
    assert MARKER.encode() not in result.stdout + case.read_bytes()
    audit = CaseFile.open(case)
    assert audit.case_id == "offline"
    assert audit.verify() == 6
    opened, first, query_record, search, second, coverage_record = audit.entries()
    assert search.kind == "r1_result"
    assert search.data["result"] == query_record.hash
    assert search.data["evidence_id"] == r1["evidence_id"]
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


def test_installed_cli_checks_case_evidence_over_stdio(tmp_path: Path) -> None:
    """Use returned IDs in later messages without closing the local stream."""
    database = tmp_path / "replay.sqlite3"
    with ReplayStore(database) as store:
        store.ingest(
            {
                "host": WINDOW["host"],
                "channel": WINDOW["channel"],
                "timestamp": WINDOW["start"],
                "event_id": number,
                "record_id": number,
                "provider": "synthetic",
                "source": "test",
                "fields": {"note": MARKER},
            }
            for number in (42, 43)
        )
    before = database.read_bytes()
    # The fixed executable is the console script next to this environment's Python.
    executable = Path(sys.executable).with_name("g4l3br34k")
    with subprocess.Popen(  # noqa: S603
        [
            str(executable),
            "mcp",
            "--replay-db",
            "replay.sqlite3",
            "--case-file",
            "case.jsonl",
            "--case-id",
            "offline",
        ],
        cwd=tmp_path,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    ) as child:
        assert child.stdin is not None and child.stdout is not None and child.stderr is not None
        sequence = 0

        def request(method: str, **params: Any) -> dict[str, Any]:
            nonlocal sequence
            sequence += 1
            meta = {
                "io.modelcontextprotocol/protocolVersion": "2026-07-28",
                "io.modelcontextprotocol/clientCapabilities": {},
            }
            message = {
                "jsonrpc": "2.0",
                "id": sequence,
                "method": method,
                "params": {"_meta": meta, **params},
            }
            child.stdin.write(json.dumps(message).encode() + b"\n")
            child.stdin.flush()
            assert select.select([child.stdout], [], [], 5)[0], "no flushed response"
            line = child.stdout.readline()
            assert MARKER.encode() not in line
            reply = json.loads(line)
            assert reply["id"] == sequence
            result = reply["result"]
            assert result["resultType"] == "complete"
            if "structuredContent" in result:
                assert result["structuredContent"] == json.loads(result["content"][0]["text"])
            return result

        def search(number: int, expected: str) -> int:
            result = request(
                "tools/call", name="replay_query", arguments={**WINDOW, "event_ids": [number]}
            )
            assert result["isError"] is False
            r1 = result["structuredContent"]["r1"]
            assert r1["outcome"] == expected
            evidence_id = r1["evidence_id"]
            assert type(evidence_id) is int and 1 <= evidence_id < 2**53
            return evidence_id

        def verdict(proposal: str, ids: list[int], allowed: bool) -> None:
            decision = request(
                "tools/call",
                name="alert_verdict",
                arguments={"verdict": proposal, "evidence_ids": ids},
            )
            assert decision["isError"] is (not allowed)
            assert decision["structuredContent"]["allowed"] is allowed
            assert decision["structuredContent"]["reason"]

        try:
            assert request("server/discover")["capabilities"] == {"tools": {}}
            assert [tool["name"] for tool in request("tools/list")["tools"]] == [
                "alert_verdict",
                "replay_coverage",
                "replay_query",
            ]
            positive = search(42, "found")
            verdict("escalate", [positive], True)
            verdict("dismiss", [positive], False)
            other = search(43, "found")
            negative = search(44, "not_found")
            verdict("dismiss", [positive, other, negative], True)
            unknown = next(i for i in range(1, 5) if i not in {positive, other, negative})
            verdict("escalate", [positive, unknown], False)
            rejected = request(
                "tools/call",
                name="alert_verdict",
                arguments={
                    "verdict": "escalate",
                    "evidence_ids": [positive],
                    "host": MARKER,
                },
            )
            assert rejected["isError"] is True and "structuredContent" not in rejected
            coverage = request("tools/call", name="replay_coverage", arguments=WINDOW)
            assert "r1" not in coverage["structuredContent"]
            missing = request(
                "tools/call", name="replay_query", arguments={**WINDOW, "host": "absent"}
            )
            assert missing["structuredContent"]["r1"]["outcome"] == "unknown"
            assert missing["structuredContent"]["r1"]["evidence_id"] is None
        finally:
            child.stdin.close()
            try:
                child.wait(timeout=5)
            except subprocess.TimeoutExpired:
                child.kill()
                raise
        assert child.returncode == 0
        assert not child.stdout.read() and not child.stderr.read()

    assert database.read_bytes() == before
    case = CaseFile.open(tmp_path / "case.jsonl")
    assert case.verify() == 24
    assert MARKER.encode() not in case.path.read_bytes()
    entries = list(case.entries())
    assert {entry.kind for entry in entries} == {
        "case_opened",
        "tool_call",
        "tool_result",
        "tool_call_rejected",
        "r1_result",
    }
    calls = [entry for entry in entries if entry.kind == "tool_call"]
    assert all(call.data["risk"] == "read" and call.data["approved_by"] is None for call in calls)
    searches = [entry for entry in entries if entry.kind == "r1_result"]
    records = [
        entry.data["record"]
        for entry in entries
        if entry.kind == "tool_result" and entry.data["tool"] == "alert_verdict"
    ]
    assert [record["allowed"] for record in records] == [True, False, True, False]
    assert records[2]["citation_refs"] == tuple(entry.hash for entry in searches[:3])
    assert records[3]["citation_refs"] == ()
