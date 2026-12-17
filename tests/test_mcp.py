"""Protocol and policy checks for the observe-only replay server."""

from __future__ import annotations

import io
import json
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from g4l3br34k import __version__
from g4l3br34k.core.casefile import CaseFile
from g4l3br34k.core.policy import CallRequest, PolicyContext, Scope, Verdict, decide
from g4l3br34k.core.tools import CallOutcome, CallStatus
from g4l3br34k.core.types import AutonomyLevel, RiskLabel
from g4l3br34k.mcp import ReplayServer
from g4l3br34k.mcp.stdio import RpcError
from g4l3br34k.replay import ReplayStore

VERSION = "io.modelcontextprotocol/protocolVersion"
CAPABILITIES = "io.modelcontextprotocol/clientCapabilities"
META = {VERSION: "2026-07-28", CAPABILITIES: {}}
WINDOW = {
    "host": "ws-1",
    "channel": "Security",
    "start": "2026-01-01T00:00:00Z",
    "end": "2026-01-01T01:00:00Z",
}
CLIENT = {"name": "fixture", "version": "1"}
MARKER = "private_marker"


@pytest.fixture
def case(tmp_path: Path) -> CaseFile:
    return CaseFile.create(tmp_path / "case.jsonl", "offline")


@pytest.fixture
def store() -> Iterator[ReplayStore]:
    with ReplayStore() as replay:
        yield replay


@pytest.fixture
def server(case: CaseFile, store: ReplayStore) -> ReplayServer:
    return ReplayServer(case_file=case, store=store)


def _request(method: str, **params: Any) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": 1, "method": method, "params": {"_meta": META, **params}}


def _query(**arguments: Any) -> dict[str, Any]:
    return _request("tools/call", name="replay_query", arguments={**WINDOW, **arguments})


def _exchange(server: ReplayServer, *messages: object) -> list[dict[str, Any]]:
    source = io.BytesIO(b"".join(json.dumps(obj).encode() + b"\n" for obj in messages))
    sink = io.BytesIO()
    server.serve(source, sink)
    return [json.loads(line) for line in sink.getvalue().splitlines()]


def test_discovery_and_requests_are_stateless(server: ReplayServer, case: CaseFile) -> None:
    first, discover, missing, last = _exchange(
        server,
        _query(),
        _request("server/discover"),
        _request("tools/list", _meta={}),
        _request("tools/list"),
    )
    for response in (first, discover, last):
        assert response["result"]["resultType"] == "complete"
        assert response["result"]["_meta"] == {
            "io.modelcontextprotocol/serverInfo": {"name": "g4l3br34k", "version": __version__}
        }
    assert first["result"]["structuredContent"] == {
        "events": [],
        "truncated": False,
        "coverage": {"status": "none", "events_in_window": 0, "gap_count": 0},
    }
    assert discover["result"]["capabilities"] == {"tools": {}}
    assert discover["result"]["supportedVersions"] == ["2026-07-28", "2025-11-25"]
    assert missing["error"]["code"] == -32602
    assert len(case) == 3


def test_list_exposes_only_closed_bounded_replay_schemas(server: ReplayServer) -> None:
    [response] = _exchange(server, _request("tools/list"))
    tools = response["result"]["tools"]
    assert [tool["name"] for tool in tools] == ["replay_coverage", "replay_query"]
    for tool in tools:
        assert tool["annotations"] == {"readOnlyHint": True, "openWorldHint": False}
        schema = tool["inputSchema"]
        assert schema["type"] == "object"
        assert schema["additionalProperties"] is False
        assert schema["required"] == list(WINDOW)
        properties = schema["properties"]
        optional = {"event_ids", "limit"} if tool["name"] == "replay_query" else set()
        assert set(properties) == set(WINDOW) | optional
        for key, bound in (("host", 253), ("channel", 256)):
            assert properties[key]["type"] == "string"
            assert properties[key]["minLength"] == 1
            assert properties[key]["maxLength"] == bound
        for key in ("start", "end"):
            assert properties[key]["type"] == "string"
            assert properties[key]["format"] == "date-time"
            assert properties[key]["maxLength"] > 0
    props = tools[1]["inputSchema"]["properties"]
    ids = props["event_ids"]
    assert ids["type"] == "array"
    assert (ids["minItems"], ids["maxItems"]) == (1, 100)
    assert ids["items"] == {"type": "integer", "minimum": 0, "maximum": 65535}
    limit = props["limit"]
    assert limit["type"] == "integer"
    assert (limit["minimum"], limit["maximum"]) == (1, 1000)


def test_legacy_needs_valid_initialization_and_notification(
    server: ReplayServer, case: CaseFile
) -> None:
    call = _query()
    del call["params"]["_meta"]
    initialize = {
        "jsonrpc": "2.0",
        "id": "init",
        "method": "initialize",
        "params": {"protocolVersion": "2025-11-25", "capabilities": {}, "clientInfo": CLIENT},
    }
    initialized = {"jsonrpc": "2.0", "method": "notifications/initialized"}
    before, bad, started, premature, repeat, done = _exchange(
        server,
        initialized,
        call,
        {**initialize, "params": {}},
        initialize,
        call,
        initialized,
        initialize,
        call,
    )
    for rejected in (before, bad, premature, repeat):
        assert "error" in rejected
    assert started["result"]["protocolVersion"] == "2025-11-25"
    assert done["result"]["isError"] is False
    assert len(case) == 3


@pytest.mark.parametrize(
    "meta", [{VERSION: "2026-07-28"}, {CAPABILITIES: {}}, {**META, CAPABILITIES: []}, None]
)
def test_bad_metadata_cannot_enable_a_tool(server: ReplayServer, case: CaseFile, meta: Any) -> None:
    [reply] = _exchange(
        server, _request("tools/call", name="replay_query", arguments=WINDOW, _meta=meta)
    )
    assert reply["error"]["code"] == -32602
    assert len(case) == 1


def test_unknown_version_and_method_do_not_execute(server: ReplayServer, case: CaseFile) -> None:
    bad_version, bad_method = _exchange(
        server,
        _request("tools/list", _meta={**META, VERSION: "2000-01-01"}),
        _request(MARKER),
    )
    assert bad_version["error"]["code"] == -32022
    assert bad_version["error"]["data"]["requested"] == "2000-01-01"
    assert "2026-07-28" in bad_version["error"]["data"]["supported"]
    assert bad_method["error"]["code"] == -32601
    assert MARKER not in repr(bad_method)
    assert len(case) == 1


@pytest.mark.parametrize(
    "bad",
    [
        {"limit": 0},
        {"limit": 1001},
        {"limit": True},
        {"limit": 1.0},
        {"event_ids": []},
        {"event_ids": [65536]},
        {"event_ids": [0] * 101},
        {"channel": "x" * 257},
        {"host": "x" * 254},
        {"start": "2026-01-01T00:00:00"},
        {"field_equals": {"note": MARKER}},
        {"approval": MARKER},
        {"path": MARKER},
        {"verdict": MARKER},
        {"outcome": MARKER},
        {"citation": MARKER},
        {"command": MARKER},
        {MARKER: 42},
    ],
)
def test_bad_arguments_are_rejected_in_the_registry(
    server: ReplayServer, case: CaseFile, bad: dict[str, Any]
) -> None:
    [reply] = _exchange(server, _query(**bad))
    assert reply["result"]["isError"] is True
    assert "structuredContent" not in reply["result"]
    assert [entry.kind for entry in case.entries()] == ["case_opened", "tool_call_rejected"]
    assert MARKER not in repr(reply) + case.path.read_text()


def test_unknown_tool_is_audited_and_never_reflected(server: ReplayServer, case: CaseFile) -> None:
    [reply] = _exchange(server, _request("tools/call", name=MARKER, arguments=WINDOW))
    assert reply["error"]["code"] == -32602
    assert [entry.kind for entry in case.entries()] == ["case_opened", "tool_call_rejected"]
    assert MARKER not in repr(reply) + case.path.read_text()


def test_metadata_cannot_raise_autonomy_or_grant_approval(
    server: ReplayServer, case: CaseFile, monkeypatch: pytest.MonkeyPatch
) -> None:
    decisions = []

    def inspect(request: CallRequest, context: PolicyContext, scope: Scope) -> Verdict:
        decisions.append((request, context, scope))
        return decide(request, context, scope)

    monkeypatch.setattr("g4l3br34k.core.tools.decide", inspect)
    request = _request(
        "tools/call",
        name="replay_query",
        arguments=WINDOW,
        _meta={**META, "autonomy": "full", "approval": MARKER, "scope": ["ws-1"]},
    )
    [reply] = _exchange(server, request)
    assert reply["result"]["isError"] is False
    assert decisions == [
        (
            CallRequest("replay_query", RiskLabel.READ),
            PolicyContext(AutonomyLevel.OBSERVE),
            Scope.of(),
        )
    ]
    assert MARKER not in repr(reply) + case.path.read_text()


def test_halt_hides_tools_and_policy_still_records_a_denial(
    server: ReplayServer, case: CaseFile
) -> None:
    server.halt("operator stop")
    listing, call = _exchange(server, _request("tools/list"), _query())
    assert listing["result"]["tools"] == []
    assert call["result"]["isError"] is True
    _, denied = case.entries()
    assert denied.kind == "tool_call"
    assert denied.data["decision"] == "deny"
    assert denied.data["approved_by"] is None


def test_hook_only_sees_recorded_query_successes(case: CaseFile, store: ReplayStore) -> None:
    recorded: list[CallOutcome] = []

    def record(outcome: CallOutcome) -> None:
        assert case.verify(expected_head=outcome.entry_hash) == 3
        recorded.append(outcome)

    server = ReplayServer(case_file=case, store=store, record_query=record)
    results = _exchange(
        server,
        _query(),
        _query(limit=False),
        _query(end=WINDOW["start"]),
        _request("tools/call", name="replay_coverage", arguments=WINDOW),
    )
    assert [reply["result"]["isError"] for reply in results] == [False, True, True, False]
    [outcome] = recorded
    assert outcome.tool == "replay_query"
    assert outcome.status is CallStatus.OK
    assert outcome.data == results[0]["result"]["structuredContent"]


@pytest.mark.parametrize("error", [ValueError(MARKER), RpcError(-32602, MARKER)])
def test_recording_failure_suppresses_data_and_error_text(
    case: CaseFile, store: ReplayStore, error: Exception
) -> None:
    def fail(outcome: CallOutcome) -> None:
        raise error

    server = ReplayServer(case_file=case, store=store, record_query=fail)
    [reply] = _exchange(server, _query())
    assert reply["error"]["code"] == -32603
    assert "result" not in reply
    assert MARKER not in repr(reply) + case.path.read_text()
    assert case.verify() == 3


@pytest.mark.parametrize(
    "bad",
    [
        b"broken",
        b"\xff",
        b'{"x":1,"x":2}',
        b'{"x":1e999}',
        b'{"x":NaN}',
        b"[" * 2000,
        b" " * 65537 + json.dumps(_query()).encode(),
        b" " * 131076 + json.dumps(_query()).encode(),
    ],
)
def test_bad_frames_never_dispatch_and_recover(
    server: ReplayServer, case: CaseFile, bad: bytes
) -> None:
    valid = json.dumps(_request("tools/list")).encode()
    source = io.BytesIO(bad + b"\n" + valid + b"\r\n")
    sink = io.BytesIO()
    server.serve(source, sink)
    error, listing = [json.loads(line) for line in sink.getvalue().splitlines()]
    assert error["id"] is None
    assert error["error"]["code"] == -32700
    assert len(listing["result"]["tools"]) == 2
    assert len(case) == 1


def test_unterminated_frame_does_not_run(server: ReplayServer, case: CaseFile) -> None:
    sink = io.BytesIO()
    server.serve(io.BytesIO(json.dumps(_query()).encode()), sink)
    assert json.loads(sink.getvalue())["error"]["code"] == -32700
    assert len(case) == 1


@pytest.mark.parametrize("bad_id", [None, True, False, 1.5, [], {}, 2**53, "s" * 129, "a\nb"])
def test_bad_id_cannot_start_a_call(server: ReplayServer, case: CaseFile, bad_id: Any) -> None:
    [response] = _exchange(server, {**_query(), "id": bad_id})
    assert response["error"]["code"] == -32600
    assert response["id"] is None
    assert len(case) == 1


def test_notifications_do_not_start_calls_or_get_responses(
    server: ReplayServer, case: CaseFile
) -> None:
    call = _query()
    del call["id"]
    assert _exchange(server, call, {"jsonrpc": "2.0", "method": MARKER}) == []
    assert len(case) == 1


@pytest.mark.parametrize(
    "message",
    [
        [],
        [_query()],
        {**_query(), "jsonrpc": "1.0"},
        {**_query(), "approval": MARKER},
        {**_query(), "params": []},
        _request("tools/list", cursor=MARKER),
        _request("tools/call", arguments=WINDOW),
        _request("tools/call", name="replay_query", arguments=WINDOW, approval=MARKER),
        _request("tools/call", name="replay_query", arguments=WINDOW, autonomy="full"),
    ],
)
def test_closed_envelopes(server: ReplayServer, case: CaseFile, message: Any) -> None:
    [response] = _exchange(server, message)
    assert response["error"]["code"] in {-32600, -32602}
    assert MARKER not in repr(response)
    assert len(case) == 1


def test_audit_failure_blocks_execution_and_privately_reports_error(
    case: CaseFile, store: ReplayStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    server = ReplayServer(case_file=case, store=store)
    case.path.write_bytes(MARKER.encode())

    def unexpected_query(**kwargs: Any) -> None:
        pytest.fail("registry ran a query without a recorded call")

    monkeypatch.setattr(store, "query", unexpected_query)
    [response] = _exchange(server, _query())
    assert response["error"]["code"] == -32603
    assert MARKER not in repr(response)
    assert case.path.read_bytes() == MARKER.encode()


def test_recorder_cannot_change_the_wire_result(case: CaseFile, store: ReplayStore) -> None:
    def record(outcome: CallOutcome) -> None:
        assert outcome.data is not None
        outcome.data["coverage"]["status"] = MARKER

    server = ReplayServer(case_file=case, store=store, record_query=record)
    [response] = _exchange(server, _query())
    assert response["result"]["structuredContent"]["coverage"]["status"] == "none"
    assert MARKER not in repr(response) + case.path.read_text()
