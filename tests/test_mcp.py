"""Protocol and policy checks for the observe-only replay server."""

from __future__ import annotations

import io
import json
import threading
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from g4l3br34k import __version__
from g4l3br34k.core.casefile import CaseFile, Entry
from g4l3br34k.core.policy import CallRequest, PolicyContext, Scope, Verdict, decide
from g4l3br34k.core.tools import CallOutcome, CallStatus
from g4l3br34k.core.types import AutonomyLevel, RiskLabel
from g4l3br34k.evidence import EvidenceService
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


def _verdict(proposal: str, *ids: int, **extra: Any) -> dict[str, Any]:
    return _request(
        "tools/call",
        name="alert_verdict",
        arguments={"verdict": proposal, "evidence_ids": list(ids), **extra},
    )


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
        "r1": {
            "outcome": "unknown",
            "reason": "no events, but coverage is none",
            "evidence_id": None,
        },
    }
    assert discover["result"]["capabilities"] == {"tools": {}}
    assert discover["result"]["supportedVersions"] == ["2026-07-28", "2025-11-25"]
    assert missing["error"]["code"] == -32602
    assert len(case) == 4


def test_list_exposes_only_closed_bounded_replay_schemas(server: ReplayServer) -> None:
    [response] = _exchange(server, _request("tools/list"))
    tools = response["result"]["tools"]
    assert [tool["name"] for tool in tools] == ["alert_verdict", "replay_coverage", "replay_query"]
    for tool in tools:
        assert tool["annotations"] == {"readOnlyHint": True, "openWorldHint": False}
        schema = tool["inputSchema"]
        assert schema["type"] == "object"
        assert schema["additionalProperties"] is False
        if tool["name"] == "alert_verdict":
            assert schema["required"] == ["verdict", "evidence_ids"]
            properties = schema["properties"]
            assert set(properties) == {"verdict", "evidence_ids"}
            assert properties["verdict"]["enum"] == ["escalate", "dismiss"]
            ids = properties["evidence_ids"]
            assert ids["type"] == "array"
            assert (ids["minItems"], ids["maxItems"]) == (1, 100)
            assert ids["items"] == {"type": "integer", "minimum": 1, "maximum": 2**53 - 1}
            continue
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
    props = tools[2]["inputSchema"]["properties"]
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
    assert len(case) == 4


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


def test_one_service_dispatch_per_call_on_store_thread(
    case: CaseFile, server: ReplayServer, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls = []
    original = EvidenceService.call
    store_thread = threading.get_ident()

    def record(service: EvidenceService, name: str, arguments: object) -> CallOutcome:
        calls.append((service, name, threading.get_ident()))
        return original(service, name, arguments)

    monkeypatch.setattr(EvidenceService, "call", record)
    results = _exchange(
        server,
        _query(),
        _query(limit=False),
        _query(end=WINDOW["start"]),
        _request("tools/call", name="replay_coverage", arguments=WINDOW),
        _verdict("escalate", 1),
        _request("tools/call", name=MARKER),
    )
    names = ["replay_query"] * 3 + ["replay_coverage", "alert_verdict", MARKER]
    assert calls == [(calls[0][0], name, store_thread) for name in names]
    assert [reply["result"]["isError"] for reply in results[:-1]] == [
        False,
        True,
        True,
        False,
        True,
    ]
    assert results[-1]["error"]["code"] == -32602
    assert [e.kind for e in case.entries()].count("r1_result") == 1
    assert len(case) == 12


@pytest.mark.parametrize("error", [ValueError(MARKER), RpcError(-32602, MARKER)])
def test_recording_failure_suppresses_data_and_error_text(
    case: CaseFile, server: ReplayServer, error: Exception, monkeypatch: pytest.MonkeyPatch
) -> None:
    append = case.append

    def fail(kind: str, data: dict[str, Any]) -> Entry:
        if kind == "r1_result":
            raise error
        return append(kind, data)

    monkeypatch.setattr(case, "append", fail)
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
    assert len(listing["result"]["tools"]) == 3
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


@pytest.mark.parametrize(
    ("status", "allowed"),
    [
        (CallStatus.OK, 1),
        (CallStatus.OK, None),
        (CallStatus.DENIED, True),
        (CallStatus.ERROR, True),
    ],
)
def test_verdict_requires_success_and_exact_true(
    server: ReplayServer, monkeypatch: pytest.MonkeyPatch, status: CallStatus, allowed: object
) -> None:
    def inconsistent(service: EvidenceService, name: str, arguments: object) -> CallOutcome:
        return CallOutcome(
            status, name, "blocked", {"allowed": allowed, "reason": "blocked"}, "a" * 64
        )

    monkeypatch.setattr(EvidenceService, "call", inconsistent)
    [reply] = _exchange(server, _verdict("escalate", 1))
    assert "error" in reply or reply["result"]["isError"] is True
    assert "structuredContent" not in reply.get("result", {})
