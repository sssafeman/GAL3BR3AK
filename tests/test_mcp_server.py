"""Tests for the local stdio MCP server."""

from __future__ import annotations

import json
import sys
from collections.abc import Awaitable, Callable, Iterator, Mapping
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import anyio
import pytest
from mcp import Client, StdioServerParameters
from mcp.types import CallToolRequestParams, CallToolResult, TextContent

from g4l3br34k import __version__
from g4l3br34k.core.casefile import CaseFile, Entry
from g4l3br34k.core.policy import AutonomyController, Scope
from g4l3br34k.core.tools import ToolRegistry, ToolResult, ToolSpec
from g4l3br34k.core.types import RiskLabel
from g4l3br34k.mcp import create_server, run_stdio
from g4l3br34k.replay import ReplayStore, make_event_ref
from g4l3br34k.tools import register_replay_tools

MARKER = "INJECT-MARKER-77"
FIXTURE_PATH = Path(__file__).with_name("mcp_stdio_fixture.py")
WORKTREE = Path(__file__).resolve().parents[1]

START = "2026-01-01T00:00:00Z"
END = "2026-01-01T02:00:00Z"
EMPTY_START = "2026-01-01T03:00:00Z"
EMPTY_END = "2026-01-01T03:30:00Z"


def _query_schema() -> dict[str, Any]:
    return {
        "type": "object",
        "properties": {
            "host": {
                "type": "string",
                "minLength": 1,
                "maxLength": 253,
                "description": "Replay host to query. The store matches hosts without case.",
            },
            "channel": {
                "type": "string",
                "minLength": 1,
                "maxLength": 256,
                "description": "Replay channel to query. The store matches channels with case.",
            },
            "start": {
                "type": "string",
                "format": "date-time",
                "description": "Inclusive start of the query window. A timezone is required.",
            },
            "end": {
                "type": "string",
                "format": "date-time",
                "description": "Exclusive end of the query window. A timezone is required.",
            },
            "event_ids": {
                "type": "array",
                "items": {"type": "integer", "minimum": 0, "maximum": 65535},
                "minItems": 1,
                "maxItems": 100,
                "description": "Optional event IDs to match. Omit to match any event ID.",
            },
            "limit": {
                "type": "integer",
                "minimum": 1,
                "maximum": 1000,
                "description": "Optional maximum number of events to return. Defaults to 100.",
            },
        },
        "required": ["host", "channel", "start", "end"],
        "additionalProperties": False,
    }


def _coverage_schema() -> dict[str, Any]:
    return {
        "type": "object",
        "properties": {
            "host": {
                "type": "string",
                "minLength": 1,
                "maxLength": 253,
                "description": "Replay host to query. The store matches hosts without case.",
            },
            "channel": {
                "type": "string",
                "minLength": 1,
                "maxLength": 256,
                "description": "Replay channel to query. The store matches channels with case.",
            },
            "start": {
                "type": "string",
                "format": "date-time",
                "description": "Inclusive start of the query window. A timezone is required.",
            },
            "end": {
                "type": "string",
                "format": "date-time",
                "description": "Exclusive end of the query window. A timezone is required.",
            },
        },
        "required": ["host", "channel", "start", "end"],
        "additionalProperties": False,
    }


def _query_arguments() -> dict[str, Any]:
    return {
        "host": "ws-12",
        "channel": "Security",
        "start": START,
        "end": END,
        "event_ids": [4624, 4625],
        "limit": 10,
    }


def _coverage_arguments() -> dict[str, Any]:
    return {
        "host": "ws-12",
        "channel": "Security",
        "start": START,
        "end": END,
    }


def _expected_event(record_id: int, timestamp: str, event_id: int) -> dict[str, Any]:
    return {
        "event_ref": make_event_ref(f"{MARKER}-source", "WS-12", "Security", record_id),
        "timestamp": timestamp,
        "event_id": event_id,
    }


def _expected_events() -> list[dict[str, Any]]:
    return [
        _expected_event(1, "2026-01-01T00:00:00+00:00", 4624),
        _expected_event(2, "2026-01-01T00:30:00+00:00", 4625),
        _expected_event(3, "2026-01-01T01:00:00+00:00", 4624),
        _expected_event(4, "2026-01-01T01:30:00+00:00", 4625),
        _expected_event(5, "2026-01-01T01:59:00+00:00", 4624),
    ]


def _empty_handler(arguments: Mapping[str, Any]) -> ToolResult:
    return ToolResult(data={}, record={})


@pytest.fixture
def store() -> Iterator[ReplayStore]:
    """Yield a fresh in-memory replay store that is closed afterwards."""
    with ReplayStore() as replay_store:
        yield replay_store


def _make_registry(
    tmp_path: Path,
    store: ReplayStore,
    *,
    filename: str = "case.jsonl",
    halted: bool = False,
) -> tuple[CaseFile, ToolRegistry]:
    case_file = CaseFile.create(tmp_path / filename, "case-1")
    controller = AutonomyController()
    if halted:
        controller.halt("incident")
    registry = ToolRegistry(
        case_file=case_file,
        controller=controller,
        scope=Scope.of("ws-12"),
    )
    register_replay_tools(registry, store)
    return case_file, registry


def _list_tools(registry: ToolRegistry) -> Any:
    server = create_server(registry)
    entry = server.get_request_handler("tools/list")
    assert entry is not None
    return anyio.run(entry.handler, None, None)


def _call_tool(
    registry: ToolRegistry,
    name: str,
    arguments: dict[str, Any] | None,
) -> CallToolResult:
    server = create_server(registry)
    entry = server.get_request_handler("tools/call")
    assert entry is not None
    params = CallToolRequestParams(name=name, arguments=arguments)
    return anyio.run(entry.handler, None, params)


def _text(result: CallToolResult) -> str:
    assert len(result.content) == 1
    content = result.content[0]
    assert type(content) is TextContent
    return content.text


def _failure_structured(result: CallToolResult) -> dict[str, Any]:
    assert result.is_error is True
    structured = result.structured_content
    assert type(structured) is dict
    assert set(structured) == {"status", "tool", "reason", "entry_hash"}
    return structured


def _stdio_params(case_path: Path, mode: str = "normal") -> StdioServerParameters:
    return StdioServerParameters(
        command=sys.executable,
        args=[str(FIXTURE_PATH)],
        cwd=str(WORKTREE),
        env={
            "G4L3BR34K_TEST_CASE": str(case_path),
            "G4L3BR34K_TEST_MODE": mode,
        },
    )


def _run_client(
    params: StdioServerParameters,
    scenario: Callable[[Client], Awaitable[None]],
) -> None:
    async def run() -> None:
        async with Client(params) as client:
            await scenario(client)

    anyio.run(run)


def _entries(case_path: Path) -> list[Entry]:
    return list(CaseFile.open(case_path).entries())


def _trace_path(case_path: Path) -> Path:
    return Path(str(case_path) + ".sql")


def test_list_tools_returns_exact_closed_schemas(
    tmp_path: Path,
    store: ReplayStore,
) -> None:
    _, registry = _make_registry(tmp_path, store)
    result = _list_tools(registry)

    assert [tool.name for tool in result.tools] == ["replay_coverage", "replay_query"]
    tools = {tool.name: tool for tool in result.tools}
    assert tools["replay_query"].input_schema == _query_schema()
    assert tools["replay_coverage"].input_schema == _coverage_schema()
    assert tools["replay_query"].description == registry.get("replay_query").description
    assert tools["replay_coverage"].description == registry.get("replay_coverage").description
    for tool in result.tools:
        assert tool.output_schema is None
        assert tool.annotations is None


def test_list_tools_contains_only_registered_specs(
    tmp_path: Path,
    store: ReplayStore,
) -> None:
    _, registry = _make_registry(tmp_path, store)
    registry.register(
        ToolSpec(
            name="synthetic_extra",
            version="1.0.0",
            risk=RiskLabel.READ,
            description="Synthetic extra tool",
            params=(),
            handler=_empty_handler,
        )
    )

    result = _list_tools(registry)

    assert [tool.name for tool in result.tools] == [
        "replay_coverage",
        "replay_query",
        "synthetic_extra",
    ]
    assert [tool.name for tool in result.tools] == [spec.name for spec in registry.specs()]
    tools = {tool.name: tool for tool in result.tools}
    assert tools["synthetic_extra"].input_schema == {
        "type": "object",
        "properties": {},
        "required": [],
        "additionalProperties": False,
    }
    assert all(tool.name not in {"hosts", "channels", "ingest", "close"} for tool in result.tools)


def test_tool_schemas_are_json_serialisable(
    tmp_path: Path,
    store: ReplayStore,
) -> None:
    _, registry = _make_registry(tmp_path, store)
    result = _list_tools(registry)
    schemas = [tool.input_schema for tool in result.tools]

    assert json.loads(json.dumps(schemas)) == schemas


def test_server_identity_uses_package_version(
    tmp_path: Path,
    store: ReplayStore,
) -> None:
    _, registry = _make_registry(tmp_path, store)

    server = create_server(registry)

    assert server.name == "g4l3br34k"
    assert server.version == __version__


def test_create_server_and_run_stdio_require_exact_registry() -> None:
    class RegistrySubclass(ToolRegistry):
        def __init__(self) -> None:
            pass

    for value in (object(), SimpleNamespace(), RegistrySubclass()):
        with pytest.raises(TypeError):
            create_server(value)
        with pytest.raises(TypeError):
            run_stdio(value)


def test_needs_approval_maps_status_without_running_the_tool(
    tmp_path: Path,
    store: ReplayStore,
) -> None:
    case_file, registry = _make_registry(tmp_path, store)
    calls: list[dict[str, Any]] = []

    def handler(arguments: Mapping[str, Any]) -> ToolResult:
        calls.append(dict(arguments))
        return ToolResult(data={}, record={})

    registry.register(
        ToolSpec(
            name="synthetic_external",
            version="1.0.0",
            risk=RiskLabel.EXTERNAL,
            description="Synthetic external tool",
            params=(),
            handler=handler,
        )
    )

    result = _call_tool(registry, "synthetic_external", {})

    assert result.is_error is True
    assert _text(result) == "tool call needs approval"
    structured = result.structured_content
    assert type(structured) is dict
    assert structured["status"] == "needs_approval"
    assert structured["tool"] == "synthetic_external"
    assert set(structured) == {"status", "tool", "reason", "entry_hash"}
    assert calls == []
    entries = _entries(case_file.path)
    assert [entry.kind for entry in entries] == ["case_opened", "tool_call"]
    assert entries[-1].data["decision"] == "ask"
    assert entries[-1].data["approved_by"] is None


def test_mcp_path_type_confusion_fails_closed(
    tmp_path: Path,
    store: ReplayStore,
) -> None:
    _, registry = _make_registry(tmp_path, store)
    trace: list[str] = []
    store._db.set_trace_callback(trace.append)
    query = _query_arguments()
    coverage = _coverage_arguments()
    cases: list[tuple[str, dict[str, Any] | None]] = [
        ("replay_query", {**query, f"{MARKER} extra": 1}),
        ("replay_query", {**query, "event_ids": f"{MARKER}-4624"}),
        ("replay_query", {**query, "event_ids": [True]}),
        ("replay_query", {**query, "event_ids": [1.0]}),
        ("replay_query", {**query, "event_ids": [f"{MARKER}-4624"]}),
        ("replay_query", {**query, "limit": True}),
        ("replay_query", {**query, "limit": 1.0}),
        ("replay_query", {**query, "limit": f"{MARKER}-100"}),
        ("replay_query", {**query, "start": "2026-01-01T00:00:00"}),
        ("replay_query", {**query, "limit": None}),
        ("replay_query", None),
        ("replay_coverage", {**coverage, f"{MARKER} extra": 1}),
        ("replay_coverage", {**coverage, "limit": 1}),
        (f"{MARKER}-unknown", {}),
    ]

    for name, arguments in cases:
        result = _call_tool(registry, name, arguments)
        structured = _failure_structured(result)
        assert structured["status"] == "rejected"
        assert _text(result) == "tool call rejected"
        assert MARKER not in repr(result)

    assert trace == []


def test_stdio_negotiates_modern_protocol_and_lists_tools(tmp_path: Path) -> None:
    case_path = tmp_path / "protocol.jsonl"

    async def scenario(client: Client) -> None:
        assert client.protocol_version == "2026-07-28"
        result = await client.list_tools()
        assert [tool.name for tool in result.tools] == ["replay_coverage", "replay_query"]
        tools = {tool.name: tool for tool in result.tools}
        assert tools["replay_query"].input_schema == _query_schema()
        assert tools["replay_coverage"].input_schema == _coverage_schema()

    _run_client(_stdio_params(case_path), scenario)


def test_stdio_replay_query_and_coverage(tmp_path: Path) -> None:
    case_path = tmp_path / "query.jsonl"

    async def scenario(client: Client) -> None:
        await client.list_tools()
        query = await client.call_tool("replay_query", _query_arguments())
        assert query.is_error is False
        assert _text(query) == "tool call completed"
        structured = query.structured_content
        assert type(structured) is dict
        assert set(structured) == {"status", "tool", "reason", "entry_hash", "data"}
        assert structured["status"] == "ok"
        assert structured["tool"] == "replay_query"
        assert structured["reason"] == "the tool call completed"
        assert type(structured["entry_hash"]) is str
        assert len(structured["entry_hash"]) == 64
        assert structured["data"] == {
            "events": _expected_events(),
            "truncated": False,
            "coverage": {"status": "covered", "events_in_window": 5, "gap_count": 0},
        }
        for event in structured["data"]["events"]:
            assert set(event) == {"event_ref", "timestamp", "event_id"}
        assert MARKER not in repr(query)
        assert "provider" not in repr(query)
        assert "source" not in repr(query)

        coverage = await client.call_tool("replay_coverage", _coverage_arguments())
        assert coverage.is_error is False
        assert _text(coverage) == "tool call completed"
        coverage_structured = coverage.structured_content
        assert type(coverage_structured) is dict
        assert set(coverage_structured) == {
            "status",
            "tool",
            "reason",
            "entry_hash",
            "data",
        }
        assert coverage_structured["status"] == "ok"
        assert coverage_structured["tool"] == "replay_coverage"
        assert coverage_structured["reason"] == "the tool call completed"
        assert coverage_structured["data"] == {
            "status": "covered",
            "events_in_window": 5,
            "gap_count": 0,
        }
        assert MARKER not in repr(coverage)

    _run_client(_stdio_params(case_path), scenario)


def test_stdio_empty_query_keeps_coverage(tmp_path: Path) -> None:
    case_path = tmp_path / "empty.jsonl"

    async def scenario(client: Client) -> None:
        await client.list_tools()
        result = await client.call_tool(
            "replay_query",
            {
                "host": "ws-12",
                "channel": "Security",
                "start": EMPTY_START,
                "end": EMPTY_END,
            },
        )
        assert result.is_error is False
        assert _text(result) == "tool call completed"
        structured = result.structured_content
        assert type(structured) is dict
        assert structured["status"] == "ok"
        assert structured["data"] == {
            "events": [],
            "truncated": False,
            "coverage": {"status": "partial", "events_in_window": 0, "gap_count": 0},
        }

    _run_client(_stdio_params(case_path), scenario)


def test_stdio_bad_arguments_fail_closed(tmp_path: Path) -> None:
    case_path = tmp_path / "bad-arguments.jsonl"
    query = _query_arguments()
    coverage = _coverage_arguments()
    cases: list[tuple[str, dict[str, Any] | None, str]] = [
        ("replay_query", {}, "rejected"),
        ("replay_query", None, "rejected"),
        ("replay_query", {**query, f"{MARKER} extra": 1}, "rejected"),
        ("replay_query", {**query, "event_ids": f"{MARKER}-4624"}, "rejected"),
        ("replay_query", {**query, "event_ids": [True]}, "rejected"),
        ("replay_query", {**query, "event_ids": [1.0]}, "rejected"),
        ("replay_query", {**query, "event_ids": [f"{MARKER}-4624"]}, "rejected"),
        ("replay_query", {**query, "limit": True}, "rejected"),
        ("replay_query", {**query, "limit": 1.0}, "rejected"),
        ("replay_query", {**query, "limit": f"{MARKER}-100"}, "rejected"),
        ("replay_query", {**query, "limit": None}, "rejected"),
        ("replay_query", {**query, "start": "2026-01-01T00:00:00"}, "rejected"),
        ("replay_coverage", {**coverage, f"{MARKER} extra": 1}, "rejected"),
        ("replay_coverage", {**coverage, "limit": 1}, "rejected"),
        (
            "replay_query",
            {
                **query,
                "start": "2026-01-01T02:00:00Z",
                "end": "2026-01-01T01:00:00Z",
            },
            "error",
        ),
    ]

    async def scenario(client: Client) -> None:
        await client.list_tools()
        for name, arguments, expected_status in cases:
            result = await client.call_tool(name, arguments)
            structured = _failure_structured(result)
            assert structured["status"] == expected_status
            assert _text(result) == (
                "tool call failed" if expected_status == "error" else "tool call rejected"
            )
            assert MARKER not in repr(result)
            assert "start must be before end" not in repr(result)
            assert "replay store is closed" not in repr(result)

    _run_client(_stdio_params(case_path), scenario)


def test_stdio_unknown_tool_is_rejected_without_echo(tmp_path: Path) -> None:
    case_path = tmp_path / "unknown-tool.jsonl"

    async def scenario(client: Client) -> None:
        await client.list_tools()
        unknown = "unknown_probe_tool"
        result = await client.call_tool(unknown, {})
        structured = _failure_structured(result)
        assert structured["status"] == "rejected"
        assert structured["reason"] == "unknown tool"
        assert structured["tool"] is None
        assert _text(result) == "tool call rejected"
        assert unknown not in repr(result)
        assert MARKER not in repr(result)

        marker_result = await client.call_tool(f"{MARKER}-unknown", {})
        marker_structured = _failure_structured(marker_result)
        assert marker_structured["status"] == "rejected"
        assert MARKER not in repr(marker_result)

    _run_client(_stdio_params(case_path), scenario)

    raw = case_path.read_bytes()
    assert b"unknown_probe_tool" not in raw
    assert MARKER.encode() not in raw

    entries = _entries(case_path)
    assert [entry.kind for entry in entries] == [
        "case_opened",
        "tool_call_rejected",
        "tool_call_rejected",
    ]
    assert all(entry.data["tool"] is None for entry in entries[1:])
    assert entries[1].data["reason"] == "unknown tool"
    second_reason = entries[2].data["reason"]
    assert type(second_reason) is str
    assert second_reason
    for entry in entries[1:]:
        assert "unknown_probe_tool" not in repr(entry)
        assert MARKER not in repr(entry)


def test_stdio_halted_denies_without_store_read(tmp_path: Path) -> None:
    case_path = tmp_path / "halted.jsonl"

    async def scenario(client: Client) -> None:
        await client.list_tools()
        for name, arguments in (
            ("replay_query", _query_arguments()),
            ("replay_coverage", _coverage_arguments()),
        ):
            result = await client.call_tool(name, arguments)
            structured = _failure_structured(result)
            assert structured["status"] == "denied"
            assert structured["reason"] == "the stop switch is on"
            assert _text(result) == "tool call denied"

    _run_client(_stdio_params(case_path, "halted"), scenario)

    entries = _entries(case_path)
    assert [entry.kind for entry in entries] == ["case_opened", "tool_call", "tool_call"]
    assert all(entry.data["decision"] == "deny" for entry in entries[1:])
    assert all(entry.data["approved_by"] is None for entry in entries[1:])
    assert all(entry.kind != "tool_result" for entry in entries)
    assert _trace_path(case_path).read_bytes() == b""
    assert MARKER.encode() not in case_path.read_bytes()


def test_stdio_closed_store_hides_exception(tmp_path: Path) -> None:
    case_path = tmp_path / "closed-store.jsonl"

    async def scenario(client: Client) -> None:
        await client.list_tools()
        for name, arguments in (
            ("replay_query", _query_arguments()),
            ("replay_coverage", _coverage_arguments()),
        ):
            result = await client.call_tool(name, arguments)
            structured = _failure_structured(result)
            assert structured["status"] == "error"
            assert structured["reason"] == "the tool call failed"
            assert _text(result) == "tool call failed"
            assert "replay store is closed" not in repr(result)
            assert MARKER not in repr(result)

    _run_client(_stdio_params(case_path, "closed-store"), scenario)

    raw = case_path.read_bytes()
    assert b"replay store is closed" not in raw
    assert MARKER.encode() not in raw
    entries = _entries(case_path)
    assert [entry.kind for entry in entries] == [
        "case_opened",
        "tool_call",
        "tool_result",
        "tool_call",
        "tool_result",
    ]
    for call_entry, result_entry in ((entries[1], entries[2]), (entries[3], entries[4])):
        assert call_entry.kind == "tool_call"
        assert result_entry.kind == "tool_result"
        assert result_entry.data["call"] == call_entry.hash
        assert result_entry.data["status"] == "error"
        assert result_entry.data["error"] == "RuntimeError"
        assert set(result_entry.data) == {"tool", "call", "status", "error"}
    assert _trace_path(case_path).read_bytes() == b""


def test_stdio_case_file_records_calls_and_rejections(tmp_path: Path) -> None:
    case_path = tmp_path / "recorded.jsonl"

    async def scenario(client: Client) -> None:
        await client.list_tools()
        assert (await client.call_tool("replay_query", _query_arguments())).is_error is False
        assert (await client.call_tool("replay_coverage", _coverage_arguments())).is_error is False
        rejected = await client.call_tool(
            "replay_query",
            {**_query_arguments(), f"{MARKER} extra": 1},
        )
        assert rejected.is_error is True

    _run_client(_stdio_params(case_path), scenario)

    entries = _entries(case_path)
    assert [entry.kind for entry in entries] == [
        "case_opened",
        "tool_call",
        "tool_result",
        "tool_call",
        "tool_result",
        "tool_call_rejected",
    ]
    query_call, query_result, coverage_call, coverage_result, rejected_entry = entries[1:]
    assert query_call.data["tool"] == "replay_query"
    assert query_call.data["decision"] == "allow"
    assert query_call.data["approved_by"] is None
    assert dict(query_call.data["arguments"]) == {
        "host": "ws-12",
        "channel": "Security",
        "start": "2026-01-01T00:00:00+00:00",
        "end": "2026-01-01T02:00:00+00:00",
        "event_ids": (4624, 4625),
        "limit": 10,
    }
    assert query_result.data["status"] == "ok"
    assert query_result.data["call"] == query_call.hash
    assert dict(query_result.data["record"]) == {
        "event_refs": tuple(event["event_ref"] for event in _expected_events()),
        "returned_count": 5,
        "events_in_window": 5,
        "gap_count": 0,
    }
    assert coverage_call.data["tool"] == "replay_coverage"
    assert coverage_call.data["decision"] == "allow"
    assert coverage_result.data["status"] == "ok"
    assert dict(coverage_result.data["record"]) == {
        "events_in_window": 5,
        "gap_count": 0,
    }
    assert rejected_entry.data == {
        "tool": "replay_query",
        "reason": "unknown argument name",
    }
    assert MARKER.encode() not in case_path.read_bytes()
