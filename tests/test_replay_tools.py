"""Tests for the read-only replay query tools (D14, D15)."""

from __future__ import annotations

import json
from collections.abc import Iterator, Mapping
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from g4l3br34k.core.casefile import CaseFile
from g4l3br34k.core.policy import AutonomyController, Scope
from g4l3br34k.core.tools import (
    CallOutcome,
    CallStatus,
    ParamType,
    ToolRegistry,
    ToolResult,
    ToolSpec,
)
from g4l3br34k.core.types import AutonomyLevel, RiskLabel
from g4l3br34k.replay import Coverage, Event, QueryResult, ReplayStore, make_event_ref
from g4l3br34k.tools import register_replay_tools

BASE = datetime(2026, 1, 1, tzinfo=UTC)
MARKER = "INJECT-MARKER-77"


class IntSubclass(int):
    """An integer subclass that must not pass exact int validation."""


def dt(*, hours: int = 0, minutes: int = 0, seconds: int = 0) -> datetime:
    """Return an aware UTC datetime relative to BASE."""
    return BASE + timedelta(hours=hours, minutes=minutes, seconds=seconds)


def iso(moment: datetime) -> str:
    """Return an ISO 8601 string for a datetime."""
    return moment.isoformat()


def _timestamp_us(moment: datetime) -> int:
    delta = moment.astimezone(UTC) - datetime(1970, 1, 1, tzinfo=UTC)
    return (delta.days * 86_400 + delta.seconds) * 1_000_000 + delta.microseconds


EPOCH = datetime(1970, 1, 1, tzinfo=UTC)


def _insert_raw_event(
    store: ReplayStore,
    *,
    event_ref: object,
    timestamp_us: object,
    event_id: object,
    record_id: int = 1,
    host: str = "ws-12",
    channel: str = "Security",
    source: str = "synthetic",
    fields_json: str = "{}",
) -> None:
    store._db.execute(
        """
        INSERT INTO events (
            event_ref, timestamp_us, host, channel, provider,
            event_id, record_id, source, fields_json
        ) VALUES (
            :event_ref, :timestamp_us, :host, :channel, :provider,
            :event_id, :record_id, :source, :fields_json
        )
        """,
        {
            "event_ref": event_ref,
            "timestamp_us": timestamp_us,
            "host": host,
            "channel": channel,
            "provider": "synthetic-provider",
            "event_id": event_id,
            "record_id": record_id,
            "source": source,
            "fields_json": fields_json,
        },
    )
    store._db.commit()


def make_event(**overrides: Any) -> dict[str, Any]:
    """Build one valid normalised event, with optional field overrides."""
    event: dict[str, Any] = {
        "timestamp": iso(BASE),
        "host": "WS-12",
        "channel": "Security",
        "provider": "Microsoft-Windows-Security-Auditing",
        "event_id": 4624,
        "record_id": 1,
        "source": "synthetic",
        "fields": {},
    }
    event.update(overrides)
    return event


def _handler(arguments: Mapping[str, Any]) -> ToolResult:
    return ToolResult(data={}, record={})


@pytest.fixture
def store() -> Iterator[ReplayStore]:
    """Yield a fresh in-memory store that is closed afterwards."""
    with ReplayStore() as replay_store:
        yield replay_store


def _registry(
    tmp_path: Path,
    filename: str,
    *,
    level: AutonomyLevel = AutonomyLevel.OBSERVE,
    halted: bool = False,
) -> tuple[CaseFile, ToolRegistry]:
    case_file = CaseFile.create(tmp_path / filename, "case-1")
    controller = AutonomyController(level)
    if halted:
        controller.halt("incident")
    registry = ToolRegistry(
        case_file=case_file,
        controller=controller,
        scope=Scope.of("ws-12"),
    )
    return case_file, registry


def _setup(
    tmp_path: Path,
    store: ReplayStore,
    *,
    filename: str = "case.jsonl",
    level: AutonomyLevel = AutonomyLevel.OBSERVE,
    halted: bool = False,
) -> tuple[CaseFile, ToolRegistry]:
    case_file, registry = _registry(tmp_path, filename, level=level, halted=halted)
    register_replay_tools(registry, store)
    return case_file, registry


def _arguments_for(tool: str) -> dict[str, Any]:
    arguments: dict[str, Any] = {
        "host": "ws-12",
        "channel": "Security",
        "start": dt(),
        "end": dt(hours=1),
    }
    if tool == "replay_query":
        arguments["event_ids"] = [4624]
        arguments["limit"] = 10
    return arguments


def _assert_rejected(
    case_file: CaseFile,
    registry: ToolRegistry,
    tool: str,
    arguments: object,
    *,
    marker: str | None = None,
) -> CallOutcome:
    before = len(list(case_file.entries()))
    outcome = registry.call(tool, arguments)
    entries = list(case_file.entries())

    assert outcome.status is CallStatus.REJECTED
    assert outcome.tool == tool
    assert outcome.data is None
    assert outcome.reason
    assert outcome.entry_hash == entries[-1].hash
    assert len(entries) == before + 1
    assert entries[-1].kind == "tool_call_rejected"
    assert entries[-1].data["tool"] == tool
    assert all(entry.kind != "tool_result" for entry in entries)
    if marker is not None:
        assert marker not in repr(outcome)
        for entry in entries:
            assert marker not in repr(entry.data)
    return outcome


def _assert_error(
    case_file: CaseFile,
    outcome: CallOutcome,
    expected_error: str,
) -> None:
    entries = list(case_file.entries())

    assert outcome.status is CallStatus.ERROR
    assert outcome.data is None
    assert outcome.reason == "the tool call failed"
    assert outcome.entry_hash == entries[-1].hash
    assert [entry.kind for entry in entries[-2:]] == ["tool_call", "tool_result"]
    call_entry, result_entry = entries[-2:]
    assert outcome.tool == call_entry.data["tool"]
    assert result_entry.data["tool"] == outcome.tool
    assert result_entry.data["status"] == "error"
    assert result_entry.data["error"] == expected_error
    assert result_entry.data["call"] == call_entry.hash
    assert "record" not in result_entry.data


def _valid_event(**overrides: Any) -> Event:
    values: dict[str, Any] = {
        "event_ref": make_event_ref("synthetic", "ws-12", "Security", 1),
        "timestamp": dt(),
        "host": "ws-12",
        "channel": "Security",
        "provider": "synthetic-provider",
        "event_id": 4624,
        "record_id": 1,
        "source": "synthetic",
        "fields": {},
    }
    values.update(overrides)
    return Event(**values)


def _valid_coverage(**overrides: Any) -> Coverage:
    values: dict[str, Any] = {
        "host": "ws-12",
        "channel": "Security",
        "start": dt(),
        "end": dt(hours=1),
        "status": "covered",
        "observed_start": dt(),
        "observed_end": dt(minutes=30),
        "events_in_window": 1,
        "gaps": (),
    }
    values.update(overrides)
    return Coverage(**values)


def test_registration_lists_two_read_specs_at_contract_version(tmp_path: Path) -> None:
    store = ReplayStore()
    try:
        _, registry = _registry(tmp_path, "case.jsonl")
        register_replay_tools(registry, store)

        assert [spec.name for spec in registry.specs()] == [
            "replay_coverage",
            "replay_query",
        ]
        for spec in registry.specs():
            assert spec.version == "1.0.0"
            assert spec.risk is RiskLabel.READ
            assert spec.undo is None
            assert spec.target_param is None
            assert spec.description

        query = registry.get("replay_query")
        assert [param.name for param in query.params] == [
            "host",
            "channel",
            "start",
            "end",
            "event_ids",
            "limit",
        ]
        query_params = {param.name: param for param in query.params}
        assert query_params["host"].type is ParamType.STRING
        assert query_params["host"].required is True
        assert query_params["host"].max_length == 253
        assert query_params["channel"].type is ParamType.STRING
        assert query_params["channel"].required is True
        assert query_params["channel"].max_length == 256
        assert query_params["start"].type is ParamType.DATETIME
        assert query_params["start"].required is True
        assert query_params["end"].type is ParamType.DATETIME
        assert query_params["end"].required is True
        assert query_params["event_ids"].type is ParamType.INTEGER_LIST
        assert query_params["event_ids"].required is False
        assert query_params["event_ids"].min_value == 0
        assert query_params["event_ids"].max_value == 65535
        assert query_params["event_ids"].max_items == 100
        assert query_params["limit"].type is ParamType.INTEGER
        assert query_params["limit"].required is False
        assert query_params["limit"].min_value == 1
        assert query_params["limit"].max_value == 1000

        coverage = registry.get("replay_coverage")
        assert [param.name for param in coverage.params] == [
            "host",
            "channel",
            "start",
            "end",
        ]
        coverage_params = {param.name: param for param in coverage.params}
        assert coverage_params["host"].max_length == 253
        assert coverage_params["channel"].max_length == 256
        assert coverage_params["start"].type is ParamType.DATETIME
        assert coverage_params["end"].type is ParamType.DATETIME
    finally:
        store.close()


def test_registration_rejects_wrong_wiring_types(tmp_path: Path) -> None:
    class RegistrySubclass(ToolRegistry):
        def __init__(self) -> None:
            pass

    class StoreSubclass(ReplayStore):
        def __init__(self) -> None:
            pass

    store = ReplayStore()
    try:
        _, registry = _registry(tmp_path, "case.jsonl")
        for bad_registry in (object(), SimpleNamespace(), RegistrySubclass()):
            with pytest.raises(TypeError):
                register_replay_tools(bad_registry, store)  # type: ignore[arg-type]
        assert registry.specs() == ()

        for bad_store in (object(), SimpleNamespace(), StoreSubclass()):
            with pytest.raises(TypeError):
                register_replay_tools(registry, bad_store)  # type: ignore[arg-type]
        assert registry.specs() == ()
    finally:
        store.close()


def test_registration_does_not_touch_the_store(tmp_path: Path) -> None:
    store = ReplayStore()
    trace: list[str] = []
    try:
        store._db.set_trace_callback(trace.append)
        _, registry = _registry(tmp_path, "case.jsonl")
        register_replay_tools(registry, store)
        assert trace == []
        assert store.hosts() == []
    finally:
        store.close()


@pytest.mark.parametrize("collision", ["replay_query", "replay_coverage"])
def test_collision_leaves_the_registry_unchanged(
    tmp_path: Path,
    store: ReplayStore,
    collision: str,
) -> None:
    _, registry = _registry(tmp_path, f"{collision}.jsonl")
    existing = ToolSpec(
        name=collision,
        version="9.9.9",
        risk=RiskLabel.READ,
        description="Existing tool",
        params=(),
        handler=_handler,
    )
    registry.register(existing)
    before = registry.specs()

    with pytest.raises(ValueError):
        register_replay_tools(registry, store)

    assert registry.specs() == before
    assert registry.get(collision) is existing
    assert [spec.name for spec in registry.specs()] == [collision]


def test_query_filters_records_and_keeps_log_text_out(
    tmp_path: Path,
    store: ReplayStore,
) -> None:
    source = f"{MARKER}-source"
    assert (
        store.ingest(
            [
                make_event(
                    record_id=1,
                    timestamp=iso(dt()),
                    event_id=4624,
                    provider=f"{MARKER}-provider",
                    source=source,
                    fields={"note": f"{MARKER}-field"},
                ),
                make_event(record_id=2, timestamp=iso(dt(hours=1)), event_id=4624),
                make_event(record_id=3, timestamp=iso(dt(minutes=30)), event_id=4625),
                make_event(record_id=4, timestamp=iso(dt(minutes=25)), event_id=9999),
                make_event(
                    record_id=5,
                    timestamp=iso(dt(minutes=15)),
                    host="SRV-01",
                    event_id=4624,
                ),
                make_event(
                    record_id=6,
                    timestamp=iso(dt(minutes=20)),
                    channel="System",
                    event_id=4624,
                ),
                make_event(record_id=7, timestamp=iso(dt(seconds=-1)), event_id=4624),
            ]
        )
        == 7
    )
    case_file, registry = _setup(tmp_path, store)
    outcome = registry.call(
        "replay_query",
        {
            "host": " WS-12 ",
            "channel": "Security",
            "start": "2026-01-01T02:00:00+02:00",
            "end": "2026-01-01T03:00:00+02:00",
            "event_ids": [4624, 4625],
        },
    )

    assert outcome.status is CallStatus.OK
    assert outcome.tool == "replay_query"
    ref1 = make_event_ref(source, "WS-12", "Security", 1)
    ref3 = make_event_ref("synthetic", "WS-12", "Security", 3)
    assert dict(outcome.data) == {
        "events": [
            {
                "event_ref": ref1,
                "timestamp": "2026-01-01T00:00:00+00:00",
                "event_id": 4624,
            },
            {
                "event_ref": ref3,
                "timestamp": "2026-01-01T00:30:00+00:00",
                "event_id": 4625,
            },
        ],
        "truncated": False,
        "coverage": {
            "status": "covered",
            "events_in_window": 3,
            "gap_count": 0,
        },
    }
    assert set(outcome.data) == {"events", "truncated", "coverage"}
    assert set(outcome.data["coverage"]) == {
        "status",
        "events_in_window",
        "gap_count",
    }
    for event in outcome.data["events"]:
        assert set(event) == {"event_ref", "timestamp", "event_id"}

    entries = list(case_file.entries())
    assert [entry.kind for entry in entries] == [
        "case_opened",
        "tool_call",
        "tool_result",
    ]
    call_entry, result_entry = entries[1:]
    assert call_entry.data["decision"] == "allow"
    assert call_entry.data["approved_by"] is None
    assert dict(call_entry.data["arguments"]) == {
        "host": "WS-12",
        "channel": "Security",
        "start": "2026-01-01T00:00:00+00:00",
        "end": "2026-01-01T01:00:00+00:00",
        "event_ids": (4624, 4625),
    }
    assert result_entry.data["call"] == call_entry.hash
    assert outcome.entry_hash == result_entry.hash
    assert set(result_entry.data["record"]) == {
        "event_refs",
        "returned_count",
        "events_in_window",
        "gap_count",
    }
    assert dict(result_entry.data["record"]) == {
        "event_refs": (ref1, ref3),
        "returned_count": 2,
        "events_in_window": 3,
        "gap_count": 0,
    }
    assert all(entry.kind != "undo_step" for entry in entries)

    assert MARKER not in repr(outcome.data)
    assert MARKER not in repr(result_entry.data)
    assert MARKER.encode() not in case_file.path.read_bytes()


def test_truncation_limits_and_largest_recordable_result(
    tmp_path: Path,
    store: ReplayStore,
) -> None:
    events = [
        make_event(
            record_id=index + 1,
            timestamp=iso(dt(seconds=index)),
            event_id=4624 if index < 1000 else 4625,
        )
        for index in range(1001)
    ]
    assert store.ingest(events) == 1001
    case_file, registry = _setup(tmp_path, store)
    base: dict[str, Any] = {
        "host": "ws-12",
        "channel": "Security",
        "start": dt(),
        "end": dt(seconds=2000),
    }

    default = registry.call("replay_query", dict(base))
    assert default.status is CallStatus.OK
    assert len(default.data["events"]) == 100
    assert default.data["truncated"] is True
    assert default.data["coverage"]["events_in_window"] == 1001

    one = registry.call("replay_query", {**base, "limit": 1})
    assert one.status is CallStatus.OK
    assert len(one.data["events"]) == 1
    assert one.data["truncated"] is True
    assert one.data["coverage"]["events_in_window"] == 1001

    maximum = registry.call("replay_query", {**base, "limit": 1000})
    assert maximum.status is CallStatus.OK
    assert len(maximum.data["events"]) == 1000
    assert maximum.data["truncated"] is True
    assert maximum.data["coverage"]["events_in_window"] == 1001

    exact = registry.call(
        "replay_query",
        {**base, "event_ids": [4624], "limit": 1000},
    )
    assert exact.status is CallStatus.OK
    assert len(exact.data["events"]) == 1000
    assert exact.data["truncated"] is False
    assert exact.data["coverage"]["events_in_window"] == 1001
    record = list(case_file.entries())[-1].data["record"]
    assert set(record) == {
        "event_refs",
        "returned_count",
        "events_in_window",
        "gap_count",
    }
    assert record["returned_count"] == 1000
    assert len(record["event_refs"]) == 1000
    assert record["events_in_window"] == 1001
    assert record["gap_count"] == 0


def test_coverage_statuses_and_empty_results_through_both_adapters(
    tmp_path: Path,
    store: ReplayStore,
) -> None:
    covered = [
        make_event(
            record_id=index + 1,
            host="covered-host",
            timestamp=iso(dt(minutes=minutes)),
        )
        for index, minutes in enumerate((0, 30, 60, 90, 119))
    ]
    partial = [
        make_event(record_id=10, host="partial-host", timestamp=iso(dt(minutes=10))),
        make_event(record_id=11, host="partial-host", timestamp=iso(dt(minutes=90))),
    ]
    assert store.ingest([*covered, *partial]) == 7
    case_file, registry = _setup(tmp_path, store)
    window = {"channel": "Security", "start": dt(), "end": dt(hours=2)}

    cases = [
        ("covered-host", "covered", 5, 0, [65000], 0),
        ("partial-host", "partial", 2, 1, None, 2),
        ("missing-host", "none", 0, 1, None, 0),
    ]
    for host, status, events_in_window, gap_count, event_ids, returned in cases:
        coverage_outcome = registry.call(
            "replay_coverage",
            {"host": host, **window},
        )
        assert coverage_outcome.status is CallStatus.OK
        assert set(coverage_outcome.data) == {
            "status",
            "events_in_window",
            "gap_count",
        }
        assert dict(coverage_outcome.data) == {
            "status": status,
            "events_in_window": events_in_window,
            "gap_count": gap_count,
        }
        coverage_record = list(case_file.entries())[-1].data["record"]
        assert set(coverage_record) == {"events_in_window", "gap_count"}
        assert dict(coverage_record) == {
            "events_in_window": events_in_window,
            "gap_count": gap_count,
        }

        query_arguments = {"host": host, **window}
        if event_ids is not None:
            query_arguments["event_ids"] = event_ids
        query_outcome = registry.call("replay_query", query_arguments)
        assert query_outcome.status is CallStatus.OK
        assert set(query_outcome.data) == {"events", "truncated", "coverage"}
        assert query_outcome.data["truncated"] is False
        assert query_outcome.data["coverage"] == coverage_outcome.data
        assert len(query_outcome.data["events"]) == returned
        if returned == 0:
            assert query_outcome.data["events"] == []
        for event in query_outcome.data["events"]:
            assert set(event) == {"event_ref", "timestamp", "event_id"}

        query_record = list(case_file.entries())[-1].data["record"]
        assert set(query_record) == {
            "event_refs",
            "returned_count",
            "events_in_window",
            "gap_count",
        }
        assert dict(query_record) == {
            "event_refs": tuple(event["event_ref"] for event in query_outcome.data["events"]),
            "returned_count": returned,
            "events_in_window": events_in_window,
            "gap_count": gap_count,
        }


@pytest.mark.parametrize("tool", ["replay_query", "replay_coverage"])
@pytest.mark.parametrize("missing", ["host", "channel", "start", "end"])
def test_missing_required_argument_is_rejected(
    tmp_path: Path,
    store: ReplayStore,
    tool: str,
    missing: str,
) -> None:
    case_file, registry = _setup(tmp_path, store, filename=f"{tool}-{missing}.jsonl")
    trace: list[str] = []
    store._db.set_trace_callback(trace.append)
    arguments = _arguments_for(tool)
    del arguments[missing]
    _assert_rejected(case_file, registry, tool, arguments)
    assert trace == []


def _bad_argument_cases(tool: str, marker: str) -> list[object]:
    arguments = _arguments_for(tool)
    cases: list[object] = []

    def add(key: str, value: object) -> None:
        current = dict(arguments)
        current[key] = value
        cases.append(current)

    for key in arguments:
        add(key, None)
    cases.append({**arguments, "extra": 1})
    cases.append({**arguments, 1: "x"})
    cases.append({**arguments, f"{marker} unknown": 1})

    for value in ("", "   ", "h" * 254, f"bad\n{marker}", 7, ["ws-12"], b"ws-12"):
        add("host", value)
    for value in ("", "   ", "c" * 257, f"bad\n{marker}", 7, {"channel": "Security"}):
        add("channel", value)
    for key in ("start", "end"):
        for value in (
            "not-a-date",
            "2026-01-01T00:00:00",
            datetime(2026, 1, 1),
            7,
            b"2026-01-01T00:00:00Z",
            [dt()],
        ):
            add(key, value)

    if tool == "replay_query":
        for value in (
            "4624",
            b"4624",
            {"0": 4624},
            set(),
            [],
            list(range(101)),
            [True],
            [1.0],
            ["4624"],
            [IntSubclass(4624)],
            [None],
            [-1],
            [65536],
            [4624, 65536],
        ):
            add("event_ids", value)
        for value in (True, 1.0, "100", IntSubclass(100), 0, 1001, -1):
            add("limit", value)
    return cases


@pytest.mark.parametrize("tool", ["replay_query", "replay_coverage"])
def test_bad_arguments_are_rejected_without_store_access(
    tmp_path: Path,
    store: ReplayStore,
    tool: str,
) -> None:
    assert store.ingest([make_event()]) == 1
    case_file, registry = _setup(tmp_path, store, filename=f"{tool}.jsonl")
    trace: list[str] = []
    store._db.set_trace_callback(trace.append)

    for arguments in _bad_argument_cases(tool, MARKER):
        _assert_rejected(case_file, registry, tool, arguments, marker=MARKER)

    assert trace == []
    entries = list(case_file.entries())
    assert entries[0].kind == "case_opened"
    assert {entry.kind for entry in entries[1:]} == {"tool_call_rejected"}


@pytest.mark.parametrize("tool", ["replay_query", "replay_coverage"])
@pytest.mark.parametrize(
    ("start", "end"),
    [(dt(), dt()), (dt(hours=2), dt(hours=1))],
)
def test_equal_or_reversed_window_is_an_error_without_store_access(
    tmp_path: Path,
    store: ReplayStore,
    tool: str,
    start: datetime,
    end: datetime,
) -> None:
    assert store.ingest([make_event()]) == 1
    case_file, registry = _setup(
        tmp_path,
        store,
        filename=f"{tool}-{start.hour}-{end.hour}.jsonl",
    )
    trace: list[str] = []
    store._db.set_trace_callback(trace.append)

    outcome = registry.call(
        tool,
        {"host": "ws-12", "channel": "Security", "start": start, "end": end},
    )

    _assert_error(case_file, outcome, "ValueError")
    assert trace == []


@pytest.mark.parametrize("tool", ["replay_query", "replay_coverage"])
def test_closed_store_is_an_error(
    tmp_path: Path,
    tool: str,
) -> None:
    store = ReplayStore()
    assert store.ingest([make_event()]) == 1
    store.close()
    case_file, registry = _setup(tmp_path, store, filename=f"closed-{tool}.jsonl")

    outcome = registry.call(tool, _arguments_for(tool))

    _assert_error(case_file, outcome, "RuntimeError")


def test_query_without_coverage_is_an_error(
    tmp_path: Path,
    store: ReplayStore,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    case_file, registry = _setup(tmp_path, store)
    missing = QueryResult(events=(), truncated=False, coverage=None)
    monkeypatch.setattr(store, "query", lambda **kwargs: missing)

    outcome = registry.call("replay_query", _arguments_for("replay_query"))

    _assert_error(case_file, outcome, "RuntimeError")


@pytest.mark.parametrize(
    ("overrides", "expected_error"),
    [
        ({"event_ref": MARKER}, "ValueError"),
        ({"event_ref": "evt:0123456789ABCDEF"}, "ValueError"),
        ({"event_ref": "evt:short"}, "ValueError"),
        ({"event_ref": 7}, "ValueError"),
        ({"event_id": True}, "ValueError"),
        ({"event_id": -1}, "ValueError"),
        ({"event_id": 65536}, "ValueError"),
        ({"event_id": 4624.0}, "ValueError"),
        ({"event_id": "4624"}, "ValueError"),
        ({"event_id": IntSubclass(4624)}, "ValueError"),
        ({"timestamp": "not-a-datetime"}, "TypeError"),
        ({"timestamp": datetime(2026, 1, 1)}, "ValueError"),
    ],
)
def test_malformed_projected_rows_are_errors(
    tmp_path: Path,
    store: ReplayStore,
    monkeypatch: pytest.MonkeyPatch,
    overrides: dict[str, Any],
    expected_error: str,
) -> None:
    case_file, registry = _setup(tmp_path, store)
    bad_event = _valid_event(**overrides)
    result = QueryResult(
        events=(bad_event,),
        truncated=False,
        coverage=_valid_coverage(),
    )
    monkeypatch.setattr(store, "query", lambda **kwargs: result)

    outcome = registry.call("replay_query", _arguments_for("replay_query"))

    _assert_error(case_file, outcome, expected_error)
    for entry in case_file.entries():
        assert MARKER not in repr(entry.data)


def test_projected_row_must_be_an_exact_event(
    tmp_path: Path,
    store: ReplayStore,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    case_file, registry = _setup(tmp_path, store)
    duck = SimpleNamespace(
        event_ref=make_event_ref("synthetic", "ws-12", "Security", 1),
        timestamp=dt(),
        event_id=4624,
    )
    result = QueryResult(
        events=(duck,),  # type: ignore[arg-type]
        truncated=False,
        coverage=_valid_coverage(),
    )
    monkeypatch.setattr(store, "query", lambda **kwargs: result)

    outcome = registry.call("replay_query", _arguments_for("replay_query"))

    _assert_error(case_file, outcome, "TypeError")


@pytest.mark.parametrize("tool", ["replay_query", "replay_coverage"])
@pytest.mark.parametrize(
    ("overrides", "expected_error"),
    [
        ({"status": "unknown"}, "ValueError"),
        ({"status": "COVERED"}, "ValueError"),
        ({"events_in_window": True}, "ValueError"),
        ({"events_in_window": -1}, "ValueError"),
        ({"events_in_window": 1.0}, "ValueError"),
        ({"events_in_window": IntSubclass(1)}, "ValueError"),
        ({"gaps": []}, "TypeError"),
    ],
)
def test_malformed_coverage_is_an_error(
    tmp_path: Path,
    store: ReplayStore,
    monkeypatch: pytest.MonkeyPatch,
    tool: str,
    overrides: dict[str, Any],
    expected_error: str,
) -> None:
    case_file, registry = _setup(tmp_path, store, filename=f"{tool}-coverage.jsonl")
    bad_coverage = _valid_coverage(**overrides)
    if tool == "replay_query":
        result = QueryResult(
            events=(),
            truncated=False,
            coverage=bad_coverage,
        )
        monkeypatch.setattr(store, "query", lambda **kwargs: result)
    else:
        monkeypatch.setattr(store, "coverage", lambda **kwargs: bad_coverage)

    outcome = registry.call(tool, _arguments_for(tool))

    _assert_error(case_file, outcome, expected_error)


def test_wrong_coverage_type_is_an_error(
    tmp_path: Path,
    store: ReplayStore,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    case_file, registry = _setup(tmp_path, store)
    duck = SimpleNamespace(
        status="covered",
        events_in_window=1,
        gaps=(),
    )
    monkeypatch.setattr(store, "coverage", lambda **kwargs: duck)

    outcome = registry.call("replay_coverage", _arguments_for("replay_coverage"))

    _assert_error(case_file, outcome, "TypeError")


def test_stop_switch_denies_both_tools_without_store_access(
    tmp_path: Path,
    store: ReplayStore,
) -> None:
    assert type(store) is ReplayStore
    assert store.ingest([make_event()]) == 1
    case_file, registry = _setup(tmp_path, store, halted=True)
    trace: list[str] = []
    store._db.set_trace_callback(trace.append)

    outcomes = [
        registry.call("replay_query", _arguments_for("replay_query")),
        registry.call("replay_coverage", _arguments_for("replay_coverage")),
    ]

    assert trace == []
    entries = list(case_file.entries())
    assert [entry.kind for entry in entries] == [
        "case_opened",
        "tool_call",
        "tool_call",
    ]
    call_entries = entries[1:]
    for outcome, call_entry in zip(outcomes, call_entries, strict=True):
        assert outcome.status is CallStatus.DENIED
        assert outcome.data is None
        assert outcome.reason == "the stop switch is on"
        assert outcome.entry_hash == call_entry.hash
        assert call_entry.data["decision"] == "deny"
        assert call_entry.data["approved_by"] is None
    assert all(entry.kind != "tool_result" for entry in entries)
    assert all(entry.kind != "undo_step" for entry in entries)


def test_empty_window_in_a_known_stream_is_partial_through_both_adapters(
    tmp_path: Path,
    store: ReplayStore,
) -> None:
    assert (
        store.ingest(
            [
                make_event(record_id=1, timestamp=iso(dt())),
                make_event(record_id=2, timestamp=iso(dt(hours=6))),
            ]
        )
        == 2
    )
    _, registry = _setup(tmp_path, store)
    arguments = {
        "host": "ws-12",
        "channel": "Security",
        "start": dt(hours=3),
        "end": dt(hours=3, minutes=30),
    }

    coverage_outcome = registry.call("replay_coverage", arguments)
    assert coverage_outcome.status is CallStatus.OK
    assert dict(coverage_outcome.data) == {
        "status": "partial",
        "events_in_window": 0,
        "gap_count": 0,
    }

    query_outcome = registry.call("replay_query", arguments)
    assert query_outcome.status is CallStatus.OK
    assert query_outcome.data["events"] == []
    assert query_outcome.data["truncated"] is False
    assert query_outcome.data["coverage"] == coverage_outcome.data


@pytest.mark.parametrize("tool", ["replay_query", "replay_coverage"])
def test_datetime_min_window_is_covered_through_both_adapters(
    tmp_path: Path,
    store: ReplayStore,
    tool: str,
) -> None:
    start = datetime.min.replace(tzinfo=UTC)
    end = start + timedelta(minutes=1)
    assert store.ingest([make_event(record_id=1, timestamp=iso(start))]) == 1
    _, registry = _setup(tmp_path, store, filename=f"datetime-min-{tool}.jsonl")

    outcome = registry.call(
        tool,
        {
            "host": "ws-12",
            "channel": "Security",
            "start": start,
            "end": end,
        },
    )

    assert outcome.status is CallStatus.OK
    coverage = outcome.data["coverage"] if tool == "replay_query" else outcome.data
    assert dict(coverage) == {
        "status": "covered",
        "events_in_window": 1,
        "gap_count": 0,
    }
    if tool == "replay_query":
        assert len(outcome.data["events"]) == 1


def test_query_result_must_be_an_exact_query_result(
    tmp_path: Path,
    store: ReplayStore,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    case_file, registry = _setup(tmp_path, store)
    duck = SimpleNamespace(
        events=(),
        truncated=False,
        coverage=_valid_coverage(),
    )
    monkeypatch.setattr(store, "query", lambda **kwargs: duck)

    outcome = registry.call("replay_query", _arguments_for("replay_query"))

    _assert_error(case_file, outcome, "TypeError")


def test_query_events_must_be_an_exact_tuple(
    tmp_path: Path,
    store: ReplayStore,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    case_file, registry = _setup(tmp_path, store)
    result = QueryResult(
        events=[_valid_event()],  # type: ignore[arg-type]
        truncated=False,
        coverage=_valid_coverage(),
    )
    monkeypatch.setattr(store, "query", lambda **kwargs: result)

    outcome = registry.call("replay_query", _arguments_for("replay_query"))

    _assert_error(case_file, outcome, "TypeError")


def test_query_truncated_must_be_an_exact_bool(
    tmp_path: Path,
    store: ReplayStore,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    case_file, registry = _setup(tmp_path, store)
    result = QueryResult(
        events=(),
        truncated=1,  # type: ignore[arg-type]
        coverage=_valid_coverage(),
    )
    monkeypatch.setattr(store, "query", lambda **kwargs: result)

    outcome = registry.call("replay_query", _arguments_for("replay_query"))

    _assert_error(case_file, outcome, "TypeError")


@pytest.mark.parametrize("tool", ["replay_query", "replay_coverage"])
def test_coverage_gap_item_must_be_an_exact_gap(
    tmp_path: Path,
    store: ReplayStore,
    monkeypatch: pytest.MonkeyPatch,
    tool: str,
) -> None:
    case_file, registry = _setup(tmp_path, store, filename=f"{tool}-gap.jsonl")
    bad_coverage = _valid_coverage(
        gaps=(SimpleNamespace(start=dt(), end=dt(minutes=30)),),
    )
    if tool == "replay_query":
        result = QueryResult(
            events=(),
            truncated=False,
            coverage=bad_coverage,
        )
        monkeypatch.setattr(store, "query", lambda **kwargs: result)
    else:
        monkeypatch.setattr(store, "coverage", lambda **kwargs: bad_coverage)

    outcome = registry.call(tool, _arguments_for(tool))

    _assert_error(case_file, outcome, "TypeError")


@pytest.mark.parametrize(
    ("column", "value"),
    [
        ("event_ref", f"evt:{MARKER}"),
        ("event_id", MARKER),
    ],
)
def test_prebuilt_sqlite_malformed_row_is_an_error_without_marker_leak(
    tmp_path: Path,
    column: str,
    value: object,
) -> None:
    store = ReplayStore(tmp_path / "prebuilt.sqlite3")
    try:
        row: dict[str, Any] = {
            "event_ref": make_event_ref("synthetic", "ws-12", "Security", 1),
            "timestamp_us": _timestamp_us(dt()),
            "host": "ws-12",
            "channel": "Security",
            "provider": f"{MARKER}-provider",
            "event_id": 4624,
            "record_id": 1,
            "source": f"{MARKER}-source",
            "fields_json": json.dumps({"note": f"{MARKER}-field"}),
        }
        row[column] = value
        store._db.execute(
            """
            INSERT INTO events (
                event_ref, timestamp_us, host, channel, provider,
                event_id, record_id, source, fields_json
            ) VALUES (
                :event_ref, :timestamp_us, :host, :channel, :provider,
                :event_id, :record_id, :source, :fields_json
            )
            """,
            row,
        )
        store._db.commit()
        case_file, registry = _setup(
            tmp_path,
            store,
            filename=f"prebuilt-{column}.jsonl",
        )

        outcome = registry.call(
            "replay_query",
            {
                "host": "ws-12",
                "channel": "Security",
                "start": dt(),
                "end": dt(hours=1),
            },
        )

        _assert_error(case_file, outcome, "ValueError")
        assert outcome.data is None
        assert MARKER not in repr(outcome)
        for entry in case_file.entries():
            assert MARKER not in repr(entry.data)
        assert MARKER.encode() not in case_file.path.read_bytes()
    finally:
        store.close()


@pytest.mark.parametrize("tool", ["replay_query", "replay_coverage"])
@pytest.mark.parametrize(
    "timestamp_us",
    [999999.75, 0.25],
    ids=["rounds-to-exclusive-end", "rounds-to-start"],
)
def test_fractional_stored_timestamp_is_an_error(
    tmp_path: Path,
    tool: str,
    timestamp_us: float,
) -> None:
    store = ReplayStore(tmp_path / f"fractional-{tool}-{timestamp_us}.sqlite3")
    try:
        _insert_raw_event(
            store,
            event_ref=make_event_ref("synthetic", "ws-12", "Security", 1),
            timestamp_us=timestamp_us,
            event_id=4624,
        )
        case_file, registry = _setup(
            tmp_path,
            store,
            filename=f"fractional-{tool}-{timestamp_us}.jsonl",
        )

        outcome = registry.call(
            tool,
            {
                "host": "ws-12",
                "channel": "Security",
                "start": EPOCH,
                "end": EPOCH + timedelta(seconds=1),
            },
        )

        _assert_error(case_file, outcome, "TypeError")
        assert outcome.data is None
    finally:
        store.close()


@pytest.mark.parametrize("tool", ["replay_query", "replay_coverage"])
def test_fractional_in_window_timestamp_is_rejected_by_coverage(
    tmp_path: Path,
    tool: str,
) -> None:
    store = ReplayStore(tmp_path / f"fractional-between-{tool}.sqlite3")
    try:
        _insert_raw_event(
            store,
            event_ref=make_event_ref("synthetic", "ws-12", "Security", 1),
            timestamp_us=0,
            event_id=4624,
            record_id=1,
        )
        _insert_raw_event(
            store,
            event_ref=make_event_ref("synthetic", "ws-12", "Security", 2),
            timestamp_us=500000.5,
            event_id=9999,
            record_id=2,
        )
        _insert_raw_event(
            store,
            event_ref=make_event_ref("synthetic", "ws-12", "Security", 3),
            timestamp_us=999999,
            event_id=4624,
            record_id=3,
        )
        case_file, registry = _setup(
            tmp_path,
            store,
            filename=f"fractional-between-{tool}.jsonl",
        )
        arguments: dict[str, Any] = {
            "host": "ws-12",
            "channel": "Security",
            "start": EPOCH,
            "end": EPOCH + timedelta(seconds=1),
        }
        if tool == "replay_query":
            arguments["event_ids"] = [4624]
            arguments["limit"] = 10

        outcome = registry.call(tool, arguments)

        _assert_error(case_file, outcome, "TypeError")
        assert outcome.data is None
    finally:
        store.close()


def test_channel_case_different_channel_and_offset_input_are_pinned(
    tmp_path: Path,
    store: ReplayStore,
) -> None:
    assert (
        store.ingest(
            [
                make_event(record_id=1, channel="Security", timestamp=iso(dt())),
                make_event(record_id=2, channel="System", timestamp=iso(dt(minutes=10))),
            ]
        )
        == 2
    )
    _, registry = _setup(tmp_path, store)
    offset_window = {
        "host": "ws-12",
        "start": "2026-01-01T02:00:00+02:00",
        "end": "2026-01-01T03:00:00+02:00",
    }

    query_security = registry.call(
        "replay_query",
        {**offset_window, "channel": "Security", "event_ids": [4624]},
    )
    assert query_security.status is CallStatus.OK
    assert [event["event_ref"] for event in query_security.data["events"]] == [
        make_event_ref("synthetic", "ws-12", "Security", 1)
    ]

    query_lower = registry.call(
        "replay_query",
        {**offset_window, "channel": "security", "event_ids": [4624]},
    )
    assert query_lower.status is CallStatus.OK
    assert query_lower.data["events"] == []
    assert dict(query_lower.data["coverage"]) == {
        "status": "none",
        "events_in_window": 0,
        "gap_count": 0,
    }

    security_coverage = registry.call(
        "replay_coverage",
        {**offset_window, "channel": "Security"},
    )
    system_coverage = registry.call(
        "replay_coverage",
        {**offset_window, "channel": "System"},
    )
    assert security_coverage.status is CallStatus.OK
    assert dict(security_coverage.data) == {
        "status": "covered",
        "events_in_window": 1,
        "gap_count": 0,
    }
    assert system_coverage.status is CallStatus.OK
    assert dict(system_coverage.data) == {
        "status": "partial",
        "events_in_window": 1,
        "gap_count": 0,
    }


def test_query_keeps_timestamp_and_record_id_order_with_reverse_unordered_selects(
    tmp_path: Path,
    store: ReplayStore,
) -> None:
    tied = dt()
    assert (
        store.ingest(
            [
                make_event(record_id=2, timestamp=iso(tied)),
                make_event(record_id=1, timestamp=iso(tied)),
                make_event(record_id=3, timestamp=iso(dt(minutes=1))),
            ]
        )
        == 3
    )
    store._db.execute("PRAGMA reverse_unordered_selects = ON")
    assert store._db.execute("PRAGMA reverse_unordered_selects").fetchone()[0] == 1
    case_file, registry = _setup(tmp_path, store)

    outcome = registry.call(
        "replay_query",
        {
            "host": "ws-12",
            "channel": "Security",
            "start": dt(),
            "end": dt(minutes=2),
        },
    )

    assert outcome.status is CallStatus.OK
    expected_refs = [
        make_event_ref("synthetic", "ws-12", "Security", record_id) for record_id in (1, 2, 3)
    ]
    assert [event["event_ref"] for event in outcome.data["events"]] == expected_refs
    result_entry = list(case_file.entries())[-1]
    assert result_entry.kind == "tool_result"
    assert result_entry.data["record"]["event_refs"] == tuple(expected_refs)


@pytest.mark.parametrize("tool", ["replay_query", "replay_coverage"])
def test_text_stored_timestamp_is_an_error_without_marker(
    tmp_path: Path,
    tool: str,
) -> None:
    store = ReplayStore(tmp_path / f"text-timestamp-{tool}.sqlite3")
    try:
        _insert_raw_event(
            store,
            event_ref=make_event_ref("synthetic", "ws-12", "Security", 1),
            timestamp_us=f"{MARKER}-timestamp",
            event_id=4624,
            source=f"{MARKER}-source",
            fields_json=json.dumps({"note": f"{MARKER}-field"}),
        )
        case_file, registry = _setup(
            tmp_path,
            store,
            filename=f"text-timestamp-{tool}.jsonl",
        )

        outcome = registry.call(
            tool,
            {
                "host": "ws-12",
                "channel": "Security",
                "start": EPOCH,
                "end": EPOCH + timedelta(seconds=1),
            },
        )

        _assert_error(case_file, outcome, "TypeError")
        assert outcome.data is None
        assert MARKER not in repr(outcome)
        for entry in case_file.entries():
            assert MARKER not in repr(entry.data)
        assert MARKER.encode() not in case_file.path.read_bytes()
    finally:
        store.close()


def test_invalid_fields_json_is_a_query_error_but_coverage_succeeds(
    tmp_path: Path,
) -> None:
    store = ReplayStore(tmp_path / "invalid-fields.sqlite3")
    try:
        _insert_raw_event(
            store,
            event_ref=make_event_ref("synthetic", "ws-12", "Security", 1),
            timestamp_us=_timestamp_us(dt()),
            event_id=4624,
            fields_json=f"{MARKER}-not-json",
        )
        case_file, registry = _setup(tmp_path, store)
        arguments = {
            "host": "ws-12",
            "channel": "Security",
            "start": dt(),
            "end": dt(hours=1),
        }

        outcome = registry.call("replay_query", arguments)

        _assert_error(case_file, outcome, "JSONDecodeError")
        assert outcome.data is None
        assert MARKER not in repr(outcome)
        for entry in case_file.entries():
            assert MARKER not in repr(entry.data)

        coverage_outcome = registry.call("replay_coverage", arguments)
        assert coverage_outcome.status is CallStatus.OK
        assert dict(coverage_outcome.data) == {
            "status": "covered",
            "events_in_window": 1,
            "gap_count": 0,
        }
        assert MARKER not in repr(coverage_outcome.data)
        assert MARKER.encode() not in case_file.path.read_bytes()
    finally:
        store.close()


def test_file_backed_query_only_calls_are_read_only_and_counted(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    path = tmp_path / "evidence.sqlite3"
    with ReplayStore(path) as seed:
        assert seed.ingest([make_event(record_id=1)]) == 1

    store = ReplayStore(path)
    try:
        store._db.execute("PRAGMA query_only = ON")
        assert store._db.execute("PRAGMA query_only").fetchone()[0] == 1
        before = path.read_bytes()

        query_calls = 0
        coverage_calls = 0
        original_query = store.query
        original_coverage = store.coverage

        def counting_query(**kwargs: Any) -> QueryResult:
            nonlocal query_calls
            query_calls += 1
            return original_query(**kwargs)

        def counting_coverage(**kwargs: Any) -> Coverage:
            nonlocal coverage_calls
            coverage_calls += 1
            return original_coverage(**kwargs)

        monkeypatch.setattr(store, "query", counting_query)
        monkeypatch.setattr(store, "coverage", counting_coverage)

        case_file, registry = _setup(
            tmp_path,
            store,
            filename="file-backed-case.jsonl",
        )
        trace: list[str] = []
        store._db.set_trace_callback(trace.append)
        arguments = {
            "host": "ws-12",
            "channel": "Security",
            "start": dt(),
            "end": dt(hours=1),
        }

        query_outcome = registry.call("replay_query", arguments)
        assert query_outcome.status is CallStatus.OK
        assert query_calls == 1
        assert coverage_calls == 1
        assert trace
        assert all(sql.strip().upper().startswith("SELECT") for sql in trace)

        coverage_calls = 0
        coverage_outcome = registry.call("replay_coverage", arguments)
        assert coverage_outcome.status is CallStatus.OK
        assert query_calls == 1
        assert coverage_calls == 1
        assert all(sql.strip().upper().startswith("SELECT") for sql in trace)

        assert path.read_bytes() == before
        assert len(list(case_file.entries())) == 5
    finally:
        store.close()
