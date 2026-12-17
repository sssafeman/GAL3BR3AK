"""Offline detection through the same registry that records every tool call."""

from __future__ import annotations

import json
import runpy
from collections.abc import Iterator
from dataclasses import replace
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from g4l3br34k.core.casefile import CaseFile
from g4l3br34k.core.policy import AutonomyController, Scope
from g4l3br34k.core.tools import CallStatus, ParamType, ToolRegistry
from g4l3br34k.core.types import RiskLabel
from g4l3br34k.packs.detection import register_detection_pack
from g4l3br34k.replay import QueryResult, ReplayStore, make_event_ref
from g4l3br34k.tools import register_replay_tools
from g4l3br34k.tools.detection import EventRule, register_detection_tool

FIXTURE = Path(__file__).resolve().parents[1] / "examples" / "detection.jsonl"
ARGS = {
    "rule_id": "interactive_logon",
    "host": "demo-01",
    "start": "2026-01-01T10:00:00+01:00",
    "end": "2026-01-01T10:15:00+01:00",
}


@pytest.fixture
def store() -> Iterator[ReplayStore]:
    with ReplayStore() as store:
        store.ingest_jsonl(FIXTURE)
        yield store


@pytest.fixture
def case_file(tmp_path: Path) -> CaseFile:
    return CaseFile.create(tmp_path / "case.jsonl", "demo")


@pytest.fixture
def registry(case_file: CaseFile, store: ReplayStore) -> ToolRegistry:
    registry = ToolRegistry(case_file=case_file, controller=AutonomyController(), scope=Scope.of())
    register_detection_pack(registry, store)
    return registry


def test_opt_in_registration_and_closed_schema(case_file: CaseFile, store: ReplayStore) -> None:
    registry = ToolRegistry(case_file=case_file, controller=AutonomyController(), scope=Scope.of())
    register_replay_tools(registry, store)
    before = registry.specs()
    trace: list[str] = []
    store._db.set_trace_callback(trace.append)
    register_detection_pack(registry, store)
    spec = registry.get("detection_match")
    assert registry.specs() == (spec, *before)
    assert spec.version == "1.0.0"
    assert spec.risk is RiskLabel.READ
    assert spec.target_param is None
    assert spec.undo is None
    assert [(param.name, param.type, param.required) for param in spec.params] == [
        ("rule_id", ParamType.STRING, True),
        ("host", ParamType.STRING, True),
        ("start", ParamType.DATETIME, True),
        ("end", ParamType.DATETIME, True),
        ("limit", ParamType.INTEGER, False),
    ]
    assert spec.params[0].choices == ("interactive_logon",)
    assert spec.params[1].max_length == 253
    assert (spec.params[-1].min_value, spec.params[-1].max_value) == (1, 1000)
    with pytest.raises(ValueError):
        register_detection_pack(registry, store)
    assert registry.get("detection_match") is spec
    assert trace == []


def test_rule_returns_only_references_and_coverage(
    registry: ToolRegistry, case_file: CaseFile, store: ReplayStore
) -> None:
    store._db.execute("PRAGMA query_only = ON")
    outcome = registry.call("detection_match", ARGS)

    ref = make_event_ref("demo", "DEMO-01", "Security", 1)
    assert outcome.status is CallStatus.OK
    assert outcome.data == {
        "rule_id": "interactive_logon",
        "event_refs": [ref],
        "returned_count": 1,
        "truncated": False,
        "coverage": {"status": "covered", "events_in_window": 3, "gap_count": 0},
        "outcome": "found",
    }
    assert case_file.verify(expected_head=outcome.entry_hash) == 3
    opened, call, result = case_file.entries()
    assert [opened.kind, call.kind, result.kind] == ["case_opened", "tool_call", "tool_result"]
    assert call.data["decision"] == "allow"
    assert call.data["risk"] == "read"
    assert call.data["arguments"]["start"] == "2026-01-01T09:00:00+00:00"
    assert result.data["call"] == call.hash
    assert result.data["record"] == {**outcome.data, "event_refs": (ref,)}
    assert b"Synthetic morning sign-in" not in case_file.path.read_bytes()


@pytest.mark.parametrize(
    ("changes", "status", "events_in_window", "outcome"),
    [
        ({"start": "2026-01-01T09:01:00Z"}, "covered", 2, "not_found"),
        ({"start": "2026-01-01T09:11:00Z"}, "partial", 0, "unknown"),
        ({"host": "absent"}, "none", 0, "unknown"),
        ({"start": "2026-01-01T08:59:00Z"}, "partial", 3, "found"),
    ],
)
def test_r1_uses_whole_stream_coverage(
    registry: ToolRegistry,
    changes: dict[str, str],
    status: str,
    events_in_window: int,
    outcome: str,
) -> None:
    call = registry.call("detection_match", {**ARGS, **changes})
    assert call.status is CallStatus.OK
    assert call.data["outcome"] == outcome
    assert call.data["coverage"] == {
        "status": status,
        "events_in_window": events_in_window,
        "gap_count": 0,
    }


def test_filters_before_limit_and_uses_exact_integers(
    registry: ToolRegistry, store: ReplayStore
) -> None:
    store.ingest(
        {
            "timestamp": "2026-01-01T09:01:00Z",
            "host": "demo-01",
            "channel": "Security",
            "provider": "synthetic",
            "event_id": 4624,
            "record_id": index,
            "source": "demo",
            "fields": {"LogonType": value},
        }
        for index, value in enumerate(("2", 2.0, True, None, 2, 2), start=5)
    )
    call = registry.call("detection_match", {**ARGS, "start": "2026-01-01T09:01:00Z", "limit": 1})
    assert call.status is CallStatus.OK
    assert call.data["event_refs"] == [make_event_ref("demo", "demo-01", "Security", 9)]
    assert call.data["coverage"]["events_in_window"] == 8
    assert call.data["truncated"] is True
    assert call.data["returned_count"] == 1


def test_default_and_maximum_results_fit_the_case_file(
    registry: ToolRegistry, store: ReplayStore, case_file: CaseFile
) -> None:
    store.ingest(
        {
            "timestamp": "2026-01-01T09:00:00Z",
            "host": "DEMO-02",
            "channel": "Security",
            "provider": "untrusted-marker",
            "event_id": 4624,
            "record_id": index,
            "source": "untrusted-marker",
            "fields": {"LogonType": 2, "Note": "untrusted-marker"},
        }
        for index in range(1001)
    )
    args = {**ARGS, "host": " DEMO-02 "}
    for options, count in (({}, 100), ({"limit": 1000}, 1000)):
        call = registry.call("detection_match", {**args, **options})
        assert call.status is CallStatus.OK
        assert call.data["returned_count"] == len(call.data["event_refs"]) == count
        assert call.data["truncated"] is True
        assert call.data["coverage"]["events_in_window"] == 1001
        assert "untrusted-marker" not in repr(call.data)
        assert case_file.head == call.entry_hash
    assert case_file.verify() == 5
    assert b"untrusted-marker" not in case_file.path.read_bytes()


@pytest.mark.parametrize(
    "changes",
    [
        {"rule_id": "untrusted-marker"},
        {"channel": "untrusted-marker"},
        {"field_equals": {"LogonType": 3}},
        {"query": "untrusted-marker"},
        {"path": "untrusted-marker"},
        {"event_ids": [4634]},
        {"host": " "},
        {"start": "2026-01-01T09:00:00"},
        {"limit": True},
        {"limit": 0},
        {"limit": 1001},
    ],
)
def test_rejections_never_read_the_store_or_echo_values(
    registry: ToolRegistry, case_file: CaseFile, store: ReplayStore, changes: dict[str, Any]
) -> None:
    trace: list[str] = []
    store._db.set_trace_callback(trace.append)
    call = registry.call("detection_match", {**ARGS, **changes})
    assert call.status is CallStatus.REJECTED
    assert call.data is None
    assert trace == []
    assert [entry.kind for entry in case_file.entries()] == ["case_opened", "tool_call_rejected"]
    assert "untrusted-marker" not in repr(call)
    assert b"untrusted-marker" not in case_file.path.read_bytes()


def test_halt_blocks_valid_call_before_store_access(
    case_file: CaseFile, store: ReplayStore
) -> None:
    controller = AutonomyController()
    registry = ToolRegistry(case_file=case_file, controller=controller, scope=Scope.of())
    register_detection_pack(registry, store)
    trace: list[str] = []
    store._db.set_trace_callback(trace.append)
    controller.halt("test")
    call = registry.call("detection_match", ARGS)
    assert call.status is CallStatus.DENIED
    assert trace == []
    opened, denied = case_file.entries()
    assert opened.kind == "case_opened"
    assert denied.kind == "tool_call"
    assert denied.data["decision"] == "deny"


@pytest.mark.parametrize(
    "changes",
    [
        {"rule_id": "free text"},
        {"channel": "  "},
        {"field": "not.a.field"},
        {"event_id": True},
        {"event_id": 65536},
        {"equals": "2"},
        {"equals": 2.0},
        {"equals": True},
        {"equals": 2**63},
    ],
)
def test_rule_rejects_bad_setup(changes: dict[str, Any]) -> None:
    valid = EventRule("demo", "Security", 4624, "LogonType", 2)
    with pytest.raises((TypeError, ValueError)):
        replace(valid, **changes)


def test_bad_wiring_and_duplicate_rule_ids_fail_before_registration(
    case_file: CaseFile, store: ReplayStore
) -> None:
    registry = ToolRegistry(case_file=case_file, controller=AutonomyController(), scope=Scope.of())
    rule = EventRule("demo", "Security", 4624, "LogonType", 2)
    with pytest.raises(TypeError):
        register_detection_pack(object(), store)  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        register_detection_pack(registry, object())  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        register_detection_tool(registry, store, (object(),))  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        register_detection_tool(registry, store, ())
    with pytest.raises(ValueError):
        register_detection_tool(registry, store, (rule, replace(rule, equals=3)))
    assert registry.specs() == ()


def test_malformed_output_fails_without_leaking_text_or_claiming_absence(
    registry: ToolRegistry, case_file: CaseFile, store: ReplayStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    result = store.query(
        host=ARGS["host"],
        channel="Security",
        start=datetime.fromisoformat(ARGS["start"]),
        end=datetime.fromisoformat(ARGS["end"]),
        event_ids=(4624,),
        field_equals={"LogonType": 2},
    )
    marker = "untrusted-marker"
    (event,) = result.events
    assert result.coverage is not None
    for bad in (
        replace(result, events=(replace(event, event_ref=marker),)),
        replace(result, events=(replace(event, event_ref="evt:0000000000000000"),)),
        replace(result, events=(replace(event, host="another-host"),)),
        replace(result, events=(replace(event, channel="another-channel"),)),
        replace(result, events=(replace(event, event_id=4634),)),
        replace(result, events=(replace(event, fields={"LogonType": 2.0}),)),
        replace(result, events=(replace(event, timestamp=result.coverage.end),)),
        replace(result, truncated=marker),
        replace(result, events=(), truncated=True),
        replace(result, coverage=None),
        replace(result, coverage=replace(result.coverage, status=marker)),
        QueryResult((), False, replace(result.coverage, events_in_window=0)),
        QueryResult((), False, replace(result.coverage, host="another-host")),
        QueryResult((), False, replace(result.coverage, channel="another-channel")),
        QueryResult(
            (), False, replace(result.coverage, end=result.coverage.end + timedelta(days=1))
        ),
    ):
        monkeypatch.setattr(store, "query", lambda bad=bad, **kwargs: bad)
        call = registry.call("detection_match", ARGS)
        assert call.status is CallStatus.ERROR
        assert call.data is None
        assert marker not in repr(call)
        assert "record" not in list(case_file.entries())[-1].data
    assert marker.encode() not in case_file.path.read_bytes()


@pytest.mark.parametrize("end", ["2026-01-01T09:00:00Z", "2026-01-01T08:59:00Z"])
def test_bad_window_fails_before_store_access(
    registry: ToolRegistry, store: ReplayStore, end: str
) -> None:
    trace: list[str] = []
    store._db.set_trace_callback(trace.append)
    call = registry.call("detection_match", {**ARGS, "end": end})
    assert call.status is CallStatus.ERROR
    assert call.data is None
    assert trace == []


def test_offline_example_writes_a_verifiable_case(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.chdir(tmp_path)
    runpy.run_path(str(FIXTURE.with_suffix(".py")), run_name="__main__")
    output = capsys.readouterr().out
    report = json.loads(output)
    case_file = CaseFile.open(tmp_path / report["case_file"])
    assert case_file.verify(expected_head=report["entry_hash"]) == 3
    assert report["result"]["outcome"] == "found"
    assert report["result"]["event_refs"] == [make_event_ref("demo", "demo-01", "Security", 1)]
    assert "Synthetic morning sign-in" not in output
