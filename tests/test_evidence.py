"""Exercise the evidence service through the same calls a transport makes."""

from __future__ import annotations

from collections.abc import Iterator, Mapping
from dataclasses import replace
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

from g4l3br34k.closure import r4_closure_sweep
from g4l3br34k.core.casefile import CaseFile, Entry, TamperError
from g4l3br34k.core.policy import AutonomyController, Scope
from g4l3br34k.core.tools import CallOutcome, CallStatus, ParamType, ToolRegistry
from g4l3br34k.core.types import AutonomyLevel, RiskLabel
from g4l3br34k.evidence import EvidenceService
from g4l3br34k.replay import Coverage, QueryResult, ReplayStore

MARKER = "synthetic-log-field-77"
WINDOW = {
    "host": "WS-12",
    "channel": "Security",
    "start": "2026-01-01T00:00:00Z",
    "end": "2026-01-01T01:00:00Z",
}


@pytest.fixture
def store() -> Iterator[ReplayStore]:
    with ReplayStore() as replay:
        replay.ingest(
            {
                "timestamp": f"2026-01-01T00:{minute:02}:00Z",
                "host": "WS-12",
                "channel": "Security",
                "provider": "synthetic",
                "source": "synthetic",
                "record_id": i,
                "event_id": 100 + i,
                "fields": {"note": MARKER},
            }
            for i, minute in enumerate((0, 15, 30))
        )
        yield replay


@pytest.fixture
def case(tmp_path: Path) -> CaseFile:
    return CaseFile.create(tmp_path / "case.jsonl", "case-1")


@pytest.fixture
def controller() -> AutonomyController:
    return AutonomyController()


@pytest.fixture
def service(case: CaseFile, controller: AutonomyController, store: ReplayStore) -> EvidenceService:
    return EvidenceService(case_file=case, controller=controller, scope=Scope.of(), store=store)


def query(service: EvidenceService, **filters: Any) -> CallOutcome:
    result = service.call("replay_query", {**WINDOW, **filters})
    assert result.status is CallStatus.OK
    return result


def evidence_id(service: EvidenceService, event_id: int) -> int:
    handle = query(service, event_ids=[event_id]).data["r1"]["evidence_id"]
    assert type(handle) is int
    assert 1 <= handle < 2**53
    return handle


def verdict(service: EvidenceService, proposed: str, *ids: int) -> CallOutcome:
    result = service.call("alert_verdict", {"verdict": proposed, "evidence_ids": list(ids)})
    assert result.status is CallStatus.OK
    assert set(result.data) == {"allowed", "reason"}
    assert type(result.data["allowed"]) is bool
    assert result.data["reason"]
    return result


def test_read_only_tool_contract(service: EvidenceService) -> None:
    assert [spec.name for spec in service.specs()] == [
        "alert_verdict",
        "replay_coverage",
        "replay_query",
    ]
    for spec in service.specs():
        assert spec.risk is RiskLabel.READ
        assert spec.undo is spec.target_param is None
    spec = service.get("alert_verdict")
    assert spec.version == "1.0.0"
    assert [param.name for param in spec.params] == ["verdict", "evidence_ids"]
    assert spec.params[0].choices == ("escalate", "dismiss")
    assert spec.params[1].type is ParamType.INTEGER_LIST
    assert spec.params[1].min_value == 1
    assert spec.params[1].max_value == 2**53 - 1


@pytest.mark.parametrize(
    ("filters", "count", "coverage", "expected"),
    [
        ({"limit": 1}, 1, "covered", "found"),
        ({"event_ids": [200]}, 0, "covered", "not_found"),
        ({"host": "no-stream"}, 0, "none", "unknown"),
        ({"end": "2026-01-01T04:00:00Z", "event_ids": [200]}, 0, "partial", "unknown"),
        ({"end": "2026-01-01T04:00:00Z"}, 3, "partial", "found"),
    ],
)
def test_r1_uses_the_recorded_query_and_its_own_coverage(
    case: CaseFile,
    service: EvidenceService,
    filters: dict[str, Any],
    count: int,
    coverage: str,
    expected: str,
) -> None:
    result = query(service, **filters)
    assert set(result.data) == {"events", "truncated", "coverage", "r1"}
    r1 = result.data["r1"]
    assert set(r1) == {"evidence_id", "outcome", "reason"}
    assert r1["outcome"] == expected
    assert r1["reason"]
    assert (r1["evidence_id"] is None) == (expected == "unknown")
    opened, call, replay, search = case.entries()
    assert [opened.kind, call.kind, replay.kind, search.kind] == [
        "case_opened",
        "tool_call",
        "tool_result",
        "r1_result",
    ]
    assert call.data["decision"] == "allow"
    assert replay.data["call"] == call.hash
    assert replay.data["record"]["returned_count"] == count
    assert dict(search.data) == {
        "result": replay.hash,
        "event_count": count,
        "coverage": coverage,
        **r1,
    }
    assert search.hash == case.head == result.entry_hash
    assert case.verify(expected_head=result.entry_hash) == 4
    assert MARKER not in repr(result)
    assert MARKER.encode() not in case.path.read_bytes()


def test_verdict_records_the_actual_r1_hashes(case: CaseFile, service: EvidenceService) -> None:
    positive = evidence_id(service, 100)
    first = case.head
    assert verdict(service, "escalate", positive).data["allowed"] is True
    assert verdict(service, "dismiss", positive).data["allowed"] is False
    other = evidence_id(service, 101)
    second = case.head
    negative = evidence_id(service, 200)
    third = case.head
    assert verdict(service, "escalate", negative).data["allowed"] is False
    blocked = verdict(service, "dismiss", positive, negative)
    assert blocked.data["allowed"] is False
    assert list(case.entries())[-1].data["record"]["allowed"] is False

    allowed = verdict(service, "dismiss", positive, other, negative)
    assert allowed.data["allowed"] is True
    call, result = list(case.entries())[-2:]
    assert call.kind == "tool_call"
    assert call.data["tool"] == "alert_verdict"
    assert call.data["risk"] == "read"
    assert call.data["decision"] == "allow"
    assert call.data["approved_by"] is None
    assert result.kind == "tool_result"
    assert result.hash == allowed.entry_hash == case.head
    assert result.data["call"] == call.hash
    assert dict(result.data["record"]) == {
        "rule": "r2",
        "verdict": "dismiss",
        "citation_refs": (first, second, third),
        **allowed.data,
    }
    assert case.verify(expected_head=case.head) == len(case)

    # R4 can also use these original R1 receipts after intervening R2 decisions.
    before = case.path.read_bytes()
    observations = service.resolve_sweep(
        trigger_ref=first,
        areas_by_ref={second: "account_review", third: "log_continuity"},
        evidence_ids=(negative, other),
    )
    assert [(item.evidence_id, item.citation.ref) for item in observations] == [
        (other, second),
        (negative, third),
    ]
    for checklist, complete in (
        (("account_review", "log_continuity"), True),
        (("account_review", "log_continuity", "other_checks"), False),
    ):
        sweep = r4_closure_sweep(
            case_id=case.case_id,
            trigger_ref=first,
            checklist=checklist,
            verified=observations,
            evidence_ids=(negative, other),
        )
        assert sweep.allowed is complete
    assert case.head == allowed.entry_hash
    assert case.path.read_bytes() == before


def test_complete_offline_sweep_cannot_override_a_blocked_dismissal(
    case: CaseFile, service: EvidenceService, store: ReplayStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    trigger = evidence_id(service, 100)
    trigger_ref = case.head
    first = evidence_id(service, 101)
    first_ref = case.head
    second = evidence_id(service, 102)
    second_ref = case.head
    blocked = verdict(service, "dismiss", trigger, first, second)
    assert blocked.data["allowed"] is False

    before = case.path.read_bytes()
    reopened = EvidenceService(
        case_file=CaseFile.open(case.path),
        controller=AutonomyController(),
        scope=Scope.of(),
        store=store,
    )
    store.close()
    monkeypatch.setattr(ToolRegistry, "call", lambda *a, **kw: pytest.fail("unexpected tool call"))
    monkeypatch.setattr(CaseFile, "append", lambda *a, **kw: pytest.fail("unexpected case write"))
    bindings = {first_ref: "account_review", second_ref: "log_continuity"}
    ids = (second, first)
    observations = service.resolve_sweep(
        trigger_ref=trigger_ref, areas_by_ref=bindings, evidence_ids=ids
    )
    assert r4_closure_sweep(
        case_id=case.case_id,
        trigger_ref=trigger_ref,
        checklist=("account_review", "log_continuity"),
        verified=observations,
        evidence_ids=ids,
    ).allowed
    assert (
        reopened.resolve_sweep(trigger_ref=trigger_ref, areas_by_ref=bindings, evidence_ids=ids)
        == ()
    )
    assert case.path.read_bytes() == before
    assert case.head == blocked.entry_hash
    assert list(case.entries())[-1].data["record"]["allowed"] is False


def test_positive_results_alone_cannot_dismiss(service: EvidenceService) -> None:
    positives = [evidence_id(service, i) for i in (100, 101, 102)]
    result = verdict(service, "dismiss", *positives)
    assert result.data["allowed"] is False
    assert "negative" in result.data["reason"]


def test_duplicate_ids_only_count_once(case: CaseFile, service: EvidenceService) -> None:
    negative = evidence_id(service, 200)
    reference = case.head
    result = verdict(service, "dismiss", negative, negative, negative)
    assert result.data["allowed"] is False
    assert "got 1" in result.data["reason"]
    assert list(case.entries())[-1].data["record"]["citation_refs"] == (reference,)


def test_repeat_queries_cannot_manufacture_three_negatives(
    case: CaseFile, service: EvidenceService
) -> None:
    ids = [
        query(service, **filters).data["r1"]["evidence_id"]
        for filters in (
            {"event_ids": [200, 201]},
            {"event_ids": [200, 201], "limit": 1},
            {
                "host": "ws-12",
                "event_ids": [201, 200, 200],
                "start": "2026-01-01T01:00:00+01:00",
            },
        )
    ]
    result = verdict(service, "dismiss", *ids)
    assert result.data["allowed"] is False
    assert "got 1" in result.data["reason"]
    assert len(list(case.entries())[-1].data["record"]["citation_refs"]) == 1


def test_same_events_cannot_count_again_under_another_filter(service: EvidenceService) -> None:
    first = evidence_id(service, 100)
    same = query(service, event_ids=[100, 900]).data["r1"]["evidence_id"]
    negative = evidence_id(service, 200)
    assert verdict(service, "dismiss", first, same, negative).data["allowed"] is False


def test_changed_limit_cannot_multiply_one_positive_search(service: EvidenceService) -> None:
    first = query(service, limit=1).data["r1"]["evidence_id"]
    more = query(service, limit=2).data["r1"]["evidence_id"]
    negative = evidence_id(service, 200)
    assert verdict(service, "dismiss", first, more, negative).data["allowed"] is False


def test_fabricated_ids_block_the_whole_request(case: CaseFile, service: EvidenceService) -> None:
    positive = evidence_id(service, 100)
    unknown = 2 if positive == 1 else 1
    for ids in ((unknown,), (positive, unknown), (unknown, positive)):
        result = verdict(service, "escalate", *ids)
        assert result.data["allowed"] is False
        assert list(case.entries())[-1].data["record"]["citation_refs"] == ()


def test_fabricated_r1_in_valid_chain_does_not_issue_evidence(
    case: CaseFile, service: EvidenceService
) -> None:
    negative = evidence_id(service, 200)
    recorded = list(case.entries())[-1]
    forged = 2 if negative == 1 else 1
    for handle in (forged, negative):
        case.append(
            "r1_result",
            {**recorded.data, "outcome": "found", "event_count": 1, "evidence_id": handle},
        )
    assert case.verify(expected_head=case.head) == 6
    assert verdict(service, "escalate", forged).data["allowed"] is False
    assert verdict(service, "escalate", negative).data["allowed"] is False
    assert list(case.entries())[-1].data["record"]["citation_refs"] == (recorded.hash,)


def test_ids_do_not_transfer_between_cases_or_sessions(
    case: CaseFile, service: EvidenceService, store: ReplayStore, tmp_path: Path
) -> None:
    positive = evidence_id(service, 100)
    for other in (
        CaseFile.create(tmp_path / "other.jsonl", "case-2"),
        CaseFile.create(tmp_path / "other-same-id.jsonl", case.case_id),
        CaseFile.open(case.path),
    ):
        fresh = EvidenceService(
            case_file=other, controller=AutonomyController(), scope=Scope.of(), store=store
        )
        assert verdict(fresh, "escalate", positive).data["allowed"] is False
        assert list(other.entries())[-1].data["record"]["citation_refs"] == ()


def test_mutating_agent_data_cannot_change_the_verdict(
    case: CaseFile, service: EvidenceService
) -> None:
    result = query(service, event_ids=[200])
    handle = result.data["r1"]["evidence_id"]
    result.data["r1"]["outcome"] = "found"
    result.data["coverage"]["status"] = "none"
    result.data["events"].append({"event_ref": MARKER})
    assert verdict(service, "escalate", handle).data["allowed"] is False
    assert MARKER.encode() not in case.path.read_bytes()


def test_tampered_middle_blocks_verdict_before_another_append(
    case: CaseFile, service: EvidenceService
) -> None:
    positive = evidence_id(service, 100)
    before = case.path.read_bytes()
    changed = before.replace(b'"returned_count":1', b'"returned_count":0')
    assert before != changed
    case.path.write_bytes(changed)
    with pytest.raises(TamperError):
        verdict(service, "escalate", positive)
    assert case.path.read_bytes() == changed


def test_valid_but_stale_case_head_blocks_more_calls(
    case: CaseFile, service: EvidenceService
) -> None:
    original = case.path.read_bytes()
    positive = evidence_id(service, 100)
    case.path.write_bytes(original)
    assert case.verify() == 1
    with pytest.raises(TamperError):
        verdict(service, "escalate", positive)
    assert case.path.read_bytes() == original


@pytest.mark.parametrize(
    "extra",
    [
        {"ref": "a" * 64},
        {"outcome": "found"},
        {"citations": [{"ref": "a" * 64, "outcome": "found"}]},
        {"approval": True},
        {"thresholds": {"dismiss_min": 1}},
        {"checklist": ["account_review"]},
        {"trigger_ref": "a" * 64},
        {"areas_by_ref": {"a" * 64: "account_review"}},
        {"case_id": "another"},
        {MARKER: True},
        {"verdict": MARKER},
        {"evidence_ids": [MARKER]},
        {"evidence_ids": [True]},
        {"evidence_ids": [None]},
        {"evidence_ids": [1.0]},
        {"evidence_ids": [0]},
        {"evidence_ids": [2**53]},
        {"evidence_ids": []},
        {"evidence_ids": [1] * 101},
        {"evidence_ids": [{"outcome": "found", "ref": "a" * 64}]},
    ],
)
def test_closed_verdict_schema_rejects_agent_citations_and_overrides(
    case: CaseFile, service: EvidenceService, extra: dict[str, Any]
) -> None:
    positive = evidence_id(service, 100)
    result = service.call(
        "alert_verdict", {"verdict": "escalate", "evidence_ids": [positive], **extra}
    )
    assert result.status is CallStatus.REJECTED
    assert result.data is None
    assert len(case) == 5
    assert list(case.entries())[-1].kind == "tool_call_rejected"
    assert result.entry_hash == case.head
    assert MARKER not in repr(result)
    assert MARKER.encode() not in case.path.read_bytes()


def test_even_an_actual_r1_hash_is_not_an_id(case: CaseFile, service: EvidenceService) -> None:
    evidence_id(service, 100)
    for entry in list(case.entries()):
        result = service.call(
            "alert_verdict", {"verdict": "escalate", "evidence_ids": [entry.hash]}
        )
        assert result.status is CallStatus.REJECTED
        assert result.data is None


def test_coverage_rejections_and_failed_queries_never_issue_evidence(
    case: CaseFile, service: EvidenceService, store: ReplayStore
) -> None:
    coverage = service.call("replay_coverage", WINDOW)
    assert coverage.status is CallStatus.OK
    assert set(coverage.data) == {"status", "events_in_window", "gap_count"}
    assert (
        service.call("replay_query", {**WINDOW, "outcome": "found"}).status is CallStatus.REJECTED
    )
    assert service.call("replay_query", {}).status is CallStatus.REJECTED
    assert service.call("unregistered", {}).status is CallStatus.REJECTED
    store.close()
    failure = service.call("replay_query", WINDOW)
    assert failure.status is CallStatus.ERROR
    assert failure.data is None
    assert [entry.kind for entry in case.entries()] == [
        "case_opened",
        "tool_call",
        "tool_result",
        "tool_call_rejected",
        "tool_call_rejected",
        "tool_call_rejected",
        "tool_call",
        "tool_result",
    ]


@pytest.mark.parametrize("level", list(AutonomyLevel))
def test_stop_switch_blocks_query_and_verdict_at_every_level(
    case: CaseFile, store: ReplayStore, level: AutonomyLevel
) -> None:
    controller = AutonomyController(level)
    service = EvidenceService(case_file=case, controller=controller, scope=Scope.of(), store=store)
    handle = evidence_id(service, 100)
    controller.halt(MARKER)
    for name, args in (
        ("replay_query", WINDOW),
        ("replay_coverage", WINDOW),
        ("alert_verdict", {"verdict": "escalate", "evidence_ids": [handle]}),
    ):
        before = len(case)
        result = service.call(name, args)
        assert result.status is CallStatus.DENIED
        assert result.data is None
        assert len(case) == before + 1
        call = list(case.entries())[-1]
        assert call.kind == "tool_call"
        assert call.hash == result.entry_hash
        assert call.data["decision"] == "deny"
    assert MARKER.encode() not in case.path.read_bytes()


def test_failed_r1_write_never_issues_an_id(
    case: CaseFile, service: EvidenceService, monkeypatch: pytest.MonkeyPatch
) -> None:
    append = case.append
    attempted: list[int] = []

    def fail_search(kind: str, data: Mapping[str, Any]) -> Entry:
        if kind == "r1_result":
            attempted.append(data["evidence_id"])
            raise OSError("synthetic write failure")
        return append(kind, data)

    monkeypatch.setattr(case, "append", fail_search)
    with pytest.raises(OSError):
        service.call("replay_query", WINDOW)
    assert [entry.kind for entry in case.entries()] == ["case_opened", "tool_call", "tool_result"]
    assert verdict(service, "escalate", *attempted).data["allowed"] is False


def test_failed_verdict_write_never_returns_an_allow(
    case: CaseFile, service: EvidenceService, monkeypatch: pytest.MonkeyPatch
) -> None:
    handle = evidence_id(service, 100)
    append = case.append

    def fail_result(kind: str, data: Mapping[str, Any]) -> Entry:
        if kind == "tool_result":
            raise OSError("synthetic write failure")
        return append(kind, data)

    monkeypatch.setattr(case, "append", fail_result)
    with pytest.raises(OSError):
        verdict(service, "escalate", handle)
    assert list(case.entries())[-1].kind == "tool_call"


@pytest.mark.parametrize(
    ("filters", "coverage", "changes"),
    [
        ({"host": "no-stream"}, {"status": "covered"}, {}),
        ({"end": "2026-01-01T04:00:00Z", "event_ids": [200]}, {"status": "covered"}, {}),
        ({"event_ids": [200]}, {}, {"truncated": True}),
        ({}, {"events_in_window": 2}, {}),
        ({}, {"status": "none"}, {}),
        ({}, {}, {"events": ()}),
    ],
)
def test_contradictory_coverage_cannot_issue_evidence(
    case: CaseFile,
    service: EvidenceService,
    store: ReplayStore,
    monkeypatch: pytest.MonkeyPatch,
    filters: dict[str, Any],
    coverage: dict[str, Any],
    changes: dict[str, Any],
) -> None:
    query_store = store.query

    def inconsistent(**kwargs: Any) -> QueryResult:
        result = query_store(**kwargs)
        return replace(result, coverage=replace(result.coverage, **coverage), **changes)

    monkeypatch.setattr(store, "query", inconsistent)
    result = service.call("replay_query", {**WINDOW, **filters})
    assert result.status is CallStatus.ERROR
    assert result.data is None
    _, _, recorded, error = case.entries()
    assert error.kind == "r1_error"
    assert error.data["result"] == recorded.hash
    assert error.hash == result.entry_hash


def test_intervening_entry_does_not_change_which_query_is_cited(
    case: CaseFile, service: EvidenceService, monkeypatch: pytest.MonkeyPatch
) -> None:
    append = case.append

    def with_note(kind: str, data: Mapping[str, Any]) -> Entry:
        if kind == "r1_result":
            append("case_note", {"reviewed": True})
        return append(kind, data)

    monkeypatch.setattr(case, "append", with_note)
    positive = evidence_id(service, 100)
    reference = case.head
    assert verdict(service, "escalate", positive).data["allowed"] is True
    assert list(case.entries())[-1].data["record"]["citation_refs"] == (reference,)


@pytest.mark.parametrize("tool", ["replay_query", "replay_coverage"])
@pytest.mark.parametrize(
    "change",
    [
        {"host": MARKER},
        {"channel": "security"},
        {"start": datetime(2025, 12, 31, 23, 59, tzinfo=UTC)},
        {"end": datetime(2026, 1, 1, 1, 1, tzinfo=UTC)},
        {"start": datetime(2026, 1, 1)},
    ],
)
def test_unrelated_coverage_never_reaches_r1(
    service: EvidenceService,
    case: CaseFile,
    store: ReplayStore,
    monkeypatch: pytest.MonkeyPatch,
    tool: str,
    change: dict[str, Any],
) -> None:
    coverage = store.coverage

    def mismatched(**kwargs: Any) -> Coverage:
        return replace(coverage(**kwargs), **change)

    monkeypatch.setattr(store, "coverage", mismatched)
    filters = {"event_ids": [999]} if tool == "replay_query" else {}
    result = service.call(tool, {**WINDOW, **filters})
    assert result.status is CallStatus.ERROR
    assert result.data is None
    opened, call, failed = case.entries()
    assert (opened.kind, call.kind, failed.kind) == ("case_opened", "tool_call", "tool_result")
    assert failed.data["status"] == "error"
    assert failed.data["call"] == call.hash
    assert MARKER not in repr(result) + case.path.read_text()


def test_mismatched_coverage_cannot_supply_an_area_for_an_allowed_verdict(
    case: CaseFile, service: EvidenceService, store: ReplayStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    trigger = evidence_id(service, 100)
    trigger_ref = case.head
    other = evidence_id(service, 101)
    other_ref = case.head
    negative = evidence_id(service, 200)
    negative_ref = case.head
    coverage = store.coverage

    def unrelated(**kwargs: Any) -> Coverage:
        return replace(coverage(**kwargs), channel="Other")

    monkeypatch.setattr(store, "coverage", unrelated)
    rejected = service.call("replay_query", {**WINDOW, "event_ids": [201]})
    assert rejected.status is CallStatus.ERROR and rejected.data is None
    accepted = verdict(service, "dismiss", trigger, other, negative)
    assert accepted.data["allowed"] is True
    before = case.path.read_bytes()
    assert (
        service.resolve_sweep(
            trigger_ref=trigger_ref,
            areas_by_ref={other_ref: "account_review", rejected.entry_hash: "log_continuity"},
            evidence_ids=(other, negative),
        )
        == ()
    )
    verified = service.resolve_sweep(
        trigger_ref=trigger_ref,
        areas_by_ref={other_ref: "account_review", negative_ref: "log_continuity"},
        evidence_ids=(other, negative),
    )
    assert [item.citation.ref for item in verified] == [other_ref, negative_ref]
    assert case.path.read_bytes() == before
