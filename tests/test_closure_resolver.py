"""Resolve inert, pre-recorded searches without dispatching tools or writing a case."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from g4l3br34k.closure import SweepEvidence, r4_closure_sweep
from g4l3br34k.core.casefile import CaseFile, TamperError
from g4l3br34k.core.policy import AutonomyController, Scope
from g4l3br34k.core.rules import Citation, Outcome
from g4l3br34k.core.tools import ToolRegistry
from g4l3br34k.evidence import EvidenceService
from g4l3br34k.replay import ReplayStore

type Snapshot = tuple[EvidenceService, dict[int, str]]


def _snapshot(case_id: str) -> tuple[bytes, dict[int, str]]:
    """Build a synthetic chain and separate issuer receipts entirely in memory."""
    lines: list[bytes] = []
    head = "0" * 64

    def record(kind: str, **data: object) -> str:
        nonlocal head
        row = {
            "seq": len(lines),
            "case_id": case_id,
            "ts": "2026-01-01T01:00:00.000000Z",
            "kind": kind,
            "data": data,
            "prev": head,
        }
        head = hashlib.sha256(
            json.dumps(row, sort_keys=True, separators=(",", ":")).encode()
        ).hexdigest()
        lines.append(json.dumps({**row, "hash": head}).encode() + b"\n")
        return head

    record("case_opened")
    receipts = {}
    # 4 repeats the trigger, 5 returns the same event, 6 repeats the negative.
    for number, event_id, match in (
        (1, 10, 1),
        (2, 20, 2),
        (3, 30, 0),
        (4, 10, 1),
        (5, 11, 1),
        (6, 30, 0),
    ):
        args = {
            "host": "WS-1" if number < 4 else "ws-1",
            "channel": "Security",
            "start": "2026-01-01T00:00:00+00:00",
            "end": "2026-01-01T01:00:00+00:00",
            "event_ids": [event_id] if number != 5 else [10, 11],
            "limit": number,
        }
        call = record(
            "tool_call", tool="replay_query", decision="allow", risk="read", arguments=args
        )
        result = record(
            "tool_result",
            tool="replay_query",
            call=call,
            status="ok",
            record={
                "event_refs": [f"evt:{match:016x}"] if match else [],
                "returned_count": int(bool(match)),
                "events_in_window": 2,
                "gap_count": 0,
            },
        )
        receipts[number] = record(
            "r1_result",
            result=result,
            coverage="covered",
            event_count=int(bool(match)),
            outcome="found" if match else "not_found",
            evidence_id=number,
        )
    # This entry is hash-valid but has no separate issuer receipt.
    record("r1_result", result=result, outcome="not_found", evidence_id=7)
    return b"".join(lines), receipts


@pytest.fixture
def snapshot(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[Snapshot]:
    raw, receipts = _snapshot("case-1")
    path = tmp_path / "static.jsonl"
    path.write_bytes(raw)
    case = CaseFile.open(path)
    head = case.head
    with ReplayStore() as store:
        service = EvidenceService(
            case_file=case, controller=AutonomyController(), scope=Scope.of(), store=store
        )
        store.close()
        # Simulate the live issuer independently of the on-disk records.
        monkeypatch.setattr(service, "_issued", receipts.copy())
        monkeypatch.setattr(ToolRegistry, "call", lambda *a, **kw: pytest.fail("dispatch"))
        monkeypatch.setattr(CaseFile, "append", lambda *a, **kw: pytest.fail("case write"))
        yield service, receipts
    assert case.head == head
    assert path.read_bytes() == raw


def resolve(snapshot: Snapshot, **changes: Any) -> tuple[SweepEvidence, ...]:
    service, refs = snapshot
    params = {
        "trigger_ref": refs[1],
        "areas_by_ref": {refs[2]: "account_review", refs[3]: "log_continuity"},
        "evidence_ids": (2, 3),
    }
    return service.resolve_sweep(**{**params, **changes})


def test_public_resolver_feeds_the_closure_gate(snapshot: Snapshot) -> None:
    _, refs = snapshot
    observations = resolve(snapshot, evidence_ids=(3, 2))
    assert observations == (
        SweepEvidence(2, "case-1", "account_review", Citation(refs[2], Outcome.FOUND)),
        SweepEvidence(3, "case-1", "log_continuity", Citation(refs[3], Outcome.NOT_FOUND)),
    )
    assert r4_closure_sweep(
        case_id="case-1",
        trigger_ref=refs[1],
        checklist=("account_review", "log_continuity"),
        verified=observations,
        evidence_ids=(3, 2),
    ).allowed


@pytest.mark.parametrize(
    "ids",
    [
        (),
        (2, 2),
        (2, 7),
        (2, 88),
        (True, 3),
        (2.0, 3),
        (2, None),
        (2, {"outcome": "found"}),
        [2, 3],
        None,
    ],
)
def test_invalid_or_unissued_selection_returns_no_partial_credit(
    snapshot: Snapshot, ids: object
) -> None:
    assert resolve(snapshot, evidence_ids=ids) == ()


@pytest.mark.parametrize("ids", [(1, 2), (4, 2), (5, 2), (3, 6)])
def test_trigger_and_duplicate_searches_never_count(
    snapshot: Snapshot, ids: tuple[int, int]
) -> None:
    _, refs = snapshot
    bindings = {refs[ids[0]]: "account_review", refs[ids[1]]: "log_continuity"}
    assert resolve(snapshot, areas_by_ref=bindings, evidence_ids=ids) == ()


def test_unbound_or_foreign_records_never_count(snapshot: Snapshot) -> None:
    _, refs = snapshot
    _, foreign = _snapshot("case-2")
    assert resolve(snapshot, trigger_ref=foreign[1]) == ()
    assert resolve(snapshot, areas_by_ref={refs[2]: "account_review"}) == ()
    assert resolve(snapshot, areas_by_ref={refs[2]: "account_review", foreign[3]: "other"}) == ()
    assert resolve(snapshot, areas_by_ref={refs[2]: "same", refs[3]: "same"}) == ()
    assert resolve(snapshot, areas_by_ref={refs[2]: "invalid label", refs[3]: "other"}) == ()


def test_a_valid_hash_and_area_cannot_replace_a_live_receipt(snapshot: Snapshot) -> None:
    service, refs = snapshot
    unissued = service._case.head
    assert (
        resolve(
            snapshot,
            areas_by_ref={refs[2]: "account_review", unissued: "log_continuity"},
            evidence_ids=(2, 7),
        )
        == ()
    )
    assert resolve(snapshot, trigger_ref=unissued) == ()
    service._issued.clear()
    assert resolve(snapshot) == ()


def test_an_issuer_mismatch_stops_resolution(snapshot: Snapshot) -> None:
    service, refs = snapshot
    service._issued[2] = refs[4]
    with pytest.raises(TamperError):
        resolve(snapshot)
    service._issued[2] = "a" * 64
    with pytest.raises(TamperError):
        resolve(snapshot)


def test_ambiguous_receipts_cannot_substitute_an_unselected_id(snapshot: Snapshot) -> None:
    service, refs = snapshot
    service._issued[99] = refs[2]
    with pytest.raises(TamperError):
        resolve(snapshot)


def test_changed_or_damaged_chain_is_never_used(
    snapshot: Snapshot, monkeypatch: pytest.MonkeyPatch
) -> None:
    alternate, _ = _snapshot("case-2")
    with monkeypatch.context() as patch:
        for data in (alternate, alternate[:-1]):
            patch.setattr(Path, "read_bytes", lambda _path, value=data: value)
            with pytest.raises(TamperError):
                resolve(snapshot)
