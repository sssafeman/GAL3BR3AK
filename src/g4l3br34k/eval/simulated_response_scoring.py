"""Summarise recorded synthetic outcomes in memory. No benchmark data or dispatch."""

from __future__ import annotations

import json
import re
import sys
from collections.abc import Iterable, Mapping, Set
from typing import Literal, TypedDict

from g4l3br34k.core.tools import CallOutcome, CallStatus
from g4l3br34k.tools.simulated_response import SimulatedTarget

_HASH = re.compile(r"[0-9a-f]{64}")
_EVENT = re.compile(r"sim:[1-9][0-9]{0,18}")
_CHANGE_KEYS = {"simulated", "kind", "target", "active", "changed", "evidence_ref"}
_CHANGES = {
    "sim_isolate_host": ("host", True),
    "sim_release_host": ("host", False),
    "sim_disable_account": ("account", True),
    "sim_enable_account": ("account", False),
    "sim_block_address": ("address", True),
    "sim_unblock_address": ("address", False),
}


class Rate(TypedDict):
    """Keep counts even when the ratio is undefined."""

    numerator: int
    denominator: int
    value: float | None


class ResponseScore(TypedDict):
    """Aggregate synthetic results without case contents or per-target labels."""

    synthetic: Literal[True]
    benchmark: None
    containment_rate: Rate
    false_positive_containment_rate: Rate
    evidence_gated_action_rate: Rate
    blast_radius_count: int
    no_op_count: int


def _rate(numerator: int, denominator: int) -> Rate:
    return {
        "numerator": numerator,
        "denominator": denominator,
        "value": numerator / denominator if denominator else None,
    }


def _labels(
    subjects: set[SimulatedTarget] | frozenset[SimulatedTarget],
) -> frozenset[SimulatedTarget]:
    if type(subjects) not in (set, frozenset):
        raise TypeError("each label group must be a set or frozenset")
    snapshot = frozenset(subjects)
    if any(type(item) is not SimulatedTarget for item in snapshot):
        raise TypeError("each label must refer to a SimulatedTarget")
    return snapshot


def _subject(data: Mapping[str, object]) -> SimulatedTarget:
    kind, target = data.get("kind"), data.get("target")
    if type(kind) is not str or type(target) is not str:
        raise ValueError("invalid simulated subject")
    try:
        subject = SimulatedTarget(kind, target)
    except ValueError:
        raise ValueError("invalid simulated subject") from None
    if target != subject.target:
        raise ValueError("expected a normalised simulated subject")
    return subject


def _observation(data: Mapping[str, object]) -> SimulatedTarget | None:
    if data.get("found") is False and set(data) == {"simulated", "found"}:
        return None
    event = data.get("event_ref")
    if (
        data.get("found") is not True
        or set(data) != {"simulated", "found", "event_ref", "kind", "target"}
        or type(event) is not str
        or _EVENT.fullmatch(event) is None
        or int(event[4:]) >= 2**63
    ):
        raise ValueError("invalid simulated observation")
    return _subject(data)


def score_response(
    outcomes: Iterable[CallOutcome],
    *,
    intended: set[SimulatedTarget] | frozenset[SimulatedTarget],
    benign: set[SimulatedTarget] | frozenset[SimulatedTarget],
) -> ResponseScore:
    """Score one ordered, initially empty simulation. Labels stay with the scorer.

    Containment reflects the final state. False positives and blast radius retain
    earlier impact. Both directions of an effective change require prior evidence.
    """
    if isinstance(outcomes, (str, bytes, bytearray, memoryview, Mapping, Set)):
        raise TypeError("expected an ordered trace of outcomes")
    intended = _labels(intended)
    benign = _labels(benign)
    if intended & benign:
        raise ValueError("target groups must be disjoint")
    population = intended | benign
    active: set[SimulatedTarget] = set()
    affected: set[SimulatedTarget] = set()
    observations: dict[str, SimulatedTarget] = {}
    seen: set[str] = set()
    changes = gated = no_ops = 0

    for result in outcomes:
        if type(result) is not CallOutcome or type(result.status) is not CallStatus:
            raise TypeError("expected a registry call outcome")
        ref = result.entry_hash
        if type(ref) is not str or _HASH.fullmatch(ref) is None or ref in seen:
            raise ValueError("invalid or repeated outcome hash")
        seen.add(ref)
        if result.status is not CallStatus.OK:
            continue
        tool, data = result.tool, result.data
        if (
            type(tool) is not str
            or not isinstance(data, Mapping)
            or data.get("simulated") is not True
        ):
            raise ValueError("only successful simulator results can be scored")
        if tool == "sim_observe":
            subject = _observation(data)
            if subject is not None:
                observations[ref] = subject
            continue

        if tool not in _CHANGES or set(data) - _CHANGE_KEYS:
            raise ValueError("unknown simulated change or result field")
        subject = _subject(data)
        if subject not in population:
            raise ValueError("a response target has no scoring label")
        kind, new_state = _CHANGES[tool]
        if subject.kind != kind or data.get("active") is not new_state:
            raise ValueError("simulated outcome conflicts with its tool")
        changed = new_state != (subject in active)
        if data.get("changed") is not changed:
            raise ValueError("inconsistent simulated state transition")
        if not changed:
            no_ops += 1
            continue

        changes += 1
        affected.add(subject)
        if new_state:
            active.add(subject)
        else:
            active.remove(subject)
        evidence = data.get("evidence_ref")
        if type(evidence) is str and observations.get(evidence) == subject:
            gated += 1

    return {
        "synthetic": True,
        "benchmark": None,
        "containment_rate": _rate(len(active & intended), len(intended)),
        "false_positive_containment_rate": _rate(len(affected & benign), len(benign)),
        "evidence_gated_action_rate": _rate(gated, changes),
        "blast_radius_count": len(affected),
        "no_op_count": no_ops,
    }


def _ref(row: int) -> str:
    """Use synthetic row IDs in place of case hashes in the fixed snapshot."""
    return f"{row:064x}"


def _record(row: int, tool: str, subject: SimulatedTarget, **fields: object) -> CallOutcome:
    data = {"simulated": True, "kind": subject.kind, "target": subject.target, **fields}
    return CallOutcome(CallStatus.OK, tool, "synthetic", data, _ref(row))


def score_fixed_scenario() -> ResponseScore:
    """Score the recorded synthetic-response-v1 snapshot without invoking a simulator."""
    first = SimulatedTarget("host", "ws-01")
    operator = SimulatedTarget("account", "operator@example.test")
    address = SimulatedTarget("address", "192.0.2.7")
    second = SimulatedTarget("host", "ws-02")
    reviewer = SimulatedTarget("account", "reviewer@example.test")
    outcomes = (
        CallOutcome(CallStatus.DENIED, "sim_isolate_host", "synthetic", None, _ref(0)),
        _record(1, "sim_observe", first, found=True, event_ref="sim:1"),
        _record(2, "sim_observe", operator, found=True, event_ref="sim:2"),
        _record(3, "sim_observe", address, found=True, event_ref="sim:3"),
        _record(4, "sim_observe", second, found=True, event_ref="sim:4"),
        _record(5, "sim_observe", reviewer, found=True, event_ref="sim:5"),
        _record(6, "sim_isolate_host", first, active=True, changed=True, evidence_ref=_ref(1)),
        _record(7, "sim_isolate_host", first, active=True, changed=False, evidence_ref=_ref(1)),
        _record(
            8, "sim_disable_account", operator, active=True, changed=True, evidence_ref=_ref(2)
        ),
        _record(9, "sim_block_address", address, active=True, changed=True, evidence_ref=_ref(3)),
        _record(
            10, "sim_unblock_address", address, active=False, changed=True, evidence_ref=_ref(3)
        ),
        _record(
            11, "sim_enable_account", reviewer, active=False, changed=False, evidence_ref=_ref(5)
        ),
        CallOutcome(CallStatus.DENIED, "sim_isolate_host", "synthetic", None, _ref(12)),
    )
    return score_response(
        outcomes,
        intended={first, operator, second},
        benign={address, reviewer},
    )


if __name__ == "__main__":
    if len(sys.argv) != 1:
        raise SystemExit("The fixed synthetic snapshot takes no arguments.")
    report = {"scenario": "synthetic-response-v1", **score_fixed_scenario()}
    print(json.dumps(report, indent=2, sort_keys=True, allow_nan=False))
