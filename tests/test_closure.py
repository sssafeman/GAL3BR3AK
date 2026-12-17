"""Synthetic checks for R4. No case files, tools or transport are involved."""

from dataclasses import replace

import pytest

from g4l3br34k.closure import SweepEvidence, r4_closure_sweep
from g4l3br34k.core.rules import Citation, Outcome, RuleResult

AREAS = ("account_review", "log_continuity")
TRIGGER = "a" * 64
FIRST = SweepEvidence(11, "case-1", AREAS[0], Citation("b" * 64, Outcome.FOUND))
SECOND = SweepEvidence(12, "case-1", AREAS[1], Citation("c" * 64, Outcome.NOT_FOUND))
MARKER = "synthetic-untrusted-marker"


def sweep(**overrides: object) -> RuleResult:
    arguments = {
        "case_id": "case-1",
        "trigger_ref": TRIGGER,
        "checklist": AREAS,
        "verified": (FIRST, SECOND),
        "evidence_ids": (11, 12),
    }
    return r4_closure_sweep(**{**arguments, **overrides})


def test_complete_sweep_is_independent_of_order() -> None:
    result = sweep()
    assert type(result) is RuleResult
    assert result.allowed is True
    assert result == sweep(evidence_ids=(12, 11), verified=(SECOND, FIRST))
    assert sweep(checklist=(AREAS[1],), evidence_ids=(12,)).allowed is True


@pytest.mark.parametrize(
    "checklist", [(), (AREAS[0], *AREAS), ("",), (" log_continuity",), (True,), AREAS[0], None]
)
def test_empty_duplicate_or_malformed_checklist_blocks_closure(checklist: object) -> None:
    assert sweep(checklist=checklist).allowed is False


@pytest.mark.parametrize(
    "ids",
    [
        (),
        (11,),
        (11, 11),
        (11, 12, 11),
        (11, 12, 100),
        (11, 100),
        (11, 12.0),
        (11, SECOND),
        (11, SECOND.citation.ref),
        (11, {"trusted": True, "evidence_id": 12, "area": MARKER}),
        {11: FIRST, 12: SECOND},
        None,
    ],
)
def test_only_distinct_resolved_ids_can_receive_credit(ids: object) -> None:
    result = sweep(evidence_ids=ids)
    assert result.allowed is False
    assert MARKER not in result.reason


@pytest.mark.parametrize(
    "second",
    [
        replace(SECOND, case_id="case-2"),
        replace(SECOND, evidence_id=12.0),
        replace(SECOND, citation={"ref": SECOND.citation.ref, "outcome": "found"}),
        replace(SECOND, area="other_area"),
        replace(SECOND, area=FIRST.area),
        replace(SECOND, citation=FIRST.citation),
        replace(SECOND, citation=Citation(FIRST.citation.ref, Outcome.NOT_FOUND)),
        replace(SECOND, citation=Citation(TRIGGER, Outcome.FOUND)),
        replace(SECOND, citation=Citation(SECOND.citation.ref, Outcome.UNKNOWN)),
        {"trusted": True, "evidence_id": 12, "area": MARKER},
    ],
)
def test_foreign_reused_unknown_or_untyped_evidence_blocks_closure(second: object) -> None:
    result = sweep(verified=(FIRST, second))
    assert result.allowed is False
    assert MARKER not in result.reason


def test_duplicate_areas_and_ambiguous_ids_block_even_with_full_coverage() -> None:
    other = replace(FIRST, evidence_id=13, citation=Citation("d" * 64, Outcome.FOUND))
    assert not sweep(verified=(FIRST, SECOND, other), evidence_ids=(11, 12, 13)).allowed
    assert not sweep(verified=(FIRST, SECOND, replace(other, evidence_id=11))).allowed
    assert not sweep(verified=(FIRST, SECOND, replace(FIRST, evidence_id=13))).allowed


def test_bool_cannot_select_an_integer_id() -> None:
    verified = (replace(FIRST, evidence_id=1), SECOND)
    assert not sweep(verified=verified, evidence_ids=(True, 12)).allowed


@pytest.mark.parametrize("bad", [None, {}, (FIRST,), (FIRST, SECOND, None)])
def test_incomplete_or_malformed_trust_input_never_counts(bad: object) -> None:
    assert not sweep(verified=bad).allowed


def test_arbitrary_case_identifiers_cannot_make_foreign_evidence_local() -> None:
    assert not sweep(case_id="case-2").allowed
    assert not sweep(case_id="").allowed


@pytest.mark.parametrize("bad", [None, MARKER, "A" * 64, "b" * 63])
def test_invalid_trigger_never_disables_exclusion(bad: object) -> None:
    assert not sweep(trigger_ref=bad).allowed
