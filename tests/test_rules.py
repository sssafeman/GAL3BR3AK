"""Evidence rule tests for R1 and R2 (docs/ARCHITECTURE.md, D13)."""

from types import SimpleNamespace

import pytest

from g4l3br34k.core.rules import (
    DEFAULT_THRESHOLDS,
    AlertVerdict,
    Citation,
    EvidenceThresholds,
    Outcome,
    r1_coverage,
    r2_verdict,
)


def coverage(status: str) -> SimpleNamespace:
    return SimpleNamespace(status=status)


def found(ref: str) -> Citation:
    return Citation(ref, Outcome.FOUND)


def negative(ref: str) -> Citation:
    return Citation(ref, Outcome.NOT_FOUND)


def unknown(ref: str) -> Citation:
    return Citation(ref, Outcome.UNKNOWN)


# R1 Coverage


def test_r1_events_mean_found_whatever_the_coverage() -> None:
    for cov in (None, coverage("covered"), coverage("partial"), coverage("none")):
        assert r1_coverage(2, cov).outcome is Outcome.FOUND


def test_r1_empty_and_covered_is_not_found() -> None:
    assert r1_coverage(0, coverage("covered")).outcome is Outcome.NOT_FOUND


@pytest.mark.parametrize("status", ["partial", "none"])
def test_r1_empty_with_incomplete_coverage_is_unknown(status: str) -> None:
    result = r1_coverage(0, coverage(status))
    assert result.outcome is Outcome.UNKNOWN
    assert status in result.reason


def test_r1_empty_without_coverage_check_is_unknown() -> None:
    assert r1_coverage(0, None).outcome is Outcome.UNKNOWN


def test_r1_rejects_unknown_coverage_status() -> None:
    with pytest.raises(ValueError, match="coverage status"):
        r1_coverage(0, coverage("mostly"))


@pytest.mark.parametrize("count", [True, 1.0, "0", None])
def test_r1_rejects_non_integer_counts(count: object) -> None:
    with pytest.raises(TypeError):
        r1_coverage(count, coverage("covered"))  # type: ignore[arg-type]


def test_r1_rejects_negative_counts() -> None:
    with pytest.raises(ValueError, match="negative"):
        r1_coverage(-1, coverage("covered"))


# R2 Asymmetric verdicts


def test_r2_escalate_with_one_positive_citation() -> None:
    assert r2_verdict(AlertVerdict.ESCALATE, [found("e1")]).allowed


def test_r2_escalate_without_evidence_is_blocked() -> None:
    assert not r2_verdict(AlertVerdict.ESCALATE, []).allowed


def test_r2_escalate_ignores_negative_and_unknown_citations() -> None:
    result = r2_verdict(AlertVerdict.ESCALATE, [negative("n1"), unknown("u1")])
    assert not result.allowed


def test_r2_dismiss_with_no_evidence_is_blocked() -> None:
    assert not r2_verdict(AlertVerdict.DISMISS, []).allowed


def test_r2_dismiss_needs_a_covered_negative_result() -> None:
    citations = [found("e1"), found("e2"), found("e3"), found("e4")]
    result = r2_verdict(AlertVerdict.DISMISS, citations)
    assert not result.allowed
    assert "negative" in result.reason


def test_r2_dismiss_with_enough_evidence_is_allowed() -> None:
    citations = [negative("n1"), found("e1"), found("e2")]
    assert r2_verdict(AlertVerdict.DISMISS, citations).allowed


def test_r2_dismiss_with_too_few_citations_is_blocked() -> None:
    citations = [negative("n1"), found("e1")]
    assert not r2_verdict(AlertVerdict.DISMISS, citations).allowed


def test_r2_unknown_results_never_count_for_dismissal() -> None:
    citations = [negative("n1"), unknown("u1"), unknown("u2"), unknown("u3")]
    assert not r2_verdict(AlertVerdict.DISMISS, citations).allowed


def test_r2_duplicate_refs_count_once() -> None:
    citations = [negative("n1"), negative("n1"), negative(" n1 ")]
    assert not r2_verdict(AlertVerdict.DISMISS, citations).allowed


def test_r2_same_ref_with_two_outcomes_is_rejected() -> None:
    with pytest.raises(ValueError, match="two outcomes"):
        r2_verdict(AlertVerdict.DISMISS, [found("x"), negative("x")])


def test_r2_dismissing_always_needs_more_than_escalating() -> None:
    # The asymmetry itself: the smallest set that escalates never dismisses.
    smallest_escalation = [found("e1")]
    assert r2_verdict(AlertVerdict.ESCALATE, smallest_escalation).allowed
    assert not r2_verdict(AlertVerdict.DISMISS, smallest_escalation).allowed


def test_r2_accepts_verdict_strings() -> None:
    assert r2_verdict("escalate", [found("e1")]).allowed  # type: ignore[arg-type]


def test_r2_rejects_unknown_verdict() -> None:
    with pytest.raises(ValueError):
        r2_verdict("close", [found("e1")])  # type: ignore[arg-type]


def test_r2_rejects_non_citations() -> None:
    with pytest.raises(TypeError):
        r2_verdict(AlertVerdict.ESCALATE, ["e1"])  # type: ignore[list-item]


def test_r2_custom_thresholds() -> None:
    strict = EvidenceThresholds(escalate_min=2, dismiss_min=5, dismiss_min_negative=2)
    assert not r2_verdict(AlertVerdict.ESCALATE, [found("e1")], strict).allowed
    citations = [negative("n1"), negative("n2"), found("e1"), found("e2"), found("e3")]
    assert r2_verdict(AlertVerdict.DISMISS, citations, strict).allowed


# Thresholds and citations


def test_default_thresholds_keep_dismissal_stricter() -> None:
    assert DEFAULT_THRESHOLDS.dismiss_min > DEFAULT_THRESHOLDS.escalate_min
    assert DEFAULT_THRESHOLDS.dismiss_min_negative >= 1


@pytest.mark.parametrize(
    ("escalate_min", "dismiss_min", "dismiss_min_negative"),
    [
        (0, 3, 1),
        (1, 1, 1),
        (2, 2, 1),
        (1, 3, 0),
        (1, 3, 4),
    ],
)
def test_thresholds_reject_weak_settings(
    escalate_min: int, dismiss_min: int, dismiss_min_negative: int
) -> None:
    with pytest.raises(ValueError):
        EvidenceThresholds(escalate_min, dismiss_min, dismiss_min_negative)


def test_thresholds_reject_non_integers() -> None:
    with pytest.raises(TypeError):
        EvidenceThresholds(escalate_min=True)  # type: ignore[arg-type]


@pytest.mark.parametrize("ref", ["", "   "])
def test_citation_rejects_blank_refs(ref: str) -> None:
    with pytest.raises(ValueError):
        Citation(ref, Outcome.FOUND)


def test_citation_rejects_unknown_outcome() -> None:
    with pytest.raises(ValueError):
        Citation("e1", "maybe")  # type: ignore[arg-type]
