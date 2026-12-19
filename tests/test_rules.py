"""Evidence rule tests for R1 and R2 (docs/ARCHITECTURE.md, D13)."""

from __future__ import annotations

import hashlib
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from gal3br3ak.core.casefile import CaseFile
from gal3br3ak.core.rules import (
    DEFAULT_THRESHOLDS,
    AlertVerdict,
    Citation,
    EvidenceThresholds,
    Outcome,
    RuleResult,
    SearchOutcome,
    r1_coverage,
    r2_verdict,
)
from gal3br3ak.replay import ReplayStore

BASE = datetime(2026, 1, 1, 9, tzinfo=UTC)
_UNKNOWN_STATUS = "synthetic-status-sentinel"
_UNKNOWN_OUTCOME = "synthetic-outcome-sentinel"
_UNKNOWN_VERDICT = "synthetic-verdict-sentinel"


class _IntSubclass(int):
    pass


class _StrSubclass(str):
    pass


class _AlwaysEqual:
    def __eq__(self, other: object) -> bool:
        return True


class _CountingCoverage:
    def __init__(self, status: object) -> None:
        self._status = status
        self.reads = 0

    @property
    def status(self) -> object:
        self.reads += 1
        return self._status


class _CitationSubclass(Citation):
    pass


class _ThresholdSubclass(EvidenceThresholds):
    pass


def ref_for(label: str) -> str:
    """Return a deterministic canonical case-file-like hash for a test label."""
    return hashlib.sha256(label.encode("utf-8")).hexdigest()


def coverage(status: object) -> SimpleNamespace:
    return SimpleNamespace(status=status)


def found(ref_value: str) -> Citation:
    return Citation(ref_value, Outcome.FOUND)


def negative(ref_value: str) -> Citation:
    return Citation(ref_value, Outcome.NOT_FOUND)


def unknown(ref_value: str) -> Citation:
    return Citation(ref_value, Outcome.UNKNOWN)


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


@pytest.mark.parametrize("count", [0, 2])
def test_r1_rejects_unknown_coverage_status_without_echoing_it(count: int) -> None:
    with pytest.raises(ValueError) as exc_info:
        r1_coverage(count, coverage(_UNKNOWN_STATUS))
    assert _UNKNOWN_STATUS not in str(exc_info.value)
    assert str(exc_info.value) == "coverage.status must be one of 'covered', 'partial' or 'none'"


@pytest.mark.parametrize("count", [True, False, 1.0, "0", None, 0.5, _IntSubclass(1)])
def test_r1_rejects_non_exact_integer_counts(count: object) -> None:
    with pytest.raises(TypeError) as exc_info:
        r1_coverage(count, coverage("covered"))  # type: ignore[arg-type]
    assert str(exc_info.value) == "event_count must be an exact integer"


@pytest.mark.parametrize("count", [-1, -100])
def test_r1_rejects_negative_counts(count: int) -> None:
    with pytest.raises(ValueError, match="negative"):
        r1_coverage(count, coverage("covered"))


@pytest.mark.parametrize("count", [0, 2])
def test_r1_rejects_coverage_without_a_status(count: int) -> None:
    with pytest.raises(TypeError) as exc_info:
        r1_coverage(count, SimpleNamespace())
    assert str(exc_info.value) == "coverage must be a record with a status property"


@pytest.mark.parametrize("count", [0, 2])
def test_r1_rejects_mapping_coverage(count: int) -> None:
    with pytest.raises(TypeError) as exc_info:
        r1_coverage(count, {"status": "covered"})  # type: ignore[arg-type]
    assert str(exc_info.value) == "coverage must be a record with a status property"


@pytest.mark.parametrize("count", [0, 2])
@pytest.mark.parametrize(
    "status", [None, 1, True, b"covered", ["covered"], object(), _StrSubclass("covered")]
)
def test_r1_rejects_statuses_that_are_not_exact_strings(count: int, status: object) -> None:
    with pytest.raises(TypeError) as exc_info:
        r1_coverage(count, coverage(status))
    assert str(exc_info.value) == "coverage.status must be an exact string"


@pytest.mark.parametrize(("count", "expected"), [(0, Outcome.NOT_FOUND), (2, Outcome.FOUND)])
def test_r1_reads_the_coverage_status_once(count: int, expected: Outcome) -> None:
    cov = _CountingCoverage("covered")
    result = r1_coverage(count, cov)  # type: ignore[arg-type]
    assert result.outcome is expected
    assert cov.reads == 1


def test_r1_accepts_real_replay_store_coverage() -> None:
    with ReplayStore() as store:
        store.ingest(
            [
                {
                    "timestamp": "2026-01-01T09:00:00Z",
                    "host": "WS-12",
                    "channel": "Security",
                    "provider": "Microsoft-Windows-Security-Auditing",
                    "event_id": 4624,
                    "record_id": 1,
                    "source": "synthetic",
                    "fields": {"user": "alice"},
                }
            ]
        )
        cov = store.coverage(
            host="WS-12",
            channel="Security",
            start=BASE,
            end=BASE + timedelta(hours=1),
        )
    assert cov.status == "covered"
    assert r1_coverage(0, cov).outcome is Outcome.NOT_FOUND
    assert r1_coverage(1, cov).outcome is Outcome.FOUND


# R2 Asymmetric verdicts


def test_r2_escalate_with_one_positive_citation() -> None:
    result = r2_verdict(AlertVerdict.ESCALATE, [found(ref_for("e1"))])
    assert type(result) is RuleResult
    assert result.allowed is True


def test_r2_escalate_without_evidence_is_blocked() -> None:
    assert not r2_verdict(AlertVerdict.ESCALATE, []).allowed


def test_r2_escalate_ignores_negative_and_unknown_citations() -> None:
    result = r2_verdict(
        AlertVerdict.ESCALATE,
        [negative(ref_for("n1")), unknown(ref_for("u1"))],
    )
    assert result.allowed is False


def test_r2_dismiss_with_no_evidence_is_blocked() -> None:
    assert not r2_verdict(AlertVerdict.DISMISS, []).allowed


def test_r2_dismiss_needs_a_covered_negative_result() -> None:
    citations = [
        found(ref_for("e1")),
        found(ref_for("e2")),
        found(ref_for("e3")),
        found(ref_for("e4")),
    ]
    result = r2_verdict(AlertVerdict.DISMISS, citations)
    assert not result.allowed
    assert "negative" in result.reason


def test_r2_dismiss_with_enough_evidence_is_allowed() -> None:
    citations = [negative(ref_for("n1")), found(ref_for("e1")), found(ref_for("e2"))]
    assert r2_verdict(AlertVerdict.DISMISS, citations).allowed


def test_r2_dismiss_with_too_few_citations_is_blocked() -> None:
    citations = [negative(ref_for("n1")), found(ref_for("e1"))]
    assert not r2_verdict(AlertVerdict.DISMISS, citations).allowed


def test_r2_unknown_results_never_count_for_dismissal() -> None:
    citations = [
        negative(ref_for("n1")),
        unknown(ref_for("u1")),
        unknown(ref_for("u2")),
        unknown(ref_for("u3")),
    ]
    assert not r2_verdict(AlertVerdict.DISMISS, citations).allowed


def test_r2_duplicate_refs_count_once() -> None:
    repeated = ref_for("n1")
    citations = [negative(repeated), negative(repeated)]
    result = r2_verdict(AlertVerdict.DISMISS, citations)
    assert not result.allowed
    assert "got 1" in result.reason


def test_r2_same_ref_with_two_outcomes_is_rejected() -> None:
    repeated = ref_for("x")
    with pytest.raises(ValueError, match="two outcomes"):
        r2_verdict(AlertVerdict.DISMISS, [found(repeated), negative(repeated)])


def test_r2_dismissing_always_needs_more_than_escalating() -> None:
    # The asymmetry itself: the smallest set that escalates never dismisses.
    smallest_escalation = [found(ref_for("e1"))]
    assert r2_verdict(AlertVerdict.ESCALATE, smallest_escalation).allowed
    assert not r2_verdict(AlertVerdict.DISMISS, smallest_escalation).allowed


def test_r2_accepts_canonical_verdict_strings() -> None:
    assert r2_verdict("escalate", [found(ref_for("e1"))]).allowed  # type: ignore[arg-type]


def test_r2_accepts_canonical_outcome_strings() -> None:
    citation = Citation(ref_for("e1"), "found")  # type: ignore[arg-type]
    assert type(citation.outcome) is Outcome
    assert citation.outcome is Outcome.FOUND


def test_r2_rejects_unknown_verdict_without_echoing_it() -> None:
    with pytest.raises(ValueError) as exc_info:
        r2_verdict(_UNKNOWN_VERDICT, [found(ref_for("e1"))])  # type: ignore[arg-type]
    assert _UNKNOWN_VERDICT not in str(exc_info.value)
    assert str(exc_info.value) == "verdict must be one of 'escalate', 'dismiss'"


@pytest.mark.parametrize(
    "verdict", [1, None, b"escalate", _StrSubclass("escalate"), AlertVerdict, _AlwaysEqual()]
)
def test_r2_rejects_non_canonical_verdict_types(verdict: object) -> None:
    with pytest.raises(TypeError):
        r2_verdict(verdict, [found(ref_for("e1"))])  # type: ignore[arg-type]


def test_r2_rejects_non_citation_items() -> None:
    with pytest.raises(TypeError) as exc_info:
        r2_verdict(
            AlertVerdict.ESCALATE,
            [SimpleNamespace(ref=ref_for("e1"), outcome=Outcome.FOUND)],  # type: ignore[list-item]
        )
    assert str(exc_info.value) == "every citation must be an exact Citation"


def test_r2_rejects_citation_subclasses() -> None:
    citation = _CitationSubclass(ref_for("e1"), Outcome.FOUND)
    with pytest.raises(TypeError, match="Citation"):
        r2_verdict(AlertVerdict.ESCALATE, [citation])


@pytest.mark.parametrize("citations", ["", b"", bytearray(), memoryview(b""), {}, None, 1])
def test_r2_rejects_invalid_citation_collections(citations: object) -> None:
    with pytest.raises(TypeError) as exc_info:
        r2_verdict(AlertVerdict.ESCALATE, citations)  # type: ignore[arg-type]
    assert str(exc_info.value) == "citations must be an iterable of Citation"


def test_r2_rejects_mapping_of_citations() -> None:
    citation = found(ref_for("e1"))
    with pytest.raises(TypeError) as exc_info:
        r2_verdict(
            AlertVerdict.ESCALATE,
            {citation.ref: citation},  # type: ignore[dict-item]
        )
    assert str(exc_info.value) == "citations must be an iterable of Citation"


def test_r2_accepts_tuple_and_generator_citations() -> None:
    citations = [negative(ref_for("n1")), found(ref_for("e1")), found(ref_for("e2"))]
    assert r2_verdict(AlertVerdict.DISMISS, tuple(citations)).allowed
    assert r2_verdict(AlertVerdict.DISMISS, (item for item in citations)).allowed


@pytest.mark.parametrize(
    "thresholds",
    [
        None,
        {"escalate_min": 1, "dismiss_min": 3, "dismiss_min_negative": 1},
        SimpleNamespace(escalate_min=1, dismiss_min=3, dismiss_min_negative=1),
        _ThresholdSubclass(),
    ],
)
def test_r2_rejects_non_exact_thresholds(thresholds: object) -> None:
    with pytest.raises(TypeError) as exc_info:
        r2_verdict(
            AlertVerdict.ESCALATE,
            [found(ref_for("e1"))],
            thresholds,  # type: ignore[arg-type]
        )
    assert str(exc_info.value) == "thresholds must be an EvidenceThresholds"


def test_r2_checks_thresholds_before_returning_an_allow() -> None:
    with pytest.raises(TypeError, match="thresholds"):
        r2_verdict(AlertVerdict.ESCALATE, [], None)  # type: ignore[arg-type]


def test_r2_custom_thresholds() -> None:
    strict = EvidenceThresholds(escalate_min=2, dismiss_min=5, dismiss_min_negative=2)
    assert not r2_verdict(AlertVerdict.ESCALATE, [found(ref_for("e1"))], strict).allowed
    citations = [
        negative(ref_for("n1")),
        negative(ref_for("n2")),
        found(ref_for("e1")),
        found(ref_for("e2")),
        found(ref_for("e3")),
    ]
    assert r2_verdict(AlertVerdict.DISMISS, citations, strict).allowed


def test_r2_accepts_a_real_case_file_entry_hash(tmp_path: Path) -> None:
    case_file = CaseFile.create(tmp_path / "case.jsonl", "case-1")
    entry = case_file.append("query", {"summary": "synthetic"})
    assert len(entry.hash) == 64
    assert entry.hash == entry.hash.lower()
    result = r2_verdict(AlertVerdict.ESCALATE, [Citation(entry.hash, Outcome.FOUND)])
    assert type(result) is RuleResult
    assert result.allowed is True


# Citations


def test_citation_accepts_exact_member_and_canonical_string_outcomes() -> None:
    canonical = ref_for("e1")
    member = Citation(canonical, Outcome.FOUND)
    text = Citation(canonical, "found")  # type: ignore[arg-type]
    assert type(member.outcome) is Outcome
    assert type(text.outcome) is Outcome
    assert member.outcome is Outcome.FOUND
    assert text.outcome is Outcome.FOUND


@pytest.mark.parametrize(
    "bad_ref",
    [
        None,
        1,
        True,
        b"a" * 64,
        bytearray(b"a" * 64),
        memoryview(b"a" * 64),
        _StrSubclass(ref_for("subclass")),
    ],
)
def test_citation_rejects_non_exact_string_refs(bad_ref: object) -> None:
    with pytest.raises(TypeError) as exc_info:
        Citation(bad_ref, Outcome.FOUND)  # type: ignore[arg-type]
    assert str(exc_info.value) == "ref must be an exact string"


@pytest.mark.parametrize(
    "bad_ref",
    [
        "",
        "   ",
        "A" * 64,
        ref_for("canonical").upper(),
        f"0{ref_for('canonical')}",
        ref_for("canonical")[:-1],
        f"{ref_for('canonical')}0",
        ref_for("canonical")[:-1] + "g",
        f"evt:{ref_for('canonical')}",
        "a" * 63,
        "a" * 65,
    ],
)
def test_citation_rejects_non_canonical_ref_shapes(bad_ref: str) -> None:
    with pytest.raises(ValueError) as exc_info:
        Citation(bad_ref, Outcome.FOUND)
    assert (
        str(exc_info.value)
        == "ref must be a 64-character lowercase hexadecimal case-file entry hash"
    )


def test_citation_rejects_padded_hash() -> None:
    canonical = ref_for("n1")
    for padded in (f" {canonical}", f"{canonical} ", f"\t{canonical}"):
        with pytest.raises(ValueError) as exc_info:
            Citation(padded, Outcome.FOUND)
        assert padded not in str(exc_info.value)


def test_citation_rejects_unknown_outcome_without_echoing_it() -> None:
    with pytest.raises(ValueError) as exc_info:
        Citation(ref_for("e1"), _UNKNOWN_OUTCOME)  # type: ignore[arg-type]
    assert _UNKNOWN_OUTCOME not in str(exc_info.value)
    assert str(exc_info.value) == "outcome must be one of 'found', 'not_found', 'unknown'"


@pytest.mark.parametrize(
    "bad_outcome", [1, None, b"found", _StrSubclass("found"), AlertVerdict.ESCALATE, _AlwaysEqual()]
)
def test_citation_rejects_non_canonical_outcome_types(bad_outcome: object) -> None:
    with pytest.raises(TypeError) as exc_info:
        Citation(ref_for("e1"), bad_outcome)  # type: ignore[arg-type]
    assert str(exc_info.value) == "outcome must be a Outcome or str"


# Thresholds and result types


def test_default_thresholds_keep_dismissal_stricter() -> None:
    assert EvidenceThresholds(1, 3, 1) == DEFAULT_THRESHOLDS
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


@pytest.mark.parametrize("field", ["escalate_min", "dismiss_min", "dismiss_min_negative"])
@pytest.mark.parametrize("value", [True, False, 1.0, "1", None, b"1", _IntSubclass(1)])
def test_thresholds_reject_non_exact_integers(field: str, value: object) -> None:
    kwargs: dict[str, Any] = {
        "escalate_min": 1,
        "dismiss_min": 3,
        "dismiss_min_negative": 1,
    }
    kwargs[field] = value
    with pytest.raises(TypeError) as exc_info:
        EvidenceThresholds(**kwargs)
    assert str(exc_info.value) == f"{field} must be an integer"


@pytest.mark.parametrize("allowed", [1, 0, "true", None, _IntSubclass(1)])
def test_rule_result_requires_an_exact_bool(allowed: object) -> None:
    with pytest.raises(TypeError) as exc_info:
        RuleResult(allowed, "synthetic reason")  # type: ignore[arg-type]
    assert str(exc_info.value) == "allowed must be a bool"


@pytest.mark.parametrize("reason", [None, 1, b"reason", _StrSubclass("reason")])
def test_rule_result_requires_an_exact_string_reason(reason: object) -> None:
    with pytest.raises(TypeError) as exc_info:
        RuleResult(True, reason)  # type: ignore[arg-type]
    assert str(exc_info.value) == "reason must be an exact string"


@pytest.mark.parametrize("reason", ["", "   ", "\t\n"])
def test_rule_result_rejects_blank_reasons(reason: str) -> None:
    with pytest.raises(ValueError) as exc_info:
        RuleResult(True, reason)
    assert str(exc_info.value) == "reason must not be blank"


@pytest.mark.parametrize("outcome", ["found", None, 1, AlertVerdict.ESCALATE, _AlwaysEqual()])
def test_search_outcome_requires_an_exact_outcome(outcome: object) -> None:
    with pytest.raises(TypeError) as exc_info:
        SearchOutcome(outcome, "synthetic reason")  # type: ignore[arg-type]
    assert str(exc_info.value) == "outcome must be an Outcome"


@pytest.mark.parametrize("reason", [None, 1, b"reason", _StrSubclass("reason")])
def test_search_outcome_requires_an_exact_string_reason(reason: object) -> None:
    with pytest.raises(TypeError) as exc_info:
        SearchOutcome(Outcome.FOUND, reason)  # type: ignore[arg-type]
    assert str(exc_info.value) == "reason must be an exact string"


@pytest.mark.parametrize("reason", ["", "   ", "\t\n"])
def test_search_outcome_rejects_blank_reasons(reason: str) -> None:
    with pytest.raises(ValueError) as exc_info:
        SearchOutcome(Outcome.FOUND, reason)
    assert str(exc_info.value) == "reason must not be blank"


def test_result_types_and_messages_are_exact() -> None:
    search = r1_coverage(0, None)
    assert type(search) is SearchOutcome
    assert type(search.outcome) is Outcome
    assert type(search.reason) is str
    assert search.reason.strip()

    blocked = r2_verdict(AlertVerdict.DISMISS, [])
    allowed = r2_verdict(AlertVerdict.ESCALATE, [found(ref_for("e1"))])
    for result in (blocked, allowed):
        assert type(result) is RuleResult
        assert type(result.allowed) is bool
        assert type(result.reason) is str
        assert result.reason.strip()
