"""Evidence rules R1 and R2. See docs/ARCHITECTURE.md and D13.

R1 Coverage: an empty result only counts as "not found" when the data source
covers the host, channel and time window that were searched. Otherwise the
outcome is "unknown".

R2 Asymmetric verdicts: dismissing an alert needs more cited evidence than
escalating it, and a dismissal must cite at least one negative result that
passed R1.

This module does not import the replay store. A coverage record is any
non-mapping object whose ``status`` attribute is exactly "covered", "partial" or
"none".

Citation references are canonical case-file entry hashes. This module validates
the reference syntax only. It cannot prove that an entry exists.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from enum import StrEnum
from typing import Protocol

from g4l3br34k.core.types import coerce_enum

_COVERAGE_STATUSES: frozenset[str] = frozenset({"covered", "partial", "none"})
_CITATION_REF_PATTERN = re.compile(r"[0-9a-f]{64}")


class Outcome(StrEnum):
    """What a search result means after R1."""

    FOUND = "found"
    """At least one matching event."""

    NOT_FOUND = "not_found"
    """No matching event, and the data source covers the search."""

    UNKNOWN = "unknown"
    """No matching event, but coverage is missing or incomplete."""


class AlertVerdict(StrEnum):
    """What the agent proposes to do with an alert."""

    ESCALATE = "escalate"
    DISMISS = "dismiss"


class CoverageLike(Protocol):
    """The part of a coverage report that R1 needs."""

    @property
    def status(self) -> str: ...


def _require_reason(reason: object) -> None:
    if type(reason) is not str:
        raise TypeError("reason must be an exact string")
    if not reason.strip():
        raise ValueError("reason must not be blank")


@dataclass(frozen=True)
class RuleResult:
    """Whether a rule allows a step, and a short plain English reason."""

    allowed: bool
    reason: str

    def __post_init__(self) -> None:
        if type(self.allowed) is not bool:
            raise TypeError("allowed must be a bool")
        _require_reason(self.reason)


@dataclass(frozen=True)
class SearchOutcome:
    """The R1 outcome of one search and the reason for it."""

    outcome: Outcome
    reason: str

    def __post_init__(self) -> None:
        if type(self.outcome) is not Outcome:
            raise TypeError("outcome must be an Outcome")
        _require_reason(self.reason)


def _coverage_status(coverage: object) -> str:
    if isinstance(coverage, Mapping):
        raise TypeError("coverage must be a record with a status property")
    try:
        status = coverage.status  # type: ignore[attr-defined]
    except AttributeError:
        raise TypeError("coverage must be a record with a status property") from None
    if type(status) is not str:
        raise TypeError("coverage.status must be an exact string")
    if status not in _COVERAGE_STATUSES:
        raise ValueError("coverage.status must be one of 'covered', 'partial' or 'none'")
    return status


def r1_coverage(event_count: int, coverage: CoverageLike | None) -> SearchOutcome:
    """Classify a search result under R1.

    A non-None coverage record is checked even when the event count is positive.

    Raise:
        TypeError: if event_count is not an exact int, or coverage is not a
            record with an exact string status.
        ValueError: if event_count is negative or the coverage status is unknown.
    """
    if type(event_count) is not int:
        raise TypeError("event_count must be an exact integer")
    if event_count < 0:
        raise ValueError("event_count cannot be negative")
    status = None if coverage is None else _coverage_status(coverage)
    if event_count > 0:
        return SearchOutcome(Outcome.FOUND, "the search matched at least one event")
    if status is None:
        return SearchOutcome(Outcome.UNKNOWN, "no coverage check was made for this search")
    if status == "covered":
        return SearchOutcome(Outcome.NOT_FOUND, "no events, and the data source covers the search")
    return SearchOutcome(Outcome.UNKNOWN, f"no events, but coverage is {status}")


@dataclass(frozen=True)
class Citation:
    """One piece of evidence cited for a verdict.

    ``ref`` is the full lowercase hexadecimal hash of a case file entry. It never
    holds quoted log text (decision D9).
    """

    ref: str
    outcome: Outcome

    def __post_init__(self) -> None:
        if type(self.ref) is not str:
            raise TypeError("ref must be an exact string")
        if _CITATION_REF_PATTERN.fullmatch(self.ref) is None:
            raise ValueError(
                "ref must be a 64-character lowercase hexadecimal case-file entry hash"
            )
        object.__setattr__(self, "outcome", coerce_enum(Outcome, self.outcome, "outcome"))


@dataclass(frozen=True)
class EvidenceThresholds:
    """How much cited evidence each verdict needs under R2."""

    escalate_min: int = 1
    """Distinct citations with outcome FOUND needed to escalate."""

    dismiss_min: int = 3
    """Distinct citations with outcome FOUND or NOT_FOUND needed to dismiss."""

    dismiss_min_negative: int = 1
    """Of those, citations with outcome NOT_FOUND needed to dismiss."""

    def __post_init__(self) -> None:
        for name in ("escalate_min", "dismiss_min", "dismiss_min_negative"):
            value = getattr(self, name)
            if type(value) is not int:
                raise TypeError(f"{name} must be an integer")
            if value < 1:
                raise ValueError(f"{name} must be at least 1")
        if self.dismiss_min <= self.escalate_min:
            raise ValueError("dismiss_min must be greater than escalate_min")
        if self.dismiss_min_negative > self.dismiss_min:
            raise ValueError("dismiss_min_negative cannot exceed dismiss_min")


DEFAULT_THRESHOLDS = EvidenceThresholds()


def r2_verdict(
    verdict: AlertVerdict,
    citations: Iterable[Citation],
    thresholds: EvidenceThresholds = DEFAULT_THRESHOLDS,
) -> RuleResult:
    """Decide whether the cited evidence is enough for the verdict under R2.

    Citations are counted once per ref. A citation with outcome UNKNOWN never
    counts as evidence.

    Raise:
        TypeError: if verdict, thresholds, the citation collection or an item is
            not the exact expected type.
        ValueError: if verdict is not a known value, a ref is cited with two
            outcomes, or a citation ref is not a canonical hash.
    """
    verdict = coerce_enum(AlertVerdict, verdict, "verdict")
    if type(thresholds) is not EvidenceThresholds:
        raise TypeError("thresholds must be an EvidenceThresholds")
    if isinstance(citations, (str, bytes, bytearray, memoryview, Mapping)):
        raise TypeError("citations must be an iterable of Citation")
    try:
        iterator = iter(citations)
    except TypeError:
        raise TypeError("citations must be an iterable of Citation") from None

    by_ref: dict[str, Outcome] = {}
    for citation in iterator:
        if type(citation) is not Citation:
            raise TypeError("every citation must be an exact Citation")
        previous = by_ref.get(citation.ref)
        if previous is not None and previous is not citation.outcome:
            raise ValueError(f"ref {citation.ref!r} is cited with two outcomes")
        by_ref[citation.ref] = citation.outcome

    found = sum(1 for outcome in by_ref.values() if outcome is Outcome.FOUND)
    negative = sum(1 for outcome in by_ref.values() if outcome is Outcome.NOT_FOUND)

    if verdict is AlertVerdict.ESCALATE:
        if found >= thresholds.escalate_min:
            return RuleResult(True, "enough positive evidence to escalate")
        return RuleResult(
            False,
            f"escalating needs {thresholds.escalate_min} positive citation(s), got {found}",
        )

    if negative < thresholds.dismiss_min_negative:
        return RuleResult(
            False,
            f"dismissing needs {thresholds.dismiss_min_negative} covered negative "
            f"result(s), got {negative}",
        )
    if found + negative < thresholds.dismiss_min:
        return RuleResult(
            False,
            f"dismissing needs {thresholds.dismiss_min} citations, got {found + negative}",
        )
    return RuleResult(True, "enough evidence to dismiss")
