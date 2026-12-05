"""Evidence rules R1 and R2. See docs/ARCHITECTURE.md and D13.

R1 Coverage: an empty result only counts as "not found" when the data source
covers the host, channel and time window that were searched. Otherwise the
outcome is "unknown".

R2 Asymmetric verdicts: dismissing an alert needs more cited evidence than
escalating it, and a dismissal must cite at least one negative result that
passed R1.

This module does not import the replay store. Any object with a ``status``
attribute of "covered", "partial" or "none" works as coverage.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass
from enum import StrEnum
from typing import Protocol

_COVERAGE_STATUSES: frozenset[str] = frozenset({"covered", "partial", "none"})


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


@dataclass(frozen=True)
class RuleResult:
    """Whether a rule allows a step, and a short plain English reason."""

    allowed: bool
    reason: str


@dataclass(frozen=True)
class SearchOutcome:
    """The R1 outcome of one search and the reason for it."""

    outcome: Outcome
    reason: str


def r1_coverage(event_count: int, coverage: CoverageLike | None) -> SearchOutcome:
    """Classify a search result under R1.

    Raise:
        TypeError: if event_count is not an integer.
        ValueError: if event_count is negative or the coverage status is unknown.
    """
    if isinstance(event_count, bool) or not isinstance(event_count, int):
        raise TypeError("event_count must be an integer")
    if event_count < 0:
        raise ValueError("event_count cannot be negative")
    if event_count > 0:
        return SearchOutcome(Outcome.FOUND, "the search matched at least one event")
    if coverage is None:
        return SearchOutcome(Outcome.UNKNOWN, "no coverage check was made for this search")
    status = coverage.status
    if status not in _COVERAGE_STATUSES:
        raise ValueError(f"unknown coverage status: {status!r}")
    if status == "covered":
        return SearchOutcome(Outcome.NOT_FOUND, "no events, and the data source covers the search")
    return SearchOutcome(Outcome.UNKNOWN, f"no events, but coverage is {status}")


@dataclass(frozen=True)
class Citation:
    """One piece of evidence cited for a verdict.

    ``ref`` points to a case file entry, for example its hash. It never holds
    quoted log text (decision D9).
    """

    ref: str
    outcome: Outcome

    def __post_init__(self) -> None:
        if not isinstance(self.ref, str):
            raise TypeError("ref must be a string")
        if not self.ref.strip():
            raise ValueError("ref must not be blank")
        object.__setattr__(self, "ref", self.ref.strip())
        object.__setattr__(self, "outcome", Outcome(self.outcome))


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
            if isinstance(value, bool) or not isinstance(value, int):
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
    """
    verdict = AlertVerdict(verdict)
    by_ref: dict[str, Outcome] = {}
    for citation in citations:
        if not isinstance(citation, Citation):
            raise TypeError("every citation must be a Citation")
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
