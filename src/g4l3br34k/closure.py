"""R4 checks the breadth of an investigation. It never closes a case."""

from __future__ import annotations

import re
from dataclasses import dataclass

from g4l3br34k.core.rules import Citation, Outcome, RuleResult

_AREA = re.compile(r"[a-z][a-z0-9_]{0,63}")
_CASE_ID = re.compile(r"[A-Za-z0-9._-]{1,128}")
_REF = re.compile(r"[0-9a-f]{64}")


@dataclass(frozen=True, slots=True)
class SweepEvidence:
    """A trusted caller binds an issued ID and a verified R1 citation to one area."""

    evidence_id: int
    case_id: str
    area: str
    citation: Citation


def _valid_id(value: object) -> bool:
    return type(value) is int and 1 <= value < 2**53


def r4_closure_sweep(
    *,
    case_id: str,
    trigger_ref: str,
    checklist: tuple[str, ...],
    verified: tuple[SweepEvidence, ...],
    evidence_ids: tuple[int, ...],
) -> RuleResult:
    """Require a distinct verified observation beyond the alert for every area.

    Only evidence_ids may come from the agent. Trusted setup supplies the case,
    trigger, checklist and verified summaries. This pure rule cannot establish
    the provenance of that input or infer the area from event text.
    """
    if (
        type(case_id) is not str
        or not _CASE_ID.fullmatch(case_id)
        or type(trigger_ref) is not str
        or not _REF.fullmatch(trigger_ref)
    ):
        return RuleResult(False, "the case or trigger reference is invalid")
    if (
        type(checklist) is not tuple
        or not checklist
        or any(type(area) is not str or not _AREA.fullmatch(area) for area in checklist)
        or len(set(checklist)) != len(checklist)
    ):
        return RuleResult(False, "the sweep needs a non-empty checklist of distinct areas")

    if type(verified) is not tuple:
        return RuleResult(False, "the verified evidence is invalid")
    by_id: dict[int, SweepEvidence] = {}
    refs: set[str] = set()
    for item in verified:
        if (
            type(item) is not SweepEvidence
            or type(item.case_id) is not str
            or item.case_id != case_id
            or type(item.area) is not str
            or not _AREA.fullmatch(item.area)
            or type(item.citation) is not Citation
            or not _valid_id(item.evidence_id)
            or item.evidence_id in by_id
            or item.citation.ref in refs
        ):
            return RuleResult(False, "the case evidence is invalid or ambiguous")
        by_id[item.evidence_id] = item
        refs.add(item.citation.ref)

    if type(evidence_ids) is not tuple or len(evidence_ids) != len(checklist):
        return RuleResult(False, "each checklist area needs exactly one observation")
    remaining = set(checklist)
    for evidence_id in evidence_ids:
        if not _valid_id(evidence_id) or evidence_id not in by_id:
            return RuleResult(False, "an observation is not verified for this case")
        observation = by_id[evidence_id]
        if (
            observation.area not in remaining
            or observation.citation.ref == trigger_ref
            or observation.citation.outcome is Outcome.UNKNOWN
        ):
            return RuleResult(False, "a sweep needs distinct checks beyond the triggering alert")
        remaining.remove(observation.area)
    return RuleResult(True, "every checklist area has a distinct verified observation")
