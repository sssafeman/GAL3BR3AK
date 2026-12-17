"""Apply R1 and R2 and resolve observations for R4 in one investigation.

Create one service per investigation and dispatch each call through it. Only a
successful replay query can issue an evidence ID. The ID selects a recorded
R1 result in this service. It never supplies a citation hash or outcome (D13).
"""

from __future__ import annotations

import secrets
from collections.abc import Mapping
from dataclasses import replace
from types import MappingProxyType
from typing import Any, NamedTuple

from g4l3br34k.closure import SweepEvidence
from g4l3br34k.core.casefile import CaseFile, Entry, TamperError
from g4l3br34k.core.policy import AutonomyController, Scope
from g4l3br34k.core.rules import (
    AlertVerdict,
    Citation,
    Outcome,
    RuleResult,
    r1_coverage,
    r2_verdict,
)
from g4l3br34k.core.tools import (
    NAME_PATTERN,
    CallOutcome,
    CallStatus,
    Param,
    ParamType,
    ToolRegistry,
    ToolResult,
    ToolSpec,
)
from g4l3br34k.core.types import RiskLabel
from g4l3br34k.replay import ReplayStore
from g4l3br34k.tools import register_replay_tools

_MAX_ID = 2**53 - 1  # Round-trip through JSON clients that use double precision.


class _Coverage(NamedTuple):
    status: str


class _Search(NamedTuple):
    """The normalised search. A limit only changes how many matches are returned."""

    host: str
    channel: str
    start: str
    end: str
    event_ids: frozenset[int]


class EvidenceService:
    """A read-only registry with case-bound evidence for the agent transport."""

    def __init__(
        self,
        *,
        case_file: CaseFile,
        controller: AutonomyController,
        scope: Scope,
        store: ReplayStore,
    ) -> None:
        """Bind both replay tools and the verdict adapter to the same case and policy."""
        self._case = case_file
        self._issued: dict[int, str] = {}
        self._registry = ToolRegistry(case_file=case_file, controller=controller, scope=scope)
        register_replay_tools(self._registry, store)
        self._registry.register(
            ToolSpec(
                name="alert_verdict",
                version="1.0.0",
                risk=RiskLabel.READ,
                description="Check the cited replay evidence for an alert verdict under R2.",
                params=(
                    Param(
                        "verdict",
                        ParamType.STRING,
                        "The proposed verdict.",
                        choices=tuple(verdict.value for verdict in AlertVerdict),
                    ),
                    Param(
                        "evidence_ids",
                        ParamType.INTEGER_LIST,
                        "Evidence IDs issued by replay_query in this investigation.",
                        min_value=1,
                        max_value=_MAX_ID,
                    ),
                ),
                handler=self._verdict,
            )
        )

    def specs(self) -> tuple[ToolSpec, ...]:
        """List tool definitions for the transport."""
        return self._registry.specs()

    def get(self, name: str) -> ToolSpec:
        """Return the definition of a registered tool."""
        return self._registry.get(name)

    def call(self, name: object, arguments: object) -> CallOutcome:
        """Verify the chain before dispatch. Never accept an agent approval."""
        self._case.verify(expected_head=self._case.head)
        result = self._registry.call(name, arguments)
        if result.status is CallStatus.OK and result.tool == "replay_query":
            return self._record_search(result)
        return result

    def resolve_sweep(
        self,
        *,
        trigger_ref: str,
        areas_by_ref: Mapping[str, str],
        evidence_ids: tuple[int, ...],
    ) -> tuple[SweepEvidence, ...]:
        """Resolve all selected observations in case order, or return an empty tuple.

        Trusted setup supplies the triggering R1 hash and maps recorded R1 hashes
        to checklist areas. Only evidence_ids may come from the agent. Resolution
        is read-only and does not dispatch a tool. Integrity errors propagate.
        """
        if (
            type(trigger_ref) is not str
            or type(evidence_ids) is not tuple
            or not evidence_ids
            or len(evidence_ids) >= len(self._issued)
            or any(type(i) is not int or i not in self._issued for i in evidence_ids)
            or not isinstance(areas_by_ref, Mapping)
            or any(type(ref) is not str for ref in areas_by_ref)
        ):
            return ()
        by_ref = {ref: i for i, ref in self._issued.items()}
        if len(by_ref) != len(self._issued):
            raise TamperError("multiple IDs refer to one R1 result")
        if trigger_ref not in by_ref:
            return ()

        # Include the trigger in R2's duplicate checks. Reject the entire set
        # if any ID, normalised search or non-empty event set was counted twice.
        ids = (by_ref[trigger_ref], *evidence_ids)
        citations = self._citations(ids)
        if len(citations) != len(ids):
            return ()

        observations: list[SweepEvidence] = []
        seen: set[str] = set()
        for citation in citations:
            if citation.outcome is Outcome.UNKNOWN:
                return ()
            if citation.ref == trigger_ref:
                continue
            area = areas_by_ref.get(citation.ref)
            if type(area) is not str or not NAME_PATTERN.fullmatch(area) or area in seen:
                return ()
            seen.add(area)
            observations.append(
                SweepEvidence(by_ref[citation.ref], self._case.case_id, area, citation)
            )
        return tuple(observations)

    def _verified_entries(self) -> dict[str, Entry]:
        """Follow explicit hash links even when other records appear between steps."""
        entries = list(self._case.entries())
        if entries[0].case_id != self._case.case_id or entries[-1].hash != self._case.head:
            raise TamperError("the case head changed during the call")
        return {entry.hash: entry for entry in entries}

    def _record_search(self, result: CallOutcome) -> CallOutcome:
        """Attach R1 only after the registry recorded the matching query result."""
        entries = self._verified_entries()
        recorded = entries.get(result.entry_hash)
        if recorded is None or recorded.kind != "tool_result" or result.data is None:
            raise TamperError("the query result is missing from the case")
        call = entries.get(recorded.data["call"])
        if (
            recorded.data["status"] != "ok"
            or recorded.data["tool"] != "replay_query"
            or call is None
            or call.kind != "tool_call"
            or call.data["tool"] != "replay_query"
            or call.data["decision"] != "allow"
        ):
            raise TamperError("the query does not match the recorded call and result")
        record = recorded.data["record"]
        count = record["returned_count"]
        observed = record["events_in_window"]
        status = result.data["coverage"]["status"]
        truncated = result.data["truncated"]
        if (
            count > observed
            or (status == "covered" and (observed == 0 or record["gap_count"] != 0))
            or (status == "none" and observed != 0)
            or (truncated and (count == 0 or count == observed))
            or (not truncated and "event_ids" not in call.data["arguments"] and count != observed)
        ):
            reason = "the replay result and its coverage are inconsistent"
            error = self._case.append("r1_error", {"result": recorded.hash, "reason": reason})
            return CallOutcome(CallStatus.ERROR, result.tool, reason, None, error.hash)
        search = r1_coverage(count, _Coverage(status))
        evidence_id = None
        if search.outcome is not Outcome.UNKNOWN:
            evidence_id = secrets.randbelow(_MAX_ID) + 1
            while evidence_id in self._issued:
                evidence_id = secrets.randbelow(_MAX_ID) + 1

        r1 = {
            "outcome": search.outcome.value,
            "reason": search.reason,
            "evidence_id": evidence_id,
        }
        entry = self._case.append(
            "r1_result",
            {"result": recorded.hash, "event_count": count, "coverage": status, **r1},
        )
        if evidence_id is not None:
            self._issued[evidence_id] = entry.hash
        data = MappingProxyType({**result.data, "r1": r1})
        return replace(result, data=data, entry_hash=entry.hash)

    def _citations(self, evidence_ids: tuple[int, ...]) -> list[Citation]:
        """Count each search and each non-empty set of results once, in case order."""
        entries = self._verified_entries()
        selected = {self._issued[i]: i for i in evidence_ids}
        if selected.keys() - entries.keys():
            raise TamperError("the recorded evidence is missing from the case")
        seen_searches: set[_Search] = set()
        seen_results: set[frozenset[str]] = set()
        citations: list[Citation] = []
        for entry in entries.values():
            if entry.hash not in selected:
                continue
            if (
                entry.kind != "r1_result"
                or type(entry.data.get("evidence_id")) is not int
                or entry.data["evidence_id"] != selected[entry.hash]
            ):
                raise TamperError("the R1 result does not match the issued ID", entry.seq)
            result = entries[entry.data["result"]]
            call = entries[result.data["call"]]
            arguments = call.data["arguments"]
            search = _Search(
                arguments["host"].lower(),
                arguments["channel"],
                arguments["start"],
                arguments["end"],
                frozenset(arguments.get("event_ids", ())),
            )
            events = frozenset(result.data["record"]["event_refs"])
            if search in seen_searches or (events and events in seen_results):
                continue
            seen_searches.add(search)
            seen_results.add(events)
            citations.append(Citation(entry.hash, Outcome(entry.data["outcome"])))
        return citations

    def _verdict(self, arguments: Mapping[str, Any]) -> ToolResult:
        """Resolve all IDs before letting R2 consider any evidence."""
        verdict = AlertVerdict(arguments["verdict"])
        ids = arguments["evidence_ids"]
        if any(evidence_id not in self._issued for evidence_id in ids):
            citations = []
            decision = RuleResult(False, "evidence was not issued for this investigation")
        else:
            citations = self._citations(ids)
            decision = r2_verdict(verdict, citations)

        data = {"allowed": decision.allowed, "reason": decision.reason}
        return ToolResult(
            data=data,
            record={
                "rule": "r2",
                "verdict": verdict.value,
                "citation_refs": [citation.ref for citation in citations],
                **data,
            },
        )
