"""Offline response adapters. Only successful case records change the simulation.

Trusted setup supplies synthetic observations. A caller can look them up by ID
and request changes through the registry. No adapter talks to a real system.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from ipaddress import ip_address
from typing import Any

from g4l3br34k.core.casefile import CaseFile, Entry, TamperError
from g4l3br34k.core.policy import AutonomyController, Scope, normalise_target
from g4l3br34k.core.rules import RuleResult
from g4l3br34k.core.tools import (
    MISSING_TARGET_EVIDENCE,
    STALE_UNDO,
    TARGET_PATTERN,
    Param,
    ParamType,
    ToolRegistry,
    ToolResult,
    ToolSpec,
    UndoPlan,
)
from g4l3br34k.core.types import RiskLabel

_VERSION = "1.0.0"
_OBSERVE = "sim_observe"
_ACTIONS = {
    "host": {True: "sim_isolate_host", False: "sim_release_host"},
    "account": {True: "sim_disable_account", False: "sim_enable_account"},
    "address": {True: "sim_block_address", False: "sim_unblock_address"},
}
_BY_NAME = {
    name: (kind, active) for kind, actions in _ACTIONS.items() for active, name in actions.items()
}
_PARAMS = (
    Param("target", ParamType.STRING, "One simulated target", max_length=253),
    Param(
        "if_current",
        ParamType.STRING,
        "For undo, the hash of the last successful change call on this target",
        required=False,
        max_length=64,
    ),
)


@dataclass(frozen=True)
class SimulatedTarget:
    """One typed subject in a synthetic fixture."""

    kind: str
    target: str

    def __post_init__(self) -> None:
        if type(self.kind) is not str or self.kind not in _ACTIONS:
            raise ValueError("kind must be host, account or address")
        target = normalise_target(self.target)
        if TARGET_PATTERN.fullmatch(target) is None:
            raise ValueError("invalid simulated target")
        if self.kind == "address":
            ip_address(target)
        object.__setattr__(self, "target", target)


@dataclass
class _Status:
    evidence_ref: str
    active: bool = False
    undo: UndoPlan | None = None

    def accepts(self, name: str, args: Mapping[str, Any]) -> bool:
        if "if_current" not in args:
            return True
        return self.undo is not None and name == self.undo.tool and args == self.undo.arguments

    def plan(self, subject: SimulatedTarget, call_hash: str) -> UndoPlan:
        return UndoPlan(
            _ACTIONS[subject.kind][self.active],
            {"target": subject.target, "if_current": call_hash},
        )

    def record(self, subject: SimulatedTarget, active: bool) -> dict[str, Any]:
        return {
            "simulated": True,
            "kind": subject.kind,
            "target": subject.target,
            "active": active,
            "changed": active != self.active,
            "evidence_ref": self.evidence_ref,
        }


def _apply_result(
    snapshot: dict[SimulatedTarget, _Status],
    call: Entry,
    undo: Entry,
    record: Mapping[str, Any],
) -> None:
    """Project a confirmed change only if it matches the scope-checked call and plan."""
    tool = call.data["tool"]
    if tool not in _BY_NAME or call.data.get("risk") != RiskLabel.REVERSIBLE.value:
        return
    decision = call.data.get("decision")
    approved_by = call.data["approved_by"]
    allowed = decision == "allow" and approved_by is None
    approved = decision == "ask" and type(approved_by) is str and bool(approved_by.strip())
    if not (allowed or approved):
        return
    kind, active = _BY_NAME[tool]
    args = call.data["arguments"]
    if set(args) not in ({"target"}, {"target", "if_current"}):
        return
    try:
        subject = SimulatedTarget(kind, args["target"])
    except (TypeError, ValueError):
        return
    if args["target"] != subject.target:
        return
    prior = snapshot.get(subject)
    if prior is None or not prior.accepts(tool, args):
        return
    plan = prior.plan(subject, call.hash)
    if (
        undo.kind == "undo_step"
        and undo.data.get("tool") == tool
        and undo.data.get("call") == call.hash
        and undo.data.get("undo_tool") == plan.tool
        and undo.data.get("undo_arguments") == plan.arguments
        and record.get("active") is active
        and type(record.get("changed")) is bool
        and record == prior.record(subject, active)
    ):
        prior.active = active
        prior.undo = plan


class ResponseSimulation:
    """A single-writer simulation backed by one temporary case file.

    Use registry.call for observations, changes and recorded undo steps.
    The state property projects confirmed results into an immutable snapshot.
    """

    def __init__(
        self,
        *,
        case_file: CaseFile,
        controller: AutonomyController,
        scope: Scope,
        observations: Mapping[int, SimulatedTarget],
        preapproved: frozenset[str] = frozenset(),
    ) -> None:
        self._case = case_file
        self._observations = dict(observations)
        for record_id, subject in self._observations.items():
            if type(record_id) is not int or not 1 <= record_id < 2**63:
                raise ValueError("record_id must be a positive 64-bit signed integer")
            if type(subject) is not SimulatedTarget:
                raise TypeError("observations must contain SimulatedTarget values")
        self.registry = ToolRegistry(
            case_file=case_file,
            controller=controller,
            scope=scope,
            preapproved=preapproved,
        )
        self.registry.register(
            ToolSpec(
                name=_OBSERVE,
                version=_VERSION,
                risk=RiskLabel.READ,
                description="Look up a synthetic observation in this simulation",
                params=(Param("record_id", ParamType.INTEGER, "Fixture record ID", min_value=1),),
                handler=self._observe,
            )
        )
        for name, (kind, active) in _BY_NAME.items():
            self.registry.register(self._change(name, kind, active))

    @property
    def state(self) -> frozenset[SimulatedTarget]:
        """The isolated hosts, disabled accounts and blocked addresses in the fixture."""
        snapshot = self._snapshot(tuple(self._case.entries()))
        return frozenset(subject for subject, status in snapshot.items() if status.active)

    def _observation(self, record_id: int) -> dict[str, Any]:
        subject = self._observations.get(record_id)
        if subject is None:
            return {"simulated": True, "found": False}
        return {
            "simulated": True,
            "found": True,
            "event_ref": f"sim:{record_id}",
            "kind": subject.kind,
            "target": subject.target,
        }

    def _observe(self, args: Mapping[str, Any]) -> ToolResult:
        record = self._observation(args["record_id"])
        return ToolResult(data=record, record=record)

    def _snapshot(self, entries: tuple[Entry, ...]) -> dict[SimulatedTarget, _Status]:
        """Only linked, successful results in this case can establish evidence or state."""
        if entries[-1].hash != self._case.head:
            raise TamperError("case file head changed")
        snapshot: dict[SimulatedTarget, _Status] = {}
        for result in entries:
            if result.kind != "tool_result" or result.data.get("status") != "ok":
                continue
            tool = result.data.get("tool")
            record = result.data.get("record")
            if type(tool) is not str or not isinstance(record, Mapping):
                continue
            if record.get("simulated") is not True:
                continue
            offset = 1 if tool == _OBSERVE else 2
            if result.seq < offset:
                continue
            call = entries[result.seq - offset]
            args = call.data.get("arguments")
            if (
                call.kind != "tool_call"
                or call.hash != result.data.get("call")
                or call.data.get("tool") != tool
                or call.data.get("version") != _VERSION
                or call.data.get("arguments_recorded") is not True
                or "approved_by" not in call.data
                or not isinstance(args, Mapping)
            ):
                continue
            if tool == _OBSERVE:
                record_id = args.get("record_id")
                if (
                    call.data.get("risk") == "read"
                    and call.data.get("decision") == "allow"
                    and call.data["approved_by"] is None
                    and record.get("found") is True
                    and type(record_id) is int
                    and len(args) == 1
                    and record_id in self._observations
                    and record == self._observation(record_id)
                ):
                    subject = self._observations[record_id]
                    if subject in snapshot:
                        snapshot[subject].evidence_ref = result.hash
                    else:
                        snapshot[subject] = _Status(result.hash)
            else:
                _apply_result(snapshot, call, entries[result.seq - 1], record)
        return snapshot

    def _change(self, name: str, kind: str, active: bool) -> ToolSpec:
        def check_change(args: Mapping[str, Any], entries: tuple[Entry, ...]) -> RuleResult:
            try:
                subject = SimulatedTarget(kind, args["target"])
            except ValueError:
                return MISSING_TARGET_EVIDENCE
            status = self._snapshot(entries).get(subject)
            if status is None:
                return MISSING_TARGET_EVIDENCE
            if not status.accepts(name, args):
                return STALE_UNDO
            return RuleResult(True, "R3 found a matching observation in this case")

        def undo(args: Mapping[str, Any]) -> UndoPlan:
            subject = SimulatedTarget(kind, args["target"])
            prior = self._snapshot(tuple(self._case.entries()))[subject]
            return prior.plan(subject, self._case.head)

        def handle(args: Mapping[str, Any]) -> ToolResult:
            subject = SimulatedTarget(kind, args["target"])
            prior = self._snapshot(tuple(self._case.entries()))[subject]
            record = prior.record(subject, active)
            return ToolResult(data=record, record=record)

        return ToolSpec(
            name=name,
            version=_VERSION,
            risk=RiskLabel.REVERSIBLE,
            description=f"Simulate {name.removeprefix('sim_').replace('_', ' ')} in the fixture",
            params=_PARAMS,
            target_param="target",
            check_change=check_change,
            undo=undo,
            handler=handle,
        )
