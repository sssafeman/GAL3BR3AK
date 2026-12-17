"""Policy engine and autonomy controller.

The policy engine decides allow, ask or deny for every tool call. It applies the
risk labels and autonomy levels in docs/ARCHITECTURE.md, checks the scope for
changes, and honours the stop switch. The autonomy controller implements D8: the
system may lower autonomy, and only a human may raise it.

HumanApproval objects must only be created by the human-facing layer, such as the
CLI or an approval prompt. The agent-facing MCP layer must never construct one.
"""

from __future__ import annotations

import unicodedata
from dataclasses import dataclass

from g4l3br34k.core.types import AutonomyLevel, Decision, RiskLabel, coerce_enum


def normalise_target(target: str) -> str:
    """Strip surrounding whitespace and lower-case a target.

    Raise:
        TypeError: if the target is not an exact string.
        ValueError: if the target contains a control character or is empty after
            stripping.
    """
    if type(target) is not str:
        raise TypeError("target must be a string")
    for character in target:
        category = unicodedata.category(character)
        if category.startswith("C") or category in ("Zl", "Zp"):
            raise ValueError("target contains a control character")
    normalised = target.strip().lower()
    if not normalised:
        raise ValueError("target cannot be empty")
    return normalised


@dataclass(frozen=True)
class Scope:
    """The hosts, accounts and addresses that changes may touch."""

    targets: frozenset[str]

    def __post_init__(self) -> None:
        if type(self.targets) not in (set, frozenset):
            raise TypeError("scope targets must be a set or frozenset")
        targets = tuple(self.targets)
        normalised: set[str] = set()
        for target in targets:
            if type(target) is not str:
                raise TypeError("every scope target must be a string")
            normalised.add(normalise_target(target))
        object.__setattr__(self, "targets", frozenset(normalised))

    @classmethod
    def of(cls, *targets: str) -> Scope:
        """Build a scope from targets, normalising each one."""
        return cls(frozenset(normalise_target(target) for target in targets))

    def contains(self, target: str) -> bool:
        """Return True when the normalised target is in this scope.

        Raise:
            TypeError: if the target is not an exact string.
        """
        try:
            normalised = normalise_target(target)
        except ValueError:
            return False
        return normalised in self.targets


@dataclass(frozen=True)
class CallRequest:
    """One tool call as the policy engine sees it."""

    tool: str
    risk: RiskLabel
    targets: tuple[str, ...] = ()
    """Hosts, accounts or addresses that the call changes."""

    preapproved: bool = False
    """True when this exact action is pre-approved for AUTO."""

    allowlisted: bool = False
    """True when the external destination is on the allowlist."""

    def __post_init__(self) -> None:
        if type(self.tool) is not str:
            raise TypeError("tool must be a string")
        if not self.tool.strip():
            raise ValueError("tool must not be blank")

        object.__setattr__(self, "risk", coerce_enum(RiskLabel, self.risk, "risk"))

        if type(self.targets) not in (tuple, list):
            raise TypeError("targets must be a tuple or list")
        targets = tuple(self.targets)
        if any(type(target) is not str for target in targets):
            raise TypeError("every target must be a string")
        object.__setattr__(self, "targets", targets)

        if type(self.preapproved) is not bool:
            raise TypeError("preapproved must be a bool")
        if type(self.allowlisted) is not bool:
            raise TypeError("allowlisted must be a bool")


@dataclass(frozen=True)
class PolicyContext:
    """The state that shapes a policy decision."""

    autonomy: AutonomyLevel
    halted: bool = False

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "autonomy",
            coerce_enum(AutonomyLevel, self.autonomy, "autonomy"),
        )
        if type(self.halted) is not bool:
            raise TypeError("halted must be a bool")


@dataclass(frozen=True)
class Verdict:
    """The policy decision and a short plain English reason."""

    decision: Decision
    reason: str

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "decision",
            coerce_enum(Decision, self.decision, "decision"),
        )
        if type(self.reason) is not str:
            raise TypeError("reason must be a string")
        if not self.reason.strip():
            raise ValueError("reason must not be blank")


_BASE_DECISIONS: dict[tuple[RiskLabel, AutonomyLevel], Decision] = {
    (RiskLabel.READ, AutonomyLevel.OBSERVE): Decision.ALLOW,
    (RiskLabel.READ, AutonomyLevel.PROPOSE): Decision.ALLOW,
    (RiskLabel.READ, AutonomyLevel.AUTO): Decision.ALLOW,
    (RiskLabel.READ, AutonomyLevel.FULL): Decision.ALLOW,
    (RiskLabel.EXTERNAL, AutonomyLevel.OBSERVE): Decision.ASK,
    (RiskLabel.EXTERNAL, AutonomyLevel.PROPOSE): Decision.ASK,
    (RiskLabel.EXTERNAL, AutonomyLevel.AUTO): Decision.ASK,
    (RiskLabel.EXTERNAL, AutonomyLevel.FULL): Decision.ALLOW,
    (RiskLabel.REVERSIBLE, AutonomyLevel.OBSERVE): Decision.DENY,
    (RiskLabel.REVERSIBLE, AutonomyLevel.PROPOSE): Decision.ASK,
    (RiskLabel.REVERSIBLE, AutonomyLevel.AUTO): Decision.ASK,
    (RiskLabel.REVERSIBLE, AutonomyLevel.FULL): Decision.ALLOW,
    (RiskLabel.IRREVERSIBLE, AutonomyLevel.OBSERVE): Decision.DENY,
    (RiskLabel.IRREVERSIBLE, AutonomyLevel.PROPOSE): Decision.ASK,
    (RiskLabel.IRREVERSIBLE, AutonomyLevel.AUTO): Decision.ASK,
    (RiskLabel.IRREVERSIBLE, AutonomyLevel.FULL): Decision.ALLOW,
}


def decide(request: CallRequest, context: PolicyContext, scope: Scope) -> Verdict:
    """Decide one tool call under the given context and scope.

    Raise:
        TypeError: if request, context or scope is not an exact instance of its
            class.
    """
    if type(request) is not CallRequest:
        raise TypeError("request must be a CallRequest")
    if type(context) is not PolicyContext:
        raise TypeError("context must be a PolicyContext")
    if type(scope) is not Scope:
        raise TypeError("scope must be a Scope")
    if context.halted:
        return Verdict(Decision.DENY, "the stop switch is on")

    normalised_targets: list[str] = []
    for raw_target in request.targets:
        try:
            normalised_targets.append(normalise_target(raw_target))
        except ValueError:
            return Verdict(Decision.DENY, "a target is empty or contains a control character")

    if request.risk.is_change:
        if not request.targets:
            return Verdict(Decision.DENY, "a change needs a target")
        for target in normalised_targets:
            if not scope.contains(target):
                return Verdict(
                    Decision.DENY,
                    f"target {target!r} is outside the scope",
                )

    return _decide_by_table(request, context.autonomy)


def _decide_by_table(request: CallRequest, autonomy: AutonomyLevel) -> Verdict:
    risk = request.risk
    decision = _BASE_DECISIONS.get((risk, autonomy), Decision.DENY)

    if (
        decision is Decision.ASK
        and risk is RiskLabel.EXTERNAL
        and autonomy is AutonomyLevel.AUTO
        and request.allowlisted
    ):
        return Verdict(
            Decision.ALLOW,
            "the external destination is on the allowlist",
        )

    if (
        decision is Decision.ASK
        and risk is RiskLabel.REVERSIBLE
        and autonomy is AutonomyLevel.AUTO
        and request.preapproved
    ):
        return Verdict(Decision.ALLOW, "the reversible change is pre-approved")

    if decision is Decision.ALLOW:
        if risk is RiskLabel.READ:
            reason = "read calls are allowed at every level"
        elif risk is RiskLabel.EXTERNAL:
            reason = "full autonomy allows external calls"
        elif risk is RiskLabel.REVERSIBLE:
            reason = "full autonomy allows reversible changes"
        elif risk is RiskLabel.IRREVERSIBLE:
            reason = "full autonomy allows irreversible changes"
        else:
            return Verdict(Decision.DENY, "the call is denied by the policy table")
        return Verdict(Decision.ALLOW, reason)

    if decision is Decision.ASK:
        if risk is RiskLabel.EXTERNAL:
            reason = "external calls need human approval"
        elif risk is RiskLabel.REVERSIBLE and autonomy is AutonomyLevel.AUTO:
            reason = "the reversible change is not pre-approved"
        elif risk is RiskLabel.REVERSIBLE:
            reason = "reversible changes need human approval"
        else:
            reason = "irreversible changes need human approval"
        return Verdict(Decision.ASK, reason)

    return Verdict(Decision.DENY, "the call is denied by the policy table")


@dataclass(frozen=True)
class HumanApproval:
    """A human's approval to raise autonomy or resume the agent."""

    approver: str
    """Non-empty name of the human who approved."""

    reason: str
    """Non-empty reason for the approval."""

    def __post_init__(self) -> None:
        if type(self.approver) is not str:
            raise TypeError("approver must be a string")
        if type(self.reason) is not str:
            raise TypeError("reason must be a string")
        if not self.approver.strip():
            raise ValueError("approver must not be blank")
        if not self.reason.strip():
            raise ValueError("reason must not be blank")


@dataclass(frozen=True)
class AutonomyChange:
    """One recorded change to the autonomy level."""

    previous: AutonomyLevel
    new: AutonomyLevel
    actor: str
    reason: str

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "previous",
            coerce_enum(AutonomyLevel, self.previous, "previous"),
        )
        object.__setattr__(
            self,
            "new",
            coerce_enum(AutonomyLevel, self.new, "new"),
        )
        if type(self.actor) is not str:
            raise TypeError("actor must be a string")
        if type(self.reason) is not str:
            raise TypeError("reason must be a string")
        if not self.actor.strip():
            raise ValueError("actor must not be blank")
        if not self.reason.strip():
            raise ValueError("reason must not be blank")


class AutonomyController:
    """Owns the autonomy level, its history and the stop switch."""

    def __init__(self, level: AutonomyLevel = AutonomyLevel.OBSERVE) -> None:
        """Start at the given level, not halted, with no history."""
        self._level = coerce_enum(AutonomyLevel, level, "level")
        self._halted = False
        self._history: tuple[AutonomyChange, ...] = ()
        self._halt_reason: str | None = None
        self._revision = 0

    @property
    def revision(self) -> int:
        """Count actual level and stop transitions, even if the old state is restored."""
        return self._revision

    @property
    def level(self) -> AutonomyLevel:
        """The current autonomy level."""
        return self._level

    @property
    def halted(self) -> bool:
        """True when the stop switch is on."""
        return self._halted

    @property
    def history(self) -> tuple[AutonomyChange, ...]:
        """Every recorded autonomy change, oldest first."""
        return self._history

    @property
    def halt_reason(self) -> str | None:
        """Why the controller is halted, or None when it is running."""
        return self._halt_reason

    def lower(self, to: AutonomyLevel, reason: str) -> None:
        """Lower the autonomy level. The system may always do this."""
        to = coerce_enum(AutonomyLevel, to, "to")
        if type(reason) is not str:
            raise TypeError("reason must be a string")
        if not reason.strip():
            raise ValueError("reason must not be blank")
        if to.rank > self._level.rank:
            raise ValueError("the system cannot raise autonomy")
        if to.rank == self._level.rank:
            return
        self._record(to, actor="system", reason=reason)

    def raise_to(self, to: AutonomyLevel, approval: HumanApproval) -> None:
        """Raise the autonomy level. Only a human may do this."""
        to = coerce_enum(AutonomyLevel, to, "to")
        if type(approval) is not HumanApproval:
            raise TypeError("raising autonomy needs a HumanApproval")
        if to.rank <= self._level.rank:
            raise ValueError("use lower to keep or lower autonomy")
        self._record(to, actor=approval.approver, reason=approval.reason)

    def halt(self, reason: str) -> None:
        """Turn on the stop switch. The first reason is kept."""
        if type(reason) is not str:
            raise TypeError("reason must be a string")
        if not reason.strip():
            raise ValueError("reason must not be blank")
        if self._halted:
            return
        self._halted = True
        self._halt_reason = reason
        self._revision += 1

    def resume(self, approval: HumanApproval) -> None:
        """Clear the stop switch after a human approval."""
        if type(approval) is not HumanApproval:
            raise TypeError("resuming needs a HumanApproval")
        if not self._halted:
            return
        self._halted = False
        self._halt_reason = None
        self._revision += 1

    def context(self) -> PolicyContext:
        """Return the policy context for the current state."""
        return PolicyContext(autonomy=self._level, halted=self._halted)

    def _record(self, to: AutonomyLevel, *, actor: str, reason: str) -> None:
        change = AutonomyChange(
            previous=self._level,
            new=to,
            actor=actor,
            reason=reason,
        )
        self._history += (change,)
        self._level = to
        self._revision += 1
