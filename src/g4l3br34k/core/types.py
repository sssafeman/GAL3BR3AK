"""Shared vocabulary for the core. See docs/ARCHITECTURE.md.

The string values are part of the public contract. Case files, configuration and
tool adapters store them, so changing a value is a breaking change.
"""

from __future__ import annotations

from enum import StrEnum


class RiskLabel(StrEnum):
    """What a tool can do. Every tool adapter declares exactly one."""

    READ = "read"
    """Reads data. Changes nothing."""

    EXTERNAL = "external"
    """Sends data off the machine."""

    REVERSIBLE = "reversible"
    """Changes something that can be undone."""

    IRREVERSIBLE = "irreversible"
    """Changes something that cannot be fully undone."""

    @property
    def is_change(self) -> bool:
        """True when the tool changes a system, so scope rules apply."""
        return self in (RiskLabel.REVERSIBLE, RiskLabel.IRREVERSIBLE)


class AutonomyLevel(StrEnum):
    """How much the agent may do without asking. Ordered from least to most."""

    OBSERVE = "observe"
    PROPOSE = "propose"
    AUTO = "auto"
    FULL = "full"

    @property
    def rank(self) -> int:
        """Position in the order OBSERVE < PROPOSE < AUTO < FULL, starting at 0."""
        return _AUTONOMY_ORDER.index(self)


_AUTONOMY_ORDER: tuple[AutonomyLevel, ...] = (
    AutonomyLevel.OBSERVE,
    AutonomyLevel.PROPOSE,
    AutonomyLevel.AUTO,
    AutonomyLevel.FULL,
)


class Decision(StrEnum):
    """What the policy engine decides for one tool call."""

    ALLOW = "allow"
    ASK = "ask"
    DENY = "deny"
