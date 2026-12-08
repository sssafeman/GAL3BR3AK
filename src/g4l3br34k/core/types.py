"""Shared vocabulary for the core. See docs/ARCHITECTURE.md.

The string values are part of the public contract. Case files, configuration and
tool adapters store them, so changing a value is a breaking change.
"""

from __future__ import annotations

from enum import StrEnum


def coerce_enum[E: StrEnum](enum_cls: type[E], value: object, name: str) -> E:
    """Return enum_cls(value) only for an exact str or an exact member of enum_cls.

    Raise:
        TypeError: if type(value) is neither str nor enum_cls. The message names
            the field, for example "risk must be a RiskLabel or str".
        ValueError: if value is a str that is not a member value.
    """
    if not (isinstance(enum_cls, type) and issubclass(enum_cls, StrEnum)):
        raise TypeError("enum_cls must be a StrEnum subclass")
    if not enum_cls.__members__:
        raise TypeError("enum_cls must have at least one member")
    if type(name) is not str:
        raise TypeError("name must be a string")
    if not name.strip():
        raise ValueError("name must not be blank")
    if type(value) is enum_cls:
        return value
    if type(value) is not str:
        raise TypeError(f"{name} must be a {enum_cls.__name__} or str")
    try:
        return enum_cls(value)
    except ValueError:
        allowed = ", ".join(repr(member.value) for member in enum_cls)
        raise ValueError(f"{name} must be one of {allowed}") from None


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
