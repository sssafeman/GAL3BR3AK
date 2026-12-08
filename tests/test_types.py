"""The string values are a public contract (docs/ARCHITECTURE.md)."""

from enum import StrEnum
from unittest import mock

import pytest

from g4l3br34k.core.types import AutonomyLevel, Decision, RiskLabel, coerce_enum


def test_risk_label_values_match_architecture_doc() -> None:
    assert [label.value for label in RiskLabel] == [
        "read",
        "external",
        "reversible",
        "irreversible",
    ]


def test_only_reversible_and_irreversible_count_as_changes() -> None:
    assert {label for label in RiskLabel if label.is_change} == {
        RiskLabel.REVERSIBLE,
        RiskLabel.IRREVERSIBLE,
    }


def test_autonomy_levels_are_ordered_least_to_most() -> None:
    levels = list(AutonomyLevel)
    assert [level.value for level in levels] == ["observe", "propose", "auto", "full"]
    assert [level.rank for level in levels] == [0, 1, 2, 3]


def test_decision_values() -> None:
    assert {d.value for d in Decision} == {"allow", "ask", "deny"}


def test_values_round_trip_from_strings() -> None:
    assert RiskLabel("reversible") is RiskLabel.REVERSIBLE
    assert AutonomyLevel("full") is AutonomyLevel.FULL
    assert Decision("deny") is Decision.DENY


class AlwaysEqual:
    """Compares equal to everything, like unittest.mock.ANY."""

    def __eq__(self, other: object) -> bool:
        return True

    def __hash__(self) -> int:
        return hash("read")


class StrSubclass(str):
    """A str subclass, which must not count as an exact str."""


@pytest.mark.parametrize(
    ("enum_cls", "value", "expected"),
    [
        pytest.param(RiskLabel, "read", RiskLabel.READ, id="risk-from-string"),
        pytest.param(RiskLabel, RiskLabel.READ, RiskLabel.READ, id="risk-from-member"),
        pytest.param(AutonomyLevel, "full", AutonomyLevel.FULL, id="autonomy-from-string"),
        pytest.param(
            AutonomyLevel,
            AutonomyLevel.FULL,
            AutonomyLevel.FULL,
            id="autonomy-from-member",
        ),
    ],
)
def test_coerce_enum_accepts_exact_strings_and_members(
    enum_cls: type[RiskLabel] | type[AutonomyLevel],
    value: object,
    expected: RiskLabel | AutonomyLevel,
) -> None:
    assert coerce_enum(enum_cls, value, "field") is expected


@pytest.mark.parametrize(
    "value",
    [
        pytest.param(mock.ANY, id="mock-any"),
        pytest.param(AlwaysEqual(), id="always-equal"),
        pytest.param(StrSubclass("read"), id="str-subclass"),
        pytest.param(Decision.ALLOW, id="other-enum"),
        pytest.param(b"read", id="bytes"),
        pytest.param(1, id="int"),
        pytest.param(None, id="none"),
        pytest.param(True, id="bool"),
    ],
)
def test_coerce_enum_rejects_every_non_exact_input(value: object) -> None:
    with pytest.raises(TypeError):
        coerce_enum(RiskLabel, value, "risk")


@pytest.mark.parametrize("enum_cls", [RiskLabel, AutonomyLevel])
@pytest.mark.parametrize("value", ["READ", " read", "", "nonsense"])
def test_coerce_enum_rejects_strings_that_are_not_member_values(
    enum_cls: type[RiskLabel] | type[AutonomyLevel],
    value: str,
) -> None:
    with pytest.raises(ValueError):
        coerce_enum(enum_cls, value, "field")


def test_coerce_enum_type_error_names_the_field() -> None:
    with pytest.raises(TypeError) as excinfo:
        coerce_enum(RiskLabel, mock.ANY, "autonomy")
    assert "autonomy" in str(excinfo.value)


class EmptyEnum(StrEnum):
    """A StrEnum with no members."""


@pytest.mark.parametrize("enum_cls", [str, int])
def test_coerce_enum_rejects_non_str_enum_classes(enum_cls: type[object]) -> None:
    with pytest.raises(TypeError):
        coerce_enum(enum_cls, "read", "risk")


@pytest.mark.parametrize("enum_cls", [StrEnum, EmptyEnum])
def test_coerce_enum_rejects_enum_classes_without_members(
    enum_cls: type[StrEnum],
) -> None:
    with pytest.raises(TypeError, match="enum_cls must have at least one member"):
        coerce_enum(enum_cls, "read", "risk")


@pytest.mark.parametrize("name", [None, 1, b"risk", StrSubclass("risk")])
def test_coerce_enum_rejects_non_string_names(name: object) -> None:
    with pytest.raises(TypeError):
        coerce_enum(RiskLabel, "read", name)


@pytest.mark.parametrize("name", ["", "   "])
def test_coerce_enum_rejects_blank_names(name: str) -> None:
    with pytest.raises(ValueError):
        coerce_enum(RiskLabel, "read", name)


def test_coerce_enum_value_error_lists_allowed_values() -> None:
    with pytest.raises(ValueError) as excinfo:
        coerce_enum(RiskLabel, "READ", "risk")
    message = str(excinfo.value)
    assert "must be one of" in message
    for value in ("read", "external", "reversible", "irreversible"):
        assert repr(value) in message


def test_coerce_enum_accepts_decision() -> None:
    assert coerce_enum(Decision, "allow", "decision") is Decision.ALLOW
    assert coerce_enum(Decision, Decision.DENY, "decision") is Decision.DENY


def test_coerce_enum_rejects_wrong_decision_value() -> None:
    with pytest.raises(ValueError):
        coerce_enum(Decision, "read", "decision")
