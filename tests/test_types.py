"""The string values are a public contract (docs/ARCHITECTURE.md)."""

from g4l3br34k.core.types import AutonomyLevel, Decision, RiskLabel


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
