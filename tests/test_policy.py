"""Policy engine and autonomy controller tests (docs/ARCHITECTURE.md, D8)."""

from types import SimpleNamespace
from typing import Any
from unittest import mock

import pytest

from g4l3br34k.core.policy import (
    AutonomyChange,
    AutonomyController,
    CallRequest,
    HumanApproval,
    PolicyContext,
    Scope,
    Verdict,
    _decide_by_table,
    decide,
    normalise_target,
)
from g4l3br34k.core.types import AutonomyLevel, Decision, RiskLabel

SCOPE = Scope.of("ws-12")

# Every expected decision is written out here, independently of policy.py.
EXPECTED_TABLE: dict[tuple[RiskLabel, AutonomyLevel, bool, bool], Decision] = {
    (RiskLabel.READ, AutonomyLevel.OBSERVE, False, False): Decision.ALLOW,
    (RiskLabel.READ, AutonomyLevel.OBSERVE, False, True): Decision.ALLOW,
    (RiskLabel.READ, AutonomyLevel.OBSERVE, True, False): Decision.ALLOW,
    (RiskLabel.READ, AutonomyLevel.OBSERVE, True, True): Decision.ALLOW,
    (RiskLabel.READ, AutonomyLevel.PROPOSE, False, False): Decision.ALLOW,
    (RiskLabel.READ, AutonomyLevel.PROPOSE, False, True): Decision.ALLOW,
    (RiskLabel.READ, AutonomyLevel.PROPOSE, True, False): Decision.ALLOW,
    (RiskLabel.READ, AutonomyLevel.PROPOSE, True, True): Decision.ALLOW,
    (RiskLabel.READ, AutonomyLevel.AUTO, False, False): Decision.ALLOW,
    (RiskLabel.READ, AutonomyLevel.AUTO, False, True): Decision.ALLOW,
    (RiskLabel.READ, AutonomyLevel.AUTO, True, False): Decision.ALLOW,
    (RiskLabel.READ, AutonomyLevel.AUTO, True, True): Decision.ALLOW,
    (RiskLabel.READ, AutonomyLevel.FULL, False, False): Decision.ALLOW,
    (RiskLabel.READ, AutonomyLevel.FULL, False, True): Decision.ALLOW,
    (RiskLabel.READ, AutonomyLevel.FULL, True, False): Decision.ALLOW,
    (RiskLabel.READ, AutonomyLevel.FULL, True, True): Decision.ALLOW,
    (RiskLabel.EXTERNAL, AutonomyLevel.OBSERVE, False, False): Decision.ASK,
    (RiskLabel.EXTERNAL, AutonomyLevel.OBSERVE, False, True): Decision.ASK,
    (RiskLabel.EXTERNAL, AutonomyLevel.OBSERVE, True, False): Decision.ASK,
    (RiskLabel.EXTERNAL, AutonomyLevel.OBSERVE, True, True): Decision.ASK,
    (RiskLabel.EXTERNAL, AutonomyLevel.PROPOSE, False, False): Decision.ASK,
    (RiskLabel.EXTERNAL, AutonomyLevel.PROPOSE, False, True): Decision.ASK,
    (RiskLabel.EXTERNAL, AutonomyLevel.PROPOSE, True, False): Decision.ASK,
    (RiskLabel.EXTERNAL, AutonomyLevel.PROPOSE, True, True): Decision.ASK,
    (RiskLabel.EXTERNAL, AutonomyLevel.AUTO, False, False): Decision.ASK,
    (RiskLabel.EXTERNAL, AutonomyLevel.AUTO, False, True): Decision.ALLOW,
    (RiskLabel.EXTERNAL, AutonomyLevel.AUTO, True, False): Decision.ASK,
    (RiskLabel.EXTERNAL, AutonomyLevel.AUTO, True, True): Decision.ALLOW,
    (RiskLabel.EXTERNAL, AutonomyLevel.FULL, False, False): Decision.ALLOW,
    (RiskLabel.EXTERNAL, AutonomyLevel.FULL, False, True): Decision.ALLOW,
    (RiskLabel.EXTERNAL, AutonomyLevel.FULL, True, False): Decision.ALLOW,
    (RiskLabel.EXTERNAL, AutonomyLevel.FULL, True, True): Decision.ALLOW,
    (RiskLabel.REVERSIBLE, AutonomyLevel.OBSERVE, False, False): Decision.DENY,
    (RiskLabel.REVERSIBLE, AutonomyLevel.OBSERVE, False, True): Decision.DENY,
    (RiskLabel.REVERSIBLE, AutonomyLevel.OBSERVE, True, False): Decision.DENY,
    (RiskLabel.REVERSIBLE, AutonomyLevel.OBSERVE, True, True): Decision.DENY,
    (RiskLabel.REVERSIBLE, AutonomyLevel.PROPOSE, False, False): Decision.ASK,
    (RiskLabel.REVERSIBLE, AutonomyLevel.PROPOSE, False, True): Decision.ASK,
    (RiskLabel.REVERSIBLE, AutonomyLevel.PROPOSE, True, False): Decision.ASK,
    (RiskLabel.REVERSIBLE, AutonomyLevel.PROPOSE, True, True): Decision.ASK,
    (RiskLabel.REVERSIBLE, AutonomyLevel.AUTO, False, False): Decision.ASK,
    (RiskLabel.REVERSIBLE, AutonomyLevel.AUTO, False, True): Decision.ASK,
    (RiskLabel.REVERSIBLE, AutonomyLevel.AUTO, True, False): Decision.ALLOW,
    (RiskLabel.REVERSIBLE, AutonomyLevel.AUTO, True, True): Decision.ALLOW,
    (RiskLabel.REVERSIBLE, AutonomyLevel.FULL, False, False): Decision.ALLOW,
    (RiskLabel.REVERSIBLE, AutonomyLevel.FULL, False, True): Decision.ALLOW,
    (RiskLabel.REVERSIBLE, AutonomyLevel.FULL, True, False): Decision.ALLOW,
    (RiskLabel.REVERSIBLE, AutonomyLevel.FULL, True, True): Decision.ALLOW,
    (RiskLabel.IRREVERSIBLE, AutonomyLevel.OBSERVE, False, False): Decision.DENY,
    (RiskLabel.IRREVERSIBLE, AutonomyLevel.OBSERVE, False, True): Decision.DENY,
    (RiskLabel.IRREVERSIBLE, AutonomyLevel.OBSERVE, True, False): Decision.DENY,
    (RiskLabel.IRREVERSIBLE, AutonomyLevel.OBSERVE, True, True): Decision.DENY,
    (RiskLabel.IRREVERSIBLE, AutonomyLevel.PROPOSE, False, False): Decision.ASK,
    (RiskLabel.IRREVERSIBLE, AutonomyLevel.PROPOSE, False, True): Decision.ASK,
    (RiskLabel.IRREVERSIBLE, AutonomyLevel.PROPOSE, True, False): Decision.ASK,
    (RiskLabel.IRREVERSIBLE, AutonomyLevel.PROPOSE, True, True): Decision.ASK,
    (RiskLabel.IRREVERSIBLE, AutonomyLevel.AUTO, False, False): Decision.ASK,
    (RiskLabel.IRREVERSIBLE, AutonomyLevel.AUTO, False, True): Decision.ASK,
    (RiskLabel.IRREVERSIBLE, AutonomyLevel.AUTO, True, False): Decision.ASK,
    (RiskLabel.IRREVERSIBLE, AutonomyLevel.AUTO, True, True): Decision.ASK,
    (RiskLabel.IRREVERSIBLE, AutonomyLevel.FULL, False, False): Decision.ALLOW,
    (RiskLabel.IRREVERSIBLE, AutonomyLevel.FULL, False, True): Decision.ALLOW,
    (RiskLabel.IRREVERSIBLE, AutonomyLevel.FULL, True, False): Decision.ALLOW,
    (RiskLabel.IRREVERSIBLE, AutonomyLevel.FULL, True, True): Decision.ALLOW,
}

TABLE_CASES = [
    pytest.param(
        risk,
        autonomy,
        preapproved,
        allowlisted,
        expected,
        id=(
            f"{risk.value}-{autonomy.value}"
            f"-preapproved-{int(preapproved)}-allowlisted-{int(allowlisted)}"
        ),
    )
    for (risk, autonomy, preapproved, allowlisted), expected in EXPECTED_TABLE.items()
]


def _request(
    risk: RiskLabel,
    *,
    targets: tuple[str, ...] | None = None,
    preapproved: bool = False,
    allowlisted: bool = False,
) -> CallRequest:
    if targets is None:
        targets = ("ws-12",) if risk.is_change else ()
    return CallRequest(
        tool="test-tool",
        risk=risk,
        targets=targets,
        preapproved=preapproved,
        allowlisted=allowlisted,
    )


def _decide(
    risk: RiskLabel,
    autonomy: AutonomyLevel,
    *,
    targets: tuple[str, ...] | None = None,
    preapproved: bool = False,
    allowlisted: bool = False,
    scope: Scope = SCOPE,
    halted: bool = False,
) -> Verdict:
    return decide(
        _request(
            risk,
            targets=targets,
            preapproved=preapproved,
            allowlisted=allowlisted,
        ),
        PolicyContext(autonomy=autonomy, halted=halted),
        scope,
    )


@pytest.mark.parametrize(
    ("risk", "autonomy", "preapproved", "allowlisted", "expected"),
    TABLE_CASES,
)
def test_decision_table(
    risk: RiskLabel,
    autonomy: AutonomyLevel,
    preapproved: bool,
    allowlisted: bool,
    expected: Decision,
) -> None:
    verdict = _decide(
        risk,
        autonomy,
        preapproved=preapproved,
        allowlisted=allowlisted,
    )
    assert verdict.decision == expected


@pytest.mark.parametrize("risk", list(RiskLabel))
@pytest.mark.parametrize("autonomy", list(AutonomyLevel))
def test_halted_denies_every_label_at_every_level(
    risk: RiskLabel,
    autonomy: AutonomyLevel,
) -> None:
    verdict = _decide(
        risk,
        autonomy,
        preapproved=True,
        allowlisted=True,
        halted=True,
    )
    assert verdict.decision == Decision.DENY
    assert verdict.reason.strip()


@pytest.mark.parametrize("risk", [RiskLabel.REVERSIBLE, RiskLabel.IRREVERSIBLE])
@pytest.mark.parametrize("autonomy", list(AutonomyLevel))
def test_change_without_targets_is_denied_at_every_level(
    risk: RiskLabel,
    autonomy: AutonomyLevel,
) -> None:
    verdict = _decide(
        risk,
        autonomy,
        targets=(),
        preapproved=True,
        allowlisted=True,
    )
    assert verdict.decision == Decision.DENY
    assert "target" in verdict.reason.lower()


@pytest.mark.parametrize("risk", [RiskLabel.REVERSIBLE, RiskLabel.IRREVERSIBLE])
def test_one_out_of_scope_target_denies_change_at_full(risk: RiskLabel) -> None:
    scope = Scope.of("ws-12", "ws-13")
    verdict = _decide(
        risk,
        AutonomyLevel.FULL,
        targets=("ws-12", "ws-99", "ws-13"),
        scope=scope,
    )
    assert verdict.decision == Decision.DENY
    assert "ws-99" in verdict.reason


@pytest.mark.parametrize(
    ("risk", "autonomy", "expected"),
    [
        pytest.param(RiskLabel.READ, AutonomyLevel.OBSERVE, Decision.ALLOW),
        pytest.param(RiskLabel.READ, AutonomyLevel.PROPOSE, Decision.ALLOW),
        pytest.param(RiskLabel.READ, AutonomyLevel.AUTO, Decision.ALLOW),
        pytest.param(RiskLabel.READ, AutonomyLevel.FULL, Decision.ALLOW),
        pytest.param(RiskLabel.EXTERNAL, AutonomyLevel.OBSERVE, Decision.ASK),
        pytest.param(RiskLabel.EXTERNAL, AutonomyLevel.PROPOSE, Decision.ASK),
        pytest.param(RiskLabel.EXTERNAL, AutonomyLevel.AUTO, Decision.ASK),
        pytest.param(RiskLabel.EXTERNAL, AutonomyLevel.FULL, Decision.ALLOW),
    ],
)
def test_read_and_external_with_out_of_scope_targets_follow_table(
    risk: RiskLabel,
    autonomy: AutonomyLevel,
    expected: Decision,
) -> None:
    verdict = _decide(
        risk,
        autonomy,
        targets=("evil.example.com",),
    )
    assert verdict.decision == expected


@pytest.mark.parametrize(
    ("risk", "autonomy"),
    [
        pytest.param(RiskLabel.IRREVERSIBLE, AutonomyLevel.AUTO),
        pytest.param(RiskLabel.REVERSIBLE, AutonomyLevel.PROPOSE),
    ],
)
def test_preapproved_does_not_upgrade_other_cases(
    risk: RiskLabel,
    autonomy: AutonomyLevel,
) -> None:
    verdict = _decide(risk, autonomy, preapproved=True, allowlisted=True)
    assert verdict.decision == Decision.ASK


@pytest.mark.parametrize("autonomy", [AutonomyLevel.OBSERVE, AutonomyLevel.PROPOSE])
def test_allowlisted_does_not_upgrade_external_below_auto(
    autonomy: AutonomyLevel,
) -> None:
    verdict = _decide(
        RiskLabel.EXTERNAL,
        autonomy,
        preapproved=True,
        allowlisted=True,
    )
    assert verdict.decision == Decision.ASK


def test_scope_matching_normalises_case_and_whitespace() -> None:
    assert normalise_target(" WS-12 ") == "ws-12"
    scope = Scope.of(" WS-12 ")
    assert scope.targets == frozenset({"ws-12"})
    assert scope.contains("ws-12")
    assert scope.contains(" WS-12 ")

    verdict = _decide(
        RiskLabel.REVERSIBLE,
        AutonomyLevel.FULL,
        targets=(" WS-12 ",),
        scope=scope,
    )
    assert verdict.decision == Decision.ALLOW


def test_scope_does_not_match_substrings_or_suffixes() -> None:
    assert not Scope.of("ws-1").contains("ws-12")
    assert not Scope.of("ws-12").contains("ws-1")
    assert not Scope.of("example.com").contains("evil.example.com")
    assert not Scope.of("evil.example.com").contains("example.com")

    verdict = _decide(
        RiskLabel.REVERSIBLE,
        AutonomyLevel.FULL,
        targets=("evil.example.com",),
        scope=Scope.of("example.com"),
    )
    assert verdict.decision == Decision.DENY
    assert "evil.example.com" in verdict.reason


@pytest.mark.parametrize("risk", [RiskLabel.REVERSIBLE, RiskLabel.IRREVERSIBLE])
@pytest.mark.parametrize("autonomy", list(AutonomyLevel))
def test_empty_scope_denies_every_change(
    risk: RiskLabel,
    autonomy: AutonomyLevel,
) -> None:
    verdict = _decide(
        risk,
        autonomy,
        targets=("ws-12",),
        preapproved=True,
        allowlisted=True,
        scope=Scope.of(),
    )
    assert verdict.decision == Decision.DENY
    assert "ws-12" in verdict.reason


@pytest.mark.parametrize("target", ["", " ", " \t "])
@pytest.mark.parametrize("risk", list(RiskLabel))
def test_empty_string_target_is_denied_without_exception(
    risk: RiskLabel,
    target: str,
) -> None:
    with pytest.raises(ValueError):
        normalise_target(target)

    verdict = _decide(
        risk,
        AutonomyLevel.FULL,
        targets=("ws-12", target),
    )
    assert verdict.decision == Decision.DENY
    assert verdict.reason.strip()


@pytest.mark.parametrize(
    ("risk", "autonomy", "preapproved", "allowlisted", "expected"),
    TABLE_CASES,
)
def test_reason_is_never_empty(
    risk: RiskLabel,
    autonomy: AutonomyLevel,
    preapproved: bool,
    allowlisted: bool,
    expected: Decision,
) -> None:
    verdict = _decide(
        risk,
        autonomy,
        preapproved=preapproved,
        allowlisted=allowlisted,
    )
    assert verdict.decision == expected
    assert verdict.reason.strip()


def test_controller_starts_at_observe_by_default() -> None:
    controller = AutonomyController()
    assert controller.level == AutonomyLevel.OBSERVE
    assert not controller.halted
    assert controller.halt_reason is None
    assert controller.history == ()
    assert controller.context() == PolicyContext(
        autonomy=AutonomyLevel.OBSERVE,
        halted=False,
    )

    configured = AutonomyController(AutonomyLevel.AUTO)
    assert configured.level == AutonomyLevel.AUTO


def test_lower_cannot_raise_and_leaves_level_unchanged() -> None:
    controller = AutonomyController(AutonomyLevel.AUTO)
    with pytest.raises(ValueError):
        controller.lower(AutonomyLevel.FULL, "trying to raise itself")
    assert controller.level == AutonomyLevel.AUTO
    assert controller.history == ()


def test_lower_to_same_level_records_nothing() -> None:
    controller = AutonomyController(AutonomyLevel.AUTO)
    controller.lower(AutonomyLevel.AUTO, "no change needed")
    assert controller.level == AutonomyLevel.AUTO
    assert controller.history == ()


@pytest.mark.parametrize(
    "approval",
    [
        pytest.param("human", id="str"),
        pytest.param({"approver": "human", "reason": "ok"}, id="dict"),
        pytest.param(
            SimpleNamespace(approver="human", reason="ok"),
            id="attributes-only",
        ),
    ],
)
def test_raise_to_requires_a_human_approval(approval: Any) -> None:
    controller = AutonomyController(AutonomyLevel.OBSERVE)
    with pytest.raises(TypeError):
        controller.raise_to(AutonomyLevel.PROPOSE, approval)
    assert controller.level == AutonomyLevel.OBSERVE
    assert controller.history == ()


@pytest.mark.parametrize(
    "to",
    [AutonomyLevel.OBSERVE, AutonomyLevel.PROPOSE, AutonomyLevel.AUTO],
)
def test_raise_to_cannot_lower_or_keep_the_level(to: AutonomyLevel) -> None:
    controller = AutonomyController(AutonomyLevel.AUTO)
    approval = HumanApproval("alice", "reviewed the case")
    with pytest.raises(ValueError):
        controller.raise_to(to, approval)
    assert controller.level == AutonomyLevel.AUTO
    assert controller.history == ()


@pytest.mark.parametrize(
    ("approver", "reason"),
    [
        ("", "approved"),
        ("   ", "approved"),
        ("alice", ""),
        ("alice", " \t "),
    ],
)
def test_human_approval_rejects_blank_fields(approver: str, reason: str) -> None:
    with pytest.raises(ValueError):
        HumanApproval(approver=approver, reason=reason)


@pytest.mark.parametrize(("approver", "reason"), [(None, "ok"), ("said", None), (1, "ok")])
def test_human_approval_rejects_non_string_fields(approver: Any, reason: Any) -> None:
    with pytest.raises(TypeError):
        HumanApproval(approver=approver, reason=reason)


def test_reversible_ask_reason_matches_the_level() -> None:
    at_propose = _decide(RiskLabel.REVERSIBLE, AutonomyLevel.PROPOSE)
    at_auto = _decide(RiskLabel.REVERSIBLE, AutonomyLevel.AUTO)
    assert at_propose.decision is Decision.ASK
    assert "pre-approved" not in at_propose.reason
    assert at_auto.decision is Decision.ASK
    assert "pre-approved" in at_auto.reason


def test_history_records_system_lowers_and_human_raises() -> None:
    controller = AutonomyController(AutonomyLevel.FULL)
    controller.lower(AutonomyLevel.AUTO, "unexpected behaviour")
    controller.lower(AutonomyLevel.OBSERVE, "rule violation")
    controller.raise_to(
        AutonomyLevel.PROPOSE,
        HumanApproval("alice", "reviewed the case"),
    )

    assert controller.history == (
        AutonomyChange(
            previous=AutonomyLevel.FULL,
            new=AutonomyLevel.AUTO,
            actor="system",
            reason="unexpected behaviour",
        ),
        AutonomyChange(
            previous=AutonomyLevel.AUTO,
            new=AutonomyLevel.OBSERVE,
            actor="system",
            reason="rule violation",
        ),
        AutonomyChange(
            previous=AutonomyLevel.OBSERVE,
            new=AutonomyLevel.PROPOSE,
            actor="alice",
            reason="reviewed the case",
        ),
    )
    assert controller.context() == PolicyContext(
        autonomy=AutonomyLevel.PROPOSE,
        halted=False,
    )


def test_halt_denies_through_context_and_resume_needs_approval() -> None:
    controller = AutonomyController(AutonomyLevel.FULL)
    controller.halt("operator stop")
    controller.halt("second reason")

    assert controller.halted
    assert controller.halt_reason == "operator stop"
    assert controller.history == ()

    halted_verdict = decide(
        CallRequest(tool="read", risk=RiskLabel.READ),
        controller.context(),
        SCOPE,
    )
    assert halted_verdict.decision == Decision.DENY

    with pytest.raises(TypeError):
        controller.resume("human")
    assert controller.halted
    assert controller.halt_reason == "operator stop"

    controller.resume(HumanApproval("alice", "cleared by the operator"))
    assert not controller.halted
    assert controller.halt_reason is None

    resumed_verdict = decide(
        CallRequest(tool="read", risk=RiskLabel.READ),
        controller.context(),
        SCOPE,
    )
    assert resumed_verdict.decision == Decision.ALLOW


@pytest.mark.parametrize(
    ("attribute", "value"),
    [
        pytest.param("level", AutonomyLevel.FULL, id="level"),
        pytest.param("halted", True, id="halted"),
    ],
)
def test_controller_properties_have_no_public_setter(
    attribute: str,
    value: object,
) -> None:
    controller = AutonomyController()
    with pytest.raises(AttributeError):
        setattr(controller, attribute, value)

    assert controller.level == AutonomyLevel.OBSERVE
    assert not controller.halted


def test_policy_context_string_observe_denies_reversible_change() -> None:
    verdict = decide(
        CallRequest(
            tool="change",
            risk=RiskLabel.REVERSIBLE,
            targets=("ws-12",),
            preapproved=True,
        ),
        PolicyContext("observe"),
        SCOPE,
    )
    assert verdict.decision == Decision.DENY


def test_policy_context_string_propose_asks_for_reversible_change() -> None:
    verdict = decide(
        CallRequest(
            tool="change",
            risk=RiskLabel.REVERSIBLE,
            targets=("ws-12",),
        ),
        PolicyContext("propose"),
        SCOPE,
    )
    assert verdict.decision == Decision.ASK


def test_call_request_string_risk_reversible_is_coerced() -> None:
    request = CallRequest(
        tool="change",
        risk="reversible",
        targets=("ws-12",),
    )
    assert request.risk is RiskLabel.REVERSIBLE

    verdict = decide(request, PolicyContext(AutonomyLevel.FULL), SCOPE)
    assert verdict.decision == Decision.ALLOW


def test_call_request_string_preapproved_is_type_error() -> None:
    with pytest.raises(TypeError):
        CallRequest(
            tool="change",
            risk=RiskLabel.REVERSIBLE,
            targets=("ws-12",),
            preapproved="no",
        )


def test_policy_context_string_halted_is_type_error() -> None:
    with pytest.raises(TypeError):
        PolicyContext(AutonomyLevel.FULL, halted="false")


def test_scope_string_targets_is_type_error() -> None:
    with pytest.raises(TypeError):
        Scope("ws-12")


def test_call_request_string_targets_is_type_error() -> None:
    with pytest.raises(TypeError):
        CallRequest(
            tool="change",
            risk=RiskLabel.REVERSIBLE,
            targets="ws-12",
        )


def test_autonomy_controller_string_level_is_coerced() -> None:
    controller = AutonomyController("observe")
    assert controller.level is AutonomyLevel.OBSERVE

    controller.raise_to(
        "propose",
        HumanApproval("alice", "reviewed the case"),
    )
    assert controller.level is AutonomyLevel.PROPOSE


def test_autonomy_controller_raise_to_string_level_is_coerced() -> None:
    controller = AutonomyController(AutonomyLevel.OBSERVE)
    controller.raise_to(
        "full",
        HumanApproval("alice", "reviewed the case"),
    )
    assert controller.level is AutonomyLevel.FULL
    assert controller.history[-1].new is AutonomyLevel.FULL


@pytest.mark.parametrize(
    ("risk", "autonomy", "preapproved", "allowlisted", "expected"),
    TABLE_CASES,
)
def test_decision_table_accepts_plain_string_risk_and_autonomy(
    risk: RiskLabel,
    autonomy: AutonomyLevel,
    preapproved: bool,
    allowlisted: bool,
    expected: Decision,
) -> None:
    request = CallRequest(
        tool="test-tool",
        risk=risk.value,
        targets=("ws-12",) if risk.is_change else (),
        preapproved=preapproved,
        allowlisted=allowlisted,
    )
    context = PolicyContext(autonomy=autonomy.value)

    verdict = decide(request, context, SCOPE)
    assert verdict.decision == expected


def test_call_request_rejects_unknown_risk() -> None:
    with pytest.raises(ValueError):
        CallRequest(tool="delete-everything", risk="delete")


def test_policy_context_rejects_unknown_autonomy() -> None:
    with pytest.raises(ValueError):
        PolicyContext("god")


def test_autonomy_controller_rejects_unknown_levels() -> None:
    with pytest.raises(ValueError):
        AutonomyController("god")

    controller = AutonomyController(AutonomyLevel.AUTO)
    with pytest.raises(ValueError):
        controller.lower("god", "bad level")

    approval = HumanApproval("alice", "reviewed the case")
    with pytest.raises(ValueError):
        controller.raise_to("god", approval)


def test_scope_normalises_targets_from_direct_construction() -> None:
    assert Scope(frozenset({" WS-12 "})) == Scope.of("ws-12")
    assert Scope({" WS-12 "}).targets == frozenset({"ws-12"})


def test_string_inputs_are_stored_as_enum_members() -> None:
    assert type(PolicyContext("full").autonomy) is AutonomyLevel
    assert type(CallRequest(tool="read", risk="read").risk) is RiskLabel
    assert type(AutonomyController("auto").level) is AutonomyLevel


@pytest.mark.parametrize("tool", ["", "   ", " \t "])
def test_call_request_rejects_blank_tool(tool: str) -> None:
    with pytest.raises(ValueError):
        CallRequest(tool=tool, risk=RiskLabel.READ)


@pytest.mark.parametrize("tool", [None, 1, b"read"])
def test_call_request_rejects_non_string_tool(tool: object) -> None:
    with pytest.raises(TypeError):
        CallRequest(tool=tool, risk=RiskLabel.READ)


@pytest.mark.parametrize("targets", [["ws-12"], ("ws-12",), []])
def test_call_request_accepts_list_and_tuple_targets(
    targets: list[str] | tuple[str, ...],
) -> None:
    request = CallRequest(
        tool="change",
        risk=RiskLabel.REVERSIBLE,
        targets=targets,
    )
    assert request.targets == tuple(targets)


@pytest.mark.parametrize("targets", [("ws-12", 1), ("ws-12", None)])
def test_call_request_rejects_non_string_target_items(
    targets: tuple[object, ...],
) -> None:
    with pytest.raises(TypeError):
        CallRequest(
            tool="change",
            risk=RiskLabel.REVERSIBLE,
            targets=targets,
        )


@pytest.mark.parametrize("field", ["preapproved", "allowlisted"])
@pytest.mark.parametrize("value", [0, 1, "true", None])
def test_call_request_requires_exact_bool_flags(field: str, value: object) -> None:
    with pytest.raises(TypeError):
        CallRequest(
            tool="change",
            risk=RiskLabel.REVERSIBLE,
            **{field: value},
        )


@pytest.mark.parametrize("halted", [0, 1, "false", None])
def test_policy_context_requires_exact_bool_halted(halted: object) -> None:
    with pytest.raises(TypeError):
        PolicyContext(AutonomyLevel.FULL, halted=halted)


@pytest.mark.parametrize("targets", [["ws-12"], ("ws-12",), "ws-12", b"ws-12"])
def test_scope_rejects_non_set_targets(targets: object) -> None:
    with pytest.raises(TypeError):
        Scope(targets)


def test_scope_rejects_non_string_target_items() -> None:
    with pytest.raises(TypeError):
        Scope(frozenset({"ws-12", 1}))


def test_autonomy_controller_lower_accepts_string_level() -> None:
    controller = AutonomyController(AutonomyLevel.FULL)
    controller.lower("auto", "unexpected behaviour")
    assert controller.level is AutonomyLevel.AUTO
    assert controller.history[-1].new is AutonomyLevel.AUTO


def test_autonomy_controller_halt_rejects_blank_reason() -> None:
    controller = AutonomyController()
    with pytest.raises(ValueError):
        controller.halt("   ")
    assert not controller.halted


def test_autonomy_controller_lower_reason_must_be_string() -> None:
    controller = AutonomyController(AutonomyLevel.FULL)
    with pytest.raises(TypeError):
        controller.lower(AutonomyLevel.AUTO, 1)
    assert controller.level == AutonomyLevel.FULL


def test_autonomy_controller_halt_reason_must_be_string() -> None:
    controller = AutonomyController()
    with pytest.raises(TypeError):
        controller.halt(1)
    assert not controller.halted


def test_call_request_rejects_mock_any_risk() -> None:
    with pytest.raises(TypeError):
        CallRequest(
            tool="wipe_host",
            risk=mock.ANY,
            targets=("ws-1",),
        )


def test_policy_context_rejects_mock_any_autonomy() -> None:
    with pytest.raises(TypeError):
        PolicyContext(autonomy=mock.ANY)


def test_autonomy_controller_rejects_mock_any_level() -> None:
    with pytest.raises(TypeError):
        AutonomyController(level=mock.ANY)


def test_lower_rejects_mock_any_and_leaves_state_unchanged() -> None:
    controller = AutonomyController(AutonomyLevel.AUTO)
    with pytest.raises(TypeError):
        controller.lower(mock.ANY, "trying to lower")
    assert controller.level is AutonomyLevel.AUTO
    assert controller.history == ()


def test_raise_to_rejects_mock_any_and_leaves_state_unchanged() -> None:
    controller = AutonomyController(AutonomyLevel.OBSERVE)
    approval = HumanApproval("alice", "reviewed the case")
    with pytest.raises(TypeError):
        controller.raise_to(mock.ANY, approval)
    assert controller.level is AutonomyLevel.OBSERVE
    assert controller.history == ()


def test_mock_any_risk_cannot_produce_an_allow_verdict() -> None:
    """Regression: ANY used to coerce to READ and allow an out-of-scope change."""
    context = PolicyContext(autonomy=AutonomyLevel.OBSERVE)
    with pytest.raises(TypeError):
        decide(
            CallRequest(
                tool="wipe_host",
                risk=mock.ANY,
                targets=("ws-1",),
            ),
            context,
            Scope.of("ws-12"),
        )


class AlwaysEqual:
    """Compares equal to everything, like unittest.mock.ANY."""

    def __eq__(self, other: object) -> bool:
        return True

    def __hash__(self) -> int:
        return hash("read")


class StrSubclass(str):
    """A str subclass, which must not count as an exact str."""


class SpoofTarget(str):
    """A str subclass whose strip reports a different target."""

    def strip(self, chars: str | None = None) -> str:
        return "ws-12"


class TargetList(list[str]):
    """A list subclass, which must not count as an exact list."""


class TargetSet(set[str]):
    """A set subclass, which must not count as an exact set."""


class ToolName(str):
    """A str subclass, which must not count as an exact str."""


class BypassApproval(HumanApproval):
    """A HumanApproval subclass that skips validation."""

    approver = ""
    reason = ""

    def __init__(self) -> None:
        pass


BAD_ENUM_VALUES = [
    pytest.param(mock.ANY, id="mock-any"),
    pytest.param(AlwaysEqual(), id="always-equal"),
    pytest.param(StrSubclass("read"), id="str-subclass"),
    pytest.param(Decision.ALLOW, id="other-enum"),
    pytest.param(None, id="none"),
    pytest.param(1, id="int"),
    pytest.param(True, id="bool"),
    pytest.param([], id="list"),
    pytest.param({}, id="dict"),
]

CONTROL_CHARACTER_TARGETS = [
    pytest.param("ws-12\n", id="newline"),
    pytest.param("ws-12\x1f", id="unit-separator"),
    pytest.param("ws-\u202e12", id="right-to-left-override"),
    pytest.param("ws\u200b-12", id="zero-width-space"),
    pytest.param("ws-12\x85", id="next-line"),
]


@pytest.mark.parametrize("target", CONTROL_CHARACTER_TARGETS)
def test_normalise_target_rejects_control_characters(target: str) -> None:
    with pytest.raises(ValueError, match="target contains a control character"):
        normalise_target(target)


@pytest.mark.parametrize("target", CONTROL_CHARACTER_TARGETS)
def test_control_character_target_is_denied_at_auto(target: str) -> None:
    request = CallRequest(
        tool="change",
        risk="reversible",
        targets=(target,),
        preapproved=True,
    )
    verdict = decide(
        request,
        PolicyContext(autonomy=AutonomyLevel.AUTO),
        Scope.of("ws-12"),
    )
    assert verdict.decision is Decision.DENY


@pytest.mark.parametrize("target", [None, b"ws", 1])
def test_normalise_target_rejects_non_string_values(target: object) -> None:
    with pytest.raises(TypeError, match="target must be a string"):
        normalise_target(target)


def test_normalise_target_still_strips_ordinary_whitespace() -> None:
    assert normalise_target(" WS-12 ") == "ws-12"


def test_decide_rejects_magic_mock_scope() -> None:
    request = CallRequest(
        tool="wipe_host",
        risk=RiskLabel.IRREVERSIBLE,
        targets=("ws-1",),
    )
    with pytest.raises(TypeError):
        decide(
            request,
            PolicyContext(autonomy=AutonomyLevel.FULL),
            mock.MagicMock(),
        )


def test_decide_rejects_none_scope() -> None:
    request = CallRequest(tool="read", risk=RiskLabel.READ)
    with pytest.raises(TypeError):
        decide(request, PolicyContext(autonomy=AutonomyLevel.OBSERVE), None)


def test_decide_rejects_simple_namespace_request() -> None:
    request = SimpleNamespace(
        tool="read",
        risk=RiskLabel.READ,
        targets=(),
        preapproved=False,
        allowlisted="no",
    )
    with pytest.raises(TypeError):
        decide(
            request,
            PolicyContext(autonomy=AutonomyLevel.OBSERVE),
            SCOPE,
        )


def test_decide_rejects_simple_namespace_context() -> None:
    context = SimpleNamespace(
        autonomy=AutonomyLevel.OBSERVE,
        halted=False,
    )
    with pytest.raises(TypeError):
        decide(
            CallRequest(tool="read", risk=RiskLabel.READ),
            context,
            SCOPE,
        )


def test_decide_by_table_denies_a_risk_that_is_not_a_risk_label() -> None:
    request = object.__new__(CallRequest)
    object.__setattr__(request, "risk", "reversible")
    object.__setattr__(request, "targets", ())
    object.__setattr__(request, "preapproved", False)
    object.__setattr__(request, "allowlisted", False)

    verdict = _decide_by_table(request, AutonomyLevel.FULL)

    assert verdict.decision is Decision.DENY
    assert "denied" in verdict.reason


def test_raise_to_rejects_human_approval_subclass() -> None:
    controller = AutonomyController(AutonomyLevel.OBSERVE)
    with pytest.raises(TypeError):
        controller.raise_to(AutonomyLevel.FULL, BypassApproval())
    assert controller.level is AutonomyLevel.OBSERVE
    assert not controller.halted
    assert controller.history == ()


def test_resume_rejects_human_approval_subclass() -> None:
    controller = AutonomyController(AutonomyLevel.FULL)
    controller.halt("operator stop")
    with pytest.raises(TypeError):
        controller.resume(BypassApproval())
    assert controller.level is AutonomyLevel.FULL
    assert controller.halted
    assert controller.halt_reason == "operator stop"
    assert controller.history == ()


def test_call_request_rejects_str_subclass_target() -> None:
    with pytest.raises(TypeError):
        CallRequest(
            tool="change",
            risk=RiskLabel.REVERSIBLE,
            targets=(SpoofTarget("prod-db"),),
        )


def test_call_request_rejects_list_subclass_targets() -> None:
    with pytest.raises(TypeError):
        CallRequest(
            tool="change",
            risk=RiskLabel.REVERSIBLE,
            targets=TargetList(["ws-12"]),
        )


def test_call_request_rejects_str_subclass_tool() -> None:
    with pytest.raises(TypeError):
        CallRequest(tool=ToolName("read"), risk=RiskLabel.READ)


def test_scope_rejects_str_subclass_target() -> None:
    with pytest.raises(TypeError):
        Scope(frozenset({SpoofTarget("prod-db")}))


def test_scope_rejects_set_subclass_targets() -> None:
    with pytest.raises(TypeError):
        Scope(TargetSet({"ws-12"}))


@pytest.mark.parametrize("target", [None, b"ws-12"])
def test_scope_contains_rejects_non_string_values(target: object) -> None:
    with pytest.raises(TypeError):
        SCOPE.contains(target)


def test_lower_rejects_str_subclass_reason() -> None:
    controller = AutonomyController(AutonomyLevel.FULL)
    with pytest.raises(TypeError):
        controller.lower(AutonomyLevel.AUTO, ToolName("unexpected behaviour"))
    assert controller.level is AutonomyLevel.FULL
    assert controller.history == ()


def test_halt_rejects_str_subclass_reason() -> None:
    controller = AutonomyController(AutonomyLevel.FULL)
    with pytest.raises(TypeError):
        controller.halt(ToolName("operator stop"))
    assert not controller.halted
    assert controller.halt_reason is None


@pytest.mark.parametrize(
    ("approver", "reason"),
    [
        (ToolName("alice"), "ok"),
        ("alice", ToolName("ok")),
    ],
)
def test_human_approval_rejects_str_subclass_fields(
    approver: object,
    reason: object,
) -> None:
    with pytest.raises(TypeError):
        HumanApproval(approver=approver, reason=reason)


def test_verdict_rejects_mock_any_decision() -> None:
    with pytest.raises(TypeError):
        Verdict(mock.ANY, "x")


def test_verdict_rejects_blank_reason() -> None:
    with pytest.raises(ValueError):
        Verdict("allow", "")


@pytest.mark.parametrize("reason", [None, 1, b"ok", ToolName("ok")])
def test_verdict_rejects_non_exact_string_reason(reason: object) -> None:
    with pytest.raises(TypeError):
        Verdict("allow", reason)


def test_verdict_coerces_string_decision() -> None:
    verdict = Verdict("allow", "ok")
    assert verdict.decision is Decision.ALLOW


def test_autonomy_change_rejects_unknown_new_level() -> None:
    with pytest.raises(ValueError):
        AutonomyChange(
            previous=AutonomyLevel.OBSERVE,
            new="god",
            actor="alice",
            reason="ok",
        )


def test_autonomy_change_coerces_string_levels() -> None:
    change = AutonomyChange(
        previous="observe",
        new="full",
        actor="alice",
        reason="ok",
    )
    assert change.previous is AutonomyLevel.OBSERVE
    assert change.new is AutonomyLevel.FULL


@pytest.mark.parametrize(
    ("actor", "reason"),
    [
        ("", "ok"),
        ("   ", "ok"),
        ("alice", ""),
        ("alice", "   "),
    ],
)
def test_autonomy_change_rejects_blank_text(actor: str, reason: str) -> None:
    with pytest.raises(ValueError):
        AutonomyChange(
            previous=AutonomyLevel.OBSERVE,
            new=AutonomyLevel.FULL,
            actor=actor,
            reason=reason,
        )


@pytest.mark.parametrize(
    ("actor", "reason"),
    [
        (None, "ok"),
        (1, "ok"),
        (ToolName("alice"), "ok"),
        ("alice", None),
        ("alice", 1),
        ("alice", ToolName("ok")),
    ],
)
def test_autonomy_change_rejects_non_exact_string_text(
    actor: object,
    reason: object,
) -> None:
    with pytest.raises(TypeError):
        AutonomyChange(
            previous=AutonomyLevel.OBSERVE,
            new=AutonomyLevel.FULL,
            actor=actor,
            reason=reason,
        )


@pytest.mark.parametrize("risk", BAD_ENUM_VALUES)
def test_call_request_rejects_bad_risk_values(risk: object) -> None:
    with pytest.raises(TypeError) as excinfo:
        CallRequest(tool="change", risk=risk, targets=("ws-12",))
    assert "risk" in str(excinfo.value)


@pytest.mark.parametrize("autonomy", BAD_ENUM_VALUES)
def test_policy_context_rejects_bad_autonomy_values(autonomy: object) -> None:
    with pytest.raises(TypeError) as excinfo:
        PolicyContext(autonomy=autonomy)
    assert "autonomy" in str(excinfo.value)


@pytest.mark.parametrize("level", BAD_ENUM_VALUES)
def test_autonomy_controller_rejects_bad_level_values(level: object) -> None:
    with pytest.raises(TypeError) as excinfo:
        AutonomyController(level=level)
    assert "level" in str(excinfo.value)


@pytest.mark.parametrize("level", BAD_ENUM_VALUES)
def test_lower_rejects_bad_level_values(level: object) -> None:
    controller = AutonomyController(AutonomyLevel.FULL)
    with pytest.raises(TypeError) as excinfo:
        controller.lower(level, "bad level")
    assert "to" in str(excinfo.value)
    assert controller.level is AutonomyLevel.FULL
    assert controller.history == ()


@pytest.mark.parametrize("level", BAD_ENUM_VALUES)
def test_raise_to_rejects_bad_level_values(level: object) -> None:
    controller = AutonomyController(AutonomyLevel.OBSERVE)
    approval = HumanApproval("alice", "reviewed the case")
    with pytest.raises(TypeError) as excinfo:
        controller.raise_to(level, approval)
    assert "to" in str(excinfo.value)
    assert controller.level is AutonomyLevel.OBSERVE
    assert controller.history == ()
