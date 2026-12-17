"""Policy, case integrity and the last stop check for reversible tool calls."""

from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any

import pytest

from g4l3br34k.core.casefile import CaseFile, Entry, TamperError
from g4l3br34k.core.policy import AutonomyController, HumanApproval, Scope, Verdict
from g4l3br34k.core.rules import RuleResult
from g4l3br34k.core.tools import (
    CallStatus,
    Param,
    ParamType,
    ToolRegistry,
    ToolResult,
    ToolSpec,
    UndoPlan,
)
from g4l3br34k.core.types import AutonomyLevel, Decision, RiskLabel


def _registry(
    case: CaseFile,
    controller: AutonomyController,
    check: Callable[[Mapping[str, Any], tuple[Entry, ...]], RuleResult] | None,
    calls: list[str],
) -> ToolRegistry:
    registry = ToolRegistry(case_file=case, controller=controller, scope=Scope.of("lab-1"))

    def run(arguments: Mapping[str, Any]) -> ToolResult:
        calls.append("run")
        return ToolResult(data={}, record={})

    def undo(arguments: Mapping[str, Any]) -> UndoPlan:
        calls.append("undo")
        return UndoPlan("restore", arguments)

    registry.register(
        ToolSpec(
            name="change",
            version="1.0.0",
            risk=RiskLabel.REVERSIBLE,
            description="Inert change",
            params=(Param("target", ParamType.STRING, "Fixture name"),),
            target_param="target",
            undo=undo,
            handler=run,
            check_change=check,
        )
    )
    return registry


def test_only_change_tools_can_declare_a_callable_check(tmp_path: Path) -> None:
    case = CaseFile.create(tmp_path / "case.jsonl", "test")
    with pytest.raises(TypeError, match="check_change"):
        _registry(case, AutonomyController(), False, [])
    with pytest.raises(ValueError, match="check_change"):
        ToolSpec(
            name="lookup",
            version="1.0.0",
            risk=RiskLabel.READ,
            description="Inert lookup",
            params=(),
            handler=lambda _: ToolResult({}, {}),
            check_change=lambda *_: RuleResult(True, "ok"),
        )


def test_check_sees_verified_case_and_normalised_target_before_approval(tmp_path: Path) -> None:
    case = CaseFile.create(tmp_path / "case.jsonl", "test")
    observation = case.append("observation", {"target": "lab-1"})
    calls: list[str] = []
    seen: list[tuple[str, str]] = []

    def check(args: Mapping[str, Any], entries: tuple[Entry, ...]) -> RuleResult:
        seen.append((args["target"], entries[-1].hash))
        with pytest.raises(TypeError):
            args["target"] = "lab-2"
        with pytest.raises(TypeError):
            entries[-1].data["target"] = "lab-2"
        return RuleResult(False, "missing evidence")

    registry = _registry(case, AutonomyController(AutonomyLevel.PROPOSE), check, calls)
    result = registry.call(
        "change", {"target": " LAB-1 "}, approval=HumanApproval("reviewer", "fixture")
    )
    assert result.status is CallStatus.DENIED
    assert seen == [("lab-1", observation.hash)]
    assert calls == []
    last = tuple(case.entries())[-1]
    assert last.kind == "tool_call"
    assert last.data["decision"] == "deny"
    assert last.data["approved_by"] is None
    assert last.data["reason"] == result.reason == "the change check denied the call"


@pytest.mark.parametrize("text", ["fixture note", "fixture note\n", "fixture note" * 1000])
def test_check_denials_use_fixed_text_even_when_the_hook_reason_is_long(
    tmp_path: Path, text: str
) -> None:
    case = CaseFile.create(tmp_path / "case.jsonl", "test")
    calls: list[str] = []
    registry = _registry(
        case, AutonomyController(AutonomyLevel.FULL), lambda *_: RuleResult(False, text), calls
    )
    result = registry.call("change", {"target": "lab-1"})
    assert result.status is CallStatus.DENIED
    assert result.reason == "the change check denied the call"
    assert "fixture note" not in case.path.read_text()
    assert calls == []
    denied = tuple(case.entries())[-1]
    assert denied.kind == "tool_call"
    assert denied.hash == result.entry_hash
    assert denied.data["decision"] == "deny"
    assert denied.data["reason"] == result.reason
    assert denied.data["arguments_recorded"] is True


@pytest.mark.parametrize("failure", ["exception", "truthy"])
def test_broken_checks_fail_closed_without_quoting_data(tmp_path: Path, failure: str) -> None:
    case = CaseFile.create(tmp_path / "case.jsonl", "test")
    calls: list[str] = []

    def check(args: Mapping[str, Any], entries: tuple[Entry, ...]) -> object:
        if failure == "exception":
            raise ValueError("untrusted marker")
        return True

    registry = _registry(case, AutonomyController(AutonomyLevel.FULL), check, calls)
    result = registry.call("change", {"target": "lab-1"})
    assert result.status is CallStatus.DENIED
    assert calls == []
    assert "untrusted marker" not in case.path.read_text()
    assert tuple(case.entries())[-1].data["decision"] == "deny"


def test_base_denial_skips_check_and_undo(tmp_path: Path) -> None:
    case = CaseFile.create(tmp_path / "case.jsonl", "test")
    calls: list[str] = []

    def check(args: Mapping[str, Any], entries: tuple[Entry, ...]) -> RuleResult:
        calls.append("check")
        return RuleResult(True, "ok")

    controller = AutonomyController(AutonomyLevel.FULL)
    registry = _registry(case, controller, check, calls)
    assert registry.call("change", {"target": "lab-2"}).status is CallStatus.DENIED
    controller.halt("fixture pause")
    assert registry.call("change", {"target": "lab-1"}).status is CallStatus.DENIED
    assert calls == []


def test_check_never_uses_an_edited_case(tmp_path: Path) -> None:
    case = CaseFile.create(tmp_path / "case.jsonl", "test")
    case.append("observation", {"target": "lab-1"})
    case.append("note", {})
    case.path.write_bytes(case.path.read_bytes().replace(b"lab-1", b"lab-2"))
    calls: list[str] = []
    registry = _registry(
        case, AutonomyController(AutonomyLevel.FULL), lambda *_: RuleResult(True, "ok"), calls
    )
    with pytest.raises(TamperError):
        registry.call("change", {"target": "lab-1"})
    assert calls == []
    assert len(case) == 3


def test_an_unexpected_case_head_stops_before_the_check(tmp_path: Path) -> None:
    case = CaseFile.create(tmp_path / "case.jsonl", "test")
    calls: list[str] = []

    def check(args: Mapping[str, Any], entries: tuple[Entry, ...]) -> RuleResult:
        calls.append("check")
        return RuleResult(True, "ok")

    registry = _registry(case, AutonomyController(AutonomyLevel.FULL), check, calls)
    CaseFile.open(case.path).append("observation", {"target": "lab-1"})
    with pytest.raises(TamperError):
        registry.call("change", {"target": "lab-1"})
    assert calls == []


def test_stop_after_undo_is_recorded_still_blocks_dispatch(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    case = CaseFile.create(tmp_path / "case.jsonl", "test")
    controller = AutonomyController(AutonomyLevel.FULL)
    calls: list[str] = []
    registry = _registry(case, controller, None, calls)
    append = case.append

    def stop_after_undo(kind: str, data: Mapping[str, Any]) -> Entry:
        entry = append(kind, data)
        if kind == "undo_step":
            controller.halt("fixture pause")
        return entry

    monkeypatch.setattr(case, "append", stop_after_undo)
    result = registry.call("change", {"target": "lab-1"})
    assert result.status is CallStatus.DENIED
    assert calls == ["undo"]
    call, undo, denied = tuple(case.entries())[-3:]
    assert undo.kind == "undo_step"
    assert denied.kind == "tool_result"
    assert denied.hash == result.entry_hash
    assert denied.data["status"] == "denied"
    assert denied.data["call"] == call.hash
    assert "stop switch" in result.reason


def test_lowering_autonomy_during_the_check_blocks_undo_and_dispatch(tmp_path: Path) -> None:
    case = CaseFile.create(tmp_path / "case.jsonl", "test")
    controller = AutonomyController(AutonomyLevel.FULL)
    calls: list[str] = []

    def check(args: Mapping[str, Any], entries: tuple[Entry, ...]) -> RuleResult:
        controller.lower(AutonomyLevel.OBSERVE, "synthetic pause")
        return RuleResult(True, "ok")

    registry = _registry(case, controller, check, calls)
    result = registry.call("change", {"target": "lab-1"}, approval=HumanApproval("sam", "test"))
    assert result.status is CallStatus.DENIED
    assert calls == []
    last = tuple(case.entries())[-1]
    assert last.kind == "tool_call"
    assert last.data["decision"] == "deny"
    assert last.data["approved_by"] is None


def test_controller_revision_counts_real_transitions_only() -> None:
    controller = AutonomyController(AutonomyLevel.FULL)
    approval = HumanApproval("reviewer", "fixture")
    controller.resume(approval)
    controller.lower(AutonomyLevel.FULL, "keep")
    assert controller.revision == 0
    controller.halt("pause")
    controller.halt("already stopped")
    assert controller.revision == 1
    controller.resume(approval)
    assert controller.revision == 2
    controller.lower(AutonomyLevel.AUTO, "fixture")
    assert controller.revision == 3
    controller.raise_to(AutonomyLevel.FULL, approval)
    assert controller.revision == 4


@pytest.mark.parametrize(
    ("initial", "change"),
    [
        (AutonomyLevel.FULL, "observe"),
        (AutonomyLevel.FULL, "propose"),
        (AutonomyLevel.AUTO, "propose"),
        (AutonomyLevel.PROPOSE, "observe"),
        (AutonomyLevel.FULL, "lower_then_raise"),
        (AutonomyLevel.FULL, "halt_then_resume"),
    ],
)
def test_authority_changes_after_undo_require_a_new_call(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, initial: AutonomyLevel, change: str
) -> None:
    case = CaseFile.create(tmp_path / "case.jsonl", "test")
    controller = AutonomyController(initial)
    approval = HumanApproval("reviewer", "fixture")
    calls: list[str] = []
    registry = _registry(case, controller, None, calls)
    append = case.append

    def alter_authority(kind: str, data: Mapping[str, Any]) -> Entry:
        entry = append(kind, data)
        if kind == "undo_step":
            if change == "lower_then_raise":
                controller.lower(AutonomyLevel.OBSERVE, "synthetic pause")
                controller.raise_to(initial, approval)
            elif change == "halt_then_resume":
                controller.halt("synthetic pause")
                controller.resume(approval)
            else:
                controller.lower(AutonomyLevel(change), "synthetic pause")
        return entry

    with monkeypatch.context() as patch:
        patch.setattr(case, "append", alter_authority)
        result = registry.call("change", {"target": "lab-1"}, approval=approval)
    assert result.status is CallStatus.DENIED
    assert result.data is None
    assert calls == ["undo"]
    call, plan, denial = tuple(case.entries())[-3:]
    assert plan.kind == "undo_step"
    assert denial.kind == "tool_result"
    assert denial.hash == result.entry_hash
    assert denial.data["call"] == call.hash
    assert denial.data["status"] == "denied"
    assert denial.data["reason"] == result.reason
    assert case.verify(expected_head=result.entry_hash) == 4
    if controller.level is AutonomyLevel.PROPOSE:
        retry = registry.call("change", {"target": "lab-1"})
        assert retry.status is CallStatus.NEEDS_APPROVAL
        fresh = HumanApproval("reviewer", "approve retry")
        assert registry.call("change", {"target": "lab-1"}, approval=fresh).status is CallStatus.OK
        assert calls == ["undo", "undo", "run"]


@pytest.mark.parametrize("decision", [Decision.ASK, Decision.DENY])
def test_final_policy_check_can_revoke_authority_with_unchanged_autonomy(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, decision: Decision
) -> None:
    case = CaseFile.create(tmp_path / "case.jsonl", "test")
    calls: list[str] = []
    registry = _registry(case, AutonomyController(AutonomyLevel.FULL), None, calls)

    def recheck(*args: object) -> Verdict:
        return Verdict(decision if "undo" in calls else Decision.ALLOW, "fixture policy")

    monkeypatch.setattr("g4l3br34k.core.tools.decide", recheck)
    result = registry.call("change", {"target": "lab-1"}, approval=HumanApproval("sam", "test"))
    assert result.status is CallStatus.DENIED
    assert calls == ["undo"]
    assert tuple(case.entries())[-1].data["status"] == "denied"
