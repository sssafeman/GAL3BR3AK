"""Policy, case integrity and the last stop check for reversible tool calls."""

from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any

import pytest

from g4l3br34k.core.casefile import CaseFile, Entry, TamperError
from g4l3br34k.core.policy import AutonomyController, HumanApproval, Scope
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
from g4l3br34k.core.types import AutonomyLevel, RiskLabel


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
    assert last.data["reason"] == result.reason == "missing evidence"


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
