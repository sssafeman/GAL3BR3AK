"""Offline response through the registry, using only a temporary case and fixture."""

from __future__ import annotations

import json
import runpy
from collections.abc import Mapping
from pathlib import Path
from typing import Any

import pytest

from g4l3br34k.core.casefile import CaseFile, Entry, TamperError
from g4l3br34k.core.policy import AutonomyController, HumanApproval, Scope
from g4l3br34k.core.tools import CallStatus, ToolRegistry
from g4l3br34k.core.types import AutonomyLevel, RiskLabel
from g4l3br34k.tools.simulated_response import ResponseSimulation, SimulatedTarget

HOST = SimulatedTarget("host", "ws-12")
ACCOUNT = SimulatedTarget("account", "analyst@example.test")
ADDRESS = SimulatedTarget("address", "192.0.2.7")
EVENTS = {1: HOST, 2: ACCOUNT, 3: ADDRESS}
SCOPE = Scope.of(*(subject.target for subject in EVENTS.values()))
APPROVAL = HumanApproval("reviewer", "synthetic exercise")
CHANGES = [
    (1, "sim_isolate_host", "sim_release_host"),
    (2, "sim_disable_account", "sim_enable_account"),
    (3, "sim_block_address", "sim_unblock_address"),
]


@pytest.fixture
def case(tmp_path: Path) -> CaseFile:
    return CaseFile.create(tmp_path / "case.jsonl", "offline")


def _simulation(
    case: CaseFile,
    level: AutonomyLevel = AutonomyLevel.FULL,
    *,
    scope: Scope = SCOPE,
    preapproved: frozenset[str] = frozenset(),
) -> ResponseSimulation:
    return ResponseSimulation(
        case_file=case,
        controller=AutonomyController(level),
        scope=scope,
        observations=EVENTS,
        preapproved=preapproved,
    )


def _observe(registry: ToolRegistry, record_id: int) -> str:
    outcome = registry.call("sim_observe", {"record_id": record_id})
    assert outcome.status is CallStatus.OK
    assert outcome.data["found"] is True
    return outcome.entry_hash


def test_only_inert_read_and_reversible_changes_are_registered(case: CaseFile) -> None:
    simulation = _simulation(case)
    specs = simulation.registry.specs()
    assert {spec.name for spec in specs} == {
        "sim_observe",
        *(name for _, action, reverse in CHANGES for name in (action, reverse)),
    }
    assert simulation.state == frozenset()
    for spec in specs:
        assert spec.version == "1.0.0"
        if spec.name == "sim_observe":
            assert spec.risk is RiskLabel.READ
            assert [p.name for p in spec.params] == ["record_id"]
            continue
        assert spec.risk is RiskLabel.REVERSIBLE
        assert spec.target_param == "target"
        assert spec.undo is not None
        assert spec.check_change is not None
        assert [p.name for p in spec.params] == ["target", "if_current"]


@pytest.mark.parametrize(
    ("kind", "target"),
    [
        ("device", "ws-12"),
        ("host", "untrusted marker"),
        ("host", "ws-12\n"),
        ("account", "x" * 254),
        ("address", "192.0.2.7/24"),
        ("address", "example.test"),
    ],
)
def test_fixture_rejects_malformed_subjects(kind: str, target: str) -> None:
    with pytest.raises(ValueError):
        SimulatedTarget(kind, target)


@pytest.mark.parametrize("observations", [{True: HOST}, {-1: ADDRESS}, {1: "ws-12"}])
def test_bad_fixture_is_rejected_before_any_call(
    case: CaseFile, observations: Mapping[int, SimulatedTarget]
) -> None:
    with pytest.raises((ValueError, TypeError)):
        ResponseSimulation(
            case_file=case,
            controller=AutonomyController(),
            scope=SCOPE,
            observations=observations,
        )
    assert len(case) == 1


def test_read_cannot_extend_or_replace_the_frozen_fixture(case: CaseFile) -> None:
    observations = {1: SimulatedTarget("host", " WS-12 ")}
    simulation = ResponseSimulation(
        case_file=case,
        controller=AutonomyController(),
        scope=SCOPE,
        observations=observations,
    )
    observations[1] = ACCOUNT
    observations[2] = ACCOUNT
    registry = simulation.registry
    for arguments in ({"record_id": True}, {"record_id": 1, "target": ACCOUNT.target}):
        assert registry.call("sim_observe", arguments).status is CallStatus.REJECTED
    result = registry.call("sim_observe", {"record_id": 1})
    assert result.status is CallStatus.OK
    assert result.data == {
        "simulated": True,
        "found": True,
        "event_ref": "sim:1",
        "kind": "host",
        "target": HOST.target,
    }
    assert registry.call("sim_observe", {"record_id": 2}).data["found"] is False


@pytest.mark.parametrize(("record_id", "action", "reverse"), CHANGES)
def test_action_and_recorded_undo_restore_the_fixture(
    case: CaseFile, record_id: int, action: str, reverse: str
) -> None:
    simulation = _simulation(case)
    registry = simulation.registry
    subject = EVENTS[record_id]
    evidence = _observe(registry, record_id)
    result = registry.call(action, {"target": f" {subject.target.upper()} "})
    assert result.status is CallStatus.OK
    assert result.data == {
        "simulated": True,
        "kind": subject.kind,
        "target": subject.target,
        "active": True,
        "changed": True,
        "evidence_ref": evidence,
    }
    assert simulation.state == frozenset({subject})
    call, undo, recorded = tuple(case.entries())[-3:]
    assert (call.kind, undo.kind, recorded.kind) == ("tool_call", "undo_step", "tool_result")
    assert call.data["arguments"] == {"target": subject.target}
    assert call.data["risk"] == "reversible"
    assert call.hash == undo.data["call"] == recorded.data["call"]
    assert result.entry_hash == recorded.hash
    assert recorded.data["record"] == result.data
    assert undo.data["undo_tool"] == reverse
    assert undo.data["undo_arguments"] == {"target": subject.target, "if_current": call.hash}

    restored = registry.call(undo.data["undo_tool"], undo.data["undo_arguments"])
    assert restored.status is CallStatus.OK
    assert restored.data["active"] is False
    assert restored.data["changed"] is True
    assert restored.data["evidence_ref"] == evidence
    assert simulation.state == frozenset()
    redo = tuple(case.entries())[-2]
    assert redo.kind == "undo_step"
    assert redo.data["undo_tool"] == action
    assert registry.call(action, redo.data["undo_arguments"]).status is CallStatus.OK
    assert simulation.state == frozenset({subject})
    assert case.verify(expected_head=case.head) == 12


@pytest.mark.parametrize("level", list(AutonomyLevel))
@pytest.mark.parametrize(("record_id", "action", "reverse"), CHANGES)
def test_outside_scope_never_runs_even_with_evidence_and_approval(
    case: CaseFile, level: AutonomyLevel, record_id: int, action: str, reverse: str
) -> None:
    simulation = _simulation(
        case, level, scope=Scope.of("other"), preapproved=frozenset({action, reverse})
    )
    registry = simulation.registry
    _observe(registry, record_id)
    for tool in (action, reverse):
        result = registry.call(tool, {"target": EVENTS[record_id].target}, approval=APPROVAL)
        assert result.status is CallStatus.DENIED
        assert "outside the scope" in result.reason
    assert not simulation.state
    assert [entry.kind for entry in tuple(case.entries())[3:]] == ["tool_call", "tool_call"]


@pytest.mark.parametrize(
    ("level", "preapproved", "approval", "expected"),
    [
        (AutonomyLevel.OBSERVE, True, APPROVAL, CallStatus.DENIED),
        (AutonomyLevel.PROPOSE, True, None, CallStatus.NEEDS_APPROVAL),
        (AutonomyLevel.PROPOSE, False, APPROVAL, CallStatus.OK),
        (AutonomyLevel.AUTO, False, None, CallStatus.NEEDS_APPROVAL),
        (AutonomyLevel.AUTO, True, None, CallStatus.OK),
        (AutonomyLevel.FULL, False, None, CallStatus.OK),
    ],
)
def test_evidence_preserves_the_policy_decision(
    case: CaseFile,
    level: AutonomyLevel,
    preapproved: bool,
    approval: HumanApproval | None,
    expected: CallStatus,
) -> None:
    tool = "sim_isolate_host"
    allowed = frozenset({tool}) if preapproved else frozenset()
    simulation = _simulation(case, level, preapproved=allowed)
    _observe(simulation.registry, 1)
    result = simulation.registry.call(tool, {"target": HOST.target}, approval=approval)
    assert result.status is expected
    assert bool(simulation.state) is (expected is CallStatus.OK)
    call = tuple(case.entries())[3]
    assert call.data["approved_by"] == (
        APPROVAL.approver if approval and expected is CallStatus.OK else None
    )
    if level is AutonomyLevel.AUTO and preapproved:
        undo = tuple(case.entries())[-2].data
        pending = simulation.registry.call(undo["undo_tool"], undo["undo_arguments"])
        assert pending.status is CallStatus.NEEDS_APPROVAL
        assert simulation.state == frozenset({HOST})


@pytest.mark.parametrize("level", list(AutonomyLevel))
@pytest.mark.parametrize(("record_id", "action", "reverse"), CHANGES)
def test_r3_requires_a_positive_observation_of_this_target_before_approval(
    case: CaseFile, level: AutonomyLevel, record_id: int, action: str, reverse: str
) -> None:
    simulation = _simulation(case, level, preapproved=frozenset({action, reverse}))
    registry = simulation.registry
    _observe(registry, (record_id % 3) + 1)
    empty = registry.call("sim_observe", {"record_id": 999})
    assert empty.status is CallStatus.OK
    assert empty.data["found"] is False
    for tool in (action, reverse):
        for approval in (None, APPROVAL):
            result = registry.call(tool, {"target": EVENTS[record_id].target}, approval=approval)
            assert result.status is CallStatus.DENIED
            if level is not AutonomyLevel.OBSERVE:
                assert "R3" in result.reason
    assert not simulation.state
    assert all(entry.kind == "tool_call" for entry in tuple(case.entries())[5:])


def test_a_host_hit_never_counts_for_other_hosts_or_a_same_named_account(case: CaseFile) -> None:
    fixture = {
        1: HOST,
        4: SimulatedTarget("account", HOST.target),
        5: SimulatedTarget("host", "ws-1"),
    }
    simulation = ResponseSimulation(
        case_file=case,
        controller=AutonomyController(AutonomyLevel.FULL),
        scope=Scope.of(HOST.target, "ws-1"),
        observations=fixture,
    )
    registry = simulation.registry
    _observe(registry, 1)
    args = {"target": HOST.target}
    assert registry.call("sim_isolate_host", {"target": "ws-1"}).status is CallStatus.DENIED
    assert registry.call("sim_disable_account", args).status is CallStatus.DENIED
    wrong_kind = registry.call("sim_block_address", args)
    assert wrong_kind.status is CallStatus.DENIED
    assert "R3" in wrong_kind.reason
    assert registry.call("sim_isolate_host", args).status is CallStatus.OK
    _observe(registry, 4)
    assert registry.call("sim_disable_account", args).status is CallStatus.OK
    assert simulation.state == frozenset({HOST, fixture[4]})


def test_copied_result_and_untrusted_target_or_approval_are_not_evidence(
    case: CaseFile, tmp_path: Path
) -> None:
    other = CaseFile.create(tmp_path / "other.jsonl", "other")
    _observe(_simulation(other).registry, 1)
    foreign = tuple(other.entries())[-1]
    case.append("tool_result", foreign.data)
    case.append("finding", foreign.data["record"])
    simulation = _simulation(case)
    registry = simulation.registry
    args = {"target": HOST.target}
    for extra in (
        {"evidence_ref": foreign.hash},
        {"approved_by": "reviewer"},
        {"preapproved": True},
        {"kind": "account"},
        {"target": [HOST.target]},
        {"target": "untrusted marker"},
    ):
        assert registry.call("sim_isolate_host", args | extra).status is CallStatus.REJECTED
    assert registry.call("sim_isolate_host", args).status is CallStatus.DENIED
    assert "untrusted marker" not in case.path.read_text()
    assert not simulation.state


@pytest.mark.parametrize(
    "error",
    ["unrecorded", "counterfeit", "wrong_subject", "not_bool", "approver", "missing_approval"],
)
def test_invalid_observations_do_not_count_as_r3_evidence(case: CaseFile, error: str) -> None:
    simulation = _simulation(case)
    metadata = {"approved_by": "reviewer" if error == "approver" else None}
    if error == "missing_approval":
        metadata = {}
    call = case.append(
        "tool_call",
        {
            "tool": "sim_observe",
            "version": "1.0.0",
            "risk": "read",
            "decision": "allow",
            "arguments": {"record_id": 1},
            "arguments_recorded": error != "unrecorded",
            **metadata,
        },
    )
    case.append(
        "tool_result",
        {
            "tool": "sim_observe",
            "status": "ok",
            "call": call.hash,
            "record": {
                "found": 1 if error == "not_bool" else True,
                "simulated": True,
                "event_ref": "sim:9" if error == "counterfeit" else "sim:1",
                "kind": HOST.kind,
                "target": "ws-10" if error == "wrong_subject" else HOST.target,
            },
        },
    )
    result = simulation.registry.call("sim_isolate_host", {"target": HOST.target})
    assert result.status is CallStatus.DENIED
    assert "R3" in result.reason
    assert not simulation.state


@pytest.mark.parametrize(
    "overrides",
    [
        {"arguments": {"target": "ws-12", "extra": True}},
        {"arguments": {"target": "WS-12"}},
        {"arguments": {"target": " ws-12 "}},
        {"arguments": {"target": "ws-12", "if_current": None}},
        {"approved_by": "reviewer"},
        {"approved_by": False},
        {"approved_by": ""},
        {"decision": "ask", "approved_by": None},
        {"decision": "ask", "approved_by": "  "},
        {"decision": "ask", "approved_by": 1},
        pytest.param({}, id="missing-approval-field"),
    ],
)
def test_inconsistent_change_records_cannot_project_state(
    case: CaseFile, overrides: dict[str, Any]
) -> None:
    simulation = _simulation(case)
    evidence = _observe(simulation.registry, 1)
    metadata = {
        "tool": "sim_isolate_host",
        "version": "1.0.0",
        "risk": "reversible",
        "decision": "allow",
        "reason": "fixture",
        "arguments": {"target": HOST.target},
        "arguments_recorded": True,
        "approved_by": None,
        **overrides,
    }
    if not overrides:
        del metadata["approved_by"]
    call = case.append("tool_call", metadata)
    _append_synthetic_result(case, call.hash, evidence)
    assert case.verify(expected_head=case.head) == 6
    assert not simulation.state


def test_denied_call_with_a_spurious_result_never_changes_state(case: CaseFile) -> None:
    simulation = _simulation(case, AutonomyLevel.OBSERVE)
    evidence = _observe(simulation.registry, 1)
    result = simulation.registry.call("sim_isolate_host", {"target": HOST.target})
    assert result.status is CallStatus.DENIED
    _append_synthetic_result(case, result.entry_hash, evidence)
    assert not simulation.state


def _append_synthetic_result(case: CaseFile, call_hash: str, evidence: str) -> None:
    """Supply consistent undo and result metadata to isolate call validation."""
    case.append(
        "undo_step",
        {
            "tool": "sim_isolate_host",
            "call": call_hash,
            "undo_tool": "sim_release_host",
            "undo_arguments": {"target": HOST.target, "if_current": call_hash},
        },
    )
    case.append(
        "tool_result",
        {
            "tool": "sim_isolate_host",
            "status": "ok",
            "call": call_hash,
            "record": {
                "simulated": True,
                "kind": HOST.kind,
                "target": HOST.target,
                "active": True,
                "changed": True,
                "evidence_ref": evidence,
            },
        },
    )


def test_lowered_autonomy_blocks_an_in_flight_simulated_change(
    case: CaseFile, monkeypatch: pytest.MonkeyPatch
) -> None:
    controller = AutonomyController(AutonomyLevel.FULL)
    simulation = ResponseSimulation(
        case_file=case, controller=controller, scope=SCOPE, observations=EVENTS
    )
    _observe(simulation.registry, 1)
    append = case.append

    def lower_after_plan(kind: str, data: Mapping[str, Any]) -> Entry:
        entry = append(kind, data)
        if kind == "undo_step":
            controller.lower(AutonomyLevel.PROPOSE, "fixture pause")
        return entry

    with monkeypatch.context() as patch:
        patch.setattr(case, "append", lower_after_plan)
        result = simulation.registry.call("sim_isolate_host", {"target": HOST.target})
    assert result.status is CallStatus.DENIED
    assert not simulation.state
    retry = simulation.registry.call("sim_isolate_host", {"target": HOST.target})
    assert retry.status is CallStatus.NEEDS_APPROVAL
    assert not simulation.state


def test_stop_denies_action_and_undo_then_human_resume_allows_undo(case: CaseFile) -> None:
    controller = AutonomyController(AutonomyLevel.FULL)
    simulation = ResponseSimulation(
        case_file=case, controller=controller, scope=SCOPE, observations=EVENTS
    )
    registry = simulation.registry
    _observe(registry, 1)
    _observe(registry, 2)
    assert registry.call("sim_isolate_host", {"target": HOST.target}).status is CallStatus.OK
    undo = tuple(case.entries())[-2].data
    controller.halt("pause")
    for tool, arguments in (
        ("sim_disable_account", {"target": ACCOUNT.target}),
        (undo["undo_tool"], undo["undo_arguments"]),
    ):
        result = registry.call(tool, arguments, approval=APPROVAL)
        assert result.status is CallStatus.DENIED
        assert "stop switch" in result.reason
    assert simulation.state == frozenset({HOST})
    assert sum(e.kind == "undo_step" for e in case.entries()) == 1
    controller.resume(APPROVAL)
    assert registry.call(undo["undo_tool"], undo["undo_arguments"]).status is CallStatus.OK
    assert not simulation.state


def test_duplicate_action_preserves_prior_state_and_stale_undo_is_denied(case: CaseFile) -> None:
    simulation = _simulation(case)
    registry = simulation.registry
    _observe(registry, 1)
    args = {"target": HOST.target}
    assert registry.call("sim_isolate_host", args).status is CallStatus.OK
    old = tuple(case.entries())[-2].data
    repeat = registry.call("sim_isolate_host", args)
    assert repeat.status is CallStatus.OK
    assert repeat.data["changed"] is False
    latest = tuple(case.entries())[-2].data
    assert latest["undo_tool"] == "sim_isolate_host"
    swapped = registry.call("sim_release_host", latest["undo_arguments"])
    assert swapped.status is CallStatus.DENIED
    assert registry.call(latest["undo_tool"], latest["undo_arguments"]).status is CallStatus.OK
    stale = registry.call(old["undo_tool"], old["undo_arguments"], approval=APPROVAL)
    assert stale.status is CallStatus.DENIED
    assert stale.reason == "the undo step does not match the latest change"
    assert simulation.state == frozenset({HOST})


def test_undo_only_depends_on_the_named_targets_last_change(case: CaseFile) -> None:
    simulation = _simulation(case)
    registry = simulation.registry
    for record_id, action, _ in CHANGES:
        _observe(registry, record_id)
        result = registry.call(action, {"target": EVENTS[record_id].target})
        assert result.status is CallStatus.OK
    assert simulation.state == frozenset(EVENTS.values())
    undo = next(e.data for e in case.entries() if e.kind == "undo_step")
    foreign = {**undo["undo_arguments"], "target": ACCOUNT.target}
    assert registry.call("sim_enable_account", foreign).status is CallStatus.DENIED
    _observe(registry, 1)
    assert registry.call(undo["undo_tool"], undo["undo_arguments"]).status is CallStatus.OK
    assert simulation.state == frozenset({ACCOUNT, ADDRESS})


@pytest.mark.parametrize("level", list(AutonomyLevel))
def test_recorded_undo_must_still_be_in_scope_after_reopening(
    case: CaseFile, level: AutonomyLevel
) -> None:
    simulation = _simulation(case)
    _observe(simulation.registry, 1)
    result = simulation.registry.call("sim_isolate_host", {"target": HOST.target})
    assert result.status is CallStatus.OK
    undo = tuple(case.entries())[-2].data
    reopened = CaseFile.open(case.path)
    narrowed = _simulation(
        reopened, level, scope=Scope.of(), preapproved=frozenset({undo["undo_tool"]})
    )
    refused = narrowed.registry.call(undo["undo_tool"], undo["undo_arguments"], approval=APPROVAL)
    assert refused.status is CallStatus.DENIED
    assert "outside the scope" in refused.reason
    assert narrowed.state == frozenset({HOST})
    assert tuple(reopened.entries())[-1].data["approved_by"] is None


@pytest.mark.parametrize("rejected_kind", ["undo_step", "tool_result"])
def test_partial_writes_never_create_simulated_state(
    case: CaseFile, monkeypatch: pytest.MonkeyPatch, rejected_kind: str
) -> None:
    simulation = _simulation(case)
    registry = simulation.registry
    _observe(registry, 1)
    append = case.append

    def reject(kind: str, data: Mapping[str, Any]) -> Entry:
        if kind == rejected_kind and data.get("status") != "error":
            raise ValueError("cannot record")
        return append(kind, data)

    monkeypatch.setattr(case, "append", reject)
    outcome = registry.call("sim_isolate_host", {"target": HOST.target})
    assert outcome.status is CallStatus.ERROR
    assert not simulation.state
    assert tuple(case.entries())[-1].data["status"] == "error"


def test_tampered_observation_stops_action_and_state_projection(case: CaseFile) -> None:
    simulation = _simulation(case)
    _observe(simulation.registry, 1)
    case.append("note", {})
    case.path.write_bytes(case.path.read_bytes().replace(b"ws-12", b"ws-13"))
    with pytest.raises(TamperError):
        simulation.registry.call("sim_isolate_host", {"target": HOST.target})
    with pytest.raises(TamperError):
        _ = simulation.state


def test_offline_example_uses_the_registry_and_cleans_up(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    def forbidden(*args: object, **kwargs: object) -> None:
        pytest.fail("offline example tried to access the network or start a process")

    for name in ("socket.socket", "socket.getaddrinfo", "subprocess.Popen", "os.system"):
        monkeypatch.setattr(name, forbidden)
    monkeypatch.setattr("tempfile.tempdir", str(tmp_path))
    example = Path(__file__).parents[1] / "examples" / "simulated_response.py"
    runpy.run_path(str(example), run_name="__main__")
    assert json.loads(capsys.readouterr().out) == {
        "simulated": True,
        "outside_scope": "denied",
        "without_evidence": "denied",
        "changes": ["sim_isolate_host", "sim_disable_account", "sim_block_address"],
        "active_after_undo": 0,
        "while_stopped": "denied",
        "verified_entries": 28,
    }
    assert not list(tmp_path.iterdir())
