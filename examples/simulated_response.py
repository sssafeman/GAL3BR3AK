"""Run a fixed offline exercise with uv run python examples/simulated_response.py."""

import json
from pathlib import Path
from tempfile import TemporaryDirectory

from g4l3br34k.core.casefile import CaseFile
from g4l3br34k.core.policy import AutonomyController, Scope
from g4l3br34k.core.tools import CallStatus
from g4l3br34k.core.types import AutonomyLevel
from g4l3br34k.tools.simulated_response import ResponseSimulation, SimulatedTarget


def exercise(case: CaseFile) -> dict[str, object]:
    observations = {
        1: SimulatedTarget("host", "ws-12"),
        2: SimulatedTarget("account", "analyst@example.test"),
        3: SimulatedTarget("address", "192.0.2.7"),
    }
    actions = ("sim_isolate_host", "sim_disable_account", "sim_block_address")
    controller = AutonomyController(AutonomyLevel.AUTO)
    simulation = ResponseSimulation(
        case_file=case,
        controller=controller,
        scope=Scope.of(*(subject.target for subject in observations.values())),
        observations=observations,
        preapproved=frozenset(
            {*actions, "sim_release_host", "sim_enable_account", "sim_unblock_address"}
        ),
    )
    registry = simulation.registry
    outside = registry.call("sim_isolate_host", {"target": "outside"})
    missing = registry.call("sim_isolate_host", {"target": "ws-12"})
    if outside.status is not CallStatus.DENIED or missing.status is not CallStatus.DENIED:
        raise RuntimeError("expected scope and evidence denials")

    for record_id, action in enumerate(actions, 1):
        observed = registry.call("sim_observe", {"record_id": record_id})
        if observed.status is not CallStatus.OK or not observed.data["found"]:
            raise RuntimeError("missing synthetic observation")
        result = registry.call(action, {"target": observed.data["target"]})
        if result.status is not CallStatus.OK:
            raise RuntimeError(result.reason)
    if simulation.state != frozenset(observations.values()):
        raise RuntimeError("the simulated changes did not take effect")

    plans = [entry.data for entry in case.entries() if entry.kind == "undo_step"]
    for plan in reversed(plans):
        result = registry.call(plan["undo_tool"], plan["undo_arguments"])
        if result.status is not CallStatus.OK:
            raise RuntimeError(result.reason)
    controller.halt("exercise complete")
    stopped = registry.call("sim_isolate_host", {"target": "ws-12"})
    if stopped.status is not CallStatus.DENIED or simulation.state:
        raise RuntimeError("the fixture did not return to its initial state")
    return {
        "simulated": True,
        "outside_scope": outside.status,
        "without_evidence": missing.status,
        "changes": actions,
        "active_after_undo": len(simulation.state),
        "while_stopped": stopped.status,
        "verified_entries": case.verify(expected_head=case.head),
    }


if __name__ == "__main__":
    with TemporaryDirectory() as directory:
        case = CaseFile.create(Path(directory) / "case.jsonl", "offline")
        print(json.dumps(exercise(case), indent=2))
