"""Inventory the adjacent synthetic CycloneDX fixture in observe mode."""

import json
from pathlib import Path
from uuid import uuid4

from g4l3br34k.core.casefile import CaseFile
from g4l3br34k.core.policy import AutonomyController, Scope
from g4l3br34k.core.tools import CallStatus, ToolRegistry
from g4l3br34k.tools.posture import MAX_CBOM_BYTES, register_posture_tool


def main() -> None:
    with Path(__file__).with_suffix(".cdx.json").open("rb") as fixture:
        cbom = fixture.read(MAX_CBOM_BYTES + 1)
    if len(cbom) > MAX_CBOM_BYTES:
        raise SystemExit("The synthetic CBOM is too large.")

    cases = Path("cases")
    cases.mkdir(exist_ok=True)
    case_id = f"posture-{uuid4().hex}"
    case = CaseFile.create(cases / f"{case_id}.jsonl", case_id)
    registry = ToolRegistry(case_file=case, controller=AutonomyController(), scope=Scope.of())
    register_posture_tool(registry, cbom)
    call = registry.call("posture_inventory", {})
    if call.status is not CallStatus.OK or call.data is None:
        raise SystemExit(call.reason)
    case.verify(expected_head=call.entry_hash)
    report = {
        "case_file": str(case.path),
        "entry_hash": call.entry_hash,
        "result": dict(call.data),
    }
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
