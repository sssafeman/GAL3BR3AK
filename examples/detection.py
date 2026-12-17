"""Run the offline detection pack on the adjacent synthetic replay file."""

import json
from pathlib import Path
from uuid import uuid4

from g4l3br34k.core.casefile import CaseFile
from g4l3br34k.core.policy import AutonomyController, Scope
from g4l3br34k.core.tools import CallStatus, ToolRegistry
from g4l3br34k.packs.detection import register_detection_pack
from g4l3br34k.replay import ReplayStore


def main() -> None:
    with ReplayStore() as store:
        store.ingest_jsonl(Path(__file__).with_suffix(".jsonl"))
        cases = Path("cases")
        cases.mkdir(exist_ok=True)
        case_id = f"detection-{uuid4().hex}"
        case = CaseFile.create(cases / f"{case_id}.jsonl", case_id)
        registry = ToolRegistry(case_file=case, controller=AutonomyController(), scope=Scope.of())
        register_detection_pack(registry, store)
        call = registry.call(
            "detection_match",
            {
                "rule_id": "interactive_logon",
                "host": "demo-01",
                "start": "2026-01-01T09:00:00Z",
                "end": "2026-01-01T09:15:00Z",
            },
        )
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
