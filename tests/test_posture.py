"""Synthetic CBOM inventory through the read-only registry."""

from __future__ import annotations

import hashlib
import json
import runpy
from pathlib import Path
from typing import Any

import pytest

from g4l3br34k.core.casefile import CaseFile
from g4l3br34k.core.policy import AutonomyController, Scope
from g4l3br34k.core.tools import CallOutcome, CallStatus, ToolRegistry
from g4l3br34k.core.types import RiskLabel
from g4l3br34k.tools.posture import MAX_CBOM_BYTES, MAX_COMPONENTS, register_posture_tool

FIXTURE = Path(__file__).resolve().parents[1] / "examples" / "posture.cdx.json"


@pytest.fixture
def case(tmp_path: Path) -> CaseFile:
    return CaseFile.create(tmp_path / "case.jsonl", "posture")


@pytest.fixture
def document() -> dict[str, Any]:
    return json.loads(FIXTURE.read_bytes())


def inventory(case: CaseFile, document: dict[str, Any]) -> CallOutcome:
    registry = ToolRegistry(case_file=case, controller=AutonomyController(), scope=Scope.of())
    register_posture_tool(registry, json.dumps(document).encode())
    return registry.call("posture_inventory", {})


def test_synthetic_inventory_contains_only_parsed_fields_and_references(case: CaseFile) -> None:
    raw = FIXTURE.read_bytes()
    registry = ToolRegistry(case_file=case, controller=AutonomyController(), scope=Scope.of())
    register_posture_tool(registry, raw)
    (spec,) = registry.specs()
    assert spec.name == "posture_inventory"
    assert spec.version == "1.0.0"
    assert spec.risk is RiskLabel.READ
    assert spec.params == ()
    assert spec.target_param is None
    assert spec.undo is None

    call = registry.call("posture_inventory", {})
    assert call.status is CallStatus.OK
    assert call.data == {
        "cbom_sha256": hashlib.sha256(raw).hexdigest(),
        "status": "needs_review",
        "component_count": 3,
        "review_count": 2,
        "items": [
            {
                "component_index": 0,
                "algorithm": "ML-KEM-768",
                "primitive": "kem",
                "parameter_set": "768",
                "status": "observed",
                "reason": None,
            },
            {
                "component_index": 1,
                "algorithm": "ML-DSA-65",
                "primitive": "signature",
                "parameter_set": None,
                "status": "needs_review",
                "reason": "missing_fields",
            },
            {
                "component_index": 2,
                "algorithm": None,
                "primitive": None,
                "parameter_set": None,
                "status": "needs_review",
                "reason": "unsupported_algorithm",
            },
        ],
    }
    assert case.verify(expected_head=call.entry_hash) == 3
    opened, request, result = case.entries()
    assert [opened.kind, request.kind, result.kind] == ["case_opened", "tool_call", "tool_result"]
    assert request.data["arguments"] == {}
    assert request.data["decision"] == "allow"
    assert request.data["risk"] == "read"
    assert result.data["call"] == request.hash
    assert result.data["record"] == {**call.data, "items": tuple(call.data["items"])}
    for text in (b"Synthetic training inventory", b"DemoAlgorithm", b"demo-algorithm"):
        assert text not in case.path.read_bytes()


def test_complete_profiles_are_observations(case: CaseFile, document: dict[str, Any]) -> None:
    first, second, _ = document["components"]
    second["cryptoProperties"]["algorithmProperties"]["parameterSetIdentifier"] = "65"
    document["components"] = [first, second]
    call = inventory(case, document)
    assert call.status is CallStatus.OK
    assert call.data["status"] == "observed"
    assert call.data["review_count"] == 0
    assert [item["algorithm"] for item in call.data["items"]] == ["ML-KEM-768", "ML-DSA-65"]
    assert all(item["reason"] is None for item in call.data["items"])


@pytest.mark.parametrize("remove_key", [True, False])
def test_absent_or_empty_components_need_review(
    case: CaseFile, document: dict[str, Any], remove_key: bool
) -> None:
    if remove_key:
        del document["components"]
    else:
        document["components"] = []
    call = inventory(case, document)
    assert call.status is CallStatus.OK
    assert call.data["status"] == "needs_review"
    assert call.data["component_count"] == 0
    assert call.data["items"] == []


@pytest.mark.parametrize(
    "key",
    [
        "type",
        "name",
        "bom-ref",
        "cryptoProperties",
        "cryptoProperties.assetType",
        "cryptoProperties.algorithmProperties",
        "cryptoProperties.algorithmProperties.primitive",
        "cryptoProperties.algorithmProperties.parameterSetIdentifier",
    ],
)
def test_each_missing_inventory_field_needs_review(
    case: CaseFile, document: dict[str, Any], key: str
) -> None:
    document["components"] = document["components"][:1]
    target = document["components"][0]
    *parents, field = key.split(".")
    for parent in parents:
        target = target[parent]
    del target[field]
    call = inventory(case, document)
    assert call.status is CallStatus.OK
    assert call.data["status"] == "needs_review"
    assert call.data["review_count"] == 1
    assert call.data["items"][0]["reason"] == "missing_fields"


@pytest.mark.parametrize(
    ("updates", "reason"),
    [
        ({"name": "ML-KEM-768-extra"}, "unsupported_algorithm"),
        ({"name": []}, "missing_fields"),
        ({"bom-ref": "  "}, "missing_fields"),
        ({"cryptoProperties": False}, "missing_fields"),
        ({"type": "library"}, "unsupported_asset"),
        ({"cryptoProperties": {"assetType": "protocol"}}, "unsupported_asset"),
        ({"components": [{"type": "cryptographic-asset"}]}, "nested_components"),
    ],
)
def test_uncertain_or_unsupported_assets_cannot_be_observed(
    case: CaseFile, document: dict[str, Any], updates: dict[str, Any], reason: str
) -> None:
    document["components"] = [{**document["components"][0], **updates}]
    call = inventory(case, document)
    assert call.status is CallStatus.OK
    (item,) = call.data["items"]
    assert item["status"] == call.data["status"] == "needs_review"
    assert item["reason"] == reason
    if reason == "unsupported_asset":
        assert item["algorithm"] is item["primitive"] is item["parameter_set"] is None


@pytest.mark.parametrize(
    "updates",
    [
        {"primitive": "signature"},
        {"parameterSetIdentifier": "65"},
        {"primitive": "untrusted-marker"},
        {"parameterSetIdentifier": "untrusted-marker"},
        {"parameterSetIdentifier": 768},
        {"primitive": True},
    ],
)
def test_mismatched_details_are_never_guessed_or_echoed(
    case: CaseFile, document: dict[str, Any], updates: dict[str, Any]
) -> None:
    row = document["components"][0]
    row["cryptoProperties"]["algorithmProperties"].update(updates)
    document["components"] = [row]
    call = inventory(case, document)
    assert call.status is CallStatus.OK
    assert call.data["status"] == "needs_review"
    assert call.data["items"][0]["reason"] in ("missing_fields", "unsupported_parameters")
    assert "untrusted-marker" not in repr(call)
    assert b"untrusted-marker" not in case.path.read_bytes()


def test_duplicate_references_need_review_for_both_components(
    case: CaseFile, document: dict[str, Any]
) -> None:
    document["components"] = [document["components"][0]] * 2
    call = inventory(case, document)
    assert call.status is CallStatus.OK
    assert call.data["review_count"] == 2
    assert [item["reason"] for item in call.data["items"]] == ["duplicate_ref", "duplicate_ref"]


@pytest.mark.parametrize(
    "changes",
    [
        {"bomFormat": "another-format"},
        {"specVersion": 1.6},
        {"specVersion": "1.5"},
        {"metadata": {}},
        {"metadata": {"properties": [{"name": "g4l3br34k:synthetic", "value": True}]}},
        {"metadata": {"properties": [{"name": "g4l3br34k:synthetic", "value": "false"}]}},
        {"metadata": {"properties": [{"name": "g4l3br34k:synthetic", "value": "true"}] * 2}},
        {"components": "untrusted-marker"},
        {"components": [{}] * (MAX_COMPONENTS + 1)},
    ],
)
def test_invalid_or_unmarked_documents_never_return_inventory(
    case: CaseFile, document: dict[str, Any], changes: dict[str, Any]
) -> None:
    call = inventory(case, {**document, **changes})
    assert call.status is CallStatus.ERROR
    assert call.data is None
    assert "record" not in list(case.entries())[-1].data
    assert b"untrusted-marker" not in case.path.read_bytes()


@pytest.mark.parametrize(
    "prefix",
    [
        b'"bomFormat":"untrusted-marker",',
        b'"extra":NaN,',
        b'"extra":Infinity,',
        b'"extra":-Infinity,',
        b'"extra":1e999,',
        b'"extra":"\xff",',
    ],
)
def test_ambiguous_or_invalid_json_fails_closed(case: CaseFile, prefix: bytes) -> None:
    raw = FIXTURE.read_bytes()
    registry = ToolRegistry(case_file=case, controller=AutonomyController(), scope=Scope.of())
    register_posture_tool(registry, b"{" + prefix + raw[1:])
    call = registry.call("posture_inventory", {})
    assert call.status is CallStatus.ERROR
    assert call.data is None
    assert "untrusted-marker" not in repr(call)
    assert b"untrusted-marker" not in case.path.read_bytes()


def test_bounds_cannot_truncate_a_review_or_overflow_the_case(
    case: CaseFile, document: dict[str, Any]
) -> None:
    registry = ToolRegistry(case_file=case, controller=AutonomyController(), scope=Scope.of())
    with pytest.raises(TypeError):
        register_posture_tool(registry, bytearray())  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        register_posture_tool(registry, b" " * (MAX_CBOM_BYTES + 1))
    assert registry.specs() == ()
    first = document["components"][0]
    document["components"] = [
        {**first, "bom-ref": str(index)} for index in range(MAX_COMPONENTS - 1)
    ] + [None]
    raw = json.dumps(document).encode().ljust(MAX_CBOM_BYTES)
    register_posture_tool(registry, raw)
    call = registry.call("posture_inventory", {})
    assert call.status is CallStatus.OK
    assert call.data["component_count"] == len(call.data["items"]) == MAX_COMPONENTS
    assert call.data["items"][-1]["status"] == call.data["status"] == "needs_review"
    assert call.data["review_count"] == 1
    assert case.verify(expected_head=call.entry_hash) == 3


def test_registry_blocks_arguments_and_halt_before_parsing(case: CaseFile) -> None:
    controller = AutonomyController()
    registry = ToolRegistry(case_file=case, controller=controller, scope=Scope.of())
    register_posture_tool(registry, b"untrusted-marker")
    for key in ("path", "cbom", "url", "algorithm"):
        rejected = registry.call("posture_inventory", {key: "untrusted-marker"})
        assert rejected.status is CallStatus.REJECTED
        assert rejected.data is None
    controller.halt("test")
    denied = registry.call("posture_inventory", {})
    assert denied.status is CallStatus.DENIED
    assert denied.data is None
    assert [entry.kind for entry in case.entries()] == [
        "case_opened",
        *(["tool_call_rejected"] * 4),
        "tool_call",
    ]
    assert b"untrusted-marker" not in case.path.read_bytes()


def test_example_returns_the_verified_case_and_document_reference(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.chdir(tmp_path)
    runpy.run_path(str(FIXTURE.with_name("posture.py")), run_name="__main__")
    report = json.loads(capsys.readouterr().out)
    case = CaseFile.open(tmp_path / report["case_file"])
    assert case.verify(expected_head=report["entry_hash"]) == 3
    assert report["result"]["cbom_sha256"] == hashlib.sha256(FIXTURE.read_bytes()).hexdigest()
    assert report["result"]["status"] == "needs_review"
    assert report["result"]["review_count"] == 2
    assert list(case.entries())[-1].data["record"]["status"] == report["result"]["status"]
