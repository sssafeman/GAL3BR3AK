"""Offline inventory of explicitly synthetic CycloneDX 1.6 JSON components."""

from __future__ import annotations

import hashlib
import json
import math
from collections import Counter
from collections.abc import Mapping
from typing import Any, Literal, TypedDict

from g4l3br34k.core.tools import ToolRegistry, ToolResult, ToolSpec
from g4l3br34k.core.types import RiskLabel

MAX_CBOM_BYTES = 65_536
MAX_COMPONENTS = 100

# These are the exact tuples this reader recognises. They carry no policy judgment.
_PROFILES = {"ML-KEM-768": ("kem", "768"), "ML-DSA-65": ("signature", "65")}
type _Status = Literal["observed", "needs_review"]
type _Reason = Literal[
    "missing_fields",
    "unsupported_asset",
    "unsupported_algorithm",
    "unsupported_parameters",
    "duplicate_ref",
    "nested_components",
]


class _Item(TypedDict):
    component_index: int
    algorithm: str | None
    primitive: str | None
    parameter_set: str | None
    status: _Status
    reason: _Reason | None


class _Inventory(TypedDict):
    cbom_sha256: str
    status: _Status
    component_count: int
    review_count: int
    items: list[_Item]


def register_posture_tool(registry: ToolRegistry, cbom: bytes) -> None:
    """Bind one synthetic document at setup. Parse it only after policy allows a call."""
    if type(registry) is not ToolRegistry or type(cbom) is not bytes:
        raise TypeError("registration requires a ToolRegistry and immutable CBOM bytes")
    if len(cbom) > MAX_CBOM_BYTES:
        raise ValueError("CBOM exceeds the inventory byte limit")

    def handle(_arguments: Mapping[str, object]) -> ToolResult:
        components = _components(cbom)
        refs = Counter(row["bom-ref"] for row in components if type(row.get("bom-ref")) is str)
        items = [_item(index, row, refs) for index, row in enumerate(components)]
        reviews = sum(item["status"] == "needs_review" for item in items)
        summary: _Inventory = {
            "cbom_sha256": hashlib.sha256(cbom).hexdigest(),
            "status": "needs_review" if reviews or not items else "observed",
            "component_count": len(items),
            "review_count": reviews,
            "items": items,
        }
        return ToolResult(data=summary, record=summary)

    registry.register(
        ToolSpec(
            name="posture_inventory",
            version="1.0.0",
            risk=RiskLabel.READ,
            description="Inventory declared algorithms in one synthetic CycloneDX document",
            params=(),
            handler=handle,
        )
    )


def _object(value: object) -> dict[str, Any]:
    return value if type(value) is dict else {}


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("duplicate JSON member")
    return result


def _finite_number(token: str) -> float:
    value = float(token)
    if not math.isfinite(value):
        raise ValueError("non-finite JSON number")
    return value


def _components(cbom: bytes) -> list[dict[str, Any]]:
    document = json.loads(
        cbom.decode("utf-8"),
        object_pairs_hook=_unique_object,
        parse_constant=_finite_number,
        parse_float=_finite_number,
    )
    if (
        type(document) is not dict
        or document.get("bomFormat") != "CycloneDX"
        or document.get("specVersion") != "1.6"
    ):
        raise ValueError("expected a CycloneDX 1.6 document")
    properties = _object(document.get("metadata")).get("properties")
    if type(properties) is not list:
        raise ValueError("missing synthetic metadata")
    markers = [
        prop.get("value")
        for prop in properties
        if type(prop) is dict and prop.get("name") == "g4l3br34k:synthetic"
    ]
    if markers != ["true"]:
        raise ValueError("expected one explicit synthetic marker")
    components = document.get("components", [])
    if type(components) is not list or len(components) > MAX_COMPONENTS:
        raise ValueError("expected a bounded list of components")
    return [_object(component) for component in components]


def _item(index: int, row: dict[str, Any], refs: Counter[str]) -> _Item:
    """Project only recognised labels. Keep component text out of the case file."""
    crypto = _object(row.get("cryptoProperties"))
    details = _object(crypto.get("algorithmProperties"))
    name = row.get("name")
    primitive = details.get("primitive")
    parameter_set = details.get("parameterSetIdentifier")
    is_algorithm = (
        row.get("type") == "cryptographic-asset" and crypto.get("assetType") == "algorithm"
    )
    profile = _PROFILES.get(name) if is_algorithm and type(name) is str else None
    reason: _Reason | None = None
    fields = (row.get("type"), row.get("bom-ref"), name, crypto.get("assetType"))
    if any(type(field) is not str or not field.strip() for field in fields):
        reason = "missing_fields"
    elif not is_algorithm:
        reason = "unsupported_asset"
    elif refs[row["bom-ref"]] > 1:
        reason = "duplicate_ref"
    elif row.get("components", []) != []:
        reason = "nested_components"
    elif profile is None:
        reason = "unsupported_algorithm"
    elif any(type(field) is not str or not field.strip() for field in (primitive, parameter_set)):
        reason = "missing_fields"
    elif (primitive, parameter_set) != profile:
        reason = "unsupported_parameters"
    return {
        "component_index": index,
        "algorithm": name if profile else None,
        "primitive": primitive if profile and primitive == profile[0] else None,
        "parameter_set": parameter_set if profile and parameter_set == profile[1] else None,
        "status": "needs_review" if reason else "observed",
        "reason": reason,
    }
