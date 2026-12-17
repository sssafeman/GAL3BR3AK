"""Serve case-bound replay queries and verdict checks in observe mode."""

from __future__ import annotations

import json
import re
from typing import Any, BinaryIO

from g4l3br34k import __version__
from g4l3br34k.core.casefile import CaseFile
from g4l3br34k.core.policy import AutonomyController, Scope
from g4l3br34k.core.tools import CallStatus, Param, ParamType, ToolSpec
from g4l3br34k.core.types import AutonomyLevel, RiskLabel
from g4l3br34k.evidence import EvidenceService
from g4l3br34k.mcp.stdio import MAX_MESSAGE_BYTES, RpcError, serve_stdio
from g4l3br34k.replay import ReplayStore

_VERSION = "2026-07-28"
_LEGACY = "2025-11-25"
_PREFIX = "io.modelcontextprotocol/"
_SERVER = {"name": "g4l3br34k", "version": __version__}
_CAPABILITIES = {"tools": {}}


def _property(param: Param) -> dict[str, Any]:
    """Project only the types and bounds used by the replay adapters."""
    if param.type is ParamType.STRING:
        schema: dict[str, Any] = {"type": "string", "minLength": 1, "maxLength": param.max_length}
        if param.choices is not None:
            schema["enum"] = list(param.choices)
        return schema
    if param.type is ParamType.DATETIME:
        return {"type": "string", "format": "date-time", "maxLength": MAX_MESSAGE_BYTES}
    if param.type in (ParamType.INTEGER, ParamType.INTEGER_LIST):
        if param.min_value is None or param.max_value is None:
            raise ValueError("replay integers need both bounds")
        integer = {"type": "integer", "minimum": param.min_value, "maximum": param.max_value}
        if param.type is ParamType.INTEGER:
            return integer
        return {"type": "array", "minItems": 1, "maxItems": param.max_items, "items": integer}
    raise ValueError("unsupported replay parameter")


def _describe(spec: ToolSpec) -> dict[str, Any]:
    return {
        "name": spec.name,
        "description": spec.description,
        "annotations": {"readOnlyHint": True, "openWorldHint": False},
        "inputSchema": {
            "type": "object",
            "properties": {
                param.name: {"description": param.description, **_property(param)}
                for param in spec.params
            },
            "required": [param.name for param in spec.params if param.required],
            "additionalProperties": False,
        },
    }


def _check_version_and_capabilities(version: object, capabilities: object) -> None:
    if (
        type(version) is not str
        or not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", version)
        or type(capabilities) is not dict
    ):
        raise RpcError(-32602, "Invalid params")


def _check_client_info(info: object) -> None:
    if (
        type(info) is not dict
        or type(info.get("name")) is not str
        or type(info.get("version")) is not str
    ):
        raise RpcError(-32602, "Invalid params")


class ReplayServer:
    """One trusted case and replay store. Only the local operator controls setup."""

    def __init__(self, *, case_file: CaseFile, store: ReplayStore) -> None:
        """Bind a single evidence service and registry to this investigation."""
        self._controller = AutonomyController(AutonomyLevel.OBSERVE)
        self._service = EvidenceService(
            case_file=case_file, controller=self._controller, scope=Scope.of(), store=store
        )
        specs = self._service.specs()
        expected = {"alert_verdict", "replay_query", "replay_coverage"}
        if {spec.name for spec in specs} != expected or any(
            spec.risk is not RiskLabel.READ for spec in specs
        ):
            raise ValueError("expected only the three read-only evidence tools")
        self._tools = [_describe(spec) for spec in specs]

    def halt(self, reason: str) -> None:
        """Stop new calls through the policy engine. This is a local operation."""
        self._controller.halt(reason)

    def serve(self, source: BinaryIO, sink: BinaryIO) -> None:
        """Serve synchronously on the replay store's thread until EOF."""
        self._legacy = "new"
        serve_stdio(source, sink, self._dispatch)

    def _dispatch(
        self, method: str, params: dict[str, Any], notification: bool
    ) -> dict[str, Any] | None:
        meta = params.pop("_meta", {})
        if notification:
            if method == "notifications/initialized" and not params and self._legacy == "waiting":
                self._legacy = "ready"
            return None

        if method == "initialize":
            if self._legacy != "new" or set(params) != {
                "protocolVersion",
                "capabilities",
                "clientInfo",
            }:
                raise RpcError(-32602, "Invalid params")
            _check_version_and_capabilities(params["protocolVersion"], params["capabilities"])
            _check_client_info(params["clientInfo"])
            self._legacy = "waiting"
            return {
                "protocolVersion": _LEGACY,
                "capabilities": _CAPABILITIES,
                "serverInfo": _SERVER,
            }

        if method not in ("server/discover", "tools/list", "tools/call"):
            raise RpcError(-32601, "Method not found")

        # Modern requests carry their own version and capabilities, even on stdio.
        if self._legacy == "ready" and not any(key.startswith(_PREFIX) for key in meta):
            if method == "server/discover":
                raise RpcError(-32602, "Invalid params")
            return self._tools_request(method, params)

        version = meta.get(_PREFIX + "protocolVersion")
        _check_version_and_capabilities(version, meta.get(_PREFIX + "clientCapabilities"))
        if _PREFIX + "clientInfo" in meta:
            _check_client_info(meta[_PREFIX + "clientInfo"])
        if version != _VERSION:
            raise RpcError(
                -32022,
                "Unsupported protocol version",
                {"requested": version, "supported": [_VERSION, _LEGACY]},
            )
        if method == "server/discover":
            if params:
                raise RpcError(-32602, "Invalid params")
            result = {"supportedVersions": [_VERSION, _LEGACY], "capabilities": _CAPABILITIES}
        else:
            result = self._tools_request(method, params)
        return {"resultType": "complete", "_meta": {_PREFIX + "serverInfo": _SERVER}, **result}

    def _tools_request(self, method: str, params: dict[str, Any]) -> dict[str, Any]:
        if method == "tools/list":
            if params:
                raise RpcError(-32602, "Invalid params")
            return {"tools": [] if self._controller.halted else self._tools}

        if "name" not in params or params.keys() - {"name", "arguments"}:
            raise RpcError(-32602, "Invalid params")
        arguments = params.get("arguments", {})
        try:
            outcome = self._service.call(params["name"], arguments)
        except Exception:
            # A failed audit write must withhold the result and any private error text.
            raise RpcError(-32603, "Evidence check failed") from None
        if outcome.tool is None or type(arguments) is not dict:
            raise RpcError(-32602, "Invalid params")
        if outcome.status is not CallStatus.OK:
            return {"isError": True, "content": [{"type": "text", "text": outcome.reason}]}

        if outcome.data is None or outcome.tool != params["name"]:
            raise RpcError(-32603, "Missing tool result")
        data = dict(outcome.data)
        blocked = False
        if outcome.tool == "alert_verdict":
            # A completed R2 check can still block the proposal.
            if type(data.get("allowed")) is not bool:
                raise RpcError(-32603, "Invalid verdict result")
            blocked = data["allowed"] is not True
        text = json.dumps(data, allow_nan=False, separators=(",", ":"))
        return {
            "isError": blocked,
            "structuredContent": data,
            "content": [{"type": "text", "text": text}],
        }
