"""Expose the two D15 adapters through the D14 registry in observe mode."""

from __future__ import annotations

import json
import re
from collections.abc import Callable
from copy import deepcopy
from typing import Any, BinaryIO

from g4l3br34k import __version__
from g4l3br34k.core.casefile import CaseFile
from g4l3br34k.core.policy import AutonomyController, Scope
from g4l3br34k.core.tools import CallOutcome, CallStatus, Param, ParamType, ToolRegistry, ToolSpec
from g4l3br34k.core.types import AutonomyLevel, RiskLabel
from g4l3br34k.mcp.stdio import MAX_MESSAGE_BYTES, RpcError, serve_stdio
from g4l3br34k.replay import ReplayStore
from g4l3br34k.tools import register_replay_tools

_VERSION = "2026-07-28"
_LEGACY = "2025-11-25"
_PREFIX = "io.modelcontextprotocol/"
_SERVER = {"name": "g4l3br34k", "version": __version__}
_CAPABILITIES = {"tools": {}}


def _property(param: Param) -> dict[str, Any]:
    """Project only the types and bounds used by the replay adapters."""
    if param.type is ParamType.STRING:
        return {"type": "string", "minLength": 1, "maxLength": param.max_length}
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

    def __init__(
        self,
        *,
        case_file: CaseFile,
        store: ReplayStore,
        record_query: Callable[[CallOutcome], None] | None = None,
    ) -> None:
        """Optionally bind an evidence recorder to the same case before serving."""
        self._controller = AutonomyController(AutonomyLevel.OBSERVE)
        self._registry = ToolRegistry(
            case_file=case_file, controller=self._controller, scope=Scope.of()
        )
        register_replay_tools(self._registry, store)
        specs = self._registry.specs()
        if {spec.name for spec in specs} != {"replay_query", "replay_coverage"} or any(
            spec.risk is not RiskLabel.READ for spec in specs
        ):
            raise ValueError("expected only the two read-only replay tools")
        self._tools = [_describe(spec) for spec in specs]
        self._record_query = record_query

    def halt(self, reason: str) -> None:
        """Stop new calls through the policy engine. This is a local operation."""
        self._controller.halt(reason)

    def serve(self, source: BinaryIO, sink: BinaryIO) -> None:
        """Serve until EOF. Only the older protocol uses a stream handshake."""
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
        outcome = self._registry.call(params["name"], arguments)
        if outcome.tool is None or type(arguments) is not dict:
            raise RpcError(-32602, "Invalid params")
        if outcome.status is not CallStatus.OK:
            return {"isError": True, "content": [{"type": "text", "text": outcome.reason}]}

        if outcome.data is None:
            raise RpcError(-32603, "Missing tool result")
        data = dict(outcome.data)
        if self._record_query is not None and outcome.tool == "replay_query":
            # The registry freezes the outer mapping only. Keep nested results independent.
            data = deepcopy(data)
            try:
                self._record_query(outcome)
            except Exception:
                raise RpcError(-32603, "Failed to record query") from None
        text = json.dumps(data, allow_nan=False, separators=(",", ":"))
        return {
            "isError": False,
            "structuredContent": data,
            "content": [{"type": "text", "text": text}],
        }
