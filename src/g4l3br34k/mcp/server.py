"""Local stdio MCP server for the tool registry.

This module is a thin adapter. Trusted startup builds the case file, policy
controller, scope, replay store and registry, then passes the registry here.
The server lists the registered specs and sends every call through
``ToolRegistry.call``. It does not validate signatures, construct approvals or
add a second tool surface.
"""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from typing import Any

import anyio
from mcp.server import Server
from mcp.server.stdio import stdio_server
from mcp.types import (
    CallToolRequestParams,
    CallToolResult,
    ListToolsResult,
    TextContent,
    Tool,
)

from g4l3br34k import __version__
from g4l3br34k.core.tools import (
    CallOutcome,
    CallStatus,
    Param,
    ParamType,
    ToolRegistry,
    ToolSpec,
)

_STATUS_TEXT: dict[CallStatus, str] = {
    CallStatus.OK: "tool call completed",
    CallStatus.REJECTED: "tool call rejected",
    CallStatus.DENIED: "tool call denied",
    CallStatus.NEEDS_APPROVAL: "tool call needs approval",
    CallStatus.ERROR: "tool call failed",
}


def create_server(registry: ToolRegistry) -> Server:
    """Build the stdio MCP server around one trusted tool registry.

    Raise:
        TypeError: if registry is not an exact ToolRegistry.
    """
    if type(registry) is not ToolRegistry:
        raise TypeError("registry must be a ToolRegistry")
    return Server(
        "g4l3br34k",
        version=__version__,
        on_list_tools=_list_tools_handler(registry),
        on_call_tool=_call_tool_handler(registry),
    )


def run_stdio(registry: ToolRegistry) -> None:
    """Serve the registry over stdin and stdout until the client closes.

    Raise:
        TypeError: if registry is not an exact ToolRegistry.
    """
    if type(registry) is not ToolRegistry:
        raise TypeError("registry must be a ToolRegistry")
    server = create_server(registry)
    anyio.run(_serve_stdio, server)


async def _serve_stdio(server: Server) -> None:
    """Run one stdio connection for the server."""
    async with stdio_server() as (read_stream, write_stream):
        await server.run(
            read_stream,
            write_stream,
            server.create_initialization_options(),
        )


def _list_tools_handler(
    registry: ToolRegistry,
) -> Callable[[Any, Any], Awaitable[ListToolsResult]]:
    async def handle(_context: Any, _params: Any) -> ListToolsResult:
        return ListToolsResult(tools=[_tool(spec) for spec in registry.specs()])

    return handle


def _call_tool_handler(
    registry: ToolRegistry,
) -> Callable[[Any, CallToolRequestParams], Awaitable[CallToolResult]]:
    async def handle(_context: Any, params: CallToolRequestParams) -> CallToolResult:
        arguments = {} if params.arguments is None else params.arguments
        outcome = registry.call(params.name, arguments)
        return _call_result(outcome)

    return handle


def _tool(spec: ToolSpec) -> Tool:
    return Tool(
        name=spec.name,
        description=spec.description,
        input_schema=_input_schema(spec.params),
    )


def _input_schema(params: tuple[Param, ...]) -> dict[str, Any]:
    return {
        "type": "object",
        "properties": {param.name: _param_schema(param) for param in params},
        "required": [param.name for param in params if param.required],
        "additionalProperties": False,
    }


def _param_schema(param: Param) -> dict[str, Any]:
    if param.type is ParamType.STRING:
        return _string_schema(param, include_description=True)
    if param.type is ParamType.INTEGER:
        schema = _integer_schema(param)
        schema["description"] = param.description
        return schema
    if param.type is ParamType.BOOLEAN:
        return {"type": "boolean", "description": param.description}
    if param.type is ParamType.DATETIME:
        return {
            "type": "string",
            "format": "date-time",
            "description": param.description,
        }
    if param.type is ParamType.STRING_LIST:
        return {
            "type": "array",
            "items": _string_schema(param, include_description=False),
            "minItems": 1,
            "maxItems": param.max_items,
            "description": param.description,
        }
    if param.type is ParamType.INTEGER_LIST:
        return {
            "type": "array",
            "items": _integer_schema(param),
            "minItems": 1,
            "maxItems": param.max_items,
            "description": param.description,
        }
    raise ValueError("param type is not supported")


def _string_schema(param: Param, *, include_description: bool) -> dict[str, Any]:
    schema: dict[str, Any] = {
        "type": "string",
        "minLength": 1,
        "maxLength": param.max_length,
    }
    if param.choices is not None:
        schema["enum"] = list(param.choices)
    if include_description:
        schema["description"] = param.description
    return schema


def _integer_schema(param: Param) -> dict[str, Any]:
    schema: dict[str, Any] = {"type": "integer"}
    if param.min_value is not None:
        schema["minimum"] = param.min_value
    if param.max_value is not None:
        schema["maximum"] = param.max_value
    return schema


def _call_result(outcome: CallOutcome) -> CallToolResult:
    if type(outcome) is not CallOutcome:
        raise TypeError("outcome must be a CallOutcome")
    status = outcome.status
    if type(status) is not CallStatus:
        raise TypeError("outcome status must be a CallStatus")

    structured: dict[str, Any] = {
        "status": status.value,
        "tool": outcome.tool,
        "reason": outcome.reason,
        "entry_hash": outcome.entry_hash,
    }
    if status is CallStatus.OK:
        if outcome.data is None:
            raise TypeError("an OK outcome must carry data")
        structured["data"] = dict(outcome.data)

    return CallToolResult(
        content=[TextContent(type="text", text=_STATUS_TEXT[status])],
        structured_content=structured,
        is_error=status is not CallStatus.OK,
    )
