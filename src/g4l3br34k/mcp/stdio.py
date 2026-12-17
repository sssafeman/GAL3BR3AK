"""Bounded one-line JSON-RPC over local binary streams."""

from __future__ import annotations

import json
import math
from collections.abc import Callable
from typing import Any, BinaryIO

MAX_MESSAGE_BYTES = 65536


class RpcError(Exception):
    """A protocol error safe to return to the client."""

    def __init__(self, code: int, message: str, data: dict[str, Any] | None = None) -> None:
        super().__init__(message)
        self.error: dict[str, Any] = {"code": code, "message": message}
        if data is not None:
            self.error["data"] = data


def _unique_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("duplicate key")
    return result


def _finite(text: str) -> float:
    number = float(text)
    if not math.isfinite(number):
        raise ValueError("non-finite number")
    return number


def _parse(source: BinaryIO, line: bytes) -> dict[str, Any]:
    if not line.endswith(b"\n"):
        # Discard the whole oversized or truncated frame, including any valid-looking tail.
        while line and not line.endswith(b"\n"):
            line = source.readline(MAX_MESSAGE_BYTES + 2)
        raise RpcError(-32700, "Parse error")
    payload = line[:-1].removesuffix(b"\r")
    if len(payload) > MAX_MESSAGE_BYTES or b"\r" in payload:
        raise RpcError(-32700, "Parse error")
    try:
        message = json.loads(
            payload.decode("utf-8"),
            object_pairs_hook=_unique_keys,
            parse_constant=_finite,
            parse_float=_finite,
        )
    except (ValueError, RecursionError):
        raise RpcError(-32700, "Parse error") from None
    if (
        type(message) is not dict
        or message.get("jsonrpc") != "2.0"
        or type(message.get("method")) is not str
        or not message["method"]
    ):
        raise RpcError(-32600, "Invalid request")
    if "id" in message:
        value = message["id"]
        if not (
            (type(value) is int and abs(value) < 2**53)
            or (type(value) is str and len(value) <= 128 and value.isprintable())
        ):
            raise RpcError(-32600, "Invalid request")
    return message


def serve_stdio(
    source: BinaryIO,
    sink: BinaryIO,
    dispatch: Callable[[str, dict[str, Any], bool], dict[str, Any] | None],
) -> None:
    """Process a single stream in order. Never answer or execute tool notifications."""
    while line := source.readline(MAX_MESSAGE_BYTES + 2):
        request_id = None
        notification = False
        try:
            message = _parse(source, line)
            notification = "id" not in message
            request_id = message.get("id")
            if message.keys() - {"jsonrpc", "id", "method", "params"}:
                raise RpcError(-32600, "Invalid request")
            params = message.get("params", {})
            if type(params) is not dict or type(params.get("_meta", {})) is not dict:
                raise RpcError(-32602, "Invalid params")
            result = dispatch(message["method"], params, notification)
            reply = {"result": result}
        except RpcError as exc:
            reply = {"error": exc.error}
        except Exception:
            # Storage and recording failures can contain private paths or event data.
            reply = {"error": {"code": -32603, "message": "Internal error"}}
        if not notification:
            response = {"jsonrpc": "2.0", "id": request_id, **reply}
            data = json.dumps(response, allow_nan=False, separators=(",", ":"))
            sink.write(data.encode("utf-8") + b"\n")
            sink.flush()
