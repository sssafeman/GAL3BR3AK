"""Read-only adapter for an existing Zeek conn.log JSON Lines export."""

from __future__ import annotations

import hashlib
import json
import os
import re
import stat
from collections.abc import Mapping
from datetime import UTC, datetime, timedelta
from ipaddress import IPv4Address, IPv6Address, ip_address
from pathlib import Path, PosixPath
from typing import Any

from g4l3br34k.core.tools import Param, ParamType, ToolRegistry, ToolResult, ToolSpec
from g4l3br34k.core.types import RiskLabel

_EPOCH = datetime(1970, 1, 1, tzinfo=UTC)
_FIELDS = frozenset({"ts", "uid", "id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p", "proto"})
_MAX_BYTES = 256 * 1024
_MAX_LINE_BYTES = 1024
_MAX_ROWS = 1000


def register_network_tools(registry: ToolRegistry, export: Path) -> None:
    """Bind one local export chosen by trusted setup. Only an allowed call reads it."""
    if type(registry) is not ToolRegistry:
        raise TypeError("registry must be a ToolRegistry")
    if type(export) is not PosixPath:
        raise TypeError("export must be a local path")
    path = export.absolute()

    def handle(arguments: Mapping[str, Any]) -> ToolResult:
        limit = arguments.get("limit", 100)
        lines = _read_lines(path)
        events = []
        for number, line in enumerate(lines, start=1):
            event = _parse_connection(line, number)
            if number <= limit:
                events.append(event)

        return ToolResult(
            data={"events": events, "total_count": len(lines), "truncated": len(lines) > limit},
            record={
                "event_refs": [event["event_ref"] for event in events],
                "returned_count": len(events),
                "total_count": len(lines),
            },
        )

    registry.register(
        ToolSpec(
            name="zeek_conn",
            version="1.0.0",
            risk=RiskLabel.READ,
            description="Read connection records from a local Zeek JSON Lines export",
            params=(
                Param(
                    "limit",
                    ParamType.INTEGER,
                    "Maximum number of connections to return in file order. Defaults to 100.",
                    required=False,
                    min_value=1,
                    max_value=_MAX_ROWS,
                ),
            ),
            handler=handle,
        )
    )


def _open_export(path: str, flags: int) -> int:
    # A FIFO swapped in after lstat must not block the registry.
    return os.open(path, flags | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_NOCTTY)


def _read_lines(path: Path) -> list[bytes]:
    before = path.lstat()
    if not stat.S_ISREG(before.st_mode) or not 0 <= before.st_size <= _MAX_BYTES:
        raise ValueError("expected a bounded regular export")
    with open(path, "rb", opener=_open_export) as source:
        info = os.fstat(source.fileno())
        if not os.path.samestat(before, info) or info.st_size != before.st_size:
            raise ValueError("export changed before the read")
        data = source.read(info.st_size + 1)
        if len(data) != info.st_size:
            raise ValueError("export size changed during the read")

    lines = data.split(b"\n", _MAX_ROWS + 1)
    if lines[-1] == b"":
        lines.pop()
    if len(lines) > _MAX_ROWS:
        raise ValueError("too many connection records")
    return lines


def _fields(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    row = dict(pairs)
    if len(row) != len(pairs) or row.keys() != _FIELDS:
        raise ValueError("unexpected, missing or duplicate connection fields")
    return row


def _fractional_seconds(token: str) -> timedelta:
    # Only ts accepts a fraction. Read it without rounding to a binary float.
    if re.fullmatch(r"[0-9]{1,12}\.[0-9]{1,6}", token) is None:
        raise ValueError("expected fixed-point seconds with microsecond precision")
    seconds, fraction = token.split(".")
    return timedelta(seconds=int(seconds), microseconds=int(fraction.ljust(6, "0")))


def _address(value: object) -> IPv4Address | IPv6Address:
    if type(value) is not str or "%" in value:
        raise ValueError("expected an unscoped IP address")
    return ip_address(value)


def _port(value: object) -> int:
    if type(value) is not int or not 0 <= value <= 65535:
        raise ValueError("invalid connection port")
    return value


def _parse_connection(line: bytes, number: int) -> dict[str, Any]:
    if len(line) > _MAX_LINE_BYTES:
        raise ValueError("connection record is too long")
    row = json.loads(
        line.decode("utf-8"), object_pairs_hook=_fields, parse_float=_fractional_seconds
    )
    if type(row) is not dict:
        raise ValueError("expected a connection object")
    if type(row["uid"]) is not str or not re.fullmatch(r"[a-zA-Z0-9]{1,32}", row["uid"]):
        raise ValueError("invalid connection ID")
    if row["proto"] not in ("tcp", "udp"):
        raise ValueError("unsupported transport")
    elapsed = row["ts"]
    if type(elapsed) is int and elapsed >= 0:
        elapsed = timedelta(seconds=elapsed)
    if type(elapsed) is not timedelta:
        raise ValueError("invalid connection timestamp")
    originator = _address(row["id.orig_h"])
    responder = _address(row["id.resp_h"])
    if originator.version != responder.version:
        raise ValueError("connection address families differ")

    digest = hashlib.sha256(f"zeek_conn:{number}:".encode() + line).hexdigest()
    return {
        "event_ref": f"evt:{digest[:16]}",
        "timestamp": (_EPOCH + elapsed).isoformat(),
        "orig_ip": str(originator),
        "orig_port": _port(row["id.orig_p"]),
        "resp_ip": str(responder),
        "resp_port": _port(row["id.resp_p"]),
        "proto": row["proto"],
    }
