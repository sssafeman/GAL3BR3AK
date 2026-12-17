"""Read-only replay query tool adapters (D14, D15).

Both adapters read only from the store that trusted setup provides. They expose
event references, timestamps, event IDs and counts, never raw log text or a
free-form query.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Mapping
from datetime import UTC, datetime
from typing import Any

from g4l3br34k.core.tools import Param, ParamType, ToolRegistry, ToolResult, ToolSpec
from g4l3br34k.core.types import RiskLabel
from g4l3br34k.replay.store import Coverage, Event, Gap, QueryResult, ReplayStore

_VERSION = "1.0.0"
_QUERY_NAME = "replay_query"
_COVERAGE_NAME = "replay_coverage"
_EVENT_REF_PATTERN = re.compile(r"evt:[0-9a-f]{16}")
_COVERAGE_STATUSES = frozenset({"covered", "partial", "none"})

_HOST_PARAM = Param(
    "host",
    ParamType.STRING,
    "Replay host to query. The store matches hosts without case.",
    max_length=253,
)
_CHANNEL_PARAM = Param(
    "channel",
    ParamType.STRING,
    "Replay channel to query. The store matches channels with case.",
    max_length=256,
)
_START_PARAM = Param(
    "start",
    ParamType.DATETIME,
    "Inclusive start of the query window. A timezone is required.",
)
_END_PARAM = Param(
    "end",
    ParamType.DATETIME,
    "Exclusive end of the query window. A timezone is required.",
)
_EVENT_IDS_PARAM = Param(
    "event_ids",
    ParamType.INTEGER_LIST,
    "Optional event IDs to match. Omit to match any event ID.",
    required=False,
    min_value=0,
    max_value=65535,
    max_items=100,
)
_LIMIT_PARAM = Param(
    "limit",
    ParamType.INTEGER,
    "Optional maximum number of events to return. Defaults to 100.",
    required=False,
    min_value=1,
    max_value=1000,
)

_QUERY_PARAMS: tuple[Param, ...] = (
    _HOST_PARAM,
    _CHANNEL_PARAM,
    _START_PARAM,
    _END_PARAM,
    _EVENT_IDS_PARAM,
    _LIMIT_PARAM,
)
_COVERAGE_PARAMS: tuple[Param, ...] = (
    _HOST_PARAM,
    _CHANNEL_PARAM,
    _START_PARAM,
    _END_PARAM,
)


def register_replay_tools(registry: ToolRegistry, store: ReplayStore) -> None:
    """Register the two read-only replay tools on a trusted registry."""
    if type(registry) is not ToolRegistry:
        raise TypeError("registry must be a ToolRegistry")
    if type(store) is not ReplayStore:
        raise TypeError("store must be a ReplayStore")

    existing = {spec.name for spec in registry.specs()}
    if _QUERY_NAME in existing or _COVERAGE_NAME in existing:
        raise ValueError("a replay tool is already registered")

    registry.register(
        ToolSpec(
            name=_QUERY_NAME,
            version=_VERSION,
            risk=RiskLabel.READ,
            description="Query recorded replay events with coverage",
            params=_QUERY_PARAMS,
            handler=_query_handler(store),
        )
    )
    registry.register(
        ToolSpec(
            name=_COVERAGE_NAME,
            version=_VERSION,
            risk=RiskLabel.READ,
            description="Report replay coverage for a host and channel window",
            params=_COVERAGE_PARAMS,
            handler=_coverage_handler(store),
        )
    )


def _query_handler(store: ReplayStore) -> Callable[[Mapping[str, Any]], ToolResult]:
    def handle(arguments: Mapping[str, Any]) -> ToolResult:
        host = arguments["host"]
        channel = arguments["channel"]
        start, end = _window(arguments["start"], arguments["end"])
        event_ids = arguments.get("event_ids")
        limit = arguments.get("limit", 100)

        result = store.query(
            host=host,
            channel=channel,
            event_ids=event_ids,
            start=start,
            end=end,
            limit=limit,
        )
        if type(result) is not QueryResult:
            raise TypeError("query result must be a QueryResult")
        if result.coverage is None:
            raise RuntimeError("query result is missing coverage")
        if type(result.events) is not tuple:
            raise TypeError("query events must be a tuple")
        if type(result.truncated) is not bool:
            raise TypeError("truncated must be a bool")

        coverage = _bound_coverage(result.coverage, host, channel, start, end)
        events = [_project_event(event) for event in result.events]
        return ToolResult(
            data={
                "events": events,
                "truncated": result.truncated,
                "coverage": coverage,
            },
            record={
                "event_refs": [event["event_ref"] for event in events],
                "returned_count": len(events),
                "events_in_window": coverage["events_in_window"],
                "gap_count": coverage["gap_count"],
            },
        )

    return handle


def _coverage_handler(store: ReplayStore) -> Callable[[Mapping[str, Any]], ToolResult]:
    def handle(arguments: Mapping[str, Any]) -> ToolResult:
        host = arguments["host"]
        channel = arguments["channel"]
        start, end = _window(arguments["start"], arguments["end"])

        coverage = store.coverage(
            host=host,
            channel=channel,
            start=start,
            end=end,
        )
        payload = _bound_coverage(coverage, host, channel, start, end)
        return ToolResult(
            data=payload,
            record={
                "events_in_window": payload["events_in_window"],
                "gap_count": payload["gap_count"],
            },
        )

    return handle


def _window(start: object, end: object) -> tuple[datetime, datetime]:
    if type(start) is not datetime or type(end) is not datetime:
        raise TypeError("start and end must be datetimes")
    if start.tzinfo is None or start.utcoffset() is None:
        raise ValueError("start must include a timezone")
    if end.tzinfo is None or end.utcoffset() is None:
        raise ValueError("end must include a timezone")

    start_utc = start.astimezone(UTC)
    end_utc = end.astimezone(UTC)
    if start_utc >= end_utc:
        raise ValueError("start must be before end")
    return start_utc, end_utc


def _project_event(event: object) -> dict[str, Any]:
    if type(event) is not Event:
        raise TypeError("every projected event must be an Event")

    reference = event.event_ref
    if type(reference) is not str or _EVENT_REF_PATTERN.fullmatch(reference) is None:
        raise ValueError("event reference is invalid")

    event_id = event.event_id
    if type(event_id) is not int or not 0 <= event_id <= 65535:
        raise ValueError("event_id is invalid")

    moment = event.timestamp
    if type(moment) is not datetime:
        raise TypeError("event timestamp must be a datetime")
    if moment.tzinfo is None or moment.utcoffset() is None:
        raise ValueError("event timestamp must include a timezone")

    return {
        "event_ref": reference,
        "timestamp": moment.astimezone(UTC).isoformat(),
        "event_id": event_id,
    }


def _bound_coverage(
    coverage: object, host: str, channel: str, start: datetime, end: datetime
) -> dict[str, Any]:
    """Check the stream and UTC window before removing their identity from the result."""
    if type(coverage) is not Coverage:
        raise TypeError("coverage must be a Coverage")
    if (
        type(coverage.host) is not str
        or coverage.host.lower() != host.lower()
        or type(coverage.channel) is not str
        or coverage.channel != channel
        or _window(coverage.start, coverage.end) != (start, end)
    ):
        raise ValueError("coverage does not match the requested stream and window")
    return _project_coverage(coverage)


def _project_coverage(coverage: object) -> dict[str, Any]:
    if type(coverage) is not Coverage:
        raise TypeError("coverage must be a Coverage")

    status = coverage.status
    if type(status) is not str or status not in _COVERAGE_STATUSES:
        raise ValueError("coverage status is invalid")

    events_in_window = coverage.events_in_window
    if type(events_in_window) is not int or events_in_window < 0:
        raise ValueError("events_in_window must be a non-negative integer")

    gaps = coverage.gaps
    if type(gaps) is not tuple:
        raise TypeError("coverage gaps must be a tuple")
    for gap in gaps:
        if type(gap) is not Gap:
            raise TypeError("every coverage gap must be a Gap")

    return {
        "status": status,
        "events_in_window": events_in_window,
        "gap_count": len(gaps),
    }
