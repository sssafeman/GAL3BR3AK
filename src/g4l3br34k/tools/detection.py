"""Read-only, typed detection rules over a trusted replay store."""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from g4l3br34k.core.rules import r1_coverage
from g4l3br34k.core.tools import NAME_PATTERN, Param, ParamType, ToolRegistry, ToolResult, ToolSpec
from g4l3br34k.core.types import RiskLabel
from g4l3br34k.replay import Coverage, Event, QueryResult, ReplayStore, make_event_ref
from g4l3br34k.tools.replay import (
    _END_PARAM,
    _HOST_PARAM,
    _LIMIT_PARAM,
    _START_PARAM,
    _project_coverage,
    _project_event,
    _window,
)


@dataclass(frozen=True)
class EventRule:
    """Match an event ID and one exact integer field in a fixed channel."""

    rule_id: str
    channel: str
    event_id: int
    field: str
    equals: int

    def __post_init__(self) -> None:
        if type(self.rule_id) is not str or not NAME_PATTERN.fullmatch(self.rule_id):
            raise ValueError("rule_id must be a valid tool identifier")
        if (
            type(self.channel) is not str
            or not 1 <= len(self.channel) <= 256
            or self.channel != self.channel.strip()
            or not self.channel.isprintable()
        ):
            raise ValueError("channel must be a non-blank replay channel")
        if type(self.event_id) is not int or not 0 <= self.event_id <= 65535:
            raise ValueError("event_id must be an integer from 0 to 65535")
        if type(self.field) is not str or not re.fullmatch(r"[A-Za-z0-9_]{1,64}", self.field):
            raise ValueError("field must be a valid replay field name")
        if type(self.equals) is not int or not -(2**63) <= self.equals < 2**63:
            raise ValueError("equals must be a signed 64-bit integer")


def register_detection_tool(
    registry: ToolRegistry, store: ReplayStore, rules: tuple[EventRule, ...]
) -> None:
    """Register trusted rules. The caller may select a rule only by ID."""
    if type(registry) is not ToolRegistry or type(store) is not ReplayStore:
        raise TypeError("registration requires a ToolRegistry and ReplayStore")
    if type(rules) is not tuple or any(type(rule) is not EventRule for rule in rules):
        raise TypeError("rules must be a tuple of EventRule objects")
    by_id = {rule.rule_id: rule for rule in rules}
    if not by_id or len(by_id) != len(rules):
        raise ValueError("rules must be non-empty and have unique IDs")

    def handle(arguments: Mapping[str, Any]) -> ToolResult:
        rule = by_id[arguments["rule_id"]]
        start, end = _window(arguments["start"], arguments["end"])
        limit = arguments.get("limit", 100)
        result = store.query(
            host=arguments["host"],
            channel=rule.channel,
            start=start,
            end=end,
            event_ids=(rule.event_id,),
            field_equals={rule.field: rule.equals},
            limit=limit,
        )
        return _summarise(rule, result, arguments, limit)

    registry.register(
        ToolSpec(
            name="detection_match",
            version="1.0.0",
            risk=RiskLabel.READ,
            description="Match one approved rule against replay events and report coverage",
            params=(
                Param("rule_id", ParamType.STRING, "Approved rule to test.", choices=tuple(by_id)),
                _HOST_PARAM,
                _START_PARAM,
                _END_PARAM,
                _LIMIT_PARAM,
            ),
            handler=handle,
        )
    )


def _summarise(
    rule: EventRule, result: QueryResult, arguments: Mapping[str, Any], limit: int
) -> ToolResult:
    """Keep only typed summary fields and reject inconsistent negative evidence."""
    if type(result) is not QueryResult or type(result.events) is not tuple:
        raise TypeError("expected a replay query result with a tuple of events")
    if type(result.truncated) is not bool:
        raise TypeError("truncated must be a bool")
    count = len(result.events)
    if count > limit or (result.truncated and count != limit):
        raise ValueError("inconsistent result limit")
    window = result.coverage
    if window is None:
        raise ValueError("missing replay coverage")
    coverage = _project_coverage(window)
    if (
        window.host != arguments["host"].lower()
        or window.channel != rule.channel
        or window.start != arguments["start"]
        or window.end != arguments["end"]
    ):
        raise ValueError("coverage does not describe the requested stream and window")
    observed = coverage["events_in_window"]
    if observed < count + int(result.truncated) or (coverage["status"] == "none" and observed):
        raise ValueError("inconsistent number of observations")
    if coverage["status"] == "covered" and (not observed or coverage["gap_count"]):
        raise ValueError("covered windows require observations and no gaps")

    summary = {
        "rule_id": rule.rule_id,
        "event_refs": [_match_ref(event, rule, window) for event in result.events],
        "returned_count": count,
        "truncated": result.truncated,
        "coverage": coverage,
        "outcome": r1_coverage(count, window).outcome.value,
    }
    return ToolResult(data=summary, record=summary)


def _match_ref(event: Event, rule: EventRule, window: Coverage) -> str:
    """Check that each returned reference points to a matching replay row."""
    ref = _project_event(event)["event_ref"]
    value = event.fields.get(rule.field)
    if (
        event.host != window.host
        or event.channel != rule.channel
        or not window.start <= event.timestamp < window.end
        or event.event_id != rule.event_id
        or type(value) is not int
        or value != rule.equals
        or ref != make_event_ref(event.source, event.host, event.channel, event.record_id)
    ):
        raise ValueError("replay event does not match the rule and window")
    return ref
