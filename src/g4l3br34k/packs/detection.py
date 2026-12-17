"""Opt-in rules for offline detection engineering."""

from g4l3br34k.core.tools import ToolRegistry
from g4l3br34k.replay import ReplayStore
from g4l3br34k.tools.detection import EventRule, register_detection_tool

_RULES = (
    EventRule(
        rule_id="interactive_logon",
        channel="Security",
        event_id=4624,
        field="LogonType",
        equals=2,
    ),
)


def register_detection_pack(registry: ToolRegistry, store: ReplayStore) -> None:
    """Make the pack's fixed rules available on a trusted registry."""
    register_detection_tool(registry, store, _RULES)
