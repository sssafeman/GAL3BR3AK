"""Tool adapter interface and the only path that runs a tool.

Every tool declares one risk label and one handler. The registry sends every call
through the policy engine, records the decision before anything runs, records the
undo step before a reversible action, and records the result afterwards. See
docs/ARCHITECTURE.md section 4 and D9.
"""

from __future__ import annotations

import math
import re
import unicodedata
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from enum import StrEnum
from types import MappingProxyType
from typing import Any

from g4l3br34k.core.casefile import CaseFile, Entry, TamperError
from g4l3br34k.core.policy import (
    AutonomyController,
    CallRequest,
    HumanApproval,
    Scope,
    Verdict,
    decide,
    normalise_target,
)
from g4l3br34k.core.rules import RuleResult
from g4l3br34k.core.types import Decision, RiskLabel

NAME_PATTERN = re.compile(r"[a-z][a-z0-9_]{0,63}")
"""Lower-case names for tools, parameters and case file kinds."""

TARGET_PATTERN = re.compile(r"[a-z0-9][a-z0-9._:@/\\-]{0,252}")
"""Normalised host, account or address names for change targets."""

MISSING_TARGET_EVIDENCE = RuleResult(
    False, "R3 needs a recorded observation of this target and kind"
)
STALE_UNDO = RuleResult(False, "the undo step does not match the latest change")

_AUTHORITY_CHANGED = "authorization changed before dispatch"
_INVALID_NAME_REASON = "tool name must match [a-z][a-z0-9_]{0,63}"
_INVALID_TARGET_REASON = "target is not a valid host, account or address"
_INT_MIN = -(2**63)
_INT_MAX = 2**63 - 1
_DATA_ERRORS = (TypeError, ValueError, RecursionError)


class ParamType(StrEnum):
    """The closed set of argument types that a tool may declare."""

    STRING = "string"
    INTEGER = "integer"
    BOOLEAN = "boolean"
    DATETIME = "datetime"
    STRING_LIST = "string_list"
    INTEGER_LIST = "integer_list"


@dataclass(frozen=True)
class Param:
    """One argument accepted by a tool adapter."""

    name: str
    type: ParamType
    description: str
    required: bool = True
    max_length: int = 256
    min_value: int | None = None
    max_value: int | None = None
    max_items: int = 100
    choices: tuple[str, ...] | None = None

    def __post_init__(self) -> None:
        """Validate every field and coerce the enum value."""
        object.__setattr__(self, "name", _check_name(self.name, "param name"))
        object.__setattr__(self, "type", _coerce_param_type(self.type))
        object.__setattr__(
            self,
            "description",
            _check_text(self.description, "param description"),
        )
        if type(self.required) is not bool:
            raise TypeError("param required must be a bool")
        _check_int_range(self.max_length, "param max_length", 1, 1024)
        _check_int_range(self.max_items, "param max_items", 1, 1000)

        param_type = self.type
        if self.min_value is not None:
            if type(self.min_value) is not int:
                raise TypeError("param min_value must be an integer or None")
            if not _INT_MIN <= self.min_value <= _INT_MAX:
                raise ValueError("param min_value is outside the supported range")
            if param_type not in (ParamType.INTEGER, ParamType.INTEGER_LIST):
                raise ValueError("min_value is only valid for integer params")
        if self.max_value is not None:
            if type(self.max_value) is not int:
                raise TypeError("param max_value must be an integer or None")
            if not _INT_MIN <= self.max_value <= _INT_MAX:
                raise ValueError("param max_value is outside the supported range")
            if param_type not in (ParamType.INTEGER, ParamType.INTEGER_LIST):
                raise ValueError("max_value is only valid for integer params")
        if (
            self.min_value is not None
            and self.max_value is not None
            and self.min_value > self.max_value
        ):
            raise ValueError("min_value must not be greater than max_value")

        choices = self.choices
        if choices is not None:
            if type(choices) is not tuple:
                raise TypeError("choices must be a tuple of strings or None")
            if not choices:
                raise ValueError("choices must not be empty")
            for choice in choices:
                if type(choice) is not str:
                    raise TypeError("every choice must be a string")
                if not choice or choice != choice.strip():
                    raise ValueError("every choice must be a non-blank stripped string")
                if _has_forbidden_character(choice):
                    raise ValueError("every choice must not contain control characters")
                if len(choice) > self.max_length:
                    raise ValueError("every choice must fit max_length")
            if param_type is not ParamType.STRING:
                raise ValueError("choices are only valid for string params")


@dataclass(frozen=True)
class UndoPlan:
    """How to undo one reversible action."""

    tool: str
    arguments: Mapping[str, Any]

    def __post_init__(self) -> None:
        """Validate the tool name and store a read-only copy of the arguments."""
        object.__setattr__(self, "tool", _check_name(self.tool, "undo tool name"))
        object.__setattr__(
            self,
            "arguments",
            _read_only_mapping(self.arguments, "undo arguments"),
        )


@dataclass(frozen=True)
class ToolResult:
    """Agent-facing data and the parsed record stored in the case file."""

    data: Mapping[str, Any]
    record: Mapping[str, Any]

    def __post_init__(self) -> None:
        """Reject non-mappings and store read-only copies."""
        object.__setattr__(
            self,
            "data",
            _read_only_mapping(self.data, "tool result data"),
        )
        object.__setattr__(
            self,
            "record",
            _read_only_mapping(self.record, "tool result record"),
        )


@dataclass(frozen=True)
class ToolSpec:
    """Everything the registry needs to run one tool adapter."""

    name: str
    version: str
    risk: RiskLabel
    description: str
    params: tuple[Param, ...]
    handler: Callable[[Mapping[str, Any]], ToolResult]
    undo: Callable[[Mapping[str, Any]], UndoPlan] | None = None
    target_param: str | None = None
    check_change: Callable[[Mapping[str, Any], tuple[Entry, ...]], RuleResult] | None = None
    """A read-only check on normalised arguments and this case. It can only deny."""

    def __post_init__(self) -> None:
        """Validate the spec and store the parameters as a tuple."""
        object.__setattr__(self, "name", _check_name(self.name, "tool name"))
        object.__setattr__(self, "version", _check_text(self.version, "tool version"))
        object.__setattr__(self, "risk", _coerce_risk(self.risk))
        object.__setattr__(
            self,
            "description",
            _check_text(self.description, "tool description"),
        )

        raw_params = self.params
        if not isinstance(raw_params, (tuple, list)):
            raise TypeError("params must be a tuple or list of Param objects")
        params: list[Param] = []
        for param in raw_params:
            if type(param) is not Param:
                raise TypeError("every param must be a Param")
            params.append(param)
        names = [param.name for param in params]
        if len(set(names)) != len(names):
            raise ValueError("param names must be unique")
        object.__setattr__(self, "params", tuple(params))

        if not callable(self.handler):
            raise TypeError("handler must be callable")
        if self.undo is not None and not callable(self.undo):
            raise TypeError("undo must be callable or None")
        if self.check_change is not None:
            if not callable(self.check_change):
                raise TypeError("check_change must be callable or None")
            if not self.risk.is_change:
                raise ValueError("only a change tool may define check_change")

        if self.risk is RiskLabel.REVERSIBLE:
            if self.undo is None:
                raise ValueError("a reversible tool must define undo")
        elif self.undo is not None:
            raise ValueError("only a reversible tool may define undo")

        target_param = self.target_param
        if target_param is not None and type(target_param) is not str:
            raise TypeError("target_param must be a string or None")
        if self.risk.is_change:
            if target_param is None:
                raise ValueError("a change tool must define target_param")
            matches = [param for param in params if param.name == target_param]
            if not matches:
                raise ValueError("target_param must name a declared param")
            target = matches[0]
            if target.type not in (ParamType.STRING, ParamType.STRING_LIST):
                raise ValueError("target_param must name a string or string list param")
            if not target.required:
                raise ValueError("target_param must name a required param")
            if target.choices is not None:
                for choice in target.choices:
                    try:
                        normalised_choice = normalise_target(choice)
                    except (TypeError, ValueError) as exc:
                        raise ValueError("target choices must be normalised") from exc
                    if normalised_choice != choice or TARGET_PATTERN.fullmatch(choice) is None:
                        raise ValueError("target choices must be normalised")
        elif target_param is not None:
            raise ValueError("only a change tool may define target_param")


class CallStatus(StrEnum):
    """The result of one registry call."""

    OK = "ok"
    REJECTED = "rejected"
    DENIED = "denied"
    NEEDS_APPROVAL = "needs_approval"
    ERROR = "error"


@dataclass(frozen=True)
class CallOutcome:
    """What happened to one tool call and the last entry that it wrote."""

    status: CallStatus
    tool: str | None
    reason: str
    data: Mapping[str, Any] | None
    entry_hash: str


class ToolRegistry:
    """The only path from an agent tool call to a tool adapter."""

    def __init__(
        self,
        *,
        case_file: CaseFile,
        controller: AutonomyController,
        scope: Scope,
        preapproved: frozenset[str] = frozenset(),
        allowlisted: frozenset[str] = frozenset(),
    ) -> None:
        """Validate the wiring and start with no registered tools."""
        if not isinstance(case_file, CaseFile):
            raise TypeError("case_file must be a CaseFile")
        if type(controller) is not AutonomyController:
            raise TypeError("controller must be an AutonomyController")
        if type(scope) is not Scope:
            raise TypeError("scope must be a Scope")
        preapproved_snapshot = _name_set_snapshot(preapproved, "preapproved")
        allowlisted_snapshot = _name_set_snapshot(allowlisted, "allowlisted")

        self._case_file = case_file
        self._controller = controller
        self._scope = scope
        self._preapproved = frozenset(preapproved_snapshot)
        self._allowlisted = frozenset(allowlisted_snapshot)
        self._specs: dict[str, ToolSpec] = {}

    def register(self, spec: ToolSpec) -> None:
        """Register one tool adapter. Names must be unique."""
        if type(spec) is not ToolSpec:
            raise TypeError("spec must be a ToolSpec")
        if spec.name in self._specs:
            raise ValueError(f"a tool named {spec.name!r} is already registered")
        self._specs[spec.name] = spec

    def get(self, name: str) -> ToolSpec:
        """Return a registered spec by name, or raise KeyError."""
        if type(name) is not str:
            raise TypeError("name must be a string")
        if name not in self._specs:
            raise KeyError(name)
        return self._specs[name]

    def specs(self) -> tuple[ToolSpec, ...]:
        """Return every registered spec, sorted by name."""
        return tuple(self._specs[name] for name in sorted(self._specs))

    def call(
        self,
        name: object,
        arguments: object,
        *,
        approval: HumanApproval | None = None,
    ) -> CallOutcome:
        """Run one tool call through policy, case file and handler."""
        if approval is not None and type(approval) is not HumanApproval:
            raise TypeError("approval must be a HumanApproval or None")

        if type(name) is not str or NAME_PATTERN.fullmatch(name) is None:
            entry = self._append_rejection(None, _INVALID_NAME_REASON)
            return CallOutcome(
                status=CallStatus.REJECTED,
                tool=None,
                reason=_INVALID_NAME_REASON,
                data=None,
                entry_hash=entry.hash,
            )

        spec = self._specs.get(name)
        if spec is None:
            reason = "unknown tool"
            entry = self._append_rejection(None, reason)
            return CallOutcome(
                status=CallStatus.REJECTED,
                tool=None,
                reason=reason,
                data=None,
                entry_hash=entry.hash,
            )

        try:
            normalised = _normalise_arguments(spec, arguments)
        except _InvalidArguments as exc:
            entry = self._append_rejection(name, exc.reason)
            return CallOutcome(
                status=CallStatus.REJECTED,
                tool=name,
                reason=exc.reason,
                data=None,
                entry_hash=entry.hash,
            )

        request = CallRequest(
            tool=name,
            risk=spec.risk,
            targets=_targets(spec, normalised),
            preapproved=name in self._preapproved,
            allowlisted=name in self._allowlisted,
        )
        revision = self._controller.revision
        verdict = decide(request, self._controller.context(), self._scope)
        args = MappingProxyType(normalised)
        if spec.check_change is not None and verdict.decision is not Decision.DENY:
            # Keep case integrity errors visible. A broken adapter check fails closed.
            entries = tuple(self._case_file.entries())
            if entries[-1].hash != self._case_file.head:
                raise TamperError("case file head changed before the change check")
            try:
                check = spec.check_change(args, entries)
            except Exception:
                check = None
            if type(check) is not RuleResult:
                verdict = Verdict(Decision.DENY, "the change check failed")
            elif not check.allowed:
                # Never put adapter-supplied text into the case or caller response.
                reason = "the change check denied the call"
                if check is MISSING_TARGET_EVIDENCE:
                    reason = MISSING_TARGET_EVIDENCE.reason
                elif check is STALE_UNDO:
                    reason = STALE_UNDO.reason
                verdict = Verdict(Decision.DENY, reason)
        if verdict.decision is not Decision.DENY and self._controller.revision != revision:
            reason = "the stop switch is on" if self._controller.halted else _AUTHORITY_CHANGED
            verdict = Verdict(Decision.DENY, reason)
        approved_by = (
            approval.approver if verdict.decision is Decision.ASK and approval is not None else None
        )

        call_data = {
            "tool": name,
            "version": spec.version,
            "risk": spec.risk.value,
            "decision": _decision_value(verdict.decision),
            "reason": verdict.reason,
            "approved_by": approved_by,
        }
        try:
            call_entry = self._case_file.append(
                "tool_call",
                {
                    **call_data,
                    "arguments": _json_safe(normalised),
                    "arguments_recorded": True,
                },
            )
        except _DATA_ERRORS:
            try:
                call_entry = self._case_file.append(
                    "tool_call",
                    {
                        **call_data,
                        "arguments": None,
                        "arguments_recorded": False,
                    },
                )
            except _DATA_ERRORS:
                reason = "arguments cannot be recorded"
                entry = self._append_rejection(name, reason)
                return CallOutcome(
                    status=CallStatus.REJECTED,
                    tool=name,
                    reason=reason,
                    data=None,
                    entry_hash=entry.hash,
                )

            if verdict.decision is Decision.DENY:
                return CallOutcome(
                    status=CallStatus.DENIED,
                    tool=name,
                    reason=verdict.reason,
                    data=None,
                    entry_hash=call_entry.hash,
                )
            if verdict.decision is Decision.ASK and approval is None:
                return CallOutcome(
                    status=CallStatus.NEEDS_APPROVAL,
                    tool=name,
                    reason=verdict.reason,
                    data=None,
                    entry_hash=call_entry.hash,
                )
            reason = "arguments cannot be recorded"
            return CallOutcome(
                status=CallStatus.REJECTED,
                tool=name,
                reason=reason,
                data=None,
                entry_hash=call_entry.hash,
            )

        if verdict.decision is Decision.DENY:
            return CallOutcome(
                status=CallStatus.DENIED,
                tool=name,
                reason=verdict.reason,
                data=None,
                entry_hash=call_entry.hash,
            )
        if verdict.decision is Decision.ASK:
            if approval is None:
                return CallOutcome(
                    status=CallStatus.NEEDS_APPROVAL,
                    tool=name,
                    reason=verdict.reason,
                    data=None,
                    entry_hash=call_entry.hash,
                )
        elif verdict.decision is not Decision.ALLOW:
            return CallOutcome(
                status=CallStatus.DENIED,
                tool=name,
                reason="the policy returned an unsupported decision",
                data=None,
                entry_hash=call_entry.hash,
            )

        if spec.risk is RiskLabel.REVERSIBLE:
            try:
                plan = spec.undo(args)
            except Exception as exc:
                return self._record_tool_error(
                    name,
                    call_entry.hash,
                    type(exc).__name__,
                    "the tool could not build an undo plan",
                )
            if type(plan) is not UndoPlan:
                return self._record_tool_error(
                    name,
                    call_entry.hash,
                    "invalid_undo_plan",
                    "the undo plan is invalid",
                )
            try:
                undo_arguments = _json_safe(plan.arguments)
            except Exception:
                return self._record_tool_error(
                    name,
                    call_entry.hash,
                    "unrecordable_undo_plan",
                    "the undo plan cannot be recorded",
                )
            try:
                self._case_file.append(
                    "undo_step",
                    {
                        "tool": name,
                        "call": call_entry.hash,
                        "undo_tool": plan.tool,
                        "undo_arguments": undo_arguments,
                    },
                )
            except _DATA_ERRORS:
                return self._record_tool_error(
                    name,
                    call_entry.hash,
                    "unrecordable_undo_plan",
                    "the undo plan cannot be recorded",
                )

        # Recheck after undo preparation and recording. Never transfer an approval
        # to a different decision or reuse it across a change of authority.
        current = decide(request, self._controller.context(), self._scope)
        if current.decision is not verdict.decision or self._controller.revision != revision:
            reason = "the stop switch is on" if self._controller.halted else _AUTHORITY_CHANGED
            entry = self._case_file.append(
                "tool_result",
                {"tool": name, "call": call_entry.hash, "status": "denied", "reason": reason},
            )
            return CallOutcome(
                status=CallStatus.DENIED,
                tool=name,
                reason=reason,
                data=None,
                entry_hash=entry.hash,
            )

        try:
            result = spec.handler(args)
        except Exception as exc:
            return self._record_tool_error(
                name,
                call_entry.hash,
                type(exc).__name__,
                "the tool call failed",
            )
        if type(result) is not ToolResult:
            return self._record_tool_error(
                name,
                call_entry.hash,
                "invalid_result",
                "the tool returned an invalid result",
            )

        try:
            returned_data = _strict_json_data(result.data)
        except Exception:
            return self._record_tool_error(
                name,
                call_entry.hash,
                "unreturnable_result",
                "the tool data cannot be returned",
            )
        try:
            record = _json_safe(result.record)
        except Exception:
            return self._record_tool_error(
                name,
                call_entry.hash,
                "unrecordable_result",
                "the tool result cannot be recorded",
            )
        try:
            result_entry = self._case_file.append(
                "tool_result",
                {
                    "tool": name,
                    "call": call_entry.hash,
                    "status": "ok",
                    "record": record,
                },
            )
        except _DATA_ERRORS:
            return self._record_tool_error(
                name,
                call_entry.hash,
                "unrecordable_result",
                "the tool result cannot be recorded",
            )

        return CallOutcome(
            status=CallStatus.OK,
            tool=name,
            reason="the tool call completed",
            data=MappingProxyType(returned_data),
            entry_hash=result_entry.hash,
        )

    def _append_rejection(self, tool: str | None, reason: str) -> Entry:
        return self._case_file.append(
            "tool_call_rejected",
            {"tool": tool, "reason": reason},
        )

    def _record_tool_error(
        self,
        tool: str,
        call_hash: str,
        error: str,
        reason: str,
    ) -> CallOutcome:
        entry = self._case_file.append(
            "tool_result",
            {
                "tool": tool,
                "call": call_hash,
                "status": "error",
                "error": error[:200],
            },
        )
        return CallOutcome(
            status=CallStatus.ERROR,
            tool=tool,
            reason=reason,
            data=None,
            entry_hash=entry.hash,
        )


class _InvalidArguments(Exception):
    """Internal signal that agent-supplied arguments were rejected."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


def _check_name(value: object, field: str) -> str:
    if type(value) is not str:
        raise TypeError(f"{field} must be a string")
    if NAME_PATTERN.fullmatch(value) is None:
        raise ValueError(f"{field} must match {NAME_PATTERN.pattern}")
    return value


def _name_set_snapshot(value: object, field: str) -> tuple[str, ...]:
    if type(value) not in (set, frozenset):
        raise TypeError(f"{field} must be a set or frozenset of strings")
    try:
        snapshot = tuple(value)
    except Exception as exc:
        raise TypeError(f"{field} must be a set or frozenset of strings") from exc
    for item in snapshot:
        if type(item) is not str:
            raise TypeError(f"every {field} entry must be a string")
        if NAME_PATTERN.fullmatch(item) is None:
            raise ValueError(f"every {field} entry must match {NAME_PATTERN.pattern}")
    return snapshot


def _check_text(value: object, field: str) -> str:
    if type(value) is not str:
        raise TypeError(f"{field} must be a string")
    if not value.strip():
        raise ValueError(f"{field} must not be blank")
    return value


def _check_int_range(value: object, field: str, minimum: int, maximum: int) -> int:
    if type(value) is not int:
        raise TypeError(f"{field} must be an integer")
    if not minimum <= value <= maximum:
        raise ValueError(f"{field} must be between {minimum} and {maximum}")
    return value


def _coerce_param_type(value: object) -> ParamType:
    if type(value) is ParamType:
        return value
    if type(value) is not str:
        raise TypeError("param type must be a ParamType value")
    try:
        return ParamType(value)
    except ValueError as exc:
        raise ValueError("param type is not a known ParamType") from exc


def _coerce_risk(value: object) -> RiskLabel:
    if type(value) is RiskLabel:
        return value
    if type(value) is not str:
        raise TypeError("risk must be a RiskLabel value")
    try:
        return RiskLabel(value)
    except ValueError as exc:
        raise ValueError("risk is not a known RiskLabel") from exc


def _read_only_mapping(value: object, field: str) -> Mapping[str, Any]:
    if not isinstance(value, Mapping):
        raise TypeError(f"{field} must be a mapping")
    return MappingProxyType(dict(value))


def _decision_value(value: object) -> str:
    if type(value) is Decision:
        return value.value
    if type(value) is str:
        return value
    return type(value).__name__


def _shown(text: str) -> str:
    if len(text) <= 80:
        return repr(text)
    return repr(text[:80] + "...")


def _normalise_arguments(
    spec: ToolSpec,
    arguments: object,
) -> dict[str, Any]:
    if not isinstance(arguments, Mapping):
        raise _InvalidArguments("arguments must be a mapping with string keys")
    try:
        items = dict(arguments)
    except Exception as exc:
        raise _InvalidArguments("arguments must be a mapping with string keys") from exc

    for key in items:
        if type(key) is not str:
            raise _InvalidArguments("argument names must be strings")

    params = {param.name: param for param in spec.params}
    for key in items:
        if key not in params:
            raise _InvalidArguments("unknown argument name")
    for param in spec.params:
        if param.required and param.name not in items:
            raise _InvalidArguments(f"missing required argument {_shown(param.name)}")

    target_name = spec.target_param
    normalised: dict[str, Any] = {}
    for param in spec.params:
        if param.name not in items:
            continue
        value = items[param.name]
        if param.name == target_name:
            normalised[param.name] = _normalise_target_value(param, value)
            continue
        if value is None:
            raise _InvalidArguments(f"argument {_shown(param.name)} must not be None")
        normalised[param.name] = _normalise_value(param, value)
    return normalised


def _normalise_value(param: Param, value: object) -> Any:
    label = f"argument {_shown(param.name)}"
    if param.type is ParamType.STRING:
        return _normalise_string(param, value, label)
    if param.type is ParamType.INTEGER:
        return _normalise_integer(param, value, label)
    if param.type is ParamType.BOOLEAN:
        if type(value) is not bool:
            raise _InvalidArguments(f"{label} must be a boolean")
        return value
    if param.type is ParamType.DATETIME:
        return _normalise_datetime(value, label)
    if param.type in (ParamType.STRING_LIST, ParamType.INTEGER_LIST):
        return _normalise_list(param, value, label)
    raise _InvalidArguments(f"{label} has an unsupported type")


def _has_forbidden_character(value: str) -> bool:
    for char in value:
        category = unicodedata.category(char)
        if category.startswith("C") or category in ("Zl", "Zp"):
            return True
    return False


def _normalise_string(param: Param, value: object, label: str) -> str:
    if type(value) is not str:
        raise _InvalidArguments(f"{label} must be a string")
    if _has_forbidden_character(value):
        raise _InvalidArguments(f"{label} must not contain control characters")
    text = value.strip()
    if not text:
        raise _InvalidArguments(f"{label} must not be blank")
    if len(text) > param.max_length:
        raise _InvalidArguments(f"{label} must be at most {param.max_length} characters")
    if param.choices is not None and text not in param.choices:
        raise _InvalidArguments(f"{label} must be one of the allowed choices")
    return text


def _normalise_integer(param: Param, value: object, label: str) -> int:
    if type(value) is not int:
        raise _InvalidArguments(f"{label} must be an integer")
    if not _INT_MIN <= value <= _INT_MAX:
        raise _InvalidArguments(f"{label} must be within the supported range")
    if param.min_value is not None and value < param.min_value:
        raise _InvalidArguments(f"{label} must be at least {param.min_value}")
    if param.max_value is not None and value > param.max_value:
        raise _InvalidArguments(f"{label} must be at most {param.max_value}")
    return value


def _normalise_datetime(value: object, label: str) -> datetime:
    if type(value) is datetime:
        moment = value
    elif type(value) is str:
        try:
            moment = datetime.fromisoformat(value)
        except (ValueError, OverflowError) as exc:
            raise _InvalidArguments(f"{label} must be an ISO 8601 datetime in range") from exc
    else:
        raise _InvalidArguments(f"{label} must be an ISO 8601 datetime")
    try:
        if moment.tzinfo is None or moment.utcoffset() is None:
            raise _InvalidArguments(f"{label} must include a timezone")
        return moment.astimezone(UTC)
    except (ValueError, OverflowError) as exc:
        raise _InvalidArguments(f"{label} must be an ISO 8601 datetime in range") from exc


def _normalise_list(param: Param, value: object, label: str) -> tuple[Any, ...]:
    if type(value) not in (list, tuple):
        raise _InvalidArguments(f"{label} must be a list or tuple")
    try:
        snapshot = tuple(value)
    except Exception as exc:
        raise _InvalidArguments(f"{label} must be a list or tuple") from exc
    if not snapshot:
        raise _InvalidArguments(f"{label} must contain at least one item")
    if len(snapshot) > param.max_items:
        raise _InvalidArguments(f"{label} must contain at most {param.max_items} items")
    items: list[Any] = []
    for index, item in enumerate(snapshot):
        item_label = f"item {index + 1} of {label}"
        if param.type is ParamType.STRING_LIST:
            items.append(_normalise_string(param, item, item_label))
        else:
            items.append(_normalise_integer(param, item, item_label))
    return tuple(items)


def _normalise_target_value(param: Param, value: object) -> Any:
    if param.type is ParamType.STRING:
        return _normalise_target_string(param, value)
    return _normalise_target_list(param, value)


def _normalise_target_string(param: Param, value: object) -> str:
    if type(value) is not str:
        raise _InvalidArguments(_INVALID_TARGET_REASON)
    if _has_forbidden_character(value):
        raise _InvalidArguments(_INVALID_TARGET_REASON)
    if not value.strip():
        raise _InvalidArguments(_INVALID_TARGET_REASON)
    try:
        normalised = normalise_target(value)
    except (TypeError, ValueError) as exc:
        raise _InvalidArguments(_INVALID_TARGET_REASON) from exc
    if TARGET_PATTERN.fullmatch(normalised) is None:
        raise _InvalidArguments(_INVALID_TARGET_REASON)
    if len(normalised) > param.max_length:
        raise _InvalidArguments(_INVALID_TARGET_REASON)
    if param.choices is not None and normalised not in param.choices:
        raise _InvalidArguments(_INVALID_TARGET_REASON)
    return normalised


def _normalise_target_list(param: Param, value: object) -> tuple[str, ...]:
    if type(value) not in (list, tuple):
        raise _InvalidArguments(_INVALID_TARGET_REASON)
    try:
        snapshot = tuple(value)
    except Exception as exc:
        raise _InvalidArguments(_INVALID_TARGET_REASON) from exc
    if not snapshot or len(snapshot) > param.max_items:
        raise _InvalidArguments(_INVALID_TARGET_REASON)
    return tuple(_normalise_target_string(param, item) for item in snapshot)


def _targets(spec: ToolSpec, arguments: Mapping[str, Any]) -> tuple[str, ...]:
    if spec.target_param is None:
        return ()
    value = arguments[spec.target_param]
    if type(value) is str:
        return (value,)
    return tuple(value)


def _json_safe(value: object) -> Any:
    return _json_value(value, set())


def _json_value(value: object, active: set[int]) -> Any:
    if isinstance(value, datetime):
        return value.isoformat()
    if isinstance(value, Mapping):
        identity = id(value)
        if identity in active:
            raise ValueError("case file data cannot contain a cycle")
        active.add(identity)
        try:
            return {key: _json_value(item, active) for key, item in value.items()}
        finally:
            active.remove(identity)
    if isinstance(value, (list, tuple)):
        identity = id(value)
        if identity in active:
            raise ValueError("case file data cannot contain a cycle")
        active.add(identity)
        try:
            return [_json_value(item, active) for item in value]
        finally:
            active.remove(identity)
    return value


def _strict_json_data(value: object) -> dict[str, Any]:
    if not isinstance(value, Mapping):
        raise TypeError("tool data must be a mapping")
    copied = _strict_json_value(value, set())
    if type(copied) is not dict:
        raise TypeError("tool data must be a mapping")
    return copied


def _strict_json_value(value: object, active: set[int]) -> Any:
    if value is None:
        return None
    if type(value) is bool:
        return value
    if type(value) is int:
        return value
    if type(value) is float:
        if not math.isfinite(value):
            raise ValueError("tool data cannot contain NaN or infinity")
        return value
    if type(value) is str:
        return value
    if type(value) is datetime:
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("tool data datetimes must include a timezone")
        return value.isoformat()
    if isinstance(value, Mapping):
        identity = id(value)
        if identity in active:
            raise ValueError("tool data cannot contain a cycle")
        active.add(identity)
        try:
            try:
                items = dict(value)
            except Exception as exc:
                raise ValueError("tool data mapping cannot be read") from exc
            copied: dict[str, Any] = {}
            for key, item in items.items():
                if type(key) is not str:
                    raise TypeError("tool data keys must be strings")
                copied[key] = _strict_json_value(item, active)
            return copied
        finally:
            active.remove(identity)
    if type(value) in (list, tuple):
        identity = id(value)
        if identity in active:
            raise ValueError("tool data cannot contain a cycle")
        active.add(identity)
        try:
            return [_strict_json_value(item, active) for item in value]
        finally:
            active.remove(identity)
    raise TypeError(f"unsupported tool data value: {type(value).__name__}")
