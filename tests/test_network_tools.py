"""Registry tests for the read-only Zeek connection adapter."""

from __future__ import annotations

import json
import os
import re
from pathlib import Path
from typing import Any

import pytest

from g4l3br34k.core.casefile import CaseFile
from g4l3br34k.core.policy import AutonomyController, Scope
from g4l3br34k.core.tools import CallStatus, ParamType, ToolRegistry
from g4l3br34k.core.types import RiskLabel
from g4l3br34k.tools.network import register_network_tools

EXPORT = Path(__file__).parent / "fixtures/network/zeek-conn.jsonl"
TOOL = "zeek_conn"
MARKER = "UntrustedMarker42"
ROW = EXPORT.read_bytes().split(b"\n")[0]


def _setup(
    tmp_path: Path, export: Path = EXPORT, controller: AutonomyController | None = None
) -> tuple[CaseFile, ToolRegistry]:
    case = CaseFile.create(tmp_path / "case.jsonl", "network")
    registry = ToolRegistry(
        case_file=case, controller=controller or AutonomyController(), scope=Scope.of()
    )
    register_network_tools(registry, export)
    return case, registry


def test_register_one_read_tool_with_a_closed_schema(tmp_path: Path) -> None:
    _, registry = _setup(tmp_path)
    (spec,) = registry.specs()
    assert spec.name == TOOL
    assert spec.version == "1.0.0"
    assert spec.risk is RiskLabel.READ
    assert spec.undo is None
    assert spec.target_param is None
    (limit,) = spec.params
    assert limit.name == "limit"
    assert limit.type is ParamType.INTEGER
    assert limit.required is False
    assert (limit.min_value, limit.max_value) == (1, 1000)
    with pytest.raises(ValueError, match="already registered"):
        register_network_tools(registry, EXPORT)
    assert registry.specs() == (spec,)


def test_registration_rejects_untrusted_wiring(tmp_path: Path) -> None:
    with pytest.raises(TypeError):
        register_network_tools(object(), EXPORT)  # type: ignore[arg-type]
    case = CaseFile.create(tmp_path / "case.jsonl", "network")
    registry = ToolRegistry(case_file=case, controller=AutonomyController(), scope=Scope.of())
    with pytest.raises(TypeError):
        register_network_tools(registry, str(EXPORT))  # type: ignore[arg-type]
    assert registry.specs() == ()
    assert case.verify() == 1


def test_read_export_through_policy_and_record_only_references_and_counts(tmp_path: Path) -> None:
    before = EXPORT.read_bytes()
    case, registry = _setup(tmp_path)
    outcome = registry.call(TOOL, {})
    assert outcome.status is CallStatus.OK
    refs = [event["event_ref"] for event in outcome.data["events"]]
    assert len(set(refs)) == 2
    assert all(re.fullmatch(r"evt:[0-9a-f]{16}", ref) for ref in refs)
    assert outcome.data == {
        "events": [
            {
                "event_ref": refs[0],
                "timestamp": "2026-01-01T00:00:00.123456+00:00",
                "orig_ip": "192.0.2.1",
                "orig_port": 49152,
                "resp_ip": "198.51.100.2",
                "resp_port": 443,
                "proto": "tcp",
            },
            {
                "event_ref": refs[1],
                "timestamp": "2026-01-01T00:00:01+00:00",
                "orig_ip": "2001:db8::1",
                "orig_port": 65535,
                "resp_ip": "2001:db8::2",
                "resp_port": 53,
                "proto": "udp",
            },
        ],
        "total_count": 2,
        "truncated": False,
    }
    opened, call, result = case.entries()
    assert [opened.kind, call.kind, result.kind] == ["case_opened", "tool_call", "tool_result"]
    assert call.data["decision"] == "allow"
    assert call.data["arguments"] == {}
    assert result.data["call"] == call.hash
    assert result.data["record"] == {
        "event_refs": tuple(refs),
        "returned_count": 2,
        "total_count": 2,
    }
    assert case.verify(expected_head=outcome.entry_hash) == 3
    limited = registry.call(TOOL, {"limit": 1})
    assert limited.status is CallStatus.OK
    assert limited.data == {
        "events": outcome.data["events"][:1],
        "total_count": 2,
        "truncated": True,
    }
    assert list(case.entries())[-1].data["record"] == {
        "event_refs": (refs[0],),
        "returned_count": 1,
        "total_count": 2,
    }
    assert EXPORT.read_bytes() == before
    assert b"CSynthetic" not in case.path.read_bytes()
    assert str(EXPORT) not in case.path.read_text()


def test_reject_arguments_and_honour_stop_switch_before_file_access(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    opened = []
    original = os.open

    def track_open(path: str, flags: int, *args: Any, **kwargs: Any) -> int:
        if path == str(EXPORT):
            last = list(case.entries())[-1]
            opened.append((last.kind, last.data["decision"], flags & os.O_ACCMODE))
        return original(path, flags, *args, **kwargs)

    monkeypatch.setattr(os, "open", track_open)
    controller = AutonomyController()
    case, registry = _setup(tmp_path, controller=controller)
    assert opened == []
    for arguments in (
        {"path": MARKER},
        {"host": MARKER},
        {"query": MARKER},
        {"raw": True},
        {"limit": True},
        {"limit": 0},
        {"limit": 1001},
        {"limit": "1"},
    ):
        outcome = registry.call(TOOL, arguments)
        assert outcome.status is CallStatus.REJECTED
        assert outcome.data is None
        assert list(case.entries())[-1].kind == "tool_call_rejected"
        assert MARKER not in repr(outcome)
    assert MARKER.encode() not in case.path.read_bytes()
    assert opened == []

    assert registry.call(TOOL, {}).status is CallStatus.OK
    assert opened == [("tool_call", "allow", os.O_RDONLY)]
    controller.halt("test")
    denied = registry.call(TOOL, {})
    assert denied.status is CallStatus.DENIED
    assert denied.data is None
    assert list(case.entries())[-1].data["decision"] == "deny"
    assert opened == [("tool_call", "allow", os.O_RDONLY)]


def _assert_export_error(tmp_path: Path, export: Path) -> None:
    case, registry = _setup(tmp_path, export)
    outcome = registry.call(TOOL, {"limit": 1})
    assert outcome.status is CallStatus.ERROR
    assert outcome.data is None
    assert MARKER not in repr(outcome)
    assert MARKER.encode() not in case.path.read_bytes()
    _, call, result = case.entries()
    assert result.kind == "tool_result"
    assert result.data["call"] == call.hash
    assert result.data["status"] == "error"
    assert "record" not in result.data
    assert case.verify(expected_head=outcome.entry_hash) == 3


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("note", MARKER),
        ("uid", ""),
        ("uid", "A" * 33),
        ("uid", MARKER + "\n"),
        ("uid", {"text": MARKER}),
        ("id.orig_h", MARKER),
        ("id.orig_h", 1),
        ("id.orig_h", "2001:db8::1"),
        ("id.resp_h", "192.0.2.999"),
        ("id.orig_p", -1),
        ("id.orig_p", False),
        ("id.resp_p", 65536),
        ("id.resp_p", 80.0),
        ("id.resp_p", "80"),
        ("proto", "TCP"),
        ("proto", [MARKER]),
        ("ts", -1),
        ("ts", True),
        ("ts", "1767225600"),
        ("ts", None),
        ("ts", 253402300800),
    ],
)
def test_invalid_fields_after_limit_fail_the_whole_call(
    tmp_path: Path, field: str, value: object
) -> None:
    export = tmp_path / f"{MARKER}.jsonl"
    row = {**json.loads(ROW), field: value}
    export.write_bytes(ROW + b"\n" + json.dumps(row).encode())
    _assert_export_error(tmp_path, export)


def test_ipv6_zone_cannot_carry_free_text(tmp_path: Path) -> None:
    export = tmp_path / "scoped.jsonl"
    export.write_bytes(
        EXPORT.read_bytes().replace(b"2001:db8::2", b"2001:db8::2%" + MARKER.encode())
    )
    _assert_export_error(tmp_path, export)


@pytest.mark.parametrize(
    "line",
    [
        b"",
        b"[]",
        b"null",
        b"{}",
        b"\xff",
        b"[" * 512 + b"]" * 512,
        ROW[:-1],
        ROW + ROW,
        ROW.replace(b',"proto":"tcp"', b""),
        b'{"uid":"UntrustedMarker42",' + ROW[1:],
        ROW.replace(b"1767225600.123456", b"0.0000001"),
        ROW.replace(b"1767225600.123456", b"1e20"),
        ROW.replace(b"1767225600.123456", b"NaN"),
        ROW.replace(b"1767225600.123456", b"Infinity"),
        ROW.decode().encode("utf-16"),
        ROW.ljust(1025),
    ],
)
def test_bad_json_lines_never_return_a_partial_result(tmp_path: Path, line: bytes) -> None:
    export = tmp_path / f"{MARKER}.jsonl"
    export.write_bytes(ROW + b"\n" + line + b"\n")
    _assert_export_error(tmp_path, export)


@pytest.mark.parametrize("kind", ["missing", "directory", "symlink", "fifo"])
def test_reject_non_files_before_open(
    tmp_path: Path, kind: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    export = tmp_path / MARKER
    if kind == "directory":
        export.mkdir()
    elif kind == "symlink":
        export.symlink_to(EXPORT)
    elif kind == "fifo":
        os.mkfifo(export)
    original = os.open
    opened = []

    def track_open(path: str, flags: int, *args: Any, **kwargs: Any) -> int:
        if path == str(export):
            opened.append(path)
            raise AssertionError("unexpected file open")
        return original(path, flags, *args, **kwargs)

    monkeypatch.setattr(os, "open", track_open)
    _assert_export_error(tmp_path, export)
    assert opened == []


def test_reject_a_different_file_opened_after_the_path_check(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    export = tmp_path / "original.jsonl"
    replacement = tmp_path / "replacement.jsonl"
    export.write_bytes(ROW)
    replacement.write_bytes(ROW.replace(b"49152", b"49153"))
    original = os.open

    def swap_export(path: str, flags: int, *args: Any, **kwargs: Any) -> int:
        if path == str(export):
            path = str(replacement)
        return original(path, flags, *args, **kwargs)

    monkeypatch.setattr(os, "open", swap_export)
    _assert_export_error(tmp_path, export)


def test_reject_an_export_that_grows_during_read(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    export = tmp_path / "growing.jsonl"
    export.write_bytes(ROW)
    before = export.stat()
    original = os.fstat

    def grow_export(fd: int) -> os.stat_result:
        info = original(fd)
        if os.path.samestat(info, before):
            export.write_bytes(ROW + b"\n")
        return info

    monkeypatch.setattr(os, "fstat", grow_export)
    _assert_export_error(tmp_path, export)


def test_input_budgets_are_independent_of_result_limit(tmp_path: Path) -> None:
    export = tmp_path / "input.jsonl"
    block = (ROW.ljust(1023) + b"\n") * 256
    assert len(block) == 256 * 1024
    export.write_bytes(block)
    case, registry = _setup(tmp_path, export)
    default = registry.call(TOOL, {})
    assert default.status is CallStatus.OK
    assert default.data["total_count"] == 256
    assert len(default.data["events"]) == 100
    assert default.data["truncated"] is True
    for content in (b" " + block, (ROW + b"\n") * 1001):
        export.write_bytes(content)
        outcome = registry.call(TOOL, {"limit": 1})
        assert outcome.status is CallStatus.ERROR
        assert outcome.data is None

    export.write_bytes((ROW + b"\n") * 1000)
    maximum = registry.call(TOOL, {"limit": 1000})
    assert maximum.status is CallStatus.OK
    assert maximum.data["total_count"] == 1000
    assert maximum.data["truncated"] is False
    refs = [event["event_ref"] for event in maximum.data["events"]]
    assert len(set(refs)) == 1000
    assert list(case.entries())[-1].data["record"]["event_refs"] == tuple(refs)
    assert case.verify(expected_head=maximum.entry_hash) == 9


def test_boundary_values_and_empty_input(tmp_path: Path) -> None:
    export = tmp_path / "input.jsonl"
    export.write_bytes(b"")
    _, registry = _setup(tmp_path, export)
    empty = registry.call(TOOL, {})
    assert empty.status is CallStatus.OK
    assert empty.data == {"events": [], "total_count": 0, "truncated": False}

    first = ROW.replace(b"1767225600.123456", b"0").replace(b"49152", b"0")
    last = ROW.replace(b"1767225600.123456", b"253402300799.999999")
    export.write_bytes(first + b"\r\n" + last.ljust(1024))
    outcome = registry.call(TOOL, {})
    assert outcome.status is CallStatus.OK
    start, end = outcome.data["events"]
    assert start["orig_port"] == 0
    assert start["timestamp"] == "1970-01-01T00:00:00+00:00"
    assert end["timestamp"] == "9999-12-31T23:59:59.999999+00:00"
