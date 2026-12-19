"""The case file is append-only and hash-chained (docs/ARCHITECTURE.md, D9)."""

from __future__ import annotations

import hashlib
import json
import math
from datetime import UTC, datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest

from gal3br3ak.core.casefile import (
    GENESIS_PREV,
    MAX_ENTRY_BYTES,
    MAX_STRING_LENGTH,
    CaseFile,
    Entry,
    TamperError,
)


def _canonical(value: object) -> bytes:
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")


def _lines(path: Path) -> list[str]:
    return path.read_text(encoding="utf-8").splitlines()


def _write_lines(path: Path, lines: list[str]) -> None:
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def _rehash(record: dict[str, Any]) -> dict[str, Any]:
    payload = {key: value for key, value in record.items() if key != "hash"}
    record["hash"] = hashlib.sha256(_canonical(payload)).hexdigest()
    return record


def _fixed_clock(moment: datetime) -> Any:
    return lambda: moment


def test_create_writes_one_genesis_line(tmp_path: Path) -> None:
    path = tmp_path / "case.jsonl"
    moment = datetime(2026, 12, 4, 10, 15, 30, 123456, tzinfo=UTC)
    case_file = CaseFile.create(path, "case-1", clock=_fixed_clock(moment))

    raw = path.read_bytes()
    assert raw.endswith(b"\n")
    lines = _lines(path)
    assert len(lines) == 1
    record = json.loads(lines[0])
    assert record["seq"] == 0
    assert record["ts"] == "2026-12-04T10:15:30.123456Z"
    assert record["case_id"] == "case-1"
    assert record["kind"] == "case_opened"
    assert record["data"] == {}
    assert record["prev"] == GENESIS_PREV
    claimed = record["hash"]
    del record["hash"]
    assert claimed == hashlib.sha256(_canonical(record)).hexdigest()
    assert case_file.head == claimed
    assert len(case_file) == 1


def test_create_refuses_existing_path(tmp_path: Path) -> None:
    path = tmp_path / "case.jsonl"
    CaseFile.create(path, "case-1")
    with pytest.raises(FileExistsError):
        CaseFile.create(path, "case-2")


def test_create_rejects_bad_case_ids(tmp_path: Path) -> None:
    for index, case_id in enumerate(("", "a" * 129, "has space", "has/slash")):
        path = tmp_path / f"bad-{index}.jsonl"
        with pytest.raises(ValueError):
            CaseFile.create(path, case_id)
        assert not path.exists()


def test_append_links_to_previous_hash(tmp_path: Path) -> None:
    path = tmp_path / "case.jsonl"
    case_file = CaseFile.create(path, "case-1")
    genesis = next(case_file.entries())
    entry = case_file.append("query", {"target": "WS-12"})
    assert isinstance(entry, Entry)
    assert entry.seq == 1
    assert entry.prev == genesis.hash
    assert case_file.head == entry.hash


def test_entries_read_back_appended_entries_in_order(tmp_path: Path) -> None:
    path = tmp_path / "case.jsonl"
    case_file = CaseFile.create(path, "case-1")
    first = case_file.append("query", {"target": "WS-12", "count": 2})
    second = case_file.append("finding", {"refs": [first.hash], "note": "clean"})

    entries = list(case_file.entries())
    assert [entry.seq for entry in entries] == [0, 1, 2]
    assert entries[1] == first
    assert entries[2] == second


def test_hash_matches_independent_canonical_json(tmp_path: Path) -> None:
    path = tmp_path / "case.jsonl"
    case_file = CaseFile.create(path, "case-1")
    case_file.append("query", {"values": [1, 2.5, True, None, "text"], "ok": False})

    record = json.loads(_lines(path)[-1])
    claimed = record["hash"]
    del record["hash"]
    expected = hashlib.sha256(_canonical(record)).hexdigest()
    assert claimed == expected


def test_open_returns_same_case_id_head_and_length(tmp_path: Path) -> None:
    path = tmp_path / "case.jsonl"
    case_file = CaseFile.create(path, "case-1")
    case_file.append("query", {"a": 1})
    case_file.append("finding", {"b": 2})

    opened = CaseFile.open(path)
    assert opened.case_id == case_file.case_id
    assert opened.head == case_file.head
    assert len(opened) == len(case_file) == 3


def test_editing_middle_data_is_detected(tmp_path: Path) -> None:
    path = tmp_path / "case.jsonl"
    case_file = CaseFile.create(path, "case-1")
    case_file.append("query", {"value": "original"})
    case_file.append("finding", {"value": "tail"})

    lines = _lines(path)
    changed = json.loads(lines[1])
    changed["data"]["value"] = "changed"
    lines[1] = _canonical(changed).decode("utf-8")
    _write_lines(path, lines)

    with pytest.raises(TamperError) as caught:
        CaseFile.open(path)
    assert caught.value.seq == 1


def test_editing_and_rehashing_middle_is_detected_at_next_seq(tmp_path: Path) -> None:
    path = tmp_path / "case.jsonl"
    case_file = CaseFile.create(path, "case-1")
    case_file.append("query", {"value": "original"})
    case_file.append("finding", {"value": "tail"})

    lines = _lines(path)
    changed = json.loads(lines[1])
    changed["data"]["value"] = "changed"
    _rehash(changed)
    lines[1] = json.dumps(changed)
    _write_lines(path, lines)

    with pytest.raises(TamperError) as caught:
        CaseFile.open(path)
    assert caught.value.seq == 2


def test_deleting_middle_line_is_detected(tmp_path: Path) -> None:
    path = tmp_path / "case.jsonl"
    case_file = CaseFile.create(path, "case-1")
    case_file.append("query", {"a": 1})
    case_file.append("finding", {"b": 2})

    lines = _lines(path)
    del lines[1]
    _write_lines(path, lines)

    with pytest.raises(TamperError) as caught:
        CaseFile.open(path)
    assert caught.value.seq == 1


def test_swapping_two_lines_is_detected(tmp_path: Path) -> None:
    path = tmp_path / "case.jsonl"
    case_file = CaseFile.create(path, "case-1")
    case_file.append("query", {"a": 1})
    case_file.append("finding", {"b": 2})

    lines = _lines(path)
    lines[1], lines[2] = lines[2], lines[1]
    _write_lines(path, lines)

    with pytest.raises(TamperError) as caught:
        CaseFile.open(path)
    assert caught.value.seq == 1


def test_removed_tail_needs_expected_head(tmp_path: Path) -> None:
    path = tmp_path / "case.jsonl"
    case_file = CaseFile.create(path, "case-1")
    case_file.append("query", {"a": 1})
    old_head = case_file.head

    lines = _lines(path)
    _write_lines(path, lines[:-1])

    opened = CaseFile.open(path)
    assert len(opened) == 1
    with pytest.raises(TamperError):
        opened.verify(expected_head=old_head)


def test_half_written_final_line_is_detected(tmp_path: Path) -> None:
    path = tmp_path / "case.jsonl"
    case_file = CaseFile.create(path, "case-1")
    case_file.append("query", {"a": 1})
    path.write_bytes(path.read_bytes() + b'{"seq":2')

    with pytest.raises(TamperError) as caught:
        CaseFile.open(path)
    assert caught.value.reason == "truncated final line"


def test_blank_line_in_middle_is_detected(tmp_path: Path) -> None:
    path = tmp_path / "case.jsonl"
    case_file = CaseFile.create(path, "case-1")
    case_file.append("query", {"a": 1})
    case_file.append("finding", {"b": 2})

    lines = _lines(path)
    lines.insert(1, "")
    _write_lines(path, lines)

    with pytest.raises(TamperError) as caught:
        CaseFile.open(path)
    assert caught.value.seq == 1


def test_append_rejects_bad_kinds(tmp_path: Path) -> None:
    path = tmp_path / "case.jsonl"
    case_file = CaseFile.create(path, "case-1")
    for kind in ("", "Bad", "has space", "a" * 65):
        with pytest.raises(ValueError):
            case_file.append(kind, {})


def test_append_rejects_non_mapping_data_and_non_str_keys(tmp_path: Path) -> None:
    path = tmp_path / "case.jsonl"
    case_file = CaseFile.create(path, "case-1")
    bad_data = (
        [],
        "text",
        None,
        7,
        {1: "value"},
        {"outer": {2: "value"}},
        {"outer": [{"inner": {3: "value"}}]},
    )
    for data in bad_data:
        with pytest.raises(TypeError):
            case_file.append("query", data)  # type: ignore[arg-type]


def test_append_rejects_nan_and_infinity(tmp_path: Path) -> None:
    path = tmp_path / "case.jsonl"
    case_file = CaseFile.create(path, "case-1")
    for value in (math.nan, math.inf, -math.inf):
        with pytest.raises(ValueError):
            case_file.append("query", {"value": value})
        with pytest.raises(ValueError):
            case_file.append("query", {"nested": [value]})


def test_append_rejects_strings_over_limit_in_values_and_keys(tmp_path: Path) -> None:
    path = tmp_path / "case.jsonl"
    case_file = CaseFile.create(path, "case-1")
    long_string = "x" * (MAX_STRING_LENGTH + 1)
    with pytest.raises(ValueError, match="reference"):
        case_file.append("query", {"items": [long_string]})
    with pytest.raises(ValueError, match="reference"):
        case_file.append("query", {long_string: "value"})
    with pytest.raises(ValueError, match="reference"):
        case_file.append("query", {"nested": {long_string: "value"}})


def test_append_rejects_entry_over_max_bytes(tmp_path: Path) -> None:
    path = tmp_path / "case.jsonl"
    case_file = CaseFile.create(path, "case-1")
    assert MAX_ENTRY_BYTES == 65536
    data = {"items": ["x" * MAX_STRING_LENGTH for _ in range(80)]}
    with pytest.raises(ValueError):
        case_file.append("query", data)


def test_failed_append_leaves_file_unchanged(tmp_path: Path) -> None:
    path = tmp_path / "case.jsonl"
    case_file = CaseFile.create(path, "case-1")
    case_file.append("query", {"ok": True})
    before = path.read_bytes()

    with pytest.raises(ValueError):
        case_file.append("Bad", {})
    assert path.read_bytes() == before

    with pytest.raises(TypeError):
        case_file.append("query", [])  # type: ignore[arg-type]
    assert path.read_bytes() == before

    with pytest.raises(ValueError):
        case_file.append("query", {"value": math.nan})
    assert path.read_bytes() == before

    with pytest.raises(ValueError):
        case_file.append("query", {"items": ["x" * (MAX_STRING_LENGTH + 1)]})
    assert path.read_bytes() == before


def test_stale_second_writer_is_rejected(tmp_path: Path) -> None:
    path = tmp_path / "case.jsonl"
    CaseFile.create(path, "case-1")
    first = CaseFile.open(path)
    second = CaseFile.open(path)
    appended = first.append("query", {"writer": "first"})

    with pytest.raises(TamperError):
        second.append("query", {"writer": "second"})

    assert second.head != appended.hash
    assert len(_lines(path)) == 2


def test_entry_data_is_deeply_read_only(tmp_path: Path) -> None:
    path = tmp_path / "case.jsonl"
    case_file = CaseFile.create(path, "case-1")
    entry = case_file.append(
        "query",
        {"top": 1, "nested": {"inner": 2}, "items": [1, {"deep": 3}, [4]]},
    )

    with pytest.raises(TypeError):
        entry.data["top"] = 99  # type: ignore[index]
    with pytest.raises(TypeError):
        entry.data["nested"]["inner"] = 99  # type: ignore[index]
    with pytest.raises(TypeError):
        entry.data["items"][0] = 99  # type: ignore[index]

    assert isinstance(entry.data["items"], tuple)
    assert isinstance(entry.data["items"][2], tuple)
    assert entry.data["items"][1]["deep"] == 3
    assert list(case_file.entries())[-1] == entry


def test_clock_must_be_aware_and_is_stored_in_utc(tmp_path: Path) -> None:
    def naive_clock() -> datetime:
        return datetime(2026, 12, 4, 10, 15, 30, 123456)

    naive_path = tmp_path / "naive.jsonl"
    with pytest.raises(ValueError):
        CaseFile.create(naive_path, "case-1", clock=naive_clock)
    assert not naive_path.exists()

    moment = datetime(
        2026,
        12,
        4,
        12,
        15,
        30,
        123456,
        tzinfo=timezone(timedelta(hours=2)),
    )
    path = tmp_path / "case.jsonl"
    case_file = CaseFile.create(path, "case-1", clock=_fixed_clock(moment))
    assert next(case_file.entries()).ts == "2026-12-04T10:15:30.123456Z"
    assert case_file.append("query", {}).ts == "2026-12-04T10:15:30.123456Z"

    before = path.read_bytes()
    stale = CaseFile.open(path, clock=naive_clock)
    with pytest.raises(ValueError):
        stale.append("query", {})
    assert path.read_bytes() == before


def test_non_ascii_text_round_trips(tmp_path: Path) -> None:
    path = tmp_path / "case.jsonl"
    text = "naive cafe: naive cafe, Japanese: \u65e5\u672c, rocket: \U0001f680"
    case_file = CaseFile.create(path, "case-1")
    case_file.append("query", {"text": text, "nested": ["\u00e6\u00f8\u00e5"]})

    assert text.encode("utf-8") in path.read_bytes()
    opened = CaseFile.open(path)
    entries = list(opened.entries())
    assert entries[-1].data["text"] == text
    assert entries[-1].data["nested"][0] == "\u00e6\u00f8\u00e5"


def test_public_api_has_no_mutating_method_names() -> None:
    banned = (
        "edit",
        "update",
        "delete",
        "remove",
        "replace",
        "truncate",
        "rewrite",
        "pop",
    )
    public_names = [name for name in dir(CaseFile) if not name.startswith("_")]
    assert [name for name in public_names if any(word in name.lower() for word in banned)] == []
