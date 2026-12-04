"""Append-only, hash-chained case file. See docs/ARCHITECTURE.md and D9.

The case file is JSON Lines, UTF-8. Every line, including the last, ends with a
newline. This module supports POSIX only because append takes an fcntl.flock
lock around the read-check-write step.

Raw log text does not belong in the case file. Data strings are limited in
length so callers store a reference instead (decision D9).

What the chain proves: an edited, deleted or reordered entry, and a half-written
final line, are detected. What it cannot prove on its own: someone who can write
the file can rewrite every entry from some point onward and recompute all later
hashes, and the chain still verifies. To detect that, keep the head hash outside
the file (for example in the run record or a signed report) and pass it to
``verify(expected_head=...)``. A removed tail is caught the same way.

Each append re-reads the file under the lock, so append cost grows with the
file size. That is fine for investigation-sized files.
"""

from __future__ import annotations

import fcntl
import hashlib
import json
import math
import os
import re
from collections.abc import Callable, Iterator, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from types import MappingProxyType
from typing import Any

GENESIS_PREV: str = "0" * 64
MAX_STRING_LENGTH: int = 1024
MAX_ENTRY_BYTES: int = 65536

_ENTRY_FIELDS: frozenset[str] = frozenset({"seq", "ts", "case_id", "kind", "data", "prev", "hash"})
_CASE_ID_PATTERN = re.compile(r"[A-Za-z0-9._-]{1,128}")
_KIND_PATTERN = re.compile(r"[a-z][a-z0-9_]{0,63}")


class CaseFileError(Exception):
    """Base class for case file errors."""


class TamperError(CaseFileError):
    """The case file differs from the hash chain that it should contain."""

    reason: str
    seq: int | None

    def __init__(self, reason: str, seq: int | None = None) -> None:
        """Record the reason and the entry where the problem was found."""
        self.reason = reason
        self.seq = seq
        location = f" (seq {seq})" if seq is not None else ""
        super().__init__(f"{reason}{location}")


def _freeze(value: Any) -> Any:
    if isinstance(value, Mapping):
        return MappingProxyType({key: _freeze(item) for key, item in value.items()})
    if isinstance(value, (list, tuple)):
        return tuple(_freeze(item) for item in value)
    return value


@dataclass(frozen=True)
class Entry:
    """One immutable entry in the case file."""

    seq: int
    ts: str
    case_id: str
    kind: str
    data: Mapping[str, Any]
    prev: str
    hash: str

    def __post_init__(self) -> None:
        """Replace data with a deep read-only copy."""
        if not isinstance(self.data, Mapping):
            raise TypeError("entry data must be a mapping")
        object.__setattr__(self, "data", _freeze(self.data))


def _utc_now() -> datetime:
    return datetime.now(UTC)


def _timestamp(clock: Callable[[], datetime]) -> str:
    moment = clock()
    if not isinstance(moment, datetime):
        raise TypeError("clock must return a datetime")
    if moment.tzinfo is None or moment.utcoffset() is None:
        raise ValueError("clock must return an aware datetime")
    moment = moment.astimezone(UTC)
    return moment.strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _canonical_json(value: object) -> bytes:
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")


def _compute_hash(payload: Mapping[str, Any]) -> str:
    return hashlib.sha256(_canonical_json(payload)).hexdigest()


def _recomputed_hash(record: Mapping[str, Any], index: int) -> str:
    payload = {key: value for key, value in record.items() if key != "hash"}
    try:
        return _compute_hash(payload)
    except (TypeError, ValueError) as exc:
        raise TamperError("entry cannot be hashed", index) from exc


def _check_string(value: str) -> str:
    if len(value) > MAX_STRING_LENGTH:
        raise ValueError(
            f"case file strings are limited to {MAX_STRING_LENGTH} characters; "
            "store a reference instead"
        )
    return value


def _normalise_mapping(value: Mapping[Any, Any], active: set[int]) -> dict[str, Any]:
    identity = id(value)
    if identity in active:
        raise ValueError("case file data cannot contain a cycle")
    active.add(identity)
    try:
        result: dict[str, Any] = {}
        for key, item in value.items():
            if not isinstance(key, str):
                raise TypeError("case file data keys must be strings")
            result[_check_string(key)] = _normalise(item, active)
        return result
    finally:
        active.remove(identity)


def _normalise_list(value: list[Any], active: set[int]) -> list[Any]:
    identity = id(value)
    if identity in active:
        raise ValueError("case file data cannot contain a cycle")
    active.add(identity)
    try:
        return [_normalise(item, active) for item in value]
    finally:
        active.remove(identity)


def _normalise(value: object, active: set[int]) -> Any:
    if isinstance(value, str):
        return _check_string(value)
    if value is None or isinstance(value, (bool, int)):
        return value
    if isinstance(value, float):
        if not math.isfinite(value):
            raise ValueError("case file data cannot contain NaN or infinity")
        return value
    if isinstance(value, Mapping):
        return _normalise_mapping(value, active)
    if isinstance(value, list):
        return _normalise_list(value, active)
    raise TypeError(f"unsupported case file value: {type(value).__name__}")


def _copy_data(data: object) -> dict[str, Any]:
    if not isinstance(data, Mapping):
        raise TypeError("case file data must be a mapping")
    return _normalise_mapping(data, set())


def _new_entry(
    *,
    seq: int,
    ts: str,
    case_id: str,
    kind: str,
    data: Mapping[str, Any],
    prev: str,
) -> tuple[Entry, bytes]:
    payload: dict[str, Any] = {
        "seq": seq,
        "ts": ts,
        "case_id": case_id,
        "kind": kind,
        "data": data,
        "prev": prev,
    }
    digest = _compute_hash(payload)
    complete = {**payload, "hash": digest}
    line = _canonical_json(complete)
    if len(line) > MAX_ENTRY_BYTES:
        raise ValueError(
            f"case file entry exceeds {MAX_ENTRY_BYTES} bytes; store a reference instead"
        )
    entry = Entry(
        seq=seq,
        ts=ts,
        case_id=case_id,
        kind=kind,
        data=data,
        prev=prev,
        hash=digest,
    )
    return entry, line


def _reject_constant(value: str) -> None:
    raise ValueError(f"invalid JSON constant: {value}")


def _pairs_to_dict(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON key: {key}")
        result[key] = value
    return result


def _parse_line(line: bytes, index: int) -> dict[str, Any]:
    if not line:
        raise TamperError("empty line", index)
    try:
        text = line.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise TamperError("line is not valid UTF-8", index) from exc
    try:
        record = json.loads(
            text,
            object_pairs_hook=_pairs_to_dict,
            parse_constant=_reject_constant,
        )
    except ValueError as exc:
        raise TamperError("line is not valid JSON", index) from exc
    if not isinstance(record, dict):
        raise TamperError("entry is not a JSON object", index)
    if set(record) != _ENTRY_FIELDS:
        raise TamperError("entry does not have exactly the seven fields", index)
    seq = record["seq"]
    if isinstance(seq, bool) or not isinstance(seq, int):
        raise TamperError("seq is not an integer", index)
    for field in ("ts", "case_id", "kind", "prev", "hash"):
        if not isinstance(record[field], str):
            raise TamperError(f"{field} is not a string", index)
    if not isinstance(record["data"], dict):
        raise TamperError("data is not a JSON object", index)
    return record


@dataclass(frozen=True, slots=True)
class _Scan:
    entries: tuple[Entry, ...]
    case_id: str
    head: str


def _scan(raw: bytes, expected_head: str | None = None) -> _Scan:
    if not raw.endswith(b"\n"):
        seq = raw.count(b"\n") if raw else None
        raise TamperError("truncated final line", seq)
    lines = raw.split(b"\n")[:-1]
    entries: list[Entry] = []
    previous_hash = GENESIS_PREV
    case_id: str | None = None
    for index, line in enumerate(lines):
        record = _parse_line(line, index)
        if record["seq"] != index:
            raise TamperError("seq does not match the line number", index)
        if index == 0:
            case_id = record["case_id"]
            if record["kind"] != "case_opened":
                raise TamperError("entry 0 kind is not case_opened", 0)
            if record["prev"] != GENESIS_PREV:
                raise TamperError("entry 0 prev is not genesis", 0)
            if record["data"] != {}:
                raise TamperError("entry 0 data is not empty", 0)
        else:
            if record["case_id"] != case_id:
                raise TamperError("case_id does not match entry 0", index)
            if record["prev"] != previous_hash:
                raise TamperError("prev does not match the previous hash", index)
        if record["hash"] != _recomputed_hash(record, index):
            raise TamperError("hash does not match the entry", index)
        entries.append(
            Entry(
                seq=record["seq"],
                ts=record["ts"],
                case_id=record["case_id"],
                kind=record["kind"],
                data=record["data"],
                prev=record["prev"],
                hash=record["hash"],
            )
        )
        previous_hash = record["hash"]
    if not entries or case_id is None:
        raise TamperError("case file is empty", None)
    head = entries[-1].hash
    if expected_head is not None and expected_head != head:
        raise TamperError("last hash does not match the expected head", None)
    return _Scan(tuple(entries), case_id, head)


class CaseFile:
    """One append-only case file. Use create() or open() to get an instance."""

    def __init__(
        self,
        path: Path,
        case_id: str,
        head: str,
        count: int,
        clock: Callable[[], datetime],
    ) -> None:
        """Initialise a handle from an already verified position."""
        self._path = Path(path)
        self._case_id = case_id
        self._head = head
        self._count = count
        self._clock = clock

    @property
    def path(self) -> Path:
        """Filesystem path of the case file."""
        return self._path

    @property
    def case_id(self) -> str:
        """Identifier stored in every entry."""
        return self._case_id

    @property
    def head(self) -> str:
        """Hash of the last entry seen by this handle."""
        return self._head

    @classmethod
    def create(
        cls,
        path: Path,
        case_id: str,
        *,
        clock: Callable[[], datetime] | None = None,
    ) -> CaseFile:
        """Create a new case file and write entry 0."""
        if not isinstance(case_id, str) or _CASE_ID_PATTERN.fullmatch(case_id) is None:
            raise ValueError("case_id must match [A-Za-z0-9._-]{1,128}")
        effective_clock = _utc_now if clock is None else clock
        entry, line = _new_entry(
            seq=0,
            ts=_timestamp(effective_clock),
            case_id=case_id,
            kind="case_opened",
            data={},
            prev=GENESIS_PREV,
        )
        target = Path(path)
        with target.open("xb") as handle:
            handle.write(line + b"\n")
            handle.flush()
            os.fsync(handle.fileno())
        return cls(target, case_id, entry.hash, 1, effective_clock)

    @classmethod
    def open(
        cls,
        path: Path,
        *,
        clock: Callable[[], datetime] | None = None,
    ) -> CaseFile:
        """Open a case file and verify its full hash chain."""
        target = Path(path)
        scan = _scan(target.read_bytes())
        effective_clock = _utc_now if clock is None else clock
        return cls(target, scan.case_id, scan.head, len(scan.entries), effective_clock)

    def append(self, kind: str, data: Mapping[str, Any]) -> Entry:
        """Append one entry after checking the on-disk head under a lock."""
        if not isinstance(kind, str) or _KIND_PATTERN.fullmatch(kind) is None:
            raise ValueError("kind must match ^[a-z][a-z0-9_]{0,63}$")
        copied = _copy_data(data)
        entry, line = _new_entry(
            seq=self._count,
            ts=_timestamp(self._clock),
            case_id=self._case_id,
            kind=kind,
            data=copied,
            prev=self._head,
        )
        with self._path.open("r+b") as handle:
            fcntl.flock(handle.fileno(), fcntl.LOCK_EX)
            try:
                raw = handle.read()
                if not raw.endswith(b"\n"):
                    seq = raw.count(b"\n") if raw else None
                    raise TamperError("truncated final line", seq)
                lines = raw.split(b"\n")[:-1]
                if not lines:
                    raise TamperError("case file is empty", None)
                last_index = len(lines) - 1
                last = _parse_line(lines[-1], last_index)
                if last["seq"] != last_index:
                    raise TamperError("seq does not match the line number", last_index)
                if last["hash"] != _recomputed_hash(last, last_index):
                    raise TamperError("hash does not match the entry", last_index)
                if last["hash"] != self._head:
                    raise TamperError(
                        "case file head changed by another writer or an edit",
                        last_index,
                    )
                handle.seek(0, os.SEEK_END)
                handle.write(line + b"\n")
                handle.flush()
                os.fsync(handle.fileno())
            finally:
                fcntl.flock(handle.fileno(), fcntl.LOCK_UN)
        self._head = entry.hash
        self._count = entry.seq + 1
        return entry

    def entries(self) -> Iterator[Entry]:
        """Read and verify the file from disk, then return its entries."""
        scan = _scan(self._path.read_bytes())
        return iter(scan.entries)

    def verify(self, expected_head: str | None = None) -> int:
        """Verify the file from disk and return its entry count."""
        scan = _scan(self._path.read_bytes(), expected_head)
        return len(scan.entries)

    def __len__(self) -> int:
        """Number of entries known to this handle."""
        return self._count
