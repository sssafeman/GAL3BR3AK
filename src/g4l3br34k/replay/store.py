"""Replay store for normalised Windows events, with coverage reporting.

The ``fields`` values stored here are untrusted, attacker-controlled text. This
module keeps them as data and never interprets them. Rule R6 leaves the decision
on how to expose them to the agent-facing layer.
"""

from __future__ import annotations

import hashlib
import json
import math
import re
import sqlite3
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from itertools import pairwise
from pathlib import Path
from types import MappingProxyType, TracebackType
from typing import Any, Literal

FieldValue = str | int | float | bool | None

_REQUIRED_KEYS: tuple[str, ...] = (
    "timestamp",
    "host",
    "channel",
    "provider",
    "event_id",
    "record_id",
    "source",
    "fields",
)

_FIELD_NAME_RE = re.compile(r"[A-Za-z0-9_]{1,64}")

_EPOCH = datetime(1970, 1, 1, tzinfo=UTC)

_INVALID_TIMESTAMP_US = "stored timestamp_us must be an exact integer"

_SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
    event_ref TEXT PRIMARY KEY,
    timestamp_us INTEGER NOT NULL,
    host TEXT NOT NULL,
    channel TEXT NOT NULL,
    provider TEXT NOT NULL,
    event_id INTEGER NOT NULL,
    record_id INTEGER NOT NULL,
    source TEXT NOT NULL,
    fields_json TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_events_host_channel_time
    ON events (host, channel, timestamp_us);
CREATE INDEX IF NOT EXISTS idx_events_time
    ON events (timestamp_us, record_id);
"""


@dataclass(frozen=True)
class Event:
    """One normalised event read from the replay store.

    ``fields`` is a read-only mapping so callers cannot change stored data. The
    values are untrusted data, never instructions.
    """

    event_ref: str
    timestamp: datetime
    host: str
    channel: str
    provider: str
    event_id: int
    record_id: int
    source: str
    fields: Mapping[str, FieldValue]

    def __post_init__(self) -> None:
        """Copy the fields into a read-only mapping."""
        object.__setattr__(self, "fields", MappingProxyType(dict(self.fields)))


@dataclass(frozen=True)
class Gap:
    """An interval inside a requested window where no events were recorded."""

    start: datetime
    end: datetime


@dataclass(frozen=True)
class Coverage:
    """What the replay store knows about one host and channel in a window."""

    host: str
    channel: str
    start: datetime
    end: datetime
    status: Literal["covered", "partial", "none"]
    observed_start: datetime | None
    observed_end: datetime | None
    events_in_window: int
    gaps: tuple[Gap, ...]


@dataclass(frozen=True)
class QueryResult:
    """The events that matched a query, and what is known about coverage."""

    events: tuple[Event, ...]
    truncated: bool
    coverage: Coverage | None


def make_event_ref(source: str, host: str, channel: str, record_id: int) -> str:
    """Return a stable reference that contains no raw log text (decision D9)."""
    normalised_host = host.strip().lower()
    payload = f"{source}\x1f{normalised_host}\x1f{channel}\x1f{record_id}"
    digest = hashlib.sha256(payload.encode("utf-8")).hexdigest()
    return f"evt:{digest[:16]}"


def _require_text(value: Any, key: str) -> str:
    if not isinstance(value, str):
        raise ValueError(f"{key} must be a non-empty string")
    stripped = value.strip()
    if not stripped:
        raise ValueError(f"{key} must be a non-empty string")
    return stripped


def _require_int(value: Any, key: str, *, minimum: int, maximum: int | None = None) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"{key} must be an integer")
    if value < minimum:
        raise ValueError(f"{key} must be at least {minimum}")
    if maximum is not None and value > maximum:
        raise ValueError(f"{key} must be at most {maximum}")
    return value


def _parse_timestamp(value: Any) -> datetime:
    if not isinstance(value, str):
        raise ValueError("timestamp must be an ISO 8601 string")
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError as exc:
        raise ValueError("timestamp must be ISO 8601 with a UTC offset or Z") from exc
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise ValueError("timestamp must include a UTC offset or Z")
    return parsed.astimezone(UTC)


def _require_aware(value: Any, key: str) -> datetime:
    if not isinstance(value, datetime):
        raise ValueError(f"{key} must be a datetime")
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError(f"{key} must be timezone-aware")
    return value.astimezone(UTC)


def _normalise_fields(value: Any) -> dict[str, FieldValue]:
    if not isinstance(value, Mapping):
        raise ValueError("fields must be an object")
    result: dict[str, FieldValue] = {}
    for key, item in value.items():
        if not isinstance(key, str):
            raise ValueError("fields keys must be strings")
        if item is not None and not isinstance(item, (str, int, float, bool)):
            raise ValueError(f"fields[{key!r}] must be a string, number, boolean or null")
        if isinstance(item, float) and not math.isfinite(item):
            raise ValueError(f"fields[{key!r}] must be a finite number")
        result[key] = item
    return result


def _datetime_to_microseconds(value: datetime) -> int:
    delta = value.astimezone(UTC) - _EPOCH
    return (delta.days * 86_400 + delta.seconds) * 1_000_000 + delta.microseconds


def _require_timestamp_us(value: object) -> int:
    if type(value) is not int:
        raise TypeError(_INVALID_TIMESTAMP_US)
    return value


def _require_optional_timestamp_us(value: object) -> int | None:
    if value is None:
        return None
    return _require_timestamp_us(value)


def _microseconds_to_datetime(value: int) -> datetime:
    return _EPOCH + timedelta(microseconds=value)


def _timedelta_to_microseconds(value: timedelta) -> int:
    return (value.days * 86_400 + value.seconds) * 1_000_000 + value.microseconds


def _normalise_host_filter(value: Any) -> str:
    if not isinstance(value, str):
        raise ValueError("host must be a string")
    return value.strip().lower()


def _validate_field_name(value: Any) -> str:
    if not isinstance(value, str) or _FIELD_NAME_RE.fullmatch(value) is None:
        raise ValueError("field_equals keys must match ^[A-Za-z0-9_]{1,64}$")
    return value


def _validate_field_value(value: Any, key: str) -> FieldValue:
    if value is not None and not isinstance(value, (str, int, float, bool)):
        raise ValueError(f"field_equals[{key!r}] must be a string, number, boolean or null")
    if isinstance(value, float) and not math.isfinite(value):
        raise ValueError(f"field_equals[{key!r}] must be a finite number")
    return value


class ReplayStore:
    """A SQLite store of normalised Windows events with coverage reporting."""

    def __init__(self, path: str | Path = ":memory:", *, read_only: bool = False) -> None:
        """Open a store. Read-only callers need an existing replay database."""
        if type(read_only) is not bool:
            raise TypeError("read_only must be a bool")
        if read_only:
            source = Path(path).resolve(strict=True)
            if not source.is_file():
                raise ValueError("replay database must be a regular file")
            connection = sqlite3.connect(source.as_uri() + "?mode=ro", uri=True)
        else:
            connection = sqlite3.connect(str(path))
        try:
            connection.row_factory = sqlite3.Row
            if read_only:
                connection.execute("PRAGMA trusted_schema = OFF")
                connection.execute(
                    "SELECT event_ref, timestamp_us, host, channel, provider, event_id, "
                    "record_id, source, fields_json FROM events LIMIT 0"
                )
            else:
                connection.executescript(_SCHEMA)
        except sqlite3.Error:
            connection.close()
            raise
        self._connection: sqlite3.Connection | None = connection

    @property
    def _db(self) -> sqlite3.Connection:
        if self._connection is None:
            raise RuntimeError("replay store is closed")
        return self._connection

    def __enter__(self) -> ReplayStore:
        """Return this store for use in a ``with`` statement."""
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc_value: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        """Close the store when leaving a ``with`` statement."""
        self.close()

    def close(self) -> None:
        """Close the database connection. Calling it twice is safe."""
        if self._connection is not None:
            self._connection.close()
            self._connection = None

    def _normalise_event(self, raw: Mapping[str, Any]) -> Event:
        if not isinstance(raw, Mapping):
            raise ValueError("event must be a mapping")
        for key in _REQUIRED_KEYS:
            if key not in raw:
                raise ValueError(f"missing required key: {key}")

        timestamp = _parse_timestamp(raw["timestamp"])
        host = _require_text(raw["host"], "host").lower()
        channel = _require_text(raw["channel"], "channel")
        provider = _require_text(raw["provider"], "provider")
        event_id = _require_int(raw["event_id"], "event_id", minimum=0, maximum=65535)
        record_id = _require_int(raw["record_id"], "record_id", minimum=0)
        source = _require_text(raw["source"], "source")
        fields = _normalise_fields(raw["fields"])

        return Event(
            event_ref=make_event_ref(source, host, channel, record_id),
            timestamp=timestamp,
            host=host,
            channel=channel,
            provider=provider,
            event_id=event_id,
            record_id=record_id,
            source=source,
            fields=fields,
        )

    def _store_events(self, events: Sequence[Event]) -> int:
        connection = self._db
        inserted = 0
        with connection:
            for event in events:
                cursor = connection.execute(
                    """
                    INSERT INTO events (
                        event_ref, timestamp_us, host, channel, provider,
                        event_id, record_id, source, fields_json
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(event_ref) DO NOTHING
                    """,
                    (
                        event.event_ref,
                        _datetime_to_microseconds(event.timestamp),
                        event.host,
                        event.channel,
                        event.provider,
                        event.event_id,
                        event.record_id,
                        event.source,
                        json.dumps(
                            dict(event.fields),
                            ensure_ascii=False,
                            allow_nan=False,
                            separators=(",", ":"),
                        ),
                    ),
                )
                inserted += cursor.rowcount
        return inserted

    def ingest(self, events: Iterable[Mapping[str, Any]]) -> int:
        """Validate and store events, returning how many were new.

        The whole batch is one transaction. One invalid event rejects the batch.
        """
        normalised = [self._normalise_event(event) for event in events]
        return self._store_events(normalised)

    def ingest_jsonl(self, path: str | Path) -> int:
        """Store events from a JSON Lines file, all or nothing.

        Blank lines are skipped. A bad line raises ``ValueError`` with its
        1-based line number, and no event from the file is stored.
        """
        events: list[Event] = []
        try:
            with Path(path).open(encoding="utf-8") as handle:
                for line_number, line in enumerate(handle, start=1):
                    if not line.strip():
                        continue
                    try:
                        raw = json.loads(line)
                        event = self._normalise_event(raw)
                    except json.JSONDecodeError as exc:
                        raise ValueError(f"line {line_number}: invalid JSON: {exc.msg}") from exc
                    except ValueError as exc:
                        raise ValueError(f"line {line_number}: {exc}") from exc
                    events.append(event)
        except UnicodeDecodeError as exc:
            raise ValueError(f"{path} is not valid UTF-8") from exc
        return self._store_events(events)

    def query(
        self,
        *,
        host: str | None = None,
        channel: str | None = None,
        event_ids: Sequence[int] | None = None,
        start: datetime | None = None,
        end: datetime | None = None,
        field_equals: Mapping[str, FieldValue] | None = None,
        limit: int = 100,
    ) -> QueryResult:
        """Return matching events in timestamp order, plus coverage when possible.

        A field filter matches only when the JSON type and value are the same.
        Integer 1, real 1.0 and text "1" are different values.
        """
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 1000:
            raise ValueError("limit must be an integer from 1 to 1000")

        ids: tuple[int, ...] | None = None
        if event_ids is not None:
            if isinstance(event_ids, (str, bytes, bytearray)) or not isinstance(
                event_ids, Sequence
            ):
                raise ValueError("event_ids must be a sequence of 1 to 100 integers")
            if not 1 <= len(event_ids) <= 100:
                raise ValueError("event_ids must contain 1 to 100 integers")
            checked: list[int] = []
            for event_id in event_ids:
                if isinstance(event_id, bool) or not isinstance(event_id, int):
                    raise ValueError("event_ids must contain only integers")
                checked.append(event_id)
            ids = tuple(checked)

        normalised_host = None if host is None else _normalise_host_filter(host)
        if channel is not None:
            if not isinstance(channel, str):
                raise ValueError("channel must be a string")
            channel = channel.strip()

        start_utc = None if start is None else _require_aware(start, "start")
        end_utc = None if end is None else _require_aware(end, "end")
        if start_utc is not None and end_utc is not None and start_utc >= end_utc:
            raise ValueError("start must be before end")

        fields_json: str | None = None
        if field_equals is not None:
            if not isinstance(field_equals, Mapping):
                raise ValueError("field_equals must be a mapping")
            for raw_key, raw_value in field_equals.items():
                key = _validate_field_name(raw_key)
                _validate_field_value(raw_value, key)
            fields_json = json.dumps(
                dict(field_equals),
                ensure_ascii=False,
                allow_nan=False,
                separators=(",", ":"),
            )

        ids_json = None if ids is None else json.dumps(list(ids), allow_nan=False)
        start_us = None if start_utc is None else _datetime_to_microseconds(start_utc)
        end_us = None if end_utc is None else _datetime_to_microseconds(end_utc)

        statement = """
            SELECT event_ref, timestamp_us, host, channel, provider, event_id,
                   record_id, source, fields_json
            FROM events
            WHERE (? IS NULL OR host = ?)
              AND (? IS NULL OR channel = ?)
              AND (? IS NULL OR event_id IN (SELECT value FROM json_each(?)))
              AND (? IS NULL OR timestamp_us >= ?)
              AND (? IS NULL OR timestamp_us < ?)
              AND (
                  ? IS NULL
                  OR NOT EXISTS (
                      SELECT 1
                      FROM json_each(?) AS wanted
                      WHERE json_type(
                          events.fields_json, '$."' || wanted.key || '"'
                      ) IS NOT wanted.type
                         OR (
                             wanted.type NOT IN ('null', 'true', 'false')
                             AND json_extract(
                                 events.fields_json, '$."' || wanted.key || '"'
                             ) IS NOT wanted.value
                         )
                  )
              )
            ORDER BY timestamp_us, record_id
            LIMIT ?
        """
        parameters: list[Any] = [
            normalised_host,
            normalised_host,
            channel,
            channel,
            ids_json,
            ids_json,
            start_us,
            start_us,
            end_us,
            end_us,
            fields_json,
            fields_json,
            limit + 1,
        ]
        rows = self._db.execute(statement, parameters).fetchall()
        truncated = len(rows) > limit
        events = tuple(self._event_from_row(row) for row in rows[:limit])

        coverage = None
        if (
            normalised_host is not None
            and channel is not None
            and start_utc is not None
            and end_utc is not None
        ):
            coverage = self.coverage(
                host=normalised_host,
                channel=channel,
                start=start_utc,
                end=end_utc,
            )

        return QueryResult(events=events, truncated=truncated, coverage=coverage)

    def _event_from_row(self, row: sqlite3.Row) -> Event:
        timestamp_us = _require_timestamp_us(row["timestamp_us"])
        return Event(
            event_ref=row["event_ref"],
            timestamp=_microseconds_to_datetime(timestamp_us),
            host=row["host"],
            channel=row["channel"],
            provider=row["provider"],
            event_id=row["event_id"],
            record_id=row["record_id"],
            source=row["source"],
            fields=json.loads(row["fields_json"]),
        )

    def coverage(
        self,
        *,
        host: str,
        channel: str,
        start: datetime,
        end: datetime,
        gap_threshold: timedelta = timedelta(hours=1),
    ) -> Coverage:
        """Report whether the store covers a host and channel in a window."""
        normalised_host = _normalise_host_filter(host)
        if not isinstance(channel, str):
            raise ValueError("channel must be a string")
        channel = channel.strip()
        start_utc = _require_aware(start, "start")
        end_utc = _require_aware(end, "end")
        if start_utc >= end_utc:
            raise ValueError("start must be before end")
        if not isinstance(gap_threshold, timedelta):
            raise ValueError("gap_threshold must be a timedelta")

        start_us = _datetime_to_microseconds(start_utc)
        end_us = _datetime_to_microseconds(end_utc)
        threshold_us = _timedelta_to_microseconds(gap_threshold)
        if threshold_us <= 0:
            raise ValueError("gap_threshold must be positive")

        connection = self._db
        observed_row = connection.execute(
            "SELECT MIN(timestamp_us) AS first_us, MAX(timestamp_us) AS last_us "
            "FROM events WHERE host = ? AND channel = ?",
            (normalised_host, channel),
        ).fetchone()
        first_us = _require_optional_timestamp_us(observed_row["first_us"])
        last_us = _require_optional_timestamp_us(observed_row["last_us"])
        observed_start = None if first_us is None else _microseconds_to_datetime(first_us)
        observed_end = None if last_us is None else _microseconds_to_datetime(last_us)

        count_row = connection.execute(
            "SELECT COUNT(*) AS total FROM events "
            "WHERE host = ? AND channel = ? AND timestamp_us >= ? AND timestamp_us < ?",
            (normalised_host, channel, start_us, end_us),
        ).fetchone()
        events_in_window = count_row["total"]

        timestamp_rows = connection.execute(
            "SELECT timestamp_us FROM events "
            "WHERE host = ? AND channel = ? AND timestamp_us >= ? AND timestamp_us < ? "
            "ORDER BY timestamp_us",
            (normalised_host, channel, start_us, end_us),
        ).fetchall()
        timestamps = [_require_timestamp_us(row["timestamp_us"]) for row in timestamp_rows]

        gaps: list[Gap] = []
        if not timestamps:
            if end_us - start_us > threshold_us:
                gaps.append(Gap(start=start_utc, end=end_utc))
        else:
            if timestamps[0] - start_us > threshold_us:
                gaps.append(
                    Gap(
                        start=start_utc,
                        end=_microseconds_to_datetime(timestamps[0]),
                    )
                )
            for previous, current in pairwise(timestamps):
                if current - previous > threshold_us:
                    gaps.append(
                        Gap(
                            start=_microseconds_to_datetime(previous),
                            end=_microseconds_to_datetime(current),
                        )
                    )
            if end_us - timestamps[-1] > threshold_us:
                gaps.append(
                    Gap(
                        start=_microseconds_to_datetime(timestamps[-1]),
                        end=end_utc,
                    )
                )

        status: Literal["covered", "partial", "none"]
        if observed_start is None:
            status = "none"
        elif (
            observed_start <= start_utc
            and last_us is not None
            and last_us >= end_us - threshold_us
            and events_in_window > 0
            and not gaps
        ):
            status = "covered"
        else:
            status = "partial"

        return Coverage(
            host=normalised_host,
            channel=channel,
            start=start_utc,
            end=end_utc,
            status=status,
            observed_start=observed_start,
            observed_end=observed_end,
            events_in_window=events_in_window,
            gaps=tuple(gaps),
        )

    def hosts(self) -> list[str]:
        """Return every host in the store, sorted."""
        rows = self._db.execute("SELECT DISTINCT host FROM events ORDER BY host").fetchall()
        return [row["host"] for row in rows]

    def channels(self, host: str | None = None) -> list[str]:
        """Return every channel, optionally only for one host, sorted."""
        if host is None:
            rows = self._db.execute(
                "SELECT DISTINCT channel FROM events ORDER BY channel"
            ).fetchall()
        else:
            rows = self._db.execute(
                "SELECT DISTINCT channel FROM events WHERE host = ? ORDER BY channel",
                (_normalise_host_filter(host),),
            ).fetchall()
        return [row["channel"] for row in rows]
