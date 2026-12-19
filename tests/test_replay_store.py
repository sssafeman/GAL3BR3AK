"""Tests for the replay store and its coverage reporting (evidence rule R1)."""

from __future__ import annotations

import inspect
import json
import re
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from gal3br3ak.replay import (
    Coverage,
    ReplayStore,
    make_event_ref,
)

BASE = datetime(2026, 1, 1, tzinfo=UTC)


def iso(*, hours: int = 0, minutes: int = 0) -> str:
    """Return an ISO 8601 timestamp in UTC, ending in Z."""
    return (BASE + timedelta(hours=hours, minutes=minutes)).isoformat().replace("+00:00", "Z")


def dt(*, hours: int = 0, minutes: int = 0) -> datetime:
    """Return an aware UTC datetime relative to BASE."""
    return BASE + timedelta(hours=hours, minutes=minutes)


def make_event(**overrides: Any) -> dict[str, Any]:
    """Build one valid normalised event, with optional field overrides."""
    event: dict[str, Any] = {
        "timestamp": iso(),
        "host": "WS-12",
        "channel": "Security",
        "provider": "Microsoft-Windows-Security-Auditing",
        "event_id": 4624,
        "record_id": 1,
        "source": "synthetic",
        "fields": {"user": "alice", "count": 1, "ratio": 0.5, "ok": True, "note": None},
    }
    event.update(overrides)
    return event


@pytest.fixture
def store() -> Iterator[ReplayStore]:
    """Yield a fresh in-memory store that is closed afterwards."""
    with ReplayStore() as replay_store:
        yield replay_store


def test_ingest_returns_new_count_and_lists_hosts_and_channels(store: ReplayStore) -> None:
    count = store.ingest(
        [
            make_event(record_id=1),
            make_event(
                record_id=2,
                host="SRV-01",
                channel="Microsoft-Windows-Sysmon/Operational",
            ),
        ]
    )
    assert count == 2
    assert store.hosts() == ["srv-01", "ws-12"]
    assert store.channels() == ["Microsoft-Windows-Sysmon/Operational", "Security"]
    assert store.channels(host="WS-12") == ["Security"]


def test_reingesting_the_same_events_stores_no_duplicates(store: ReplayStore) -> None:
    events = [make_event(record_id=1), make_event(record_id=2)]
    assert store.ingest(events) == 2
    assert store.ingest(events) == 0
    assert len(store.query().events) == 2


def test_one_invalid_event_rolls_back_the_whole_batch(store: ReplayStore) -> None:
    batch = [
        make_event(record_id=1),
        make_event(record_id=2, event_id=70000),
        make_event(record_id=3),
    ]
    with pytest.raises(ValueError, match="event_id"):
        store.ingest(batch)
    assert store.query().events == ()
    assert store.hosts() == []


@pytest.mark.parametrize(
    "key",
    [
        "timestamp",
        "host",
        "channel",
        "provider",
        "event_id",
        "record_id",
        "source",
        "fields",
    ],
)
def test_each_missing_key_raises_value_error_naming_it(store: ReplayStore, key: str) -> None:
    bad = make_event()
    del bad[key]
    with pytest.raises(ValueError, match=key):
        store.ingest([bad])
    assert store.query().events == ()


@pytest.mark.parametrize(
    ("override", "message"),
    [
        ({"timestamp": "2026-01-01T00:00:00"}, "timestamp"),
        ({"event_id": 70000}, "event_id"),
        ({"event_id": True}, "event_id"),
        ({"fields": {"nested": {"a": 1}}}, "fields"),
    ],
)
def test_invalid_values_raise_value_error_naming_the_key(
    store: ReplayStore, override: dict[str, Any], message: str
) -> None:
    with pytest.raises(ValueError, match=message):
        store.ingest([make_event(**override)])
    assert store.query().events == ()


@pytest.mark.parametrize(
    "bad_value",
    [float("nan"), float("inf"), float("-inf")],
)
def test_non_finite_field_values_are_rejected(store: ReplayStore, bad_value: float) -> None:
    with pytest.raises(ValueError, match=r"fields.*ratio"):
        store.ingest([make_event(fields={"ratio": bad_value})])
    assert store.query().events == ()


def test_host_is_stored_and_queried_normalised(store: ReplayStore) -> None:
    assert store.ingest([make_event(host=" WS-12 ")]) == 1
    assert store.hosts() == ["ws-12"]
    result = store.query(host="WS-12 ")
    assert len(result.events) == 1
    assert result.events[0].host == "ws-12"
    assert store.channels(host=" WS-12 ") == ["Security"]


def test_channel_provider_and_source_are_stripped(store: ReplayStore) -> None:
    assert (
        store.ingest(
            [
                make_event(
                    channel=" Security ",
                    provider=" Provider ",
                    source=" dataset ",
                )
            ]
        )
        == 1
    )
    event = store.query(channel=" Security ").events[0]
    assert event.channel == "Security"
    assert event.provider == "Provider"
    assert event.source == "dataset"
    assert store.channels() == ["Security"]

    coverage = store.coverage(
        host="ws-12",
        channel=" Security ",
        start=dt(),
        end=dt(hours=1),
    )
    assert coverage.channel == "Security"


def test_event_ref_is_deterministic_and_safe() -> None:
    reference = make_event_ref("otrf-apt29-day1", " WS-12 ", "Security", 7)
    assert reference == make_event_ref("otrf-apt29-day1", "ws-12", "Security", 7)
    assert re.fullmatch(r"evt:[0-9a-f]{16}", reference)
    assert reference != make_event_ref("other-source", "ws-12", "Security", 7)
    assert reference != make_event_ref("otrf-apt29-day1", "ws-13", "Security", 7)
    assert reference != make_event_ref("otrf-apt29-day1", "ws-12", "Sysmon", 7)
    assert reference != make_event_ref("otrf-apt29-day1", "ws-12", "Security", 8)


def test_query_filters_and_combination(store: ReplayStore) -> None:
    security_login = make_event(
        record_id=1,
        timestamp=iso(),
        event_id=4624,
        fields={"user": "alice"},
    )
    sysmon_event = make_event(
        record_id=2,
        timestamp=iso(minutes=10),
        channel="Microsoft-Windows-Sysmon/Operational",
        provider="Microsoft-Windows-Sysmon",
        event_id=1,
        fields={"user": "bob"},
    )
    other_host = make_event(
        record_id=3,
        timestamp=iso(minutes=20),
        host="SRV-01",
        event_id=4625,
        fields={"user": "alice"},
    )
    store.ingest([security_login, sysmon_event, other_host])

    assert [event.record_id for event in store.query(host="WS-12").events] == [1, 2]
    assert [event.record_id for event in store.query(channel="Security").events] == [1, 3]
    assert [event.record_id for event in store.query(event_ids=[1]).events] == [2]
    assert [event.record_id for event in store.query(start=dt(), end=dt(minutes=10)).events] == [1]
    assert [event.record_id for event in store.query(field_equals={"user": "alice"}).events] == [
        1,
        3,
    ]
    combined = store.query(
        host="WS-12",
        channel="Security",
        event_ids=[4624],
        start=dt(),
        end=dt(minutes=30),
        field_equals={"user": "alice"},
    )
    assert [event.record_id for event in combined.events] == [1]


def test_results_are_ordered_by_timestamp_then_record_id(store: ReplayStore) -> None:
    store.ingest(
        [
            make_event(record_id=5, timestamp=iso(minutes=10)),
            make_event(record_id=9, timestamp=iso()),
            make_event(record_id=2, timestamp=iso()),
        ]
    )
    assert [event.record_id for event in store.query().events] == [2, 9, 5]


def test_limit_and_truncated(store: ReplayStore) -> None:
    store.ingest([make_event(record_id=index) for index in range(1, 4)])

    exact = store.query(limit=3)
    assert len(exact.events) == 3
    assert exact.truncated is False

    shorter = store.query(limit=2)
    assert len(shorter.events) == 2
    assert shorter.truncated is True


def test_invalid_query_bounds_raise_value_error(store: ReplayStore) -> None:
    with pytest.raises(ValueError, match="limit"):
        store.query(limit=0)
    with pytest.raises(ValueError, match="limit"):
        store.query(limit=1001)
    with pytest.raises(ValueError, match="event_ids"):
        store.query(event_ids=[])
    with pytest.raises(ValueError, match="event_ids"):
        store.query(event_ids=list(range(101)))
    with pytest.raises(ValueError, match="start"):
        store.query(start=datetime(2026, 1, 1))
    with pytest.raises(ValueError, match="end"):
        store.query(end=datetime(2026, 1, 1))
    with pytest.raises(ValueError):
        store.query(start=dt(), end=dt())
    with pytest.raises(ValueError):
        store.query(start=dt(minutes=1), end=dt())


@pytest.mark.parametrize("field_name", ["x'y", "a.b", "a b"])
def test_invalid_field_names_raise_value_error(store: ReplayStore, field_name: str) -> None:
    with pytest.raises(ValueError, match="field"):
        store.query(field_equals={field_name: "value"})


def test_sql_injection_string_is_matched_as_data(store: ReplayStore) -> None:
    store.ingest([make_event(fields={"user": "alice"})])
    result = store.query(field_equals={"user": "x' OR '1'='1"})
    assert result.events == ()
    assert len(store.query().events) == 1


def test_field_filter_requires_same_json_type_and_value(store: ReplayStore) -> None:
    store.ingest(
        [
            make_event(record_id=1, fields={"Elevated": 1}),
            make_event(record_id=2, fields={"Elevated": True}),
            make_event(record_id=3, fields={"Elevated": "1"}),
            make_event(record_id=4, fields={"Elevated": 1.0}),
            make_event(record_id=5, fields={}),
            make_event(record_id=6, fields={"Elevated": None}),
        ]
    )
    cases: list[tuple[Any, list[int]]] = [
        (True, [2]),
        (1, [1]),
        ("1", [3]),
        (1.0, [4]),
        (None, [6]),
    ]
    for value, expected in cases:
        result = store.query(field_equals={"Elevated": value})
        assert [event.record_id for event in result.events] == expected


@pytest.mark.parametrize(
    "bad_value",
    [float("nan"), float("inf"), float("-inf")],
)
def test_non_finite_field_filter_values_are_rejected(store: ReplayStore, bad_value: float) -> None:
    store.ingest([make_event(record_id=1, fields={"user": "alice"})])
    with pytest.raises(ValueError, match="ratio"):
        store.query(field_equals={"ratio": bad_value})
    assert len(store.query().events) == 1


def test_coverage_is_none_for_an_unknown_host(store: ReplayStore) -> None:
    coverage = store.coverage(host="ghost", channel="Security", start=dt(), end=dt(hours=2))
    assert coverage.status == "none"
    assert coverage.observed_start is None
    assert coverage.observed_end is None
    assert coverage.events_in_window == 0


@pytest.mark.parametrize(
    "threshold",
    [timedelta(0), timedelta(microseconds=-1), timedelta(hours=-1)],
)
def test_coverage_rejects_non_positive_gap_threshold(
    store: ReplayStore, threshold: timedelta
) -> None:
    with pytest.raises(ValueError, match="gap_threshold must be positive"):
        store.coverage(
            host="ws-12",
            channel="Security",
            start=dt(),
            end=dt(hours=1),
            gap_threshold=threshold,
        )


def test_coverage_is_covered_for_regular_events_across_the_window(store: ReplayStore) -> None:
    store.ingest(
        [make_event(record_id=index, timestamp=iso(minutes=index * 10)) for index in range(13)]
    )
    coverage = store.coverage(host="WS-12", channel="Security", start=dt(), end=dt(hours=2))
    assert coverage.status == "covered"
    assert coverage.observed_start == dt()
    assert coverage.observed_end == dt(hours=2)
    assert coverage.events_in_window == 12
    assert coverage.gaps == ()


def test_coverage_reports_one_hole_as_partial(store: ReplayStore) -> None:
    store.ingest(
        [
            make_event(record_id=1, timestamp=iso()),
            make_event(record_id=2, timestamp=iso(minutes=10)),
            make_event(record_id=3, timestamp=iso(hours=3, minutes=10)),
            make_event(record_id=4, timestamp=iso(hours=3, minutes=20)),
        ]
    )
    coverage = store.coverage(
        host="WS-12",
        channel="Security",
        start=dt(),
        end=dt(hours=3, minutes=20),
    )
    assert coverage.status == "partial"
    assert coverage.events_in_window == 3
    assert len(coverage.gaps) == 1
    assert coverage.gaps[0].start == dt(minutes=10)
    assert coverage.gaps[0].end == dt(hours=3, minutes=10)


def test_coverage_is_partial_when_window_starts_before_observed_start(
    store: ReplayStore,
) -> None:
    store.ingest(
        [
            make_event(record_id=1, timestamp=iso(hours=10)),
            make_event(record_id=2, timestamp=iso(hours=10, minutes=10)),
        ]
    )
    coverage = store.coverage(
        host="WS-12",
        channel="Security",
        start=dt(hours=8),
        end=dt(hours=11),
    )
    assert coverage.status == "partial"
    assert coverage.observed_start == dt(hours=10)
    assert coverage.observed_end == dt(hours=10, minutes=10)


def test_coverage_with_no_events_inside_the_window_is_one_gap(store: ReplayStore) -> None:
    store.ingest(
        [
            make_event(record_id=1, timestamp=iso()),
            make_event(record_id=2, timestamp=iso(hours=6)),
        ]
    )
    coverage = store.coverage(
        host="WS-12",
        channel="Security",
        start=dt(hours=2),
        end=dt(hours=4),
    )
    assert coverage.status == "partial"
    assert coverage.events_in_window == 0
    assert len(coverage.gaps) == 1
    assert coverage.gaps[0].start == dt(hours=2)
    assert coverage.gaps[0].end == dt(hours=4)


def test_query_fills_coverage_only_with_all_four_parameters(store: ReplayStore) -> None:
    store.ingest([make_event()])
    assert store.query().coverage is None
    assert store.query(host="ws-12", channel="Security").coverage is None
    assert store.query(host="ws-12", channel="Security", start=dt()).coverage is None
    assert store.query(host="ws-12", channel="Security", end=dt(hours=2)).coverage is None

    filled = store.query(host="ws-12", channel="Security", start=dt(), end=dt(hours=2))
    assert isinstance(filled.coverage, Coverage)
    assert filled.coverage.host == "ws-12"
    assert filled.coverage.channel == "Security"


def test_event_fields_are_read_only_and_detached_from_the_input(store: ReplayStore) -> None:
    original = {"user": "alice"}
    store.ingest([make_event(fields=original)])
    original["user"] = "mallory"

    event = store.query().events[0]
    assert event.fields["user"] == "alice"
    with pytest.raises(TypeError):
        event.fields["user"] = "mallory"  # type: ignore[index]


def test_ingest_jsonl_happy_path_and_bad_line_rolls_back(tmp_path: Path) -> None:
    path = tmp_path / "events.jsonl"
    path.write_text(
        "\n".join(
            [
                json.dumps(make_event(record_id=1)),
                "",
                json.dumps(make_event(record_id=2)),
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    with ReplayStore() as store:
        assert store.ingest_jsonl(path) == 2
        assert len(store.query().events) == 2

    bad_path = tmp_path / "bad.jsonl"
    bad_path.write_text(
        "\n".join(
            [
                json.dumps(make_event(record_id=1)),
                json.dumps(make_event(record_id=2)),
                json.dumps(make_event(record_id=3, event_id=70000)),
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    with ReplayStore() as store:
        with pytest.raises(ValueError, match="line 3"):
            store.ingest_jsonl(bad_path)
        assert store.query().events == ()


def test_ingest_jsonl_rejects_invalid_utf8_and_stores_nothing(tmp_path: Path) -> None:
    path = tmp_path / "not-utf8.jsonl"
    valid_line = json.dumps(make_event(record_id=1)).encode("utf-8")
    path.write_bytes(valid_line + b"\n\xff\n")

    with ReplayStore() as store:
        with pytest.raises(ValueError, match="not valid UTF-8"):
            store.ingest_jsonl(path)
        assert store.query().events == ()


def test_file_backed_store_survives_close_and_reopen(tmp_path: Path) -> None:
    path = tmp_path / "replay.sqlite3"
    with ReplayStore(path) as store:
        assert store.ingest([make_event(record_id=1), make_event(record_id=2)]) == 2

    with ReplayStore(path) as reopened:
        assert reopened.hosts() == ["ws-12"]
        assert [event.record_id for event in reopened.query().events] == [1, 2]


def test_no_public_method_accepts_sql_style_parameters() -> None:
    forbidden = {"sql", "query_text", "where", "raw"}
    public_methods = [
        member
        for name, member in inspect.getmembers(ReplayStore, predicate=inspect.isfunction)
        if not name.startswith("_")
    ]
    assert public_methods
    for method in public_methods:
        assert forbidden.isdisjoint(inspect.signature(method).parameters)
