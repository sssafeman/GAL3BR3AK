"""Shared validation and encoding for synthetic replay records."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

MAX_BYTES = 1024 * 1024
_CASE_ID = re.compile(r"[A-Za-z0-9._-]{1,64}")
SIDES = ("without", "with")
REPLAY_SCHEMA = "g4l3br34k.synthetic-replay.v1"
_FIELDS = {"schema", "agent", "model", "budget_ms", "spend_cap_usd", "seeds", "case_ids"}


class ReportError(ValueError):
    """The input cannot support a comparison. Messages never repeat input text."""


@dataclass(frozen=True)
class Coverage:
    status: Literal["covered", "partial", "none"]
    events_in_window: int
    gap_count: int


@dataclass(frozen=True)
class Query:
    elapsed_ms: int
    cost_usd: int
    returned_count: int
    coverage: Coverage | None
    status: Literal["ok"] = "ok"


@dataclass(frozen=True)
class Failure:
    elapsed_ms: int
    cost_usd: int
    status: Literal["error"] = "error"


def _unique_keys(items: list[tuple[str, Any]]) -> dict[str, Any]:
    record = dict(items)
    if len(record) != len(items):
        raise ReportError("duplicate JSON key")
    return record


def read_bytes(path: Path) -> bytes:
    if not path.is_file():
        raise OSError("expected a regular file")
    with path.open("rb") as source:
        raw = source.read(MAX_BYTES + 1)
    if len(raw) > MAX_BYTES:
        raise ReportError("input exceeds 1 MiB")
    return raw


def document(raw: bytes, *, schema: str, collection: str) -> dict[str, Any]:
    try:
        data = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_keys)
    except ReportError:
        raise
    except (ValueError, RecursionError):
        raise ReportError("expected one UTF-8 JSON document") from None
    if type(data) is not dict or data.keys() != _FIELDS | {collection}:
        raise ReportError("unexpected or missing document fields")
    if data["schema"] != schema:
        kind = "replay" if schema == REPLAY_SCHEMA else "observations"
        raise ReportError(f"expected synthetic {kind} schema v1")
    if data["agent"] != "simulated" or data["model"] != "none":
        raise ReportError("agent must be simulated and model must be none")
    _zero(data["spend_cap_usd"], "spend_cap_usd")
    integer(data["budget_ms"], "budget_ms", minimum=1)
    return data


def _zero(value: object, field: str) -> None:
    if type(value) is not int or value != 0:
        raise ReportError(f"{field} must be integer zero")


def integer(value: object, field: str, *, minimum: int = 0, maximum: int = 2**32 - 1) -> int:
    if type(value) is not int or not minimum <= value <= maximum:
        raise ReportError(f"{field} must be an integer from {minimum} to {maximum}")
    return value


def case_id(value: object) -> str:
    if type(value) is not str or not _CASE_ID.fullmatch(value):
        raise ReportError("invalid case ID")
    return value


def _coverage(value: object, returned: int) -> Coverage | None:
    if value is None:
        return None
    if type(value) is not dict or value.keys() != {"status", "events_in_window", "gap_count"}:
        raise ReportError("unexpected or missing coverage fields")
    status = value["status"]
    events = integer(value["events_in_window"], "events_in_window", minimum=returned)
    gaps = integer(value["gap_count"], "gap_count", maximum=events + 1)
    if status not in ("covered", "partial", "none"):
        raise ReportError("invalid coverage status")
    if status == "covered" and (events == 0 or gaps):
        raise ReportError("covered requires source events and no gaps")
    if status == "none" and events:
        raise ReportError("absent stream cannot contain events")
    return Coverage(status, events, gaps)


def observation(value: object, budget_ms: int) -> Query | Failure:
    if type(value) is not dict or value.get("status") not in ("ok", "error"):
        raise ReportError("expected an ok or error observation")
    fields = {"status", "elapsed_ms", "cost_usd"}
    if value["status"] == "ok":
        fields.update({"returned_count", "coverage"})
    if value.keys() != fields:
        raise ReportError("unexpected or missing observation fields")
    _zero(value["cost_usd"], "cost_usd")
    elapsed = integer(value["elapsed_ms"], "elapsed_ms", maximum=budget_ms)
    if value["status"] == "error":
        return Failure(elapsed, value["cost_usd"])
    returned = integer(value["returned_count"], "returned_count", maximum=1000)
    coverage = _coverage(value["coverage"], returned)
    return Query(elapsed, value["cost_usd"], returned, coverage)


def manifest(data: dict[str, Any]) -> tuple[set[int], set[str]]:
    if type(data["seeds"]) is not list or len(data["seeds"]) < 3:
        raise ReportError("expected at least three seeds")
    if type(data["case_ids"]) is not list or not data["case_ids"]:
        raise ReportError("expected at least one case")
    seeds = {integer(seed, "seed") for seed in data["seeds"]}
    cases = {case_id(case) for case in data["case_ids"]}
    if len(seeds) != len(data["seeds"]) or len(cases) != len(data["case_ids"]):
        raise ReportError("duplicate seed or case ID")
    return seeds, cases


def canonical_replay(data: dict[str, Any]) -> bytes:
    ordered = {
        **data,
        "seeds": sorted(data["seeds"]),
        "case_ids": sorted(data["case_ids"]),
        "pairs": sorted(data["pairs"], key=lambda row: (row["seed"], row["case_id"])),
    }
    canonical = json.dumps(ordered, sort_keys=True, separators=(",", ":"))
    return canonical.encode("ascii")
