"""Compare paired synthetic replay observations. See docs/REPLAY_REPORT.md.

Both sides use the same R1 interpretation. An outcome describes the recorded
search, never whether an alert was correct or a host was clean.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from g4l3br34k.core.rules import Outcome, r1_coverage

_MAX_BYTES = 1024 * 1024
_CASE_ID = re.compile(r"[A-Za-z0-9._-]{1,64}")
_SIDES = ("without", "with")
_OUTCOMES = (*(item.value for item in Outcome), "error")
_METRICS = (*_OUTCOMES, "elapsed_ms", "cost_usd")
_FIELDS = {"schema", "agent", "model", "budget_ms", "spend_cap_usd", "seeds", "case_ids", "pairs"}


class ReportError(ValueError):
    """The input cannot support a comparison. Messages never repeat input text."""


@dataclass(frozen=True)
class _Coverage:
    status: str


def _unique_keys(items: list[tuple[str, Any]]) -> dict[str, Any]:
    record = dict(items)
    if len(record) != len(items):
        raise ReportError("duplicate JSON key")
    return record


def _read(path: Path) -> dict[str, Any]:
    if not path.is_file():
        raise OSError("expected a regular file")
    with path.open("rb") as source:
        raw = source.read(_MAX_BYTES + 1)
    if len(raw) > _MAX_BYTES:
        raise ReportError("input exceeds 1 MiB")
    try:
        data = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_keys)
    except ReportError:
        raise
    except (ValueError, RecursionError):
        raise ReportError("expected one UTF-8 JSON document") from None
    if type(data) is not dict or data.keys() != _FIELDS:
        raise ReportError("unexpected or missing document fields")
    if data["schema"] != "g4l3br34k.synthetic-replay.v1":
        raise ReportError("expected synthetic replay schema v1")
    if data["agent"] != "simulated" or data["model"] != "none":
        raise ReportError("agent must be simulated and model must be none")
    _zero(data["spend_cap_usd"], "spend_cap_usd")
    _integer(data["budget_ms"], "budget_ms", minimum=1)
    return data


def _zero(value: object, field: str) -> None:
    if type(value) is not int or value != 0:
        raise ReportError(f"{field} must be integer zero")


def _integer(value: object, field: str, *, minimum: int = 0, maximum: int = 2**32 - 1) -> int:
    if type(value) is not int or not minimum <= value <= maximum:
        raise ReportError(f"{field} must be an integer from {minimum} to {maximum}")
    return value


def _case_id(value: object) -> str:
    if type(value) is not str or not _CASE_ID.fullmatch(value):
        raise ReportError("invalid case ID")
    return value


def _coverage(value: object, returned: int) -> _Coverage | None:
    if value is None:
        return None
    if type(value) is not dict or value.keys() != {"status", "events_in_window", "gap_count"}:
        raise ReportError("unexpected or missing coverage fields")
    status = value["status"]
    events = _integer(value["events_in_window"], "events_in_window", minimum=returned)
    gaps = _integer(value["gap_count"], "gap_count", maximum=events + 1)
    if status not in ("covered", "partial", "none"):
        raise ReportError("invalid coverage status")
    if status == "covered" and (events == 0 or gaps):
        raise ReportError("covered requires source events and no gaps")
    if status == "none" and events:
        raise ReportError("absent stream cannot contain events")
    return _Coverage(status)


def _observation(value: object, budget_ms: int) -> tuple[str, int]:
    if type(value) is not dict or value.get("status") not in ("ok", "error"):
        raise ReportError("expected an ok or error observation")
    fields = {"status", "elapsed_ms", "cost_usd"}
    if value["status"] == "ok":
        fields.update({"returned_count", "coverage"})
    if value.keys() != fields:
        raise ReportError("unexpected or missing observation fields")
    _zero(value["cost_usd"], "cost_usd")
    elapsed = _integer(value["elapsed_ms"], "elapsed_ms", maximum=budget_ms)
    if value["status"] == "error":
        return "error", elapsed
    returned = _integer(value["returned_count"], "returned_count", maximum=1000)
    coverage = _coverage(value["coverage"], returned)
    return r1_coverage(returned, coverage).outcome.value, elapsed


def _spread(values: list[int]) -> dict[str, int]:
    return {"total": sum(values), "min": min(values), "max": max(values)}


def _digest(data: dict[str, Any]) -> str:
    ordered = {
        **data,
        "seeds": sorted(data["seeds"]),
        "case_ids": sorted(data["case_ids"]),
        "pairs": sorted(data["pairs"], key=lambda row: (row["seed"], row["case_id"])),
    }
    canonical = json.dumps(ordered, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("ascii")).hexdigest()


def replay_report(path: Path) -> dict[str, Any]:
    """Read one saved experiment. Reject the whole file if any pair is invalid."""
    data = _read(path)
    if type(data["seeds"]) is not list or len(data["seeds"]) < 3:
        raise ReportError("expected at least three seeds")
    if type(data["case_ids"]) is not list or not data["case_ids"]:
        raise ReportError("expected at least one case")
    seeds = {_integer(seed, "seed") for seed in data["seeds"]}
    cases = {_case_id(case) for case in data["case_ids"]}
    if len(seeds) != len(data["seeds"]) or len(cases) != len(data["case_ids"]):
        raise ReportError("duplicate seed or case ID")
    pairs = data["pairs"]
    if type(pairs) is not list or len(pairs) != len(seeds) * len(cases):
        raise ReportError("incomplete or extra pairs")

    totals = {seed: {side: dict.fromkeys(_METRICS, 0) for side in _SIDES} for seed in seeds}
    transitions = {outcome: dict.fromkeys(_OUTCOMES, 0) for outcome in _OUTCOMES}
    seen: set[tuple[int, str]] = set()
    for index, pair in enumerate(pairs, 1):
        location = f"pair {index}"
        try:
            if type(pair) is not dict or pair.keys() != {"seed", "case_id", *_SIDES}:
                raise ReportError("unexpected or missing pair fields")
            seed = _integer(pair["seed"], "seed")
            case = _case_id(pair["case_id"])
            if seed not in seeds or case not in cases:
                raise ReportError("undeclared seed or case")
            if (seed, case) in seen:
                raise ReportError("duplicate pair")
            seen.add((seed, case))
            outcomes = {}
            for side in _SIDES:
                location = f"pair {index} ({side})"
                outcome, elapsed = _observation(pair[side], data["budget_ms"])
                totals[seed][side][outcome] += 1
                totals[seed][side]["elapsed_ms"] += elapsed
                outcomes[side] = outcome
            transitions[outcomes["without"]][outcomes["with"]] += 1
        except ReportError as exc:
            raise ReportError(f"{location}: {exc}") from exc

    return {
        "schema": "g4l3br34k.synthetic-replay-report.v1",
        "measurement": "r1_search_outcomes",
        "benchmark_result": False,
        "input_sha256": _digest(data),
        "agent": data["agent"],
        "model": data["model"],
        "budget_ms": data["budget_ms"],
        "spend_cap_usd": data["spend_cap_usd"],
        "case_count": len(cases),
        "seed_count": len(seeds),
        "by_seed": [{"seed": seed, **totals[seed]} for seed in sorted(seeds)],
        "summary": {
            side: {
                metric: _spread([row[side][metric] for row in totals.values()])
                for metric in _METRICS
            }
            for side in _SIDES
        },
        "transitions": transitions,
    }
