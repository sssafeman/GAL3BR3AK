"""Compare paired synthetic replay observations. See docs/REPLAY_REPORT.md.

Both sides use the same R1 interpretation. An outcome describes the recorded
search, never whether an alert was correct or a host was clean.
"""

from __future__ import annotations

import hashlib
from pathlib import Path
from typing import Any

from g4l3br34k.core.rules import Outcome, r1_coverage
from g4l3br34k.eval import _records
from g4l3br34k.eval._records import SIDES, ReportError

_OUTCOMES = (*(item.value for item in Outcome), "error")
_METRICS = (*_OUTCOMES, "elapsed_ms", "cost_usd")


def _observation(value: object, budget_ms: int) -> tuple[str, int]:
    result = _records.observation(value, budget_ms)
    if isinstance(result, _records.Failure):
        return "error", result.elapsed_ms
    outcome = r1_coverage(result.returned_count, result.coverage).outcome
    return outcome.value, result.elapsed_ms


def _spread(values: list[int]) -> dict[str, int]:
    return {"total": sum(values), "min": min(values), "max": max(values)}


def replay_report(path: Path) -> dict[str, Any]:
    """Read one saved experiment. Reject the whole file if any pair is invalid."""
    data = _records.document(
        _records.read_bytes(path), schema=_records.REPLAY_SCHEMA, collection="pairs"
    )
    seeds, cases = _records.manifest(data)
    pairs = data["pairs"]
    if type(pairs) is not list or len(pairs) != len(seeds) * len(cases):
        raise ReportError("incomplete or extra pairs")

    totals = {seed: {side: dict.fromkeys(_METRICS, 0) for side in SIDES} for seed in seeds}
    transitions = {outcome: dict.fromkeys(_OUTCOMES, 0) for outcome in _OUTCOMES}
    seen: set[tuple[int, str]] = set()
    for index, pair in enumerate(pairs, 1):
        location = f"pair {index}"
        try:
            if type(pair) is not dict or pair.keys() != {"seed", "case_id", *SIDES}:
                raise ReportError("unexpected or missing pair fields")
            seed = _records.integer(pair["seed"], "seed")
            case = _records.case_id(pair["case_id"])
            if seed not in seeds or case not in cases:
                raise ReportError("undeclared seed or case")
            if (seed, case) in seen:
                raise ReportError("duplicate pair")
            seen.add((seed, case))
            outcomes = {}
            for side in SIDES:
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
        "input_sha256": hashlib.sha256(_records.canonical_replay(data)).hexdigest(),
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
            for side in SIDES
        },
        "transitions": transitions,
    }
