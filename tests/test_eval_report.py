"""Offline evaluation of saved synthetic observations. No benchmark or agent runs."""

from __future__ import annotations

import json
import socket
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from g4l3br34k.cli import main
from g4l3br34k.core.tools import ToolRegistry

FIXTURE = Path(__file__).parent / "fixtures" / "synthetic_replay.json"
SCHEMA = Path(__file__).parents[1] / "docs" / "schemas" / "synthetic-replay-report-v1.schema.json"
MARKER = "do-not-echo-test-data"


@pytest.fixture
def saved() -> dict[str, Any]:
    return json.loads(FIXTURE.read_bytes())


def _reject(path: Path, capsys: pytest.CaptureFixture[str], reason: str) -> None:
    with pytest.raises(SystemExit) as exc:
        main(["eval-report", str(path)])
    assert exc.value.code == 2
    out, err = capsys.readouterr()
    assert not out
    assert str(path) not in err
    if reason != "cannot read":
        assert "invalid replay" in err
    assert reason in err
    assert MARKER not in err
    assert "Traceback" not in err


def test_report_help_sets_limits(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as exc:
        main(["eval-report", "--help"])
    assert exc.value.code == 0
    help_text = capsys.readouterr().out
    assert "synthetic" in help_text
    assert "zero" in help_text
    assert "docs/REPLAY_REPORT.md" in help_text


def test_module_entry_point_compares_each_seed_and_preserves_regressions() -> None:
    result = subprocess.run(
        [sys.executable, "-m", "g4l3br34k", "eval-report", "synthetic_replay.json"],
        cwd=FIXTURE.parent,
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    assert result.stderr == ""
    report = json.loads(result.stdout)
    assert report["schema"] == "g4l3br34k.synthetic-replay-report.v1"
    assert report["measurement"] == "r1_search_outcomes"
    assert report["benchmark_result"] is False
    assert report["agent"] == "simulated"
    assert report["model"] == "none"
    assert report["budget_ms"] == 20
    assert report["spend_cap_usd"] == 0
    assert report["case_count"] == 2
    assert report["seed_count"] == 3
    assert [row["seed"] for row in report["by_seed"]] == [1, 2, 3]
    assert report["by_seed"][1]["with"] == {
        "found": 0,
        "not_found": 0,
        "unknown": 1,
        "error": 1,
        "elapsed_ms": 26,
        "cost_usd": 0,
    }
    assert report["summary"]["without"]["elapsed_ms"] == {"total": 62, "min": 18, "max": 23}
    assert report["summary"]["with"]["elapsed_ms"] == {"total": 75, "min": 19, "max": 30}
    assert report["summary"]["with"]["found"] == {"total": 3, "min": 0, "max": 2}
    assert report["summary"]["without"]["found"] == {"total": 2, "min": 0, "max": 1}
    assert report["transitions"] == {
        "found": {"found": 1, "not_found": 0, "unknown": 0, "error": 1},
        "not_found": {"found": 0, "not_found": 0, "unknown": 1, "error": 0},
        "unknown": {"found": 1, "not_found": 1, "unknown": 0, "error": 0},
        "error": {"found": 1, "not_found": 0, "unknown": 0, "error": 0},
    }


def test_report_has_only_documented_fields(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["eval-report", str(FIXTURE)]) == 0
    report = json.loads(capsys.readouterr().out)
    schema = json.loads(SCHEMA.read_bytes())
    assert report.keys() == set(schema["required"]) == schema["properties"].keys()
    assert schema["additionalProperties"] is False
    for key, spec in schema["properties"].items():
        if "const" in spec:
            assert report[key] == spec["const"]
    assert report["by_seed"][0]["with"].keys() == set(schema["$defs"]["metrics"]["required"])


def test_report_never_starts_tools(monkeypatch: pytest.MonkeyPatch) -> None:
    def forbidden(*args: object, **kwargs: object) -> None:
        pytest.fail("report attempted to start a tool, process or network connection")

    monkeypatch.setattr(ToolRegistry, "call", forbidden)
    monkeypatch.setattr(subprocess, "Popen", forbidden)
    monkeypatch.setattr(socket, "socket", forbidden)
    assert main(["eval-report", str(FIXTURE)]) == 0


def test_all_seeds_contribute_and_margins_match(
    saved: dict[str, Any], tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    saved["seeds"].append(0)
    for pair in saved["pairs"][:2]:
        saved["pairs"].append({**pair, "seed": 0})
    path = tmp_path / "four.json"
    path.write_text(json.dumps(saved), encoding="utf-8")
    assert main(["eval-report", str(path)]) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["seed_count"] == 4
    assert [row["seed"] for row in report["by_seed"]] == [0, 1, 2, 3]
    matrix = report["transitions"]
    for side in ("without", "with"):
        for outcome in matrix:
            counts = [row[side][outcome] for row in report["by_seed"]]
            assert report["summary"][side][outcome] == {
                "total": sum(counts),
                "min": min(counts),
                "max": max(counts),
            }
            if side == "without":
                assert sum(counts) == sum(matrix[outcome].values())
            else:
                assert sum(counts) == sum(row[outcome] for row in matrix.values())
        for row in report["by_seed"]:
            assert sum(row[side][key] for key in matrix) == 2
            assert row[side]["cost_usd"] == 0


def test_report_is_independent_of_input_order_and_path(
    saved: dict[str, Any], tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert main(["eval-report", str(FIXTURE)]) == 0
    expected = capsys.readouterr().out
    for key in ("seeds", "case_ids", "pairs"):
        saved[key].reverse()
    path = tmp_path / "reordered.json"
    path.write_text(json.dumps(saved, sort_keys=True), encoding="utf-8")
    original = path.read_bytes()
    assert main(["eval-report", str(path)]) == 0
    assert capsys.readouterr().out == expected
    assert path.read_bytes() == original
    saved["pairs"][0]["with"]["elapsed_ms"] += 1
    path.write_text(json.dumps(saved), encoding="utf-8")
    assert main(["eval-report", str(path)]) == 0
    changed = json.loads(capsys.readouterr().out)
    assert changed["input_sha256"] != json.loads(expected)["input_sha256"]


@pytest.mark.parametrize("cost", [1, -1, 0.0, 0.01, "0", False, None])
@pytest.mark.parametrize("side", ["without", "with", "cap"])
def test_zero_spend_is_mandatory_even_for_errors(
    saved: dict[str, Any],
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    cost: object,
    side: str,
) -> None:
    if side == "cap":
        saved["spend_cap_usd"] = cost
    else:
        saved["pairs"][3][side]["cost_usd"] = cost
    path = tmp_path / "cost.json"
    path.write_text(json.dumps(saved), encoding="utf-8")
    _reject(path, capsys, "zero")


@pytest.mark.parametrize(
    ("field", "value", "reason"),
    [
        ("schema", "benchmark.v1", "synthetic"),
        ("agent", MARKER, "simulated"),
        ("model", MARKER, "none"),
        ("benchmark_result", True, "fields"),
        ("budget_ms", False, "budget_ms"),
        ("budget_ms", 0, "budget_ms"),
        ("budget_ms", 13, "elapsed_ms"),
        ("seeds", [1, 2], "three"),
        ("seeds", [1, 2, 3, 3], "duplicate"),
        ("seeds", [True, 2, 3], "seed"),
        ("seeds", [1, 2, 4], "seed"),
        ("case_ids", ["a", "b", "b"], "duplicate"),
        ("case_ids", [], "case"),
        ("case_ids", ["a", "b", "c"], "incomplete"),
        ("case_ids", ["a", "x"], "case"),
        ("pairs", [], "incomplete"),
    ],
)
def test_only_complete_comparable_synthetic_inputs(
    saved: dict[str, Any],
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    field: str,
    value: object,
    reason: str,
) -> None:
    saved[field] = value
    path = tmp_path / "input.json"
    path.write_text(json.dumps(saved), encoding="utf-8")
    _reject(path, capsys, reason)


@pytest.mark.parametrize("change", ["duplicate", "removed", "unpaired", "overridden", "bad_seed"])
def test_each_case_and_seed_needs_one_pair_with_a_shared_budget(
    saved: dict[str, Any], tmp_path: Path, capsys: pytest.CaptureFixture[str], change: str
) -> None:
    pairs = saved["pairs"]
    if change == "duplicate":
        pairs[-1] = pairs[1]
    elif change == "removed":
        pairs.pop()
    elif change == "unpaired":
        del pairs[0]["with"]
    elif change == "overridden":
        pairs[0]["with"]["budget_ms"] = 100
    else:
        pairs[0]["seed"] = True
    path = tmp_path / "invalid.json"
    path.write_text(json.dumps(saved), encoding="utf-8")
    _reject(path, capsys, "pair")


@pytest.mark.parametrize("field", ["spend_cap_usd", "cost_usd", "elapsed_ms", "coverage"])
def test_missing_data_is_never_assumed_to_be_zero(
    saved: dict[str, Any], tmp_path: Path, capsys: pytest.CaptureFixture[str], field: str
) -> None:
    record = saved if field == "spend_cap_usd" else saved["pairs"][-1]["with"]
    del record[field]
    path = tmp_path / "missing.json"
    path.write_text(json.dumps(saved), encoding="utf-8")
    _reject(path, capsys, "fields")


@pytest.mark.parametrize(
    "overrides",
    [
        {"status": "error"},
        {"status": "success"},
        {"elapsed_ms": -1},
        {"elapsed_ms": 1.2},
        {"outcome": "not_found"},
        {"raw": MARKER},
        {"returned_count": True},
        {"returned_count": -1},
        {"returned_count": 4},
        {"returned_count": 1001, "coverage": None},
        {"coverage": {}},
        {"coverage": {"status": MARKER, "events_in_window": 1, "gap_count": 0}},
        {"coverage": {"status": "covered", "events_in_window": 0, "gap_count": 0}},
        {"coverage": {"status": "covered", "events_in_window": 2, "gap_count": 1}},
        {"coverage": {"status": "covered", "events_in_window": True, "gap_count": 0}},
        {"coverage": {"status": "none", "events_in_window": 1, "gap_count": 0}},
        {"coverage": {"status": "partial", "events_in_window": 0, "gap_count": -1}},
        {"coverage": {"status": "partial", "events_in_window": 0, "gap_count": 2}},
    ],
)
def test_rejects_inconsistent_or_untrusted_observations(
    saved: dict[str, Any],
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    overrides: dict[str, object],
) -> None:
    saved["pairs"][0]["with"].update(overrides)
    path = tmp_path / "invalid.json"
    path.write_text(json.dumps(saved), encoding="utf-8")
    _reject(path, capsys, "pair 1 (with)")


@pytest.mark.parametrize(
    "raw",
    [
        b"",
        b"\xff",
        b"[" * 2000,
        b"null",
        b"{}",
        FIXTURE.read_bytes() + b"{}",
        FIXTURE.read_bytes().replace(b'"cost_usd": 0', b'"cost_usd": 1, "cost_usd": 0', 1),
        FIXTURE.read_bytes().replace(b'"cost_usd": 0', b'"cost_usd": NaN', 1),
        FIXTURE.read_bytes().replace(b'"cost_usd": 0', b'"cost_usd": 1e-400', 1),
        FIXTURE.read_bytes() + b" " * (1024 * 1024),
    ],
    ids=[
        "empty",
        "utf8",
        "nested",
        "null",
        "fields",
        "trailing",
        "duplicate",
        "nan",
        "tiny",
        "size",
    ],
)
def test_bad_files_fail_closed(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], raw: bytes
) -> None:
    path = tmp_path / "bad.json"
    path.write_bytes(raw)
    _reject(path, capsys, "invalid replay")


def test_read_failure_is_sanitised(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    _reject(tmp_path / MARKER, capsys, "cannot read")
