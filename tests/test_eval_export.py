"""Export only pinned synthetic observations and read them through eval-report."""

from __future__ import annotations

import hashlib
import json
import os
import socket
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from g4l3br34k.core.tools import ToolRegistry
from g4l3br34k.eval import ReportError, replay_report
from g4l3br34k.eval.export import export_replay, main

FIXTURE = Path(__file__).parent / "fixtures" / "synthetic_observations.json"
FIXTURE_SHA256 = hashlib.sha256(FIXTURE.read_bytes()).hexdigest()
MARKER = "untrusted-test-marker"


@pytest.fixture
def saved() -> dict[str, Any]:
    return json.loads(FIXTURE.read_bytes())


def _export_test_data(tmp_path: Path, data: bytes) -> Path:
    source = tmp_path / "test-data.json"
    target = tmp_path / "output.json"
    source.write_bytes(data)
    export_replay(source, target, trusted_sha256=hashlib.sha256(data).hexdigest())
    return target


def test_export_round_trip_preserves_every_observation(tmp_path: Path) -> None:
    source = tmp_path / "saved.json"
    source.write_bytes(FIXTURE.read_bytes())
    result = subprocess.run(
        [
            sys.executable,
            "-m",
            "g4l3br34k.eval.export",
            "saved.json",
            "input.json",
            "--trusted-sha256",
            "18f221f26e508f9e17541714e2be7f72a6d6956bfb696525fe86b3d11ed2a2ac",
        ],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    assert result.stderr == ""
    assert source.read_bytes() == FIXTURE.read_bytes()
    raw = (tmp_path / "input.json").read_bytes()
    exported = json.loads(raw)
    assert exported["schema"] == "g4l3br34k.synthetic-replay.v1"
    assert exported["seeds"] == [1, 2, 3]
    assert [pair["seed"] for pair in exported["pairs"]] == [1, 2, 3]
    for row in json.loads(source.read_bytes())["observations"]:
        pair = exported["pairs"][row["seed"] - 1]
        assert pair["case_id"] == row["case_id"]
        assert pair[row["side"]] == row["result"]

    result = subprocess.run(
        [sys.executable, "-m", "g4l3br34k", "eval-report", "input.json"],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    report = json.loads(result.stdout)
    assert report["benchmark_result"] is False
    assert report["input_sha256"] == hashlib.sha256(raw).hexdigest()
    assert report["transitions"]["unknown"]["not_found"] == 1
    assert report["transitions"]["unknown"]["unknown"] == 1
    assert report["transitions"]["found"]["error"] == 1
    assert report["summary"]["without"]["not_found"]["total"] == 0
    assert report["summary"]["with"]["elapsed_ms"]["total"] == 34
    assert report["summary"]["with"]["cost_usd"]["total"] == 0


def test_omitting_external_trust_fails_before_creating_output(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    target = tmp_path / "output.json"
    with pytest.raises(SystemExit) as exc:
        main([str(FIXTURE), str(target)])
    assert exc.value.code == 2
    assert "--trusted-sha256" in capsys.readouterr().err
    assert not target.exists()


@pytest.mark.parametrize(
    "pin", [True, None, "", "f" * 63, "g" * 64, FIXTURE_SHA256.upper(), "0" * 64]
)
def test_rejects_wrong_or_malformed_digest(tmp_path: Path, pin: object) -> None:
    target = tmp_path / "output.json"
    with pytest.raises(ReportError, match="SHA-256"):
        export_replay(FIXTURE, target, trusted_sha256=pin)
    assert not target.exists()


def test_digest_covers_exact_source_bytes_and_errors_never_repeat_data(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    source, target = tmp_path / MARKER, tmp_path / "output.json"
    source.write_bytes(FIXTURE.read_bytes() + b" ")
    with pytest.raises(SystemExit) as exc:
        main([str(source), str(target), "--trusted-sha256", FIXTURE_SHA256])
    assert exc.value.code == 2
    out, err = capsys.readouterr()
    assert out == ""
    assert "SHA-256" in err
    assert MARKER not in err and FIXTURE_SHA256 not in err
    assert not target.exists()


@pytest.mark.parametrize("existing", ["source", "file", "symlink"])
def test_never_overwrites_an_existing_path(tmp_path: Path, existing: str) -> None:
    source = tmp_path / "source"
    source.write_bytes(FIXTURE.read_bytes())
    target = tmp_path / "target"
    if existing == "source":
        target = source
    elif existing == "file":
        target.write_bytes(b"unchanged")
    else:
        target.symlink_to(source)
    original = target.read_bytes()
    with pytest.raises(FileExistsError):
        export_replay(source, target, trusted_sha256=FIXTURE_SHA256)
    assert target.read_bytes() == original
    assert source.read_bytes() == FIXTURE.read_bytes()


def test_destination_only_appears_after_the_complete_file_is_ready(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / "output.json"

    def fail_install(staged: str, destination: Path) -> None:
        assert destination == target
        assert not target.exists()
        assert replay_report(Path(staged))["seed_count"] == 3
        raise OSError("simulated failure")

    monkeypatch.setattr(os, "link", fail_install)
    with pytest.raises(OSError, match="simulated failure"):
        export_replay(FIXTURE, target, trusted_sha256=FIXTURE_SHA256)
    assert list(tmp_path.iterdir()) == []


def test_export_is_offline_and_calls_no_tools(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def forbidden(*args: object, **kwargs: object) -> None:
        pytest.fail("export attempted to start a tool, process or network connection")

    monkeypatch.setattr(ToolRegistry, "call", forbidden)
    monkeypatch.setattr(subprocess, "Popen", forbidden)
    monkeypatch.setattr(socket, "socket", forbidden)
    target = tmp_path / "output.json"
    assert main([str(FIXTURE), str(target), "--trusted-sha256", FIXTURE_SHA256]) == 0
    assert replay_report(target)["benchmark_result"] is False


@pytest.mark.parametrize("existing", [True, False])
def test_cli_sanitises_io_failures(
    tmp_path: Path, existing: bool, capsys: pytest.CaptureFixture[str]
) -> None:
    target = tmp_path / MARKER
    source = FIXTURE if existing else tmp_path / "missing"
    if existing:
        target.write_bytes(b"unchanged")
    with pytest.raises(SystemExit) as exc:
        main([str(source), str(target), "--trusted-sha256", FIXTURE_SHA256])
    assert exc.value.code == 2
    out, err = capsys.readouterr()
    assert not out
    assert MARKER not in err and "Traceback" not in err
    if existing:
        assert "already exists" in err
        assert target.read_bytes() == b"unchanged"
    else:
        assert "cannot read" in err
        assert not target.exists()


def test_pairing_uses_both_case_and_seed_and_is_order_independent(
    saved: dict[str, Any], tmp_path: Path
) -> None:
    saved["case_ids"].insert(0, "b")
    for item in saved["observations"][:]:
        saved["observations"].append(
            {**item, "case_id": "b", "result": {**item["result"], "elapsed_ms": 2}}
        )
    first = _export_test_data(tmp_path, json.dumps(saved).encode())
    saved["observations"].reverse()
    saved["seeds"].reverse()
    saved["case_ids"].reverse()
    other = tmp_path / "other"
    other.mkdir()
    second = _export_test_data(other, json.dumps(saved, sort_keys=True).encode())
    assert first.read_bytes() == second.read_bytes()
    assert replay_report(first)["summary"]["with"]["elapsed_ms"]["total"] == 40
    for pair in json.loads(first.read_bytes())["pairs"]:
        if pair["case_id"] == "b":
            assert pair["with"]["elapsed_ms"] == pair["without"]["elapsed_ms"] == 2


def test_matches_original_report_for_saved_multicase_records(tmp_path: Path) -> None:
    original = FIXTURE.with_name("synthetic_replay.json")
    saved = json.loads(original.read_bytes())
    saved["schema"] = "g4l3br34k.synthetic-observations.v1"
    saved["observations"] = [
        {"seed": pair["seed"], "case_id": pair["case_id"], "side": side, "result": pair[side]}
        for pair in saved.pop("pairs")
        for side in ("with", "without")
    ]
    exported = _export_test_data(tmp_path, json.dumps(saved).encode())
    assert replay_report(exported) == replay_report(original)


def test_wrong_schema_names_the_required_format(saved: dict[str, Any], tmp_path: Path) -> None:
    saved["schema"] = MARKER
    with pytest.raises(ReportError, match="expected synthetic observations schema v1"):
        _export_test_data(tmp_path, json.dumps(saved).encode())
    paired = json.loads(FIXTURE.with_name("synthetic_replay.json").read_bytes())
    paired["schema"] = MARKER
    path = tmp_path / "wrong-schema.json"
    path.write_text(json.dumps(paired), encoding="utf-8")
    with pytest.raises(ReportError, match="expected synthetic replay schema v1"):
        replay_report(path)


@pytest.mark.parametrize(
    ("location", "changes"),
    [
        ("run", {"trusted": True}),
        ("run", {"schema": "g4l3br34k.synthetic-replay.v1"}),
        ("run", {"agent": MARKER}),
        ("run", {"model": MARKER}),
        ("run", {"spend_cap_usd": 1}),
        ("run", {"spend_cap_usd": False}),
        ("run", {"budget_ms": 12}),
        ("run", {"seeds": [1, 2]}),
        ("run", {"seeds": [1, 2, 2]}),
        ("run", {"case_ids": ["a", "missing"]}),
        ("run", {"observations": []}),
        ("row", {"trusted": True}),
        ("row", {"case_id": MARKER}),
        ("row", {"seed": True}),
        ("row", {"seed": 4}),
        ("row", {"side": "with"}),
        ("row", {"side": MARKER}),
        ("row", {"side": []}),
        ("row", {"result": None}),
        ("result", {"cost_usd": 1}),
        ("result", {"cost_usd": 0.0}),
        ("result", {"elapsed_ms": False}),
        ("result", {"raw": MARKER}),
        ("result", {"outcome": "not_found"}),
        ("result", {"returned_count": True}),
        ("result", {"coverage": {"events_in_window": 1, "gap_count": 0}}),
        ("result", {"coverage": {"status": "covered", "events_in_window": 0, "gap_count": 0}}),
        ("result", {"coverage": {"status": "covered", "events_in_window": 1, "gap_count": 1}}),
        ("failure", {"cost_usd": 1}),
        ("failure", {"coverage": None}),
    ],
)
def test_even_a_matching_digest_cannot_waive_validation(
    saved: dict[str, Any], tmp_path: Path, location: str, changes: dict[str, object]
) -> None:
    rows = saved["observations"]
    targets = {
        "run": saved,
        "row": rows[1],
        "result": rows[1]["result"],
        "failure": rows[0]["result"],
    }
    targets[location].update(changes)
    with pytest.raises(ReportError) as exc:
        _export_test_data(tmp_path, json.dumps(saved).encode())
    assert MARKER not in str(exc.value)
    assert not (tmp_path / "output.json").exists()


@pytest.mark.parametrize("missing", ["coverage", "cost_usd", "elapsed_ms", "returned_count"])
def test_cannot_fill_in_missing_evidence_or_cost(
    saved: dict[str, Any], tmp_path: Path, missing: str
) -> None:
    del saved["observations"][1]["result"][missing]
    with pytest.raises(ReportError):
        _export_test_data(tmp_path, json.dumps(saved).encode())
    assert not (tmp_path / "output.json").exists()


@pytest.mark.parametrize(
    "raw",
    [
        b"\xff",
        b"[" * 2000,
        FIXTURE.read_bytes().replace(b'"cost_usd": 0', b'"cost_usd": 1, "cost_usd": 0', 1),
        FIXTURE.read_bytes().replace(b'"cost_usd": 0', b'"cost_usd": NaN', 1),
        FIXTURE.read_bytes() + b" " * (1024 * 1024),
    ],
    ids=["utf8", "nested", "duplicate", "nan", "size"],
)
def test_malformed_inputs_leave_no_report_input_file(tmp_path: Path, raw: bytes) -> None:
    with pytest.raises(ReportError):
        _export_test_data(tmp_path, raw)
    assert not (tmp_path / "output.json").exists()
