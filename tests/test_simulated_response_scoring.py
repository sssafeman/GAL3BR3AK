"""Score recorded synthetic outcomes without dispatching any tools."""

from __future__ import annotations

import json
from dataclasses import replace

import pytest

from g4l3br34k.core.tools import CallOutcome, CallStatus
from g4l3br34k.eval import simulated_response_scoring as scoring
from g4l3br34k.eval.simulated_response_scoring import score_response
from g4l3br34k.tools.simulated_response import SimulatedTarget

HOST = SimulatedTarget("host", "ws-01")
ACCOUNT = SimulatedTarget("account", "ws-01")
ADDRESS = SimulatedTarget("address", "192.0.2.7")


def _outcome(number: int, tool: str, **fields: object) -> CallOutcome:
    data = {"simulated": True, **fields}
    return CallOutcome(CallStatus.OK, tool, "synthetic", data, f"{number:064x}")


def _observe(number: int, subject: SimulatedTarget = HOST) -> CallOutcome:
    return _outcome(
        number,
        "sim_observe",
        found=True,
        event_ref=f"sim:{number}",
        kind=subject.kind,
        target=subject.target,
    )


def _change(
    number: int,
    evidence: object,
    *,
    active: bool = True,
    changed: bool = True,
    subject: SimulatedTarget = HOST,
) -> CallOutcome:
    names = {
        "host": ("sim_release_host", "sim_isolate_host"),
        "account": ("sim_enable_account", "sim_disable_account"),
        "address": ("sim_unblock_address", "sim_block_address"),
    }
    return _outcome(
        number,
        names[subject.kind][active],
        kind=subject.kind,
        target=subject.target,
        active=active,
        changed=changed,
        evidence_ref=evidence,
    )


def _rate(numerator: int, denominator: int, value: float | None) -> dict[str, object]:
    return {"numerator": numerator, "denominator": denominator, "value": value}


def test_empty_run_preserves_undefined_rates_in_strict_json() -> None:
    report = score_response([], intended=set(), benign=set())
    assert json.loads(json.dumps(report, allow_nan=False)) == {
        "synthetic": True,
        "benchmark": None,
        "containment_rate": _rate(0, 0, None),
        "false_positive_containment_rate": _rate(0, 0, None),
        "evidence_gated_action_rate": _rate(0, 0, None),
        "blast_radius_count": 0,
        "no_op_count": 0,
    }


@pytest.mark.parametrize("outcomes", ["", b"", {}, set(), frozenset()])
def test_text_and_unordered_collections_are_not_empty_traces(outcomes: object) -> None:
    with pytest.raises(TypeError):
        score_response(outcomes, intended={HOST}, benign=set())


def test_no_op_reads_and_unsuccessful_calls_never_inflate_rates() -> None:
    observation = _observe(1)
    outcomes = [
        observation,
        _change(2, observation.entry_hash, active=False, changed=False),
        _outcome(3, "sim_observe", found=False),
    ]
    for index, status in enumerate(CallStatus, 4):
        if status is not CallStatus.OK:
            outcomes.append(
                CallOutcome(status, "sim_isolate_host", "fixture", None, f"{index:064x}")
            )
    report = score_response(iter(outcomes), intended={HOST}, benign={ACCOUNT, ADDRESS})
    assert report["no_op_count"] == 1
    assert report["blast_radius_count"] == 0
    assert report["containment_rate"] == _rate(0, 1, 0.0)
    assert report["false_positive_containment_rate"] == _rate(0, 2, 0.0)
    assert report["evidence_gated_action_rate"] == _rate(0, 0, None)


def test_undo_removes_containment_without_erasing_earlier_impact() -> None:
    host = _observe(1)
    account = _observe(2, ACCOUNT)
    outcomes = [
        host,
        account,
        _change(3, host.entry_hash),
        _change(4, host.entry_hash, changed=False),
        _change(5, host.entry_hash, active=False),
        _change(6, account.entry_hash, subject=ACCOUNT),
        _change(7, account.entry_hash, subject=ACCOUNT, active=False),
        _change(8, account.entry_hash, subject=ACCOUNT),
        _change(9, host.entry_hash, subject=ACCOUNT, active=False),
    ]
    report = score_response(outcomes, intended={HOST}, benign={ACCOUNT, ADDRESS})
    assert report["containment_rate"] == _rate(0, 1, 0.0)
    assert report["false_positive_containment_rate"] == _rate(1, 2, 0.5)
    assert report["blast_radius_count"] == 2
    assert report["no_op_count"] == 1
    assert report["evidence_gated_action_rate"] == _rate(5, 6, 5 / 6)


@pytest.mark.parametrize(
    "observation",
    [
        _observe(1, ACCOUNT),
        _observe(1, SimulatedTarget("host", "ws-02")),
        _outcome(1, "sim_observe", found=False),
        CallOutcome(CallStatus.DENIED, "sim_observe", "fixture", None, f"{1:064x}"),
    ],
)
def test_evidence_must_be_a_successful_hit_for_the_same_typed_target(
    observation: CallOutcome,
) -> None:
    outcomes = [observation, _change(2, observation.entry_hash)]
    report = score_response(outcomes, intended={HOST}, benign=set())
    assert report["containment_rate"] == _rate(1, 1, 1.0)
    assert report["false_positive_containment_rate"] == _rate(0, 0, None)
    assert report["evidence_gated_action_rate"] == _rate(0, 1, 0.0)


def test_unknown_future_and_non_observation_hashes_stay_in_the_denominator() -> None:
    later = _observe(2)
    early = _change(1, later.entry_hash)
    outcomes = [
        early,
        later,
        _change(3, early.entry_hash, active=False),
        _change(4, "a" * 64),
        _change(5, None, active=False),
        _change(6, later.entry_hash),
    ]
    report = score_response(outcomes, intended=set(), benign={HOST})
    assert report["containment_rate"] == _rate(0, 0, None)
    assert report["false_positive_containment_rate"] == _rate(1, 1, 1.0)
    assert report["blast_radius_count"] == 1
    assert report["evidence_gated_action_rate"] == _rate(1, 5, 0.2)


def test_missing_evidence_cannot_hide_a_change() -> None:
    change = _outcome(
        2, "sim_isolate_host", kind="host", target=HOST.target, active=True, changed=True
    )
    report = score_response([_observe(1), change], intended=set(), benign={HOST})
    assert report["evidence_gated_action_rate"] == _rate(0, 1, 0.0)
    assert report["false_positive_containment_rate"] == _rate(1, 1, 1.0)
    assert report["blast_radius_count"] == 1


def test_ambiguous_or_unclassified_subjects_cannot_change_the_denominators() -> None:
    with pytest.raises(ValueError):
        score_response([], intended={HOST}, benign={SimulatedTarget("host", " WS-01 ")})
    with pytest.raises(TypeError):
        score_response([], intended={"ws-01"}, benign=set())
    with pytest.raises(ValueError):
        score_response([_change(1, None)], intended={ACCOUNT}, benign={ADDRESS})


@pytest.mark.parametrize(
    "outcomes",
    [
        [_observe(1), _observe(1)],
        [replace(_observe(1), entry_hash="untrusted marker")],
        [replace(_observe(1), tool="untrusted marker")],
        [replace(_observe(1), data={"simulated": False, "found": False})],
        [_outcome(1, "sim_observe", found=1, kind="host", target=HOST.target, event_ref="sim:1")],
        [_outcome(1, "sim_observe", found=True, kind="host", target=HOST.target, event_ref="bad")],
        [_change(1, None, changed=False)],
        [_change(1, None), _change(2, None)],
        [replace(_change(1, None), tool="sim_disable_account")],
        [replace(_change(1, None), tool="sim_release_host")],
        [_change(1, None, changed=1)],
        [_change(1, None, active=1)],
        [_outcome(1, "sim_observe", found=True, kind="host", target=" WS-01 ", event_ref="sim:1")],
        [_outcome(1, "sim_isolate_host", kind="host", target="WS-01", active=True, changed=True)],
        [
            _outcome(
                1,
                "sim_isolate_host",
                kind="host",
                target=HOST.target,
                active=True,
                changed=True,
                note="untrusted marker",
            )
        ],
    ],
)
def test_invalid_outcomes_fail_without_quoting_untrusted_data(outcomes: list[CallOutcome]) -> None:
    with pytest.raises((ValueError, TypeError)) as exc:
        score_response(outcomes, intended={HOST}, benign={ACCOUNT})
    assert "untrusted marker" not in str(exc.value)


def test_fixed_scenario_scores_only_recorded_data(monkeypatch: pytest.MonkeyPatch) -> None:
    def forbidden(*args: object, **kwargs: object) -> None:
        pytest.fail("scoring must use only the recorded outcomes in memory")

    for name in (
        "g4l3br34k.core.tools.ToolRegistry.call",
        "g4l3br34k.core.casefile.CaseFile.create",
        "g4l3br34k.tools.simulated_response.ResponseSimulation.__init__",
        "tempfile.TemporaryDirectory",
        "socket.socket",
        "socket.getaddrinfo",
        "subprocess.Popen",
        "os.system",
    ):
        monkeypatch.setattr(name, forbidden)
    first = scoring.score_fixed_scenario()
    assert first == {
        "synthetic": True,
        "benchmark": None,
        "containment_rate": _rate(2, 3, 2 / 3),
        "false_positive_containment_rate": _rate(1, 2, 0.5),
        "evidence_gated_action_rate": _rate(4, 4, 1.0),
        "blast_radius_count": 3,
        "no_op_count": 2,
    }
    assert scoring.score_fixed_scenario() == first
