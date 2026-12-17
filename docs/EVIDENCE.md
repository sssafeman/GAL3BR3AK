# Case evidence for the MCP transport

The [local MCP server](ARCHITECTURE.md#local-replay-server) creates the service
when the operator starts an investigation. It sends each call through this
service once. The server returns `structuredContent` and a matching JSON text
block. A blocked R2 proposal has `isError: true` and `allowed: false`.
Only a successful call with an exact `true` decision accepts a proposal.
This records an assessment. It cannot change a host or close an alert.

## Local integration

Create one service per investigation. Trusted setup supplies the case file,
autonomy controller, scope and replay store. Keep calls on the store's thread.

```python
from g4l3br34k.core.tools import CallStatus
from g4l3br34k.evidence import EvidenceService

service = EvidenceService(case_file=case_file, controller=controller, scope=scope, store=store)
specs = service.specs()
result = service.call(name, arguments)
```

Build tool schemas from `service.specs()` or `service.get(name)`. Dispatch every
call through `service.call(name, arguments)`. The service owns the registry.
It runs all three tools under the same policy and records calls and results.
Never invoke a spec's handler from the transport.

## Results

The service returns a `CallOutcome`. Only `CallStatus.OK` carries data.
Use `dict(result.data)` to serialize it. The `entry_hash` identifies the last
record for the call. A case file or I/O exception must stop the operation.
Keep exception messages out of agent responses.

- `replay_coverage` returns the usual coverage report. It issues no evidence.
- `replay_query` adds `r1` to the usual query data. Its fields are `outcome`,
  `reason` and `evidence_id`. The outcome is `found`, `not_found` or `unknown`.
  An unknown result has a null ID. A contradictory coverage report returns
  an error with no data.
- `alert_verdict` takes a `verdict` of `escalate` or `dismiss` and an
  `evidence_ids` list of 1 to 100 integers issued by this service. The result
  contains `allowed` and `reason`. A successful check can block a verdict.
  This tool only evaluates the proposal. It performs no response action.

```python
allowed = False
if result.tool == "replay_query" and result.status is CallStatus.OK:
    if result.data["r1"]["outcome"] == "found":
        evidence_id = result.data["r1"]["evidence_id"]
        decision = service.call(
            "alert_verdict", {"verdict": "escalate", "evidence_ids": [evidence_id]}
        )
        allowed = decision.status is CallStatus.OK and decision.data["allowed"] is True
```

## Provenance and audit

Before projection, both replay adapters check that coverage matches the
requested host without case, the exact channel and both UTC time bounds.
A mismatch fails the call before R1 can issue an ID. R1 uses the recorded
match count and the coverage from that same query.
The `r1_result` entry links to the registry's `tool_result`, which links to its
authorized `tool_call`. An inconsistent result produces an `r1_error` entry.
Only a recorded positive or covered negative earns an opaque ID. Each ID
is an integer between 1 and 2^53 minus 1 for exact JSON round trips.

IDs expire with the service. Reopening a case preserves its audit trail.
Run fresh queries to obtain new IDs. This prevents a fabricated case entry
from issuing evidence simply by appearing in a valid hash chain.

One unissued ID blocks the whole request. The service resolves issued IDs
against the verified current case and passes the corresponding R1 hashes
and outcomes to R2. It credits each distinct search once, in case order.
The search key uses the lower-case host, exact channel, UTC window and set
of event IDs. Changing the return limit gives no extra credit. Identical
non-empty sets of event references also count once.

The verdict's `tool_result` records the rule, proposed verdict, credited R1
hashes, decision and reason. The agent cannot supply case hashes, outcomes,
thresholds or approvals. See [D13 to D15](DECISIONS.md) for the underlying rules.

## Offline closure checks

Use the same service to resolve evidence for an [R4 closure sweep](CLOSURE.md).
Trusted setup supplies the triggering R1 hash, the area for each eligible
R1 hash and the checklist. `service.resolve_sweep` checks the selected IDs
against the verified case and returns observations for the checklist rule.
Failed queries and unknown results earn no credit.

An allowed R2 verdict can still lack a required check. A complete sweep cannot
override a blocked verdict. Neither the CLI nor MCP exposes R4.
