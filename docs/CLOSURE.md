# R4 closure sweep

`g4l3br34k.closure.r4_closure_sweep` checks whether the investigation covered
every required area beyond the alert. It returns a `RuleResult`. It has no
side effects and cannot close a case. R2 still evaluates the verdict.

Trusted setup supplies the current `case_id`, the triggering entry hash
`trigger_ref` and a non-empty `checklist` tuple. Each area has a distinct
lower-case identifier, for example `account_review` or `log_continuity`.
There is no default checklist.

The caller also supplies `verified`, a tuple of
`SweepEvidence(evidence_id, case_id, area, citation)` records. Only
`evidence_ids`, a tuple of selected integer IDs, can come from the agent.
The gate requires one verified ID per area. Reused IDs or citation hashes,
foreign cases, unknown outcomes and the triggering entry cannot earn credit.
Both a match and a covered negative show that a check ran.

## Resolve evidence for the current case

Use the [evidence service](EVIDENCE.md) that issued the IDs. Trusted setup
supplies `trigger_ref`, the R1 entry hash of the triggering search. It also
maps each eligible R1 entry hash to one area in `areas_by_ref`. Use the
`entry_hash` from a successful replay query. Keep these bindings and the
checklist out of agent input.

```python
from g4l3br34k.closure import r4_closure_sweep

observations = service.resolve_sweep(
    trigger_ref=trigger_ref, areas_by_ref=areas_by_ref, evidence_ids=evidence_ids
)
result = r4_closure_sweep(
    case_id=case_file.case_id,
    trigger_ref=trigger_ref,
    checklist=checklist,
    verified=observations,
    evidence_ids=evidence_ids,
)
```

The resolver checks the active service's receipts against the verified case
chain and returns the observations in case order. It includes the trigger in
the duplicate search and event checks. An unknown ID, unbound area, repeated
area or duplicate search invalidates the whole selection. An empty tuple
gives no credit. Stop on a case integrity error or I/O failure.

Resolution does not dispatch tools, append records or close a case. A future
transport must use the audited policy path to record any closure decision.
