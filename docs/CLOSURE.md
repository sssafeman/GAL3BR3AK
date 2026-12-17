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

## Integration with the evidence service

The [evidence service](EVIDENCE.md) needs a trusted resolver before a
transport can use R4. It should resolve issued IDs against the verified
current case, keep the existing duplicate search checks and bind each R1
citation to an area using trusted configuration. Exclude the triggering
search and aliases of it. Never build the trusted records from agent input.
Constructing a typed record alone cannot prove its origin.

The future caller must record the R4 decision through the normal audited
policy path. This module adds no transport tool or case file writes.
