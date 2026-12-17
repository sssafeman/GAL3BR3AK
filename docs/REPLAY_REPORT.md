# Compare saved synthetic replay observations

Run this from the repository root after [setup](../CONTRIBUTING.md#development-setup).

```sh
uv run --offline --no-sync g4l3br34k eval-report tests/fixtures/synthetic_replay.json
```

The command reads one local file and writes one JSON report to standard output.
It runs no agent, model, tool or benchmark. It makes no network calls. Invalid
or unreadable input exits with code 2 and produces no partial report.

The [example](../tests/fixtures/synthetic_replay.json) contains invented search
observations and timings for testing the calculation. Both sides are simulated.
Each report sets `benchmark_result` to `false`.

## Save the observations

Use one UTF-8 JSON object up to 1 MiB. Keep local inputs and reports under
`runs/`, which Git ignores. Use only the fields below. Duplicate keys, extra
fields and missing fields are errors. Use JSON integers for numbers. A boolean,
decimal or string cannot stand in for an integer.

| Field | Required value |
| --- | --- |
| `schema` | `"g4l3br34k.synthetic-replay.v1"` |
| `agent`, `model` | `"simulated"`, `"none"` |
| `budget_ms` | Shared time limit for each observation, from 1 to 4294967295 ms |
| `spend_cap_usd` | Integer zero |
| `seeds` | At least three distinct integers from 0 to 4294967295 |
| `case_ids` | One or more distinct case IDs. Each has 1 to 64 ASCII letters, digits or `._-` |
| `pairs` | One object for every combination of seed and case ID |

Each pair has `seed`, `case_id`, `without` and `with`. Use the same synthetic case
for both sides. The last two fields hold the observations for the simulated
baseline and simulated G4L3BR34K condition. Each observation has these fields.

- `status` is `"ok"` or `"error"`.
- `elapsed_ms` is between zero and `budget_ms`, inclusive. Include failed attempts.
- `cost_usd` must be integer zero, even on errors.
- Only an `"ok"` observation includes `returned_count` and `coverage`. Both are required.
  Use the number of returned events from 0 to 1000. Use `null` for a missing
  coverage check.

When present, coverage uses the three fields from [replay queries][queries].
Its `status` is `"covered"`, `"partial"` or `"none"`. The `events_in_window` count
ranges from `returned_count` to 4294967295. The `gap_count` ranges from zero to
`events_in_window + 1`. A covered window needs source events and zero gaps.
An absent stream has zero source events. Leave out event contents, proposed
verdicts, scores and expected findings.

## Read the report

The [report schema](schemas/synthetic-replay-report-v1.schema.json) describes
the output. The command applies [R1](ARCHITECTURE.md#evidence-rules) to both
sides. A positive count gives `found`. An empty result gives `not_found` only
with covered data. All other empty results give `unknown`. A failed observation
counts as `error` and stays in the comparison.

- `by_seed` lists every seed in numeric order. Each side counts one outcome per
  case and sums the recorded time and cost across cases.
- `summary` gives the total, minimum and maximum of those seed values on each side.
- `transitions` counts pairs by outcome. Rows use `without` and columns use
  `with`. For example, `transitions.found.error` counts a match on the baseline
  side paired with an error on the other side. All cells together sum to
  `seed_count * case_count`.
- `input_sha256` identifies the saved observations. Sort seeds and case IDs
  separately and sort pairs by seed then case ID. Hash the compact JSON with
  sorted object keys and no trailing newline. Whitespace and input order do
  not change the result. The digest cannot prove who produced the records.

## Limits

A match establishes no verdict about a host. A change in counts cannot establish
accuracy, improvement, containment or real agent performance. The report checks
the declared pairs and costs. It cannot verify that a run happened or detect a
case omitted from both the manifest and the records.

This command has no benchmark adapter, licensed benchmark data, independent
scorer or verified harness runs. The Cyber Defense Benchmark comparison and
framework choice remain open. See the [measurement rules](BENCHMARKS.md#measurement-rules)
before using any future benchmark results.

The current replay query case-file entry omits coverage status. Even a window
with events and zero gaps can have partial coverage at the start of the window.
A future exporter needs to preserve the status from the trusted query result
alongside the run metadata. Never infer coverage from the case-file counts.

[queries]: DECISIONS.md#d15-replay-query-tools-use-a-closed-schema-2026-12-08
