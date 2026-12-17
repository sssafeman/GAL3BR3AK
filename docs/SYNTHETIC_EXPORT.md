# Export saved synthetic observations

Use this offline step when a trusted producer saved individual synthetic search
observations. It pairs them for [eval-report](REPLAY_REPORT.md). It calls no
agent, model or replay tool and spends nothing.

## Try the example

After [setup](../CONTRIBUTING.md#development-setup), run these commands from
the repository root. The digest below applies only to the
[synthetic example](../tests/fixtures/synthetic_observations.json).

```sh
mkdir -p runs
uv run --offline --no-sync python -m g4l3br34k.eval.export \
  tests/fixtures/synthetic_observations.json runs/synthetic-export.json \
  --trusted-sha256 18f221f26e508f9e17541714e2be7f72a6d6956bfb696525fe86b3d11ed2a2ac
uv run --offline --no-sync g4l3br34k eval-report runs/synthetic-export.json
```

Choose a fresh destination on each run. The exporter stages the complete
file in the destination directory and creates the new name with a hard link.
Use a local filesystem that supports hard links. The command exits with code 2
on invalid input or a file error. It never replaces an existing path.

## Establish trust before export

Obtain the SHA-256 digest of the exact source bytes from a separate trusted
record. Use 64 lowercase hexadecimal characters. Even a whitespace change
requires a new digest. The exporter hashes and parses the same bytes.

A digest you compute from an unverified file cannot establish trust. A match
with a trusted digest establishes byte identity. It cannot prove that a
producer recorded every observation or ran a genuine investigation.

## Save observations

Use a single UTF-8 JSON object of at most 1 MiB. Use the
[report input fields](REPLAY_REPORT.md#save-the-observations) with two changes.

- Set `schema` to `"g4l3br34k.synthetic-observations.v1"`.
- Replace `pairs` with `observations`, an array of individual saved results.

Keep the shared `agent`, `model`, `budget_ms`, `spend_cap_usd`, `case_ids` and
`seeds`. Only `"simulated"` and `"none"` are valid for the agent and model.
All costs and the spending cap must be integer zero.

Each observation contains exactly `seed`, `case_id`, `side` and `result`.
Provide one `"without"` and one `"with"` observation per declared case and
seed. Include at least three distinct seeds. Each `result` must be a complete
success or error record in the report input format. Preserve recorded errors,
timings, returned counts and coverage. The exporter rejects duplicate keys,
missing rows, extra fields and caller-supplied verdicts.

Use `coverage: null` for a search with no coverage check. A coverage object
must include its recorded status, event count and gap count. The exporter
never guesses a status. Only the report applies R1. Empty results with
missing, partial or absent coverage stay unknown. The current replay query
case-file summary lacks coverage status and cannot supply this input alone.

## Check the result

The exporter sorts the seeds, case IDs and pairs. It writes compact JSON.
The SHA-256 of that output matches the report's `input_sha256`. The source
digest and output digest identify different files. Preserve the source and
its trusted digest for reproducibility.

The comparison describes synthetic search outcomes. It supplies no accuracy
estimate, independent score or benchmark result.
