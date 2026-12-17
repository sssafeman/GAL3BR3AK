# Offline detection pack

Use this pack to test a small event rule against synthetic Windows replay data.
The built-in `interactive_logon` rule selects the `Security` channel, event ID
`4624` and an integer `LogonType` of `2`. The values `"2"` and `2.0` do not match.
The rule describes routine activity. A match alone says nothing about intent.

## Run the example

From the repository root, run these commands with Python 3.12 or newer.

```sh
uv sync --locked
uv run python examples/detection.py
```

The [example](../examples/detection.py) loads the adjacent
[synthetic events](../examples/detection.jsonl) into memory. It uses the default
`observe` level and creates a fresh case file under `cases/`. It prints the case
path, verified head hash and result as JSON. Keep the head hash separately if you
need to check the file later.

## Use the tool

Trusted setup calls `register_detection_pack(registry, store)` from
`g4l3br34k.packs.detection`. Registration adds one read-only tool,
`detection_match` version `1.0.0`. It uses the built-in replay store and the
[pack's fixed rules](../src/g4l3br34k/packs/detection.py). It runs no external
program. It accepts no rule text, expressions, paths or field filters.

Call the tool through `registry.call("detection_match", arguments)`.

| Argument | Meaning |
| --- | --- |
| `rule_id` | Required. The pack currently accepts only `interactive_logon`. |
| `host` | Required. The store ignores case when matching a host. |
| `start`, `end` | Required. Include a timezone. The window includes the start and excludes the end. |
| `limit` | Optional. Set a maximum from 1 to 1000. The default is 100. |

Check the call status first. A rejected, denied or failed call gives no evidence.
On success, the result and the case record contain the rule ID, event references,
returned count, truncation flag, coverage summary and R1 outcome. The tool never
copies event text into either. It applies the rule before the limit. The limit
bounds the references returned, while coverage counts all events in the window
for the selected host and channel.

R1 reports `found` for a match. An empty search gives `not_found` only with
covered data. Partial or missing coverage gives `unknown` for an empty search.
Coverage estimates the available stream. It does not guarantee that every event
contains the field or uses the expected type.

This example exercises the registry locally. It does not implement Sigma, run an
agent, make a verdict or measure CTI-REALM performance.
