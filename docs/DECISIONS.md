# Decisions

Short records of design decisions. Add a new entry instead of editing an old one.
If a decision changes, write a new entry that replaces it and say which one.

## D1 Name: Breakwater (2026-12-04). Replaced by D11.

A breakwater is a wall built out at sea that breaks the waves before they reach
the harbour. T3MP3ST means tempest, so the name was what stands against it.

## D2 License: Apache-2.0 (2026-12-04)

Common for security tools, includes a patent grant, and lets anyone use, change
and build on the project. GPL and AGPL tools stay compatible because GAL3BR3AK
runs them as separate programs (see D6).

## D3 Bring your own agent (2026-12-04)

GAL3BR3AK does not contain an agent loop or a model. Agents such as Claude Code,
Codex and Hermes Agent already do that well and keep improving. GAL3BR3AK's value
is the sandbox, tools, rules, case file and measurement around them.

## D4 MCP is the tool interface (2026-12-04)

All supported agents speak MCP. Target the current specification, 2026-07-28.

## D5 Python, managed with uv (2026-12-04)

Many defensive tools and evaluation frameworks are Python, including pySigma,
Volatility 3 and Inspect. The official MCP SDK has a Python version.

## D6 Third-party tools run as separate programs (2026-12-04)

Hayabusa and MISP are AGPL-3.0. Chainsaw is GPL-3.0. Suricata and Wireshark are
GPL-2.0. GAL3BR3AK calls such tools as separate processes and never copies their
code into this repository. The GNU GPL FAQ treats programs that talk through pipes,
sockets and command-line arguments as separate programs in normal cases.

## D7 No benchmark data or real telemetry in the repository (2026-12-04)

Benchmark data is downloaded by scripts that respect its license. Real logs from
real people never enter the repository. Tests use public datasets or synthetic data.

## D8 Default autonomy is `observe` (2026-12-04)

A new user gets a read-only agent. Raising autonomy is an explicit choice. GAL3BR3AK
may lower its own level. Only a human can raise it.

## D9 The case file stores references, not quoted log text (2026-12-04)

The challenger and the judge read the same case file. Quoted attacker text would
carry an injection from one agent context to the next.

## D10 Arena attack side (2026-12-04)

T3MP3ST is the adaptive attacker. Atomic Red Team and Caldera provide a fixed
baseline, because a weak attacker would make any defender look good. The attack
side runs only in the isolated lab.

## D11 Name: G4L3BR34K (2026-12-04). Replaces D1. Superseded by D17.

Pronounced "Galebreak": what breaks the gale. The leetspeak spelling is a nod to
T3MP3ST, the offensive harness that inspired the project. Breakwater was dropped
because a security company sells a similar agentic AI product under that name.

Name screen on 2026-12-04: no live mark in the USPTO register, the WIPO Global
Brand Database or the Norwegian register (Patentstyret). The only record found
anywhere was an expired 2006 UK mark for textiles. No security product uses the
name. The names are free on PyPI and npm, and as a GitHub organisation.

Identifiers use lowercase `g4l3br34k`: the repository, the Python package and the
command. Prose uses G4L3BR34K.

## D12 Repository stays on the founder's personal account (2026-12-04)

A GitHub organisation adds finer access roles and lets conduct reports reach the
maintainers directly. The project does not need either yet. Collaborators can
still push to a personal-account repository. Conduct reports go to GitHub until
then. Move the repository to an organisation named `gal3br3ak` when the project
needs maintainer roles or private conduct reports. A transfer keeps the history
and redirects old links.

## D13 Evidence rules R1 and R2 are pure functions in core (2026-12-05)

R1 and R2 live in `core/rules.py` as pure functions. They do not read or write
data on their own. The future MCP layer will call them and record each result
in the case file. R1 accepts a coverage record with an exact string `status`,
or `None` when no coverage check was made. Core does not depend on the replay
store.

A citation reference must be a full 64-character lowercase hexadecimal case-file
entry hash. The rules validate the reference syntax only. They cannot prove that
the entry exists. The future MCP layer must construct citations only from
verified, recorded R1 results for the current case. It must not accept references
or outcomes from agent input.

Default R2 thresholds: escalating needs one positive citation. Dismissing needs
three citations, and at least one of them must be a covered negative result. A
citation with outcome `unknown` never counts as evidence. Each citation counts
once. Thresholds that would make dismissing as easy as escalating are rejected.

These defaults are a starting point. Tune them only on training data, never on a
benchmark test split.

## D14 One registry runs every tool call (2026-12-08)

`core/tools.py` holds the tool adapter interface and `ToolRegistry`, the only code
path that runs a tool. A tool declares a name, a pinned version, one risk label, a
closed argument schema and a handler. A reversible tool also declares its undo
step. A change tool names the argument that holds its targets, so scope checks
always see them. The registry passes change targets to the tool in their normal
form (stripped, lower case), so the tool acts on exactly the string that the scope
check approved. After normalisation a target must be an ASCII host, account or
address name (letters, digits and `._:@/\-`, at most 253 characters). Non-ASCII
account names are not supported yet.

The registry records every call in the case file before anything runs. That
includes rejected and denied calls. The undo step is recorded before a reversible
action runs, and the result is recorded after it. A result that the case file
cannot store is not returned to the agent. A deny is always recorded: if the
arguments are too large to store, the entry keeps the decision and drops the
arguments, and nothing runs.

Bad agent input never raises. It returns a rejected outcome, and the reason never
repeats the rejected value, an unknown tool name or an unknown argument name.
Other string arguments are still agent text. Anything that reads the case file
must treat them as data, never as instructions. Errors record the exception class
only, never its message, because tool errors can carry log text.

An approval only turns "ask" into "run". It never overrides "deny".

## D15 Replay query tools use a closed schema (2026-12-08)

Two read-only adapters read an existing `ReplayStore` through `ToolRegistry.call`.
`replay_query` returns matching events. `replay_coverage` returns only coverage.
Both use adapter version `1.0.0` and `RiskLabel.READ`, with no undo step and no
change target.

Every call requires `host`, `channel`, `start` and `end`. The store matches hosts
without case and channels with case. Both bounds need a timezone and the registry
normalises them to UTC. `start` is inclusive and `end` is exclusive. `start` must
be before `end`. An equal or reversed window is an error and reads no events.

`replay_query` also accepts optional `event_ids` and `limit`. `event_ids` holds 1
to 100 IDs from 0 to 65535. Omit it to match any ID. `limit` holds 1 to 1000 and
defaults to 100. The result size is bounded by `limit`. The limit does not bound
how many source events the coverage check reads.

`replay_query` returns `events`, `truncated` and `coverage`. Each event has only
`event_ref`, a UTC ISO 8601 `timestamp` and `event_id`. `coverage` has `status`,
`events_in_window` and `gap_count`. The query record has only `event_refs`,
`returned_count`, `events_in_window` and `gap_count`. `replay_coverage` returns
the same three coverage keys and records only `events_in_window` and `gap_count`.
The registry records the normalised call arguments in its separate `tool_call`
entry.

Stored `timestamp_us` values must be exact integers, and a malformed prebuilt row
fails the call instead of being rounded.

Coverage is an estimate of what the store holds for the selected host and channel
over the window. It counts the whole stream, not only the matching IDs or returned
events. Zero source observations cannot be `covered`. A known stream is `partial`
for such a window, even when it is shorter than the gap threshold. An unknown
stream remains `none`. Zero matching IDs differ from zero source observations,
because an ID filter can return no matches from a covered window. An empty event
list still carries coverage. Coverage and an empty result are not a verdict about
the host. The callers cannot choose a path, database, file, query string or field
filter. This slice adds no pagination, resource budgets or authorization features.

## D16 Local MCP server is a thin stdio adapter (2026-12-08)

The first runtime dependency is the official MCP Python SDK, pinned to
`mcp==2.3.0`. The local server runs on stdio only. It adds no console script, CLI
subcommand, environment configuration, HTTP transport or agent configuration
file.

Trusted startup builds the case file, autonomy controller, scope, replay store
and registry, then passes the registry to `create_server` or `run_stdio`. The
server lists only the registered tool specs and sends every call through
`ToolRegistry.call`. It never constructs a `HumanApproval`. The registry, policy
engine and case file remain authoritative.

The server builds closed JSON Schemas from the adapter parameters for discovery.
The low-level SDK does not validate arguments against that schema, and the server
does not add signature coercion or a second validation path. Rejected input
reaches the registry and comes back as a rejected outcome.

Results carry one fixed text per status and safe structured content with the
status, tool, reason and `entry_hash`. An OK outcome also carries its data. The
server lets case-file failures propagate. It does not return raw arguments,
exception messages, log fields or unknown names. A modern client negotiates
protocol version 2026-07-28.

## D17 Project name: GAL3BR3AK (2026-12-19). Replaces D11.

The spelling changes to GAL3BR3AK. The pronunciation stays Galebreak. The repository is `sssafeman/GAL3BR3AK`. The Python
package, command and MCP server name are `gal3br3ak`. Update imports and
local launch commands before using this checkout.

## Open decisions

- Evaluation framework: Harbor or Inspect. Decide in release 0.1, after running the
  Cyber Defense Benchmark sample on both.
