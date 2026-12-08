# Decisions

Short records of design decisions. Add a new entry instead of editing an old one.
If a decision changes, write a new entry that replaces it and say which one.

## D1 Name: Breakwater (2026-12-04). Replaced by D11.

A breakwater is a wall built out at sea that breaks the waves before they reach
the harbour. T3MP3ST means tempest, so the name was what stands against it.

## D2 License: Apache-2.0 (2026-12-04)

Common for security tools, includes a patent grant, and lets anyone use, change
and build on the project. GPL and AGPL tools stay compatible because G4L3BR34K
runs them as separate programs (see D6).

## D3 Bring your own agent (2026-12-04)

G4L3BR34K does not contain an agent loop or a model. Agents such as Claude Code,
Codex and Hermes Agent already do that well and keep improving. G4L3BR34K's value
is the sandbox, tools, rules, case file and measurement around them.

## D4 MCP is the tool interface (2026-12-04)

All supported agents speak MCP. Target the current specification, 2026-07-28.

## D5 Python, managed with uv (2026-12-04)

Many defensive tools and evaluation frameworks are Python, including pySigma,
Volatility 3 and Inspect. The official MCP SDK has a Python version.

## D6 Third-party tools run as separate programs (2026-12-04)

Hayabusa and MISP are AGPL-3.0. Chainsaw is GPL-3.0. Suricata and Wireshark are
GPL-2.0. G4L3BR34K calls such tools as separate processes and never copies their
code into this repository. The GNU GPL FAQ treats programs that talk through pipes,
sockets and command-line arguments as separate programs in normal cases.

## D7 No benchmark data or real telemetry in the repository (2026-12-04)

Benchmark data is downloaded by scripts that respect its license. Real logs from
real people never enter the repository. Tests use public datasets or synthetic data.

## D8 Default autonomy is `observe` (2026-12-04)

A new user gets a read-only agent. Raising autonomy is an explicit choice. G4L3BR34K
may lower its own level. Only a human can raise it.

## D9 The case file stores references, not quoted log text (2026-12-04)

The challenger and the judge read the same case file. Quoted attacker text would
carry an injection from one agent context to the next.

## D10 Arena attack side (2026-12-04)

T3MP3ST is the adaptive attacker. Atomic Red Team and Caldera provide a fixed
baseline, because a weak attacker would make any defender look good. The attack
side runs only in the isolated lab.

## D11 Name: G4L3BR34K (2026-12-04). Replaces D1.

Pronounced "Galebreak": what breaks the gale. The leetspeak spelling is a nod to
T3MP3ST, the offensive harness that inspired the project. G4L3BR34K was dropped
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
then. Move the repository to an organisation named `g4l3br34k` when the project
needs maintainer roles or private conduct reports. A transfer keeps the history
and redirects old links.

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

## Open decisions

- Evaluation framework: Harbor or Inspect. Decide in release 0.1, after running the
  Cyber Defense Benchmark sample on both.
