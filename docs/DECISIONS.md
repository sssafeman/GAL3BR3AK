# Decisions

Short records of design decisions. Add a new entry instead of editing an old one.
If a decision changes, write a new entry that replaces it and say which one.

## D1 Name: Breakwater (2026-12-04)

A breakwater is a wall built out at sea that breaks the waves before they reach
the harbour. T3MP3ST means tempest. Breakwater is what stands against it.
Before the first public release, check trademarks and package names (PyPI,
GitHub organisations) for conflicts.

## D2 License: Apache-2.0 (2026-12-04)

Common for security tools, includes a patent grant, and lets anyone use, change
and build on the project. GPL and AGPL tools stay compatible because Breakwater
runs them as separate programs (see D6).

## D3 Bring your own agent (2026-12-04)

Breakwater does not contain an agent loop or a model. Agents such as Claude Code,
Codex and Hermes Agent already do that well and keep improving. Breakwater's value
is the sandbox, tools, rules, case file and measurement around them.

## D4 MCP is the tool interface (2026-12-04)

All supported agents speak MCP. Target the current specification, 2026-07-28.

## D5 Python, managed with uv (2026-12-04)

Many defensive tools and evaluation frameworks are Python, including pySigma,
Volatility 3 and Inspect. The official MCP SDK has a Python version.

## D6 Third-party tools run as separate programs (2026-12-04)

Hayabusa and MISP are AGPL-3.0. Chainsaw is GPL-3.0. Suricata and Wireshark are
GPL-2.0. Breakwater calls such tools as separate processes and never copies their
code into this repository. The GNU GPL FAQ treats programs that talk through pipes,
sockets and command-line arguments as separate programs in normal cases.

## D7 No benchmark data or real telemetry in the repository (2026-12-04)

Benchmark data is downloaded by scripts that respect its license. Real logs from
real people never enter the repository. Tests use public datasets or synthetic data.

## D8 Default autonomy is `observe` (2026-12-04)

A new user gets a read-only agent. Raising autonomy is an explicit choice. Breakwater
may lower its own level. Only a human can raise it.

## D9 The case file stores references, not quoted log text (2026-12-04)

The challenger and the judge read the same case file. Quoted attacker text would
carry an injection from one agent context to the next.

## D10 Arena attack side (2026-12-04)

T3MP3ST is the adaptive attacker. Atomic Red Team and Caldera provide a fixed
baseline, because a weak attacker would make any defender look good. The attack
side runs only in the isolated lab.

## Open decisions

- Evaluation framework: Harbor or Inspect. Decide in release 0.1, after running the
  Cyber Defense Benchmark sample on both.
- PyPI distribution name. The name `breakwater` is taken by an unrelated coastal
  engineering package (one release, 2020). The repository, the command and the
  import name stay `breakwater`. Decide the distribution name before the first
  PyPI release. Until then, install from Git or the container image.
