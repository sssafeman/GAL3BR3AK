# Roadmap

Version 1.0 is the full project described in [README.md](README.md). The releases
before it are the build order. They follow dependencies: everything sits on the
core, so the core comes first. After release 0.2, packs can be built in parallel.

There are no dates. A release is done when its exit criteria are met and verified.

## 0.1 Core and first investigation

- MCP server, targeting MCP specification 2026-07-28
- Case file: append-only, hash-chained JSON Lines
- Evidence rules R1 (coverage) and R2 (asymmetric verdicts)
- Replay store for Windows Security and Sysmon logs
- Read tools: closed-schema log queries, Hayabusa, Chainsaw, Sigma
- Agent adapters for Claude Code, Codex and Hermes Agent, in harness mode
- Autonomy level `observe`
- Choice of evaluation framework (Harbor or Inspect), recorded in
  [docs/DECISIONS.md](docs/DECISIONS.md)

Exit criteria:

- The Cyber Defense Benchmark sample runs end to end, with and without Breakwater,
  for at least one agent.
- Tests prove the case file rejects edits and that R1 and R2 block what they should.

## 0.2 Response and autonomy

- Risk labels on every tool, policy engine, scope configuration
- All four autonomy levels, the stop switch, and undo records
- Evidence rule R3 (evidence before action)
- Lab with hosts the agent may change
- Response tools in the lab: block an address, isolate a host, disable an account

Exit criteria:

- OpenSec-style scenarios report containment rate, false-positive containment rate,
  evidence-gated action rate and blast radius.
- Tests prove that no action outside scope runs at any autonomy level.

## 0.3 Measurement

- Benchmark adapters on the chosen framework
- Full Cyber Defense Benchmark set (requested from its authors) and ExCyTIn-Bench
- Adversarial telemetry variants based on published injection techniques
- Benign confounders: normal admin activity recorded in the lab
- Evidence rules R4 (closure sweep), R5 (independent review) and R6 (untrusted
  content)
- A script that rebuilds every published number from saved runs

Exit criteria:

- A published baseline table: each agent with and without Breakwater, three seeds,
  cost and spend caps stated.

## 0.4 Packs

These can run in parallel, one owner each.

- Detection engineering, measured on CTI-REALM
- Forensics and incident response, measured on SecRespond and the Sec-ACE defense
  track
- Network, with Zeek, Suricata and tshark
- Posture, with CBOMkit tooling and NIST IR 8547 timelines for post-quantum
  readiness

Exit criteria for each pack: its tools have adapters and tests, its playbooks run in
harness mode, and its benchmark results are published next to a baseline.

## 0.5 Arena

- Isolated lab network with no route to the internet or to the host machine
- Attack side: Atomic Red Team and Caldera as a fixed, repeatable baseline, and
  T3MP3ST as an adaptive attacker
- Scoring: detection, time to detect, correct and wrong containment, service health

Exit criteria:

- Repeatable matches against both attack sides, with published results.

## 1.0 Everything, measured

- Every pack above, every benchmark in [docs/BENCHMARKS.md](docs/BENCHMARKS.md)
- Stable formats for tool adapters, packs and case files
- Complete user and contributor documentation
- An independent security review of the policy engine, sandbox and case file

## Owners

| Area | Owner |
| --- | --- |
| Core | open |
| Response and lab | open |
| Measurement | open |
| Detection engineering | open |
| Forensics and incident response | open |
| Network | open |
| Posture and post-quantum | open |
| Arena | open |

To take an area, open an issue and say so.
