# Architecture

This document describes the design. The risk labels, policy engine, autonomy
controller, case file, replay store and tool registry are built. The registry
runs two read-only replay tools: `replay_query` and `replay_coverage`. Evidence
rules R1 and R2 are implemented in core. The offline response simulation checks
R3 against synthetic observations. The MCP server and agent adapters are still
planned. When code and this document disagree, fix one of them in the same pull
request.

## The idea in one paragraph

The agent is the brain. G4L3BR34K is everything around it: the sandbox, the
tools, the rules, the case file and the autonomy setting. G4L3BR34K never asks
the agent to be careful. It makes careless steps impossible or visible.

## Two ways to run it

| Mode | How it works | What it guarantees |
| --- | --- | --- |
| Plugin mode | You add the G4L3BR34K MCP server to your own agent. | Rules apply to calls that go through G4L3BR34K. The agent keeps its own shell and tools, so it can go around them. |
| Harness mode | G4L3BR34K starts the agent in a container. The agent's only network route is the G4L3BR34K MCP server. | Every action goes through G4L3BR34K, so every rule applies. |

Benchmark results are only reported for harness mode.

## Components

```
            you (CLI, config, approvals, stop switch)
                              |
   +--------------------------v---------------------------+
   |                      G4L3BR34K                       |
   |                                                       |
   |  agent adapters ---> MCP server ---> policy engine    |
   |  (Claude Code,          |                 |           |
   |   Codex, Hermes)        |           evidence rules     |
   |                         v                 |           |
   |                   tool adapters <---------+           |
   |                         |                             |
   |                     case file  (append-only)          |
   +-------------------------|-----------------------------+
                             v
          sandboxed tool runs, replay data, lab hosts
```

1. **Agent adapters.** Start a supported agent in headless mode inside a
   container, connect it to the MCP server, and give it the playbook for the task.
   One adapter per agent.
2. **MCP server.** The only interface the agent sees in harness mode. It lists the
   tools that the current autonomy level and scope allow.
3. **Tool adapters.** One adapter per program or API. An adapter declares the
   program and its pinned version, an input schema, an output parser, a risk label,
   and, for changes, how to undo them. Adding a tool means adding one adapter.
4. **Policy engine.** Decides for every call: allow, ask a human, or deny. It uses
   the autonomy level, the risk label, the scope and the evidence rules.
5. **Evidence rules.** The analyst's discipline, enforced in code. See below.
6. **Case file.** Records every query, result summary, finding, decision, approval,
   action and undo step. See below.
7. **Sandbox.** Containers for the agent and for every tool run. Evidence is
   mounted read-only. Tools never get write access to original evidence.
8. **Lab.** A local container network with hosts that the agent may change. Used
   for response testing and for the arena.
9. **Evaluation.** Benchmark adapters that run on an existing evaluation framework
   (Harbor or Inspect, decided in release 0.1). See [BENCHMARKS.md](BENCHMARKS.md).

## Risk labels

Every tool adapter must declare exactly one label.

| Label | Meaning | Examples |
| --- | --- | --- |
| `read` | Reads data. Changes nothing. | Query logs, run Hayabusa on a copy, YARA scan |
| `external` | Sends data off the machine. | Hash lookup on an online service |
| `reversible` | Changes something that can be undone. | Block an IP, isolate a host, disable an account |
| `irreversible` | Changes something that cannot be fully undone. | Delete a file, kill a process, wipe a host |

## Autonomy levels

| Label | `observe` | `propose` | `auto` | `full` |
| --- | --- | --- | --- | --- |
| `read` | allow | allow | allow | allow |
| `external` | ask | ask | allow if on the allowlist, else ask | allow |
| `reversible` | deny | ask | allow if pre-approved, else ask | allow |
| `irreversible` | deny | ask | ask | allow |

Rules that apply at every level:

- Changes only touch hosts and accounts in the configured scope. Anything else is
  denied, not asked.
- Every change is recorded with its undo step before it runs.
- Evidence rules still apply. Full autonomy removes the human approval step. It
  does not remove the need for evidence.
- A stop switch halts the agent and blocks new actions immediately.
- G4L3BR34K may lower its own autonomy level, for example after a rule violation.
  Only a human can raise it.

## Evidence rules

R1 and R2 are standalone functions. The MCP server will apply them and record
results in the case file. R3 currently applies only to the offline simulation.
R4 to R6 are still planned.

| Rule | What the rule requires |
| --- | --- |
| R1 Coverage | A search with no matches counts as "not found" only when the source covers the host, channel and window. Otherwise the result is "unknown". |
| R2 Asymmetric verdicts | Dismissing an alert needs more cited evidence than escalating it. A dismissal must cite a covered negative result. |
| R3 Evidence before action | An action against a host, account or address needs case-file evidence about that same target. |
| R4 Closure sweep | Closing a case needs checks beyond the triggering alert, guided by a MITRE ATT&CK tactic checklist. |
| R5 Independent review | Proposed verdicts and actions go to a challenger in a separate context. A judge settles disagreements. Requires harness mode. |
| R6 Untrusted content | Log fields come back as parsed, typed values by default. Raw text needs an explicit call, and that call is recorded. |

Where the rules come from:

- R1, R2 and R5 follow the failure analysis and the AIDA workflow in
  "From Investigation Failures to Reliable SOC Agents" (arXiv 2610.10608).
- R3 follows OpenSec's evidence-gated action rate (arXiv 2601.21083).
- R6 follows the injection results in "Poisoning the Watchtower"
  (arXiv 2605.24421) and the control-flow separation idea in CaMeL
  (arXiv 2503.18813). R6 reduces exposure. It does not make injection impossible,
  and we measure it instead of assuming it works.

## Offline response simulation

Run `uv run python examples/simulated_response.py` from the repository root.
The example uses a temporary case file. It checks three denials, applies three
simulated changes and undoes each one. It verifies the hash chain before the
temporary directory closes. It never contacts a host or changes a real system.

`ResponseSimulation` in `tools/simulated_response.py` owns a separate registry.
Trusted setup supplies a fixed map from positive record IDs to synthetic targets.
Use one writer per case. Call every tool through `simulation.registry.call`.

| Target kind | Apply | Reverse |
| --- | --- | --- |
| Host | `sim_isolate_host` | `sim_release_host` |
| Account | `sim_disable_account` | `sim_enable_account` |
| Address | `sim_block_address` | `sim_unblock_address` |

First call `sim_observe` with a `record_id`. This read records the parsed subject
and a synthetic event reference. Each change takes one `target`. R3 requires a
positive observation in this case for the same target kind and normalised name.
The caller cannot supply evidence or an approval in the tool arguments.

A change adapter may declare a read-only `check_change` function. The registry
passes it normalised arguments and verified case entries after the initial policy
check. It can only deny a change. A denial takes precedence over approval.
The registry uses fixed messages for the predefined `MISSING_TARGET_EVIDENCE`
and `STALE_UNDO` results. Other denials and failed checks get generic messages.
The registry never copies a check's free text into the case or response.

The controller counts transitions of the autonomy level and stop switch.
The registry checks for a transition after the evidence check. It runs policy
again immediately before dispatch, after recording any undo plan. A changed
decision or transition invalidates the call, even if the old level returns.
The registry records a denial and skips the handler. A retry goes through
policy again and needs a new approval if policy asks for one.

Only successful results with a matching call and undo record contribute to
`simulation.state`. Stored changes require a normalised `target` and allow only
`if_current` as an optional argument. An `allow` record must have a null
`approved_by`. An `ask` record needs a nonblank approver to establish a change.
Each result cites its observation by case entry hash. To undo
a successful call, pass the recorded `undo_tool` and `undo_arguments` back through
the registry. The `if_current` hash binds that plan to the latest successful
change on that subject. Repeating a change preserves the prior state on undo.
Each direction needs its own policy approval when the policy calls for one.

## Case file

- One case file per investigation, stored as JSON Lines.
- Append-only. Each entry includes the hash of the previous entry, so later edits
  are detectable.
- Entries reference events by ID and store parsed fields. They never store quoted
  free text from logs, because a challenger or judge reads the same file.
- The final report is generated from the case file. Every conclusion links to the
  entries behind it.

## Packs

A pack bundles tool adapters, playbooks and benchmark adapters for one kind of
work. All packs share the core above.

| Pack | Example tools | Benchmarks |
| --- | --- | --- |
| Investigation and hunting | Replay store, Hayabusa, Chainsaw, Sigma | Cyber Defense Benchmark, ExCyTIn-Bench |
| Response | Lab firewall, host isolation, account control | OpenSec-style scenarios |
| Detection engineering | Sigma, pySigma | CTI-REALM |
| Forensics and incident response | Volatility 3, Velociraptor, YARA, capa | SecRespond, Sec-ACE defense |
| Network | Zeek, Suricata, tshark | SOCBench-style scenarios |
| Posture | CBOMkit, cbomkit-theia, sonar-cryptography | Own scenarios against NIST IR 8547 |
| Arena | T3MP3ST, Atomic Red Team, Caldera (attack side) | Own red-versus-blue scoring |

## Planned repository layout

Directories are created when their first code lands.

```
src/g4l3br34k/
  core/         policy engine, evidence rules, case file, scope, autonomy
  replay/       replay store for recorded telemetry
  mcp/          MCP server
  agents/       agent adapters
  tools/        tool adapters
  packs/        playbooks and pack configuration
  eval/         benchmark adapters and scoring
lab/            container definitions for the lab and the arena
tests/
docs/
```
