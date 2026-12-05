# G4L3BR34K

A blue-team harness for AI agents. Pronounced "Galebreak": what breaks the gale.

T3MP3ST hands an AI coding agent an attack arsenal. G4L3BR34K is the other side
of that idea. It gives your agent defensive tools, the working rules of a careful
analyst, and a case file that records every step. The agent can then investigate
and respond to attacks on systems you own. Every claim about how well it works
comes with benchmark numbers you can reproduce.

> **Status: release 0.1 in progress.** Parts of the core exist: risk labels, the
> policy engine, the autonomy controller, the case file and the replay store. The
> MCP server, evidence rules, tools and agent adapters are not built yet. Start
> with [ROADMAP.md](ROADMAP.md).

## Why

AI agents already do security work, but they repeat the same mistakes. Published
benchmarks show agents that:

- treat an empty search result as proof that nothing happened
- stop investigating before they have looked everywhere
- change a correct verdict after reviewing their own work in the same context
- follow instructions that an attacker planted in log data
- act too fast. In the OpenSec benchmark, three frontier models took at least one
  wrong containment action in 82.5% to 97.5% of episodes.

A bigger model has not fixed this. Structure has. One study cut missed attacks from
40.4% to 3.1% by changing how the agent works, with the same models. G4L3BR34K
builds that structure into the tools, so it applies to any agent.

Sources for these numbers are in [docs/BENCHMARKS.md](docs/BENCHMARKS.md).

## How it works

G4L3BR34K has no AI model of its own. You bring the agent: Claude Code, Codex,
Hermes Agent, or another agent that supports MCP (Model Context Protocol, the
standard way to give AI agents tools). G4L3BR34K runs around it:

- **Sandbox.** In harness mode the agent runs in a container. The only way it can
  reach logs, hosts or programs is through G4L3BR34K.
- **Tools.** Real defensive programs such as Hayabusa, Chainsaw, Sigma, Zeek,
  Suricata, YARA, capa, Volatility 3 and Velociraptor, plus any program you add.
  Every tool carries a risk label.
- **Rules.** The analyst's discipline, enforced in code. An empty result is checked
  against log coverage before it counts. Closing an alert needs more evidence than
  escalating it. An action against a host needs evidence about that host.
- **Case file.** An append-only, hash-chained record of every query, finding,
  decision and action.
- **Autonomy setting.** You decide how much the agent may do without asking.

A short example. An alert says: suspicious PowerShell on laptop WS-12. The agent
searches through G4L3BR34K and gets nothing back. G4L3BR34K adds that Sysmon
logs for WS-12 are missing for that hour, so the result is "unknown", not "clean".
The agent wants to close the alert. G4L3BR34K refuses until the agent cites
evidence. Every step lands in the case file, and the final report links each
conclusion to the events behind it.

You can also add G4L3BR34K to your own agent as a plain MCP plugin. That is the
quickest way to try it, but the agent keeps its other tools, so the rules only
cover what goes through G4L3BR34K. Harness mode is the mode that enforces them.

More detail: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Autonomy levels

| Level | What the agent may do |
| --- | --- |
| `observe` | Read and investigate only. This is the default. |
| `propose` | Recommend changes. A human approves each one. |
| `auto` | Run pre-approved, reversible changes. Ask for everything else. |
| `full` | Run every change within scope without asking. |

At every level, changes only touch hosts you put in scope, each change is logged
with how to undo it, the evidence rules still apply, and a stop switch halts the
agent. G4L3BR34K may lower its own autonomy level. Only a human can raise it.

## What 1.0 includes

- **Agents:** Claude Code, Codex and Hermes Agent, plus other agents through MCP.
- **Packs:** investigation and hunting in Windows logs, response, detection
  engineering, forensics and incident response, network, security posture
  (including post-quantum cryptography readiness), and an arena.
- **Arena:** G4L3BR34K defends an isolated lab against T3MP3ST and against
  scripted attacks from Atomic Red Team and Caldera.
- **Lab:** a local environment you can attack, defend and change safely.
- **Benchmarks:** measured results on every benchmark in
  [docs/BENCHMARKS.md](docs/BENCHMARKS.md), with and without G4L3BR34K.

## Use it only where you are allowed to

G4L3BR34K can change systems. Only point it at systems you own or have written
permission to defend. Start in the included lab. You are responsible for what your
agent does with it.

## Documents

| File | What it covers |
| --- | --- |
| [ROADMAP.md](ROADMAP.md) | Build order and exit criteria for each release |
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | Components, rules, risk labels, autonomy |
| [docs/BENCHMARKS.md](docs/BENCHMARKS.md) | Benchmarks and measurement rules |
| [docs/DECISIONS.md](docs/DECISIONS.md) | Design decisions and the reasons for them |
| [CONTRIBUTING.md](CONTRIBUTING.md) | How to contribute |
| [AGENTS.md](AGENTS.md) | Rules for AI coding agents working on this repository |
| [SECURITY.md](SECURITY.md) | How to report a vulnerability, and safe use |
| [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) | How we treat each other |

## License

Apache License 2.0. See [LICENSE](LICENSE). Third-party tools keep their own
licenses. G4L3BR34K runs GPL and AGPL tools as separate programs and does not
include their code.

## Inspiration and credits

- [T3MP3ST](https://github.com/elder-plinius/T3MP3ST), the offensive harness that
  started the idea.
- The research that shaped the rules: AIDA and ALERT-BENCH, OpenSec, the Cyber
  Defense Benchmark, Poisoning the Watchtower, and CaMeL. Links are in
  [docs/BENCHMARKS.md](docs/BENCHMARKS.md).
# G4L3BR34K

A blue-team harness for AI agents. Pronounced "Galebreak": what breaks the gale.

T3MP3ST hands an AI coding agent an attack arsenal. G4L3BR34K is the other side
of that idea. It gives your agent defensive tools, the working rules of a careful
analyst, and a case file that records every step. The agent can then investigate
and respond to attacks on systems you own. Every claim about how well it works
comes with benchmark numbers you can reproduce.

> **Status: early design. There is no code yet.** The files in this repository
> describe what we are building and how we work. Start with [ROADMAP.md](ROADMAP.md).

## Why

AI agents already do security work, but they repeat the same mistakes. Published
benchmarks show agents that:

- treat an empty search result as proof that nothing happened
- stop investigating before they have looked everywhere
- change a correct verdict after reviewing their own work in the same context
- follow instructions that an attacker planted in log data
- act too fast. In the OpenSec benchmark, three frontier models took at least one
  wrong containment action in 82.5% to 97.5% of episodes.

A bigger model has not fixed this. Structure has. One study cut missed attacks from
40.4% to 3.1% by changing how the agent works, with the same models. G4L3BR34K
builds that structure into the tools, so it applies to any agent.

Sources for these numbers are in [docs/BENCHMARKS.md](docs/BENCHMARKS.md).

## How it works

G4L3BR34K has no AI model of its own. You bring the agent: Claude Code, Codex,
Hermes Agent, or another agent that supports MCP (Model Context Protocol, the
standard way to give AI agents tools). G4L3BR34K runs around it:

- **Sandbox.** In harness mode the agent runs in a container. The only way it can
  reach logs, hosts or programs is through G4L3BR34K.
- **Tools.** Real defensive programs such as Hayabusa, Chainsaw, Sigma, Zeek,
  Suricata, YARA, capa, Volatility 3 and Velociraptor, plus any program you add.
  Every tool carries a risk label.
- **Rules.** The analyst's discipline, enforced in code. An empty result is checked
  against log coverage before it counts. Closing an alert needs more evidence than
  escalating it. An action against a host needs evidence about that host.
- **Case file.** An append-only, hash-chained record of every query, finding,
  decision and action.
- **Autonomy setting.** You decide how much the agent may do without asking.

A short example. An alert says: suspicious PowerShell on laptop WS-12. The agent
searches through G4L3BR34K and gets nothing back. G4L3BR34K adds that Sysmon
logs for WS-12 are missing for that hour, so the result is "unknown", not "clean".
The agent wants to close the alert. G4L3BR34K refuses until the agent cites
evidence. Every step lands in the case file, and the final report links each
conclusion to the events behind it.

You can also add G4L3BR34K to your own agent as a plain MCP plugin. That is the
quickest way to try it, but the agent keeps its other tools, so the rules only
cover what goes through G4L3BR34K. Harness mode is the mode that enforces them.

More detail: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Autonomy levels

| Level | What the agent may do |
| --- | --- |
| `observe` | Read and investigate only. This is the default. |
| `propose` | Recommend changes. A human approves each one. |
| `auto` | Run pre-approved, reversible changes. Ask for everything else. |
| `full` | Run every change within scope without asking. |

At every level, changes only touch hosts you put in scope, each change is logged
with how to undo it, the evidence rules still apply, and a stop switch halts the
agent. G4L3BR34K may lower its own autonomy level. Only a human can raise it.

## What 1.0 includes

- **Agents:** Claude Code, Codex and Hermes Agent, plus other agents through MCP.
- **Packs:** investigation and hunting in Windows logs, response, detection
  engineering, forensics and incident response, network, security posture
  (including post-quantum cryptography readiness), and an arena.
- **Arena:** G4L3BR34K defends an isolated lab against T3MP3ST and against
  scripted attacks from Atomic Red Team and Caldera.
- **Lab:** a local environment you can attack, defend and change safely.
- **Benchmarks:** measured results on every benchmark in
  [docs/BENCHMARKS.md](docs/BENCHMARKS.md), with and without G4L3BR34K.

## Use it only where you are allowed to

G4L3BR34K can change systems. Only point it at systems you own or have written
permission to defend. Start in the included lab. You are responsible for what your
agent does with it.

## Documents

| File | What it covers |
| --- | --- |
| [ROADMAP.md](ROADMAP.md) | Build order and exit criteria for each release |
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | Components, rules, risk labels, autonomy |
| [docs/BENCHMARKS.md](docs/BENCHMARKS.md) | Benchmarks and measurement rules |
| [docs/DECISIONS.md](docs/DECISIONS.md) | Design decisions and the reasons for them |
| [CONTRIBUTING.md](CONTRIBUTING.md) | How to contribute |
| [AGENTS.md](AGENTS.md) | Rules for AI coding agents working on this repository |
| [SECURITY.md](SECURITY.md) | How to report a vulnerability, and safe use |
| [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) | How we treat each other |

## License

Apache License 2.0. See [LICENSE](LICENSE). Third-party tools keep their own
licenses. G4L3BR34K runs GPL and AGPL tools as separate programs and does not
include their code.

## Inspiration and credits

- [T3MP3ST](https://github.com/elder-plinius/T3MP3ST), the offensive harness that
  started the idea.
- The research that shaped the rules: AIDA and ALERT-BENCH, OpenSec, the Cyber
  Defense Benchmark, Poisoning the Watchtower, and CaMeL. Links are in
  [docs/BENCHMARKS.md](docs/BENCHMARKS.md).
