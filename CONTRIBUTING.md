# Contributing to G4L3BR34K

Thanks for helping. G4L3BR34K is early, so there is room to own a whole area.

## Ways to help

- **Tool adapters.** Wrap a defensive program so agents can use it safely. This is
  the easiest way to start.
- **Packs.** Own one kind of work, such as forensics, network or detection
  engineering. See the owners table in [ROADMAP.md](ROADMAP.md).
- **Benchmark adapters.** Connect a benchmark from
  [docs/BENCHMARKS.md](docs/BENCHMARKS.md).
- **Core.** The policy engine, evidence rules, case file and sandbox.
- **Docs and tests.**

## Before you start

1. Read [README.md](README.md), [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) and
   [AGENTS.md](AGENTS.md).
2. Open an issue, or comment on an existing one, so two people do not build the
   same thing.
3. For a larger change, describe your plan in the issue and wait for a maintainer
   to agree before you write a lot of code.

## Development setup

You need Python 3.12 or newer and [uv](https://docs.astral.sh/uv/).

```
uv sync                    # create .venv and install the locked dependencies
uv run pytest              # tests
uv run ruff check          # lint
uv run ruff format --check # formatting
uv run g4l3br34k --version # the command
```

CI runs the same four checks on Python 3.12, 3.13 and 3.14. Do not edit
`uv.lock` by hand. A dependency change goes through `uv add` or `uv lock` in its
own pull request.

## Workflow

1. Fork the repository and create a branch from `main`.
2. Keep each pull request to one task.
3. Write tests first. Run them locally before you open the pull request.
4. Use Conventional Commits for messages, for example `fix(core): reject empty scope`.
5. Sign off every commit with `git commit -s`. This certifies the
   [Developer Certificate of Origin](https://developercertificate.org/): you wrote
   the change, or you have the right to submit it under the project's license.
6. Fill in the pull request template, including the exact test command and result.

## Using AI coding agents

AI agents are welcome. [AGENTS.md](AGENTS.md) applies to them, and it applies to you
when you work with them. You are responsible for every line you submit, whoever or
whatever wrote it. Read and understand your change before you open a pull request.

## Adding a tool adapter

A tool adapter must:

- declare the program, its pinned version and where it comes from
- declare exactly one risk label: `read`, `external`, `reversible` or `irreversible`
- define an input schema and parse the output into structured fields
- define an undo step if the label is `reversible`
- run in the sandbox with read-only access to evidence
- come with tests that use public or synthetic data

Call GPL and AGPL programs as separate processes. Never copy their code.

## Adding a benchmark adapter

- Follow the measurement rules in [docs/BENCHMARKS.md](docs/BENCHMARKS.md).
- Never commit the benchmark's data. Write a download script that respects its
  license.
- Record the benchmark's version and license in the adapter.

## Review

- Every pull request needs approval from at least one maintainer.
- Changes to safety controls (policy engine, scope checks, risk labels, evidence
  rules, case file, sandbox, stop switch) need a test proving the control still
  works, and a reviewer who checks that test.

## Code of conduct

This project follows the [Contributor Covenant](CODE_OF_CONDUCT.md).
