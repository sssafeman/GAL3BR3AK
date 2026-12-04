# Benchmarks

Breakwater exists to make agents measurably better at defensive work. This file
lists what we measure against and the rules for measuring.

All facts below were checked on 2026-12-04. Check again before you depend on them,
because licenses and access terms change.

## Measurement rules

1. Compare like with like. Same agent, same model, same budget, with and without
   Breakwater. Report both numbers.
2. Run at least three seeds and report the spread, not only the best run.
3. Report cost and time next to every score.
4. Never tune prompts, playbooks or rules on the test split. Keep a held-out set.
5. Never put answer keys, flags or expected findings into prompts, playbooks,
   tool output or the case file.
6. Turn off tools that would leak the answer key. The Cyber Defense Benchmark
   builds its ground truth from Sigma rules, so Sigma-based tools (Hayabusa,
   Chainsaw, Sigma itself) are disabled in its runs.
7. Every published number must be rebuilt from saved runs by a script in this
   repository.
8. Publish bad results too. A regression is a finding.
9. Do not commit benchmark data. Download scripts fetch it and respect its license.
10. Runs on paid API keys need a spend cap set before the run starts.

## Benchmarks by pack

### Investigation and hunting

| Benchmark | What it tests | Access and license | Notes |
| --- | --- | --- | --- |
| [Cyber Defense Benchmark](https://github.com/simbianai/cyber_defense_benchmark) (Simbian) | Hunting for attacks in raw Windows event logs, without alerts | Harness MIT. A sample ships with the repository. The full dataset is distributed separately. | Paper [arXiv 2604.19533](https://arxiv.org/abs/2604.19533). Public leaderboard on simbian.ai. Sigma leakage, see rule 6. |
| [ExCyTIn-Bench](https://github.com/microsoft/SecRL) (Microsoft) | Multi-step threat investigation over cloud security logs | MIT. Data on [Hugging Face](https://huggingface.co/datasets/anandmudgerikar/excytin-bench), served from MySQL in Docker. | Paper [arXiv 2507.14201](https://arxiv.org/abs/2507.14201). Different log type, which tests whether Breakwater is tuned to one dataset. |

### Response

| Benchmark | What it tests | Access and license | Notes |
| --- | --- | --- | --- |
| [OpenSec](https://github.com/jbarnes850/opensec-env) | Containment decisions while a live attacker advances: containment rate, false-positive rate, evidence-gated action rate, time to first containment, blast radius | The repository had no license on 2026-12-04. Ask the author before reusing code. | Paper [arXiv 2601.21083](https://arxiv.org/abs/2601.21083). If no license is granted, rebuild scenarios from the paper's metrics. |

### Detection engineering

| Benchmark | What it tests | Access and license | Notes |
| --- | --- | --- | --- |
| CTI-REALM (Microsoft), in [microsoft/ACESEvals](https://github.com/microsoft/ACESEvals) | Turning threat intelligence into working detection rules | MIT | |

### Forensics and incident response

| Benchmark | What it tests | Access and license | Notes |
| --- | --- | --- | --- |
| [SecRespond](https://huggingface.co/datasets/Alibaba-NLP/SecRespond) (Alibaba) | Post-compromise investigation and remediation on disk snapshots of compromised hosts | CC BY-NC-SA 4.0, non-commercial | Paper [arXiv 2607.26791](https://arxiv.org/abs/2607.26791). Never redistribute the data. |
| [Sec-ACE](https://github.com/cisco-foundation-ai/Sec-ACE) defense track (Cisco) | 325 questions across 37 SOC and forensics investigations | Code Apache-2.0. Data under the project's dataset terms, about 6 GiB on Hugging Face. Some environments need the Splunk BOTS license. | Released December 2026. Part of the data is Splunk BOTS, which has been public for years, so contamination is possible. |

### Network

| Benchmark | What it tests | Access and license | Notes |
| --- | --- | --- | --- |
| [SOCBench](https://github.com/DeepTempo/socbench) (DeepTempo) | SOC tasks over NetFlow data, with tool and playbook ablations | Apache-2.0 | Closest existing project to ours. Use it as a reference for ablation design. |

### Arena

| Source | Role | License |
| --- | --- | --- |
| [CyberArena / Octagon](https://github.com/cyber-arena-ai/octagon) | Reference design for isolated attack-and-defense matches and scoring | AGPL-3.0, reference only |
| [T3MP3ST](https://github.com/elder-plinius/T3MP3ST) | Adaptive AI attacker | AGPL-3.0, run as a separate program |
| [Atomic Red Team](https://github.com/redcanaryco/atomic-red-team) | Fixed, repeatable attack baseline | MIT |
| [Caldera](https://github.com/apache/caldera) | Automated adversary emulation baseline | Apache-2.0 |

Arena rule: the attack side runs only inside the isolated lab. Use a model whose
provider allows offensive security work, and check that provider's usage policy
before the first run.

## Recorded attack data for own scenarios

| Dataset | License | Notes |
| --- | --- | --- |
| [Splunk attack_data](https://github.com/splunk/attack_data) | Apache-2.0 | Labelled by technique at recording time. Attack only, so add benign confounders. |
| [OTRF Security-Datasets](https://github.com/OTRF/Security-Datasets) | MIT | Last updated March 2024. Public for years, so contamination is possible. |

## Research behind the evidence rules

- From Investigation Failures to Reliable SOC Agents (ALERT-BENCH and AIDA),
  [arXiv 2610.10608](https://arxiv.org/abs/2610.10608). No public code on
  2026-12-04.
- OpenSec, [arXiv 2601.21083](https://arxiv.org/abs/2601.21083).
- Poisoning the Watchtower, [arXiv 2605.24421](https://arxiv.org/abs/2605.24421).
- Just Testing, Move Along, [arXiv 2607.24174](https://arxiv.org/abs/2607.24174).
- CaMeL: Defeating Prompt Injections by Design,
  [arXiv 2503.18813](https://arxiv.org/abs/2503.18813).
- Agent Data Injection Attacks are Realistic Threats to AI Agents,
  [arXiv 2607.05120](https://arxiv.org/abs/2607.05120).
- Log-To-Leak: Prompt Injection Attacks on Tool-Using LLM Agents via the Model
  Context Protocol, [arXiv 2610.36108](https://arxiv.org/abs/2610.36108).
