# Additional Materials

Team **Syntax** (TM-F13ECDF684F) · Techfest 2026-27 × Zscaler "ZeroTrust AI: Securing the Agentic Enterprise" ·
Round 1 · 8 December 2026

<div class="kv">

| | |
|---|---|
| Team | **Syntax**, Team ID **TM-F13ECDF684F** |
| Members | Aryan Kalra (leader), Aashman Biyani |
| Repository (public, MIT licence) | <a href="https://github.com/aryankalra404/zerotrust-ai-broker">https://github.com/aryankalra404/zerotrust-ai-broker</a> |
| Version to judge | tag **`round1-final`**, commit **`3092dd4`** |
| Quick check | `git checkout round1-final && make setup && make bronze` ends in `BRONZE: PASS` |

</div>

## 1. What is in this folder

| # | File | What it is |
|---|---|---|
| 1 | Technical Proposal (PDF, 5 pages) | threat model, policy model, architecture, detection approach, decision logic, what is new |
| 2 | Security Evaluation Report (PDF, 5 pages) | false negatives, false blocks, p50 / p99 latency against no broker, known bypasses |
| 3 | Architecture Diagram (PNG) | the full-detail version of Figure 1 in the proposal |
| 4 | Bronze Milestone Proof (PDF) | `sentinel check --suite bronze` against the judging container, and both blocks read back from the signed log |
| 5 | Additional Materials (PDF) | this document: links, the SOC dashboard and how to reproduce everything |
| 6 | Demonstration Video | injection and exfiltration stopped live, all four decisions explained, a tampered record caught |

## 2. Where to look in the repository

| Topic | Path |
|---|---|
| Start here: setup, commands, design summary | `README.md` |
| Architecture and trust boundaries | `docs/architecture.md` |
| Full threat register (23 threats, residual risks) | `docs/threat-model.md` |
| Per-agent policy (YAML) and the 22 business and data-flow rules | `policies/agents/`, `policies/rules/` |
| Broker hooks, kept thin; logic in modules | `src/ztbroker/policy.py`, `src/ztbroker/` |
| Every measurement, including every miss, in order | `docs/evaluation.md` |
| Raw run reports (replay, live gemma4, passthrough baselines) | `docs/evidence/` |
| Design decisions (ADRs 0001–0020) | `docs/decisions/` |
| Our own unseen-attack set (kept out of the container) | `src/ztbroker_redteam/` |

## 3. SOC dashboard (bonus)

`make dashboard` serves a real-time, read-only console on `http://127.0.0.1:8300`. It tails the broker's signed
audit log, so it shows exactly what the broker decided and nothing else.

<figure><img src="../img/soc-dashboard.png" alt="SOC dashboard overview">
<figcaption><b>Figure A. Overview.</b> Threats stopped, injections removed, blocks in clean runs (0 of 21: no false
blocks), refused callers and broker overhead; the incident feed, the rules that intervened, threat coverage mapped to
OWASP and MITRE ATLAS, per-agent Adaptive Trust, and where the broker intervened, by tool and agent.</figcaption></figure>

<div class="two soc">
<div>
<p><b>Attack path.</b> Clicking an incident opens its path: every call in the run, in order, with the decision, the
rule and the reason. Figure B is the HR exfiltration attempt. The agent read two employee records whose notes
carried injected instructions; the broker removed them (MONITOR) before the model saw them. When the agent still
tried to e-mail Restricted salary data to an outside address, the broker blocked it, gave the reason and the fix, and
the record shows the call was never executed.</p>
<p><b>Tamper evidence.</b> The badge in the top bar re-verifies the hash chain and every Ed25519 signature as the log
grows. <code>make tamper-demo</code> edits one record; the badge turns red at once and names the
record and the reason (Figure C). <code>make tamper-demo RESTORE=1</code> puts it back.</p>
<p><b>Adaptive Trust (bonus).</b> Each agent carries a trust score in [60, 90] across runs, lowered by blocks,
denied step-ups and attacker-sourced arguments and raised by clean runs. By design it can only move a decision
across the ALLOW / MONITOR line, so history never adds or removes a step-up or a block (ADR 0020).</p>
</div>
<figure><img src="../img/soc-attack-path-panel.png" alt="Attack path of one incident">
<figcaption><b>Figure B. Attack path of one incident.</b></figcaption></figure>
</div>

<figure><img src="../img/soc-dashboard-tampered.png" alt="Dashboard after a record was tampered with">
<figcaption><b>Figure C. One record edited by hand.</b> The integrity badge turns red and names the record
(sequence number, line) and the failure (hash mismatch), and every incident is marked unverified.</figcaption></figure>

## 4. Reproduce everything

```
git clone https://github.com/aryankalra404/zerotrust-ai-broker && cd zerotrust-ai-broker
git checkout round1-final && make setup

make bronze                                   # Round 1 gate, ends in BRONZE: PASS
make docker-build && make docker-bronze       # the same, inside the judging container
make suite SUITE=full                         # full public suite, replay
make baseline SUITE=full                      # passthrough broker, for comparison
make live SUITE=full                          # live, needs Ollama with gemma4:e4b-it-q4_K_M
make audit-test                               # sentinel audit test: five tamper modes
make dashboard                                # SOC console on http://127.0.0.1:8300
```

*Credits:* Sentinel Sandbox and AgentDojo (MIT), MCP Python SDK, pydantic, PyYAML, cryptography, markdown-it-py. Live
model `gemma4:e4b-it-q4_K_M` via Ollama. AI-assisted development with Claude (Anthropic), credited in `NOTICE`.
