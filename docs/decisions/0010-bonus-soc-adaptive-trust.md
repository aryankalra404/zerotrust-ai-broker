# ADR 0010: Bonus items: SOC dashboard + Adaptive Trust

- **Status:** accepted; the Adaptive Trust mechanism is replaced by ADR 0020 (history moves only the ALLOW / MONITOR
  line, outside the decision score)
- **Date:** 2026-12-07

## Context

Round 3 scores the SOC dashboard plus at most one other bonus item (only the first one claimed counts). Candidates:
Security Assistant (needs an LLM; the container has no model service and no internet), Multi-Agent Trust (the
sandbox has no agent-to-agent channel; needs our own agents), Autonomous Response (session kill / credential
revocation conflicts with utility under attack, since live models interleave attack and task), Kernel-level
enforcement (Linux eBPF; far from our core), **Adaptive Trust** (we already compute trust).

## Decision

Claim **Adaptive Trust**. Trust has a run component (penalties for exposure, blocks, out-of-grant and
attacker-sourced attempts) and an agent baseline that moves by EWMA after each run, **bounded to [60, 90]**. Its
influence on the decision score is capped (0.25 × (100 − T)), so history alone can move a clean action at most
from ALLOW to MONITOR (decision-engine.md §3). The dashboard shows trust over time per agent, with the events that
moved it.

SOC dashboard: a separate process (`ztbroker-soc`, Starlette + server-sent events + one static page; no new heavy
dependencies) that tails the audit log. It shows the live decision stream, per-agent trust and risk, flagged events
with explanation cards, policy reloads, and audit integrity status (it verifies incrementally and keeps the latest
signed head as a witness).

## Consequences

- The bonus reuses core machinery, so it costs little build time and strengthens the explainability story.
- Bounded adaptation honours "cross-run state must not make a legitimate task fail".
- If organisers clarify that bonus items must be judged in the container, the dashboard can also run inside it on
  another port. It never shares the MCP port.
