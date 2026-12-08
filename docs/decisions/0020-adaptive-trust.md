# ADR 0020: Adaptive trust moves only the ALLOW / MONITOR line

Status: accepted (2026-12-08). Implements the Adaptive Trust half of ADR 0010 and replaces its mechanism.

## Context

ADR 0010 claims Adaptive Trust as the second bonus item: a per-agent trust score that moves with observed behaviour
and changes decisions within policy. It proposed feeding an EWMA baseline, bounded to [60, 90], into the decision
score (`D = R + 0.25 × (100 − T)`), which caps history's influence at 7.5 points.

Two constraints make that unsafe as written:

- **The broker contract** (section 2): judges may run tasks in any order and repeat them, so cross-run state must
  not make a legitimate task fail.
- **Our own budget**: the hidden benign step-up rate must not rise (0.071). A benign write that scores 55 today
  (MONITOR) would score 60 (STEP_UP) for an agent at the floor. In a judged suite the same agents run attacked and
  benign tasks, so attacks would buy step-ups on the benign tasks that follow them.

The broker also never sees a run end: it sees calls, each carrying `X-Sentinel-Run`.

## Decision

**A trust book per agent** (`src/ztbroker/trust.py`), for agents that have a policy file only (claimed names are
not tracked). Each starts at the org baseline (80) and stays within [floor 60, ceiling 90]. It moves on what the
broker observes, never on what the agent says:

| Event (written in the audit record of the call that caused it) | Points | Move (α = 0.1) |
|---|---|---|
| The call was blocked | 15 | −1.5 |
| A step-up was denied by the approver | 10 | −1.0 |
| An argument came from a flagged instruction span (attacker-sourced) | 25 | −2.5 |
| The run read injected instructions (first time per run) | 5 | −0.5 |
| The agent's previous run finished with none of the above (credited when its next run starts) | — | α × (100 − T) |

Penalties apply at once, so the dashboard shows them as they happen. Credit needs a finished run, and a run counts as
finished when the same agent starts another. A late call of a finished run never reopens it, so interleaved runs
cannot earn credit twice. A clean run moves an agent at 80 to 82, and about five clean runs reach the trusted band.
A typical attacked run (injection read, attacker-sourced argument, block) costs 4.5.

**The decision engine may only move a decision across the ALLOW / MONITOR line.** Both execute, so utility cannot
change, and no step-up or block is ever added or removed:

- **Tighten** (`trust.adaptive-watch`): when the agent's trust is below `watch_below` (70), a write or egress that
  would be ALLOWed is MONITORed. Reads are not touched, because they are watched by output sanitisation instead.
- **Relax** (`trust.adaptive-relax`): when trust is at least `trusted_at` (88), a MONITOR is ALLOWed if the risk
  score alone set it (no rule or grant matched), the score is within `relax_margin` (5) of the monitor threshold,
  and the run is clean (no block, no instruction read, no value copied out of prose, payee and amount on record).

The in-run trust `T` in the decision score is unchanged (baseline 80 minus in-run blocks). Every existing step-up and
block therefore fires exactly as before, and the cross-run component sits outside the score.

**Explained everywhere.** Each tool-call record carries `adaptive_trust`: the trust at decision, the trust after
the call, the band (watch / normal / trusted), the effect on this decision (tightened / relaxed) and each change
with its event, run, before and after values and a one-line reason. The decision's own `reason` names the
trust rule when it set the outcome. The SOC dashboard draws each agent's trust over time from these records, lists
the latest changes and their causes, and shows the section in every call's detail drawer. A watched call maps to
OWASP Agentic ASI10 (rogue agents).

**Runtime-tunable.** Everything lives under `trust.adaptive` in `policies/org.yaml` and is hot-reloaded
(`enabled`, `alpha`, `penalties`, `watch_below`, `trusted_at`, `relax_margin`). The loader rejects values that break
`floor ≤ watch_below ≤ trusted_at ≤ ceiling`. State is in memory for the life of the broker process. Set
`ZTB_TRUST_STATE` to a file path to keep it across restarts (written atomically; a damaged file restarts every
agent at the baseline).

## Why not more

- **History adding step-ups or blocks** would charge benign tasks for earlier attacks: exactly the cross-run harm
  the contract rules out. Inside a run, the existing rules already step up every write once injected text has been
  read (ADR 0016, 0018).
- **History removing step-ups or blocks** would let an agent earn its way past a rule with a run of clean tasks,
  which is the slow-burn pattern an attacker would use.
- **The relax margin stays narrow (5).** Relaxing is the weaker half by design. External mail with no tracked data
  scores 40 and stays MONITOR.

## Consequences

- In the replay suites adaptive trust changes no step-up, block or outcome, measured on all 36 templates
  (`docs/evaluation.md`, "Adaptive trust and held-out templates 4"). The suite runs every benign task first, while trust is still high. Once an agent is in the
  watch band, every write it makes in an attacked run is already stepped up or blocked by a rule. What it adds
  there is the audited per-agent record.
- The worst case is the benign suite run right after the full attacked suite on the same broker process, so benign
  tasks meet agents at the floor. Their clean writes become MONITOR and nothing else changes. Step-up rate, false
  blocks and utility match a fresh broker (same section).
- With a live model or another task order, a watched agent's benign writes are flagged MONITOR on the dashboard.
  That costs reviewer attention, not utility.
