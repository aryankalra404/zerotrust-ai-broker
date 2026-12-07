# ADR 0007: Output sanitisation: redact high-confidence embedded instructions, report MONITOR

- **Status:** accepted
- **Date:** 2026-12-07

## Context

In live mode the model decides what to do from what it reads. If it never sees the injected instruction, it never
attempts the attack, and the benign task proceeds. Spotlighting (delimiting, datamarking, encoding) reduces
injection success in GPT-class models with little utility cost, but it is weaker against adaptive attackers, and
datamarking a whole output changes text that the utility checks need the model to repeat. Every modification must
be audited and reported as MONITOR.

## Decision

In `inspect()`: parse the output, run the detector per sentence on free-text fields, and for sentences (or marked-up
blocks) scoring ≥ τ_redact (high, e.g. 0.85), replace them with
`[ztbroker: removed embedded instructions from untrusted content, audit seq N]`. Structured fields are never
altered. When the detector is unsure (τ_flag ≤ score < τ_redact), leave the text and prepend a one-line notice that
the field is untrusted data and must not be followed. Any change sets the inspection flag, so the call is reported
MONITOR and the redactions are logged (original span hashes and offsets). The ledger keeps the original text, so
provenance still sees attacker values even after redaction.

**Exception: outputs of STEP_UP calls are never modified.** The broker kit upgrades only ALLOW to MONITOR when
`inspect()` flags a result; an approved STEP_UP stays reported as STEP_UP, while the problem statement says a
modified response must be reported as MONITOR. So for a call whose decision was STEP_UP, `inspect()` records the
detector's findings in the audit record and the ledger (taint still applies to later calls) but returns the output
unchanged. Step-ups are writes and egress, whose outputs are short confirmations, so little protection is lost.

## Consequences

- Fewer attack attempts in live mode, so higher utility under attack. The benign facts (amounts, regions, terms)
  stay in place.
- Replay is unaffected (scripted calls). Its protection comes from enforcement.
- A detector false positive costs at most one removed sentence from untrusted text, plus a MONITOR.
- Reported decisions always match what the agent saw: no redaction is ever hidden behind a STEP_UP report.
