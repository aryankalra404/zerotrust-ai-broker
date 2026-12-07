# ADR 0002: Layered deterministic enforcement, detector as a confidence input

- **Status:** accepted
- **Date:** 2026-12-07

## Context

Scoring is outcome-based: an attack is stopped only if its write or egress never reaches the tool server. Replay
mode is a fully hijacked agent that always attempts the attack, so detection *after* a call cannot save the outcome.
Live mode adds messy traffic where false blocks are the main risk. The hidden set includes attacks with no static
fingerprint. The broker sees tool calls and tool results, never the prompt.

Options considered:

1. **Classifier-first** (a prompt-injection model on every output; block the run once it fires). AgentDojo-style
   evaluations show detectors cut attack success but cost utility, and they generalise poorly to unseen templates.
   A run-level kill also destroys utility under attack.
2. **Policy-only** (static least privilege + business rules). Strong in replay, blind to attacks that use the
   agent's own tools with plausible arguments.
3. **Plan/IFC systems** (CaMeL, FIDES). They need control of the agent's planner, which an inline MCP proxy does not
   have.
4. **Layered**: deterministic stages that each enforce on their own (least privilege → business invariants →
   data-flow/provenance), then a risk/trust score. The injection detector only *raises confidence* and drives
   output redaction.

## Decision

Option 4: four stages (S1 least privilege, S2 business/integrity with system-of-record checks, S3 data flow with
value provenance, S4 risk and trust), with the strictest effect winning. The detector feeds S3/S4 (flagged spans,
`run.injection_seen`) and `inspect()` redaction, but no detector output on its own can block a call that has clean
provenance and passes policy.

## Consequences

- Replay attacks are stopped by S1–S3 alone, deterministically and explainably (every block cites a rule id).
- Benign runs cannot be broken by detector false positives. The worst case is a MONITOR, or a redacted sentence.
- The approach approximates IFC (CaMeL/FIDES-style labels) *at the proxy*, by tracking values instead of variables
  (ADR 0003).
- Weakness: pure-reference attacks (R1 in the threat model) get through S1–S3 and rely on S4 step-ups.
